

# ApexVault Mobile Core: Writeup

**Category:** Reverse Engineering · **Difficulty:** Hard · **Points:** 450
**Flag:** `BB{n4t1v3_jn1_v4ult_r3v3rs1ng_2026}`

---

## Step 1: Unpack the APK

An APK is a ZIP file, so plain `unzip` works:

```bash
unzip ApexVault_v2.4.apk -d apk
find apk -type f
```

The interesting files:

```
classes.dex                      ← Java/Kotlin bytecode
assets/vault_payload.bin         ← 35-byte encrypted blob
lib/{x86,x86_64,arm64-v8a,armeabi-v7a}/libapex_core.so   ← native library
```

The encrypted asset and the native library together suggest the real check is done in C, not in Java.

---

## Step 2: Decompile the Java code

```bash
jadx -d jx apk/classes.dex
```

There are two classes that matter.

**`MainActivity.handleUnlock()`:**

```java
private static final String DECOY_FLAG = "BB{cl13nt_s1d3_j4v4_ch3ck_byp4ss_f4k3}";
private static final String SUPERVISOR_ID = "SUPV-8492";
...
if (pin.length() != 8) -> error
if (pin.equals("12345678")) -> show DECOY_FLAG      // trap
byte[] payload = assets.open("vault_payload.bin");
byte[] out = SecurityBridge.verifyAndDecrypt(payload, SUPERVISOR_ID, pin);
if (out != null) show new String(out)                // real flag
```

**`SecurityBridge`:**

```java
static { System.loadLibrary("apex_core"); }
public static native byte[] verifyAndDecrypt(byte[] data, String supv, String pin);
```

What this tells us:
- `BB{cl13nt_s1d3_j4v4_ch3ck_byp4ss_f4k3}` is a **decoy**. Even the name says so ("f4k3").
- The real flag comes from decrypting `vault_payload.bin` with a key that depends on the **8-digit PIN** and `SUPV-8492`.
- The PIN check and the decryption both happen in `libapex_core.so`.

---

## Step 3: Survey the native library

I used the x86_64 build because it is the easiest to read:

```bash
L=apk/lib/x86_64/libapex_core.so
nm -D $L
strings -n 5 $L
```

Exported symbols:

```
Java_com_apex_vault_SecurityBridge_verifyAndDecrypt
sha256_init / sha256_update / sha256_final
```

Imports: `strcmp`, `strlen`, `snprintf`, `malloc`, `free`.

Strings:

```
%s:%s:ApexCore2026
SUPV-8492
```

This gives a good guess at the design: a format string builds a seed, SHA-256 turns it into a key, and the key decrypts the payload. The binary is stripped, but the JNI function and the SHA-256 helpers are still exported by name, so they are easy to find.

---

## Step 4: Disassemble `verifyAndDecrypt`

```bash
objdump -d -M intel --no-show-raw-insn $L | grep -A300 "<Java_"
```

JNI arguments on x86_64: `rdi=JNIEnv*`, `rsi=jclass`, `rdx=payload`, `rcx=supv`, `r8=pin`.

### 4a. Argument checks

```asm
call [rax+0x548]          ; GetStringUTFChars(supv) -> rbp
call [rax+0x548]          ; GetStringUTFChars(pin)  -> r13
lea  rsi, "SUPV-8492"
call strcmp               ; supv must equal "SUPV-8492"
call strlen ; cmp rax,8   ; pin length must be 8
movzx eax, [r13+i]
add al,0xc6 ; cmp al,0xf6 ; jb fail    ; repeated for i=0..7
```

The `add al,0xc6; cmp al,0xf6; jb` sequence is a compiler-optimized range check: `c - '0' <= 9`. So every character must be a digit.

### 4b. The PIN check (the hard part)

The 8 ASCII digits are read as two little-endian 32-bit words:

```
w0 = *(uint32*)(pin+0)
w1 = *(uint32*)(pin+4)
```

The disassembly then repeats the same mixing step four times:

```asm
imul eax, edx, 0x4567
add  eax, 0x9e3779b9        ; round constant
mov  ecx, edx ; shr ecx,5
mov  esi, edx ; shl esi,7
xor  esi, eax
xor  ecx, [r13+0]           ; ^ previous word
xor  ecx, esi
```

Written as a function:

```
mix(x, y, k) = ((x << 7) ^ (x >> 5)) ^ y ^ (x * 0x4567 + k)
```

The four rounds use the constants from the golden ratio, MurmurHash3, and xxHash:

```
c = mix(w1, w0, 0x9e3779b9)
e = mix(c,  w1, 0x85ebca6b)
d = mix(e,  c,  0xc2b2ae35)   ; must equal 0x1865e1e0
f = mix(d,  e,  0x27d4eb2f)   ; must equal 0x1bf35ae3
```

If either comparison fails, the function frees its strings and returns `NULL`, and the app shows "ACCESS DENIED".

### 4c. Key derivation

```asm
lea  rdx, "%s:%s:ApexCore2026"   ; format
lea  rdi, [rsp+0xa0]             ; buffer, size 0x80
mov  rcx, r13                    ; 1st %s = PIN
mov  r8,  rbp                    ; 2nd %s = SUPERVISOR_ID
call snprintf
call sha256_init / sha256_update(buf, strlen(buf)) / sha256_final -> [rsp+0x10]
```

So the key is:

```
key = SHA256("<PIN>:SUPV-8492:ApexCore2026")     ; 32 bytes
```

The argument order matters here: the PIN comes first and the supervisor ID second.

### 4d. Decryption

```asm
call [rax+0x558]           ; GetArrayLength(payload)
call [rax+0x5c0]           ; GetByteArrayElements
call malloc
; vectorized loop: movups / xorps with key[0..31]
; scalar tail:    and ecx,0x1f ; movzx key[i & 31] ; xor with payload[i]
call [rax+0x580]           ; NewByteArray
call [rax+0x680]           ; SetByteArrayRegion -> return
```

Both the SSE loop and the scalar tail do the same thing:

```
out[i] = payload[i] ^ key[i % 32]
```

This is a repeating-key XOR, not AES. That is why AES-based attempts never work.

---

## Step 5: Recover the PIN

There are only 10⁸ possible 8-digit PINs, and each test is a handful of integer operations. Brute force takes a few seconds in C, so there is no need to invert the function:

```c
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static uint32_t m(uint32_t x, uint32_t y, uint32_t k) {
    return ((x << 7) ^ (x >> 5)) ^ y ^ (x * 0x4567u + k);
}

int main(void) {
    char p[9];
    for (long i = 0; i < 100000000; i++) {
        sprintf(p, "%08ld", i);
        uint32_t w0, w1;
        memcpy(&w0, p, 4);
        memcpy(&w1, p + 4, 4);
        uint32_t c = m(w1, w0, 0x9e3779b9u);
        uint32_t e = m(c,  w1, 0x85ebca6bu);
        uint32_t d = m(e,  c,  0xc2b2ae35u);
        if (d != 0x1865e1e0u) continue;
        if (m(d, e, 0x27d4eb2fu) == 0x1bf35ae3u) printf("%s\n", p);
    }
}
```

```bash
gcc -O2 -o bf bf.c && ./bf
73918246
```

Exactly one PIN passes: **`73918246`**.

---

## Step 6: Decrypt the payload

```python
import hashlib

data = open("apk/assets/vault_payload.bin", "rb").read()
key  = hashlib.sha256(b"73918246:SUPV-8492:ApexCore2026").digest()
print(bytes(b ^ key[i % 32] for i, b in enumerate(data)))
```

```
b'BB{n4t1v3_jn1_v4ult_r3v3rs1ng_2026}'
```

The output is readable and starts with `BB{`. That confirms the library's SHA-256 is the standard one and the key derivation is correct.

---

## Summary

| Layer | What it does | How to beat it |
|---|---|---|
| Java decoy | Hardcoded fake flag for PIN `12345678` | Ignore it; follow the JNI call instead |
| Native argument checks | Supervisor ID must be `SUPV-8492`, PIN must be 8 digits | Read from the disassembly |
| Custom mixing function | 4 rounds over the PIN, 2 constants compared | Brute-force all 10⁸ PINs in C (about 1 second) |
| Key derivation | `SHA256("PIN:SUPV-8492:ApexCore2026")` | Format string and `snprintf` argument order |
| Encryption | Repeating 32-byte XOR | Undo it with the same XOR |

**Common mistakes:**
- Submitting the Java decoy flag.
- Guessing AES because "native cryptographic verification" sounds like it.
- Hashing `PIN + ID` without the `:` separators and the `ApexCore2026` salt. The format string in `strings` gives this away.

**Flag:** `BB{n4t1v3_jn1_v4ult_r3v3rs1ng_2026}`

---
