# L1c3nC3cH3cK

**Snyk Fetch the Flag 2026** | Reverse Engineering | Hard

## What We're Looking At

A Windows GUI app — "HYBREAD's Serial Key Validator". It asks for a serial key and tells you if it's valid. The challenge says: submit the valid serial wrapped in `flag{}`.

The binary is 10.5MB — suspicious. That's because it's a **PyInstaller-packed** Python app with a native DLL doing the actual validation.

## Step 1 — Unpacking

PyInstaller bundles Python code + dependencies into a single executable. We can extract it:

```
$ pyinstxtractor-ng L1c3nC3cH3cK.exe
[+] Extracted 15 files
```

What we get:
- `L1c3nC3cH3cK.pyc` — the Python code (but it's **PyArmor encrypted**, so we can't decompile it)
- `bread.dll` — native DLL, 25KB, **UPX packed**
- `pyarmor_runtime_000000/` — PyArmor runtime

Since the Python code is encrypted, we focus on the DLL — that's where the validation logic lives.

## Step 2 — Unpacking the DLL

```
$ upx -d bread.dll -o bread_unpacked.dll
    25600 → 75264 bytes
```

Now we can analyze it. It has a single export:

```
$ r2 -q -c 'ii' bread_unpacked.dll
ordinal=001 name=validate_serial type=FUNC
```

One function: `validate_serial(name, serial)` → returns 1 (valid) or 0 (invalid).

## Step 3 — Finding the Username

The GUI shows `FlagFetcher2026!` as the username, but is it anywhere in the binary? Let's check:

```
$ r2 -q -c 'izz~FlagFetcher' bread_unpacked.dll
(no results)

$ strings L1c3nC3cH3cK.exe | grep -i flagfetcher
(no results)
```

It's **not** in the DLL or the main binary — only in the PyArmor-encrypted Python code. The challenge description doesn't mention any username at all — it just says to buy a license key. You'd only find `FlagFetcher2026!` by actually running the GUI, where it's displayed as the hardcoded username in HYBREAD's Serial Key Validator.

## Step 4 — Understanding the Serial Format

Searching for format strings in the DLL:

```
$ r2 -q -c 'iz~%4' bread_unpacked.dll
4   0x0000f485 0x1c70d1085 24  25   .rdata  ascii   %4[^-]-%4[^-]-%4[^-]-%4s
```

So `validate_serial` calls `sscanf` with this format — the serial looks like `XXXX-XXXX-XXXX-XXXX`, four groups of 4 characters separated by dashes. All characters must be **base-36** (0-9 or A-Z).

Each character gets converted to a digit value: `'0'=0, '1'=1, ..., '9'=9, 'A'=10, 'B'=11, ..., 'Z'=35`.

## Step 5 — Reading the Constraints from Assembly

`validate_serial` is a big function (3242 bytes), but it follows a clear pattern: compute several checks, store each result as 0 or 1, then AND them all together at the end. Here's how to find and understand them.

### Spotting the Golden Ratio Hash

Searching for interesting constants in the disassembly:

```
$ r2 -q -c '/x b179379e' bread_unpacked.dll
0x1c70c2d61 hit0_0 b179379e
```

That's `0x9E3779B1` (little-endian) — the golden ratio constant. Looking at the code around it:

```asm
; Golden ratio hash loop — hashes the name
imul eax, eax, 0x9e3779b1     ; h = (h ^ rotated_char) * golden_ratio
...
; After the loop:
shr eax, 0x10                  ; take upper 16 bits
mov word [rbp + 0x256], ax     ; store as Group3 expected value
```

This tells us Group 3 is derived from a hash of the name. For `FlagFetcher2026!`, this produces `9704`.

### Finding the Consonant Check (Constraint 9)

Right after the golden ratio hash, you see a string reference that's a dead giveaway:

```asm
lea rax, str.AEIOU              ; 0x1c70d109e ; "AEIOU"
mov qword [rbp + 0x248], rax    ; store vowel list
...
call sym.imp.msvcrt.dll_toupper ; toupper(name[i])
call sym.imp.msvcrt.dll_isalpha ; isalpha(name[i])
...
cmp byte [rbp + 0x1cd], al      ; compare char against each vowel
```

The DLL loops through each character in the name, converts to uppercase, checks if it's alphabetic, then checks if it's in "AEIOU". If it's alpha but NOT a vowel → it's a consonant. It counts consonants and uses that count in constraint 9: `digit_count_in_serial % 5 == consonant_count % 5`.

This is the sneakiest constraint — it's the last check and involves counting consonants, which is not obvious when reading assembly.

### Reading a Hash Check (Constraint 1)

The first constraint computes separate hashes of the name and serial, then compares them:

```asm
; Name hash (loop: h = h*33 + char)
shl edx, 5                     ; edx = h * 32
lea ecx, [rdx + rax]           ; ecx = h*32 + h = h*33
add eax, ecx                   ; h = h*33 + name[i]
...
xor eax, 0xdeadbeef            ; name_hash ^= 0xDEADBEEF
and eax, 0xffff                ; & 0xFFFF

; Serial hash (loop: h = h*17 + char, skipping dashes)
cmp al, 0x2d                   ; skip '-' characters
...
shl edx, 4                     ; edx = h * 16
lea ecx, [rdx + rax]           ; ecx = h*16 + h = h*17
...
shr eax, 0x10                  ; serial_hash >> 16

; Compare
cmp eax, dword [var_294h]      ; name_hash_word == serial_hash_word?
sete al                         ; store result as 0 or 1
```

The `sete` instruction is the pattern to look for — each constraint ends with `sete al` (set byte if equal), storing a boolean that gets ANDed with all the others at the end.

### The Magic Constants

Scanning through `validate_serial`, you'll find several recognizable constants that hint at what each section does:

| Constant | Meaning |
|----------|---------|
| `0x9E3779B1` | Golden ratio (name hash for Group 3) |
| `0xDEADBEEF` | XOR mask in name hash |
| `0xCAFEBABE` | XOR in a cross-hash comparison |
| `0xEDB88320` | CRC32 polynomial (used in another hash check) |
| `"AEIOU"` | Vowel list for consonant counting |

## Step 6 — The 9 Constraints

Once you identify all the `sete` instructions and trace back to what each computes, you get 9 constraints (a=G1 digits, b=G2, c=G3, d=G4):

1. **Hash match**: `(name_hash ^ 0xDEADBEEF) & 0xFFFF == serial_hash >> 16`
2. **CRC check**: `CRC32(name) ^ CRC32(serial_alnum) == 0` (lower 16 bits)
3. **Name-serial cross-hash**: `name_poly_hash ^ serial_digit_hash ^ 0xCAFEBABE == 0` (lower 12 bits)
4. **Cross-group**: `(c[1] + a[2]) % 36 == b[0]`
5. **Name-dependent**: `(d[0] XOR name_length) % 36 == b[3]`
6. **Bitwise**: `(d[1]+d[2]) & 0x3F == (a[0]+b[2]) & 0x3F`
7. **Modular**: `(d[3]*b[1] + a[3]) % 43 == sum(c) % 43`
8. **Adjusted**: `adjusted(d[0]) == (name_length + sum(a)) % 31`
9. **The sneaky one**: `digit_count_in_serial % 5 == consonant_count_in_name % 5`

Constraint 9 is what got us. The initial keygen passed constraints 1-8 and generated serials that *looked* valid... but the DLL rejected them because of this last check on digit count vs consonant count.

For `FlagFetcher2026!`: 8 consonants (F,l,g,F,t,c,h,r) → we need `digit_count % 5 == 3`.

## Step 7 — Building the Keygen

With all 9 constraints, we iterate through possible values, pruning the search space:

```python
serial = keygen("FlagFetcher2026!")
# → "6K4G-BBGG-9704-00MG"
```

First candidate found. But we don't trust just the keygen — we validate against the actual DLL using Wine + ctypes:

```python
import ctypes
dll = ctypes.CDLL("./bread_unpacked.dll")
result = dll.validate_serial(b"FlagFetcher2026!", b"6K4G-BBGG-9704-00MG")
# result = 1 ✓
```

## The "Premium Cat Video"

After all that reversing — unpacking PyInstaller, decompressing UPX, reading 3242 bytes of assembly, identifying 9 constraints, building a keygen, setting up Wine with Python 3.14... we were rewarded with this:

![Valid Serial GUI](valid_serial_gui.png)

"Serial key accepted!" followed by `<Insert Premium Cat Video>`. That's it. The challenge promised a "super duper premium cat video" for $500 and we got an HTML placeholder tag. We went through all that trouble for angle brackets. At least we got "Congrats! You're amazing at this!" and a progress bar that goes nowhere.

The GUI confirms our serial `6K4G-BBGG-9704-00MG` is valid, and you can see HYBREAD's Serial Key Validator title partially visible on the right. This is what the challenge looks like when you actually run it under Wine — the retro purple/magenta aesthetic with the neon green text is a nice touch.

## Multiple Valid Serials

Our keygen finds the first valid serial, but the constraint system actually admits **multiple solutions**. For a given Group 1, constraints 4-9 allow several valid Group 4 combinations — meaning for `FlagFetcher2026!` there are dozens of valid serials (we confirmed at least 79 by brute-forcing all candidates through the DLL). Any of them wrapped in `flag{}` is accepted. The constraints are loose enough that for every valid block1, there are multiple valid block4 values.

## The PyArmor Red Herring

Don't waste time trying to break PyArmor. The encrypted Python code is just a GUI wrapper — the entire validation logic lives in `bread.dll`. The intended path is: extract the DLL, unpack UPX, reverse `validate_serial`. PyArmor is a distraction.

## Where is FlagFetcher2026! — How PyArmor Hides Strings

The username `FlagFetcher2026!` exists **nowhere** in the static binary or DLL:

```
$ strings L1c3nC3cH3cK.exe | grep -i flagfetcher    → nothing
$ r2 -q -c 'izz~FlagFetcher' bread_unpacked.dll     → nothing
$ r2 -q -c 'izz~FlagFetcher' L1c3nC3cH3cK.exe       → nothing
```

How is that possible? We can see it in the GUI, so it must be *somewhere*. Let's look at what PyArmor actually does.

### Inside the Encrypted .pyc

If you unmarshal `L1c3nC3cH3cK.pyc`, you get a valid Python code object — but it's a thin bootstrap wrapper. The entire constant pool contains just three things:

```python
co_consts = (
    0,
    ('__pyarmor__',),
    b'PY000000\x00\x03\x0e\x00...'  # ~32KB encrypted blob
)
```

The bytecode does one thing: call `__pyarmor__(encrypted_blob)`. That's it. The actual Python code — the Tkinter GUI, the `FlagFetcher2026!` string, the `bread.dll` loading — is all inside that encrypted blob. The `pyarmor_runtime.pyd` native module (175KB Windows DLL) provides the `__pyarmor__` function, which decrypts the blob at runtime and executes the resulting code.

So the string `FlagFetcher2026!` is encrypted inside the blob sitting in `.pyc`'s constant pool. It only exists in cleartext in RAM after `pyarmor_runtime.pyd` decrypts and executes the code.

### Could You Recover It Without Running the GUI?

Yes — the decryption key has to be somewhere in the delivered package (it's in the `.pyd` native module), so this is security through obscurity, not unbreakable encryption. Several approaches would work:

1. **Run the GUI** — the intended approach. It displays `FlagFetcher2026!` in the username field. Simple.
2. **Memory dump** — run the binary under a debugger, then scan process memory for strings after PyArmor decrypts the code. The decrypted Python code objects live on the heap.
3. **Hook Python internals** — intercept `PyEval_EvalCode` or `PyObject_Call` inside `python314.dll` to catch the decrypted code object before it runs. Then inspect `co_consts` for string literals.
4. **Reverse `pyarmor_runtime.pyd`** — the 175KB native module contains the AES key and decryption logic. Reverse it to extract the key, then decrypt the blob offline. This is the "break PyArmor" path — doable but significantly more work than just running the GUI.
5. **Exploit the trial version** — and this is what we actually did. See below.

For this challenge, option 1 is clearly the intended way. The PyArmor layer isn't the puzzle — `bread.dll` is. But it's a clever design choice: it forces you to actually execute the binary rather than solving it purely statically. On Linux, that means setting up Wine with Python 3.14.0 (PyInstaller's bootloader fails under Wine, so you install full Python and run the `.pyc` directly).

### Actually Cracking the PyArmor Blob (Static Decryption)

We went ahead and decrypted the blob offline — no Wine, no GUI, no execution at all.

The key clue is in the blob header: `PY000000`. Those last six digits (`000000`) are the PyArmor serial number, and `000000` means **trial/free version**. Trial PyArmor uses hardcoded default key material that's publicly documented in the PyArmor runtime source.

**Blob structure** (32,794 bytes total):
```
[0:8]    b'PY000000'     -- Magic + serial (trial version)
[8:20]   Header fields   -- Python version, protection type, flags
[20]     8               -- Protection type (8 = normal bytecode, not BCC/native)
[28:32]  64              -- Ciphertext offset (header = 64 bytes)
[32:36]  32730           -- Ciphertext size
[36:40]  12 09 04 00     -- AES nonce bytes [0:4]
[44:52]  f3 c5 20 70 c7 97 86 2d  -- AES nonce bytes [4:12]
```

**Encryption**: AES-128-GCM. The key is derived as `MD5(part_1 + part_2 + part_3 + GLOBAL_CERT)` where all four components are hardcoded defaults for the trial version:

```python
from hashlib import md5
from Crypto.Cipher import AES

# Trial version defaults (publicly known from PyArmor source)
part_1 = b"pyarmor-vax-000000\x00\x00"           # 20 bytes
part_2 = b"..."  # 140 bytes: default RSA public key material
part_3 = b"..."  # 55 bytes: default product/license data
GLOBAL_CERT = b"..."  # 270 bytes: RSA cert in all PyArmor builds

key = md5(part_1 + part_2 + part_3 + GLOBAL_CERT).digest()
# → ab738f35ffce23b13ae73d5a2c17a896

nonce = bytes.fromhex("12090400f3c52070c797862d")  # from blob header
cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
decrypted = cipher.decrypt(ciphertext)  # 32,730 bytes
```

**Result**: `FlagFetcher2026!` appears in cleartext at **offset 19,291** in the decrypted data.

The full application structure is visible in the decrypted blob — every string, every class name, every GUI element:

```
offset 19240: HYBREAD's SERIAL KEY VALIDATOR    (window title)
offset 19270: 600x500                           (window size)
offset 19280: Bread.ico                         (icon)
offset 19291: FlagFetcher2026!                  (the username!)
offset 19310: dll load attempt: path='          (logging)
offset 19398: validate_serial                   (DLL function binding)
offset 19686: USERNAME:                         (GUI label)
offset 19709: ENTER SERIAL KEY                  (placeholder text)
offset 19861: CHECK SERIAL KEY                  (button text)
offset 25313: Amazing Bread                     (valid popup title)
offset 25360: VALID SERIAL KEY                  (valid message)
offset 27204: Filthy Bread                      (invalid popup title)
offset 27250: INVALID SERIAL                    (invalid message)
```

The class names are obfuscated with bread-themed variations — `Br3adbrEaDBreaDBr3adbrEaDBr3aD` (repeating for hundreds of characters), `BreAADBre4Dbr3AdBReADbR34d`, `BREADBre4d8r34dbR3aD` — making the code unreadable even after decryption. But the string literals are all in the clear.

So yes: `FlagFetcher2026!` can be recovered purely statically, without ever executing the binary. The trial version of PyArmor is the weak link — paid versions use per-license keys that require reversing `pyarmor_runtime.pyd` to extract.

## Gotchas

- **The username is only in the encrypted Python** — you won't find `FlagFetcher2026!` in plaintext anywhere in the binary. Running the GUI is the easiest way, but the PyArmor trial blob can also be decrypted statically (see above).
- **PyArmor means you can't decompile** the Python code — you MUST reverse the DLL
- **79 valid serials exist** — don't stop at the first one, but any of them wrapped in `flag{}` is accepted
- **Look for `sete` instructions** — each constraint ends with one. Count them to know how many checks you need to reverse.
- **Running on Linux**: PyInstaller's bootloader fails under Wine. We installed full Python 3.14.0 under Wine and ran the .pyc directly

## Result

```
flag{6K4G-BBGG-9704-00MG}
```

## Files

- [`l1c3nc3_keygen.py`](l1c3nc3_keygen.py) — keygen with all 9 constraints
- [`l1c3nc3_dll_solver.py`](l1c3nc3_dll_solver.py) — DLL-backed validation via Wine + ctypes
- [`decrypt_pyarmor.py`](decrypt_pyarmor.py) — static PyArmor trial blob decryption (AES-128-GCM)
- [`L1c3nC3cH3cK.zip`](L1c3nC3cH3cK.zip) — challenge binary (PyInstaller-packed PE, 10.5MB)
