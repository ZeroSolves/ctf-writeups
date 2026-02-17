#!/usr/bin/env python3
"""
Static decryptor for PyArmor v8+ trial-version blobs.

Decrypts the encrypted Python code inside L1c3nC3cH3cK.pyc without
executing the binary. Works because PyArmor trial (serial 000000)
uses hardcoded default key material.

Requires: pip install pycryptodome

References:
  - https://github.com/GDATAAdvancedAnalytics/Pyarmor-Tooling
  - https://cyber.wtf/2025/02/12/unpacking-pyarmor-v8-scripts/
"""

import hashlib
import struct
import sys
from pathlib import Path

# ── PyArmor trial key material (publicly known defaults) ──

# RSA certificate embedded in all PyArmor builds
GLOBAL_CERT = bytes.fromhex(
    "3082010a0282010100bf6530f3bd67e7a69df8db18b2b9c1c05ffefbe54b91df"
    "6f38da51cceac4d304bd952786c113ca7315444d97f510b9522172"
    "16c8b2845f455632e7c26bad2bd9df52d6e9d12aba35e443ab54e7"
    "91c5ced1f1baa59ff4cadb89043df89f6a8b8a2939f84c0db8a06d"
    "51c4742464fe1a2397f361eadec897dc576034be2c18503bd1763b"
    "492a399a3718538f1d4c82b1a033435719ad67e7af09fb0454a9ea"
    "c0c1e9326c77927f9f7c087ce8a15da4fc40e66e18dbbf45534b5c"
    "a79df28f7e6c04b04dee99259a87846e9efe3c72ecb064dd2edbad"
    "32fa1d4b2c1a78857cbc2cd0d783775f92d5db59109653"
    "2e5dc74212b861cb2c5f46149e93b05321a274342d0203010001"
)

# Trial version defaults
TRIAL_PART1 = b"pyarmor-vax-000000\x00\x00"  # 20 bytes, serial=000000

TRIAL_PART2 = bytes.fromhex(  # 140 bytes: default RSA public key
    "30818902818100a8ed64f4834913fc0f866f005a8fe491aaed1cead4bb4c3f7c"
    "242101a8d07d93f4bfe7fb8c0657886a2e9b5453d57b8ff683df720042a32d18"
    "30ad3ae4f1e43a3c8ceaf546f3bb756211"
    "84fb3f3b4c35614e46a1e09e3cb67aba52c5b640f6adabbcd5cf5b40cb8d13c4"
    "28b89093c476010"
    "98e051e61fa904cbf67d4a7d582c10203010001"
)

TRIAL_PART3 = bytes.fromhex(  # 55 bytes: default product/license data
    "692e6e6f6e2d70726f66697473e75a419bdc7753ca1de704ebefdac9a36c0f7b"
    "00000001000000000000000000000000"
    "00000000000000000000000000000000"
    "000000000000000000"
)


def decrypt_pyarmor_trial(pyc_path: str) -> bytes:
    """Decrypt a PyArmor trial-protected .pyc file."""
    pyc_data = Path(pyc_path).read_bytes()

    # Find the encrypted blob (starts with PY000000)
    pos = pyc_data.find(b"PY000000")
    if pos < 0:
        raise ValueError("No PyArmor blob found (missing PY000000 marker)")

    # Get blob length from marshal prefix: __pyarmor__ followed by 0x73 (TYPE_STRING)
    marker = pyc_data.find(b"__pyarmor__s")
    if marker >= 0:
        s_pos = marker + len(b"__pyarmor__")
        if pyc_data[s_pos] == 0x73:
            blob_len = struct.unpack("<I", pyc_data[s_pos + 1 : s_pos + 5])[0]
            blob = pyc_data[s_pos + 5 : s_pos + 5 + blob_len]
        else:
            blob = pyc_data[pos:]
    else:
        blob = pyc_data[pos:]

    # Verify it's a trial version
    serial = blob[2:8].decode("ascii", errors="replace")
    if serial != "000000":
        print(f"WARNING: Serial is '{serial}', not '000000' — trial key may not work")

    # Parse blob header
    ct_offset = struct.unpack("<I", blob[28:32])[0]  # header size = ciphertext start
    ct_size = struct.unpack("<I", blob[32:36])[0]     # ciphertext length
    nonce = blob[36:40] + blob[44:52]                  # 12-byte AES-GCM nonce

    print(f"Blob: {len(blob)} bytes, serial={serial}")
    print(f"Ciphertext: offset={ct_offset}, size={ct_size}")
    print(f"Nonce: {nonce.hex()}")

    # Derive AES-128 key from trial defaults
    key = hashlib.md5(TRIAL_PART1 + TRIAL_PART2 + TRIAL_PART3 + GLOBAL_CERT).digest()
    print(f"AES key: {key.hex()}")

    # Decrypt with AES-128-GCM
    from Crypto.Cipher import AES

    ciphertext = blob[ct_offset : ct_offset + ct_size]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    plaintext = cipher.decrypt(ciphertext)

    print(f"Decrypted: {len(plaintext)} bytes")
    return plaintext


def find_strings(data: bytes, min_len: int = 6) -> list[tuple[int, str]]:
    """Extract printable ASCII strings from binary data."""
    strings = []
    current = []
    start = 0
    for i, b in enumerate(data):
        if 32 <= b < 127:
            if not current:
                start = i
            current.append(chr(b))
        else:
            if len(current) >= min_len:
                strings.append((start, "".join(current)))
            current = []
    if len(current) >= min_len:
        strings.append((start, "".join(current)))
    return strings


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print(f"Usage: {sys.argv[0]} <path/to/L1c3nC3cH3cK.pyc>")
        sys.exit(1)

    plaintext = decrypt_pyarmor_trial(sys.argv[1])

    # Search for interesting strings
    print("\n--- Interesting strings found ---")
    for offset, s in find_strings(plaintext):
        for kw in ["FlagFetcher", "validate", "SERIAL", "bread", "Bread", "BREAD",
                    "USERNAME", "tkinter", "Amazing", "Filthy", "VALID", "INVALID",
                    "dll", "ctypes", "mainloop", "__main__"]:
            if kw in s:
                print(f"  offset {offset:5d}: {s[:120]}")
                break

    # Save decrypted data
    out_path = Path(sys.argv[1]).with_suffix(".decrypted.bin")
    out_path.write_bytes(plaintext)
    print(f"\nDecrypted data saved to: {out_path}")
