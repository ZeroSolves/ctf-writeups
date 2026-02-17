"""Solver for L1c3nC3cH3cK that validates against the actual bread.dll"""
import ctypes, sys

dll = ctypes.CDLL(r"Z:\challenge\bread.dll")
dll.validate_serial.restype = ctypes.c_int
dll.validate_serial.argtypes = [ctypes.c_char_p, ctypes.c_char_p]

name = "FlagFetcher2026!"
name_b = name.encode()

def compute_gr_hash(n):
    h = 0
    for i, c in enumerate(n.encode()):
        s = ((i % 5) * 7) & 0x1F
        l = (c << s) & 0xFFFFFFFF
        r = (c >> (32 - s)) & 0xFFFFFFFF if s else 0
        h = ((h ^ (l | r)) * 0x9E3779B1) & 0xFFFFFFFF
    return h

def b36e(v):
    return chr(v + 0x30) if 0 <= v <= 9 else chr(v + 0x37) if 10 <= v <= 35 else "?"

def b36d(c):
    c = c.upper()
    if "0" <= c <= "9": return ord(c) - 0x30
    if "A" <= c <= "Z": return ord(c) - 0x37
    return -1

# Count consonants in name
vowels = set("aeiouAEIOU")
cons_count = sum(1 for ch in name if ch.isalpha() and ch not in vowels)
target_digit_mod = cons_count % 5
print(f"Name: {name}, consonants: {cons_count}, target digit_count mod 5 = {target_digit_mod}")

gr = compute_gr_hash(name)
gw = (gr >> 16) & 0xFFFF
g3v = gw ^ 0x3C3C
g3 = f"{g3v:04X}"
c = [b36d(x) for x in g3]
nl = len(name)
ts = (gw * 7) & 0xFFFFF
tc6 = sum(c) % 43

print(f"GR hash: {hex(gr)}, gw: {hex(gw)}, g3: {g3}")
print(f"c digits: {c}, nl: {nl}, ts: {ts}, tc6: {tc6}")

tested = 0
for d0 in range(36):
    b3 = (d0 ^ nl) % 36
    adj = d0 if d0 <= 9 else (d0 ^ 7) % 31
    nsa = (adj - nl) % 31

    for a0 in range(36):
        d12 = (a0 ^ b3) & 0x3F
        if d12 > 70: continue

        for a2 in range(36):
            b0 = (c[1] + a2) % 36

            for a1 in range(36):
                a3b = (nsa - a0 - a1 - a2) % 31

                for a3 in (a3b, a3b + 31):
                    if not (0 <= a3 <= 35): continue

                    sg1 = a0 * 46656 + a1 * 1296 + a2 * 36 + a3
                    bfd3 = ((ts - sg1) & 0xFFFFF) - d0 * 46656 - d12 * 36

                    for d1 in range(max(0, d12 - 35), min(36, d12 + 1)):
                        d2 = d12 - d1
                        if not (0 <= d2 <= 35): continue

                        d3 = (bfd3 - d1 * 1260) & 0xFFFFF
                        if d3 > 35: continue

                        sg4 = d0 * 46656 + d1 * 1296 + d2 * 36 + d3
                        if (sg1 + sg4) & 0xFFFFF != ts: continue

                        b2n = (d12 - a0) & 0x3F
                        if b2n > 35: continue
                        b2 = b2n

                        rhs = (tc6 - a3) % 43
                        fb1 = None
                        if d3 == 0:
                            if rhs == 0: fb1 = 0
                        else:
                            for tb1 in range(36):
                                if (d3 * tb1) % 43 == rhs:
                                    fb1 = tb1
                                    break
                        if fb1 is None: continue

                        g1 = "".join(b36e(v) for v in [a0, a1, a2, a3])
                        g2 = "".join(b36e(v) for v in [b0, fb1, b2, b3])
                        g4 = "".join(b36e(v) for v in [d0, d1, d2, d3])
                        serial = f"{g1}-{g2}-{g3}-{g4}"

                        # Check constraint 9: digit count mod 5 == consonant count mod 5
                        digit_count = sum(1 for ch in serial if ch.isdigit())
                        if digit_count % 5 != target_digit_mod:
                            continue

                        tested += 1
                        result = dll.validate_serial(name_b, serial.encode())
                        if result == 1:
                            print(f"VALID SERIAL: {serial}")
                            print(f"(tested {tested} candidates against DLL)")
                            sys.exit(0)

                        if tested % 500 == 0:
                            print(f"  tested {tested}... (d0={d0})")

print(f"No valid serial found after {tested} candidates with constraint 9 filter")
print("Trying without constraint 9 filter, direct DLL validation only...")

tested = 0
for d0 in range(36):
    b3 = (d0 ^ nl) % 36
    adj = d0 if d0 <= 9 else (d0 ^ 7) % 31
    nsa = (adj - nl) % 31

    for a0 in range(36):
        d12 = (a0 ^ b3) & 0x3F
        if d12 > 70: continue

        for a2 in range(36):
            b0 = (c[1] + a2) % 36

            for a1 in range(36):
                a3b = (nsa - a0 - a1 - a2) % 31

                for a3 in (a3b, a3b + 31):
                    if not (0 <= a3 <= 35): continue

                    sg1 = a0 * 46656 + a1 * 1296 + a2 * 36 + a3
                    bfd3 = ((ts - sg1) & 0xFFFFF) - d0 * 46656 - d12 * 36

                    for d1 in range(max(0, d12 - 35), min(36, d12 + 1)):
                        d2 = d12 - d1
                        if not (0 <= d2 <= 35): continue

                        d3 = (bfd3 - d1 * 1260) & 0xFFFFF
                        if d3 > 35: continue

                        sg4 = d0 * 46656 + d1 * 1296 + d2 * 36 + d3
                        if (sg1 + sg4) & 0xFFFFF != ts: continue

                        b2n = (d12 - a0) & 0x3F
                        if b2n > 35: continue
                        b2 = b2n

                        rhs = (tc6 - a3) % 43
                        fb1 = None
                        if d3 == 0:
                            if rhs == 0: fb1 = 0
                        else:
                            for tb1 in range(36):
                                if (d3 * tb1) % 43 == rhs:
                                    fb1 = tb1
                                    break
                        if fb1 is None: continue

                        g1 = "".join(b36e(v) for v in [a0, a1, a2, a3])
                        g2 = "".join(b36e(v) for v in [b0, fb1, b2, b3])
                        g4 = "".join(b36e(v) for v in [d0, d1, d2, d3])
                        serial = f"{g1}-{g2}-{g3}-{g4}"

                        tested += 1
                        result = dll.validate_serial(name_b, serial.encode())
                        if result == 1:
                            print(f"VALID SERIAL: {serial}")
                            print(f"(tested {tested} candidates against DLL)")
                            sys.exit(0)

                        if tested % 2000 == 0:
                            print(f"  tested {tested}... (d0={d0})")

print(f"No valid serial found after {tested} total DLL calls")
