#!/usr/bin/env python3
"""
Keygen for L1c3nC3cH3cK (Snyk FTF 2026 Rev Challenge)
Generates valid serial keys for any name input.

Usage: python3 l1c3nc3_keygen.py [name]
"""
import sys

def compute_gr_hash(name):
    """Compute the Golden Ratio hash used for serial group 3"""
    h = 0
    for i, c in enumerate(name.encode()):
        s = ((i % 5) * 7) & 0x1F
        l = (c << s) & 0xFFFFFFFF
        r = (c >> (32 - s)) & 0xFFFFFFFF if s else 0
        h = ((h ^ (l | r)) * 0x9E3779B1) & 0xFFFFFFFF
    return h

def b36e(v):
    """Encode value 0-35 to base-36 character"""
    return chr(v + 0x30) if 0 <= v <= 9 else chr(v + 0x37) if 10 <= v <= 35 else '?'

def b36d(c):
    """Decode base-36 character to value 0-35"""
    c = c.upper()
    if '0' <= c <= '9': return ord(c) - 0x30
    if 'A' <= c <= 'Z': return ord(c) - 0x37
    return -1

def keygen(name):
    """Generate a valid serial for the given name.
    
    Returns serial string or None if no valid serial found.
    """
    gr = compute_gr_hash(name)
    gw = (gr >> 16) & 0xFFFF
    g3v = gw ^ 0x3C3C
    g3 = f"{g3v:04X}"
    
    # Group 3 must be valid hexadecimal
    try:
        int(g3, 16)
    except ValueError:
        return None
    
    c = [b36d(x) for x in g3]  # g3 base-36 digits
    nl = len(name)              # name length
    ts = (gw * 7) & 0xFFFFF    # target sum for constraint H2
    tc6 = sum(c) % 43           # target for constraint H6
    
    # Iterate over possible values, satisfying constraints
    for d0 in range(36):
        b3 = (d0 ^ nl) % 36                              # H4
        adj = d0 if d0 <= 9 else (d0 ^ 7) % 31           # H7 adjustment
        nsa = (adj - nl) % 31                              # needed sum(a) mod 31
        
        for a0 in range(36):
            d12 = (a0 ^ b3) & 0x3F                        # H9
            if d12 > 70: continue
            
            for a2 in range(36):
                b0 = (c[1] + a2) % 36                      # H3
                
                for a1 in range(36):
                    a3b = (nsa - a0 - a1 - a2) % 31       # H7: sum(a) % 31
                    
                    for a3 in (a3b, a3b + 31):
                        if not (0 <= a3 <= 35): continue
                        
                        sg1 = a0 * 46656 + a1 * 1296 + a2 * 36 + a3
                        bfd3 = ((ts - sg1) & 0xFFFFF) - d0 * 46656 - d12 * 36
                        
                        for d1 in range(max(0, d12 - 35), min(36, d12 + 1)):
                            d2 = d12 - d1
                            if not (0 <= d2 <= 35): continue
                            
                            d3 = (bfd3 - d1 * 1260) & 0xFFFFF
                            if d3 > 35: continue
                            
                            # Verify H2
                            sg4 = d0 * 46656 + d1 * 1296 + d2 * 36 + d3
                            if (sg1 + sg4) & 0xFFFFF != ts: continue
                            
                            # H5: b2
                            b2n = (d12 - a0) & 0x3F
                            if b2n > 35: continue
                            b2 = b2n
                            
                            # H6: solve for b1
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
                            
                            # Build serial
                            g1 = ''.join(b36e(v) for v in [a0, a1, a2, a3])
                            g2 = ''.join(b36e(v) for v in [b0, fb1, b2, b3])
                            g4 = ''.join(b36e(v) for v in [d0, d1, d2, d3])
                            return f"{g1}-{g2}-{g3}-{g4}"
    
    return None

if __name__ == "__main__":
    if len(sys.argv) > 1:
        name = sys.argv[1]
    else:
        name = input("Enter name: ")
    
    serial = keygen(name)
    if serial:
        print(f"Name:   {name}")
        print(f"Serial: {serial}")
    else:
        print(f"Could not generate serial for name '{name}'")
        print("(Group 3 might contain non-hex chars for this name)")
