"""
Old Cassette (themCTF 2026, rev) - delay-loop cracker.

main.bin is a CHIP-8 ROM. Each on-screen flag character is paced by
`CALL 0x282`, a base-256 nested counter (V9 + 256*VC + 256^2*VD + 256^3*VE
calls into subroutine 0x2c0) before it's drawn. Later characters need on
the order of 10^9 calls -- infeasible to run cycle-by-cycle.

0x2c0 is a *pure* function of the register pair (VA, VB): it reads one byte
of static data from 0x800+VB, folds in a branch constant selected by the top
two bits of VB, adds it into VB (carry into VA), does a 5-round linked
rotate across (VA, VB), XORs the rotated pair back in, and writes the result
to 0x58B/0x58C. It never touches anything else. That means the whole delay
loop is just "apply this map to (VA, VB), N times" -- and since (VA, VB)
only has 256*256 possible states, it MUST enter a cycle well before N gets
anywhere near 10^9. Detect the cycle once, then fast-forward with N mod
period instead of looping N times.

This script reproduces that fast-forward and proves it against brute force.
"""

rom = open("main.bin", "rb").read()
mem = bytearray(0x1000)
mem[0x200:0x200 + len(rom)] = rom

DATA = mem[0x800:0x900]                      # static table read by 0x2c0
XOR_CONST = {0x00: 0xA9, 0x40: 0x5C, 0x80: 0xD3, 0xC0: 0x76}  # branch on VB&0xC0


def map_step(VA, VB):
    """One call to subroutine 0x2c0: (VA, VB) -> (VA', VB')."""
    V2, V3 = VA, VB                          # snapshot before VA/VB are touched

    V0 = DATA[VB] ^ VB ^ XOR_CONST[VB & 0xC0]
    s = VB + V0
    carry = 1 if s > 0xFF else 0
    VB2 = s & 0xFF
    VA2 = (VA + carry) & 0xFF

    for _ in range(5):                       # 5-round linked rotate on (V2, V3)
        s3 = V3 + V3
        c3 = 1 if s3 > 0xFF else 0
        s2 = V2 + V2
        c2 = 1 if s2 > 0xFF else 0
        V2 = (s2 & 0xFF) | c3
        V3 = (s3 & 0xFF) | c2

    return VA2 ^ V2, VB2 ^ V3


def fast_forward(VA0, VB0, N):
    """Apply map_step N times to (VA0, VB0) via cycle detection, in O(period)."""
    seen, seq = {}, []
    state, i = (VA0, VB0), 0
    while state not in seen and i <= N:
        seen[state] = i
        seq.append(state)
        if i == N:
            return state
        state = map_step(*state)
        i += 1
    tail = seen[state]                       # steps before entering the cycle
    period = i - tail
    idx = tail + (N - tail) % period
    return seq[idx]


if __name__ == "__main__":
    VA0, VB0 = 0xA7, 0xC3                     # initial keystream state (set at 0x904/0x906)

    # find the cycle once, for real
    seen, state, i = {}, (VA0, VB0), 0
    while state not in seen:
        seen[state] = i
        state = map_step(*state)
        i += 1
    tail, period = seen[state], i - seen[state]
    print(f"tail={tail} steps, period={period} steps "
          f"(so any N, even ~10^9, fast-forwards in O({i}) steps)")

    # prove fast_forward matches literal repetition for every N we can afford to brute force
    state = (VA0, VB0)
    for n in range(0, 20000):
        assert fast_forward(VA0, VB0, n) == state, n
        state = map_step(*state)
    print("fast_forward verified against brute force for N in [0, 20000)")

    # a delay billions of calls deep resolves instantly
    print("state after 1_000_000_000 calls:", fast_forward(VA0, VB0, 1_000_000_000))
