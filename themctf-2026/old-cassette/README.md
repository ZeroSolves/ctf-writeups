# Old Cassette

**themCTF 2026** | Reverse Engineering | 100 pts

`main.bin` is 3.2 KB of raw data with no recognizable file header — but its first four bytes,
`00 E0 12 80`, decode perfectly as two **CHIP-8** opcodes (`CLS`, then `JP 0x280`). CHIP-8 is one
of the oldest interpreted virtual machines around: a simple 1970s spec for running small games
on wildly different hobbyist computers, historically distributed on cassette tape — which makes
"Old Cassette" a fitting, period-correct hint. The catch is a delay loop paced to take on the
order of a billion iterations per character; reversing that loop instead of just running it is
the intended path.

## It's a CHIP-8 ROM

Loading the file at `0x200` (CHIP-8's standard load address) and single-stepping it in a small
interpreter renders a tiny 64x32 screen: the string `THEM?!` and three cassette-tape icons across
the top, then a second line that **types the flag out one character at a time**, with one glyph
appearing per draw call.

A straightforward interpreter (`chip8.py` in this repo) gets us this far — enough to confirm the
format and watch the first handful of characters appear correctly.

## The delay wall

Just emulating the ROM stalls out at `THEM?!CTF{0L` and never gets any further in any reasonable
amount of time. Every character is gated behind a subroutine call, `CALL 0x282`, which spins down
a counter held across four registers before letting the draw code run:

```
N = V9 + 256*VC + 256^2*VD + 256^3*VE      -- calls into subroutine 0x2c0
```

The early characters use a small `N`. The later ones push it up into the billions. That's not
just slow for a homemade interpreter — it's an absurd amount of work for a real CHIP-8 chip too,
which is the tell that this loop was never meant to be *run*. It was meant to be *reversed*.

## Cracking the keystream instead of running it

So instead of counting down `N` times, we looked at what the loop actually computes. Subroutine
`0x2c0` turns out to be a **pure function of just one register pair, `(VA, VB)`** — nothing else
about the program's state feeds into it:

- it reads one static byte from `0x800 + VB`,
- XORs in one of four constants, chosen by the top two bits of `VB`,
- adds that into `VB` (carrying into `VA`),
- runs a short, 5-round linked rotate across `(VA, VB)`,
- XORs the rotated pair back in, and writes the result only to `0x58B`/`0x58C`.

It never touches anything else. So the entire "delay" is just `(VA, VB)` being pushed through
this one map, `N` times, starting from `VA=0xA7, VB=0xC3`. Each flag character then comes out as:

```
V9 = data[off] XOR VA XOR VB
```

Here's the trick that breaks the wall open: `(VA, VB)` is a pair of single bytes, so it only has
256 x 256 = 65536 possible values it can ever take. By the **pigeonhole principle** — cram enough
pigeons into fewer holes and two of them have to share one — the sequence of states *must* start
repeating well before `N` reaches a billion. That's a classic **cycle-detection** problem: walk
the sequence once, notice where a state repeats, and you've found a short "tail" followed by a
short repeating "period." Once you know those two numbers, you can jump straight to state `N` for
any `N`, no matter how astronomically large, by computing `N mod period` instead of actually
iterating:

```python
def fast_forward(VA0, VB0, N):
    seen, seq = {}, []
    state, i = (VA0, VB0), 0
    while state not in seen and i <= N:
        seen[state] = i
        seq.append(state)
        if i == N:
            return state
        state = map_step(*state)
        i += 1
    tail = seen[state]
    period = i - tail
    return seq[tail + (N - tail) % period]
```

Running this against the real ROM data, the keystream starting at `VA=0xA7, VB=0xC3` settles into
a 329-step tail followed by a 34-step repeating cycle — meaning even the biggest per-character
delay resolves in a few hundred steps instead of a billion. We double-checked `fast_forward()`
against literal repetition of `map_step()` for every `N` we could afford to brute-force directly,
and they matched exactly, confirming the shortcut is sound rather than just plausible.

With the delay collapsed, the emulator runs to completion instantly and prints every draw block —
the whole flag, character by character, followed by the closing `}`.

## Flag

```
THEM?!CTF{0LD_T4P3_N3V3R_D1E5K7}
```

Leetspeak for "OLD TAPE NEVER DIES", plus **K7** — French slang for cassette ("ka-sept").

## Files

- [`chip8.py`](chip8.py) — the base CHIP-8 interpreter used to identify the format and render the
  screen.
- [`crack_delay.py`](crack_delay.py) — the `0x2c0` keystream map and the cycle-detection
  fast-forward, verified against brute force on the real ROM data (place `main.bin` alongside it
  to run).
