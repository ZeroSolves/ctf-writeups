# Gibberish

**themCTF 2026** | Misc | 1000 pts

The handout is a `.txt` file containing 9999 CJK (Chinese) characters, attached under the
filename `你好世界.txt` — Chinese for "Hello World". That combination is the tell: pairing
"Gibberish" with a "Hello World" filename is exactly how you'd introduce someone to an
**esolang** — a programming language deliberately designed to be unreadable and painful to
write. The esolang whose source code famously *looks like* random printable-ASCII noise is
**Malbolge**, a language built to be nearly impossible for a human to hand-write. The CJK
characters here are just ordinary Malbolge source, shifted up into a Unicode block so it
displays as Chinese instead of ASCII.

## Recon

Before trusting that guess, we checked whether the numbers actually lined up. Loading the file
and inspecting the raw codepoints shows something very structured for "gibberish":

- All 9999 characters fall in one contiguous range, **U+7C2A – U+7C87**.
- That range is exactly **94 codepoints wide** — which is the size of the printable ASCII
  alphabet (`0x21`..`0x7E`, i.e. `!` through `~`). That's precisely the character set Malbolge
  programs are written in.

A 94-wide contiguous block, in a file whose name hints at "Hello World", is a strong enough
signal to just try the obvious fix: shift every codepoint back down by a constant so it lands in
printable ASCII.

```python
src_char = chr((codepoint - 0x7C2A) + 33)
```

Every one of the 9999 characters decodes to something in `33..126` — fully valid printable
ASCII. That's essentially proof the guess was right: a random shift landing on exactly the right
94-wide window, with every symbol actually used, would be an absurd coincidence.

## Running it as Malbolge

Malbolge earns its reputation the hard way: it's **ternary** (base-3 arithmetic instead of
binary) under the hood, and the program **rewrites its own code as it runs**. Two things have to
be right to interpret it correctly:

- Each instruction is looked up through a **"crazy operation" table** — a ternary,
  digit-by-digit lookup — combined with a **rotation** of the memory cell against the
  instruction pointer.
- After an instruction executes, the cell it came from gets **re-encrypted in place** using a
  second translation table (`xlat2`). Skip that step and the interpreter silently diverges after
  the first instruction or two — it's the single easiest thing to get wrong.

We used the canonical `xlat1`/`xlat2` tables and the standard crazy-op table
`[[1,1,2],[0,0,2],[0,2,1]]`, and — since a from-scratch Malbolge interpreter is fiddly enough to
get subtly wrong — sanity-checked it against the classic Malbolge "Hello World!" program before
trusting it on the actual challenge input.

Feeding the decoded 9999-byte source into the interpreter, the program halts cleanly having made
no input operations, and emits 37 output bytes.

## The catch: the output isn't ASCII

The emitted bytes spell out `THEM?!CTF{...}` — the flag wrapper is right there — but the middle
is full of bytes that don't look like ordinary text. The trick: the flag content is UTF-8, not
plain ASCII, so each odd-looking byte is really just the *first byte* of a 2-byte UTF-8 sequence
(a `c2`/`c3` lead byte plus a continuation byte). Decode the raw output as **UTF-8** — instead of
assuming one byte equals one character — and the flag falls right out. It's a fittingly
"gibberish"-looking flag, and that's clearly intentional, in keeping with the challenge's theme.

```
raw hex: 5448454d3f214354467bc2b3c3bac2ba64c2bb3563c2ab66c2b1242dc2a7c2b955c3b5277d
```

## Solution

1. Read the CJK file, take each character's codepoint, subtract the base `0x7C2A`, add 33 — that
   lands back in printable ASCII and recovers the Malbolge source.
2. Run it through a Malbolge interpreter (crazy-op table + `xlat1`/`xlat2` cell mutation),
   validated first against the reference "Hello World!" program.
3. Decode the output bytes as **UTF-8**, not ASCII, to recover the real flag.

Full solver: `solve.py`.

## Flag

```
THEM?!CTF{³úºd»5c«f±$-§¹Uõ'}
```
