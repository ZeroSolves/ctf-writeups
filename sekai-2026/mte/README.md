# MTE

**pwn · Expert (4⟡) · 9 solves** — *a deep post-mortem. We reverse-engineered this challenge end
to end and proved out the hard parts; we ran out of time to land the final dynamic step. This
writeup explains the full intended attack in plain terms, then shows how far our analysis got.*

This was one of the hardest challenges in the event: an **aarch64 Linux kernel privilege-escalation**
built from several bugs that only work when chained together. The goal is easy to state — become root
and read `/root/flag.txt` — but everything between you and that file is deliberately locked down, and
there's no source code: you reverse three programs and a kernel module cold.

## The setup

Inside the VM, four programs talk in a chain, each running as a different, sandboxed user:

```
your solver (user "shell")  →  a broker (user "client")  →  a server (user "server")  →  a kernel driver
```

The author's trick for making it hard:

- Your code runs as the **least-privileged** user.
- The interesting kernel driver, `/dev/mte_driver`, can only be *opened* by the "server" user — you
  aren't allowed to touch it directly.
- **But** once a program already *has* an open handle to that driver, the driver never re-checks who is
  using it. So the whole game becomes one question: **how do you get the server to hand you its open
  handle?**

The driver itself is an "oracle": it signs values using the CPU's Pointer Authentication (PAC) feature
and leaks Memory-Tagging (MTE) tags. A patch shipped with the challenge deliberately *weakens* PAC so it
can be attacked — a loud hint that **cryptography is part of the solution.**

## How the intended exploit works

From the authors' released solver, the full chain is:

1. **Get the driver handle.** By driving the broker through a specific sequence of messages, you make the
   server *pass its open driver handle to you* over Android's `binder` IPC. A small helper process and
   careful timing let your low-privileged code end up holding that handle.
2. **Solve the crypto to unlock the bug.** The driver refuses to allocate its internal object until you
   pass *two* challenges: an easy one (echo back some leaked memory tags) and a hard one (recover the
   weakened PAC signature). **This is the elegant heart of the challenge — the cryptography is literally
   the key that unlocks the memory-corruption bug.**
3. **Trigger the memory bug.** With the driver unlocked, you hammer its *allocate / free / reset*
   operations from several threads at once. A timing race between them produces a use-after-free on the
   kernel heap.
4. **Turn the bug into control.** You reclaim the freed kernel object with an object you control (a
   classic "cross-cache" heap spray using pipe buffers), which gives you the ability to read and write
   kernel memory.
5. **Become root.** You overwrite a well-known kernel setting called `modprobe_path`, so that the next
   time the kernel auto-runs a helper it runs *your* script as root — which copies the flag out.

Exactly as the challenge description promised — *"Miku found all these bugs, you should put them
together"* — a leaked handle **+** a crypto gate **+** a heap race **+** a spray → root.

## What we proved

Working from the binaries alone, we mapped the whole system and confirmed the hard, non-obvious pieces:

- **The handle leak** — we found precisely where and how the server passes its driver handle out. The
  identifier it uses is assembled at runtime, so it's invisible to a naive byte-search of the binary (a
  genuine trap) — and we recovered the exact message sequence that triggers the leak.
- **The crypto oracles** — we identified the PAC/MTE oracle and the deliberately weakened signature that
  makes it attackable ("the crypto"), and we confirmed it gates the memory bug.
- **The corruption surface** — we located the driver's allocate/free/reset object as the
  memory-corruption candidate, and identified the heap-spray / cross-cache route (pipe buffers) as the
  way to exploit it.

None of this was guesswork: every claim was checked against the disassembly or tested dynamically, and we
discarded a string of plausible-but-wrong hypotheses along the way.

## Where our runway ended

Two threads were still open when the clock ran out — and they were the *last-mile* steps, not the analysis:

- **Proving the race dynamically.** We had the driver's allocate/free/reset code pinned as the corruption
  candidate. The exploitable flaw is a *timing race* between concurrent operations — and confirming a race
  is not something you read out of a disassembly. It needs a multi-threaded test harness and a lot of
  timing sweeps (the authors' own solver is full of timing knobs for exactly this reason). That dynamic
  proof is where we simply didn't have the hours to dig in.
- **The handle-positioning choreography.** The other open thread was the exact dance — a helper process,
  freezing the server, grooming file descriptors — that lands the leaked handle in low-privileged hands.

## The takeaway we're keeping

The habit that served us best was a strict **verify-before-you-build rule**: treat every hypothesis as a
guess until you've resolved the *actual* bytes. It paid off directly — at one point we suspected a
specific double-free inside the driver, and the idea dissolved the moment we checked the real lock
addresses instead of trusting a quick read of the disassembly. On a challenge only nine teams solved, when
everything you try keeps refuting, the missing piece is usually a *premise* you haven't re-questioned yet
— not a detail you overlooked.
