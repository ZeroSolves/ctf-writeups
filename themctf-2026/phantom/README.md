# Phantom

**themCTF 2026** | Pwn | 856 pts

A statically-linked, no-PIE binary that hands you a text box and lets you type "bytecode." That
bytecode runs on a tiny custom virtual machine (VM) — a little interpreter, built into the challenge
binary, that reads your bytes as instructions and executes them one at a time. Two of those
instructions trust a value they should never trust, and that single oversight is enough to walk out
of the VM's sandbox and onto the real call stack.

## Overview

Connecting gives you a `phantom>` prompt that accepts hex-encoded bytecode. The binary decodes it and
feeds it to a small stack machine with instructions like `PUSH`, `POP`, `PUSHR` (push a register),
and — the interesting pair — `PEEK` and `POKE`, which read and write a memory cell.

A bytecode VM like this exists specifically so the "script" you submit can't touch memory directly —
it's supposed to only see its own little sandboxed world (a fixed-size buffer of registers and a
stack). If `PEEK`/`POKE` compute their target address safely, that sandbox holds. If they don't, the
"safe" scripting language becomes a for-loop that reads and writes the host process's real memory.

## The Bug

`PEEK`/`POKE` take a register as an operand and use that register's *current value*, unchecked, as an
index into the VM's memory:

```
index = (reg_value + 0x112) * 8      # offset from the VM's base structure
```

There is no bounds check on `reg_value`. Since a register in this VM is just a 64-bit integer you
control via `PUSH`/`PUSHR`, you can point `index` anywhere you like — including well past the end of
the VM's own buffer. In practice that lands you on the interpreter function's own stack frame,
because the VM's state lives on the stack of the C function that's running it. Two offsets turned out
to matter:

- `VM_base + 0x4e * 8` — the **saved base pointer** (saved RBP) of the calling frame
- `VM_base + 0x4f * 8` — the **saved return address**

Being able to read and write both of those with an unbounded index is a textbook **stack pivot**
setup: overwrite the saved base pointer with an address you control, overwrite the return address
with a `leave; ret` gadget, and when the current function returns, `leave` sets the stack pointer from
your forged base pointer — pivoting execution onto memory you fully own.

## Exploit

The binary is statically linked with no PIE and no canary, so every gadget address is a fixed
constant and there's no leak needed — just build the chain and fire.

**1. Stage a ROP chain on the VM's own stack.** The VM gives you `PUSH`, so we just push the whole
ROP chain as VM stack values before touching anything else. Since the VM's stack lives at a fixed
offset from its base (`VM_base + 0x890`), we know exactly where these values will sit in memory once
we're done.

**2. Find the pivot target from a leaked pointer.** The VM lets us `PEEK` the saved-RBP slot, which
gives us the *value* of the caller's saved base pointer — a real stack address, just not the one we
want. The VM's own stack (where our ROP chain lives) sits at a fixed, constant distance from that
leaked value:

```python
stack0_addr = saved_rbp_value - 0x1a90
```

That constant offset is the whole trick: leak one stack pointer, subtract a fixed distance, and you
know exactly where your fake frame needs to point.

**3. Overwrite saved RBP and the return address via `POKE`.** Point saved RBP at our computed VM-stack
address, and overwrite the return address slot with a `leave; ret` gadget. When the interpreter's
function returns, `leave` does `mov rsp, rbp; pop rbp`, so RSP snaps onto our VM stack, and `ret` pops
the first entry of our ROP chain straight into RIP.

**4. Chain a classic `read` + `execve("/bin/sh")`.** With no libc leak needed and gadgets fixed at
constant addresses (no PIE), the chain is plain:

```python
rop = [
    POP_RDI, 0,
    POP_RSI, BSS,
    POP_RDX_RBX, 8, 0,
    POP_RAX, 0,
    SYSCALL_POP_RBX_RET, 0,      # read(0, BSS, 8)  -> reads "/bin/sh\0" into .bss
    POP_RDI, BSS,
    POP_RSI, 0,
    POP_RDX_RBX, 0, 0,
    POP_RAX, 59,
    SYSCALL_POP_RBX_RET, 0,      # execve(BSS, NULL, NULL)
]
```

One detail worth calling out: the syscall gadget is `syscall; pop rbx; ret`, not a bare `syscall`.
A chained ROP chain needs the instruction right after `syscall` to also be something that lets control
flow keep moving forward into the next gadget, so the extra `pop rbx` (which just eats a dummy value)
is what makes the chain composable instead of a one-shot.

After sending the bytecode, the server executes it, pivots, and the ROP chain does a blocking `read`
— so the last step is simply sending `/bin/sh\x00` down the same connection, which lands in `.bss` and
gets `execve`'d straight into a shell.

Full solver: [`exploit.py`](exploit.py).

## Flag

```
THEM?!CTF{ph4nt0m_byt3c0d3_vm_3sc4p3_m4st3r}
```
