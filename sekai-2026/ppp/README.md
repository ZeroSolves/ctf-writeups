# ppp

**SekaiCTF 2026** | Pwn | Easy

A pwn challenge built around real `libimobiledevice` code — the library iPhones use to talk to computers over USB. We connect over netcat and play the *device* side of that conversation, sending crafted responses back to a client binary that trusts whatever "device" it's talking to. That misplaced trust turns into a heap overflow, and the overflow turns into a full shell: we corrupt a heap pointer until it points at the function glibc's `free()` calls when it frees memory, then swap in `system()` so the next free runs a shell for us instead.

## Overview

```
nc ppp.chals.sekai.team 1337
        │
        ▼
  afc_list (No PIE, glibc 2.31, ASLR off)
        │  uses libimobiledevice to speak AFC
        ▼
  we act as the "device" and craft AFC responses
```

The binary is a thin **AFC** (Apple File Conduit — the protocol iOS devices use for basic file operations like `ls`/`read`/`write`) client: it sends requests (`ls`, `info`, `read`, `write`, `mkdir`, `rm`, `devinfo`, `help`, `quit`) over the connection (stdin/stdout, wired straight to the socket by netcat) and expects us — the remote "device" — to answer with valid AFC packets. Because we control every byte of the response, we control every argument to the parsing code inside `libimobiledevice`.

Binary protections: no PIE (the binary always loads at the same address), Partial RELRO, a stack canary, and NX — the usual defenses against stack-smashing, though our bug lives on the heap so most of these never come into play. ASLR (address-space layout randomization) is disabled too, via nsjail's `persona_addr_no_randomize`, so once we know the libc base, heap grooming behaves identically on every run.

AFC packets use a fixed 40-byte header:

```
magic[8]="CFA6LPAA" | entire_length(u64) | this_length(u64) | packet_num(u64) | operation(u64)
```

## The Bug

`afc_receive_data` in `libimobiledevice`'s `afc.c` never checks that `this_length <= entire_length` — two numbers that describe the same packet, but are trusted independently:

```c
entire_len = (uint32_t)header.entire_length - sizeof(AFCPacket);  // malloc size
this_len   = (uint32_t)header.this_length   - sizeof(AFCPacket);  // read size
buf = malloc(entire_len);
service_receive(client->parent, buf, this_len, &recv_len);  // OVERFLOW if this_len > entire_len
```

`entire_length` decides how big the buffer is; `this_length` decides how much gets read into it. Nothing checks that the two agree. Set `entire_length` small (so `malloc` grabs a small chunk from glibc's **tcache** — a per-size freelist of recently-freed heap chunks, kept for fast reuse) and `this_length` large, and `service_receive` happily writes past the end of the buffer — a fully attacker-controlled heap overflow, with both the chunk size and the overflow bytes under our control.

(There's also a secondary stack overflow in the client's own `read_line` — a fixed-size buffer with no bound on the write index — but it wasn't needed once the heap primitive worked.)

## How We Got There

The protocol design points at the bug on its own: every length field the client trusts came straight from *our* response. So the approach was mechanical — read through `afc.c`, find every place a number from the wire sizes an allocation or a read, and check whether the two get cross-validated. `afc_receive_data` was the one spot that didn't. From there it becomes a fairly standard heap-exploitation problem: get some chunks into a predictable freelist, then overflow one of them just enough to corrupt its neighbor's bookkeeping.

## Exploit

The plan is a classic move called **tcache poisoning**: get some same-size chunks into the tcache freelist, then overflow one of them precisely enough to overwrite the *next* chunk's saved freelist pointer. Once that pointer points wherever we want, the next allocation from that bin hands back memory at that address — including places `malloc` was never meant to reach.

**Groom.** Send an `ls /` request and answer it with a one-string AFC response. Internally this produces a few same-size chunks — a response buffer, an internal string-list array, and the one string — which all get freed back into the same tcache bin once the client finishes printing. Priming with exactly **one** string (not two) keeps the freelist in the state we need; two strings changes the size of the string-list chunk and throws off the whole chain.

**Overflow.** Send a second `ls /`, but this time set `entire_length` so the allocation lands back in that same tcache bin, while `this_length` requests a much larger read. The overflow payload is laid out so that after it lands:

```
bytes  0- 7: "/bin/sh\x00"        # will become strdup'd string #1
bytes  8-13: system_addr[:6]      # low 6 bytes of &system (non-null)
bytes 14-15: \x00\x00             # terminator + padding
bytes 16-23: p64(0)               # fake prev_size of the next chunk
bytes 24-31: p64(0x21)            # fake size — MUST be a clean 0x21 (see gotcha below)
bytes 32-39: p64(__free_hook)     # corrupted fd of the next freed chunk
```

This corrupts the *next* chunk in the chain so its freelist pointer becomes `__free_hook` — a glibc function pointer that, when set, `free()` calls instead of actually freeing the memory.

**Let libimobiledevice do the writing for us.** The parser doesn't know the buffer only "should" have held a few bytes — it happily walks every byte it actually read looking for NUL-separated strings, and calls `make_strings_list()` to build an array of them via repeated `strdup`:

- `strdup("/bin/sh")` pops the next tcache entry (a normal, uncorrupted chunk) and writes `"/bin/sh"` into it.
- `strdup(system_addr_bytes)` pops the *next* entry — which is now `__free_hook`, thanks to our fd corruption — and writes the address of `system()` directly into `__free_hook`.
- The remaining strdup calls fall through to the top chunk once tcache is drained; harmless.

**Trigger.** When the client later frees the buffer, `free()` checks `__free_hook`, sees it's non-NULL, and calls it: `__free_hook(buf)` → `system(buf)`. Since `buf` starts with `"/bin/sh\x00"`, this is literally `system("/bin/sh")` → shell.

### Gotchas that cost real time

- **Chunk size fields are checked strictly.** An early attempt used a sloppy filler pattern for the fake chunk size, hoping the low byte would be "close enough." glibc's `free()` validates that field precisely and aborts with `"invalid size"` on anything but a clean, well-formed size — there's no fuzzy matching. The all-null upper bytes of a valid size also happen to terminate any extra strings `make_strings_list` would otherwise pick up, which turned out to be required, not just convenient.
- **libc base can drift between container rebuilds.** Even with ASLR fully disabled, the libc base address shifted between one container rebuild and the next. A base hardcoded from an earlier run silently broke every downstream offset. Fixing this meant reading the live process's memory map at runtime instead of trusting a cached constant.
- **Overpriming the tcache breaks the chain.** Sending two strings instead of one in the groom step changes the size of the internal string-list chunk, shifting everything downstream and crashing inside glibc's free path — the classic symptom of a chunk count that no longer matches the freelist you expect.

## Flag

```
SEKAI{du_bist_gut_genuggggggggggggg}
```

## Files

Full solver: [`exploit.py`](exploit.py)
