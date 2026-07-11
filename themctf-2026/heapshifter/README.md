# Heapshifter

**themCTF 2026** | Pwn | 100 pts

A menu-driven heap note manager: allocate a note, free a note, edit a note, peek at a note. Three things make it interesting — every allocation is forced to be a "large" chunk, `free()` never clears its own pointer afterward, and the edit routine XOR-scrambles whatever you write before it lands in memory. Chain those together and you get a **largebin attack** that hijacks a glibc-internal file-list pointer, followed by a **House of Apple 2** file-stream forgery (FSOP) to pop a shell — with a one-byte-short write bug supplying the missing piece that makes the whole thing steerable.

## Binary

- PIE, Full RELRO, NX, Canary, stripped — the usual modern hardening set. In plain terms: the binary's load address is randomized (PIE), the table of function pointers glibc uses internally is read-only (Full RELRO, so you can't just overwrite it), the stack/heap can't be executed directly (NX), and a random guard value in front of the return address catches simple buffer overflows (Canary). None of the classic quick wins apply here — the bug has to go through the heap allocator itself.
- glibc 2.35 (Ubuntu 22.04)
- 16 slots (`ptrs[16]` / `sizes[16]` in `.bss`), and every allocation size is restricted to `[0x410, 0x4d0]` bytes. glibc buckets freed memory by size into "bins" for fast reuse — small chunks go to fast/tcache bins, and this size range is deliberately chosen so every chunk lands in the **large bin** instead, where the extra bookkeeping pointers (`fd_nextsize`/`bk_nextsize`) that make the largebin attack possible actually exist.
- Menu: `shift in` (alloc), `drop` (free), `re-shift` (edit), `peek` (view/raw read), `leave` (`exit(0)`)

The challenge's own hint pointed straight at the plan: *"The heap remembers what you shift into it. Allocate big, free freely, and remember: nothing you write is stored the way you typed it."*

## How we approached it

With no classic fastbin/tcache path available (the size restriction rules those out), the natural question for a heap challenge like this becomes "what's the after-free bug?" `drop` calls `free()` on a slot but never resets the pointer, so freed slots keep answering to `peek`/`re-shift` as if they were still live — a use-after-free (UAF: touching memory through a pointer after it's already been given back to the allocator). That one oversight is enough to read and corrupt glibc's own bin bookkeeping, which is the seed for everything downstream. From there, the size restriction plus a UAF is the classic setup for a largebin attack, so the rest of the exploit is really "make the largebin write land somewhere useful, then use that write to forge a fake file object."

## The Bugs

**1. Use-after-free via a missing pointer clear.** `drop` calls `free(ptrs[idx])` but never zeroes `ptrs[idx]` or `sizes[idx]` afterward. The allocator's own bookkeeping — the `fd`/`bk` pointers it uses to link freed chunks together — sits right there in the freed memory, readable and writable through `peek`/`re-shift` for as long as we like, because the slot still looks "occupied" (the alloc handler refuses to reuse `idx` while `ptrs[idx] != NULL`). We get arbitrary read/write into freed chunks, including their metadata, without ever tripping the double-free checks glibc normally uses to catch this class of bug.

**2. A one-byte-short overflow, fixed by asking for the right size.** `re-shift` writes exactly `sizes[idx]` bytes into `ptrs[idx]` — no more. But a chunk's actual usable space is a little larger than what you asked for: glibc rounds allocation sizes up, and the last few bytes of "usable" space actually overlap the *next* chunk's `prev_size` field (fair game to write into whenever that neighboring chunk is still in use — it's only meaningful once the neighbor is free). Ask for the size the challenge nudges you toward and the edit writes exactly up to the boundary, never past it. Ask for eight bytes more instead, and the extra reach lands squarely on the neighbor's `prev_size` field — enough to plant a value we choose into an adjacent chunk's header.

XOR encoding (an 8-byte key, applied byte-by-byte with `data[i] ^= key[i & 7]`) sits on every edit, but it's cosmetic rather than a real obstacle — we just XOR our desired bytes with the same key before sending them, and they land exactly as intended.

## Exploit

### 1. Leak libc via the UAF

Allocate a chunk, free it (which sends it to the "unsorted bin," a holding area for recently-freed chunks before they get sorted into their proper bin), then `peek` the freed-but-still-referenced slot. The first 8 bytes are the unsorted bin's `fd` pointer, which points into libc's internal arena — giving us a libc address for free.

```python
hs.alloc(0, 0x418)
hs.alloc(1, 0x410)     # guard so the freed chunk doesn't merge into top
hs.free(0)
libc = u64(hs.peek(0, 8)) - UNSORTED_BIN_OFFSET
```

### 2. Leak a heap address and set up a largebin attack

Allocate a bigger chunk (`P1`), free it, then force glibc to sort the unsorted bin into the large bin by requesting a size that doesn't match it. Since `P1` is alone in its large bin, its extra bookkeeping pointers (`fd_nextsize`/`bk_nextsize` — pointers large-bin chunks use to stay sorted by size) point back to itself. Reading those through the same UAF gives us `P1`'s own address on the heap, and from there the addresses of everything else we've allocated, since the layout is deterministic once we control every allocation.

Here's the trick that makes a largebin attack work: when glibc inserts a chunk into the sorted large-bin list, and that chunk's `fd_nextsize` happens to equal its `bk_nextsize`, glibc writes the chunk's own address into `victim->bk_nextsize->fd_nextsize` as part of relinking it (plus a symmetric write the other direction). If we've already overwritten `P1->bk_nextsize` to point at `_IO_list_all - 0x20` — a glibc global that normally points at the list of every open file stream — triggering that same insertion logic performs `*(_IO_list_all) = <heap address>` on our behalf. We just turned a heap bug into an arbitrary write, aimed at whatever pointer's value we want to control.

```python
target = io_list_all - 0x20
payload_p1 = p64(p1_fd) + p64(p1_bk) + p64(p1_fdn) + p64(target)
hs.edit_want(P1_slot, payload_p1, 0x420)   # corrupt bk_nextsize only
```

### 3. Overflow the victim's prev_size

Allocate a chunk directly before the one we're targeting (`P2`), and use the one-byte-short trick from Bug 2 to write a controlled value into the last 8 bytes of that chunk's usable space — which is `P2`'s `prev_size` field. That field is about to matter a lot: once `_IO_list_all` points at `P2`, glibc will treat `P2`'s own header as a `FILE` structure, and `prev_size` becomes the field glibc reads as `_flags`. We plant the bytes for the string `"  sh"` there — leading spaces are harmless to a shell, so `system("  sh")` behaves exactly like `system("sh")`.

```python
dprev_want = b'\x00' * 0x410 + b'  sh\x00\x00\x00\x00'
hs.edit_want(Dprev_slot, dprev_want, 0x418)
```

### 4. Trigger the largebin sort and land _IO_list_all on P2

Free `P2` into the unsorted bin, then force a sort with an unrelated allocation size. The largebin attack primed in step 2 fires now, and `_IO_list_all` ends up pointing straight at `P2`'s chunk header.

### 5. Build the fake FILE — House of Apple 2

Once `_IO_list_all` points at our chunk, we're set up for FSOP (File Stream Oriented Programming — a family of techniques that abuse the function-pointer table glibc attaches to every open file so that a routine operation ends up calling attacker-chosen code instead). When the program exits, glibc's cleanup routine walks the list of every open file and, for each one that looks like it has unflushed data, calls that file's `overflow` function through its vtable (a table of function pointers glibc uses for dispatch, similar to virtual methods in C++). glibc checks that the main vtable points somewhere inside its own known, legitimate table — so we point it at a real one, `_IO_wfile_jumps`, which passes the check cleanly.

The trick that makes House of Apple 2 work is that `_IO_wfile_jumps`'s own `overflow` function eventually reads a *second* function pointer — the `__doallocate` slot — from the file's wide-character companion structure (`_wide_data`), and that inner pointer is never checked at all. So the plan becomes: keep the outer vtable completely legitimate (so the check passes), and hide the actual redirect one level deeper where nothing is watching.

```python
put8(0x20, 0)                    # _IO_write_base = 0
put8(0x28, 1)                    # _IO_write_ptr  = 1   (base < ptr -> flush needed)
put8(0x88, lock_addr)            # _lock -> zeroed, writable memory
put8(0xa0, wide_data_addr)       # _wide_data -> fake wide_data
put4(0xc0, 0)                    # _mode <= 0
put8(0xd8, wfile_jumps)          # vtable = real _IO_wfile_jumps

buf[wd+0x20:wd+0x28] = p64(1)                     # wide _IO_write_ptr > base
buf[wd+0x30:wd+0x38] = p64(0)                     # wide _IO_buf_base = 0 -> forces __doallocate
buf[wd+0xe0:wd+0xe8] = p64(wide_vtable_addr)      # _wide_vtable -> fake vtable
buf[wv+0x68:wv+0x70]  = p64(system_addr)          # __doallocate slot = system
```

That last function pointer gets called as `system(fp)`, where `fp` is the FILE pointer itself — which is to say, the chunk header we built. And the very first field of that header is `prev_size`, the exact field step 3 overwrote with `"  sh"`. So the call resolves to `system("  sh")` — a shell.

### 6. Trigger

```python
hs.leave()          # sends menu option 5 -> exit(0) -> _IO_flush_all -> our chain
```

The full chain — the largebin write to `_IO_list_all`, the `prev_size` overflow that supplies the command string, and the fake-FILE/fake-wide_data/fake-vtable build — is in [`solve.py`](solve.py), with helpers in [`drv.py`](drv.py).

## Lessons

- **A `malloc(size)` request's usable space extends a bit past `size`.** If a challenge only lets you write exactly the number of bytes you asked for, try asking for eight bytes more than the "obvious" size — that's often enough to reach one field into the neighboring chunk.
- **A UAF without pointer-nulling means read/write, not reallocation.** The slot still looks occupied to the allocator, so plan around leaking and corrupting through it, not reusing it.
- **House of Apple 2 in one sentence:** the main vtable is checked, the wide-data vtable one level deeper is not — so keep the outer one legitimate and hide the redirect where the check doesn't look.
- **In FSOP, the FILE pointer passed to the hijacked function is the chunk header itself**, so its first field (`prev_size`) is fair game for the *previous* chunk's overflow to control — and a shell doesn't care about leading whitespace in its argument.

## Flag

```
THEM?!CTF{1_l0v3_4bus1ng_m0st_w31rd3st_pwn_t3chn1qu3s_3v3r}
```
