# themCTF 2026

Writeups from [themCTF 2026](https://ctf.themctf.com/). Team **ZeroSolves** — 81st place.

A curated selection of our solves plus one exhaustive-but-unsolved recon (**SecureGPT**). themCTF
used dynamic scoring and did not publish per-challenge difficulty tiers, so the tables below show
final point values instead (lower ≈ more solves ≈ easier; higher ≈ fewer solves ≈ harder).

## Web

| Challenge | Points | Technique |
|-----------|--------|-----------|
| [meh](meh/) | 831 | Astro `define:vars` XSS (case-sensitive `</SCRIPT>`) → proxy SSRF → Go `path.Clean` dispatch confusion → `/admin/flag` |
| [SecureGPT](securegpt/) | 984 | *(not solved)* JWT secret cracked → admin UI; second lock is an internal-network API gate — every external attack class ruled out (intended path needs the source) |
| [My Product](my-product/) | 100 | JWT signature verification disabled → forge `admin` → webhook integration exfil |

## Pwn

| Challenge | Points | Technique |
|-----------|--------|-----------|
| [Heapshifter](heapshifter/) | 100 | UAF + `prev_size` overflow → largebin attack on `_IO_list_all` → House of Apple 2 FSOP |
| [Phantom](phantom/) | 856 | Custom bytecode VM, unchecked `PEEK`/`POKE` index → OOB read/write on the interpreter's stack frame → stack pivot → ROP |

## Reverse Engineering

| Challenge | Points | Technique |
|-----------|--------|-----------|
| [Old Cassette](old-cassette/) | 100 | CHIP-8 ROM — write the emulator + crack the `0x2c0` keystream delay by cycle detection |

## Misc

| Challenge | Points | Technique |
|-----------|--------|-----------|
| [Gibberish](gibberish/) | 1000 | 9999 CJK chars = a Malbolge program shifted into the CJK range |
