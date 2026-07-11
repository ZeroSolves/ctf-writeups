# SekaiCTF 2026

Writeups from [SekaiCTF 2026](https://ctf.sekai.team/). Team **ZeroSolves** — 114th place.

A curated selection of our solves (the full internal set is larger). Two entries — `<\w+` and the
Expert-tier **MTE** — we did *not* finish; they're included as honest post-mortems of what we tried
and how the challenges actually fall.

## Web

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [Migurimental](migurimental/) | Easy | Next.js `nxtP` query-param desync (CVE-2026-44574) + duplicate-cookie desync + `assetPrefix` middleware skip |
| [`<\w+`](lt-w-plus/) | Medium | *(not solved)* our UTF-16 charset-differential attempt + the real non-atomic write-path race (TOCTOU) |

## Pwn

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [ppp](ppp/) | Easy | Heap overflow in `afc_receive_data` → tcache[0x20] poison → `__free_hook` = `system` |
| [MTE](mte/) | Expert | *(not solved)* aarch64 kernel-LPE post-mortem: binder `BINDER_TYPE_FD` leak of `/dev/mte_driver` + driver ioctl race → cross-cache `pipe_buffer` → `modprobe_path`; where our RE missed concurrency + fd-positioning |

## Reverse Engineering

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [Chibile](chibile/) | Medium | Unicorn-emulate the binary's own RSA-OAEP+AES+HMAC channel to talk to the live server; clear user/kernel anti-cheat |

## Crypto

| Challenge                         | Difficulty | Technique                                                                                                                                                                                |
| --------------------------------- | ---------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [Orbital Strike](orbital-strike/) | Medium     | Nested LCG, two secret prime moduli — beat a false "impossibility proof" by *manufacturing* a multiple of the inner prime via short lattice relations + resultants → recover the AES key |

## Blockchain

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [PP Farming (Parts 1 & 2)](pp-farming/) | Easy / Medium | Reentrancy, then a proxy storage-slot collision that resets the "fixed" reentrancy lock |

## Misc

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [skyblock](skyblock/) | Easy | Game-economy arbitrage on a mispriced tradebook liquidity bot (the fishing-rod misdirection) |

## Game

| Challenge | Difficulty | Technique |
|-----------|-----------|-----------|
| [Minions in 16k](minions-in-16k/) | Hard | Bot-wars King-of-the-Hill — reverse a closed-source QUIC/bincode Bevy FPS from the client binary, build a headless Elo-grinding bot. The fight-decider: `FIRE` is edge-triggered (we'd been firing 1 shot/life) → pulse-fire 32 shots/s |
