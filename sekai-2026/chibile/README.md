# Chibile

**SekaiCTF 2026** | Reverse Engineering | Medium

A "mini anime knowledge game" for Windows, shipped with a user-mode anti-cheat DLL and a
kernel-mode driver — code that runs with the operating system's own privileges to make
tampering harder to hide. The tagline says "no cheating ok 😉", and the anti-cheat genuinely
does gate the flag: you only get it after a live server is convinced the game hasn't been
patched or debugged. The trick isn't breaking the cryptography, it's getting the *binary
itself* to run its own crypto for us against that server, instead of reimplementing a
hand-rolled encryption scheme from scratch.

## Overview

The game ships four pieces:

- `chibile.exe` — a raylib game plus a secure-channel client (readable, unpacked).
- `eac_nocrt.dll` — a custom-packed ("packed" meaning the real code is encrypted and only
  unwraps itself at runtime) user-mode anti-cheat. One of its exported functions, identified
  only by a number rather than a name, handles attestation — proving the game binary is
  genuine.
- `eac_shield.sys` — a kernel driver (readable; only its entry/unpacker stub is packed).
- `PROTOCOL.md` — shipped alongside the binaries, describing a session-secret decode scheme.

Game flow, reversed from the client's state machine:

1. **Game-Over screen** — paste a cheat code. The client checks it locally, then derives a
   secret `token32` by HMAC-ing (a way to prove you hold a key without ever transmitting it)
   a value that's itself built from a SHA-256 hash of the client's own code section:
   `token32 = HMAC(key, "secret-room")`. Success unlocks a secret room and kicks off
   **phase 1** with the server.
2. **USER prompt** and **KERNEL prompt** — the player types two values, which get sent back
   in **phase 2**.
3. Phase 2's reply is loaded straight into a texture and drawn — that image *is* the flag.

So the real target isn't a local check — it's a remote server that only replies with the
flag PNG once two anti-cheat attestations and two decoded secrets check out.

## The Protocol

The client talks to a hidden server — its hostname is obfuscated with a custom PRNG/XOR
scheme, recovered by emulating the decode routine — over a hand-rolled secure channel, framed
as `"CBL2"`. In plain terms: an RSA-encrypted blob (RSA is public-key encryption — anyone can
lock it, only the holder of the private key can unlock it) hands over three symmetric keys,
one of which drives AES (a fast symmetric cipher) over the actual message body, and an HMAC
(a keyed checksum) ties the whole packet together so tampering is detectable:

```
"CBL2" | nonce(16) | RSA-OAEP-SHA256(K1||K2||K3||R)(256) | R(16) |
AES-256-CBC(K1, IV=R, body) | HMAC-SHA256(K2, everything-above)(32)

body = plaintext XOR HMAC-SHA256-CTR(K3, nonce || u64le(counter))
```

Every session generates fresh random `K1` (AES key), `K2` (HMAC key), `K3` (stream key), and
`R` (the IV — the initialization value that seeds the cipher). The server's public RSA key is
baked into the binary. This is a perfectly normal authenticated-encryption scheme — nothing to
break cryptographically. The catch is that to talk to the *live* server, we'd have to
reimplement this exact framing, including the keystream construction, byte for byte, or the
server just closes the connection.

## The Trick: Emulate the Binary's Own Crypto

Reimplementing all of that crypto by hand is exactly the kind of place a byte gets flipped and
you spend hours debugging your own reimplementation against a server that gives you nothing
but silence in return. So instead of rewriting the logic, we let the binary run its own: we
loaded `chibile.exe` into [Unicorn](https://www.unicorn-engine.org/) — a CPU emulator library
that can execute real x86 machine code instruction-by-instruction while we watch and intercept
— and emulated the client's secure-channel function directly. We hook only the Windows APIs it
calls out to (`BCrypt*` for the crypto primitives, `socket`/`connect`/`send`/`recv` for the
network) and let the emulator run the function's *real* logic in between:

```python
def bc(name, arg):
    ...
    if name=="BCryptEncrypt":
        k=handles[arg(0)]; data=rd(arg(1),u32(2)); ...
        if k["kind"]=="rsa":
            ct=PKCS1_OAEP.new(k["rsa"],hashAlgo=SHA256).encrypt(data)
        else:
            iv=rd(arg(4),u32(5)) if arg(4) else b"\0"*16
            if fl&1:
                p=16-(len(data)%16); data=data+bytes([p])*p
            ct=AES.new(k["key"],AES.MODE_CBC,iv).encrypt(data)
        ...
    elif name=="connect":
        sock[0]=socket.create_connection((SERVER_HOST,SERVER_PORT),timeout=20)
    elif name=="send":
        sock[0].sendall(rd(arg(1),arg(2)&0xffffffff))
    elif name=="recv":
        d=sock[0].recv(arg(2)&0xffffffff); wr(arg(1),d)
```

Every `BCrypt*` call gets serviced with PyCryptodome (so the actual crypto math is correct by
construction), and every `connect`/`send`/`recv` call passes straight through to a *real*
socket talking to the live challenge server. The trick that makes this transparent is patching
the binary's **IAT** (Import Address Table — the lookup table Windows binaries use to find
external functions like `BCrypt*` or `socket`): each entry is redirected to a hook stub Unicorn
traps on, so from the emulated code's point of view it's making ordinary API calls — it never
notices its "OS" is actually Python. The result: the client's own key generation, encryption,
and authentication logic all run correctly, and the request lands on the real server
byte-exact, verified against the round trip (the integrity tag checks out and the body
decrypts back to the JSON we fed in).

This sidesteps two problems at once: we never had to fully reverse the keystream
construction's exact byte layout, and any mistake in framing shows up as a checksum mismatch
we can catch immediately, rather than as an opaque server rejection.

The same idea (Unicorn-emulate the binary's own function instead of reimplementing it) was
also used to decode the hidden server hostname (`scripts/emulate_host.py`) and to recover the
client's `token32` self-hash chain (`scripts/token32.py`).

## Clearing the Attestation Gate

Phase 1's JSON payload requires two more fields the server independently validates:

- **`km_attest`** — fully reversed from `eac_shield.sys`'s **IOCTL** handler (an IOCTL is a
  control message a user-mode program sends into a kernel driver; this handler was readable,
  unpacked code):
  ```python
  def km_attest(um_attest, nonce):
      inner = hmac.new(b"CHIBILE-GATE-V1", um_attest + CONST32, hashlib.sha256).digest()
      return hmac.new(inner, b"KM-ATTEST" + nonce, hashlib.sha256).digest()
  ```
  `CONST32` is a baked 32-byte constant sitting in the driver's data section.

- **`um_attest`** — computed by one of `eac_nocrt.dll`'s exported functions, which is
  custom-packed: the entry point decrypts a stage that unpacks the real DLL on `LoadLibrary`.
  Rather than statically unpack it, we ran the *real* DLL on a Windows box over SSH — a small
  dumper (`scripts/dumper.c`) writes out the unpacked image once loaded, and a caller
  (`scripts/caller.c`) invokes the export with the recovered `token32` to get the real
  attestation value back. `token32` itself was recovered separately by Unicorn-emulating the
  client's init/self-hash chain.

With both attestations forged/computed and the secure channel emulated end-to-end, phase 1
returns `{ sid, c_um, lh_um, c_km, lh_km }` — ciphertext/label pairs for two session-random
secrets, decoded per `PROTOCOL.md`:

```
DK = HMAC-SHA256(BK, LH);  KS = HMAC-SHA256(DK, tag || u32le(0))
user:   S[i] = rotl8(C[i] ^ KS[i], 3) ^ BK[i]
kernel: S[i] = rotr8(C[i] ^ DK[(i*7) % 32], 3) ^ KS[i]
```

Each `S` is a 12-character string over a fixed alphabet — decodable once the two half-keys
`BK_kernel` (the same `CONST32` from the driver) and `BK_user` (found baked in the unpacked
`eac_nocrt.dll`) are known. This step is really a "proof you decoded the protocol" puzzle: the
secrets differ every session, so there's nothing to precompute — you type them back correctly
or you don't.

## Solve Steps

1. Recover the hidden server hostname (Unicorn-emulated host-decode routine).
2. Emulate `chibile.exe`'s secure-channel function in Unicorn, hooking `BCrypt*` to real
   crypto and networking calls to a real socket against the live server.
3. Compute `km_attest` (pure Python HMAC chain) and `um_attest` (run the real, unpacked
   `eac_nocrt.dll` on a Windows VM via SSH, call its export with the recovered `token32`).
4. Send phase 1 through the emulated channel → get back encrypted per-session secrets.
5. Decode the secrets per `PROTOCOL.md` using the two recovered half-keys.
6. Send phase 2 with the decoded secrets typed back → the server returns the flag as an image,
   loaded straight into a game texture.

Full solver: [`solve.py`](solve.py) (also runs the phase-2 request the same way, saving the
returned image).

## The Flag Image

The reward isn't a string — it's a rendered picture of the flag:

![Chibile flag image](flag.png)

Transcribing it cost us about **20 rejected submissions** before it was accepted. The stylized
game font has two traps that look like nothing until the server keeps saying no:

- The leet `1` (standing in for `i`, as in `Pl4y1ng`) is drawn as a plain flat-top bar with no
  serif — visually identical to `I` or `l`. We only pinned it down by leaning on the leet pattern
  being *consistent* across the whole string (`a→4, e→3, o→0, s→5, i→1`), which also confirms the
  zeros in `F0R`, `f0r`, `0n3`.
- `Chibi_G4m3__5t4y` has a **double** underscore, not a single one — easy to read as one wide gap
  or a line-wrap. We confirmed it by measuring the underscore ink (~1.9× the width of a single).

## Flag

```
SEKAI{Th4nk5_F0R_Pl4y1ng_My_Chibi_G4m3__5t4y_tun3d_f0r_my_n3xt_0n3}
```
