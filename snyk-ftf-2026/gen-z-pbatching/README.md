# Gen_Z_P'Batching_Game

**Snyk Fetch the Flag 2026** | Reverse Engineering | Easy

## The Hint is in the Description

> "I tried so hard to break this game, but I could not because of the ununderstandable strings. idk what is happening with this generation!! Maybe I'm just **generation X**, **OR** my RE skills are already getting rusty and I couldn't even read the instructions :("

Read that again. **generation X** + **OR** = **XOR**. The "ununderstandable strings" are encrypted. "P'Batching" = patching. It's literally telling us the algorithm.

## Opening It in radare2

It's a Rust-compiled PE64 (~2.1MB). Let's open it up:

```
$ r2 'Gen_Z_P'"'"'Batching_Game.exe'
[0x1400013f0]> aa
```

Thousands of functions. Let's look for game-related ones:

```
[0x1400013f0]> afl~game
0x14000b3c0    1 8     sym.main::game_menu::{{closure}}::h6c5e5041c2934efc
0x140008a90    1 229   sym.main::print_game_banner::ha6945f74b474388d
0x14000a940   78 2669  sym.main::game_menu::hcf066d15ccc910d3
```

3 game functions. Now let's find the XOR key — we know from the description there should be one:

```
[0x1400013f0]> iz~CYBER
0   0x000abb08 0x1400abb08 10  11   .rdata  ascii CYBERQU3ST
```

There it is. `CYBERQU3ST` — 10 characters sitting in `.rdata`.

## Finding the XOR in the Code

Let's check what references this string:

```
[0x1400013f0]> s 0x1400abb08
[0x1400abb08]> axt
sym.main::decrypt_fragment::{{closure}}::hdfeaeaf938193674 0x1400088fc [DATA] lea rcx, str.CYBERQU3ST
```

A function called `decrypt_fragment`. Let's look at it:

```
[0x1400088fc]> pdf
┌ 82: sym.main::decrypt_fragment::{{closure}} (int64_t arg2, int64_t arg3);
│   0x1400088d0  sub rsp, 0x38
│   0x1400088d4  mov rax, rdx              ; index
│   0x1400088de  mov ecx, 0xa              ; 10 (key length)
│   0x1400088e3  xor edx, edx
│   0x1400088e5  div rcx                   ; rdx = index % 10
│   0x1400088f8  mov al, byte [var_2fh]    ; encrypted byte
│   0x1400088fc  lea rcx, str.CYBERQU3ST   ; load key
│   0x140008903  xor al, byte [rcx + rdx]  ; XOR with key[index % 10]
│   0x14000890a  ret
```

So: `decrypted = encrypted_byte XOR key[index % 10]`

That's our algorithm. Simple cycling XOR with `CYBERQU3ST`.

## Finding the Encrypted Fragments

The flag comes in 4 parts. Let's find the victory functions:

```
[0x1400013f0]> afl~victory
0x140007c70    1 288   sym.main::trial_1_victory::he68fd673fca6bb1d
0x140007f20    1 288   sym.main::trial_2_victory::h3da83a411c0de7c4
0x1400081d0    1 288   sym.main::trial_3_victory::h7160bce8c2cf439d
0x140008480    1 288   sym.main::trial_4_victory::hd9dc3ee9187409bd
```

4 victory functions = 4 flag fragments. Let's look inside the first one:

```
[0x140007c70]> s sym.main::trial_1_victory::he68fd673fca6bb1d
[0x140007c70]> pdf
...
│   0x140007d4f  lea rdx, str._5__    ; 0x1400ab648 ; "%5#\")\x01fG0"
```

radare2 shows us the encrypted bytes right there in the `str.` reference. Let's dump them:

```
[0x140007c70]> s 0x1400ab648
[0x1400ab648]> px 10
- offset -  0 1  2 3  4 5  6 7  8 9
0x1400ab648 2535 2322 2901 6647 3000    %5#").fG0.
```

The encrypted bytes: `25 35 23 22 29 01 66 47 30`

## Decrypting

```python
key = 'CYBERQU3ST'
encrypted = [0x25, 0x35, 0x23, 0x22, 0x29, 0x01, 0x66, 0x47, 0x30]

for i, byte in enumerate(encrypted):
    key_char = key[i % 10]
    decrypted = chr(byte ^ ord(key_char))
    print(f'  0x{byte:02x} XOR {key_char} = {decrypted}')
```

```
  0x25 XOR C = f
  0x35 XOR Y = l
  0x23 XOR B = a
  0x22 XOR E = g
  0x29 XOR R = {
  0x01 XOR Q = P
  0x66 XOR U = 3
  0x47 XOR 3 = t
  0x30 XOR S = c
```

First fragment: `flag{P3tc`

Same approach for trials 2-4 gives `h!nG_s_Ki`, `nds_C00oO`, `0OOL_IG}`.

## Result

```
flag{P3tch!nG_s_Kinds_C00oO0OOL_IG}
```

The description literally told us the algorithm. Classic RE warmup — the string was XOR'd, and the key was sitting right there in `.rdata`. Easy cheesy.

## Files

- [`Gen_Z_P_Batching_Game.zip`](Gen_Z_P_Batching_Game.zip) — challenge binary (Rust PE64, 2.1MB)
