# FuN51llyM4ch1n3

**Snyk Fetch the Flag 2026** | Reverse Engineering | Medium

## What We're Looking At

A 10MB Windows PE64, compiled with MinGW GCC. The binary implements a **finite state machine with ~97,000 state functions** — each compiled as a separate C function. You give it a 16-character password, and if it's correct, the FSM walks a valid path and decrypts the flag.

## How the FSM Works

The `main` function:
1. Takes a 16-char password as argv[1]
2. Computes initial state: `state = password[0] ^ 0x1337`
3. Runs 16 iterations:
   - Calls the state function for the current state
   - The state function reads `password[input_index]`, checks if it matches an accepted character
   - If match: transitions to next state. If not: silently fails (returns without changing state)
   - After each step: `flag_buf[i] = g_flag_data[state] ^ (state & 0xFF) ^ 0xAA`
4. If all 16 transitions succeeded: prints `"N1c3 J0b! Here: flag{%s}"`

## Finding the State Functions

Open the binary in radare2 and look at the scale:

```
$ r2 -q -c 'aaa; afl | wc -l' FuN51llyM4ch1n3.exe
96919
```

Almost 97K functions. But they're conveniently named — radare2 picks up the symbol names:

```
$ r2 -q -c 'aaa; afl~state | head -5' FuN51llyM4ch1n3.exe
0x140001850    1 8            sym.set_next_state
0x1400018c0    1 19           sym.state_0
0x1400018e0    3 51           sym.state_3
0x140001920    5 75           sym.state_6
0x140001970    3 51           sym.state_8
```

Every state function is `sym.state_NNNNN`. That's our entry point for automated parsing.

## The Pattern Inside Each State Function

Let's look at `state_4953` — the initial state (for first char `'n'`, since `0x6e ^ 0x1337 = 4953`):

```asm
sym.state_4953:
    sub rsp, 0x28
    call sym.get_current_input     ; al = password[input_index]
    cmp al, 0x6e                   ; 'n'?
    je  0x14001b438                ; → transition A
    cmp al, 0x58                   ; 'X'?
    je  0x14001b420                ; → transition B
    jmp sym.show_error_message     ; neither → dead end

transition_B:                      ; char 'X'
    call sym.increment_transitions
    mov ecx, 0x1751                ; next state = 5969
    jmp sym.set_next_state

transition_A:                      ; char 'n'
    call sym.increment_transitions
    mov ecx, 0xe1a8                ; next state = 57768
    jmp sym.set_next_state
```

Every state function follows the same template:
1. `call get_current_input` → gets the current password character
2. 1-2 `cmp al, 0xNN` checks → which characters are accepted
3. On match: `increment_transitions` → `mov ecx, NEXT_STATE` → `set_next_state`
4. On no match: `jmp show_error_message`

Dead-end states are even simpler — `state_0` just calls `get_current_input` then immediately jumps to `show_error_message`:

```asm
sym.state_0:
    sub rsp, 0x28
    call sym.get_current_input
    nop
    jmp sym.show_error_message     ; no valid transitions
```

## Parsing All 97K Functions

The regular structure means you can script the extraction. The approach:

```python
import r2pipe
import re

r2 = r2pipe.open("FuN51llyM4ch1n3.exe")
r2.cmd("aaa")

transitions = {}  # {state_id: {char: next_state}}

for func in r2.cmdj("aflj"):
    if not func["name"].startswith("sym.state_"):
        continue
    state_id = int(func["name"].replace("sym.state_", ""))

    # Disassemble the function
    asm = r2.cmd(f"pdf @ {func['offset']}")

    # We need to pair each cmp with the mov in its branch.
    # Simple regex zip won't work — the cmp and mov instructions
    # may not appear in the same order in linear disassembly
    # (branches can reorder the blocks). Instead, split by
    # the jump targets and match within each branch:
    chars = re.findall(r'cmp al, (0x[0-9a-f]+)', asm)
    states = re.findall(r'mov ecx, (0x[0-9a-f]+)', asm)

    # For this binary's regular structure, the N-th cmp's
    # taken branch leads to the (N-1-i)-th mov ecx — the
    # transition blocks appear in reverse order. A production
    # script should use pdfj (JSON disassembly) to follow
    # control flow edges rather than relying on linear order.
    transitions[state_id] = {}
    for i, ch in enumerate(chars):
        # Pair with the corresponding mov (reversed block order)
        ns_idx = len(chars) - 1 - i
        if ns_idx < len(states):
            transitions[state_id][int(ch, 16)] = int(states[ns_idx], 16)
```

Then walk the graph from state 4953. At each state, only one of the accepted characters leads to another valid state (the other leads to a dead end):

```python
state = 4953
password = ""
for step in range(16):
    for char_val, next_state in transitions[state].items():
        if next_state in transitions:
            password += chr(char_val)
            state = next_state
            break
```

**Note on the r2pipe approach**: The pseudocode above illustrates the general idea, but pairing `cmp al` values with `mov ecx` targets from linear disassembly is fragile — the branch blocks may appear in a different order than the comparisons. A more robust solution would use `pdfj` (JSON disassembly with block/jump metadata) to follow each `je` target and extract the `mov ecx` value from the correct branch. For this specific binary's regular structure the reverse-order pairing works, but for arbitrary binaries you'd want proper control flow analysis.

### The path

| Step | Char | → State | Flag byte |
|------|------|---------|-----------|
| 0 | `n` | 57768 | F |
| 1 | `0` | 15316 | S |
| 2 | ... | ... | M |
| ... | | | ... |

The FSM is deterministic — at each state, only one of the accepted characters leads to another valid state (the other leads to a dead end). After 16 steps you have both the password and the decrypted flag.

## Result

```
Password: n0e35cMn8sljP2cS
Flag:     flag{FSM_1s_S0_c0000l}
```

The main challenge is the sheer scale — 10MB binary with ~97K functions. But the FSM structure is completely regular, so once you spot the pattern (each state checks 1-2 chars, transitions or fails), parsing it is mechanical. The flag decryption `g_flag_data[state] ^ (state & 0xFF) ^ 0xAA` happens as a side effect of walking the correct path.

Fun fact: if you run the binary with no arguments, it rickrolls you via `ShellExecuteA("open", "https://www.youtube.com/watch?v=dQw4w9WgXcQ")`.

## Files

- [`FuN51llyM4ch1n3.zip`](FuN51llyM4ch1n3.zip) — challenge binary (PE64, 10MB)
