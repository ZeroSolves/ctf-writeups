# Orbital Strike

**SekaiCTF 2026** | Crypto | Medium

A two-layer pseudo-random generator with two secret prime moduli sits between you and an AES-256
key. Our first read concluded the design was airtight — a real dead end, we thought. It wasn't:
the "impossible" step is one short lattice trick away from breaking wide open, and once it does,
the whole chain falls in about fifteen seconds of offline computation.

## The setup

The challenge (`chall.py`) builds two **LCGs** (linear congruential generators — the classic
`x → (a·x + b) mod m` pseudo-random recipe) and nests one inside the other:

```python
moons   = lcg(a, b,       p, B)   # inner LCG, modulus p  (~311-bit secret prime)
planets = lcg(A, moons,   P, X)   # outer LCG, modulus P  (~256-bit secret prime)
orbit   = [next(planets) for _ in range(14)]
star    = AES_256_ECB(key=X).encrypt(pad(FLAG))
```

The inner generator (`moons`) produces a constant increment; the outer generator (`planets`) uses
that increment as its own "b" term at every step, and its seed `X` becomes the AES-256 key. You're
given the 14 `orbit` outputs and the ciphertext `star`. Everything else — `A`, `X`, `P`, `p`, `a`,
`b`, `B` — is secret. Recover `X` and the flag falls out of a single AES decrypt.

The design is summarized in the source with a wink: *"what's better than one lcg? TWO lcgs!"* —
two coprime, unknown moduli, each hiding behind the other.

## Why our first pass called it unsolvable

Standard attacks on an LCG (finding the modulus via `gcd`, or running a lattice/Coppersmith
attack) all need an **anchor**: some value you can compute from the public outputs that is a
known multiple of the secret modulus. Without one, there's nothing for `gcd` or LLL to grab.

We looked for that anchor and came up empty. Every direct measurement we tried — determinants of
the output differences, broad LLL searches over all their low-degree combinations — found *no*
computable multiple of either `P` or `p`. Worse, when we isolated the "carry" term that leaks the
inner generator's structure into the outer one, it came out roughly 2²⁵⁶ in size per step — far
too large to bound or discard. We wrote this up as a rigorous impossibility proof and moved on.

That conclusion was wrong, and the mistake is worth naming because it's a general one: **"no
computable multiple exists directly" is not the same claim as "no computable multiple can be
manufactured."** We had checked the front door was locked and never tried building a key.

## The break: short relations collapse the carry

The fix starts from the first differences of the known outputs, `G_i = orbit_{i+1} − orbit_i`.
Each `G_i` hides the same big "carry" — but the carry only looks unbeatable when you examine one
`G_i` at a time.

Instead, use lattice reduction (**LLL**, a standard tool for finding short integer vectors inside
a set of linear constraints) to find a *short* integer combination `c` of consecutive `G_i` values
that cancels the outer multiplier `A` entirely: `Σ c_j · G_j = 0`. Apply that same short
combination to the corresponding (unknown) inner-generator differences, and something remarkable
happens to the carry:

```
Σ c_j · δ_j  =  Σ c_j · G_j  +  n_c · P            (per-term carry is huge, ~2^256)
n_c = Σ c_j · K_j  ≈  |c| · 2^55                    (but the SHORT combination's carry is tiny, ~2^80)
```

The individual carries are enormous, but a short combination of them is small — because LLL keeps
the coefficients `c_j` tiny. That's the whole trick: the wall we hit was real for single terms and
irrelevant for short linear combinations of terms.

Once the carry is small, a length-11 relation that cancels three overlapping windows of `G`
simultaneously turns into a low-degree **polynomial evaluated at the inner generator's hidden
multiplier `a`, modulo the inner prime `p`**:

```
Z_c = Σ c_j · δ_j = D · C_c(a)  (mod p),      C_c(x) = Σ c_j x^j
```

Six independent short relations give six such polynomials, all sharing the same hidden root `a`
mod `p`. Two polynomials that share a root modulo an unknown prime have a **resultant** (a
standard tool from algebra — the resultant of two polynomials is zero exactly when they share a
root) that is divisible by that prime. Take the resultant of every pair among the six polynomials,
`gcd` all fifteen results together, and the *only* thing they can share is `p` itself:

```
Res(C_ci, C_cj)  divisible by p   for every pair
gcd(all 15 resultants)  →  p        (the 311-bit inner prime, recovered outright)
```

This is exactly the classic "recover an unknown modulus from a truncated/hidden generator"
technique (Stern / Contini–Shparlinski) — we just hadn't pointed it at the right object. Our
earlier attempts had run resultant-GCD on the outer relation, hunting a multiple of the *outer*
256-bit prime `P`. The manufacturable anchor was one layer down, on the *inner* 311-bit prime `p`.

## From `p` to the flag

Everything downstream is short, well-trodden number theory once `p` is in hand:

1. **`a` (inner multiplier):** GCD the six polynomials over `F_p` → a linear factor `(x − a)`.
2. **`P` (outer prime):** the small carries `n_c` satisfy `z_c + n_c·P ≡ 0 (mod p)`; the ratios
   `n_c / n_c'` are small rationals, recoverable from `z_c / z_c' mod p` via **rational
   reconstruction** (extended Euclid) — which hands back the 256-bit `P` directly.
3. **`D` (an inner-generator offset):** the residual terms are small (~80 bits), so 4 samples fed
   into a **Hidden Number Problem / closest-vector lattice** (Kannan embedding + Babai rounding)
   recover it.
4. **`A` and `X`:** `δ_i = D·aⁱ⁻¹ mod p` gives the outer multiplier `A` by direct division mod `P`
   (checked for sign consistency across all 12 samples), and then the outer seed
   `X = (orbit_0 − m_1)·A⁻¹ mod P` — which is exactly the AES-256 key.
5. **Decrypt:** `AES-256-ECB.decrypt(star, key=X.to_bytes(32))` returns the flag with valid PKCS#7
   padding.

We verified every recovered value (`P` and `p` both prime, of the expected bit lengths; `A`, `a`,
`X` all in range) against the real handout data, and the decrypt produced a clean, correctly
padded plaintext — no guessing involved.

## The lesson

The design deliberately makes `p` bigger than `P`, which is exactly what breaks every naive
GCD/ACD search on the outer layer — a real, correctly-identified property. The mistake was
treating "this specific search comes back empty" as "no search can work." Short LLL relations plus
resultants don't look for a multiple that's *sitting in the data*; they *construct* one out of
combinations that were never individually promising. Any time an impossibility proof rests on
single-term measurements, it's worth asking whether a short linear combination changes the answer
before calling the wall final.

## Flag

```
SEKAI{orbital_strike_like_miku_miku_beam!!!}
```
