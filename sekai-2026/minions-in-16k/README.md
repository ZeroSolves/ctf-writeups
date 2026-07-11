# Minions in 16k

**SekaiCTF 2026** | Game | Hard (open-ended King-of-the-Hill)

> *"Tonight, WE STEAL THE MOON."* There's no flag to capture here. You get only the game **client**, and
> the challenge is to reverse its network protocol, build a **headless bot**, and out-fight
> every other team's bot on a live Elo ladder. Your rating *is* your score.

## The shape of it

The handout is a single ~62 MB **Bevy/Rust game client** (Linux/Windows/Mac) for a real-time 3D arena FPS
(Despicable-Me / Gru's-lab skin). The **server is closed-source**. Scoring works like this:

- The first 10 rounds are **calibration** — 1 point each (the easy floor most teams grab).
- After that you're assigned an **Elo**, and Elo → scoreboard points.
- You launch matches through an instancer that hands you connection slots (up to 4 by the end of the
  event), each a ~5-minute match.

So the real challenge is a pipeline: **reverse the wire protocol → build a bot that connects and fights →
grind Elo.** Everything below was recovered from the client binary alone.

## Recon

`nm`/`strings` on the (unstripped) Linux client lays out the whole thing:

- **Engine:** Bevy (Rust). Crates split into `client` (`net`, `config`, `demo`) and `sim` (`world`,
  `weapon`, `powerup`, `arena`) — hand-rolled netcode, not an off-the-shelf multiplayer crate.
- **Game model:** `sim::world::World::advance` (the 64 Hz authoritative tick), `sim::weapon::raycast_*`
  (**hitscan** weapons), `sim::powerup::apply`, an arena loaded from JSON. Items seen in strings:
  `rocket_launcher, shotgun, flamethrower, banana`; powerups `quad_damage, haste, mega_health, armor, serum`.
- **CLI** (the `ClientArgs` struct, right there in `strings`): `--remote host:port`, `--name`, `--key`,
  `--instance-id <32hex>`, `--cert-hash <64hex>` — and crucially **no `--remote` = play OFFLINE vs local
  AI bots**. That offline/`--demo` mode is the single most useful thing in the handout: you can build and
  test a bot without burning live matches.
- **Networking:** **QUIC** (quinn + rustls), messages serialized with **bincode**.

> Aside on running it: the client needs a newer glibc than our box had, and it's a GPU/wgpu app, so we ran
> it headless in an Ubuntu 24.04 container with Xvfb + Mesa's software GL just to *observe* it. Our **bot**,
> though, is our own headless Rust binary — no GUI, no GPU, none of that.

## The wire protocol (all reversed from the client)

**Transport — QUIC.**
- Server speaks QUIC on **:1337**.
- **UDP prefix shim:** every outbound UDP datagram is prefixed with the **16 raw bytes** of the instance-id
  (a udp-router demuxes sessions on it). We reproduce this with a custom quinn `AsyncUdpSocket` wrapper that
  prepends the 16 bytes on send and strips them on receive — the fiddliest part of standing up the client.
- **Cert:** the client pins `SHA-256(server DER)`; our bot just installs an accept-any verifier (we don't
  need to authenticate the server, only speak to it).

**Framing.** On a QUIC **bidirectional** stream:

```
[u32 LE body_len][bincode body]        body = [u32 LE variant tag][fields...]
```

bincode 1.3 defaults — fixint little-endian, u32 enum tags, u64 lengths.

**Messages.**
- `ClientMessage`: `Join{channels:u16, name:String, key:Option<String>, skin:u8}` (tag 0),
  `Input{tick:u64, buttons:u16, yaw:f32, pitch:f32}` (tag 1), `Quit` (tag 2).
  `buttons` is a bitfield: `FORWARD/BACK/LEFT/RIGHT/JUMP/FIRE/USE`.
- `ServerMessage`: `Roster` (tag 0), `Welcome{player_id:u8, ..}` (tag 2), `Reject` (3), `Events` (6),
  `PlayerUpdate` (tag 7), …

**The snapshot (tag 7) — the crux.** This is the per-tick world state, and nailing its layout was the whole
ballgame:

```
[u32 tag=7][u64 tick][u64 count][ count × 30-byte Snapshot ]      count ≤ 8
Snapshot { victim:u32@+0, id:u8@+4, pos:[i32;3]@+5, dir:[i32;3]@+17, active:u8@+29 }
```

`pos`/`dir` are **i32 16.16 fixed-point → ÷65536 = world meters**. Our first guess (i16 positions, wrong
stride) produced nonsense — 149-entity frames and i16-saturated coordinates. The **fixed-point i32 + the
30-byte stride** is what made it sane (`count` is always ≤ 8 because the world is `[Option<Player>; 8]`). You
identify *yourself* as the snapshot whose `id == Welcome.player_id`; everyone else is an enemy.

**Aim** — Bevy convention, forward = **−Z**:

```
yaw   = atan2(-Δx, -Δz)
pitch = atan2(Δy, horiz)          horiz = sqrt(Δx² + Δz²)
```

This exactly reproduces the game's own built-in `client::autopilot` aim, so it's the authoritative formula,
not a guess.

## The bot

A headless Rust client (quinn + bincode + tokio):

1. QUIC-connect through the prefix-shim socket (accept-any cert), open a bidirectional stream.
2. Send `Join`; read `Welcome` → our `player_id`.
3. Every 64 Hz tick: decode the latest `PlayerUpdate` → track all players → pick the **best enemy**
   (nearest, weighted by health since kill-reward scales with the victim's HP) → **lead** the aim with an
   estimated velocity (hitscan, so no bullet travel — the lead just covers snapshot staleness) → press the
   buttons.

A small `grind.py` loop launches an instance, runs a bot on each of the 4 slots, and relaunches when the
match ends. Full source in [`bot/`](bot/) (`proto.rs` = wire format, `net.rs` = the QUIC prefix-shim socket,
`main.rs` = the combat loop) and a sanitized [`grind.py`](grind.py).

## The real fight — and the one bug that decided everything

Getting *connected and fighting* is ~90% of the reversing, but only half the challenge. The other half is
**winning trades**, because Elo is zero-sum.

Our first bots peaked around **227 points** while the ladder was full of weak/abandoned bots. As those
dropped out and only strong, continuously-upgraded bots remained, we started *losing* matches and bleeding
Elo (227 → ~150). For a while we misread this as external score decay — until we accepted the honest read:
we were genuinely **net-negative**.

The decisive find came from disassembling `sim::world::World::advance`:

```asm
test  bpl, 0x20                 ; FIRE bit set this tick?
je    skip
movzx edi, WORD PTR [r14-0x5]   ; previous tick's buttons
and   edi, 0x20                 ; was FIRE set last tick too?
jne   skip                      ; -> fire ONLY on a 0->1 rising edge
```

**FIRE is edge-triggered.** Our bot *held* the FIRE bit every tick — so after the first shot of a life,
`prev` was always set and **it never fired again until it respawned**. We were bringing exactly **one shot
to every fight** while the good bots poured sustained fire. That one fact explained everything.

The fix is a single line — **pulse** FIRE (on even ticks, off on odd) so there's a rising edge every 2 ticks
= **32 shots/s** (the semi-auto cap):

```rust
let mut b = if input_tick % 2 == 0 { FIRE } else { 0 };
```

Paired with standing and turn-fighting — the arena is < 80 m (weapon range), the spawn gun is
unlimited-ammo hitscan, and **walls block hitscan** (so holding a spawn spot is genuine cover) — this flipped
us from out-DPS'd to competitive and stopped the bleed.

## Result & takeaways

Peak ≈ **227** (team high-water around #104); we finished around **159** on Minions as the ladder stiffened.

- **Reversing gets you *playing*; combat quality is what *scores*.** The fire-rate bug was invisible from
  the outside — the disassembly is what surfaced it. When in doubt, read the sim, don't guess.
- **In a zero-sum Elo KotH, a net-negative bot loses points by playing.** "Reach a good rating, then stop"
  is a legitimate meta.
- **Measure the right signal.** Our team score conflated the dynamic decay of eleven *other* solves; the
  honest per-challenge metric was `Minions = team_score − Σ(solve points)`.

Genuinely one of the more fun challenges of the event — a from-scratch reverse-engineered game bot, where
the last 10% (fire cadence) mattered as much as the first 90% (the entire protocol).
