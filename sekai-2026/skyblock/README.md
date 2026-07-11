# skyblock

**SekaiCTF 2026** | Misc | Easy

A Hypixel-Skyblock clone running on a real Paper 26.1.2 Minecraft server — the goal is to walk up to
the village merchant and **buy the "Flag" item for 1,000,000 coins**. You start with nothing but a
stone pickaxe, and the in-game economy is deliberately mispriced.

## Overview

- Server: Paper 26.1.2, offline-mode, reachable with any Minecraft 26.1.2 client.
- `/mine` and `/is` (island) drop you onto public ore/crop fields — breaking blocks pays out a few
  coins each, enough to bootstrap.
- `/tradebook` opens a big in-game menu (a GUI — just a clickable, inventory-style screen)
  flooded with "Automated liquidity order" listings — bots that buy and sell Skyblock items,
  each at its own, wildly inconsistent price.
- A "Flag Merchant" NPC (a non-player character — a scripted vendor, not another player) in the
  village sells the Flag for a flat 1,000,000 coins.

## The Trick

The tradebook's Create-Listing flow lets you list **any item from your inventory** at **any price you
type in chat**, and a liquidity bot will buy it — no negotiation, no market check. In effect: you pick
the price, and the bot pays it, minus a small listing fee.

Our approach was just to poke at every kind of listing until something moved: most items we tried
(cactus armor, raw salmon, farm-suit pieces, etc.) have no real buy-side — list one and it just sits
there forever. The listings that actually sell are a small, specific set of items the liquidity bot is
mispriced *for*.

One of the village vendors sells a **fishing rod**. The obvious read is "buy it to go fishing." The
actual move is: **buy the fishing rod, then immediately list it back on the tradebook for a huge
price.** The bot snaps it up instantly. Rinse and repeat (or just list one at a high enough price) and
you go from pocket change to well over a million coins in a couple of trades.

## Solution

1. **Seed coins.** Run `/mine` (or `/is`), break a stack of ores/crops, and sell the drops to the
   local merchant for a small stockpile of starting coins (order of ~100).
2. **Buy the fishing rod** from its vendor with those starter coins.
3. Open `/tradebook` → **Create Listing** → select the fishing rod → type a large price (e.g.
   `1000000`) in chat when prompted.
4. The automated liquidity bot buys it almost immediately. **Claim Coins** on the tradebook screen to
   collect the payout (minus the small listing fee).
5. Repeat/scale the fishing-rod flip until your balance clears 1,000,000 coins.
6. Walk to the **Flag Merchant** in the village and buy the Flag for 1,000,000 coins. The flag prints
   directly in chat.

The whole exploit is one insight: the fishing rod isn't for fishing — it's the one item in the shop
that round-trips through the mispriced liquidity bot for a real profit.

## Flag

![in-game flag](flag.png)

```
SEKAI{sekai-craft-is-back-in-business-:sunglasses:}
```

Note: `:sunglasses:` is literal text in the flag (not an emoji), and there is a hyphen right before it.
