# Migurimental

**SekaiCTF 2026** | Web | Easy

Two backstage-pass web apps for a Miku concert, each gated by a Next.js `middleware.js` file that
decides who's allowed to see what. Every single access check in this challenge lives in that
middleware — and on both apps, the middleware and the actual page disagree about what request they're
looking at. That disagreement, not any crypto or password weakness, is the entire challenge.

## What's a "request desync," anyway?

Modern web apps are rarely one program. A request usually passes through a chain of layers — a
reverse proxy, a middleware/edge layer, then the actual page handler — and each layer is free to
parse the request *its own way*. A **request desync** (sometimes called a parser differential) is
what happens when two layers read the *same* raw bytes and come away with *different* answers about
what the request means.

That's a security bug whenever one layer is the bouncer and the other is the one who actually hands
out the goods. If the bouncer checks one interpretation of your ID and the bartender reads another,
you can hand over something that satisfies the bouncer while getting served on the strength of a
completely different identity. Concretely here: Next.js's edge `middleware.js` is the bouncer, and
`getServerSideProps` (the function that actually builds the page you see) is the bartender. Line
them up on almost anything and it's fine. Find one query parameter, header, or cookie they parse
differently, and the bouncer waves through a request the bartender serves as someone else entirely.

## Architecture

```
Host 1 (backstage1)                       Host 2 (backstage2)
nginx -> Next.js (pages router)           nginx -> Next.js (pages router)
matcher: ['/access-card', '/backroom']    matcher: ['/']
holds the first half of the flag          holds the second half of the flag
```

- **Host 1** — `/access-card?id=X` is only supposed to show *your own* backstage card
  (middleware checks `id === your session's sub`). Its page renders a QR code of that user's
  `ticket_uuid`. `/backroom` is only supposed to open for VIP — middleware checks that your
  `ticket_uuid` cookie matches your own JWT, then the page looks up who owns that ticket and
  hands out the first flag half only if it's Miku (the VIP, user id 1).
- **Host 2** — middleware requires a special header claiming your IP is a hardcoded value; nginx
  overwrites that header with your *real* IP first, so you can't just lie about it. `/` hands out
  the second flag half with no other check once middleware lets you through.

Every secret here — JWT signing key, ticket UUIDs, passwords — is randomly generated fresh per boot.
That's deliberate: it rules out brute force and JWT forgery as the intended path and tells you,
before you write a single request, that the way in is a **logic bug in the gate itself**, not a weak
key behind it.

## Methodology: how we found the bug

**Step 1 — name the framework, then ask "what's the framework-specific angle?"**
The stack banner and `__NEXT_DATA__` blob gave us Next.js 16.2.9, pages router, on both hosts. Any
time every check in an app funnels through one framework feature (here: `middleware.js` and its
`matcher` config), that feature itself becomes the place to look — not the business logic behind it.
Recent Next.js versions have a history of middleware-bypass CVEs, so our working hypothesis going in
was: *this is a framework-level parsing quirk, not an app-level auth bug.*

**Step 2 — map every path that can reach the protected page's data**, not just the one URL the app
links to. In the pages router, `getServerSideProps` isn't only reachable through the plain URL — it's
also served through Next's internal JSON data route (`/_next/data/<buildId>/<page>.json`), and through
whatever `assetPrefix` the app configures. The `matcher` array is supposed to cover every one of those
forms. Both apps in this challenge got that coverage slightly wrong, in two different ways.

**Step 3 — for each gate, ask "does the middleware and the page parse this piece of the request
identically?"** rather than trying to guess a bypass string. We went checkpoint by checkpoint —
query string, path, headers, cookies — until we found a spot where the two disagreed.

That process turned up three separate desyncs, one on each layer of the challenge.

## The bugs

### Host 1, leak: the `nxtP` query-param desync (CVE-2026-44574)

Next.js's edge middleware runtime has an internal convention for rewriting route parameters: it
renames matched values to `nxtP<name>=<value>` before your middleware code ever sees `searchParams`.
It's meant to keep the framework's own routing plumbing from colliding with a user's query keys.
The catch: that rewrite happens only on the copy of the request middleware sees. The page-router
`getServerSideProps`, running later in a different code path, parses the **original, unrewritten**
query string. Same request, two different `id` values, depending on who's asking.

So a single crafted request can pass the ID check while asking the page for someone else's data:

```
GET /access-card?id=1&nxtPid=<your-own-session-sub>
Cookie: session=<your-own-jwt>
```

Middleware reads the rewritten `id` (your own sub) and lets you through. The page ignores the
rewrite, reads the raw `id=1` from the query string, and renders **Miku's** QR code straight into the
response — to you.

### Host 1, finish: the duplicate-cookie desync

Decoding that QR gives Miku's `ticket_uuid`. `/backroom`'s middleware wants your cookie's
`ticket_uuid` to match your own JWT. Its page, separately, looks up whichever `ticket_uuid` value
Node's cookie parser hands it and serves the flag half if that ticket belongs to Miku. The two cookie
parsers disagree about **duplicate cookie names**: middleware keeps the *last* one, Node's parser
keeps the *first*. Send Miku's value first and your own second, and each layer picks a different one:

```
Cookie: ticket_uuid=<miku_uuid>; ticket_uuid=<your_uuid>; session=<your_jwt>
```

Middleware sees the last `ticket_uuid` (yours) and approves it against your JWT. The page sees the
first `ticket_uuid` (Miku's), looks her up, confirms she's the VIP, and returns the first flag half.

### Host 2: the `assetPrefix` skip

Host 2's config sets `assetPrefix: '/cdn'`, which tells Next.js to treat anything under `/cdn/*` as a
static-asset path. The middleware `matcher: ['/']` only expands to cover the *unprefixed* data route;
it was never told about the `/cdn`-prefixed form. But Next's own asset routing still happily resolves
a `/cdn`-prefixed data request down to the same page data — without ever invoking middleware:

```
GET https://<host2>/cdn/_next/data/<buildId>/index.json
```

That single unauthenticated request returns the rendered page JSON — including the second flag half —
because the IP-header check never runs at all.

## Exploit, step by step

1. Register/log in on host 1 to get any valid session JWT — the desync doesn't need a privileged
   account, just a signed-in one.
2. Leak Miku's ticket UUID with the `nxtP` desync, then decode the returned QR code:
   ```
   GET /access-card?id=1&nxtPid=<your_sub>
   Cookie: session=<your_jwt>
   ```
3. Trade that UUID for the first flag half with the duplicate-cookie desync on `/backroom`:
   ```
   Cookie: ticket_uuid=<miku_uuid>; ticket_uuid=<your_uuid>; session=<your_jwt>
   ```
4. On host 2, grab the current `buildId` from any page's `__NEXT_DATA__`, then request the
   `/cdn`-prefixed data route for the second flag half:
   ```
   GET https://<host2>/cdn/_next/data/<buildId>/index.json
   ```
5. Concatenate the two halves.

Both halves were re-verified independently against the live hosts before submitting.

## Takeaway

Whenever an app funnels *all* of its access control through one framework feature, that feature's own
internal parsing becomes the attack surface — check whether every layer that touches the request
(proxy, middleware, page handler) agrees on what it says before you go looking for bugs in the
business logic behind it.

## Flag

```
SEKAI{7h3_l33k_15_b4ck_7h3_cr0wd_15_ch33r1ng_4nd_7h3_c0nc3r7_c4n_f1n4lly_b3g1n_m1ku_m1ku_b34mmmmmmmmmmmm}
```
