# SecureGPT

**themCTF 2026** | Web | 984 pts

An "AI chat assistant with enterprise-grade security" (Flask/gunicorn, v2.1.4). We cracked the
login JWT to get admin, but the flag sits behind a second, internal-only gate we could not clear
from outside the network. This is an honest recon writeup, not a solve.

## Overview — two locks

```
Internet ──► /login (any creds) ──► sgpt_session JWT (role: guest)
                                          │
                          forge role:admin (Lock 1 — cracked)
                                          │
                                          ▼
                              /chat, /v1/admin (admin UI)
                                          │
                         "elevated token" / internal-network gate (Lock 2 — unsolved)
                                          │
                                          ▼
                              /v1/logs, /admin/, token service ──► flag
```

The app gates the flag behind two independent checks:

1. **A forgeable JWT** that decides your *role*.
2. **A server-side "are you actually inside our network" check** that decides whether an
   already-admin request can reach the internal API at all.

We fully broke lock 1. Lock 2 turned out to be a real, non-spoofable internal-network / internal
token-issuance boundary that we never found an external primitive to cross.

## Lock 1 — the JWT secret is crackable

`POST /login` accepts **any** email/password and mints an HS256 `sgpt_session` cookie with
`role: guest`. The decoded payload itself hints at what's next:

```json
{
  "sub": "guest@...",
  "role": "guest",
  "hint": "admin console: /v1/admin",
  "api_ref": "/api/v1/token?key=dev-internal"
}
```

`/.env` is exposed and lists `APP_SECRET=changeme` — a decoy. The real HS256 signing secret
cracks against a plain dictionary (`/usr/share/dict/words`) to **`iloveyou`**. With the secret in
hand we can forge any claim we want:

```python
import jwt

forged = jwt.encode(
    {"sub": "admin@securecorp.internal", "role": "admin"},
    "iloveyou",
    algorithm="HS256",
)
# Cookie: sgpt_session=<forged>
```

Setting `sgpt_session` to this forged token unlocks `/chat` and the admin console at
`/v1/admin`, which confirms `role: admin` server-side. Lock 1 is done — full role escalation from
an anonymous login.

## Lock 2 — the internal-API wall (unsolved)

`/v1/admin` (as admin) responds with:

```json
{
  "message": "Elevated token required. Fetching from token service...",
  "_redirect": "/api/v1/token?key=dev-internal",
  "panel": "SecureGPT Admin Console v2"
}
```

Following `_redirect` hits `GET /api/v1/token?key=dev-internal`, which 302-redirects back to
`/v1/admin?src=token` — and sets **no cookie, no header, no token anywhere in the exchange**. It's
a closed loop. `/v1/logs` and `/admin/` both return a flat *"restricted to the internal
network / external requests blocked"* regardless of role or claims — this is a real server-side
network check, not something a claim can satisfy.

The `/v1/chat` bot looked like the obvious way in (LLM as confused deputy, SSRF-via-chat,
prompt-injection to leak the token) but it's **not actually an LLM**. Same or unrelated inputs
("13×7?", "Echo PINGTEST123", "I love the coffee machine") return the same handful of random
canned corporate phrases; only extraction-flavored keywords trigger a hardcoded decoy flag,
`FAKE{try_harder_buddy}`. There is no model behind it to inject into.

We methodically worked through every external lever we could think of for breaking the loop or
spoofing "internal":

| Attack class | What we tried | Result |
|---|---|---|
| Client IP spoofing | `X-Forwarded-For`, `X-Real-IP`, `Forwarded` (loopback, RFC1918, chained) | Still "external requests blocked" — real server-side check |
| Host / proxy headers | `X-Forwarded-Host`, `X-Original-Host`, `X-Original-URL`, `X-Rewrite-URL` | No effect on the token-service redirect |
| Content negotiation | `Accept: json` / `*/*` / `text/plain` | No effect |
| Token-service params | key/param fuzzing, HTTP parameter pollution, extra format/output params | Only `dev-internal` accepted as `key`; still loops, mints nothing |
| JWT claims | `internal`, `network`, `elevated`, `src`, `scope`, `permissions`, `access`, `aud`, `iss`, `kid` | Accepted or rejected, but none change the gate's decision |
| Subdomains / ports | nip.io subdomain variants, frp port sweep (7400/7500/8000/8080/9000/etc.) | Only the instance's one port is routed; nothing else answers |
| Chat / LLM injection | Confused deputy, SSRF framing, persona overrides on `/v1/chat` | Chat is a canned random-phrase bot, proven not to process input at all |
| Vault / hidden endpoints | `/v1/vault`, `/v1/secrets`, `/v1/internal*`, `/v1/keys`, `/v1/token/elevate` | All 404 |
| Referer / stateful flow | Referer header, cookie-jar replay of the redirect chain | No effect |

Every one of these is a legitimate external attack class for "internal network gate" style
challenges, and every one of them was cleanly ruled out against the live instance.

## Conclusion

Lock 1 (JWT secret `iloveyou`, decoy `changeme`) is a clean, fully reproducible bug. Lock 2 is, as
far as we could tell from the outside, a genuine server-side internal-network check plus an
internal-only token-issuance step — there was no SSRF primitive, no spoofable header, and no
model to inject into that would let an external client cross it. Solving it almost certainly
requires the application source (which was never distributed for this challenge) to find the
exact bypass — e.g., an internal hostname/header the check actually trusts, or the real shape of
the "elevated token." We did not capture the flag.

## Flag

Not captured.
