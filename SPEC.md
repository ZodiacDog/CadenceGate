# CadenceGate v1 — protocol specification

Author: Michael L. McKnight (ML), ML Innovations Research Lab · <ml.innovations.research.lab@gmail.com> ·
MIT License · https://github.com/ZodiacDog/CadenceGate

Status: v1, implemented identically in Python (`python/`) and Rust (`rust/`), cross-checked by
`interop/test_interop.py`. SCRAWL (`scrawl/`) carries the routing decision and the gate-node
coordination frames.

Scope: **strictly defensive.** The gate decides who reaches a protected resource and how much work an
unknown client must do first. It never sends anything to a client except HTTP responses and harmless
filler text, and it never touches the client's machine. It is a friction layer *in front of* real
authentication, not a replacement for it.

## 1. Shared secret

One secret of at least 16 bytes (32 random bytes recommended, hex on the command line:
`--secret-hex` or `CADENCEGATE_SECRET`). It keys every HMAC below. Rotate it by restarting with a new
one; outstanding tokens and challenges then fail.

All MACs are HMAC-SHA256 over ASCII text, written as 64 lowercase hex characters. Verifiers accept
either hex case and compare in constant time (`hmac.compare_digest` in Python, a branch-free XOR fold in
Rust). Each message starts with a context string, so a token MAC can never be replayed as a
challenge signature or the reverse.

| Constant | Value |
|---|---|
| `TOKEN_CONTEXT` | `cadencegate/v1/token:` |
| `CHALLENGE_CONTEXT` | `cadencegate/v1/challenge:` |

> Design note: the brief sketched `HMAC(secret, timestamp)` and `HMAC(secret, "nonce:expires:difficulty")`.
> v1 adds the two context prefixes above (domain separation). Everything else is as sketched.

## 2. Keyed fast path — `X-Gate-Token`

```
X-Gate-Token: <ts>.<hex HMAC-SHA256(secret, "cadencegate/v1/token:" + <ts>)>
```

- `<ts>` is Unix seconds in decimal, 1–12 digits.
- Valid when the MAC matches **and** `|now − ts| ≤ window` (default 300 s). The MAC is compared before
  the window is checked, so the timing of a rejection does not reveal which test failed.
- Anything malformed (no dot, non-digits, wrong MAC length, non-hex, over 128 characters) is invalid and
  never raises.
- A valid token gets `200 {"access":"granted","via":"token"}`. A token header that fails counts as one
  failure for the client (section 4) and gets a 401 with a challenge; the server does not then look at
  PoW headers on that request.

The token is a short-lived bearer credential: anyone who copies it can use it inside the window.
Send it only over TLS (terminate TLS in front of the gate).

## 3. Stateless proof of work

### 3.1 Challenge

```
X-Gate-Challenge: <nonce>.<expires>.<difficulty>.<sig>
sig = hex HMAC-SHA256(secret, "cadencegate/v1/challenge:" + nonce + ":" + expires + ":" + difficulty)
```

| Field | Format |
|---|---|
| `nonce` | 16 bytes from the OS CSPRNG, 32 lowercase hex characters |
| `expires` | Unix seconds when it stops being accepted (mint time + TTL, default 120 s) |
| `difficulty` | required leading zero bits, 1–32 |

The server keeps **no copy** of a challenge. Because the signature covers every field, a client
cannot lower the difficulty, extend the expiry or invent a nonce.

`GET /challenge` returns one (200). Any gated request (`/protected`, or any proxied path in upstream mode) that does not pass returns one (401) in the
`X-Gate-Challenge` header and in the JSON body:

```json
{"challenge":{"nonce":"…","expires":1800000120,"difficulty_bits":16,"sig":"…",
  "algorithm":"sha256(nonce ':' solution) leading zero bits"},
 "header":"<nonce>.<expires>.<difficulty>.<sig>","error":"authentication required"}
```

### 3.2 Solution

The client finds a non-negative integer `solution` (decimal, < 2^64, no leading `+`) such that

```
SHA-256( nonce + ":" + decimal(solution) )  has at least `difficulty` leading zero bits
```

and sends both headers back:

```
X-Gate-Challenge: <nonce>.<expires>.<difficulty>.<sig>
X-Gate-Solution: <solution>
```

Expected client work is 2^difficulty hashes. Verification is one HMAC plus one SHA-256.
The reference solvers count up from 0, so they return the smallest solution; Python and Rust agree on
it exactly (interop test).

### 3.3 Verification order and results

`ok`, or the first failing check:

1. `malformed` — nonce not 32 lowercase hex, difficulty outside 1–32, sig not 64 hex, solution not a
   decimal integer below 2^64
2. `bad_signature` — HMAC mismatch (also: wrong secret, edited field)
3. `expired` — `now > expires`
4. `too_easy` — difficulty below what the server currently requires for this client (section 4)
5. `insufficient_work` — the hash does not have enough leading zero bits
6. `replayed` — the nonce was already spent (server-side only, section 3.4)

### 3.4 Replay cache (the one bounded piece of state)

A purely stateless check would let one solution be reused until it expires. Both servers therefore keep
a **spent-nonce set** capped at 50,000 entries; entries leave when their challenge expires, and the
oldest are dropped when the set is full. One solved challenge buys one request. The cap bounds memory
(about 50,000 × ~100 bytes in the worst case); an attacker who floods solved challenges to push old
nonces out has already paid 2^difficulty hashes per entry.

## 4. Adaptive difficulty and tarpit escalation

Per client IP the server tracks recent failures (invalid token, failed PoW):

- next difficulty = `min(max_difficulty, base_difficulty + failures)` (defaults 16 and 24)
- failures are forgotten 600 s after the last one
- at `tarpit_after_failures` (default 8) the client's gated requests (`/protected`, or every proxied
  path in upstream mode) go to the tarpit
- the table holds at most 10,000 clients; the least recently seen is dropped

This table is bounded and affects only *minting* and the `too_easy` check; challenges themselves stay
stateless.

**Client identity.** The client is the TCP peer address. When the peer is listed in `trusted_proxies`
(`--trusted-proxies IP,IP`) and the request carries `X-Forwarded-For`, the client is the **last** entry
of that header (the hop the trusted proxy itself appended), if it parses as an IP address; otherwise the
peer address is used. `X-Forwarded-For` from any other peer is ignored, so clients cannot choose their
own identity. Challenges are not bound to an IP: replay is stopped by the spent-nonce set (section 3.4).

## 5. Tarpit

### 5.1 Who goes there

- **Decoy paths** that only scanners ask for: `/.env`, `/.git/config`, `/wp-login.php`, `/wp-admin`,
  `/xmlrpc.php`, `/admin`, `/phpmyadmin`, `/config.php`, `/.aws/credentials`, `/server-status`,
  `/config.json`, `/.git` (exact match or any sub-path, case-insensitive). Configurable in code.
- Clients over the failure limit (section 4) asking for a gated path.

### 5.2 What they get

```
HTTP/1.1 200 OK
Content-Type: text/html
Transfer-Encoding: chunked
Cache-Control: no-store

<size-hex>\r\n<filler>\r\n      repeated, one chunk per pacing delay
0\r\n\r\n                       when tarpit_max_seconds is reached
```

Filler is `chunk_bytes` (default 8) random lowercase hex characters per chunk — plain text, no markup,
no scripts, nothing executable. The client is never redirected or sent any payload.

### 5.3 Pacing profiles (tunable sequencing)

Each connection draws its delays from one profile, given as a spec string:

| Spec | Behaviour |
|---|---|
| `fixed:<ms>` | constant interval (baseline) |
| `random:<min>-<max>` | each delay uniform in [min, max] ms from the OS CSPRNG |
| `stutter[:bn,bms,pause,tn,tms]` | `bn` chunks `bms` apart, one `pause`, `tn` chunks `tms` apart, repeat; default `5,40,4000,8,900` — looks like a congested backend |
| `custom:<ms>,<ms>,…` | user-directed pattern, looped, e.g. `custom:50,50,1200,100,3000` |
| `…~<pct>` | (stutter, custom) move each delay by up to ±pct % with the CSPRNG, pct 0–90 |

Rules (same in both languages): each delay 0–60,000 ms; custom has 1–256 steps; one period must wait
at least 10 ms in total (so filler never streams at full speed); `fixed` and `random` take no `~pct`.
Without jitter, `fixed`, `stutter` and `custom` are deterministic, and Python and Rust produce identical
sequences (interop test).

Why random breaks help: a constant drip is easy for a scanner to fingerprint and drop. CSPRNG-jittered
or stutter pacing looks like a slow real server, which keeps automated tools waiting on their own
timeouts and worker slots longer. The *cryptographic* hardness still comes from SHA-256 and the HMAC
signatures; pacing is about the attacker's time, not about secrecy.

### 5.4 Defender limits

| Limit | Default |
|---|---|
| tarpit connections at once (`tarpit_max_conns`) | 512; beyond it the server answers `503 {"error":"busy"}` immediately |
| tarpit lifetime (`tarpit_max_seconds`) | 600 s, then the terminating chunk is sent and the socket closed |
| stalled write (`write_timeout`) | 30 s, then the connection is dropped |
| all connections (`max_connections`) | 2048 |
| request head size / read time | 8192 bytes (431) / 10 s |

Python holds tarpits as asyncio tasks; Rust holds them as non-blocking sockets in one timer-heap thread.
Shutdown (SIGINT/SIGTERM, or `stop()`/`shutdown()` in code) closes every socket, tarpits included.

## 6. Routes

| Request | Response |
|---|---|
| `GET /health` | 200, JSON counters (`requests`, `fast_path`, `pow_passed`, `pow_failed`, `challenges`, `tarpit_active`, `tarpit_total`, `tarpit_rejected_full`, `tarpit_bytes`, `connections_rejected`, `proxied`, `upstream_errors`, …) |
| `GET /challenge` | 200, signed challenge for this client's current difficulty |
| `GET /protected` | 200 via token or solved PoW; tarpit if over the failure limit; else 401 + challenge |
| decoy path, any method | tarpit |
| non-GET elsewhere | 405 |
| malformed request line / header | 400 |
| head over 8192 bytes | 431 |
| anything else | 404 |

Every non-tarpit response the gate itself writes is `Connection: close` JSON with `Cache-Control: no-store`.

### 6.1 Upstream (reverse-proxy) mode

Started with `--upstream HOST:PORT` (`upstream` in code), the gate sits in front of an origin:

| Request | Response |
|---|---|
| decoy path, any method | tarpit |
| `GET /health`, `GET /challenge` | answered by the gate, as above |
| `GET HEAD POST PUT PATCH DELETE OPTIONS` on any other path | the gate check of section 7; on a pass the request is forwarded and the origin's response relayed byte for byte |
| any other method | 405 |
| passed, but `Transfer-Encoding` on the request | 411 (v1 forwards `Content-Length` bodies only) |
| passed, body over `max_body_bytes` (1 MiB) | 413 |
| origin unreachable or failing before any byte is relayed | 502 |

What the origin receives: the original request line (method, full target with query string, `HTTP/1.1`),
every request header in the original order **except** the hop-by-hop set (`Connection`, `Keep-Alive`,
`Proxy-Connection`, `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`, `Upgrade`), any
incoming `Content-Length` and `X-Forwarded-For`, and the gate's own `X-Gate-Token`, `X-Gate-Challenge`
and `X-Gate-Solution`; then `X-Forwarded-For: <client>` (section 4), `Content-Length: <n>` when the
request had a body or a `Content-Length` header, and `Connection: close`; then the body. Python and Rust
produce byte-identical upstream requests (interop test). Each upstream connect, read and write has a
30 s timeout (`upstream_timeout`).

## 7. Routing order (also the SCRAWL policy)

```
decoy path            -> tarpit
over failure limit    -> tarpit
X-Gate-Token present  -> valid ? fast path : challenge (+1 failure)
PoW headers present   -> ok ? PoW pass : challenge (+1 failure)
otherwise             -> challenge
```

`scrawl/gate_policy.scrawl` encodes this with four verdict registers (token valid, PoW valid, decoy,
over limit) and yields 1 fast path, 2 PoW pass, 3 tarpit, 4 challenge. "PoW valid" means PoW headers
were checked and passed with no token header on the request, which is how both servers behave.

## 8. Known limits of v1

- PoW costs are for CPU reference solvers. A GPU or optimized SHA-256 solver is much faster per hash,
  so pick difficulty for the attacker you expect, and treat PoW as rate shaping, not as a lock.
- Client identity is the TCP peer IP, or the last `X-Forwarded-For` hop from a configured trusted proxy
  (section 4). Many users behind one NAT share one identity, and so share failure counts.
- Upstream mode opens one origin connection per request (no keep-alive pooling) and does not forward
  chunked request bodies or WebSocket upgrades.
- The Rust server reads request heads on a fixed worker pool (32 threads by default) with a 10 s
  total head deadline, so many deliberately slow head senders can delay other clients by up to that
  long; the Python asyncio server has no such pool. A v2 can move head reading onto the non-blocking
  tarpit thread.
- HTTP/1.1 only, one request per connection, no TLS (put TLS in front).
