# CadenceGate — Technical Guide

The engineering reference for CadenceGate v1: what it defends against and what it does not, the wire
protocol, the tarpit and pacing engine, how the Python and Rust servers work inside, the interop
contract, the SCRAWL layer, and how to deploy it.

Author: Michael L. McKnight (ML), ML Innovations Research Lab · <ml.innovations.research.lab@gmail.com>
· MIT License · https://github.com/ZodiacDog/CadenceGate. `SPEC.md` is the normative protocol; this
guide explains it. Every number quoted here comes from a run recorded in the README or `demo/DEMO_RESULTS.md`.

---

## 1. Design philosophy and threat model

### 1.1 The idea

Most layer-7 abuse is cheap for the attacker and expensive for the defender. A login attempt costs a bot
one HTTP request, and costs the origin a password hash, a database round trip and a worker slot. A `429
Too Many Requests` doesn't change that: the bot just retries, often from more addresses, and the origin
still parses every request.

CadenceGate turns that around with three mechanisms that are each cheap for the defender:

1. **A keyed fast path.** Clients you trust (your own apps, partners, signed-in sessions issued by your
   auth service) carry an HMAC-SHA256 token. Checking one is a single HMAC and a constant-time compare,
   about a microsecond, and it needs no database or session store.
2. **A stateless proof-of-work gate.** Anyone else gets a signed challenge and must find a SHA-256 partial
   preimage before the request reaches the origin. Minting and verifying are one HMAC plus one SHA-256.
   Solving costs about 2^bits hashes, and the difficulty rises with every failure.
3. **An adaptive tarpit.** Scanners asking for decoy paths, and clients that keep failing, get a slow,
   chunked, harmless drip. Their tools sit waiting on their own timeouts while the defender holds a
   socket and a small struct (Rust) or a coroutine (Python).

The name is the third idea: the drip's **cadence** (fixed, random, stutter or custom) is tunable, and a
non-uniform cadence is harder to fingerprint.

### 1.2 What CadenceGate stops or slows

| Threat | Mechanism | Evidence |
|---|---|---|
| Credential stuffing / brute force | Every attempt needs a solved PoW; failures raise the difficulty and then tarpit | demo attack 1 |
| Parallel scraping of APIs and content | No token and no solved PoW means a 401 with a challenge; the origin never sees the request | demo attack 2 |
| Layer-7 floods aimed at expensive endpoints | Same: the gate answers in microseconds, the origin does no work | demo attack 3 |
| Recon and vulnerability scanning | Decoy paths (`/.env`, `/.git/config`, `/wp-login.php`, …) go straight to the tarpit | demo attack 4 |
| Forged, expired or replayed tokens and PoW | HMAC check, ±300 s window, signed difficulty, spent-nonce set; each failure counts | demo attack 5, unit + interop tests |

### 1.3 What it does not stop (by design)

- **Volumetric L3/L4 floods** (SYN floods, UDP amplification, saturated links). These never reach an HTTP
  parser. Use your provider's network DDoS protection (Cloudflare, AWS Shield, Google Cloud Armor and so
  on) and SYN cookies at the kernel.
- **GPU or ASIC PoW farms.** The reference solvers are single-core CPU code. A GPU computes SHA-256 far
  faster, so at a fixed difficulty a well-funded attacker pays much less per request. PoW here is a
  **cost and rate shaper, not a wall**. The adaptive difficulty and the tarpit still apply to failures.
- **Attacks inside an authenticated session.** If an attacker holds a valid token, they are on the fast
  path. Token issuance, scope and revocation belong to your auth system; CadenceGate only checks the MAC
  and the time window.
- **Application bugs** (SQL injection, SSRF, broken access control). CadenceGate is a friction layer in
  front of real authentication and a real WAF, not a replacement for either.
- **Very large distributed botnets.** Failure counting is per client address. Ten thousand addresses each
  making a few attempts never reach the tarpit threshold; each still pays the PoW for every request that
  gets through.

### 1.4 How to layer it

```
Internet
  -> network DDoS protection / CDN (L3/L4, TLS, caching)          e.g. Cloudflare
  -> TLS terminator + static routing                              e.g. Nginx or Caddy
  -> CadenceGate (upstream mode)                                  token / PoW / tarpit
  -> your application and its own authentication                  origin
```

---

## 2. Wire protocol and cryptographic primitives

### 2.1 Secret and domain separation

One shared secret of at least 16 bytes (32 random bytes from `cadencegate keygen` is recommended). It is
supplied as hex through `--secret-hex`, `--secret-file` (Python) or `CADENCEGATE_SECRET`. Every MAC is
HMAC-SHA256 over ASCII text that starts with a context string:

| Context | Used for |
|---|---|
| `cadencegate/v1/token:` | fast-path tokens |
| `cadencegate/v1/challenge:` | PoW challenge signatures |

Because the contexts differ, a token MAC can never be presented as a challenge signature or the reverse.
Rotating the secret (restarting with a new one) invalidates every outstanding token and challenge.

### 2.2 Fast-path token

```
X-Gate-Token: <ts>.<hex HMAC-SHA256(secret, "cadencegate/v1/token:" + <ts>)>
```

- `ts` is Unix seconds as a decimal integer. The token is accepted when `|now - ts| <= 300` (`token_window`).
- The MAC is 64 hex characters. Verification accepts either case and compares in constant time:
  `hmac.compare_digest` in Python; in Rust an XOR fold over all bytes, passed through
  `std::hint::black_box` so the optimizer cannot turn it into an early exit.
- Tokens are bearer credentials: anyone holding one can use it until it ages out. Mint them in your auth
  service, give them to clients over TLS, and keep the window short.

Example (from the unit tests: secret `00112233…eeff`, `ts = 1800000000`): the token is
`1800000000.` followed by the hex HMAC of `cadencegate/v1/token:1800000000`. Python and Rust produce
byte-identical tokens (interop test `test_tokens_are_byte_identical`).

### 2.3 Stateless proof-of-work

Challenge, sent in `X-Gate-Challenge` and in the 401 JSON body:

```
<nonce>.<expires>.<difficulty>.<sig>
nonce      = 16 bytes from the OS CSPRNG, 32 lowercase hex characters
expires    = Unix seconds (mint time + challenge_ttl, default 120 s)
difficulty = required leading zero bits, 1..32
sig        = hex HMAC-SHA256(secret, "cadencegate/v1/challenge:" + nonce + ":" + expires + ":" + difficulty)
```

Solution: the client finds the smallest (or any) unsigned integer `s` such that
`SHA-256(nonce + ":" + decimal(s))` has at least `difficulty` leading zero bits, then retries the
request with both `X-Gate-Challenge` (unchanged) and `X-Gate-Solution: <s>`.

The server keeps **no record of challenges it has issued**. The signature proves the challenge came from
this server, the signed `expires` bounds its life, and the signed `difficulty` stops a client from
lowering it. Verification order, where the first failure wins:

1. `malformed`: bad shape, bad hex, solution not 1–20 decimal digits
2. `bad_signature`: the HMAC doesn't match (also catches tampered difficulty or expiry)
3. `expired`
4. `too_easy`: the signed difficulty is below what this client currently needs (adaptive difficulty)
5. `insufficient_work`: the hash doesn't have enough leading zero bits
6. `replayed`: the nonce is already in the spent set

Cost asymmetry: solving takes on average 2^difficulty hashes; verifying takes one HMAC and one SHA-256.

| bits | expected hashes |
|---|---|
| 12 | 4,096 |
| 16 | 65,536 |
| 18 | 262,144 |
| 20 | 1,048,576 |
| 24 | 16,777,216 |

The README's benchmark table has the measured solve and verify times on the reference machine.

### 2.4 Replay window, and why there is no IP binding

The **spent-nonce set** (`ReplayCache`) holds each successfully used nonce until its challenge expires,
up to 50,000 entries. When it is full the oldest entry is dropped. One solved challenge buys exactly one
request. Flooding the set to push old nonces out would cost the attacker 2^difficulty hashes per entry.

Challenges are **not bound to the client's IP address** in v1. Binding would break clients whose address
changes between fetching and solving (mobile networks, dual-stack, rotating NAT pools), and the spent-nonce
set already stops reuse. What *is* per client is the adaptive difficulty (section 3.3).

---

## 3. The adaptive tarpit and the cadence engine

### 3.1 Who is tarpitted

- Requests for **decoy paths** (any method): `/.env`, `/.git/config`, `/.git/…`, `/wp-login.php`,
  `/wp-admin`, `/xmlrpc.php`, `/admin`, `/phpmyadmin`, `/config.php`, `/config.json`,
  `/.aws/credentials`, `/server-status`. Matching is case-insensitive, on the exact path or any sub-path.
- Clients with at least `tarpit_after_failures` (default 8) recent failures, on any gated path.

### 3.2 What the tarpit sends

`HTTP/1.1 200 OK`, `Transfer-Encoding: chunked`, then one chunk of `chunk_bytes` (default 8) random
lowercase hex characters per pacing delay, until `tarpit_max_seconds` (default 600 s). The final `0`
chunk is then sent and the socket closed. It is plain filler text: no markup, scripts, redirects or
anything executable. A `200` with a body that keeps arriving is exactly what keeps naive scanners waiting.

Defender limits: at most `tarpit_max_conns` (512) tarpits at once, after which the gate answers `503`
immediately; a 30 s write-stall limit; a 2048 total connection cap; an 8192-byte request head (431);
and a 10 s head read deadline.

### 3.3 Adaptive difficulty

Per client (section 7.2 explains how the client address is decided):

```
difficulty(client) = min(max_difficulty, base_difficulty + failures)      defaults: base 16, max 24
failures           = invalid tokens + failed PoW attempts, forgotten 600 s after the last one
tarpit             when failures >= tarpit_after_failures (8)
```

The table is an LRU capped at 10,000 clients. Requests that simply carry no credentials are not
failures, so a browser that fetches a challenge is not penalized.

### 3.4 Pacing profiles

A profile is an endless iterator of delays in milliseconds. The same grammar is used in both languages:

| Spec | Math |
|---|---|
| `fixed:<ms>` | `d_k = ms` |
| `random:<min>-<max>` | `d_k` uniform in `[min, max]`, drawn from the OS CSPRNG (`secrets.randbelow` / `/dev/urandom` with rejection sampling in Rust, so there is no modulo bias) |
| `stutter[:bn,bms,pause,tn,tms]` | the period is `bn` delays of `bms`, one `pause`, then `tn` delays of `tms`, repeated. The default `5,40,4000,8,900` gives a 13.4 s period (5×40 + 4000 + 8×900 ms): a quick burst, a stall, then a trickle, which looks like a congested backend |
| `custom:<ms>,<ms>,…` | the listed delays, looped (1–256 steps) |
| `…~<pct>` | stutter and custom only: each delay `d` becomes `d - span + U[0, 2·span]` with `span = ⌊d·pct/100⌋`, clamped at 0; `pct` is 0–90 |

Validation (identical in Python and Rust): every delay 0–60,000 ms, and one period must wait at least
10 ms in total, so no profile can make the gate stream filler at full speed.

**Determinism.** v1 has no seeded PRNG. Profiles are either deterministic (`fixed`, `stutter` and `custom`
without jitter) or use the OS CSPRNG (`random` and any `~pct`). The deterministic profiles produce
identical sequences in Python and Rust (interop test); CSPRNG profiles are checked for bounds. A seeded,
reproducible jitter mode would be easy to add, but it was left out on purpose: a predictable "random"
drip is precisely what a fingerprinting scanner could learn.

### 3.5 Why a non-uniform cadence beats fingerprinting

A tarpit that sends one byte every second has a signature. A scanner can measure inter-chunk gaps on the
first few chunks, recognize the pattern and drop the connection, or blocklist the host in its target list.
Real overloaded servers are bursty: some data arrives quickly, then they stall, then they trickle.
`stutter` imitates that, and CSPRNG jitter removes the exact repetition, so the only reliable way for a
tool to tell CadenceGate from a slow real server is to wait, which is what we want. Pacing affects the
attacker's time, not secrecy: the cryptographic strength still comes from HMAC-SHA256 and SHA-256.

---

## 4. Python and Rust server internals

Both servers implement the same routes, limits and wire format (SPEC §5–§7).

| | Python (`python/server.py`) | Rust (`rust/src/server.rs`) |
|---|---|---|
| Dependencies | standard library only | `std` only, no crates (own SHA-256/HMAC, tested against NIST and RFC 4231 vectors) |
| Concurrency | one asyncio event loop; one task per connection | one blocking acceptor thread, a fixed pool of request workers (default 32), one tarpit scheduler thread |
| Tarpit holding | one coroutine sleeping between chunks | every tarpit socket is set non-blocking and held in one thread's timer heap (`BinaryHeap` of due times); holding costs a socket and a small struct, not a thread |
| Upstream proxying | `asyncio.open_connection` per request, streamed relay | `TcpStream::connect_timeout` per request on the worker thread, streamed relay |
| Shared state | plain objects on the event loop | `Mutex` around the replay and adaptive tables (poison-tolerant), atomics for counters |
| Shutdown | SIGINT/SIGTERM set a stop event; every writer transport is aborted, then tasks are cancelled and awaited | SIGINT/SIGTERM set an atomic flag; the acceptor is woken by one local connect, the workers drain, and the tarpit thread drops every socket |

**Memory per held tarpit connection.** Measured by `python/bench.py`, which holds N connections and reads
the server's RSS. The README's benchmark section has the figures for both servers. The Rust server stays
in the low single-digit KiB per connection because a tarpit is a heap entry, while each Python tarpit is
a coroutine with its stream objects. Kernel socket buffers are not counted in RSS for either server.

**Socket lifecycle (Rust).** accept, then a worker reads the head (10 s deadline, 8192-byte cap) and routes:
- a gate response is written and the socket closed;
- a proxied request is forwarded and relayed until the origin closes, then the socket is closed;
- a tarpit socket is handed through a channel to the tarpit thread. That thread writes each chunk without
  blocking, schedules the next chunk from the profile, and drops the socket at its deadline or after a
  30 s stall.

A `ConnGuard` decrements the open-connection count when the socket is finally dropped, wherever that
happens.

**Known asymmetry.** The Rust worker pool reads request heads with blocking reads. Many deliberately slow
head senders can therefore occupy workers for up to the 10 s head deadline. The asyncio server has no
pool to exhaust. Moving head reads onto the non-blocking machinery is the main v2 item for the Rust server.

**Latency note from the demo.** The legitimate client's median round trip through the Rust gate stayed
below one millisecond during every attack. Through the Python gate it rose under the flood attacks
because a single event loop serves both the attackers' 401s and the legit requests. Use the Rust server
when a flood is expected.

---

## 5. Cross-language interoperability contract

The contract is `SPEC.md`. These are tested for byte equality between Python and Rust
(`interop/test_interop.py`, 13 tests, run in CI against the release binary):

| Property | Test |
|---|---|
| Tokens from the same secret and timestamp are identical | `test_tokens_are_byte_identical` |
| Tokens cross-verify; a tampered token fails in both | `test_python_token_verifies_in_rust_and_back` |
| Challenge signatures from the same nonce/expiry/difficulty are identical | `test_challenge_signatures_identical` |
| Python mints → Rust solves → Python verifies, and Rust finds the same smallest solution | `test_python_challenge_solved_by_rust_verified_by_python` |
| Rust mints → Python solves → both verify | `test_rust_challenge_solved_by_python_verified_by_rust` |
| Lowered difficulty / different secret rejected by both | `test_tampered_challenge_rejected_by_both` |
| Deterministic pacing sequences identical; random ones in bounds; the same bad specs rejected | `test_deterministic_sequences_identical`, `test_random_sequences_in_bounds_both`, `test_bad_specs_rejected_by_both` |
| Python client ↔ Rust server and Rust client ↔ Python server, live, by token and by PoW | `test_python_client_against_rust_server`, `test_rust_client_against_python_server` |
| Same tarpit framing, chunk size and chunk count | `test_tarpit_wire_format_same_on_both_servers` |
| In upstream mode, both send the origin byte-identical requests and relay identical responses | `test_upstream_mode_forwards_identical_bytes` |

So you can mint tokens in a Python service and verify them in the Rust gate, or the reverse, and you can
swap one gate engine for the other without touching clients or the origin.

---

## 6. SCRAWL v1.4.0 integration

[SCRAWL](https://github.com/ZodiacDog/SCRAWL-v1.1) is ML's agent-to-agent language. ROSETTA is its
readable text form, and SYNAPSE is its compact binary frame. CadenceGate uses it for the parts that are
**policy and coordination**, not cryptography (the SCRAWL VM has no hash opcodes):

| Program | What it does | Instructions | SYNAPSE frame | Equivalent JSON |
|---|---|---|---|---|
| `scrawl/gate_policy.scrawl` | the routing order of SPEC §7 as a program: four verdict registers in, the route out (1 fast path, 2 PoW pass, 3 tarpit, 4 challenge) | 17 | 116 B | 119 B |
| `scrawl/gate_consensus.scrawl` | three gate nodes vote whether to tarpit a client (quorum 0.66; 2 approve, 1 reject gives yes) | 10 | 94 B | 237 B |
| `scrawl/gate_heartbeat.scrawl` | gate-node liveness and identity heartbeat (the `Heartbeat at Cafe` idiom) | 1 | 26 B | 58 B |

`scrawl/policy_check.py` compiles each program with the real `rosetta` 1.4.0 compiler, runs it on the
SCRAWL VM, decompiles the frame and checks the round trip. It also runs `gate_policy` against all 16
verdict combinations and compares each result with the gate's own routing order. CI repeats this and checks
that the committed frames match a fresh compile.

Caveat: the policy frame is a whole executable program while its JSON comparison carries only a decision,
so that 2.5 % is not a like-for-like saving. The consensus and heartbeat rows compare like-for-like messages.

**Auditability vs opaque "neuralese".** Neuralese (see `neuralese/README.md`) is the research term for AI
agents exchanging raw vectors or KV caches instead of text. It is compact but unreadable, and Microsoft's
leadership has publicly argued for banning it. SYNAPSE frames are just as machine-first and compact, but
every frame decompiles to exact ROSETTA text, is deterministic, and can be hashed, signed and logged. A
multi-node CadenceGate cluster that coordinates tarpit decisions in SYNAPSE frames can be audited after
the fact; one that coordinated in latent vectors could not.

---

## 7. Production deployment guide

### 7.1 Topology

Run CadenceGate in **upstream mode** between your TLS terminator and your application:

```bash
export CADENCEGATE_SECRET=$(cadencegate keygen)        # store it in your secret manager
cadencegate serve --host 127.0.0.1 --port 8080 \
  --upstream 127.0.0.1:3000 --trusted-proxies 127.0.0.1 \
  --profile "stutter~25" --base-bits 16 --max-bits 22 --workers 64
```

(`cadencegate` is `rust/target/release/cadencegate`. The Python gate takes the same flags, without
`--workers`: `python3 python/cli.py serve …`.)

### 7.2 `X-Forwarded-For` trust boundary

Behind a proxy, every connection comes from the proxy, so without help all clients would share one
failure counter. With `--trusted-proxies`, the gate uses the **last** `X-Forwarded-For` entry when the
TCP peer is one of the listed addresses: that is the hop your own proxy appended. Headers from any other
peer are ignored, so clients cannot pick their identity. Make sure your proxy appends or overwrites the
header rather than passing a client-supplied one through as the last hop. The gate then forwards
`X-Forwarded-For: <client>` to the origin.

### 7.3 Nginx

```nginx
upstream cadencegate { server 127.0.0.1:8080; }

server {
    listen 443 ssl;
    server_name app.example.com;
    # ssl_certificate ...; ssl_certificate_key ...;

    location = /health { allow 127.0.0.1; deny all; proxy_pass http://cadencegate; }   # counters are not public

    location / {
        proxy_pass http://cadencegate;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;   # the real client becomes the last (only) hop
        proxy_buffering off;                             # let the tarpit drip reach the client
        proxy_read_timeout 75s;                          # longer than the longest pacing pause
    }
}
```

`proxy_buffering off` matters: with buffering on, Nginx would collect the drip itself and the scanner
would just see a slow response. Nginx also spends a connection on every tarpitted client, so size
`worker_connections` with `tarpit_max_conns` in mind.

### 7.4 Caddy

```caddy
app.example.com {
    @health path /health
    respond @health 403
    reverse_proxy 127.0.0.1:8080 {
        flush_interval -1      # stream responses (the tarpit drip) immediately
    }
}
```

Caddy adds the client address to `X-Forwarded-For` itself, so start the gate with
`--trusted-proxies 127.0.0.1`.

### 7.5 Cloudflare (or any CDN) in front

The TCP peer that Nginx sees is a Cloudflare edge address. Restore the real client address at Nginx
first, then pass it on:

```nginx
# set_real_ip_from <each Cloudflare range from https://www.cloudflare.com/ips/>;
real_ip_header CF-Connecting-IP;
proxy_set_header X-Forwarded-For $remote_addr;   # now the real client
```

Let the CDN absorb L3/L4 floods and cache static content. CadenceGate handles the dynamic L7 traffic that
reaches you.

### 7.6 Tuning

| Knob | Default | Guidance |
|---|---|---|
| `--base-bits` | 16 | Start where a browser or mobile client solves in well under a second on your slowest supported device. Every extra bit doubles the expected work. |
| `--max-bits` | 24 | The ceiling for repeat offenders. At 24 bits the expected work is 2^24 hashes, which is heavy for a CPU client. |
| `--tarpit-after` | 8 | Lower it for login endpoints, raise it if many legitimate users share a NAT. |
| `--max-tarpit` | 512 | Bounded by your file-descriptor limit and the proxy's connections. Beyond it the gate answers 503 cheaply. |
| `--tarpit-seconds` | 600 | How long one scanner connection is held. |
| `--profile` | `stutter` | Add jitter (`stutter~25`) for production; use `fixed:…` only for tests. |
| `--workers` (Rust) | 32 | Size for concurrent *proxied* requests (each holds a worker until the origin answers), not for tarpits. |

Issue fast-path tokens from your auth service to signed-in users and first-party clients, so that real
traffic never pays PoW. Rotate the secret on a schedule; clients simply fetch new tokens.

### 7.7 Observability

`GET /health` returns JSON counters:
- `requests`, `fast_path`, `pow_passed`, `pow_failed`, `challenges`;
- `tarpit_active`, `tarpit_total`, `tarpit_rejected_full`, `tarpit_bytes`;
- `connections_rejected`, `proxied`, `upstream_errors`;
- `uptime_s`, `tarpit_profile`, `implementation`.

Scrape it from the host (and keep it private, as in 7.3). Alert on:
- `upstream_errors` growing (the origin is down);
- `tarpit_rejected_full` growing (raise `--max-tarpit` or investigate);
- a sudden rise in `pow_failed` (an active attack).

### 7.8 Checklist

- [ ] TLS terminates in front of the gate; the gate listens on loopback or a private interface.
- [ ] `CADENCEGATE_SECRET` comes from a secret manager and is never logged.
- [ ] `--trusted-proxies` lists only your own proxy addresses.
- [ ] `/health` is not reachable from the internet.
- [ ] `proxy_buffering off` (Nginx) or `flush_interval -1` (Caddy) is set.
- [ ] Network DDoS protection is in front of everything.
- [ ] Tokens are minted by your auth service with a short window.
