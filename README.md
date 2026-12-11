# CadenceGate

**Make abusive traffic pay, wait, and go away, while trusted users pass in under a millisecond.**

CadenceGate is a defensive HTTP gate that sits in front of your application. It combines three things:

- a **keyed HMAC fast path** for clients you trust;
- a **stateless SHA-256 proof-of-work gate** for everyone else;
- an **adaptive tarpit** whose drip cadence can be tuned (`fixed`, `random`, `stutter`, `custom`).

It is implemented twice, in Python (standard library only) and Rust (`std` only, zero crates), and the two
are byte-for-byte interoperable. The routing policy and multi-node coordination are also expressed as
auditable [SCRAWL](https://github.com/ZodiacDog/SCRAWL-v1.1) frames.

[![CI](https://github.com/ZodiacDog/CadenceGate/actions/workflows/ci.yml/badge.svg)](https://github.com/ZodiacDog/CadenceGate/actions/workflows/ci.yml)
![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)
![Python 3.10–3.13](https://img.shields.io/badge/python-3.10%E2%80%933.13-blue.svg)
![Rust: std only](https://img.shields.io/badge/rust-std%20only-orange.svg)
![Dependencies: 0](https://img.shields.io/badge/dependencies-0-brightgreen.svg)
![Status: v1.0.0](https://img.shields.io/badge/status-v1.0.0-informational.svg)

By **Michael L. McKnight (ML)**, ML Innovations Research Lab.

```mermaid
flowchart LR
    C[Client] --> G{CadenceGate}
    G -- "decoy path (/.env, /wp-login.php, ...)" --> T[(Tarpit: slow chunked drip, tunable cadence)]
    G -- "too many failures" --> T
    G -- "valid X-Gate-Token (HMAC, ~1 µs)" --> O[Your origin]
    G -- "solved, unexpired, unreplayed PoW" --> O
    G -- "anything else" --> P[401 + signed challenge]
    G -. "/health counters" .-> M[Monitoring]
    N1[(gate node)] <-. "SCRAWL SYNAPSE frames: quorum vote, heartbeat" .-> N2[(gate node)]
```

---

## Contents

- [How CadenceGate improves your systems](#how-cadencegate-improves-your-systems)
- [Side-by-side 5-attack demo](#side-by-side-5-attack-demo)
- [Verified benchmarks](#verified-benchmarks)
- [Quick start](#quick-start)
- [Repository map](#repository-map)
- [Verification, Code Cleaner and security audit](#verification-code-cleaner-and-security-audit)
- [Neuralese note](#neuralese-note)
- [Known v1 limits](#known-v1-limits)
- [Contact, credits and license](#contact-credits-and-license)

Deeper material: the wire protocol is in [`SPEC.md`](SPEC.md), and the engineering reference (threat
model, internals, deployment behind Nginx, Caddy or Cloudflare) is in [`docs/TECHNICAL_GUIDE.md`](docs/TECHNICAL_GUIDE.md).

---

## How CadenceGate improves your systems

**1. It protects origin CPU, database pools and worker slots.**
Every request a bot sends to `/login` or `/search` normally costs your origin a password hash, a query
and a thread. Behind CadenceGate, a request without a valid token or a solved proof-of-work never
reaches the origin; the gate answers it with a signed challenge in microseconds.
- In the demo the origin's CPU over a 2-second credential-stuffing attack fell from **14.36 s to 0.34 s**.
- Under a scraping attack it fell from **2.51 s to 0.08 s**, with the gate absorbing **24,096** requests
  the origin never saw.

**2. It raises attacker cost asymmetrically instead of handing out free 429 retries.**
A rate limiter's 429 costs the attacker nothing; it simply retries. CadenceGate makes each attempt cost
work, and repeat offenders pay more and more:
- Each unauthenticated request must carry a solved SHA-256 puzzle: about 2^16 hashes at the default
  difficulty, while checking it costs the defender one HMAC and one hash.
- Every failure raises that client's difficulty by one bit, up to 24.
- After 8 failures the client is tarpitted: its tools sit on a slow, plausible-looking drip until their
  own timeouts fire.
- Scanners probing `/.env` or `/.git/config` go straight to the tarpit.
- Measured on one core: a 16-bit puzzle takes **48.7 ms** to solve on average in Python and is verified
  in **6.25 µs**, a 7,785× asymmetry. In Rust the solve takes 21.95 ms and the verify 1.403 µs.

**3. It keeps trusted users fast while an attack is running.**
Your own apps, partners and signed-in users carry an HMAC token minted by your auth service. Checking it
takes **0.79 µs** in Rust and needs no session store or database lookup. In the demo, a token-holding
client sending a request every 20 ms during all five attacks got:
- **100% success** with a median round trip of **0.49–0.58 ms** through the Rust gate;
- without the gate, a median of up to **60 ms** under the flood, because the origin itself was saturated.

**4. It adds zero supply-chain attack surface.**
- The Python build is standard library only.
- The Rust build has no crates: SHA-256 and HMAC live in one ~320-line module (`rust/src/crypto.rs`, tests included), checked against the
  NIST and RFC 4231 vectors.
- There is no `requirements.txt` or dependency tree to audit, and nothing that can be typosquatted.

**5. Drop-in Python/Rust interoperability.**
Tokens, challenges, pacing sequences and even the bytes forwarded to your origin are identical between
the two builds (13 interop tests in CI). You can mint tokens in a Python service, gate traffic with the
Rust binary, and switch engines without touching clients or the origin.

**6. It works as a reverse proxy, with a sound trust boundary.**
Run `cadencegate serve --upstream 127.0.0.1:3000`:
- every non-gate path is checked, and what passes is forwarded with the `X-Gate-*` headers removed and
  `X-Forwarded-For` set;
- behind Nginx, Caddy or a CDN, `--trusted-proxies` makes failure counting per real client, and the gate
  never trusts a client-supplied header.

**7. It coordinates multiple nodes with auditable policy.**
The routing decision is also a 116-byte SCRAWL program, checked against the gate's logic on all 16
verdict combinations. Gate nodes can agree to tarpit a client with a 94-byte quorum frame (JSON: 237 B)
and send heartbeats in 26 bytes. Unlike opaque AI-to-AI "neuralese", every frame decompiles to exact
text for review.

**8. It bounds its own resources.**
The defender has hard limits on tarpit connections (512, then a cheap 503), tarpit lifetime (600 s),
stalled writes (30 s), total connections (2048), header size (8 KiB) and header time (10 s). The replay
and adaptive tables are LRU-capped. Holding a tarpitted connection costs about **0.9–5 KiB** of RSS on
the Rust server.

---

## Side-by-side 5-attack demo

The same origin (a small real HTTP app with `/login`, `/api/data`, `/search` and `/health`) faces the same
five automated attacks, first directly and then behind CadenceGate, with a token-holding legitimate
client running throughout. Everything happens on loopback; the attacker and the legit client have
separate source addresses (`127.0.0.3` and `127.0.0.2`).

```bash
(cd rust && cargo build --release)
python3 demo/side_by_side_demo.py                  # ~22 s, exits 0, leaves no processes behind
python3 demo/side_by_side_demo.py --engine python  # the same, with the Python gate
```

Measured on this repository's reference machine (Linux x86_64, 8 CPUs), Rust gate, 2 s per attack
(`demo/DEMO_RESULTS.md`):

| Attack | Attacker hits on origin (without → with) | Attacker useful req/s (without → with) | Attacker cost with CadenceGate | Origin CPU (without → with) | Legit token client: success, median latency (without → with) |
|---|---|---|---|---|---|
| 1. Credential stuffing (login flood, solves PoW) | 3,776 → 61 | 1,881/s → 25/s | tarpit 0 sockets / 0.0 s held; PoW 2.1 CPU-s | 14.36 s → 0.34 s | 100% (80/80), 4.89 ms → 100% (105/105), 0.58 ms |
| 2. Parallel API / content scraping | 7,456 → 0 | 3,712/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.51 s → 0.08 s | 100% (71/71), 8.60 ms → 100% (98/98), 0.50 ms |
| 3. Layer-7 request flood (/search) | 2,169 → 0 | 1,027/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.33 s → 0.08 s | 100% (27/27), 60.06 ms → 100% (98/98), 0.49 ms |
| 4. Recon & vulnerability path scanning | 8,352 → 0 | 4,168/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.54 s → 0.08 s | 100% (85/85), 3.89 ms → 100% (98/98), 0.51 ms |
| 5. Forged / expired / replayed token & PoW abuse | 7,517 → 0 | 3,751/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.50 s → 0.08 s | 100% (83/83), 4.33 ms → 100% (98/98), 0.56 ms |

With the **Python** gate (`demo/DEMO_RESULTS_python.md`), the origin was protected just as well: attacker
hits on origin were 66, 0, 0, 0 and 0. The legit medians were 0.81, 5.75, 10.91, 0.79 and 0.75 ms. One
asyncio loop slows under the two floods, which is why the Rust gate is the default.

Attack details, definitions and caveats (a single machine, a one-process attacker, a CPU-only PoW
solver) are in [`demo/README.md`](demo/README.md).

---

## Verified benchmarks

Measured on December 11, 2026 on the reference machine (Linux x86_64, 8 CPUs, Python 3.13.5, Rust 1.85.1
release build with LTO), after the rename. Reproduce them with `python3 python/bench.py` and
`rust/target/release/cadencegate bench`; raw results are in `python/bench_results_python_tarpit-*.json`
and `rust/bench_results_rust.json`.

**Keyed fast path, per operation**

| | Python | Rust |
|---|---|---|
| verify `X-Gate-Token` | 4.26 µs (234,497 ops/s) | 0.790 µs (1,266,513 ops/s) |
| mint `X-Gate-Token` | 2.03 µs | 0.835 µs |
| mint PoW challenge | 2.87 µs | 2.428 µs (includes a `/dev/urandom` read) |

**Proof-of-work asymmetry: attacker solve vs defender verify, single core**

| bits | build | trials | mean hashes | solve mean | solve median | verify | ratio |
|---|---|---|---|---|---|---|---|
| 12 | Python | 40 | 4,407 | 2.4 ms | 1.6 ms | 6.38 µs | 382× |
| 16 | Python | 20 | 88,201 | 48.7 ms | 33.6 ms | 6.25 µs | 7,785× |
| 18 | Python | 10 | 466,212 | 258.0 ms | 191.1 ms | 6.21 µs | 41,525× |
| 12 | Rust | 40 | 4,062 | 1.17 ms | 0.97 ms | 1.395 µs | 840× |
| 16 | Rust | 20 | 75,657 | 21.95 ms | 19.14 ms | 1.403 µs | 15,652× |
| 18 | Rust | 10 | 180,602 | 52.58 ms | 45.52 ms | 1.411 µs | 37,269× |

The expected work is 2^bits hashes (4,096, 65,536 and 262,144). With 10–40 trials the means scatter
around those values, as random search does. These are CPU reference solvers; a GPU is much faster, so
treat PoW as a cost and rate shaper, not a wall.

**Tarpit hold cost** (profile `fixed:1000`; `python/bench.py` holds N connections and samples the server)

| connections | Python RSS | KiB/conn | CPU | Rust RSS | KiB/conn | CPU |
|---|---|---|---|---|---|---|
| idle | 26.3 MiB | | | 2.9 MiB | | |
| 100 | 27.0 MiB | 7.8 | 0.20 % | 3.4 MiB | 5.0 | 0.20 % |
| 500 | 29.8 MiB | 7.2 | 1.40 % | 3.8 MiB | 1.8 | 0.40 % |
| 1000 | 33.5 MiB | 7.4 | 2.40 % | 4.1 MiB | 1.2 | 0.80 % |
| 2000 | 42.0 MiB | 8.1 | 5.00 % | 4.6 MiB | 0.9 | 1.80 % |

RSS is user-space memory; kernel socket buffers are not counted. The bench raises `--max-tarpit` to 2100
so the larger rows are not capped by the 512 default.

---

## Quick start

**Python** (3.10+, no packages):

```bash
cd python
export CADENCEGATE_SECRET=$(python3 cli.py keygen)
python3 cli.py serve --port 8080                                  # standalone: GET /protected is gated
python3 cli.py serve --port 8080 --upstream 127.0.0.1:3000        # reverse-proxy mode in front of an app
python3 cli.py client http://127.0.0.1:8080/protected             # token if it has the secret
python3 cli.py client --force-pow http://127.0.0.1:8080/protected # fetch, solve, retry
python3 cli.py sequence "stutter~25" -n 12                        # preview a tarpit cadence
curl -N http://127.0.0.1:8080/.env                                # watch the tarpit drip
```

**Rust** (stable toolchain, no crates):

```bash
cd rust && cargo build --release
export CADENCEGATE_SECRET=$(./target/release/cadencegate keygen)
./target/release/cadencegate serve --port 8080 --upstream 127.0.0.1:3000 \
    --trusted-proxies 127.0.0.1 --profile "stutter~25" --workers 64
./target/release/cadencegate client --force-pow http://127.0.0.1:8080/protected
```

Both CLIs share the same subcommands: `keygen`, `serve`, `mint-token`, `verify-token`, `mint-challenge`,
`solve`, `verify-solution`, `client`, `sequence` and `bench`.

**SCRAWL** (needs `rosetta` 1.4.0 from the [SCRAWL releases](https://github.com/ZodiacDog/SCRAWL-v1.1/releases)):

```bash
cd scrawl && python3 policy_check.py   # compile, run, decompile; 16-case policy table; frame vs JSON size
```

**Interop and everything else:**

```bash
(cd interop && python3 -m unittest -v test_interop.py)   # needs the Rust release binary
./verify_all.sh                                          # every check, logs in verification/
```

A client that wants to pass the gate either sends `X-Gate-Token: <ts>.<hmac>` or does this:
1. Read the `X-Gate-Challenge` header from the 401 response.
2. Find a number `s` such that `SHA-256(nonce + ":" + s)` has the required number of leading zero bits.
3. Retry the request with `X-Gate-Challenge` and `X-Gate-Solution: <s>`.

Both reference clients (`cli.py client`, `cadencegate client`) do this.

---

## Repository map

```
CadenceGate/
├── README.md                  this file
├── SPEC.md                    normative wire protocol (tokens, PoW, tarpit, routes, upstream mode)
├── docs/TECHNICAL_GUIDE.md    threat model, internals, interop matrix, SCRAWL, deployment guide
├── python/                    stdlib-only build
│   ├── gate.py                tokens, challenges, solve/verify, ReplayCache, AdaptiveDifficulty
│   ├── sequencer.py           tarpit cadence profiles
│   ├── server.py              asyncio server (standalone + upstream mode)
│   ├── cli.py                 `cadencegate` command line
│   ├── bench.py               benchmarks (HMAC, PoW, tarpit hold cost)
│   └── tests/test_gate.py     41 unit + live-server tests
├── rust/                      std-only build (crate and binary `cadencegate`)
│   ├── src/{crypto,gate,sequencer,server,lib,main}.rs
│   └── tests/server.rs        12 live integration tests (plus 16 unit tests in src/)
├── interop/test_interop.py    13 Python <-> Rust byte-level tests
├── demo/                      side-by-side 5-attack demo + committed results
├── scrawl/                    gate_policy / gate_consensus / gate_heartbeat (.scrawl + compiled frames)
├── neuralese/README.md        what "neuralese" is, and why there is no module for it
├── .github/workflows/ci.yml   CI: Python 3.10–3.13, ruff, Code Cleaner, Rust, interop, demo, SCRAWL
├── verify_all.sh              local all-in-one verification
├── LICENSE                    MIT
└── SECURITY.md                private vulnerability reporting
```

---

## Verification, Code Cleaner and security audit

Local run of `./verify_all.sh` on December 11, 2026; every step exited 0, and CI repeats them on each push.

| Check | Result |
|---|---|
| Python unit + live-server tests | **41 / 41 OK** on Python 3.10, 3.11, 3.12 and 3.13 |
| Rust `cargo test` | **28 OK** (16 unit + 12 live integration), 0 compiler warnings |
| Python ↔ Rust interop | **13 / 13 OK** (byte-identical tokens, challenges, cadences, tarpit framing and upstream requests) |
| Side-by-side demo smoke run | exit 0, no leftover processes |
| SCRAWL (`policy_check.py`, rosetta 1.4.0) | ALL PASS: 3 programs compile, run and round-trip; 16/16 policy cases match |
| ruff | All checks passed |
| [Code Cleaner](https://github.com/ZodiacDog/Code-Cleaner) on Python + SCRAWL (`code-cleaner analyze python interop demo scrawl`) | **all 13 files 100.0/100, security A, 0 issues**; gate passed |

**Code Cleaner on the whole project, including Rust:**
- **Code Cleaner 1.4.0 as released** reports 6 findings at medium or above in three Rust files. All of
  them come from a Code Cleaner bug: its Rust raw-string pattern has no word boundary, so a normal string
  ending in `r` (`"x-forwarded-for"`, `"stutter"`) is read as the start of a raw string. That produces
  false "unbalanced braces", "function too long", "complexity" and "unused variable" findings.
- **With the one-line fix to that pattern** (`(?<![A-Za-z0-9_])b?r(?P<h>#*)"…`, to be upstreamed to Code
  Cleaner), the gate passes:
  - 15 of 20 files score 100/100;
  - the other 5 (Rust) have only LOW notes: `ai-unused-function` false positives on trait impls and
    `#[test]` functions, and three FFI-boundary notes on the documented `signal()` declaration and handler;
  - every file is rated security A.
- CI runs the released Code Cleaner as a gate on Python and SCRAWL, and as a report on the whole project.

**Findings fixed during development:**
- A command-injection taint path into `subprocess` (now a constant command table).
- High-complexity functions, refactored.
- Every `unwrap()` outside tests, replaced.
- Missing docs, added.
- Clones in loops, rewritten.
- The only `unsafe` block (the libc `signal()` call for a clean Ctrl-C) is justified with a SAFETY comment.

**Security properties covered by tests:**
- constant-time MAC comparison;
- domain-separated HMAC contexts;
- the ±300 s token window;
- signed challenge difficulty and expiry;
- the spent-nonce replay cache;
- `X-Forwarded-For` honoured only from configured proxies;
- bounded tables and connection limits;
- the tarpit sends inert filler text only.

Report vulnerabilities privately, as described in [`SECURITY.md`](SECURITY.md).

---

## Neuralese note

"Neuralese" made headlines in December 2026, when Microsoft president Brad Smith wrote on December 8, 2026 about
AI agents talking in a language humans don't understand. It is a research concept, not a programming
language: AI systems exchanging hidden-state vectors or KV caches instead of text. It has no syntax, spec
or compiler, so CadenceGate contains no "NEURALESE" code; inventing one would be fiction. SCRAWL's
SYNAPSE frames are the auditable counterpart: just as compact and machine-first, but every frame
decompiles to exact text. Sources and details are in [`neuralese/README.md`](neuralese/README.md).

---

## Known v1 limits

- **PoW is not a wall.** GPU or ASIC solvers are far faster than the CPU reference solvers; pick the
  difficulty for the attacker you expect.
- **Not for L3/L4 floods.** Volumetric network attacks never reach an HTTP parser; put network DDoS
  protection in front.
- **Identity is an IP address** (the socket peer, or the last `X-Forwarded-For` hop from a trusted
  proxy). Users behind one NAT share failure counts, and large botnets spread their failures out.
- **The Rust worker pool reads request heads with blocking reads**, so many deliberately slow head
  senders can occupy workers for up to the 10 s head deadline. The asyncio server doesn't have this
  limit.
- **Upstream mode limits:** one origin connection per request, `Content-Length` bodies only (chunked
  request bodies get 411), and no WebSocket upgrades.
- **No TLS:** HTTP/1.1, one request per connection. Terminate TLS in front (Nginx, Caddy or a CDN), as
  `docs/TECHNICAL_GUIDE.md` shows.

---

## Contact, credits and license

- **Author / creator:** Michael L. McKnight (ML), **ML Innovations Research Lab**
- **GitHub:** [ZodiacDog](https://github.com/ZodiacDog) · repository: https://github.com/ZodiacDog/CadenceGate
- **Email:** ml.innovations.research.lab@gmail.com (for security reports, see [`SECURITY.md`](SECURITY.md))
- **Contributor:** Korg (AI assistant), engineering assistance on implementation, tests, the demo and docs
- **Related projects:** [SCRAWL](https://github.com/ZodiacDog/SCRAWL-v1.1) · [Code Cleaner](https://github.com/ZodiacDog/Code-Cleaner)

Released under the [MIT License](LICENSE). Copyright © 2026 Michael L. McKnight / ML Innovations Research Lab.
