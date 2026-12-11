# Side-by-side 5-attack demo

The same origin application faces the same five automated attacks twice: **run A** with nothing in
front of it, and **run B** behind CadenceGate in upstream (reverse-proxy) mode. During every run a
legitimate client holding a valid HMAC token keeps making requests, so you can see what happens to real
users while the attack is going on.

```bash
(cd rust && cargo build --release)                 # once
python3 demo/side_by_side_demo.py                  # Rust gate (default), about 22 s
python3 demo/side_by_side_demo.py --engine python  # Python gate
python3 demo/side_by_side_demo.py --attacks 2,4 --seconds 5 --no-write
```

The demo uses the Python 3.10+ standard library and nothing else. It runs on Linux, because it gives the
attacker (`127.0.0.3`) and the legit client (`127.0.0.2`) their own loopback addresses. It exits 0 and
stops every process it started.

## What runs

| Piece | File | Notes |
|---|---|---|
| Origin | `backend.py` | `ThreadingHTTPServer` with `POST /login` (PBKDF2-HMAC-SHA256, 20,000 rounds), `GET /api/data`, `GET /search` (substring scan over 20,000 titles), `GET /health`. It counts every request it receives per route and per client address, and the demo reads those counts directly. A fresh copy is started for every run. |
| Gate (run B) | `rust/target/release/cadencegate serve --upstream …` or `python/cli.py serve --upstream …` | Default settings: 16-bit base PoW, tarpit after 8 failures, `stutter` pacing. A fresh gate is started for every run. |
| Attacker | `side_by_side_demo.py --role attacker` | A separate process, so attacker threads never share an interpreter lock with the legit client. Each tool gives up on a response after 3 s. |
| Legit client | inside `side_by_side_demo.py` | One `GET /api/data?page=1` with `X-Gate-Token` every 20 ms. |

## The five attacks

| # | Attack | Threads | Behaviour |
|---|---|---|---|
| 1 | Credential stuffing | 16 | `POST /login` with new user/password pairs as fast as possible. A **smart** bot: when it gets a challenge it solves the PoW with the real solver from `python/gate.py` and retries. |
| 2 | Parallel API / content scraping | 32 | `GET /api/data?page=N` as fast as possible, ignoring challenges. |
| 3 | Layer-7 request flood | 64 | `GET /search?q=…` (the most expensive endpoint) as fast as possible. |
| 4 | Recon & vulnerability scanning | 16 | Cycles `/.env`, `/admin`, `/wp-login.php`, `/config.json`, `/.git/config`, `/phpmyadmin`, `/server-status`, `/.aws/credentials`, `/backup.zip`, `/actuator/env`, `/debug`, `/api/v1/users`. |
| 5 | Token & PoW abuse | 16 | Rotates four kinds of abuse: a forged token (random MAC), an expired token (a genuine token minted an hour ago, as if leaked), a tampered challenge (difficulty lowered to 4 bits, original signature), and one genuinely solved challenge replayed over and over. |

## Results

The results are written by the demo itself to `DEMO_RESULTS.md` (Rust gate) and `DEMO_RESULTS_python.md`
(Python gate), with every raw counter in `demo_results*.json`. The run committed here, Rust gate,
2 s per attack:

| Attack | Attacker hits on origin (without → with) | Attacker useful req/s (without → with) | Attacker cost with CadenceGate | Origin CPU (without → with) | Legit token client: success, median latency (without → with) |
|---|---|---|---|---|---|
| 1. Credential stuffing (login flood, solves PoW) | 3,776 → 61 | 1,881/s → 25/s | tarpit 0 sockets / 0.0 s held; PoW 2.1 CPU-s | 14.36 s → 0.34 s | 100% (80/80), 4.89 ms → 100% (105/105), 0.58 ms |
| 2. Parallel API / content scraping | 7,456 → 0 | 3,712/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.51 s → 0.08 s | 100% (71/71), 8.60 ms → 100% (98/98), 0.50 ms |
| 3. Layer-7 request flood (/search) | 2,169 → 0 | 1,027/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.33 s → 0.08 s | 100% (27/27), 60.06 ms → 100% (98/98), 0.49 ms |
| 4. Recon & vulnerability path scanning | 8,352 → 0 | 4,168/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.54 s → 0.08 s | 100% (85/85), 3.89 ms → 100% (98/98), 0.51 ms |
| 5. Forged / expired / replayed token & PoW abuse | 7,517 → 0 | 3,751/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.50 s → 0.08 s | 100% (83/83), 4.33 ms → 100% (98/98), 0.56 ms |

How to read it:

- **Attacker hits on origin.** Behind the gate, only attack 1's PoW-paying bot reached the origin, and
  only as fast as it could solve 16-bit puzzles (61 logins in 2 s instead of 3,776).
- **What the gate absorbed instead.** In attacks 2 and 3 it answered 24,096 and 24,279 requests with
  cheap 401 challenges (`challenges` in the raw counters), and the origin never saw them.
- **Attacks 4 and 5.** Every scanner thread and every abuser thread ended up parked in the tarpit. The
  attacker sent only 26 and 24 requests in total, against 8,352 and 7,516 without the gate.
- **Legit traffic.** Without the gate, the origin itself was the bottleneck: the legit client's median
  went to 60 ms under the `/search` flood and it fit only 27 requests into the window. Behind the Rust
  gate the legit median stayed between 0.49 and 0.58 ms in every attack, with 100% success.
- **Python gate.** It protects the origin just as well, but it is one asyncio event loop. Under the two
  floods the legit median through it was 5.75 ms and 10.91 ms (see `DEMO_RESULTS_python.md`). Use the
  Rust gate when a flood is expected.

Your numbers will differ by machine. Rerun the demo; it overwrites these files with your own measurements.

## Caveats (read before quoting the numbers)

- Everything is on one machine, so the attacker, gate and origin share CPUs. The attacker is one Python
  process: real, but far smaller than a botnet.
- "Attacker-seconds held" is a lower bound: each attack window is cut off after 2 s even though the
  tarpit would hold those sockets for up to 10 minutes.
- Attack 1's bot solves PoW on CPU with Python. A GPU solver would get more logins through; the
  difficulty would then be raised (`--base-bits`), and failures still escalate to the tarpit.
- The origin is deliberately small (no database). Costs of a real application are not measured here.
