# CadenceGate side-by-side demo results

Measured 2026-12-11 16:23 CST on Linux x86_64 (8 CPUs), Python 3.13.5, gate engine **rust**, 2.0 s per attack, run by `python3 demo/side_by_side_demo.py`.

| Attack | Attacker hits on origin (without → with) | Attacker useful req/s (without → with) | Attacker cost with CadenceGate | Origin CPU (without → with) | Legit token client: success, median latency (without → with) |
|---|---|---|---|---|---|
| 1. Credential stuffing (login flood, solves PoW) | 3,776 → 61 | 1,881/s → 25/s | tarpit 0 sockets / 0.0 s held; PoW 2.1 CPU-s | 14.36 s → 0.34 s | 100% (80/80), 4.89 ms → 100% (105/105), 0.58 ms |
| 2. Parallel API / content scraping | 7,456 → 0 | 3,712/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.51 s → 0.08 s | 100% (71/71), 8.60 ms → 100% (98/98), 0.50 ms |
| 3. Layer-7 request flood (/search) | 2,169 → 0 | 1,027/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.33 s → 0.08 s | 100% (27/27), 60.06 ms → 100% (98/98), 0.49 ms |
| 4. Recon & vulnerability path scanning | 8,352 → 0 | 4,168/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.54 s → 0.08 s | 100% (85/85), 3.89 ms → 100% (98/98), 0.51 ms |
| 5. Forged / expired / replayed token & PoW abuse | 7,517 → 0 | 3,751/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.50 s → 0.08 s | 100% (83/83), 4.33 ms → 100% (98/98), 0.56 ms |

Definitions:
- **Attacker hits on origin**: attacker requests that reached `demo/backend.py`, counted by the origin itself per client address (127.0.0.3; behind the gate, from X-Forwarded-For).
- **Attacker useful req/s**: responses produced by the origin (any 2xx/403/404 from it), per second of attack. Gate 401 challenges, tarpit holds and timeouts are not useful.
- **Attacker cost**: connections the gate moved to its slow drip (`tarpit_total` from `/health`), the total seconds attacker threads sat waiting on them (a tool gives up after 3 s, and every attack is cut off at the end of its window, so this is a lower bound), and CPU seconds the attacker spent solving proof-of-work.
- **Origin CPU**: user+system CPU seconds of the origin process over the whole run (Linux /proc).
- **Legit token client**: one request every 20 ms with a valid `X-Gate-Token`, from a different loopback address, during the attack; latency is the full round trip (through the gate in run B).

## Raw counters

```json
[
 {
  "attack": 1,
  "name": "Credential stuffing (login flood, solves PoW)",
  "without": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.00757091199921,
    "sent": 3776,
    "useful": 3776,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 3856,
    "by_route": {
     "/api/data": 80,
     "/login": 3776
    },
    "by_source": {
     "127.0.0.2": 80,
     "127.0.0.3": 3776
    }
   },
   "origin_cpu_s": 14.36,
   "legit": {
    "requests": 80,
    "ok": 80,
    "median_ms": 4.886278496996965,
    "p95_ms": 6.801957992138341
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.15663518900692,
    "sent": 127,
    "useful": 54,
    "rejected": 62,
    "tarpit_holds": 0,
    "errors": 11,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 2.1390051
   },
   "origin": {
    "total": 166,
    "by_route": {
     "/api/data": 105,
     "/login": 61
    },
    "by_source": {
     "127.0.0.2": 105,
     "127.0.0.3": 61
    }
   },
   "origin_cpu_s": 0.34,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "rust",
    "uptime_s": 2.214,
    "requests": 233,
    "fast_path": 105,
    "pow_passed": 61,
    "pow_failed": 0,
    "challenges": 66,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 166,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 105,
    "ok": 105,
    "median_ms": 0.5802030063932762,
    "p95_ms": 0.698805000865832
   }
  }
 },
 {
  "attack": 2,
  "name": "Parallel API / content scraping",
  "without": {
   "attack": {
    "threads": 32,
    "elapsed_s": 2.0084705939952983,
    "sent": 7456,
    "useful": 7456,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 7527,
    "by_route": {
     "/api/data": 7527
    },
    "by_source": {
     "127.0.0.2": 71,
     "127.0.0.3": 7456
    }
   },
   "origin_cpu_s": 2.51,
   "legit": {
    "requests": 71,
    "ok": 71,
    "median_ms": 8.602290006820112,
    "p95_ms": 9.326672996394336
   }
  },
  "with": {
   "attack": {
    "threads": 32,
    "elapsed_s": 2.002380619000178,
    "sent": 24096,
    "useful": 0,
    "rejected": 24096,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 98,
    "by_route": {
     "/api/data": 98
    },
    "by_source": {
     "127.0.0.2": 98
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "rust",
    "uptime_s": 2.058,
    "requests": 24195,
    "fast_path": 98,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 24096,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 98,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 98,
    "ok": 98,
    "median_ms": 0.5016625000280328,
    "p95_ms": 0.6891430093673989
   }
  }
 },
 {
  "attack": 3,
  "name": "Layer-7 request flood (/search)",
  "without": {
   "attack": {
    "threads": 64,
    "elapsed_s": 2.0501380839996273,
    "sent": 2169,
    "useful": 2105,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 64,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 2196,
    "by_route": {
     "/api/data": 27,
     "/search": 2169
    },
    "by_source": {
     "127.0.0.2": 27,
     "127.0.0.3": 2169
    }
   },
   "origin_cpu_s": 2.33,
   "legit": {
    "requests": 27,
    "ok": 27,
    "median_ms": 60.06304299808107,
    "p95_ms": 62.63871399278287
   }
  },
  "with": {
   "attack": {
    "threads": 64,
    "elapsed_s": 2.0042763380042743,
    "sent": 24279,
    "useful": 0,
    "rejected": 24279,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 98,
    "by_route": {
     "/api/data": 98
    },
    "by_source": {
     "127.0.0.2": 98
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "rust",
    "uptime_s": 2.063,
    "requests": 24378,
    "fast_path": 98,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 24279,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 98,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 98,
    "ok": 98,
    "median_ms": 0.49472350656287745,
    "p95_ms": 0.5592730012722313
   }
  }
 },
 {
  "attack": 4,
  "name": "Recon & vulnerability path scanning",
  "without": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0036680880002677,
    "sent": 8352,
    "useful": 8352,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 8437,
    "by_route": {
     "/api/data": 85,
     "404": 8352
    },
    "by_source": {
     "127.0.0.2": 85,
     "127.0.0.3": 8352
    }
   },
   "origin_cpu_s": 2.54,
   "legit": {
    "requests": 85,
    "ok": 85,
    "median_ms": 3.8856060127727687,
    "p95_ms": 4.311594995670021
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0031515240116278,
    "sent": 26,
    "useful": 0,
    "rejected": 10,
    "tarpit_holds": 16,
    "errors": 0,
    "tarpit_seconds": 31.999314600994694,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 98,
    "by_route": {
     "/api/data": 98
    },
    "by_source": {
     "127.0.0.2": 98
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "rust",
    "uptime_s": 2.059,
    "requests": 125,
    "fast_path": 98,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 10,
    "tarpit_active": 16,
    "tarpit_total": 16,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 640,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 98,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 98,
    "ok": 98,
    "median_ms": 0.5122619913890958,
    "p95_ms": 0.6442339945351705
   }
  }
 },
 {
  "attack": 5,
  "name": "Forged / expired / replayed token & PoW abuse",
  "without": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.003801425002166,
    "sent": 7516,
    "useful": 7516,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 7600,
    "by_route": {
     "404": 1,
     "/api/data": 7599
    },
    "by_source": {
     "127.0.0.3": 7517,
     "127.0.0.2": 83
    }
   },
   "origin_cpu_s": 2.5,
   "legit": {
    "requests": 83,
    "ok": 83,
    "median_ms": 4.326380993006751,
    "p95_ms": 4.750323001644574
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0031239359959727,
    "sent": 24,
    "useful": 0,
    "rejected": 8,
    "tarpit_holds": 16,
    "errors": 0,
    "tarpit_seconds": 32.00278660496406,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 98,
    "by_route": {
     "/api/data": 98
    },
    "by_source": {
     "127.0.0.2": 98
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "rust",
    "uptime_s": 2.113,
    "requests": 124,
    "fast_path": 98,
    "pow_passed": 0,
    "pow_failed": 3,
    "challenges": 9,
    "tarpit_active": 16,
    "tarpit_total": 16,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 640,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 98,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 98,
    "ok": 98,
    "median_ms": 0.5649965023621917,
    "p95_ms": 0.7695300009800121
   }
  }
 }
]
```
