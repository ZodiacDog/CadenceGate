# CadenceGate side-by-side demo results

Measured 2026-12-11 16:23 CST on Linux x86_64 (8 CPUs), Python 3.13.5, gate engine **python**, 2.0 s per attack, run by `python3 demo/side_by_side_demo.py --engine python`.

| Attack | Attacker hits on origin (without → with) | Attacker useful req/s (without → with) | Attacker cost with CadenceGate | Origin CPU (without → with) | Legit token client: success, median latency (without → with) |
|---|---|---|---|---|---|
| 1. Credential stuffing (login flood, solves PoW) | 3,612 → 66 | 1,800/s → 28/s | tarpit 0 sockets / 0.0 s held; PoW 2.1 CPU-s | 13.68 s → 0.33 s | 100% (78/78), 5.50 ms → 100% (103/103), 0.81 ms |
| 2. Parallel API / content scraping | 6,783 → 0 | 3,376/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.55 s → 0.07 s | 100% (69/69), 9.62 ms → 100% (79/79), 5.75 ms |
| 3. Layer-7 request flood (/search) | 2,027 → 0 | 958/s → 0/s | tarpit 0 sockets / 0.0 s held | 2.35 s → 0.07 s | 100% (25/25), 64.34 ms → 100% (68/68), 10.91 ms |
| 4. Recon & vulnerability path scanning | 6,986 → 0 | 3,485/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.59 s → 0.08 s | 100% (82/82), 4.60 ms → 100% (97/97), 0.79 ms |
| 5. Forged / expired / replayed token & PoW abuse | 6,771 → 0 | 3,377/s → 0/s | tarpit 16 sockets / 32.0 s held | 2.52 s → 0.08 s | 100% (82/82), 4.80 ms → 100% (97/97), 0.75 ms |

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
    "elapsed_s": 2.006371718001901,
    "sent": 3612,
    "useful": 3612,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 3690,
    "by_route": {
     "/api/data": 78,
     "/login": 3612
    },
    "by_source": {
     "127.0.0.2": 78,
     "127.0.0.3": 3612
    }
   },
   "origin_cpu_s": 13.68,
   "legit": {
    "requests": 78,
    "ok": 78,
    "median_ms": 5.5003814995870925,
    "p95_ms": 9.58579100552015
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.12488550299895,
    "sent": 137,
    "useful": 59,
    "rejected": 68,
    "tarpit_holds": 0,
    "errors": 10,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 2.1047961309999996
   },
   "origin": {
    "total": 169,
    "by_route": {
     "/api/data": 103,
     "/login": 66
    },
    "by_source": {
     "127.0.0.2": 103,
     "127.0.0.3": 66
    }
   },
   "origin_cpu_s": 0.33,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "python",
    "uptime_s": 2.187,
    "requests": 241,
    "fast_path": 103,
    "pow_passed": 66,
    "pow_failed": 0,
    "challenges": 71,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 169,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 103,
    "ok": 103,
    "median_ms": 0.8119230042211711,
    "p95_ms": 1.0509370040381327
   }
  }
 },
 {
  "attack": 2,
  "name": "Parallel API / content scraping",
  "without": {
   "attack": {
    "threads": 32,
    "elapsed_s": 2.0094609480001964,
    "sent": 6783,
    "useful": 6783,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 6852,
    "by_route": {
     "/api/data": 6852
    },
    "by_source": {
     "127.0.0.2": 69,
     "127.0.0.3": 6783
    }
   },
   "origin_cpu_s": 2.55,
   "legit": {
    "requests": 69,
    "ok": 69,
    "median_ms": 9.617566000088118,
    "p95_ms": 10.518670998862945
   }
  },
  "with": {
   "attack": {
    "threads": 32,
    "elapsed_s": 2.002921259001596,
    "sent": 18619,
    "useful": 0,
    "rejected": 18619,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 79,
    "by_route": {
     "/api/data": 79
    },
    "by_source": {
     "127.0.0.2": 79
    }
   },
   "origin_cpu_s": 0.07,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "python",
    "uptime_s": 2.065,
    "requests": 18699,
    "fast_path": 79,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 18619,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 79,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 79,
    "ok": 79,
    "median_ms": 5.74997000512667,
    "p95_ms": 7.0151280087884516
   }
  }
 },
 {
  "attack": 3,
  "name": "Layer-7 request flood (/search)",
  "without": {
   "attack": {
    "threads": 64,
    "elapsed_s": 2.0501359949994367,
    "sent": 2027,
    "useful": 1964,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 63,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 2052,
    "by_route": {
     "/api/data": 25,
     "/search": 2027
    },
    "by_source": {
     "127.0.0.2": 25,
     "127.0.0.3": 2027
    }
   },
   "origin_cpu_s": 2.35,
   "legit": {
    "requests": 25,
    "ok": 25,
    "median_ms": 64.3435059901094,
    "p95_ms": 67.72207499307115
   }
  },
  "with": {
   "attack": {
    "threads": 64,
    "elapsed_s": 2.0053389850072563,
    "sent": 18293,
    "useful": 0,
    "rejected": 18293,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 68,
    "by_route": {
     "/api/data": 68
    },
    "by_source": {
     "127.0.0.2": 68
    }
   },
   "origin_cpu_s": 0.07,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "python",
    "uptime_s": 2.069,
    "requests": 18362,
    "fast_path": 68,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 18293,
    "tarpit_active": 0,
    "tarpit_total": 0,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 0,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 68,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 68,
    "ok": 68,
    "median_ms": 10.912148492934648,
    "p95_ms": 14.306276993011124
   }
  }
 },
 {
  "attack": 4,
  "name": "Recon & vulnerability path scanning",
  "without": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0044953449978493,
    "sent": 6986,
    "useful": 6986,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 7068,
    "by_route": {
     "/api/data": 82,
     "404": 6986
    },
    "by_source": {
     "127.0.0.2": 82,
     "127.0.0.3": 6986
    }
   },
   "origin_cpu_s": 2.59,
   "legit": {
    "requests": 82,
    "ok": 82,
    "median_ms": 4.601313499733806,
    "p95_ms": 5.3862509957980365
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0030677629983984,
    "sent": 26,
    "useful": 0,
    "rejected": 10,
    "tarpit_holds": 16,
    "errors": 0,
    "tarpit_seconds": 31.984034706983948,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 97,
    "by_route": {
     "/api/data": 97
    },
    "by_source": {
     "127.0.0.2": 97
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "python",
    "uptime_s": 2.063,
    "requests": 124,
    "fast_path": 97,
    "pow_passed": 0,
    "pow_failed": 0,
    "challenges": 10,
    "tarpit_active": 16,
    "tarpit_total": 16,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 640,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 97,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 97,
    "ok": 97,
    "median_ms": 0.7901619974290952,
    "p95_ms": 0.9957889997167513
   }
  }
 },
 {
  "attack": 5,
  "name": "Forged / expired / replayed token & PoW abuse",
  "without": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.0044830349943368,
    "sent": 6770,
    "useful": 6770,
    "rejected": 0,
    "tarpit_holds": 0,
    "errors": 0,
    "tarpit_seconds": 0.0,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 6853,
    "by_route": {
     "404": 1,
     "/api/data": 6852
    },
    "by_source": {
     "127.0.0.3": 6771,
     "127.0.0.2": 82
    }
   },
   "origin_cpu_s": 2.52,
   "legit": {
    "requests": 82,
    "ok": 82,
    "median_ms": 4.800106500624679,
    "p95_ms": 5.415545994765125
   }
  },
  "with": {
   "attack": {
    "threads": 16,
    "elapsed_s": 2.002962807993754,
    "sent": 24,
    "useful": 0,
    "rejected": 8,
    "tarpit_holds": 16,
    "errors": 0,
    "tarpit_seconds": 31.997500619967468,
    "solve_cpu_seconds": 0.0
   },
   "origin": {
    "total": 97,
    "by_route": {
     "/api/data": 97
    },
    "by_source": {
     "127.0.0.2": 97
    }
   },
   "origin_cpu_s": 0.08,
   "gate": {
    "status": "ok",
    "protocol": "cadencegate/v1",
    "implementation": "python",
    "uptime_s": 2.072,
    "requests": 123,
    "fast_path": 97,
    "pow_passed": 0,
    "pow_failed": 3,
    "challenges": 9,
    "tarpit_active": 16,
    "tarpit_total": 16,
    "tarpit_rejected_full": 0,
    "tarpit_bytes": 640,
    "tarpit_profile": "stutter",
    "connections_rejected": 0,
    "proxied": 97,
    "upstream_errors": 0
   },
   "legit": {
    "requests": 97,
    "ok": 97,
    "median_ms": 0.7533370080636814,
    "p95_ms": 0.9971120016416535
   }
  }
 }
]
```
