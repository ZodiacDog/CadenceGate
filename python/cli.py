# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""Command line for CadenceGate v1 (Python).

  python3 cli.py keygen
  python3 cli.py serve [--port 8080] [--profile stutter] [--base-bits 16]
  python3 cli.py mint-token
  python3 cli.py verify-token <token>
  python3 cli.py mint-challenge [--bits 16]
  python3 cli.py solve <nonce.expires.bits.sig>
  python3 cli.py verify-solution <nonce.expires.bits.sig> <solution>
  python3 cli.py client http://127.0.0.1:8080/protected
  python3 cli.py sequence <profile> [-n 20]
  python3 cli.py bench [--quick]

The secret comes from --secret-hex, --secret-file, or CADENCEGATE_SECRET (hex).
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import time
import urllib.error
import urllib.request

import gate
import sequencer
import server


def load_secret(args, required: bool = True) -> bytes | None:
    """Read the shared secret (hex) from --secret-hex, --secret-file or CADENCEGATE_SECRET."""
    text = args.secret_hex or os.environ.get("CADENCEGATE_SECRET")
    if args.secret_file:
        with open(args.secret_file, encoding="ascii") as handle:
            text = handle.read().strip()
    if not text:
        if required:
            sys.exit("error: give --secret-hex, --secret-file or CADENCEGATE_SECRET (run 'keygen')")
        return None
    try:
        secret = bytes.fromhex(text)
    except ValueError:
        sys.exit("error: secret must be hex")
    if len(secret) < 16:
        sys.exit("error: secret must be at least 16 bytes (32 hex characters)")
    return secret


def cmd_serve(args) -> int:
    """Run the gate server until SIGINT/SIGTERM."""
    secret = load_secret(args, required=False)
    if secret is None:
        secret = os.urandom(32)
        print("note: no secret given; using a random one for this run (tokens cannot be minted outside it)",
              file=sys.stderr)
    config = server.GateConfig(
        secret=secret, host=args.host, port=args.port, base_difficulty=args.base_bits,
        max_difficulty=args.max_bits, tarpit_profile=args.profile, tarpit_max_conns=args.max_tarpit,
        tarpit_max_seconds=args.tarpit_seconds, tarpit_after_failures=args.tarpit_after,
        upstream=args.upstream,
        trusted_proxies=tuple(ip.strip() for ip in args.trusted_proxies.split(",") if ip.strip()),
    )
    asyncio.run(server.run(config))
    return 0


def cmd_solve(args) -> int:
    """Solve a challenge header and print the solution."""
    challenge = gate.Challenge.from_header(args.challenge)
    started = time.perf_counter()
    solution = gate.solve_challenge(challenge)
    elapsed = (time.perf_counter() - started) * 1000
    print(solution)
    print(f"solved {challenge.difficulty} bits in {elapsed:.1f} ms ({solution + 1} hashes)", file=sys.stderr)
    return 0


def cmd_verify_solution(args) -> int:
    """Verify a solution; exit 0 only when it is ok."""
    secret = load_secret(args)
    result = gate.verify_solution(secret, gate.Challenge.from_header(args.challenge), int(args.solution))
    print(result)
    return 0 if result == gate.VerifyResult.OK else 1


def _get(url: str, headers: dict) -> tuple[int, dict]:
    request = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read() or b"{}")


def cmd_client(args) -> int:
    """A well-behaved client: use a token if we have the secret, else solve the PoW."""
    secret = load_secret(args, required=False)
    if secret is not None and not args.force_pow:
        status, body = _get(args.url, {"X-Gate-Token": gate.mint_token(secret)})
        print(f"token: HTTP {status} {json.dumps(body)}")
        return 0 if status == 200 else 1
    status, body = _get(args.url, {})
    if status != 401 or "header" not in body:
        print(f"unexpected HTTP {status}: {body}")
        return 1
    challenge = gate.Challenge.from_header(body["header"])
    started = time.perf_counter()
    solution = gate.solve_challenge(challenge)
    solve_ms = (time.perf_counter() - started) * 1000
    status, body = _get(args.url, {"X-Gate-Challenge": challenge.to_header(), "X-Gate-Solution": str(solution)})
    print(f"pow ({challenge.difficulty} bits, solved in {solve_ms:.1f} ms): HTTP {status} {json.dumps(body)}")
    return 0 if status == 200 else 1


def build_parser() -> argparse.ArgumentParser:
    """Argument parser for every subcommand."""
    parser = argparse.ArgumentParser(prog="cadencegate", description="CadenceGate v1 (Python)")
    parser.add_argument("--secret-hex")
    parser.add_argument("--secret-file")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("keygen", help="print a new random 32-byte secret (hex)")
    serve = sub.add_parser("serve", help="run the gate server")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8080)
    serve.add_argument("--profile", default="stutter", help="fixed:MS | random:MIN-MAX | stutter | custom:MS,MS,..")
    serve.add_argument("--base-bits", type=int, default=16)
    serve.add_argument("--max-bits", type=int, default=24)
    serve.add_argument("--max-tarpit", type=int, default=512)
    serve.add_argument("--tarpit-seconds", type=float, default=600.0)
    serve.add_argument("--tarpit-after", type=int, default=8)
    serve.add_argument("--upstream", help="HOST:PORT origin to forward gated requests to (reverse-proxy mode)")
    serve.add_argument("--trusted-proxies", default="", help="comma-separated proxy IPs whose X-Forwarded-For is used")

    sub.add_parser("mint-token")
    vt = sub.add_parser("verify-token")
    vt.add_argument("token")
    vt.add_argument("--now", type=int)
    mc = sub.add_parser("mint-challenge")
    mc.add_argument("--bits", type=int, default=16)
    mc.add_argument("--ttl", type=int, default=120)
    sv = sub.add_parser("solve")
    sv.add_argument("challenge")
    vs = sub.add_parser("verify-solution")
    vs.add_argument("challenge")
    vs.add_argument("solution")
    cl = sub.add_parser("client")
    cl.add_argument("url")
    cl.add_argument("--force-pow", action="store_true")
    sq = sub.add_parser("sequence", help="print the first N delays of a pacing profile")
    sq.add_argument("profile")
    sq.add_argument("-n", type=int, default=20)
    bn = sub.add_parser("bench")
    bn.add_argument("--quick", action="store_true")
    return parser


def main(argv: list[str] | None = None) -> int:
    """Entry point; returns the process exit code."""
    args = build_parser().parse_args(argv)
    try:
        if args.command == "keygen":
            print(os.urandom(32).hex())
        elif args.command == "serve":
            return cmd_serve(args)
        elif args.command == "mint-token":
            print(gate.mint_token(load_secret(args)))
        elif args.command == "verify-token":
            ok = gate.verify_token(load_secret(args), args.token, now=args.now)
            print("valid" if ok else "invalid")
            return 0 if ok else 1
        elif args.command == "mint-challenge":
            print(gate.mint_challenge(load_secret(args), args.bits, ttl=args.ttl).to_header())
        elif args.command == "solve":
            return cmd_solve(args)
        elif args.command == "verify-solution":
            return cmd_verify_solution(args)
        elif args.command == "client":
            return cmd_client(args)
        elif args.command == "sequence":
            print(",".join(map(str, sequencer.first_n(sequencer.parse_profile(args.profile), args.n))))
        elif args.command == "bench":
            import bench
            return bench.main(["--quick"] if args.quick else [])
    except ValueError as err:
        print(f"error: {err}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
