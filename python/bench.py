# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""CadenceGate v1 Python benchmark. Every number printed is measured on this run.

  python3 bench.py            full run (writes bench_results_python.json)
  python3 bench.py --quick    fewer samples
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import platform
import statistics
import subprocess
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import gate

SECRET = os.urandom(32)
HERE = os.path.dirname(os.path.abspath(__file__))


def per_op_us(fn, n: int) -> float:
    """Mean wall time of fn() in microseconds over n calls."""
    started = time.perf_counter()
    for _ in range(n):
        fn()
    return (time.perf_counter() - started) / n * 1e6


def bench_hmac(n: int) -> dict:
    """Time token verify/mint and challenge mint."""
    token = gate.mint_token(SECRET)
    assert gate.verify_token(SECRET, token)
    return {
        "token_verify_us": per_op_us(lambda: gate.verify_token(SECRET, token), n),
        "token_mint_us": per_op_us(lambda: gate.mint_token(SECRET), n),
        "challenge_mint_us": per_op_us(lambda: gate.mint_challenge(SECRET, 16), n // 4),
        "samples": n,
    }


def bench_pow(levels: dict[int, int]) -> list[dict]:
    """Solve (attacker) vs verify (defender) at each difficulty; levels maps bits to trials."""
    rows = []
    for bits, trials in levels.items():
        solve_ms, hashes = [], []
        verify_samples = []
        for _ in range(trials):
            chal = gate.mint_challenge(SECRET, bits)
            started = time.perf_counter()
            solution = gate.solve_challenge(chal)
            solve_ms.append((time.perf_counter() - started) * 1000)
            hashes.append(solution + 1)
            verify_samples.append(per_op_us(lambda c=chal, s=solution: gate.verify_solution(SECRET, c, s), 2000))
        verify_us = statistics.mean(verify_samples)
        mean_ms = statistics.mean(solve_ms)
        rows.append({
            "bits": bits, "trials": trials, "expected_hashes": 2 ** bits,
            "mean_hashes": statistics.mean(hashes), "solve_ms_mean": mean_ms,
            "solve_ms_median": statistics.median(solve_ms), "solve_ms_max": max(solve_ms),
            "verify_us": verify_us, "asymmetry": mean_ms * 1000 / verify_us,
        })
    return rows


def rss_kib(pid: int) -> int:
    """Resident set size of a process from /proc, in KiB."""
    with open(f"/proc/{pid}/status") as handle:
        for line in handle:
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    raise RuntimeError("no VmRSS")


def cpu_seconds(pid: int) -> float:
    """User + system CPU seconds used by a process so far."""
    with open(f"/proc/{pid}/stat") as handle:
        fields = handle.read().rsplit(")", 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")


async def _open_tarpit(port: int):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
    await writer.drain()
    await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 30)
    return reader, writer


async def _hold(port: int, pid: int, counts: list[int], hold_s: float) -> list[dict]:
    rows, held = [], []
    for target in counts:
        while len(held) < target:
            batch = min(200, target - len(held))
            held += await asyncio.gather(*[_open_tarpit(port) for _ in range(batch)])
        await asyncio.sleep(0.5)
        cpu0, t0 = cpu_seconds(pid), time.perf_counter()
        await asyncio.sleep(hold_s)
        cpu = cpu_seconds(pid) - cpu0
        wall = time.perf_counter() - t0
        rows.append({"connections": target, "rss_kib": rss_kib(pid),
                     "server_cpu_pct": cpu / wall * 100, "hold_s": round(wall, 2)})
    for _, writer in held:
        writer.close()
    return rows


RUST_BIN = os.path.join(HERE, "..", "rust", "target", "release", "cadencegate")
SERVER_COMMANDS = {
    "python": [sys.executable, os.path.join(HERE, "cli.py"), "--secret-hex", SECRET.hex(), "serve"],
    "rust": [RUST_BIN, "--secret-hex", SECRET.hex(), "serve"],
}


def bench_tarpit(quick: bool, server: str) -> dict:
    """Hold N slow-drip connections open against one server process and read its RSS and CPU."""
    counts = [100, 500] if quick else [100, 500, 1000, 2000]
    hold_s = 2.0 if quick else 5.0
    port = 18000 + os.getpid() % 1000
    # Fixed command table: nothing from the command line reaches the argv.
    cmd = SERVER_COMMANDS[server] + [
        "--port", str(port), "--profile", "fixed:1000", "--max-tarpit", "2100", "--tarpit-seconds", "300"]
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        proc.stdout.readline()  # "listening on ..."
        time.sleep(0.3)
        idle = rss_kib(proc.pid)
        rows = asyncio.run(_hold(port, proc.pid, counts, hold_s))
    finally:
        proc.terminate()
        proc.wait(10)
    for row in rows:
        row["kib_per_conn"] = (row["rss_kib"] - idle) / row["connections"]
    return {"idle_rss_kib": idle, "profile": "fixed:1000", "server": server, "rows": rows}


def print_hmac(h: dict) -> None:
    """Print the fast-path section."""
    print("\n[1] Keyed fast path (HMAC-SHA256)")
    print(f"  verify X-Gate-Token   {h['token_verify_us']:8.2f} us/op  ({1e6 / h['token_verify_us']:,.0f} ops/s)")
    print(f"  mint X-Gate-Token     {h['token_mint_us']:8.2f} us/op")
    print(f"  mint PoW challenge    {h['challenge_mint_us']:8.2f} us/op")


def print_pow(rows: list[dict]) -> None:
    """Print the PoW asymmetry table."""
    print("\n[2] PoW asymmetry (attacker solve vs defender verify)")
    print("  bits  trials  mean hashes   solve mean   solve median   verify    ratio")
    for r in rows:
        print(f"  {r['bits']:>4}  {r['trials']:>6}  {r['mean_hashes']:>11,.0f}  {r['solve_ms_mean']:>9.1f} ms"
              f"  {r['solve_ms_median']:>10.1f} ms  {r['verify_us']:>5.2f} us  {r['asymmetry']:>8,.0f}x")


def print_tarpit(t: dict) -> None:
    """Print the tarpit hold-cost table."""
    print(f"\n[3] Tarpit hold cost, {t['server']} server (profile {t['profile']}, "
          f"idle RSS {t['idle_rss_kib'] / 1024:.1f} MiB)")
    print("  connections   server RSS   KiB/conn   server CPU")
    for r in t["rows"]:
        print(f"  {r['connections']:>11}  {r['rss_kib'] / 1024:>8.1f} MiB  {r['kib_per_conn']:>8.1f}"
              f"   {r['server_cpu_pct']:>7.2f} %")


def main(argv: list[str] | None = None) -> int:
    """Run all three benchmark sections and write a JSON results file."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--quick", action="store_true")
    parser.add_argument("--out")
    parser.add_argument("--tarpit-impl", choices=["python", "rust"], default="python",
                        help="which server the tarpit hold test runs against")
    args = parser.parse_args(argv)
    if args.tarpit_impl == "rust" and not os.path.exists(RUST_BIN):
        sys.exit("build the Rust server first: (cd ../rust && cargo build --release)")
    out = args.out or os.path.join(HERE, f"bench_results_python_tarpit-{args.tarpit_impl}.json")
    results = {
        "implementation": "python", "python": platform.python_version(), "machine": platform.machine(),
        "cpus": os.cpu_count(), "date": time.strftime("%Y-%m-%d %H:%M %Z"),
    }
    print(f"CadenceGate v1 benchmark: Python {results['python']} on {results['machine']}, {results['cpus']} CPUs")
    results["hmac"] = bench_hmac(20_000 if args.quick else 200_000)
    print_hmac(results["hmac"])
    results["pow"] = bench_pow({12: 10, 16: 5, 18: 3} if args.quick else {12: 40, 16: 20, 18: 10})
    print_pow(results["pow"])
    # Literal server names only, so no command-line text can reach the subprocess argv.
    if args.tarpit_impl == "rust":
        results["tarpit"] = bench_tarpit(args.quick, "rust")
    else:
        results["tarpit"] = bench_tarpit(args.quick, "python")
    print_tarpit(results["tarpit"])
    with open(out, "w") as handle:
        json.dump(results, handle, indent=2)
    print(f"\nwrote {os.path.relpath(out)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
