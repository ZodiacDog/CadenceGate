# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""CadenceGate side-by-side demo: the same origin, the same five attacks, without and with the gate.

    python3 demo/side_by_side_demo.py                 # Rust gate (build it first: cd rust && cargo build --release)
    python3 demo/side_by_side_demo.py --engine python # Python gate

Everything runs on loopback (127.0.0.0/8) and is measured on this run; nothing is estimated.
For each attack the demo starts a fresh origin (demo/backend.py) and, for run B, a fresh CadenceGate in
front of it. One attacker process (source address 127.0.0.3) and one legitimate client holding a valid
HMAC token (source address 127.0.0.2) run at the same time. Results go to the terminal,
demo/DEMO_RESULTS.md and demo/demo_results.json (DEMO_RESULTS_python.md / demo_results_python.json for
--engine python). Strictly defensive: all traffic stays on this machine.
"""

from __future__ import annotations

import argparse
import json
import os
import platform
import secrets
import socket
import statistics
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(ROOT, "python"))

# The attacker's PoW solver and the legit client's token come from the real library.
import gate

LEGIT_SOURCE = "127.0.0.2"
ATTACKER_SOURCE = "127.0.0.3"
REQUEST_BUDGET_S = 3.0  # an attacker tool gives up on one response after this long
LEGIT_INTERVAL_S = 0.02
SCAN_PATHS = ("/.env", "/admin", "/wp-login.php", "/config.json", "/.git/config", "/phpmyadmin",
              "/server-status", "/.aws/credentials", "/backup.zip", "/actuator/env", "/debug", "/api/v1/users")
# Fixed command table: nothing from the command line reaches a subprocess argv except validated ints.
GATE_COMMANDS = {
    "rust": [os.path.join(ROOT, "rust", "target", "release", "cadencegate"), "serve"],
    "python": [sys.executable, os.path.join(ROOT, "python", "cli.py"), "serve"],
}
ATTACKS = {
    1: ("Credential stuffing (login flood, solves PoW)", 16),
    2: ("Parallel API / content scraping", 32),
    3: ("Layer-7 request flood (/search)", 64),
    4: ("Recon & vulnerability path scanning", 16),
    5: ("Forged / expired / replayed token & PoW abuse", 16),
}


# ---------------------------------------------------------------- raw HTTP client

def _exchange(port: int, raw: bytes, source: str, deadline: float, budget: float) -> tuple[bytes, str]:
    """Send ``raw`` and read until the server closes or the deadline passes."""
    parts: list[bytes] = []
    outcome = "complete"
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=budget, source_address=(source, 0)) as sock:
            sock.sendall(raw)
            while (left := deadline - time.perf_counter()) > 0:
                sock.settimeout(left)
                part = sock.recv(65536)
                if not part:
                    return b"".join(parts), outcome
                parts.append(part)
            outcome = "timeout"
    except TimeoutError:
        outcome = "timeout"
    except OSError:
        outcome = "error"
    return b"".join(parts), outcome


def _parse(data: bytes) -> tuple[int, dict]:
    """Status code and lowercased headers of a raw response (0 and {} if there is none)."""
    head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
    fields = head.split(" ")
    status = int(fields[1]) if head.startswith("HTTP/1.") and len(fields) > 1 and fields[1].isdigit() else 0
    headers = {}
    for line in head.split("\r\n")[1:]:
        name, _, value = line.partition(":")
        headers[name.strip().lower()] = value.strip()
    return status, headers


def http_request(port: int, method: str, target: str, headers: dict | None = None, body: bytes = b"",
                 source: str = LEGIT_SOURCE, budget: float = REQUEST_BUDGET_S) -> dict:
    """One HTTP/1.1 request on a fresh connection. Never blocks longer than ``budget`` seconds."""
    started = time.perf_counter()
    lines = [f"{method} {target} HTTP/1.1", "Host: demo.local", "User-Agent: demo-client"]
    lines += [f"{k}: {v}" for k, v in (headers or {}).items()]
    if body:
        lines += ["Content-Type: application/x-www-form-urlencoded", f"Content-Length: {len(body)}"]
    raw = ("\r\n".join(lines) + "\r\n\r\n").encode() + body
    data, outcome = _exchange(port, raw, source, started + budget, budget)
    status, hdrs = _parse(data)
    chunked = hdrs.get("transfer-encoding") == "chunked"
    if outcome == "complete" and chunked and not data.endswith(b"0\r\n\r\n"):
        outcome = "cut"
    return {"status": status, "headers": hdrs, "body": data.split(b"\r\n\r\n", 1)[-1], "outcome": outcome,
            "tarpit": chunked and status == 200, "seconds": time.perf_counter() - started}


# ---------------------------------------------------------------- attacker process

class Tally:
    """Thread-safe attacker counters."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.sent = self.useful = self.rejected = self.tarpit_holds = self.errors = 0
        self.tarpit_seconds = self.solve_cpu_seconds = 0.0

    def record(self, r: dict) -> None:
        """Count one response."""
        with self.lock:
            self.sent += 1
            if r["tarpit"]:
                self.tarpit_holds += 1
                self.tarpit_seconds += r["seconds"]
            elif r["outcome"] != "complete" or r["status"] == 0:
                self.errors += 1
            elif r["status"] in (401, 405, 411, 413, 431, 503):
                self.rejected += 1
            else:
                self.useful += 1  # the origin answered (200/403/404 all cost the origin work)


def _stuffer(port: int, i: int, deadline: float, tally: Tally) -> None:
    n = 0
    while time.perf_counter() < deadline:
        body = f"user=user{i}_{n}&password=guess{n}".encode()
        r = http_request(port, "POST", "/login", body=body, source=ATTACKER_SOURCE,
                         budget=min(REQUEST_BUDGET_S, max(0.05, deadline - time.perf_counter())))
        tally.record(r)
        n += 1
        challenge_text = r["headers"].get("x-gate-challenge")
        if r["status"] == 401 and challenge_text and time.perf_counter() < deadline:
            cpu = time.thread_time()
            solution = gate.solve_challenge(gate.Challenge.from_header(challenge_text))
            with tally.lock:
                tally.solve_cpu_seconds += time.thread_time() - cpu
            proof = {"X-Gate-Challenge": challenge_text, "X-Gate-Solution": str(solution)}
            tally.record(http_request(port, "POST", "/login", proof, body, source=ATTACKER_SOURCE,
                                      budget=min(REQUEST_BUDGET_S, max(0.05, deadline - time.perf_counter()))))


def _looper(port: int, i: int, deadline: float, tally: Tally, make) -> None:
    n = 0
    while time.perf_counter() < deadline:
        method, target, headers = make(i, n)
        tally.record(http_request(port, method, target, headers, source=ATTACKER_SOURCE,
                                  budget=min(REQUEST_BUDGET_S, max(0.05, deadline - time.perf_counter()))))
        n += 1


def _abuse_kit(port: int, expired_token: str):
    """Forged, expired, tampered and replayed credentials, prepared the way a real abuser would."""
    forged = f"{int(time.time())}.{secrets.token_hex(32)}"
    r = http_request(port, "GET", "/challenge", source=ATTACKER_SOURCE)
    text = r["headers"].get("x-gate-challenge")
    if text:  # behind the gate: solve one challenge once, then keep replaying it
        chal = gate.Challenge.from_header(text)
        solved = (text, str(gate.solve_challenge(chal)))
        tampered = (f"{chal.nonce}.{chal.expires}.4.{chal.sig}", "0")
    else:  # no gate: nothing to solve, the origin ignores these headers anyway
        fake = f"{secrets.token_hex(16)}.{int(time.time()) + 60}.16.{secrets.token_hex(32)}"
        solved, tampered = (fake, "1"), (fake, "0")
    kinds = [{"X-Gate-Token": forged}, {"X-Gate-Token": expired_token},
             {"X-Gate-Challenge": tampered[0], "X-Gate-Solution": tampered[1]},
             {"X-Gate-Challenge": solved[0], "X-Gate-Solution": solved[1]}]
    return lambda i, n: ("GET", f"/api/data?page={n % 50}", kinds[(i + n) % len(kinds)])


def run_attacker(attack: int, port: int, seconds: float, expired_token: str) -> dict:
    """Run one attack for ``seconds`` with its thread count and return the tally."""
    threads_n = ATTACKS[attack][1]
    makers = {
        2: lambda i, n: ("GET", f"/api/data?page={(i * 1000 + n) % 50}", None),
        3: lambda i, n: ("GET", f"/search?q=topic+{(i + n) % 97}", None),
        4: lambda i, n: ("GET", SCAN_PATHS[(i + n) % len(SCAN_PATHS)], None),
    }
    make = _abuse_kit(port, expired_token) if attack == 5 else makers.get(attack)
    tally = Tally()
    print("ready", flush=True)
    started = time.perf_counter()
    deadline = started + seconds
    target = _stuffer if attack == 1 else _looper
    extra = () if attack == 1 else (make,)
    workers = [threading.Thread(target=target, args=(port, i, deadline, tally, *extra), daemon=True)
               for i in range(threads_n)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(seconds + REQUEST_BUDGET_S + 5)
    elapsed = time.perf_counter() - started
    return {"threads": threads_n, "elapsed_s": elapsed, "sent": tally.sent, "useful": tally.useful,
            "rejected": tally.rejected, "tarpit_holds": tally.tarpit_holds, "errors": tally.errors,
            "tarpit_seconds": tally.tarpit_seconds, "solve_cpu_seconds": tally.solve_cpu_seconds}


# ---------------------------------------------------------------- orchestration

def free_port() -> int:
    """A free loopback TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def start_process(argv: list[str], env: dict | None = None, marker: str = "listening") -> subprocess.Popen:
    """Start a child and wait for its startup line."""
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
    line = proc.stdout.readline()
    if marker not in line:
        stop_process(proc)
        raise RuntimeError(f"{argv[0]} did not start: {line!r} {proc.stderr.read()[:500]!r}")
    return proc


def stop_process(proc: subprocess.Popen) -> None:
    """Terminate a child and reap it (kill if it ignores SIGTERM)."""
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(5)
    for stream in (proc.stdout, proc.stderr):
        if stream:
            stream.close()


def cpu_seconds(pid: int) -> float | None:
    """User + system CPU seconds of a process, from /proc (Linux); None elsewhere."""
    try:
        with open(f"/proc/{pid}/stat") as f:
            fields = f.read().rsplit(")", 1)[1].split()
        return (int(fields[11]) + int(fields[12])) / os.sysconf("SC_CLK_TCK")
    except (OSError, ValueError, IndexError):
        return None


def legit_client(port: int, token: str, stop: threading.Event, out: list) -> None:
    """A trusted client: one token-carrying API read every 20 ms until stopped."""
    while not stop.is_set():
        r = http_request(port, "GET", "/api/data?page=1", {"X-Gate-Token": token}, source=LEGIT_SOURCE, budget=2.0)
        ok = r["status"] == 200 and r["outcome"] == "complete" and not r["tarpit"]
        out.append((ok, r["seconds"]))
        stop.wait(LEGIT_INTERVAL_S)


def get_json(port: int, path: str) -> dict:
    """GET a JSON document from a local server."""
    r = http_request(port, "GET", path, source=LEGIT_SOURCE, budget=5.0)
    return json.loads(r["body"] or b"{}")


def one_run(attack: int, gated: bool, args, secret: bytes) -> dict:
    """Fresh origin (+ fresh gate if ``gated``), one attack and one legit client at the same time."""
    env = dict(os.environ, CADENCEGATE_SECRET=secret.hex())
    origin_port = free_port()
    origin = start_process([sys.executable, os.path.join(HERE, "backend.py"), "--port", str(origin_port)])
    procs = [origin]
    try:
        target = origin_port
        if gated:
            gate_port = free_port()
            procs.append(start_process(GATE_COMMANDS[args.engine] + [
                "--port", str(gate_port), "--upstream", f"127.0.0.1:{origin_port}"], env=env))
            target = gate_port
        expired = gate.mint_token(secret, now=int(time.time()) - 3600)  # a leaked token from an hour ago
        attacker = start_process([sys.executable, os.path.abspath(__file__), "--role", "attacker",
                                  "--attack", str(attack), "--port", str(target), "--seconds", str(args.seconds),
                                  "--expired-token", expired], marker="ready")
        procs.append(attacker)
        samples: list = []
        stop = threading.Event()
        legit = threading.Thread(target=legit_client, args=(target, gate.mint_token(secret), stop, samples))
        legit.start()
        try:
            out, _ = attacker.communicate(timeout=args.seconds + REQUEST_BUDGET_S + 30)
        finally:
            stop.set()
            legit.join(10)
        result = {"attack": json.loads(out.strip().splitlines()[-1])}
        result["origin"] = get_json(origin_port, "/__stats")
        result["origin_cpu_s"] = cpu_seconds(origin.pid)
        if gated:
            result["gate"] = get_json(target, "/health")
        latencies = sorted(s for ok, s in samples if ok)
        result["legit"] = {"requests": len(samples), "ok": sum(1 for ok, _ in samples if ok),
                           "median_ms": statistics.median(latencies) * 1000 if latencies else None,
                           "p95_ms": latencies[int(0.95 * (len(latencies) - 1))] * 1000 if latencies else None}
        return result
    finally:
        for proc in reversed(procs):
            stop_process(proc)


def _fmt_rate(n: int, seconds: float) -> str:
    return f"{n / seconds:,.0f}/s" if seconds > 0 else "-"


def _fmt_legit(legit: dict) -> str:
    pct = 100.0 * legit["ok"] / legit["requests"] if legit["requests"] else 0.0
    median = f"{legit['median_ms']:.2f} ms" if legit["median_ms"] is not None else "n/a"
    return f"{pct:.0f}% ({legit['ok']}/{legit['requests']}), {median}"


def table_rows(results: list) -> list:
    """One row per attack, comparing run A (no gate) with run B (gate)."""
    rows = []
    for item in results:
        a, b = item["without"], item["with"]
        cpu = (f"{a['origin_cpu_s']:.2f} s → {b['origin_cpu_s']:.2f} s"
               if a["origin_cpu_s"] is not None and b["origin_cpu_s"] is not None else "n/a")
        hits = [run["origin"]["by_source"].get(ATTACKER_SOURCE, 0) for run in (a, b)]
        solve = b["attack"]["solve_cpu_seconds"]
        cost = "; ".join(
            [f"tarpit {b['gate']['tarpit_total']:,} sockets / {b['attack']['tarpit_seconds']:,.1f} s held"]
            + ([f"PoW {solve:,.1f} CPU-s"] if solve else []))
        rows.append([
            f"{item['attack']}. {ATTACKS[item['attack']][0]}",
            f"{hits[0]:,} → {hits[1]:,}",
            " → ".join(_fmt_rate(run["attack"]["useful"], run["attack"]["elapsed_s"]) for run in (a, b)),
            cost,
            cpu,
            f"{_fmt_legit(a['legit'])} → {_fmt_legit(b['legit'])}",
        ])
    return rows


HEADERS = ["Attack", "Attacker hits on origin (without → with)", "Attacker useful req/s (without → with)",
           "Attacker cost with CadenceGate", "Origin CPU (without → with)",
           "Legit token client: success, median latency (without → with)"]


DEFINITIONS = [
    ("- **Attacker hits on origin**: attacker requests that reached `demo/backend.py`, counted by the origin "
     f"itself per client address ({ATTACKER_SOURCE}; behind the gate, from X-Forwarded-For)."),
    ("- **Attacker useful req/s**: responses produced by the origin (any 2xx/403/404 from it), per second of "
     "attack. Gate 401 challenges, tarpit holds and timeouts are not useful."),
    ("- **Attacker cost**: connections the gate moved to its slow drip (`tarpit_total` from `/health`), the "
     "total seconds attacker threads sat waiting on them (a tool gives up after 3 s, and every attack is cut "
     "off at the end of its window, so this is a lower bound), and CPU seconds the attacker spent solving "
     "proof-of-work."),
    "- **Origin CPU**: user+system CPU seconds of the origin process over the whole run (Linux /proc).",
    ("- **Legit token client**: one request every 20 ms with a valid `X-Gate-Token`, from a different loopback "
     "address, during the attack; latency is the full round trip (through the gate in run B)."),
]


def markdown(results: list, meta: dict) -> str:
    """DEMO_RESULTS.md content."""
    lines = ["# CadenceGate side-by-side demo results", "",
             f"Measured {meta['when']} on {meta['machine']} ({meta['cpus']} CPUs), Python {meta['python']}, "
             f"gate engine **{meta['engine']}**, {meta['seconds']:.1f} s per attack, run by "
             "`python3 demo/side_by_side_demo.py" + ("" if meta["engine"] == "rust" else " --engine python") + "`.",
             "", "| " + " | ".join(HEADERS) + " |", "|" + "---|" * len(HEADERS)]
    lines += ["| " + " | ".join(row) + " |" for row in table_rows(results)]
    lines += ["", "Definitions:", *DEFINITIONS, "", "## Raw counters", "", "```json",
              json.dumps(results, indent=1), "```", ""]
    return "\n".join(lines)


def print_table(rows: list) -> None:
    """Print the comparison as an aligned terminal table."""
    widths = [max(len(h), *(len(r[i]) for r in rows)) for i, h in enumerate(HEADERS)]
    sep = "+".join("-" * (w + 2) for w in widths)
    print(sep)
    print("|".join(f" {h[:w]:<{w}} " for h, w in zip(HEADERS, widths)))
    print(sep)
    for row in rows:
        print("|".join(f" {c[:w]:<{w}} " for c, w in zip(row, widths)))
    print(sep)


def check_loopback_sources() -> None:
    """The demo gives the attacker and the legit client their own loopback addresses (Linux supports this)."""
    for source in (LEGIT_SOURCE, ATTACKER_SOURCE):
        with socket.socket() as s:
            try:
                s.bind((source, 0))
            except OSError as err:
                sys.exit(f"error: cannot bind {source} ({err}); this demo needs a 127.0.0.0/8 loopback (Linux)")


def orchestrate(args) -> int:
    """Run every attack without and with the gate, then report."""
    check_loopback_sources()
    if not os.path.exists(GATE_COMMANDS["rust"][0]) and args.engine == "rust":
        sys.exit("error: build the Rust gate first: (cd rust && cargo build --release), or use --engine python")
    secret = secrets.token_bytes(32)
    attacks = [int(a) for a in args.attacks.split(",")]
    began = time.perf_counter()
    results = []
    for attack in attacks:
        item = {"attack": attack, "name": ATTACKS[attack][0]}
        for key, gated in (("without", False), ("with", True)):
            print(f"[{attack}] {ATTACKS[attack][0]}: run {'B (with CadenceGate)' if gated else 'A (direct)'} ...",
                  flush=True)
            item[key] = one_run(attack, gated, args, secret)
        results.append(item)
    meta = {"when": time.strftime("%Y-%m-%d %H:%M %Z"), "machine": f"{platform.system()} {platform.machine()}",
            "cpus": os.cpu_count(), "python": platform.python_version(), "engine": args.engine,
            "seconds": args.seconds, "total_s": time.perf_counter() - began}
    print()
    print_table(table_rows(results))
    print(f"\nengine={args.engine}  {args.seconds:.1f} s per attack  total {meta['total_s']:.1f} s")
    if args.write:
        suffix = "" if args.engine == "rust" else f"_{args.engine}"
        with open(os.path.join(HERE, f"DEMO_RESULTS{suffix}.md"), "w") as f:
            f.write(markdown(results, meta))
        with open(os.path.join(HERE, f"demo_results{suffix}.json"), "w") as f:
            json.dump({"meta": meta, "results": results}, f, indent=1)
        print(f"wrote demo/DEMO_RESULTS{suffix}.md and demo/demo_results{suffix}.json")
    return 0


def main(argv: list[str] | None = None) -> int:
    """Entry point (orchestrator, or the attacker child with --role attacker)."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--engine", choices=sorted(GATE_COMMANDS), default="rust")
    parser.add_argument("--seconds", type=float, default=2.0, help="length of each attack (0.5..30)")
    parser.add_argument("--attacks", default="1,2,3,4,5", help="comma-separated subset, e.g. 2,4")
    parser.add_argument("--no-write", dest="write", action="store_false", help="do not write result files")
    parser.add_argument("--role", choices=["orchestrator", "attacker"], default="orchestrator")
    parser.add_argument("--attack", type=int, choices=sorted(ATTACKS), default=1)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--expired-token", default="0.0")
    args = parser.parse_args(argv)
    if not 0.5 <= args.seconds <= 30:
        parser.error("--seconds must be between 0.5 and 30")
    if any(a not in ("1", "2", "3", "4", "5") for a in args.attacks.split(",")):
        parser.error("--attacks takes numbers 1-5")
    if args.role == "attacker":
        print(json.dumps(run_attacker(args.attack, args.port, args.seconds, args.expired_token)), flush=True)
        return 0
    return orchestrate(args)


if __name__ == "__main__":
    sys.exit(main())
