# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""Compile, run and cross-check the SCRAWL layer of CadenceGate v1.

  python3 policy_check.py          (finds rosetta on PATH)

1. Compiles every .scrawl file here with the real `rosetta` 1.4 compiler,
   writes the SYNAPSE frame to frames/<name>.syn, decompiles it again and
   checks the round trip compiles to identical bytes.
2. Renders gate_policy.scrawl for all 16 combinations of the four gate
   verdicts, runs each on the SCRAWL VM, and checks the yielded route
   against route_reference(), which mirrors the order of checks in
   python/server.py (_handle/_protected) and rust/src/server.rs (handle).
3. Prints frame sizes next to an equivalent compact JSON message.
Exits 1 on any mismatch.
"""

from __future__ import annotations

import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROUTES = {1: "fast_path", 2: "pow_pass", 3: "tarpit", 4: "challenge"}
INPUTS = ("R1", "R2", "R3", "R4")  # token_ok, pow_ok, decoy, over_limit
EXPECTED = {"gate_policy.scrawl": [2], "gate_consensus.scrawl": [1], "gate_heartbeat.scrawl": [1]}

# Compact JSON a text-protocol gate cluster would send for the same content.
JSON_EQUIVALENT = {
    "gate_policy.scrawl": {"type": "route_decision", "inputs": {"token_ok": False, "pow_ok": True,
                           "decoy": False, "over_limit": False}, "route": "pow_pass"},
    "gate_consensus.scrawl": {"type": "consensus_round", "auth": {"seed": 31342, "depth": 8},
                              "proposal": 7, "action": "tarpit_client", "agents": [0, 1, 2], "quorum": 0.66,
                              "votes": [{"agent": 0, "vote": "APPROVE"}, {"agent": 1, "vote": "APPROVE"},
                                        {"agent": 2, "vote": "REJECT"}], "commit": True},
    "gate_heartbeat.scrawl": {"type": "heartbeat", "seed": 51966, "depth": 16, "verify": True},
}


def route_reference(token_ok: bool, pow_ok: bool, decoy: bool, over_limit: bool) -> int:
    """The gate's routing order, as in python/server.py and rust/src/server.rs."""
    if decoy or over_limit:
        return 3
    if token_ok:
        return 1
    if pow_ok:
        return 2
    return 4


def find_rosetta() -> str:
    """Locate the rosetta 1.4 compiler on PATH."""
    found = shutil.which("rosetta")
    if found:
        return found
    sys.exit("rosetta 1.4 not found; install with: cargo install --git "
             "https://github.com/ZodiacDog/SCRAWL-v1.1 --tag v1.4.0 --bin rosetta")


def run(rosetta: str, *args: str) -> subprocess.CompletedProcess:
    """Run one rosetta subcommand (argv list, no shell)."""
    return subprocess.run([rosetta, *args], capture_output=True, text=True, timeout=30, check=False)


def yielded(output: str) -> list[int]:
    """Values from the 'yielded: [...]' line of `rosetta run`."""
    match = re.search(r"yielded: \[(.*?)\]", output)
    return [int(x) for x in match.group(1).split(",") if x.strip()] if match else []


def render_policy(template: str, verdicts: tuple[bool, ...]) -> str:
    """gate_policy.scrawl with one CAS input line per true verdict."""
    lines = [line for line in template.splitlines() if not line.startswith("R9 = state.compare_and_swap(R2,")]
    marker = lines.index("# ── route ──")
    sets = [f"R9 = state.compare_and_swap({reg}, expected=0, new=1)" for reg, on in zip(INPUTS, verdicts) if on]
    return "\n".join(lines[:marker] + sets + [""] + lines[marker:]) + "\n"


def compile_hex(rosetta: str, path: str) -> list[str]:
    """Frame bytes as hex tokens."""
    return run(rosetta, "compile", path).stdout.split()


def check_program(rosetta: str, name: str) -> tuple[bool, int, str]:
    """Check, compile to frames/, run, decompile and recompile one program."""
    path = os.path.join(HERE, name)
    check = run(rosetta, "check", path)
    frame_path = os.path.join(HERE, "frames", name.replace(".scrawl", ".syn"))
    comp = run(rosetta, "compile", path, "-o", frame_path)
    result = run(rosetta, "run", path)
    with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False) as tmp:
        tmp.write(run(rosetta, "decompile", frame_path).stdout)
    again = compile_hex(rosetta, tmp.name)
    os.unlink(tmp.name)
    original = compile_hex(rosetta, path)
    with open(frame_path, "rb") as handle:
        frame = handle.read()
    round_trip = again == original and bytes.fromhex("".join(original)) == frame
    ok = (check.returncode == 0 and comp.returncode == 0 and result.returncode == 0
          and yielded(result.stdout) == EXPECTED[name] and round_trip and not check.stderr.strip())
    detail = (f"{check.stdout.strip()}; yielded {yielded(result.stdout)}; "
              f"round-trip {'identical' if round_trip else 'DIFFERENT'}; "
              f"notes/warnings: {check.stderr.strip() or 'none'}")
    return ok, len(frame), detail


def check_policy_table(rosetta: str) -> int:
    """Run gate_policy.scrawl for all 16 verdict combinations; return the failure count."""
    failures = 0
    with open(os.path.join(HERE, "gate_policy.scrawl")) as handle:
        template = handle.read()
    for verdicts in itertools.product((False, True), repeat=4):
        with tempfile.NamedTemporaryFile("w", suffix=".scrawl", delete=False) as tmp:
            tmp.write(render_policy(template, verdicts))
        result = run(rosetta, "run", tmp.name)
        os.unlink(tmp.name)
        got = yielded(result.stdout)
        ok = result.returncode == 0 and got == [route_reference(*verdicts)]
        failures += not ok
        flags = " ".join(f"{n}={int(v)}" for n, v in zip(("token", "pow", "decoy", "over"), verdicts))
        print(f"  {'PASS' if ok else 'FAIL'} {flags} -> {ROUTES.get(got[0] if got else 0, got)}")
    return failures


def main() -> int:
    """Run all three checks; exit 1 on any failure."""
    rosetta = find_rosetta()
    print(run(rosetta, "--version").stdout.strip())
    os.makedirs(os.path.join(HERE, "frames"), exist_ok=True)
    failures, sizes = 0, {}
    print("\n[1] compile, run, round-trip")
    for name in sorted(EXPECTED):
        ok, frame_len, detail = check_program(rosetta, name)
        failures += not ok
        sizes[name] = (frame_len, len(json.dumps(JSON_EQUIVALENT[name], separators=(",", ":")).encode()))
        print(f"  {'PASS' if ok else 'FAIL'} {name}: {detail}")
    print("\n[2] gate_policy.scrawl vs the gate's routing order (16 verdict combinations)")
    failures += check_policy_table(rosetta)
    print("\n[3] frame size vs equivalent compact JSON")
    for name, (frame, js) in sizes.items():
        print(f"  {name:<24} SYNAPSE {frame:>4} B   JSON {js:>4} B   {100 * (1 - frame / js):5.1f}% smaller")
    print(f"\n{'ALL PASS' if failures == 0 else f'{failures} FAILURE(S)'}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
