#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
#
# Re-run every CadenceGate check and keep the logs in verification/.
#
#   ./verify_all.sh
#
# Needs: python3 (3.10+; python3.10..python3.13 are used when present), cargo, and on PATH:
#   rosetta 1.4.0 (SCRAWL compiler), ruff, code-cleaner.
# Override tools with ROSETTA_DIR, RUFF and CODE_CLEANER. If CODE_CLEANER_PATCHED points at a Code Cleaner
# build with the Rust raw-string fix (see README), it is run as well.
set -u
cd "$(dirname "$0")"
LOG=verification
mkdir -p "$LOG"
[ -n "${ROSETTA_DIR:-}" ] && export PATH="$ROSETTA_DIR:$PATH"
CC=${CODE_CLEANER:-code-cleaner}
RUFF=${RUFF:-ruff}
status=0
step() { # name, command...
  local name=$1; shift
  if "$@" >"$LOG/$name.txt" 2>&1; then echo "PASS  $name"; else echo "FAIL  $name (exit $?)"; status=1; fi
}
for v in 3.10 3.11 3.12 3.13; do
  command -v "python$v" >/dev/null && step "python-unittest-py$v" bash -c "cd python && python$v -m unittest discover -s tests -v"
done
step rust-cargo-test bash -c "cd rust && cargo test 2>&1"
step rust-build-release bash -c "cd rust && cargo build --release 2>&1 && ! cargo build --all-targets 2>&1 | grep -q '^warning'"
step interop bash -c "cd interop && python3 -m unittest -v test_interop.py"
step demo-smoke python3 demo/side_by_side_demo.py --seconds 1 --no-write
step scrawl-policy-check bash -c "cd scrawl && python3 policy_check.py"
step scrawl-code-cleaner bash -c "for f in scrawl/*.scrawl; do $CC scrawl check \$f || exit 1; $CC scrawl run \$f || exit 1; done"
step ruff "$RUFF" check python interop scrawl/policy_check.py demo
# Python + SCRAWL must pass Code Cleaner's gate (fail on medium or worse, see pyproject.toml).
step code-cleaner-python-scrawl "$CC" analyze python interop demo scrawl
# Whole project, stock tool: informational (Code Cleaner 1.4.0 has a Rust raw-string false positive, see README).
"$CC" analyze . >"$LOG/code-cleaner-stock.txt" 2>&1; echo "INFO  code-cleaner-stock (whole project) exit $?"
if [ -n "${CODE_CLEANER_PATCHED:-}" ]; then
  step code-cleaner-patched "$CODE_CLEANER_PATCHED" analyze .
fi
exit $status
