# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""Tarpit pacing profiles: how long to wait before each slow-drip chunk.

Every profile is an endless iterator of delays in whole milliseconds.
`fixed`, `stutter` and `custom` without jitter are deterministic, so the
Python and Rust implementations produce identical sequences (checked by
../interop). `random` and any jitter use the OS CSPRNG (`secrets`), so a
scanner cannot predict or fingerprint the pauses.

Spec strings (same grammar in Rust):
  fixed:<ms>
  random:<min_ms>-<max_ms>
  stutter[:<burst_n>,<burst_ms>,<pause_ms>,<trickle_n>,<trickle_ms>][~<jitter_pct>]
  custom:<ms>,<ms>,...[~<jitter_pct>]
"""

from __future__ import annotations

import secrets
from collections.abc import Iterator
from dataclasses import dataclass, field

MAX_DELAY_MS = 60_000
MAX_JITTER_PCT = 90
MAX_CUSTOM_STEPS = 256
MIN_PERIOD_MS = 10
STUTTER_DEFAULT = (5, 40, 4000, 8, 900)


def _check_ms(value: int) -> int:
    if not 0 <= value <= MAX_DELAY_MS:
        raise ValueError(f"delay {value} ms is outside 0..{MAX_DELAY_MS}")
    return value


def jitter(delay_ms: int, pct: int) -> int:
    """Move a delay up or down by a CSPRNG-chosen amount of at most pct percent."""
    if pct == 0 or delay_ms == 0:
        return delay_ms
    span = delay_ms * pct // 100
    return max(0, delay_ms - span + secrets.randbelow(2 * span + 1))


@dataclass
class Profile:
    kind: str
    params: tuple[int, ...] = ()
    delays: list[int] = field(default_factory=list)
    jitter_pct: int = 0

    def __post_init__(self) -> None:
        if not 0 <= self.jitter_pct <= MAX_JITTER_PCT:
            raise ValueError(f"jitter must be 0..{MAX_JITTER_PCT} percent")
        if self.kind == "fixed":
            (_check_ms(self.params[0]),)
        elif self.kind == "random":
            lo, hi = self.params
            _check_ms(lo), _check_ms(hi)
            if lo > hi:
                raise ValueError("random: min must be <= max")
        elif self.kind == "stutter":
            burst_n, burst_ms, pause_ms, trickle_n, trickle_ms = self.params
            for ms in (burst_ms, pause_ms, trickle_ms):
                _check_ms(ms)
            if not (0 <= burst_n <= 1000 and 0 <= trickle_n <= 1000):
                raise ValueError("stutter counts must be 0..1000")
        elif self.kind == "custom":
            if not 1 <= len(self.delays) <= MAX_CUSTOM_STEPS:
                raise ValueError(f"custom needs 1..{MAX_CUSTOM_STEPS} delays")
            for ms in self.delays:
                _check_ms(ms)
        else:
            raise ValueError(f"unknown profile {self.kind!r}")
        # A pattern of all-zero delays would stream filler at full speed and cost
        # the defender bandwidth, so every period must wait at least MIN_PERIOD_MS.
        period = self.params[1] if self.kind == "random" else sum(self.cycle())
        if period < MIN_PERIOD_MS:
            raise ValueError(f"pattern must wait at least {MIN_PERIOD_MS} ms per period")

    def cycle(self) -> list[int]:
        """One period of the base (un-jittered) pattern. Not defined for random."""
        if self.kind == "fixed":
            return [self.params[0]]
        if self.kind == "stutter":
            burst_n, burst_ms, pause_ms, trickle_n, trickle_ms = self.params
            return [burst_ms] * burst_n + [pause_ms] + [trickle_ms] * trickle_n
        if self.kind == "custom":
            return list(self.delays)
        raise ValueError("random has no fixed cycle")

    def delays_ms(self) -> Iterator[int]:
        """Endless delays in milliseconds (CSPRNG for random and jitter)."""
        if self.kind == "random":
            lo, hi = self.params
            while True:
                yield lo + secrets.randbelow(hi - lo + 1)
        base = self.cycle()
        while True:
            for ms in base:
                yield jitter(ms, self.jitter_pct)

    def describe(self) -> str:
        """Canonical spec string; parse_profile(describe()) gives the same profile."""
        if self.kind == "fixed":
            text = f"fixed:{self.params[0]}"
        elif self.kind == "random":
            text = f"random:{self.params[0]}-{self.params[1]}"
        elif self.kind == "stutter":
            text = "stutter:" + ",".join(map(str, self.params))
        else:
            text = "custom:" + ",".join(map(str, self.delays))
        return text + (f"~{self.jitter_pct}" if self.jitter_pct else "")


def _ints(text: str) -> list[int]:
    try:
        return [int(part) for part in text.split(",") if part.strip() != ""]
    except ValueError as exc:
        raise ValueError(f"expected comma-separated integers, got {text!r}") from exc


def _split_jitter(spec: str) -> tuple[str, int]:
    """Split an optional '~<pct>' jitter suffix off a spec."""
    if "~" not in spec:
        return spec, 0
    body, _, jit = spec.partition("~")
    if not jit.isdigit():
        raise ValueError("jitter must be an integer percent, e.g. custom:50,1200~20")
    return body, int(jit)


def _fixed(args: str | None, jitter_pct: int) -> Profile:
    if jitter_pct:
        raise ValueError("fixed takes no jitter; use random or custom~N")
    values = _ints(args or "1000")
    if len(values) != 1:
        raise ValueError("fixed:<ms>")
    return Profile("fixed", (values[0],))


def _random(args: str | None, jitter_pct: int) -> Profile:
    if jitter_pct:
        raise ValueError("random is already random; jitter is not allowed")
    lo, sep, hi = (args or "200-3000").partition("-")
    if not sep or not lo.strip().isdigit() or not hi.strip().isdigit():
        raise ValueError("random:<min_ms>-<max_ms>")
    return Profile("random", (int(lo), int(hi)))


def _stutter(args: str | None, jitter_pct: int) -> Profile:
    values = _ints(args) if args else list(STUTTER_DEFAULT)
    if len(values) != 5:
        raise ValueError("stutter:<burst_n>,<burst_ms>,<pause_ms>,<trickle_n>,<trickle_ms>")
    return Profile("stutter", tuple(values), jitter_pct=jitter_pct)


def _custom(args: str | None, jitter_pct: int) -> Profile:
    return Profile("custom", delays=_ints(args or ""), jitter_pct=jitter_pct)


_BUILDERS = {"fixed": _fixed, "random": _random, "stutter": _stutter, "custom": _custom}


def parse_profile(spec: str) -> Profile:
    """Parse a pacing spec such as 'stutter', 'random:200-3000' or 'custom:50,1200~20'."""
    body, jitter_pct = _split_jitter(spec.strip())
    kind, sep, args = body.partition(":")
    kind = kind.strip().lower()
    if sep and not args.strip():
        raise ValueError(f"{kind}: values are missing after ':'")
    builder = _BUILDERS.get(kind)
    if builder is None:
        raise ValueError(f"unknown profile {kind!r}; use fixed, random, stutter or custom")
    return builder(args if sep else None, jitter_pct)


def first_n(profile: Profile, n: int) -> list[int]:
    """The first n delays of a profile."""
    out = []
    for ms in profile.delays_ms():
        if len(out) == n:
            break
        out.append(ms)
    return out
