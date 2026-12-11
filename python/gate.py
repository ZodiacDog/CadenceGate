# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""CadenceGate v1: keyed HMAC fast-path and stateless SHA-256 proof-of-work.

Standard library only. See ../SPEC.md for the wire formats this module implements.
Everything here is defensive: it decides who gets in and how much work a
client must do first. Nothing here touches the client's machine.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
import time
from collections import OrderedDict
from dataclasses import dataclass

PROTOCOL = "cadencegate/v1"
TOKEN_CONTEXT = PROTOCOL + "/token:"
CHALLENGE_CONTEXT = PROTOCOL + "/challenge:"
MAX_DIFFICULTY = 32
MIN_DIFFICULTY = 1
NONCE_BYTES = 16


def _mac(secret: bytes, message: str) -> str:
    return hmac.new(secret, message.encode("ascii"), hashlib.sha256).hexdigest()


_HEX = frozenset("0123456789abcdefABCDEF")


def _is_hex(text: str, length: int) -> bool:
    return len(text) == length and all(c in _HEX for c in text)


def leading_zero_bits(digest: bytes) -> int:
    """Count the leading zero bits of a byte string."""
    count = 0
    for byte in digest:
        if byte == 0:
            count += 8
            continue
        return count + (8 - byte.bit_length())
    return count


# ---------------------------------------------------------------- fast path


def mint_token(secret: bytes, now: int | None = None) -> str:
    """Return an X-Gate-Token value: '<unix_ts>.<hex hmac>'."""
    ts = int(time.time()) if now is None else int(now)
    return f"{ts}.{_mac(secret, TOKEN_CONTEXT + str(ts))}"


def verify_token(secret: bytes, token: str, now: int | None = None, window: int = 300) -> bool:
    """Constant-time check of an X-Gate-Token inside a +/- window (seconds)."""
    if not token or len(token) > 128:
        return False
    ts_text, sep, mac_hex = token.partition(".")
    if not sep or not ts_text.isdigit() or len(ts_text) > 12 or not _is_hex(mac_hex, 64):
        return False
    ts = int(ts_text)
    current = int(time.time()) if now is None else int(now)
    expected = _mac(secret, TOKEN_CONTEXT + ts_text)
    # Compare first, then check the window, so timing does not reveal which failed.
    mac_ok = hmac.compare_digest(expected.encode("ascii"), mac_hex.lower().encode("ascii"))
    return mac_ok and abs(current - ts) <= window


# ---------------------------------------------------------------- proof of work


@dataclass(frozen=True)
class Challenge:
    nonce: str
    expires: int
    difficulty: int
    sig: str

    def to_header(self) -> str:
        """Wire form for the X-Gate-Challenge header: nonce.expires.bits.sig."""
        return f"{self.nonce}.{self.expires}.{self.difficulty}.{self.sig}"

    def to_dict(self) -> dict:
        """JSON body form sent with a 401."""
        return {
            "nonce": self.nonce,
            "expires": self.expires,
            "difficulty_bits": self.difficulty,
            "sig": self.sig,
            "algorithm": "sha256(nonce ':' solution) leading zero bits",
        }

    @classmethod
    def from_header(cls, value: str) -> Challenge:
        """Parse the X-Gate-Challenge header; raises ValueError on a bad shape."""
        parts = value.strip().split(".")
        if len(parts) != 4:
            raise ValueError("challenge must be nonce.expires.difficulty.sig")
        nonce, expires, difficulty, sig = parts
        if not (expires.isdigit() and difficulty.isdigit()):
            raise ValueError("expires and difficulty must be integers")
        return cls(nonce, int(expires), int(difficulty), sig)


def _challenge_message(nonce: str, expires: int, difficulty: int) -> str:
    return f"{CHALLENGE_CONTEXT}{nonce}:{expires}:{difficulty}"


def mint_challenge(
    secret: bytes, difficulty: int, ttl: int = 120, now: int | None = None, nonce: str | None = None
) -> Challenge:
    """Create a signed, expiring challenge. The server keeps no copy of it."""
    if not MIN_DIFFICULTY <= difficulty <= MAX_DIFFICULTY:
        raise ValueError(f"difficulty must be {MIN_DIFFICULTY}..{MAX_DIFFICULTY}")
    current = int(time.time()) if now is None else int(now)
    nonce = secrets.token_hex(NONCE_BYTES) if nonce is None else nonce
    expires = current + ttl
    return Challenge(nonce, expires, difficulty, _mac(secret, _challenge_message(nonce, expires, difficulty)))


def pow_digest(nonce: str, solution: int) -> bytes:
    """SHA-256 of 'nonce:solution', the value whose leading zero bits are counted."""
    return hashlib.sha256(f"{nonce}:{solution}".encode("ascii")).digest()


def solve_challenge(challenge: Challenge, start: int = 0, max_tries: int | None = None) -> int:
    """Brute-force the smallest solution >= start (this is the client's cost)."""
    nonce, bits = challenge.nonce, challenge.difficulty
    prefix = f"{nonce}:".encode("ascii")
    sha = hashlib.sha256
    full_bytes, rem = divmod(bits, 8)
    mask = (0xFF << (8 - rem)) & 0xFF if rem else 0
    zero = bytes(full_bytes)
    solution = start
    limit = None if max_tries is None else start + max_tries
    while limit is None or solution < limit:
        digest = sha(prefix + str(solution).encode("ascii")).digest()
        if digest[:full_bytes] == zero and (not rem or digest[full_bytes] & mask == 0):
            return solution
        solution += 1
    raise RuntimeError("no solution found within max_tries")


class VerifyResult:
    OK = "ok"
    MALFORMED = "malformed"
    BAD_SIGNATURE = "bad_signature"
    EXPIRED = "expired"
    TOO_EASY = "too_easy"
    INSUFFICIENT_WORK = "insufficient_work"
    REPLAYED = "replayed"


def verify_solution(
    secret: bytes,
    challenge: Challenge,
    solution: int,
    now: int | None = None,
    min_difficulty: int = MIN_DIFFICULTY,
) -> str:
    """Check signature, expiry and work. Returns a VerifyResult string."""
    if (
        len(challenge.nonce) != NONCE_BYTES * 2
        or any(c not in "0123456789abcdef" for c in challenge.nonce)
        or not MIN_DIFFICULTY <= challenge.difficulty <= MAX_DIFFICULTY
        or not _is_hex(challenge.sig, 64)
        or solution < 0
        or solution >= 2**64
    ):
        return VerifyResult.MALFORMED
    expected = _mac(secret, _challenge_message(challenge.nonce, challenge.expires, challenge.difficulty))
    if not hmac.compare_digest(expected.encode("ascii"), challenge.sig.lower().encode("ascii")):
        return VerifyResult.BAD_SIGNATURE
    current = int(time.time()) if now is None else int(now)
    if current > challenge.expires:
        return VerifyResult.EXPIRED
    if challenge.difficulty < min_difficulty:
        return VerifyResult.TOO_EASY
    if leading_zero_bits(pow_digest(challenge.nonce, solution)) < challenge.difficulty:
        return VerifyResult.INSUFFICIENT_WORK
    return VerifyResult.OK


# ---------------------------------------------------------------- bounded helpers


class ReplayCache:
    """Bounded set of spent nonces so one solved challenge buys one request.

    Entries expire with their challenge; when full, the oldest entry is dropped.
    This is the only memory the PoW path uses, and it has a hard cap.
    """

    def __init__(self, capacity: int = 50_000) -> None:
        self.capacity = capacity
        self._spent: OrderedDict[str, int] = OrderedDict()

    def spend(self, nonce: str, expires: int, now: int | None = None) -> bool:
        """Mark a nonce used; False if it was already spent."""
        current = int(time.time()) if now is None else int(now)
        while self._spent:
            oldest_nonce, oldest_exp = next(iter(self._spent.items()))
            if oldest_exp >= current and len(self._spent) < self.capacity:
                break
            del self._spent[oldest_nonce]
        if nonce in self._spent:
            return False
        self._spent[nonce] = expires
        return True

    def __len__(self) -> int:
        return len(self._spent)


class AdaptiveDifficulty:
    """Per-client difficulty: base bits plus one bit per recent failure, capped.

    Failures decay after `decay_seconds`. The table holds at most `capacity`
    clients (least recently seen are dropped), so memory stays bounded.
    """

    def __init__(
        self,
        base: int = 16,
        maximum: int = 24,
        decay_seconds: int = 600,
        tarpit_after: int = 8,
        capacity: int = 10_000,
    ) -> None:
        if not MIN_DIFFICULTY <= base <= maximum <= MAX_DIFFICULTY:
            raise ValueError("need 1 <= base <= maximum <= 32")
        self.base, self.maximum = base, maximum
        self.decay_seconds, self.tarpit_after, self.capacity = decay_seconds, tarpit_after, capacity
        self._table: OrderedDict[str, tuple[int, float]] = OrderedDict()

    def _failures(self, client: str, now: float) -> int:
        entry = self._table.get(client)
        if entry is None:
            return 0
        failures, last = entry
        if now - last > self.decay_seconds:
            del self._table[client]
            return 0
        return failures

    def difficulty_for(self, client: str, now: float | None = None) -> int:
        """Difficulty in bits for this client's next challenge."""
        current = time.monotonic() if now is None else now
        return min(self.maximum, self.base + self._failures(client, current))

    def record_failure(self, client: str, now: float | None = None) -> int:
        """Count one failed attempt; returns the client's recent failures."""
        current = time.monotonic() if now is None else now
        failures = self._failures(client, current) + 1
        self._table[client] = (failures, current)
        self._table.move_to_end(client)
        while len(self._table) > self.capacity:
            self._table.popitem(last=False)
        return failures

    def should_tarpit(self, client: str, now: float | None = None) -> bool:
        """True once the client has reached the tarpit threshold."""
        current = time.monotonic() if now is None else now
        return self._failures(client, current) >= self.tarpit_after

    def __len__(self) -> int:
        return len(self._table)
