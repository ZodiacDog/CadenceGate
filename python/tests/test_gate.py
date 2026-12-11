# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""CadenceGate v1 Python test suite (stdlib unittest only).

Run from the python/ directory:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import itertools
import json
import os
import sys
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import gate
import sequencer
import server

SECRET = bytes.fromhex("00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff")
NOW = 1_800_000_000


class TokenTests(unittest.TestCase):
    def test_valid_token(self):
        """A fresh token verifies at the edges of the +/-300 s window."""
        token = gate.mint_token(SECRET, now=NOW)
        self.assertTrue(gate.verify_token(SECRET, token, now=NOW))
        self.assertTrue(gate.verify_token(SECRET, token, now=NOW + 300))
        self.assertTrue(gate.verify_token(SECRET, token, now=NOW - 300))

    def test_token_format_matches_spec(self):
        """Token bytes match the SPEC.md formula."""
        token = gate.mint_token(SECRET, now=NOW)
        expected = hmac.new(SECRET, f"cadencegate/v1/token:{NOW}".encode(), hashlib.sha256).hexdigest()
        self.assertEqual(token, f"{NOW}.{expected}")

    def test_expired_and_future_tokens(self):
        """Tokens 301 s old or 301 s ahead fail."""
        token = gate.mint_token(SECRET, now=NOW)
        self.assertFalse(gate.verify_token(SECRET, token, now=NOW + 301))
        self.assertFalse(gate.verify_token(SECRET, token, now=NOW - 301))

    def test_tampered_token(self):
        """Changing the MAC or the timestamp fails."""
        token = gate.mint_token(SECRET, now=NOW)
        ts, mac = token.split(".")
        flipped = mac[:-1] + ("0" if mac[-1] != "0" else "1")
        self.assertFalse(gate.verify_token(SECRET, f"{ts}.{flipped}", now=NOW))
        self.assertFalse(gate.verify_token(SECRET, f"{int(ts) + 1}.{mac}", now=NOW))

    def test_wrong_secret(self):
        """A token from another secret fails."""
        token = gate.mint_token(SECRET, now=NOW)
        self.assertFalse(gate.verify_token(b"x" * 32, token, now=NOW))

    def test_malformed_tokens(self):
        """Malformed tokens fail without raising."""
        for bad in ["", "abc", "123", "123.", ".abc", "12a.00", f"{NOW}." + "g" * 64,
                    f"{NOW}." + "0" * 63, "9" * 200, f"{NOW}.\u00e9" + "0" * 63]:
            self.assertFalse(gate.verify_token(SECRET, bad, now=NOW), bad)


class PowTests(unittest.TestCase):
    def test_leading_zero_bits(self):
        """Leading-zero-bit counting at byte and bit boundaries."""
        self.assertEqual(gate.leading_zero_bits(b"\x00\x00\xff"), 16)
        self.assertEqual(gate.leading_zero_bits(b"\x00\x0f"), 12)
        self.assertEqual(gate.leading_zero_bits(b"\x80"), 0)
        self.assertEqual(gate.leading_zero_bits(b"\x01"), 7)
        self.assertEqual(gate.leading_zero_bits(b"\x00\x00"), 16)

    def test_mint_solve_verify(self):
        """Solve finds the smallest valid solution and it verifies."""
        chal = gate.mint_challenge(SECRET, 12, ttl=60, now=NOW)
        solution = gate.solve_challenge(chal)
        self.assertEqual(gate.verify_solution(SECRET, chal, solution, now=NOW), gate.VerifyResult.OK)
        self.assertGreaterEqual(gate.leading_zero_bits(gate.pow_digest(chal.nonce, solution)), 12)
        # The solver returns the smallest solution, so every smaller value must fail.
        for smaller in range(max(0, solution - 50), solution):
            self.assertEqual(gate.verify_solution(SECRET, chal, smaller, now=NOW),
                             gate.VerifyResult.INSUFFICIENT_WORK)

    def test_header_round_trip(self):
        """Challenge header parse/serialize round-trips."""
        chal = gate.mint_challenge(SECRET, 14, now=NOW)
        self.assertEqual(gate.Challenge.from_header(chal.to_header()), chal)
        with self.assertRaises(ValueError):
            gate.Challenge.from_header("a.b.c")

    def test_expired(self):
        """A solved but expired challenge fails."""
        chal = gate.mint_challenge(SECRET, 8, ttl=60, now=NOW)
        solution = gate.solve_challenge(chal)
        self.assertEqual(gate.verify_solution(SECRET, chal, solution, now=NOW + 61), gate.VerifyResult.EXPIRED)

    def test_bad_signature_and_downgrade(self):
        """Lowering difficulty, extending expiry or a wrong secret fails the signature."""
        chal = gate.mint_challenge(SECRET, 12, now=NOW)
        solution = gate.solve_challenge(chal)
        lowered = gate.Challenge(chal.nonce, chal.expires, 4, chal.sig)  # attacker lowers difficulty
        self.assertEqual(gate.verify_solution(SECRET, lowered, solution, now=NOW), gate.VerifyResult.BAD_SIGNATURE)
        longer = gate.Challenge(chal.nonce, chal.expires + 999, 12, chal.sig)  # attacker extends expiry
        self.assertEqual(gate.verify_solution(SECRET, longer, solution, now=NOW), gate.VerifyResult.BAD_SIGNATURE)
        self.assertEqual(gate.verify_solution(b"y" * 32, chal, solution, now=NOW), gate.VerifyResult.BAD_SIGNATURE)

    def test_insufficient_leading_zeros(self):
        """A solution without enough zero bits fails."""
        chal = gate.mint_challenge(SECRET, 16, now=NOW, nonce="ab" * 16)
        bad = next(n for n in range(1000) if gate.leading_zero_bits(gate.pow_digest(chal.nonce, n)) < 16)
        self.assertEqual(gate.verify_solution(SECRET, chal, bad, now=NOW), gate.VerifyResult.INSUFFICIENT_WORK)

    def test_too_easy_and_malformed(self):
        """Below-minimum difficulty, negative solutions and bad nonces fail."""
        chal = gate.mint_challenge(SECRET, 8, now=NOW)
        solution = gate.solve_challenge(chal)
        self.assertEqual(gate.verify_solution(SECRET, chal, solution, now=NOW, min_difficulty=12),
                         gate.VerifyResult.TOO_EASY)
        self.assertEqual(gate.verify_solution(SECRET, chal, -1, now=NOW), gate.VerifyResult.MALFORMED)
        weird = gate.Challenge("ZZ" * 16, chal.expires, 8, chal.sig)
        self.assertEqual(gate.verify_solution(SECRET, weird, solution, now=NOW), gate.VerifyResult.MALFORMED)
        with self.assertRaises(ValueError):
            gate.mint_challenge(SECRET, 33)

    def test_replay_cache(self):
        """Spent nonces are refused; the cache stays bounded and expires entries."""
        cache = gate.ReplayCache(capacity=3)
        self.assertTrue(cache.spend("a", NOW + 10, now=NOW))
        self.assertFalse(cache.spend("a", NOW + 10, now=NOW))
        for name in "bcd":
            self.assertTrue(cache.spend(name, NOW + 10, now=NOW))
        self.assertLessEqual(len(cache), 3)
        self.assertTrue(cache.spend("e", NOW + 100, now=NOW + 50))  # expired entries are dropped
        self.assertEqual(len(cache), 1)

    def test_adaptive_difficulty(self):
        """Failures raise difficulty up to the cap, trigger the tarpit and decay."""
        table = gate.AdaptiveDifficulty(base=12, maximum=15, decay_seconds=100, tarpit_after=5, capacity=2)
        self.assertEqual(table.difficulty_for("c", now=0), 12)
        for _ in range(5):
            table.record_failure("c", now=1)
        self.assertEqual(table.difficulty_for("c", now=2), 15)  # capped at maximum
        self.assertTrue(table.should_tarpit("c", now=2))
        self.assertEqual(table.difficulty_for("c", now=200), 12)  # decayed
        for name in ("x", "y", "z"):
            table.record_failure(name, now=300)
        self.assertEqual(len(table), 2)  # bounded


class SequencerTests(unittest.TestCase):
    def test_fixed(self):
        """fixed repeats one delay."""
        self.assertEqual(sequencer.first_n(sequencer.parse_profile("fixed:250"), 4), [250] * 4)

    def test_random_bounds_and_variation(self):
        """random stays in range and varies."""
        values = sequencer.first_n(sequencer.parse_profile("random:100-200"), 400)
        self.assertTrue(all(100 <= v <= 200 for v in values))
        self.assertGreater(len(set(values)), 20)

    def test_stutter_pattern(self):
        """stutter is burst, pause, trickle, repeated."""
        prof = sequencer.parse_profile("stutter:3,40,4000,2,900")
        self.assertEqual(sequencer.first_n(prof, 12), [40, 40, 40, 4000, 900, 900, 40, 40, 40, 4000, 900, 900])
        self.assertEqual(sequencer.parse_profile("stutter").params, sequencer.STUTTER_DEFAULT)

    def test_custom_loop_and_jitter(self):
        """custom loops and jitter stays within +/- pct."""
        prof = sequencer.parse_profile("custom:50,50,1200,100,3000")
        self.assertEqual(sequencer.first_n(prof, 7), [50, 50, 1200, 100, 3000, 50, 50])
        jittered = sequencer.parse_profile("custom:1000,2000~20")
        values = sequencer.first_n(jittered, 200)
        self.assertTrue(all(800 <= v <= 1200 for v in values[0::2]))
        self.assertTrue(all(1600 <= v <= 2400 for v in values[1::2]))
        self.assertGreater(len(set(values)), 10)

    def test_bad_specs(self):
        """Invalid specs raise ValueError."""
        for bad in ["nope", "fixed:", "fixed:-1", "random:5", "random:300-100", "stutter:1,2",
                    "custom:", "custom:0,0", "custom:1,x", "fixed:100~10", "custom:10~95", "fixed:70000"]:
            with self.assertRaises(ValueError, msg=bad):
                sequencer.parse_profile(bad)

    def test_describe_round_trip(self):
        """describe() gives back the canonical spec."""
        for spec in ["fixed:250", "random:10-20", "stutter:5,40,4000,8,900", "custom:5,6,7~10"]:
            self.assertEqual(sequencer.parse_profile(spec).describe(), spec)


async def close(writer) -> None:
    """Close a stream writer and wait for it."""
    writer.close()
    try:
        await writer.wait_closed()
    except ConnectionError:
        pass


async def http_get(port: int, path: str, headers: dict | None = None, read_all: bool = True):
    """Minimal raw HTTP GET; returns (status, headers, body) or the open stream."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    lines = [f"GET {path} HTTP/1.1", "Host: 127.0.0.1"] + [f"{k}: {v}" for k, v in (headers or {}).items()]
    writer.write(("\r\n".join(lines) + "\r\n\r\n").encode())
    await writer.drain()
    if not read_all:
        return reader, writer
    data = await asyncio.wait_for(reader.read(), 10)
    await close(writer)
    head, _, body = data.partition(b"\r\n\r\n")
    status = int(head.split(b" ")[1])
    hdrs = dict(line.split(": ", 1) for line in head.decode().split("\r\n")[1:])
    return status, {k.lower(): v for k, v in hdrs.items()}, body


class ServerTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Start a server on a free port with small limits."""
        self.config = server.GateConfig(
            secret=SECRET, port=0, base_difficulty=10, max_difficulty=14, tarpit_after_failures=4,
            tarpit_profile="fixed:100", tarpit_max_conns=2, tarpit_max_seconds=0.75, chunk_bytes=4,
        )
        self.server = server.GateServer(self.config)
        self.port = await self.server.start()

    async def asyncTearDown(self):
        """Stop the server."""
        await self.server.stop()

    async def test_health(self):
        """GET /health answers 200 ok."""
        status, _, body = await http_get(self.port, "/health")
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["status"], "ok")

    async def test_fast_path_token(self):
        """A valid token gets 200 quickly."""
        started = time.perf_counter()
        status, _, body = await http_get(self.port, "/protected", {"X-Gate-Token": gate.mint_token(SECRET)})
        self.assertEqual(status, 200)
        self.assertEqual(json.loads(body)["via"], "token")
        self.assertLess(time.perf_counter() - started, 1.0)

    async def test_unauthenticated_gets_challenge(self):
        """No credentials gets 401 and a signed challenge."""
        status, headers, body = await http_get(self.port, "/protected")
        self.assertEqual(status, 401)
        payload = json.loads(body)
        self.assertEqual(payload["header"], headers["x-gate-challenge"])
        self.assertEqual(payload["challenge"]["difficulty_bits"], 10)

    async def test_solved_pow_passes_once(self):
        """A solved challenge passes once; the replay is refused."""
        _, headers, _ = await http_get(self.port, "/challenge")
        chal = gate.Challenge.from_header(headers["x-gate-challenge"])
        solution = gate.solve_challenge(chal)
        proof = {"X-Gate-Challenge": chal.to_header(), "X-Gate-Solution": str(solution)}
        status, _, body = await http_get(self.port, "/protected", proof)
        self.assertEqual((status, json.loads(body)["via"]), (200, "pow"))
        status, _, body = await http_get(self.port, "/protected", proof)  # replay
        self.assertEqual(status, 401)
        self.assertIn("replayed", json.loads(body)["error"])

    async def test_bad_token_and_bad_pow_raise_difficulty_then_tarpit(self):
        """Each failure adds a bit; the fourth sends the client to the tarpit."""
        bits = []
        for _ in range(3):
            _, _, body = await http_get(self.port, "/protected", {"X-Gate-Token": "1.bad"})
            bits.append(json.loads(body)["challenge"]["difficulty_bits"])
        self.assertEqual(bits, [11, 12, 13])
        status, _, _ = await http_get(self.port, "/protected", {"X-Gate-Challenge": "x", "X-Gate-Solution": "1"})
        self.assertEqual(status, 401)
        status, headers, _ = await http_get(self.port, "/protected")  # 4 failures -> tarpit
        self.assertEqual(status, 200)
        self.assertEqual(headers.get("transfer-encoding"), "chunked")

    async def test_decoy_tarpit_timing(self):
        """A decoy path gets chunks about 100 ms apart until the time limit."""
        reader, writer = await http_get(self.port, "/.env", read_all=False)
        head = await reader.readuntil(b"\r\n\r\n")
        self.assertIn(b"Transfer-Encoding: chunked", head)
        arrivals = []
        started = time.perf_counter()
        while True:
            size_line = await asyncio.wait_for(reader.readline(), 5)
            size = int(size_line.strip(), 16)
            payload = await reader.readexactly(size + 2)
            if size == 0:
                break
            arrivals.append(time.perf_counter() - started)
            self.assertEqual(len(payload) - 2, 4)
        await close(writer)
        # fixed:100 for 0.75 s -> 7 chunks, about 100 ms apart.
        self.assertGreaterEqual(len(arrivals), 6)
        self.assertLessEqual(len(arrivals), 8)
        gaps = [b - a for a, b in itertools.pairwise(arrivals)]
        self.assertTrue(all(0.08 <= g <= 0.25 for g in gaps), gaps)
        self.assertGreaterEqual(time.perf_counter() - started, 0.6)

    async def test_tarpit_connection_cap(self):
        """Past the tarpit cap the server answers 503 at once."""
        held = [await http_get(self.port, "/wp-login.php", read_all=False) for _ in range(2)]
        for reader, _ in held:
            await reader.readuntil(b"\r\n\r\n")
        status, _, _ = await http_get(self.port, "/admin")
        self.assertEqual(status, 503)
        self.assertEqual(self.server.stats.tarpit_rejected_full, 1)
        self.assertEqual(self.server.stats.tarpit_active, 2)
        for _, writer in held:
            await close(writer)

    async def test_not_found_and_bad_method_and_bad_request(self):
        """404, 405 and 400 paths."""
        status, _, _ = await http_get(self.port, "/nothing")
        self.assertEqual(status, 404)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(b"POST /protected HTTP/1.1\r\n\r\n")
        self.assertIn(b" 405 ", await asyncio.wait_for(reader.read(), 5))
        await close(writer)
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(b"garbage\r\n\r\n")
        self.assertIn(b" 400 ", await asyncio.wait_for(reader.read(), 5))
        await close(writer)

    async def test_oversized_headers_rejected(self):
        """Headers over the limit get 431."""
        reader, writer = await asyncio.open_connection("127.0.0.1", self.port)
        writer.write(b"GET /health HTTP/1.1\r\nX-Big: " + b"a" * 20000 + b"\r\n\r\n")
        data = await asyncio.wait_for(reader.read(), 5)
        self.assertIn(b" 431 ", data)
        await close(writer)

    async def test_clean_shutdown_with_tarpit_open(self):
        """stop() closes an open tarpit quickly."""
        reader, writer = await http_get(self.port, "/.env", read_all=False)
        await reader.readuntil(b"\r\n\r\n")
        started = time.perf_counter()
        await self.server.stop()
        self.assertLess(time.perf_counter() - started, 2.0)
        self.assertEqual(self.server.stats.tarpit_active, 0)
        self.assertEqual(await asyncio.wait_for(reader.read(), 2), b"")  # server closed the socket
        await close(writer)


class FakeOrigin:
    """A tiny origin server that records each raw request and answers 200 "ok"."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self._server = None

    async def start(self) -> int:
        """Listen on a free port and return it."""
        self._server = await asyncio.start_server(self._on_connect, "127.0.0.1", 0)
        return self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Stop listening."""
        self._server.close()
        await self._server.wait_closed()

    async def _on_connect(self, reader, writer) -> None:
        head = await reader.readuntil(b"\r\n\r\n")
        length = 0
        for line in head.decode("latin-1").split("\r\n"):
            if line.lower().startswith("content-length:"):
                length = int(line.split(":", 1)[1])
        body = await reader.readexactly(length) if length else b""
        self.requests.append(head + body)
        writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
        await writer.drain()
        await close(writer)


async def http_raw(port: int, raw: bytes) -> bytes:
    """Send raw request bytes and read the whole response."""
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(raw)
    await writer.drain()
    data = await asyncio.wait_for(reader.read(), 10)
    await close(writer)
    return data


class UpstreamTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        """Start a fake origin and a gate in upstream mode in front of it."""
        self.origin = FakeOrigin()
        origin_port = await self.origin.start()
        self.config = server.GateConfig(
            secret=SECRET, port=0, base_difficulty=10, max_difficulty=14, tarpit_after_failures=4,
            tarpit_profile="fixed:100", tarpit_max_conns=4, tarpit_max_seconds=0.5, chunk_bytes=4,
            upstream=f"127.0.0.1:{origin_port}", trusted_proxies=("127.0.0.1",),
        )
        self.server = server.GateServer(self.config)
        self.port = await self.server.start()

    async def asyncTearDown(self):
        """Stop the gate, then the origin."""
        await self.server.stop()
        await self.origin.stop()

    async def test_token_post_is_forwarded_without_gate_headers(self):
        """A token-holding POST reaches the origin with its body and query, minus X-Gate-*."""
        raw = (f"POST /login?next=%2F HTTP/1.1\r\nHost: app\r\nX-Gate-Token: {gate.mint_token(SECRET)}\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nuser=ml&p=1").encode()
        response = await http_raw(self.port, raw)
        self.assertTrue(response.startswith(b"HTTP/1.1 200 OK"))
        self.assertTrue(response.endswith(b"\r\n\r\nok"))
        self.assertEqual(len(self.origin.requests), 1)
        forwarded = self.origin.requests[0].decode()
        self.assertTrue(forwarded.startswith("POST /login?next=%2F HTTP/1.1\r\nHost: app\r\n"))
        self.assertNotIn("x-gate", forwarded.lower())
        self.assertIn("X-Forwarded-For: 127.0.0.1\r\n", forwarded)
        self.assertIn("Connection: close\r\n", forwarded)
        self.assertTrue(forwarded.endswith("Content-Length: 11\r\nConnection: close\r\n\r\nuser=ml&p=1"))
        self.assertEqual(self.server.health()["proxied"], 1)

    async def test_unauthenticated_never_reaches_origin(self):
        """No credentials on any path gets a 401 challenge; the origin sees nothing."""
        for path in ("/api/data", "/search?q=x", "/login"):
            status, headers, _ = await http_get(self.port, path)
            self.assertEqual(status, 401)
            self.assertIn("x-gate-challenge", headers)
        self.assertEqual(self.origin.requests, [])

    async def test_pow_pass_is_forwarded(self):
        """A solved PoW is forwarded once; its replay is refused before the origin."""
        _, headers, _ = await http_get(self.port, "/challenge")
        chal = gate.Challenge.from_header(headers["x-gate-challenge"])
        proof = {"X-Gate-Challenge": chal.to_header(), "X-Gate-Solution": str(gate.solve_challenge(chal))}
        status, _, body = await http_get(self.port, "/api/data", proof)
        self.assertEqual((status, body), (200, b"ok"))
        status, _, _ = await http_get(self.port, "/api/data", proof)
        self.assertEqual(status, 401)
        self.assertEqual(len(self.origin.requests), 1)

    async def test_decoys_and_gate_routes_stay_local(self):
        """Decoys tarpit and /health is answered by the gate; neither reaches the origin."""
        status, headers, _ = await http_get(self.port, "/config.json")
        self.assertEqual((status, headers.get("transfer-encoding")), (200, "chunked"))
        status, _, body = await http_get(self.port, "/health")
        self.assertEqual((status, json.loads(body)["status"]), (200, "ok"))
        self.assertEqual(self.origin.requests, [])

    async def test_trusted_proxy_forwarded_for_is_the_client(self):
        """Behind a trusted proxy, failures count per X-Forwarded-For client, not per proxy."""
        for _ in range(4):
            await http_get(self.port, "/api/data", {"X-Gate-Token": "1.bad", "X-Forwarded-For": "203.0.113.9"})
        status, headers, _ = await http_get(self.port, "/api/data", {"X-Forwarded-For": "203.0.113.9"})
        self.assertEqual((status, headers.get("transfer-encoding")), (200, "chunked"))  # tarpit
        status, _, _ = await http_get(self.port, "/api/data", {"X-Forwarded-For": "198.51.100.7"})
        self.assertEqual(status, 401)  # a different client is unaffected

    async def test_client_ip_ignores_forwarded_for_from_untrusted_peer(self):
        """X-Forwarded-For is only honoured from a trusted proxy, and only when it parses."""
        self.assertEqual(self.server.client_ip("10.0.0.5", {"x-forwarded-for": "1.2.3.4"}), "10.0.0.5")
        self.assertEqual(self.server.client_ip("127.0.0.1", {"x-forwarded-for": "9.9.9.9, 1.2.3.4"}), "1.2.3.4")
        self.assertEqual(self.server.client_ip("127.0.0.1", {"x-forwarded-for": "junk"}), "127.0.0.1")

    async def test_bad_bodies_rejected(self):
        """Chunked request bodies get 411 and oversized ones 413, before the origin."""
        token = gate.mint_token(SECRET)
        chunked = await http_raw(self.port, (f"POST /login HTTP/1.1\r\nX-Gate-Token: {token}\r\n"
                                             "Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n").encode())
        self.assertTrue(chunked.startswith(b"HTTP/1.1 411"))
        big = await http_raw(self.port, (f"POST /login HTTP/1.1\r\nX-Gate-Token: {token}\r\n"
                                         "Content-Length: 99999999\r\n\r\n").encode())
        self.assertTrue(big.startswith(b"HTTP/1.1 413"))
        self.assertEqual(self.origin.requests, [])

    async def test_origin_down_gives_502(self):
        """An unreachable origin is reported as 502 Bad Gateway."""
        await self.origin.stop()
        self.server._upstream = ("127.0.0.1", 1)
        status, _, _ = await http_get(self.port, "/api/data", {"X-Gate-Token": gate.mint_token(SECRET)})
        self.assertEqual(status, 502)
        self.assertEqual(self.server.health()["upstream_errors"], 1)
        self.origin = FakeOrigin()  # tearDown stops a fresh one
        await self.origin.start()


class ConfigTests(unittest.TestCase):
    def test_rejects_short_secret_and_bad_profile(self):
        """GateConfig validates the secret and profile."""
        with self.assertRaises(ValueError):
            server.GateConfig(secret=b"short")
        with self.assertRaises(ValueError):
            server.GateConfig(secret=SECRET, tarpit_profile="custom:0")

    def test_bad_upstream_and_proxy_rejected(self):
        """Upstream must be host:port and trusted proxies must be IP addresses."""
        for bad in ("localhost", "host:0", ":80", "host:99999"):
            with self.assertRaises(ValueError):
                server.GateConfig(secret=SECRET, upstream=bad)
        with self.assertRaises(ValueError):
            server.GateConfig(secret=SECRET, trusted_proxies=("not-an-ip",))
        self.assertEqual(server.parse_upstream("[::1]:8080"), ("::1", 8080))


if __name__ == "__main__":
    unittest.main()
