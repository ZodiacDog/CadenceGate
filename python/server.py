# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""CadenceGate v1 asyncio HTTP server (standard library only).

Routes
  GET /health      200, JSON status and counters
  GET /challenge   200, JSON signed PoW challenge (difficulty adapts per client)
  GET /protected   200 with a valid X-Gate-Token, or a solved X-Gate-Challenge +
                   X-Gate-Solution; otherwise 401 with a fresh challenge.
                   Clients with too many recent failures are sent to the tarpit.
  decoy paths      slow-drip chunked tarpit (/.env, /wp-login.php, /admin, ...)
  anything else    404

Upstream (reverse-proxy) mode, when ``upstream`` is set: every path except
/health, /challenge and the decoys goes through the same gate as /protected,
for any common method, and requests that pass are forwarded to the upstream
origin with ``X-Forwarded-For`` set and the X-Gate-* headers removed.

Defender resources are bounded: total connections, tarpit connections,
header size, header read time, tarpit lifetime and per-chunk write time all
have hard limits. The tarpit sends harmless filler text only.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import secrets
import time
from dataclasses import dataclass, field

import gate
import sequencer

DEFAULT_DECOYS = (
    "/.env",
    "/.git/config",
    "/wp-login.php",
    "/wp-admin",
    "/xmlrpc.php",
    "/admin",
    "/phpmyadmin",
    "/config.php",
    "/.aws/credentials",
    "/server-status",
    "/config.json",
    "/.git",
)

PROXY_METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
# Headers that describe one hop only, plus the gate's own; never forwarded upstream.
HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer",
                        "transfer-encoding", "upgrade", "content-length", "x-forwarded-for",
                        "x-gate-token", "x-gate-challenge", "x-gate-solution"})

REASONS = {200: "OK", 401: "Unauthorized", 404: "Not Found", 405: "Method Not Allowed",
           400: "Bad Request", 411: "Length Required", 413: "Content Too Large",
           431: "Request Header Fields Too Large", 502: "Bad Gateway", 503: "Service Unavailable"}


def parse_upstream(text: str) -> tuple[str, int]:
    """Parse ``host:port`` (``[v6]:port`` also accepted) for upstream mode."""
    host, sep, port = text.rpartition(":")
    host = host.strip("[]")
    if not sep or not host or not port.isdigit() or not 1 <= int(port) <= 65535:
        raise ValueError(f"upstream must be host:port, got {text!r}")
    return host, int(port)


@dataclass
class Request:
    """A parsed request head (header names lowercased in ``headers``, as sent in ``header_list``)."""
    method: str
    target: str
    path: str
    headers: dict
    header_list: list


@dataclass
class GateConfig:
    secret: bytes
    host: str = "127.0.0.1"
    port: int = 8080
    token_window: int = 300
    base_difficulty: int = 16
    max_difficulty: int = 24
    challenge_ttl: int = 120
    tarpit_after_failures: int = 8
    tarpit_profile: str = "stutter"
    tarpit_max_conns: int = 512
    tarpit_max_seconds: float = 600.0
    chunk_bytes: int = 8
    write_timeout: float = 30.0
    max_connections: int = 2048
    header_timeout: float = 10.0
    max_header_bytes: int = 8192
    decoy_paths: tuple[str, ...] = DEFAULT_DECOYS
    replay_capacity: int = 50_000
    upstream: str | None = None
    trusted_proxies: tuple[str, ...] = ()
    max_body_bytes: int = 1_048_576
    upstream_timeout: float = 30.0

    def __post_init__(self) -> None:
        if len(self.secret) < 16:
            raise ValueError("secret must be at least 16 bytes")
        if self.upstream is not None:
            parse_upstream(self.upstream)
        for ip in self.trusted_proxies:
            ipaddress.ip_address(ip)  # ValueError on a bad address
        sequencer.parse_profile(self.tarpit_profile)  # fail fast on a bad spec
        if not 1 <= self.chunk_bytes <= 1024:
            raise ValueError("chunk_bytes must be 1..1024")


@dataclass
class Stats:
    started: float = field(default_factory=time.time)
    requests: int = 0
    fast_path: int = 0
    pow_passed: int = 0
    pow_failed: int = 0
    challenges: int = 0
    tarpit_total: int = 0
    tarpit_active: int = 0
    tarpit_rejected_full: int = 0
    tarpit_bytes: int = 0
    connections_rejected: int = 0
    proxied: int = 0
    upstream_errors: int = 0


class GateServer:
    def __init__(self, config: GateConfig) -> None:
        self.config = config
        self.stats = Stats()
        self.difficulty = gate.AdaptiveDifficulty(
            base=config.base_difficulty,
            maximum=config.max_difficulty,
            tarpit_after=config.tarpit_after_failures,
        )
        self.replay = gate.ReplayCache(config.replay_capacity)
        self._server: asyncio.base_events.Server | None = None
        self._tasks: set[asyncio.Task] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._open = 0
        self._stopping = asyncio.Event()
        self._upstream = parse_upstream(config.upstream) if config.upstream else None
        self._trusted = frozenset(str(ipaddress.ip_address(ip)) for ip in config.trusted_proxies)

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> int:
        """Bind and start accepting; returns the bound port."""
        self._server = await asyncio.start_server(
            self._on_connect, self.config.host, self.config.port, limit=self.config.max_header_bytes
        )
        return self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Stop accepting, cancel open connections (tarpits included) and wait for them."""
        self._stopping.set()
        if self._server is not None:
            self._server.close()
        # Abort every open socket first, so shutdown never waits on a slow drip
        # (task cancellation alone can be swallowed by wait_for on Python < 3.12).
        for writer in list(self._writers):
            writer.transport.abort()
        for task in list(self._tasks):
            task.cancel()
        if self._tasks:
            await asyncio.gather(*self._tasks, return_exceptions=True)
        if self._server is not None:
            await self._server.wait_closed()

    async def serve_forever(self) -> None:
        """Wait until stop is requested."""
        await self._stopping.wait()

    # ------------------------------------------------------------ connections

    async def _on_connect(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        if self._open >= self.config.max_connections or self._stopping.is_set():
            self.stats.connections_rejected += 1
            writer.close()
            return
        self._open += 1
        self._tasks.add(task)
        self._writers.add(writer)
        try:
            await self._handle(reader, writer)
        except (asyncio.TimeoutError, TimeoutError, ConnectionError, asyncio.IncompleteReadError):
            pass
        finally:
            self._open -= 1
            self._tasks.discard(task)
            self._writers.discard(writer)
            writer.close()
            try:
                await asyncio.wait_for(writer.wait_closed(), 1.0)
            except (asyncio.TimeoutError, TimeoutError, ConnectionError, asyncio.CancelledError):
                pass

    async def _read_request(self, reader: asyncio.StreamReader) -> tuple[int, Request | None]:
        try:
            raw = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), self.config.header_timeout)
        except (asyncio.LimitOverrunError, ValueError):
            return 431, None
        lines = raw.decode("latin-1").split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3 or not parts[2].startswith("HTTP/1."):
            return 400, None
        headers, header_list = {}, []
        for line in lines[1:]:
            if not line:
                continue
            name, sep, value = line.partition(":")
            if not sep or not name.strip():
                return 400, None
            headers[name.strip().lower()] = value.strip()
            header_list.append((name.strip(), value.strip()))
        return 0, Request(parts[0], parts[1], parts[1].split("?", 1)[0], headers, header_list)

    def client_ip(self, peer: str, headers: dict) -> str:
        """The socket peer, or the last X-Forwarded-For hop when the peer is a trusted proxy."""
        if peer in self._trusted and headers.get("x-forwarded-for"):
            hop = headers["x-forwarded-for"].split(",")[-1].strip()
            try:
                return str(ipaddress.ip_address(hop))
            except ValueError:
                return peer
        return peer

    async def _handle(self, reader, writer) -> None:
        status, req = await self._read_request(reader)
        self.stats.requests += 1
        if status:
            return await self._send(writer, status, {"error": REASONS[status]})
        peer = writer.get_extra_info("peername")
        client = self.client_ip(peer[0] if peer else "unknown", req.headers)

        if self._is_decoy(req.path):
            return await self._tarpit(writer, reason="decoy")
        if req.method == "GET" and req.path == "/health":
            return await self._send(writer, 200, self.health())
        if req.method == "GET" and req.path == "/challenge":
            return await self._send_challenge(writer, client, 200)
        if self._upstream is not None:
            if req.method not in PROXY_METHODS:
                return await self._send(writer, 405, {"error": "method not allowed"})
            if await self._authorize(writer, client, req.headers) is not None:
                return await self._proxy(reader, writer, client, req)
            return None
        if req.method != "GET":
            return await self._send(writer, 405, {"error": "use GET"})
        if req.path == "/protected":
            via = await self._authorize(writer, client, req.headers)
            if via is not None:
                return await self._send(writer, 200, {"access": "granted", "via": via})
            return None
        return await self._send(writer, 404, {"error": "not found"})

    def _is_decoy(self, path: str) -> bool:
        lowered = path.lower()
        return any(lowered == d or lowered.startswith(d.rstrip("/") + "/") for d in self.config.decoy_paths)

    # ------------------------------------------------------------ gate logic

    async def _authorize(self, writer, client: str, headers: dict) -> str | None:
        """Run the gate. Returns "token" or "pow" on a pass; otherwise answers (401 or tarpit) and returns None."""
        cfg = self.config
        if self.difficulty.should_tarpit(client):
            await self._tarpit(writer, reason="failures")
            return None
        token = headers.get("x-gate-token")
        if token is not None:
            if gate.verify_token(cfg.secret, token, window=cfg.token_window):
                self.stats.fast_path += 1
                return "token"
            self.difficulty.record_failure(client)
            await self._send_challenge(writer, client, 401, error="invalid token")
            return None
        chal_text, sol_text = headers.get("x-gate-challenge"), headers.get("x-gate-solution")
        if chal_text is not None and sol_text is not None:
            result = self._check_pow(client, chal_text, sol_text)
            if result == gate.VerifyResult.OK:
                self.stats.pow_passed += 1
                return "pow"
            self.stats.pow_failed += 1
            self.difficulty.record_failure(client)
            await self._send_challenge(writer, client, 401, error=f"pow {result}")
            return None
        await self._send_challenge(writer, client, 401, error="authentication required")
        return None

    # ------------------------------------------------------------ upstream mode

    async def _read_body(self, reader, req: Request) -> tuple[int, bytes]:
        """Read a Content-Length body (status 0), or return the error status to send."""
        if "transfer-encoding" in req.headers:
            return 411, b""
        length_text = req.headers.get("content-length", "0")
        if not length_text.isdigit():
            return 400, b""
        length = int(length_text)
        if length > self.config.max_body_bytes:
            return 413, b""
        if length == 0:
            return 0, b""
        body = await asyncio.wait_for(reader.readexactly(length), self.config.header_timeout)
        return 0, body

    def _upstream_head(self, client: str, req: Request, body: bytes) -> bytes:
        lines = [f"{req.method} {req.target} HTTP/1.1"]
        lines += [f"{name}: {value}" for name, value in req.header_list if name.lower() not in HOP_BY_HOP]
        lines.append(f"X-Forwarded-For: {client}")
        if body or "content-length" in req.headers:
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        return ("\r\n".join(lines) + "\r\n\r\n").encode("latin-1")

    async def _proxy(self, reader, writer, client: str, req: Request) -> None:
        """Forward an authorized request to the upstream and relay its response unchanged."""
        cfg = self.config
        status, body = await self._read_body(reader, req)
        if status:
            return await self._send(writer, status, {"error": REASONS[status]})
        host, port = self._upstream
        try:
            up_reader, up_writer = await asyncio.wait_for(asyncio.open_connection(host, port), cfg.upstream_timeout)
        except (OSError, asyncio.TimeoutError, TimeoutError):
            self.stats.upstream_errors += 1
            return await self._send(writer, 502, {"error": "upstream unavailable"})
        relayed = 0
        try:
            up_writer.write(self._upstream_head(client, req, body) + body)
            await asyncio.wait_for(up_writer.drain(), cfg.upstream_timeout)
            while chunk := await asyncio.wait_for(up_reader.read(65536), cfg.upstream_timeout):
                writer.write(chunk)
                await asyncio.wait_for(writer.drain(), cfg.write_timeout)
                relayed += len(chunk)
            self.stats.proxied += 1
        except (OSError, asyncio.TimeoutError, TimeoutError):
            self.stats.upstream_errors += 1
            if relayed == 0:
                await self._send(writer, 502, {"error": "upstream failed"})
        finally:
            up_writer.close()
        return None

    def _check_pow(self, client: str, chal_text: str, sol_text: str) -> str:
        try:
            challenge = gate.Challenge.from_header(chal_text)
        except ValueError:
            return gate.VerifyResult.MALFORMED
        if not sol_text.isdigit() or len(sol_text) > 20:
            return gate.VerifyResult.MALFORMED
        result = gate.verify_solution(
            self.config.secret, challenge, int(sol_text),
            min_difficulty=self.difficulty.difficulty_for(client),
        )
        if result == gate.VerifyResult.OK and not self.replay.spend(challenge.nonce, challenge.expires):
            return gate.VerifyResult.REPLAYED
        return result

    async def _send_challenge(self, writer, client: str, status: int, error: str | None = None) -> None:
        bits = self.difficulty.difficulty_for(client)
        challenge = gate.mint_challenge(self.config.secret, bits, ttl=self.config.challenge_ttl)
        self.stats.challenges += 1
        body = {"challenge": challenge.to_dict(), "header": challenge.to_header()}
        if error:
            body["error"] = error
        await self._send(writer, status, body, extra={"X-Gate-Challenge": challenge.to_header()})

    def health(self) -> dict:
        """Counters reported by GET /health."""
        s = self.stats
        return {
            "status": "ok",
            "protocol": gate.PROTOCOL,
            "implementation": "python",
            "uptime_s": round(time.time() - s.started, 3),
            "requests": s.requests,
            "fast_path": s.fast_path,
            "pow_passed": s.pow_passed,
            "pow_failed": s.pow_failed,
            "challenges": s.challenges,
            "tarpit_active": s.tarpit_active,
            "tarpit_total": s.tarpit_total,
            "tarpit_rejected_full": s.tarpit_rejected_full,
            "tarpit_bytes": s.tarpit_bytes,
            "tarpit_profile": self.config.tarpit_profile,
            "connections_rejected": s.connections_rejected,
            "proxied": s.proxied,
            "upstream_errors": s.upstream_errors,
        }

    # ------------------------------------------------------------ responses

    async def _send(self, writer, status: int, body: dict, extra: dict | None = None) -> None:
        data = json.dumps(body, separators=(",", ":")).encode()
        head = [f"HTTP/1.1 {status} {REASONS.get(status, 'OK')}",
                "Content-Type: application/json", f"Content-Length: {len(data)}",
                "Cache-Control: no-store", "Connection: close"]
        for name, value in (extra or {}).items():
            head.append(f"{name}: {value}")
        writer.write(("\r\n".join(head) + "\r\n\r\n").encode("latin-1") + data)
        await asyncio.wait_for(writer.drain(), self.config.write_timeout)

    async def _tarpit(self, writer, reason: str) -> None:
        cfg, stats = self.config, self.stats
        if stats.tarpit_active >= cfg.tarpit_max_conns:
            stats.tarpit_rejected_full += 1
            return await self._send(writer, 503, {"error": "busy"})
        stats.tarpit_active += 1
        stats.tarpit_total += 1
        try:
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n"
                         b"Transfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n")
            await asyncio.wait_for(writer.drain(), cfg.write_timeout)
            deadline = time.monotonic() + cfg.tarpit_max_seconds
            delays = sequencer.parse_profile(cfg.tarpit_profile).delays_ms()
            for delay_ms in delays:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._stopping.is_set():
                    break
                await asyncio.sleep(min(delay_ms / 1000.0, remaining))
                if time.monotonic() >= deadline or self._stopping.is_set():
                    break
                filler = secrets.token_hex((cfg.chunk_bytes + 1) // 2)[: cfg.chunk_bytes].encode()
                writer.write(b"%x\r\n%s\r\n" % (len(filler), filler))
                await asyncio.wait_for(writer.drain(), cfg.write_timeout)
                stats.tarpit_bytes += len(filler)
            writer.write(b"0\r\n\r\n")
            await asyncio.wait_for(writer.drain(), cfg.write_timeout)
        finally:
            stats.tarpit_active -= 1


async def run(config: GateConfig, ready=None) -> None:
    """Run until SIGINT/SIGTERM, then shut down cleanly."""
    import signal

    server = GateServer(config)
    port = await server.start()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.add_signal_handler(sig, server._stopping.set)
        except (NotImplementedError, RuntimeError):
            pass
    upstream = f" upstream={config.upstream}" if config.upstream else ""
    print(f"cadencegate (python) listening on http://{config.host}:{port} "
          f"profile={config.tarpit_profile} base_bits={config.base_difficulty}{upstream}", flush=True)
    if ready is not None:
        ready(port)
    await server.serve_forever()
    await server.stop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        try:
            loop.remove_signal_handler(sig)
        except (NotImplementedError, RuntimeError):
            pass
    print("cadencegate (python) stopped cleanly", flush=True)
