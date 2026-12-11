# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""Demo origin: one small, real HTTP application used unchanged in both demo runs.

Endpoints (standard library only):
  POST /login      checks a password with PBKDF2-HMAC-SHA256 (20,000 rounds), like a real login
  GET  /api/data   one page of JSON records (?page=N)
  GET  /search     substring search over 20,000 in-memory titles (?q=TEXT)
  GET  /health     liveness
  GET  /__stats    hit counters for the demo (read directly by the demo, never through the gate)
Every request that reaches this process is counted, including 404s, per route and per client address.
The client address is the socket peer, or X-Forwarded-For when the peer is a gate on 127.0.0.1.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

SALT = b"cadencegate-demo-salt"
ROUNDS = 20_000
STORED = hashlib.pbkdf2_hmac("sha256", b"correct horse battery staple", SALT, ROUNDS)
TITLES = [f"record {i} about topic {i % 97} and item {i * 7919 % 10007}" for i in range(20_000)]
RECORDS = [{"id": i, "title": TITLES[i], "score": i * 31 % 1000} for i in range(1000)]


class Counters:
    """Thread-safe hit counters."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.hits: dict[str, int] = {}
        self.sources: dict[str, int] = {}

    def add(self, route: str, source: str) -> None:
        """Count one request to a route from a client address."""
        with self.lock:
            self.hits[route] = self.hits.get(route, 0) + 1
            self.sources[source] = self.sources.get(source, 0) + 1

    def snapshot(self) -> dict:
        """Totals, per-route hits and per-client hits."""
        with self.lock:
            return {"total": sum(self.hits.values()), "by_route": dict(self.hits), "by_source": dict(self.sources)}


COUNTERS = Counters()


class Handler(BaseHTTPRequestHandler):
    """Routes for the demo origin."""

    server_version = "demo-origin/1.0"

    def log_message(self, *args) -> None:  # keep the demo output clean
        """Silence per-request logging."""

    def _source(self) -> str:
        peer = self.client_address[0]
        forwarded = self.headers.get("X-Forwarded-For")
        return forwarded.split(",")[-1].strip() if peer == "127.0.0.1" and forwarded else peer

    def _reply(self, status: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def do_GET(self) -> None:
        """GET routes."""
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/__stats":
            return self._reply(200, COUNTERS.snapshot())
        if url.path == "/health":
            COUNTERS.add("/health", self._source())
            return self._reply(200, {"status": "ok"})
        if url.path == "/api/data":
            COUNTERS.add("/api/data", self._source())
            page = int(query.get("page", ["0"])[0]) if query.get("page", ["0"])[0].isdigit() else 0
            start = (page * 20) % len(RECORDS)
            return self._reply(200, {"page": page, "records": RECORDS[start:start + 20]})
        if url.path == "/search":
            COUNTERS.add("/search", self._source())
            needle = query.get("q", [""])[0]
            found = [t for t in TITLES if needle in t]
            return self._reply(200, {"q": needle, "count": len(found), "first": found[:5]})
        COUNTERS.add("404", self._source())
        return self._reply(404, {"error": "not found"})

    def do_POST(self) -> None:
        """POST /login."""
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(min(length, 65536)).decode("latin-1"))
        if urlsplit(self.path).path != "/login":
            COUNTERS.add("404", self._source())
            return self._reply(404, {"error": "not found"})
        COUNTERS.add("/login", self._source())
        password = form.get("password", [""])[0].encode()
        ok = hmac.compare_digest(hashlib.pbkdf2_hmac("sha256", password, SALT, ROUNDS), STORED)
        return self._reply(200 if ok else 403, {"login": "ok" if ok else "denied"})


class Server(ThreadingHTTPServer):
    """Threaded server with a production-sized accept backlog."""

    daemon_threads = True
    request_queue_size = 1024


def main(argv: list[str] | None = None) -> int:
    """Serve until killed."""
    parser = argparse.ArgumentParser(description="CadenceGate demo origin")
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args(argv)
    httpd = Server(("127.0.0.1", args.port), Handler)
    print(f"origin listening on 127.0.0.1:{httpd.server_address[1]} pid={os.getpid()}", flush=True)
    try:
        httpd.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
