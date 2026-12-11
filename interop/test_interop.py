# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
# CadenceGate: https://github.com/ZodiacDog/CadenceGate
"""Cross-language interop tests: Python <-> Rust CadenceGate v1.

Build first:  (cd ../rust && cargo build --release)
Run:          python3 -m unittest -v test_interop.py
"""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
PY = os.path.join(HERE, "..", "python")
RUST = os.path.join(HERE, "..", "rust", "target", "release", "cadencegate")
sys.path.insert(0, PY)

import gate
import sequencer

SECRET_HEX = "a1" * 32
SECRET = bytes.fromhex(SECRET_HEX)
ENV = dict(os.environ, CADENCEGATE_SECRET=SECRET_HEX)


def rust(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    """Run the Rust CLI with the shared test secret."""
    return subprocess.run([RUST, *args], env=ENV, capture_output=True, text=True, check=check, timeout=120)


def python_cli(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    """Run the Python CLI with the shared test secret."""
    return subprocess.run([sys.executable, os.path.join(PY, "cli.py"), *args], env=ENV,
                          capture_output=True, text=True, check=check, timeout=120)


def free_port() -> int:
    """A free local TCP port."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Server:
    def __init__(self, cmd: list[str], extra: tuple[str, ...] = ()):
        """Start a server subprocess and wait for its 'listening' line."""
        self.port = free_port()
        self.proc = subprocess.Popen(cmd + [*extra, "--port", str(self.port), "--base-bits", "12",
                                            "--profile", "fixed:100", "--tarpit-seconds", "1"],
                                     env=ENV, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        line = self.proc.stdout.readline()
        assert "listening" in line, line

    def stop(self) -> str:
        """Send SIGINT and return the server's stdout."""
        self.proc.send_signal(2)
        out, _ = self.proc.communicate(timeout=10)
        return out


class RecordingOrigin:
    """A threaded origin that records each raw request and answers 200 "ok"."""

    def __init__(self) -> None:
        self.requests: list[bytes] = []
        self.sock = socket.create_server(("127.0.0.1", 0))
        self.sock.settimeout(0.2)
        self.port = self.sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self) -> None:
        while not self._stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            with conn:
                conn.settimeout(5)
                data = b""
                while b"\r\n\r\n" not in data:
                    data += conn.recv(4096)
                head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1").lower()
                length = next((int(line.split(":", 1)[1]) for line in head.split("\r\n")
                               if line.startswith("content-length:")), 0)
                while len(data) - data.index(b"\r\n\r\n") - 4 < length:
                    data += conn.recv(4096)
                self.requests.append(data)
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")

    def close(self) -> None:
        """Stop the accept loop and close the socket."""
        self._stop.set()
        self._thread.join(5)
        self.sock.close()


@unittest.skipUnless(os.path.exists(RUST), "build the Rust release binary first")
class Interop(unittest.TestCase):
    NOW = 1_800_000_000

    def test_tokens_are_byte_identical(self):
        """Both implementations mint the same token for the same secret and time."""
        py_token = gate.mint_token(SECRET, now=self.NOW)
        rs_token = rust("mint-token", "--now", str(self.NOW)).stdout.strip()
        self.assertEqual(py_token, rs_token)

    def test_python_token_verifies_in_rust_and_back(self):
        """Tokens cross in both directions; a tampered token fails in both."""
        now = int(time.time())
        self.assertEqual(rust("verify-token", gate.mint_token(SECRET, now=now)).stdout.strip(), "valid")
        rs_token = rust("mint-token").stdout.strip()
        self.assertTrue(gate.verify_token(SECRET, rs_token))
        tampered = rs_token[:-1] + ("0" if rs_token[-1] != "0" else "1")
        self.assertEqual(rust("verify-token", tampered, check=False).returncode, 1)
        self.assertFalse(gate.verify_token(SECRET, tampered))

    def test_challenge_signatures_identical(self):
        """Both sign the same challenge fields to the same header."""
        py = gate.mint_challenge(SECRET, 16, ttl=120, now=self.NOW, nonce="0f" * 16)
        rs = rust("mint-challenge", "--bits", "16", "--ttl", "120", "--now", str(self.NOW), "--nonce", "0f" * 16)
        self.assertEqual(py.to_header(), rs.stdout.strip())

    def test_python_challenge_solved_by_rust_verified_by_python(self):
        """Python mints, Rust solves, Python verifies; both find the same smallest solution."""
        chal = gate.mint_challenge(SECRET, 16)
        rs_solution = int(rust("solve", chal.to_header()).stdout.strip())
        self.assertEqual(gate.verify_solution(SECRET, chal, rs_solution), gate.VerifyResult.OK)
        self.assertEqual(rs_solution, gate.solve_challenge(chal))  # both find the same smallest solution

    def test_rust_challenge_solved_by_python_verified_by_rust(self):
        """Rust mints, Python solves, both verify."""
        header = rust("mint-challenge", "--bits", "16").stdout.strip()
        chal = gate.Challenge.from_header(header)
        solution = gate.solve_challenge(chal)
        self.assertEqual(rust("verify-solution", header, str(solution)).stdout.strip(), "ok")
        self.assertEqual(gate.verify_solution(SECRET, chal, solution), gate.VerifyResult.OK)

    def test_tampered_challenge_rejected_by_both(self):
        """A lowered difficulty or a different secret fails the signature in both."""
        chal = gate.mint_challenge(SECRET, 12)
        solution = gate.solve_challenge(chal)
        lowered = gate.Challenge(chal.nonce, chal.expires, 4, chal.sig)
        self.assertEqual(rust("verify-solution", lowered.to_header(), str(solution), check=False).stdout.strip(),
                         "bad_signature")
        self.assertEqual(gate.verify_solution(SECRET, lowered, solution), gate.VerifyResult.BAD_SIGNATURE)
        other = subprocess.run([RUST, "verify-solution", chal.to_header(), str(solution)],
                               env=dict(ENV, CADENCEGATE_SECRET="b2" * 32), capture_output=True, text=True,
                               check=False)
        self.assertEqual(other.stdout.strip(), "bad_signature")

    def test_deterministic_sequences_identical(self):
        """fixed, stutter and custom give identical delay sequences."""
        for spec in ["fixed:250", "stutter", "stutter:3,40,4000,2,900", "custom:50,50,1200,100,3000"]:
            py = sequencer.first_n(sequencer.parse_profile(spec), 50)
            rs = [int(x) for x in rust("sequence", spec, "-n", "50").stdout.strip().split(",")]
            self.assertEqual(py, rs, spec)

    def test_random_sequences_in_bounds_both(self):
        """Rust random and jitter stay within their bounds."""
        rs = [int(x) for x in rust("sequence", "random:100-200", "-n", "300").stdout.strip().split(",")]
        self.assertTrue(all(100 <= v <= 200 for v in rs))
        rs_j = [int(x) for x in rust("sequence", "custom:1000~20", "-n", "300").stdout.strip().split(",")]
        self.assertTrue(all(800 <= v <= 1200 for v in rs_j))
        self.assertGreater(len(set(rs_j)), 10)

    def test_bad_specs_rejected_by_both(self):
        """Both reject the same invalid pacing specs."""
        for bad in ["nope", "fixed:", "random:300-100", "custom:0,0", "fixed:100~10", "custom:10~95"]:
            self.assertNotEqual(rust("sequence", bad, check=False).returncode, 0, bad)
            with self.assertRaises(ValueError):
                sequencer.parse_profile(bad)

    def test_python_client_against_rust_server(self):
        """The Python client passes the Rust server by token and by PoW."""
        srv = Server([RUST, "serve"])
        try:
            url = f"http://127.0.0.1:{srv.port}/protected"
            self.assertIn("HTTP 200", python_cli("client", url).stdout)
            self.assertIn('"via": "pow"', python_cli("client", "--force-pow", url).stdout)
        finally:
            self.assertIn("stopped cleanly", srv.stop())

    def test_rust_client_against_python_server(self):
        """The Rust client passes the Python server by token and by PoW."""
        srv = Server([sys.executable, os.path.join(PY, "cli.py"), "serve"])
        try:
            url = f"http://127.0.0.1:{srv.port}/protected"
            self.assertIn('"via":"token"', rust("client", url).stdout)
            self.assertIn('"via":"pow"', rust("client", url, "--force-pow").stdout)
        finally:
            self.assertIn("stopped cleanly", srv.stop())

    def test_tarpit_wire_format_same_on_both_servers(self):
        """Both tarpits send the same chunked framing, chunk size and count."""
        for cmd in ([RUST, "serve"], [sys.executable, os.path.join(PY, "cli.py"), "serve"]):
            srv = Server(cmd)
            try:
                with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as s:
                    s.sendall(b"GET /.env HTTP/1.1\r\nHost: x\r\n\r\n")
                    data = b""
                    while not data.endswith(b"0\r\n\r\n"):
                        part = s.recv(4096)
                        if not part:
                            break
                        data += part
                head, _, body = data.partition(b"\r\n\r\n")
                self.assertIn(b"Transfer-Encoding: chunked", head)
                chunks = body.split(b"\r\n")
                # fixed:100 for 1 s: about 9 chunks of 8 filler bytes, then the 0 terminator.
                sizes = [int(c, 16) for c in chunks[0::2] if c]
                self.assertEqual(sizes[-1], 0)
                self.assertTrue(8 <= len(sizes) - 1 <= 10, (cmd[0], sizes))
                self.assertTrue(all(n == 8 for n in sizes[:-1]))
            finally:
                srv.stop()

    def test_upstream_mode_forwards_identical_bytes(self):
        """In upstream mode both servers send the origin byte-identical requests and relay the same response."""
        origin = RecordingOrigin()
        token = gate.mint_token(SECRET)
        raw = (f"POST /login?next=%2F HTTP/1.1\r\nHost: app\r\nUser-Agent: interop\r\nX-Gate-Token: {token}\r\n"
               "Content-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nuser=ml&p=1").encode()
        responses = []
        try:
            for cmd in ([RUST, "serve"], [sys.executable, os.path.join(PY, "cli.py"), "serve"]):
                srv = Server(cmd, ("--upstream", f"127.0.0.1:{origin.port}"))
                try:
                    with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as s:
                        s.sendall(raw)
                        data = b""
                        while part := s.recv(4096):
                            data += part
                    responses.append(data)
                    with socket.create_connection(("127.0.0.1", srv.port), timeout=5) as s:
                        s.sendall(b"GET /api/data HTTP/1.1\r\nHost: app\r\n\r\n")
                        self.assertTrue(s.recv(64).startswith(b"HTTP/1.1 401"))
                finally:
                    self.assertIn("stopped cleanly", srv.stop())
        finally:
            origin.close()
        self.assertEqual(len(origin.requests), 2)  # the two unauthenticated GETs never arrived
        self.assertEqual(origin.requests[0], origin.requests[1])
        self.assertNotIn(b"x-gate", origin.requests[0].lower())
        self.assertTrue(origin.requests[0].endswith(b"\r\n\r\nuser=ml&p=1"))
        self.assertEqual(responses[0], responses[1])
        self.assertTrue(responses[0].endswith(b"\r\n\r\nok"))


if __name__ == "__main__":
    unittest.main()
