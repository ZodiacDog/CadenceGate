// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! Live TCP integration tests for the Rust server (std only).
//! Helpers use expect() with a message: a failed step should fail the test loudly.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use cadencegate::gate::{now_unix, solve, Challenge, Gate};
use cadencegate::server::{self, Config};

const SECRET: &[u8] = b"0123456789abcdef0123456789abcdef";

fn start() -> server::ServerHandle {
    let mut c = Config::new(SECRET.to_vec());
    c.port = 0;
    c.base_difficulty = 10;
    c.max_difficulty = 14;
    c.tarpit_after_failures = 4;
    c.tarpit_profile = "fixed:100".into();
    c.tarpit_max_conns = 2;
    c.tarpit_max_seconds = 0.75;
    c.chunk_bytes = 4;
    c.workers = 4;
    server::start(c).expect("server starts")
}

fn connect(port: u16, raw: &str) -> TcpStream {
    let mut s = TcpStream::connect(("127.0.0.1", port)).expect("connect to test server");
    s.set_read_timeout(Some(Duration::from_secs(10))).expect("set read timeout");
    s.write_all(raw.as_bytes()).expect("send request");
    s
}

fn get(port: u16, path: &str, headers: &[(&str, String)]) -> (u16, String, String) {
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: x\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    let mut s = connect(port, &req);
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read response");
    let (head, body) = out.split_once("\r\n\r\n").expect("response has a head and body");
    let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).expect("status line has a code");
    (status, head.to_string(), body.to_string())
}

fn header_value(head: &str, name: &str) -> Option<String> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        (k.eq_ignore_ascii_case(name)).then(|| v.to_string())
    })
}

fn read_head(r: &mut BufReader<TcpStream>) -> String {
    let mut head = String::new();
    loop {
        let mut line = String::new();
        r.read_line(&mut line).expect("read header line");
        head.push_str(&line);
        if line == "\r\n" || line.is_empty() {
            return head;
        }
    }
}

#[test]
fn health_and_404_and_405_and_400() {
    let h = start();
    let (s, _, body) = get(h.port, "/health", &[]);
    assert_eq!(s, 200);
    assert!(body.contains("\"status\":\"ok\"") && body.contains("\"implementation\":\"rust\""));
    assert_eq!(get(h.port, "/nothing", &[]).0, 404);
    let mut out = String::new();
    connect(h.port, "POST /protected HTTP/1.1\r\n\r\n").read_to_string(&mut out).unwrap();
    assert!(out.contains(" 405 "));
    out.clear();
    connect(h.port, "garbage\r\n\r\n").read_to_string(&mut out).unwrap();
    assert!(out.contains(" 400 "));
    h.shutdown();
}

#[test]
fn oversized_headers_get_431() {
    let h = start();
    let mut s = TcpStream::connect(("127.0.0.1", h.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let big = format!("GET /health HTTP/1.1\r\nX-Big: {}\r\n\r\n", "a".repeat(20_000));
    let _ = s.write_all(big.as_bytes());
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(String::from_utf8_lossy(&out).contains(" 431 "));
    h.shutdown();
}

#[test]
fn token_fast_path() {
    let h = start();
    let t = Instant::now();
    let (s, _, body) = get(h.port, "/protected", &[("X-Gate-Token", Gate::new(SECRET).mint_token(now_unix()))]);
    assert_eq!(s, 200);
    assert!(body.contains("\"via\":\"token\""));
    assert!(t.elapsed() < Duration::from_secs(1));
    h.shutdown();
}

#[test]
fn unauthenticated_then_pow_passes_once() {
    let h = start();
    let (s, head, body) = get(h.port, "/protected", &[]);
    assert_eq!(s, 401);
    let hdr = header_value(&head, "X-Gate-Challenge").unwrap();
    assert!(body.contains(&hdr) && body.contains("\"difficulty_bits\":10"));
    let ch = Challenge::from_header(&hdr).unwrap();
    let sol = solve(&ch, 0, None).unwrap();
    let proof = [("X-Gate-Challenge", hdr.clone()), ("X-Gate-Solution", sol.to_string())];
    let (s, _, body) = get(h.port, "/protected", &proof);
    assert_eq!(s, 200, "{body}");
    assert!(body.contains("\"via\":\"pow\""));
    let (s, _, body) = get(h.port, "/protected", &proof);
    assert_eq!(s, 401);
    assert!(body.contains("replayed"));
    h.shutdown();
}

#[test]
fn failures_raise_difficulty_then_tarpit() {
    let h = start();
    let mut bits = Vec::new();
    for _ in 0..3 {
        let (_, _, body) = get(h.port, "/protected", &[("X-Gate-Token", "1.bad".into())]);
        let i = body.find("\"difficulty_bits\":").unwrap() + 18;
        bits.push(body[i..i + 2].to_string());
    }
    assert_eq!(bits, ["11", "12", "13"]);
    assert_eq!(get(h.port, "/protected", &[("X-Gate-Challenge", "x".into()), ("X-Gate-Solution", "1".into())]).0, 401);
    let (s, head, _) = get(h.port, "/protected", &[]);
    assert_eq!(s, 200);
    assert_eq!(header_value(&head, "Transfer-Encoding").as_deref(), Some("chunked"));
    h.shutdown();
}

#[test]
fn decoy_tarpit_chunk_timing() {
    let h = start();
    let s = connect(h.port, "GET /.env HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut r = BufReader::new(s);
    assert!(read_head(&mut r).contains("Transfer-Encoding: chunked"));
    let t0 = Instant::now();
    let mut arrivals = Vec::new();
    loop {
        let mut size = String::new();
        r.read_line(&mut size).unwrap();
        let n = usize::from_str_radix(size.trim(), 16).unwrap();
        let mut payload = vec![0u8; n + 2];
        r.read_exact(&mut payload).unwrap();
        if n == 0 {
            break;
        }
        assert_eq!(n, 4);
        arrivals.push(t0.elapsed().as_secs_f64());
    }
    assert!((6..=8).contains(&arrivals.len()), "{arrivals:?}");
    for w in arrivals.windows(2) {
        let gap = w[1] - w[0];
        assert!((0.08..=0.25).contains(&gap), "{arrivals:?}");
    }
    assert!(t0.elapsed().as_secs_f64() >= 0.6);
    h.shutdown();
}

#[test]
fn tarpit_connection_cap() {
    let h = start();
    let held: Vec<_> = (0..2)
        .map(|_| {
            let mut r = BufReader::new(connect(h.port, "GET /wp-login.php HTTP/1.1\r\n\r\n"));
            read_head(&mut r);
            r
        })
        .collect();
    let (s, _, _) = get(h.port, "/admin", &[]);
    assert_eq!(s, 503);
    let st = &h.shared.stats;
    assert_eq!(st.tarpit_rejected_full.load(std::sync::atomic::Ordering::Relaxed), 1);
    assert_eq!(st.tarpit_active.load(std::sync::atomic::Ordering::Relaxed), 2);
    drop(held);
    h.shutdown();
}

#[test]
fn clean_shutdown_closes_tarpit() {
    let h = start();
    let mut r = BufReader::new(connect(h.port, "GET /.env HTTP/1.1\r\n\r\n"));
    read_head(&mut r);
    let shared = h.shared.clone();
    let t = Instant::now();
    h.shutdown();
    assert!(t.elapsed() < Duration::from_secs(2));
    assert_eq!(shared.stats.tarpit_active.load(std::sync::atomic::Ordering::Relaxed), 0);
    let mut rest = Vec::new();
    r.read_to_end(&mut rest).unwrap(); // EOF: the server closed the socket
}

/// A tiny origin that records each raw request and answers 200 "ok".
fn fake_origin() -> (u16, std::sync::Arc<std::sync::Mutex<Vec<String>>>) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind origin");
    let port = listener.local_addr().expect("origin addr").port();
    let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let log = std::sync::Arc::clone(&seen);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut r = BufReader::new(stream);
            let mut req = read_head(&mut r);
            let len = header_value(&req, "Content-Length").and_then(|v| v.trim().parse().ok()).unwrap_or(0usize);
            let mut body = vec![0u8; len];
            r.read_exact(&mut body).expect("origin reads body");
            req.push_str(&String::from_utf8_lossy(&body));
            log.lock().expect("origin log").push(req);
            let mut s = r.into_inner();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (port, seen)
}

fn start_upstream(origin: u16) -> server::ServerHandle {
    let mut c = Config::new(SECRET.to_vec());
    c.port = 0;
    c.base_difficulty = 10;
    c.max_difficulty = 14;
    c.tarpit_after_failures = 4;
    c.tarpit_profile = "fixed:100".into();
    c.tarpit_max_conns = 4;
    c.tarpit_max_seconds = 0.5;
    c.workers = 4;
    c.upstream = Some(format!("127.0.0.1:{origin}"));
    c.trusted_proxies = vec!["127.0.0.1".into()];
    server::start(c).expect("server starts")
}

fn raw_exchange(port: u16, raw: &str) -> String {
    let mut s = connect(port, raw);
    let mut out = String::new();
    s.read_to_string(&mut out).expect("read response");
    out
}

#[test]
fn upstream_forwards_token_post_without_gate_headers() {
    let (origin, seen) = fake_origin();
    let h = start_upstream(origin);
    let token = Gate::new(SECRET).mint_token(now_unix());
    let raw = format!(
        "POST /login?next=%2F HTTP/1.1\r\nHost: app\r\nX-Gate-Token: {token}\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nuser=ml&p=1"
    );
    let out = raw_exchange(h.port, &raw);
    assert!(out.starts_with("HTTP/1.1 200 OK") && out.ends_with("\r\n\r\nok"), "{out}");
    let log = seen.lock().expect("origin log").clone();
    assert_eq!(log.len(), 1);
    let fwd = &log[0];
    assert!(fwd.starts_with("POST /login?next=%2F HTTP/1.1\r\nHost: app\r\n"), "{fwd}");
    assert!(!fwd.to_ascii_lowercase().contains("x-gate"));
    assert!(fwd.contains("X-Forwarded-For: 127.0.0.1\r\n"));
    assert!(fwd.ends_with("Content-Length: 11\r\nConnection: close\r\n\r\nuser=ml&p=1"), "{fwd}");
    assert_eq!(h.shared.stats.proxied.load(std::sync::atomic::Ordering::Relaxed), 1);
    h.shutdown();
}

#[test]
fn upstream_blocks_unauthenticated_and_decoys() {
    let (origin, seen) = fake_origin();
    let h = start_upstream(origin);
    for path in ["/api/data", "/search?q=x", "/login"] {
        let (s, head, _) = get(h.port, path, &[]);
        assert_eq!(s, 401);
        assert!(header_value(&head, "X-Gate-Challenge").is_some());
    }
    let mut s = connect(h.port, "GET /config.json HTTP/1.1\r\nHost: x\r\n\r\n");
    let mut first = [0u8; 15];
    s.read_exact(&mut first).expect("tarpit head");
    assert_eq!(&first, b"HTTP/1.1 200 OK");
    assert!(seen.lock().expect("origin log").is_empty());
    h.shutdown();
}

#[test]
fn upstream_trusted_proxy_counts_failures_per_forwarded_client() {
    let (origin, _) = fake_origin();
    let h = start_upstream(origin);
    let xff = |ip: &str| ("X-Forwarded-For", ip.to_string());
    for _ in 0..4 {
        get(h.port, "/api/data", &[("X-Gate-Token", "1.bad".into()), xff("203.0.113.9")]);
    }
    let s = connect(h.port, "GET /api/data HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 203.0.113.9\r\n\r\n");
    let head = read_head(&mut BufReader::new(s));
    assert_eq!(header_value(&head, "Transfer-Encoding").as_deref(), Some("chunked"), "tarpit expected: {head}");
    let (status, _, _) = get(h.port, "/api/data", &[xff("198.51.100.7")]);
    assert_eq!(status, 401);
    h.shutdown();
}

#[test]
fn upstream_bad_bodies_and_dead_origin() {
    let (origin, seen) = fake_origin();
    let h = start_upstream(origin);
    let token = Gate::new(SECRET).mint_token(now_unix());
    let chunked = raw_exchange(h.port, &format!("POST /login HTTP/1.1\r\nX-Gate-Token: {token}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"));
    assert!(chunked.starts_with("HTTP/1.1 411"), "{chunked}");
    let big = raw_exchange(h.port, &format!("POST /login HTTP/1.1\r\nX-Gate-Token: {token}\r\nContent-Length: 99999999\r\n\r\n"));
    assert!(big.starts_with("HTTP/1.1 413"), "{big}");
    assert!(seen.lock().expect("origin log").is_empty());
    h.shutdown();

    let free = std::net::TcpListener::bind("127.0.0.1:0").expect("bind").local_addr().expect("addr").port();
    let h = start_upstream(free); // listener dropped: nothing listens there
    let (status, _, _) = get(h.port, "/api/data", &[("X-Gate-Token", token)]);
    assert_eq!(status, 502);
    h.shutdown();
}
