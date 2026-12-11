// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! CadenceGate v1 HTTP server in std-only Rust (same routes and wire format as
//! python/server.py).
//!
//! Threads: one acceptor (blocking accept; stop wakes it with a local connect), a fixed
//! pool of request workers, and ONE tarpit scheduler thread that holds every
//! tarpit connection as a non-blocking socket in a timer heap. Holding a
//! connection costs a socket plus a small struct, not a thread.
//!
//! Upstream (reverse-proxy) mode, when `Config::upstream` is set: every path
//! except /health, /challenge and the decoys goes through the same gate as
//! /protected, and requests that pass are forwarded to the origin with
//! `X-Forwarded-For` set and the X-Gate-* headers removed.

use crate::crypto::{random_bytes, to_hex};
use crate::gate::{now_unix, AdaptiveDifficulty, Challenge, Gate, ReplayCache, Verify, PROTOCOL};
use crate::sequencer::{Delays, Profile};
use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Paths that only scanners request; they go straight to the tarpit.
pub const DEFAULT_DECOYS: &[&str] = &[
    "/.env", "/.git/config", "/wp-login.php", "/wp-admin", "/xmlrpc.php", "/admin", "/phpmyadmin",
    "/config.php", "/.aws/credentials", "/server-status", "/config.json", "/.git",
];

/// Methods forwarded in upstream mode.
pub const PROXY_METHODS: &[&str] = &["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"];

/// Headers that describe one hop only, plus the gate's own; never forwarded upstream.
const HOP_BY_HOP: &[&str] = &[
    "connection", "keep-alive", "proxy-connection", "proxy-authorization", "te", "trailer", "transfer-encoding",
    "upgrade", "content-length", "x-forwarded-for", "x-gate-token", "x-gate-challenge", "x-gate-solution",
];

/// Parse `host:port` (`[v6]:port` also accepted) for upstream mode.
pub fn parse_upstream(text: &str) -> Result<(String, u16), String> {
    let bad = || format!("upstream must be host:port, got {:?}", text);
    let (host, port) = text.rsplit_once(':').ok_or_else(bad)?;
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let port: u16 = port.parse().map_err(|_| bad())?;
    if host.is_empty() || port == 0 {
        return Err(bad());
    }
    Ok((host.to_string(), port))
}

/// Server settings. Every resource has a hard limit.
#[derive(Clone, Debug)]
pub struct Config {
    /// Shared HMAC secret (at least 16 bytes).
    pub secret: Vec<u8>,
    /// Bind address.
    pub host: String,
    /// Bind port (0 = any free port).
    pub port: u16,
    /// Accepted token age, +/- seconds.
    pub token_window: i64,
    /// PoW bits with no recent failures.
    pub base_difficulty: u32,
    /// Cap on adaptive PoW bits.
    pub max_difficulty: u32,
    /// Challenge lifetime in seconds.
    pub challenge_ttl: i64,
    /// Failures that send a client to the tarpit.
    pub tarpit_after_failures: u32,
    /// Pacing spec (see sequencer).
    pub tarpit_profile: String,
    /// Most tarpit connections held at once; beyond it, 503.
    pub tarpit_max_conns: usize,
    /// Longest a tarpit connection is held.
    pub tarpit_max_seconds: f64,
    /// Filler bytes per chunk (1..1024).
    pub chunk_bytes: usize,
    /// Seconds a write may stall before the connection is dropped.
    pub write_timeout: f64,
    /// Most open connections of any kind.
    pub max_connections: usize,
    /// Seconds allowed to send the request headers.
    pub header_timeout: f64,
    /// Largest request head accepted (431 beyond it).
    pub max_header_bytes: usize,
    /// Tarpit paths.
    pub decoy_paths: Vec<String>,
    /// Spent-nonce cache size.
    pub replay_capacity: usize,
    /// Request worker threads.
    pub workers: usize,
    /// Origin `host:port` for upstream mode (None = standalone /protected mode).
    pub upstream: Option<String>,
    /// Proxy IPs whose last X-Forwarded-For hop is taken as the client address.
    pub trusted_proxies: Vec<String>,
    /// Largest request body forwarded upstream (413 beyond it).
    pub max_body_bytes: usize,
    /// Seconds allowed for each upstream connect, read or write.
    pub upstream_timeout: f64,
}

impl Config {
    /// Defaults matching python/server.py GateConfig.
    pub fn new(secret: Vec<u8>) -> Config {
        Config {
            secret,
            host: "127.0.0.1".into(),
            port: 8080,
            token_window: 300,
            base_difficulty: 16,
            max_difficulty: 24,
            challenge_ttl: 120,
            tarpit_after_failures: 8,
            tarpit_profile: crate::sequencer::DEFAULT_PROFILE.into(),
            tarpit_max_conns: 512,
            tarpit_max_seconds: 600.0,
            chunk_bytes: 8,
            write_timeout: 30.0,
            max_connections: 2048,
            header_timeout: 10.0,
            max_header_bytes: 8192,
            decoy_paths: DEFAULT_DECOYS.iter().map(|s| s.to_string()).collect(),
            replay_capacity: 50_000,
            workers: 32,
            upstream: None,
            trusted_proxies: Vec::new(),
            max_body_bytes: 1_048_576,
            upstream_timeout: 30.0,
        }
    }
}

/// Counters reported by /health.
#[derive(Default)]
pub struct Stats {
    /// Requests read.
    pub requests: AtomicU64,
    /// Passed by token.
    pub fast_path: AtomicU64,
    /// Passed by PoW.
    pub pow_passed: AtomicU64,
    /// Failed PoW attempts.
    pub pow_failed: AtomicU64,
    /// Challenges minted.
    pub challenges: AtomicU64,
    /// Tarpit connections started.
    pub tarpit_total: AtomicU64,
    /// Tarpit connections open now.
    pub tarpit_active: AtomicUsize,
    /// Tarpit requests refused at the cap.
    pub tarpit_rejected_full: AtomicU64,
    /// Filler bytes sent.
    pub tarpit_bytes: AtomicU64,
    /// Connections refused at max_connections.
    pub connections_rejected: AtomicU64,
    /// Requests forwarded upstream and relayed back.
    pub proxied: AtomicU64,
    /// Upstream connect or relay failures.
    pub upstream_errors: AtomicU64,
}

/// State shared by all server threads.
pub struct Shared {
    /// Settings the server was started with.
    pub config: Config,
    gate: Gate,
    profile: Profile,
    adaptive: Mutex<AdaptiveDifficulty>,
    replay: Mutex<ReplayCache>,
    /// Live counters.
    pub stats: Stats,
    stop: AtomicBool,
    open: AtomicUsize,
    started: Instant,
    upstream: Option<(String, u16)>,
    trusted: Vec<IpAddr>,
}

/// Lock a mutex; a panic in another thread cannot leave these tables half-written
/// in a way that matters (each update is one insert/remove), so poisoning is ignored.
fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Shared {
    fn adaptive_table(&self) -> std::sync::MutexGuard<'_, AdaptiveDifficulty> {
        lock(&self.adaptive)
    }

    fn replay_cache(&self) -> std::sync::MutexGuard<'_, ReplayCache> {
        lock(&self.replay)
    }

    fn mono(&self) -> f64 {
        self.started.elapsed().as_secs_f64()
    }

    /// JSON body for GET /health (same keys as the Python server).
    pub fn health_json(&self) -> String {
        let s = &self.stats;
        let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
        format!(
            "{{\"status\":\"ok\",\"protocol\":\"{}\",\"implementation\":\"rust\",\"uptime_s\":{:.3},\"requests\":{},\"fast_path\":{},\"pow_passed\":{},\"pow_failed\":{},\"challenges\":{},\"tarpit_active\":{},\"tarpit_total\":{},\"tarpit_rejected_full\":{},\"tarpit_bytes\":{},\"tarpit_profile\":\"{}\",\"connections_rejected\":{},\"proxied\":{},\"upstream_errors\":{}}}",
            PROTOCOL, self.mono(), g(&s.requests), g(&s.fast_path), g(&s.pow_passed), g(&s.pow_failed),
            g(&s.challenges), s.tarpit_active.load(Ordering::Relaxed), g(&s.tarpit_total),
            g(&s.tarpit_rejected_full), g(&s.tarpit_bytes), self.config.tarpit_profile, g(&s.connections_rejected),
            g(&s.proxied), g(&s.upstream_errors)
        )
    }
}

/// Counts an open connection; decrements when the connection is finally dropped.
struct ConnGuard(Arc<Shared>);

impl Drop for ConnGuard {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

struct TarpitConn {
    stream: TcpStream,
    _guard: ConnGuard,
    shared: Arc<Shared>,
    deadline: Instant,
    delays: Delays,
    pending: Vec<u8>,
    stalled_since: Option<Instant>,
}

impl Drop for TarpitConn {
    fn drop(&mut self) {
        self.shared.stats.tarpit_active.fetch_sub(1, Ordering::Relaxed);
    }
}

impl TarpitConn {
    /// Write what we can without blocking. Err means drop the connection.
    fn flush(&mut self) -> io::Result<()> {
        while !self.pending.is_empty() {
            match self.stream.write(&self.pending) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => {
                    self.pending.drain(..n);
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    self.stalled_since.get_or_insert_with(Instant::now);
                    return Ok(());
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            }
        }
        self.stalled_since = None;
        Ok(())
    }
}

/// A running server.
pub struct ServerHandle {
    /// Port actually bound.
    pub port: u16,
    /// Shared state, for tests and status.
    pub shared: Arc<Shared>,
    threads: Vec<JoinHandle<()>>,
    wake: SocketAddr,
}

impl ServerHandle {
    /// Ask every thread to stop (non-blocking).
    pub fn request_stop(&self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        // The acceptor blocks in accept(); one local connection wakes it to see the flag.
        let _ = TcpStream::connect_timeout(&self.wake, Duration::from_millis(500));
    }

    /// Stop and join every thread; closes all sockets, tarpits included.
    pub fn shutdown(mut self) {
        self.request_stop();
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

type Job = (TcpStream, SocketAddr, ConnGuard);

/// Validate the config, bind, and start the acceptor, workers and tarpit thread.
/// Check every setting and build the shared state (nothing is bound yet).
fn build_shared(config: Config) -> io::Result<Shared> {
    let invalid = |m: String| io::Error::new(io::ErrorKind::InvalidInput, m);
    if config.secret.len() < 16 {
        return Err(invalid("secret must be at least 16 bytes".into()));
    }
    if !(1..=1024).contains(&config.chunk_bytes) {
        return Err(invalid("chunk_bytes must be 1..1024".into()));
    }
    let profile = Profile::parse(&config.tarpit_profile).map_err(invalid)?;
    let adaptive = AdaptiveDifficulty::new(
        config.base_difficulty, config.max_difficulty, 600.0, config.tarpit_after_failures, 10_000,
    )
    .map_err(invalid)?;
    let upstream = config.upstream.as_deref().map(parse_upstream).transpose().map_err(invalid)?;
    let trusted = config
        .trusted_proxies
        .iter()
        .map(|ip| ip.parse::<IpAddr>().map_err(|_| invalid(format!("bad trusted proxy address {:?}", ip))))
        .collect::<io::Result<Vec<IpAddr>>>()?;
    Ok(Shared {
        gate: Gate::new(&config.secret),
        replay: Mutex::new(ReplayCache::new(config.replay_capacity)),
        adaptive: Mutex::new(adaptive),
        profile,
        config,
        stats: Stats::default(),
        stop: AtomicBool::new(false),
        open: AtomicUsize::new(0),
        started: Instant::now(),
        upstream,
        trusted,
    })
}

/// Address that reaches our own listener, used to wake the acceptor on stop.
fn wake_addr(bound: SocketAddr) -> SocketAddr {
    match bound.ip() {
        ip if ip.is_unspecified() && ip.is_ipv4() => SocketAddr::from(([127, 0, 0, 1], bound.port())),
        ip if ip.is_unspecified() => SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, bound.port())),
        _ => bound,
    }
}

/// Validate the config, bind, and start the acceptor, workers and tarpit thread.
pub fn start(config: Config) -> io::Result<ServerHandle> {
    let shared = Arc::new(build_shared(config)?);
    let listener = TcpListener::bind((shared.config.host.as_str(), shared.config.port))?;
    let bound = listener.local_addr()?;
    let (job_tx, job_rx) = mpsc::channel::<Job>();
    let job_rx = Arc::new(Mutex::new(job_rx));
    let (tarpit_tx, tarpit_rx) = mpsc::channel::<TarpitConn>();
    let mut threads = Vec::new();

    let sh = Arc::clone(&shared);
    threads.push(thread::Builder::new().name("tarpit".into()).spawn(move || tarpit_loop(sh, tarpit_rx))?);
    for i in 0..shared.config.workers.max(1) {
        // Arc::clone / Sender::clone: one reference-counted handle per thread.
        let (sh, rx, tx) = (Arc::clone(&shared), Arc::clone(&job_rx), Sender::clone(&tarpit_tx));
        threads.push(thread::Builder::new().name(format!("worker-{}", i)).spawn(move || worker_loop(sh, rx, tx))?);
    }
    drop(tarpit_tx);
    let sh = Arc::clone(&shared);
    threads.push(thread::Builder::new().name("accept".into()).spawn(move || accept_loop(sh, listener, job_tx))?);
    Ok(ServerHandle { port: bound.port(), shared, threads, wake: wake_addr(bound) })
}

fn accept_loop(sh: Arc<Shared>, listener: TcpListener, jobs: Sender<Job>) {
    while !sh.stop.load(Ordering::SeqCst) {
        match listener.accept() {
            Ok(_) if sh.stop.load(Ordering::SeqCst) => break, // the wake-up connection
            Ok((stream, addr)) => {
                if sh.open.load(Ordering::Relaxed) >= sh.config.max_connections {
                    sh.stats.connections_rejected.fetch_add(1, Ordering::Relaxed);
                    continue; // dropping the stream closes it
                }
                sh.open.fetch_add(1, Ordering::Relaxed);
                let guard = ConnGuard(Arc::clone(&sh));
                if stream.set_nonblocking(false).is_err() || jobs.send((stream, addr, guard)).is_err() {
                    break;
                }
            }
            // e.g. EMFILE: back off briefly instead of spinning.
            Err(_) => thread::sleep(Duration::from_millis(5)),
        }
    }
    // Dropping `jobs` here lets the workers drain and exit.
}

fn worker_loop(sh: Arc<Shared>, jobs: Arc<Mutex<Receiver<Job>>>, tarpit: Sender<TarpitConn>) {
    loop {
        let job = match jobs.lock() {
            Ok(rx) => rx.recv(),
            Err(_) => return,
        };
        let Ok((stream, addr, guard)) = job else { return };
        if sh.stop.load(Ordering::SeqCst) {
            continue;
        }
        let _ = handle(&sh, stream, addr, guard, &tarpit);
    }
}

struct Request {
    method: String,
    target: String,
    path: String,
    headers: HashMap<String, String>,
    header_list: Vec<(String, String)>,
    body_prefix: Vec<u8>,
}

enum ReadOutcome {
    Ok(Request),
    Status(u16),
    Closed,
}

fn read_request(sh: &Shared, stream: &mut TcpStream) -> ReadOutcome {
    let deadline = Instant::now() + Duration::from_secs_f64(sh.config.header_timeout);
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    let end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > sh.config.max_header_bytes {
            return ReadOutcome::Status(431);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return ReadOutcome::Closed;
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return ReadOutcome::Closed,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    if end > sh.config.max_header_bytes {
        return ReadOutcome::Status(431);
    }
    // Header bytes are decoded as Latin-1, as in the Python server.
    let text: String = buf[..end].iter().map(|&b| b as char).collect();
    let mut lines = text.split("\r\n");
    let parts: Vec<&str> = lines.next().unwrap_or("").split(' ').collect();
    if parts.len() != 3 || !parts[2].starts_with("HTTP/1.") {
        return ReadOutcome::Status(400);
    }
    let (mut headers, mut header_list) = (HashMap::new(), Vec::new());
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let Some((name, value)) = line.split_once(':') else { return ReadOutcome::Status(400) };
        if name.trim().is_empty() {
            return ReadOutcome::Status(400);
        }
        headers.insert(name.trim().to_ascii_lowercase(), value.trim().to_string());
        header_list.push((name.trim().to_string(), value.trim().to_string()));
    }
    let path = parts[1].split('?').next().unwrap_or("").to_string();
    let body_prefix = buf[end + 4..].to_vec();
    ReadOutcome::Ok(Request { method: parts[0].to_string(), target: parts[1].to_string(), path, headers, header_list, body_prefix })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        411 => "Length Required",
        413 => "Content Too Large",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        _ => "OK",
    }
}

fn send(sh: &Shared, stream: &mut TcpStream, status: u16, body: &str, extra: &[(&str, String)]) -> io::Result<()> {
    let mut head = format!(
        "HTTP/1.1 {status} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        reason(status),
        body.len()
    );
    for (k, v) in extra {
        head.push_str(&format!("{k}: {v}\r\n"));
    }
    head.push_str("\r\n");
    stream.set_write_timeout(Some(Duration::from_secs_f64(sh.config.write_timeout)))?;
    stream.write_all(head.as_bytes())?;
    stream.write_all(body.as_bytes())?;
    stream.flush()
}

fn json_error(msg: &str) -> String {
    format!("{{\"error\":\"{}\"}}", msg.replace('\\', "\\\\").replace('"', "\\\""))
}

fn send_challenge(sh: &Shared, stream: &mut TcpStream, client: &str, status: u16, error: Option<&str>) -> io::Result<()> {
    let bits = sh.adaptive_table().difficulty_for(client, sh.mono());
    let ch = sh
        .gate
        .mint_challenge(bits, sh.config.challenge_ttl, now_unix(), None)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, e))?;
    sh.stats.challenges.fetch_add(1, Ordering::Relaxed);
    let header = ch.to_header();
    let mut body = format!("{{\"challenge\":{},\"header\":\"{}\"", ch.to_json(), header);
    if let Some(e) = error {
        body.push_str(&format!(",\"error\":\"{e}\""));
    }
    body.push('}');
    send(sh, stream, status, &body, &[("X-Gate-Challenge", header)])
}

fn is_decoy(sh: &Shared, path: &str) -> bool {
    let p = path.to_ascii_lowercase();
    sh.config.decoy_paths.iter().any(|d| p == *d || p.starts_with(&format!("{}/", d.trim_end_matches('/'))))
}

fn check_pow(sh: &Shared, client: &str, chal: &str, sol: &str) -> Verify {
    let Some(ch) = Challenge::from_header(chal) else { return Verify::Malformed };
    if sol.is_empty() || sol.len() > 20 || !sol.bytes().all(|c| c.is_ascii_digit()) {
        return Verify::Malformed;
    }
    let Ok(solution) = sol.parse::<u64>() else { return Verify::Malformed };
    let min = sh.adaptive_table().difficulty_for(client, sh.mono());
    let result = sh.gate.verify_solution(&ch, solution, now_unix(), min);
    if result == Verify::Ok && !sh.replay_cache().spend(&ch.nonce, ch.expires, now_unix()) {
        return Verify::Replayed;
    }
    result
}

/// What the gate decided for a request to a gated path.
enum Decision {
    /// Over the failure limit: send to the tarpit.
    Tarpit,
    /// Passed, by "token" or "pow".
    Pass(&'static str),
    /// Not passed: answer 401 with a fresh challenge and this error text.
    Challenge(String),
}

/// Run the gate on a request's headers (same order as python/server.py `_authorize`).
fn authorize(sh: &Shared, client: &str, headers: &HashMap<String, String>) -> Decision {
    if sh.adaptive_table().should_tarpit(client, sh.mono()) {
        return Decision::Tarpit;
    }
    if let Some(token) = headers.get("x-gate-token") {
        if sh.gate.verify_token(token, now_unix(), sh.config.token_window) {
            sh.stats.fast_path.fetch_add(1, Ordering::Relaxed);
            return Decision::Pass("token");
        }
        sh.adaptive_table().record_failure(client, sh.mono());
        return Decision::Challenge("invalid token".into());
    }
    if let (Some(chal), Some(sol)) = (headers.get("x-gate-challenge"), headers.get("x-gate-solution")) {
        let result = check_pow(sh, client, chal, sol);
        if result == Verify::Ok {
            sh.stats.pow_passed.fetch_add(1, Ordering::Relaxed);
            return Decision::Pass("pow");
        }
        sh.stats.pow_failed.fetch_add(1, Ordering::Relaxed);
        sh.adaptive_table().record_failure(client, sh.mono());
        return Decision::Challenge(format!("pow {}", result.as_str()));
    }
    Decision::Challenge("authentication required".into())
}

/// The socket peer, or the last X-Forwarded-For hop when the peer is a trusted proxy.
fn client_ip(sh: &Shared, addr: &SocketAddr, headers: &HashMap<String, String>) -> String {
    let peer = addr.ip();
    if sh.trusted.contains(&peer) {
        if let Some(hop) = headers.get("x-forwarded-for").and_then(|v| v.rsplit(',').next()) {
            if let Ok(ip) = hop.trim().parse::<IpAddr>() {
                return ip.to_string();
            }
        }
    }
    peer.to_string()
}

fn handle(sh: &Arc<Shared>, mut stream: TcpStream, addr: SocketAddr, guard: ConnGuard, tarpit: &Sender<TarpitConn>) -> io::Result<()> {
    let outcome = read_request(sh, &mut stream);
    sh.stats.requests.fetch_add(1, Ordering::Relaxed);
    let req = match outcome {
        ReadOutcome::Ok(r) => r,
        ReadOutcome::Status(code) => return send(sh, &mut stream, code, &json_error(reason(code)), &[]),
        ReadOutcome::Closed => return Ok(()),
    };
    let client = client_ip(sh, &addr, &req.headers);
    if is_decoy(sh, &req.path) {
        return start_tarpit(sh, stream, guard, tarpit);
    }
    let is_get = req.method == "GET";
    if is_get && req.path == "/health" {
        return send(sh, &mut stream, 200, &sh.health_json(), &[]);
    }
    if is_get && req.path == "/challenge" {
        return send_challenge(sh, &mut stream, &client, 200, None);
    }
    if let Some(upstream) = &sh.upstream {
        return handle_upstream(sh, stream, &client, req, upstream, guard, tarpit);
    }
    if !is_get {
        return send(sh, &mut stream, 405, &json_error("use GET"), &[]);
    }
    if req.path != "/protected" {
        return send(sh, &mut stream, 404, &json_error("not found"), &[]);
    }
    match authorize(sh, &client, &req.headers) {
        Decision::Tarpit => start_tarpit(sh, stream, guard, tarpit),
        Decision::Challenge(msg) => send_challenge(sh, &mut stream, &client, 401, Some(&msg)),
        Decision::Pass(via) => {
            let body = format!("{{\"access\":\"granted\",\"via\":\"{via}\"}}");
            send(sh, &mut stream, 200, &body, &[])
        }
    }
}

/// Upstream mode: gate any common method on any non-gate path, then forward what passes.
fn handle_upstream(
    sh: &Arc<Shared>,
    mut stream: TcpStream,
    client: &str,
    req: Request,
    upstream: &(String, u16),
    guard: ConnGuard,
    tarpit: &Sender<TarpitConn>,
) -> io::Result<()> {
    if !PROXY_METHODS.contains(&req.method.as_str()) {
        return send(sh, &mut stream, 405, &json_error("method not allowed"), &[]);
    }
    match authorize(sh, client, &req.headers) {
        Decision::Tarpit => start_tarpit(sh, stream, guard, tarpit),
        Decision::Challenge(msg) => send_challenge(sh, &mut stream, client, 401, Some(&msg)),
        Decision::Pass(_) => proxy(sh, stream, client, req, upstream),
    }
}

/// Read a Content-Length request body, or return the error status to send.
fn read_body(sh: &Shared, stream: &mut TcpStream, req: &Request) -> Result<Vec<u8>, u16> {
    if req.headers.contains_key("transfer-encoding") {
        return Err(411);
    }
    let text = req.headers.get("content-length").map_or("0", String::as_str);
    if text.is_empty() || !text.bytes().all(|c| c.is_ascii_digit()) {
        return Err(400);
    }
    let length: usize = text.parse().map_err(|_| 413u16)?;
    if length > sh.config.max_body_bytes {
        return Err(413);
    }
    let mut body = req.body_prefix.clone();
    let deadline = Instant::now() + Duration::from_secs_f64(sh.config.header_timeout);
    let mut chunk = [0u8; 8192];
    while body.len() < length {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || stream.set_read_timeout(Some(left)).is_err() {
            return Err(400);
        }
        match stream.read(&mut chunk) {
            Ok(0) | Err(_) => return Err(400),
            Ok(n) => body.extend_from_slice(&chunk[..n]),
        }
    }
    body.truncate(length);
    Ok(body)
}

/// Request head sent to the origin: hop-by-hop and X-Gate-* headers removed.
fn upstream_head(client: &str, req: &Request, body_len: usize) -> String {
    let mut head = format!("{} {} HTTP/1.1\r\n", req.method, req.target);
    for (name, value) in &req.header_list {
        if !HOP_BY_HOP.contains(&name.to_ascii_lowercase().as_str()) {
            head.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    head.push_str(&format!("X-Forwarded-For: {client}\r\n"));
    if body_len > 0 || req.headers.contains_key("content-length") {
        head.push_str(&format!("Content-Length: {body_len}\r\n"));
    }
    head.push_str("Connection: close\r\n\r\n");
    head
}

fn connect_upstream(host: &str, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let mut last = io::Error::new(io::ErrorKind::NotFound, "upstream address did not resolve");
    for addr in (host, port).to_socket_addrs()? {
        match TcpStream::connect_timeout(&addr, timeout) {
            Ok(up) => {
                up.set_read_timeout(Some(timeout))?;
                up.set_write_timeout(Some(timeout))?;
                return Ok(up);
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Forward an authorized request to the origin and relay its response unchanged.
fn proxy(sh: &Shared, mut stream: TcpStream, client: &str, req: Request, upstream: &(String, u16)) -> io::Result<()> {
    let body = match read_body(sh, &mut stream, &req) {
        Ok(b) => b,
        Err(code) => return send(sh, &mut stream, code, &json_error(reason(code)), &[]),
    };
    let timeout = Duration::from_secs_f64(sh.config.upstream_timeout);
    let Ok(mut up) = connect_upstream(&upstream.0, upstream.1, timeout) else {
        sh.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
        return send(sh, &mut stream, 502, &json_error("upstream unavailable"), &[]);
    };
    stream.set_write_timeout(Some(Duration::from_secs_f64(sh.config.write_timeout)))?;
    let mut relayed = 0usize;
    let result = relay(&mut up, &mut stream, upstream_head(client, &req, body.len()).as_bytes(), &body, &mut relayed);
    if result.is_ok() {
        sh.stats.proxied.fetch_add(1, Ordering::Relaxed);
        return Ok(());
    }
    sh.stats.upstream_errors.fetch_add(1, Ordering::Relaxed);
    if relayed == 0 {
        return send(sh, &mut stream, 502, &json_error("upstream failed"), &[]);
    }
    Ok(())
}

fn relay(up: &mut TcpStream, client: &mut TcpStream, head: &[u8], body: &[u8], relayed: &mut usize) -> io::Result<()> {
    up.write_all(head)?;
    up.write_all(body)?;
    up.flush()?;
    let mut buf = vec![0u8; 65536];
    loop {
        let n = up.read(&mut buf)?;
        if n == 0 {
            return Ok(());
        }
        client.write_all(&buf[..n])?;
        *relayed += n;
    }
}

fn start_tarpit(sh: &Arc<Shared>, mut stream: TcpStream, guard: ConnGuard, tarpit: &Sender<TarpitConn>) -> io::Result<()> {
    let active = sh.stats.tarpit_active.fetch_add(1, Ordering::Relaxed);
    if active >= sh.config.tarpit_max_conns {
        sh.stats.tarpit_active.fetch_sub(1, Ordering::Relaxed);
        sh.stats.tarpit_rejected_full.fetch_add(1, Ordering::Relaxed);
        return send(sh, &mut stream, 503, &json_error("busy"), &[]);
    }
    sh.stats.tarpit_total.fetch_add(1, Ordering::Relaxed);
    // From here on, TarpitConn's Drop undoes the tarpit_active increment.
    let mut conn = TarpitConn {
        stream,
        _guard: guard,
        shared: Arc::clone(sh),
        deadline: Instant::now() + Duration::from_secs_f64(sh.config.tarpit_max_seconds),
        delays: sh.profile.delays(),
        pending: b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nTransfer-Encoding: chunked\r\nCache-Control: no-store\r\n\r\n".to_vec(),
        stalled_since: None,
    };
    conn.stream.set_nonblocking(true)?;
    conn.flush()?;
    let _ = tarpit.send(conn);
    Ok(())
}

/// Work one due tarpit connection. Returns the next due time, or None to drop it.
fn service(sh: &Shared, conn: &mut TarpitConn, now: Instant, write_timeout: Duration) -> Option<Instant> {
    if now >= conn.deadline {
        conn.pending.extend_from_slice(b"0\r\n\r\n");
        let _ = conn.flush();
        return None;
    }
    if conn.stalled_since.map_or(false, |t| now - t > write_timeout) {
        return None;
    }
    if conn.pending.is_empty() {
        let n = sh.config.chunk_bytes;
        let filler = &to_hex(&random_bytes((n + 1) / 2))[..n];
        conn.pending.extend_from_slice(format!("{:x}\r\n{}\r\n", n, filler).as_bytes());
        sh.stats.tarpit_bytes.fetch_add(n as u64, Ordering::Relaxed);
    }
    conn.flush().ok()?;
    let delay = conn.delays.next().unwrap_or(1000);
    Some((now + Duration::from_millis(delay)).min(conn.deadline))
}

/// Timer heap of tarpit connections, all served by one thread.
struct Tarpits {
    conns: HashMap<u64, TarpitConn>,
    heap: BinaryHeap<Reverse<(Instant, u64)>>,
    next_id: u64,
}

impl Tarpits {
    fn add(&mut self, mut conn: TarpitConn) {
        let first = conn.delays.next().unwrap_or(1000);
        let due = (Instant::now() + Duration::from_millis(first)).min(conn.deadline);
        self.conns.insert(self.next_id, conn);
        self.heap.push(Reverse((due, self.next_id)));
        self.next_id += 1;
    }

    fn wait(&self, max_wait: Duration) -> Duration {
        self.heap
            .peek()
            .map(|Reverse((due, _))| due.saturating_duration_since(Instant::now()).min(max_wait))
            .unwrap_or(max_wait)
    }

    fn run_due(&mut self, sh: &Shared, write_timeout: Duration) {
        let now = Instant::now();
        while let Some(&Reverse((due, id))) = self.heap.peek() {
            if due > now {
                break;
            }
            self.heap.pop();
            let Some(conn) = self.conns.get_mut(&id) else { continue };
            match service(sh, conn, now, write_timeout) {
                Some(next) => self.heap.push(Reverse((next, id))),
                None => {
                    self.conns.remove(&id);
                }
            }
        }
    }
}

fn tarpit_loop(sh: Arc<Shared>, rx: Receiver<TarpitConn>) {
    let mut pits = Tarpits { conns: HashMap::new(), heap: BinaryHeap::new(), next_id: 0 };
    let write_timeout = Duration::from_secs_f64(sh.config.write_timeout);
    let max_wait = Duration::from_millis(50);
    while !sh.stop.load(Ordering::SeqCst) {
        let wait = pits.wait(max_wait);
        match rx.recv_timeout(wait) {
            Ok(conn) => pits.add(conn),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) if pits.conns.is_empty() => break,
            Err(RecvTimeoutError::Disconnected) => thread::sleep(wait),
        }
        pits.run_due(&sh, write_timeout);
    }
    // Stop requested: dropping the connections closes every tarpit socket.
    pits.conns.clear();
    while let Ok(conn) = rx.try_recv() {
        drop(conn);
    }
}
