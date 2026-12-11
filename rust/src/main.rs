// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! `cadencegate` command line (Rust). Same subcommands as python/cli.py.
//!
//!   cadencegate keygen
//!   cadencegate serve [--host H] [--port P] [--profile SPEC] [--base-bits N] [--max-bits N]
//!                     [--upstream HOST:PORT] [--trusted-proxies IP,IP]
//!                     [--max-tarpit N] [--tarpit-seconds S] [--tarpit-after N] [--workers N]
//!   cadencegate mint-token [--now TS]
//!   cadencegate verify-token <token> [--now TS]
//!   cadencegate mint-challenge [--bits N] [--ttl S] [--now TS] [--nonce HEX]
//!   cadencegate solve <nonce.expires.bits.sig>
//!   cadencegate verify-solution <challenge> <solution>
//!   cadencegate client <http://host:port/path> [--force-pow]
//!   cadencegate sequence <profile> [-n N]
//!   cadencegate bench [--quick]
//!
//! The secret comes from --secret-hex or CADENCEGATE_SECRET (hex).

use std::io::{Read, Write};
use std::net::TcpStream;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use cadencegate::crypto::{from_hex, random_bytes, to_hex};
use cadencegate::gate::{now_unix, solve, Challenge, Gate, Verify};
use cadencegate::sequencer::{Profile, DEFAULT_PROFILE};
use cadencegate::server::{self, Config};

static STOP: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
mod sig {
    // std has no signal API and this crate has no dependencies, so libc's
    // `signal` is declared here. Its handler argument is a C function pointer
    // (`sighandler_t`); the previous handler it returns is not needed.
    extern "C" {
        fn signal(signum: i32, handler: extern "C" fn(i32)) -> usize;
    }

    /// Runs in signal context: it only stores to an atomic, which is async-signal-safe.
    extern "C" fn on_signal(_: i32) {
        super::STOP.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Route SIGINT (2) and SIGTERM (15) to `on_signal` for a clean shutdown.
    pub fn install() {
        // SAFETY: `on_signal` has the C ABI and signature `signal` expects, never
        // unwinds, and touches nothing but a static AtomicBool.
        unsafe { // code-cleaner: ignore[security/unsafe-block-detected-bypasses-rust-s-safety-guarantees]
            signal(2, on_signal);
            signal(15, on_signal);
        }
    }
}

struct Args {
    positional: Vec<String>,
    flags: Vec<(String, Option<String>)>,
}

const BOOL_FLAGS: &[&str] = &["--quick", "--force-pow"];

impl Args {
    fn parse(raw: Vec<String>) -> Args {
        let (mut positional, mut flags) = (Vec::new(), Vec::new());
        let mut it = raw.into_iter();
        while let Some(a) = it.next() {
            if a.starts_with("--") || a == "-n" {
                if BOOL_FLAGS.contains(&a.as_str()) {
                    flags.push((a, None));
                } else {
                    let v = it.next();
                    flags.push((a, v));
                }
            } else {
                positional.push(a);
            }
        }
        Args { positional, flags }
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.flags.iter().rev().find(|(k, _)| k == name).and_then(|(_, v)| v.as_deref())
    }
    fn has(&self, name: &str) -> bool {
        self.flags.iter().any(|(k, _)| k == name)
    }
    fn num<T: std::str::FromStr>(&self, name: &str, default: T) -> Result<T, String> {
        match self.get(name) {
            None => Ok(default),
            Some(v) => v.parse().map_err(|_| format!("{} expects a number, got {:?}", name, v)),
        }
    }
}

fn secret(args: &Args, required: bool) -> Result<Option<Vec<u8>>, String> {
    let text = args.get("--secret-hex").map(str::to_string).or_else(|| std::env::var("CADENCEGATE_SECRET").ok());
    match text {
        None if required => Err("give --secret-hex or CADENCEGATE_SECRET (run 'keygen')".into()),
        None => Ok(None),
        Some(t) => {
            let s = from_hex(t.trim()).ok_or("secret must be hex")?;
            if s.len() < 16 {
                return Err("secret must be at least 16 bytes (32 hex characters)".into());
            }
            Ok(Some(s))
        }
    }
}

fn require_secret(args: &Args) -> Result<Vec<u8>, String> {
    secret(args, true)?.ok_or_else(|| "a secret is required".to_string())
}

fn http_get(url: &str, headers: &[(&str, String)]) -> Result<(u16, String), String> {
    let rest = url.strip_prefix("http://").ok_or("only http:// URLs are supported")?;
    let (hostport, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    let mut s = TcpStream::connect(hostport).map_err(|e| format!("connect {}: {}", hostport, e))?;
    s.set_read_timeout(Some(Duration::from_secs(30))).map_err(|e| e.to_string())?;
    let mut req = format!("GET {path} HTTP/1.1\r\nHost: {hostport}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).map_err(|e| e.to_string())?;
    let (head, body) = resp.split_once("\r\n\r\n").ok_or("bad response")?;
    let status = head.split(' ').nth(1).and_then(|c| c.parse().ok()).ok_or("bad status line")?;
    Ok((status, body.to_string()))
}

fn json_str_field(body: &str, key: &str) -> Option<String> {
    let pat = format!("\"{key}\":\"");
    let start = body.find(&pat)? + pat.len();
    let end = body[start..].find('"')? + start;
    Some(body[start..end].to_string())
}

fn cmd_client(args: &Args) -> Result<ExitCode, String> {
    let url = args.positional.get(1).ok_or("client <url>")?;
    if let (Some(key), false) = (secret(args, false)?, args.has("--force-pow")) {
        let (status, body) = http_get(url, &[("X-Gate-Token", Gate::new(&key).mint_token(now_unix()))])?;
        println!("token: HTTP {} {}", status, body);
        return Ok(if status == 200 { ExitCode::SUCCESS } else { ExitCode::FAILURE });
    }
    let (status, body) = http_get(url, &[])?;
    let header = json_str_field(&body, "header")
        .filter(|_| status == 401)
        .ok_or(format!("unexpected HTTP {}: {}", status, body))?;
    let ch = Challenge::from_header(&header).ok_or("bad challenge from server")?;
    let t = Instant::now();
    let sol = solve(&ch, 0, None).ok_or("no solution")?;
    let solve_ms = t.elapsed().as_secs_f64() * 1000.0;
    let (status, body) = http_get(url, &[("X-Gate-Challenge", header), ("X-Gate-Solution", sol.to_string())])?;
    println!("pow ({} bits, solved in {:.1} ms): HTTP {} {}", ch.difficulty, solve_ms, status, body);
    Ok(if status == 200 { ExitCode::SUCCESS } else { ExitCode::FAILURE })
}

fn cmd_serve(args: &Args) -> Result<ExitCode, String> {
    let key = match secret(args, false)? {
        Some(k) => k,
        None => {
            eprintln!("note: no secret given; using a random one for this run (tokens cannot be minted outside it)");
            random_bytes(32)
        }
    };
    let mut c = Config::new(key);
    c.host = args.get("--host").unwrap_or("127.0.0.1").to_string();
    c.port = args.num("--port", 8080u16)?;
    c.tarpit_profile = args.get("--profile").unwrap_or(DEFAULT_PROFILE).to_string();
    c.base_difficulty = args.num("--base-bits", 16u32)?;
    c.max_difficulty = args.num("--max-bits", 24u32)?;
    c.tarpit_max_conns = args.num("--max-tarpit", 512usize)?;
    c.tarpit_max_seconds = args.num("--tarpit-seconds", 600.0f64)?;
    c.tarpit_after_failures = args.num("--tarpit-after", 8u32)?;
    c.workers = args.num("--workers", 32usize)?;
    c.upstream = args.get("--upstream").map(str::to_string);
    c.trusted_proxies = args
        .get("--trusted-proxies")
        .unwrap_or("")
        .split(',')
        .map(str::trim)
        .filter(|ip| !ip.is_empty())
        .map(str::to_string)
        .collect();
    c.max_connections = c.max_connections.max(c.tarpit_max_conns + 64);
    #[cfg(unix)]
    sig::install();
    let handle = server::start(c.clone()).map_err(|e| e.to_string())?;
    println!(
        "cadencegate (rust) listening on http://{}:{} profile={} base_bits={}{}",
        c.host,
        handle.port,
        c.tarpit_profile,
        c.base_difficulty,
        c.upstream.as_deref().map(|u| format!(" upstream={u}")).unwrap_or_default()
    );
    let _ = std::io::stdout().flush();
    while !STOP.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(50));
    }
    handle.shutdown();
    println!("cadencegate (rust) stopped cleanly");
    Ok(ExitCode::SUCCESS)
}

fn per_op_us(n: u32, mut f: impl FnMut()) -> f64 {
    let t = Instant::now();
    for _ in 0..n {
        f();
    }
    t.elapsed().as_secs_f64() * 1e6 / n as f64
}

struct PowRow {
    bits: u32,
    trials: usize,
    mean_hashes: f64,
    solve_mean: f64,
    solve_median: f64,
    verify_us: f64,
}

fn mean(v: &[f64]) -> f64 {
    v.iter().sum::<f64>() / v.len() as f64
}

fn median(v: &[f64]) -> f64 {
    let mut sorted = v.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[mid]
    } else {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    }
}

fn bench_pow_level(g: &Gate, bits: u32, trials: usize) -> PowRow {
    let (mut times, mut hashes, mut verify) = (Vec::new(), Vec::new(), Vec::new());
    for _ in 0..trials {
        let ch = g.mint_challenge(bits, 120, now_unix(), None).expect("bits are in range");
        let t = Instant::now();
        let s = solve(&ch, 0, None).expect("unbounded solve always finishes");
        times.push(t.elapsed().as_secs_f64() * 1000.0);
        hashes.push((s + 1) as f64);
        verify.push(per_op_us(5000, || assert_eq!(g.verify_solution(&ch, s, now_unix(), 1), Verify::Ok)));
    }
    PowRow { bits, trials, mean_hashes: mean(&hashes), solve_mean: mean(&times), solve_median: median(&times), verify_us: mean(&verify) }
}

fn cmd_bench(args: &Args) -> Result<ExitCode, String> {
    let quick = args.has("--quick");
    let g = Gate::new(&random_bytes(32));
    let token = g.mint_token(now_unix());
    let n = if quick { 50_000 } else { 500_000 };
    let cpus = std::thread::available_parallelism().map(|p| p.get()).unwrap_or(1);
    println!("CadenceGate v1 benchmark: Rust (release={}), {} CPUs", !cfg!(debug_assertions), cpus);
    let verify_us = per_op_us(n, || assert!(g.verify_token(std::hint::black_box(&token), now_unix(), 300)));
    let mint_us = per_op_us(n, || {
        std::hint::black_box(g.mint_token(now_unix()));
    });
    let chal_us = per_op_us(n / 4, || {
        std::hint::black_box(g.mint_challenge(16, 120, now_unix(), None).expect("16 bits is in range"));
    });
    println!("\n[1] Keyed fast path (HMAC-SHA256)");
    println!("  verify X-Gate-Token   {:8.3} us/op  ({:.0} ops/s)", verify_us, 1e6 / verify_us);
    println!("  mint X-Gate-Token     {:8.3} us/op", mint_us);
    println!("  mint PoW challenge    {:8.3} us/op  (includes a /dev/urandom read)", chal_us);
    println!("\n[2] PoW asymmetry (attacker solve vs defender verify)");
    println!("  bits  trials  mean hashes   solve mean   solve median    verify     ratio");
    let levels: &[(u32, usize)] = if quick { &[(12, 10), (16, 5), (18, 3)] } else { &[(12, 40), (16, 20), (18, 10)] };
    let mut json_rows = Vec::new();
    for &(bits, trials) in levels {
        let r = bench_pow_level(&g, bits, trials);
        let ratio = r.solve_mean * 1000.0 / r.verify_us;
        println!("  {:>4}  {:>6}  {:>11.0}  {:>9.2} ms  {:>10.2} ms  {:>6.3} us  {:>8.0}x",
                 r.bits, r.trials, r.mean_hashes, r.solve_mean, r.solve_median, r.verify_us, ratio);
        json_rows.push(format!(
            "{{\"bits\":{},\"trials\":{},\"mean_hashes\":{:.1},\"solve_ms_mean\":{:.3},\"solve_ms_median\":{:.3},\"verify_us\":{:.4},\"asymmetry\":{:.1}}}",
            r.bits, r.trials, r.mean_hashes, r.solve_mean, r.solve_median, r.verify_us, ratio
        ));
    }
    let out = format!(
        "{{\"implementation\":\"rust\",\"cpus\":{},\"hmac\":{{\"token_verify_us\":{:.4},\"token_mint_us\":{:.4},\"challenge_mint_us\":{:.4},\"samples\":{}}},\"pow\":[{}]}}\n",
        cpus, verify_us, mint_us, chal_us, n, json_rows.join(",")
    );
    let path = args.get("--out").unwrap_or("bench_results_rust.json");
    std::fs::write(path, out).map_err(|e| e.to_string())?;
    println!("\nwrote {}\n(tarpit hold cost for both servers is measured by python/bench.py --tarpit-impl rust)", path);
    Ok(ExitCode::SUCCESS)
}

fn exit_ok(ok: bool) -> ExitCode {
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

fn cmd_verify_token(args: &Args) -> Result<ExitCode, String> {
    let tok = args.positional.get(1).ok_or("verify-token <token>")?;
    let ok = Gate::new(&require_secret(args)?).verify_token(tok, args.num("--now", now_unix())?, 300);
    println!("{}", if ok { "valid" } else { "invalid" });
    Ok(exit_ok(ok))
}

fn cmd_mint_challenge(args: &Args) -> Result<ExitCode, String> {
    let g = Gate::new(&require_secret(args)?);
    let nonce = args.get("--nonce").map(str::to_string);
    let ch = g.mint_challenge(args.num("--bits", 16u32)?, args.num("--ttl", 120i64)?, args.num("--now", now_unix())?, nonce)?;
    println!("{}", ch.to_header());
    Ok(ExitCode::SUCCESS)
}

fn cmd_solve(args: &Args) -> Result<ExitCode, String> {
    let ch = Challenge::from_header(args.positional.get(1).ok_or("solve <challenge>")?).ok_or("bad challenge")?;
    let t = Instant::now();
    let s = solve(&ch, 0, None).ok_or("no solution")?;
    println!("{}", s);
    eprintln!("solved {} bits in {:.1} ms ({} hashes)", ch.difficulty, t.elapsed().as_secs_f64() * 1000.0, s + 1);
    Ok(ExitCode::SUCCESS)
}

fn cmd_verify_solution(args: &Args) -> Result<ExitCode, String> {
    let usage = "verify-solution <challenge> <solution>";
    let ch = Challenge::from_header(args.positional.get(1).ok_or(usage)?).ok_or("bad challenge")?;
    let sol: u64 = args.positional.get(2).ok_or(usage)?.parse().map_err(|_| "solution must be an integer")?;
    let r = Gate::new(&require_secret(args)?).verify_solution(&ch, sol, args.num("--now", now_unix())?, 1);
    println!("{}", r.as_str());
    Ok(exit_ok(r == Verify::Ok))
}

fn cmd_sequence(args: &Args) -> Result<ExitCode, String> {
    let p = Profile::parse(args.positional.get(1).ok_or("sequence <profile>")?)?;
    let n = args.num("-n", 20usize)?;
    println!("{}", p.delays().take(n).map(|d| d.to_string()).collect::<Vec<_>>().join(","));
    Ok(ExitCode::SUCCESS)
}

fn run() -> Result<ExitCode, String> {
    let args = Args::parse(std::env::args().skip(1).collect());
    match args.positional.first().map(String::as_str).unwrap_or("help") {
        "keygen" => {
            println!("{}", to_hex(&random_bytes(32)));
            Ok(ExitCode::SUCCESS)
        }
        "serve" => cmd_serve(&args),
        "mint-token" => {
            println!("{}", Gate::new(&require_secret(&args)?).mint_token(args.num("--now", now_unix())?));
            Ok(ExitCode::SUCCESS)
        }
        "verify-token" => cmd_verify_token(&args),
        "mint-challenge" => cmd_mint_challenge(&args),
        "solve" => cmd_solve(&args),
        "verify-solution" => cmd_verify_solution(&args),
        "client" => cmd_client(&args),
        "sequence" => cmd_sequence(&args),
        "bench" => cmd_bench(&args),
        _ => {
            eprintln!("usage: cadencegate <keygen|serve|mint-token|verify-token|mint-challenge|solve|verify-solution|client|sequence|bench>");
            Ok(ExitCode::from(2))
        }
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {}", e);
            ExitCode::from(2)
        }
    }
}
