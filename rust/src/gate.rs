// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! Keyed HMAC fast path and stateless SHA-256 proof-of-work (wire-compatible
//! with python/gate.py; see ../SPEC.md).

use crate::crypto::{constant_time_eq, from_hex, random_bytes, to_hex, HmacSha256, Sha256};
use std::collections::{HashMap, VecDeque};

/// Protocol name and version.
pub const PROTOCOL: &str = "cadencegate/v1";
/// HMAC message prefix for X-Gate-Token.
pub const TOKEN_CONTEXT: &str = "cadencegate/v1/token:";
/// HMAC message prefix for challenge signatures.
pub const CHALLENGE_CONTEXT: &str = "cadencegate/v1/challenge:";
/// Lowest allowed difficulty in bits.
pub const MIN_DIFFICULTY: u32 = 1;
/// Highest allowed difficulty in bits.
pub const MAX_DIFFICULTY: u32 = 32;
/// Random bytes in a nonce (hex-encoded on the wire).
pub const NONCE_BYTES: usize = 16;

/// Current Unix time in seconds.
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

fn is_hex(text: &str, len: usize) -> bool {
    text.len() == len && text.bytes().all(|c| c.is_ascii_hexdigit())
}

/// Number of leading zero bits in a digest.
pub fn leading_zero_bits(digest: &[u8]) -> u32 {
    let mut count = 0;
    for &b in digest {
        if b == 0 {
            count += 8;
        } else {
            return count + b.leading_zeros();
        }
    }
    count
}

/// Holds the secret's HMAC key schedule so each check costs two compressions.
#[derive(Clone)]
pub struct Gate {
    mac: HmacSha256,
}

/// A signed, expiring proof-of-work challenge. The server stores none of these.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Challenge {
    pub nonce: String,
    pub expires: i64,
    pub difficulty: u32,
    pub sig: String,
}

/// Result of checking a PoW solution.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verify {
    Ok,
    Malformed,
    BadSignature,
    Expired,
    TooEasy,
    InsufficientWork,
    Replayed,
}

impl Verify {
    /// Wire name, identical to python/gate.py VerifyResult.
    pub fn as_str(self) -> &'static str {
        match self {
            Verify::Ok => "ok",
            Verify::Malformed => "malformed",
            Verify::BadSignature => "bad_signature",
            Verify::Expired => "expired",
            Verify::TooEasy => "too_easy",
            Verify::InsufficientWork => "insufficient_work",
            Verify::Replayed => "replayed",
        }
    }
}

impl Challenge {
    /// X-Gate-Challenge header form: nonce.expires.bits.sig.
    pub fn to_header(&self) -> String {
        format!("{}.{}.{}.{}", self.nonce, self.expires, self.difficulty, self.sig)
    }

    /// Parse the header form; None on a bad shape.
    pub fn from_header(text: &str) -> Option<Challenge> {
        let parts: Vec<&str> = text.trim().split('.').collect();
        if parts.len() != 4 {
            return None;
        }
        let digits = |s: &str| !s.is_empty() && s.len() <= 12 && s.bytes().all(|c| c.is_ascii_digit());
        if !digits(parts[1]) || !digits(parts[2]) {
            return None;
        }
        Some(Challenge {
            nonce: parts[0].to_string(),
            expires: parts[1].parse().ok()?,
            difficulty: parts[2].parse().ok()?,
            sig: parts[3].to_string(),
        })
    }

    /// JSON object sent in the 401 body.
    pub fn to_json(&self) -> String {
        format!(
            "{{\"nonce\":\"{}\",\"expires\":{},\"difficulty_bits\":{},\"sig\":\"{}\",\"algorithm\":\"sha256(nonce ':' solution) leading zero bits\"}}",
            self.nonce, self.expires, self.difficulty, self.sig
        )
    }
}

/// SHA-256 of `nonce:solution`.
pub fn pow_digest(nonce: &str, solution: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(nonce.as_bytes());
    h.update(b":");
    h.update(solution.to_string().as_bytes());
    h.finalize()
}

/// Brute-force the smallest solution >= start (the client's cost).
pub fn solve(ch: &Challenge, start: u64, max_tries: Option<u64>) -> Option<u64> {
    let mut prefix = Sha256::new();
    prefix.update(ch.nonce.as_bytes());
    prefix.update(b":");
    let mut buf = itoa_buf();
    let end = max_tries.map(|m| start.saturating_add(m)).unwrap_or(u64::MAX);
    let mut n = start;
    while n < end {
        let mut h = prefix;
        h.update(write_u64(&mut buf, n));
        if leading_zero_bits(&h.finalize()) >= ch.difficulty {
            return Some(n);
        }
        n += 1;
    }
    None
}

fn itoa_buf() -> [u8; 20] {
    [0u8; 20]
}

fn write_u64(buf: &mut [u8; 20], mut n: u64) -> &[u8] {
    let mut i = 20;
    loop {
        i -= 1;
        buf[i] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 {
            break;
        }
    }
    &buf[i..]
}

impl Gate {
    /// Gate keyed by the shared secret.
    pub fn new(secret: &[u8]) -> Gate {
        Gate { mac: HmacSha256::new(secret) }
    }

    fn mac_hex(&self, message: &str) -> String {
        to_hex(&self.mac.mac(message.as_bytes()))
    }

    /// Mint an X-Gate-Token for time `now`.
    pub fn mint_token(&self, now: i64) -> String {
        format!("{}.{}", now, self.mac_hex(&format!("{TOKEN_CONTEXT}{now}")))
    }

    /// Constant-time token check inside +/- `window` seconds.
    pub fn verify_token(&self, token: &str, now: i64, window: i64) -> bool {
        if token.is_empty() || token.len() > 128 {
            return false;
        }
        let Some((ts_text, mac_hex)) = token.split_once('.') else { return false };
        if ts_text.is_empty() || ts_text.len() > 12 || !ts_text.bytes().all(|c| c.is_ascii_digit()) {
            return false;
        }
        if !is_hex(mac_hex, 64) {
            return false;
        }
        let ts: i64 = match ts_text.parse() {
            Ok(v) => v,
            Err(_) => return false,
        };
        let expected = self.mac.mac(format!("{TOKEN_CONTEXT}{ts_text}").as_bytes());
        let given = from_hex(mac_hex).unwrap_or_default();
        let mac_ok = constant_time_eq(&expected, &given);
        mac_ok && (now - ts).abs() <= window
    }

    fn challenge_sig(&self, nonce: &str, expires: i64, difficulty: u32) -> [u8; 32] {
        self.mac.mac(format!("{CHALLENGE_CONTEXT}{nonce}:{expires}:{difficulty}").as_bytes())
    }

    /// Create a signed challenge (random nonce unless one is given).
    pub fn mint_challenge(&self, difficulty: u32, ttl: i64, now: i64, nonce: Option<String>) -> Result<Challenge, String> {
        if !(MIN_DIFFICULTY..=MAX_DIFFICULTY).contains(&difficulty) {
            return Err(format!("difficulty must be {MIN_DIFFICULTY}..{MAX_DIFFICULTY}"));
        }
        let nonce = nonce.unwrap_or_else(|| to_hex(&random_bytes(NONCE_BYTES)));
        let expires = now + ttl;
        let sig = to_hex(&self.challenge_sig(&nonce, expires, difficulty));
        Ok(Challenge { nonce, expires, difficulty, sig })
    }

    /// Check shape, signature, expiry, minimum difficulty and work, in that order.
    pub fn verify_solution(&self, ch: &Challenge, solution: u64, now: i64, min_difficulty: u32) -> Verify {
        let nonce_ok = ch.nonce.len() == NONCE_BYTES * 2 && ch.nonce.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'));
        if !nonce_ok || !(MIN_DIFFICULTY..=MAX_DIFFICULTY).contains(&ch.difficulty) || !is_hex(&ch.sig, 64) {
            return Verify::Malformed;
        }
        let expected = self.challenge_sig(&ch.nonce, ch.expires, ch.difficulty);
        if !constant_time_eq(&expected, &from_hex(&ch.sig).unwrap_or_default()) {
            return Verify::BadSignature;
        }
        if now > ch.expires {
            return Verify::Expired;
        }
        if ch.difficulty < min_difficulty {
            return Verify::TooEasy;
        }
        if leading_zero_bits(&pow_digest(&ch.nonce, solution)) < ch.difficulty {
            return Verify::InsufficientWork;
        }
        Verify::Ok
    }
}

/// Bounded set of spent nonces: one solved challenge buys one request.
pub struct ReplayCache {
    capacity: usize,
    order: VecDeque<(String, i64)>,
    spent: HashMap<String, i64>,
}

impl ReplayCache {
    /// Empty cache holding at most `capacity` nonces.
    pub fn new(capacity: usize) -> Self {
        ReplayCache { capacity, order: VecDeque::new(), spent: HashMap::new() }
    }

    /// Mark a nonce used; false if it was already spent.
    pub fn spend(&mut self, nonce: &str, expires: i64, now: i64) -> bool {
        while let Some((oldest, exp)) = self.order.front() {
            if *exp >= now && self.order.len() < self.capacity {
                break;
            }
            self.spent.remove(oldest);
            self.order.pop_front();
        }
        if self.spent.contains_key(nonce) {
            return false;
        }
        self.spent.insert(nonce.to_string(), expires);
        self.order.push_back((nonce.to_string(), expires));
        true
    }

    /// Number of nonces held.
    pub fn len(&self) -> usize {
        self.spent.len()
    }

    /// True when no nonce is held.
    pub fn is_empty(&self) -> bool {
        self.spent.is_empty()
    }
}

/// Per-client difficulty: base bits plus one per recent failure, capped, decaying, bounded.
pub struct AdaptiveDifficulty {
    /// Difficulty with no recent failures.
    pub base: u32,
    /// Cap on the adaptive difficulty.
    pub maximum: u32,
    /// Failures older than this are forgotten.
    pub decay_seconds: f64,
    /// Failures that send a client to the tarpit.
    pub tarpit_after: u32,
    capacity: usize,
    table: HashMap<String, (u32, f64, u64)>,
    tick: u64,
}

impl AdaptiveDifficulty {
    /// Validated table; errors unless 1 <= base <= maximum <= 32.
    pub fn new(base: u32, maximum: u32, decay_seconds: f64, tarpit_after: u32, capacity: usize) -> Result<Self, String> {
        if !(MIN_DIFFICULTY <= base && base <= maximum && maximum <= MAX_DIFFICULTY) {
            return Err("need 1 <= base <= maximum <= 32".into());
        }
        Ok(AdaptiveDifficulty { base, maximum, decay_seconds, tarpit_after, capacity, table: HashMap::new(), tick: 0 })
    }

    fn failures(&mut self, client: &str, now: f64) -> u32 {
        match self.table.get(client) {
            None => 0,
            Some(&(f, last, _)) if now - last <= self.decay_seconds => f,
            Some(_) => {
                self.table.remove(client);
                0
            }
        }
    }

    /// Difficulty for this client's next challenge.
    pub fn difficulty_for(&mut self, client: &str, now: f64) -> u32 {
        (self.base + self.failures(client, now)).min(self.maximum)
    }

    /// Count one failure; returns the client's recent failures.
    pub fn record_failure(&mut self, client: &str, now: f64) -> u32 {
        let f = self.failures(client, now) + 1;
        self.tick += 1;
        self.table.insert(client.to_string(), (f, now, self.tick));
        if self.table.len() > self.capacity {
            // Drop the least recently updated client (O(n), only when the table is full).
            if let Some(oldest) = self.table.iter().min_by_key(|(_, v)| v.2).map(|(k, _)| k.clone()) {
                self.table.remove(&oldest);
            }
        }
        f
    }

    /// True once the client reached the tarpit threshold.
    pub fn should_tarpit(&mut self, client: &str, now: f64) -> bool {
        self.failures(client, now) >= self.tarpit_after
    }

    /// Clients tracked.
    pub fn len(&self) -> usize {
        self.table.len()
    }

    /// True when no client is tracked.
    pub fn is_empty(&self) -> bool {
        self.table.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: [u8; 32] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
    ];
    const NOW: i64 = 1_800_000_000;

    #[test]
    fn token_valid_window_and_tamper() {
        let g = Gate::new(&SECRET);
        let t = g.mint_token(NOW);
        assert!(g.verify_token(&t, NOW, 300));
        assert!(g.verify_token(&t, NOW + 300, 300));
        assert!(!g.verify_token(&t, NOW + 301, 300));
        assert!(!g.verify_token(&t, NOW - 301, 300));
        let mut bad = t.clone();
        let last = bad.pop().unwrap();
        bad.push(if last == '0' { '1' } else { '0' });
        assert!(!g.verify_token(&bad, NOW, 300));
        assert!(!Gate::new(b"another-secret-of-32-bytes-long!").verify_token(&t, NOW, 300));
        for junk in ["", "abc", "1.", ".ab", "12a.00", &format!("{NOW}.{}", "g".repeat(64)), &"9".repeat(200)] {
            assert!(!g.verify_token(junk, NOW, 300), "{junk}");
        }
    }

    #[test]
    fn pow_round_trip_and_minimality() {
        let g = Gate::new(&SECRET);
        let ch = g.mint_challenge(12, 60, NOW, None).unwrap();
        let s = solve(&ch, 0, None).unwrap();
        assert_eq!(g.verify_solution(&ch, s, NOW, 1), Verify::Ok);
        for smaller in s.saturating_sub(50)..s {
            assert_eq!(g.verify_solution(&ch, smaller, NOW, 1), Verify::InsufficientWork);
        }
        assert_eq!(Challenge::from_header(&ch.to_header()).unwrap(), ch);
    }

    #[test]
    fn pow_rejections() {
        let g = Gate::new(&SECRET);
        let ch = g.mint_challenge(10, 60, NOW, None).unwrap();
        let s = solve(&ch, 0, None).unwrap();
        assert_eq!(g.verify_solution(&ch, s, NOW + 61, 1), Verify::Expired);
        let lowered = Challenge { difficulty: 4, ..ch.clone() };
        assert_eq!(g.verify_solution(&lowered, s, NOW, 1), Verify::BadSignature);
        let extended = Challenge { expires: ch.expires + 999, ..ch.clone() };
        assert_eq!(g.verify_solution(&extended, s, NOW, 1), Verify::BadSignature);
        assert_eq!(g.verify_solution(&ch, s, NOW, 12), Verify::TooEasy);
        let bad_nonce = Challenge { nonce: "ZZ".repeat(16), ..ch.clone() };
        assert_eq!(g.verify_solution(&bad_nonce, s, NOW, 1), Verify::Malformed);
        assert!(g.mint_challenge(33, 60, NOW, None).is_err());
        assert!(Challenge::from_header("a.b.c").is_none());
        assert_eq!(solve(&g.mint_challenge(32, 60, NOW, None).unwrap(), 0, Some(1000)), None);
    }

    #[test]
    fn leading_zeros() {
        assert_eq!(leading_zero_bits(&[0, 0, 0xff]), 16);
        assert_eq!(leading_zero_bits(&[0, 0x0f]), 12);
        assert_eq!(leading_zero_bits(&[0x80]), 0);
        assert_eq!(leading_zero_bits(&[0x01]), 7);
    }

    #[test]
    fn replay_cache_bounded() {
        let mut c = ReplayCache::new(3);
        assert!(c.spend("a", NOW + 10, NOW));
        assert!(!c.spend("a", NOW + 10, NOW));
        for n in ["b", "c", "d"] {
            assert!(c.spend(n, NOW + 10, NOW));
        }
        assert!(c.len() <= 3);
        assert!(c.spend("e", NOW + 100, NOW + 50));
        assert_eq!(c.len(), 1);
    }

    #[test]
    fn adaptive_difficulty() {
        let mut t = AdaptiveDifficulty::new(12, 15, 100.0, 5, 2).unwrap();
        assert_eq!(t.difficulty_for("c", 0.0), 12);
        for _ in 0..5 {
            t.record_failure("c", 1.0);
        }
        assert_eq!(t.difficulty_for("c", 2.0), 15);
        assert!(t.should_tarpit("c", 2.0));
        assert_eq!(t.difficulty_for("c", 200.0), 12);
        for n in ["x", "y", "z"] {
            t.record_failure(n, 300.0);
        }
        assert_eq!(t.len(), 2);
        assert!(AdaptiveDifficulty::new(20, 10, 1.0, 1, 1).is_err());
    }
}
