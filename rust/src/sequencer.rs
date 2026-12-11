// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! Tarpit pacing profiles (same grammar and deterministic output as python/sequencer.py).
//!
//!   fixed:<ms> | random:<min>-<max> | stutter[:bn,bms,pause,tn,tms][~pct] | custom:<ms>,..[~pct]

use crate::crypto::random_below;

/// Longest single delay.
pub const MAX_DELAY_MS: u64 = 60_000;
/// Largest jitter percentage.
pub const MAX_JITTER_PCT: u64 = 90;
/// Most steps in a custom pattern.
pub const MAX_CUSTOM_STEPS: usize = 256;
/// Minimum total wait per period, so filler never streams at full speed.
pub const MIN_PERIOD_MS: u64 = 10;
/// Default stutter: 5 x 40 ms burst, 4 s pause, 8 x 900 ms trickle.
pub const STUTTER_DEFAULT: [u64; 5] = [5, 40, 4000, 8, 900];
/// Profile spec used by the server when none is configured (same default as the Python build).
pub const DEFAULT_PROFILE: &str = "stutter";

/// Pacing pattern kind and its parameters.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Constant interval in ms.
    Fixed(u64),
    /// CSPRNG-uniform delay in [min, max] ms.
    Random(u64, u64),
    /// burst_n, burst_ms, pause_ms, trickle_n, trickle_ms.
    Stutter([u64; 5]),
    /// User-directed delays in ms, looped.
    Custom(Vec<u64>),
}

/// A validated pacing profile.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Profile {
    /// The pattern.
    pub kind: Kind,
    /// +/- percent applied to each delay with the CSPRNG (0 = exact).
    pub jitter_pct: u64,
}

/// Move a delay by up to +/- pct percent, chosen with the CSPRNG.
pub fn jitter(delay: u64, pct: u64) -> u64 {
    if pct == 0 || delay == 0 {
        return delay;
    }
    let span = delay * pct / 100;
    (delay - span) + random_below(2 * span + 1)
}

fn check_ms(v: u64) -> Result<u64, String> {
    if v > MAX_DELAY_MS {
        return Err(format!("delay {} ms is outside 0..{}", v, MAX_DELAY_MS));
    }
    Ok(v)
}

fn ints(text: &str) -> Result<Vec<u64>, String> {
    text.split(',')
        .filter(|p| !p.trim().is_empty())
        .map(|p| p.trim().parse::<u64>().map_err(|_| format!("expected comma-separated integers, got {:?}", text)))
        .collect()
}

fn stutter_period(&[bn, bms, pause, tn, tms]: &[u64; 5]) -> Result<u64, String> {
    for ms in [bms, pause, tms] {
        check_ms(ms)?;
    }
    if bn > 1000 || tn > 1000 {
        return Err("stutter counts must be 0..1000".into());
    }
    Ok(bn * bms + pause + tn * tms)
}

fn custom_period(delays: &[u64]) -> Result<u64, String> {
    if delays.is_empty() || delays.len() > MAX_CUSTOM_STEPS {
        return Err(format!("custom needs 1..{} delays", MAX_CUSTOM_STEPS));
    }
    for ms in delays {
        check_ms(*ms)?;
    }
    Ok(delays.iter().sum())
}

fn split_jitter(spec: &str) -> Result<(&str, u64), String> {
    match spec.split_once('~') {
        None => Ok((spec, 0)),
        Some((body, j)) if !j.is_empty() && j.bytes().all(|c| c.is_ascii_digit()) => {
            Ok((body, j.parse::<u64>().map_err(|e| e.to_string())?))
        }
        Some(_) => Err("jitter must be an integer percent, e.g. custom:50,1200~20".into()),
    }
}

fn parse_fixed(args: Option<&str>, jitter_pct: u64) -> Result<Profile, String> {
    if jitter_pct != 0 {
        return Err("fixed takes no jitter; use random or custom~N".into());
    }
    match ints(args.unwrap_or("1000"))?.as_slice() {
        [ms] => Ok(Profile { kind: Kind::Fixed(*ms), jitter_pct }),
        _ => Err("fixed:<ms>".into()),
    }
}

fn parse_random(args: Option<&str>, jitter_pct: u64) -> Result<Profile, String> {
    const USAGE: &str = "random:<min_ms>-<max_ms>";
    if jitter_pct != 0 {
        return Err("random is already random; jitter is not allowed".into());
    }
    let (lo, hi) = args.unwrap_or("200-3000").split_once('-').ok_or(USAGE)?;
    let num = |s: &str| s.trim().parse::<u64>().map_err(|_| USAGE.to_string());
    Ok(Profile { kind: Kind::Random(num(lo)?, num(hi)?), jitter_pct })
}

fn parse_stutter(args: Option<&str>, jitter_pct: u64) -> Result<Profile, String> {
    let values = match args {
        Some(a) => ints(a)?,
        None => STUTTER_DEFAULT.to_vec(),
    };
    let arr: [u64; 5] = values
        .try_into()
        .map_err(|_| "stutter:<burst_n>,<burst_ms>,<pause_ms>,<trickle_n>,<trickle_ms>".to_string())?;
    Ok(Profile { kind: Kind::Stutter(arr), jitter_pct })
}

impl Profile {
    /// One period of the un-jittered pattern; None for random.
    pub fn cycle(&self) -> Option<Vec<u64>> {
        match &self.kind {
            Kind::Fixed(ms) => Some(vec![*ms]),
            Kind::Random(..) => None,
            Kind::Stutter([bn, bms, pause, tn, tms]) => {
                let mut v = vec![*bms; *bn as usize];
                v.push(*pause);
                v.extend(std::iter::repeat(*tms).take(*tn as usize));
                Some(v)
            }
            Kind::Custom(d) => Some(d.clone()),
        }
    }

    /// Shortest wait in one period, after checking each value's range.
    fn period_ms(&self) -> Result<u64, String> {
        match &self.kind {
            Kind::Fixed(ms) => check_ms(*ms),
            Kind::Random(lo, hi) => {
                check_ms(*lo)?;
                check_ms(*hi)?;
                if lo > hi {
                    return Err("random: min must be <= max".into());
                }
                Ok(*hi)
            }
            Kind::Stutter(params) => stutter_period(params),
            Kind::Custom(d) => custom_period(d),
        }
    }

    fn validate(self) -> Result<Profile, String> {
        if self.jitter_pct > MAX_JITTER_PCT {
            return Err(format!("jitter must be 0..{} percent", MAX_JITTER_PCT));
        }
        if self.period_ms()? < MIN_PERIOD_MS {
            return Err(format!("pattern must wait at least {} ms per period", MIN_PERIOD_MS));
        }
        Ok(self)
    }

    /// Parse a pacing spec such as `stutter`, `random:200-3000` or `custom:50,1200~20`.
    pub fn parse(spec: &str) -> Result<Profile, String> {
        let (body, jitter_pct) = split_jitter(spec.trim())?;
        let (kind, args) = match body.split_once(':') {
            Some((k, a)) if a.trim().is_empty() => return Err(format!("{}: values are missing after ':'", k)),
            Some((k, a)) => (k.trim().to_ascii_lowercase(), Some(a)),
            None => (body.trim().to_ascii_lowercase(), None),
        };
        let profile = match kind.as_str() {
            "fixed" => parse_fixed(args, jitter_pct)?,
            "random" => parse_random(args, jitter_pct)?,
            "stutter" => parse_stutter(args, jitter_pct)?,
            "custom" => Profile { kind: Kind::Custom(ints(args.unwrap_or(""))?), jitter_pct },
            other => return Err(format!("unknown profile {:?}; use fixed, random, stutter or custom", other)),
        };
        profile.validate()
    }

    /// Canonical spec; parse(describe()) gives the same profile.
    pub fn describe(&self) -> String {
        let join = |v: &[u64]| v.iter().map(|x| x.to_string()).collect::<Vec<_>>().join(",");
        let base = match &self.kind {
            Kind::Fixed(ms) => format!("fixed:{}", ms),
            Kind::Random(a, b) => format!("random:{}-{}", a, b),
            Kind::Stutter(p) => format!("stutter:{}", join(p)),
            Kind::Custom(d) => format!("custom:{}", join(d)),
        };
        if self.jitter_pct > 0 {
            format!("{}~{}", base, self.jitter_pct)
        } else {
            base
        }
    }

    /// Endless iterator of delays in milliseconds.
    /// Endless iterator of delays in milliseconds.
    pub fn delays(&self) -> Delays {
        Delays { profile: self.clone(), cycle: self.cycle().unwrap_or_default(), pos: 0 }
    }
}

/// Iterator returned by [`Profile::delays`].
pub struct Delays {
    profile: Profile,
    cycle: Vec<u64>,
    pos: usize,
}

impl Iterator for Delays {
    type Item = u64;
    fn next(&mut self) -> Option<u64> {
        if let Kind::Random(lo, hi) = self.profile.kind {
            return Some(lo + random_below(hi - lo + 1));
        }
        let ms = self.cycle[self.pos % self.cycle.len()];
        self.pos = (self.pos + 1) % self.cycle.len();
        Some(jitter(ms, self.profile.jitter_pct))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn first(spec: &str, n: usize) -> Vec<u64> {
        Profile::parse(spec).unwrap().delays().take(n).collect()
    }

    #[test]
    fn fixed_stutter_custom() {
        assert_eq!(first("fixed:250", 3), vec![250, 250, 250]);
        assert_eq!(first("stutter:3,40,4000,2,900", 12), vec![40, 40, 40, 4000, 900, 900, 40, 40, 40, 4000, 900, 900]);
        assert_eq!(first("custom:50,50,1200,100,3000", 7), vec![50, 50, 1200, 100, 3000, 50, 50]);
        assert_eq!(Profile::parse(DEFAULT_PROFILE).unwrap().kind, Kind::Stutter(STUTTER_DEFAULT));
    }

    #[test]
    fn random_and_jitter_bounds() {
        let r = first("random:100-200", 400);
        assert!(r.iter().all(|v| (100..=200).contains(v)));
        let distinct: std::collections::HashSet<_> = r.iter().collect();
        assert!(distinct.len() > 20);
        let j = first("custom:1000,2000~20", 200);
        assert!(j.iter().step_by(2).all(|v| (800..=1200).contains(v)));
        assert!(j.iter().skip(1).step_by(2).all(|v| (1600..=2400).contains(v)));
    }

    #[test]
    fn bad_specs() {
        for bad in ["nope", "fixed:", "random:5", "random:300-100", "stutter:1,2", "custom:", "custom:0,0",
                    "custom:1,x", "fixed:100~10", "custom:10~95", "fixed:70000", "fixed:-1"] {
            assert!(Profile::parse(bad).is_err(), "{}", bad);
        }
    }

    #[test]
    fn describe_round_trip() {
        for spec in ["fixed:250", "random:10-20", "stutter:5,40,4000,8,900", "custom:5,6,7~10"] {
            assert_eq!(Profile::parse(spec).unwrap().describe(), spec);
        }
    }
}
