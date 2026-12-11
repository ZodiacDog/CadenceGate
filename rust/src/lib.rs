// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Michael L. McKnight (ML), ML Innovations Research Lab <ml.innovations.research.lab@gmail.com>
// CadenceGate: https://github.com/ZodiacDog/CadenceGate
//! CadenceGate v1 (Rust, std only). Wire-compatible with the Python
//! implementation in ../python; see ../SPEC.md.
//!
//! Strictly defensive: a keyed fast path, a stateless proof-of-work gate and a
//! bounded slow-drip tarpit that only sends harmless filler.

pub mod crypto;
pub mod gate;
pub mod sequencer;
pub mod server;
