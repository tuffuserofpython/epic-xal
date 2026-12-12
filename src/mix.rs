#![allow(unused_assignments, unused_mut, unused_variables, clippy::all)]
//! SDK mixProbe: a 32-bit checksum over collector JSON bytes.
//!
//! This is not a shuffle. It never reorders records or payload bytes.
//! Generate uses it only for the 4-byte tail (`hash XOR mt19937`).
//! Decrypt does not need it.
//!
//! The 230 KB body in `generated/mix.rs` is Talon's bit-sliced circuit
//! (every bit of every byte packed back into 32 bits). Empty input → `0x034AF9D3`.

include!(concat!(env!("CARGO_MANIFEST_DIR"), "/generated/mix.rs"));
