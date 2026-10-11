//! Receipt-Verifiable AI (RV-AI 1.0) — reference checker.
//!
//! Reuses the `pl` crate's `lucidota-receipt/1` envelope verify path for
//! transport integrity, then applies the RV-AI evidence bar from
//! STANDARD.md: model identity, input/output hashes, deterministic verify
//! steps, falsification record, and conformance levels RV1–RV3.
//!
//! No crypto is implemented here: envelope verify + SHA-256 live in `pl`.
//! This crate adds schema checks only.

pub mod checker;

pub use checker::{check_bundle, Verdict, CheckReport};
