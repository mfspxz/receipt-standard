//! RV-AI 1.0 conformance checker.
//!
//! Input: a bundle = JSON object `{"bundle":"rv-ai/1","envelopes":[...]}`
//! (also accepts a bare JSON array of envelopes, or JSONL, for streaming
//! ingestion). Each envelope is `lucidota-receipt/1` and its `payload`
//! must contain an `rv` object per STANDARD.md §3.2.
//!
//! Output: [`CheckReport`] with verdict CONFORMANT (plus satisfied level)
//! or NON_CONFORMANT with named reasons. Fail-closed: any doubt is a named
//! reason, never an "unknown".

use pl::envelope;
use serde_json::{Map, Value};

/// Named failure reasons (STANDARD.md §6). Additive — keep stable.
pub mod reason {
    pub const ENVELOPE_INVALID: &str = "ENVELOPE_INVALID";
    pub const SIG_INVALID: &str = "SIG_INVALID";
    pub const PAYLOAD_TAMPER: &str = "PAYLOAD_TAMPER";
    pub const CHAIN_BREAK: &str = "CHAIN_BREAK";
    pub const ATTESTATION_ONLY: &str = "ATTESTATION_ONLY";
    pub const RV_MODEL_IDENTITY_MISSING: &str = "RV_MODEL_IDENTITY_MISSING";
    pub const RV_MODEL_VERSION_UNPINNED: &str = "RV_MODEL_VERSION_UNPINNED";
    pub const RV_INPUTS_MISSING: &str = "RV_INPUTS_MISSING";
    pub const RV_OUTPUTS_MISSING: &str = "RV_OUTPUTS_MISSING";
    pub const RV_VERIFY_STEPS_MISSING: &str = "RV_VERIFY_STEPS_MISSING";
    pub const RV_TOOL_PIN_MISSING: &str = "RV_TOOL_PIN_MISSING";
    pub const RV_FALSIFICATION_MISSING: &str = "RV_FALSIFICATION_MISSING";
    pub const RV_CLAIM_MISSING: &str = "RV_CLAIM_MISSING";
    pub const RV_LEVEL_MISMATCH: &str = "RV_LEVEL_MISMATCH";
}

/// Conformance levels RV1 < RV2 < RV3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Rv1,
    Rv2,
    Rv3,
}

impl Level {
    fn parse(s: &str) -> Option<Level> {
        match s {
            "RV1" => Some(Level::Rv1),
            "RV2" => Some(Level::Rv2),
            "RV3" => Some(Level::Rv3),
            _ => None,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Level::Rv1 => "RV1",
            Level::Rv2 => "RV2",
            Level::Rv3 => "RV3",
        }
    }
}

/// Verdict for one bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    Conformant(Level),
    NonConformant(Vec<String>),
}

/// Full report: verdict + envelope count + details.
#[derive(Debug, Clone)]
pub struct CheckReport {
    pub verdict: Verdict,
    pub envelopes: usize,
    pub details: Vec<String>,
}

impl CheckReport {
    pub fn to_json(&self) -> Value {
        let (verdict, level) = match &self.verdict {
            Verdict::Conformant(l) => ("CONFORMANT", Some(l.name().to_string())),
            Verdict::NonConformant(_) => ("NON_CONFORMANT", None),
        };
        let reasons: Vec<Value> = match &self.verdict {
            Verdict::Conformant(_) => vec![],
            Verdict::NonConformant(rs) => rs.iter().map(|r| Value::String(r.clone())).collect(),
        };
        serde_json::json!({
            "verdict": verdict,
            "level": level,
            "envelopes": self.envelopes,
            "reasons": reasons,
            "details": self.details,
        })
    }
}

/// Version strings that are aliases, not identities. Case-insensitive.
fn is_alias_version(v: &str) -> bool {
    let l = v.to_lowercase();
    l == "latest" || l == "stable" || l == "preview" || l == "current" || l == "beta"
        || l.contains('*')
        || l.ends_with("-latest")
        || l == "1" || l == "v1" // bare major — not pinned
}

/// `sha256:<64 lowercase hex>`.
fn is_sha256_hex(s: &str) -> bool {
    let h = s.strip_prefix("sha256:").unwrap_or("");
    h.len() == 64 && h.chars().all(|c| c.is_ascii_hexdigit())
}

fn get<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a Value> {
    m.get(k)
}

fn get_str<'a>(m: &'a Map<String, Value>, k: &str) -> Option<&'a str> {
    m.get(k).and_then(|v| v.as_str())
}

/// Check one bundle against RV-AI 1.0 with the given authority key.
pub fn check_bundle(key: &[u8], bundle: &Value) -> CheckReport {
    let mut reasons: Vec<String> = Vec::new();
    let mut details: Vec<String> = Vec::new();

    // --- parse bundle shape ---------------------------------------------
    let envs_val: Option<&Vec<Value>> = if let Some(obj) = bundle.as_object() {
        obj.get("envelopes").and_then(|v| v.as_array())
    } else {
        bundle.as_array()
    };
    let envs_val = match envs_val {
        Some(v) => v,
        None => {
            return CheckReport {
                verdict: Verdict::NonConformant(vec![reason::ENVELOPE_INVALID.into()]),
                envelopes: 0,
                details: vec!["bundle is not an rv-ai/1 envelope bundle".into()],
            };
        }
    };
    if envs_val.is_empty() {
        reasons.push(reason::ENVELOPE_INVALID.into());
        details.push("bundle contains zero envelopes".into());
        return report(reasons, details, 0);
    }

    // --- envelope layer: verify + chain (reuse pl reference impl) -------
    let envs: Vec<Map<String, Value>> = envs_val
        .iter()
        .filter_map(|v| v.as_object().cloned())
        .collect();
    if envs.len() != envs_val.len() {
        reasons.push(reason::ENVELOPE_INVALID.into());
        details.push("some bundle members are not JSON objects".into());
        return report(reasons, details, envs.len());
    }
    for (i, e) in envs.iter().enumerate() {
        if let Err(m) = envelope::verify_with(key, e) {
            let r = if m.contains("sig") { reason::SIG_INVALID }
            else if m.contains("payload_hash") || m.contains("seal") {
                reason::PAYLOAD_TAMPER
            } else { reason::ENVELOPE_INVALID };
            reasons.push(r.into());
            details.push(format!("envelope {}: {}", i, m));
        }
    }
    // chain linkage (even when every envelope verifies alone)
    let mut prev = envelope::GENESIS.to_string();
    for (i, e) in envs.iter().enumerate() {
        let ph = e.get("prev_hash").and_then(|v| v.as_str()).unwrap_or("");
        if ph != prev {
            reasons.push(reason::CHAIN_BREAK.into());
            details.push(format!("envelope {}: chain break", i));
            break;
        }
        prev = e.get("seal").and_then(|v| v.as_str()).unwrap_or("").to_string();
    }

    // --- RV-AI evidence layer --------------------------------------------
    // The HEAD envelope (last) carries the bundle's claim: its stated level
    // must be met. Earlier envelopes are history — they still have to meet
    // the RV1 evidence bar (a chain of defective receipts is no evidence),
    // but level-gating (RV2/RV3) applies to the head claim only.
    let mut claimed: Option<Level> = None;
    let mut rv_missing = 0;
    let last = envs.len().saturating_sub(1);
    for (i, e) in envs.iter().enumerate() {
        let payload = match e.get("payload").and_then(|v| v.as_object()) {
            Some(p) => p,
            None => continue,
        };
        let rv = match payload.get("rv").and_then(|v| v.as_object()) {
            Some(rv) => rv,
            None => {
                rv_missing += 1;
                details.push(format!("envelope {}: payload has no rv object", i));
                continue;
            }
        };
        if let Some(obj) = rv.get("attestation").and_then(|v| v.as_str()) {
            if get(rv, "verify_steps").is_none() {
                details.push(format!(
                    "envelope {}: vendor attestation without machine-checkable evidence: {}",
                    i, obj
                ));
            }
        }
        if i == last {
            claimed = get_str(rv, "level").and_then(Level::parse);
        }
        check_rv_record(i, rv, i == last, &mut reasons, &mut details);
    }
    if rv_missing == envs.len() {
        // Nothing machine-checkable anywhere — the bright line.
        reasons.push(reason::ATTESTATION_ONLY.into());
        details.push("no envelope carries an rv claim record".into());
    }

    // --- level satisfaction ------------------------------------------------
    // The head claim's stated level must be met; the satisfied level is the
    // highest level whose requirements all hold.
    let satisfied = satisfied_level(&reasons);
    if let Some(cl) = claimed {
        match satisfied {
            Some(sat) if sat >= cl => {}
            _ => {
                reasons.push(reason::RV_LEVEL_MISMATCH.into());
                details.push(format!(
                    "claimed level {:?} not satisfied (reasons: {:?})",
                    cl.name(),
                    reasons
                ));
            }
        }
    }

    let verdict = match satisfied {
        Some(l) if !reasons.iter().any(|r| r == reason::RV_LEVEL_MISMATCH) => {
            Verdict::Conformant(l)
        }
        _ => {
            let mut rs = reasons.clone();
            rs.sort();
            rs.dedup();
            Verdict::NonConformant(rs)
        }
    };
    CheckReport {
        verdict,
        envelopes: envs.len(),
        details,
    }
}

fn report(reasons: Vec<String>, details: Vec<String>, n: usize) -> CheckReport {
    let mut rs = reasons;
    rs.sort();
    rs.dedup();
    CheckReport {
        verdict: Verdict::NonConformant(rs),
        envelopes: n,
        details,
    }
}

/// The highest level whose requirements all hold, given the reasons so far.
/// A reason blocks the levels it violates; RV1 needs none of the RV1
/// reasons, RV2 additionally none of the RV2 reasons, etc.
fn satisfied_level(reasons: &[String]) -> Option<Level> {
    let rv1_blockers = [
        reason::RV_CLAIM_MISSING,
        reason::RV_MODEL_IDENTITY_MISSING,
        reason::RV_MODEL_VERSION_UNPINNED,
        reason::RV_INPUTS_MISSING,
        reason::RV_OUTPUTS_MISSING,
        reason::RV_VERIFY_STEPS_MISSING,
        reason::ATTESTATION_ONLY,
    ];
    let rv2_blockers = [reason::RV_TOOL_PIN_MISSING];
    let rv3_blockers = [reason::RV_FALSIFICATION_MISSING];
    let transport_blockers = [
        reason::ENVELOPE_INVALID,
        reason::SIG_INVALID,
        reason::PAYLOAD_TAMPER,
        reason::CHAIN_BREAK,
    ];
    let blocked = |list: &[&str]| list.iter().any(|r| reasons.contains(&r.to_string()));
    if blocked(&transport_blockers) || blocked(&rv1_blockers) {
        return None;
    }
    if blocked(&rv2_blockers) {
        return Some(Level::Rv1);
    }
    if blocked(&rv3_blockers) {
        return Some(Level::Rv2);
    }
    Some(Level::Rv3)
}

/// Check one rv claim record. RV1-bar checks apply to every envelope;
/// RV2/RV3-gating (tool pins, falsification) applies to the head claim only.
fn check_rv_record(
    idx: usize,
    rv: &Map<String, Value>,
    is_head: bool,
    reasons: &mut Vec<String>,
    details: &mut Vec<String>,
) {
    let here = |r: &str| -> String { format!("envelope {}: {}", idx, r) };

    // standard tag
    match get_str(rv, "standard") {
        Some("rv-ai/1") => {}
        other => details.push(here(&format!("unexpected standard tag {:?}", other))),
    }

    // claim present — a required field (STANDARD.md §3.2): an empty claim
    // makes every other check evidence about nothing, so this is a reason
    // (RV1 blocker), not a detail.
    if get_str(rv, "claim").map(|s| s.trim().is_empty()).unwrap_or(true) {
        reasons.push(reason::RV_CLAIM_MISSING.into());
        details.push(here("claim statement missing or empty"));
    }

    // model identity
    let model = rv.get("model").and_then(|v| v.as_object());
    let name_ok = model
        .and_then(|m| m.get("name"))
        .and_then(|v| v.as_str())
        .map(|s| !s.trim().is_empty())
        .unwrap_or(false);
    let version = model.and_then(|m| m.get("version")).and_then(|v| v.as_str());
    if !name_ok || version.map(|s| s.trim().is_empty()).unwrap_or(true) {
        reasons.push(reason::RV_MODEL_IDENTITY_MISSING.into());
        details.push(here("model name/version missing"));
    } else if let Some(v) = version {
        if is_alias_version(v) {
            reasons.push(reason::RV_MODEL_VERSION_UNPINNED.into());
            details.push(here(&format!("model version {:?} is an alias, not a pin", v)));
        }
    }

    // input / output hashes
    if !get_str(rv, "inputs_hash").map(is_sha256_hex).unwrap_or(false) {
        reasons.push(reason::RV_INPUTS_MISSING.into());
        details.push(here("inputs_hash missing or not sha256:<64hex>"));
    }
    if !get_str(rv, "outputs_hash").map(is_sha256_hex).unwrap_or(false) {
        reasons.push(reason::RV_OUTPUTS_MISSING.into());
        details.push(here("outputs_hash missing or not sha256:<64hex>"));
    }

    // verify steps
    let steps = rv.get("verify_steps").and_then(|v| v.as_array());
    let steps_ok = steps.map(|s| !s.is_empty()).unwrap_or(false);
    if !steps_ok {
        reasons.push(reason::RV_VERIFY_STEPS_MISSING.into());
        details.push(here("verify_steps missing or empty — nothing machine-checkable"));
        // bare attestation with steps missing is the bright-line case
        if rv.get("attestation").is_some() {
            reasons.push(reason::ATTESTATION_ONLY.into());
        }
    } else if let Some(ss) = steps {
        let mut unpinned = 0;
        for s in ss {
            let pin = s
                .get("tool_pin")
                .and_then(|v| v.as_str())
                .map(|x| !x.trim().is_empty())
                .unwrap_or(false);
            if !pin {
                unpinned += 1;
            }
            // each step must at least describe itself
            if s.get("describe").and_then(|v| v.as_str()).map(|x| x.trim().is_empty()).unwrap_or(true) {
                details.push(here("a verify step has no description"));
            }
        }
        if unpinned > 0 && is_head {
            reasons.push(reason::RV_TOOL_PIN_MISSING.into());
            details.push(here(&format!(
                "{} verify step(s) lack tool_pin (RV2+ requirement)",
                unpinned
            )));
        } else if unpinned > 0 {
            details.push(here(&format!(
                "{} verify step(s) lack tool_pin (informational: not the head claim)",
                unpinned
            )));
        }
    }

    // falsification
    let fals = rv.get("falsification");
    let fals_ok = match fals {
        Some(Value::Object(m)) => m
            .get("attempts")
            .and_then(|v| v.as_array())
            .map(|a| !a.is_empty())
            .unwrap_or(false),
        _ => false,
    };
    if !fals_ok && is_head {
        reasons.push(reason::RV_FALSIFICATION_MISSING.into());
        details.push(here("falsification record absent (RV3 requirement)"));
    } else if !fals_ok {
        details.push(here("falsification record absent (informational: not the head claim)"));
    }
}
