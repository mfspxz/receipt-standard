//! Acceptance tests for the RV-AI 1.0 reference checker.
//!
//! Fixtures are sealed in-process with `pl::envelope::wrap_with` using the
//! PUBLIC test key 0x5a*32 (never the authority key). Required outcomes:
//!   - valid bundle passes (CONFORMANT)
//!   - attestation-only bundle fails with ATTESTATION_ONLY
//!   - tampered bundle fails (PAYLOAD_TAMPER / seal mismatch)
//! Negative controls: forged sig, chain break, alias model version.

use pl::envelope;
use rv_ai::checker::{check_bundle, reason, Verdict};
use serde_json::{json, Map, Value};

/// PUBLIC test key. Not a secret; fixtures only.
const TEST_KEY: [u8; 32] = [0x5a; 32];
const WRONG_KEY: [u8; 32] = [0x5b; 32];

fn hash() -> &'static str {
    "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}

fn step(id: &str, pinned: bool) -> Value {
    let mut s = json!({ "id": id, "describe": format!("rerun {}", id) });
    if pinned {
        s["tool_pin"] = json!("rerun-tool 2.1.0");
    }
    s
}

fn rv_payload(
    level: &str,
    model_version: &str,
    pinned_steps: bool,
    falsification: Option<Value>,
    attestation: Option<&str>,
) -> Map<String, Value> {
    let mut rv = json!({
        "standard": "rv-ai/1",
        "level": level,
        "claim": "model M produced output O from inputs I",
        "model": { "name": "test-model", "version": model_version },
        "inputs_hash": hash(),
        "outputs_hash": hash(),
    });
    if let Some(a) = attestation {
        rv["attestation"] = json!(a);
    } else {
        rv["verify_steps"] = json!([step("s1", pinned_steps), step("s2", pinned_steps)]);
    }
    rv["falsification"] = falsification.unwrap_or(Value::Null);
    let mut payload = Map::new();
    payload.insert("rv".into(), rv);
    payload
}

fn fals_ok() -> Option<Value> {
    Some(json!({
        "attempts": [ { "what": "replay with perturbed inputs", "result": "failed-to-falsify" } ],
        "verdict": "unfalsified"
    }))
}

fn seal(key: &[u8], payload: Map<String, Value>, prev: &str) -> Map<String, Value> {
    envelope::wrap_with(
        key,
        "test-actor",
        "test-claim-1",
        "established",
        payload,
        prev,
        "2026-10-10T00:00:00Z",
    )
    .expect("wrap_with failed in fixture")
}

fn bundle(envs: Vec<Map<String, Value>>) -> Value {
    json!({
        "bundle": "rv-ai/1",
        "envelopes": envs.into_iter().map(Value::Object).collect::<Vec<_>>()
    })
}

fn prev_of(e: &Map<String, Value>) -> String {
    e.get("seal").and_then(|v| v.as_str()).unwrap().to_string()
}

fn reasons_of(v: &Verdict) -> Vec<String> {
    match v {
        Verdict::NonConformant(rs) => rs.clone(),
        Verdict::Conformant(_) => panic!("expected NON_CONFORMANT"),
    }
}

#[test]
fn valid_rv3_bundle_passes() {
    let e1 = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    let p = prev_of(&e1);
    let e2 = seal(&TEST_KEY, rv_payload("RV3", "2026-10-01", true, fals_ok(), None), &p);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e1, e2]));
    assert_eq!(rep.verdict, Verdict::Conformant(rv_ai::checker::Level::Rv3), "{:?}", rep.details);
    assert_eq!(rep.envelopes, 2);
}

#[test]
fn valid_rv1_minimal_passes() {
    // RV1: steps unpinned, falsification null — still conformant at RV1.
    let e = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    assert_eq!(rep.verdict, Verdict::Conformant(rv_ai::checker::Level::Rv1), "{:?}", rep.details);
}

#[test]
fn attestation_only_fails_with_named_reason() {
    // Vendor statement, no verify_steps, no hashes — the bright line.
    let mut payload = Map::new();
    payload.insert(
        "rv".into(),
        json!({
            "standard": "rv-ai/1",
            "level": "RV1",
            "claim": "our AI did the thing",
            "model": { "name": "big-model", "version": "latest" },
            "attestation": "We certify our AI produced this result. Trust us.",
            "falsification": null,
        }),
    );
    let e = seal(&TEST_KEY, payload, envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::ATTESTATION_ONLY.to_string()), "reasons: {:?}", rs);
}

#[test]
fn tampered_bundle_fails() {
    let e1 = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    let mut e = e1;
    // flip a payload field after sealing. The envelope verifies authenticity
    // FIRST, so payload tamper surfaces as SIG_INVALID (the sig binds the
    // payload) — either way, tampering is caught, never silent.
    if let Some(rv) = e
        .get_mut("payload")
        .and_then(|p| p.as_object_mut())
        .and_then(|p| p.get_mut("rv"))
    {
        rv["claim"] = json!("tampered claim");
    }
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(
        rs.contains(&reason::SIG_INVALID.to_string())
            || rs.contains(&reason::PAYLOAD_TAMPER.to_string()),
        "tampering must be detected, got: {:?}",
        rs
    );
}

#[test]
fn seal_tamper_fails_with_payload_tamper() {
    // Altering the seal alone leaves the sig valid; the seal check catches it.
    let mut e = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    e.insert("seal".into(), json!("deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"));
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::PAYLOAD_TAMPER.to_string()), "reasons: {:?}", rs);
}

#[test]
fn forged_sig_fails() {
    let e = seal(&WRONG_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::SIG_INVALID.to_string()), "reasons: {:?}", rs);
}

#[test]
fn chain_break_fails() {
    let e1 = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    // second envelope points at a wrong predecessor
    let e2 = seal(
        &TEST_KEY,
        rv_payload("RV2", "2026-10-01", true, None, None),
        "0000000000000000000000000000000000000000000000000000000000000000",
    );
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e1, e2]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::CHAIN_BREAK.to_string()), "reasons: {:?}", rs);
}

#[test]
fn alias_model_version_fails() {
    let e = seal(&TEST_KEY, rv_payload("RV1", "latest", false, None, None), envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::RV_MODEL_VERSION_UNPINNED.to_string()), "reasons: {:?}", rs);
}

#[test]
fn claimed_rv2_with_unpinned_steps_fails_level() {
    let e = seal(&TEST_KEY, rv_payload("RV2", "2026-10-01", false, None, None), envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::RV_TOOL_PIN_MISSING.to_string()), "reasons: {:?}", rs);
    assert!(rs.contains(&reason::RV_LEVEL_MISMATCH.to_string()), "reasons: {:?}", rs);
}

#[test]
fn claimed_rv3_without_falsification_fails() {
    let e = seal(&TEST_KEY, rv_payload("RV3", "2026-10-01", true, None, None), envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::RV_FALSIFICATION_MISSING.to_string()), "reasons: {:?}", rs);
}

#[test]
fn empty_claim_is_not_conformant() {
    // Regression (REP-21): an empty claim used to be a detail, not a
    // reason, so an otherwise-complete RV3 bundle passed with claim:"".
    // Falsification attempts against an empty claim are evidence about
    // nothing — RV_CLAIM_MISSING is an RV1 blocker.
    let mut payload = rv_payload("RV3", "2026-10-01", true, fals_ok(), None);
    payload.get_mut("rv").unwrap()["claim"] = json!("");
    let e = seal(&TEST_KEY, payload, envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::RV_CLAIM_MISSING.to_string()), "reasons: {:?}", rs);
    assert_ne!(rep.verdict, Verdict::Conformant(rv_ai::checker::Level::Rv3));
}

#[test]
fn missing_claim_is_not_conformant() {
    let mut payload = rv_payload("RV3", "2026-10-01", true, fals_ok(), None);
    payload.get_mut("rv").unwrap().as_object_mut().unwrap().remove("claim");
    let e = seal(&TEST_KEY, payload, envelope::GENESIS);
    let rep = check_bundle(&TEST_KEY, &bundle(vec![e]));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::RV_CLAIM_MISSING.to_string()), "reasons: {:?}", rs);
}

#[test]
fn empty_bundle_fails() {
    let rep = check_bundle(&TEST_KEY, &json!({"bundle": "rv-ai/1", "envelopes": []}));
    let rs = reasons_of(&rep.verdict);
    assert!(rs.contains(&reason::ENVELOPE_INVALID.to_string()), "reasons: {:?}", rs);
}

#[test]
fn jsonl_shape_accepted() {
    // bare array of envelopes (no wrapper object) must also check
    let e = seal(&TEST_KEY, rv_payload("RV1", "2026-10-01", false, None, None), envelope::GENESIS);
    let doc = Value::Array(vec![Value::Object(e)]);
    let rep = check_bundle(&TEST_KEY, &doc);
    assert_eq!(rep.verdict, Verdict::Conformant(rv_ai::checker::Level::Rv1), "{:?}", rep.details);
}
