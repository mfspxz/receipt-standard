//! Mint demo RV-AI bundles with the PUBLIC test key (0x5a*32).
//! Usage: cargo run --example mint <valid-rv2|attestation|tampered> > bundle.json

use pl::envelope;
use serde_json::{json, Map, Value};

const TEST_KEY: [u8; 32] = [0x5a; 32];
const HASH: &str = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

fn seal(payload: Map<String, Value>, prev: &str) -> Map<String, Value> {
    envelope::wrap_with(&TEST_KEY, "mint", "demo-claim", "established", payload, prev, "2026-10-10T00:00:00Z").unwrap()
}

fn main() {
    let kind = std::env::args().nth(1).unwrap_or_else(|| "valid-rv2".into());
    let mut e = seal({
        let mut p = Map::new();
        p.insert("rv".into(), match kind.as_str() {
            "attestation" => json!({
                "standard": "rv-ai/1", "level": "RV1",
                "claim": "our AI did the thing",
                "model": { "name": "big-model", "version": "latest" },
                "attestation": "We certify our AI produced this result.",
                "falsification": null,
            }),
            _ => json!({
                "standard": "rv-ai/1", "level": "RV2",
                "claim": "model test-model/2026-10-01 produced output O from inputs I",
                "model": { "name": "test-model", "version": "2026-10-01" },
                "inputs_hash": HASH, "outputs_hash": HASH,
                "verify_steps": [
                    { "id": "s1", "describe": "recompute inputs hash", "tool_pin": "sha256sum coreutils-9.5" },
                    { "id": "s2", "describe": "rerun deterministic check", "tool_pin": "rvcheck 0.1.0" }
                ],
                "falsification": null,
            }),
        });
        p
    }, envelope::GENESIS);
    if kind == "tampered" {
        if let Some(rv) = e.get_mut("payload").and_then(|p| p.as_object_mut()).and_then(|p| p.get_mut("rv")) {
            rv["claim"] = json!("tampered after seal");
        }
    }
    let doc = json!({ "bundle": "rv-ai/1", "envelopes": [Value::Object(e)] });
    println!("{}", serde_json::to_string_pretty(&doc).unwrap());
}
