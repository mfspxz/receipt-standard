//! rvcheck: RV-AI 1.0 reference checker CLI.
//!
//! Usage: rvcheck check <bundle.json|bundle.jsonl> --key-hex <64 hex>
//! Exit 0: CONFORMANT. Exit 1: NON_CONFORMANT (JSON report on stdout).

use clap::{Parser, Subcommand};
use rv_ai::checker::{check_bundle, Verdict};
use std::fs;
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "rvcheck", version, about = "RV-AI 1.0 receipt conformance checker")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check a receipt bundle against RV-AI 1.0
    Check {
        /// Bundle file: JSON object {"bundle":"rv-ai/1","envelopes":[...]},
        /// a bare JSON array of envelopes, or JSONL (one envelope per line)
        bundle: String,
        /// Authority signing key, 64 hex chars (test key in fixtures)
        #[arg(long)]
        key_hex: String,
    },
}

fn decode_key(hex: &str) -> Result<Vec<u8>, String> {
    let hex = hex.trim();
    if hex.len() != 64 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("key_hex must be 64 hex chars (32 bytes)".into());
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).map_err(|e| e.to_string()))
        .collect()
}

fn load_bundle(path: &str) -> Result<serde_json::Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {}", path, e))?;
    let t = text.trim();
    if t.is_empty() {
        return Err("bundle file is empty".into());
    }
    if t.starts_with('{') || t.starts_with('[') {
        return serde_json::from_str(t).map_err(|e| format!("JSON parse: {}", e));
    }
    // JSONL: one envelope per line
    let mut arr = Vec::new();
    for (i, line) in t.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let v: serde_json::Value =
            serde_json::from_str(line).map_err(|e| format!("JSONL line {}: {}", i + 1, e))?;
        arr.push(v);
    }
    Ok(serde_json::Value::Array(arr))
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Check { bundle, key_hex } => {
            let key = match decode_key(&key_hex) {
                Ok(k) => k,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let doc = match load_bundle(&bundle) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("error: {}", e);
                    return ExitCode::from(2);
                }
            };
            let report = check_bundle(&key, &doc);
            println!("{}", serde_json::to_string_pretty(&report.to_json()).unwrap());
            match report.verdict {
                Verdict::Conformant(_) => ExitCode::SUCCESS,
                Verdict::NonConformant(_) => ExitCode::from(1),
            }
        }
    }
}
