# receipt-standard — RV-AI 1.0

**Receipt-Verifiable AI**: the anti-tokenmaxxing standard. Every AI-produced
claim ships with a machine-checkable receipt (inputs hash, pinned model
identity + version, deterministic verification steps, falsification record) —
or it is an attestation, and non-conformant by definition.

- `STANDARD.md` — the standard document (conformance levels RV1–RV3,
  named failure reasons, adoption guidance).
- `src/` — Rust reference checker (`rv_ai` lib + `rvcheck` CLI).
- `tests/checker_tests.rs` — acceptance suite.

## Build / test

```sh
export PATH="$HOME/.cargo/bin:$PATH"
cargo test            # lib + acceptance suite
cargo build --release # builds target/release/rvcheck
```

The checker reuses the `pl` crate's `lucidota-receipt/1` verify path
(`../proof-ledger/rs`) — the envelope is never re-implemented, and no new
crypto is introduced (SHA-256/HMAC-SHA256 live in `pl`'s audited `sha2` use).

## Check a bundle

```sh
rvcheck check bundle.json --key-hex <64 hex authority key>
```

Exit 0 = `CONFORMANT` (level printed); exit 1 = `NON_CONFORMANT` with named
reasons as JSON. Accepts the `{"bundle":"rv-ai/1","envelopes":[...]}` object,
a bare JSON array of envelopes, or JSONL.

## Design notes

- Fail-closed: any unverifiable bundle is `NON_CONFORMANT`, never "unknown".
- The envelope's ternary status vocabulary is orthogonal to RV-AI levels —
  a falsified claim can still be a conformant RV3 receipt (honest defeat
  beats unattested victory).
- Test fixtures seal with the public test key `0x5a*32`; the real authority
  key is never read by tests.
