# Receipt-Verifiable AI — Standard RV-AI 1.0

**Status:** DRAFT-1.0 (2026-10-10) · maintainer: the proof-ledger project
**Intent:** make *"prove your AI did what you claim"* the industry expectation.

This standard is the anti-tokenmaxxing standard: it does not limit how much
AI you use — it requires that every AI-produced claim ships with
machine-checkable evidence instead of vibes. A system that burns a million
tokens to produce an uncheckable answer fails. A system that burns ten tokens
and ships a verifiable receipt passes.

## 1. Why receipts, not attestation

An **attestation** is a statement: "our AI did X" — signed by the vendor,
checked by nobody, believed on authority. Palantir-style closed attestation
models, SOC-2 letters, and keynote promises are attestations.

A **receipt** is a data structure a stranger can check with deterministic
code, without calling the vendor, trusting the vendor, or being the vendor:
inputs hashed, model pinned, verification steps replayable, failures
recorded. *Don't trust us; check the chain.*

This standard structurally cannot be met by any model that answers
"who verified this?" with "we did, take our word for it." Vendor
attestation is not a lower conformance level — it is non-conformance.

## 2. Definitions

- **Claim:** a falsifiable statement about what an AI system did or
  produced (a result, a decision, a measurement, an artifact).
- **Receipt:** a machine-checkable record bound to a claim: inputs hash,
  model identity, outputs hash, deterministic verification steps, and a
  falsification record. Transported in a `lucidota-receipt/1` envelope
  (see `~/workspace/proof-ledger/RECEIPT-ENVELOPE.md`).
- **Machine-checkable:** checkable by deterministic code run by any third
  party — no human judgment, no vendor cooperation, no proprietary
  service required at check time.
- **Model identity:** the exact model that produced the claim, named and
  versioned so that re-running is possible in principle. `gpt-5` is not an
  identity. `gpt-5-2026-09-30` is. Aliases (`latest`, `turbo`, date-less
  names) are explicitly non-identities.
- **Falsification record:** the record of what was tried against the claim
  and failed — red-team attempts, failed reproductions, disproof attempts.
  A claim with no recorded falsification attempts is a weaker claim; RV3
  requires the record.
- **Valid receipt vs. attestation:** a valid receipt is an RV-AI-conformant
  bundle (this standard). Anything that asserts a claim without
  machine-checkable evidence is an attestation, regardless of signatures,
  certifications, or branding.

## 3. Receipt format

### 3.1 Bundle

An RV-AI bundle is a JSON document:

```json
{
  "bundle": "rv-ai/1",
  "envelopes": [ /* lucidota-receipt/1 envelopes, hash-chained */ ]
}
```

Each envelope's `payload` MUST contain an `rv` object (the claim record).
The bundle is transport-agnostic JSON; the reference checker also accepts
a bare JSON array of envelopes or JSONL (one envelope per line) for
streaming ingestion.

### 3.2 The `rv` object

| field            | type            | required | meaning                                                  |
|------------------|-----------------|----------|----------------------------------------------------------|
| `standard`       | string          | yes      | `"rv-ai/1"`                                              |
| `level`          | string          | yes      | `"RV1"` \| `"RV2"` \| `"RV3"`                             |
| `claim`          | string          | yes      | the falsifiable statement being evidenced                |
| `model.name`     | string          | yes      | exact model name                                          |
| `model.version`  | string          | yes      | pinned version — aliases forbidden                        |
| `inputs_hash`    | string          | yes      | `sha256:<64 hex>` over the canonical claim inputs        |
| `outputs_hash`   | string          | yes      | `sha256:<64 hex>` over the claim outputs                  |
| `verify_steps`   | array of steps  | yes      | ordered, deterministic verification procedure             |
| `falsification`  | object \| null  | yes      | falsification record; `null` means none recorded (RV3: forbidden) |

A **verify step** is `{ "id": "...", "describe": "...", "tool_pin": "..." }`.
`tool_pin` (exact tool + version used for the step) is required at RV2 and
above. Steps must be ordered and deterministic: the same inputs, the same
pinned tools, the same result — or the receipt is lying.

**Hash discipline:** `sha256:<hex>`, lowercase hex, SHA-256 (FIPS 180-4)
over canonical JSON (keys sorted, compact, UTF-8 — the envelope's own
canonical form). No hand-rolled hash constructions.

### 3.3 Falsification record

```json
"falsification": {
  "attempts": [ { "what": "...", "result": "failed-to-falsify | falsified" } ],
  "verdict": "unfalsified | falsified | under-review"
}
```

RV3 requires at least one recorded attempt. A claim that was falsified is
not a failed receipt — it is an *honest* receipt: the receipt's status
vocabulary (`claimed`/`established`/`authorized`) describes the receipt's
own standing, never the guest's success (same principle as the envelope:
outcome lives in the payload).

## 4. Conformance levels

Levels are cumulative. A bundle claiming level RV2 must also satisfy RV1.

**RV1 — EVIDENCE.**
The receipt exists and is machine-checkable: envelope v1 verifies
(integrity + hash chain + authority signature), model identity is pinned
(name + non-alias version), inputs/outputs hashed, at least one
deterministic verification step present. Falsification may be `null`
(unrecorded), stated explicitly.

**RV2 — THIRD-PARTY REPLAY.**
Everything in RV1, plus: every verify step carries a `tool_pin`
(exact tool + version), inputs are pinned (the `inputs_hash` resolves to
an input set the verifier can obtain or recompute), and the receipt chain
links to its predecessor (`prev_hash` chain intact across the bundle).
A verifier with no relationship to the issuer can re-run the procedure.

**RV3 — FALSIFIABLE.**
Everything in RV2, plus: a non-empty falsification record, and the claim
itself must be stated in falsifiable form (what observation would disprove
it). Published disproofs are receipts too.

### What counts at each level (summary)

| requirement                          | RV1 | RV2 | RV3 |
|--------------------------------------|-----|-----|-----|
| envelope v1: verify + chain + sig    | ✓   | ✓   | ✓   |
| model name + pinned version          | ✓   | ✓   | ✓   |
| inputs_hash / outputs_hash (sha256)  | ✓   | ✓   | ✓   |
| ≥1 deterministic verify step         | ✓   | ✓   | ✓   |
| verify-step `tool_pin`s              |     | ✓   | ✓   |
| falsification record present         |     |     | ✓   |
| falsifiable claim statement          |     |     | ✓   |

## 5. Attestation vs. receipt — the bright line

A bundle FAILS conformance (named reason `ATTESTATION_ONLY`) if it:

- asserts a claim with only a vendor statement ("we certify X"),
- or carries verification steps that require the vendor's proprietary
  service to run,
- or identifies the model by alias (`latest`, unversioned names),
- or omits inputs/outputs hashes while claiming a result.

A signed PDF, a SOC-2 letter, a keynote slide, and a "trust us" API flag
are all attestations. They are not RV-AI receipts at any level.

## 6. Verdicts and named failure reasons

The checker emits one verdict per bundle:

- `CONFORMANT` (with the satisfied level: `RV1` / `RV2` / `RV3`)
- `NON_CONFORMANT` with one or more named reasons:

| reason                          | meaning                                              |
|---------------------------------|------------------------------------------------------|
| `ATTESTATION_ONLY`              | claim without machine-checkable evidence             |
| `ENVELOPE_INVALID`              | envelope fails structural verification               |
| `SIG_INVALID`                   | authority signature missing or invalid               |
| `PAYLOAD_TAMPER`                | payload_hash or seal mismatch — content altered      |
| `CHAIN_BREAK`                   | prev_hash linkage broken                             |
| `RV_MODEL_IDENTITY_MISSING`     | model name or version absent                         |
| `RV_MODEL_VERSION_UNPINNED`     | version is an alias (`latest`, wildcard, unversioned)|
| `RV_INPUTS_MISSING`             | inputs_hash absent or malformed                      |
| `RV_OUTPUTS_MISSING`            | outputs_hash absent or malformed                     |
| `RV_VERIFY_STEPS_MISSING`       | no deterministic verification steps                  |
| `RV_TOOL_PIN_MISSING`           | RV2+: verify step without pinned tool version        |
| `RV_FALSIFICATION_MISSING`      | RV3: no falsification record                         |
| `RV_LEVEL_MISMATCH`             | claimed level's requirements not met                 |

Checker failures are fail-closed: an unverifiable bundle is
`NON_CONFORMANT`, never "unknown." Tampering with a receipt and failing
to detect it is the checker's defect, not an excuse. (Implementation note:
the envelope verifies authenticity *before* payload binding, so a payload
tamper typically surfaces as `SIG_INVALID` — the signature binds the
payload — while a seal-only tamper surfaces as `PAYLOAD_TAMPER`.)

## 7. Reference checker

`~/workspace/receipt-standard/` ships the reference implementation
(Rust, `rv-ai` crate): library `rv_ai::checker` plus CLI `rvcheck`.

```
rvcheck check <bundle.json|bundle.jsonl> --key-hex <64 hex>
```

Exit 0: `CONFORMANT`. Exit 1: `NON_CONFORMANT` (reasons printed as JSON).
The checker reuses the `pl` crate's `lucidota-receipt/1` verify path —
the envelope is never re-implemented. Crypto: SHA-256 and HMAC-SHA256 via
the audited `sha2` crate (inside `pl`); the checker adds no crypto of its
own.

## 8. Adoption guidance

- **Producers:** seal every AI-produced claim at generation time; the
  receipt is cheaper than the inference that produced it. Aim RV2;
  publish RV3 for load-bearing claims.
- **Consumers:** require RV1 as a procurement gate, RV2 for anything that
  moves money or people, RV3 for safety-critical claims.
- **Vendors:** meeting RV-AI requires opening the verification path —
  pinned models, replayable steps, published falsifications. A closed
  attestation model structurally cannot reach RV1; that is the point.

## 9. Anti-goals (explicit)

- RV-AI does not certify model *quality*, *fairness*, or *safety* — only
  that the claim about what happened is checkable.
- RV-AI does not require revealing model weights, training data, or
  prompts — only hashes of the inputs that were used.
- RV-AI does not standardize the claim schema — claims stay bespoke;
  only the receipt envelope and evidence bar are fixed.

---
*Derived from lens3-adversarial.md BUILD #4 (anti-tokenmaxxing standard),
2026-10-10. Transport layer: RECEIPT-ENVELOPE v1, not redefined here.*
