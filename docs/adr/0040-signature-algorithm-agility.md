# ADR-0040: Signature Algorithm Agility and Post-Quantum Migration Path

## Status

Proposed (draft). The agility mechanism under *Decision* is proposed. All three decisions under *Open decisions* are recorded (2026-12-03). The ADR can move to Accepted once it has been reviewed as a whole.

Tracking: epic [#32](https://github.com/agent-receipts/obsigna/issues/32); this ADR is [#1210](https://github.com/agent-receipts/obsigna/issues/1210).

## Context

### Where the protocol stands

ADR-0001 chose Ed25519 as the sole signature algorithm and recorded algorithm agility as a **prerequisite for v1.0**. It also noted that receipts are long-lived signed records, so a migration path has to exist before a cryptographically relevant quantum computer (CRQC) does, not after. Today the algorithm is fixed in three places:

- **Spec §4.3.3:** `proof.type` MUST be `Ed25519Signature2020`.
- **Spec §7.3.7b:** `keyRotation.old_algorithm` and `new_algorithm` MUST name a supported algorithm, and the only supported algorithm is `"ed25519"`.
- **Verifiers:** `verifyCanonical` in `sdk/go/receipt/signing.go`, and the equivalents in `sdk/ts/src/receipt/signing.ts` and `sdk/py/src/obsigna/receipt/signing.py`, reject any other `proof.type`.

ADR-0015 already did the structural half of the work. `KeySource` is algorithm-agnostic, `Rotate()` returns distinct outgoing and incoming algorithm tags for cross-algorithm rotations, and the `key_rotated` event carries `old_algorithm` / `new_algorithm` inside `credentialSubject.keyRotation`, which is signed. What's missing is a wire-level rule for how a verifier picks an algorithm, how a chain moves to a new one, and what stops it moving back.

### Quantum exposure

- **Ed25519** is broken outright by Shor's algorithm. Anyone holding a CRQC can derive the private key from a public key and forge receipts under it.
- **SHA-256** (chain linkage, `parameters_hash`, `response_hash`, fingerprints) is not broken. Grover roughly halves preimage security to about 128 bits, and quantum collision search gives no practical advantage over classical. ADR-0001's "Hash function scope" paragraph is corrected separately ([#1208](https://github.com/agent-receipts/obsigna/issues/1208)). This ADR keeps SHA-256.
- **Disclosure envelopes** (ADR-0012, X25519 HPKE) are a confidentiality problem rather than a signature problem: harvest-now-decrypt-later. They're handled by a separate ciphersuite addition ([#1209](https://github.com/agent-receipts/obsigna/issues/1209)) and are out of scope here, except for decision 3 (when that work ships).

### Facts about the current wire format that constrain the design

1. **The signature does not cover `proof`.** Signing input and chain hash are both the RFC 8785 canonical form of the receipt *with `proof` removed* (spec §7.1, §7.3 step 2b, §7.8 step 3). As a result:
   - `proof.type` is **not signed**, so anyone can relabel it. A verifier can't treat `proof.type` alone as evidence of which algorithm the issuer intended. The algorithm has to be pinned by state that *is* signed, which here is the chain's rotation history.
   - Removing, adding, or replacing a proof component **does not break hash linkage**. The chain hash can't detect PQ-proof stripping. Only signature-verification rules can.
2. **`keyRotation` is signed** (it lives in `credentialSubject`), and it is signed by the *outgoing* key (`signed_with: "old"`). A rotation event's `new_algorithm` is therefore exactly as trustworthy as the outgoing key.
3. **Ed25519 batch verification** is cited in ADR-0001 as a reason for the choice. PQ signature schemes (ML-DSA, FIPS 204) have no equivalent.
4. **ML-DSA-65 sizes:** the public key is 1,952 bytes and the signature is 3,309 bytes (about 4.4 KB as multibase base64url), compared with 32 and 64 bytes for Ed25519.

## Decision (proposed)

### 1. Algorithm dispatch is an explicit allow-list

Verifiers select the signature-verification routine from `proof.type` by looking it up in an **explicit allow-list** compiled into the verifier. A `proof.type` that isn't on the list MUST fail verification. It is never skipped, ignored, or treated as "unverifiable but OK".

Each allow-listed `proof.type` maps to exactly one rotation algorithm tag (`ed25519` today; the hybrid tag for the RFC 10073 composite chosen in open decision 1 is named in the spec text). Because `proof.type` is unsigned (constraint 1), the dispatch result MUST be cross-checked against the chain's **active algorithm** (§3). A mismatch MUST fail.

### 2. v0.x receipts are implicitly Ed25519

Every receipt that predates this ADR carries `proof.type: Ed25519Signature2020` and no other algorithm metadata. Such receipts, and any chain with no cross-algorithm rotation, verify exactly as they do today. The genesis active algorithm of every chain is `ed25519`.

### 3. A cross-algorithm `key_rotated` receipt is the migration point

A chain migrates by emitting a `key_rotated` receipt (ADR-0015, spec §7.3.7) where `old_algorithm: "ed25519"` and `new_algorithm` is the hybrid tag. The receipt is signed by the outgoing Ed25519 key and carries the incoming hybrid public key inline in `new_public_key`. RFC 10073 forbids using a composite's component keys as standalone keys, so the incoming hybrid key MUST contain a freshly generated Ed25519 component. It MUST NOT reuse the chain's outgoing Ed25519 key.

A verifier maintains, alongside the active key it already tracks under §7.3.7, an **active algorithm**. It is initialised to `ed25519` and changes only when a verified rotation receipt hands over to a `new_algorithm`. Each receipt's `proof.type` MUST map to the active algorithm.

### 4. Downgrade rule

Once a chain's active algorithm is a hybrid (post-quantum) algorithm:

- every later receipt that verifies under Ed25519 alone MUST fail; and
- a `key_rotated` receipt whose `old_algorithm` is a post-quantum algorithm and whose `new_algorithm` is not MUST fail. Migration is one-way.

Without this rule, an adversary who can forge Ed25519 could append Ed25519-only receipts after a genuine migration, or present a stripped receipt, and the result would still verify.

### 5. Formal model

Extend the Alloy model in `formal/chain-invariants/` (ADR-0039). Today it abstracts signing as a single non-enlargeable `IssuerSigned` set (EUF-CMA). The extension:

- adds a `Key` with an algorithm class (`Classical`, `Hybrid`) and models the active-key/active-algorithm traversal of §7.3.7;
- adds a **quantum adversary** who *can* enlarge the signed set for `Classical` keys and cannot for `Hybrid` keys;
- adds checks `Downgrade_Detected` (an Ed25519-only receipt after migration fails), `RotateBack_Detected`, and a stripping check (with the composite proof chosen in open decision 1, a receipt whose proof has one component removed is malformed and fails);
- adds an expected-SAT `run` showing that **a fork before the migration point survives without an external anchor** (see *Consequences*), recorded as a machine-checked floor in the same way `truncationSurvives` is today.

### 6. Spec and repo instruction changes (follow-on, each requiring human approval)

- Spec §4.3.3 (`proof.type` allow-list), §7.3.7 (active algorithm, downgrade rule), §7.8 step 3, and §10 item 2 ("single proof type for this version"). This needs a spec minor bump and a new JSON-LD context version (ADR-0021).
- `AGENTS.md` and `.github/instructions/general.instructions.md` both currently say "Ed25519 is the only supported signing algorithm". Both are amended to "Ed25519, plus the post-quantum hybrid defined in ADR-0040; do not introduce any other scheme" **when this ADR is accepted, not before**.

## Open decisions

These are recorded as options. The owner picks one per item and amends this section before acceptance. A decision, once made, is recorded at the end of its item.

### Open decision 1: proof shape — composite proof vs W3C proof set

**Option A: composite proof.** One `proof` object with one hybrid `proof.type`. `proofValue` carries both signatures in a fixed-length encoding, and both MUST verify.

- *Pros:* A receipt is valid or invalid atomically. Stripping the PQ half produces a malformed proof, not a valid legacy one. `proof` stays an object, so the schema shape is unchanged. Verifier logic is a single dispatch target. This is the shape the IETF LAMPS composite-signature work takes.
- *Cons:* It needs a project-defined `proof.type` name, which has weaker W3C VC ecosystem recognition than a proof set. Dropping Ed25519 later means another new type and another rotation.
- *Sub-question the owner must settle with this option:* should both components sign the **same canonical bytes** (the briefing's lean), or a **domain-separated message** (a fixed context prefix plus the canonical bytes, as the IETF composite drafts do for non-separability)?
  - With the same bytes, the Ed25519 half on its own is a valid `Ed25519Signature2020` over the receipt. An attacker can lift it out and present a legacy-shaped receipt. Only the chain-context downgrade rule (§4) catches this.
  - With domain separation, the Ed25519 half doesn't verify standalone, so stripping fails even in single-receipt verification. The cost is a signing input that differs from today's.

**Option B: W3C proof set.** `proof` becomes an array of independent proofs: an `Ed25519Signature2020` proof and a separate ML-DSA proof, each signing the canonical body. Policy: all proofs MUST verify.

- *Pros:* It aligns with W3C Data Integrity proof sets and the in-progress quantum-safe cryptosuites. Individual algorithms can be added or retired without a combined type. A legacy verifier sees at least one familiar proof.
- *Cons:* `proof` changes from an object to an array, which is a schema break and touches every SDK's parse and verify path. Removing the ML-DSA element leaves a well-formed receipt with a valid Ed25519 proof, and because `proof` is outside both the signature and the chain hash (constraint 1), nothing in the receipt itself detects this. Stripping is caught only by the chain-context downgrade rule (§4). It also introduces "which proofs must verify" policy surface (all, any, or a named subset) that has to be identical across three SDKs.
- *Variant B′: bound proof set.* Each signature's input is a fixed context prefix, then the sorted list of `(proof.type, verificationMethod)` pairs of the proofs presented, then the canonical body. Removing, adding or relabelling any element then fails single-receipt verification, which also closes the `proof.type` relabelling gap of constraint 1 for these receipts. The cost is that the Ed25519 element no longer signs what `Ed25519Signature2020` signs, so a legacy verifier can't check it and algorithms can't be added or retired independently. That gives up Option B's main advantages and leaves something close to Option A with domain separation, plus Option B's schema break and policy surface. Binding the signer set into each signature was proposed for AP2 mandates in [AP2 issue 250](https://github.com/google-agentic-commerce/AP2/issues/250#issuecomment-7127315451) and is implemented in pqam (see *Prior art*).

*Common to both:* single-receipt verification with no chain context (`VerifyRaw`, single-receipt mode in the web verifier) can't apply the downgrade rule. The caller has to supply the expected algorithm or key.

*What strip resistance buys.* Domain separation in Option A and the bound set in B′ make a stripped hybrid receipt fail on its own. That matters less than it sounds. Before Ed25519 is broken, stripping the ML-DSA half leaves a genuine receipt with a genuine Ed25519 signature, so nothing is forged. After a break, the attacker doesn't need to strip anything: they sign a new Ed25519-only receipt, or one whose bound set lists Ed25519 alone. Against that attacker, only the downgrade rule (§4), or the expected algorithm a caller supplies in single-receipt mode, protects the receipt. Strip resistance is still worth having for robustness: an incomplete hybrid receipt, for example one that passed through a tool that drops proofs it doesn't recognise, fails loudly instead of verifying as a legacy receipt. The choice in open decision 1 should be made on that basis, and not as a security control.

**Decision (2026-12-03): Option A, using RFC 10073 exactly.** The hybrid proof is the composite signature `id-MLDSA65-Ed25519-SHA512` from [RFC 10073](https://datatracker.ietf.org/doc/rfc10073/) (Composite ML-DSA, Proposed Standard, November 2026), applied without changes:

- Both components sign the same message representative, `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`. `Prefix` is `"CompositeAlgorithmSignatures2025"`, `Label` is `"COMPSIG-MLDSA65-Ed25519-SHA512"`, and `M` is the receipt's canonical signing input as today (RFC 8785, with `proof` removed). This settles the sub-question above in favour of domain separation.
- `ctx` is a fixed protocol context string, so a receipt signature can't be presented as a signature from another protocol using the same key. The exact value is pinned in the spec text.
- `proofValue` encodes the RFC's signature value: the ML-DSA-65 signature followed by the Ed25519 signature, at fixed lengths. Verification succeeds only if both components verify.

Reasons:

- A published standard covers exactly this algorithm pair, with its own test vectors. Option B has no standard for receipts, and B′ would be a construction of our own.
- `proof` stays an object, so there is no schema break, and each SDK gains one dispatch target.
- RFC 10073 doesn't provide strong unforgeability (SUF-CMA). That doesn't matter here: a receipt's identity and chain hash exclude `proof`, so a second valid signature over the same receipt changes nothing a verifier relies on.

Left to the spec text: the `proof.type` name (no W3C Data Integrity cryptosuite covers this pairing yet), the `ctx` value, the rotation algorithm tag, and the `did:key` multicodec for a composite key (ADR-0007).

### Open decision 2: TypeScript runtime floor

`sdk/ts` currently declares `engines: node >=22.11.0`. ML-KEM and ML-DSA in `node:crypto` need Node 24.7+ with OpenSSL 3.5 (to be verified at implementation time). The browser `web-verifier` needs ML-DSA verification regardless; WebCrypto support has to be checked.

- **Option A: raise `engines` to `node >=24.7`.** This uses `node:crypto` natively with no new dependency, which keeps the supply-chain surface unchanged, consistent with the existing hand-rolled HPKE on `node:crypto` (#473). It gives native OpenSSL performance and a FIPS-capable path. The cost is dropping Node 22 LTS consumers of `@obsigna/sdk-ts` while 22 is still in maintenance. The web verifier would still need a separate answer (WASM or noble) if browsers lack ML-DSA.
- **Option B: add `@noble/post-quantum` as a fallback.** Keep `>=22.11`, use `node:crypto` when available, and fall back to noble otherwise. This keeps runtime support wide, and one library also covers the browser verifier. The cost is a new cryptographic dependency, which needs AGENTS.md justification: check maintenance, audit status of the PQ package specifically, and bus factor. It means two code paths to test for byte-identical output, and slower pure-JS ML-DSA.
- **Option C (variant of B): `@noble/post-quantum` only**, on every runtime. One code path everywhere, including the browser. It has the same dependency cost as B and gives up native performance and the FIPS-capable path.

**Decision (2026-12-03): Option A.** `sdk/ts` raises `engines` to Node 24, with the exact minor pinned at implementation time to the first release verified to provide ML-DSA (and ML-KEM, for #1209) in `node:crypto`. Reasons:

- No new cryptographic dependency. The other two SDKs are in the same position: Go has ML-DSA in the standard library (`crypto/mldsa`, present in Go 1.27), and Python's `cryptography` provides it (present in 50.0.2), so all three SDKs use native implementations.
- Node 22 reaches end of life in April 2027, so dropping it costs little by the time this ships.

Consequences:

- The browser `web-verifier` is decided separately, at implementation time. If browsers don't offer ML-DSA through WebCrypto, a pure-JS library may be added there only, with the dependency justification AGENTS.md requires.
- `sdk/py` raises its `cryptography` minimum (today `>=41`) to the first version with ML-DSA, and the Go modules' `go` directive to a version that has `crypto/mldsa`.

### Open decision 3: Phase 1 (hybrid KEM disclosure, #1209) timing

- **Option A: before Post 3.** This stops harvest-now-decrypt-later exposure from accruing at the earliest point, and the demo could state that disclosures are post-quantum-confidential. The costs: a spec and context bump close to the demo, an earlier forced answer to open decision 2 (ML-KEM in TS), and building against draft-ietf-hpke-pq codepoints that may still move.
- **Option B: v1.** This batches the spec and context bump with Phase 2 (this ADR), and gives draft-ietf-hpke-pq more time to settle. The cost is that every disclosure sealed until v1 stays HNDL-exposed permanently. Re-sealing isn't possible because the daemon can't decrypt past envelopes (ADR-0012).

**Decision (2026-12-03): Option B.** Phase 1 ships with v1, batched with this ADR's spec and context bump. Reasons:

- Post 3 is no longer planned, so Option A's deadline doesn't exist.
- Harvest-now-decrypt-later needs an attacker who can copy the envelopes. `obsigna-daemon --init` turns parameter disclosure on by default (PR #882), so envelopes are being sealed with X25519 today, but in the known deployments, including the maintainer's own, receipts stay on the machine that produced them. Checkpoint anchoring exports chain-head hashes, not receipts, so it doesn't carry envelopes off the machine.

Revisit this decision, and move Phase 1 ahead of v1, if receipts that carry disclosure envelopes start leaving the machine: exported, shared with auditors, or sent to an external sink. Until Phase 1 ships, the docs for parameter disclosure should say that envelopes are not post-quantum-confidential and shouldn't be shared if the parameters must stay secret long term.

## Consequences

### Positive

- The protocol gets a defined, fail-closed path off Ed25519 that reuses ADR-0015 rotation instead of inventing a second mechanism.
- Chains that never opt in are unaffected. They verify byte-for-byte as today.
- Verifiers that predate this ADR reject hybrid receipts (unknown `proof.type`) instead of mis-verifying them, because they fail closed.

### Negative / explicitly accepted

- **Pre-migration history isn't retroactively protected.** Once a CRQC exists, an adversary can derive the Ed25519 key and forge an alternative history from any point *before* the genuine migration, including a forged `key_rotated` to an attacker-controlled hybrid key. The downgrade rule can't distinguish that fork from the genuine chain. The only defence is **external anchoring of the genuine rotation and checkpoints, made before the break, to a sink whose integrity does not itself rest on a classical signature** (S3 object-lock, a widely witnessed transparency log; #484). Ed25519-signed checkpoints in an operator-writable file don't qualify. This couples the migration's security to production anchor adapters (#484).
- Hybrid receipts are about 4.4 KB larger per signature and lose batch verification. Phase 3 (#1211) benchmarks the store growth and daemon throughput before the regulated profile ships.
- `did:key` resolution for hybrid keys depends on multicodec code points for ML-DSA, which have to be confirmed (ADR-0007).
- Three SDKs, the daemon, and the web verifier each gain a second verification path that cross-SDK vectors have to cover. Required vectors: Ed25519 → hybrid rotation, downgrade-after-migration rejection, rotate-back rejection, unknown-`proof.type` rejection, and stripped-PQ rejection (a composite proof with one component removed or truncated). The composite also needs RFC 10073's own test vectors, plus mutations of the `proofValue`: swapped component order, one valid component next to one broken one, and a wrong `ctx`.

## Alternatives considered

- **Replace Ed25519 with ML-DSA outright (no hybrid).** Rejected for now: it puts all trust on a young scheme and its implementations, with no classical fallback if a structural or implementation flaw turns up. Hybrid fails only if both halves fail.
- **Carry the algorithm in a new signed body field instead of relying on rotation state.** It isn't needed. `keyRotation.new_algorithm` is already signed, and the active algorithm follows from it deterministically. A second carrier would be redundant and could disagree with the first.
- **SLH-DSA (FIPS 205, hash-based).** It's more conservative in its assumptions, but signatures are roughly 8–50 KB, which is prohibitive for receipt chains. It could be reconsidered for low-volume artefacts such as checkpoints.

## Prior art

These public test sets cover hybrid-signature verification for other formats. Citing them doesn't mean they are endorsed, and our cross-SDK vectors will be generated from our own fixtures.

- [holistis/pq-receipt-vectors](https://github.com/holistis/pq-receipt-vectors): accept/refuse vectors for classical plus post-quantum receipts, with an attack battery (strip, duplicate, relabel, swap, splice).
- [eltociear/pqam](https://github.com/eltociear/pqam): ML-DSA and hybrid-AND signed mandates, with each signature bound to the whole signer set.
- [chopmob-cloud/ap2-pq-conformance](https://github.com/chopmob-cloud/ap2-pq-conformance): cross-scheme fixtures for AP2 payment mandates whose signed input carries the required signer set.

## Related ADRs

- ADR-0001: Ed25519 for receipt signing (makes agility a v1 prerequisite).
- ADR-0007: DID method strategy (`did:key` multicodec for hybrid keys).
- ADR-0012: payload disclosure (HPKE suite agility; Phase 1).
- ADR-0015: key rotation, `KeySource`, external anchoring (migration point; the anchor backstop).
- ADR-0021: spec and context versioning.
- ADR-0039: formal verification (model extension).
