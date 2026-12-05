# ADR-0040: Signature Algorithm Agility and Post-Quantum Migration Path

## Status

Accepted (2026-12-05). The three decisions under *Open decisions* were recorded on 2026-12-03, and review findings were applied before acceptance. Implementation follows the spec and repo changes in §8, each of which needs its own human approval. Three proposed amendments of 2026-12-05 revise open decision 3, replace the class ordering in §4–§7, and add SLH-DSA co-signed checkpoints (see *Amendments*).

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
- **SHA-256** (chain linkage, `parameters_hash`, `response_hash`, fingerprints) is not broken. Grover roughly halves preimage security to about 128 bits, and quantum collision search gives no practical advantage over classical. ADR-0001's "Hash function scope" paragraph has been corrected separately ([#1208](https://github.com/agent-receipts/obsigna/issues/1208)). This ADR keeps SHA-256.
- **Disclosure envelopes** (ADR-0012, X25519 HPKE) are a confidentiality problem rather than a signature problem: harvest-now-decrypt-later. They're handled by a separate ciphersuite addition ([#1209](https://github.com/agent-receipts/obsigna/issues/1209)) and are out of scope here, except for decision 3 (when that work ships).

### Facts about the current wire format that constrain the design

1. **The signature does not cover `proof`.** Signing input and chain hash are both the RFC 8785 canonical form of the receipt *with `proof` removed* (spec §7.1, §7.3 step 2b, §7.8 step 3). As a result:
   - `proof.type` is **not signed**, so anyone can relabel it. A verifier can't treat `proof.type` alone as evidence of which algorithm the issuer intended. The algorithm has to be pinned by state that *is* signed, which here is the chain's rotation history.
   - Removing, adding, or replacing a proof component **does not break hash linkage**. The chain hash can't detect PQ-proof stripping. Only signature-verification rules can.
2. **`keyRotation` is signed** (it lives in `credentialSubject`), and it is signed by the *outgoing* key (`signed_with: "old"`). A rotation event's `new_algorithm` is therefore exactly as trustworthy as the outgoing key.
3. **Ed25519 batch verification** is cited in ADR-0001 as a reason for the choice. PQ signature schemes (ML-DSA, FIPS 204) have no equivalent.
4. **ML-DSA-65 sizes:** the public key is 1,952 bytes and the signature is 3,309 bytes (about 4.4 KB as multibase base64url), compared with 32 and 64 bytes for Ed25519.

## Decision

### 1. Algorithm dispatch is an explicit allow-list

Verifiers select the signature-verification routine from `proof.type` by looking it up in an **explicit allow-list** compiled into the verifier. A `proof.type` that isn't on the list MUST fail verification. It is never skipped, ignored, or treated as "unverifiable but OK". The same applies when an allow-listed algorithm is missing from the runtime, for example a Node build linked against an OpenSSL older than 3.5: the verifier MUST fail with an error naming the missing algorithm.

Each allow-listed `proof.type` maps to exactly one rotation algorithm tag (`ed25519` today; the hybrid tag for the RFC 10073 composite chosen in open decision 1 is named in the spec text). Because `proof.type` is unsigned (constraint 1), the dispatch result MUST be cross-checked against the chain's **active algorithm** (§3). A mismatch MUST fail.

### 2. The starting algorithm comes from the key, never from `proof.type`

Every receipt that predates this ADR carries `proof.type: Ed25519Signature2020` and no other algorithm metadata. Such receipts, and any chain with no cross-algorithm rotation, verify exactly as they do today.

A verifier initialises a chain's active algorithm from the type of the genesis key the caller supplies (§7.3.7): an Ed25519 key gives `ed25519`, and an RFC 10073 composite key (SubjectPublicKeyInfo OID 1.3.6.1.5.5.7.6.48) gives the hybrid tag. A new chain can therefore start on the hybrid algorithm without a migration receipt. Single-receipt verification works the same way: the algorithm comes from the type of the key the caller supplies or the verifier resolves, and `proof.type` only has to agree with it.

### 3. A cross-algorithm `key_rotated` receipt is the migration point

A chain migrates by emitting a `key_rotated` receipt (ADR-0015, spec §7.3.7) where `old_algorithm: "ed25519"` and `new_algorithm` is the hybrid tag. The receipt is signed by the outgoing Ed25519 key and carries the incoming hybrid public key inline in `new_public_key`. RFC 10073 forbids using a composite's component keys as standalone keys, so the incoming hybrid key MUST contain a freshly generated Ed25519 component. It MUST NOT reuse the chain's outgoing Ed25519 key.

A verifier can't check how a key was generated, but it can check reuse. For any rotation whose `new_algorithm` is the hybrid tag, the verifier MUST compare the Ed25519 component of `new_public_key` (its trailing 32 bytes, `tradPK`, under the encoding in §8) with every Ed25519 public key the chain has used so far, standalone or as a composite component. If it matches any of them, the rotation MUST fail. This covers the migration itself and later hybrid key refreshes.

A verifier maintains, alongside the active key it already tracks under §7.3.7, an **active algorithm**. It is initialised from the genesis key (§2) and changes only when a verified rotation receipt hands over to a `new_algorithm`. A rotation receipt's `old_algorithm` MUST equal the verifier's active algorithm, and its `new_public_key` MUST have the encoding and length that `new_algorithm` defines (today the decoder assumes 32 bytes). Each receipt's `proof.type` MUST map to the active algorithm.

### 4. Downgrade rule

*The 2026-12-05 accepted-algorithm-set amendment proposes replacing the class ordering in §4–§7; see* Amendments.

Each allow-listed algorithm has a class: **classical** (`ed25519`) or **post-quantum** (the hybrid tag, and any later pure post-quantum algorithm). Classes are ordered, classical below post-quantum. Once a chain's active algorithm is post-quantum:

- every later receipt whose `proof.type` maps to a classical algorithm MUST fail; and
- a `key_rotated` receipt whose `new_algorithm` has a lower class than the active algorithm MUST fail. Migration is one-way. Rotation within a class, such as refreshing a hybrid key, is allowed.

Both rules are checked against the verifier's own active algorithm, never against fields the receipt asserts about itself. Without them, an adversary who can forge Ed25519 could append Ed25519-only receipts after a genuine migration, or present a stripped receipt, and the result would still verify.

The downgrade rule only works inside a traversal that includes the genuine migration receipt. It does nothing against an attacker who never passes through that receipt; §5 covers those cases.

### 5. Retiring the classical key after migration

*The 2026-12-05 accepted-algorithm-set amendment proposes changes to this section; see* Amendments.

Once a CRQC exists, the issuer's Ed25519 key stops being a trust anchor, because anyone can sign with it. An attacker can then:

- start a new `chain_id` under the issuer's Ed25519 key;
- present single receipts whose `proof.verificationMethod` resolves to that key (spec §7.8 step 2; under §7.3.7 the verification method identifies the issuer, not a specific key); or
- fork a migrated chain at any point before the migration receipt and extend the fork, including receipts dated after the genuine migration.

None of these passes through the genuine migration receipt, so §4 catches none of them. Verifiers therefore gain two inputs, both normative:

- **A minimum algorithm class.** A verifier MUST accept a per-issuer minimum class. With the minimum set to post-quantum, any receipt or chain whose active algorithm is classical MUST fail, whichever chain it belongs to.
- **A migration trust anchor.** A verifier MUST accept a trust anchor recording the genuine migration: `(chain_id, sequence, rotation receipt hash, hybrid public key)`. A chain that doesn't contain that rotation receipt at that sequence MUST fail. Receipts after the anchor verify under the anchor's hybrid key and the rotations that follow it.

The anchor also protects the history before the migration. The rotation receipt commits to receipt `sequence − 1` through `previous_receipt_hash`, and each receipt commits to the one before it, all with SHA-256, which a CRQC doesn't break. A trusted hash of the rotation receipt therefore fixes every receipt from genesis to `sequence − 1`, even after Ed25519 signatures stop meaning anything. A verifier holding an anchor MUST still check hash linkage from genesis up to the anchor. Skipping it leaves the pre-migration receipts unauthenticated, while checking their Ed25519 signatures alone proves nothing after a break.

These inputs apply to every verification entry point: `VerifyChain`, `VerifyRaw` and their TypeScript and Python equivalents, the `obsigna verify` CLI, and the web verifier. The CLI's current fallback of starting from an archived genesis key (the `.rotated-` files in `daemon/rotate.go`) is unsafe after a break, and the spec text has to say so. The default minimum class is classical, so existing chains keep verifying. The spec text defines how an operator or relying party raises it.

At migration the issuer also retires its Ed25519 key registration, for example by removing it from its DID document, so that key resolution in single-receipt mode no longer returns it. An issuer may keep the retired key resolvable so that older single receipts can still be checked. If it does, an attacker who can forge Ed25519 can produce a single receipt that resolves to that key, and single-receipt verification (`VerifyRaw` and its equivalents) accepts it unless the caller sets the issuer's minimum class to post-quantum. The spec text has to say this next to the minimum class.

### 6. Checkpoints migrate with the chain

*The 2026-12-05 accepted-algorithm-set and SLH-DSA checkpoint amendments propose changes to this section; see* Amendments.

Checkpoints (`sdk/go/checkpoint`) are signed with Ed25519 only today, and anchored checkpoints are the backstop against forks before the migration point. After migration, the daemon signs checkpoints with the chain's active key. Checkpoints use a `ctx` distinct from the receipt `ctx`, so a checkpoint signature can never be read as a receipt signature under the same composite key.

Once a verifier holds a migration trust anchor or a post-quantum minimum class:

- a classical checkpoint for a sequence at or after the migration receipt MUST fail; and
- a classical checkpoint for an earlier sequence counts only if its sink assigned it a time before the migration receipt was anchored. Otherwise an attacker with a CRQC could back-fill forged classical checkpoints.

When anchored checkpoints conflict, the record with the earliest sink-assigned time (`anchored_at`) wins. That comparison is only meaningful within one sink, because sinks keep separate clocks and have different trust properties. Times from different sinks MUST NOT be compared with each other. A verifier that uses several sinks resolves conflicts in a fixed sink priority order that it is configured with.

### 7. Formal model

*The 2026-12-05 accepted-algorithm-set amendment proposes changes to this section; see* Amendments.

Extend the Alloy model in `formal/chain-invariants/` (ADR-0039). Today it abstracts signing as a single non-enlargeable `IssuerSigned` set (EUF-CMA) and doesn't model key rotation at all. The extension:

- adds a `Key` with an algorithm class (`Classical`, `PostQuantum`) and models the active-key/active-algorithm traversal of §7.3.7 from scratch;
- adds a **quantum adversary** who *can* enlarge the signed set for `Classical` keys and cannot for `PostQuantum` keys;
- adds checks `Downgrade_Detected` (a classical receipt after migration fails), `RotateBack_Detected`, `MinimumClass_Enforced` (with a post-quantum minimum, a new chain or single receipt under a classical key fails), `ContextSeparation_Enforced` (with signatures modelled per key and per `ctx`, a valid checkpoint signature presented as a receipt proof fails, and the reverse), and a stripping check (a composite proof with one component removed is malformed and fails);
- adds an expected-SAT `run` showing that **a fork before the migration point survives without an external anchor or migration trust anchor** (see *Consequences*), recorded as a machine-checked floor in the same way `truncationSurvives` is today.

### 8. Spec and repo instruction changes (follow-on, each requiring human approval)

- Spec changes, needing a spec minor bump and a new JSON-LD context version (ADR-0021):
  - §4.3.3: the `proof.type` allow-list and the `proofValue` description.
  - §7.2 ("with its Ed25519 private key") and §7.3 step 2a.
  - §7.3.7: the active algorithm, the downgrade rule, the `old_algorithm` check, and, in steps 2c/2d, the raw bytes of a composite public key (`mldsaPK ‖ tradPK`, 1,952 + 32 = 1,984 bytes) and the fingerprint input.
  - §7.7 step 4, which calls the receipt's SHA-256 digest "the same digest used for signing"; with the composite, what is signed is `M'`.
  - §7.8 steps 2–3: algorithm from the key type, minimum class, migration trust anchor.
  - §10 item 2 ("single proof type for this version"). §10 item 8 still says key rotation is out of scope, which already contradicts §7.3.7; fix it in the same change.
- `spec/schema/agent-receipt.schema.json`: the `proof.type` constant (`Ed25519Signature2020`) and the `proofValue` pattern (`^u[A-Za-z0-9_-]{86}$`, the 64-byte Ed25519 signature). The composite signature is 3,309 + 64 = 3,373 bytes, which is 4,498 characters of unpadded base64url, so its pattern is `^u[A-Za-z0-9_-]{4498}$`. Pinning that exact length keeps the schema and the three SDKs aligned.
- `formal/chain-invariants/spec-pins.json`, which pins spec text the model depends on.
- `AGENTS.md` and `.github/instructions/general.instructions.md` both currently say "Ed25519 is the only supported signing algorithm". Both are amended to "Ed25519, plus the post-quantum hybrid defined in ADR-0040; do not introduce any other scheme" **when this ADR is accepted, not before**.

## Open decisions

Each item lists the options that were considered and ends with the recorded decision.

### Open decision 1: proof shape — composite proof vs W3C proof set

**Option A: composite proof.** One `proof` object with one hybrid `proof.type`. `proofValue` carries both signatures in a fixed-length encoding, and both MUST verify.

- *Pros:* A receipt is valid or invalid atomically. Stripping the PQ half produces a malformed proof, not a valid legacy one. `proof` stays an object, so the schema shape is unchanged. Verifier logic is a single dispatch target. This is the shape the IETF LAMPS composite-signature work takes.
- *Cons:* It needs a project-defined `proof.type` name, which has weaker W3C VC ecosystem recognition than a proof set. Dropping Ed25519 later means another new type and another rotation.
- *Sub-question the owner must settle with this option:* should both components sign the **same canonical bytes**, or a **domain-separated message** (a fixed context prefix plus the canonical bytes, as the IETF composite drafts do for non-separability)?
  - With the same bytes, the Ed25519 half on its own is a valid `Ed25519Signature2020` over the receipt. An attacker can lift it out and present a legacy-shaped receipt. Only the chain-context downgrade rule (§4) catches this.
  - With domain separation, the Ed25519 half doesn't verify standalone, so stripping fails even in single-receipt verification. The cost is a signing input that differs from today's.

**Option B: W3C proof set.** `proof` becomes an array of independent proofs: an `Ed25519Signature2020` proof and a separate ML-DSA proof, each signing the canonical body. Policy: all proofs MUST verify.

- *Pros:* It aligns with W3C Data Integrity proof sets and the in-progress quantum-safe cryptosuites. Individual algorithms can be added or retired without a combined type. A legacy verifier sees at least one familiar proof.
- *Cons:* `proof` changes from an object to an array, which is a schema break and touches every SDK's parse and verify path. Removing the ML-DSA element leaves a well-formed receipt with a valid Ed25519 proof, and because `proof` is outside both the signature and the chain hash (constraint 1), nothing in the receipt itself detects this. Stripping is caught only by the chain-context downgrade rule (§4). It also introduces "which proofs must verify" policy surface (all, any, or a named subset) that has to be identical across three SDKs.
- *Variant B′: bound proof set.* Each signature's input is a fixed context prefix, then the sorted list of `(proof.type, verificationMethod)` pairs of the proofs presented, then the canonical body. Removing, adding or relabelling any element then fails single-receipt verification, which also closes the `proof.type` relabelling gap of constraint 1 for these receipts. The cost is that the Ed25519 element no longer signs what `Ed25519Signature2020` signs, so a legacy verifier can't check it and algorithms can't be added or retired independently. That gives up Option B's main advantages and leaves something close to Option A with domain separation, plus Option B's schema break and policy surface. Binding the signer set into each signature was proposed for AP2 mandates in [AP2 issue 250](https://github.com/google-agentic-commerce/AP2/issues/250#issuecomment-7127315451) and is implemented in pqam (see *Prior art*).

*Common to both:* single-receipt verification with no chain context (`VerifyRaw`, single-receipt mode in the web verifier) can't apply the downgrade rule. The algorithm comes from the key's type (§2), and the minimum class (§5) does the rest.

*What strip resistance buys.* Domain separation in Option A and the bound set in B′ make a stripped hybrid receipt fail on its own. That matters less than it sounds. Before Ed25519 is broken, stripping the ML-DSA half leaves a genuine receipt with a genuine Ed25519 signature, so nothing is forged. After a break, the attacker doesn't need to strip anything: they sign a new Ed25519-only receipt, or one whose bound set lists Ed25519 alone. Against that attacker, only the downgrade rule (§4), the minimum class and migration trust anchor (§5), or a caller-supplied key in single-receipt mode protect the receipt. Strip resistance is still worth having for robustness: an incomplete hybrid receipt, for example one that passed through a tool that drops proofs it doesn't recognise, fails loudly instead of verifying as a legacy receipt. The choice in open decision 1 should be made on that basis, and not as a security control.

**Decision (2026-12-03): Option A, profiling RFC 10073.** The hybrid proof is the composite signature `id-MLDSA65-Ed25519-SHA512` from [RFC 10073](https://datatracker.ietf.org/doc/rfc10073/) (Composite ML-DSA, Proposed Standard, November 2026). The RFC is written for X.509 and PKIX ("applicable in applications that use X.509 or PKIX data structures"), so using it to sign JSON receipts is our own profile of it. The profile keeps the RFC's algorithm exactly:

- The message representative is `M' = Prefix ‖ Label ‖ len(ctx) ‖ ctx ‖ SHA-512(M)`. `Prefix` is `"CompositeAlgorithmSignatures2025"`, `Label` is `"COMPSIG-MLDSA65-Ed25519-SHA512"`, and `M` is the receipt's canonical signing input as today (RFC 8785, with `proof` removed). This settles the sub-question above in favour of domain separation.
- ML-DSA-65 signs `M'` with its own FIPS 204 context set to `Label`. Ed25519 signs `M'` directly, with no context. These are two different contexts: the protocol `ctx` goes inside `M'`, and the ML-DSA context is always `Label`.
- The protocol `ctx` is a fixed string of at most 255 bytes, so a receipt signature can't be presented as a signature from another protocol using the same key. Checkpoints use a different `ctx` (§6). The exact values are pinned in the spec text.
- `proofValue` encodes the RFC's signature value: the ML-DSA-65 signature followed by the Ed25519 signature, at fixed lengths. Verification succeeds only if both components verify.

Reasons:

- A published standard defines exactly this algorithm pair, with its own test vectors, even though it targets X.509. Option B has no standard for receipts, and B′ would be a construction of our own.
- `proof` stays an object and each SDK gains one dispatch target. The schema still changes: the `proof.type` constant and the `proofValue` pattern (§8).
- RFC 10073 composites are not strongly unforgeable (SUF-CMA) against a quantum adversary. That doesn't matter here: a receipt's identity and chain hash exclude `proof`, and the store's uniqueness key is `(chain_id, sequence)`, so a second valid signature over the same receipt changes nothing a verifier relies on.

Left to the spec text: the `proof.type` name (no W3C Data Integrity cryptosuite covers this pairing yet), the receipt and checkpoint `ctx` values, the rotation algorithm tag, the composite public key encoding (`mldsaPK ‖ tradPK`) and its SubjectPublicKeyInfo OID for PEM keys, strict RFC 8032 verification of the Ed25519 component (carried over from ADR-0001), and the `did:key` multicodec for a composite key (ADR-0007).

### Open decision 2: TypeScript runtime floor

`sdk/ts` currently declares `engines: node >=22.11.0`. `node:crypto` gained ML-DSA sign and verify in Node 24.6.0, and the ML-DSA context parameter that RFC 10073 needs in Node 24.8.0 ([nodejs/node#59570](https://github.com/nodejs/node/pull/59570)). Both need Node built with OpenSSL 3.5 or later.

- **Option A: raise `engines` to `node >=24.8`.** This uses `node:crypto` natively with no new dependency, which keeps the supply-chain surface unchanged, consistent with the existing hand-rolled HPKE on `node:crypto` (#473). It gives native OpenSSL performance and a FIPS-capable path. The cost is dropping Node 22 LTS consumers of `@obsigna/sdk-ts` while 22 is still in maintenance.
- **Option B: add `@noble/post-quantum` as a fallback.** Keep `>=22.11`, use `node:crypto` when available, and fall back to noble otherwise. This keeps runtime support wide. The cost is a new cryptographic dependency, which needs AGENTS.md justification: check maintenance, audit status of the PQ package specifically, and bus factor. It means two code paths to test for byte-identical output, and slower pure-JS ML-DSA.
- **Option C (variant of B): `@noble/post-quantum` only**, on every runtime. One code path everywhere. It has the same dependency cost as B and gives up native performance and the FIPS-capable path.

**Decision (2026-12-03): Option A.** `sdk/ts` raises `engines` to `node >=24.8.0`, the first release with the ML-DSA context parameter. Reasons:

- No new cryptographic dependency. The other two SDKs are in the same position: Go has ML-DSA in the standard library (`crypto/mldsa`, with a context option, in Go 1.27), and Python's `cryptography` provides it, so all three SDKs use native implementations.
- Node 22 reaches end of life on 2027-04-30, so dropping it costs little by the time this ships.

Consequences:

- The `web-verifier` is Go compiled to WebAssembly and delegates all cryptography to `sdk/go/receipt`, so it gets ML-DSA from `crypto/mldsa` with no JavaScript dependency. A `crypto/mldsa` program builds for `GOOS=js GOARCH=wasm` with Go 1.27.4.
- The `go` directive goes up to a version with `crypto/mldsa` in every Go module that verifies or signs, including `web-verifier/go.mod` (all are at 1.26.1 today).
- `sdk/py` raises its `cryptography` minimum (today `>=41`). ML-DSA arrived in 47.0 on AWS-LC and BoringSSL only, and in 48.0 on OpenSSL 3.5 or later. The exact minimum, including the version that added the `context` argument, is pinned at implementation time.
- A version floor doesn't guarantee the algorithm is present, because Node and `cryptography` both depend on the OpenSSL they're built against. Each SDK checks at runtime and fails as §1 requires.
- A `KeySource` backend (ADR-0015) doesn't need an atomic composite primitive. It may build `M'` in software and sign it with two separate hardware-backed keys, an ML-DSA-65 key (with context `Label`) and an Ed25519 key, which gives the same result as RFC 10073's signing algorithm. Two conditions apply. The Ed25519 key is dedicated to that composite and is never available for standalone signing. And its signature is plain Ed25519 over `M'`: a backend that only offers pre-hashed Ed25519 (Ed25519ph) produces a different signature and can't be used.
- Not yet checked: which KMS and HSM providers, starting with the AWS backend in `sdk/go/aws`, offer ML-DSA-65 with a context and plain Ed25519.

### Open decision 3: Phase 1 (hybrid KEM disclosure, #1209) timing

- **Option A: before Post 3.** This stops harvest-now-decrypt-later exposure from accruing at the earliest point, and the demo could state that disclosures are post-quantum-confidential. The costs: a spec and context bump close to the demo, an earlier forced answer to open decision 2 (ML-KEM in TS), and building against draft-ietf-hpke-pq codepoints that may still move.
- **Option B: v1.** This batches the spec and context bump with Phase 2 (this ADR), and gives draft-ietf-hpke-pq more time to settle. The cost is that every disclosure sealed until v1 stays HNDL-exposed permanently. Re-sealing isn't possible, for two reasons: the daemon can't decrypt past envelopes (ADR-0012), and an envelope sits inside the signed, hash-chained receipt body, so replacing it would break the chain.

**Decision (2026-12-03): Option B.** Phase 1 ships with v1, batched with this ADR's spec and context bump. *The 2026-12-05 amendment proposes revising this decision; see* Amendments. Reasons:

- Post 3 is no longer planned, so Option A's deadline doesn't exist.
- Harvest-now-decrypt-later needs an attacker who can copy the envelopes. `obsigna-daemon --init` turns parameter disclosure on by default (PR #882), and response disclosure (`--response-disclosure`) seals with X25519 too, so envelopes are being sealed today. In the known deployments, including the maintainer's own, receipts stay on the machine that produced them. Checkpoint anchoring exports only chain-head hashes, not receipts, so it doesn't carry envelopes off the machine.

This reasoning has gaps that the decision accepts: backups and cloud sync can copy a store off the machine, and the TypeScript and Python SDKs can write stores anywhere their users choose.

Revisit this decision, and move Phase 1 ahead of v1, if receipts that carry disclosure envelopes start leaving the machine: exported, shared with auditors, backed up off the machine, or sent to an external sink. Until Phase 1 ships, the docs for parameter and response disclosure must say that envelopes are not post-quantum-confidential and shouldn't leave the machine if their contents must stay secret long term. That docs change is tracked in [#1244](https://github.com/agent-receipts/obsigna/issues/1244).

## Consequences

### Positive

- The protocol gets a defined path off Ed25519 that reuses ADR-0015 rotation instead of inventing a second mechanism. It fails closed once verifiers are given a post-quantum minimum class or a migration trust anchor (§5); without either, a verifier still accepts classical receipts.
- Chains that never opt in are unaffected. They verify byte-for-byte as today.
- Verifiers that predate this ADR reject hybrid receipts (unknown `proof.type`) instead of mis-verifying them, because they fail closed.

### Negative / explicitly accepted

- **After a break, the Ed25519 key is worthless as a trust anchor.** Once a CRQC exists, an adversary can derive the Ed25519 key and forge an alternative history from any point *before* the genuine migration, including a forged `key_rotated` to an attacker-controlled hybrid key and receipts dated after the genuine migration. The downgrade rule can't distinguish that fork from the genuine chain. Verification that starts from the Ed25519 genesis key, which is what the CLI does today, accepts the fork. The defences are a migration trust anchor obtained out of band (§5), which through SHA-256 hash linkage also fixes every receipt before the migration, and **external anchoring of the genuine rotation and checkpoints, made before the break, to a sink whose integrity does not itself rest on a classical signature** (S3 object-lock, a widely witnessed transparency log; #484). Ed25519-signed checkpoints in an operator-writable file don't qualify. This couples the migration's security to production anchor adapters (#484).
- Hybrid receipts are about 4.4 KB larger per signature and lose batch verification. Phase 3 (#1211) benchmarks the store growth and daemon throughput before the regulated profile ships.
- `did:key` resolution for hybrid keys depends on multicodec code points for ML-DSA, which have to be confirmed (ADR-0007).
- Three SDKs, the daemon, and the web verifier each gain a second verification path that cross-SDK vectors have to cover. Required vectors: Ed25519 → hybrid rotation, a chain that starts on a hybrid genesis key, downgrade-after-migration rejection, rotate-back rejection, a rotation whose `old_algorithm` disagrees with the active algorithm, a hybrid rotation whose Ed25519 component reuses an earlier Ed25519 key, minimum-class rejection of a classical chain and a classical single receipt, migration-trust-anchor rejection of a fork and of a tampered pre-migration receipt, rejection of a classical checkpoint at or after the migration, unknown-`proof.type` rejection, and stripped-PQ rejection (a composite proof with one component removed or truncated). The composite also needs RFC 10073's own test vectors, plus mutations of the `proofValue`: swapped component order, one valid component next to one broken one, and a wrong `ctx`.

## Alternatives considered

- **Replace Ed25519 with ML-DSA outright (no hybrid).** Rejected for now: it puts all trust on a young scheme and its implementations, with no classical fallback if a structural or implementation flaw turns up. Hybrid fails only if both halves fail.
- **Carry the algorithm in a new signed body field instead of relying on rotation state.** It isn't needed. `keyRotation.new_algorithm` is already signed, and the active algorithm follows from it deterministically. A second carrier would be redundant and could disagree with the first.
- **SLH-DSA (FIPS 205, hash-based).** It's more conservative in its assumptions, but signatures are roughly 8–50 KB, which is prohibitive for receipt chains. It could be reconsidered for low-volume artefacts such as checkpoints.

## Prior art

These public test sets cover hybrid-signature verification for other formats. Citing them doesn't mean they are endorsed, and our cross-SDK vectors will be generated from our own fixtures.

- [holistis/pq-receipt-vectors](https://github.com/holistis/pq-receipt-vectors): accept/refuse vectors for classical plus post-quantum receipts, with an attack battery (strip, duplicate, relabel, swap, splice).
- [eltociear/pqam](https://github.com/eltociear/pqam): ML-DSA and hybrid-AND signed mandates, with each signature bound to the whole signer set.
- [chopmob-cloud/ap2-pq-conformance](https://github.com/chopmob-cloud/ap2-pq-conformance): cross-scheme fixtures for AP2 payment mandates whose signed input carries the required signer set.

## Amendments

### 2026-12-05: Amendment: Phase 1 (#1209) ships ahead of v1 (revises open decision 3)

**Status of this amendment:** *Proposed.* Sources: [evidence note](discussions/0040-pq-evidence-2026-12.md).

**Decision.** Phase 1, the hybrid X25519 + ML-KEM-768 HPKE suite for disclosure envelopes ([#1209](https://github.com/agent-receipts/obsigna/issues/1209)), is no longer batched with v1 or with this ADR's §8 signature changes. It ships as soon as it is ready, with its own spec minor bump and context version. Everything else in decision 3 is unchanged: the old suite becomes decrypt-only (#1209 scope), and the docs caveat ([#1244](https://github.com/agent-receipts/obsigna/issues/1244)) stays until Phase 1 ships.

**Why.** The argument rests on two properties of the current design and holds without any threat report.

- **Disclosure envelopes are the one asset where a weakness in a single primitive can't be repaired afterwards.**
  - A signature algorithm can be migrated forward (§3–§5). Receipts made before a break stay fixed by SHA-256 hash linkage and external anchors.
  - An envelope can't be re-sealed. The daemon can't decrypt past envelopes (ADR-0012), and an envelope sits inside the signed, hash-chained receipt body, so replacing it would break the chain.
  - Every envelope sealed today depends on X25519 alone. Every envelope sealed before Phase 1 ships stays that way permanently.
- **A hybrid KEM holds if either component holds.**
  - If structured lattices weaken, X25519 still protects the envelope. If X25519 weakens, ML-KEM-768 still does.
  - Adopting it removes a single point of failure without requiring a guess about which component fails first.
  - This is the reasoning this ADR already uses to prefer a hybrid signature over ML-DSA alone (*Alternatives considered*: "Hybrid fails only if both halves fail").

**Why now.** Decision 3 accepted gaps in its local-only premise: backups, cloud sync, and SDK stores written anywhere. It accepted them on the assumption that exploiting envelopes needs a cryptographically relevant quantum computer, a distant event. As of December 2026 that assumption is less certain.

- **The 2026-12-02 statement by ONCD, NSA and CISA** ([CISA](https://www.cisa.gov/news-events/news/joint-statement-recent-advances-cryptographic-and-cybersecurity-capabilities)) says that "American SI companies have disclosed discoveries that impact the security of some cryptography currently in use". It also says that these "do not present an immediate and widespread threat". It names no algorithm.
- **The accompanying NSA advisory (PP-26-4956)** tells operators to inventory algorithms not approved under CNSA 2.0 or CNSA 1.0. Its examples include elliptic curves other than P-384 and P-521, and EdDSA. It accepts hybrid key exchange configured per RFC 10024.
  - The advisory's PDF was not publicly retrievable on 2026-12-05. Its wording here comes from published quotes, mainly Filippo Valsorda's ([post](https://words.filippo.io/nsa-advisory/)).
- **No classical attack on Curve25519 had been disclosed** as of 2026-12-05.
  - Valsorda reads the advisory as implying that 256-bit curves "are likely broken or significantly weaker than we thought". He calls this reading between the lines.
  - CNSA 1.0 never approved P-256 or Curve25519 in the first place, so the advisory's list is also consistent with existing policy.
- **The November 2026 structured-lattice results** ([papers](https://github.com/anthropics/formal-math/tree/main/lattices), [CIRG assessment](https://cirg.org/statements/1/)) don't reach ML-KEM at standard parameters. CIRG estimates that even "2^1000 quantum operations would be far below its cost for the smallest parameter sets", because the attack scales with ring degree, which ML-KEM fixes at 256. The ML-KEM-768 component is therefore sound by current evidence, and the hybrid covers the residual risk on either side.

These reports are the reason to stop waiting for v1 before removing a single point of failure whose loss would be permanent. This amendment treats neither as evidence that X25519 is broken.

**Costs, accepted.**

- Two spec and context bumps, Phase 1 and later §8, instead of one batched bump.
- An earlier commitment to an HPKE KEM codepoint while draft-ietf-hpke-pq may still be moving.
- An earlier answer to the TypeScript runtime floor, the cost decision 3 listed under Option A. `sdk/ts` declares `node >=22.11.0`, and Node 22 has no ML-KEM in `node:crypto`. If Phase 1 uses `node:crypto`, the `engines` floor rises with Phase 1, to the `>=24.8.0` chosen in open decision 2 or to the first version with ML-KEM if that is later. The raise needs its own sdk-ts release note.

**Not changed by this amendment.**

- X25519 stays as the classical component. No move to X448 or P-384.
- The signature decisions (§1–§8) and the hold on the §8 spec text are separate.
- ML-KEM-768 rather than ML-KEM-1024 is not revisited here. CIRG's advice to "choose the highest security level each application can support" deserves its own decision.

**To verify before the spec text is written.** Each item needs a primary source:

- the current status and revision of draft-ietf-hpke-pq, and the codepoint and combiner #1209 would pin;
- native ML-KEM-768 support in each SDK's stack:
  - Go: `crypto/mlkem`, or the HPKE KEMs in the circl dependency the Go SDK already uses;
  - TypeScript: the first Node version with ML-KEM-768 in `node:crypto`, checked against open decision 2's `>=24.8.0` floor (the TS HPKE is a hand-written RFC 9180 implementation on `node:crypto`);
  - Python: pyca `cryptography` (also a hand-written RFC 9180 implementation);
- cross-SDK vectors for the hybrid suite, including decrypt-only handling of the old suite.

**Revisit trigger.** Decision 3's original trigger was receipts carrying envelopes leaving the machine. This amendment supersedes that trigger, because Phase 1 no longer waits on it.

### 2026-12-05: Amendment: an accepted-algorithm set replaces the class ordering (revises §4–§7)

**Status of this amendment:** *Proposed.* Sources: [evidence note](discussions/0040-pq-evidence-2026-12.md), §1 and §5.

**Problem.** §4 and §5 sort algorithms into two classes, classical below post-quantum, and enforce that order. The ordering can retire Ed25519 and nothing else.

- With the minimum class set to post-quantum (§5), every post-quantum algorithm on the allow-list is accepted. A relying party can't stop accepting one post-quantum algorithm while keeping another.
- §4 allows any rotation within a class. If a pure post-quantum algorithm joins the allow-list later, as §4 anticipates, a hybrid chain could rotate to it, and the downgrade rule would allow that even after relying parties stopped trusting it.
- §6 decides which checkpoints count by class, so it has the same gap.

**Why.** The case rests on this ADR and ADR-0001, and holds without any recent report.

- ADR-0001 makes algorithm agility a v1 prerequisite. Agility includes retiring an algorithm as well as adding one. Under the class ordering, retirement exists for the one classical algorithm only.
- This ADR rejects pure ML-DSA because a young scheme may turn out to have "a structural or implementation flaw" (*Alternatives considered*). Once such a flaw is found in any post-quantum algorithm, the class ordering gives verifiers no way to act on it.
- Standards bodies withdraw algorithms over time; NIST's retirement of SHA-1 is the familiar case. Verifier policy has to be able to follow them one algorithm at a time.

The November 2026 lattice results give independent support. CIRG recommends "designing agile systems so that individual schemes can be replaced quickly" (evidence note §1). The decision below would be the same without them.

**Decision.**

1. **Accepted-algorithm set (replaces the minimum algorithm class in §5).** A verifier MUST accept, per issuer, a set of rotation algorithm tags. The set is verifier configuration. It is never read from a receipt.
   - The set MUST be a non-empty subset of the verifier's allow-list (§1). An empty set, or a tag that isn't on the allow-list, is a configuration error, and verification MUST fail.
   - The default is every algorithm on the allow-list, so existing chains keep verifying. This matches the classical default minimum in §5.
   - A single receipt MUST fail if the algorithm of its key (§2) is not in the set.
   - Chain verification starts from a key: the genesis key the caller supplies (§2), or the key active at a migration trust anchor's position (item 3). The starting key's algorithm, and every algorithm the traversal rotates to after it, MUST be in the set. Receipts before a migration trust anchor are fixed by hash linkage from genesis to the anchor (§5), and their algorithms don't need to be in the set.

   A chain that started on an algorithm since removed from the set therefore verifies only from a migration trust anchor at or after the rotation that left it. This stops the first attack in §5: a chain forged under a broken algorithm that rotates to an attacker's key under an accepted algorithm fails, because its starting key is outside the set.

   Removing `ed25519` from the set does what a post-quantum minimum class did: classical chains and classical single receipts fail, and a migrated chain needs its migration trust anchor. Removing a post-quantum algorithm works the same way.
2. **Rotation order (replaces the class order in §4).** The allow-list gives each algorithm its permitted successors, the algorithms a `key_rotated` receipt may hand over to. A rotation that keeps the algorithm, such as refreshing a hybrid key, is always permitted.
   - A `key_rotated` receipt whose `new_algorithm` is not the active algorithm or one of its permitted successors MUST fail.
   - Apart from same-algorithm rotation, the successor relation MUST be acyclic, so a chain can't return to an algorithm it has left. Migration stays one-way.
   - Today `ed25519` has the hybrid tag as its only successor, and the hybrid tag has none. A rotation from the hybrid to `ed25519` fails whichever key the chain started on, as it does under §4 now.
   - The spec text gives the relation next to the allow-list. A new algorithm joins it with its predecessors stated.

   §4's first bullet is unchanged in effect: a receipt whose `proof.type` maps to anything other than the active algorithm fails (§3). As in §4, both checks use the verifier's own traversal state.
3. **Migration trust anchor (§5) as a chain position.** The anchor becomes `(chain_id, sequence, receipt hash)`: a trusted position in the chain. It replaces §5's `(chain_id, sequence, rotation receipt hash, hybrid public key)`.
   - A chain whose receipt at `sequence` doesn't have that hash MUST fail.
   - Verification from the anchor uses the key active at that position. The verifier reads it from the receipts the anchor fixes, through the latest `key_rotated` receipt at or before `sequence`. SHA-256 hash linkage fixes those receipts, so the key needs no separate field: §5's public-key field repeated what the rotation receipt already carries.
   - The position needn't be the rotation receipt itself. Any position at or after the rotation works. A position before it leaves the starting key on the old algorithm, which item 1 rejects when that algorithm is outside the set.
   - Where a verifier obtains an anchor is outside the spec. Out-of-band configuration is one source. Others can be added without a spec change, such as a checkpoint signed by a key that doesn't depend on the chain's algorithm.
   - The name "migration trust anchor" stays. The rest of §5 stands, including the requirement to check hash linkage from genesis to the anchor.
4. **Checkpoints (§6).**
   - A checkpoint MUST be signed with the algorithm that is active in the chain at the checkpoint's sequence. §6 already has the daemon sign checkpoints with the active key, so any other algorithm means a forgery or a fault.
   - §6's conditional rules apply once a verifier holds a migration trust anchor, or an accepted set narrower than the allow-list. They generalise from "classical checkpoint" to a checkpoint signed with an algorithm that is outside the set or that the chain has since left. Such a checkpoint counts only if its sink assigned it a time before the rotation that left that algorithm was anchored.

   The SLH-DSA-checkpoint amendment, still to be drafted, builds on these rules.
5. **Classes become descriptive.** "Classical" and "post-quantum" remain as labels in this ADR and in the spec's description of each algorithm. No verification rule depends on them.
6. **Formal model (§7).**
   - Algorithms become atoms. The adversary can enlarge the signed set for keys of any algorithm in a `Broken` set that the solver chooses freely. This replaces the fixed rule that only `Classical` keys are forgeable, so the model also covers a broken post-quantum algorithm.
   - `MinimumClass_Enforced` becomes `AcceptedSet_Enforced`. When the accepted set is disjoint from `Broken`, a single receipt under a broken algorithm fails, and so does a chain verified from a genesis key under a broken algorithm, including one that rotates to an attacker's key under an accepted algorithm.
   - `Downgrade_Detected` and `RotateBack_Detected` cover any rotation to an algorithm that isn't a permitted successor, including a hybrid-genesis chain rotating to `ed25519`.
   - A new check, `CheckpointAlgorithm_Enforced`: a checkpoint signed with an algorithm other than the one active at its sequence fails.
   - The expected-SAT fork `run` stays: a fork before a rotation survives without an external anchor or migration trust anchor, whichever algorithm is broken.
7. **Spec text (§8).** §4.3.3 and §7.3.7 carry the successor relation with the allow-list. §7.3.7 and §7.8 steps 2–3 use the accepted set where §8 lists the minimum class. §7.8 defines the migration trust anchor as a chain position (item 3), without limiting where a verifier obtains it. The spec text defines the configuration: per-issuer sets, the default, and the error for an empty set or unknown tag. It may define named presets, such as "every post-quantum algorithm on the allow-list", if each preset expands to a fixed list of tags when the verifier is configured. This ADR's references to the minimum class read as follows:
   - "a post-quantum minimum class" and "sets the issuer's minimum class to post-quantum" (§5's last paragraph, §6, *Consequences*) mean an accepted set that excludes `ed25519`;
   - every other "minimum class" (§5, §8, the note after open decision 1's options) means the accepted-algorithm set.
8. **Vectors (*Consequences*).** The minimum-class, downgrade and rotate-back vectors are replaced by:
   - a classical chain and a classical single receipt, rejected under a set without `ed25519`;
   - an Ed25519 → hybrid chain under a set without `ed25519`: rejected when verified from its Ed25519 genesis key, including when the rotation hands over to an attacker-chosen hybrid key, and accepted from a migration trust anchor at the rotation or at a later position;
   - a hybrid-genesis chain rotating to `ed25519`, rejected under the default set;
   - a rotation back to an algorithm the chain has left, rejected;
   - a migration trust anchor whose receipt hash doesn't match the chain at its sequence, rejected;
   - an Ed25519 checkpoint for a sequence where the chain is on the hybrid, rejected;
   - a verifier configured with an empty set or an unknown tag, failing.

   A vector that retires a post-quantum algorithm needs a second one on the allow-list. It is added with that algorithm.

**Costs, accepted.**

- A relying party that wants "post-quantum only" lists the algorithms and updates the list when one is added. Presets reduce this, but each expands to a fixed list.
- Each new algorithm needs its place in the successor relation decided in the spec text.
- A relying party that drops an algorithm needs migration trust anchors for chains that started on it. Under the class ordering it was unclear whether a migrated chain still verified from its Ed25519 genesis key under a post-quantum minimum. Here it doesn't.
- An issuer that leaves an algorithm can't return to it within one chain. It starts a new chain instead.
- The formal model's adversary has a larger search space, so checks may take longer to run.

**Not changed by this amendment.**

- Allow-list dispatch (§1), the starting algorithm from the key (§2), migration through `key_rotated` and the Ed25519 reuse check (§3). Migration stays one-way.
- The migration trust anchor's purpose and the hash-linkage requirement (§5); checkpoint `ctx` separation and sink-time ordering (§6).
- Decision 1, the ML-DSA-65 + Ed25519 composite. The evidence note (§1, §5) found no reason to revisit it.

**Revisit trigger.** When a second post-quantum signature algorithm is proposed for the allow-list, decide its place in the successor relation, check that these rules cover retirement of either algorithm, and add the retirement vector.

### 2026-12-05: Amendment: SLH-DSA co-signed checkpoints (revises §6)

**Status of this amendment:** *Proposed.* It builds on the accepted-algorithm-set amendment above. Sources: [evidence note](discussions/0040-pq-evidence-2026-12.md), §4 and §5.

**Problem.** §6 has the daemon sign checkpoints with the chain's active key. A checkpoint therefore stays authentic only while the algorithm it backs up does.

- After a break of the active algorithm, an attacker can forge checkpoints as easily as receipts. §6 handles this with sink-assigned time: an older checkpoint counts only if its sink dated it before the migration was anchored. That evidence comes from the sink. The signature adds nothing to it.
- Only sinks with sink-controlled ordering or timestamps (ADR-0015) can supply that evidence. The file, git and syslog sinks that ship today are references, only as tamper-evident as the storage under them. The production adapters are #484, which isn't built.
- *Consequences* already records the result: the migration's security is coupled to #484, and a fork before the migration point survives without an external anchor or a migration trust anchor.

**Why.** The case rests on the design of §6 and holds without any recent report.

- A backstop that fails together with the thing it backs up adds little. Checkpoint signatures need an algorithm whose failure is independent of the chain's.
- SLH-DSA (FIPS 205) is a stateless hash-based signature. Its security rests on properties of its hash function. With the SHA-2 parameter sets, that is the same hash family the chain already depends on through SHA-256 linkage, and that Ed25519 uses internally. If SHA-2 broke, the chain would be lost whatever signed the checkpoints. SLH-DSA-SHA2 therefore adds no assumption the protocol doesn't already make.
- SLH-DSA's costs, large signatures and slow signing, are prohibitive per receipt and acceptable for checkpoints at a separate cadence.

**Decision.**

1. **Co-signature.** An issuer may hold an **SLH-DSA checkpoint key**, separate from its chain signing key. At the SLH-DSA cadence (item 4), the daemon signs a checkpoint with the chain's active key as §6 requires and also with the SLH-DSA checkpoint key. Both are detached signatures over the same canonical checkpoint body.
   - The SLH-DSA key signs checkpoints only, under a `ctx` string distinct from every receipt and checkpoint `ctx`. It never signs receipts and is never a rotation algorithm, so it is outside the allow-list, the accepted-algorithm set and the successor relation.
   - Other checkpoints carry the active-key signature alone and follow §6 unchanged.
2. **Parameter set: SLH-DSA-SHA2-192s.** Category 3, matching ML-DSA-65 in decision 1, and following CIRG's advice to choose the highest level an application can support (evidence note §1). The "s" sets trade slower signing for smaller signatures, which suits an artifact that is stored and copied but signed rarely. The SHA2 sets are chosen over SHAKE for the reason under *Why*.
3. **Verification.** A verifier MAY be configured with an issuer's SLH-DSA checkpoint key. When it is:
   - a checkpoint that carries an SLH-DSA signature counts only if both signatures verify: the SLH-DSA signature under the configured key, and the active-key signature under §6 and the accepted-algorithm-set rules. Forging such a checkpoint requires breaking both algorithms;
   - a checkpoint whose SLH-DSA signature verifies is exempt from §6's sink-time condition. Sink-time ordering between conflicting checkpoints stays as §6 states it;
   - such a checkpoint at sequence `s` fixes the chain from genesis through `s` by SHA-256 hash linkage, in the way a migration trust anchor does (§5). A chain whose receipt at `s` doesn't hash to the checkpoint's `receipt_hash` MUST fail;
   - such a checkpoint is a migration trust anchor as the accepted-algorithm-set amendment defines it (item 3). Its `(chain_id, sequence, receipt_hash)` is the anchor's position, and verification can start from it with the key active at `s`. That amendment leaves the anchor's source outside the spec, so this use needs no spec change.

   Removing the SLH-DSA signature from a checkpoint leaves an ordinary §6 checkpoint, so stripping gains an attacker nothing. A verifier with no SLH-DSA key configured ignores the co-signature and applies §6 as written.
4. **Cadence.** SLH-DSA signing runs on its own cadence, separate from `--checkpoint-cadence`, whose default is every receipt. The default is time-based, for example hourly; the implementation pins the value. The daemon also co-signs the checkpoint at every `key_rotated` receipt and at graceful shutdown. Signing runs off the receipt commit path. It takes about 0.2 s natively (see *Checked*), so it shouldn't hold up the emitter's queue of ordinary checkpoints either.
   - Co-signed checkpoints go only to sinks that accept records of their size: file, git, and the production adapters (#484). The `syslog:` sink receives the ordinary §6 checkpoint without the co-signature. A co-signed checkpoint is about 22 KB, which local syslog transports reject or truncate (see *Checked*), and a truncated record is worse than none.
5. **Key binding.** The binding between an issuer and its SLH-DSA checkpoint key MUST NOT rest on the chain's signature algorithm. That rules out a receipt or a checkpoint signed by the chain key as the only evidence of the binding. Acceptable sources:
   - configuration supplied out of band, as for a migration trust anchor;
   - a key registration record written anchor-first (ADR-0015) to a sink with sink-controlled time. The sink-assigned time then shows the key existed before a break.

   A replacement SLH-DSA key is distributed the same way as the first. A handover record signed by the outgoing SLH-DSA key is left to the implementation design.
6. **Scope and timing.**
   - Checkpoints are defined by ADR-0008, ADR-0015 and `sdk/go/checkpoint`, not by the spec. This amendment changes no spec text and no receipt, and keeps ADR-0008's freeze: nothing in a receipt refers to a checkpoint or its keys. The §8 spec text therefore doesn't wait on it (decided 2026-12-06).
   - Only Go touches checkpoints: the daemon, the `obsigna` CLI and the Go/WASM web verifier. TypeScript and Python are unaffected.
   - Co-signing doesn't depend on §8. It can ship for today's Ed25519 chains, which then keep their history up to the latest co-signed checkpoint after an Ed25519 break, whether or not they ever migrate.
   - Implementation needs an SLH-DSA implementation for Go that passes AGENTS.md's dependency rules: circl's `sign/slhdsa`, inside the circl module the Go SDK already depends on, or Go's standard library once [golang/go#64537](https://github.com/golang/go/issues/64537) lands. Decided 2026-12-06: circl's `sign/slhdsa`, with cross-implementation vectors against OpenSSL in CI. *Checked* records the basis. Move to the standard library when it ships SLH-DSA (*Revisit trigger*).
7. **Formal model (§7).** Add an SLH-DSA checkpoint key that no algorithm break lets the adversary forge (the model already assumes SHA-256 holds), and a check, `CoSignedCheckpoint_FixesHistory`: with the chain's algorithms broken and an SLH-DSA co-signed checkpoint at `s`, a fork at or before `s` fails. The expected-SAT fork `run` gains the condition "and no co-signed checkpoint at or after the fork point".
8. **Vectors.** Go checkpoint vectors, since checkpoints are Go-only:
   - a co-signed checkpoint that verifies;
   - each signature broken in turn, rejected;
   - a co-signed checkpoint with its SLH-DSA signature stripped, treated as an ordinary §6 checkpoint;
   - an SLH-DSA signature under a key other than the configured one, rejected;
   - a fork before a co-signed checkpoint's sequence, rejected;
   - a chain verified from a co-signed checkpoint after its migration rotation, accepted.

**Costs, accepted.**

- A second key per issuer to generate, protect, back up and distribute out of band.
- Size: an SLH-DSA-SHA2-192s signature is 16,224 bytes, about 21.6 KB as unpadded base64url. At an hourly cadence that is roughly 520 KB per chain per day in each sink.
- The SLH-DSA key lives on the daemon host beside the chain key. Co-signing defends against a break of the chain's algorithm. It doesn't defend against compromise of the host, which remains the job of sinks the daemon can't rewrite (ADR-0015, #484).
- Older checkpoint readers decode the co-signature fields as unknown and ignore them. They see an ordinary §6 checkpoint, which is safe, but they gain nothing from the co-signature.

**Alternatives considered.**

- **Stateful hash-based signatures (LMS, XMSS; NIST SP 800-208).** They have smaller signatures and faster signing. Reusing a one-time key state allows forgery, and SP 800-208 requires key generation and signing inside a hardware module that doesn't export the private key. Daemon keys are backed up and restored like any file, which makes state reuse a realistic failure. Rejected.
- **SLH-DSA on every receipt.** It would cost about 16 KB and slow signing per receipt, and need SLH-DSA in TypeScript and Python, where pyca has none. Rejected.
- **SLH-DSA alone on checkpoints, dropping the active-key signature.** It loses the binding to the chain's key and makes SLH-DSA a single point of failure. Co-signing needs both broken. Rejected.
- **Rely on production sinks alone (#484).** They remain the defence against host compromise, and this amendment doesn't replace them. They don't help a checkpoint that lives in an operator-writable file or that a third party copied, and they aren't built. Kept, alongside this.

**Checked on 2026-12-06.** Measurements used circl v1.6.5, the version the Go SDK already pins, with ephemeral in-memory keys.

- **Sizes.** SLH-DSA-SHA2-192s gives a 48-byte public key and a 16,224-byte signature (21,632 characters as unpadded base64url). circl's parameters for the set (n = 24, h = 63, d = 7, h′ = 9, a = 14, k = 17) give 16,224 bytes by FIPS 205's signature-size formula, and the measured output matches.
- **Conformance and interoperability.**
  - circl's `sign/slhdsa` implements FIPS 205 with the `ctx` parameter. Its NIST ACVP test vectors (keyGen, sigGen, verify) pass.
  - A circl signature with a non-empty `ctx` verifies in Node 24.15 (`node:crypto` on OpenSSL 3.5.5), using an SPKI with the id-slh-dsa-sha2-192s OID (2.16.840.1.101.3.4.3.22). A wrong `ctx` is rejected by both.
- **Timing.** On an Apple M5 Pro, native signing takes about 0.21 s and verification about 0.2 ms. Built for `js/wasm` and run under Node, signing takes about 2.0 s and verification about 1.7 ms, so the web verifier can check co-signed checkpoints. Even a tenfold slower host keeps signing in seconds, which an hourly cadence absorbs.
- **Syslog.** Go's `log/syslog` sends to the local socket as a datagram first. On macOS the local datagram limit (`net.local.dgram.maxdgram`) is 2,048 bytes, and a test against a private socket returned `message too long` above that. rsyslog's default `maxMessageSize` is 8 KB, and it truncates longer messages ([rsyslog docs](https://www.rsyslog.com/doc/rainerscript/global.html)). This is the reason for the sink rule in item 4.
- **circl's status.**
  - It is maintained. The latest release, v1.6.5, came out on 2026-08-05 and includes two `sign/slhdsa` robustness fixes from July 2026: a full read from a caller-supplied random source ([cloudflare/circl#634](https://github.com/cloudflare/circl/pull/634)), and no panic on an out-of-range pre-hash ([cloudflare/circl#647](https://github.com/cloudflare/circl/pull/647)).
  - No third-party audit of its SLH-DSA code, and no CAVP validation, was found. The 2026 zkSecurity review of circl covered other packages.
  - Its README calls the library experimental and advises "caution before using this library in a production application".
  - Its published advisories don't involve SLH-DSA.

What the circl findings mean for the risk: a co-signed checkpoint must pass both signatures. A circl flaw that accepted forged SLH-DSA signatures would, before a break, leave a checkpoint no weaker than §6 makes it today. After a break of the chain's algorithm, the sink-time exemption and the starting-point use in item 3 rest on SLH-DSA alone, and that is where such a flaw would matter. Cross-implementation vectors against OpenSSL, as in the interoperability check above, reduce that risk but don't remove it.

**Still open.**

- Measure signing on the daemon's actual deployment hardware before pinning the default cadence.

**Revisit trigger.**

- Go ships SLH-DSA in its standard library: move from circl.
- A published attack on SLH-DSA or on SHA-2, or a revision of FIPS 205.

## Related ADRs

- ADR-0001: Ed25519 for receipt signing (makes agility a v1 prerequisite).
- ADR-0007: DID method strategy (`did:key` multicodec for hybrid keys).
- ADR-0012: payload disclosure (HPKE suite agility; Phase 1).
- ADR-0015: key rotation, `KeySource`, external anchoring (migration point; the anchor backstop).
- ADR-0021: spec and context versioning.
- ADR-0039: formal verification (model extension).
