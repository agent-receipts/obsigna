# Threat Model

**Status:** Current. The daemon architecture from [ADR-0010](adr/0010-daemon-process-separation.md) (daemon process separation) is shipped — the MCP proxy and the hook are thin emitters that hold no key, and `obsigna-daemon` is the sole signer. Claims that depend on not-yet-shipped pieces of [ADR-0015](adr/0015-key-rotation-byok-anchoring.md) (production external-anchor adapters, checkpoint anchoring, and HSM/KMS key custody) are flagged inline and summarised under [Current implementation status](#current-implementation-status) below. For the full deployment spectrum behind these boundaries — in-process SDK signing through HSM/KMS custody — see the [Trust Model](https://agentreceipts.ai/specification/trust-model/) page.

**Audience:** Security leads evaluating Agent Receipts for their environment, white-hat reviewers probing the system, and compliance teams writing audit narratives. The intent is that trust assumptions are stated upfront — not discovered.

## Trust boundaries

The trust anchor is the **agent-receipts daemon**. The daemon runs as its own OS user, is sole owner of the signing keys and the SQLite receipts database, and is the only thing that canonicalizes (RFC 8785) and signs receipts. Emitters (the MCP proxy, the OpenClaw plugin, SDK consumers) become thin event producers that fire-and-forget over a local IPC socket.

The **agent process is untrusted with respect to the receipt chain.** It cannot read the signing key, cannot write the database, cannot canonicalize, and cannot construct a signature. The peer credentials of the connecting emitter are captured by the daemon at the OS level (`SO_PEERCRED` on Linux, `LOCAL_PEERCRED` / `LOCAL_PEEREPID` on macOS, named-pipe APIs on Windows). The agent's self-asserted identity is not trusted; peer attestation is what makes the audit meaningful.

### Trust still rests on

- **The host OS.** Process isolation, filesystem permissions, and user/group separation are how the daemon's exclusivity over the signing key is enforced.
- **The init system.** systemd, launchd, and the Windows Service Manager are responsible for starting the daemon as the right user with the right permissions and for restarting it on crash.
- **The daemon binary.** Supply-chain integrity of the daemon binary itself is out of scope for this document; tracked separately (see [#151](https://github.com/agent-receipts/obsigna/issues/151)).
- **User/group separation between emitter and daemon.** Emitters run as the agent user; the daemon runs as `agentreceipts`. The DB is `0640` owned `agentreceipts:agentreceipts-read`; the public key is `0644` world-readable. If those modes are violated by misconfiguration, the daemon's exclusivity property collapses.
- **Honest system clock.** Replay detection via timestamps and the temporal ordering of rotation events both assume the host clock is honest. An attacker who controls the clock can backdate events; the chain hash protects ordering relative to other receipts but cannot, on its own, attest to wall-clock truth.
- **Classical hardness of elliptic-curve discrete logarithms.** Ed25519 signatures and X25519 disclosure envelopes are sound only while no cryptographically relevant quantum computer exists. See [Quantum adversary](#quantum-adversary) for what changes when one does.
- **The external anchor sink, when configured.** The post-compromise integrity guarantee (see [What we explicitly claim](#what-we-explicitly-claim)) is conditional on an operator-configured external sink that the daemon does not control. Without an anchor, post-compromise integrity remains aspirational.

## What we explicitly claim

> Receipts are cryptographically tamper-evident. Mid-chain modifications, deletions, reorderings, and replays are detected by signature verification and hash-chain checks. The chain's historical integrity survives daemon-key compromise **if and only if rotation events and periodic checkpoints are anchored to a sink the daemon does not control.** Without that anchor, an attacker who compromises the daemon can forge a clean tail or a clean rotation history that is indistinguishable from a real one. With it, history is fixed and the worst the attacker can do is forge *future* receipts under the compromised key — which the next anchored rotation or checkpoint will surface.

This claim is made against a classical adversary. Against a quantum adversary, Ed25519 signatures are forgeable, and the claim reduces to what the external anchor alone can prove (see [Quantum adversary](#quantum-adversary)).

The conditional is load-bearing. ADR-0015 specifies the [`KeySource` interface](adr/0015-key-rotation-byok-anchoring.md), the rotation event schema, and the external anchor write contract that this guarantee depends on.

## In-scope threats — what receipts protect against

### Tampered receipts

A receipt whose canonical bytes are modified after signing fails Ed25519 verification. RFC 8785 canonicalization (ADR-0002) ensures bit-stable inputs to the signature, so re-serialisation does not produce false positives. Verifiers reject modified receipts.

### Missing receipts (gap detection)

Receipts carry a monotonic `seq` field. Verifiers check for sequence-number gaps. Two emitter-side failure modes are distinguished by ADR-0010:

- **Daemon not running.** Events drop silently — by definition there is no daemon to record the gap. Operators detect this via service-manager status and the absence of fresh receipts.
- **Daemon backpressured.** Emitters track local drop counts and flush them with the next successful event. The daemon synthesises an `events_dropped` receipt into the chain so backpressure drops are visible.

### Reordered receipts

The hash chain (`prev_hash` linking each receipt to its predecessor) makes any reordering detectable. A verifier replaying the chain will fail to recompute the expected hash if receipts are reordered.

### Replayed receipts

Sequence numbers and `ts_recv` timestamps catch replay. The daemon assigns `ts_recv` authoritatively (the emitter's `ts_emit` is advisory only), so an attacker cannot replay an old receipt with a fresh timestamp without breaking the signature.

Replay detection assumes an honest host clock — see [Trust still rests on](#trust-still-rests-on).

### Compromised agent process

A compromised agent process is now a defended threat, not an admitted gap. The agent cannot read the signing key (it lives in the daemon's address space, owned by a different OS user), cannot write the database (filesystem permissions deny it), and cannot canonicalize or sign. The worst a compromised agent can do is **lie about its own actions in the events it sends** — but the daemon attests the agent's PID/UID/exe path independently, so the lie is recorded alongside ground truth. A third-party verifier can rely on that only if it knows the signing key is daemon-held (see [Current implementation status](#current-implementation-status)).

### Tail truncation

An attacker who compromises the daemon can drop the most recent N receipts and present a clean prefix. Chain verification alone cannot detect this — the truncated chain is internally consistent.

**Mitigation: external anchor checkpoints (ADR-0015 Phase B, closing the ADR-0008 §2 truncation gap), shipped end-to-end.** The daemon emits small Ed25519-signed checkpoints — `{chain_id, sequence, receipt_hash, timestamp}` — to one or more operator-configured append-only sinks (`--checkpoint-anchor`: `file:`, `git:`, `syslog:`) every `--checkpoint-cadence` receipts, with a forced checkpoint on graceful shutdown. `receipt_hash` commits to the chain HEAD, so `obsigna verify --against-anchor` detects truncation when the anchored head sits ahead of the store head — a mismatch on `sequence` or `receipt_hash` (the out-of-band verification is ADR-0008 §3). The checkpoint is out-of-band and additive: it never touches the receipt schema, the hash chain, or the issuer DID (the ADR-0008 anchoring freeze). The available sinks are dependency-free *reference* adapters (a plain file is only as append-only as the filesystem around it); production-grade sinks (S3 object-lock, transparency log, SIEM ingest) are still landing.

### Forged rotation history

An attacker who compromises the daemon could rewrite the chain's rotation events to retire the legitimate signing key in favour of an attacker-controlled one, then forge subsequent history. Chain verification cannot detect this if the rotation events themselves are forged — the chain is internally consistent and the new key signs everything after the (forged) rotation.

**Mitigation: external anchor for rotation events (ADR-0015 Phase A).** Every `key_rotated` receipt is mirrored to the external sink immediately after it is appended to the local chain. A rotation history that the anchor does not corroborate is rejected. This is the load-bearing reason the conditional in [What we explicitly claim](#what-we-explicitly-claim) names rotation anchoring explicitly.

### Sensitive data in storage

Action parameters are committed via `parameters_hash` by default (privacy-preserving, tamper-evident). Operators who need on-demand forensic recovery enable [ADR-0012](adr/0012-payload-disclosure-policy.md) parameter disclosure: the daemon encrypts elected parameters into a separately-keyed HPKE envelope (`action.parameters_disclosure`) inside the signed receipt body, and an offline responder recovers them with the matching private key (SDK `DecryptDisclosure`). **Both the daemon-side sealing and the responder-side decryption are shipped.** The forensic decryption key lives with the responder, not the daemon — so the daemon (and therefore a compromised daemon) cannot decrypt past disclosures.

Tool **output/response is committed via `response_hash`**, and operators who enable response disclosure (`--response-disclosure`, ADR-0012, spec v0.6.0+) have the daemon seal elected responses into an `outcome.response_disclosure` HPKE envelope addressed to the same forensic key — the offline responder recovers them with `obsigna receipt disclose --response` (SDK `DecryptResponse`). **Both the daemon-side sealing and the responder-side decryption are shipped**, closing the input/output asymmetry previously tracked in [#819](https://github.com/agent-receipts/obsigna/issues/819). As with parameters, `response_hash` remains the authoritative tamper-evidence commitment, and the daemon cannot decrypt past disclosures (the forensic private key lives with the responder).

Disclosure confidentiality rests on X25519 today, so envelopes are exposed to harvest-now-decrypt-later. See [Quantum adversary](#quantum-adversary).

Plaintext secrets in receipts are forbidden by policy (see [AGENTS.md security section](../AGENTS.md)).

## Quantum adversary

A cryptographically relevant quantum computer (CRQC) breaks the elliptic-curve primitives the protocol uses today and leaves the hash and symmetric primitives essentially intact. None of the mitigations below has shipped yet. They are tracked in the post-quantum migration epic [#32](https://github.com/agent-receipts/obsigna/issues/32).

### Forgery of Ed25519 receipt signatures

Shor's algorithm recovers an Ed25519 private key from its public key, and public keys are by design distributed to verifiers (and carried inline in `key_rotated` events). Once that is possible, an adversary can sign arbitrary receipts under any existing issuer key. That includes back-dated history, a forged tail, and a forged `key_rotated` event that hands the chain to a key the adversary controls. Chain verification can't tell such a chain from the real one, because every signature verifies.

**Mitigation status: not yet shipped.**

- A signature-agility mechanism with a one-way downgrade rule (ADR-0040, accepted; [#1210](https://github.com/agent-receipts/obsigna/issues/1210)) and a hybrid Ed25519 + ML-DSA signing profile ([#1211](https://github.com/agent-receipts/obsigna/issues/1211)) protect receipts signed *after* a chain migrates.
- Neither can protect history signed only with Ed25519. For pre-migration chains, the durable evidence is the **external anchor**: rotation events and checkpoints written, before a CRQC exists, to a sink whose integrity doesn't depend on a classical signature (S3 object-lock, a widely witnessed transparency log; [#484](https://github.com/agent-receipts/obsigna/issues/484)). An anchor entry is itself an Ed25519-signed checkpoint, so once a CRQC exists its signature proves nothing. What still holds is that the sink fixed the entry at a known time and nobody could rewrite it.
- The shipped `file:` / `git:` / `syslog:` reference sinks are only as immutable as the host they live on. They don't provide this property against an adversary who can also write to the sink.

### Harvest-now-decrypt-later against disclosure envelopes

ADR-0012 parameter and response disclosure envelopes use HPKE with X25519 (`hpke-x25519-hkdf-sha256-aes-256-gcm`). The ciphertext lives inside signed receipts that are stored, exported, and shared with auditors. An adversary who keeps a copy today can decrypt it once a CRQC exists, without ever touching the forensic private key. This is the most time-sensitive quantum exposure in the protocol, because ciphertext that has left the store can't be recalled or re-sealed. The daemon can't decrypt past envelopes, by design.

**Mitigation status: not yet shipped.** A hybrid X25519 + ML-KEM-768 HPKE suite is planned ([#1209](https://github.com/agent-receipts/obsigna/issues/1209)). When it ships, the X25519-only suite becomes decrypt-only. **Disclosures sealed before the upgrade stay exposed permanently.** Operators with long confidentiality horizons should weigh this before enabling disclosure on data that has to stay secret past a plausible CRQC timeline.

### RFC 3161 timestamp tokens are not quantum-durable

RFC 3161 trusted timestamps (spec §7.7, planned for v1.5 in [#482](https://github.com/agent-receipts/obsigna/issues/482)) are signed by the timestamping authority with RSA or ECDSA. A token is evidence of time only while the TSA's signature can't be forged. Once a CRQC exists, an adversary can mint back-dated tokens, so a TSA token on its own is **not** long-term evidence that a receipt existed at a given time. Durable time evidence needs either renewal before the TSA's algorithm falls (for example archive timestamps in the style of RFC 4998 Evidence Record Syntax, under a post-quantum TSA) or an external anchor with the immutability property above. Which approach #482 adopts is still open.

### What stays sound

- **SHA-256** (chain linkage, `parameters_hash`, `response_hash`, key fingerprints). Grover's algorithm only roughly halves preimage security (about 128 bits remain), and quantum collision search gives no practical advantage over classical. No change is planned.
- **AES-256-GCM, HKDF-SHA256, and Argon2id** (the mcp-proxy at-rest encryption in ADR-0016, and the symmetric half of HPKE). Their security margins remain adequate.

## Out-of-scope threats

### Compromised daemon process / daemon-user filesystem access

**Refined as bounded, not total.** An attacker who gains code execution as the daemon user, or who reads the daemon's filesystem (signing key, DB), can:

- Forge **future** receipts under the current signing key.
- Force a key rotation to an attacker-controlled key.

What they cannot do, **provided rotation events and checkpoints are anchored externally** (ADR-0015):

- Rewrite the chain's history without that rewrite being inconsistent with the external anchor.
- Forge a rotation history that the anchor did not see.
- Truncate the tail without the next checkpoint catching the regression.

Without an external anchor, daemon compromise is total — chain history can be rewritten freely. The anchor is what bounds the blast radius.

### Compromised root

If the attacker is `root`, all OS-level isolation properties are off the table. The daemon's user/group separation, file permissions, and peer-credential capture all assume the kernel is honest and the root user is not the adversary. Out of scope.

### Colluding MCP client that bypasses the proxy

If the MCP client is compromised in a way that lets it talk to the upstream MCP server *without going through the proxy at all*, there is no event emitted and no receipt to sign. The audit trail can only witness traffic that passes through the proxy. Out of scope; addressed structurally by deployments where the operator controls the client configuration and the network path.

### Lying MCP client / TOCTOU between model and proxy

A compromised MCP client that *does* relay through the proxy but constructs **different payloads for the model versus the proxy** is outside the trust boundary. The receipt witnesses what the client sent through the proxy; if the client showed the model a different prompt or different tool arguments before sending a sanitised version on to the proxy, the receipt records the sanitised version, not what the model actually saw.

This is distinct from the colluding-client case above. A colluding client bypasses the proxy entirely (no receipt at all). A lying client emits receipts that look correct but do not reflect what the model received. Detecting this requires attestation on the model-facing side of the client, which is out of scope for the proxy/daemon and tracked elsewhere as a transparency / model-input-attestation problem.

### Network-level attacks on localhost

The IPC transport between emitter and daemon is a Unix domain socket (Linux/macOS) or a named pipe (Windows). TCP loopback is explicitly rejected by ADR-0010. Network-level attacks (ARP spoofing, localhost MITM via raw sockets) require kernel-level access and reduce to the compromised-root case.

### Supply-chain compromise of the daemon binary

A malicious daemon binary can do anything. Out of scope here; tracked separately at [#151](https://github.com/agent-receipts/obsigna/issues/151) (binary signing, reproducible builds, distribution channel hardening).

## Current implementation status

The daemon architecture is shipped. The MCP proxy and the PostToolUse hook are thin emitters: they hold no Ed25519 key, generate none, and contain no signing path at all — they send event frames over a Unix socket to `obsigna-daemon`, which is the sole signer and the sole writer of the store. Peer credentials are captured via `SO_PEERCRED` / `LOCAL_PEERCRED` at `accept()` (before any frame is read) and recorded in the signed `action.peer_credential`. The daemon refuses to load a signing key whose file mode grants any group or world access and opens it `O_NOFOLLOW`. So the **compromised-agent defence above is shipped, not aspirational**, for the daemon-mediated deployment.

In-process SDK signing still exists — but as a deliberate deployment model, not a footgun. An operator who trusts the agent host and only needs tamper-evidence against downstream parties may choose it for its portability, accepting that code execution in the agent can forge receipts in that model. The daemon deployment is the default precisely for operators who must defend against a compromised agent. The full spectrum is documented on the [Trust Model](https://agentreceipts.ai/specification/trust-model/) page; this threat model describes the daemon deployment unless stated otherwise.

What remains partial — and therefore bounds the claims above:

- **External anchoring is shipped with reference-grade sinks.** Key rotation and anchor-first rotation writes are implemented, and checkpoint anchoring for tail-truncation detection now ships end-to-end — the daemon emits signed chain-HEAD checkpoints (`--checkpoint-anchor`) and `obsigna verify --against-anchor` fails on truncation (ADR-0015 Phase B checkpoint anchoring, verified via the ADR-0008 §3 out-of-band check). The available sinks (`file:`, `git:`, `syslog:`) are dependency-free *reference* adapters (a plain file is only as append-only as the filesystem around it); production-grade adapters (S3 object-lock, transparency log, SIEM ingest) are **not yet shipped**. So the post-compromise integrity guarantee in [What we explicitly claim](#what-we-explicitly-claim) remains conditional on configuring a qualifying external sink, and that adapter ecosystem is still landing.
- **HSM / cloud-KMS key custody is not yet shipped.** The `KeySource` interface is in place and the file-backed adapter is the default; PKCS#11 and KMS backends (ADR-0015 Phase C) are designed but unimplemented. Against a host-level compromise, the file-backed key is readable by the daemon user — see [Compromised daemon process](#compromised-daemon-process--daemon-user-filesystem-access).
- **Third parties cannot check the signing deployment from the receipts.** The compromised-agent defence holds for a daemon deployment, but nothing in a receipt proves the daemon signed it. `issuer.type`, the daemon's `issuer.id` and `action.peer_credential` are ordinary signed fields that an in-process signer can set to the same values. A verifier gets the daemon's guarantees only if it knows, out of band, that the signing key is daemon-held. Spec 0.7.0 §7.10 makes this rule explicit; a mechanism that binds custody to the key itself is deferred ([#1206](https://github.com/agent-receipts/obsigna/issues/1206)).
- **No post-quantum protection is shipped.** Signing is Ed25519 only, and disclosure is X25519 HPKE only. See [Quantum adversary](#quantum-adversary) for the exposure and [#32](https://github.com/agent-receipts/obsigna/issues/32) for the migration plan.
- **Forensic parameter disclosure (ADR-0012) is wired in the daemon.** When a forensic public key is configured, the daemon pipeline encrypts elected parameters into an HPKE envelope addressed to that key; the matching private key lives with the offline responder, not the daemon. This is no longer an open gap.

## Mitigations and roadmap

| Concern | ADR | Issue | Status |
|---|---|---|---|
| Daemon process separation (signing/storage isolation from agent) | [ADR-0010](adr/0010-daemon-process-separation.md) | [#236](https://github.com/agent-receipts/obsigna/issues/236) | Accepted; shipped — MCP proxy and hook are keyless emitters; the daemon is the sole signer |
| Key rotation, BYOK, external anchoring | [ADR-0015](adr/0015-key-rotation-byok-anchoring.md), [ADR-0008](adr/0008-response-hashing-and-chain-completeness.md) | [#307](https://github.com/agent-receipts/obsigna/issues/307) (PR [#319](https://github.com/agent-receipts/obsigna/pull/319)) | Accepted; rotation + anchor-first writes + checkpoint anchoring (truncation detection, ADR-0015 Phase B) shipped with file/git/syslog reference sinks; production anchor adapters (S3 object-lock, transparency log, SIEM) & HSM/KMS (Phase C) pending |
| DID-based identity for issuer/key resolution | [ADR-0007](adr/0007-did-method-strategy.md) | [#46](https://github.com/agent-receipts/obsigna/issues/46) | Proposed |
| Post-quantum migration: signing, disclosure, anchoring | ADR-0040 (accepted; amendments proposed); `KeySource` in ADR-0015 is algorithm-agnostic by design | [#32](https://github.com/agent-receipts/obsigna/issues/32) (epic): [#1209](https://github.com/agent-receipts/obsigna/issues/1209) hybrid KEM disclosure, [#1210](https://github.com/agent-receipts/obsigna/issues/1210) agility, [#1211](https://github.com/agent-receipts/obsigna/issues/1211) hybrid ML-DSA signing, [#484](https://github.com/agent-receipts/obsigna/issues/484) production anchor | Planned: disclosure and agility for v1, hybrid signing for v1.5 |
| Supply-chain integrity of the daemon binary | — | [#151](https://github.com/agent-receipts/obsigna/issues/151) | Tracked |
| Key file permission hardening | — | [#156](https://github.com/agent-receipts/obsigna/issues/156) | Tracked |

The `KeySource` interface in ADR-0015 is algorithm-agnostic by design — adding a post-quantum signing scheme later does not force a redesign of the interface, only a new adapter. This is the structural prerequisite for [#32](https://github.com/agent-receipts/obsigna/issues/32). The wire-level agility rules (allow-list dispatch on `proof.type`, a one-way downgrade rule) are the subject of ADR-0040.
