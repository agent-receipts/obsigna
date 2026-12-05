# OPERATIONS.md — Active work graph

> **Purpose.** This file is the operational source of truth for what is in flight, what is blocked, and what is next. Updated whenever a node's state changes. Read by humans and by agents.
>
> **Scope.** Captures the *active subgraph* of work: current foreground work, what is blocked on a decision, and what is next. Does not capture every open issue — most open issues are background, not blocking the current focus. Items enter this file when they become active; they leave it when they ship. Shipped work is collapsed into the dated ledger below, then drops off entirely; git history and the PRs remain the durable record.

---

## How to use this file

**Otto:** Open this first when starting a session. Scan `## Decisions blocked on Otto` first — those are foreground. Then scan `## Next farmable (computed)` — those are what can be dispatched to agents right now.

**Agent (Claude Code driver session):** Read this file. Compute the set of nodes where `state: open` AND all `depends_on` are `shipped` AND no node in `conflicts_with` is currently `in-flight`. From that set, surface to Otto any `blocked on otto` items first. If none, pick the node with the most dependents (clears the most downstream work). Execute the prompt referenced in its issue. On completion, update this file: set `state: shipped`, record the merged PR.

**Agent (subagent doing one node's work):** Read this file for context, but do not modify it. Your scope is one node's issue.

---

## Last updated

`2026-12-06` — **§8 now waits only on the accepted-algorithm-set amendment.** The SLH-DSA checkpoint amendment (#1250) changes no spec text, so it no longer gates §8. The accepted-algorithm-set amendment (#1249) now defines the migration trust anchor as a chain position, with its source outside the spec. Co-signed checkpoints therefore fit without a spec change. SLH-DSA will be implemented with circl `sign/slhdsa`.

`2026-12-05` — **ADR-0040 §8 spec text on hold; decision-3 amendment proposed.** A primary-source review covered the November 2026 structured-lattice results (Anthropic papers, CIRG assessment) and the 2026-12-02 ONCD/NSA/CISA statement. Its conclusion: ADR-0040's algorithm choice stands, but write two amendments before the §8 spec text. The first replaces the two-class minimum with an accepted-algorithm set, so a post-quantum algorithm can be retired. The second covers SLH-DSA-signed checkpoints, as a lattice-free backstop. Separately, an ADR-0040 amendment proposes shipping #1209 (hybrid KEM disclosure) ahead of v1 (#1248), because a hybrid holds whichever component fails and sealed envelopes can't be re-sealed. The accepted-algorithm-set amendment (#1249) and the SLH-DSA checkpoint amendment are now drafted too, stacked on #1248.

`2026-12-05` — **ADR-0040 accepted; spec 0.7.0 released.** The post-quantum design is decided (RFC 10073 composite proof profile, TS floor `node >=24.8.0`, hybrid KEM disclosure at v1), so the next foreground work is the ADR-0040 §8 spec and schema changes, which need Otto's approval. Spec 0.7.0 (ADR-0041 grant validity and scope, per-role `issuer.type`, §7.10 key custody, context v4) shipped with sdk/go 0.25.0, sdk-ts 0.18.0, sdk-py 0.17.0 and obsigna 0.32.0. The disclosure docs now carry the post-quantum caveat (#1246). The Post 3 milestone is retired (#1245).

`2026-11-25` — **Post-quantum migration reopens v1.** A quantum-exposure audit reopened #32 as an epic, with sub-issues #1208–#1211 and #484 linked. Two new v1 blockers follow from ADR-0001's "agility is a v1 prerequisite" and from harvest-now-decrypt-later exposure of disclosure envelopes: #1209 (hybrid KEM disclosure) and #1210 (ADR-0040 agility). The "declare v1" call below waits on them.

---

## Decisions blocked on Otto

- **ADR-0040 decision-3 amendment (proposed 2026-12-05, #1248).** Ship #1209 ahead of v1 with its own spec and context bump. Accept or reject it. Once accepted, the docs that say the hybrid suite "ships with v1" need updating: `docs/threat-model.md`, `ROADMAP.md`, the parameter-disclosure and agent-receipt-schema spec pages, and the daemon-setup page.
- **ADR-0040 amendments.** (1) The accepted-algorithm set (#1249): drafted and proposed 2026-12-05. The §8 spec text waits on it. It replaces the classical/post-quantum ordering in §4–§7 with a per-issuer set of accepted algorithm tags, so a post-quantum algorithm can be retired too. It also defines the migration trust anchor as a chain position, without limiting its source. Accept or reject it. (2) SLH-DSA co-signed checkpoints (#1250): drafted and proposed 2026-12-05. Checkpoints gain an optional second signature, SLH-DSA-SHA2-192s, from a separate key at a slower cadence, so they stay authentic after a break of the chain's algorithm. Accept or reject it. Checkpoints aren't in the spec, so this amendment changes no spec text. Decided 2026-12-06: §8 doesn't wait on it, and it can be accepted on its own schedule. Checks on 2026-12-06: sizes confirmed; circl v1.6.5 passes NIST ACVP vectors and interoperates with OpenSSL; signing takes ~0.2 s natively and verification works in WASM; co-signed checkpoints are too big for the syslog sink. circl is maintained but has no published SLH-DSA audit and calls itself experimental. Decided 2026-12-06: implement with circl `sign/slhdsa`, with cross-implementation vectors against OpenSSL.
- **ADR-0040 §8 spec and schema changes** — on hold until the accepted-algorithm-set amendment (#1249) is settled. ADR-0040 was accepted on 2026-12-05 (#1212). Its §8 lists the spec changes, each needing human approval: §4.3.3, §7.2, §7.3 step 2a, §7.3.7, §7.7 step 4, §7.8 steps 2–3, §10 items 2 and 8, plus `spec/schema/agent-receipt.schema.json` and `formal/chain-invariants/spec-pins.json`. They need a spec minor bump and a new JSON-LD context version (ADR-0021). The values the ADR leaves to the spec text: the `proof.type` name, the receipt and checkpoint `ctx` strings, the rotation algorithm tag, the composite key encoding and its SPKI OID, and the `did:key` multicodec (ADR-0007). This is the gate for all post-quantum code.
- **Declare v1.** No longer engineering-complete: it waits on #1209 and #1210. When those ship, what remains is a decision plus a release act:
  1. **Version-label call** — spec is at `0.7.0`, sdk/go `0.25.0`, sdk-ts `0.18.0`, sdk-py `0.17.0`, obsigna `0.32.0`. Decide what carries the 1.0 stamp: spec → 1.0.0 only / coordinated 1.0 across everything / positioning-only declaration keeping 0.x numbers.
  2. **v1 limitations statement** — mostly assembled already in `docs/threat-model.md`; consolidate the deferred gaps (v1.5: #482/#483/#484/#492/#731/#1211; v2: #481/#485; out-of-scope: #151) into one explicit "known limitations" note.
  3. **Announcement / positioning** — optional; no demo post is planned.
- **#803** rebrand leftover — data paths, OS user, and env vars still say `agent-receipts`. User-facing; needs a call on whether to break the path/env contract now (migration shim) or defer to a major.

---

## Active nodes (DAG)

- **Spec changes for ADR-0040** — `state: blocked`, `farmable: no` (waits on the accepted-algorithm-set amendment, #1249, then Otto, above). Depends on ADR-0040 (shipped, #1212).
- **#1210 — PQ Phase 2: signature algorithm agility** in all three SDKs, the daemon and the web verifier — `state: open`, `farmable: yes` once the spec changes merge. Depends on the spec changes. Must ship with the cross-SDK vectors ADR-0040 lists under *Consequences*. The issue title still says "open decisions"; retitle it.
- **#1209 — PQ Phase 1: hybrid X25519 + ML-KEM-768 disclosure suite** — `state: open`. Under ADR-0040 decision 3 it ships with v1. The proposed 2026-12-05 amendment would ship it ahead of v1, with its own spec and context bump. Before the spec text, verify the draft-ietf-hpke-pq status and codepoint, and native ML-KEM-768 support in all three SDK stacks.
- **#1243 — outside run of the grounded-tier corpus** — `state: waiting (external)`. stafordtituss (AMEP) runs `cross-sdk-tests/grounded_tier_vectors.json` on their side and reports differences on #1243, naming the corpus commit. Review each reported difference; open a separate issue only when one of us thinks it's real.

In-flight PRs: #1248 (ADR-0040 decision-3 amendment, evidence note); #1249 (ADR-0040 accepted-algorithm-set amendment, stacked on #1248); #1250 (ADR-0040 SLH-DSA checkpoint amendment, stacked on #1249).

---

## Recently shipped — ledger (`2026-11-25` → `2026-12-05`)

Collapsed record of closures that completed in this window. Detail lives in the PRs.

- **Spec 0.7.0 — RELEASED.** v0.6.0 spec backfill; per-role `issuer.type`, §7.10 key custody and JSON-LD context v4 (#1215); ADR-0041 grant validity and scope in the grounded-principal tier, implemented across SDKs (#1231) and finalised with 0.7.0 receipt emission (#1232); cross-SDK grounded-tier corpus of 83 cases with a committed generator (#1238), listed on the conformance page (#1241). The Pages environment now allows `spec-v*` tags.
- **Releases.** sdk/go 0.25.0, sdk-ts 0.18.0, sdk-py 0.17.0, obsigna 0.32.0, Homebrew formula bumped (homebrew-tap #138). The opencode plugin depends on sdk-ts ^0.18.0 (#1240) but isn't re-released.
- **Post-quantum migration.** Phase 0 docs (#1213, closes #1208); ADR-0040 accepted (#1212); disclosure docs caveat (#1246, closes #1244); `ROADMAP.md` drops Post 3 (#1245).
- **Tidy-ups.** Biome configs migrated to 2.6 (#1239); sdk-py ruff strict type-checking imports and GitHub Code Quality findings (#1242).
- **Interop.** AMEP's reading of the grounded-tier corpus reached 63 of 83 after two mapping corrections (#1207); its outside run continues on #1243.

---

## Background — not in the active graph but worth noting

- **Open follow-ups from the 0.7.0 work** — #1216 (verify-event reports `peer_credential` as daemon-attested whatever key signed; includes the key provenance deferred from #1206), #1218 (`TestTwoMCPProxySessionsConcurrent` flakes on macOS), #1220 (ADR-0038 D5 grounded-principal deployment gate).
- **ADR-0027 opensandbox cluster** (`adr-followup`) — #768 (mTLS provisioning), #770 (`parentChainRef` in daemon IPC), #771 (`incomplete_session` classification), #772 (host relay binary), #773 (in-sandbox AR proxy binary), #774 (upstream native emit hook to OpenSandbox). A coherent follow-on body of work; not yet sequenced into the DAG.
- **Reliability / storage** — #739 (finish cross-emitter integration coverage), #729 (cross-SDK SQLite WAL parity), #730 (daemon at-rest encryption posture), #731 (content-addressed off-chain payload + GDPR erasure), #762 (export receipt chains as OTLP traces).
- **Repo hygiene** — #767 (move `hook/` into `integrations/` to complete the grouping); delete merged branches on GitHub (#1212, #1245, #1246); decide whether to keep the `post3-blocker` label.

---

## Next farmable (computed)

As of `2026-12-06`: **no farmable code nodes.** The next foreground work is Otto's decision on the ADR-0040 decision-3 amendment, then the accepted-algorithm-set amendment (#1249), which gates the §8 spec text. The SLH-DSA checkpoint amendment (#1250) doesn't gate §8. #1210 becomes farmable once the §8 changes merge. #1209 becomes farmable once its timing is settled and its spec text is approved.

Small items an agent can pick up meanwhile: retitle #1210, #1218 (flaky macOS test), and the repo-hygiene items above.

The next *bodies* of work, once Otto sequences them, are background clusters that need breaking into nodes first:
- **v1.5 — regulated-industries readiness:** #482 (RFC 3161 TSA timestamp anchoring), #483 (key revocation), #484 (production-grade checkpoint sinks, also the quantum-durable backstop for pre-migration chains), #492 (regional TSA), #731 (content-addressed payload + GDPR erasure), #1211 (hybrid ML-DSA signing profile).
- **ADR-0027 opensandbox cluster:** #768/#770–#774.
- **Reliability / storage:** #739, #729, #730, #762.

Foreground decisions pending Otto: the three ADR-0040 amendments, #1248–#1250 (headline; #1249 gates §8), declare v1 (after #1209/#1210), #803 (rebrand leftovers).

---

## Update protocol

When a node ships:
1. Find the node block in this file.
2. Change `state: open` → `state: shipped`.
3. Add the merged PR number under `prs:`.
4. Add `artifacts:` if the work produced a durable URL or file.
5. Recompute the "Next farmable" section. (Move newly-unblocked nodes up if needed.)
6. Periodically, collapse fully-shipped closures into the "Recently shipped" ledger and let older ledger entries drop off — the DAG is for live work.

When a decision is made:
1. Move the item out of `## Decisions blocked on Otto`.
2. If it was `farmable: no`, change it to `farmable: yes` and add the prompt reference.
3. File any implementation issues spawned by the decision; add them as new nodes.

When a new issue is filed that's part of an active closure:
1. Add it as a new node with full schema.
2. Wire up `depends_on` / `conflicts_with`.
3. Add to "Next farmable" if it qualifies.

When an issue closes that *isn't* in this file (background work):
1. No action. The file tracks active work, not all activity.

---

## Conventions

- A node's `issues` and `prs` are for cross-reference; the issues themselves remain the source of truth for *task* detail. This file is the source of truth for *graph* state.
- `conflicts_with` is for shared mutable state (same file, same config), not for logical coupling. Two unrelated docs touching different files don't conflict even if they cover related topics.
- `farmable: yes` means an agent can execute this node without Otto's involvement except to review the PR. `farmable: no` means Otto must do part of the work (writing, deciding) before the rest can run.
- A "closure" is editorial. Nodes don't need to belong to one; the closure groupings are how Otto thinks about the work, not how the DAG enforces it.
</content>
</invoke>
