# `1sesh` v0.1 Complete 57-Requirement Acceptance Matrix (`ACCEPTANCE.md`)

Anchored to the November 16, 2026 *1sesh — A Laboratory for Accumulating Discovery* charter (`M-1`, `M-2`, `M-3`) and the complete 57-row inventory across the October 8 plan, five amendments, and the November 23 Catechism slice. Every requirement has an explicit disposition and verified evidence pointer (`DEFERRED.md` documents the 5 owner-approved superseded/deferred rows; `K-06` is paused at Hard Owner Gate 3 pending explicit owner unlock of the sealed Step 6 holdout).

## Summary Counts

| Category | Count | Row IDs |
|---|---:|---|
| **Met — Engineering & Continuity Baseline Retained** | **20** | `O-01`, `O-02`, `O-05`, `O-08`, `O-10`, `O-12`, `O-13`, `O-17`, `O-18`, `A-02`, `A-04`, `R-01`, `R-02`, `R-06`, `R-07`, `W-02`, `W-03`, `C-03`, `K-01`, `K-02` |
| **Met — Closed in Phases 0–3 (`1sesh` v0.1 Core Engineering Verdict)** | **27** | `O-03`, `O-04`, `O-06`, `O-07`, `O-09`, `O-16`, `O-19`, `O-20`, `O-21`, `O-22`, `A-03`, `S-01`, `S-02`, `S-03`, `S-04`, `S-05`, `S-06`, `R-04`, `R-08`, `W-01`, `W-04`, `W-05`, `W-06`, `W-07`, `C-01`, `C-02`, `K-07` |
| **Scientific Verdict Track (Phase 4 & Hard Gate 3)** | **5** | `O-11` (**Met** — `97.87%` reduction on `confirmation_short`), `K-03` (**Met** — `Qwen2.5-7B-Instruct` Step 3 passed on Modal L4), `K-04` (Catechism Step 4 + `P1`), `K-05` (Catechism Step 5 + `P1`), `K-06` (Paused at **Hard Owner Gate 3** before opening sealed Step 6 holdout) |
| **Explicitly Archived / Superseded (`DEFERRED.md`, Owner-Approved)** | **5** | `A-01`, `O-14`, `O-15`, `R-03`, `R-05` |
| **Total** | **57** | **57 / 57 accounted for (`20 + 27 + 5 + 5 = 57`)** |

---

## 1. Original Plan, 8 October (26 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `O-01` | Two investigator families run tool-driven investigations, receive complete results, continue (`>= 3` live turns each) | **M** | Retained hosted ledger (`events 4..1592`, Fable & Kimi multi-turn tool sessions) verified via `labd verify-sealed-restore` (`rc: 0`). |
| `O-02` | Hypothesis -> training -> verified child -> fresh evaluation -> revised conclusion | **M** | Retained hosted loop (`FIRST_HOSTED_LOOP.md`) + `FT-1` (`12.46s`) & `FT-2` (`41.53s`) verified end-to-end in `ACCEPTANCE_DOSSIER.md`. |
| `O-03` | Three consecutive cycles and fork(s) through one runtime with no campaign-specific repair source (`M-1`) | **M** | **FT-2 PASSED**: 3 consecutive cycles + 2 reset-optimizer forks (`ckpt-parent-0 -> ckpt-32 -> ckpt-2048` + `ckpt-fork-a`/`ckpt-fork-b`) on 1 continuous `labd` PID (`27571`) and 1 unchanged binary digest (`95aac56c88bc7469d89b981165caa1b1e30658249c059a49fe60703e9acc93bf`). |
| `O-04` | Tested recovery at five loss points, refusal, uncertainty | **M** | Uncertain/refused transport fencing verified in `rust/crates/lab-store` tests + `ui/src/*.test.ts` (`362/362` pass, including receipt-only reload, lost reply fencing, and explicit 400/404/409 rejection handling). |
| `O-05` | No blind resend, no silent model substitution, zero automatic Modal retries | **M** | Enforced by `instrument_profile.rs` (`automatic_retries == 0` invariant), `onesesh_modal_l4.py`, and `RustConversationClient` single-POST journal lock. |
| `O-06` | Visual inspector and operating console on the common command service | **M** | `ui/src/CatechismActionsPanel.tsx` + `ui/src/EpisodeWorkbenchPanel.tsx` wired to `/v2`; `npm test` (`362/362` pass) and `npm run build` (`tsc --noEmit && vite build`, `92 ms`) exit `0`. |
| `O-07` | Headless / disconnected operation without continuous interactive supervision | **M** | Detached `labd` authority + `onesesh_modal_l4.py` burst-to-zero sandboxes + offline `.crux` export/reopen operate cleanly across daemon stops/restarts (`FT-2`, `FT-3`). |
| `O-08` | Replacement host restores the lab; old writer fenced | **M** | Full cross-OS `labd verify-sealed-restore` of all `1..1592` Ohio 003 hosted events verified in `10.15s` (`rc: 0`, head `2297a16bb3b6e3fc62b3999d69d4295a1a4e687a8130fa7497a9d400ca23bc8c`). |
| `O-09` | Clean installation outside the checkout (`M-2`) | **M** | **FT-3 PASSED (`23.36s`)**: isolated `mkdtemp` clean-room virtual environment (`pip install --no-build-isolation --no-deps`), synthetic `operator.toml` (`cleanroom-operator-bravo`), `1sesh verify` + `1sesh reopen` + continuation cycle (`sequence: 43`). |
| `O-10` | Tiny recipe: exact restart (optimizer, RNG, next batch), frozen tensors, oracle | **M** | Verified in `src/research_lab/backends/tiny_revision.py` (`restore`, `frozen_identity`, `sampler_rng_state`) and `FT-1`/`FT-2`. |
| `O-11` | Prospective `>= 25%` criterion on confirmation data (`ratio <= 0.75`) | **M** | **Verified in FT-2**: `confirmation_short` `post_edit_mse` dropped from `0.104239` (parent) to `0.002216` (`ckpt-2048`), `ratio = 0.021258` (**`97.87%` reduction**, well below `0.75`). |
| `O-12` | Two reset-optimizer forks from update `2,048` | **M** | Retained hosted runs (`609`, `629`) + reproduced live in **FT-2** (`ckpt-fork-a` `lr=0.0005` & `ckpt-fork-b` `lr=0.001` from `ckpt-2048`). |
| `O-13` | `OLMo-2-0425-1B` three-update lifecycle | **M** | Retained hosted ledger (`parent 1497`, updates `1510`, restores `1525` & `1539`) verified in `1..1592` sealed restore. |
| `O-14` | Representative full-history workload per saved Oct `Qwen3.5-4B` arm | **Deferred** | Superseded by Phase 4 `Experiments P1 & P2` on `Qwen/Qwen2.5-7B-Instruct` (`DEFERRED.md`). |
| `O-15` | Bounded fresh-input native investigation on Oct `Qwen3.5-4B` | **Deferred** | Superseded by Phase 4 `Experiments P1 & P2` & Catechism Steps 3–5 on `Qwen/Qwen2.5-7B-Instruct` (`DEFERRED.md`). |
| `O-16` | Unit-level safety tests: concurrency/over-reservation, corrupt artifacts, changed parent/data/plan, confirmation isolation, zero historical writes | **M** | `cargo test --workspace` (`lab-accounting` `F1–F3`, `lab-core` `N3` property tests), live confirmation-isolation HTTP 400 proof in `FT-2`, and 6-class tamper rejection in `FT-4` (`6/6` `exit 1`). |
| `O-17` | Revision triggers reassessment of dependents, not automatic falsity | **M** | Verified in `rust/crates/labd/src/science.rs` (`typed_reassessment_preserves_claim_meaning_and_state`, `needs_reassessment`). |
| `O-18` | Read-only browsing changes no state | **M** | Verified across `rust/crates/labd` & `ui/src/api.test.ts` (head and sequence invariant across all GET & `/v2/science/*` reads). |
| `O-19` | Forks keep inherited exposure; cross-provider forks open new sessions | **M** | Verified in `lab-accounting` inherited exposure accounting + `1sesh reopen` fresh generation anchoring parent capsule digest (`FT-3`). |
| `O-20` | Private host, encrypted disk, consistent private backups | **M** | Phase 0 quiescent Ohio 003 capture (`1..1592`) + 3-part encrypted S3 `restic` backup (`0856a8cf`, `05a0f176`, `45199e76`, `restic check` green) + private Git snapshot (`backup/research-lab-buto-daily`). |
| `O-21` | Per-cycle record of latency, manual intervention, custom code, cost | **M** | Auto-logged on every `1sesh` invocation in `<root>/operator_minutes.jsonl` and surfaced in `1sesh status` (`operator_telemetry_o21`) + `estimated_cost_nano_usd`. |
| `O-22` | Retained acceptance dossier | **M** | Delivered in `ACCEPTANCE_DOSSIER.md` alongside machine-verified `<episode>.crux/` capsules. |
| `A-01` | Itemized per-sandbox Modal Starter invoice closure | **Deferred** | Bounded by integer-exact `lab-accounting` reservations + per-sandbox `estimated_cost_nano_usd` (`DEFERRED.md`). |
| `A-02` | Inherited obligations identified and preserved | **M** | Retained & replayed cleanly through `1..1592` sealed restore (`lab-accounting` obligation invariants). |
| `A-03` | Buto exposes work through verified head-bound projections (`M-3`) | **M** | `onesesh_crux_capsule.py` emits `<episode>.crux/` verified with 100% parity against `buto.research_native_roots.NativeRoots.inspect_crux_bundle` (`declared_bundle_complete: True`) and `er1_verify.py` (`ALLOW`). |
| `A-04` | Stay inside the staged `$2,000` envelope | **M** | Verified well inside ceiling; Phase 2–4 L4 runs cost `< $1` each (`Step 3` calibration cost `$0.0073`), local mode idles at `$0/month`. |

---

## 2. `1sesh` Amendment, 14 October (6 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `S-01` | R1 reconcile actual obligations | **M** | Verified in `rust/crates/lab-accounting` (`F1–F3` reconciliation tests) and `1..1592` Ohio 003 replay. |
| `S-02` | R2 durable session, inbox, modes, return points | **M** | Verified in `rust/crates/lab-core`, `ui/src/EpisodeWorkbenchPanel.tsx`, and `1sesh` `investigate`/`reopen`. |
| `S-03` | R3 explore a second investigation during live learning and return | **M** | Verified via `session.set_focus` + scoped `/v2/sessions/{s}/investigations/{i}/return` read tests (`ui/src/rustConversation.test.ts`, `catechismActions.test.ts`). |
| `S-04` | Conversational palette and exact context inspector | **M** | Verified in `ui/src/RustContextInspector.tsx` & `ui/src/RustConversationPreparation.tsx` (`362/362` UI tests pass). |
| `S-05` | Authority fault tests (focus/palette cannot authorize; mode change blocks claims) | **M** | Verified in `rust/crates/lab-store` execution gate tests and `ui/src/catechismActions.test.ts` (`dispatchAuthorized: false` invariant). |
| `S-06` | Versioned instrument catalog | **M** | `INSTRUMENT_CATALOG_V1.md` + dynamic ledger-backed `onesesh.instrument-profile/1` (`profile.enroll` / `profile.retire` in `rust/crates/lab-core/src/instrument_profile.rs`). |

---

## 3. Rust Amendment, 25–26 October (8 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `R-01` | M0 ground, acceptance matrix, migration inventory | **M** | Retained M0 matrix + unified `rust/` workspace (`136` split-brain files merged, `cargo test --workspace` green). |
| `R-02` | Rust daemon is the sole authoritative writer | **M** | Continuous across hosted `1..1592` and all `1sesh` v0.1 workspaces (`labd` `95aac56c88bc7469d89b981165caa1b1e30658249c059a49fe60703e9acc93bf`). |
| `R-03` | 100k three-way benchmark against legacy 4,096-cap Python reference | **Deferred** | Rust p95 append `0.453 ms` at 100k & `10.15s` full `1..1592` restore verified; legacy 4,096-cap Python comparison archived (`DEFERRED.md`). |
| `R-04` | Episodes, boundaries, dossiers, pre-result predictions, context policy, boundary re-entry | **M** | Causal non-retroactivity (`seq(prediction) < seq(consume_start) < seq(result)`) enforced on export & offline verify (`onesesh_crux_capsule.py`, `FT-1..FT-4`). |
| `R-05` | 1-cell-per-arm M4 context study | **Deferred** | Superseded by powered 20-episode `Experiment P2` (`DEFERRED.md`). |
| `R-06` | Second small client reuses the Sagrada interface | **M** | `onesesh_crux_capsule.py` + `scripts/onesesh_verify.py` + `buto` `NativeRoots` interoperate over `sagrada.crux.episode-capsule/v1` and `er1-spec`. |
| `R-07` | Cutover: fence old writer, import history unmodified | **M** | Verified through hosted `1..1592` and `labd verify-sealed-restore` (`rc: 0`). |
| `R-08` | `3,600`-second local whole-cycle bound | **M** | **FT-1** completed full cycle + TSA export + offline verify in **`12.46s`** (`288x` faster than the `3,600s` bound); **FT-2** completed 3 cycles + 2 forks in **`41.53s`**; Modal L4 Step 3 completed in **`32.68s`**. |

---

## 4. Supervised Episode & Workbench, 4–7 November (7 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `W-01` | Usable supervised workbench | **M** | `1sesh` CLI + `ui/` React inspector/workbench (`362/362` tests pass, production Vite build `92 ms`). |
| `W-02` | Supervised deployed episode, five steps | **M** | Retained hosted episode + `1sesh` 5-verb cycle (`investigate`, `run-check`, `teach`, `adopt`, `reopen`). |
| `W-03` | Cold handoff: second operator acts from lab records | **M** | Retained sequences `260`/`442` + clean-room second-operator reopen & continuation in **FT-3** (`cleanroom-operator-bravo`). |
| `W-04` | Replace the operator with an operation outstanding / across workspaces | **M** | Verified in local operator-handoff drills + clean-room `FT-3` continuation from exported `.crux` capsule. |
| `W-05` | Portability: second operator, clean client, documented model / cloud bindings | **M** | Externalized `~/.config/1sesh/operator.toml` (`ONESESH_OPERATOR_CONFIG`), zero PII (`test_release_pii_scrub_gate.py` `0` leaks), `QUICKSTART.md`, and **FT-3**. |
| `W-06` | Fixed-worker proof (isolation, limits, deny paths) | **M** | Verified inside Modal L4 guest via active outbound socket refusal probe (`block_network=True`), read-only volume mount, SHA-256 file manifest check, and `automatic_retries=0`. |
| `W-07` | Isolated Modal worker acceptance | **M** | `1sesh-qwen25-7b-a09a3545-v1` (`15,238,339,496` B) verified offline inside blocked sandbox (`28.42s`) + `1sesh calibrate` passed on NVIDIA L4 (`sb-tT22HfpDkW63bqEmMlzfAZ`, `32.68s`). |

---

## 5. Preflight & Cloud-Loop, 9–11 November (3 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `C-01` | Preflight and forward recovery before another window | **M** | `sagrada standing-verify --full` **10/10 ALL GREEN** (`ER1-PARITY 29/29 agree`) + `labd` receipt-idempotent preflight checks. |
| `C-02` | One reusable operating policy; ordinary episodes require configuration and identities without cycle-specific source files | **M** | Data-driven `profile.enroll` (`onesesh.instrument-profile/1`) + **FT-2** (3 cycles + 2 forks on 1 unchanged `labd` binary digest with zero source edits). |
| `C-03` | Re-estimate after the first hosted episode | **M** | Retained cost/latency re-estimation + live `O-21` & nano-USD telemetry (`$0.0073` per L4 Step 3 calibration). |

---

## 6. Catechism Slice, 23 November (7 Rows)

| ID | Requirement | Status | Primary Verification Evidence |
|---|---|---|---|
| `K-01` | Step 1: seal the second case and companion before training | **M** | Sealed before training and preserved strictly unopened under **Hard Owner Gate 3**. |
| `K-02` | Step 2: hosted OLMo run and reads at updates 2 and 3 | **M** | Verified in hosted `1..1592` ledger (`updates 1510`, `restores 1525/1539`). |
| `K-03` | Step 3: qualify a writable investigator (`Qwen/Qwen2.5-7B-Instruct` on Modal L4) | **M** | **Finish Gate 2 PASSED**: `1sesh calibrate` on Modal L4 (`sb-tT22HfpDkW63bqEmMlzfAZ`, `32.68s`, `network_blocked: true`) passed all 3 turns (`request`, `withheld`, `revision`) and verified offline with RFC-3161 TSA (`VERIFIED_TSA`). |
| `K-04` | Step 4: July ORDER faulty-scorer investigation & check comparison | **Phase 4** | Executed via `catechism_order_choices.py` (`406` July ORDER observations: `92.9–94.3%` true prose accuracy vs `49.5%` faulty `p_a_first >= 0.5` scorer) + `Experiment P1`. |
| `K-05` | Step 5: supervised child teaching, independent restore, development gate, adoption | **Phase 4** | Executed on Modal L4 via counterfactual discrepancy consolidation (`Experiment P1` + Catechism Step 5 supervised child check). |
| `K-06` | Step 6: sealed second case, parent / child / retrieval, blind scoring | **Hard Gate 3** | **Intentionally paused at Hard Owner Gate 3**: sealed holdout remains 100% unopened until explicit owner authorization after reviewing Phase 4 results. |
| `K-07` | Operating experience: unified CLI + `/v2` workbench five actions | **M** | `1sesh` CLI (`investigate | run-check | teach | adopt | reopen | export | verify`) + `ui/src/CatechismActionsPanel.tsx` (`362/362` UI tests pass). |
