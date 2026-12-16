# `1sesh` v0.1 Explicitly Deferred & Superseded Items (`DEFERRED.md`)

This document records the **5 owner-approved superseded/deferred rows** out of the 57 historical requirements in the `ACCEPTANCE.md` matrix, plus out-of-scope v0.2 enterprise features, so there are zero silent scope drops.

## 1. Five Owner-Approved Archived / Superseded Requirement Rows

| Row ID | Original Requirement | Disposition | Rationale & Replacement Control |
|---|---|---|---|
| `A-01` | Per-sandbox itemized Modal Starter invoice financial closure across historical unbilled holds | **Deferred / Bounded** | Itemized per-sandbox billing export requires Modal Team/Enterprise rather than Starter. Bounded in `1sesh` v0.1 by integer-exact `lab-accounting` ledger reservations (`F1–F3`/`N3` fixed), per-run `estimated_cost_nano_usd` telemetry (`$0.0073` per L4 Step 3 run), `$0/month` local idle default, and workspace-total reconciliation inside the `$2,000` ceiling (`A-04`). |
| `O-14` | One representative full-history workload per saved October `Qwen3.5-4B` Layer-0 checkpoint arm | **Superseded by Phase 4 (`P1` & `P2`)** | The October `Qwen3.5-4B` Layer-0 exploratory checkpoints are superseded by the pre-registered 7-arm `Experiment P1` (including explicit `L0` vs `L16–27` vs `L0–27` layer-depth ablation on `Qwen/Qwen2.5-7B-Instruct`) and 20-episode `Experiment P2`. |
| `O-15` | Bounded fresh-input native investigation on the October `Qwen3.5-4B` checkpoints with full outputs | **Superseded by Phase 4 (`P1`, `P2` & Catechism Steps 3–5)** | Superseded by network-blocked Modal L4 execution on `Qwen/Qwen2.5-7B-Instruct` (`a09a35458c702b33eeacc393d103063234e8bc28`) settled in `labd` and exported as offline-verifiable `<episode>.crux/` capsules. |
| `R-03` | 100,000-row three-way benchmark comparing legacy 4,096-cap Python reference vs indexed Python vs Rust | **Archived (Rust Latency Bound Retained)** | The legacy unindexed Python reference enforces a hard 4,096-entry cap and required `6h 42m 51s` for 1,000 entries. Rust `labd` already achieved `0.453 ms` p95 append at 100,000 rows and `10.15 s` full sealed-restore verification across all `1..1592` hosted events (`< 250 ms` p95 read, `< 1 s` commit). Re-running the retired 4,096-cap Python reference at 100k is archived. |
| `R-05` | 1-cell-per-arm M4 four-session conversational context study | **Superseded by Powered `Experiment P2`** | An unpowered 1-cell-per-arm qualitative run cannot separate prompt variance from memory architecture. Replaced by the pre-registered 20-episode `Experiment P2` comparing `Deterministic-Floors`, `Raw-RAG`, `Continual-LoRA`, `Sagrada-State`, and `Potentiated-Hybrid` with paired confidence intervals. |

## 2. Out-of-Scope Features Deferred to `1sesh` v0.2+

1. **Multi-Tenant RBAC & Shared Cloud Coordinator:** `1sesh` v0.1 targets single-investigator and small-team possession-gated capsules (`<episode>.crux/`). Multi-user OAuth/RBAC over a shared always-on cloud daemon is deferred in favor of `$0/month` local authority + Git/object-store `.crux` exchange.
2. **Distributed Multi-Node GPU Cluster Scheduler:** `1sesh` v0.1 dispatches single-sandbox burst-to-zero Modal GPU jobs (`automatic_retries = 0`, `block_network = True`). Multi-node gang scheduling is deferred.
3. **Sigstore Rekor & Full X.509 Chain Pinning Witness Tier (Shipped in `v0.1.4–v0.1.5`):** Offline Sigstore Rekor RFC-6962 and batch-Merkle inclusion proofs (`--require-rekor`), X.509 chain validation pinned to DigiCert Trusted Root G4, and default Cruxia signer-registry pinning shipped in `onesesh 0.1.5` (`350 / 350` archives and `26 / 26` bundles verified). Only external multi-party quorum co-signing (`key_tier: "witnessed"`) remains deferred to `v0.2+`.
4. **Unsupervised Open-Ended Cloud Loops:** All compute dispatch in `1sesh` v0.1 remains explicitly bounded by pre-registered scope admission, zero automatic retries, and hard nano-USD budget ceilings.
