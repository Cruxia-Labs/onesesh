<!-- mcp-name: ai.onesesh/onesesh -->

# `1sesh` (`onesesh` v0.1.5) — Quickstart & Local Investigator Guide

[![PyPI](https://img.shields.io/badge/PyPI-onesesh_0.1.5-EB0F10?style=flat-square)](https://pypi.org/project/onesesh/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-111111?style=flat-square)](https://github.com/Cruxia-Labs/onesesh/blob/main/LICENSE)
[![Verify: Offline](https://img.shields.io/badge/Verify-Socket_Blocked-111111?style=flat-square)](https://cruxfile.org/)

`1sesh` is a local-first cryptographic `.crux` (`CANON_VERSION = 2`) capsule verifier, `0.5 ms` causal memory MCP runtime (`1sesh mcp`), and personal verifiable research laboratory with `$0/month` idle local operation and burst-to-zero Modal GPU workers.

## 0. 30-Second MCP & Offline Capsule Verification (`0` Accounts · `0` Telemetry)

```bash
# 1. Mount a local stdio MCP server (`1sesh mcp`) into Claude Code, Cursor, Codex, or Antigravity
uvx --from onesesh 1sesh cloak .

# 2. Pull and verify a peer-verified .crux capsule with network sockets blocked during verification
uvx --from onesesh 1sesh pull exp-p2

# 3. Query active beliefs and retracted dead-ends deterministically in 0.5 ms (-84% to -96% prompt tokens)
uvx --from onesesh 1sesh ask .1sesh/capsules/exp-p2.crux "What is the current status?"

# 4. Verify any .crux.tar.gz archive, .bundle.json, directory, or signed `cruxia` CLI receipt offline
#    (pins DigiCert Trusted Root G4 RSA-4096 TSA + Sigstore Rekor + Cruxia signer registry by default)
uvx --from onesesh 1sesh verify capsule.crux.tar.gz --require-tsa --require-rekor
```

---

## 1. Prerequisites

- Python `>= 3.11` with `cryptography` and `asn1crypto` (installed automatically via `pip` / `uvx`; covers `1sesh verify`, `1sesh ask`, `1sesh pull`, `1sesh mcp`, `1sesh cloak`, `1sesh collexiv audit`, and local embedded-SQLite workspaces)
- Optional extras: `onesesh[learning]` (`torch`, `numpy`) for local checkpoint training (`run-check`, `teach`, `adopt`), `onesesh[modal]` for burst-to-zero Modal GPU workers, and `ONESESH_LABD_BIN=/path/to/labd` when attaching an external `labd` daemon instead of the built-in pure-Python embedded SQLite ledger

## 2. Configure Operator Identity (`operator.toml`)

Create an unversioned operator configuration at `~/.config/1sesh/operator.toml` (permissions `0600`) or point `ONESESH_OPERATOR_CONFIG` to any isolated path:

```toml
workspace_name = "second-operator-lab"
modal_environment = "main"
modal_app_id = "ap-0000000000000000000000"
qwen25_7b_volume_name = "1sesh-qwen25-7b-a09a3545-v1"
```

No operator constants are compiled into `labd` or `research_lab`.

## 3. Install `1sesh`

```bash
pip install onesesh
1sesh --help
```

*(From a local source checkout inside a clean-room virtual environment: `python -m pip install --no-build-isolation --no-deps .`)*

## 4. Run a 1-Minute Local Investigator Loop (`$0/month` Idle)

```bash
# 1. Initialize workspace + local loopback labd + Ed25519 signing key + enrolled profiles
1sesh init --local --root ./my-lab

# 2. Open an investigation with a pre-registered hypothesis & plan
1sesh investigate --root ./my-lab --investigation inv-001 \
  --question "Does targeted discrepancy teaching lower dev post_edit_mse below parent?"

# 3. Evaluate parent checkpoint on dev split
1sesh run-check --root ./my-lab --investigation inv-001

# 4. Train or fork a candidate child checkpoint (--fork-lr 0.001 or 0.0005 for reset-optimizer forks)
1sesh teach --root ./my-lab --investigation inv-001 --updates 4

# 5. Adopt better child (or pass --reject to reject a worse fork and re-fork from parent)
1sesh adopt --root ./my-lab --investigation inv-001 --child ckpt-child-01

# 6. Export a signed, RFC-3161 time-witnessed <episode>.crux/ capsule
1sesh export --root ./my-lab --out ./inv-001.crux --stamp-tsa

# 7. Verify capsule completely offline (zero network calls)
1sesh verify ./inv-001.crux --require-tsa

# 8. Inspect status (unchanged labd binary digest + operator minutes) and stop daemon
1sesh status --root ./my-lab
1sesh stop --root ./my-lab
```

## 5. Second-Operator Reopen & Continuation

Any second operator can verify an exported `<episode>.crux/` capsule offline and continue its lineage in a clean workspace:

```bash
1sesh reopen ./inv-001.crux --root ./second-operator-continuation
1sesh teach --root ./second-operator-continuation --investigation inv-reopened-001 --updates 4
1sesh adopt --root ./second-operator-continuation --investigation inv-reopened-001 --child ckpt-child-01
1sesh export --root ./second-operator-continuation --out ./continued.crux --stamp-tsa
1sesh verify ./continued.crux --require-tsa
1sesh stop --root ./second-operator-continuation
```

## 6. Cruxia-Labs Ecosystem

- **CLI & MCP Cloak:** https://onesesh.ai (`https://github.com/Cruxia-Labs/onesesh`)
- **12-Gate PyTorch & Multi-Silicon Qualifier:** https://cruxia.ai (`https://github.com/Cruxia-Labs/cruxia`)
- **`.crux` v2 Specification & Offline Verifier:** https://cruxfile.org (`https://github.com/Cruxia-Labs/er1-spec`)
- **Collexiv 6-Gate Verified Registry:** https://collexiv.org (`https://github.com/Cruxia-Labs/collexiv-capsules`)
- **Belief Rot Index (`sagrada-linter`):** https://beliefrotindex.com (`https://github.com/Cruxia-Labs/sagrada-linter`)
