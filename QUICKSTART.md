<!-- mcp-name: ai.onesesh/onesesh -->

# `1sesh` v0.1 Clean-Room Quickstart

`1sesh` is a personal and small-team verifiable research laboratory with `$0/month` idle local operation, burst-to-zero Modal GPU workers, and portable offline-verifiable `<episode>.crux/` capsules.

## 1. Prerequisites

- Python `>= 3.11` with `torch`, `numpy`, `cryptography`, and `asn1crypto` (plus `modal` when running GPU sandboxes)
- Compiled `labd` authority binary (`cargo build --release -p labd` inside `rust/`, or set `ONESESH_LABD_BIN=/path/to/labd`)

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

In a fresh virtual environment:

```bash
python -m pip install --no-build-isolation --no-deps .
1sesh --help
```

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

# 8. Inspect status (unchanged labd binary digest + O-21 operator minutes) and stop daemon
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

## 6. MCP Server (`1sesh mcp`) & Signed `.crux` Skills

Mount cryptographically verified `.crux` v2 capsules (Ed25519 + 4096-bit RFC 3161 TSA + Sigstore Rekor, `12 ms` offline verification, socket-blocked before mount) directly into Claude Code, Cursor, Windsurf, or any MCP client:

```bash
uvx --from onesesh 1sesh mcp
```

## 7. Cruxia Ecosystem

- **CLI & MCP Cloak:** https://onesesh.ai
- **`.crux` v2 Specification & Offline Verifier:** https://cruxfile.org
- **Collexiv 6-Gate Verified Registry:** https://collexiv.org
- **Belief Rot Index (`sagrada-linter`):** https://beliefrotindex.com
- **Research & Papers:** https://cruxia.ai
