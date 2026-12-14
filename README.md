# onesesh (`1sesh`)

<!-- mcp-name: ai.onesesh/onesesh -->

**Signed, non-rug-pullable `.crux` (`CANON_VERSION = 2`) skill verification and `0.5 ms` causal memory MCP runtime — replacing unsigned `SKILL.md` / `CLAUDE.md` / `AGENTS.md` prose with Ed25519 + DigiCert RFC-3161 + Sigstore Rekor verified capsules.**

[![PyPI](https://img.shields.io/badge/PyPI-onesesh_0.1.5-EB0F10?style=flat-square)](https://pypi.org/project/onesesh/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-111111?style=flat-square)](LICENSE)
[![MCP: stdio](https://img.shields.io/badge/MCP-ai.onesesh%2Fonesesh-111111?style=flat-square)](server.json)
[![Verify: Offline](https://img.shields.io/badge/Verify-Socket_Blocked-111111?style=flat-square)](https://cruxfile.org/)

---

## 30-Second Quickstart (`0` Accounts · `0` Telemetry)

```bash
# 1. Mount the local stdio MCP server (`1sesh mcp`) into Claude Code, Cursor, Codex, or Antigravity
uvx --from onesesh 1sesh cloak .

# 2. Pull and verify a peer-verified .crux capsule with network sockets blocked during verification
uvx --from onesesh 1sesh pull exp-p2

# 3. Query active beliefs and retracted dead-ends deterministically in 0.5 ms (-84% to -96% prompt tokens)
uvx --from onesesh 1sesh ask .1sesh/capsules/exp-p2.crux "What is the current status?"

# 4. Verify any .crux.tar.gz archive, .bundle.json, directory, or signed `cruxia` CLI receipt offline
uvx --from onesesh 1sesh verify capsule.crux.tar.gz --require-tsa --require-rekor
```

## MCP Configuration (`.mcp.json`)

```json
{
  "mcpServers": {
    "onesesh": {
      "command": "uvx",
      "args": ["--from", "onesesh", "1sesh", "mcp"]
    }
  }
}
```

## What `v0.1.5` Verifies Offline (Zero-Trust Pinning)

| Capability | Exact Verification Guarantee |
| :--- | :--- |
| **Pinned Trust Anchors by Default** | Pins DigiCert RSA-4096 TSA responder + full X.509 chain to DigiCert Trusted Root G4, Sigstore Rekor public key, and the `69`-key / `326`-capsule Cruxia signer registry—refusing self-signed back-dated TSA certificates and stranger-key re-signs. |
| **Batch-Merkle Rekor & Multi-Format Verify** | `1sesh verify` validates `.crux.tar.gz` archives (`350 / 350` hosted archives + `20 / 20` MarsShot Merkle-batch tarballs), `.bundle.json` bundles (`26 / 26`), directories, and Ed25519-signed `cruxia` CLI `.crux.json` receipts directly. |
| **Socket-Blocked Capsule Mount (`1sesh mcp`)** | Enforces `block_network=True` during verification before mounting any capsule into an agent session, preventing silent remote rule swaps. |

## The Cruxia-Labs Ecosystem

| Surface / Repo | Live URL | Role |
| :--- | :--- | :--- |
| **[`onesesh`](https://github.com/Cruxia-Labs/onesesh)** | [onesesh.ai](https://onesesh.ai/) | `1sesh` CLI, 60-second IDE Cloak (`1sesh mcp`), socket-blocked `1sesh pull` & `1sesh verify` |
| **[`cruxia`](https://github.com/Cruxia-Labs/cruxia)** | [cruxia.ai](https://cruxia.ai/) | 12-Gate PyTorch & multi-silicon `FP64` differential qualifier (`CRUXIA_NO_TELEMETRY=1`) |
| **[`er1-spec`](https://github.com/Cruxia-Labs/er1-spec)** | [cruxfile.org](https://cruxfile.org/) | Open `.crux` v2 / `ER1` spec & `12 ms` zero-upload browser WebCrypto verifier |
| **[`collexiv-capsules`](https://github.com/Cruxia-Labs/collexiv-capsules)** | [collexiv.org](https://collexiv.org/) | `61` 6-gate peer-verified scientific capsules + `250` mountable OSS repository brains |
| **[`sagrada-linter`](https://github.com/Cruxia-Labs/sagrada-linter)** | [beliefrotindex.com](https://beliefrotindex.com/) | Git-history belief-rot linter & GitHub Action for `SKILL.md`, `CLAUDE.md` & `AGENTS.md` |

See [QUICKSTART.md](QUICKSTART.md) for the full local investigator loop (`1sesh init` / `teach` / `export` / `reopen`). Licensed under **Apache-2.0**.
