# onesesh (`1sesh`)

<!-- mcp-name: ai.onesesh/onesesh -->

[![PyPI](https://img.shields.io/badge/PyPI-onesesh_0.1.6-EB0F10?style=flat-square)](https://pypi.org/project/onesesh/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-111111?style=flat-square)](LICENSE)
[![MCP: stdio](https://img.shields.io/badge/MCP-ai.onesesh%2Fonesesh-111111?style=flat-square)](server.json)
[![Verify: Offline](https://img.shields.io/badge/Verify-Socket_Blocked-111111?style=flat-square)](https://cruxfile.org/)

`onesesh` (`1sesh`) verifies signed `.crux` archives offline and mounts them as a local stdio MCP server for Claude Code, Cursor, Codex, and Antigravity.

Instead of loading mutable, unsigned `SKILL.md` or `CLAUDE.md` files from the network, `1sesh` checks each archive's Ed25519 signature, DigiCert RFC-3161 timestamp, and Sigstore Rekor log proof with network sockets disabled before exposing it to an agent.

## Quickstart

```bash
# 1. Configure the local stdio MCP server (`1sesh mcp`) in your project
uvx --from onesesh 1sesh cloak .

# 2. Pull and verify a signed .crux capsule (verification runs with sockets blocked)
uvx --from onesesh 1sesh pull exp-p2

# 3. Query active claims and retracted dead ends locally (~0.5 ms)
uvx --from onesesh 1sesh ask .1sesh/capsules/exp-p2.crux "What is the current status?"

# 4. Gate candidate Python patches against retracted AST tombstones
uvx --from onesesh 1sesh cloak-gate check patch.py --tombstones tombstones.json

# 5. Verify any .crux.tar.gz archive, .bundle.json, or `cruxia` CLI receipt offline
uvx --from onesesh 1sesh verify capsule.crux.tar.gz --require-tsa --require-rekor
```

## MCP configuration (`.mcp.json`)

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

## What `1sesh verify` checks

| Check | Guarantee |
| :--- | :--- |
| **Pinned trust roots** | Pins the DigiCert RSA-4096 TSA chain to DigiCert Trusted Root G4, the Sigstore Rekor public key, and the 69-key / 326-capsule Cruxia signer registry—rejecting self-signed back-dated timestamps and unknown keys. |
| **Multi-format support** | Validates `.crux.tar.gz` tarballs, `.bundle.json` bundles, unpacked directories, and Ed25519-signed `cruxia` CLI `.crux.json` receipts. |
| **Socket-blocked mount** | Enforces `block_network=True` during verification before `1sesh mcp` mounts a capsule into an agent session. |

## Related repositories

- [`er1-spec`](https://github.com/Cruxia-Labs/er1-spec) — `.crux` / `ER1` receipt format and frozen test vectors ([cruxfile.org](https://cruxfile.org/)).
- [`collexiv-capsules`](https://github.com/Cruxia-Labs/collexiv-capsules) — 61 signed study capsules and 250 repository history capsules ([collexiv.org](https://collexiv.org/)).
- [`sagrada-linter`](https://github.com/Cruxia-Labs/sagrada-linter) — Git-history linter for `SKILL.md`, `CLAUDE.md`, and `AGENTS.md`.
- [`cruxia`](https://github.com/Cruxia-Labs/cruxia) — 12-check `FP64` PyTorch GPU kernel verifier.

See [QUICKSTART.md](QUICKSTART.md) for creating and signing your own capsules (`1sesh init`, `teach`, `export`, `reopen`). Licensed under **Apache-2.0**.
