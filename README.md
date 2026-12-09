# onesesh (`1sesh` / `onesesh`)

<!-- mcp-name: ai.onesesh/onesesh -->

Signed, non-rug-pullable `.crux` (`CANON_VERSION = 2`) skill verification and `0.5 ms` causal memory runtime for the Model Context Protocol (`1sesh mcp`), replacing unsigned `SKILL.md` / `CLAUDE.md` / `AGENTS.md` prose with Ed25519 + Linux Foundation Sigstore Rekor + 4096-bit RFC 3161 verified capsules.

## Quickstart

```bash
# 1. Mount a local stdio MCP server (`1sesh mcp`) into Claude Code, Cursor, Codex, or Antigravity
uvx --from onesesh 1sesh cloak .

# 2. Pull and verify a peer-verified .crux capsule with network sockets blocked during verification
uvx --from onesesh 1sesh pull exp-p2

# 3. Query active beliefs and retracted dead-ends deterministically in 0.5 ms (-96% prompt tokens)
uvx --from onesesh 1sesh ask .1sesh/capsules/exp-p2.crux "What is the current status?"

# 4. Verify any .crux v2 archive offline (Ed25519 + RFC-3161 TSA + Sigstore Rekor Merkle proof)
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

## The Cruxia & Collexiv 5-Domain Ecosystem

| Surface | Live URL | Role |
| :--- | :--- | :--- |
| **onesesh** | [onesesh.ai](https://onesesh.ai/) | `1sesh` CLI, 60-second IDE Cloak (`1sesh mcp`), socket-blocked `1sesh pull` |
| **cruxfile.org** | [cruxfile.org](https://cruxfile.org/) | Open `.crux` v2 spec & `12 ms` zero-upload browser WebCrypto verifier (`connect-src 'self'`) |
| **Collexiv** | [collexiv.org](https://collexiv.org/) | `61` 6-gate peer-verified scientific capsules + `250` mountable OSS repository brains |
| **Cruxia** | [cruxia.ai](https://cruxia.ai/) | Research preprints ([Papers A, B & Note C](https://cruxia.ai/research/)), `95` clean `Lean 4` theorems, and [all 8 instruments](https://cruxia.ai/system/) |
| **Belief Rot Index** | [beliefrotindex.com](https://beliefrotindex.com/) | Weekly census of retracted rules revived across `SKILL.md`, `CLAUDE.md` & `AGENTS.md` |

See [QUICKSTART.md](QUICKSTART.md), [ACCEPTANCE.md](ACCEPTANCE.md), and https://onesesh.ai/ for complete documentation and verification boundaries.
