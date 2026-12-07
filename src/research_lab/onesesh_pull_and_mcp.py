"""`1sesh pull`, `1sesh mcp`, and `1sesh cloak` (`onesesh_pull_and_mcp.py`).

Bridges static `.crux` registries (`cruxia.ai/crux/` / `collexiv.org`) directly into
a developer's or researcher's local terminal and IDE (Claude Code, Cursor, Codex,
Antigravity):
  - `pull_crux_capsule`: Downloads or reads a `<slug>.crux.tar.gz` bundle, enforces
    strict Tar-Slip / symlink refusal, runs socket-blocked `Collexiv` Gates `C1..C4`
    BEFORE admitting the capsule to disk, and caches `<slug>.crux/`.
  - `OneseshMcpServer`: Zero-extra-dependency stdio JSON-RPC 2.0 MCP server (`1sesh mcp`)
    exposing `crux_list`, `crux_pull`, `crux_verify`, `crux_ask`, `onesesh_status`,
    and `onesesh_export`.
  - `write_ide_cloak_bundle`: Emits `.mcp.json` + `SKILL.md` pairing `sagrada-mcp`
    (ambient write-barrier & `ER1` receipts) with `1sesh mcp` (`.crux` capsule memory,
    `<2 ms` `CruxHybridRouter`, and episode export).
"""
from __future__ import annotations

import io
import json
from pathlib import Path
import re
import shutil
import sys
import tarfile
import tempfile
from typing import Any, BinaryIO, TextIO
import urllib.request

from .collexiv_node import audit_capsule_for_collexiv
from .onesesh_crux_capsule import CapsuleVerificationError
from .onesesh_crux_router import CruxHybridRouter
from .onesesh_studio import discover_capsules

DEFAULT_REGISTRY_BASE_URL = "https://cruxia.ai/crux"
MCP_PROTOCOL_VERSION = "2024-11-05"
_SAFE_SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,120}$")


def _resolve_pull_source(ref: str, registry_base_url: str) -> tuple[str, str]:
    """Return `(resolved_uri_or_path, expected_slug_stem)`."""
    raw = ref.strip()
    if not raw:
        raise ValueError("Empty capsule reference")

    p = Path(raw)
    if p.exists():
        stem = p.name
        for suf in (".crux.tar.gz", ".tar.gz", ".crux"):
            if stem.endswith(suf):
                stem = stem[: -len(suf)]
                break
        return str(p.resolve()), stem

    if raw.startswith(("https://", "http://", "file://")):
        url = raw.rstrip("/")
        tail = url.rsplit("/", 1)[-1]
        if not tail.endswith((".tar.gz", ".tgz")):
            if tail.endswith(".crux"):
                tail_stem = tail[: -len(".crux")]
                url = url[: -len(".crux")] + ".crux.tar.gz"
            else:
                tail_stem = tail
                url = url + ".crux.tar.gz"
        else:
            tail_stem = tail
            for suf in (".crux.tar.gz", ".tar.gz", ".tgz"):
                if tail_stem.endswith(suf):
                    tail_stem = tail_stem[: -len(suf)]
                    break
        return url, tail_stem

    # Shorthand like `cruxia.ai/crux/exp-p2` or bare slug `exp-p2` / `exp-p2.crux`
    if "/" in raw and "." in raw.split("/", 1)[0]:
        return _resolve_pull_source("https://" + raw, registry_base_url)

    slug = raw
    if slug.endswith(".crux.tar.gz"):
        slug = slug[: -len(".crux.tar.gz")]
    elif slug.endswith(".crux"):
        slug = slug[: -len(".crux")]
    if not _SAFE_SLUG_RE.match(slug):
        raise ValueError(f"Invalid capsule slug: {ref!r}")
    base = registry_base_url.rstrip("/")
    return f"{base}/{slug}.crux.tar.gz", slug


def safe_extract_crux_tarball(tar_bytes: bytes, dest_dir: Path) -> Path:
    """Safely extract a `.crux.tar.gz` byte payload into `dest_dir`, refusing
    path traversal (`..`), absolute paths, symlinks, hardlinks, devices, or FIFOs."""
    dest_resolved = dest_dir.resolve()
    with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:gz") as tf:
        members = tf.getmembers()
        if not members:
            raise CapsuleVerificationError("Empty .crux archive")
        if len(members) > 4096:
            raise CapsuleVerificationError("Archive exceeds maximum member count (4096)")
        total_bytes = 0
        for m in members:
            name = m.name
            if not name or name.startswith("/") or "\\" in name:
                raise CapsuleVerificationError(f"Unsafe archive path rejected: {name!r}")
            parts = Path(name).parts
            if any(pt in ("..", "") for pt in parts):
                raise CapsuleVerificationError(f"Path traversal in archive rejected: {name!r}")
            if m.issym() or m.islnk() or m.ischr() or m.isblk() or m.isfifo() or m.isdev():
                raise CapsuleVerificationError(f"Non-regular tar entry rejected: {name!r}")
            if not (m.isdir() or m.isreg()):
                raise CapsuleVerificationError(f"Unsupported tar entry type rejected: {name!r}")
            total_bytes += max(0, int(m.size))
            if total_bytes > 250 * 1024 * 1024:
                raise CapsuleVerificationError("Archive exceeds 250 MiB uncompressed safety ceiling")
            target = (dest_resolved / name).resolve()
            if target != dest_resolved and dest_resolved not in target.parents:
                raise CapsuleVerificationError(f"Archive path escapes staging root: {name!r}")

        for m in members:
            target = (dest_resolved / m.name).resolve()
            if m.isdir():
                target.mkdir(parents=True, exist_ok=True)
            elif m.isreg():
                target.parent.mkdir(parents=True, exist_ok=True)
                extracted = tf.extractfile(m)
                if extracted is None:
                    raise CapsuleVerificationError(f"Failed reading archive member: {m.name!r}")
                target.write_bytes(extracted.read())

    found = discover_capsules(dest_resolved)
    if (dest_resolved / "manifest.json").is_file():
        return dest_resolved
    if len(found) == 1:
        return found[0]
    raise CapsuleVerificationError("Archive did not contain a single valid <episode>.crux/ root")


def pack_crux_tarball_deterministic(capsule_dir: str | Path, out_tar_gz: str | Path) -> dict[str, Any]:
    """Create a reproducible, header-scrubbed (`uid=0, gid=0, uname='', gname='', mtime=0`)
    `<slug>.crux.tar.gz` archive from a verified `.crux` directory."""
    import gzip
    import hashlib

    cpath = Path(capsule_dir).resolve()
    if not (cpath / "manifest.json").is_file():
        raise ValueError(f"Not a .crux capsule directory: {cpath}")
    out_p = Path(out_tar_gz).resolve()
    out_p.parent.mkdir(parents=True, exist_ok=True)
    root_name = cpath.name if cpath.name.endswith(".crux") else f"{cpath.name}.crux"

    buf = io.BytesIO()
    with gzip.GzipFile(filename="", mode="wb", fileobj=buf, mtime=0) as gz:
        with tarfile.open(mode="w", fileobj=gz, format=tarfile.PAX_FORMAT) as tf:
            for fp in sorted(cpath.rglob("*")):
                if not fp.is_file():
                    continue
                rel = fp.relative_to(cpath).as_posix()
                arcname = f"{root_name}/{rel}"
                data = fp.read_bytes()
                ti = tarfile.TarInfo(name=arcname)
                ti.size = len(data)
                ti.mtime = 0
                ti.mode = 0o644
                ti.uid = 0
                ti.gid = 0
                ti.uname = ""
                ti.gname = ""
                ti.type = tarfile.REGTYPE
                tf.addfile(ti, io.BytesIO(data))

    raw = buf.getvalue()
    out_p.write_bytes(raw)
    return {
        "ok": True,
        "archive_path": str(out_p),
        "bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
    }


def pull_crux_capsule(
    ref: str,
    *,
    out_dir: str | Path = ".1sesh/capsules",
    registry_base_url: str = DEFAULT_REGISTRY_BASE_URL,
    require_tsa: bool = True,
) -> dict[str, Any]:
    """Fetch a `.crux` capsule archive or directory, verify all socket-blocked
    `Collexiv` Gates `C1..C4` in an isolated staging folder, and install into `out_dir`."""
    resolved_src, slug_stem = _resolve_pull_source(ref, registry_base_url)
    dest_parent = Path(out_dir).resolve()
    dest_parent.mkdir(parents=True, exist_ok=True)

    staging_root = Path(tempfile.mkdtemp(prefix="onesesh_pull_"))
    try:
        src_path = Path(resolved_src)
        if src_path.is_dir():
            staged_cap = staging_root / (src_path.name if src_path.name.endswith(".crux") else f"{slug_stem}.crux")
            shutil.copytree(src_path, staged_cap, symlinks=False)
        elif src_path.is_file():
            staged_cap = safe_extract_crux_tarball(src_path.read_bytes(), staging_root)
        else:
            req = urllib.request.Request(
                resolved_src,
                headers={"User-Agent": "onesesh-crux-pull/0.1 (+https://cruxia.ai)"},
            )
            with urllib.request.urlopen(req, timeout=30) as resp:
                tar_bytes = resp.read()
            staged_cap = safe_extract_crux_tarball(tar_bytes, staging_root)

        # Fail-closed offline Collexiv 4-gate verification BEFORE placing into out_dir!
        audit = audit_capsule_for_collexiv(staged_cap, require_tsa=require_tsa)
        if not audit["ok"]:
            raise CapsuleVerificationError(
                f"Pulled capsule failed offline Collexiv verification: {'; '.join(audit['reasons'])}"
            )

        cap_name = staged_cap.name if staged_cap.name.endswith(".crux") else f"{slug_stem}.crux"
        final_path = dest_parent / cap_name
        if final_path.exists():
            shutil.rmtree(final_path)
        shutil.move(str(staged_cap), str(final_path))
        return {
            "ok": True,
            "capsule_id": final_path.name,
            "installed_path": str(final_path),
            "source": resolved_src,
            "verdict": audit["verdict"],
            "manifest_sha256": audit["manifest_sha256"],
            "ledger_head": audit["ledger_head"],
            "events_verified": audit["events_verified"],
            "causal_turns_verified": audit["causal_turns_verified"],
            "tsa_witnesses": audit["tsa_witnesses"],
        }
    finally:
        shutil.rmtree(staging_root, ignore_errors=True)


IDE_CLOAK_SKILL_MD = """---
name: cruxia-onesesh-cloak
description: Governed belief state, offline-verifiable .crux v2 discovery capsules, <2ms hybrid belief routing, and zero-idle scientific episodes for autonomous IDE agents.
---

# Cruxia IDE Cloak (`sagrada-mcp` + `1sesh mcp`)

Use the mounted MCP tools (or the `1sesh` CLI) whenever you need verifiable episodic memory, inherited domain findings, or accountable experiments:

1. **Inherit Verified Domain Memory ("Brain Transplant"):**
   - Call `crux_pull` (or `1sesh pull <slug>`) to download and offline-verify (`CANON_VERSION = 2` + Ed25519 + DigiCert RFC-3161 TSA) a `.crux` capsule from `cruxia.ai/crux/` into `.1sesh/capsules/`.
2. **Query Active Beliefs & Retracted Zombies in `< 2 ms` (`0` LLM tokens):**
   - Call `crux_ask` (or `1sesh ask <capsule>.crux --query "..."`) to resolve active state, point-in-time historical timelines, and transitive `retract_instrument` / `needs_reassessment` cascades deterministically before relying on raw transcript context.
3. **Verify Any External Claim Offline:**
   - Call `crux_verify` (or `1sesh collexiv audit <capsule>.crux`) to run socket-blocked cryptographic, causal (`prediction < start < result`), `HONESTY.md` floor-disclosure, and math-recomputation checks.
4. **Seal New Investigations Into Portable `.crux` Capsules:**
   - Run investigations through `1sesh init --local`, `1sesh investigate`, and `onesesh_export` (`1sesh export --stamp-tsa`) so discoveries outlive the chat window and transfer cleanly across model families.
"""


def write_ide_cloak_bundle(dest_dir: str | Path, *, capsule_dir: str = ".1sesh/capsules") -> dict[str, Any]:
    """Write `.mcp.json` and `.agent/skills/cruxia-onesesh-cloak/SKILL.md` into `dest_dir`."""
    root = Path(dest_dir).resolve()
    root.mkdir(parents=True, exist_ok=True)
    mcp_cfg = {
        "mcpServers": {
            "sagrada": {
                "command": "uvx",
                "args": ["sagrada-mcp"],
            },
            "onesesh": {
                "command": "uvx",
                "args": ["--from", "onesesh", "1sesh", "mcp", "--capsule-dir", capsule_dir],
            },
        }
    }
    mcp_path = root / ".mcp.json"
    mcp_path.write_text(json.dumps(mcp_cfg, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    skill_path = root / ".agent" / "skills" / "cruxia-onesesh-cloak" / "SKILL.md"
    skill_path.parent.mkdir(parents=True, exist_ok=True)
    skill_path.write_text(IDE_CLOAK_SKILL_MD, encoding="utf-8")
    return {
        "ok": True,
        "mcp_config": str(mcp_path),
        "skill_file": str(skill_path),
        "servers": ["sagrada", "onesesh"],
    }


MCP_TOOLS_SCHEMA: list[dict[str, Any]] = [
    {
        "name": "crux_list",
        "description": "List locally cached .crux capsules available for deterministic belief queries and inspection.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "directory": {"type": "string", "description": "Optional directory to scan (defaults to server --capsule-dir)."}
            },
        },
    },
    {
        "name": "crux_pull",
        "description": "Pull a .crux capsule by slug or URL (e.g. 'exp-p2'), run 4-gate offline cryptographic & HONESTY.md verification, and mount locally.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "ref": {"type": "string", "description": "Capsule slug (e.g. 'exp-p2') or .crux.tar.gz URL/path."},
                "require_tsa": {"type": "boolean", "default": True},
            },
            "required": ["ref"],
        },
    },
    {
        "name": "crux_verify",
        "description": "Run socket-blocked offline Collexiv verification (crypto, causal prediction<start<result, HONESTY.md floors, math recomputation, hygiene) on a .crux capsule.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "capsule": {"type": "string", "description": "Capsule slug or path to <episode>.crux/ directory."},
                "require_tsa": {"type": "boolean", "default": True},
            },
            "required": ["capsule"],
        },
    },
    {
        "name": "crux_ask",
        "description": "Query a .crux capsule via CruxHybridRouter (<2ms deterministic EXACT_RECORD closure for direct state, timelines, and retractions).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "capsule": {"type": "string", "description": "Capsule slug or path to <episode>.crux/ directory or snapshot JSON."},
                "query": {"type": "string", "description": "Question about entity state, historical episode timeline, or retraction status."},
            },
            "required": ["capsule", "query"],
        },
    },
    {
        "name": "onesesh_status",
        "description": "Inspect a local 1sesh workspace's authority generation, ledger head, enrolled profiles, and operator-minute summary.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {"type": "string", "description": "Path to 1sesh workspace root."}
            },
            "required": ["root"],
        },
    },
    {
        "name": "onesesh_export",
        "description": "Export a local 1sesh workspace ledger and science artifacts into a signed <episode>.crux/ capsule.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "root": {"type": "string", "description": "Path to 1sesh workspace root."},
                "out": {"type": "string", "description": "Destination <episode>.crux directory path."},
                "episode_id": {"type": "string", "description": "Optional episode identifier."},
                "stamp_tsa": {"type": "boolean", "default": False},
            },
            "required": ["root", "out"],
        },
    },
]


class OneseshMcpServer:
    """Zero-dependency MCP JSON-RPC 2.0 server for `1sesh mcp`."""

    def __init__(
        self,
        capsule_dir: str | Path = ".1sesh/capsules",
        *,
        registry_base_url: str = DEFAULT_REGISTRY_BASE_URL,
    ) -> None:
        self.capsule_dir = Path(capsule_dir).resolve()
        self.registry_base_url = registry_base_url

    def _resolve_local_capsule(self, ref: str) -> Path:
        p = Path(ref)
        if p.exists():
            return p.resolve()
        cand1 = self.capsule_dir / (ref if ref.endswith(".crux") else f"{ref}.crux")
        if cand1.exists():
            return cand1.resolve()
        raise FileNotFoundError(f"Capsule not found locally: {ref!r} (checked {cand1})")

    def call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if name == "crux_list":
            scan_dir = Path(arguments["directory"]).resolve() if arguments.get("directory") else self.capsule_dir
            caps = discover_capsules(scan_dir) if scan_dir.exists() else []
            return {
                "ok": True,
                "directory": str(scan_dir),
                "capsule_count": len(caps),
                "capsules": [c.name for c in caps],
            }
        if name == "crux_pull":
            return pull_crux_capsule(
                str(arguments["ref"]),
                out_dir=self.capsule_dir,
                registry_base_url=self.registry_base_url,
                require_tsa=bool(arguments.get("require_tsa", True)),
            )
        if name == "crux_verify":
            cpath = self._resolve_local_capsule(str(arguments["capsule"]))
            return audit_capsule_for_collexiv(cpath, require_tsa=bool(arguments.get("require_tsa", True)))
        if name == "crux_ask":
            cpath = self._resolve_local_capsule(str(arguments["capsule"]))
            router = CruxHybridRouter(cpath)
            return {"ok": True, **router.route_and_answer(str(arguments["query"]))}
        if name == "onesesh_status":
            from argparse import Namespace
            from .onesesh_cli import cmd_status

            return cmd_status(Namespace(root=str(arguments["root"])))
        if name == "onesesh_export":
            from argparse import Namespace
            from .onesesh_cli import cmd_export

            return cmd_export(
                Namespace(
                    root=str(arguments["root"]),
                    out=str(arguments["out"]),
                    episode_id=arguments.get("episode_id"),
                    stamp_tsa=bool(arguments.get("stamp_tsa", False)),
                )
            )
        raise KeyError(f"Unknown MCP tool: {name!r}")

    def handle_jsonrpc(self, msg: dict[str, Any]) -> dict[str, Any] | None:
        method = msg.get("method", "")
        msg_id = msg.get("id")
        params = msg.get("params") or {}

        # Notifications have no `id` and expect no response
        if msg_id is None:
            return None

        if method == "initialize":
            client_proto = params.get("protocolVersion") or MCP_PROTOCOL_VERSION
            return {
                "jsonrpc": "2.0",
                "id": msg_id,
                "result": {
                    "protocolVersion": client_proto,
                    "capabilities": {"tools": {"listChanged": False}},
                    "serverInfo": {"name": "onesesh-crux-mcp", "version": "0.1.0"},
                },
            }
        if method == "ping":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {}}
        if method == "tools/list":
            return {"jsonrpc": "2.0", "id": msg_id, "result": {"tools": MCP_TOOLS_SCHEMA}}
        if method == "tools/call":
            t_name = str(params.get("name", ""))
            t_args = params.get("arguments") or {}
            try:
                payload = self.call_tool(t_name, t_args)
                is_err = not bool(payload.get("ok", True))
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps(payload, indent=2, sort_keys=True)}],
                        "isError": is_err,
                    },
                }
            except KeyError as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "error": {"code": -32602, "message": str(exc)},
                }
            except Exception as exc:
                return {
                    "jsonrpc": "2.0",
                    "id": msg_id,
                    "result": {
                        "content": [{"type": "text", "text": json.dumps({"ok": False, "error": str(exc)}, sort_keys=True)}],
                        "isError": True,
                    },
                }
        return {
            "jsonrpc": "2.0",
            "id": msg_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }


def run_mcp_stdio_server(
    capsule_dir: str | Path = ".1sesh/capsules",
    *,
    registry_base_url: str = DEFAULT_REGISTRY_BASE_URL,
    instream: BinaryIO | None = None,
    outstream: TextIO | None = None,
) -> int:
    """Serve MCP over stdio (auto-detecting newline-delimited JSON-RPC vs Content-Length headers)."""
    srv = OneseshMcpServer(capsule_dir=capsule_dir, registry_base_url=registry_base_url)
    raw_in = instream if instream is not None else sys.stdin.buffer
    out = outstream if outstream is not None else sys.stdout

    while True:
        first_line = raw_in.readline()
        if not first_line:
            break
        stripped = first_line.strip()
        if not stripped:
            continue

        use_content_length = False
        if stripped.lower().startswith(b"content-length:"):
            use_content_length = True
            length = int(stripped.split(b":", 1)[1].strip())
            while True:
                hdr = raw_in.readline()
                if not hdr or hdr in (b"\r\n", b"\n"):
                    break
            body = raw_in.read(length)
            msg = json.loads(body.decode("utf-8"))
        else:
            msg = json.loads(stripped.decode("utf-8"))

        resp = srv.handle_jsonrpc(msg)
        if resp is not None:
            encoded = json.dumps(resp, separators=(",", ":"))
            if use_content_length:
                b_len = len(encoded.encode("utf-8"))
                out.write(f"Content-Length: {b_len}\r\n\r\n{encoded}")
            else:
                out.write(encoded + "\n")
            out.flush()
    return 0
