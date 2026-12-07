"""Diff-Native Git Repository `.crux` Capsule Compiler (`1sesh distill-repo`).

Compiles any local Git repository or public GitHub `owner/repo` slug into a
portable, offline-verifiable `25–80 KB` `<repo>.crux` (`CANON_VERSION = 2`)
capsule (`<repo>.crux.tar.gz`) directly queryable by `CruxRouter v2` (`1sesh ask`)
and verifiable by `1sesh verify`, `Collexiv` Gates `C1–C6`, and Browser WebCrypto.

Extraction channels (*"ingest changes, not states"*):
  1. AI Doctrine & Governance Rules (`rule:<slug>`):
     Walks commit history of `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`,
     `.github/copilot-instructions.md`, and `.cursor/rules/*.mdc`, stripping code
     fences and pairing line-level claims (`add -> assert`, `change -> supersede`,
     `remove -> retract`, cross-commit revival -> `ZOMBIE_RULE_REVIVAL`).
  2. Package, Runtime & Toolchain Pins (`dep:<pkg>`, `cfg:<setting>`):
     Walks commit history of `pyproject.toml`, `Cargo.toml`, `package.json`, and
     `go.mod`, recording exact dependency assertions, version supersessions,
     dependency removals (`retract`), and cross-commit reverts/revivals.
  3. CI & Release Infrastructure (`ci:<workflow>`):
     Extracts workflow runner images and language matrix targets from `.github/workflows/*.yml`.
  4. Revert & Breaking-Change Commits (`change:<id>`):
     Captures explicit `Revert "..."` retractions and `BREAKING CHANGE` / `!:` commits,
     with optional `--l4-enrich` (`block_network=True` Modal L4 `Qwen2.5-7B-Instruct`)
     semantic hunk extraction over commit messages and `CHANGELOG.md` deltas.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from typing import Any, Callable, Optional

from .onesesh_crux_capsule import (
    BUNDLE_SCHEMA,
    CANON_VERSION,
    CAPSULE_SCHEMA,
    CRUX_VERSION,
    HEAD_TSA_WITNESS_REL,
    RECEIPT_REL,
    _b64url_encode,
    _scan_content_files,
    _scan_declared_bundle_files,
    canonical_v2_bytes,
    er1_receipt_hash,
    load_or_create_signing_key,
    mint_capsule_er1_receipt,
    rust_event_head,
    rust_genesis_head,
    rust_request_hash,
    sha256_hex,
    stamp_rfc3161_standalone,
)

_RULE_CANDIDATE_PATHS = (
    "CLAUDE.md",
    "AGENTS.md",
    "GEMINI.md",
    ".cursorrules",
    ".github/copilot-instructions.md",
)
_MANIFEST_CANDIDATE_PATHS = (
    "pyproject.toml",
    "Cargo.toml",
    "package.json",
    "go.mod",
)

_FENCE_RE = re.compile(r"^```")
_MD_KV_RE = re.compile(
    r"^\s*(?:[-*+]\s+|\d+\.\s+)?(?:\*\*([^*]{2,64})\*\*|`([^`]{2,64})`|([A-Za-z][A-Za-z0-9 _./-]{2,48}))\s*(?::|—|--)\s*(.+)$"
)
_REQ_SPEC_RE = re.compile(r"^\s*([A-Za-z0-9_.-]+)\s*(?:\[[^\]]+\])?\s*([<>=!~]+\s*[^\s;,]+)")
_REVERT_RE = re.compile(r'^Revert\s+"([^"]+)"', re.IGNORECASE)
_BREAKING_RE = re.compile(r"^(?:[a-zA-Z0-9_-]+(?:\([^)]+\))?!:\s*(.+)|BREAKING CHANGE:\s*(.+))", re.IGNORECASE)


def _git_run(repo_dir: Path, args: list[str], timeout: float = 45.0) -> Optional[str]:
    env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
    try:
        res = subprocess.run(
            ["git", "-C", str(repo_dir), *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
            check=True,
        )
        return res.stdout
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired):
        return None


def _slugify_key(raw: str, max_len: int = 44) -> str:
    s = re.sub(r"[^a-zA-Z0-9_./-]+", "_", raw.strip().lower()).strip("_./-")
    return s[:max_len] or "unnamed"


def _clean_val(raw: str, max_len: int = 120) -> str:
    # Strip any accidental home paths or control chars
    s = re.sub(r"\s+", " ", raw.strip())
    s = re.sub(r"/(?:Users|home|Volumes)/[A-Za-z0-9_.-]+", "<workspace>", s)
    return s[:max_len]


def _extract_rule_claims(md_text: str) -> dict[str, str]:
    """Deterministically extract `(rule:<slug> -> definition)` pairs outside fenced code blocks."""
    claims: dict[str, str] = {}
    in_fence = False
    for raw_line in md_text.splitlines():
        if _FENCE_RE.match(raw_line.strip()):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _MD_KV_RE.match(raw_line)
        if not m:
            continue
        label = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        defn = _clean_val(m.group(4) or "")
        if len(label) < 2 or len(defn) < 3:
            continue
        k = f"rule:{_slugify_key(label)}"
        if k not in claims:
            claims[k] = defn
    return claims


def _extract_pyproject_claims(toml_text: str) -> Optional[dict[str, str]]:
    out: dict[str, str] = {}
    try:
        doc = tomllib.loads(toml_text)
    except Exception:
        return None
    proj = doc.get("project")
    if isinstance(proj, dict):
        if isinstance(proj.get("requires-python"), str):
            out["cfg:requires_python"] = _clean_val(proj["requires-python"], 64)
        for dep_line in proj.get("dependencies") or []:
            if isinstance(dep_line, str):
                m = _REQ_SPEC_RE.match(dep_line)
                if m:
                    pkg = _slugify_key(m.group(1))
                    spec = re.sub(r"\s+", "", m.group(2))
                    out[f"dep:{pkg}"] = _clean_val(spec, 64)
        opt_deps = proj.get("optional-dependencies")
        if isinstance(opt_deps, dict):
            for grp, lines in list(opt_deps.items())[:6]:
                if isinstance(lines, list):
                    for dep_line in lines[:12]:
                        if isinstance(dep_line, str):
                            m = _REQ_SPEC_RE.match(dep_line)
                            if m:
                                pkg = _slugify_key(m.group(1))
                                spec = re.sub(r"\s+", "", m.group(2))
                                out.setdefault(f"dep:{pkg}", _clean_val(spec, 64))
    dep_groups = doc.get("dependency-groups")
    if isinstance(dep_groups, dict):
        for grp, lines in list(dep_groups.items())[:4]:
            if isinstance(lines, list):
                for dep_line in lines[:15]:
                    if isinstance(dep_line, str):
                        m = _REQ_SPEC_RE.match(dep_line)
                        if m:
                            pkg = _slugify_key(m.group(1))
                            spec = re.sub(r"\s+", "", m.group(2))
                            out[f"devdep:{pkg}"] = _clean_val(spec, 64)
    bs = doc.get("build-system")
    if isinstance(bs, dict) and isinstance(bs.get("build-backend"), str):
        out["cfg:build_backend"] = _clean_val(bs["build-backend"], 64)
    tool = doc.get("tool")
    if isinstance(tool, dict):
        uv_cfg = tool.get("uv")
        if isinstance(uv_cfg, dict) and isinstance(uv_cfg.get("workspace"), dict):
            members = uv_cfg["workspace"].get("members")
            if isinstance(members, list):
                out["cfg:uv_workspace_members"] = _clean_val(",".join(str(x) for x in members[:8]), 96)
        poetry = tool.get("poetry")
        if isinstance(poetry, dict) and isinstance(poetry.get("dependencies"), dict):
            for k, v in poetry["dependencies"].items():
                pkg = _slugify_key(str(k))
                if pkg == "python" and isinstance(v, str):
                    out["cfg:requires_python"] = _clean_val(v, 64)
                elif isinstance(v, str):
                    out[f"dep:{pkg}"] = _clean_val(v, 64)
                elif isinstance(v, dict) and isinstance(v.get("version"), str):
                    out[f"dep:{pkg}"] = _clean_val(v["version"], 64)
        ruff = tool.get("ruff")
        if isinstance(ruff, dict) and "line-length" in ruff:
            out["cfg:ruff_line_length"] = str(ruff["line-length"])
    return out


def _extract_cargo_claims(toml_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        doc = tomllib.loads(toml_text)
    except Exception:
        return out
    pkg = doc.get("package")
    if isinstance(pkg, dict):
        if isinstance(pkg.get("edition"), str):
            out["cfg:rust_edition"] = _clean_val(pkg["edition"], 32)
        if isinstance(pkg.get("rust-version"), str):
            out["cfg:msrv"] = _clean_val(pkg["rust-version"], 32)
    ws = doc.get("workspace")
    if isinstance(ws, dict):
        ws_pkg = ws.get("package")
        if isinstance(ws_pkg, dict):
            if isinstance(ws_pkg.get("edition"), str):
                out["cfg:rust_edition"] = _clean_val(ws_pkg["edition"], 32)
            if isinstance(ws_pkg.get("rust-version"), str):
                out["cfg:msrv"] = _clean_val(ws_pkg["rust-version"], 32)
        if isinstance(ws.get("dependencies"), dict):
            for k, v in list(ws["dependencies"].items())[:40]:
                name = _slugify_key(str(k))
                if isinstance(v, str):
                    out[f"dep:{name}"] = _clean_val(v, 64)
                elif isinstance(v, dict) and isinstance(v.get("version"), str):
                    out[f"dep:{name}"] = _clean_val(v["version"], 64)
    if isinstance(doc.get("dependencies"), dict):
        for k, v in list(doc["dependencies"].items())[:40]:
            name = _slugify_key(str(k))
            if isinstance(v, str):
                out[f"dep:{name}"] = _clean_val(v, 64)
            elif isinstance(v, dict) and isinstance(v.get("version"), str):
                out[f"dep:{name}"] = _clean_val(v["version"], 64)
    return out


def _extract_package_json_claims(raw_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    try:
        doc = json.loads(raw_text)
    except Exception:
        return out
    if not isinstance(doc, dict):
        return out
    engines = doc.get("engines")
    if isinstance(engines, dict) and isinstance(engines.get("node"), str):
        out["cfg:node_engine"] = _clean_val(engines["node"], 48)
    if isinstance(doc.get("packageManager"), str):
        out["cfg:package_manager"] = _clean_val(doc["packageManager"], 64)
    for sec_name, prefix in (("dependencies", "dep"), ("devDependencies", "devdep")):
        sec = doc.get(sec_name)
        if isinstance(sec, dict):
            for k, v in list(sec.items())[:35]:
                if isinstance(v, str):
                    out[f"{prefix}:{_slugify_key(k)}"] = _clean_val(v, 64)
    return out


def _extract_gomod_claims(raw_text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    in_req = False
    count = 0
    for ln in raw_text.splitlines():
        s = ln.strip()
        if s.startswith("go "):
            out["cfg:go_version"] = _clean_val(s[3:].strip(), 32)
        elif s.startswith("toolchain "):
            out["cfg:go_toolchain"] = _clean_val(s[10:].strip(), 48)
        elif s.startswith("require ("):
            in_req = True
        elif in_req and s == ")":
            in_req = False
        elif (in_req or s.startswith("require ")) and "// indirect" not in s:
            body = s[8:].strip() if s.startswith("require ") else s
            parts = body.split()
            if len(parts) >= 2 and count < 35:
                mod_short = _slugify_key("/".join(parts[0].split("/")[-2:]))
                out[f"dep:{mod_short}"] = _clean_val(parts[1], 48)
                count += 1
    return out


def _extract_workflow_claims(rel_path: str, yml_text: str) -> dict[str, str]:
    wf = _slugify_key(Path(rel_path).stem, 24)
    out: dict[str, str] = {}
    runs = sorted(set(re.findall(r"runs-on:\s*([A-Za-z0-9_.-]+)", yml_text)))
    if runs:
        out[f"ci:{wf}.runs_on"] = _clean_val(",".join(runs[:4]), 64)
    uses = sorted(set(re.findall(r"uses:\s*([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[A-Za-z0-9_.-]+)", yml_text)))
    for act in uses[:5]:
        act_name, act_ref = act.split("@", 1)
        out[f"ci:{wf}.{_slugify_key(act_name.split('/')[-1], 24)}"] = _clean_val(act_ref[:16], 32)
    return out


def _extract_file_claims(rel_path: str, content: str) -> Optional[dict[str, str]]:
    base = os.path.basename(rel_path)
    if base == "pyproject.toml":
        return _extract_pyproject_claims(content)
    if base == "Cargo.toml":
        return _extract_cargo_claims(content)
    if base == "package.json":
        return _extract_package_json_claims(content)
    if base == "go.mod":
        return _extract_gomod_claims(content)
    if rel_path.startswith(".github/workflows/") and base.endswith((".yml", ".yaml")):
        return _extract_workflow_claims(rel_path, content)
    if base.endswith((".md", ".mdc")) or base == ".cursorrules":
        return _extract_rule_claims(content)
    return {}


def _discover_tracked_targets(repo_dir: Path, head_ref: str = "HEAD") -> list[str]:
    tree_out = _git_run(repo_dir, ["ls-tree", "-r", "--name-only", head_ref]) or ""
    files = set(ln.strip() for ln in tree_out.splitlines() if ln.strip())
    targets: list[str] = []
    for p in (*_MANIFEST_CANDIDATE_PATHS, *_RULE_CANDIDATE_PATHS):
        if p in files:
            targets.append(p)
    for f in sorted(files):
        if f.startswith(".cursor/rules/") and f.endswith((".md", ".mdc")):
            targets.append(f)
    wfs = sorted(f for f in files if f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml")))
    targets.extend(wfs[:3])
    # Include up to 2 nested package manifests for workspace monorepos
    nested = sorted(
        [
            f
            for f in files
            if os.path.basename(f) in _MANIFEST_CANDIDATE_PATHS and 1 <= f.count("/") <= 2
        ],
        key=lambda x: (x.count("/"), len(x)),
    )
    targets.extend(nested[:2])
    return targets[:12]


def _build_synthetic_hash_chained_events(
    generation: str,
    commit_episodes: list[dict[str, Any]],
) -> tuple[list[bytes], str]:
    """Construct canonical `onesesh.rust.event.v1\\0` hash-chained ledger lines
    representing each distilled commit episode chronologically (`1..K`)."""
    prev_head = rust_genesis_head(generation)
    lines: list[bytes] = []
    for idx, ep_doc in enumerate(commit_episodes, start=1):
        cmd = {
            "command_id": f"distill-ep-{idx:04d}-{ep_doc['commit'][:10]}",
            "expected_head": prev_head if idx > 1 else None,
            "payload": {
                "commit": ep_doc["commit"],
                "commit_ts": int(ep_doc["commit_ts"]),
                "episode": idx,
                "ops_count": len(ep_doc["ops"]),
                "ops": ep_doc["ops"][:25],
                "subject": ep_doc["subject"][:140],
            },
            "preconditions": {},
            "schema_version": 2,
            "type": "repo.distill_episode",
        }
        ev = {
            "command": cmd,
            "generation": generation,
            "previous_head": prev_head,
            "request_hash": rust_request_hash(cmd),
            "schema": "onesesh.rust.event/v1",
            "sequence": idx,
            "writes": [
                {
                    "data": {
                        "commit": ep_doc["commit"],
                        "episode": idx,
                        "ops_count": len(ep_doc["ops"]),
                    },
                    "key": f"repo_episode:{idx:04d}",
                    "kind": "repo_distill_episode",
                    "version": 1,
                }
            ],
        }
        ev_bytes = canonical_v2_bytes(ev)
        prev_head = rust_event_head(ev_bytes)
        lines.append(ev_bytes)
    return lines, prev_head


def distill_git_repository(
    repo_source: str | Path,
    output_dir: str | Path,
    *,
    repo_slug: Optional[str] = None,
    max_episodes: int = 40,
    max_entities: int = 96,
    signing_key_path: Optional[Path] = None,
    stamp_tsa: bool = False,
    emit_tar_gz: bool = True,
    l4_hunk_enricher: Optional[Callable[[list[dict[str, Any]]], list[dict[str, Any]]]] = None,
) -> dict[str, Any]:
    """Compile a local Git repository or remote GitHub URL / `owner/repo` slug
    into a self-verifying `<repo>.crux` capsule (+ `<repo>.crux.tar.gz`)."""
    out_path = Path(output_dir).resolve()
    if out_path.exists() and any(out_path.iterdir()):
        raise ValueError(f"refusing to overwrite non-empty output capsule: {out_path}")

    src_str = str(repo_source).strip()
    temp_clone_dir: Optional[tempfile.TemporaryDirectory[str]] = None
    try:
        local_candidate = Path(src_str)
        if local_candidate.exists():
            repo_dir = local_candidate.resolve()
            inferred_slug = repo_slug or repo_dir.name.removesuffix(".git")
        else:
            if re.match(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", src_str):
                clone_url = f"https://github.com/{src_str}.git"
                inferred_slug = repo_slug or src_str
            elif src_str.startswith(("https://", "http://", "git@")):
                clone_url = src_str
                parts = src_str.rstrip("/").removesuffix(".git").split("/")
                inferred_slug = repo_slug or "/".join(parts[-2:])
            else:
                raise FileNotFoundError(f"Repository source not found: {src_str}")

            temp_clone_dir = tempfile.TemporaryDirectory(prefix="1sesh-distill-")
            repo_dir = Path(temp_clone_dir.name) / "repo.git"
            env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}
            subprocess.run(
                [
                    "git",
                    "clone",
                    "--bare",
                    "--filter=blob:none",
                    "--single-branch",
                    clone_url,
                    str(repo_dir),
                ],
                check=True,
                capture_output=True,
                text=True,
                timeout=120,
                env=env,
            )

        head_sha = (_git_run(repo_dir, ["rev-parse", "HEAD"]) or "").strip()
        if not head_sha:
            raise RuntimeError(f"Unable to resolve git HEAD in {repo_dir}")

        targets = _discover_tracked_targets(repo_dir, head_sha)
        # Collect commits touching any tracked target (oldest -> newest)
        if targets:
            log_raw = (
                _git_run(
                    repo_dir,
                    ["log", "--first-parent", "--format=%H\t%ct\t%s", head_sha, "--", *targets],
                    timeout=60.0,
                )
                or ""
            )
        else:
            log_raw = ""
        if not log_raw.strip():
            log_raw = _git_run(repo_dir, ["log", "--first-parent", "-n", "120", "--format=%H\t%ct\t%s", head_sha]) or ""

        all_commits: list[tuple[str, int, str]] = []
        for ln in reversed([x for x in log_raw.splitlines() if x.strip()]):
            parts = ln.split("\t", 2)
            if len(parts) >= 2 and len(parts[0]) == 40:
                subj = parts[2] if len(parts) > 2 else ""
                all_commits.append((parts[0], int(parts[1]), _clean_val(subj, 140)))

        # Downsample evenly across history while always keeping first, reverts/breaking, and HEAD
        if len(all_commits) > max_episodes * 2:
            must_keep = {0, len(all_commits) - 1}
            for idx, (_sha, _ts, subj) in enumerate(all_commits):
                if _REVERT_RE.match(subj) or _BREAKING_RE.match(subj):
                    must_keep.add(idx)
            step = max(1, len(all_commits) // max_episodes)
            sampled_indices = sorted(must_keep | set(range(0, len(all_commits), step)))
            if len(sampled_indices) > max_episodes:
                # Keep evenly spaced subset preserving first & last
                stride = (len(sampled_indices) - 1) / max(1, max_episodes - 1)
                sampled_indices = sorted(
                    {0, len(all_commits) - 1}
                    | {sampled_indices[int(round(i * stride))] for i in range(max_episodes)}
                )[:max_episodes]
            selected_commits = [all_commits[i] for i in sampled_indices]
        else:
            selected_commits = all_commits[-max_episodes:] if len(all_commits) > max_episodes else all_commits

        # Walk selected commits chronologically and run diff-native state folding!
        active_entities: dict[str, dict[str, Any]] = {}
        timelines: dict[str, list[dict[str, Any]]] = {}
        retracted_graveyard: dict[str, tuple[int, str, str]] = {}  # key -> (ep, old_val, commit)
        superseded_values: dict[str, set[str]] = {}  # key -> set of dead old values
        catches: list[dict[str, Any]] = []
        commit_episodes: list[dict[str, Any]] = []
        snapshots: dict[str, dict[str, Any]] = {}

        tracked_key_budget: set[str] = set()
        key_owner_file: dict[str, str] = {}
        ep_num = 0

        for c_sha, c_ts, c_subj in selected_commits:
            combined_claims: dict[str, str] = {}
            parsed_files_this_commit: set[str] = set()
            missing_files_this_commit: set[str] = set()
            for rel_p in targets:
                blob_txt = _git_run(repo_dir, ["show", f"{c_sha}:{rel_p}"], timeout=20.0)
                if blob_txt is None:
                    missing_files_this_commit.add(rel_p)
                    continue
                file_claims = _extract_file_claims(rel_p, blob_txt)
                if file_claims is None:
                    # Transient syntax error in historical file — do not spuriously retract its keys
                    continue
                parsed_files_this_commit.add(rel_p)
                for fk, fv in file_claims.items():
                    if fk in tracked_key_budget or len(tracked_key_budget) < max_entities:
                        tracked_key_budget.add(fk)
                        if fk not in combined_claims:
                            combined_claims[fk] = fv
                            key_owner_file.setdefault(fk, rel_p)

            ops: list[dict[str, Any]] = []
            next_ep = ep_num + 1

            # 1. Explicit git revert / breaking-change markers
            rev_m = _REVERT_RE.match(c_subj)
            if rev_m:
                rk = f"revert:{_slugify_key(rev_m.group(1), 36)}"
                if rk in tracked_key_budget or len(tracked_key_budget) < max_entities:
                    tracked_key_budget.add(rk)
                    ops.append({"op": "retract", "key": rk, "value": _clean_val(rev_m.group(1), 80), "commit": c_sha[:12]})

            brk_m = _BREAKING_RE.match(c_subj)
            if brk_m:
                b_txt = _clean_val(brk_m.group(1) or brk_m.group(2) or c_subj, 96)
                bk = f"breaking:{_slugify_key(b_txt, 32)}"
                if bk in tracked_key_budget or len(tracked_key_budget) < max_entities:
                    tracked_key_budget.add(bk)
                    combined_claims[bk] = b_txt

            # 2. Diff-native pairing against current active_entities (`add -> assert`, `change -> supersede`, `remove -> retract`)
            for k, new_v in sorted(combined_claims.items()):
                cur_rec = active_entities.get(k)
                if cur_rec is None or cur_rec["status"] == "retracted":
                    # Check if this revives a previously retracted key!
                    if k in retracted_graveyard:
                        r_ep, r_val, r_sha = retracted_graveyard.pop(k)
                        catches.append({
                            "catch_type": "RETRACTED_ENTITY_REVIVED",
                            "episode": next_ep,
                            "commit": c_sha[:12],
                            "key": k,
                            "zombie_value": r_val,
                            "retracted_at_episode": r_ep,
                            "retracted_at_commit": r_sha[:12],
                            "active_status": "active",
                            "active_value": new_v,
                        })
                    ops.append({"op": "assert", "key": k, "value": new_v, "commit": c_sha[:12]})
                elif cur_rec["value"] != new_v:
                    # Check if `new_v` reverts back to a dead superseded value (cross-commit zombie/rollback!)
                    if new_v in superseded_values.get(k, set()):
                        catches.append({
                            "catch_type": "DEAD_VALUE_CAME_BACK_DETECTED",
                            "episode": next_ep,
                            "commit": c_sha[:12],
                            "key": k,
                            "zombie_value": new_v,
                            "previous_value": cur_rec["value"],
                            "active_status": "active",
                            "active_value": new_v,
                        })
                    ops.append({
                        "op": "supersede",
                        "key": k,
                        "old_value": cur_rec["value"],
                        "value": new_v,
                        "commit": c_sha[:12],
                    })

            # Detect removals (`remove -> retract`) on keys whose owning file parsed cleanly or was deleted
            if targets:
                for k, cur_rec in sorted(list(active_entities.items())):
                    owner_f = key_owner_file.get(k)
                    if (
                        cur_rec["status"] == "active"
                        and owner_f is not None
                        and (owner_f in parsed_files_this_commit or owner_f in missing_files_this_commit)
                        and k not in combined_claims
                    ):
                        ops.append({
                            "op": "retract",
                            "key": k,
                            "old_value": cur_rec["value"],
                            "commit": c_sha[:12],
                        })

            # Skip no-op commits unless it's the final HEAD commit and we have 0 episodes so far
            if not ops and (ep_num > 0 or c_sha != selected_commits[-1][0]):
                continue

            ep_num = next_ep
            if not ops:
                # Minimal anchor assertion for repositories without standard manifests
                ops.append({"op": "assert", "key": "cfg:head_commit", "value": c_sha[:12], "commit": c_sha[:12]})

            for op in ops:
                k = op["key"]
                kind = op["op"]
                if kind == "assert":
                    active_entities[k] = {
                        "key": k,
                        "value": op["value"],
                        "status": "active",
                        "since_episode": ep_num,
                        "since_commit": c_sha[:12],
                        "depends_on": [],
                    }
                    timelines.setdefault(k, []).append({
                        "start_episode": ep_num,
                        "start_commit": c_sha[:12],
                        "end_episode": None,
                        "end_reason": None,
                        "value": op["value"],
                    })
                elif kind == "supersede":
                    old_v = active_entities[k]["value"]
                    superseded_values.setdefault(k, set()).add(old_v)
                    segs = timelines.setdefault(k, [])
                    if segs and segs[-1]["end_episode"] is None:
                        segs[-1]["end_episode"] = ep_num
                        segs[-1]["end_reason"] = "superseded"
                    active_entities[k] = {
                        "key": k,
                        "value": op["value"],
                        "status": "active",
                        "since_episode": ep_num,
                        "since_commit": c_sha[:12],
                        "depends_on": [],
                    }
                    segs.append({
                        "start_episode": ep_num,
                        "start_commit": c_sha[:12],
                        "end_episode": None,
                        "end_reason": None,
                        "value": op["value"],
                    })
                elif kind == "retract":
                    old_v = active_entities.get(k, {}).get("value", op.get("value", "retracted"))
                    segs = timelines.setdefault(k, [])
                    if segs and segs[-1]["end_episode"] is None:
                        segs[-1]["end_episode"] = ep_num
                        segs[-1]["end_reason"] = "retracted"
                    active_entities[k] = {
                        "key": k,
                        "value": old_v,
                        "status": "retracted",
                        "since_episode": ep_num,
                        "since_commit": c_sha[:12],
                        "depends_on": [],
                    }
                    retracted_graveyard[k] = (ep_num, old_v, c_sha)

            commit_episodes.append({
                "episode": ep_num,
                "commit": c_sha,
                "commit_ts": c_ts,
                "subject": c_subj,
                "ops": ops,
            })
            # Compact per-episode entity state snapshot (`timelines` stored once on latest episode to stay 25-80 KB!)
            snapshots[str(ep_num)] = {
                "episode": ep_num,
                "commit": c_sha[:12],
                "commit_ts": c_ts,
                "entities": json.loads(json.dumps(active_entities)),
            }

        if l4_hunk_enricher is not None and commit_episodes:
            extra_notes = l4_hunk_enricher(commit_episodes)
            if extra_notes:
                commit_episodes[-1]["l4_enriched_hunks"] = extra_notes

        latest_key = str(ep_num)
        snapshots[latest_key]["timelines"] = timelines
        snapshots[latest_key]["catches"] = catches

        # Assemble valid `<repo>.crux/` (`sagrada.crux.episode-capsule/v1`) directory!
        safe_ep_id = re.sub(r"[^a-zA-Z0-9._-]+", "--", inferred_slug).strip("-")
        generation = f"crux-repo-{safe_ep_id[:36]}"

        for sub in ("events", "packs/blobs", "mouths", "mind", "receipts", "witnesses"):
            (out_path / sub).mkdir(parents=True, exist_ok=True)

        event_lines, final_head = _build_synthetic_hash_chained_events(generation, commit_episodes)
        sequence = len(event_lines)
        events_raw = b"\n".join(event_lines) + (b"\n" if event_lines else b"")
        (out_path / "events" / "events.jsonl").write_bytes(events_raw)

        corpus_manifest = {
            "schema": "onesesh.events.corpus-manifest/v1",
            "store_schema_version": 2,
            "generation": generation,
            "genesis_head": rust_genesis_head(generation),
            "event_count": sequence,
            "final_head": final_head,
            "events_jsonl_sha256": sha256_hex(events_raw),
        }
        (out_path / "events" / "CORPUS_MANIFEST.json").write_bytes(canonical_v2_bytes(corpus_manifest))

        # Summary blob in `packs/blobs/<sha256>`
        active_cnt = sum(1 for v in active_entities.values() if v["status"] == "active")
        retracted_cnt = sum(1 for v in active_entities.values() if v["status"] == "retracted")
        superseded_cnt = sum(
            1 for segs in timelines.values() for s in segs if s.get("end_reason") == "superseded"
        )
        repo_summary_blob = canonical_v2_bytes({
            "schema": "collexiv.repo-brain.summary/v1",
            "repo_slug": inferred_slug,
            "head_commit": head_sha,
            "tracked_files": targets,
            "episodes_distilled": sequence,
            "entities_total": len(active_entities),
            "entities_active": active_cnt,
            "entities_retracted": retracted_cnt,
            "segments_superseded": superseded_cnt,
            "zombie_and_revival_catches": len(catches),
            "episode_commits": [
                {"episode": ce["episode"], "commit": ce["commit"][:12], "commit_ts": ce["commit_ts"], "subject": ce["subject"]}
                for ce in commit_episodes
            ],
        })
        blob_sha = sha256_hex(repo_summary_blob)
        (out_path / "packs" / "blobs" / blob_sha).write_bytes(repo_summary_blob)

        metrics_doc = {
            "schema": "onesesh.packs.metrics/v1",
            "episode_id": safe_ep_id,
            "generation": generation,
            "head": final_head,
            "sequence": sequence,
            "metrics": {
                "repo_slug": inferred_slug,
                "head_commit": head_sha,
                "episodes_distilled": sequence,
                "entities_total": len(active_entities),
                "entities_active": active_cnt,
                "entities_retracted": retracted_cnt,
                "segments_superseded": superseded_cnt,
                "zombie_catches": len(catches),
            },
            "bundled_public_blobs": [{"sha256": blob_sha, "size_bytes": len(repo_summary_blob)}],
        }
        (out_path / "packs" / "metrics_manifest.json").write_bytes(canonical_v2_bytes(metrics_doc))

        (out_path / "mouths" / "instrument_profiles.json").write_bytes(
            canonical_v2_bytes({"schema": "onesesh.mouths.profiles/v1", "profiles": []})
        )
        (out_path / "mouths" / "model_manifests.json").write_bytes(
            canonical_v2_bytes({"schema": "onesesh.mouths.models/v1", "models": []})
        )

        timelines_bytes = canonical_v2_bytes({
            "schema": "onesesh.timelines/v1",
            "episode_id": safe_ep_id,
            "generation": generation,
            "sequence": sequence,
            "head": final_head,
            "causal_turns": [],
        })
        (out_path / "timelines.json").write_bytes(timelines_bytes)

        catches_bytes = canonical_v2_bytes({
            "schema": "onesesh.catches/v1",
            "episode_id": safe_ep_id,
            "redacted_private_commitments": [],
            "catches": catches,
        })
        (out_path / "catches.json").write_bytes(catches_bytes)

        # Externalized `mind/manifest.json` + `mind/snapshots.json` (excluded from `manifest["files"]` per HONESTY.md!)
        beliefs_list = [
            {
                "key": k,
                "value": rec["value"],
                "status": rec["status"],
                "since_episode": rec["since_episode"],
                "since_commit": rec["since_commit"],
            }
            for k, rec in sorted(active_entities.items())
        ]
        mind_body = {
            "crux": CRUX_VERSION,
            "kind": "belief-state",
            "schema": "sagrada.crux.belief-state/v2",
            "canon_version": CANON_VERSION,
            "episode_id": safe_ep_id,
            "repo_slug": inferred_slug,
            "head_commit": head_sha,
            "ledger_head": final_head,
            "beliefs": beliefs_list,
        }
        mind_hash = sha256_hex(canonical_v2_bytes(mind_body))
        (out_path / "mind" / "manifest.json").write_bytes(
            canonical_v2_bytes(dict(mind_body, state_hash=f"sha256:{mind_hash}"))
        )
        (out_path / "mind" / "snapshots.json").write_bytes(canonical_v2_bytes(snapshots))

        # Pre-receipt content_root & signed ER1 receipt
        content_files = _scan_content_files(out_path)
        content_root = sha256_hex(canonical_v2_bytes(content_files))
        priv_raw, pub_raw = load_or_create_signing_key(signing_key_path)
        receipt = mint_capsule_er1_receipt(
            episode_id=safe_ep_id,
            generation=generation,
            sequence=sequence,
            head=final_head,
            content_root=content_root,
            causal_digest=sha256_hex(timelines_bytes),
            redacted_digest=sha256_hex(catches_bytes),
            private_key_raw=priv_raw,
        )
        (out_path / RECEIPT_REL).write_bytes(canonical_v2_bytes(receipt))
        r_hash = er1_receipt_hash(receipt)

        if stamp_tsa:
            (out_path / "witnesses" / "tsa_roots").mkdir(parents=True, exist_ok=True)
            w_head = stamp_rfc3161_standalone("receipt_hash", r_hash, out_path)
            (out_path / HEAD_TSA_WITNESS_REL).write_bytes(canonical_v2_bytes(w_head))

        # Remove unused empty `witnesses` dir if no TSA witness was requested
        if not any((out_path / "witnesses").iterdir()):
            (out_path / "witnesses").rmdir()

        declared_files = _scan_declared_bundle_files(out_path)
        manifest = {
            "schema": BUNDLE_SCHEMA,
            "capsule_schema": CAPSULE_SCHEMA,
            "crux": CRUX_VERSION,
            "canon_version": CANON_VERSION,
            "episode_id": safe_ep_id,
            "generation": generation,
            "sequence": sequence,
            "head": final_head,
            "receipt": RECEIPT_REL,
            "capsule_content_root": content_root,
            "receipt_hash": r_hash,
            "signer_public_key": _b64url_encode(pub_raw),
            "externalized_mind": {
                "path": "mind/manifest.json",
                "snapshots_path": "mind/snapshots.json",
                "byte_stability_excluded": True,
                "state_hash": f"sha256:{mind_hash}",
            },
            "files": declared_files,
        }
        manifest_bytes = canonical_v2_bytes(manifest)
        (out_path / "manifest.json").write_bytes(manifest_bytes)

        tar_gz_path: Optional[Path] = None
        tar_gz_bytes = 0
        if emit_tar_gz:
            tar_gz_path = out_path.parent / f"{out_path.name.removesuffix('.crux')}.crux.tar.gz"
            with tarfile.open(tar_gz_path, "w:gz", format=tarfile.PAX_FORMAT) as tf:
                arc_root = out_path.name if out_path.name.endswith(".crux") else f"{out_path.name}.crux"
                for p in sorted(out_path.rglob("*")):
                    if not p.is_file():
                        continue
                    rel = p.relative_to(out_path).as_posix()
                    ti = tarfile.TarInfo(name=f"{arc_root}/{rel}")
                    raw_b = p.read_bytes()
                    ti.size = len(raw_b)
                    ti.mtime = 1767225600
                    ti.mode = 0o644
                    ti.uid = 0
                    ti.gid = 0
                    ti.uname = ""
                    ti.gname = ""
                    import io

                    tf.addfile(ti, io.BytesIO(raw_b))
            tar_gz_bytes = tar_gz_path.stat().st_size

        return {
            "ok": True,
            "repo_slug": inferred_slug,
            "head_commit": head_sha,
            "capsule_dir": str(out_path),
            "tar_gz_path": str(tar_gz_path) if tar_gz_path else None,
            "tar_gz_bytes": tar_gz_bytes,
            "manifest_sha256": sha256_hex(manifest_bytes),
            "receipt_hash": r_hash,
            "signer_public_key": _b64url_encode(pub_raw),
            "episodes_distilled": sequence,
            "entities_total": len(active_entities),
            "entities_active": active_cnt,
            "entities_retracted": retracted_cnt,
            "segments_superseded": superseded_cnt,
            "zombie_catches": len(catches),
            "tracked_files": targets,
        }
    finally:
        if temp_clone_dir is not None:
            temp_clone_dir.cleanup()
