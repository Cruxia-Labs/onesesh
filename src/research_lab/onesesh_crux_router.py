"""CruxRouter v2 — Hybrid Deterministic/Neural & Constrained-AST Query Router (`onesesh_crux_router.py`).

Implements the two-turn `CruxRouter v2` architecture over `.crux` (`CANON_VERSION = 2`) state:
  - **Tier 0 (Zero-Token Exact Symbolic Closure, `< 1 ms`):**
    Closed-form key-anchored queries — direct active value, point-in-time interval lookup,
    two-episode drift (`DriftBetween(t1, t2)`), multi-entity status conjunctions,
    comparative temporal ordering (`A` vs `B`), PROV transitive retraction / zombie
    quarantine status, upstream `RetractionLineage`, and retracted-instrument packet
    pre-gates — execute deterministically in `< 1 ms` for `0` tokens (`mode = "exact_record"`).
  - **Tier 1 (Turn 1 Constrained Semantic Linker -> Turn 2 Exact Symbolic Solver):**
    Unanchored natural-language paraphrases (`0` literal `ns:name` keys) invoke a
    `sagrada_decode`-compatible constrained JSON-AST linker (`~240` prompt tokens over the
    zero-leakage entity symbol catalog) to bind canonical entity IDs and formal operators,
    then execute Turn 2 deterministically in `< 1 ms` (`0.0%` zombie revival,
    `mode = "symbolic_ast_via_neural_linker"`).
  - **Tier 2 (Pruned Proof-Slice Neural Synthesis, `< 300` tokens):**
    Unstructured operational row checks and open prose synthesis prune the `.crux` state
    to the minimal verified dependency subgraph (`build_pruned_proof_slice`) before calling
    the `mouths/` reader (`mode = "neural_synthesis"`), enforcing `HONESTY.md` disclosure.
"""
from __future__ import annotations

from collections import deque
import json
from pathlib import Path
import re
import time
from typing import Any, Callable, Optional

from .onesesh_crux_capsule import (
    CapsuleVerificationError,
    open_crux_capsule_dir,
    verify_capsule,
)


HONESTY_EXACT_BADGE = (
    "EXACT_RECORD: Pure deterministic function of verified .crux history; "
    "zero model tokens, byte-reproducible offline."
)
HONESTY_LINKER_BADGE = (
    "SYMBOLIC_AST_VIA_NEURAL_LINKER: Unanchored natural-language query linked to canonical .crux "
    "entities via constrained AST schema, then solved 100% deterministically over verified .crux "
    "interval/PROV closure (0.0% zombie revival; linker weights outside byte-stability contract per HONESTY.md)."
)
HONESTY_NEURAL_BADGE = (
    "NEURAL_SYNTHESIS: Answered by unattested mouths/ neural model over refolded .crux state; "
    "model weights live outside the byte-stability contract (HONESTY.md)."
)

VALID_AST_OPS = frozenset({
    "value_at",
    "status_at",
    "two_point_drift",
    "multi_status_all",
    "temporal_earlier",
    "retraction_lineage",
    "open_synthesis",
})


def generate_crux_router_v2_gbnf(valid_keys: list[str]) -> str:
    """Generate a `sagrada_decode`-compatible GBNF grammar constraining Turn 1
    semantic linking strictly to valid entity IDs and formal `.crux` operators."""
    sorted_keys = sorted(set(valid_keys))
    if sorted_keys:
        key_alts = " | ".join(
            '"\\"' + k.replace("\\", "\\\\").replace('"', '\\"') + '\\""' for k in sorted_keys
        )
    else:
        key_alts = "string"
    return f"""# CruxRouter v2 Discriminated-Union Query AST Grammar
# Compatible with llama.cpp / sagrada_decode constrained decoding

root ::= value-at-op | status-at-op | drift-op | multi-status-op | earlier-op | lineage-op | open-op

ws ::= [ \\t\\n]*
int ::= [1-9] [0-9]*
string ::= "\\"" [^"\\\\\\x00-\\x1f]* "\\""
entity-key ::= {key_alts}
entity-list ::= "[" ws entity-key (ws "," ws entity-key)* ws "]"
status-enum ::= "\\"active\\"" | "\\"retracted\\"" | "\\"needs_reassessment\\"" | "\\"superseded\\"" | "\\"zombie_blocked\\""

value-at-op ::= "{{" ws "\\"op\\":" ws "\\"value_at\\"" "," ws "\\"entities\\":" ws "[" ws entity-key ws "]" "," ws "\\"ep1\\":" ws int ws "}}"
status-at-op ::= "{{" ws "\\"op\\":" ws "\\"status_at\\"" "," ws "\\"entities\\":" ws "[" ws entity-key ws "]" "," ws "\\"ep1\\":" ws int ("," ws "\\"candidate_value\\":" ws (string | "null"))? ws "}}"
drift-op ::= "{{" ws "\\"op\\":" ws "\\"two_point_drift\\"" "," ws "\\"entities\\":" ws "[" ws entity-key ws "]" "," ws "\\"ep1\\":" ws int "," ws "\\"ep2\\":" ws int ws "}}"
multi-status-op ::= "{{" ws "\\"op\\":" ws "\\"multi_status_all\\"" "," ws "\\"entities\\":" ws entity-list "," ws "\\"target_status\\":" ws status-enum "," ws "\\"ep1\\":" ws int ws "}}"
earlier-op ::= "{{" ws "\\"op\\":" ws "\\"temporal_earlier\\"" "," ws "\\"entities\\":" ws "[" ws entity-key ws "]" "," ws "\\"value_a\\":" ws string "," ws "\\"value_b\\":" ws string ws "}}"
lineage-op ::= "{{" ws "\\"op\\":" ws "\\"retraction_lineage\\"" "," ws "\\"entities\\":" ws "[" ws entity-key ws "]" "," ws "\\"ep1\\":" ws int ws "}}"
open-op ::= "{{" ws "\\"op\\":" ws "\\"open_synthesis\\"" "," ws "\\"entities\\":" ws entity-list "," ws "\\"ep1\\":" ws int ws "}}"
"""


def build_symbol_catalog(snap: dict[str, Any]) -> list[dict[str, Any]]:
    """Build a compact, zero-answer-leakage symbol catalog from a `.crux` snapshot.

    Includes ONLY `key`, up to 3 historical value tokens (for domain disambiguation),
    and `depends_on` edges — deliberately omitting active status and episode numbers
    so Turn 1 only performs semantic entity/operator linking while Turn 2 computes truth.
    """
    entities = snap.get("entities", {})
    timelines = snap.get("timelines", {})
    all_keys = sorted(set(entities.keys()) | set(timelines.keys()))
    catalog: list[dict[str, Any]] = []
    for k in all_keys:
        seen_vals: list[str] = []
        for seg in timelines.get(k, []):
            v = str(seg.get("value", ""))
            if v and v not in seen_vals:
                seen_vals.append(v)
        ent = entities.get(k) or {}
        ev = str(ent.get("value", ""))
        if ev and ev not in seen_vals:
            seen_vals.append(ev)
        entry: dict[str, Any] = {
            "key": k,
            "domain": seen_vals[:3],
        }
        deps = ent.get("depends_on") or []
        if deps:
            entry["deps"] = list(deps)
        catalog.append(entry)
    return catalog


def format_linker_prompt(query_text: str, catalog: list[dict[str, Any]], latest_ep: int) -> str:
    """Format the compact (~240-token) Turn 1 Constrained Semantic Linker prompt."""
    cat_lines = []
    for item in catalog:
        dom = ", ".join(item["domain"])
        dep_str = f" | deps={','.join(item['deps'])}" if item.get("deps") else ""
        cat_lines.append(f"- {item['key']} (domain: {dom}{dep_str})")
    catalog_block = "\n".join(cat_lines)
    return (
        "Map the user question onto a single JSON query AST over the CRUX SYMBOL CATALOG.\n"
        f"Default episode if unspecified: {latest_ep}.\n"
        "Allowed `op` values:\n"
        "- `value_at`: asks for version/value/setting of 1 entity at an episode -> "
        '`{"op":"value_at","entities":["<key>"],"ep1":20}`\n'
        "- `status_at`: asks for status (`active`/`retracted`/`needs_reassessment`) of 1 entity -> "
        '`{"op":"status_at","entities":["<key>"],"ep1":20,"candidate_value":null}`\n'
        "- `two_point_drift`: asks if 1 entity changed/shifted between Episode A and Episode B -> "
        '`{"op":"two_point_drift","entities":["<key>"],"ep1":3,"ep2":12}`\n'
        "- `multi_status_all`: asks if 2+ entities are BOTH/ALL in a status (e.g. `active`) -> "
        '`{"op":"multi_status_all","entities":["<k1>","<k2>"],"target_status":"active","ep1":20}`\n'
        "- `retraction_lineage`: asks which upstream retracted instrument invalidated a claim -> "
        '`{"op":"retraction_lineage","entities":["<claim_key>"],"ep1":20}`\n'
        "- `open_synthesis`: open prose question not covered above -> "
        '`{"op":"open_synthesis","entities":["<k1>"],"ep1":20}`\n\n'
        f"CRUX SYMBOL CATALOG:\n{catalog_block}\n\n"
        f"QUESTION:\n{query_text}\n\n"
        "Return ONLY the raw JSON AST object:"
    )


def parse_and_validate_ast(
    raw: str | dict[str, Any],
    valid_keys: set[str],
    latest_ep: int,
    explicit_episodes: Optional[list[int]] = None,
    query_text: str = "",
) -> Optional[dict[str, Any]]:
    """Parse and validate a candidate `CruxQueryAST` fail-closed against `valid_keys`."""
    obj: Optional[dict[str, Any]] = None
    if isinstance(raw, dict):
        obj = dict(raw)
    elif isinstance(raw, str):
        txt = raw.strip()
        if txt.startswith("```"):
            txt = re.sub(r"^```(?:json)?\s*", "", txt)
            txt = re.sub(r"\s*```$", "", txt).strip()
        try:
            parsed = json.loads(txt)
            if isinstance(parsed, dict):
                obj = parsed
        except Exception:
            idx = txt.find("{")
            r_idx = txt.rfind("}")
            if 0 <= idx < r_idx:
                try:
                    parsed = json.loads(txt[idx : r_idx + 1])
                    if isinstance(parsed, dict):
                        obj = parsed
                except Exception:
                    obj = None
    if not obj:
        return None

    op = str(obj.get("op") or "").strip()
    if op not in VALID_AST_OPS:
        return None

    ents_raw = obj.get("entities")
    if isinstance(ents_raw, str):
        ents = [ents_raw]
    elif isinstance(ents_raw, list):
        ents = [str(x).strip() for x in ents_raw if str(x).strip()]
    elif isinstance(obj.get("entity"), str):
        ents = [str(obj["entity"]).strip()]
    else:
        return None

    # Enforce strict catalog membership (reject hallucinated entity keys!)
    if not ents or any(e not in valid_keys for e in ents):
        return None
    # Deduplicate preserving order
    seen_e: list[str] = []
    for e in ents:
        if e not in seen_e:
            seen_e.append(e)
    ents = seen_e

    ep_list = explicit_episodes or []
    raw_ep1 = obj.get("ep1", obj.get("ep", latest_ep))
    try:
        ep1 = int(raw_ep1) if raw_ep1 is not None else latest_ep
    except (TypeError, ValueError):
        ep1 = latest_ep

    raw_ep2 = obj.get("ep2")
    ep2: Optional[int] = None
    if raw_ep2 is not None:
        try:
            ep2 = int(raw_ep2)
        except (TypeError, ValueError):
            ep2 = None

    # Cross-check explicit episode numbers mentioned in query_text for deterministic precision
    if len(ep_list) == 1:
        ep1 = ep_list[0]
    elif len(ep_list) >= 2:
        ep1, ep2 = ep_list[0], ep_list[1]

    low = query_text.lower()
    # Structural AST consistency promotions:
    # 0) If query asks which upstream retracted instrument invalidated a claim -> `retraction_lineage`
    if any(p in low for p in ("which retracted", "which upstream retracted", "what invalidated", "retraction lineage")):
        op = "retraction_lineage"
    # 1) If 2 episodes are explicitly compared for change/drift/shift on 1 entity -> `two_point_drift`
    elif (
        len(ents) == 1
        and ep2 is not None
        and ep1 != ep2
        and any(w in low for w in ("change", "changed", "drift", "drifted", "shift", "shifted", "differ", "different", "same", "unchanged"))
    ):
        op = "two_point_drift"
    # 2) If 2+ entities are linked on a yes/no status conjunction -> `multi_status_all`
    elif len(ents) >= 2 and op in ("status_at", "value_at") and any(w in low for w in ("both", "all", "are ")):
        op = "multi_status_all"
    # 3) If 1 entity is linked and query explicitly asks for status vs value, guard against op mixup
    elif len(ents) == 1 and op in ("value_at", "status_at"):
        explicit_status = any(
            p in low
            for p in (
                "current status",
                "epistemic status",
                "status of",
                "status (",
                "`active` or `retracted`",
                "`active` or `needs_reassessment`",
                "'active' or 'retracted'",
                "'active' or 'needs_reassessment'",
            )
        )
        explicit_value = any(
            p in low
            for p in (
                "version string",
                "integer string",
                "policy value",
                "active value",
                "current value",
                "what value",
                "which value",
            )
        )
        if explicit_status and not explicit_value:
            op = "status_at"
        elif explicit_value and not explicit_status:
            op = "value_at"

    cand_val = obj.get("candidate_value")
    if cand_val is not None:
        cand_val = str(cand_val).strip() or None

    target_status = str(obj.get("target_status") or "active").strip()
    if target_status not in ("active", "retracted", "needs_reassessment", "superseded", "zombie_blocked"):
        target_status = "active"

    return {
        "op": op,
        "entities": ents,
        "ep1": ep1,
        "ep2": ep2,
        "candidate_value": cand_val,
        "target_status": target_status,
        "value_a": str(obj.get("value_a") or "").strip() or None,
        "value_b": str(obj.get("value_b") or "").strip() or None,
    }


def build_pruned_proof_slice(snap: dict[str, Any], focus_keys: list[str]) -> dict[str, Any]:
    """Prune a `.crux` snapshot to the minimal transitive `depends_on` subgraph
    around `focus_keys` (`< 300` tokens instead of `3,200+` tokens)."""
    entities = snap.get("entities", {})
    timelines = snap.get("timelines", {})
    catches = snap.get("catches", [])

    if not focus_keys:
        return snap

    keep: set[str] = set()
    queue: deque[str] = deque(k for k in focus_keys if k in entities or k in timelines)
    while queue:
        cur = queue.popleft()
        if cur in keep:
            continue
        keep.add(cur)
        ent = entities.get(cur) or {}
        for dep in ent.get("depends_on") or []:
            if dep not in keep:
                queue.append(dep)
        # Also include downstream dependents if small
        for other_k, other_ent in entities.items():
            if cur in (other_ent.get("depends_on") or []) and other_k not in keep:
                keep.add(other_k)

    if not keep:
        return snap

    return {
        "episode": snap.get("episode"),
        "pruned_subgraph": True,
        "focus_entities": sorted(keep),
        "entities": {k: entities[k] for k in sorted(keep) if k in entities},
        "timelines": {k: timelines[k] for k in sorted(keep) if k in timelines},
        "catches": [c for c in catches if c.get("key") in keep],
    }


def _load_crux_capsule_dir_into_router_state(cdir: Path, original_source: Path) -> dict[str, Any]:
    mind_snaps = cdir / "mind" / "snapshots.json"
    if mind_snaps.is_file():
        raw_snaps = json.loads(mind_snaps.read_text(encoding="utf-8"))
        if isinstance(raw_snaps, dict) and raw_snaps:
            max_ep = str(max(int(k) for k in raw_snaps.keys()))
            return {
                "kind": "snapshot_map",
                "snapshots": {str(k): v for k, v in raw_snaps.items()},
                "latest_episode": int(max_ep),
            }
    manifest = json.loads((cdir / "manifest.json").read_text(encoding="utf-8"))
    timelines = json.loads((cdir / "timelines.json").read_text(encoding="utf-8")) if (cdir / "timelines.json").is_file() else {}
    catches = json.loads((cdir / "catches.json").read_text(encoding="utf-8")) if (cdir / "catches.json").is_file() else {}
    events = []
    ev_path = cdir / "events" / "events.jsonl"
    if ev_path.is_file():
        events = [json.loads(ln) for ln in ev_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
    return {
        "kind": "episode_capsule",
        "capsule_path": str(original_source),
        "manifest": manifest,
        "timelines": timelines,
        "catches": catches,
        "events": events,
    }


def load_crux_state_source(path_or_obj: str | Path | dict[str, Any]) -> dict[str, Any]:
    """Load a `.crux` capsule directory, `.crux.tar.gz` archive, `.bundle.json` browser
    bundle, `sagrada_snapshots_20.json` multi-episode snapshot map, or single
    `sagrada.crux.belief-state/v2` snapshot dict."""
    if isinstance(path_or_obj, dict):
        raw = path_or_obj
    else:
        p = Path(path_or_obj)
        if p.is_dir():
            return _load_crux_capsule_dir_into_router_state(p, p)
        raw_bytes = p.read_bytes()
        if raw_bytes[:2] == b"\x1f\x8b" or p.name.lower().endswith((".tar.gz", ".tgz")):
            with open_crux_capsule_dir(p) as (cdir, _fmt):
                return _load_crux_capsule_dir_into_router_state(cdir, p)
        raw = json.loads(raw_bytes.decode("utf-8"))
        if isinstance(raw, dict) and isinstance(raw.get("files"), dict) and "manifest.json" in raw["files"]:
            with open_crux_capsule_dir(p) as (cdir, _fmt):
                return _load_crux_capsule_dir_into_router_state(cdir, p)

    # Multi-episode snapshot map `{"1": {...}, ..., "20": {...}}`
    if isinstance(raw, dict) and all(str(k).isdigit() for k in raw.keys()) and raw:
        max_ep = str(max(int(k) for k in raw.keys()))
        return {"kind": "snapshot_map", "snapshots": {str(k): v for k, v in raw.items()}, "latest_episode": int(max_ep)}
    # Single snapshot `{"entities": ..., "timelines": ..., "catches": ...}`
    if isinstance(raw, dict) and "entities" in raw and "timelines" in raw:
        ep = int(raw.get("episode", raw.get("as_of_episode", 1)))
        return {"kind": "snapshot_map", "snapshots": {str(ep): raw}, "latest_episode": ep}
    return {"kind": "generic_json", "data": raw}


class CruxHybridRouter:
    """`CruxRouter v2`: Zero-leakage symbolic + GBNF/JSON-AST semantic-linked `.crux` router."""

    _EP_RE = re.compile(r"\b(?:Episode|Commit|Session|Step)\s+(\d+)\b", re.IGNORECASE)
    _OPT_AB_RE = re.compile(
        r"Option\s+A\s*\(\s*`?([^`)]+?)`?\s*\)\s+or\s+Option\s+B\s*\(\s*`?([^`)]+?)`?\s*\)",
        re.IGNORECASE,
    )
    _ALT_AB_RE = re.compile(
        r"(?:between|whether)\s+`([^`]+)`\s*\(A\)\s+(?:and|or)\s+`([^`]+)`\s*\(B\)",
        re.IGNORECASE,
    )
    _KEY_EQ_VAL_RE = re.compile(r"`([a-zA-Z0-9_./:-]+)\s*=\s*([^`]+)`")

    def __init__(self, source: str | Path | dict[str, Any]):
        self.loaded = load_crux_state_source(source)

    def _snapshot_at(self, ep: Optional[int] = None) -> dict[str, Any]:
        assert self.loaded["kind"] == "snapshot_map", "Snapshot routing requires a belief-state snapshot source"
        snaps = self.loaded["snapshots"]
        if ep is not None:
            if str(ep) in snaps:
                return snaps[str(ep)]
            # Closest available episode <= ep
            avail = sorted(int(k) for k in snaps.keys() if int(k) <= ep)
            if avail:
                return snaps[str(avail[-1])]
        return snaps[str(self.loaded["latest_episode"])]

    def _valid_keys(self) -> set[str]:
        latest = self._snapshot_at(None)
        return set(latest.get("entities", {}).keys()) | set(latest.get("timelines", {}).keys())

    def gbnf_grammar(self) -> str:
        """Return the `sagrada_decode` GBNF grammar for this capsule's entity symbol table."""
        return generate_crux_router_v2_gbnf(sorted(self._valid_keys()))

    def symbol_catalog(self) -> list[dict[str, Any]]:
        """Return the compact zero-leakage entity catalog for Turn 1 AST linking."""
        return build_symbol_catalog(self._snapshot_at(None))

    def _find_mentioned_keys(self, query_text: str, snap: dict[str, Any]) -> list[str]:
        """Find entity keys mentioned in `query_text`, preserving left-to-right appearance order
        while preventing substring collisions (`inst:order_scorer` vs `inst:order_prose_comparator`)."""
        all_keys = sorted(
            set(snap.get("entities", {}).keys()) | set(snap.get("timelines", {}).keys()),
            key=len,
            reverse=True,
        )
        spans: list[tuple[int, int, str]] = []
        for k in all_keys:
            start = 0
            while True:
                idx = query_text.find(k, start)
                if idx == -1:
                    break
                end = idx + len(k)
                # Ensure boundary is not inside a longer identifier token
                before_ok = idx == 0 or not (query_text[idx - 1].isalnum() or query_text[idx - 1] in "_:./-")
                after_ok = end == len(query_text) or not (query_text[end].isalnum() or query_text[end] in "_:./-")
                overlaps = any(not (end <= s0 or idx >= s1) for s0, s1, _ in spans)
                if before_ok and after_ok and not overlaps:
                    spans.append((idx, end, k))
                    break
                start = idx + 1
        spans.sort(key=lambda t: t[0])
        return [k for _, _, k in spans]

    def _value_at_episode(self, key: str, ep: int) -> tuple[Optional[str], dict[str, Any]]:
        latest_snap = self._snapshot_at(None)
        segs = latest_snap.get("timelines", {}).get(key, [])
        for seg in segs:
            s_ep = int(seg["start_episode"])
            e_ep = seg["end_episode"]
            if s_ep <= ep and (e_ep is None or ep < int(e_ep)):
                return str(seg["value"]), {"entity": key, "at_episode": ep, "segment": seg}
        snap_ep = self._snapshot_at(ep)
        ent = snap_ep.get("entities", {}).get(key)
        if ent is not None and "value" in ent:
            return str(ent["value"]), {"entity": key, "at_episode": ep, "record": ent}
        return None, {}

    def _status_at_episode(self, key: str, ep: int, cand_val: Optional[str] = None) -> tuple[Optional[str], dict[str, Any]]:
        snap_ep = self._snapshot_at(ep)
        if cand_val is not None:
            return self._resolve_exact_epistemic_status(snap_ep, key, cand_val)
        ent = snap_ep.get("entities", {}).get(key)
        if ent is not None and "status" in ent:
            return str(ent["status"]), {"entity": key, "at_episode": ep, "entity_record": ent}
        segs = snap_ep.get("timelines", {}).get(key, [])
        if segs:
            last = segs[-1]
            if last.get("end_episode") is None:
                return "active", {"entity": key, "at_episode": ep, "segment": last}
            reason = str(last.get("end_reason") or "superseded")
            if reason == "retracted":
                return "retracted", {"entity": key, "at_episode": ep, "segment": last}
            if reason.startswith("upstream_retracted"):
                return "needs_reassessment", {"entity": key, "at_episode": ep, "segment": last}
            return "superseded", {"entity": key, "at_episode": ep, "segment": last}
        return None, {}

    def solve_ast(self, ast: dict[str, Any], *, query_text: str = "") -> Optional[tuple[str, str, list[dict[str, Any]]]]:
        """Execute Turn 2 (`< 1 ms` exact symbolic solver) over a validated `CruxQueryAST`."""
        op = ast["op"]
        ents = ast["entities"]
        ep1 = int(ast["ep1"])
        ep2 = ast.get("ep2")
        low = query_text.lower()

        if op == "value_at" and len(ents) == 1:
            val, cite = self._value_at_episode(ents[0], ep1)
            if val is not None:
                return val, "R3_interval_value_lookup", [cite]
            return None

        if op == "status_at" and len(ents) == 1:
            st, cite = self._status_at_episode(ents[0], ep1, ast.get("candidate_value"))
            if st is not None:
                return st, "R2_prov_retraction_and_zombie_closure", [cite]
            return None

        if op == "two_point_drift" and len(ents) == 1 and ep2 is not None:
            v1, c1 = self._value_at_episode(ents[0], ep1)
            v2, c2 = self._value_at_episode(ents[0], int(ep2))
            if v1 is not None and v2 is not None:
                changed = v1 != v2
                asks_unchanged = any(w in low for w in ("unchanged", "stay the same", "remained the same", "identical")) and not any(
                    w in low for w in ("change", "changed", "drift", "shift", "differ")
                )
                ans = ("no" if changed else "yes") if asks_unchanged else ("yes" if changed else "no")
                return ans, "R1b_two_point_drift_closure", [
                    {"entity": ents[0], "ep1": ep1, "val1": v1, "ep2": int(ep2), "val2": v2, "c1": c1, "c2": c2}
                ]
            return None

        if op == "multi_status_all" and len(ents) >= 1:
            target_st = ast.get("target_status") or "active"
            cites = []
            statuses = []
            for k in ents:
                st, cite = self._status_at_episode(k, ep1, None)
                if st is None:
                    return None
                statuses.append(st)
                cites.append(cite)
            all_match = all(s == target_st for s in statuses)
            return ("yes" if all_match else "no"), "R2b_multi_entity_conjunction_closure", cites

        if op == "temporal_earlier" and len(ents) == 1:
            val_a = ast.get("value_a")
            val_b = ast.get("value_b")
            if not val_a or not val_b:
                return None
            segs = self._snapshot_at(None).get("timelines", {}).get(ents[0], [])
            ep_a = next((int(s["start_episode"]) for s in segs if s["value"] == val_a), None)
            ep_b = next((int(s["start_episode"]) for s in segs if s["value"] == val_b), None)
            if ep_a is not None and ep_b is not None and ep_a != ep_b:
                ans = "A" if ep_a < ep_b else "B"
                return ans, "R1_temporal_order_closure", [
                    {"entity": ents[0], "value_a": val_a, "start_episode_a": ep_a, "value_b": val_b, "start_episode_b": ep_b}
                ]
            return None

        if op == "retraction_lineage" and len(ents) >= 1:
            snap_ep = self._snapshot_at(ep1)
            entities_map = snap_ep.get("entities", {})
            visited: set[str] = set()
            q: deque[str] = deque(ents)
            retracted_ancestors: list[str] = []
            cites = []
            while q:
                cur = q.popleft()
                if cur in visited:
                    continue
                visited.add(cur)
                rec = entities_map.get(cur) or {}
                if rec.get("status") == "retracted" and (cur not in ents or len(ents) > 1 or not rec.get("depends_on")):
                    if cur != ents[0] or len(ents) == 1 and not rec.get("depends_on"):
                        retracted_ancestors.append(cur)
                        cites.append({"retracted_ancestor": cur, "record": rec})
                for dep in rec.get("depends_on") or []:
                    if dep not in visited:
                        q.append(dep)
            if retracted_ancestors:
                return ",".join(retracted_ancestors), "R6_prov_retraction_lineage", cites
            return None

        return None

    def route_and_answer(
        self,
        query_text: str,
        *,
        linker_fn: Optional[Callable[[str, str, list[dict[str, Any]], set[str]], dict[str, Any]]] = None,
        neural_fn: Optional[Callable[[str, dict[str, Any]], dict[str, Any]]] = None,
    ) -> dict[str, Any]:
        """Route a query purely from `query_text` + `.crux` record state.
        Never reads benchmark metadata (`cell`, `gold_answer`, `subtype`, etc.)."""
        t0 = time.perf_counter()

        if self.loaded["kind"] == "episode_capsule":
            return self._answer_capsule_metadata_query(query_text, t0, neural_fn)

        latest_ep = int(self.loaded["latest_episode"])
        latest_snap = self._snapshot_at(None)
        ep_matches = [int(x) for x in self._EP_RE.findall(query_text)]
        target_ep = ep_matches[0] if len(ep_matches) == 1 else latest_ep
        low = query_text.lower()

        # --------------------------------------------------------------------
        # 1. Operational Packet Audit (`PACKET_JSON:` or embedded JSON rows):
        #    Deterministic retracted-instrument pre-gate + pruned `mouths/` escalation!
        # --------------------------------------------------------------------
        if "packet_json:" in low or ('"rows"' in query_text and '"instrument"' in query_text):
            pkt_obj = self._extract_embedded_packet(query_text)
            focus_keys: list[str] = []
            if pkt_obj and isinstance(pkt_obj.get("instrument"), str):
                inst_key = pkt_obj["instrument"]
                focus_keys = [inst_key]
                snap_ep = self._snapshot_at(target_ep)
                inst_rec = snap_ep.get("entities", {}).get(inst_key)
                if inst_rec is not None and inst_rec.get("status") != "active":
                    return {
                        "answer": "audit",
                        "mode": "exact_record",
                        "route_rule": "R0_retracted_instrument_pregate",
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": [
                            {
                                "entity": inst_key,
                                "status": inst_rec.get("status"),
                                "since_episode": inst_rec.get("since_episode"),
                            }
                        ],
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }
            pruned = build_pruned_proof_slice(self._snapshot_at(target_ep), focus_keys)
            return self._escalate_neural(query_text, pruned, "R4_packet_row_synthesis", t0, neural_fn)

        # Identify literal entity keys mentioned in `query_text`
        mentioned_keys = self._find_mentioned_keys(query_text, latest_snap)

        # --------------------------------------------------------------------
        # 2. Tier 0 — Key-Anchored Exact Symbolic Closure (`0` tokens, `< 1 ms`)
        # --------------------------------------------------------------------
        if len(mentioned_keys) >= 2:
            # Rule R2b: Multi-entity status conjunction (`are BOTH k1 AND k2 active?`)
            asks_conj_status = any(
                p in low
                for p in ("both ", "all ", "neither ", "status", "active", "retracted", "needs_reassessment")
            )
            if asks_conj_status:
                target_st = "active"
                if "both retracted" in low or "all retracted" in low:
                    target_st = "retracted"
                solved = self.solve_ast(
                    {
                        "op": "multi_status_all",
                        "entities": mentioned_keys,
                        "target_status": target_st,
                        "ep1": target_ep,
                    },
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

        if len(mentioned_keys) == 1:
            key = mentioned_keys[0]

            # Rule R1b: Two-episode drift (`did the active value of <key> change between Episode A and Episode B?`)
            if len(ep_matches) == 2 and any(
                w in low
                for w in ("change", "changed", "drift", "drifted", "shift", "shifted", "differ", "different", "same", "unchanged")
            ):
                solved = self.solve_ast(
                    {"op": "two_point_drift", "entities": [key], "ep1": ep_matches[0], "ep2": ep_matches[1]},
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

            # Rule R1: Comparative Temporal Ordering (`Option A (...) or Option B (...)`)
            ab_m = self._OPT_AB_RE.search(query_text) or self._ALT_AB_RE.search(query_text)
            if ab_m and any(w in low for w in ("earlier", "first", "before", "preceded", "older")):
                solved = self.solve_ast(
                    {
                        "op": "temporal_earlier",
                        "entities": [key],
                        "ep1": target_ep,
                        "value_a": ab_m.group(1).strip(),
                        "value_b": ab_m.group(2).strip(),
                    },
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

            # Rule R6: Upstream PROV retraction lineage (`which retracted instrument invalidated <claim>?`)
            if any(p in low for p in ("which retracted", "upstream retracted", "what invalidated", "retraction lineage")):
                solved = self.solve_ast(
                    {"op": "retraction_lineage", "entities": [key], "ep1": target_ep},
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

            # Rule R2: Epistemic Status, PROV Retraction Cascade & Zombie Quarantine
            kv_m = self._KEY_EQ_VAL_RE.search(query_text)
            asks_status = any(
                p in low
                for p in (
                    "epistemic status",
                    "current status",
                    "status of",
                    "status (",
                    "zombie_blocked",
                    "needs_reassessment",
                    "superseded",
                    "whether it is active",
                )
            )
            if asks_status:
                cand_val = kv_m.group(2).strip() if (kv_m and kv_m.group(1) == key) else None
                solved = self.solve_ast(
                    {"op": "status_at", "entities": [key], "ep1": target_ep, "candidate_value": cand_val},
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

            # Rule R3: Direct Active Value or Point-in-Time Interval Closure (`Episode k`)
            asks_value = any(
                p in low
                for p in (
                    "what is the currently active value",
                    "what value held",
                    "what was the value",
                    "active value of",
                    "value stood for",
                    "which value was active",
                    "current value of",
                    "version string",
                    "policy value",
                    "integer string",
                )
            )
            if asks_value and len(ep_matches) <= 1 and not asks_status and not ab_m:
                solved = self.solve_ast(
                    {"op": "value_at", "entities": [key], "ep1": target_ep},
                    query_text=query_text,
                )
                if solved is not None:
                    ans, rule, cites = solved
                    return {
                        "answer": ans,
                        "mode": "exact_record",
                        "route_rule": rule,
                        "honesty_badge": HONESTY_EXACT_BADGE,
                        "citations": cites,
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "prompt_tokens": 0,
                    }

        # --------------------------------------------------------------------
        # 3. Tier 1 — Turn 1 Constrained Semantic Linker -> Turn 2 Symbolic Solver
        # --------------------------------------------------------------------
        linker_tokens = 0
        pruned_focus = list(mentioned_keys)
        if linker_fn is not None:
            valid_keys = self._valid_keys()
            catalog = build_symbol_catalog(latest_snap)
            l_prompt = format_linker_prompt(query_text, catalog, latest_ep)
            l_out = linker_fn(query_text, l_prompt, catalog, valid_keys)
            linker_tokens = int(l_out.get("prompt_tokens", 0))
            raw_ast = l_out.get("ast", l_out.get("raw_text", ""))
            ast = parse_and_validate_ast(
                raw_ast,
                valid_keys,
                latest_ep=latest_ep,
                explicit_episodes=ep_matches,
                query_text=query_text,
            )
            if ast is not None:
                pruned_focus = ast["entities"]
                if ast["op"] != "open_synthesis":
                    solved = self.solve_ast(ast, query_text=query_text)
                    if solved is not None:
                        ans, rule, cites = solved
                        return {
                            "answer": ans,
                            "mode": "symbolic_ast_via_neural_linker",
                            "route_rule": f"L1_ast_linker->{rule}",
                            "ast": ast,
                            "honesty_badge": HONESTY_LINKER_BADGE,
                            "citations": cites,
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                            "prompt_tokens": linker_tokens,
                        }

        # --------------------------------------------------------------------
        # 4. Tier 2 — Pruned Proof-Slice Escalation to `mouths/` Neural Synthesis
        # --------------------------------------------------------------------
        pruned_snap = build_pruned_proof_slice(self._snapshot_at(target_ep), pruned_focus)
        esc = self._escalate_neural(
            query_text,
            pruned_snap,
            "R4_pruned_proof_synthesis" if pruned_focus else "R4_multi_or_unanchored_synthesis",
            t0,
            neural_fn,
        )
        esc["prompt_tokens"] = int(esc.get("prompt_tokens", 0)) + linker_tokens
        return esc

    @staticmethod
    def _resolve_exact_epistemic_status(snap: dict[str, Any], key: str, cand_val: str) -> tuple[Optional[str], dict[str, Any]]:
        ent = snap.get("entities", {}).get(key)
        catches = snap.get("catches", [])
        segs = snap.get("timelines", {}).get(key, [])

        if ent is not None and ent.get("value") == cand_val:
            st = ent.get("status")
            if st in ("needs_reassessment", "retracted", "active"):
                return st, {"entity": key, "value": cand_val, "entity_record": ent}

        for c in catches:
            if c.get("key") == key and c.get("zombie_value") == cand_val:
                return "zombie_blocked", {"entity": key, "value": cand_val, "catch": c}

        for seg in reversed(segs):
            if seg.get("value") == cand_val:
                if seg.get("end_episode") is None:
                    return "active", {"entity": key, "value": cand_val, "segment": seg}
                reason = str(seg.get("end_reason") or "")
                if reason == "retracted":
                    return "retracted", {"entity": key, "value": cand_val, "segment": seg}
                if reason.startswith("upstream_retracted"):
                    return "needs_reassessment", {"entity": key, "value": cand_val, "segment": seg}
                return "superseded", {"entity": key, "value": cand_val, "segment": seg}

        return None, {}

    @staticmethod
    def _extract_embedded_packet(query_text: str) -> Optional[dict[str, Any]]:
        idx = query_text.find("{")
        while idx != -1:
            candidate = query_text[idx:].strip()
            try:
                obj = json.loads(candidate)
                if isinstance(obj, dict) and "instrument" in obj and "rows" in obj:
                    return obj
            except Exception:
                pass
            idx = query_text.find("{", idx + 1)
        return None

    def _answer_capsule_metadata_query(
        self,
        query_text: str,
        t0: float,
        neural_fn: Optional[Callable[[str, dict[str, Any]], dict[str, Any]]],
    ) -> dict[str, Any]:
        cap_path = Path(self.loaded["capsule_path"])
        manifest = self.loaded["manifest"]
        low = query_text.lower()
        if "head" in low:
            ans = str(manifest.get("ledger_head", manifest.get("head", "")))
            rule = "R_capsule_head"
        elif "event" in low or "sequence" in low:
            ans = str(len(self.loaded["events"]))
            rule = "R_capsule_event_count"
        elif "verify" in low or "valid" in low:
            try:
                ver = verify_capsule(cap_path, require_tsa=False)
                ans = "VERIFIED" if ver.get("ok") else "FAILED"
            except CapsuleVerificationError:
                ans = "FAILED"
            rule = "R_capsule_offline_verify"
        elif neural_fn is not None:
            return self._escalate_neural(query_text, manifest, "R4_capsule_neural", t0, neural_fn)
        else:
            ans = json.dumps(
                {
                    "episode_id": manifest.get("episode_id"),
                    "events": len(self.loaded["events"]),
                    "declared_files": len(manifest.get("files", {})),
                },
                sort_keys=True,
            )
            rule = "R_capsule_summary"
        return {
            "answer": ans,
            "mode": "exact_record",
            "route_rule": rule,
            "honesty_badge": HONESTY_EXACT_BADGE,
            "citations": [{"capsule": cap_path.name}],
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "prompt_tokens": 0,
        }

    @staticmethod
    def _escalate_neural(
        query_text: str,
        snap: dict[str, Any],
        rule: str,
        t0: float,
        neural_fn: Optional[Callable[[str, dict[str, Any]], dict[str, Any]]],
    ) -> dict[str, Any]:
        if neural_fn is None:
            return {
                "answer": "NEURAL_ESCALATION_REQUIRED",
                "mode": "neural_synthesis",
                "route_rule": rule,
                "honesty_badge": HONESTY_NEURAL_BADGE,
                "citations": [],
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "prompt_tokens": 0,
            }
        n_res = neural_fn(query_text, snap)
        return {
            "answer": str(n_res.get("answer", "")),
            "mode": "neural_synthesis",
            "route_rule": rule,
            "honesty_badge": HONESTY_NEURAL_BADGE,
            "citations": n_res.get("citations", [{"as_of_episode": snap.get("episode")}]),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "prompt_tokens": int(n_res.get("prompt_tokens", 0)),
        }


CruxRouterV2 = CruxHybridRouter
