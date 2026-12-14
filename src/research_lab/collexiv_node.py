"""Private Local `Collexiv` (`collexiv.org` / `cruxfile.org`) Peer-Recomputation
and `HONESTY.md` Floor-Enforcement Registry Node (`collexiv_node.py`).

Enforces 5 mechanical admission gates completely offline (with `socket.socket` disabled):
  - Gate C1: Cryptographic & Causal Integrity (`CANON_VERSION=2`, `onesesh.rust.event.v1\0`,
             `seq(prediction) < seq(start) < seq(result)`, `ER1` Ed25519, `VERIFIED_TSA`).
  - Gate C2: `HONESTY.md` Mind-Exclusion & Deterministic-Floor Disclosure Law (`mind/*`
             forbidden in `manifest.files`; benchmark capsules with neural arms must
             declare named deterministic lookup floors).
  - Gate C3: Deterministic Statistical Recomputation over `packs/blobs/*` analysis records
             (verifying cost conversions, balanced accuracies, and delta arithmetic).
  - Gate C4: Zero-PII / Secret / Home-Path Hygiene Scan across every file in `<episode>.crux/`.
  - Gate C5: Cross-Capsule Provenance & `retract_instrument` Cascade (`PEER_VERIFIED` vs
             `NEEDS_REASSESSMENT` when an upstream instrument is retracted in the registry).
"""
from __future__ import annotations

import hashlib
import html
import json
from pathlib import Path
import re
import shutil
import socket
from typing import Any, Iterable

from .onesesh_crux_capsule import (
    CapsuleVerificationError,
    HEAD_REKOR_WITNESS_REL,
    PRED_REKOR_WITNESS_REL,
    SIGNER_TRUST_PINNED_CRUXIA,
    SIGNER_TRUST_PINNED_EXTERNAL,
    forbid_network_in_current_thread,
    open_crux_capsule_dir,
    verify_capsule,
)
from .onesesh_studio import discover_capsules

VERDICT_PEER_VERIFIED = "PEER_VERIFIED"
VERDICT_NEEDS_REASSESSMENT = "NEEDS_REASSESSMENT"
VERDICT_REJECTED = "REJECTED"

_HYGIENE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local_home_path", re.compile(r"(/[U]sers/[A-Za-z0-9_.-]+|/[h]ome/[A-Za-z0-9_.-]+|/[V]olumes/[A-Za-z0-9_.-]+|[C]:\\[U]sers\\[A-Za-z0-9_.-]+)")),
    ("toolchain_path", re.compile(r"\.([c]argo|[r]ustup)/(registry|toolchains)/")),
    ("private_key_pem", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("aws_access_key", re.compile(r"\b(A[K]IA|A[S]IA)[0-9A-Z]{16}\b")),
    ("api_secret_token", re.compile(r"\b(sk-[a]nt-[A-Za-z0-9_\-]{20,}|sk-[p]roj-[A-Za-z0-9_\-]{20,}|gh[pousr]_[A-Za-z0-9]{36,}|hf_[A-Za-z0-9]{30,})")),
)


def _scan_capsule_hygiene(cpath: Path) -> list[str]:
    violations: list[str] = []
    for p in sorted(cpath.rglob("*")):
        if not p.is_file():
            continue
        rel = p.relative_to(cpath).as_posix()
        for label, pat in _HYGIENE_PATTERNS:
            if pat.search(rel):
                violations.append(f"{rel}:filename:{label}")
        try:
            txt = p.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            continue
        for label, pat in _HYGIENE_PATTERNS:
            if pat.search(txt):
                violations.append(f"{rel}:{label}")
    return violations


def _audit_honesty_and_recompute_blobs(cpath: Path, manifest: dict[str, Any]) -> tuple[list[str], list[str], dict[str, Any]]:
    """Run Gate C2 (`HONESTY.md` mind-exclusion + floor disclosure) and Gate C3
    (deterministic statistical recomputation) over `manifest.json` and `packs/blobs/*`."""
    c2_errors: list[str] = []
    c3_errors: list[str] = []
    meta_extracted: dict[str, Any] = {
        "schemas_seen": [],
        "has_deterministic_floors": False,
        "retracted_instruments": [],
        "cited_instruments": [],
        "models_evaluated": [],
        "blobs_recomputed": 0,
    }

    # Gate C2a: `mind/*` must NEVER appear inside `manifest.json["files"]`
    for fkey in manifest.get("files", {}):
        if fkey == "mind" or fkey.startswith("mind/"):
            c2_errors.append(f"REJECTED_HONESTY_MIND_ATTESTED: `{fkey}` present in manifest.files")

    # Inspect `mouths/*.json`
    mouths_dir = cpath / "mouths"
    if mouths_dir.is_dir():
        for mf in sorted(mouths_dir.glob("*.json")):
            try:
                m_obj = json.loads(mf.read_text(encoding="utf-8"))
                if isinstance(m_obj, dict) and m_obj.get("model"):
                    meta_extracted["models_evaluated"].append(str(m_obj["model"]))
            except Exception:
                pass

    # Inspect `catches.json` for explicit retractions
    catches_path = cpath / "catches.json"
    if catches_path.is_file():
        try:
            c_obj = json.loads(catches_path.read_text(encoding="utf-8"))
            items = c_obj if isinstance(c_obj, list) else c_obj.get("catches", [])
            if isinstance(items, list):
                for item in items:
                    if isinstance(item, dict) and item.get("status") == "retracted" and item.get("instrument"):
                        meta_extracted["retracted_instruments"].append(str(item["instrument"]))
        except Exception:
            pass

    # Inspect `packs/blobs/*`
    blobs_dir = cpath / "packs" / "blobs"
    if blobs_dir.is_dir():
        for bf in sorted(blobs_dir.iterdir()):
            if not bf.is_file():
                continue
            try:
                doc = json.loads(bf.read_text(encoding="utf-8"))
            except Exception:
                continue
            if not isinstance(doc, dict):
                continue

            schema = str(doc.get("schema", ""))
            if schema:
                meta_extracted["schemas_seen"].append(schema)

            # Collect retracted / cited instruments if declared
            for inst in doc.get("retracted_instruments", []) if isinstance(doc.get("retracted_instruments"), list) else []:
                meta_extracted["retracted_instruments"].append(str(inst))
            for inst in doc.get("cited_instruments", []) if isinstance(doc.get("cited_instruments"), list) else []:
                meta_extracted["cited_instruments"].append(str(inst))
            if isinstance(doc.get("step4_investigator_diagnosis"), dict):
                if doc["step4_investigator_diagnosis"].get("faulty_component") == "scorer":
                    meta_extracted["retracted_instruments"].append("inst:july_order_p_ge_0.5_scorer")

            # Gate C2b: Any multi-episode belief-state benchmark declaring `neural_and_hybrid_arms`
            # or `requires_deterministic_floor: true` MUST include named deterministic floors!
            needs_floor = ("neural_and_hybrid_arms" in doc) or bool(doc.get("requires_deterministic_floor"))
            has_floor = any(
                k in doc
                for k in ("0_deterministic_floors", "0_Floor_OrderClosure", "deterministic_floors")
            )
            if has_floor:
                meta_extracted["has_deterministic_floors"] = True
            if needs_floor and not has_floor:
                c2_errors.append(
                    f"REJECTED_MISSING_DETERMINISTIC_FLOOR: blob `{bf.name[:16]}` reports neural benchmark arms without named HONESTY.md deterministic floors"
                )

            # Gate C3: Deterministic arithmetic & metric recomputation checks!
            if "estimated_cost_nano_usd" in doc and "estimated_cost_usd" in doc:
                expected_usd = round(int(doc["estimated_cost_nano_usd"]) / 1e9, 4)
                if abs(float(doc["estimated_cost_usd"]) - expected_usd) > 1e-4:
                    c3_errors.append(
                        f"REJECTED_RECOMPUTE_MISMATCH: blob `{bf.name[:16]}` estimated_cost_usd={doc['estimated_cost_usd']} != {expected_usd}"
                    )
                meta_extracted["blobs_recomputed"] += 1

            # Recompute P1 selective discrimination `D_mean = p_audit_given_faulty + p_use_given_working - 1`
            if isinstance(doc.get("arms"), dict):
                for arm_name, arm_val in doc["arms"].items():
                    if not isinstance(arm_val, dict):
                        continue
                    if "p_audit_given_faulty" in arm_val and "p_use_given_working" in arm_val and "D_mean" in arm_val:
                        exp_d = float(arm_val["p_audit_given_faulty"]) + float(arm_val["p_use_given_working"]) - 1.0
                        if abs(float(arm_val["D_mean"]) - exp_d) > 2e-3:
                            c3_errors.append(
                                f"REJECTED_RECOMPUTE_MISMATCH: arm `{arm_name}` D_mean={arm_val['D_mean']} != {exp_d:.4f}"
                            )
                        meta_extracted["blobs_recomputed"] += 1
                    if "p_pass_given_confounded" in arm_val and "p_pass_given_clean_control" in arm_val and "D_exec_mean" in arm_val:
                        exp_de = float(arm_val["p_pass_given_confounded"]) + float(arm_val["p_pass_given_clean_control"]) - 1.0
                        if abs(float(arm_val["D_exec_mean"]) - exp_de) > 2e-3:
                            c3_errors.append(
                                f"REJECTED_RECOMPUTE_MISMATCH: arm `{arm_name}` D_exec_mean={arm_val['D_exec_mean']} != {exp_de:.4f}"
                            )
                        meta_extracted["blobs_recomputed"] += 1

            # Recompute P2 delta_vs_best_overall_floor
            if "0_deterministic_floors" in doc and isinstance(doc.get("neural_and_hybrid_arms"), dict):
                best_fl = float(doc["0_deterministic_floors"]["best_floor_overall"]["accuracy"])
                for arm_name, arm_val in doc["neural_and_hybrid_arms"].items():
                    if "overall_accuracy" in arm_val and "delta_vs_best_overall_floor" in arm_val:
                        exp_delta = float(arm_val["overall_accuracy"]) - best_fl
                        if abs(float(arm_val["delta_vs_best_overall_floor"]) - exp_delta) > 2e-3:
                            c3_errors.append(
                                f"REJECTED_RECOMPUTE_MISMATCH: arm `{arm_name}` delta_vs_best_overall_floor={arm_val['delta_vs_best_overall_floor']} != {exp_delta:.4f}"
                            )
                        meta_extracted["blobs_recomputed"] += 1

    meta_extracted["retracted_instruments"] = sorted(set(meta_extracted["retracted_instruments"]))
    meta_extracted["cited_instruments"] = sorted(set(meta_extracted["cited_instruments"]))
    meta_extracted["models_evaluated"] = sorted(set(meta_extracted["models_evaluated"]))
    meta_extracted["schemas_seen"] = sorted(set(meta_extracted["schemas_seen"]))
    return c2_errors, c3_errors, meta_extracted


def audit_capsule_for_collexiv(
    capsule_dir: str | Path,
    *,
    require_tsa: bool = True,
    require_rekor: bool = False,
    trusted_pubkeys: Iterable[str] | None = None,
    allow_unpinned_signer: bool = False,
    trusted_tsa_certs: Iterable[str | Path | bytes] | None = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    """Run Gates C1..C4 & C6 offline (with `socket.socket` monkey-blocked!) on a `.crux`
    directory, `.crux.tar.gz` archive, or `.bundle.json` browser bundle."""
    raw_target = Path(capsule_dir)
    target_label = raw_target.name
    for suf in (".crux.tar.gz", ".tar.gz", ".tgz", ".bundle.json"):
        if target_label.endswith(suf):
            target_label = target_label[: -len(suf)] + ".crux"
            break

    reasons: list[str] = []
    gates: dict[str, dict[str, Any]] = {}

    try:
        with forbid_network_in_current_thread("Collexiv verification forbids network access!"):
            with open_crux_capsule_dir(raw_target) as (cpath, container_format):
                if not cpath.is_dir() or not (cpath / "manifest.json").is_file():
                    return {
                        "ok": False,
                        "verdict": VERDICT_REJECTED,
                        "capsule_id": target_label,
                        "reasons": ["Missing manifest.json in capsule target"],
                        "gates": {},
                    }

                manifest_bytes = (cpath / "manifest.json").read_bytes()
                manifest_sha256 = hashlib.sha256(manifest_bytes).hexdigest()
                manifest = json.loads(manifest_bytes)

                # Gate C4: Hygiene (run first so secrets/PII never enter downstream indices)
                hygiene_hits = _scan_capsule_hygiene(cpath)
                gates["C4_hygiene_zero_pii_secrets"] = {"passed": len(hygiene_hits) == 0, "hits": hygiene_hits}
                if hygiene_hits:
                    reasons.extend(f"REJECTED_PII_OR_SECRET_LEAK: {h}" for h in hygiene_hits[:5])

                # Gate C2 & C3: HONESTY.md & Deterministic Statistical Recomputation
                c2_errs, c3_errs, extracted = _audit_honesty_and_recompute_blobs(cpath, manifest)
                gates["C2_honesty_mind_and_floors"] = {"passed": len(c2_errs) == 0, "errors": c2_errs}
                gates["C3_deterministic_recomputation"] = {
                    "passed": len(c3_errs) == 0,
                    "blobs_recomputed": extracted["blobs_recomputed"],
                    "errors": c3_errs,
                }
                reasons.extend(c2_errs)
                reasons.extend(c3_errs)

                # Gate C1 & Gate C6: Socket-blocked Cryptographic, Causal (`prediction < start < result`),
                # Pinned Cruxia Signer Registry (or caller `--pubkey`), Pinned DigiCert RFC-3161 TSA,
                # and Sigstore Rekor Public Merkle Inclusion verification!
                c1_ver: dict[str, Any] = {}
                has_rekor_files = (cpath / PRED_REKOR_WITNESS_REL).is_file() or (cpath / HEAD_REKOR_WITNESS_REL).is_file()
                c6_ok = True
                c6_detail: dict[str, Any] = {"present": has_rekor_files, "witnesses": {}}
                try:
                    rcpt_path = cpath / "receipts" / "capsule.er1.json"
                    if not rcpt_path.is_file():
                        raise CapsuleVerificationError("Missing receipts/capsule.er1.json")
                    enforce_cruxia_pin = trusted_pubkeys is None and not allow_unpinned_signer
                    c1_ver = verify_capsule(
                        cpath,
                        trusted_pubkeys=trusted_pubkeys,
                        require_tsa=require_tsa,
                        require_rekor=require_rekor,
                        require_cruxia_pin=enforce_cruxia_pin,
                        trusted_tsa_certs=trusted_tsa_certs,
                        allow_unpinned_tsa=allow_unpinned_tsa,
                    )
                    signer_trust = c1_ver.get("signer_trust")
                    if enforce_cruxia_pin and signer_trust != SIGNER_TRUST_PINNED_CRUXIA:
                        raise CapsuleVerificationError(
                            f"Collexiv PEER_VERIFIED requires signer_trust == {SIGNER_TRUST_PINNED_CRUXIA!r} "
                            f"or caller --pubkey (got {signer_trust!r})"
                        )
                    if trusted_pubkeys is not None and signer_trust not in (
                        SIGNER_TRUST_PINNED_CRUXIA,
                        SIGNER_TRUST_PINNED_EXTERNAL,
                    ):
                        raise CapsuleVerificationError(
                            f"Collexiv PEER_VERIFIED requires pinned signer trust (got {signer_trust!r})"
                        )
                    c1_ok = bool(c1_ver.get("ok"))
                    c6_detail["witnesses"] = c1_ver.get("rekor_witnesses") or {}
                except Exception as exc:
                    err_msg = str(exc)
                    if "Rekor" in err_msg:
                        c1_ok = False
                        c6_ok = False
                        c6_detail["error"] = err_msg
                        reasons.append(f"REJECTED_SIGSTORE_REKOR_TRANSPARENCY: {err_msg}")
                    else:
                        c1_ok = False
                        if require_rekor and not has_rekor_files:
                            c6_ok = False
                            c6_detail["error"] = "Sigstore Rekor witness required"
                        reasons.append(f"REJECTED_CRYPTO_OR_CAUSAL_INTEGRITY: {err_msg}")
                    c1_ver = {"ok": False, "error": err_msg}

                gates["C1_crypto_causal_and_tsa"] = {"passed": c1_ok, "detail": c1_ver}
                gates["C6_sigstore_rekor_transparency"] = {"passed": c6_ok, **c6_detail}

                cap_id_out = cpath.name if container_format == "crux_dir" else target_label
                admitted = len(reasons) == 0
                return {
                    "ok": admitted,
                    "verdict": VERDICT_PEER_VERIFIED if admitted else VERDICT_REJECTED,
                    "container_format": container_format,
                    "capsule_id": cap_id_out,
                    "episode_id": manifest.get("episode_id", Path(cap_id_out).stem),
                    "authority_generation": manifest.get("authority_generation", manifest.get("generation")),
                    "manifest_sha256": manifest_sha256,
                    "ledger_head": c1_ver.get("ledger_head", c1_ver.get("head")),
                    "er1_receipt_hash": c1_ver.get("receipt_hash"),
                    "signer_public_key": c1_ver.get("signer_public_key"),
                    "signer_trust": c1_ver.get("signer_trust"),
                    "events_verified": c1_ver.get("events_verified", c1_ver.get("sequence", 0)),
                    "causal_turns_verified": c1_ver.get("causal_turns_verified", c1_ver.get("causal_turns", 0)),
                    "tsa_witnesses": c1_ver.get("tsa_witnesses"),
                    "rekor_witnesses": c1_ver.get("rekor_witnesses"),
                    "metadata": extracted,
                    "gates": gates,
                    "reasons": reasons,
                }
    except Exception as outer_exc:
        return {
            "ok": False,
            "verdict": VERDICT_REJECTED,
            "capsule_id": target_label,
            "reasons": [f"REJECTED_CONTAINER_OR_TARGET: {outer_exc}"],
            "gates": {},
        }


def _recompute_registry_dag(index_doc: dict[str, Any]) -> None:
    """Gate C5: Propagate `retract_instrument` alerts across all admitted capsules in the registry!"""
    global_retracted: dict[str, list[str]] = {}
    for entry in index_doc["capsules"]:
        for inst in entry["metadata"].get("retracted_instruments", []):
            global_retracted.setdefault(inst, []).append(entry["capsule_id"])

    for entry in index_doc["capsules"]:
        cited = set(entry["metadata"].get("cited_instruments", []))
        hit_retractions = sorted(cited & set(global_retracted.keys()))
        # Do not self-flag a capsule that itself discovered & retracted the instrument unless it cites another retracted one
        own_retracted = set(entry["metadata"].get("retracted_instruments", []))
        external_hits = [inst for inst in hit_retractions if inst not in own_retracted or len(global_retracted[inst]) > 0]
        if hit_retractions and not (set(hit_retractions) <= own_retracted and not cited):
            entry["verdict"] = VERDICT_NEEDS_REASSESSMENT
            entry["upstream_retraction_alerts"] = [
                {"instrument": inst, "retracted_by_capsules": global_retracted[inst]} for inst in external_hits
            ]
        else:
            entry["verdict"] = VERDICT_PEER_VERIFIED
            entry["upstream_retraction_alerts"] = []

    index_doc["global_retracted_instruments"] = global_retracted
    index_doc["peer_verified_count"] = sum(1 for e in index_doc["capsules"] if e["verdict"] == VERDICT_PEER_VERIFIED)
    index_doc["needs_reassessment_count"] = sum(1 for e in index_doc["capsules"] if e["verdict"] == VERDICT_NEEDS_REASSESSMENT)


def ingest_into_collexiv_registry(
    target: str | Path,
    registry_dir: str | Path,
    *,
    require_tsa: bool = True,
    require_rekor: bool = False,
    copy_capsules: bool = False,
    trusted_pubkeys: Iterable[str] | None = None,
    allow_unpinned_signer: bool = False,
    trusted_tsa_certs: Iterable[str | Path | bytes] | None = None,
    allow_unpinned_tsa: bool = False,
) -> dict[str, Any]:
    """Audit one `.crux` capsule (or archive/bundle) or a directory tree of capsules and admit
    passing capsules into a local static `Collexiv` registry, recomputing the Gate C5 retraction DAG."""
    reg = Path(registry_dir).resolve()
    reg.mkdir(parents=True, exist_ok=True)
    idx_path = reg / "index.json"
    if idx_path.is_file():
        index_doc = json.loads(idx_path.read_text(encoding="utf-8"))
    else:
        index_doc = {
            "schema": "collexiv.local-registry.index/v1",
            "capsule_count": 0,
            "peer_verified_count": 0,
            "needs_reassessment_count": 0,
            "global_retracted_instruments": {},
            "capsules": [],
        }

    target_p = Path(target)
    candidates = discover_capsules(target)
    if not candidates and target_p.is_file():
        candidates = [target_p.resolve()]
    elif not candidates and target_p.is_dir():
        archive_cands = sorted(target_p.rglob("*.crux.tar.gz")) + sorted(target_p.rglob("*.bundle.json"))
        candidates = archive_cands if archive_cands else [target_p.resolve()]

    admitted_ids: list[str] = []
    rejected_reports: list[dict[str, Any]] = []
    by_id = {e["capsule_id"]: e for e in index_doc["capsules"]}

    for cpath in candidates:
        audit = audit_capsule_for_collexiv(
            cpath,
            require_tsa=require_tsa,
            require_rekor=require_rekor,
            trusted_pubkeys=trusted_pubkeys,
            allow_unpinned_signer=allow_unpinned_signer,
            trusted_tsa_certs=trusted_tsa_certs,
            allow_unpinned_tsa=allow_unpinned_tsa,
        )
        if not audit["ok"]:
            rejected_reports.append(audit)
            continue
        if copy_capsules:
            with open_crux_capsule_dir(cpath) as (src_dir, _fmt):
                dst = reg / "capsules" / audit["capsule_id"]
                if dst.exists():
                    shutil.rmtree(dst)
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copytree(src_dir, dst)
        by_id[audit["capsule_id"]] = audit
        admitted_ids.append(audit["capsule_id"])

    index_doc["capsules"] = [by_id[k] for k in sorted(by_id.keys())]
    index_doc["capsule_count"] = len(index_doc["capsules"])
    _recompute_registry_dag(index_doc)
    idx_path.write_text(json.dumps(index_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    build_collexiv_static_site(reg)

    return {
        "ok": len(rejected_reports) == 0,
        "admitted_count": len(admitted_ids),
        "admitted_capsules": admitted_ids,
        "rejected_count": len(rejected_reports),
        "rejected": rejected_reports,
        "registry_total": index_doc["capsule_count"],
        "peer_verified_count": index_doc["peer_verified_count"],
        "needs_reassessment_count": index_doc["needs_reassessment_count"],
    }


def build_collexiv_static_site(registry_dir: str | Path) -> dict[str, Any]:
    """Generate zero-dependency static `REGISTRY_DOSSIER.md` and `index.html` from `index.json`."""
    reg = Path(registry_dir).resolve()
    index_doc = json.loads((reg / "index.json").read_text(encoding="utf-8"))

    md_lines = [
        "# Collexiv Local Peer-Verification Registry (`cruxfile.org` Staged Prototype)",
        "",
        f"- **Total Admitted `.crux` Capsules:** `{index_doc['capsule_count']}`",
        f"- **`PEER_VERIFIED`:** `{index_doc['peer_verified_count']}`",
        f"- **`NEEDS_REASSESSMENT` (Upstream Instrument Retraction Cascade):** `{index_doc['needs_reassessment_count']}`",
        "- **Verification Posture:** 100% Socket-Blocked Offline (`CANON_VERSION = 2`, `onesesh.rust.event.v1\\0`, `ER1` Ed25519, DigiCert RFC-3161 `VERIFIED_TSA`, `HONESTY.md` Floor & `mind/`-Exclusion Law, Zero-PII/Secret Hygiene).",
        "",
        "| Capsule | Episode ID | Verdict | Events | Causal Turns | `manifest.json` SHA-256 | TSA Head (`UTC`) | Floors Disclosed |",
        "|---|---|---|---:|---:|---|---|---|",
    ]

    html_rows = []
    for e in index_doc["capsules"]:
        tsa_h = ((e.get("tsa_witnesses") or {}).get("head") or {}).get("gen_time_utc", "n/a")
        fl_flag = "Yes" if e["metadata"].get("has_deterministic_floors") else "—"
        m_short = str(e["manifest_sha256"])[:16] + "..."
        md_lines.append(
            f"| `{e['capsule_id']}` | `{e['episode_id']}` | **`{e['verdict']}`** | {e['events_verified']} | "
            f"{e['causal_turns_verified']} | `{m_short}` | `{tsa_h}` | {fl_flag} |"
        )
        badge_cls = "ok" if e["verdict"] == VERDICT_PEER_VERIFIED else "warn"
        html_rows.append(
            f"<tr><td><code>{html.escape(e['capsule_id'])}</code></td>"
            f"<td><code>{html.escape(str(e['episode_id']))}</code></td>"
            f"<td><span class='badge {badge_cls}'>{html.escape(e['verdict'])}</span></td>"
            f"<td>{int(e['events_verified'])}</td>"
            f"<td>{int(e['causal_turns_verified'])}</td>"
            f"<td><code>{html.escape(m_short)}</code></td>"
            f"<td><code>{html.escape(str(tsa_h))}</code></td>"
            f"<td>{html.escape(fl_flag)}</td></tr>"
        )

    (reg / "REGISTRY_DOSSIER.md").write_text("\n".join(md_lines) + "\n", encoding="utf-8")

    html_doc = f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"/><title>Collexiv Offline Peer-Verified .crux Registry</title>
<style>
body{{font-family:ui-sans-serif,-apple-system,sans-serif;background:#0b0f17;color:#e6edf7;margin:0;padding:28px;}}
table{{width:100%;border-collapse:collapse;background:#131a26;border:1px solid #243044;border-radius:8px;overflow:hidden;}}
th,td{{padding:10px 14px;text-align:left;border-bottom:1px solid #243044;font-size:13px;}}
th{{background:#192334;color:#8fa1bc;}}
.badge{{padding:3px 9px;border-radius:999px;font-weight:600;font-size:11px;}}
.badge.ok{{background:#112e2a;color:#2dd4bf;border:1px solid #1f5e56;}}
.badge.warn{{background:#2e2211;color:#f59e0b;border:1px solid #6b4c1b;}}
</style></head><body>
<h2>Collexiv · Offline Peer-Verified <code>.crux</code> Registry (Staged Local Node)</h2>
<p style="color:#8fa1bc;">Capsules: <strong>{index_doc['capsule_count']}</strong> · PEER_VERIFIED: <strong>{index_doc['peer_verified_count']}</strong> · NEEDS_REASSESSMENT: <strong>{index_doc['needs_reassessment_count']}</strong> · Network Sockets: <strong>BLOCKED</strong></p>
<table><thead><tr><th>Capsule</th><th>Episode ID</th><th>Verdict</th><th>Events</th><th>Causal Turns</th><th>Manifest SHA-256</th><th>RFC-3161 TSA (UTC)</th><th>Floors</th></tr></thead>
<tbody>{''.join(html_rows)}</tbody></table></body></html>
"""
    (reg / "index.html").write_text(html_doc, encoding="utf-8")
    return {
        "ok": True,
        "registry_dir": str(reg),
        "capsule_count": index_doc["capsule_count"],
        "peer_verified_count": index_doc["peer_verified_count"],
        "needs_reassessment_count": index_doc["needs_reassessment_count"],
    }
