"""Move generated scientific outputs between two interfaces of the same Rust authority."""
import json
import re

from . import catechism_mounted_readback as mounted
from . import catechism_calibration_plan as plans
from .catechism_adoption import _scope
from .catechism_origin import _id
from .contracts import canonical_json, digest, require


SCHEMA = "catechism-mounted-scientific-originals/1"
op = mounted.operator
sha = mounted.rpc.sha


def export_originals(episode, investigation_id, *, tokenizer):
    """Read the two collected originals on the mounted receiver; include no provider conversation or permit."""
    states = mounted._states(episode, investigation_id)
    require(all(s["attempt_status"] == "completed" for s in states.values()), "Both workers must complete first")
    _, _, cold, _, numeric = mounted._checked_pair(episode.lab, states, tokenizer)
    episode._check_generation()
    return dict(schema=SCHEMA, pair=states["calibrate"]["pair"], verify=json.loads(cold), calibrate=json.loads(numeric))


def _role(lab, pair, role, raw):
    execution_id, attempt_id = op._role_ids(pair, role)
    a = lab.entity("attempt:" + attempt_id)["data"]
    e = lab.entity("execution:" + execution_id)["data"]
    cid = "cx-calibration-" + sha(attempt_id.encode())
    collection = lab.entity("qwen_mounted_collection:" + cid)
    c = collection["data"]
    require(collection["kind"] == "qwen_mounted_collection" and collection["version"] == 1
            and c["schema"] == "catechism-qwen-mounted-collection/1" and c["role"] == role
            and c["investigation_id"] == e["investigation_id"] == pair["investigation_id"]
            and c["execution_id"] == a["execution_id"] == e["execution_id"] == execution_id
            and c["attempt_id"] == a["attempt_id"] == e["first_attempt_id"] == e["current_attempt_id"] == attempt_id
            and a["status"] == "completed" and c["collection_id"] == a["collection_id"] == e["first_collection_id"] == cid
            and a["worker_id"] == c["worker_id"] and a["consumption_command_id"] == c["consumption_command_id"]
            and c["consumption_command_id"] == "calibration-" + c["ticket_sha256"] + "-start"
            and mounted.rpc.digest(c["ticket_sha256"]) and mounted.rpc.digest(c["original_sha256"])
            and type(c["exit_code"]) is int and c["exit_code"] == 0 and c["provider_terminal"] is None
            and c["scientific_claim"] is False and c["cost_profile"] == "remote_external_cost_unknown_v1"
            and e["resource_class"] == "cpu" and e["hard_conflict"] is False
            and not e.get("admin_registry") and not e.get("provisioning")
            and c["outputs"] == {"result": {"sha256": sha(raw), "size_bytes": len(raw)}},
            "Scientific output differs from the original worker collection")
    start = lab.receipt(c["consumption_command_id"])
    end = lab.receipt(cid)
    require(start["outcome"]["status"] == "start_consumed" and start["sequence"] < end["sequence"]
            and all(r["outcome"]["attempt_id"] == attempt_id and r["outcome"]["execution_id"] == execution_id
                    for r in (start, end))
            and end["outcome"]["collection_id"] == cid and end["outcome"]["result_sha256"] == sha(raw)
            and end["outcome"]["capacity_released"] is True and end["outcome"]["scientific_claim"] is False,
            "Original Rust receipts do not corroborate this result")
    return e, start["sequence"], {k: end[k] for k in ("command_id", "sequence", "head")}


def _original_selection(episode, handle, execution):
    bindings = execution["grant_bindings"]
    require(len(bindings) == len({g["grant_id"] for g in bindings}) == len({g["artifact_sha256"] for g in bindings}) == 3,
            "Expected the three original scientific inputs")
    sources = {}
    parents = []
    for g in bindings:
        b = dict(grant_id=g["grant_id"], grant_version=g["version"], sha256=g["artifact_sha256"])
        parents.append(b)
        sources[b["sha256"]] = plans._read(episode, handle, b)
    require(op.wire.SCIENCE in sources, "Original permission for the enrolled scientific selection is missing")
    selection = json.loads(sources[op.wire.SCIENCE])
    require(digest(selection) == op.wire.SCIENCE, "Different scientific selection")
    original = episode.lab.entity("execution:" + selection["execution_id"])["data"]
    require(original["execution_id"] == selection["execution_id"] and original["investigation_id"] == handle["investigation_id"]
            and original["grant_bindings"] == bindings and original["request_sha256"] == op.wire.SCIENCE
            and set(sources) == {original[k] for k in ("specification_sha256", "instrument_sha256", "request_sha256")}
            and json.loads(sources[original["specification_sha256"]])["expected_external_plan_sha256"] == mounted.EXPECTED_PLAN,
            "The original execution or its prospective plan does not match")
    return selection, parents


def _check(episode, handle, packet, tokenizer, attempt_id):
    inv = _scope(episode, handle)
    require(type(packet) is dict and set(packet) == {"schema", "pair", "verify", "calibrate"} and packet["schema"] == SCHEMA,
            "Unexpected mounted evidence packet")
    pair = packet["pair"]
    require(type(pair) is dict and set(pair) == op.PAIR_FIELDS and pair["schema"] == "catechism-qwen-mounted-pair/1"
            and pair["decision_sha256"] == op.DECISION and pair["generation"] == handle["generation"] == op.GENERATION
            and pair["investigation_id"] == inv == op.INVESTIGATION and mounted.rpc.digest(pair["seed_original_sha256"])
            and op._role_ids(pair, "calibrate")[1] == attempt_id, "Different source investigation or physical calibration")
    cold = canonical_json(packet["verify"])
    raw = canonical_json(packet["calibrate"])
    require(0 < len(cold) <= 65536 and 0 < len(raw) <= 8 << 20, "Invalid scientific output sizes")
    verifier, _, cold_receipt = _role(episode.lab, pair, "verify", cold)
    numeric, start, receipt = _role(episode.lab, pair, "calibrate", raw)
    require(cold_receipt["sequence"] < start and verifier["grant_bindings"] == numeric["grant_bindings"]
            and verifier["scope_sha256"] == numeric["scope_sha256"], "Workers do not share the original scoped selection")
    selection, parents = _original_selection(episode, handle, numeric)
    manifest = mounted.manifest_bytes()
    cold_sha = op.wire.validate_verification(cold, pair["volume_id"], selection, manifest)
    for role, work, previous in (("verify", verifier, None), ("calibrate", numeric, cold_sha)):
        selected = op.wire.selection(role, pair["volume_id"], selection, manifest, previous)
        require(work["request_sha256"] == digest(selected), "Worker did not use the selected volume and verification")
    plan = mounted.science._original(packet["calibrate"]["plan"])
    checked = mounted.science.verify(raw, selection=canonical_json(selection), selection_sha256=op.wire.SCIENCE,
                                     manifest=manifest, expected_plan=plan, expected_plan_sha256=mounted.EXPECTED_PLAN,
                                     tokenizer_bytes=tokenizer)
    return dict(schema="catechism-owned-mounted-calibration/1", generation=handle["generation"], investigation_id=inv,
                worker_plan=json.loads(plan), scientific_check=checked, execution_id=numeric["execution_id"],
                attempt_id=attempt_id, cold_collection=cold_receipt, result_collection=receipt,
                cold_report_sha256=cold_sha, result_sha256=sha(raw)), parents


def _binding(episode, handle, attempt_id, role, raw=None):
    gid = _id("mounted-" + role, handle["investigation_id"], attempt_id)
    if raw is None:
        pin = episode.lab.entity("scientific_grant:" + gid)["data"]["artifact_sha256"]
    else:
        pin = sha(raw)
    return dict(grant_id=gid, grant_version=1, sha256=pin)


def _tokenizer_header(handle, attempt):
    # Grant restrictions follow a content digest. Bind this copy to its attempt so unrelated
    # users of the same public tokenizer do not acquire this investigation's dependencies.
    return canonical_json(dict(schema="catechism-mounted-tokenizer/1", investigation_id=handle["investigation_id"],
                               attempt_id=attempt)) + b"\n"


def retain(episode, source_handle, *, packet, tokenizer):
    """Commit an owner-only packet after checking the ordinary authority's original receipts and grants."""
    require(type(packet) is dict and type(packet.get("pair")) is dict, "Expected a mounted packet and pair")
    attempt = op._role_ids(packet["pair"], "calibrate")[1]
    evidence, parents = _check(episode, source_handle, packet, tokenizer, attempt)
    # Publish the packet last. Both grants are fixed to this attempt and the original source versions.
    for role, raw in (("tokenizer", _tokenizer_header(source_handle, attempt) + tokenizer), ("originals", canonical_json(packet))):
        binding = _binding(episode, source_handle, attempt, role, raw=raw)
        plans.owner_grant_from_sources(episode, source_handle, binding, parents, raw=raw)
        require(plans._read(episode, source_handle, binding) == raw, "Retained evidence differs from the original bytes")
    episode._check_generation()
    return evidence


def reopen(episode, source_handle, *, attempt_id):
    """Recheck the original result using current grants. Return the exact versions for atomic plan acceptance."""
    require(isinstance(attempt_id, str) and re.fullmatch(r"attempt_[0-9a-f]{64}", attempt_id), "Invalid mounted attempt")
    _scope(episode, source_handle)
    originals = _binding(episode, source_handle, attempt_id, "originals")
    tokens = _binding(episode, source_handle, attempt_id, "tokenizer")
    raw = plans._read(episode, source_handle, originals)
    packet = json.loads(raw)
    require(canonical_json(packet) == raw, "Noncanonical retained packet")
    stored_tokens = plans._read(episode, source_handle, tokens)
    header = _tokenizer_header(source_handle, attempt_id)
    require(stored_tokens.startswith(header), "Tokenizer copy belongs to another attempt")
    evidence, parents = _check(episode, source_handle, packet, stored_tokens[len(header):], attempt_id)
    for binding in (originals, tokens):
        plans.owner_grant_from_sources(episode, source_handle, binding, parents)
    checks = {"scientific_grant:" + b["grant_id"]: b["grant_version"] for b in (*parents, originals, tokens)}
    episode._check_generation()
    return evidence, checks, originals
