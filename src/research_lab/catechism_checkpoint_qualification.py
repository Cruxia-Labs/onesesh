"""Explicitly attach the operator's verified OLMo checkpoint evidence to one episode."""
import hashlib
import json
import struct

from .catechism_adoption import _envelope, _scope
from .catechism_origin import _id
from .catechism_record_return import snapshot
from .contracts import require, require_digest
from .rust_client_v1 import NotFound, canonical_bytes


MAX_BYTES = 4 * 1024 * 1024
RESULTS = ("writer", "read_update2", "read_update3")
ROLES = {"parent", *RESULTS}
CHECKPOINTS = (("read_update2", "boundary2", 2), ("read_update3", "final3", 3))


def original(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _selected_export(raw, selected_sha256):
    """Authenticate the local selection by its export receipt; the host ran the scientific verifier."""
    require_digest(selected_sha256)
    require(isinstance(raw, bytes) and 0 < len(raw) <= MAX_BYTES and hashlib.sha256(raw).hexdigest() == selected_sha256,
            "Checkpoint evidence differs from the selected operator receipt")
    item = json.loads(raw)
    require(isinstance(item, dict) and set(item) == {"schema","results","proof"}
            and item["schema"] == "olmo-checkpoint-operator-evidence/1" and original(item) == raw,
            "Select a complete original checkpoint export")
    proof = item["proof"]
    require(proof["schema"] == "olmo-retained-checkpoint-pair/1" and set(proof["sources"]) == ROLES
            and set(item["results"]) == set(RESULTS)
            and set(proof["restorations"]) == {"read_update2","read_update3"},
            "Checkpoint verification or source selection is incomplete")
    for field in ("head", "activation_id", "campaign_sha256"):
        require_digest(proof[field])
    for role in RESULTS:
        report = original(item["results"][role])
        source = proof["sources"][role]
        require(len(report) == source["result_bytes"] and hashlib.sha256(report).hexdigest() == source["result_sha256"],
                "Original result differs from the operator's verified source")
    published = item["results"]["writer"]["checkpoint_handoff"]["published"]
    for role, label, step in CHECKPOINTS:
        restoration = proof["restorations"][role]
        reader = item["results"][role]["reader"]
        source = proof["sources"][role]
        require(type(restoration["completed_updates"]) is int and type(reader["completed_updates"]) is int
                and restoration["completed_updates"] == reader["completed_updates"] == step
                and restoration["reference_id"] == reader["reference_id"] == published[label]["reference_id"]
                and restoration["result_sha256"] == source["result_sha256"],
                "Checkpoint restoration differs from its source receipt")
        reference = restoration["reference_id"]
        require(isinstance(reference, str) and reference.startswith("backend_checkpoint_"), "Invalid checkpoint reference")
        require_digest(reference.removeprefix("backend_checkpoint_"))
        start_id = f"olmo-{role}-start-{source['attempt_id']}"
        require(source["readback_command_id"] == "olmo-readback-" + hashlib.sha256(start_id.encode()).hexdigest(),
                "Checkpoint readback receipt belongs to a different role or attempt")
        require_digest(source["readback_receipt_head"])
    require(len({proof["restorations"][role]["reference_id"] for role, _, _ in CHECKPOINTS}) == len(CHECKPOINTS),
            "Both readers selected the same checkpoint")
    unsettled = proof["four_role_accounting"]["unsettled_roles"]
    require(isinstance(unsettled, list) and len(unsettled) == len(set(unsettled))
            and all(type(s["attempt_financially_settled"]) is bool for s in proof["sources"].values())
            and set(unsettled) == {r for r,s in proof["sources"].items() if not s["attempt_financially_settled"]},
            "Checkpoint receipt accounting differs")
    return item


def inspect_export(raw, selected_sha256):
    return _selected_export(raw, selected_sha256)["proof"]


def _training_loss(writer):
    """Summarize the repeated training examples without inferring an evaluation result."""
    lifecycle = writer.get("lifecycle", {})
    receipts = lifecycle.get("update_receipts") if isinstance(lifecycle, dict) else None
    if not isinstance(receipts, list) or len(receipts) != 3:
        return {"status": "unavailable", "reason": "Three original update receipts are required."}
    interval = [lifecycle.get(k) for k in ("initial_trainer_step", "final_trainer_step", "updates_completed_here")]
    if any(type(v) is not int for v in interval) or interval != [0, 3, 3]:
        return {"status": "unavailable", "reason": "The writer does not identify the 0-to-3 update interval."}
    config = lifecycle.get("config")
    if not isinstance(config, dict) or config.get("global_updates") != 3:
        return {"status": "unavailable", "reason": "The writer's three-update configuration is unavailable."}
    pair = config.get("episode_ids")
    series = []
    for step, row in enumerate(receipts, start=1):
        if not isinstance(row, dict):
            return {"status": "unavailable", "reason": "An update receipt is incomplete."}
        ids = row.get("global_episode_ids")
        tokens = row.get("global_supervised_tokens")
        state = [row.get(k) for k in ("optimizer_steps", "world_size", "global_episodes")]
        if (any(type(v) is not int for v in state) or state != [step, 1, 2] or not isinstance(ids, list)
                or len(ids) != 2 or not all(isinstance(i, str) and i for i in ids) or ids[0] == ids[1]
                or type(tokens) is not int or not 0 < tokens <= 2**24):
            return {"status": "unavailable", "reason": "The single-worker step, episode pair or target-token count is missing or inconsistent."}
        if ids != pair or (series and tokens != series[0]["supervised_tokens"]):
            return {"status": "unavailable", "reason": "The steps differ from the configured episode pair or have different target-token counts."}
        summed, reported = row.get("global_loss_sum"), row.get("global_loss_mean")
        if not all(type(v) in (int, float) and 0 <= v <= 3.4028234663852886e38 for v in (summed, reported)):
            return {"status": "unavailable", "reason": "A finite training loss sum or mean is missing."}
        # The writer divides its float32 loss accumulator before exporting the scalar.
        mean = struct.unpack("!f", struct.pack("!f", summed / tokens))[0]
        if mean != reported:
            return {"status": "unavailable", "reason": "The reported mean differs from the token-normalized training loss."}
        series.append({"completed_updates_at_measurement": step - 1, "supervised_tokens": tokens,
                       "loss_sum": summed, "mean_loss_per_target_token": mean})
    return {"status": "measured", "measurement": "pre_update_training_loss",
            "ordered_episode_ids": pair, "observations": series,
            "last_minus_first": series[-1]["mean_loss_per_target_token"] - series[0]["mean_loss_per_target_token"]}


def _selection(inv, pin):
    # One explicitly selected predecessor per investigation. An operator can return
    # from the original handle without a copy of the file or a previous chat reply.
    gid = _id("olmo-qualification", inv)
    key = "scientific_grant:" + gid
    command = _envelope(gid, "science.grant", {key: 0},
                        dict(grant_id=gid, investigation_id=inv, active=True,
                             artifact_sha256=pin, provider_disclosure=False))
    return gid, command


def lookup(episode, handle):
    handle, _ = snapshot(episode, handle, expected_head=None)
    inv = handle["investigation_id"]
    gid = _id("olmo-qualification", inv)
    row = episode.lab.entity("scientific_grant:" + gid)
    source = row["data"]
    pin = source["artifact_sha256"]
    require(row["version"] == 1 and source["grant_id"] == gid and source["investigation_id"] == inv
            and source["active"] is True and source.get("provider_disclosure") is False,
            "The original local checkpoint evidence grant is unavailable")
    _, command = _selection(inv, pin)
    receipt = episode.lab.receipt(gid, expected_request_hash=hashlib.sha256(canonical_bytes(command)).hexdigest())
    raw = episode.lab.read_episode_evidence(handle["session_id"], inv, gid, grant_version=1,
                                            generation=handle["generation"], expected_sha256=pin,
                                            expected_size_bytes=source["size_bytes"])
    item = _selected_export(raw, pin)
    proof = item["proof"]
    restorations = {}
    for role, _, _ in CHECKPOINTS:
        restored = proof["restorations"][role]
        source_receipt = proof["sources"][role]
        restorations[role] = {"completed_updates": restored["completed_updates"],
                              "reference_id": restored["reference_id"],
                              "result_sha256": restored["result_sha256"],
                              "readback_command_id": source_receipt["readback_command_id"],
                              "readback_receipt_head": source_receipt["readback_receipt_head"]}
    return {"handle":handle, "grant":dict(grant_id=gid, grant_version=1, sha256=pin),
            "grant_receipt":receipt, "source_generation":proof["generation"], "source_head":proof["head"],
            "source_sequence":proof["sequence"], "campaign_sha256":proof["campaign_sha256"],
            "proof_sha256":hashlib.sha256(original(proof)).hexdigest(), "size_bytes":len(raw),
            "checkpoint_restorations":restorations,
            "training_loss":dict(_training_loss(item["results"]["writer"]),
                                 writer_result_sha256=proof["sources"]["writer"]["result_sha256"]),
            "unsettled_roles_at_source_head":proof["four_role_accounting"]["unsettled_roles"],
            "accounting_scope":"parent, writer and two independent checkpoint readers"}


def admit(episode, handle, raw, *, selected_sha256):
    inspect_export(raw, selected_sha256)
    inv = _scope(episode, handle)
    gid, command = _selection(inv, selected_sha256)
    try:
        episode.lab.receipt(gid, expected_request_hash=hashlib.sha256(canonical_bytes(command)).hexdigest())
    except NotFound:
        episode.lab.retain_artifact(raw, expected_sha256=selected_sha256)
        episode.lab.execute_scientific_grant(command)
    return lookup(episode, handle)
