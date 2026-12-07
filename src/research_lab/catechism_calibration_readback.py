"""Verify a finished remote calibration as external evidence, without coordinator writes."""
from base64 import b64decode, b64encode
import hashlib
import json
from pathlib import Path
import uuid

from . import catechism_kv_calibration as kv
from . import catechism_prompt_format as formatting
from . import catechism_result_stream as stream
from .backends import catechism_chat_renderer as chat
from .backends import catechism_local_turn as turns
from .catechism_adoption import _grant_id
from .catechism_origin import _id, session_id
from .contracts import canonical_json, digest, require
from .instruments import catechism_local_lookup as task


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _scope(binding):
    generation = "calibration-" + binding
    thread = str(uuid.uuid5(uuid.NAMESPACE_URL, "catechism-generated-calibration/" + generation))
    session = session_id(generation, "calibration-worker", thread)
    return dict(generation=generation, session_id=session, investigation_id=_id("investigation", session, "generated-calibration"))


def _source(scope):
    raw = task.generated_source(80327)
    pin = sha(raw)
    return {"grant_id": _grant_id(scope["investigation_id"], "calibration-readings", pin), "grant_version": 1, "sha256": pin}


def propose(selection, *, manifest, metadata, reference_plan, reference_plan_sha256, bundle_manifest):
    """Freeze expected plan bytes before dispatch using separately qualified Linux fixture identities."""
    spec = json.loads(selection)
    require(sha(manifest) == spec["public_manifest_sha256"] and sha(bundle_manifest) == spec["bundle_manifest_sha256"]
            and sha(reference_plan) == reference_plan_sha256, "Different selected inputs or numerical profile")
    files = json.loads(bundle_manifest)["files"]
    reference = json.loads(reference_plan)
    model = dict(reference["model"])
    for field, name in {
        "turn_source_sha256": "catechism_kv_turn", "uncached_turn_source_sha256": "catechism_local_turn",
        "proposal_base_source_sha256": "catechism_proposal", "decoder_source_sha256": "catechism_kv_proposal",
        "reader_source_sha256": "catechism_adapter_dev",
    }.items():
        require(model[field] == files["src/research_lab/backends/" + name + ".py"]["sha256"], "Reader release differs")
    require(model["system"] == "Linux" and model["decoder"] == "kv-cache-v1"
            and model["schema"] == "catechism-local-parent-selection/2", "Expected qualified Linux KV profile")
    names = {row["path"]: row["sha256"] for row in json.loads(manifest)["files"]}
    root = Path(metadata)
    for name in ("tokenizer.json", "tokenizer_config.json", "config.json", "generation_config.json"):
        require(sha((root / name).read_bytes()) == names[name], "Different public model metadata")
    renderer = chat.select_renderer(root)
    require(renderer["schema"] == chat.QWEN_RENDERER and renderer["end_token_id"] == 151645, "Different Qwen template")
    parent_files = {k: v for k, v in names.items() if k != "tokenizer_config.json"}
    parent_pin = digest(parent_files)
    config = json.loads((root / "config.json").read_bytes())
    require(config["model_type"] == "qwen2" and 0 < config["num_hidden_layers"] <= 128, "Unexpected architecture")
    projections = sorted(f"model.layers.{layer}.self_attn.{target}.weight"
                         for layer in range(config["num_hidden_layers"]) for target in ("q_proj", "k_proj", "v_proj", "o_proj"))
    model.update(parent_files=parent_files, parent_sha256=parent_pin,
                 parent_model_id="model_" + digest(["catechism-local-parent/1", parent_pin]),
                 tokenizer_sha256=names["tokenizer.json"], terminal_special_tokens=turns._terminal_tokens(root, names),
                 lora_projection_names=projections)
    scope = _scope(sha(selection))
    plan = dict(schema="catechism-local-investigation-plan/2", **scope, tool=task.TOOL, source=_source(scope),
                limits=dict(max_new_tokens=128, timeout_seconds=300, stop_token_ids=[151645], memory_mib=57344),
                model=model, chat_renderer=renderer, implementation=formatting.implementation(kv._implementation()))
    require(plan["implementation"] == reference["implementation"], "Calibration validator release differs")
    formatting.validate(plan)
    return canonical_json(plan)


def _original(packet):
    require(type(packet) is dict and set(packet) == {"base64", "sha256", "size_bytes"}, "Invalid original envelope")
    raw = b64decode(packet["base64"], validate=True)
    require(type(packet["size_bytes"]) is int and len(raw) == packet["size_bytes"] and sha(raw) == packet["sha256"]
            and b64encode(raw).decode() == packet["base64"], "Corrupt stage original")
    require(canonical_json(json.loads(raw)) == raw, "Expected original canonical stage")
    return raw


def _verify_stage(phase, value, plan, pin, opening, measurement, tokenizer):
    model = plan["model"]["parent_model_id"]
    base = dict(schema="catechism-local-investigation-stage/1", phase=phase, plan_sha256=pin, model_id=model,
                opening_sha256=digest(opening) if opening is not None else None)
    if phase == "measurement":
        checked = dict(**base, tool=task.TOOL, result=measurement.decode(), result_sha256=sha(measurement),
                       source=plan["source"], requested_by=model, executed_by="supervised_local_instrument")
    else:
        delivered = measurement if phase == "revision" else None
        followup = task.followup_content(delivered) if opening is not None else None
        prompt, framing = formatting.render_turn(plan, task.start_content(), opening, followup)
        turn = value["turn"]
        text = kv._check_turn(turn, plan, prompt, opening)
        formatting.verify_token_framing(plan, framing, turn)
        receipt = turn["receipt"]
        tokens = receipt["generated_token_ids"]
        require(tokenizer.encode(prompt.decode(), add_special_tokens=False).ids == receipt["prompt_token_ids"]
                and all(tokenizer.id_to_token(t) is not None for t in tokens)
                and tokenizer.decode(tokens, skip_special_tokens=False) == receipt["decoded_text"],
                "Retained tokenizer cannot reproduce the supplied input/output trace")
        require(type(receipt["peak_rss_bytes"]) is int and 0 < receipt["peak_rss_bytes"] <= plan["limits"]["memory_mib"] * 1024**2
                and type(receipt["wall_seconds"]) in (float, int) and 0 <= receipt["wall_seconds"] <= plan["limits"]["timeout_seconds"],
                "Turn exceeds selected resources")
        checked = dict(**base, prompt_format=framing, turn=turn, delivered_sha256=sha(delivered) if delivered else None,
                       assessment=task.parse_request(text) if phase == "request" else task.judge(text, delivered))
    require(canonical_json(checked) == canonical_json(value), "Stage differs from reconstructed calibration")


def verify(raw, *, selection, selection_sha256, manifest, expected_plan, expected_plan_sha256, tokenizer_bytes):
    """Check scientific contents after the caller authenticates transport and selects the prior plan."""
    from tokenizers import Tokenizer

    require(type(raw) is bytes and 0 < len(raw) <= stream.MAX_RESULT and sha(selection) == selection_sha256
            and sha(expected_plan) == expected_plan_sha256, "Changed attempt selection or proposed plan")
    spec = json.loads(selection)
    public = json.loads(manifest)
    doc = json.loads(raw)
    require(canonical_json(doc) == raw and doc["schema"] == "catechism-linux-calibration-result/1"
            and doc["worker_status"] == "completed", "Incomplete or noncanonical external worker record")
    require(sha(manifest) == spec["public_manifest_sha256"] == doc["manifest_sha256"]
            and public["model"] == doc["model"] and public["revision"] == doc["revision"]
            and doc["generated_task_seed"] == 80327 and _original(doc["plan"]) == expected_plan,
            "External worker or plan differs from selection")
    plan = json.loads(expected_plan)
    scope = _scope(selection_sha256)
    handle = {**scope, "origin_item": "generated-calibration", "schema": "catechism-codex-episode/1"}
    parent_files = {r["path"]: r["sha256"] for r in public["files"] if r["path"] != "tokenizer_config.json"}
    require(plan["model"]["parent_files"] == parent_files and sha(tokenizer_bytes) == parent_files["tokenizer.json"]
            and plan["source"] == _source(scope) == doc["source"] and all(plan[k] == v for k, v in scope.items())
            and doc["generation"] == scope["generation"] and doc["investigation"]["handle"] == handle
            and doc["execution"]["current_plan_sha256"] == doc["acceptance"]["current_plan_sha256"] == expected_plan_sha256,
            "Calibration model, source, origin or plan ownership differs")
    require(plan["schema"] == "catechism-local-investigation-plan/2" and plan["tool"] == task.TOOL, "Different scientific protocol")
    formatting.validate(plan)
    tokenizer = Tokenizer.from_buffer(tokenizer_bytes)
    tokenizer.no_truncation()
    tokenizer.no_padding()
    measurement = task.measure(task.generated_source(80327), expected_source_sha256=plan["source"]["sha256"])
    originals = doc["originals"]
    measured = {}
    stages = {phase: {"status": "not_started"} for phase in kv.PHASES}
    for phase in kv.PHASES:
        require(phase in originals, "Missing an expected original stage")
        raw_phase = _original(originals[phase])
        value = json.loads(raw_phase)
        _verify_stage(phase, value, plan, expected_plan_sha256, measured.get("request"), measurement, tokenizer)
        measured[phase] = value
        stages[phase] = dict(status="returned", sha256=sha(raw_phase), size_bytes=len(raw_phase))
        if "assessment" in value:
            stages[phase]["assessment"] = value["assessment"]
        if phase == "request" and value["assessment"]["status"] != "requested":
            break
    require(set(measured) == set(originals), "Unexpected stages after the investigator stopped")
    if len(measured) == 1:
        outcome = "request_" + measured["request"]["assessment"]["status"]
    else:
        outcome = "passed" if all(measured[p]["assessment"]["passed"] for p in ("withheld", "revision")) else "failed"
    model = plan["model"]["parent_model_id"]
    view = dict(schema="catechism-local-investigation-view/1", model_id=model, plan_sha256=expected_plan_sha256,
                stages=stages, outcome=outcome)
    require(canonical_json(view) == canonical_json(doc["lookup"]), "Worker assessment differs from independent readback")
    return dict(schema="catechism-external-calibration-readback/1", selection_sha256=selection_sha256,
                attempt_id=spec["attempt_id"], result_sha256=sha(raw), external_generation=scope["generation"],
                plan_sha256=expected_plan_sha256, public_manifest_sha256=sha(manifest), model_id=model,
                reported_tensor_sha256=measured["request"]["turn"]["receipt"]["tensor_sha256"], outcome=outcome,
                verified_stage_sha256s={p: v["sha256"] for p, v in stages.items() if p in measured})
