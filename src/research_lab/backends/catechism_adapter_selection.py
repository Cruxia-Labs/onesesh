"""Check four retained local LoRA originals for the owner's development decision.

The decision layer authenticates the grants and episode. The local reader produced the
numerical observations. This projection checks their identities and recomputes the
decision criteria without loading weights, training, or inferring confirmation.
"""
import hashlib
import json
import math
from pathlib import Path
import re

from research_lab.contracts import (
    ArtifactRef, ContractError, ModelArtifact, ResearchIntervention, ResourceBounds, Visibility,
    canonical_json, digest, require, require_digest,
)
from . import catechism_adapter_dev as reader, catechism_adapter_learn as writer
from . import catechism_chat_development as chat_development

# Previously qualified raw-format numerical release. This permits checking
# its retained receipts, and does not authorize running those source pins here.
_LEGACY_RAW_SOURCES = (
    "0b06c389bed491259d8d2c25ff8afe0df542fb9ffc786a546673acd22bd1af53",
    "8d3f061720b693c8d622461f148e3dad18b14993dfd1110bf93afe4e2a274c8e",
)
# This reader supported both formats. Its hash-pinned inputs and observed results
# remain verifiable under their original release; the writer selects its own runtime.
_PREVIOUS_CHAT_AND_RAW_SOURCES = (
    "0b06c389bed491259d8d2c25ff8afe0df542fb9ffc786a546673acd22bd1af53",
    "ddc2b84764a199c17e054fbac9db195f15371e66e248ad26efed6126deef77b3",
)


def _original(raw, pin, limit, *, printed=False):
    require_digest(pin)
    require(type(raw) is bytes and 0 < len(raw) <= limit and hashlib.sha256(raw).hexdigest() == pin,
            "Selected original length or byte digest differs")
    obj = json.loads(raw)
    encoded = canonical_json(obj)
    require(isinstance(obj, dict) and (raw == encoded or printed and raw == encoded + b"\n"),
            "Expected canonical original JSON or the reader's single final line feed")
    return obj


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _measurement(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def _verify_writer(s, c, pins, *, chat):
    writer._keys(s, ("schema", "episode", "owner_id", "execution_id", "parent_sha256", "responds_to_sha256",
                     "intervention", "intervention_id"))
    writer._keys(c, ("schema", "selection_sha256", "intervention_id", "episode", "responds_to_sha256", "author_id",
                     "owner_id", "execution_id", "parent_model_id", "parent_sha256", "grants", "training_data_sha256",
                     "protocol_sha256", "adapter_sha256", "initial_adapter_tensor_sha256", "adapter_tensor_sha256",
                     "model_id", "candidate", "updates", "loss_by_update", "examples", "trained_examples",
                     "training_loss_contexts", "selected_completion_tokens_seen", "wall_seconds", "process_cpu_seconds",
                     "peak_rss_bytes", "runtime"))
    writer._keys(s["episode"], ("generation", "session_id", "investigation_id"))
    for value in (*s["episode"].values(), s["owner_id"], s["execution_id"], c["author_id"]):
        writer._name(value)
    for key in ("parent_sha256", "responds_to_sha256"):
        require_digest(s[key])
    require(s["schema"] == "catechism-local-learn-selection/1" and
            c["schema"] == "catechism-local-learn-candidate/2" and c["selection_sha256"] == pins["selection"] and
            all(c[key] == s[key] for key in ("episode", "execution_id", "owner_id", "parent_sha256",
                                              "responds_to_sha256", "intervention_id")), "Writer selection differs")
    raw = s["intervention"]
    iv = ResearchIntervention(**{**raw, "resources": ResourceBounds(**raw["resources"]),
        "evidence": tuple(ArtifactRef(**v) for v in raw["evidence"]), "training_data": ArtifactRef(**raw["training_data"])})
    require(canonical_json(iv) == canonical_json(raw) and iv.id == c["intervention_id"] and
            iv.backend == writer.BACKEND and iv.objective == writer.OBJECTIVE and
            iv.evaluation_spec_id == "spec_" + pins["protocol"] and c["protocol_sha256"] == pins["protocol"] and
            c["parent_model_id"] == iv.parent_model_id and re.fullmatch(r"model_[0-9a-f]{64}", iv.parent_model_id) and
            c["training_data_sha256"] == iv.training_data.sha256 and iv.training_data.media_type == "application/json"
            and 0 < iv.training_data.size_bytes <= 1024**2, "Selected intervention, parent, or protocol differs")
    require(_integer(c["updates"], 1, 1500) and
            canonical_json(iv.permitted_change) == canonical_json(dict(writer.RECIPE, updates=c["updates"])) and
            iv.resources.cpu == 1 and iv.resources.gpu is None and iv.resources.max_cost_nusd == 0,
            "Different local learning recipe or resource scope")
    grants = c["grants"]
    writer._keys(grants, writer.ROLES)
    for v in grants.values():
        writer._keys(v, ("grant_id", "grant_version", "sha256"))
        writer._name(v["grant_id"])
        require(type(v["grant_version"]) is int and v["grant_version"] > 0, "Invalid teaching grant version")
    require(len({v["grant_id"] for v in grants.values()}) == len({v["sha256"] for v in grants.values()}) == 3 and
            len(iv.evidence) == 3 and {v.sha256 for v in iv.evidence} == {v["sha256"] for v in grants.values()} and
            all(v.visibility == Visibility.EVIDENCE and 0 < v.size_bytes <= 8 * 1024**2 for v in iv.evidence) and
            grants["decision"]["sha256"] == c["responds_to_sha256"], "Original teaching evidence differs")
    runtime = c["runtime"]
    writer._keys(runtime, ("profile", "python", "machine", "system", "packages", "writer_sha256", "reader_sha256"))
    writer._keys(runtime["packages"], ("numpy", "torch", "peft", "transformers", "safetensors", "tokenizers"))
    source_pair = (runtime["writer_sha256"], runtime["reader_sha256"])
    current = (reader._file_sha(Path(writer.__file__)), reader._file_sha(Path(reader.__file__)))
    require(runtime["profile"] == writer.BACKEND and digest(runtime) == iv.runtime_digest
            and (source_pair in (current, _PREVIOUS_CHAT_AND_RAW_SOURCES)
                 or not chat and source_pair == _LEGACY_RAW_SOURCES),
            "Local writer or reader source differs")
    m = ModelArtifact(**c["candidate"])
    ref = m.backend_reference
    require(canonical_json(m) == canonical_json(c["candidate"]) and m.id == c["model_id"] != iv.parent_model_id and
            m.backend == writer.BACKEND and m.parents == [iv.parent_model_id] and m.runtime_digest == iv.runtime_digest
            and m.provenance == [iv.id, iv.training_data.sha256, c["execution_id"]] and m.payload is None
            and m.verified_load_receipt is None and isinstance(ref, dict), "Child lineage or storage route differs")
    writer._keys(ref, ("format", "parent_sha256", "adapter_sha256", "files"))
    files = ref["files"]
    writer._keys(files, ("adapter_config.json", "adapter_model.safetensors"))
    for pin in (*files.values(), c["initial_adapter_tensor_sha256"], c["adapter_tensor_sha256"]):
        require_digest(pin)
    require(ref["format"] == "peft-lora-safetensors/1" and ref["parent_sha256"] == s["parent_sha256"] and
            ref["adapter_sha256"] == c["adapter_sha256"] == digest(files) and
            c["initial_adapter_tensor_sha256"] != c["adapter_tensor_sha256"] and m.trainable_scope and
            list(m.trainable_scope) == sorted(set(m.trainable_scope)),
            "Local adapter or trainable scope differs")
    pairs = {"A": set(), "B": set()}
    targets = set()
    for name in m.trainable_scope:
        match = re.fullmatch(r"(.+\.(q_proj|k_proj|v_proj|o_proj))\.lora_([AB])\.default\.weight", name)
        require(match is not None, "Unexpected learned tensor name")
        pairs[match[3]].add(match[1])
        targets.add(match[2])
    require(pairs["A"] == pairs["B"] and targets == set(writer.TARGETS), "Unpaired or missing LoRA target")
    index = c["training_loss_contexts"]
    writer._keys(index, ("schema", "records", "sha256"))
    require_digest(index["sha256"])
    require(index["schema"] == "catechism-loss-context-index/1" and _integer(c["examples"], 1, 4096) and
            _integer(c["trained_examples"], 1, c["examples"]) and type(c["selected_completion_tokens_seen"]) is int and
            _integer(index["records"], c["trained_examples"], min(reader.MAX_CONTEXT_RECORDS, c["selected_completion_tokens_seen"])) and
            isinstance(c["loss_by_update"], list) and len(c["loss_by_update"]) == c["updates"] and
            all(_measurement(v) for v in c["loss_by_update"]) and _measurement(c["wall_seconds"]) and
            c["wall_seconds"] <= iv.resources.timeout_seconds and
            _measurement(c["process_cpu_seconds"]) and _integer(c["peak_rss_bytes"], 1, iv.resources.memory_mib * 1024**2),
            "Training coverage or resource measurements differ")
    return m


def _verify_cases(p, r):
    require_digest(p["tokenizer_sha256"])
    reader._protocol(p, p["tokenizer_sha256"])
    cases = r["cases"]
    require(isinstance(cases, list) and len(cases) == len(p["cases"]), "Incomplete development readback")
    gains, lost, failed, off = [], [], [], []
    arms = {k: {} for k in ("parent", "child", "adapter_off")}
    for case, row in zip(p["cases"], cases):
        writer._keys(row, ("id", "role", "expected", "parent", "child", "adapter_off", "parent_correct", "child_correct"))
        key, target = case["id"], case["action_ids"]
        require((row["id"], row["role"]) == (key, case["role"]) and canonical_json(row["expected"]) == canonical_json(target),
                "Development cases differ from the frozen protocol")
        for name, arm in arms.items():
            action = row[name]
            fields = {"tokens", "text", "logits_sha256"}
            if p["schema"] == chat_development.SCHEMA:
                fields.add("prompt_ids_sha256")
            writer._keys(action, fields)
            if p["schema"] == chat_development.SCHEMA:
                require(action["prompt_ids_sha256"] == digest(case["prompt_ids"]),
                        "Development arm received different chat prompt tokens")
            require_digest(action["logits_sha256"])
            tokens = action["tokens"]
            require(isinstance(tokens, list) and 1 <= len(tokens) <= p["max_new_tokens"] and
                    all(_integer(t, 0, 0xffffffff) for t in tokens) and
                    not set(tokens[:-1]).intersection(p["stop_token_ids"]) and
                    (len(tokens) == p["max_new_tokens"] or tokens[-1] in p["stop_token_ids"]) and
                    isinstance(action["text"], str), "Invalid observed action or termination")
            arm[key] = action
        base, child = row["parent"]["tokens"] == target, row["child"]["tokens"] == target
        require(row["parent_correct"] is base and row["child_correct"] is child, "Action correctness differs")
        if case["role"] == "development" and child and not base:
            gains.append(key)
        if base and not child:
            lost.append(key)
        if case["role"] == "preservation" and not (base and child):
            failed.append(key)
        if row["parent"] != row["adapter_off"]:
            off.append(key)
    passed = bool(gains) and not (lost or failed or off)
    require(r["gained_development_actions"] == gains and r["lost_actions"] == lost and
            r["failed_controls"] == failed and r["adapter_off_differences"] == off and
            r["development_passed"] is passed, "Reported development result differs from measured actions")
    contexts = reader._assessment_contexts(p, tuple(arms.values()))
    require(type(r["distinct_assessed_contexts"]) is int and len(contexts) == r["distinct_assessed_contexts"],
            "Evaluated prediction contexts differ")
    return passed


def validate_handoff(*, selection: bytes, candidate: bytes, protocol: bytes, readback: bytes, expected_sha256: dict) -> dict:
    """Verify byte-pinned receipts. A consistent failed development comparison returns False in development_passed."""
    try:
        writer._keys(expected_sha256, ("selection", "candidate", "protocol", "readback"))
        s = _original(selection, expected_sha256["selection"], 262144)
        c = _original(candidate, expected_sha256["candidate"], 2 * 1024**2)
        p = _original(protocol, expected_sha256["protocol"], 2 * 1024**2)
        r = _original(readback, expected_sha256["readback"], 2 * 1024**2, printed=True)
        chat = p.get("schema") == chat_development.SCHEMA
        fields = {"schema", "parent_sha256", "adapter_sha256", "protocol_sha256", "cases",
                         "gained_development_actions", "lost_actions", "failed_controls", "adapter_off_differences",
                         "development_passed", "source_sha256", "runtime", "device", "dtype", "candidate_sha256",
                         "selection_sha256", "exact_training_prompt_overlap", "exact_training_context_overlap",
                         "distinct_assessed_contexts", "training_loss_context_records", "restored_tensor_digest"}
        if chat:
            fields.update(("development_chat_selection_sha256", "presentation_sources"))
            require(r.get("development_chat_selection_sha256") == digest(p["chat_renderer"])
                    and r.get("presentation_sources") == p["presentation_sources"] == chat_development.presentation_sources(),
                    "Development readback differs from its frozen chat presentation")
        writer._keys(r, fields)
        model = _verify_writer(s, c, expected_sha256, chat=chat)
        packages = c["runtime"]["packages"]
        runtime = {k: packages[k] for k in ("torch", "transformers", "peft", "safetensors", "tokenizers")}
        require(r["schema"] == (chat_development.READBACK if chat else "catechism-adapter-development-readback/2") and
                all(r[name + "_sha256"] == expected_sha256[name] for name in ("selection", "candidate", "protocol")) and
                r["source_sha256"] == c["runtime"]["reader_sha256"] and r["runtime"] == runtime and
                all(type(v) is str and v for v in runtime.values()) and (r["device"], r["dtype"]) == ("cpu", "float32") and
                r["parent_sha256"] == c["parent_sha256"] and r["adapter_sha256"] == c["adapter_sha256"] and
                r["restored_tensor_digest"] == model.tensor_digest and
                _integer(r["exact_training_context_overlap"], 0, 0) and _integer(r["exact_training_prompt_overlap"], 0, 0) and
                type(r["training_loss_context_records"]) is int and r["training_loss_context_records"] == c["training_loss_contexts"]["records"],
                "Independent load, source identity or training-context qualification differs")
        passed = _verify_cases(p, r)
        result = dict(**{k + "_sha256": v for k, v in expected_sha256.items()}, episode=s["episode"], owner_id=s["owner_id"],
                    parent_model_id=c["parent_model_id"], parent_sha256=c["parent_sha256"], model_id=c["model_id"],
                    adapter_sha256=c["adapter_sha256"], tensor_sha256=model.tensor_digest, development_passed=passed,
                    reader_source_sha256=r["source_sha256"], reader_runtime=runtime)
        if chat:
            result["development_chat_selection_sha256"] = r["development_chat_selection_sha256"]
        return result
    except (KeyError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        if isinstance(exc, ContractError):
            raise
        raise ContractError("Malformed local learning handoff") from exc
