"""Recover the prompt format and decoder from the adopted child's source revision."""
import hashlib
from pathlib import Path

from .backends import catechism_chat_renderer as chat
from .catechism_order_teaching import read_published_turn
from .contracts import digest, require, require_digest
from .rust_client_v1 import Conflict


def origin_chat_binding(episode, handle, decision):
    """Read the model and format identities from an adopted child's granted research history."""
    record_id = decision.get("revision_record_id")
    development_format = decision["checked"].get("development_chat_selection_sha256")
    if not record_id or not record_id.startswith("cx-order-record-"):
        require(development_format is None,
                "A comparison after chat-framed development requires the originating ORDER revision")
        return None
    head = episode.lab.info()["head"]
    stage, _, _ = read_published_turn(episode, handle, record_id, role="revision", head=head,
                                      expected_chat_selection=development_format)
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed while reading the adopted child's source revision")
    numerical = stage["turn"]["receipt"]
    model = decision["checked"]
    require(decision["choice"] == "adopt" and model["development_passed"] is True
            and numerical["parent_sha256"] == model["parent_sha256"]
            and numerical["model_id"] == stage["model_id"] == model["parent_model_id"],
            "The source revision came from a different parent or adoption decision")
    turn = stage["turn"]
    cached = turn.get("schema") == "catechism-local-turn/2"
    if "prompt_format" not in stage and not cached:
        return None
    binding = dict(plan_sha256=stage["plan_sha256"],
                   tokenizer_sha256=numerical["tokenizer_sha256"], parent_tensor_sha256=numerical["tensor_sha256"])
    if "prompt_format" in stage:
        framing = stage["prompt_format"]
        require(framing["renderer"] in chat.SYSTEM_MESSAGES, "Unknown source revision chat format")
        binding["selection_sha256"] = framing["selection_sha256"]
    for value in binding.values():
        require_digest(value)
    if cached:
        from .backends import catechism_kv_cohort as cohort, catechism_kv_proposal as parent
        source = hashlib.sha256(Path(parent.__file__).read_bytes()).hexdigest()
        require(numerical["schema"] == parent.SCHEMA and numerical["source_sha256"] == source
                and numerical["generation"]["use_cache"] is True and numerical["runtime"] == model["reader_runtime"],
                "Cached source revision differs from the selected numerical runtime")
        require_digest(turn["selection_sha256"])
        limit = numerical["model_context_tokens"]
        require(type(limit) is int and limit > 0, "Missing model context limit in the original cached turn")
        binding["model_context_tokens"] = limit
        binding["decoder"] = dict(profile="kv-cache-v1", parent_selection_sha256=turn["selection_sha256"],
                                  parent_source_sha256=source, cohort_source_sha256=hashlib.sha256(
                                      Path(cohort.__file__).read_bytes()).hexdigest(),
                                  stop_token_ids=numerical["generation"]["stop_token_ids"])
    return binding


def resolve_origin_format(origin, origin_plan_sha256, selection):
    """Authenticate the template and tokenizer against the first visit, including on cold reads."""
    require_digest(origin_plan_sha256)
    chat.validate_selection(selection)
    require(origin is not None and origin["plan_sha256"] == origin_plan_sha256
            and origin["selection_sha256"] == digest(selection)
            and origin["tokenizer_sha256"] == selection["tokenizer_sha256"],
            "The comparison plan, tokenizer or chat format differs from the adopted child's source revision")
    return selection
