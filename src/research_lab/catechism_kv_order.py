"""First ORDER investigation using the explicitly qualified KV-cached parent turn."""
import json
import os
from importlib.metadata import version
from pathlib import Path
import stat

from . import catechism_kv_calibration as calibration
from . import catechism_order_visit as legacy
from . import catechism_prompt_format as formatting
from .backends import catechism_proposal as numerical
from . import order_visit_journal as journal
from .backends import catechism_kv_turn as local_turn
from .backends.catechism_proposal import MAX_PROMPT_BYTES, MAX_SEQUENCE
from .catechism_order_visit import (
    PHASES, _SCOPE, _SCHEMA, _REVISION_INSTRUCTION, _block, _checked_comparison,
    _git_identity, _memo, _question, _sha, _source, initial_prompt, revision_prompt,
)
from .contracts import canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict


def _implementation():
    base = legacy._implementation()
    return {**base, "base_supervisor_sha256": base["supervisor_sha256"],
            "base_turn_validation_sha256": base["turn_validation_sha256"],
            "supervisor_sha256": _sha(Path(__file__).read_bytes()),
            "turn_validation_sha256": _sha(Path(calibration.__file__).read_bytes())}


def _verify_implementation(plan):
    current = _implementation()
    if "chat_renderer" in plan:
        current = formatting.implementation(current)
    require(current == plan["implementation"], "ORDER visit executable differs from its plan")


def make_plan(episode, handle, parent, memo, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib, prompt_format="raw"):
    plan = legacy.make_plan(episode, handle, parent, memo, max_new_tokens=max_new_tokens,
                            stop_token_ids=stop_token_ids, timeout_seconds=timeout_seconds,
                            memory_mib=memory_mib, prompt_format=prompt_format)
    return {**plan, "model": local_turn.from_parent_selection(plan["model"]),
            "implementation": {**plan["implementation"], **_implementation()}}


def check_plan(episode, handle, plan, expected_plan_sha256, *, verify_executable=False):
    require_digest(expected_plan_sha256)
    fields = {"schema", *_SCOPE, "source", "question_sha256", "available_by_commit",
              "model", "limits", "implementation"}
    chat = type(plan) is dict and plan.get("schema") == "catechism-local-order-visit-plan/2"
    if chat:
        fields.add("chat_renderer")
    require(type(plan) is dict and set(plan) == fields and digest(plan) == expected_plan_sha256
            and (chat or plan["schema"] == _SCHEMA) and all(plan[k] == handle[k] for k in _SCOPE),
            "Expected the accepted ORDER visit plan and originating handle")
    question = _question(episode, handle)
    require(_sha(question.encode()) == plan["question_sha256"], "Original investigation question differs")
    require(_git_identity(plan["available_by_commit"]), "Invalid decision evidence cutoff")
    _source(handle, "memo", plan["source"])
    calibration._limits(**plan["limits"])
    require(plan["model"]["schema"] == local_turn.SCHEMA and plan["model"]["decoder"] == local_turn.DECODER
            and plan["model"]["renderer"] == local_turn.RENDERER, "Expected the selected writable parent")
    if chat:
        formatting.validate(plan)
    if verify_executable:
        local_turn.verify_selection(plan["model"])
        _verify_implementation(plan)
    return question


class _Stage(legacy._Stage):
    def __init__(self, episode, handle, plan, pin, phase, check):
        require(phase in PHASES, "Unknown ORDER visit phase")
        self.question = check_plan(episode, handle, plan, pin)
        self.episode, self.handle, self.plan, self.pin, self.phase = episode, handle, plan, pin, phase
        memo = plan["source"]
        raw, cutoff = _memo(episode, handle, memo)
        require(cutoff == plan["available_by_commit"], "Memo has a different evidence cutoff")
        self.sources = [memo]
        self.initial = None
        self.delivered_sha256 = None
        result = None
        if phase == "initial":
            require(check is None, "The initial turn can receive only its predecision memo")
        else:
            # Read through the same verified queue original used by any returning operator.
            initial = _Stage(episode, handle, plan, pin, "initial", None)
            self.initial = initial.read()
            returned = journal.returned_receipt(episode, handle, **initial.args())
            prior = journal.status(episode, handle, pin, phase)
            recorded = prior["arguments"]["sources"] if prior else None
            if check is None:
                require(recorded is not None, "Select a reviewed comparison grant for the new revision")
                check = recorded[1]
            check = _source(handle, "check", check)
            if recorded is not None:
                require(recorded[:2] == [memo, check], "Revision already binds a different result or memo")
            result, rows = _checked_comparison(episode, handle, check, cutoff, returned["sequence"])
            self.sources.append(check)
            if rows is not None and (recorded is None or len(recorded) == 3):
                self.sources.append(rows)
            if recorded is not None:
                require(self.sources == recorded, "A source bound to this revision is unavailable")
            self.delivered_sha256 = check["sha256"]
        self.format_binding = None
        first_prompt = initial_prompt(self.question, raw)
        if "chat_renderer" in plan:
            update = None if result is None else (_REVISION_INSTRUCTION + _block(
                "Comparison delivered during this visit", result)).decode("utf-8")
            self.prompt, self.format_binding = formatting.render_turn(plan, first_prompt.decode("utf-8"), self.initial, update)
        else:
            self.prompt = first_prompt if self.initial is None else revision_prompt(self.initial, result)
        require(len(self.prompt) <= MAX_PROMPT_BYTES, "Complete ORDER prompt exceeds the local byte limit")

    def input_capacity(self, parent):
        """Measure the exact rendered turn with selected metadata, without opening model weights."""
        from tokenizers import Tokenizer

        _verify_implementation(self.plan)
        require(version("tokenizers") == self.plan["model"]["reader_runtime"]["tokenizers"],
                "ORDER tokenizer runtime differs from the selected plan")
        formatting.verify_parent(self.plan, parent)
        pins = self.plan["model"]["parent_files"]

        def verified_file(name):
            path = Path(parent) / name
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as stream:
                require(stat.S_ISREG(os.fstat(stream.fileno()).st_mode), "Expected a regular checkpoint file")
                raw = stream.read()
            require(_sha(raw) == pins[name], f"Selected {name} changed before the ORDER turn")
            return raw

        tokenizer = Tokenizer.from_buffer(verified_file("tokenizer.json"))
        tokenizer.no_truncation()
        tokenizer.no_padding()
        input_count = len(tokenizer.encode(self.prompt.decode("utf-8"), add_special_tokens=False).ids)
        require(input_count > 0, "The complete ORDER prompt encodes to zero tokens")
        config = json.loads(verified_file("config.json"))
        limit = config.get("max_position_embeddings")
        # Some architectures supply a default when loading the model. Report that as
        # unknown here; the existing numerical worker checks the loaded configuration.
        require("max_position_embeddings" not in config or (type(limit) is int and limit > 0),
                "The selected model declares an invalid context length")
        output_count = self.plan["limits"]["max_new_tokens"]
        total = input_count + output_count
        fits = total <= min(limit or MAX_SEQUENCE, MAX_SEQUENCE)
        if fits and limit is None:
            fits = None
        return dict(schema="catechism-order-input-capacity/1", phase=self.phase, plan_sha256=self.pin,
                    prompt_sha256=_sha(self.prompt), prompt_bytes=len(self.prompt), input_tokens=input_count,
                    max_new_tokens=output_count, required_tokens=total, model_declared_tokens=limit,
                    worker_max_tokens=MAX_SEQUENCE, context_fits=fits, tokenizer_sha256=pins["tokenizer.json"],
                    config_sha256=pins["config.json"])

    def document(self, turn):
        calibration._check_turn(turn, self.plan, self.prompt, self.initial)
        record = dict(schema="catechism-order-visit-turn/1", phase=self.phase, plan_sha256=self.pin,
                    model_id=self.plan["model"]["parent_model_id"], question_sha256=self.plan["question_sha256"],
                    sources=self.sources, opening_sha256=digest(self.initial) if self.initial is not None else None,
                    delivered_sha256=self.delivered_sha256, turn=turn)
        if self.format_binding is not None:
            formatting.verify_token_framing(self.plan, self.format_binding, turn)
            record["prompt_format"] = self.format_binding
        return record

def inspect_input(episode, handle, *, plan, expected_plan_sha256, phase, parent, check=None):
    head = episode.lab.info()["head"]
    stage = _Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    result = stage.input_capacity(parent)
    if episode.lab.info()["head"] != head:
        raise Conflict("The investigation changed while measuring its input")
    return result


def run_stage(episode, handle, *, plan, expected_plan_sha256, phase, parent, workdir, check=None):
    stage = _Stage(episode, handle, plan, expected_plan_sha256, phase, check)

    def check_capacity():
        numerical.check_worker_memory(plan["limits"]["memory_mib"])
        local_turn.verify_selection(plan["model"])
        info = stage.input_capacity(parent)
        require(info["context_fits"] is not False,
                f"Complete ORDER turn requires {info['required_tokens']} tokens "
                f"(input {info['input_tokens']}, output {info['max_new_tokens']}); "
                f"model declares {info['model_declared_tokens']}, worker maximum {MAX_SEQUENCE}")

    def run():
        turn = local_turn.decode(parent, plan["model"], stage.prompt, **plan["limits"])
        return canonical_json(stage.document(turn))
    return journal.run_once(episode, handle, **stage.args(), workdir=workdir, operation=run,
                            validate=stage.verify, before_new_work=check_capacity)


def collect_stage(episode, handle, *, plan, expected_plan_sha256, phase, workdir, check=None):
    stage = _Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    return journal.collect_once(episode, handle, **stage.args(), workdir=workdir, validate=stage.verify)


def read_stage(episode, handle, *, plan, expected_plan_sha256, phase, check=None):
    stage = _Stage(episode, handle, plan, expected_plan_sha256, phase, check)
    return canonical_json(stage.read())


def lookup(episode, handle, *, plan, expected_plan_sha256, check=None):
    check_plan(episode, handle, plan, expected_plan_sha256)
    head = episode.lab.info()["head"]
    steps = {}
    for phase in PHASES:
        row = journal.status(episode, handle, expected_plan_sha256, phase)
        steps[phase] = {"status": row["status"] if row else "not_started"}
        if row and row["status"] == "returned":
            selected = check if phase == "revision" else None
            stage = _Stage(episode, handle, plan, expected_plan_sha256, phase, selected)
            doc = stage.read()
            steps[phase].update(sha256=row["result"]["sha256"], size_bytes=row["result"]["size_bytes"],
                                delivered_sha256=doc["delivered_sha256"])
    if episode.lab.info()["head"] != head:
        raise Conflict("ORDER visit changed while reading its status")
    return {"schema": "catechism-order-visit-status/1", "model_id": plan["model"]["parent_model_id"],
            "plan_sha256": expected_plan_sha256, "stages": steps}
