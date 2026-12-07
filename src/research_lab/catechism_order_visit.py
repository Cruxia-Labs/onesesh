"""Run and reopen the first investigator's two local ORDER turns.

The opening contains only the selected question and its admitted Git memo. The
revision gets the complete visible opening and the subsequently granted comparison.
The queue records separate executions on the same model and decoder selection.
"""
import hashlib
from importlib.metadata import version
import json
import os
from pathlib import Path
import re
import stat

from . import catechism_local_investigation as calibration
from . import local_lookup_journal, order_visit_journal as journal
from .backends import catechism_local_turn as local_turn
from .backends.catechism_proposal import MAX_PROMPT_BYTES, MAX_SEQUENCE
from . import catechism_prompt_format as formatting
from .backends import catechism_proposal as numerical
from .catechism_codex import _id
from .catechism_git import validate_commit_dates
from .contracts import canonical_json, digest, require, require_digest
from .instruments import catechism_order_choices
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


PHASES = journal.PHASES
_SCOPE = ("generation", "session_id", "investigation_id")
_SCHEMA = "catechism-local-order-visit-plan/1"


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _implementation():
    return {name: _sha(Path(module).read_bytes()) for name, module in (
        ("supervisor_sha256", __file__), ("journal_sha256", journal.__file__),
        ("outbox_sha256", local_lookup_journal.__file__), ("turn_validation_sha256", calibration.__file__),
        ("comparison_verifier_sha256", catechism_order_choices.__file__))}


def _verify_implementation(plan):
    current = _implementation()
    if "chat_renderer" in plan:
        current = formatting.implementation(current)
    require(current == plan["implementation"], "ORDER visit executable differs from its plan")


def _grant_id(handle, role, sha):
    inv = handle["investigation_id"]
    if role == "memo":
        return _id("git-source", inv, sha)
    return f"cx-july-{role}-" + _sha(canonical_bytes([inv, sha]))


def _source(handle, role, source):
    source = calibration._source(source)
    require(source["grant_version"] == 1 and source["grant_id"] == _grant_id(handle, role, source["sha256"]),
            f"Expected this investigation's original {role} grant")
    return source


def _creation(episode, handle, source):
    grant = source["grant_id"]
    command = dict(schema_version=2, command_id=grant, expected_head=None, type="science.grant",
                   preconditions={"scientific_grant:" + grant: 0}, payload=dict(grant_id=grant, active=True,
                   artifact_sha256=source["sha256"], investigation_id=handle["investigation_id"]))
    return episode.lab.receipt(grant, expected_request_hash=_sha(canonical_bytes(command)))


def _evidence(episode, handle, source):
    raw = episode.read_evidence(handle, source["grant_id"], grant_version=source["grant_version"],
                                expected_sha256=source["sha256"])
    require(_sha(raw) == source["sha256"], "Returned evidence differs from the admitted source")
    return raw


def _git_identity(value):
    return type(value) is str and bool(re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", value))


def _memo(episode, handle, source):
    _source(handle, "memo", source)
    _creation(episode, handle, source)
    raw = _evidence(episode, handle, source)
    packet = json.loads(raw)
    require(packet["schema"] in ("catechism-git-source/1", "catechism-git-source/2") and packet["encoding"] == "utf-8"
            and type(packet["text"]) is str, "Expected the admitted Git memo")
    if packet["schema"] == "catechism-git-source/2":
        dates = packet.get("commit_dates")
        validate_commit_dates(dates)
        if packet["source_commit"] == packet["available_by_commit"]:
            require(dates["source_revision"] == dates["availability_cutoff"], "Contradictory dates for one commit")
    body = packet["text"].encode("utf-8")
    require(len(body) == packet["source_bytes"] and _sha(body) == packet["source_sha256"]
            and _git_identity(packet["available_by_commit"]) and _git_identity(packet["source_commit"]),
            "Git memo bytes or decision boundary differ")
    require_digest(packet["inventory_sha256"])
    return raw, packet["available_by_commit"]


def _question(episode, handle):
    # reopen also checks the originating chat, generation and original question receipt.
    return episode.reopen(handle)["episode"]["investigation"]["data"]["question"]


def _block(label, raw):
    return f"{label} ({len(raw)} UTF-8 bytes)\n".encode("ascii") + raw + b"\n"


def initial_prompt(question, memo_bytes):
    return (b"Give your initial interpretation of the research question from the supplied evidence. "
            b"Explain what the evidence supports, the limits, and what you would check if needed.\n"
            + _block("Research question", question.encode()) + _block("Available source", memo_bytes))


_REVISION_INSTRUCTION = (b"Revisit your interpretation after reading the complete comparison. Explain what changed, "
                         b"what the evidence supports and what remains open. Cite the evidence for your interpretation.\n")


def revision_prompt(initial, check_bytes):
    prior = initial["turn"]["receipt"]
    return (_REVISION_INSTRUCTION
            + _block("Original prompt", prior["prompt"].encode())
            + _block("Your complete original answer", prior["decoded_text"].encode())
            + _block("Comparison delivered during this visit", check_bytes))


def make_plan(episode, handle, parent, memo, *, max_new_tokens, stop_token_ids, timeout_seconds, memory_mib, prompt_format="raw"):
    question = _question(episode, handle)
    source = _source(handle, "memo", memo)
    raw, cutoff = _memo(episode, handle, source)
    require(len(initial_prompt(question, raw)) <= MAX_PROMPT_BYTES, "Complete opening exceeds local prompt capacity")
    plan = dict(schema=_SCHEMA, **{k: handle[k] for k in _SCOPE}, source=source,
                question_sha256=_sha(question.encode()), available_by_commit=cutoff,
                model=local_turn.prepare_parent(parent),
                limits=calibration._limits(max_new_tokens, stop_token_ids, timeout_seconds, memory_mib),
                implementation=_implementation())
    plan = formatting.select(plan, parent, prompt_format)
    if "chat_renderer" in plan:
        formatting.render_turn(plan, initial_prompt(question, raw).decode(), None)
    return plan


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
    require(plan["model"]["schema"] == "catechism-local-parent-selection/1"
            and plan["model"]["renderer"] == local_turn.RENDERER, "Expected the selected writable parent")
    if chat:
        formatting.validate(plan)
    if verify_executable:
        _verify_implementation(plan)
    return question


def _checked_comparison(episode, handle, check, cutoff, initial_sequence):
    source = _source(handle, "check", check)
    receipt = _creation(episode, handle, source)
    require(receipt["sequence"] > initial_sequence, "Comparison grant must follow the returned initial interpretation")
    raw = _evidence(episode, handle, source)
    comparison = json.loads(raw)
    require(comparison["schema"] == "catechism-july-order-choice-check/1"
            and comparison["input_evidence_available_by_commit"] == cutoff
            and type(comparison["comparisons"]) is list and type(comparison["count"]) is int
            and 0 < comparison["count"] == len(comparison["comparisons"]) <= 406,
            "Expected the complete reviewed ORDER comparison at the selected evidence cutoff")
    rows_sha = comparison["observations_sha256"]
    require_digest(rows_sha)
    require_digest(comparison["choice_transcript_sha256"])
    rows = dict(grant_id=_grant_id(handle, "rows", rows_sha), grant_version=1, sha256=rows_sha)
    # The comparison can be admitted independently. When an original rows
    # grant exists, it remains a dependency even after withdrawal.
    try:
        local_lookup_journal._grant(episode, handle, rows)
    except NotFound:
        return raw, None
    require(_creation(episode, handle, rows)["sequence"] > initial_sequence,
            "Observation rows were admitted before the initial interpretation returned")
    catechism_order_choices.verify_comparison(raw, _evidence(episode, handle, rows))
    return raw, rows


class _Stage:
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

    def args(self):
        return dict(plan_sha=self.pin, phase=self.phase, after=PHASES[self.phase], sources=self.sources)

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

    def verify(self, raw):
        original = json.loads(raw)
        require(canonical_json(self.document(original["turn"])) == raw,
                "Saved ORDER turn differs from the question, current sources, numerical receipt or predecessor")
        return original

    def read(self):
        raw = journal.read_original(self.episode, self.handle, **self.args())
        return self.verify(raw)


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
