"""Curator-operated intake of both blinded returns before treatment attribution."""
import json
import os
import secrets
import stat
from decimal import Decimal, InvalidOperation

from .catechism_blind_handoff import _handoff
from .catechism_codex import _id
from .catechism_commitment import _read, _sha
from .catechism_scoring_protocol import lookup_protocol, parse_plan
from .contracts import ContractError, canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


CASES = ("primary", "companion")
MAX_REPORT = 256 * 1024


def comparison_json(value):
    """Encode an attributed JSON result, preserving finite decimal judgments without a binary-float conversion."""
    if isinstance(value, Decimal):
        require(value.is_finite(), "Scorer returned a nonfinite number")
        return str(value).encode("ascii")
    if isinstance(value, dict):
        return b"{" + b",".join(canonical_json(k) + b":" + comparison_json(value[k]) for k in sorted(value)) + b"}"
    if isinstance(value, list):
        return b"[" + b",".join(comparison_json(item) for item in value) + b"]"
    return canonical_json(value)


def _round(episode, handle, plan, expected_plan_sha256, cohorts):
    head = episode.lab.info()["head"]
    protocol = lookup_protocol(episode, handle, plan=plan, expected_plan_sha256=expected_plan_sha256)
    fixed = parse_plan(plan, expected_plan_sha256)
    require(isinstance(cohorts, dict) and set(cohorts) == set(CASES), "Both prepared comparisons are required")
    bindings, requests = {}, {}
    for case in CASES:
        handoff, packet, bound = _handoff(episode, handle, **cohorts[case], create=False)
        require(bound["case"] == fixed["cases"][case], "Cohort question or ordered sources differ from the fixed case")
        bindings[case] = {**bound, "handoff_sequence": handoff["receipt"]["sequence"]}
        requests[case] = canonical_json({
            "schema": "catechism-scoring-request/1", "handoff_sha256": handoff["artifact_sha256"],
            "procedure_sha256": fixed["procedure_sha256"], "packet_sha256": handoff["packet_sha256"],
            "packet": json.loads(packet),
        })
    conditions = bindings["primary"]["conditions"]
    require(conditions == bindings["companion"]["conditions"], "Model selection or numerical conditions differ between cases")
    for key in ("session_id", "investigation_id", "context_id"):
        require(len({arm[key] for bound in bindings.values() for arm in bound["arms"].values()}) == 6,
                "Each case and condition needs its own investigator context")
    revision_id = conditions["revision_id"]
    require(isinstance(revision_id, str) and revision_id, "Expected the adopted child's source-linked training revision")
    revision = episode.lab.receipt(revision_id)
    adoption = episode.lab.receipt(conditions["decision_id"])
    require(revision["outcome"].get("record_id") == revision_id and
            protocol["receipt"]["sequence"] < revision["sequence"] < adoption["sequence"] and
            all(adoption["sequence"] < b["pair_sequence"] < b["handoff_sequence"] for b in bindings.values()),
            "Scoring protocol must precede the teaching revision, adoption and original proposals")
    if episode.lab.info()["head"] != head:
        raise Conflict("Authority changed while verifying both comparisons")
    return dict(head=head, protocol=protocol, plan=fixed, requests=requests, bindings=bindings)


def read_request(episode, handle, *, plan, expected_plan_sha256, cohorts, case):
    """Give the scorer one blinded packet and its handoff-specific return address."""
    require(case in CASES, "Unknown scoring case")
    return _round(episode, handle, plan, expected_plan_sha256, cohorts)["requests"][case]


def _parse_report(raw, expected_sha, request_sha):
    require_digest(expected_sha)
    require_digest(request_sha)
    require(type(raw) is bytes and 0 < len(raw) <= MAX_REPORT and _sha(raw) == expected_sha,
            "Scorer return size or digest differs")

    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate key in scorer return")
        return result

    try:
        report = json.loads(raw.decode("utf-8"), object_pairs_hook=unique, parse_float=Decimal, parse_constant=Decimal)
        # Validate every slot, including nested numbers and Unicode strings, before either case is committed.
        comparison_json(report)
    except (ValueError, RecursionError, InvalidOperation) as exc:
        raise ContractError("Invalid UTF-8 or JSON in scorer return") from exc
    require(isinstance(report, dict) and set(report) == {"schema", "request_sha256", "scorer_ref", "judgments"}
            and report["schema"] == "catechism-scorer-return/1" and report["request_sha256"] == request_sha,
            "Scorer return does not answer this exact request")
    require(isinstance(report["scorer_ref"], str) and report["scorer_ref"].strip()
            and len(report["scorer_ref"].encode("utf-8")) <= 256, "Expected a bounded scorer reference")
    grades = report["judgments"]
    require(isinstance(grades, dict) and set(grades) == {"A", "B"} and all(v is not None for v in grades.values()),
            "Scorer must return a judgment for each slot")
    return report


def _private_bundle(fd, filename, raw=None):
    if raw is not None:
        temp = ".score-return-" + secrets.token_hex(16)
        temp_fd = os.open(temp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(temp_fd, "wb") as file:
                file.write(raw)
                file.flush()
                os.fsync(file.fileno())
            try:
                os.link(temp, filename, src_dir_fd=fd, dst_dir_fd=fd)
            except FileExistsError:
                pass
        finally:
            os.unlink(temp, dir_fd=fd)
        os.fsync(fd)
    retained = _read(fd, filename, 4 * 1024**2)
    if raw is not None:
        require(retained == raw, "Existing private score archive differs")
    return retained


def _scores(episode, handle, plan, expected_plan_sha256, cohorts, reports, report_sha256s, *, commit):
    group = _round(episode, handle, plan, expected_plan_sha256, cohorts)
    lab = episode.lab
    grant = _id("blind-scores", group["protocol"]["grant_id"])
    admission = group["head"]
    try:
        receipt = lab.receipt(grant)
    except NotFound:
        if not commit:
            raise
        receipt = None
    supplied = reports is not None or report_sha256s is not None
    require(not commit or supplied, "Committing requires both original scorer returns")
    request_hashes = {case: _sha(group["requests"][case]) for case in CASES}
    if supplied:
        require(isinstance(reports, dict) and isinstance(report_sha256s, dict) and
                set(reports) == set(report_sha256s) == set(CASES), "Both exact scorer returns and pins are required")
        for case in CASES:
            _parse_report(reports[case], report_sha256s[case], request_hashes[case])

    def seal_for(pins):
        return digest(["catechism-joint-blind-scores/1", expected_plan_sha256, request_hashes, pins,
                       [group["bindings"][case]["nonce"] for case in CASES]])

    if receipt is None:
        seal = seal_for(report_sha256s)
    else:
        published = json.loads(episode.read_evidence(handle, grant, grant_version=1))
        require(isinstance(published, dict) and set(published) == {"schema", "admission_head", "seal"} and
                published["schema"] == "catechism-blind-scores-seal/1", "Unexpected retained score commitment")
        admission, seal = published["admission_head"], published["seal"]
        require_digest(admission)
        require_digest(seal)
        if supplied and seal_for(report_sha256s) != seal:
            raise Conflict("Different original reports were already committed")

    fd = os.open(cohorts["primary"]["directory"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and stat.S_IMODE(info.st_mode) & 0o077 == 0
                and (info.st_dev, info.st_ino) == group["bindings"]["primary"]["directory_identity"],
                "Primary curator directory changed")
        # Keep the two exact originals together. An uncommitted file after a conflict has no scientific effect.
        bundle = canonical_json({c: reports[c].decode("utf-8") for c in CASES}) if receipt is None else None
        retained = _private_bundle(fd, "blind-scores-" + seal + ".json", bundle)
    finally:
        os.close(fd)
    originals = json.loads(retained)
    require(isinstance(originals, dict) and set(originals) == set(CASES) and
            all(isinstance(v, str) for v in originals.values()) and canonical_json(originals) == retained,
            "Invalid private score archive")
    archived = {c: originals[c].encode("utf-8") for c in CASES}
    pins = {c: _sha(archived[c]) for c in CASES}
    require(seal_for(pins) == seal, "Private reports differ from the committed originals")
    judgments = {c: _parse_report(archived[c], pins[c], request_hashes[c]) for c in CASES}
    raw = canonical_json({"schema":"catechism-blind-scores-seal/1", "admission_head":admission, "seal":seal})
    artifact = _sha(raw)
    command = {"schema_version":2, "type":"science.grant", "command_id":grant, "expected_head":admission,
               "preconditions":{"scientific_grant:"+grant:0}, "payload":{"grant_id":grant,
               "investigation_id":handle["investigation_id"], "artifact_sha256":artifact, "active":True}}
    current_head = group["head"]
    if receipt is None:
        lab.retain_artifact(raw, expected_sha256=artifact)
        receipt = lab.execute_scientific_grant(command)
        current_head = receipt["head"]
    require(receipt["request_hash"] == _sha(canonical_bytes(command)) and
            all(receipt["sequence"] > bound["handoff_sequence"] for bound in group["bindings"].values()) and
            episode.read_evidence(handle, grant, grant_version=1, expected_sha256=artifact) == raw,
            "Native receipt differs from the joint score commitment")
    if lab.info()["head"] != current_head:
        raise Conflict("Authority changed during score verification; look up the retained receipt")
    result = dict(grant_id=grant, artifact_sha256=artifact, receipt=receipt, report_sha256s=pins,
                  request_sha256s=request_hashes, plan_sha256=expected_plan_sha256)
    return result, judgments, group, archived


def commit_scores(episode, handle, *, plan, expected_plan_sha256, cohorts, reports, report_sha256s):
    result, _, _, _ = _scores(episode, handle, plan, expected_plan_sha256, cohorts, reports, report_sha256s, commit=True)
    return result


def lookup_scores(episode, handle, *, plan, expected_plan_sha256, cohorts, reports=None, report_sha256s=None):
    result, _, _, _ = _scores(episode, handle, plan, expected_plan_sha256, cohorts, reports, report_sha256s, commit=False)
    return result


def read_original_report(episode, handle, *, plan, expected_plan_sha256, cohorts, case):
    """Return the complete original document from the verified joint archive under current curator access."""
    require(case in CASES, "Unknown scoring case")
    _, _, _, archived = _scores(episode, handle, plan, expected_plan_sha256, cohorts, None, None, commit=False)
    return archived[case]


def read_retrieval_comparison(episode, handle, *, plan, expected_plan_sha256, cohorts, case):
    """Reopen both original parent outputs for a curator after the joint blind judgments are verified."""
    require(case in CASES, "Unknown scoring case")
    scores, _, group, _ = _scores(episode, handle, plan, expected_plan_sha256, cohorts, None, None, commit=False)
    bound = group["bindings"][case]
    origin = bound["conditions"]["first_episode"]
    # Native-chat cohorts already verified the origin's scoped bytes in _round.
    # Older cohorts recorded its digest without a pinned grant version.
    if "retrieval_grant_version" not in bound["conditions"]:
        episode.read_evidence(handle, origin["grant_id"], expected_sha256=origin["artifact_sha256"])
    arms = {}
    directory = os.open(cohorts[case]["directory"], os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(directory)
        require((info.st_dev, info.st_ino) == bound["directory_identity"] and info.st_uid == os.geteuid()
                and stat.S_IMODE(info.st_mode) & 0o077 == 0, "Curator cohort directory changed")
        for role in ("parent", "parent_with_retrieval"):
            original = bound["parent_outputs"][role]
            raw = _read(directory, role + ".txt", 8 * 1024**2)
            require(_sha(raw) == original["decoded_text_sha256"], "Parent output differs from its verified receipt")
            arms[role] = {**original, "text": raw.decode("utf-8")}
    finally:
        os.close(directory)
    if episode.lab.info()["head"] != group["head"]:
        raise Conflict("Authority changed while reading the retrieval comparison")
    return {"schema": "catechism-retrieval-comparison/1", "case": case, "arms": arms,
            "cohort_manifest_sha256": bound["manifest_sha256"], "case_sources": bound["case"],
            "retrieval_origin": origin,
            "plan_sha256": expected_plan_sha256, "score_grant_id": scores["grant_id"],
            "score_receipt": scores["receipt"], "score_report_sha256": scores["report_sha256s"][case]}


def read_comparison(episode, handle, *, plan, expected_plan_sha256, cohorts, reports=None, report_sha256s=None):
    result, judgments, group, _ = _scores(episode, handle, plan, expected_plan_sha256, cohorts, reports,
                                          report_sha256s, commit=False)
    cases = {}
    for case, report in judgments.items():
        by_model = {role:{"slot":slot, "judgment":report["judgments"][slot]}
                    for slot, role in group["bindings"][case]["slots"].items()}
        cases[case] = {**by_model, "scorer_ref":report["scorer_ref"], "report_sha256":result["report_sha256s"][case]}
    return {**result, "schema":"catechism-scored-comparison/1", "cases":cases,
            "procedure_sha256":group["plan"]["procedure_sha256"]}
