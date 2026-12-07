"""Read-only curator check of the three prepared Catechism case contexts."""
import argparse
import hashlib
import json
import re
from pathlib import Path

from .rust_client_v1 import RustLabClient, RustLabError, canonical_bytes


ARMS = ("parent", "child", "parent_with_retrieval")


class ExposureMismatch(ValueError):
    """A comparison failed a fixed check; the message contains no case material."""


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _check(condition, reason):
    if not condition:
        raise ExposureMismatch(reason)


def _exposure(lab, locator, question_sha, source_shas):
    context = locator["context_id"]
    # Check the assigned episode before opening the restricted request originals.
    row = lab.entity("research_context:" + context)["data"]
    bindings = row["bindings"]
    _check((bindings["human_session_id"], bindings["investigation_id"]) ==
           (locator["session_id"], locator["investigation_id"]), "Context belongs to a different assigned episode")
    # Session creation is version 1. Each message append increases it by one.
    messages = bindings["messages"]
    _check(bindings["input_cutoff_session_version"] == 2 and len(messages) == 1 and
           messages[0]["insertion_session_version"] == 2, "Session had other messages before the context cutoff")
    _check(lab.entity("session:" + locator["session_id"])["version"] == 2,
           "Session received another message after context preparation")
    episode = lab.entity("investigation:" + locator["investigation_id"])["data"]
    _check(episode["session_id"] == locator["session_id"] and _sha(episode["question"].encode()) == question_sha,
           "Original investigation question differs from the assigned question")
    view = lab.context(context)  # Rust rechecks every bound grant, including revoked or re-granted sources.
    _check(view["context"]["data"] == row, "Context changed during inspection")
    policy = row["policy"]
    _check(not policy["include_scientific_head"] and not policy.get("tool_policy"),
           "Comparison requires the fresh Codex intake context")
    wire = json.loads(view["request_json"])
    ordered = wire["messages"]
    route = policy["route"]
    if route == "anthropic_direct":
        _check(set(wire) == {"model", "max_tokens", "messages", "stream", "system"},
               "Unsupported Anthropic request fields")
        ordered = [{"role": "system", "content": wire["system"]}, *ordered]
    else:
        _check(route == "openrouter_inferencenet" and set(wire) == {"model", "max_tokens", "messages", "stream", "provider"},
               "Unsupported OpenRouter request fields")
    _check([m["role"] for m in ordered] == ["system", "user"] and
           all(set(m) == {"role", "content"} and isinstance(m["content"], str) and m["content"] for m in ordered),
           "Prepared request has unsupported messages or conversation history")
    # Validate the decoded envelope but deliver the original string, including its escaping and IDs.
    content = json.loads(ordered[-1]["content"])
    _check(set(content) == {"owner_messages", "materials"} and len(content["owner_messages"]) == 1,
           "Prepared request has additional inputs")
    message = content["owner_messages"][0]
    _check(message == {"message_id": messages[0]["message_id"], "text": episode["question"]} and
           re.fullmatch(r"cx-question-message-[0-9a-f]{64}", message["message_id"]),
           "Prepared message differs from the assigned original or exposes a descriptive identifier")
    materials = content["materials"]
    _check(len(materials) == len(source_shas), "Prepared request includes a missing or extra source")
    visible_id_formats = []
    for material, expected in zip(materials, source_shas):
        _check(set(material) == {"id", "group", "sha256", "content"} and material["group"] == "evidence" and
               material["sha256"] == expected == _sha(material["content"].encode()),
               "Prepared evidence bytes or order differ from the assignment")
        # Grant IDs appear in the model input. A descriptive alias can reveal the arm even if its bytes match.
        alias = re.fullmatch(r"(grant:(?:cx-git-source-)?)[0-9a-f]{64}", material["id"])
        _check(alias, "Model-visible grant alias is descriptive")
        visible_id_formats.append(alias[1])
    profile = dict(wire, messages=[*wire["messages"][:-1], {"role": "user"}])
    settings = [profile, route, policy["max_source_bytes"], row["compiler_version"]]
    return _sha(canonical_bytes(settings)), visible_id_formats, row["request_sha256"], ordered


def _inspect(lab, assignment, *, expected_head=None):
    _check(assignment["schema"] == "catechism-exposure-assignment/1" and set(assignment["arms"]) == set(ARMS),
           "Expected one assignment for each of the three conditions")
    start = lab.info()
    if expected_head is not None:
        _check(start["head"] == expected_head, "Prepared exposure ledger head differs")
    _check(start["generation"] == assignment["generation"], "Assignment belongs to another authority generation")
    prior = assignment["first_episode"]
    grant = lab.entity("scientific_grant:" + prior["grant_id"])["data"]
    _check(grant["active"] is True and grant["investigation_id"] == prior["investigation_id"] and
           grant["artifact_sha256"] == prior["artifact_sha256"], "First-episode retrieval grant differs or is inactive")
    prior_session = lab.entity("investigation:" + prior["investigation_id"])["data"]["session_id"]
    arms = assignment["arms"]
    _check(len({prior_session, *(arms[arm]["session_id"] for arm in ARMS)}) == 4 and
           len({prior["investigation_id"], *(arms[arm]["investigation_id"] for arm in ARMS)}) == 4 and
           len({arms[arm]["context_id"] for arm in ARMS}) == 3, "Comparison arms need distinct fresh sessions and episodes")
    sources = assignment["case_source_sha256s"]
    _check(isinstance(sources, list) and 0 < len(sources) < 64 and len(set(sources)) == len(sources) and
           prior["artifact_sha256"] not in sources, "Case and retrieval source selections overlap or are incomplete")
    outputs = {}
    inputs = {}
    settings = set()
    formats = set()
    for arm in ARMS:
        selected = sources + ([prior["artifact_sha256"]] if arm == "parent_with_retrieval" else [])
        profile, aliases, outputs[arm], inputs[arm] = _exposure(lab, arms[arm], assignment["question_sha256"], selected)
        settings.add(profile)
        formats.add(tuple(aliases[:len(sources)]))
    _check(len(settings) == len(formats) == 1, "Prepared request settings or visible case identifier formats differ")
    end = lab.info()
    _check((start["generation"], start["head"]) == (end["generation"], end["head"]),
           "Authority changed while reading the three contexts")
    receipt = {"schema": "catechism-prepared-exposure/1", "generation": start["generation"], "head": start["head"],
               "assignment_sha256": _sha(canonical_bytes(assignment)), "request_sha256s": outputs,
               "delivery": "not_attempted"}
    return receipt, inputs


def check_assignment(lab, assignment):
    """Return the operator's digest-only receipt. All service operations are GETs."""
    receipt, _ = _inspect(lab, assignment)
    return receipt


def read_model_inputs(lab, assignment, *, expected_assignment_sha256, expected_head):
    """Return (receipt, {arm: ordered role/content messages}) at the inspected head.

    The arm keys are for the operator. Only each list's two messages are model-visible.
    """
    _check(_sha(canonical_bytes(assignment)) == expected_assignment_sha256, "Assignment digest differs")
    _check(isinstance(expected_head, str) and re.fullmatch(r"[0-9a-f]{64}", expected_head), "Expected ledger head digest")
    return _inspect(lab, assignment, expected_head=expected_head)


def verify_retrieval_origin(lab, assignment, *, expected_head, grant_version=None):
    """Verify the first episode's current permission for the retrieval source, returning its version.

    A replay supplies its previously selected version. The scoped byte read
    checks the source and its registered transitive grant dependencies in Rust.
    Only the version is returned to the supervisor.
    """
    _check(isinstance(expected_head, str) and re.fullmatch(r"[0-9a-f]{64}", expected_head),
           "Expected the authority head for the first-episode retrieval source")
    _check(grant_version is None or type(grant_version) is int and grant_version > 0,
           "Expected a positive first-episode retrieval grant version")
    info = lab.info()
    _check(info["head"] == expected_head and info["generation"] == assignment["generation"],
           "Authority changed before reading the first-episode retrieval source")
    prior = assignment["first_episode"]
    inv = prior["investigation_id"]
    session = lab.entity("investigation:" + inv)["data"]["session_id"]
    row = lab.entity("scientific_grant:" + prior["grant_id"])
    grant = row["data"]
    version = row["version"]
    _check(type(version) is int and version > 0 and (grant_version is None or version == grant_version)
           and grant["active"] is True and grant["investigation_id"] == inv
           and grant["grant_id"] == prior["grant_id"] and grant["artifact_sha256"] == prior["artifact_sha256"]
           and grant.get("provider_disclosure") is not False,
           "First-episode retrieval grant is unavailable, restricted or has changed version")
    lab.read_episode_evidence(session, inv, grant["grant_id"], grant_version=version,
                              generation=info["generation"], expected_sha256=grant["artifact_sha256"],
                              expected_size_bytes=grant["size_bytes"])
    ending = lab.info()
    _check(ending["head"] == expected_head and ending["generation"] == info["generation"],
           "Authority changed while reading the first-episode retrieval source")
    return version


def main():
    from .draining_service import _read_token
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--url", required=True)
    parser.add_argument("--token-file", type=Path, required=True)
    parser.add_argument("--assignment", type=Path, required=True)
    parser.add_argument("--assignment-sha256", required=True, help="SHA-256 of the canonical JSON assignment")
    args = parser.parse_args()
    try:
        assignment = json.loads(args.assignment.read_bytes())
        _check(_sha(canonical_bytes(assignment)) == args.assignment_sha256, "Assignment digest differs")
        result = check_assignment(RustLabClient(args.url, token=_read_token(args.token_file)), assignment)
    except ExposureMismatch as error:
        parser.exit(1, f"{error}.\n")
    except (OSError, ValueError, KeyError, TypeError, RustLabError) as error:
        parser.exit(1, f"Assignment inspection failed ({type(error).__name__}).\n")
    print(json.dumps(result, sort_keys=True))


if __name__ == "__main__":
    main()
