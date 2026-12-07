"""Keep the supervised return in the selected child's local evidence scope."""
from .catechism_adoption import _envelope
from .catechism_commitment import _json, _sha
from .catechism_followthrough import _check_result, _checked_child
from .catechism_origin import _id
from .contracts import canonical_json, require, require_digest
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


def _command(lab, archive, sha):
    child = archive["arm"]
    inv = child["investigation_id"]
    gid = _id("child-followthrough", inv)
    data = lab.entity("research_context:" + child["context_id"])["data"]["bindings"]
    require((data["investigation_id"], data["human_session_id"]) == (inv, child["session_id"]),
            "Original prompt does not belong to the selected child")
    sources = {g["grant_id"]: g["version"] for g in data["grant_bindings"]}
    check = archive["reply"]["result_grant"]
    require(sources.get(check["grant_id"], check["version"]) == check["version"], "The original check grant changed")
    sources[check["grant_id"]] = check["version"]
    versions = {"scientific_grant:" + source: version for source, version in sources.items()}
    command = _envelope(gid, "science.grant", {"scientific_grant:" + gid: 0, **versions},
        dict(grant_id=gid, investigation_id=inv, active=True, artifact_sha256=sha,
             provider_disclosure=False, source_grant_ids=sorted(sources)))
    command["expected_head"] = archive["verified_at_head"]
    return command


def read_retained(lab, *, generation, session_id, investigation_id):
    """Read the accepted reply and its complete result using only the child's coordinates."""
    info = lab.info()
    require(info["generation"] == generation, "Different authority generation")
    grant = _id("child-followthrough", investigation_id)
    row = lab.entity("scientific_grant:" + grant)
    data = row["data"]
    require(data["investigation_id"] == investigation_id and data["grant_id"] == grant and data["active"] is True
            and data.get("provider_disclosure") is False and row["version"] == 1,
            "The original local child reply is unavailable")
    pin = data["artifact_sha256"]
    raw = lab.read_episode_evidence(session_id, investigation_id, grant, grant_version=1, generation=generation,
                                    expected_sha256=pin, expected_size_bytes=data["size_bytes"])
    archive = _json(raw, pin)
    arm = archive["arm"]
    reply = archive["reply"]
    require(archive["schema"] == "catechism-retained-child-return/1" and archive["generation"] == generation
            and (arm["session_id"], arm["investigation_id"]) == (session_id, investigation_id)
            and reply["schema"] == "catechism-child-check-response/1", "The retained child identity differs")
    require_digest(archive["verified_at_head"])
    command = _command(lab, archive, pin)
    receipt = lab.receipt(grant, expected_request_hash=_sha(canonical_bytes(command)))
    require(receipt["outcome"] == {"entity_key":"scientific_grant:" + grant,"version":1},
            "Expected the original local retention receipt")
    identity = {k: reply[k] for k in ("cohort_manifest_sha256", "proposal_sha256", "score_commitment_sha256")}
    result = _check_result(lab, arm, generation, reply["result_grant"], identity)
    if lab.info()["head"] != info["head"]:
        raise Conflict("The lab changed while reopening the child result")
    return {**archive, "result": result, "grant": {"grant_id":grant, "version":1, "sha256":pin}, "receipt": receipt}


def retain(episode, handle, *, response, expected_response_sha256, **selection):
    """Keep one verified return per fresh child arm. Repeated saves recover the original."""
    require(type(response) is bytes, "Select the complete numerical reply for verification")
    verified, arm, head = _checked_child(episode, handle, response=response,
                                         expected_response_sha256=expected_response_sha256, **selection)
    lab = episode.lab
    grant = _id("child-followthrough", arm["investigation_id"])
    try:
        lab.receipt(grant)
    except NotFound:
        archive = dict(schema="catechism-retained-child-return/1", generation=handle["generation"], arm=arm,
                       verified_at_head=head, reply=verified)
        raw = canonical_json(archive)
        sha = _sha(raw)
        command = _command(lab, archive, sha)
        lab.retain_artifact(raw, expected_sha256=sha)
        lab.execute_scientific_grant(command)
    saved = read_retained(lab, generation=handle["generation"], session_id=arm["session_id"],
                          investigation_id=arm["investigation_id"])
    if saved["reply"] != verified or saved["arm"] != arm:
        raise Conflict("This child investigation already retained a different supervised return")
    return {"generation":saved["generation"], **arm, "grant":saved["grant"], "receipt":saved["receipt"]}
