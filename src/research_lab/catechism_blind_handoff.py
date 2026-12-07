"""Prepare one privately randomized A/B packet from an already committed unaided pair."""
import json
import os
import secrets
import stat

from .catechism_codex import _id
from .catechism_commitment import _checked_pair, _read, _sha
from .contracts import canonical_json, digest, require, require_digest
from .rust_client_v1 import Conflict, NotFound, canonical_bytes


CUSTODY_FILE = "blind-custody-v1.json"


def _custody(fd, pair_sha, *, create):
    try:
        raw = _read(fd, CUSTODY_FILE, 1024)
    except FileNotFoundError:
        if not create:
            raise
        roles = ("parent", "child") if secrets.randbelow(2) == 0 else ("child", "parent")
        record = dict(schema="catechism-blind-custody/1", pair_sha256=pair_sha, nonce=secrets.token_hex(32),
                      slots=dict(zip(("A", "B"), roles)))
        temporary = ".blind-custody-" + secrets.token_hex(16)
        tmp_fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=fd)
        try:
            with os.fdopen(tmp_fd, "wb") as out:
                out.write(canonical_json(record))
                out.flush()
                os.fsync(out.fileno())
            try:
                os.link(temporary, CUSTODY_FILE, src_dir_fd=fd, dst_dir_fd=fd)
            except FileExistsError:
                pass  # A concurrent preparer published its complete assignment first.
        finally:
            os.unlink(temporary, dir_fd=fd)
        raw = _read(fd, CUSTODY_FILE, 1024)
    record = json.loads(raw)
    require(isinstance(record, dict) and set(record) == {"schema", "pair_sha256", "nonce", "slots"}
            and record["schema"] == "catechism-blind-custody/1" and record["pair_sha256"] == pair_sha
            and record["slots"] in ({"A":"parent","B":"child"}, {"A":"child","B":"parent"})
            and canonical_json(record) == raw, "Private assignment differs from the committed pair")
    require_digest(record["nonce"])
    if create:
        # The previous preparer may have stopped after linking this file and before syncing the directory.
        os.fsync(fd)
    return record


def _handoff(episode, handle, directory, expected_manifest_sha256, expected_head, *, create):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(fd)
        require(info.st_uid == os.geteuid() and not stat.S_IMODE(info.st_mode) & 0o077,
                "Blind handoff requires the curator's private cohort directory")
        proof, texts, access_head, bindings = _checked_pair(episode, handle, fd, expected_manifest_sha256,
                                                           expected_head, create=False)
        lab = episode.lab
        grant = _id("blind-handoff", proof["grant_id"])
        try:
            receipt = lab.receipt(grant)
        except NotFound:
            if not create:
                raise
            receipt = None
        custody = _custody(fd, proof["pair_sha256"], create=create and receipt is None)
    finally:
        os.close(fd)

    packet = canonical_json({"schema":"catechism-blind-proposals/1",
                             "proposals":{slot:texts[role] for slot, role in custody["slots"].items()}})
    packet_sha = _sha(packet)
    seal = digest(["catechism-blind-handoff/1", proof["pair_sha256"], custody, packet_sha])
    # Retaining the command's admission head permits exact receipt lookup after unrelated commits.
    admission_head = access_head
    if receipt is not None:
        prior = episode.read_evidence(handle, grant, grant_version=1)
        published = json.loads(prior)
        require(isinstance(published, dict), "Invalid retained blind handoff")
        admission_head = published.get("admission_head")
        require_digest(admission_head)
    raw = canonical_json({"schema":"catechism-blind-handoff/1", "admission_head":admission_head, "seal":seal})
    artifact = _sha(raw)
    cmd = {"type":"science.grant", "schema_version":2, "command_id":grant, "expected_head":admission_head,
           "preconditions":{"scientific_grant:"+grant:0}, "payload":{"grant_id":grant,
           "investigation_id":handle["investigation_id"], "artifact_sha256":artifact, "active":True}}
    if receipt is None:
        lab.retain_artifact(raw, expected_sha256=artifact)
        receipt = lab.execute_scientific_grant(cmd)
        access_head = receipt["head"]
    require(receipt["request_hash"] == _sha(canonical_bytes(cmd)) and
            receipt["sequence"] > proof["receipt"]["sequence"], "Retained handoff does not match the private assignment")
    require(episode.read_evidence(handle, grant, grant_version=1, expected_sha256=artifact) == raw,
            "Retained blind handoff differs")
    if lab.info()["head"] != access_head:
        raise Conflict("Authority changed while verifying the handoff; look up the committed receipt")
    return ({"grant_id":grant, "receipt":receipt, "artifact_sha256":artifact, "packet_sha256":packet_sha}, packet,
            {**bindings, "slots":custody["slots"], "nonce":custody["nonce"], "pair_sequence":proof["receipt"]["sequence"],
             "directory_identity":(info.st_dev, info.st_ino)})


def prepare_handoff(episode, handle, *, directory, expected_manifest_sha256, expected_head):
    """Record the opaque handoff once. This does not send either proposal."""
    result, _, _ = _handoff(episode, handle, directory, expected_manifest_sha256, expected_head, create=True)
    return result


def lookup_handoff(episode, handle, *, directory, expected_manifest_sha256, expected_head):
    """Recover the original curator receipt after rechecking all current grants."""
    result, _, _ = _handoff(episode, handle, directory, expected_manifest_sha256, expected_head, create=False)
    return result


def read_packet(episode, handle, *, directory, expected_manifest_sha256, expected_head):
    """Return only the two complete, verified texts under neutral labels."""
    _, packet, _ = _handoff(episode, handle, directory, expected_manifest_sha256, expected_head, create=False)
    return packet
