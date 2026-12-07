"""Materialize one explicitly selected historical text from a pinned Git inventory."""
from datetime import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

from .catechism_origin import _id
from .rust_client_v1 import Conflict, NotFound, ProtocolError, _strict_object, canonical_bytes


def git_source_grant(investigation, digest):
    """Original Codex command and ID for one exact Git packet."""
    grant = _id("git-source", investigation, digest)
    return {"schema_version": 2, "command_id": grant, "expected_head": None, "type": "science.grant",
            "preconditions": {"scientific_grant:" + grant: 0},
            "payload": {"grant_id": grant, "investigation_id": investigation, "artifact_sha256": digest,
                        "active": True}}


def _dated_inventory(index, index_sha256):
    if type(index) is not bytes or len(index) > 1024 * 1024 or hashlib.sha256(index).hexdigest() != index_sha256:
        raise ValueError("Selected dated Git source index size or digest differs")
    document = json.loads(index, object_pairs_hook=_strict_object)
    sha = re.compile(r"[0-9a-f]{64}")
    if (not isinstance(document, dict) or document.get("schema") != "catechism-predecision-source-date-verification/1"
            or not isinstance(document.get("inventory_sha256"), str) or not sha.fullmatch(document["inventory_sha256"])):
        raise ValueError("Expected a dated Git source verification index")
    sources = document.get("sources")
    if (not isinstance(sources, list) or not 1 <= len(sources) <= 64 or
            document.get("coverage") != {"inventory_entries": len(sources),
                                         "entries_with_matching_original_bytes_and_ancestry": len(sources)}):
        raise ValueError("Expected 1 to 64 verified Git sources in the selected index")
    paths, packets = set(), set()
    for source in sources:
        if not isinstance(source, dict):
            raise ValueError("Expected dated Git source metadata")
        path = source.get("path")
        if (not isinstance(path, str) or "\x00" in path or any(p in ("", ".", "..") for p in path.split("/"))
                or path in paths):
            raise ValueError("Expected unique relative paths in the selected index")
        paths.add(path)
        for fmt in ("legacy", "dated"):
            digest = source.get(fmt + "_packet_sha256")
            if not isinstance(digest, str) or not sha.fullmatch(digest) or digest in packets:
                raise ValueError("Ambiguous or invalid Git packet identity in the selected index")
            packets.add(digest)
        size = source.get("dated_packet_bytes")
        if type(size) is not int or not 0 < size <= 1024 * 1024:
            raise ValueError("Invalid dated Git packet size")
    return document


def _git_grant_status(lab, investigation, digest, expected_size):
    command = git_source_grant(investigation, digest)
    grant = command["command_id"]
    status = {"packet_sha256": digest, "grant_id": grant, "state": "absent", "grant_version": None,
              "local_only": None}
    # Both the original request and the current row matter. Regranting advances the version.
    try:
        lab.receipt(grant, expected_request_hash=hashlib.sha256(canonical_bytes(command)).hexdigest())
        original_seen = True
    except NotFound:
        original_seen = False
    try:
        row = lab.entity("scientific_grant:" + grant)
    except NotFound:
        if original_seen:
            raise ProtocolError("Original Git source grant receipt exists without its current record") from None
        return status
    data = row["data"]
    if (not original_seen or row["kind"] != "scientific_grant" or data.get("grant_id") != grant
            or data.get("investigation_id") != investigation or data.get("artifact_sha256") != digest
            or type(data.get("active")) is not bool or type(data.get("size_bytes")) is not int
            or not 0 < data["size_bytes"] <= 1024 * 1024
            or (expected_size is not None and data["size_bytes"] != expected_size)
            or (data.get("provider_disclosure") is not None and data["provider_disclosure"] is not False)):
        raise ProtocolError("Git source record differs from the original grant or selected packet")
    return status | {"state": "active" if data["active"] else "revoked", "grant_version": row["version"],
                     "local_only": data.get("provider_disclosure") is False}


def git_source_coverage(episode, investigation_id, index: bytes, index_sha256: str):
    """Compare a pinned source list with this chat's current original Git grant records at one head."""
    document = _dated_inventory(index, index_sha256)
    current = episode.reopen_selected(investigation_id)
    sources = []
    for entry in document["sources"]:
        sources.append({"path": entry["path"],
                        "legacy": _git_grant_status(episode.lab, investigation_id, entry["legacy_packet_sha256"], None),
                        "dated": _git_grant_status(episode.lab, investigation_id, entry["dated_packet_sha256"],
                                                  entry["dated_packet_bytes"])})
    end = episode.lab.info()
    if (end["generation"], end["head"]) != (episode.generation, current["head"]):
        raise Conflict("Authority changed during Git source coverage lookup; repeat the read")
    return {"schema": "catechism-git-source-coverage/1", "generation": episode.generation,
            "session_id": episode.session, "investigation_id": investigation_id, "head": current["head"],
            "index_sha256": index_sha256, "inventory_sha256": document["inventory_sha256"],
            "sources": sources}


def validate_commit_dates(dates):
    """Dates belong to Git revisions. Ancestry and investigator exposure have separate evidence."""
    if not isinstance(dates, dict) or set(dates) != {"source_revision", "availability_cutoff"}:
        raise ValueError("Expected dates for the source and availability cutoff")
    for entry in dates.values():
        if not isinstance(entry, dict) or set(entry) != {"authored_at", "committed_at"}:
            raise ValueError("Expected the author and committer dates of the selected commit")
        for value in entry.values():
            if not isinstance(value, str) or not re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d[+-]\d\d:\d\d", value):
                raise ValueError("Expected a Git timestamp with its recorded UTC offset")
            datetime.fromisoformat(value)


def git_source_packet(repository: Path, inventory: bytes, inventory_sha256: str, path: str, *,
                      include_commit_dates: bool = False) -> bytes:
    if hashlib.sha256(inventory).hexdigest() != inventory_sha256:
        raise ValueError("Source inventory digest differs")
    selection = json.loads(inventory)
    if not isinstance(selection, dict) or not isinstance(selection.get("sources"), list):
        raise ValueError("Expected a Git source inventory with a sources array")
    entries = [entry for entry in selection["sources"] if isinstance(entry, dict) and entry.get("path") == path]
    if len(entries) != 1 or any(part in ("", ".", "..") for part in path.split("/")) or "\x00" in path:
        raise ValueError("Select one relative path from the inventory")
    entry = entries[0]
    commit, cutoff = entry.get("commit"), selection.get("as_of")
    for identity in (commit, cutoff):
        if not isinstance(identity, str) or not re.fullmatch(r"(?:[0-9a-f]{40}|[0-9a-f]{64})", identity):
            raise ValueError("Expected a full Git commit identity")
    size, digest = entry.get("bytes"), entry.get("sha256")
    # The context compiler accepts at most one MiB of selected source material.
    if (type(size) is not int or not 0 <= size <= 1024 * 1024
            or not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest)):
        raise ValueError("Invalid source digest or byte count")
    # Git must use the selected repository, including when an IDE inherited
    # GIT_DIR, replacement refs, or a partial-clone configuration.
    env = {key: value for key, value in os.environ.items() if not key.startswith("GIT_")}
    env.update(GIT_ALLOW_PROTOCOL="", GIT_NO_LAZY_FETCH="1", GIT_NO_REPLACE_OBJECTS="1",
               GIT_GRAFT_FILE=os.devnull)

    def git(*args):
        result = subprocess.run(["git", "-C", str(repository.resolve(strict=True)), *args],
                                stdin=subprocess.DEVNULL, capture_output=True, env=env, timeout=30)
        if result.returncode:
            raise ValueError("Selected Git object or ancestry could not be verified")
        return result.stdout

    if git("cat-file", "-t", commit).strip() != b"commit" or git("cat-file", "-t", cutoff).strip() != b"commit":
        raise ValueError("Source and availability cutoff must be commits")
    git("merge-base", "--is-ancestor", commit, cutoff)
    blob = git("rev-parse", "--verify", f"{commit}:{path}").decode("ascii").strip()
    if git("cat-file", "-t", blob).strip() != b"blob" or int(git("cat-file", "-s", blob)) != size:
        raise ValueError("Git source type or size differs")
    raw = git("cat-file", "blob", blob)
    if len(raw) != size or hashlib.sha256(raw).hexdigest() != digest:
        raise ValueError("Git source bytes differ from the selected inventory")
    document = {
        "schema": "catechism-git-source/1", "inventory_sha256": inventory_sha256,
        "available_by_commit": cutoff, "source_commit": commit, "path": path, "git_blob": blob,
        "source_sha256": digest, "source_bytes": size, "encoding": "utf-8",
        "text": raw.decode("utf-8"),
    }
    if include_commit_dates:
        dates = {}
        for identity in dict.fromkeys((commit, cutoff)):
            fields = git("log", "-1", "--no-decorate", "--no-notes", "--no-show-signature", "--color=never",
                         "--format=format:%H%x00%aI%x00%cI", identity, "--").decode("ascii").split("\0")
            if len(fields) != 3 or fields[0] != identity:
                raise ValueError("Git dates belong to a different commit")
            dates[identity] = {"authored_at": fields[1], "committed_at": fields[2]}
        document["commit_dates"] = {"source_revision": dates[commit], "availability_cutoff": dates[cutoff]}
        validate_commit_dates(document["commit_dates"])
        document["schema"] = "catechism-git-source/2"
    packet = json.dumps(document, sort_keys=True, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(packet) > 1024 * 1024:
        raise ValueError("Complete Git packet exceeds the context source limit")
    return packet
