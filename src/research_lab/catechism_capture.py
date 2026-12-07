"""Owner-supervised Codex intake. The Rust service owns every grant, page and cursor."""

import hashlib

from .catechism_origin import _id, _name
from .rust_client_v1 import Conflict, NotFound, ProtocolError, canonical_bytes, request_hash


_PAGE_FIELDS = {"previous_cursor", "cursor", "phase", "items", "omissions"}


def _scope(episode, handle):
    episode._check_handle(handle)
    episode._check_generation()
    investigation = handle["investigation_id"]
    if episode.lab.entity("investigation:" + investigation)["data"]["session_id"] != episode.session:
        raise Conflict("Investigation belongs to another session")
    return {"session_id": episode.session, "investigation_id": investigation,
            "stream_id": _id("capture-stream", episode.session, investigation)}


def _matches(data, fields):
    return type(data) is dict and all(key in data and data[key] == value for key, value in fields.items())


def _page_at(episode, scope, cursor):
    stream = scope["stream_id"]
    digest = hashlib.sha256(canonical_bytes([stream, _name(cursor)])).hexdigest()
    row = episode.lab.entity("codex_capture_page:" + digest)
    data = row["data"]
    expected = {**scope, "cursor": cursor, "page_command_id": _id("capture-page", stream, cursor)}
    if (row["version"] != 1 or not _matches(data, expected)
            or type(data.get("stream_version")) is not int or data["stream_version"] < 1):
        raise ProtocolError("Stored capture page differs from the requested episode or cursor")
    return row


def read_page(episode, handle, cursor):
    return _page_at(episode, _scope(episode, handle), cursor)


def status(episode, handle):
    scope = _scope(episode, handle)
    stream = scope["stream_id"]
    result = {"stream_id": stream, "outside_selection": "unknown"}
    try:
        row = episode.lab.entity("codex_capture_stream:" + stream)
    except NotFound:
        return {**result, "status": "unstarted", "stream": None, "page": None,
                "observation": "no_visible_stream", "release_support_verified": False}
    if not _matches(row["data"], scope):
        raise ProtocolError("Capture stream belongs to another episode")
    page = _page_at(episode, scope, row["data"]["cursor"])
    if (page["data"]["page_command_id"] != row["data"]["last_page_command_id"]
            or page["data"]["stream_version"] != row["version"]):
        raise ProtocolError("Capture stream and recorded page disagree")
    return {**result, "status": "captured", "stream": row, "page": page}


def capture(episode, handle, page, *, lookup):
    scope = _scope(episode, handle)
    if type(page) is not dict or set(page) != _PAGE_FIELDS:
        raise ValueError("A capture page needs previous_cursor, cursor, phase, items and omissions")
    stream = scope["stream_id"]
    command_id = _id("capture-page", stream, _name(page["cursor"]))
    version = 0
    if page["previous_cursor"] is not None:
        # Pin the original parent, even if another operator has since advanced the stream.
        parent = _page_at(episode, scope, page["previous_cursor"])
        version = parent["data"]["stream_version"]
    command = {"schema_version": 2, "type": "codex.capture_page", "command_id": command_id,
               "preconditions": {"codex_capture_stream:" + stream: version}, "payload": {**scope, **page}}
    expected = request_hash(command)
    try:
        receipt = episode.lab.receipt(command_id, expected_request_hash=expected)
    except NotFound:
        if lookup:
            raise
        receipt = episode.lab.execute(command)
    outcome = receipt["outcome"]
    fields = {**scope, "page_command_id": command_id, "previous_cursor": page["previous_cursor"],
              "cursor": page["cursor"], "phase": page["phase"], "stream_version": version + 1}
    if (not _matches(outcome, fields) or outcome.get("dispatch_authorized") is not False
            or any(type(outcome.get(k)) is not int or outcome[k] < 0
                   for k in ("new_items", "overlapping_items", "omissions"))
            or outcome["new_items"] + outcome["overlapping_items"] != len(page["items"])
            or outcome["omissions"] != len(page["omissions"])):
        raise ProtocolError("Capture receipt does not account for the submitted page")
    return {"stream_id": stream, "page_command_id": command_id, "receipt": receipt}


def selected_item(episode, handle, *, item_id, role, text, lookup=False):
    scope = _scope(episode, handle)
    item_id = _name(item_id)
    if (role not in ("user", "assistant") or type(text) is not str
            or not 1 <= len(text.encode("utf-8")) <= 65536):
        raise ValueError("Select a visible user or assistant item containing 1 to 65536 UTF-8 bytes")
    packet = canonical_bytes({"schema": "catechism-selected-codex-item/1", "generation": episode.generation,
                              "session_id": scope["session_id"], "investigation_id": scope["investigation_id"],
                              "item_id": item_id, "role": role, "text": text})
    digest = hashlib.sha256(packet).hexdigest()
    grant = _id("selected-item", scope["investigation_id"], item_id)
    key = "scientific_grant:" + grant
    payload = {"grant_id": grant, "investigation_id": scope["investigation_id"], "artifact_sha256": digest,
               "active": True, "provider_disclosure": False}
    command = {"schema_version": 2, "type": "science.grant", "command_id": grant, "expected_head": None,
               "preconditions": {key: 0}, "payload": payload}
    prepare_id = _id("prepare-item", scope["investigation_id"], item_id)
    prepare = {"schema_version": 2, "type": "codex.prepare_selected_item", "command_id": prepare_id,
               "preconditions": {"codex_item_preparation:" + grant: 0},
               "payload": {"session_id": scope["session_id"], "investigation_id": scope["investigation_id"],
                           "item_id": item_id, "grant_id": grant, "artifact_sha256": digest, "size_bytes": len(packet)}}
    prepare_hash = request_hash(prepare)
    try:
        preparation = episode.lab.receipt(prepare_id, expected_request_hash=prepare_hash)
    except NotFound:
        if lookup:
            raise
        preparation = episode.lab.execute(prepare)
    confirmed = preparation["outcome"]
    if (not _matches(confirmed, prepare["payload"]) or confirmed.get("source_bytes_verified") is not False
            or confirmed.get("dispatch_authorized") is not False):
        raise ProtocolError("The preparation receipt does not bind the selected item and its pending upload")
    expected = hashlib.sha256(canonical_bytes(command)).hexdigest()
    try:
        receipt = episode.lab.receipt(grant, expected_request_hash=expected)
    except NotFound:
        if lookup:
            return {"status": "prepared", "preparation_receipt": preparation, "item": None}
        # Rust has reserved this source ID and barred the digest from unscoped and provider reads.
        episode.lab.retain_artifact(packet, expected_sha256=digest)
        receipt = episode.lab.execute_scientific_grant(command)
    row = episode.lab.entity(key)
    if (row["version"] != 1 or not _matches(row["data"], {"grant_id": grant,
            "investigation_id": scope["investigation_id"], "artifact_sha256": digest})
            or row["data"].get("active") is not True or row["data"].get("provider_disclosure") is not False
            or row["data"].get("size_bytes") != len(packet)):
        raise Conflict("The original selected item grant has changed")
    return {"status": "granted", "preparation_receipt": preparation,
            "item": {"item_id": item_id, "grant_id": grant, "grant_version": row["version"],
                     "artifact_sha256": digest}, "creation_receipt": receipt}
