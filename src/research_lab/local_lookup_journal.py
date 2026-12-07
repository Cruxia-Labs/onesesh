"""Supervised local operations with Rust queue receipts and a private crash outbox.

Only local trusted code supplies the zero-argument operation. A consumed item
without a complete original stays outstanding. Reading never executes work.
"""
import fcntl
import hashlib
import json
import os
import re
import stat
import tempfile
from contextlib import contextmanager
from pathlib import Path
from uuid import uuid4

from .catechism_codex import _id, _name
from .rust_client_v1 import ARTIFACT_LIMIT, Conflict, NotFound, ProtocolError, ServiceError, canonical_bytes, request_hash


_OPERATION = "local_generated_calibration_v1"
_HEADER_LIMIT = 8192
_VERSIONS = {"queued": 1, "prepared": 2, "consumed": 3, "returned": 4, "held": 4, "rejected": 4}


def _digest(value):
    if type(value) is not str or not re.fullmatch(r"[0-9a-f]{64}", value):
        raise ValueError("Expected a SHA-256 digest")
    return value


def _source(value):
    if type(value) is not dict or set(value) != {"grant_id", "grant_version", "sha256"}:
        raise ValueError("Expected a versioned source grant and digest")
    _name(value["grant_id"])
    _digest(value["sha256"])
    if type(value["grant_version"]) is not int or value["grant_version"] < 1:
        raise ValueError("Invalid source grant version")
    return dict(value)


def item_id(handle, plan_sha, phase):
    return _id("lookup", handle["generation"], handle["session_id"], handle["investigation_id"],
               _digest(plan_sha), _name(phase))


def _dependencies(handle, plan_sha, phase, after):
    if type(after) not in (tuple, list) or len(after) > 32:
        raise ValueError("Expected at most 32 predecessor phases")
    items = [item_id(handle, plan_sha, previous) for previous in after]
    if phase in after or len(set(items)) != len(items):
        raise ValueError("Duplicate or self-referential predecessor")
    return items


def _scope(episode, handle):
    episode._check_handle(handle)
    episode._check_generation()
    inv = episode.lab.entity("investigation:" + handle["investigation_id"])
    if (inv["data"]["investigation_id"] != handle["investigation_id"] or
            inv["data"]["session_id"] != handle["session_id"]):
        raise Conflict("Investigation belongs to another session")
    return inv


def _grant(episode, handle, source):
    source = _source(source)
    row = episode.lab.entity("scientific_grant:" + source["grant_id"])
    data = row["data"]
    if (row["version"] != source["grant_version"] or data["active"] is not True or
            data["grant_id"] != source["grant_id"] or data["artifact_sha256"] != source["sha256"] or
            data["investigation_id"] != handle["investigation_id"]):
        raise Conflict("Source grant is stale, inactive or outside the investigation")
    return row


def _command(identity, kind, payload, checks):
    return {"schema_version": 2, "command_id": identity, "type": "queue." + kind,
            "payload": payload, "preconditions": checks}


def _return_command(item, source, result):
    return _command(_id("return", item), "return", {"item_id": item, "status": "returned", "result": result},
                    {"queue:" + item: 3, "scientific_grant:" + source["grant_id"]: source["grant_version"]})


def _verify_claim(lab, item, inv, source, result):
    if type(result) is not dict or set(result) != {"sha256", "size_bytes", "consume_id", "investigation_version"}:
        raise ProtocolError("Incomplete local result reference")
    _digest(result["sha256"])
    if (type(result["size_bytes"]) is not int or not 0 <= result["size_bytes"] <= ARTIFACT_LIMIT or
            type(result["investigation_version"]) is not int or result["investigation_version"] < 1 or
            not re.fullmatch(r"lookup-consume-[0-9a-f]{32}", str(result["consume_id"]))):
        raise ProtocolError("Invalid local claim metadata")
    cmd = _consume_command(result["consume_id"], item, inv, result["investigation_version"], source)
    receipt = lab.receipt(cmd["command_id"], expected_request_hash=request_hash(cmd))
    _check_outcome(receipt, item, "consumed")


def _check_outcome(receipt, item, state):
    if receipt["outcome"] != {"entity_key": "queue:" + item, "version": _VERSIONS[state],
                              "status": state, "external_dispatch_authorized": False}:
        raise ProtocolError("Native queue receipt differs from the expected transition")


def status(episode, handle, plan_sha, phase, *, after=None, source=None):
    """Read queue state under its original identity, including outstanding work."""
    _scope(episode, handle)
    item = item_id(handle, plan_sha, phase)
    try:
        row = episode.lab.entity("queue:" + item)
    except NotFound:
        return None
    data = row["data"]
    args = data["arguments"]
    if (data["item_id"] != item or data["investigation_id"] != handle["investigation_id"] or
            data["operation"] != _OPERATION or row["version"] != _VERSIONS.get(data["status"]) or
            type(args) is not dict or set(args) != {"source", "plan_sha256", "phase", "after_phases"} or
            args["phase"] != phase or args["plan_sha256"] != plan_sha or
            data["after"] != _dependencies(handle, plan_sha, phase, args["after_phases"])):
        raise Conflict("Stored queue identity differs from the requested phase")
    recorded_source = _source(args["source"])
    if source is not None and _source(source) != recorded_source:
        raise Conflict("Existing phase has a different source grant")
    if after is not None and _dependencies(handle, plan_sha, phase, after) != data["after"]:
        raise Conflict("Existing phase has different dependencies")
    if data["status"] == "returned":
        result = data["result"]
        _verify_claim(episode.lab, item, handle["investigation_id"], recorded_source, result)
        cmd = _return_command(item, recorded_source, result)
        receipt = episode.lab.receipt(cmd["command_id"], expected_request_hash=request_hash(cmd))
        _check_outcome(receipt, item, "returned")
    return data


def _arguments(plan_sha, phase, after, source):
    return {"plan_sha256": plan_sha, "phase": phase, "after_phases": list(after), "source": _source(source)}


def _consume_command(claim, item, inv, inv_version, source):
    return _command(claim, "consume", {"item_id": item}, {
        "queue:" + item: 2, "investigation:" + inv: inv_version,
        "scientific_grant:" + source["grant_id"]: source["grant_version"],
    })


def _admission(episode, handle, plan_sha, source):
    investigation = _scope(episode, handle)
    if (investigation["data"]["accepted_plan_sha256"] != plan_sha or
            investigation["data"]["mode"] != "execution"):
        raise Conflict("Local operation requires this accepted plan in execution mode")
    grant = _grant(episode, handle, source)
    return {investigation["key"]: investigation["version"], grant["key"]: grant["version"]}


def _outbox(workdir):
    path = Path(workdir)
    attr = path.lstat()
    if not stat.S_ISDIR(attr.st_mode) or attr.st_uid != os.geteuid() or stat.S_IMODE(attr.st_mode) != 0o700:
        raise ValueError("Expected an existing operator-owned private outbox (mode 0700)")
    return path


def _publish(path, header, body=b""):
    descriptor, temporary = tempfile.mkstemp(dir=path.parent, prefix=".pending-")
    try:
        with os.fdopen(descriptor, "wb") as output:
            output.write(canonical_bytes(header) + b"\n")
            output.write(body)
            output.flush()
            os.fsync(output.fileno())
        os.link(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        os.unlink(temporary)


def _load(path):
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        raise NotFound("Consumed phase has no published complete original; its outcome is unresolved") from None
    with os.fdopen(descriptor, "rb") as original:
        attr = os.fstat(original.fileno())
        if (not stat.S_ISREG(attr.st_mode) or attr.st_uid != os.geteuid() or stat.S_IMODE(attr.st_mode) != 0o600
                or attr.st_size > ARTIFACT_LIMIT + _HEADER_LIMIT):
            raise ProtocolError("Invalid outbox original")
        header = original.readline(_HEADER_LIMIT)
        if not header.endswith(b"\n"):
            raise ProtocolError("Incomplete outbox header")
        value = json.loads(header)
        if header != canonical_bytes(value) + b"\n":
            raise ProtocolError("Outbox header differs from its canonical form")
        return value, original.read(ARTIFACT_LIMIT + 1)


@contextmanager
def _custody_lock(original):
    # The private outbox publishes this inode once and never replaces it. A
    # collector crash releases the kernel lock without deleting a claim file.
    fd = os.open(original, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise Conflict("Another operator is collecting this local original") from None
        yield
    finally:
        os.close(fd)


def run_once(episode, handle, *, plan_sha, phase, after, source, workdir, operation, validate=None, before_new_work=None):
    """Only the fresh caller that receives the winning consume receipt can execute."""
    item = item_id(handle, plan_sha, phase)
    deps = _dependencies(handle, plan_sha, phase, after)
    args = _arguments(plan_sha, phase, after, source)
    directory = _outbox(workdir)
    data = status(episode, handle, plan_sha, phase, after=after, source=source)
    if data and data["status"] == "returned":
        body = read_original(episode, handle, plan_sha=plan_sha, phase=phase, source=source, after=after)
        if validate is not None:
            validate(body)
        return data["result"]
    if data and data["status"] not in ("queued", "prepared"):
        raise Conflict("Phase already consumed; use explicit collection of its original")
    if before_new_work is not None:
        before_new_work()
    lab = episode.lab
    inv = handle["investigation_id"]
    key = "queue:" + item
    if data is None:
        checks = _admission(episode, handle, plan_sha, source)
        try:
            control = lab.entity("lab:control")
            if control["data"]["paused"]:
                raise Conflict("Lab is paused")
            checks["lab:control"] = control["version"]
        except NotFound:
            checks["lab:control"] = 0
        lab.execute(_command(_id("enqueue", item), "enqueue", {"item_id": item, "operation": _OPERATION,
                    "investigation_id": inv, "arguments": args, "after": deps}, {**checks, key: 0}))
    if data is None or data["status"] == "queued":
        checks = _admission(episode, handle, plan_sha, source)
        lab.execute(_command(_id("prepare", item), "prepare", {"item_id": item}, {**checks, key: 1}))
    checks = _admission(episode, handle, plan_sha, source)
    inv_version = checks["investigation:" + inv]
    claim = "lookup-consume-" + uuid4().hex
    cmd = _consume_command(claim, item, inv, inv_version, source)
    _publish(directory / (item + "." + claim), cmd)
    # Every caller uses a fresh ID. A replay of another caller's receipt cannot
    # authorize a second invocation. An ambiguous reply exits before the callback.
    _check_outcome(lab.execute(cmd), item, "consumed")
    body = operation()
    if type(body) is not bytes or len(body) > ARTIFACT_LIMIT:
        raise ValueError("Local operation must produce bounded immutable result bytes")
    result = {"sha256": hashlib.sha256(body).hexdigest(), "size_bytes": len(body),
              "consume_id": claim, "investigation_version": inv_version}
    _publish(directory / (item + ".original"), {"item_id": item, "result": result}, body)
    return collect_once(episode, handle, plan_sha=plan_sha, phase=phase, after=after,
                        source=source, workdir=directory, validate=validate)


def collect_once(episode, handle, *, plan_sha, phase, after, source, workdir, validate=None):
    """Explicitly finish publication of the winner's verified original without execution."""
    data = status(episode, handle, plan_sha, phase, after=after, source=source)
    if data is None or data["status"] not in ("consumed", "returned"):
        raise Conflict("Phase has no consumed invocation to collect")
    _grant(episode, handle, source)
    if data["status"] == "returned":
        body = read_original(episode, handle, plan_sha=plan_sha, phase=phase, source=source, after=after)
        if validate is not None:
            validate(body)
        return data["result"]
    item = data["item_id"]
    directory = _outbox(workdir)
    header, body = _load(directory / (item + ".original"))
    if type(header) is not dict or set(header) != {"item_id", "result"} or header["item_id"] != item:
        raise ProtocolError("Outbox identity differs from queue")
    result = header["result"]
    lab = episode.lab
    _verify_claim(lab, item, handle["investigation_id"], source, result)
    if result["size_bytes"] != len(body) or result["sha256"] != hashlib.sha256(body).hexdigest():
        raise ProtocolError("Original bytes differ from the recorded result")
    if validate is not None:
        validate(body)
    with _custody_lock(directory / (item + ".original")):
        _retain_original(lab, directory, item, header, body)
        cmd = _return_command(item, source, result)
        _check_outcome(lab.execute(cmd), item, "returned")
    return result


def _retain_original(lab, directory, item, header, body):
    # labd currently maps missing objects and storage read errors alike to 500.
    # A failed GET does not establish absence. Native ArtifactStore.put either
    # verifies a duplicate, publishes exact bytes, or fails without replacement.
    # Explicit collection invokes only this custody operation and queue return.
    marker = directory / (item + ".retain")
    digest = header["result"]["sha256"]
    try:
        _publish(marker, header)
    except FileExistsError:
        retained_header, extra = _load(marker)
        if retained_header != header or extra:
            raise ProtocolError("Artifact custody marker differs from the original")
        try:
            existing = lab.read_artifact(digest, expected_size_bytes=len(body))
        except (NotFound, ServiceError):
            pass
        else:
            if existing != body:
                raise ProtocolError("Previously retained bytes differ from the outbox original")
            return
    lab.retain_artifact(body, expected_sha256=digest)


def read_original(episode, handle, *, plan_sha, phase, source, after=None):
    """Read exact returned bytes; a derived artifact never grants access by itself."""
    data = status(episode, handle, plan_sha, phase, after=after, source=source)
    if data is None or data["status"] != "returned":
        raise NotFound("Phase has no returned original")
    if data["arguments"]["source"] != _source(source):
        raise Conflict("Original belongs to a different versioned source")
    _grant(episode, handle, source)
    result = data["result"]
    body = episode.lab.read_artifact(result["sha256"], expected_size_bytes=result["size_bytes"])
    _grant(episode, handle, source)
    return body
