"""One bounded Docker push profile, not one-wire registry request semantics.

The explicit profile and exclusive daemon ownership are trusted operator facts.
No import/constructor invokes Docker; only the Runtime-owned run performs work.
Private process injection is for trusted offline tests, never request payloads.
"""
from __future__ import annotations

import asyncio
import base64
from dataclasses import dataclass, field
import hashlib
import json
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import tempfile
from threading import Lock
import time

from .contracts import ContractError, canonical_json, require, require_digest

ACCOUNT = "005535963664"
REGISTRY = ACCOUNT + ".dkr.ecr.us-east-2.amazonaws.com"
REPOSITORY = REGISTRY + "/research-lab-alpha-worker"
PLATFORM = "linux/amd64"
PROFILE_FIELDS = {"schema_version", "docker_path", "docker_sha256", "daemon_endpoint",
                  "client_version", "engine_version", "api_version", "daemon_architecture"}
PROCESS_CONTROL = (asyncio.CancelledError, KeyboardInterrupt, SystemExit)
MAX_OUTPUT = 2 * 1024 * 1024
MAX_SECONDS = 900


class TransferError(ContractError):
    def __init__(self):
        super().__init__("Docker transfer refused or uncertain; no automatic repeat is authorized")


@dataclass(frozen=True, slots=True)
class ProcessResult:
    returncode: int | None
    stdout: bytes = field(default=b"", repr=False)
    stderr: bytes = field(default=b"", repr=False)
    failure: str | None = None


@dataclass(frozen=True, slots=True)
class ProcessReceipt:
    stage: str
    request: bytes = field(repr=False)
    result: ProcessResult | None = field(default=None, repr=False)


def validate_profile(profile):
    require(type(profile) is dict and set(profile) == PROFILE_FIELDS and type(profile["schema_version"]) is int
            and profile["schema_version"] == 1, "Exact Docker profile required")
    path = profile["docker_path"]
    require(type(path) is str and Path(path).is_absolute() and 0 < len(path) <= 1024
            and not any(c in path for c in "\x00\n\r") and ".." not in Path(path).parts, "Explicit Docker executable required")
    require_digest(profile["docker_sha256"])
    endpoint = profile["daemon_endpoint"]
    require(type(endpoint) is str and endpoint.startswith("unix:///") and len(endpoint) <= 1024
            and not any(c in endpoint for c in "\x00\n\r") and ".." not in Path(endpoint[7:]).parts,
            "Explicit local Unix Docker endpoint required")
    require(profile["client_version"] == profile["engine_version"] == "29.4.1"
            and profile["api_version"] == "1.54" and profile["daemon_architecture"] == "arm64",
            "Selected Docker profile required")


def image_digest(value):
    require(type(value) is str and value.startswith("sha256:"), "Full image digest required")
    require_digest(value[7:])


def destination(manifest_digest):
    image_digest(manifest_digest)
    return REPOSITORY + ":transfer-" + manifest_digest[7:]


def _binary(profile):
    fd = os.open(profile["docker_path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_mode & 0o111 and 0 < before.st_size <= 128 * 1024 * 1024,
                "Bounded executable Docker binary required")
        h, count = hashlib.sha256(), 0
        while block := os.read(fd, 1024 * 1024):
            count += len(block)
            require(count <= 128 * 1024 * 1024, "Docker binary byte bound exceeded")
            h.update(block)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(all(getattr(before, key) == getattr(after, key) for key in fields)
                and h.hexdigest() == profile["docker_sha256"], "Docker executable changed")
    finally:
        os.close(fd)


def _stop(process):
    """Bounded local cleanup only; daemon-side registry activity may continue."""
    if process.poll() is None:
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=2)


def _primary(old, new):
    return new if old is None or (isinstance(new, PROCESS_CONTROL) and not isinstance(old, PROCESS_CONTROL)) else old


def _bounded_process(argv, *, env, cwd, timeout_seconds, max_output_bytes):
    """Real fixed-profile subprocess backend; stdout/stderr never reach logs.

    The caller constructs closed argv. Fake Popen/selectors exercise this backend
    offline; the normal backend does not require a shell or Docker login.
    """
    process, error, failure, code = None, None, None, None
    output = {"stdout": bytearray(), "stderr": bytearray()}
    selector = selectors.DefaultSelector()
    try:
        deadline = time.monotonic() + timeout_seconds
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=env, cwd=cwd, shell=False, close_fds=True, start_new_session=True)
        for name in output:
            stream = getattr(process, name)
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                failure = "timeout"; break
            for key, _ in selector.select(min(remaining, .1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                available = max_output_bytes - sum(map(len, output.values()))
                output[key.data].extend(chunk[:available])
                if len(chunk) > available:
                    failure = "output_limit"; break
            if failure:
                break
        if failure is None:
            try:
                code = process.wait(timeout=max(.001, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                failure = "timeout"
    except BaseException as exc:
        error, failure = exc, "process_error"
    finally:
        if process is not None:
            try:
                _stop(process)
            except BaseException as exc:
                failure = failure or "cleanup_error"
                error = _primary(error, exc)
            for stream in (process.stdout, process.stderr):
                if stream is not None:
                    try:
                        stream.close()
                    except BaseException as exc:
                        failure = failure or "cleanup_error"
                        error = _primary(error, exc)
        try:
            selector.close()
        except BaseException as exc:
            failure = failure or "cleanup_error"
            error = _primary(error, exc)
    result = ProcessResult(code, bytes(output["stdout"]), bytes(output["stderr"]), failure)
    if isinstance(error, PROCESS_CONTROL):
        error.docker_process_receipt = result
        raise error
    return result


def _json(blob):
    def pairs(items):
        value = {}
        for key, item in items:
            require(key not in value, "Duplicate Docker JSON field")
            value[key] = item
        return value
    return json.loads(blob, object_pairs_hook=pairs)


class DockerRegistryTransfer:
    def __init__(self, profile, *, _process_transport=None):
        validate_profile(profile)
        self._profile = canonical_json(profile)
        self._process = _process_transport or _bounded_process
        self._used, self._lock, self._pid = False, Lock(), os.getpid()
        self._receipts, self._cleanup_complete, self._workspace = [], False, None

    @property
    def receipts(self):
        return tuple(self._receipts)

    @property
    def profile(self):
        return json.loads(self._profile)

    def run(self, source_image_id, manifest_digest, password, *, workspace_parent, timeout_seconds,
            max_output_bytes=MAX_OUTPUT, before_process):
        image_digest(source_image_id); image_digest(manifest_digest)
        require(type(password) is bytes and 16 <= len(password) <= 16384 and all(33 <= b <= 126 for b in password),
                "Private explicit registry password required")
        require(type(timeout_seconds) is int and 1 <= timeout_seconds <= MAX_SECONDS
                and type(max_output_bytes) is int and 1024 <= max_output_bytes <= MAX_OUTPUT,
                "Finite Docker transfer bounds required")
        require(callable(before_process) and os.getpid() == self._pid, "Owned Docker gate required")
        with self._lock:
            require(not self._used, "Docker transfer already consumed")
            self._used = True
        error, projection, config = None, None, None
        try:
            profile, backend = self.profile, self._process
            _binary(profile)
            before_process()
            parent = Path(workspace_parent)
            require(parent.is_absolute() and parent.is_dir() and not parent.is_symlink(), "Explicit private workspace parent required")
            self._workspace = tempfile.mkdtemp(prefix="docker-transfer-", dir=parent)
            config = Path(self._workspace) / "config.json"
            fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json({"auths": {REGISTRY: {"auth": base64.b64encode(b"AWS:" + password).decode()}}}))
                stream.flush(); os.fsync(stream.fileno())
            prefix = [profile["docker_path"], "--config", self._workspace, "--host", profile["daemon_endpoint"]]
            env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DOCKER_API_VERSION": profile["api_version"]}
            deadline, used_bytes = time.monotonic() + timeout_seconds, 0
            def call(stage, args):
                nonlocal used_bytes
                require(self._process is backend and self.profile == profile, "Docker transport changed")
                before_process(); _binary(profile)
                remaining = deadline - time.monotonic()
                require(remaining > 0 and used_bytes < max_output_bytes, "Docker transfer bound exhausted")
                argv = prefix + args
                index = len(self._receipts)
                self._receipts.append(ProcessReceipt(stage, canonical_json({"argv": argv})))
                result, call_error = None, None
                try:
                    result = backend(argv, env=env.copy(), cwd=self._workspace,
                                     timeout_seconds=remaining, max_output_bytes=max_output_bytes - used_bytes)
                except BaseException as exc:
                    result = getattr(exc, "docker_process_receipt", None)
                    call_error = exc
                finally:
                    try:
                        if type(result) is ProcessResult:
                            require(type(result.stdout) is bytes and type(result.stderr) is bytes
                                    and len(result.stdout) + len(result.stderr) <= max_output_bytes - used_bytes,
                                    "Bounded private Docker output required")
                            used_bytes += len(result.stdout) + len(result.stderr)
                            self._receipts[index] = ProcessReceipt(stage, self._receipts[index].request, result)
                    except BaseException as exc:
                        call_error = _primary(call_error, exc)
                if call_error is not None:
                    raise call_error
                require(type(result) is ProcessResult and type(result.returncode) is int and result.returncode == 0
                        and result.failure is None and time.monotonic() <= deadline, "Docker process incomplete or uncertain")
                require(self._process is backend and self.profile == profile, "Docker transport changed during process")
                before_process()
                return result.stdout
            version = _json(call("version", ["version", "--format", "{{json .}}"] ))
            require(version["Client"]["Version"] == profile["client_version"] and version["Server"]["Version"] == profile["engine_version"]
                    and version["Client"]["ApiVersion"] == version["Server"]["ApiVersion"] == profile["api_version"]
                    and version["Server"]["Os"] == "linux" and version["Server"]["Arch"] == profile["daemon_architecture"],
                    "Docker daemon/profile changed")
            def inspect(stage, image):
                value = _json(call(stage, ["image", "inspect", "--platform", PLATFORM, "--format", "{{json .}}", image]))
                require(type(value) is dict and value.get("Id") == source_image_id
                        and value.get("Os") == "linux" and value.get("Architecture") == "amd64", "Exact local source image required")
            inspect("source_inspect", source_image_id)
            target = destination(manifest_digest)
            call("tag", ["image", "tag", source_image_id, target])
            inspect("destination_inspect", target)
            call("push", ["image", "push", "--platform", PLATFORM, target])
            projection = dict(source_image_id=source_image_id, expected_manifest_digest=manifest_digest,
                destination=target, platform=PLATFORM, push_invocations=1, readback_required=True,
                publication_accepted=False, image_qualified=False, daemon_activity_stopped=False)
        except BaseException as exc:
            error = exc
        finally:
            try:
                if config is not None:
                    config.unlink(missing_ok=True)
                if self._workspace is not None:
                    Path(self._workspace).rmdir()
                self._cleanup_complete = True
            except BaseException as exc:
                error = _primary(error, exc)
        if isinstance(error, PROCESS_CONTROL):
            raise error
        if error is not None:
            raise TransferError() from None
        return projection
