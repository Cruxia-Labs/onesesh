"""Prospective cloud400 publisher with anchored local CLI custody.

No import/constructor effects. Frozen cloud399 and Mac transports are unchanged.
The required trusted before_process callback must verify an already-durable
intent/reservation, permission and exclusive daemon custody before returning;
this transport neither creates that authority nor proves it from a callback.
The process seam is only for trusted offline tests, never request input.

Local group cleanup is not daemon/registry cancellation, readback, settlement or
worker qualification. The caller pins this source, its original base dependency
and current Python interpreter. SIGCHLD must be default and no external child
reaper may consume the anchor. The selected trusted CLI must not escape its
session/group. Unknown native spawn/wait/cleanup remains an unsuccessful receipt,
not permission to retry; the caller retains the durable obligation.
"""
from __future__ import annotations

import base64
import hashlib
import json
import math
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
from threading import Lock
import time

from . import docker_registry_transfer as base
from .contracts import canonical_json, require, require_digest

BASE_SOURCE_SHA256 = "8619c816de83d78bac70d1cd1365c7602876d206515aaa1e928db242c3f05e23"
ANCHOR_SOURCE_SHA256 = "9b2fd28315802484a026c949b7577e305288b05ecff5a8f5f45f76a4e01d1667"
# Exact fixed anchor ported from deploy/qualify_image_interpreter_v2.py. No
# runtime deploy-module import or mutable dependency injection is used.
SUPERVISOR = r'''
import os, select, signal, subprocess, sys
control, status = int(sys.argv[1]), int(sys.argv[2])
def stop():
    os.killpg(os.getpgrp(), signal.SIGKILL)
    os._exit(125)
def send(value):
    if os.write(status, value) != len(value): stop()
def check_control(timeout):
    if select.select([control], [], [], timeout)[0]: stop()
signal.signal(signal.SIGINT, signal.SIG_IGN)
signal.signal(signal.SIGTERM, signal.SIG_IGN)
if os.getpid() != os.getpgrp() or os.getsid(0) != os.getpid(): os._exit(125)
try:
    send(b"R\n")
    if os.read(control, 1) != b"G": stop()
    # No new session: the exact client and its nonescaping descendants belong
    # to the anchor's group. Control/status are closed by close_fds in the child.
    child = subprocess.Popen(sys.argv[3:], stdin=subprocess.DEVNULL, close_fds=True)
    os.close(1); os.close(2)
    while True:
        code = child.poll()
        if code is not None: break
        check_control(.05)
    send(("E:" + str(code) + "\n").encode())
except BaseException:
    try: send(b"F\n")
    except BaseException: stop()
finally:
    # Parent death closes the private writer and kills this still-owned group.
    # Ordinary completion also parks; only parent cleanup/EOF ends the anchor.
    while True:
        try: check_control(.1)
        except BaseException: stop()
'''


def _primary(old, new):
    return new if old is None or (not isinstance(new, Exception) and isinstance(old, Exception)) else old


def _cleanup(primary, actions):
    """Attempt every owned cleanup, retaining the first primary/control."""
    error = primary
    for action in actions:
        try: action()
        except BaseException as exc: error = _primary(error, exc)
    return error


def validate_profile(profile):
    require(type(profile) is dict and set(profile) == base.PROFILE_FIELDS
            and type(profile["schema_version"]) is int and profile["schema_version"] == 1,
            "Exact cloud Docker profile required")
    require(profile["docker_path"] == "/usr/bin/docker"
            and profile["daemon_endpoint"] == "unix:///var/run/docker.sock",
            "Selected cloud executable and local endpoint required")
    require_digest(profile["docker_sha256"])
    require(profile["client_version"] == profile["engine_version"] == "29.9.0"
            and profile["api_version"] == "1.56" and profile["daemon_architecture"] == "amd64",
            "Selected cloud Docker release required")


def _binary(profile):
    fd = os.open(profile["docker_path"], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_mode & 0o111
                and 0 < before.st_size <= 128 * 1024 * 1024, "Bounded executable Docker binary required")
        h, count = hashlib.sha256(), 0
        while block := os.read(fd, 1024 * 1024):
            count += len(block)
            require(count <= 128 * 1024 * 1024, "Docker binary byte bound exceeded")
            h.update(block)
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        require(count == before.st_size and all(getattr(before, k) == getattr(os.fstat(fd), k) for k in fields)
                and h.hexdigest() == profile["docker_sha256"], "Docker executable changed")
    except BaseException as exc: primary = exc
    finally: primary = _cleanup(primary, [lambda: os.close(fd)])
    if primary is not None: raise primary


def _bounded_process(argv, *, env, cwd, timeout_seconds, max_output_bytes):
    """Private bounded output; anchor is killed before its first/only wait.

    The CLI may exit while descendants retain or close its output. A separate
    live/unreaped session leader reserves the PGID through cleanup in both cases.
    No poll/liveness probe or numeric signal after reap is used. Successful
    return requires group SIGKILL and anchor reap; exceptional cleanup is not
    a local-closure proof and must never lead to an automatic repeat.
    """
    require(signal.getsignal(signal.SIGCHLD) == signal.SIG_DFL, "Default SIGCHLD custody required")
    require(type(timeout_seconds) in (int, float) and math.isfinite(timeout_seconds)
            and 0 < timeout_seconds <= base.MAX_SECONDS and type(max_output_bytes) is int
            and 0 < max_output_bytes <= base.MAX_OUTPUT, "Finite process bounds required")
    output = {"stdout": bytearray(), "stderr": bytearray()}
    process, selector, error, failure, code = None, None, None, None, None
    fds = []
    try:
        deadline = time.monotonic() + timeout_seconds
        control_r, control_w = os.pipe(); fds.extend((control_r, control_w))
        status_r, status_w = os.pipe(); fds.extend((status_r, status_w))
        process = subprocess.Popen([os.path.realpath(sys.executable), "-I", "-S", "-B", "-c", SUPERVISOR,
            str(control_r), str(status_w), *argv], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, env=env, cwd=cwd, shell=False, close_fds=True,
            start_new_session=True, pass_fds=(control_r, status_w))
        # Remove before close: a close-then-error cannot close a reused number.
        for fd in (control_r, status_w): fds.remove(fd); os.close(fd)
        selector = selectors.DefaultSelector()
        for name in output:
            stream = getattr(process, name)
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ, name)
        os.set_blocking(status_r, False)
        selector.register(status_r, selectors.EVENT_READ, "status")
        open_outputs, status, status_bytes, ready = set(output), bytearray(), 0, False
        while open_outputs or code is None:
            remaining = deadline - time.monotonic()
            if remaining <= 0: failure = "timeout"; break
            for key, _ in selector.select(min(remaining, .1)):
                chunk = os.read(key.fd, 65 if key.data == "status" else 65536)
                if key.data == "status":
                    status_bytes += len(chunk)
                    require(chunk and status_bytes <= 64, "Anchor status lost or exceeded bound")
                    status.extend(chunk)
                    while b"\n" in status:
                        line, _, rest = status.partition(b"\n"); status = bytearray(rest)
                        if line == b"R" and not ready:
                            if time.monotonic() >= deadline:
                                failure = "timeout"
                                raise TimeoutError("Anchor release deadline exhausted")
                            require(os.write(control_w, b"G") == 1, "Anchor release failed")
                            ready = True
                        elif ready and code is None and re.fullmatch(rb"E:(0|-?[1-9][0-9]{0,2})", line):
                            code = int(line[2:]); require(-255 <= code <= 255, "Invalid CLI exit status")
                        else: require(False, "Anchor status refused")
                    continue
                if not chunk:
                    selector.unregister(key.fileobj); open_outputs.remove(key.data); continue
                available = max_output_bytes - sum(map(len, output.values()))
                output[key.data].extend(chunk[:available])
                if len(chunk) > available: failure = "output_limit"; break
            if failure: break
        if failure is None: require(ready and not status, "Incomplete anchor status")
    except BaseException as exc:
        error, failure = exc, failure or "process_error"
    finally:
        def signal_anchor():
            # No earlier wait/poll/reap. The anchor reserves this PID/PGID.
            # One signal only; a failed/uncertain wait never triggers another.
            try: os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError: pass

        def close_control():
            # EOF also asks the still-owned anchor to kill its own group if a
            # signal syscall failed/was interrupted. Never signal its PID twice.
            fds.remove(control_w)
            os.close(control_w)

        def wait_anchor():
            status = process.wait(timeout=5)
            require(type(status) is int and status == -signal.SIGKILL, "Anchor closure unqualified")
        actions = [signal_anchor, close_control, wait_anchor] if process is not None else []
        if selector is not None: actions.append(selector.close)
        if process is not None:
            actions.extend(stream.close for stream in (process.stdout, process.stderr) if stream is not None)
        # close_control owns this FD separately; never queue its number twice.
        actions.extend(lambda fd=fd: os.close(fd) for fd in reversed(fds)
                       if process is None or fd != control_w)
        # Failure must remain visible even when a prior error retains priority.
        def cleanup_action(action):
            nonlocal failure
            try: action()
            except BaseException:
                failure = failure or "cleanup_error"
                raise
        error = _cleanup(error, [lambda action=action: cleanup_action(action) for action in actions])
    result = base.ProcessResult(code, bytes(output["stdout"]), bytes(output["stderr"]), failure)
    if error is not None and not isinstance(error, Exception):
        error.docker_process_receipt = result
        raise error
    return result


def _write_auth(config, password):
    raw = canonical_json({"auths": {base.REGISTRY: {"auth": base64.b64encode(b"AWS:" + password).decode()}}})
    fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    primary = None
    try:
        view = memoryview(raw)
        while view:
            size = os.write(fd, view); require(size > 0, "Private auth write incomplete")
            view = view[size:]
        os.fsync(fd)
    except BaseException as exc: primary = exc
    finally: primary = _cleanup(primary, [lambda: os.close(fd)])
    if primary is not None: raise primary


class CloudDockerRegistryTransferV2:
    """One consumed capability; the caller supplies durable intent, never retry."""
    def __init__(self, profile, *, _process_transport=None):
        validate_profile(profile)
        self._profile = canonical_json(profile)
        self._process = _bounded_process if _process_transport is None else _process_transport
        self._used, self._lock, self._pid = False, Lock(), os.getpid()
        self._receipts, self._cleanup_complete, self._workspace = [], False, None

    @property
    def receipts(self): return tuple(self._receipts)

    @property
    def profile(self): return json.loads(self._profile)

    def run(self, source_image_id, manifest_digest, password, *, workspace_parent,
            timeout_seconds, max_output_bytes=base.MAX_OUTPUT, before_process):
        base.image_digest(source_image_id); base.image_digest(manifest_digest)
        require(source_image_id == manifest_digest, "Exact single-manifest source image required")
        validate_profile(self.profile)
        require(type(password) is bytes and 16 <= len(password) <= 16384 and all(33 <= b <= 126 for b in password),
                "Private explicit registry password required")
        require(type(timeout_seconds) is int and 1 <= timeout_seconds <= base.MAX_SECONDS
                and type(max_output_bytes) is int and 1024 <= max_output_bytes <= base.MAX_OUTPUT,
                "Finite Docker transfer bounds required")
        require(callable(before_process) and os.getpid() == self._pid, "Owned durable-intent gate required")
        with self._lock:
            require(not self._used, "Docker transfer already consumed")
            self._used = True
        error, projection, config = None, None, None
        try:
            profile, backend = self.profile, self._process
            _binary(profile); before_process()
            parent = Path(workspace_parent)
            require(parent.is_absolute() and parent.is_dir() and not parent.is_symlink(), "Explicit private workspace parent required")
            self._workspace = tempfile.mkdtemp(prefix="docker-transfer-cloud400-", dir=parent)
            config = Path(self._workspace) / "config.json"
            _write_auth(config, password)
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
                self._receipts.append(base.ProcessReceipt(stage, canonical_json({"argv": argv})))
                result, call_error = None, None
                try:
                    result = backend(argv, env=env.copy(), cwd=self._workspace,
                                     timeout_seconds=remaining, max_output_bytes=max_output_bytes - used_bytes)
                except BaseException as exc:
                    result, call_error = getattr(exc, "docker_process_receipt", None), exc
                finally:
                    try:
                        if type(result) is base.ProcessResult:
                            require(type(result.stdout) is bytes and type(result.stderr) is bytes
                                    and len(result.stdout) + len(result.stderr) <= max_output_bytes - used_bytes,
                                    "Bounded private Docker output required")
                            used_bytes += len(result.stdout) + len(result.stderr)
                            self._receipts[index] = base.ProcessReceipt(stage, self._receipts[index].request, result)
                    except BaseException as exc: call_error = _primary(call_error, exc)
                if call_error is not None: raise call_error
                require(type(result) is base.ProcessResult and type(result.returncode) is int and result.returncode == 0
                        and result.failure is None and time.monotonic() <= deadline, "Docker process incomplete or uncertain")
                require(self._process is backend and self.profile == profile, "Docker transport changed during process")
                before_process()
                return result.stdout
            version = base._json(call("version", ["version", "--format", "{{json .}}"] ))
            require(version["Client"]["Version"] == profile["client_version"] and version["Server"]["Version"] == profile["engine_version"]
                    and version["Client"]["ApiVersion"] == version["Server"]["ApiVersion"] == profile["api_version"]
                    and version["Server"]["Os"] == "linux" and version["Server"]["Arch"] == profile["daemon_architecture"],
                    "Docker daemon/profile changed")
            def inspect(stage, image):
                value = base._json(call(stage, ["image", "inspect", "--platform", base.PLATFORM, "--format", "{{json .}}", image]))
                require(type(value) is dict and value.get("Id") == source_image_id
                        and value.get("Os") == "linux" and value.get("Architecture") == "amd64", "Exact local source image required")
            inspect("source_inspect", source_image_id)
            target = base.destination(manifest_digest)
            call("tag", ["image", "tag", source_image_id, target])
            inspect("destination_inspect", target)
            call("push", ["image", "push", "--platform", base.PLATFORM, target])
            projection = dict(source_image_id=source_image_id, expected_manifest_digest=manifest_digest,
                destination=target, platform=base.PLATFORM, push_invocations=1, readback_required=True,
                publication_accepted=False, image_qualified=False, daemon_activity_stopped=False,
                inspection_contract="cloud29-single-manifest-v2")
        except BaseException as exc: error = exc
        finally:
            actions = []
            if config is not None: actions.append(lambda: config.unlink(missing_ok=True))
            if self._workspace is not None: actions.append(lambda: Path(self._workspace).rmdir())
            cleanup_errors = []
            def clean(action):
                try: action()
                except BaseException as exc: cleanup_errors.append(exc); raise
            error = _cleanup(error, [lambda action=action: clean(action) for action in actions])
            self._cleanup_complete = not cleanup_errors
        if error is not None and not isinstance(error, Exception): raise error
        if error is not None: raise base.TransferError() from None
        return projection
