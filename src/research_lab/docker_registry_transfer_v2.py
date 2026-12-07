"""One qualified index-to-platform-child push; reuse the frozen process runner.

This is one CLI push invocation, not a one-wire registry contract. The explicit
profile, mapping and exclusive daemon ownership remain trusted operator facts.
"""
from __future__ import annotations

import base64
import os
from pathlib import Path
import tempfile
import time

from . import docker_registry_transfer as base
from .contracts import canonical_json, require

INSPECTION_CONTRACT = "docker29-source-index-destination-child-v2"


def process_args(source_image_id, manifest_digest):
    base.image_digest(source_image_id); base.image_digest(manifest_digest)
    target = base.destination(manifest_digest)
    inspect = ["image", "inspect", "--platform", base.PLATFORM, "--format", "{{json .}}"]
    return [("version", ["version", "--format", "{{json .}}"]),
            ("source_inspect", inspect + [source_image_id]),
            ("tag", ["image", "tag", source_image_id, target]),
            ("destination_inspect", inspect + [target]),
            ("push", ["image", "push", "--platform", base.PLATFORM, target])]


def verify_output(stage, blob, profile, source_image_id, manifest_digest):
    if stage == "version":
        value = base._json(blob)
        require(value["Client"]["Version"] == profile["client_version"]
                and value["Server"]["Version"] == profile["engine_version"]
                and value["Client"]["ApiVersion"] == value["Server"]["ApiVersion"] == profile["api_version"]
                and value["Server"]["Os"] == "linux" and value["Server"]["Arch"] == profile["daemon_architecture"],
                "Exact qualified Docker version required")
    elif stage in {"source_inspect", "destination_inspect"}:
        value = base._json(blob)
        expected = source_image_id if stage == "source_inspect" else manifest_digest
        require(type(value) is dict and value.get("Id") == expected and value.get("Os") == "linux"
                and value.get("Architecture") == "amd64", "Exact stage-specific Docker image required")
    else:
        require(stage in {"tag", "push"}, "Closed Docker process profile required")


def projection(source_image_id, manifest_digest):
    return dict(source_image_id=source_image_id, expected_manifest_digest=manifest_digest,
        destination=base.destination(manifest_digest), platform=base.PLATFORM, push_invocations=1,
        inspection_contract=INSPECTION_CONTRACT, readback_required=True, publication_accepted=False,
        image_qualified=False, daemon_activity_stopped=False)


class DockerRegistryTransferV2(base.DockerRegistryTransfer):
    """Fresh exact capability; inherited constructor does not start a process."""

    def run(self, source_image_id, manifest_digest, password, *, workspace_parent, timeout_seconds,
            max_output_bytes=base.MAX_OUTPUT, before_process):
        commands = process_args(source_image_id, manifest_digest)
        require(source_image_id != manifest_digest, "Qualified distinct source index and child required")
        require(type(password) is bytes and 16 <= len(password) <= 16384 and all(33 <= b <= 126 for b in password),
                "Private explicit registry password required")
        require(type(timeout_seconds) is int and 1 <= timeout_seconds <= base.MAX_SECONDS
                and type(max_output_bytes) is int and 1024 <= max_output_bytes <= base.MAX_OUTPUT,
                "Finite Docker transfer bounds required")
        require(callable(before_process) and os.getpid() == self._pid, "Owned Docker gate required")
        with self._lock:
            require(not self._used, "Docker transfer already consumed")
            self._used = True
        error, result_projection, config = None, None, None
        try:
            profile, backend = self.profile, self._process
            base._binary(profile); before_process()
            parent = Path(workspace_parent)
            require(parent.is_absolute() and parent.is_dir() and not parent.is_symlink(), "Explicit private workspace parent required")
            self._workspace = tempfile.mkdtemp(prefix="docker-transfer-", dir=parent)
            config = Path(self._workspace) / "config.json"
            fd = os.open(config, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(canonical_json({"auths": {base.REGISTRY: {"auth": base64.b64encode(b"AWS:" + password).decode()}}}))
                stream.flush(); os.fsync(stream.fileno())
            prefix = [profile["docker_path"], "--config", self._workspace, "--host", profile["daemon_endpoint"]]
            env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "DOCKER_API_VERSION": profile["api_version"]}
            deadline, used_bytes = time.monotonic() + timeout_seconds, 0
            for stage, args in commands:
                require(self._process is backend and self.profile == profile, "Docker transport changed")
                before_process(); base._binary(profile)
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
                    result = getattr(exc, "docker_process_receipt", None)
                    call_error = exc
                finally:
                    try:
                        if type(result) is base.ProcessResult:
                            require(type(result.stdout) is bytes and type(result.stderr) is bytes
                                    and len(result.stdout) + len(result.stderr) <= max_output_bytes - used_bytes,
                                    "Bounded private Docker output required")
                            used_bytes += len(result.stdout) + len(result.stderr)
                            self._receipts[index] = base.ProcessReceipt(stage, self._receipts[index].request, result)
                    except BaseException as exc:
                        call_error = base._primary(call_error, exc)
                if call_error is not None:
                    raise call_error
                require(type(result) is base.ProcessResult and type(result.returncode) is int and result.returncode == 0
                        and result.failure is None and time.monotonic() <= deadline, "Docker process incomplete or uncertain")
                require(self._process is backend and self.profile == profile, "Docker transport changed during process")
                before_process()
                verify_output(stage, result.stdout, profile, source_image_id, manifest_digest)
            result_projection = projection(source_image_id, manifest_digest)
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
                error = base._primary(error, exc)
        if isinstance(error, base.PROCESS_CONTROL):
            raise error
        if error is not None:
            raise base.TransferError() from None
        return result_projection
