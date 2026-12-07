"""Fresh fixed-worker SDK graph, not deployment or scientific authority.

No arbitrary App/Image/Secret/function objects enter this interface. The caller
must own the external operation before calling, supply a separately qualified
Modal image ID, and retain transport.receipts in a finally path. Public App.deploy
still orchestrates the graph. No graph or mutable SDK object is returned.
Import does not import Modal, discover credentials or read enrollment files.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import os
from pathlib import Path
import re
import stat
import tempfile

from .contracts import ContractError, canonical_json
from .modal_deployment_transport import (
    ENROLLMENT_PATH, MAX_ENROLLMENT_BYTES, TOKEN_KEY, ModalDeploymentTransport,
)
from .modal_rpc import _sdk

MODULE = "research_lab.modal_tiny_worker"
FUNCTION = "modal_worker"
REFUSAL = "Fixed Modal worker deployment refused; retain receipts and reconcile, never resend"


@dataclass(frozen=True, slots=True)
class WorkerDeploymentConfig:
    app_name: str
    environment_name: str
    qualified_modal_image_id: str
    cpu: int
    memory_mib: int
    timeout_seconds: int
    enrollment_path: str | None = field(default=None, repr=False)
    expected_enrollment_sha256: str | None = None
    token: str | None = field(default=None, repr=False)


@dataclass(frozen=True, slots=True)
class WorkerDeploymentResult:
    phase: str
    app_id: str
    function_id: str
    definition_id: str
    modal_image_id: str
    enrollment_sha256: str | None
    receipt_ordinals: tuple[int, ...]
    status: str = "deployment_response_received"
    deployment_qualified: bool = False
    dispatch_authorized: bool = False
    scientific_result_accepted: bool = False


class WorkerDeploymentError(ContractError):
    def __init__(self, reason):
        super().__init__(REFUSAL + ": " + reason)
        self.cleanup_failed = False
        self.private_cleanup_path = None  # never included in exception text


def _need(value, reason):
    if not value:
        raise WorkerDeploymentError(reason)


def _sha(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _id(value, prefix):
    return type(value) is str and re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value) is not None


def _validate_config(config):
    _need(type(config) is WorkerDeploymentConfig, "config_type")
    for value in (config.app_name, config.environment_name):
        _need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,62}", value), "explicit_names")
    _need(_id(config.qualified_modal_image_id, "im"), "image_identifier")
    for value, low, high in ((config.cpu, 1, 2), (config.memory_mib, 128, 32768),
                             (config.timeout_seconds, 1, 3600)):
        _need(type(value) is int and low <= value <= high, "resource_bound")
    phase_b = config.enrollment_path is not None
    if not phase_b:
        _need(config.expected_enrollment_sha256 is None and config.token is None, "partial_enrollment")
    else:
        _need(type(config.enrollment_path) is str and 0 < len(config.enrollment_path) <= 4096
              and Path(config.enrollment_path).is_absolute() and "\0" not in config.enrollment_path,
              "enrollment_path")
        _need(_sha(config.expected_enrollment_sha256) and _sha(config.token), "enrollment_identity")
    return phase_b


def _read_private(path):
    fd = None
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        before = os.fstat(fd)
        _need(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
              and before.st_mode & 0o077 == 0 and before.st_uid == os.getuid()
              and 0 < before.st_size <= MAX_ENROLLMENT_BYTES, "private_enrollment_file")
        with os.fdopen(fd, "rb", closefd=False) as source:
            blob = source.read(MAX_ENROLLMENT_BYTES + 1)
        after = os.fstat(fd)
        fields = ("st_dev", "st_ino", "st_mode", "st_nlink", "st_uid", "st_gid",
                  "st_size", "st_mtime_ns", "st_ctime_ns")
        _need(len(blob) == before.st_size and all(getattr(before, key) == getattr(after, key)
                                                for key in fields), "enrollment_changed")
        return blob
    except OSError:
        raise WorkerDeploymentError("private_enrollment_read") from None
    finally:
        if fd is not None:
            os.close(fd)


def _enrollment(config, worker):
    blob = _read_private(config.enrollment_path)
    _need(hashlib.sha256(blob).hexdigest() == config.expected_enrollment_sha256, "enrollment_digest")
    try:
        value = worker._json(blob, MAX_ENROLLMENT_BYTES)
        worker._fields(value, {"schema_version", "kind", "binding_id", "request_sha256", "release_sha256",
                              "token_sha256", "deployment_identity", "runtime_sha256", "source_sha256",
                              "endpoint", "resources"})
        _need(type(value["schema_version"]) is int and value["schema_version"] == 1
              and value["kind"] == "modal_tiny_enrollment_v1", "enrollment_schema")
        _need(all(_sha(value[key]) for key in ("request_sha256", "release_sha256", "token_sha256",
                                              "runtime_sha256")), "enrollment_hashes")
        _need(value["binding_id"] == "radm_" + value["request_sha256"]
              and hmac.compare_digest(value["token_sha256"], hashlib.sha256(config.token.encode("ascii")).hexdigest()),
              "enrollment_token_binding")
        resources = value["resources"]
        worker._fields(resources, {"cpu", "memory_mib", "timeout_seconds", "max_cost_nano_usd"})
        _need(type(resources["max_cost_nano_usd"]) is int and 0 < resources["max_cost_nano_usd"] <= 10**15,
              "enrollment_cost_bound")
        _need(canonical_json({key: resources[key] for key in ("cpu", "memory_mib", "timeout_seconds")})
              == canonical_json(dict(cpu=config.cpu, memory_mib=config.memory_mib,
                                     timeout_seconds=config.timeout_seconds)), "enrollment_resource_binding")
        deployment = value["deployment_identity"]
        worker._fields(deployment, worker.DEPLOYMENT_FIELDS)
        _need(_id(deployment["deployment_id"], "ap") and _id(deployment["function_id"], "fu")
              and _sha(deployment["account_scope_sha256"])
              and deployment["worker_release_sha256"] == value["release_sha256"], "enrollment_deployment")
        _need(type(deployment["image"]) is str and len(deployment["image"]) <= 512
              and re.fullmatch(r"[A-Za-z0-9./:_-]+@sha256:[0-9a-f]{64}", deployment["image"]), "enrollment_image")
        _need(canonical_json(value["source_sha256"]) == canonical_json(worker.source_fingerprints()),
              "enrollment_worker_sources")
        # Full request/release/TLS qualification belongs to the owned operator
        # and worker. This helper does not infer it from a scalar image ID.
        _need(type(value["endpoint"]) is dict, "enrollment_endpoint")
        return blob, deployment
    except WorkerDeploymentError:
        raise
    except (ValueError, KeyError, TypeError, UnicodeError):
        raise WorkerDeploymentError("enrollment_shape") from None


def _snapshot(blob):
    directory = tempfile.mkdtemp(prefix="research-lab-modal-enrollment-")
    path = os.path.join(directory, "enrollment.json")
    try:
        os.chmod(directory, 0o700)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as target:
            os.fchmod(target.fileno(), 0o600)
            target.write(blob)
            target.flush()
            os.fsync(target.fileno())
        _need(_read_private(path) == blob, "snapshot_verification")
        return directory, path
    except BaseException as error:
        _cleanup_preserving(directory, error)
        raise


def _cleanup(directory):
    path = os.path.join(directory, "enrollment.json")
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    os.rmdir(directory)


def _cleanup_preserving(directory, original):
    try:
        _cleanup(directory)
    except Exception:
        failure = original or WorkerDeploymentError("private_snapshot_cleanup_failed")
        failure.cleanup_failed = True
        failure.private_cleanup_path = directory
        failure.add_note("Private enrollment snapshot cleanup failed; private operator attention required")
        if original is None:
            raise failure from None


def _result(config, app_id, function_id, transport, deployment):
    api = _sdk()
    receipts = transport.receipts
    _need(not transport.unknown and receipts and all(r.state == "response_received" for r in receipts),
          "transport_not_successful")
    def one(name):
        found = [r for r in receipts if r.method == name]
        _need(len(found) == 1, "receipt_cardinality")
        return found[0]
    created = one("FunctionCreate")
    request = api.FunctionCreateRequest.FromString(created.request_bytes)
    response = api.FunctionCreateResponse.FromString(created.response_bytes)
    precreated = one("FunctionPrecreate")
    pre_request = api.FunctionPrecreateRequest.FromString(precreated.request_bytes)
    pre_response = api.FunctionPrecreateResponse.FromString(precreated.response_bytes)
    publish = api.AppPublishRequest.FromString(one("AppPublish").request_bytes)
    lookup = api.AppGetByDeploymentNameResponse.FromString(one("AppGetByDeploymentName").response_bytes)
    if lookup.app_id:
        observed_app = lookup.app_id
    else:
        observed_app = api.AppCreateResponse.FromString(one("AppCreate").response_bytes).app_id
    definition_id = response.handle_metadata.definition_id
    _need(_id(app_id, "ap") and _id(function_id, "fu") and observed_app == app_id
          and request.app_id == pre_request.app_id == publish.app_id == app_id
          and response.function_id == pre_response.function_id == function_id
          and dict(publish.function_ids) == {FUNCTION: function_id}
          and type(definition_id) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", definition_id)
          and dict(publish.definition_ids) == {function_id: definition_id}, "sdk_receipt_identity_mismatch")
    _need(request.function.module_name == MODULE and request.function.function_name == FUNCTION
          and request.function.image_id == config.qualified_modal_image_id, "worker_target_mismatch")
    if deployment is not None:
        _need(app_id == deployment["deployment_id"] and function_id == deployment["function_id"],
              "phase_b_identity_changed")
    return WorkerDeploymentResult("B" if deployment is not None else "A", app_id, function_id,
                                  definition_id, config.qualified_modal_image_id,
                                  config.expected_enrollment_sha256, tuple(r.ordinal for r in receipts))


async def deploy_fresh_worker(config: WorkerDeploymentConfig, *, transport: ModalDeploymentTransport):
    """Construct and deploy one fixed graph; caller owns/persists all effects.

    Retain the entire transport receipt sequence in caller finally, including if
    this helper raises. Public SDK cleanup may mask an earlier unknown. No live
    eligibility, accepted effect or automatic resend follows from this function.
    """
    phase_b = _validate_config(config)
    _need(type(transport) is ModalDeploymentTransport and not transport.receipts and not transport.unknown,
          "fresh_transport_required")
    transport._check_client()
    _sdk()
    from . import modal_tiny_worker as worker
    _need(worker.modal_worker.__module__ == MODULE and worker.modal_worker.__qualname__ == FUNCTION,
          "fixed_worker_target")
    blob, deployment = _enrollment(config, worker) if phase_b else (None, None)
    transport.claim_worker_graph(
        app_name=config.app_name, environment_name=config.environment_name,
        image_id=config.qualified_modal_image_id,
        expected_app_id=deployment["deployment_id"] if deployment is not None else None,
        expected_function_id=deployment["function_id"] if deployment is not None else None,
    )  # synchronous and before graph construction or the first await
    directory, path, original = None, None, None
    try:
        if blob is not None:
            directory, path = _snapshot(blob)
        import modal
        image = modal.Image.from_id(config.qualified_modal_image_id)  # deliberately no client override
        secrets = []
        if path is not None:
            image = image.add_local_file(path, ENROLLMENT_PATH, copy=False)
            secrets = [modal.Secret.from_dict({TOKEN_KEY: config.token})]
        app = modal.App(config.app_name, include_source=False)
        function = app.function(
            image=image, secrets=secrets, cpu=(config.cpu, config.cpu),
            memory=(config.memory_mib, config.memory_mib), timeout=config.timeout_seconds,
            startup_timeout=config.timeout_seconds, gpu=None, min_containers=0,
            buffer_containers=0, max_containers=1, retries=0, serialized=False,
            include_source=False, enable_memory_snapshot=False, single_use_containers=True,
            restrict_modal_access=True, is_generator=False, _experimental_restrict_output=True,
        )(worker.modal_worker)
        await app.deploy.aio(client=transport.client, environment_name=config.environment_name, strategy="rolling")
        return _result(config, app.app_id, function.object_id, transport, deployment)
    except BaseException as error:
        original = error
        raise
    finally:
        if directory is not None:
            _cleanup_preserving(directory, original)
