"""Pure, fixed-family worker-image consistency contract; not qualification.

The coordinator must authenticate the expected descriptor pin and its provenance
outside this module. No referenced artifact is read, no SDK/module is imported,
and no permission, publication, settlement or dispatch follows from parsing.
Captured entrypoint bytes must come from the caller's trusted stable-FD source
reader. The loaded Python process and its module registry are trusted, not a
sandbox against a hostile coordinator. Never alias/replace modules to pass this
contract. This version admits only the original sixteen-source worker family.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import json
import re
import sys
from types import CodeType, FunctionType, ModuleType

from .contracts import ContractError, canonical_json

SCHEMA = "worker-image-release/v1"
FAMILY = "modal-tiny-worker-16/v1"
MODULE = "research_lab.modal_tiny_worker"
FUNCTION = "modal_worker"
ENTRYPOINT_PATH = "research_lab/modal_tiny_worker.py"
MAX_DESCRIPTOR_BYTES = 32768
MAX_ENTRYPOINT_BYTES = 1024 * 1024
REFUSAL = "Worker image release contract refused"
WORKER_PATHS = tuple("research_lab/" + p for p in (
    "__init__.py", "contracts.py", "modal_tiny_worker.py", "remote_admission.py",
    "remote_admission_http.py", "remote_completion_client.py", "remote_completion_http.py",
    "remote_completion_http_v2.py", "remote_tiny_client.py", "remote_tls_transport.py",
    "remote_worker_contracts.py", "remote_worker_http.py", "backends/__init__.py",
    "backends/tiny_data.py", "backends/tiny_revision.py", "backends/tiny_worker.py"))
NUMERICAL_PATHS = tuple("research_lab/" + p for p in (
    "__init__.py", "contracts.py", "remote_worker_contracts.py", "remote_tiny_client.py",
    "backends/__init__.py", "backends/tiny_data.py", "backends/tiny_revision.py", "backends/tiny_worker.py"))
PROVENANCE_FIELDS = (
    "build_manifest_sha256", "registry_publication_sha256", "import_original_manifest_sha256",
    "import_recovery_manifest_sha256", "import_observation_manifest_sha256",
    "witness_deployment_manifest_sha256", "witness_send_manifest_sha256",
    "witness_read_manifest_sha256", "witness_report_sha256", "qualification_evidence_sha256")
OPTIONAL_PROVENANCE = frozenset({"import_recovery_manifest_sha256", "import_observation_manifest_sha256"})
# These are independent: original or recovered imports may complete immediately
# or need a later observation. Their original custody joins remain external.


@dataclass(frozen=True, slots=True)
class ImageReleaseExpectation:
    """Pins supplied by a separately authenticated coordinator qualification.

    Constructing this object does not authenticate any of its fields.
    """
    descriptor_sha256: str
    oci_image: str
    modal_image_id: str
    account_scope_sha256: str


@dataclass(frozen=True, slots=True)
class WorkerImageRelease:
    """Immutable consistency projection, never a capability or attestation."""
    descriptor_sha256: str
    oci_image: str
    modal_image_id: str
    account_scope_sha256: str
    worker_sources: tuple[tuple[str, str], ...]
    numerical_sources: tuple[tuple[str, str], ...]
    entrypoint_sha256: str
    runtime_versions: tuple[tuple[str, str], ...]
    runtime_sha256: str
    provenance: tuple[tuple[str, str | None], ...]

    def worker_source_map(self):
        return dict(self.worker_sources)

    def numerical_source_map(self):
        return dict(self.numerical_sources)


def _need(value):
    if not value:
        raise ContractError(REFUSAL)


def _sha(value):
    _need(type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None)


def _fields(value, fields):
    _need(type(value) is dict and set(value) == set(fields))


def _sources(value, paths):
    _fields(value, paths)
    for sha in value.values():
        _sha(sha)
    return tuple(sorted(value.items()))


def _pairs(items):
    result = {}
    for key, value in items:
        _need(key not in result)
        result[key] = value
    return result


def _constant(_):
    raise ContractError(REFUSAL)


def _validated(raw, expected):
    _need(type(expected) is ImageReleaseExpectation)
    _sha(expected.descriptor_sha256)
    _sha(expected.account_scope_sha256)
    _need(type(expected.oci_image) is str and 1 <= len(expected.oci_image) <= 512
          and re.fullmatch(r"[a-z0-9][a-z0-9./:_-]*@sha256:[0-9a-f]{64}", expected.oci_image) is not None)
    _need(type(expected.modal_image_id) is str
          and re.fullmatch(r"im-[A-Za-z0-9_-]{1,120}", expected.modal_image_id) is not None)
    _need(type(raw) is bytes and 0 < len(raw) <= MAX_DESCRIPTOR_BYTES
          and hashlib.sha256(raw).hexdigest() == expected.descriptor_sha256)
    body = json.loads(raw, object_pairs_hook=_pairs, parse_constant=_constant)
    _fields(body, {"schema", "family", "oci_image", "modal_image_id", "account_scope_sha256",
                   "worker_sources", "numerical_sources", "entrypoint", "runtime_versions",
                   "runtime_sha256", "provenance"})
    _need(canonical_json(body) == raw and body["schema"] == SCHEMA and body["family"] == FAMILY)
    for key in ("oci_image", "modal_image_id", "account_scope_sha256"):
        _need(type(body[key]) is str and body[key] == getattr(expected, key))
    worker = _sources(body["worker_sources"], WORKER_PATHS)
    numerical = _sources(body["numerical_sources"], NUMERICAL_PATHS)
    _need(all(body["worker_sources"][path] == sha for path, sha in numerical))
    entrypoint = body["entrypoint"]
    _fields(entrypoint, {"module", "qualname", "source_path", "source_sha256"})
    _need(entrypoint == dict(module=MODULE, qualname=FUNCTION, source_path=ENTRYPOINT_PATH,
                            source_sha256=body["worker_sources"][ENTRYPOINT_PATH]))
    versions = body["runtime_versions"]
    _fields(versions, {"python", "modal", "torch", "numpy"})
    _need(type(versions["python"]) is str and re.fullmatch(r"3\.12\.[0-9]{1,3}", versions["python"]) is not None
          and versions["modal"] == "1.4.2" and versions["torch"] == "2.10.0+cpu"
          and versions["numpy"] == "1.26.4")
    _sha(body["runtime_sha256"])
    provenance = body["provenance"]
    _fields(provenance, PROVENANCE_FIELDS)
    for key, value in provenance.items():
        if value is None and key in OPTIONAL_PROVENANCE:
            continue
        _sha(value)
    return WorkerImageRelease(expected.descriptor_sha256, expected.oci_image, expected.modal_image_id,
        expected.account_scope_sha256, worker, numerical, entrypoint["source_sha256"],
        tuple(sorted(versions.items())), body["runtime_sha256"], tuple(sorted(provenance.items())))


def validate_worker_image_release(raw: bytes, *, expected: ImageReleaseExpectation) -> WorkerImageRelease:
    """Validate pinned canonical bytes; do not read/authenticate their references."""
    try:
        return _validated(raw, expected)
    except Exception:
        raise ContractError(REFUSAL) from None


def _entrypoint(function, source, release):
    _need(type(function) is FunctionType and type(source) is bytes and 0 < len(source) <= MAX_ENTRYPOINT_BYTES
          and hashlib.sha256(source).hexdigest() == release.entrypoint_sha256)
    _need(function.__module__ == MODULE and function.__name__ == function.__qualname__ == FUNCTION
          and function.__defaults__ is None and function.__kwdefaults__ is None and function.__closure__ is None)
    module = sys.modules.get(MODULE)  # Observe the genuine module; never import, alias or modify it.
    _need(type(module) is ModuleType and vars(module).get(FUNCTION) is function
          and function.__globals__ is vars(module) and vars(module).get("__package__") == "research_lab")
    spec = vars(module).get("__spec__")
    _need(spec is not None and spec.name == MODULE)
    filename = vars(module).get("__file__")
    _need(type(filename) is str and filename.startswith("/") and filename == function.__code__.co_filename)
    code = compile(source, filename, "exec", dont_inherit=True, optimize=0)
    definitions = [c for c in code.co_consts if type(c) is CodeType and c.co_name == FUNCTION]
    _need(len(definitions) == 1 and definitions[0] == function.__code__)
    _need(function.__code__.co_argcount == 1 and function.__code__.co_posonlyargcount == 0
          and function.__code__.co_kwonlyargcount == 0 and function.__code__.co_varnames[0] == "payload"
          and function.__annotations__ == {"payload": "bytes", "return": "bytes"})


def require_worker_image_compatibility(raw: bytes, *, expected: ImageReleaseExpectation,
        scientific_sources: dict, scientific_runtime_sha256: str,
        entrypoint: FunctionType, entrypoint_source: bytes) -> WorkerImageRelease:
    """Revalidate the pin, exact proposed scientific8 and actual local callable.

    No claim about current provider availability or current on-disk source is
    made. Caller captures the real module bytes safely and rechecks its trusted
    coordinator/qualification sources at each effect boundary. Compilation here
    does not execute the supplied source. Arbitrary functions/callbacks are not
    admitted, and remote code still must enforce its own16/8/token/request joins.
    """
    try:
        release = _validated(raw, expected)
        _need(_sources(scientific_sources, NUMERICAL_PATHS) == release.numerical_sources)
        _sha(scientific_runtime_sha256)
        _need(scientific_runtime_sha256 == release.runtime_sha256)
        _entrypoint(entrypoint, entrypoint_source, release)
        return release
    except Exception:
        raise ContractError(REFUSAL) from None
