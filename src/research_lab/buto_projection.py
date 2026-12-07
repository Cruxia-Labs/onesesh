"""Explicit, bounded Buto projections; the coordinator remains the only authority.

Construction and reads do not load Buto, run native verification, recover storage,
or produce artifacts. Preparation is an explicit command and runs outside a
SQLite transaction. Publication is immutable; activation is a coordinator CAS.
No scientific dependency is inferred to be a logical support edge.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import importlib
import importlib.metadata
import importlib.util
import json
import math
import os
from pathlib import Path
import platform
import re
import stat
import sys
import threading
from types import ModuleType

from .contracts import Conflict, ContractError, canonical_json, digest, require_digest


SCHEMA = "research-lab-buto-projection/v1"
IDENTITY_SCHEMA = "research-lab-buto-runtime/v1"
CONTEXT_SCHEMA = "research-lab-buto-context/v1"
SOURCE_SCHEMA = "research-lab-buto-sources/v1"
META_PREFIX = "buto_projection/v1/"
MAX_BUNDLE_BYTES = 1024 * 1024
MAX_SOURCE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_SOURCE_BYTES = 32 * 1024 * 1024
MAX_BRANCH_RECORDS = 4096
MAX_COMPONENT_BYTES = 32 * 1024 * 1024
KERNEL_FILES = ("__init__.py", "continuity.py", "rack/__init__.py",
                "rack/revision_cost.py", "rack/_references/c2_teacher.py.txt",
                "research_semantics.py")
REQUIRED_API = ("rederive", "from_records_json", "verify_chain_and_continuity",
                "reconstruct", "records_to_json", "state_to_json", "state_hash",
                "belief_root", "relation_root", "coherence_report", "concept_terms",
                "get_concept_id", "get_concept_definition", "diff_by_term")
_CLAIM = re.compile(r"[a-z0-9][a-z0-9._-]*(?:/[a-z0-9][a-z0-9._-]*)*\Z")
_BUNDLE_FIELDS = {"schema", "operation", "context", "identity", "policy",
                  "previous_bundle_sha256", "projection", "receipt"}
_KERNEL_LOAD_LOCK = threading.RLock()


class ProjectionUnavailable(ContractError):
    """The exact requested semantic/native implementation is unavailable."""


class ProjectionUnsupported(ContractError):
    """The declared semantics are outside the pinned bounded kernel."""


def _clone(value):
    try:
        return json.loads(canonical_json(value))
    except (TypeError, ValueError, RecursionError) as exc:
        raise ContractError("Projection inputs must be finite JSON") from exc


def _read_file(path: Path, limit: int) -> bytes:
    if path.is_symlink() or any(p.is_symlink() for p in path.parents):
        raise ContractError("Projection input symlinks are unsupported")
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                raise ContractError("Projection input is nonregular or exceeds its bound")
            data = stream.read(limit + 1)
    except OSError as exc:
        raise ContractError("Projection input is unavailable") from exc
    if len(data) > limit:
        raise ContractError("Projection input exceeds its bound")
    return data


def _blob(runtime, sha256, limit):
    require_digest(sha256)
    raw = _read_file(runtime.artifacts.path_for(sha256), limit)
    if hashlib.sha256(raw).hexdigest() != sha256:
        raise ContractError("Projection artifact integrity verification failed")
    return raw


def _decode(raw):
    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ContractError("Duplicate projection JSON key")
            value[key] = item
        return value
    try:
        value = json.loads(raw, object_pairs_hook=pairs,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise ContractError("Invalid projection JSON") from exc
    if canonical_json(value) != raw:
        raise ContractError("Projection artifact is not canonical JSON")
    return value


def _policy(value):
    value = _clone(value)
    if (type(value) is not dict or set(value) != {"coherence_threshold", "require_optimal"}
            or type(value["coherence_threshold"]) not in (float, int)
            or not math.isfinite(value["coherence_threshold"])
            or not 0 <= value["coherence_threshold"] <= 1
            or type(value["require_optimal"]) is not bool):
        raise ContractError("An explicit fixed semantic policy is required")
    value["coherence_threshold"] = float(value["coherence_threshold"])
    return value


def _components():
    """Explicit discovery: source reads/native import, no projection or I/O effects.

    Native imports may be process-cached. On-disk hashes do not establish that a
    replaced extension has been reloaded; qualification requires a fresh process
    and an installation frozen throughout that process's lifetime.
    """
    try:
        package = importlib.util.find_spec("buto")
        roots = list(package.submodule_search_locations or ()) if package else []
        if len(roots) != 1:
            raise ProjectionUnavailable("Install one complete Buto package; no checkout fallback")
        root = Path(roots[0]).absolute()
        files = {name: _read_file(root / name, MAX_COMPONENT_BYTES) for name in KERNEL_FILES}
        native = importlib.import_module("sagrada")
        extension = importlib.import_module("sagrada.sagrada")
        native_class = native.PyKnowledgeState
        if (native_class is not getattr(extension, "PyKnowledgeState", None)
                or not all(callable(getattr(native_class, name, None)) for name in REQUIRED_API)):
            raise ProjectionUnavailable("Native Sagrada does not expose the required semantic API")
        extension_path = Path(extension.__file__).absolute()
        if not any(str(extension_path).endswith(suffix)
                   for suffix in importlib.machinery.EXTENSION_SUFFIXES):
            raise ProjectionUnavailable("Native Sagrada must be a compiled extension; no fallback")
        wrapper_path = Path(native.__file__).absolute()
        identity = {
            "schema": IDENTITY_SCHEMA,
            "adapter_sha256": hashlib.sha256(_read_file(Path(__file__).absolute(), MAX_COMPONENT_BYTES)).hexdigest(),
            "python": {"implementation": platform.python_implementation(),
                       "version": platform.python_version(), "cache_tag": sys.implementation.cache_tag,
                       "system": platform.system(), "machine": platform.machine()},
            "kernel_files": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
            "native": {"distribution": "sagrada-engine", "version": importlib.metadata.version("sagrada-engine"),
                       "extension_sha256": hashlib.sha256(_read_file(extension_path, MAX_COMPONENT_BYTES)).hexdigest(),
                       "wrapper_sha256": hashlib.sha256(_read_file(wrapper_path, MAX_COMPONENT_BYTES)).hexdigest(),
                       "required_api": list(REQUIRED_API)},
        }
        return identity, root, files
    except ProjectionUnavailable:
        raise
    except (ImportError, AttributeError, importlib.metadata.PackageNotFoundError, ContractError) as exc:
        raise ProjectionUnavailable("Pinned Buto/native components unavailable; no fallback") from exc


def inspect_identity() -> dict:
    """Explicitly measure a candidate identity; this is not automatic approval/qualification.

    Source files, the bundled grader reference and the on-disk native extension
    are hashed. Native qualification requires a fresh process and frozen install;
    this does not detect replacement of an already loaded native library. A Linux
    wheel needs its own recorded identity and qualification. No source-to-binary
    equivalence or hostile-host attestation is claimed.
    """
    return _components()[0]


def _kernel(expected):
    # Concurrent preparations may share a release identity but must not remove
    # one another's temporary import namespace during relative source imports.
    with _KERNEL_LOAD_LOCK:
        return _load_kernel(expected)


def _load_kernel(expected):
    identity, root, files = _components()
    if identity != expected:
        raise ProjectionUnavailable("Buto/native/adapter identity differs from the pinned release")
    # Compile the exact just-hashed source bytes instead of trusting stale .pyc or
    # already-imported Python functions. This does not fork semantic algorithms.
    prefix = "_research_lab_buto_" + digest(identity)
    names = (prefix, prefix + ".rack", prefix + ".continuity",
             prefix + ".rack.revision_cost", prefix + ".research_semantics")
    sources = ("__init__.py", "rack/__init__.py", "continuity.py",
               "rack/revision_cost.py", "research_semantics.py")
    modules = []
    try:
        for name, source in zip(names, sources):
            module = ModuleType(name)
            module.__file__ = str(root / source)
            module.__package__ = name if source.endswith("__init__.py") else name.rpartition(".")[0]
            if source.endswith("__init__.py"):
                module.__path__ = [str((root / source).parent)]
            sys.modules[name] = module
            modules.append(module)
            exec(compile(files[source], module.__file__, "exec"), module.__dict__)
        native = modules[-1]
        grader = modules[-2]
        if (native.SPEC_SCHEMA != "buto-semantic-specification/v1"
                or native.PROJECTION_SCHEMA != "buto-semantic-projection/v1"
                or native.RECEIPT_SCHEMA != "buto-semantic-repair-receipt/v1"
                or grader.TEACHER_SHA256 != identity["kernel_files"]["rack/_references/c2_teacher.py.txt"]):
            raise ProjectionUnavailable("Unsupported semantic schema or bundled teacher identity")
        return native
    finally:
        # The functions retain their own module dictionaries. No live Buto journal
        # or application namespace is imported or left as an alternate authority.
        for name in names:
            sys.modules.pop(name, None)


class ButoProjection:
    """Trusted coordinator extension, not an investigator executable capability."""

    def __init__(self, runtime, *, expected_identity: dict, policy: dict):
        self.runtime = runtime
        self.identity = _clone(expected_identity)
        if type(self.identity) is not dict or self.identity.get("schema") != IDENTITY_SCHEMA:
            raise ContractError("An explicitly pinned Buto runtime identity is required")
        self.policy = _policy(policy)

    def _context(self, connection, branch_id, claim_records, *, verify_sources):
        if type(claim_records) is not dict or not claim_records or len(claim_records) > 32:
            raise ProjectionUnsupported("Explicit coverage of 1..32 claims is required; no pruning")
        if any(type(k) is not str or not _CLAIM.fullmatch(k) or type(v) is not str
               for k, v in claim_records.items()):
            raise ContractError("Coverage must map portable claim IDs to exact record IDs")
        if len(set(claim_records.values())) != len(claim_records):
            raise ContractError("Each semantic claim must bind a distinct coordinator record")
        branch = self.runtime._row(connection, "branches", branch_id)
        rows = connection.execute("SELECT r.id,r.body,r.needs_reassessment FROM records r JOIN branch_records b ON r.id=b.record_id WHERE b.branch_id=? ORDER BY r.id", (branch_id,)).fetchall()
        if len(rows) > MAX_BRANCH_RECORDS:
            raise ProjectionUnsupported("Branch coverage exceeds the explicit bound; no pruning")
        records = {row["id"]: row for row in rows}
        if not set(claim_records.values()) <= records.keys():
            raise ContractError("Claim record is not exposed on this coordinator branch")
        included, sources, total = [], {}, 0
        for claim_id, record_id in sorted(claim_records.items()):
            row = records[record_id]
            body = json.loads(row["body"])
            bindings = []
            for ref in body["evidence"]:
                sha = ref["sha256"]
                artifact = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
                exposed = connection.execute("SELECT 1 FROM branch_evidence WHERE branch_id=? AND sha256=?", (branch_id, sha)).fetchone()
                if (artifact is None or exposed is None or artifact["visibility"] not in {"evidence", "development"}
                        or artifact["size_bytes"] > MAX_SOURCE_BYTES
                        or any(ref[k] != artifact[k] for k in ("sha256", "size_bytes", "media_type", "visibility"))):
                    raise ContractError("Semantic source is not exact approved visible branch evidence")
                if sha not in sources:
                    total += artifact["size_bytes"]
                    if total > MAX_TOTAL_SOURCE_BYTES:
                        raise ProjectionUnsupported("Semantic source byte bound exceeded; no pruning")
                    if verify_sources and len(_blob(self.runtime, sha, MAX_SOURCE_BYTES)) != artifact["size_bytes"]:
                        raise ContractError("Semantic source size differs from its registered identity")
                    sources[sha] = {"source_id": "artifact/" + sha, "sha256": sha,
                                    "size_bytes": artifact["size_bytes"]}
                bindings.append({"source_id": "artifact/" + sha, "sha256": sha})
            if not bindings:
                raise ProjectionUnsupported("Every declared claim requires explicit visible source evidence")
            included.append({"claim_id": claim_id, "record_id": record_id,
                             "record_sha256": digest(body), "statement": body["statement"],
                             "needs_reassessment": bool(row["needs_reassessment"]),
                             "sources": sorted(bindings, key=lambda item: item["source_id"]),
                             "reassessment_dependencies": body["dependencies"]})
        coverage = {"schema": SOURCE_SCHEMA, "branch_id": branch_id,
                    "records": included, "sources": [sources[k] for k in sorted(sources)]}
        return {"schema": CONTEXT_SCHEMA, "coordinator_head": self.runtime._head(connection),
                "branch_id": branch_id, "question_id": branch["question_id"],
                "source_root": digest(coverage), "coverage": coverage,
                "omitted_record_ids": sorted(records.keys() - set(claim_records.values())),
                "dependency_semantics": "reassessment_only_not_logical_entailment",
                "source_validation": "exact_approved_artifact_bytes_not_claim_entailment"}

    def source_context(self, branch_id, claim_records, *, expected_head):
        """Inert bounded evidence/coverage query; never computes or activates semantics."""
        require_digest(expected_head)
        with self.runtime._read() as connection:
            if self.runtime._head(connection) != expected_head:
                raise Conflict("Expected coordinator head is stale")
            return self._context(connection, branch_id, claim_records, verify_sources=True)

    def _prior(self, branch_id, expected_sha, *, expected_head):
        if expected_sha is not None:
            require_digest(expected_sha)
        with self.runtime._read() as connection:
            if self.runtime._head(connection) != expected_head:
                raise Conflict("Expected coordinator head is stale")
            pointer = self.runtime._meta(connection, META_PREFIX + branch_id)
            actual = pointer["artifact_sha256"] if pointer else None
            if actual != expected_sha:
                raise Conflict("Expected prior Buto projection differs")
        if expected_sha is None:
            return None
        prior = self._read_bundle(expected_sha)
        if prior["identity"] != self.identity or prior["policy"] != self.policy:
            raise Conflict("Prior projection uses another pinned release or fixed policy")
        return prior

    def prepare(self, branch_id, specification, *, claim_records, expected_head,
                previous_bundle_sha256=None):
        """Build an initial/replacement snapshot; replacement is not prefix replay."""
        prior = self._prior(branch_id, previous_bundle_sha256, expected_head=expected_head)
        context = self.source_context(branch_id, claim_records, expected_head=expected_head)
        kernel = _kernel(self.identity)
        try:
            normalized = kernel.normalize(_clone(specification))
            self._check_specification(normalized, context)
            projection = kernel.project(normalized)
            kernel.validate_projection(projection)
        except ValueError as exc:
            raise ProjectionUnsupported(str(exc)) from exc
        bundle = {"schema": SCHEMA, "operation": "replacement" if prior else "initial",
                  "context": context, "identity": self.identity, "policy": self.policy,
                  "previous_bundle_sha256": previous_bundle_sha256,
                  "projection": projection, "receipt": None}
        return self._bounded(bundle)

    def prepare_repair(self, branch_id, drops, *, expected_head, previous_bundle_sha256):
        """Propose an explicit deassertion; no automatic revision/admission occurs."""
        prior = self._prior(branch_id, previous_bundle_sha256, expected_head=expected_head)
        if prior is None:
            raise ContractError("Repair requires an active exact prior projection")
        claim_records = {row["claim_id"]: row["record_id"] for row in prior["context"]["coverage"]["records"]}
        context = self.source_context(branch_id, claim_records, expected_head=expected_head)
        self._check_specification(prior["projection"]["specification"], context)
        kernel = _kernel(self.identity)
        try:
            receipt = kernel.evaluate(prior["projection"], _clone(drops),
                                      expected_root=prior["projection"]["semantic_root"], **self.policy)
            kernel.verify_receipt(prior["projection"], receipt)
        except ValueError as exc:
            raise ProjectionUnsupported(str(exc)) from exc
        return self._bounded({"schema": SCHEMA, "operation": "repair", "context": context,
                              "identity": self.identity, "policy": self.policy,
                              "previous_bundle_sha256": previous_bundle_sha256,
                              "projection": receipt["proposed_projection"], "receipt": receipt})

    @staticmethod
    def _check_specification(specification, context):
        expected = {row["claim_id"]: row for row in context["coverage"]["records"]}
        claims = specification["claims"]
        if (specification["source_root"] != context["source_root"]
                or {claim["id"] for claim in claims} != set(expected)):
            raise ContractError("Semantic specification does not match exact coordinator coverage/source root")
        for claim in claims:
            row = expected[claim["id"]]
            if claim["text"] != row["statement"] or claim["sources"] != row["sources"]:
                raise ContractError("Semantic claim text/sources differ from its bound coordinator record")

    @staticmethod
    def _bounded(bundle):
        value = _clone(bundle)
        if len(canonical_json(value)) > MAX_BUNDLE_BYTES:
            raise ProjectionUnsupported("Projection bundle exceeds its bound; no pruning")
        return value

    def _read_bundle(self, sha256):
        value = _decode(_blob(self.runtime, sha256, MAX_BUNDLE_BYTES))
        if (type(value) is not dict or set(value) != _BUNDLE_FIELDS or value["schema"] != SCHEMA
                or type(value["operation"]) is not str
                or value["operation"] not in {"initial", "replacement", "repair"}
                or type(value["context"]) is not dict
                or set(value["context"]) != {"schema", "coordinator_head", "branch_id", "question_id",
                                               "source_root", "coverage", "omitted_record_ids",
                                               "dependency_semantics", "source_validation"}
                or value["context"]["schema"] != CONTEXT_SCHEMA
                or type(value["context"]["coverage"]) is not dict
                or set(value["context"]["coverage"]) != {"schema", "branch_id", "records", "sources"}
                or value["context"]["coverage"]["schema"] != SOURCE_SCHEMA
                or type(value["context"]["coverage"]["records"]) is not list
                or any(type(row) is not dict or set(row) != {"claim_id", "record_id", "record_sha256",
                                                           "statement", "needs_reassessment", "sources",
                                                           "reassessment_dependencies"}
                       or type(row["claim_id"]) is not str
                       or not 1 <= len(row["claim_id"]) <= 160
                       or not _CLAIM.fullmatch(row["claim_id"])
                       or type(row["record_id"]) is not str or not row["record_id"]
                       for row in value["context"]["coverage"]["records"])
                or type(value["projection"]) is not dict):
            raise ContractError("Unsupported exact projection bundle")
        require_digest(value["context"]["coordinator_head"])
        require_digest(value["context"]["source_root"])
        if type(value["context"]["branch_id"]) is not str:
            raise ContractError("Projection bundle needs an exact coordinator branch")
        if value["previous_bundle_sha256"] is not None:
            require_digest(value["previous_bundle_sha256"])
        return value

    def publish(self, bundle):
        """Publish bytes only. Unregistered/orphan artifacts never imply activation."""
        value = self._bounded(bundle)
        if type(value) is not dict or set(value) != _BUNDLE_FIELDS or value["schema"] != SCHEMA:
            raise ContractError("Unsupported exact projection bundle")
        return self.runtime.artifacts.put(canonical_json(value))

    def activate(self, bundle_sha256, *, expected_head, previous_bundle_sha256=None, command_id=None):
        """Verify privately, then atomically register/reference against head and prior."""
        require_digest(expected_head)
        bundle = self._read_bundle(bundle_sha256)
        if bundle["identity"] != self.identity or bundle["policy"] != self.policy:
            raise ContractError("Projection identity or fixed policy mismatch")
        if (bundle["context"]["coordinator_head"] != expected_head
                or bundle["previous_bundle_sha256"] != previous_bundle_sha256):
            raise Conflict("Projection is bound to another coordinator head or prior")
        branch_id = bundle["context"]["branch_id"]
        payload = {"bundle_sha256": bundle_sha256, "expected_head": expected_head,
                   "previous_bundle_sha256": previous_bundle_sha256, "branch_id": branch_id,
                   "identity_sha256": digest(self.identity), "policy_sha256": digest(self.policy)}
        kind = "buto_projection.activated"
        if command_id:
            with self.runtime._read() as connection:
                old = connection.execute("SELECT request_hash,response FROM commands WHERE id=?", (command_id,)).fetchone()
                if old:
                    if old["request_hash"] != digest({"kind": kind, "payload": payload}):
                        raise Conflict("Command ID was already used for a different request")
                    return json.loads(old["response"])
        prior = self._prior(branch_id, previous_bundle_sha256, expected_head=expected_head)
        claims = {row["claim_id"]: row["record_id"] for row in bundle["context"]["coverage"]["records"]}
        context = self.source_context(branch_id, claims, expected_head=expected_head)
        if context != bundle["context"]:
            raise ContractError("Projection coordinator coverage or source context differs")
        kernel = _kernel(self.identity)
        try:
            projection = kernel.validate_projection(bundle["projection"])
            self._check_specification(projection["specification"], context)
            if bundle["operation"] == "repair":
                if prior is None or bundle["receipt"] is None:
                    raise ContractError("Repair requires exact prior and complete receipt")
                receipt = kernel.verify_receipt(prior["projection"], bundle["receipt"])
                if (receipt["candidate"] != {"drops": receipt["candidate"]["drops"], **self.policy}
                        or receipt["proposed_projection"] != projection):
                    raise ContractError("Repair receipt changed fixed policy or projection")
                if receipt["accepted"] is not True:
                    raise ContractError("Rejected semantic repair cannot become an active projection")
            elif (bundle["receipt"] is not None or projection != kernel.project(projection["specification"])
                  or (bundle["operation"] == "initial") != (prior is None)):
                raise ContractError("Initial/replacement projection is not exact fresh materialization")
        except ValueError as exc:
            raise ProjectionUnsupported(str(exc)) from exc
        # All source/native recomputation above is outside BEGIN IMMEDIATE.
        raw = canonical_json(bundle)
        artifact = {"schema_version": 1, "sha256": bundle_sha256, "size_bytes": len(raw),
                    "media_type": "application/json", "visibility": "evidence"}
        def action(connection):
            pointer = self.runtime._meta(connection, META_PREFIX + branch_id)
            if (pointer["artifact_sha256"] if pointer else None) != previous_bundle_sha256:
                raise Conflict("Expected prior Buto projection differs")
            if self._context(connection, branch_id, claims, verify_sources=False) != context:
                raise Conflict("Coordinator source/coverage metadata changed during verification")
            existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (bundle_sha256,)).fetchone()
            if existing is not None and any(existing[k] != artifact[k] for k in ("size_bytes", "media_type", "visibility")):
                raise ContractError("Projection artifact classification conflicts")
            connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                               (bundle_sha256, len(raw), "application/json", "evidence", "evidence"))
            connection.execute("INSERT OR IGNORE INTO branch_evidence VALUES(?,?)", (branch_id, bundle_sha256))
            reference = {"schema": SCHEMA, "artifact_sha256": bundle_sha256,
                         "semantic_root": projection["semantic_root"], "source_head": expected_head,
                         "identity_sha256": digest(self.identity), "policy_sha256": digest(self.policy)}
            connection.execute("INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                               (META_PREFIX + branch_id, canonical_json(reference).decode()))
            return {"activated": True, "branch_id": branch_id, "artifact": artifact,
                    "semantic_root": projection["semantic_root"],
                    "scope": "declared_semantic_projection_not_scientific_truth_or_capability"}
        return self.runtime._mutate(kind, payload, action, expected_head=expected_head, command_id=command_id)

    def current(self, branch_id):
        """Read retained bytes only; missing means not built, never build-on-read."""
        with self.runtime._read() as connection:
            self.runtime._row(connection, "branches", branch_id)
            pointer = self.runtime._meta(connection, META_PREFIX + branch_id)
            if pointer is None:
                return None
            artifact = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (pointer["artifact_sha256"],)).fetchone()
            if artifact is None or artifact["visibility"] != "evidence":
                raise ContractError("Active projection lacks a registered evidence artifact")
            bundle = self._read_bundle(pointer["artifact_sha256"])
            if (bundle["context"]["branch_id"] != branch_id
                    or bundle["projection"]["semantic_root"] != pointer["semantic_root"]):
                raise ContractError("Active projection reference does not match retained bytes")
            return {"reference": deepcopy(pointer), "bundle": bundle,
                    "verification": "retained_artifact_integrity_only_no_native_recomputation"}
