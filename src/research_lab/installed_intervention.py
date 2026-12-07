"""Additive installed-package profile for the trusted local intervention bridge.

The caller supplies reviewed installation coordinates, never a draft or policy.
RECORD is consistency evidence, not a signature or an installation trust anchor.
This remains local_development: no sandbox, remote, training or spend authority
is added. Constructors are inert; no numerical imports or child probes occur.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import importlib.metadata
import importlib.util
from pathlib import Path
import sys
import sysconfig

from .contracts import require, require_digest
from .intervention_director import InterventionDirector, _public
from .intervention_execution import InterventionExecutor
from .local_execution import LocalExecutor, _read_file

PROFILE = "installed_local_development_v1"
DISTRIBUTION = "unified-research-lab"


@dataclass(frozen=True)
class InstalledLocalProfile:
    """Trusted absolute, canonical paths and independently reviewed identities.

    interpreter is the resolved sys.executable target; package_root is the
    installed research_lab directory. Supplying these does not approve work.
    """
    package_root: Path
    interpreter: Path
    interpreter_sha256: str
    distribution_version: str

    def __post_init__(self):
        for path in (self.package_root, self.interpreter):
            require(isinstance(path, Path) and path.is_absolute() and ".." not in path.parts,
                    "Installed profile requires absolute canonical paths")
        require_digest(self.interpreter_sha256)
        require(type(self.distribution_version) is str and 0 < len(self.distribution_version) <= 100,
                "Installed distribution version is required")


def _profile(value):
    require(type(value) is InstalledLocalProfile, "Explicit trusted installed local profile required")
    return value


def _fingerprints():
    # The base static method deliberately names its base director. Add the full
    # execution closure here rather than assuming subclass polymorphism there.
    pins = InterventionExecutor.source_fingerprints()
    pins["installed_intervention.py"] = hashlib.sha256(_read_file(Path(__file__).resolve())).hexdigest()
    return dict(sorted(pins.items()))


def _verify_installation(profile):
    """Read-only provenance/consistency check, not code execution attestation."""
    _profile(profile)
    package, interpreter = profile.package_root, profile.interpreter
    require(package == package.resolve() and interpreter == interpreter.resolve(),
            "Installed profile paths must be canonical")
    require(package == Path(__file__).resolve().parent and package.name == "research_lab",
            "Loaded installed bridge package differs from trusted profile")
    sites = {Path(sysconfig.get_path(kind)).resolve() for kind in ("purelib", "platlib")}
    require(package.parent in sites, "Installed profile must use interpreter site-packages, not a source tree")
    require(interpreter == Path(sys.executable).resolve()
            and hashlib.sha256(_read_file(interpreter)).hexdigest() == profile.interpreter_sha256,
            "Installed interpreter identity changed")
    distribution = importlib.metadata.distribution(DISTRIBUTION)
    require(distribution.version == profile.distribution_version,
            "Installed distribution version changed")
    files = distribution.files
    require(files is not None and 1 <= len(files) <= 1024, "Bounded installed distribution RECORD required")
    records = {str(item): item for item in files}
    require(len(records) == len(files), "Duplicate installed RECORD paths")
    for name, sha in _fingerprints().items():
        relative = "research_lab/" + name
        record = records.get(relative)
        path = package / name
        require(record is not None and Path(distribution.locate_file(record)) == path,
                "Installed source is absent from this distribution RECORD")
        blob = _read_file(path)
        expected = base64.urlsafe_b64encode(hashlib.sha256(blob).digest()).rstrip(b"=").decode("ascii")
        require(record.hash is not None and record.hash.mode == "sha256" and record.hash.value == expected
                and type(record.size) is int and record.size == len(blob)
                and hashlib.sha256(blob).hexdigest() == sha,
                "Installed RECORD/source bytes disagree")
        module_name = "research_lab" + ("." + name[:-3].replace("/", ".") if name != "__init__.py" else "")
        if module_name.endswith(".__init__"):
            module_name = module_name[:-9]
        spec = importlib.util.find_spec(module_name)
        require(spec is not None and spec.origin is not None and Path(spec.origin) == path,
                "Installed module import origin differs from reviewed package")
        loaded = sys.modules.get(module_name)
        require(loaded is None or getattr(loaded, "__file__", None) == str(path),
                "Loaded module origin differs from installed source")


class _InstalledLocalExecutor(LocalExecutor):
    def __init__(self, runtime, *, profile):
        super().__init__(runtime, development=False)
        self._profile = _profile(profile)
        self._ready_environment = None

    def _preflight(self, workspace):
        _verify_installation(self._profile)
        require(self._package == self._profile.package_root and self.development is False,
                "Installed executor package/profile mismatch")
        environment = super()._environment(workspace)
        require("PYTHONPATH" not in environment, "Installed workers cannot use development PYTHONPATH")
        self._ready_environment = (workspace, dict(environment))

    def _environment(self, workspace):
        # No deterministic installation/environment setup remains after claim.
        require(self._ready_environment is not None and self._ready_environment[0] == workspace,
                "Installed worker environment was not preflighted")
        return dict(self._ready_environment[1])

    def prepare(self, *args, **kwargs):
        self._preflight(self.runtime.root.resolve() / "local-workers" / "preparation")
        return super().prepare(*args, **kwargs)

    def run(self, execution_id, **kwargs):
        _, attempt, _, _, _, workspace, _ = self._state(execution_id=execution_id)
        if attempt["status"] == "queued":
            self._preflight(workspace)
        return super().run(execution_id, **kwargs)

    # collect is intentionally inherited without installation/launch preflight:
    # provenance loss must not hide a previously performed effect or resend it.


class InstalledInterventionDirector(InterventionDirector):
    profile_name = PROFILE

    def __init__(self, runtime, *, profile):
        self.profile = _profile(profile)
        super().__init__(runtime, _executor_factory=lambda rt: _InstalledLocalExecutor(rt, profile=self.profile))

    @staticmethod
    def source_fingerprints():
        return _fingerprints()

    def _inspect_checkpoint(self, context):
        _verify_installation(self.profile)
        return super()._inspect_checkpoint(context)

    @_public
    def compile_draft(self, session_id, batch_version, call_id, *, receipt_sha256, policy_id, mode, arm,
                      expected_version, expected_head, command_id):
        # The base's command replay precedes _snapshot/_policy. Revalidate even
        # an inert replay so old compiled authority is not silently adopted.
        with self.runtime._read() as connection:
            self._policy(connection, policy_id)
        return super().compile_draft(session_id, batch_version, call_id,
            receipt_sha256=receipt_sha256, policy_id=policy_id, mode=mode, arm=arm,
            expected_version=expected_version, expected_head=expected_head, command_id=command_id)

    def _load_compilation(self, connection, compilation_id):
        pointer, envelope = super()._load_compilation(connection, compilation_id)
        self._policy(connection, envelope["command"]["policy_id"])
        return pointer, envelope


class InstalledInterventionExecutor(InterventionExecutor):
    profile_name = PROFILE

    def __init__(self, runtime, *, profile):
        self.profile = _profile(profile)
        super().__init__(runtime, _executor_factory=lambda rt: _InstalledLocalExecutor(rt, profile=self.profile))
        self.director = InstalledInterventionDirector(runtime, profile=self.profile)

    @staticmethod
    def source_fingerprints():
        return _fingerprints()
