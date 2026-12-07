"""Closed installed-layout binding for the original deployment effect journal.

Explicit caller-pinned inventory; no repository alias, SDK discovery or new
effect semantics. The original methods are reused as function objects, not
patched or subclassed. Package files/ancestors must be trusted and immutable.
"""
from __future__ import annotations

import json
from pathlib import Path

from . import modal_deployment_effects as original
from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .source_phase import NOFOLLOW, source_map

ORIGINAL_SHA256 = "cc16f534abe6655e12bf519d425ae2b2d017f68853f6c82f224eebd086be180f"
KIND = "modal-installed-deployment-sources/v1"


def _names():
    from .modal_tiny_worker import SOURCES
    return tuple(sorted(set(SOURCES) | {"artifacts.py", "runtime.py", "source_phase.py", "modal_rpc.py",
        "modal_wire.py", "modal_deployment_transport.py", "modal_worker_deployment.py", "modal_deployment_effects.py",
        "modal_installed_deployment_effects_v1.py"}))


def _root(value):
    require(type(value) in {str, type(Path())}, "Explicit package source root required")
    root = Path(value)
    require(root.is_absolute() and root == root.resolve() and root.is_dir()
            and root == Path(__file__).resolve().parent, "Declared root must be this loaded package directory")
    return root


def source_inventory(source_root):
    """Candidate inventory only; caller must separately pin/review its digest."""
    root = _root(source_root)
    files = source_map(root, _names(), policy=NOFOLLOW)
    require(files["modal_deployment_effects.py"] == ORIGINAL_SHA256, "Original effect implementation changed")
    return dict(schema_version=1, kind=KIND, files=files)


# Deliberate finite function reuse. This is not an arbitrary callable/plugin
# interface; the complete original module is pinned and checked at every gate.
_REUSED = ("_insert", "_private", "_json_private", "_configuration", "_phase_a", "_prior_receipt_closure",
    "install_release", "_release", "_spec", "prepare", "_bound", "_retain", "dispatch", "status")
_FUNCTIONS = {name: vars(original.ModalDeploymentEffects)[name] for name in _REUSED}


class InstalledModalDeploymentEffects:
    __slots__ = ("runtime", "_source_root", "_inventory_blob", "_inventory_sha256")

    def __init_subclass__(cls, **kwargs): raise TypeError("Installed deployment subclasses are unsupported")
    def __setattr__(self, name, value): raise AttributeError("Installed deployment binding is immutable")

    def __init__(self, runtime, *, source_root, inventory, inventory_sha256):
        require(type(runtime) is Runtime, "Exact same-owner Runtime required")
        require_digest(inventory_sha256)
        root = _root(source_root)
        require(type(inventory) is dict and set(inventory) == {"schema_version", "kind", "files"}
                and type(inventory["schema_version"]) is int and inventory["schema_version"] == 1
                and inventory["kind"] == KIND and type(inventory["files"]) is dict
                and set(inventory["files"]) == set(_names()), "Exact installed deployment inventory required")
        require(digest(inventory) == inventory_sha256, "Explicit inventory pin differs")
        for value in inventory["files"].values(): require_digest(value)
        require(inventory == source_inventory(root), "Installed source bytes differ from pinned inventory")
        for key, value in dict(runtime=runtime, _source_root=root, _inventory_blob=canonical_json(inventory),
                               _inventory_sha256=inventory_sha256).items(): object.__setattr__(self, key, value)
        self._closed()

    @property
    def inventory_sha256(self): return self._inventory_sha256

    def source_fingerprints(self):
        inventory = json.loads(self._inventory_blob)
        require(digest(inventory) == self._inventory_sha256 and inventory == source_inventory(self._source_root),
                "Declared installed source release changed")
        # These are stable logical declaration labels, not filesystem aliases.
        return {"src/research_lab/" + name: sha for name, sha in inventory["files"].items()}

    def _closed(self):
        require(type(self) is InstalledModalDeploymentEffects, "Exact installed deployment adapter required")
        self.source_fingerprints()
        for name, function in _FUNCTIONS.items():
            require(vars(original.ModalDeploymentEffects)[name] is function
                    and vars(InstalledModalDeploymentEffects)[name] is function, "Closed original effect route changed")
        original.ModalDeploymentEffects._closed(self)

    _insert = original.ModalDeploymentEffects.__dict__["_insert"]
    _private = original.ModalDeploymentEffects._private
    _json_private = original.ModalDeploymentEffects._json_private
    _configuration = original.ModalDeploymentEffects._configuration
    _phase_a = original.ModalDeploymentEffects._phase_a
    _prior_receipt_closure = original.ModalDeploymentEffects._prior_receipt_closure
    install_release = original.ModalDeploymentEffects.install_release
    _release = original.ModalDeploymentEffects._release
    _spec = original.ModalDeploymentEffects.__dict__["_spec"]
    prepare = original.ModalDeploymentEffects.prepare
    _bound = original.ModalDeploymentEffects._bound
    _retain = original.ModalDeploymentEffects._retain
    dispatch = original.ModalDeploymentEffects.dispatch
    status = original.ModalDeploymentEffects.status
