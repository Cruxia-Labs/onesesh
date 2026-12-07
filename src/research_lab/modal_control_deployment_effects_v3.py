"""Versioned control capture correction; no SDK owner or completion authority.

A true transport fence need not correspond to a sent request. Keep the exact
prior capture and flag without inventing a refusal receipt. Shared namespaces
cannot revive v1/v2 capability or consumed work under this new source closure.
"""
from pathlib import Path

from . import modal_control_deployment_effects_v2 as prior
from .contracts import require
from .source_phase import source_map

CAPABILITY, INTENT, RECEIPT = prior.CAPABILITY, prior.INTENT, prior.RECEIPT
CAPABILITY_SCHEMA = "modal-control-dispatch-capability/3"
original = prior.original
_OLD = prior.ModalControlDeploymentEffectsV2
_METHODS = {name: vars(_OLD)[name] for name in (
    "__init__", "sources", "_cap", "install_capability", "_bound", "_retain", "dispatch", "status",
)}
_V2_SHA = "faab8a6762590a6fe584fe8a75b2159e7bf0a8c8ea3708926072c265c477cc8a"
_VALIDATE = prior.validate_receipt
_CAPTURE = prior._Capture
_RETAIN = prior._METHODS["_retain"]


class ModalControlDeploymentEffectsV3:
    __slots__ = ("control", "effects", "runtime")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed control dispatch v3")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable control dispatch v3")

    __init__ = _METHODS["__init__"]
    install_capability = _METHODS["install_capability"]
    _bound = _METHODS["_bound"]
    dispatch = _METHODS["dispatch"]
    status = _METHODS["status"]

    def sources(self):
        require(all(vars(_OLD)[name] is function for name, function in _METHODS.items())
                and prior.validate_receipt is _VALIDATE and prior._Capture is _CAPTURE
                and prior._METHODS["_retain"] is _RETAIN,
                "Captured original v2 route changed")
        sources = _METHODS["sources"](self)
        files = source_map(Path(__file__).parent, (
            "modal_control_deployment_effects_v2.py", "modal_control_deployment_effects_v3.py",
        ))
        require(files["modal_control_deployment_effects_v2.py"] == _V2_SHA,
                "Frozen original v2 control effects differ")
        return dict(original=sources, successor=files)

    def _cap(self, connection, release_id, release_sha256):
        capability, release = _METHODS["_cap"](self, connection, release_id, release_sha256)
        require(capability["schema"] == "modal-control-dispatch-capability/1",
                "Original capability shape changed")
        return dict(capability, schema=CAPABILITY_SCHEMA), release

    def _retain(self, intent, transport, result):
        receipts, unknown = transport.receipts, transport.unknown
        require(type(receipts) is tuple and len(receipts) <= original.MAX_CALLS
                and type(unknown) is bool, "Bounded genuine capture metadata required")
        for index, receipt in enumerate(receipts):
            _VALIDATE(receipt, index)
        # A pre-send graph refusal sets the fence without adding a receipt.
        # An interrupted in-flight capture can precede finish() and retain the
        # original false flag; its incomplete manifest and primary error remain.
        require(unknown or not any(r.state == "unknown" and r.reason != "in_flight" for r in receipts),
                "Completed unknown capture requires the transport fence")
        return _RETAIN(self, intent, _CAPTURE(receipts, unknown), result)
