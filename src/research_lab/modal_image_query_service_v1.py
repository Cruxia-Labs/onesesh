"""Finite owner-only ledger projection for the existing authenticated transport.

No SDK owner, credentials, repair, private receipt bodies or effect commands.
Deployment must bind an explicit allowlist and the private owner transport.
This does not qualify an image or replace the operational command service.
"""
from .contracts import ContractError, require
from .modal_image_status_v1 import ModalImageStatus
from .runtime import Runtime

STATES = frozenset({"queued", "dispatching", "running", "uncertain", "completed",
                    "failed", "refused", "cancelled_unsent"})


def _identifier(value):
    require(type(value) is str and 1 <= len(value) <= 160
            and all(c.isascii() and (c.isalnum() or c in "_.:-") for c in value),
            "Bounded metadata identifier required")
    return value


def _projection(value, execution_id, kind):
    require(type(value) is dict and value.get("execution_id") == execution_id,
            "Image status identity mismatch")
    require(value.get("read_only") is True and all(value.get(k) is False for k in
            ("dispatch_authorized", "retry_authorized", "image_qualified", "billing_closed")),
            "Non-authoritative image metadata required")
    require(type(value.get("status")) is str and value["status"] in STATES
            and type(value.get("needs_reconciliation")) is bool
            and type(value.get("reservation_nano_usd")) is int
            and 0 <= value["reservation_nano_usd"] <= 10**15, "Invalid retained status metadata")
    if kind == "original_import":
        rows = value.get("observations")
        require(type(rows) is list and all(type(row) is dict for row in rows), "Invalid observations")
        ids = [row.get("observation_id") for row in rows]
    else:
        ids = value.get("observation_ids")
    require(type(ids) is list and len(ids) <= 16, "Bounded observation inventory required")
    ids = [_identifier(item) for item in ids]
    require(len(set(ids)) == len(ids), "Distinct observations required")
    return dict(kind=kind, execution_id=execution_id, attempt_id=_identifier(value.get("attempt_id")),
                original_attempt_id=(_identifier(value.get("original_attempt_id"))
                                     if kind == "recovered_import" else None),
                status=value["status"], reservation_nano_usd=value["reservation_nano_usd"],
                needs_reconciliation=value["needs_reconciliation"], observation_ids=ids,
                read_only=True, dispatch_authorized=False, retry_authorized=False,
                image_qualified=False, billing_closed=False)


class ModalImageQueryService:
    """Configured operator inventory, not arbitrary evidence access for agents."""
    __slots__ = ("_runtime", "_inventory")

    def __setattr__(self, name, value):
        raise AttributeError("Immutable query service")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("Closed query service")

    def __init__(self, runtime, *, inventory):
        require(type(runtime) is Runtime, "Exact coordinator Runtime required")
        require(type(inventory) is tuple and 1 <= len(inventory) <= 32,
                "Explicit bounded image inventory required")
        seen = set()
        for row in inventory:
            require(type(row) is tuple and len(row) == 2, "Exact image inventory entry required")
            execution, kind = row
            _identifier(execution)
            require(type(kind) is str and kind in {"original_import", "recovered_import"}
                    and execution not in seen, "One explicit history kind per execution required")
            seen.add(execution)
        object.__setattr__(self, "_runtime", runtime)
        object.__setattr__(self, "_inventory", inventory)

    def snapshot(self):
        # Each item is an independent read. No global transaction/head is claimed.
        reader = ModalImageStatus(self._runtime)
        try:
            rows = [_projection(reader.read(execution, kind=kind)["status"], execution, kind)
                    for execution, kind in self._inventory]
        except Exception:
            raise ContractError("Retained image metadata unavailable; no recovery initiated") from None
        return dict(schema="modal-image-query/v1", read_only=True, observations=rows,
                    supported_owner_commands=[], private_receipt_payloads_included=False,
                    live_provider_observation=False, common_snapshot_head=None)

    def evidence(self, *args, **kwargs):
        raise ContractError("Image query service exposes no evidence payloads")

    def execute(self, *args, **kwargs):
        raise ContractError("Image query service permits no commands")

    def command_receipt(self, *args, **kwargs):
        raise ContractError("Image query service exposes no command receipts")

    def command_receipt_for(self, *args, **kwargs):
        raise ContractError("Image query service exposes no command receipts")
