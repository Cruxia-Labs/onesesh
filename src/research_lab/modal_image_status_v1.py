"""Explicit typed reads of original or recovered image-import history.

No recovery, provider observation, fallback, qualification or financial action.
The caller must choose the recorded family; original validators stay intact.
This is an owner/operator metadata interface, not an investigator evidence grant.
"""
from .contracts import require
from .modal_image_effects import ModalImageEffects
from .modal_image_recovery_effects_v1 import ModalImageRecoveryEffects
from .runtime import Runtime


class ModalImageStatus:
    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact owner Runtime required")
        self.runtime = runtime

    def read(self, execution_id, *, kind):
        require(type(kind) is str and kind in ("original_import", "recovered_import"), "Explicit supported image history kind required")
        if kind == "original_import":
            value = ModalImageEffects(self.runtime).status(execution_id)
        else:
            value = ModalImageRecoveryEffects(self.runtime).status(execution_id)
        return dict(schema="modal-image-status/v1", kind=kind, status=value)
