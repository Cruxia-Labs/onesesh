"""Privileged coordinator bridge; callers still supply reviewed effect authority.

No volume creation, automatic retry, checkpoint acceptance or settlement. The
database intent commits before transport starts; waiting never holds its writer.
"""
import hashlib

from .modal_volume_journal import VolumeJournal
from .modal_volume_once import VolumeCancelled, send_volume_once
from .modal_rpc import _timeout


async def operate_volume_once(runtime, client, attempt_id, *, worker_id,
                              expected_head, timeout_seconds):
    """Consume an original claim once, retaining ambiguity across process loss.

    This is an internal function, not an investigator-accessible command. The
    caller must qualify account, mount, release and resource permissions first.
    If receipt persistence fails, the committed intent remains unresolved; do
    not call again to repair reporting.
    """
    timeout = _timeout(timeout_seconds)
    journal = VolumeJournal(runtime)
    intent = journal.commit_once(attempt_id, worker_id=worker_id,
                                 expected_head=expected_head)
    def retain(receipt):
        journal.observe(attempt_id, nonce=intent["nonce"], effect_id=intent["effect_id"],
                        state=receipt.state, response_sha256=(
                            hashlib.sha256(receipt.private_response).hexdigest()
                            if receipt.private_response is not None else None),
                        raw_response=receipt.private_response)
    try:
        receipt = await send_volume_once(client, intent["operation"],
                                        bytes.fromhex(intent["request_hex"]),
                                        timeout_seconds=timeout)
    except VolumeCancelled as error:
        try:
            retain(error.receipt)
        except Exception:
            # Preserve cancellation and its receipt even if persistence fails.
            # The pre-send intent already keeps this operation unresolved.
            error.add_note("Cancellation observation could not be retained; reconcile committed intent")
        raise
    retain(receipt)
    return receipt
