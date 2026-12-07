"""Prospective volume-operation custody in the existing single Runtime database.

This records one claimed intent, not IAM/mount/release approval or permission to
retry. No RPC, volume creation, effect acceptance, recovery or settlement here.
"""
import hashlib
import json
import secrets
import time

from .contracts import canonical_json, digest, require, require_digest
from .modal_volume_once import prepare_volume_request
from .runtime import Runtime

PREFIX = "modal.volume.intent.v1:"
RECEIPT = "modal.volume.receipt.v1:"


class VolumeJournal:
    def __init__(self, runtime):
        require(type(runtime) is Runtime, "Exact coordinator Runtime required")
        self.runtime = runtime

    def commit_once(self, attempt_id, *, worker_id, expected_head):
        require_digest(expected_head)
        def action(connection):
            r = self.runtime
            require(not r._meta(connection, "paused") and r._meta(connection, "authority") is not None,
                    "Active released authority required")
            attempt = r._row(connection, "attempts", attempt_id)
            run = r._row(connection, "executions", attempt["execution_id"])
            require(attempt["status"] == run["status"] == "dispatching" and
                    attempt["worker_id"] == worker_id and attempt["lease_expires_at"] > time.time(),
                    "Current original worker claim required")
            require(attempt["reservation_nano_usd"] > 0 and r._budget(connection)["available_nano_usd"] >= 0,
                    "Funded unresolved obligation required")
            require(r._meta(connection, PREFIX + attempt_id) is None, "Intent already committed; never resend")
            require(connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?", (attempt_id,)).fetchone() is None,
                    "Existing outcome requires reconciliation")
            spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
            require(set(spec) == {"schema", "operation", "volume_id", "account_scope_sha256", "checkpoint_reference_sha256"}
                    and spec["schema"] == "modal-volume-operation/1", "Exact volume specification required")
            require_digest(spec["account_scope_sha256"])
            require_digest(spec["checkpoint_reference_sha256"])
            prepared = prepare_volume_request(spec["operation"], spec["volume_id"])
            for row in connection.execute("SELECT key,value FROM meta WHERE key LIKE ?", (PREFIX + "%",)):
                previous = json.loads(row["value"])
                if (previous["volume_id"] == spec["volume_id"] and
                        previous["account_scope_sha256"] == spec["account_scope_sha256"]):
                    receipt = r._meta(connection, RECEIPT + previous["attempt_id"])
                    require(receipt is not None and receipt["state"] == "acknowledged",
                            "Volume has unresolved operation; reconcile first")
            value = dict(spec, execution_id=run["id"], attempt_id=attempt_id, spec_id=run["spec_id"],
                worker_id=worker_id, request_sha256=hashlib.sha256(prepared).hexdigest(),
                request_hex=prepared.hex(), nonce=secrets.token_hex(16))
            # Operation is included even when commit/reload protobuf bytes coincide.
            value["effect_id"] = digest(value)
            connection.execute("INSERT INTO meta VALUES(?,?)", (PREFIX + attempt_id, canonical_json(value).decode()))
            return value
        return self.runtime._mutate("modal.volume.intent_committed", {"attempt_id": attempt_id},
                                    action, expected_head=expected_head)

    def observe(self, attempt_id, *, nonce, effect_id, state, response_sha256, raw_response=None):
        require(state in {"acknowledged", "unknown"}, "Invalid observation")
        require_digest(effect_id)
        if response_sha256 is not None: require_digest(response_sha256)
        require(state != "acknowledged" or response_sha256 is not None, "Acknowledgement digest required")
        require(raw_response is None or (type(raw_response) is bytes and len(raw_response) <= 65536),
                "Bounded private response required")
        require((raw_response is None and response_sha256 is None) or
                (raw_response is not None and hashlib.sha256(raw_response).hexdigest() == response_sha256),
                "Response bytes must match digest")
        def action(connection):
            r = self.runtime
            original = r._meta(connection, PREFIX + attempt_id)
            require(original is not None and original["nonce"] == nonce and original["effect_id"] == effect_id,
                    "Observation lacks original ownership")
            value = dict(state=state, response_sha256=response_sha256)
            previous = r._meta(connection, RECEIPT + attempt_id)
            require(previous is None or previous == value, "Changed observation needs explicit reconciliation")
            if raw_response is not None:
                row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (response_sha256,)).fetchone()
                require(row is None or (row['purpose'] == row['visibility'] == 'private_continuation'
                        and row['media_type'] == 'application/octet-stream'
                        and row['size_bytes'] == len(raw_response)), "Private receipt role conflict")
                require(r.artifacts.put(raw_response) == response_sha256, "Private receipt digest changed")
                connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                    (response_sha256, len(raw_response), 'application/octet-stream',
                     'private_continuation', 'private_continuation'))
            if previous is None:
                connection.execute("INSERT INTO meta VALUES(?,?)", (RECEIPT + attempt_id, canonical_json(value).decode()))
            return {"state": state, "checkpoint_verified": False, "reservation_released": False}
        return self.runtime._mutate("modal.volume.observation", {"attempt_id": attempt_id, "state": state}, action)

    def status(self, attempt_id):
        with self.runtime._read() as connection:
            intent = self.runtime._meta(connection, PREFIX + attempt_id)
            receipt = self.runtime._meta(connection, RECEIPT + attempt_id)
            return {"committed": intent is not None,
                    "unknown": intent is not None and (receipt is None or receipt["state"] == "unknown"),
                    "retry_authorized": False, "checkpoint_verified": False}
