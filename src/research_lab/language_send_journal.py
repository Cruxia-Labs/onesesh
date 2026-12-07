"""Private one-use language dispatch intent; no RPC or launch eligibility.

Only a qualified dispatcher may use this journal. It must prepare the exact wire
request itself and send only after the original successful commit. An existing
intent, including one without an acknowledgement, never authorizes another send.
The deployment pin is supplied by the trusted operator, not by an investigator.
This module does not prove that wire bytes encode the scientific request.
"""
import hashlib
import json
import secrets

from .contracts import canonical_json, digest, require, require_digest
from .language_admission import PREFIX as WRITER, SHARED_ATTEMPT, sources as writer_sources
from .language_reader_admission import PREFIX as READER, sources as reader_sources
from .language_claim_guard import current_claim
from .modal_send_journal import MAX_PRIVATE
from .modal_rpc import SendReceipt, MAX_ACK_BYTES, _id
from .remote_acceptance import DEPLOYMENT_FIELDS
from .runtime import Runtime

SEND = 'language.modal.send.v1:'
RECEIPT = 'language.modal.receipt.v1:'


class LanguageSendJournal:
    def __init__(self, runtime):
        require(type(runtime) is Runtime, 'Exact coordinator runtime required')
        self.runtime = runtime

    def commit_once(self, binding_id, *, deployment, expected_deployment_sha256,
                    prepared_request, expected_head):
        require_digest(expected_head)
        require_digest(expected_deployment_sha256)
        require(type(binding_id) is str, 'Original language binding required')
        if binding_id.startswith('ladm_'): prefix, sources = WRITER, writer_sources
        elif binding_id.startswith('lrdr_'): prefix, sources = READER, reader_sources
        else: raise ValueError('Original language binding required')
        require(type(deployment) is dict and set(deployment) == DEPLOYMENT_FIELDS,
                'Exact deployment identity required')
        deployment = json.loads(canonical_json(deployment))
        require(all(type(value) is str and 0 < len(value) <= 512 for value in deployment.values()),
                'Bounded deployment identity required')
        require_digest(deployment['account_scope_sha256'])
        require_digest(deployment['worker_release_sha256'])
        require(digest(deployment) == expected_deployment_sha256, 'Deployment differs from operator pin')
        require(type(prepared_request) is bytes and 0 < len(prepared_request) <= MAX_PRIVATE,
                'Bounded exact prepared request required')
        wire_sha = hashlib.sha256(prepared_request).hexdigest()
        nonce = secrets.token_hex(16)

        def action(connection):
            bound = self.runtime._meta(connection, prefix + binding_id)
            require(bound is not None and bound['grant'] is None, 'Unconsumed language binding required')
            require(self.runtime._meta(connection, SEND + binding_id) is None,
                    'Send already committed; reconcile without resending')
            require(bound['source_sha256'] == sources(), 'Admission source changed')
            request, release = bound['request'], bound['release']
            attempt = request['binding']['attempt_id']
            require(self.runtime._meta(connection, SHARED_ATTEMPT + attempt) == binding_id,
                    'Original attempt ownership differs')
            require(deployment['image'] == release['image']
                    and deployment['worker_release_sha256'] == digest(release),
                    'Deployment differs from admitted release')
            current_claim(self.runtime, connection, request=request, release=release,
                          command=bound['command'], expires_at=bound['expires_at'])
            require(connection.execute('SELECT 1 FROM outcomes WHERE attempt_id=?', (attempt,)).fetchone()
                    is None, 'Existing outcome prevents dispatch')
            sha = self.runtime.artifacts.put(prepared_request)
            row = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
            require(row is None or (row['purpose'] == row['visibility'] == 'private_continuation'
                    and row['media_type'] == 'application/octet-stream'
                    and row['size_bytes'] == len(prepared_request)), 'Wire artifact role conflict')
            connection.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)',
                (sha, len(prepared_request), 'application/octet-stream', 'private_continuation', 'private_continuation'))
            value = dict(schema='language-modal-send/1', binding_id=binding_id,
                request_sha256=request['request_sha256'], binding_sha256=digest(bound),
                release_sha256=digest(release), deployment=deployment,
                execution_id=request['binding']['execution_id'], attempt_id=attempt,
                wire_sha256=wire_sha, wire_artifact_sha256=sha, nonce=nonce)
            connection.execute('INSERT INTO meta VALUES(?,?)', (SEND + binding_id, canonical_json(value).decode()))
            return value

        # No replayable command ID: a cached result must never regrant an RPC.
        return self.runtime._mutate('language.modal.send_committed',
            dict(binding_id=binding_id, wire_sha256=wire_sha, deployment_sha256=digest(deployment)),
            action, expected_head=expected_head)

    def record_receipt(self, binding_id, *, nonce, receipt):
        """Private dispatcher ingress, not worker/provider authentication.

        Only the dispatcher which performed the RPC may call this method. The
        typed transport receipt is retained, not independently trusted as proof.
        A concrete readback must parse and join its actual acknowledgement bytes.
        Conflicts are refused; this method never grants another send.
        """
        require(type(receipt) is SendReceipt, 'Exact transport receipt required')
        require_digest(receipt.request_sha256)
        require(receipt.state in {'accepted', 'unknown'} and type(receipt.reason) is str
                and receipt.reason.isascii() and len(receipt.reason) <= 100,
                'Bounded transport status required')
        raw = receipt.raw_response
        require(raw is None or (type(raw) is bytes and 0 < len(raw) <= MAX_ACK_BYTES),
                'Bounded private acknowledgement required')
        require(receipt.raw_response_size is None or (type(receipt.raw_response_size) is int
                and receipt.raw_response_size >= 0), 'Invalid observed response size')
        if raw is not None:
            require(receipt.raw_response_size == len(raw), 'Acknowledgement size differs')
        if receipt.call_id is not None: _id(receipt.call_id, 'fc')
        if receipt.input_id is not None: _id(receipt.input_id, 'in')
        if receipt.state == 'accepted':
            require(raw is not None, 'Accepted transport needs original acknowledgement')
            _id(receipt.call_id, 'fc'); _id(receipt.input_id, 'in')
        response_sha = hashlib.sha256(raw).hexdigest() if raw is not None else None

        def action(connection):
            intent = self.runtime._meta(connection, SEND + binding_id)
            require(intent is not None and intent['nonce'] == nonce
                    and intent['wire_sha256'] == receipt.request_sha256,
                    'Receipt has no original send commitment')
            value = dict(schema='language-modal-receipt/1', binding_id=binding_id,
                intent_sha256=digest(intent), state=receipt.state, reason=receipt.reason,
                request_sha256=receipt.request_sha256, call_id=receipt.call_id,
                input_id=receipt.input_id, response_artifact_sha256=response_sha,
                observed_response_size=receipt.raw_response_size)
            previous = self.runtime._meta(connection, RECEIPT + binding_id)
            require(previous is None or previous == value,
                    'Conflicting acknowledgement requires reconciliation')
            if raw is not None:
                row = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (response_sha,)).fetchone()
                require(row is None or (row['purpose'] == row['visibility'] == 'private_continuation'
                    and row['media_type'] == 'application/octet-stream' and row['size_bytes'] == len(raw)),
                    'Acknowledgement artifact role conflict')
                self.runtime.artifacts.put(raw)
                connection.execute('INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)',
                    (response_sha,len(raw),'application/octet-stream','private_continuation','private_continuation'))
            if previous is None:
                connection.execute('INSERT INTO meta VALUES(?,?)', (RECEIPT + binding_id,canonical_json(value).decode()))
            return dict(receipt_sha256=digest(value), state=receipt.state,
                dispatch_authorized=False, effect_accepted=False, reservation_released=False)
        return self.runtime._mutate('language.modal.receipt_retained',
            dict(binding_id=binding_id, request_sha256=receipt.request_sha256,
                 response_sha256=response_sha, state=receipt.state), action)

    def status(self, binding_id):
        """Read-only transport status; no scientific acceptance or resend grant."""
        with self.runtime._read() as connection:
            intent = self.runtime._meta(connection, SEND + binding_id)
            receipt = self.runtime._meta(connection, RECEIPT + binding_id)
            return dict(committed=intent is not None,
                        outcome_unknown=intent is not None and (receipt is None or receipt['state']=='unknown'),
                        dispatch_authorized=False, reservation_released=False)
