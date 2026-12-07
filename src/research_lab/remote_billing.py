"""Private reviewed final billing for an immutable accepted remote effect.

No provider calls, automatic inference, public endpoint or send authority. An
offline privileged reviewer authenticates the source and exact attribution,
then explicitly enrolls bounded private evidence. Possession of JSON, hashes,
usage counters or the authority dataclass is NOT authentication. This module
detects source drift; it is not a sandbox against privileged Python or SQL.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
import json

from .contracts import ContractError, canonical_json, digest
from .remote_acceptance import (RemoteAcceptance, _cas, _copy, _id, _insert,
                                _need, _safe, _sha)
from .remote_worker_io import _read_bytes
from .runtime import Runtime

RELEASE = 'remote.billing.release.v1:'
AUTHORITY = 'remote.billing.authority.v1:'
HISTORY = 'remote.billing.history.v1:'
OBSERVATION = 'remote.billing.observation.v1:'
SETTLEMENT = 'remote.billing.settlement.v1:'
MAX_BILLS = 32
MAX_PRIVATE_BYTES = 1024 * 1024
AUTHENTICATION_STATUS = 'privileged_offline_reviewed_exact_bill'
FACT_FIELDS = {'schema_version', 'authority_id', 'acceptance_id', 'effect_receipt_sha256',
               'terminal_outcome_id', 'execution_id', 'attempt_id', 'submission_id', 'intent_sha256',
               'provider', 'account_scope_sha256', 'call_id', 'input_id', 'task_id',
               'claim', 'actual_cost_nano_usd', 'source_record_sha256', 'authentication_review_sha256'}
NO_AUTHORITY = dict(dispatch_authorized=False, scientific_verified=False)


@dataclass(frozen=True)
class ReviewedRemoteBillingAuthority:
    """Exact trusted offline enrollment inputs, never worker-supplied authority."""
    authority_id: str
    attestation_sha256: str
    source_record_sha256: str
    authentication_review_sha256: str

    def __post_init__(self):
        _id(self.authority_id)
        for field in ('attestation_sha256', 'source_record_sha256', 'authentication_review_sha256'):
            _sha(getattr(self, field))


class _TransactionRuntime(Runtime):
    """Closed writer-local composition; only financial core operations."""
    def __init__(self, runtime, connection, kind):
        super().__init__(runtime.root)
        self.connection, self.kind = connection, kind

    def _mutate(self, kind, payload, action, **kwargs):
        _need(kind == self.kind and kind in {'attempt.outcome_recorded', 'execution.settled'})
        return action(self.connection)


class RemoteBilling:
    __slots__ = ('runtime', 'acceptance')

    def __setattr__(self, name, value):
        _need(False)

    @_safe
    def __init__(self, runtime, *, acceptance):
        _need(type(self) is RemoteBilling and type(runtime) is Runtime
              and type(acceptance) is RemoteAcceptance and acceptance.runtime is runtime)
        object.__setattr__(self, 'runtime', runtime)
        object.__setattr__(self, 'acceptance', acceptance)

    @staticmethod
    def source_fingerprints():
        # Acceptance includes this file directly, avoiding recursive maps.
        return RemoteAcceptance.source_fingerprints()

    def _release_value(self):
        return dict(schema_version=1, source_sha256=self.source_fingerprints(),
                    authentication_status=AUTHENTICATION_STATUS, scope='exact_accepted_effect_final_bill',
                    no_dispatch=True, no_scientific_verification=True)

    def _release(self, connection):
        value = self._release_value()
        sha = digest(value)
        _need(self.runtime._meta(connection, RELEASE + sha) == value)
        return sha

    @_safe
    def install_release(self, *, source_sha256, expected_head, command_id):
        _cas(expected_head, command_id)
        _need(source_sha256 == self.source_fingerprints())
        value = self._release_value()
        def action(connection):
            _need(source_sha256 == self.source_fingerprints())
            self.acceptance._release(connection)
            _insert(connection, RELEASE + digest(value), value)
            return dict(billing_release_sha256=digest(value), **NO_AUTHORITY)
        return self.runtime._mutate('remote.billing.release_installed', value, action,
                                    expected_head=expected_head, command_id=command_id)

    def _private(self, connection, sha):
        _sha(sha)
        row = connection.execute('SELECT * FROM artifacts WHERE sha256=?', (sha,)).fetchone()
        _need(row is not None and row['visibility'] == row['purpose'] == 'private_continuation'
              and type(row['size_bytes']) is int and 0 < row['size_bytes'] <= MAX_PRIVATE_BYTES)
        return _read_bytes(self.runtime.artifacts, sha, row['size_bytes'])

    @_safe
    def authorize_evidence(self, authority, *, expected_head, command_id):
        """Privileged review decision, not validation of self-attesting JSON."""
        _cas(expected_head, command_id)
        _need(type(authority) is ReviewedRemoteBillingAuthority)
        authority.__post_init__()
        payload = dict(authority=asdict(authority))
        def action(connection):
            release_sha = self._release(connection)
            for field in ('attestation_sha256', 'source_record_sha256', 'authentication_review_sha256'):
                self._private(connection, getattr(authority, field))
            value = dict(billing_release_sha256=release_sha, authority=asdict(authority))
            key = AUTHORITY + release_sha + ':' + digest(authority)
            prior = self.runtime._meta(connection, key)
            _need(prior is None or prior == value)
            if prior is None:
                _insert(connection, key, value)
            return dict(authority_sha256=digest(authority), authentication_status=AUTHENTICATION_STATUS,
                        billing_inferred=False, **NO_AUTHORITY)
        return self.runtime._mutate('remote.billing.evidence_authorized', payload, action,
                                    expected_head=expected_head, command_id=command_id)

    def _proof(self, connection, accepted, intent, authority_sha256):
        _sha(authority_sha256)
        release_sha = self._release(connection)
        enrolled = self.runtime._meta(connection, AUTHORITY + release_sha + ':' + authority_sha256)
        _need(type(enrolled) is dict and set(enrolled) == {'billing_release_sha256', 'authority'}
              and enrolled['billing_release_sha256'] == release_sha)
        authority = ReviewedRemoteBillingAuthority(**enrolled['authority'])
        _need(digest(authority) == authority_sha256)
        blobs = {field: self._private(connection, getattr(authority, field))
                 for field in ('attestation_sha256', 'source_record_sha256', 'authentication_review_sha256')}
        blob = blobs['attestation_sha256']
        _need(len(blob) <= 65536)
        fact = json.loads(blob)
        _need(type(fact) is dict and set(fact) == FACT_FIELDS and canonical_json(fact) == blob
              and type(fact['schema_version']) is int and fact['schema_version'] == 1)
        receipt = accepted['receipt']
        expected = dict(authority_id=authority.authority_id, acceptance_id=accepted['acceptance_id'],
            effect_receipt_sha256=digest(receipt), terminal_outcome_id=accepted['outcome_id'],
            execution_id=intent['request']['binding']['execution_id'], attempt_id=intent['request']['binding']['attempt_id'],
            submission_id=intent['submission_id'], intent_sha256=digest(intent), provider=receipt['provider'],
            account_scope_sha256=intent['observer_pins']['deployment_identity']['account_scope_sha256'],
            call_id=receipt['call_id'], input_id=receipt['input_id'], task_id=receipt['task_id'],
            source_record_sha256=authority.source_record_sha256, authentication_review_sha256=authority.authentication_review_sha256)
        _need(all(fact[key] == value for key, value in expected.items())
              and fact['claim'] == 'exact_final_attempt_charge' and type(fact['actual_cost_nano_usd']) is int
              and 0 <= fact['actual_cost_nano_usd'] <= 10**15)
        return fact

    def _command(self, connection, record, kind):
        row = connection.execute('SELECT request_hash,response FROM commands WHERE id=?', (record['command_id'],)).fetchone()
        _need(row is not None and row['request_hash'] == digest(dict(kind=kind, payload=record['payload'])))
        response = json.loads(row['response'])
        _need({key: value for key, value in response.items() if key != 'head'} == record['result'])

    def _history(self, connection, accepted, intent):
        identifiers = self.runtime._meta(connection, HISTORY + accepted['acceptance_id'])
        if identifiers is None:
            return []
        _need(type(identifiers) is list and 1 <= len(identifiers) <= MAX_BILLS + 1
              and len(set(identifiers)) == len(identifiers))
        records = []
        for identifier in identifiers:
            record = self.runtime._meta(connection, OBSERVATION + identifier)
            _need(type(record) is dict and identifier == 'rbill_' + digest(dict(
                acceptance_id=accepted['acceptance_id'], authority_sha256=record['authority_sha256'])))
            _need(record['acceptance_id'] == accepted['acceptance_id']
                  and record['billing_release_sha256'] == self._release(connection)
                  and record['fact'] == self._proof(connection, accepted, intent, record['authority_sha256']))
            self._command(connection, record, 'remote.billing.final_bill_recorded')
            if record['cost_outcome_id'] is not None:
                row = connection.execute('SELECT * FROM outcomes WHERE id=?', (record['cost_outcome_id'],)).fetchone()
                _need(row is not None and row['attempt_id'] == intent['request']['binding']['attempt_id']
                      and row['accepted'] == 0 and row['status'] == 'completed'
                      and row['actual_cost_nano_usd'] == record['fact']['actual_cost_nano_usd']
                      and bool(row['anomaly']) == record['conflicting']
                      and json.loads(row['receipt']) == record['cost_receipt']
                      and json.loads(row['artifacts']) == record['cost_artifacts'])
            records.append(record)
        return records

    def _unknown_finance(self, connection, accepted, intent):
        run = self.runtime._row(connection, 'executions', intent['request']['binding']['execution_id'])
        attempt = self.runtime._row(connection, 'attempts', intent['request']['binding']['attempt_id'])
        completed = connection.execute("SELECT id FROM outcomes WHERE attempt_id=? AND status='completed'", (attempt['id'],)).fetchall()
        raw_cost = connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=? AND status='uncertain' AND actual_cost_nano_usd IS NOT NULL",
                                      (attempt['id'],)).fetchone()
        return (raw_cost is None and len(completed) == 1 and completed[0]['id'] == accepted['outcome_id'] and not attempt['settled']
                and run['settled_spend_nano_usd'] is None and run['reservation_nano_usd'] >= run['original_reservation_nano_usd']
                and self.runtime._ledger(connection)[run['id']]['effective_hold'] >= attempt['reservation_nano_usd']
                and self.runtime._meta(connection, SETTLEMENT + accepted['acceptance_id']) is None)

    def _project_response(self, acceptance_id, receipt):
        """Historical command receipt plus a fresh, explicitly separate view.

        A replayed successful settlement is evidence that it once happened,
        not a claim that later conflicting facts left its reservation released.
        The projection is never stored in the immutable command response.
        """
        try:
            with self.runtime._read() as connection:
                current = self.acceptance.require_accepted(connection, acceptance_id)['financial_status']
            usable = True
        except ContractError:
            current = dict(state='fenced', settlement_authorized=False, **NO_AUTHORITY)
            usable = False
        return dict(receipt=receipt, current_financial_status=current, current_effect_usable=usable)

    @_safe
    def financial_status(self, connection, acceptance_id):
        """Read-only recognized financial state; never settlement authority."""
        accepted, intent, _ = self.acceptance._effect_identity(connection, acceptance_id)
        run = self.runtime._row(connection, 'executions', intent['request']['binding']['execution_id'])
        attempt = self.runtime._row(connection, 'attempts', intent['request']['binding']['attempt_id'])
        _need(not run['needs_reconciliation'])
        # mark_unknown itself carries no bill. Privileged raw cost enrichment,
        # including an asserted zero, is not an enrolled final billing fact.
        # Keep its accounting liability but do not launder it through science.
        _need(connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=? AND status='uncertain' AND actual_cost_nano_usd IS NOT NULL",
                                 (attempt['id'],)).fetchone() is None)
        records = self._history(connection, accepted, intent)
        result = dict(state='unknown_held', actual_cost_nano_usd=None, authority_sha256=None,
                      bill_observation_id=None, settlement_command_id=None, reservation_released=False,
                      settlement_authorized=False, **NO_AUTHORITY)
        if not records:
            _need(self._unknown_finance(connection, accepted, intent))
            return result
        _need(len(records) <= MAX_BILLS and not any(record['conflicting'] for record in records))
        first = records[0]
        amount = first['fact']['actual_cost_nano_usd']
        _need(first['cost_outcome_id'] is not None and first['cost_receipt'] == accepted['receipt']
              and first['cost_artifacts'] == [] and all(record['fact']['actual_cost_nano_usd'] == amount for record in records)
              and all(record['cost_outcome_id'] is None for record in records[1:]))
        completed = connection.execute("SELECT id FROM outcomes WHERE attempt_id=? AND status='completed'", (attempt['id'],)).fetchall()
        _need({row['id'] for row in completed} == {accepted['outcome_id'], first['cost_outcome_id']})
        result.update(state='verified_final_bill_held', actual_cost_nano_usd=amount,
                      authority_sha256=first['authority_sha256'], bill_observation_id=first['bill_observation_id'])
        settled = self.runtime._meta(connection, SETTLEMENT + acceptance_id)
        if settled is None:
            _need(not attempt['settled'] and run['settled_spend_nano_usd'] is None
                  and run['reservation_nano_usd'] >= run['original_reservation_nano_usd']
                  and self.runtime._ledger(connection)[run['id']]['effective_hold'] >= max(amount, attempt['reservation_nano_usd']))
        else:
            _need(settled['acceptance_id'] == acceptance_id and settled['bill_observation_id'] == first['bill_observation_id']
                  and settled['billing_release_sha256'] == self._release(connection)
                  and settled['actual_cost_nano_usd'] == amount and settled['execution_id'] == run['id']
                  and settled['attempt_id'] == attempt['id'] and attempt['settled'] == 1
                  and run['settled_spend_nano_usd'] == amount and run['reservation_nano_usd'] == 0
                  and self.runtime._ledger(connection)[run['id']]['effective_hold'] == 0)
            self._command(connection, settled, 'remote.billing.settled')
            result.update(state='verified_final_bill_settled', settlement_command_id=settled['command_id'], reservation_released=True)
        return result

    @_safe
    def record_final_bill(self, acceptance_id, *, authority_sha256, expected_head, command_id):
        """Retain exact authenticated facts even behind a current-use fence.

        Unknown or forged facts cannot enter here. Different final amounts,
        unexpected preexisting finance and one overflow observation each retain
        an anomaly and restore liability rather than replace the original bill.
        """
        _cas(expected_head, command_id); _sha(authority_sha256)
        payload = dict(acceptance_id=acceptance_id, authority_sha256=authority_sha256)
        def action(connection):
            release_sha = self._release(connection)
            accepted, intent, terminal = self.acceptance._effect_identity(connection, acceptance_id)
            fact = self._proof(connection, accepted, intent, authority_sha256)
            records = self._history(connection, accepted, intent)
            identifier = 'rbill_' + digest(payload)
            previous = next((record for record in records if record['bill_observation_id'] == identifier), None)
            if previous is not None:
                return {**previous['result'], 'duplicate': True}
            _need(len(records) <= MAX_BILLS)
            first = records[0] if records else None
            conflict = (len(records) == MAX_BILLS or (first is not None and
                fact['actual_cost_nano_usd'] != first['fact']['actual_cost_nano_usd'])
                or (first is None and not self._unknown_finance(connection, accepted, intent)))
            cost_receipt, cost_artifacts, cost_id = None, [], None
            if first is None or conflict:
                cost_receipt = accepted['receipt'] if not conflict else dict(kind='remote_verified_billing_anomaly_v1',
                    acceptance_id=acceptance_id, terminal_outcome_id=accepted['outcome_id'],
                    original_authority_sha256=first['authority_sha256'] if first else None,
                    incoming_authority_sha256=authority_sha256, billing_reconciliation_required=True,
                    reason='observation_overflow' if len(records) == MAX_BILLS else
                        'conflicting_final_amount' if first else 'unrecognized_preexisting_financial_state')
                if conflict:
                    cost_artifacts = sorted({fact[field] for field in ('source_record_sha256', 'authentication_review_sha256')}
                        | {self.runtime._meta(connection, AUTHORITY + release_sha + ':' + authority_sha256)['authority']['attestation_sha256']})
                cost = _TransactionRuntime(self.runtime, connection, 'attempt.outcome_recorded').record_outcome(
                    terminal['attempt_id'], 'completed', receipt=cost_receipt, artifacts=cost_artifacts,
                    actual_cost_nano_usd=fact['actual_cost_nano_usd'])
                _need(not cost['accepted'] and not cost['duplicate'] and bool(cost['anomaly']) == conflict)
                cost_id = cost['outcome_id']
            result = dict(acceptance_id=acceptance_id, bill_observation_id=identifier,
                          actual_cost_nano_usd=fact['actual_cost_nano_usd'], duplicate=False,
                          conflicting=conflict, reservation_released=False, settlement_authorized=False, **NO_AUTHORITY)
            record = dict(acceptance_id=acceptance_id, bill_observation_id=identifier,
                authority_sha256=authority_sha256, billing_release_sha256=release_sha, fact=fact,
                cost_outcome_id=cost_id, cost_receipt=cost_receipt, cost_artifacts=cost_artifacts,
                conflicting=conflict, command_id=command_id, payload=payload, result=result)
            _insert(connection, OBSERVATION + identifier, record)
            identifiers = [prior['bill_observation_id'] for prior in records] + [identifier]
            if records:
                connection.execute('UPDATE meta SET value=? WHERE key=?', (canonical_json(identifiers).decode(), HISTORY + acceptance_id))
            else:
                _insert(connection, HISTORY + acceptance_id, identifiers)
            return result
        receipt = self.runtime._mutate('remote.billing.final_bill_recorded', payload, action,
                                       expected_head=expected_head, command_id=command_id)
        return self._project_response(acceptance_id, receipt)

    @_safe
    def settle(self, acceptance_id, *, expected_head, command_id):
        """Derive the sole attempt's charge from its verified bill, never caller money."""
        _cas(expected_head, command_id)
        payload = dict(acceptance_id=acceptance_id)
        def action(connection):
            self._release(connection)
            view = self.acceptance.require_accepted(connection, acceptance_id)
            finance = view['financial_status']
            _need(finance['state'] in {'verified_final_bill_held', 'verified_final_bill_settled'})
            prior = self.runtime._meta(connection, SETTLEMENT + acceptance_id)
            if prior is not None:
                return {**prior['result'], 'duplicate': True}
            binding = view['intent']['request']['binding']
            settled = _TransactionRuntime(self.runtime, connection, 'execution.settled').settle(
                binding['execution_id'], finance['actual_cost_nano_usd'])
            result = dict(acceptance_id=acceptance_id, **settled, billing_verified=True,
                          reservation_released=True, duplicate=False, **NO_AUTHORITY)
            record = dict(acceptance_id=acceptance_id, execution_id=binding['execution_id'], attempt_id=binding['attempt_id'],
                bill_observation_id=finance['bill_observation_id'], actual_cost_nano_usd=finance['actual_cost_nano_usd'],
                billing_release_sha256=self._release(connection), command_id=command_id, payload=payload, result=result)
            _insert(connection, SETTLEMENT + acceptance_id, record)
            return result
        receipt = self.runtime._mutate('remote.billing.settled', payload, action,
                                       expected_head=expected_head, command_id=command_id)
        return self._project_response(acceptance_id, receipt)
