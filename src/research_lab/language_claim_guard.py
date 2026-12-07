"""Writer-transaction guard for language admission; never grants or sends work.

Call under Runtime._mutate's existing transaction immediately before consuming
the one-use grant. A read-only precheck cannot authorize later dispatch.
"""
import json
import time

from .contracts import digest, require
from .language_remote_contracts import validate_request


def current_claim(runtime, connection, *, request, release, command, expires_at):
    request = validate_request(request, release=release, command=command)
    require(type(expires_at) is int, 'Explicit lease bound required')
    binding = request['binding']
    run = runtime._row(connection, 'executions', binding['execution_id'])
    attempt = runtime._row(connection, 'attempts', binding['attempt_id'])
    latest = connection.execute('SELECT id FROM attempts WHERE execution_id=? ORDER BY ordinal DESC LIMIT 1',
                                (run['id'],)).fetchone()
    require(run['resource'] == release['resource']
            and run['status'] == attempt['status'] == 'dispatching'
            and attempt['execution_id'] == run['id'] and latest[0] == attempt['id']
            and attempt['ordinal'] >= 1 and not attempt['settled']
            and not run['needs_reconciliation'] and run['accepted_result_id'] is None
            and (attempt['ordinal'] > 1 or run['settled_spend_nano_usd'] is None)
            and run['spec_id'] == binding['spec_id'],
            'Language claim no longer eligible')
    now = time.time()
    require(now < expires_at <= attempt['lease_expires_at']
            and expires_at <= now + release['caps']['timeout_seconds']
            and not runtime._meta(connection, 'paused')
            and runtime._meta(connection, 'authority') is not None
            and runtime._budget(connection)['available_nano_usd'] >= 0,
            'Language lease or authority differs')
    cost = request['resources']['max_cost_nano_usd']
    require(attempt['reservation_nano_usd'] >= cost and run['reservation_nano_usd'] >= cost
            and runtime._ledger(connection)[run['id']]['effective_hold'] >= cost,
            'Language reservation insufficient')
    saved = connection.execute('SELECT request_hash,response FROM commands WHERE id=?',
                               (binding['claim_id'],)).fetchone()
    event = connection.execute('SELECT seq,kind,payload FROM events WHERE hash=?',
                               (binding['claim_head'],)).fetchone()
    require(saved is not None and event is not None and event['kind'] == 'attempt.claimed',
            'Original claim evidence missing')
    receipt, payload = json.loads(saved['response']), json.loads(event['payload'])
    require(receipt == {**payload['result'], 'head': binding['claim_head']}
            and receipt['dispatch_authorized'] is True and receipt['command_replayed'] is False
            and receipt['execution_id'] == run['id'] and receipt['attempt_id'] == attempt['id']
            and receipt['spec_id'] == run['spec_id']
            and receipt['lease_expires_at'] == attempt['lease_expires_at']
            and payload['worker_id'] == attempt['worker_id'], 'Claim receipt join failed')
    require(saved['request_hash'] == digest({'kind': 'attempt.claimed',
            'payload': {key: value for key, value in payload.items() if key != 'result'}}),
            'Claim command identity differs')
    if attempt['ordinal'] > 1:
        # Recovery is an explicit coordinator decision, never inferred from a
        # missing acknowledgement, an expired lease or a changed attempt suffix.
        rows = connection.execute("SELECT seq,payload FROM events WHERE kind='recovery.authorized' "
            "AND json_extract(payload,'$.result.attempt_id')=? LIMIT 2", (attempt['id'],)).fetchall()
        require(len(rows) == 1 and rows[0]['seq'] < event['seq'], 'Original recovery authority missing')
        recovery = json.loads(rows[0]['payload']); result = recovery.get('result', {})
        require(recovery.get('execution_id') == run['id']
                and type(recovery.get('reason')) is str and recovery['reason'].strip()
                and result.get('execution_id') == run['id'] and result.get('attempt_id') == attempt['id']
                and result.get('status') == 'queued'
                and result.get('added_reservation_nano_usd') == attempt['reservation_nano_usd'],
                'Recovery identity or reservation differs')
        predecessors = connection.execute('SELECT ordinal,status FROM attempts WHERE execution_id=? AND ordinal<? '
            'ORDER BY ordinal', (run['id'], attempt['ordinal'])).fetchall()
        require([row['ordinal'] for row in predecessors] == list(range(1,attempt['ordinal']))
                and all(row['status'] in {'failed','refused','cancelled_unsent'} for row in predecessors),
                'Unresolved or successful predecessor cannot be recovered')
    spec = json.loads(connection.execute('SELECT body FROM specifications WHERE id=?',
                                        (run['spec_id'],)).fetchone()[0])
    require(receipt['spec'] == spec and 'spec_' + digest(spec) == run['spec_id'],
            'Scientific specification identity differs')
    return {'execution_id': run['id'], 'attempt_id': attempt['id'],
            'request_sha256': request['request_sha256'], 'start_authorized': False}
