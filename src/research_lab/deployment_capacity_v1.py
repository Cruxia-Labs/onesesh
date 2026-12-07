"""Prospective closed deployment guard; no control preparation or dispatch API.

Installation changes admission, not spending authority. All writes use the
existing Runtime writer. A future qualified control primitive is still required.
"""
from pathlib import Path
import json

from .contracts import ContractError, Conflict, canonical_json, digest, require_digest
from .source_phase import source_map

POLICY_KEY = 'deployment.control.policy.v1'
CONTROL_RESOURCE = 'deployment_control'
DEPLOYMENT_KIND = 'modal_worker_deployment_phase_v1'
FIELDS = frozenset(('schema_version', 'kind', 'phase', 'account_scope_sha256',
                    'config', 'oci_image', 'source_sha256', 'enrollment_sha256', 'token_sha256'))


def source_fingerprints():
    return source_map(Path(__file__).parent,
                      ('runtime.py', 'deployment_capacity_v1.py', 'source_phase.py', 'contracts.py'))


def policy_document():
    return dict(schema='deployment-control-policy/1', source_sha256=source_fingerprints(),
                control_capacity=1, active_statuses=['dispatching', 'running', 'uncertain'],
                ordinary_limits={'cpu': 2, 'gpu': 1, 'investigator': 2},
                generic_deployment_admission=False, control_admission_implemented=False)


def installed_policy(runtime, connection):
    value = runtime._meta(connection, POLICY_KEY)
    if value is not None and canonical_json(value) != canonical_json(policy_document()):
        raise ContractError('Installed deployment control policy/source mismatch')
    return value


def install_policy(runtime, policy, *, expected_head, command_id):
    """Explicit immutable policy installation, not a deployment capability."""
    require_digest(expected_head)
    if not isinstance(command_id, str) or not command_id.strip() or len(command_id) > 256:
        raise ContractError('Policy installation requires a bounded command identity')
    policy = json.loads(canonical_json(policy))
    def action(c):
        if canonical_json(policy) != canonical_json(policy_document()):
            raise ContractError('Deployment control policy must match current fixed sources')
        if runtime._meta(c, POLICY_KEY) is not None:
            raise Conflict('Deployment control policy is already installed')
        c.execute('INSERT INTO meta(key,value) VALUES(?,?)',
                  (POLICY_KEY, canonical_json(policy).decode()))
        return dict(policy_sha256=digest(policy), installed=True, dispatch_authorized=False)
    return runtime._mutate('deployment.control.policy_installed.v1', {'policy': policy}, action,
                           expected_head=expected_head, command_id=command_id)


def guard_generic(runtime, connection, *, spec, resource):
    """Called within BOTH original writer actions; no caller-supplied guard."""
    if resource == CONTROL_RESOURCE:
        raise ContractError('Generic deployment control admission is forbidden')
    if installed_policy(runtime, connection) is not None and spec.get('kind') == DEPLOYMENT_KIND:
        raise ContractError('Installed policy requires a qualified deployment control primitive')


def semantic_identity(spec):
    """Conservative candidate projection, not an admission or source proof."""
    if not isinstance(spec, dict) or set(spec) != FIELDS:
        raise ContractError('Expected exact original deployment specification fields')
    if type(spec['schema_version']) is not int or spec['schema_version'] != 1 or spec['kind'] != DEPLOYMENT_KIND or spec['phase'] not in ('A', 'B'):
        raise ContractError('Unsupported deployment specification')
    require_digest(spec['account_scope_sha256'])
    for name in ('config', 'oci_image', 'source_sha256'):
        if not isinstance(spec[name], dict) or not spec[name]:
            raise ContractError('Deployment identity requires original structured fields')
    for name in ('enrollment_sha256', 'token_sha256'):
        if spec[name] is not None:
            require_digest(spec[name])
    for name, value in spec['source_sha256'].items():
        if not isinstance(name, str) or not name:
            raise ContractError('Invalid source identity')
        require_digest(value)
    for name in ('environment_name', 'app_name'):
        value = spec['config'].get(name)
        if not isinstance(value, str) or not value.strip() or len(value.encode('utf-8')) > 256:
            raise ContractError('Target requires bounded original environment and app names')
    return dict(semantic_sha256=digest({k: v for k, v in spec.items() if k != 'source_sha256'}),
                target_sha256=digest({'account_scope_sha256': spec['account_scope_sha256'],
                                     'environment_name': spec['config']['environment_name'],
                                     'app_name': spec['config']['app_name']}))
