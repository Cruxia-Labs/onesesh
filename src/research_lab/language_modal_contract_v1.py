"""Private, explicitly installed language dispatch enrollment; no deployment.

The director, not a worker or investigator, supplies reviewed qualification for
the account/function/image, fixed entry, scoped Secret, TLS front and storage.
In particular SDK context IDs are not remotely verifiable by bearer possession.
Installation records that external prerequisite; it does not establish it.
"""
import hashlib
import json
from pathlib import Path
import re
import time

from .contracts import canonical_json, digest, require, require_digest
from .runtime import Runtime
from .language_admission import PREFIX as WRITER, SHARED_ATTEMPT
from .language_reader_admission import PREFIX as READER
from .language_claim_guard import current_claim
from .language_publication_release import verify_release
from .remote_acceptance import DEPLOYMENT_FIELDS
from .remote_worker_http import _json
from .modal_rpc import prepare_send, _id
from .language_send_journal import SEND

ENROLLMENT = 'language.modal.enrollment.v1:'
AUTHENTICATED_SEND = 'language.modal.authenticated_send.v1:'
MAX_ENROLLMENT = 512 * 1024
SOURCE_FILES = ('language_modal_contract_v1.py', 'language_start_transport_v1.py',
                'language_modal_entry_v1.py', 'language_modal_sender_v1.py')


def sources():
    root = Path(__file__).parent
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in SOURCE_FILES}


def prefix(binding):
    require(type(binding) is str and re.fullmatch(r'(ladm|lrdr)_[a-f0-9]{64}', binding), 'Language binding required')
    return WRITER if binding.startswith('ladm_') else READER


def endpoint(value):
    require(type(value) is dict and set(value) == {'host', 'port', 'ca_sha256', 'timeout_seconds'}, 'Fixed endpoint required')
    host = value['host']
    require(type(host) is str and len(host) <= 253 and re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?', host)
            and all(1 <= len(p) <= 63 and not p.startswith('-') and not p.endswith('-') for p in host.split('.')),
            'Fixed hostname required')
    require(type(value['port']) is int and 1 <= value['port'] <= 65535
            and type(value['timeout_seconds']) in (int, float) and 0 < value['timeout_seconds'] <= 120,
            'Finite endpoint bound required')
    require_digest(value['ca_sha256'])


def validate(value):
    require(type(value) is dict and set(value) == {'schema', 'binding_id', 'request_sha256', 'release_sha256',
        'role', 'deployment', 'token_sha256', 'start_endpoint', 'report_endpoint', 'ca_pem', 'publication_release',
        'expires_at', 'cuda_visible_devices', 'timeout_seconds', 'qualification_evidence_sha256'},
        'Closed language enrollment required')
    require(value['schema'] == 'language-modal-enrollment/1' and len(canonical_json(value)) <= MAX_ENROLLMENT,
            'Bounded enrollment required')
    p = prefix(value['binding_id'])
    require(value['role'] == ('writer' if p == WRITER else 'reader'), 'Role differs')
    for key in ('request_sha256', 'release_sha256', 'token_sha256', 'qualification_evidence_sha256'):
        require_digest(value[key])
    dep = value['deployment']
    require(type(dep) is dict and set(dep) == DEPLOYMENT_FIELDS
            and all(type(v) is str and 0 < len(v) <= 512 for v in dep.values()), 'Deployment required')
    require_digest(dep['account_scope_sha256']); require_digest(dep['worker_release_sha256'])
    _id(dep['function_id'], 'fu')
    require(dep['worker_release_sha256'] == value['release_sha256'], 'Release differs')
    endpoint(value['start_endpoint']); endpoint(value['report_endpoint'])
    require(type(value['ca_pem']) is str and 0 < len(value['ca_pem']) <= 256 * 1024
            and hashlib.sha256(value['ca_pem'].encode('ascii')).hexdigest()
            == value['start_endpoint']['ca_sha256'] == value['report_endpoint']['ca_sha256'], 'Exact TLS root required')
    require(type(value['expires_at']) is int and type(value['timeout_seconds']) is int
            and 1 <= value['timeout_seconds'] <= 86400, 'Explicit lifetime required')
    visibility = value['cuda_visible_devices']
    require(visibility is None or type(visibility) is str and 0 < len(visibility) <= 512
            and re.fullmatch(r'[A-Za-z0-9_.,/\-]+', visibility),
            'Explicit GPU visibility required')
    verify_release(value['publication_release'], digest(value['publication_release']))
    return json.loads(canonical_json(value))


def parse(raw, maximum):
    require(type(raw) is bytes and 0 < len(raw) <= maximum, 'Bounded canonical JSON required')
    value = _json(raw)
    require(canonical_json(value) == raw, 'Canonical JSON required')
    return value


def payload(enrollment):
    # No bearer, paths, arbitrary code or caller-selected provider IDs on wire.
    return canonical_json(dict(schema='language-modal-call/1', binding_id=enrollment['binding_id'],
        enrollment_sha256=digest(enrollment), request_sha256=enrollment['request_sha256'],
        release_sha256=enrollment['release_sha256']))


def _bound(runtime, connection, enrollment):
    value = runtime._meta(connection, prefix(enrollment['binding_id']) + enrollment['binding_id'])
    require(value is not None and value['request']['request_sha256'] == enrollment['request_sha256']
            and digest(value['release']) == enrollment['release_sha256']
            and value['release']['image'] == enrollment['deployment']['image']
            and value['token_sha256'] == enrollment['token_sha256']
            and value['expires_at'] == enrollment['expires_at']
            and value['request']['resources']['timeout_seconds'] == enrollment['timeout_seconds']
            and runtime._meta(connection, SHARED_ATTEMPT + value['request']['binding']['attempt_id'])
            == enrollment['binding_id'], 'Original admission differs')
    from .language_read import validate_visibility
    validate_visibility(value['request']['route'], enrollment['cuda_visible_devices'])
    return value


def load(runtime, connection, binding_id, *, active=True):
    record = runtime._meta(connection, ENROLLMENT + binding_id)
    require(record is not None and set(record) == {'enrollment', 'enrollment_sha256', 'sources', 'binding_sha256'},
            'Explicit installed language enrollment required')
    value = validate(record['enrollment'])
    require(record['enrollment_sha256'] == digest(value) and value['binding_id'] == binding_id
            and record['sources'] == sources(), 'Installed language enrollment changed')
    bound = _bound(runtime, connection, value)
    require(record['binding_sha256'] == digest(dict(bound, grant=None)), 'Original private binding changed')
    if active: require(time.time() < value['expires_at'], 'Language enrollment expired')
    return record, bound


class LanguageDispatchEnrollmentV1:
    def __init__(self, runtime):
        require(type(runtime) is Runtime, 'Exact Runtime required')
        self.runtime = runtime

    def install(self, enrollment, *, expected_enrollment_sha256, expected_sources, expected_head, command_id):
        """Trusted director-only install, never ordinary HTTP or evidence creation.

        Evidence must qualify the fixed deployed entry's SDK context IDs and
        exclusive Secret custody. This is NOT independent provider attestation.
        Existing admission/budget/parent prerequisites remain mandatory.
        """
        enrollment = validate(enrollment); require_digest(expected_enrollment_sha256)
        require(digest(enrollment) == expected_enrollment_sha256 and expected_sources == sources(),
                'Explicit reviewed enrollment/source pins required')
        def action(c):
            require(sources() == expected_sources, 'Dispatch source changed')
            bound = _bound(self.runtime, c, enrollment)
            require(bound['grant'] is None and self.runtime._meta(c, SEND + enrollment['binding_id']) is None,
                    'Already consumed; no deployment replacement or resend')
            current_claim(self.runtime, c, request=bound['request'], release=bound['release'],
                          command=bound['command'], expires_at=bound['expires_at'])
            evidence = c.execute('SELECT * FROM artifacts WHERE sha256=?',
                                (enrollment['qualification_evidence_sha256'],)).fetchone()
            require(evidence is not None and evidence['purpose'] == evidence['visibility'] == 'private_continuation'
                    and 0 < evidence['size_bytes'] <= 1024**2, 'Private external qualification evidence required')
            from .language_send_readback import _private
            _private(self.runtime, c, enrollment['qualification_evidence_sha256'], 1024**2)
            require(self.runtime._meta(c, ENROLLMENT + enrollment['binding_id']) is None, 'Enrollment already installed')
            record = dict(enrollment=enrollment, enrollment_sha256=digest(enrollment), sources=sources(),
                          binding_sha256=digest(bound))
            c.execute('INSERT INTO meta VALUES(?,?)', (ENROLLMENT + enrollment['binding_id'], canonical_json(record).decode()))
            return dict(binding_id=enrollment['binding_id'], enrollment_sha256=digest(enrollment),
                        accepted=False, provider_attested=False, dispatch_authorized=False)
        return self.runtime._mutate('language.modal.enrollment_installed',
            dict(binding_id=enrollment['binding_id'], enrollment_sha256=digest(enrollment)), action,
            expected_head=expected_head, command_id=command_id)


def exact_wire(enrollment):
    return prepare_send(enrollment['deployment']['function_id'], payload(enrollment))
