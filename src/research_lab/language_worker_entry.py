"""Fixed writer/reader composition: execute once, publish once, return report bytes.

Trusted deployment supplies private configuration and both independent pins.
This is not a network admission endpoint or a Modal dispatcher. Runtime/container
isolation, authenticated grants and durable mounts remain deployment duties.
Any recorded intent or ambiguous publication outcome prohibits re-execution.
"""
import hashlib
import os
from pathlib import Path

from .contracts import digest, require, require_digest
from .remote_completion_client import _open_workspace, _read, _write_new, _private_dir
from .remote_worker_http import _json
from .language_publication_release import verify_release
from .language_report_client import LanguageReportClient
from .language_start_delivery import validate_delivery as validate_writer
from .language_reader_delivery import validate_delivery as validate_reader
from .language_write import execute as write_execute
from .language_read import execute as read_execute, validate_visibility
from .language_publish import execute as publish_execute

ENTRY_INTENT='language-worker-entry-intent-v1.json'


def _fence_attempt(grant,configuration_root,role,input_sha256,scope_sha256):
    """Shared durable fence; different config directories cannot race one grant."""
    binding=grant['delivery']['request']['binding']
    root=_open_workspace(grant['delivery']['enrollment']['scratch_root'])
    try:
        try: os.mkdir(binding['execution_id'],mode=0o700,dir_fd=root); os.fsync(root)
        except FileExistsError: pass
        parent=os.open(binding['execution_id'],os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=root)
        try:
            _private_dir(os.fstat(parent))
            _write_new(parent,'language-entry-'+binding['attempt_id']+'.json',
                dict(schema='language-attempt-entry-fence/1',binding_id=grant['binding_id'],role=role,
                    input_sha256=input_sha256,scope_sha256=scope_sha256,
                    configuration_root=str(configuration_root),retry_authorized=False))
        finally: os.close(parent)
    finally: os.close(root)


def execute_once(configuration_root, *, role, expected_input_sha256, expected_scope_sha256):
    require(role in ('writer','reader'), 'Fixed language role required')
    require_digest(expected_input_sha256); require_digest(expected_scope_sha256)
    root=_open_workspace(configuration_root)
    try:
        inputs=_json(_read(root,role+'-input.json',limit=5*1024**2))
        fields={'grant','pins','source_release'} | ({'cuda_visible_devices'} if role=='reader' else set())
        require(type(inputs) is dict and set(inputs)==fields
            and digest(inputs)==expected_input_sha256, 'Exact original worker input required')
        verify_release(inputs['source_release'],digest(inputs['source_release']))
        grant=inputs['grant']
        resolved=(validate_writer if role=='writer' else validate_reader)(grant,**inputs['pins'])
        if role=='reader':
            validate_visibility(grant['delivery']['request']['route'],inputs['cuda_visible_devices'])
        settings=_json(_read(root,'publication-config.json',limit=1024**2))
        require(type(settings) is dict and set(settings)=={'scope','ca_pem','token'},
            'Exact private publication configuration required')
        scope=settings['scope']
        require(type(scope) is dict and set(scope)=={'schema','binding_id','request_sha256',
            'remote_job_id','remote_invocation_id','max_report_bytes','workspace','endpoint',
            'publication_release','publication_release_sha256'}
            and digest(scope)==expected_scope_sha256
            and scope['schema']=='language-publication-scope/1', 'Exact publication scope required')
        verify_release(scope['publication_release'],scope['publication_release_sha256'])
        require(all(scope[k]==grant[k] for k in ('binding_id','request_sha256',
            'remote_job_id','remote_invocation_id')), 'Publication scope differs from worker grant')
        require(type(scope['max_report_bytes']) is int and 0<scope['max_report_bytes']<=min(
            grant['delivery']['request']['resources']['receipt_bytes'],1024**2), 'Publication bound differs')
        endpoint=scope['endpoint']
        require(type(endpoint) is dict and set(endpoint)=={'host','port','ca_sha256','timeout_seconds'}
            and type(settings['ca_pem']) is str, 'Exact publication endpoint required')
        # Constructor validates TLS trust and scoped token without network I/O.
        LanguageReportClient(host=endpoint['host'],port=endpoint['port'],
            ca_pem=settings['ca_pem'].encode('ascii'),expected_ca_sha256=endpoint['ca_sha256'],
            binding_id=scope['binding_id'],token=settings['token'],timeout_seconds=endpoint['timeout_seconds'])
        path=scope['workspace']
        require(type(path) is str and Path(path).is_absolute()
            and str(Path(path))==path and '..' not in Path(path).parts,
            'Canonical private publication workspace required')
        attempt=(Path(resolved['output_root']).parent if role=='writer'
            else Path(resolved['invocation_root']))
        require(path==str(attempt/'report-custody'),'Publication workspace differs from admitted attempt')
        # Never precreate the attempt: trainer/supervisor consume it exclusively.
        scratch=_open_workspace(grant['delivery']['enrollment']['scratch_root'])
        os.close(scratch)
        try: os.lstat(attempt)
        except FileNotFoundError: pass
        else: raise ValueError('Attempt already recorded; reconcile original invocation')
        for name in (ENTRY_INTENT,'writer-command-intent.json','reader-command-intent.json','report-input.json'):
            try: os.stat(name,dir_fd=root,follow_symlinks=False)
            except FileNotFoundError: continue
            raise ValueError('Worker entry already recorded; reconcile original invocation')
        _fence_attempt(grant,configuration_root,role,expected_input_sha256,expected_scope_sha256)
        _write_new(root,ENTRY_INTENT,dict(schema='language-worker-entry-intent/1',role=role,
            binding_id=grant['binding_id'],input_sha256=expected_input_sha256,
            scope_sha256=expected_scope_sha256,retry_authorized=False))
    finally: os.close(root)
    execution=(write_execute if role=='writer' else read_execute)(configuration_root,expected_input_sha256)
    root=_open_workspace(configuration_root)
    try: raw=_read(root,'report-input.json',limit=scope['max_report_bytes'])
    finally: os.close(root)
    require(hashlib.sha256(raw).hexdigest()==execution['report_sha256'], 'Executed report differs')
    # Only after the fixed command created/consumed its admitted attempt root.
    parent=_open_workspace(attempt)
    try:
        os.mkdir('report-custody',mode=0o700,dir_fd=parent)
        os.fsync(parent)
    finally: os.close(parent)
    receipt=publish_execute(configuration_root,expected_scope_sha256)
    require(receipt['report_sha256']==execution['report_sha256'], 'Published report differs')
    root=_open_workspace(configuration_root)
    try: require(_read(root,'report-input.json',limit=scope['max_report_bytes'])==raw,'Report changed during publication')
    finally: os.close(root)
    return raw
