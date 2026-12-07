"""Prospective root-configured role bootstrap; no deployment or SDK client.

Root-owned installed configuration is trusted launch input, not independent
image attestation. Per-job private token + original coordinator start remain
required. This source family is distinct from the original sixteen-file worker.
"""
import hashlib
import os
from pathlib import Path
import re
import selectors
import stat
import subprocess
import sys
import tempfile
import time

from .contracts import canonical_json, digest, require
from . import modal_tiny_worker as original
from .remote_tiny_client import source_fingerprints as numerical_sources
from .role_endpoint_contracts_v1 import validate_profile, validate_envelope
from .role_scoped_tls_client_v1 import RoleScopedTLSClient, source_fingerprints as client_sources
from .remote_tiny_client import run_tiny_once
from .remote_tls_transport import publish_completion_v2_tls_once

REFUSAL = "Fixed role worker refused; reconcile original invocation, never resend"
RELEASE_PATH = Path('/opt/research-lab/fixed-role-release-v1.json')
PROFILE_PATH = Path('/opt/research-lab/fixed-role-profile-v1.json')
MAX_CONFIG = 256 * 1024
MAX_INVOCATION = 1024 * 1024
MAX_PACKET = 2 * 1024 * 1024


def source_fingerprints():
    """Finite entrypoint/helper family; full installed-image closure is separate."""
    values = original.source_fingerprints()
    values.update({k if k.startswith('research_lab/') else 'research_lab/' + k: v
                   for k, v in client_sources().items()})
    values['research_lab/fixed_role_worker_v1.py'] = hashlib.sha256(
        original._read(Path(__file__), MAX_INVOCATION)).hexdigest()
    return values


def _signature(value):
    return tuple(getattr(value, name) for name in ('st_dev','st_ino','st_mode','st_nlink',
        'st_uid','st_gid','st_size','st_mtime_ns','st_ctime_ns'))


def _installed(path):
    """No-follow anchored root ancestry, exact root-owned444 regular file.

    Trusted exclusive image/launch administration, not hostile-root resistance.
    FDs remain held through final named identity revalidation; no repairs/writes.
    """
    require(path.is_absolute() and '..' not in path.parts, REFUSAL)
    owned=[]; primary=None
    try:
        fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW);owned.append(fd)
        chain=[]
        for name in path.parts[1:-1]:
            before=os.fstat(fd)
            require(stat.S_ISDIR(before.st_mode) and before.st_uid==0 and not before.st_mode&0o022,REFUSAL)
            child=os.open(name,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            owned.append(child);chain.append((fd,name,child));fd=child
        parent=os.fstat(fd)
        require(stat.S_ISDIR(parent.st_mode) and parent.st_uid==0 and not parent.st_mode&0o022,REFUSAL)
        file=os.open(path.name,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd);owned.append(file)
        before=os.fstat(file)
        require(stat.S_ISREG(before.st_mode) and before.st_uid==0 and before.st_gid==0
            and before.st_nlink==1 and stat.S_IMODE(before.st_mode)==0o444
            and 0<before.st_size<=MAX_CONFIG,REFUSAL)
        raw=bytearray()
        while len(raw)<=MAX_CONFIG:
            part=os.read(file,min(65536,MAX_CONFIG+1-len(raw)))
            if not part:break
            raw.extend(part)
        require(len(raw)==before.st_size and _signature(before)==_signature(os.fstat(file))
            and _signature(before)==_signature(os.stat(path.name,dir_fd=fd,follow_symlinks=False)),REFUSAL)
        # Recheck custody, not merely equality of two current views: both the
        # held directory and its name can agree after an ownership/mode change.
        for directory in owned[:-1]:
            current=os.fstat(directory)
            require(stat.S_ISDIR(current.st_mode) and current.st_uid==0
                and not current.st_mode&0o022,REFUSAL)
        for parent,name,child in chain:
            require(_signature(os.fstat(child))==_signature(os.stat(name,dir_fd=parent,follow_symlinks=False)),REFUSAL)
        return bytes(raw)
    except BaseException as error:
        primary=error
        raise
    finally:
        failures=[]
        for fd in reversed(owned):
            try:os.close(fd)
            except BaseException as error:failures.append(error)
        if primary is None and failures:
            controls=[e for e in failures if not isinstance(e,Exception)]
            raise (controls or failures)[0]
        if isinstance(primary,Exception):
            controls=[e for e in failures if not isinstance(e,Exception)]
            if controls:raise controls[0] from None


def configuration():
    """Read only the two fixed installed public files; never a per-call path."""
    release_blob=_installed(RELEASE_PATH);profile_blob=_installed(PROFILE_PATH)
    require(_installed(RELEASE_PATH)==release_blob,REFUSAL)
    return release_blob,profile_blob


def validate_bootstrap(release_blob, profile_blob, invocation_blob, *, call_id, input_id):
    require(sys.version_info[:2]==(3,12),REFUSAL)
    release=original._json(release_blob,MAX_CONFIG)
    original._fields(release,{'schema','profile_document_sha256','deployment_identity_sha256','source_sha256'})
    require(release['schema']=='fixed-role-installed-release/1',REFUSAL)
    original._sha(release['profile_document_sha256']);original._sha(release['deployment_identity_sha256'])
    require(hashlib.sha256(profile_blob).hexdigest()==release['profile_document_sha256']
        and release['source_sha256']==source_fingerprints(),REFUSAL)
    document=original._json(profile_blob,MAX_CONFIG)
    original._fields(document,{'schema','profile','ca_pem'})
    require(document['schema']=='fixed-role-installed-profile/1'
        and type(document['ca_pem']) is str and 0<len(document['ca_pem'])<=8192,REFUSAL)
    profile=validate_profile(document['profile'],expected_sha256=digest(document['profile']))
    require(profile['client_sources']==client_sources() and profile['worker_sources']==numerical_sources()
        and hashlib.sha256(document['ca_pem'].encode('ascii')).hexdigest()==profile['endpoint']['ca_sha256'],REFUSAL)
    for value,prefix in ((call_id,'fc'),(input_id,'in')):
        require(type(value) is str and re.fullmatch(prefix+r'-[A-Za-z0-9_-]{1,116}',value),REFUSAL)
    value=original._json(invocation_blob,MAX_INVOCATION)
    envelope=validate_envelope(value,profile=profile,expected_profile_sha256=digest(profile),expected_sha256=digest(value))
    require(envelope['deployment_identity_sha256']==release['deployment_identity_sha256'],REFUSAL)
    client=RoleScopedTLSClient(profile=profile,expected_profile_sha256=digest(profile),envelope=envelope,
        expected_envelope_sha256=digest(envelope),ca_pem=document['ca_pem'].encode('ascii'),
        remote_job_id=call_id,remote_invocation_id=input_id)
    return release,document,envelope,client


def _cleanup(primary, actions):
    failures=[]
    for action in actions:
        try:action()
        except BaseException as error:failures.append(error)
    controls=[e for e in failures if not isinstance(e,Exception)]
    if primary is None and failures:raise (controls or failures)[0]
    if isinstance(primary,Exception) and controls:raise controls[0] from None


def _run_child(packet, *, timeout):
    require(type(packet) is bytes and 0<len(packet)<=MAX_PACKET
        and type(timeout) is int and 0<timeout<=3600,REFUSAL)
    workspace=tempfile.mkdtemp(prefix='research-lab-role-',dir='/tmp')
    # Original environment has no credentials, proxy, PYTHONPATH or home.
    process=subprocess.Popen([sys.executable,'-I','-B','-m','research_lab.fixed_role_worker_v1','--child'],
        stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,
        cwd=workspace,env=original._environment(),start_new_session=True,close_fds=True)
    selector=None;primary=None
    try:
        selector=selectors.DefaultSelector();offset=0;output=bytearray()
        deadline=time.monotonic()+timeout
        for stream,event in ((process.stdin,selectors.EVENT_WRITE),(process.stdout,selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(),False);selector.register(stream,event)
        while selector.get_map():
            remaining=deadline-time.monotonic();require(remaining>0,REFUSAL)
            for key,_ in selector.select(min(.1,remaining)):
                stream=key.fileobj
                if stream is process.stdin:
                    offset+=os.write(stream.fileno(),packet[offset:offset+65536])
                    if offset==len(packet):selector.unregister(stream);stream.close()
                else:
                    part=os.read(stream.fileno(),original.MAX_RETURN+1-len(output))
                    output.extend(part);require(len(output)<=original.MAX_RETURN,REFUSAL)
                    if not part:selector.unregister(stream);stream.close()
        require(process.wait(timeout=max(.001,deadline-time.monotonic()))==0
            and time.monotonic()<=deadline,REFUSAL)
        return bytes(output)
    except BaseException as error:
        primary=error;raise
    finally:
        actions=[lambda:original._kill(process)]
        if selector is not None:actions.append(selector.close)
        actions.extend(stream.close for stream in (process.stdin,process.stdout) if not stream.closed)
        _cleanup(primary,actions)


def modal_worker(invocation: bytes) -> bytes:
    """Prospective SDK target; real IDs read from the original fixed SDK API.

    No client creation, remote dispatch, discovery or token environment lookup.
    Root configuration is not itself a current coordinator start authorization.
    """
    try:
        require(type(invocation) is bytes and 0<len(invocation)<=MAX_INVOCATION,REFUSAL)
        release_blob,profile_blob=configuration()
        call_id,input_id=original._modal_ids()
        release,document,envelope,_=validate_bootstrap(release_blob,profile_blob,invocation,
            call_id=call_id,input_id=input_id)
        packet=canonical_json(dict(schema='fixed-role-child/1',invocation=invocation.decode('utf-8'),
            installed_release_sha256=hashlib.sha256(release_blob).hexdigest(),
            installed_profile_sha256=hashlib.sha256(profile_blob).hexdigest(),call_id=call_id,input_id=input_id))
        result=_run_child(packet,timeout=document['profile']['resources']['timeout_seconds'])
        require(configuration()==(release_blob,profile_blob) and release['source_sha256']==source_fingerprints(),REFUSAL)
        return original._return(result,envelope)
    except Exception:
        raise original.ContractError(REFUSAL) from None


def _child(packet):
    require(sys.platform=='linux' and not any(n in sys.modules for n in ('numpy','torch','modal')),REFUSAL)
    value=original._json(packet,MAX_PACKET)
    original._fields(value,{'schema','invocation','installed_release_sha256','installed_profile_sha256','call_id','input_id'})
    require(value['schema']=='fixed-role-child/1' and type(value['invocation']) is str,REFUSAL)
    release_blob,profile_blob=configuration()
    require(hashlib.sha256(release_blob).hexdigest()==value['installed_release_sha256']
        and hashlib.sha256(profile_blob).hexdigest()==value['installed_profile_sha256'],REFUSAL)
    release,document,envelope,client=validate_bootstrap(release_blob,profile_blob,value['invocation'].encode('utf-8'),
        call_id=value['call_id'],input_id=value['input_id'])
    original._limits(document['profile']['resources'])
    # Original runner checks actual torch runtime after authenticated raw inputs,
    # BEFORE tensor loading/training; no pre-grant runtime attestation is claimed.
    workspace=Path.cwd()/'work'
    result=run_tiny_once(client,expected_release_sha256=digest(envelope['release']),
        image_identity=document['profile']['image'],workspace=workspace)
    require(result['completed'] is True and result['accepted'] is False,REFUSAL)
    answer=publish_completion_v2_tls_once(client.completion_client,workspace=workspace,expected_release=envelope['release'])
    require(answer['evidence_complete'] is True and answer['unresolved_conflict'] is False
        and configuration()==(release_blob,profile_blob) and release['source_sha256']==source_fingerprints(),REFUSAL)
    result=dict(schema_version=1,binding_id=client.identity['binding_id'],
        request_sha256=envelope['request']['request_sha256'],release_sha256=digest(envelope['release']),
        **{k:answer[k] for k in ('custody_receipt_sha256','worker_request_sha256','manifest_sha256')})
    return original._return(canonical_json(result),envelope)


def main():
    try:
        require(sys.argv[1:]==['--child'],REFUSAL)
        result=_child(sys.stdin.buffer.read(MAX_PACKET+1))
        require(sys.stdout.buffer.write(result)==len(result),REFUSAL)
        sys.stdout.buffer.flush();return 0
    except BaseException:
        return 1  # Never expose private frames/packets/diagnostics to SDK stdout.


if __name__=='__main__':
    raise SystemExit(main())
