"""Fixed nonserialized Modal bytes entry -> fresh installed language worker.

No deployment or SDK client is created. The immutable image supplies enrollment
at ENROLLMENT_PATH and one binding-scoped Secret in TOKEN_ENV. Actual SDK context
IDs, never payload IDs, identify the start. This SDK context is not cryptographic
attestation: qualified account/function/source and nondelegated Secret custody
remain external prerequisites. Container mounts/resources are the OS boundary.
"""
import hashlib
import importlib.metadata
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time

from .contracts import ContractError, canonical_json, digest, require
from . import language_modal_contract_v1 as contract
from .language_start_transport_v1 import LanguageStartClientV1, checked_reply

ENROLLMENT_PATH = Path('/opt/research-lab/modal-language-enrollment.json')
TOKEN_ENV = 'RESEARCH_LAB_LANGUAGE_TOKEN'
MAX_INPUT, MAX_REPORT = 1024**2, 1024**2
CONTEXT_SHA256 = '018acd4111c75c4a97d8cc0c7fccf17a52999d87f6e5113f07e3512d67fdde7f'
REFUSAL = 'Language Modal entry refused; retain original invocation, never resend'


def _read(path, maximum):
    # Parent tree is an externally qualified immutable image/config mount.
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    primary = None
    try:
        before = os.fstat(fd)
        require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1 and not before.st_mode & 0o022
                and 0 < before.st_size <= maximum, REFUSAL)
        raw = bytearray()
        while len(raw) <= maximum:
            part = os.read(fd, min(65536, maximum + 1 - len(raw)))
            if not part: break
            raw.extend(part)
        after = os.fstat(fd); named = os.stat(path, follow_symlinks=False)
        fields = ('st_dev', 'st_ino', 'st_mode', 'st_nlink', 'st_uid', 'st_gid', 'st_size', 'st_mtime_ns', 'st_ctime_ns')
        require(len(raw) == before.st_size and all(getattr(before, k) == getattr(after, k) == getattr(named, k) for k in fields), REFUSAL)
        return bytes(raw)
    except BaseException as error: primary = error; raise
    finally:
        try: os.close(fd)
        except BaseException as cleanup:
            if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception): raise


def _modal_ids():
    require(importlib.metadata.version('modal') == '1.4.2', REFUSAL)
    from modal._runtime import execution_context as context
    require(hashlib.sha256(_read(Path(context.__file__), 1024**2)).hexdigest() == CONTEXT_SHA256, REFUSAL)
    require(context.is_local() is False, REFUSAL)
    call_id, input_id = context.current_function_call_id(), context.current_input_id()
    contract._id(call_id, 'fc'); contract._id(input_id, 'in')
    return call_id, input_id


def _validate(raw, enrollment, token, call_id, input_id):
    require(sys.version_info[:2] == (3, 12), REFUSAL)
    enrollment = contract.validate(enrollment)
    require(type(raw) is bytes and 0 < len(raw) <= 4096
            and raw == contract.payload(enrollment) and time.time() < enrollment['expires_at'], REFUSAL)
    contract._id(call_id, 'fc'); contract._id(input_id, 'in')
    client = LanguageStartClientV1(enrollment, token=token)
    return enrollment, client


def _environment(enrollment):
    # No ambient config, Modal credentials, proxies, PYTHONPATH or other Secrets.
    return dict(PATH=os.defpath, LANG='C.UTF-8', LC_ALL='C.UTF-8', PYTHONDONTWRITEBYTECODE='1',
                OMP_NUM_THREADS='1', OPENBLAS_NUM_THREADS='1', MKL_NUM_THREADS='1',
                CUDA_VISIBLE_DEVICES=enrollment['cuda_visible_devices'] or '',
                HF_HUB_OFFLINE='1', TRANSFORMERS_OFFLINE='1')


def _kill(process):
    # Exclusive Popen custody: do not signal a PGID after wait/poll has reaped
    # its leader. Descendants of a completed leader need container/cgroup
    # teardown; the old numeric PGID is not a retained process identity.
    if process.poll() is not None: return
    try: os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError: pass
    process.wait(timeout=5)


def _run_child(blob, enrollment):
    require(type(blob) is bytes and 0 < len(blob) <= MAX_INPUT, REFUSAL)
    root = tempfile.mkdtemp(prefix='research-lab-language-', dir='/tmp')
    # Keep private evidence until disposable container teardown, including failure.
    process = selector = primary = None
    try:
        process = subprocess.Popen([sys.executable, '-I', '-B', '-m', 'research_lab.language_modal_entry_v1', '--child'],
            cwd=root, env=_environment(enrollment), stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, start_new_session=True, close_fds=True)
        selector = selectors.DefaultSelector(); offset = 0; output = bytearray()
        deadline = time.monotonic() + enrollment['timeout_seconds']
        for stream, event in ((process.stdin, selectors.EVENT_WRITE), (process.stdout, selectors.EVENT_READ)):
            os.set_blocking(stream.fileno(), False); selector.register(stream, event)
        while selector.get_map():
            require(time.monotonic() < deadline, REFUSAL)
            for key, _ in selector.select(min(.1, max(.001, deadline - time.monotonic()))):
                stream = key.fileobj
                if stream is process.stdin:
                    offset += os.write(stream.fileno(), blob[offset:offset + 65536])
                    if offset == len(blob): selector.unregister(stream); stream.close()
                else:
                    part = os.read(stream.fileno(), min(65536, MAX_REPORT + 1 - len(output)))
                    output.extend(part); require(len(output) <= MAX_REPORT, REFUSAL)
                    if not part: selector.unregister(stream); stream.close()
        require(process.wait(timeout=max(.001, deadline - time.monotonic())) == 0 and time.monotonic() <= deadline, REFUSAL)
        return bytes(output)
    except BaseException as error: primary = error; raise
    finally:
        chosen = primary
        for cleanup in (lambda: _kill(process) if process else None, lambda: selector.close() if selector else None,
                        lambda: process.stdin.close() if process else None,
                        lambda: process.stdout.close() if process else None):
            try: cleanup()
            except BaseException as error:
                if chosen is None or isinstance(chosen, Exception) and not isinstance(error, Exception): chosen = error
        if chosen is not primary: raise chosen


def _report(raw, enrollment, call_id, input_id):
    from .language_completion import parse_report as writer
    from .language_reader_completion import parse_report as reader
    value = (writer if enrollment['role'] == 'writer' else reader)(raw)
    require(value['binding_id'] == enrollment['binding_id'] and value['request_sha256'] == enrollment['request_sha256']
            and value['remote_job_id'] == call_id and value['remote_invocation_id'] == input_id, REFUSAL)
    return raw


def modal_language_worker(payload: bytes) -> bytes:
    """Public deployment target: fixed bytes in/out, no caller identity kwargs."""
    try:
        token = os.environ.pop(TOKEN_ENV, None)
        enrollment = contract.parse(_read(ENROLLMENT_PATH, contract.MAX_ENROLLMENT), contract.MAX_ENROLLMENT)
        call_id, input_id = _modal_ids()
        enrollment, _ = _validate(payload, enrollment, token, call_id, input_id)
        private = canonical_json(dict(payload=payload.decode('ascii'), enrollment=enrollment,
                                      token=token, call_id=call_id, input_id=input_id))
        raw = _run_child(private, enrollment)
        contract.validate(enrollment)
        return _report(raw, enrollment, call_id, input_id)
    except Exception:
        # Generic public message with chained display suppressed. Python still
        # retains __context__ and frame locals: SDK traceback/local serialization
        # must be separately qualified not to disclose scoped credentials.
        raise ContractError(REFUSAL) from None


def _child(blob):
    from .remote_completion_client import _open_workspace, _write_new
    from .language_worker_entry import execute_once
    value = contract.parse(blob, MAX_INPUT)
    require(type(value) is dict and set(value) == {'payload', 'enrollment', 'token', 'call_id', 'input_id'}
            and type(value['payload']) is str, REFUSAL)
    enrollment, client = _validate(value['payload'].encode('ascii'), value['enrollment'], value['token'],
                                   value['call_id'], value['input_id'])
    # A child retry cannot obtain a second grant; the coordinator's durable
    # original admission is the fence, not this temporary configuration path.
    answer = client.start(value['call_id'], value['input_id'])
    pins = checked_reply(answer, enrollment, value['call_id'], value['input_id'])
    inputs = dict(grant=answer['grant'], pins=pins, source_release=enrollment['publication_release'])
    if enrollment['role'] == 'reader': inputs['cuda_visible_devices'] = enrollment['cuda_visible_devices']
    root = Path.cwd() / 'configuration'; root.mkdir(mode=0o700)
    fd = _open_workspace(root)
    primary = None
    try:
        _write_new(fd, enrollment['role'] + '-input.json', inputs)
        _write_new(fd, 'publication-config.json', dict(scope=answer['scope'], ca_pem=enrollment['ca_pem'], token=value['token']))
    except BaseException as error: primary = error; raise
    finally:
        try: os.close(fd)
        except BaseException as cleanup:
            if primary is None or isinstance(primary, Exception) and not isinstance(cleanup, Exception): raise
    raw = execute_once(root, role=enrollment['role'], expected_input_sha256=digest(inputs),
                       expected_scope_sha256=answer['scope_sha256'])
    return _report(raw, enrollment, value['call_id'], value['input_id'])


def main():
    try:
        require(sys.argv[1:] == ['--child'], REFUSAL)
        result = _child(sys.stdin.buffer.read(MAX_INPUT + 1))
        sys.stdout.buffer.write(result); sys.stdout.buffer.flush()
        return 0
    except BaseException:
        return 1  # No child exception/log/credential frames forwarded to SDK.


if __name__ == '__main__': raise SystemExit(main())
