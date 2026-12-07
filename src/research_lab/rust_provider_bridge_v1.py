"""Fixed provider subprocess with separately versioned fixture/live transport.

The launcher owns the consumed start; this subprocess has no database authority.
Live credentials arrive only through an inherited one-use descriptor. Recovery
has no credential or transport path. Every durable output remains private.
"""
from __future__ import annotations

import base64
import binascii
import fcntl
import hashlib
from http.client import HTTPException
import json
import os
from pathlib import Path
import re
import secrets
import stat
import sys
import time
from collections.abc import Mapping

from .contracts import canonical_json
from . import providers as provider_transport
from .providers import FABLE, KIMI, ROUTES, PreparedRequest, ProviderAdapter, TransportResponse, provider_report_material

SOURCE_FILES = ("__init__.py", "contracts.py", "providers.py", "rust_provider_bridge_v1.py")
TRANSPORT_PROFILE = "fixed_fixture_v1"
LIVE_TRANSPORT_PROFILE = "live_http_once_v1"
CREDENTIAL_FD = 197
NORMALIZE_LOCK_FD = 198
MAX_CREDENTIAL = 4096
LIVE_RESPONSE_HEADERS = frozenset({"content-type", "date", "request-id", "x-request-id",
                                   "x-amzn-requestid", "retry-after"})
MAX_HEADER_VALUE = 4096
MAX_INPUT = 32 * 1024 * 1024
MAX_PRIVATE = 16 * 1024 * 1024
MAX_REQUEST = 4 * 1024 * 1024
MAX_METADATA = 64 * 1024
MAX_SOURCE = 4 * 1024 * 1024
MAX_INTERPRETER = 64 * 1024 * 1024
FIXTURE_CREDENTIAL = "fixed-fixture-credential-not-live"
_HASH = re.compile(r"[0-9a-f]{64}\Z")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,120}\Z")
_ACCOUNT = re.compile(r"[A-Za-z0-9_-]{1,120}\Z")
_CODE = re.compile(r"[a-z_]{1,100}\Z")
_BINDING = {"schema_version", "authority_generation", "execution_id", "attempt_id", "worker_id",
            "consumption_command_id", "consumption_sequence"}
_INPUT = {"schema_version", "execution_binding", "investigator_id", "investigator_request_version", "route",
          "request_base64", "request_sha256", "release", "fixture_base64", "timeout_seconds",
          "start_deadline_monotonic_ns"}
_RELEASE = {"schema_version", "adapter", "executable", "python", "interpreter_sha256", "source_sha256",
            "transport_profile", "fixture_sha256", "release_sha256"}
_LIVE_INPUT = (_INPUT - {"fixture_base64"}) | {"account_reference"}
_LIVE_RELEASE = (_RELEASE - {"fixture_sha256"}) | {"account_references"}
_FIXTURE = {"schema_version", "route", "request_sha256", "status", "headers", "body_base64",
            "delay_before_send_ms", "delay_after_ack_ms"}


class BridgeRefusal(ValueError):
    """Fixed codes only; no exception, credential or provider body text."""


def _need(condition, code):
    if not condition:
        raise BridgeRefusal(code)


def _sha(blob):
    return hashlib.sha256(blob).hexdigest()


def _fields(value, fields, code):
    _need(type(value) is dict and set(value) == fields, code)


def _hash(value):
    _need(type(value) is str and _HASH.fullmatch(value) is not None, "invalid_digest")


def _identifier(value):
    _need(type(value) is str and _ID.fullmatch(value) is not None, "invalid_identity")


def _integer(value, low, high, code):
    _need(type(value) is int and low <= value <= high, code)


def _json(blob, limit):
    _need(type(blob) is bytes and 0 < len(blob) <= limit, "document_bound")
    def pairs(items):
        result = {}
        for key, value in items:
            _need(key not in result, "duplicate_json_key")
            result[key] = value
        return result
    def constant(_):
        raise BridgeRefusal("nonfinite_json")
    try:
        value = json.loads(blob.decode("utf-8"), object_pairs_hook=pairs, parse_constant=constant)
        canonical_json(value)
    except (ValueError, TypeError, RecursionError, OverflowError):
        raise BridgeRefusal("invalid_json") from None
    pending = [(value, 0)]
    while pending:
        item, depth = pending.pop()
        _need(depth <= 64, "json_depth")
        if type(item) is dict:
            pending.extend((child, depth + 1) for child in item.values())
        elif type(item) is list:
            pending.extend((child, depth + 1) for child in item)
    return value


def _base64(value, maximum):
    _need(type(value) is str and len(value) <= ((maximum + 2) // 3) * 4, "base64_bound")
    try:
        blob = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError):
        raise BridgeRefusal("invalid_base64") from None
    _need(len(blob) <= maximum and base64.b64encode(blob).decode("ascii") == value, "base64_identity")
    return blob


def _read_path(path, maximum):
    descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= maximum
              and not (stat.S_IMODE(info.st_mode) & 0o022), "release_file_bound")
        blob = stream.read(maximum + 1)
        _need(len(blob) == info.st_size and len(blob) <= maximum, "release_file_changed")
        return blob


def capture_release(fixture_bytes: bytes) -> dict:
    """Describe this exact runtime/source/fixture; no credential or transport."""
    _fixture(fixture_bytes)
    executable = Path(sys.executable).resolve(strict=True)
    package = Path(__file__).resolve(strict=True).parent
    document = dict(schema_version=1, adapter="rust_provider_bridge_v1", executable=str(executable),
        python=sys.version, interpreter_sha256=_sha(_read_path(executable, MAX_INTERPRETER)),
        source_sha256={name: _sha(_read_path(package / name, MAX_SOURCE)) for name in SOURCE_FILES},
        transport_profile=TRANSPORT_PROFILE, fixture_sha256=_sha(fixture_bytes))
    return {**document, "release_sha256": _sha(canonical_json(document))}


def _accounts(value):
    _need(type(value) is dict and 1 <= len(value) <= len(ROUTES)
          and set(value) <= set(ROUTES), "account_routes")
    for reference in value.values():
        _account(reference)
    return dict(value)


def _account(value):
    _need(type(value) is str and _ACCOUNT.fullmatch(value) is not None, "account_reference")


def capture_live_release(account_references: dict) -> dict:
    """Describe a pinned live boundary without credentials or network access."""
    accounts = _accounts(account_references)
    executable = Path(sys.executable).resolve(strict=True)
    package = Path(__file__).resolve(strict=True).parent
    document = dict(schema_version=2, adapter="rust_provider_bridge_v1", executable=str(executable),
        python=sys.version, interpreter_sha256=_sha(_read_path(executable, MAX_INTERPRETER)),
        source_sha256={name: _sha(_read_path(package / name, MAX_SOURCE)) for name in SOURCE_FILES},
        transport_profile=LIVE_TRANSPORT_PROFILE, account_references=accounts)
    return {**document, "release_sha256": _sha(canonical_json(document))}


def _live_release(document):
    _fields(document, _LIVE_RELEASE, "release_fields")
    _integer(document["schema_version"], 2, 2, "release_version")
    _need(document["adapter"] == "rust_provider_bridge_v1"
          and document["transport_profile"] == LIVE_TRANSPORT_PROFILE, "unsupported_transport_release")
    accounts = _accounts(document["account_references"])
    _fields(document["source_sha256"], set(SOURCE_FILES), "release_source_closure")
    for value in (*document["source_sha256"].values(), document["interpreter_sha256"],
                  document["release_sha256"]):
        _hash(value)
    _need(document == capture_live_release(accounts), "release_runtime_or_source_changed")


def _release(document, fixture_bytes):
    _fields(document, _RELEASE, "release_fields")
    _integer(document["schema_version"], 1, 1, "release_version")
    _need(document["adapter"] == "rust_provider_bridge_v1"
          and document["transport_profile"] == TRANSPORT_PROFILE, "unsupported_transport_release")
    _fields(document["source_sha256"], set(SOURCE_FILES), "release_source_closure")
    for value in (*document["source_sha256"].values(), document["interpreter_sha256"],
                  document["fixture_sha256"], document["release_sha256"]):
        _hash(value)
    _need(document == capture_release(fixture_bytes), "release_runtime_or_source_changed")


def _fixture(blob):
    value = _json(blob, MAX_INPUT)
    _fields(value, _FIXTURE, "fixture_fields")
    _integer(value["schema_version"], 1, 1, "fixture_version")
    _need(value["route"] in ROUTES, "fixture_route")
    _hash(value["request_sha256"])
    _integer(value["status"], 100, 599, "fixture_status")
    headers = value["headers"]
    _need(type(headers) is dict and len(headers) <= 256 and all(type(k) is str and type(v) is str
          for k, v in headers.items()), "fixture_headers")
    _need(len(canonical_json(dict(schema_version=1, status=value["status"], headers=headers))) <= MAX_METADATA,
          "fixture_metadata_bound")
    for name in ("delay_before_send_ms", "delay_after_ack_ms"):
        _integer(value[name], 0, 30000, "fixture_delay_bound")
    _base64(value["body_base64"], MAX_PRIVATE)
    return value


def _binding(value):
    fields = _BINDING
    if type(value) is dict and "operating_policy_sha256" in value:
        fields = fields | {"operating_policy_sha256"}
    _fields(value, fields, "binding_fields")
    if "operating_policy_sha256" in value:
        digest = value["operating_policy_sha256"]
        _hash(digest)
    _integer(value["schema_version"], 1, 1, "binding_version")
    for name in _BINDING - {"schema_version", "consumption_sequence"}:
        _identifier(value[name])
    _integer(value["consumption_sequence"], 1, (1 << 63) - 1, "binding_sequence")
    return value


def _input(blob):
    value = _json(blob, MAX_INPUT)
    _need(type(value) is dict, "input_fields")
    _integer(value.get("schema_version"), 1, 2, "input_version")
    live = value["schema_version"] == 2
    _fields(value, _LIVE_INPUT if live else _INPUT, "input_fields")
    _binding(value["execution_binding"])
    _identifier(value["investigator_id"])
    _integer(value["investigator_request_version"], 1, (1 << 63) - 1, "investigator_version")
    _need(value["route"] in ROUTES, "input_route")
    _hash(value["request_sha256"])
    request = _base64(value["request_base64"], MAX_REQUEST)
    _need(request and _sha(request) == value["request_sha256"], "request_identity")
    _integer(value["timeout_seconds"], 1, 7200, "timeout_bound")
    _integer(value["start_deadline_monotonic_ns"], 1, (1 << 63) - 1, "deadline_bound")
    if live:
        _account(value["account_reference"])
        _live_release(value["release"])
        _need(value["release"]["account_references"].get(value["route"]) == value["account_reference"],
              "account_route_binding")
        _validate_live_request(value, request)
        return value, request, None
    fixture_bytes = _base64(value["fixture_base64"], MAX_INPUT)
    fixture = _fixture(fixture_bytes)
    _need(fixture["route"] == value["route"] and fixture["request_sha256"] == value["request_sha256"],
          "fixture_request_binding")
    _release(value["release"], fixture_bytes)
    return value, request, fixture


def _open_directory(root):
    _need(isinstance(root, Path) and root.is_absolute() and ".." not in root.parts, "attempt_path")
    _need(root.resolve(strict=True) == root, "attempt_path_alias")
    descriptor = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        info = os.fstat(descriptor)
        _need(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o700, "attempt_not_private")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read(directory, name, maximum, *, empty=False):
    descriptor = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(descriptor, "rb") as stream:
        info = os.fstat(stream.fileno())
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and (0 if empty else 1) <= info.st_size <= maximum,
              "private_file_bound")
        blob = stream.read(maximum + 1)
        _need(len(blob) == info.st_size and len(blob) <= maximum, "private_file_changed")
        return blob


def _publish(directory, name, blob, maximum, *, identical=False):
    _need(type(blob) is bytes and len(blob) <= maximum, "publication_bound")
    if identical:
        try:
            previous = _read(directory, name, maximum, empty=True)
        except FileNotFoundError:
            pass
        else:
            _need(previous == blob, "existing_output_differs")
            return
    temporary = ".publish-" + secrets.token_hex(16)
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=directory)
    try:
        with os.fdopen(descriptor, "wb") as stream:
            stream.write(blob)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, name, src_dir_fd=directory, dst_dir_fd=directory, follow_symlinks=False)
        os.unlink(temporary, dir_fd=directory)
        os.fsync(directory)
    finally:
        try:
            os.unlink(temporary, dir_fd=directory)
        except FileNotFoundError:
            pass


def _lock(directory, *, inherited=False):
    descriptor = os.dup(NORMALIZE_LOCK_FD) if inherited else os.open(
        "activity.lock", os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        info = os.fstat(descriptor)
        expected = os.stat("activity.lock", dir_fd=directory, follow_symlinks=False)
        _need(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.getuid()
              and stat.S_IMODE(info.st_mode) == 0o600 and info.st_size == 0
              and (info.st_dev, info.st_ino) == (expected.st_dev, expected.st_ino), "activity_lock_identity")
        try:
            fcntl.flock(descriptor, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise BridgeRefusal("attempt_activity_locked") from None
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _attribution(packet):
    return dict(schema_version=1, execution_binding=packet["execution_binding"],
                request_sha256=packet["request_sha256"], release_sha256=packet["release"]["release_sha256"])


def _reference(blob):
    return dict(sha256=_sha(blob), size_bytes=len(blob))


def _fresh(packet):
    now = time.clock_gettime_ns(time.CLOCK_MONOTONIC)
    _need(0 <= now < packet["start_deadline_monotonic_ns"], "start_deadline_expired")


def _fixture_credential():
    # Deliberately does not read environment, a credential file or a service.
    return FIXTURE_CREDENTIAL


def _validate_live_request(packet, request):
    try:
        route = ROUTES[packet["route"]]
        ProviderAdapter(route).validate_prepared(PreparedRequest(route, request),
                                                 timeout=packet["timeout_seconds"])
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError, OverflowError):
        raise BridgeRefusal("invalid_live_request") from None


def _live_credential():
    """Consume only the launcher's one-use pipe, never environment or files.

    Closing releases the descriptor; Python objects are not claimed to be
    securely erased. The launcher closes the write end after its bounded write.
    """
    descriptor = CREDENTIAL_FD
    try:
        info = os.fstat(descriptor)
        _need(stat.S_ISFIFO(info.st_mode), "credential_channel")
        chunks = []
        size = 0
        while size <= MAX_CREDENTIAL:
            chunk = os.read(descriptor, MAX_CREDENTIAL + 1 - size)
            if not chunk:
                break
            chunks.append(chunk)
            size += len(chunk)
        _need(size <= MAX_CREDENTIAL, "credential_bound")
        token = b"".join(chunks)
        if token.endswith(b"\r\n"):
            token = token[:-2]
        elif token.endswith(b"\n"):
            token = token[:-1]
        _need(token and all(0x21 <= byte <= 0x7e for byte in token), "credential_format")
        return token.decode("ascii")
    except OSError:
        raise BridgeRefusal("credential_channel") from None
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass


def _live_headers(headers):
    """Drop unapproved response headers; never persist outgoing authorization."""
    _need(isinstance(headers, Mapping) and len(headers) <= 256, "response_headers_bound")
    result = {}
    for name, value in headers.items():
        _need(type(name) is str and len(name) <= 256, "response_header_name")
        lower = name.lower()
        if lower not in LIVE_RESPONSE_HEADERS:
            continue
        _need(lower not in result, "duplicate_response_header")
        _need(type(value) is str and len(value) <= MAX_HEADER_VALUE
              and all(0x20 <= ord(char) <= 0x7e for char in value), "response_header_value")
        result[lower] = value
    return result


def _live_metadata(response):
    _integer(response.status, 100, 599, "response_status")
    result = dict(schema_version=1, status=response.status, headers=_live_headers(response.headers))
    _need(len(canonical_json(result)) <= MAX_METADATA, "response_metadata_bound")
    return result


def _send_live(directory, packet, request):
    # Validation and freshness precede credential acquisition. The trusted Rust
    # launcher separately binds this private process to a consumed StartPermit.
    _validate_live_request(packet, request)
    _fresh(packet)
    credential = _live_credential()
    entered = False
    route = ROUTES[packet["route"]]

    def transport(endpoint, headers, body, timeout):
        nonlocal entered
        _fresh(packet)
        _need(not entered and endpoint == route.endpoint and body == request
              and type(timeout) is int and timeout == packet["timeout_seconds"], "transport_binding")
        expected = {"Content-Type": "application/json", "Accept": "application/json"}
        if route == FABLE:
            expected.update({"x-api-key": credential, "anthropic-version": "2023-06-01"})
        else:
            expected["Authorization"] = "Bearer " + credential
        _need(headers == expected, "live_credential_channel")
        entered = True
        _publish(directory, "transport-entered.json", canonical_json(_attribution(packet)), MAX_METADATA)
        # Exactly one fixed endpoint. http_once prohibits redirects, reads a
        # complete bounded body, and implements neither retries nor fallback.
        _fresh(packet)
        return provider_transport.http_once(endpoint, headers, body, timeout)

    try:
        return ProviderAdapter(route, transport=transport).send_once(
            PreparedRequest(route, request), credential=credential, timeout=packet["timeout_seconds"])
    finally:
        credential = None


def _send(directory, packet, request, fixture):
    if packet["schema_version"] == 2:
        return _send_live(directory, packet, request)
    _fresh(packet)
    credential = _fixture_credential()
    entered = False
    if fixture["delay_before_send_ms"]:
        time.sleep(fixture["delay_before_send_ms"] / 1000)
    route = ROUTES[packet["route"]]

    def transport(endpoint, headers, body, timeout):
        nonlocal entered
        _fresh(packet)
        _need(not entered and endpoint == route.endpoint and body == request
              and type(timeout) is int and timeout == packet["timeout_seconds"], "transport_binding")
        expected = {"Content-Type": "application/json", "Accept": "application/json"}
        if route == FABLE:
            expected.update({"x-api-key": FIXTURE_CREDENTIAL, "anthropic-version": "2023-06-01"})
        else:
            expected["Authorization"] = "Bearer " + FIXTURE_CREDENTIAL
        _need(headers == expected, "fixture_credential_channel")
        entered = True
        _publish(directory, "transport-entered.json", canonical_json(_attribution(packet)), MAX_METADATA)
        return TransportResponse(fixture["status"], dict(fixture["headers"]),
                                 _base64(fixture["body_base64"], MAX_PRIVATE))

    try:
        return ProviderAdapter(route, transport=transport).send_once(
            PreparedRequest(route, request), credential=credential, timeout=packet["timeout_seconds"])
    finally:
        credential = None  # Reference release only, not a memory-erasure claim.


def _ack(directory, packet, fixture):
    ack_bytes = _read(directory, "ack.json", MAX_METADATA)
    ack = _json(ack_bytes, MAX_METADATA)
    body = _read(directory, "response.body", MAX_PRIVATE, empty=True)
    transport_bytes = _read(directory, "transport.json", MAX_METADATA)
    if packet["schema_version"] == 2:
        metadata = _json(transport_bytes, MAX_METADATA)
        _fields(metadata, {"schema_version", "status", "headers"}, "transport_metadata_fields")
        _integer(metadata["schema_version"], 1, 1, "transport_metadata_version")
        expected_transport = _live_metadata(TransportResponse(metadata["status"], metadata["headers"], body))
    else:
        expected_transport = dict(schema_version=1, status=fixture["status"], headers=fixture["headers"])
        _need(body == _base64(fixture["body_base64"], MAX_PRIVATE), "fixture_ack_changed")
    _need(transport_bytes == canonical_json(expected_transport), "transport_metadata_changed")
    expected = {**_attribution(packet), "body": _reference(body), "transport": _reference(transport_bytes)}
    _need(ack == expected and ack_bytes == canonical_json(expected), "acknowledgement_binding")
    claim_bytes = _read(directory, "claim.json", MAX_METADATA)
    claim = _json(claim_bytes, MAX_METADATA)
    _fields(claim, set(_attribution(packet)) | {"input_sha256", "process_id"}, "claim_fields")
    _integer(claim["process_id"], 1, (1 << 31) - 1, "claim_process_identity")
    expected_claim = {**_attribution(packet), "input_sha256": _sha(_read(directory, "input.json", MAX_INPUT)),
                      "process_id": claim["process_id"]}
    _need(claim_bytes == canonical_json(expected_claim), "claim_binding")
    _need(_read(directory, "transport-entered.json", MAX_METADATA) == canonical_json(_attribution(packet)),
          "transport_entry_binding")
    return ack_bytes, TransportResponse(expected_transport["status"], expected_transport["headers"], body)


def _normalize(directory, packet, request, fixture):
    ack_bytes, response = _ack(directory, packet, fixture)
    report, continuation = provider_report_material(PreparedRequest(ROUTES[packet["route"]], request), response)
    _publish(directory, "normalized.json", report, MAX_PRIVATE, identical=True)
    if continuation is not None:
        _publish(directory, "continuation.json", continuation, MAX_PRIVATE, identical=True)
    else:
        _need("continuation.json" not in os.listdir(directory), "unexpected_continuation")
    result = {**_attribution(packet), "ack_sha256": _sha(ack_bytes), "report": _reference(report),
              "continuation": _reference(continuation) if continuation is not None else None}
    _publish(directory, "result.json", canonical_json(result), MAX_METADATA, identical=True)
    return json.loads(report)["outcome"]


def run_attempt(root: Path) -> str:
    directory = _open_directory(root)
    activity = None
    try:
        activity = _lock(directory)
        _need(set(os.listdir(directory)) == {"input.json", "activity.lock"}, "attempt_not_fresh")
        input_bytes = _read(directory, "input.json", MAX_INPUT)
        packet, request, fixture = _input(input_bytes)
        claim = {**_attribution(packet), "input_sha256": _sha(input_bytes), "process_id": os.getpid()}
        _publish(directory, "claim.json", canonical_json(claim), MAX_METADATA)
        response = _send(directory, packet, request, fixture)
        _need(isinstance(response, TransportResponse) and type(response.body) is bytes
              and len(response.body) <= MAX_PRIVATE, "response_body_bound")
        # Retain a bounded complete body even when its metadata cannot qualify.
        _publish(directory, "response.body", response.body, MAX_PRIVATE)
        transport = canonical_json(_live_metadata(response) if packet["schema_version"] == 2 else
                                   dict(schema_version=1, status=response.status, headers=dict(response.headers)))
        _publish(directory, "transport.json", transport, MAX_METADATA)
        ack = {**_attribution(packet), "body": _reference(response.body), "transport": _reference(transport)}
        _publish(directory, "ack.json", canonical_json(ack), MAX_METADATA)
        if fixture is not None and fixture["delay_after_ack_ms"]:
            time.sleep(fixture["delay_after_ack_ms"] / 1000)
        return _normalize(directory, packet, request, fixture)
    finally:
        if activity is not None:
            os.close(activity)  # No LOCK_UN: inherited references remain valid.
        os.close(directory)


def normalize_attempt(root: Path) -> str:
    """Explicit collection-only repair of normalized output; never calls _send."""
    directory = _open_directory(root)
    activity = None
    try:
        packet, request, fixture = _input(_read(directory, "input.json", MAX_INPUT))
        preliminary, _ = _ack(directory, packet, fixture)
        activity = _lock(directory, inherited=True)
        current, _ = _ack(directory, packet, fixture)
        _need(current == preliminary, "ack_changed_during_lock")
        return _normalize(directory, packet, request, fixture)
    finally:
        if activity is not None:
            os.close(activity)
        os.close(directory)


def main(argv=None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        _need(len(args) == 2 and args[0] in {"describe", "run", "normalize"}, "usage")
        if args[0] == "describe":
            print(canonical_json(capture_release(_read_path(Path(args[1]), MAX_INPUT))).decode())
            return 0
        outcome = run_attempt(Path(args[1])) if args[0] == "run" else normalize_attempt(Path(args[1]))
        print(canonical_json(dict(schema_version=1, status="result_written", outcome=outcome)).decode())
        return 0
    except BridgeRefusal as exc:
        code = str(exc) if _CODE.fullmatch(str(exc)) else "bridge_refused"
    except (OSError, HTTPException, ValueError, TypeError, KeyError, AttributeError, OverflowError, RecursionError):
        code = "bridge_refused"
    print(canonical_json(dict(schema_version=1, status="refused", diagnostic_code=code)).decode())
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
