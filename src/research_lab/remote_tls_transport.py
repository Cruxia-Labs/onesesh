"""Fixed-endpoint TLS successor for scoped worker byte custody only.

No deployment, provider/image attestation, compute, scientific acceptance or
billing authority. The frozen loopback protocols remain unchanged. A reviewed
worker/service release must separately include this module and its imported
closure: remote_tiny_client's original eight-file profile does not do so.
Socket/TLS deadlines do not make platform DNS resolution cancellable.
"""
from __future__ import annotations

import base64
from functools import wraps
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import socket
import ssl
import threading

from .contracts import ContractError, canonical_json, digest, require
from .remote_tiny_client import LoopbackWorkerClient, CONTROL_LIMIT
from .remote_worker_contracts import CAPS, validate_release
from .remote_worker_http import MAX_RESULT_BODY, _json
from .remote_completion_http import BODY_LIMIT
from .remote_completion_http_v2 import project_summary_v2
from .remote_completion_client import _open_workspace, _read, _verify, _write_new

REFUSAL = "TLS worker transport refused; reconcile original binding, do not resend"
MAX_CA_BYTES = 256 * 1024
_START = LoopbackWorkerClient.start
_CONTEXT = LoopbackWorkerClient.context
_INPUT = LoopbackWorkerClient.input
_PUBLISH = LoopbackWorkerClient.publish
_ROUTES = {
    "/v1/start": (frozenset(), CONTROL_LIMIT, 4096),
    "/v1/context": (frozenset(), 2 * CONTROL_LIMIT + 32, 4096),
    "/v1/input": (frozenset({"name"}), CAPS["file_bytes"], 4096),
    "/v1/result": (frozenset({"receipt", "blobs"}), CONTROL_LIMIT, MAX_RESULT_BODY),
    "/v2/completion": (frozenset({"request", "manifest"}), 4096, BODY_LIMIT),
}
_EFFECT_ROUTES = frozenset({"/v1/start", "/v1/result", "/v2/completion"})


def _safe(method):
    @wraps(method)
    def guarded(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise ContractError(REFUSAL) from None
    return guarded


class FixedTLSWorkerClient:
    """One immutable host/port/CA/binding; no proxies, redirects or retries.

    Trust roots are supplied bytes, never ambient OS/user stores or remote
    certificate discovery. Each request constructs its own verified TLS context.
    This object is a privileged transport capability, not a Python sandbox.
    """
    __slots__ = ("_settings", "_identity", "_token", "_start_used", "_lock", "_sent")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("TLS worker clients are closed")

    def __setattr__(self, name, value):
        # The reused start protocol consumes its local flag before sending.
        if name == "_start_used" and value is True:
            object.__setattr__(self, name, True)
            return
        raise AttributeError("TLS worker endpoint and credentials are immutable")

    @_safe
    def __init__(self, *, host, port, ca_pem, expected_ca_sha256, binding_id,
                 token, remote_job_id, remote_invocation_id, timeout_seconds=10):
        require(type(self) is FixedTLSWorkerClient and type(host) is str and len(host) <= 253
                and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", host)
                and all(1 <= len(part) <= 63 and not part.startswith("-") and not part.endswith("-")
                        for part in host.split(".")), REFUSAL)
        require(type(port) is int and 1 <= port <= 65535 and type(timeout_seconds) in (int, float)
                and 0 < timeout_seconds <= 120, REFUSAL)
        require(type(ca_pem) is bytes and 0 < len(ca_pem) <= MAX_CA_BYTES
                and type(expected_ca_sha256) is str and re.fullmatch(r"[a-f0-9]{64}", expected_ca_sha256)
                and hashlib.sha256(ca_pem).hexdigest() == expected_ca_sha256, REFUSAL)
        require(type(token) is str and re.fullmatch(r"[a-f0-9]{64}", token)
                and type(binding_id) is str and re.fullmatch(r"radm_[a-f0-9]{64}", binding_id), REFUSAL)
        require(all(type(item) is str and re.fullmatch(r"[A-Za-z0-9_.-]{1,120}", item)
                    for item in (remote_job_id, remote_invocation_id)), REFUSAL)
        object.__setattr__(self, "_settings", (host, port, ca_pem, expected_ca_sha256, timeout_seconds))
        object.__setattr__(self, "_identity", canonical_json(dict(binding_id=binding_id,
            remote_job_id=remote_job_id, remote_invocation_id=remote_invocation_id)))
        object.__setattr__(self, "_token", token)
        object.__setattr__(self, "_start_used", False)
        object.__setattr__(self, "_lock", threading.RLock())
        object.__setattr__(self, "_sent", set())
        self._tls_context()  # Validate supplied trust roots without networking.

    @property
    def identity(self):
        return json.loads(self._identity)

    @property
    def endpoint(self):
        host, port, _, ca_sha, timeout = self._settings
        return dict(schema_version=1, kind="fixed_worker_https_v1", host=host, port=port,
                    ca_sha256=ca_sha, timeout_seconds=timeout, minimum_tls="TLSv1.2")

    def _tls_context(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.verify_mode = ssl.CERT_REQUIRED
        context.check_hostname = True
        context.load_verify_locations(cadata=self._settings[2].decode("ascii"))
        require(context.cert_store_stats()["x509_ca"] > 0, REFUSAL)
        return context

    @_safe
    def _post(self, path, fields=None, *, byte_limit=CONTROL_LIMIT, binary=False):
        require(type(path) is str and path in _ROUTES, REFUSAL)
        fields = {} if fields is None else fields
        keys, response_cap, request_cap = _ROUTES[path]
        require(type(fields) is dict and set(fields) == keys and type(byte_limit) is int
                and 0 <= byte_limit <= response_cap and type(binary) is bool
                and binary is (path == "/v1/input"), REFUSAL)
        body = canonical_json({**self.identity, **fields})
        require(len(body) <= request_cap, REFUSAL)
        with self._lock:
            if path in _EFFECT_ROUTES:
                require(path not in self._sent, REFUSAL)
                self._sent.add(path)  # Sticky even after TLS/send/reply failure.
        host, port, _, _, timeout = self._settings
        connection = http.client.HTTPSConnection(host, port, timeout=timeout, context=self._tls_context())
        expired = threading.Event()
        live_socket = [None]
        def stop():
            expired.set()
            channel = live_socket[0]
            if channel is not None:
                try:
                    channel.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        timer = threading.Timer(timeout, stop)
        timer.daemon = True
        timer.start()
        try:
            connection.connect()  # Verify certificate and hostname before any bearer bytes.
            live_socket[0] = connection.sock
            require(not expired.is_set(), REFUSAL)
            connection.request("POST", path, body=body, headers={
                "Authorization": "Bearer " + self._token, "Content-Type": "application/json",
                "Content-Length": str(len(body)), "Connection": "close"})
            response = connection.getresponse()
            headers = response.getheaders()
            values = lambda key: [value for name, value in headers if name.lower() == key]
            lengths = values("content-length")
            require(response.status == 200 and len(lengths) == 1
                    and re.fullmatch(r"0|[1-9][0-9]{0,8}", lengths[0])
                    and not any(values(key) for key in ("transfer-encoding", "content-encoding", "location")), REFUSAL)
            size = int(lengths[0])
            require(size <= byte_limit and values("content-type") == [
                "application/octet-stream" if binary else "application/json"], REFUSAL)
            # Read the closing response stream, not HTTPResponse's CL-truncated
            # view, so extra bytes cannot silently follow a claimed short body.
            blob = response.fp.read(size + 1)
            require(not expired.is_set() and len(blob) == size, REFUSAL)
            return blob if binary else _json(blob)
        finally:
            timer.cancel()
            connection.close()

    @_safe
    def start(self):
        with self._lock:
            return _START(self)

    @_safe
    def context(self):
        return _CONTEXT(self)

    @_safe
    def input(self, name, size):
        return _INPUT(self, name, size)

    @_safe
    def publish(self, receipt, blobs):
        return _PUBLISH(self, receipt, blobs)


@_safe
def publish_completion_v2_tls_once(client, *, workspace, expected_release):
    """For v2-only enrolled workspaces, reuse the original exclusive v2 fence.

    The local intent binds the exact TLS endpoint and CA before the operation.
    Existing loopback v2 clients also refuse that same intent, never silently
    retrying a TLS publication. A pre-existing v1 marker also refuses this send,
    but historical v1 processes use a different exclusive file: concurrency with
    them is NOT fenced. A reviewed installed entrypoint must enforce v2-only
    source/version ownership before live use. No output tensors are read and no
    work is run.
    """
    require(type(client) is FixedTLSWorkerClient, REFUSAL)
    root = None
    try:
        release = validate_release(expected_release)
        root = _open_workspace(workspace)
        for name in ("completion-intent.json", "completion-ack.json",
                     "completion-v2-intent.json", "completion-v2-ack.json"):
            try:
                os.stat(name, dir_fd=root, follow_symlinks=False)
            except FileNotFoundError:
                continue
            raise ContractError(REFUSAL)
        request_blob, manifest_blob = _read(root, "inputs/request.json"), _read(root, "outputs/manifest.json")
        receipt_blob, custody_blob = _read(root, "worker-receipt.json"), _read(root, "custody.json")
        receipt, _ = _verify(client, release, request_blob, manifest_blob, receipt_blob, custody_blob,
                             _read(root, "outputs/manifest.sha256", 65))
        fields = dict(request=base64.b64encode(request_blob).decode("ascii"),
                      manifest=base64.b64encode(manifest_blob).decode("ascii"))
        require(len(canonical_json({**client.identity, **fields})) <= BODY_LIMIT, REFUSAL)
        intent = dict(schema_version=2, **client.identity, transport=client.endpoint,
            release_sha256=digest(release), worker_request_sha256=hashlib.sha256(request_blob).hexdigest(),
            manifest_sha256=hashlib.sha256(manifest_blob).hexdigest(), custody_receipt_sha256=digest(receipt),
            custody_sha256=hashlib.sha256(custody_blob).hexdigest(), start_authorized=False, retry_authorized=False)
        _write_new(root, "completion-v2-intent.json", intent)
        answer = client._post("/v2/completion", fields, byte_limit=4096)
        answer = project_summary_v2(answer, binding_id=client.identity["binding_id"], request_blob=request_blob,
                                    manifest_blob=manifest_blob, custody_receipt_sha256=digest(receipt))
        expected_id = "rcomp_" + digest(dict(schema_version=2, binding_id=client.identity["binding_id"],
            request_sha256=receipt["request_sha256"], release_sha256=digest(release),
            **{key: answer[key] for key in ("custody_receipt_sha256", "worker_request_sha256", "manifest_sha256")}))
        require(answer["completion_id"] == expected_id, REFUSAL)
        _write_new(root, "completion-v2-ack.json", answer)
        return answer
    finally:
        if root is not None:
            os.close(root)


def source_fingerprints():
    """Transport/helper source inventory only, not a complete worker release."""
    root = Path(__file__).resolve().parent
    names = ("contracts.py", "remote_tls_transport.py", "remote_tiny_client.py", "remote_worker_contracts.py",
             "remote_worker_http.py", "remote_admission_http.py", "remote_admission.py", "remote_worker_io.py",
             "remote_completion_http.py", "remote_completion_http_v2.py", "remote_completion_client.py")
    return {name: hashlib.sha256((root / name).read_bytes()).hexdigest() for name in names}
