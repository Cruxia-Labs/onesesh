"""Fixed attempt-scoped TLS byte transport; never execution or billing authority.

The installed worker supplies the endpoint and scoped capability. Scientific
JSON cannot choose either. Only the qualified Rust service can issue a fresh
compute grant. No owner bearer, provider key, ambient proxy/CA, redirect, fallback
or effect retry is used here. Same-process sticky flags supplement Rust's durable
fence; they cannot replace it after restart.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import http.client
import ipaddress
import json
import re
import socket
import ssl
import threading
import time

PREFIX = "/v1/remote-worker"
PREFIX_V2 = "/v2/remote-worker"
MAX_CONTROL = 1024 * 1024
MAX_BYTES = 16 * 1024 * 1024
MAX_IDENTITY = 3072
IDENTITY_PROFILE = "rust_remote_tiny_worker_identity_v1"
IDENTITY_FIELDS = frozenset({"schema_version", "profile", "authority_generation", "execution_id",
    "attempt_id", "worker_id", "worker_instance_id", "call_id", "input_id", "request_nonce"})
IDENTITY_PROFILE_V2 = "rust_remote_tiny_worker_identity_v2"
IDENTITY_FIELDS_V2 = (IDENTITY_FIELDS - {"call_id", "input_id"}) | {"sandbox"}


class WorkerRefusal(ValueError):
    """Fixed diagnostic only: never carry remote body or exception text."""


def need(ok, code="remote_worker_refused"):
    if not ok:
        raise WorkerRefusal(code)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def record(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False, allow_nan=False).encode("utf-8")


def decode(raw, maximum=MAX_CONTROL):
    need(type(raw) is bytes and 0 < len(raw) <= maximum, "remote_json_bounds")
    def pairs(items):
        out = {}
        for key, value in items:
            need(key not in out, "remote_json_duplicate")
            out[key] = value
        return out
    def bad(_):
        raise WorkerRefusal("remote_json_nonfinite")
    try:
        value = json.loads(raw, object_pairs_hook=pairs, parse_constant=bad)
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise WorkerRefusal("remote_json_invalid") from None
    need(type(value) is dict, "remote_json_object")
    return value


def identifier(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def identity_fields(value):
    need(type(value) is dict and type(value.get("schema_version")) is int, "worker_identity_profile")
    if value["schema_version"] == 1:
        need(value.get("profile") == IDENTITY_PROFILE, "worker_identity_profile")
        return IDENTITY_FIELDS
    need(value["schema_version"] == 2 and value.get("profile") == IDENTITY_PROFILE_V2,
         "worker_identity_profile")
    return IDENTITY_FIELDS_V2


def sandbox_identity(value):
    need(type(value) is dict and set(value) == {"sandbox_id", "task_id"}, "worker_sandbox_identity")
    need(identifier(value["sandbox_id"]) and value["sandbox_id"].startswith("sb-") and len(value["sandbox_id"]) > 3
         and identifier(value["task_id"]) and value["task_id"].startswith("ta-") and len(value["task_id"]) > 3,
         "worker_sandbox_identity")
    return dict(value)


def wire_profile(profile_v1, selected):
    need(type(profile_v1) is str and profile_v1.endswith("_v1"), "worker_wire_profile")
    identity_fields(selected)
    return profile_v1 if selected["schema_version"] == 1 else profile_v1[:-1] + "2"


def identity(value):
    fields = identity_fields(value)
    need(set(value) == fields, "worker_identity_fields")
    ordinary = fields - {"schema_version", "profile", "request_nonce", "sandbox"}
    need(all(identifier(value[k]) for k in ordinary) and digest(value["request_nonce"]),
         "worker_identity_values")
    if value["schema_version"] == 1:
        need(value["call_id"].startswith("fc-") and value["input_id"].startswith("in-"),
             "worker_identity_values")
    else:
        sandbox_identity(value["sandbox"])
    raw = record(value)
    need(len(raw) <= MAX_IDENTITY, "worker_identity_bounds")
    return dict(value)


@dataclass(frozen=True, slots=True)
class Endpoint:
    host: str
    port: int
    ca_pem: bytes
    ca_sha256: str
    server_name: str
    timeout_seconds: int = 10

    def __post_init__(self):
        need(type(self.host) is str, "worker_endpoint_ip")
        try:
            address = ipaddress.ip_address(self.host)
        except ValueError:
            raise WorkerRefusal("worker_endpoint_ip") from None
        need(str(address) == self.host and "%" not in self.host, "worker_endpoint_ip")
        need(type(self.server_name) is str and len(self.server_name) <= 253
             and re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?", self.server_name)
             and all(1 <= len(p) <= 63 and not p.startswith("-") and not p.endswith("-")
                     for p in self.server_name.split(".")), "worker_endpoint_host")
        need(type(self.port) is int and 1 <= self.port <= 65535
             and type(self.timeout_seconds) is int and 1 <= self.timeout_seconds <= 30,
             "worker_endpoint_bounds")
        need(type(self.ca_pem) is bytes and 0 < len(self.ca_pem) <= 64 * 1024
             and digest(self.ca_sha256) and sha(self.ca_pem) == self.ca_sha256,
             "worker_endpoint_ca")


class _LiteralHTTPSConnection(http.client.HTTPConnection):
    """One literal TCP destination; explicit SNI/hostname, without DNS/proxy."""
    def __init__(self, endpoint, context, *, timeout=None, deadline_monotonic_ns=None):
        super().__init__(endpoint.host, endpoint.port,
                         timeout=endpoint.timeout_seconds if timeout is None else timeout)
        self.auto_open = 0
        self._endpoint, self._context = endpoint, context
        self._deadline = deadline_monotonic_ns

    def _remaining(self):
        if self._deadline is None:
            return self.timeout
        remaining = (self._deadline - time.monotonic_ns()) / 1e9
        need(remaining > 0, "worker_transport_timeout")
        return min(self.timeout, remaining)

    def connect(self):
        endpoint = self._endpoint
        need(self._tunnel_host is None, "worker_proxy_refused")
        remaining = self._remaining()
        family = socket.AF_INET6 if ":" in endpoint.host else socket.AF_INET
        self.sock = socket.socket(family, socket.SOCK_STREAM)
        self.sock.settimeout(remaining)
        target = (endpoint.host, endpoint.port, 0, 0) if family == socket.AF_INET6 else (endpoint.host, endpoint.port)
        self.sock.connect(target)
        self.sock.settimeout(self._remaining())
        self.sock = self._context.wrap_socket(self.sock, server_hostname=endpoint.server_name,
                                               do_handshake_on_connect=False)
        self.sock.settimeout(self._remaining())
        self.sock.do_handshake()


class FixedWorkerClient:
    """Closed TLS capability. No callback/client can be selected through wire JSON.

    Read calls may inspect existing state. Every mutation is sticky before any
    connection; an uncertain response is never resolved by resending it. The
    destination is a configured literal IP; no name resolution is performed.
    """
    __slots__ = ("_endpoint", "_identity", "_capability", "_used", "_lock", "_prefix")

    def __init_subclass__(cls, **kwargs):
        raise TypeError("fixed worker clients are closed")

    def __setattr__(self, name, value):
        raise AttributeError("fixed worker transport configuration is immutable")

    def __init__(self, endpoint, worker_identity, capability):
        need(type(endpoint) is Endpoint and digest(capability), "worker_client_config")
        object.__setattr__(self, "_endpoint", endpoint)
        object.__setattr__(self, "_identity", record(identity(worker_identity)))
        object.__setattr__(self, "_prefix", PREFIX if worker_identity["schema_version"] == 1 else PREFIX_V2)
        object.__setattr__(self, "_capability", capability)
        object.__setattr__(self, "_used", set())
        object.__setattr__(self, "_lock", threading.Lock())
        self._tls()  # Explicit roots only, without connecting.

    @property
    def identity(self):
        return decode(self._identity)

    def _tls(self):
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.load_verify_locations(cadata=self._endpoint.ca_pem.decode("ascii"))
            need(context.cert_store_stats()["x509_ca"] > 0, "worker_endpoint_ca")
            return context
        except Exception:
            raise WorkerRefusal("worker_endpoint_ca") from None

    def _exchange(self, method, leaf, *, body=b"", maximum=MAX_CONTROL, binary=False,
                  preparation_id=None, compute_nonce=None, artifact_sha256=None,
                  effect_key=None, deadline_monotonic_ns=None):
        need(method in {"GET", "POST", "PUT"} and type(body) is bytes
             and type(maximum) is int and 0 <= maximum <= MAX_BYTES,
             "worker_transport_bounds")
        need(leaf in {"ready", "prepare", "context", "start", "complete"}
             or (leaf.startswith("input/") and identifier(leaf[6:]))
             or (leaf.startswith("output/") and identifier(leaf[7:])), "worker_transport_route")
        allowed = {"ready": {"GET"}, "context": {"GET"}, "prepare": {"POST"},
                   "start": {"POST"}, "complete": {"GET", "POST"}}
        methods = {"GET"} if leaf.startswith("input/") else ({"GET", "PUT"}
                   if leaf.startswith("output/") else allowed[leaf])
        need(method in methods, "worker_transport_method")
        need(len(body) <= (MAX_BYTES if method == "PUT" else MAX_CONTROL)
             and (method != "GET" or body == b""), "worker_transport_body")
        if effect_key is not None:
            with self._lock:
                need(effect_key not in self._used, "worker_effect_already_attempted")
                self._used.add(effect_key)
        headers = {"Authorization": "Bearer " + self._capability,
                   "X-Research-Lab-Worker-Identity": base64.b64encode(self._identity).decode("ascii"),
                   "Host": self._endpoint.server_name + (":" + str(self._endpoint.port)
                                                            if self._endpoint.port != 443 else ""),
                   "Connection": "close"}
        if method != "GET":
            headers.update({"Content-Type": "application/octet-stream" if method == "PUT" else "application/json",
                            "Content-Length": str(len(body))})
        for key, value, check in (("X-Research-Lab-Preparation-Id", preparation_id, identifier),
                                  ("X-Research-Lab-Compute-Nonce", compute_nonce, digest),
                                  ("X-Research-Lab-Artifact-Sha256", artifact_sha256, digest)):
            if value is not None:
                need(check(value), "worker_transport_binding")
                headers[key] = value
        endpoint = self._endpoint
        context = self._tls()
        now = time.monotonic_ns()
        if deadline_monotonic_ns is not None:
            need(type(deadline_monotonic_ns) is int and now < deadline_monotonic_ns < 2**63,
                 "worker_transport_deadline")
        duration_ns = endpoint.timeout_seconds * 1_000_000_000
        end = now + duration_ns if deadline_monotonic_ns is None else min(now + duration_ns, deadline_monotonic_ns)
        connection = _LiteralHTTPSConnection(endpoint, context, timeout=(end - now) / 1e9,
                                              deadline_monotonic_ns=end)
        expired = threading.Event()
        def stop():
            expired.set()
            channel = connection.sock
            if channel is not None:
                try:
                    channel.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
        timer = threading.Timer(max(0, (end - time.monotonic_ns()) / 1e9), stop)
        timer.daemon = True
        timer.start()
        try:
            need(not expired.is_set() and time.monotonic_ns() < end, "worker_transport_timeout")
            connection.connect()  # Verify TLS before bearer or identity headers.
            need(not expired.is_set() and time.monotonic_ns() < end, "worker_transport_timeout")
            connection.request(method, self._prefix + "/" + leaf, body=body if method != "GET" else None,
                               headers=headers)
            response = connection.getresponse()
            values = lambda key: [v for n, v in response.getheaders() if n.lower() == key]
            lengths = values("content-length")
            need(response.status == 200 and len(lengths) == 1
                 and re.fullmatch(r"0|[1-9][0-9]{0,8}", lengths[0]) is not None
                 and not any(values(k) for k in ("location", "transfer-encoding", "content-encoding")),
                 "worker_transport_response")
            size = int(lengths[0])
            need(size <= maximum and values("content-type") == [
                "application/octet-stream" if binary else "application/json"], "worker_transport_response")
            # Read through EOF, not HTTPResponse's content-length-truncated view.
            raw = response.fp.read(size + 1)
            need(not expired.is_set() and time.monotonic_ns() < end and len(raw) == size, "worker_transport_length")
            return raw
        except Exception:
            raise WorkerRefusal("worker_transport_uncertain") from None
        finally:
            timer.cancel()
            connection.close()

    def ready(self, *, deadline_monotonic_ns=None):
        return decode(self._exchange("GET", "ready", deadline_monotonic_ns=deadline_monotonic_ns))

    def prepare_once(self):
        return decode(self._exchange("POST", "prepare", body=self._identity, effect_key="prepare"))

    def context(self, preparation_id):
        return self._exchange("GET", "context", preparation_id=preparation_id)

    def input(self, preparation_id, role, size):
        need(role == "request" or role in {"training_data", "evaluation_data", "parent_manifest",
             "parent_checkpoint", "checkpoint"}, "worker_input_role")
        return self._exchange("GET", "input/" + role, maximum=size, binary=True,
                              preparation_id=preparation_id)

    def start_once(self, preparation_id, start_nonce):
        need(identifier(preparation_id) and digest(start_nonce), "worker_start_binding")
        beginning = time.monotonic_ns()
        raw = self._exchange("POST", "start", body=record({**self.identity,
            "preparation_id": preparation_id, "start_nonce": start_nonce}),
            preparation_id=preparation_id, effect_key="start")
        return decode(raw), beginning

    def publish_once(self, preparation_id, compute_nonce, slot, raw):
        need(identifier(slot) and type(raw) is bytes and len(raw) <= MAX_BYTES,
             "worker_output_bounds")
        return decode(self._exchange("PUT", "output/" + slot, body=raw,
            preparation_id=preparation_id, compute_nonce=compute_nonce, artifact_sha256=sha(raw),
            effect_key=("output", slot)))

    def output_status(self, preparation_id, compute_nonce, slot):
        need(identifier(slot), "worker_output_slot")
        return decode(self._exchange("GET", "output/" + slot,
            preparation_id=preparation_id, compute_nonce=compute_nonce))

    def complete_once(self, preparation_id, compute_nonce, document):
        return decode(self._exchange("POST", "complete", body=record(document),
            preparation_id=preparation_id, compute_nonce=compute_nonce, effect_key="complete"))

    def completion_status(self, preparation_id, compute_nonce):
        return decode(self._exchange("GET", "complete",
            preparation_id=preparation_id, compute_nonce=compute_nonce))
