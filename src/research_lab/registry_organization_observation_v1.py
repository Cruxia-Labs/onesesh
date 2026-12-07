"""Finite STS/Organizations SDK originals; never an eligibility issuer.

Two genuine explicit-credential clients, two fixed readonly calls, one actual
wire attempt per call. The root observer separately owns durable intent,
source/process custody and applicability. Returned typed SDK data is neither
raw HTTP nor authenticated provenance merely because it decodes successfully.
"""
from contextlib import contextmanager
import json
import math
import os
import re
from threading import Lock
import time
from urllib.parse import urlsplit

from research_lab import registry_iam_observation_v1 as _iam

ACCOUNT = "005535963664"
ROUTES = {
    "sts": ("us-east-2", "us-east-2", "https://sts.us-east-2.amazonaws.com", "2011-06-15"),
    "organizations": ("us-east-1", "us-east-1", "https://organizations.us-east-1.amazonaws.com", "2016-11-28"),
}
METHODS = {"sts": ("GetCallerIdentity", "get_caller_identity"),
           "organizations": ("DescribeOrganization", "describe_organization")}
TARGET = "AWSOrganizationsV20161128.DescribeOrganization"
ABSENCE = "AWSOrganizationsNotInUseException"
MAX_RESPONSE, MAX_TOTAL, SECONDS = 256*1024, 1024*1024, 120
_LOCK, _ACTIVE, _USED = Lock(), set(), False


class ObservationRefused(ValueError):
    def __init__(self):
        super().__init__("registry_organization_observation_refused_or_unknown")


def _need(value):
    if not value:
        raise ObservationRefused()


def _explicit_clients(credentials):
    """No provider chain, arbitrary route or injected production client."""
    _iam._sdk_logging()
    _need(type(credentials) is dict and set(credentials) == {"access_key_id", "secret_access_key", "session_token"})
    _need(all(type(credentials[k]) is str and 16 <= len(credentials[k]) <= 256
              for k in ("access_key_id", "secret_access_key")))
    _need(credentials["session_token"] is None or type(credentials["session_token"]) is str
          and 1 <= len(credentials["session_token"]) <= 16384)
    from botocore.config import Config
    from botocore.credentials import CredentialResolver
    from botocore.loaders import Loader
    from botocore.session import Session
    from botocore.tokens import TokenProviderChain
    variables = {k: (None, None, v[2], v[3]) for k, v in Session.SESSION_VARIABLES.items()}
    variables.update({k: (None, None, v, None) for k, v in {
        "config_file": "/dev/null", "credentials_file": "/dev/null", "profile": None,
        "data_path": None, "csm_enabled": False, "defaults_mode": "legacy"}.items()})
    session = Session(session_vars=variables)
    session.register_component("credential_provider", CredentialResolver([]))
    session.register_component("token_provider", TokenProviderChain([]))
    session.register_component("data_loader", Loader(extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False))
    session.set_credentials(credentials["access_key_id"], credentials["secret_access_key"], credentials["session_token"])
    clients = {}
    try:
        for service, (region, _, endpoint, _) in ROUTES.items():
            clients[service] = session.create_client(service, region_name=region, endpoint_url=endpoint, verify=True,
                config=Config(signature_version="v4", proxies={}, retries={"mode": "standard", "total_max_attempts": 1},
                    connect_timeout=10, read_timeout=20, use_fips_endpoint=False, use_dualstack_endpoint=False,
                    ignore_configured_endpoint_urls=True, endpoint_discovery_enabled=False))
        return clients
    except BaseException:
        for client in clients.values():
            try:
                client.close()
            except BaseException:
                pass
        raise ObservationRefused() from None


def _wire_request(request, service, provider):
    _need(service in ROUTES)
    if service == "sts":
        _iam._wire_request(request, service, "GetCallerIdentity", {}, provider)
        return
    url = urlsplit(request.url)
    _need(url.scheme == "https" and url.netloc == "organizations.us-east-1.amazonaws.com"
          and url.path in ("", "/") and not url.query and not url.fragment and request.method == "POST")
    body = request.body.encode("utf-8") if type(request.body) is str else request.body
    _need(type(body) is bytes and 0 < len(body) <= 32768)
    def pairs(rows):
        value = {}
        for key, item in rows:
            _need(key not in value)
            value[key] = item
        return value
    parsed = json.loads(body.decode("utf-8"), object_pairs_hook=pairs)
    _need(type(parsed) is dict and parsed == {})
    _need(_iam._header(request, "X-Amz-Target") == TARGET
          and _iam._header(request, "Content-Type") == "application/x-amz-json-1.1")
    authorization = _iam._header(request, "Authorization")
    _need(type(authorization) is str)
    match = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/,\s]+)/([0-9]{8})/([^/,\s]+)/([^/,\s]+)/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", authorization)
    _need(match is not None and match[1] == provider.access_key and (match[3], match[4]) == ("us-east-1", "organizations")
          and _iam._header(request, "X-Amz-Security-Token") == provider.token)


class _Collector:
    """Private generated fixtures may bypass genuine-client acquisition."""
    def __init__(self, clients, started, start_wall):
        from botocore.exceptions import ClientError
        self.clients, self.end, self.start_wall = clients, started+SECONDS, start_wall
        self.pid, self.records, self.outcomes = os.getpid(), [], []
        self.used, self.client_error = False, ClientError
        self.provider = self._check()

    def _check(self):
        from botocore.client import BaseClient
        from botocore.credentials import Credentials
        _iam._sdk_logging()
        _need(os.getpid() == self.pid and time.monotonic() < self.end and set(self.clients) == set(ROUTES))
        providers = []
        for service, client in self.clients.items():
            _need(isinstance(client, BaseClient))
            meta, config, signer = client.meta, client.meta.config, client._request_signer
            region, signing, endpoint, api = ROUTES[service]
            _need(meta.service_model.service_name == service and meta.service_model.api_version == api
                  and meta.region_name == region and meta.endpoint_url == endpoint
                  and signer._region_name == signing and signer._signing_name == service
                  and type(signer._credentials) is Credentials)
            _need(config.signature_version == "v4" and config.retries == {"mode": "standard", "total_max_attempts": 1}
                  and config.proxies == {} and client._endpoint.http_session._verify is True
                  and all(type(v) in (int, float) and math.isfinite(v) and 0 < v <= 20
                          for v in (config.connect_timeout, config.read_timeout)))
            if service == "organizations":
                model = meta.service_model
                operation = model.operation_model("DescribeOrganization")
                _need(model.metadata.get("protocol") == "json" and model.metadata.get("jsonVersion") == "1.1"
                      and model.metadata.get("targetPrefix") == "AWSOrganizationsV20161128"
                      and model.metadata.get("signatureVersion") == "v4"
                      and operation.http == {"method": "POST", "requestUri": "/"} and operation.input_shape is None)
            providers.append(signer._credentials)
        _need(all(p is providers[0] for p in providers)
              and (not hasattr(self, "provider") or providers[0] is self.provider))
        return providers[0]

    @contextmanager
    def _wire(self, client, service, outcome):
        transport = client._endpoint.http_session
        with _LOCK:
            _need(id(transport) not in _ACTIVE)
            original, consumed, permit = transport.send, False, Lock()
            def send(request):
                nonlocal consumed
                with permit:
                    _need(not consumed)
                    consumed = True
                self._check()
                _wire_request(request, service, self.provider)
                outcome["wire_request_entered"] = True
                return original(request)
            transport.send = send
            _ACTIVE.add(id(transport))
        try:
            yield
        finally:
            with _LOCK:
                unchanged = transport.send is send
                transport.send = original
                _ACTIVE.remove(id(transport))
                _need(unchanged)

    def _call(self, service):
        self._check()
        _need(service in METHODS and len(self.records) < 2 and service == ("sts", "organizations")[len(self.records)])
        operation, method = METHODS[service]
        row = {"index": len(self.records)+1, "service": service, "operation": operation,
               "endpoint_url": ROUTES[service][2], "request": {}, "response": None,
               "attempted": True, "acknowledged": False}
        outcome = {"index": row["index"], "wire_request_entered": False, "response_state": "unavailable"}
        self.records.append(row)
        self.outcomes.append(outcome)
        response, error, wire_failed = None, False, False
        try:
            with self._wire(self.clients[service], service, outcome):
                try:
                    response = getattr(self.clients[service], method)()
                except self.client_error as failure:
                    response, error = failure.response, True
        except BaseException:
            if response is None:
                raise ObservationRefused() from None
            wire_failed = True
        _need(outcome["wire_request_entered"])
        normalized = _iam._typed(response)
        _need(len(_iam._canonical(normalized)) <= MAX_RESPONSE)
        row["response"] = normalized
        outcome["response_state"] = "complete_typed_sdk_original"
        meta = normalized.get("ResponseMetadata") if type(normalized) is dict else None
        _need(type(meta) is dict and type(meta.get("HTTPStatusCode")) is int
              and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
              and type(meta.get("RequestId")) is str and 1 <= len(meta["RequestId"]) <= 256)
        row["acknowledged"] = True
        _need(not wire_failed)
        if error:
            failure = normalized.get("Error")
            _need(service == "organizations" and meta["HTTPStatusCode"] == 400
                  and type(failure) is dict and failure.get("Code") == ABSENCE)
            outcome["response_state"] = "complete_expected_service_absence"
        else:
            _need(meta["HTTPStatusCode"] == 200 and "Error" not in normalized)
        self._check()
        return normalized

    def result(self, complete):
        wall = int(time.time())
        complete = bool(complete and self.start_wall <= wall <= self.start_wall+SECONDS and time.monotonic() < self.end)
        value = {"schema_version": 1, "profile": "registry_organization_sdk_observation_v1", "complete": complete,
            "representation": "pinned_sdk_typed_json_not_raw_http",
            "outcome": "complete_originals" if complete else "refused_or_unknown",
            "originals": {"schema_version": 1, "profile": "registry_organization_sdk_originals_v1",
                "observed_from_unix_seconds": self.start_wall, "observed_until_unix_seconds": wall, "records": self.records},
            "call_outcomes": self.outcomes, "automatic_retry": False, "eligibility_issued": False,
            "financial_authority": False, "root_source_qualified": False,
            "limitations": ["Typed SDK originals require a separately qualified root source/process/custody producer",
                "Successful collection is not management-account, SCP/RCP or eligibility proof",
                "AccessDenied and missing or unknown responses are never organization absence"]}
        _need(len(_iam._canonical(value)) <= MAX_TOTAL)
        return value

    def run(self):
        _need(not self.used)
        self.used = True
        complete = False
        try:
            identity = self._call("sts")
            _need(identity.get("Account") == ACCOUNT and type(identity.get("Arn")) is str
                  and 1 <= len(identity["Arn"]) <= 2048 and type(identity.get("UserId")) is str
                  and 1 <= len(identity["UserId"]) <= 128)
            self._call("organizations")
            complete = True
        except BaseException:
            pass
        return self.result(complete)


def observe(credentials):
    """One finite observation; no caller client/operation/transport callback.

    The owning root producer must durably consume intent before entry. Process
    loss or unavailable results never authorize a retry of that operation.
    """
    global _USED
    with _LOCK:
        _need(not _USED)
        _USED = True
    started, start_wall = time.monotonic(), int(time.time())
    _need(start_wall > 0)
    clients, collector, result = {}, None, None
    try:
        with _iam._alarm(started+SECONDS):
            clients = _explicit_clients(credentials)
            collector = _Collector(clients, started, start_wall)
            result = collector.run()
    except BaseException:
        if collector is None:
            raise ObservationRefused() from None
        result = collector.result(False)
    finally:
        for client in clients.values():
            try:
                client.close()
            except BaseException:
                if result is not None:
                    result.update(complete=False, outcome="refused_or_unknown")
    return result
