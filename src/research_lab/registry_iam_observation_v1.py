"""Finite read-only SDK catalog collector; never an eligibility issuer.

Public observe() constructs genuine pinned botocore clients from explicit
credentials. It has no client/operation/transport callback, file opener, SDK
installer, token issuance, IAM mutation, SQL, Docker or financial capability.
Returned originals are normalized typed-SDK JSON, not raw HTTP or a signature
over JSON. A separately qualified root producer must bind actual invocation,
custody and applicability before any native eligibility issuer can use them.

IAM is explicitly constructed in us-east-1: the pinned botocore1.43.110
endpoints.json declares iam.amazonaws.com's signing scope us-east-1. Regional
STS/ECR use us-east-2. The runtime checks and one-wire guard still refuse if
the actual pinned SDK behaves differently; no route fallback is provided.
"""
from contextlib import contextmanager
from datetime import datetime, timezone
import http.client
from importlib.metadata import version
import json
import logging
import math
import os
import re
import signal
from threading import Lock, current_thread, main_thread
import time
from urllib.parse import parse_qsl, urlsplit

ACCOUNT, USER = "005535963664", "research-lab-deployer"
SUBJECT_ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
REGION, REPOSITORY = "us-east-2", "research-lab-alpha-worker"
ROUTES = {
    "sts": (REGION, REGION, "https://sts.us-east-2.amazonaws.com", "2011-06-15"),
    "iam": ("us-east-1", "us-east-1", "https://iam.amazonaws.com", "2010-05-08"),
    "ecr": (REGION, REGION, "https://api.ecr.us-east-2.amazonaws.com", "2015-09-21"),
}
SDK_VERSIONS = {"botocore": "1.43.110", "jmespath": "1.1.0", "python-dateutil": "2.9.0.post0",
                "six": "1.17.0", "urllib3": "2.8.0"}
METHODS = {
    "sts": {"GetCallerIdentity": "get_caller_identity"},
    "iam": {"GetUser": "get_user", "ListGroupsForUser": "list_groups_for_user",
            "ListUserPolicies": "list_user_policies", "GetUserPolicy": "get_user_policy",
            "ListAttachedUserPolicies": "list_attached_user_policies", "GetPolicy": "get_policy",
            "GetPolicyVersion": "get_policy_version"},
    "ecr": {"DescribeRepositories": "describe_repositories", "GetRepositoryPolicy": "get_repository_policy",
            "GetRegistryPolicy": "get_registry_policy"},
}
MAX_CALLS, MAX_PAGES, MAX_POLICIES, PAGE_SIZE = 128, 8, 32, 100
MAX_RESPONSE, MAX_TOTAL, SECONDS = 256 * 1024, 2 * 1024 * 1024, 120
_LOCK, _ACTIVE, _USED = Lock(), set(), False


class ObservationRefused(ValueError):
    def __init__(self):
        super().__init__("registry_iam_observation_refused_or_unknown")


def _need(value):
    if not value:
        raise ObservationRefused()


def _canonical(value):
    try:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                          allow_nan=False).encode("utf-8")
    except (TypeError, ValueError, UnicodeError, RecursionError):
        raise ObservationRefused() from None


def _typed(value, depth=0, _budget=None):
    """Normalize actual SDK objects; never percent-decode policy strings."""
    if _budget is None:
        _budget = [0, 0]
    _budget[0] += 1
    _need(depth <= 20 and _budget[0] <= 50000)
    if type(value) is datetime:
        _need(value.utcoffset() is not None)
        return {"sdk_datetime_utc": value.astimezone(timezone.utc).isoformat()}
    if value is None or type(value) is bool:
        return value
    if type(value) is int:
        _need(-2**63 <= value <= 2**63-1)
        return value
    if type(value) is float:
        _need(math.isfinite(value))
        return value  # Actual typed original; pure comparison may refuse it.
    if type(value) is str:
        try:
            _budget[1] += len(value.encode("utf-8", "strict"))
        except UnicodeError:
            raise ObservationRefused() from None
        _need(_budget[1] <= MAX_RESPONSE)
        return value
    if type(value) is list:
        _need(len(value) <= 1000)
        return [_typed(v, depth+1, _budget) for v in value]
    _need(type(value) is dict and len(value) <= 1000 and all(type(k) is str for k in value))
    for key in value:
        try:
            _budget[1] += len(key.encode("utf-8", "strict"))
        except UnicodeError:
            raise ObservationRefused() from None
        _need(_budget[1] <= MAX_RESPONSE)
    return {k: _typed(v, depth+1, _budget) for k, v in value.items()}


def _name(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", value) is not None


def _policy_arn(value):
    return type(value) is str and re.fullmatch(
        rf"arn:aws:iam::(?:{ACCOUNT}|aws):policy/[A-Za-z0-9+=,.@_/-]{{1,512}}", value) is not None


def _sdk_logging():
    _need(all(version(name) == pinned for name, pinned in SDK_VERSIONS.items()))
    names = {"botocore", "boto3", "urllib3"}
    names.update(n for n in logging.Logger.manager.loggerDict if n.startswith(("botocore", "boto3", "urllib3")))
    _need(http.client.HTTPConnection.debuglevel == 0 and not any(
        logging.getLogger(n).isEnabledFor(logging.DEBUG) for n in names))


def _explicit_clients(credentials):
    """No provider chain, ambient profile, endpoint resolution or public seam."""
    _sdk_logging()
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


@contextmanager
def _alarm(end):
    _need(current_thread() is main_thread() and signal.getitimer(signal.ITIMER_REAL) == (0.0, 0.0))
    old = signal.getsignal(signal.SIGALRM)
    def expired(*_):
        raise ObservationRefused()
    signal.signal(signal.SIGALRM, expired)
    signal.setitimer(signal.ITIMER_REAL, max(.001, end-time.monotonic()), .1)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _header(request, name):
    values = []
    for key, value in request.headers.items():
        if type(key) is bytes:
            key = key.decode("ascii")
        if key.lower() == name.lower():
            if type(value) is bytes:
                value = value.decode("ascii")
            _need(type(value) is str)
            values.append(value)
    _need(len(values) <= 1)
    return values[0] if values else None


def _wire_request(request, service, operation, parameters, provider):
    """Exact API route/action/body and actual SigV4 scope; never retain auth."""
    _, signing_region, endpoint, api_version = ROUTES[service]
    url = urlsplit(request.url)
    _need(url.scheme == "https" and url.netloc == urlsplit(endpoint).netloc
          and url.path in ("", "/") and not url.query and not url.fragment and request.method == "POST")
    body = request.body
    if type(body) is str:
        body = body.encode("utf-8")
    _need(type(body) is bytes and len(body) <= 32768)
    if service == "ecr":
        _need(_header(request, "X-Amz-Target") == "AmazonEC2ContainerRegistry_V20150921."+operation)
        def pairs(items):
            out = {}
            for key, value in items:
                _need(key not in out)
                out[key] = value
            return out
        parsed = json.loads(body.decode("utf-8"), object_pairs_hook=pairs)
        _need(type(parsed) is dict and parsed == parameters)
    else:
        rows = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True, max_num_fields=16)
        _need(len(rows) == len(dict(rows)))
        expected = {"Action": operation, "Version": api_version, **{k: str(v) for k, v in parameters.items()}}
        _need(dict(rows) == expected)
    authorization = _header(request, "Authorization")
    _need(type(authorization) is str)
    match = re.fullmatch(r"AWS4-HMAC-SHA256 Credential=([^/,\s]+)/([0-9]{8})/([^/,\s]+)/([^/,\s]+)/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})", authorization)
    _need(match is not None and match[1] == provider.access_key and match[3] == signing_region and match[4] == service)
    token = _header(request, "X-Amz-Security-Token")
    _need(token == provider.token)


class _Collector:
    """Private implementation; generated tests may bypass constructor explicitly."""
    def __init__(self, clients, started, start_wall):
        from botocore.exceptions import ClientError
        self.clients, self.end, self.start_wall = clients, started+SECONDS, start_wall
        self.pid, self.records, self.outcomes, self.retained = os.getpid(), [], [], 0
        self.used = False
        self.client_error = ClientError
        self.provider = self._check()

    def _check(self):
        from botocore.client import BaseClient
        from botocore.credentials import Credentials
        _sdk_logging()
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
            providers.append(signer._credentials)
        _need(all(p is providers[0] for p in providers) and (not hasattr(self, "provider") or providers[0] is self.provider))
        return providers[0]

    @contextmanager
    def _wire(self, client, service, operation, parameters, outcome):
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
                _wire_request(request, service, operation, parameters, self.provider)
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

    def _call(self, service, operation, parameters, absence=None):
        self._check()
        _need(service in METHODS and operation in METHODS[service] and len(self.records) < MAX_CALLS)
        request = _typed(parameters)
        row = {"index": len(self.records)+1, "service": service, "operation": operation,
               "endpoint_url": ROUTES[service][2], "request": request, "response": None}
        outcome = {"index": row["index"], "call_entered": True, "wire_request_entered": False, "response_state": "unavailable"}
        self.records.append(row)
        self.outcomes.append(outcome)
        client, response, error, wire_failed = self.clients[service], None, False, False
        try:
            with self._wire(client, service, operation, request, outcome):
                try:
                    response = getattr(client, METHODS[service][operation])(**parameters)
                except self.client_error as failure:
                    response, error = failure.response, True
        except BaseException:
            # No alternate request/endpoint/client. A lost response stays absent.
            if response is None:
                raise ObservationRefused() from None
            wire_failed = True
        _need(outcome["wire_request_entered"])
        normalized = _typed(response)
        encoded = _canonical(normalized)
        _need(len(encoded) <= MAX_RESPONSE and self.retained+len(_canonical({**row, "response": normalized})) <= MAX_TOTAL-32768)
        row["response"] = normalized
        self.retained += len(_canonical(row))
        outcome["response_state"] = "complete_typed_sdk_original"
        _need(not wire_failed)
        meta = normalized.get("ResponseMetadata") if type(normalized) is dict else None
        _need(type(meta) is dict and type(meta.get("HTTPStatusCode")) is int
              and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
              and type(meta.get("RequestId")) is str and 1 <= len(meta["RequestId"]) <= 256)
        if error:
            failure = normalized.get("Error")
            _need(absence is not None and meta["HTTPStatusCode"] == 400 and type(failure) is dict and failure.get("Code") == absence)
            outcome["response_state"] = "complete_expected_service_absence"
        else:
            _need(meta["HTTPStatusCode"] == 200 and "Error" not in normalized)
        self._check()
        return normalized

    def _pages(self, operation, field):
        values, marker, seen = [], None, set()
        for _ in range(MAX_PAGES):
            parameters = {"UserName": USER, "MaxItems": PAGE_SIZE}
            if marker is not None:
                parameters["Marker"] = marker
            response = self._call("iam", operation, parameters)
            rows = response.get(field)
            _need(type(rows) is list and len(rows) <= PAGE_SIZE and type(response.get("IsTruncated")) is bool)
            values.extend(rows)
            _need(len(values) <= MAX_POLICIES)
            if not response["IsTruncated"]:
                _need("Marker" not in response)
                return values
            marker = response.get("Marker")
            _need(type(marker) is str and 1 <= len(marker) <= 1024 and marker not in seen)
            seen.add(marker)
        raise ObservationRefused()

    def _collect(self):
        identity = self._call("sts", "GetCallerIdentity", {})
        _need(identity.get("Account") == ACCOUNT and type(identity.get("Arn")) is str
              and 1 <= len(identity["Arn"]) <= 2048 and type(identity.get("UserId")) is str)
        user = self._call("iam", "GetUser", {"UserName": USER}).get("User")
        _need(type(user) is dict and user.get("Arn") == SUBJECT_ARN and user.get("UserName") == USER
              and _name(user.get("UserId")) and "PermissionsBoundary" not in user)
        _need(self._pages("ListGroupsForUser", "Groups") == [])
        inline = self._pages("ListUserPolicies", "PolicyNames")
        _need(all(_name(v) for v in inline) and len(inline) == len(set(inline)))
        attached = self._pages("ListAttachedUserPolicies", "AttachedPolicies")
        _need(len(inline)+len(attached) <= MAX_POLICIES)
        arns = set()
        for item in attached:
            _need(type(item) is dict and set(item) == {"PolicyArn", "PolicyName"}
                  and _policy_arn(item["PolicyArn"]) and _name(item["PolicyName"]) and item["PolicyArn"] not in arns)
            arns.add(item["PolicyArn"])
        for name in sorted(inline):
            response = self._call("iam", "GetUserPolicy", {"UserName": USER, "PolicyName": name})
            _need(response.get("UserName") == USER and response.get("PolicyName") == name and type(response.get("PolicyDocument")) is dict)
        for item in sorted(attached, key=lambda v: v["PolicyArn"]):
            arn = item["PolicyArn"]
            policy = self._call("iam", "GetPolicy", {"PolicyArn": arn}).get("Policy")
            _need(type(policy) is dict and policy.get("Arn") == arn and policy.get("PolicyName") == item["PolicyName"]
                  and _name(policy.get("PolicyId")) and type(policy.get("DefaultVersionId")) is str
                  and re.fullmatch(r"v[1-9][0-9]?(?:\.[A-Za-z0-9]+)?", policy["DefaultVersionId"]))
            selected = policy["DefaultVersionId"]
            versioned = self._call("iam", "GetPolicyVersion", {"PolicyArn": arn, "VersionId": selected}).get("PolicyVersion")
            _need(type(versioned) is dict and versioned.get("VersionId") == selected
                  and versioned.get("IsDefaultVersion") is True and type(versioned.get("Document")) is dict)
        self._call("ecr", "DescribeRepositories", {"registryId": ACCOUNT, "repositoryNames": [REPOSITORY]})
        self._call("ecr", "GetRepositoryPolicy", {"registryId": ACCOUNT, "repositoryName": REPOSITORY}, "RepositoryPolicyNotFoundException")
        self._call("ecr", "GetRegistryPolicy", {}, "RegistryPolicyNotFoundException")

    def result(self, complete):
        wall = int(time.time())
        complete = complete and self.start_wall <= wall <= self.start_wall+SECONDS and time.monotonic() < self.end
        value = {"schema_version": 1, "profile": "registry_iam_sdk_observation_v1", "complete": bool(complete),
            "representation": "pinned_sdk_typed_json_not_raw_http", "outcome": "complete_originals" if complete else "refused_or_unknown",
            "originals": {"schema_version": 1, "profile": "registry_readonly_sdk_catalog_originals_v1",
                "observed_from_unix_seconds": self.start_wall, "observed_until_unix_seconds": wall, "records": self.records},
            "call_outcomes": self.outcomes, "automatic_retry": False, "eligibility_issued": False,
            "financial_authority": False, "root_source_qualified": False,
            "limitations": ["Actual standalone root source/invocation/custody must be independently qualified",
                "SDK-shaped data and complete_originals are not eligibility or applicable-permission proof",
                "Pure catalog semantics and token/shared/source/allocation/applicability remain separate"]}
        _need(len(_canonical(value)) <= MAX_TOTAL)
        return value

    def run(self):
        _need(not self.used)
        self.used = True
        complete = False
        try:
            self._collect()
            complete = True
        except BaseException:
            pass
        return self.result(complete)


def observe(credentials):
    """One finite observation from explicit credentials; no injected clients.

    Call only in a new main-thread root producer operation with no existing
    alarm. This component neither writes that operation's durable journal nor
    authenticates its own source. A process loss is Unknown, never permission
    to rerun the consumed producer intent or a network request.
    """
    global _USED
    with _LOCK:
        _need(not _USED)
        _USED = True
    started, start_wall = time.monotonic(), int(time.time())
    _need(start_wall > 0)
    clients, collector, result = {}, None, None
    try:
        with _alarm(started+SECONDS):
            clients = _explicit_clients(credentials)
            collector = _Collector(clients, started, start_wall)
            result = collector.run()
    except BaseException:
        if collector is not None:
            result = collector.result(False)
        else:
            raise ObservationRefused() from None
    finally:
        for client in clients.values():
            try:
                client.close()
            except BaseException:
                if result is not None:
                    result.update(complete=False, outcome="refused_or_unknown")
    return result
