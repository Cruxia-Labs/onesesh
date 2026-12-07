"""Closed ECR control transport; inert import, no Docker or layer uploading.

Clients, process and effective IAM are trusted operator boundaries. Each fresh
transport permits one fixed operation, with separately bounded STS/preflight
reads. Private receipt bytes may contain credentials and must never be printed.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from importlib.metadata import version
import hashlib
import http.client
import json
import logging
import math
import os
import re
from threading import Lock
import time
from urllib.parse import urlsplit

from .contracts import ContractError, canonical_json, require

REGION = "us-east-2"
REPOSITORY = "research-lab-alpha-worker"
SDK_VERSIONS = {"botocore": "1.43.110", "jmespath": "1.1.0", "python-dateutil": "2.9.0.post0",
                "six": "1.17.0", "urllib3": "2.8.0"}
OPERATIONS = frozenset({"create_repository", "describe_repository", "read_image", "issue_token"})
METHODS = {"GetCallerIdentity": "get_caller_identity", "DescribeRepositories": "describe_repositories",
           "CreateRepository": "create_repository", "BatchGetImage": "batch_get_image",
           "GetAuthorizationToken": "get_authorization_token"}
ENDPOINTS = {"sts": "https://sts.us-east-2.amazonaws.com", "ecr": "https://api.ecr.us-east-2.amazonaws.com"}
MAX_RESPONSE = 5 * 1024 * 1024
MAX_TOTAL = 6 * 1024 * 1024
_LOCK = Lock()
_ACTIVE = set()


class EcrControlError(ContractError):
    def __init__(self):
        super().__init__("ECR control refused or uncertain; inspect private custody without replay")


@dataclass(frozen=True, slots=True)
class EcrReceipt:
    method: str
    request_bytes: bytes = field(repr=False)
    response_bytes: bytes | None = field(default=None, repr=False)
    attempted: bool = False
    acknowledged: bool = False


def _sdk():
    require(all(version(name) == pin for name, pin in SDK_VERSIONS.items()), "Pinned ECR SDK required")


def _logging():
    names = {"botocore", "urllib3", "boto3"}
    names.update(n for n in logging.Logger.manager.loggerDict if n.startswith(("botocore", "boto3", "urllib3")))
    require(http.client.HTTPConnection.debuglevel == 0 and not any(
        logging.getLogger(n).isEnabledFor(logging.DEBUG) for n in names), "Private SDK logging required")


def validate_target(target):
    require(type(target) is dict and set(target) == {"account_id", "principal_arn", "region", "repository"}, "Exact ECR target required")
    account = target["account_id"]
    require(type(account) is str and re.fullmatch(r"[0-9]{12}", account) and target["region"] == REGION
            and target["repository"] == REPOSITORY, "Exact Ohio alpha repository required")
    require(type(target["principal_arn"]) is str and re.fullmatch(
        rf"arn:aws:iam::{account}:user/[A-Za-z0-9+=,.@_/-]{{1,128}}", target["principal_arn"]), "Exact IAM user required")


def registry_url(target):
    return f"https://{target['account_id']}.dkr.ecr.{REGION}.amazonaws.com"


def _jsonable(value, depth=0):
    require(depth <= 20, "Bounded SDK response required")
    if type(value) is datetime:
        require(value.utcoffset() is not None, "Aware SDK time required")
        return {"sdk_datetime_utc": value.astimezone(timezone.utc).isoformat()}
    if value is None or type(value) in (bool, int):
        return value
    if type(value) is float:
        require(math.isfinite(value), "Finite SDK response required")
        return value
    if type(value) is str:
        require(len(value) <= MAX_RESPONSE, "Bounded SDK text required")
        return value
    if type(value) is list:
        require(len(value) <= 1000, "Bounded SDK list required")
        return [_jsonable(v, depth + 1) for v in value]
    require(type(value) is dict and len(value) <= 1000 and all(type(k) is str for k in value), "Plain SDK response required")
    return {k: _jsonable(v, depth + 1) for k, v in value.items()}


def _ack(response):
    meta = response.get("ResponseMetadata", {})
    require(type(meta.get("HTTPStatusCode")) is int and meta["HTTPStatusCode"] == 200
            and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0, "Single acknowledged ECR call required")


def explicit_clients(credentials):
    """Construct dedicated clients from explicit values; never resolve providers.

    This performs no AWS calls. Caller owns their lifetime and closes both.
    """
    try:
        _sdk(); _logging()
        require(type(credentials) is dict and set(credentials) == {"access_key_id", "secret_access_key", "session_token"}, "Explicit credentials required")
        require(all(type(credentials[k]) is str and 16 <= len(credentials[k]) <= 256
                    for k in ("access_key_id", "secret_access_key")), "Explicit credentials required")
        require(credentials["session_token"] is None or (type(credentials["session_token"]) is str
                and 1 <= len(credentials["session_token"]) <= 16384), "Bounded session token required")
        from botocore.config import Config
        from botocore.credentials import CredentialResolver
        from botocore.loaders import Loader
        from botocore.session import Session
        from botocore.tokens import TokenProviderChain
        variables = {k: (None, None, v[2], v[3]) for k, v in Session.SESSION_VARIABLES.items()}
        variables.update({k: (None, None, v, None) for k, v in {"config_file": "/dev/null", "credentials_file": "/dev/null",
            "profile": None, "data_path": None, "csm_enabled": False, "defaults_mode": "legacy"}.items()})
        session = Session(session_vars=variables)
        session.register_component("credential_provider", CredentialResolver([]))
        session.register_component("token_provider", TokenProviderChain([]))
        session.register_component("data_loader", Loader(extra_search_paths=[Loader.BUILTIN_DATA_PATH], include_default_search_paths=False))
        session.set_credentials(credentials["access_key_id"], credentials["secret_access_key"], credentials["session_token"])
        clients = []
        try:
            for name in ("sts", "ecr"):
                clients.append(session.create_client(name, region_name=REGION, endpoint_url=ENDPOINTS[name], verify=True,
                    config=Config(signature_version="v4", proxies={}, retries={"mode": "standard", "total_max_attempts": 1},
                        connect_timeout=10, read_timeout=20, use_fips_endpoint=False, use_dualstack_endpoint=False,
                        ignore_configured_endpoint_urls=True, endpoint_discovery_enabled=False)))
            return tuple(clients)
        except BaseException:
            for client in clients:
                client.close()
            raise
    except Exception:
        raise EcrControlError() from None


class EcrControlTransport:
    """One-use explicit client pair, never a general callable/operation adapter."""
    def __init__(self, sts_client, ecr_client):
        _sdk()
        self._clients = {"sts": sts_client, "ecr": ecr_client}
        self._pid, self._used, self._lock = os.getpid(), False, Lock()
        self._receipts, self._bytes, self._password = [], 0, None
        self._before_call = None
        self._provider = self._check()

    @property
    def receipts(self):
        return tuple(self._receipts)

    def _check(self):
        from botocore.client import BaseClient
        from botocore.credentials import Credentials
        _sdk(); _logging()
        require(os.getpid() == self._pid, "Client process changed")
        providers = []
        for name, client in self._clients.items():
            require(isinstance(client, BaseClient), "Genuine pinned SDK client required")
            meta, config, signer = client.meta, client.meta.config, client._request_signer
            require(meta.service_model.service_name == name and meta.region_name == REGION and meta.endpoint_url == ENDPOINTS[name]
                and signer._region_name == REGION and signer._signing_name == name and type(signer._credentials) is Credentials,
                "Exact static authenticated ECR route required")
            require(config.signature_version == "v4" and config.retries == {"mode": "standard", "total_max_attempts": 1}
                and client._endpoint.http_session._verify is True and config.proxies == {}, "Qualified private SDK configuration required")
            require(all(type(t) in (int, float) and math.isfinite(t) and 0 < t <= 30
                        for t in (config.connect_timeout, config.read_timeout)), "Bounded SDK timeout required")
            providers.append(signer._credentials)
        require(providers[0] is providers[1] and (not hasattr(self, "_provider") or providers[0] is self._provider), "Shared unchanged signer required")
        return providers[0]

    @contextmanager
    def _wire(self, client, service, method):
        transport = client._endpoint.http_session
        with _LOCK:
            require(id(transport) not in _ACTIVE, "Dedicated ECR transport in use")
            original, consumed, permit = transport.send, False, Lock()
            def send(request):
                nonlocal consumed
                with permit:
                    require(not consumed, "Additional ECR wire request refused")
                    consumed = True
                self._check()
                url = urlsplit(request.url)
                require(url.scheme == "https" and url.netloc == urlsplit(ENDPOINTS[service]).netloc
                        and url.path in ("", "/") and not url.query and not url.fragment and request.method == "POST", "Exact ECR wire route required")
                if service == "ecr":
                    target = request.headers.get("X-Amz-Target")
                    if type(target) is bytes: target = target.decode("ascii")
                    require(target == "AmazonEC2ContainerRegistry_V20150921." + method, "Exact ECR wire operation required")
                return original(request)
            transport.send = send
            _ACTIVE.add(id(transport))
        try:
            yield
        finally:
            with _LOCK:
                transport.send = original
                _ACTIVE.remove(id(transport))

    def _capture(self, index, response):
        blob = canonical_json(_jsonable(response))
        require(len(blob) <= MAX_RESPONSE and self._bytes + len(blob) <= MAX_TOTAL, "Private ECR response bound exceeded")
        self._bytes += len(blob)
        old = self._receipts[index]
        self._receipts[index] = EcrReceipt(old.method, old.request_bytes, blob, True, False)

    def _call(self, service, method, body, *, absent=False):
        from botocore.exceptions import ClientError
        self._check()
        if self._before_call is not None:
            self._before_call()
        require(len(self._receipts) < 3, "Closed ECR call count exceeded")
        client = self._clients[service]
        index = len(self._receipts)
        self._receipts.append(EcrReceipt(method, canonical_json(body), attempted=True))
        try:
            with self._wire(client, service, method):
                response = getattr(client, METHODS[method])(**body)
        except ClientError as exc:
            self._capture(index, exc.response)
            meta = exc.response.get("ResponseMetadata", {})
            if (absent and exc.response.get("Error", {}).get("Code") == "RepositoryNotFoundException"
                    and type(meta.get("HTTPStatusCode")) is int and meta["HTTPStatusCode"] == 400
                    and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0):
                return None
            raise EcrControlError() from None
        self._capture(index, response)
        _ack(response); self._check()
        old = self._receipts[index]
        self._receipts[index] = EcrReceipt(old.method, old.request_bytes, old.response_bytes, True, True)
        return response

    @staticmethod
    def _repository(response, target):
        require(type(response) is dict, "Repository response required")
        value = response.get("repository")
        if value is None:
            values = response.get("repositories")
            require(type(values) is list and len(values) == 1 and not response.get("nextToken"), "Single exact repository required")
            value = values[0]
        require(type(value) is dict and value.get("registryId") == target["account_id"] and value.get("repositoryName") == REPOSITORY
            and value.get("repositoryArn") == f"arn:aws:ecr:{REGION}:{target['account_id']}:repository/{REPOSITORY}"
            and value.get("repositoryUri") == registry_url(target)[8:] + "/" + REPOSITORY
            and value.get("imageTagMutability") == "IMMUTABLE" and not value.get("imageTagMutabilityExclusionFilters")
            and value.get("encryptionConfiguration") == {"encryptionType": "AES256"}, "Exact immutable AES256 repository required")
        return {k: value[k] for k in ("registryId", "repositoryName", "repositoryArn", "repositoryUri", "imageTagMutability")}

    def run(self, operation, target, image_digest=None, *, before_call=None):
        """Only after a durable caller claim. Return public projection, not secrets."""
        try:
            validate_target(target)
            require(operation in OPERATIONS and (image_digest is None if operation != "read_image" else
                type(image_digest) is str and re.fullmatch(r"sha256:[0-9a-f]{64}", image_digest)), "Fixed ECR operation required")
            self._check()
            with self._lock:
                require(not self._used, "ECR capability already consumed")
                self._used = True
                self._before_call = before_call
            started = time.time()
            identity = self._call("sts", "GetCallerIdentity", {})
            require(identity.get("Account") == target["account_id"] and identity.get("Arn") == target["principal_arn"], "STS identity mismatch")
            common = {"registryId": target["account_id"], "repositoryNames": [REPOSITORY]}
            # Pull-only policy intentionally excludes DescribeRepositories.
            # Token issuance authenticates the principal/registry, not repository
            # existence or effective IAM. Those are explicit operator evidence.
            repository = None if operation in {"issue_token", "read_image"} else self._call(
                "ecr", "DescribeRepositories", common, absent=operation == "create_repository")
            if operation == "create_repository":
                require(repository is None, "Repository already exists; no create")
                response = self._call("ecr", "CreateRepository", dict(registryId=target["account_id"], repositoryName=REPOSITORY,
                    imageTagMutability="IMMUTABLE", encryptionConfiguration={"encryptionType": "AES256"}))
                return {"repository": self._repository(response, target)}
            projection = {} if operation in {"issue_token", "read_image"} else {"repository": self._repository(repository, target)}
            if operation == "describe_repository":
                return projection
            if operation == "read_image":
                response = self._call("ecr", "BatchGetImage", dict(registryId=target["account_id"], repositoryName=REPOSITORY,
                    imageIds=[{"imageDigest": image_digest}], acceptedMediaTypes=["application/vnd.oci.image.manifest.v1+json"]))
                images = response.get("images")
                require(not response.get("failures") and type(images) is list and len(images) == 1, "Single exact registry image required")
                value = images[0]
                require(value.get("registryId") == target["account_id"] and value.get("repositoryName") == REPOSITORY
                    and value.get("imageId", {}).get("imageDigest") == image_digest and type(value.get("imageManifest")) is str
                    and value.get("imageManifestMediaType") == "application/vnd.oci.image.manifest.v1+json"
                    and "sha256:" + hashlib.sha256(value["imageManifest"].encode()).hexdigest() == image_digest, "Exact returned OCI manifest required")
                return {"registry_id": target["account_id"], "repository_name": REPOSITORY,
                        "image_digest": image_digest, "manifest_sha256": image_digest[7:], "image_qualified": False}
            response = self._call("ecr", "GetAuthorizationToken", {})
            values = response.get("authorizationData")
            require(type(values) is list and len(values) == 1, "One exact registry credential required")
            value = values[0]
            require(type(value) is dict and value.get("proxyEndpoint") == registry_url(target), "Exact credential endpoint required")
            expiry = value.get("expiresAt")
            require(type(expiry) is datetime and expiry.utcoffset() is not None
                    and time.time() < expiry.timestamp() <= started + 12 * 3600 + 300, "Bounded returned token expiry required")
            token = value.get("authorizationToken")
            require(type(token) is str and 1 <= len(token) <= 65536, "Locally bounded registry credential required")
            decoded = base64.b64decode(token, validate=True)
            require(decoded.startswith(b"AWS:") and 16 <= len(decoded[4:]) <= 16384
                    and all(33 <= b <= 126 for b in decoded[4:]), "Fixed private credential profile required")
            self._password = decoded[4:]
            return {"registry_id": target["account_id"], "declared_repository": REPOSITORY,
                    "proxy_endpoint": value["proxyEndpoint"], "expires_at": expiry.astimezone(timezone.utc).isoformat(),
                    "repository_scope_provider_verified": False}
        except Exception:
            raise EcrControlError() from None
