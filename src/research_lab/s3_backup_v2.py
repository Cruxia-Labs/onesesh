"""Versioned one-wire-call correction over the frozen S3 backup journal.

Injected, exclusively owned qualified SDK clients only. This does not create
clients, discover credentials, widen IAM, retry, settle liabilities or activate
restored state. The original schema-1 journal and private receipt remain exact.
"""
from contextlib import contextmanager
import hashlib
import http.client
from importlib import metadata
import logging
from pathlib import Path
from threading import Lock
from urllib.parse import quote, urlsplit

from .contracts import require
from . import s3_backup as frozen
from .s3_backup import S3BackupConfig, S3BackupError, S3BackupTransport

TRANSPORT_VERSION = 2
BASE_SOURCE_SHA256 = "f3dd09febea852a4806c20acf4cc22e72a6bb83e8f762efa60dba6256a1a3407"
SDK_VERSIONS = {"botocore": "1.43.110", "urllib3": "2.8.0", "jmespath": "1.1.0",
                "python-dateutil": "2.9.0.post0", "six": "1.17.0"}
METHODS = {
    "get_bucket_location": "GET", "get_bucket_versioning": "GET", "get_public_access_block": "GET",
    "get_bucket_ownership_controls": "GET", "get_bucket_encryption": "GET", "get_bucket_policy": "GET",
    "put_object": "PUT", "create_multipart_upload": "POST", "upload_part": "PUT",
    "complete_multipart_upload": "POST", "list_parts": "GET", "head_object": "HEAD", "get_object": "GET",
}
_INSTALL_LOCK = Lock()
_ACTIVE_TRANSPORTS = set()


def _quiet():
    names = {"botocore", "boto3", "urllib3"}
    names.update(name for name in logging.Logger.manager.loggerDict if name.startswith(("botocore", "boto3", "urllib3")))
    require(not any(logging.getLogger(name).isEnabledFor(logging.DEBUG) for name in names)
            and http.client.HTTPConnection.debuglevel == 0, "Backup SDK/HTTP debug logging must be disabled")


@contextmanager
def _one_wire(client, config, method, args):
    """Consume before transport, including nested SDK redirect/probe paths.

    Qualified URLLib3Session uses urllib3 Retry(False). A custom original send
    that retries internally is trusted-code misuse, not stopped by this wrapper.
    Clients must be dedicated and not otherwise used/modified concurrently.
    """
    transport = client._endpoint.http_session
    with _INSTALL_LOCK:
        require(id(transport) not in _ACTIVE_TRANSPORTS, "Backup transport already in use")
        original = transport.send
        require(callable(original), "Qualified backup transport send required")
        used = False
        permit = Lock()
        def send(request):
            nonlocal used
            with permit:
                require(not used, "Additional backup wire request refused; retain journal uncertainty")
                used = True  # Response loss or route rejection cannot renew it.
            url = urlsplit(request.url)
            host = f"s3.{config.region}.amazonaws.com"
            virtual = f"{config.bucket}.{host}"
            key = args.get("Key", "")
            path = "/" + quote(key, safe="/~")
            expected_path = path if url.netloc == virtual else "/" + config.bucket + (path if key else "")
            require(url.scheme == "https" and url.netloc in {host, virtual} and not url.fragment
                    and url.path == expected_path and request.method == METHODS[method],
                    "Exact backup regional method/bucket/key route required")
            return original(request)
        transport.send = send
        _ACTIVE_TRANSPORTS.add(id(transport))
    state = {"sent": lambda: used}
    try:
        yield state
    finally:
        with _INSTALL_LOCK:
            transport.send = original
            _ACTIVE_TRANSPORTS.remove(id(transport))


class S3BackupTransportV2(S3BackupTransport):
    """Same explicit publish/status/retrieve/restore API, bounded SDK transport."""

    def _client(self):
        super()._client()
        try:
            require(hashlib.sha256(Path(frozen.__file__).read_bytes()).hexdigest() == BASE_SOURCE_SHA256,
                    "Frozen backup journal implementation changed")
            require(all(metadata.version(package) == version for package, version in SDK_VERSIONS.items()),
                    "Explicitly qualified backup SDK versions required")
            from botocore.httpsession import URLLib3Session
            client = self.client
            config = client.meta.config
            require(type(client._endpoint.http_session) is URLLib3Session,
                    "Qualified ordinary SDK HTTP session required")
            require(client.meta.service_model.service_name == "s3" and config.signature_version == "s3v4"
                    and config.proxies == {}, "Signed S3 client with explicit empty proxy configuration required")
            require(config.retries == {"mode": "standard", "total_max_attempts": 1}
                    and type(config.retries.get("total_max_attempts")) is int,
                    "Exactly one standard SDK attempt must be configured")
            signer = client._request_signer
            require(signer._region_name == self.config.region and signer._signing_name == "s3"
                    and signer._credentials is not None, "Exact regional signing route required")
            _quiet()
        except (AttributeError, TypeError, KeyError, metadata.PackageNotFoundError):
            raise S3BackupError("Qualified backup SDK configuration is unavailable") from None

    def _call(self, method, **args):
        require(method in METHODS, "Backup SDK operation is not released")
        self._client()
        with _one_wire(self.client, self.config, method, args) as permit:
            result = super()._call(method, **args)
            response = result.get("ResponseMetadata", {}) if isinstance(result, dict) else {}
            require(permit["sent"]() and type(response.get("HTTPStatusCode")) is int
                    and 200 <= response["HTTPStatusCode"] < 300 and type(response.get("RetryAttempts")) is int
                    and response["RetryAttempts"] == 0,
                    "Backup acknowledgement is not one qualified wire response")
            return result
