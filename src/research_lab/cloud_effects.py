"""Trusted-director, one-attempt cloud provisioning adapter; inert construction.

No credential discovery, SDK import, scheduler, recovery, accounting, or IAM
administration. Injected factories/verifiers are trusted capabilities, not a
sandbox against hostile Python. Only Runtime owns coordinator transactions.
"""
from __future__ import annotations

import base64
from contextlib import contextmanager
from datetime import datetime, timezone
from functools import wraps
import hashlib
import http.client
import ipaddress
import json
import logging
import math
from pathlib import Path
import re
import time
from threading import Lock
from urllib.parse import urlsplit

from .contracts import ContractError, canonical_json, digest, require, require_digest
from .runtime import Runtime

REGION = "us-east-2"
PROJECT = "research-lab-alpha"
SOURCE_FILES = ("src/research_lab/artifacts.py", "src/research_lab/contracts.py",
                "src/research_lab/runtime.py", "src/research_lab/cloud_effects.py", "src/research_lab/source_phase.py",
                "deploy/render_bootstrap.py", "deploy/bootstrap_host.sh")
OPERATIONS = {
    "lightsail:CreateInstances": "create_instances",
    "lightsail:CreateDisk": "create_disk",
    "lightsail:AttachDisk": "attach_disk",
    "lightsail:PutInstancePublicPorts": "put_instance_public_ports",
    "s3:CreateBucket": "create_bucket",
    "s3:PutPublicAccessBlock": "put_public_access_block",
    "s3:PutBucketOwnershipControls": "put_bucket_ownership_controls",
    "s3:PutBucketVersioning": "put_bucket_versioning",
    "s3:PutBucketEncryption": "put_bucket_encryption",
    "s3:PutBucketPolicy": "put_bucket_policy",
}
RELEASE = "cloud.release:"
BINDING = "cloud.execution:"
RECEIPT = "cloud.receipt:"
_TRANSPORT_LOCK = Lock()
_ACTIVE_TRANSPORTS = set()


class CloudEffectError(ContractError):
    """Fixed public refusal. Private callback/SDK exceptions are never echoed."""


def _guard(method):
    @wraps(method)
    def wrapped(*args, **kwargs):
        try:
            return method(*args, **kwargs)
        except Exception:
            raise CloudEffectError("Cloud operation refused; inspect retained metadata without resending") from None
    return wrapped


def _plain(value):
    return json.loads(canonical_json(value))


def _exact(value, names):
    require(type(value) is dict and set(value) == set(names), "Unsupported cloud descriptor")


def _identifier(value):
    require(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", value),
            "Bounded director identity required")


def _epoch(value):
    require(type(value) in {int, float} and math.isfinite(value) and 0 < value < 4102444800,
            "Valid cloud deadline required")
    return float(value)


def _arn(value, account, kind):
    require(type(value) is str and re.fullmatch(
        rf"arn:aws:lightsail:{REGION}:{account}:{kind}/[A-Za-z0-9-]{{1,128}}", value),
        "Exact observed resource ARN required")


def _resources(resources, account):
    _exact(resources, {"instance_name", "disk_name", "bucket", "availability_zone",
                       "blueprint_id", "bundle_id", "ssh_cidrs", "instance_arn", "disk_arn",
                       "bootstrap_sha256", "bucket_policy_sha256"})
    for key in ("instance_name", "disk_name"):
        require(type(resources[key]) is str and re.fullmatch(
            r"research-lab-alpha-[a-z0-9][a-z0-9-]{0,40}", resources[key]), "New alpha name required")
    bucket = resources["bucket"]
    require(type(bucket) is str and len(bucket) <= 63 and re.fullmatch(
        r"[a-z0-9][a-z0-9-]*-research-lab-alpha-[a-z0-9][a-z0-9-]*", bucket), "Exact new alpha bucket required")
    require(resources["availability_zone"] in {REGION + c for c in "abc"}, "Ohio zone required")
    for key in ("blueprint_id", "bundle_id"):
        require(type(resources[key]) is str and re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,63}", resources[key]),
                "Exact reviewed catalog selection required")
    cidrs = resources["ssh_cidrs"]
    require(type(cidrs) is list and 1 <= len(cidrs) <= 8 and len(set(cidrs)) == len(cidrs),
            "Bounded exact SSH source list required")
    for cidr in cidrs:
        address = ipaddress.IPv4Network(cidr, strict=True)
        require(str(address) == cidr and 24 <= address.prefixlen <= 32
                and address.is_global and not address.is_multicast, "Restricted public SSH source required")
    for field, kind in (("instance_arn", "Instance"), ("disk_arn", "Disk")):
        if resources[field] is not None:
            _arn(resources[field], account, kind)
    for key in ("bootstrap_sha256", "bucket_policy_sha256"):
        require_digest(resources[key])


def _bucket_policy(text, resources):
    require(type(text) is str and len(text.encode()) <= 16384, "Bounded bucket policy required")
    policy = json.loads(text)
    # A single spelling prevents duplicate JSON keys/noncanonical hidden content.
    require(canonical_json(policy).decode() == text
            and digest(policy) == resources["bucket_policy_sha256"], "Exact reviewed bucket policy required")
    bucket = "arn:aws:s3:::" + resources["bucket"]
    expected = {"Version": "2012-10-17", "Statement": [
        {"Sid": "DenyInsecureTransport", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
         "Resource": [bucket, bucket + "/*"], "Condition": {"Bool": {"aws:SecureTransport": "false"}}},
        {"Sid": "DenyNonSSES3Override", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
         "Resource": bucket + "/*", "Condition": {"Null": {"s3:x-amz-server-side-encryption": "false"},
         "StringNotEquals": {"s3:x-amz-server-side-encryption": "AES256"}}},
        {"Sid": "DenyCustomerProvidedEncryptionKeys", "Effect": "Deny", "Principal": "*", "Action": "s3:PutObject",
         "Resource": bucket + "/*", "Condition": {"Null": {"s3:x-amz-server-side-encryption-customer-algorithm": "false"}}},
    ]}
    require(policy == expected, "Only the reviewed deny-only encryption/TLS policy is permitted")


def _request(operation, body, resources, account):
    require(operation in OPERATIONS and type(body) is dict, "Cloud operation is not permitted")
    r = resources
    tags = [{"key": "Project", "value": PROJECT}]
    if operation == "lightsail:CreateInstances":
        _exact(body, {"instanceNames", "availabilityZone", "blueprintId", "bundleId", "ipAddressType", "tags", "userData"})
        expected = dict(instanceNames=[r["instance_name"]], availabilityZone=r["availability_zone"],
                        blueprintId=r["blueprint_id"], bundleId=r["bundle_id"], ipAddressType="ipv4", tags=tags)
        require({k: body[k] for k in expected} == expected, "Only one exact new alpha instance is permitted")
        script = body["userData"]
        require(type(script) is str and 1 <= len(script.encode()) <= 65536
                and hashlib.sha256(script.encode()).hexdigest() == r["bootstrap_sha256"],
                "Byte-exact reviewed public bootstrap required")
    elif operation == "lightsail:CreateDisk":
        require(body == dict(diskName=r["disk_name"], availabilityZone=r["availability_zone"], sizeInGb=32, tags=tags)
                and type(body["sizeInGb"]) is int, "Only the exact new 32 GB alpha disk is permitted")
    elif operation == "lightsail:AttachDisk":
        _arn(r["instance_arn"], account, "Instance"); _arn(r["disk_arn"], account, "Disk")
        require(body == dict(diskName=r["disk_name"], instanceName=r["instance_name"], diskPath="/dev/xvdf"),
                "Only the exact approved disk/instance/path attachment is permitted")
    elif operation == "lightsail:PutInstancePublicPorts":
        _arn(r["instance_arn"], account, "Instance")
        require(body == dict(instanceName=r["instance_name"], portInfos=[{
            "fromPort": 22, "toPort": 22, "protocol": "tcp", "cidrs": r["ssh_cidrs"]}]),
            "Only the exact restricted SSH firewall is permitted")
        require(type(body["portInfos"][0]["fromPort"]) is int
                and type(body["portInfos"][0]["toPort"]) is int, "Integer SSH ports required")
    else:
        base = dict(Bucket=r["bucket"], ExpectedBucketOwner=account)
        if operation == "s3:CreateBucket":
            expected = dict(Bucket=r["bucket"], CreateBucketConfiguration={"LocationConstraint": REGION},
                            ObjectOwnership="BucketOwnerEnforced")
        elif operation == "s3:PutPublicAccessBlock":
            expected = dict(base, PublicAccessBlockConfiguration={key: True for key in (
                "BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")})
            require(type(body.get("PublicAccessBlockConfiguration")) is dict
                    and all(v is True for v in body["PublicAccessBlockConfiguration"].values()), "Strict public-access block required")
        elif operation == "s3:PutBucketOwnershipControls":
            expected = dict(base, OwnershipControls={"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]})
        elif operation == "s3:PutBucketVersioning":
            expected = dict(base, VersioningConfiguration={"Status": "Enabled"})
        elif operation == "s3:PutBucketEncryption":
            expected = dict(base, ServerSideEncryptionConfiguration={"Rules": [{
                "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]})
        else:
            _exact(body, {*base, "Policy"})
            _bucket_policy(body["Policy"], r)
            expected = dict(base, Policy=body["Policy"])
        require(body == expected, "Only the exact owner-bound bucket configuration is permitted")


def _response_value(value, depth=0):
    """Retain SDK values privately; never repr arbitrary objects or exceptions."""
    require(depth <= 32, "Response depth exceeded")
    if value is None or type(value) in {bool, int, str}:
        return value
    if type(value) is float:
        require(math.isfinite(value), "Nonfinite response")
        return value
    if type(value) is datetime:
        require(value.utcoffset() is not None, "Unzoned SDK timestamp")
        return {"__sdk_datetime__": value.astimezone(timezone.utc).isoformat()}
    if type(value) is bytes:
        return {"__sdk_bytes_base64__": base64.b64encode(value).decode()}
    if type(value) is list:
        require(len(value) <= 10000, "Oversized response list")
        return [_response_value(v, depth + 1) for v in value]
    require(type(value) is dict and len(value) <= 10000 and all(type(k) is str for k in value),
            "Unsupported SDK response value")
    return {k: _response_value(v, depth + 1) for k, v in value.items()}


def _client(client, service):
    meta, config = client.meta, client.meta.config
    require(meta.service_model.service_name == service and meta.region_name == REGION
            and meta.endpoint_url == f"https://{service}.{REGION}.amazonaws.com", "Pinned regional HTTPS client required")
    require(client._endpoint.http_session._verify is True, "Explicit TLS verification required")
    require(type(config.retries) is dict and set(config.retries) == {"mode", "total_max_attempts"}
            and config.retries["mode"] == "standard"
            and type(config.retries["total_max_attempts"]) is int
            and config.retries["total_max_attempts"] == 1, "SDK retries must be disabled")
    require(config.signature_version == ("s3v4" if service == "s3" else "v4"), "Signed regional client required")
    require(all(type(t) in {int, float} and math.isfinite(t) and 0 < t <= 30
                for t in (config.connect_timeout, config.read_timeout)), "Bounded SDK timeouts required")
    signer = client._request_signer
    require(signer._region_name == REGION and signer._signing_name == service
            and signer._credentials is not None, "Exact signing route required")
    return signer._credentials


def _logging():
    names = {"botocore", "boto3", "urllib3"}
    names.update(n for n in logging.Logger.manager.loggerDict if n.startswith(("botocore", "boto3", "urllib3")))
    require(not any(logging.getLogger(n).isEnabledFor(logging.DEBUG) for n in names)
            and http.client.HTTPConnection.debuglevel == 0, "Response debug logging must be disabled")


@contextmanager
def _one_request(client, service, bucket=None):
    """Bound the trusted botocore transport, including redirect/probe paths.

    Standard retries=1 does NOT disable S3's region redirector. Its nested
    HeadBucket and replay both reach this same transport and consume no second
    permit. Qualified botocore's delegated transport uses urllib3 Retry(False).
    Dedicated clients must not be used or modified concurrently by their owner.
    """
    transport = client._endpoint.http_session
    with _TRANSPORT_LOCK:
        require(id(transport) not in _ACTIVE_TRANSPORTS, "Cloud transport already in use")
        original = transport.send
        require(callable(original), "Qualified cloud transport required")
        used = False
        permit = Lock()
        def send(request):
            nonlocal used
            with permit:
                require(not used, "Additional cloud transport request refused")
                # Consume before delegation: loss of response never restores it.
                used = True
            url = urlsplit(request.url)
            hosts = {f"{service}.{REGION}.amazonaws.com"}
            if service == "s3":
                hosts.add(f"{bucket}.s3.{REGION}.amazonaws.com")
            require(url.scheme == "https" and url.netloc in hosts and not url.fragment
                    and request.method == ("PUT" if service == "s3" else "POST"),
                    "Exact regional transport route required")
            return original(request)
        transport.send = send
        _ACTIVE_TRANSPORTS.add(id(transport))
    try:
        yield
    finally:
        with _TRANSPORT_LOCK:
            transport.send = original
            _ACTIVE_TRANSPORTS.remove(id(transport))


class _ClaimRuntime(Runtime):
    def __init__(self, root, validate, binding):
        super().__init__(root)
        self.validate, self.binding = validate, binding

    def _mutate(self, kind, payload, action, **kwargs):
        require(kind == "attempt.claimed", "Cloud guarded runtime only claims")
        def guarded(connection):
            self.validate(connection)
            return {**action(connection), "cloud_binding": self.binding}
        return super()._mutate(kind, {**payload, "cloud_binding": self.binding}, guarded, **kwargs)


class CloudEffects:
    def __init__(self, runtime: Runtime, *, source_root=None, client_factory=None,
                 preflight=None, bootstrap_verifier=None, clock=time.time):
        self.runtime = runtime
        self.source_root = Path(source_root) if source_root is not None else Path(__file__).resolve().parents[2]
        self.client_factory, self.preflight = client_factory, preflight
        self.bootstrap_verifier, self.clock = bootstrap_verifier, clock

    def source_fingerprints(self):
        return {name: hashlib.sha256((self.source_root / name).read_bytes()).hexdigest() for name in SOURCE_FILES}

    @staticmethod
    def _meta(connection, key):
        return Runtime._meta(connection, key)

    @staticmethod
    def _save(connection, key, value):
        prior = Runtime._meta(connection, key)
        require(prior is None or prior == value, "Cloud binding is immutable")
        if prior is None:
            connection.execute("INSERT INTO meta VALUES(?,?)", (key, canonical_json(value).decode()))

    def _private(self, connection, sha):
        require_digest(sha)
        row = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
        require(row is not None and row["visibility"] == row["purpose"] == "private_continuation",
                "Registered private cloud artifact required")
        blob = self.runtime.artifacts.read(sha)
        require(len(blob) == row["size_bytes"], "Cloud artifact size changed")
        return blob

    def _release(self, connection, release_id, expected=None, *, fresh=True):
        release = self._meta(connection, RELEASE + release_id)
        require(release is not None and release.get("schema_version") == 1, "Installed cloud release required")
        require(expected is None or digest(release) == expected, "Exact cloud release required")
        require(release["source_sha256"] == self.source_fingerprints(), "Reviewed cloud source changed")
        self._private(connection, release["permission_sha256"])
        if fresh:
            now = _epoch(self.clock())
            require(release["installed_at"] <= now < release["expires_at"], "Cloud release expired or clock reversed")
        return release

    @_guard
    def install_release(self, release_id, *, account_id, principal_arn, resources,
                        requests, source_sha256, permission_sha256, expires_at,
                        expected_head=None, command_id=None):
        """Trusted director only; not exposed through investigator/UI tools.

        requests maps permitted operation names to exact body, request_sha256,
        reservation_nano_usd. Permission bytes must already be privately retained.
        User data additionally requires a trusted pure known-renderer verifier.
        """
        _identifier(release_id)
        require(type(account_id) is str and re.fullmatch(r"[0-9]{12}", account_id), "Exact account required")
        require(type(principal_arn) is str and re.fullmatch(
            rf"arn:aws:iam::{account_id}:user/[A-Za-z0-9+=,.@_/-]{{1,128}}", principal_arn), "Exact deployer principal required")
        resources, source_sha256, requests = _plain(resources), _plain(source_sha256), _plain(requests)
        _resources(resources, account_id)
        require(source_sha256 == self.source_fingerprints(), "Explicit reviewed source map required")
        require(type(requests) is dict and 1 <= len(requests) <= len(OPERATIONS), "Bounded exact operation set required")
        now, expires = _epoch(self.clock()), _epoch(expires_at)
        limit = 900 if "lightsail:AttachDisk" in requests else 3600
        require(0 < expires - now <= limit, "Bounded cloud release expiry required")
        entries = {}
        blobs = {}
        for operation, item in requests.items():
            _exact(item, {"body", "request_sha256", "reservation_nano_usd"})
            _request(operation, item["body"], resources, account_id)
            blob = canonical_json(item["body"])
            require(len(blob) <= 128 * 1024 and digest(item["body"]) == item["request_sha256"], "Exact bounded request hash required")
            amount = item["reservation_nano_usd"]
            require(type(amount) is int and 0 < amount <= 10**15, "Positive planning reservation required")
            if operation == "lightsail:CreateInstances":
                require(callable(self.bootstrap_verifier), "Known public bootstrap verifier required")
                require(self.bootstrap_verifier(item["body"]["userData"], resources["bootstrap_sha256"],
                                               dict(source_sha256)) is True, "Bootstrap must match known renderer and public configuration")
            entries[operation] = {k: item[k] for k in ("request_sha256", "reservation_nano_usd")}
            blobs[operation] = blob
        release = dict(schema_version=1, release_id=release_id, account_id=account_id,
                       principal_arn=principal_arn, region=REGION, resources=resources,
                       requests=entries, source_sha256=source_sha256, permission_sha256=permission_sha256,
                       installed_at=now, expires_at=expires, bootstrap_verified="lightsail:CreateInstances" in entries)
        with self.runtime._read() as connection:
            self._private(connection, permission_sha256)
            require(self._meta(connection, "authority") is not None, "Released runtime authority required")
            require(self._meta(connection, RELEASE + release_id) is None, "Release identity already installed")
            if expected_head is not None:
                require(expected_head == self.runtime._head(connection), "Stale expected head")
        # Publish immutable bytes outside the transaction; registration and the
        # release become visible together under Runtime's sole writer. An
        # interrupted/stale installation may leave unregistered inert blobs.
        for blob in blobs.values():
            self.runtime.artifacts.put(blob)
        def retain(connection):
            require(source_sha256 == self.source_fingerprints(), "Reviewed cloud source changed")
            require(now <= _epoch(self.clock()) < expires, "Release expired during installation")
            require(self._meta(connection, "authority") is not None, "Released runtime authority required")
            self._private(connection, permission_sha256)
            for operation, entry in entries.items():
                sha = entry["request_sha256"]
                existing = connection.execute("SELECT * FROM artifacts WHERE sha256=?", (sha,)).fetchone()
                require(existing is None or (existing["visibility"] == existing["purpose"] == "private_continuation"
                        and existing["media_type"] == "application/json"), "Private request role is immutable")
                require(self.runtime.artifacts.read(sha) == blobs[operation], "Retained request changed")
                connection.execute("INSERT OR IGNORE INTO artifacts VALUES(?,?,?,?,?)",
                    (sha, len(blobs[operation]), "application/json", "private_continuation", "private_continuation"))
            self._save(connection, RELEASE + release_id, release)
            return {"release_id": release_id, "release_sha256": digest(release), "dispatch_authorized": False}
        return self.runtime._mutate("cloud.release_installed", {"release": release}, retain,
                                    expected_head=expected_head, command_id=command_id)

    @staticmethod
    def _spec(release, operation):
        # Release names, time, policy and reservations cannot disguise a repeat
        # of an identical external request. Explicit replication is unsupported.
        return dict(schema_version=1, kind="cloud_effect", account_id=release["account_id"],
                    region=REGION, operation=operation,
                    request_sha256=release["requests"][operation]["request_sha256"])

    def _bound(self, connection, execution_id, *, fresh=True, required_status=None):
        binding = self._meta(connection, BINDING + execution_id)
        require(binding is not None, "Prepared cloud execution required")
        release = self._release(connection, binding["release_id"], binding["release_sha256"], fresh=fresh)
        run = self.runtime._row(connection, "executions", execution_id)
        attempts = connection.execute("SELECT * FROM attempts WHERE execution_id=? ORDER BY ordinal", (execution_id,)).fetchall()
        require(len(attempts) == 1 and attempts[0]["id"] == binding["attempt_id"], "Cloud recovery attempts are not implemented")
        entry = release["requests"][binding["operation"]]
        require(run["resource"] == "cpu" and run["investigator_id"] is None
                and run["original_reservation_nano_usd"] == entry["reservation_nano_usd"]
                and attempts[0]["reservation_nano_usd"] == entry["reservation_nano_usd"], "Exact cloud planning reservation required")
        if required_status is not None:
            require(run["status"] == attempts[0]["status"] == required_status
                    and run["reservation_nano_usd"] == entry["reservation_nano_usd"]
                    and run["settled_spend_nano_usd"] is None and attempts[0]["settled"] == 0
                    and run["needs_reconciliation"] == 0 and run["accepted_result_id"] is None
                    and connection.execute("SELECT 1 FROM outcomes WHERE attempt_id=?",
                                           (binding["attempt_id"],)).fetchone() is None,
                    "Current untouched cloud attempt and full unsettled hold required")
            if required_status == "dispatching":
                require(attempts[0]["worker_id"] == "cloud-effects-v1", "Exact cloud claimant required")
        spec = json.loads(connection.execute("SELECT body FROM specifications WHERE id=?", (run["spec_id"],)).fetchone()[0])
        require(spec == self._spec(release, binding["operation"]), "Cloud execution request binding changed")
        blob = self._private(connection, entry["request_sha256"])
        body = json.loads(blob)
        require(canonical_json(body) == blob, "Canonical immutable cloud request required")
        _request(binding["operation"], body, release["resources"], release["account_id"])
        return binding, release, body

    @_guard
    def prepare(self, release_id, operation, *, release_sha256):
        with self.runtime._read() as connection:
            release = self._release(connection, release_id, release_sha256)
            require(operation in release["requests"], "Operation not released")
        job = self.runtime.submit(self._spec(release, operation), resource="cpu",
                    reservation_nano_usd=release["requests"][operation]["reservation_nano_usd"],
                    command_id="cloud-submit:" + digest(self._spec(release, operation)))
        def retain(connection):
            self._release(connection, release_id, release_sha256)
            attempts = connection.execute("SELECT id FROM attempts WHERE execution_id=? ORDER BY ordinal", (job["execution_id"],)).fetchall()
            require(len(attempts) == 1, "Cloud recovery is not supported")
            binding = dict(execution_id=job["execution_id"], attempt_id=attempts[0]["id"],
                           release_id=release_id, release_sha256=release_sha256, operation=operation)
            self._save(connection, BINDING + job["execution_id"], binding)
            self._bound(connection, job["execution_id"])
            return {**binding, "dispatch_authorized": False}
        self.runtime._mutate("cloud.request_prepared", {"execution_id": job["execution_id"],
                             "release_sha256": release_sha256}, retain)
        return self.status(job["execution_id"])

    @_guard
    def status(self, execution_id):
        """Inert metadata read, even after release expiry or source change."""
        with self.runtime._read() as connection:
            binding = self._meta(connection, BINDING + execution_id)
            require(binding is not None, "Unknown cloud execution")
            run = self.runtime._row(connection, "executions", execution_id)
            pointers = {phase: self._meta(connection, RECEIPT + binding["attempt_id"] + ":" + phase)
                        for phase in ("identity", "preflight", "effect", "error")}
            return {**binding, "status": run["status"], "needs_reconciliation": bool(run["needs_reconciliation"]),
                    "reservation_nano_usd": run["reservation_nano_usd"], "private_receipts": pointers,
                    "head": self.runtime._head(connection), "read_only": True, "dispatch_authorized": False,
                    "resource_qualified": False, "billing_closed": False, "aws_cost_ceiling_enforced": False}

    def _retain(self, binding, phase, value):
        blob = canonical_json({"schema_version": 1, "binding": binding, "phase": phase,
                               "sdk_value": _response_value(value)})
        require(len(blob) <= 1024 * 1024, "Bounded private response required")
        ref = self.runtime.register_artifact(blob, purpose="private_continuation", media_type="application/json")["artifact"]
        def save(connection):
            # Never treat retention alone as permission to dispatch or replay.
            require(self._meta(connection, BINDING + binding["execution_id"]) == binding, "Cloud binding changed")
            self._save(connection, RECEIPT + binding["attempt_id"] + ":" + phase, ref["sha256"])
            return {"artifact_sha256": ref["sha256"]}
        self.runtime._mutate("cloud.receipt_retained", {"attempt_id": binding["attempt_id"],
                             "phase": phase, "artifact_sha256": ref["sha256"]}, save)
        return ref

    @staticmethod
    def _ack(response):
        require(type(response) is dict and type(response.get("ResponseMetadata")) is dict, "AWS response metadata missing")
        meta = response["ResponseMetadata"]
        require(type(meta.get("HTTPStatusCode")) is int and 200 <= meta["HTTPStatusCode"] < 300
                and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
                and "Error" not in response, "AWS response is not an unretried acknowledgement")

    @_guard
    def dispatch(self, execution_id, *, release_sha256, allow_send=False):
        require(allow_send is True and callable(self.client_factory) and callable(self.preflight),
                "Explicit trusted cloud capabilities and send permission required")
        with self.runtime._read() as connection:
            binding, release, _ = self._bound(connection, execution_id)
            require(binding["release_sha256"] == release_sha256, "Exact release permission required")
        def validate(connection):
            current, _, _ = self._bound(connection, execution_id, required_status="queued")
            require(current == binding, "Prepared cloud binding changed")
        grant = _ClaimRuntime(self.runtime.root, validate, binding).claim(execution_id, "cloud-effects-v1",
                        lease_seconds=120, command_id="cloud-claim:" + execution_id)
        if grant["dispatch_authorized"] is not True:
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "status": "already_claimed",
                    "dispatch_authorized": False, "retry_authorized": False, "reservation_released": False}
        effect_started = False
        acknowledged = False
        refs = []
        outcome_status = "refused"
        try:
            _logging()
            service = binding["operation"].split(":")[0]
            pair = self.client_factory(service, REGION)
            require(type(pair) is tuple and len(pair) == 2, "Explicit STS/service client pair required")
            sts, client = pair
            provider = _client(sts, "sts")
            require(_client(client, service) is provider, "Client signers must share credentials")
            with _one_request(sts, "sts"):
                identity = sts.get_caller_identity()
            refs.append(self._retain(binding, "identity", identity))
            self._ack(identity)
            require(identity.get("Account") == release["account_id"]
                    and identity.get("Arn") == release["principal_arn"], "Authenticated deployer identity mismatch")
            check = dict(binding=binding, account_id=release["account_id"], principal_arn=release["principal_arn"],
                         region=REGION, resources=release["resources"], permission_sha256=release["permission_sha256"],
                         request_sha256=release["requests"][binding["operation"]]["request_sha256"])
            observed = self.preflight(_plain(check))
            refs.append(self._retain(binding, "preflight", observed))
            _exact(observed, {"binding_sha256", "permitted", "observed_at"})
            require(observed["binding_sha256"] == digest(check) and observed["permitted"] is True
                    and 0 <= _epoch(self.clock()) - _epoch(observed["observed_at"]) <= 30,
                    "Fresh trusted resource/permission preflight required")
            with self.runtime._read() as connection:
                current, current_release, body = self._bound(connection, execution_id, required_status="dispatching")
                require(current == binding and current_release == release
                        and self._meta(connection, "paused") is False, "Cloud permission changed after claim")
            _logging()
            require(_client(sts, "sts") is provider and _client(client, service) is provider,
                    "Signer changed after authenticated preflight")
            with _one_request(client, service, release["resources"]["bucket"]):
                effect_started = True
                response = getattr(client, OPERATIONS[binding["operation"]])(**body)
            refs.append(self._retain(binding, "effect", response))
            self._ack(response)
            acknowledged = True
            outcome_status = "completed"
        except BaseException as exc:
            outcome_status = "uncertain" if effect_started else "refused"
            try:
                response = getattr(exc, "response", None)
                if type(response) is dict:
                    refs.append(self._retain(binding, "error", response))
            except BaseException:
                pass
            # No exception message, repr, args, traceback or arbitrary code is
            # persisted or exposed. A hard process kill leaves the durable claim.
        receipt = dict(kind="cloud_call", operation=binding["operation"], release_sha256=release_sha256,
                       request_sha256=release["requests"][binding["operation"]]["request_sha256"],
                       effect_call_attempted=effect_started, api_acknowledged=acknowledged,
                       resource_qualified=False, lifecycle_complete=False, billing_closed=False,
                       ongoing_billing_obligation_possible=effect_started,
                       reservation_released=False, aws_cost_ceiling_enforced=False)
        try:
            outcome = self.runtime.record_outcome(binding["attempt_id"], outcome_status, receipt=receipt,
                        artifacts=refs, actual_cost_nano_usd=None,
                        command_id="cloud-outcome:" + binding["attempt_id"])
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "status": outcome["status"],
                    "outcome_id": outcome["outcome_id"], **receipt, "dispatch_authorized": False, "retry_authorized": False}
        except BaseException:
            return {"execution_id": execution_id, "attempt_id": binding["attempt_id"], "status": "uncertain",
                    **receipt, "outcome_retained": False, "dispatch_authorized": False, "retry_authorized": False}
