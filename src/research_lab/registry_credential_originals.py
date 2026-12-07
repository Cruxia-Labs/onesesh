"""Pure comparison of retained administrative ECR credential V2 originals.

This never calls the issuer, AWS, a clock or a filesystem. In particular,
caller-supplied SDK-shaped JSON is not authenticated by passing these checks.
The finite root eligibility observer must independently qualify source/original
custody, current IAM, sharing applicability, source fence and allocation.
Private holder and token-response bytes must never leave that observer.
"""
import base64
from datetime import datetime, timezone
import hashlib
import re

from . import registry_iam_catalog as codec

ACCOUNT, ARN, REGION = codec.ACCOUNT, codec.ARN, codec.REGION
DOMAIN = f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com"
ISSUER_SOURCE = "23c6aaea88f2b82ac1d87af7c2575172ae2ec812838fd02e072759edde5e6143"
SOURCE_PINS = {
    "contracts": [8112, "796d0d5a2ef89162fa101d0b7c8478d035caee2106966a0a2df1d4494b909a93"],
    "ecr_control": [17945, "1993e380dff47dd74375fbe03b18de1157340223666e80849620fbb8016f1744"],
}
MAX_RESPONSE, MAX_TOTAL = 5 * 1024**2, 6 * 1024**2


class CredentialOriginalsRefused(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def need(ok, code):
    if not ok:
        raise CredentialOriginalsRefused(code)


def fields(value, names, code):
    need(type(value) is dict and set(value) == set(names.split()), code)


def integer(value, lower=1):
    return type(value) is int and lower <= value <= 2**63-1


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def read(raw, maximum):
    try:
        value = codec.decode(raw, maximum)
        need(codec.canonical(value) == raw, "credential_noncanonical_original")
        return value
    except codec.CatalogRefused:
        raise CredentialOriginalsRefused("credential_original_codec") from None


def ref(raw):
    return {"sha256": sha(raw), "size_bytes": len(raw)}


def expiry(value):
    need(type(value) is str and len(value) <= 64, "credential_expiry")
    try:
        at = datetime.fromisoformat(value)
        need(at.utcoffset() is not None, "credential_expiry")
        utc = at.astimezone(timezone.utc)
        delta = utc - datetime(1970, 1, 1, tzinfo=timezone.utc)
    except (ValueError, TypeError, OverflowError):
        raise CredentialOriginalsRefused("credential_expiry") from None
    seconds = delta.days * 86400 + delta.seconds
    need(integer(seconds), "credential_expiry")
    return seconds, utc.isoformat()


def compare_credential_originals(principal_raw, enrollment_raw, holder_raw,
                                 receipts, *, required_valid_until_unix_seconds):
    """Return nonsecret comparisons, never a production eligibility capability.

    Each receipt is exactly {method, request_bytes, response_bytes, receipt_bytes}.
    The bytes are the retained issuer files, not reconstructed provider objects.
    Current expiry is checked against an explicit required boundary; historical
    replay never reapplies the issuer's original now+600/12-hour issuance test.
    """
    need(integer(required_valid_until_unix_seconds), "credential_required_boundary")
    principal = read(principal_raw, 16*1024)
    enrollment = read(enrollment_raw, 32*1024)
    holder = read(holder_raw, 32*1024)
    fields(principal, "schema_version profile account_id principal_arn principal_user_id region registry_domain repository",
           "credential_principal_shape")
    need(type(principal["schema_version"]) is int and principal["schema_version"] == 1
         and principal["profile"] == "administrative_ecr_principal_v1"
         and principal["account_id"] == ACCOUNT and principal["principal_arn"] == ARN
         and principal["region"] == REGION and principal["registry_domain"] == DOMAIN
         and principal["repository"] == codec.REPOSITORY
         and type(principal["principal_user_id"]) is str
         and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", principal["principal_user_id"]) is not None,
         "credential_principal_identity")
    fields(enrollment, "schema_version profile principal_sha256 administrative_intent_sha256 iam_pull_only_observation_sha256 sdk_qualification_sha256 sdk_inventory_sha256 signing_file_sha256 source_pins receipts registry_domain expires_at_utc expires_unix_seconds expiry_rounding credential_sha256 repository_scope_provider_verified scientific_authority financial_reservation",
           "credential_enrollment_shape")
    need(type(enrollment["schema_version"]) is int and enrollment["schema_version"] == 1
         and enrollment["profile"] == "administrative_ecr_credential_enrollment_v1"
         and enrollment["principal_sha256"] == sha(principal_raw)
         and enrollment["source_pins"] == SOURCE_PINS
         and enrollment["registry_domain"] == DOMAIN
         and enrollment["expiry_rounding"] == "floor_positive_utc_seconds"
         and enrollment["repository_scope_provider_verified"] is False
         and enrollment["scientific_authority"] is False
         and enrollment["financial_reservation"] is False,
         "credential_enrollment_identity")
    for name in ("administrative_intent_sha256", "iam_pull_only_observation_sha256", "sdk_qualification_sha256",
                 "sdk_inventory_sha256", "signing_file_sha256", "credential_sha256"):
        need(digest(enrollment[name]), "credential_enrollment_digest")
    at, utc = expiry(enrollment["expires_at_utc"])
    need(integer(enrollment["expires_unix_seconds"]) and at == enrollment["expires_unix_seconds"]
         and enrollment["expires_at_utc"] == utc and required_valid_until_unix_seconds < at,
         "credential_expired_or_window")
    fields(holder, "selected password", "credential_holder_shape")
    selected = holder["selected"]
    fields(selected, "principal_sha256 credential_enrollment_sha256 registry_domain expires_unix_seconds credential_sha256",
           "credential_holder_selection")
    need(type(holder["password"]) is str, "credential_password_shape")
    try:
        password = holder["password"].encode("ascii")
    except UnicodeError:
        raise CredentialOriginalsRefused("credential_password_shape") from None
    need(16 <= len(password) <= 16384 and all(33 <= ch <= 126 for ch in password)
         and sha(password) == enrollment["credential_sha256"], "credential_holder_password")
    need(type(selected["expires_unix_seconds"]) is int and selected == {
        "principal_sha256": sha(principal_raw), "credential_enrollment_sha256": sha(enrollment_raw),
        "registry_domain": DOMAIN, "expires_unix_seconds": at,
        "credential_sha256": enrollment["credential_sha256"]}, "credential_holder_identity")
    need(type(receipts) in (list, tuple) and len(receipts) == 2, "credential_receipt_count")
    joined, raw_refs, values, total = [], [], [], 0
    for row, method in zip(receipts, ("GetCallerIdentity", "GetAuthorizationToken")):
        fields(row, "method request_bytes response_bytes receipt_bytes", "credential_receipt_shape")
        need(row["method"] == method and type(row["request_bytes"]) is bytes
             and row["request_bytes"] == b"{}", "credential_request")
        raw, request = row["response_bytes"], row["request_bytes"]
        need(type(raw) is bytes and 0 < len(raw) <= MAX_RESPONSE, "credential_response_bound")
        total += len(raw)
        need(total <= MAX_TOTAL, "credential_total_bound")
        response = read(raw, MAX_RESPONSE)
        receipt = read(row["receipt_bytes"], 16*1024)
        fields(receipt, "method attempted acknowledged request_sha256 response_sha256 response_complete representation",
               "credential_receipt_shape")
        need(receipt == {"method": method, "attempted": True, "acknowledged": True,
                         "request_sha256": sha(request), "response_sha256": sha(raw),
                         "response_complete": True, "representation": "pinned_sdk_typed_json_not_raw_http"}
             and receipt["attempted"] is True and receipt["acknowledged"] is True
             and receipt["response_complete"] is True, "credential_unacknowledged_original")
        meta = response.get("ResponseMetadata") if type(response) is dict else None
        need(type(response) is dict and "Error" not in response and type(meta) is dict
             and type(meta.get("HTTPStatusCode")) is int and meta["HTTPStatusCode"] == 200
             and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
             and type(meta.get("RequestId")) is str and 1 <= len(meta["RequestId"]) <= 256,
             "credential_response_metadata")
        joined.append({"method": method, "request_sha256": sha(request), "response_sha256": sha(raw)})
        raw_refs.append({"method": method, "request": ref(request), "response": ref(raw), "receipt": ref(row["receipt_bytes"])})
        values.append(response)
    need(enrollment["receipts"] == joined, "credential_enrollment_receipts")
    identity, token = values
    need(identity.get("Account") == ACCOUNT and identity.get("Arn") == ARN
         and identity.get("UserId") == principal["principal_user_id"], "credential_sts_identity")
    rows = token.get("authorizationData")
    need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict, "credential_token_count")
    token_row = rows[0]
    need(token_row.get("proxyEndpoint") == "https://"+DOMAIN, "credential_token_endpoint")
    fields(token_row.get("expiresAt"), "sdk_datetime_utc", "credential_token_expiry")
    token_at, token_utc = expiry(token_row["expiresAt"]["sdk_datetime_utc"])
    need(token_at == at and token_utc == utc, "credential_token_expiry")
    encoded = token_row.get("authorizationToken")
    need(type(encoded) is str and len(encoded) <= 4*((4+16384+2)//3), "credential_token_bound")
    try:
        decoded = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise CredentialOriginalsRefused("credential_token_base64") from None
    need(decoded == b"AWS:"+password and base64.b64encode(decoded).decode("ascii") == encoded,
         "credential_token_holder")
    result = {"schema_version": 1, "profile": "registry_credential_originals_comparison_v1",
            "recognized_issuer_source_sha256": ISSUER_SOURCE, "principal": principal,
            "principal_ref": ref(principal_raw), "enrollment_ref": ref(enrollment_raw), "holder_ref": ref(holder_raw),
            "credential_sha256": enrollment["credential_sha256"], "expires_unix_seconds": at,
            "required_valid_until_unix_seconds": required_valid_until_unix_seconds, "originals": raw_refs,
            "limitations": ["Source, invocation and input custody are not authenticated by this pure comparison",
                            "Current IAM, shared-holder applicability, source fence and allocation remain separate",
                            "Historical issuance metadata does not grant scientific or financial authority"]}
    # Even a structurally valid untrusted identity can maliciously echo private
    # token material. Check decoded string values as well as serialized bytes,
    # so JSON escaping cannot disguise an exported credential.
    secrets = (password, b"AWS:"+password, base64.b64encode(password),
               base64.b64encode(b"AWS:"+password), holder_raw, base64.b64encode(holder_raw))
    pending = [result]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            pending.extend(item.keys()); pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
        elif type(item) is str:
            encoded = item.encode("utf-8")
            need(not any(secret in encoded for secret in secrets), "credential_result_withheld")
    encoded = codec.canonical(result)
    need(not any(secret in encoded for secret in secrets), "credential_result_withheld")
    return result
