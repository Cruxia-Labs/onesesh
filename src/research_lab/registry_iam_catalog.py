"""Closed IAM/ECR catalog comparison for the single-admin alpha.

Pure, bounded interpretation of UNTRUSTED typed-SDK originals. This module has
no clients, clock, IO, credentials, financial authority or eligibility issuer.
A successful comparison is not evidence that AWS was contacted: the finite
root producer must create/authenticate the originals and bind its invocation,
assumptions, token/shared-holder/source/allocation evidence before native
eligibility can exist. In particular, a reference to an assumption is not its
verification. No historical dispatcher or policy mutation is imported here.

The SDK policy-document representation is a parsed dict, per the official
GetUserPolicy and GetPolicyVersion response contracts:
https://docs.aws.amazon.com/boto3/latest/reference/services/iam/client/get_user_policy.html
https://docs.aws.amazon.com/boto3/latest/reference/services/iam/client/get_policy_version.html
Logical policy hashes below are not raw HTTP or typed-SDK receipt hashes.
"""
from datetime import datetime, timezone
import hashlib
import json
import re

ACCOUNT = "005535963664"
REGION = "us-east-2"
USER = "research-lab-deployer"
ARN = f"arn:aws:iam::{ACCOUNT}:user/{USER}"
REPOSITORY = "research-lab-alpha-worker"
REPOSITORY_ARN = f"arn:aws:ecr:{REGION}:{ACCOUNT}:repository/{REPOSITORY}"
ENDPOINTS = {"iam": "https://iam.amazonaws.com", "sts": f"https://sts.{REGION}.amazonaws.com",
             "ecr": f"https://api.ecr.{REGION}.amazonaws.com"}
PULL = ["ecr:BatchCheckLayerAvailability", "ecr:GetDownloadUrlForLayer", "ecr:BatchGetImage"]
PUSH = ["ecr:InitiateLayerUpload", "ecr:UploadLayerPart", "ecr:CompleteLayerUpload", "ecr:PutImage"]
INSPECT = ["ecr:DescribeRepositories", "ecr:DescribeImages", "ecr:GetRepositoryPolicy"]
MAX_INPUT = 2 * 1024 * 1024
MAX_RESPONSE = 256 * 1024
MAX_CALLS, MAX_PAGES, PAGE_SIZE, MAX_POLICIES = 128, 8, 100, 32


class CatalogRefused(ValueError):
    """A fixed diagnostic code; input policy/response bodies never appear."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _need(value, code):
    if not value:
        raise CatalogRefused(code)


def _integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _fields(value, keys, code):
    _need(type(value) is dict and set(value) == set(keys.split()), code)


def _bounded(value):
    stack, count = [(value, 0)], 0
    while stack:
        item, depth = stack.pop()
        count += 1
        _need(depth <= 32 and count <= 50_000, "json_structure_bound")
        if item is None or type(item) is bool:
            continue
        if type(item) is int:
            _need(-2**63 <= item <= 2**63-1, "json_integer_bound")
        elif type(item) is str:
            try:
                raw = item.encode("utf-8", "strict")
            except UnicodeError:
                raise CatalogRefused("json_unicode") from None
            _need(len(raw) <= MAX_RESPONSE, "json_string_bound")
        elif type(item) is list:
            _need(len(item) <= 1000, "json_array_bound")
            stack.extend((v, depth+1) for v in item)
        elif type(item) is dict:
            _need(len(item) <= 1000 and all(type(k) is str for k in item), "json_object_bound")
            stack.extend((v, depth+1) for pair in item.items() for v in pair)
        else:
            raise CatalogRefused("json_type")


def canonical(value):
    _bounded(value)
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True,
                          separators=(",", ":"), allow_nan=False).encode("utf-8")
    except (ValueError, UnicodeError, RecursionError):
        raise CatalogRefused("json_encoding") from None


def decode(raw, maximum=MAX_INPUT):
    _need(type(raw) is bytes and 0 < len(raw) <= maximum, "json_byte_bound")
    def pairs(items):
        out = {}
        for key, value in items:
            _need(key not in out, "json_duplicate_member")
            out[key] = value
        return out
    def invalid(_):
        raise CatalogRefused("json_number")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_float=invalid, parse_constant=invalid)
    except (ValueError, UnicodeError, RecursionError) as error:
        if isinstance(error, CatalogRefused):
            raise
        raise CatalogRefused("json_decoding") from None
    _need(canonical(value) == raw, "json_noncanonical")
    return value


def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def _name(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", value) is not None


def _ref(value):
    _fields(value, "sha256 size_bytes", "assumption_reference")
    _need(_digest(value["sha256"]) and _integer(value["size_bytes"], 1, MAX_RESPONSE), "assumption_reference")


def _expiry(value):
    _need(type(value) is str and re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", value) is not None,
          "publication_expiry_format")
    try:
        return int(datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp())
    except (ValueError, OverflowError):
        raise CatalogRefused("publication_expiry_format") from None


def _finite_policy(document):
    """Independent exact comparison against the existing finite publication profile."""
    _fields(document, "Version Statement", "finite_policy_shape")
    rows = document["Statement"]
    _need(document["Version"] == "2012-10-17" and type(rows) is list and len(rows) == 5,
          "finite_policy_shape")
    try:
        expiry = rows[2]["Condition"]["DateLessThan"]["aws:CurrentTime"]
    except (TypeError, KeyError):
        raise CatalogRefused("finite_policy_expiry") from None
    until = _expiry(expiry)
    condition = {"StringEquals": {"aws:RequestedRegion": REGION}, "Bool": {"aws:SecureTransport": "true"}}
    publication = {**condition, "DateLessThan": {"aws:CurrentTime": expiry}}
    approved = PULL + PUSH + INSPECT
    expected = {"Version": "2012-10-17", "Statement": [
        {"Sid": "ApprovedRepositoryAccess", "Effect": "Allow", "Action": PULL,
         "Resource": REPOSITORY_ARN, "Condition": condition},
        {"Sid": "OhioRegistryAuthentication", "Effect": "Allow", "Action": "ecr:GetAuthorizationToken",
         "Resource": "*", "Condition": condition},
        {"Sid": "BoundedApprovedRepositoryPublication", "Effect": "Allow", "Action": PUSH + INSPECT,
         "Resource": REPOSITORY_ARN, "Condition": publication},
        {"Sid": "NoOtherRepositoryOperations", "Effect": "Deny", "NotAction": approved,
         "Resource": "arn:aws:ecr:*:*:repository/*"},
        {"Sid": "NoRepositoryAccessOutsideApprovedRepository", "Effect": "Deny", "Action": approved,
         "NotResource": REPOSITORY_ARN},
    ]}
    _need(document == expected, "finite_policy_differs")
    return until


def _unrelated_policy(document):
    """Both allows AND denies must be provably disjoint from the ECR service."""
    _fields(document, "Version Statement", "unrelated_policy_shape")
    rows = document["Statement"]
    _need(document["Version"] == "2012-10-17" and type(rows) is list and 1 <= len(rows) <= 64,
          "unrelated_policy_shape")
    for row in rows:
        _need(type(row) is dict and set(row) <= {"Sid", "Effect", "Action", "Resource", "Condition"}
              and {"Effect", "Action", "Resource"} <= set(row) and row["Effect"] in ("Allow", "Deny"),
              "unrelated_policy_statement")
        _need("Sid" not in row or type(row["Sid"]) is str, "unrelated_policy_sid")
        resources = row["Resource"] if type(row["Resource"]) is list else [row["Resource"]]
        _need(1 <= len(resources) <= 128 and all(type(r) is str and 1 <= len(r) <= 2048 for r in resources),
              "unrelated_policy_resource")
        if "Condition" in row:
            condition = row["Condition"]
            _need(type(condition) is dict and 1 <= len(condition) <= 32, "unrelated_policy_condition")
            for operator, entries in condition.items():
                _need(type(operator) is str and 1 <= len(operator) <= 128
                      and type(entries) is dict and 1 <= len(entries) <= 128, "unrelated_policy_condition")
                for key, value in entries.items():
                    values = value if type(value) is list else [value]
                    _need(type(key) is str and 1 <= len(key) <= 256 and 1 <= len(values) <= 128
                          and all(type(v) in (str, bool, int) for v in values), "unrelated_policy_condition")
        actions = row["Action"] if type(row["Action"]) is list else [row["Action"]]
        _need(1 <= len(actions) <= 128, "unrelated_policy_action")
        for action in actions:
            # IAM action names are case insensitive. Reject wildcard service
            # names, NotAction and ECR actions even in a restrictive-looking deny.
            _need(type(action) is str and re.fullmatch(r"[A-Za-z0-9-]+:[A-Za-z0-9*?]+", action) is not None
                  and action.split(":", 1)[0].lower() != "ecr", "unrelated_policy_ecr_overlap")


class _Originals:
    def __init__(self, value):
        _fields(value, "schema_version profile observed_from_unix_seconds observed_until_unix_seconds records",
                "catalog_input_shape")
        _need(type(value["schema_version"]) is int and value["schema_version"] == 1
              and value["profile"] == "registry_readonly_sdk_catalog_originals_v1", "catalog_input_profile")
        start, end = value["observed_from_unix_seconds"], value["observed_until_unix_seconds"]
        _need(_integer(start, 1) and _integer(end, start, start+120), "catalog_time_bound")
        self.start, self.end, self.records, self.used = start, end, value["records"], set()
        _need(type(self.records) is list and 1 <= len(self.records) <= MAX_CALLS, "catalog_call_bound")
        for index, row in enumerate(self.records, 1):
            _fields(row, "index service operation endpoint_url request response", "catalog_receipt_shape")
            _need(type(row["index"]) is int and row["index"] == index
                  and type(row["service"]) is str and row["service"] in ENDPOINTS
                  and row["endpoint_url"] == ENDPOINTS[row["service"]]
                  and type(row["operation"]) is str and type(row["request"]) is dict
                  and type(row["response"]) is dict and len(canonical(row["response"])) <= MAX_RESPONSE,
                  "catalog_receipt_shape")

    def take(self, service, operation, request, *, missing_code=None):
        found = [i for i, r in enumerate(self.records)
                 if r["service"] == service and r["operation"] == operation and r["request"] == request]
        _need(len(found) == 1 and found[0] not in self.used, "catalog_missing_or_duplicate_call")
        index = found[0]
        self.used.add(index)
        body = self.records[index]["response"]
        meta = body.get("ResponseMetadata")
        _need(type(meta) is dict and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
              and type(meta.get("RequestId")) is str and 1 <= len(meta["RequestId"]) <= 256,
              "catalog_response_metadata")
        status = meta.get("HTTPStatusCode")
        if missing_code is not None:
            error = body.get("Error")
            _need(type(status) is int and status == 400 and type(error) is dict
                  and error.get("Code") == missing_code, "catalog_absence_unproved")
        else:
            _need(type(status) is int and status == 200 and "Error" not in body, "catalog_call_not_successful")
        return body

    def pages(self, operation, field):
        marker, seen, values = None, set(), []
        for _ in range(MAX_PAGES):
            request = {"UserName": USER, "MaxItems": PAGE_SIZE}
            if marker is not None:
                request["Marker"] = marker
            body = self.take("iam", operation, request)
            rows = body.get(field)
            _need(type(rows) is list and len(rows) <= PAGE_SIZE
                  and type(body.get("IsTruncated")) is bool, "catalog_page_shape")
            values.extend(rows)
            _need(len(values) <= MAX_POLICIES, "catalog_policy_bound")
            if body["IsTruncated"] is False:
                _need("Marker" not in body, "catalog_terminal_marker")
                return values
            marker = body.get("Marker")
            _need(type(marker) is str and 1 <= len(marker) <= 1024 and marker not in seen,
                  "catalog_page_marker")
            seen.add(marker)
        raise CatalogRefused("catalog_page_bound")


def compare_catalog(selection_raw, originals_raw):
    """Return comparison data ONLY, with provenance/applicability still unproved.

    Multiple exact selected attached policies are supported. This profile
    requires measured absence of groups, boundary, repository and registry
    resource policies; it does not silently ignore them or modify the account.
    """
    selection, value = decode(selection_raw, MAX_RESPONSE), decode(originals_raw)
    _fields(selection, "schema_version profile subject_user_id reader_arn inline attached finite_ecr_policy_sha256 required_until_unix_seconds exclusive_applicability_assumption",
            "catalog_selection_shape")
    _need(type(selection["schema_version"]) is int and selection["schema_version"] == 1
          and selection["profile"] == "registry_iam_catalog_selection_v1", "catalog_selection_profile")
    _need(_name(selection["subject_user_id"]) and type(selection["reader_arn"]) is str
          and re.fullmatch(rf"arn:aws:iam::{ACCOUNT}:user/[A-Za-z0-9+=,.@_/-]{{1,128}}", selection["reader_arn"]) is not None,
          "catalog_subject_or_reader")
    _ref(selection["exclusive_applicability_assumption"])
    _need(_digest(selection["finite_ecr_policy_sha256"])
          and _integer(selection["required_until_unix_seconds"], 1), "catalog_selection_identity")
    inline, attached = selection["inline"], selection["attached"]
    _need(type(inline) is dict and type(attached) is dict and 1 <= len(inline)+len(attached) <= MAX_POLICIES,
          "catalog_selected_policy_bound")
    for name, logical_sha in inline.items():
        _need(_name(name) and _digest(logical_sha), "catalog_inline_identity")
    for arn, item in attached.items():
        _need(type(arn) is str and re.fullmatch(rf"arn:aws:iam::{ACCOUNT}:policy/[A-Za-z0-9+=,.@_/-]{{1,512}}", arn) is not None,
              "catalog_attached_identity")
        _fields(item, "name policy_id default_version_id document_sha256", "catalog_attached_identity")
        _need(_name(item["name"]) and _name(item["policy_id"]) and type(item["default_version_id"]) is str
              and re.fullmatch(r"v[1-9][0-9]?(?:\.[A-Za-z0-9]+)?", item["default_version_id"]) is not None
              and _digest(item["document_sha256"]), "catalog_attached_identity")
    originals = _Originals(value)
    identity = originals.take("sts", "GetCallerIdentity", {})
    _need(identity.get("Account") == ACCOUNT and identity.get("Arn") == selection["reader_arn"], "catalog_reader_identity")
    user = originals.take("iam", "GetUser", {"UserName": USER}).get("User")
    _need(type(user) is dict and user.get("UserName") == USER and user.get("Arn") == ARN
          and user.get("UserId") == selection["subject_user_id"] and "PermissionsBoundary" not in user,
          "catalog_subject_or_boundary")
    _need(originals.pages("ListGroupsForUser", "Groups") == [], "catalog_groups_unsupported")
    names = originals.pages("ListUserPolicies", "PolicyNames")
    _need(all(_name(name) for name in names) and len(set(names)) == len(names) and set(names) == set(inline),
          "catalog_inline_set_differs")
    attached_rows = originals.pages("ListAttachedUserPolicies", "AttachedPolicies")
    observed_attached = {}
    for row in attached_rows:
        _fields(row, "PolicyName PolicyArn", "catalog_attached_list_shape")
        _need(type(row["PolicyArn"]) is str and _name(row["PolicyName"]), "catalog_attached_list_shape")
        _need(row["PolicyArn"] not in observed_attached, "catalog_attached_duplicate")
        observed_attached[row["PolicyArn"]] = row["PolicyName"]
    _need(observed_attached == {a: p["name"] for a, p in attached.items()}, "catalog_attached_set_differs")
    policies = []
    for name in sorted(inline):
        body = originals.take("iam", "GetUserPolicy", {"UserName": USER, "PolicyName": name})
        _need(body.get("UserName") == USER and body.get("PolicyName") == name
              and type(body.get("PolicyDocument")) is dict, "catalog_inline_response")
        policies.append(("inline:"+name, body["PolicyDocument"], inline[name]))
    for arn, expected in sorted(attached.items()):
        meta = originals.take("iam", "GetPolicy", {"PolicyArn": arn}).get("Policy")
        _need(type(meta) is dict and meta.get("Arn") == arn and meta.get("PolicyName") == expected["name"]
              and meta.get("PolicyId") == expected["policy_id"]
              and meta.get("DefaultVersionId") == expected["default_version_id"], "catalog_default_version_differs")
        version = originals.take("iam", "GetPolicyVersion", {"PolicyArn": arn, "VersionId": expected["default_version_id"]}).get("PolicyVersion")
        _need(type(version) is dict and version.get("VersionId") == expected["default_version_id"]
              and version.get("IsDefaultVersion") is True and type(version.get("Document")) is dict,
              "catalog_policy_version_response")
        policies.append((arn+":"+expected["default_version_id"], version["Document"], expected["document_sha256"]))
    until, finite_count, projections = None, 0, []
    for identity, document, expected_sha in policies:
        actual_sha = digest(document)
        _need(actual_sha == expected_sha, "catalog_policy_document_differs")
        if actual_sha == selection["finite_ecr_policy_sha256"]:
            finite_count += 1
            until = _finite_policy(document)
            kind = "exact_finite_publication_policy"
        else:
            _unrelated_policy(document)
            kind = "ecr_disjoint_policy"
        projections.append({"identity": identity, "logical_document_sha256": actual_sha, "classification": kind})
    _need(finite_count == 1 and originals.end < selection["required_until_unix_seconds"] <= until
          and until <= originals.start + 24*3600, "catalog_publication_window")
    repo = originals.take("ecr", "DescribeRepositories", {"registryId": ACCOUNT, "repositoryNames": [REPOSITORY]})
    rows = repo.get("repositories")
    _need(type(rows) is list and len(rows) == 1 and "nextToken" not in repo, "catalog_repository_set")
    repository = rows[0]
    _need(type(repository) is dict and repository.get("registryId") == ACCOUNT
          and repository.get("repositoryName") == REPOSITORY and repository.get("repositoryArn") == REPOSITORY_ARN
          and repository.get("repositoryUri") == f"{ACCOUNT}.dkr.ecr.{REGION}.amazonaws.com/{REPOSITORY}"
          and repository.get("imageTagMutability") == "IMMUTABLE"
          and repository.get("imageTagMutabilityExclusionFilters", []) == []
          and repository.get("encryptionConfiguration") == {"encryptionType": "AES256"}, "catalog_repository_differs")
    originals.take("ecr", "GetRepositoryPolicy", {"registryId": ACCOUNT, "repositoryName": REPOSITORY}, missing_code="RepositoryPolicyNotFoundException")
    originals.take("ecr", "GetRegistryPolicy", {}, missing_code="RegistryPolicyNotFoundException")
    _need(len(originals.used) == len(originals.records), "catalog_unused_or_unsupported_call")
    return {"schema_version": 1, "profile": "registry_iam_catalog_comparison_v1",
            "account_id": ACCOUNT, "subject_arn": ARN, "subject_user_id": selection["subject_user_id"],
            "reader_arn": selection["reader_arn"], "region": REGION, "repository": REPOSITORY,
            "observed_from_unix_seconds": originals.start, "observed_until_unix_seconds": originals.end,
            "publication_until_unix_seconds": until, "required_until_unix_seconds": selection["required_until_unix_seconds"],
            "policies": projections, "originals_sha256": hashlib.sha256(originals_raw).hexdigest(),
            "typed_sdk_receipts": [{"index": r["index"], "sha256": digest(r), "size_bytes": len(canonical(r))}
                                   for r in originals.records],
            "exclusive_applicability_assumption": selection["exclusive_applicability_assumption"],
            "limitations": ["Input provenance and applicability assumption are not authenticated by this pure comparison",
                            "No claim of current AWS observation or eligibility capability",
                            "Token/shared-holder/source/allocation and native producer verification are separate"]}
