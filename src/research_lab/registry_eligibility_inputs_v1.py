"""Pure closed organization and measured-image/allocation comparisons.

No SDK client, filesystem, clock, credentials, Store, source issuer or financial
capability exists here. Passing untrusted bytes authenticates neither their
producer nor their applicability. The finite root producer/native factory must
separately establish that custody and join the other eligibility sections.
"""
import hashlib
import json
import re

from . import registry_iam_catalog as codec

ACCOUNT, REGION, REPOSITORY = codec.ACCOUNT, codec.REGION, codec.REPOSITORY
MAX_IMAGE = 1024**2
MAX_RECORD = 256*1024
MAX_I64 = 2**63-1
MAX_MONEY = 9_000_000_000_000_000_000
TAILS = ["docker_upload_and_internal_retries", "registry_storage_and_transfer",
         "bounded_readback_and_collection", "billing_delay_and_unknown_cleanup"]
MEDIA = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
OCI_VERIFIER = "e29e97d154074c64a285ddf9b30a796d6dfbd28c11b79e3710f68bc4aac7d5e6"
NOT_VERIFIED = ["live_daemon_or_collector_provenance", "layer_blob_bytes_or_uncompressed_diff_ids", "full_oci_schema",
                "original_wrapper_post_build_checks", "policy_restoration", "installed_contents_or_runtime_behavior", "scientific_authority"]
IMAGE_INPUTS = "child_inspect config history manifest metadata parent_config parent_inspect parent_manifest parent_tag_inspect".split()


class EligibilityInputsRefused(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def need(ok, code):
    if not ok:
        raise EligibilityInputsRefused(code)


def fields(value, names, code):
    need(type(value) is dict and set(value) == set(names.split()), code)


def integer(value, lower=0, upper=MAX_I64):
    return type(value) is int and lower <= value <= upper


def digest(value):
    return type(value) is str and re.fullmatch("[0-9a-f]{64}", value) is not None


def identifier(value):
    return type(value) is str and re.fullmatch("[A-Za-z0-9_-]{1,120}", value) is not None


def image_digest(value):
    return type(value) is str and value.startswith("sha256:") and digest(value[7:])


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def reference(raw):
    return {"sha256": sha(raw), "size_bytes": len(raw)}


def checked_add(left, right, maximum=MAX_I64):
    need(integer(left) and integer(right) and left <= maximum-right, "input_arithmetic")
    return left+right


def read(raw, maximum=MAX_RECORD):
    try:
        value = codec.decode(raw, maximum)
    except codec.CatalogRefused:
        raise EligibilityInputsRefused("input_canonical_record") from None
    need(type(value) is dict, "input_object")
    return value


def artifact(raw):
    """Preserve noncanonical OCI bytes; reuse the catalog's bounded value codec."""
    need(type(raw) is bytes and 0 < len(raw) <= MAX_IMAGE, "image_byte_bound")
    def pairs(rows):
        value = {}
        for key, item in rows:
            need(key not in value, "image_duplicate_member")
            value[key] = item
        return value
    def invalid(_):
        raise EligibilityInputsRefused("image_number")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_float=invalid, parse_constant=invalid)
        codec.canonical(value)  # Same integer/depth/node/string bounds; no second tree walker.
    except (ValueError, UnicodeError, RecursionError) as error:
        if isinstance(error, EligibilityInputsRefused):
            raise
        raise EligibilityInputsRefused("image_record") from None
    need(type(value) is dict, "image_object")
    return value


def object_reference(value, maximum=MAX_IMAGE):
    fields(value, "sha256 size_bytes", "input_reference")
    need(digest(value["sha256"]) and integer(value["size_bytes"], 1, maximum), "input_reference")


def _metadata(response):
    need(type(response) is dict, "organization_response")
    meta = response.get("ResponseMetadata")
    need(type(meta) is dict and {"RequestId", "HTTPStatusCode", "RetryAttempts"} <= set(meta)
         and set(meta) <= {"RequestId", "HTTPStatusCode", "HTTPHeaders", "RetryAttempts", "MaxAttemptsReached"}
         and type(meta["RequestId"]) is str and 1 <= len(meta["RequestId"]) <= 256
         and integer(meta["RetryAttempts"], 0, 0) and integer(meta["HTTPStatusCode"], 100, 599), "organization_metadata")
    # The pinned SDK's standard max-attempt checker can add this even when
    # total_max_attempts=1. It is not evidence of a second request: retain it,
    # require its exact known type/value and still require RetryAttempts==0.
    if "MaxAttemptsReached" in meta:need(meta["MaxAttemptsReached"] is True,"organization_metadata")
    if "HTTPHeaders" in meta:
        headers = meta["HTTPHeaders"]
        need(type(headers) is dict and len(headers) <= 64
             and all(type(k) is str and 1 <= len(k) <= 128 and type(v) is str and len(v) <= 2048
                     for k, v in headers.items()), "organization_metadata")
    return meta["HTTPStatusCode"]


def compare_organization_originals(originals_raw, *, principal_sha256, reader_arn):
    """Recognized applicability comparison, not authenticated AWS observation.

    The principal digest is joined by the enclosing producer to its separately
    verified credential section. This section retains its actual reader STS
    identity separately; a subject need not be the collector IAM user.
    """
    need(digest(principal_sha256) and type(reader_arn) is str
         and re.fullmatch(rf"arn:aws:iam::{ACCOUNT}:user/[A-Za-z0-9+=,.@_/-]{{1,128}}", reader_arn) is not None,
         "organization_selection")
    original = read(originals_raw)
    fields(original, "schema_version profile observed_from_unix_seconds observed_until_unix_seconds records", "organization_original_shape")
    need(integer(original["schema_version"], 1, 1) and original["profile"] == "registry_organization_sdk_originals_v1", "organization_profile")
    start, end = original["observed_from_unix_seconds"], original["observed_until_unix_seconds"]
    need(integer(start, 1) and integer(end, start, min(MAX_I64, start+120)), "organization_window")
    records = original["records"]
    need(type(records) is list and len(records) == 2, "organization_call_set")
    for index, (row, service, operation, endpoint) in enumerate(zip(records, ("sts", "organizations"),
            ("GetCallerIdentity", "DescribeOrganization"), (codec.ENDPOINTS["sts"], "https://organizations.us-east-1.amazonaws.com")), 1):
        fields(row, "index service operation endpoint_url request response attempted acknowledged", "organization_receipt")
        need(integer(row["index"], index, index) and row["service"] == service and row["operation"] == operation
             and row["endpoint_url"] == endpoint and row["request"] == {} and type(row["request"]) is dict
             and row["attempted"] is True and row["acknowledged"] is True, "organization_call")
        _metadata(row["response"])
    identity, response = [row["response"] for row in records]
    fields(identity, "Account Arn UserId ResponseMetadata", "organization_reader")
    need(_metadata(identity) == 200 and identity["Account"] == ACCOUNT and identity["Arn"] == reader_arn
         and type(identity["UserId"]) is str and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", identity["UserId"]) is not None,
         "organization_reader")
    org_id = None
    if _metadata(response) == 400:
        need(set(response) in ({"Error", "ResponseMetadata"}, {"Error", "ResponseMetadata", "Message"}), "organization_error")
        error = response["Error"]
        fields(error, "Code Message", "organization_error")
        need(error["Code"] == "AWSOrganizationsNotInUseException" and type(error["Message"]) is str
             and len(error["Message"]) <= 8192 and ("Message" not in response or response["Message"] == error["Message"]),
             "organization_absence_unproved")
        disposition = "acknowledged_no_organization"
    else:
        fields(response, "Organization ResponseMetadata", "organization_success")
        need(_metadata(response) == 200, "organization_not_successful")
        org = response["Organization"]
        required = {"Id", "Arn", "FeatureSet", "MasterAccountId", "MasterAccountArn"}
        need(type(org) is dict and required <= set(org) and set(org) <= required | {"MasterAccountEmail", "AvailablePolicyTypes"},
             "organization_document")
        org_id = org["Id"]
        need(type(org_id) is str and re.fullmatch(r"o-[a-z0-9]{10,32}", org_id) is not None
             and org["MasterAccountId"] == ACCOUNT and org["FeatureSet"] in ("ALL", "CONSOLIDATED_BILLING")
             and org["Arn"] == f"arn:aws:organizations::{ACCOUNT}:organization/{org_id}"
             and org["MasterAccountArn"] == f"arn:aws:organizations::{ACCOUNT}:account/{org_id}/{ACCOUNT}",
             "organization_management_account_unproved")
        if "MasterAccountEmail" in org:
            need(type(org["MasterAccountEmail"]) is str and 6 <= len(org["MasterAccountEmail"]) <= 64, "organization_document")
        if "AvailablePolicyTypes" in org:
            policies = org["AvailablePolicyTypes"]
            need(type(policies) is list and len(policies) <= 32, "organization_document")
            for item in policies:
                fields(item, "Type Status", "organization_document")
                need(all(type(v) is str and 1 <= len(v) <= 128 for v in item.values()), "organization_document")
        disposition = "acknowledged_management_account"
    return {"schema_version": 1, "profile": "registry_organization_comparison_v1", "account_id": ACCOUNT,
            "principal_sha256": principal_sha256, "reader_arn": reader_arn, "reader_user_id": identity["UserId"],
            "observed_from_unix_seconds": start, "observed_until_unix_seconds": end, "disposition": disposition,
            "organization_id": org_id, "originals_ref": reference(originals_raw),
            "deprecated_available_policy_types_used": False,
            "scope": "pure_applicability_comparison_not_source_or_permission_authority"}


def _target(value):
    fields(value, "account_id region repository platform local_image_id manifest_digest config_digest destination_tag", "allocation_target")
    need(value["account_id"] == ACCOUNT and value["region"] == REGION and value["repository"] == REPOSITORY
         and value["platform"] == "linux/amd64" and all(image_digest(value[k]) for k in ("local_image_id", "manifest_digest", "config_digest"))
         and value["local_image_id"] == value["manifest_digest"] and value["manifest_digest"] != value["config_digest"]
         and value["destination_tag"] == "transfer-"+value["manifest_digest"][7:], "allocation_target")


def _image_identity(raw, target, manifest_raw, config_raw, diff_ids):
    """Decode the actual V2 retained identity output, without rerunning it."""
    value = read(raw)
    fields(value, "schema_version kind binding_sha256 input_sha256 oci_verifier_sha256 manifest_digest config_digest local_image_id parent_image_id build_ref parent_resolution context_sha256 platform rootfs_diff_ids identity_accepted build_wrapper_success original_post_client_guard_check_verified installed_content_qualified deployment_qualified retry_authorized not_verified", "image_identity_shape")
    need(integer(value["schema_version"], 1, 1) and value["kind"] == "rust-tiny-account-image-identity-acceptance/2"
         and value["identity_accepted"] is True and value["oci_verifier_sha256"] == OCI_VERIFIER
         and value["not_verified"] == NOT_VERIFIED and value["platform"] == "linux/amd64"
         and value["rootfs_diff_ids"] == diff_ids and digest(value["binding_sha256"]) and digest(value["context_sha256"])
         and image_digest(value["parent_image_id"]) and type(value["build_ref"]) is str
         and re.fullmatch(r"default/default/[a-z0-9]{1,128}", value["build_ref"]) is not None, "image_identity_binding")
    need(all(value[k] is False for k in ("build_wrapper_success", "original_post_client_guard_check_verified", "installed_content_qualified", "deployment_qualified", "retry_authorized")), "image_identity_scope")
    need(all(value[k] == target[k] for k in ("manifest_digest", "config_digest", "local_image_id")), "image_identity_target")
    fields(value["input_sha256"], " ".join(IMAGE_INPUTS), "image_identity_inputs")
    need(all(digest(v) for v in value["input_sha256"].values()) and value["input_sha256"]["manifest"] == sha(manifest_raw)
         and value["input_sha256"]["config"] == sha(config_raw), "image_identity_inputs")
    parent = value["parent_resolution"]
    fields(parent, "config_digest local_image_id manifest_digest material_digest rootfs_diff_ids", "image_identity_parent")
    need(all(image_digest(parent[k]) for k in ("config_digest", "local_image_id", "manifest_digest", "material_digest"))
         and parent["local_image_id"] == parent["manifest_digest"] == parent["material_digest"] == value["parent_image_id"]
         and parent["config_digest"] != parent["manifest_digest"] and type(parent["rootfs_diff_ids"]) is list
         and 1 <= len(parent["rootfs_diff_ids"]) <= 128 and all(image_digest(v) for v in parent["rootfs_diff_ids"])
         and diff_ids[:-1] == parent["rootfs_diff_ids"]
         and value["input_sha256"]["parent_manifest"] == parent["manifest_digest"][7:]
         and value["input_sha256"]["parent_config"] == parent["config_digest"][7:], "image_identity_parent")
    return value


def compare_allocation_seed(seed_raw, manifest_raw, config_raw, image_identity_raw):
    """Measured descriptor/risk-provision consistency; no provider bill cap.

    No policy/enrollment digest is embedded into this earlier seed. The native
    Store separately checks released funds and joins the derived positive sum.
    """
    seed = read(seed_raw)
    fields(seed, "schema_version profile currency owner_id budget_id generation handoff_ref activation_ref target source_manifest_ref source_config_ref image_qualification_ref layer_count declared_compressed_bytes maximum_layer_bytes preparation_seconds transfer_seconds total_seconds maximum_request_bytes maximum_report_bytes maximum_output_bytes read_allowance operation_provision_nano_usd tail_provision_nano_usd unproved_tails operating_basis_ref", "allocation_seed_shape")
    need(integer(seed["schema_version"], 1, 1) and seed["profile"] == "registry_measured_allocation_seed_v1"
         and seed["currency"] == "USD" and all(identifier(seed[k]) for k in ("owner_id", "budget_id", "generation"))
         and seed["unproved_tails"] == TAILS, "allocation_seed_profile")
    for key in ("handoff_ref", "activation_ref", "operating_basis_ref"):
        object_reference(seed[key])
    for key, raw in (("source_manifest_ref", manifest_raw), ("source_config_ref", config_raw), ("image_qualification_ref", image_identity_raw)):
        object_reference(seed[key])
        need(type(raw) is bytes and seed[key] == reference(raw), "allocation_original_ref")
    _target(seed["target"])
    target = seed["target"]
    need(sha(manifest_raw) == target["manifest_digest"][7:] and sha(config_raw) == target["config_digest"][7:], "allocation_image_digest")
    manifest, config = artifact(manifest_raw), artifact(config_raw)
    descriptor = manifest.get("config")
    need(integer(manifest.get("schemaVersion"), 2, 2) and manifest.get("mediaType") in MEDIA and type(descriptor) is dict
         and descriptor.get("digest") == target["config_digest"] and integer(descriptor.get("size"), 1, MAX_IMAGE)
         and descriptor["size"] == len(config_raw) and config.get("os") == "linux" and config.get("architecture") == "amd64", "allocation_manifest_config")
    layers, rootfs = manifest.get("layers"), config.get("rootfs")
    need(type(layers) is list and 1 <= len(layers) <= 128 and type(rootfs) is dict
         and rootfs.get("type") == "layers" and type(rootfs.get("diff_ids")) is list
         and len(rootfs["diff_ids"]) == len(layers) and all(image_digest(v) for v in rootfs["diff_ids"]), "allocation_layers")
    total = 0
    for layer in layers:
        need(type(layer) is dict and integer(layer.get("size"), 1, 1 << 40) and image_digest(layer.get("digest"))
             and type(layer.get("mediaType")) is str and 1 <= len(layer["mediaType"]) <= 256, "allocation_layer_descriptor")
        total = checked_add(total, layer["size"])
    need(integer(seed["layer_count"], 1, 128) and seed["layer_count"] == len(layers)
         and integer(seed["declared_compressed_bytes"], 1) and seed["declared_compressed_bytes"] == total
         and integer(seed["maximum_layer_bytes"], 1, 16*1024**3) and total <= seed["maximum_layer_bytes"], "allocation_declared_volume")
    _image_identity(image_identity_raw, target, manifest_raw, config_raw, rootfs["diff_ids"])
    need(integer(seed["preparation_seconds"], 1, 120) and integer(seed["transfer_seconds"], 1, 900)
         and integer(seed["total_seconds"], checked_add(seed["preparation_seconds"], seed["transfer_seconds"]), 1050)
         and integer(seed["maximum_request_bytes"], 1, 256*1024) and integer(seed["maximum_report_bytes"], 4096, 4*1024**2)
         and integer(seed["maximum_output_bytes"], 1024, 2*1024**2), "allocation_operation_bounds")
    allowance = seed["read_allowance"]
    if allowance is not None:
        fields(allowance, "maximum_reads aggregate_response_bytes maximum_response_bytes maximum_timeout_seconds", "allocation_read_allowance")
        need(integer(allowance["maximum_reads"], 1, 64) and integer(allowance["maximum_response_bytes"], 4096, 4*1024**2)
             and integer(allowance["aggregate_response_bytes"], allowance["maximum_response_bytes"], 1024**3)
             and integer(allowance["maximum_timeout_seconds"], 1, 60), "allocation_read_allowance")
    operation, tail = seed["operation_provision_nano_usd"], seed["tail_provision_nano_usd"]
    need(integer(operation, 1, MAX_MONEY) and integer(tail, 1, MAX_MONEY), "allocation_positive_provisions")
    reservation = checked_add(operation, tail, MAX_MONEY)
    return {"schema_version": 1, "profile": "registry_measured_allocation_comparison_v1", "seed_ref": reference(seed_raw),
            "owner_id": seed["owner_id"], "budget_id": seed["budget_id"], "generation": seed["generation"],
            "handoff_ref": dict(seed["handoff_ref"]), "activation_ref": dict(seed["activation_ref"]), "operating_basis_ref": dict(seed["operating_basis_ref"]),
            "target": dict(target), "source_manifest_ref": reference(manifest_raw), "source_config_ref": reference(config_raw),
            "image_qualification_ref": reference(image_identity_raw), "layer_count": len(layers), "declared_compressed_bytes": total,
            "maximum_layer_bytes": seed["maximum_layer_bytes"], "preparation_seconds": seed["preparation_seconds"],
            "transfer_seconds": seed["transfer_seconds"], "total_seconds": seed["total_seconds"],
            "maximum_request_bytes": seed["maximum_request_bytes"], "maximum_report_bytes": seed["maximum_report_bytes"],
            "maximum_output_bytes": seed["maximum_output_bytes"],
            "maximum_reservation_nano_usd": reservation, "operation_provision_nano_usd": operation, "tail_provision_nano_usd": tail,
            "read_allowance": None if allowance is None else dict(allowance), "unproved_tails": list(TAILS),
            "scope": "declared_descriptor_and_risk_provision_comparison_not_runtime_provider_cap_or_financial_authority"}
