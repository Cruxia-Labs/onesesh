"""Closed, pure assembly of the five registry eligibility evidence sections.

Inputs, including physical observations and the selected plan, are UNTRUSTED.
This module performs no IO, clocks, SDK calls, source authentication or native
eligibility construction. Only the separately qualified finite Root observer
can acquire originals; the native runtime must verify its actual peer, source,
held files, session and original deadline. Replaying this comparison cannot
renew that lease. No final policy/enrollment hash belongs in the earlier plan.

All original bodies stay Root-private. The public result retains exact refs,
source-scoped typed helper results and explicit comparison limitations. In
particular, IAM/Organizations originals can contain account email addresses.
"""
import base64
import hashlib
import hmac
import re

from . import registry_credential_originals as credentials
from . import registry_eligibility_inputs_v1 as inputs
from . import registry_iam_catalog as codec
from . import registry_token_inventory_v1 as inventory

PROFILE = "registry_eligibility_evidence_bundle_v1"
PLAN_PROFILE = "registry_eligibility_comparison_plan_v1"
SOURCE_PROFILE = "registry_source_custody_comparison_inputs_v1"
SUMMARY_PROFILE = "root_registry_eligibility_observation_v1"
MAX_PROOF = 4 * 1024**2  # Strictly less, including the complete canonical result.
MAX_PLAN = 256 * 1024
MAX_SOURCE = 4 * 1024**2
MAX_RAW_TOTAL = 64 * 1024**2
MAX_BLOBS = 512
MAX_I64 = 2**63-1
ORIGINAL_ROLES = (
    "credential_principal", "credential_enrollment", "credential_holder",
    "credential_sts_request", "credential_sts_response", "credential_sts_receipt",
    "credential_token_request", "credential_token_response", "credential_token_receipt",
    "iam_selection", "iam_originals", "organization_originals", "inventory_scope", "inventory",
    "native_source_original", "source_custody", "source_fence", "retirement", "exclusive_custody",
    "allocation_seed", "manifest", "config", "image_identity",
)
ROLE_MAXIMUM = {role: inputs.MAX_RECORD for role in ORIGINAL_ROLES}
ROLE_MAXIMUM.update(credential_principal=16*1024, credential_enrollment=32*1024,
    credential_holder=32*1024, credential_sts_request=16*1024, credential_token_request=16*1024,
    credential_sts_receipt=16*1024, credential_token_receipt=16*1024,
    credential_sts_response=credentials.MAX_RESPONSE, credential_token_response=credentials.MAX_RESPONSE,
    iam_originals=codec.MAX_INPUT, inventory_scope=inventory.MAX_RECORD, inventory=inventory.MAX_RECORD,
    native_source_original=MAX_SOURCE, manifest=inputs.MAX_IMAGE, config=inputs.MAX_IMAGE)
LIMITATIONS = [
    "Pure comparison does not authenticate originals, source custody, completeness or exclusive administration",
    "Source custody requires actual finite Root observations and native runtime/peer/held-file verification",
    "No live eligibility, permission, issuer, dispatch, financial reservation or settlement is constructed",
    "Historical comparison preserves original windows and never renews an observation or admission lease",
]


class EligibilityBundleRefused(ValueError):
    """Only fixed diagnostics; no input body or private credential is echoed."""
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def _need(value, code):
    if not value:
        raise EligibilityBundleRefused(code)


def _fields(value, names, code):
    _need(type(value) is dict and set(value) == set(names.split()), code)


def _integer(value, low=0, high=MAX_I64):
    return type(value) is int and low <= value <= high


def _digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _identifier(value):
    return type(value) is str and re.fullmatch(r"[A-Za-z0-9_-]{1,120}", value) is not None


def _sha(raw):
    return hashlib.sha256(raw).hexdigest()


def _ref(raw):
    return {"sha256": _sha(raw), "size_bytes": len(raw)}


def _reference(value, maximum=MAX_SOURCE):
    _fields(value, "sha256 size_bytes", "bundle_reference")
    _need(_digest(value["sha256"]) and _integer(value["size_bytes"], 1, maximum), "bundle_reference")


def _read(raw, maximum):
    try:
        value = codec.decode(raw, maximum)
    except codec.CatalogRefused:
        raise EligibilityBundleRefused("bundle_canonical_original") from None
    _need(type(value) is dict, "bundle_original_object")
    return value


def _canonical(value):
    try:
        return codec.canonical(value)
    except codec.CatalogRefused:
        raise EligibilityBundleRefused("bundle_value_bound") from None


def _path(value):
    return (type(value) is str and 1 < len(value) <= 4096 and value.startswith("/")
            and "\0" not in value and all(v not in ("", ".", "..") for v in value[1:].split("/")))


def _process(value, *, native):
    _fields(value, "pid uid gid boot_id start_ticks executable_sha256", "bundle_process")
    _need(_integer(value["pid"], 1, 2**31-1) and _integer(value["start_ticks"], 1)
          and value["uid"] == (11001 if native else 0) and type(value["uid"]) is int
          and value["gid"] == (11001 if native else 0) and type(value["gid"]) is int
          and type(value["boot_id"]) is str
          and re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", value["boot_id"])
          and _digest(value["executable_sha256"]), "bundle_process")


def _physical_identity(value, *, directory):
    _fields(value, "device inode uid gid mode", "bundle_store_identity")
    _need(all(_integer(value[k], 1) for k in ("device", "inode"))
          and type(value["uid"]) is int and value["uid"] == 11001
          and type(value["gid"]) is int and value["gid"] == 11001
          and type(value["mode"]) is int and value["mode"] == (0o700 if directory else 0o600),
          "bundle_store_identity")


def _store(value):
    _fields(value, "database writer_lock artifacts private_artifacts private_archives", "bundle_physical_store")
    for name, identity in value.items():
        _physical_identity(identity, directory=name not in ("database", "writer_lock"))
    _need(len({(x["device"], x["inode"]) for x in value.values()}) == 5, "bundle_store_alias")


def _held_file(value, *, socket=False):
    names = "path device inode uid gid mode links size_bytes mtime_ns ctime_ns"
    if not socket:
        names += " sha256"
    _fields(value, names, "bundle_physical_file")
    _need(_path(value["path"]) and all(_integer(value[k]) for k in
          ("device", "inode", "uid", "gid", "mode", "links", "size_bytes", "mtime_ns", "ctime_ns"))
          and value["device"] > 0 and value["inode"] > 0 and value["uid"] == 0
          and value["gid"] == 0 and value["links"] == 1
          and (value["mode"] == 0o600 if socket else value["mode"] in (0o400, 0o444, 0o555))
          and (socket or (value["size_bytes"] > 0 and _digest(value["sha256"]))), "bundle_physical_file")


def _declaration(value):
    _fields(value, "schema_version profile owner_id implementation_directive target image_qualification_sha256 sender_source_sha256 permission_sha256 token_enrollment_sha256 token_principal_sha256 token_expiry_unix_seconds", "bundle_declaration")
    _need(_integer(value["schema_version"], 1, 1) and value["profile"] == "administrative_ecr_cached_publication_v1"
          and _identifier(value["owner_id"]) and _integer(value["token_expiry_unix_seconds"], 1), "bundle_declaration")
    _reference(value["implementation_directive"])
    for key in ("image_qualification_sha256", "sender_source_sha256", "permission_sha256", "token_enrollment_sha256", "token_principal_sha256"):
        _need(_digest(value[key]), "bundle_declaration_digest")
    try:
        inputs._target(value["target"])
    except inputs.EligibilityInputsRefused:
        raise EligibilityBundleRefused("bundle_declaration_target") from None


def _plan(plan_raw, originals, blobs):
    plan = _read(plan_raw, MAX_PLAN)
    _fields(plan, "schema_version profile producer_source_sha256 generation challenge_sha256 native_session_sha256 native_owner sender declaration observation original_refs inventory_blob_refs", "bundle_plan_shape")
    _need(_integer(plan["schema_version"], 1, 1) and plan["profile"] == PLAN_PROFILE
          and _identifier(plan["generation"]) and all(_digest(plan[k]) for k in
          ("producer_source_sha256", "challenge_sha256", "native_session_sha256")), "bundle_plan_identity")
    _process(plan["native_owner"], native=True)
    _fields(plan["sender"], "schema_version profile sender_config_sha256 sender_release_sha256", "bundle_sender")
    _need(_integer(plan["sender"]["schema_version"], 1, 1)
          and plan["sender"]["profile"] == "registry_sender_definition_v1"
          and all(_digest(plan["sender"][k]) for k in ("sender_config_sha256", "sender_release_sha256")), "bundle_sender")
    _declaration(plan["declaration"])
    _need(plan["declaration"]["sender_source_sha256"] == plan["sender"]["sender_release_sha256"], "bundle_sender_join")
    window = plan["observation"]
    _fields(window, "observed_from_unix_seconds observed_until_unix_seconds window_from_unix_seconds window_until_unix_seconds", "bundle_observation")
    start, end, first, last = (window[k] for k in ("observed_from_unix_seconds", "observed_until_unix_seconds", "window_from_unix_seconds", "window_until_unix_seconds"))
    _need(all(_integer(v, 1) for v in (start, end, first, last)) and first <= start <= end < last
          and end-start <= 120 and last <= plan["declaration"]["token_expiry_unix_seconds"], "bundle_observation_window")
    _need(type(originals) is dict and set(originals) == set(ORIGINAL_ROLES)
          and type(plan["original_refs"]) is dict and set(plan["original_refs"]) == set(ORIGINAL_ROLES), "bundle_original_set")
    for name in ORIGINAL_ROLES:
        raw = originals[name]
        _need(type(raw) is bytes and 0 < len(raw) <= ROLE_MAXIMUM[name], "bundle_original_bound")
        _reference(plan["original_refs"][name], ROLE_MAXIMUM[name])
        _need(plan["original_refs"][name] == _ref(raw), "bundle_selected_original")
    _need(type(blobs) is dict and 1 <= len(blobs) <= MAX_BLOBS
          and type(plan["inventory_blob_refs"]) is list
          and len(plan["inventory_blob_refs"]) == len(blobs), "bundle_inventory_blob_set")
    selected = {}
    for ref in plan["inventory_blob_refs"]:
        _reference(ref, inventory.MAX_BLOB)
        _need(ref["sha256"] not in selected, "bundle_inventory_blob_duplicate")
        selected[ref["sha256"]] = ref
    _need(list(selected) == sorted(selected) and set(selected) == set(blobs), "bundle_inventory_blob_set")
    for sha, raw in blobs.items():
        _need(type(raw) is bytes and 0 < len(raw) <= inventory.MAX_BLOB
              and _ref(raw) == selected[sha], "bundle_inventory_blob_original")
    _need(len(plan_raw)+sum(map(len, originals.values()))+sum(map(len, blobs.values())) <= MAX_RAW_TOTAL, "bundle_aggregate_raw_bound")
    return plan


def _source_custody(plan, originals):
    value = _read(originals["source_custody"], inputs.MAX_RECORD)
    _fields(value, "schema_version profile generation native_source_original_ref native_session_sha256 native_owner observation source_fence_ref retirement_ref exclusive_custody_ref physical_observations", "bundle_source_shape")
    _process(value["native_owner"], native=True)
    _need(_integer(value["schema_version"], 1, 1) and value["profile"] == SOURCE_PROFILE
          and value["generation"] == plan["generation"] and value["native_owner"] == plan["native_owner"]
          and value["native_session_sha256"] == plan["native_session_sha256"]
          and _canonical(value["observation"]) == _canonical(plan["observation"]), "bundle_source_context")
    for name, role in (("native_source_original_ref", "native_source_original"), ("source_fence_ref", "source_fence"),
                       ("retirement_ref", "retirement"), ("exclusive_custody_ref", "exclusive_custody")):
        _reference(value[name], ROLE_MAXIMUM[role])
        _need(value[name] == _ref(originals[role]), "bundle_source_original_join")
    # Decode the exact NativeSource original, preserving its domain. This is
    # deliberately not a replacement for Rust verify_retained_original/runtime.
    native = _read(originals["native_source_original"], MAX_SOURCE)
    _fields(native, "schema_version profile generation source_config release config_stamp release_stamp executable_stamp file_stamps operational_config_stamp process invocation_id manager_originals physical_store", "bundle_native_source_shape")
    _need(_integer(native["schema_version"], 1, 1)
          and native["profile"] == "retained_administrative_registry_control_source_v1"
          and native["generation"] == plan["generation"], "bundle_native_source_identity")
    process, owner = native["process"], plan["native_owner"]
    _fields(process, "pid boot_id uid gid no_new_privileges groups capabilities", "bundle_native_process")
    _need(all(type(process[k]) is type(owner[k]) and process[k] == owner[k] for k in ("pid", "uid", "gid", "boot_id"))
          and process["no_new_privileges"] is True and type(process["groups"]) is list
          and (process["groups"] == [] or (len(process["groups"]) == 1 and type(process["groups"][0]) is int and process["groups"][0] == 11001))
          and process["capabilities"] == ["0000000000000000"]*5, "bundle_native_process")
    _store(native["physical_store"])
    physical = value["physical_observations"]
    _fields(physical, "native_store evidence_files docker_process docker_socket tools source_image", "bundle_source_observations")
    _store(physical["native_store"])
    _need(physical["native_store"] == native["physical_store"], "bundle_native_store_join")
    _fields(physical["evidence_files"], "native_source_original source_fence retirement exclusive_custody", "bundle_evidence_files")
    for role, file in physical["evidence_files"].items():
        _held_file(file)
        _need({"sha256": file["sha256"], "size_bytes": file["size_bytes"]} == _ref(originals[role]), "bundle_evidence_file_join")
    _process(physical["docker_process"], native=False)
    _need(physical["docker_process"]["boot_id"] == owner["boot_id"], "bundle_source_boot_join")
    _held_file(physical["docker_socket"], socket=True)
    _need(type(physical["tools"]) is list and 1 <= len(physical["tools"]) <= 16, "bundle_tools")
    names = set()
    for tool in physical["tools"]:
        _fields(tool, "name file", "bundle_tool")
        _need(_identifier(tool["name"]) and tool["name"] not in names, "bundle_tool")
        names.add(tool["name"])
        _held_file(tool["file"])
    _need("docker" in names and [x["name"] for x in physical["tools"]] == sorted(names), "bundle_tools")
    _need(physical["source_image"] == plan["declaration"]["target"], "bundle_source_image_join")
    return {"schema_version": 1, "profile": "registry_source_custody_comparison_v1", "originals_ref": _ref(originals["source_custody"]),
            "inputs": value, "native_source_profile": native["profile"],
            "scope": "untrusted_physical_comparison_until_actual_finite_producer_and_native_runtime_peer_verification"}


def _call_helpers(plan, originals, blobs):
    window = plan["observation"]
    rows = [{"method": method, "request_bytes": originals["credential_"+role+"_request"],
             "response_bytes": originals["credential_"+role+"_response"], "receipt_bytes": originals["credential_"+role+"_receipt"]}
            for role, method in (("sts", "GetCallerIdentity"), ("token", "GetAuthorizationToken"))]
    try:
        credential = credentials.compare_credential_originals(originals["credential_principal"], originals["credential_enrollment"],
            originals["credential_holder"], rows, required_valid_until_unix_seconds=window["window_until_unix_seconds"])
        iam = codec.compare_catalog(originals["iam_selection"], originals["iam_originals"])
        organization = inputs.compare_organization_originals(originals["organization_originals"],
            principal_sha256=credential["principal_ref"]["sha256"], reader_arn=iam["reader_arn"])
        tokens = inventory.compare_inventory(originals["inventory_scope"], originals["inventory"], blobs)
        allocation = inputs.compare_allocation_seed(originals["allocation_seed"], originals["manifest"], originals["config"], originals["image_identity"])
    except credentials.CredentialOriginalsRefused:
        raise EligibilityBundleRefused("bundle_credential_comparison") from None
    except codec.CatalogRefused:
        raise EligibilityBundleRefused("bundle_iam_comparison") from None
    except inventory.InventoryRefused:
        raise EligibilityBundleRefused("bundle_inventory_comparison") from None
    except inputs.EligibilityInputsRefused:
        raise EligibilityBundleRefused("bundle_organization_or_allocation_comparison") from None
    return credential, iam, organization, tokens, allocation


def _joins(plan, originals, blobs, credential, iam, organization, tokens, allocation, custody):
    declaration, window = plan["declaration"], plan["observation"]
    _need(credential["principal_ref"]["sha256"] == declaration["token_principal_sha256"]
          and credential["enrollment_ref"]["sha256"] == declaration["token_enrollment_sha256"]
          and credential["expires_unix_seconds"] == declaration["token_expiry_unix_seconds"]
          and iam["subject_user_id"] == credential["principal"]["principal_user_id"]
          and iam["subject_arn"] == credential["principal"]["principal_arn"], "bundle_principal_join")
    _need(iam["required_until_unix_seconds"] == window["window_until_unix_seconds"]
          and all(window["observed_from_unix_seconds"] <= section["observed_from_unix_seconds"]
                  <= section["observed_until_unix_seconds"] <= window["observed_until_unix_seconds"]
                  for section in (iam, organization)), "bundle_current_observation_join")
    _need(iam["exclusive_applicability_assumption"] == _ref(originals["exclusive_custody"])
          and tokens["administration_scope_ref"] == _ref(originals["exclusive_custody"])
          and tokens["principal_sha256"] == credential["principal_ref"]["sha256"]
          and tokens["current_holder_ref"] == credential["holder_ref"]
          and tokens["publication_from_unix_seconds"] == window["window_from_unix_seconds"]
          and tokens["publication_until_unix_seconds"] == window["window_until_unix_seconds"], "bundle_inventory_scope_join")
    inv = _read(originals["inventory"], inventory.MAX_RECORD)
    selected = [e for e in inv["issuances"] if e["intent_ref"]["sha256"] == tokens["selected_issuance_intent_sha256"]]
    _need(len(selected) == 1 and selected[0]["issuer_profile"] == "administrative_ecr_credential_v2", "bundle_selected_issuance")
    docs = selected[0]["documents"]
    for document, role in (("principal", "credential_principal"), ("enrollment", "credential_enrollment"), ("holder", "credential_holder"),
                           ("1-request", "credential_sts_request"), ("1-response", "credential_sts_response"), ("1-receipt", "credential_sts_receipt"),
                           ("2-request", "credential_token_request"), ("2-response", "credential_token_response"), ("2-receipt", "credential_token_receipt")):
        _need(docs[document] == _ref(originals[role]), "bundle_selected_issuance_original")
    issuer = _read(blobs[tokens["issuer_catalog_ref"]["sha256"]], inventory.MAX_RECORD)
    retired = [s for s in issuer["sources"] if s["issuer_profile"] == "legacy_ecr_control_v1"]
    _need(len(retired) == 1 and retired[0]["retirement_ref"] == _ref(originals["retirement"]), "bundle_retirement_join")
    _need(all(allocation[k] == expected for k, expected in (("generation", plan["generation"]), ("owner_id", declaration["owner_id"]),
          ("target", declaration["target"]))) and allocation["image_qualification_ref"]["sha256"] == declaration["image_qualification_sha256"], "bundle_allocation_join")
    _need(custody["inputs"]["source_fence_ref"] == _ref(originals["source_fence"]), "bundle_fence_join")


def _private_patterns(originals, blobs):
    # Helpers have already validated the holder/issuance shapes. Extract only
    # private material for a final whole-result echo check; nothing is returned.
    passwords = [_read(originals["credential_holder"], 32*1024)["password"].encode("ascii")]
    private_raw = [originals["credential_holder"], originals["credential_token_response"]]
    inv = _read(originals["inventory"], inventory.MAX_RECORD)
    for entry in inv["issuances"]:
        if entry["issuer_profile"] == "administrative_ecr_credential_v2":
            holder = blobs[entry["documents"]["holder"]["sha256"]]
            passwords.append(_read(holder, 32*1024)["password"].encode("ascii"))
            private_raw.extend((holder, blobs[entry["documents"]["2-response"]["sha256"]]))
        else:
            outcome = _read(blobs[entry["outcome_ref"]["sha256"]], inventory.MAX_RECORD)
            passwords.append(blobs[outcome["password"]["sha256"]])
            private_raw.append(blobs[outcome["receipts"][1]["response"]["sha256"]])
    return tuple(set([v for password in passwords for v in (password, b"AWS:"+password,
        base64.b64encode(password), base64.b64encode(b"AWS:"+password))]
        + [v for raw in private_raw for v in (raw, base64.b64encode(raw))]))


def _no_private_echo(result, patterns):
    pending = [result]
    while pending:
        item = pending.pop()
        if type(item) is dict:
            pending.extend(item.keys()); pending.extend(item.values())
        elif type(item) is list:
            pending.extend(item)
        elif type(item) is str:
            _need(not any(pattern in item.encode("utf-8") for pattern in patterns), "bundle_private_result_withheld")
    raw = _canonical(result)
    _need(not any(pattern in raw for pattern in patterns), "bundle_private_result_withheld")
    _need(0 < len(raw) < MAX_PROOF, "bundle_aggregate_output_bound")
    return raw


def assemble_eligibility_bundle(plan_raw, originals, inventory_blobs):
    """Return exact nonsecret evidence data, never a qualified capability.

    All three arguments are exact retained bytes/ref maps supplied internally
    by the qualified observer, not external selectors. Every original role and
    inventory blob is selected exactly once by the closed comparison plan.
    The result is safe for bounded replay retention; original bodies stay Root
    private. Source/peer authentication remains the finite observer/native job.
    """
    plan = _plan(plan_raw, originals, inventory_blobs)
    credential, iam, organization, tokens, allocation = _call_helpers(plan, originals, inventory_blobs)
    custody = _source_custody(plan, originals)
    _joins(plan, originals, inventory_blobs, credential, iam, organization, tokens, allocation, custody)
    declaration, sender, window = plan["declaration"], plan["sender"], plan["observation"]
    summary = {"schema_version": 1, "profile": SUMMARY_PROFILE, "producer_source_sha256": plan["producer_source_sha256"],
        "generation": plan["generation"], "owner_source_original_sha256": _sha(originals["native_source_original"]),
        "sender_config_sha256": sender["sender_config_sha256"], "sender_release_sha256": sender["sender_release_sha256"],
        "declaration_sha256": _sha(_canonical(declaration)), "account_id": codec.ACCOUNT, "region": codec.REGION,
        "repository": codec.REPOSITORY, "permission_sha256": declaration["permission_sha256"],
        "token_enrollment_sha256": credential["enrollment_ref"]["sha256"], "token_principal_sha256": credential["principal_ref"]["sha256"],
        "token_expiry_unix_seconds": credential["expires_unix_seconds"], "observed_unix_seconds": window["observed_until_unix_seconds"],
        "window_from_unix_seconds": window["window_from_unix_seconds"], "window_until_unix_seconds": window["window_until_unix_seconds"],
        "exclusive_custody_sha256": _sha(originals["exclusive_custody"]), "source_fence_sha256": _sha(originals["source_fence"])}
    result = {"schema_version": 1, "profile": PROFILE, "plan_ref": _ref(plan_raw),
        "binding": {"challenge_sha256": plan["challenge_sha256"], "native_session_sha256": plan["native_session_sha256"],
                    "native_owner": plan["native_owner"], "sender": sender, "declaration": declaration, "observation": window},
        "summary": summary, "summary_sha256": _sha(_canonical(summary)),
        "sections": {"credential": credential,
            "iam_organization": {"catalog": iam, "organization": organization, "selection_ref": _ref(originals["iam_selection"]),
                                 "catalog_originals_ref": _ref(originals["iam_originals"]), "organization_originals_ref": _ref(originals["organization_originals"])},
            "token_inventory": tokens, "source_custody": custody, "allocation": allocation},
        "original_refs": [{"role": role, "ref": _ref(originals[role]), "retention": "root_private_original_not_embedded"} for role in ORIGINAL_ROLES],
        "inventory_blob_refs": [{"ref": ref, "retention": "root_private_original_not_embedded"} for ref in plan["inventory_blob_refs"]],
        "limitations": list(LIMITATIONS)}
    raw = _no_private_echo(result, _private_patterns(originals, inventory_blobs))
    # Return an independent tree. Mutating selected dictionaries after assembly
    # must not alter this completed comparison or its retained summary digest.
    return _read(raw, MAX_PROOF-1)


def compare_eligibility_bundle(bundle_raw, plan_raw, originals, inventory_blobs):
    """Recompute exact historical comparison from retained originals.

    No current peer/file/SDK check is attempted and no current authority or
    freshness is returned. The original explicit boundary is never refreshed.
    """
    _read(bundle_raw, MAX_PROOF-1)
    expected = assemble_eligibility_bundle(plan_raw, originals, inventory_blobs)
    _need(hmac.compare_digest(bundle_raw, _canonical(expected)), "bundle_replay_differs")
    return expected
