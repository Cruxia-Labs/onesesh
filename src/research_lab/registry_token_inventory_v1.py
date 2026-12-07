"""Closed, pure comparison of a selected ECR issuance/sharing inventory.

No IO, clock, issuer/dispatcher entry, repair, secret refresh or ledger write.
The scope and catalogs are UNTRUSTED inputs. This comparison cannot establish
their historical completeness, retirement/source authenticity or the exclusive
administration/no-new-issuance assumption. The actual finite Root producer must
qualify those separately before a private native factory can issue anything.

Known acknowledged originals determine expiry. Unknown issuance is refused;
no elapsed-time guess, empty inventory or new identity clears it. Unexpired
same-principal historical credentials and any cataloged sharing of the current
holder are refused in this initial upload profile. Financial holds are untouched.
"""
import base64
import hashlib
import hmac
import re

from . import registry_credential_originals as credentials
from . import registry_iam_catalog as codec

PROFILE = "registry_token_applicability_inventory_v1"
SOURCES = {
    "administrative_ecr_credential_v2": credentials.ISSUER_SOURCE,
    "legacy_ecr_control_v1": "3b20b42fc8b634320754737322ee78251a05f5f2cc5131dee133ddcbb5f65f79",
}
MAX_RECORD, MAX_BLOB, MAX_TOTAL, MAX_ENTRIES, MAX_SHARES = 2*1024**2, 6*1024**2, 32*1024**2, 128, 256
V2_DOCUMENTS = ("principal", "enrollment", "holder", "1-request", "1-response", "1-receipt",
                "2-request", "2-response", "2-receipt")


class InventoryRefused(ValueError):
    def __init__(self, code):
        self.code = code
        super().__init__(code)


def need(ok, code):
    if not ok:
        raise InventoryRefused(code)


def fields(value, names, code):
    need(type(value) is dict and set(value) == set(names.split()), code)


def integer(value, low=0, high=2**63-1):
    return type(value) is int and low <= value <= high


def digest(value):
    return type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def reference(value, maximum=MAX_BLOB):
    fields(value, "sha256 size_bytes", "inventory_reference")
    need(digest(value["sha256"]) and integer(value["size_bytes"], 1, maximum), "inventory_reference")


def raw_ref(raw):
    return {"sha256": sha(raw), "size_bytes": len(raw)}


def decoded(raw, maximum=MAX_RECORD):
    try:
        value = codec.decode(raw, maximum)
        need(type(value) is dict and codec.canonical(value) == raw, "inventory_original_codec")
        return value
    except codec.CatalogRefused:
        raise InventoryRefused("inventory_original_codec") from None


class _Blobs:
    def __init__(self, values):
        need(type(values) is dict and 1 <= len(values) <= 4096, "inventory_blob_count")
        need(all(digest(k) and type(v) is bytes and 0 < len(v) <= MAX_BLOB for k, v in values.items()),
             "inventory_blob_shape")
        need(sum(map(len, values.values())) <= MAX_TOTAL, "inventory_blob_total")
        need(all(sha(v) == k for k, v in values.items()), "inventory_blob_corrupt")
        self.values, self.used = values, set()

    def get(self, ref, maximum=MAX_BLOB):
        reference(ref, maximum)
        need(ref["sha256"] in self.values, "inventory_missing_original")
        raw = self.values[ref["sha256"]]
        need(len(raw) == ref["size_bytes"], "inventory_original_size")
        self.used.add(ref["sha256"])
        return raw

    def legacy(self, ref, *, media_type):
        fields(ref, "sha256 size_bytes media_type visibility schema_version", "inventory_legacy_reference")
        need(type(ref["schema_version"]) is int and ref["schema_version"] == 1
             and ref["visibility"] == "private_continuation" and ref["media_type"] == media_type,
             "inventory_legacy_private_role")
        return self.get({"sha256": ref["sha256"], "size_bytes": ref["size_bytes"]})


def _receipt_metadata(value):
    need(type(value) is dict, "inventory_sdk_response")
    meta = value.get("ResponseMetadata")
    need(type(meta) is dict and type(meta.get("HTTPStatusCode")) is int and meta["HTTPStatusCode"] == 200
         and type(meta.get("RetryAttempts")) is int and meta["RetryAttempts"] == 0
         and type(meta.get("RequestId")) is str and 1 <= len(meta["RequestId"]) <= 256
         and "Error" not in value, "inventory_sdk_metadata")


def _v2(entry, blobs):
    intent = decoded(blobs.get(entry["intent_ref"]))
    fields(intent, "schema_version profile plan_sha256 administrative_intent_sha256 consumed target source_pins scientific_authority financial_reservation automatic_retry",
           "inventory_v2_intent")
    need(type(intent["schema_version"]) is int and intent["schema_version"] == 2
         and intent["profile"] == "administrative_ecr_credential_intent_v2" and intent["consumed"] is True
         and intent["source_pins"] == credentials.SOURCE_PINS
         and intent["target"] == {"account_id": codec.ACCOUNT, "principal_arn": codec.ARN,
                                   "region": codec.REGION, "repository": codec.REPOSITORY}
         and intent["scientific_authority"] is False and intent["financial_reservation"] is False
         and intent["automatic_retry"] is False and digest(intent["plan_sha256"])
         and digest(intent["administrative_intent_sha256"]), "inventory_v2_intent")
    need(entry["outcome_ref"] is not None and type(entry["documents"]) is dict
         and set(entry["documents"]) == set(V2_DOCUMENTS), "inventory_unknown_issuance")
    docs = {name: blobs.get(entry["documents"][name]) for name in V2_DOCUMENTS}
    rows = [{"method": method, "request_bytes": docs[str(i)+"-request"],
             "response_bytes": docs[str(i)+"-response"], "receipt_bytes": docs[str(i)+"-receipt"]}
            for i, method in enumerate(("GetCallerIdentity", "GetAuthorizationToken"), 1)]
    try:
        checked = credentials.compare_credential_originals(docs["principal"], docs["enrollment"], docs["holder"], rows,
                                                         required_valid_until_unix_seconds=1)
    except credentials.CredentialOriginalsRefused:
        raise InventoryRefused("inventory_v2_original_join") from None
    outcome = decoded(blobs.get(entry["outcome_ref"]))
    fields(outcome, "state registry_credential principal_sha256 credential_enrollment_sha256 expires_unix_seconds schema_version profile plan_sha256 administrative_intent_sha256 iam_pull_only_observation_sha256 sdk_qualification_sha256 sdk_inventory_sha256 signing_file_sha256 source_pins receipts scientific_authority financial_reservation modal_secret_enrolled sdk_credentials_modified automatic_retry",
           "inventory_v2_outcome")
    enrollment = decoded(docs["enrollment"])
    need(outcome["state"] == "credential_prepared" and type(outcome["schema_version"]) is int and outcome["schema_version"] == 2
         and outcome["profile"] == "administrative_ecr_credential_prepared_v2"
         and outcome["plan_sha256"] == intent["plan_sha256"]
         and outcome["administrative_intent_sha256"] == intent["administrative_intent_sha256"]
         and outcome["source_pins"] == credentials.SOURCE_PINS
         and outcome["principal_sha256"] == checked["principal_ref"]["sha256"]
         and outcome["credential_enrollment_sha256"] == checked["enrollment_ref"]["sha256"]
         and type(outcome["expires_unix_seconds"]) is int and outcome["expires_unix_seconds"] == checked["expires_unix_seconds"]
         and outcome["receipts"] == enrollment["receipts"], "inventory_v2_outcome_join")
    for name in ("scientific_authority", "financial_reservation", "modal_secret_enrolled", "sdk_credentials_modified", "automatic_retry"):
        need(outcome[name] is False, "inventory_v2_false_flag")
    for name in ("administrative_intent_sha256", "iam_pull_only_observation_sha256", "sdk_qualification_sha256",
                 "sdk_inventory_sha256", "signing_file_sha256"):
        need(outcome[name] == enrollment[name], "inventory_v2_plan_join")
    holder_pin = outcome["registry_credential"]
    fields(holder_pin, "device inode uid gid mode links size_bytes sha256 path mtime_ns ctime_ns", "inventory_holder_pin")
    need(all(integer(holder_pin[k]) for k in ("device", "inode", "uid", "gid", "mode", "links", "size_bytes", "mtime_ns", "ctime_ns"))
         and holder_pin["inode"] > 0 and holder_pin["uid"] == holder_pin["gid"] == 0
         and holder_pin["mode"] == 0o400 and holder_pin["links"] == 1
         and holder_pin["path"] == "/srv/research-lab-private/provisioning-owner-credentials-2894-02/registry.json"
         and holder_pin["sha256"] == sha(docs["holder"]) and holder_pin["size_bytes"] == len(docs["holder"]),
         "inventory_holder_pin")
    password = decoded(docs["holder"])["password"].encode("ascii")
    return {"principal_sha256": checked["principal_ref"]["sha256"], "enrollment_sha256": checked["enrollment_ref"]["sha256"],
            "holder_sha256": checked["holder_ref"]["sha256"], "expiry_unix_seconds": checked["expires_unix_seconds"]}, password


def _legacy(entry, blobs):
    need(entry["documents"] is None and entry["outcome_ref"] is not None, "inventory_unknown_issuance")
    binding = decoded(blobs.get(entry["intent_ref"]))
    fields(binding, "schema_version execution_id attempt_id spec_id declaration declaration_sha256", "inventory_legacy_binding")
    declaration = binding["declaration"]
    fields(declaration, "schema_version operation operation_id target image_digest credential_phase source_sha256 permission_sha256 reservation_nano_usd expires_at",
           "inventory_legacy_declaration")
    need(type(binding["schema_version"]) is int and binding["schema_version"] == 1
         and type(declaration) is dict and sha(codec.canonical(declaration)) == binding["declaration_sha256"]
         and type(declaration["schema_version"]) is int and declaration["schema_version"] == 1
         and declaration["operation"] == "issue_token" and declaration["image_digest"] is None
         and declaration["credential_phase"] in ("push","pull") and digest(declaration["permission_sha256"])
         and integer(declaration["reservation_nano_usd"],1,10**15)
         and integer(declaration["expires_at"],1,4102444799), "inventory_legacy_binding")
    for value in [binding[k] for k in ("execution_id","attempt_id","spec_id")]+[declaration["operation_id"]]:
        need(type(value) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}",value), "inventory_legacy_identity")
    target = declaration.get("target")
    need(type(target) is dict and set(target) == {"account_id", "principal_arn", "region", "repository"}
         and target["account_id"] == codec.ACCOUNT and target["region"] == codec.REGION
         and target["repository"] == codec.REPOSITORY and type(target["principal_arn"]) is str
         and re.fullmatch(rf"arn:aws:iam::{codec.ACCOUNT}:user/[A-Za-z0-9+=,.@_/-]{{1,128}}", target["principal_arn"]) is not None,
         "inventory_legacy_target")
    sources = declaration.get("source_sha256")
    need(type(sources) is dict and set(sources)=={"src/research_lab/"+n for n in
             ("artifacts.py","contracts.py","runtime.py","source_phase.py","ecr_control.py","ecr_effects.py")}
         and all(digest(v) for v in sources.values())
         and sources.get("src/research_lab/ecr_effects.py") == SOURCES["legacy_ecr_control_v1"]
         and sources.get("src/research_lab/ecr_control.py") == credentials.SOURCE_PINS["ecr_control"][1],
         "inventory_legacy_source_domain")
    custody = decoded(blobs.get(entry["outcome_ref"]))
    fields(custody, "schema_version kind binding receipts projection password authority_usable_after_call credential_authorized image_qualified billing_closed",
           "inventory_legacy_custody")
    need(type(custody["schema_version"]) is int and custody["schema_version"] == 1
         and custody["kind"] == "ecr_control_private_custody_v1" and custody["binding"] == binding
         and type(custody["authority_usable_after_call"]) is bool
         and all(custody[k] is False for k in ("credential_authorized", "image_qualified", "billing_closed"))
         and type(custody["receipts"]) is list and len(custody["receipts"]) == 2,
         "inventory_legacy_custody")
    values, total = [], 0
    for row, method in zip(custody["receipts"], ("GetCallerIdentity", "GetAuthorizationToken")):
        fields(row, "method request response attempted acknowledged", "inventory_legacy_receipt")
        need(row["method"] == method and row["attempted"] is True and row["acknowledged"] is True
             and row["response"] is not None, "inventory_unknown_issuance")
        need(blobs.legacy(row["request"], media_type="application/octet-stream") == b"{}", "inventory_legacy_request")
        raw = blobs.legacy(row["response"], media_type="application/json");total += len(raw)
        need(len(raw) <= credentials.MAX_RESPONSE and total <= credentials.MAX_TOTAL, "inventory_legacy_response_bound")
        value = decoded(raw, credentials.MAX_RESPONSE);_receipt_metadata(value);values.append(value)
    identity, token = values
    need(identity.get("Account") == codec.ACCOUNT and identity.get("Arn") == target["principal_arn"]
         and type(identity.get("UserId")) is str and re.fullmatch(r"[A-Za-z0-9+=,.@_-]{1,128}", identity["UserId"]),
         "inventory_legacy_principal")
    rows = token.get("authorizationData")
    need(type(rows) is list and len(rows) == 1 and type(rows[0]) is dict
         and rows[0].get("proxyEndpoint") == "https://"+credentials.DOMAIN, "inventory_legacy_token")
    fields(rows[0].get("expiresAt"), "sdk_datetime_utc", "inventory_legacy_expiry")
    try:
        expiry, expiry_utc = credentials.expiry(rows[0]["expiresAt"]["sdk_datetime_utc"])
    except credentials.CredentialOriginalsRefused:
        raise InventoryRefused("inventory_legacy_expiry") from None
    encoded = rows[0].get("authorizationToken")
    need(type(encoded) is str and len(encoded) <= 65536 and custody["password"] is not None,
         "inventory_legacy_token")
    try:
        token_bytes = base64.b64decode(encoded, validate=True)
    except (ValueError, TypeError):
        raise InventoryRefused("inventory_legacy_token") from None
    password = blobs.legacy(custody["password"], media_type="application/octet-stream")
    need(16 <= len(password) <= 16384 and all(33 <= c <= 126 for c in password)
         and token_bytes == b"AWS:"+password and base64.b64encode(token_bytes).decode() == encoded,
         "inventory_legacy_password")
    if custody["projection"] is not None:
        projection=custody["projection"]
        fields(projection,"registry_id declared_repository proxy_endpoint expires_at repository_scope_provider_verified","inventory_legacy_projection")
        need(projection=={"registry_id":codec.ACCOUNT,"declared_repository":codec.REPOSITORY,
             "proxy_endpoint":"https://"+credentials.DOMAIN,"expires_at":expiry_utc,"repository_scope_provider_verified":False}
             and projection["repository_scope_provider_verified"] is False,"inventory_legacy_projection")
    principal = {"schema_version": 1, "profile": "administrative_ecr_principal_v1", "account_id": codec.ACCOUNT,
                 "principal_arn": target["principal_arn"], "principal_user_id": identity["UserId"],
                 "region": codec.REGION, "registry_domain": credentials.DOMAIN, "repository": codec.REPOSITORY}
    # Legacy has no V2 enrollment/holder. Preserve this explicit domain; never
    # pretend a custody/password artifact was a V2 credential enrollment.
    return {"principal_sha256": sha(codec.canonical(principal)), "enrollment_sha256": None,
            "holder_sha256": None, "expiry_unix_seconds": expiry}, password


def compare_inventory(scope_raw, inventory_raw, blobs):
    """Compare the finite selected catalog. Completeness/authenticity stay open."""
    scope, inventory, blobs = decoded(scope_raw), decoded(inventory_raw), _Blobs(blobs)
    fields(scope, "schema_version profile principal_sha256 current_holder_ref coverage_from_unix_seconds coverage_until_unix_seconds publication_from_unix_seconds publication_until_unix_seconds administration_scope_ref issuer_catalog_ref sharing_catalog_ref",
           "inventory_scope")
    need(type(scope["schema_version"]) is int and scope["schema_version"] == 1
         and scope["profile"] == "registry_token_applicability_scope_v1" and digest(scope["principal_sha256"]), "inventory_scope")
    start, end, publish_from, publish_until = (scope[k] for k in ("coverage_from_unix_seconds", "coverage_until_unix_seconds",
        "publication_from_unix_seconds", "publication_until_unix_seconds"))
    need(all(integer(v,1) for v in (start,end,publish_from,publish_until))
         and start < end <= publish_from < publish_until, "inventory_scope_time")
    reference(scope["current_holder_ref"],32768)
    # This authenticates only bytes/reference membership. Its administrative
    # meaning is the separate Root producer's responsibility, never this helper.
    blobs.get(scope["administration_scope_ref"],256*1024)
    catalog = decoded(blobs.get(scope["issuer_catalog_ref"]))
    fields(catalog, "schema_version profile sources", "inventory_issuer_catalog")
    need(type(catalog["schema_version"]) is int and catalog["schema_version"] == 1
         and catalog["profile"] == "registry_token_issuer_catalog_v1" and type(catalog["sources"]) is list
         and len(catalog["sources"]) == len(SOURCES), "inventory_issuer_catalog")
    expected, profiles = {}, set()
    for source in catalog["sources"]:
        fields(source, "issuer_profile source_sha256 intent_refs retirement_ref", "inventory_issuer_source")
        profile = source["issuer_profile"]
        need(type(profile) is str and profile in SOURCES and profile not in profiles
             and source["source_sha256"] == SOURCES[profile] and type(source["intent_refs"]) is list,
             "inventory_issuer_source")
        profiles.add(profile)
        if source["retirement_ref"] is not None: blobs.get(source["retirement_ref"],256*1024)
        else: need(profile == "administrative_ecr_credential_v2", "inventory_retirement_missing")
        for intent in source["intent_refs"]:
            reference(intent,MAX_RECORD);need(intent["sha256"] not in expected, "inventory_duplicate_intent")
            expected[intent["sha256"]] = (profile,intent)
    need(1 <= len(expected) <= MAX_ENTRIES, "inventory_issuance_count")
    fields(inventory, "schema_version profile issuances", "inventory_records")
    need(type(inventory["schema_version"]) is int and inventory["schema_version"] == 1
         and inventory["profile"] == PROFILE and type(inventory["issuances"]) is list
         and len(inventory["issuances"]) == len(expected), "inventory_records")
    checked, passwords, passwords_by_intent, seen, selected = [], [], {}, set(), None
    for entry in inventory["issuances"]:
        fields(entry, "issuer_profile intent_ref outcome_ref documents", "inventory_entry")
        reference(entry["intent_ref"],MAX_RECORD);identity = entry["intent_ref"]["sha256"]
        need(identity in expected and identity not in seen and expected[identity] == (entry["issuer_profile"],entry["intent_ref"]),
             "inventory_entry_membership")
        seen.add(identity)
        item,password = (_v2 if entry["issuer_profile"] == "administrative_ecr_credential_v2" else _legacy)(entry,blobs)
        passwords.append(password)
        passwords_by_intent[identity]=password
        if item["principal_sha256"] != scope["principal_sha256"]:
            applicability = "different_principal"
        elif item["holder_sha256"] == scope["current_holder_ref"]["sha256"]:
            need(selected is None and item["expiry_unix_seconds"] > publish_until, "inventory_current_holder")
            selected = identity;applicability = "current_private_holder"
            need(len(blobs.get(scope["current_holder_ref"],32768)) == scope["current_holder_ref"]["size_bytes"], "inventory_current_holder")
        else:
            need(item["expiry_unix_seconds"] <= publish_from-300, "inventory_live_historical_holder")
            applicability = "expired_same_principal"
        checked.append({"issuer_profile":entry["issuer_profile"],"intent_sha256":identity,**item,"applicability":applicability})
    need(selected is not None, "inventory_current_holder_missing")
    shares = decoded(blobs.get(scope["sharing_catalog_ref"]))
    fields(shares, "schema_version profile principal_sha256 coverage_from_unix_seconds coverage_until_unix_seconds issuer_catalog_sha256 shares", "inventory_sharing_catalog")
    need(type(shares["schema_version"]) is int and shares["schema_version"] == 1
         and shares["profile"] == "registry_token_sharing_catalog_v1" and shares["principal_sha256"] == scope["principal_sha256"]
         and type(shares["coverage_from_unix_seconds"]) is int and shares["coverage_from_unix_seconds"] == start
         and type(shares["coverage_until_unix_seconds"]) is int and shares["coverage_until_unix_seconds"] == end
         and shares["issuer_catalog_sha256"] == scope["issuer_catalog_ref"]["sha256"]
         and type(shares["shares"]) is list and len(shares["shares"]) <= MAX_SHARES, "inventory_sharing_catalog")
    shared_refs, evidence_seen = [], set()
    for share in shares["shares"]:
        fields(share, "issuance_intent_sha256 evidence_ref", "inventory_share")
        need(digest(share["issuance_intent_sha256"]) and share["issuance_intent_sha256"] in seen
             and share["issuance_intent_sha256"] != selected,
             "inventory_current_or_unknown_share")
        # An old issuance/holder reference is not a distinct secret. If its
        # shared Basic password equals the live current credential, its old
        # recorded expiry cannot make that shared copy safe for a new window.
        need(not hmac.compare_digest(passwords_by_intent[share["issuance_intent_sha256"]],
                                     passwords_by_intent[selected]),"inventory_current_secret_share")
        reference(share["evidence_ref"],MAX_RECORD)
        need(share["evidence_ref"]["sha256"] not in evidence_seen, "inventory_duplicate_share")
        evidence_seen.add(share["evidence_ref"]["sha256"]);blobs.get(share["evidence_ref"],MAX_RECORD)
        shared_refs.append(share)
    need(blobs.used == set(blobs.values), "inventory_unused_originals")
    result = {"schema_version":1,"profile":"registry_token_applicability_comparison_v1",
        "scope_ref":raw_ref(scope_raw),"inventory_ref":raw_ref(inventory_raw),
        "issuer_catalog_ref":scope["issuer_catalog_ref"],"sharing_catalog_ref":scope["sharing_catalog_ref"],
        "administration_scope_ref":scope["administration_scope_ref"],"principal_sha256":scope["principal_sha256"],
        "current_holder_ref":scope["current_holder_ref"],"selected_issuance_intent_sha256":selected,
        "publication_from_unix_seconds":publish_from,"publication_until_unix_seconds":publish_until,
        "checked_issuances":sorted(checked,key=lambda x:x["intent_sha256"]),"sharing_evidence":shared_refs,
        "financial_obligations":"unchanged_not_settled","limitations":[
            "Scope/catalog completeness, source retirement and administration/no-new-issuance assumptions are not authenticated",
            "Acknowledged originals derive expiry; unknown issuance cannot be cleared by elapsed time or a new identity",
            "No current IAM/source/allocation qualification, native eligibility, dispatch or financial settlement"]}
    secrets = [v for password in passwords for v in (password,b"AWS:"+password,base64.b64encode(password),base64.b64encode(b"AWS:"+password))]
    pending = [result]
    while pending:
        item = pending.pop()
        if type(item) is dict: pending.extend(item.keys());pending.extend(item.values())
        elif type(item) is list: pending.extend(item)
        elif type(item) is str: need(not any(secret in item.encode() for secret in secrets), "inventory_result_withheld")
    need(not any(secret in codec.canonical(result) for secret in secrets), "inventory_result_withheld")
    return result
