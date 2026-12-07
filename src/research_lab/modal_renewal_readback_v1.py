"""Fixed phase-B readback facts, not deployment or financial authority.

The qualified protobuf exposes function/definition mappings, not mount contents,
secret contents, the running image, or a final charge. Those missing facts never
become true from a successful RPC. Explicit offline review is a separate trust
boundary represented by ReviewedRenewalEvidence, not self-attesting worker JSON.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import re

from .contracts import canonical_json, digest, require, require_digest
from .modal_deployment_transport import ModalDeploymentTransport, DeploymentReceipt
from .modal_rpc import _sdk

FIELDS = {"app_name", "environment_name", "app_id", "function_id", "definition_id", "modal_image_id",
          "enrollment_sha256", "deployment_manifest_sha256"}
LIMITATIONS = (
    "Readback joins the app/function/current definition, not running-container identity or termination.",
    "FunctionGet and AppGetLayout do not return enrollment, secret, or image contents.",
    "No billing API is called and no price, duration, or previous charge supplies a final deployment cost.",
)


def validate_expected(value):
    require(type(value) is dict and set(value) == FIELDS, "Exact phase-B readback target required")
    for key in ("app_name", "environment_name", "definition_id"):
        require(type(value[key]) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,200}", value[key]), "Bounded readback name required")
    for key, prefix in (("app_id", "ap"), ("function_id", "fu"), ("modal_image_id", "im")):
        require(type(value[key]) is str and re.fullmatch(prefix + r"-[A-Za-z0-9_-]{1,120}", value[key]), "Exact Modal identity required")
    for key in ("enrollment_sha256", "deployment_manifest_sha256"): require_digest(value[key])
    return dict(value)


def requests(expected):
    """Pure protobuf construction; importing this module does not load the SDK."""
    expected = validate_expected(expected); api = _sdk()
    return (api.AppGetByDeploymentNameRequest(name=expected["app_name"], environment_name=expected["environment_name"]),
            api.AppGetLayoutRequest(app_id=expected["app_id"]),
            api.FunctionGetRequest(app_name=expected["app_name"], object_tag="modal_worker", environment_name=expected["environment_name"]))


def facts(expected, receipts):
    """Reparse retained exact protobuf; arbitrary boolean summaries are refused."""
    expected = validate_expected(expected); api = _sdk(); reqs = requests(expected)
    names = ("AppGetByDeploymentName", "AppGetLayout", "FunctionGet")
    require(type(receipts) is tuple and len(receipts) == 3, "Exactly three retained readback responses required")
    decoded = []
    for ordinal, (name, request, receipt) in enumerate(zip(names, reqs, receipts)):
        raw = request.SerializeToString(deterministic=True)
        require(type(receipt) is DeploymentReceipt and receipt.ordinal == ordinal and receipt.method == name
                and receipt.state == "response_received" and receipt.reason == "bounded_response_received"
                and receipt.request_bytes == raw and receipt.request_sha256 == hashlib.sha256(raw).hexdigest()
                and type(receipt.response_bytes) is bytes and 0 <= len(receipt.response_bytes) <= 1024 * 1024
                and receipt.response_size == len(receipt.response_bytes), "Readback response custody differs")
        decoded.append(getattr(api, name + "Response").FromString(receipt.response_bytes))
    lookup, layout, function = decoded
    require(lookup.app_id == expected["app_id"] and not layout.app_layout.class_ids
            and dict(layout.app_layout.function_ids) == {"modal_worker": expected["function_id"]}
            and function.function_id == expected["function_id"]
            and function.handle_metadata.function_name == "modal_worker"
            and function.handle_metadata.definition_id == expected["definition_id"], "Current deployment definition differs")
    # Layout object metadata is optional in this API. If supplied, contradictions
    # must not be ignored; it cannot be used to infer absent image/mount fields.
    matches = [obj for obj in layout.app_layout.objects if obj.object_id == expected["function_id"]]
    require(len(matches) <= 1, "Ambiguous current function metadata")
    if matches:
        require(matches[0].HasField("function_handle_metadata")
                and matches[0].function_handle_metadata.definition_id == expected["definition_id"], "Layout definition differs")
    return dict(schema_version=1, kind="modal_renewal_definition_readback_v1", expected=expected,
                current_definition_matched=True, enrollment_contents_observed=False, image_contents_observed=False,
                secret_contents_observed=False, provider_final_charge_observed=False,
                deployment_qualified=False, ready=False, dispatch_authorized=False, limitations=list(LIMITATIONS))


async def read_once(expected, *, transport):
    """Exactly three bounded reads over the caller's same-owned-client transport."""
    require(type(transport) is ModalDeploymentTransport and not transport.receipts and not transport.unknown
            and transport._graph is None, "Fresh original readback transport required")
    for name, request in zip(("AppGetByDeploymentName", "AppGetLayout", "FunctionGet"), requests(expected)):
        await getattr(transport.client.stub, name)(request, retry=None)
    return facts(expected, transport.receipts)


@dataclass(frozen=True, slots=True)
class ReviewedRenewalEvidence:
    """Privileged external review input, never an SDK or worker attestation.

Installing this object is an explicit trusted review decision. Merely parsing
its JSON is not authentication. Qualification and final billing each need their
own retained source record and authentication-review artifact.
    """
    authority_id: str
    qualification_attestation_sha256: str
    qualification_source_sha256: str
    qualification_authentication_review_sha256: str
    billing_attestation_sha256: str
    billing_source_sha256: str
    billing_authentication_review_sha256: str

    def __post_init__(self):
        require(type(self.authority_id) is str and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}", self.authority_id), "Explicit review authority required")
        for field in self.__dataclass_fields__:
            if field != "authority_id": require_digest(getattr(self, field))


def reviewed_claims(authority, blobs, *, identity):
    """Exact claim joins only; trust comes from separate privileged enrollment."""
    import json
    require(type(authority) is ReviewedRenewalEvidence and type(blobs) is dict
            and set(blobs) == set(authority.__dataclass_fields__) - {"authority_id"}, "Exact reviewed evidence closure required")
    authority.__post_init__()
    for name, blob in blobs.items():
        require(type(blob) is bytes and 0 < len(blob) <= 1024 * 1024
                and hashlib.sha256(blob).hexdigest() == getattr(authority, name), "Reviewed source record changed")
    expected = dict(schema_version=1, authority_id=authority.authority_id, identity=identity)
    values = []
    for prefix, claim in (("qualification", "exact_current_phase_b_enrollment"), ("billing", "exact_final_deployment_charge")):
        blob = blobs[prefix + "_attestation_sha256"]; value = json.loads(blob)
        keys = set(expected) | {"claim", "source_sha256", "authentication_review_sha256"}
        if prefix == "billing": keys.add("actual_cost_nano_usd")
        require(type(value) is dict and set(value) == keys and type(value["schema_version"]) is int and canonical_json(value) == blob
                and all(value[k] == v for k, v in expected.items()) and value["claim"] == claim
                and value["source_sha256"] == getattr(authority, prefix + "_source_sha256")
                and value["authentication_review_sha256"] == getattr(authority, prefix + "_authentication_review_sha256"),
                "External reviewed claim is not this exact renewal")
        if prefix == "billing":
            require(type(value["actual_cost_nano_usd"]) is int and 0 <= value["actual_cost_nano_usd"] <= 10**15,
                    "Explicit final deployment charge required; unknown is not zero")
        values.append(value)
    return dict(qualification=values[0], billing=values[1], authority_sha256=digest(authority),
                authentication_status="privileged_offline_reviewed_external_evidence", sdk_attestation=False)
