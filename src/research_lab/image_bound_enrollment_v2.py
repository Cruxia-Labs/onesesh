"""Positive-resource successor; consistency only, no qualification or effects."""
import hashlib
import json
from pathlib import Path
from . import image_bound_enrollment_v1 as prior
from . import modal_worker_deployment as helper
from .contracts import require
from .source_phase import source_map, NOFOLLOW

REFUSAL=prior.REFUSAL
_BUILD=prior.prepare_enrollment
_V1_SHA='e46eeb3ce5ea491ff22d653ea503600e44ae4b7777cd4ca4b10d9c3c63303c8b'
_RESOURCES=frozenset(('cpu','memory_mib','timeout_seconds','max_cost_nano_usd'))


def source_fingerprints():
    require(prior.prepare_enrollment is _BUILD,REFUSAL)
    files=source_map(Path(__file__).parent,('image_bound_enrollment_v1.py','image_bound_enrollment_v2.py'),policy=NOFOLLOW)
    require(files['image_bound_enrollment_v1.py']==_V1_SHA,REFUSAL)
    return dict(original=prior.source_fingerprints(),successor=files)


def prepare_enrollment(descriptor, **inputs):
    """Reuse full original builder, enforce remote all-resource invariant."""
    source_fingerprints()
    raw=_BUILD(descriptor,**inputs)
    resources=json.loads(raw)['resources']
    require(type(resources) is dict and set(resources)==_RESOURCES
        and all(type(value) is int and value>0 for value in resources.values()),REFUSAL)
    return raw


def require_enrollment(raw, descriptor, **inputs):
    require(type(raw) is bytes and 0<len(raw)<=128*1024,REFUSAL)
    require(raw==prepare_enrollment(descriptor,**inputs),REFUSAL)
    return json.loads(raw)


def read_deployment_enrollment(config, descriptor, **inputs):
    """Original fixed private reader; exact V2 shared builder, no global swap."""
    require(type(config) is helper.WorkerDeploymentConfig,REFUSAL)
    helper._validate_config(config)
    require(config.enrollment_path is not None and config.token==inputs['token']
        and config.qualified_modal_image_id==inputs['expected'].modal_image_id,REFUSAL)
    raw=helper._read_private(config.enrollment_path)
    require(hashlib.sha256(raw).hexdigest()==config.expected_enrollment_sha256,REFUSAL)
    value=require_enrollment(raw,descriptor,**inputs)
    require({key:value['resources'][key] for key in ('cpu','memory_mib','timeout_seconds')}==dict(
        cpu=config.cpu,memory_mib=config.memory_mib,timeout_seconds=config.timeout_seconds),REFUSAL)
    return raw,value['deployment_identity']
