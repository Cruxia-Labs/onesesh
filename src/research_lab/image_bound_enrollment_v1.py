"""Pure image-bound enrollment assembly, not qualification or dispatch authority.

Expected descriptor identity must come from independently authenticated custody.
Original scientific/claim/observer admission remains the caller's responsibility.
No local-map override, SDK import, artifact publication or network operation.
"""
import hashlib
import json
import re
from pathlib import Path
from .contracts import canonical_json, digest, require
from .remote_worker_contracts import validate_release, validate_request
from .remote_tls_transport import FixedTLSWorkerClient
from .worker_image_release_v1 import require_worker_image_compatibility
from .source_phase import source_map, NOFOLLOW

REFUSAL='Image-bound enrollment refused'


def source_fingerprints():
    return source_map(Path(__file__).parent,('image_bound_enrollment_v1.py',
        'worker_image_release_v1.py','remote_worker_contracts.py','remote_tls_transport.py',
        'contracts.py','source_phase.py','modal_worker_deployment.py'),policy=NOFOLLOW)


def prepare_enrollment(descriptor, *, expected, scientific_release, request, token,
                       deployment, endpoint, entrypoint, entrypoint_source):
    """Return canonical original-schema bytes. No flags asserting provenance.

    Use after genuine request/claim binding and again at retained preparation /
    helper boundaries. Caller owns stable source reads and current authorization.
    The exact TLS client is configuration-only here; no method performs I/O.
    """
    try:
        release=validate_release(scientific_release)
        request=validate_request(request,release=release)
        image=require_worker_image_compatibility(descriptor,expected=expected,
            scientific_sources=release['source_sha256'],scientific_runtime_sha256=release['runtime_sha256'],
            entrypoint=entrypoint,entrypoint_source=entrypoint_source)
        require(release['image']==image.oci_image,REFUSAL)
        require(type(token) is str and re.fullmatch('[0-9a-f]{64}',token) is not None,REFUSAL)
        require(type(deployment) is dict and set(deployment)=={'account_scope_sha256','deployment_id',
            'function_id','image','worker_release_sha256'},REFUSAL)
        require(deployment['account_scope_sha256']==image.account_scope_sha256
            and deployment['image']==image.oci_image and deployment['worker_release_sha256']==digest(release),REFUSAL)
        for key,prefix in (('deployment_id','ap'),('function_id','fu')):
            require(type(deployment[key]) is str and re.fullmatch(prefix+'-[A-Za-z0-9_-]{1,120}',deployment[key]) is not None,REFUSAL)
        require(type(endpoint) is dict and set(endpoint)=={'host','port','ca_pem','ca_sha256','timeout_seconds'},REFUSAL)
        require(type(endpoint['ca_pem']) is str and len(endpoint['ca_pem'])<=65536,REFUSAL)
        FixedTLSWorkerClient(host=endpoint['host'],port=endpoint['port'],ca_pem=endpoint['ca_pem'].encode('ascii'),
            expected_ca_sha256=endpoint['ca_sha256'],timeout_seconds=endpoint['timeout_seconds'],
            binding_id='radm_'+request['request_sha256'],token=token,remote_job_id='enrollment-validation',
            remote_invocation_id='enrollment-validation')
        value=dict(schema_version=1,kind='modal_tiny_enrollment_v1',
            binding_id='radm_'+request['request_sha256'],request_sha256=request['request_sha256'],
            release_sha256=digest(release),token_sha256=hashlib.sha256(token.encode('ascii')).hexdigest(),
            deployment_identity=deployment,runtime_sha256=release['runtime_sha256'],
            source_sha256=image.worker_source_map(),endpoint=endpoint,resources=request['spec']['resources'])
        raw=canonical_json(value)
        require(len(raw)<=128*1024,REFUSAL)
        return raw
    except Exception:
        raise ValueError(REFUSAL) from None


def require_enrollment(raw, descriptor, **inputs):
    """Exact canonical revalidation; never silently rewrite retained bytes."""
    require(type(raw) is bytes and 0<len(raw)<=128*1024,REFUSAL)
    expected_raw=prepare_enrollment(descriptor,**inputs)
    require(raw==expected_raw,REFUSAL)
    return json.loads(raw)


def read_deployment_enrollment(config, descriptor, **inputs):
    """Explicit successor consumer of original private enrollment snapshot.

    Returns original helper's (bytes, deployment) shape, with image-bound map
    validation. Not wired into the frozen deploy function or effects adapter.
    """
    from . import modal_worker_deployment as helper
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
