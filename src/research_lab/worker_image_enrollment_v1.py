"""Explicit trusted-director descriptor attestation, not remote verification.

The director must review every referenced byte before registering the closed
review record. This module proves retained custody/publication and consistency;
it does not independently interpret remote build/import/witness reports.
"""
import json
from pathlib import Path
from .contracts import canonical_json, digest, require, require_digest
from .investigators import _identifier
from .modal_installed_deployment_effects_v1 import InstalledModalDeploymentEffects
from .worker_image_release_v1 import ImageReleaseExpectation, validate_worker_image_release
from .remote_intervention_records import _command
from .source_phase import source_map, NOFOLLOW

PREFIX='worker.image.director.enrollment.v1:'
KIND='worker.image.director.enrolled.v1'

def sources():
    return source_map(Path(__file__).parent,('worker_image_enrollment_v1.py',
        'worker_image_release_v1.py','remote_intervention_records.py','source_phase.py',
        'contracts.py','modal_installed_deployment_effects_v1.py','modal_deployment_effects.py'),policy=NOFOLLOW)

class WorkerImageEnrollment:
    def __init_subclass__(cls,**kw):raise TypeError('Closed descriptor enrollment')
    def __init__(self,effects,*,expected_sources):
        require(type(effects) is InstalledModalDeploymentEffects,'Genuine installed effects required')
        require(expected_sources==sources(),'Explicit enrollment sources required')
        self.effects=effects;self.runtime=effects.runtime;self._sources=canonical_json(expected_sources)

    def _facts(self,c,review_sha256):
        require(canonical_json(sources())==self._sources,'Enrollment sources changed')
        self.effects._closed();require_digest(review_sha256)
        raw=self.effects._private(c,review_sha256,65536);review=json.loads(raw)
        require(canonical_json(review)==raw and type(review) is dict and set(review)=={
            'schema','release_id','release_sha256','release_command_id','descriptor_sha256',
            'image_qualification_sha256','provenance','attestation'},'Exact director review required')
        require(review['schema']=='worker-image-director-review/1' and review['attestation']==
            'director-reviewed-exact-descriptor-and-all-referenced-evidence;not-independent-remote-verification',
            'Explicit director attestation required')
        release,_=self.effects._release(c,review['release_id'],review['release_sha256'])
        declaration=release['declaration']
        require(declaration['phase']=='A' and review['image_qualification_sha256']==declaration['image_qualification_sha256'],
            'Exact phase A image qualification required')
        _command(c,review['release_command_id'],'modal.deployment.release_installed',
            dict(release_id=review['release_id'],declaration_sha256=digest(declaration)),
            dict(release_id=review['release_id'],release_sha256=digest(release),dispatch_authorized=False))
        qualification=json.loads(self.effects._private(c,review['image_qualification_sha256']))
        descriptor=self.effects._private(c,review['descriptor_sha256'],32768)
        expected=ImageReleaseExpectation(review['descriptor_sha256'],declaration['oci_image'],
            declaration['config']['qualified_modal_image_id'],declaration['account_scope_sha256'])
        image=validate_worker_image_release(descriptor,expected=expected)
        require(dict(image.provenance)==review['provenance'] and
            review['provenance']['qualification_evidence_sha256']==qualification['evidence_sha256'],
            'Exact reviewed provenance and qualification evidence required')
        for sha in review['provenance'].values():
            if sha is not None:self.effects._private(c,sha)
        return dict(review_sha256=review_sha256,descriptor_sha256=image.descriptor_sha256,
            release_id=review['release_id'],release_sha256=digest(release),
            image_qualification_sha256=review['image_qualification_sha256'],
            account_scope_sha256=image.account_scope_sha256,oci_image=image.oci_image,
            modal_image_id=image.modal_image_id,source_sha256=sources(),
            trusted_director_attestation=True,independent_remote_verification=False,dispatch_authorized=False)

    def enroll(self,enrollment_id,*,review_sha256,expected_head,command_id):
        _identifier(enrollment_id);_identifier(command_id)
        payload=dict(enrollment_id=enrollment_id,review_sha256=review_sha256)
        def action(c):
            facts=self._facts(c,review_sha256)
            require(self.runtime._meta(c,PREFIX+enrollment_id) is None,'Descriptor already enrolled')
            value=dict(schema='worker-image-director-enrollment/1',enrollment_id=enrollment_id,
                command_id=command_id,**facts)
            c.execute('INSERT INTO meta VALUES(?,?)',(PREFIX+enrollment_id,canonical_json(value).decode()))
            return value
        return self.runtime._mutate(KIND,payload,action,expected_head=expected_head,command_id=command_id)

    def require(self,c,enrollment_id,*,enrollment_sha256):
        _identifier(enrollment_id);require_digest(enrollment_sha256)
        value=self.runtime._meta(c,PREFIX+enrollment_id)
        require(type(value) is dict and digest(value)==enrollment_sha256,'Exact enrolled descriptor required')
        require(value==dict(schema='worker-image-director-enrollment/1',enrollment_id=enrollment_id,
            command_id=value['command_id'],**self._facts(c,value['review_sha256'])),'Enrolled facts changed')
        _command(c,value['command_id'],KIND,dict(enrollment_id=enrollment_id,
            review_sha256=value['review_sha256']),value)
        return json.loads(canonical_json(value))
