"""Private trusted-observer join for language jobs; no dispatch or acceptance.

The installed observer must authenticate provider readback and join its retained
one-use dispatch record. Hashes/type checks alone cannot establish that behavior.
No concrete language Modal observer is supplied here. Never expose this interface
or its private raw responses as an investigator-controlled tool.
"""
from dataclasses import dataclass
from .contracts import canonical_json,digest,require,require_digest
from .language_admission import PREFIX as WRITER
from .language_reader_admission import PREFIX as READER
from .language_completion import COMPLETION as WRITER_REPORT
from .language_reader_completion import COMPLETION as READER_REPORT
from .remote_acceptance import SourcePinnedObserver,_observer_pins,_OBSERVER_READ


@dataclass(frozen=True)
class LanguageTerminalObservation:
    facts: dict
    observer_sha256: str
    coordinator_head: str
    dispatch_response: bytes
    terminal_response: bytes


def inspect_terminal(runtime,binding_id,*,observer,expected_observer_sha256):
    require(type(observer) is SourcePinnedObserver,'Trusted installed observer required')
    require_digest(expected_observer_sha256)
    pins=_observer_pins(observer)
    require(digest(pins)==expected_observer_sha256,'Observer differs from operator pin')
    require(type(binding_id) is str,'Original language binding required')
    if binding_id.startswith('ladm_'): prefix,custody_prefix=WRITER,WRITER_REPORT
    elif binding_id.startswith('lrdr_'): prefix,custody_prefix=READER,READER_REPORT
    else: raise ValueError('Original language binding required')
    with runtime._read() as connection:
        head=runtime._head(connection)
        bound=runtime._meta(connection,prefix+binding_id)
        custody=runtime._meta(connection,custody_prefix+binding_id)
        require(bound is not None and bound['grant'] is not None,'Consumed language grant required')
        require(custody is not None and len(custody['reports'])==1,'One original language report required')
        release=bound['release']; grant=bound['grant']
        require(pins['deployment_identity']['image']==release['image']
            and pins['deployment_identity']['worker_release_sha256']==digest(release),
            'Observer deployment differs from admitted release')
        expected=dict(schema='language-provider-terminal/1',binding_id=binding_id,
            request_sha256=bound['request']['request_sha256'],release_sha256=digest(release),
            execution_id=bound['request']['binding']['execution_id'],
            attempt_id=bound['request']['binding']['attempt_id'],
            remote_job_id=grant['remote_job_id'],remote_invocation_id=grant['remote_invocation_id'],
            report_sha256=custody['reports'][0]['sha256'],provider=pins['provider'],
            deployment_identity=pins['deployment_identity'])
    # External waiting must never hold the coordinator lock.
    observed=_OBSERVER_READ(observer,dict(schema='language-provider-observation-request/1',expected=expected))
    facts=observed.facts
    require(type(facts) is dict and set(facts)==set(expected)|{'terminal_state','dispatch_intent_sha256'},
            'Exact language provider observation required')
    require(all(facts[k]==v for k,v in expected.items()),'Foreign language provider outcome')
    require(facts['terminal_state'] in {'completed','failed','cancelled'},'Provider outcome is not terminal')
    require_digest(facts['dispatch_intent_sha256'])
    require(digest(_observer_pins(observer))==expected_observer_sha256,'Observer changed during readback')
    with runtime._read() as connection:
        require(runtime._head(connection)==head
            and runtime._meta(connection,prefix+binding_id)==bound
            and runtime._meta(connection,custody_prefix+binding_id)==custody,
            'Language observation became stale')
    return LanguageTerminalObservation(facts,digest(pins),head,
        observed.dispatch_response,observed.terminal_response)
