"""Private read-only model-adoption input, not an accepted catalog model.

Joins original custody at one coordinator head. Provider authentication and
parent catalog qualification are deliberately absent, never inferred from a
worker's flags. No public tool route or mutation is provided here.
"""
from .contracts import digest, require
from .language_reader_assessment import LanguageReaderAssessment
from .language_reader_admission import PREFIX as READER
from .language_admission import PREFIX as WRITER
from .language_verification import LanguageVerification
from .large_model_reference import validate_reference


def candidate(runtime, reader_binding_id):
    loaded = LanguageReaderAssessment(runtime).assess(reader_binding_id)
    with runtime._read() as connection:
        require(runtime._head(connection)==loaded['coordinator_head'], 'Candidate evidence became stale')
        reader = runtime._meta(connection,READER+reader_binding_id)
        require(reader is not None and reader['grant'] is not None, 'Original reader grant required')
        writer_id=reader['enrollment']['producer_binding_id']
    produced=LanguageVerification(runtime).assess(writer_id)
    require(produced['coordinator_head']==loaded['coordinator_head'], 'Candidate evidence became stale')
    with runtime._read() as connection:
        require(runtime._head(connection)==loaded['coordinator_head']
            and runtime._meta(connection,READER+reader_binding_id)==reader, 'Candidate evidence became stale')
        writer=runtime._meta(connection,WRITER+writer_id)
        require(writer is not None and writer['grant'] is not None, 'Original writer grant required')
        for record in (writer,reader):
            binding=record['request']['binding']
            row=connection.execute('SELECT * FROM attempts WHERE id=?',(binding['attempt_id'],)).fetchone()
            run=connection.execute('SELECT * FROM executions WHERE id=?',(binding['execution_id'],)).fetchone()
            require(row is not None and run is not None and row['execution_id']==run['id']
                and row['status'] in {'dispatching','running','completed'}
                and not run['needs_reconciliation'], 'Candidate attempt is unresolved or terminal unsuccessful')
            latest=connection.execute('SELECT MAX(ordinal) FROM attempts WHERE execution_id=?',(run['id'],)).fetchone()[0]
            require(row['ordinal']==latest, 'Superseded candidate attempt')
        reference=produced['references'][reader['command']['label']]
        checked=validate_reference(reference,expected_context=produced['context'],
            max_total_bytes=reader['enrollment']['max_checkpoint_bytes'])
        require(reader['resolved']['reader_request']['reference']==reference
            and loaded['reference_id']==checked.id
            and loaded['producer_context']==produced['context']
            and loaded['completed_updates']==checked.completed_updates,
            'Writer checkpoint and reader disagree')
        result=dict(schema='language-model-candidate/1',coordinator_head=loaded['coordinator_head'],
            writer_binding_id=writer_id,reader_binding_id=reader_binding_id,
            writer_binding=writer['request']['binding'],reader_binding=reader['request']['binding'],
            writer_report_sha256=produced['report_sha256'],reader_report_sha256=loaded['report_sha256'],
            reference=reference,reference_id=checked.id,tensor_sha256=loaded['tensor_sha256'],
            runtime_sha256=produced['context']['runtime_sha256'],route=writer['command']['route'],
            arm=writer['command']['arm'],internally_consistent=True,
            accepted=False,provider_verified=False,model_load_independently_verified=False,
            settlement_authorized=False,capability_confirmed=False,
            missing_authority=['trusted_writer_terminal_observation','trusted_reader_terminal_observation',
                'qualified_reader_execution_and_storage','qualified_parent_catalog_identity'])
        return dict(result,candidate_sha256=digest(result))
