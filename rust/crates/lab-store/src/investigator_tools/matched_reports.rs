use super::*;
use lab_core::{evaluation, investigator_tools::matched_reports::ReportSource, operating_policy};

pub(super) struct Inputs {
    source: ReportSource,
    accepted: evaluation::AcceptedEvaluationData,
    pub(super) collection: Entity,
    execution: Entity,
    archives: TinyArchiveInputs,
    policy: Option<operating_policy::Consumption>,
}

pub(super) fn capture(
    captured: &core::Captured,
    reader: &impl StateReader,
    public: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Vec<Inputs>, LabError> {
    captured
        .matched_reports
        .iter()
        .map(|source| {
            let (execution, _) = execution::execution(reader, &source.execution_id)?;
            let (collection, local) = execution::owned_collection(reader, &source.collection_id)?;
            let accepted = reader
                .entity(&format!("accepted_evaluation:{}", source.evaluation_id))?
                .ok_or_else(|| invalid("accepted matched evaluation missing"))?;
            let policy = operating_policy::consumed(reader, &local.binding.attempt_id)?;
            let archives =
                capture_collected_tiny_archive_inputs(&execution, reader, public, archives)?;
            Ok(Inputs {
                source: source.clone(),
                accepted: parse(&accepted)?,
                collection,
                execution,
                archives,
                policy,
            })
        })
        .collect()
}

impl Inputs {
    pub(super) fn verify(
        &self,
        public: &ArtifactStore,
    ) -> Result<lab_context::continuation::MatchedReport, LabError> {
        let assessed = crate::evaluation::verify_contents(
            evaluation::EvaluationRequest {
                evaluation_id: self.source.evaluation_id.clone(),
                collection_id: self.source.collection_id.clone(),
            },
            &self.collection,
            &self.execution,
            public,
            &self.archives,
            self.policy.as_ref(),
        )?;
        check(
            assessed == self.accepted
                && assessed.report.sha256 == self.source.sha256
                && assessed.report.size_bytes == self.source.size_bytes,
            "original matched evaluation evidence differs from the accepted report binding",
        )?;
        let bytes = public.read(&self.source.sha256).map_err(storage)?;
        Ok(lab_context::continuation::MatchedReport {
            source: self.source.clone(),
            bytes,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::prospective_result_reads::accepted_result_fixture;
    use super::*;

    #[test]
    fn matched_report_verification_reads_undisclosed_originals_without_attaching_them() {
        let dir = tempfile::tempdir().unwrap();
        let (store, accepted) = accepted_result_fixture(dir.path());
        let reader = SqlReader(&store.connection);
        let (collection, local) =
            execution::owned_collection(&reader, &accepted.collection_id).unwrap();
        let (execution, _) = execution::execution(&reader, &accepted.execution_id).unwrap();
        let inputs = Inputs {
            source: ReportSource {
                arm: "parent",
                execution_id: accepted.execution_id.clone(),
                collection_id: accepted.collection_id.clone(),
                evaluation_id: accepted.evaluation_id.clone(),
                grant_id: "read-eval-report".into(),
                grant_version: 1,
                sha256: accepted.report.sha256.clone(),
                size_bytes: accepted.report.size_bytes,
            },
            archives: capture_collected_tiny_archive_inputs(
                &execution,
                &reader,
                &store.artifacts,
                &store.private_archives,
            )
            .unwrap(),
            policy: operating_policy::consumed(&reader, &local.binding.attempt_id).unwrap(),
            collection,
            execution,
            accepted: accepted.clone(),
        };
        let report = inputs.verify(&store.artifacts).unwrap();
        assert_eq!(
            report.bytes,
            store.artifacts.read(&accepted.report.sha256).unwrap()
        );
        assert_ne!(hash(&report.bytes), accepted.predictions.sha256);
        std::fs::write(
            store.artifacts.root().join(&accepted.predictions.sha256),
            b"corrupt private fixture",
        )
        .unwrap();
        assert!(inputs.verify(&store.artifacts).is_err());
    }
}
