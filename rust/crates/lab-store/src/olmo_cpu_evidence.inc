enum CpuEvidence {
    Verified(VerifiedCpu, Vec<u8>),
    PriorFailure(lab_core::olmo_path_operation::FailedCpu),
}

const PREDECESSOR_PROFILE: &str = "3c738ad14a0fd50877d71e01412ca9313f5c61c7e7662f011cdfe9670164c27b";
const FAILED_HEAD: &str = "2cdf3e9b481266c5c486f6840e69c2ce75bfe4a53b711bd24315d55ba2adc7f6";
const FAILED_CAPTURE: &str = "829f760816be055fd6416971bb12e8a45c89871dd91543b76d6df8e1e3b6f244";

fn check_evidence(
    manager: &Profile, action: &command::Action, raw: &[u8],
    archives: &ArchiveStore, db: &rusqlite::Connection,
) -> Result<CpuEvidence, LabError> {
    let digest = hash(raw);
    expect(action.evidence_sha256.as_ref() == Some(&digest), "Selected CPU evidence changed")?;
    if action.step == Step::AttributeFailure {
        use lab_core::olmo_path_operation as cp;
        if action.management_sha256==cp::FOURTH_PROFILE {
            expect(manager.id()?==cp::FOURTH_PROFILE && manager.predecessor_sha256==cp::THIRD_BOUND_HEAD &&
                   digest==cp::THIRD_CAPTURE,"Different third CPU failure")?;
            let prior=decode_profile(&archives.read(cp::THIRD_PROFILE).map_err(storage)?,cp::THIRD_PROFILE)?;
            let start=read_receipt(db,&prior.plan.cpu.start)?.ok_or_else(||fail("Missing third CPU start"))?;
            return Ok(CpuEvidence::PriorFailure(original::verify_third_failure(&prior,raw,&start)?));
        }
        if action.management_sha256==cp::THIRD_PROFILE {
            expect(manager.id()?==cp::THIRD_PROFILE && manager.predecessor_sha256==cp::SECOND_BOUND_HEAD &&
                   digest==cp::SECOND_CAPTURE,"Different original second CPU failure")?;
            let predecessor=decode_profile(&archives.read(cp::SUCCESSOR_PROFILE).map_err(storage)?,cp::SUCCESSOR_PROFILE)?;
            let start=read_receipt(db,&predecessor.plan.cpu.start)?.ok_or_else(||fail("Missing second CPU start"))?;
            return Ok(CpuEvidence::PriorFailure(original::verify_second_failure(&predecessor,raw,&start)?));
        }
        expect(manager.predecessor_sha256 == FAILED_HEAD && digest == FAILED_CAPTURE,
               "This profile does not reconcile that failed CPU check")?;
        let predecessor = decode_profile(
            &archives.read(PREDECESSOR_PROFILE).map_err(storage)?, PREDECESSOR_PROFILE,
        )?;
        let consumed = read_receipt(db, &predecessor.plan.cpu.start)?
            .ok_or_else(|| fail("Missing original CPU start receipt"))?;
        return Ok(CpuEvidence::PriorFailure(verify_failed_cpu(&predecessor, raw, &consumed)?));
    }
    expect(action.step == Step::AcceptCpu, "Unexpected CPU evidence on this command")?;
    let consumed = read_receipt(db, &manager.plan.cpu.start)?
        .ok_or_else(|| fail("Missing selected CPU start receipt"))?;
    let (verified, stdout) = original::verify(manager, raw, &consumed)?;
    Ok(CpuEvidence::Verified(verified, stdout))
}

fn decision(
    p: &Profile, c: &Envelope, r: &impl StateReader, evidence: Option<&CpuEvidence>,
) -> Result<Transition, LabError> {
    match evidence {
        Some(CpuEvidence::PriorFailure(proof)) => p.transition_after_failed_cpu(c, r, proof),
        Some(CpuEvidence::Verified(verified, stdout)) => p.transition(c, r, Some((verified, stdout))),
        None => p.transition(c, r, None),
    }
}
