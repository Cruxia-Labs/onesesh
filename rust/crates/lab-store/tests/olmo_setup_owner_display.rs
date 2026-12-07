//! Check the browser's recovery example against the production Rust projection.
//! All source rows and financial ledgers are generated. No authority is imported.
use lab_accounting::{
    new_first_execution, project_first_claim, project_first_start_consumed, ExecutionLedger, Money,
};
use lab_core::olmo_setup::{self as setup, recovery, root_recovery, UnresolvedReason};
use lab_core::olmo_setup_effect::Step;
use lab_store::{olmo_setup_progress::project, StoreInfo};
use serde_json::Value;

fn ledger(role: &str, amount: i64, consumed: bool) -> ExecutionLedger {
    let pending = new_first_execution(
        format!("generated-{role}"),
        format!("generated-{role}-attempt"),
        Money::new(amount).unwrap(),
    )
    .unwrap();
    if consumed {
        project_first_start_consumed(&project_first_claim(&pending).unwrap()).unwrap()
    } else {
        pending
    }
}

#[test]
fn verified_seed_and_unresolved_preparation_match_workbench_wire() {
    let expected: Value = serde_json::from_str(include_str!(
        "../../../../ui/tests/olmo-setup-progress.fixture.json"
    ))
    .unwrap();
    let info = StoreInfo {
        schema_version: 2,
        generation: "generated-setup".into(),
        head: "a".repeat(64),
        sequence: 17,
    };
    let mut actions = Vec::new();
    for step in setup::STAGES.into_iter().take(5) {
        let (id, result, reason) = match step {
            Step::SeedAssets => (
                recovery::PRIOR_ID.into(),
                None,
                Some(UnresolvedReason::IncompleteObservation),
            ),
            Step::Prepare => (
                root_recovery::OLD_PREPARE.into(),
                None,
                Some(UnresolvedReason::WorkerFailure),
            ),
            _ => (
                format!("generated-{}", step.label()),
                Some("1".repeat(64)),
                None,
            ),
        };
        actions.push(setup::Action {
            step,
            consumption_command_id: id,
            selection_sha256: "2".repeat(64),
            operator_result_sha256: result,
            unresolved_note: reason,
            sandbox_id: None,
            task_id: None,
        });
    }
    let mut data = setup::Data {
        allocation: setup::Allocation {
            scope_sha256: setup::SCOPE.into(),
            generation: info.generation.clone(),
            budget_approval_sha256: "3".repeat(64),
            app_observation_id: "generated-app-observation".into(),
            image_observation_id: "generated-image-observation".into(),
            app_id: "generated-app".into(),
            image_id: "generated-image".into(),
            valid_from_unix_seconds: 10,
            valid_until_unix_seconds: 30,
        },
        activation_id: None,
        volume_ids: Default::default(),
        actions,
        seed_recovery: Some(recovery::Recovery {
            consumption_command_id: recovery::CONSUME_ID.into(),
            selection_sha256: "4".repeat(64),
            empty_listing_sha256: "5".repeat(64),
            operator_result_sha256: Some("6".repeat(64)),
            unresolved_note: None,
        }),
        root_recovery: None,
        mount_layout: None,
        volume_markers: None,
        paired_volume: None,
        public_workspace: None,
        marker_observation: None,
        bound_workspaces: Default::default(),
        storage: ledger("storage", setup::STORAGE, true),
        prepare: ledger("prepare", setup::CPU_EACH, true),
        verify: ledger("verify", setup::CPU_EACH, false),
    };
    let actual = project(&info, Some(true), Some(&data)).unwrap();
    assert_eq!(actual, expected);
    // Withdrawing only the hypothetical recovery observation removes one scientific
    // setup credit and leaves every financial contribution intact.
    data.seed_recovery.as_mut().unwrap().operator_result_sha256 = None;
    let unresolved = project(&info, Some(true), Some(&data)).unwrap();
    assert_eq!(unresolved["setup"]["verified_steps"], 3);
    assert_eq!(
        unresolved["setup"]["obligations"],
        actual["setup"]["obligations"]
    );
    assert_eq!(unresolved["setup"]["steps"][3]["original"], "unresolved");
    assert!(unresolved["setup"]["steps"][3]["verified_via"].is_null());
}
