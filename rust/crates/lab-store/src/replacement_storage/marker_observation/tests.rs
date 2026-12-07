use super::*;

const PROBE: &str = include_str!(
    "../../../../lab-core/tests/fixtures/olmo_marker_metadata_generated_request_v1.json"
);
const FAILED: &str = include_str!(
    "../../../../lab-core/tests/fixtures/olmo_marker_metadata_collected_failure_v1.json"
);

struct History {
    connection: Connection,
    release: observation::Release,
    anchor: StoreInfo,
    tip: StoreInfo,
}

impl History {
    fn new() -> Self {
        let input: Value = serde_json::from_str(PROBE).unwrap();
        let release: observation::Release = serde_json::from_value(json!({
            "schema":"olmo-marker-metadata-release/1","generation":lab_core::olmo_setup::mount_layout::GENERATION,
            "budget_approval_sha256":"1".repeat(64),"marker_selection_sha256":"2".repeat(64),
            "marker_sha256s":input["markers"],"predecessor_head":ORIGIN_HEAD,
            "predecessor_command_id":workspace::id("prepare","observed"),"predecessor_request_sha256":ORIGIN_REQUEST,
            "valid_from_unix_seconds":1,"valid_until_unix_seconds":2,"guest_sha256":observation::GUEST_SHA,
            "request_bytes":input["request_bytes"],"request_sha256":input["request_sha256"]
        })).unwrap();
        release.validate().unwrap();
        let anchor = StoreInfo {
            schema_version: SCHEMA_VERSION,
            generation: release.generation.clone(),
            sequence: ORIGIN_SEQUENCE,
            head: ORIGIN_HEAD.into(),
        };
        let connection = Connection::open_in_memory().unwrap();
        connection.execute_batch("
            CREATE TABLE events(sequence INTEGER PRIMARY KEY, command_id TEXT UNIQUE, request_hash TEXT,
                previous_head TEXT, event_json TEXT, head TEXT);
            CREATE TABLE command_receipts(command_id TEXT PRIMARY KEY, request_hash TEXT,
                sequence INTEGER, head TEXT, outcome_json TEXT);").unwrap();
        Self {
            connection,
            release,
            tip: anchor.clone(),
            anchor,
        }
    }

    fn replay(&self) -> Result<(), LabError> {
        replay_observation(
            &self.connection,
            self.anchor.clone(),
            &self.tip,
            &self.release,
        )
    }

    fn envelope(&self, kind: &str, id: &str, payload: Value) -> Envelope {
        let mut versions: BTreeMap<String, u64> = [(lab_core::olmo_setup::KEY.into(), 1)].into();
        if kind == observation::CONSUME {
            versions.insert("budget:legacy".into(), 1);
            versions.insert("lab:control".into(), 1);
        }
        Envelope {
            schema_version: 2,
            command_type: kind.into(),
            command_id: id.into(),
            expected_head: Some(self.tip.head.clone()),
            preconditions: versions,
            payload,
        }
    }

    fn append(&mut self, c: &Envelope, outcome: Value) -> String {
        let request = lab_core::request_hash(c).unwrap();
        let sequence = self.tip.sequence + 1;
        let sql_sequence = i64::try_from(sequence).unwrap();
        let raw = encoded(
            &json!({"schema_version":self.tip.schema_version,"generation":self.tip.generation,
            "sequence":sequence,"previous_head":self.tip.head,"request_hash":request,
            "command":c,"writes":[],"outcome":outcome}),
        )
        .unwrap();
        let head = event_hash(raw.as_bytes());
        self.connection
            .execute(
                "INSERT INTO events VALUES(?1,?2,?3,?4,?5,?6)",
                params![sql_sequence, c.command_id, request, self.tip.head, raw, head],
            )
            .unwrap();
        self.connection
            .execute(
                "INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",
                params![
                    c.command_id,
                    request,
                    sql_sequence,
                    head,
                    encoded(&outcome).unwrap()
                ],
            )
            .unwrap();
        self.tip.head = head;
        self.tip.sequence = sequence;
        request
    }

    fn claim(&mut self) -> (String, String) {
        let c = self.envelope(observation::CONSUME, observation::CONSUME_ID,
            json!({"role":observation::ROLE,"release":self.release,"request_sha256":self.release.request_sha256}));
        let hash = self.append(&c, json!({}));
        (self.tip.head.clone(), hash)
    }

    fn follow(&self, request: &str, terminal: Option<Value>) -> Envelope {
        let mut payload = json!({"role":observation::ROLE,"consumption_command_id":observation::CONSUME_ID,
            "consumption_request_sha256":request});
        if let Some(original) = terminal {
            payload["original"] = original;
            self.envelope(observation::OBSERVE, observation::OBSERVE_ID, payload)
        } else {
            payload["reason"] = json!("incomplete_observation");
            self.envelope(observation::NOTE, observation::NOTE_ID, payload)
        }
    }

    fn result(&self, owner: &str, request: &str) -> (Envelope, Value) {
        let mut original: Value = serde_json::from_str(FAILED).unwrap();
        original["consumption_head"] = json!(owner);
        let c = self.follow(request, Some(original));
        let q: volume_markers::Observation = serde_json::from_value(c.payload.clone()).unwrap();
        let terminal = observation::bound_terminal(&self.release, &q, owner).unwrap();
        (c, json!({"terminal":terminal}))
    }
}

#[test]
fn marker_observation_reopens_empty_claim_uncertainty_and_collected_failure() {
    let mut history = History::new();
    history.replay().unwrap();
    let (owner, request) = history.claim();
    history.replay().unwrap();
    let note = history.follow(&request, None);
    history.append(&note, json!({}));
    history.replay().unwrap();
    let (collection, result) = history.result(&owner, &request);
    history.append(&collection, result);
    history.replay().unwrap();
    history.replay().unwrap();
    assert_eq!(
        history
            .connection
            .query_row("SELECT COUNT(*) FROM events", [], |r| r.get::<_, i64>(0))
            .unwrap(),
        3
    );
}

#[test]
fn marker_observation_rejects_changed_installed_release_and_crossed_attempt() {
    let mut h = History::new();
    let (_, request) = h.claim();
    let previous = h.release.clone();
    h.release.valid_until_unix_seconds += 1;
    assert!(h.replay().is_err());
    h.release = previous;
    let note = h.follow(&"f".repeat(64), None);
    assert_ne!(
        request,
        note.payload["consumption_request_sha256"].as_str().unwrap()
    );
    h.append(&note, json!({}));
    assert!(h.replay().is_err());
}

#[test]
fn marker_observation_rejects_crossed_original_wrong_retained_result_and_late_note() {
    for fault in ["source", "receipt", "late"] {
        let mut h = History::new();
        let (owner, request) = h.claim();
        let (mut c, mut result) = h.result(&owner, &request);
        if fault == "source" {
            c.payload["original"]["consumption_head"] = json!("c".repeat(64));
        } else if fault == "receipt" {
            result["terminal"]["success"] = json!(true);
        }
        h.append(&c, result);
        if fault == "late" {
            h.replay().unwrap();
            let note = h.follow(&request, None);
            h.append(&note, json!({}));
        }
        assert!(h.replay().is_err(), "{fault}");
    }
}

#[test]
fn marker_observation_rejects_absent_tampered_or_successful_predecessor() {
    let h = History::new();
    assert!(check_predecessor(&h.connection, &h.release).is_err());
    h.connection
        .execute(
            "INSERT INTO command_receipts VALUES(?1,?2,?3,?4,?5)",
            params![
                h.release.predecessor_command_id,
                ORIGIN_REQUEST,
                i64::try_from(ORIGIN_SEQUENCE).unwrap(),
                ORIGIN_HEAD,
                r#"{"terminal":{"success":false}}"#
            ],
        )
        .unwrap();
    check_predecessor(&h.connection, &h.release).unwrap();
    let mut wrong = h.release.clone();
    wrong.predecessor_request_sha256 = "c".repeat(64);
    assert!(check_predecessor(&h.connection, &wrong).is_err());
    h.connection
        .execute(
            "UPDATE command_receipts SET outcome_json=?1",
            [r#"{"terminal":{"success":true}}"#],
        )
        .unwrap();
    assert!(check_predecessor(&h.connection, &h.release).is_err());
}
