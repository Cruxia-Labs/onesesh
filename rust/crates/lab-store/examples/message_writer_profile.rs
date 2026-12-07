//! Measure the existing message.append transaction on an independently seeded, disposable store.
use lab_core::Envelope;
use lab_store::Store;
use serde_json::json;
use std::{collections::BTreeMap, env, error::Error, path::Path, time::Instant};

fn input(count: u64, sample: u64) -> Envelope {
    let id = format!("probe-input-{count}-{sample:03}");
    Envelope {
        schema_version: 2,
        command_type: "message.append".into(),
        command_id: id.clone(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        payload: json!({"session_id":"active","message_id":id,"content":"Generated input"}),
    }
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let [database, count] = args.as_slice() else {
        return Err("usage: message_writer_profile DISPOSABLE_DATABASE RETURNED_COUNT".into());
    };
    let count: u64 = count.parse()?;
    if !(1..=100_000).contains(&count) {
        return Err("select a generated store of 1 to 100,000 returned items".into());
    }
    let start = Instant::now();
    let mut store = Store::open(Path::new(database), "generated-settled-history-profile")?;
    let verified_open = start.elapsed();
    let initial = store.info()?;
    assert_eq!(initial.sequence, 4 * count + 209);
    let last_seed = store
        .receipt(&format!("input-{count}-199"))?
        .ok_or("missing the original seed receipt")?;
    assert_eq!(
        (last_seed.sequence, last_seed.head),
        (initial.sequence, initial.head.clone())
    );
    let ready = store.next_ready(10)?;
    assert_eq!(ready.len(), 1);
    assert_eq!(ready[0].key, "queue:active-item");

    let mut samples = Vec::with_capacity(200);
    for i in 0..200 {
        let command = input(count, i);
        let started = Instant::now();
        let (receipt, duration) = store.profile_message_append(&command)?;
        let whole = started.elapsed();
        let duration = duration.ok_or("sampling would reuse an existing receipt")?;
        assert_eq!(receipt.sequence, initial.sequence + i + 1);
        assert_eq!(receipt.command_id, command.command_id);
        assert!(duration.begin + duration.body + duration.commit <= whole);
        samples.push(json!({
            "command_id":receipt.command_id, "sequence":receipt.sequence,
            "whole_ns":whole.as_nanos(), "begin_ns":duration.begin.as_nanos(),
            "body_ns":duration.body.as_nanos(), "commit_ns":duration.commit.as_nanos()
        }));
    }
    let end = store.info()?;
    let last = input(count, 199);
    let original = store
        .receipt(&last.command_id)?
        .ok_or("missing final receipt")?;
    let (duplicate, interval) = store.profile_message_append(&last)?;
    assert!(interval.is_none());
    assert_eq!(duplicate, original);
    assert_eq!(end, store.info()?);
    assert_eq!(end.head, original.head);
    println!(
        "{}",
        json!({
            "returned_items":count, "initial_sequence":initial.sequence, "initial_head":initial.head,
            "final_sequence":end.sequence, "final_head":end.head, "samples":samples,
            "verified_open_ns":verified_open.as_nanos(), "duplicate_returned_original":true
        })
    );
    Ok(())
}
