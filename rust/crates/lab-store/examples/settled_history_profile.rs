//! Disposable store profile with genuinely returned queue items.
use std::{collections::BTreeMap, env, error::Error, hint::black_box, path::Path, time::Instant};

use lab_core::Envelope;
use lab_store::{scientific::ScientificAdmission, Receipt, Store};
use serde_json::{json, Value};

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}

fn existing(command: Envelope, key: String, version: u64) -> Envelope {
    Envelope {
        preconditions: BTreeMap::from([(key, version)]),
        ..command
    }
}

fn enqueue(store: &mut Store, id: &str, investigation: &str) -> Receipt {
    store.execute(&command(
        &format!("enqueue-{id}"),
        "queue.enqueue",
        json!({"item_id":id,"investigation_id":investigation,"operation":"fixture","arguments":{},"after":[]}),
    )).unwrap()
}

fn settle(store: &mut Store, index: usize) {
    let id = format!("history-{index}");
    enqueue(store, &id, "past");
    for (index, phase) in ["prepare", "consume", "return"].into_iter().enumerate() {
        let mut payload = json!({"item_id":id});
        if phase == "return" {
            payload["status"] = json!("returned");
            payload["result"] = json!({"generated": true});
        }
        store
            .execute(&existing(
                command(&format!("{phase}-{id}"), &format!("queue.{phase}"), payload),
                format!("queue:{id}"),
                index as u64 + 1,
            ))
            .unwrap();
    }
}

fn setup(store: &mut Store, id: &str) {
    store
        .execute(&command(
            &format!("session-{id}"),
            "session.create",
            json!({"session_id":id}),
        ))
        .unwrap();
    store.execute(&command(
        &format!("investigation-{id}"),
        "investigation.create",
        json!({"investigation_id":id,"session_id":id,"question":"Generated measurement workload"}),
    )).unwrap();
    for (kind, payload, version) in [
        (
            "plan.accept",
            json!({"investigation_id":id,"plan_sha256":"a".repeat(64)}),
            1,
        ),
        (
            "investigation.mode",
            json!({"investigation_id":id,"mode":"execution"}),
            2,
        ),
    ] {
        store
            .execute(&existing(
                command(&format!("configure-{id}-{version}"), kind, payload),
                format!("investigation:{id}"),
                version,
            ))
            .unwrap();
    }
}

fn measure<T>(clock: &mut Vec<u128>, operation: impl FnOnce() -> T) -> T {
    let start = Instant::now();
    let result = operation();
    clock.push(start.elapsed().as_nanos());
    black_box(result)
}

fn times(samples: &mut [u128]) -> Value {
    samples.sort_unstable();
    let ranked = |percent: usize| samples[(samples.len() * percent).div_ceil(100) - 1];
    json!({"samples":samples.len(),"p50_ns":ranked(50),"p95_ns":ranked(95)})
}

fn main() -> Result<(), Box<dyn Error>> {
    let args: Vec<_> = env::args().skip(1).collect();
    let generation = "generated-settled-history-profile";
    if let [mode, path] = args.as_slice() {
        if mode == "--seed-evidence" {
            let mut store = Store::create(Path::new(path), generation)?;
            setup(&mut store, "active");
            enqueue(&mut store, "active-item", "active");
            let bytes = b"Generated experiment report for the artifact restore drill.\n";
            let stored = store.artifacts().put(bytes)?;
            let grant = existing(
                command(
                    "evidence-restore-grant",
                    "science.grant",
                    json!({
                        "grant_id":"restored-evidence","investigation_id":"active",
                        "artifact_sha256":stored.sha256,"active":true
                    }),
                ),
                "scientific_grant:restored-evidence".into(),
                0,
            );
            let ScientificAdmission::Pending(admission) = store.scientific_admission(&grant)?
            else {
                return Err("Evidence grant already exists in the new store".into());
            };
            let receipt = store.execute_scientific(admission.verify()?)?;
            println!(
                "{}",
                json!({"sha256":stored.sha256,"bytes":bytes.len(),"receipt":receipt})
            );
            return Ok(());
        }
    }
    if args.first().is_some_and(|mode| mode == "--verify-copy") {
        let [_, path, final_id] = args.as_slice() else {
            return Err(
                "usage: settled_history_profile --verify-copy DATABASE FINAL_RECEIPT".into(),
            );
        };
        let start = Instant::now();
        let store = Store::open(Path::new(path), generation)?;
        let verified_reopen_seconds = start.elapsed().as_secs_f64();
        let ready = store.next_ready(10)?;
        assert_eq!(ready.len(), 1);
        assert_eq!(ready[0].key, "queue:active-item");
        let active_receipt = store
            .receipt("enqueue-active-item")?
            .ok_or("Missing active receipt")?;
        let recent_receipt = store
            .receipt(final_id)?
            .ok_or("Missing final input receipt")?;
        let info = store.info()?;
        assert_eq!(recent_receipt.sequence, info.sequence);
        assert_eq!(recent_receipt.head, info.head);
        println!(
            "{}",
            json!({ "info":info,"active_receipt":active_receipt,"recent_receipt":recent_receipt,
            "ready_item":ready[0].key,"verified_reopen_seconds":verified_reopen_seconds })
        );
        return Ok(());
    }
    let [path, counts] = args.as_slice() else {
        return Err("usage: settled_history_profile NEW_DATABASE 1000,10000,100000".into());
    };
    let counts = counts
        .split(',')
        .map(str::parse::<usize>)
        .collect::<Result<Vec<_>, _>>()?;
    if counts.first().is_none_or(|&count| count == 0)
        || !counts.is_sorted_by(|a, b| a < b)
        || counts.last().is_some_and(|&count| count > 100_000)
    {
        return Err("expected increasing positive history sizes up to 100000".into());
    }
    let path = Path::new(path);
    let mut store = Store::create(path, generation)?;
    setup(&mut store, "past");
    setup(&mut store, "active");
    let active_receipt = enqueue(&mut store, "active-item", "active");
    let mut previous = 0;
    for count in counts {
        let seed_start = Instant::now();
        for index in previous..count {
            settle(&mut store, index);
        }
        let seed_seconds = seed_start.elapsed().as_secs_f64();
        previous = count;

        // Warm exact lookups and the ready index before timing.
        assert_eq!(store.next_ready(10)?.len(), 1);
        assert_eq!(
            store.receipt(&active_receipt.command_id)?,
            Some(active_receipt.clone())
        );
        let (mut ready, mut receipt, mut input) = (Vec::new(), Vec::new(), Vec::new());
        for sample in 0..200 {
            let command_id = format!("input-{count}-{sample}");
            let cmd = command(
                &command_id,
                "message.append",
                json!({"session_id":"active","message_id":command_id,"content":"Generated input"}),
            );
            let items = measure(&mut ready, || store.next_ready(10))?;
            assert_eq!(items.len(), 1);
            assert_eq!(items[0].key, "queue:active-item");
            let found = measure(&mut receipt, || store.receipt(&active_receipt.command_id))?;
            assert_eq!(found.as_ref(), Some(&active_receipt));
            let commit = measure(&mut input, || store.execute(&cmd))?;
            assert_eq!(commit.command_id, command_id);
        }
        let final_sequence = store.info()?.sequence;
        drop(store);
        let reopen_start = Instant::now();
        store = Store::open(path, generation)?;
        let verified_reopen_seconds = reopen_start.elapsed().as_secs_f64();
        assert_eq!(store.info()?.sequence, final_sequence);
        assert_eq!(store.next_ready(10)?.len(), 1);
        println!(
            "{}",
            json!({
                "returned_queue_items":count,
                "active_queue_items":1,
                "final_sequence":final_sequence,
                "seed_increment_seconds":seed_seconds,
                "verified_reopen_seconds":verified_reopen_seconds,
                "ready":times(&mut ready),
                "receipt":times(&mut receipt),
                "message_append":times(&mut input)
            })
        );
    }
    Ok(())
}
