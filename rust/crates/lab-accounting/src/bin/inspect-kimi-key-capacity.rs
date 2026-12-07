//! Offline accounting inspection. Private response JSON arrives on stdin.
use lab_accounting::{
    kimi_key_limit::{check, Window},
    Money,
};
use std::io::{self, Read};

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let [observed, start, horizon, calls, per] = args.as_slice() else {
        return Err("usage: inspect-kimi-key-capacity OBSERVED_UNIX START_UNIX COST_HORIZON_UNIX CALLS PER_CALL_NANO_USD < retained-key.json".into());
    };
    let mut original = Vec::new();
    io::stdin().take(65_537).read_to_end(&mut original)?;
    let capacity = check(
        &original,
        Window {
            observed_at_unix_seconds: observed.parse()?,
            starts_at_unix_seconds: start.parse()?,
            cost_horizon_unix_seconds: horizon.parse()?,
            calls: calls.parse()?,
            per_call: Money::new(per.parse()?)?,
        },
    )?;
    println!(
        "{}",
        serde_json::json!({"profile":"openrouter_key_capacity_inspection_v1","capacity":capacity,"spending_authorized":false})
    );
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("{e}");
        std::process::exit(2)
    }
}
