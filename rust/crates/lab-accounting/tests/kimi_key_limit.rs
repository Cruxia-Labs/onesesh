use lab_accounting::{
    kimi_key_limit::{check, Window},
    AccountingError, Money,
};
const RAW: &str = r#"{"data":{"limit":3,"limit_remaining":2.000000001,"limit_reset":"monthly","expires_at":"2026-12-01T00:00:00Z","include_byok_in_limit":true,"is_management_key":false,"is_provisioning_key":false,"label":"example"}}"#;
const S: i64 = 1794960000; // 2026-11-18 00:00 UTC.
fn terms() -> Window {
    Window {
        observed_at_unix_seconds: S,
        starts_at_unix_seconds: S + 10,
        cost_horizon_unix_seconds: S + 7200,
        calls: 2,
        per_call: Money::new(1_000_000_000).unwrap(),
    }
}
#[test]
fn checks_exact_balance_and_capacity() {
    let r = check(RAW.as_bytes(), terms()).unwrap();
    assert_eq!(r.remaining_nano_usd.get(), 2_000_000_001);
    assert_eq!(r.episode_requirement_nano_usd.get(), 2_000_000_000);
    assert_eq!(
        check(
            RAW.replace("2.000000001", "1.999999999").as_bytes(),
            terms()
        ),
        Err(AccountingError::BudgetExceeded)
    );
}
#[test]
fn denies_privileged_bypassed_partial_and_duplicate_observations() {
    for (old, new) in [
        ("true", "false"),
        ("true", "null"),
        ("false", "true"),
        ("2.000000001", "3.1"),
        ("2.000000001", "1e3"),
        ("2.000000001", "2.0000000001"),
        ("2.000000001", "null"),
        ("2.000000001", "2000000000000000000000"),
        ("\"monthly\"", "\"new cadence\""),
        ("\"expires_at\"", "\"other\""),
        ("\"limit\":3", "\"limit\":1,\"limit\":3"),
    ] {
        assert!(
            check(RAW.replace(old, new).as_bytes(), terms()).is_err(),
            "{old}"
        );
    }
}
#[test]
fn rejects_reset_or_expiry_at_charge_horizon() {
    let replace = |s: &str| RAW.replace("monthly", s);
    let end = |ts: i64| Window {
        cost_horizon_unix_seconds: ts,
        ..terms()
    };
    assert!(check(replace("daily").as_bytes(), end(S + 86400)).is_err());
    assert!(check(replace("daily").as_bytes(), end(S + 86399)).is_ok());
    assert!(check(replace("weekly").as_bytes(), end(S + 5 * 86400)).is_err());
    assert!(check(replace("weekly").as_bytes(), end(S + 4 * 86400)).is_ok());
    assert!(check(
        RAW.replace("\"2026-12-01T00:00:00Z\"", "null").as_bytes(),
        end(S + 13 * 86400)
    )
    .is_err());
    assert!(check(
        RAW.replace("\"monthly\"", "null").as_bytes(),
        end(S + 13 * 86400)
    )
    .is_err());
}
#[test]
fn checks_chronology_and_arithmetic() {
    for w in [
        Window {
            calls: 0,
            ..terms()
        },
        Window {
            starts_at_unix_seconds: S - 1,
            ..terms()
        },
        Window {
            cost_horizon_unix_seconds: S + 10,
            ..terms()
        },
        Window {
            per_call: Money::new(i64::MAX / 2).unwrap(),
            calls: 4,
            ..terms()
        },
    ] {
        assert!(check(RAW.as_bytes(), w).is_err());
    }
}
