//! Bounded, metadata-free diagnostics for the existing service startup path.
use std::time::{Duration, Instant};
#[derive(Clone, Copy)]
pub(super) enum Phase {
    ProviderSelection,
    StoreOpen,
    DatabaseCapacity,
    Authentication,
    TinyAdapter,
    ProviderAdapter,
    Verifier,
    WorkspaceCapacity,
    HandoffAdapter,
    StorageInspector,
    ExposureVerifier,
    Listener,
}
impl Phase {
    fn label(self) -> &'static str {
        match self {
            Self::ProviderSelection => "provider_selection",
            Self::StoreOpen => "store_open_replay",
            Self::DatabaseCapacity => "database_capacity",
            Self::Authentication => "authentication",
            Self::TinyAdapter => "tiny_adapter",
            Self::ProviderAdapter => "provider_adapter",
            Self::Verifier => "operational_verifier",
            Self::WorkspaceCapacity => "workspace_capacity",
            Self::HandoffAdapter => "handoff_adapter",
            Self::StorageInspector => "storage_inspector",
            Self::ExposureVerifier => "exposure_verifier",
            Self::Listener => "listener_bind",
        }
    }
}
const MAX_LINES: usize = 24;
struct Records {
    current: Option<(Phase, Duration)>,
    lines: usize,
}
impl Records {
    fn change(&mut self, next: Option<Phase>, elapsed: Duration) -> Vec<String> {
        let mut out = Vec::with_capacity(2);
        if let Some((phase, started)) = self.current.take() {
            if self.lines < MAX_LINES {
                out.push(format!(
                    "labd: startup_phase={} event=complete elapsed_ms={} duration_ms={}",
                    phase.label(),
                    elapsed.as_millis(),
                    elapsed.saturating_sub(started).as_millis()
                ));
                self.lines += 1;
            }
        }
        if let Some(phase) = next {
            if self.lines < MAX_LINES {
                out.push(format!(
                    "labd: startup_phase={} event=begin elapsed_ms={} duration_ms=0",
                    phase.label(),
                    elapsed.as_millis()
                ));
                self.lines += 1;
                self.current = Some((phase, elapsed));
            }
        }
        out
    }
}
pub(super) struct Timing {
    started: Instant,
    records: Records,
}
impl Timing {
    pub(super) fn new() -> Self {
        Self {
            started: Instant::now(),
            records: Records {
                current: None,
                lines: 0,
            },
        }
    }
    pub(super) fn phase(&mut self, phase: Phase) {
        for line in self.records.change(Some(phase), self.started.elapsed()) {
            eprintln!("{line}");
        }
    }
    pub(super) fn finish(&mut self) {
        for line in self.records.change(None, self.started.elapsed()) {
            eprintln!("{line}");
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn startup_timing_reports_fixed_phases_and_monotonic_durations() {
        let mut r = Records {
            current: None,
            lines: 0,
        };
        assert_eq!(
            r.change(Some(Phase::StoreOpen), Duration::from_millis(2)),
            vec!["labd: startup_phase=store_open_replay event=begin elapsed_ms=2 duration_ms=0"]
        );
        assert_eq!(
            r.change(Some(Phase::DatabaseCapacity), Duration::from_millis(17)),
            vec![
                "labd: startup_phase=store_open_replay event=complete elapsed_ms=17 duration_ms=15",
                "labd: startup_phase=database_capacity event=begin elapsed_ms=17 duration_ms=0"
            ]
        );
        assert_eq!(
            r.change(None, Duration::from_millis(20)),
            vec![
                "labd: startup_phase=database_capacity event=complete elapsed_ms=20 duration_ms=3"
            ]
        );
        assert!(r.change(None, Duration::from_millis(21)).is_empty());
    }
    #[test]
    fn startup_timing_has_a_hard_line_bound() {
        let mut r = Records {
            current: None,
            lines: 0,
        };
        let mut out = Vec::new();
        for i in 0..100 {
            out.extend(r.change(Some(Phase::Verifier), Duration::from_millis(i)));
        }
        out.extend(r.change(None, Duration::from_millis(100)));
        assert_eq!(out.len(), MAX_LINES);
        assert!(out.iter().all(|line| line.len() < 128
            && line.starts_with("labd: startup_phase=operational_verifier event=")));
    }
}
