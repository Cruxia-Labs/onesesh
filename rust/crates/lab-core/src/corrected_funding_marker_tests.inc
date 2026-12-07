#[cfg(test)]
mod corrected_funding_marker_tests {
    use super::{corrected_markers, LabError, StateReader, ACT};
    use crate::{olmo_path_window, Entity};

    struct Markers<'a> {
        window_opening: Option<&'a str>,
        current_control_opening: Option<&'a str>,
    }

    impl StateReader for Markers<'_> {
        fn entity_source_head(&self, key: &str, command: &str) -> Result<Option<String>, LabError> {
            assert_eq!(command, olmo_path_window::OPEN);
            let head = if key == "lab:control" {
                self.current_control_opening
            } else {
                assert_eq!(key, crate::key(olmo_path_window::KIND, ACT));
                self.window_opening
            };
            Ok(head.map(str::to_owned))
        }

        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            panic!("Marker lookup unexpectedly read entity {key}")
        }
    }

    #[test]
    fn registration_persists_when_control_no_longer_names_its_opening() {
        let head = "a".repeat(64);
        for control in [Some(head.as_str()), None] {
            let registered = Markers { window_opening: Some(&head), current_control_opening: control };
            assert_eq!(corrected_markers(&registered).unwrap().as_deref(), Some(head.as_str()));
        }
        let unmarked = Markers { window_opening: None, current_control_opening: None };
        assert_eq!(corrected_markers(&unmarked).unwrap(), None);
    }

    #[test]
    fn corrected_control_opening_requires_a_matching_registered_window() {
        let first = "a".repeat(64);
        let other = "b".repeat(64);
        for registered in [None, Some(first.as_str())] {
            let corrupt = Markers { window_opening: registered, current_control_opening: Some(&other) };
            assert!(corrected_markers(&corrupt).is_err());
        }
    }
}
