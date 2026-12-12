//! Source operations available to the privileged wrapper.
use crate::{core::Runner, flatpak_remote};

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoveRequest { name: String }

pub fn remove_remote<R: Runner>(runner: &R, request: RemoveRequest) -> Result<(), &'static str> {
    flatpak_remote::remove_remote(runner, &request.name).map_err(|_| "remote-remove-failed")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::process::Output;
    use std::time::Duration;
    struct Fake(Cell<usize>);
    impl Runner for Fake {
        fn run(&self, _: &'static str, _: &[String], _: Option<&[u8]>, _: Duration) -> Result<Output, crate::core::CoreError> {
            self.0.set(self.0.get() + 1);
            Err(crate::core::CoreError::Invalid("unexpected command"))
        }
    }
    #[test]
    fn remove_rejects_protected_and_invalid_names_before_running_commands() {
        let runner = Fake(Cell::new(0));
        for name in ["flathub", "../bad", ""] {
            assert!(remove_remote(&runner, RemoveRequest { name: name.into() }).is_err());
        }
        assert_eq!(runner.0.get(), 0);
        assert!(serde_json::from_str::<RemoveRequest>(r#"{"name":"test","extra":true}"#).is_err());
    }
}
