//! Components for a future registrar. This module is not yet wired to a binary.
use std::collections::HashMap;
use std::io::{Read, Write};
use std::process::{Command, Stdio};

use polkit_agent::{HelperMessage, MAX_FRAME, RequestEvent, RequestState, parse_helper_line, read_helper_line};
use zeroize::Zeroizing;
use zbus::zvariant::OwnedValue;

pub type Identity = (String, HashMap<String, OwnedValue>);

pub fn valid_session_id(value: &str) -> bool {
    !value.is_empty() && value.len() <= 255 && value.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Resolve only correctly typed unix-user UIDs; never accept a supplied user name.
pub fn identity_names(identities: &[Identity]) -> Vec<String> {
    let mut names = Vec::new();
    for (kind, fields) in identities.iter().take(256) {
        if kind != "unix-user" { continue; }
        let Some(uid) = fields.get("uid").and_then(|v| u32::try_from(v).ok()) else { continue; };
        if let Ok(Some(user)) = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)) {
            if valid_user(&user.name) && !names.contains(&user.name) { names.push(user.name); }
        }
    }
    names
}

fn valid_user(user: &str) -> bool {
    !user.is_empty() && user.len() <= 256 && !user.starts_with('-')
        && !user.chars().any(|c| c.is_control() || c == ':' || c == '/')
}

fn valid_line(value: &str) -> bool {
    value.len() <= MAX_FRAME && !value.contains(['\n', '\r', '\0'])
}

/// Helper protocol is deliberately separate so a fake runner can exercise the flow.
pub trait HelperRunner {
    fn authenticate(&mut self, user: &str, cookie: &str, password: &str) -> Result<(), ()>;
}

pub fn request<R: HelperRunner>(runner: &mut R, names: &[String], user: &str,
    cookie: &str, password: Zeroizing<String>) -> Result<(), ()> {
    let mut state = RequestState::WaitingForPrompt;
    if !names.iter().any(|name| name == user) || !valid_user(user)
        || !valid_line(cookie) || !valid_line(&password) {
        state.transition(RequestEvent::PromptFailed).map_err(|_| ())?;
        return Err(());
    }
    state = state.transition(RequestEvent::PromptSubmitted).map_err(|_| ())?;
    let result = runner.authenticate(user, cookie, &password);
    let event = if result.is_ok() { RequestEvent::HelperSucceeded } else { RequestEvent::HelperFailed };
    state.transition(event).map_err(|_| ())?;
    result
}

pub struct SystemHelper;

impl HelperRunner for SystemHelper {
    fn authenticate(&mut self, user: &str, cookie: &str, password: &str) -> Result<(), ()> {
        if !valid_user(user) || !valid_line(cookie) || !valid_line(password) { return Err(()); }
        let mut child = Command::new("/usr/lib/polkit-1/polkit-agent-helper-1")
            .arg(user).env_clear().env("PATH", "/usr/sbin:/usr/bin").env("LC_ALL", "C.UTF-8")
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null())
            .spawn().map_err(|_| ())?;
        let result = (|| {
            let mut input = child.stdin.take().ok_or(())?;
            let mut output = child.stdout.take().ok_or(())?;
            helper_exchange(&mut input, &mut output, cookie, password)
        })();
        if result.is_err() { let _ = child.kill(); }
        let status = child.wait().map_err(|_| ())?;
        if result.is_ok() && status.success() { Ok(()) } else { Err(()) }
    }
}

fn helper_exchange(input: &mut impl Write, output: &mut impl Read, cookie: &str, password: &str) -> Result<(), ()> {
    input.write_all(cookie.as_bytes()).and_then(|()| input.write_all(b"\n"))
        .and_then(|()| input.flush()).map_err(|_| ())?;
    let mut prompted = false;
    // Bound the number of helper messages as well as the size of each line.
    for _ in 0..256 {
        let line = read_helper_line(&mut *output).map_err(|_| ())?;
        match parse_helper_line(&line).map_err(|_| ())? {
            HelperMessage::PromptSecret(_) if !prompted => {
                input.write_all(password.as_bytes()).and_then(|()| input.write_all(b"\n"))
                    .and_then(|()| input.flush()).map_err(|_| ())?;
                prompted = true;
            }
            HelperMessage::Info(_) | HelperMessage::Error(_) => {},
            HelperMessage::Success if prompted => return Ok(()),
            _ => return Err(()),
        }
    }
    Err(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Fake { called: bool, succeeds: bool }
    impl HelperRunner for Fake {
        fn authenticate(&mut self, _: &str, _: &str, _: &str) -> Result<(), ()> {
            self.called = true;
            if self.succeeds { Ok(()) } else { Err(()) }
        }
    }
    #[test]
    fn session_validation() {
        for s in ["", "a-b", "../1", "é", "1\n"] { assert!(!valid_session_id(s)); }
        for s in ["1", "c42", "AbC123"] { assert!(valid_session_id(s)); }
    }
    #[test]
    fn filters_identity_kind_and_uid_type() {
        let uid = nix::unistd::Uid::current().as_raw();
        let mut fields = HashMap::new();
        fields.insert("uid".to_owned(), OwnedValue::from(uid));
        let user = nix::unistd::User::from_uid(nix::unistd::Uid::from_raw(uid)).ok().flatten();
        let identities = vec![("unix-user".to_owned(), fields), ("unix-group".to_owned(), HashMap::new()),
            ("unix-user".to_owned(), HashMap::new())];
        let expected: Vec<String> = user.into_iter().map(|u| u.name).filter(|n| valid_user(n)).collect();
        assert_eq!(identity_names(&identities), expected);
    }
    #[test]
    fn flow_rejects_unknown_user_and_handles_helper_outcomes() {
        let names = vec!["alice".to_string()];
        let mut fake = Fake { called: false, succeeds: true };
        assert!(request(&mut fake, &names, "mallory", "cookie", Zeroizing::new("secret".into())).is_err());
        assert!(!fake.called);
        assert!(request(&mut fake, &names, "alice", "cookie", Zeroizing::new("secret".into())).is_ok());
        fake.succeeds = false;
        assert!(request(&mut fake, &names, "alice", "cookie", Zeroizing::new("secret".into())).is_err());
    }
    #[test]
    fn helper_requires_one_secret_prompt_and_success() {
        let mut input = Vec::new();
        assert!(helper_exchange(&mut input, &mut &b"PAM_PROMPT_ECHO_OFF Password: \nSUCCESS\n"[..], "c", "p").is_ok());
        assert_eq!(input, b"c\np\n");
        assert!(helper_exchange(&mut Vec::new(), &mut &b"SUCCESS\n"[..], "c", "p").is_err());
        assert!(helper_exchange(&mut Vec::new(), &mut &b"PAM_PROMPT_ECHO_ON User: \n"[..], "c", "p").is_err());
    }
}
