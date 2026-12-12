//! Building blocks for the AvalonOS polkit agent. This crate is not yet an agent.

/// Lifecycle of one authentication request. A failed prompt affects only its
/// own request; it must not cause the resident agent to unregister.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestState {
    WaitingForPrompt,
    WaitingForHelper,
    Succeeded,
    Failed,
    Cancelled,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RequestEvent {
    PromptSubmitted,
    PromptFailed,
    HelperSucceeded,
    HelperFailed,
    Cancel,
}

impl RequestState {
    /// Reject unexpected events, including attempts to revive a completed request.
    pub fn transition(self, event: RequestEvent) -> Result<Self, &'static str> {
        use RequestEvent as E;
        use RequestState as S;
        match (self, event) {
            (S::WaitingForPrompt, E::PromptSubmitted) => Ok(S::WaitingForHelper),
            (S::WaitingForPrompt, E::PromptFailed)
            | (S::WaitingForHelper, E::HelperFailed) => Ok(S::Failed),
            (S::WaitingForHelper, E::HelperSucceeded) => Ok(S::Succeeded),
            (S::WaitingForPrompt | S::WaitingForHelper, E::Cancel) => Ok(S::Cancelled),
            _ => Err("invalid authentication transition"),
        }
    }
}

/// Maximum size of a non-secret message exchanged with the prompt.
pub const MAX_FRAME: usize = 16 * 1024;

/// Write a bounded, length-prefixed non-secret message to an already connected stream.
/// Passwords require a separate zeroizing implementation and must not use this API.
pub fn write_frame(mut output: impl std::io::Write, payload: &[u8]) -> std::io::Result<()> {
    if payload.len() > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"));
    }
    let len = u32::try_from(payload.len())
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "frame too large"))?;
    output.write_all(&len.to_be_bytes())?;
    output.write_all(payload)
}

/// Read one bounded non-secret message. Truncation and oversized frames fail closed.
pub fn read_frame(mut input: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut header = [0; 4];
    input.read_exact(&mut header)?;
    let len = usize::try_from(u32::from_be_bytes(header))
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid length"))?;
    if len > MAX_FRAME {
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "frame too large"));
    }
    let mut payload = vec![0; len];
    input.read_exact(&mut payload)?;
    Ok(payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;

    #[test]
    fn request_terminal_states_cannot_be_revived() {
        for state in [RequestState::Succeeded, RequestState::Failed, RequestState::Cancelled] {
            for event in [RequestEvent::PromptSubmitted, RequestEvent::PromptFailed,
                RequestEvent::HelperSucceeded, RequestEvent::HelperFailed, RequestEvent::Cancel] {
                assert!(state.transition(event).is_err());
            }
        }
    }

    #[test]
    fn failed_prompt_does_not_prevent_a_new_request() {
        assert_eq!(RequestState::WaitingForPrompt.transition(RequestEvent::PromptFailed), Ok(RequestState::Failed));
        assert_eq!(RequestState::WaitingForPrompt.transition(RequestEvent::PromptSubmitted), Ok(RequestState::WaitingForHelper));
        assert_eq!(RequestState::WaitingForHelper.transition(RequestEvent::HelperSucceeded), Ok(RequestState::Succeeded));
        assert!(RequestState::WaitingForPrompt.transition(RequestEvent::HelperSucceeded).is_err());
    }

    #[test]
    fn frame_handoff_over_socket_pair() -> std::io::Result<()> {
        let (mut sender, receiver) = UnixStream::pair()?;
        write_frame(&mut sender, b"fake message")?;
        assert_eq!(read_frame(receiver)?, b"fake message");
        Ok(())
    }

    #[test]
    fn frames_reject_oversize_and_truncation() {
        assert!(write_frame(Vec::new(), &vec![0; MAX_FRAME + 1]).is_err());
        assert!(read_frame(&u32::MAX.to_be_bytes()[..]).is_err());
        assert!(read_frame(&[0, 0, 0, 2, 1][..]).is_err());
    }
}

/// Messages emitted by polkit-agent-helper-1, after GLib string unescaping.
#[derive(Debug, PartialEq, Eq)]
pub enum HelperMessage {
    PromptSecret(String),
    PromptEcho(String),
    Info(String),
    Error(String),
    Success,
    Failure,
}

/// Read a single bounded helper protocol line. EOF before the newline is an error.
pub fn read_helper_line(mut input: impl std::io::Read) -> std::io::Result<Vec<u8>> {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        input.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            return Ok(line);
        }
        if line.len() >= MAX_FRAME {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "helper line too long"));
        }
        line.push(byte[0]);
    }
}

/// Parse a helper line. GLib's g_strescape uses C-style escapes, including
/// three-digit octal escapes for non-ASCII bytes. Reject malformed escapes,
/// control characters and invalid UTF-8 rather than displaying terminal codes.
pub fn parse_helper_line(line: &[u8]) -> Result<HelperMessage, &'static str> {
    if line.len() > MAX_FRAME { return Err("helper line too long"); }
    let mut decoded = Vec::with_capacity(line.len());
    let mut i = 0;
    while i < line.len() {
        let b = line[i];
        i += 1;
        if b != b'\\' {
            decoded.push(b);
            continue;
        }
        let escaped = *line.get(i).ok_or("truncated escape")?;
        i += 1;
        match escaped {
            b'\\' | b'\"' => decoded.push(escaped),
            b'a' => decoded.push(7), b'b' => decoded.push(8),
            b'f' => decoded.push(12), b'n' => decoded.push(b'\n'),
            b'r' => decoded.push(b'\r'), b't' => decoded.push(b'\t'),
            b'v' => decoded.push(11),
            b'0'..=b'7' => {
                let mut value = u16::from(escaped - b'0');
                for _ in 0..2 {
                    let digit = *line.get(i).ok_or("truncated octal escape")?;
                    if !(b'0'..=b'7').contains(&digit) { return Err("invalid octal escape"); }
                    value = value * 8 + u16::from(digit - b'0');
                    i += 1;
                }
                decoded.push(u8::try_from(value).map_err(|_| "invalid octal escape")?);
            }
            _ => return Err("invalid escape"),
        }
    }
    let text = std::str::from_utf8(&decoded).map_err(|_| "invalid UTF-8")?;
    if text.chars().any(char::is_control) { return Err("control character in helper message"); }
    if text == "SUCCESS" { return Ok(HelperMessage::Success); }
    if text == "FAILURE" { return Ok(HelperMessage::Failure); }
    for (prefix, kind) in [
        ("PAM_PROMPT_ECHO_OFF ", 0), ("PAM_PROMPT_ECHO_ON ", 1),
        ("PAM_TEXT_INFO ", 2), ("PAM_ERROR_MSG ", 3),
    ] {
        if let Some(message) = text.strip_prefix(prefix) {
            let message = message.to_owned();
            return Ok(match kind {
                0 => HelperMessage::PromptSecret(message),
                1 => HelperMessage::PromptEcho(message),
                2 => HelperMessage::Info(message),
                _ => HelperMessage::Error(message),
            });
        }
    }
    Err("unknown helper message")
}

#[cfg(test)]
mod helper_tests {
    use super::*;
    #[test]
    fn parses_helper_messages_and_escapes() {
        assert_eq!(parse_helper_line(b"SUCCESS"), Ok(HelperMessage::Success));
        assert_eq!(parse_helper_line(b"FAILURE"), Ok(HelperMessage::Failure));
        assert_eq!(parse_helper_line(b"PAM_PROMPT_ECHO_OFF Password: "), Ok(HelperMessage::PromptSecret("Password: ".into())));
        assert_eq!(parse_helper_line(b"PAM_TEXT_INFO caf\\303\\251"), Ok(HelperMessage::Info("café".into())));
        assert_eq!(parse_helper_line(b"PAM_PROMPT_ECHO_ON User: "), Ok(HelperMessage::PromptEcho("User: ".into())));
        assert_eq!(parse_helper_line(b"PAM_ERROR_MSG Error"), Ok(HelperMessage::Error("Error".into())));
    }
    #[test]
    fn rejects_untrusted_helper_output() {
        for input in [&b"SUCCESS extra"[..], &b"PAM_TEXT_INFO \\033[2J"[..], &b"PAM_TEXT_INFO \\x"[..], &b"PAM_TEXT_INFO \\77"[..], &b"PAM_TEXT_INFO \xff"[..]] {
            assert!(parse_helper_line(input).is_err());
        }
        assert!(read_helper_line(&b"unterminated"[..]).is_err());
        assert!(read_helper_line(&vec![b'a'; MAX_FRAME + 1][..]).is_err());
        assert_eq!(read_helper_line(&b"SUCCESS\nmore"[..]).ok(), Some(b"SUCCESS".to_vec()));
    }
}
