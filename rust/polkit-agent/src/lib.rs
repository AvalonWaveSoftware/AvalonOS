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
