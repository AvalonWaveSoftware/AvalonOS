use crate::store::CAP;
pub const MAX_REQUEST: usize = CAP + 9;
#[derive(Debug, PartialEq)]
pub enum Request<'a> { Capture(&'a [u8]), Type, Ping }
pub fn parse(data: &[u8]) -> Result<Request<'_>, ()> {
    if data.len() > MAX_REQUEST { return Err(()); }
    if let Some(value) = data.strip_prefix(b"CAPTURE\n") {
        if value.len() <= CAP { Ok(Request::Capture(value)) } else { Err(()) }
    } else if data == b"TYPE\n" { Ok(Request::Type) } else if data == b"PING\n" { Ok(Request::Ping) } else { Err(()) }
}
#[cfg(test)] mod tests { use super::*; #[test] fn rejects_bad_requests() { assert!(parse(b"NOPE\n").is_err()); assert!(parse(&vec![0; MAX_REQUEST+1]).is_err()); } }
