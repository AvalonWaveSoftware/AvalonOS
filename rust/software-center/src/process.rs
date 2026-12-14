use std::{io::{self, Read}, process::{Command, Stdio}, thread, time::{Duration, Instant}};

const MAX_OUTPUT: u64 = 8 * 1024 * 1024;
pub struct Output { pub code: i32, pub stdout: String, pub stderr: String }

fn read_bounded(reader: impl Read) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader.take(MAX_OUTPUT + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_OUTPUT {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "child output exceeds limit"));
    }
    Ok(bytes)
}

fn spawn_limited(command: &mut Command, timeout: Duration) -> io::Result<(i32, Vec<u8>, Vec<u8>)> {
    let mut child = command.env_clear().env("PATH", "/usr/sbin:/usr/bin")
        .env("LC_ALL", "C.UTF-8").stdin(Stdio::null())
        .stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let stdout = child.stdout.take().ok_or_else(|| io::Error::other("missing child stdout"))?;
    let stderr = child.stderr.take().ok_or_else(|| io::Error::other("missing child stderr"))?;
    let out = thread::spawn(move || read_bounded(stdout));
    let err = thread::spawn(move || read_bounded(stderr));
    let deadline = Instant::now().checked_add(timeout).ok_or_else(|| io::Error::other("invalid timeout"))?;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {},
            Err(e) => { let _ = child.kill(); let _ = child.wait(); return Err(e); }
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        thread::sleep(Duration::from_millis(20));
    };
    let stdout = out.join().map_err(|_| io::Error::other("stdout reader failed"))??;
    let stderr = err.join().map_err(|_| io::Error::other("stderr reader failed"))??;
    Ok((status.code().unwrap_or(-1), stdout, stderr))
}

pub fn run(command: &mut Command, timeout: Duration) -> io::Result<Output> {
    let (code, stdout, stderr) = spawn_limited(command, timeout)?;
    Ok(Output { code, stdout: String::from_utf8_lossy(&stdout).into_owned(), stderr: String::from_utf8_lossy(&stderr).into_owned() })
}

/// Cleared-environment fixed argv. Stdout stays bytes so a non-UTF-8 dump fails closed.
pub(crate) fn run_stdout(program: &str, args: &[&str], timeout: Duration) -> io::Result<Vec<u8>> {
    let mut command = Command::new(program);
    command.args(args);
    let (code, stdout, _) = spawn_limited(&mut command, timeout)?;
    if code != 0 { return Err(io::Error::other("child failed")); }
    Ok(stdout)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn output_is_bounded() {
        assert_eq!(read_bounded(&b"ok"[..]).unwrap(), b"ok");
        assert!(read_bounded(std::io::repeat(b'x').take(MAX_OUTPUT + 1)).is_err());
    }
    #[test]
    fn child_environment_is_restricted() {
        let out = run(&mut Command::new("/usr/bin/env"), Duration::from_secs(5)).unwrap();
        assert_eq!(out.code, 0);
        let lines: Vec<_> = out.stdout.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines.contains(&"PATH=/usr/sbin:/usr/bin"));
        assert!(lines.contains(&"LC_ALL=C.UTF-8"));
    }
    #[test]
    fn stdout_is_raw_and_failure_is_an_error() {
        let out = run_stdout("/usr/bin/printf", &["%s", "ok"], Duration::from_secs(5)).unwrap();
        assert_eq!(out, b"ok");
        assert!(run_stdout("/usr/bin/false", &[], Duration::from_secs(5)).is_err());
    }
}
