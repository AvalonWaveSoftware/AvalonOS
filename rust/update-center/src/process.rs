use std::{io::Read, process::{Command, Stdio}, thread, time::{Duration, Instant}};
pub struct Output { pub code: i32, pub stdout: String, pub stderr: String }
pub fn run(command: &mut Command, timeout: Duration) -> std::io::Result<Output> {
    let mut child = command.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    let out = thread::spawn(move || { let mut b = Vec::new(); let _ = stdout.read_to_end(&mut b); b });
    let err = thread::spawn(move || { let mut b = Vec::new(); let _ = stderr.read_to_end(&mut b); b });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if let Some(status) = child.try_wait()? { break status; }
        if Instant::now() >= deadline { let _ = child.kill(); let _ = child.wait(); return Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "timed out")); }
        thread::sleep(Duration::from_millis(20));
    };
    Ok(Output { code: status.code().unwrap_or(-1), stdout: String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned(), stderr: String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned() })
}
