#[cfg(target_os = "linux")]
fn main() {
    use std::{io::{self, Read, Write}, net::Shutdown, os::unix::net::UnixStream};
    use zeroize::Zeroizing;
    use avalonos_autotyper::{daemon, inject, store::CAP};
    let arg = std::env::args().nth(1).unwrap_or_default();
    if arg == "--help" || arg == "-h" { println!("Usage: avalonos-autotyper <daemon|inject|capture|type|status>"); return; }
    if arg == "inject" { if let Err(e) = inject::run() { eprintln!("error: errno {}", e.raw_os_error().unwrap_or(0)); std::process::exit(1); } return; }
    if arg == "daemon" { if let Err(e) = daemon::run() { eprintln!("error: errno {}", e.raw_os_error().unwrap_or(0)); std::process::exit(1); } return; }
    if arg == "capture" {
        // Read fd 0 directly (no std::io::Stdin buffer, which is never zeroized).
        // SAFETY: fd 0 is open for the life of the process; ManuallyDrop keeps it open.
        let mut input = std::mem::ManuallyDrop::new(unsafe { <std::fs::File as std::os::fd::FromRawFd>::from_raw_fd(0) });
        let mut data = Zeroizing::new(Vec::<u8>::with_capacity(CAP + 64));
        if Read::by_ref(&mut *input).take((CAP + 1) as u64).read_to_end(&mut data).is_err() { std::process::exit(1); }
        if let Ok(mut stream) = daemon::connect() { let _ = stream.write_all(b"CAPTURE\n").and_then(|_| stream.write_all(&data)).and_then(|_| stream.shutdown(Shutdown::Write)); }
        return;
    }
    if arg == "type" { if daemon::connect().and_then(|mut s| s.write_all(b"TYPE\n").and_then(|_| s.shutdown(Shutdown::Write))).is_err() { std::process::exit(1); } return; }
    if arg == "status" {
        let running = (|| -> io::Result<bool> { let mut s: UnixStream = daemon::connect()?; s.set_read_timeout(Some(std::time::Duration::from_secs(2)))?; s.write_all(b"PING\n")?; s.shutdown(Shutdown::Write)?; let mut reply = [0; 4]; s.read_exact(&mut reply)?; Ok(&reply == b"PONG") })().unwrap_or(false);
        println!("{}", if running { "running" } else { "stopped" }); if !running { std::process::exit(3); } return;
    }
    eprintln!("Usage: avalonos-autotyper <daemon|inject|capture|type|status>"); std::process::exit(1);
}
#[cfg(not(target_os = "linux"))]
fn main() { eprintln!("avalonos-autotyper requires Linux"); std::process::exit(1); }
