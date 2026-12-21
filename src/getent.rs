//! Asks `getent` who is in a group, for [`crate::trust`]. It is started here, not through
//! [`crate::external_tools`], because that checks the program first with `trust`, which asks this.
//! The caller has checked that only root can change the program.

use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// How long `getent` may take, and how much it may say.
const TIMEOUT: Duration = Duration::from_secs(5);
const OUTPUT: u64 = 16 * 1024 * 1024;

/// `getent group GID`: its exit status and what it printed. `None` when it could not be started, did
/// not finish in time or printed more than is read.
#[allow(clippy::disallowed_methods)] // a program the caller has checked, with an environment of its own
pub fn group(getent: &Path, gid: u32) -> Option<(i32, String)> {
    let mut command = Command::new(getent);
    command
        .args(["group", &gid.to_string()])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .process_group(0);
    let (mut child, run) = crate::offspring::start(&mut command).ok()?;
    let stdout = child.stdout.take()?;
    // read while it runs, so that it does not wait for a full pipe
    let reader = std::thread::spawn(move || {
        let mut said = Vec::new();
        stdout.take(OUTPUT + 1).read_to_end(&mut said).ok().map(|_| said)
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code(),
            Ok(None) if started.elapsed() < TIMEOUT => std::thread::sleep(Duration::from_millis(10)),
            _ => {
                run.stop();
                let _ = child.wait();
                return None;
            }
        }
    };
    drop(run);
    let said = reader.join().ok()??;
    (said.len() as u64 <= OUTPUT).then(|| (status.unwrap_or(-1), String::from_utf8_lossy(&said).into_owned()))
}
