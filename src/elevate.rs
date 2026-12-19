//! Restarting a terminal scan with sudo.
//!
//! Only for the command line (`scanner --cli`) in a terminal: the window never runs as root, it
//! asks the administrator helper (`helper/`) for each thing that needs it. Without a terminal
//! there is nobody to ask, and the scan goes on without root and says so.
//!
//! Steps:
//! 1. `sudo -v` asks for the password in the terminal.
//! 2. The root process is started as a child of this process:
//!    `sudo -n -- <program> <same flags> --no-sudo` (`-n` when sudo has the credentials cached, otherwise
//!    `-p "Password for %p: "`, and sudo asks once more). Without exec: sudo ties the cached
//!    credentials to the parent process, so this process must not `exec` it (sudo would ask
//!    again).
//! 3. This process waits and exits with the root process's exit code.

use std::ffi::OsString;
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

pub enum Outcome {
    /// The root process finished; exit with this code.
    Ran(u8),
    /// It could not be started: continue without root and show the message.
    Declined(String),
}

const NO_SUDO: &str = "sudo is not installed – run the program as root (apt install sudo).";
const NOT_AUTH: &str = "No valid sudo password – the scanner runs without root and does not see everything.";
const CANNOT_ASK: &str =
    "Could not ask for the sudo password (no terminal) – running without root. Run it in a terminal, or as root.";

/// Debian's sudo, at a fixed path. It is never looked up in PATH: a program of the user could put
/// a fake sudo there and collect the password.
const SUDO: &str = "/usr/bin/sudo";

fn sudo_path() -> Result<PathBuf, String> {
    let sudo = Path::new(SUDO);
    if !sudo.exists() {
        return Err(NO_SUDO.into());
    }
    match scanner::trust::sudo_problem(sudo) {
        Some(why) => {
            Err(format!("The password was not asked for: {why}. Check your sudo installation – running without root."))
        }
        None => Ok(sudo.to_path_buf()),
    }
}

/// This program's own file, if only root can change it: this is the file that gets root rights.
fn self_exe() -> Result<PathBuf, String> {
    let exe = std::env::current_exe().map_err(|_| CANNOT_ASK.to_string())?;
    match scanner::trust::changeable_by_others(&exe) {
        Some(why) => Err(format!(
            "Root rights were not asked for: {why}, so another program could replace the scanner and run as root. Install the .deb package (it puts the scanner in /usr/bin) – running without root."
        )),
        None => Ok(exe),
    }
}

/// Ask for the password once, in the terminal. Returns true if sudo accepted it.
fn validate(sudo: &Path) -> bool {
    // sudo: judged by `trust::sudo_problem` before any of these runs
    #[allow(clippy::disallowed_methods)]
    let mut v = Command::new(sudo);
    v.args(["-v", "-p", "Password for %p: "]);
    matches!(v.status(), Ok(st) if st.success())
}

/// The command that starts the root process. It uses the cached credentials if sudo accepts
/// them (`sudo -n true` succeeds); otherwise sudo asks once more, in the terminal.
fn root_command(sudo: &Path, exe: &Path, args: &[OsString]) -> Command {
    #[allow(clippy::disallowed_methods)] // sudo, see `validate`
    let cached = Command::new(sudo)
        .args(["-n", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false);
    #[allow(clippy::disallowed_methods)] // sudo, see `validate`
    let mut cmd = Command::new(sudo);
    if cached {
        cmd.arg("-n");
    } else {
        cmd.args(["-p", "Password for %p: "]);
    }
    cmd.arg("--").arg(exe).args(args).arg("--no-sudo");
    cmd
}

/// Ask for the password in the terminal and run the root process (see the module documentation).
pub fn relaunch_with_sudo(args: &[OsString]) -> Outcome {
    if !std::io::stdin().is_terminal() {
        return Outcome::Declined(CANNOT_ASK.into());
    }
    // both are checked before the password is typed
    let sudo = match sudo_path() {
        Ok(p) => p,
        Err(why) => return Outcome::Declined(why),
    };
    let exe = match self_exe() {
        Ok(p) => p,
        Err(why) => return Outcome::Declined(why),
    };
    if !validate(&sudo) {
        return Outcome::Declined(NOT_AUTH.into());
    }
    let mut cmd = root_command(&sudo, &exe, args);
    cmd.stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::Declined(format!("Could not restart with sudo: {e} – running without root.")),
    };

    // pass the root process's error output through
    let tail = Arc::new(Mutex::new(String::new()));
    let reader = child.stderr.take().map(|mut err| {
        let tail = tail.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = err.read(&mut buf) {
                if n == 0 {
                    break;
                }
                let _ = std::io::stderr().write_all(&buf[..n]);
                if let Ok(mut t) = tail.lock() {
                    t.push_str(&String::from_utf8_lossy(&buf[..n]));
                    if t.len() > 4000 {
                        let cut = t.len() - 4000;
                        let cut = (cut..t.len()).find(|i| t.is_char_boundary(*i)).unwrap_or(0);
                        t.replace_range(..cut, "");
                    }
                }
            }
        })
    });

    let status = child.wait();
    if let Some(r) = reader {
        let _ = r.join();
    }
    // the exit code is meaningful (1 = High findings, 2 = Critical): pass it on
    match status.ok().and_then(|s| s.code()) {
        Some(c) => Outcome::Ran(c.clamp(0, 255) as u8),
        None => Outcome::Ran(3),
    }
}
