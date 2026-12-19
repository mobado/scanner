//! The window's side: starting the helper through pkexec and exchanging one request for one reply.

use super::*;

/// The programs the helper depends on: pkexec, both wrappers, and the scanner itself, which is what
/// the wrappers run as root (`exec /usr/bin/scanner ...`).
pub fn helper_programs() -> [&'static str; 4] {
    [PKEXEC, Mode::Read.wrapper(), Mode::Change.wrapper(), "/usr/bin/scanner"]
}

/// Is the helper installed: pkexec, both wrappers and the scanner, all files that only root can change?
pub fn available() -> bool {
    helper_programs()
        .iter()
        .all(|p| Path::new(p).is_file() && crate::trust::changeable_by_others(Path::new(p)).is_none())
}

/// Send a request to the helper of its mode through pkexec; the desktop's polkit agent asks for the
/// password. Blocks until the helper replies (at most [`TIME_LIMIT`]).
pub fn call(request: &Request) -> Result<Reply, String> {
    check(request)?;
    if !available() {
        return Err("pkexec or the scanner's helper is not installed (apt install pkexec polkitd)".into());
    }
    if let Some(why) = crate::trust::changeable_by_others(Path::new(PKEXEC)) {
        return Err(format!("pkexec is not run: {why}"));
    }
    // pkexec: checked just above (`changeable_by_others`), and it must be run by its own path
    #[allow(clippy::disallowed_methods)]
    let mut command = Command::new(PKEXEC);
    command.arg(request.mode().wrapper());
    // what the dialog shows of a change: the wrapper hands this text on, and the helper checks the request
    // against it
    if request.mode() == Mode::Change {
        command.arg(describe(request));
    }
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    exchange(command, body, TIME_LIMIT)
}

/// Run `command`, give it `body` on its standard input and read its reply, for at most `limit`.
/// The request is written by a thread of its own while the reply and the error output are read,
/// so a helper that does not read its input (it has stopped, or it answers without waiting for
/// the request) cannot hold the window in a write that never ends: the time limit holds either way.
pub fn exchange(mut command: Command, body: Vec<u8>, limit: Duration) -> Result<Reply, String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pkexec could not be started: {e}"))?;
    // the thread ends when the whole request is written or the helper's end of the pipe is closed;
    // it is not waited for after the time is up
    let sender = child.stdin.take().map(|mut input| {
        std::thread::spawn(move || input.write_all(&body).and_then(|()| input.flush()).map_err(|e| e.to_string()))
    });
    let mut stdout = child.stdout.take().ok_or("no reply")?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout).take(MOST_REPLY as u64 + 1).read_to_end(&mut bytes);
        bytes
    });
    let mut stderr = child.stderr.take().ok_or("no reply")?;
    let errors = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_string(&mut text);
        text
    });
    let started = Instant::now();
    let status = wait_until(&mut child, started, limit)?;
    let bytes = reader.join().unwrap_or_default();
    let said = errors.join().unwrap_or_default();
    // the helper has ended, so the pipe is closed and the sender is done; one that is not (something
    // else holds the pipe open) is left to end by itself
    let sent = match sender {
        Some(t) if t.is_finished() => t.join().unwrap_or_else(|_| Err("the sending stopped".into())),
        _ => Ok(()),
    };
    match status.code() {
        // pkexec's own exit codes: not allowed, or the dialog was closed
        Some(126) => {
            return Err(
                "not allowed: the administrator password was not given, or this account is not an administrator".into(),
            )
        }
        Some(127) => {
            return Err(format!("no administrator password could be asked for (no polkit agent?){}", last_line(&said)))
        }
        _ => {}
    }
    if bytes.len() > MOST_REPLY {
        return Err("the helper's reply is too large".into());
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| match &sent {
        Err(e) => format!("the request could not be sent: {e}{}", last_line(&said)),
        Ok(()) => format!("the helper gave no reply{}", last_line(&said)),
    })?;
    match (reply.ok, &reply.error) {
        (true, _) => Ok(reply),
        (false, Some(why)) => Err(why.clone()),
        (false, None) => Err("the helper refused".into()),
    }
}

/// Wait for the helper to end, at most until `limit` has passed since `started`. The helper is
/// root's: a user's process may not signal it (`kill` fails with EPERM), so it is not waited for
/// either after the time is up, or the window would hang until the helper is done. The helper
/// stops itself at [`HELPER_LIMIT`], before this.
pub(super) fn wait_until(
    child: &mut std::process::Child,
    started: Instant,
    limit: Duration,
) -> Result<std::process::ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() > limit => {
                // best effort; the answer, if one still comes, is not read
                let _ = child.kill();
                return Err("the helper did not answer in time".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
}
