//! The helper's side: reading one request on standard input and writing one reply, with a clock
//! of its own.

use super::*;

/// `scanner --scan-helper=read|change`: only as root (through pkexec), with the request on a pipe,
/// never typed in a terminal. Returns the exit code.
///
/// `described` is the text that the password dialog showed (`describe`); for a change it must be exactly
/// the description of the request on standard input, or nothing is done.
pub fn serve_stdio(mode: Mode, described: Option<&str>) -> u8 {
    let mut out = std::io::stdout();
    let reply = if !rustix::process::getuid().is_root() {
        Reply::refused("the helper runs only as root, through pkexec")
    } else if std::io::stdin().is_terminal() {
        Reply::refused("the helper reads its request from the window, not from a terminal")
    } else {
        // inside the sandbox of the nightly service if there is one to be had; the request is read there
        match enter_sandbox_described(mode, caller(), described) {
            Sandbox::Ran(code) => return code,
            Sandbox::Inside => {}
            Sandbox::Unavailable(why) => {
                journal(&format!("mode={} runs without its sandbox: {}", mode.word(), crate::display::line(&why)));
                if let Some(refused) = without_sandbox_reply(mode, &why) {
                    let text = serde_json::to_string(&refused).unwrap_or_default();
                    let _ = writeln!(out, "{text}");
                    let _ = out.flush();
                    return 1;
                }
                let _ = WITHOUT_SANDBOX.set(why);
            }
        }
        // the clock starts before the request is read: a window that never sends it, or never
        // closes the pipe, must not leave a root process waiting for ever
        watchdog(&ANSWERED);
        SERVING.store(true, std::sync::atomic::Ordering::SeqCst);
        let mut bytes = Vec::new();
        match std::io::stdin().take(MOST_REQUEST as u64 + 1).read_to_end(&mut bytes) {
            Ok(_) => match parse_request(&bytes) {
                Ok(request) if !is_what_was_shown(mode, described, &request) => {
                    journal(&format!(
                        "request={} mode=change caller_uid={} refused: it is not what the password dialog showed",
                        request.name(),
                        caller().map(|u| u.to_string()).unwrap_or_else(|| "unknown".into())
                    ));
                    Reply::refused("the request is not the one that the password dialog showed, so nothing was changed: ask again from the window")
                }
                Ok(request) => {
                    let mut reply = handle(&request, mode, caller(), &Places::system());
                    if let (Some(why), Some(report)) = (WITHOUT_SANDBOX.get(), reply.report.as_mut()) {
                        report.notes.push(format!("The administrator helper ran WITHOUT the sandbox of the nightly scan ({why}): this scan could write to the system. Install or start what is missing (systemd, systemd-run) to have it back."));
                    }
                    reply
                }
                Err(why) => {
                    journal(&format!(
                        "request=unreadable mode={} caller_uid={} refused: {}",
                        mode.word(),
                        caller().map(|u| u.to_string()).unwrap_or_else(|| "unknown".into()),
                        crate::display::line(&why)
                    ));
                    Reply::refused(why)
                }
            },
            Err(e) => Reply::refused(format!("the request could not be read: {e}")),
        }
    };
    // one of the two says the reply, never both: if the watchdog was first, it writes its own and
    // ends the process, and this thread waits for that
    if !claim_the_reply(&ANSWERED) {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let ok = reply.ok;
    let text = serde_json::to_string(&reply)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"the reply could not be written"}"#.into());
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
    if ok {
        0
    } else {
        1
    }
}

/// Claim the right to write the reply (`true` for the first caller only): the watchdog and the main
/// thread both may, at the time limit, and a reply written by both, or cut by `exit`, is no reply.
pub fn claim_the_reply(flag: &std::sync::atomic::AtomicBool) -> bool {
    !flag.swap(true, std::sync::atomic::Ordering::SeqCst)
}

/// The helper's own clock: when [`HELPER_LIMIT`] has passed, it stops its tools, says so and
/// ends; the same when the process that started it has gone (the window was closed or crashed),
/// since nobody is left to answer.
pub(super) fn watchdog(answered: &'static std::sync::atomic::AtomicBool) {
    use std::sync::atomic::Ordering;
    let parent = rustix::process::getppid();
    let started = Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        if answered.load(Ordering::SeqCst) {
            return;
        }
        let orphaned = rustix::process::getppid() != parent;
        if !orphaned && started.elapsed() < HELPER_LIMIT {
            continue;
        }
        // the reply is the watchdog's only if the main thread has not begun on its own
        if !claim_the_reply(answered) {
            return;
        }
        crate::offspring::stop_all();
        journal(&format!(
            "stopped: {}",
            if orphaned { "the window that asked has gone" } else { "its time of 40 minutes was up" }
        ));
        if !orphaned {
            let _ = writeln!(
                std::io::stdout(),
                r#"{{"ok":false,"error":"the helper stopped its tools and itself after 40 minutes"}}"#
            );
            let _ = std::io::stdout().flush();
        }
        std::process::exit(1);
    });
}
