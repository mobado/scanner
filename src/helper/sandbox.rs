//! The helper's sandbox: the properties of the nightly service, the command that starts the helper
//! in it, and what follows it while it runs.

use super::*;

/// What the helper does when its sandbox cannot be made. The change helper refuses: it writes the
/// whitelist, which decides what the scanner and the nightly scan report, and it does not do that
/// unprotected; the person is told what to fix, and can edit the whitelist as root in a terminal.
/// The scan helper goes on without (a scan is worth having, and changes nothing), and says so in the
/// notes of its report, in the journal and in the window.
pub fn without_sandbox_reply(mode: Mode, why: &str) -> Option<Reply> {
    (mode == Mode::Change).then(|| {
        Reply::refused(format!(
            "the helper's sandbox could not be made ({why}), so the whitelist was not changed. The sandbox needs systemd running and /usr/bin/systemd-run; or edit /etc/scanner/whitelist.toml as root in a terminal"
        ))
    })
}

/// Does this control-group listing (`/proc/self/cgroup`) say that the process is in the transient
/// service that [`enter_sandbox`] starts (`scanner-helper-<pid>.service`)? Only a service of the
/// system manager counts, that is, the path is exactly `/system.slice/scanner-helper-<pid>.service`:
/// only root can start a service there. Anyone can start a service of their own in their user
/// manager (`systemd-run --user --unit=scanner-helper-1 ...`, which lives under
/// `/user.slice/user-1000.slice/user@1000.service/...`), name it like ours, and start `pkexec` from
/// it; such a path must not make the helper believe that it is already sandboxed. An environment
/// variable, which anyone who starts the helper by other means can set, says nothing either.
pub fn cgroup_is_sandbox(listing: &str) -> bool {
    listing.lines().any(|line| {
        let path = line.rsplit(':').next().unwrap_or("");
        path.strip_prefix("/system.slice/scanner-helper-")
            .and_then(|rest| rest.strip_suffix(".service"))
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
    })
}

/// Is this process inside the helper's sandbox (the service that [`enter_sandbox`] made)?
pub fn in_sandbox() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|text| cgroup_is_sandbox(&text))
}

/// The sandbox of the helper: the properties of the nightly service (`packaging/scanner-diff.service`)
/// for what it may touch, and nothing writable beyond what the mode writes on purpose. Read: the
/// scanner's state folder (`/var/lib/scanner`, for the report it keeps). Change: also `/etc/scanner`
/// (the whitelist, its backup and its record of offered defaults), and the lock in `/run/scanner`.
/// Each is started as a transient service by `systemd-run`, which is how the nightly one is run.
pub fn sandbox_properties(mode: Mode) -> Vec<String> {
    let mut properties: Vec<String> = [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "PrivateTmp=no",
        "NoNewPrivileges=yes",
        "ProtectKernelTunables=yes",
        // not ProtectKernelModules=yes: that hides /usr/lib/modules, and debsums then calls every kernel
        // module file missing; loading a module is stopped here, and by the missing CAP_SYS_MODULE
        "SystemCallFilter=~@module",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_NET_ADMIN CAP_SETUID CAP_SETGID",
        "AmbientCapabilities=",
        "UMask=0077",
        "MemoryMax=2G",
        // systemd makes these (root only) and keeps them writable
        "StateDirectory=scanner",
        "StateDirectoryMode=0700",
        "RuntimeDirectory=scanner",
        "RuntimeDirectoryMode=0700",
        "RuntimeDirectoryPreserve=yes",
    ]
    .iter()
    .map(|p| p.to_string())
    .collect();
    match mode {
        // Lynis makes its temporary files here (`journalctl --verify` gets the runtime folder)
        Mode::Read => properties.push("ReadWritePaths=-/tmp -/var/tmp".into()),
        // `-`: a folder that is not there does not make the sandbox fail (the helper would then have
        // run without it); systemd makes /etc/scanner before the service starts
        Mode::Change => properties.extend([
            "ConfigurationDirectory=scanner".to_string(),
            "ConfigurationDirectoryMode=0755".to_string(),
            "ReadWritePaths=-/etc/scanner".to_string(),
        ]),
    }
    properties
}

/// The arguments of `systemd-run` that run `scanner --scan-helper=<mode>` inside the sandbox, the
/// request and the reply going through it (`--pipe`). `probe` runs `/usr/bin/true` instead, to see
/// whether the sandbox can be made at all.
pub fn sandbox_arguments(mode: Mode, caller: Option<u32>, probe: bool) -> Vec<String> {
    let mut args: Vec<String> = ["--pipe", "--wait", "--quiet", "--collect", "--description=scanner helper"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    for property in sandbox_properties(mode) {
        args.push(format!("--property={property}"));
    }
    if let Some(uid) = caller {
        args.push(format!("--setenv=PKEXEC_UID={uid}"));
    }
    args.push("--".into());
    if probe {
        args.push("/usr/bin/true".into());
    } else {
        args.extend(["/usr/bin/scanner".to_string(), format!("--scan-helper={}", mode.word())]);
    }
    args
}

/// What came of trying to run the helper in its sandbox.
#[derive(Debug, PartialEq, Eq)]
pub enum Sandbox {
    /// This process is the one inside it.
    Inside,
    /// The helper ran in the sandbox and ended with this code: nothing more to do here.
    Ran(u8),
    /// No sandbox could be made (the reason): the helper goes on as it is, and says so.
    Unavailable(String),
}

/// Run the helper of `mode` in its sandbox, if there is one to be had: `systemd-run` and a running
/// systemd, and a probe that shows that the properties are accepted. Called first, before the
/// request is read, so that nothing of the request is handled outside it.
pub fn enter_sandbox(mode: Mode, caller: Option<u32>) -> Sandbox {
    enter_sandbox_described(mode, caller, None)
}

/// [`enter_sandbox`], handing on what the password dialog showed (`describe`) to the helper inside.
pub fn enter_sandbox_described(mode: Mode, caller: Option<u32>, described: Option<&str>) -> Sandbox {
    if in_sandbox() {
        return Sandbox::Inside;
    }
    if !Path::new("/run/systemd/system").is_dir() {
        return Sandbox::Unavailable("systemd is not running".into());
    }
    let Ok(mut probe) = crate::external_tools::trusted_command("/usr/bin/systemd-run") else {
        return Sandbox::Unavailable(
            "systemd-run is not installed, or can be changed by someone other than root".into(),
        );
    };
    let probed = probe
        .args(sandbox_arguments(mode, caller, true))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();
    match probed {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let said = String::from_utf8_lossy(&out.stderr);
            let first = said.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("it failed");
            return Sandbox::Unavailable(format!("systemd-run could not make it: {}", crate::display::line(first)));
        }
        Err(e) => return Sandbox::Unavailable(format!("systemd-run could not be started: {e}")),
    }
    let Ok(mut run) = crate::external_tools::trusted_command("/usr/bin/systemd-run") else {
        return Sandbox::Unavailable("systemd-run is not installed".into());
    };
    // the request on this process's stdin goes to the sandboxed helper, and its reply comes back;
    // the service has a name of its own, so that it can be stopped when the window is gone
    let unit = sandbox_unit(std::process::id());
    let mut args = sandbox_arguments(mode, caller, false);
    args.insert(0, format!("--unit={unit}"));
    if let Some(described) = described {
        args.push(format!("--described={described}"));
    }
    let child = match run.args(args).spawn() {
        Ok(child) => child,
        Err(e) => return Sandbox::Unavailable(format!("systemd-run could not be started: {e}")),
    };
    let parent = rustix::process::getppid();
    let code = follow_helper(
        child,
        &|| rustix::process::getppid() != parent,
        &|| {
            // the whole service goes: the scan and everything it started (debsums, Lynis ...)
            if let Ok(mut stop) = crate::external_tools::trusted_command("/usr/bin/systemctl") {
                let _ = stop
                    .args(["stop", &format!("{unit}.service")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        },
        HELPER_LIMIT + Duration::from_secs(60),
    );
    if code == WINDOW_GONE {
        journal("stopped: the window that asked has gone");
    }
    Sandbox::Ran(code)
}

/// The name of the transient service the sandboxed helper of this process runs as.
pub fn sandbox_unit(pid: u32) -> String {
    format!("scanner-helper-{pid}")
}

/// What [`follow_helper`] returns when it stopped the helper because the window was gone.
pub const WINDOW_GONE: u8 = 2;

/// Wait for the sandboxed helper (`systemd-run`, the child) to end, and its exit code. Every half
/// second it looks whether the window that started this process is gone (`window_gone`): then
/// `stop` is called (it stops the transient service and everything in it), the child is stopped
/// and [`WINDOW_GONE`] is the answer. Inside the sandbox the parent is systemd, which never
/// changes, so only this outer process can see it. `limit` is a last resort: the helper stops
/// itself after [`HELPER_LIMIT`] (its own clock), and this is a little later.
pub fn follow_helper(
    mut child: std::process::Child,
    window_gone: &dyn Fn() -> bool,
    stop: &dyn Fn(),
    limit: Duration,
) -> u8 {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
            Ok(None) => {}
            Err(_) => return 1,
        }
        let gone = window_gone();
        if gone || started.elapsed() > limit {
            stop();
            let _ = child.kill();
            let _ = child.wait();
            return if gone { WINDOW_GONE } else { 1 };
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Why this helper does not run in its sandbox, when it does not; said in the journal and in the
/// notes of a report it makes.
pub(super) static WITHOUT_SANDBOX: std::sync::OnceLock<String> = std::sync::OnceLock::new();
