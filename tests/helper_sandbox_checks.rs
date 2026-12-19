//! The root helper runs in the sandbox of the nightly service, and writes only what its mode
//! writes on purpose. The sandbox itself is made by systemd and is tried in the offline lab
//! (`as-scanlab.sh helper`); here the properties and the command are checked.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::helper::{
    cgroup_is_sandbox, follow_helper, sandbox_arguments, sandbox_properties, sandbox_unit, Mode, WINDOW_GONE,
};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The lines of the nightly service that make it a sandbox.
fn service_lines() -> Vec<String> {
    let text = fs::read_to_string("packaging/scanner-diff.service").expect("service");
    const KEYS: [&str; 22] = [
        "ProtectSystem=",
        "ProtectHome=",
        "PrivateTmp=",
        "NoNewPrivileges=",
        "ProtectKernelTunables=",
        "ProtectKernelModules=",
        "ProtectKernelLogs=",
        "ProtectControlGroups=",
        "ProtectClock=",
        "ProtectHostname=",
        "RestrictRealtime=",
        "RestrictSUIDSGID=",
        "LockPersonality=",
        "MemoryDenyWriteExecute=",
        "SystemCallArchitectures=",
        "CapabilityBoundingSet=",
        "AmbientCapabilities=",
        "UMask=",
        "MemoryMax=",
        "RuntimeDirectory=",
        "StateDirectory=",
        "RuntimeDirectoryPreserve=",
    ];
    text.lines().map(str::trim).filter(|l| KEYS.iter().any(|k| l.starts_with(k))).map(str::to_string).collect()
}

#[test]
fn the_helper_has_every_protection_of_the_nightly_service() {
    let service = service_lines();
    assert!(service.len() >= 20, "{service:?}");
    for mode in [Mode::Read, Mode::Change] {
        let helper = sandbox_properties(mode);
        for line in &service {
            assert!(helper.contains(line), "{} lacks {line} of the nightly service", mode.word());
        }
    }
}

#[test]
fn the_read_helper_can_write_only_its_state_and_the_change_helper_also_the_whitelist_folder() {
    let writable = |mode: Mode| -> Vec<String> {
        sandbox_properties(mode)
            .into_iter()
            .filter(|p| {
                p.starts_with("ReadWritePaths=")
                    || p.starts_with("StateDirectory=")
                    || p.starts_with("RuntimeDirectory=")
            })
            .filter(|p| !p.contains("Mode"))
            .collect()
    };
    assert_eq!(writable(Mode::Read), ["StateDirectory=scanner", "RuntimeDirectory=scanner"]);
    assert_eq!(
        writable(Mode::Change),
        ["StateDirectory=scanner", "RuntimeDirectory=scanner", "ReadWritePaths=/etc/scanner"]
    );
    // nothing is allowed to write the system, the home folders or other people's files
    for mode in [Mode::Read, Mode::Change] {
        let all = sandbox_properties(mode);
        assert!(
            all.contains(&"ProtectSystem=strict".to_string()) && all.contains(&"ProtectHome=read-only".to_string())
        );
        assert!(!all.iter().any(|p| p.starts_with("ProtectSystem=") && p != "ProtectSystem=strict"));
    }
}

#[test]
fn the_command_runs_the_one_mode_through_a_pipe_and_takes_nothing_from_the_caller_but_its_user_id() {
    let args = sandbox_arguments(Mode::Read, Some(1000), false);
    assert!(args.contains(&"--pipe".to_string()) && args.contains(&"--wait".to_string()));
    assert!(args.contains(&"--setenv=PKEXEC_UID=1000".to_string()));
    assert!(!args.iter().any(|a| a.contains("SANDBOXED")), "no variable says that it is in the sandbox");
    let at = args.iter().position(|a| a == "--").expect("separator");
    assert_eq!(args[at + 1..], ["/usr/bin/scanner", "--scan-helper=read"]);
    let change = sandbox_arguments(Mode::Change, None, false);
    assert!(change.last().is_some_and(|l| l == "--scan-helper=change"));
    assert!(!change.iter().any(|a| a.contains("PKEXEC_UID")));
    // the probe runs a harmless program in the same sandbox
    let probe = sandbox_arguments(Mode::Change, None, true);
    assert_eq!(probe.last().map(String::as_str), Some("/usr/bin/true"));
    assert_eq!(probe[..probe.len() - 1], change[..change.len() - 2]);
}

#[test]
fn the_sandbox_is_known_by_the_service_the_process_is_in_and_not_by_a_variable() {
    // inside: systemd put it in the transient service
    assert!(cgroup_is_sandbox("0::/system.slice/scanner-helper-4242.service\n"));
    assert!(cgroup_is_sandbox(
        "12:memory:/system.slice/scanner-helper-7.service\n0::/system.slice/scanner-helper-7.service\n"
    ));
    // outside: started by pkexec, from a terminal, by the nightly service, or by something that names itself alike
    assert!(!cgroup_is_sandbox("0::/user.slice/user-1000.slice/session-3.scope\n"));
    assert!(!cgroup_is_sandbox("0::/system.slice/scanner-diff.service\n"));
    assert!(!cgroup_is_sandbox("0::/system.slice/scanner-helper-.service\n"));
    assert!(!cgroup_is_sandbox("0::/system.slice/scanner-helper-abc.service\n"));
    assert!(!cgroup_is_sandbox("0::/system.slice/evil-scanner-helper-1.service\n"));
    assert!(!cgroup_is_sandbox(""));
    // the variable of 0.40.46 alone makes no difference: this test process is in no such service
    std::env::set_var("SCANNER_HELPER_SANDBOXED", "1");
    assert!(!scanner::helper::in_sandbox());
    std::env::remove_var("SCANNER_HELPER_SANDBOXED");
}

#[test]
fn a_helper_whose_window_has_gone_is_stopped_within_seconds_and_so_is_what_it_started() {
    let child = std::process::Command::new("/bin/sh").args(["-c", "sleep 600"]).spawn().expect("spawn");
    let pid = child.id();
    let polls = AtomicUsize::new(0);
    let stopped = AtomicBool::new(false);
    let started = Instant::now();
    // the window is there for the first looks, then it is gone
    let code = follow_helper(
        child,
        &|| polls.fetch_add(1, Ordering::SeqCst) >= 2,
        &|| stopped.store(true, Ordering::SeqCst),
        Duration::from_secs(3600),
    );
    assert_eq!(code, WINDOW_GONE);
    assert!(stopped.load(Ordering::SeqCst), "the service is stopped");
    assert!(started.elapsed() < Duration::from_secs(10), "{:?}", started.elapsed());
    // the child is gone, not left to run for the rest of its 600 seconds
    assert!(!std::path::Path::new(&format!("/proc/{pid}")).exists());
}

#[test]
fn a_helper_that_ends_by_itself_gives_its_own_exit_code_and_is_not_stopped() {
    let child = std::process::Command::new("/bin/sh").args(["-c", "exit 1"]).spawn().expect("spawn");
    let stopped = AtomicBool::new(false);
    let code = follow_helper(child, &|| false, &|| stopped.store(true, Ordering::SeqCst), Duration::from_secs(3600));
    assert_eq!(code, 1);
    assert!(!stopped.load(Ordering::SeqCst));
    // the time limit is kept as a last resort
    let child = std::process::Command::new("/bin/sh").args(["-c", "sleep 600"]).spawn().expect("spawn");
    let code = follow_helper(child, &|| false, &|| {}, Duration::from_millis(1));
    assert_eq!(code, 1);
}

#[test]
fn the_sandboxed_service_has_a_name_that_can_be_stopped() {
    assert_eq!(sandbox_unit(4242), "scanner-helper-4242");
}
