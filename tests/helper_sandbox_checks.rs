//! The root helper runs in the sandbox of the nightly service, and writes only what its mode
//! writes on purpose. The sandbox itself is made by systemd and is tried in the offline lab
//! (`as-scanlab.sh helper`); here the properties and the command are checked.

use scanner::helper::{enter_sandbox, sandbox_arguments, sandbox_properties, Mode, Sandbox, SANDBOXED_ENV};
use std::fs;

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
    assert!(
        args.contains(&format!("--setenv={SANDBOXED_ENV}=1")) && args.contains(&"--setenv=PKEXEC_UID=1000".to_string())
    );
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
fn the_process_that_is_inside_the_sandbox_does_not_make_another() {
    std::env::set_var(SANDBOXED_ENV, "1");
    assert_eq!(enter_sandbox(Mode::Read, None), Sandbox::Inside);
    std::env::remove_var(SANDBOXED_ENV);
}
