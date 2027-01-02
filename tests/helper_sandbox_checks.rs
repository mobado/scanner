//! The root helper runs in the sandbox of the nightly service, and writes only what its mode
//! writes on purpose. The sandbox itself is made by systemd and is tried in the offline lab
//! (`as-scanlab.sh helper`); here the properties and the command are checked.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::helper::{
    cgroup_is_sandbox, follow_helper, sandbox_arguments, sandbox_properties, sandbox_unit, without_sandbox_reply, Mode,
    WINDOW_GONE,
};
use std::fs;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

/// The lines of the nightly service that make it a sandbox.
fn service_lines() -> Vec<String> {
    let text = fs::read_to_string("packaging/scanner-diff.service").expect("service");
    const KEYS: [&str; 25] = [
        "ProtectSystem=",
        "ProtectHome=",
        "PrivateTmp=",
        "NoNewPrivileges=",
        "ProtectKernelTunables=",
        "SystemCallFilter=",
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
        "OOMPolicy=",
        "RuntimeDirectory=",
        "StateDirectory=",
        "RuntimeDirectoryPreserve=",
        "RestrictNamespaces=",
        "IPAddressDeny=",
    ];
    text.lines().map(str::trim).filter(|l| KEYS.iter().any(|k| l.starts_with(k))).map(str::to_string).collect()
}

#[test]
fn the_service_and_the_helper_make_no_namespaces_and_keep_the_network() {
    // a scan makes no namespaces of its own; one that is made can hide what is in it
    let service = service_lines();
    assert!(service.iter().any(|l| l == "RestrictNamespaces=yes"), "{service:?}");
    for mode in [Mode::Read, Mode::Change] {
        assert!(sandbox_properties(mode).iter().any(|p| p == "RestrictNamespaces=yes"));
    }
    // no IPAddressDeny=: it holds for the whole unit, ExecStopPost=+ included, and would keep the
    // alarm from going out over the network
    let text = fs::read_to_string("packaging/scanner-diff.service").expect("service");
    assert!(!text.lines().any(|l| l.trim().starts_with("IPAddressDeny=")));
    for mode in [Mode::Read, Mode::Change] {
        assert!(!sandbox_properties(mode).iter().any(|p| p.starts_with("IPAddressDeny=")));
    }
}

#[test]
fn the_helper_has_every_protection_of_the_nightly_service() {
    let service = service_lines();
    assert!(service.len() >= 20, "{service:?}");
    for mode in [Mode::Read, Mode::Change] {
        let helper = sandbox_properties(mode);
        // the change helper has fewer capabilities (the_change_helper_may_only_read_...)
        for line in service.iter().filter(|l| mode == Mode::Read || !l.starts_with("CapabilityBoundingSet=")) {
            assert!(helper.contains(line), "{} lacks {line} of the nightly service", mode.word());
        }
    }
}

/// A size as systemd writes it (`2G`, `512M`), in bytes.
fn bytes(size: &str) -> u64 {
    let (number, unit) = size.split_at(size.find(|c: char| !c.is_ascii_digit()).unwrap_or(size.len()));
    let number: u64 = number.parse().expect("number");
    number
        << match unit {
            "" => 0,
            "K" => 10,
            "M" => 20,
            "G" => 30,
            other => panic!("unit {other}"),
        }
}

#[test]
fn a_module_out_of_memory_takes_only_itself_in_the_service_and_the_sandbox() {
    // systemd stops the whole unit when the kernel kills a process of it for memory (OOMPolicy=stop,
    // the default), and the scan with it; with `continue` only the module's process is lost
    let service = service_lines();
    assert!(service.contains(&"OOMPolicy=continue".to_string()), "{service:?}");
    for mode in [Mode::Read, Mode::Change] {
        let properties = sandbox_properties(mode);
        assert!(properties.contains(&"OOMPolicy=continue".to_string()), "{}", mode.word());
        // and a module's process ends at its own limit, well before the memory of the whole
        let max = properties.iter().find_map(|p| p.strip_prefix("MemoryMax=")).expect("MemoryMax");
        assert!(scanner::scan::worker::MODULE_MEMORY * 2 <= bytes(max), "{max}");
    }
    let max = service.iter().find_map(|p| p.strip_prefix("MemoryMax=")).expect("MemoryMax");
    assert!(scanner::scan::worker::MODULE_MEMORY * 2 <= bytes(max), "{max}");
}

#[test]
fn the_helpers_can_write_only_what_their_mode_writes_on_purpose() {
    let writable = |mode: Mode| -> Vec<String> {
        sandbox_properties(mode)
            .into_iter()
            .filter(|p| {
                ["ReadWritePaths=", "StateDirectory=", "RuntimeDirectory=", "ConfigurationDirectory="]
                    .iter()
                    .any(|k| p.starts_with(k))
            })
            .collect()
    };
    assert_eq!(
        writable(Mode::Read),
        ["StateDirectory=scanner", "RuntimeDirectory=scanner", "ReadWritePaths=-/tmp -/var/tmp"]
    );
    assert_eq!(
        writable(Mode::Change),
        [
            "StateDirectory=scanner",
            "RuntimeDirectory=scanner",
            "ConfigurationDirectory=scanner",
            "ReadWritePaths=-/etc/scanner"
        ]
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
fn a_folder_that_is_not_there_does_not_make_the_sandbox_fail() {
    // systemd refuses to start a service whose ReadWritePaths= names a missing folder, unless the
    // path starts with "-"; the probe would fail, and the helper would run without its sandbox
    for mode in [Mode::Read, Mode::Change] {
        for property in sandbox_properties(mode).iter().filter(|p| p.starts_with("ReadWritePaths=")) {
            let paths = property.trim_start_matches("ReadWritePaths=");
            assert!(paths.split(' ').all(|p| p.starts_with('-')), "{property}");
        }
    }
    // and the folder of the whitelist is made by systemd when it is missing
    assert!(sandbox_properties(Mode::Change).contains(&"ConfigurationDirectory=scanner".to_string()));
}

#[test]
fn without_a_sandbox_the_change_helper_refuses_and_the_scan_helper_goes_on_and_says_so() {
    let refused = without_sandbox_reply(Mode::Change, "systemd is not running").expect("refused");
    assert!(!refused.ok);
    let why = refused.error.expect("why");
    assert!(
        why.contains("systemd is not running")
            && why.contains("was not changed")
            && why.contains("as root in a terminal"),
        "{why}"
    );
    assert!(without_sandbox_reply(Mode::Read, "systemd is not running").is_none());
    // the scan helper's report says it (see `serve_stdio`): the wording is fixed here
    let source = fs::read_to_string("src/helper/serve.rs").expect("source");
    assert!(source.contains("ran WITHOUT the sandbox of the nightly scan"));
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
    // a service that a user started in their own manager, named like ours, is not the sandbox
    assert!(!cgroup_is_sandbox(
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/scanner-helper-1.service\n"
    ));
    assert!(!cgroup_is_sandbox("0::/user.slice/user-1000.slice/user@1000.service/scanner-helper-1.service\n"));
    // nor one below another service of the system, or in another slice
    assert!(!cgroup_is_sandbox("0::/system.slice/evil.service/scanner-helper-1.service\n"));
    assert!(!cgroup_is_sandbox("0::/machine.slice/scanner-helper-1.service\n"));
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

/// The window runs as the person who is logged in, always: it asks the helper for what needs root.
/// Without the helper it scans without root and says what to install; only a terminal scan restarts
/// with sudo, and sudo asks in the terminal. No password window of the scanner's own exists.
#[test]
fn the_window_never_restarts_as_root_and_no_password_window_exists() {
    for file in [
        "src/main.rs",
        "src/elevate.rs",
        "src/gui/mod.rs",
        "src/gui/scan.rs",
        "src/gui/views.rs",
        "src/gui/changes.rs",
        "src/gui/findings.rs",
    ] {
        let text = fs::read_to_string(file).expect("source");
        for gone in [
            "SUDO_ASKPASS",
            "ASKPASS_ENV",
            "restart_with_sudo",
            "spawn_with_sudo",
            "run_askpass",
            "with_askpass",
            "display_env",
        ] {
            assert!(!text.contains(gone), "{file} still has {gone}");
        }
    }
    assert!(!std::path::Path::new("src/gui/askpass.rs").exists());
    // in main.rs, sudo is for the terminal scan only: the call is guarded by "not the window"
    let main = fs::read_to_string("src/main.rs").expect("source");
    let at = main.find("let wants_root").expect("wants_root");
    assert!(main[at..at + 60].contains("!use_gui"), "{}", &main[at..at + 120]);
    // the window says what to install when the helper is missing
    assert!(main.contains("sudo apt install pkexec polkitd"));
}

/// The kernel's modules are read (by debsums) and cannot be loaded: no `ProtectKernelModules=` in the
/// helper or in the nightly service, which makes `/usr/lib/modules` inaccessible, and the same
/// syscall filter and capability set in both.
#[test]
fn the_sandbox_lets_debsums_read_the_modules_and_still_cannot_load_one() {
    let service = fs::read_to_string("packaging/scanner-diff.service").expect("service");
    let live: Vec<&str> = service.lines().filter(|l| !l.trim_start().starts_with('#')).collect();
    assert!(!live.iter().any(|l| l.starts_with("ProtectKernelModules=")), "the service hides /usr/lib/modules");
    assert!(live.contains(&"SystemCallFilter=~@module"));
    let caps = live.iter().find(|l| l.starts_with("CapabilityBoundingSet=")).expect("capabilities");
    assert!(!caps.contains("CAP_SYS_MODULE"));
    for mode in [Mode::Read, Mode::Change] {
        let helper = sandbox_properties(mode);
        assert!(!helper.iter().any(|p| p.starts_with("ProtectKernelModules=")), "{}", mode.word());
        assert!(helper.contains(&"SystemCallFilter=~@module".to_string()), "{}", mode.word());
        let caps = helper.iter().find(|p| p.starts_with("CapabilityBoundingSet=")).expect("capabilities");
        assert!(!caps.contains("CAP_SYS_MODULE"));
    }
}

/// Each helper has the capabilities its work needs: reading, and for a scan what the nightly service
/// has. Neither may write what is not root's.
#[test]
fn the_change_helper_may_only_read_and_the_read_helper_is_as_the_service() {
    let caps = |lines: &[String]| {
        let all: Vec<_> = lines.iter().filter_map(|l| l.strip_prefix("CapabilityBoundingSet=")).collect();
        assert_eq!(all.len(), 1, "{all:?}");
        all[0].to_string()
    };
    assert_eq!(caps(&sandbox_properties(Mode::Change)), "CAP_DAC_READ_SEARCH");
    assert_eq!(caps(&sandbox_properties(Mode::Read)), caps(&service_lines()));
    assert!(!caps(&service_lines()).contains("CAP_DAC_OVERRIDE"));
}

/// What a service or a sandbox may write, as names: `LogsDirectory` -> `/var/log/scanner`.
fn writes(lines: &[String]) -> std::collections::BTreeSet<String> {
    let folders = [
        ("RuntimeDirectory=", "/run/"),
        ("StateDirectory=", "/var/lib/"),
        ("LogsDirectory=", "/var/log/"),
        ("CacheDirectory=", "/var/cache/"),
        ("ConfigurationDirectory=", "/etc/"),
    ];
    lines
        .iter()
        .flat_map(|line| {
            if let Some(paths) = line.strip_prefix("ReadWritePaths=") {
                return paths.split_whitespace().map(|p| p.trim_start_matches('-').to_string()).collect();
            }
            folders
                .iter()
                .filter_map(|(key, parent)| Some(format!("{parent}{}", line.strip_prefix(key)?)))
                .collect::<Vec<_>>()
        })
        .collect()
}

#[test]
fn what_the_nightly_service_and_the_scan_helper_write_differs_only_on_purpose() {
    let text = fs::read_to_string("packaging/scanner-diff.service").expect("service");
    let nightly = writes(&text.lines().map(|l| l.trim().to_string()).collect::<Vec<_>>());
    let helper = writes(&sandbox_properties(Mode::Read));
    let only = |a: &std::collections::BTreeSet<String>, b: &std::collections::BTreeSet<String>| {
        a.difference(b).cloned().collect::<Vec<_>>()
    };
    // the nightly run writes its reports and the summary; the helper hands its report to the window
    assert_eq!(only(&nightly, &helper), ["/var/cache/scanner", "/var/log/scanner"]);
    // the temporary folders are Lynis's, which the nightly run does not start
    assert_eq!(only(&helper, &nightly), ["/tmp", "/var/tmp"]);
    let start = text.lines().find(|l| l.starts_with("ExecStart=")).expect("ExecStart");
    assert!(!start.contains("--tools"), "the nightly run starts a tool: give it the folders the tool writes");
    // what both do needs a folder that both may write: `journalctl --verify` makes temporary files
    let journal = scanner::modules::integrity::JOURNAL_TMPDIR;
    assert!(nightly.contains(journal) && helper.contains(journal), "{journal}");
}

#[test]
fn what_the_password_dialog_showed_reaches_the_helper_unchanged_through_a_real_systemd_run() {
    // systemd-run expands "$$" and "${...}" in the command's arguments unless told not to; the text
    // the dialog showed would then differ from the one the helper compares with
    let args = sandbox_arguments(Mode::Change, None, false);
    let at = args.iter().position(|a| a == "--").expect("separator");
    assert!(args[..at].contains(&"--expand-environment=no".to_string()), "systemd-run must not expand: {args:?}");
    // the same options, without the sandbox's properties, in the user's own service manager
    let options: Vec<&String> =
        args[..at].iter().filter(|a| !a.starts_with("--property=") && !a.starts_with("--setenv=")).collect();
    let user = std::process::Command::new("systemd-run")
        .args(["--user", "--pipe", "--wait", "--quiet", "--collect", "--", "/usr/bin/true"])
        .stdin(std::process::Stdio::null())
        .output();
    if !user.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: no systemd-run --user here; the lab's helper test runs the whole chain");
        return;
    }
    for text in ["hide $$ now", "hide ${X} now", "hide ${text with spaces} now", "$HOME and $(id) and `id`"] {
        let described = format!("--described={text}");
        let out = std::process::Command::new("systemd-run")
            .arg("--user")
            .args(&options)
            .args(["--", "/usr/bin/printf", "%s", &described])
            .stdin(std::process::Stdio::null())
            .output()
            .expect("systemd-run");
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        assert_eq!(String::from_utf8_lossy(&out.stdout), described);
    }
}
