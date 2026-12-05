//! Programs that pose as others: a command line or name (`argv[0]`, `comm`) that claims another
//! program, or a kernel thread's name, judged by the program file the kernel names.

#[allow(unused_imports)]
use super::*;
pub(crate) fn names_match(a0: &str, exe_b: &str) -> bool {
    if a0.is_empty() || exe_b.is_empty() {
        return true;
    }
    a0 == exe_b || exe_b.starts_with(a0) || a0.starts_with(exe_b) || exe_b.ends_with(&format!("-{a0}"))
}

/// Resolve argv[0] to a real file (through the PATH folders and links).
fn resolve_argv0(ctx: &ScanCtx, argv0: &str) -> Option<String> {
    let candidates: Vec<String> = if argv0.starts_with('/') {
        vec![argv0.to_string()]
    } else {
        ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"]
            .iter()
            .map(|d| format!("{d}/{argv0}"))
            .collect()
    };
    for c in candidates {
        if let Ok(real) = ctx.sys.canonicalize_real(&ctx.sys.path(&c)) {
            return Some(ctx.sys.display(&real));
        }
    }
    None
}

pub(super) fn check_masquerade(ctx: &ScanCtx, col: &mut Collector) {
    let cfg = ctx.cfg;
    let own = crate::procinfo::own_exe(ctx.sys);
    for p in ctx.processes {
        if p.state == 'Z' || (own.is_some() && p.exe_path() == own.as_deref()) {
            continue;
        }
        let kthread_like = |n: &str| cfg.kernel_thread_prefixes.iter().any(|k| n.starts_with(k.as_str()));
        if p.is_kernel_thread() {
            // NVIDIA's driver names this thread "vidmem lazy free"
            let nvidia = p.comm.starts_with("vidmem lazy")
                && ctx.sys.read_string("/proc/modules").is_ok_and(|m| m.lines().any(|l| l.starts_with("nvidia ")));
            if !kthread_like(&p.comm) && !nvidia {
                col.push(
                    Finding::new(Severity::Low, MODULE, "NET-KTHREAD-NAME", format!("Unusual kernel thread name: [{}]", p.comm))
                        .evidence(format!("PID {} PPID {} namn [{}]", p.pid, p.ppid, p.comm))
                        .description("The kernel thread has a name that is not among the known prefixes. Often a driver missing from the list, but rootkit modules can start their own threads.")
                        .verify(Verify::cmd("cat").arg(format!("/proc/{}/stack", p.pid)))
                        .verify("lsmod; dmesg | tail -50"),
                );
            }
            continue;
        }

        if p.name_erased() {
            let program = p.exe_basename().unwrap_or("?");
            col.push(
                Finding::new(Severity::High, MODULE, "NET-NAME-ERASED", format!("A process wiped its name and command line: {program}"))
                    .evidence(format!("PID {} UID {} exe={}\nits name and its command line are empty", p.pid, p.uid, p.exe.as_deref().unwrap_or("?")))
                    .about([format!("{} {}: calls itself nothing]", p.subject(ctx), crate::procinfo::CLAIM)])
                    .description("Every program starts with a name and a command line. This one erased both, so that a process list shows nothing to know it by. Malware such as Gafgyt does this; ordinary programs have no reason to.")
                    .verify_all(proc_verify_basic(p.pid)),
            );
            continue;
        }

        let argv0 = p.cmdline.first().map(|s| s.as_str()).unwrap_or("");
        let looks_bracketed = argv0.starts_with('[') && argv0.trim_end().ends_with(']');
        let disguise = |n: &str| KTHREAD_DISGUISES.iter().any(|k| n.starts_with(k));
        let fake_kthread_name = p.exe.is_some() && (disguise(&p.comm) || disguise(basename(argv0)));
        if looks_bracketed || fake_kthread_name {
            col.push(
                Finding::new(Severity::Critical, MODULE, "NET-KTHREAD-FAKE", format!("User process disguised as a kernel thread: {}", if looks_bracketed { argv0.to_string() } else { p.comm.clone() }))
                    .evidence(format!("PID {} UID {} exe={} cmdline=\"{}\" comm={}", p.pid, p.uid, p.exe.as_deref().unwrap_or("?"), clip(&p.cmdline_str(), 200), p.comm))
                    .about([format!("{} {}: calls itself {}]", p.subject(ctx), crate::procinfo::CLAIM, if looks_bracketed { argv0 } else { p.comm.as_str() })])
                    .description("Real kernel threads have no executable and no command line. A normal process calling itself [kworker/…] or similar is trying to hide in the ps list.")
                    .verify_all(proc_verify_basic(p.pid)),
            );
            continue;
        }

        let (Some(exe_b), false) = (p.exe_basename(), argv0.is_empty()) else { continue };
        if p.exe_deleted() {
            continue;
        }
        // names that systemd's own programs give the processes they start for a task
        if ["(udev-worker)", "(sd-pam)"].contains(&argv0)
            && p.is_program(&["udevadm", "systemd-udevd", "systemd"])
            && p.exe_path().is_some_and(|e| e.starts_with("/usr/"))
        {
            continue;
        }
        let a0_clean = argv0.trim_start_matches('-');
        // argv[0] is the full program path (even with spaces in folder names): nothing is disguised
        if Some(a0_clean) == p.exe_path() || basename(a0_clean) == exe_b {
            continue;
        }
        // an AppImage with its own loader runs it with the program inside the same mount as
        // argv[0], or keeps the AppImage's own name (found by the lab's false-alarm test with
        // Kdenlive)
        if let Some(exe) = p.exe_path().filter(|e| crate::modules::common::is_appimage_mount(ctx.sys, e)) {
            let mount: String = exe.split('/').take(3).collect::<Vec<_>>().join("/") + "/";
            if a0_clean.starts_with(&mount) || a0_clean.to_ascii_lowercase().ends_with(".appimage") {
                continue;
            }
        }
        let a0_name = basename(a0_clean.split([':', ' ']).next().unwrap_or(a0_clean));
        if a0_clean == "/proc/self/exe" {
            if !self_started_helper(p, exe_b) {
                col.push(
                    Finding::new(masquerade_level(ctx, p), MODULE, "NET-ARGV0-MASK", format!("Disguised process name: \"{}\" actually runs {exe_b}", p.comm))
                        .evidence(format!("PID {} UID {} argv[0]=\"{}\" comm={} exe={}", p.pid, p.uid, clip(argv0, 120), p.comm, p.exe.as_deref().unwrap_or("?")))
                        .about([format!("{} {}: calls itself {}]", p.subject(ctx), crate::procinfo::CLAIM, p.comm)])
                        .description("The program calls itself \"/proc/self/exe\", as Chromium helpers do, but shows another name in process lists although it is not an installed program. Malware does this to look like something else.")
                        .verify_all(proc_verify_basic(p.pid)),
                );
            }
            continue;
        }
        // the list approves program files that are installed (or Steam's own client); argv[0] and
        // comm are whatever the process chooses
        let trusted_place =
            p.exe_path().is_some_and(|e| ["/usr/", "/opt/", "/snap/", "/app/"].iter().any(|d| e.starts_with(d)))
                || is_steam_client(p, ctx.processes);
        if (trusted_place && p.is_program(&cfg.allowed_argv0_mismatch)) || names_match(a0_name, exe_b) {
            continue;
        }
        // versioned installs, such as ~/.local/share/<name>/versions/1.2.3, but not when the name
        // is an installed program's, which this would then only be imitating
        if p.exe_path()
            .map(|e| e.contains(&format!("/{a0_name}/")) || e.contains(&format!("/{a0_name}-")))
            .unwrap_or(false)
            && resolve_argv0(ctx, a0_name).is_none()
        {
            continue;
        }
        // interpreters run scripts, so argv[0] can be the script name
        if cfg.is_interpreter(exe_b) || cfg.is_shell(exe_b) {
            continue;
        }
        if let Some(resolved) = resolve_argv0(ctx, a0_clean.split(' ').next().unwrap_or(a0_clean)) {
            if Some(resolved.as_str()) == p.exe_path() || resolved.ends_with(&format!("/{exe_b}")) {
                continue;
            }
        }
        col.push(
            Finding::new(masquerade_level(ctx, p), MODULE, "NET-ARGV0-MASK", format!("Disguised process name: \"{a0_name}\" actually runs {exe_b}"))
                .evidence(format!("PID {} UID {} argv[0]=\"{}\" exe={}", p.pid, p.uid, clip(argv0, 120), p.exe.as_deref().unwrap_or("?")))
                .about([format!("{} {}: calls itself {a0_name}]", p.subject(ctx), crate::procinfo::CLAIM)])
                .description("The name in the command line does not match the binary in /proc/<pid>/exe. Many services change their title on purpose (add them to allowed_argv0_mismatch), but malware does it to look like system processes.")
                .verify_all(proc_verify_basic(p.pid)),
        );
    }
}

/// A disguised program is more severe when it runs as root, holds a connection, or runs straight
/// from the download folder (of no package, not an AppImage). A miner in the offline lab hid
/// under another name without a connection and was only Medium.
fn masquerade_level(ctx: &ScanCtx, p: &ProcInfo) -> Severity {
    let from_downloads = p.claimed().is_none()
        && p.exe_path().is_some_and(|e| {
            !e.to_ascii_lowercase().ends_with(".appimage")
                && crate::modules::common::risky_home_place(e, ctx.cfg) == Some("the download folder")
        });
    if p.uid == 0 || !p.socket_fds.is_empty() || from_downloads {
        Severity::High
    } else {
        Severity::Medium
    }
}

/// Is a program started as "/proc/self/exe" the helper it appears to be? Chromium, Electron and
/// Steam start their own helpers that way; the process then shows "exe" or the program's own name.
/// Installed programs may use other names.
fn self_started_helper(p: &ProcInfo, exe_name: &str) -> bool {
    // the kernel keeps 15 bytes of a process name
    let own =
        exe_name.as_bytes().starts_with(p.comm.as_bytes()) && (p.comm.len() == exe_name.len() || p.comm.len() == 15);
    let installed = p.exe_path().is_some_and(|e| ["/usr/", "/opt/", "/app/"].iter().any(|d| e.starts_with(d)));
    p.comm == "exe" || own || installed
}

/// Names only real kernel threads have; a normal process with one of these names is trying to hide.
const KTHREAD_DISGUISES: [&str; 18] = [
    "kworker/",
    "ksoftirqd/",
    "migration/",
    "kthreadd",
    "rcu_sched",
    "rcu_preempt",
    "rcu_gp",
    "kswapd",
    "watchdog/",
    "cpuhp/",
    "khugepaged",
    "kdevtmpfs",
    "jbd2/",
    "irq/",
    "kauditd",
    "kcompactd",
    "kblockd",
    "kintegrityd",
];

fn proc_verify_basic(pid: u32) -> Vec<Verify> {
    vec![
        Verify::cmd("ls -l").arg(format!("/proc/{pid}/exe")),
        Verify::cmd("tr '\\0' ' ' <").arg(format!("/proc/{pid}/cmdline")).then(Verify::cmd("echo")),
        Verify::cmd("cat").arg(format!("/proc/{pid}/status")).pipe(Verify::cmd("head -12")),
        Verify::cmd("dpkg -S").output_of(Verify::cmd("readlink -f").arg(format!("/proc/{pid}/exe"))),
    ]
}
