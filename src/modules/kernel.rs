//! kernel: loaded and hidden modules, module taint, dangerous kernel settings and modprobe
//! commands, which rootkits and container escapes use.

use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, max_severity, reasons};
use crate::verify::Verify;
use std::collections::BTreeMap;

pub const MODULE: &str = "kernel";

/// Module name -> taint flags, from /proc/modules ("nvidia 123 0 - Live 0x0 (POE)").
pub fn parse_modules(text: &str) -> BTreeMap<String, String> {
    text.lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let name = f.first()?.to_string();
            let taint = f
                .iter()
                .skip(5)
                .find(|t| t.starts_with('('))
                .map(|t| t.trim_matches(|c| c == '(' || c == ')' || c == '+' || c == '-').to_string())
                .unwrap_or_default();
            Some((name, taint))
        })
        .collect()
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    check_modules(ctx, col);
    check_sysctl(ctx, col);
    check_sysctl_files(ctx, col);
    check_modprobe_config(ctx, col);
    super::kernelstate::run(ctx, col);
    super::hardware::run(ctx, col);
    check_fuse_conf(ctx, col);
}

/// `user_allow_other` lets any user open their own FUSE file systems to everyone, root included,
/// and the program behind one may answer whatever it wants, or never.
fn check_fuse_conf(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(text) = ctx.sys.read_string("/etc/fuse.conf") else { return };
    if !text.lines().any(|line| line.split('#').next().unwrap_or("").trim() == "user_allow_other") {
        return;
    }
    col.push(
        Finding::new(Severity::Low, MODULE, "KERN-FUSE-ALLOW-OTHER", "Users may open their own FUSE file systems to everybody (user_allow_other)")
            .evidence("/etc/fuse.conf: user_allow_other")
            .description("With this line any user can mount a FUSE file system that other users and root may use. Its program decides what every file there contains and whether an answer ever comes, which can mislead or stop programs run by root, such as backups and scanners. Remove the line unless something you use needs it (some sharing and encryption tools do).")
            .verify("grep -n allow_other /etc/fuse.conf /proc/self/mountinfo"),
    );
}

fn check_modules(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(text) = ctx.sys.read_string("/proc/modules") else {
        col.gap("kernel: /proc/modules could not be read – module checks skipped");
        return;
    };
    let loaded = parse_modules(&text);
    // loadable modules have an "initstate" file; built-in ones do not
    let mut in_sys = Vec::new();
    for name in ctx.sys.dir_names("/sys/module") {
        if let Ok(state) = ctx.sys.read_string(format!("/sys/module/{name}/initstate")) {
            if state.trim() == "live" {
                in_sys.push(name);
            }
        }
    }
    let mut hidden: Vec<String> = in_sys.iter().filter(|m| !loaded.contains_key(*m)).cloned().collect();
    // a module being loaded or removed right now would appear on one side only: check again
    if !hidden.is_empty() && ctx.sys.is_live() {
        std::thread::sleep(std::time::Duration::from_millis(300));
        let again = ctx.sys.read_string("/proc/modules").map(|t| parse_modules(&t)).unwrap_or_default();
        hidden.retain(|m| !again.contains_key(m) && ctx.sys.exists(format!("/sys/module/{m}/initstate")));
    }
    for m in hidden {
        col.push(
            Finding::new(Severity::High, MODULE, "KERN-MODULE-HIDDEN", format!("Kernel module hidden from the module list: {m}"))
                .evidence(format!("/sys/module/{m} says the module is loaded, but /proc/modules (lsmod) does not list it"))
                .description("Kernel rootkits remove themselves from the module list to hide. Check this module; if it is unknown, treat the machine as compromised and investigate from trusted boot media.")
                .verify(Verify::cmd("ls").arg(format!("/sys/module/{m}")))
                .verify(Verify::cmd("modinfo").arg(&m))
                .verify("lsmod"),
        );
    }
    let mut untrusted = Vec::new();
    for (name, taint) in &loaded {
        let lower = name.to_lowercase();
        if ctx.cfg.known_rootkit_modules.iter().any(|r| lower == r.to_lowercase()) {
            col.push(
                Finding::new(Severity::Critical, MODULE, "KERN-ROOTKIT-NAME", format!("Known rootkit kernel module loaded: {name}"))
                    .evidence(format!("/proc/modules: {name} ({taint})"))
                    .description("The name matches a known kernel rootkit. Do not trust anything this system reports; investigate from trusted boot media.")
                    .verify(Verify::cmd("modinfo").arg(name)),
            );
        }
        // O = built outside the kernel tree, E = unsigned, F = force-loaded
        if taint.chars().any(|c| matches!(c, 'O' | 'E' | 'F')) && !ctx.cfg.is_out_of_tree_module_allowed(name) {
            // an entry of an older whitelist that used to allow this name as a prefix: say so
            let hint = ctx
                .cfg
                .out_of_tree_entry_that_used_to_match(name)
                .map(|e| format!(" – the entry \"{e}\" allows only the module of that name; write \"{e}*\" to allow every module that starts with it"))
                .unwrap_or_default();
            untrusted.push(format!("{name} ({taint}){hint}"));
        }
    }
    if !untrusted.is_empty() {
        col.push(
            Finding::new(Severity::Medium, MODULE, "KERN-MODULE-UNTRUSTED", "Kernel modules from outside the Debian kernel")
                .evidence(untrusted.join("\n"))
                .about(&untrusted)
                .description("These modules were built outside the kernel (O), are unsigned (E) or were forced in (F). Drivers installed with DKMS look like this; rootkits too. Add the ones you know to allowed_out_of_tree_modules: a name allows that module only, and `nvidia_*` allows every module that starts with `nvidia_`.")
                .verify("lsmod")
                .verify("dkms status 2>/dev/null")
                .verify("modinfo <module>"),
        );
    }
}

fn sysctl(ctx: &ScanCtx, key: &str) -> Option<String> {
    ctx.sys.read_string(format!("/proc/sys/{}", key.replace('.', "/"))).ok().map(|s| s.trim().to_string())
}

/// The settings judged by value, with the value that is dangerous: (key, value, severity, why).
const BAD_VALUES: [(&str, &str, Severity, &str); 6] = [
    (
        "kernel.randomize_va_space",
        "0",
        Severity::Medium,
        "Address space randomisation is off, which makes exploits much easier. Debian's default is 2.",
    ),
    (
        "fs.protected_symlinks",
        "0",
        Severity::Medium,
        "Symlink protection is off, allowing attacks through /tmp. Debian's default is 1.",
    ),
    ("fs.protected_hardlinks", "0", Severity::Medium, "Hardlink protection is off. Debian's default is 1."),
    (
        "kernel.dmesg_restrict",
        "0",
        Severity::Low,
        "Every user can read kernel messages, which helps attackers. Debian's default is 1.",
    ),
    (
        "fs.suid_dumpable",
        "1",
        Severity::Low,
        "Memory dumps of privileged programs are readable, which can leak secrets.",
    ),
    (
        "kernel.unprivileged_bpf_disabled",
        "0",
        Severity::Low,
        "Every user may load eBPF programs; eBPF is used by modern rootkits and exploits. Debian's default is 2.",
    ),
];

/// How dangerous a kernel setting's value is, and why; `None` for a harmless one. The same rules
/// judge what is set now and what a sysctl file sets at the next start.
pub fn judge_sysctl(cfg: &crate::config::Config, key: &str, value: &str) -> Option<(Severity, &'static str)> {
    match key {
        "kernel.modprobe" => (!["/sbin/modprobe", "/usr/sbin/modprobe", "/bin/false", "/usr/bin/false", ""].contains(&value))
            .then_some((Severity::Critical, "The kernel runs this program as root whenever it needs a module. Changing it is a classic root backdoor and container escape.")),
        "kernel.core_pattern" => {
            let program = value.strip_prefix('|')?;
            let known = [
                "/usr/lib/systemd/systemd-coredump",
                "/lib/systemd/systemd-coredump",
                "/usr/share/apport/apport",
                "/usr/libexec/abrt-hook-ccpp",
                "/usr/lib/systemd/systemd",
                "/usr/bin/false",
            ];
            let path = program.split_whitespace().next().unwrap_or("");
            if known.contains(&path) {
                return None;
            }
            let odd = cfg.is_temp_path(path) || path.starts_with("/home/") || path.starts_with("/proc/");
            Some((if odd { Severity::Critical } else { Severity::High }, "When any program crashes, the kernel runs this command as root. Container escapes and backdoors set it to their own program."))
        }
        "kernel.hotplug" => (!value.is_empty() && value != "/bin/false")
            .then_some((Severity::High, "A hotplug helper runs as root on device events; Debian leaves it empty.")),
        _ => BAD_VALUES.iter().find(|(k, bad, _, _)| *k == key && *bad == value).map(|(_, _, s, why)| (*s, *why)),
    }
}

fn check_sysctl(ctx: &ScanCtx, col: &mut Collector) {
    let keys =
        ["kernel.modprobe", "kernel.core_pattern", "kernel.hotplug"].into_iter().chain(BAD_VALUES.iter().map(|b| b.0));
    for key in keys {
        let Some(value) = sysctl(ctx, key) else { continue };
        let Some((severity, why)) = judge_sysctl(ctx.cfg, key, &value) else { continue };
        col.findings.push(
            Finding::new(severity, MODULE, "KERN-SYSCTL", format!("Dangerous kernel setting: {key}"))
                .evidence(format!("{key} = {value}"))
                .description(why)
                .verify(Verify::cmd("sysctl").arg(key))
                .verify(
                    Verify::cmd("grep -rn")
                        .arg(key)
                        .fixed("/etc/sysctl.d /etc/sysctl.conf /usr/lib/sysctl.d 2>/dev/null"),
                ),
        );
    }
    if sysctl(ctx, "kernel.yama.ptrace_scope").as_deref() == Some("0") {
        col.findings.push(
            Finding::new(Severity::Low, MODULE, "KERN-PTRACE-SCOPE", "Your programs may put code into each other (kernel.yama.ptrace_scope = 0)")
                .evidence("kernel.yama.ptrace_scope = 0")
                .description("With ptrace any program of yours can attach to any other of yours, such as the browser or the password wallet, and write code straight into its memory, leaving no file behind. This is Debian's default. To close that way, put the line \"kernel.yama.ptrace_scope = 1\" in a file such as /etc/sysctl.d/90-ptrace.conf and restart (or run sudo sysctl --system). Debuggers still work on programs they start; attaching to one that already runs then needs sudo.")
                .verify("sysctl kernel.yama.ptrace_scope")
                .verify("grep -rn ptrace_scope /etc/sysctl.d /etc/sysctl.conf /usr/lib/sysctl.d 2>/dev/null"),
        );
    }
}

/// The folders systemd-sysctl reads, in order of precedence (a file name in an earlier one hides
/// the same name in a later one). The packages' own `/usr/lib/sysctl.d` is only a name that hides.
const SYSCTL_DIRS: [&str; 4] = ["/etc/sysctl.d", "/run/sysctl.d", "/usr/local/lib/sysctl.d", "/usr/lib/sysctl.d"];
/// At most this many sysctl files are read, each up to this size.
const SYSCTL_FILES: usize = 500;
const SYSCTL_BYTES: u64 = 1024 * 1024;

/// The settings of a sysctl file: (line number, key, value). A key written with `/` is turned into
/// the dotted form, as systemd-sysctl does; a leading `-` (ignore a failure) is dropped.
pub fn sysctl_lines(text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().trim_start_matches('-').trim();
        let slashed = key.find(['.', '/']).is_some_and(|i| key[i..].starts_with('/'));
        let key: String = if slashed {
            key.chars()
                .map(|c| {
                    if c == '/' {
                        '.'
                    } else if c == '.' {
                        '/'
                    } else {
                        c
                    }
                })
                .collect()
        } else {
            key.to_string()
        };
        out.push((at + 1, key, value.trim().to_string()));
    }
    out
}

/// The sysctl files that apply, in the order they are applied: systemd-sysctl's by file name, then
/// `/etc/sysctl.conf` (Debian's `99-sysctl.conf` points at it; `sysctl --system` reads it last).
fn sysctl_files(ctx: &ScanCtx, col: &mut Collector) -> Vec<String> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS {
        for name in ctx.sys.dir_names(dir).into_iter().filter(|n| n.ends_with(".conf")) {
            by_name.entry(name.clone()).or_insert_with(|| format!("{dir}/{name}"));
        }
    }
    let mut files: Vec<String> = by_name.into_values().filter(|p| !p.starts_with("/usr/lib/")).collect();
    files.push("/etc/sysctl.conf".into());
    let mut seen = std::collections::HashSet::new();
    files.retain(|p| {
        let real = ctx.sys.path(p);
        seen.insert(ctx.sys.canonicalize_real(&real).unwrap_or(real))
    });
    if files.len() > SYSCTL_FILES {
        col.note(format!("Kernel settings: only the first {SYSCTL_FILES} of {} sysctl files were read", files.len()));
        files.truncate(SYSCTL_FILES);
    }
    files
}

/// Kernel settings that a sysctl file makes at the next start, judged like those set now. Only the
/// value that applies last counts; an unchanged file of a package says nothing.
fn check_sysctl_files(ctx: &ScanCtx, col: &mut Collector) {
    let mut last: BTreeMap<String, (String, usize, String)> = BTreeMap::new();
    for path in sysctl_files(ctx, col) {
        let Ok(text) = ctx.sys.read_string_max(&path, SYSCTL_BYTES) else { continue };
        for (line, key, value) in sysctl_lines(&text) {
            last.insert(key, (path.clone(), line, value));
        }
    }
    let found: Vec<(String, String, usize, String, Severity, &str)> = last
        .into_iter()
        .filter_map(|(key, (path, line, value))| {
            let (severity, why) = judge_sysctl(ctx.cfg, &key, &value)?;
            Some((key, path, line, value, severity, why))
        })
        .collect();
    if found.is_empty() {
        return;
    }
    let paths: Vec<String> = found.iter().map(|f| f.1.clone()).collect();
    let verdicts = crate::pkgverify::verify_paths(ctx.sys, &paths, std::time::SystemTime::UNIX_EPOCH);
    for (key, path, line, value, severity, why) in found {
        use crate::pkgverify::Verdict;
        if matches!(verdicts.get(&path), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })) {
            continue;
        }
        col.push(
            Finding::new(
                severity,
                MODULE,
                "KERN-SYSCTL",
                format!("Dangerous kernel setting at the next start: {key} in {path}"),
            )
            .path(&path)
            .evidence(format!("{path}:{line}: {key} = {value}"))
            .about([format!("{path}: {key} = {value}")])
            .description(format!("{why} This file sets it every time the computer starts."))
            .verify(Verify::cmd("cat").arg(&path))
            .verify(Verify::cmd("dpkg -S").arg(&path)),
        );
    }
}

/// Where modprobe reads its settings, the packages' own folder last.
const MODPROBE_DIRS: [&str; 4] =
    ["/etc/modprobe.d", "/run/modprobe.d", "/usr/local/lib/modprobe.d", "/usr/lib/modprobe.d"];

fn check_modprobe_config(ctx: &ScanCtx, col: &mut Collector) {
    let has_dpkg = ctx.sys.exists("/var/lib/dpkg/status");
    for dir in MODPROBE_DIRS {
        let files: Vec<String> =
            crate::modules::persistence::listed(ctx, col, dir).into_iter().map(|n| format!("{dir}/{n}")).collect();
        let owned = if has_dpkg { crate::pkgverify::owned_paths(ctx.sys, &files) } else { Default::default() };
        for path in files {
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            // kmod joins a line that ends in `\` with the next, and takes tabs as spaces
            for (lineno, line) in crate::modules::persistence::extra::joined_lines(&text) {
                let mut words = line.split_whitespace();
                let (Some(kind @ ("install" | "remove")), Some(_module)) = (words.next(), words.next()) else {
                    continue;
                };
                let command = words.collect::<Vec<_>>().join(" ");
                let issues = analyze_command(&command, ctx.cfg);
                let unowned = has_dpkg && !owned.contains(&path);
                let severity = match max_severity(&issues) {
                    Some(s) if s >= Severity::High => s,
                    _ if unowned => Severity::Medium,
                    _ => continue,
                };
                let t = line.trim();
                col.push(
                    Finding::new(severity, MODULE, "KERN-MODPROBE-CMD", format!("modprobe runs a command ({kind}) from {path}"))
                        .path(&path)
.evidence(format!("{path}:{lineno}: {t}"))
                        .about([format!("{path}: {t}")])
                        .description(if issues.is_empty() {
                            "modprobe runs this command as root when the module is loaded or removed (a USB stick put in loads modules). No installed package ships the file as it is; check that you wrote it.".to_string()
                        } else {
                            format!("modprobe runs this command as root when the module is loaded or removed. Suspicious: {}.", reasons(&issues))
                        })
                        .verify(Verify::cmd("cat").arg(&path))
                        .verify(Verify::cmd("dpkg -S").arg(&path)),
                );
            }
        }
    }
}
