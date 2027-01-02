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
    check_module_files(ctx, col);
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

/// The sysctl files systemd-sysctl applies at boot, in the order it applies them (by file name). A
/// file in `/usr/lib/sysctl.d` counts too; an unchanged one of a package says nothing later on.
/// Debian 13's systemd no longer reads `/etc/sysctl.conf` (release notes, 5.1.15): it is judged on
/// its own, unless a link in a sysctl.d folder leads to it.
fn sysctl_files(ctx: &ScanCtx, col: &mut Collector) -> Vec<String> {
    let mut by_name: BTreeMap<String, String> = BTreeMap::new();
    for dir in SYSCTL_DIRS {
        for name in ctx.sys.dir_names(dir).into_iter().filter(|n| n.ends_with(".conf")) {
            by_name.entry(name.clone()).or_insert_with(|| format!("{dir}/{name}"));
        }
    }
    let mut files: Vec<String> = by_name.into_values().collect();
    if files.len() > SYSCTL_FILES {
        col.note(format!("Kernel settings: only the first {SYSCTL_FILES} of {} sysctl files were read", files.len()));
        files.truncate(SYSCTL_FILES);
    }
    files
}

/// The names the scanner judges, to which a key with a wildcard is matched.
fn judged_keys() -> impl Iterator<Item = &'static str> {
    ["kernel.modprobe", "kernel.core_pattern", "kernel.hotplug"].into_iter().chain(BAD_VALUES.iter().map(|b| b.0))
}

/// The value each judged setting gets from a set of files read in order: (key, (file, line, value)).
/// A key with `*`, `?` or `[…]` sets every name it matches (`kernel.core_patter? = |/x`), but an
/// assignment without one wins over it whatever their order, as in systemd-sysctl.
fn applied(ctx: &ScanCtx, files: &[String]) -> BTreeMap<String, (String, usize, String)> {
    let mut plain: BTreeMap<String, (String, usize, String)> = BTreeMap::new();
    let mut globbed: BTreeMap<String, (String, usize, String)> = BTreeMap::new();
    for path in files {
        let Ok(text) = ctx.sys.read_string_max(path, SYSCTL_BYTES) else { continue };
        for (line, key, value) in sysctl_lines(&text) {
            if key.contains(['*', '?', '[']) {
                for name in judged_keys().filter(|name| crate::modules::persistence::ssh::glob_name_matches(&key, name))
                {
                    globbed.insert(name.to_string(), (path.clone(), line, value.clone()));
                }
            } else {
                plain.insert(key, (path.clone(), line, value));
            }
        }
    }
    for (key, set) in globbed {
        plain.entry(key).or_insert(set);
    }
    plain
}

/// Kernel settings that a sysctl file makes at the next start, judged like those set now. Only the
/// value that applies counts; an unchanged file of a package says nothing.
fn check_sysctl_files(ctx: &ScanCtx, col: &mut Collector) {
    let files = sysctl_files(ctx, col);
    let mut sets = vec![applied(ctx, &files)];
    // /etc/sysctl.conf on its own, unless the boot's files already reach it through a link
    let conf = "/etc/sysctl.conf";
    let real = |p: &str| ctx.sys.canonicalize_real(&ctx.sys.path(p)).ok();
    let reached = real(conf).is_some_and(|c| files.iter().any(|f| real(f).as_ref() == Some(&c)));
    if !reached {
        sets.push(applied(ctx, &[conf.to_string()]));
    }
    let found: Vec<(String, String, usize, String, Severity, &str)> = sets
        .into_iter()
        .flatten()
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
            .description(if path == "/etc/sysctl.conf" {
                format!("{why} This file sets it when sysctl -p or sysctl --system runs (Debian 13's systemd no longer reads it at boot).")
            } else {
                format!("{why} This file sets it every time the computer starts.")
            })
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

// ---------------------------------------------------------------- module files on the disk

/// The ends of a kernel module's file name, compressed or not.
const MODULE_SUFFIXES: [&str; 4] = [".ko", ".ko.xz", ".ko.zst", ".ko.gz"];
/// The most module files read for each kernel's folder (a Debian kernel has about 6,000).
const MODULE_FILES: usize = 100_000;
/// The most files reported one by one.
const MODULE_FINDINGS: usize = 40;
/// The most of a module file hashed to compare it with what DKMS built.
const MODULE_HASH: u64 = 256 * 1024 * 1024;

/// A module's name from its file name, as the kernel and modprobe write it (`-` as `_`).
fn module_name(file: &str) -> Option<String> {
    let name = crate::procinfo::basename(file);
    let stem = MODULE_SUFFIXES.iter().find_map(|end| name.strip_suffix(end))?;
    (!stem.is_empty()).then(|| stem.replace('-', "_"))
}

/// The modules that are loaded at boot by name: (module, the file and line that load it), from
/// /etc/modules and the modules-load.d folders.
fn boot_modules(ctx: &ScanCtx) -> BTreeMap<String, String> {
    let mut files = vec!["/etc/modules".to_string()];
    for dir in
        ["/etc/modules-load.d", "/run/modules-load.d", "/usr/local/lib/modules-load.d", "/usr/lib/modules-load.d"]
    {
        let names = ctx.sys.dir_names(dir);
        files.extend(names.into_iter().filter(|n| n.ends_with(".conf")).take(500).map(|n| format!("{dir}/{n}")));
    }
    let mut out = BTreeMap::new();
    for file in files {
        let Ok(text) = ctx.sys.read_string(&file) else { continue };
        for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])) {
            if let Some(name) = line.split_whitespace().next() {
                out.entry(name.replace('-', "_")).or_insert_with(|| format!("{file}: {line}"));
            }
        }
    }
    out
}

/// What DKMS built, by its own records: (kernel, file name) -> the file DKMS keeps
/// (`/var/lib/dkms/<module>/<version>/<kernel>/<arch>/module/<file>`).
fn dkms_built(ctx: &ScanCtx) -> BTreeMap<(String, String), String> {
    let mut out = BTreeMap::new();
    let top = ctx.sys.path("/var/lib/dkms");
    let walk = ctx.sys.walk(&top).max_depth(6).filter_map(|e| e.ok()).filter(|e| e.depth() == 6);
    for e in crate::modules::common::capped(ctx.sys, walk, 10_000, "/var/lib/dkms") {
        let path = ctx.sys.display(e.path());
        let parts: Vec<&str> = path.trim_start_matches("/var/lib/dkms/").split('/').collect();
        if let [_, _, kernel, _, "module", file] = parts.as_slice() {
            if module_name(file).is_some() {
                out.insert((kernel.to_string(), file.to_string()), path.clone());
            }
        }
    }
    out
}

/// Module files in /usr/lib/modules (and /lib/modules, when it is not the same folder) that no
/// package installed: High when a line in /etc/modules or modules-load.d loads it at boot, Medium
/// otherwise. A rootkit that hides from the module list still has its file and that line on the
/// disk. Modules that DKMS built (its own records in /var/lib/dkms, with the same content) and the
/// names in allowed_out_of_tree_modules are left out.
/// The module files in /usr/lib/modules (and /lib/modules, when it is not the same folder) that no
/// package installed: (kernel, path). The baseline keeps them too (`persistence`), so that a module
/// that is allowed by its name or built by DKMS is still seen when it changes.
pub(crate) fn unpackaged_module_files(ctx: &ScanCtx) -> Vec<(String, String)> {
    let mut seen = std::collections::BTreeSet::new();
    let mut files: Vec<(String, String)> = Vec::new();
    for top in ["/usr/lib/modules", "/lib/modules"] {
        let real = ctx.sys.path(top);
        if !seen.insert(ctx.sys.canonicalize_real(&real).unwrap_or(real.clone())) {
            continue;
        }
        for kernel in ctx.sys.dir_names(top) {
            let folder = ctx.sys.path(format!("{top}/{kernel}"));
            let walk = ctx.sys.walk(&folder).max_depth(12).filter_map(|e| e.ok()).filter(|e| e.file_type().is_file());
            let what = format!("{top}/{kernel}");
            for e in crate::modules::common::capped(ctx.sys, walk, MODULE_FILES, what) {
                let path = ctx.sys.display(e.path());
                if module_name(&path).is_some() {
                    files.push((kernel.clone(), path));
                }
            }
        }
    }
    if files.is_empty() {
        return files;
    }
    let paths: Vec<String> = files.iter().map(|(_, p)| p.clone()).collect();
    let owned = crate::pkgverify::owners(ctx.sys, &paths, crate::pkgverify::Check::Recorded);
    files.retain(|(_, p)| !owned.contains_key(p));
    files
}

fn check_module_files(ctx: &ScanCtx, col: &mut Collector) {
    let files = unpackaged_module_files(ctx);
    let (boot, dkms) = (boot_modules(ctx), dkms_built(ctx));
    let same = |a: &str, b: &str| {
        let of = |p: &str| crate::content::Content::of_file(ctx.sys, &ctx.sys.path(p), MODULE_HASH);
        let (a, b) = (of(a), of(b));
        a == b && a != crate::content::Content::Unreadable
    };
    let mut reported = 0;
    let mut more = 0;
    for (kernel, path) in &files {
        let Some(name) = module_name(path) else { continue };
        let loads = boot.get(&name);
        // a name of the scanner's own list is no proof: a module that is loaded at boot is told
        let known = ctx.cfg.is_out_of_tree_module_allowed(&name);
        if known && (loads.is_none() || !ctx.cfg.is_module_allowed_by_default_only(&name)) {
            continue;
        }
        let file = crate::procinfo::basename(path).to_string();
        if dkms.get(&(kernel.clone(), file)).is_some_and(|built| same(built, path)) {
            continue;
        }
        if reported == MODULE_FINDINGS {
            more += 1;
            continue;
        }
        reported += 1;
        let severity = if loads.is_some() && !known { Severity::High } else { Severity::Medium };
        let advice = if known {
            format!("Its name is one that drivers use ({name}), which anyone can give a file. If it is yours, add `{name}*` to allowed_out_of_tree_modules.")
        } else {
            "If it is yours, add its name to allowed_out_of_tree_modules.".to_string()
        };
        let how = loads
            .map_or_else(|| "nothing loads it by name at boot".to_string(), |line| format!("loaded at boot by {line}"));
        col.push(
            Finding::new(severity, MODULE, "KERN-MODULE-FILE", format!("A kernel module that no package installed: {name}"))
                .path(path)
                .evidence(format!("{path}\nno package installed it, and DKMS did not build it\n{how}"))
                .about([format!("{path} {how}")])
                .description(format!("A kernel module runs with all the rights there are. This one is on the disk without a package or DKMS behind it. Drivers built by hand look like this; so does a kernel rootkit, which hides itself from the list of loaded modules but needs its file and a line that loads it at every boot. {advice}"))
                .verify(Verify::cmd("modinfo").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path))
                .verify("dkms status 2>/dev/null"),
        );
    }
    if more > 0 {
        col.note(format!("kernel: {more} more kernel module file(s) of no package were not reported one by one"));
    }
}
