//! The boot chain and disk health (part of `integrity`): boot options of the running and the
//! configured kernel, GRUB scripts, the kernel file against its package, and disk errors that
//! suggest damaged files.

use super::common::{analyze_command, capped, clip, max_severity, reasons};
use super::integrity::MODULE;
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::pkgverify::{owned_paths, verify_paths, Verdict};
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::os::unix::fs::MetadataExt;
use std::time::SystemTime;

/// The options of a kernel command line as the kernel splits them: at blanks, except inside double
/// quotes, which are removed (`systemd.run="/bin/sh -c id"` is one option).
fn kernel_words(line: &str) -> Vec<String> {
    let (mut out, mut word, mut quoted) = (Vec::new(), String::new(), false);
    for c in line.chars() {
        match c {
            '"' => quoted = !quoted,
            c if c.is_whitespace() && !quoted => {
                if !word.is_empty() {
                    out.push(std::mem::take(&mut word));
                }
            }
            c => word.push(c),
        }
    }
    if !word.is_empty() {
        out.push(word);
    }
    out
}

/// What systemd is told at start that runs a command, hands over a secret or starts without a
/// protection; or None.
fn systemd_option(key: &str, value: &str) -> Option<(Severity, &'static str)> {
    let unit = value.trim_end_matches(".target");
    Some(match key {
        "systemd.run" if !value.is_empty() => (Severity::High, "systemd runs this command at start"),
        "systemd.setenv"
            if ["LD_PRELOAD", "LD_AUDIT", "SYSTEMD_SULOGIN_FORCE"].contains(&value.split('=').next().unwrap_or("")) =>
        {
            (Severity::High, "sets a variable for every service that loads code or opens a root shell")
        }
        "systemd.set_credential" | "systemd.set_credential_binary" => {
            (Severity::High, "hands a password, key or setting to the services at start")
        }
        "systemd.mask" if value.split(',').any(|u| u.contains("apparmor") || u.contains("audit")) => {
            (Severity::High, "stops AppArmor or the audit log from starting")
        }
        // a unit started beside the normal ones: the root shells are the point of it
        "systemd.wants" | "rd.systemd.wants"
            if value
                .split(',')
                .any(|u| matches!(u.split('.').next(), Some("debug-shell" | "emergency" | "rescue"))) =>
        {
            (Severity::High, "starts a root shell without a password at start")
        }
        "systemd.wants" | "rd.systemd.wants" if !value.is_empty() => {
            (Severity::Medium, "starts this unit at every start, beside the normal ones")
        }
        "systemd.unit" | "rd.systemd.unit" if matches!(unit, "rescue" | "emergency") => {
            (Severity::Medium, "starts in a root shell for repairs")
        }
        _ => return None,
    })
}

/// Kernel options that weaken the system or take over the boot.
pub fn weakening_options(line: &str) -> Vec<(Severity, String)> {
    kernel_words(line)
        .iter()
        .filter_map(|word| {
            let word = word.trim_matches(|c| c == '"' || c == '\'');
            let (key, value) = word.split_once('=').unwrap_or((word, ""));
            let judged = match (key, value) {
                // the kernel starts this instead of systemd
                ("init", v)
                    if !["/sbin/init", "/usr/sbin/init", "/lib/systemd/systemd", "/usr/lib/systemd/systemd"]
                        .contains(&v) =>
                {
                    (Severity::High, "starts another program instead of systemd")
                }
                ("rdinit", _) => (Severity::High, "starts another program from the boot image"),
                ("apparmor", "0") | ("security", "none") => (Severity::High, "switches off AppArmor"),
                // another security module instead of AppArmor (or SELinux, which some choose)
                ("security", v) if !["apparmor", "selinux"].contains(&v) => {
                    (Severity::Medium, "starts another security module instead of AppArmor")
                }
                ("selinux", "0") => (Severity::Medium, "switches off SELinux"),
                ("module.sig_enforce", "0") => (Severity::Medium, "accepts unsigned kernel modules"),
                ("lockdown", "none") => (Severity::Medium, "switches off the kernel lockdown"),
                ("nokaslr", _) => (Severity::Medium, "switches off address randomisation"),
                ("mitigations", "off") => (Severity::Medium, "switches off protection against processor flaws"),
                ("audit", "0" | "off") => (Severity::Medium, "switches off the kernel's audit log"),
                // the Linux security modules to start: leaving AppArmor out disables it
                ("lsm", list) if !list.split(',').any(|m| m == "apparmor") => {
                    (Severity::High, "starts without AppArmor")
                }
                ("systemd.debug_shell" | "systemd.debug-shell", v) if !["0", "no", "false", "off"].contains(&v) => {
                    (Severity::High, "opens a root shell without a password on tty9")
                }
                ("intel_iommu" | "amd_iommu" | "iommu", "off") => (
                    Severity::Medium,
                    "switches off the IOMMU, so devices on Thunderbolt and other ports can read memory",
                ),
                ("kgdboc", v) if !v.is_empty() => (Severity::High, "opens the kernel debugger"),
                ("kgdbwait", _) => (Severity::High, "waits for a kernel debugger at start"),
                ("rd.break" | "break", _) => (Severity::High, "stops during the start with a root shell"),
                ("rd.shell", v) if v != "0" => (Severity::Medium, "gives a root shell when the start fails"),
                ("single", "") => (Severity::Medium, "starts in a root shell for repairs"),
                (key, value) if key.starts_with("systemd.") || key.starts_with("rd.systemd.") => {
                    systemd_option(key, value)?
                }
                _ => return None,
            };
            Some((judged.0, format!("{word}: {}", judged.1)))
        })
        .collect()
}

/// A shell value as the shell reads it: quoted and unquoted parts joined without their quotes
/// (`"quiet "'init=/bin/sh'`), `\"` as `"` inside double quotes, and the value ends at a blank, `;`,
/// `&` or `|` outside quotes, so a comment or a later command is no part of it. A variable stands
/// for words of its own (`"quiet apparmor=0"$EXTRA`), so it is read as a blank.
fn shell_value(value: &str) -> String {
    let (mut out, mut chars) = (String::new(), value.trim_start().chars().peekable());
    let variable = |chars: &mut std::iter::Peekable<std::str::Chars>, out: &mut String| {
        if chars.next_if_eq(&'{').is_some() {
            while chars.next().is_some_and(|c| c != '}') {}
        } else {
            while chars.next_if(|c| c.is_ascii_alphanumeric() || *c == '_').is_some() {}
        }
        out.push(' ');
    };
    while let Some(c) = chars.next() {
        match c {
            '\\' => out.extend(chars.next()),
            '\'' => out.extend(chars.by_ref().take_while(|&c| c != '\'')),
            '"' => {
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' if chars.peek().is_some_and(|n| matches!(n, '"' | '\\' | '$' | '`')) => {
                            out.extend(chars.next())
                        }
                        '$' if chars.peek().is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, '_' | '{')) => {
                            variable(&mut chars, &mut out)
                        }
                        c => out.push(c),
                    }
                }
            }
            '$' if chars.peek().is_some_and(|n| n.is_ascii_alphabetic() || matches!(n, '_' | '{')) => {
                variable(&mut chars, &mut out)
            }
            c if c.is_whitespace() || matches!(c, ';' | '&' | '|') => break,
            c => out.push(c),
        }
    }
    out
}

fn check_boot_options(ctx: &ScanCtx, col: &mut Collector) {
    // option -> where it appears
    let mut found: BTreeMap<String, (Severity, Vec<String>)> = BTreeMap::new();
    let mut add = |place: &str, line: &str| {
        for (severity, what) in weakening_options(line) {
            let entry = found.entry(what).or_insert((severity, Vec::new()));
            if !entry.1.iter().any(|p| p == place) {
                entry.1.push(place.to_string());
            }
        }
    };
    if let Ok(text) = ctx.sys.read_string("/proc/cmdline") {
        add("the running kernel (/proc/cmdline)", &text);
    }
    // the settings used by the next update of the boot menu or kernel
    let mut settings = vec!["/etc/default/grub".to_string()];
    settings.extend(
        ctx.sys
            .dir_names("/etc/default/grub.d")
            .into_iter()
            .filter(|n| n.ends_with(".cfg"))
            .map(|n| format!("/etc/default/grub.d/{n}")),
    );
    for path in settings {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        for line in text.lines().map(str::trim).filter(|l| l.starts_with("GRUB_CMDLINE_LINUX")) {
            add(&path, &shell_value(line.split_once('=').map(|(_, v)| v).unwrap_or("")));
        }
    }
    if let Ok(text) = ctx.sys.read_string("/etc/kernel/cmdline") {
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            add("/etc/kernel/cmdline", line);
        }
    }
    // the `options` of systemd-boot's entries
    for folder in ["/boot/loader/entries", "/efi/loader/entries"] {
        let names = ctx.sys.dir_names(folder);
        for name in capped(ctx.sys, names.into_iter().filter(|n| n.ends_with(".conf")), 200, folder) {
            let path = format!("{folder}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            for line in text.lines().map(str::trim) {
                if let Some(options) = line.strip_prefix("options").filter(|o| o.starts_with([' ', '\t'])) {
                    add(&path, options);
                }
            }
        }
    }
    match ctx.sys.read_string("/boot/grub/grub.cfg") {
        Ok(text) => {
            // Debian's recovery entries start with `single` on purpose
            let mut recovery = false;
            for line in text.lines().map(str::trim) {
                if line.starts_with("menuentry ") {
                    recovery = line.contains("(recovery mode)");
                }
                if line.starts_with("linux ") || line.starts_with("linux\t") {
                    let line = if recovery {
                        kernel_words(line).into_iter().filter(|w| w != "single").collect::<Vec<_>>().join(" ")
                    } else {
                        line.to_string()
                    };
                    add("/boot/grub/grub.cfg", &line);
                }
            }
        }
        Err(e) if e.is_permission_denied() => col.note("integrity: /boot/grub/grub.cfg can only be read as root"),
        Err(_) => {}
    }
    let Some(severity) = found.values().map(|f| f.0).max() else { return };
    let about: Vec<String> = found
        .iter()
        .flat_map(|(what, (_, places))| places.iter().map(move |place| format!("{what} in {place}")))
        .collect();
    let lines: Vec<String> =
        found.into_iter().map(|(what, (_, places))| format!("{what}\n  in {}", places.join(", "))).collect();
    col.push(
        Finding::new(severity, MODULE, "INT-BOOT-OPTIONS", "Kernel start options weaken the system")
            .evidence(clip(&lines.join("\n"), 900))
            .about(about)
            .description("Options on the kernel's command line switch protections off or change what starts. People set some for speed or hardware problems; an attacker uses them to get in at the next start.")
            .verify("cat /proc/cmdline")
            .verify("grep -r CMDLINE /etc/default/grub /etc/default/grub.d; cat /etc/kernel/cmdline; grep -n '^\\s*linux' /boot/grub/grub.cfg; grep -rs '^options' /boot/loader/entries /efi/loader/entries"),
    );
}

fn check_grub_scripts(ctx: &ScanCtx, col: &mut Collector) {
    // update-grub runs only the executable files in grub.d; notes and backups there do nothing
    let mut files: Vec<String> = ctx
        .sys
        .dir_names("/etc/grub.d")
        .into_iter()
        .map(|n| format!("/etc/grub.d/{n}"))
        .filter(|p| ctx.sys.metadata(p).map(|m| m.is_file() && crate::perms::executable(m.mode())).unwrap_or(false))
        .collect();
    files.push("/boot/grub/custom.cfg".into());
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let owned = owned_paths(ctx.sys, &files);
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if owned.contains(&path) {
            continue;
        }
        let issues: Vec<_> = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .flat_map(|l| analyze_command(l, ctx.cfg))
            .filter(|i| i.severity >= Severity::High)
            .collect();
        let severity = match max_severity(&issues) {
            Some(s) => s,
            None if has_dpkg && path.starts_with("/etc/grub.d/") => Severity::Medium,
            None => continue,
        };
        let why = if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) };
        col.push(
            Finding::new(
                severity,
                MODULE,
                "INT-GRUB-SCRIPT",
                format!("Boot menu script that no package installed: {path}"),
            )
            .evidence(path.clone())
            .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
            .description(format!(
                "GRUB runs these scripts as root when the boot menu is rebuilt and puts their output in the menu.{why}"
            ))
            .verify(Verify::cmd("cat").arg(&path)),
        );
    }
}

/// The installed kernel files against their packages' checksums.
fn check_kernel_files(ctx: &ScanCtx, col: &mut Collector) {
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return;
    }
    let kernels: Vec<String> = ctx
        .sys
        .dir_names("/boot")
        .into_iter()
        .filter(|n| n.starts_with("vmlinuz-") || n.starts_with("System.map-"))
        .map(|n| format!("/boot/{n}"))
        .filter(|p| ctx.sys.open(p).is_ok())
        .collect();
    let by_path = verify_paths(ctx.sys, &kernels, SystemTime::UNIX_EPOCH);
    crate::pkgverify::gap_unreadable(col, "bootchain", &by_path);
    let mut verdicts: Vec<(String, Verdict)> = by_path.into_iter().collect();
    verdicts.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, verdict) in verdicts {
        let (severity, title, text) = match &verdict {
            Verdict::Differs { package } => (
                Severity::Critical,
                format!("Kernel file differs from its package: {path}"),
                format!("package {package}: the content does not match"),
            ),
            Verdict::NotPackaged if path.contains("/vmlinuz-") => (
                Severity::Low,
                format!("Kernel that no package installed: {path}"),
                "no package owns this kernel".to_string(),
            ),
            _ => continue,
        };
        col.push(
            Finding::new(severity, MODULE, "INT-KERNEL-FILE", title)
                .path(&path)
.evidence(format!("{path}\n{text}"))
                .about([with_content(ctx, &path)])
                .description("The kernel controls everything on the machine. A changed one can hide anything; a kernel you built yourself also shows up here.")
                .verify(Verify::cmd("dpkg -S").arg(&path))
                .verify("dpkg --verify $(dpkg -S /boot/vmlinuz-* | cut -d: -f1)"),
        );
    }
}

/// Kernel messages that mean the disk or file system is failing.
pub fn disk_error_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<&'a str> {
    const SIGNS: [&str; 7] = [
        "I/O error",
        "EXT4-fs error",
        "BTRFS error",
        "XFS (",
        "Medium Error",
        "critical medium error",
        "Buffer I/O error",
    ];
    lines
        .filter(|l| SIGNS.iter().any(|s| l.contains(s)))
        // XFS also logs normal mounts
        .filter(|l| !l.contains("XFS (") || l.to_lowercase().contains("error") || l.to_lowercase().contains("corrupt"))
        .collect()
}

fn check_disk_errors(ctx: &ScanCtx, col: &mut Collector) {
    let mut evidence = Vec::new();
    for device in ctx.sys.dir_names("/sys/fs/ext4") {
        let count: u64 = ctx
            .sys
            .read_string(format!("/sys/fs/ext4/{device}/errors_count"))
            .ok()
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        if count > 0 {
            evidence.push(format!("ext4 on {device}: {count} recorded error(s)"));
        }
    }
    if ctx.sys.is_live() {
        if let Some(journalctl) = crate::external_tools::find_binary("journalctl") {
            let since = format!("--since=-{}days", ctx.cfg.log_days.max(1));
            let args = ["--no-pager", "-q", "-o", "short-iso", "-k", "-p", "err", "-n", "20000", since.as_str()];
            let answer = crate::external_tools::run_capture(&journalctl, &args, 60);
            if let Err(why) = answer.as_ref().map_err(|e| e.to_string()).and_then(|o| {
                if o.status == Some(0) && !o.cut && !o.timed_out {
                    Ok(())
                } else {
                    Err(o.reason())
                }
            }) {
                col.gap(format!("bootchain: the kernel's disk errors in the journal were not read ({why})"));
            }
            if let Some(o) = answer.ok().filter(|o| o.status == Some(0) && !o.cut && !o.timed_out) {
                let lines = disk_error_lines(o.stdout.lines());
                let more = lines.len().saturating_sub(8);
                evidence.extend(lines.iter().skip(more).map(|l| clip(l, 200)));
                if more > 0 {
                    evidence.push(format!("… and {more} earlier line(s)"));
                }
            }
        }
    }
    if evidence.is_empty() {
        return;
    }
    col.push(
        Finding::new(Severity::Low, MODULE, "INT-DISK-ERRORS", "The disk or file system reported errors")
            .evidence(evidence.join("\n"))
            .description("Failing hardware damages files and logs, which can look like tampering. Check the disk (SMART) before you blame an intruder, and keep a backup.")
            .verify("journalctl -k -p err --since=-28days")
            .verify("smartctl -H /dev/<disk>   # package smartmontools"),
    );
}

// ---------------------------------------------------------------- shim and GRUB on the EFI partition

/// The package files that a boot file on the EFI partition may be a copy of.
fn efi_originals(name: &str) -> Vec<String> {
    // "shimx64.efi" -> shim, x64
    let Some(stem) = name.strip_suffix(".efi") else { return Vec::new() };
    let Some((program, arch)) = ["x64", "aa64", "ia32"].iter().find_map(|a| stem.strip_suffix(a).map(|p| (p, *a)))
    else {
        return Vec::new();
    };
    let platform = match arch {
        "aa64" => "arm64-efi",
        "ia32" => "i386-efi",
        _ => "x86_64-efi",
    };
    let shim = |n: &str| vec![format!("/usr/lib/shim/{n}{arch}.efi.signed"), format!("/usr/lib/shim/{n}{arch}.efi")];
    // only the signed images are copied as they are; without them, grub-install builds an image
    // for this computer, which matches no package file
    let grub = |n: &str| vec![format!("/usr/lib/grub/{platform}-signed/{n}{arch}.efi.signed")];
    match program {
        "shim" | "mm" | "fb" => shim(program),
        "grub" => [grub("grub"), grub("gcd"), grub("grubnet")].concat(),
        "fwupd" => {
            vec![format!("/usr/lib/fwupd/efi/fwupd{arch}.efi.signed"), format!("/usr/lib/fwupd/efi/fwupd{arch}.efi")]
        }
        // the name the firmware starts when no entry says otherwise
        "boot" => [shim("shim"), grub("grub"), shim("fb")].concat(),
        _ => Vec::new(),
    }
}

/// The most boot files of other folders on the EFI partition that are recorded.
const OTHER_EFI_FILES: usize = 500;

/// The boot files (`.efi`) in the EFI partition's other folders (another system's, a firmware
/// updater's, one put there by hand), recorded in the baseline with their content, so that a new
/// or changed one is noticed. Unified kernel images in `Linux` are recorded with the persistence
/// checks. `efi_read` says the partition was read, so that a later baseline knows what was there.
fn record_other_efi_files(ctx: &ScanCtx, col: &mut Collector, esp: &str) {
    col.inventory.boot.insert("efi_read".into(), "yes".into());
    let others: Vec<String> = ctx
        .sys
        .dir_names(esp)
        .into_iter()
        .filter(|v| !["debian", "boot", "linux"].contains(&v.to_ascii_lowercase().as_str()))
        .map(|v| format!("{esp}/{v}"))
        .collect();
    let walk = others.iter().flat_map(|folder| {
        ctx.sys.walk(&ctx.sys.path(folder)).max_depth(4).filter_map(|e| e.ok()).filter(|e| {
            e.file_type().is_file() && e.file_name().to_string_lossy().to_ascii_lowercase().ends_with(".efi")
        })
    });
    for entry in capped(ctx.sys, walk, OTHER_EFI_FILES, format!("{esp} for boot files")) {
        let Some(hash) = ctx.sys.sha256_real(entry.path(), LARGE_READ) else { continue };
        col.inventory.boot.insert(format!("efi_file {}", ctx.sys.display(entry.path())), hash);
    }
}

/// Compare Debian's boot files on the EFI partition with the copies the packages installed.
fn check_efi_files(ctx: &ScanCtx, col: &mut Collector) {
    let Some(esp) = ["/boot/efi/EFI", "/efi/EFI", "/boot/EFI"].into_iter().find(|d| !ctx.sys.dir_names(d).is_empty())
    else {
        if ctx.sys.exists("/sys/firmware/efi") && !ctx.privileged {
            col.note("integrity: the EFI partition can only be read as root");
        }
        return;
    };
    record_other_efi_files(ctx, col, esp);
    let mut files = Vec::new();
    for vendor in ctx
        .sys
        .dir_names(esp)
        .into_iter()
        .filter(|v| v.eq_ignore_ascii_case("debian") || v.eq_ignore_ascii_case("boot"))
    {
        for name in ctx.sys.dir_names(format!("{esp}/{vendor}")) {
            if name.to_ascii_lowercase().ends_with(".efi") {
                files.push((
                    vendor.eq_ignore_ascii_case("boot"),
                    name.to_ascii_lowercase(),
                    format!("{esp}/{vendor}/{name}"),
                ));
            }
        }
    }
    let (mut changed, mut older, mut fallback, mut unknown) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (removable, name, path) in files {
        let Ok(data) = ctx.sys.read_whole(&path, LARGE_READ) else { continue };
        let originals: Vec<String> = efi_originals(&name).into_iter().filter(|o| ctx.sys.exists(o)).collect();
        // Windows also keeps its own loader under the standard name
        if originals.is_empty() {
            if !removable {
                // recorded in the baseline, so a later change is noticed
                col.inventory.boot.insert(
                    format!("efi_file {path}"),
                    Sha256::digest(&data).iter().map(|b| format!("{b:02x}")).collect(),
                );
                unknown.push(if name.starts_with("grub") {
                    format!("{path}: built on this computer by grub-install (no signed GRUB package), so there is no copy to compare with")
                } else {
                    format!("{path}: no package on this system has a copy to compare with")
                });
            }
            continue;
        }
        if originals.iter().any(|o| ctx.sys.read_whole(o, LARGE_READ).map(|d| d == data).unwrap_or(false)) {
            continue;
        }
        let written = |p: &str| ctx.sys.metadata(p).ok().and_then(|m| m.modified().ok());
        // a file older than the package's newest copy was simply not rewritten
        let newest = originals.iter().filter_map(|o| written(o)).max();
        let line = format!("{path} differs from {}", originals[0]);
        if removable {
            fallback.push(line);
        } else if written(&path).zip(newest).is_some_and(|(esp, package)| esp < package) {
            older.push(line);
        } else {
            changed.push(line);
        }
    }
    // the originals themselves must be what their packages ship
    let originals: Vec<String> = ["shimx64", "mmx64", "fbx64"]
        .iter()
        .map(|n| format!("/usr/lib/shim/{n}.efi.signed"))
        .chain(["/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed".to_string()])
        .filter(|p| ctx.sys.exists(p))
        .collect();
    let originals_found = verify_paths(ctx.sys, &originals, SystemTime::UNIX_EPOCH);
    crate::pkgverify::gap_unreadable(col, "bootchain", &originals_found);
    for (path, verdict) in originals_found {
        if let Verdict::Differs { package } = verdict {
            changed.push(format!("{path} differs from what package {package} ships"));
        }
    }
    for (severity, mut lines, title, text) in [
        (Severity::High, changed, "A boot file does not match its package", "These start before the operating system. A changed one can take over everything. Compare, then restore with: sudo apt install --reinstall shim-signed grub-efi-amd64-signed && sudo grub-install."),
        (Severity::Medium, older, "A boot file is older than the installed package", "The package was updated but the file on the EFI partition was not written again; sudo grub-install does that."),
        (Severity::Low, fallback, "The fallback boot file differs from the installed packages", "EFI/BOOT is started when no other entry works. It is often an old copy from the installation; grub-install --force-extra-removable refreshes it."),
        (Severity::Info, unknown, "Boot files without a package copy to compare with", "grub-install without Secure Boot support, firmware updaters and other tools put their own files here. The baseline remembers them, so a change is reported."),
    ] {
        if lines.is_empty() {
            continue;
        }
        lines.sort();
        // each file with a fingerprint of its content, so that a further replacement is noticed
        let about: Vec<String> = lines.iter().map(|line| with_content(ctx, line.split([' ', ':']).next().unwrap_or(line))).collect();
        col.push(
            Finding::new(severity, MODULE, "INT-EFI-FILE", title)
                .about(about)
                .evidence(lines.join("\n"))
                .description(text)
                .verify(Verify::cmd("sha256sum").arg(format!("{esp}/debian/*.efi")).fixed("/usr/lib/shim/*.signed /usr/lib/grub/*-signed/*.signed"))
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(format!("{esp}/debian")).arg(format!("{esp}/BOOT"))),
        );
    }
}

pub(crate) fn run(ctx: &ScanCtx, col: &mut Collector) {
    check_efi_files(ctx, col);
    check_boot_options(ctx, col);
    check_grub_scripts(ctx, col);
    check_kernel_files(ctx, col);
    check_disk_errors(ctx, col);
}

/// A file's path with a fingerprint of its content.
fn with_content(ctx: &ScanCtx, path: &str) -> String {
    format!(
        "{path} sha256 {}",
        ctx.sys.sha256_real(&ctx.sys.path(path), 256 * 1024 * 1024).unwrap_or_else(|| "(content not checked)".into())
    )
}
