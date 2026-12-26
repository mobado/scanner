//! File checks beyond permissions (part of `fs_perms`): programs in temporary folders, file
//! capabilities, immutable files, file times, and system programs that differ from their package.

use super::common::{clip, mode_string};
use super::fs_perms::MODULE;
use super::{Collector, ScanCtx};
use crate::exceptions;
use crate::finding::{Finding, Severity};
use crate::pkgverify::{self, Verdict};
use crate::sys::SysRoot;
use crate::verify::Verify;
use crate::walk::Entry;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::time::SystemTime;

// ---------------------------------------------------------------- capabilities

const CAP_NAMES: [&str; 41] = [
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_fsetid",
    "cap_kill",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_linux_immutable",
    "cap_net_bind_service",
    "cap_net_broadcast",
    "cap_net_admin",
    "cap_net_raw",
    "cap_ipc_lock",
    "cap_ipc_owner",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_chroot",
    "cap_sys_ptrace",
    "cap_sys_pacct",
    "cap_sys_admin",
    "cap_sys_boot",
    "cap_sys_nice",
    "cap_sys_resource",
    "cap_sys_time",
    "cap_sys_tty_config",
    "cap_mknod",
    "cap_lease",
    "cap_audit_write",
    "cap_audit_control",
    "cap_setfcap",
    "cap_mac_override",
    "cap_mac_admin",
    "cap_syslog",
    "cap_wake_alarm",
    "cap_block_suspend",
    "cap_audit_read",
    "cap_perfmon",
    "cap_bpf",
    "cap_checkpoint_restore",
];

/// Capabilities that are enough to become root.
const ROOT_CAPS: [&str; 13] = [
    "cap_chown",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_fowner",
    "cap_setgid",
    "cap_setuid",
    "cap_setpcap",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_sys_ptrace",
    "cap_sys_admin",
    "cap_setfcap",
    "cap_bpf",
];

/// Programs that can run any command, so a root capability on them is a root shell.
const ANY_COMMAND: [&str; 24] = [
    "sh", "bash", "dash", "zsh", "ksh", "fish", "busybox", "python", "perl", "ruby", "php", "lua", "node", "awk",
    "gawk", "find", "vim", "vi", "nano", "tar", "env", "gdb", "socat", "openssl",
];

/// Does this program run any command it is given? ("python3.13" counts as "python".)
pub(crate) fn runs_any_command(path: &str) -> bool {
    let name = crate::procinfo::basename(path);
    let stem = name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.' || c == '-');
    ANY_COMMAND.contains(&name) || ANY_COMMAND.contains(&stem)
}

/// Is this file a shell or an interpreter, whatever it is called? By its name (as
/// [`runs_any_command`]), a script (`#!`), or content equal to a shell or interpreter the system
/// ships: a copy of bash named `chrome-sandbox` is still bash.
pub(crate) fn is_interpreter_file(sys: &SysRoot, path: &str, sha256: Option<&str>) -> bool {
    if runs_any_command(path) {
        return true;
    }
    if sys.open(path).is_ok_and(|file| crate::programs::starts_as(&file).1) {
        return true;
    }
    let Some(sha256) = sha256 else { return false };
    ["/usr/bin", "/bin", "/usr/sbin", "/sbin"].iter().any(|dir| {
        ANY_COMMAND.iter().any(|name| {
            let known = format!("{dir}/{name}");
            sys.exists(&known)
                && sys
                    .open(&known)
                    .ok()
                    .and_then(|f| sys.sha256_once(f, 256 * 1024 * 1024))
                    .is_some_and(|(sum, whole)| whole && sum == sha256)
        })
    })
}

/// Decode the `security.capability` attribute (struct vfs_cap_data) into capability names.
pub fn parse_capabilities(data: &[u8]) -> Vec<&'static str> {
    let word = |i: usize| -> u32 {
        data.get(i * 4..i * 4 + 4).and_then(|b| b.try_into().ok()).map(u32::from_le_bytes).unwrap_or(0)
    };
    let revision = word(0) >> 24;
    if revision == 0 || data.len() < 12 {
        return Vec::new();
    }
    let low = word(1) | word(2); // permitted | inheritable
    let high = if revision >= 2 { word(3) | word(4) } else { 0 };
    let bits = u64::from(low) | (u64::from(high) << 32);
    CAP_NAMES.iter().enumerate().filter(|(i, _)| bits & (1u64 << i) != 0).map(|(_, n)| *n).collect()
}

/// The capabilities of the file a walk found, read through its handle (so exactly that file, not
/// whatever is at its path now). `Ok(empty)` only when the file has no capability attribute, or its
/// file system has none; an attribute that cannot be read, or is not a valid one, is `Err`: that
/// is not the same as having no capabilities.
pub fn read_capabilities(found: &fs::File) -> Result<Vec<&'static str>, String> {
    use std::os::fd::AsRawFd;
    let mut buf = [0u8; 64];
    let same = format!("/proc/self/fd/{}", found.as_raw_fd());
    match rustix::fs::getxattr(same.as_str(), "security.capability", &mut buf[..]) {
        Ok(n) => {
            let data = buf.get(..n).unwrap_or_default();
            // vfs_cap_data: revision 1 (12 bytes), 2 (20) or 3 (24, with a namespace's root id)
            let revision = data.first_chunk::<4>().map(|w| u32::from_le_bytes(*w) >> 24);
            match (revision, n) {
                (Some(1), 12) | (Some(2), 20) | (Some(3), 24) => Ok(parse_capabilities(data)),
                _ => Err("its capability attribute is not a valid one".into()),
            }
        }
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Ok(Vec::new()),
        Err(e) => Err(format!("its capability attribute could not be read ({e})")),
    }
}

/// Is this capability one that gives root's power over the machine?
pub fn is_root_capability(name: &str) -> bool {
    ROOT_CAPS.contains(&name)
}

/// The capabilities the built-in entries of `allowed_capability_files` expect: (path or pattern,
/// capabilities). A file gets by on that entry only with these, or fewer, and only while a package
/// owns it and its content is what the package ships. `"*"` stands for any capability that is not
/// one of root's ([`ROOT_CAPS`]), for helpers whose exact set is not the same in every version.
const EXPECTED_CAPS: [(&str, &[&str]); 25] = [
    ("/usr/bin/ping", &["cap_net_raw"]),
    ("/usr/bin/fping", &["cap_net_raw"]),
    ("/usr/bin/mtr-packet", &["cap_net_raw"]),
    ("/usr/sbin/arping", &["cap_net_raw"]),
    ("/usr/bin/arping", &["cap_net_raw"]),
    ("/usr/bin/newuidmap", &["cap_setuid"]),
    ("/usr/bin/newgidmap", &["cap_setgid"]),
    ("/usr/bin/dumpcap", &["cap_net_admin", "cap_net_raw"]),
    ("/usr/bin/i3status", &["cap_net_admin"]),
    ("/usr/bin/kwin_wayland", &["cap_sys_nice"]),
    ("/usr/bin/gnome-shell", &["cap_sys_nice"]),
    ("/usr/bin/gnome-keyring-daemon", &["cap_ipc_lock"]),
    ("/usr/bin/sway", &["cap_sys_nice"]),
    ("/usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper", &["cap_net_bind_service", "cap_net_admin"]),
    ("/usr/lib/*/libexec/ksystemstats_intel_helper", &["*"]),
    ("/usr/lib/*/libexec/ksgrd_network_helper", &["cap_net_raw"]),
    ("/usr/lib/*/libexec/ksysguard/ksgrd_network_helper", &["cap_net_raw"]),
    ("/usr/lib/*/libexec/org_kde_powerdevil", &["*"]),
    ("/usr/lib/*/libexec/kf6/ksystemstats_intel_helper", &["*"]),
    ("/usr/lib/*/libexec/kf6/kdenetwork-filesharing", &["*"]),
    ("/usr/libexec/ksysguard/ksgrd_network_helper", &["cap_net_raw"]),
    ("/usr/lib/nmap/nmap", &["cap_net_raw", "cap_net_admin", "cap_net_bind_service"]),
    ("/usr/bin/rcp", &["cap_net_bind_service"]),
    ("/usr/bin/rsh", &["cap_net_bind_service"]),
    ("/usr/bin/rlogin", &["cap_net_bind_service"]),
];

/// Does the file have only the capabilities its built-in entry expects, and does a package own it
/// with the content the package ships (where dpkg has records to ask)?
fn as_expected(ctx: &ScanCtx, path: &str, caps: &[&str]) -> bool {
    let Some((_, expected)) = EXPECTED_CAPS.iter().find(|(pattern, _)| crate::config::glob_match(pattern, path)) else {
        return false;
    };
    let within =
        caps.iter().all(|c| if expected.contains(&"*") { !ROOT_CAPS.contains(c) } else { expected.contains(c) });
    if !within {
        return false;
    }
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return true;
    }
    matches!(
        pkgverify::verify_paths(ctx.sys, &[path.to_string()], SystemTime::UNIX_EPOCH).remove(path),
        Some(pkgverify::Verdict::Upgraded { .. } | pkgverify::Verdict::MatchesButNoUpgrade { .. })
    )
}

/// Capabilities that Debian's own packages give their programs: (program, package, capabilities).
/// They are expected only while the file is exactly what that package ships.
const PACKAGE_CAPS: [(&str, &str, &[&str]); 1] = [
    // the screen locker of suckless-tools guards itself against being killed
    ("/usr/bin/slock", "suckless-tools", &["cap_dac_override", "cap_sys_resource"]),
];

/// Does the file have only the capabilities its own, unchanged package gives it?
fn from_its_package(ctx: &ScanCtx, path: &str, caps: &[&str]) -> bool {
    let Some((_, package, _)) = PACKAGE_CAPS
        .iter()
        .find(|(program, _, expected)| *program == path && caps.iter().all(|c| expected.contains(c)))
    else {
        return false;
    };
    matches!(
        pkgverify::verify_paths(ctx.sys, &[path.to_string()], SystemTime::UNIX_EPOCH).remove(path),
        Some(pkgverify::Verdict::Upgraded { package: owner, .. } | pkgverify::Verdict::MatchesButNoUpgrade { package: owner }) if owner.split(':').next() == Some(*package)
    )
}

/// Assess one file that has capabilities.
pub fn judge_capabilities(ctx: &ScanCtx, path: &str, caps: &[&str], detail: &str, col: &mut Collector) {
    if caps.is_empty() {
        return;
    }
    let root_power = caps.iter().any(|c| ROOT_CAPS.contains(c));
    let risky_place = ctx.cfg.is_temp_path(path) || ["/home/", "/var/www/"].iter().any(|p| path.starts_with(p));
    let any_command = runs_any_command(path);
    let severity = if root_power && (any_command || risky_place) {
        Severity::Critical
    } else if risky_place {
        Severity::High
    } else if ctx.cfg.is_capability_allowed_by_person(path)
        || as_expected(ctx, path, caps)
        || from_its_package(ctx, path, caps)
    {
        // (an entry the person added holds for the file as it is; a built-in one for the
        // capabilities it expects, on a file its package ships)
        return;
    } else if root_power {
        Severity::High
    } else {
        Severity::Low
    };
    col.push(
        Finding::new(severity, MODULE, "FS-CAPABILITY", format!("File with special rights (capabilities): {path}"))
            .path(path)
.evidence(format!("{path} {} {detail}", caps.join(",")))
            .about(caps.iter().map(|cap| format!("{path}: {cap}")))
            .description(if root_power {
                "Capabilities give a program parts of root's power without SUID. These ones are enough to take over the machine, so they are a common hidden backdoor. If you do not know why the file has them, remove them with setcap -r."
            } else {
                "The program has extra rights (capabilities). Check that it comes from a package and is intended, then add it to allowed_capability_files."
            })
            .verify(Verify::cmd("/usr/sbin/getcap").arg(path).comment("package libcap2-bin"))
            .verify(Verify::cmd("dpkg -S").arg(path)),
    );
}

pub(crate) fn check_capabilities(ctx: &ScanCtx, col: &mut Collector, path: &str, entry: &Entry, meta: &fs::Metadata) {
    let caps = match read_capabilities(entry.handle()) {
        Ok(caps) => caps,
        Err(why) => {
            // an unchecked program is reported as such, never as one without capabilities
            col.gap(format!("{MODULE}: the capabilities of {path} were not checked: {why}"));
            return;
        }
    };
    if !caps.is_empty() {
        // kept for the baseline, which tells when they change
        if let Some(map) = col.inventory.capabilities.as_mut() {
            map.insert(path.to_string(), caps.join(","));
        }
        let detail = format!("mode {} owner {}:{}", mode_string(meta.mode()), meta.uid(), meta.gid());
        judge_capabilities(ctx, path, &caps, &detail, col);
    }
}

// ---------------------------------------------------------------- immutable files

const LOCK_DIRS: [&str; 7] = [
    "/etc",
    "/usr/bin",
    "/usr/sbin",
    "/usr/lib/systemd",
    concat!("/usr/lib/", crate::multiarch!(), "/security"),
    "/root",
    "/var/spool/cron",
];

/// Is this a place where an immutable file is worth knowing about?
pub fn lock_matters(path: &str) -> bool {
    path.contains("/.ssh/") || LOCK_DIRS.iter().any(|d| path.starts_with(&format!("{d}/")))
}

/// Does the file or folder a walk found have the immutable flag? It is opened through the walk's
/// handle, so exactly that object (a regular file or folder) is asked, never something put at its
/// path since. `Ok(false)` also for a file system without such flags; `Err` when it could not be
/// asked.
fn is_immutable(entry: &Entry) -> Result<bool, String> {
    use rustix::fs::{IFlags, Mode, OFlags};
    use std::os::fd::AsRawFd;
    let kind = entry.file_type();
    if !kind.is_file() && !kind.is_dir() {
        return Ok(false);
    }
    let same = format!("/proc/self/fd/{}", entry.handle().as_raw_fd());
    let file = rustix::fs::open(same.as_str(), OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())
        .map_err(|e| format!("it could not be opened ({e})"))?;
    match rustix::fs::ioctl_getflags(&file) {
        Ok(flags) => Ok(flags.contains(IFlags::IMMUTABLE)),
        Err(rustix::io::Errno::NOTTY | rustix::io::Errno::NOTSUP | rustix::io::Errno::INVAL) => Ok(false),
        Err(e) => Err(format!("its flags could not be read ({e})")),
    }
}

pub fn immutable_finding(path: &str) -> Finding {
    // some users make resolv.conf immutable on purpose, so their DNS setting is not overwritten
    let severity = if path == "/etc/resolv.conf" { Severity::Low } else { Severity::High };
    Finding::new(severity, MODULE, "FS-IMMUTABLE", format!("Locked (immutable) file: {path}"))
        .path(path)
.evidence(format!("{path} has the immutable attribute (chattr +i)"))
        .description("Not even root can change or delete the file until the lock is removed. Debian does not lock files; attackers do it so their keys, jobs and programs cannot be cleaned away. If you locked it yourself, hide this finding.")
        .verify(Verify::cmd("lsattr -d").arg(path))
        .verify(Verify::cmd("dpkg -S").arg(path))
}

pub(crate) fn check_immutable(col: &mut Collector, path: &str, entry: &Entry) {
    if !lock_matters(path) {
        return;
    }
    match is_immutable(entry) {
        Ok(true) => col.push(immutable_finding(path)),
        Ok(false) => {}
        // without root many such files cannot be opened, which says nothing; as root it is a gap
        Err(why) if crate::sys::is_root() => {
            col.gap(format!("{MODULE}: whether {path} is locked was not checked: {why}"))
        }
        Err(_) => {}
    }
}

// ---------------------------------------------------------------- programs in temporary folders

const TEMP_DEPTH: usize = 6;
const TEMP_LIMIT: usize = 50_000;
/// How many temporary folders with programs are listed one by one.
const TEMP_FOLDERS_SHOWN: usize = 40;

/// A program found in a temporary folder.
pub struct TempFile {
    pub path: String,
    pub real: std::path::PathBuf,
    pub meta: fs::Metadata,
}

/// Mount points that must not be walked (AppImages, portals, network shares).
fn foreign_mounts(ctx: &ScanCtx) -> HashSet<String> {
    crate::mounttable::read(ctx.sys)
        .into_iter()
        .filter(|m| m.kind.starts_with("fuse") || m.kind.starts_with("nfs") || m.kind == "cifs" || m.kind == "squashfs")
        .map(|m| m.point)
        .collect()
}

/// "ELF program", "script", or `None` for ordinary data.
pub(crate) fn program_kind(sys: &SysRoot, real: &Path) -> Option<&'static str> {
    let mut head = [0u8; 4];
    let n = sys.open_real(real).ok()?.read(&mut head).ok()?;
    if n == 4 && head == *b"\x7fELF" {
        Some("ELF program")
    } else if n >= 2 && head.starts_with(b"#!") {
        Some("script")
    } else {
        None
    }
}

/// Is this one of git's sample hooks, unchanged: `.../.git/hooks/NAME.sample` with exactly the bytes
/// of the template git installed? Git never runs those (only a hook without `.sample` runs), so
/// they are not programs in a temporary folder. One that differs from the template, or has no
/// template, still counts.
fn git_sample_hook(ctx: &ScanCtx, path: &str) -> bool {
    let Some((folder, name)) = path.rsplit_once('/') else { return false };
    if !folder.ends_with("/.git/hooks") || !name.ends_with(".sample") || name.contains('/') {
        return false;
    }
    let template = format!("{}/{name}", exceptions::GIT_HOOK_TEMPLATES);
    // templates are a few KiB: a larger file is not a template
    let most = 64 * 1024;
    match (ctx.sys.read_bytes_max(&template, most), ctx.sys.read_bytes_max(path, most)) {
        (Ok(packaged), Ok(here)) => !packaged.is_empty() && packaged == here,
        _ => false,
    }
}

/// Walk the temporary folders. Executable programs are reported (grouped per folder), and every
/// SUID/SGID or capability file is returned or assessed, also when /tmp is a memory file system
/// that the main walk skips.
pub(crate) fn check_temp_programs(ctx: &ScanCtx, col: &mut Collector) -> Vec<TempFile> {
    let skip = foreign_mounts(ctx);
    let mut special = Vec::new();
    let mut seen_roots = HashSet::new();
    // top folder below a temporary folder -> (severity, files)
    let mut groups: BTreeMap<String, (Severity, Vec<String>)> = BTreeMap::new();
    for root in &ctx.cfg.temp_dirs {
        let real_root = ctx.sys.path(root);
        let Ok(canonical) = ctx.sys.canonicalize_real(&real_root) else { continue };
        if !seen_roots.insert(canonical) {
            continue;
        }
        // each temporary folder has its own budget: a /tmp full of files must not hide /dev/shm
        let mut seen_files = 0usize;
        let walker =
            ctx.sys.walk(&real_root).max_depth(TEMP_DEPTH).filter_entry(|e| !skip.contains(&ctx.sys.display(e.path())));
        for entry in walker.filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            seen_files += 1;
            if seen_files > TEMP_LIMIT {
                col.gap(format!(
                    "temporary folders: only the first {TEMP_LIMIT} files in {root} were checked; the rest of {root} was NOT CHECKED"
                ));
                col.push(
                    Finding::new(Severity::Medium, MODULE, "SCAN-DIR-TOO-BIG", format!("A folder was not searched in full: {root}"))
                        .evidence(format!(
                            "{root} holds more than {TEMP_LIMIT} files; the scan checked the first {TEMP_LIMIT} of them and went on in the other temporary folders"
                        ))
                        .about([root.clone()])
                        .description("A temporary folder with this many files is not normal. Someone may have filled it so that a program hidden among the files is never reached. What is in the rest of the folder was not looked at.")
                        .verify(Verify::cmd("ls -f").arg(root).pipe(Verify::cmd("wc -l"))),
                );
                break;
            }
            let Ok(meta) = entry.metadata() else { continue };
            let path = ctx.sys.display(entry.path());
            let executable = crate::perms::executable(meta.mode());
            if executable {
                check_capabilities(ctx, col, &path, &entry, &meta);
            }
            if executable {
                // /run/user holds each desktop session's own files, so scripts there are ordinary;
                // git's sample hooks, which `git init` copies into every repository, never run,
                // since git skips hooks whose name ends in .sample
                let sample_hook = git_sample_hook(ctx, &path);
                if let Some(kind) = program_kind(ctx.sys, entry.path())
                    .filter(|k| !(root == "/run/user" && *k == "script") && !sample_hook)
                {
                    let below = path.strip_prefix(&format!("{root}/")).unwrap_or(&path);
                    let hidden = below.split('/').any(|part| part.starts_with('.'));
                    let severity = if root.ends_with("/shm") || (hidden && kind == "ELF program") {
                        Severity::High
                    } else if kind == "ELF program" {
                        Severity::Medium
                    } else {
                        Severity::Low
                    };
                    let top = format!("{root}/{}", below.split('/').next().unwrap_or(below));
                    let group = groups.entry(top).or_insert((severity, Vec::new()));
                    group.0 = group.0.max(severity);
                    group.1.push(format!(
                        "{path} ({kind}, mode {}, owner {}, {} bytes)",
                        mode_string(meta.mode()),
                        meta.uid(),
                        meta.size()
                    ));
                }
            }
            if meta.mode() & 0o6000 != 0 {
                special.push(TempFile { path, real: entry.path().to_path_buf(), meta });
            }
        }
    }
    // the most serious folders first (then by path): what a limit cuts is the least serious
    let mut groups: Vec<(String, (Severity, Vec<String>))> = groups.into_iter().collect();
    groups.sort_by(|a, b| b.1 .0.cmp(&a.1 .0).then_with(|| a.0.cmp(&b.0)));
    let omitted: Vec<(String, (Severity, Vec<String>))> = groups.split_off(groups.len().min(TEMP_FOLDERS_SHOWN));
    for (top, (severity, mut files)) in groups {
        files.sort();
        // every file, including those the evidence only counts
        let about: Vec<String> =
            files.iter().map(|f| f.rsplit_once(" (").map_or(f.as_str(), |(path, _)| path).to_string()).collect();
        let count = files.len();
        let more = count.saturating_sub(10);
        files.truncate(10);
        if more > 0 {
            files.push(format!("… and {more} more"));
        }
        col.push(
            Finding::new(severity, MODULE, "FS-TMP-EXEC", format!("Program file(s) in a temporary folder: {top}"))
                .evidence(clip(&files.join("\n"), 1500))
                .files(about.iter())
                .about(about)
                .description("Programs do not normally live in temporary folders. Installers and developers put them there for a short time; malware does it because everyone may write there. Check what created them (owner and time) before you delete anything.")
                .verify(Verify::cmd("ls -laR").arg(&top))
                .verify(Verify::cmd("find").arg(&top).fixed("-type f -perm /111 -exec file {} +")),
        );
    }
    if let Some(severity) = omitted.iter().map(|(_, (s, _))| *s).max() {
        // one finding for the rest, as serious as the most serious of them
        let folders: Vec<String> = omitted
            .iter()
            .take(30)
            .map(|(top, (_, files))| format!("{top} ({} file(s))", files.len()))
            .chain((omitted.len() > 30).then(|| format!("… and {} more folders", omitted.len() - 30)))
            .collect();
        let every_file: Vec<String> = omitted
            .iter()
            .flat_map(|(_, (_, files))| {
                files.iter().map(|f| f.rsplit_once(" (").map_or(f.as_str(), |(path, _)| path).to_string())
            })
            .collect();
        col.push(
            Finding::new(severity, MODULE, "FS-TMP-EXEC", format!("More temporary folders with programs: {} not listed one by one", omitted.len()))
                .evidence(clip(&folders.join("\n"), 1500))
                .files(every_file.iter())
                .about(every_file)
                .description(format!("{TEMP_FOLDERS_SHOWN} folders are listed one by one, the most serious first; these are the rest. The level is that of the most serious of them. Programs do not normally live in temporary folders: check what created them before you delete anything."))
                .verify(Verify::cmd("find").arg("/tmp").arg("/var/tmp").arg("/dev/shm").fixed("-type f -perm /111 -exec file {} +")),
        );
    }
    special
}

// ---------------------------------------------------------------- file times

const DAY: i64 = 86_400;

/// Folders in /etc where a backdated file would be hiding something.
const TIMED_ETC: [&str; 6] =
    ["/etc/cron", "/etc/systemd/system", "/etc/profile.d", "/etc/init.d", "/etc/ssh", "/etc/ld.so"];

/// Which package lists each requested file: path -> time the newest of the file lists that hold it
/// was written. The lists are the ones the scan's dpkg index has already read; only the lists of
/// packages that hold a requested file are looked at again, for their time.
pub fn package_times(ctx: &ScanCtx, wanted: &HashSet<String>) -> HashMap<String, i64> {
    let index = ctx.sys.dpkg_index();
    let mut written: HashMap<&str, Option<i64>> = HashMap::new();
    let mut out = HashMap::new();
    for path in wanted {
        // before the merged-/usr move, packages listed /bin and /sbin
        let old = path.strip_prefix("/usr").filter(|rest| rest.starts_with("/bin/") || rest.starts_with("/sbin/"));
        for key in std::iter::once(path.as_str()).chain(old) {
            for package in index.listed.get(key.trim_start_matches('/')).into_iter().flatten() {
                let time = *written.entry(package.as_ref()).or_insert_with(|| {
                    ctx.sys.metadata(format!("/var/lib/dpkg/info/{package}.list")).ok().map(|m| m.ctime())
                });
                if let Some(time) = time {
                    let latest = out.entry(path.clone()).or_insert(time);
                    *latest = (*latest).max(time);
                }
            }
        }
    }
    out
}

/// Settings files that a package's install script copies from a template, keeping its dates.
const TEMPLATES: [(&str, &str); 1] = [("/etc/ssh/sshd_config", "/usr/share/openssh/sshd_config")];

/// A settings file that is still what the package installed: `ucf`, which manages such files,
/// recorded its checksum, or it equals the unchanged template it was copied from. An old date is
/// then the package's own.
fn kept_copy(ctx: &ScanCtx, path: &str) -> bool {
    let Ok(data) = ctx.sys.read_bytes(path) else { return false };
    let sum: String = Md5::digest(&data).iter().map(|b| format!("{b:02x}")).collect();
    let recorded = ctx
        .sys
        .read_string("/var/lib/ucf/hashfile")
        .is_ok_and(|t| t.lines().any(|l| l.split_once("  ").is_some_and(|(s, p)| s == sum && p.trim() == path)));
    recorded
        || TEMPLATES.iter().filter(|t| t.0 == path).any(|(_, template)| {
            let unchanged = pkgverify::verify_paths(ctx.sys, &[template.to_string()], SystemTime::UNIX_EPOCH);
            matches!(unchanged.get(*template), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. }))
                && ctx.sys.read_bytes(template).is_ok_and(|t| t == data)
        })
}

/// How deep the sweep of /usr/lib and /usr/libexec goes.
const LIB_DEPTH: usize = 8;

/// Times that do not fit. A file's change time (ctime) is set by the kernel; its modification time
/// (mtime) can be set to anything with `touch`.
pub(crate) fn check_file_times(ctx: &ScanCtx, col: &mut Collector, already: &HashSet<String>) {
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return;
    }
    let mut files: Vec<(String, fs::Metadata)> = Vec::new();
    for dir in ["/usr/bin", "/usr/sbin", "/etc"] {
        let depth = if dir == "/etc" { 4 } else { 1 };
        for e in ctx.sys.walk(&ctx.sys.path(dir)).max_depth(depth).filter_map(|e| e.ok()) {
            if e.file_type().is_file() {
                if let Ok(m) = e.metadata() {
                    files.push((ctx.sys.display(e.path()), m));
                }
            }
        }
    }
    // the programs and libraries of /usr/lib and /usr/libexec, only for a package's file changed
    // after its installation (their times are not judged: unpacked trees keep old dates)
    let timed = files.len();
    for dir in ["/usr/lib", "/usr/libexec"] {
        for e in ctx.sys.walk(&ctx.sys.path(dir)).max_depth(LIB_DEPTH).filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy();
            let library = name.ends_with(".so") || name.contains(".so.");
            if e.file_type().is_file() {
                if let Ok(m) = e.metadata() {
                    if library || crate::perms::executable(m.mode()) {
                        files.push((ctx.sys.display(e.path()), m));
                    }
                }
            }
        }
    }
    let wanted: HashSet<String> = files.iter().map(|f| f.0.clone()).collect();
    let times = package_times(ctx, &wanted);
    let mut touched = Vec::new(); // packaged programs changed after their installation
    let mut odd: Vec<(Severity, String)> = Vec::new();
    for (at, (path, m)) in files.iter().enumerate() {
        let (modified, changed) = (m.mtime(), m.ctime());
        let program = crate::exceptions::is_under_usr(path);
        if at >= timed {
            if times.get(path).is_some_and(|installed| changed > installed + DAY) && !already.contains(path) {
                touched.push(path.clone());
            }
            continue;
        }
        match times.get(path) {
            Some(installed) => {
                if program && changed > installed + DAY && !already.contains(path) {
                    touched.push(path.clone());
                }
                if program && modified > changed + DAY {
                    odd.push((
                        Severity::Medium,
                        format!("{path}: modification time is later than the last change of the file"),
                    ));
                }
            }
            None => {
                let watched = program || TIMED_ETC.iter().any(|d| path.starts_with(d));
                // `touch -d` leaves whole seconds, and so do archives, so /etc needs both signs
                let backdated = changed - modified > 30 * DAY && (program || m.mtime_nsec() == 0);
                if modified > changed + DAY {
                    odd.push((
                        Severity::Low,
                        format!("{path}: modification time is later than the last change of the file"),
                    ));
                } else if watched && backdated && !(!program && kept_copy(ctx, path)) {
                    let severity = if m.mode() & 0o6000 != 0 { Severity::Medium } else { Severity::Low };
                    odd.push((
                        severity,
                        format!(
                            "{path}: not from a package, dated {} days before the file last changed",
                            (changed - modified) / DAY
                        ),
                    ));
                }
            }
        }
    }
    if !odd.is_empty() {
        odd.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        let severity = odd[0].0;
        let count = odd.len();
        let about: Vec<String> = odd.iter().map(|o| o.1.clone()).collect();
        let mut lines: Vec<String> = odd.into_iter().take(20).map(|o| o.1).collect();
        if count > 20 {
            lines.push(format!("… and {} more", count - 20));
        }
        col.push(
            Finding::new(severity, MODULE, "FS-TIMESTAMP", "Files in system folders with times that do not fit")
                .evidence(lines.join("\n"))
                .about(about)
                .description("Attackers set a file's date back so it looks old (timestomping). Copying or unpacking files with their old dates does the same, so check what each file is and when it really changed (Change: in stat).")
                .verify("stat <file>")
                .verify("dpkg -S <file>"),
        );
    }
    let mut verdicts: Vec<(String, Verdict)> =
        pkgverify::verify_paths(ctx.sys, &touched, SystemTime::UNIX_EPOCH).into_iter().collect();
    verdicts.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, verdict) in verdicts {
        if let Verdict::Differs { package } = verdict {
            col.push(
                Finding::new(Severity::Critical, MODULE, "FS-PACKAGE-CHANGED", format!("Program changed after installation and differs from its package: {path}"))
                    .path(&path)
.evidence(format!("{path}\npackage {package}: the file was changed after the package was installed, and its content does not match the package's checksum"))
                    .about([content_of(ctx, &path)])
                    .description("A program that apt installed has been rewritten since. Investigate, then reinstall the package.")
                    .verify(Verify::cmd("stat").arg(&path))
                    .verify(Verify::cmd("dpkg --verify").arg(package.split(':').next().unwrap_or(&package))),
            );
        }
    }
}

// ---------------------------------------------------------------- system programs

const SYSTEM_PROGRAMS: [&str; 32] = [
    "/usr/lib/systemd/systemd",
    "/usr/lib/systemd/systemd-logind",
    "/usr/lib/systemd/systemd-journald",
    "/usr/lib/systemd/systemd-udevd",
    "/usr/lib/polkit-1/polkitd",
    "/usr/bin/pkexec",
    "/usr/bin/newgrp",
    "/usr/bin/mount",
    "/usr/bin/su",
    "/usr/bin/sudo",
    "/usr/bin/login",
    "/usr/bin/passwd",
    "/usr/bin/ssh",
    "/usr/sbin/sshd",
    "/usr/lib/openssh/sshd-session",
    "/usr/lib/openssh/sshd-auth",
    "/usr/sbin/unix_chkpwd",
    "/usr/bin/ps",
    "/usr/bin/top",
    "/usr/bin/ls",
    "/usr/bin/ss",
    "/usr/bin/netstat",
    "/usr/bin/lsof",
    "/usr/bin/find",
    "/usr/bin/bash",
    "/usr/bin/dash",
    "/usr/bin/systemctl",
    "/usr/bin/journalctl",
    "/usr/sbin/cron",
    "/usr/bin/dpkg",
    "/usr/sbin/insmod",
    "/usr/bin/kmod",
];

/// The libraries (by the start of their names, in the multiarch folder) that logins and root's
/// programs load, whose content is always compared with the package's: a replaced one (Ebury's
/// libkeyutils, liblzma) steals passwords or opens a door.
pub(crate) const LOGIN_LIBRARIES: [&str; 21] = [
    "libpam.so",
    "libpam_misc.so",
    "libpamc.so",
    "libc.so.6",
    "ld-linux",
    "libkeyutils.so",
    "libcrypt.so",
    "libcrypto.so",
    "libssl.so",
    "libselinux.so",
    "libaudit.so",
    "libcap-ng.so",
    "libkrb5",
    "libgssapi_krb5.so",
    "libk5crypto.so",
    "libcom_err.so",
    "libz.so",
    "liblzma.so",
    "libzstd.so",
    "libsystemd.so",
    "libnss_",
];

/// Compare the programs attackers like to replace (and every PAM module) with the checksums their
/// packages ship. Returns the files that were compared.
pub(crate) fn check_system_programs(ctx: &ScanCtx, col: &mut Collector) -> HashSet<String> {
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return HashSet::new();
    }
    let is_file = |p: &str| ctx.sys.symlink_metadata(p).map(|m| m.is_file()).unwrap_or(false);
    let mut paths: Vec<String> = SYSTEM_PROGRAMS.iter().map(|p| p.to_string()).filter(|p| is_file(p)).collect();
    let pam_dir = concat!("/usr/lib/", crate::multiarch!(), "/security");
    paths.extend(
        ctx.sys
            .dir_names(pam_dir)
            .into_iter()
            .map(|n| format!("{pam_dir}/{n}"))
            .filter(|p| p.ends_with(".so") && is_file(p)),
    );
    // the libraries every login and root's programs go through
    let lib_dir = concat!("/usr/lib/", crate::multiarch!());
    let core = |n: &String| LOGIN_LIBRARIES.iter().any(|p| n.starts_with(p));
    paths.extend(
        ctx.sys.dir_names(lib_dir).into_iter().filter(core).map(|n| format!("{lib_dir}/{n}")).filter(|p| is_file(p)),
    );
    // systemd's own libraries and its executor, and sudo's plugins
    for (dir, wanted) in [
        ("/usr/lib/systemd", "libsystemd-"),
        (concat!("/usr/lib/", crate::multiarch!(), "/systemd"), "libsystemd-"),
        ("/usr/libexec/sudo", ""),
    ] {
        paths.extend(
            ctx.sys
                .dir_names(dir)
                .into_iter()
                .filter(|n| n.starts_with(wanted) && (n.ends_with(".so") || n.contains(".so.")))
                .map(|n| format!("{dir}/{n}"))
                .filter(|p| is_file(p)),
        );
    }
    if is_file("/usr/lib/systemd/systemd-executor") {
        paths.push("/usr/lib/systemd/systemd-executor".to_string());
    }
    let mut verdicts: Vec<(String, Verdict)> =
        pkgverify::verify_paths(ctx.sys, &paths, SystemTime::UNIX_EPOCH).into_iter().collect();
    verdicts.sort_by(|a, b| a.0.cmp(&b.0));
    for (path, verdict) in verdicts {
        match verdict {
            Verdict::Differs { package } => col.push(
                Finding::new(Severity::Critical, MODULE, "FS-SYSTEM-CHANGED", format!("System program differs from its package: {path}"))
                    .path(&path)
.evidence(format!("{path}\npackage {package}: the content does not match the checksum the package ships"))
                    .about([content_of(ctx, &path)])
                    .description("This program handles logins or shows what runs on the machine, and it is not the file Debian installed. A replaced version can steal passwords or hide an attacker. Investigate, then reinstall the package.")
                    .verify(Verify::cmd("dpkg --verify").arg(package.split(':').next().unwrap_or(&package)))
                    .verify(Verify::cmd("apt-get install --reinstall").arg(package.split(':').next().unwrap_or(&package))),
            ),
            Verdict::NotPackaged if path.starts_with(pam_dir) => col.push(
                Finding::new(Severity::High, MODULE, "FS-SYSTEM-UNPACKAGED", format!("PAM module that no package installed: {path}"))
                    .evidence(path.clone())
                    .about([content_of(ctx, &path)])
                    .description("PAM modules take part in every login. One that no package owns was copied there by hand or by a program outside apt; a malicious one can accept a secret password or record yours.")
                    .verify(Verify::cmd("dpkg -S").arg(&path))
                    .verify(Verify::cmd("grep -rn").arg(crate::procinfo::basename(&path)).fixed("/etc/pam.d")),
            ),
            _ => {}
        }
    }
    paths.into_iter().collect()
}

/// A file's path with a fingerprint of its content: a further change is reported again.
fn content_of(ctx: &ScanCtx, path: &str) -> String {
    format!(
        "{path} sha256 {}",
        ctx.sys.sha256_real(&ctx.sys.path(path), 256 * 1024 * 1024).unwrap_or_else(|| "(content not checked)".into())
    )
}
