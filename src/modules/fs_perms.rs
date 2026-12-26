//! fs_perms: SUID/SGID files and dangerous file permissions on local file systems.
//!
//! Virtual file systems are skipped both by path (/proc, /sys, /dev, /run...) and by the file
//! system a directory is on: only local ones are walked (see [`LocalDevices`]). A btrfs subvolume has
//! a device number of its own, so a directory is judged by the mount that covers it, not by its
//! device number alone; network and FUSE mounts that are left out are listed in a note.

use super::common::mode_string;
use super::{browsers, filemarks, homefiles};
use super::{Collector, ScanCtx};
use crate::finding::{Finding, Severity};
use crate::sys::SysRoot;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;

pub const MODULE: &str = "fs_perms";

pub const S_ISUID: u32 = crate::perms::SUID;
pub const S_ISGID: u32 = crate::perms::SGID;
pub const S_ISVTX: u32 = crate::perms::STICKY;

const LOCAL_FS: [&str; 17] = [
    "ext2", "ext3", "ext4", "xfs", "btrfs", "f2fs", "jfs", "reiserfs", "zfs", "vfat", "exfat", "ntfs", "ntfs3",
    "bcachefs", "nilfs2", "hfsplus", "ufs",
];

const SYSTEM_DIRS: [&str; 9] = ["/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib64", "/root", "/var/spool/cron"];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SuidEntry {
    pub path: String,
    pub mode: String,
    pub uid: u32,
    pub gid: u32,
    pub size: u64,
    pub mtime: i64,
    pub suid: bool,
    pub sgid: bool,
    pub sha256: Option<String>,
}

/// Which directories the walk goes into by the file system they are on. The device numbers of the
/// local mounts are known from the start; a directory on another device (a btrfs subvolume has a
/// device number of its own, and is not in the mount table unless it is mounted) is on the file
/// system of the mount that covers it, the one with the longest mount point that is a part of its
/// path. If that is a local file system, the walk goes in and the device is known from then on. A
/// network or FUSE mount is not walked, and is said so; a directory that no mount covers is a gap.
/// Only the mount table is asked: a file system is never asked about itself (`statfs` on a FUSE
/// mount would be a request to its program).
pub struct LocalDevices {
    mounts: Vec<crate::mounttable::Mount>,
    devs: std::cell::RefCell<HashSet<u64>>,
    /// (path, file system type) of what was not walked because it is not a local file system
    skipped: std::cell::RefCell<Vec<(String, String)>>,
    /// Directories on a device that no mount of the table covers.
    unknown: std::cell::RefCell<Vec<String>>,
}

/// Is this a file system on a local disk (the kinds the walk goes into)?
pub fn is_local_fs(kind: &str) -> bool {
    LOCAL_FS.contains(&kind)
}

/// Is this a network or FUSE file system, whose files are somebody else's to ask about?
fn is_remote_fs(kind: &str) -> bool {
    ["nfs", "cifs", "smb", "fuse", "ceph", "9p", "davfs", "afs", "glusterfs", "lustre"]
        .iter()
        .any(|p| kind.starts_with(p))
}

impl LocalDevices {
    /// `device_of(mount point)` is the device number of that mount point, `None` if it cannot be read.
    pub fn new(mounts: Vec<crate::mounttable::Mount>, device_of: impl Fn(&str) -> Option<u64>) -> LocalDevices {
        let devs = mounts.iter().filter(|m| is_local_fs(&m.kind)).filter_map(|m| device_of(&m.point)).collect();
        LocalDevices {
            mounts,
            devs: std::cell::RefCell::new(devs),
            skipped: std::cell::RefCell::new(Vec::new()),
            unknown: std::cell::RefCell::new(Vec::new()),
        }
    }

    /// Are there local file systems at all?
    pub fn any(&self) -> bool {
        !self.devs.borrow().is_empty()
    }

    /// Does the walk go into this directory (`path` as shown, on device `dev`)?
    pub fn admits(&self, path: &str, dev: u64) -> bool {
        if self.devs.borrow().contains(&dev) {
            return true;
        }
        match crate::mounttable::covering(&self.mounts, path) {
            Some(mount) if is_local_fs(&mount.kind) => {
                // a subvolume, or a mount that was made after the table was read: the same file system
                self.devs.borrow_mut().insert(dev);
                true
            }
            Some(mount) => {
                let mut skipped = self.skipped.borrow_mut();
                if !skipped.iter().any(|(p, _)| p == path) {
                    skipped.push((path.to_string(), mount.kind.clone()));
                }
                false
            }
            None => {
                self.unknown.borrow_mut().push(path.to_string());
                false
            }
        }
    }

    /// What was left out: the network and FUSE mounts, each with its type (the folders of memory
    /// and system file systems are left out by their paths and are not listed).
    pub fn left_out(&self) -> Vec<String> {
        let mut out: Vec<String> = self
            .skipped
            .borrow()
            .iter()
            .filter(|(_, kind)| is_remote_fs(kind))
            .map(|(path, kind)| format!("{path} ({kind})"))
            .collect();
        out.sort();
        out
    }

    /// Directories on a device that no mount covers: they were not walked, and nobody knows why.
    pub fn unknown(&self) -> Vec<String> {
        let mut out = self.unknown.borrow().clone();
        out.sort();
        out.dedup();
        out
    }
}

/// The gaps for directories on a device that no mount covers: one each for the first 20, and one
/// that says how many more and where.
pub fn unknown_gaps(unknown: &[String]) -> Vec<String> {
    let mut gaps: Vec<String> = unknown
        .iter()
        .take(20)
        .map(|path| format!("fs_perms: {path} was NOT CHECKED – it is on a device that the mount table does not show, so it is not known to be a local file system"))
        .collect();
    if unknown.len() > 20 {
        let rest: Vec<&str> = unknown[20..].iter().take(50).map(String::as_str).collect();
        gaps.push(format!(
            "fs_perms: {} more folders were NOT CHECKED, on devices that the mount table does not show: {}{}",
            unknown.len() - 20,
            crate::display::clip(&rest.join(", "), 1500),
            if unknown.len() - 20 > rest.len() {
                format!(" and {} more", unknown.len() - 20 - rest.len())
            } else {
                String::new()
            }
        ));
    }
    gaps
}

fn local_devices(ctx: &ScanCtx) -> Option<LocalDevices> {
    let devices =
        LocalDevices::new(crate::mounttable::read(ctx.sys), |point| ctx.sys.metadata(point).ok().map(|m| m.dev()));
    devices.any().then_some(devices)
}

/// Does the walk enter (or take) this entry: not an excluded path, not another file system.
fn walks_into(ctx: &ScanCtx, devs: Option<&LocalDevices>, root_dev: Option<u64>, e: &crate::sys::walk::Entry) -> bool {
    let cfg = ctx.cfg;
    let shown = ctx.sys.display(e.path());
    // /mnt and /media are walked while they are on the root's file system; what is mounted there
    // is not, whatever the whitelist says of them
    if in_dirs(&shown, &MOUNT_FOLDERS) {
        if cfg.is_fs_excluded_besides(&shown, &MOUNT_FOLDERS) {
            return false;
        }
        if e.file_type().is_dir() && e.metadata().ok().map(|m| m.dev()) != root_dev {
            return false;
        }
    } else if cfg.is_fs_excluded(&shown) {
        return false;
    }
    if let (Some(devs), true) = (devs, e.file_type().is_dir()) {
        if let Ok(m) = e.metadata() {
            if !devs.admits(&shown, m.dev()) {
                return false;
            }
        }
    }
    true
}

/// The folders where people mount disks: walked only on the root's file system.
const MOUNT_FOLDERS: [&str; 2] = ["/mnt", "/media"];

/// The mount points under /mnt and /media, as the mount table names them: left before they are
/// opened, since a network disk there that does not answer would hold the walk at the first
/// question about it (what is mounted there is not walked anyway).
fn mount_points_to_leave(ctx: &ScanCtx) -> HashSet<std::path::PathBuf> {
    crate::mounttable::read(ctx.sys)
        .into_iter()
        .filter(|m| in_dirs(&m.point, &MOUNT_FOLDERS))
        .map(|m| ctx.sys.path(&m.point))
        .collect()
}

fn in_dirs(path: &str, dirs: &[&str]) -> bool {
    dirs.iter().any(|d| path == *d || path.starts_with(&format!("{d}/")))
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let cfg = ctx.cfg;
    let devs = if ctx.sys.is_live() { local_devices(ctx) } else { None };
    if ctx.sys.is_live() && devs.is_none() {
        col.note("/proc/mounts could not be parsed – file systems are filtered by path only");
    }

    // the files with capabilities are collected by the checks of programs, here and in /tmp
    col.inventory.capabilities = Some(Default::default());
    let mut entries: Vec<SuidEntry> = Vec::new();
    let mut ww_count = 0usize;
    let mut ww_extra: Vec<String> = Vec::new();
    let mut errors = 0u64;
    let mut scanned = 0u64;
    let mut seen_roots = HashSet::new();
    let root_dev = ctx.sys.metadata("/").ok().map(|m| m.dev());
    let mount_points = mount_points_to_leave(ctx);

    for root in &cfg.fs_roots {
        let real_root = ctx.sys.path(root);
        if !seen_roots.insert(real_root.clone()) {
            continue;
        }
        let walker = ctx
            .sys
            .walk(&real_root)
            .keep_out_also(|path| mount_points.contains(path))
            .filter_entry(|e| walks_into(ctx, devs.as_ref(), root_dev, e));

        for entry in walker {
            let entry = match entry {
                Ok(e) => e,
                Err(_) => {
                    errors += 1;
                    continue;
                }
            };
            scanned += 1;
            let ft = entry.file_type();
            if ft.is_symlink() {
                continue;
            }
            let meta = match entry.metadata() {
                Ok(m) => m,
                Err(_) => {
                    errors += 1;
                    continue;
                }
            };
            let mode = meta.mode();
            let shown = ctx.sys.display(entry.path());
            if ft.is_file() && crate::perms::executable(mode) && !ctx.cfg.is_temp_path(&shown) {
                filemarks::check_capabilities(ctx, col, &shown, &entry, &meta);
            }
            if ft.is_file() || ft.is_dir() {
                filemarks::check_immutable(col, &shown, &entry);
            }

            if ft.is_file() && mode & (S_ISUID | S_ISGID) != 0 {
                let e = suid_entry(ctx.sys, &shown, entry.path(), &meta);
                judge_suid(ctx, &e, mode, cfg.is_suid_allowed(&shown), col);
                entries.push(e);
            }

            // world-writable files and folders in system locations
            if crate::perms::others_write(mode) && in_dirs(&shown, &SYSTEM_DIRS) {
                let dir_ok = ft.is_dir() && mode & S_ISVTX != 0;
                if (ft.is_file() || ft.is_dir()) && !dir_ok {
                    if ww_count < 50 {
                        ww_count += 1;
                        col.push(
                            Finding::new(Severity::High, MODULE, "FS-WORLD-WRITABLE", format!("World-writable {} in a system location: {shown}", if ft.is_dir() { "directory" } else { "file" }))
                                .evidence(format!("{shown} mode {} owner {}:{}", mode_string(mode), meta.uid(), meta.gid()))
                                .description("Every user can change this file or directory. In system locations that can be used to replace programs or configuration and gain root.")
                                .verify(Verify::cmd("stat").arg(&shown))
                                .verify(Verify::cmd("dpkg -S").arg(&shown)),
                        );
                    } else {
                        ww_extra.push(shown.clone());
                    }
                }
            }
        }
    }
    if !ww_extra.is_empty() {
        // the same rule and level as the 50 above, with every path left out as a subject
        let listed: Vec<&str> = ww_extra.iter().take(30).map(String::as_str).collect();
        let more = if ww_extra.len() > 30 { format!("\n… and {} more", ww_extra.len() - 30) } else { String::new() };
        col.push(
            Finding::new(Severity::High, MODULE, "FS-WORLD-WRITABLE", format!("{} more world-writable files or directories in system locations: not listed one by one", ww_extra.len()))
                .evidence(format!("{}{more}", listed.join("\n")))
                .about(ww_extra.iter())
                .description("The first 50 are listed one by one; these are the rest, of the same kind. Every user can change them. In system locations that can be used to replace programs or configuration and gain root.")
                .verify(Verify::cmd("stat").arg(&ww_extra[0])),
        );
    }
    if let Some(devs) = &devs {
        let remote = devs.left_out();
        if !remote.is_empty() {
            let shown: Vec<&str> = remote.iter().take(10).map(String::as_str).collect();
            col.note(format!(
                "fs_perms: network and FUSE file systems are not walked: {}{}",
                shown.join(", "),
                if remote.len() > 10 { format!(" and {} more", remote.len() - 10) } else { String::new() }
            ));
        }
        for gap in unknown_gaps(&devs.unknown()) {
            col.gap(gap);
        }
    }
    if errors > 0 {
        col.gap(format!(
            "{errors} files/directories could not be read during the file system walk{}",
            if ctx.privileged { "" } else { " (run as root)" }
        ));
    }

    // temporary folders are often memory file systems that the walk above skips
    for t in filemarks::check_temp_programs(ctx, col) {
        if !entries.iter().any(|e| e.path == t.path) {
            let e = suid_entry(ctx.sys, &t.path, &t.real, &t.meta);
            judge_suid(ctx, &e, t.meta.mode(), cfg.is_suid_allowed(&t.path), col);
            entries.push(e);
        }
    }
    let compared = filemarks::check_system_programs(ctx, col);
    filemarks::check_file_times(ctx, col, &compared);
    let homes: Vec<String> =
        super::persistence::home_dirs(ctx, &ctx.accounts).into_iter().map(|(_, _, home)| home).collect();
    homefiles::check_home_files(ctx, col, &homes);
    browsers::check_browsers(ctx, col, &homes);
    super::secrets::check_files(ctx, col, &homes);
    super::debianfs::check(ctx, col);
    check_sensitive_files(ctx, col);
    entries.sort_by(|a, b| a.path.cmp(&b.path));
    col.inventory.suid = entries;
    col.inventory.fs_files_scanned = scanned;
}

fn suid_entry(sys: &SysRoot, shown: &str, real: &std::path::Path, meta: &std::fs::Metadata) -> SuidEntry {
    // (a file the scan cannot read without root is `None`, as before: nothing is claimed about it)
    let sha256 = match crate::content::Content::of_file(sys, real, 256 * 1024 * 1024) {
        crate::content::Content::Unreadable if !crate::sys::is_root() && sys.is_live() => None,
        other => Some(other.encode()),
    };
    let mode = meta.mode();
    SuidEntry {
        path: shown.to_string(),
        mode: mode_string(mode),
        uid: meta.uid(),
        gid: meta.gid(),
        size: meta.size(),
        mtime: meta.mtime(),
        suid: mode & S_ISUID != 0,
        sgid: mode & S_ISGID != 0,
        sha256,
    }
}

fn judge_suid(ctx: &ScanCtx, e: &SuidEntry, mode: u32, whitelisted: bool, col: &mut Collector) {
    let kind = match (e.suid, e.sgid) {
        (true, true) => "SUID+SGID",
        (true, false) => "SUID",
        _ => "SGID",
    };
    let ev = format!(
        "{} {kind} mode {} owner {}:{} size {} sha256 {}",
        e.path,
        e.mode,
        e.uid,
        e.gid,
        e.size,
        e.sha256.as_deref().unwrap_or("?")
    );
    // the file as it is now: different content, owner or mode is not what was approved
    let about = format!(
        "{} sha256 {} mode {} owner {}:{}",
        e.path,
        e.sha256.as_deref().unwrap_or("(content not checked)"),
        e.mode,
        e.uid,
        e.gid
    );
    let verify = vec![
        Verify::cmd("stat").arg(&e.path),
        Verify::cmd("dpkg -S").arg(&e.path),
        Verify::cmd("debsums -s").output_of(Verify::cmd("dpkg -S").arg(&e.path).pipe(Verify::cmd("cut -d: -f1"))),
        Verify::cmd("sha256sum").arg(&e.path),
    ];

    if crate::perms::others_write(mode) {
        col.push(
            Finding::new(
                Severity::Critical,
                MODULE,
                "FS-SUID-WRITABLE",
                format!("World-writable {kind} file: {}", e.path),
            )
            .evidence(ev)
            .about([&about])
            .description("Anyone can overwrite a file that runs with elevated privileges – a direct path to root.")
            .verify_all(verify),
        );
        return;
    }
    let risky_place = ctx.cfg.is_temp_path(&e.path) || e.path.starts_with("/home/") || e.path.starts_with("/var/www/");
    if risky_place {
        col.push(
            Finding::new(Severity::Critical, MODULE, "FS-SUID-TEMP", format!("{kind} file in a suspicious location: {}", e.path))
                .evidence(ev)
                .about([&about])
                .description("SUID/SGID programs in /tmp, /dev/shm, home directories or web directories are a classic way for an attacker to keep root access.")
                .verify_all(verify),
        );
        return;
    }
    // before the whitelist: a wildcard entry (/opt/*/chrome-sandbox) must not excuse a shell that
    // someone copied to such a name
    // (a whitelisted file is looked at whoever owns it: the whitelist must not hide a shell)
    if e.suid && (e.uid == 0 || whitelisted) && filemarks::is_interpreter_file(ctx.sys, &e.path, e.sha256.as_deref()) {
        col.push(
            Finding::new(Severity::Critical, MODULE, "FS-SUID-SHELL", format!("SUID shell or interpreter: {}", e.path))
                .evidence(ev)
                .about([&about])
                .description("This program can run any command, and with SUID root it does so as root for every user. Debian never installs it that way; it is one of the most common backdoors. Remove the bit with chmod u-s and find out who set it.")
                .verify_all(verify),
        );
        return;
    }
    // a copy of a shell with SGID runs any command with its group's rights
    if e.sgid && filemarks::is_interpreter_file(ctx.sys, &e.path, e.sha256.as_deref()) {
        col.push(
            Finding::new(Severity::High, MODULE, "FS-SUID-SHELL", format!("SGID shell or interpreter: {}", e.path))
                .evidence(ev)
                .about([&about])
                .description("This program can run any command, and with SGID it does so with the rights of its group for every user. Debian never installs it that way. Remove the bit with chmod g-s and find out who set it.")
                .verify_all(verify),
        );
        return;
    }
    if whitelisted {
        // a built-in entry (a pattern or an exact path) covers whatever file has that name; a file
        // that no package owns, or whose content is not the package's, is looked at: under /opt
        // always, elsewhere whenever dpkg's records exist to ask. An entry of the person's own is
        // trusted as it is.
        if ctx.cfg.is_suid_allowed_by_builtin_only(&e.path)
            && (crate::exceptions::comes_from(&e.path, &[crate::exceptions::Origin::Opt])
                || !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty())
            && !crate::pkgverify::owned_paths(ctx.sys, std::slice::from_ref(&e.path)).contains(&e.path)
        {
            col.push(
                Finding::new(Severity::Medium, MODULE, "FS-SUID-UNKNOWN", format!("{kind} file not in the whitelist: {}", e.path))
                    .evidence(ev)
                    .about([&about])
                    .description("The file has SUID/SGID but no package owns it; it is excused only by an entry that comes with the scanner (such as /opt/*/chrome-sandbox or /usr/lib/chromium/chrome-sandbox). Programs unpacked by hand in /opt often ship such a helper, but anyone can give a file that name. Check where it came from, and add its exact path to allowed_suid yourself if it is yours.")
                    .verify_all(verify),
            );
        }
        return;
    }
    if e.suid && e.uid != 0 {
        col.push(
            Finding::new(
                Severity::High,
                MODULE,
                "FS-SUID-NONROOT",
                format!("SUID file owned by someone other than root: {}", e.path),
            )
            .evidence(ev)
            .about([&about])
            .description(
                "The program runs with another user's privileges. Check that it belongs to a package and is intended.",
            )
            .verify_all(verify),
        );
        return;
    }
    push_unknown_suid(ctx, e, (kind, ev, about), verify, col);
}

/// The finding of a SUID or SGID file that no list allows, at the level its package gives it.
fn push_unknown_suid(
    ctx: &ScanCtx,
    e: &SuidEntry,
    (kind, ev, about): (&str, String, String),
    verify: Vec<Verify>,
    col: &mut Collector,
) {
    // a SUID root file is asked of its package, when dpkg's records exist
    let verdict = (e.suid && !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty())
        .then(|| {
            crate::pkgverify::verify_paths(ctx.sys, std::slice::from_ref(&e.path), std::time::SystemTime::UNIX_EPOCH)
        })
        .and_then(|mut by_path| by_path.remove(&e.path));
    let sev = unknown_suid_severity(e.suid, verdict.as_ref());
    let why = match &verdict {
        Some(crate::pkgverify::Verdict::NotPackaged) => " No package installed it.",
        Some(crate::pkgverify::Verdict::Differs { .. }) => " Its content is not what its package installed.",
        _ => "",
    };
    col.push(
        Finding::new(sev, MODULE, "FS-SUID-UNKNOWN", format!("{kind} file not in the whitelist: {}", e.path))
            .evidence(ev)
            .about([&about])
            .description(format!("The file has SUID/SGID but is not among the known Debian default files.{why} Check that it comes from an installed package (dpkg -S) and otherwise add it to allowed_suid."))
            .verify_all(verify),
    );
}

/// How serious a SUID or SGID file is that no list allows, by what its package says (`None` when
/// dpkg's records cannot be asked): a SUID root file of no package, or changed, is High; a
/// package's unchanged file Medium; SGID alone Low.
pub fn unknown_suid_severity(suid: bool, verdict: Option<&crate::pkgverify::Verdict>) -> Severity {
    use crate::pkgverify::Verdict;
    match verdict {
        _ if !suid => Severity::Low,
        Some(Verdict::NotPackaged | Verdict::Differs { .. }) => Severity::High,
        _ => Severity::Medium,
    }
}

/// What is wrong with the rights of an account or sudo file: its owner, its mode, the group of the
/// password files (root or shadow), and an access list (`setfacl`) that lets another account read
/// the password files or write any of them. `acl` holds the list's entries (tag, rights, id), none
/// for a plain file; `shadow_gid` is the group shadow's number.
pub fn sensitive_file_problems(
    path: &str,
    (uid, gid, mode): (u32, u32, u32),
    acl: &[(u16, u16, u32)],
    shadow_gid: Option<u32>,
) -> Vec<(Severity, String)> {
    let secret = path == "/etc/shadow" || path == "/etc/gshadow";
    let mut out = Vec::new();
    if uid != 0 {
        out.push((Severity::Critical, "is not owned by root".to_string()));
    }
    let mask = if secret { 0o007 } else { 0o022 };
    if mode & mask != 0 {
        let (severity, what) = if secret {
            (Severity::High, "is readable or writable by everyone")
        } else {
            (Severity::Critical, "is writable by others than root")
        };
        out.push((severity, what.to_string()));
    }
    if secret && gid != 0 && Some(gid) != shadow_gid {
        out.push((Severity::High, format!("belongs to group {gid}, not root or shadow, whose members can read it")));
    }
    // the mask limits what named entries and the owning group get
    let limit = acl.iter().find(|(tag, _, _)| *tag == 0x10).map_or(7, |(_, rights, _)| *rights);
    for (tag, rights, id) in acl {
        let who = match *tag {
            0x02 if *id != 0 => format!("user {id}"),
            0x08 if *id != 0 && Some(*id) != shadow_gid => format!("group {id}"),
            _ => continue,
        };
        let rights = rights & limit;
        let (reads, writes) = (rights & 4 != 0, rights & 2 != 0);
        if writes {
            let severity = if secret { Severity::High } else { Severity::Critical };
            out.push((severity, format!("has an access list that lets {who} write to it")));
        } else if secret && reads {
            out.push((Severity::High, format!("has an access list that lets {who} read it")));
        }
    }
    out
}

/// The number of the group shadow, from /etc/group.
fn shadow_gid(sys: &SysRoot) -> Option<u32> {
    let text = sys.read_string("/etc/group").ok()?;
    text.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next() == Some("shadow")).then(|| fields.nth(1)?.parse().ok()).flatten()
    })
}

fn check_sensitive_files(ctx: &ScanCtx, col: &mut Collector) {
    let shadow = shadow_gid(ctx.sys);
    let mut paths: Vec<String> =
        ["/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers"].map(String::from).to_vec();
    paths.extend(ctx.sys.dir_names("/etc/sudoers.d").into_iter().map(|name| format!("/etc/sudoers.d/{name}")));
    for path in paths {
        let Ok(m) = ctx.sys.symlink_metadata(&path) else { continue };
        let acl = match ctx.sys.acl_of(&path, false) {
            crate::sys::Acl::Entries(entries) => entries,
            _ => Vec::new(),
        };
        let problems = sensitive_file_problems(&path, (m.uid(), m.gid(), m.mode()), &acl, shadow);
        let Some(severity) = problems.iter().map(|p| p.0).max() else { continue };
        let what: Vec<&str> = problems.iter().map(|p| p.1.as_str()).collect();
        let sudoers_file = path.starts_with("/etc/sudoers.d/");
        let mut finding = Finding::new(severity, MODULE, "FS-SENSITIVE-PERMS", format!("Wrong permissions on {path}"))
            .evidence(format!(
                "{path} mode {} owner {}:{}\n{}",
                mode_string(m.mode()),
                m.uid(),
                m.gid(),
                what.join("\n")
            ))
            .verify(Verify::cmd("stat").arg(&path))
            .verify(Verify::cmd("getfacl").arg(&path));
        if sudoers_file {
            finding = finding
                .description(format!(
                    "The file {}. A sudoers file that others than root can change gives full root access.",
                    what.join(", ")
                ))
                .verify("visudo -c");
        } else {
            finding = finding
                .path(&path)
                .description(format!("The file {}. The Debian default is root-owned and 0644 (passwd/group), 0640 root:shadow (shadow/gshadow) or 0440 (sudoers), without an access list.", what.join(", ")))
                .verify("dpkg --verify passwd sudo");
        }
        col.push(finding);
    }
}
