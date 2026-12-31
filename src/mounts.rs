//! Do a process's paths refer to the files they name?
//!
//! `/proc/<pid>/exe` and `/proc/<pid>/maps` show paths as seen in the process's own mount
//! namespace. On Debian any user can create a user namespace (`bwrap`, which Flatpak installs on
//! most desktops) and mount their own program at `/usr/bin/ssh-agent` inside it, so that every
//! path looks installed. The kernel still knows the real files: `stat` of `/proc/<pid>/exe` reaches
//! the file that runs, and every mapping has its device and inode. For processes outside the
//! host's mount namespace, these are compared with the files at the same paths on the host. A
//! Flatpak's files are elsewhere; they count when they belong to a system-wide Flatpak, which only
//! root can change.

use crate::sys::{read_found, SysRoot};
use serde::{Deserialize, Serialize};
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path};

/// Where system-wide Flatpaks are installed.
const SYSTEM_FLATPAK: &str = "/var/lib/flatpak";

/// Where Flatpak moves a version that was updated while it was running.
const REMOVED_FLATPAKS: &str = "/var/lib/flatpak/.removed";

/// The `statfs` type of btrfs, whose files show a different device in `maps` than in `stat`.
const BTRFS: u32 = 0x9123_683E;

/// A file as the kernel identifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileId {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
    pub mode: u32,
}

impl FileId {
    /// The file a system path leads to, found as every other lookup finds it: inside another root,
    /// and never in a user's FUSE file system.
    pub fn of(sys: &SysRoot, abs: &str) -> Option<FileId> {
        sys.metadata(abs).ok().map(FileId::from)
    }

    pub fn same(self, other: FileId) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }

    /// Only root can change it.
    pub fn only_roots(self) -> bool {
        self.uid == 0 && !crate::perms::group_or_others_write(self.mode)
    }

    /// Is this the device that `maps` names as (major, minor)?
    fn on_device(self, device: (u32, u32)) -> bool {
        (rustix::fs::major(self.dev), rustix::fs::minor(self.dev)) == device
    }
}

impl From<std::fs::Metadata> for FileId {
    fn from(m: std::fs::Metadata) -> FileId {
        FileId { dev: m.dev(), ino: m.ino(), uid: m.uid(), mode: m.mode() }
    }
}

/// An `O_PATH` handle (which opens nothing) on what process `pid` sees at `path`. The process
/// controls what is there, so the path is resolved from its root one component at a time without
/// following links: an absolute link would lead into the scanner's own files. The paths in `maps`
/// contain no links. (`openat2` would do this in one call, but systemd's `RestrictSUIDSGID=`, which
/// the nightly service sets, blocks it.)
pub fn find_in_process_root(sys: &SysRoot, pid: u32, path: &str) -> Option<File> {
    use rustix::fs::{Mode, OFlags};
    let step = OFlags::PATH | OFlags::CLOEXEC;
    // the kernel's link to the process's root: followed on the running system, resolved inside
    // another root
    // proc-unchecked: the caller checks the process after the whole examination
    let root = sys.find(format!("/proc/{pid}/root")).ok()?;
    if !root.metadata().is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let mut at: rustix::fd::OwnedFd = root.into();
    let mut names = Path::new(path).strip_prefix("/").ok()?.components().peekable();
    while let Some(component) = names.next() {
        let Component::Normal(name) = component else { return None };
        let folder = if names.peek().is_some() { OFlags::DIRECTORY } else { OFlags::empty() };
        at = rustix::fs::openat(&at, name, step | OFlags::NOFOLLOW | folder, Mode::empty()).ok()?;
    }
    Some(File::from(at))
}

/// Is `found` the file a mapping refers to? `maps` gives its device and inode.
pub fn is_the_mapped_file(found: &File, m: &Mapping) -> bool {
    let Some(file) = found.metadata().ok().map(FileId::from) else { return false };
    let btrfs = || rustix::fs::fstatfs(found).is_ok_and(|s| s.f_type as u32 == BTRFS);
    file.ino == m.inode && (file.on_device(m.device) || btrfs())
}

/// A process with its own mount namespace.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Mounts {
    /// The mount namespace, as the kernel names it.
    pub namespace: String,
    /// Made in a user namespace: whoever runs the process chose what is at each path.
    pub user_made: bool,
    /// The program belongs to a system-wide Flatpak.
    pub system_flatpak: bool,
    /// The program is what its sandbox claims, from a Flatpak installed for one user, whose files
    /// that user's programs can change.
    pub own_flatpak: bool,
    /// The path the program file claims, when it is not shown to be the file at that path.
    pub claimed: Option<String>,
    /// The host has its own file at that path, which the process's file impersonates.
    pub installed_here: bool,
    /// Where the process sees FUSE file systems mounted by users other than root; nothing there is
    /// touched (see [`SysRoot::walk`]).
    #[serde(default)]
    pub fuse: Vec<String>,
    /// The process's mount table could not be read in full: a FUSE file system may be mounted that
    /// it does not show, so nothing in the process's view is read.
    #[serde(default)]
    pub table_unknown: bool,
}

/// One executable mapping in a `/proc/<pid>/maps` listing.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Mapping<'a> {
    /// The address range, which names the entry in `/proc/<pid>/map_files`.
    pub range: &'a str,
    /// (major, minor) of the device the file is on.
    pub device: (u32, u32),
    pub inode: u64,
    pub path: &'a str,
}

/// The executable file mappings in a `/proc/<pid>/maps` listing.
pub fn executable_mappings(maps: &str) -> impl Iterator<Item = Mapping<'_>> {
    maps.lines().filter_map(|line| {
        // address perms offset dev inode path
        let mut fields = line.split_whitespace();
        let (range, rights, _, device, inode) =
            (fields.next()?, fields.next()?, fields.next()?, fields.next()?, fields.next()?);
        let (major, minor) = device.split_once(':')?;
        let device = (u32::from_str_radix(major, 16).ok()?, u32::from_str_radix(minor, 16).ok()?);
        let inode: u64 = inode.parse().ok().filter(|i| *i != 0)?;
        let path = &line[line.find('/')?..];
        rights.contains('x').then_some(Mapping { range, device, inode, path })
    })
}

/// Compare what process `pid` shows as its program (`exe`) with the real files. `None` when it
/// sees the same files as the host, which is true for nearly every process.
pub fn examine(sys: &SysRoot, pid: u32, exe: &str) -> Option<Mounts> {
    // proc-unchecked: the callers check the process after the whole examination
    examine_at(sys, pid, &format!("/proc/{pid}"), exe)
}

/// [`examine`], with the process's namespaces, mount table and program read from `dir`: its own
/// `/proc` folder, or that of a thread that still runs when the main thread has ended.
pub fn examine_at(sys: &SysRoot, pid: u32, dir: &str, exe: &str) -> Option<Mounts> {
    // proc-unchecked: pid 1, or the scanner itself
    let link = |who: &str, kind: &str| sys.read_link(format!("/proc/{who}/ns/{kind}"));
    // proc-unchecked: called from read_proc, whose final check covers it
    let its = |kind: &str| sys.read_link(format!("{dir}/ns/{kind}"));
    // without a namespace of our own to compare with (a test folder, a mounted disk) there is
    // nothing to compare
    let own = link("self", "mnt")?;
    let namespace = its("mnt").unwrap_or_default();
    // the scanner itself may run in a systemd sandbox, so PID 1's namespace also counts as the host's
    if namespace == own || link("1", "mnt").is_some_and(|host| host == namespace) {
        return None;
    }
    // a namespace that cannot be read counts as made by the user
    let user_made = its("user") != link("1", "user").or_else(|| link("self", "user"));
    let (table, state) = crate::sys::read_mount_table(
        // proc-unchecked: called from read_proc, whose final check covers it
        sys.find(format!("{dir}/mountinfo")).and_then(|found| crate::sys::read_found(&found)),
    );
    let table_unknown = state != crate::sys::TableState::Known;
    if table_unknown {
        sys.table_noted(&format!("the mount table of process {pid}"));
    }
    let fuse = crate::sys::user_fuse_mounts(&table).into_iter().map(|(point, _)| point).collect();
    let mut mounts = Mounts { namespace, user_made, fuse, table_unknown, ..Default::default() };
    judge_program_at(sys, pid, dir, exe, &mut mounts);
    Some(mounts)
}

/// Where in its file system a mount whose source is a Flatpak installation starts: the installation
/// under `/var/lib` (the file system may also start at `/var` or at `/var/lib`), or a user's own.
fn is_flatpak_install(root: &str) -> bool {
    ["/var/lib/flatpak/app/", "/lib/flatpak/app/", "/flatpak/app/"].iter().any(|at| root.starts_with(at))
        || root.contains("/.local/share/flatpak/app/")
}

/// Is `/app` in the mount table of this process (`/proc/<pid>/mountinfo`) a mount of a Flatpak
/// installation? The 4th field of a line is the place in the file system that the mount shows, the
/// 5th where it is mounted.
pub fn app_is_from_flatpak(sys: &SysRoot, pid: u32) -> bool {
    // proc-unchecked: the caller checks the process after, see ProcInfo::in_flatpak
    let Ok(found) = sys.find(format!("/proc/{pid}/mountinfo")) else { return false };
    let (table, state) = crate::sys::read_mount_table(crate::sys::read_found(&found));
    state == crate::sys::TableState::Known
        && table.lines().any(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields.get(4) == Some(&"/app") && fields.get(3).is_some_and(|root| is_flatpak_install(root))
        })
}

/// Work out what the program file of a process with its own mount namespace really is.
pub fn judge_program(sys: &SysRoot, pid: u32, exe: &str, mounts: &mut Mounts) {
    // proc-unchecked: the callers check the process after the whole examination
    judge_program_at(sys, pid, &format!("/proc/{pid}"), exe, mounts)
}

fn judge_program_at(sys: &SysRoot, pid: u32, dir: &str, exe: &str, mounts: &mut Mounts) {
    let (path, deleted) = match exe.strip_suffix(" (deleted)") {
        Some(path) => (path, true),
        None => (exe, false),
    };
    // a file in a user's FUSE file system is not queried, so nothing is known about it
    // proc-unchecked: called from read_proc, whose final check covers it
    let real = (!mounts.in_fuse(path)).then(|| FileId::of(sys, &format!("{dir}/exe"))).flatten();
    let here = here_at(sys, path);
    mounts.installed_here = here.is_some();
    if real.zip(here).is_some_and(|(a, b)| a.same(b)) {
        return;
    }
    // still running the file an upgrade replaced: a root-owned file, vouched for only by a
    // namespace root made or by being on the disk of the installed file
    let upgraded = deleted
        && real.is_some_and(|r| {
            r.uid == 0 && (!mounts.user_made || r.only_roots() && here.is_some_and(|h| h.dev == r.dev))
        });
    if upgraded {
        return;
    }
    let flatpak = real.and_then(|real| flatpak_file(sys, pid, path, real));
    match flatpak {
        Some(file) if file.starts_with(&format!("{SYSTEM_FLATPAK}/")) => mounts.system_flatpak = true,
        file => {
            mounts.own_flatpak = file.is_some_and(|f| f.contains("/.local/share/flatpak/"));
            mounts.claimed = Some(path.to_string());
        }
    }
}

/// Where on the host the file a Flatpak shows at `path` is, according to what the sandbox says
/// about itself. Only an answer that is exactly the file that runs is returned.
fn flatpak_file(sys: &SysRoot, pid: u32, path: &str, real: FileId) -> Option<String> {
    let mut info = String::new();
    read_found(&find_in_process_root(sys, pid, "/.flatpak-info")?)
        .ok()?
        .take(64 * 1024)
        .read_to_string(&mut info)
        .ok()?;
    let (key, rest) = match path.strip_prefix("/app/") {
        Some(rest) => ("app-path=", rest),
        None => ("runtime-path=", path.strip_prefix("/usr/")?),
    };
    let base = info.lines().skip_while(|l| l.trim() != "[Instance]").find_map(|l| l.strip_prefix(key))?;
    let mut places = vec![format!("{}/{rest}", base.trim_end_matches('/'))];
    // an update moves the running version out of the way
    if base.starts_with(SYSTEM_FLATPAK) {
        places.extend(
            sys.dir_names(REMOVED_FLATPAKS).into_iter().map(|old| format!("{REMOVED_FLATPAKS}/{old}/files/{rest}")),
        );
    }
    places.into_iter().find_map(|place| {
        // the real location, so that links or ".." cannot make a user's own folder look like the
        // system's
        let place = sys.canonicalize_real(&sys.path(place)).ok()?;
        sys.metadata_real(&place).ok().map(FileId::from).filter(|found| found.same(real)).map(|_| sys.display(&place))
    })
}

/// The host's file at a path.
fn here_at(sys: &SysRoot, path: &str) -> Option<FileId> {
    sys.metadata(path).ok().map(FileId::from)
}

impl Mounts {
    /// Does the process see this path inside a FUSE file system mounted by a user?
    pub fn in_fuse(&self, path: &str) -> bool {
        self.table_unknown || self.fuse.iter().any(|point| Path::new(path).starts_with(point))
    }

    /// Is the mapped file `m` of process `pid` the file its path names?
    pub fn maps_true(&self, sys: &SysRoot, pid: u32, m: &Mapping) -> bool {
        let (path, deleted) = match m.path.strip_suffix(" (deleted)") {
            Some(path) => (path, true),
            None => (m.path, false),
        };
        if self.in_fuse(path) {
            return false;
        }
        // root can open the mapped file itself
        // proc-unchecked: code_from_writable_places checks the process at its end
        if let Some(mapped) = FileId::of(sys, &format!("/proc/{pid}/map_files/{}", m.range)) {
            return self.rightly_at(sys, path, mapped, deleted);
        }
        if deleted {
            return false;
        }
        let here = here_at(sys, path);
        if here.is_some_and(|f| f.ino == m.inode && f.on_device(m.device)) {
            return true;
        }
        // the file the process sees at that path, if it is the mapped one
        let Some(seen) = find_in_process_root(sys, pid, path).filter(|f| is_the_mapped_file(f, m)) else {
            return false;
        };
        seen.metadata().is_ok_and(|f| self.rightly_at(sys, path, FileId::from(f), false))
    }

    /// May this file legitimately be at `path` for this process?
    fn rightly_at(&self, sys: &SysRoot, path: &str, file: FileId, deleted: bool) -> bool {
        let on_disk_of = |folder: &str| here_at(sys, folder).is_some_and(|f| f.dev == file.dev);
        here_at(sys, path).is_some_and(|here| here.same(file))
            // a Flatpak's own files, which only root can change
            || self.system_flatpak && file.only_roots() && on_disk_of(SYSTEM_FLATPAK)
            // replaced by an upgrade while the program was running
            || deleted && file.only_roots() && (on_disk_of("/usr") || on_disk_of(SYSTEM_FLATPAK))
    }
}
