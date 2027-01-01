//! Access to the system's files through a configurable root.
//!
//! On a real system the root is `/`. In tests and the self-test the root is a temporary directory
//! with made-up `/proc`, `/etc` and systemd files.
//!
//! Another root is treated like a `chroot`, also when its files were made by someone who wants the
//! scanner to read elsewhere:
//!
//! * every path is resolved inside it: `..` at the root stays at the root, and a path outside the
//!   root is refused;
//! * an absolute link target (`/etc/shadow`) means that path under the root, never the path on the
//!   host ([`SysRoot::resolve_link_target`] does the same for text);
//! * the kernel's own magic links (`/proc/self/root`, a process's open files) are not followed:
//!   they lead wherever the kernel says, which is outside any other root;
//! * the result of a lookup is checked to be under the root, so a folder moved away during the
//!   lookup cannot take the scanner outside it.

/// Debian's multiarch name of the architecture the scanner is built for: the folder of its libraries
/// and PAM modules under `/usr/lib` (`x86_64-linux-gnu` on amd64). A literal, for `concat!`.
#[cfg(target_arch = "x86_64")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "x86_64-linux-gnu"
    };
}
#[cfg(target_arch = "aarch64")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "aarch64-linux-gnu"
    };
}
#[cfg(target_arch = "x86")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "i386-linux-gnu"
    };
}
#[cfg(target_arch = "arm")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "arm-linux-gnueabihf"
    };
}
#[cfg(target_arch = "riscv64")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "riscv64-linux-gnu"
    };
}
#[cfg(target_arch = "powerpc64")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "powerpc64le-linux-gnu"
    };
}
#[cfg(target_arch = "s390x")]
#[macro_export]
macro_rules! multiarch {
    () => {
        "s390x-linux-gnu"
    };
}
#[cfg(not(any(
    target_arch = "x86_64",
    target_arch = "aarch64",
    target_arch = "x86",
    target_arch = "arm",
    target_arch = "riscv64",
    target_arch = "powerpc64",
    target_arch = "s390x"
)))]
compile_error!("add Debian's multiarch name of this architecture to src/sys/mod.rs");

/// See [`multiarch!`].
pub const MULTIARCH: &str = crate::multiarch!();

mod access;
pub mod dpkg_index;
pub mod mounttable;
mod unread;
pub mod walk;
pub use access::*;

use crate::error::{Result, ScanError};
use crate::walk::{Entry, Walk};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// The maximum part of a file read into memory, unless the caller asks for more. Anyone can create
/// a sparse file of any size that takes no disk space.
pub const READ_LIMIT: u64 = 16 * 1024 * 1024;

/// The limit for the few files that really are large: apt and dpkg records, logs, network tables
/// and boot programs.
pub const LARGE_READ: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SysRoot {
    root: PathBuf,
    shared: Arc<Shared>,
}

/// Why a package's file list is the only evidence that a file belongs to the package.
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub enum Unproven {
    /// The package records no checksum for it.
    NoChecksum,
    /// It is a link to a program for which the same holds, or that no package lists.
    LinksTo(String),
    /// dpkg knows no package of that name.
    NoSuchPackage,
}

/// The removals in the dpkg logs: (when, in nanoseconds since 1970, the package).
pub type Removals = Arc<Vec<(i128, String)>>;

/// How many bytes of files that root does not own a scan hashes in all. A user can make files of
/// any size almost for free (sparse files); without a total, enough of them would use up the whole
/// time the nightly service has. Files that root owns are never counted: only root can make those.
pub const HASH_BUDGET: u64 = 16 << 30;

#[derive(Debug)]
struct HashBudget {
    start: u64,
    left: u64,
    used: u64,
}

impl Default for HashBudget {
    fn default() -> Self {
        HashBudget { start: HASH_BUDGET, left: HASH_BUDGET, used: 0 }
    }
}

/// State shared by every copy of a [`SysRoot`].
#[derive(Debug, Default)]
struct Shared {
    /// User id -> (name, group ids), from the root's passwd and group files.
    people: OnceLock<BTreeMap<u32, (String, BTreeSet<u32>)>>,
    /// The root folder and its ancestors, as (device, inode).
    own_folders: OnceLock<Vec<(u64, u64)>>,
    log: Mutex<ReadLog>,
    /// Does the scanner run as root?
    root_runs: OnceLock<bool>,
    /// The FUSE file systems mounted by users, as last read from the root's mount table.
    fuse: Mutex<Option<(Instant, Arc<UserMounts>)>>,
    /// The last mount table read (the root's, or the running system's) was not read in full: a
    /// FUSE file system may be mounted that it does not show.
    table_trouble: std::sync::atomic::AtomicBool,
    /// The running system's own mount table, by mount id, as last read: the ids of every mount,
    /// and the user FUSE mounts among them.
    host_mounts: Mutex<Option<HostMounts>>,
    /// The root with every link in its own path resolved, as the kernel names the files in it.
    canonical_root: OnceLock<PathBuf>,
    /// Mount points of FUSE file systems mounted by root, by mount id (see `sys::unread`).
    fuse_points: Mutex<BTreeMap<u64, Option<String>>>,
    /// The removals in the dpkg logs, read once for a scan (see [`SysRoot::dpkg_removals`]).
    removals: Mutex<Option<Removals>>,
    removal_reads: std::sync::atomic::AtomicUsize,
    /// What a scan may still hash of files that root does not own (see [`HASH_BUDGET`]).
    hash_budget: Mutex<HashBudget>,
    /// Hashes made by [`SysRoot::sha256_once`], keyed by the file's state.
    hashes: Mutex<BTreeMap<(FileState, u64), String>>,
    /// The same for [`SysRoot::md5_once`], the checksum dpkg records.
    md5s: Mutex<BTreeMap<FileState, String>>,
    /// dpkg's records, read once per scan (see [`crate::dpkg_index`]).
    dpkg: Mutex<Option<Arc<crate::dpkg_index::DpkgIndex>>>,
    /// How much a packed file may unpack to; 0 is [`LARGE_READ`] (see [`SysRoot::set_packed_limit`]).
    packed_limit: std::sync::atomic::AtomicU64,
    /// How many times the index was built (for tests).
    dpkg_builds: std::sync::atomic::AtomicUsize,
    /// Files that only a package's file list claims, as noticed during the scan:
    /// path -> (the package, why the list is the only evidence).
    false_listings: Mutex<BTreeMap<String, (String, Unproven)>>,
    /// Searches of this scan that stopped at their limit, and notes of lower layers that have no
    /// collector at hand: the scan's honesty about what it did not look at. Kept here, with the
    /// system that is scanned, and not in a variable of a thread: a module that works in a thread of
    /// its own cannot lose them, and a scan starts with none (see [`SysRoot::forget_scan_notes`]).
    cut: Mutex<CutNotes>,
    /// What the checks built once for the scan and use again (the index of a home folder), by what
    /// they are, and where.
    memos: Mutex<Memos>,
}

/// What was built once for the scan: by what it is, and where.
type Memos = BTreeMap<(&'static str, PathBuf), Arc<dyn std::any::Any + Send + Sync>>;

/// What a scan noted about searches that stopped early.
#[derive(Debug, Default)]
struct CutNotes {
    /// The notes, as the report says them.
    notes: BTreeSet<String>,
    /// The same searches as (what, limit), for the finding about a folder a user controls.
    places: BTreeSet<(String, usize)>,
}

/// (device, inode, size, change time in seconds and nanoseconds)
type FileState = (u64, u64, u64, i64, i64);

/// FUSE file systems mounted by users other than root: (mount point, user id).
type UserMounts = Vec<(PathBuf, u32)>;

/// How much of a mount table was read: all of it, a part (cut at [`LARGE_READ`]), or none.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableState {
    /// All of it: a mount that is not in it is not there.
    Known,
    /// Cut: mounts may be missing.
    Incomplete,
    /// Not readable: nothing is known.
    Unavailable,
}

/// Read a mount table (`/proc/self/mountinfo`, `/proc/<pid>/mountinfo`) and say how much of it
/// there was. An empty table is no proof that there are no FUSE file systems: it may be a table
/// that could not be read.
pub fn read_mount_table(opened: io::Result<fs::File>) -> (String, TableState) {
    let Ok(file) = opened else { return (String::new(), TableState::Unavailable) };
    let mut bytes = Vec::new();
    if file.take(LARGE_READ + 1).read_to_end(&mut bytes).is_err() {
        return (String::new(), TableState::Unavailable);
    }
    let state = if bytes.len() as u64 > LARGE_READ {
        bytes.truncate(LARGE_READ as usize);
        TableState::Incomplete
    } else {
        TableState::Known
    };
    (String::from_utf8_lossy(&bytes).into_owned(), state)
}

/// Is the file system under this handle FUSE? Asked of the kernel (`fstatfs`). Only [`read_found`] asks, as
/// a guard that depends on no mount table: a FUSE file system that lets root in may answer with a
/// request to its program, so a step onto a mount is never decided by this.
pub fn is_fuse(file: &fs::File) -> bool {
    const FUSE_SUPER_MAGIC: u64 = 0x6573_5546;
    rustix::fs::fstatfs(file).is_ok_and(|s| s.f_type as u64 == FUSE_SUPER_MAGIC)
}

/// The running system's mounts: every id, and the user FUSE mounts by id (mount point, user id).
#[derive(Debug, Default)]
struct HostMounts {
    ids: BTreeSet<u64>,
    fuse: BTreeMap<u64, (String, u32)>,
    /// Ids still missing after the table was read again: mounts of another mount namespace (seen
    /// through `/proc/<pid>/root`), which this table never lists. Not read again for them.
    elsewhere: BTreeSet<u64>,
}

/// What reading left out, for the report (by system path).
#[derive(Debug, Default)]
pub struct ReadLog {
    /// Files larger than their reader's limit.
    pub cut: BTreeMap<String, Cut>,
    /// Files not read on behalf of a user who may not read them.
    pub refused: BTreeMap<String, Refusal>,
    /// Users' FUSE file systems that were skipped: mount point -> user.
    pub fuse: BTreeMap<String, String>,
    /// Mount tables that could not be read in full (the system's, or one of a process): where the
    /// table could not tell, a FUSE file system was not entered.
    pub tables: BTreeSet<String>,
    /// Files that changed while they were being hashed, twice: their checksum was not used.
    pub unsteady: BTreeSet<String>,
    /// Names that are not valid UTF-8, found by any folder listing or walk: the system path as
    /// shown (odd bytes as `\xNN`, see [`shown_name`]) -> the system path itself, to read it.
    pub odd_names: BTreeMap<String, PathBuf>,
    /// Folders with more names than a walk takes up ([`crate::walk::MAX_NAMES_PER_DIR`]), as shown.
    pub big_dirs: BTreeSet<String>,
    /// Files that could not be read to compare them with the checksum their package records: they
    /// were not counted as the package's.
    pub unread: BTreeSet<String>,
    /// Files that were not hashed because the scan's budget for files of users was used up.
    pub unhashed: BTreeSet<String>,
    /// Files that a package ships as regular files (it records a checksum for them) and that are
    /// links now: path -> package.
    pub replaced_by_link: BTreeMap<String, String>,
    /// Folders a walk did not enter because they lie deeper than [`crate::walk::MAX_DEPTH`], as shown.
    pub deep_dirs: BTreeSet<String>,
    /// Files that could not be read for another reason than that they are missing, as shown -> why
    /// (see `sys::unread`); at most [`UNREADABLE_KEPT`], the rest counted in `unreadable_more`.
    pub unreadable: BTreeMap<String, String>,
    pub unreadable_more: usize,
    /// FUSE file systems mounted by root whose files were not opened, by mount point as shown.
    pub root_fuse: BTreeSet<String>,
}

/// The most unreadable files a read log names; a user may make any number of them.
pub const UNREADABLE_KEPT: usize = 1000;

#[derive(Debug, Clone, Copy)]
pub struct Cut {
    /// How much was read.
    pub limit: u64,
    /// The end of the file was read (a log or history), not the start.
    pub end: bool,
    /// A user other than root controls what is at this path.
    pub by_person: bool,
}

#[derive(Debug, Clone)]
pub struct Refusal {
    /// The user who may not read the file, though they control where the path leads.
    pub user: String,
    pub through_link: bool,
}

impl Default for SysRoot {
    fn default() -> Self {
        SysRoot::live()
    }
}

impl SysRoot {
    /// The running system.
    pub fn live() -> Self {
        SysRoot::new("/")
    }

    /// Another root (such as a mounted disk or a test directory).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        SysRoot { root: root.into(), shared: Arc::default() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// True when scanning the running system: external tools and `ss` can be used, and processes
    /// can exit during the scan.
    pub fn is_live(&self) -> bool {
        self.root == Path::new("/")
    }

    /// Translate an absolute system path (`/proc/net/tcp`) to a real path under the root.
    pub fn path(&self, abs: impl AsRef<Path>) -> PathBuf {
        let abs = abs.as_ref();
        let rel = abs.strip_prefix("/").unwrap_or(abs);
        if rel.as_os_str().is_empty() {
            self.root.clone()
        } else {
            self.root.join(rel)
        }
    }

    /// Reverse translation: real path -> system path, for the report.
    pub fn display(&self, real: &Path) -> String {
        // a path shown as text loses the bytes that are not text: it is noted, so it is not lost
        // without a word
        if real.to_str().is_none() {
            self.note_odd_name(&self.system_path(real));
        }
        if self.is_live() {
            return real.display().to_string();
        }
        match real.strip_prefix(&self.root).or_else(|_| real.strip_prefix(self.canonical_root())) {
            Ok(rel) => format!("/{}", rel.display()),
            Err(_) => real.display().to_string(),
        }
    }

    /// The text of a regular file, at most [`READ_LIMIT`] bytes (see [`Self::read_bytes`]).
    pub fn read_string(&self, abs: impl AsRef<Path>) -> Result<String> {
        self.read_string_max(abs, READ_LIMIT)
    }

    /// [`Self::read_string`] for the few files that really are large.
    pub fn read_string_max(&self, abs: impl AsRef<Path>, limit: u64) -> Result<String> {
        let bytes = self.read_bytes_max(abs, limit)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The contents of a regular file, at most [`READ_LIMIT`] bytes: a larger file is cut and the
    /// cut is noted. `/dev/null`, which files are sometimes linked to, reads as empty. See
    /// [`Self::open`] for what is not read at all.
    pub fn read_bytes(&self, abs: impl AsRef<Path>) -> Result<Vec<u8>> {
        self.read_bytes_max(abs, READ_LIMIT)
    }

    /// [`Self::read_bytes`] with its own limit.
    pub fn read_bytes_max(&self, abs: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
        self.read_part(abs.as_ref(), limit, false).map(|(data, _)| data)
    }

    /// The last `limit` bytes of a file, for logs and histories, where the newest lines matter.
    pub fn read_tail(&self, abs: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
        self.read_part(abs.as_ref(), limit, true).map(|(data, _)| data)
    }

    /// The whole file, or an error: for data that is useless in part.
    pub fn read_whole(&self, abs: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
        let (data, cut) = self.read_part(abs.as_ref(), limit, false)?;
        if cut {
            let too_large = io::Error::new(io::ErrorKind::InvalidData, "larger than the scanner reads");
            return Err(ScanError::io(self.path(abs), too_large));
        }
        Ok(data)
    }

    /// (contents, whether the file was larger than `limit`)
    fn read_part(&self, abs: &Path, limit: u64, end: bool) -> Result<(Vec<u8>, bool)> {
        let p = self.path(abs);
        let read = || -> io::Result<(Vec<u8>, bool)> {
            let (found, by_person) = self.find_for_reading(&p)?;
            if is_dev_null(&found.metadata()?) {
                return Ok((Vec::new(), false));
            }
            let mut file = read_found(&found)?;
            // the size the file reports; kernel files report 0 or nonsense, so the limit is also
            // enforced while reading
            let size = file.metadata()?.len();
            if end && size > limit {
                file.seek(SeekFrom::Start(size - limit))?;
            }
            let mut data = Vec::with_capacity(size.min(limit) as usize);
            file.take(limit.saturating_add(1)).read_to_end(&mut data)?;
            let cut = size > limit || data.len() as u64 > limit;
            data.truncate(limit as usize);
            if cut {
                let shown = self.display(&p);
                self.log().cut.insert(shown, Cut { limit, end, by_person });
            }
            Ok((data, cut))
        };
        read().map_err(|e| {
            self.note_unreadable(&p, &e);
            ScanError::io(&p, e)
        })
    }

    /// Open a regular file for reading. Nothing but regular files is opened, and nothing on behalf
    /// of a user who could not read it themselves (see [`Self::find_for_reading`]). The caller
    /// sets a read limit.
    pub fn open(&self, abs: impl AsRef<Path>) -> io::Result<fs::File> {
        self.open_real(&self.path(abs))
    }

    /// [`Self::open`] for a real path under the root (from a walk).
    pub fn open_real(&self, real: &Path) -> io::Result<fs::File> {
        self.find_for_reading(real)
            .and_then(|(found, _)| read_found(&found))
            .inspect_err(|e| self.note_unreadable(real, e))
    }

    /// Open a regular file whose path a process named in its command line. In addition to the
    /// rules of [`Self::open`], only files that process's user (`user`) could read are opened, and
    /// no kernel files (some never end). Nothing is noted: what a process says is no reason to
    /// report on a file.
    pub fn open_named_by(&self, abs: impl AsRef<Path>, user: u32) -> io::Result<fs::File> {
        let way = self.walk_to(&self.path(abs), true)?;
        let target = Held::of(&way.found)?;
        let restricted = !self.is_live() || *self.shared.root_runs.get_or_init(is_root);
        // the users who control the path, as find_for_reading counts them, plus the process's user
        let choosers = way.choosers.iter().copied().filter(|&u| way.through_link || (u >= 1000 && u != 65534));
        for person in choosers.chain([user]).filter(|&u| u != 0 && restricted) {
            let (_, groups) = self.person(person);
            if !(way.folders.iter().all(|f| f.permits(person, &groups, 0o1)) && target.permits(person, &groups, 0o4)) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the process's user may not read this"));
            }
        }
        let place = self.display(&fs::read_link(format!("/proc/self/fd/{}", way.found.as_raw_fd()))?);
        if ["/proc/", "/sys/", "/dev/"].iter().any(|d| place.starts_with(d)) {
            return Err(unread::left_out(io::ErrorKind::InvalidInput, "one of the kernel's files"));
        }
        read_found(&way.found)
    }

    /// Open the regular file a process holds as one of its descriptors, on the running system:
    /// the kernel's link to exactly that file, even if it has been deleted.
    pub fn open_descriptor(&self, pid: u32, fd: u32) -> io::Result<fs::File> {
        // proc-unchecked: the only caller, ProcInfo::input, checks the process after it
        read_found(&self.find(format!("/proc/{pid}/fd/{fd}"))?)
    }

    /// An `O_PATH` handle on what a system path leads to, with no read permission check. On the
    /// running system the kernel follows every link, including its own magic links (a process's
    /// open files, `/proc/<pid>/map_files`); under another root the path is resolved inside it
    /// (see the module documentation).
    pub fn find(&self, abs: impl AsRef<Path>) -> io::Result<fs::File> {
        self.find_raw(&self.path(abs))
    }

    /// [`Self::find`] for a real path under the root, without the FUSE check, for the tables the
    /// FUSE check itself reads.
    fn find_raw(&self, real: &Path) -> io::Result<fs::File> {
        match self.confined() {
            None => find_file(real),
            Some(root) => Ok(follow(
                Some(root),
                self.inside(real)?,
                self.own_folders(),
                true,
                &|_| false,
                &|_| Some(false),
                &|| false,
            )?
            .found),
        }
    }

    /// The root, if it is not the host's own `/`; then every path is resolved inside it.
    fn confined(&self) -> Option<&Path> {
        (!self.is_live()).then(|| self.canonical_root())
    }

    fn canonical_root(&self) -> &Path {
        self.shared.canonical_root.get_or_init(|| fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone()))
    }

    /// The part of `real` below another root; a path outside it is refused.
    fn inside<'p>(&self, real: &'p Path) -> io::Result<&'p Path> {
        real.strip_prefix(&self.root)
            .or_else(|_| real.strip_prefix(self.canonical_root()))
            .map_err(|_| unread::left_out(io::ErrorKind::PermissionDenied, "outside the root the scanner was given"))
    }

    /// The SHA-256 of an open file, computed once per file state however often it is asked for:
    /// the hash of its first `max_bytes`, and whether that covers the whole file.
    ///
    /// The file's state is compared before and after reading; a file that changed meanwhile is read
    /// once more, and if it changes again it gets no hash (it is noted in the read log, see
    /// [`ReadLog::unsteady`]), since a checksum of a file in motion matches no version of it.
    pub fn sha256_once(&self, file: fs::File, max_bytes: u64) -> Option<(String, bool)> {
        let m = file.metadata().ok()?;
        let state = state_of(&m);
        let whole = m.len() <= max_bytes;
        // the hash of the first 16 MiB of a file is not the hash of its first 512 MiB: the cache
        // key holds how much was read
        let covered = m.len().min(max_bytes);
        if let Some(known) =
            self.shared.hashes.lock().unwrap_or_else(|broken| broken.into_inner()).get(&(state, covered))
        {
            return Some((known.clone(), whole));
        }
        // a file that root does not own is paid for from the scan's budget; when it is used up, the
        // file is not hashed, and noted
        if std::os::unix::fs::MetadataExt::uid(&m) != 0 {
            let mut budget = self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner());
            if budget.left < covered {
                drop(budget);
                if let Ok(place) = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())) {
                    self.log().unhashed.insert(self.display(&place));
                }
                return None;
            }
            budget.left -= covered;
            budget.used += covered;
        }
        let (hash, state) = self.steady(file, |reader| sha256_of(reader.take(max_bytes)))?;
        let whole = state.2 <= max_bytes;
        let covered = state.2.min(max_bytes);
        self.shared.hashes.lock().unwrap_or_else(|broken| broken.into_inner()).insert((state, covered), hash.clone());
        Some((hash, whole))
    }

    /// Run `hash` over `file` from its start, and again if the file changed while it was read. The
    /// result and the state the file had both before and after; `None` if it never held still or
    /// could not be read.
    fn steady<T>(&self, mut file: fs::File, hash: impl Fn(&mut fs::File) -> Option<T>) -> Option<(T, FileState)> {
        for _ in 0..2 {
            let before = file.metadata().ok()?;
            file.seek(SeekFrom::Start(0)).ok()?;
            let result = hash(&mut file);
            let after = file.metadata().ok()?;
            if same_content_state(&before, &after) {
                return Some((result?, state_of(&after)));
            }
        }
        let place = fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd())).ok()?;
        let shown = self.display(&place);
        self.log().unsteady.insert(shown);
        None
    }

    /// The MD5 of the file at this path, as dpkg records it, computed once per file state. `None`
    /// if it cannot be read or is larger than any packaged file (4 GiB).
    pub fn md5_once(&self, abs: &str) -> Option<String> {
        use md5::{Digest, Md5};
        const MOST: u64 = 4 << 30;
        let file = self.open(abs).ok()?;
        let key = state_of(&file.metadata().ok()?);
        if let Some(known) = self.shared.md5s.lock().unwrap_or_else(|broken| broken.into_inner()).get(&key) {
            return Some(known.clone());
        }
        let (sum, key) = self.steady(file, |file| {
            let mut reader = file.take(MOST + 1);
            let mut hasher = Md5::new();
            let (mut buf, mut total) = (vec![0u8; 64 * 1024], 0u64);
            loop {
                let n = reader.read(&mut buf).ok()?;
                if n == 0 {
                    break;
                }
                total += n as u64;
                hasher.update(&buf[..n]);
            }
            let sum: String = hasher.finalize().iter().map(|b| format!("{b:02x}")).collect();
            (total <= MOST).then_some(sum)
        })?;
        self.shared.md5s.lock().unwrap_or_else(|broken| broken.into_inner()).insert(key, sum.clone());
        Some(sum)
    }

    /// Note that only the file list of `package` claims the file at `path`.
    pub fn note_false_listing(&self, path: &str, package: &str, why: Unproven) {
        self.shared
            .false_listings
            .lock()
            .unwrap_or_else(|broken| broken.into_inner())
            .insert(path.to_string(), (package.to_string(), why));
    }

    /// The files noted by [`Self::note_false_listing`] since the last [`Self::take_false_listings`].
    pub fn false_listings(&self) -> BTreeMap<String, (String, Unproven)> {
        self.shared.false_listings.lock().unwrap_or_else(|broken| broken.into_inner()).clone()
    }

    /// Record that a search stopped at its limit, so that an incomplete scan does not look clean.
    pub fn note_cut_short(&self, what: &str, limit: usize) {
        let mut cut = self.shared.cut.lock().unwrap_or_else(|broken| broken.into_inner());
        cut.places.insert((what.to_string(), limit));
        cut.notes.insert(format!(
            "Incomplete: the search of {what} stopped at its limit of {limit}; the rest was not looked at"
        ));
    }

    /// How much a packed file may unpack to: [`LARGE_READ`], as for other large files.
    pub fn packed_limit(&self) -> u64 {
        match self.shared.packed_limit.load(std::sync::atomic::Ordering::Relaxed) {
            0 => LARGE_READ,
            limit => limit,
        }
    }

    /// A smaller limit, for tests.
    pub fn set_packed_limit(&self, limit: u64) {
        self.shared.packed_limit.store(limit, std::sync::atomic::Ordering::Relaxed);
    }

    /// Add a note for the report from code that has no collector at hand.
    pub fn note_incomplete(&self, note: String) {
        self.shared.cut.lock().unwrap_or_else(|broken| broken.into_inner()).notes.insert(note);
    }

    /// The notes about searches that stopped early, since the last call.
    pub fn take_cut_short(&self) -> Vec<String> {
        std::mem::take(&mut self.shared.cut.lock().unwrap_or_else(|broken| broken.into_inner()).notes)
            .into_iter()
            .collect()
    }

    /// The searches that stopped at their limit in a folder that a user controls (a home folder, the
    /// autostart and menu folders in it), since the last call: `(what, limit)`. A person, or a program
    /// running as that person, can fill such a folder so that what is hidden among the files is
    /// never reached, so it is more than a note.
    pub fn take_cut_user_places(&self) -> Vec<(String, usize)> {
        std::mem::take(&mut self.shared.cut.lock().unwrap_or_else(|broken| broken.into_inner()).places)
            .into_iter()
            .filter(|(what, _)| {
                let folder = what.split(" for ").next().unwrap_or(what);
                ["/home/", "/root/"].iter().any(|d| folder.starts_with(d))
                    || ["/autostart", "/share/applications", "/.config/", "/.local/"].iter().any(|d| folder.contains(d))
            })
            .collect()
    }

    /// What was built once for this scan under `kind` for `place`, built by `build` on the first
    /// ask. The lock is not held while it is built.
    pub fn memo<T: std::any::Any + Send + Sync>(
        &self,
        kind: &'static str,
        place: &Path,
        build: impl FnOnce() -> T,
    ) -> Arc<T> {
        let key = (kind, place.to_path_buf());
        let known = self.shared.memos.lock().unwrap_or_else(|broken| broken.into_inner()).get(&key).cloned();
        if let Some(found) = known.and_then(|any| any.downcast::<T>().ok()) {
            return found;
        }
        let built = Arc::new(build());
        self.shared.memos.lock().unwrap_or_else(|broken| broken.into_inner()).insert(key, built.clone());
        built
    }

    /// A scan starts with no notes and no memos of an earlier one on this system.
    pub fn forget_scan_notes(&self) {
        *self.shared.cut.lock().unwrap_or_else(|broken| broken.into_inner()) = CutNotes::default();
        self.shared.memos.lock().unwrap_or_else(|broken| broken.into_inner()).clear();
    }

    pub fn take_false_listings(&self) -> BTreeMap<String, (String, Unproven)> {
        std::mem::take(&mut *self.shared.false_listings.lock().unwrap_or_else(|broken| broken.into_inner()))
    }

    /// SHA-256 of a regular file as hex, when `max_bytes` covers all of it. `None` if it cannot be
    /// read, if it kept changing while it was read, or if it is larger than `max_bytes`: the hash
    /// of a part of a file is no hash of the file, and is not passed on as one (see
    /// [`Self::sha256_real_part`]).
    pub fn sha256_real(&self, real: &Path, max_bytes: u64) -> Option<String> {
        self.sha256_real_part(real, max_bytes).filter(|(_, whole)| *whole).map(|(hash, _)| hash)
    }

    /// [`Self::sha256_real`] that also gives a hash of the first `max_bytes` of a larger file, with
    /// whether it covers the whole file.
    pub fn sha256_real_part(&self, real: &Path, max_bytes: u64) -> Option<(String, bool)> {
        self.sha256_once(self.open_real(real).ok()?, max_bytes)
    }

    /// Is there something here that may be read: a file, or a folder to walk? Not on behalf of a
    /// user who could not read it. Call this before walking a folder whose own path may be a link.
    pub fn may_read(&self, abs: impl AsRef<Path>) -> bool {
        self.find_for_reading(&self.path(abs)).is_ok()
    }

    /// What reading left out since the last call.
    pub fn take_read_log(&self) -> ReadLog {
        std::mem::take(&mut *self.log())
    }

    /// The read log. Never call [`Self::display`] while holding it: display notes odd names in it.
    fn log(&self) -> std::sync::MutexGuard<'_, ReadLog> {
        self.shared.log.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Find what is at `real` for reading, and whether a user other than root controls the path.
    ///
    /// Root can read much that others cannot, and findings show lines of what was read. A user who
    /// links `~/.bashrc` to `/root/.bash_history` must not get root to read it for them. So every
    /// user who could control what is at the path must be able to read it themselves (pass every
    /// folder on the path and read the file, by owner, group, mode and access list), or it is not
    /// read and a note is added. Those users are the owners of folders on the path (such as a home
    /// folder's owner) and, where such a path continues through a link, also the service accounts
    /// among them. A service account's folder without a link is the system's own layout (`at`
    /// keeps everybody's jobs in a folder owned by `daemon`).
    fn find_for_reading(&self, real: &Path) -> io::Result<(fs::File, bool)> {
        let way = self.walk_to(real, true)?;
        let by_person = self.check_reading(way.folders.iter(), &way.choosers, way.through_link, &way.found, real)?;
        Ok((way.found, by_person))
    }

    /// May every user who controls the path to `found` read it themselves (see
    /// [`Self::find_for_reading`])? `Ok(true)`: a user other than root controls it, and may.
    fn check_reading<'h>(
        &self,
        folders: impl Iterator<Item = &'h Held> + Clone,
        choosers: &BTreeSet<u32>,
        through_link: bool,
        found: &fs::File,
        real: &Path,
    ) -> io::Result<bool> {
        // without root, the scanner reads nothing the user running it could not read anyway;
        // regular user ids start at 1000, and 65534 is "nobody"
        let choosers: Vec<u32> =
            choosers.iter().copied().filter(|&user| through_link || (user >= 1000 && user != 65534)).collect();
        if !choosers.is_empty() && (!self.is_live() || *self.shared.root_runs.get_or_init(is_root)) {
            let target = Held::of(found)?;
            // a folder must be both listable and passable
            let rights = if target.meta.is_dir() { 0o5 } else { 0o4 };
            for &user in &choosers {
                let (name, groups) = self.person(user);
                let may = folders.clone().all(|f| f.permits(user, &groups, 0o1))
                    && (is_dev_null(&target.meta) || target.permits(user, &groups, rights));
                if !may {
                    let shown = self.display(real);
                    self.log().refused.insert(shown, Refusal { user: name, through_link });
                    return Err(unread::left_out(
                        io::ErrorKind::PermissionDenied,
                        "whoever chose this path may not read what it leads to",
                    ));
                }
            }
        }
        Ok(!choosers.is_empty())
    }

    /// Open exactly the file a walk found (not whatever is at its path now) for reading, under the
    /// rules of [`Self::open`]: only a regular file, and only if every user who controls the path
    /// may read it, judged by the folders the walk passed. A link is followed by its path, as
    /// [`Self::open_real`] does.
    pub fn open_entry(&self, entry: &Entry) -> io::Result<fs::File> {
        if entry.path_is_symlink() {
            return self.open_real(entry.path());
        }
        let trail = entry.trail();
        self.check_reading(
            trail.folders().into_iter(),
            &trail.choosers,
            trail.through_link,
            entry.handle(),
            entry.path(),
        )
        .and_then(|_| read_found(entry.handle()))
        .inspect_err(|e| self.note_unreadable(entry.path(), e))
    }

    /// The start of a walk: a handle on the start itself (a link is not followed), its metadata and
    /// the path to it; and, if it is (or leads to) a folder, a handle on that folder and the trail
    /// to its contents.
    pub(crate) fn walk_start(&self, real: &Path) -> io::Result<StartFound> {
        let own = self.walk_to(real, false)?;
        let meta = own.found.metadata()?;
        let trail_of = |way: &Way| -> io::Result<Arc<Trail>> {
            let folders = way.folders.iter().map(|f| f.settled()).collect::<io::Result<Vec<Held>>>()?;
            Ok(Arc::new(Trail { up: None, folders, choosers: way.choosers.clone(), through_link: way.through_link }))
        };
        let trail = trail_of(&own)?;
        let folder = if meta.file_type().is_symlink() {
            match self.walk_to(real, true) {
                Ok(way) if way.found.metadata()?.is_dir() => {
                    let below = trail_of(&way)?;
                    let m = way.found.metadata()?;
                    Some((way.found.try_clone()?, self.trail_below(&below, &way.found, &m)))
                }
                _ => None,
            }
        } else if meta.is_dir() {
            Some((own.found.try_clone()?, self.trail_below(&trail, &own.found, &meta)))
        } else {
            None
        };
        Ok(StartFound { found: own.found, meta, trail, folder })
    }

    /// Did the walk step from `from` onto a user's FUSE mount at `to`? Asked by mount id, without a
    /// request to that file system (see [`mount_of`]).
    pub(crate) fn entered_user_fuse(&self, from: &fs::File, to: &fs::File) -> bool {
        let to = mount_of(to);
        to.is_some() && to != mount_of(from) && to.is_some_and(|id| self.user_fuse_mount(id) == Some(true))
    }

    /// The trail to the contents of `folder` (found by a walk at the end of `up`).
    pub(crate) fn trail_below(&self, up: &Arc<Trail>, folder: &fs::File, meta: &fs::Metadata) -> Arc<Trail> {
        let mut choosers = up.choosers.clone();
        if meta.uid() != 0 && !self.own_folders().contains(&(meta.dev(), meta.ino())) && !kernels(folder) {
            choosers.insert(meta.uid());
        }
        let held = Held { file: None, meta: meta.clone(), acl: OnceLock::from(access_list(folder)) };
        Arc::new(Trail { up: Some(up.clone()), folders: vec![held], choosers, through_link: up.through_link })
    }

    fn own_folders(&self) -> &[(u64, u64)] {
        self.shared.own_folders.get_or_init(|| {
            let root = self.canonical_root().to_path_buf();
            root.ancestors().filter_map(|a| fs::metadata(a).ok()).map(|m| (m.dev(), m.ino())).collect()
        })
    }

    /// A user's name and groups.
    fn person(&self, uid: u32) -> (String, BTreeSet<u32>) {
        let people = self.shared.people.get_or_init(|| {
            let text = |path: &str| {
                let mut text = String::new();
                if let Ok(file) = self.find(path).and_then(|f| read_found(&f)) {
                    let _ = file.take(READ_LIMIT).read_to_string(&mut text);
                }
                text
            };
            people_of(&text("/etc/passwd"), &text("/etc/group"))
        });
        people.get(&uid).cloned().unwrap_or_else(|| (uid.to_string(), BTreeSet::new()))
    }

    /// [`follow`], skipping the FUSE file systems mounted by users.
    fn walk_to(&self, real: &Path, follow_last: bool) -> io::Result<Way> {
        let fuse = self.user_fuse();
        let keep_out = |path: &Path| self.leave_alone(&fuse, path);
        let mounted = |id: u64| self.user_fuse_mount(id);
        // the tables were read just above; when one could not tell, FUSE is not entered at all
        let cautious = || self.shared.table_trouble.load(std::sync::atomic::Ordering::SeqCst);
        match self.confined() {
            None => follow(None, real, self.own_folders(), follow_last, &keep_out, &mounted, &cautious),
            Some(root) => {
                follow(Some(root), self.inside(real)?, self.own_folders(), follow_last, &keep_out, &mounted, &cautious)
            }
        }
    }

    // A FUSE file system is a program: it decides what each request returns, and when. Root is
    // refused at once by a FUSE mount of another user, unless /etc/fuse.conf has
    // `user_allow_other`; then the user can let root in and never reply, and nothing makes the
    // kernel give up. So the scanner never sends such requests. The mounts are taken from the
    // kernel's own table: even `fstatfs` would be a request to the program.

    fn user_fuse(&self) -> Arc<UserMounts> {
        let mut cache = self.shared.fuse.lock().unwrap_or_else(|broken| broken.into_inner());
        match &*cache {
            // read again regularly: a mount may appear during the scan (and every step onto another
            // mount is checked by its id as well, see `user_fuse_mount`)
            Some((when, mounts)) if when.elapsed() < Duration::from_secs(1) => mounts.clone(),
            _ => {
                let (table, state) =
                    read_mount_table(self.find_raw(&self.path("/proc/self/mountinfo")).and_then(|f| read_found(&f)));
                self.table_read(state, "the system's mount table");
                let mounts: Arc<UserMounts> = Arc::new(
                    user_fuse_mounts(&table).into_iter().map(|(point, user)| (self.path(point), user)).collect(),
                );
                *cache = Some((Instant::now(), mounts.clone()));
                mounts
            }
        }
    }

    /// Note a mount table that could not be read in full (see [`ReadLog::tables`]).
    pub fn table_noted(&self, what: &str) {
        self.log().tables.insert(what.to_string());
    }

    /// A mount table was read: when it is not whole, a FUSE file system may be mounted that it does
    /// not show, so until it is read whole, a step onto another mount is only taken onto a file
    /// system the table shows, and the report says so.
    pub fn table_read(&self, state: TableState, what: &str) {
        self.shared.table_trouble.store(state != TableState::Known, std::sync::atomic::Ordering::SeqCst);
        if state != TableState::Known {
            self.log().tables.insert(what.to_string());
        }
    }

    /// Is the file at this path on a file system that is read-only as a whole
    /// ([`read_only_file_system`])? Where the file does not exist, the nearest folder above it that
    /// does is asked: nothing can be made in it either. The mount ids are those of the running
    /// system, so its own table is asked, as in [`Self::user_fuse_mount`]. False when it cannot be
    /// told.
    pub fn on_read_only_file_system(&self, abs: &str) -> bool {
        // found, not opened for reading: a file a user controls is not read for them, yet where it
        // lies is still known
        let found = Path::new(abs).ancestors().find_map(|at| match self.walk_to(&self.path(at), true) {
            Ok(way) => Some(Some(way.found)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(_) => Some(None),
        });
        let Some(id) = found.flatten().as_ref().and_then(mount_of) else {
            return false;
        };
        let (table, _) = read_mount_table(find_file(Path::new("/proc/self/mountinfo")).and_then(|f| read_found(&f)));
        read_only_file_system(&table, id)
    }

    /// Is the mount with this id (as [`mount_of`] gives it) a user's FUSE file system on the running
    /// system? The mount ids are those of the running system, also when scanning another root, so
    /// its own mount table is read for this. A mount it does not know yet (mounted since it was
    /// read) makes it be read again at once, so a mount that appears during the scan is recognised
    /// before anything in it is asked. A user FUSE mount is noted.
    ///
    /// `Some(true)`: a user's FUSE mount; `Some(false)`: a mount the table shows, not one of those;
    /// `None`: a mount that is not in the table at all.
    fn user_fuse_mount(&self, id: u64) -> Option<bool> {
        let mut cache = self.shared.host_mounts.lock().unwrap_or_else(|broken| broken.into_inner());
        if !cache.as_ref().is_some_and(|known| known.ids.contains(&id) || known.elsewhere.contains(&id)) {
            let (table, state) =
                read_mount_table(find_file(Path::new("/proc/self/mountinfo")).and_then(|f| read_found(&f)));
            self.table_read(state, "the running system's mount table");
            let fuse =
                user_fuse_mounts_by_id(&table).into_iter().map(|(id, point, user)| (id, (point, user))).collect();
            let mut elsewhere = cache.take().map(|known| known.elsewhere).unwrap_or_default();
            let ids = mount_ids(&table);
            if !ids.contains(&id) {
                elsewhere.insert(id);
            }
            *cache = Some(HostMounts { ids, fuse, elsewhere });
        }
        let Some((point, user)) = cache.as_ref().and_then(|known| known.fuse.get(&id)).cloned() else {
            return cache.as_ref().is_some_and(|known| known.ids.contains(&id)).then_some(false);
        };
        drop(cache);
        let name = self.person(user).0;
        self.log().fuse.insert(point, name);
        Some(true)
    }

    /// Is `real` inside one of these mounts? Then it is noted, and nothing there is touched.
    fn leave_alone(&self, fuse: &UserMounts, real: &Path) -> bool {
        let Some((point, user)) = fuse.iter().find(|(point, _)| real.starts_with(point)) else { return false };
        let name = self.person(*user).0;
        let shown = self.display(point);
        self.log().fuse.insert(shown, name);
        true
    }

    /// A walk of everything below `top`. It never opens or asks about anything in a FUSE file
    /// system mounted by a user; if `top` is in one, there is nothing to walk. Read what it finds
    /// with [`Self::open_entry`].
    pub fn walk<'a>(&'a self, top: &Path) -> Walk<'a> {
        let fuse = self.user_fuse();
        let start = top.to_path_buf();
        // the folder's real location, so that links on the path to it hide nothing
        let real_start = (!fuse.is_empty()).then(|| self.canonicalize_real(&start).ok());
        let keep_out = move |path: &Path| match &real_start {
            None => false,
            Some(None) => true,
            Some(Some(real)) => self.leave_alone(
                &fuse,
                &path.strip_prefix(&start).map(|below| real.join(below)).unwrap_or_else(|_| path.to_path_buf()),
            ),
        };
        Walk::new(self, top, keep_out)
    }

    /// `fs::metadata` of a system path, without sending requests to a user's FUSE file system.
    pub fn metadata(&self, abs: impl AsRef<Path>) -> io::Result<fs::Metadata> {
        self.metadata_real(&self.path(abs))
    }

    /// [`Self::metadata`] for a real path under the root.
    pub fn metadata_real(&self, real: &Path) -> io::Result<fs::Metadata> {
        self.walk_to(real, true)?.found.metadata()
    }

    /// The access list of what a system path names (with `follow_last`, a final link's target), found
    /// as every other lookup finds it: confined to the root, and never in a user's FUSE file system.
    /// [`Acl::Unknown`] when it cannot be looked up or read.
    pub fn acl_of(&self, abs: impl AsRef<Path>, follow_last: bool) -> Acl {
        self.walk_to(&self.path(abs), follow_last).map_or(Acl::Unknown, |way| access_list(&way.found))
    }

    /// `fs::symlink_metadata` of a system path, without sending requests to a user's FUSE file system.
    pub fn symlink_metadata(&self, abs: impl AsRef<Path>) -> io::Result<fs::Metadata> {
        self.walk_to(&self.path(abs), false)?.found.metadata()
    }

    /// `fs::canonicalize` of a real path under the root, without sending requests to a user's FUSE
    /// file system.
    pub fn canonicalize_real(&self, real: &Path) -> io::Result<PathBuf> {
        let found = self.walk_to(real, true)?.found;
        fs::read_link(format!("/proc/self/fd/{}", found.as_raw_fd()))
    }

    /// The target of a symbolic link as text (such as `/proc/<pid>/exe`).
    pub fn read_link(&self, abs: impl AsRef<Path>) -> Option<String> {
        let real = self.path(abs);
        let found = self.walk_to(&real, false).ok()?.found;
        let target = rustix::fs::readlinkat(&found, "", Vec::new()).ok()?;
        Some(String::from_utf8_lossy(target.as_bytes()).into_owned())
    }

    pub fn exists(&self, abs: impl AsRef<Path>) -> bool {
        self.symlink_metadata(abs).is_ok()
    }

    /// Is a system path inside a FUSE file system mounted by a user?
    pub fn in_user_fuse(&self, abs: impl AsRef<Path>) -> bool {
        let fuse = self.user_fuse();
        !fuse.is_empty() && self.leave_alone(&fuse, &self.path(abs))
    }

    /// Sorted names in a directory that are valid UTF-8. Errors (missing, denied) give an empty
    /// list, and so does a folder that a user who controls the path may not list.
    ///
    /// A name that is not valid UTF-8 is left out of this list, since no `String` can name the
    /// file, and it is noted in the read log ([`ReadLog::odd_names`]); the report then says so,
    /// and in system folders raises `FS-NAME-NOT-UTF8`. Code that must read every file a program
    /// would read (sshd's `Include`, for one) uses [`Self::dir_names_os`].
    pub fn dir_names(&self, abs: impl AsRef<Path>) -> Vec<String> {
        // a name that is not valid UTF-8 was noted by dir_names_os
        self.dir_names_os(abs).into_iter().filter_map(|name| name.into_string().ok()).collect()
    }

    /// Every name in a directory as the bytes it is, sorted by those bytes (as glob(3) sorts them
    /// in the C locale). Errors give an empty list, as for [`Self::dir_names`]. A name that is not
    /// valid UTF-8 is noted in the read log, as every listing notes it.
    pub fn dir_names_os(&self, abs: impl AsRef<Path>) -> Vec<OsString> {
        let abs = abs.as_ref();
        let names = self.list_os(abs);
        for name in names.iter().filter(|name| name.to_str().is_none()) {
            self.note_odd_name(&abs.join(name));
        }
        names
    }

    /// dpkg's records as of this scan: built on the first question and kept until the next scan starts
    /// ([`Self::reset_dpkg_index`]), however long this one takes: two parts of one report must not
    /// judge by two versions of them.
    pub fn dpkg_index(&self) -> Arc<crate::dpkg_index::DpkgIndex> {
        let mut slot = self.shared.dpkg.lock().unwrap_or_else(|broken| broken.into_inner());
        if let Some(index) = slot.as_ref() {
            return index.clone();
        }
        self.shared.dpkg_builds.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let index = Arc::new(crate::dpkg_index::DpkgIndex::build(self));
        *slot = Some(index.clone());
        index
    }

    /// Change how many bytes of files that root does not own a scan may hash in all (tests use a
    /// small number). The next scan starts with the new amount.
    pub fn set_hash_budget(&self, bytes: u64) {
        let mut budget = self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner());
        budget.start = bytes;
        budget.left = bytes;
        budget.used = 0;
    }

    /// How many bytes of files that root does not own this scan has hashed so far.
    pub fn hashed_bytes(&self) -> u64 {
        self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner()).used
    }

    /// How many bytes of files that root does not own this scan may still hash.
    pub fn hash_budget_left(&self) -> u64 {
        self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner()).left
    }

    /// Pay for what a module hashed in a process of its own, from this scan's budget.
    pub fn spend_hash_budget(&self, bytes: u64) {
        let mut budget = self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner());
        budget.left = budget.left.saturating_sub(bytes);
        budget.used += bytes;
    }

    /// How many times the dpkg logs were read for the removals in them (for tests).
    pub fn removal_log_reads(&self) -> usize {
        self.shared.removal_reads.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// The packages the dpkg logs show removed or purged: (when, in nanoseconds since 1970, the
    /// package). Read once for a scan, however many programs ask.
    pub fn dpkg_removals(&self) -> Removals {
        let mut slot = self.shared.removals.lock().unwrap_or_else(|broken| broken.into_inner());
        if let Some(known) = slot.as_ref() {
            return known.clone();
        }
        self.shared.removal_reads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut found = Vec::new();
        for log in ["/var/log/dpkg.log.1", "/var/log/dpkg.log"] {
            let Ok(text) = self.read_string_max(log, LARGE_READ) else { continue };
            for line in text.lines() {
                let f: Vec<&str> = line.split_whitespace().collect();
                if f.len() < 4 || !matches!(f[2], "remove" | "purge") {
                    continue;
                }
                let at = crate::clock::parse_wall(&format!("{} {}", f[0], f[1]))
                    .and_then(crate::clock::earliest)
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_nanos() as i128);
                if let Some(at) = at {
                    found.push((at, f[3].split(':').next().unwrap_or("").to_string()));
                }
            }
        }
        let found = Arc::new(found);
        *slot = Some(found.clone());
        found
    }

    /// Forget dpkg's records: the next question reads them again. Called when a scan starts.
    pub fn reset_dpkg_index(&self) {
        *self.shared.removals.lock().unwrap_or_else(|broken| broken.into_inner()) = None;
        // a scan starts with the whole budget for hashing what users own
        {
            let mut budget = self.shared.hash_budget.lock().unwrap_or_else(|broken| broken.into_inner());
            budget.left = budget.start;
            budget.used = 0;
        }
        *self.shared.dpkg.lock().unwrap_or_else(|broken| broken.into_inner()) = None;
    }

    /// How many times dpkg's records were read in full since this root was made.
    pub fn dpkg_index_builds(&self) -> usize {
        self.shared.dpkg_builds.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Note a folder a walk did not finish because it holds too many names.
    pub fn note_big_dir(&self, abs: &Path) {
        self.log().big_dirs.insert(shown_name(abs));
    }

    /// Note a file of a package that has been replaced by a link.
    pub fn note_replaced_by_link(&self, abs: &str, package: &str) {
        self.log().replaced_by_link.insert(shown_name(Path::new(abs)), package.to_string());
    }

    /// Note a file that could not be read to compare it with its package.
    pub fn note_unread(&self, abs: &str) {
        self.log().unread.insert(shown_name(Path::new(abs)));
    }

    /// Note a folder a walk did not enter because it lies too deep.
    pub fn note_deep_dir(&self, abs: &Path) {
        self.log().deep_dirs.insert(shown_name(abs));
    }

    /// Note a system path that is not valid UTF-8 in the read log (see [`ReadLog::odd_names`]).
    /// Every way the scanner lists files ends here: folder listings, walks and [`Self::display`].
    pub fn note_odd_name(&self, abs: &Path) {
        if abs.to_str().is_none() {
            self.log().odd_names.entry(shown_name(abs)).or_insert_with(|| abs.to_path_buf());
        }
    }

    /// The system path of a real path under the root (from a walk): `/etc/x` for `<root>/etc/x`.
    pub fn system_path(&self, real: &Path) -> PathBuf {
        if self.is_live() {
            return real.to_path_buf();
        }
        match real.strip_prefix(&self.root).or_else(|_| real.strip_prefix(self.canonical_root())) {
            Ok(rel) => Path::new("/").join(rel),
            Err(_) => real.to_path_buf(),
        }
    }

    fn list_os(&self, abs: &Path) -> Vec<OsString> {
        self.list_checked(abs).inspect_err(|e| self.note_unreadable(&self.path(abs), e)).unwrap_or_default()
    }

    /// The names in a folder, or why they could not be listed: a folder that is not there
    /// (`NotFound`), may not be read by the scanner, is kept out (a user's FUSE file system) or is
    /// not a folder. A listing that fails is not an empty folder.
    fn list_checked(&self, abs: &Path) -> io::Result<Vec<OsString>> {
        // the folder is found and checked first, then exactly that folder is listed
        let (found, _) = self.find_for_reading(&self.path(abs))?;
        let same = format!("/proc/self/fd/{}", found.as_raw_fd());
        // at most as many names as a walk takes up from one folder: a folder with millions of names
        // (a user can make them) must not fill the scan's memory; the folder is noted
        let mut names: Vec<OsString> = fs::read_dir(same)?
            .filter_map(|e| e.ok())
            .map(|e| e.file_name())
            .take(crate::walk::MAX_NAMES_PER_DIR + 1)
            .collect();
        if names.len() > crate::walk::MAX_NAMES_PER_DIR {
            names.truncate(crate::walk::MAX_NAMES_PER_DIR);
            self.note_big_dir(&self.system_path(abs));
        }
        names.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
        Ok(names)
    }

    /// [`Self::dir_names`], with the error: `Err` for a folder that could not be listed, `Ok(empty)`
    /// for one that is empty. A folder that is not there is the caller's to judge (`NotFound`).
    pub fn dir_names_checked(&self, abs: impl AsRef<Path>) -> io::Result<Vec<String>> {
        let abs = abs.as_ref();
        let names = self.list_checked(abs)?;
        for name in names.iter().filter(|name| name.to_str().is_none()) {
            self.note_odd_name(&abs.join(name));
        }
        Ok(names.into_iter().filter_map(|name| name.into_string().ok()).collect())
    }

    /// May this user, who has these groups besides those of the passwd files, read the file `found`
    /// by owner, group, mode and access list? (`false` for a file that cannot be asked.)
    pub fn may_read_as(&self, found: &fs::File, user: u32, groups: &[u32]) -> bool {
        let Ok(held) = Held::of(found) else { return false };
        if user == 0 {
            return true;
        }
        let (_, mut all) = self.person(user);
        all.extend(groups.iter().copied());
        held.permits(user, &all, 0o4)
    }

    /// The system path that a link at `link_abs` with `target` refers to, as text: an absolute
    /// target is that path under the root (as every lookup treats it); a relative one is taken from
    /// the link's folder. `..` is left to the lookup, which never goes above the root.
    pub fn resolve_link_target(&self, link_abs: &str, target: &str) -> String {
        if target.starts_with('/') {
            target.to_string()
        } else {
            let parent = Path::new(link_abs).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("/"));
            parent.join(target).display().to_string()
        }
    }
}

// Files the scanner reads may belong to anyone, and the owner can replace one at any moment: with
// a pipe, which makes a reader wait forever, or with a link to a device, where merely opening it
// can have an effect. So a file is first only looked up (`O_PATH`, which opens nothing), checked
// through that handle, and then exactly that file is opened.

/// An `O_PATH` handle on what is at `path`, for inspection. Links are followed.
pub fn find_file(path: &Path) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    Ok(fs::File::from(rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?))
}

/// Open the file that `found` (from [`find_file`] or similar) refers to for reading, if it is a
/// regular file.
pub fn read_found(found: &fs::File) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    if !found.metadata()?.is_file() {
        return Err(unread::left_out(io::ErrorKind::InvalidInput, "not a plain file"));
    }
    // a second guard, not built on the tables: whatever a mount table said (or failed to say), a file
    // in a FUSE file system is not opened, since its program decides when a read ends
    if is_fuse(found) {
        return Err(io::Error::other(unread::OnFuse(mount_of(found))));
    }
    // the kernel's link back to exactly the file the handle refers to
    let same = format!("/proc/self/fd/{}", found.as_raw_fd());
    Ok(fs::File::from(rustix::fs::open(same, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?))
}

/// What [`follow`] saw on the path to a file.
struct Way {
    /// An `O_PATH` handle on what the path leads to.
    found: fs::File,
    /// The folders passed.
    folders: Vec<Held>,
    /// The users other than root who own a folder or link on the path, and so could change it.
    choosers: BTreeSet<u32>,
    /// A link on the path belongs to one of them, or is in one of their folders.
    through_link: bool,
}

/// Resolve `path` as the kernel would, one component at a time, recording who owns the folders
/// and links on the way. Folders in `system` (the root folder and its ancestors) are controlled by
/// nobody, and neither is anything the kernel itself shows in `/proc` and `/sys`. A final link is
/// followed only with `follow_last`. Nothing `keep_out` names is opened or queried.
///
/// With `root` (another root, with every link in its own path resolved), `path` is taken relative
/// to it and resolved as inside a `chroot` (see the module documentation).
fn follow(
    root: Option<&Path>,
    path: &Path,
    system: &[(u64, u64)],
    follow_last: bool,
    keep_out: &dyn Fn(&Path) -> bool,
    mounted: &dyn Fn(u64) -> Option<bool>,
    cautious: &dyn Fn() -> bool,
) -> io::Result<Way> {
    use rustix::fs::{openat, readlinkat, Mode, OFlags, CWD};
    let step = OFlags::PATH | OFlags::CLOEXEC;
    let open_dir = |path: &Path| -> io::Result<fs::File> {
        Ok(fs::File::from(openat(CWD, path, step | OFlags::DIRECTORY, Mode::empty())?))
    };
    // the folder absolute paths start at, and its path
    let top = root.unwrap_or(Path::new("/"));
    let top_dir = open_dir(top)?;
    let top_id = {
        let m = top_dir.metadata()?;
        (m.dev(), m.ino())
    };
    let start = |absolute: bool| -> io::Result<fs::File> {
        if absolute || root.is_some() {
            Ok(top_dir.try_clone()?)
        } else {
            open_dir(Path::new("."))
        }
    };
    let names_of = |path: &Path| {
        path.components()
            .filter(|c| !matches!(c, Component::RootDir | Component::CurDir))
            .map(|c| c.as_os_str().to_os_string())
            .collect::<Vec<OsString>>()
    };
    let mut names: VecDeque<OsString> = names_of(path).into();
    let absolute = path.is_absolute() || root.is_some();
    let mut at = start(absolute)?;
    // the path of `at`
    let mut here = if absolute { top.to_path_buf() } else { PathBuf::new() };
    let kept_out = || unread::left_out(io::ErrorKind::Other, "in a FUSE file system that somebody mounted");
    // a step onto another mount is checked by its id, which needs no request to that file system:
    // a user FUSE mount that appeared since the table was read is caught before it is asked
    // A mount that is not in the table is not entered while the table is not to be trusted
    // (`cautious()`): it may be a FUSE file system the table does not show, and nothing is asked of
    // it to find out. Nothing is a mount without an id: the kernel gives `STATX_MNT_ID` for every
    // file since Linux 5.8, so no id means an unknown mount, treated the same way.
    let entered = |from: &fs::File, to: &fs::File| {
        let Some(id) = mount_of(to) else { return cautious() };
        if Some(id) == mount_of(from) {
            return false;
        }
        match mounted(id) {
            Some(fuse) => fuse,
            None => cautious(),
        }
    };
    let (mut folders, mut choosers, mut links, mut through_link) = (Vec::new(), BTreeSet::new(), 0, false);
    while let Some(name) = names.pop_front() {
        // `..` never goes above another root (at `/` the kernel already stays put)
        if name == ".." && root.is_some() && at.metadata().is_ok_and(|m| (m.dev(), m.ino()) == top_id) {
            continue;
        }
        let mut there = here.clone();
        if name == ".." {
            there.pop();
        } else {
            there.push(&name);
        }
        if keep_out(&there) {
            return Err(kept_out());
        }
        let mut next = fs::File::from(openat(&at, &name, step | OFlags::NOFOLLOW, Mode::empty())?);
        if entered(&at, &next) {
            return Err(kept_out());
        }
        let mut meta = next.metadata()?;
        if meta.file_type().is_symlink() && (follow_last || !names.is_empty()) {
            links += 1;
            if links > 40 {
                return Err(rustix::io::Errno::LOOP.into());
            }
            if kernels(&next) {
                // "/proc/self" or a process's open files: only the kernel can follow these, and it
                // follows them on the host's root, never inside another root
                if root.is_some() {
                    return Err(unread::left_out(
                        io::ErrorKind::PermissionDenied,
                        "a link of the kernel's leads outside the root",
                    ));
                }
                next = fs::File::from(openat(&at, &name, step, Mode::empty())?);
                // where it led, found without sending a request to the file system there
                there = fs::read_link(format!("/proc/self/fd/{}", next.as_raw_fd()))?;
                if keep_out(&there) || entered(&at, &next) {
                    return Err(kept_out());
                }
                meta = next.metadata()?;
            } else {
                if meta.uid() != 0 {
                    choosers.insert(meta.uid());
                }
                through_link |= !choosers.is_empty();
                let target = readlinkat(&next, "", Vec::new())?;
                let target = Path::new(OsStr::from_bytes(target.as_bytes()));
                // an absolute target starts again at the root (the given root, not the host's)
                if target.is_absolute() {
                    at = start(true)?;
                    here = top.to_path_buf();
                }
                for name in names_of(target).into_iter().rev() {
                    names.push_front(name);
                }
                continue;
            }
        }
        if names.is_empty() {
            return within(root, Way { found: next, folders, choosers, through_link });
        }
        if meta.uid() != 0 && !system.contains(&(meta.dev(), meta.ino())) && !kernels(&next) {
            choosers.insert(meta.uid());
        }
        folders.push(Held { file: Some(next.try_clone()?), meta, acl: OnceLock::new() });
        at = next;
        here = there;
    }
    // the path, or a link on it, ends at the folder reached
    within(root, Way { found: at, folders, choosers, through_link })
}

/// Accept the result only if it is under `root`: a folder on the path may have been moved during
/// the lookup, and `..` from there leads wherever it is now.
fn within(root: Option<&Path>, way: Way) -> io::Result<Way> {
    let Some(root) = root else { return Ok(way) };
    let place = fs::read_link(format!("/proc/self/fd/{}", way.found.as_raw_fd()))?;
    if place.starts_with(root) {
        Ok(way)
    } else {
        Err(unread::left_out(io::ErrorKind::PermissionDenied, "what the path leads to is no longer under the root"))
    }
}

/// Is this file on one of the kernel's own file systems (`/proc`, `/sys`)?
fn kernels(file: &fs::File) -> bool {
    // PROC_SUPER_MAGIC and SYSFS_MAGIC
    rustix::fs::fstatfs(file).is_ok_and(|s| [0x9fa0, 0x6265_6572].contains(&(s.f_type as u32)))
}

/// A path as text that shows every byte: valid UTF-8 as it is, anything else as `\xNN`, so a name
/// that is not text is shown as what it is instead of as U+FFFD.
pub fn shown_name(path: &Path) -> String {
    let mut out = String::new();
    for chunk in path.as_os_str().as_bytes().utf8_chunks() {
        out.push_str(chunk.valid());
        for byte in chunk.invalid() {
            out.push_str(&format!("\\x{byte:02x}"));
        }
    }
    out
}

/// The FUSE mounts in a `/proc/self/mountinfo` table that a user other than root made:
/// (mount point, user id).
pub fn user_fuse_mounts(table: &str) -> Vec<(String, u32)> {
    table
        .lines()
        .filter_map(|line| {
            // id parent device root point options ... - type source super-options
            let (left, right) = line.split_once(" - ")?;
            let point = left.split_whitespace().nth(4)?;
            let mut right = right.split_whitespace();
            let (kind, _, options) = (right.next()?, right.next()?, right.next()?);
            // "fuseblk" is a FUSE file system on a disk (ntfs-3g), usually mounted by root
            if kind != "fuse" && kind != "fuseblk" && !kind.starts_with("fuse.") {
                return None;
            }
            let user: u32 = options.split(',').find_map(|o| o.strip_prefix("user_id="))?.parse().ok()?;
            (user != 0).then(|| (crate::mounttable::unescape(point), user))
        })
        .collect()
}

/// [`user_fuse_mounts`] with each mount's id: (mount id, mount point, user id).
pub fn user_fuse_mounts_by_id(table: &str) -> Vec<(u64, String, u32)> {
    table
        .lines()
        .filter_map(|line| {
            let id = line.split_whitespace().next()?.parse().ok()?;
            let (point, user) = user_fuse_mounts(line).pop()?;
            Some((id, point, user))
        })
        .collect()
}

/// Is the file system of the mount with this id read-only as a whole in a `/proc/self/mountinfo`
/// table: its super options say `ro`? Then only root, by mounting it again, can change a file on it.
/// A mount that is read-only by itself (a bind mount made `ro`) does not count: the same files may
/// be changed through another mount.
pub fn read_only_file_system(table: &str, id: u64) -> bool {
    table.lines().any(|line| {
        // id parent device root point options ... - type source super-options
        line.split_whitespace().next().and_then(|i| i.parse::<u64>().ok()) == Some(id)
            && line
                .split_once(" - ")
                .and_then(|(_, right)| right.split_whitespace().nth(2))
                .is_some_and(|o| o.split(',').any(|o| o == "ro"))
    })
}

/// The id of every mount in a `/proc/self/mountinfo` table.
pub fn mount_ids(table: &str) -> BTreeSet<u64> {
    table.lines().filter_map(|line| line.split_whitespace().next()?.parse().ok()).collect()
}

/// The id of the mount a handle is on (as in `/proc/self/mountinfo`), asked without a request to
/// its file system: nothing is asked for (`statx` with an empty mask, and `AT_STATX_DONT_SYNC`), and
/// the kernel adds the mount id itself. `None` on a kernel that does not.
pub fn mount_of(file: &fs::File) -> Option<u64> {
    use rustix::fs::{statx, AtFlags, StatxFlags};
    let flags = AtFlags::EMPTY_PATH | AtFlags::SYMLINK_NOFOLLOW | AtFlags::STATX_DONT_SYNC;
    let found = statx(file, "", flags, StatxFlags::empty()).ok()?;
    (found.stx_mask & StatxFlags::MNT_ID.bits() != 0).then_some(found.stx_mnt_id)
}

/// Is this the null device (character device 1:3)?
fn is_dev_null(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == rustix::fs::makedev(1, 3)
}

/// The state a file's content is identified by: (device, inode, size, change time).
fn state_of(m: &fs::Metadata) -> FileState {
    (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec())
}

/// Did nothing change a file's content between two looks? Size, modification and change times.
fn same_content_state(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    state_of(before) == state_of(after) && (before.mtime(), before.mtime_nsec()) == (after.mtime(), after.mtime_nsec())
}

/// SHA-256 of the contents of an open file (up to `max_bytes`), as hex. Use
/// [`SysRoot::sha256_once`] where the file may change while it is read.
pub fn sha256_reader(file: fs::File, max_bytes: u64) -> Option<String> {
    sha256_of(file.take(max_bytes))
}

/// SHA-256 of what a reader gives, as hex.
pub fn sha256_of(mut reader: impl Read) -> Option<String> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex(&hasher.finalize()))
}

pub fn sha256_bytes(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex(&hasher.finalize())
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Effective user id of this process, read from /proc/self/status (so no `unsafe` is needed).
/// `None` if it cannot be determined.
pub fn current_euid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

pub fn is_root() -> bool {
    current_euid() == Some(0)
}

/// Host name, kernel version and OS name for the report header.
pub fn host_facts(sys: &SysRoot) -> (String, String, String) {
    let hostname = sys
        .read_string("/proc/sys/kernel/hostname")
        .or_else(|_| sys.read_string("/etc/hostname"))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let kernel = sys
        .read_string("/proc/sys/kernel/osrelease")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".into());
    let os = sys
        .read_string("/etc/os-release")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).map(|v| v.trim_matches('"').to_string()))
        .unwrap_or_else(|| "unknown".into());
    (hostname, kernel, os)
}

#[cfg(test)]
mod mount_steps {
    use super::*;

    /// A step onto a mount that is not in the table is refused while the table is not to be
    /// trusted, and taken when it is.
    #[test]
    fn a_mount_missing_from_the_table_is_entered_only_when_the_table_is_trusted() {
        let proc = Path::new("/proc/self/status");
        let unknown = |_: u64| None;
        let refused = follow(None, proc, &[], false, &|_| false, &unknown, &|| true);
        assert!(refused.is_err(), "a step onto an unknown mount, with the table in doubt");
        let allowed = follow(None, proc, &[], false, &|_| false, &unknown, &|| false);
        assert!(allowed.is_ok(), "{:?}", allowed.err());
        // a mount the table shows (not FUSE) is entered whatever the doubt
        let shown = follow(None, proc, &[], false, &|_| false, &|_| Some(false), &|| true);
        assert!(shown.is_ok(), "{:?}", shown.err());
        // and a user's FUSE mount never
        let fuse = follow(None, proc, &[], false, &|_| false, &|_| Some(true), &|| false);
        assert!(fuse.is_err());
    }
}
