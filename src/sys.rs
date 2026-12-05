//! Access to the system's files through a selectable root.
//!
//! On a real system the root is `/`. In tests and the self-test the root points to
//! a temporary directory with made-up `/proc`, `/etc` and systemd files.
//!
//! Another root is treated as `chroot` would treat it, also when its files were made by somebody
//! who wants the scanner to read elsewhere:
//!
//! * every path is followed inside it: `..` at the root stays at the root, and a path the caller
//!   gives that lies outside it is refused;
//! * an absolute link target (`/etc/shadow`) means that path under the root, never the path on
//!   the computer the scanner runs on ([`SysRoot::resolve_link_target`] says the same in text);
//! * a link of the kernel's own (`/proc/self/root`, a process's open files) is not followed: it
//!   leads wherever the kernel says, which is outside any other root;
//! * what a path leads to is checked to lie under the root once it is found, so a folder moved
//!   away while it was followed does not take the scanner out of it.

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

/// The most of a file that is read into memory, unless its reader asks for more. A person can
/// make a file of any size that takes no room on the disk.
pub const READ_LIMIT: u64 = 16 * 1024 * 1024;

/// The limit for the few files that really are large: apt's and dpkg's records, logs, network
/// tables and boot programs.
pub const LARGE_READ: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct SysRoot {
    root: PathBuf,
    shared: Arc<Shared>,
}

/// Why a package's list is all that says a file is the package's.
#[derive(Debug, Clone, PartialEq)]
pub enum Unproven {
    /// The package records no checksum for it.
    NoChecksum,
    /// It is a link to a program for which the same holds, or that no package lists.
    LinksTo(String),
    /// dpkg knows no package of that name.
    NoSuchPackage,
}

/// What every copy of a [`SysRoot`] shares.
#[derive(Debug, Default)]
struct Shared {
    /// User id → (name, group ids), from the root's passwd and group files.
    people: OnceLock<BTreeMap<u32, (String, BTreeSet<u32>)>>,
    /// The root's own folder and those above it, as (device, inode).
    own_folders: OnceLock<Vec<(u64, u64)>>,
    log: Mutex<ReadLog>,
    /// Is the scanner root?
    root_runs: OnceLock<bool>,
    /// The FUSE file systems people have mounted, as last read.
    fuse: Mutex<Option<(Instant, Arc<UserMounts>)>>,
    /// The root with every link in its own path resolved, as the kernel names what lies in it.
    canonical_root: OnceLock<PathBuf>,
    /// Hashes made by [`SysRoot::sha256_once`], by what tells one state of a file from another.
    hashes: Mutex<BTreeMap<FileState, String>>,
    /// The same for [`SysRoot::md5_once`], the checksum dpkg records.
    md5s: Mutex<BTreeMap<FileState, String>>,
    /// Files that only a list says are a package's, as noticed during the scan: path → (the
    /// list's package, why the list is all there is).
    false_listings: Mutex<BTreeMap<String, (String, Unproven)>>,
}

/// (device, inode, size, change time in seconds and nanoseconds)
type FileState = (u64, u64, u64, i64, i64);

/// Where somebody other than root has mounted a FUSE file system, and who.
type UserMounts = Vec<(PathBuf, u32)>;

/// What reading left out, for the report (by the path the system knows).
#[derive(Debug, Default)]
pub struct ReadLog {
    /// Files larger than their reader takes in.
    pub cut: BTreeMap<String, Cut>,
    /// Files not read on a person's behalf.
    pub refused: BTreeMap<String, Refusal>,
    /// People's FUSE file systems left alone: where, and whose.
    pub fuse: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Copy)]
pub struct Cut {
    /// How much was read.
    pub limit: u64,
    /// The end of the file was read (a log or a history), not its start.
    pub end: bool,
    /// Somebody other than root chose what lies there.
    pub by_person: bool,
}

#[derive(Debug, Clone)]
pub struct Refusal {
    /// Who may not read the file, though they chose where the path leads.
    pub user: String,
    pub through_link: bool,
}

impl Default for SysRoot {
    fn default() -> Self {
        SysRoot::live()
    }
}

impl SysRoot {
    /// The real system.
    pub fn live() -> Self {
        SysRoot::new("/")
    }

    /// Another root (e.g. a mounted disk or a test directory).
    pub fn new(root: impl Into<PathBuf>) -> Self {
        SysRoot { root: root.into(), shared: Arc::default() }
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// True when scanning the running system (then external tools and `ss` can be
    /// used, and processes can disappear in the middle of the scan).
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

    /// Reverse translation: real path → system path for the report.
    pub fn display(&self, real: &Path) -> String {
        if self.is_live() {
            return real.display().to_string();
        }
        match real.strip_prefix(&self.root).or_else(|_| real.strip_prefix(self.canonical_root())) {
            Ok(rel) => format!("/{}", rel.display()),
            Err(_) => real.display().to_string(),
        }
    }

    /// The text of a plain file, at most [`READ_LIMIT`] bytes of it (see [`Self::read_bytes`]).
    pub fn read_string(&self, abs: impl AsRef<Path>) -> Result<String> {
        self.read_string_max(abs, READ_LIMIT)
    }

    /// [`Self::read_string`] for the few files that really are large.
    pub fn read_string_max(&self, abs: impl AsRef<Path>, limit: u64) -> Result<String> {
        let bytes = self.read_bytes_max(abs, limit)?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// The contents of a plain file, at most [`READ_LIMIT`] bytes: a larger one is cut there and
    /// noted. `/dev/null`, which people link files to, reads as empty. See [`Self::open`] for
    /// what is not read at all.
    pub fn read_bytes(&self, abs: impl AsRef<Path>) -> Result<Vec<u8>> {
        self.read_bytes_max(abs, READ_LIMIT)
    }

    /// [`Self::read_bytes`] with a limit of its own.
    pub fn read_bytes_max(&self, abs: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
        self.read_part(abs.as_ref(), limit, false).map(|(data, _)| data)
    }

    /// The last `limit` bytes of a file, for logs and histories, where the newest lines count.
    pub fn read_tail(&self, abs: impl AsRef<Path>, limit: u64) -> Result<Vec<u8>> {
        self.read_part(abs.as_ref(), limit, true).map(|(data, _)| data)
    }

    /// The whole of a file, or an error: for what means nothing in part.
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
            // what the file says its size is; files of the kernel's say 0 or nonsense, so the
            // limit also holds while reading
            let size = file.metadata()?.len();
            if end && size > limit {
                file.seek(SeekFrom::Start(size - limit))?;
            }
            let mut data = Vec::with_capacity(size.min(limit) as usize);
            file.take(limit.saturating_add(1)).read_to_end(&mut data)?;
            let cut = size > limit || data.len() as u64 > limit;
            data.truncate(limit as usize);
            if cut {
                self.log().cut.insert(self.display(&p), Cut { limit, end, by_person });
            }
            Ok((data, cut))
        };
        read().map_err(|e| ScanError::io(&p, e))
    }

    /// Open a plain file to read it. Nothing is opened that is not a plain file, and nothing on
    /// behalf of a person who could not read it themselves (see [`Self::find_for_reading`]).
    /// Whoever reads from it sets a limit.
    pub fn open(&self, abs: impl AsRef<Path>) -> io::Result<fs::File> {
        self.open_real(&self.path(abs))
    }

    /// [`Self::open`] for a path as it lies under the root (from a walk through its folders).
    pub fn open_real(&self, real: &Path) -> io::Result<fs::File> {
        read_found(&self.find_for_reading(real)?.0)
    }

    /// Open a plain file whose path a process named in its command line. On top of the rules of
    /// [`Self::open`], only what that process's user (`user`) could read is opened, and none of
    /// the kernel's own files, some of which never end. Nothing is noted: what a process says
    /// is no reason to report on a file.
    pub fn open_named_by(&self, abs: impl AsRef<Path>, user: u32) -> io::Result<fs::File> {
        let way = self.walk_to(&self.path(abs), true)?;
        let target = Held::of(&way.found)?;
        let restricted = !self.is_live() || *self.shared.root_runs.get_or_init(is_root);
        // whoever chose what lies there, as find_for_reading counts them, and the process
        let choosers = way.choosers.iter().copied().filter(|&u| way.through_link || (u >= 1000 && u != 65534));
        for person in choosers.chain([user]).filter(|&u| u != 0 && restricted) {
            let (_, groups) = self.person(person);
            if !(way.folders.iter().all(|f| f.permits(person, &groups, 0o1)) && target.permits(person, &groups, 0o4)) {
                return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the process's user may not read this"));
            }
        }
        let place = self.display(&fs::read_link(format!("/proc/self/fd/{}", way.found.as_raw_fd()))?);
        if ["/proc/", "/sys/", "/dev/"].iter().any(|d| place.starts_with(d)) {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "one of the kernel's files"));
        }
        read_found(&way.found)
    }

    /// Open the plain file a process holds as one of its descriptors, on the running system:
    /// the kernel's way to exactly that file, also one that has been removed.
    pub fn open_descriptor(&self, pid: u32, fd: u32) -> io::Result<fs::File> {
        read_found(&self.find(format!("/proc/{pid}/fd/{fd}"))?)
    }

    /// A handle on what a system path leads to, for looking at it (`O_PATH`), with no check of who
    /// may read it: on the running system the kernel follows every link, the kernel's own ones
    /// too (a process's open files, `/proc/<pid>/map_files`); under another root the path is
    /// followed inside it (see the module's documentation).
    pub fn find(&self, abs: impl AsRef<Path>) -> io::Result<fs::File> {
        self.find_raw(&self.path(abs))
    }

    /// [`Self::find`] for a path as it lies under the root, without the FUSE check, for the
    /// tables the FUSE check itself reads.
    fn find_raw(&self, real: &Path) -> io::Result<fs::File> {
        match self.confined() {
            None => find_file(real),
            Some(root) => Ok(follow(Some(root), self.inside(real)?, self.own_folders(), true, &|_| false)?.found),
        }
    }

    /// The root, if it is not the computer's own `/`: then every path is followed inside it.
    fn confined(&self) -> Option<&Path> {
        (!self.is_live()).then(|| self.canonical_root())
    }

    fn canonical_root(&self) -> &Path {
        self.shared.canonical_root.get_or_init(|| fs::canonicalize(&self.root).unwrap_or_else(|_| self.root.clone()))
    }

    /// The part of `real` below another root: a path outside it is refused.
    fn inside<'p>(&self, real: &'p Path) -> io::Result<&'p Path> {
        real.strip_prefix(&self.root)
            .or_else(|_| real.strip_prefix(self.canonical_root()))
            .map_err(|_| io::Error::new(io::ErrorKind::PermissionDenied, "outside the root the scanner was given"))
    }

    /// The SHA-256 of an opened file, hashed once however often it is asked about while it stays
    /// the same: its first `max_bytes`, and whether that is all of it.
    pub fn sha256_once(&self, file: fs::File, max_bytes: u64) -> Option<(String, bool)> {
        let m = file.metadata().ok()?;
        let key = (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec());
        let whole = m.len() <= max_bytes;
        if let Some(known) = self.shared.hashes.lock().unwrap_or_else(|broken| broken.into_inner()).get(&key) {
            return Some((known.clone(), whole));
        }
        let hash = sha256_reader(file, max_bytes)?;
        self.shared.hashes.lock().unwrap_or_else(|broken| broken.into_inner()).insert(key, hash.clone());
        Some((hash, whole))
    }

    /// The MD5 of what the file at this path holds, as dpkg records it, made once for each state
    /// of a file. `None` if it cannot be read, or is larger than any packaged file (4 GiB).
    pub fn md5_once(&self, abs: &str) -> Option<String> {
        use md5::{Digest, Md5};
        const MOST: u64 = 4 << 30;
        let file = self.open(abs).ok()?;
        let m = file.metadata().ok()?;
        let key = (m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec());
        if let Some(known) = self.shared.md5s.lock().unwrap_or_else(|broken| broken.into_inner()).get(&key) {
            return Some(known.clone());
        }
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
        let sum = (total <= MOST).then_some(sum)?;
        self.shared.md5s.lock().unwrap_or_else(|broken| broken.into_inner()).insert(key, sum.clone());
        Some(sum)
    }

    /// Note that only the list of `package` says the file at `path` is its own.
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

    pub fn take_false_listings(&self) -> BTreeMap<String, (String, Unproven)> {
        std::mem::take(&mut *self.shared.false_listings.lock().unwrap_or_else(|broken| broken.into_inner()))
    }

    /// SHA-256 of a plain file (up to `max_bytes`), as hex. `None` if it cannot be read.
    pub fn sha256_real(&self, real: &Path, max_bytes: u64) -> Option<String> {
        sha256_reader(self.open_real(real).ok()?, max_bytes)
    }

    /// Is there something here that may be read: a file, or a folder to walk through? Not on
    /// behalf of somebody who could not read it. Ask before walking a folder whose own path may
    /// be a link.
    pub fn may_read(&self, abs: impl AsRef<Path>) -> bool {
        self.find_for_reading(&self.path(abs)).is_ok()
    }

    /// What reading left out since the last call.
    pub fn take_read_log(&self) -> ReadLog {
        std::mem::take(&mut *self.log())
    }

    fn log(&self) -> std::sync::MutexGuard<'_, ReadLog> {
        self.shared.log.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    /// Find what lies at `real` for reading, and whether somebody other than root chose it.
    ///
    /// Root reads much that others may not, and findings show lines of what was read. A person
    /// who links `~/.bashrc` to `/root/.bash_history` must not get root to read it for them. So
    /// whoever could have chosen what is there has to be able to read it themselves (pass every
    /// folder on the way and read the file, going by owner, group and rights), or it is left
    /// unread and noted. Those are the people who own a folder on the way (a home folder's
    /// owner), and, where such a path leads on through a link, also the service accounts among
    /// them. A service account's folder without a link is the system's own arrangement (`at`
    /// keeps everybody's jobs in a folder of `daemon`).
    fn find_for_reading(&self, real: &Path) -> io::Result<(fs::File, bool)> {
        let way = self.walk_to(real, true)?;
        let by_person = self.check_reading(way.folders.iter(), &way.choosers, way.through_link, &way.found, real)?;
        Ok((way.found, by_person))
    }

    /// May everybody who chose the way to `found` read it themselves (see
    /// [`Self::find_for_reading`])? `Ok(true)`: somebody other than root chose it, and may.
    fn check_reading<'h>(
        &self,
        folders: impl Iterator<Item = &'h Held> + Clone,
        choosers: &BTreeSet<u32>,
        through_link: bool,
        found: &fs::File,
        real: &Path,
    ) -> io::Result<bool> {
        // without root the scanner reads nothing the person running it could not
        // people's user ids start at 1000; 65534 is "nobody"
        let choosers: Vec<u32> =
            choosers.iter().copied().filter(|&user| through_link || (user >= 1000 && user != 65534)).collect();
        if !choosers.is_empty() && (!self.is_live() || *self.shared.root_runs.get_or_init(is_root)) {
            let target = Held::of(found)?;
            // a folder has to be listed and passed through
            let rights = if target.meta.is_dir() { 0o5 } else { 0o4 };
            for &user in &choosers {
                let (name, groups) = self.person(user);
                let may = folders.clone().all(|f| f.permits(user, &groups, 0o1))
                    && (is_dev_null(&target.meta) || target.permits(user, &groups, rights));
                if !may {
                    self.log().refused.insert(self.display(real), Refusal { user: name, through_link });
                    return Err(io::Error::other("whoever chose this path may not read what it leads to"));
                }
            }
        }
        Ok(!choosers.is_empty())
    }

    /// Open the very file a walk found (not whatever lies at its path now), for reading, on the
    /// rules of [`Self::open`]: only a plain file, and only what whoever chose the way to it may
    /// read themselves, going by the folders the walk passed. A link is followed by its path, as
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
        )?;
        read_found(entry.handle())
    }

    /// Where a walk starts: a handle on the start itself (a link not followed), its facts and the
    /// way to it; and, if it is (or leads to) a folder, a handle on that folder and the way to
    /// what is in it.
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

    /// The way to what is in `folder` (found by a walk at the end of `up`).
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

    /// [`follow`], keeping out of the FUSE file systems people mounted.
    fn walk_to(&self, real: &Path, follow_last: bool) -> io::Result<Way> {
        let fuse = self.user_fuse();
        let keep_out = |path: &Path| self.leave_alone(&fuse, path);
        match self.confined() {
            None => follow(None, real, self.own_folders(), follow_last, &keep_out),
            Some(root) => follow(Some(root), self.inside(real)?, self.own_folders(), follow_last, &keep_out),
        }
    }

    // A FUSE file system is a program: it decides what each question about it answers, and when.
    // Root is turned away at once from one a person mounted, unless /etc/fuse.conf says
    // `user_allow_other`; then the person can let root in and never answer, and nothing makes the
    // kernel give up. So the scanner does not ask. Which mounts those are comes from the kernel's
    // own table: even `fstatfs` would be a question to the program.

    fn user_fuse(&self) -> Arc<UserMounts> {
        let mut cache = self.shared.fuse.lock().unwrap_or_else(|broken| broken.into_inner());
        match &*cache {
            // read again now and then: one may be mounted while the scan runs
            Some((when, mounts)) if when.elapsed() < Duration::from_secs(1) => mounts.clone(),
            _ => {
                let mut table = String::new();
                if let Ok(file) = self.find_raw(&self.path("/proc/self/mountinfo")).and_then(|f| read_found(&f)) {
                    let _ = file.take(LARGE_READ).read_to_string(&mut table);
                }
                let mounts: Arc<UserMounts> = Arc::new(
                    user_fuse_mounts(&table).into_iter().map(|(point, user)| (self.path(point), user)).collect(),
                );
                *cache = Some((Instant::now(), mounts.clone()));
                mounts
            }
        }
    }

    /// Is `real` in one of these mounts? Then it is noted, and nothing there is looked at.
    fn leave_alone(&self, fuse: &UserMounts, real: &Path) -> bool {
        let Some((point, user)) = fuse.iter().find(|(point, _)| real.starts_with(point)) else { return false };
        let name = self.person(*user).0;
        self.log().fuse.insert(self.display(point), name);
        true
    }

    /// A walk through what is below `top`. It never opens or asks about anything in a FUSE file
    /// system somebody mounted; if `top` lies in one, there is nothing to walk. What it finds is
    /// read with [`Self::open_entry`].
    pub fn walk<'a>(&'a self, top: &Path) -> Walk<'a> {
        let fuse = self.user_fuse();
        let start = top.to_path_buf();
        // where the folder really is, so that links on the way to it hide nothing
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

    /// `fs::metadata` of a system path, without asking a person's file system.
    pub fn metadata(&self, abs: impl AsRef<Path>) -> io::Result<fs::Metadata> {
        self.metadata_real(&self.path(abs))
    }

    /// [`Self::metadata`] for a path as it lies under the root.
    pub fn metadata_real(&self, real: &Path) -> io::Result<fs::Metadata> {
        if self.is_live() && self.user_fuse().is_empty() {
            return fs::metadata(real);
        }
        self.walk_to(real, true)?.found.metadata()
    }

    /// `fs::symlink_metadata` of a system path, without asking a person's file system.
    pub fn symlink_metadata(&self, abs: impl AsRef<Path>) -> io::Result<fs::Metadata> {
        let real = self.path(abs);
        if self.is_live() && self.user_fuse().is_empty() {
            return fs::symlink_metadata(real);
        }
        self.walk_to(&real, false)?.found.metadata()
    }

    /// `fs::canonicalize` of a path as it lies under the root, without asking a person's file
    /// system.
    pub fn canonicalize_real(&self, real: &Path) -> io::Result<PathBuf> {
        if self.is_live() && self.user_fuse().is_empty() {
            return fs::canonicalize(real);
        }
        let found = self.walk_to(real, true)?.found;
        fs::read_link(format!("/proc/self/fd/{}", found.as_raw_fd()))
    }

    /// Read a symbolic link target as text (e.g. `/proc/<pid>/exe`).
    pub fn read_link(&self, abs: impl AsRef<Path>) -> Option<String> {
        let real = self.path(abs);
        let target = if self.is_live() && self.user_fuse().is_empty() {
            fs::read_link(real).ok()?
        } else {
            let found = self.walk_to(&real, false).ok()?.found;
            let target = rustix::fs::readlinkat(&found, "", Vec::new()).ok()?;
            PathBuf::from(OsStr::from_bytes(target.as_bytes()))
        };
        Some(target.to_string_lossy().into_owned())
    }

    pub fn exists(&self, abs: impl AsRef<Path>) -> bool {
        self.symlink_metadata(abs).is_ok()
    }

    /// Is a system path in a FUSE file system somebody mounted?
    pub fn in_user_fuse(&self, abs: impl AsRef<Path>) -> bool {
        let fuse = self.user_fuse();
        !fuse.is_empty() && self.leave_alone(&fuse, &self.path(abs))
    }

    /// Names in a directory, sorted. Errors (missing/denied) give an empty list, and so does a
    /// folder that whoever chose the path may not list.
    pub fn dir_names(&self, abs: impl AsRef<Path>) -> Vec<String> {
        // the folder is found and checked first, then that very folder is listed
        let Ok((found, _)) = self.find_for_reading(&self.path(abs)) else { return Vec::new() };
        let same = format!("/proc/self/fd/{}", found.as_raw_fd());
        let mut names: Vec<String> = match fs::read_dir(same) {
            Ok(rd) => rd.filter_map(|e| e.ok()).map(|e| e.file_name().to_string_lossy().into_owned()).collect(),
            Err(_) => Vec::new(),
        };
        names.sort();
        names
    }

    /// The system path a link at `link_abs` names with `target`, as text: an absolute target is
    /// that path under the root (as every reading of it is), a relative one is taken from the
    /// link's folder. `..` is left for the reading to follow, which never leads above the root.
    pub fn resolve_link_target(&self, link_abs: &str, target: &str) -> String {
        if target.starts_with('/') {
            target.to_string()
        } else {
            let parent = Path::new(link_abs).parent().map(|p| p.to_path_buf()).unwrap_or_else(|| PathBuf::from("/"));
            parent.join(target).display().to_string()
        }
    }
}

// Files the scanner reads may be anyone's, and whoever owns one can put something else in its
// place at any moment: a pipe, which makes a reader wait for ever, or a link to a device, where
// merely opening it can have an effect. So a file is first only found (`O_PATH`, which opens
// nothing), looked at through that handle, and then that very file is opened.

/// A handle on what lies at `path`, for looking at it. Links are followed.
pub fn find_file(path: &Path) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    Ok(fs::File::from(rustix::fs::open(path, OFlags::PATH | OFlags::CLOEXEC, Mode::empty())?))
}

/// Open what `found` (from [`find_file`] or the like) points at for reading, if that is a plain
/// file.
pub fn read_found(found: &fs::File) -> io::Result<fs::File> {
    use rustix::fs::{Mode, OFlags};
    if !found.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file"));
    }
    // the kernel's own way back to exactly the file the handle is on
    let same = format!("/proc/self/fd/{}", found.as_raw_fd());
    Ok(fs::File::from(rustix::fs::open(same, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())?))
}

/// What [`follow`] saw on the way to a file.
struct Way {
    /// A handle on what the path leads to (`O_PATH`).
    found: fs::File,
    /// The folders passed through.
    folders: Vec<Held>,
    /// The users other than root who own a folder or link on the way, and so could change it.
    choosers: BTreeSet<u32>,
    /// A link on the way is one of theirs, or lies in a folder of theirs.
    through_link: bool,
}

/// Walk to `path` as the kernel would, one name at a time, noting whose folders and links lead
/// there. Folders in `system` (the root's own and those above it) are nobody's choice, and
/// neither is anything the kernel itself shows in `/proc` and `/sys`. A last link is only
/// followed with `follow_last`. Nothing `keep_out` names is opened or asked about.
///
/// With `root` (another root, with every link in its own path resolved), `path` is taken below
/// it and followed as inside a `chroot`: see the module's documentation.
fn follow(
    root: Option<&Path>,
    path: &Path,
    system: &[(u64, u64)],
    follow_last: bool,
    keep_out: &dyn Fn(&Path) -> bool,
) -> io::Result<Way> {
    use rustix::fs::{openat, readlinkat, Mode, OFlags, CWD};
    let step = OFlags::PATH | OFlags::CLOEXEC;
    let open_dir = |path: &Path| -> io::Result<fs::File> {
        Ok(fs::File::from(openat(CWD, path, step | OFlags::DIRECTORY, Mode::empty())?))
    };
    // the folder an absolute path starts at, and its name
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
    // where `at` is, by name
    let mut here = if absolute { top.to_path_buf() } else { PathBuf::new() };
    let kept_out = || io::Error::other("in a FUSE file system that somebody mounted");
    let (mut folders, mut choosers, mut links, mut through_link) = (Vec::new(), BTreeSet::new(), 0, false);
    while let Some(name) = names.pop_front() {
        // `..` never leads above another root (the kernel keeps `/` where it is by itself)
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
        let mut meta = next.metadata()?;
        if meta.file_type().is_symlink() && (follow_last || !names.is_empty()) {
            links += 1;
            if links > 40 {
                return Err(rustix::io::Errno::LOOP.into());
            }
            if kernels(&next) {
                // "/proc/self", or a process's open files: only the kernel can follow these, and
                // it follows them on the computer's own root, never inside another one
                if root.is_some() {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        "a link of the kernel's leads outside the root",
                    ));
                }
                next = fs::File::from(openat(&at, &name, step, Mode::empty())?);
                // where it led, learnt without asking the file system there
                there = fs::read_link(format!("/proc/self/fd/{}", next.as_raw_fd()))?;
                if keep_out(&there) {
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
                // an absolute target starts again at the root (another root's, not the computer's)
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

/// The way, if what it found lies under `root`: a folder on it may have been moved elsewhere
/// while it was followed, and `..` from there goes wherever it now is.
fn within(root: Option<&Path>, way: Way) -> io::Result<Way> {
    let Some(root) = root else { return Ok(way) };
    let place = fs::read_link(format!("/proc/self/fd/{}", way.found.as_raw_fd()))?;
    if place.starts_with(root) {
        Ok(way)
    } else {
        Err(io::Error::new(io::ErrorKind::PermissionDenied, "what the path leads to is no longer under the root"))
    }
}

/// Is this one of the kernel's own file systems (`/proc`, `/sys`)?
fn kernels(file: &fs::File) -> bool {
    // PROC_SUPER_MAGIC and SYSFS_MAGIC
    rustix::fs::fstatfs(file).is_ok_and(|s| [0x9fa0, 0x6265_6572].contains(&(s.f_type as u32)))
}

/// A file or folder found on the way, with what says who may use it.
#[derive(Debug)]
pub(crate) struct Held {
    /// A handle on it (`O_PATH`), until its access list is read.
    file: Option<fs::File>,
    meta: fs::Metadata,
    /// Read when it is first needed.
    acl: OnceLock<Acl>,
}

impl Held {
    fn of(file: &fs::File) -> io::Result<Held> {
        Ok(Held { file: Some(file.try_clone()?), meta: file.metadata()?, acl: OnceLock::new() })
    }

    /// The same, with its access list read and its handle closed: for a walk, which may keep many.
    fn settled(&self) -> io::Result<Held> {
        Ok(Held { file: None, meta: self.meta.clone(), acl: OnceLock::from(self.acl().clone()) })
    }

    fn acl(&self) -> &Acl {
        self.acl.get_or_init(|| self.file.as_ref().map_or(Acl::Unknown, access_list))
    }

    /// May this user do `rights` with it, by owner, group, rights and its access list?
    fn permits(&self, user: u32, groups: &BTreeSet<u32>, rights: u32) -> bool {
        permits(self.meta.uid(), self.meta.gid(), self.meta.mode(), self.acl(), user, groups, rights)
    }
}

/// The way a walk took to a folder: the folders on it and who could change them.
#[derive(Debug)]
pub struct Trail {
    up: Option<Arc<Trail>>,
    folders: Vec<Held>,
    choosers: BTreeSet<u32>,
    through_link: bool,
}

impl Trail {
    /// Every folder on the way, from the top.
    fn folders(&self) -> Vec<&Held> {
        let mut out: Vec<&Held> = self.up.as_ref().map(|up| up.folders()).unwrap_or_default();
        out.extend(self.folders.iter());
        out
    }
}

/// What [`SysRoot::walk_start`] found.
pub(crate) struct StartFound {
    pub(crate) found: fs::File,
    pub(crate) meta: fs::Metadata,
    pub(crate) trail: Arc<Trail>,
    pub(crate) folder: Option<(fs::File, Arc<Trail>)>,
}

/// A file's POSIX access list (`setfacl`), as far as the scanner can tell.
#[derive(Debug, Clone, PartialEq)]
pub enum Acl {
    /// It has none: owner, group and rights say it all.
    Plain,
    /// Its entries: (tag, rights, id).
    Entries(Vec<(u16, u16, u32)>),
    /// It has one that could not be read: nobody is let through on its account.
    Unknown,
}

/// The access list of what `file` (a handle from [`find_file`] or the like) is on.
pub fn access_list(file: &fs::File) -> Acl {
    let mut value = [0u8; 4096];
    // the attribute is asked of the file the handle is on, through the kernel's own way to it
    match rustix::fs::getxattr(format!("/proc/self/fd/{}", file.as_raw_fd()), "system.posix_acl_access", &mut value[..])
    {
        Ok(length) => value
            .get(..length)
            .and_then(crate::modules::persistence::python::parse_acl)
            .map_or(Acl::Unknown, Acl::Entries),
        Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Acl::Plain,
        Err(_) => Acl::Unknown,
    }
}

/// The FUSE mounts of a `/proc/self/mountinfo` table that somebody other than root made:
/// (mount point, user id).
pub fn user_fuse_mounts(table: &str) -> Vec<(String, u32)> {
    table
        .lines()
        .filter_map(|line| {
            // id parent device root point options … - type source super-options
            let (left, right) = line.split_once(" - ")?;
            let point = left.split_whitespace().nth(4)?;
            let mut right = right.split_whitespace();
            let (kind, _, options) = (right.next()?, right.next()?, right.next()?);
            // "fuseblk" is a FUSE file system on a disk (ntfs-3g), usually mounted by root
            if kind != "fuse" && kind != "fuseblk" && !kind.starts_with("fuse.") {
                return None;
            }
            let user: u32 = options.split(',').find_map(|o| o.strip_prefix("user_id="))?.parse().ok()?;
            (user != 0).then(|| (unescape_mount(point), user))
        })
        .collect()
}

/// A mount point as the kernel writes it: space, tab, line break and backslash as `\040` etc.
fn unescape_mount(point: &str) -> String {
    point.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

/// Do owner, group, rights and access list let this user do `rights` (4 read, 1 pass) with a
/// file of `owner` and `group`? As the kernel decides (POSIX.1e): the owner goes by the owner's
/// rights; then an entry for the user by name, limited by the mask; then every group of the
/// user's that has an entry (the file's own group too), limited by the mask, and any one of them
/// is enough; only somebody in none of these goes by the rights for others. A group entry that
/// says no is not passed over for the rights of others.
pub fn permits(owner: u32, group: u32, mode: u32, acl: &Acl, user: u32, groups: &BTreeSet<u32>, rights: u32) -> bool {
    const USER: u16 = 0x02;
    const OWNING_GROUP: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    let by_mode = |shift: u32| (mode >> shift) & rights == rights;
    if owner == user {
        return by_mode(6);
    }
    let entries = match acl {
        Acl::Plain => return by_mode(if groups.contains(&group) { 3 } else { 0 }),
        Acl::Unknown => return false,
        Acl::Entries(entries) => entries,
    };
    let wanted = rights as u16;
    let mask = entries.iter().find(|e| e.0 == MASK).map_or(7, |e| e.1);
    if let Some(named) = entries.iter().find(|e| e.0 == USER && e.2 == user) {
        return named.1 & mask & wanted == wanted;
    }
    let mut matched = entries
        .iter()
        .filter(|e| (e.0 == OWNING_GROUP && groups.contains(&group)) || (e.0 == GROUP && groups.contains(&e.2)))
        .peekable();
    if matched.peek().is_some() {
        return matched.any(|e| e.1 & mask & wanted == wanted);
    }
    by_mode(0)
}

/// User id → (name, group ids) from the text of passwd and group.
fn people_of(passwd: &str, group: &str) -> BTreeMap<u32, (String, BTreeSet<u32>)> {
    let mut people: BTreeMap<u32, (String, BTreeSet<u32>)> = BTreeMap::new();
    for fields in passwd.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
        if let (Ok(uid), Ok(gid)) = (fields[2].parse(), fields[3].parse()) {
            people.entry(uid).or_insert_with(|| (fields[0].to_string(), BTreeSet::new())).1.insert(gid);
        }
    }
    for fields in group.lines().map(|l| l.split(':').collect::<Vec<_>>()).filter(|f| f.len() >= 4) {
        let Ok(gid) = fields[2].parse::<u32>() else { continue };
        for member in fields[3].split(',').map(str::trim) {
            for (_, groups) in people.values_mut().filter(|(name, _)| name == member) {
                groups.insert(gid);
            }
        }
    }
    people
}

/// Is this the null device (character device 1:3)?
fn is_dev_null(meta: &fs::Metadata) -> bool {
    meta.file_type().is_char_device() && meta.rdev() == rustix::fs::makedev(1, 3)
}

/// SHA-256 of what an open file holds (up to `max_bytes`), as hex.
pub fn sha256_reader(file: fs::File, max_bytes: u64) -> Option<String> {
    let mut reader = file.take(max_bytes);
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

/// Effective user id of this process (read from /proc/self/status,
/// so no `unsafe` is needed). `None` if it cannot be determined.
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
