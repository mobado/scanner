//! Directory walks that check before they open anything: a folder the walk must skip (a file
//! system mounted by a user, a filtered part) is never opened or queried. Links are not followed,
//! except that the start of the walk may be one.
//!
//! The owner of a folder can change its contents during the walk: replace a folder with a link to
//! another folder, move the folder away, or replace a file with another one. So nothing below the
//! start is looked up by path:
//!
//! * each entry is opened by name in the folder that listed it (`openat`, `O_PATH`, `O_NOFOLLOW`)
//!   and keeps that handle and its metadata from that moment ([`Entry::metadata`]);
//! * a folder is walked through that same handle, and its listing is read from the handle, never
//!   from its path;
//! * [`crate::sys::SysRoot::open_entry`] opens exactly the file the walk found, and decides who may
//!   read it from the path the walk took (the owners, modes and access lists of its folders).
//!
//! At most [`OPEN`] folders are held open. When a deeper folder needs a slot, the remaining listing
//! of the highest open folder is read into memory and its handle closed. When the walk returns to
//! it, it is opened again by name from the nearest open folder above, and every folder on the way
//! must still be the same one (device and inode); otherwise it is not walked further. Paths are
//! kept only to name what was found.

use crate::sys::{SysRoot, Trail};
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The maximum number of folders a walk holds open (the start folder is always one of them).
pub const OPEN: usize = 10;

/// The most names of one folder a walk takes up. A folder with more (a user can make millions) is
/// left unfinished: the rest of its names is never collected or read, the walk goes on in other
/// folders, and the folder is noted in the read log ([`crate::sys::ReadLog::big_dirs`]).
pub const MAX_NAMES_PER_DIR: usize = 200_000;

/// How deep below its start a walk goes. A folder at this depth is not entered: it is noted in the
/// read log ([`crate::sys::ReadLog::deep_dirs`]). Debian's own trees are far shallower; a deeper
/// one (a user can make a path of thousands of levels) is a way to make the scan use its memory or
/// to hide something at the bottom.
pub const MAX_DEPTH: usize = 256;

/// One file or folder found by a walk, identified by a handle on exactly that object.
#[derive(Debug)]
pub struct Entry {
    path: PathBuf,
    depth: usize,
    meta: fs::Metadata,
    /// An `O_PATH` handle on it; for a link, on the link itself.
    found: fs::File,
    /// The path to the folder that contains it.
    trail: Arc<Trail>,
}

impl Entry {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or(self.path.as_os_str())
    }

    pub fn file_type(&self) -> fs::FileType {
        self.meta.file_type()
    }

    /// 0 for the folder the walk started at.
    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn path_is_symlink(&self) -> bool {
        self.meta.file_type().is_symlink()
    }

    /// The entry's metadata as the walk found it: links are not followed, and nothing placed at
    /// its path since then affects it.
    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        Ok(self.meta.clone())
    }

    /// The `O_PATH` handle on exactly what the walk found.
    pub fn handle(&self) -> &fs::File {
        &self.found
    }

    pub(crate) fn trail(&self) -> &Arc<Trail> {
        &self.trail
    }
}

/// An `O_PATH` handle on `name` in `folder`, never through a link; with `dir`, it must be a folder.
fn look_in(folder: &fs::File, name: &OsStr, dir: bool) -> io::Result<fs::File> {
    use rustix::fs::{openat, Mode, OFlags};
    let flags =
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | if dir { OFlags::DIRECTORY } else { OFlags::empty() };
    Ok(fs::File::from(openat(folder, name, flags, Mode::empty())?))
}

/// The remaining listing of one folder.
enum Level {
    /// Read from the folder while the walk proceeds.
    Open(fs::ReadDir),
    /// The names, already read (because they were sorted, or the folder's handle was closed).
    Names(std::vec::IntoIter<io::Result<OsString>>),
}

/// A folder being walked.
struct Folder {
    /// The depth of its contents.
    depth: usize,
    /// Its name in the parent folder, and its identity (device, inode), to open it again.
    name: OsString,
    id: (u64, u64),
    /// Closed when deeper folders need the slot.
    handle: Option<Arc<fs::File>>,
    /// The path to its contents, including this folder.
    trail: Arc<Trail>,
    level: Level,
    /// How many of its names were taken so far.
    taken: usize,
}

/// A folder to enter when the walk continues.
struct Next {
    /// Its path, for the start only; below it the walk's own path grows by `name`.
    path: PathBuf,
    depth: usize,
    name: OsString,
    handle: fs::File,
    trail: Arc<Trail>,
}

type NameOrder<'a> = Box<dyn FnMut(&OsStr, &OsStr) -> Ordering + 'a>;
type Test<'a> = Box<dyn Fn(&Path) -> bool + 'a>;
type Wanted<'a> = Box<dyn FnMut(&Entry) -> bool + 'a>;

/// A depth-first walk that yields each folder before its contents. Made by [`crate::sys::SysRoot::walk`].
pub struct Walk<'a> {
    sys: &'a SysRoot,
    start: Option<PathBuf>,
    /// Paths that must not be touched at all.
    keep_out: Test<'a>,
    /// Every filter must accept an entry for it to be yielded and, for a folder, entered.
    wanted: Vec<Wanted<'a>>,
    order: Option<NameOrder<'a>>,
    max_depth: usize,
    levels: Vec<Folder>,
    /// The path of the deepest folder: one buffer for the whole walk, grown and shortened by one
    /// name per level (a path per level takes memory in proportion to the depth squared).
    here: PathBuf,
    next_folder: Option<Next>,
}

impl<'a> Walk<'a> {
    pub(crate) fn new(sys: &'a SysRoot, start: &Path, keep_out: impl Fn(&Path) -> bool + 'a) -> Self {
        Walk {
            sys,
            start: Some(start.to_path_buf()),
            keep_out: Box::new(keep_out),
            wanted: Vec::new(),
            order: None,
            max_depth: MAX_DEPTH,
            levels: Vec::new(),
            here: PathBuf::new(),
            next_folder: None,
        }
    }

    /// Go at most this many levels below the start.
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth.min(MAX_DEPTH);
        self
    }

    /// Leave these paths too, before anything is opened or asked about them (a mount point of a
    /// network disk that does not answer would hold the walk at the first question).
    pub fn keep_out_also(mut self, test: impl Fn(&Path) -> bool + 'a) -> Self {
        let before = std::mem::replace(&mut self.keep_out, Box::new(|_| false));
        self.keep_out = Box::new(move |path| before(path) || test(path));
        self
    }

    /// Yield only entries `wanted` accepts, and enter only such folders.
    pub fn filter_entry(mut self, wanted: impl FnMut(&Entry) -> bool + 'a) -> Self {
        self.wanted.push(Box::new(wanted));
        self
    }

    /// Yield each folder's entries in this order of their names.
    pub fn sort_by_name(mut self, order: impl FnMut(&OsStr, &OsStr) -> Ordering + 'a) -> Self {
        self.order = Some(Box::new(order));
        self
    }

    /// Do not enter the folder that was just yielded.
    pub fn skip_current_dir(&mut self) {
        self.next_folder = None;
    }

    fn accept(&mut self, entry: &Entry) -> bool {
        self.wanted.iter_mut().all(|wanted| wanted(entry))
    }

    /// Close handles of higher folders until fewer than `OPEN` are open (the start always stays open).
    fn make_room(&mut self) {
        while self.levels.iter().filter(|f| f.handle.is_some()).count() >= OPEN {
            let Some(folder) = self.levels.iter_mut().skip(1).find(|f| f.handle.is_some()) else { return };
            if let Level::Open(list) = &mut folder.level {
                let names: Vec<io::Result<OsString>> =
                    list.take(MAX_NAMES_PER_DIR + 1).map(|listed| listed.map(|e| e.file_name())).collect();
                folder.level = Level::Names(names.into_iter());
            }
            folder.handle = None;
        }
    }

    fn open(&mut self, next: Next) -> io::Result<()> {
        let id = {
            let m = next.handle.metadata()?;
            (m.dev(), m.ino())
        };
        // the listing of exactly the folder the handle refers to
        let list = fs::read_dir(format!("/proc/self/fd/{}", next.handle.as_raw_fd()))?;
        let level = match &mut self.order {
            Some(order) => {
                let (mut names, errors): (Vec<_>, Vec<_>) = list
                    .take(MAX_NAMES_PER_DIR + 1)
                    .map(|listed| listed.map(|e| e.file_name()))
                    .partition(|r| r.is_ok());
                names.sort_by(|a, b| match (a, b) {
                    (Ok(a), Ok(b)) => order(a, b),
                    _ => Ordering::Equal,
                });
                Level::Names(errors.into_iter().chain(names).collect::<Vec<_>>().into_iter())
            }
            None => Level::Open(list),
        };
        self.make_room();
        if self.levels.is_empty() {
            self.here = next.path;
        } else {
            self.here.push(&next.name);
        }
        self.levels.push(Folder {
            depth: next.depth + 1,
            name: next.name,
            id,
            handle: Some(Arc::new(next.handle)),
            trail: next.trail,
            level,
            taken: 0,
        });
        Ok(())
    }

    /// The handle on the deepest folder, opened again if it was closed: by name from the nearest open
    /// folder above, with every folder on the way checked to be the same one as before.
    fn deepest_handle(&mut self) -> io::Result<Arc<fs::File>> {
        let last = self.levels.len() - 1;
        if let Some(handle) = &self.levels[last].handle {
            return Ok(handle.clone());
        }
        let open = (0..last)
            .rev()
            .find(|&i| self.levels[i].handle.is_some())
            .ok_or_else(|| io::Error::other("no folder of the walk is open"))?;
        let mut at =
            self.levels[open].handle.clone().ok_or_else(|| io::Error::other("no folder of the walk is open"))?;
        for folder in &self.levels[open + 1..] {
            let found = look_in(&at, &folder.name, true)?;
            if self.sys.entered_user_fuse(&at, &found) {
                return Err(io::Error::other(format!(
                    "{} was replaced while it was walked",
                    folder.name.to_string_lossy()
                )));
            }
            let m = found.metadata()?;
            if (m.dev(), m.ino()) != folder.id {
                return Err(io::Error::other(format!(
                    "{} was replaced while it was walked",
                    folder.name.to_string_lossy()
                )));
            }
            at = Arc::new(found);
        }
        self.make_room();
        self.levels[last].handle = Some(at.clone());
        Ok(at)
    }

    /// Leave the deepest folder: its name goes off the path.
    fn leave(&mut self) {
        if self.levels.pop().is_some() {
            self.here.pop();
        }
    }

    /// The first step: the folder (or file) the walk starts at.
    fn begin(&mut self, start: PathBuf) -> Option<io::Result<Entry>> {
        if (self.keep_out)(&start) {
            return None;
        }
        let start_found = match self.sys.walk_start(&start) {
            Ok(found) => found,
            Err(e) => return Some(Err(e)),
        };
        let entry =
            Entry { path: start, depth: 0, meta: start_found.meta, found: start_found.found, trail: start_found.trail };
        if !self.accept(&entry) {
            return None;
        }
        if let Some((handle, trail)) = start_found.folder.filter(|_| self.max_depth > 0) {
            self.next_folder = Some(Next { path: entry.path.clone(), depth: 0, name: OsString::new(), handle, trail });
        }
        Some(Ok(entry))
    }
}

impl Iterator for Walk<'_> {
    type Item = io::Result<Entry>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(start) = self.start.take() {
            return self.begin(start);
        }
        loop {
            // the module's time is up: the rest of the walk is left (see `deadline`)
            if crate::deadline::passed() {
                return None;
            }
            if let Some(next) = self.next_folder.take() {
                if let Err(e) = self.open(next) {
                    return Some(Err(e));
                }
            }
            let top = self.levels.last_mut()?;
            let listed = match &mut top.level {
                Level::Open(list) => list.next().map(|listed| listed.map(|e| e.file_name())),
                Level::Names(names) => names.next(),
            };
            let name = match listed {
                None => {
                    self.leave();
                    continue;
                }
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(name)) => name,
            };
            top.taken += 1;
            if top.taken > MAX_NAMES_PER_DIR {
                // the rest of this folder is left; the walk goes on elsewhere
                self.sys.note_big_dir(&self.sys.system_path(&self.here));
                self.leave();
                continue;
            }
            let (path, depth, trail) = (self.here.join(&name), top.depth, top.trail.clone());
            // checked before anything is asked about it
            if (self.keep_out)(&path) {
                continue;
            }
            let folder = match self.deepest_handle() {
                Ok(folder) => folder,
                Err(e) => {
                    // a folder that is no longer the one listed is not walked further
                    self.leave();
                    return Some(Err(e));
                }
            };
            let found = match look_in(&folder, &name, false) {
                Ok(found) => found,
                Err(e) => return Some(Err(e)),
            };
            // a user's FUSE file system mounted here since the walk began: nothing in it is asked
            if self.sys.entered_user_fuse(&folder, &found) {
                continue;
            }
            // a name that is not text is noted, whatever the caller then does with the path
            if name.to_str().is_none() {
                self.sys.note_odd_name(&self.sys.system_path(&path));
            }
            let entry = match found.metadata() {
                Ok(meta) => Entry { path, depth, meta, found, trail },
                Err(e) => return Some(Err(e)),
            };
            if !self.accept(&entry) {
                continue;
            }
            if entry.meta.is_dir() && entry.depth >= MAX_DEPTH {
                // too deep: not entered, and noted
                self.sys.note_deep_dir(&self.sys.system_path(&entry.path));
            } else if entry.meta.is_dir() && entry.depth < self.max_depth {
                match entry.found.try_clone() {
                    Ok(handle) => {
                        let trail = self.sys.trail_below(&entry.trail, &entry.found, &entry.meta);
                        self.next_folder =
                            Some(Next { path: entry.path.clone(), depth: entry.depth, name, handle, trail });
                    }
                    Err(e) => return Some(Err(e)),
                }
            }
            return Some(Ok(entry));
        }
    }
}
