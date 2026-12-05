//! Walks through folders that ask before they open: a folder the walk is told to leave alone (a
//! file system somebody mounted, a part that is skipped) is never opened or looked up. Links are
//! not followed, except that the folder the walk starts at may be one.
//!
//! Whoever owns a folder can swap what is in it while the walk goes through it: put a link to
//! another folder where a folder was, move the folder away, or put another file where a file was.
//! So below the start nothing is looked up by its path:
//!
//! * each entry is found by its name in the folder that listed it (`openat`, `O_PATH`,
//!   `O_NOFOLLOW`), and keeps that handle and the facts it had then ([`Entry::metadata`]);
//! * a folder is walked through that same handle, its list read from it, never from its path;
//! * [`crate::sys::SysRoot::open_entry`] opens exactly the file the walk found, with the way to it
//!   (who owns the folders on it, their rights and access lists) to decide who may read it.
//!
//! At most [`OPEN`] folders are held open. When a deeper folder needs a place, the rest of the
//! list of the highest one held is read into memory and its handle closed; when the walk comes
//! back to it, it is found again by name from the nearest folder above that is still open, and each
//! folder on the way must be the very one it was (device and inode), or it is not walked further.
//! Paths are kept only to name what was found.

use crate::sys::{SysRoot, Trail};
use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The most folders a walk holds open (the one it started at always is).
pub const OPEN: usize = 10;

/// One file or folder a walk came to: the very one, by a handle on it.
#[derive(Debug)]
pub struct Entry {
    path: PathBuf,
    depth: usize,
    meta: fs::Metadata,
    /// A handle (`O_PATH`) on it; on a link, on the link itself.
    found: fs::File,
    /// The way to the folder it lies in.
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

    /// The entry's own facts as the walk found them: a link is not followed, and nothing put at
    /// its path since answers for it.
    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        Ok(self.meta.clone())
    }

    pub(crate) fn handle(&self) -> &fs::File {
        &self.found
    }

    pub(crate) fn trail(&self) -> &Arc<Trail> {
        &self.trail
    }
}

/// A handle (`O_PATH`) on `name` in `folder`, never through a link; `dir`: it must be a folder.
fn look_in(folder: &fs::File, name: &OsStr, dir: bool) -> io::Result<fs::File> {
    use rustix::fs::{openat, Mode, OFlags};
    let flags =
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | if dir { OFlags::DIRECTORY } else { OFlags::empty() };
    Ok(fs::File::from(openat(folder, name, flags, Mode::empty())?))
}

/// What is left of one folder's list.
enum Level {
    /// Read from the folder as the walk goes.
    Open(fs::ReadDir),
    /// The names, read already (sorted, or the folder's handle was closed).
    Names(std::vec::IntoIter<io::Result<OsString>>),
}

/// A folder being walked.
struct Folder {
    /// The depth of what is in it.
    depth: usize,
    path: PathBuf,
    /// Its name in the folder above, and what it is (device, inode), to find it again.
    name: OsString,
    id: (u64, u64),
    /// Closed when deeper folders need the place.
    handle: Option<Arc<fs::File>>,
    /// The way to what is in it, this folder included.
    trail: Arc<Trail>,
    level: Level,
}

/// A folder to go into once the walk goes on.
struct Next {
    path: PathBuf,
    depth: usize,
    name: OsString,
    handle: fs::File,
    trail: Arc<Trail>,
}

type NameOrder<'a> = Box<dyn FnMut(&OsStr, &OsStr) -> Ordering + 'a>;
type Test<'a> = Box<dyn Fn(&Path) -> bool + 'a>;
type Wanted<'a> = Box<dyn FnMut(&Entry) -> bool + 'a>;

/// A walk, depth first, each folder before what is in it. Made by [`crate::sys::SysRoot::walk`].
pub struct Walk<'a> {
    sys: &'a SysRoot,
    start: Option<PathBuf>,
    /// Paths that must not be touched at all.
    keep_out: Test<'a>,
    /// All have to say yes for an entry to be given, and a folder to be opened.
    wanted: Vec<Wanted<'a>>,
    order: Option<NameOrder<'a>>,
    max_depth: usize,
    levels: Vec<Folder>,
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
            max_depth: usize::MAX,
            levels: Vec::new(),
            next_folder: None,
        }
    }

    /// Go at most this many levels below the start.
    pub fn max_depth(mut self, depth: usize) -> Self {
        self.max_depth = depth;
        self
    }

    /// Give only the entries `wanted` accepts, and open only such folders.
    pub fn filter_entry(mut self, wanted: impl FnMut(&Entry) -> bool + 'a) -> Self {
        self.wanted.push(Box::new(wanted));
        self
    }

    /// Give each folder's entries in this order of their names.
    pub fn sort_by_name(mut self, order: impl FnMut(&OsStr, &OsStr) -> Ordering + 'a) -> Self {
        self.order = Some(Box::new(order));
        self
    }

    /// Do not go into the folder that was just given.
    pub fn skip_current_dir(&mut self) {
        self.next_folder = None;
    }

    fn accept(&mut self, entry: &Entry) -> bool {
        self.wanted.iter_mut().all(|wanted| wanted(entry))
    }

    /// Close folders above until at most `OPEN - 1` are held besides the newest (and the start).
    fn make_room(&mut self) {
        while self.levels.iter().filter(|f| f.handle.is_some()).count() >= OPEN {
            let Some(folder) = self.levels.iter_mut().skip(1).find(|f| f.handle.is_some()) else { return };
            if let Level::Open(list) = &mut folder.level {
                let names: Vec<io::Result<OsString>> = list.map(|listed| listed.map(|e| e.file_name())).collect();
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
        // the list of exactly the folder the handle is on
        let list = fs::read_dir(format!("/proc/self/fd/{}", next.handle.as_raw_fd()))?;
        let level = match &mut self.order {
            Some(order) => {
                let (mut names, errors): (Vec<_>, Vec<_>) =
                    list.map(|listed| listed.map(|e| e.file_name())).partition(|r| r.is_ok());
                names.sort_by(|a, b| match (a, b) {
                    (Ok(a), Ok(b)) => order(a, b),
                    _ => Ordering::Equal,
                });
                Level::Names(errors.into_iter().chain(names).collect::<Vec<_>>().into_iter())
            }
            None => Level::Open(list),
        };
        self.make_room();
        self.levels.push(Folder {
            depth: next.depth + 1,
            path: next.path,
            name: next.name,
            id,
            handle: Some(Arc::new(next.handle)),
            trail: next.trail,
            level,
        });
        Ok(())
    }

    /// The handle on the deepest folder, found again if it was closed: by name from the nearest
    /// open folder above, each folder on the way the very one it was.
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
            let m = found.metadata()?;
            if (m.dev(), m.ino()) != folder.id {
                return Err(io::Error::other(format!("{} was replaced while it was walked", folder.path.display())));
            }
            at = Arc::new(found);
        }
        self.make_room();
        self.levels[last].handle = Some(at.clone());
        Ok(at)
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
                    self.levels.pop();
                    continue;
                }
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(name)) => name,
            };
            let (path, depth, trail) = (top.path.join(&name), top.depth, top.trail.clone());
            // before anything asks about it
            if (self.keep_out)(&path) {
                continue;
            }
            let folder = match self.deepest_handle() {
                Ok(folder) => folder,
                Err(e) => {
                    // a folder that is no longer the one listed is not walked further
                    self.levels.pop();
                    return Some(Err(e));
                }
            };
            let entry = match look_in(&folder, &name, false)
                .and_then(|found| Ok(Entry { path, depth, meta: found.metadata()?, found, trail }))
            {
                Ok(entry) => entry,
                Err(e) => return Some(Err(e)),
            };
            if !self.accept(&entry) {
                continue;
            }
            if entry.meta.is_dir() && entry.depth < self.max_depth {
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
