//! Walks through folders that ask before they open: a folder the walk is told to leave alone (a
//! file system somebody mounted, a part that is skipped) is never opened or looked up. Links are
//! not followed, except that the folder the walk starts at may be one.
//!
//! Whoever owns a folder can swap what is in it while the walk goes through it: put a link to
//! another folder where a folder was, or move the folder itself away. So nothing below the start
//! is looked up by its path. Each folder is opened from the handle on the folder it was listed in,
//! refusing a link (`O_NOFOLLOW`, `O_DIRECTORY`), and its list is read through that very handle;
//! what is said of an entry is asked of the folder that listed it. A folder swapped for a link
//! between being listed and being opened is reported as an error, never walked. Paths are kept
//! only to name what was found.

use std::cmp::Ordering;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io;
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The most folders a walk holds open; of those further up, the rest of the list is read.
const OPEN: usize = 10;

/// One file or folder a walk came to.
#[derive(Debug)]
pub struct Entry {
    path: PathBuf,
    depth: usize,
    kind: fs::FileType,
    place: Place,
}

/// Where an entry was found, to ask about it again.
#[derive(Debug)]
enum Place {
    /// The start: its own facts, a link not followed.
    Start(fs::Metadata),
    /// The folder that listed it, and its name there.
    In(Arc<fs::File>, OsString),
}

impl Entry {
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn file_name(&self) -> &OsStr {
        self.path.file_name().unwrap_or(self.path.as_os_str())
    }

    pub fn file_type(&self) -> fs::FileType {
        self.kind
    }

    /// 0 for the folder the walk started at.
    pub fn depth(&self) -> usize {
        self.depth
    }

    pub fn path_is_symlink(&self) -> bool {
        self.kind.is_symlink()
    }

    /// The entry's own facts: a link is not followed. Asked of the folder that listed it, so
    /// that a folder swapped for a link on the way cannot answer for it.
    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        match &self.place {
            Place::Start(meta) => Ok(meta.clone()),
            Place::In(folder, name) => look_in(folder, name, false)?.metadata(),
        }
    }
}

/// A handle (`O_PATH`) on `name` in `folder`, never through a link; `dir`: it must be a folder.
fn look_in(folder: &fs::File, name: &OsStr, dir: bool) -> io::Result<fs::File> {
    use rustix::fs::{openat, Mode, OFlags};
    let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC | if dir { OFlags::DIRECTORY } else { OFlags::empty() };
    Ok(fs::File::from(openat(folder, name, flags, Mode::empty())?))
}

type Listed = io::Result<fs::DirEntry>;

/// What is left of one folder's list.
enum Level {
    Open(fs::ReadDir),
    Read(std::vec::IntoIter<Listed>),
    Sorted(std::vec::IntoIter<io::Result<Entry>>),
}

/// One folder being walked: its depth, name and handle, and what is left of its list.
struct Folder {
    depth: usize,
    path: PathBuf,
    handle: Arc<fs::File>,
    level: Level,
}

/// How to open a folder the walk is to go into.
enum Opener {
    /// The start, found already.
    Found(fs::File),
    /// By its name in the folder that listed it.
    Child(Arc<fs::File>, OsString),
}

type Order<'a> = Box<dyn FnMut(&Entry, &Entry) -> Ordering + 'a>;
type Test<'a> = Box<dyn Fn(&Path) -> bool + 'a>;
type Wanted<'a> = Box<dyn FnMut(&Entry) -> bool + 'a>;
type StartOpener<'a> = Box<dyn Fn(&Path) -> io::Result<(fs::File, fs::Metadata)> + 'a>;

/// A walk, depth first, each folder before what is in it. Made by [`crate::sys::SysRoot::walk`].
pub struct Walk<'a> {
    start: Option<PathBuf>,
    /// Finds the start: (a handle on what it leads to, its own facts).
    open_start: StartOpener<'a>,
    /// Paths that must not be touched at all.
    keep_out: Test<'a>,
    /// All have to say yes for an entry to be given, and a folder to be opened.
    wanted: Vec<Wanted<'a>>,
    order: Option<Order<'a>>,
    max_depth: usize,
    levels: Vec<Folder>,
    /// The folder just given, opened when the walk goes on.
    next_folder: Option<(PathBuf, usize, Opener)>,
}

impl<'a> Walk<'a> {
    /// `open_start` finds the start: a handle on what its path leads to (`O_PATH`, a link
    /// followed) and the start's own facts.
    pub fn new(start: &Path, keep_out: impl Fn(&Path) -> bool + 'a, open_start: impl Fn(&Path) -> io::Result<(fs::File, fs::Metadata)> + 'a) -> Self {
        Walk {
            start: Some(start.to_path_buf()),
            open_start: Box::new(open_start),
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

    /// Give each folder's entries in this order.
    pub fn sort_by(mut self, order: impl FnMut(&Entry, &Entry) -> Ordering + 'a) -> Self {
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

    fn entry(&self, listed: Listed, depth: usize, folder: &Path, handle: &Arc<fs::File>) -> Option<io::Result<Entry>> {
        let listed = match listed {
            Ok(listed) => listed,
            Err(e) => return Some(Err(e)),
        };
        let name = listed.file_name();
        let path = folder.join(&name);
        // before anything asks about it
        if (self.keep_out)(&path) {
            return None;
        }
        // the kind the folder's list gives (or, where it gives none, asked of the very folder)
        Some(listed.file_type().map(|kind| Entry { path, depth, kind, place: Place::In(handle.clone(), name) }))
    }

    fn open(&mut self, folder: PathBuf, depth: usize, opener: Opener) -> io::Result<()> {
        let handle = Arc::new(match opener {
            Opener::Found(handle) => handle,
            Opener::Child(parent, name) => look_in(&parent, &name, true)?,
        });
        // the list of exactly the folder the handle is on
        let list = fs::read_dir(format!("/proc/self/fd/{}", handle.as_raw_fd()))?;
        let level = if self.order.is_some() {
            let mut entries: Vec<io::Result<Entry>> = list.filter_map(|listed| self.entry(listed, depth, &folder, &handle)).collect();
            if let Some(order) = &mut self.order {
                entries.sort_by(|a, b| match (a, b) {
                    (Ok(a), Ok(b)) => order(a, b),
                    (Err(_), Ok(_)) => Ordering::Less,
                    (Ok(_), Err(_)) => Ordering::Greater,
                    (Err(_), Err(_)) => Ordering::Equal,
                });
            }
            Level::Sorted(entries.into_iter())
        } else {
            let open = self.levels.iter().filter(|f| matches!(f.level, Level::Open(_))).count();
            if open >= OPEN {
                if let Some(f) = self.levels.iter_mut().find(|f| matches!(f.level, Level::Open(_))) {
                    if let Level::Open(list) = std::mem::replace(&mut f.level, Level::Read(Vec::new().into_iter())) {
                        f.level = Level::Read(list.collect::<Vec<_>>().into_iter());
                    }
                }
            }
            Level::Open(list)
        };
        self.levels.push(Folder { depth, path: folder, handle, level });
        Ok(())
    }

    /// The first step: the folder (or file) the walk starts at.
    fn begin(&mut self, start: PathBuf) -> Option<io::Result<Entry>> {
        if (self.keep_out)(&start) {
            return None;
        }
        let (handle, own) = match (self.open_start)(&start) {
            Ok(found) => found,
            Err(e) => return Some(Err(e)),
        };
        let folder = handle.metadata().is_ok_and(|m| m.is_dir());
        let entry = Entry { path: start, depth: 0, kind: own.file_type(), place: Place::Start(own) };
        if !self.accept(&entry) {
            return None;
        }
        if folder && self.max_depth > 0 {
            self.next_folder = Some((entry.path.clone(), 0, Opener::Found(handle)));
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
            if let Some((folder, depth, opener)) = self.next_folder.take() {
                if let Err(e) = self.open(folder, depth + 1, opener) {
                    return Some(Err(e));
                }
            }
            let top = self.levels.last_mut()?;
            let (depth, path, handle) = (top.depth, top.path.clone(), top.handle.clone());
            let found = match &mut top.level {
                Level::Sorted(entries) => entries.next(),
                Level::Open(list) => match list.next() {
                    Some(listed) => match self.entry(listed, depth, &path, &handle) {
                        Some(entry) => Some(entry),
                        None => continue,
                    },
                    None => None,
                },
                Level::Read(list) => match list.next() {
                    Some(listed) => match self.entry(listed, depth, &path, &handle) {
                        Some(entry) => Some(entry),
                        None => continue,
                    },
                    None => None,
                },
            };
            match found {
                None => {
                    self.levels.pop();
                }
                Some(Err(e)) => return Some(Err(e)),
                Some(Ok(entry)) => {
                    if !self.accept(&entry) {
                        continue;
                    }
                    if entry.kind.is_dir() && entry.depth < self.max_depth {
                        if let Place::In(parent, name) = &entry.place {
                            self.next_folder = Some((entry.path.clone(), entry.depth, Opener::Child(parent.clone(), name.clone())));
                        }
                    }
                    return Some(Ok(entry));
                }
            }
        }
    }
}
