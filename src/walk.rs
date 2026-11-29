//! Walks through folders that ask before they open: a folder the walk is told to leave alone (a
//! file system somebody mounted, a part that is skipped) is never opened or looked up. Links are
//! not followed, except that the folder the walk starts at may be one.

use std::cmp::Ordering;
use std::ffi::OsStr;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

/// The most folders a walk holds open; of those further up, the rest of the list is read.
const OPEN: usize = 10;

/// One file or folder a walk came to.
#[derive(Debug)]
pub struct Entry {
    path: PathBuf,
    depth: usize,
    kind: fs::FileType,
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

    /// The entry's own facts: a link is not followed.
    pub fn metadata(&self) -> io::Result<fs::Metadata> {
        fs::symlink_metadata(&self.path)
    }
}

type Listed = io::Result<fs::DirEntry>;

/// What is left of one folder's list.
enum Level {
    Open(fs::ReadDir),
    Read(std::vec::IntoIter<Listed>),
    Sorted(std::vec::IntoIter<io::Result<Entry>>),
}

type Order<'a> = Box<dyn FnMut(&Entry, &Entry) -> Ordering + 'a>;
type Test<'a> = Box<dyn Fn(&Path) -> bool + 'a>;
type Wanted<'a> = Box<dyn FnMut(&Entry) -> bool + 'a>;

/// A walk, depth first, each folder before what is in it. Made by [`crate::sys::SysRoot::walk`].
pub struct Walk<'a> {
    start: Option<PathBuf>,
    /// Paths that must not be touched at all.
    keep_out: Test<'a>,
    /// All have to say yes for an entry to be given, and a folder to be opened.
    wanted: Vec<Wanted<'a>>,
    order: Option<Order<'a>>,
    max_depth: usize,
    levels: Vec<(usize, Level)>,
    /// The folder just given, opened when the walk goes on.
    next_folder: Option<(PathBuf, usize)>,
}

impl<'a> Walk<'a> {
    pub fn new(start: &Path, keep_out: impl Fn(&Path) -> bool + 'a) -> Self {
        Walk { start: Some(start.to_path_buf()), keep_out: Box::new(keep_out), wanted: Vec::new(), order: None, max_depth: usize::MAX, levels: Vec::new(), next_folder: None }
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

    fn entry(&self, listed: Listed, depth: usize) -> Option<io::Result<Entry>> {
        let listed = match listed {
            Ok(listed) => listed,
            Err(e) => return Some(Err(e)),
        };
        let path = listed.path();
        // before anything asks about it
        if (self.keep_out)(&path) {
            return None;
        }
        Some(listed.file_type().map(|kind| Entry { path, depth, kind }))
    }

    fn open(&mut self, folder: &Path, depth: usize) -> io::Result<()> {
        let list = fs::read_dir(folder)?;
        let level = if self.order.is_some() {
            let mut entries: Vec<io::Result<Entry>> = list.filter_map(|listed| self.entry(listed, depth)).collect();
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
            let open = self.levels.iter().filter(|(_, l)| matches!(l, Level::Open(_))).count();
            if open >= OPEN {
                if let Some((_, level)) = self.levels.iter_mut().find(|(_, l)| matches!(l, Level::Open(_))) {
                    if let Level::Open(list) = std::mem::replace(level, Level::Read(Vec::new().into_iter())) {
                        *level = Level::Read(list.collect::<Vec<_>>().into_iter());
                    }
                }
            }
            Level::Open(list)
        };
        self.levels.push((depth, level));
        Ok(())
    }

    /// The first step: the folder (or file) the walk starts at.
    fn begin(&mut self, start: PathBuf) -> Option<io::Result<Entry>> {
        if (self.keep_out)(&start) {
            return None;
        }
        let kind = match fs::symlink_metadata(&start) {
            Ok(meta) => meta.file_type(),
            Err(e) => return Some(Err(e)),
        };
        let folder = kind.is_dir() || kind.is_symlink() && fs::metadata(&start).is_ok_and(|m| m.is_dir());
        let entry = Entry { path: start, depth: 0, kind };
        if !self.accept(&entry) {
            return None;
        }
        if folder && self.max_depth > 0 {
            self.next_folder = Some((entry.path.clone(), 0));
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
            if let Some((folder, depth)) = self.next_folder.take() {
                if let Err(e) = self.open(&folder, depth + 1) {
                    return Some(Err(e));
                }
            }
            let (depth, level) = self.levels.last_mut()?;
            let depth = *depth;
            let found = match level {
                Level::Sorted(entries) => entries.next(),
                Level::Open(list) => match list.next() {
                    Some(listed) => match self.entry(listed, depth) {
                        Some(entry) => Some(entry),
                        None => continue,
                    },
                    None => None,
                },
                Level::Read(list) => match list.next() {
                    Some(listed) => match self.entry(listed, depth) {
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
                        self.next_folder = Some((entry.path.clone(), entry.depth));
                    }
                    return Some(Ok(entry));
                }
            }
        }
    }
}
