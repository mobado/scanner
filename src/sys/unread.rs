//! Files the scanner tried to read and could not. A file that is missing is no gap, and neither is
//! what the read log already names for its own reason (a user who may not read it, a user's FUSE
//! file system, a place outside the root) or what is not a regular file. Anything else (an error of
//! the disk, of a network file system, a link loop, a file that root may not read) is noted here,
//! in one place, and the module that tried becomes `limited` (see `scan::gaps_of`).
//!
//! A FUSE file system mounted by root is not read either ([`super::read_found`]): its program
//! decides when a read ends. It is noted once per mount, and does not keep a baseline from being
//! saved (what is in it is neither saved as known nor reported as gone, see
//! `baseline::compare_with`).

use super::{SysRoot, UNREADABLE_KEPT};
use std::fmt;
use std::io;
use std::path::Path;

/// The error of something the scanner chose not to read, for a reason the read log notes itself.
#[derive(Debug)]
pub(super) struct LeftOut(pub &'static str);

impl fmt::Display for LeftOut {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for LeftOut {}

/// An error of this kind that needs no gap of its own (see [`LeftOut`]).
pub(super) fn left_out(kind: io::ErrorKind, why: &'static str) -> io::Error {
    io::Error::new(kind, LeftOut(why))
}

/// The error of a file on a FUSE file system, which is not opened: with the mount's id.
#[derive(Debug)]
pub(super) struct OnFuse(pub Option<u64>);

impl fmt::Display for OnFuse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("in a FUSE file system: not opened")
    }
}

impl std::error::Error for OnFuse {}

/// The kernel's own files: what fails there is no gap of a file on a disk.
const KERNELS: [&str; 3] = ["/proc", "/sys", "/dev"];

impl SysRoot {
    /// Note that the file at `real` could not be read because of `error`, when that is a gap
    /// (see the module documentation).
    pub(super) fn note_unreadable(&self, real: &Path, error: &io::Error) {
        if matches!(error.kind(), io::ErrorKind::NotFound | io::ErrorKind::NotADirectory) {
            return;
        }
        let inner = error.get_ref();
        if inner.is_some_and(|e| e.is::<LeftOut>()) {
            return;
        }
        if let Some(OnFuse(id)) = inner.and_then(|e| e.downcast_ref::<OnFuse>()) {
            self.note_root_fuse(*id, real);
            return;
        }
        let shown = self.display(real);
        if KERNELS.iter().any(|k| shown == *k || shown.strip_prefix(k).is_some_and(|rest| rest.starts_with('/'))) {
            return;
        }
        // without root, what the person may not read is said once, by the note that the scan ran
        // without root, and not file by file
        if error.kind() == io::ErrorKind::PermissionDenied && self.is_live() && !self.runs_as_root() {
            return;
        }
        let mut log = self.log();
        if log.unreadable.contains_key(&shown) {
            return;
        }
        if log.unreadable.len() < UNREADABLE_KEPT {
            log.unreadable.insert(shown, error.to_string());
        } else {
            log.unreadable_more += 1;
        }
    }

    /// Note the FUSE file system mounted by root that holds `real`, by its mount point, once.
    fn note_root_fuse(&self, id: Option<u64>, real: &Path) {
        let point = id.and_then(|id| self.mount_point(id));
        let shown = match point {
            Some(point) => self.display(Path::new(&point)),
            None => self.display(real),
        };
        self.log().root_fuse.insert(shown);
    }

    /// The mount point of the mount with this id, from the running system's mount table. Read once
    /// per mount: every file in such a file system leads here.
    fn mount_point(&self, id: u64) -> Option<String> {
        let mut known = self.shared.fuse_points.lock().unwrap_or_else(|broken| broken.into_inner());
        if let Some(point) = known.get(&id) {
            return point.clone();
        }
        let (table, _) = super::read_mount_table(
            super::find_file(Path::new("/proc/self/mountinfo")).and_then(|f| super::read_found(&f)),
        );
        let point = table.lines().find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next()?.parse::<u64>().ok()? == id).then(|| fields.nth(3).map(crate::mounttable::unescape))?
        });
        known.insert(id, point.clone());
        point
    }

    /// Does the scanner run as root?
    pub(super) fn runs_as_root(&self) -> bool {
        *self.shared.root_runs.get_or_init(super::is_root)
    }
}
