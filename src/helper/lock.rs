//! The lock that makes changes to the whitelist one at a time.

use super::*;

/// The folder of the whitelist lock: made by root, mode 0700, in /run (cleared at every boot).
pub const WHITELIST_LOCK_DIR: &str = "/run/scanner";

/// How long a change waits for another one to finish.
pub(super) const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Hold an exclusive lock on `whitelist.lock` in `dir` until the returned handle is dropped, so that
/// two changes made at the same time are both kept, one after the other. The lock is a file of its
/// own in a folder only its owner can enter (the whitelist's folder is not used: a lock there could
/// be held by anyone who may read it, to keep every change waiting). A folder or file that is not
/// the owner's alone is refused. A busy lock is tried again for ten seconds, then it is an error.
pub fn lock_whitelist_in(dir: &Path) -> Result<std::fs::File, String> {
    lock_whitelist_waiting(dir, LOCK_WAIT)
}

/// [`lock_whitelist_in`] with the time to wait given (the tests do not wait ten seconds).
pub fn lock_whitelist_waiting(dir: &Path, wait: std::time::Duration) -> Result<std::fs::File, String> {
    use rustix::fs::{FlockOperation, Mode as FileMode, OFlags};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let shown = dir.join("whitelist.lock");
    let me = rustix::process::geteuid().as_raw();
    match std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    // the folder must be ours and closed to others, whatever was there before
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a folder of user id {me} alone (mode 0700): the whitelist was not changed",
            dir.display()
        ));
    }
    let handle = rustix::fs::open(
        &shown,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FileMode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("{}: {e}", shown.display()))?;
    let file = std::fs::File::from(handle);
    let meta = file.metadata().map_err(|e| format!("{}: {e}", shown.display()))?;
    if !meta.is_file() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a file of user id {me} alone (mode 0600): the whitelist was not changed",
            shown.display()
        ));
    }
    let started = std::time::Instant::now();
    loop {
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(file),
            Err(e) if e == rustix::io::Errno::WOULDBLOCK => {
                if started.elapsed() >= wait {
                    return Err(format!(
                        "another change to the whitelist did not finish within {} s ({}): try again",
                        wait.as_secs(),
                        shown.display()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(format!("{}: {e}", shown.display())),
        }
    }
}

pub(super) fn lock_whitelist(places: &Places) -> Result<std::fs::File, String> {
    // the whitelist's own folder must be one that only root can change, as before
    whitelist_folder(places)?;
    lock_whitelist_in(&places.lock_dir)
}
