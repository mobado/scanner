//! The system whitelist as a file: the lock that makes changes to it one at a time, a change made to
//! the file as it is on disk, and saving it whole. Used by the administrator helper, the window,
//! the nightly run and the command line; it knows nothing of how a change was asked for.

use crate::config::Config;
use std::path::{Path, PathBuf};

/// The folder of the whitelist lock: made by root, mode 0700, in /run (cleared at every boot).
pub const WHITELIST_LOCK_DIR: &str = "/run/scanner";

/// How long a change waits for another one to finish.
pub const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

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

/// Make one change to a whitelist file that the caller writes itself (the window's own, or root's when
/// the window runs as root), and give `cfg` what the file then says. The change is made to the file as
/// it is on disk now, so that what was edited by hand since `cfg` was loaded stays; `cfg` is what the
/// change starts from only where there is no file yet. When the file cannot be read or saved, `cfg`
/// is left as it was: what was not saved hides nothing.
pub fn change_file(
    path: &Path,
    cfg: &mut Config,
    header: &str,
    change: impl FnOnce(&mut Config),
) -> Result<(), String> {
    // the file as it is: comments, layout and keys the scanner does not know are kept
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut new = match existing {
        Some(_) => crate::config::load_whitelist(path).map_err(|e| e.to_string())?,
        None => cfg.clone(),
    };
    change(&mut new);
    let text = crate::config_update::edited_whitelist(existing.as_deref(), &new, header).map_err(|e| e.to_string())?;
    // a personal whitelist is written as the user, also when the window runs as root
    crate::saving::save(path, text.as_bytes()).map_err(|e| e.to_string())?;
    crate::config_update::write_record(path).map_err(|e| e.to_string())?;
    *cfg = new;
    Ok(())
}

/// The folder of the whitelist, created if needed, but only where root alone can change every
/// folder on the path: checked before anything is created.
pub fn whitelist_folder(path: &Path) -> Result<&Path, String> {
    let folder = path.parent().ok_or("the whitelist has no folder")?;
    let refuse = |uid: u32| format!("{} was not written: user id {uid} can change the folder it is in", path.display());
    if let Some(user) = crate::saving::writer(path).map_err(|e| e.to_string())? {
        return Err(refuse(user.uid));
    }
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    // and again now that it exists
    if let Some(user) = crate::saving::writer(path).map_err(|e| e.to_string())? {
        return Err(refuse(user.uid));
    }
    Ok(folder)
}

/// Write the whole whitelist, as one transaction as far as a file system allows:
///
/// 1. the new whitelist is written next to it (`.toml.new`) and flushed;
/// 2. the record of offered defaults is replaced (it only grows, so an old whitelist with a newer
///    record is offered nothing it already had; the opposite would offer removed defaults again);
/// 3. the old whitelist is copied to `.bak` the same way;
/// 4. the new whitelist is renamed over the old one and the folder flushed.
///
/// A failure before step 4 leaves the whitelist as it was, and says so; only step 4 changes it.
/// Refused when others could change the folder.
///
/// The whitelist, its `.bak` and its record are written with mode 0644, on purpose: the window runs
/// as the person and reads the file itself, so a file only root can read stops it from working
/// (this happened, and was fixed in 0.40.45). It is no secret (the default entries are public in the
/// source, approvals hold fingerprints), and what protects it is that only root can change it: a
/// password every time, the check against root's own reports, and the nightly watch. Do not make it
/// 0600.
pub fn save_whitelist(path: &Path, cfg: &Config) -> Result<PathBuf, String> {
    let unchanged = |why: String| format!("the whitelist was not changed: {why}");
    // the file as it is: comments, layout and keys the scanner does not know are kept
    let existing = std::fs::read_to_string(path).ok();
    let header = "# Whitelist for scanner (Debian 13 \"Trixie\"). Changed one entry at a time by the window's\n# administrator helper; edit it freely as root in a terminal.\n";
    let text = crate::config_update::edited_whitelist(existing.as_deref(), cfg, header)
        .map_err(|e| unchanged(e.to_string()))?;
    let folder = whitelist_folder(path).map_err(unchanged)?;
    let new = path.with_extension("toml.new");
    let written = crate::saving::write_new_file(&new, text.as_bytes(), 0o644);
    let fail = |why: String| {
        let _ = std::fs::remove_file(&new);
        unchanged(why)
    };
    written.map_err(|e| fail(format!("{}: {e}", new.display())))?;
    // the record of offered defaults, as the window and --update-config maintain it
    let record = crate::config_update::record_path(path);
    let offered = crate::config_update::record_text().map_err(|e| fail(e.to_string()))?;
    crate::saving::atomic_write(&record, offered.as_bytes(), crate::saving::FileMode::Exactly(0o644))
        .map_err(|e| fail(format!("{}: {e}", record.display())))?;
    if let Ok(old) = std::fs::read(path) {
        let backup = path.with_extension("toml.bak");
        crate::saving::atomic_write(&backup, &old, crate::saving::FileMode::Exactly(0o644))
            .map_err(|e| fail(format!("{}: {e}", backup.display())))?;
    }
    std::fs::rename(&new, path).map_err(|e| fail(format!("{}: {e}", path.display())))?;
    // renamed: the whitelist has changed, whatever flushing the folder says
    if let Err(e) = crate::saving::sync_folder(folder) {
        return Err(format!(
            "the whitelist was changed, but {} could not be flushed to disk ({e}): after a power cut it may be the old one again",
            folder.display()
        ));
    }
    Ok(path.to_path_buf())
}
