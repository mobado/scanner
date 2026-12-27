//! Saving files when the scanner runs as root.
//!
//! In a folder that someone else can change, any name may be a link: root writing a report to
//! `~/scanner-report.json` would overwrite whatever it points to, such as `/etc/passwd`, and
//! `fs.protected_symlinks` only protects shared folders like `/tmp`. So root writes only where
//! root alone can change the whole path. Everything else is written by a child process that has
//! dropped root first (`setgroups`, `setgid`, `setuid`), so the kernel's normal permissions apply
//! and nothing needs a `chown` afterwards.

use std::io::{self, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::Stdio;

/// The nogroup group id, for a writer whose folder belongs to the root group.
const NOGROUP: u32 = 65534;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct User {
    pub uid: u32,
    pub gid: u32,
}

/// The user who started the scanner through sudo, from `SUDO_UID` and `SUDO_GID`. Never root.
pub fn invoking_user(uid: Option<&str>, gid: Option<&str>) -> Option<User> {
    let user = User { uid: uid?.parse().ok()?, gid: gid?.parse().ok()? };
    (user.uid != 0).then_some(user)
}

/// The owner of a place: the owner of the first folder or file on the path that is not root's.
/// Used when root was not entered through sudo.
pub fn owner_of(path: &Path) -> Option<User> {
    let places: Vec<&Path> = path.ancestors().collect();
    places.iter().rev().find_map(|place| {
        let meta = std::fs::symlink_metadata(place).ok()?;
        (meta.uid() != 0).then(|| User { uid: meta.uid(), gid: if meta.gid() == 0 { NOGROUP } else { meta.gid() } })
    })
}

/// Who must write `path` instead of this process. `None`: this process may, because it is not
/// root, or because only root can change the place.
pub fn writer(path: &Path) -> io::Result<Option<User>> {
    if !crate::sys::is_root() {
        return Ok(None);
    }
    let full = std::path::absolute(path)?;
    // a device such as /dev/null directly in /dev, which only root can change
    if full.parent() == Some(Path::new("/dev"))
        && std::fs::symlink_metadata(&full).is_ok_and(|m| m.file_type().is_char_device())
    {
        return Ok(None);
    }
    let Err(why) = crate::trust::follow(&full) else { return Ok(None) };
    let var = |name: &str| std::env::var(name).ok();
    invoking_user(var("SUDO_UID").as_deref(), var("SUDO_GID").as_deref())
        .or_else(|| owner_of(&full))
        .map(Some)
        .ok_or_else(|| io::Error::new(io::ErrorKind::PermissionDenied, format!("not written as root, because {why}; choose a folder only root can change, such as /var/log/scanner")))
}

/// Write a file (creating its folders) as whoever is allowed to write there. A new file is the
/// owner's alone (mode 0600): a report names every finding of a computer.
pub fn save(path: &Path, data: &[u8]) -> io::Result<()> {
    save_with_mode(path, data, 0o600)
}

/// [`save`] for a file that everyone is meant to read (mode 0644 when it is new): the system
/// whitelist, which the window and every scan of an ordinary user read, its record of defaults and
/// its copy of the old file.
pub fn save_readable(path: &Path, data: &[u8]) -> io::Result<()> {
    save_with_mode(path, data, 0o644)
}

fn save_with_mode(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    // "--output /dev/stdout" is a link to wherever our own output goes
    if matches!(path.to_str(), Some("/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1")) {
        let mut out = io::stdout();
        out.write_all(data)?;
        return out.flush();
    }
    match writer(path)? {
        Some(user) => save_as_mode(user, path, data, mode),
        None => {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            replace_whole(path, data, mode)
        }
    }
}

/// The mode of a file written by [`atomic_write`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileMode {
    /// This mode, whatever the file had before.
    Exactly(u32),
    /// A file that exists keeps its mode; a new one gets this.
    KeepOrNew(u32),
}

/// Write `data` to `new`, a file that must not exist yet (a leftover of an interrupted run is
/// removed first, and a link there is removed, not followed), with `mode` whatever the umask says,
/// and flush it to disk. The first half of every replacement of a file; [`atomic_write`] does the
/// second half.
pub fn write_new_file(new: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    match std::fs::remove_file(new) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(mode).open(new)?;
    file.write_all(data)?;
    file.set_permissions(std::fs::Permissions::from_mode(mode))?;
    file.sync_all()
}

/// Flush a folder's entries to disk, so that a rename in it survives a power cut.
pub fn sync_folder(folder: &Path) -> io::Result<()> {
    std::fs::File::open(folder)?.sync_all()
}

/// Write a regular file whole: a new file next to it, flushed, then renamed over it, and the
/// folder flushed. Readers see the old content or the new, never a part. A link on the path is
/// replaced, never followed; a folder, a device or a pipe is refused (a report to the person's own
/// output is the one write that goes to a device, see `save`). This is the one way the scanner replaces
/// a file (reports, the whitelist's record and backup, the nightly summary, the watch's references,
/// the helper's last scan).
pub fn atomic_write(path: &Path, data: &[u8], mode: FileMode) -> io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let old = std::fs::symlink_metadata(path).ok();
    // a link there is replaced by the new file (the rename does that), never written through; a
    // folder, a device or anything else that is not a file is refused
    if old.as_ref().is_some_and(|m| !m.is_file() && !m.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is not a regular file, so it is not replaced", path.display()),
        ));
    }
    let old = old.filter(|m| m.is_file());
    let folder = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().unwrap_or_default());
    name.push(format!(".new-{}", std::process::id()));
    let new = folder.join(name);
    let mode = match (mode, old.as_ref()) {
        (FileMode::Exactly(m), _) | (FileMode::KeepOrNew(m), None) => m,
        (FileMode::KeepOrNew(_), Some(m)) => crate::perms::bits(m.mode()),
    };
    let written = write_new_file(&new, data, mode).and_then(|()| std::fs::rename(&new, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&new);
    }
    written?;
    // the rename has happened; flushing the folder only makes it survive a power cut
    let _ = sync_folder(folder);
    Ok(())
}

/// Is this (after following a link, as `/dev/stdout` is one) a device, a pipe or a socket? Only a
/// report written to the person's own output goes there, and it is written directly.
fn is_stream(path: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(path).is_ok_and(|m| {
        let t = m.file_type();
        t.is_char_device() || t.is_block_device() || t.is_fifo() || t.is_socket()
    })
}

fn replace_whole(path: &Path, data: &[u8], new_mode: u32) -> io::Result<()> {
    if is_stream(path) {
        return std::fs::write(path, data);
    }
    atomic_write(path, data, FileMode::KeepOrNew(new_mode))
}

/// The argument that makes the scanner write one file as the user it runs as, for [`save_as`]:
/// `--write-as-user PATH MODE LENGTH`, with what to write on its standard input, `LENGTH` bytes.
/// Nothing else may be on its command line.
pub const WRITE_ARG: &str = "--write-as-user";

static PROGRAM: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

/// Write the files of [`save_as`] with `program` (the scanner itself, started with [`WRITE_ARG`]).
/// Called once, by `main`; a library user that sets nothing cannot have a file written as a user.
pub fn enable(program: std::path::PathBuf) {
    let _ = PROGRAM.set(program);
}

/// Create the folders and write the file in a child process that runs as `user`: the scanner
/// itself, started again with [`WRITE_ARG`], which drops root (`setgroups`, `setgid`, `setuid`)
/// before it starts. Root never writes there.
pub fn save_as(user: User, path: &Path, data: &[u8]) -> io::Result<()> {
    save_as_mode(user, path, data, 0o600)
}

/// [`save_as`] with the mode a new file gets (0600 or 0644).
fn save_as_mode(user: User, path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    let full = std::path::absolute(path)?;
    let program = PROGRAM
        .get()
        .ok_or_else(|| io::Error::other("no program to write a file as a user with (see saving::enable)"))?;
    // the scanner itself, as `main` restarts itself to update a whitelist as its owner
    #[allow(clippy::disallowed_methods)]
    let mut child = std::process::Command::new(program)
        .arg(WRITE_ARG)
        .arg(&full)
        .arg(format!("{mode:o}"))
        // so that the child can tell an input that was cut off from a whole one
        .arg(data.len().to_string())
        // the standard library also drops root's supplementary groups (setgroups) before setuid
        .gid(user.gid)
        .uid(user.uid)
        .current_dir("/")
        .env_clear()
        .env("LC_ALL", "C")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()?;
    // the pipe closes when it goes out of scope, which ends the input
    let sent = match child.stdin.take() {
        Some(mut input) => input.write_all(data),
        None => Ok(()),
    };
    let out = child.wait_with_output()?;
    if !out.status.success() {
        let said = String::from_utf8_lossy(&out.stderr);
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("written as user id {}, not as root: {}", user.uid, said.trim()),
        ));
    }
    sent
}

/// The scanner started with [`WRITE_ARG`]: write what comes on standard input to `path` with
/// [`write_own`], when exactly `length` bytes came; an input that ended early (the writer was ended
/// halfway) or brought more replaces nothing. Refused as root: this is how root has a file written
/// by somebody else. The exit code: 0 written, 1 not.
pub fn serve_write(path: &Path, mode: Option<&str>, length: Option<&str>) -> u8 {
    use std::io::Read;
    let Some(mode) = mode.and_then(|m| u32::from_str_radix(m, 8).ok()).filter(|m| *m <= 0o777) else {
        eprintln!("scanner: {WRITE_ARG} takes a path, a mode and a length");
        return 1;
    };
    let Some(length) = length.and_then(|l| l.parse::<u64>().ok()) else {
        eprintln!("scanner: {WRITE_ARG} takes a path, a mode and a length");
        return 1;
    };
    if crate::sys::is_root() {
        eprintln!("scanner: {WRITE_ARG} is not for root");
        return 1;
    }
    let mut data = Vec::new();
    // one byte more than said, to see that no more came
    let read = io::stdin().take(length.saturating_add(1)).read_to_end(&mut data);
    let written = read.and_then(|_| {
        if data.len() as u64 == length {
            write_own(path, &data, mode)
        } else {
            Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                format!("{} bytes came, not {length}, so the file was not replaced", data.len()),
            ))
        }
    });
    match written {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("{}: {e}", path.display());
            1
        }
    }
}

/// Write a file as this process may (the user that root became): its folders, then the file
/// replaced whole, as [`atomic_write`] does it (a new file beside it, renamed over it), so the old
/// file stays whole if the new one cannot be written. A file that exists keeps its mode, a new one
/// gets `mode`. A device or a pipe (a report to `/dev/fd/3`) is written directly; a link at the
/// file's place is refused, not followed and not replaced.
pub fn write_own(path: &Path, data: &[u8], mode: u32) -> io::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)?;
    }
    if is_stream(path) {
        return std::fs::write(path, data);
    }
    if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{} is a link, so it is not written through or replaced", path.display()),
        ));
    }
    atomic_write(path, data, FileMode::KeepOrNew(mode))
}
