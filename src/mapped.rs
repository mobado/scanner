//! What a process has mapped, as `/proc/<pid>/maps` lists it: where its code comes from, and which
//! well-known libraries it loads. The questions the process checks ask of a program's mappings, and
//! of any path, without the checks themselves (those are in `modules/`).

use std::collections::BTreeSet;

/// Places the user's own programs can write to, and memory files that were never on a disk.
const WRITABLE_PLACES: [&str; 7] = ["/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/", "/home/", "/root/", "/memfd:"];

/// Is a path in such a place?
pub fn in_writable_place(path: &str) -> bool {
    WRITABLE_PLACES.iter().any(|place| path.starts_with(place))
}

/// The files of the executable mappings in a `/proc/<pid>/maps` listing.
fn executable_files(maps: &str) -> impl Iterator<Item = &str> {
    // address perms offset dev inode path
    maps.lines().filter_map(|line| {
        let executable = line.split_whitespace().nth(1).is_some_and(|rights| rights.contains('x'));
        line.find('/').filter(|_| executable).map(|at| &line[at..])
    })
}

/// Code in a `/proc/<pid>/maps` listing that runs from such a place: every executable mapping,
/// whatever the file is called. No exceptions here: those depend on the program
/// ([`crate::procinfo::ProcInfo::foreign_code`]).
pub fn odd_libraries(maps: &str) -> Vec<String> {
    let out: BTreeSet<String> = executable_files(maps)
        .filter(|path| WRITABLE_PLACES.iter().any(|place| path.starts_with(place)))
        .map(str::to_string)
        .collect();
    out.into_iter().collect()
}

/// Programs that never generate code while they run: no JIT, no trampolines. A memory area that is
/// both writable and executable and belongs to no file, in one of these, is shell code or an
/// injected payload. (Browsers, Java, Python, Node, .NET, Qt QML, GL drivers, Wine and anything with
/// a regular-expression JIT build such code on purpose, so they are not on this list.)
pub const NEVER_GENERATE_CODE: [&str; 17] = [
    "sshd",
    "cron",
    "atd",
    "systemd",
    "systemd-journald",
    "systemd-logind",
    "systemd-udevd",
    "systemd-resolved",
    "systemd-timesyncd",
    "agetty",
    "login",
    "sudo",
    "rsyslogd",
    "chronyd",
    "dhclient",
    "bash",
    "dash",
];

/// The address ranges in a `/proc/<pid>/maps` listing that are writable and executable at once and
/// belong to no file (and are not the stack, heap or another named area).
pub fn anonymous_rwx(maps: &str) -> Vec<String> {
    maps.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (range, rights) = (words.next()?, words.next()?);
            // address perms offset dev inode [path]: nothing after the inode is an anonymous area
            let inode_and_after: Vec<&str> = words.skip(2).collect();
            (rights.starts_with("rwx") && inode_and_after.len() == 1).then(|| range.to_string())
        })
        .collect()
}

/// Is an installed OpenGL/EGL library among the code a process runs (libglvnd's dispatcher, or a
/// driver's own GL or EGL library)?
pub fn loads_gl_driver(maps: &str) -> bool {
    use crate::exceptions::GL_LIBRARIES as GL;
    executable_files(maps).any(|path| {
        path.starts_with("/usr/")
            && !path.starts_with("/usr/local/")
            && path.rsplit('/').next().is_some_and(|name| GL.iter().any(|gl| name.starts_with(gl)))
    })
}

/// Is the installed Qt QML library among the code a process runs?
pub fn loads_qml(maps: &str) -> bool {
    executable_files(maps).any(|path| {
        path.starts_with("/usr/")
            && path.rsplit('/').next().is_some_and(|name| name.starts_with("libQt") && name.contains("Qml.so"))
    })
}
