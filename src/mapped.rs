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

/// The kernel's own code pages, which every process has: the vDSO, the old system-call page and
/// the page uprobes runs its copied instructions from.
const KERNEL_CODE_AREAS: [&str; 3] = ["[vdso]", "[vsyscall]", "[uprobes]"];

/// The executable areas in a `/proc/<pid>/maps` listing that belong to no file, as "range rights"
/// with the area's name after them if it has one: anonymous memory whatever its other rights (code
/// is written and then often made read-only), an area a program named (`[anon:…]`), and the heap
/// and the stacks. Not the kernel's own code pages.
pub fn anonymous_exec(maps: &str) -> Vec<String> {
    maps.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let (range, rights) = (words.next()?, words.next()?);
            // address perms offset dev inode [name]
            let name = words.skip(3).collect::<Vec<_>>().join(" ");
            let fileless =
                name.is_empty() || name.starts_with("[anon") || name == "[heap]" || name.starts_with("[stack");
            (rights.contains('x') && fileless && !KERNEL_CODE_AREAS.contains(&name.as_str()))
                .then(|| format!("{range} {rights} {name}").trim_end().to_string())
        })
        .collect()
}

/// The files whose code a `/proc/<pid>/maps` listing runs, each once, as the listing names them
/// (with ` (deleted)` for a file that is gone).
pub fn code_files(maps: &str) -> Vec<String> {
    let out: BTreeSet<String> = executable_files(maps).map(str::to_string).collect();
    out.into_iter().collect()
}

/// Is an installed OpenGL/EGL library among the code a process runs (libglvnd's dispatcher, or a
/// driver's own GL or EGL library)?
pub fn loads_gl_driver(maps: &str) -> bool {
    use crate::exceptions::GL_LIBRARIES as GL;
    executable_files(maps).any(|path| {
        crate::exceptions::is_package_program(path)
            && path.rsplit('/').next().is_some_and(|name| GL.iter().any(|gl| name.starts_with(gl)))
    })
}

/// Is the installed Qt QML library among the code a process runs?
pub fn loads_qml(maps: &str) -> bool {
    executable_files(maps).any(|path| {
        crate::exceptions::is_under_usr(path)
            && path.rsplit('/').next().is_some_and(|name| name.starts_with("libQt") && name.contains("Qml.so"))
    })
}
