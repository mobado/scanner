//! `getent` is asked who is in a group, and it is itself a program that must be checked before it is
//! started. That check must not ask `getent` in turn: with `/usr/bin` writable by a group, the two
//! called each other until the stack ran out, which no `catch_unwind` catches.
//!
//! The case needs folders that belong to root, so the test runs itself again in a user namespace
//! (`bwrap`) with a root file system of its own. It is skipped where that is not possible.
#![allow(clippy::disallowed_methods)]

use std::fs;
use std::path::Path;
use std::process::Command;

const INSIDE: &str = "SCANNER_TEST_INSIDE_BWRAP";

fn bwrap(dir: &Path) -> Command {
    let mut c = Command::new("bwrap");
    c.args(["--unshare-user", "--uid", "0", "--gid", "0", "--tmpfs", "/"]);
    for lib in ["/usr/lib", "/usr/lib64"] {
        if Path::new(lib).is_dir() {
            c.args(["--ro-bind", lib, lib]);
        }
    }
    c.args(["--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64", "--proc", "/proc"]);
    // the folder getent is in may be written by the root group
    c.args(["--perms", "0775", "--dir", "/usr/bin"]);
    c.arg("--ro-bind").arg(dir.join("getent")).arg("/usr/bin/getent");
    c.arg("--ro-bind").arg(dir.join("group")).arg("/etc/group");
    c.arg("--ro-bind").arg(dir.join("passwd")).arg("/etc/passwd");
    c
}

#[test]
fn a_group_writable_folder_on_the_way_to_getent_gives_an_answer_not_a_crash() {
    if std::env::var_os(INSIDE).is_some() {
        let why = scanner::trust::changeable_by_others(Path::new("/usr/bin/getent"));
        let why = why.expect("a group whose members cannot be asked counts as having others");
        assert!(why.contains("group id 0 can write to /usr/bin"), "{why}");
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    // copies of our own: they belong to root inside the namespace
    fs::copy("/usr/bin/getent", dir.path().join("getent")).expect("copy getent");
    fs::write(dir.path().join("group"), "root:x:0:\n").expect("group");
    fs::write(dir.path().join("passwd"), "root:x:0:0:root:/root:/bin/sh\n").expect("passwd");
    let possible = bwrap(dir.path()).args(["/usr/bin/getent", "group", "0"]).output();
    if !possible.is_ok_and(|o| o.status.success()) {
        eprintln!("skipped: this system does not let bwrap make a user namespace");
        return;
    }
    let out = bwrap(dir.path())
        .arg("--ro-bind")
        .arg(std::env::current_exe().expect("this test"))
        .arg("/test")
        .args(["--setenv", INSIDE, "1", "/test", "--exact"])
        .arg("a_group_writable_folder_on_the_way_to_getent_gives_an_answer_not_a_crash")
        .output()
        .expect("bwrap");
    assert!(
        out.status.success(),
        "{:?}\n{}{}",
        out.status,
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}
