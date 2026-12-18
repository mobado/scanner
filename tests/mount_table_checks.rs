//! The mount table (`/proc/mounts`) writes space, tab, newline and backslash in a mount point as
//! octal escapes; every reader of it must decode them, with one reader of its own. Made-up files in a
//! temporary directory; nothing on the real system is read or changed.
#![allow(clippy::disallowed_methods)]

use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

#[test]
fn the_fields_of_a_mount_line_are_decoded() {
    let table =
        "appimage /tmp/.mount_My\\040App\\011x\\012y\\134z fuse.appimage rw,nosuid 0 0\n/dev/sda1 / ext4 rw 0 0\n";
    let mounts = scanner::mounttable::parse(table);
    assert_eq!(mounts.len(), 2);
    assert_eq!(mounts[0].point, "/tmp/.mount_My App\tx\ny\\z");
    assert_eq!(mounts[0].kind, "fuse.appimage");
    assert_eq!(mounts[1].point, "/");
    assert_eq!(scanner::mounttable::unescape("a\\040b"), "a b");
    // what is not an escape is left as it is
    assert_eq!(scanner::mounttable::unescape("a\\04"), "a\\04");
    assert_eq!(scanner::mounttable::unescape("a\\zb"), "a\\zb");
}

#[test]
fn an_appimage_folder_with_a_space_is_an_appimage() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/mounts", "appimage /tmp/.mount_My\\040AppaB3 fuse.fuse-appimage rw,nosuid 0 0\n");
    let sys = SysRoot::new(root);
    assert!(scanner::modules::common::is_appimage_mount(&sys, "/tmp/.mount_My AppaB3/usr/bin/app"));
    assert!(!scanner::modules::common::is_appimage_mount(&sys, "/tmp/.mount_Other/usr/bin/app"));
}

#[test]
fn an_appimage_with_a_space_in_its_folder_is_not_a_program_from_tmp_on_the_network() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/mounts", "appimage /tmp/.mount_My\\040AppaB3 fuse.fuse-appimage rw,nosuid 0 0\n");
    let exe = "/tmp/.mount_My AppaB3/usr/bin/app";
    write(root, "/proc/900/stat", "900 (app) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n");
    write(root, "/proc/900/status", "Name:\tapp\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, "/proc/900/cmdline", "app");
    symlink(exe, root.join("proc/900/exe")).expect("exe");
    write(
        root,
        "/proc/net/tcp",
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 5001 1 0 100 0 0 10 0\n",
    );
    fs::create_dir_all(root.join("proc/900/fd")).expect("fd");
    symlink("socket:[5001]", root.join("proc/900/fd/4")).expect("socket");
    let opts = ScanOptions { modules: vec![ModuleId::NetProc, ModuleId::ProcAudit], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    assert!(
        !report.findings.iter().any(|f| f.rule == "NET-TMP-SOCKET"),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    assert!(!report.findings.iter().any(|f| f.rule == "PROC-TMP-EXE" && f.severity >= Severity::High));
}

#[test]
fn a_fuse_mount_with_a_space_is_not_walked_for_programs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/mounts", "appimage /tmp/mounted\\040here fuse.fuse-appimage rw,nosuid 0 0\n");
    let program = root.join("tmp/mounted here/bin/prog");
    fs::create_dir_all(program.parent().expect("parent")).expect("mkdir");
    fs::write(&program, "\u{7f}ELF program").expect("write");
    fs::set_permissions(&program, fs::Permissions::from_mode(0o755)).expect("chmod");
    let opts = ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    assert!(
        !report.findings.iter().any(|f| f.rule == "FS-TMP-EXEC" && f.evidence.contains("mounted here")),
        "a program in a mounted file system was walked"
    );
}

#[test]
fn nothing_but_the_mount_table_reader_reads_the_mount_table_itself() {
    fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read_dir").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(&Path::new(env!("CARGO_MANIFEST_DIR")).join("src"), &mut all);
    let mut wrong = Vec::new();
    for path in all {
        if path.ends_with("mounttable.rs") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("read");
        for (n, line) in text.lines().enumerate() {
            let code = line.trim_start();
            if code.starts_with("//") {
                continue;
            }
            if line.contains("\"/proc/mounts\"")
                && (line.contains("read_string") || line.contains("read_to_string") || line.contains("read_found"))
            {
                wrong.push(format!("{}:{}", path.display(), n + 1));
            }
        }
    }
    assert!(wrong.is_empty(), "read /proc/mounts directly (use mounttable::read): {wrong:?}");
}
