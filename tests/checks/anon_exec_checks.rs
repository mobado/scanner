//! Executable memory that belongs to no file, and code from files no package installed, in a
//! program that never builds code.

use scanner::config::Config;
use scanner::mapped::anonymous_exec;
use scanner::Severity;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn process(root: &Path, pid: u32, exe: &str, maps: &str) {
    let name = exe.rsplit('/').next().expect("name");
    write(root, exe, b"\x7fELF-program");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
    );
    write(root, &format!("/proc/{pid}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t0 0 0 0\n"));
    write(root, &format!("/proc/{pid}/cmdline"), format!("{exe}\0"));
    write(root, &format!("/proc/{pid}/maps"), maps);
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
}

const NORMAL: &str = "55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 /usr/sbin/sshd\n\
7ffd1000000-7ffd1021000 rw-p 00000000 00:00 0 [stack]\n\
7f0000000000-7f0000021000 rw-p 00000000 00:00 0\n";
const INJECTED: &str = "55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 /usr/sbin/sshd\n\
7f1111000000-7f1111001000 rwxp 00000000 00:00 0\n";

fn found(root: &Path) -> Vec<String> {
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
        .findings
        .into_iter()
        .filter(|f| f.rule == "PROC-ANON-EXEC")
        .map(|f| f.evidence)
        .collect()
}

#[test]
fn executable_areas_of_no_file_count() {
    assert!(anonymous_exec(NORMAL).is_empty());
    assert_eq!(anonymous_exec(INJECTED), ["7f1111000000-7f1111001000 rwxp"]);
    // written first and then made executable, the stack and the heap, and an area a program named
    assert_eq!(anonymous_exec("7f00-7f10 r-xp 00000000 00:00 0\n"), ["7f00-7f10 r-xp"]);
    assert_eq!(anonymous_exec("7f00-7f10 rwxp 00000000 00:00 0 [stack]\n"), ["7f00-7f10 rwxp [stack]"]);
    assert_eq!(anonymous_exec("5500-5510 rwxp 00000000 00:00 0 [heap]\n"), ["5500-5510 rwxp [heap]"]);
    assert_eq!(anonymous_exec("7f00-7f10 r-xp 00000000 00:00 0 [anon:x]\n"), ["7f00-7f10 r-xp [anon:x]"]);
    // a file mapping, memory that cannot run, and the kernel's own code pages
    assert!(anonymous_exec("7f00-7f10 rwxp 00000000 08:01 55 /usr/lib/x.so\n").is_empty());
    assert!(anonymous_exec("7f00-7f10 rw-p 00000000 00:00 0 [heap]\n").is_empty());
    assert!(anonymous_exec(
        "7ffd-7ffe r-xp 00000000 00:00 0 [vdso]\nffffffffff600000-ffffffffff601000 --xp 00000000 00:00 0 [vsyscall]\n"
    )
    .is_empty());
}

#[test]
fn injected_memory_in_sshd_is_found_and_a_normal_sshd_or_a_jit_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    process(root, 300, "/usr/sbin/sshd", NORMAL);
    assert!(found(root).is_empty());
    process(root, 301, "/usr/bin/python3.13", INJECTED);
    assert!(found(root).is_empty(), "a program that may build code");
    process(root, 302, "/usr/sbin/cron", INJECTED);
    let hits = found(root);
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("7f1111000000-7f1111001000"), "{}", hits[0]);
}

#[test]
fn code_turned_read_only_or_on_the_stack_is_found() {
    for (program, area) in [
        ("/usr/sbin/sshd", "7f1111000000-7f1111001000 r-xp 00000000 00:00 0\n"),
        ("/usr/bin/bash", "7ffd1000000-7ffd1021000 rwxp 00000000 00:00 0 [stack]\n"),
        ("/usr/bin/sudo", "55d0c1000000-55d0c1021000 rwxp 00000000 00:00 0 [heap]\n"),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
        process(root, 300, program, &format!("55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 {program}\n{area}"));
        let hits = found(root);
        assert_eq!(hits.len(), 1, "{program}: {hits:?}");
    }
}

fn md5(bytes: &[u8]) -> String {
    use md5::{Digest, Md5};
    Md5::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

/// A package that ships these files.
fn package(root: &Path, name: &str, files: &[&str]) {
    let list: String = files.iter().map(|p| format!("{p}\n")).collect();
    let sums: String =
        files.iter().map(|p| format!("{}  {}\n", md5(b"\x7fELF-program"), p.trim_start_matches('/'))).collect();
    write(root, &format!("/var/lib/dpkg/info/{name}.list"), list);
    write(root, &format!("/var/lib/dpkg/info/{name}.md5sums"), sums);
    for path in files {
        write(root, path, b"\x7fELF-program");
    }
}

/// The PROC-UNOWNED-CODE findings of a packaged `program` that runs these files besides its own.
fn unowned(program: &str, libraries: &[&str]) -> Vec<(Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    package(root, "prog", &[program, "/usr/lib/x86_64-linux-gnu/libc.so.6"]);
    let mut maps = format!("55d0c0000000-55d0c0010000 r-xp 00000000 08:01 1234 {program}\n");
    maps.push_str("7f2000000000-7f2000100000 r-xp 00000000 08:01 77 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    maps.push_str("7f2000200000-7f2000300000 r--p 00000000 08:01 78 /usr/lib/locale/locale-archive\n");
    maps.push_str("7ffd2000000-7ffd2002000 r-xp 00000000 00:00 0 [vdso]\n");
    for (i, lib) in libraries.iter().enumerate() {
        if !lib.ends_with(" (deleted)") {
            write(root, lib, b"\x7fELF-library");
        }
        maps.push_str(&format!("7f30000{i:02}000-7f30000{i:02}800 r-xp 00000000 08:01 9{i} {lib}\n"));
    }
    process(root, 300, program, &maps);
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
        .findings
        .into_iter()
        .filter(|f| f.rule == "PROC-UNOWNED-CODE")
        .map(|f| (f.severity, f.evidence))
        .collect()
}

#[test]
fn code_of_no_package_in_such_a_program_is_found() {
    for lib in ["/var/www/html/x.so", "/dev/.x.so", "/etc/x.so", "/var/.cache/x.so", "/var/lib/.l/libz.so.1"] {
        for program in ["/usr/sbin/sshd", "/usr/sbin/cron", "/usr/bin/bash"] {
            let got = unowned(program, &[lib]);
            assert!(got.len() == 1 && got[0].0 == Severity::High && got[0].1.contains(lib), "{program} {lib}: {got:?}");
        }
    }
    // under the system's folders but of no package: someone built or copied it there
    let got = unowned("/usr/sbin/sshd", &["/usr/local/lib/pam_x.so"]);
    assert!(got.len() == 1 && got[0].0 == Severity::Medium, "{got:?}");
    // the package's own libraries, and one that an update replaced while the program runs
    assert!(unowned("/usr/sbin/sshd", &[]).is_empty());
    assert!(unowned("/usr/sbin/sshd", &["/usr/lib/x86_64-linux-gnu/libc.so.6 (deleted)"]).is_empty());
    // a program that may build code is not judged
    assert!(unowned("/usr/bin/python3.13", &["/var/www/html/x.so"]).is_empty());
}
