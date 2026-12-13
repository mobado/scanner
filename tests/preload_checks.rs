//! A library on the LD_PRELOAD exception list is excused only where it belongs.

use scanner::config::Config;
use scanner::modules::secrets::judge_variable_on;
use scanner::SysRoot;
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5(text: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn a_known_name_is_excused_only_in_its_place() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", "real");
    write(root, "/var/lib/dpkg/info/libjemalloc2.list", "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2\n");
    write(
        root,
        "/var/lib/dpkg/info/libjemalloc2.md5sums",
        &format!("{}  usr/lib/x86_64-linux-gnu/libjemalloc.so.2\n", md5("real")),
    );
    // the same name, dropped by someone: no package owns it
    write(root, "/usr/lib/libtcmalloc.so", "dropped");
    write(root, "/tmp/libjemalloc.so.2", "dropped");
    let sys = SysRoot::new(root);
    let cfg = Config::default();
    let ok = |p: &str| cfg.allowed_preload(Some(&sys), p);
    assert!(ok("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"));
    assert!(!ok("/usr/lib/libtcmalloc.so"), "a file of no package");
    assert!(!ok("/tmp/libjemalloc.so.2"), "wrong place");
    assert!(!ok("/home/anna/libjemalloc.so.2"), "wrong place");
    assert!(!ok("libjemalloc.so.2"), "a bare name is not approved by its name");
    assert!(!ok("/usr/lib/../../tmp/libjemalloc.so.2"));
    assert!(!cfg.allowed_preload(None, "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2"), "nothing proves ownership");
    // flatpak and steam at their usual places
    assert!(ok("/app/lib/libzypak-preload.so"));
    assert!(ok("/home/anna/.local/share/Steam/ubuntu12_32/gameoverlayrenderer.so"));
    assert!(!ok("/home/anna/Downloads/gameoverlayrenderer.so"));
    // the environment variable is judged the same way
    assert!(judge_variable_on(Some(&sys), &cfg, "LD_AUDIT", "/usr/lib/x86_64-linux-gnu/libjemalloc.so.2").is_none());
    assert!(judge_variable_on(Some(&sys), &cfg, "LD_AUDIT", "/tmp/libjemalloc.so.2").is_some());
}

#[test]
fn a_bare_name_is_looked_for_beside_the_program() {
    use scanner::{run_scan, ModuleId, ScanOptions};
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    let exe = "/usr/lib/firefox-esr/firefox-esr";
    write(root, exe, "ELF");
    write(root, "/usr/lib/firefox-esr/libmozsandbox.so", "lib");
    write(root, "/var/lib/dpkg/info/f.list", &format!("{exe}\n/usr/lib/firefox-esr/libmozsandbox.so\n"));
    write(
        root,
        "/var/lib/dpkg/info/f.md5sums",
        &format!(
            "{}  usr/lib/firefox-esr/firefox-esr\n{}  usr/lib/firefox-esr/libmozsandbox.so\n",
            md5("ELF"),
            md5("lib")
        ),
    );
    let proc = |pid: u32, exe: &str, name: &str| {
        write(
            root,
            &format!("/proc/{pid}/stat"),
            &format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n"),
        );
        write(root, &format!("/proc/{pid}/status"), &format!("Name:\t{name}\nPPid:\t1\nUid:\t1000 1000 1000 1000\n"));
        write(root, &format!("/proc/{pid}/cmdline"), &format!("{exe}\0"));
        write(root, &format!("/proc/{pid}/environ"), "LD_PRELOAD=libmozsandbox.so\0");
        fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
        symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
    };
    proc(400, exe, "firefox-esr");
    // the same name run by a program elsewhere: not approved
    write(root, "/tmp/evil", "ELF");
    proc(401, "/tmp/evil", "evil");
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let hits: Vec<&String> = report.findings.iter().filter(|f| f.rule == "PROC-LD-PRELOAD").map(|f| &f.title).collect();
    assert_eq!(hits.len(), 1, "{hits:?}");
    assert!(hits[0].contains("evil"), "{hits:?}");
}

#[test]
fn a_downloaded_firefox_with_its_own_sandbox_library_is_not_reported() {
    use scanner::{run_scan, ModuleId, ScanOptions};
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    let exe = "/home/anna/firefox/firefox-bin";
    write(root, exe, "ELF");
    write(root, "/home/anna/firefox/libmozsandbox.so", "lib");
    write(root, "/proc/500/stat", "500 (firefox-bin) S 1 500 500 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0\n");
    write(root, "/proc/500/status", "Name:\tfirefox-bin\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, "/proc/500/cmdline", &format!("{exe}\0"));
    write(root, "/proc/500/environ", "LD_PRELOAD=libmozsandbox.so\0");
    fs::create_dir_all(root.join("proc/500/fd")).expect("fd");
    symlink(exe, root.join("proc/500/exe")).expect("exe");
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    assert!(
        report.findings.iter().all(|f| f.rule != "PROC-LD-PRELOAD"),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}
