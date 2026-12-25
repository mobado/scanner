//! Kernel settings that a sysctl file makes at the next start, judged by the same rules as what is
//! set now: the value that applies last counts, and an unchanged file of a package is quiet. Made-up
//! files in a temporary folder.

use scanner::baseline::newly_tracked;
use scanner::config::Config;
use scanner::modules::kernel::sysctl_lines;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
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

fn scan(root: &Path, modules: &[ModuleId]) -> Report {
    let opts = ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn told(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == "KERN-SYSCTL").map(|f| (f.severity, f.evidence.clone())).collect()
}

/// Debian 13: the packages' own files, and a README in /etc/sysctl.d.
fn debian(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    write(root, "/etc/sysctl.d/README.sysctl", "Files in this folder ending in .conf are read.\n");
    write(
        root,
        "/usr/lib/sysctl.d/50-coredump.conf",
        "kernel.core_pattern=|/usr/lib/systemd/systemd-coredump %P %u %g %s %t %c %h %d %F\n",
    );
    write(root, "/usr/lib/sysctl.d/50-default.conf", "kernel.sysrq = 0x01b6\nfs.protected_symlinks = 1\n");
}

#[test]
fn sysctl_lines_are_read_as_systemd_reads_them() {
    let got = sysctl_lines("# c\n; c\nkernel.modprobe = /tmp/x\n-kernel/core_pattern=|/tmp/y %p\n net.ipv4.conf.eth0/1.rp_filter=1\nnoequals\n");
    let got: Vec<(usize, &str, &str)> = got.iter().map(|(n, k, v)| (*n, k.as_str(), v.as_str())).collect();
    assert_eq!(
        got,
        [
            (3, "kernel.modprobe", "/tmp/x"),
            (4, "kernel.core_pattern", "|/tmp/y %p"),
            (5, "net.ipv4.conf.eth0/1.rp_filter", "1")
        ]
    );
}

#[test]
fn a_dangerous_setting_in_a_sysctl_file_is_found_like_one_set_now() {
    for (file, line, level) in [
        ("/etc/sysctl.d/60-x.conf", "kernel.core_pattern = |/tmp/.c %p", Severity::Critical),
        ("/etc/sysctl.conf", "kernel.core_pattern=|/usr/local/bin/crash %p", Severity::High),
        ("/run/sysctl.d/10-x.conf", "kernel.modprobe = /usr/local/sbin/mp", Severity::Critical),
        ("/usr/local/lib/sysctl.d/90-x.conf", "-kernel/randomize_va_space = 0", Severity::Medium),
        ("/etc/sysctl.d/99-x.conf", "kernel.hotplug=/usr/local/bin/hp", Severity::High),
        ("/etc/sysctl.d/99-x.conf", "fs.suid_dumpable = 1", Severity::Low),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        debian(root);
        write(root, file, &format!("# local\n{line}\n"));
        let report = scan(root, &[ModuleId::Kernel, ModuleId::Persistence]);
        let found = told(&report);
        assert_eq!(found.iter().map(|f| f.0).collect::<Vec<_>>(), vec![level], "{file}: {found:?}");
        assert!(found[0].1.starts_with(&format!("{file}:2:")), "{found:?}");
        if !file.starts_with("/run/") {
            assert!(report.inventory.persistence_files.contains_key(file), "{file} recorded");
            assert!(newly_tracked(file), "{file}");
        }
    }
}

#[test]
fn only_the_value_that_applies_counts_and_debian_is_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    assert!(told(&scan(root, &[ModuleId::Kernel])).is_empty());
    // a later file puts it back
    write(root, "/etc/sysctl.d/10-bad.conf", "kernel.modprobe = /tmp/m\n");
    write(root, "/etc/sysctl.d/90-good.conf", "kernel.modprobe = /sbin/modprobe\n");
    // a file of the same name in /etc hides the one in /usr/local/lib
    write(root, "/usr/local/lib/sysctl.d/20-x.conf", "kernel.core_pattern = |/tmp/c\n");
    write(root, "/etc/sysctl.d/20-x.conf", "kernel.dmesg_restrict = 1\n");
    // Debian's link to /etc/sysctl.conf is read once
    write(root, "/etc/sysctl.conf", "fs.protected_hardlinks = 0\n");
    symlink("../sysctl.conf", root.join("etc/sysctl.d/99-sysctl.conf")).expect("link");
    let found = told(&scan(root, &[ModuleId::Kernel]));
    assert_eq!(found.len(), 1, "{found:?}");
    assert!(found[0].1.contains("fs.protected_hardlinks"), "{found:?}");
}

#[test]
fn an_unchanged_sysctl_file_of_a_package_is_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    debian(root);
    let text = "kernel.core_pattern = |/usr/share/crashtool/hook %p\n";
    write(root, "/etc/sysctl.d/60-crashtool.conf", text);
    write(root, "/var/lib/dpkg/info/crashtool.list", "/etc/sysctl.d/60-crashtool.conf\n");
    write(root, "/var/lib/dpkg/info/crashtool.md5sums", &format!("{}  etc/sysctl.d/60-crashtool.conf\n", md5(text)));
    assert!(told(&scan(root, &[ModuleId::Kernel])).is_empty());
    write(root, "/etc/sysctl.d/60-crashtool.conf", "kernel.core_pattern = |/tmp/hook %p\n");
    assert_eq!(told(&scan(root, &[ModuleId::Kernel])).len(), 1);
}
