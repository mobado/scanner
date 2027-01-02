//! Kernel module files on the disk that no package installed. A rootkit that hides in the kernel
//! is not in the list of loaded modules, but its file and the line that loads it at boot are on the
//! disk. Made-up files.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

const KERNEL: &str = "6.12.48+deb13-amd64";

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
}

/// A system with one packaged module, as the kernel's package installs it.
fn base(root: &Path) {
    use md5::{Digest, Md5};
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    write(root, "/proc/modules", "ext4 1000 1 - Live 0x0\n");
    let ext4 = format!("/usr/lib/modules/{KERNEL}/kernel/fs/ext4/ext4.ko.xz");
    write(root, &ext4, "ext4 module");
    let sum: String = Md5::digest(b"ext4 module").iter().map(|b| format!("{b:02x}")).collect();
    let package = format!("linux-image-{KERNEL}");
    write(root, "/var/lib/dpkg/status", &format!("Package: {package}\nStatus: install ok installed\n"));
    write(root, &format!("/var/lib/dpkg/info/{package}.list"), &format!("{ext4}\n"));
    write(root, &format!("/var/lib/dpkg/info/{package}.md5sums"), &format!("{sum}  {}\n", &ext4[1..]));
}

fn scan(root: &Path, cfg: &Config) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Kernel], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), cfg, &opts, &|_| {})
}

fn found(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == "KERN-MODULE-FILE").map(|f| (f.severity, f.evidence.clone())).collect()
}

#[test]
fn a_module_of_no_package_is_high_when_it_loads_at_boot() {
    for (file, content) in [
        ("/etc/modules-load.d/a.conf", "# load it\nevil\n"),
        ("/etc/modules", "# /etc/modules\nloop\nevil\n"),
        ("/usr/lib/modules-load.d/x.conf", "evil\n"),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        base(root);
        write(root, &format!("/usr/lib/modules/{KERNEL}/updates/evil.ko"), "evil module");
        write(root, file, content);
        let got = found(&scan(root, &Config::default()));
        assert!(got.len() == 1 && got[0].0 == Severity::High, "{file}: {got:?}");
        assert!(got[0].1.contains(file), "the line that loads it is in the evidence: {}", got[0].1);
    }
}

#[test]
fn a_module_of_no_package_that_nothing_loads_is_medium_in_every_compression() {
    for name in ["evil.ko", "evil.ko.xz", "evil.ko.zst", "evil.ko.gz"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        base(root);
        write(root, &format!("/usr/lib/modules/{KERNEL}/updates/{name}"), "evil module");
        let got = found(&scan(root, &Config::default()));
        assert!(got.len() == 1 && got[0].0 == Severity::Medium, "{name}: {got:?}");
    }
}

#[test]
fn a_dkms_module_is_known_by_dkms_own_records_not_by_its_folder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    base(root);
    // nvidia and vboxdrv are in the allowed list by default: without it, only dkms's records count
    let cfg = Config { allowed_out_of_tree_modules: Vec::new(), ..Config::default() };
    // what dkms built, and the copy it installed
    write(root, &format!("/var/lib/dkms/nvidia/550.163.01/{KERNEL}/x86_64/module/nvidia.ko.xz"), "nvidia module");
    write(root, &format!("/usr/lib/modules/{KERNEL}/updates/dkms/nvidia.ko.xz"), "nvidia module");
    write(root, &format!("/var/lib/dkms/vboxhost/7.1.6/{KERNEL}/x86_64/module/vboxdrv.ko.xz"), "vboxdrv module");
    write(root, &format!("/usr/lib/modules/{KERNEL}/updates/dkms/vboxdrv.ko.xz"), "vboxdrv module");
    write(root, "/etc/modules-load.d/nvidia.conf", "nvidia\n");
    assert_eq!(found(&scan(root, &cfg)), []);
    // a file in dkms's folder that dkms did not build, or that differs from what it built
    write(root, &format!("/usr/lib/modules/{KERNEL}/updates/dkms/evil.ko.xz"), "evil module");
    write(root, &format!("/usr/lib/modules/{KERNEL}/updates/dkms/vboxdrv.ko.xz"), "changed module");
    let got = found(&scan(root, &cfg));
    assert_eq!(got.len(), 2, "{got:?}");
}

#[test]
fn an_allowed_out_of_tree_module_and_the_packaged_ones_give_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    base(root);
    write(root, &format!("/usr/lib/modules/{KERNEL}/misc/vboxdrv.ko"), "vboxdrv module");
    write(root, "/etc/modules", "vboxdrv\n");
    let cfg = Config { allowed_out_of_tree_modules: vec!["vbox*".into()], ..Config::default() };
    assert_eq!(found(&scan(root, &cfg)), []);
    // the scanner's own list names vboxdrv too, and anyone can give a file that name
    let got = found(&scan(root, &Config::default()));
    assert!(got.len() == 1 && got[0].0 == Severity::Medium, "{got:?}");
    // nothing loads it at boot: a driver built by hand, as before
    write(root, "/etc/modules", "\n");
    assert_eq!(found(&scan(root, &Config::default())), []);
    // a clean system: the kernel's own modules, /lib as a link to /usr/lib
    let dir = tempfile::tempdir().expect("tempdir");
    base(dir.path());
    std::os::unix::fs::symlink("usr/lib", dir.path().join("lib")).expect("link");
    assert_eq!(found(&scan(dir.path(), &Config::default())), []);
}

#[test]
fn a_module_that_its_package_lists_under_lib_is_the_packages() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    base(root);
    std::os::unix::fs::symlink("usr/lib", root.join("lib")).expect("link");
    // an older kernel package lists its files under /lib, which is a link to /usr/lib
    let old = "6.1.0-30-amd64";
    write(root, &format!("/usr/lib/modules/{old}/kernel/fs/xfs/xfs.ko"), "xfs module");
    let sum: String = Md5::digest(b"xfs module").iter().map(|b| format!("{b:02x}")).collect();
    let package = format!("linux-image-{old}");
    let status = format!(
        "Package: linux-image-{KERNEL}\nStatus: install ok installed\n\nPackage: {package}\nStatus: install ok installed\n"
    );
    write(root, "/var/lib/dpkg/status", &status);
    let listed = format!("/lib/modules/{old}/kernel/fs/xfs/xfs.ko");
    write(root, &format!("/var/lib/dpkg/info/{package}.list"), &format!("{listed}\n"));
    write(root, &format!("/var/lib/dpkg/info/{package}.md5sums"), &format!("{sum}  {}\n", &listed[1..]));
    assert_eq!(found(&scan(root, &Config::default())), []);
}

#[test]
fn the_baseline_keeps_the_module_files_of_no_package() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    base(root);
    let vbox = format!("/usr/lib/modules/{KERNEL}/misc/vboxdrv.ko");
    write(root, &vbox, "vboxdrv module");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let kept = &report.inventory.persistence_files;
    assert!(kept.contains_key(&vbox), "the allowed module of no package is kept, so a change is seen");
    assert!(!kept.keys().any(|k| k.ends_with("ext4.ko.xz")), "the packaged ones are not");
    assert!(scanner::baseline::newly_tracked(&vbox));
}
