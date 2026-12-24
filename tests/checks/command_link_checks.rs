//! Links among the system's commands (`/etc/alternatives`, `/usr/bin`, `/usr/sbin`) that lead to a
//! file that no package installed. Made-up files in a temporary folder; the links are absolute, as
//! update-alternatives makes them, and are followed inside the made-up computer.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    let _ = fs::remove_file(&p);
    symlink(target, p).expect("symlink");
}

/// A computer on which vim and a theme package installed their files, with the links that
/// update-alternatives and the theme make: `vi` through `/etc/alternatives`, and a file reached
/// through a linked folder.
fn with_packages(root: &Path) {
    use md5::{Digest, Md5};
    let sum = |text: &str| Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect::<String>();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/var/lib/dpkg/status",
        "Package: vim\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\nPackage: theme\nStatus: install ok installed\nVersion: 1\nArchitecture: all\n\n",
    );
    write(root, "/var/lib/dpkg/info/vim.list", "/usr/bin/vim.basic\n");
    write(root, "/var/lib/dpkg/info/vim.md5sums", &format!("{}  usr/bin/vim.basic\n", sum("ELF vim")));
    write(root, "/usr/bin/vim.basic", "ELF vim");
    write(root, "/var/lib/dpkg/info/theme.list", "/usr/share/theme/one/run\n");
    write(root, "/var/lib/dpkg/info/theme.md5sums", &format!("{}  usr/share/theme/one/run\n", sum("#!/bin/sh\n")));
    write(root, "/usr/share/theme/one/run", "#!/bin/sh\n");
    link(root, "/etc/alternatives/vi", "/usr/bin/vim.basic");
    link(root, "/usr/bin/vi", "/etc/alternatives/vi");
    link(root, "/usr/share/theme/active", "one");
    link(root, "/etc/alternatives/theme-run", "/usr/share/theme/active/run");
    link(root, "/usr/bin/gone", "/usr/lib/nothing/here");
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

/// (link, severity) of each finding about a command link.
fn links(report: &Report) -> Vec<(String, Severity)> {
    let mut found: Vec<(String, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-COMMAND-SHADOW")
        .map(|f| (f.title.rsplit(' ').next().unwrap_or("").to_string(), f.severity))
        .collect();
    found.sort();
    found
}

#[test]
fn links_to_the_packages_own_files_are_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    with_packages(dir.path());
    assert_eq!(links(&scan(dir.path())), []);
}

#[test]
fn a_link_to_a_file_of_no_package_is_low_and_high_in_a_temporary_home_or_open_folder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    with_packages(root);
    write(root, "/opt/tools/sudo", "ELF sudo");
    link(root, "/usr/bin/sudo", "/opt/tools/sudo");
    write(root, "/tmp/.x/vi", "#!/bin/sh\n");
    link(root, "/etc/alternatives/vi", "/tmp/.x/vi");
    write(root, "/home/anna/.local/share/sshd", "ELF sshd");
    link(root, "/usr/sbin/sshd", "../../home/anna/.local/share/sshd");
    write(root, "/srv/open/ls", "ELF ls");
    fs::set_permissions(root.join("srv/open"), fs::Permissions::from_mode(0o777)).expect("chmod");
    link(root, "/usr/bin/ls", "/srv/open/ls");
    assert_eq!(
        links(&scan(root)),
        [
            ("/etc/alternatives/vi".to_string(), Severity::High),
            ("/usr/bin/ls".to_string(), Severity::High),
            ("/usr/bin/sudo".to_string(), Severity::Low),
            ("/usr/bin/vi".to_string(), Severity::High),
            ("/usr/sbin/sshd".to_string(), Severity::High),
        ]
    );
}
