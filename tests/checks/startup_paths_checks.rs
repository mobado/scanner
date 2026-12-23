//! Places that start or shape what runs and were never read: systemd's tmpfiles.d, PAM's
//! pam_env.conf, the name service switch and bash's completion scripts. They are recorded for the
//! baseline (and marked newly tracked, so an older baseline does not call them new), and a tmpfiles
//! line that writes where root's rules and keys are is judged. Made-up files in a folder.

use scanner::baseline::newly_tracked_since;
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path) -> Report {
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn tmpfiles(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == "PERS-TMPFILES").map(|f| (f.severity, f.evidence.clone())).collect()
}

#[test]
fn the_new_places_are_recorded_and_marked_newly_tracked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let files = [
        "/etc/tmpfiles.d/local.conf",
        "/run/tmpfiles.d/static-nodes.conf",
        "/usr/local/lib/tmpfiles.d/x.conf",
        "/etc/security/pam_env.conf",
        "/etc/nsswitch.conf",
        "/etc/bash_completion.d/tool",
    ];
    for f in files {
        write(root, f, "# nothing\n");
    }
    let report = scan(root);
    for f in files {
        assert!(report.inventory.persistence_files.contains_key(f), "{f} is not recorded");
        assert_eq!(newly_tracked_since(f), Some("0.40.60"), "{f}");
    }
}

#[test]
fn a_tmpfiles_line_that_writes_where_root_keeps_its_rules_is_found() {
    for line in [
        "f /etc/sudoers.d/zz 0440 root root - anna ALL=(ALL) NOPASSWD: ALL",
        "w+ /etc/crontab - - - - * * * * * root /tmp/x",
        "f /etc/cron.d/job 0644 root root - * * * * * root /tmp/x",
        "L+ /etc/systemd/system/multi-user.target.wants/x.service - - - - /tmp/x.service",
        "C /root/.ssh/authorized_keys - - - - /tmp/key",
        "Z /etc/sudoers.d 0777 anna anna -",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/tmpfiles.d/evil.conf", &format!("{line}\n"));
        let found = tmpfiles(&scan(dir.path()));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // ordinary lines, removals and comments give nothing
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/tmpfiles.d/ok.conf",
        "# f /etc/sudoers.d/zz - - - - x\nd /run/screen 0777 root utmp\nr /etc/cron.d/old\nf /var/log/app.log 0640 root adm -\n",
    );
    assert_eq!(tmpfiles(&scan(dir.path())), []);
}

#[test]
fn systemds_own_provision_file_is_left_to_the_package_checks() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let text = "d- /root :0700 root :root -\nd- /root/.ssh :0700 root :root -\nf^ /root/.ssh/authorized_keys :0600 root :root - ssh.authorized_keys.root\n";
    write(root, "/usr/lib/tmpfiles.d/provision.conf", text);
    let sum: String = Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/status", "Package: systemd\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/systemd.list", "/usr/lib/tmpfiles.d/provision.conf\n");
    write(root, "/var/lib/dpkg/info/systemd.md5sums", &format!("{sum}  usr/lib/tmpfiles.d/provision.conf\n"));
    assert_eq!(tmpfiles(&scan(root)), []);
    // the same lines in a file of no package are found
    let other = tempfile::tempdir().expect("tempdir");
    write(other.path(), "/usr/lib/tmpfiles.d/provision.conf", text);
    assert!(!tmpfiles(&scan(other.path())).is_empty());
}
