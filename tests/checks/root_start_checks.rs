//! A file that root runs by itself and others can change: everyone (High), a group with other
//! members, or an access list (Medium), through cron, a cron.daily script, a system unit and a
//! udev rule, also behind a link. Root's own files, a group of its owner alone and a user's own
//! service stay quiet. Made-up files in a temporary folder.

use scanner::report::Report;
use scanner::{run_scan, Config, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

const RULE: &str = "PERS-ROOT-CHANGEABLE";

fn write(root: &Path, abs: &str, content: &str, mode: u32) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(&p, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn chmod(root: &Path, abs: &str, mode: u32) {
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(mode)).expect("chmod");
}

/// A computer with dpkg, whose folders only their owner may change, and `/etc/group` giving the
/// owner's group these members. `bo` has an id no test user has (GitHub's runner is 1001).
fn computer(root: &Path, group_members: &str) {
    let gid = fs::metadata(root).expect("meta").gid();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nbo:x:4711:4711::/home/bo:/bin/sh\n", 0o644);
    write(root, "/etc/group", &format!("root:x:0:\nstaff:x:{gid}:{group_members}\n"), 0o644);
    write(root, "/var/lib/dpkg/info/base-passwd.list", "/etc/passwd\n", 0o644);
    write(root, "/opt/b.sh", "#!/bin/sh\necho backup\n", 0o755);
    for dir in ["/", "/opt", "/etc", "/etc/cron.d", "/usr", "/usr/bin"] {
        fs::create_dir_all(root.join(dir.trim_start_matches('/'))).expect("mkdir");
        chmod(root, dir, 0o755);
    }
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn found(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == RULE).map(|f| (f.severity, f.evidence.clone())).collect()
}

/// The PERS-ROOT-CHANGEABLE findings when root's cron runs /opt/b.sh and `change` is made.
fn with(group_members: &str, starter: (&str, &str), change: &dyn Fn(&Path)) -> Vec<(Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, group_members);
    write(root, starter.0, starter.1, 0o644);
    change(root);
    found(&scan(root))
}

const CRON: (&str, &str) = ("/etc/cron.d/backup", "*/5 * * * * root /opt/b.sh\n");

#[test]
fn a_file_everyone_can_change_is_high_wherever_root_starts_it() {
    let open = |root: &Path| chmod(root, "/opt/b.sh", 0o777);
    for starter in [
        CRON,
        ("/etc/crontab", "SHELL=/bin/sh\n17 * * * * root /opt/b.sh\n"),
        ("/etc/systemd/system/backup.service", "[Service]\nExecStart=/opt/b.sh\n"),
        ("/etc/udev/rules.d/90-b.rules", "ACTION==\"add\", RUN+=\"/opt/b.sh\"\n"),
    ] {
        let got = with("", starter, &open);
        assert!(got.len() == 1 && got[0].0 == Severity::High, "{}: {got:?}", starter.0);
        assert!(got[0].1.contains("everyone can write to /opt/b.sh"), "{}", got[0].1);
    }
    // a folder above it that everyone can change
    let got = with("", CRON, &|root: &Path| chmod(root, "/opt", 0o777));
    assert!(got.len() == 1 && got[0].0 == Severity::High && got[0].1.contains("everyone can write to /opt"), "{got:?}");
    // a script in cron.daily that runs it
    let daily = ("/etc/cron.daily/backup", "#!/bin/sh\n/opt/b.sh\n");
    let got = with("", daily, &|root: &Path| {
        chmod(root, "/etc/cron.daily/backup", 0o755);
        chmod(root, "/opt/b.sh", 0o777);
    });
    assert!(got.len() == 1 && got[0].0 == Severity::High, "{got:?}");
    // a file the script runs in turn
    let got = with("", CRON, &|root: &Path| {
        write(root, "/opt/b.sh", "#!/bin/sh\n/opt/helper --all\n", 0o755);
        write(root, "/opt/helper", "#!/bin/sh\necho\n", 0o777);
    });
    assert!(got.len() == 1 && got[0].1.contains("/opt/b.sh -> /opt/helper"), "{got:?}");
    // behind a link
    let got = with("", ("/etc/cron.d/backup", "*/5 * * * * root /usr/bin/b\n"), &|root: &Path| {
        symlink("/opt/b.sh", root.join("usr/bin/b")).expect("link");
        chmod(root, "/opt/b.sh", 0o777);
    });
    assert!(got.len() == 1 && got[0].0 == Severity::High, "{got:?}");
}

#[test]
fn a_group_with_other_members_or_an_access_list_is_medium() {
    let group_writes = |root: &Path| chmod(root, "/opt/b.sh", 0o775);
    let got = with("bo", CRON, &group_writes);
    assert!(got.len() == 1 && got[0].0 == Severity::Medium && got[0].1.contains("group staff can write"), "{got:?}");
    // the owner's group with nobody else in it
    assert!(with("", CRON, &group_writes).is_empty());
    // an access list for another user
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "");
    write(root, CRON.0, CRON.1, 0o644);
    let mut acl = 2u32.to_le_bytes().to_vec();
    for (tag, rights, id) in
        [(0x01u16, 7u16, u32::MAX), (0x02, 7, 4711), (0x04, 5, u32::MAX), (0x10, 7, u32::MAX), (0x20, 5, u32::MAX)]
    {
        acl.extend(tag.to_le_bytes());
        acl.extend(rights.to_le_bytes());
        acl.extend(id.to_le_bytes());
    }
    if rustix::fs::setxattr(root.join("opt/b.sh"), "system.posix_acl_access", &acl, rustix::fs::XattrFlags::empty())
        .is_err()
    {
        eprintln!("this file system has no access lists; that part is skipped");
        return;
    }
    let got = found(&scan(root));
    assert!(
        got.len() == 1 && got[0].0 == Severity::Medium && got[0].1.contains("an access list lets bo write"),
        "{got:?}"
    );
}

#[test]
fn roots_own_files_and_others_jobs_stay_quiet() {
    // only root (here: the copy's owner) can change it
    assert!(with("", CRON, &|_| {}).is_empty());
    // a job that runs as another user, and a unit with its own user
    let open = |root: &Path| chmod(root, "/opt/b.sh", 0o777);
    assert!(with("", ("/etc/cron.d/backup", "*/5 * * * * bo /opt/b.sh\n"), &open).is_empty());
    assert!(with("", ("/etc/systemd/system/b.service", "[Service]\nUser=bo\nExecStart=/opt/b.sh\n"), &open).is_empty());
    assert!(with("", ("/etc/systemd/system/b.service", "[Service]\nDynamicUser=yes\nExecStart=/opt/b.sh\n"), &open)
        .is_empty());
}

#[test]
fn only_a_file_system_that_is_read_only_as_a_whole_counts_as_unchangeable() {
    let table = "29 1 8:1 / / rw,relatime shared:1 - ext4 /dev/sda1 rw\n\
                 41 29 0:25 / /run rw,nosuid,nodev shared:5 - tmpfs tmpfs rw,size=1600k,mode=755\n\
                 57 41 8:16 / /run/lab ro,nosuid,nodev,relatime shared:30 - ext4 /dev/sdb ro\n\
                 58 29 8:1 /home/bo/x /opt/x ro,relatime shared:1 - ext4 /dev/sda1 rw\n";
    assert!(scanner::sys::read_only_file_system(table, 57));
    // read-only only in this mount: the same files can be changed through another one
    assert!(!scanner::sys::read_only_file_system(table, 58));
    assert!(!scanner::sys::read_only_file_system(table, 29));
    assert!(!scanner::sys::read_only_file_system(table, 99));
}

#[test]
fn a_file_a_script_only_reads_after_a_braced_variable_is_not_run() {
    // Debian's /etc/cron.daily/exim4-base: `${…}` is a variable, not a group of commands
    let script = "#!/bin/sh\n\
        E4BCD_PANICLOG_LINES=10\n\
        if [ -s /var/log/exim4/paniclog ]; then\n\
        \x20 echo \"$(if [ -z \"$E4BCD_PANICLOG_NOISE\" ] ; then tail -n \"${E4BCD_PANICLOG_LINES}\" /var/log/exim4/paniclog ; else grep -v \"$E4BCD_PANICLOG_NOISE\" /var/log/exim4/paniclog | tail -n \"${E4BCD_PANICLOG_LINES}\" ; fi)\" \\\n\
        \x20   | mail root\n\
        fi\n";
    let got = with("", ("/etc/cron.daily/exim4-base", script), &|root: &Path| {
        chmod(root, "/etc/cron.daily/exim4-base", 0o755);
        write(root, "/var/log/exim4/paniclog", "", 0o666);
        chmod(root, "/var/log/exim4", 0o777);
    });
    assert!(got.is_empty(), "{got:?}");
    // a program named after such a variable is still run
    let got =
        with("", ("/etc/cron.d/backup", "*/5 * * * * root test -n \"${HOME}\" && /opt/b.sh\n"), &|root: &Path| {
            chmod(root, "/opt/b.sh", 0o777)
        });
    assert!(got.len() == 1 && got[0].1.contains("/opt/b.sh"), "{got:?}");
}
