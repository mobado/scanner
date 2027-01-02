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

/// The findings on a computer with `anna`'s own script, `/opt/pre.sh` that everyone can change, and
/// these files. In this copy the files of a folder of hers that her group may change stand for hers.
fn with_files(files: &[(&str, &str)]) -> Vec<(Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    computer(root, "anna");
    let passwd = "root:x:0:0::/root:/bin/bash\ntoor:x:0:0::/root:/bin/sh\nanna:x:4711:4711::/home/anna:/bin/sh\nwww-data:x:33:33::/var/www:/bin/sh\n";
    write(root, "/etc/passwd", passwd, 0o644);
    for path in ["/home/anna/b.sh", "/home/anna/app/pre.sh"] {
        write(root, path, "#!/bin/sh\necho\n", 0o775);
    }
    write(root, "/opt/pre.sh", "#!/bin/sh\necho\n", 0o777);
    for program in ["sudo", "runuser", "su", "setpriv", "sh"] {
        write(root, &format!("/usr/bin/{program}"), "\x7fELF", 0o755);
    }
    for (path, text) in files {
        write(root, path, text, 0o644);
    }
    for dir in ["/home", "/home/anna", "/home/anna/app", "/usr/bin", "/etc/systemd", "/etc/systemd/system"] {
        fs::create_dir_all(root.join(dir.trim_start_matches('/'))).expect("mkdir");
        chmod(root, dir, 0o755);
    }
    found(&scan(root))
}

const UNIT: &str = "/etc/systemd/system/app.service";
const DROP_IN: &str = "/etc/systemd/system/app.service.d/10-a.conf";

#[test]
fn the_user_of_a_unit_comes_from_its_file_and_all_its_drop_ins() {
    let own = "[Service]\nExecStart=/home/anna/b.sh\n";
    let as_anna = "[Service]\nUser=anna\nExecStart=/usr/bin/true\n";
    let quiet: [&[(&str, &str)]; 9] = [
        // the drop-in starts her script, and the unit says it runs as her
        &[(UNIT, as_anna), (DROP_IN, "[Service]\nExecStart=\nExecStart=/home/anna/b.sh\n")],
        // the unit's file of a package
        &[("/usr/lib/systemd/system/app.service", as_anna), (DROP_IN, own)],
        // the other way round
        &[(UNIT, own), (DROP_IN, "[Service]\nUser=anna\n")],
        &[(UNIT, own), ("/etc/systemd/system/service.d/10-a.conf", "[Service]\nUser=anna\n")],
        &[(UNIT, own), (DROP_IN, "[Service]\nDynamicUser=yes\n")],
        // the last one counts, by the drop-ins' names
        &[
            (UNIT, own),
            ("/etc/systemd/system/app.service.d/20-b.conf", "[Service]\nUser=anna\n"),
            (DROP_IN, "[Service]\nUser=root\n"),
        ],
        // the user is the instance
        &[("/etc/systemd/system/app@.service", "[Service]\nUser=%i\nExecStart=/home/anna/b.sh\n")],
        &[
            ("/etc/systemd/system/app@.service", "[Service]\nUser=%i\nExecStart=/usr/bin/true\n"),
            ("/etc/systemd/system/app@anna.service.d/a.conf", own),
        ],
        // `User=` in another section is none
        &[(UNIT, "[Service]\nUser=anna\nExecStart=/home/anna/b.sh\n[Install]\nUser=root\n")],
    ];
    for files in quiet {
        let got = with_files(files);
        assert!(got.is_empty(), "{files:?}: {got:?}");
    }
    let root: [&[(&str, &str)]; 7] = [
        &[(UNIT, own)],
        &[(UNIT, "[Service]\nUser=anna\nUser=\nExecStart=/home/anna/b.sh\n")],
        &[(UNIT, "[Service]\nUser=anna\nExecStart=/home/anna/b.sh\n"), (DROP_IN, "[Service]\nUser=\n")],
        &[(UNIT, "[Service]\nUser=toor\nExecStart=/home/anna/b.sh\n")],
        // root's rights for one command alone, also when the service runs the same file as anna
        &[(UNIT, "[Service]\nUser=anna\nExecStartPre=+/home/anna/b.sh\nExecStart=/home/anna/app/pre.sh\n")],
        &[(UNIT, "[Service]\nUser=anna\nExecStart=/home/anna/b.sh\nExecStopPost=-+/home/anna/b.sh\n")],
        &[
            ("/etc/systemd/system/app@.service", "[Service]\nUser=%i\nExecStart=/home/anna/b.sh\n"),
            ("/etc/systemd/system/multi-user.target.wants/app@root.service", ""),
        ],
    ];
    for files in root {
        let got = with_files(files);
        assert!(
            got.len() == 1 && got[0].0 == Severity::Medium && got[0].1.contains("/home/anna/b.sh"),
            "{files:?}: {got:?}"
        );
    }
    for prefix in ["!", "!!", "+", "-!", "@+"] {
        let unit = format!("[Service]\nUser=www-data\nExecStartPre={prefix}/opt/pre.sh\nExecStart=/usr/bin/true\n");
        let got = with_files(&[(UNIT, &unit)]);
        assert!(got.len() == 1 && got[0].0 == Severity::High && got[0].1.contains("/opt/pre.sh"), "{prefix}: {got:?}");
    }
}

#[test]
fn a_command_that_changes_user_first_does_not_run_as_root() {
    for command in [
        "sudo -u anna /home/anna/b.sh",
        "sudo -n --user=anna /home/anna/b.sh",
        "sudo -nu anna -- /home/anna/b.sh",
        "sudo -uanna /home/anna/b.sh",
        "runuser -u anna -- /home/anna/b.sh",
        "runuser -l anna -c '/home/anna/b.sh --all'",
        "su - anna -c '/home/anna/b.sh --all'",
        "su -c '/home/anna/b.sh --all' anna",
        "su -s /bin/sh anna -c 'sh /home/anna/b.sh'",
        "nice -n 10 setpriv --reuid=anna --regid anna --clear-groups sh /home/anna/b.sh",
        "sh -c 'sudo -u anna /home/anna/b.sh'",
    ] {
        let line = format!("*/5 * * * * root {command}\n");
        let got = with_files(&[("/etc/cron.d/job", &line)]);
        assert!(got.is_empty(), "{command}: {got:?}");
        // and in a script that root runs
        let script = format!("#!/bin/sh\n{command}\n");
        let got = with_files(&[("/etc/cron.daily/job", &script)]);
        assert!(
            !got.iter().any(|f| f.1.contains("/home/anna/b.sh: ") || f.1.contains("-> /home/anna")),
            "{command}: {got:?}"
        );
    }
    for command in [
        "/home/anna/b.sh",
        "sudo /home/anna/b.sh",
        "sudo -u root /home/anna/b.sh",
        "sudo -g anna /home/anna/b.sh",
        "timeout 60 runuser -u toor -- /home/anna/b.sh",
        "su -c '/home/anna/b.sh --all'",
        "sh -c 'sh /home/anna/b.sh'",
        // once as anna and once as root
        "sudo -u anna /home/anna/b.sh; /home/anna/b.sh",
        "echo sudo -u anna; /home/anna/b.sh",
    ] {
        let line = format!("*/5 * * * * root {command}\n");
        let got = with_files(&[("/etc/cron.d/job", &line)]);
        assert!(got.len() == 1 && got[0].0 == Severity::Medium, "{command}: {got:?}");
    }
}
