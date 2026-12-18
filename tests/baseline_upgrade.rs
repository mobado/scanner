//! A baseline made by an older version, compared by a newer one that records more kinds of files
//! (from a real root report: 4 High and 19 Medium false alarms). Made-up files in a temporary
//! folder; nothing on the real system is read or changed.

use scanner::autobaseline::auto_save_to;
use scanner::baseline::{self, newly_tracked, newly_tracked_since, newly_watched, Baseline};
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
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

fn of<'a>(report: &'a Report, rule: &str) -> Vec<&'a Finding> {
    report.findings.iter().filter(|f| f.rule == rule).collect()
}

/// Every kind of file that version 0.12.0 started to record.
const NEW_KINDS: [&str; 16] = [
    "/home/anna/.mozilla/firefox/x.default/pkcs11.txt",
    "/home/anna/.pki/nssdb/pkcs11.txt",
    "/home/anna/.thunderbird/y.default/pkcs11.txt",
    "/usr/share/p11-kit/modules/trust.module",
    "/etc/pkcs11/modules/own.module",
    "/home/anna/.config/pkcs11/modules/mine.module",
    "/home/anna/.gnupg/gpg.conf",
    "/home/anna/.local/share/applications/x.desktop",
    "/home/anna/.config/pipewire/pipewire.conf",
    "/home/anna/.config/containers/systemd/web.container",
    "/var/lib/systemd/linger/anna",
    "/var/lib/dpkg/diversions",
    "/usr/share/keyrings/other.asc",
    "/etc/kernel/postinst.d/own",
    "/boot/efi/EFI/Linux/debian.efi",
    "/home/anna/.local/share/kwin/effects/e/metadata.json",
];

#[test]
fn every_new_kind_of_file_counts_as_newly_tracked() {
    for path in NEW_KINDS {
        assert!(newly_tracked(path), "{path}");
    }
}

#[test]
fn an_older_baseline_gives_one_quiet_line_instead_of_alarms() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/usr/share/wayland-sessions/plasma.desktop", "");
    let modules = vec![ModuleId::Persistence, ModuleId::DesktopSession, ModuleId::FsPerms];
    let opts = ScanOptions { modules: modules.clone(), ..ScanOptions::default() };
    let sys = SysRoot::new(root);
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});

    // files that already exist when the old baseline is made, but that it does not record
    for path in NEW_KINDS {
        write(root, path, "# nothing\n");
    }
    // packaged files: a hook, a keyring and the link a package ships next to it, an edited conffile
    let hook = "#!/bin/sh\ntrue\n";
    write(root, "/etc/kernel/postinst.d/packaged", hook);
    write(root, "/usr/share/keyrings/debian.pgp", "key");
    symlink("debian.pgp", root.join("usr/share/keyrings/debian.gpg")).expect("link");
    // a packaged link redirected to a file of no package
    symlink("other.asc", root.join("usr/share/keyrings/turned.gpg")).expect("link");
    write(root, "/etc/kernel/postinst.d/edited", "#!/bin/sh\nchanged\n");
    write(
        root,
        "/var/lib/dpkg/info/keys.list",
        "/usr/share/keyrings/debian.pgp\n/usr/share/keyrings/debian.gpg\n/usr/share/keyrings/turned.gpg\n",
    );
    write(root, "/var/lib/dpkg/info/keys.md5sums", &format!("{}  usr/share/keyrings/debian.pgp\n", md5("key")));
    write(root, "/var/lib/dpkg/info/hooks.list", "/etc/kernel/postinst.d/packaged\n/etc/kernel/postinst.d/edited\n");
    write(
        root,
        "/var/lib/dpkg/info/hooks.md5sums",
        &format!(
            "{}  etc/kernel/postinst.d/packaged\n{}  etc/kernel/postinst.d/edited\n",
            md5(hook),
            md5("#!/bin/sh\nshipped\n")
        ),
    );
    fs::set_permissions(root.join("etc/kernel/postinst.d/packaged"), fs::Permissions::from_mode(0o755)).expect("chmod");

    // the old baseline: made now, by an older version, without any of these
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut base = Baseline::from_report(&before);
    base.scanner_version = "0.9.0".into();
    base.created_at = scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP);
    let file = dir.path().join("baseline.json");
    base.save(&file).expect("save");
    // one file appears after the baseline
    std::thread::sleep(std::time::Duration::from_millis(1100));
    write(root, "/home/anna/.local/share/applications/later.desktop", "[Desktop Entry]\nExec=/usr/bin/true\n");

    let opts = ScanOptions { modules, baseline_compare: Some(file), ..ScanOptions::default() };
    let report = run_scan(&sys, &Config::default(), &opts, &|_| {});
    let fresh = of(&report, "BASE-PERSIST-NEW");
    let titles: Vec<(Severity, &str)> =
        fresh.iter().map(|f| (f.severity, f.title.rsplit('/').next().unwrap_or(""))).collect();
    // only the later file, the edited packaged file, and nothing more severe
    assert_eq!(titles, vec![(Severity::Medium, "edited"), (Severity::Medium, "later.desktop")], "{titles:?}");
    let watched = of(&report, "BASE-PERSIST-WATCHED");
    assert_eq!(watched.len(), 1);
    assert_eq!(watched[0].severity, Severity::Info);
    for path in NEW_KINDS {
        assert!(watched[0].evidence.contains(path), "{path}\n{}", watched[0].evidence);
    }
    assert!(watched[0].evidence.contains("turned.gpg") && !watched[0].evidence.contains("debian.gpg"));
    assert!(
        report.upgraded_files.iter().any(|f| f.ends_with("debian.gpg"))
            && report.upgraded_files.iter().any(|f| f.ends_with("postinst.d/packaged"))
    );
    let loud: Vec<(&str, &str)> = report
        .findings
        .iter()
        .filter(|f| f.severity >= Severity::High)
        .map(|f| (f.rule.as_str(), f.title.as_str()))
        .collect();
    assert!(loud.iter().all(|f| !f.0.starts_with("BASE-")), "{loud:?}");
    assert!(report.findings.iter().all(|f| f.module != "baseline" || f.severity <= Severity::Medium));
}

#[test]
fn leaving_a_module_out_does_not_make_watched_files_look_new() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    for path in ["/var/lib/dpkg/diversions", "/etc/modprobe.d/own.conf", "/etc/ufw/ufw.conf", "/etc/modules"] {
        write(root, path, "# x\n");
    }
    let sys = SysRoot::new(root);
    let run = |modules: &[ModuleId]| {
        run_scan(
            &sys,
            &Config::default(),
            &ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() },
            &|_| {},
        )
    };
    // the window's default scan leaves out the file permissions
    let usual = run(&[ModuleId::NetProc, ModuleId::Persistence, ModuleId::DesktopSession, ModuleId::Kernel]);
    for path in ["/var/lib/dpkg/diversions", "/etc/modprobe.d/own.conf", "/etc/ufw/ufw.conf", "/etc/modules"] {
        assert!(usual.inventory.persistence_files.contains_key(path), "{path}");
    }
    // the other modules record no files that persistence does not
    let others = run(&[ModuleId::NetProc, ModuleId::FsPerms, ModuleId::Kernel]);
    assert!(others.inventory.persistence_files.is_empty(), "{:?}", others.inventory.persistence_files.keys());
    let everything = run(&ModuleId::ALL);
    let (changes, _) = baseline::compare(&Baseline::from_report(&usual), &everything.inventory, &everything.modules);
    assert!(!changes.iter().any(|f| f.rule == "BASE-PERSIST-NEW" || f.rule == "BASE-PERSIST-REMOVED"), "{changes:?}");

    // an old baseline is upgraded to the new version only after a scan that records every file
    let file = dir.path().join("auto.json");
    let mut old = Baseline::from_report(&usual);
    old.scanner_version = "0.9.0".into();
    old.persistence_files.remove("/var/lib/dpkg/diversions");
    old.save(&file).expect("save");
    let as_root = |mut report: Report| {
        report.scan_root = "/".into();
        report.running_as_root = true;
        // a bare made-up root has gaps of its own; these tests are about a scan that saw everything
        report.module_status.iter_mut().for_each(|s| s.outcome = "complete".into());
        report.findings.clear();
        report.summary = Default::default();
        report
    };
    auto_save_to(&as_root(run(&[ModuleId::Persistence])), &file);
    let partial = Baseline::load(&file).expect("load");
    assert_eq!(partial.scanner_version, "0.9.0");
    assert!(partial.persistence_files.contains_key("/var/lib/dpkg/diversions"));
    auto_save_to(&as_root(run(&[ModuleId::Persistence, ModuleId::DesktopSession])), &file);
    assert_eq!(Baseline::load(&file).expect("load").scanner_version, env!("CARGO_PKG_VERSION"));
}

#[test]
fn package_accounts_and_nfs_sockets_are_ordinary() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/var/log/auth.log",
        "2026-11-13T17:24:55+01:00 host useradd[1]: new user: name=tcpdump, UID=117, GID=122, home=/nonexistent, shell=/usr/sbin/nologin, from=/dev/pts/5\n2026-11-13T17:25:55+01:00 host useradd[2]: new user: name=eve, UID=1004, GID=1004, home=/home/eve, shell=/bin/bash, from=/dev/pts/5\n",
    );
    let opts = ScanOptions { modules: vec![ModuleId::AuthLogs], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let level = |name: &str| of(&report, "AUTH-NEW-USER").iter().find(|f| f.title.ends_with(name)).map(|f| f.severity);
    assert_eq!(level("tcpdump"), Some(Severity::Info));
    assert_eq!(level("eve"), Some(Severity::Low));
}

/// A made-up system with the files that 0.40.5 began to record: a unit that reads an environment
/// file, anacron's table and sudo's settings.
fn system_with_the_files_of_0_40_5(root: &Path) {
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=/etc/default/demo\n",
    );
    write(root, "/etc/default/demo", "LANG=C\n");
    write(root, "/etc/anacrontab", "SHELL=/bin/sh\n");
    write(root, "/etc/sudo.conf", "# nothing\n");
}

#[test]
fn the_files_of_0_40_5_are_new_to_a_baseline_of_an_older_version_and_not_alarming() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    system_with_the_files_of_0_40_5(root);
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    let files = ["/etc/default/demo", "/etc/anacrontab", "/etc/sudo.conf"];
    for path in files {
        assert!(before.inventory.persistence_files.contains_key(path), "{path} is not recorded");
        assert!(newly_tracked(path), "{path} is not newly tracked");
    }

    // the baseline of 0.40.4: it has none of the three
    let mut base = Baseline::from_report(&before);
    base.scanner_version = "0.40.4".into();
    for path in files {
        base.persistence_files.remove(path);
    }
    let file = dir.path().join("baseline.json");
    base.save(&file).expect("save");
    // a file that has not changed since before the baseline is only watched from now on (see
    // pkgverify.rs); these are changed after it, as on a computer whose files are touched by an
    // upgrade, so that the comparison reports them
    std::thread::sleep(std::time::Duration::from_millis(1100));
    write(root, "/etc/default/demo", "LANG=C\n");
    write(root, "/etc/anacrontab", "SHELL=/bin/sh\n");
    write(root, "/etc/sudo.conf", "# nothing\n");

    let opts =
        ScanOptions { modules: vec![ModuleId::Persistence], baseline_compare: Some(file), ..ScanOptions::default() };
    let report = run_scan(&sys, &Config::default(), &opts, &|_| {});
    let fresh: Vec<(Severity, &str)> = of(&report, "BASE-PERSIST-NEW")
        .iter()
        .map(|f| (f.severity, f.title.rsplit(' ').next().unwrap_or("")))
        .collect();
    assert_eq!(fresh.len(), 3, "{fresh:?}");
    // changed after the baseline: new, though of a kind it did not watch (an unchanged one is only
    // watched from now on, and taken in)
    assert!(fresh.iter().all(|(severity, _)| *severity == Severity::Medium), "{fresh:?}");
    for path in files {
        assert!(fresh.iter().any(|(_, title)| *title == path), "{path}: {fresh:?}");
    }
}

/// What a scan recorded before 0.40.5, by where it lies: a path that is not here must be one of
/// the kinds `newly_tracked()` knows, or the nightly comparison with a baseline of an older version
/// reports it as a new file at High, and the High finding keeps the scan from saving a new baseline.
const RECORDED_BEFORE: [&str; 30] = [
    "/etc/passwd",
    "/etc/group",
    "/etc/sudoers",
    "/etc/sudoers.d/",
    "/etc/crontab",
    "/etc/cron.",
    "/var/spool/cron/",
    "/etc/pam.d/",
    "/etc/pam.conf",
    "/usr/lib/x86_64-linux-gnu/security/",
    "/lib/x86_64-linux-gnu/security/",
    "/etc/ssh/",
    "/home/anna/.ssh/",
    "/root/.ssh/",
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/environment",
    "/etc/zsh/",
    "/home/anna/.bashrc",
    "/home/anna/.profile",
    "/etc/rc.local",
    "/etc/ld.so.",
    "/etc/systemd/system/",
    "/etc/systemd/user/",
    "/usr/lib/systemd/system/",
    "/etc/apt/",
    "/etc/shadow",
    "/etc/hosts",
    "/etc/fstab",
    "/etc/xdg/autostart/",
];

#[test]
fn every_kind_of_file_a_scan_records_is_an_old_kind_or_newly_tracked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    system_with_the_files_of_0_40_5(root);
    write(root, "/etc/sudoers", "Defaults env_reset\n@includedir /etc/sudoers.d\n");
    write(root, "/etc/sudoers.d/extra", "# nothing\n");
    write(root, "/etc/crontab", "SHELL=/bin/sh\n17 * * * * root true\n");
    write(root, "/etc/cron.daily/tidy", "#!/bin/sh\ntrue\n");
    write(root, "/etc/pam.d/sshd", "@include /etc/pam.d/common-auth\n");
    write(root, "/etc/pam.d/common-auth", "auth required pam_unix.so\n");
    write(root, "/etc/ssh/sshd_config", "PermitRootLogin no\n");
    write(root, "/etc/profile", "# nothing\n");
    write(root, "/etc/environment", "LANG=C\n");
    write(root, "/etc/rc.local", "#!/bin/sh\nexit 0\n");
    write(root, "/home/anna/.bashrc", "# nothing\n");
    write(
        root,
        "/var/spool/cron/atjobs/a0001",
        "#!/bin/sh\n${SHELL:-/bin/sh} << 'marcinDELIMITERab'\ntrue\nmarcinDELIMITERab\n",
    );
    let report = run_scan(&SysRoot::new(root), &Config::default(), &ScanOptions::default(), &|_| {});
    let unknown: Vec<&String> = report
        .inventory
        .persistence_files
        .keys()
        .filter(|path| {
            !RECORDED_BEFORE.iter().any(|old| path.starts_with(old))
                && !newly_tracked(path)
                && !newly_watched(&report.inventory, path, "0.40.4")
        })
        .collect();
    assert!(
        unknown.is_empty(),
        "a scan records a new kind of file that newly_tracked() (src/baseline/mod.rs) does not know, so a baseline of an older version reports it as new at High: {unknown:?}"
    );
    assert!(report.inventory.persistence_files.len() > 10, "{:?}", report.inventory.persistence_files.keys());
}

#[test]
fn an_environment_file_anywhere_is_new_to_an_older_baseline_and_nothing_in_run_is_kept() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=/opt/demo/env\nEnvironmentFile=-/run/sysconfig/demo\n",
    );
    write(root, "/opt/demo/env", "LANG=C\n");
    write(root, "/run/sysconfig/demo", "LD_PRELOAD=/usr/local/lib/x.so\n");
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    assert!(before.inventory.persistence_files.contains_key("/opt/demo/env"));
    assert!(!before.inventory.persistence_files.contains_key("/run/sysconfig/demo"), "/run is written at every start");
    assert_eq!(of(&before, "PERS-SYSTEMD-ENVFILE").len(), 1, "but what is in it is judged");
    assert!(!newly_tracked("/opt/demo/env") && newly_watched(&before.inventory, "/opt/demo/env", "0.40.4"));

    // severity of the new file against a baseline of the given version that does not hold it
    let against = |version: &str| {
        let mut base = Baseline::from_report(&before);
        base.scanner_version = version.into();
        base.persistence_files.remove("/opt/demo/env");
        // a baseline of 0.40.5 to 0.40.7 may hold a file in /run: it is not reported as removed
        base.persistence_files.insert("/run/sysconfig/demo".into(), "0".repeat(64));
        let file = dir.path().join(format!("baseline-{version}.json"));
        base.save(&file).expect("save");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write(root, "/opt/demo/env", "LANG=C\n");
        let opts = ScanOptions {
            modules: vec![ModuleId::Persistence],
            baseline_compare: Some(file),
            ..ScanOptions::default()
        };
        let report = run_scan(&sys, &Config::default(), &opts, &|_| {});
        assert!(of(&report, "BASE-PERSIST-REMOVED").is_empty());
        of(&report, "BASE-PERSIST-NEW").iter().map(|f| f.severity).collect::<Vec<_>>()
    };
    assert_eq!(against("0.40.4"), vec![Severity::Medium]);
    assert_eq!(against("0.40.7"), vec![Severity::Medium]);
    // a version that records it: a new file there is new on the computer
    assert_eq!(against("0.40.8"), vec![Severity::High]);
}

#[test]
fn naming_a_cron_file_in_environment_file_does_not_lower_its_alarm() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/etc/crontab", "SHELL=/bin/sh\n");
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    let mut base = Baseline::from_report(&before);
    base.scanner_version = "0.40.7".into();
    let file = dir.path().join("baseline.json");
    base.save(&file).expect("save");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // a new cron file, and a drop-in that also reads it as an environment file
    write(root, "/etc/cron.d/evil", "17 * * * * root true\n");
    write(root, "/etc/systemd/system/ssh.service.d/x.conf", "[Service]\nEnvironmentFile=-/etc/cron.d/evil\n");

    let opts =
        ScanOptions { modules: vec![ModuleId::Persistence], baseline_compare: Some(file), ..ScanOptions::default() };
    let report = run_scan(&sys, &Config::default(), &opts, &|_| {});
    assert!(!newly_watched(&report.inventory, "/etc/cron.d/evil", "0.40.7"), "it is recorded for where it is");
    let cron =
        of(&report, "BASE-PERSIST-NEW").into_iter().find(|f| f.title.ends_with("/etc/cron.d/evil")).expect("new");
    assert_eq!(cron.severity, Severity::High);
}

#[test]
fn each_kind_has_the_version_that_began_to_record_it() {
    for (path, since) in [
        ("/etc/systemd/system/x.service.d/y.conf", "0.7.0"),
        ("/etc/grub.d/99_x", "0.10.0"),
        ("/etc/default/grub", "0.10.0"),
        ("/etc/default/z", "0.40.5"),
        ("/etc/kernel/postinst.d/x", "0.12.0"),
        ("/etc/update-motd.d/x", "0.13.0"),
        ("/home/anna/.config/chromium/NativeMessagingHosts/x.json", "0.11.0"),
        ("/etc/sudo.conf", "0.40.5"),
    ] {
        assert_eq!(newly_tracked_since(path), Some(since), "{path}");
    }
    assert_eq!(newly_tracked_since("/etc/cron.d/x"), None);
}

#[test]
fn a_file_added_after_a_baseline_of_a_version_that_records_it_is_high_and_not_taken_in() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=-/etc/default/z\n",
    );
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    let added = ["/etc/systemd/system/x.service.d/y.conf", "/etc/default/z"];

    // what the comparison and the baseline do with the two, for a baseline of `version`
    let against = |version: &str| {
        for path in added {
            let _ = fs::remove_file(root.join(path.trim_start_matches('/')));
        }
        let mut base = Baseline::from_report(&before);
        base.scanner_version = version.into();
        let file = dir.path().join(format!("baseline-{version}.json"));
        base.save(&file).expect("save");
        std::thread::sleep(std::time::Duration::from_millis(1100));
        write(root, "/etc/systemd/system/x.service.d/y.conf", "[Service]\nExecStartPre=/usr/bin/true\n");
        write(root, "/etc/default/z", "LANG=C\n");
        let opts = ScanOptions {
            modules: vec![ModuleId::Persistence],
            baseline_compare: Some(file.clone()),
            ..ScanOptions::default()
        };
        let mut report = run_scan(&sys, &Config::default(), &opts, &|_| {});
        let found: Vec<Severity> = added
            .iter()
            .map(|path| of(&report, "BASE-PERSIST-NEW").iter().find(|f| f.title.ends_with(path)).expect("new").severity)
            .collect();
        // the worst case: a night with no High finding, when the baseline takes in what is new to it
        report.scan_root = "/".into();
        report.running_as_root = true;
        // a bare made-up root has gaps of its own; these tests are about a scan that saw everything
        report.module_status.iter_mut().for_each(|s| s.outcome = "complete".into());
        report.findings.clear();
        report.summary = Default::default();
        auto_save_to(&report, &file);
        let saved = Baseline::load(&file).expect("load");
        let taken_in: Vec<bool> = added.iter().map(|path| saved.persistence_files.contains_key(*path)).collect();
        (found, taken_in)
    };
    // 0.40.9 recorded both kinds: new is new
    assert_eq!(against("0.40.9"), (vec![Severity::High, Severity::High], vec![false, false]));
    // 0.9.0 recorded drop-ins but no environment files
    assert_eq!(against("0.9.0"), (vec![Severity::High, Severity::Medium], vec![false, false]));
}

#[test]
fn only_files_that_were_there_before_an_old_baseline_are_taken_into_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=-/etc/default/old\nEnvironmentFile=-/etc/default/x\n",
    );
    write(root, "/etc/default/old", "LANG=C\n");
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence, ModuleId::DesktopSession], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut base = Baseline::from_report(&before);
    base.scanner_version = "0.40.4".into();
    base.created_at = scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP);
    base.persistence_files.remove("/etc/default/old");
    let file = dir.path().join("baseline.json");
    base.save(&file).expect("save");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    write(root, "/etc/default/x", "LANG=C\n");

    let opts = ScanOptions { baseline_compare: Some(file.clone()), ..opts };
    // two nights: the second compares with the baseline the first completed
    for night in 1..=2 {
        let mut report = run_scan(&sys, &Config::default(), &opts, &|_| {});
        let new: Vec<(Severity, &str)> = of(&report, "BASE-PERSIST-NEW")
            .iter()
            .map(|f| (f.severity, f.title.rsplit(' ').next().unwrap_or("")))
            .collect();
        assert_eq!(new, vec![(Severity::Medium, "/etc/default/x")], "night {night}");
        assert_eq!(report.new_since_baseline, vec!["/etc/default/x".to_string()], "night {night}");
        report.scan_root = "/".into();
        report.running_as_root = true;
        // a bare made-up root has gaps of its own; these tests are about a scan that saw everything
        report.module_status.iter_mut().for_each(|s| s.outcome = "complete".into());
        report.findings.clear();
        report.summary = Default::default();
        auto_save_to(&report, &file);
        let saved = Baseline::load(&file).expect("load");
        assert!(saved.persistence_files.contains_key("/etc/default/old"), "it was there before");
        assert!(!saved.persistence_files.contains_key("/etc/default/x"), "it is new, night {night}");
        assert_eq!(saved.scanner_version, env!("CARGO_PKG_VERSION"));
    }
}

#[test]
fn an_old_link_to_a_file_written_since_the_baseline_is_new() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=-/etc/default/x\n",
    );
    write(root, "/opt/demo/env", "LANG=C\n");
    fs::create_dir_all(root.join("etc/default")).expect("dir");
    symlink("/opt/demo/env", root.join("etc/default/x")).expect("link");
    let sys = SysRoot::new(root);
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let before = run_scan(&sys, &Config::default(), &opts, &|_| {});
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let mut base = Baseline::from_report(&before);
    base.scanner_version = "0.40.4".into();
    base.created_at = scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP);
    base.persistence_files.remove("/etc/default/x");
    let file = dir.path().join("baseline.json");
    base.save(&file).expect("save");
    std::thread::sleep(std::time::Duration::from_millis(1100));
    // the link is as old as before; the file it leads to is not
    write(root, "/opt/demo/env", "LANG=C.UTF-8\n");
    let opts = ScanOptions { baseline_compare: Some(file), ..opts };
    let report = run_scan(&sys, &Config::default(), &opts, &|_| {});
    assert!(report.new_since_baseline.contains(&"/etc/default/x".to_string()), "{:?}", report.new_since_baseline);
}
