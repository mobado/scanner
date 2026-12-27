//! A file that could not be read is a gap: the module that tried is `limited`, and the report
//! names the file. A missing file is none, and a FUSE file system that is never read keeps no
//! baseline from being saved, nor is what the baseline holds in it reported as gone.

use scanner::autobaseline::{auto_save_to, AutoBaseline};
use scanner::baseline::{self, Baseline};
use scanner::config::Config;
use scanner::modules::Inventory;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn system(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/etc/group", "root:x:0:\nanna:x:1000:\n");
    write(root, "/etc/crontab", "17 * * * * root cd / && run-parts --report /etc/cron.hourly\n");
    fs::create_dir_all(root.join("home/anna/mnt")).expect("mkdir");
    write(root, "/proc/self/mountinfo", "");
}

/// A user's FUSE file system at /home/anna/mnt, as the made-up system's mount table lists it.
fn user_fuse(root: &Path) {
    write(
        root,
        "/proc/self/mountinfo",
        "90 80 0:99 / /home/anna/mnt rw,nosuid,nodev - fuse never rw,user_id=1000,group_id=1000\n",
    );
}

fn scan(root: &Path, modules: &[ModuleId]) -> Report {
    let opts = ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn status<'r>(report: &'r Report, module: &str) -> &'r scanner::report::ModuleStatus {
    report.module_status.iter().find(|s| s.module == module).expect("the module ran")
}

/// A crontab that cannot be read: a loop of links (a file a user may not read is told otherwise,
/// see `FS-LINK-UNREADABLE`, and is no gap of its own).
fn unreadable_crontab(root: &Path) {
    fs::remove_file(root.join("etc/crontab")).expect("rm");
    std::os::unix::fs::symlink("crontab.d", root.join("etc/crontab")).expect("link");
    std::os::unix::fs::symlink("crontab", root.join("etc/crontab.d")).expect("link");
}

#[test]
fn a_file_that_could_not_be_read_is_a_gap_and_the_module_is_limited() {
    let dir = tempfile::tempdir().expect("tempdir");
    system(dir.path());
    unreadable_crontab(dir.path());
    let report = scan(dir.path(), &[ModuleId::Persistence]);
    let persistence = status(&report, "persistence");
    assert_eq!(persistence.outcome, "limited", "{persistence:?}");
    assert!(persistence.gaps.iter().any(|g| g == "1 file that could not be read"), "{:?}", persistence.gaps);
    assert!(!persistence.not_in_baseline.iter().any(|g| g.contains("could not be read")));
    let named: Vec<&String> = report.notes.iter().filter(|n| n.contains("/etc/crontab could not be read")).collect();
    assert_eq!(named.len(), 1, "{:?}", report.notes);
}

#[test]
fn a_missing_file_is_no_gap() {
    let dir = tempfile::tempdir().expect("tempdir");
    system(dir.path());
    fs::remove_file(dir.path().join("etc/crontab")).expect("rm");
    let report = scan(dir.path(), &[ModuleId::Persistence, ModuleId::FsPerms]);
    for s in &report.module_status {
        assert!(!s.gaps.iter().any(|g| g.contains("could not be read")), "{s:?}");
    }
    assert!(!report.notes.iter().any(|n| n.contains("could not be read")), "{:?}", report.notes);
}

#[test]
fn a_fuse_file_system_keeps_no_baseline_back_and_another_read_error_does() {
    let dir = tempfile::tempdir().expect("tempdir");
    system(dir.path());
    user_fuse(dir.path());
    write(dir.path(), "/home/anna/.bashrc", "alias ll='ls -l'\n");
    std::os::unix::fs::symlink("/home/anna/mnt/bashrc", dir.path().join("home/anna/.profile")).expect("link");
    let save = |report: &mut Report, name: &str| {
        // as the nightly scan of the running system as root, with nothing serious found
        report.scan_root = "/".into();
        report.running_as_root = true;
        report.summary.critical = 0;
        report.summary.high = 0;
        auto_save_to(report, &dir.path().join(name))
    };
    let mut report = scan(dir.path(), &ModuleId::CORE);
    let persistence = status(&report, "persistence");
    assert_eq!(persistence.outcome, "limited", "{persistence:?}");
    assert!(persistence.gaps.iter().any(|g| g == "1 FUSE file system left alone"), "{:?}", persistence.gaps);
    assert!(report.inventory.left_alone.contains("/home/anna/mnt"), "{:?}", report.inventory.left_alone);
    for s in &report.module_status {
        assert!(s.gaps.iter().all(|g| s.not_in_baseline.contains(g)), "only FUSE keeps {s:?} limited");
    }
    let made = save(&mut report, "with-fuse.json");
    assert!(matches!(made, AutoBaseline::Saved(_)), "{made:?}");

    unreadable_crontab(dir.path());
    let mut report = scan(dir.path(), &ModuleId::CORE);
    let made = save(&mut report, "with-error.json");
    assert!(
        matches!(&made, AutoBaseline::Skipped(why) if why.contains("persistence (limited") && why.contains("could not be read")),
        "{made:?}"
    );
    assert!(!dir.path().join("with-error.json").exists());
}

#[test]
fn what_the_baseline_holds_in_a_fuse_file_system_that_was_not_read_is_not_gone() {
    let dir = tempfile::tempdir().expect("tempdir");
    system(dir.path());
    let mut base = Baseline::from_report(&scan(dir.path(), &[ModuleId::Persistence]));
    base.persistence_files =
        [("/home/anna/mnt/.bashrc".to_string(), "aa".to_string()), ("/etc/cron.d/gone".to_string(), "bb".to_string())]
            .into();
    let modules = vec!["persistence".to_string()];
    let removed = |inv: &Inventory| {
        let (found, notes) = baseline::compare(&base, inv, &modules);
        let paths: Vec<String> =
            found.iter().filter(|f| f.rule == "BASE-PERSIST-REMOVED").filter_map(|f| f.path.clone()).collect();
        (paths, notes)
    };
    let (paths, _) = removed(&Inventory::default());
    assert_eq!(paths.len(), 2, "{paths:?}");
    let inv = Inventory { left_alone: ["/home/anna/mnt".to_string()].into(), ..Inventory::default() };
    let (paths, notes) = removed(&inv);
    assert_eq!(paths, ["/etc/cron.d/gone"]);
    assert!(notes.iter().any(|n| n.contains("1 thing(s)") && n.contains("/home/anna/mnt")), "{notes:?}");
    // a mount at /home/anna/m is not /home/anna/mnt
    let inv = Inventory { left_alone: ["/home/anna/m".to_string()].into(), ..Inventory::default() };
    assert_eq!(removed(&inv).0.len(), 2);
}

#[test]
fn a_fuse_file_system_mounted_by_root_is_named_once() {
    use scanner::modules::Collector;
    use scanner::reading::Reported;
    use scanner::sys::ReadLog;
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let mut reported = Reported::default();
    let mut col = Collector::default();
    for module in ["persistence", "desktop_session"] {
        let log = ReadLog { root_fuse: ["/srv/fuse".to_string()].into(), ..ReadLog::default() };
        reported.report(module, log, &mut col, &sys, &Config::default());
    }
    let named: Vec<&String> = col.notes.iter().filter(|n| n.contains("/srv/fuse is a FUSE file system")).collect();
    assert_eq!(named.len(), 1, "{:?}", col.notes);
}
