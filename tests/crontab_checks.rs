//! A user's own crontab on a clean computer, made up in a temporary folder: their own scripts are
//! worth a look and no more. What a job runs is judged separately.

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::finding::Finding;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

const CRONTAB: &str = "/var/spool/cron/crontabs/anna";
const OWN_JOBS: &str = "MAILTO=anna\n\
0 3 * * * /home/anna/bin/backup.sh\n\
*/15 * * * * python3 /home/anna/scripts/sync.py\n\
30 1 * * 0 ./scripts/cleanup.sh >/dev/null 2>&1\n\
@daily bash ~/scripts/report.sh\n\
15 * * * * cd /home/anna/scripts && ./sync.py\n";

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>, mode: u32) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn machine(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n", 0o644);
    write(root, "/var/lib/dpkg/info/base.list", "/usr/bin/bash\n/usr/bin/python3\n/usr/bin/true\n", 0o644);
    for script in ["/home/anna/bin/backup.sh", "/home/anna/scripts/cleanup.sh", "/home/anna/scripts/report.sh"] {
        write(root, script, "#!/bin/sh\ntrue\n", 0o755);
    }
    write(root, "/home/anna/scripts/sync.py", "#!/usr/bin/python3\nprint('sync')\n", 0o755);
    write(root, CRONTAB, OWN_JOBS, 0o600);
}

fn scan(root: &Path, baseline: Option<PathBuf>) -> Report {
    let opts = ScanOptions {
        modules: vec![ModuleId::FsPerms, ModuleId::Persistence],
        baseline_compare: baseline,
        ..ScanOptions::default()
    };
    let mut report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    // the made-up system files belong to whoever runs the test, not to root
    report.findings.retain(|f| f.rule != "FS-SENSITIVE-PERMS");
    report.finalize();
    report
}

fn about_the_crontab(report: &Report) -> Vec<&Finding> {
    report.findings.iter().filter(|f| f.evidence.contains("crontabs/") || f.title.contains("crontab")).collect()
}

fn rules(found: &[&Finding]) -> Vec<(String, Severity)> {
    found.iter().map(|f| (f.rule.clone(), f.severity)).collect()
}

#[test]
fn ones_own_scripts_in_a_crontab_are_low() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    let report = scan(&root, None);
    assert_eq!(
        rules(&about_the_crontab(&report)),
        [("PERS-CRON-USER".to_string(), Severity::Low)],
        "{:#?}",
        report.findings
    );
    assert!(
        report.summary.critical == 0 && report.summary.high == 0 && report.summary.medium == 0,
        "{:#?}",
        report.findings
    );
    // and it stays that way against a baseline of the same machine
    let baseline = dir.path().join("baseline.json");
    Baseline::from_report(&report).save(&baseline).expect("save");
    let again = scan(&root, Some(baseline));
    assert_eq!(
        rules(&about_the_crontab(&again)),
        [("PERS-CRON-USER".to_string(), Severity::Low)],
        "{:#?}",
        again.findings
    );
}

#[test]
fn a_job_at_every_boot_is_listed_by_itself_and_ones_own_new_script_does_not_raise_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    machine(&root);
    write(&root, CRONTAB, format!("{OWN_JOBS}@reboot /home/anna/scripts/start.sh\n"), 0o600);
    write(&root, "/home/anna/scripts/start.sh", "#!/bin/sh\ntrue\n", 0o755);
    let baseline = dir.path().join("baseline.json");
    Baseline::from_report(&scan(&root, None)).save(&baseline).expect("save");
    // the script is changed after the baseline, as users change their own scripts
    std::thread::sleep(Duration::from_millis(1100));
    write(&root, "/home/anna/scripts/start.sh", "#!/bin/sh\necho changed\n", 0o755);
    let report = scan(&root, Some(baseline));
    let mut found = rules(&about_the_crontab(&report));
    found.sort();
    assert_eq!(
        found,
        [("PERS-CRON-REBOOT".to_string(), Severity::Medium), ("PERS-CRON-USER".to_string(), Severity::Low)],
        "{:#?}",
        report.findings
    );
}

#[test]
fn roots_own_jobs_are_medium_and_a_program_of_no_package_raises_either() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    machine(root);
    write(root, "/var/spool/cron/crontabs/root", "0 4 * * * /usr/local/sbin/nightly.sh\n", 0o600);
    write(root, "/usr/local/sbin/nightly.sh", "#!/bin/sh\ntrue\n", 0o755);
    let report = scan(root, None);
    let of_root: Vec<Severity> =
        report.findings.iter().filter(|f| f.title == "User crontab for root").map(|f| f.severity).collect();
    assert_eq!(of_root, [Severity::Medium]);
    // a compiled program that no package installed
    write(root, "/home/anna/bin/agent", b"\x7fELF\x02\x01\x01\x00agent", 0o755);
    write(root, CRONTAB, format!("{OWN_JOBS}0 5 * * * /home/anna/bin/agent\n"), 0o600);
    let report = scan(root, None);
    let own = report.findings.iter().find(|f| f.title == "User crontab for anna").expect("crontab");
    assert!(own.severity == Severity::High && own.evidence.contains("/home/anna/bin/agent (ELF program"), "{own:?}");
}
