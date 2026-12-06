//! Boundary cases for every module at once: a made-up system (the self-test's, which touches every
//! module) with each of its files damaged in turn must still be scanned by all ten modules, none of
//! them failing; and what a scan reports is each thing once.

use scanner::config::Config;
use scanner::sandbox;
use scanner::{run_scan, ModuleId, Report, ScanOptions, SysRoot};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

fn files_below(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
        let path = entry.path();
        let kind = entry.file_type().expect("type");
        if kind.is_dir() {
            files_below(&path, out);
        } else if kind.is_file() {
            out.push(path);
        }
    }
}

fn scan(root: &Path) -> Report {
    run_scan(&SysRoot::new(root), &Config::default(), &ScanOptions::default(), &|_| {})
}

/// A scan in which no module failed and all of them ran.
fn assert_all_modules_ran(report: &Report, what: &str) {
    assert_eq!(report.modules.len(), ModuleId::ALL.len(), "{what}: {:?}", report.modules);
    let failed: Vec<_> = report.module_status.iter().filter(|s| s.outcome == "failed").collect();
    assert!(failed.is_empty(), "{what}: modules failed: {failed:?}");
    assert!(!report.notes.iter().any(|n| n.contains("internal error")), "{what}: {:?}", report.notes);
}

/// How a file is damaged.
type Damage = (&'static str, fn(&Path, &[u8]));

const DAMAGE: [Damage; 7] = [
    ("emptied", |p, _| fs::write(p, b"").expect("write")),
    ("cut in half", |p, old| fs::write(p, &old[..old.len() / 2]).expect("write")),
    ("binary garbage", |p, _| {
        fs::write(p, (0..4096u32).map(|n| (n * 31 % 251) as u8).collect::<Vec<u8>>()).expect("write")
    }),
    ("bytes that are not text", |p, old| {
        let mut bytes = b"\xff\xfe\xc3\x28 ".to_vec();
        bytes.extend_from_slice(old);
        bytes.extend_from_slice(b"\n\xf0\x28\x8c\xbc\n");
        fs::write(p, bytes).expect("write")
    }),
    ("one huge line", |p, _| fs::write(p, vec![b'A'; 3 << 20]).expect("write")),
    ("null bytes and no line ends", |p, _| fs::write(p, vec![0u8; 100_000]).expect("write")),
    ("replaced by a folder", |p, _| {
        fs::remove_file(p).expect("remove");
        fs::create_dir(p).expect("mkdir");
    }),
];

#[test]
fn every_module_survives_every_file_of_the_system_being_damaged() {
    for (how, damage) in DAMAGE {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path().join("root");
        fs::create_dir_all(&root).expect("root");
        sandbox::build_fixture(&root).expect("fixture");
        let mut files = Vec::new();
        files_below(&root, &mut files);
        assert!(files.len() > 50, "the fixture is a whole system: {}", files.len());
        for file in &files {
            let old = fs::read(file).unwrap_or_default();
            damage(file, &old);
        }
        assert_all_modules_ran(&scan(&root), how);
    }
}

#[test]
fn one_damaged_file_at_a_time_is_never_a_failed_module() {
    // every file on its own, so that what a module reads next to it is intact
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("root");
    sandbox::build_fixture(&root).expect("fixture");
    let mut files = Vec::new();
    files_below(&root, &mut files);
    files.sort();
    // every ninth file with each kind of damage: the whole matrix would be hours, and the
    // rotation still puts every kind on files of every part of the system
    for (n, file) in files.iter().enumerate() {
        let (how, damage) = DAMAGE[n % DAMAGE.len()];
        if n % 9 != 0 {
            continue;
        }
        let old = fs::read(file).expect("read");
        damage(file, &old);
        assert_all_modules_ran(&scan(&root), &format!("{how}: {}", file.display()));
        fs::write(file, &old)
            .or_else(|_| {
                // it was replaced by a folder: put the file back
                fs::remove_dir(file).and_then(|_| fs::write(file, &old))
            })
            .expect("restore");
    }
}

#[test]
fn a_system_with_nothing_in_it_is_scanned_by_every_module() {
    let dir = tempfile::tempdir().expect("tempdir");
    let report = scan(dir.path());
    assert_all_modules_ran(&report, "an empty root");
    // and one with only folders where files are expected
    for folder in ["etc/passwd", "etc/ssh/sshd_config", "proc/net/tcp", "var/lib/dpkg/status", "etc/crontab"] {
        fs::create_dir_all(dir.path().join(folder)).expect("mkdir");
    }
    assert_all_modules_ran(&scan(dir.path()), "folders where files are expected");
}

#[test]
fn a_scan_reports_each_thing_once() {
    let result = sandbox::run_self_test(&|_| {}).expect("self-test");
    let report = result.report;
    let mut seen = BTreeSet::new();
    for finding in &report.findings {
        // the same rule, title and evidence is one finding (the scan merges them)
        let key = (finding.rule.clone(), finding.title.clone(), finding.evidence.clone());
        assert!(seen.insert(key), "reported twice: {} {}", finding.rule, finding.title);
        // and a finding lists each thing it is about once
        let subjects: BTreeSet<&String> = finding.subjects.iter().collect();
        assert_eq!(
            subjects.len(),
            finding.subjects.len(),
            "{} lists a subject twice: {:?}",
            finding.rule,
            finding.subjects
        );
    }
    assert!(report.findings.len() > 30, "a rich system: {}", report.findings.len());
}

#[test]
fn the_same_system_gives_the_same_findings_every_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("root");
    sandbox::build_fixture(&root).expect("fixture");
    let keys =
        |r: &Report| r.findings.iter().map(|f| (f.rule.clone(), f.title.clone(), f.severity)).collect::<Vec<_>>();
    let (first, second) = (scan(&root), scan(&root));
    assert_eq!(keys(&first), keys(&second));
    assert_eq!(first.summary.total, second.summary.total);
}
