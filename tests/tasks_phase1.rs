//! Tasks of the review after 0.40.43 (phase 1): each has a test that failed before the change.
//! Made-up files in a temporary directory; nothing on the real system is read or changed.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::baseline::Baseline;
use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::{Path, PathBuf};

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn sparse(root: &Path, abs: &str, size: u64) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    let file = fs::OpenOptions::new().write(true).create(true).truncate(false).open(&p).expect("open");
    file.set_len(size).expect("set_len");
}

fn scan(root: &Path, modules: &[ModuleId], baseline: Option<&Path>) -> scanner::report::Report {
    let opts = ScanOptions {
        modules: modules.to_vec(),
        baseline_compare: baseline.map(Path::to_path_buf),
        ..ScanOptions::default()
    };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn save_baseline(root: &Path, dir: &Path, modules: &[ModuleId], version: Option<&str>) -> PathBuf {
    let mut first = scan(root, modules, None);
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let mut base = Baseline::from_report(&first);
    if let Some(version) = version {
        base.scanner_version = version.into();
    }
    let path = dir.join("baseline.json");
    base.save(&path).expect("save");
    path
}

// ------------------------------------------------------------------ TASK-01

fn new_persistence_level(path: &str, size: Option<u64>) -> Option<Severity> {
    new_persistence_file(path, size, "x\n")
}

fn new_persistence_file(path: &str, size: Option<u64>, content: &str) -> Option<Severity> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    let modules = [ModuleId::Persistence, ModuleId::DesktopSession];
    let base = save_baseline(root, dir.path(), &modules, None);
    match size {
        Some(size) => sparse(root, path, size),
        None => write(root, path, content),
    }
    let report = scan(root, &modules, Some(&base));
    report.findings.iter().find(|f| f.rule == "BASE-PERSIST-NEW" && f.path.as_deref() == Some(path)).map(|f| f.severity)
}

#[test]
fn a_file_named_like_the_evidence_is_not_judged_by_a_shorter_name() {
    // a drop-in that systemd reads, named so that the text before " sha256 " is a tasks.json
    let evil = "/home/anna/.config/systemd/user/x.service.d/tasks.json sha256 x.conf";
    assert_eq!(new_persistence_level(evil, None), Some(Severity::High));
}

#[test]
fn the_real_files_a_user_edits_in_daily_use_stay_medium() {
    let tasks = "{\"version\":\"2.0.0\",\"tasks\":[{\"label\":\"x\",\"type\":\"shell\",\"command\":\"echo hi\",\"runOptions\":{\"runOn\":\"folderOpen\"}}]}";
    let mut judged = 0;
    for (path, content) in [
        ("/home/anna/.config/Code/User/tasks.json", tasks),
        ("/home/anna/.config/mimeapps.list", "[Default Applications]\ntext/plain=kate.desktop\n"),
        ("/home/anna/.local/lib/python3.13/site-packages/x.pth", "/home/anna/lib\n"),
    ] {
        let level = new_persistence_file(path, None, content);
        eprintln!("{path}: {level:?}");
        // (a file that this scan does not record is no case for this: the level is what is judged)
        if let Some(level) = level {
            assert_eq!(level, Severity::Medium, "{path}");
            judged += 1;
        }
    }
    assert!(judged >= 2, "the files are recorded and judged: {judged}");
}

#[test]
fn a_large_new_file_of_a_kind_an_older_baseline_did_not_track_is_low() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    let base_path = save_baseline(root, dir.path(), &[ModuleId::Persistence], Some("0.1.0"));
    let base = Baseline::load(&base_path).expect("load");
    // /etc/ld.so.conf was not tracked in 0.1.0; here it is larger than the hash limit, so that its
    // text starts with the size and not with a hash
    sparse(root, "/etc/ld.so.conf", 70 * 1024 * 1024);
    let later = scan(root, &[ModuleId::Persistence], None);
    let modules = vec!["persistence".to_string()];
    let (found, _) = scanner::baseline::compare_with(&base, &later.inventory, &modules, &|_, _| false);
    let new = found
        .iter()
        .find(|f| f.rule == "BASE-PERSIST-NEW" && f.path.as_deref() == Some("/etc/ld.so.conf"))
        .expect("a finding");
    assert_eq!(new.severity, Severity::Low, "{new:?}");
    // what the baseline held back is Low as well, however large the file
    let mut held = Baseline::load(&base_path).expect("load");
    held.scanner_version = env!("CARGO_PKG_VERSION").into();
    held.held_back.insert("/etc/ld.so.conf".to_string());
    let (found, _) = scanner::baseline::compare_with(&held, &later.inventory, &modules, &|_, _| false);
    let new = found
        .iter()
        .find(|f| f.rule == "BASE-PERSIST-NEW" && f.path.as_deref() == Some("/etc/ld.so.conf"))
        .expect("a finding");
    assert_eq!(new.severity, Severity::Low, "{new:?}");
}

// ------------------------------------------------------------------ TASK-02

#[test]
fn polkit_rules_are_read_with_comments_and_strings_as_javascript_reads_them() {
    use scanner::modules::persistence::rules::judge_polkit_rule;
    let level = |text: &str| judge_polkit_rule(text).map(|r| r.0);
    let always = "polkit.addRule(function(a, s) { return polkit.Result.YES; });";
    // a "/*" in a comment, or in a string, does not start a comment that eats the rest
    assert_eq!(level(&format!("// see /etc/polkit-1/*\n{always}")), Some(Severity::Critical));
    assert_eq!(
        level("var x = '/*'; polkit.addRule(function(a, s) { return polkit.Result.YES; });"),
        Some(Severity::Critical)
    );
    assert_eq!(
        level("var x = \"//\"; polkit.addRule(function(a, s) { return polkit.Result.YES; });"),
        Some(Severity::Critical)
    );
    // other spellings of yes
    assert_eq!(level("polkit.addRule(function(a, s) { return 'yes'; });"), Some(Severity::Critical));
    assert_eq!(level("polkit.addRule(function(a, s) { return \"yes\"; });"), Some(Severity::Critical));
    assert_eq!(level("polkit.addRule(function(a, s) { return polkit.Result['YES']; });"), Some(Severity::Critical));
    assert_eq!(level("polkit.addRule(function(a, s) { return polkit.Result[\"YES\"]; });"), Some(Severity::Critical));
    // words in a comment at the end of a line limit nothing
    assert_eq!(
        level("polkit.addRule(function(a, s) { return polkit.Result.YES; // action.id subject.user\n});"),
        Some(Severity::Critical)
    );
    assert_eq!(
        level("polkit.addRule(function(a, s) { return polkit.Result.YES; /* action.id */ });"),
        Some(Severity::Critical)
    );
    // a comment that is never closed is something to look at, whatever follows
    assert!(level("/* never closed\npolkit.Result.YES").is_some_and(|s| s >= Severity::Medium));
    // what was there before: commented-out code is no code, and limited rules are as they were
    assert_eq!(level("// return polkit.Result.YES\n/* polkit.spawn( */\n"), None);
    assert_eq!(level("if (subject.user == \"x\") return polkit.Result.YES;"), Some(Severity::High));
    assert_eq!(
        level("if (action.id == \"a.b\" && subject.isInGroup(\"g\")) return polkit.Result.YES;"),
        Some(Severity::Medium)
    );
}
