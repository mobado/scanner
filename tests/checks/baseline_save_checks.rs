//! `--baseline-save` takes the same decision as the automatic baseline: a module that failed (a
//! crash, its memory or output limit) keeps the baseline from being saved, as one stopped at its
//! time limit does; one that is only `limited` does not. 0.40.69 saved a baseline without the part
//! of a module whose process had crashed.

use scanner::report::{ModuleStatus, Report};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn status(module: &str, outcome: &str) -> ModuleStatus {
    ModuleStatus { module: module.into(), outcome: outcome.into(), ..Default::default() }
}

#[test]
fn a_failed_stopped_or_unchecked_module_keeps_any_baseline_from_being_made() {
    let report = Report {
        module_status: vec![
            status("kernel", "complete"),
            status("persistence", "limited"),
            status("integrity", "complete"),
        ],
        ..Default::default()
    };
    assert!(report.kept_from_a_baseline().is_empty(), "limited is saved, as before");
    assert!(scanner::scan::no_baseline_after_failed_steps(&report).is_none());
    for outcome in ["failed", "stopped", "not checked"] {
        let mut cut = report.clone();
        cut.module_status.push(status("fs_perms", outcome));
        assert_eq!(cut.kept_from_a_baseline(), ["fs_perms"], "{outcome}");
        assert!(
            scanner::scan::no_baseline_after_failed_steps(&cut).is_some_and(|w| w.contains("fs_perms")),
            "{outcome}"
        );
    }
    let mut step = report.clone();
    step.failed_steps.push("correlate".into());
    assert_eq!(step.kept_from_a_baseline(), ["correlate"]);
}

#[allow(clippy::disallowed_methods)] // the scanner's own program, as a person runs it
fn save(root: &Path, path: &Path, stall: Option<&str>) -> std::process::Output {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_scanner"));
    command
        .args(["--cli", "--no-sudo", "--json", "--no-auto-baseline", "--modules", "kernel,persistence"])
        .arg("--root")
        .arg(root)
        .arg("--output")
        .arg(root.with_extension("json"))
        .arg("--baseline-save")
        .arg(path);
    if let Some(stall) = stall {
        command.env("SCANNER_TEST_STALL", stall);
    }
    command.output().expect("scan")
}

#[test]
fn a_baseline_saved_by_hand_is_not_saved_when_a_module_crashed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    write(&root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    write(&root, "/etc/cron.d/backup", "0 3 * * * root /usr/bin/true\n");
    let path = dir.path().join("baseline.json");
    // a whole scan is saved
    let done = save(&root, &path, None);
    assert!(done.status.success() || done.status.code() == Some(1), "{}", String::from_utf8_lossy(&done.stderr));
    let before = fs::read(&path).expect("a baseline of the whole scan");
    // a module whose process crashed: nothing is saved, the old baseline stays as it was, and the
    // error names the module
    let done = save(&root, &path, Some("kernel:abort"));
    let said = String::from_utf8_lossy(&done.stderr);
    assert!(!done.status.success(), "{said}");
    assert!(said.contains("was not saved") && said.contains("kernel"), "{said}");
    assert_eq!(fs::read(&path).expect("the old baseline"), before);
    assert!(!dir.path().join("baseline.json.bak").exists());
}
