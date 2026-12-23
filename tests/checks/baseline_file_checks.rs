//! Baseline files that were damaged, cut off, made up or swapped: each is refused with a reason and
//! advice, and the previous baseline is kept next to it to fall back on.

use scanner::baseline::{backup_path, Baseline, MOST_BYTES};
use scanner::report::Report;
use std::fs;

fn made(dir: &std::path::Path, host: &str) -> std::path::PathBuf {
    let report =
        Report { hostname: host.into(), generated_at: "2026-12-05 10:00:00 +0100".into(), ..Report::default() };
    let path = dir.join("baseline.json");
    Baseline::from_report(&report).save(&path).expect("save");
    path
}

fn refusal(path: &std::path::Path) -> String {
    Baseline::load(path).expect_err("refused").to_string()
}

#[test]
fn damaged_or_made_up_baselines_are_refused_with_a_reason() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = made(dir.path(), "first");
    let good = fs::read_to_string(&path).expect("read");
    assert!(Baseline::load(&path).is_ok());
    // cut off, as after a full disk
    fs::write(&path, &good[..good.len() / 2]).expect("write");
    let why = refusal(&path);
    assert!(why.contains("ends too early") && why.contains("--baseline-save"), "{why}");
    // garbage in the middle
    fs::write(&path, good.replacen(':', "#", 3)).expect("write");
    assert!(refusal(&path).contains("is damaged at line"));
    // a field of the wrong kind
    fs::write(&path, good.replacen("\"suid\": []", "\"suid\": 5", 1)).expect("write");
    assert!(refusal(&path).contains("holds something a baseline does not"));
    // no version, and a version from the future
    fs::write(&path, good.replacen("\"format_version\": 1", "\"format_version\": 0", 1)).expect("write");
    assert!(refusal(&path).contains("no valid format version"));
    fs::write(&path, good.replacen("\"format_version\": 1", "\"format_version\": 99", 1)).expect("write");
    assert!(refusal(&path).contains("newer version"));
    // not a file, and far larger than any baseline (a sparse file takes no space)
    let folder = dir.path().join("folder.json");
    fs::create_dir(&folder).expect("mkdir");
    assert!(Baseline::load(&folder).is_err());
    let huge = dir.path().join("huge.json");
    fs::File::create(&huge).and_then(|f| f.set_len(MOST_BYTES + 1)).expect("sparse");
    assert!(refusal(&huge).contains("larger than any baseline"));
}

#[test]
fn the_previous_baseline_is_kept_to_fall_back_on() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = made(dir.path(), "first");
    assert!(!backup_path(&path).exists(), "nothing to keep the first time");
    let path = made(dir.path(), "second");
    assert_eq!(Baseline::load(&backup_path(&path)).expect("backup").hostname, "first");
    assert_eq!(Baseline::load(&path).expect("load").hostname, "second");
    // the baseline is damaged: the refusal points at the backup, which still loads
    fs::write(&path, "{\"format_version\": 1, \"crea").expect("write");
    let why = refusal(&path);
    assert!(why.contains(&backup_path(&path).display().to_string()), "{why}");
    let restored = Baseline::load(&backup_path(&path)).expect("backup");
    assert_eq!(restored.hostname, "first");
    // and a save never leaves a half-written file or a temporary one behind
    restored.save(&path).expect("save");
    assert_eq!(Baseline::load(&path).expect("load").hostname, "first");
    let names: Vec<String> = fs::read_dir(dir.path())
        .expect("list")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(names.iter().all(|n| n == "baseline.json" || n == "baseline.json.bak"), "{names:?}");
}

#[test]
fn entries_are_counted_across_every_part() {
    let mut b = Baseline::from_report(&Report::default());
    let before = b.entries();
    b.persistence_files.insert("/etc/x".into(), "h".into());
    b.installed_packages = Some(vec!["a".into(), "b".into()]);
    b.package_sums = Some([("/usr/bin/a".to_string(), "h".to_string())].into());
    assert_eq!(b.entries(), before + 4);
}
