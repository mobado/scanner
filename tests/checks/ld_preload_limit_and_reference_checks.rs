//! Fixes from the review of 0.40.39: LD_PRELOAD entries beyond the limit and Steam's overlay, the
//! whitelist reference after `--update-config`, and the baseline guard. Made-up files in a
//! temporary directory; nothing on the real system is read or changed.

use md5::{Digest, Md5};
use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn process(root: &Path, pid: u32, ppid: u32, exe: &str, environ: &str) {
    let name = exe.rsplit('/').next().unwrap_or("p");
    write(
        root,
        &format!("/proc/{pid}/stat"),
        &format!("{pid} ({name}) S {ppid} 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
    );
    write(root, &format!("/proc/{pid}/status"), &format!("Name:\t{name}\nPPid:\t{ppid}\nUid:\t1000 1000 1000 1000\n"));
    write(root, &format!("/proc/{pid}/cmdline"), name);
    write(root, &format!("/proc/{pid}/environ"), environ);
    write(root, &format!("/proc/{pid}/maps"), "7f00-7f01 r-xp 0 08:01 1 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    let link = root.join(format!("proc/{pid}/exe"));
    symlink(exe, link).expect("exe");
}

fn scan(root: &Path) -> scanner::report::Report {
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn md5_of(text: &str) -> String {
    Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn entries_beyond_the_limit_always_give_a_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // 64 libraries that a package owns and the whitelist knows, then one that is not judged
    let mut list = String::new();
    let mut sums = String::new();
    for n in 0..64 {
        let lib = format!("/usr/lib/x86_64-linux-gnu/libjemalloc-{n}.so");
        write(root, &lib, &format!("lib {n}"));
        list.push_str(&format!("{lib}\n"));
        sums.push_str(&format!("{}  {}\n", md5_of(&format!("lib {n}")), lib.trim_start_matches('/')));
    }
    write(root, "/var/lib/dpkg/status", "Package: jemalloc\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/jemalloc.list", &list);
    write(root, "/var/lib/dpkg/info/jemalloc.md5sums", &sums);
    let mut preload: Vec<String> = (0..64).map(|n| format!("/usr/lib/x86_64-linux-gnu/libjemalloc-{n}.so")).collect();
    preload.push("/tmp/evil.so".into());
    process(root, 40, 1, "/usr/bin/sleep", &format!("LD_PRELOAD={}\0", preload.join(":")));
    let report = scan(root);
    let finding = report.findings.iter().find(|f| f.rule == "PROC-LD-PRELOAD").expect("a finding");
    assert!(finding.severity >= Severity::Medium, "{finding:?}");
    assert!(finding.description.contains("1 more entries"), "{}", finding.description);

    // 64 approved entries and nothing more: nothing to report
    let mut few = preload.clone();
    few.pop();
    process(root, 41, 1, "/usr/bin/sleep", &format!("LD_PRELOAD={}\0", few.join(":")));
    let report = scan(root);
    assert_eq!(report.findings.iter().filter(|f| f.rule == "PROC-LD-PRELOAD").count(), 1, "only the first process");
}

const OVERLAY: &str = "/home/anna/.local/share/Steam/ubuntu12_32/gameoverlayrenderer.so";

#[test]
fn steams_overlay_outside_steam_is_a_library_in_a_home_folder() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 50, 1, "/usr/bin/sleep", &format!("LD_PRELOAD={OVERLAY}\0"));
    let report = scan(root);
    let finding = report.findings.iter().find(|f| f.rule == "PROC-LD-PRELOAD").expect("a finding");
    assert_eq!(finding.severity, Severity::Critical, "{finding:?}");
}

#[test]
fn steams_overlay_in_a_game_started_by_steam_is_low() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    process(root, 60, 1, "/home/anna/.local/share/Steam/ubuntu12_32/steam", "");
    process(root, 61, 60, "/home/anna/Games/game", &format!("LD_PRELOAD={OVERLAY}\0"));
    let report = scan(root);
    let finding = report
        .findings
        .iter()
        .find(|f| f.rule == "PROC-LD-PRELOAD" && f.evidence.contains("gameoverlayrenderer"))
        .expect("listed, not left out");
    assert_eq!(finding.severity, Severity::Low, "{finding:?}");
}

use scanner::config_update::{update_file, Update};
use scanner::watch::{check, follow_update, record, Watched};

fn watched(dir: &Path) -> Watched {
    Watched {
        whitelist: dir.join("whitelist.toml"),
        whitelist_copy: dir.join("state/whitelist-last-night.toml"),
        baseline: dir.join("state/baseline.json"),
        baseline_record: dir.join("state/baseline-last-night.sha256"),
        guard: |_| None,
    }
}

/// The night before: the whitelist is a short one, and the nightly run has stored it.
fn after_a_night(dir: &Path) -> Watched {
    let w = watched(dir);
    fs::create_dir_all(dir.join("state")).expect("mkdir");
    fs::write(&w.whitelist, "allowed_listen_ports = [\"tcp/22\"]\n").expect("write");
    fs::write(&w.baseline, "{}").expect("write");
    let (_, snapshot) = check(&w);
    record(&w, &snapshot, None).expect("record");
    w
}

#[test]
fn an_upgrade_adding_defaults_is_not_a_whitelist_change_but_a_hand_change_is() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = after_a_night(dir.path());
    let old = fs::read_to_string(&w.whitelist).expect("read");
    // the package's --update-config adds the new default entries
    assert!(matches!(update_file(&w.whitelist).expect("update"), Update::Added { .. }));
    let new = fs::read_to_string(&w.whitelist).expect("read");
    assert_ne!(old, new);
    assert!(follow_update(&w, &old, &new).expect("follow"));
    let (found, _) = check(&w);
    assert!(!found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"), "{found:?}");
    // a change by hand afterwards is still reported
    fs::write(&w.whitelist, format!("{new}\nignore_rules = [\"NET-REVSHELL\"]\n")).expect("write");
    let (found, _) = check(&w);
    assert!(found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));
}

#[test]
fn a_hand_change_before_the_upgrade_is_not_made_to_look_expected() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = after_a_night(dir.path());
    // somebody edits the whitelist, then the upgrade adds its defaults
    fs::write(&w.whitelist, "allowed_listen_ports = [\"tcp/22\", \"tcp/4444\"]\n").expect("write");
    let old = fs::read_to_string(&w.whitelist).expect("read");
    update_file(&w.whitelist).expect("update");
    let new = fs::read_to_string(&w.whitelist).expect("read");
    assert!(!follow_update(&w, &old, &new).expect("follow"), "the copy was not the old file");
    let (found, _) = check(&w);
    assert!(found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"), "{found:?}");
}

#[test]
fn a_baseline_that_changed_after_the_watch_read_it_is_not_written_over() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let opts = ScanOptions { modules: vec![ModuleId::ProcAudit], ..ScanOptions::default() };
    let cfg = Config::default();
    let run = |read: &str| {
        scanner::scan::run_scan_guarded(&sys, &cfg, &opts, scanner::scan::Upkeep::Keep, None, Some(read), &|_| {})
    };
    let on_disk = scanner::watch::digest(&scanner::autobaseline::default_path());
    let held = run("0000-not-what-the-watch-read");
    assert!(
        held.notes.iter().any(|n| n.contains("not saved or updated") && n.contains("CFG-BASELINE-CHANGED")),
        "{:?}",
        held.notes
    );
    let same = run(&on_disk);
    assert!(!same.notes.iter().any(|n| n.contains("changed after the nightly watch read it")), "{:?}", same.notes);
}
