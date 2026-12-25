//! Fixes from the second review of 0.40.37: glob matching in linear time, systemd line
//! continuations, a deep tree, the whitelist lock, the baseline guard and small things. Made-up
//! files in a temporary directory; nothing on the real system is read or changed.

use scanner::modules::persistence::ssh::{glob_name_matches, too_many_stars};

#[test]
fn a_pattern_with_many_stars_is_decided_at_once() {
    // in processor time, a hundred times each: ten times the name takes about ten times as long
    // (a search that tries every way to place the stars would not end at all)
    let cost = |length: usize| {
        let name = "a".repeat(length);
        crate::cpu::cpu_of(|| {
            for _ in 0..100 {
                assert!(!glob_name_matches("*a*a*a*a*a*a*a*a*a*ab", &name));
                assert!(glob_name_matches("*a*a*a*a*a*a*a*a*a*a", &name));
            }
        })
        .0
    };
    let (short, long) = (cost(255), cost(2550));
    assert!(long < short * 30 + std::time::Duration::from_millis(20), "{short:?} for 255, {long:?} for 2550");
    assert!(long < std::time::Duration::from_secs(5), "{long:?}");
}

#[test]
fn the_glob_keeps_its_old_meaning() {
    assert!(glob_name_matches("a?c", "abc"));
    assert!(!glob_name_matches("a?c", "ac"));
    assert!(glob_name_matches("[a-c]x*", "bxyz"));
    assert!(glob_name_matches("[!a-c]x", "dx"));
    assert!(glob_name_matches("a\\*b", "a*b"));
    assert!(!glob_name_matches("a\\*b", "aXb"));
    assert!(glob_name_matches("a[b", "a[b"), "a `[` without a `]` is an ordinary character");
    assert!(glob_name_matches("*.conf", "x.conf"));
    assert!(!glob_name_matches("*.conf", ".conf"), "a leading dot needs a literal dot");
    assert!(glob_name_matches("**a", "a"));
}

#[test]
fn more_than_32_stars_is_not_matched_and_is_counted() {
    let many = "*a".repeat(33);
    assert!(too_many_stars(&many));
    assert!(!too_many_stars(&"*a".repeat(32)));
    assert!(!too_many_stars(&"\\*a".repeat(40)), "an escaped star is no wildcard");
    assert!(!glob_name_matches(&many, &"a".repeat(40)));
}

use scanner::modules::persistence::parse_unit;

fn exec_starts(text: &str) -> Vec<String> {
    parse_unit(text).into_iter().filter(|(_, k, _)| k == "ExecStart").map(|(_, _, v)| v).collect()
}

#[test]
fn a_line_ending_in_a_backslash_and_a_space_is_no_continuation() {
    // systemd keeps the white space, so the backslash is escaped by nothing and the line is whole
    let found = exec_starts("[Service]\nDescription=x\\ \nExecStart=/evil\n");
    assert_eq!(found, ["/evil"]);
}

#[test]
fn an_even_number_of_backslashes_is_no_continuation() {
    let found = exec_starts("[Service]\nDescription=x\\\\\nExecStart=/evil\n");
    assert_eq!(found, ["/evil"]);
    // three: the last one continues the line
    let joined = exec_starts("[Service]\nExecStart=/a\\\\\\\n/b\n");
    assert_eq!(joined, ["/a\\\\ /b"]);
}

#[test]
fn a_comment_in_the_middle_of_a_continuation_is_skipped() {
    // systemd joins "ExecStart=" and "/evil"; the comment line is not part of the value
    let found = exec_starts("[Service]\nExecStart=\\\n# a comment\n; another\n/evil\n");
    assert_eq!(found, ["/evil"]);
}

#[test]
fn ordinary_lines_and_sections_still_parse() {
    let all = parse_unit("# top\n[Unit]\nDescription = a \\\n  b\n\n[Service]\n  ExecStart=/bin/true\n");
    assert_eq!(all[0], ("Unit".into(), "Description".into(), "a  b".into()));
    assert_eq!(all[1], ("Service".into(), "ExecStart".into(), "/bin/true".into()));
}

use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;

/// A chain of `levels` folders named "d" below `top`, made with `mkdirat` one level at a time (the
/// path is far longer than PATH_MAX).
fn deep_tree(top: &std::path::Path, levels: usize) {
    use rustix::fs::{mkdirat, openat, Mode, OFlags};
    fs::create_dir_all(top).expect("mkdir");
    let mut at = fs::File::open(top).expect("open");
    for _ in 0..levels {
        mkdirat(&at, "d", Mode::from_raw_mode(0o755)).expect("mkdirat");
        let next = openat(&at, "d", OFlags::DIRECTORY | OFlags::PATH | OFlags::CLOEXEC, Mode::empty()).expect("openat");
        at = fs::File::from(next);
    }
}

fn peak_kb() -> u64 {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines().find_map(|l| {
                l.strip_prefix("VmHWM:").map(|v| v.trim().trim_end_matches("kB").trim().parse().unwrap_or(0))
            })
        })
        .unwrap_or(0)
}

#[test]
fn a_tree_of_5000_levels_is_cut_noted_and_cheap() {
    // the peak memory is the process's: measured alone in a process, not beside other tests
    if !crate::cpu::in_a_process_of_its_own(
        "glob_continuation_and_lock_checks::a_tree_of_5000_levels_is_cut_noted_and_cheap",
    ) {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    deep_tree(&root.join("srv/deep"), 5000);
    let before = peak_kb();
    let sys = SysRoot::new(root);
    let seen = sys.walk(&sys.path("/srv")).filter_map(Result::ok).count();
    assert!(seen <= scanner::walk::MAX_DEPTH + 2, "{seen} entries");
    assert!(sys.take_read_log().deep_dirs.iter().any(|d| d.starts_with("/srv/deep")));
    let grown = peak_kb().saturating_sub(before);
    assert!(grown < 64 * 1024, "peak memory grew by {grown} kB");

    let opts = ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let finding = report.findings.iter().find(|f| f.rule == "SCAN-DIR-TOO-DEEP").expect("a finding for the deep tree");
    assert_eq!(finding.severity, Severity::Medium);
}

use scanner::whitelist_file::{lock_whitelist_in, lock_whitelist_waiting};
use std::os::unix::fs::{MetadataExt, PermissionsExt};

#[test]
fn the_whitelist_lock_is_a_file_nobody_else_can_open() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock_dir = dir.path().join("run/scanner");
    let held = lock_whitelist_in(&lock_dir).expect("lock");
    let folder = fs::metadata(&lock_dir).expect("folder");
    let file = fs::metadata(lock_dir.join("whitelist.lock")).expect("file");
    assert_eq!(folder.mode() & 0o777, 0o700, "only the owner may enter the folder");
    assert_eq!(file.mode() & 0o777, 0o600, "only the owner may open the file");
    assert_eq!(file.uid(), folder.uid());
    // a second change waits, then says so (the wall clock: this is a wait, which takes no processor
    // time, and a busy computer only makes it longer)
    let started = std::time::Instant::now();
    let again = lock_whitelist_waiting(&lock_dir, std::time::Duration::from_millis(300));
    assert!(again.is_err_and(|why| why.contains("did not finish")));
    assert!(started.elapsed().as_millis() >= 300);
    drop(held);
    assert!(lock_whitelist_in(&lock_dir).is_ok(), "free again after the first one ended");
}

#[test]
fn a_lock_folder_others_can_enter_is_refused() {
    let dir = tempfile::tempdir().expect("tempdir");
    let lock_dir = dir.path().join("open");
    fs::create_dir(&lock_dir).expect("mkdir");
    fs::set_permissions(&lock_dir, fs::Permissions::from_mode(0o755)).expect("chmod");
    let why = lock_whitelist_in(&lock_dir).expect_err("refused");
    assert!(why.contains("alone"), "{why}");
}

use scanner::watch::{check, hold_baseline, Watched};

fn watched(dir: &std::path::Path) -> Watched {
    Watched {
        whitelist: dir.join("whitelist.toml"),
        whitelist_copy: dir.join("state/whitelist-last-night.toml"),
        baseline: dir.join("state/baseline.json"),
        baseline_record: dir.join("state/baseline-last-night.sha256"),
        guard: |_| None,
    }
}

#[test]
fn no_new_baseline_when_the_baseline_vanished_or_the_whitelist_changed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let w = watched(dir.path());
    fs::create_dir_all(dir.path().join("state")).expect("mkdir");
    fs::write(&w.whitelist, "allowed_suid = []\n").expect("write");
    fs::write(&w.whitelist_copy, "allowed_suid = []\n").expect("write");
    fs::write(&w.baseline, "{}").expect("write");
    // last night's record of the baseline, then the baseline is deleted
    let (_, snapshot) = check(&w);
    scanner::watch::record(&w, &snapshot, None).expect("record");
    let (quiet, _) = check(&w);
    assert!(hold_baseline(&quiet).is_none(), "nothing changed: the nightly run goes on as before");

    fs::remove_file(&w.baseline).expect("remove");
    let (found, _) = check(&w);
    assert!(found.iter().any(|f| f.rule == "CFG-BASELINE-CHANGED"), "{found:?}");
    assert!(hold_baseline(&found).is_some_and(|why| why.contains("not saved")));

    // a changed whitelist holds it as well
    fs::write(&w.baseline, "{}").expect("write");
    let (_, snapshot) = check(&w);
    scanner::watch::record(&w, &snapshot, None).expect("record");
    fs::write(&w.whitelist, "allowed_suid = [\"/tmp/evil\"]\n").expect("write");
    let (found, _) = check(&w);
    assert!(found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));
    assert!(hold_baseline(&found).is_some());
}

#[test]
fn a_whitelist_change_keeps_comments_and_keys_it_does_not_know() {
    let mut cfg = Config::default();
    let existing = "# my own note about this machine\nsome_future_key = 5\n\nignore_rules = [\"PERS-X\"] # kept for the backup job\n";
    cfg.ignore_rules = vec!["PERS-X".into(), "NET-Y".into()];
    let text = scanner::config_update::edited_whitelist(Some(existing), &cfg, "# header\n").expect("edited");
    assert!(text.contains("# my own note about this machine"), "{text}");
    assert!(text.contains("some_future_key = 5"), "{text}");
    assert!(text.contains("NET-Y"), "{text}");
    let back: toml::Table = toml::from_str(&text).expect("still TOML");
    assert_eq!(back["ignore_rules"].as_array().map(|a| a.len()), Some(2));
    // an unchanged setting keeps its own line, comment and all
    cfg.ignore_rules = vec!["PERS-X".into()];
    let same = scanner::config_update::edited_whitelist(Some(existing), &cfg, "# header\n").expect("edited");
    assert!(same.contains("ignore_rules = [\"PERS-X\"] # kept for the backup job"), "{same}");
}

#[test]
fn debsums_counts_as_run_only_with_exit_0_or_2() {
    use scanner::external_tools::{debsums_completed, CmdOutput};
    let out = |status: Option<i32>, timed_out: bool, cut: bool| CmdOutput {
        status,
        stdout: String::new(),
        stderr: String::new(),
        timed_out,
        cut,
        unfinished: false,
    };
    assert!(debsums_completed(&out(Some(0), false, false)));
    assert!(debsums_completed(&out(Some(2), false, false)));
    assert!(!debsums_completed(&out(Some(1), false, false)), "any other exit code");
    assert!(!debsums_completed(&out(Some(127), false, false)));
    assert!(!debsums_completed(&out(Some(0), true, false)), "stopped by the time limit");
    assert!(!debsums_completed(&out(Some(0), false, true)), "output was cut");
    assert!(!debsums_completed(&out(None, false, false)), "killed");
}

#[test]
fn a_wildcard_suid_exception_needs_a_package_owner_wherever_dpkg_has_records() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let put = |path: &str, content: &str, bits: u32| {
        let p = root.join(path.trim_start_matches('/'));
        fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
        fs::write(&p, content).expect("write");
        fs::set_permissions(&p, fs::Permissions::from_mode(bits)).expect("chmod");
    };
    // dpkg has records (some other package), and nobody owns the file
    put("/var/lib/dpkg/status", "Package: coreutils\nStatus: install ok installed\n", 0o644);
    put("/var/lib/dpkg/info/coreutils.list", "/usr/bin/ls\n", 0o644);
    put("/usr/lib/app/chrome-sandbox", "\u{7f}ELF a helper", 0o4755);
    let report = run_scan(
        &SysRoot::new(root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() },
        &|_| {},
    );
    let finding =
        report.findings.iter().find(|f| f.rule == "FS-SUID-UNKNOWN" && f.title.contains("/usr/lib/app/chrome-sandbox"));
    assert!(finding.expect("looked at").severity >= Severity::Medium, "{:?}", report.findings);
    // owned by a package: expected, as before
    put("/var/lib/dpkg/info/app.list", "/usr/lib/app/chrome-sandbox\n", 0o644);
    put(
        "/var/lib/dpkg/status",
        "Package: coreutils\nStatus: install ok installed\n\nPackage: app\nStatus: install ok installed\n",
        0o644,
    );
    use md5::{Digest, Md5};
    let sum: String = Md5::digest("\u{7f}ELF a helper".as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    put("/var/lib/dpkg/info/app.md5sums", &format!("{sum}  usr/lib/app/chrome-sandbox\n"), 0o644);
    let report = run_scan(
        &SysRoot::new(root),
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::FsPerms], ..ScanOptions::default() },
        &|_| {},
    );
    assert!(
        !report.findings.iter().any(|f| f.rule == "FS-SUID-UNKNOWN" && f.title.contains("chrome-sandbox")),
        "{:?}",
        report.findings
    );
}
