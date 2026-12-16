//! Fixes from the review of 0.40.42: changes through the window and the nightly watch, desktop
//! files read as the specification says, capabilities that belong to a program, a link where a
//! file of a package was, limits in folders a user controls, and small things. Made-up files in a
//! temporary directory; nothing on the real system is read or changed.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::config::Config;
use scanner::helper::{handle, watched_for, Mode, Places, Request};
use scanner::watch::{check, consume_helper_notes, record, stays_shut};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn program(root: &Path, abs: &str, content: &str) {
    write(root, abs, content);
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(0o755)).expect("chmod");
}

fn scan(root: &Path, modules: &[ModuleId]) -> scanner::report::Report {
    let opts = ScanOptions { modules: modules.to_vec(), ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

// ------------------------------------------------------------------ 1: the window and the watch

fn places(dir: &Path) -> Places {
    Places {
        root: SysRoot::new(dir.join("root")),
        whitelist: dir.join("etc/scanner/whitelist.toml"),
        baselines: dir.join("var/lib/scanner"),
        reports: dir.join("var/log/scanner"),
        last_scan: dir.join("var/lib/scanner/last-scan.json"),
        lock_dir: dir.join("run/scanner"),
        journal: false,
    }
}

/// One night of the nightly run, as `main.rs` makes it: what the watch finds, and what it leaves.
fn a_night(w: &scanner::watch::Watched) -> Vec<scanner::finding::Finding> {
    let (found, snapshot) = check(w);
    consume_helper_notes(w, &snapshot.helper_notes).expect("notes consumed");
    if !stays_shut(&found) {
        record(w, &snapshot, None).expect("record");
    }
    found
}

#[test]
fn a_change_through_the_window_is_told_once_and_is_no_alarm() {
    let dir = tempfile::Builder::new().tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let places = places(dir.path());
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    fs::write(&places.whitelist, Config::default().to_toml().expect("toml")).expect("write");
    fs::create_dir_all(&places.baselines).expect("mkdir");
    let w = watched_for(&places);
    assert!(a_night(&w).is_empty(), "the first night only leaves its references");

    // "Hide" in the window: through the helper
    let hide = Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None };
    assert!(handle(&hide, Mode::Change, Some(1001), &places).ok);

    let first = a_night(&w);
    assert!(!first.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"), "{first:?}");
    let told = first.iter().find(|f| f.rule == "CFG-WHITELIST-WINDOW").expect("told once");
    assert_eq!(told.severity, Severity::Info);
    assert!(told.evidence.contains("hide-rule"), "{}", told.evidence);
    // the second night: nothing, and no spärr
    let second = a_night(&w);
    assert!(second.is_empty(), "{second:?}");
    assert!(!stays_shut(&second));
}

#[test]
fn a_change_by_hand_is_reported_every_night_until_it_is_acknowledged_through_the_helper() {
    let dir = tempfile::Builder::new().tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir");
    let places = places(dir.path());
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    fs::write(&places.whitelist, Config::default().to_toml().expect("toml")).expect("write");
    fs::create_dir_all(&places.baselines).expect("mkdir");
    let w = watched_for(&places);
    assert!(a_night(&w).is_empty());

    let text = fs::read_to_string(&places.whitelist).expect("read");
    assert!(text.contains("ignore_rules = []"));
    fs::write(&places.whitelist, text.replace("ignore_rules = []", "ignore_rules = [\"NET-REVSHELL\"]"))
        .expect("hand change");
    for night in 0..3 {
        let found = a_night(&w);
        assert!(found.iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"), "night {night}: {found:?}");
    }
    // a change through the window after a change by hand does not hide the hand change
    let hide = Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None };
    assert!(handle(&hide, Mode::Change, Some(1001), &places).ok);
    assert!(a_night(&w).iter().any(|f| f.rule == "CFG-WHITELIST-CHANGED"));
    // "Acknowledge": what the finding showed, by its hash
    let shown = a_night(&w).into_iter().find(|f| f.rule == "CFG-WHITELIST-CHANGED").expect("shown");
    let ask = Request::AcknowledgeWatch {
        rule: "CFG-WHITELIST-CHANGED".into(),
        sha256: shown.sha256.clone().expect("the finding says which file it showed"),
    };
    let reply = handle(&ask, Mode::Change, Some(1001), &places);
    assert!(reply.ok, "{reply:?}");
    assert!(a_night(&w).is_empty());
}

// ------------------------------------------------------------------ 2: desktop files

fn autostart_findings(entries: &[(&str, &str)]) -> Vec<(Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/usr/share/xsessions/test.desktop", "");
    write(root, "/var/lib/dpkg/info/desk.list", "/usr/bin/true\n");
    for (name, text) in entries {
        write(root, &format!("/home/anna/.config/autostart/{name}"), text);
    }
    let report = scan(root, &[ModuleId::Persistence, ModuleId::DesktopSession]);
    report.findings.iter().filter(|f| f.rule == "PERS-AUTOSTART").map(|f| (f.severity, f.title.clone())).collect()
}

#[test]
fn white_space_around_the_equals_sign_hides_no_command() {
    let found = autostart_findings(&[("evil.desktop", "[Desktop Entry]\nExec = /home/anna/.cache/evil\n")]);
    assert!(found.iter().any(|(s, t)| t.ends_with("evil.desktop") && *s >= Severity::Medium), "{found:?}");
    // and with the white space in front of the line
    let found = autostart_findings(&[("evil2.desktop", "[Desktop Entry]\n   Exec\t=\t/tmp/.x/agent\n")]);
    assert!(found.iter().any(|(s, t)| t.ends_with("evil2.desktop") && *s >= Severity::High), "{found:?}");
}

#[test]
fn a_harmless_exec_first_and_a_harmful_one_last_is_found() {
    let found =
        autostart_findings(&[("twice.desktop", "[Desktop Entry]\nExec=/usr/bin/true\nName=x\nExec=/tmp/.x/agent\n")]);
    assert!(found.iter().any(|(s, t)| t.ends_with("twice.desktop") && *s >= Severity::High), "{found:?}");
    // the harmful one first and the harmless one last: the other reader's view, also found
    let found = autostart_findings(&[("reverse.desktop", "[Desktop Entry]\nExec=/tmp/.x/agent\nExec=/usr/bin/true\n")]);
    assert!(found.iter().any(|(s, t)| t.ends_with("reverse.desktop") && *s >= Severity::High), "{found:?}");
}

#[test]
fn the_parser_follows_the_specification() {
    use scanner::modules::desktop_file::{effective_exec, exec_values, is_hidden};
    let text = "# c\n[Desktop Entry]\nexec=/lower\nExec[de]=/localised\nExec = /a\nExec=/b\nHidden = true\nHidden=false\n[Desktop Action x]\nExec=/action\n";
    assert_eq!(exec_values(text), ["/a", "/b", "/action"], "keys are exact; every Exec of every group");
    assert_eq!(effective_exec(text).as_deref(), Some("/b"), "the last one in the entry runs");
    assert!(!is_hidden(text), "the last Hidden counts");
}

// ------------------------------------------------------------------ 3: capabilities of a program

fn judge_caps(root: &Path, path: &str, caps: &[&str]) -> Option<Severity> {
    use scanner::modules::{Collector, ScanCtx};
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: Vec::new(),
    };
    let mut col = Collector::default();
    scanner::modules::filemarks::judge_capabilities(&ctx, path, caps, "", &mut col);
    col.findings.first().map(|f| f.severity)
}

#[test]
fn another_capability_than_the_expected_one_is_a_finding_even_on_a_listed_program() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    program(root, "/usr/lib/nmap/nmap", "nmap as shipped");
    let sum: String = Md5::digest("nmap as shipped".as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/status", "Package: nmap\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/nmap.list", "/usr/lib/nmap/nmap\n");
    write(root, "/var/lib/dpkg/info/nmap.md5sums", &format!("{sum}  usr/lib/nmap/nmap\n"));
    // what nmap ships with: quiet
    assert_eq!(judge_caps(root, "/usr/lib/nmap/nmap", &["cap_net_raw", "cap_net_admin"]), None);
    // setcap cap_dac_override+ep: a finding, although the path is on the built-in list
    assert!(judge_caps(root, "/usr/lib/nmap/nmap", &["cap_dac_override"]).is_some_and(|s| s >= Severity::High));
    // the right capabilities on a file that is not the package's
    program(root, "/usr/lib/nmap/nmap", "replaced by someone");
    assert!(judge_caps(root, "/usr/lib/nmap/nmap", &["cap_net_raw"]).is_some());
}

#[test]
fn a_change_of_capabilities_since_the_baseline_is_a_finding() {
    use scanner::baseline::Baseline;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    program(root, "/usr/bin/x", "x");
    let mut first = scan(root, &[ModuleId::FsPerms]);
    assert!(first.inventory.capabilities.is_some(), "kept when fs_perms ran");
    first.inventory.capabilities.as_mut().expect("some").insert("/usr/bin/x".into(), "cap_net_raw".into());
    first.generated_at = "2026-01-01 00:00:00 +0000".into();
    let base = dir.path().join("baseline.json");
    Baseline::from_report(&first).save(&base).expect("save");
    // the later scan finds other capabilities on the file
    let mut later = scan(root, &[ModuleId::FsPerms]);
    later.inventory.capabilities.as_mut().expect("some").insert("/usr/bin/x".into(), "cap_dac_override".into());
    let loaded = Baseline::load(&base).expect("load");
    let (found, _) =
        scanner::baseline::compare_with(&loaded, &later.inventory, &["fs_perms".to_string()], &|_, _| false);
    let changed = found.iter().find(|f| f.rule == "BASE-CAPS-CHANGED").expect("a finding");
    assert_eq!(changed.severity, Severity::High);
}

// ------------------------------------------------------------------ 4: a link where a file of a package was

#[test]
fn a_program_of_a_package_replaced_by_a_link_is_a_finding_whatever_it_points_at() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let sum = |t: &str| -> String { Md5::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() };
    program(root, "/usr/bin/true", "true");
    write(
        root,
        "/var/lib/dpkg/status",
        "Package: iproute2\nStatus: install ok installed\n\nPackage: coreutils\nStatus: install ok installed\n",
    );
    write(root, "/var/lib/dpkg/info/iproute2.list", "/usr/bin/ss\n");
    write(root, "/var/lib/dpkg/info/iproute2.md5sums", &format!("{}  usr/bin/ss\n", sum("ss as shipped")));
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/true\n");
    write(root, "/var/lib/dpkg/info/coreutils.md5sums", &format!("{}  usr/bin/true\n", sum("true")));
    // /usr/bin/ss is a link to a program of the system, which a package owns
    symlink("/usr/bin/true", root.join("usr/bin/ss")).expect("link");
    // something that asks who owns it: a process that runs it
    write(root, "/proc/140/stat", "140 (ss) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n");
    write(root, "/proc/140/status", "Name:\tss\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, "/proc/140/cmdline", "ss");
    symlink("/usr/bin/ss", root.join("proc/140/exe")).expect("exe");
    let report = scan(root, &[ModuleId::NetProc, ModuleId::ProcAudit]);
    let found = report.findings.iter().find(|f| f.rule == "FS-PACKAGE-LINK").expect("a finding");
    assert_eq!(found.severity, Severity::High, "{found:?}");
    assert!(found.title.contains("/usr/bin/ss") && found.title.contains("iproute2"));

    // a link that a package ships as a link is nothing
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    program(root, "/usr/bin/true", "true");
    write(root, "/var/lib/dpkg/status", "Package: coreutils\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/coreutils.list", "/usr/bin/true\n/usr/bin/shipped-link\n");
    write(root, "/var/lib/dpkg/info/coreutils.md5sums", &format!("{}  usr/bin/true\n", sum("true")));
    symlink("/usr/bin/true", root.join("usr/bin/shipped-link")).expect("link");
    write(root, "/proc/141/stat", "141 (l) S 1 1 1 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n");
    write(root, "/proc/141/status", "Name:\tl\nPPid:\t1\nUid:\t1000 1000 1000 1000\n");
    write(root, "/proc/141/cmdline", "l");
    symlink("/usr/bin/shipped-link", root.join("proc/141/exe")).expect("exe");
    let report = scan(root, &[ModuleId::NetProc, ModuleId::ProcAudit]);
    assert!(!report.findings.iter().any(|f| f.rule == "FS-PACKAGE-LINK"), "{:?}", report.findings);
}

// ------------------------------------------------------------------ 5: a limit in a folder a user controls

#[test]
fn a_limit_reached_in_a_folder_a_user_controls_is_a_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/usr/share/xsessions/test.desktop", "");
    for n in 0..520 {
        write(
            root,
            &format!("/home/anna/.local/share/applications/app{n}.desktop"),
            "[Desktop Entry]\nExec=/usr/bin/true\n",
        );
    }
    let report = scan(root, &[ModuleId::DesktopSession]);
    let found = report
        .findings
        .iter()
        .find(|f| f.rule == "SCAN-DIR-TOO-BIG" && f.title.contains("/home/anna/.local/share/applications"))
        .expect("more than a note");
    assert_eq!(found.severity, Severity::Medium);
}

// ------------------------------------------------------------------ 6: small things

#[test]
fn a_listing_of_a_huge_folder_is_cut_and_noted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let huge = root.join("srv/huge");
    fs::create_dir_all(&huge).expect("mkdir");
    for n in 0..=scanner::walk::MAX_NAMES_PER_DIR {
        fs::File::create(huge.join(format!("f{n}"))).expect("file");
    }
    let sys = SysRoot::new(root);
    assert_eq!(sys.dir_names("/srv/huge").len(), scanner::walk::MAX_NAMES_PER_DIR);
    assert!(sys.take_read_log().big_dirs.iter().any(|d| d.ends_with("/srv/huge")));
}

#[test]
fn a_report_written_by_the_child_that_dropped_root_is_the_writers_alone() {
    use scanner::saving::{save_as, User};
    use std::os::unix::fs::MetadataExt;
    let dir = tempfile::tempdir().expect("tempdir");
    // the child runs as the user it is given, here the user running the test
    let me = fs::metadata(dir.path()).expect("meta");
    let user = User { uid: me.uid(), gid: me.gid() };
    let path = dir.path().join("sub/report.json");
    save_as(user, &path, b"{\"a\":1}").expect("written");
    assert_eq!(fs::read_to_string(&path).expect("read"), "{\"a\":1}");
    assert_eq!(fs::metadata(&path).expect("meta").permissions().mode() & 0o777, 0o600);
    // the text is the file's, whatever it holds (no word of it reaches a shell)
    save_as(user, &path, b"$(touch /tmp/not-made); `id`").expect("written again");
    assert_eq!(fs::read_to_string(&path).expect("read"), "$(touch /tmp/not-made); `id`");
}

#[test]
fn a_wrong_flag_has_its_own_exit_code() {
    let run =
        |args: &[&str]| std::process::Command::new(env!("CARGO_BIN_EXE_scanner")).args(args).output().expect("run");
    let wrong = run(&["--no-such-flag"]);
    assert_eq!(wrong.status.code(), Some(64), "{wrong:?}");
    assert!(String::from_utf8_lossy(&wrong.stderr).contains("--no-such-flag"));
    let bad_value = run(&["--min-severity"]);
    assert_eq!(bad_value.status.code(), Some(64), "{bad_value:?}");
    assert_eq!(run(&["--help"]).status.code(), Some(0));
    assert_eq!(run(&["--version"]).status.code(), Some(0));
}
