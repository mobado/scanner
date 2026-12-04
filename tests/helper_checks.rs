//! The root helper (scanner --scan-helper=read|change): every request is checked before
//! anything is done, each mode takes only its own requests, and what it may write it writes
//! whole, only where it should.

use scanner::config::Config;
use scanner::helper::{handle, parse_request, Mode, Places, Request};
use scanner::SysRoot;
use std::fs;
use std::path::Path;

/// A folder for the test that others cannot write to (not under /tmp): the helper writes only
/// where only root can.
fn folder() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir")
}

fn places(dir: &Path) -> Places {
    Places {
        root: SysRoot::new(dir.join("root")),
        whitelist: dir.join("etc/scanner/whitelist.toml"),
        baselines: dir.join("var/lib/scanner"),
        reports: dir.join("var/log/scanner"),
        journal: false,
    }
}

fn save_baseline(name: &str, replace: bool) -> Request {
    Request::SaveBaseline { name: name.into(), replace }
}

#[test]
fn anything_but_a_known_request_with_plain_values_is_refused() {
    for bad in [
        r#"{"request":"run-command","command":"id"}"#,
        r#"{"request":"scan","modules":["net_proc"],"extra":1}"#,
        r#"{"request":"scan","modules":"net_proc"}"#,
        r#"{"request":"scan","modules":["no_such_module"]}"#,
        r#"{"request":"scan","modules":[],"tools":[]}"#,
        r#"{"request":"scan","modules":["net_proc"],"tools":["bash"]}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"../../etc/shadow"}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"/var/lib/scanner/x"}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"my baseline"}"#,
        r#"{"request":"save-baseline","name":"a/b"}"#,
        r#"{"request":"save-baseline","name":".."}"#,
        r#"{"request":"save-baseline","name":"UPPER"}"#,
        r#"{"request":"save-baseline","name":""}"#,
        r#"{"request":"save-baseline","name":"baseline"}"#,
        r#"{"request":"save-baseline","name":"baseline","replace":true}"#,
        r#"{"request":"save-baseline","name":"x","replace":"yes"}"#,
        r#"{"request":"nightly-report","path":"/etc/shadow"}"#,
        r#"{"request":"save-whitelist","text":"no_such_key = true\n"}"#,
        r#"{"request":"save-whitelist","text":"[[approved_findings]]\nrule = \"X\"\nscript = \"id\"\n"}"#,
        r#"{"request":"save-whitelist","text":"ignore_rules = [ not toml"}"#,
        r#"{"request":"save-whitelist","text":"ignore_rules = 5\n"}"#,
        "not json",
        r#"[{"request":"nightly-report"}]"#,
        "",
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "accepted: {bad}");
    }
    let big = serde_json::to_vec(&Request::SaveWhitelist { text: format!("# {}\n", "x".repeat(1024 * 1024 + 10)) }).expect("json");
    assert!(parse_request(&big).is_err(), "a whitelist over 1 MiB");
    assert!(parse_request(&vec![b' '; 3 * 1024 * 1024]).is_err(), "a request over 2 MiB");
}

#[test]
fn the_requests_the_window_sends_are_taken() {
    for good in [
        r#"{"request":"scan","modules":["net_proc","persistence"],"tools":["debsums"],"deep_pid_scan":true}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"baseline"}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"after-updates"}"#,
        r#"{"request":"nightly-report"}"#,
        r#"{"request":"save-baseline","name":"after-updates-2"}"#,
        r#"{"request":"save-baseline","name":"after-updates-2","replace":true}"#,
    ] {
        parse_request(good.as_bytes()).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    // what the window writes is what the helper reads
    let text = Config::default().to_toml().expect("toml");
    let request = Request::SaveWhitelist { text };
    assert_eq!(parse_request(&serde_json::to_vec(&request).expect("json")).expect("taken"), request);
}

#[test]
fn a_request_in_the_wrong_mode_is_refused_and_nothing_is_done() {
    let dir = folder();
    let places = places(dir.path());
    // the reading helper changes nothing
    for request in [Request::SaveWhitelist { text: "ignore_rules = [\"PERS-A\"]\n".into() }, save_baseline("mine", false)] {
        let reply = handle(&request, Mode::Read, Some(1000), &places);
        assert!(!reply.ok, "{request:?}");
        assert!(reply.error.as_deref().unwrap_or("").contains("change helper"), "{:?}", reply.error);
        assert!(reply.logged.as_deref().unwrap_or("").contains("refused"));
    }
    assert!(!places.whitelist.exists() && !places.saved().exists());
    // and the changing helper does not look
    for request in [Request::NightlyReport {}, Request::Scan { modules: vec!["persistence".into()], tools: vec![], deep_pid_scan: false, baseline: None }] {
        let reply = handle(&request, Mode::Change, Some(1000), &places);
        assert!(!reply.ok && reply.report.is_none(), "{request:?}");
    }
    assert_eq!(Mode::parse("read"), Some(Mode::Read));
    assert_eq!(Mode::parse("change"), Some(Mode::Change));
    assert_eq!(Mode::parse("all"), None);
}

#[test]
fn a_refused_whitelist_writes_nothing_and_a_good_one_is_written_whole_logged_with_a_backup() {
    let dir = folder();
    let places = places(dir.path());
    let reply = handle(&Request::SaveWhitelist { text: "unknown = 1\n".into() }, Mode::Change, Some(1000), &places);
    assert!(!reply.ok);
    assert!(!places.whitelist.exists());

    let mut cfg = Config { ignore_rules: vec!["PERS-A".into()], ..Config::default() };
    let first = handle(&Request::SaveWhitelist { text: cfg.to_toml().expect("toml") }, Mode::Change, Some(1000), &places);
    assert!(first.ok, "{:?}", first.error);
    cfg.ignore_rules = vec!["PERS-B".into()];
    cfg.ignore_findings = vec!["NET-X|a port".into()];
    let second = handle(&Request::SaveWhitelist { text: cfg.to_toml().expect("toml") }, Mode::Change, Some(1001), &places);
    assert!(second.ok, "{:?}", second.error);
    let log = second.logged.expect("logged");
    assert!(log.starts_with("request=save-whitelist mode=change caller_uid=1001 done"), "{log}");
    assert!(log.contains("hidden now: ignore_findings: NET-X|a port, ignore_rules: PERS-B"), "{log}");
    assert!(log.contains("shown again: ignore_rules: PERS-A"), "{log}");
    assert_eq!(Config::load(&places.whitelist).expect("load").ignore_rules, ["PERS-B"]);
    assert_eq!(Config::load(&places.whitelist.with_extension("toml.bak")).expect("backup").ignore_rules, ["PERS-A"]);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&places.whitelist).expect("meta").permissions().mode() & 0o777, 0o644);
    assert!(!places.whitelist.with_extension("toml.new").exists());
}

#[test]
fn a_saved_baseline_goes_in_its_own_folder_and_is_replaced_only_when_asked() {
    let dir = folder();
    let places = places(dir.path());
    fs::create_dir_all(places.root.root()).expect("root");
    fs::create_dir_all(&places.baselines).expect("baselines");
    let automatic = places.automatic_baseline();
    fs::write(&automatic, "{\"the nightly scan's\": true}").expect("write");

    // never the automatic one
    let refused = handle(&save_baseline("baseline", true), Mode::Change, Some(1000), &places);
    assert!(!refused.ok);
    assert_eq!(fs::read_to_string(&automatic).expect("read"), "{\"the nightly scan's\": true}");

    let saved = handle(&save_baseline("after-updates", false), Mode::Change, Some(1000), &places);
    assert!(saved.ok, "{:?}", saved.error);
    let path = places.saved().join("after-updates.json");
    assert_eq!(saved.saved.as_deref(), Some(path.to_str().expect("utf-8")));

    // there already: not replaced without replace, and the window is told so it can ask
    fs::write(&path, "kept").expect("write");
    let again = handle(&save_baseline("after-updates", false), Mode::Change, Some(1000), &places);
    assert!(!again.ok && again.already_there, "{again:?}");
    assert_eq!(fs::read_to_string(&path).expect("read"), "kept");
    let replaced = handle(&save_baseline("after-updates", true), Mode::Change, Some(1000), &places);
    assert!(replaced.ok, "{:?}", replaced.error);
    assert_ne!(fs::read_to_string(&path).expect("read"), "kept");
    assert!(replaced.logged.expect("logged").contains("replacing the one there"));

    // the automatic baseline is as it was after all of it
    assert_eq!(fs::read_to_string(&automatic).expect("read"), "{\"the nightly scan's\": true}");
}

#[test]
fn a_scan_compares_with_a_saved_baseline_or_the_automatic_one_and_saves_neither() {
    let dir = folder();
    let places = places(dir.path());
    fs::create_dir_all(places.root.root()).expect("root");
    let scan = |baseline: Option<&str>| Request::Scan { modules: vec!["persistence".into()], tools: vec![], deep_pid_scan: false, baseline: baseline.map(Into::into) };
    assert!(!handle(&scan(Some("nope")), Mode::Read, None, &places).ok, "a saved baseline that is not there");
    assert!(!handle(&scan(Some("baseline")), Mode::Read, None, &places).ok, "no automatic baseline yet");
    assert!(handle(&save_baseline("mine", false), Mode::Change, None, &places).ok);
    let compared = handle(&scan(Some("mine")), Mode::Read, None, &places);
    assert!(compared.ok, "{:?}", compared.error);
    assert!(compared.report.expect("report").baseline_compared.is_some());
    // a scan from the window never saves the automatic baseline (the nightly scan does)
    assert!(handle(&scan(None), Mode::Read, None, &places).ok);
    assert!(!places.automatic_baseline().exists());
}

#[test]
fn the_nightly_report_comes_from_roots_folder() {
    let dir = folder();
    let places = places(dir.path());
    assert!(!handle(&Request::NightlyReport {}, Mode::Read, None, &places).ok, "no report yet");
    fs::create_dir_all(&places.reports).expect("mkdir");
    let report = scanner::report::Report { hostname: "h".into(), ..Default::default() };
    fs::write(places.reports.join("report-20261204-0312.json"), serde_json::to_string(&report).expect("json")).expect("write");
    let reply = handle(&Request::NightlyReport {}, Mode::Read, Some(1000), &places);
    assert!(reply.ok, "{:?}", reply.error);
    assert_eq!(reply.report.expect("report").hostname, "h");
    assert!(reply.logged.expect("logged").starts_with("request=nightly-report mode=read caller_uid=1000 done"));
}

#[test]
fn the_helper_mode_takes_one_fixed_word_and_runs_only_as_root() {
    let exe = env!("CARGO_BIN_EXE_scanner");
    for words in [&["--scan-helper"][..], &["--scan-helper=all"], &["--scan-helper=read", "--root", "/tmp"], &["--scan-helper", "read"]] {
        let out = std::process::Command::new(exe).args(words).output().expect("run");
        assert_eq!(out.status.code(), Some(3), "{words:?}");
    }
    if !rustix::process::getuid().is_root() {
        let mut child = std::process::Command::new(exe)
            .arg("--scan-helper=read")
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("run");
        use std::io::Write;
        child.stdin.take().expect("stdin").write_all(br#"{"request":"nightly-report"}"#).expect("write");
        let out = child.wait_with_output().expect("wait");
        assert_eq!(out.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&out.stdout).contains("only as root"));
    }
}

#[test]
fn the_package_has_two_actions_each_asking_every_time() {
    let policy = fs::read_to_string("packaging/deb/org.scanner.helper.policy").expect("policy");
    assert!(!policy.contains("auth_admin_keep"), "no password may be kept");
    assert_eq!(policy.matches("<action id=").count(), 2);
    assert_eq!(policy.matches("<allow_active>auth_admin</allow_active>").count(), 2);
    assert_eq!(policy.matches("<allow_any>no</allow_any>").count(), 2);
    assert_eq!(policy.matches("<allow_inactive>no</allow_inactive>").count(), 2);
    assert!(policy.contains("<message>Change what the scanner hides or compares with, also in the nightly check</message>"));
    let build = fs::read_to_string("scripts/build-deb.sh").expect("build");
    for mode in [Mode::Read, Mode::Change] {
        assert!(policy.contains(&format!(r#"<action id="{}">"#, mode.action())));
        assert!(policy.contains(&format!(r#"<annotate key="org.freedesktop.policykit.exec.path">{}</annotate>"#, mode.wrapper())));
        let name = mode.wrapper().rsplit('/').next().expect("name");
        let wrapper = fs::read_to_string(format!("packaging/deb/{name}")).expect("wrapper");
        let run: Vec<&str> = wrapper.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
        assert_eq!(run, [format!("exec /usr/bin/scanner --scan-helper={}", mode.word())], "the wrapper passes no argument of the caller on");
        assert!(build.contains(&format!("\"$PKG{}\"", mode.wrapper())));
    }
}
