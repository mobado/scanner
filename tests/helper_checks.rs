//! The root helper (scanner --scan-helper): every request is checked before anything is done,
//! and what it may write it writes whole, only where it should.

use scanner::config::Config;
use scanner::helper::{handle, parse_request, Places, Request};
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
    }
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
        r#"{"request":"nightly-report"}"#,
        r#"{"request":"save-baseline","name":"after-updates-2"}"#,
    ] {
        parse_request(good.as_bytes()).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
    // what the window writes is what the helper reads
    let text = Config::default().to_toml().expect("toml");
    let request = Request::SaveWhitelist { text };
    assert_eq!(parse_request(&serde_json::to_vec(&request).expect("json")).expect("taken"), request);
}

#[test]
fn a_refused_whitelist_writes_nothing_and_a_good_one_is_written_whole_with_a_backup() {
    let dir = folder();
    let places = places(dir.path());
    let reply = handle(&Request::SaveWhitelist { text: "unknown = 1\n".into() }, &places);
    assert!(!reply.ok);
    assert!(!places.whitelist.exists());

    let mut cfg = Config { ignore_rules: vec!["PERS-A".into()], ..Config::default() };
    let first = handle(&Request::SaveWhitelist { text: cfg.to_toml().expect("toml") }, &places);
    assert!(first.ok, "{:?}", first.error);
    cfg.ignore_rules.push("PERS-B".into());
    let second = handle(&Request::SaveWhitelist { text: cfg.to_toml().expect("toml") }, &places);
    assert!(second.ok, "{:?}", second.error);
    assert_eq!(Config::load(&places.whitelist).expect("load").ignore_rules, ["PERS-A", "PERS-B"]);
    assert_eq!(Config::load(&places.whitelist.with_extension("toml.bak")).expect("backup").ignore_rules, ["PERS-A"]);
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(fs::metadata(&places.whitelist).expect("meta").permissions().mode() & 0o777, 0o644);
    assert!(!places.whitelist.with_extension("toml.new").exists());
}

#[test]
fn the_nightly_report_and_a_baseline_come_from_roots_own_folders() {
    let dir = folder();
    let places = places(dir.path());
    assert!(!handle(&Request::NightlyReport {}, &places).ok, "no report yet");
    fs::create_dir_all(&places.reports).expect("mkdir");
    let report = scanner::report::Report { hostname: "h".into(), ..Default::default() };
    fs::write(places.reports.join("report-20261204-0312.json"), serde_json::to_string(&report).expect("json")).expect("write");
    let reply = handle(&Request::NightlyReport {}, &places);
    assert!(reply.ok, "{:?}", reply.error);
    assert_eq!(reply.report.expect("report").hostname, "h");

    // a baseline the scan compares with must be there; one that is saved is the helper's own scan
    fs::create_dir_all(places.root.root()).expect("root");
    let missing = handle(&Request::Scan { modules: vec!["persistence".into()], tools: vec![], deep_pid_scan: false, baseline: Some("nope".into()) }, &places);
    assert!(!missing.ok);
    let saved = handle(&Request::SaveBaseline { name: "after-updates".into() }, &places);
    assert!(saved.ok, "{:?}", saved.error);
    assert_eq!(saved.saved.as_deref(), Some(places.baselines.join("after-updates.json").to_str().expect("utf-8")));
    let compared = handle(&Request::Scan { modules: vec!["persistence".into()], tools: vec![], deep_pid_scan: false, baseline: Some("after-updates".into()) }, &places);
    assert!(compared.ok, "{:?}", compared.error);
    assert!(compared.report.expect("report").baseline_compared.is_some());
}

#[test]
fn the_helper_mode_takes_no_other_flag_and_runs_only_as_root() {
    let exe = env!("CARGO_BIN_EXE_scanner");
    let extra = std::process::Command::new(exe).args(["--scan-helper", "--root", "/tmp"]).output().expect("run");
    assert_eq!(extra.status.code(), Some(3));
    if !rustix::process::getuid().is_root() {
        let mut child = std::process::Command::new(exe)
            .arg("--scan-helper")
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
fn the_package_allows_the_helper_for_an_administrator_only() {
    let policy = fs::read_to_string("packaging/deb/org.scanner.helper.policy").expect("policy");
    assert!(policy.contains(r#"<action id="org.scanner.helper.run">"#));
    assert!(policy.contains("<allow_any>no</allow_any>") && policy.contains("<allow_inactive>no</allow_inactive>"));
    assert!(policy.contains("<allow_active>auth_admin_keep</allow_active>"));
    assert!(policy.contains(&format!(r#"<annotate key="org.freedesktop.policykit.exec.path">{}</annotate>"#, scanner::helper::WRAPPER)));
    let wrapper = fs::read_to_string("packaging/deb/scan-helper").expect("wrapper");
    let run: Vec<&str> = wrapper.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
    assert_eq!(run, ["exec /usr/bin/scanner --scan-helper"], "the wrapper passes no argument of the caller on");
    let build = fs::read_to_string("scripts/build-deb.sh").expect("build");
    assert!(build.contains("\"$PKG/usr/libexec/scanner/scan-helper\"") && build.contains("\"$PKG/usr/share/polkit-1/actions/org.scanner.helper.policy\""));
}
