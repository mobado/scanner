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
        r#"{"request":"hide-rule","rule":"net-revshell"}"#,
        r#"{"request":"hide-rule","rule":"INT-CLOCK","extra":true}"#,
        r#"{"request":"trust-listen-process","name":"../bin/sh"}"#,
        r#"{"request":"trust-listen-process","name":"a b"}"#,
        r#"{"request":"approve-finding","rule":"INT-CLOCK","title":"","severity":"Medium"}"#,
        r#"{"request":"approve-finding","rule":"INT-CLOCK","title":"t","severity":"Huge"}"#,
        r#"{"request":"show-finding","key":"no bar here"}"#,
        r#"{"request":"show-everything","all":true}"#,
        "not json",
        r#"[{"request":"nightly-report"}]"#,
        "",
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "accepted: {bad}");
    }
    let many = Request::ApproveFinding { rule: "INT-CLOCK".into(), title: "t".into(), severity: scanner::Severity::Medium, subjects: vec!["x".into(); 201] };
    assert!(parse_request(&serde_json::to_vec(&many).expect("json")).is_err(), "too many subjects");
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
        r#"{"request":"hide-rule","rule":"INT-CLOCK"}"#,
        r#"{"request":"hide-rule","rule":"NET-REVSHELL","confirm_rule_id":"NET-REVSHELL"}"#,
        r#"{"request":"show-rule","rule":"NET-REVSHELL"}"#,
        r#"{"request":"approve-finding","rule":"NET-LISTEN-UNKNOWN","title":"Unknown listening port tcp/8080 (node)","severity":"High","subjects":["tcp/8080 node"]}"#,
        r#"{"request":"unapprove-finding","rule":"NET-LISTEN-UNKNOWN","title":"Unknown listening port tcp/8080 (node)"}"#,
        r#"{"request":"trust-listen-process","name":"kdeconnectd"}"#,
        r#"{"request":"untrust-listen-process","name":"kdeconnectd"}"#,
        r#"{"request":"show-finding","key":"NET-X|a port"}"#,
        r#"{"request":"show-everything"}"#,
    ] {
        parse_request(good.as_bytes()).unwrap_or_else(|e| panic!("{good}: {e}"));
    }
}

#[test]
fn a_whole_whitelist_is_never_taken() {
    // the request that took the whole file is gone: in any form, it is refused
    let text = Config { ignore_rules: vec!["NET-REVSHELL".into()], ..Config::default() }.to_toml().expect("toml");
    for request in [
        serde_json::json!({"request": "save-whitelist", "text": text}),
        serde_json::json!({"request": "hide-rule", "rule": "INT-CLOCK", "text": text}),
        serde_json::json!({"request": "show-everything", "whitelist": text}),
    ] {
        assert!(parse_request(request.to_string().as_bytes()).is_err(), "{request}");
    }
}

#[test]
fn only_rules_that_checks_md_lists_are_taken() {
    for rule in ["NO-SUCH-RULE", "PERS-CRON-NOPE", "CFG-WHITELIST-CHANGED", "CFG-BASELINE-CHANGED"] {
        let request = Request::HideRule { rule: rule.into(), confirm_rule_id: Some(rule.into()) };
        assert!(parse_request(&serde_json::to_vec(&request).expect("json")).is_err(), "{rule}");
        let approve = Request::ApproveFinding { rule: rule.into(), title: "t".into(), severity: scanner::Severity::Low, subjects: vec![] };
        assert!(parse_request(&serde_json::to_vec(&approve).expect("json")).is_err(), "{rule}");
    }
    // ids, suffixes (INT-JOURNAL-CORRUPT / -VOLATILE) and prefixes (PERS-SSHD-*) of the tables
    for rule in ["INT-CLOCK", "INT-JOURNAL-VOLATILE", "PERS-SSH-ENV", "PERS-SSHD-ROOT-LOGIN", "BASE-BOOT-ENTRY-CHANGED", "KERN-EBPF-PINNED"] {
        assert!(scanner::helper::rule_known(rule), "{rule}");
    }
    assert!(!scanner::helper::rule_needs_confirmation("INT-CLOCK"));
    assert!(scanner::helper::rule_needs_confirmation("NET-REVSHELL"));
    assert!(scanner::helper::rule_needs_confirmation("NET-LISTEN-UNKNOWN"), "High–Info can be High");
}

#[test]
fn hiding_a_rule_that_can_be_high_needs_its_id_typed() {
    let dir = folder();
    let places = places(dir.path());
    for confirm in [None, Some("NET-REVSHEL"), Some("net-revshell"), Some("INT-CLOCK")] {
        let request = Request::HideRule { rule: "NET-REVSHELL".into(), confirm_rule_id: confirm.map(Into::into) };
        let reply = handle(&request, Mode::Change, Some(1000), &places);
        assert!(!reply.ok, "{confirm:?}");
        assert!(reply.error.as_deref().unwrap_or("").contains("confirm_rule_id"), "{:?}", reply.error);
    }
    assert!(!places.whitelist.exists(), "nothing written");
    let reply = handle(&Request::HideRule { rule: "NET-REVSHELL".into(), confirm_rule_id: Some("NET-REVSHELL".into()) }, Mode::Change, Some(1000), &places);
    assert!(reply.ok, "{:?}", reply.error);
    // a rule that is at most Medium needs no confirmation
    assert!(handle(&Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None }, Mode::Change, Some(1000), &places).ok);
    assert_eq!(Config::load(&places.whitelist).expect("load").ignore_rules, ["NET-REVSHELL", "INT-CLOCK"]);
}

#[test]
fn a_request_in_the_wrong_mode_is_refused_and_nothing_is_done() {
    let dir = folder();
    let places = places(dir.path());
    // the reading helper changes nothing
    for request in [Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None }, Request::ShowEverything {}, save_baseline("mine", false)] {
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
fn each_change_is_one_entry_made_to_the_whitelist_as_it_is_logged_with_a_backup() {
    let dir = folder();
    let places = places(dir.path());
    // what is in the whitelist already stays: the helper reads it, the window never sends it
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    let mine = Config { ignore_evidence_containing: vec!["my own note".into()], ..Config::default() };
    fs::write(&places.whitelist, mine.to_toml().expect("toml")).expect("write");

    let hide = handle(&Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None }, Mode::Change, Some(1001), &places);
    assert!(hide.ok, "{:?}", hide.error);
    let log = hide.logged.expect("logged");
    assert!(log.starts_with("request=hide-rule mode=change caller_uid=1001 done"), "{log}");
    assert!(log.contains("hidden now: ignore_rules: INT-CLOCK; shown again: nothing"), "{log}");

    let finding = Request::ApproveFinding { rule: "NET-LISTEN-UNKNOWN".into(), title: "Unknown listening port tcp/8080 (node)".into(), severity: scanner::Severity::High, subjects: vec!["tcp/8080 node".into()] };
    assert!(handle(&finding, Mode::Change, Some(1001), &places).ok);
    assert!(handle(&Request::TrustListenProcess { name: "my-dev-server".into() }, Mode::Change, Some(1001), &places).ok);
    let cfg = Config::load(&places.whitelist).expect("load");
    assert_eq!(cfg.ignore_rules, ["INT-CLOCK"]);
    assert_eq!(cfg.ignore_evidence_containing, ["my own note"]);
    assert_eq!(cfg.approved_findings.len(), 1);
    assert_eq!(cfg.approved_findings[0].severity, Some(scanner::Severity::High));
    assert!(cfg.trusted_by_you().contains(&"my-dev-server".to_string()));

    // and each one comes back alone
    assert!(handle(&Request::ShowRule { rule: "INT-CLOCK".into() }, Mode::Change, None, &places).ok);
    assert!(handle(&Request::UnapproveFinding { rule: "NET-LISTEN-UNKNOWN".into(), title: "Unknown listening port tcp/8080 (node)".into() }, Mode::Change, None, &places).ok);
    let cfg = Config::load(&places.whitelist).expect("load");
    assert!(cfg.ignore_rules.is_empty() && cfg.approved_findings.is_empty());
    assert!(cfg.trusted_by_you().contains(&"my-dev-server".to_string()));
    assert!(handle(&Request::ShowEverything {}, Mode::Change, None, &places).ok);
    let cfg = Config::load(&places.whitelist).expect("load");
    assert!(cfg.trusted_by_you().is_empty());
    assert_eq!(cfg.ignore_evidence_containing, ["my own note"], "not a hiding of the window's");

    assert!(places.whitelist.with_extension("toml.bak").exists());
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

/// Every rule id the scanner's source writes is one docs/CHECKS.md lists, so that the window can
/// hide (and the helper accept) any rule the scanner reports.
#[test]
fn every_rule_in_the_source_is_listed_in_checks_md() {
    fn files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(Path::new("src"), &mut all);
    let prefixes = ["PERS", "NET", "PROC", "FS", "BASE", "KERN", "DESK", "AUTH", "INT", "UPD", "SVC", "EXT", "CFG", "CORR"];
    let mut missing = std::collections::BTreeSet::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        for piece in text.split('"').skip(1).step_by(2) {
            let shaped = piece.len() > 4
                && !piece.ends_with('-')
                && piece.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
                && prefixes.iter().any(|p| piece.strip_prefix(p).is_some_and(|rest| rest.starts_with('-')));
            // "RULE-ORDINARY" is a key of src/context.rs for a rule's ordinary form, not a rule
            if shaped && !piece.ends_with("-ORDINARY") && !scanner::helper::rule_known(piece) {
                missing.insert(format!("{piece} ({})", path.display()));
            }
        }
    }
    assert!(missing.is_empty(), "rules not in docs/CHECKS.md:\n{}", missing.into_iter().collect::<Vec<_>>().join("\n"));
}
