//! Hidden findings shown again one at a time: each change saved and read back on its own, the rest
//! left as it was. And every report says how much the whitelist hides.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::nightly::{notice, Summary};
use scanner::report::{Hidden, Report};
use scanner::Severity;
use std::fs;
use std::path::Path;

fn finding(severity: Severity, rule: &str, title: &str, about: &str) -> Finding {
    Finding::new(severity, "persistence", rule, title).about([about])
}

/// Save as the window does, and read back.
fn saved(cfg: &Config, dir: &Path) -> Config {
    let path = dir.join("whitelist.toml");
    fs::write(&path, cfg.to_toml().expect("toml")).expect("write");
    Config::load(&path).expect("load")
}

fn hidden_things() -> Config {
    let mut cfg = Config { ignore_rules: vec!["PERS-A".into(), "PERS-B".into(), "PERS-C".into()], ..Config::default() };
    cfg.approve(&finding(Severity::Medium, "PERS-X", "one", "/etc/one"));
    cfg.approve(&finding(Severity::Low, "PERS-Y", "two", "/etc/two"));
    cfg.approve(&finding(Severity::High, "PERS-Z", "three", "/etc/three"));
    cfg.ignore_findings = vec!["PERS-Q|by name".into(), "PERS-R|also by name".into()];
    cfg.allowed_listen_processes.push("my-server".into());
    cfg
}

#[test]
fn a_rule_is_shown_again_alone_and_that_is_saved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = saved(&hidden_things(), dir.path());
    assert!(cfg.show_rule_again("PERS-B"));
    assert!(!cfg.show_rule_again("PERS-B"), "a second time there is nothing to show");
    let back = saved(&cfg, dir.path());
    assert_eq!(back.ignore_rules, ["PERS-A", "PERS-C"]);
    assert_eq!(back.approved_findings.len(), 3, "the approvals stay");
    assert_eq!(back.ignore_findings.len(), 2);
}

#[test]
fn an_approval_is_taken_back_alone_and_that_is_saved() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = saved(&hidden_things(), dir.path());
    let taken = cfg.remove_approval(1).expect("there is a second approval");
    assert_eq!(taken.title, "two");
    assert!(cfg.remove_approval(5).is_none());
    let back = saved(&cfg, dir.path());
    let titles: Vec<&str> = back.approved_findings.iter().map(|a| a.title.as_str()).collect();
    assert_eq!(titles, ["one", "three"]);
    assert_eq!(back.ignore_rules.len(), 3, "the rules stay");
    // the one shown again appears; the others stay hidden
    let mut two = finding(Severity::Low, "PERS-Y", "two", "/etc/two");
    let mut one = finding(Severity::Medium, "PERS-X", "one", "/etc/one");
    assert!(back.judge(&mut two));
    assert!(!back.judge(&mut one));
}

#[test]
fn a_finding_hidden_by_name_and_a_trusted_program_come_back_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = saved(&hidden_things(), dir.path());
    assert!(cfg.show_finding_again("PERS-Q|by name"));
    assert_eq!(cfg.trusted_by_you(), ["my-server"]);
    assert!(cfg.untrust_process("my-server"));
    let default = Config::default().allowed_listen_processes;
    if let Some(built_in) = default.first() {
        assert!(!cfg.untrust_process(built_in), "a program trusted by default stays");
    }
    let back = saved(&cfg, dir.path());
    assert_eq!(back.ignore_findings, ["PERS-R|also by name"]);
    assert!(back.trusted_by_you().is_empty());
    assert_eq!(back.allowed_listen_processes, default);
}

#[test]
fn showing_everything_again_keeps_the_defaults() {
    let dir = tempfile::tempdir().expect("tempdir");
    let mut cfg = saved(&hidden_things(), dir.path());
    cfg.show_everything_again();
    let back = saved(&cfg, dir.path());
    assert!(back.ignore_rules.is_empty() && back.approved_findings.is_empty() && back.ignore_findings.is_empty());
    assert_eq!(back.allowed_listen_processes, Config::default().allowed_listen_processes);
}

#[test]
fn every_report_says_what_the_whitelist_hides() {
    let mut report = Report {
        hostname: "h".into(),
        running_as_root: true,
        scan_root: "/".into(),
        hidden: Hidden { rules: 2, findings: 3, left_out: 4, ..Hidden::default() },
        ..Report::default()
    };
    report.findings.push(Finding::new(Severity::High, "m", "PERS-X", "something"));
    report.finalize();
    let text = report.to_text(false);
    assert!(text.contains("Hidden:    2 rules and 3 findings hidden by your whitelist"), "{text}");
    assert!(report.to_html().contains("2 rules and 3 findings hidden by your whitelist"));
    // the nightly summary has the numbers, and its notification mentions them
    let summary = Summary::of(&report);
    assert_eq!((summary.hidden_rules, summary.hidden_findings), (2, 3));
    let told = notice(&summary, jiff::Timestamp::now(), 7200).expect("a High finding is told");
    assert!(told.body.contains("Your whitelist hides 2 rule(s) and 3 finding(s)"), "{}", told.body);
    // nothing hidden: nothing mentioned
    assert!(Hidden::default().sentence().is_none());
}

#[test]
fn a_text_in_the_evidence_never_hides_a_critical_finding() {
    let cfg = Config { ignore_evidence_containing: vec!["node".into()], ..Config::default() };
    let about = |severity| Finding::new(severity, "net_proc", "NET-REVSHELL", "t").evidence("/tmp/.x/node -e ...");
    let mut high = about(Severity::High);
    assert!(!cfg.judge(&mut high), "a High finding is hidden by the text");
    let mut critical = about(Severity::Critical);
    assert!(cfg.judge(&mut critical) && critical.severity == Severity::Critical, "a Critical one is not");
    assert!(cfg.evidence_text_matches(&critical) && !cfg.suppresses(&critical));
    // its rule, or approving it, still does
    let by_rule = Config { ignore_rules: vec!["NET-REVSHELL".into()], ..cfg.clone() };
    assert!(!by_rule.judge(&mut about(Severity::Critical)));
}

#[test]
fn a_report_always_names_the_serious_rules_that_are_off_and_the_programs_trusted() {
    let cfg = Config {
        ignore_rules: vec!["NET-REVSHELL".into(), "INT-CLOCK".into()],
        allowed_listen_processes: [Config::default().allowed_listen_processes, vec!["python3".into()]].concat(),
        ..Config::default()
    };
    let dir = tempfile::tempdir().expect("tempdir");
    let report = scanner::run_scan(
        &scanner::SysRoot::new(dir.path()),
        &cfg,
        &scanner::ScanOptions { modules: vec![scanner::ModuleId::Services], ..Default::default() },
        &|_| {},
    );
    // by name, not only counted: the rule that can be Critical and the program, not the clock rule
    assert_eq!(report.hidden.serious_rules, ["NET-REVSHELL"]);
    assert_eq!(report.hidden.trusted_programs, ["python3"]);
    assert_eq!(report.hidden.rules, 2);
    let text = report.to_text(false);
    assert!(text.contains("Turned off, though they can find something High or Critical: NET-REVSHELL"), "{text}");
    assert!(text.contains("Trusted for every listening port, whatever they are started to do: python3"), "{text}");
    let html = report.to_html();
    assert!(html.contains("Turned off, though they can find something High or Critical: NET-REVSHELL"));
    // nothing named when nothing is: the defaults
    let plain = scanner::run_scan(
        &scanner::SysRoot::new(dir.path()),
        &Config::default(),
        &scanner::ScanOptions { modules: vec![scanner::ModuleId::Services], ..Default::default() },
        &|_| {},
    );
    assert!(plain.hidden.named().is_empty() && !plain.to_text(false).contains("Turned off"));
    // an older report, without the lists, still reads
    let mut old: serde_json::Value = serde_json::from_str(&report.to_json().expect("json")).expect("value");
    old["hidden"].as_object_mut().expect("hidden").remove("serious_rules");
    old["hidden"].as_object_mut().expect("hidden").remove("trusted_programs");
    let old: scanner::report::Report = serde_json::from_value(old).expect("an old report reads");
    assert!(old.hidden.named().is_empty());
}

mod a_reworded_title {
    use scanner::config::Config;
    use scanner::finding::Finding;
    use scanner::Severity;

    fn listener(title: &str) -> Finding {
        Finding::new(Severity::Medium, "net_proc", "NET-LISTEN-UNKNOWN", title)
            .program("node", Some("/usr/bin/node"))
            .key("NET-LISTEN-UNKNOWN#tcp/8080#node")
    }

    #[test]
    fn does_not_change_what_is_hidden() {
        // hidden by the stable key, as a new entry is written
        let mut cfg = Config::default();
        cfg.ignore_findings.push(Config::finding_key(&listener("Unknown listening port tcp/8080 (node)")));
        assert!(cfg.ignores_by_name(&listener("Unknown listening port tcp/8080 (node)")));
        assert!(
            cfg.ignores_by_name(&listener("A port that nobody expected: tcp/8080, opened by node")),
            "the title was reworded, the finding is the same"
        );
        // another port, or another program, is another finding
        let other =
            Finding::new(Severity::Medium, "net_proc", "NET-LISTEN-UNKNOWN", "Unknown listening port tcp/9090 (node)")
                .key("NET-LISTEN-UNKNOWN#tcp/9090#node");
        assert!(!cfg.ignores_by_name(&other));
    }

    #[test]
    fn leaves_an_entry_that_an_older_version_wrote_working() {
        // an older whitelist holds "RULE|title"
        let cfg = Config {
            ignore_findings: vec!["NET-LISTEN-UNKNOWN|Unknown listening port tcp/8080 (node)".into()],
            ..Config::default()
        };
        assert!(cfg.ignores_by_name(&listener("Unknown listening port tcp/8080 (node)")));
        // and approving the finding takes out every form of its entry
        let mut cfg = cfg;
        cfg.approve(&listener("Unknown listening port tcp/8080 (node)"));
        assert!(cfg.ignore_findings.is_empty(), "{:?}", cfg.ignore_findings);
    }
}
