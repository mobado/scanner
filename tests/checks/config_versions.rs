//! The whitelist across versions: files as older scanners wrote them still load and keep what their
//! owner put in them, an update adds only what is new and never brings back what was removed, and
//! an entry that matches nothing (a typo, a retired rule) is reported.

use scanner::config::Config;
use scanner::config_check::FORMAT_VERSION;
use scanner::config_update::{update_file, Update};
use std::fs;

#[test]
fn the_defaults_and_the_shipped_example_have_nothing_wrong() {
    assert_eq!(Config::default().problems(), Vec::<String>::new());
    let example = fs::read_to_string("packaging/whitelist.toml").expect("example");
    let cfg: Config = toml::from_str(&example).expect("the shipped example loads");
    assert_eq!(cfg.problems(), Vec::<String>::new());
    assert_eq!(cfg.format_version, FORMAT_VERSION, "the file says nothing: the first format");
}

#[test]
fn an_entry_that_matches_nothing_is_reported() {
    let cfg: Config = toml::from_str(
        r#"
allowed_listen_ports = ["tcp/22", "tcp/22x", "udp/0", "udp/99999", "sctp/5", "tcp/20-10", "udp/1714-1764", "tcp"]
allowed_suid = ["/usr/bin/sudo", "usr/bin/su"]
fs_exclude_paths = ["/mnt/*", ""]
ignore_rules = ["INT-CLOCK", "NO-SUCH-RULE", "CFG-WHITELIST-CHANGED"]
ignore_evidence_containing = ["fine", "bad\u0007text"]
high_cpu_percent = 150
log_days = 0
login_fail_threshold = 0
external_tool_timeout_secs = 0
[[approved_findings]]
rule = "RETIRED-RULE"
title = "t"
"#,
    )
    .expect("loads");
    let problems = cfg.problems().join("\n");
    for expected in [
        "\"tcp/22x\" has a port that is not 1 to 65535",
        "\"udp/0\" has a port",
        "\"udp/99999\" has a port",
        "\"sctp/5\" does not start with tcp/ or udp/",
        "\"tcp/20-10\" is a range that ends before it starts",
        "\"tcp\" is not PROTOCOL/PORT",
        "\"usr/bin/su\" is not a full path",
        "fs_exclude_paths has an empty entry",
        "NO-SUCH-RULE is not a rule of the scanner",
        "CFG-WHITELIST-CHANGED reports changes to the whitelist or baseline and cannot be hidden",
        "holds a control character",
        "high_cpu_percent = 150 is outside 0 to 100",
        "log_days = 0 is outside 1 to 3650",
        "login_fail_threshold = 0 is outside 1 to 100000",
        "external_tool_timeout_secs = 0 is outside 1 to 86400",
        "RETIRED-RULE is not a rule of the scanner",
    ] {
        assert!(problems.contains(expected), "missing: {expected}\n{problems}");
    }
    // and nothing is reported about what is right
    for fine in ["\"tcp/22\"", "\"udp/1714-1764\"", "\"/usr/bin/sudo\"", "INT-CLOCK is not", "\"fine\""] {
        assert!(!problems.contains(fine), "wrongly reported: {fine}\n{problems}");
    }
}

#[test]
fn a_scan_says_which_entries_match_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let cfg = Config { ignore_rules: vec!["NO-SUCH-RULE".into()], ..Config::default() };
    let report = scanner::run_scan(
        &scanner::SysRoot::new(dir.path()),
        &cfg,
        &scanner::ScanOptions { modules: vec![scanner::ModuleId::Services], ..Default::default() },
        &|_| {},
    );
    assert!(
        report.notes.iter().any(|n| n.starts_with("whitelist: ignore_rules: NO-SUCH-RULE is not a rule")),
        "{:?}",
        report.notes
    );
}

#[test]
fn a_whitelist_of_a_newer_format_is_not_used_and_the_current_one_says_its_format() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("whitelist.toml");
    fs::write(&path, format!("format_version = {}\nignore_rules = [\"INT-CLOCK\"]\n", FORMAT_VERSION + 1))
        .expect("write");
    let why = Config::load(&path).expect_err("refused").to_string();
    assert!(why.contains("newer than") && why.contains("not used"), "{why}");
    // an unknown field of the same version is ignored, so a file for a newer scanner mostly loads
    fs::write(&path, "some_future_list = [\"x\"]\nignore_rules = [\"INT-CLOCK\"]\n").expect("write");
    assert_eq!(Config::load(&path).expect("loads").ignore_rules, ["INT-CLOCK"]);
    // what the scanner writes carries its format
    assert!(Config::default().to_toml().expect("toml").contains(&format!("format_version = {FORMAT_VERSION}")));
}

/// A whitelist as a version wrote it: (what it was, its text).
const VERSIONS: [(&str, &str); 4] = [
    (
        "0.21: names only, approvals without a severity",
        r#"
allowed_listen_ports = ["tcp/22", "tcp/8080"]
ignore_findings = ["NET-LISTEN-UNKNOWN|Unknown listening port tcp/9999 (nc)"]
[[approved_findings]]
rule = "PERS-CRON-CMD"
title = "Suspicious cron job"
"#,
    ),
    (
        "0.30: approvals with severity and subjects, own entries in a few lists",
        r#"
add_new_defaults = true
allowed_listen_processes = ["firefox-esr", "my-dev-server"]
allowed_suid = ["/usr/bin/sudo", "/opt/tool/helper"]
ignore_evidence_containing = ["my own note"]
[[approved_findings]]
rule = "NET-LISTEN-UNKNOWN"
title = "Unknown listening port tcp/8080 (node)"
severity = "High"
subjects = ["tcp/8080 node"]
"#,
    ),
    (
        "0.36: everything the user did not want removed from the defaults",
        r#"
# my comments stay
add_new_defaults = true
allowed_pam_modules = ["pam_unix.so", "pam_my_module.so"]
trusted_apt_hosts = ["deb.debian.org"]
ignore_rules = ["INT-CLOCK"]
"#,
    ),
    ("0.39: the file as the scanner writes it now", ""),
];

#[test]
fn whitelists_of_every_version_load_and_keep_what_their_owner_put_in_them() {
    for (index, (what, text)) in VERSIONS.iter().enumerate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("whitelist.toml");
        let text = if text.is_empty() { Config::default().to_toml().expect("toml") } else { text.to_string() };
        fs::write(&path, &text).expect("write");
        let before = Config::load(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert_eq!(before.problems(), Vec::<String>::new(), "{what}");
        // updating adds what is new, once, and the owner's own lines are all still there
        let first = update_file(&path).unwrap_or_else(|e| panic!("{what}: {e}"));
        assert!(matches!(first, Update::Added { .. } | Update::UpToDate), "{what}: {first:?}");
        assert_eq!(update_file(&path).expect("again"), Update::UpToDate, "{what}: a second update changes nothing");
        let after = Config::load(&path).expect("load");
        assert_eq!(after.problems(), Vec::<String>::new(), "{what}");
        for (own, keep) in [
            (&before.allowed_listen_ports, &after.allowed_listen_ports),
            (&before.allowed_listen_processes, &after.allowed_listen_processes),
            (&before.allowed_suid, &after.allowed_suid),
            (&before.allowed_pam_modules, &after.allowed_pam_modules),
            (&before.ignore_rules, &after.ignore_rules),
            (&before.ignore_evidence_containing, &after.ignore_evidence_containing),
            (&before.ignore_findings, &after.ignore_findings),
        ] {
            assert!(own.iter().all(|entry| keep.contains(entry)), "{what}: an entry of the owner's was lost");
        }
        assert_eq!(before.approved_findings, after.approved_findings, "{what}: the approvals are the owner's");
        // the text keeps its comments
        if index == 2 {
            assert!(fs::read_to_string(&path).expect("read").contains("# my comments stay"));
        }
        // a backup was made when something was added
        if matches!(first, Update::Added { .. }) {
            assert!(dir.path().join("whitelist.toml.bak").exists(), "{what}: no backup");
        }
    }
}

#[test]
fn what_the_owner_removed_from_the_defaults_does_not_come_back_in_any_version() {
    for (what, text) in VERSIONS {
        if text.is_empty() {
            continue;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("whitelist.toml");
        fs::write(&path, text).expect("write");
        // the first update offers every default once (an older version wrote no record) ...
        update_file(&path).expect("update");
        // ... the owner then removes one, and no later update brings it back
        let kept = fs::read_to_string(&path).expect("read").replace("\"firefox-esr\",", "");
        fs::write(&path, &kept).expect("write");
        assert_eq!(update_file(&path).expect("again"), Update::UpToDate, "{what}");
        assert!(
            !Config::load(&path).expect("load").allowed_listen_processes.iter().any(|p| p == "firefox-esr")
                || text.contains("firefox-esr"),
            "{what}: a removed default came back"
        );
    }
}

/// The defaults are written once, in `src/config/defaults.rs`. The example that the package ships
/// (`packaging/whitelist.toml`) is a copy of them with comments, and it is checked here, not kept by
/// hand: if the two differ the test says which settings, and
/// `cargo test --test checks -- --ignored config_versions::refresh_the_shipped_example` writes the example again
/// from the defaults (the comments and the layout of the file stay).
#[test]
fn the_shipped_example_says_the_same_as_the_defaults() {
    let example = fs::read_to_string("packaging/whitelist.toml").expect("example");
    let shipped: Config = toml::from_str(&example).expect("the example loads");
    let changes = scanner::config::whitelist_changes(&Config::default(), &shipped);
    let wrong: Vec<String> = changes
        .hidden_now
        .iter()
        .map(|e| format!("the example has, the defaults do not: {e}"))
        .chain(changes.shown_again.iter().map(|e| format!("the defaults have, the example does not: {e}")))
        .chain(changes.settings.iter().map(|e| format!("a setting differs: {e}")))
        .collect();
    assert!(wrong.is_empty(), "packaging/whitelist.toml is not the defaults:\n{}", wrong.join("\n"));
}

#[test]
#[ignore = "writes packaging/whitelist.toml from the defaults; run it by hand after changing them"]
fn refresh_the_shipped_example() {
    let example = fs::read_to_string("packaging/whitelist.toml").expect("example");
    let fresh = scanner::config_update::edited_whitelist(Some(&example), &Config::default(), "").expect("edited");
    fs::write("packaging/whitelist.toml", fresh).expect("write");
}
