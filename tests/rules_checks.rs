//! The rule registry (src/rules.rs): the rule tables of docs/CHECKS.md, built into the program.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::rules::{self, Rule, UNHIDEABLE};
use scanner::Severity;
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

#[test]
fn ids_suffixes_and_prefixes_of_a_table_are_registered() {
    let table = "\
| `NET-REVSHELL` | **Critical** | a shell on a connection |
| `PERS-SSH-COMMAND` / `-ENV` | High/Medium | ssh settings |
| `KERN-EBPF` / `KERN-EBPF-PINNED` | Medium/Low | eBPF |
| `PERS-SSHD-*` | Medium | sshd settings |
| `DESK-X` | Info | worth knowing |
| not a rule row |
";
    let parsed = rules::parse(table);
    let ids: Vec<&str> = parsed.iter().map(|r| r.id.as_str()).collect();
    // a suffix replaces the last part of the id before it, and only that reading is registered
    assert_eq!(
        ids,
        ["NET-REVSHELL", "PERS-SSH-COMMAND", "PERS-SSH-ENV", "KERN-EBPF", "KERN-EBPF-PINNED", "PERS-SSHD-*", "DESK-X"]
    );
    assert_eq!(
        parsed[0],
        Rule { id: "NET-REVSHELL".into(), levels: "**Critical**".into(), serious: true, most: Severity::Critical }
    );
    let most: Vec<Severity> = parsed.iter().map(|r| r.most).collect();
    use Severity::*;
    assert_eq!(most, [Critical, High, High, Medium, Medium, Medium, Info]);
    assert!(!parsed[3].serious && parsed[1].serious);
}

#[test]
fn no_finding_goes_beyond_its_rules_level_unnoticed() {
    let at = |rule: &str, severity| Finding::new(severity, "test", rule, "t");
    // INT-CLOCK is registered as Medium/Low
    assert_eq!(rules::most("INT-CLOCK"), Some(Severity::Medium));
    assert!(rules::within("INT-CLOCK", Severity::Medium) && !rules::within("INT-CLOCK", Severity::High));
    assert!(!rules::within("NO-SUCH-RULE", Severity::Info), "an unregistered rule has no bound");
    let beyond = rules::beyond(&[
        at("INT-CLOCK", Severity::Low),
        at("INT-CLOCK", Severity::High),
        at("NO-SUCH-RULE", Severity::Low),
    ]);
    assert_eq!(beyond, ["INT-CLOCK (High, registered at most Medium)", "NO-SUCH-RULE (Low, not registered)"]);
    // turning the rule off hides what is within its level, never what goes beyond it
    let cfg = Config { ignore_rules: vec!["INT-CLOCK".into()], ..Config::default() };
    assert!(!cfg.judge(&mut at("INT-CLOCK", Severity::Medium)), "hidden as the table says");
    let mut above = at("INT-CLOCK", Severity::High);
    assert!(cfg.judge(&mut above) && above.severity == Severity::High, "a High finding of a Medium rule is shown");
}

#[test]
fn every_level_column_names_its_highest_level() {
    // "Medium+" or a level column without a level would leave the bound to guesswork
    for rule in rules::all() {
        assert!(!rule.levels.contains('+'), "{}: write the highest level out: {}", rule.id, rule.levels);
        assert!(
            ["Critical", "High", "Medium", "Low", "Info"].iter().any(|l| rule.levels.contains(l)),
            "{}: no level in {:?}",
            rule.id,
            rule.levels
        );
    }
}

#[test]
fn every_registered_rule_is_one_the_source_writes() {
    fn files(dir: &Path, out: &mut String) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push_str(&fs::read_to_string(&path).expect("read"));
            }
        }
    }
    let mut source = String::new();
    files(Path::new("src"), &mut source);
    // each id as a whole string literal; a family, as the start of one
    let missing: BTreeSet<&str> = rules::all()
        .iter()
        .map(|r| r.id.as_str())
        .filter(|id| match id.strip_suffix('*') {
            Some(prefix) => !source.contains(&format!("\"{prefix}")),
            None => !source.contains(&format!("\"{id}\"")),
        })
        .collect();
    assert!(missing.is_empty(), "registered in docs/CHECKS.md but never written in src/: {missing:?}");
}

#[test]
fn the_built_in_registry_answers_for_every_rule() {
    assert!(rules::all().len() > 200, "{}", rules::all().len());
    assert!(rules::known("NET-REVSHELL") && rules::known("PERS-SSHD-ROOT-LOGIN"));
    assert!(!rules::known("NO-SUCH-RULE"));
    assert!(rules::can_be_serious("NET-REVSHELL") && !rules::can_be_serious("INT-CLOCK"));
    // the rules about whitelist changes are registered, and cannot be hidden
    for id in UNHIDEABLE {
        assert!(rules::known(id) && !rules::can_be_hidden(id), "{id}");
    }
    assert!(rules::can_be_hidden("INT-CLOCK"));
}
