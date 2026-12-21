//! The rule registry (src/rules/): the table in code, and the check that docs/CHECKS.md says the same.

use scanner::config::Config;
use scanner::finding::Finding;
use scanner::rules::{self, Documented, UNHIDEABLE};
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
    let parsed = rules::documented(table);
    let ids: Vec<&str> = parsed.iter().map(|r| r.id.as_str()).collect();
    // a suffix replaces the last part of the id before it, and only that reading is registered
    assert_eq!(
        ids,
        ["NET-REVSHELL", "PERS-SSH-COMMAND", "PERS-SSH-ENV", "KERN-EBPF", "KERN-EBPF-PINNED", "PERS-SSHD-*", "DESK-X"]
    );
    assert_eq!(
        parsed[0],
        Documented { id: "NET-REVSHELL".into(), levels: "**Critical**".into(), most: Severity::Critical }
    );
    let most: Vec<Severity> = parsed.iter().map(|r| r.most).collect();
    use Severity::*;
    assert_eq!(most, [Critical, High, High, Medium, Medium, Medium, Info]);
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
    let missing: BTreeSet<&str> =
        rules::all().iter().map(|r| r.id.as_str()).filter(|id| !source.contains(&format!("\"{id}\""))).collect();
    assert!(missing.is_empty(), "registered in docs/CHECKS.md but never written in src/: {missing:?}");
}

#[test]
fn the_built_in_registry_answers_for_every_rule() {
    assert!(rules::all().len() > 200, "{}", rules::all().len());
    assert!(rules::known("NET-REVSHELL") && rules::known("PERS-SSHD-ROOTLOGIN"));
    assert!(!rules::known("PERS-SSHD-ROOT-LOGIN"), "a family does not make every id with its start a rule");
    assert!(!rules::known("NO-SUCH-RULE"));
    assert!(rules::can_be_serious("NET-REVSHELL") && !rules::can_be_serious("INT-CLOCK"));
    // the rules about whitelist changes are registered, and cannot be hidden
    for id in UNHIDEABLE {
        assert!(rules::known(id) && !rules::can_be_hidden(id), "{id}");
    }
    assert!(rules::can_be_hidden("INT-CLOCK"));
}

#[test]
fn similar_rules_have_consistent_levels() {
    let most = |id: &str| rules::most(id).unwrap_or_else(|| panic!("{id} is not registered"));
    // the same finding made by two modules has the same ceiling in both
    for (a, b) in [
        ("PERS-ENV-INJECT", "PROC-ENV-INJECT"),
        ("PERS-ENV-PROXY", "PROC-ENV-PROXY"),
        ("PERS-SSH-ENV", "PROC-ENV-INJECT"),
    ] {
        if a == "PERS-SSH-ENV" {
            // different settings, but both put a variable in front of what runs: neither may be a
            // lesser matter than the other's ceiling
            assert!(most(a) >= Severity::High && most(b) >= Severity::High, "{a} / {b}");
        } else {
            assert_eq!(most(a), most(b), "{a} and {b} are the same finding from two modules");
        }
    }
    // something new since the baseline is at least as serious as the same thing changed, and
    // something gone no more than something new
    for stem in ["BASE-LOCAL-PROGRAM", "BASE-HOME-PROGRAM", "BASE-PERSIST", "BASE-SUID", "BASE-BOOT-ENTRY"] {
        let (new, changed) = (format!("{stem}-NEW"), format!("{stem}-CHANGED"));
        if rules::known(&new) && rules::known(&changed) {
            assert!(most(&new) >= most(&changed), "{new} must not be lower than {changed}");
        }
    }
    for stem in ["BASE-SUID", "BASE-ACCOUNT", "BASE-PERSIST"] {
        let (new, removed) = (format!("{stem}-NEW"), format!("{stem}-REMOVED"));
        assert!(most(&removed) <= most(&new), "{removed} must not be higher than {new}");
    }
    // a change to the whitelist or the baseline is always High: not lower, and (since the code is
    // bound by it) never higher
    for id in UNHIDEABLE {
        assert_eq!(most(id), Severity::High, "{id}");
    }
    // a world-writable thing is at least High wherever the scanner looks for it
    for id in ["FS-WORLD-WRITABLE", "FS-SUID-WRITABLE", "PERS-PYTHON-WRITABLE"] {
        assert!(most(id) >= Severity::High, "{id}");
    }
    // failed logins are never more than Medium: they are noise until they add up (the guesses-then-success rule)
    for id in ["AUTH-SSH-FAILED", "AUTH-SUDO-FAILED", "AUTH-SU-FAILED", "AUTH-LOCAL-FAILED", "AUTH-POLKIT-FAILED"] {
        assert!(most(id) <= Severity::Medium, "{id}");
    }
}

/// The documentation and the table say the same: every rule of the table is in `docs/CHECKS.md`, with the
/// same highest level, and every rule that the documentation names (exactly, or by a family such as
/// `PERS-SSHD-*`) is in the table. The program reads only the table; this is what keeps the page honest.
#[test]
fn docs_checks_md_and_the_registry_say_the_same() {
    let docs = rules::documented(&fs::read_to_string("docs/CHECKS.md").expect("docs"));
    let covers = |d: &Documented, id: &str| match d.id.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => d.id == id,
    };
    let mut wrong = Vec::new();
    for rule in rules::all() {
        // the rows that name it: its own row is the one that counts, a family's only when none does
        let own: Vec<&Documented> = docs.iter().filter(|d| d.id == rule.id).collect();
        let named: Vec<&Documented> =
            if own.is_empty() { docs.iter().filter(|d| covers(d, &rule.id)).collect() } else { own };
        match named.iter().map(|d| d.most).max() {
            None => wrong.push(format!("{} is in the registry and not in docs/CHECKS.md", rule.id)),
            Some(most) if most != rule.most => {
                wrong.push(format!("{}: the registry says {:?}, docs/CHECKS.md says {most:?}", rule.id, rule.most))
            }
            Some(_) => {}
        }
    }
    for d in &docs {
        let matches = rules::all().iter().filter(|r| covers(d, &r.id)).count();
        if matches == 0 {
            wrong.push(format!("{} is in docs/CHECKS.md and not in the registry", d.id));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_registry_is_not_read_from_the_documentation_when_the_program_runs() {
    let source = fs::read_to_string("src/rules/mod.rs").expect("source");
    assert!(!source.contains("include_str!"), "the registry reads no document");
    let table = fs::read_to_string("src/rules/table.rs").expect("table");
    assert!(!table.contains("*\""), "no family: every rule has an entry of its own");
    // every id is written exactly once
    let ids: Vec<&rules::Rule> = rules::all().iter().collect();
    let unique: BTreeSet<&str> = ids.iter().map(|r| r.id.as_str()).collect();
    assert_eq!(ids.len(), unique.len(), "an id is in the table twice");
    // what may not be hidden is a property of the entry
    for rule in rules::all() {
        assert_eq!(rule.hideable, !UNHIDEABLE.contains(&rule.id.as_str()), "{}", rule.id);
    }
}
