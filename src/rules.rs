//! The rule registry: every rule the scanner can report, in one place.
//!
//! The rule tables of `docs/CHECKS.md` are the registry. The file is built into the program, so
//! the documentation and the program cannot disagree about which rules exist. Each table row
//! names one or more rule ids, the levels a finding of the rule can have, and what it means:
//!
//! ```text
//! | `ID` / `-SUFFIX` / `OTHER-ID` | level | meaning |
//! ```
//!
//! A suffix replaces the last part of the full id before it: `PERS-SSH-COMMAND` / `-ENV` is
//! `PERS-SSH-ENV`. A rule whose id adds a part is written out in full. An id ending in `*` stands
//! for every rule with that prefix.
//!
//! The level column decides how far a rule's findings may go: [`most`] is the highest level it
//! names. That bound is enforced where it matters, not only documented:
//!
//! * a finding above its rule's bound is never hidden by turning the rule off (`ignore_rules`, see
//!   [`within`]): a rule that can be hidden with one click hides nothing more severe than its table
//!   says;
//! * every scan checks each finding against it ([`beyond`]); in debug builds, which every test
//!   runs, a finding above its bound stops the test, so no fixture can produce one unnoticed.
//!
//! Tests check that every rule id written in the source is registered here
//! (`tests/helper_checks.rs`), and that every registered id is one the source writes
//! (`tests/rules_checks.rs`). Use this module to ask about a rule:
//!
//! * [`known`]: is it a rule of the scanner?
//! * [`can_be_serious`]: can its findings be High or Critical? Hiding such a rule from the window
//!   needs its id typed by the person.
//! * [`can_be_hidden`]: may the whitelist hide it at all? Not the rules in [`UNHIDEABLE`].

use crate::finding::Severity;
use std::sync::OnceLock;

/// One rule (or a family of rules, when `id` ends in `*`) of `docs/CHECKS.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The rule id, such as `NET-REVSHELL`, or a prefix ending in `*`.
    pub id: String,
    /// The levels its findings can have, as the table writes them (`High/Medium`).
    pub levels: String,
    /// Whether one of those levels is High or Critical.
    pub serious: bool,
    /// The highest of those levels: no finding of the rule may be more severe.
    pub most: Severity,
}

/// Rules that report changes to what the scanner hides or compares with. The whitelist cannot
/// hide them, so a change cannot silence its own report.
pub const UNHIDEABLE: [&str; 5] = [
    "CFG-WHITELIST-CHANGED",
    "CFG-BASELINE-CHANGED",
    "CFG-WATCH-UNSAFE",
    "CFG-WHITELIST-BROKEN",
    "CFG-WHITELIST-WINDOW-SERIOUS",
];

/// Every registered rule, in the order of `docs/CHECKS.md`.
pub fn all() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| parse(include_str!("../docs/CHECKS.md")))
}

/// The registered rules that match `id`: the rule itself and the prefixes that cover it.
pub fn matching(id: &str) -> impl Iterator<Item = &'static Rule> + '_ {
    all().iter().filter(move |rule| match rule.id.strip_suffix('*') {
        Some(prefix) => id.starts_with(prefix),
        None => rule.id == id,
    })
}

/// Is `id` a rule of the scanner?
pub fn known(id: &str) -> bool {
    matching(id).next().is_some()
}

/// Can findings of `id` be High or Critical?
pub fn can_be_serious(id: &str) -> bool {
    matching(id).any(|rule| rule.serious)
}

/// The highest level a finding of `id` may have: the highest of its registered rows. `None` for a
/// rule that is not registered.
pub fn most(id: &str) -> Option<Severity> {
    matching(id).map(|rule| rule.most).max()
}

/// Is `severity` within what rule `id` is registered for? Never for an unregistered rule.
pub fn within(id: &str, severity: Severity) -> bool {
    most(id).is_some_and(|most| severity <= most)
}

/// Findings more severe than their rule is registered for (or of no registered rule), each as
/// "RULE (level, registered at most level)". A scan notes them; debug builds stop on them.
pub fn beyond<'f>(findings: impl IntoIterator<Item = &'f crate::finding::Finding>) -> Vec<String> {
    findings
        .into_iter()
        .filter(|f| !within(&f.rule, f.severity))
        .map(|f| match most(&f.rule) {
            Some(most) => format!("{} ({:?}, registered at most {most:?})", f.rule, f.severity),
            None => format!("{} ({:?}, not registered)", f.rule, f.severity),
        })
        .collect()
}

/// The highest level named in a table's level column (`High–Low`, `**Critical**`, `Medium / Low`).
fn highest(levels: &str) -> Severity {
    [Severity::Critical, Severity::High, Severity::Medium, Severity::Low]
        .into_iter()
        .find(|level| levels.contains(&format!("{level:?}")))
        .unwrap_or(Severity::Info)
}

/// May the whitelist hide findings of `id`? Not those in [`UNHIDEABLE`].
pub fn can_be_hidden(id: &str) -> bool {
    !UNHIDEABLE.contains(&id)
}

/// The rules of the tables in `text` (the format described in the module documentation).
pub fn parse(text: &str) -> Vec<Rule> {
    let mut out = Vec::new();
    for line in text.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').collect();
        let (Some(names), Some(levels)) = (cells.get(1), cells.get(2)) else { continue };
        let levels = levels.trim().to_string();
        let most = highest(&levels);
        let serious = most >= Severity::High;
        // the last full id in this row, for the suffixes after it
        let mut last: Option<String> = None;
        // the ids are the parts between backquotes
        for (i, part) in names.split('`').enumerate() {
            if i % 2 == 0 {
                continue;
            }
            let id = match (part.strip_prefix('-'), &last) {
                (Some(suffix), Some(full)) => match full.rsplit_once('-') {
                    Some((stem, _)) => format!("{stem}-{suffix}"),
                    None => continue,
                },
                (Some(_), None) => continue,
                (None, _) => part.to_string(),
            };
            {
                let shaped = id.split('-').count() >= 2
                    && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'*');
                if shaped {
                    if !part.starts_with('-') {
                        last = Some(id.clone());
                    }
                    out.push(Rule { id, levels: levels.clone(), serious, most });
                }
            }
        }
    }
    out
}
