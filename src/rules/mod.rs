//! The rule registry: every rule the scanner can report, in one place, in code.
//!
//! The registry is the table in `table.rs`: each rule by its exact id, with the highest level a
//! finding of it may have. Nothing is read from the documentation when the program runs: a misspelt
//! word or a changed layout in `docs/CHECKS.md` cannot change what the program does. Instead a test
//! (`tests/checks/rules_checks.rs`) reads `docs/CHECKS.md` and fails when it and the table differ: a rule
//! that is in one and not in the other, or with another highest level. Whether a rule may be hidden
//! at all is written here too ([`UNHIDEABLE`]).
//!
//! The highest level decides how far a rule's findings may go ([`most`]). That bound is enforced where
//! it matters, not only documented:
//!
//! * a finding above its rule's bound is never hidden by turning the rule off (`ignore_rules`, see
//!   [`within`]): a rule that can be hidden with one click hides nothing more severe than its table
//!   says;
//! * every scan checks each finding against it ([`beyond`]); in debug builds, which every test
//!   runs, a finding above its bound stops the test, so no fixture can produce one unnoticed.
//!
//! A rule id is known only if it is in the table, as written: there are no families that cover
//! every id with a prefix, so a misspelt id is not a rule that can be hidden. Tests check that every
//! rule id written in the source is in the table (`tests/checks/helper_checks.rs`) and that every id in the
//! table is one the source writes (`tests/checks/rules_checks.rs`). Ask this module about a rule:
//!
//! * [`known`]: is it a rule of the scanner?
//! * [`can_be_serious`]: can its findings be High or Critical? Hiding such a rule from the window
//!   needs its id typed by the person.
//! * [`can_be_hidden`]: may the whitelist hide it at all? Not the rules in [`UNHIDEABLE`].

mod table;

use crate::finding::Severity;
use std::sync::OnceLock;

/// One rule of the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    /// The rule id, such as `NET-REVSHELL`.
    pub id: String,
    /// The levels its findings can have, up to the highest, as a word (`High`).
    pub levels: String,
    /// Whether the highest level is High or Critical.
    pub serious: bool,
    /// The highest level: no finding of the rule may be more severe.
    pub most: Severity,
    /// May the whitelist hide its findings at all? Not those in [`UNHIDEABLE`].
    pub hideable: bool,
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

/// Every registered rule, in the order of the table.
pub fn all() -> &'static [Rule] {
    static RULES: OnceLock<Vec<Rule>> = OnceLock::new();
    RULES.get_or_init(|| {
        table::TABLE
            .iter()
            .map(|(id, most)| Rule {
                id: id.to_string(),
                levels: format!("{most:?}"),
                serious: *most >= Severity::High,
                most: *most,
                hideable: !UNHIDEABLE.contains(id),
            })
            .collect()
    })
}

/// The registered rule with exactly this id.
pub fn rule(id: &str) -> Option<&'static Rule> {
    static INDEX: OnceLock<std::collections::HashMap<&'static str, &'static Rule>> = OnceLock::new();
    INDEX.get_or_init(|| all().iter().map(|r| (r.id.as_str(), r)).collect()).get(id).copied()
}

/// Is `id` a rule of the scanner? Exactly: an id that only starts like one is not.
pub fn known(id: &str) -> bool {
    rule(id).is_some()
}

/// Can findings of `id` be High or Critical?
pub fn can_be_serious(id: &str) -> bool {
    rule(id).is_some_and(|rule| rule.serious)
}

/// The highest level a finding of `id` may have. `None` for a rule that is not registered.
pub fn most(id: &str) -> Option<Severity> {
    rule(id).map(|rule| rule.most)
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

/// One row's rule as `docs/CHECKS.md` writes it: only the tests read the documentation, to check it
/// against the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Documented {
    /// The id as the row writes it; an id ending in `*` stands for every id with that start.
    pub id: String,
    /// The levels as the table writes them (`High/Medium`).
    pub levels: String,
    /// The highest of them.
    pub most: Severity,
}

/// The rules of the tables of `docs/CHECKS.md` in `text`, each row as it is written there:
///
/// ```text
/// | `ID` / `-SUFFIX` / `OTHER-ID` | level | meaning |
/// ```
///
/// A suffix replaces the last part of the full id before it: `PERS-SSH-COMMAND` / `-ENV` is
/// `PERS-SSH-ENV`. A row for a family ends its id in `*`.
pub fn documented(text: &str) -> Vec<Documented> {
    let mut out = Vec::new();
    for line in text.lines().filter(|line| line.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').collect();
        let (Some(names), Some(levels)) = (cells.get(1), cells.get(2)) else { continue };
        let levels = levels.trim().to_string();
        let most = highest(&levels);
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
                    out.push(Documented { id, levels: levels.clone(), most });
                }
            }
        }
    }
    out
}
