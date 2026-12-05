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
//! A suffix is written two ways in the tables: it replaces the last part of the id before it
//! (`PERS-SSH-COMMAND` / `-ENV` is `PERS-SSH-ENV`) or it is added to it (`KERN-EBPF` /
//! `-PINNED` is `KERN-EBPF-PINNED`); both readings are registered. An id ending in `*` stands for
//! every rule with that prefix.
//!
//! A test (`tests/helper_checks.rs`) checks that every rule id written in the source is
//! registered here. Use this module to ask about a rule:
//!
//! * [`known`]: is it a rule of the scanner?
//! * [`can_be_serious`]: can its findings be High or Critical? Hiding such a rule from the window
//!   needs its id typed by the person.
//! * [`can_be_hidden`]: may the whitelist hide it at all? Not the rules in [`UNHIDEABLE`].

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
}

/// Rules that report changes to what the scanner hides or compares with. The whitelist cannot
/// hide them, so a change cannot silence its own report.
pub const UNHIDEABLE: [&str; 2] = ["CFG-WHITELIST-CHANGED", "CFG-BASELINE-CHANGED"];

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
        let serious = levels.contains("High") || levels.contains("Critical");
        // the last full id in this row, for the suffixes after it
        let mut last: Option<String> = None;
        // the ids are the parts between backquotes
        for (i, part) in names.split('`').enumerate() {
            if i % 2 == 0 {
                continue;
            }
            let ids = match (part.strip_prefix('-'), &last) {
                (Some(suffix), Some(full)) => {
                    let mut both = vec![format!("{full}-{suffix}")];
                    if let Some((stem, _)) = full.rsplit_once('-') {
                        both.push(format!("{stem}-{suffix}"));
                    }
                    both
                }
                (Some(_), None) => continue,
                (None, _) => vec![part.to_string()],
            };
            for id in ids {
                let shaped = id.split('-').count() >= 2
                    && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'*');
                if shaped {
                    if !part.starts_with('-') {
                        last = Some(id.clone());
                    }
                    out.push(Rule { id, levels: levels.clone(), serious });
                }
            }
        }
    }
    out
}
