//! The long functions that were split by what they do stay split: no function of these files is longer
//! than the limit. A function that does several things one after the other is a function for each, with
//! its inputs and outputs named, so that a change to one rule is a change to one place. Add a file to
//! the list when it has been split.

use std::fs;

/// The longest function of each file, in lines (a limit is lowered as the long ones that are left are split).
const LIMITS: [(&str, usize); 6] = [
    ("src/baseline/compare.rs", 200),
    ("src/modules/proc_audit.rs", 160),
    ("src/modules/persistence/systemd.rs", 140),
    ("src/modules/correlate/mod.rs", 140),
    ("src/modules/net_proc/mod.rs", 130),
    ("src/scan.rs", 130),
];

fn longest(text: &str) -> Vec<(usize, String)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i];
        let trimmed = line.trim_start();
        let is_fn = ["fn ", "pub fn ", "pub(crate) fn ", "pub(super) fn "].iter().any(|p| trimmed.starts_with(p));
        if is_fn {
            let indent = &line[..line.len() - trimmed.len()];
            let mut j = i;
            while j < lines.len() && lines[j] != format!("{indent}}}") {
                j += 1;
            }
            found.push((j - i + 1, trimmed.split('(').next().unwrap_or("").to_string()));
        }
        i += 1;
    }
    found
}

#[test]
fn the_functions_of_the_split_files_are_short() {
    for (file, limit) in LIMITS {
        let text = fs::read_to_string(file).expect("source");
        let too_long: Vec<String> = longest(&text)
            .into_iter()
            .filter(|(n, _)| *n > limit)
            .map(|(n, name)| format!("{name}: {n} lines"))
            .collect();
        assert!(too_long.is_empty(), "{file} has functions over {limit} lines: {too_long:?}");
    }
}
