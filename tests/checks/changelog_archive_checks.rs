//! The change log: the current series in CHANGELOG.md, every older minor version in its own file in
//! docs/changelog/, and no version lost or told twice.

use std::collections::BTreeMap;
use std::fs;

fn headings(text: &str) -> Vec<String> {
    text.lines().filter_map(|l| l.strip_prefix("## ")).map(|h| h.trim().to_string()).collect()
}

fn minor_of(version: &str) -> String {
    version.split('.').take(2).collect::<Vec<_>>().join(".")
}

fn current() -> String {
    let manifest = fs::read_to_string("Cargo.toml").expect("manifest");
    let version =
        manifest.lines().find_map(|l| l.strip_prefix("version = ")).expect("version").trim_matches('"').to_string();
    minor_of(&version)
}

#[test]
fn the_current_series_is_in_the_change_log_and_the_older_ones_each_in_a_file() {
    let current = current();
    let main = headings(&fs::read_to_string("CHANGELOG.md").expect("change log"));
    assert!(!main.is_empty());
    assert!(main.iter().all(|h| minor_of(h) == current), "an older series is left in CHANGELOG.md: {main:?}");
    let mut all: BTreeMap<String, usize> = main.iter().map(|h| (h.clone(), 1)).collect();
    for entry in fs::read_dir("docs/changelog").expect("archive").flatten() {
        let path = entry.path();
        let minor = path.file_stem().expect("name").to_string_lossy().to_string();
        let found = headings(&fs::read_to_string(&path).expect("archive file"));
        assert!(!found.is_empty(), "{}", path.display());
        assert_ne!(minor, current, "the current series is in CHANGELOG.md");
        assert!(found.iter().all(|h| minor_of(h) == minor), "{} holds another series: {found:?}", path.display());
        for h in found {
            *all.entry(h).or_default() += 1;
        }
    }
    let twice: Vec<&String> = all.iter().filter(|(_, n)| **n > 1).map(|(h, _)| h).collect();
    assert!(twice.is_empty(), "told twice: {twice:?}");
    // the first versions are still there
    assert!(all.keys().any(|h| h.starts_with("0.1")), "{:?}", all.keys().take(3).collect::<Vec<_>>());
}

#[test]
fn the_newest_version_is_the_first_heading_of_the_change_log() {
    let main = headings(&fs::read_to_string("CHANGELOG.md").expect("change log"));
    let manifest = fs::read_to_string("Cargo.toml").expect("manifest");
    let version = manifest.lines().find_map(|l| l.strip_prefix("version = ")).expect("version").trim_matches('"');
    assert_eq!(main[0], version, "CHANGELOG.md starts with the version that is built");
}
