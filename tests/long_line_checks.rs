//! A line can be as long as the file it is in (a shell history is read up to 4 MiB), and an ordinary
//! user writes it. The analysis of one line must take time in proportion to its length, so that such
//! a line cannot run the nightly scan into its time limit.

use scanner::config::Config;
use scanner::modules::common::analyze_command;
use std::time::{Duration, Instant};

/// Patterns that a line may repeat, each a trap for a search that starts over at every place.
const PATTERNS: [&str; 12] =
    ["nc ", "nc -", "$(", "<(", "`", "--password ", "-p", "a|", "' ", "\\x", "sh -c ", "curl "];

fn long(pattern: &str) -> String {
    let size: usize = std::env::var("LONG_LINE_KIB").ok().and_then(|v| v.parse().ok()).unwrap_or(4096);
    pattern.repeat(size * 1024 / pattern.len())
}

#[test]
fn a_line_of_4_mib_is_analyzed_in_a_few_seconds() {
    let cfg = Config::default();
    let mut slow = Vec::new();
    for pattern in PATTERNS {
        let line = long(pattern);
        let began = Instant::now();
        analyze_command(&line, &cfg);
        let took = began.elapsed();
        eprintln!("{pattern:?}: {took:?}");
        if took > Duration::from_secs(5) {
            slow.push(format!("{pattern:?}: {took:?}"));
        }
    }
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

#[test]
fn hiding_secrets_in_a_line_of_4_mib_takes_a_few_seconds() {
    let mut slow = Vec::new();
    for pattern in PATTERNS {
        let line = long(pattern);
        let began = Instant::now();
        scanner::redact::text(&line);
        let took = began.elapsed();
        eprintln!("{pattern:?}: {took:?}");
        if took > Duration::from_secs(5) {
            slow.push(format!("{pattern:?}: {took:?}"));
        }
    }
    assert!(slow.is_empty(), "too slow: {slow:?}");
}

#[test]
fn what_is_left_of_a_long_line_is_noted_and_netcat_is_still_found_in_the_part_that_is_analyzed() {
    scanner::cutshort::take_cut_short();
    let line = format!("nc -lvp 4444 -e /bin/sh; {}", "x ".repeat(scanner::modules::common::ANALYZED_LINE));
    let issues = analyze_command(&line, &Config::default());
    assert!(issues.iter().any(|i| i.reason.starts_with("netcat with -e")), "{issues:?}");
    let notes = scanner::cutshort::take_cut_short();
    assert!(notes.iter().any(|n| n.contains("analyzed only in its first 1048576 bytes")), "{notes:?}");
    // a line within the limit leaves no note
    analyze_command("nc -l 4444", &Config::default());
    assert!(scanner::cutshort::take_cut_short().is_empty());
}
