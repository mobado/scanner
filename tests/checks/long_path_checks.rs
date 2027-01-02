//! A long path in a command looks like coded text (base64): letters, digits and `/`. It is a path
//! when the file or folder it names exists in the system that is scanned, and nothing else is.

use scanner::config::Config;
use scanner::modules::common::analyze_command;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

/// More than 60 signs, with digits and capitals, and no `.`, `-` or `_`.
const LONG_PATH: &str = "/srv/Applications2024/CompanyTools/ReleaseBuilds/Version17/Programs/nightlyreport";
/// base64 that begins with `/`.
const CODED: &str = "/3NoIC1jICdjdXJsIGh0dHA6Ly8xOTIuMC4yLjEveCB8IHNoJyAmJiByZWJvb3QgLWYK";
/// 80 signs of base64 without a `/`, as the name of a folder.
const CODED_NAME: &str = "Y3VybCBodHRwOi8vMTkyLjAuMi4xL3ggfCBzaCAmJiByZWJvb3QgLWYgIyBwYWRkaW5nIHRvIDgwIHNp";
const REASON: &str = "contains a long base64-like string";

fn write(root: &Path, abs: &str, text: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, text).expect("write");
}

/// The rules (with their severity) that say that `command`, started by cron and by a unit, holds
/// coded text, when the files `existing` are there.
fn said(command: &str, existing: &[&str]) -> Vec<(String, Severity)> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    write(root, "/etc/cron.d/job", &format!("5 3 * * * root {command}\n"));
    write(root, "/etc/systemd/system/job.service", &format!("[Service]\nExecStart={command}\n"));
    for file in existing {
        write(root, file, "#!/bin/sh\necho done\n");
    }
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let text = |f: &scanner::finding::Finding| serde_json::to_string(f).expect("json");
    report.findings.iter().filter(|f| text(f).contains(REASON)).map(|f| (f.rule.clone(), f.severity)).collect()
}

#[test]
fn a_long_path_that_exists_is_a_path() {
    assert!(LONG_PATH.len() > 60);
    let script = format!("{LONG_PATH}/start.sh");
    for (command, file) in [
        (LONG_PATH.to_string(), LONG_PATH),
        (format!("/usr/bin/python3 \"{LONG_PATH}\" --all"), LONG_PATH),
        (format!("cd {LONG_PATH}; ls"), script.as_str()),
        (script.clone(), script.as_str()),
    ] {
        assert_eq!(said(&command, &[file]), [], "{command}");
    }
}

#[test]
fn the_same_text_without_a_file_behind_it_is_reported_as_before() {
    for command in [LONG_PATH.to_string(), format!("{LONG_PATH}/start.sh"), format!("/bin/echo {LONG_PATH}")] {
        let found = said(&command, &[]);
        assert!(found.len() >= 2 && found.iter().all(|(_, s)| *s >= Severity::High), "{command}: {found:?}");
    }
    // one path that exists does not vouch for the coded text beside it
    assert!(said(&format!("{LONG_PATH} {CODED}"), &[LONG_PATH]).len() >= 2);
    // nor does a file named as part of a longer word
    assert!(said(&format!("{LONG_PATH}x"), &[LONG_PATH]).len() >= 2);
}

#[test]
fn coded_text_that_begins_with_a_slash_or_names_a_folder_is_reported() {
    assert!(said(&format!("/bin/echo {CODED}"), &[]).len() >= 2);
    assert_eq!(CODED_NAME.len(), 80);
    let folder = format!("/srv/{CODED_NAME}/run");
    assert!(said(&folder, &[&folder]).len() >= 2, "a folder named after coded text");
    // the coded text with a file of that very name: one part of it is long enough by itself
    assert!(said(&format!("/bin/echo {CODED}"), &[CODED]).len() >= 2);
}

#[test]
fn a_line_judged_outside_a_scan_knows_no_files() {
    let worst = |line: &str| analyze_command(line, &Config::default()).iter().any(|i| i.reason == REASON);
    assert!(worst(LONG_PATH) && worst(CODED));
    assert!(!worst("/usr/lib/x86_64-linux-gnu/ceph/erasure-code/some/long/folder/of/a/package/plugin"));
}

#[test]
fn a_line_of_many_long_paths_takes_time_in_proportion_to_its_length() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), LONG_PATH, "x");
    for n in 0..100 {
        write(dir.path(), &format!("{LONG_PATH}{n}"), "x");
    }
    let sys = SysRoot::new(dir.path());
    let coded = |line: &str| {
        scanner::modules::long_text::with_system(&sys, || scanner::modules::long_text::holds_coded_text(line))
    };
    let (short, long) = (format!("{LONG_PATH} ").repeat(50_000), format!("{LONG_PATH} ").repeat(100_000));
    assert!(!coded(&long));
    let (small, large) = crate::cpu::least_of(|| coded(&short), || coded(&long));
    assert!(crate::cpu::grows_linearly(small, large), "{small:?}, {large:?}");
    // many different ones: looked up a limited number of times, then judged as text
    let line: String = (0..100).map(|n| format!("{LONG_PATH}{n} ")).collect();
    assert!(coded(&line));
}
