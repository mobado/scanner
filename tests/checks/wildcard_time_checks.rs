//! Wildcards matched in time in proportion to their length: an `Include` in `~/.ssh/config` names
//! a pattern, and the files it is matched against are a person's own, so a pattern of many `*`
//! against a long name must not take the scan down. The whitelist's globs are matched the same way.

use crate::cpu::{best_of_three, cpu_of};
use scanner::config::{glob_match, Config};
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::time::Duration;

#[test]
fn twenty_stars_against_a_long_name_in_an_ssh_include_take_no_time() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("etc")).expect("mkdir");
    fs::write(root.join("etc/passwd"), "anna:x:1000:1000::/home/anna:/bin/bash\n").expect("passwd");
    fs::create_dir_all(root.join("home/anna/.ssh")).expect("mkdir");
    let pattern = "*a".repeat(20) + "b";
    fs::write(root.join("home/anna/.ssh/config"), format!("Include {pattern}\n")).expect("config");
    fs::write(root.join("home/anna/.ssh").join("a".repeat(250)), "Host x\n").expect("long name");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let (cpu, _) = cpu_of(|| run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {}));
    assert!(cpu < Duration::from_secs(20), "{cpu:?}");
}

#[test]
fn the_whitelists_globs_are_matched_in_linear_time() {
    let text = "a".repeat(255);
    let pattern = "*a".repeat(20) + "b";
    assert!(!glob_match(&pattern, &text));
    let cpu = best_of_three(|| glob_match(&pattern, &text));
    assert!(cpu < Duration::from_millis(1), "{cpu:?}");
    // and still as before: '*' stops at '/', '?' is no wildcard there
    assert!(glob_match("/usr/lib/*/x", "/usr/lib/abc/x"));
    assert!(!glob_match("/usr/lib/*/x", "/usr/lib/a/b/x"));
    assert!(glob_match("/opt/*", "/opt/"));
    assert!(glob_match("*", ""));
    assert!(!glob_match("/opt/*", "/opt/a/b"));
    assert!(glob_match("a*b*c", "aXXbYYc"));
    assert!(!glob_match("a*b*c", "aXXbYY"));
    assert!(glob_match("/x/*.so", "/x/lib.so"));
}
