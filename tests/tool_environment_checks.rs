//! A program the scanner starts gets an empty environment and what the scanner gives it: a variable
//! of the caller (`BASH_ENV`, `LD_PRELOAD`, `PERL5LIB`) does not reach it. This file changes the
//! environment of its own process, so it has one test.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::external_tools::{run_capture, run_with_env, trusted_command};
use std::path::Path;

fn names(output: &str) -> Vec<String> {
    output.lines().filter_map(|l| l.split_once('=').map(|(k, _)| k.to_string())).collect()
}

#[test]
fn a_planted_variable_does_not_reach_a_program_the_scanner_starts() {
    let planted = ["BASH_ENV", "ENV", "LD_PRELOAD", "LD_LIBRARY_PATH", "PERL5LIB", "PERL5OPT", "GZIP", "PYTHONPATH"];
    for name in planted {
        std::env::set_var(name, "/tmp/evil");
    }
    std::env::set_var("SERVICE_RESULT", "exit-code");
    let env = Path::new("/usr/bin/env");
    // the ordinary way: run_capture
    let out = run_capture(env, &[], 10).expect("ran");
    let got = names(&out.stdout);
    for name in planted {
        assert!(!got.iter().any(|g| g == name), "{name} reached the program: {got:?}");
    }
    assert!(got.contains(&"PATH".to_string()) && got.contains(&"LC_ALL".to_string()), "{got:?}");
    // trusted_command, as the helper and the lock folder code start things
    let out = trusted_command("/usr/bin/env").expect("command").output().expect("ran");
    let got = names(&String::from_utf8_lossy(&out.stdout));
    assert!(planted.iter().all(|p| !got.iter().any(|g| g == p)), "{got:?}");
    assert!(!got.contains(&"SERVICE_RESULT".to_string()), "only the alarm program gets it: {got:?}");
    // the alarm program: the service's result and what is added, and nothing planted
    let out = run_with_env(env, &[], &[("NEW_HIGH", "2")], 10).expect("ran");
    let got = names(&out.stdout);
    assert!(got.contains(&"SERVICE_RESULT".to_string()) && got.contains(&"NEW_HIGH".to_string()), "{got:?}");
    assert!(planted.iter().all(|p| !got.iter().any(|g| g == p)), "{got:?}");
}
