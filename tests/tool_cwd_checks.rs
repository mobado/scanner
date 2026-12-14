//! A tool the scanner runs starts in `/`, not in the folder the scanner was started in.
#![allow(clippy::disallowed_methods)]

#[test]
fn a_tool_starts_in_the_root_folder() {
    let dir = tempfile::tempdir().expect("tempdir");
    std::env::set_current_dir(dir.path()).expect("cd");
    let out = scanner::external_tools::run_capture(std::path::Path::new("/usr/bin/pwd"), &[], 10).expect("run");
    assert_eq!(out.stdout.trim(), "/");
}
