//! A change made in the window starts from the whitelist file as it is now, and the window's own
//! configuration changes only when the file has been saved.

use scanner::config::Config;
use scanner::helper::{change_file, Request};
use std::fs;
use std::os::unix::fs::PermissionsExt;

fn hide() -> Request {
    Request::HideRule { rule: "NET-INTERP-CONN".into(), confirm_rule_id: None }
}

#[test]
fn a_change_that_cannot_be_saved_leaves_the_configuration_as_it_was() {
    let dir = tempfile::tempdir().expect("tempdir");
    let folder = dir.path().join("closed");
    fs::create_dir(&folder).expect("mkdir");
    let path = folder.join("whitelist.toml");
    fs::write(&path, "").expect("write");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o500)).expect("chmod");
    let mut cfg = Config::default();
    let done = change_file(&hide(), &path, &mut cfg, "");
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o700)).expect("chmod");
    if done.is_ok() {
        return; // root writes anywhere
    }
    assert!(cfg.ignore_rules.is_empty(), "nothing was saved, so nothing may be hidden: {:?}", cfg.ignore_rules);
}

#[test]
fn what_was_edited_by_hand_is_still_there_after_a_change() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("whitelist.toml");
    // the window loaded its configuration before this line was added by hand
    let mut cfg = Config::default();
    fs::write(&path, "# mine\nallowed_systemd_units = [\"mine.service\"]\n").expect("write");
    change_file(&hide(), &path, &mut cfg, "").expect("saved");
    let saved = scanner::config::load_whitelist(&path).expect("loads");
    assert_eq!(saved.allowed_systemd_units, ["mine.service"]);
    assert_eq!(saved.ignore_rules, ["NET-INTERP-CONN"]);
    assert_eq!(cfg.allowed_systemd_units, ["mine.service"], "the window goes on with what the file says");
    assert!(fs::read_to_string(&path).expect("read").contains("# mine"));
}

#[test]
fn a_file_that_cannot_be_read_as_a_whitelist_is_left_alone() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("whitelist.toml");
    fs::write(&path, "allowed_listen_ports = [\n").expect("write");
    let mut cfg = Config::default();
    assert!(change_file(&hide(), &path, &mut cfg, "").is_err());
    assert_eq!(fs::read_to_string(&path).expect("read"), "allowed_listen_ports = [\n");
    assert!(cfg.ignore_rules.is_empty());
}
