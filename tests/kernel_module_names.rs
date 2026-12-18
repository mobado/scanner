//! `allowed_out_of_tree_modules`: a name is that module and no other, `*` makes a pattern.
//! Made-up /proc/modules in a temporary folder.

use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;

fn scan(modules_text: &str, cfg: &Config) -> Vec<String> {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    fs::create_dir_all(root.join("proc")).expect("mkdir");
    fs::write(root.join("proc/modules"), modules_text).expect("write");
    let opts = ScanOptions { modules: vec![ModuleId::Kernel], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), cfg, &opts, &|_| {});
    report.findings.iter().filter(|f| f.rule == "KERN-MODULE-UNTRUSTED").map(|f| f.evidence.clone()).collect()
}

#[test]
fn wl_is_allowed_and_a_module_that_starts_like_it_is_not() {
    let evidence = scan("wl 100 0 - Live 0x0 (POE)\nwlhelper 10 0 - Live 0x0 (OE)\n", &Config::default()).join("\n");
    assert!(evidence.contains("wlhelper"), "{evidence}");
    assert!(
        !evidence.contains("wl (") && !evidence.contains("\nwl "),
        "the real wl driver is still allowed: {evidence}"
    );
}

#[test]
fn patterns_allow_the_family_of_a_driver() {
    let text = "nvidia 1 0 - Live 0x0 (POE)\nnvidia_drm 1 0 - Live 0x0 (POE)\nnvidia_modeset 1 0 - Live 0x0 (POE)\nnvidiafake 1 0 - Live 0x0 (OE)\nvboxdrv 1 0 - Live 0x0 (OE)\nvboxevil 1 0 - Live 0x0 (OE)\n";
    let evidence = scan(text, &Config::default()).join("\n");
    assert!(evidence.contains("nvidiafake") && evidence.contains("vboxevil"), "{evidence}");
    assert!(
        !evidence.contains("nvidia_drm") && !evidence.contains("nvidia_modeset") && !evidence.contains("vboxdrv"),
        "{evidence}"
    );
}

#[test]
fn a_dkms_driver_of_the_default_list_is_allowed() {
    let text = "zfs 1 0 - Live 0x0 (POE)\nspl 1 0 - Live 0x0 (OE)\nv4l2loopback 1 0 - Live 0x0 (OE)\nrtl8852au 1 0 - Live 0x0 (OE)\nrazerkbd 1 0 - Live 0x0 (OE)\n";
    assert!(scan(text, &Config::default()).is_empty());
}

#[test]
fn an_old_prefix_entry_of_the_person_says_how_to_keep_the_old_meaning() {
    let mut cfg = Config::default();
    cfg.allowed_out_of_tree_modules.push("mydriver".into());
    let evidence = scan("mydriver 1 0 - Live 0x0 (OE)\nmydriver_extra 1 0 - Live 0x0 (OE)\n", &cfg).join("\n");
    assert!(evidence.contains("mydriver_extra") && evidence.contains("\"mydriver*\""), "{evidence}");
    assert!(!evidence.contains("\nmydriver (") && !evidence.starts_with("mydriver ("), "{evidence}");
    // and the pattern the hint names does what it says
    cfg.allowed_out_of_tree_modules.push("mydriver*".into());
    assert!(scan("mydriver_extra 1 0 - Live 0x0 (OE)\n", &cfg).is_empty());
}

#[test]
fn case_and_dash_do_not_matter() {
    let cfg = Config { allowed_out_of_tree_modules: vec!["My-Driver".into()], ..Config::default() };
    assert!(scan("my_driver 1 0 - Live 0x0 (OE)\n", &cfg).is_empty());
}
