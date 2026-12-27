//! An older baseline that lacks parts is completed from a clean scan as root that saw them: each
//! part that is added is named, in the same order every time, and what was recorded already stays.
//! Made-up reports and a temporary folder; nothing on the real system is read or changed.

use scanner::autobaseline::{auto_save_to, AutoBaseline};
use scanner::baseline::Baseline;
use scanner::modules::net_proc::Connection;
use scanner::report::Report;
use std::collections::BTreeMap;

fn table(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
}

fn list(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| s.to_string()).collect()
}

fn listener(process: &str, exe: Option<&str>) -> Connection {
    Connection {
        proto: "tcp".into(),
        local_addr: "0.0.0.0".into(),
        local_port: 22,
        remote_addr: "0.0.0.0".into(),
        remote_port: 0,
        state: "LISTEN".into(),
        listening: true,
        uid: 0,
        inode: 1,
        pid: Some(10),
        process: Some(process.into()),
        cmdline: None,
        exe: exe.map(str::to_string),
    }
}

/// A clean scan as root that ran `modules` and saw every part a baseline records.
fn scan(modules: &[&str]) -> Report {
    let mut r = Report { scan_root: "/".into(), running_as_root: true, ..Report::default() };
    r.modules = list(modules);
    let inv = &mut r.inventory;
    inv.connections = vec![listener("sshd", Some("/usr/sbin/sshd"))];
    inv.persistence_files = table(&[("/etc/crontab", "c1"), ("/home/a/.config/autostart/x.desktop", "d1")]);
    inv.firewall_rules = Some(list(&["accept tcp 22"]));
    inv.capabilities = Some(table(&[("/usr/bin/ping", "cap_net_raw")]));
    inv.home_programs = Some(table(&[("/home/a/bin/tool", "ELF sha256 t")]));
    inv.enabled_units = Some(table(&[("/etc/systemd/system/multi-user.target.wants/a.service", "/usr/lib/a.service")]));
    inv.shell_addons = Some(list(&["/home/a: gnome x@y"]));
    inv.local_programs = Some(table(&[("/usr/local/bin/x", "script")]));
    inv.boot = table(&[("efi_file /boot/efi/EFI/debian/grubx64.efi", "g1"), ("firewall", "on")]);
    inv.installed_packages = Some(list(&["base-files 13 amd64", "tool 2 amd64"]));
    inv.package_sums = Some(table(&[("base-files:amd64", "s1+d1+t1"), ("tool:amd64", "s2+d2+t2")]));
    inv.ssh_keys = Some(list(&["/root/.ssh/authorized_keys ssh-ed25519 AAA k"]));
    inv.editor_plugins = Some(list(&["/home/a/.local/share/JetBrains/IdeaIC/plugin-x"]));
    inv.local_packages = Some(list(&["tool"]));
    inv.addons = Some(list(&["default: a@b A"]));
    inv.peripherals = Some(list(&["usb keyboard 1:2"]));
    inv.bluetooth = Some(list(&["00:11 phone"]));
    r.finalize();
    r
}

/// A baseline of an older version that recorded only what `keep` names.
fn older(path: &std::path::Path, modules: &[&str], keep: impl Fn(&mut Baseline)) {
    let mut base = Baseline::from_report(&scan(&["persistence"]));
    base.scanner_version = "0.40.0".into();
    base.modules = list(modules);
    base.suid.clear();
    base.listeners = vec![scanner::baseline::ListenerKey {
        proto: "tcp".into(),
        port: 22,
        process: "sshd".into(),
        exe: String::new(),
        reach: String::new(),
    }];
    base.persistence_files = table(&[("/etc/crontab", "c1")]);
    base.firewall_rules = None;
    base.capabilities = None;
    base.home_programs = None;
    base.enabled_units = None;
    base.shell_addons = None;
    base.local_programs = None;
    base.boot = BTreeMap::new();
    base.installed_packages = None;
    base.package_sums = None;
    base.accounts.clear();
    base.ssh_keys = None;
    base.editor_plugins = None;
    base.local_packages = None;
    base.addons = None;
    base.peripherals = None;
    base.bluetooth = None;
    base.desktop = None;
    keep(&mut base);
    base.save(path).expect("save");
}

fn added(made: AutoBaseline) -> Vec<String> {
    match made {
        AutoBaseline::Completed(_, added) => added,
        other => panic!("{other:?}"),
    }
}

#[test]
fn every_part_an_older_baseline_lacks_is_added_and_named_in_order() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    older(&path, &["persistence"], |base| {
        base.package_sums = Some(table(&[("base-files:amd64", "s1")]));
    });
    let made = auto_save_to(
        &scan(&["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session", "integrity"]),
        &path,
    );
    assert_eq!(
        added(made),
        list(&[
            "net_proc",
            "proc_audit",
            "fs_perms",
            "desktop_session",
            "the firewall rules",
            "the capabilities of files",
            "the programs in home folders",
            "the switched-on units",
            "the desktop's own add-ons",
            "the programs in /usr/local",
            "the boot files built on this computer",
            "the installed packages",
            "the file lists, debconf scripts and triggers to the package fingerprints",
            "the SSH keys",
            "the editor extensions",
            "the packages from outside the sources",
            "the firewall state",
            "the browser add-ons",
            "the connected hardware",
            "the Bluetooth devices",
        ])
    );
    let base = Baseline::load(&path).expect("load");
    assert_eq!(base.modules, list(&["persistence", "net_proc", "proc_audit", "fs_perms", "desktop_session"]));
    assert_eq!(base.scanner_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(base.listeners.len(), 1);
    assert_eq!(base.listeners[0].exe, "/usr/sbin/sshd");
    assert_eq!(base.package_sums, Some(table(&[("base-files:amd64", "s1+d1+t1")])));
    assert_eq!(base.boot.get("firewall").map(String::as_str), Some("on"));
    // a desktop file that a baseline with persistence would have recorded already is new, not known
    assert!(!base.persistence_files.contains_key("/home/a/.config/autostart/x.desktop"));
    assert_eq!(base.installed_packages, Some(list(&["base-files 13 amd64", "tool 2 amd64"])));
}

#[test]
fn the_boot_settings_and_the_package_fingerprints_are_added_when_they_were_never_recorded() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    older(&path, &["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session"], |base| {
        base.installed_packages = Some(list(&["base-files 13 amd64", "tool 1 amd64"]));
        base.editor_plugins = Some(list(&[]));
    });
    let made = auto_save_to(&scan(&["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session"]), &path);
    let names = added(made);
    for part in [
        "the program paths of listening ports",
        "the package fingerprints",
        "the boot settings",
        "the JetBrains plugins",
    ] {
        assert!(names.iter().any(|n| n == part), "{part}: {names:?}");
    }
    let base = Baseline::load(&path).expect("load");
    // only the package still at the version the baseline recorded
    assert_eq!(base.package_sums, Some(table(&[("base-files:amd64", "s1+d1+t1")])));
    assert!(base.modules.iter().any(|m| m == "kernel"));
    // the port recorded without its program's path has it now
    assert_eq!(base.listeners.iter().map(|l| l.exe.as_str()).collect::<Vec<_>>(), ["/usr/sbin/sshd"]);
    assert_eq!(base.editor_plugins, Some(list(&["/home/a/.local/share/JetBrains/IdeaIC/plugin-x"])));
}

#[test]
fn a_baseline_that_lacks_nothing_is_only_brought_to_this_version() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    let all = ["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session"];
    let report = scan(&all);
    let mut base = Baseline::from_report(&report);
    base.scanner_version = "0.40.0".into();
    base.save(&path).expect("save");
    let made = auto_save_to(&report, &path);
    assert!(matches!(made, AutoBaseline::NotNeeded), "{made:?}");
    assert_eq!(Baseline::load(&path).expect("load").scanner_version, env!("CARGO_PKG_VERSION"));
}
