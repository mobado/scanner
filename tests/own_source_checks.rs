//! The source that scanner's own package sets up is not "outside Debian" news, but only exactly
//! that one, signed by the unchanged key the installed package ships.

use md5::{Digest, Md5};
use scanner::config::Config;
use scanner::{run_scan, ModuleId, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

const KEY: &str = "/usr/share/keyrings/scanner-archive-keyring.gpg";
const SOURCES: &str = "/etc/apt/sources.list.d/scanner.sources";
const SHIPPED: &str = include_str!("../packaging/deb/scanner.sources");
const PUBLIC_KEY: &[u8] = include_bytes!("../packaging/deb/scanner-archive-keyring.gpg");

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5(content: &[u8]) -> String {
    Md5::digest(content).iter().map(|b| format!("{b:02x}")).collect()
}

/// The installed scanner package, as dpkg records it.
fn installed(root: &Path) {
    write(root, KEY, PUBLIC_KEY);
    write(root, SOURCES, SHIPPED);
    write(root, "/var/lib/dpkg/info/scanner.list", format!("{KEY}\n{SOURCES}\n"));
    write(root, "/var/lib/dpkg/info/scanner.md5sums", format!("{}  {}\n", md5(PUBLIC_KEY), &KEY[1..]));
    write(root, "/var/lib/dpkg/status", format!("Package: scanner\nStatus: install ok installed\nVersion: 0.27.0-1\nConffiles:\n {SOURCES} {}\n\n", md5(SHIPPED.as_bytes())));
}

/// The titles of the findings about software sources and keys.
fn about_sources(root: &Path) -> Vec<String> {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    report.findings.iter().filter(|f| f.rule.starts_with("PERS-APT-")).map(|f| format!("{} {}", f.rule, f.title)).collect()
}

fn third_party(found: &[String]) -> bool {
    found.iter().any(|f| f.starts_with("PERS-APT-THIRDPARTY"))
}

#[test]
fn the_packages_own_source_and_key_are_no_news() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    installed(root);
    assert_eq!(about_sources(root), Vec::<String>::new());
    // switched off by the person, or written in the one-line form
    write(root, SOURCES, format!("{SHIPPED}Enabled: no\n"));
    assert_eq!(about_sources(root), Vec::<String>::new());
    fs::remove_file(root.join(&SOURCES[1..])).expect("remove");
    write(root, "/etc/apt/sources.list.d/scanner.list", format!("deb [arch=amd64 signed-by={KEY}] https://mobado.github.io/scanner/ stable main\n"));
    assert_eq!(about_sources(root), Vec::<String>::new());
}

#[test]
fn anything_else_on_github_pages_is_still_a_source_outside_debian() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    installed(root);
    let other_key = "Signed-By: /etc/apt/keyrings/other.gpg";
    for changed in [
        SHIPPED.replace("mobado.github.io/scanner", "someone.github.io/scanner"),
        SHIPPED.replace("mobado.github.io/scanner", "mobado.github.io/another"),
        SHIPPED.replace("https://", "http://"),
        SHIPPED.replace(&format!("Signed-By: {KEY}"), other_key),
        SHIPPED.replace(&format!("Signed-By: {KEY}"), &format!("Signed-By: {KEY} /etc/apt/keyrings/other.gpg")),
        SHIPPED.replace(&format!("Signed-By: {KEY}\n"), ""),
        format!("{SHIPPED}Check-Valid-Until: no\n"),
        format!("{SHIPPED}Trusted: yes\n"),
    ] {
        write(root, SOURCES, &changed);
        assert!(third_party(&about_sources(root)), "{changed}");
    }
    write(root, SOURCES, SHIPPED);
    write(root, "/etc/apt/sources.list.d/more.list", format!("deb [signed-by={KEY} trusted=yes] https://mobado.github.io/scanner stable main\n"));
    assert!(third_party(&about_sources(root)));
}

#[test]
fn the_key_has_to_be_the_one_the_installed_package_ships() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    installed(root);
    write(root, KEY, b"another key");
    assert!(third_party(&about_sources(root)));
    // a link to a key somewhere else
    fs::remove_file(root.join(&KEY[1..])).expect("remove");
    write(root, "/home/anna/key.gpg", PUBLIC_KEY);
    symlink("/home/anna/key.gpg", root.join(&KEY[1..])).expect("link");
    assert!(third_party(&about_sources(root)));
    // the same files put there by hand, with no package
    installed_by_hand(root);
    let found = about_sources(root);
    assert!(third_party(&found) && found.iter().any(|f| f.starts_with("PERS-APT-KEY")), "{found:?}");
}

fn installed_by_hand(root: &Path) {
    fs::remove_file(root.join(&KEY[1..])).expect("remove");
    write(root, KEY, PUBLIC_KEY);
    for record in ["list", "md5sums"] {
        fs::remove_file(root.join(format!("var/lib/dpkg/info/scanner.{record}"))).expect("remove");
    }
    write(root, "/var/lib/dpkg/info/dpkg.list", "/usr/bin/dpkg\n");
    write(root, "/var/lib/dpkg/status", "Package: dpkg\nStatus: install ok installed\nVersion: 1\n\n");
}
