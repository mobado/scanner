//! What debsums cannot see is not a thousand "missing" findings, and a changed kernel module is
//! still Critical. Made-up debsums output; nothing is run.

use scanner::external_tools::{parse_debsums, settle_missing};
use scanner::Severity;

const RUNNING: &str = "7.1.13+deb13-amd64";

fn missing(path: &str, package: &str) -> String {
    format!("debsums: missing file {path} (from {package} package)")
}

fn settle(stdout: &str, stderr: &str, all: &[(&str, usize)]) -> (Vec<scanner::finding::Finding>, Vec<String>) {
    settle_missing(
        parse_debsums(stdout, stderr),
        RUNNING,
        &|package| all.iter().find(|(name, _)| *name == package).map(|(_, count)| *count),
        &|_| false,
    )
}

#[test]
fn the_files_of_the_kernel_that_runs_are_not_missing_they_were_not_seen() {
    let package = format!("linux-modules-{RUNNING}");
    let stderr: Vec<String> =
        (0..300).map(|i| missing(&format!("/usr/lib/modules/{RUNNING}/kernel/crypto/m{i}.ko.xz"), &package)).collect();
    let (found, said) = settle("/etc/hostname\n", &stderr.join("\n"), &[]);
    // the one changed file is still there, and no missing one
    assert_eq!(found.len(), 1, "{:?}", found.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert_eq!(found[0].rule, "EXT-DEBSUMS-CHANGED");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(
        said[0].contains("NOT CHECKED") && said[0].contains("300 file(s)") && said[0].contains(RUNNING),
        "{said:?}"
    );
    assert!(said[0].contains("could not be seen"), "{said:?}");
}

#[test]
fn another_kernel_that_is_installed_but_does_not_run_is_judged_as_before() {
    let stderr = missing("/usr/lib/modules/6.12.0-amd64/kernel/x.ko.xz", "linux-modules-6.12.0-amd64");
    let (found, said) = settle("", &stderr, &[]);
    assert_eq!(found.len(), 1, "a module that is really gone is still a finding");
    assert_eq!(found[0].rule, "EXT-DEBSUMS-MISSING");
    assert!(said.is_empty());
}

#[test]
fn nearly_all_the_files_of_a_package_missing_is_not_seeing_them() {
    let stderr: Vec<String> = (0..50).map(|i| missing(&format!("/opt/big/f{i}"), "big")).collect();
    let (found, said) = settle("", &stderr.join("\n"), &[("big", 50)]);
    assert!(found.is_empty(), "{}", found.len());
    assert_eq!(said.len(), 1);
    assert!(said[0].contains("the package big"), "{said:?}");
    // a few missing files of a big package (removed documentation) stay findings
    let stderr: Vec<String> = (0..12).map(|i| missing(&format!("/usr/share/doc/p/f{i}"), "p")).collect();
    let (found, said) = settle("", &stderr.join("\n"), &[("p", 400)]);
    assert_eq!(found.len(), 12);
    assert!(said.is_empty());
    // a small package that is gone entirely is too small to be sure: findings, as before
    let stderr: Vec<String> = (0..3).map(|i| missing(&format!("/usr/bin/t{i}"), "tiny")).collect();
    assert_eq!(settle("", &stderr.join("\n"), &[("tiny", 3)]).0.len(), 3);
    // when the package's size is not known nothing is guessed
    let stderr: Vec<String> = (0..30).map(|i| missing(&format!("/usr/bin/u{i}"), "unknown")).collect();
    assert_eq!(settle("", &stderr.join("\n"), &[]).0.len(), 30);
}

#[test]
fn a_changed_kernel_module_is_critical_whatever_else_is_missing() {
    let path = format!("/usr/lib/modules/{RUNNING}/kernel/drivers/net/e1000e.ko.xz");
    let package = format!("linux-modules-{RUNNING}");
    let mut stderr: Vec<String> =
        (0..40).map(|i| missing(&format!("/usr/lib/modules/{RUNNING}/kernel/crypto/m{i}.ko.xz"), &package)).collect();
    stderr.push(format!("debsums: changed file {path} (from {package} package)"));
    let (found, said) = settle("", &stderr.join("\n"), &[]);
    assert_eq!(found.len(), 1);
    assert_eq!((found[0].rule.as_str(), found[0].severity), ("EXT-DEBSUMS-CHANGED", Severity::Critical));
    assert!(found[0].title.contains("e1000e.ko.xz"));
    assert_eq!(said.len(), 1);
}

#[test]
fn a_file_the_scanner_sees_is_gone_is_a_finding_even_where_debsums_is_not_believed() {
    let gone_module = format!("/usr/lib/modules/{RUNNING}/kernel/crypto/m1.ko.xz");
    let package = format!("linux-modules-{RUNNING}");
    let stderr: Vec<String> =
        (0..300).map(|i| missing(&format!("/usr/lib/modules/{RUNNING}/kernel/crypto/m{i}.ko.xz"), &package)).collect();
    let (found, said) =
        settle_missing(parse_debsums("", &stderr.join("\n")), RUNNING, &|_| None, &|path| path == gone_module);
    assert_eq!(found.len(), 1, "{:?}", found.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(found[0].title.contains(&gone_module));
    assert!(said[0].contains("299 file(s)"), "{said:?}");
}

#[test]
fn a_file_is_seen_to_be_gone_only_where_its_folder_can_be_seen() {
    use scanner::external_tools::seen_to_be_gone;
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    std::fs::create_dir_all(root.join("usr/bin")).expect("mkdir");
    std::fs::write(root.join("usr/bin/other"), "x").expect("write");
    std::fs::create_dir_all(root.join("boot")).expect("mkdir");
    let sys = scanner::SysRoot::new(root);
    // removed from a folder that is there and holds other things
    assert!(seen_to_be_gone(&sys, "/usr/bin/sudo"));
    // a folder of its own removed with it
    assert!(seen_to_be_gone(&sys, "/usr/bin/tool.d/inner/file"));
    // an empty folder: a file system that is not mounted, or one a sandbox hides
    assert!(!seen_to_be_gone(&sys, "/boot/vmlinuz-6.12"));
    assert!(!seen_to_be_gone(&sys, "/boot/efi/EFI/debian/grubx64.efi"));
    // it is there
    assert!(!seen_to_be_gone(&sys, "/usr/bin/other"));
}
