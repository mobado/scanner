//! Some files under /usr/share are obeyed by programs that run as root: a change to one is not one
//! documentation file among others.

use scanner::external_tools::parse_debsums;
use scanner::Severity;

#[test]
fn a_changed_polkit_bus_or_boot_file_is_a_high_finding_of_its_own() {
    let serious = [
        "/usr/share/polkit-1/rules.d/50-default.rules",
        "/usr/share/polkit-1/actions/org.debian.apt.policy",
        "/usr/share/dbus-1/system-services/org.freedesktop.systemd1.service",
        "/usr/share/initramfs-tools/scripts/init-bottom/udev",
    ];
    let documents = [
        "/usr/share/doc/a/README",
        "/usr/share/doc/b/README",
        "/usr/share/themes/x/gtkrc",
        "/usr/share/man/man1/x.1.gz",
    ];
    let out: Vec<&str> = documents.iter().chain(&serious).copied().collect();
    let findings = parse_debsums(&out.join("\n"), "");
    for path in serious {
        let f = findings.iter().find(|f| f.title == format!("Changed package file: {path}"));
        assert_eq!(f.map(|f| f.severity), Some(Severity::High), "{path}");
    }
    let rest = findings.iter().find(|f| f.title.contains("documentation/data files")).expect("folded");
    assert_eq!(rest.severity, Severity::Low);
    assert!(rest.title.starts_with("4 "), "{}", rest.title);
}
