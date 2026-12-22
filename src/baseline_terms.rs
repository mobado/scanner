//! What the comparison with the baseline (`baseline::compare`) and the package checks of the core
//! (`pkgverify`) share: rule ids, evidence texts, and the units and packages that protect the
//! system. In the core, so that `pkgverify` does not name the baseline built on it.

/// Rule id for packages whose records changed while their version did not.
pub const PACKAGE_REPLACED: &str = "BASE-PACKAGE-REPLACED";

/// Evidence text of such a finding when only the package's file list changed.
pub const ONLY_THE_LIST: &str = "only the list of its files changed";

/// Rule id for a unit enabled since the baseline (pkgverify drops those enabled by an apt install
/// or upgrade).
pub const UNIT_ENABLED: &str = "BASE-UNIT-ENABLED";

/// Rule id for a link of a switched-on unit that the baseline recorded and that is gone now.
pub const UNIT_DISABLED: &str = "BASE-UNIT-DISABLED";

/// Units that protect the system: auditing, AppArmor, firewalls, automatic updates, file checks
/// and the scanner's own nightly scan. Switched off, they are High.
pub const PROTECTING_UNITS: [&str; 14] = [
    "auditd.service",
    "apparmor.service",
    "ufw.service",
    "firewalld.service",
    "nftables.service",
    "netfilter-persistent.service",
    "fail2ban.service",
    "unattended-upgrades.service",
    "apt-daily.timer",
    "apt-daily-upgrade.timer",
    "dailyaidecheck.timer",
    "usbguard.service",
    "scanner-diff.timer",
    "scanner-notify.timer",
];

/// Rule id for a package that the baseline recorded and that is no longer installed.
pub const PACKAGE_REMOVED: &str = "BASE-PACKAGE-REMOVED";

/// Packages that protect the system. Removed, they are High, or Medium when apt removed them.
pub const PROTECTING_PACKAGES: [&str; 14] = [
    "auditd",
    "apparmor",
    "ufw",
    "firewalld",
    "nftables",
    "iptables",
    "fail2ban",
    "aide",
    "aide-common",
    "unattended-upgrades",
    "debsums",
    "rkhunter",
    "chkrootkit",
    "usbguard",
];

/// Is this package (with or without its architecture) one of [`PROTECTING_PACKAGES`]?
pub fn protecting_package(name: &str) -> bool {
    PROTECTING_PACKAGES.contains(&name.split(':').next().unwrap_or(name))
}

/// Rule id for packages not installed as the baseline recorded them. The comparison reports one
/// finding per package; `pkgverify` then drops those that apt explains.
pub const PACKAGE_CHANGED: &str = "BASE-PACKAGE-CHANGED";

/// Evidence text of such a finding that says whether a source offers the package.
pub const FROM_A_SOURCE: &str = "a source offers this package: yes";
