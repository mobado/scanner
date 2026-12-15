//! A firewall switched on since the baseline: one Info finding, and ufw's own rules are not "new".

use scanner::baseline::{self, Baseline};
use scanner::config::Config;
use scanner::modules::firewall::packaged_rules;
use scanner::modules::ScanCtx;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

const DEFAULTS: [&str; 3] = [
    "incoming ip filter ufw-before-input: -i lo -j ACCEPT",
    "incoming ip filter ufw-before-input: -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
    "incoming ip6 filter ufw6-before-input: -p ipv6-icmp -j ACCEPT",
];

fn report() -> scanner::report::Report {
    let dir = tempfile::tempdir().expect("tempdir");
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {})
}

fn ufw_turned_on(extra: &[&str]) -> Vec<(String, Severity)> {
    let mut report = report();
    report.inventory.boot.insert("firewall".into(), "off".into());
    report.inventory.firewall_rules = Some(Vec::new());
    let base = Baseline::from_report(&report);
    let mut now = report.inventory.clone();
    now.boot.insert("firewall".into(), "on".into());
    let mut rules: Vec<String> = DEFAULTS.iter().map(|r| r.to_string()).collect();
    now.firewall_packaged = Some(rules.clone());
    rules.extend(extra.iter().map(|r| r.to_string()));
    now.firewall_rules = Some(rules);
    baseline::compare(&base, &now, &report.modules)
        .0
        .into_iter()
        .filter(|f| f.rule.starts_with("BASE-FIREWALL"))
        .map(|f| (f.rule, f.severity))
        .collect()
}

#[test]
fn ufw_with_its_standard_rules_is_only_an_info() {
    assert_eq!(ufw_turned_on(&[]), [("BASE-FIREWALL-ON".to_string(), Severity::Info)]);
}

#[test]
fn a_rule_of_ones_own_is_still_reported() {
    let found = ufw_turned_on(&["incoming ip filter ufw-user-input: tcp dport 8080 -j ACCEPT"]);
    assert!(found.contains(&("BASE-FIREWALL-ON".to_string(), Severity::Info)), "{found:?}");
    assert!(found.contains(&("BASE-FIREWALL-RULE".to_string(), Severity::Medium)), "{found:?}");
}

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5(text: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn only_files_that_are_as_the_package_ships_them_give_packaged_rules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let (v4, v6) = ("*filter\n:ufw-before-input - [0:0]\nCOMMIT\n", "*filter\n:ufw6-before-input - [0:0]\nCOMMIT\n");
    write(root, "/etc/ufw/before.rules", v4);
    write(root, "/etc/ufw/before6.rules", v6);
    write(root, "/var/lib/dpkg/info/ufw.list", "/etc/ufw/before.rules\n/etc/ufw/before6.rules\n");
    write(
        root,
        "/var/lib/dpkg/status",
        &format!(
            "Package: ufw\nStatus: install ok installed\nConffiles:\n /etc/ufw/before.rules {}\n /etc/ufw/before6.rules {}\n\n",
            md5(v4),
            md5(v6)
        ),
    );
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    let mut all: BTreeSet<String> = DEFAULTS.iter().map(|r| r.to_string()).collect();
    all.insert("incoming ip filter ufw-user-input: tcp dport 22 -j ACCEPT".into());
    let packaged = packaged_rules(&ctx, &all).expect("unchanged files");
    assert_eq!(packaged.len(), 3, "{packaged:?}");
    assert!(!packaged.iter().any(|r| r.contains("ufw-user-input")));
    // an edited before.rules makes everything count
    write(root, "/etc/ufw/before.rules", "*filter\n-A ufw-before-input -j ACCEPT\nCOMMIT\n");
    assert!(packaged_rules(&ctx, &all).is_none());
}
