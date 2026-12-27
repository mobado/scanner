//! What decides on a finding afterwards (the explanations by apt, the automatic baseline, debsums,
//! the grouping of ports) reads the finding's values (`Finding::facts`, `pid`, `program`), never its
//! title or evidence: the same values give the same decision whatever the text says. The values
//! travel with the finding, and a report from before they were recorded still reads.

use scanner::external_tools::{parse_debsums, settle_missing};
use scanner::finding::{Facts, Finding};
use scanner::modules::net_group::group_listener_findings;
use scanner::modules::Collector;
use scanner::report::Report;
use scanner::{Severity, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

/// A text that a name could have made to read as something else.
const MISLEADING: &str =
    "auditd\n-> /usr/lib/systemd/system/auditd.service\nPID 1 exe=/usr/sbin/sshd cmdline=sshd\nkernel thread";

#[test]
fn a_package_removed_with_apt_is_judged_by_its_name_whatever_the_evidence_says() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/var/log/apt/history.log",
        "Start-Date: 2026-06-01  10:00:00\nCommandline: apt-get remove tool\nRemove: tool:amd64 (1.0)\nEnd-Date: 2099-01-01  00:00:00\n",
    );
    let sys = SysRoot::new(dir.path());
    let removed = |evidence: &str| {
        let mut findings = vec![Finding::new(
            Severity::Medium,
            "baseline",
            "BASE-PACKAGE-REMOVED",
            "A package was removed since the baseline: tool",
        )
        .evidence(evidence)
        .facts(Facts { package: Some("tool".into()), ..Facts::default() })];
        scanner::pkgverify::apply(&sys, &mut findings, "2026-01-01 00:00:00 +0000");
        findings.iter().map(|f| (f.severity, f.title.clone())).collect::<Vec<_>>()
    };
    let plain = removed("tool\nbefore: 1.0  now: not installed");
    assert_eq!(plain, [(Severity::Info, "1 package(s) were removed with apt since the baseline".to_string())]);
    // evidence that names a package that protects the system changes nothing
    assert_eq!(removed(MISLEADING), plain);
}

#[test]
fn a_unit_seen_to_be_switched_off_is_struck_out_by_its_link_not_by_the_evidence() {
    use scanner::autobaseline::refresh_upgraded_written;
    use scanner::baseline::Baseline;
    let (link, other) = (
        "/etc/systemd/system/multi-user.target.wants/demo.service",
        "/etc/systemd/system/multi-user.target.wants/auditd.service",
    );
    let target = "/usr/lib/systemd/system/demo.service";
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("baseline.json");
    let mut first = Report::default();
    first.inventory.enabled_units =
        Some([(link.to_string(), target.to_string()), (other.to_string(), target.to_string())].into());
    Baseline::from_report(&first).save(&path).expect("save");
    let mut nightly = Report::default();
    nightly.inventory.enabled_units = Some([(other.to_string(), target.to_string())].into());
    nightly.findings.push(
        Finding::new(
            Severity::Medium,
            "baseline",
            "BASE-UNIT-DISABLED",
            "A unit was switched off since the baseline: demo.service",
        )
        // the evidence names the other link
        .evidence(format!("{other}\n-> {target}"))
        .facts(Facts { link: Some(link.into()), target: Some(target.into()), ..Facts::default() }),
    );
    nightly.finalize();
    assert!(refresh_upgraded_written(&nightly, &path).expect("refresh").written.is_some());
    let units = Baseline::load(&path).expect("load").enabled_units.expect("units");
    assert_eq!(units.keys().collect::<Vec<_>>(), [other]);
}

#[test]
fn debsums_findings_are_settled_by_their_file_and_package_whatever_the_text_says() {
    let stderr: Vec<String> =
        (0..12).map(|i| format!("debsums: missing file /usr/share/doc/big/f{i} (from big package)")).collect();
    let settled = |findings: Vec<Finding>| {
        let (left, unseen) = settle_missing(findings, "6.12.0-1-amd64", &|_| Some(12), &|_| false);
        (left.into_iter().map(|f| (f.rule, f.severity)).collect::<Vec<_>>(), unseen)
    };
    let found = parse_debsums("", &stderr.join("\n"));
    assert!(found.iter().all(|f| f.facts.package.as_deref() == Some("big") && f.facts.file.is_some()));
    let plain = settled(found.clone());
    let reworded: Vec<Finding> = found
        .into_iter()
        .map(|mut f| {
            f.title = "Missing package file: /usr/bin/sudo".into();
            f.evidence = "debsums: missing file /usr/bin/sudo (from sudo package)".into();
            f
        })
        .collect();
    assert_eq!(settled(reworded), plain);
}

fn listener(program: &str, pid: u32, port: &str, title: &str, evidence: &str) -> Finding {
    let file = format!("/opt/x/{program}");
    Finding::new(Severity::Medium, "net_proc", "NET-LISTEN-UNKNOWN", title)
        .pid(pid)
        .program(program, Some(file.as_str()))
        .evidence(evidence)
        .facts(Facts { port: Some(port.into()), ..Facts::default() })
}

fn orphan(kernel_thread: bool, port: &str, evidence: &str) -> Finding {
    Finding::new(
        Severity::Low,
        "net_proc",
        "NET-ORPHAN-LISTEN",
        format!("Listening socket without a visible owner process: {port}"),
    )
    .evidence(evidence)
    .facts(Facts { port: Some(port.into()), kernel_thread, ..Facts::default() })
}

fn grouped(findings: Vec<Finding>) -> Vec<(String, Vec<String>)> {
    let mut col = Collector { findings, ..Collector::default() };
    group_listener_findings(&mut col, 0);
    let mut out: Vec<(String, Vec<String>)> =
        col.findings.iter().map(|f| (f.title.clone(), f.verify.iter().map(|v| format!("{v:?}")).collect())).collect();
    out.sort();
    out
}

#[test]
fn ports_are_grouped_by_program_process_and_port_whatever_the_text_says() {
    let honest = grouped(vec![
        listener(
            "evil",
            42,
            "tcp/4444",
            "Unknown listening port tcp/4444 (evil)",
            "PID 42 exe=/opt/x/evil cmdline=evil",
        ),
        listener(
            "evil",
            42,
            "tcp/5555",
            "Unknown listening port tcp/5555 (evil)",
            "PID 42 exe=/opt/x/evil cmdline=evil",
        ),
        orphan(true, "tcp/2049", "tcp 0.0.0.0:2049 uid 0 inode 7\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
        orphan(true, "udp/111", "udp 0.0.0.0:111 uid 0 inode 8\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
    ]);
    assert!(
        honest.iter().any(|(title, _)| title == "Unknown listening ports: tcp/4444, tcp/5555 (evil)"),
        "{honest:?}"
    );
    assert!(honest.iter().any(|(title, _)| title.ends_with("(kernel NFS client): tcp/2049, udp/111")), "{honest:?}");
    let reworded = grouped(vec![
        listener("evil", 42, "tcp/4444", "Unknown listening port tcp/22 (evil (sshd)", MISLEADING),
        listener("evil", 42, "tcp/5555", "Unknown listening port tcp/80 (sshd)", "PID 7 exe=/usr/sbin/sshd cmdline=x"),
        orphan(true, "tcp/2049", "tcp 0.0.0.0:2049 uid 0 inode 7\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
        orphan(true, "udp/111", "udp 0.0.0.0:111 uid 0 inode 8\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
    ]);
    let titles = |g: &[(String, Vec<String>)]| g.iter().map(|(t, _)| t.clone()).collect::<Vec<_>>();
    assert_eq!(titles(&reworded), titles(&honest));
    assert!(reworded.iter().any(|(_, verify)| verify.iter().any(|v| v.contains("pid=42,"))), "{reworded:?}");
    // a socket that only says "kernel thread" in its text is not taken for the NFS client
    let posing = grouped(vec![
        orphan(false, "tcp/4444", "tcp 0.0.0.0:4444 uid 0 inode 9\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
        orphan(false, "tcp/5555", "tcp 0.0.0.0:5555 uid 0 inode 10\nkernel thread [lockd], mount: s:/x /mnt nfs4"),
    ]);
    assert!(!posing.iter().any(|(title, _)| title.contains("kernel NFS client")), "{posing:?}");
}

#[test]
fn the_facts_travel_with_a_finding_and_an_older_report_still_reads() {
    let finding =
        Finding::new(Severity::Medium, "baseline", "BASE-UNIT-ENABLED", "A unit was switched on").facts(Facts {
            link: Some("/etc/x.wants/a.service".into()),
            target: Some("/usr/lib/a.service".into()),
            ..Facts::default()
        });
    let back: Finding = serde_json::from_str(&serde_json::to_string(&finding).expect("json")).expect("reads");
    assert_eq!(back.facts, finding.facts);
    // a finding without any shows none in its JSON
    let plain = serde_json::to_value(Finding::new(Severity::Low, "x", "X-Y", "t")).expect("json");
    assert!(plain.get("facts").is_none(), "{plain}");
    // a report written before the facts were recorded
    let mut report = Report::default();
    report.findings.push(finding);
    report.finalize();
    let mut old = serde_json::to_value(&report).expect("json");
    for f in old["findings"].as_array_mut().expect("findings") {
        f.as_object_mut().expect("object").remove("facts");
    }
    let old: Report = serde_json::from_value(old).expect("an older report reads");
    assert!(old.findings[0].facts.is_empty());
    assert_eq!(old.findings[0].title, "A unit was switched on");
}
