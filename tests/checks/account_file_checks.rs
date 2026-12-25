//! `/etc/passwd` and `/etc/group` read as the system reads them: glibc takes blanks and a sign
//! before an id, four fields and blanks before a line, where the scanner wanted seven fields and a
//! strict number. Each line below was tried with `getent` and Python's `pwd`/`grp` on Debian 13
//! (glibc 2.41), on a file mounted over the real one in a namespace of its own.

use scanner::account_lines::{group_line, passwd_line, Line};
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

/// Each line and the UID glibc gives it (`None`: glibc leaves the line out).
const PASSWD: &[(&str, Option<u32>)] = &[
    ("a1:x: 0:0::/root:/bin/bash", Some(0)),
    ("a2:x:-0:0::/root:/bin/bash", Some(0)),
    ("a3:x:0: 0::/root:/bin/bash", Some(0)),
    ("a4:x:0:0::/root", Some(0)),
    ("a5:x:0:0", Some(0)),
    ("a6:x:0", None),
    ("a7:x:+0:0::/root:/bin/bash", Some(0)),
    ("a8:x:\t0:0::/root:/bin/bash", Some(0)),
    ("a9:x:0x0:0::/root:/bin/bash", None),
    ("b1:x:4294967296:0::/root:/bin/bash", None),
    ("b2:x:0 :0::/root:/bin/bash", None),
    ("b3:x:00:0::/root:/bin/bash", Some(0)),
    ("b4:x:-1:0::/root:/bin/bash", None),
    ("b5:x::0::/root:/bin/bash", None),
    ("b6:x:0:0::/root:/bin/bash:extra:more", Some(0)),
    (" b7:x:0:0::/root:/bin/bash", Some(0)),
    ("\tb8:x:0:0::/root:/bin/bash", Some(0)),
    ("b9:x:0:0:", Some(0)),
    ("c1:x:0:-0::/root:/bin/bash", Some(0)),
    ("c2:x:- 0:0::/root:/bin/bash", None),
    ("c3:x:18446744073709551616:0::/root:/bin/bash", None),
    ("c4:x:4294967295:0::/root:/bin/bash", Some(4294967295)),
    ("c5:x:+-0:0::/root:/bin/bash", None),
    ("d1:x:1000x:0::/root:/bin/bash", None),
    ("d2:x:0:abc::/root:/bin/bash", None),
    ("d4:x:0:", None),
    ("d5:x:0:0:::", Some(0)),
    ("e5:x:0\r:0::/:/bin/sh", None),
    ("e8:x:00000000000000000000000000:0::/:/bin/sh", Some(0)),
    ("+evil", Some(0)),
    ("-bad", Some(0)),
    ("+p1:x::::/:/bin/sh", Some(0)),
    ("+p2:x", None),
    ("+p4:x:5", None),
    ("+p5:x:5:", None),
    ("anna:x:1000:1000:Anna:/home/anna:/bin/bash", Some(1000)),
];

#[test]
fn each_passwd_line_has_the_uid_glibc_gives_it() {
    for (line, uid) in PASSWD {
        let got = match passwd_line(line) {
            Line::Entry(e) => Some(e.uid),
            _ => None,
        };
        assert_eq!(got, *uid, "{line:?}");
    }
    for line in ["", "   ", "#c7:x:0:0::/root:/bin/bash", " #c8:x:0:0::/root:/bin/bash"] {
        assert!(matches!(passwd_line(line), Line::Nothing), "{line:?}");
    }
    // the shell is the rest of the line, a carriage return included
    let Line::Entry(e) = passwd_line("b6:x:0:0::/root:/bin/bash:extra:more") else { panic!() };
    assert_eq!(e.shell, "/bin/bash:extra:more");
    let Line::Entry(e) = passwd_line("e4:x:0:0::/root:/bin/sh\r") else { panic!() };
    assert_eq!(e.shell, "/bin/sh\r");
}

#[test]
fn each_group_line_has_the_gid_and_members_glibc_gives_it() {
    for (line, want) in [
        ("sudo:x:27:anna", Some((27, vec!["anna"]))),
        ("g1:x: 0:anna", Some((0, vec!["anna"]))),
        (" g2:x:0:anna", Some((0, vec!["anna"]))),
        ("g3:x:0", Some((0, vec![]))),
        ("g4:x:-0:anna, bo", Some((0, vec!["anna", "bo"]))),
        ("g5:x::anna", None),
        ("g6:x:0:anna:bo", Some((0, vec!["anna:bo"]))),
        ("g7:x:4294967296:anna", None),
        ("+", Some((0, vec![]))),
        ("g9:x:0:anna,,bo,", Some((0, vec!["anna", "bo"]))),
        ("h1:x:0 :anna", None),
        ("h2:x", None),
        ("\th3:x:+0: anna", Some((0, vec!["anna"]))),
        ("k1:x:0:anna ,bo ", Some((0, vec!["anna ", "bo "]))),
        ("k2:x:0: , anna\t,\tbo", Some((0, vec!["anna\t", "bo"]))),
        ("+q1:x:", None),
        ("+q2:x::a", Some((0, vec!["a"]))),
        ("-q3", Some((0, vec![]))),
    ] {
        let got = match group_line(line) {
            Line::Entry(e) => Some((e.gid, e.members)),
            _ => None,
        };
        assert_eq!(got, want, "{line:?}");
    }
}

#[test]
fn an_extra_root_account_in_any_spelling_the_system_takes_is_critical() {
    // 0.40.64 missed each: it wanted seven fields and a strict number
    for line in [
        "evil:x: 0:0::/root:/bin/bash",
        "evil:x:-0:0::/root:/bin/bash",
        "evil:x:0: 0::/root:/bin/bash",
        "evil:x:0:0::/root",
        "evil:x:0:0",
        " evil:x:0:0::/root:/bin/bash",
        "evil:x:+0:0::/root:/bin/bash",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/passwd", &format!("root:x:0:0:root:/root:/bin/bash\n{line}\n"));
        let report = scan(dir.path());
        let found = report.findings.iter().find(|f| f.rule == "PERS-UID0");
        assert!(found.is_some_and(|f| f.severity == Severity::Critical && f.title.contains("evil")), "{line:?}");
    }
}

#[test]
fn a_line_the_system_leaves_out_is_low_and_a_clean_file_gives_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nevil:x:0x0:0::/root:/bin/bash\n");
    write(dir.path(), "/etc/group", "root:x:0:\nsudo:x: 27x:anna\n");
    let report = scan(dir.path());
    let unread: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-ACCOUNT-LINE").collect();
    assert_eq!(unread.len(), 2, "{unread:?}");
    assert!(unread.iter().all(|f| f.severity == Severity::Low));
    assert!(!report.findings.iter().any(|f| f.rule == "PERS-UID0"));
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/passwd",
        "root:x:0:0:root:/root:/bin/bash\n# a comment\n\nanna:x:1000:1000::/home/anna:/bin/bash\n",
    );
    write(dir.path(), "/etc/group", "root:x:0:\nsudo:x:27:anna\n");
    let report = scan(dir.path());
    assert!(!report.findings.iter().any(|f| f.rule == "PERS-ACCOUNT-LINE" || f.rule == "PERS-UID0"));
}

#[test]
fn a_group_line_the_system_takes_gives_its_members_their_rights() {
    // `sudox:x: 0:anna` is the root group under another name, and a blank before `sudo` hides nothing
    for group in ["root:x:0:\nsudox:x: 0:anna\n", "root:x:0:\n sudo:x:27:anna\n"] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
        write(dir.path(), "/etc/group", group);
        let report = scan(dir.path());
        let anna = report.inventory.accounts.iter().find(|a| a.name == "anna").expect("anna");
        assert!(!anna.groups.is_empty(), "{group:?}: {anna:?}");
    }
}

/// The PERS-EMPTY-PASSWORD and PERS-PASSWD-HASH findings: (rule, severity, evidence).
fn password_findings(passwd: &str, shadow: &str) -> Vec<(String, Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/passwd", passwd);
    write(dir.path(), "/etc/shadow", shadow);
    scan(dir.path())
        .findings
        .into_iter()
        .filter(|f| f.rule == "PERS-EMPTY-PASSWORD" || f.rule == "PERS-PASSWD-HASH")
        .map(|f| (f.rule, f.severity, format!("{} {} {}", f.title, f.evidence, f.description)))
        .collect()
}

#[test]
fn an_empty_or_written_out_password_in_passwd_is_found_and_never_shown() {
    let root = "root:x:0:0:root:/root:/bin/bash\n";
    let shadow = "root:$y$j9T$abc:19000:0:99999:7:::\n";
    // `su anna2` from another user let in without a password (no line in shadow)
    let empty = password_findings(&format!("{root}anna2::1777:1777::/tmp:/bin/bash\n"), shadow);
    assert!(
        empty.iter().any(|(r, s, t)| r == "PERS-EMPTY-PASSWORD" && *s == Severity::High && t.contains("anna2")),
        "{empty:?}"
    );
    let root_empty = password_findings(&format!("{root}toor::0:0::/root:/bin/bash\n"), shadow);
    assert!(
        root_empty.iter().any(|(r, s, _)| r == "PERS-EMPTY-PASSWORD" && *s == Severity::Critical),
        "{root_empty:?}"
    );
    // a hash written in passwd itself: Medium, and the value is not shown
    let hash = password_findings(&format!("{root}anna3:$6$salt$secrethash:1778:1778::/home/anna3:/bin/bash\n"), shadow);
    assert!(
        hash.iter().any(|(r, s, t)| r == "PERS-PASSWD-HASH" && *s == Severity::Medium && t.contains("anna3")),
        "{hash:?}"
    );
    assert!(!hash.iter().any(|(_, _, t)| t.contains("secrethash") || t.contains("$6$")), "{hash:?}");
    // an empty field in shadow is Critical for UID 0
    let shadow_root = password_findings(root, "root::19000:0:99999:7:::\n");
    assert!(
        shadow_root.iter().any(|(r, s, _)| r == "PERS-EMPTY-PASSWORD" && *s == Severity::Critical),
        "{shadow_root:?}"
    );
    // x, * and ! are no password in passwd
    let quiet = password_findings(
        &format!("{root}daemon:*:1:1::/usr/sbin:/usr/sbin/nologin\nlocked:!:1001:1001::/home/l:/bin/bash\nl2:!$6$x:1002:1002::/:/bin/sh\n"),
        shadow,
    );
    assert_eq!(quiet, [], "{quiet:?}");
}
