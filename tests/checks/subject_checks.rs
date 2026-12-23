//! What a finding is about: a new subject in a finding with the same name is reported as new, and
//! shows an approved finding again. Made-up files in a temporary folder; nothing on the real system
//! is read or changed, except for processes one test starts itself.
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::config::{approval_mark, Config};
use scanner::nightly::{read_summary, run_alert, write_summary};
use scanner::report::Report;
use scanner::{run_scan, Finding, ModuleId, ScanOptions, Severity, SysRoot};
use std::cell::{Cell, RefCell};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path, module: ModuleId, cfg: &Config) -> Report {
    let opts = ScanOptions { modules: vec![module], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), cfg, &opts, &|_| {})
}

fn one<'a>(report: &'a Report, rule: &str) -> Option<&'a Finding> {
    let mut found = report.findings.iter().filter(|f| f.rule == rule);
    let first = found.next();
    assert!(found.next().is_none(), "more than one {rule}");
    first
}

const HOSTS: &str = "127.0.0.1 localhost\n198.51.100.7 deb.debian.org\n";

#[test]
fn a_second_redirect_in_hosts_is_new() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (root, summary, mark) =
        (dir.path().join("system"), dir.path().join("last-summary"), dir.path().join("state/mark"));
    // one night: scan, summary, alarm (none configured); returns (High, new High)
    let night = |hosts: &str| {
        write(&root, "/etc/hosts", hosts);
        let report = scan(&root, ModuleId::NetProc, &Config::default());
        write_summary(&summary, &report, Some(&mark)).expect("summary");
        run_alert(&dir.path().join("no-alert"), &summary, &mark).expect("alarm");
        let told = read_summary(&summary).expect("summary");
        (told.high, told.new_high)
    };
    assert_eq!(night(HOSTS), (1, 1));
    assert_eq!(night(HOSTS), (1, 0));
    let more = format!("{HOSTS}203.0.113.9 security.debian.org\n");
    assert_eq!(night(&more), (1, 1), "the same title, one more name");
    assert_eq!(night(&more), (1, 0));
    // the same lines written differently, or reordered, are not new
    assert_eq!(night("203.0.113.9   security.debian.org   # x\n198.51.100.7\tdeb.debian.org\n"), (1, 0));
    // the same name redirected elsewhere is
    assert_eq!(night("203.0.113.200 security.debian.org\n198.51.100.7 deb.debian.org\n"), (1, 1));
    // fewer lines are not
    assert_eq!(night(HOSTS), (1, 0));
}

#[test]
fn an_approved_finding_shows_again_with_what_is_new() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/hosts", HOSTS);
    let mut cfg = Config::default();
    let first = scan(root, ModuleId::NetProc, &cfg);
    let finding = one(&first, "NET-HOSTS-OVERRIDE").expect("redirect").clone();
    assert_eq!(finding.subjects, ["deb.debian.org -> 198.51.100.7"]);
    assert!(finding.new_since_approval.is_empty() && finding.approval_mark().is_none());

    cfg.approve(&finding);
    assert!(cfg.ignore_findings.is_empty(), "approved with its contents, not by name");
    // the whitelist, which everyone can read, holds fingerprints only; they survive saving
    let text = cfg.to_toml().expect("toml");
    assert!(
        text.contains("[[approved_findings]]") && text.contains("sha256:") && !text.contains("198.51.100.7"),
        "{text}"
    );
    let cfg: Config = toml::from_str(&text).expect("read back");
    assert!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").is_none());

    write(root, "/etc/hosts", &format!("{HOSTS}203.0.113.9 security.debian.org\n"));
    let report = scan(root, ModuleId::NetProc, &cfg);
    let again = one(&report, "NET-HOSTS-OVERRIDE").expect("shows again");
    assert_eq!(again.new_since_approval, ["security.debian.org -> 203.0.113.9"]);
    assert_eq!(again.approval_mark().as_deref(), Some("1 new since you approved it"));
    for shown in [report.to_text(false), report.to_html()] {
        assert!(shown.contains("1 new since you approved it") && shown.contains("203.0.113.9"), "{shown}");
    }
    let json = serde_json::to_string(&report).expect("json");
    let back: Report = serde_json::from_str(&json).expect("report");
    assert_eq!(one(&back, "NET-HOSTS-OVERRIDE").expect("kept").new_since_approval.len(), 1);

    // approving again covers both, also when one of them disappears and comes back
    let mut cfg = cfg;
    cfg.approve(again);
    assert_eq!(cfg.approved_findings.len(), 1);
    assert!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").is_none());
    write(root, "/etc/hosts", "203.0.113.9 security.debian.org\n");
    assert!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").is_none());
    // none of what was approved is left: it still says what it was about
    write(root, "/etc/hosts", "203.0.113.50 github.com\n");
    let other = scan(root, ModuleId::NetProc, &cfg);
    assert_eq!(one(&other, "NET-HOSTS-OVERRIDE").expect("shows").new_since_approval, ["github.com -> 203.0.113.50"]);
}

#[test]
fn old_whitelist_entries_work_as_before_and_say_what_they_hide() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/hosts", HOSTS);
    let finding =
        one(&scan(root, ModuleId::NetProc, &Config::default()), "NET-HOSTS-OVERRIDE").expect("redirect").clone();
    let mut cfg: Config =
        toml::from_str(&format!("ignore_findings = [\"{}\"]\n", Config::finding_key(&finding))).expect("old whitelist");
    assert!(cfg.approved_findings.is_empty());
    let one_thing = scan(root, ModuleId::NetProc, &cfg);
    assert!(one(&one_thing, "NET-HOSTS-OVERRIDE").is_none());
    // one subject today, but High: a note says so, since the key cannot tell when it covers more
    assert!(one_thing.notes.iter().any(|n| n.contains("hidden by name")), "{:?}", one_thing.notes);

    write(root, "/etc/hosts", &format!("{HOSTS}203.0.113.9 security.debian.org\n"));
    let two = scan(root, ModuleId::NetProc, &cfg);
    assert!(one(&two, "NET-HOSTS-OVERRIDE").is_none(), "as before");
    assert!(
        two.notes.iter().any(|n| n.contains("hidden by name") && n.contains("NET-HOSTS-OVERRIDE|")),
        "{:?}",
        two.notes
    );

    // approving replaces the entry by key
    cfg.approve(&finding);
    assert!(cfg.ignore_findings.is_empty() && cfg.approved_findings.len() == 1);
    assert_eq!(
        one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").expect("shows").new_since_approval.len(),
        1
    );
}

#[test]
fn a_library_added_to_ld_so_preload_cannot_hide_behind_an_approval() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/lib/known.so", "one");
    write(root, "/etc/ld.so.preload", "/usr/lib/known.so\n");
    let mut cfg = Config::default();
    let first = scan(root, ModuleId::Persistence, &cfg);
    cfg.approve(one(&first, "PERS-LDPRELOAD").expect("preload"));
    assert!(one(&scan(root, ModuleId::Persistence, &cfg), "PERS-LDPRELOAD").is_none());

    write(root, "/etc/ld.so.preload", "/usr/lib/known.so /usr/lib/evil.so\n");
    write(root, "/usr/lib/evil.so", "evil");
    let added = scan(root, ModuleId::Persistence, &cfg);
    let finding = one(&added, "PERS-LDPRELOAD").expect("shows again");
    assert!(
        finding.new_since_approval.len() == 1 && finding.new_since_approval[0].starts_with("/usr/lib/evil.so (sha256 "),
        "{finding:?}"
    );
    assert_eq!(finding.severity, Severity::Critical);
    // a library whose content cannot be read can never be approved
    fs::remove_file(root.join("usr/lib/evil.so")).expect("remove");
    let unread = scan(root, ModuleId::Persistence, &cfg);
    let finding = one(&unread, "PERS-LDPRELOAD").expect("shows");
    let mut tried = cfg.clone();
    tried.approve(finding);
    assert!(finding.cannot_be_approved() && !tried.suppresses(finding), "{finding:?}");

    // another file in the approved library's place
    write(root, "/etc/ld.so.preload", "/usr/lib/known.so\n");
    write(root, "/usr/lib/known.so", "two");
    let replaced = scan(root, ModuleId::Persistence, &cfg);
    assert!(one(&replaced, "PERS-LDPRELOAD").expect("shows").new_since_approval[0]
        .starts_with("/usr/lib/known.so (sha256 "));
}

#[test]
fn more_in_a_crontab_than_its_evidence_shows_is_still_told() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0:root:/root:/bin/bash\n");
    let jobs: String = (0..60).map(|n| format!("{n} 3 * * * /usr/bin/true job-number-{n}\n")).collect();
    write(root, "/var/spool/cron/crontabs/root", &jobs);
    let mut cfg = Config::default();
    let first = scan(root, ModuleId::Persistence, &cfg);
    let finding = one(&first, "PERS-CRON-USER").expect("crontab");
    assert!(
        finding.subjects.len() == 60 && !finding.evidence.contains("job-number-59"),
        "all of them, beyond the evidence"
    );
    cfg.approve(finding);
    write(root, "/var/spool/cron/crontabs/root", &format!("{jobs}1 4 * * * /usr/bin/true one-more\n"));
    let after = scan(root, ModuleId::Persistence, &cfg);
    assert_eq!(one(&after, "PERS-CRON-USER").expect("shows").new_since_approval.len(), 1);
}

#[test]
fn every_connection_of_a_process_is_a_subject_and_its_number_is_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
    // 203.0.113.7:4444 and :5555 from 192.0.2.2
    let socket = |n: u32, port: u16, inode: u32| {
        format!("   {n}: 020200C0:C0{n:02X} 077100CB:{port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0\n")
    };
    let process = |pid: u32, inodes: &[u32]| {
        let _ = fs::remove_dir_all(root.join("proc"));
        write(
            root,
            &format!("/proc/{pid}/stat"),
            &format!("{pid} (bash) S 1 0 0 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
        );
        write(
            root,
            &format!("/proc/{pid}/status"),
            &format!("Name:\tbash\nTgid:\t{pid}\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n"),
        );
        write(root, &format!("/proc/{pid}/cmdline"), "bash\0-i\0");
        symlink("/usr/bin/bash", root.join(format!("proc/{pid}/exe"))).expect("exe");
        fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
        for (fd, inode) in inodes.iter().enumerate() {
            symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{}", fd + 3))).expect("sock");
        }
        let lines: String = inodes
            .iter()
            .enumerate()
            .map(|(n, inode)| socket(n as u32, if *inode == 900 { 4444 } else { 5555 }, *inode))
            .collect();
        write(root, "/proc/net/tcp", &format!("{header}{lines}"));
        scan(root, ModuleId::NetProc, &Config::default())
    };
    let before = process(100, &[900]);
    let shell = one(&before, "NET-REVSHELL").expect("reverse shell").clone();
    let bash =
        "uid 1000: /usr/bin/bash [command line names no script: its input could not be seen (cannot be identified)]";
    assert_eq!(shell.subjects, [format!("{bash} connects to 203.0.113.7:4444")]);
    let mut cfg = Config::default();
    cfg.approve(&shell);
    // the same again under another process id
    let again = process(4321, &[900]);
    assert_eq!(one(&again, "NET-REVSHELL").expect("shell").subjects, shell.subjects);
    // what it runs could not be seen: the approval has no effect
    let mut approved = one(&again, "NET-REVSHELL").expect("shell").clone();
    assert!(approved.cannot_be_approved() && cfg.judge(&mut approved));
    assert!(approved.severity == shell.severity && approved.lowered_from.is_none());
    // a second connection of the same process
    let both = process(4321, &[900, 901]);
    let finding = one(&both, "NET-REVSHELL").expect("shell");
    assert!(finding.subjects.contains(&format!("{bash} connects to 203.0.113.7:5555")));
}

fn about(severity: Severity, title: &str, subjects: &[&str]) -> Finding {
    Finding::new(severity, "persistence", "PERS-X", title).about(subjects)
}

#[test]
fn newness_goes_by_rule_and_subject() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (summary, mark) = (dir.path().join("last-summary"), dir.path().join("state/mark"));
    let night = |findings: Vec<Finding>| {
        let mut report = Report { findings, ..Report::default() };
        report.findings.iter_mut().for_each(Finding::make_visible);
        report.finalize();
        write_summary(&summary, &report, Some(&mark)).expect("summary");
        run_alert(&dir.path().join("no-alert"), &summary, &mark).expect("alarm");
        let told = read_summary(&summary).expect("summary");
        (told.new_critical, told.new_high)
    };
    use Severity::{Critical, High};
    assert_eq!(night(vec![about(High, "2 things", &["a", "b"])]), (0, 1));
    // another title for the same subjects, and the subjects split over two findings
    assert_eq!(night(vec![about(High, "two things", &["b", "a"])]), (0, 0));
    assert_eq!(night(vec![about(High, "x", &["a"]), about(High, "y", &["b"])]), (0, 0));
    // two findings sharing a new subject count as two new ones on the first night only
    assert_eq!(night(vec![about(High, "x", &["a", "c"]), about(High, "y", &["b", "c"])]), (0, 2));
    assert_eq!(night(vec![about(High, "x", &["a", "c"]), about(High, "y", &["b", "c"])]), (0, 0));
    // more severe is new, less severe is not
    assert_eq!(night(vec![about(Critical, "x", &["a"])]), (1, 0));
    assert_eq!(night(vec![about(High, "x", &["a"])]), (0, 0));
    // the same word under another rule is a different subject
    let other = Finding::new(High, "persistence", "PERS-Y", "x").about(["a"]);
    assert_eq!(night(vec![about(High, "x", &["a"]), other]), (0, 1));
    // a list from an earlier version knows titles only: findings with subjects are new once
    fs::write(
        mark.with_file_name("known-findings"),
        r#"[{"critical":false,"finding":"PERS-X|x","count":1},{"critical":false,"finding":"PERS-X|plain","count":1}]"#,
    )
    .expect("old list");
    let findings = || vec![about(High, "x", &["a"]), about(High, "plain", &[])];
    assert_eq!(night(findings()), (0, 1));
    assert_eq!(night(findings()), (0, 0));
}

#[test]
fn subjects_stay_in_order_and_within_bounds() {
    let tidy = |subjects: Vec<String>| {
        let mut f = Finding::new(Severity::Low, "persistence", "PERS-X", "t").about(subjects);
        f.make_visible();
        f
    };
    assert_eq!(tidy(vec!["b".into(), " a ".into(), "b".into(), "".into()]).subjects, ["a", "b"]);
    // an AppImage mounts itself under a new name every time
    assert_eq!(tidy(vec!["/tmp/.mount_AppXy12/usr/bin/app".into()]).subjects, ["/tmp/.mount_*/usr/bin/app"]);
    // a long subject is cut, and a change after the cut is still a change
    let long = |end: &str| tidy(vec![format!("{}{end}", "x".repeat(1000))]).subjects.remove(0);
    assert!(long("1").chars().count() < 400 && long("1") != long("2"));
    // very many subjects are summarised, and a change among the rest shows
    let many = |last: &str| tidy((0..3000).map(|n| format!("{n:05}")).chain([last.to_string()]).collect());
    let (one, two) = (many("y"), many("z"));
    assert!(one.subjects.len() == 2000 && one.subjects != two.subjects);
    let mut again = one.clone();
    again.make_visible();
    assert_eq!(again.subjects, one.subjects);
    // hidden characters are escaped, and approving what is shown covers it
    let mut cfg = Config::default();
    let odd = tidy(vec!["name\u{202e}gpj".into()]);
    assert!(!odd.subjects[0].contains('\u{202e}'));
    cfg.approve(&odd);
    assert!(cfg.suppresses(&odd));
    // written by hand, a subject is approved as well as by its fingerprint
    let by_hand: Config =
        toml::from_str("[[approved_findings]]\nrule = \"PERS-X\"\ntitle = \"t\"\nsubjects = [\"a\", \"b\"]\n")
            .expect("toml");
    assert!(
        by_hand.suppresses(&tidy(vec!["a".into(), "b".into()]))
            && !by_hand.suppresses(&tidy(vec!["a".into(), "c".into()]))
    );
    assert!(approval_mark("a").starts_with("sha256:"));
    // a finding without subjects is approved by its title
    let plain = tidy(Vec::new());
    let mut cfg = Config::default();
    cfg.approve(&plain);
    assert!(cfg.ignore_findings.is_empty() && cfg.approved_findings.len() == 1 && cfg.suppresses(&plain));
}

#[test]
fn an_approved_finding_that_grows_more_serious_shows_again() {
    use Severity::{Critical, High, Low, Medium};
    for subjects in [vec!["a"], Vec::new()] {
        let at = |severity| about(severity, "t", &subjects);
        let mut cfg = Config::default();
        cfg.approve(&at(Medium));
        assert!(cfg.suppresses(&at(Medium)) && cfg.suppresses(&at(Low)), "less serious stays approved");
        let mut high = at(High);
        assert!(!cfg.suppresses(&high));
        cfg.mark_approval(&mut high);
        assert_eq!(high.approval_mark().as_deref(), Some("now High, approved as Medium"));
        assert!(high.new_since_approval.is_empty());
        let report = Report { findings: vec![high.clone()], ..Report::default() };
        for shown in [report.to_text(false), report.to_html()] {
            assert!(shown.contains("now High, approved as Medium"), "{shown}");
        }
        // approving it as it is now covers it, and less severe versions, with one entry
        cfg.approve(&high);
        assert!(cfg.suppresses(&at(High)) && cfg.suppresses(&at(Medium)) && !cfg.suppresses(&at(Critical)));
        assert_eq!(cfg.approved_findings.len(), 1, "{:?}", cfg.approved_findings);
        let saved: Config = toml::from_str(&cfg.to_toml().expect("toml")).expect("read back");
        assert_eq!(saved.approved_findings[0].severity, Some(High));
        assert!(saved.suppresses(&at(High)) && !saved.suppresses(&at(Critical)));
    }
    // more severe and with new subjects at once; what was approved at a higher level keeps its level
    let mut cfg = Config::default();
    cfg.approve(&about(High, "t", &["a"]));
    cfg.approve(&about(Medium, "t", &["b"]));
    assert!(cfg.suppresses(&about(High, "t", &["a"])) && cfg.suppresses(&about(Medium, "t", &["a", "b"])));
    let mut both = about(High, "t", &["a", "b", "c"]);
    cfg.mark_approval(&mut both);
    assert_eq!(both.approval_mark().as_deref(), Some("now High, approved as Medium · 1 new since you approved it"));
    assert_eq!(both.new_since_approval, ["c"]);
    // an entry without a severity covers every level, and a scan says so
    let old: Config =
        toml::from_str("[[approved_findings]]\nrule = \"PERS-X\"\ntitle = \"t\"\nsubjects = [\"a\"]\n").expect("toml");
    assert!(
        old.suppresses(&about(Critical, "t", &["a"])) && old.approved_without_severity(&about(Critical, "t", &["a"]))
    );
}

/// A made-up process of the user who runs the test, so that its files are readable to them.
struct Made {
    root: tempfile::TempDir,
    uid: u32,
    /// How long the made-up computer has been up; the process started 1000 s after boot.
    uptime: Cell<Option<u32>>,
    /// The process's file descriptors besides its socket.
    descriptors: RefCell<Vec<(u32, String)>>,
}

impl Made {
    fn new() -> Made {
        let root = tempfile::tempdir().expect("tempdir");
        let uid = fs::metadata(root.path()).expect("tempdir").uid();
        write(root.path(), "/etc/passwd", &format!("anna:x:{uid}:{uid}::/home/anna:/bin/bash\n"));
        write(root.path(), "/home/anna/dev/server.py", "print(1)\n");
        write(root.path(), "/etc/shadow", "root:secret-hash\n");
        fs::set_permissions(root.path().join("etc/shadow"), fs::Permissions::from_mode(0o000)).expect("mode");
        Made { root, uid, uptime: Cell::new(None), descriptors: RefCell::new(Vec::new()) }
    }

    /// The subjects of a script server listening on `address` (hex, as in /proc/net/tcp).
    fn listener(&self, run_as: u32, command: &[&str], address: &str) -> Finding {
        let root = self.root.path();
        let _ = fs::remove_dir_all(root.join("proc"));
        write(root, "/proc/200/stat", "200 (python3) S 1 0 0 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100000 0 0\n");
        if let Some(up) = self.uptime.get() {
            write(root, "/proc/uptime", &format!("{up}.00 1.00\n"));
        }
        write(
            root,
            "/proc/200/status",
            &format!("Name:\tpython3\nTgid:\t200\nPPid:\t1\nUid:\t{run_as}\t{run_as}\t{run_as}\t{run_as}\n"),
        );
        write(root, "/proc/200/cmdline", &command.iter().map(|word| format!("{word}\0")).collect::<String>());
        symlink("/usr/bin/python3.13", root.join("proc/200/exe")).expect("exe");
        symlink("/home/anna/dev", root.join("proc/200/cwd")).expect("cwd");
        fs::create_dir_all(root.join("proc/200/fd")).expect("fd");
        symlink("socket:[700]", root.join("proc/200/fd/3")).expect("sock");
        for (fd, target) in self.descriptors.borrow().iter() {
            symlink(target, root.join(format!("proc/200/fd/{fd}"))).expect("fd");
        }
        // curl writes into pipe 900; another process only reads from it
        for (pid, program, flags) in [(300, "curl", "0100001"), (301, "tee", "0100000")] {
            write(
                root,
                &format!("/proc/{pid}/stat"),
                &format!("{pid} ({program}) S 1 0 0 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100\n"),
            );
            write(
                root,
                &format!("/proc/{pid}/status"),
                &format!("Name:\t{program}\nTgid:\t{pid}\nPPid:\t1\nUid:\t{run_as}\t{run_as}\t{run_as}\t{run_as}\n"),
            );
            symlink(format!("/usr/bin/{program}"), root.join(format!("proc/{pid}/exe"))).expect("exe");
            fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
            symlink("pipe:[900]", root.join(format!("proc/{pid}/fd/1"))).expect("pipe");
            write(root, &format!("/proc/{pid}/fdinfo/1"), &format!("pos:\t0\nflags:\t{flags}\n"));
        }
        let header =
            "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        write(root, "/proc/net/tcp", &format!("{header}   0: {address}:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000 {run_as} 0 700 1 0 100 0 0 10 0\n"));
        let cfg = Config { report_loopback_listeners: true, ..Config::default() };
        let report = scan(root, ModuleId::NetProc, &cfg);
        let found = report
            .findings
            .iter()
            .find(|f| f.rule.starts_with("NET-") && f.subjects.iter().any(|s| s.contains("port 8000")));
        found.unwrap_or_else(|| panic!("no listener: {:?}", report.findings)).clone()
    }
}

const EVERYWHERE: &str = "00000000";
const LOOPBACK: &str = "0100007F";

#[test]
fn a_changed_script_another_user_and_a_wider_reach_are_new() {
    let made = Made::new();
    let uid = made.uid;
    let run = ["python3", "-u", "server.py", "8000"];
    let first = made.listener(uid, &run, EVERYWHERE);
    let subject = first.subjects[0].clone();
    let print = scanner::sys::sha256_bytes(b"print(1)\n");
    assert_eq!(subject, format!("uid {uid}: /usr/bin/python3.13 [command line: /home/anna/dev/server.py (sha256 {print})] listens on tcp port 8000, reachable from every network this computer is on"));
    let mut cfg = Config::default();
    cfg.approve(&first);
    assert!(cfg.suppresses(&made.listener(uid, &run, EVERYWHERE)));
    // the script is overwritten
    write(made.root.path(), "/home/anna/dev/server.py", "import backdoor\n");
    let changed = made.listener(uid, &run, EVERYWHERE);
    assert!(!cfg.suppresses(&changed) && changed.subjects[0] != subject, "{:?}", changed.subjects);
    write(made.root.path(), "/home/anna/dev/server.py", "print(1)\n");
    assert!(cfg.suppresses(&made.listener(uid, &run, EVERYWHERE)));
    // the same script as root
    let as_root = made.listener(0, &run, EVERYWHERE);
    assert!(as_root.subjects[0].starts_with("uid 0: ") && !cfg.suppresses(&as_root), "{:?}", as_root.subjects);
    // approved on loopback, later open to everyone
    let local = made.listener(uid, &run, LOOPBACK);
    assert!(local.subjects[0].ends_with("reachable from only this computer"), "{:?}", local.subjects);
    let mut cfg = Config::default();
    cfg.approve(&local);
    let open = made.listener(uid, &run, EVERYWHERE);
    assert!(!cfg.unapproved(&open).is_some_and(|left| left.nothing()), "{:?}", open.subjects);
}

#[test]
fn only_what_the_process_user_may_read_is_fingerprinted() {
    let made = Made::new();
    let subject = |command: &[&str]| made.listener(made.uid, command, EVERYWHERE).subjects.remove(0);
    // a command line naming a file this user cannot read, a missing file, a folder
    for (command, said) in [
        (vec!["python3", "/etc/shadow"], "/etc/shadow (content not checked)"),
        (vec!["python3", "gone.py"], "/home/anna/dev/gone.py (file not found)"),
        (vec!["python3", "/home/anna/dev"], "/home/anna/dev (content not checked)"),
    ] {
        let got = subject(&command);
        assert!(got.contains(said) && !got.contains("sha256"), "{got}");
    }
    // code on the command line is the code; options and their values are skipped
    assert!(subject(&["python3", "-c", "import os"]).contains("python3.13 [command line: -c import os] listens"));
    assert!(subject(&["python3", "-W", "ignore", "./server.py"]).contains("/home/anna/dev/server.py (sha256 "));
    write(made.root.path(), "/home/anna/dev/tool/__main__.py", "x\n");
    assert!(subject(&["python3", "-m", "tool"]).contains("-m tool /home/anna/dev/tool/__main__.py (sha256 "));
    write(made.root.path(), "/home/anna/dev/app.ts", "x\n");
    assert!(subject(&["python3", "-X", "dev", "app.ts"]).contains("/home/anna/dev/app.ts (sha256 "));
    // a link in the user's folder to a file they cannot read is not followed to its content
    symlink("/etc/shadow", made.root.path().join("home/anna/dev/link.py")).expect("link");
    let got = subject(&["python3", "link.py"]);
    assert!(got.contains("(content not checked)") || got.contains("(file not found)"), "{got}");
}

#[test]
fn a_script_changed_after_the_start_is_not_what_was_read() {
    let made = Made::new();
    let run = ["python3", "server.py"];
    let subject = || made.listener(made.uid, &run, EVERYWHERE).subjects.remove(0);
    // started after the file was last changed
    made.uptime.set(Some(500));
    let before = subject();
    assert!(before.contains("(sha256 ") && !before.contains("changed after"), "{before}");
    let mut cfg = Config::default();
    cfg.approve(&made.listener(made.uid, &run, EVERYWHERE));
    // started an hour ago: overwritten since, and restored
    made.uptime.set(Some(4600));
    write(made.root.path(), "/home/anna/dev/server.py", "print(1)\n");
    let after = subject();
    assert!(after.contains("(changed after the process started)"), "{after}");
    assert!(!cfg.suppresses(&made.listener(made.uid, &run, EVERYWHERE)));
    // a link that was redirected since the start counts as well
    symlink("server.py", made.root.path().join("home/anna/dev/link.py")).expect("link");
    assert!(made.listener(made.uid, &["python3", "link.py"], EVERYWHERE).subjects[0].contains("(changed after"));
    // only the first 16 MiB of a file are hashed, and its size shows whether it grew
    made.uptime.set(Some(500));
    fs::File::create(made.root.path().join("home/anna/dev/server.py")).expect("file").set_len(20 << 20).expect("size");
    assert!(subject().contains(&format!("of its first 16 MiB, {} bytes in all)", 20 << 20)), "{}", subject());
}

#[test]
fn an_interpreter_without_a_script_says_where_its_program_comes_from() {
    let made = Made::new();
    let uid = made.uid;
    write(made.root.path(), "/home/anna/dev/fed.py", "x\n");
    let print = scanner::sys::sha256_bytes(b"x\n");
    let from = |command: &[&str], descriptors: &[(u32, &str)]| {
        *made.descriptors.borrow_mut() = descriptors.iter().map(|(fd, target)| (*fd, target.to_string())).collect();
        made.listener(uid, command, EVERYWHERE).subjects.remove(0)
    };
    let said = |command: &[&str], input: &str| from(command, &[(0, input)]);
    assert!(said(&["python3"], "/dev/pts/3").contains("[command line names no script: interactive]"));
    let piped = format!("[command line names no script: reads its program from a pipe, written by uid {uid}: /usr/bin/curl (cannot be identified)]");
    for command in [&["python3"][..], &["python3", "-"], &["python3", "-", "server.py"], &["python3", "-u"]] {
        let got = said(command, "pipe:[900]");
        assert!(got.contains(&piped), "{command:?}: {got}");
    }
    assert!(said(&["python3"], "pipe:[901]").contains("written by a program that was not found"));
    assert!(said(&["python3"], "socket:[5]").contains("reads its program from a socket"));
    assert!(said(&["python3"], "/dev/null").contains("its input is empty"));
    assert!(said(&["python3", "-"], "/home/anna/dev/fed.py")
        .contains(&format!("reads its program from /home/anna/dev/fed.py (sha256 {print})]")));
    assert!(said(&["python3"], "/etc/shadow").contains("reads its program from /etc/shadow (content not checked)"));
    assert!(from(&["python3"], &[]).contains("its input could not be seen"));
    // another program's output, as bash writes "<(curl ...)"
    let got = from(&["python3", "/dev/fd/63"], &[(0, "/dev/pts/3"), (63, "pipe:[900]")]);
    assert!(
        got.contains(&format!(
            "[command line: reads its program from a pipe, written by uid {uid}: /usr/bin/curl (cannot be identified)]"
        )),
        "{got}"
    );
    // an approved REPL does not cover what is piped into it
    *made.descriptors.borrow_mut() = vec![(0, "/dev/pts/3".into())];
    let mut cfg = Config::default();
    cfg.approve(&made.listener(uid, &["python3"], EVERYWHERE));
    *made.descriptors.borrow_mut() = vec![(0, "pipe:[900]".into())];
    let fed = made.listener(uid, &["python3"], EVERYWHERE);
    assert!(!cfg.suppresses(&fed) && fed.cannot_be_approved());
    cfg.approve(&fed);
    assert!(!cfg.suppresses(&fed), "nor once it is tried");
    // a prompt, a script, and a file on its stdin are known
    for (command, input) in [
        (&["python3"][..], "/dev/pts/3"),
        (&["python3", "server.py"], "pipe:[900]"),
        (&["python3"], "/home/anna/dev/fed.py"),
    ] {
        *made.descriptors.borrow_mut() = vec![(0, input.to_string())];
        assert!(!made.listener(uid, command, EVERYWHERE).cannot_be_approved(), "{command:?} {input}");
    }
}

#[test]
fn an_approval_of_a_claim_never_hides_what_is_serious() {
    use Severity::{Critical, High, Low, Medium};
    let claim = "uid 1000: /usr/bin/python3 [command line: /home/anna/s.py (sha256 00)] listens";
    let kernel = "uid 1000: /home/anna/bin/server listens";
    for serious in [High, Critical] {
        let mut cfg = Config::default();
        cfg.approve(&about(serious, "t", &[claim]));
        assert!(!cfg.suppresses(&about(serious, "t", &[claim])));
        let mut f = about(serious, "t", &[claim]);
        assert!(cfg.judge(&mut f), "listed");
        assert_eq!((f.severity, f.lowered_from), (Low, Some(serious)));
        let mark = f.approval_mark().expect("mark");
        assert!(mark.starts_with("approved; rests on what the process says about itself"), "{mark}");
        // judging it again, as the window does, changes nothing
        assert!(cfg.judge(&mut f) && f.severity == Low && f.lowered_from == Some(serious));
        let mut report = Report { findings: vec![f.clone()], ..Report::default() };
        report.finalize();
        assert!(
            report.summary.low == 1
                && report.summary.high == 0
                && report.to_text(false).contains(&mark)
                && report.to_html().contains("rests on what the process says")
        );
        // what is not approved keeps its level, and removing an approval restores it
        let mut more = about(serious, "t", &[claim, "uid 1000: other"]);
        assert!(cfg.judge(&mut more) && more.severity == serious && more.new_since_approval == ["uid 1000: other"]);
        assert!(Config::default().judge(&mut f) && f.severity == serious && f.approval_mark().is_none());
        // the user and program file alone, which the kernel vouches for, hide as before
        cfg.approve(&about(serious, "t", &[kernel]));
        assert!(!cfg.judge(&mut about(serious, "t", &[kernel])));
    }
    // below High an approved claim is hidden
    let mut cfg = Config::default();
    cfg.approve(&about(Medium, "t", &[claim]));
    assert!(!cfg.judge(&mut about(Medium, "t", &[claim])));
    let mut raised = about(High, "t", &[claim]);
    assert!(cfg.judge(&mut raised) && raised.severity == High && raised.approved_as == Some(Medium));
    // a subject too long to keep whole still says what it depends on
    let mut long = Finding::new(High, "persistence", "PERS-X", "t")
        .about([format!("uid 1000: /{} [command line: x]", "d/".repeat(400))]);
    long.make_visible();
    assert!(long.subjects[0].chars().count() <= 400 && long.rests_on_claim(), "{}", long.subjects[0]);
}

/// The same on the running system, for processes the test starts itself and nothing else.
#[test]
fn start_times_pipes_and_input_files_hold_on_the_running_system() {
    use scanner::modules::ScanCtx;
    use scanner::procinfo::read_proc;
    use std::process::{Child, Command, Stdio};
    use std::time::Duration;
    let dir = tempfile::tempdir().expect("tempdir");
    let (script, fed) = (dir.path().join("wait.sh"), dir.path().join("fed.sh"));
    fs::write(&script, "sleep 20\n").expect("script");
    fs::write(&fed, "sleep 20\n").expect("script");
    let pause = || std::thread::sleep(Duration::from_millis(300));
    pause();
    let run = |command: &mut Command| command.stdout(Stdio::piped()).stderr(Stdio::null()).spawn().expect("start");
    let named = run(Command::new("/bin/sh").arg(&script).stdin(Stdio::null()));
    let from_file = run(Command::new("/bin/sh").stdin(fs::File::open(&fed).expect("open")));
    let mut writer = run(Command::new("/bin/sleep").arg("20").stdin(Stdio::null()));
    let piped = run(Command::new("/bin/sh").stdin(Stdio::from(writer.stdout.take().expect("pipe"))));
    pause();
    let sys = SysRoot::live();
    let cfg = Config::default();
    let mut children: Vec<Child> = vec![named, from_file, writer, piped];
    let processes: Vec<_> = children.iter().map(|c| read_proc(&sys, c.id()).expect("process")).collect();
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: false,
        processes: &processes,
        accounts: Vec::new(),
    };
    let subjects = || processes.iter().map(|p| p.subject(&ctx)).collect::<Vec<_>>();
    let first = subjects();
    // written before the start
    assert!(first[0].contains("wait.sh (sha256 ") && !first[0].contains("changed after"), "{}", first[0]);
    assert!(
        first[1].contains("names no script: reads its program from ")
            && first[1].contains("fed.sh (sha256 ")
            && !first[1].contains("changed after"),
        "{}",
        first[1]
    );
    assert!(
        first[3].contains("reads its program from a pipe, written by uid ") && first[3].contains("sleep"),
        "{}",
        first[3]
    );
    // rewritten after it, with the same content
    fs::write(&script, "sleep 20\n").expect("script");
    fs::write(&fed, "sleep 20\n").expect("script");
    let later = subjects();
    for n in [0, 1] {
        assert!(later[n].ends_with("(changed after the process started)]"), "{}", later[n]);
    }
    for child in &mut children {
        let _ = child.kill();
        let _ = child.wait();
    }
}

#[test]
fn what_cannot_be_identified_is_never_approved_and_new_every_night() {
    use Severity::{Critical, High, Info, Low, Medium};
    let unknown = [
        "uid 1000: /usr/bin/python3 [command line names no script: reads its program from a pipe, written by a program that was not found (cannot be identified)]",
        "uid 1000: /usr/bin/python3 [command line: /home/anna/gone.py (file not found)]",
        "/usr/lib/x.so (content not checked)",
        "uid 1000: /usr/bin/python3 [command line: /home/anna/s.py (sha256 00) (changed after the process started)]",
    ];
    for subject in unknown {
        for severity in [Info, Low, Medium, High, Critical] {
            let f = about(severity, "t", &[subject, "known"]);
            assert!(f.cannot_be_approved(), "{subject}");
            // not by approving it, by key, or by a whitelist written by hand
            let mut cfg = Config::default();
            cfg.approve(&f);
            assert!(cfg.approved_findings.is_empty() && cfg.ignore_findings.is_empty());
            let by_hand: Config = toml::from_str(&format!("ignore_findings = [\"PERS-X|t\"]\n[[approved_findings]]\nrule = \"PERS-X\"\ntitle = \"t\"\nsubjects = [\"{}\", \"known\"]\n", approval_mark(subject))).expect("toml");
            let mut shown = f.clone();
            assert!(!by_hand.suppresses(&f) && by_hand.judge(&mut shown), "{subject}");
            assert_eq!((shown.severity, shown.lowered_from), (severity, None));
            assert_eq!(shown.new_since_approval, [subject]);
            // turning the whole rule off is a different matter, for a registered rule within its level
            // (PERS-SSH-COMMAND can be Critical); an unregistered one has no level, so it hides nothing
            let mut registered = f.clone();
            registered.rule = "PERS-SSH-COMMAND".into();
            let off = Config { ignore_rules: vec!["PERS-SSH-COMMAND".into()], ..Config::default() };
            assert!(off.suppresses(&registered));
            let off_unregistered = Config { ignore_rules: vec!["PERS-X".into()], ..Config::default() };
            assert!(!off_unregistered.suppresses(&f));
        }
    }
    // new every night
    let dir = tempfile::tempdir().expect("tempdir");
    let (summary, mark) = (dir.path().join("last-summary"), dir.path().join("state/mark"));
    for _ in 0..3 {
        let mut report = Report {
            findings: vec![about(High, "x", &[unknown[0]]), about(High, "y", &["known"])],
            ..Report::default()
        };
        report.finalize();
        let first = !mark.with_file_name("known-findings").exists();
        write_summary(&summary, &report, Some(&mark)).expect("summary");
        run_alert(&dir.path().join("no-alert"), &summary, &mark).expect("alarm");
        assert_eq!(read_summary(&summary).expect("summary").new_high, if first { 2 } else { 1 });
    }
    // the mark survives cutting and summarising
    let mut long = Finding::new(High, "persistence", "PERS-X", "t")
        .about([format!("/{} (content not checked)", "d/".repeat(400))]);
    long.make_visible();
    assert!(long.cannot_be_approved() && long.subjects[0].chars().count() <= 420, "{}", long.subjects[0]);
    let mut many = Finding::new(High, "persistence", "PERS-X", "t")
        .about((0..3000).map(|n| format!("{n:05}")).chain(["zz (file not found)".to_string()]));
    many.make_visible();
    assert!(many.cannot_be_approved());
}
