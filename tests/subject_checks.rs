//! What a finding is about: a new thing in a finding of the same name is told as new, and shows
//! an approved finding again. Made-up files in a temporary directory; nothing on the real system
//! is read or changed.

use scanner::config::{approval_mark, Config};
use scanner::nightly::{read_summary, run_alert, write_summary};
use scanner::report::Report;
use scanner::{run_scan, Finding, ModuleId, ScanOptions, Severity, SysRoot};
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
    let (root, summary, mark) = (dir.path().join("system"), dir.path().join("last-summary"), dir.path().join("state/mark"));
    // one night: scan, summary, alarm (none set up); gives (High, new High)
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
    // the same lines written otherwise, or moved, are not news
    assert_eq!(night("203.0.113.9   security.debian.org   # x\n198.51.100.7\tdeb.debian.org\n"), (1, 0));
    // the same name sent somewhere else is
    assert_eq!(night("203.0.113.200 security.debian.org\n198.51.100.7 deb.debian.org\n"), (1, 1));
    // fewer is not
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
    // the whitelist, which everyone may read, holds fingerprints only; it survives saving
    let text = cfg.to_toml().expect("toml");
    assert!(text.contains("[[approved_findings]]") && text.contains("sha256:") && !text.contains("198.51.100.7"), "{text}");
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

    // approving again covers both, also when one of them goes and comes back
    let mut cfg = cfg;
    cfg.approve(again);
    assert_eq!(cfg.approved_findings.len(), 1);
    assert!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").is_none());
    write(root, "/etc/hosts", "203.0.113.9 security.debian.org\n");
    assert!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").is_none());
    // nothing of what was approved is left: it still says what that was about
    write(root, "/etc/hosts", "203.0.113.50 github.com\n");
    let other = scan(root, ModuleId::NetProc, &cfg);
    assert_eq!(one(&other, "NET-HOSTS-OVERRIDE").expect("shows").new_since_approval, ["github.com -> 203.0.113.50"]);
}

#[test]
fn old_whitelist_entries_work_as_before_and_say_what_they_hide() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/hosts", HOSTS);
    let finding = one(&scan(root, ModuleId::NetProc, &Config::default()), "NET-HOSTS-OVERRIDE").expect("redirect").clone();
    let mut cfg: Config = toml::from_str(&format!("ignore_findings = [\"{}\"]\n", Config::finding_key(&finding))).expect("old whitelist");
    assert!(cfg.approved_findings.is_empty());
    let one_thing = scan(root, ModuleId::NetProc, &cfg);
    assert!(one(&one_thing, "NET-HOSTS-OVERRIDE").is_none());
    // one name today, but it is High: said, since the line cannot tell when it holds more
    assert!(one_thing.notes.iter().any(|n| n.contains("hidden by name")), "{:?}", one_thing.notes);

    write(root, "/etc/hosts", &format!("{HOSTS}203.0.113.9 security.debian.org\n"));
    let two = scan(root, ModuleId::NetProc, &cfg);
    assert!(one(&two, "NET-HOSTS-OVERRIDE").is_none(), "as before");
    assert!(two.notes.iter().any(|n| n.contains("hidden by name") && n.contains("NET-HOSTS-OVERRIDE|")), "{:?}", two.notes);

    // approving replaces the entry by name
    cfg.approve(&finding);
    assert!(cfg.ignore_findings.is_empty() && cfg.approved_findings.len() == 1);
    assert_eq!(one(&scan(root, ModuleId::NetProc, &cfg), "NET-HOSTS-OVERRIDE").expect("shows").new_since_approval.len(), 1);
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
    let added = scan(root, ModuleId::Persistence, &cfg);
    let finding = one(&added, "PERS-LDPRELOAD").expect("shows again");
    assert_eq!(finding.new_since_approval, ["/usr/lib/evil.so"]);
    assert_eq!(finding.severity, Severity::Critical);

    // another file in the approved library's place
    write(root, "/etc/ld.so.preload", "/usr/lib/known.so\n");
    write(root, "/usr/lib/known.so", "two");
    let replaced = scan(root, ModuleId::Persistence, &cfg);
    assert!(one(&replaced, "PERS-LDPRELOAD").expect("shows").new_since_approval[0].starts_with("/usr/lib/known.so (sha256 "));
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
    assert!(finding.subjects.len() == 60 && !finding.evidence.contains("job-number-59"), "all of them, beyond the evidence");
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
    let socket = |n: u32, port: u16, inode: u32| format!("   {n}: 020200C0:C0{n:02X} 077100CB:{port:04X} 01 00000000:00000000 00:00000000 00000000  1000        0 {inode} 1 0 100 0 0 10 0\n");
    let process = |pid: u32, inodes: &[u32]| {
        let _ = fs::remove_dir_all(root.join("proc"));
        write(root, &format!("/proc/{pid}/stat"), &format!("{pid} (bash) S 1 0 0 0 -1 4194560 0 0\n"));
        write(root, &format!("/proc/{pid}/status"), &format!("Name:\tbash\nTgid:\t{pid}\nPPid:\t1\nUid:\t1000\t1000\t1000\t1000\n"));
        write(root, &format!("/proc/{pid}/cmdline"), "bash\0-i\0");
        symlink("/usr/bin/bash", root.join(format!("proc/{pid}/exe"))).expect("exe");
        fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
        for (fd, inode) in inodes.iter().enumerate() {
            symlink(format!("socket:[{inode}]"), root.join(format!("proc/{pid}/fd/{}", fd + 3))).expect("sock");
        }
        let lines: String = inodes.iter().enumerate().map(|(n, inode)| socket(n as u32, if *inode == 900 { 4444 } else { 5555 }, *inode)).collect();
        write(root, "/proc/net/tcp", &format!("{header}{lines}"));
        scan(root, ModuleId::NetProc, &Config::default())
    };
    let before = process(100, &[900]);
    let shell = one(&before, "NET-REVSHELL").expect("reverse shell").clone();
    assert_eq!(shell.subjects, ["uid 1000: /usr/bin/bash connects to 203.0.113.7:4444"]);
    let mut cfg = Config::default();
    cfg.approve(&shell);
    // the same again under another number
    let again = process(4321, &[900]);
    assert_eq!(one(&again, "NET-REVSHELL").expect("shell").subjects, shell.subjects);
    assert!(cfg.suppresses(one(&again, "NET-REVSHELL").expect("shell")));
    // a second connection of the same process
    let both = process(4321, &[900, 901]);
    let finding = one(&both, "NET-REVSHELL").expect("shell");
    assert_eq!(cfg.unapproved(finding).expect("related").new, ["uid 1000: /usr/bin/bash connects to 203.0.113.7:5555"]);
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
    // another title for the same things, and the things split over two findings
    assert_eq!(night(vec![about(High, "two things", &["b", "a"])]), (0, 0));
    assert_eq!(night(vec![about(High, "x", &["a"]), about(High, "y", &["b"])]), (0, 0));
    // two findings that share a new thing are two new ones the first night only
    assert_eq!(night(vec![about(High, "x", &["a", "c"]), about(High, "y", &["b", "c"])]), (0, 2));
    assert_eq!(night(vec![about(High, "x", &["a", "c"]), about(High, "y", &["b", "c"])]), (0, 0));
    // worse is news, less bad is not
    assert_eq!(night(vec![about(Critical, "x", &["a"])]), (1, 0));
    assert_eq!(night(vec![about(High, "x", &["a"])]), (0, 0));
    // the same word under another rule is another thing
    let other = Finding::new(High, "persistence", "PERS-Y", "x").about(["a"]);
    assert_eq!(night(vec![about(High, "x", &["a"]), other]), (0, 1));
    // a list from an earlier version knows titles only: what lists things is new once
    fs::write(mark.with_file_name("known-findings"), r#"[{"critical":false,"finding":"PERS-X|x","count":1},{"critical":false,"finding":"PERS-X|plain","count":1}]"#).expect("old list");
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
    // a long one is cut, and a change past the cut is still a change
    let long = |end: &str| tidy(vec![format!("{}{end}", "x".repeat(1000))]).subjects.remove(0);
    assert!(long("1").chars().count() < 400 && long("1") != long("2"));
    // very many are summed up, and a change among the rest shows
    let many = |last: &str| tidy((0..3000).map(|n| format!("{n:05}")).chain([last.to_string()]).collect());
    let (one, two) = (many("y"), many("z"));
    assert!(one.subjects.len() == 2000 && one.subjects != two.subjects);
    let mut again = one.clone();
    again.make_visible();
    assert_eq!(again.subjects, one.subjects);
    // hidden characters are written out, and approving what is shown covers it
    let mut cfg = Config::default();
    let odd = tidy(vec!["name\u{202e}gpj".into()]);
    assert!(!odd.subjects[0].contains('\u{202e}'));
    cfg.approve(&odd);
    assert!(cfg.suppresses(&odd));
    // written out by hand, a subject is approved as well as by its fingerprint
    let by_hand: Config = toml::from_str("[[approved_findings]]\nrule = \"PERS-X\"\ntitle = \"t\"\nsubjects = [\"a\", \"b\"]\n").expect("toml");
    assert!(by_hand.suppresses(&tidy(vec!["a".into(), "b".into()])) && !by_hand.suppresses(&tidy(vec!["a".into(), "c".into()])));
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
        // approving it as it is now covers it, and what is less serious, with one entry
        cfg.approve(&high);
        assert!(cfg.suppresses(&at(High)) && cfg.suppresses(&at(Medium)) && !cfg.suppresses(&at(Critical)));
        assert_eq!(cfg.approved_findings.len(), 1, "{:?}", cfg.approved_findings);
        let saved: Config = toml::from_str(&cfg.to_toml().expect("toml")).expect("read back");
        assert_eq!(saved.approved_findings[0].severity, Some(High));
        assert!(saved.suppresses(&at(High)) && !saved.suppresses(&at(Critical)));
    }
    // grown and gained at once; what was approved higher keeps its level
    let mut cfg = Config::default();
    cfg.approve(&about(High, "t", &["a"]));
    cfg.approve(&about(Medium, "t", &["b"]));
    assert!(cfg.suppresses(&about(High, "t", &["a"])) && cfg.suppresses(&about(Medium, "t", &["a", "b"])));
    let mut both = about(High, "t", &["a", "b", "c"]);
    cfg.mark_approval(&mut both);
    assert_eq!(both.approval_mark().as_deref(), Some("now High, approved as Medium · 1 new since you approved it"));
    assert_eq!(both.new_since_approval, ["c"]);
    // an entry that says nothing of severity covers every level, and a scan says so
    let old: Config = toml::from_str("[[approved_findings]]\nrule = \"PERS-X\"\ntitle = \"t\"\nsubjects = [\"a\"]\n").expect("toml");
    assert!(old.suppresses(&about(Critical, "t", &["a"])) && old.approved_without_severity(&about(Critical, "t", &["a"])));
}

/// A made-up process of the person who runs the test, so that its files are theirs to read.
struct Made {
    root: tempfile::TempDir,
    uid: u32,
}

impl Made {
    fn new() -> Made {
        let root = tempfile::tempdir().expect("tempdir");
        let uid = fs::metadata(root.path()).expect("tempdir").uid();
        write(root.path(), "/etc/passwd", &format!("anna:x:{uid}:{uid}::/home/anna:/bin/bash\n"));
        write(root.path(), "/home/anna/dev/server.py", "print(1)\n");
        write(root.path(), "/etc/shadow", "root:secret-hash\n");
        fs::set_permissions(root.path().join("etc/shadow"), fs::Permissions::from_mode(0o000)).expect("mode");
        Made { root, uid }
    }

    /// The subjects of a script server that listens on `address` (hex, as /proc/net/tcp has it).
    fn listener(&self, run_as: u32, command: &[&str], address: &str) -> Finding {
        let root = self.root.path();
        let _ = fs::remove_dir_all(root.join("proc"));
        write(root, "/proc/200/stat", "200 (python3) S 1 0 0 0 -1 4194560 0 0\n");
        write(root, "/proc/200/status", &format!("Name:\tpython3\nTgid:\t200\nPPid:\t1\nUid:\t{run_as}\t{run_as}\t{run_as}\t{run_as}\n"));
        write(root, "/proc/200/cmdline", &command.iter().map(|word| format!("{word}\0")).collect::<String>());
        symlink("/usr/bin/python3.13", root.join("proc/200/exe")).expect("exe");
        symlink("/home/anna/dev", root.join("proc/200/cwd")).expect("cwd");
        fs::create_dir_all(root.join("proc/200/fd")).expect("fd");
        symlink("socket:[700]", root.join("proc/200/fd/3")).expect("sock");
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        write(root, "/proc/net/tcp", &format!("{header}   0: {address}:1F40 00000000:0000 0A 00000000:00000000 00:00000000 00000000 {run_as} 0 700 1 0 100 0 0 10 0\n"));
        let cfg = Config { report_loopback_listeners: true, ..Config::default() };
        let report = scan(root, ModuleId::NetProc, &cfg);
        let found = report.findings.iter().find(|f| f.rule.starts_with("NET-") && f.subjects.iter().any(|s| s.contains("port 8000")));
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
    assert_eq!(subject, format!("uid {uid}: /usr/bin/python3.13 /home/anna/dev/server.py (sha256 {print}) listens on tcp port 8000, reachable from every network this computer is on"));
    let mut cfg = Config::default();
    cfg.approve(&first);
    assert!(cfg.suppresses(&made.listener(uid, &run, EVERYWHERE)));
    // the script is written over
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
    assert!(!cfg.unapproved(&open).map_or(false, |left| left.nothing()), "{:?}", open.subjects);
}

#[test]
fn only_what_the_process_user_may_read_is_fingerprinted() {
    let made = Made::new();
    let subject = |command: &[&str]| made.listener(made.uid, command, EVERYWHERE).subjects.remove(0);
    // a command line that claims a file this user cannot read, a missing one, a folder
    for (command, said) in [
        (vec!["python3", "/etc/shadow"], "/etc/shadow (content not checked)"),
        (vec!["python3", "gone.py"], "/home/anna/dev/gone.py (file not found)"),
        (vec!["python3", "/home/anna/dev"], "/home/anna/dev (content not checked)"),
    ] {
        let got = subject(&command);
        assert!(got.contains(said) && !got.contains("sha256"), "{got}");
    }
    // code on the command line is the code; options and their values are passed over
    assert!(subject(&["python3", "-c", "import os"]).contains("python3.13 -c import os listens"));
    assert!(subject(&["python3", "-W", "ignore", "./server.py"]).contains("/home/anna/dev/server.py (sha256 "));
    write(made.root.path(), "/home/anna/dev/tool/__main__.py", "x\n");
    assert!(subject(&["python3", "-m", "tool"]).contains("-m tool /home/anna/dev/tool/__main__.py (sha256 "));
    write(made.root.path(), "/home/anna/dev/app.ts", "x\n");
    assert!(subject(&["python3", "-X", "dev", "app.ts"]).contains("/home/anna/dev/app.ts (sha256 "));
    // a link in the person's folder to a file they cannot read is not followed to its content
    symlink("/etc/shadow", made.root.path().join("home/anna/dev/link.py")).expect("link");
    let got = subject(&["python3", "link.py"]);
    assert!(got.contains("(content not checked)") || got.contains("(file not found)"), "{got}");
}
