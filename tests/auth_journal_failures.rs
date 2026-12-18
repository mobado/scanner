//! A journal query that fails is a gap that names the group of senders, never a quiet "read the
//! journal". `journalctl` is replaced by a function that answers as a broken one would.

use scanner::error::ScanError;
use scanner::external_tools::CmdOutput;
use scanner::modules::auth_logs::journal_logs;
use scanner::modules::Collector;

fn out(status: i32, stdout: &str, stderr: &str) -> CmdOutput {
    CmdOutput {
        status: Some(status),
        stdout: stdout.into(),
        stderr: stderr.into(),
        timed_out: false,
        cut: false,
        unfinished: false,
    }
}

const GOOD: &str = r#"{"__REALTIME_TIMESTAMP":"1700000000000000","__CURSOR":"c1","_HOSTNAME":"h","SYSLOG_IDENTIFIER":"sshd","_PID":"5","MESSAGE":"Failed password for anna from 203.0.113.9 port 1 ssh2","_UID":"0","_EXE":"/usr/sbin/sshd"}"#;

/// Which question was asked: the query for a group of senders names what it matches.
fn which(args: &[&str]) -> &'static str {
    let has = |s: &str| args.iter().any(|a| a.contains(s));
    if has("_UID=0") {
        "root programs"
    } else if has("polkit.service") {
        "the polkit service"
    } else if has("sudo") {
        "sudo, su and pkexec"
    } else if has("_EXE=") {
        "screen locks"
    } else {
        "any sender"
    }
}

fn run(answer: impl Fn(&str) -> CmdOutput) -> (Option<scanner::modules::auth_logs::Logs>, Collector) {
    let mut col = Collector::default();
    let logs = journal_logs(7, &mut col, &|args| Ok::<CmdOutput, ScanError>(answer(which(args))));
    (logs, col)
}

fn said_read(col: &Collector) -> bool {
    col.notes.iter().any(|n| n.contains("read the journal"))
}

#[test]
fn a_journal_that_answers_everything_is_read() {
    let (logs, col) = run(|_| out(0, GOOD, ""));
    assert!(logs.is_some());
    assert!(col.gaps.is_empty(), "{:?}", col.gaps);
    assert!(said_read(&col));
}

#[test]
fn one_group_that_fails_is_a_gap_naming_it_and_the_journal_is_not_said_to_be_read() {
    let (logs, col) =
        run(
            |group| {
                if group == "sudo, su and pkexec" {
                    out(1, "", "Failed to open journal")
                } else {
                    out(0, GOOD, "")
                }
            },
        );
    assert!(logs.is_some(), "the other groups still count");
    assert!(
        col.gaps.iter().any(|g| g.contains("sudo, su and pkexec") && g.contains("Failed to open journal")),
        "{:?}",
        col.gaps
    );
    assert!(!said_read(&col), "{:?}", col.notes);
}

#[test]
fn an_answer_that_is_not_json_is_a_gap() {
    let (logs, col) =
        run(|group| if group == "screen locks" { out(0, "this is not json\n", "") } else { out(0, GOOD, "") });
    assert!(logs.is_some());
    assert!(col.gaps.iter().any(|g| g.contains("screen locks") && g.contains("could not be read")), "{:?}", col.gaps);
    assert!(!said_read(&col));
}

#[test]
fn output_that_was_cut_is_a_gap() {
    let (_, col) = run(|group| {
        let mut o = out(0, GOOD, "");
        o.cut = group == "root programs";
        o
    });
    assert!(
        col.gaps.iter().any(|g| g.contains("root programs") && g.contains("more than the scanner reads")),
        "{:?}",
        col.gaps
    );
    assert!(!said_read(&col));
}

#[test]
fn when_every_query_fails_the_files_are_used_and_each_failure_is_a_gap() {
    let (logs, col) = run(|_| out(1, "", "boom"));
    assert!(logs.is_none(), "the caller falls back to /var/log/auth.log");
    assert!(col.gaps.iter().any(|g| g.contains("boom")), "{:?}", col.gaps);
    assert!(!said_read(&col));
    // the sender groups all fail, but "any sender" worked: still the files
    let (logs, col) = run(|group| if group == "any sender" { out(0, GOOD, "") } else { out(2, "", "no access") });
    assert!(logs.is_none());
    assert_eq!(col.gaps.iter().filter(|g| g.contains("no access")).count(), 4, "{:?}", col.gaps);
    assert!(!said_read(&col));
}
