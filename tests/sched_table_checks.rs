//! The scheduler's list of tasks is read by its header, on the kernel that has a weight column and on
//! the one that does not. The tables are made as the kernel prints them (`%15s %5d`: the name is
//! right-aligned to 15 and the PID to 5, under the header's `task` and `PID`); nothing is read from
//! the computer that runs the test.

use scanner::config::Config;
use scanner::modules::net_proc::{parse_sched_debug, parse_sched_table};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

/// One table, as print_task prints it: state, name, PID, then the columns of the kernel's own format.
fn table(header: &str, rows: &[(char, &str, u32, &str)]) -> String {
    let mut out = format!("runnable tasks:\n S {:>15} {:>5} {header}\n", "task", "PID");
    out.push_str(&"-".repeat(120));
    out.push('\n');
    for (state, name, pid, rest) in rows {
        out.push_str(&format!(" {state} {name:>15} {pid:>5} {rest}\n"));
    }
    out
}

fn cpu(n: u32, body: &str) -> String {
    format!("cpu#{n}, 2995.200 MHz\n  .nr_running                    : 1\n  .load                          : 1024\n\n{body}\n")
}

/// Debian 13's default kernel (6.12): the columns after the PID are vruntime, eligible, deadline ...
const NO_WEIGHT_HEADER: &str = "   vruntime   eligible    deadline  slice          sum-exec      switches  prio         wait-time        sum-sleep       sum-block  node   group-index";
const NO_WEIGHT_ROWS: [(char, &str, u32, &str); 4] = [
    ('S', "systemd", 1, "  1284.123456       E  1287.123456   3.000000       2156.789012      4321   120          0.000000      2156.000000         0.000000     0      0 /init.scope"),
    ('S', "kthreadd", 2, "    12.500000       E    15.500000   3.000000          0.350000       311   120          0.000000        12.000000         0.000000     0      0 "),
    ('>', "my prog", 4101, "    22.500000       N    25.500000   3.000000          1.250000         3   120          0.000000         0.000000         0.000000     0      0 /user.slice"),
    ('R', "bigpid", 4194304, "     5.000000       E     8.000000   3.000000          0.100000         1   120          0.000000         0.000000         0.000000     0      0 /user.slice"),
];

/// A newer kernel: a weight column between the PID and the vruntime (1048576 is the default weight).
const WEIGHT_HEADER: &str = "   weight   vruntime   eligible    deadline  slice          sum-exec      switches  prio         wait-time        sum-sleep       sum-block  node   group-index";
const WEIGHT_ROWS: [(char, &str, u32, &str); 4] = [
    ('S', "systemd", 1, "  1048576  1284.123456       E  1287.123456   3.000000       2156.789012      4321   120          0.000000      2156.000000         0.000000     0      0 /init.scope"),
    ('S', "kthreadd", 2, "  1048576    12.500000       E    15.500000   3.000000          0.350000       311   120          0.000000        12.000000         0.000000     0      0 "),
    ('>', "my prog", 4101, "      15    22.500000       N    25.500000   3.000000          1.250000         3   139          0.000000         0.000000         0.000000     0      0 /user.slice"),
    ('R', "bigpid", 4194304, "  1048576     5.000000       E     8.000000   3.000000          0.100000         1   120          0.000000         0.000000         0.000000     0      0 /user.slice"),
];

#[test]
fn the_default_kernels_table_is_read() {
    let text =
        cpu(0, &table(NO_WEIGHT_HEADER, &NO_WEIGHT_ROWS)) + &cpu(1, &table(NO_WEIGHT_HEADER, &NO_WEIGHT_ROWS[..2]));
    let pids = parse_sched_table(&text).expect("understood");
    assert_eq!(pids.into_iter().collect::<Vec<_>>(), [1, 2, 4101, 4194304]);
}

#[test]
fn a_weight_column_does_not_make_the_weights_into_pids() {
    let text = cpu(0, &table(WEIGHT_HEADER, &WEIGHT_ROWS));
    let pids = parse_sched_table(&text).expect("understood");
    assert_eq!(pids.into_iter().collect::<Vec<_>>(), [1, 2, 4101, 4194304], "not 1048576 or 15");
    // the old reading of the same text took the weight of each task
    assert!(!parse_sched_debug(&text).contains(&1_048_576));
}

#[test]
fn a_name_with_spaces_and_the_old_tree_key_header_are_read() {
    let old = table(
        "      tree-key  switches  prio     wait-time        sum-exec        sum-sleep",
        &[
            ('S', "a b c", 77, "  142.213655     12345   120         0.000000       123.456000         0.000000"),
            ('S', "systemd", 1, "  142.213655     12345   120         0.000000       123.456000         0.000000"),
        ],
    );
    let pids = parse_sched_table(&cpu(0, &old)).expect("understood");
    assert_eq!(pids.into_iter().collect::<Vec<_>>(), [1, 77]);
}

#[test]
fn a_header_that_is_not_known_is_an_error_not_an_empty_list() {
    let text = "cpu#0\nrunnable tasks:\n S            task   ID  vruntime\n----\n S         systemd     1  12.5\n";
    assert!(parse_sched_table(text).is_err());
    assert!(parse_sched_table("cpu#0\n  .nr_running : 1\n").is_err(), "no table at all");
    // rows that do not have a PID where the header says
    let skewed = "runnable tasks:\n S            task   PID   vruntime\n----\n S systemd 1 12.5\n S b 2 12.5\n";
    assert!(parse_sched_table(skewed).is_err());
}

fn write(root: &Path, abs: &str, text: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, text).expect("write");
}

/// A root where `visible` are listed in /proc (with a status file that says what they are) and the
/// scheduler's list is `sched`.
fn scan(sched: &str, visible: &[u32], with_status: &[u32]) -> scanner::report::Report {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/sched_debug", sched);
    for pid in visible.iter().chain(with_status) {
        write(
            root,
            &format!("/proc/{pid}/status"),
            &format!("Name:\tx\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t1\nUid:\t0\t0\t0\t0\n"),
        );
    }
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_kernel_with_weights_gives_no_hidden_processes_that_are_not() {
    // every task of the list is in /proc: nothing is hidden, whatever the columns are
    let rows: Vec<(char, String, u32, &str)> =
        (1..=40u32).map(|pid| ('S', format!("task{pid}"), pid, WEIGHT_ROWS[0].3)).collect();
    let borrowed: Vec<(char, &str, u32, &str)> = rows.iter().map(|(s, n, p, r)| (*s, n.as_str(), *p, *r)).collect();
    let pids: Vec<u32> = (1..=40).collect();
    let report = scan(&cpu(0, &table(WEIGHT_HEADER, &borrowed)), &pids, &[]);
    assert!(
        !report.findings.iter().any(|f| f.rule == "NET-HIDDEN-PID"),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
}

#[test]
fn a_list_that_is_not_understood_is_a_note_and_no_findings() {
    let text = "cpu#0\nrunnable tasks:\n S            task   ID  vruntime\n----\n S         systemd     1  12.5\n";
    let report = scan(text, &[1], &[]);
    assert!(!report.findings.iter().any(|f| f.rule == "NET-HIDDEN-PID"));
    assert!(
        report.notes.iter().any(|n| n.contains("was not understood") && n.contains("nothing is reported")),
        "{:?}",
        report.notes
    );
}

#[test]
fn far_too_many_missing_tasks_are_a_misread_list_not_hundreds_of_findings() {
    let rows: Vec<(char, String, u32, &str)> =
        (100..=160u32).map(|pid| ('S', format!("t{pid}"), pid, WEIGHT_ROWS[0].3)).collect();
    let borrowed: Vec<(char, &str, u32, &str)> = rows.iter().map(|(s, n, p, r)| (*s, n.as_str(), *p, *r)).collect();
    // only two of sixty-one are in /proc
    let report = scan(&cpu(0, &table(WEIGHT_HEADER, &borrowed)), &[100, 101], &[]);
    assert!(!report.findings.iter().any(|f| f.rule == "NET-HIDDEN-PID"), "{}", report.findings.len());
    assert!(report.notes.iter().any(|n| n.contains("too many to be hidden processes")), "{:?}", report.notes);
}

#[test]
fn a_task_that_only_the_list_knows_is_still_reported_as_medium() {
    let rows: Vec<(char, String, u32, &str)> =
        (1..=30u32).map(|pid| ('S', format!("task{pid}"), pid, WEIGHT_ROWS[0].3)).collect();
    let borrowed: Vec<(char, &str, u32, &str)> = rows.iter().map(|(s, n, p, r)| (*s, n.as_str(), *p, *r)).collect();
    let sched = cpu(0, &table(WEIGHT_HEADER, &borrowed));
    let visible: Vec<u32> = (1..=29).collect();
    // /proc has nothing about 30 at all: only the list says that it exists, Medium (when /proc answers for
    // the number itself and only leaves it out of the listing, which a test root cannot show, it is High)
    let report = scan(&sched, &visible, &[]);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "NET-HIDDEN-PID").collect();
    assert_eq!((found.len(), found[0].severity), (1, Severity::Medium));
    assert!(found[0].evidence.contains("is in the scheduler"), "{}", found[0].evidence);
}
