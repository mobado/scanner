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
    let pids = parse_sched_table(cpu(0, &old)).expect("understood");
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
fn far_too_many_missing_tasks_are_one_finding_that_says_either_or() {
    let rows: Vec<(char, String, u32, &str)> =
        (100..=160u32).map(|pid| ('S', format!("t{pid}"), pid, WEIGHT_ROWS[0].3)).collect();
    let borrowed: Vec<(char, &str, u32, &str)> = rows.iter().map(|(s, n, p, r)| (*s, n.as_str(), *p, *r)).collect();
    // only two of sixty-one are in /proc
    let report = scan(&cpu(0, &table(WEIGHT_HEADER, &borrowed)), &[100, 101], &[]);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "NET-HIDDEN-PID").collect();
    // one finding, not fifty-nine, and not only a note
    assert_eq!(found.len(), 1, "{:?}", found.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert_eq!(found[0].severity, Severity::High);
    assert!(found[0].title.contains("59 of the scheduler's 61 tasks are missing from /proc"), "{}", found[0].title);
    assert!(
        found[0].evidence.contains("could not be read right, or a great many processes are hidden"),
        "{}",
        found[0].evidence
    );
    // few missing on a small machine is not that: one task of thirty is reported by itself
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

fn noisy(rows: &[(char, &str, u32, &str)]) -> String {
    cpu(0, &table(WEIGHT_HEADER, rows))
}

#[test]
fn a_name_with_a_line_break_is_read_as_one_row_and_is_told() {
    // the kernel writes the name as it is: the row is two lines, and the PID is where the header says,
    // counting the line break as one byte of the name
    let name = "ev\nil";
    let row = |pid: u32| format!(" S {name:>15} {pid:>5} {}\n", WEIGHT_ROWS[0].3);
    let mut text = noisy(&[('S', "systemd", 1, WEIGHT_ROWS[0].3), ('S', "kthreadd", 2, WEIGHT_ROWS[0].3)]);
    text.push_str(&row(4242));
    let list = scanner::modules::net_proc::parse_sched_list(&text).expect("understood");
    assert_eq!(list.pids.into_iter().collect::<Vec<_>>(), [1, 2, 4242]);
    assert_eq!(list.odd_names, vec![(4242, "ev\nil".to_string())]);
    // many such names do not make the list not understood
    let mut many = noisy(&[('S', "systemd", 1, WEIGHT_ROWS[0].3)]);
    for pid in 100..160 {
        many.push_str(&row(pid));
    }
    let list = scanner::modules::net_proc::parse_sched_list(&many).expect("still understood");
    assert_eq!((list.pids.len(), list.odd_names.len()), (61, 60));
}

#[test]
fn a_name_with_a_control_character_is_reported_in_itself() {
    let name = "x\u{1}y\nz";
    let odd_row = format!(" S {name:>15} {:>5} {}\n", 7, WEIGHT_ROWS[0].3);
    let sched = format!("{}{odd_row}", noisy(&[('S', "systemd", 1, WEIGHT_ROWS[0].3)]));
    let report = scan(&sched, &[1, 7], &[]);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "NET-TASK-NAME-ODD").collect();
    assert_eq!(found.len(), 1, "{:?}", report.notes);
    assert_eq!(found[0].severity, Severity::High);
    assert!(!found[0].evidence.contains('\n') && !found[0].title.contains('\u{1}'), "{:?}", found[0].evidence);
    // a name that is only a long word is nothing to tell
    let plain = noisy(&[('S', "systemd", 1, WEIGHT_ROWS[0].3), ('S', "kworker/0:1-eve", 7, WEIGHT_ROWS[0].3)]);
    assert!(!scan(&plain, &[1, 7], &[]).findings.iter().any(|f| f.rule == "NET-TASK-NAME-ODD"));
}

#[test]
fn a_later_table_without_a_header_counts_against_the_list() {
    // two tables; the second has rows and no header
    let good = table(WEIGHT_HEADER, &WEIGHT_ROWS);
    let second = "runnable tasks:\n S systemd 1 12.5\n S b 2 12.5\n S c 3 12.5\n S d 4 12.5\n S e 5 12.5\n";
    let text = format!("cpu#0\n{good}\ncpu#1\n{second}");
    // its rows are counted as not read, and the tasks of the first table are used
    let list = scanner::modules::net_proc::parse_sched_list(&text).expect("the first table");
    assert_eq!((list.pids.len(), list.unread), (4, 5));
    let report = scan(&text, &[1, 2, 4101, 4194304], &[]);
    assert!(report.notes.iter().any(|n| n.contains("5 row(s) of the scheduler's list")), "{:?}", report.notes);
    assert!(!report.findings.iter().any(|f| f.rule == "NET-HIDDEN-PID"));
    let why = parse_sched_table(format!("cpu#1\n{second}")).expect_err("no row can be read");
    assert!(why.contains("a table has no header"), "{why}");
    // and the first table alone is fine
    assert!(scanner::modules::net_proc::parse_sched_table(format!("cpu#0\n{good}")).is_ok());
}

#[test]
fn how_serious_a_hidden_task_is() {
    use scanner::modules::net_proc::hidden_level;
    // /proc answers for the number: High
    assert_eq!(hidden_level(true, true, false), Severity::High);
    // found by the deep check, not only by the list: High
    assert_eq!(hidden_level(false, false, false), Severity::High);
    // only the list, seen at two looks on a running system: High
    assert_eq!(hidden_level(false, true, true), Severity::High);
    // only the list, one look: Medium
    assert_eq!(hidden_level(false, true, false), Severity::Medium);
}

/// A row as the kernel prints it, of a name of any bytes: right-aligned to 15 of them.
fn raw_row(name: &[u8], pid: u32, rest: &str) -> Vec<u8> {
    let mut row = b" S ".to_vec();
    row.extend(std::iter::repeat_n(b' ', 15 - name.len()));
    row.extend(name);
    row.extend(format!(" {pid:>5} {rest}\n").bytes());
    row
}

/// A list of two processors with `names` among ordinary tasks, and after the last of them more.
fn raw_list(header: &str, rest: &str, rows: &[(&[u8], u32)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (n, part) in rows.chunks(rows.len().div_ceil(2).max(1)).enumerate() {
        out.extend(format!("cpu#{n}, 2995.200 MHz\n  .nr_running : 1\n\n").bytes());
        out.extend(table(header, &[]).bytes());
        part.iter().for_each(|(name, pid)| out.extend(raw_row(name, *pid, rest)));
        out.push(b'\n');
    }
    out
}

const ODD: [&[u8]; 8] = [
    b"a\nb\nc\nd\ne",
    b"\n\n\n\n\n\n\n\n\n\n\n\n\n\n\n",
    b"a 1\nb",
    b"nan\nb",
    b"1\n",
    b"ab\xff\xfe",
    b"\ncpu#1\n 77 1.5",
    b"\n\nPID   4243 1",
];

#[test]
fn a_name_made_to_break_the_list_hides_no_process_and_is_told() {
    for (header, rest) in [(WEIGHT_HEADER, WEIGHT_ROWS[0].3), (NO_WEIGHT_HEADER, NO_WEIGHT_ROWS[0].3)] {
        for name in ODD {
            for ordinary in [1u32, 20, 46, 400] {
                let mut rows: Vec<(&[u8], u32)> = (1..=ordinary).map(|pid| (&b"kworker/0:1"[..], pid)).collect();
                rows.insert(rows.len() / 2, (name, 4242));
                let list = scanner::modules::net_proc::parse_sched_list(raw_list(header, rest, &rows)).expect("list");
                let wanted: std::collections::BTreeSet<u32> = (1..=ordinary).chain([4242]).collect();
                assert_eq!((&list.pids, list.unread), (&wanted, 0), "{name:?} with {ordinary}");
                assert_eq!(list.odd_names.iter().map(|(pid, _)| *pid).collect::<Vec<_>>(), [4242], "{name:?}");
            }
        }
    }
}

#[test]
fn a_hidden_process_with_such_a_name_is_reported_with_it() {
    for name in ODD {
        let rows: Vec<(&[u8], u32)> = (1..=20).map(|pid| (&b"task"[..], pid)).chain([(name, 4242)]).collect();
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
        write(root, "/proc/1/status", "Name:\tx\nTgid:\t1\nPid:\t1\nPPid:\t0\nUid:\t0\t0\t0\t0\n");
        fs::write(root.join("proc/sched_debug"), raw_list(WEIGHT_HEADER, WEIGHT_ROWS[0].3, &rows)).expect("write");
        for pid in 2..=20 {
            write(root, &format!("/proc/{pid}/status"), &format!("Name:\tx\nTgid:\t{pid}\nPid:\t{pid}\nPPid:\t1\n"));
        }
        let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
        let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
        for rule in ["NET-HIDDEN-PID", "NET-TASK-NAME-ODD"] {
            let found: Vec<_> = report.findings.iter().filter(|f| f.rule == rule).collect();
            assert!(found.len() == 1 && found[0].evidence.contains("4242"), "{rule} {name:?}: {found:?}");
        }
    }
}

/// 120 000 names from a fixed seed, of the bytes that a reading of the list could trip over.
#[test]
fn random_names_neither_hide_nor_add_a_process() {
    const PIECES: [&[u8]; 20] = [
        b"\n",
        b"\t",
        b" ",
        b"0",
        b"1",
        b"7",
        b"42",
        b".",
        b"-",
        b"#",
        b"cpu#",
        b"PID",
        b"task",
        b"\xff",
        b"\xfe",
        b"\xc3",
        b"\r",
        b"\0",
        b"S",
        b"runnable tasks:",
    ];
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut random = move |below: u64| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed % below
    };
    let (mut names, mut odd) = (0, 0);
    for round in 0..600u32 {
        let rows: Vec<(Vec<u8>, u32)> = (0..200u32)
            .map(|n| {
                let length = 1 + random(15) as usize;
                let mut name = Vec::new();
                while name.len() < length {
                    name.extend(PIECES[random(PIECES.len() as u64) as usize]);
                }
                name.truncate(length);
                // PIDs of one to seven digits, each once
                (name, (round % 7 + 1).pow(7) * 300 % 4_000_000 + n + 1)
            })
            .collect();
        let borrowed: Vec<(&[u8], u32)> = rows.iter().map(|(name, pid)| (name.as_slice(), *pid)).collect();
        let (header, rest) =
            if round % 2 == 0 { (WEIGHT_HEADER, WEIGHT_ROWS[2].3) } else { (NO_WEIGHT_HEADER, NO_WEIGHT_ROWS[2].3) };
        let list = scanner::modules::net_proc::parse_sched_list(raw_list(header, rest, &borrowed)).expect("list");
        assert_eq!(list.pids, rows.iter().map(|(_, pid)| *pid).collect(), "round {round}");
        assert_eq!(list.unread, 0);
        names += rows.len();
        odd += list.odd_names.len();
    }
    assert!(names >= 100_000 && odd > names / 4, "{names} names, {odd} odd");
}

#[test]
fn a_list_that_ends_in_the_middle_of_a_row_is_used_and_told() {
    let whole = raw_list(WEIGHT_HEADER, WEIGHT_ROWS[0].3, &[(b"a", 1), (b"b", 2), (b"c", 4242)]);
    let text = String::from_utf8(whole).expect("text");
    let row = text.rfind(" S ").expect("the last row");
    // inside the name's column, and after two digits of 4242, which is then no PID 42
    for end in [row + 5, row + 3 + 15 + 1 + 3] {
        let list = scanner::modules::net_proc::parse_sched_list(&text[..end]).expect("list");
        assert_eq!((list.pids.into_iter().collect::<Vec<_>>(), list.unread), (vec![1, 2], 1), "{:?}", &text[row..end]);
    }
    let report = scan(&text[..row + 5], &[1, 2], &[]);
    assert!(report.notes.iter().any(|n| n.contains("1 row(s) of the scheduler's list")), "{:?}", report.notes);
}

#[test]
fn an_odd_name_is_told_from_proc_alone_and_once() {
    let named = |comm: &[u8], sched: &str| {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/proc/7/status", "Name:\tx\nTgid:\t7\nPid:\t7\nPPid:\t1\nUid:\t0\t0\t0\t0\n");
        fs::write(root.join("proc/7/comm"), [comm, b"\n"].concat()).expect("write");
        if !sched.is_empty() {
            write(root, "/proc/sched_debug", sched);
        }
        let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
        let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
        report.findings.iter().filter(|f| f.rule == "NET-TASK-NAME-ODD").map(|f| f.evidence.clone()).collect::<Vec<_>>()
    };
    for comm in [&b"ev\nil"[..], b"ab\xff\xfe", b"a\x1b[2J"] {
        let found = named(comm, "");
        assert!(found.len() == 1 && found[0].contains("/proc/7/comm"), "{found:?}");
    }
    // in the scheduler's list too: one process, one finding
    let row = String::from_utf8(raw_row(b"ev\nil", 7, WEIGHT_ROWS[0].3)).expect("text");
    assert_eq!(named(b"ev\nil", &(noisy(&[]).trim_end().to_string() + "\n" + &row)).len(), 1);
    // ordinary names, one in another alphabet, and one that the kernel cut in the middle of a letter
    for comm in ["(sd-pam)", "kworker/0:1-eve", "Web Content", "Blåbärssylt", "привет"] {
        assert_eq!(named(comm.as_bytes(), ""), Vec::<String>::new(), "{comm}");
    }
    assert_eq!(named(&"приветпривет".as_bytes()[..15], ""), Vec::<String>::new());
}
