//! The layers of the source: what the scanner's core reads files and judges modes with must not
//! depend on the detection modules built on it. Keeps the dependencies pointing one way (see
//! docs/module-map.md, "Layers").

use std::fs;

/// The lowest layer: files, paths, modes, text and trust. None of it knows what a module is.
const LOWEST: [&str; 13] = [
    "src/clock.rs",
    "src/display.rs",
    "src/error.rs",
    "src/exceptions.rs",
    "src/mapped.rs",
    "src/perms.rs",
    "src/saving.rs",
    "src/sys.rs",
    "src/trust.rs",
    "src/verify.rs",
    "src/walk.rs",
    "src/config_update.rs",
    "src/rules.rs",
];

/// What the lowest layer may not name: the modules, the scan that runs them, the report built from
/// them and the window.
const ABOVE: [&str; 5] = ["crate::modules", "super::modules", "crate::scan::", "crate::report::", "crate::gui"];

fn code_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("source")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_lowest_layer_names_nothing_above_it() {
    let mut wrong = Vec::new();
    for path in LOWEST {
        for line in code_lines(path) {
            if let Some(name) = ABOVE.iter().find(|above| line.contains(*above)) {
                wrong.push(format!("{path} uses {name}: {}", line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "the lowest layer depends on what is built on it:\n{}", wrong.join("\n"));
}

#[test]
fn modes_are_judged_in_one_place() {
    // a permission mask written out in a check says one thing and may mean another (`0o022` for
    // `0o002`); the questions are asked of src/perms.rs
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(std::path::Path::new("src/modules"), &mut all);
    let asked = ["& 0o111", "& 0o002", "& 0o022", "& 0o020", "& 0o7777", "& 0o1000", "& 0o4000", "& 0o2000"];
    let mut wrong = Vec::new();
    for path in all {
        for line in fs::read_to_string(&path).expect("read").lines() {
            if let Some(mask) = asked.iter().find(|mask| line.contains(*mask)) {
                wrong.push(format!("{}: {}", path.display(), line.trim()));
                let _ = mask;
            }
        }
    }
    assert!(wrong.is_empty(), "ask src/perms.rs instead of writing the mask out:\n{}", wrong.join("\n"));
}

/// Every `.rs` file below a folder.
fn rust_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).expect("read").flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

const READS: [&str; 9] = [
    ".read_string(",
    ".read_bytes(",
    ".read_link(",
    ".dir_names(",
    ".find(",
    ".open(",
    ".read_whole(",
    ".exists(",
    ".metadata(",
];

#[test]
fn a_process_is_read_through_the_checks_that_it_is_still_the_same_one() {
    // The process list is read when a scan begins and the modules read more of each process seconds
    // or minutes later, when its pid may belong to another. A file of a process listed in the scan
    // (`p.pid`) is read through ProcInfo (`read_file`, `read_file_bytes`, `fd_links`...), which checks
    // the start time after reading; a read of `/proc/{}/...` with `.pid` written out anywhere else
    // could be of a different process, and its result put on the first one's program file.
    let mut files = Vec::new();
    rust_files(std::path::Path::new("src"), &mut files);
    let mut wrong = Vec::new();
    for path in files {
        let name = path.to_string_lossy().replace('\\', "/");
        // procinfo.rs is where the checked reads are made; the window and the self-test's fixture
        // build paths of their own; programs.rs checks right after it opens a program file, and
        // sys.rs is the reader itself (its caller checks, see the next test)
        if ["src/procinfo.rs", "src/sandbox.rs", "src/programs.rs", "src/sys.rs"].contains(&name.as_str())
            || name.starts_with("src/gui")
        {
            continue;
        }
        for line in code_lines(&name) {
            if line.contains("format!(\"/proc/{}/")
                && READS.iter().any(|read| line.contains(read))
                && !line.contains(".verify(")
            {
                wrong.push(format!("{name}: {}", line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "read through ProcInfo (read_file, fd_links...) instead:\n{}", wrong.join("\n"));
}

#[test]
fn the_few_reads_of_a_pid_that_do_not_go_through_procinfo_are_the_ones_known() {
    // reads by a pid that is not a listed process (sched_debug's list, the namespaces of pid 1), made
    // inside read_proc (whose own final check covers them), or checked by their caller
    let known: [(&str, &str); 8] = [
        ("src/modules/net_proc/hidden.rs", "pids taken from the scheduler's list, to see whether /proc shows them"),
        ("src/modules/procrights.rs", "the user namespace of pid 1 and of the scanner itself"),
        ("src/modules/sandboxes.rs", "the namespaces of pid 1 and of the scanner itself"),
        ("src/mounts.rs", "called from read_proc, whose final check covers it, and from code_from_writable_places, which checks at its end"),
        ("src/modules/secrets.rs", "the mapped file of a process, checked at the end of loaded_hash"),
        ("src/programs.rs", "the program file of a process, checked right after"),
        ("src/context.rs", "the uptime and boot time of the whole machine"),
        ("src/sys.rs", "open_descriptor, whose only caller (ProcInfo::input) checks the process after it"),
    ];
    let mut files = Vec::new();
    rust_files(std::path::Path::new("src"), &mut files);
    let mut wrong = Vec::new();
    for path in files {
        let name = path.to_string_lossy().replace('\\', "/");
        if name == "src/procinfo.rs"
            || name.starts_with("src/gui")
            || name == "src/sandbox.rs"
            || known.iter().any(|(k, _)| *k == name)
        {
            continue;
        }
        for line in code_lines(&name) {
            let reads_a_pid = line.contains("format!(\"/proc/{pid}/") || line.contains("format!(\"/proc/{who}/");
            if reads_a_pid && READS.iter().any(|read| line.contains(read)) && !line.contains(".verify(") {
                wrong.push(format!("{name}: {}", line.trim()));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "a read of a process by pid outside the known places (see this test):\n{}",
        wrong.join("\n")
    );
}
