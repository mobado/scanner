//! `/etc/environment` and `environment.d` are no shell files: the value is the rest of the line.
//! 0.40.65 read them as shell lines and kept only the first word of a value with blanks. Each
//! expectation is what libpam 1.7's pam_env (readenv) and systemd 257's environment.d generator
//! gave for the same text.

use scanner::config::Config;
use scanner::modules::persistence::hooks::{environment_d_values, pam_env_file_values};
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn pairs(found: Vec<(String, String, String)>) -> Vec<(String, String)> {
    found.into_iter().map(|(_, n, v)| (n, v)).collect()
}

fn owned(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter().map(|(n, v)| (n.to_string(), v.to_string())).collect()
}

#[test]
fn etc_environment_is_read_as_pam_env_reads_it() {
    for (text, want) in [
        (
            "JAVA_TOOL_OPTIONS=-Xmx1g -javaagent:/tmp/x.jar\n",
            vec![("JAVA_TOOL_OPTIONS", "-Xmx1g -javaagent:/tmp/x.jar")],
        ),
        ("LD_PRELOAD=/usr/lib/a.so /tmp/x.so\n", vec![("LD_PRELOAD", "/usr/lib/a.so /tmp/x.so")]),
        ("A=x y # c\n", vec![("A", "x y ")]),
        ("A=x;y && z\n", vec![("A", "x;y && z")]),
        ("export A=1 2\n", vec![("A", "1 2")]),
        ("  A=\"q r\" s\n", vec![("A", "q r\" s")]),
        ("A='x' y\n", vec![("A", "x' y")]),
        ("A=x\\\ny\nB=2\n", vec![("A", "xy"), ("B", "2")]),
        ("A = 1\n", vec![]),
        ("A=a\"b\"c\n", vec![("A", "a\"b\"c")]),
        ("export  A=1\n", vec![]),
        ("A=x#y\n", vec![("A", "x")]),
        ("#A=1\nB=2\n", vec![("B", "2")]),
        ("A=\"x y\"\n", vec![("A", "x y")]),
        // 0.40.67: a `#` ends the line even before a `\`, a `\` at the file's end gives nothing,
        // a blank after the `\` still goes on; all as libpam 1.7 on Debian 13 reads them
        ("A=x #\\\nB=2\n", vec![("A", "x "), ("B", "2")]),
        ("A=x #\\\nB=2", vec![("A", "x "), ("B", "2")]),
        ("A=x\\\nB=2 #c\\\nLD_PRELOAD=3\n", vec![("A", "xB=2 "), ("LD_PRELOAD", "3")]),
        ("A=x\\\n#c\nB=2\n", vec![("A", "x"), ("B", "2")]),
        ("A=\"x #y\"\\\nB=2\n", vec![("A", "x "), ("B", "2")]),
        ("A=x \\#y\nB=2\n", vec![("A", "x \\"), ("B", "2")]),
        ("A=x \\ \nB=2\n", vec![("A", "x B=2")]),
        ("A=x\\\\\nB=2\n", vec![("A", "x\\B=2")]),
        ("A=/opt/x.so\\", vec![]),
        ("B=1\nA=/opt/x\\", vec![("B", "1")]),
        ("A=\"x\n", vec![("A", "x")]),
        ("a-b=1\nA=2\n", vec![("A", "2")]),
        ("A=  lead\n", vec![("A", "  lead")]),
    ] {
        assert_eq!(pairs(pam_env_file_values(text)), owned(&want), "{text:?}");
    }
}

#[test]
fn environment_d_is_read_as_systemd_reads_it() {
    for (text, want) in [
        (
            "JAVA_TOOL_OPTIONS=-Xmx1g -javaagent:/tmp/x.jar\n",
            vec![("JAVA_TOOL_OPTIONS", "-Xmx1g -javaagent:/tmp/x.jar")],
        ),
        ("LD_PRELOAD=/usr/lib/a.so /tmp/x.so\n", vec![("LD_PRELOAD", "/usr/lib/a.so /tmp/x.so")]),
        ("A=x y # c\n", vec![("A", "x y # c")]),
        ("A=x;y && z\n", vec![("A", "x;y && z")]),
        ("export A=1 2\n", vec![]),
        ("  A=\"q r\" s\n", vec![("A", "q rs")]),
        ("A='x' y\n", vec![("A", "xy")]),
        ("A=x\\\ny\nB=2\n", vec![("A", "xy"), ("B", "2")]),
        ("A = 1\n", vec![("A", "1")]),
        ("A=a\"b\"c\n", vec![("A", "a\"b\"c")]),
        ("A=x#y\n", vec![("A", "x#y")]),
        ("#A=1\nB=2\n", vec![("B", "2")]),
        (";A=1\nB=2\n", vec![("B", "2")]),
        ("A=\"x y\"\n", vec![("A", "x y")]),
        ("a-b=1\nA=2\n", vec![("A", "2")]),
        ("A=  lead\n", vec![("A", "lead")]),
        ("A=x 'y z' w\n", vec![("A", "x 'y z' w")]),
        ("A=\"a\\\"b\" c\n", vec![("A", "a\"bc")]),
        ("A=${B:-/tmp/x.so}\n", vec![("A", "/tmp/x.so")]),
        ("B=/tmp\nA=$B/x.so\n", vec![("B", "/tmp"), ("A", "/tmp/x.so")]),
        ("A=x\\ y\n", vec![("A", "x y")]),
        ("  A = 1 \n", vec![("A", "1")]),
        // 0.40.67: a comment ends at its line end even after `\`, and a value the file ends in
        // (an open quote, a last `\`, no line end) is kept, as systemd 257 does
        ("# c \\\nLD_PRELOAD=/opt/x.so\n", vec![("LD_PRELOAD", "/opt/x.so")]),
        ("; c \\\nLD_PRELOAD=/opt/y\n", vec![("LD_PRELOAD", "/opt/y")]),
        ("LD_PRELOAD=\"/opt/x.so", vec![("LD_PRELOAD", "/opt/x.so")]),
        ("LD_PRELOAD=\"/opt/x.so\n", vec![("LD_PRELOAD", "/opt/x.so\n")]),
        ("LD_PRELOAD='/opt/x.so", vec![("LD_PRELOAD", "/opt/x.so")]),
        ("LD_PRELOAD=/opt/x.so\\", vec![("LD_PRELOAD", "/opt/x.so")]),
        ("LD_PRELOAD=/opt/x.so", vec![("LD_PRELOAD", "/opt/x.so")]),
        ("A=\"x\\", vec![("A", "x")]),
        ("A='x y  ", vec![("A", "x y  ")]),
        ("A=\"x y  ", vec![("A", "x y  ")]),
        ("A=x  \\", vec![("A", "x  ")]),
        ("A=1 \\\nB=2", vec![("A", "1 B=2")]),
        ("A=\"a\"b  ", vec![("A", "ab")]),
        ("A=x\\\n# c\nB=2\n", vec![("A", "x# c"), ("B", "2")]),
        // the blanks before a `\` that goes on are kept, and `$$` is a `$` (found by the lab's
        // comparison with the generator)
        ("A=x \\\n", vec![("A", "x ")]),
        ("A=x \\\n  y\n", vec![("A", "x   y")]),
        ("A=x \\\n  \n", vec![("A", "x ")]),
        ("B=1\nA=$$B\n", vec![("B", "1"), ("A", "$B")]),
        ("B=1\nA=$$$B\n", vec![("B", "1"), ("A", "$1")]),
        ("B=1\nA='$$'\n", vec![("B", "1"), ("A", "$")]),
        ("B=1\nA=${B}$$\n", vec![("B", "1"), ("A", "1$")]),
    ] {
        assert_eq!(pairs(environment_d_values(text)), owned(&want), "{text:?}");
    }
}

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_value_with_blanks_in_an_environment_file_is_judged_whole() {
    for file in ["/etc/environment", "/etc/environment.d/50-x.conf", "/home/anna/.config/environment.d/50-x.conf"] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
        write(root, file, "JAVA_TOOL_OPTIONS=-Xmx1g -javaagent:/tmp/x.jar\n");
        let report = scan(root);
        let inject: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-ENV-INJECT").collect();
        assert!(
            inject.iter().any(|f| f.severity >= Severity::High && f.evidence.contains("/tmp/x.jar")),
            "{file}: {inject:?}"
        );
    }
}

#[test]
fn the_search_path_of_etc_environment_is_its_whole_value() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    // a folder others can write, in a value with a blank: pam_env takes it all
    fs::create_dir_all(root.join("srv/open dir")).expect("mkdir");
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(root.join("srv/open dir"), fs::Permissions::from_mode(0o777)).expect("chmod");
    write(root, "/etc/environment", "PATH=/srv/open dir:/usr/local/bin:/usr/bin:/bin\n");
    let report = scan(root);
    let shellrc: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-SHELLRC").collect();
    assert!(
        shellrc.iter().any(|f| f.severity >= Severity::High && f.evidence.contains("/srv/open dir")),
        "{shellrc:?}"
    );
    // an ordinary search path is quiet, and a shell word there means nothing
    write(root, "/etc/environment", "PATH=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\n");
    assert!(scan(root).findings.iter().all(|f| f.rule != "PERS-SHELLRC"));
}

/// `A=$A$A` on line after line doubles the value each time: the value stops at its cap, which the
/// report says, and the scan ends at once.
#[test]
fn a_value_that_doubles_on_every_line_stops_at_its_cap_and_says_so() {
    let mut text = String::from("A=xxxxxxxxxxxxxxxx\n");
    text.push_str(&"A=$A$A\n".repeat(60));
    let (values, cut) = scanner::modules::persistence::hooks::environment_d_values_capped(&text);
    assert!(cut);
    assert!(values.iter().all(|(_, _, v)| v.len() <= scanner::modules::persistence::hooks::EXPANDED_VALUE));
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    write(root, "/etc/environment.d/50-x.conf", &text);
    let json = serde_json::to_string(&scan(root)).expect("json");
    assert!(json.contains("/etc/environment.d/50-x.conf stopped at its limit of 65536"), "the cap is not said");
}

/// A long line of many assignments in a shell start file is read without a copy of the line for
/// each assignment (0.40.66 before its release took memory by the square of the line's length).
#[test]
fn a_long_line_of_many_assignments_is_read_in_proportion() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/home/anna/.bashrc", &"A=1;".repeat(400_000));
    let started = std::time::Instant::now();
    scan(root);
    assert!(started.elapsed() < std::time::Duration::from_secs(60), "{:?}", started.elapsed());
}

/// Three ways 0.40.66 lost a variable of an environment.d file that systemd sets (0.40.65 found
/// them): a comment ending in `\`, a quote never closed, a `\` as the file's last character.
/// (`LD_PRELOAD` in environment.d is no rule of any version, so a variable that is judged stands
/// in for it.)
#[test]
fn a_variable_after_a_comment_ending_in_a_backslash_or_at_the_end_of_the_file_is_found() {
    for text in [
        "# note \\\nJAVA_TOOL_OPTIONS=-javaagent:/opt/x.so\n",
        "JAVA_TOOL_OPTIONS=\"-javaagent:/opt/x.so",
        "JAVA_TOOL_OPTIONS=-javaagent:/opt/x.so\\",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
        write(root, "/etc/environment.d/50-x.conf", text);
        let report = scan(root);
        assert!(
            report.findings.iter().any(|f| f.rule == "PERS-ENV-INJECT" && f.evidence.contains("/opt/x.so")),
            "{text:?}: {:?}",
            report.findings.iter().map(|f| (&f.rule, f.severity)).collect::<Vec<_>>()
        );
    }
}

fn env_inject(report: &Report, path: &str) -> Option<Severity> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-ENV-INJECT" && f.evidence.split('\n').next() == Some(path))
        .map(|f| f.severity)
        .max()
}

fn home_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    dir
}

/// 0.40.68: `LD_PRELOAD` in environment.d and `~/.pam_environment` loads a library into what the
/// user's systemd starts, without root. Each library is judged; one the settings allow is quiet.
#[test]
fn ld_preload_in_environment_d_and_pam_environment_is_found() {
    let file = "/home/anna/.config/environment.d/x.conf";
    for (text, want) in [
        ("LD_PRELOAD=/opt/x.so\n", Some(Severity::High)),
        ("LD_PRELOAD=/tmp/x.so\n", Some(Severity::Critical)),
        ("LD_PRELOAD=/home/anna/.x.so\n", Some(Severity::Critical)),
        ("LD_PRELOAD=/opt/a.so:/tmp/b.so\n", Some(Severity::Critical)),
        ("LD_PRELOAD=\"/opt/a.so /opt/b.so\"\n", Some(Severity::High)),
        // the three forms 0.40.66 lost, each followed by LD_PRELOAD
        ("# note \\\nLD_PRELOAD=/opt/x.so\n", Some(Severity::High)),
        ("LD_PRELOAD=\"/opt/x.so", Some(Severity::High)),
        ("LD_PRELOAD=/opt/x.so\\", Some(Severity::High)),
        ("LD_PRELOAD=\n", None),
    ] {
        let dir = home_root();
        write(dir.path(), file, text);
        assert_eq!(env_inject(&scan(dir.path()), file), want, "{text:?}");
    }
    let dir = home_root();
    write(dir.path(), "/home/anna/.pam_environment", "LD_PRELOAD DEFAULT=/opt/x.so\n");
    assert_eq!(env_inject(&scan(dir.path()), "/home/anna/.pam_environment"), Some(Severity::High));
    // a library the settings allow is quiet
    let dir = home_root();
    let allowed = format!("/usr/lib/{}/libgtk3-nocsd.so.0", scanner::multiarch!());
    write(dir.path(), &allowed, "x");
    write(dir.path(), file, &format!("LD_PRELOAD={allowed}\n"));
    let cfg = Config::default();
    if cfg.allowed_preload(Some(&SysRoot::new(dir.path())), None, &allowed) {
        assert_eq!(env_inject(&scan(dir.path()), file), None);
    }
}

/// `/etc/environment` and the shell's files already report `LD_PRELOAD` (`PERS-SHELLRC`): no
/// second finding for the same line.
#[test]
fn ld_preload_where_it_was_reported_before_gives_no_second_finding() {
    for file in ["/etc/environment", "/home/anna/.bashrc", "/etc/profile.d/x.sh"] {
        let dir = home_root();
        write(dir.path(), file, "LD_PRELOAD=/opt/x.so\n");
        let report = scan(dir.path());
        assert_eq!(env_inject(&report, file), None, "{file}");
        assert!(
            report.findings.iter().any(|f| f.rule == "PERS-SHELLRC" && f.evidence.contains("/opt/x.so")),
            "{file}: still found as before"
        );
    }
}

/// A folder of `LD_LIBRARY_PATH` that is temporary is High in every file read; others are quiet.
#[test]
fn a_temporary_folder_in_ld_library_path_is_high() {
    for file in ["/home/anna/.config/environment.d/x.conf", "/home/anna/.bashrc", "/etc/environment"] {
        let dir = home_root();
        write(dir.path(), file, "LD_LIBRARY_PATH=/usr/local/cuda/lib64:/tmp/l\n");
        assert_eq!(env_inject(&scan(dir.path()), file), Some(Severity::High), "{file}");
        let dir = home_root();
        write(dir.path(), file, "LD_LIBRARY_PATH=/usr/local/cuda/lib64\n");
        assert_eq!(env_inject(&scan(dir.path()), file), None, "{file}");
    }
}

/// 0.40.68: systemd also reads /usr/lib/environment.d and /run/environment.d. Debian's
/// 99-environment.conf links to /etc/environment, which is read once.
#[test]
fn the_package_and_run_folders_of_environment_d_are_read_and_a_link_once() {
    for file in ["/usr/lib/environment.d/50-x.conf", "/run/environment.d/50-x.conf"] {
        let dir = home_root();
        write(dir.path(), file, "JAVA_TOOL_OPTIONS=-javaagent:/tmp/x.jar\n");
        assert_eq!(env_inject(&scan(dir.path()), file), Some(Severity::High), "{file}");
    }
    let dir = home_root();
    write(dir.path(), "/etc/environment", "JAVA_TOOL_OPTIONS=-javaagent:/tmp/x.jar\n");
    fs::create_dir_all(dir.path().join("usr/lib/environment.d")).expect("mkdir");
    std::os::unix::fs::symlink(
        "../../../etc/environment",
        dir.path().join("usr/lib/environment.d/99-environment.conf"),
    )
    .expect("link");
    let report = scan(dir.path());
    let inject: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-ENV-INJECT").collect();
    assert_eq!(inject.len(), 1, "{inject:?}");
    assert!(scanner::baseline::newly_tracked("/usr/lib/environment.d/50-x.conf"));
}

#[test]
fn the_three_lost_forms_are_found_in_a_scan_of_every_module() {
    let file = "/home/anna/.config/environment.d/x.conf";
    for text in ["# note \\\nLD_PRELOAD=/opt/x.so\n", "LD_PRELOAD=\"/opt/x.so", "LD_PRELOAD=/opt/x.so\\"] {
        let dir = home_root();
        write(dir.path(), file, text);
        let opts = ScanOptions { modules: ModuleId::ALL.to_vec(), ..ScanOptions::default() };
        let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {});
        assert_eq!(env_inject(&report, file), Some(Severity::High), "{text:?}");
    }
}
