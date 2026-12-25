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
