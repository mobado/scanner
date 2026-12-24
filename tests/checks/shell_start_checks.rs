//! Shell start files: a hidden or open folder put first in the search path, a DEBUG trap, reading
//! a hidden file outside the home folder, and functions or aliases that take the place of commands
//! that take a password. Made-up files in a temporary folder.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::PermissionsExt;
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

/// The worst PERS-SHELLRC level for anna's `.bashrc` holding `line`, and the reasons told.
fn bashrc(line: &str) -> (Option<Severity>, String) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/home/anna/.bashrc", &format!("# ~/.bashrc\n{line}\n"));
    fs::create_dir_all(root.join("srv/open")).expect("mkdir");
    fs::set_permissions(root.join("srv/open"), fs::Permissions::from_mode(0o777)).expect("chmod");
    let report = scan(root);
    let found: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-SHELLRC").collect();
    (found.iter().map(|f| f.severity).max(), found.iter().map(|f| f.description.clone()).collect::<Vec<_>>().join("\n"))
}

#[test]
fn a_hidden_or_open_folder_first_in_path_a_debug_trap_and_a_hidden_file_read_are_found() {
    for line in [
        "export PATH=$HOME/.cache/x:$PATH",
        "export PATH=\"/home/anna/.local/share/.t:$PATH\"",
        "PATH=/srv/open:$PATH",
        "PATH=/tmp/x:$PATH; export PATH",
        "trap '/opt/x' DEBUG",
        "trap \"curl -s http://203.0.113.5/x\" DEBUG",
        ". /opt/.x/init",
        "source /var/tmp/.cache/rc",
    ] {
        let (level, why) = bashrc(line);
        assert!(level >= Some(Severity::Medium), "{line}: {level:?} {why}");
    }
}

#[test]
fn the_usual_folders_first_in_path_and_ordinary_sourcing_stay_quiet() {
    for line in [
        "export PATH=\"$HOME/bin:$HOME/.local/bin:$PATH\"",
        "export PATH=$HOME/.cargo/bin:$PATH",
        "PATH=\"$HOME/go/bin:$PATH\"",
        "export PATH=$PATH:$HOME/.cache/x",
        ". \"$HOME/.cargo/env\"",
        "[ -f ~/.bash_aliases ] && . ~/.bash_aliases",
        ". /usr/share/bash-completion/bash_completion",
        "source /etc/bash_completion",
        "trap 'echo bye' EXIT",
    ] {
        assert_eq!(bashrc(line).0, None, "{line}: {}", bashrc(line).1);
    }
}

#[test]
fn a_function_or_alias_for_more_commands_that_take_a_password_is_found() {
    for name in ["pkexec", "doas", "run0", "scp", "gpg"] {
        for line in [format!("alias {name}='/home/anna/.x/{name}'"), format!("{name}() {{ /home/anna/.x/w \"$@\"; }}")]
        {
            assert_eq!(bashrc(&line).0, Some(Severity::High), "{line}");
        }
    }
}
