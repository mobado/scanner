//! Names from the system that try to break out of a copied verify command: file names, a user name
//! and a process with spaces, quotes, `;`, `$( )`, `|` and a newline. Every command of every finding
//! must still split, in a shell, into exactly the words it was built from, with each name as one
//! whole word.

use scanner::config::Config;
use scanner::verify::words;
use scanner::{run_scan, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

/// Names that each try a different way out of a command.
const NAMES: [&str; 6] = ["a b", "x';id;'", "y$(id)z", "p|q", "new\nline", "s;t&&u"];

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn mode(root: &Path, abs: &str, mode: u32) {
    fs::set_permissions(root.join(abs.trim_start_matches('/')), fs::Permissions::from_mode(mode)).expect("chmod");
}

fn process(root: &Path, pid: u32, exe: &str) {
    let base = format!("/proc/{pid}");
    let name: String = exe.rsplit('/').next().expect("name").chars().take(15).collect();
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} ({name}) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\t{name}\nPPid:\t1\nUid:\t1000 1000 1000 1000\n"));
    write(root, &format!("{base}/cmdline"), format!("{exe}\0"));
    fs::create_dir_all(root.join(format!("proc/{pid}/fd"))).expect("fd");
    symlink(exe, root.join(format!("proc/{pid}/exe"))).expect("exe");
}

fn hostile_machine(root: &Path) {
    let mut passwd = String::from("root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    for (n, name) in NAMES.iter().enumerate() {
        let file = format!("/tmp/{name}");
        write(root, &file, b"\x7fELF hostile");
        mode(root, &file, 0o4755);
        write(root, &format!("/etc/cron.d/{name}"), format!("* * * * * root /tmp/{name}\n"));
        write(root, &format!("/etc/systemd/system/{name}.service"), format!("[Service]\nExecStart=/tmp/{name}\n"));
        write(
            root,
            &format!("/home/anna/.config/autostart/{name}.desktop"),
            format!("[Desktop Entry]\nType=Application\nExec=/tmp/{name}\n"),
        );
        process(root, 4000 + n as u32, &file);
        if !name.contains('\n') {
            passwd.push_str(&format!("{}:x:0:0::/root:/bin/bash\n", name.replace(':', "")));
        }
    }
    write(root, "/etc/passwd", passwd);
    write(
        root,
        "/etc/ld.so.preload",
        NAMES.iter().filter(|n| !n.contains('\n')).map(|n| format!("/tmp/{n}.so\n")).collect::<String>(),
    );
    write(
        root,
        "/root/.ssh/authorized_keys",
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl x';id;'\n",
    );
    process(root, 1, "/usr/lib/systemd/systemd");
}

#[test]
fn every_command_reads_as_built_and_every_name_stays_one_word() {
    let dir = tempfile::tempdir().expect("tempdir");
    hostile_machine(dir.path());
    let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &ScanOptions::default(), &|_| {});

    let mut lines = 0;
    let mut with_a_name = 0;
    for finding in &report.findings {
        for line in &finding.verify {
            lines += 1;
            let read = words(line).unwrap_or_else(|| panic!("{}: a shell cannot read {line:?}", finding.rule));
            let meant =
                line.intended_words().unwrap_or_else(|| panic!("{}: {line:?} was not built from parts", finding.rule));
            assert_eq!(read, meant, "{}: {line:?}", finding.rule);
            assert!(!line.contains('\n'), "{}: a new line in {line:?}", finding.rule);
            // a hostile name inside a word is the whole name, never cut at its special characters
            for name in NAMES {
                if read.iter().any(|w| w.contains(name)) {
                    with_a_name += 1;
                }
                for piece in ["id;", "$(id)", "p|q", "s;t"] {
                    if name.contains(piece) {
                        assert!(
                            !read.iter().any(|w| w == "id" || w == "u"),
                            "{}: a name became a command in {line:?}",
                            finding.rule
                        );
                    }
                }
            }
        }
    }
    eprintln!("{lines} commands, {with_a_name} with a planted name");
    assert!(lines > 20, "the scan should have found the planted things ({lines} commands)");
    assert!(with_a_name >= NAMES.len(), "the commands should name the planted files ({with_a_name})");
}

mod a_value_that_starts_with_a_dash {
    use scanner::verify::Verify;
    use std::fs;
    use std::path::Path;

    fn rust_files(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                rust_files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }

    /// Every fixed command that a finding's verify line starts with, as the source writes it.
    fn commands() -> Vec<String> {
        let mut files = Vec::new();
        rust_files(Path::new("src"), &mut files);
        let mut found = std::collections::BTreeSet::new();
        for file in files {
            let text = fs::read_to_string(&file).expect("read");
            for chunk in text.split("Verify::cmd(\"").skip(1) {
                if let Some(end) = chunk.find("\")") {
                    let command = chunk[..end].replace("\\\"", "\"");
                    if !command.contains('\\') {
                        found.insert(command);
                    }
                }
            }
        }
        found.into_iter().collect()
    }

    #[test]
    fn is_never_left_to_be_read_as_an_option() {
        let commands = commands();
        assert!(commands.len() > 40, "{} commands found", commands.len());
        for fixed in commands {
            let line = Verify::cmd(Box::leak(fixed.clone().into_boxed_str())).arg("-x");
            let words = line.intended_words().expect("words");
            let at = words.iter().rposition(|w| w == "-x").expect("the value is a word of its own");
            let before = words[at - 1].as_str();
            let program = words[0].as_str();
            // after `--`, or as the value of an option that takes one, or for a program that has no `--`
            let ok = before == "--"
                || (program == "journalctl" && ["-t", "-u", "-n", "-p", "-g", "-o"].contains(&before))
                || (program == "stat" && before == "-c")
                || (matches!(program, "ps" | "ss" | "lsof") && ["-p", "-u", "-o"].contains(&before))
                || ["getcap", "echo", "sudo"].contains(&program);
            assert!(ok, "{fixed:?} gives {:?}", line.text());
            // and the text a shell reads says the same
            assert_eq!(scanner::verify::words(&line.text()).expect("split"), words, "{fixed:?}");
        }
    }

    #[test]
    fn only_a_value_that_starts_with_a_dash_gets_the_marker() {
        assert_eq!(Verify::cmd("stat").arg("/etc/passwd").text(), "stat /etc/passwd");
        assert_eq!(Verify::cmd("stat").arg("--help").text(), "stat -- --help");
        assert_eq!(Verify::cmd("ls -l --time-style=full-iso").arg("-rf").text(), "ls -l --time-style=full-iso -- -rf");
        // the value of an option is its value, whatever it starts with
        assert_eq!(Verify::cmd("journalctl -t").arg("-x").text(), "journalctl -t -x");
        // once is enough
        assert_eq!(Verify::cmd("stat").arg("-a").arg("-b").text(), "stat -- -a -b");
        // a new command after a pipe starts again
        assert_eq!(Verify::cmd("ls").arg("-a").pipe(Verify::cmd("grep").arg("-v")).text(), "ls -- -a | grep -- -v");
    }

    #[test]
    fn a_unit_in_a_users_manager_is_shown_with_user() {
        use scanner::modules::persistence::{is_user_unit_path, unit_cat};
        for path in [
            "/home/anna/.config/systemd/user/x.service",
            "/etc/systemd/user/x.service",
            "/run/user/1000/systemd/user/x.service",
            "/usr/lib/systemd/user/x.service",
        ] {
            assert!(is_user_unit_path(path), "{path}");
        }
        assert!(!is_user_unit_path("/etc/systemd/system/x.service"));
        assert_eq!(
            unit_cat("/home/anna/.config/systemd/user/x.service", "x.service").text(),
            "systemctl --user cat x.service"
        );
        assert_eq!(unit_cat("/etc/systemd/system/x.service", "x.service").text(), "systemctl cat x.service");
    }
}
