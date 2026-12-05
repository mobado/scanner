//! Names from the system that try to break out of a copied check-it-yourself command: file
//! names, a user name and a process with spaces, quotes, `;`, `$( )`, `|` and a new line in
//! them. Every command of every finding must still read, in a shell, as exactly the words it
//! was built from, with each name as one whole word.

use scanner::config::Config;
use scanner::verify::words;
use scanner::{run_scan, ScanOptions, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;

/// Names that each try another way out of a command.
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
