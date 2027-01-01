//! NET-SUSP-PORT on the ports of IRC: a chat client that a package installed, unchanged, is quiet;
//! shells, interpreters running code of their own, network tools, programs outside the packages,
//! changed files and other ports are not. Made up in a temporary folder, with documentation
//! addresses.

use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::symlink;
use std::path::Path;

fn write(root: &Path, abs: &str, content: impl AsRef<[u8]>) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn link(root: &Path, abs: &str, target: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    symlink(target, p).expect("link");
}

fn uid() -> u32 {
    rustix::process::getuid().as_raw()
}

fn md5(text: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A package that ships these files exactly as given, and the files as it gave them.
fn package(root: &Path, name: &str, files: &[(&str, &str)]) {
    let list: String = files.iter().map(|(p, _)| format!("{p}\n")).collect();
    let sums: String = files.iter().map(|(p, c)| format!("{}  {}\n", md5(c), p.trim_start_matches('/'))).collect();
    write(root, &format!("/var/lib/dpkg/info/{name}.list"), list);
    write(root, &format!("/var/lib/dpkg/info/{name}.md5sums"), sums);
    for (path, content) in files {
        write(root, path, content);
    }
}

/// What runs: its program file, its command line, its environment and what its memory maps hold
/// besides the program file.
struct Client<'a> {
    exe: &'a str,
    cmdline: &'a [&'a str],
    environ: &'a str,
    libraries: &'a [&'a str],
}

impl<'a> Client<'a> {
    fn program(exe: &'a str) -> Self {
        Client { exe, cmdline: &[], environ: "HOME=/home/anna\0LANG=C.UTF-8\0", libraries: &[] }
    }
}

/// A computer where `client` has a connection to 192.0.2.10 on `port`.
fn machine(root: &Path, client: &Client, port: u16) {
    write(
        root,
        "/etc/passwd",
        format!("root:x:0:0:root:/root:/bin/bash\nanna:x:{}:{}::/home/anna:/bin/bash\n", uid(), uid()),
    );
    let pid = 4242;
    let base = format!("/proc/{pid}");
    write(
        root,
        &format!("{base}/stat"),
        format!("{pid} (x) S 1 {pid} {pid} 0 -1 4194560 0 0 0 0 0 0 0 0 20 0 1 0 100 0 0\n"),
    );
    write(root, &format!("{base}/status"), format!("Name:\tx\nPPid:\t1\nUid:\t{0} {0} {0} {0}\n", uid()));
    let cmdline: Vec<&str> = if client.cmdline.is_empty() { vec![client.exe] } else { client.cmdline.to_vec() };
    write(root, &format!("{base}/cmdline"), cmdline.iter().map(|a| format!("{a}\0")).collect::<String>());
    write(root, &format!("{base}/environ"), client.environ);
    link(root, &format!("{base}/exe"), client.exe);
    link(root, &format!("{base}/cwd"), "/home/anna");
    link(root, &format!("{base}/fd/3"), "socket:[77001]");
    let maps: String = std::iter::once(client.exe)
        .chain(client.libraries.iter().copied())
        .enumerate()
        .map(|(n, file)| format!("7f00{n:04x}0000-7f00{n:04x}1000 r-xp 00000000 08:01 {} {file}\n", 1000 + n))
        .collect();
    write(root, &format!("{base}/maps"), maps);
    write(
        root,
        "/proc/net/tcp",
        format!(
            "header\n   0: 0100000A:A000 0A0200C0:{port:04X} 01 00000000:00000000 00:00000000 00000000  {}        0 77001 2 0 0\n",
            uid()
        ),
    );
}

/// The findings of net_proc on this computer: (rule, level).
fn net_findings(client: &Client, port: u16, packages: impl Fn(&Path)) -> Vec<(String, Severity)> {
    let dir = tempfile::tempdir().expect("tmp");
    let root = dir.path();
    packages(root);
    machine(root, client, port);
    let opts = ScanOptions { modules: vec![ModuleId::NetProc], ..ScanOptions::default() };
    let report: Report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let mut found: Vec<(String, Severity)> = report.findings.iter().map(|f| (f.rule.clone(), f.severity)).collect();
    found.sort();
    found
}

/// The NET-SUSP-PORT findings of a scan of this computer.
fn port_findings(client: &Client, port: u16, packages: impl Fn(&Path)) -> Vec<Severity> {
    net_findings(client, port, packages).into_iter().filter(|(r, _)| r == "NET-SUSP-PORT").map(|(_, s)| s).collect()
}

fn chat_programs(root: &Path) {
    package(root, "konversation", &[("/usr/bin/konversation", "konversation program")]);
    package(root, "hexchat", &[("/usr/bin/hexchat", "hexchat program")]);
    package(root, "python3.13-minimal", &[("/usr/bin/python3.13", "python program")]);
    package(root, "perl-base", &[("/usr/bin/perl", "perl program")]);
    package(root, "pyirc", &[("/usr/share/pyirc/client.py", "import socket\n")]);
    package(root, "irssi-scripts", &[("/usr/share/irssi/client.pl", "use IO::Socket;\n")]);
    package(root, "netcat-openbsd", &[("/usr/bin/nc.openbsd", "nc program")]);
    package(root, "bash", &[("/usr/bin/bash", "bash program")]);
    package(root, "curl", &[("/usr/bin/curl", "curl program")]);
    package(root, "inetutils-telnet", &[("/usr/bin/inetutils-telnet", "telnet program")]);
    package(root, "telnet-old", &[("/usr/bin/telnet", "telnet program")]);
    package(root, "irssi", &[("/usr/bin/irssi", "irssi program")]);
    package(root, "weechat-curses", &[("/usr/bin/weechat", "weechat program")]);
}

#[test]
fn chat_clients_from_packages_on_the_ports_of_irc_are_quiet() {
    for exe in ["/usr/bin/konversation", "/usr/bin/hexchat", "/usr/bin/irssi", "/usr/bin/weechat"] {
        for port in [6667, 6666, 6669] {
            assert_eq!(port_findings(&Client::program(exe), port, chat_programs), vec![], "{exe} to {port}");
        }
    }
}

#[test]
fn a_packaged_client_written_in_python_or_perl_is_quiet() {
    let python = Client {
        cmdline: &["/usr/bin/python3", "-u", "/usr/share/pyirc/client.py"],
        ..Client::program("/usr/bin/python3.13")
    };
    assert_eq!(port_findings(&python, 6667, chat_programs), vec![]);
    let perl = Client { cmdline: &["perl", "-w", "/usr/share/irssi/client.pl"], ..Client::program("/usr/bin/perl") };
    assert_eq!(port_findings(&perl, 6667, chat_programs), vec![]);
}

#[test]
fn an_own_script_or_code_of_its_own_under_a_packaged_interpreter_is_high() {
    let own = [
        &["/usr/bin/python3", "/home/anna/bot.py"][..],
        &["/usr/bin/python3", "bot.py"],
        &["/usr/bin/python3", "-c", "import socket"],
        &["/usr/bin/python3", "-m", "pyirc"],
        &["/usr/bin/python3"],
        &["/usr/bin/python3", "-W", "ignore", "/usr/share/pyirc/client.py"],
    ];
    for cmdline in own {
        let client = Client { cmdline, ..Client::program("/usr/bin/python3.13") };
        assert_eq!(port_findings(&client, 6667, chat_programs), vec![Severity::High], "{cmdline:?}");
    }
    let perl = Client {
        cmdline: &["perl", "-e", "use IO::Socket", "/usr/share/irssi/client.pl"],
        ..Client::program("/usr/bin/perl")
    };
    assert_eq!(port_findings(&perl, 6667, chat_programs), vec![Severity::High]);
    // a packaged script that loads other code through its environment
    for environ in ["PYTHONPATH=/home/anna/lib\0", "LD_PRELOAD=/home/anna/x.so\0"] {
        let client = Client {
            cmdline: &["/usr/bin/python3", "/usr/share/pyirc/client.py"],
            environ,
            ..Client::program("/usr/bin/python3.13")
        };
        assert_eq!(port_findings(&client, 6667, chat_programs), vec![Severity::High], "{environ}");
    }
}

#[test]
fn shells_and_network_tools_from_packages_stay_high() {
    for exe in ["/usr/bin/nc.openbsd", "/usr/bin/bash", "/usr/bin/curl"] {
        assert_eq!(port_findings(&Client::program(exe), 6667, chat_programs), vec![Severity::High], "{exe}");
    }
}

#[test]
fn a_client_outside_the_packages_or_changed_or_with_foreign_code_is_high() {
    let home = |root: &Path| {
        chat_programs(root);
        write(root, "/home/anna/.local/bin/konversation", "konversation program");
    };
    assert_eq!(port_findings(&Client::program("/home/anna/.local/bin/konversation"), 6667, home), vec![Severity::High]);
    let changed = |root: &Path| {
        chat_programs(root);
        write(root, "/usr/bin/konversation", "konversation program, changed");
    };
    assert_eq!(port_findings(&Client::program("/usr/bin/konversation"), 6667, changed), vec![Severity::High]);
    let deleted = Client::program("/usr/bin/konversation (deleted)");
    assert_eq!(port_findings(&deleted, 6667, chat_programs), vec![Severity::High]);
    let injected = Client { libraries: &["/home/anna/.cache/x.so"], ..Client::program("/usr/bin/konversation") };
    assert_eq!(port_findings(&injected, 6667, chat_programs), vec![Severity::High]);
    let unchanged_script_changed = |root: &Path| {
        chat_programs(root);
        write(root, "/usr/share/pyirc/client.py", "import os\n");
    };
    let python = Client {
        cmdline: &["/usr/bin/python3", "/usr/share/pyirc/client.py"],
        ..Client::program("/usr/bin/python3.13")
    };
    assert_eq!(port_findings(&python, 6667, unchanged_script_changed), vec![Severity::High]);
}

#[test]
fn a_chat_client_on_other_backdoor_ports_is_still_high() {
    for port in [4444, 31337] {
        assert_eq!(
            port_findings(&Client::program("/usr/bin/konversation"), port, chat_programs),
            vec![Severity::High],
            "{port}"
        );
    }
}

#[test]
fn debians_telnet_file_is_telnet() {
    // Debian 13 links /usr/bin/telnet to /usr/bin/inetutils-telnet, and the process shows that file
    for port in [6667, 4444] {
        let telnet = net_findings(&Client::program("/usr/bin/telnet"), port, chat_programs);
        let debian =
            Client { cmdline: &["inetutils-telnet", "192.0.2.10"], ..Client::program("/usr/bin/inetutils-telnet") };
        let inetutils = net_findings(&debian, port, chat_programs);
        assert_eq!(inetutils, telnet, "port {port}");
        assert!(telnet.contains(&("NET-SUSP-PORT".to_string(), Severity::High)), "{telnet:?}");
        assert!(telnet.iter().any(|(r, s)| r == "NET-REVSHELL" && *s == Severity::Critical), "{telnet:?}");
    }
    // the other files Debian 13 runs under another name than the command's
    for (file, command) in
        [("ksh93", "ksh"), ("bsd-csh", "csh"), ("mksh-static", "mksh"), ("telnet.netkit", "telnet"), ("wget2", "wget")]
    {
        assert_eq!(scanner::procinfo::command_of(file), command);
    }
    assert_eq!(scanner::procinfo::command_of("nc.openbsd"), "nc.openbsd");
}
