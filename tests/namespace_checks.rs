//! The paths in /proc/<pid>/exe and maps are those of the process's own mount namespace, which any
//! user can set up with bwrap. Files are compared by what the kernel knows about them.
//! (`scripts/namespace-test.sh` tests the same with real namespaces.)
#![allow(clippy::disallowed_methods)] // tests start programs of their own

use scanner::config::Config;
use scanner::modules::secrets::judge_reader;
use scanner::modules::wallet::judge_holder;
use scanner::modules::{proc_audit, Collector, ScanCtx};
use scanner::mounts::{examine, executable_mappings, find_in_process_root, Mounts};
use scanner::procinfo::{browser_module_of, Account, ProcInfo};
use scanner::sys::{read_found, sha256_reader};
use scanner::{Finding, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt};
use std::path::Path;

fn write(root: &Path, path: &str, text: &str) {
    let full = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
    fs::write(full, text).expect("write");
}

fn link(root: &Path, path: &str, target: &str) {
    let full = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
    symlink(target, full).expect("link");
}

/// The same file under a second name, as a bind mount shows it.
fn same_file(root: &Path, from: &str, to: &str) {
    let to = root.join(to.trim_start_matches('/'));
    fs::create_dir_all(to.parent().expect("parent")).expect("mkdir");
    fs::hard_link(root.join(from.trim_start_matches('/')), to).expect("hard link");
}

/// A `/proc/<pid>/maps` line for the file at `real`, shown as `shown`.
fn map(root: &Path, real: &str, shown: &str) -> String {
    let m = fs::metadata(root.join(real.trim_start_matches('/'))).expect("metadata");
    let (major, minor) = (rustix::fs::major(m.dev()), rustix::fs::minor(m.dev()));
    format!("7f0000000000-7f0000001000 r-xp 00000000 {major:02x}:{minor:02x} {} {shown}\n", m.ino())
}

/// The namespaces of a process: its mount namespace and its user namespace.
fn spaces(root: &Path, who: &str, mount: u32, user: u32) {
    // a process's mount table that can be read: an ordinary mount and nothing else
    if who != "self" && who != "1" {
        write(root, &format!("/proc/{who}/mountinfo"), "30 1 8:1 / / rw - ext4 /dev/sda1 rw\n");
    }
    link(root, &format!("/proc/{who}/ns/mnt"), &format!("mnt:[{mount}]"));
    link(root, &format!("/proc/{who}/ns/user"), &format!("user:[{user}]"));
}

/// A process that shows some path as its program while the file at `real` runs (a test folder has no
/// magic links, so /proc/<pid>/exe is a second name for that file).
fn process(root: &Path, pid: u32, real: &str, user_namespace: u32) {
    spaces(root, &pid.to_string(), 100 + pid, user_namespace);
    same_file(root, real, &format!("/proc/{pid}/exe"));
}

fn host(root: &Path) {
    spaces(root, "self", 1, 1);
    spaces(root, "1", 1, 1);
    write(root, "/usr/bin/ssh-agent", "the real one");
    write(root, "/usr/lib/libcrypto.so.3", "the real library");
    write(root, "/home/anna/x/impostor", "another program");
}

fn judged(root: &Path, pid: u32, path: &str) -> Option<Mounts> {
    examine(&SysRoot::new(root), pid, path)
}

#[test]
fn a_program_is_the_file_that_runs_not_the_path_it_shows() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let agent = "/usr/bin/ssh-agent";
    // in the host's namespace, paths mean what they say
    spaces(root, "10", 1, 1);
    assert_eq!(judged(root, 10, agent), None);
    // the installed file in a user's own namespace
    process(root, 11, agent, 9);
    let honest = judged(root, 11, agent).expect("own namespace");
    assert!(honest.user_made && honest.claimed.is_none(), "{honest:?}");
    // another file at its path, made without root and made by root
    process(root, 12, "/home/anna/x/impostor", 9);
    let posing = judged(root, 12, agent).expect("own namespace");
    assert!(posing.user_made && posing.installed_here && !posing.own_flatpak);
    assert_eq!(posing.claimed.as_deref(), Some(agent));
    process(root, 13, "/home/anna/x/impostor", 1);
    let contained = judged(root, 13, agent).expect("own namespace");
    assert!(!contained.user_made && contained.claimed.as_deref() == Some(agent));
    // a user's own file does not become the installed one by being deleted
    let upgraded = judged(root, 12, &format!("{agent} (deleted)")).expect("own namespace");
    assert_eq!(upgraded.claimed.as_deref(), Some(agent));
    // a path where this computer has nothing
    process(root, 14, "/home/anna/x/impostor", 9);
    let nowhere = judged(root, 14, "/app/extra/chrome").expect("own namespace");
    assert!(!nowhere.installed_here && nowhere.claimed.is_some());
}

#[test]
fn flatpaks_of_the_system_count_and_those_of_one_person_do_not() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let system = "/var/lib/flatpak/app/org.example.App/x86_64/stable/abc/files";
    let own = "/home/anna/.local/share/flatpak/app/org.example.App/x86_64/stable/abc/files";
    let old = "/var/lib/flatpak/.removed/abc-XYZ/files";
    write(root, &format!("{system}/bin/app"), "the app");
    write(root, &format!("{own}/bin/app"), "the app, installed for anna");
    write(root, &format!("{old}/bin/app"), "the version before the update");
    let info = |base: &str| format!("[Application]\nname=org.example.App\n[Instance]\napp-path={base}\n");
    let ask = |pid: u32, real: &str, said: &str| {
        process(root, pid, real, 9);
        write(root, &format!("/proc/{pid}/root/.flatpak-info"), &info(said));
        judged(root, pid, "/app/bin/app").expect("own namespace")
    };
    let found = ask(20, &format!("{system}/bin/app"), system);
    assert!(found.system_flatpak && found.claimed.is_none(), "{found:?}");
    // updated while running: its files were moved aside
    let moved = ask(21, &format!("{old}/bin/app"), system);
    assert!(moved.system_flatpak && moved.claimed.is_none(), "{moved:?}");
    let personal = ask(22, &format!("{own}/bin/app"), own);
    assert!(personal.own_flatpak && !personal.system_flatpak && personal.claimed.is_some(), "{personal:?}");
    // a sandbox that claims to be the system's while another file runs, also through ".."
    for (pid, said) in [(23, system.to_string()), (24, format!("{system}/../../../../../../../../../home/anna/x"))] {
        let lie = ask(pid, "/home/anna/x/impostor", &said);
        assert!(!lie.system_flatpak && !lie.own_flatpak && lie.claimed.is_some(), "{lie:?}");
    }
    // what the sandbox says about itself is only read when it is a regular file
    process(root, 25, &format!("{system}/bin/app"), 9);
    write(root, "/tmp/info", &info(system));
    link(root, "/proc/25/root/.flatpak-info", root.join("tmp/info").to_str().expect("path"));
    assert!(judged(root, 25, "/app/bin/app").expect("own namespace").claimed.is_some());
}

#[test]
fn libraries_in_a_namespace_must_be_the_files_their_paths_name() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    write(root, "/home/anna/x/library", "another library");
    let (agent, crypto) = ("/usr/bin/ssh-agent", "/usr/lib/libcrypto.so.3");
    // honest: the host's library shows at its path
    process(root, 30, agent, 9);
    write(root, "/proc/30/maps", &(map(root, agent, agent) + &map(root, crypto, crypto)));
    same_file(root, crypto, "/proc/30/root/usr/lib/libcrypto.so.3");
    same_file(root, agent, "/proc/30/root/usr/bin/ssh-agent");
    // another file mounted over it
    process(root, 31, agent, 9);
    write(root, "/proc/31/maps", &(map(root, agent, agent) + &map(root, "/home/anna/x/library", crypto)));
    same_file(root, "/home/anna/x/library", "/proc/31/root/usr/lib/libcrypto.so.3");
    // ... and the real one mounted back on top afterwards
    process(root, 32, agent, 9);
    write(root, "/proc/32/maps", &map(root, "/home/anna/x/library", crypto));
    same_file(root, crypto, "/proc/32/root/usr/lib/libcrypto.so.3");
    // a deleted file that cannot be looked at proves nothing
    process(root, 33, agent, 9);
    write(root, "/proc/33/maps", &map(root, "/home/anna/x/library", &format!("{crypto} (deleted)")));
    // root can open the mapped file itself: here it is a different file than the path names
    process(root, 34, agent, 9);
    write(root, "/proc/34/maps", &map(root, crypto, crypto));
    same_file(root, "/home/anna/x/library", "/proc/34/map_files/7f0000000000-7f0000001000");
    let sys = SysRoot::new(root);
    let foreign = |pid: u32| {
        let p = ProcInfo { pid, exe: Some(agent.into()), mounts: examine(&sys, pid, agent), ..ProcInfo::default() };
        p.foreign_code_strict(&sys).expect("maps")
    };
    assert_eq!(foreign(30), Vec::<String>::new());
    for pid in [31, 32, 34] {
        assert_eq!(foreign(pid), [crypto], "{pid}");
    }
    assert_eq!(foreign(33), [format!("{crypto} (deleted)")]);
    // the maps lines are read as the kernel writes them
    let lines = "7f1-7f2 r-xp 00001000 103:02 29235388   /usr/lib/a b.so (deleted)\n7f3-7f4 rw-p 00000000 103:02 5 /usr/lib/data\n7f5-7f6 r-xp 00000000 00:00 0 [vdso]\n";
    let read: Vec<_> = executable_mappings(lines).map(|m| (m.range, m.device, m.inode, m.path)).collect();
    assert_eq!(read, [("7f1-7f2", (0x103, 2), 29235388, "/usr/lib/a b.so (deleted)")]);
}

/// A process as `read_proc` gives it when its program file is not the one at `claimed`.
fn posing(pid: u32, claimed: &str, user_made: bool, own_flatpak: bool) -> ProcInfo {
    let mounts = Mounts {
        namespace: format!("mnt:[{}]", 100 + pid),
        user_made,
        own_flatpak,
        claimed: Some(claimed.into()),
        installed_here: !claimed.starts_with("/app/"),
        ..Mounts::default()
    };
    // made without root, the path shown is the one that reaches the real file
    let shown = if user_made { format!("/proc/{pid}/root{claimed}") } else { claimed.to_string() };
    ProcInfo { pid, ppid: 1, uid: 1000, state: 'S', exe: Some(shown), mounts: Some(mounts), ..ProcInfo::default() }
}

fn anna() -> Vec<Account> {
    vec![Account { name: "anna".into(), uid: 1000, gid: 1000, home: "/home/anna".into(), shell: "/bin/bash".into() }]
}

#[test]
fn a_posing_program_earns_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/proc/40/maps", "7f0-7f1 r-xp 00000000 08:01 42 /usr/lib/x86_64-linux-gnu/libc.so.6\n");
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: anna(),
    };
    for user_made in [true, false] {
        let firefox = posing(40, "/usr/lib/firefox-esr/firefox-esr", user_made, false);
        assert!(!firefox.is_clean_program(&ctx, &["firefox-esr"]), "{user_made}");
        assert!(browser_module_of(&posing(40, "/opt/google/chrome/chrome", user_made, false), &ctx.accounts).is_none());
        let found =
            judge_holder(&ctx, 1000, "org.freedesktop.secrets", &posing(40, "/usr/bin/ksecretd", user_made, false))
                .expect("reported");
        assert_eq!(found.severity, Severity::High);
        assert!(found.title.contains("not the installed one"), "{}", found.title);
    }
    // made without root, no path or name counts at all
    let firefox = posing(40, "/usr/lib/firefox-esr/firefox-esr", true, false);
    assert!(!firefox.is_program(&["firefox-esr"]) && firefox.program_name().is_none());
    assert_ne!(judge_reader(&cfg, "browser passwords or cookies", firefox.exe_path().expect("exe")), None);
    // the real one still counts
    let chrome = ProcInfo { pid: 40, uid: 1000, exe: Some("/opt/google/chrome/chrome".into()), ..ProcInfo::default() };
    assert!(browser_module_of(&chrome, &ctx.accounts).is_some() && chrome.is_clean_program(&ctx, &["chrome"]));
}

/// Run the process checks over these processes.
fn audit(root: &Path, processes: &[ProcInfo]) -> Vec<Finding> {
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes,
        accounts: anna(),
    };
    let mut col = Collector::default();
    proc_audit::run(&ctx, &mut col);
    col.findings
}

#[test]
fn posing_programs_are_reported_and_bubblewrap_does_not_explain_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let cookies = "/home/anna/.mozilla/firefox/x.default/cookies.sqlite";
    let bwrap = ProcInfo {
        pid: 2000,
        ppid: 1,
        uid: 1000,
        state: 'S',
        exe: Some("/usr/bin/bwrap".into()),
        ..ProcInfo::default()
    };
    let under_bwrap = |mut p: ProcInfo| {
        p.ppid = 2000;
        spaces(root, &p.pid.to_string(), 100 + p.pid, 9);
        p
    };
    let processes = [
        bwrap,
        under_bwrap(posing(70, "/usr/lib/firefox-esr/firefox-esr", true, false)),
        under_bwrap(posing(71, "/usr/bin/ls", true, false)),
        // an honest installed program under bubblewrap, and one from a home folder
        under_bwrap(ProcInfo {
            pid: 72,
            uid: 1000,
            state: 'S',
            exe: Some("/usr/bin/yes".into()),
            ..ProcInfo::default()
        }),
        under_bwrap(ProcInfo {
            pid: 73,
            uid: 1000,
            state: 'S',
            exe: Some("/home/anna/x/miner".into()),
            ..ProcInfo::default()
        }),
        // containers (the user's own and root's), a user's Flatpaks, and a container made by root
        // without a user namespace
        posing(80, "/usr/bin/ls", true, false),
        posing(84, "/usr/bin/ls", true, false),
        posing(85, "/usr/bin/ls", true, false),
        posing(81, "/app/bin/firefox", true, true),
        posing(82, "/app/bin/some-game", true, true),
        posing(83, "/usr/bin/ssh-agent", false, false),
    ];
    let own = "0::/user.slice/user-1000.slice/user@1000.service/app.slice";
    write(root, "/proc/80/cgroup", &format!("{own}/libpod-1.scope\n"));
    // `systemd-run --user --scope --unit=docker-x`
    write(root, "/proc/84/cgroup", &format!("{own}/docker-x.scope\n"));
    write(root, "/proc/85/cgroup", "0::/system.slice/docker-abc.scope\n");
    link(root, "/proc/70/fd/3", cookies);
    let found = audit(root, &processes);
    let of = |rule: &str, pid: u32| {
        found.iter().find(|f| f.rule == rule && f.evidence.contains(&format!("PID {pid} "))).map(|f| f.severity)
    };
    assert_eq!(of("PROC-FAKE-PROGRAM", 70), Some(Severity::High));
    assert_eq!(of("PROC-FAKE-PROGRAM", 71), Some(Severity::High));
    // only a group made by root makes it quieter
    assert_eq!(of("PROC-FAKE-PROGRAM", 80), Some(Severity::High));
    assert_eq!(of("PROC-FAKE-PROGRAM", 84), Some(Severity::High));
    assert_eq!(of("PROC-FAKE-PROGRAM", 85), Some(Severity::Low));
    assert_eq!(of("PROC-FAKE-PROGRAM", 81), Some(Severity::Medium));
    for pid in [72, 73, 82, 83] {
        assert_eq!(of("PROC-FAKE-PROGRAM", pid), None, "{pid}");
    }
    // posing as the browser while holding its cookies is the most severe
    assert_eq!(of("PROC-SECRET-ACCESS", 70), Some(Severity::Critical));
    let spaces: String = found.iter().filter(|f| f.rule == "PROC-NAMESPACE").map(|f| f.evidence.as_str()).collect();
    for pid in [70, 71, 73] {
        assert!(spaces.contains(&format!("PID {pid} ")), "{pid}: {spaces}");
    }
    assert!(!spaces.contains("PID 72 "), "{spaces}");
}

/// A named pipe, which makes whoever opens it for reading wait for a writer.
fn pipe(root: &Path, path: &str) {
    let full = root.join(path.trim_start_matches('/'));
    fs::create_dir_all(full.parent().expect("parent")).expect("mkdir");
    assert!(std::process::Command::new("mkfifo").arg(full).status().expect("mkfifo").success());
}

/// Run `work`, and fail rather than hang if it waits for something.
fn finishes<T: Send + 'static>(work: impl FnOnce() -> T + Send + 'static) -> T {
    let (send, receive) = std::sync::mpsc::channel();
    std::thread::spawn(move || send.send(work()));
    receive.recv_timeout(std::time::Duration::from_secs(20)).expect("the scanner waits for ever")
}

#[test]
fn what_lies_in_a_processs_root_cannot_lead_the_scanner_away_or_make_it_wait() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/lib/real.so", "the library");
    write(root, "/proc/90/root/usr/lib/real.so", "the library the process has");
    // a link out of the process's root, a link inside it, a linked folder, a pipe, a folder
    link(root, "/proc/90/root/usr/lib/out.so", root.join("usr/lib/real.so").to_str().expect("path"));
    link(root, "/proc/90/root/usr/lib/in.so", "real.so");
    link(root, "/proc/90/root/opt", root.join("usr").to_str().expect("path"));
    pipe(root, "/proc/90/root/usr/lib/pipe.so");
    let sys = SysRoot::new(root);
    let hash = |path: &str| {
        find_in_process_root(&sys, 90, path)
            .and_then(|found| read_found(&found).ok())
            .and_then(|file| sha256_reader(file, 1 << 20))
    };
    assert_eq!(hash("/usr/lib/real.so"), Some(scanner::sys::sha256_bytes(b"the library the process has")));
    for path in [
        "/usr/lib/out.so",
        "/usr/lib/in.so",
        "/opt/lib/real.so",
        "/usr/lib",
        "/usr/lib/../lib/real.so",
        "usr/lib/real.so",
        "/usr/lib/gone.so",
    ] {
        assert_eq!(hash(path), None, "{path}");
    }
    let sys = SysRoot::new(root);
    assert_eq!(
        finishes(move || find_in_process_root(&sys, 90, "/usr/lib/pipe.so").map(|found| read_found(&found).is_ok())),
        Some(false)
    );
}

#[test]
fn a_pipe_in_place_of_a_file_does_not_stop_a_scan() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_path_buf();
    write(&root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    // pipes wherever anyone may put them, also behind a link
    for path in [
        "/home/anna/.bashrc",
        "/home/anna/.ssh/authorized_keys",
        "/home/anna/.config/autostart/x.desktop",
        "/tmp/.hidden",
        "/home/anna/pipe",
    ] {
        pipe(&root, path);
    }
    link(&root, "/home/anna/.profile", root.join("home/anna/pipe").to_str().expect("path"));
    link(&root, "/home/anna/.bash_history", "/dev/null");
    let sys = SysRoot::new(&root);
    assert!(
        sys.read_string("/home/anna/pipe").is_err() && sys.sha256_real(&root.join("home/anna/pipe"), 100).is_none()
    );
    // the null device reads as empty, as users expect of a history linked to it
    assert_eq!(SysRoot::live().read_string("/dev/null").expect("null"), "");
    assert!(SysRoot::live().read_string("/dev/zero").is_err());
    let scanned = root.clone();
    finishes(move || {
        let options = scanner::ScanOptions::default();
        scanner::run_scan(&SysRoot::new(scanned), &Config::default(), &options, &|_| {})
    });
}

/// A shell run by a user in a mount namespace of its own, which runs `/opt/run.sh` of that
/// namespace, a file that lies in `/ns50` here.
fn shell_in_namespace(root: &Path, mode: u32, groups: &str) -> (String, ProcInfo) {
    use std::os::unix::fs::PermissionsExt;
    write(root, "/ns50/opt/run.sh", "#!/bin/sh\ntrue\n");
    let script = root.join("ns50/opt/run.sh");
    fs::set_permissions(&script, fs::Permissions::from_mode(mode)).expect("chmod");
    let group = fs::metadata(&script).expect("metadata").gid();
    write(root, "/proc/50/stat", "50 (sh) S 1 50 50 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 77 0 0\n");
    write(
        root,
        "/proc/50/status",
        &format!("Name:\tsh\nGid:\t7 7 7 7\nGroups:\t{}\n", groups.replace("GROUP", &group.to_string())),
    );
    spaces(root, "50", 150, 9);
    link(root, "/proc/50/root", "/ns50");
    let process = ProcInfo {
        pid: 50,
        ppid: 1,
        uid: 2001,
        state: 'S',
        start_ticks: Some(77),
        exe: Some("/bin/sh".into()),
        cmdline: vec!["/bin/sh".into(), "/opt/run.sh".into()],
        mounts: Some(Mounts { namespace: "mnt:[150]".into(), user_made: true, ..Mounts::default() }),
        ..ProcInfo::default()
    };
    (group.to_string(), process)
}

fn subject_of(root: &Path, process: &ProcInfo) -> String {
    let (cfg, sys) = (Config::default(), SysRoot::new(root));
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: anna(),
    };
    process.subject(&ctx)
}

#[test]
fn a_script_only_the_group_may_read_is_read_for_a_process_in_the_group() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let (_, process) = shell_in_namespace(root, 0o640, "GROUP");
    let seen = subject_of(root, &process);
    assert!(seen.contains("sha256"), "the group of the process reads it: {seen}");
    // a process that is not in the group: its user could not read it, so nothing is read
    let other = tempfile::tempdir().expect("tempdir");
    host(other.path());
    let (_, process) = shell_in_namespace(other.path(), 0o640, "424242");
    let seen = subject_of(other.path(), &process);
    assert!(!seen.contains("sha256") && seen.contains("could not be reviewed: own mount namespace"), "{seen}");
}

#[test]
fn a_script_nobody_in_the_process_may_read_says_it_was_not_reviewed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let (_, process) = shell_in_namespace(root, 0o000, "GROUP");
    let seen = subject_of(root, &process);
    assert!(!seen.contains("sha256") && seen.contains("could not be reviewed"), "{seen}");
}

#[test]
fn a_mount_table_that_cannot_be_read_keeps_the_scanner_out_of_the_namespace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    host(root);
    let (_, mut process) = shell_in_namespace(root, 0o644, "GROUP");
    let sys = SysRoot::new(root);
    // a readable table: the script is read
    process.mounts = examine(&sys, 50, "/bin/sh");
    assert!(process.mounts.as_ref().is_some_and(|m| !m.table_unknown));
    assert!(subject_of(root, &process).contains("sha256"));
    // no table: an empty one would say that there is no FUSE file system, and nothing says that
    fs::remove_file(root.join("proc/50/mountinfo")).expect("remove the table");
    process.mounts = examine(&sys, 50, "/bin/sh");
    assert!(process.mounts.as_ref().is_some_and(|m| m.table_unknown));
    let seen = subject_of(root, &process);
    assert!(!seen.contains("sha256") && seen.contains("could not be reviewed"), "{seen}");
    // and the report is told that a table was not read
    assert!(sys.take_read_log().tables.iter().any(|t| t.contains("process 50")));
}
