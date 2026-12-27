//! Root must not write through a link another program planted, nor follow a whitelist others can
//! edit. These tests run as a normal user and only touch their own temporary folders.

use scanner::baseline;
use scanner::config::{distrust, untrusted, SYSTEM_WHITELIST};
use scanner::saving::{invoking_user, owner_of, save, save_as, writer, User};
use scanner::trust::follow;
use std::fs;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::path::Path;

fn me(dir: &Path) -> User {
    let meta = fs::metadata(dir).expect("metadata");
    User { uid: meta.uid(), gid: meta.gid() }
}

#[test]
fn links_are_followed_to_find_who_can_change_a_place() {
    // only root can change these, whether or not the last part exists
    assert_eq!(follow(Path::new("/usr/bin/true")), Ok(true));
    assert_eq!(follow(Path::new("/usr/bin/scanner-is-not-here/report.json")), Ok(false));
    assert!(follow(Path::new("/usr/not-here/../bin/true")).is_err(), "back out of a missing folder");
    assert!(follow(Path::new("report.json")).is_err(), "not a full path");
    // a home folder, with or without the file
    let dir = tempfile::tempdir().expect("tempdir");
    assert!(follow(&dir.path().join("report.json")).is_err());
    // a link there is the attack: the place is judged changeable, wherever the link points
    let link = dir.path().join("scanner-report.json");
    symlink("/etc/passwd", &link).expect("link");
    assert!(follow(&link).is_err());
}

#[test]
fn the_person_who_used_sudo_writes_the_file() {
    assert_eq!(invoking_user(Some("1000"), Some("1000")), Some(User { uid: 1000, gid: 1000 }));
    assert_eq!(invoking_user(Some("0"), Some("0")), None, "root through sudo is nobody else");
    assert_eq!(invoking_user(None, Some("1000")), None);
    assert_eq!(invoking_user(Some("x"), Some("1000")), None);
    // without sudo, the writer is the owner of the first folder that is not root's
    let dir = tempfile::tempdir().expect("tempdir");
    if me(dir.path()).uid != 0 {
        assert_eq!(owner_of(&dir.path().join("a/report.json")).map(|u| u.uid), Some(me(dir.path()).uid));
    }
    assert_eq!(owner_of(Path::new("/usr/bin/true")), None);
}

/// The program that writes a file as a user: the scanner, as `main` sets it.
fn writer_program() {
    scanner::saving::enable(std::path::PathBuf::from(env!("CARGO_BIN_EXE_scanner")));
}

#[test]
fn a_child_process_writes_with_the_kernels_ordinary_permissions() {
    writer_program();
    let dir = tempfile::tempdir().expect("tempdir");
    let user = me(dir.path());
    // folders are created, the content arrives whole, an older file is replaced
    let path = dir.path().join("new/deeper/-report with spaces.json");
    let big = vec![b'x'; 3_000_000];
    save_as(user, &path, &big).expect("write");
    assert_eq!(fs::read(&path).expect("read"), big);
    save_as(user, &path, b"short").expect("write again");
    assert_eq!(fs::read(&path).expect("read"), b"short");
    assert_eq!(fs::metadata(&path).expect("metadata").uid(), user.uid);
    // what the user may not write stays as it is, also through a link
    if user.uid != 0 {
        let locked = dir.path().join("locked");
        fs::write(&locked, "root:x:0:0").expect("write");
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o444)).expect("chmod");
        let link = dir.path().join("report.json");
        symlink(&locked, &link).expect("link");
        let refused = save_as(user, &link, b"evil").expect_err("must be refused");
        assert!(refused.to_string().contains("not as root"), "{refused}");
        assert_eq!(fs::read(&locked).expect("read"), b"root:x:0:0");
    }
}

#[test]
fn a_file_written_as_the_user_replaces_the_old_one_whole() {
    use scanner::saving::write_own;
    writer_program();
    let dir = tempfile::tempdir().expect("tempdir");
    let user = me(dir.path());
    let path = dir.path().join("report.json");
    // a new file gets the mode asked for, an old one keeps its own
    save_as(user, &path, b"old").expect("write");
    assert_eq!(fs::metadata(&path).expect("meta").mode() & 0o777, 0o600);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
    write_own(&path, b"newer", 0o600).expect("write");
    assert_eq!(
        (fs::read(&path).expect("read"), fs::metadata(&path).expect("meta").mode() & 0o777),
        (b"newer".to_vec(), 0o640)
    );
    // a write that fails (here: a folder where the new file beside it goes) leaves the old file whole
    let beside = dir.path().join(format!(".report.json.new-{}", std::process::id()));
    fs::create_dir(&beside).expect("mkdir");
    fs::write(beside.join("x"), "x").expect("write");
    assert!(write_own(&path, b"lost", 0o600).is_err());
    assert_eq!(fs::read(&path).expect("read"), b"newer");
    fs::remove_dir_all(&beside).expect("rm");
    // ... also in the child: a folder it may not write in keeps the old file as it was
    if user.uid != 0 {
        let shut = dir.path().join("shut");
        fs::create_dir(&shut).expect("mkdir");
        fs::write(shut.join("report.json"), "old report").expect("write");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o555)).expect("chmod");
        let refused = save_as(user, &shut.join("report.json"), b"half").expect_err("no file beside it");
        assert!(refused.to_string().contains("not as root"), "{refused}");
        assert_eq!(fs::read(shut.join("report.json")).expect("read"), b"old report");
        fs::set_permissions(&shut, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    // a link at its place is neither written through nor replaced
    let other = dir.path().join("other");
    fs::write(&other, "the user's own").expect("write");
    let link = dir.path().join("linked.json");
    symlink(&other, &link).expect("link");
    let refused = save_as(user, &link, b"x").expect_err("a link");
    assert!(refused.to_string().contains("is a link"), "{refused}");
    assert_eq!(fs::read(&other).expect("read"), b"the user's own");
    assert!(fs::symlink_metadata(&link).expect("meta").file_type().is_symlink());
    // a device is written directly, and the user's own output too
    write_own(Path::new("/dev/null"), b"report", 0o600).expect("a device");
    // nothing is left beside the file
    let names: Vec<String> = fs::read_dir(dir.path())
        .expect("list")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(!names.iter().any(|n| n.contains(".new-")), "{names:?}");
}

#[test]
fn without_root_files_are_written_directly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("a/b.txt");
    if me(dir.path()).uid != 0 {
        assert_eq!(writer(&path).expect("writer"), None);
    }
    save(&path, b"report").expect("save");
    assert_eq!(fs::read(&path).expect("read"), b"report");
}

#[test]
fn a_baseline_others_can_change_is_not_for_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    // the copy gets its own name, so following the advice never replaces the automatic baseline
    let own = dir.path().join("baseline.json");
    fs::write(&own, "{}").expect("write");
    let why = baseline::untrusted(&own).expect("changeable");
    assert!(why.contains("was not used") && why.contains("sudo install -D -m 0600"), "{why}");
    assert!(why.contains("/var/lib/scanner/saved-baseline.json"), "{why}");
    assert!(!why.contains(" /var/lib/scanner/baseline.json"), "{why}");
    let named = baseline::untrusted(&dir.path().join("saved-before.json")).expect("changeable");
    assert!(named.contains("/var/lib/scanner/saved-before.json") && !named.contains("saved-saved-"), "{named}");
    assert_eq!(baseline::untrusted(Path::new("/usr/bin/true")), None);
    if me(dir.path()).uid != 0 {
        assert_eq!(baseline::distrust(&own), None, "without root the person's own file is fine");
    }
}

#[test]
fn a_whitelist_others_can_change_is_not_for_root() {
    let dir = tempfile::tempdir().expect("tempdir");
    let own = dir.path().join("whitelist.toml");
    fs::write(&own, "ignore_rules = [\"NET-REVSHELL\"]\n").expect("write");
    let why = untrusted(&own).expect("changeable");
    assert!(why.contains("was not used") && why.contains(SYSTEM_WHITELIST), "{why}");
    // also one that does not exist yet, in a folder where it could appear at any moment
    assert!(untrusted(&dir.path().join("missing.toml")).is_some());
    assert_eq!(untrusted(Path::new("/usr/bin/true")), None);
    // without root, the user's own whitelist is used as before
    if me(dir.path()).uid != 0 {
        assert_eq!(distrust(&own), None);
        assert!(scanner::config::load_whitelist(&own).is_ok());
    }
}

mod one_way_to_replace_a_file {
    use scanner::saving::{atomic_write, FileMode};
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &std::path::Path) -> u32 {
        fs::metadata(path).expect("meta").permissions().mode() & 0o777
    }

    #[test]
    fn a_new_file_gets_the_mode_asked_for_and_leaves_nothing_beside_it() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("out.json");
        atomic_write(&path, b"one", FileMode::Exactly(0o644)).expect("written");
        assert_eq!((fs::read(&path).expect("read"), mode(&path)), (b"one".to_vec(), 0o644));
        assert_eq!(fs::read_dir(dir.path()).expect("dir").count(), 1, "no temporary file is left");
    }

    #[test]
    fn exactly_changes_the_mode_of_an_old_file_and_keep_or_new_does_not() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("a");
        fs::write(&path, "old").expect("write");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).expect("chmod");
        atomic_write(&path, b"new", FileMode::KeepOrNew(0o600)).expect("written");
        assert_eq!((fs::read(&path).expect("read"), mode(&path)), (b"new".to_vec(), 0o640));
        atomic_write(&path, b"newer", FileMode::Exactly(0o600)).expect("written");
        assert_eq!((fs::read(&path).expect("read"), mode(&path)), (b"newer".to_vec(), 0o600));
    }

    #[test]
    fn a_leftover_of_an_interrupted_run_or_a_planted_link_is_replaced_not_followed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("record");
        let target = dir.path().join("target");
        fs::write(&target, "untouched").expect("write");
        let leftover = dir.path().join(format!(".record.new-{}", std::process::id()));
        std::os::unix::fs::symlink(&target, &leftover).expect("link");
        atomic_write(&path, b"data", FileMode::Exactly(0o600)).expect("written");
        assert_eq!(fs::read_to_string(&target).expect("read"), "untouched");
        assert_eq!(fs::read_to_string(&path).expect("read"), "data");
    }

    #[test]
    fn a_failed_write_leaves_the_old_file_and_no_temporary_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("gone/record");
        assert!(atomic_write(&path, b"data", FileMode::Exactly(0o600)).is_err());
        assert!(!path.exists());
    }

    #[test]
    fn a_link_where_a_state_file_goes_is_replaced_and_what_it_pointed_to_is_not_written() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        fs::write(&victim, "root's own file").expect("write");
        let path = dir.path().join("record");
        std::os::unix::fs::symlink(&victim, &path).expect("link");
        atomic_write(&path, b"new", FileMode::Exactly(0o600)).expect("written");
        assert_eq!(fs::read_to_string(&victim).expect("read"), "root's own file");
        assert!(fs::symlink_metadata(&path).expect("meta").is_file(), "the link is a file now");
        assert_eq!(fs::read_to_string(&path).expect("read"), "new");
        // a folder in its place is refused, with a plain error
        let folder = dir.path().join("folder");
        fs::create_dir(&folder).expect("mkdir");
        let why = atomic_write(&folder, b"x", FileMode::Exactly(0o600)).expect_err("refused").to_string();
        assert!(why.contains("not a regular file"), "{why}");
    }

    #[test]
    fn the_watch_references_and_the_nightly_summary_do_not_write_through_a_link() {
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("victim");
        fs::write(&victim, "keep").expect("write");
        // the watch's reference of the baseline
        let w = scanner::watch::Watched {
            whitelist: dir.path().join("whitelist.toml"),
            whitelist_copy: dir.path().join("whitelist-copy"),
            baseline: dir.path().join("baseline.json"),
            baseline_record: dir.path().join("baseline-record"),
            guard: |_| None,
        };
        fs::write(&w.baseline, "{}").expect("write");
        std::os::unix::fs::symlink(&victim, &w.baseline_record).expect("link");
        scanner::watch::acknowledge_baseline(&w).expect("acknowledged");
        assert_eq!(fs::read_to_string(&victim).expect("read"), "keep");
        assert!(fs::read_to_string(&w.baseline_record).expect("read").trim().len() == 64);
        // the summary
        let summary = dir.path().join("last-summary");
        std::os::unix::fs::symlink(&victim, &summary).expect("link");
        scanner::nightly::write_summary(&summary, &scanner::report::Report::default(), None).expect("written");
        assert_eq!(fs::read_to_string(&victim).expect("read"), "keep");
        assert!(fs::read_to_string(&summary).expect("read").contains("verdict"));
    }

    #[test]
    fn a_report_to_a_device_or_the_persons_own_output_is_still_written_directly() {
        scanner::saving::save(std::path::Path::new("/dev/null"), b"report").expect("a device");
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("out");
        std::os::unix::fs::symlink("/dev/null", &link).expect("link");
        scanner::saving::save(&link, b"report").expect("a link to a device");
        assert!(fs::symlink_metadata(&link).expect("meta").file_type().is_symlink(), "the link to the device stays");
    }

    /// The files that replace a file go through `saving`: no copy of the write-flush-rename dance.
    #[test]
    fn nothing_else_writes_a_new_file_and_renames_it_over_another() {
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
        let mut files = Vec::new();
        rust_files(std::path::Path::new("src"), &mut files);
        let mut copies = Vec::new();
        for path in files {
            let text = fs::read_to_string(&path).expect("read");
            // `create_new(true)` together with `rename(` is a file written next to its target
            if path.ends_with("saving.rs") {
                continue;
            }
            if text.contains("create_new(true)") && text.contains("fs::rename(") {
                copies.push(path.display().to_string());
            }
        }
        assert!(copies.is_empty(), "use saving::atomic_write instead: {copies:?}");
    }
}

/// The child that writes as a user, started by hand as `save_as` starts it, with `input` on its
/// standard input and `length` as the length it is told to expect.
#[allow(clippy::disallowed_methods)] // the scanner itself
fn write_as_user(path: &Path, length: usize, input: &[u8]) -> bool {
    use std::io::Write;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_scanner"))
        .arg(scanner::saving::WRITE_ARG)
        .arg(path)
        .arg("600")
        .arg(length.to_string())
        .stdin(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("start");
    child.stdin.take().expect("input").write_all(input).expect("send");
    child.wait().expect("wait").success()
}

#[test]
fn an_interrupted_write_leaves_the_old_file_whole() {
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("report.json");
    fs::write(&path, b"the old report, whole").expect("write");
    // the input ends before all of it came (the writer was ended halfway), or more came than said
    assert!(!write_as_user(&path, 1000, b"the new rep"));
    assert!(!write_as_user(&path, 3, b"the new report"));
    assert_eq!(fs::read(&path).expect("read"), b"the old report, whole");
    let left: Vec<_> = fs::read_dir(dir.path()).expect("list").map(|e| e.expect("entry").file_name()).collect();
    assert_eq!(left, ["report.json"], "no file is left beside it");
    // what came whole replaces it
    assert!(write_as_user(&path, 14, b"the new report"));
    assert_eq!(fs::read(&path).expect("read"), b"the new report");
}

#[test]
fn an_empty_file_can_still_be_written_as_a_user() {
    writer_program();
    let dir = tempfile::tempdir().expect("tempdir");
    let path = dir.path().join("empty.txt");
    fs::write(&path, b"something").expect("write");
    save_as(me(dir.path()), &path, b"").expect("write");
    assert_eq!(fs::read(&path).expect("read"), b"");
    assert!(write_as_user(&dir.path().join("new.txt"), 0, b""));
    assert_eq!(fs::read(dir.path().join("new.txt")).expect("read"), b"");
}
