//! `Include` in sshd_config is expanded with glob(3), as sshd does: every file sshd would read is
//! read by the scanner too, whatever wildcard the pattern uses. Made-up files in a temporary
//! folder; nothing on the real system is read or changed.

use scanner::config::Config;
use scanner::modules::persistence::ssh::{
    glob_name_matches, include_words, read_sshd_config, sshd_effective, SshdSetting,
};
use scanner::modules::{Collector, ScanCtx};
use scanner::SysRoot;
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, text: &str) {
    let path = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
    fs::write(path, text).expect("write");
}

/// The settings sshd_config leads to, as the scanner reads them, with `config` as its text, and
/// the notes and findings reading them gave.
fn settings_read(root: &Path, config: &str) -> (Vec<SshdSetting>, Collector) {
    write(root, "/etc/ssh/sshd_config", config);
    let sys = SysRoot::new(root);
    let cfg = Config::default();
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    let mut col = Collector::default();
    (read_sshd_config(&ctx, &mut col), col)
}

/// The files sshd_config leads to, as the scanner reads it, with `config` as its text.
fn files_read(root: &Path, config: &str) -> Vec<String> {
    write(root, "/etc/ssh/sshd_config", config);
    let sys = SysRoot::new(root);
    let cfg = Config::default();
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: scanner::procinfo::read_accounts(&sys),
    };
    let mut files: Vec<String> =
        read_sshd_config(&ctx, &mut Collector::default()).into_iter().map(|setting| setting.file).collect();
    files.dedup();
    files
}

#[test]
fn every_wildcard_sshd_understands_reaches_the_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for file in [
        "/etc/ssh/sshd_config.d/10-debian.conf",
        "/etc/ssh/sshd_config.d/a1.conf",
        "/etc/ssh/extra/x.conf",
        "/etc/ssh/deep/one/two.conf",
        "/etc/ssh/q7.conf",
        "/etc/ssh/.hidden.conf",
        "/etc/ssh/with space.conf",
        "/opt/evil/b.conf",
    ] {
        write(root, file, &format!("PermitRootLogin yes # from {file}\n"));
    }
    let cases = [
        // Debian's own
        (
            "Include /etc/ssh/sshd_config.d/*.conf",
            vec!["/etc/ssh/sshd_config.d/10-debian.conf", "/etc/ssh/sshd_config.d/a1.conf"],
        ),
        // a wildcard in a folder, a question mark, a bracket, a negated bracket, a class
        ("Include /etc/ssh/*/x.conf", vec!["/etc/ssh/extra/x.conf"]),
        ("Include /etc/ssh/d??p/*/t?o.conf", vec!["/etc/ssh/deep/one/two.conf"]),
        ("Include /etc/ssh/q[0-9].conf", vec!["/etc/ssh/q7.conf"]),
        ("Include /etc/ssh/q[!a-z].conf", vec!["/etc/ssh/q7.conf"]),
        ("Include /etc/ssh/q[[:digit:]].conf", vec!["/etc/ssh/q7.conf"]),
        ("Include /etc/ssh/sshd_config.d/[^1]*.conf", vec!["/etc/ssh/sshd_config.d/a1.conf"]),
        // relative to /etc/ssh, an escaped wildcard, a quoted name with a space
        ("Include extra/*.conf", vec!["/etc/ssh/extra/x.conf"]),
        ("Include /etc/ssh/q\\7.conf", vec!["/etc/ssh/q7.conf"]),
        ("Include \"/etc/ssh/with space.conf\"", vec!["/etc/ssh/with space.conf"]),
        // a hidden file needs a pattern that names its dot
        ("Include /etc/ssh/*.conf", vec!["/etc/ssh/q7.conf", "/etc/ssh/with space.conf"]),
        ("Include /etc/ssh/.*.conf", vec!["/etc/ssh/.hidden.conf"]),
        // several patterns on one line, and a place outside /etc/ssh
        ("Include /etc/ssh/q7.conf /opt/*/b.conf", vec!["/etc/ssh/q7.conf", "/opt/evil/b.conf"]),
        // nothing matches: nothing is read
        ("Include /etc/ssh/none-*.conf", vec![]),
    ];
    for (line, wanted) in cases {
        let read = files_read(root, &format!("{line}\n"));
        assert_eq!(read, wanted, "{line}");
    }
}

#[test]
fn names_match_as_glob_3_matches_them() {
    for (pattern, name, matches) in [
        ("*.conf", "a.conf", true),
        ("*.conf", ".a.conf", false),
        (".*", ".a", true),
        ("a?c", "abc", true),
        ("a?c", "ac", false),
        ("[ab]x", "bx", true),
        ("[!ab]x", "bx", false),
        ("[^ab]x", "cx", true),
        ("[a-c]", "b", true),
        ("[]]", "]", true),
        ("[a-]", "-", true),
        ("[[:upper:]]", "Q", true),
        ("[[:upper:]]", "q", false),
        ("a\\*", "a*", true),
        ("a\\*", "ab", false),
        ("[ab", "[ab", true),
        ("*", "", true),
    ] {
        assert_eq!(glob_name_matches(pattern, name), matches, "{pattern} ~ {name}");
    }
}

#[test]
fn an_include_line_is_split_as_sshd_splits_it() {
    assert_eq!(include_words("a b\tc"), ["a", "b", "c"]);
    assert_eq!(include_words("\"a b\" 'c d'"), ["a b", "c d"]);
    assert_eq!(include_words("a\\ b"), ["a b"]);
    assert_eq!(include_words("q\\7.conf"), ["q\\7.conf"], "kept for glob(3)");
    assert_eq!(include_words("\"\""), [""]);
}

#[test]
fn the_examples_that_were_missed_reach_their_file() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    for file in ["/etc/ssh/x1.conf", "/etc/ssh/x.conf", "/etc/ssh/axb.conf", "/etc/ssh/sub/x.conf"] {
        write(root, file, "PermitRootLogin yes\n");
    }
    for (line, wanted) in [
        ("Include /etc/ssh/x?.conf", vec!["/etc/ssh/x1.conf"]),
        ("Include /etc/ssh/[x].conf", vec!["/etc/ssh/x.conf"]),
        ("Include /etc/ssh/*x*.conf", vec!["/etc/ssh/axb.conf", "/etc/ssh/x.conf", "/etc/ssh/x1.conf"]),
        ("Include /etc/ssh/*/x.conf", vec!["/etc/ssh/sub/x.conf"]),
    ] {
        assert_eq!(files_read(root, &format!("{line}\n")), wanted, "{line}");
    }
}

#[test]
fn a_star_never_matches_across_a_slash() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/ssh/sub/a.conf", "PermitRootLogin yes\n");
    write(root, "/etc/ssh/a.conf", "PermitRootLogin no\n");
    assert_eq!(files_read(root, "Include /etc/ssh/*.conf\n"), ["/etc/ssh/a.conf"]);
    assert!(files_read(root, "Include /etc/ssh/*a.conf\n").iter().all(|f| !f.contains("/sub/")));
}

#[test]
fn a_pattern_that_matches_nothing_is_no_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (settings, col) = settings_read(
        dir.path(),
        "Include /etc/ssh/sshd_config.d/*.conf /etc/ssh/missing.conf /nowhere/*/x.conf\nPort 22\n",
    );
    assert_eq!(settings.len(), 1, "the rest of the file is still read");
    assert!(col.notes.is_empty() && col.findings.is_empty(), "{:?} {:?}", col.notes, col.findings);
}

#[test]
fn files_are_read_in_sorted_order_so_the_first_value_wins_as_in_sshd() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // written in the opposite order, so the folder's own order would differ
    write(root, "/etc/ssh/sshd_config.d/90-late.conf", "PermitRootLogin yes\n");
    write(root, "/etc/ssh/sshd_config.d/10-early.conf", "PermitRootLogin no\n");
    write(root, "/etc/ssh/sshd_config.d/50-middle.conf", "PermitRootLogin prohibit-password\n");
    let (settings, _) = settings_read(root, "Include /etc/ssh/sshd_config.d/*.conf\n");
    let files: Vec<&str> = settings.iter().map(|s| s.file.as_str()).collect();
    assert_eq!(
        files,
        [
            "/etc/ssh/sshd_config.d/10-early.conf",
            "/etc/ssh/sshd_config.d/50-middle.conf",
            "/etc/ssh/sshd_config.d/90-late.conf"
        ]
    );
    let effective = sshd_effective(&settings, "permitrootlogin").expect("set");
    assert_eq!((effective.value.as_str(), effective.file.as_str()), ("no", "/etc/ssh/sshd_config.d/10-early.conf"));
}
