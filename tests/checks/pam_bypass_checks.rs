//! The whole auth stack of every PAM service is worked through as libpam does (includes, substacks,
//! `-` lines, jumps, `done` and `die`), with every module that proves who someone is failing: when
//! the stack can still end in success, whoever logs in gets in without the password. Debian 13's
//! own files (in `tests/fixtures/pam-debian13`, copied from an untouched install) must give
//! nothing. The modules' answers were tried against the real libpam (see the commit message).

use crate::cpu::{cpu_of, grows_linearly};
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;
use std::time::Duration;

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/pam-debian13");

/// Modules that are installed on the made-up computer (a `-` line skips one that is not).
const INSTALLED: &[&str] = &[
    "pam_access",
    "pam_debug",
    "pam_deny",
    "pam_echo",
    "pam_env",
    "pam_exec",
    "pam_faildelay",
    "pam_faillock",
    "pam_fprintd",
    "pam_gnome_keyring",
    "pam_group",
    "pam_kwallet5",
    "pam_keyinit",
    "pam_limits",
    "pam_localuser",
    "pam_loginuid",
    "pam_mail",
    "pam_mkhomedir",
    "pam_motd",
    "pam_nologin",
    "pam_permit",
    "pam_rootok",
    "pam_securetty",
    "pam_selinux",
    "pam_shells",
    "pam_sss",
    "pam_succeed_if",
    "pam_systemd",
    "pam_u2f",
    "pam_umask",
    "pam_unix",
    "pam_wheel",
    "pam_mystery",
];

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn md5(text: &str) -> String {
    use md5::{Digest, Md5};
    Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

/// A computer with Debian 13's PAM files, its modules, and sddm's files owned by sddm as they are.
fn debian(root: &Path) {
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
    for (from, to) in [("etc", "/etc/pam.d"), ("usr-lib", "/usr/lib/pam.d")] {
        for entry in fs::read_dir(format!("{FIXTURES}/{from}")).expect("fixtures") {
            let entry = entry.expect("entry");
            let text = fs::read_to_string(entry.path()).expect("read");
            write(root, &format!("{to}/{}", entry.file_name().to_string_lossy()), &text);
        }
    }
    for module in INSTALLED {
        write(root, &format!("/usr/lib/x86_64-linux-gnu/security/{module}.so"), "");
    }
    let mut sums = String::new();
    let mut list = String::new();
    for name in ["sddm", "sddm-autologin", "sddm-greeter"] {
        let text = fs::read_to_string(root.join(format!("etc/pam.d/{name}"))).expect("sddm file");
        sums.push_str(&format!("{}  etc/pam.d/{name}\n", md5(&text)));
        list.push_str(&format!("/etc/pam.d/{name}\n"));
    }
    write(root, "/var/lib/dpkg/status", "Package: sddm\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/sddm.list", &list);
    write(root, "/var/lib/dpkg/info/sddm.md5sums", &sums);
}

fn scan(root: &Path) -> Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

/// The PERS-PAM-BYPASS findings: (severity, title, evidence + description).
fn bypass(report: &Report) -> Vec<(Severity, String, String)> {
    report
        .findings
        .iter()
        .filter(|f| f.rule == "PERS-PAM-BYPASS")
        .map(|f| (f.severity, f.title.clone(), format!("{}\n{}", f.evidence, f.description)))
        .collect()
}

/// Does a finding's title name the service (the title lists them after the colon)?
fn names(title: &str, service: &str) -> bool {
    title
        .rsplit_once(": ")
        .is_some_and(|(_, list)| list.split(", ").any(|s| s == service || s.starts_with(&format!("{service} "))))
}

fn pam_notes(report: &Report) -> Vec<&String> {
    report.notes.iter().filter(|n| n.contains("PAM") && n.contains("could not be judged")).collect()
}

/// Debian's computer with one PAM file written anew.
fn with(file: &str, text: &str) -> Report {
    let dir = tempfile::tempdir().expect("tempdir");
    debian(dir.path());
    write(dir.path(), file, text);
    scan(dir.path())
}

fn worst(report: &Report) -> Option<Severity> {
    bypass(report).iter().map(|(s, _, _)| *s).max()
}

const COMMON_AUTH: &str = "auth\t[success=1 default=ignore]\tpam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n";

#[test]
fn debian_13s_own_files_give_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    debian(dir.path());
    let report = scan(dir.path());
    assert_eq!(bypass(&report), []);
    assert!(pam_notes(&report).is_empty(), "{:?}", pam_notes(&report));
    for rule in ["PERS-PAM-PERMIT", "PERS-PAM-JUMP"] {
        assert!(!report.findings.iter().any(|f| f.rule == rule), "{rule}");
    }
}

#[test]
fn fingerprints_security_keys_sssd_and_faillock_as_debian_and_their_manuals_set_them_give_nothing() {
    for (file, text) in [
        // libpam-fprintd's profile
        ("/etc/pam.d/common-auth", "auth\t[success=2 default=ignore]\tpam_fprintd.so max-tries=1 timeout=10\nauth\t[success=1 default=ignore]\tpam_unix.so nullok try_first_pass\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n"),
        // libpam-sss's profile
        ("/etc/pam.d/common-auth", "auth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 default=ignore]\tpam_sss.so use_first_pass\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n"),
        // a security key that is enough for sudo
        ("/etc/pam.d/sudo", "auth sufficient pam_u2f.so cue\n@include common-auth\n@include common-account\n@include common-session-noninteractive\n"),
        // pam_faillock's manual: preauth, the password, authfail, authsucc
        ("/etc/pam.d/common-auth", "auth required pam_faillock.so preauth\nauth [success=1 default=bad] pam_unix.so\nauth [default=die] pam_faillock.so authfail\nauth sufficient pam_faillock.so authsucc\nauth required pam_deny.so\n"),
    ] {
        let report = with(file, text);
        assert_eq!(bypass(&report), [], "{text}");
        assert!(pam_notes(&report).is_empty(), "{:?}", pam_notes(&report));
    }
}

#[test]
fn the_four_backdoors_are_critical() {
    // 1: a failed password jumps over pam_deny
    let one =
        with("/etc/pam.d/common-auth", &COMMON_AUTH.replace("[success=1 default=ignore]", "[success=1 default=1]"));
    // 2: pam_deny is gone
    let two = with("/etc/pam.d/common-auth", &COMMON_AUTH.replace("auth\trequisite\t\t\tpam_deny.so\n", ""));
    // 3 and 4: a module that every account passes, enough on its own, first
    let three = with("/etc/pam.d/sshd", "auth sufficient pam_shells.so\n@include common-auth\n");
    let four = with("/etc/pam.d/login", "auth sufficient pam_localuser.so\n@include common-auth\n");
    for (case, report) in [(1, &one), (2, &two), (3, &three), (4, &four)] {
        assert_eq!(worst(report), Some(Severity::Critical), "case {case}: {:?}", bypass(report));
    }
    // a mistake in common-auth reaches every service that includes it, in one finding
    let (_, _, text) = &bypass(&one)[0];
    for service in ["login", "sshd", "sudo", "su"] {
        assert!(text.contains(service), "{service}: {text}");
    }
    assert_eq!(bypass(&one).len(), 1, "{:?}", bypass(&one));
    // the finding names the service and the line that let it through
    let (_, title, text) = &bypass(&three)[0];
    assert!(names(title, "sshd"), "{title}");
    assert!(text.contains("/etc/pam.d/sshd:1"), "{text}");
}

#[test]
fn each_module_that_lets_a_wrong_password_through_as_sufficient_is_found() {
    for line in [
        "pam_access.so",
        "pam_debug.so",
        "pam_echo.so hello",
        "pam_exec.so /usr/local/bin/x",
        "pam_faillock.so preauth",
        "pam_localuser.so",
        "pam_permit.so",
        "pam_securetty.so",
        "pam_shells.so",
        "pam_succeed_if.so uid >= 1000",
    ] {
        let report = with("/etc/pam.d/login", &format!("auth sufficient {line}\n@include common-auth\n"));
        assert!(worst(&report).is_some(), "{line}");
    }
}

#[test]
fn a_stack_that_lets_only_some_users_through_is_high_and_says_when() {
    let report =
        with("/etc/pam.d/login", "auth sufficient pam_succeed_if.so user ingroup staff\n@include common-auth\n");
    let found = bypass(&report);
    assert_eq!(worst(&report), Some(Severity::High), "{found:?}");
    assert!(found[0].2.contains("user ingroup staff"), "{}", found[0].2);
    let wheel = with(
        "/etc/pam.d/su",
        "auth sufficient pam_rootok.so\nauth sufficient pam_wheel.so trust\n@include common-auth\n",
    );
    assert_eq!(worst(&wheel), Some(Severity::High), "{:?}", bypass(&wheel));
    // an always true condition is no condition
    let always = with("/etc/pam.d/login", "auth sufficient pam_succeed_if.so uid >= 0\n@include common-auth\n");
    assert_eq!(worst(&always), Some(Severity::Critical), "{:?}", bypass(&always));
}

#[test]
fn pam_rootok_is_quiet_only_where_the_caller_is_a_user() {
    // Debian's su, chsh, chfn and runuser have it: nothing (the files as they are)
    let sshd = with("/etc/pam.d/sshd", "auth sufficient pam_rootok.so\n@include common-auth\n");
    assert_eq!(worst(&sshd), Some(Severity::Critical), "{:?}", bypass(&sshd));
    let sudo = with("/etc/pam.d/sudo", "auth sufficient pam_rootok.so\n@include common-auth\n");
    assert_eq!(worst(&sudo), Some(Severity::High), "{:?}", bypass(&sudo));
    for service in ["su-l", "runuser-l"] {
        let report = with(&format!("/etc/pam.d/{service}"), "auth sufficient pam_rootok.so\n@include common-auth\n");
        assert_eq!(bypass(&report), [], "{service}");
    }
}

#[test]
fn a_module_of_no_class_is_noted_and_not_passed_over_in_silence() {
    let report = with("/etc/pam.d/login", "auth sufficient pam_mystery.so\n@include common-auth\n");
    assert_eq!(bypass(&report), []);
    let notes = pam_notes(&report);
    assert!(notes.iter().any(|n| n.contains("login") && n.contains("pam_mystery")), "{notes:?}");
}

#[test]
fn the_automatic_login_files_are_quiet_only_as_their_package_wrote_them() {
    // sddm-autologin lets in without a password by design: as sddm wrote it, nothing (see above)
    let dir = tempfile::tempdir().expect("tempdir");
    debian(dir.path());
    let text = fs::read_to_string(dir.path().join("etc/pam.d/sddm-autologin")).expect("read");
    write(dir.path(), "/etc/pam.d/sddm-autologin", &format!("{text}# changed\n"));
    assert!(!bypass(&scan(dir.path())).is_empty(), "a changed sddm-autologin is judged as any file");
    // and the name alone is not enough
    let report = with("/etc/pam.d/lightdm-autologin", "auth required pam_permit.so\n");
    assert!(!bypass(&report).is_empty());
}

#[test]
fn other_the_vendor_folder_substacks_and_dash_lines_are_read_as_libpam_reads_them() {
    // `other` is the service of every program without a file of its own
    let other = with("/etc/pam.d/other", "auth required pam_permit.so\n");
    assert!(bypass(&other).iter().any(|(_, title, _)| names(title, "other")), "{:?}", bypass(&other));
    // a service in /usr/lib/pam.d, unless /etc/pam.d has one of the same name
    let vendor = with("/usr/lib/pam.d/kde", "auth required pam_permit.so\n");
    assert!(!bypass(&vendor).is_empty());
    let dir = tempfile::tempdir().expect("tempdir");
    debian(dir.path());
    write(dir.path(), "/usr/lib/pam.d/login", "auth required pam_permit.so\n");
    assert_eq!(bypass(&scan(dir.path())), [], "/etc/pam.d/login is the one libpam reads");
    // done in a substack ends only the substack: pam_deny after it still ends the stack
    let dir = tempfile::tempdir().expect("tempdir");
    debian(dir.path());
    write(dir.path(), "/etc/pam.d/evil", "auth sufficient pam_permit.so\n");
    write(dir.path(), "/etc/pam.d/login", "auth substack evil\n@include common-auth\n");
    let report = scan(dir.path());
    assert!(!bypass(&report).iter().any(|(_, title, _)| names(title, "login")), "{:?}", bypass(&report));
    write(dir.path(), "/etc/pam.d/login", "auth substack evil\nauth optional pam_env.so\n");
    assert!(bypass(&scan(dir.path())).iter().any(|(_, title, _)| names(title, "login")));
    // a `-` line of a module that is not installed answers module_unknown (tried against libpam
    // 1.7: the `-` only keeps it out of the log); one that is, is read
    let gone = with("/etc/pam.d/login", "-auth sufficient pam_gone.so\n@include common-auth\n");
    assert_eq!(bypass(&gone), []);
    assert!(pam_notes(&gone).is_empty(), "{:?}", pam_notes(&gone));
    // found by the lab's comparison with libpam (case 1056 of seed 1966245923): its jump counts
    let jumps = with(
        "/etc/pam.d/login",
        "-auth [default=1] pam_gone.so\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
    );
    assert_eq!(worst(&jumps), Some(Severity::Critical), "{:?}", bypass(&jumps));
    let found = with(
        "/etc/pam.d/login",
        "-auth \\\n\t [service_err= 3 \t default= 2 \t perm_denied=2]  pam_nonexistent.so\n\
         auth \t [ authinfo_unavail\t=3 service_err=bad user_unknown = 2 ]pam_debug.so\n\
         AUTH  optional \t [pam_deny.so] quiet\n\
         AUTH requisite /usr/lib/x86_64-linux-gnu/security/pam_debug.so x=1\n",
    );
    assert!(!bypass(&found).is_empty());
    for text in [
        "auth required pam_permit.so\n-auth [default=die] pam_gone.so\n",
        "auth required pam_permit.so\n-auth requisite pam_gone.so\n",
        "auth required pam_permit.so\n-auth [module_unknown=die default=ignore] pam_gone.so\n",
    ] {
        assert_eq!(bypass(&with("/etc/pam.d/login", text)), [], "{text}");
    }
    let there = with("/etc/pam.d/login", "-auth sufficient pam_permit.so\n@include common-auth\n");
    assert_eq!(worst(&there), Some(Severity::Critical));
}

#[test]
fn a_jump_past_the_end_of_a_stack_or_substack_lets_no_one_in_and_one_past_an_include_goes_on() {
    // each was tried against libpam 1.7 with pam_start_confdir: libpam calls a jump of more lines
    // than are left a bad jump, and the stack (or the substack, and so the stack) fails
    let in_login = |text: &str, extra: &[(&str, &str)]| {
        let dir = tempfile::tempdir().expect("tempdir");
        debian(dir.path());
        for (file, inner) in extra {
            write(dir.path(), file, inner);
        }
        write(dir.path(), "/etc/pam.d/login", text);
        bypass(&scan(dir.path())).into_iter().filter(|(_, title, _)| names(title, "login")).collect::<Vec<_>>()
    };
    let sub = [("/etc/pam.d/jumps", "auth required pam_permit.so\nauth [success=1 default=ignore] pam_permit.so\n")];
    for (text, extra) in [
        ("auth required pam_permit.so\nauth [success=1 default=ignore] pam_permit.so\n", &[][..]),
        ("auth [success=2 default=ignore] pam_permit.so\nauth required pam_deny.so\n", &[][..]),
        ("auth required pam_permit.so\nauth substack jumps\nauth required pam_permit.so\n", &sub[..]),
        ("auth required pam_permit.so\nauth substack jumps\n", &sub[..]),
        ("auth required pam_permit.so\nauth include jumps\n", &sub[..]),
    ] {
        assert_eq!(in_login(text, extra), [], "{text}");
    }
    // a jump to the end exactly ends the stack as it stands, and an include is part of the stack:
    // a jump past its end goes on in the file that included it
    let one = [("/etc/pam.d/jumps", "auth [success=1 default=ignore] pam_permit.so\n")];
    for (text, extra) in [
        (
            "auth required pam_permit.so\nauth [success=1 default=ignore] pam_permit.so\nauth required pam_deny.so\n",
            &[][..],
        ),
        ("auth required pam_permit.so\nauth include jumps\nauth required pam_deny.so\n", &one[..]),
        ("auth required pam_permit.so\nauth include jumps\nauth optional pam_env.so\n", &sub[..]),
    ] {
        assert!(!in_login(text, extra).is_empty(), "{text}");
    }
}

#[test]
fn one_cause_gives_one_finding() {
    let report = with("/etc/pam.d/login", "auth sufficient pam_permit.so\n@include common-auth\n");
    assert!(!bypass(&report).is_empty());
    for rule in ["PERS-PAM-PERMIT", "PERS-PAM-JUMP"] {
        assert!(!report.findings.iter().any(|f| f.rule == rule), "{rule} as well as PERS-PAM-BYPASS");
    }
    // a pam_permit that lets nothing through (Debian's own, after pam_deny) is no finding at all
    assert!(bypass(&with("/etc/pam.d/common-auth", COMMON_AUTH)).is_empty());
}

#[test]
fn a_long_stack_is_worked_through_in_time() {
    let stack = |lines: usize| {
        let mut text = String::new();
        for n in 0..lines {
            text.push_str(&format!("auth [success={} default=ignore] pam_succeed_if.so uid >= {n}\n", 1 + n % 3));
            text.push_str("auth [success=ok default=bad] pam_securetty.so\n");
        }
        text.push_str("@include common-auth\n");
        text
    };
    // in processor time of this thread (the scan's modules run on it), and twice the stack takes
    // about twice as long
    let (half, _) = cpu_of(|| bypass(&with("/etc/pam.d/login", &stack(1500))));
    let (took, _) = cpu_of(|| bypass(&with("/etc/pam.d/login", &stack(3000))));
    assert!(took < Duration::from_secs(20), "{took:?}");
    assert!(grows_linearly(half, took), "{half:?} for 1500 lines, {took:?} for 3000");
}

/// Debian's common-auth with another control on the pam_unix line (written as it stands, so a
/// module name right after `]` can be tried too).
fn common_auth_with(control: &str) -> String {
    format!("auth\t{control}pam_unix.so nullok\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n")
}

#[test]
fn a_control_in_brackets_is_read_as_libpam_reads_it() {
    // each was tried against libpam 1.7 (scripts/lexer-test.py, pam_deny standing in for pam_unix):
    // a wrong password gets in with these
    for control in [
        "[success = 1 default = 1] ",
        "[success=1 default=1]",
        "[success\t=\t1 default\t=1]\t",
        "[ success=1  default  =  1 ] ",
        // the first `default` sets what is not set yet; a second one finds everything set
        "[default=1 default=ignore] ",
    ] {
        let text = common_auth_with(control);
        assert_eq!(worst(&with("/etc/pam.d/common-auth", &text)), Some(Severity::Critical), "{text:?}");
    }
    // and not with these: libpam reads names and actions as they are written, takes no jump of 0,
    // and makes every answer `bad` when a bracket does not parse
    for control in [
        "[success = 1 default = ignore] ",
        "[success=1 default=ignore]",
        "[default=ignore default=1] ",
        "[success=1 default=0] ",
        "[SUCCESS=1 DEFAULT=1] ",
        "[success=1 default=1\\]] ",
        "[success=1 default=okay] ",
        "[successx=1 default=1] ",
        "[default=1x] ",
        "[success=1 default=99999999999] ",
    ] {
        let text = common_auth_with(control);
        assert_eq!(bypass(&with("/etc/pam.d/common-auth", &text)), [], "{text:?}");
    }
}

#[test]
fn a_failure_is_tried_as_every_error_the_control_names() {
    // a module that proves who logs in can fail in more ways than a wrong password: too many tries,
    // a directory that does not answer, an unknown user. Tried against libpam 1.7 with pam_debug
    // giving each error (scripts/lexer-test.py).
    let stack =
        |line: &str| format!("auth\t{line}\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n");
    for (line, error) in [
        ("[success=1 maxtries=1 default=ignore]\tpam_unix.so", "maxtries"),
        ("[authinfo_unavail=1 default=ignore]\tpam_sss.so", "authinfo_unavail"),
        ("[success=1 user_unknown=1 default=ignore]\tpam_unix.so nullok", "user_unknown"),
        ("[success=1 cred_err=1 default=ignore]\tpam_unix.so", "cred_err"),
        ("[success=1 service_err=1 default=ignore]\tpam_sss.so", "service_err"),
        ("[success=1 try_again = 1 default=ignore]pam_u2f.so", "try_again"),
    ] {
        let report = with("/etc/pam.d/common-auth", &stack(line));
        assert_eq!(worst(&report), Some(Severity::Critical), "{line}");
        let (_, _, text) = &bypass(&report)[0];
        assert!(text.contains(&format!("fails with {error}")), "{line}: {text}");
    }
    // not a new password asked for (only after the right one), and not what Debian and the usual
    // profiles of sssd, fprintd and pam_u2f write
    for text in [
        stack("[success=1 new_authtok_reqd=1 default=ignore]\tpam_unix.so"),
        // `done` on an error ends the stack with that error, which is no success
        stack("[success=1 service_err=done default=ignore]\tpam_sss.so"),
        "auth\t[success=2 default=ignore]\tpam_unix.so nullok\nauth\t[success=1 new_authtok_reqd=done default=ignore]\tpam_sss.so use_first_pass\nauth\trequisite\t\t\tpam_deny.so\nauth\trequired\t\t\tpam_permit.so\n".to_string(),
        "auth required pam_env.so\nauth [success=done authinfo_unavail=ignore user_unknown=ignore default=die] pam_sss.so try_cert_auth\nauth sufficient pam_unix.so nullok\nauth [default=1 ignore=ignore success=ok] pam_usertype.so isregular\nauth sufficient pam_sss.so forward_pass\nauth required pam_deny.so\n".to_string(),
        "auth [success=done ignore=ignore default=die] pam_fprintd.so\nauth sufficient pam_unix.so nullok\nauth required pam_deny.so\n".to_string(),
        "auth [success=done new_authtok_reqd=done default=die] pam_u2f.so cue\nauth required pam_deny.so\n".to_string(),
        "auth required pam_u2f.so nouserok\n@include common-auth-debian\n".replace("@include common-auth-debian\n", COMMON_AUTH),
    ] {
        let report = with("/etc/pam.d/common-auth", &text);
        assert_eq!(bypass(&report), [], "{text}");
        assert!(pam_notes(&report).is_empty(), "{:?}", pam_notes(&report));
    }
}

/// The findings without the line's own text, to compare two ways of writing the same line.
fn judged(report: &Report) -> Vec<(Severity, String)> {
    bypass(report).into_iter().map(|(severity, title, _)| (severity, title)).collect()
}

#[test]
fn the_control_words_are_read_whatever_their_case_as_libpam_does() {
    // tried against Debian 13's libpam: `SUFFICIENT`, `Requisite`, `REQUIRED` … are the same words
    let lower = with("/etc/pam.d/login", "auth sufficient pam_localuser.so\n@include common-auth\n");
    assert_eq!(worst(&lower), Some(Severity::Critical));
    for word in ["SUFFICIENT", "Sufficient", "sUfFiCiEnT"] {
        let report = with("/etc/pam.d/login", &format!("auth {word} pam_localuser.so\n@include common-auth\n"));
        assert_eq!(judged(&report), judged(&lower), "{word}");
    }
    // required, requisite and optional: pam_permit alone, in capitals, lets everyone in
    for word in ["REQUIRED", "Requisite", "OPTIONAL"] {
        let report = with("/etc/pam.d/other", &format!("auth {word} pam_permit.so\n"));
        assert!(!bypass(&report).is_empty(), "{word}");
    }
    // Debian's own lines in capitals are still Debian's lines: quiet
    let capitals = COMMON_AUTH.replace("requisite", "REQUISITE").replace("required", "Required");
    assert_eq!(bypass(&with("/etc/pam.d/common-auth", &capitals)), []);
    // what is not one of the words is read as pairs, with or without brackets: libpam takes
    // `default=1` on its own as `[default=1]`
    let bare = common_auth_with("default=1 ");
    assert_eq!(worst(&with("/etc/pam.d/common-auth", &bare)), Some(Severity::Critical), "{bare:?}");
}

#[test]
fn a_module_in_brackets_is_read_as_the_module_as_libpam_does() {
    // tried against Debian 13's libpam: every word of a line may stand in brackets
    let plain = with("/etc/pam.d/login", "auth sufficient pam_localuser.so\n@include common-auth\n");
    assert_eq!(worst(&plain), Some(Severity::Critical));
    for line in [
        "auth sufficient [pam_localuser.so]",
        "auth sufficient [pam_localuser.so] debug",
        "auth [sufficient] [pam_localuser.so]",
        "[auth] sufficient pam_localuser.so",
        "auth [success=done default=done][pam_localuser.so]",
    ] {
        let report = with("/etc/pam.d/login", &format!("{line}\n@include common-auth\n"));
        assert_eq!(judged(&report), judged(&plain), "{line}");
    }
    // the text in brackets is the module's name as it stands: with a space in it, libpam finds
    // no module, and a wrong password stays out
    let spaced = with("/etc/pam.d/login", "auth sufficient [pam_localuser.so ]\n@include common-auth\n");
    assert_eq!(bypass(&spaced), []);
}

#[test]
fn pam_debug_answers_what_its_auth_argument_names() {
    // libpam 1.7 with these stacks (pam_start_confdir): which let anna in. pam_debug answers the
    // value of its first `auth=` (success when it names none); 0.40.64 took every pam_debug as success
    for (text, lets_in) in [
        ("auth sufficient pam_debug.so\nauth required pam_deny.so\n", true),
        ("auth sufficient pam_debug.so auth=success\nauth required pam_deny.so\n", true),
        ("auth sufficient pam_debug.so auth=bogus\nauth required pam_deny.so\n", true),
        ("auth sufficient pam_debug.so auth=auth_err\nauth required pam_deny.so\n", false),
        ("auth sufficient pam_debug.so auth=perm_denied auth=success\nauth required pam_deny.so\n", false),
        ("auth sufficient pam_debug.so cred=success auth=ignore\nauth required pam_deny.so\n", false),
        ("auth [perm_denied=done default=die] pam_debug.so auth=perm_denied\n", false),
        // an error taken as `ok` stays the status, as new_authtok_reqd does
        ("auth [perm_denied=ok default=die] pam_debug.so auth=perm_denied\nauth required pam_permit.so\n", false),
        ("auth [perm_denied=1 default=die] pam_debug.so auth=perm_denied\nauth required pam_deny.so\nauth required pam_permit.so\n", true),
        ("auth [auth_err=ignore default=die] pam_debug.so auth=auth_err\nauth required pam_permit.so\n", true),
        ("auth required pam_debug.so auth=ignore\nauth required pam_permit.so\n", true),
        // an unknown value (in capitals) is success
        ("auth [user_unknown=reset default=die] pam_debug.so auth=user_unknown\nauth sufficient pam_debug.so auth=AUTH_ERR\n", true),
        ("auth [ignore=ok default=bad] pam_debug.so auth=ignore\nauth optional pam_debug.so auth=auth_err\n", false),
        ("auth [module_unknown=ok default=die] pam_debug.so auth=module_unknown\nauth required pam_permit.so\n", false),
        // new_authtok_reqd is ok to the keywords, but stays the status: no success in the end
        ("auth optional pam_debug.so auth=new_authtok_reqd\nauth sufficient pam_debug.so\n", false),
        ("auth sufficient pam_debug.so auth=new_authtok_reqd\nauth required pam_permit.so\n", false),
        // pam_deny fails with auth_err alone, not with every error the control names
        ("auth required pam_permit.so\nauth [service_err=1 default=die] pam_deny.so\nauth required pam_deny.so\n", false),
        // incomplete goes back to the program at once
        ("auth optional pam_debug.so auth=incomplete\nauth sufficient pam_permit.so\n", false),
    ] {
        let report = with("/etc/pam.d/fz-debug", text);
        let found = bypass(&report).iter().any(|(_, title, _)| names(title, "fz-debug"));
        assert_eq!(found, lets_in, "{text}");
    }
}

#[test]
fn a_line_of_a_type_libpam_does_not_know_fails_in_the_auth_stack() {
    // libpam 1.7 with these stacks (pam_start_confdir): which let anna in. A type it does not know
    // (`-[auth]`: the brackets count only around a whole word; `--auth`; `auht`) puts the line in
    // the auth stack, where it answers perm_denied without loading its module, and an include or a
    // substack on it reads no file and counts as failed. 0.40.64 left such lines out; the lab's
    // comparison found it.
    for (text, inner, lets_in) in [
        ("-[auth] [perm_denied=2 default=die] pam_warn.so\nauth required pam_deny.so\nauth required pam_deny.so\nauth required pam_permit.so\n", None, true),
        ("auth required pam_permit.so\n-[auth] [perm_denied=reset default=ignore] pam_warn.so\n", None, false),
        ("auth required pam_permit.so\n-[auth] optional pam_permit.so\n", None, true),
        ("-[auth] [default=reset] pam_warn.so\nauth required pam_permit.so\n", None, true),
        ("-[auth] required pam_warn.so\nauth required pam_permit.so\n", None, false),
        ("--auth sufficient pam_permit.so\nauth required pam_deny.so\n", None, false),
        ("auht sufficient pam_permit.so\nauth required pam_deny.so\n", None, false),
        ("[auth] sufficient pam_permit.so\nauth required pam_deny.so\n", None, true),
        ("-[auth] substack fz-inner\nauth required pam_permit.so\n", Some("auth required pam_permit.so\n"), false),
        ("-[auth] include fz-inner\n", Some("auth [success=reset default=reset] pam_permit.so\nauth required pam_permit.so\n"), false),
        ("-[auth] substack fz-inner\n", Some("auth [success=reset default=reset] pam_permit.so\nauth required pam_permit.so\n"), false),
        ("-[auth] include fz-inner\nauth [default=reset] pam_deny.so\nauth required pam_permit.so\n", Some("auth required pam_permit.so\n"), true),
        ("-[auth] include fz-missing\nauth [default=reset] pam_deny.so\nauth required pam_permit.so\n", None, true),
        ("-[auth] Include fz-missing\nauth required pam_permit.so\n", None, false),
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        debian(dir.path());
        write(dir.path(), "/etc/pam.d/fz-type", text);
        if let Some(inner) = inner {
            write(dir.path(), "/etc/pam.d/fz-inner", inner);
        }
        let found = bypass(&scan(dir.path())).iter().any(|(_, title, _)| names(title, "fz-type"));
        assert_eq!(found, lets_in, "{text}");
    }
}
