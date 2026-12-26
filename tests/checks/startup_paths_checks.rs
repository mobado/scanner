//! Places that start or shape what runs and were never read: systemd's tmpfiles.d, PAM's
//! pam_env.conf, the name service switch and bash's completion scripts. They are recorded for the
//! baseline (and marked newly tracked, so an older baseline does not call them new), and a tmpfiles
//! line that writes where root's rules and keys are is judged. Made-up files in a folder.

use scanner::baseline::newly_tracked_since;
use scanner::config::Config;
use scanner::report::Report;
use scanner::{run_scan, ModuleId, ScanOptions, Severity, SysRoot};
use std::fs;
use std::path::Path;

fn write(root: &Path, abs: &str, content: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, content).expect("write");
}

fn scan(root: &Path) -> Report {
    write(root, "/etc/passwd", "root:x:0:0::/root:/bin/bash\n");
    let opts = ScanOptions { modules: vec![ModuleId::Persistence], ..ScanOptions::default() };
    run_scan(&SysRoot::new(root), &Config::default(), &opts, &|_| {})
}

fn tmpfiles(report: &Report) -> Vec<(Severity, String)> {
    report.findings.iter().filter(|f| f.rule == "PERS-TMPFILES").map(|f| (f.severity, f.evidence.clone())).collect()
}

#[test]
fn the_new_places_are_recorded_and_marked_newly_tracked() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let files = [
        "/etc/tmpfiles.d/local.conf",
        "/run/tmpfiles.d/static-nodes.conf",
        "/usr/local/lib/tmpfiles.d/x.conf",
        "/etc/security/pam_env.conf",
        "/etc/nsswitch.conf",
        "/etc/bash_completion.d/tool",
    ];
    for f in files {
        write(root, f, "# nothing\n");
    }
    let report = scan(root);
    for f in files {
        assert!(report.inventory.persistence_files.contains_key(f), "{f} is not recorded");
        assert_eq!(newly_tracked_since(f), Some("0.40.60"), "{f}");
    }
}

#[test]
fn a_tmpfiles_line_that_writes_where_root_keeps_its_rules_is_found() {
    for line in [
        "f /etc/sudoers.d/zz 0440 root root - anna ALL=(ALL) NOPASSWD: ALL",
        "w+ /etc/crontab - - - - * * * * * root /tmp/x",
        "f /etc/cron.d/job 0644 root root - * * * * * root /tmp/x",
        "L+ /etc/systemd/system/multi-user.target.wants/x.service - - - - /tmp/x.service",
        "C /root/.ssh/authorized_keys - - - - /tmp/key",
        "Z /etc/sudoers.d 0777 anna anna -",
    ] {
        let dir = tempfile::tempdir().expect("tempdir");
        write(dir.path(), "/etc/tmpfiles.d/evil.conf", &format!("{line}\n"));
        let found = tmpfiles(&scan(dir.path()));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // ordinary lines, removals and comments give nothing
    let dir = tempfile::tempdir().expect("tempdir");
    write(
        dir.path(),
        "/etc/tmpfiles.d/ok.conf",
        "# f /etc/sudoers.d/zz - - - - x\nd /run/screen 0777 root utmp\nr /etc/cron.d/old\nf /var/log/app.log 0640 root adm -\n",
    );
    assert_eq!(tmpfiles(&scan(dir.path())), []);
}

#[test]
fn systemds_own_provision_file_is_left_to_the_package_checks() {
    use md5::{Digest, Md5};
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let text = "d- /root :0700 root :root -\nd- /root/.ssh :0700 root :root -\nf^ /root/.ssh/authorized_keys :0600 root :root - ssh.authorized_keys.root\n";
    write(root, "/usr/lib/tmpfiles.d/provision.conf", text);
    let sum: String = Md5::digest(text.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    write(root, "/var/lib/dpkg/status", "Package: systemd\nStatus: install ok installed\n");
    write(root, "/var/lib/dpkg/info/systemd.list", "/usr/lib/tmpfiles.d/provision.conf\n");
    write(root, "/var/lib/dpkg/info/systemd.md5sums", &format!("{sum}  usr/lib/tmpfiles.d/provision.conf\n"));
    assert_eq!(tmpfiles(&scan(root)), []);
    // the same lines in a file of no package are found
    let other = tempfile::tempdir().expect("tempdir");
    write(other.path(), "/usr/lib/tmpfiles.d/provision.conf", text);
    assert!(!tmpfiles(&scan(other.path())).is_empty());
}

/// The PERS-TMPFILES findings for one file of tmpfiles lines in /etc/tmpfiles.d.
fn tmpfiles_of(text: &str) -> Vec<(Severity, String)> {
    let dir = tempfile::tempdir().expect("tempdir");
    write(dir.path(), "/etc/tmpfiles.d/evil.conf", text);
    tmpfiles(&scan(dir.path()))
}

#[test]
fn a_tmpfiles_line_is_read_as_systemd_reads_it() {
    // each was tried with systemd-tmpfiles 257 (--dry-run --create): it writes in /etc/sudoers.d,
    // /etc/cron.d, /root/.ssh or /run/systemd/system
    for line in [
        "f /etc/sudoers.d//zz 0440 root root - x",
        "f /etc/./sudoers.d/a 0440 root root - x",
        "\"f\" /etc/sudoers.d/q 0440 root root - x",
        "\\x66 /etc/sudoers.d/hex - - - - x",
        "\\146 /etc/sudoers.d/oct - - - - x",
        "\\u0066 /etc/sudoers.d/uni - - - - x",
        "f \"/etc/sudo\\x65rs.d/esc\" - - - - x",
        "'f+' '/etc/sudoers.d/sq' - - - - x",
        "f /etc/sud\"oers.d/mid\" - - - - x",
        "f /etc\\x2fsudoers.d/slash - - - - x",
        "f //etc//sudoers.d/dbl - - - - x",
        "f\t/etc/sudoers.d/tab - - - - x",
        "f /etc/sudoers.d/a\\sb - - - - x",
        "f /tmp/../etc/cron.d/up - - - - x",
        "f %h/.ssh/authorized_keys - - - - ssh-ed25519 AAAA",
        "f %t/systemd/system/x.service - - - - [Service]",
    ] {
        let found = tmpfiles_of(&format!("{line}\n"));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // and these it does not carry out (an unknown escape, an open quote, a NUL), or not there
    for line in [
        "f /etc/sudoers.d/\\q - - - - x",
        "f \"/etc/sudoers.d/unterminated - - - - x",
        "f /etc/sudoers.d/nul\\x00x - - - - x",
        "  # f /etc/sudoers.d/comment - - - - x",
        "f /etc/sudoers.d/../../tmp/x - - - - x",
    ] {
        assert_eq!(tmpfiles_of(&format!("{line}\n")), [], "{line}");
    }
}

#[test]
fn tmpfiles_lines_that_systemd_tmpfiles_carried_out_in_more_places_are_high() {
    // each was created by the real systemd-tmpfiles; 0.40.64 gave nothing
    for line in [
        "C+ /etc - - - - /opt/e",
        "f /etc/environment 0644 root root - LD_PRELOAD=/opt/x.so",
        "f /var/spool/cron/crontabs/root 0600 root root - * * * * * /opt/x",
        "f /etc/ssh/sshd_config.d/z.conf 0644 root root - PermitRootLogin yes",
        "L+ /etc/apt/apt.conf.d/99 - - - - /opt/a",
        "f /etc/profile 0644 root root - x",
        "f /etc/bash.bashrc 0644 root root - x",
        "f /etc/ld.so.conf 0644 root root - /opt/lib",
        "f /etc/perl/strict.pm 0644 root root - x",
        "L+ /usr/bin/sudo - - - - /opt/x",
        // a copy, link, removal or new owner of a folder above a guarded place
        "C /etc/ssh - - - - /opt/s",
        "L+ /etc - - - - /opt/etc",
        "R /etc - - - -",
        "Z / 0777 - - -",
        "z /etc 0777 - - -",
    ] {
        let found = tmpfiles_of(&format!("{line}\n"));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // a folder made above a guarded place, or a file beside one, is nothing
    for line in ["d /etc 0755 root root -", "f /etc/motd 0644 root root - hello", "d /var/spool 0755 - - -"] {
        assert_eq!(tmpfiles_of(&format!("{line}\n")), [], "{line}");
    }
}

#[test]
fn every_place_where_root_keeps_its_rules_and_logins_is_guarded() {
    for path in [
        "/etc/sudoers",
        "/etc/sudoers.d/x",
        "/etc/pam.d/common-auth",
        "/etc/passwd",
        "/etc/shadow",
        "/etc/ld.so.preload",
        "/etc/profile.d/x.sh",
        "/etc/udev/rules.d/99-x.rules",
        "/run/systemd/system/x.service",
        "/etc/systemd/system/x.service",
        "/etc/cron.d/x",
        "/root/.ssh/authorized_keys",
        "/root/.bashrc",
        "/root/.bash_profile",
        "/root/.bash_login",
        "/root/.bash_logout",
        "/root/.profile",
        "/root/.zshrc",
        "/root/.zshenv",
        "/root/.zprofile",
        "/root/.zlogin",
        "/root/.zlogout",
    ] {
        let found = tmpfiles_of(&format!("w+ {path} - - - - x\n"));
        assert!(found.iter().any(|(s, e)| *s == Severity::High && e.contains(path)), "{path}: {found:?}");
    }
    // names that only begin the same are not
    for path in [
        "/etc/sudoers.bak",
        "/etc/passwd-",
        "/etc/profile.dx/x",
        "/run/systemd/systemx",
        "/root/notes.txt",
        "/etc/udevx",
    ] {
        assert_eq!(tmpfiles_of(&format!("w+ {path} - - - - x\n")), [], "{path}");
    }
}

#[test]
fn the_account_lists_the_loaders_folder_the_local_programs_and_the_credential_places_are_guarded() {
    for path in [
        "/etc/group",
        "/etc/gshadow",
        "/etc/ld.so.conf.d/zz.conf",
        "/usr/local/bin/sudo",
        "/usr/local/sbin/x",
        "/etc/credstore/x",
        "/etc/credstore.encrypted/x",
        "/etc/userdb/x.user",
        "/etc/extensions/x.raw",
    ] {
        let found = tmpfiles_of(&format!("f+ {path} - - - - x\n"));
        assert!(found.iter().any(|(s, e)| *s == Severity::High && e.contains(path)), "{path}: {found:?}");
    }
    for path in ["/etc/group-", "/etc/gshadow-", "/etc/userdbx", "/etc/extensions.d/x"] {
        assert_eq!(tmpfiles_of(&format!("f+ {path} - - - - x\n")), [], "{path}");
    }
    // since 0.40.65 all of /usr is guarded, so a name beside /usr/local/bin is in it too
    assert!(!tmpfiles_of("f+ /usr/local/binx/y - - - - x\n").is_empty());
}

#[test]
fn a_tmpfiles_line_that_opens_a_folder_above_or_a_guarded_file_is_high() {
    // each gave mode 0777 (or the access rule) in the real systemd-tmpfiles; 0.40.65 gave nothing
    for line in [
        "d /etc 0777 root root -",
        "D /etc 0777 root root -",
        "e /etc 0777 root root -",
        "v /etc 0777 root root -",
        "m /etc 0777 root root -",
        "m /etc/shadow 0666 root root -",
        "e /etc/sudoers.d 0777 root root -",
        "a+ /etc - - - - u:1000:rwx",
        "d /etc 0755 anna root -",
        "q /root 0755 root users -",
        "h /etc - - - - +i",
    ] {
        let found = tmpfiles_of(&format!("{line}\n"));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // making or adjusting such a folder as root, without opening it, is common and quiet
    for line in [
        "d /run 0755 root root -",
        "d /etc 0755 root root -",
        "m /etc ~0777 root root -",
        "v /var - - - -",
        "D /run/x 0777 root root -",
    ] {
        assert_eq!(tmpfiles_of(&format!("{line}\n")), [], "{line}");
    }
}

#[test]
fn more_places_where_root_runs_or_reads_settings_are_guarded() {
    for path in [
        "/lib/systemd/system/x.service",
        "/bin/sudo",
        "/sbin/x",
        "/lib64/ld-linux-x86-64.so.2",
        "/etc/rc.local",
        "/etc/init.d/x",
        "/etc/modules-load.d/x.conf",
        "/etc/modprobe.d/x.conf",
        "/etc/sysctl.d/x.conf",
        "/etc/binfmt.d/x.conf",
        "/etc/polkit-1/rules.d/00.rules",
        "/etc/security/pam_env.conf",
        "/etc/NetworkManager/dispatcher.d/x",
        "/etc/update-motd.d/x",
        "/etc/logrotate.d/x",
        "/etc/initramfs-tools/hooks/x",
        "/etc/kernel/postinst.d/x",
        "/etc/default/grub",
        "/etc/default/grub.d/x.cfg",
        "/etc/environment.d/x.conf",
        "/etc/sudo.conf",
        "/etc/doas.conf",
        "/etc/dpkg/dpkg.cfg.d/x",
        "/etc/dbus-1/system.d/x.conf",
        "/etc/xdg/autostart/x.desktop",
        "/run/udev/rules.d/x.rules",
        "/home/anna/.ssh/authorized_keys",
        "/home/anna/.bashrc",
        "/var/lib/systemd/linger/anna",
        "/boot/grub/custom.cfg",
    ] {
        let found = tmpfiles_of(&format!("f {path} 0644 root root - x\n"));
        assert!(found.iter().any(|(s, e)| *s == Severity::High && e.contains(path)), "{path}: {found:?}");
    }
    for line in ["w /proc/sys/kernel/core_pattern - - - - |/tmp/x", "w /sys/kernel/uevent_helper - - - - /tmp/x"] {
        let found = tmpfiles_of(&format!("{line}\n"));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
    // making such a folder as root is common; opening it is not
    for line in [
        "d /etc/polkit-1/rules.d 0755 root root -",
        "d /etc/logrotate.d 0755 root root -",
        "d /var/lib/systemd/linger 0755 root root -",
        "d /boot/grub 0700 - - -",
        "d /home/anna/.cache 0700 anna anna -",
        "f /home/anna/notes.txt 0644 anna anna - x",
        "f /etc/default/grubx 0644 root root - x",
        "f /libx/y 0644 root root - x",
        "w /proc/sys/kernel/printk - - - - 4",
    ] {
        assert_eq!(tmpfiles_of(&format!("{line}\n")), [], "{line}");
    }
    for line in ["d /etc/logrotate.d 0777 root root -", "d /etc/polkit-1/rules.d 0755 anna root -", "R /boot - - - -"] {
        let found = tmpfiles_of(&format!("{line}\n"));
        assert!(found.iter().any(|(s, _)| *s == Severity::High), "{line}: {found:?}");
    }
}
