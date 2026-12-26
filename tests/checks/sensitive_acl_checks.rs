//! The password files: their group, and access lists that let another account read or change them.

use scanner::modules::fs_perms::sensitive_file_problems;
use scanner::Severity;

const SHADOW: Option<u32> = Some(42);

fn worst(path: &str, owner: (u32, u32, u32), acl: &[(u16, u16, u32)]) -> Option<Severity> {
    sensitive_file_problems(path, owner, acl, SHADOW).into_iter().map(|p| p.0).max()
}

/// owner, one named entry, the owning group, a mask and others
fn list(tag: u16, rights: u16, id: u32, mask: u16) -> Vec<(u16, u16, u32)> {
    vec![(0x01, 6, u32::MAX), (tag, rights, id), (0x04, 4, u32::MAX), (0x10, mask, u32::MAX), (0x20, 0, u32::MAX)]
}

#[test]
fn debian_defaults_are_quiet() {
    for (path, owner) in [
        ("/etc/shadow", (0, 42, 0o100640)),
        ("/etc/gshadow", (0, 42, 0o100640)),
        ("/etc/shadow", (0, 0, 0o100600)),
        ("/etc/passwd", (0, 0, 0o100644)),
        ("/etc/group", (0, 0, 0o100644)),
        ("/etc/sudoers", (0, 0, 0o100440)),
        ("/etc/sudoers.d/README", (0, 0, 0o100440)),
    ] {
        assert_eq!(worst(path, owner, &[]), None, "{path}");
    }
}

#[test]
fn the_password_files_in_another_group_are_high() {
    for path in ["/etc/shadow", "/etc/gshadow"] {
        assert_eq!(worst(path, (0, 1000, 0o100640), &[]), Some(Severity::High), "{path}");
    }
    // the other files may have any group
    assert_eq!(worst("/etc/passwd", (0, 1000, 0o100644), &[]), None);
}

#[test]
fn access_lists_that_open_the_files_are_found() {
    // read or write for a named user or group on the password files
    for (tag, rights) in [(0x02, 4), (0x02, 6), (0x08, 4), (0x08, 2)] {
        for path in ["/etc/shadow", "/etc/gshadow"] {
            assert_eq!(
                worst(path, (0, 42, 0o100640), &list(tag, rights, 1000, 7)),
                Some(Severity::High),
                "{path} {tag} {rights}"
            );
        }
    }
    // write on the others is as bad as a mode that lets others write
    for path in ["/etc/passwd", "/etc/group", "/etc/sudoers", "/etc/sudoers.d/90-x"] {
        assert_eq!(worst(path, (0, 0, 0o100644), &list(0x02, 6, 1000, 6)), Some(Severity::Critical), "{path}");
        assert_eq!(worst(path, (0, 0, 0o100644), &list(0x08, 2, 1000, 7)), Some(Severity::Critical), "{path}");
        // reading them is allowed
        assert_eq!(worst(path, (0, 0, 0o100644), &list(0x02, 4, 1000, 7)), None, "{path}");
    }
    // the mask takes the right away again; root and shadow in the list are allowed
    assert_eq!(worst("/etc/shadow", (0, 42, 0o100640), &list(0x02, 6, 1000, 0)), None);
    assert_eq!(worst("/etc/shadow", (0, 42, 0o100640), &list(0x08, 4, 42, 7)), None);
    assert_eq!(worst("/etc/passwd", (0, 0, 0o100644), &list(0x02, 6, 0, 7)), None);
    // the reason names who
    let problems = sensitive_file_problems("/etc/shadow", (0, 42, 0o100640), &list(0x02, 4, 1000, 7), SHADOW);
    assert!(problems.iter().any(|p| p.1.contains("user 1000 read")), "{problems:?}");
}
