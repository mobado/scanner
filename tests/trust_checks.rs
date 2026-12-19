//! What gets root rights, or is trusted to describe the system, must not come from places the user's
//! programs can write to.

use scanner::external_tools::{find_binary, run_capture, system_path};
use scanner::modules::persistence::python::parse_acl;
use scanner::sys::{access_list_at, valid_acl, Acl};
use scanner::trust::{changeable_by_others, group_has_others, judge, sudo_problem, Accounts};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

#[test]
fn only_root_may_change_what_runs_as_root() {
    let nobody = |_: u32| false;
    let everyone = |_: u32| true;
    let plain = Acl::Plain;
    assert_eq!(judge("/usr/bin/scanner", 0, 0, 0o100755, &plain, &everyone), None);
    assert_eq!(judge("/usr/bin/sudo", 0, 0, 0o104755, &plain, &everyone), None);
    assert!(judge("/home/anna", 1000, 1000, 0o40755, &plain, &nobody)
        .is_some_and(|w| w.contains("belongs to user id 1000")));
    assert!(judge("/opt/x", 0, 0, 0o40757, &plain, &nobody).is_some_and(|w| w.contains("everyone")));
    // a sticky folder such as /tmp is no place for it either
    assert!(judge("/tmp", 0, 0, 0o41777, &plain, &nobody).is_some());
    assert_eq!(judge("/opt/x", 0, 0, 0o40775, &plain, &nobody), None, "a root group without other members");
    assert!(judge("/usr/local/bin", 0, 50, 0o42775, &plain, &everyone).is_some_and(|w| w.contains("group id 50")));

    assert_eq!(changeable_by_others(Path::new("/usr/bin/true")), None);
    assert!(changeable_by_others(Path::new("scanner")).is_some());
    let dir = tempfile::tempdir().expect("tempdir");
    let own = dir.path().join("scanner");
    fs::write(&own, "").expect("write");
    fs::set_permissions(&own, fs::Permissions::from_mode(0o755)).expect("chmod");
    assert!(changeable_by_others(&own).is_some(), "a build or download folder");
}

const PASSWD: &str = "root:x:0:0::/root:/bin/sh\nanna:x:1000:1000::/home/anna:/bin/sh\n";

#[test]
fn a_group_has_others_unless_the_account_lists_show_it_has_none() {
    // an empty staff group changes nothing; a member, a primary group or this process does
    assert!(!group_has_others(50, "staff:x:50:\n", PASSWD, &[1000]));
    assert!(!group_has_others(50, "staff:x:50:root\n", PASSWD, &[1000]));
    assert!(group_has_others(50, "staff:x:50:anna\n", PASSWD, &[]));
    assert!(group_has_others(1000, "anna:x:1000:\n", PASSWD, &[]));
    assert!(group_has_others(50, "staff:x:50:\n", PASSWD, &[1000, 50]));
    assert!(group_has_others(4242, "staff:x:50:\n", PASSWD, &[]), "unknown group");
}

#[test]
fn users_in_the_root_group_count_as_others() {
    // Debian's own: nobody but root in it
    assert!(!group_has_others(0, "root:x:0:\n", PASSWD, &[]));
    assert!(!group_has_others(0, "root:x:0:root\n", PASSWD, &[]));
    // an administrator added anna to the root group, or gave her it as her primary group
    assert!(group_has_others(0, "root:x:0:anna\n", PASSWD, &[]));
    assert!(group_has_others(0, "root:x:0:root, anna\n", PASSWD, &[]));
    let primary = "root:x:0:0::/root:/bin/sh\nanna:x:1000:0::/home/anna:/bin/sh\n";
    assert!(group_has_others(0, "root:x:0:\n", primary, &[]));
    // a second account with user id 0 is root
    let toor = "root:x:0:0::/root:/bin/sh\ntoor:x:0:0::/root:/bin/sh\n";
    assert!(!group_has_others(0, "root:x:0:\n", toor, &[]));
    // a process that is not root but in the root group
    assert!(group_has_others(0, "root:x:0:\n", PASSWD, &[1000, 0]));

    // so a group-writable folder of the root group is changeable once someone else is in it
    let accounts = |group: &str| Accounts {
        group: Some(group.into()),
        passwd: Some(PASSWD.into()),
        own_groups: vec![],
        nss: None,
    };
    let quiet = accounts("root:x:0:\n");
    let with_anna = accounts("root:x:0:anna\n");
    assert_eq!(judge("/opt/x", 0, 0, 0o40775, &Acl::Plain, &|g| quiet.has_others(g)), None);
    assert!(judge("/opt/x", 0, 0, 0o40775, &Acl::Plain, &|g| with_anna.has_others(g))
        .is_some_and(|w| w.contains("group id 0")));
}

#[test]
fn missing_damaged_or_unreadable_account_lists_count_every_group_as_shared() {
    let dir = tempfile::tempdir().expect("tempdir");
    let group = dir.path().join("group");
    let passwd = dir.path().join("passwd");
    // missing
    let missing = Accounts::read(&group, &passwd);
    assert!(missing.group.is_none() && missing.has_others(0) && missing.has_others(50));
    // present and clean
    fs::write(&group, "root:x:0:\nstaff:x:50:\n").expect("write");
    fs::write(&passwd, PASSWD).expect("write");
    let clean = Accounts { own_groups: vec![], ..Accounts::read(&group, &passwd) };
    assert!(!clean.has_others(0) && !clean.has_others(50));
    // only one of them readable
    assert!(Accounts { passwd: None, ..clean.clone() }.has_others(0));
    assert!(Accounts { group: None, ..clean.clone() }.has_others(0));
    // a folder in place of the file cannot be read
    let folder = dir.path().join("folder");
    fs::create_dir(&folder).expect("mkdir");
    assert!(Accounts::read(&folder, &passwd).has_others(0));
    // damaged: a line that could be any group's, the group listed twice, a broken account line
    for damaged in ["root:x:0:\nbroken\n", "root:x:0:\nx:x:zero:\n", "root:x:0:\nroot:x:0:anna\n", "root:x:0\n"] {
        assert!(group_has_others(0, damaged, PASSWD, &[]), "{damaged:?}");
    }
    assert!(group_has_others(0, "root:x:0:\n", "root:x:0:0::/root:/bin/sh\nanna:x:1000\n", &[]));
    assert!(group_has_others(0, "root:x:0:\n", "root:x:0:0::/root:/bin/sh\nanna:x:1000:zero::/:/bin/sh\n", &[]));
}

#[test]
fn access_lists_are_judged_entry_by_entry_and_never_guessed() {
    const OWNER: u16 = 0x01;
    const USER: u16 = 0x02;
    const OWNING_GROUP: u16 = 0x04;
    const GROUP: u16 = 0x08;
    const MASK: u16 = 0x10;
    const OTHER: u16 = 0x20;
    const NONE: u32 = u32::MAX;
    // the root group has a member besides root here, and so has anna's; staff (50) has none
    let shared = |g: u32| g == 0 || g == 1000;
    let list = |extra: &[(u16, u16, u32)], mask: u16| {
        let mut entries = vec![(OWNER, 7, NONE), (OWNING_GROUP, 5, NONE), (MASK, mask, NONE), (OTHER, 5, NONE)];
        entries.extend_from_slice(extra);
        Acl::Entries(entries)
    };
    // a user that may write, and the same entry removed again by the mask
    assert!(judge("/opt/x", 0, 0, 0o40755, &list(&[(USER, 7, 1000)], 7), &shared)
        .is_some_and(|w| w.contains("user id 1000")));
    assert_eq!(judge("/opt/x", 0, 0, 0o40755, &list(&[(USER, 7, 1000)], 5), &shared), None);
    // root named in the list changes nothing
    assert_eq!(judge("/opt/x", 0, 0, 0o40775, &list(&[(USER, 7, 0)], 7), &shared), None);
    // a named group, the root group too, counts when it has other members
    assert!(
        judge("/opt/x", 0, 0, 0o40775, &list(&[(GROUP, 7, 0)], 7), &shared).is_some_and(|w| w.contains("group id 0"))
    );
    assert_eq!(judge("/opt/x", 0, 0, 0o40775, &list(&[(GROUP, 7, 50)], 7), &shared), None);
    // the owning group's rights are its own entry's, not the mode's group bits (the mask)
    let owning_writes =
        Acl::Entries(vec![(OWNER, 7, NONE), (OWNING_GROUP, 7, NONE), (MASK, 7, NONE), (OTHER, 5, NONE)]);
    assert!(judge("/opt/x", 0, 1000, 0o40775, &owning_writes, &shared).is_some_and(|w| w.contains("group id 1000")));
    assert_eq!(judge("/opt/x", 0, 1000, 0o40775, &list(&[(USER, 5, 1000)], 7), &shared), None);
    // a list that could not be read or is not valid lets nothing pass
    assert!(judge("/opt/x", 0, 0, 0o40755, &Acl::Unknown, &shared).is_some_and(|w| w.contains("cannot be read")));
}

#[test]
fn manipulated_access_lists_are_not_valid() {
    const NONE: u32 = u32::MAX;
    let base = vec![(0x01, 7, NONE), (0x04, 5, NONE), (0x20, 5, NONE)];
    assert!(valid_acl(&base));
    let with = |extra: &[(u16, u16, u32)]| {
        let mut e = base.clone();
        e.extend_from_slice(extra);
        e
    };
    assert!(valid_acl(&with(&[(0x02, 7, 1000), (0x10, 5, NONE)])));
    // a named user without a mask, the owner twice, a user named twice, an unknown tag, odd rights
    assert!(!valid_acl(&with(&[(0x02, 7, 1000)])));
    assert!(!valid_acl(&with(&[(0x01, 7, NONE)])));
    assert!(!valid_acl(&with(&[(0x02, 7, 1000), (0x02, 0, 1000), (0x10, 7, NONE)])));
    assert!(!valid_acl(&with(&[(0x40, 7, 1000)])));
    assert!(!valid_acl(&with(&[(0x02, 0xff, 1000), (0x10, 7, NONE)])));
    assert!(!valid_acl(&base[..2]), "no entry for others");
    // the bytes themselves: a wrong version, a cut entry
    assert!(parse_acl(&[1, 0, 0, 0]).is_none() && parse_acl(&[2, 0, 0, 0, 1]).is_none());
}

#[test]
fn a_real_folder_with_an_unreadable_access_list_is_not_trusted() {
    // a file system that refuses the attribute (here: none on /proc) is no access list at all
    assert_eq!(access_list_at(Path::new("/proc/self/status"), true), Acl::Plain);
    // a path that does not exist cannot be vouched for
    assert_eq!(access_list_at(Path::new("/nonexistent/scanner-test"), true), Acl::Unknown);
}

#[test]
fn only_the_real_sudo_is_used() {
    // an ordinary program is not sudo
    assert!(sudo_problem(Path::new("/usr/bin/true")).is_some_and(|w| w.contains("set-uid")));
    let dir = tempfile::tempdir().expect("tempdir");
    let fake = dir.path().join("sudo");
    fs::write(&fake, "#!/bin/sh\n").expect("write");
    fs::set_permissions(&fake, fs::Permissions::from_mode(0o4755)).expect("chmod");
    assert!(sudo_problem(&fake).is_some());
    if Path::new("/usr/bin/sudo").exists() {
        assert_eq!(sudo_problem(Path::new("/usr/bin/sudo")), None);
    }
}

#[test]
fn tools_come_from_the_system_folders_whatever_path_says() {
    let dir = tempfile::tempdir().expect("tempdir");
    for name in ["env", "sh", "scanner-only-here"] {
        let fake = dir.path().join(name);
        fs::write(&fake, "#!/bin/sh\necho fake\n").expect("write");
        fs::set_permissions(&fake, fs::Permissions::from_mode(0o755)).expect("chmod");
    }
    // the only test in this program that depends on PATH
    std::env::set_var("PATH", format!("{}:/usr/bin", dir.path().display()));
    let env = find_binary("env").expect("env");
    assert!(!env.starts_with(dir.path()), "{}", env.display());
    assert!(find_binary("scanner-only-here").is_none());
    assert!(find_binary(&dir.path().join("env").display().to_string()).is_none());
    // and what the tools start by name comes from there too
    let out = run_capture(&env, &[], 10).expect("run");
    assert!(out.stdout.lines().any(|l| l == format!("PATH={}", system_path())), "{}", out.stdout);
}

#[test]
fn members_that_come_from_the_name_service_count_too() {
    use scanner::trust::nss_entry_has_members;
    // what `getent group 50` prints
    assert!(nss_entry_has_members("staff:*:50:alice,bob\n"));
    assert!(nss_entry_has_members("staff:x:50:root,carol\n"));
    assert!(!nss_entry_has_members("staff:x:50:\n"));
    assert!(!nss_entry_has_members("staff:x:50:root\n"));
    assert!(!nss_entry_has_members(""));
    // a group that is local and empty is root's only for /etc/group; the service may say otherwise
    let group = "staff:x:50:\n";
    let local = Accounts { group: Some(group.into()), passwd: Some(PASSWD.into()), own_groups: vec![], nss: None };
    assert!(!local.has_others(50), "no one asked: as before");
    let with_service = Accounts { nss: Some(|gid| gid == 50), ..local.clone() };
    assert!(with_service.has_others(50), "sssd or LDAP gives it a member");
    assert!(
        !with_service.has_others(51) || group_has_others(51, group, PASSWD, &[]),
        "another group is asked about on its own"
    );
    // and a file that this group may write is not "only root's" then (the system's own lists are asked)
    assert!(Accounts::of_system().nss.is_some());
}
