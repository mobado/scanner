//! Adversarial checks of how the scanner reaches files: access lists, folders swapped while a walk
//! goes through them, paths and links that try to leave another root, and absolute links.
//! Everything is made up in temporary folders; a "secret" is next to the root, never inside it.

use scanner::sys::{access_list, permits, Acl, SysRoot};
use std::collections::BTreeSet;
use std::fs;
use std::os::unix::fs::symlink;
use std::path::{Path, PathBuf};

fn write(root: &Path, abs: &str, text: &str) {
    let p = root.join(abs.trim_start_matches('/'));
    fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
    fs::write(p, text).expect("write");
}

/// A root, and next to it (outside it) a folder holding a secret.
fn root_and_secret() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().join("root");
    fs::create_dir_all(&root).expect("root");
    write(dir.path(), "/outside/secret", "SECRET");
    write(&root, "/etc/hostname", "inside\n");
    let secret = dir.path().join("outside/secret");
    (dir, root, secret)
}

// ---------------------------------------------------------------- access lists

const USER: u16 = 0x02;
const OWNING_GROUP: u16 = 0x04;
const GROUP: u16 = 0x08;
const MASK: u16 = 0x10;
const OTHER: u16 = 0x20;
const OWNER: u16 = 0x01;

fn groups(ids: &[u32]) -> BTreeSet<u32> {
    ids.iter().copied().collect()
}

#[test]
fn rights_without_an_access_list_go_by_owner_group_and_others() {
    // a file of user 0, group 50, rw-r-----
    let check = |user, ids: &[u32]| permits(0, 50, 0o640, &Acl::Plain, user, &groups(ids), 0o4);
    assert!(check(0, &[]));
    assert!(check(1000, &[50]));
    assert!(!check(1000, &[1000]));
    // a group that denies access does not fall through to the permissions for others
    assert!(!permits(0, 50, 0o604, &Acl::Plain, 1000, &groups(&[50]), 0o4));
    assert!(permits(0, 50, 0o604, &Acl::Plain, 1000, &groups(&[1000]), 0o4));
}

#[test]
fn an_entry_for_the_user_by_name_wins_over_their_groups() {
    // rw-r----- with a group anna is in, and an entry that denies anna
    let acl = Acl::Entries(vec![(OWNER, 6, 0), (USER, 0, 1000), (OWNING_GROUP, 4, 0), (MASK, 4, 0), (OTHER, 0, 0)]);
    assert!(!permits(0, 50, 0o640, &acl, 1000, &groups(&[50]), 0o4), "named user denied");
    assert!(permits(0, 50, 0o640, &acl, 1001, &groups(&[50]), 0o4), "the group still reads");
    // an entry that grants anna access where the permissions for others deny it
    let acl = Acl::Entries(vec![(OWNER, 6, 0), (USER, 4, 1000), (OWNING_GROUP, 0, 0), (MASK, 4, 0), (OTHER, 0, 0)]);
    assert!(permits(0, 50, 0o600, &acl, 1000, &groups(&[]), 0o4));
    assert!(!permits(0, 50, 0o600, &acl, 1001, &groups(&[]), 0o4));
}

#[test]
fn the_mask_limits_named_entries_and_groups_but_not_the_owner() {
    let acl = Acl::Entries(vec![
        (OWNER, 6, 0),
        (USER, 7, 1000),
        (OWNING_GROUP, 7, 0),
        (GROUP, 7, 60),
        (MASK, 0, 0),
        (OTHER, 4, 0),
    ]);
    assert!(!permits(0, 50, 0o604, &acl, 1000, &groups(&[]), 0o4), "named user, masked");
    assert!(!permits(0, 50, 0o604, &acl, 1001, &groups(&[50]), 0o4), "owning group, masked");
    assert!(!permits(0, 50, 0o604, &acl, 1001, &groups(&[60]), 0o4), "named group, masked: not others' rights");
    assert!(permits(0, 50, 0o604, &acl, 1001, &groups(&[70]), 0o4), "in no group with an entry: others");
    assert!(permits(1000, 50, 0o604, &acl, 1000, &groups(&[]), 0o4), "the owner is not masked");
}

#[test]
fn any_one_group_with_an_entry_is_enough() {
    let acl = Acl::Entries(vec![(OWNER, 6, 0), (OWNING_GROUP, 0, 0), (GROUP, 4, 60), (MASK, 7, 0), (OTHER, 0, 0)]);
    assert!(permits(0, 50, 0o600, &acl, 1000, &groups(&[50, 60]), 0o4));
    assert!(!permits(0, 50, 0o600, &acl, 1000, &groups(&[50]), 0o4));
    // passing through a folder is a separate permission
    assert!(!permits(0, 50, 0o600, &acl, 1000, &groups(&[60]), 0o1));
    // listing a folder needs reading and passing through; an entry that gives only one is not enough
    let folder = Acl::Entries(vec![(OWNER, 7, 0), (USER, 1, 1000), (OWNING_GROUP, 5, 0), (MASK, 7, 0), (OTHER, 5, 0)]);
    assert!(!permits(0, 50, 0o755, &folder, 1000, &groups(&[50]), 0o5), "listing denied by the named entry");
    assert!(permits(0, 50, 0o755, &folder, 1000, &groups(&[50]), 0o1), "passing through still allowed");
}

#[test]
fn an_access_list_that_cannot_be_read_lets_nobody_through_but_the_owner() {
    assert!(!permits(0, 50, 0o644, &Acl::Unknown, 1000, &groups(&[50]), 0o4));
    assert!(permits(1000, 50, 0o644, &Acl::Unknown, 1000, &groups(&[]), 0o4));
}

#[test]
fn the_access_list_of_a_real_file_is_read() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("f");
    fs::write(&file, "x").expect("write");
    let handle = scanner::sys::find_file(&file).expect("find");
    assert_eq!(access_list(&handle), Acl::Plain);
    // version 2, then (tag, rights, id) per entry
    let entries: [(u16, u16, u32); 5] =
        [(OWNER, 6, u32::MAX), (USER, 0, 4242), (OWNING_GROUP, 4, u32::MAX), (MASK, 4, u32::MAX), (OTHER, 4, u32::MAX)];
    let mut value = 2u32.to_le_bytes().to_vec();
    for (tag, rights, id) in entries {
        value.extend(tag.to_le_bytes());
        value.extend(rights.to_le_bytes());
        value.extend(id.to_le_bytes());
    }
    if rustix::fs::setxattr(&file, "system.posix_acl_access", &value, rustix::fs::XattrFlags::empty()).is_err() {
        // no access lists on this file system
        return;
    }
    let Acl::Entries(read) = access_list(&handle) else { panic!("{:?}", access_list(&handle)) };
    assert!(read.contains(&(USER, 0, 4242)), "{read:?}");
    assert!(!permits(1, 1, 0o644, &Acl::Entries(read), 4242, &groups(&[1]), 0o4), "the named user is kept out");
}

#[test]
fn rights_from_two_groups_are_not_combined() {
    // as the kernel decides (posix_acl_permission): one matching group entry must grant every right
    // asked for; reading from one group and passing from another is not reading and passing
    let acl = Acl::Entries(vec![(OWNER, 7, 0), (OWNING_GROUP, 4, 0), (GROUP, 1, 60), (MASK, 7, 0), (OTHER, 0, 0)]);
    assert!(permits(0, 50, 0o750, &acl, 1000, &groups(&[50, 60]), 0o4));
    assert!(permits(0, 50, 0o750, &acl, 1000, &groups(&[50, 60]), 0o1));
    assert!(!permits(0, 50, 0o750, &acl, 1000, &groups(&[50, 60]), 0o5));
    // the mask limits every group entry, the owning group's too
    let masked = Acl::Entries(vec![(OWNER, 7, 0), (OWNING_GROUP, 5, 0), (GROUP, 5, 60), (MASK, 1, 0), (OTHER, 0, 0)]);
    assert!(!permits(0, 50, 0o710, &masked, 1000, &groups(&[50]), 0o4));
    assert!(!permits(0, 50, 0o710, &masked, 1000, &groups(&[60]), 0o4));
    assert!(permits(0, 50, 0o710, &masked, 1000, &groups(&[60]), 0o1));
}

#[test]
fn the_access_list_of_a_path_is_found_inside_the_root() {
    let (_dir, root, _secret) = root_and_secret();
    let sys = SysRoot::new(&root);
    assert_eq!(sys.acl_of("/etc/hostname", true), Acl::Plain);
    // nothing there, or a path that leaves the root: nothing can be said about it
    assert_eq!(sys.acl_of("/etc/missing", true), Acl::Unknown);
    symlink("../../outside/secret", root.join("etc/out")).expect("link");
    assert_eq!(sys.acl_of("/etc/out", true), Acl::Unknown, "the link stays inside the root, where nothing is");
    // the link itself is there
    assert_eq!(sys.acl_of("/etc/out", false), Acl::Plain);
}

#[test]
fn capabilities_are_read_through_the_handle_and_never_guessed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let file = dir.path().join("program");
    fs::write(&file, "#!/bin/sh\n").expect("write");
    let handle = scanner::sys::find_file(&file).expect("find");
    assert_eq!(scanner::modules::filemarks::read_capabilities(&handle), Ok(vec![]));
    // replaced after it was found: the handle still names the first file
    fs::remove_file(&file).expect("remove");
    fs::write(&file, "other").expect("write");
    assert_eq!(scanner::modules::filemarks::read_capabilities(&handle), Ok(vec![]));
}

// ---------------------------------------------------------------- another root

#[test]
fn an_absolute_link_names_a_path_under_the_root() {
    let (_dir, root, secret) = root_and_secret();
    symlink("/etc/hostname", root.join("name")).expect("link");
    symlink(&secret, root.join("leak")).expect("link");
    let sys = SysRoot::new(&root);
    assert_eq!(sys.read_string("/name").expect("in the root"), "inside\n");
    assert!(sys.read_string("/leak").is_err(), "the computer's path is not followed");
    assert!(sys.metadata("/leak").is_err());
    assert!(sys.canonicalize_real(&root.join("leak")).is_err());
    // the link itself exists, and its target text is as written
    assert!(sys.exists("/leak"));
    assert_eq!(sys.read_link("/leak").as_deref(), Some(secret.to_str().expect("path")));
    assert_eq!(sys.resolve_link_target("/a/name", "/etc/hostname"), "/etc/hostname");
    assert_eq!(sys.resolve_link_target("/a/name", "../etc/hostname"), "/a/../etc/hostname");
    let canonical = sys.canonicalize_real(&root.join("name")).expect("canonical");
    assert!(canonical.starts_with(fs::canonicalize(&root).expect("root")), "{}", canonical.display());
    assert_eq!(sys.display(&canonical), "/etc/hostname");
}

#[test]
fn dot_dot_never_leads_above_the_root() {
    let (_dir, root, _secret) = root_and_secret();
    fs::create_dir_all(root.join("a/b")).expect("mkdir");
    symlink("../../../../../../outside/secret", root.join("a/b/up")).expect("link");
    symlink("/../../outside/secret", root.join("abs-up")).expect("link");
    // through the kernel's own links, which only exist outside the root
    symlink("../../../../../../../proc/self/root/etc/hostname", root.join("a/proc")).expect("link");
    let sys = SysRoot::new(&root);
    for path in ["/a/b/up", "/abs-up", "/../outside/secret", "/a/../../outside/secret", "/a/b/../../../outside/secret"]
    {
        assert!(sys.read_string(path).is_err(), "{path}");
        assert!(sys.metadata(path).is_err(), "{path}");
    }
    // `..` at the root is the root
    assert_eq!(sys.read_string("/../etc/hostname").expect("clamped"), "inside\n");
    assert_eq!(sys.read_string("/a/b/../../../../etc/hostname").expect("clamped"), "inside\n");
    assert!(sys.read_string("/a/proc").is_err());
}

#[test]
fn a_path_outside_the_root_is_refused() {
    let (_dir, root, secret) = root_and_secret();
    let sys = SysRoot::new(&root);
    assert!(sys.open_real(&secret).is_err());
    assert!(sys.metadata_real(&secret).is_err());
    assert!(sys.canonicalize_real(&secret).is_err());
    assert!(sys.walk(secret.parent().expect("outside")).next().expect("an error").is_err());
}

#[test]
fn a_processes_open_files_are_followed_inside_the_root() {
    let (_dir, root, secret) = root_and_secret();
    fs::create_dir_all(root.join("proc/7/fd")).expect("mkdir");
    symlink("/etc/hostname", root.join("proc/7/fd/3")).expect("link");
    symlink(&secret, root.join("proc/7/fd/4")).expect("link");
    let sys = SysRoot::new(&root);
    let mut text = String::new();
    use std::io::Read;
    sys.open_descriptor(7, 3).expect("in the root").read_to_string(&mut text).expect("read");
    assert_eq!(text, "inside\n");
    assert!(sys.open_descriptor(7, 4).is_err());
    assert!(sys.find("/proc/7/fd/4").is_err());
}

// ---------------------------------------------------------------- walks

#[test]
fn a_folder_swapped_for_a_link_while_a_walk_goes_through_is_not_walked() {
    let (dir, root, _secret) = root_and_secret();
    write(&root, "/t/sub/mine", "mine");
    write(&root, "/t/z", "z");
    let outside = dir.path().join("outside");
    let sys = SysRoot::new(&root);
    let (t, swapped) = (root.join("t"), std::cell::Cell::new(false));
    let walk = sys.walk(&t).filter_entry(|e| {
        // once the walk has listed "sub", and before it enters it, it becomes a link out of the root
        if e.file_name() == "sub" && !swapped.get() {
            fs::rename(t.join("sub"), t.join("moved")).expect("move");
            symlink(&outside, t.join("sub")).expect("link");
            swapped.set(true);
        }
        true
    });
    let seen: Vec<Result<String, String>> =
        walk.map(|e| e.map(|e| sys.display(e.path())).map_err(|e| e.to_string())).collect();
    assert!(swapped.get());
    assert!(seen.iter().all(|e| !e.as_ref().is_ok_and(|p| p.contains("secret"))), "{seen:?}");
    // the walk continues in the folder it listed, wherever that was moved, through its handle
    assert!(seen.contains(&Ok("/t/sub/mine".to_string())), "{seen:?}");
}

#[test]
fn what_a_walk_says_of_an_entry_comes_from_the_folder_that_listed_it() {
    let (dir, root, _secret) = root_and_secret();
    write(&root, "/t/a/first", "1");
    write(&root, "/t/a/second", "inside");
    write(dir.path(), "/outside/second", "a much longer file outside the root");
    let outside = dir.path().join("outside");
    let sys = SysRoot::new(&root);
    let t = root.join("t");
    let mut walk = sys.walk(&t.join("a")).sort_by_name(|a, b| a.cmp(b));
    assert_eq!(walk.next().expect("start").expect("a").depth(), 0);
    let first = walk.next().expect("first").expect("first");
    assert_eq!(first.file_name(), "first");
    // the folder is moved away and a link out of the root is put in its place
    fs::rename(t.join("a"), t.join("a2")).expect("move");
    symlink(&outside, t.join("a")).expect("link");
    let second = walk.next().expect("second").expect("second");
    assert_eq!(second.file_name(), "second");
    assert_eq!(second.metadata().expect("facts").len(), "inside".len() as u64);
    assert!(!second.path_is_symlink());
}

#[test]
fn a_walk_never_follows_a_link_below_its_start() {
    let (dir, root, _secret) = root_and_secret();
    write(&root, "/t/real/file", "x");
    symlink(dir.path().join("outside"), root.join("t/out")).expect("link");
    symlink("real", root.join("t/same")).expect("link");
    let sys = SysRoot::new(&root);
    let mut seen: Vec<String> =
        sys.walk(&root.join("t")).filter_map(|e| e.ok()).map(|e| sys.display(e.path())).collect();
    seen.sort();
    assert_eq!(seen, ["/t", "/t/out", "/t/real", "/t/real/file", "/t/same"]);
}

// ---------------------------------------------------------------- what a walk found, opened

/// The walk's entry for `name` below `t`, found by a walk of `t`.
fn entry_of(sys: &SysRoot, t: &Path, name: &str) -> scanner::walk::Entry {
    sys.walk(t).filter_map(|e| e.ok()).find(|e| e.file_name() == name).expect("found")
}

fn read_all(file: fs::File) -> String {
    use std::io::Read;
    let mut text = String::new();
    file.take(1 << 20).read_to_string(&mut text).expect("read");
    text
}

#[test]
fn the_file_a_walk_found_is_the_one_opened() {
    let (dir, root, secret) = root_and_secret();
    write(&root, "/t/notes", "found");
    let sys = SysRoot::new(&root);
    let t = root.join("t");
    let entry = entry_of(&sys, &t, "notes");
    // another file put in its place, and then a link out of the root
    fs::rename(t.join("notes"), t.join("old")).expect("move");
    write(&root, "/t/notes", "put there later");
    assert_eq!(read_all(sys.open_entry(&entry).expect("open")), "found");
    fs::remove_file(t.join("notes")).expect("remove");
    symlink(&secret, t.join("notes")).expect("link");
    assert_eq!(read_all(sys.open_entry(&entry).expect("open")), "found");
    assert_eq!(entry.metadata().expect("facts").len(), "found".len() as u64);
    // removed after it was found: the handle still reaches it
    fs::remove_file(t.join("old")).expect("remove");
    assert_eq!(read_all(sys.open_entry(&entry).expect("open")), "found");
    drop(dir);
}

#[test]
fn a_walk_opens_nothing_for_a_person_who_may_not_read_it() {
    if scanner::sys::is_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    write(root, "/etc/passwd", "anna:x:1000:1000::/home/anna:/bin/bash\n");
    write(root, "/home/anna/open", "open");
    write(root, "/home/anna/closed", "closed");
    fs::set_permissions(root.join("home/anna/closed"), std::os::unix::fs::PermissionsExt::from_mode(0o000))
        .expect("mode");
    let sys = SysRoot::new(root);
    let home = root.join("home/anna");
    assert_eq!(read_all(sys.open_entry(&entry_of(&sys, &home, "open")).expect("open")), "open");
    assert!(sys.open_entry(&entry_of(&sys, &home, "closed")).is_err());
    assert!(sys.take_read_log().refused.contains_key("/home/anna/closed"));
}

#[test]
fn folders_closed_for_room_are_found_again_only_if_unchanged() {
    const DEPTH: usize = 25;
    let (_dir, root, _secret) = root_and_secret();
    // t/d/d/d/..., each with a file "z" that sorts after the folder "d"
    let mut folder = String::from("/t");
    for _ in 0..DEPTH {
        folder.push_str("/d");
        write(&root, &format!("{folder}/z"), "z");
    }
    let sys = SysRoot::new(&root);
    let t = root.join("t");
    let names = |swap: bool| -> (usize, Vec<String>, usize) {
        let mut swapped = false;
        let walk = sys.walk(&t).sort_by_name(|a, b| a.cmp(b)).filter_entry(|e| {
            // at the bottom, the top folder is moved away and one with the same names put there
            if swap && !swapped && e.depth() == DEPTH + 1 {
                fs::rename(t.join("d"), t.join("moved")).expect("move");
                let mut fake = String::from("/t");
                for _ in 0..DEPTH {
                    fake.push_str("/d");
                    write(&root, &format!("{fake}/evil"), "evil");
                }
                swapped = true;
            }
            true
        });
        let (mut zs, mut errors, mut all) = (0, 0, Vec::new());
        for e in walk {
            match e {
                Ok(e) => {
                    zs += usize::from(e.file_name() == "z");
                    all.push(sys.display(e.path()));
                }
                Err(_) => errors += 1,
            }
        }
        (zs, all, errors)
    };
    // more than OPEN folders deep: everything is found
    let (zs, _, errors) = names(false);
    assert_eq!((zs, errors), (DEPTH, 0));
    // a folder that is not the one listed is not walked further
    let (_, all, errors) = names(true);
    assert!(all.iter().all(|p| !p.ends_with("/evil")), "{all:?}");
    assert!(errors > 0, "{all:?}");
}

#[test]
fn a_folder_swapped_for_a_link_again_and_again_never_leads_out() {
    let (dir, root, _secret) = root_and_secret();
    write(&root, "/t/target/mine", "mine");
    let outside = dir.path().join("outside");
    symlink(&outside, root.join("t/lnk")).expect("link");
    let t = root.join("t");
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let swapper = {
        let (t, stop) = (t.clone(), stop.clone());
        std::thread::spawn(move || {
            while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                // the folder out and the link in, then back
                let _ = fs::rename(t.join("target"), t.join("spare"));
                let _ = fs::rename(t.join("lnk"), t.join("target"));
                let _ = fs::rename(t.join("target"), t.join("lnk"));
                let _ = fs::rename(t.join("spare"), t.join("target"));
            }
        })
    };
    let sys = SysRoot::new(&root);
    let mut leaked = Vec::new();
    for _ in 0..400 {
        for entry in sys.walk(&t).filter_map(|e| e.ok()) {
            let shown = sys.display(entry.path());
            if shown.ends_with("/secret") {
                leaked.push(shown.clone());
            }
            if entry.file_type().is_file() {
                if let Ok(file) = sys.open_entry(&entry) {
                    if read_all(file).contains("SECRET") {
                        leaked.push(shown);
                    }
                }
            }
        }
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    swapper.join().expect("swapper");
    assert!(leaked.is_empty(), "{leaked:?}");
}
