//! The walk for SUID files goes by the file system a directory is on, not by its device number
//! alone: a btrfs subvolume has a device number of its own and is not a mount of its own.
//! Made-up mount tables; nothing on the real system is read.

use scanner::modules::fs_perms::LocalDevices;
use scanner::mounttable::{covering, parse};

const TABLE: &str = "\
/dev/nvme0n1p2 / btrfs rw,subvolid=256,subvol=/@ 0 0
/dev/nvme0n1p2 /home btrfs rw,subvolid=257,subvol=/@home 0 0
/dev/loop3 /mnt/img btrfs rw 0 0
server:/export /mnt/net nfs4 rw 0 0
appimage /tmp/.mount_x fuse.fuse-appimage ro 0 0
tmpfs /run tmpfs rw 0 0
";

fn devices() -> LocalDevices {
    // the device numbers of the mount points: / and /home are subvolumes, /mnt/img is a loop device
    LocalDevices::new(parse(TABLE), |point| match point {
        "/" => Some(1),
        "/home" => Some(2),
        "/mnt/img" => Some(3),
        "/mnt/net" => Some(4),
        _ => None,
    })
}

#[test]
fn the_mount_that_covers_a_path_is_the_longest_one_above_it() {
    let mounts = parse(TABLE);
    assert_eq!(covering(&mounts, "/home/anna/.snapshots").map(|m| m.point.as_str()), Some("/home"));
    assert_eq!(
        covering(&mounts, "/homework").map(|m| m.point.as_str()),
        Some("/"),
        "a name that only starts like a mount point"
    );
    assert_eq!(covering(&mounts, "/mnt/net/deep/er").map(|m| m.kind.as_str()), Some("nfs4"));
    assert!(covering(&[], "/x").is_none());
}

#[test]
fn a_subvolume_that_is_not_mounted_is_walked() {
    let d = devices();
    // nested subvolumes: their own device numbers, nothing in the mount table
    assert!(d.admits("/var/lib/machines", 100));
    assert!(d.admits("/home/anna/projects/sub", 101));
    // and what is below them is known from then on
    assert!(d.admits("/var/lib/machines/m1", 100));
    assert!(d.unknown().is_empty());
}

#[test]
fn a_subvolume_in_a_loop_mounted_file_system_is_walked() {
    let d = devices();
    assert!(d.admits("/mnt/img", 3));
    assert!(d.admits("/mnt/img/@snap", 55));
}

#[test]
fn network_and_fuse_file_systems_are_still_not_walked_and_are_said() {
    let d = devices();
    assert!(!d.admits("/mnt/net", 9));
    assert!(!d.admits("/mnt/net/inside", 9), "what is below it is on it");
    assert!(!d.admits("/tmp/.mount_x", 10));
    let said = d.left_out();
    assert!(said.iter().any(|s| s == "/mnt/net (nfs4)"), "{said:?}");
    assert!(said.iter().any(|s| s.contains("fuse.fuse-appimage")), "{said:?}");
    // a memory file system is left out by its path and is not listed as news
    assert!(!d.admits("/run/user", 11));
    assert!(!d.left_out().iter().any(|s| s.contains("tmpfs")));
}

#[test]
fn a_directory_that_no_mount_covers_is_a_gap_with_its_path() {
    let none = LocalDevices::new(parse("/dev/sda1 /data ext4 rw 0 0\n"), |_| Some(1));
    assert!(!none.admits("/elsewhere/odd", 77));
    assert_eq!(none.unknown(), vec!["/elsewhere/odd".to_string()]);
}
