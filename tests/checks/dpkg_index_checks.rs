//! dpkg's records are read once for a scan: two parts of one report must not judge a file by two
//! versions of them. The next scan reads them again.

use scanner::SysRoot;
use std::sync::Arc;

#[test]
fn the_records_are_kept_until_the_next_scan_starts() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let first = sys.dpkg_index();
    assert!(Arc::ptr_eq(&first, &sys.dpkg_index()));
    sys.reset_dpkg_index(); // what a scan does when it starts
    assert!(!Arc::ptr_eq(&first, &sys.dpkg_index()), "the next scan reads them again");
    assert_eq!(sys.dpkg_index_builds(), 2);
}

#[test]
#[ignore = "takes over two minutes: cargo test --test checks -- --ignored dpkg_index_checks::"]
fn a_scan_that_runs_for_a_long_time_still_has_one_index() {
    let dir = tempfile::tempdir().expect("tempdir");
    let sys = SysRoot::new(dir.path());
    let first = sys.dpkg_index();
    std::thread::sleep(std::time::Duration::from_secs(121));
    assert!(Arc::ptr_eq(&first, &sys.dpkg_index()), "the records were read again in the middle of a scan");
}

#[test]
fn a_package_name_and_a_path_are_kept_once_however_many_files_name_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let info = dir.path().join("var/lib/dpkg/info");
    std::fs::create_dir_all(&info).expect("mkdir");
    std::fs::write(info.join("tool.list"), "/usr\n/usr/bin\n/usr/bin/tool\n/usr/bin/tool2\n").expect("list");
    std::fs::write(
        info.join("tool.md5sums"),
        "0123456789abcdef0123456789abcdef  usr/bin/tool\nfedcba9876543210fedcba9876543210  usr/bin/tool2\n",
    )
    .expect("sums");
    let index = scanner::dpkg_index::DpkgIndex::build(&scanner::SysRoot::new(dir.path()));
    let by = |path: &str| index.listed.get(path).expect("listed")[0].clone();
    assert_eq!(&*by("usr/bin/tool"), "tool");
    // one name for every file of the package
    assert!(std::sync::Arc::ptr_eq(&by("usr/bin/tool"), &by("usr/bin/tool2")));
    assert!(std::sync::Arc::ptr_eq(&by("usr/bin/tool"), &index.sums["usr/bin/tool"][0].0));
    // the checksums share the path of the file list
    let (listed_key, _) = index.listed.get_key_value("usr/bin/tool").expect("listed");
    let (sums_key, records) = index.sums.get_key_value("usr/bin/tool").expect("sums");
    assert!(std::sync::Arc::ptr_eq(listed_key, sums_key));
    assert_eq!(records[0].1, "0123456789abcdef0123456789abcdef");
}
