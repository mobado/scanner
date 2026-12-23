//! `package_times`: which package lists a file, and when that package's file list was written.
//! Made-up dpkg records in a temporary folder; the timing test reads the real system and is run by hand.

use scanner::config::Config;
use scanner::modules::filemarks::package_times;
use scanner::modules::ScanCtx;
use scanner::sys::SysRoot;
use std::collections::HashSet;
use std::fs;

fn ctx_for<'a>(sys: &'a SysRoot, cfg: &'a Config) -> ScanCtx<'a> {
    ScanCtx {
        sys,
        cfg,
        deep_pid_scan: false,
        wallet_watch_secs: 0,
        privileged: true,
        processes: &[],
        accounts: Vec::new(),
    }
}

#[test]
fn a_file_gets_the_time_of_the_newest_list_that_holds_it_and_merged_usr_names_count() {
    let dir = tempfile::tempdir().expect("tempdir");
    let info = dir.path().join("var/lib/dpkg/info");
    fs::create_dir_all(&info).expect("mkdir");
    fs::write(info.join("coreutils.list"), "/usr/bin/ls\n/bin/cat\n").expect("write");
    fs::write(info.join("other:amd64.list"), "/usr/bin/ls\n/etc/x\n").expect("write");
    fs::write(info.join("coreutils.md5sums"), "").expect("write");
    let sys = SysRoot::new(dir.path());
    let cfg = Config::default();
    let ctx = ctx_for(&sys, &cfg);
    let wanted: HashSet<String> = ["/usr/bin/ls", "/usr/bin/cat", "/etc/x", "/usr/bin/none"].map(String::from).into();
    let times = package_times(&ctx, &wanted);
    assert!(times.contains_key("/usr/bin/ls") && times.contains_key("/etc/x"));
    assert!(times.contains_key("/usr/bin/cat"), "listed as /bin/cat before the merged /usr");
    assert!(!times.contains_key("/usr/bin/none"));
    let ctime = |name: &str| {
        use std::os::unix::fs::MetadataExt;
        fs::metadata(info.join(name)).expect("meta").ctime()
    };
    assert_eq!(times["/usr/bin/ls"], ctime("coreutils.list").max(ctime("other:amd64.list")));
}

/// By hand: `cargo test --release --test checks -- --ignored --nocapture package_times_checks::`
#[test]
#[ignore]
fn how_long_it_takes_on_this_computer() {
    let sys = SysRoot::live();
    let cfg = Config::default();
    let ctx = ctx_for(&sys, &cfg);
    let wanted: HashSet<String> = fs::read_dir("/usr/bin")
        .expect("dir")
        .flatten()
        .map(|e| format!("/usr/bin/{}", e.file_name().to_string_lossy()))
        .collect();
    let started = std::time::Instant::now();
    let times = package_times(&ctx, &wanted);
    println!("{} of {} files, {:?}", times.len(), wanted.len(), started.elapsed());
    let started = std::time::Instant::now();
    let again = package_times(&ctx, &wanted);
    println!("second time: {} files, {:?}", again.len(), started.elapsed());
}
