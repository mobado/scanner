//! Where a program comes from is decided in one place (`exceptions::program_origin`), and no other
//! file writes its own test of it.

use scanner::exceptions::{is_package_program, is_under_usr, program_origin, Origin};
use std::fs;

#[test]
fn the_origin_comes_from_the_path() {
    let origin = |p: &str| program_origin(p).origin;
    assert_eq!(origin("/usr/bin/ssh"), Origin::Package);
    assert_eq!(origin("/usr/lib/systemd/systemd"), Origin::Package);
    assert_eq!(origin("/bin/sh"), Origin::Package);
    assert_eq!(origin("/lib/systemd/systemd"), Origin::Package);
    assert_eq!(origin("/usr/local/bin/mine"), Origin::UsrLocal);
    assert_eq!(origin("/opt/google/chrome/chrome"), Origin::Opt);
    assert_eq!(origin("/app/bin/firefox"), Origin::Flatpak);
    assert_eq!(origin("/snap/firefox/current/firefox"), Origin::Snap);
    assert_eq!(origin("/home/anna/bin/tool"), Origin::Other);
    assert_eq!(origin("/tmp/x"), Origin::Other);
    // a name that only starts like a folder
    assert_eq!(origin("/usrx/bin/a"), Origin::Other);
    assert_eq!(origin("/optical/a"), Origin::Other);
    assert_eq!(origin("/usr"), Origin::Other);
    assert_eq!(origin("/usr/"), Origin::Other);
}

#[test]
fn a_deleted_file_keeps_its_origin_and_says_that_it_is_deleted() {
    let gone = program_origin("/usr/bin/ssh (deleted)");
    assert_eq!((gone.origin, gone.deleted), (Origin::Package, true));
    assert!(is_package_program("/usr/bin/ssh (deleted)"), "an upgrade replaced it: still a package's program");
    let here = program_origin("/usr/bin/ssh");
    assert!(!here.deleted);
    // a program of the user's, deleted, is not made a package's by the suffix
    assert_eq!(program_origin("/home/a/x (deleted)").origin, Origin::Other);
    assert!(!is_package_program("/usr/local/bin/x") && is_under_usr("/usr/local/bin/x"));
    assert!(!is_under_usr("/opt/x") && !is_under_usr("/bin/sh"));
}

/// The test of "installed" is written here and nowhere else: files differed (`/opt` and `/snap`
/// counted by some, not by others), and none of them said what a deleted file is.
#[test]
fn no_other_file_tests_for_a_folder_of_installed_programs_itself() {
    fn files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for entry in fs::read_dir(dir).expect("read").flatten() {
            let path = entry.path();
            if path.is_dir() {
                files(&path, out);
            } else if path.extension().is_some_and(|e| e == "rs") {
                out.push(path);
            }
        }
    }
    let mut all = Vec::new();
    files(std::path::Path::new("src"), &mut all);
    let mut wrong = Vec::new();
    for path in all {
        if path.ends_with("exceptions.rs") {
            continue;
        }
        for (n, line) in fs::read_to_string(&path).expect("read").lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if [
                "starts_with(\"/usr/\")",
                "starts_with(\"/usr/local/\")",
                "starts_with(\"/opt/\")",
                "starts_with(\"/snap/\")",
            ]
            .iter()
            .any(|p| code.contains(p))
            {
                wrong.push(format!("{}:{}: {}", path.display(), n + 1, line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "ask exceptions::program_origin instead:\n{}", wrong.join("\n"));
}
