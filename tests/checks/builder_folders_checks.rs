//! The check that stops the package build when the program holds a folder of the computer that
//! built it (scripts/builder-folders.sh), tried on made-up programs without a build. In CI the
//! sources are in /src and the sysroot is /usr/local: both are also part of ordinary text.

use std::fs;
use std::path::Path;

/// Run the check on a file holding `text`, with the folders of CI (or `home` as the home folder).
#[allow(clippy::disallowed_methods)]
fn passes(text: &str, home: &str, cargo: &str) -> bool {
    let dir = tempfile::tempdir().expect("tempdir");
    let program = dir.path().join("scanner");
    fs::write(&program, text).expect("write");
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/builder-folders.sh");
    let done = std::process::Command::new("sh")
        .arg(&script)
        .arg(&program)
        .env("ROOT", "/src")
        .env("TARGET", "/src/target/deb")
        .env("CARGO_DIR", cargo)
        .env("REAL_CARGO_DIR", cargo)
        .env("SYSROOT", "/usr/local")
        .env("REAL_SYSROOT", "/usr/local")
        .env("HOME", home)
        .output()
        .expect("sh runs");
    done.status.success()
}

#[test]
fn the_remapped_paths_and_the_programs_own_text_pass() {
    let text = "\0/rustc/x/library/core/src/a.rs\0/cargo/registry/src/x/src/lib.rs\0/usr/local/bin/\0/usr/src/\0/root/.bashrc\0";
    for home in ["/root", "/", "/github/home"] {
        assert!(passes(text, home, "/root/.cargo"), "{home}");
    }
}

#[test]
fn a_folder_that_only_the_build_has_stops_it() {
    for (text, home, cargo) in [
        ("/src/src/main.rs\0", "/root", "/root/.cargo"),
        ("/src/target/deb/release/build/x\0", "/root", "/root/.cargo"),
        ("/usr/local/lib/rustlib/src/rust/library/std/src/io.rs\0", "/root", "/root/.cargo"),
        ("/home/x/.cargo/registry/src/index/serde-1/src/lib.rs\0", "/home/x", "/home/x/.cargo"),
        ("/root/.cargo/registry/src/index/serde-1/src/lib.rs\0", "/root", "/root/.cargo"),
        ("/root/.cargo/git/checkouts/x/src/lib.rs\0", "/root", "/root/.cargo"),
        ("/home/x/notes\0", "/home/x", "/opt/cargo"),
    ] {
        assert!(!passes(text, home, cargo), "{text}");
    }
}
