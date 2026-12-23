//! The folders of the machine's own architecture (Debian's multiarch name, `x86_64-linux-gnu` on
//! amd64) come from one place, made for the architecture the scanner is built for, so that a build
//! for another one looks in its own folders instead of amd64's.

use scanner::sys::MULTIARCH;

#[test]
fn the_multiarch_folder_is_the_one_of_the_architecture_built_for() {
    let expected = match std::env::consts::ARCH {
        "x86_64" => "x86_64-linux-gnu",
        "aarch64" => "aarch64-linux-gnu",
        "x86" => "i386-linux-gnu",
        "arm" => "arm-linux-gnueabihf",
        "riscv64" => "riscv64-linux-gnu",
        "powerpc64" => "powerpc64le-linux-gnu",
        "s390x" => "s390x-linux-gnu",
        other => panic!("no Debian multiarch name known for {other}"),
    };
    assert_eq!(MULTIARCH, expected);
    // the PAM modules are looked for in that folder
    assert!(scanner::modules::persistence::system::PAM_DIRS.contains(&format!("/usr/lib/{expected}/security").as_str()));
}

#[test]
fn no_source_file_names_amd64s_folder_but_the_one_place() {
    let mut named = Vec::new();
    let mut stack = vec![std::path::PathBuf::from(concat!(env!("CARGO_MANIFEST_DIR"), "/src"))];
    while let Some(dir) = stack.pop() {
        for entry in std::fs::read_dir(&dir).expect("src") {
            let path = entry.expect("entry").path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).expect("read");
                for (n, line) in text.lines().enumerate() {
                    if line.contains("x86_64-linux-gnu") && !line.trim_start().starts_with("//") {
                        named.push(format!("{}:{}", path.display(), n + 1));
                    }
                }
            }
        }
    }
    // the macro that makes the name, and the self-test's made-up rootkit file (any path will do)
    named.retain(|place| !place.contains("src/sys/mod.rs") && !place.contains("src/sandbox.rs"));
    assert!(named.is_empty(), "{named:#?}");
}
