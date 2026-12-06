//! The layers of the source: what the scanner's core reads files and judges modes with must not
//! depend on the detection modules built on it. Keeps the dependencies pointing one way (see
//! docs/module-map.md, "Layers").

use std::fs;

/// The lowest layer: files, paths, modes, text and trust. None of it knows what a module is.
const LOWEST: [&str; 13] = [
    "src/clock.rs",
    "src/display.rs",
    "src/error.rs",
    "src/exceptions.rs",
    "src/mapped.rs",
    "src/perms.rs",
    "src/saving.rs",
    "src/sys.rs",
    "src/trust.rs",
    "src/verify.rs",
    "src/walk.rs",
    "src/config_update.rs",
    "src/rules.rs",
];

/// What the lowest layer may not name: the modules, the scan that runs them, the report built from
/// them and the window.
const ABOVE: [&str; 5] = ["crate::modules", "super::modules", "crate::scan::", "crate::report::", "crate::gui"];

fn code_lines(path: &str) -> Vec<String> {
    fs::read_to_string(path)
        .expect("source")
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .map(str::to_string)
        .collect()
}

#[test]
fn the_lowest_layer_names_nothing_above_it() {
    let mut wrong = Vec::new();
    for path in LOWEST {
        for line in code_lines(path) {
            if let Some(name) = ABOVE.iter().find(|above| line.contains(*above)) {
                wrong.push(format!("{path} uses {name}: {}", line.trim()));
            }
        }
    }
    assert!(wrong.is_empty(), "the lowest layer depends on what is built on it:\n{}", wrong.join("\n"));
}

#[test]
fn modes_are_judged_in_one_place() {
    // a permission mask written out in a check says one thing and may mean another (`0o022` for
    // `0o002`); the questions are asked of src/perms.rs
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
    files(std::path::Path::new("src/modules"), &mut all);
    let asked = ["& 0o111", "& 0o002", "& 0o022", "& 0o020", "& 0o7777", "& 0o1000", "& 0o4000", "& 0o2000"];
    let mut wrong = Vec::new();
    for path in all {
        for line in fs::read_to_string(&path).expect("read").lines() {
            if let Some(mask) = asked.iter().find(|mask| line.contains(*mask)) {
                wrong.push(format!("{}: {}", path.display(), line.trim()));
                let _ = mask;
            }
        }
    }
    assert!(wrong.is_empty(), "ask src/perms.rs instead of writing the mask out:\n{}", wrong.join("\n"));
}
