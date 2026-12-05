//! The window waits for nothing slow in its own thread: the administrator helper is asked from a
//! thread of its own. Asking it from the window's thread froze the window while the desktop's
//! password dialog waited and the helper scanned (a saved baseline takes a scan of its own): a
//! person who chose "Replace it" saw the window hang, and the baseline was never saved.

use std::fs;

/// The function each `helper::call(` of src/gui.rs stands in.
fn callers() -> Vec<String> {
    let source = fs::read_to_string("src/gui.rs").expect("gui.rs");
    let mut out = Vec::new();
    let mut current = String::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        if let Some(rest) = trimmed.strip_prefix("fn ").or_else(|| trimmed.strip_prefix("pub fn ")) {
            current = rest.split(['(', '<']).next().unwrap_or("").to_string();
        }
        if line.contains("helper::call(") {
            out.push(current.clone());
        }
    }
    out
}

#[test]
fn the_helper_is_only_asked_from_a_thread_of_its_own() {
    let found = callers();
    assert!(!found.is_empty());
    for function in &found {
        // start_helper and start_scan hand the call to std::thread::spawn
        assert!(
            ["start_helper", "start_scan"].contains(&function.as_str()),
            "helper::call in {function}: ask it through start_helper, not in the window's thread"
        );
    }
    let source = fs::read_to_string("src/gui.rs").expect("gui.rs");
    let start = source.find("fn start_helper(").expect("start_helper");
    let body = &source[start..start + source[start..].find("\n    }\n").expect("end")];
    assert!(
        body.contains("std::thread::spawn(move || {\n            let _ = tx.send(scanner::helper::call(&request));"),
        "{body}"
    );
}
