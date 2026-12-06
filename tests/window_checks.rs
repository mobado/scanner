//! The window never waits for anything slow in its own thread: the administrator helper is called
//! from a separate thread. Calling it from the window's thread froze the window while the desktop's
//! password dialog waited and the helper scanned: a user who chose "Replace it" saw the window
//! hang, and the baseline was never saved.

use std::fs;

/// The source of the window: every file of src/gui/, in name order.
fn window_source() -> String {
    let mut files: Vec<_> = fs::read_dir("src/gui").expect("src/gui").map(|e| e.expect("entry").path()).collect();
    files.sort();
    files.iter().map(|f| fs::read_to_string(f).expect("source")).collect::<Vec<_>>().join("\n")
}

/// The function each `helper::call(` in the window's source is in.
fn callers() -> Vec<String> {
    let source = window_source();
    let mut out = Vec::new();
    let mut current = String::new();
    for line in source.lines() {
        let trimmed = line.trim_start();
        // `fn`, `pub fn`, `pub(super) fn`, `pub(crate) fn`
        let named =
            trimmed.strip_prefix("pub").map(|r| r.trim_start_matches(|c| c != ' ').trim_start()).unwrap_or(trimmed);
        if let Some(rest) = named.strip_prefix("fn ") {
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
        // start_helper and start_scan pass the call to std::thread::spawn
        assert!(
            ["start_helper", "start_scan"].contains(&function.as_str()),
            "helper::call in {function}: ask it through start_helper, not in the window's thread"
        );
    }
    let source = window_source();
    let start = source.find("fn start_helper(").expect("start_helper");
    let body = &source[start..start + source[start..].find("\n    }\n").expect("end")];
    assert!(
        body.contains("std::thread::spawn(move || {\n            let _ = tx.send(scanner::helper::call(&request));"),
        "{body}"
    );
}

#[test]
fn the_first_scan_waits_for_the_window_so_the_password_dialog_is_not_behind_it() {
    // a scan as administrator opens the desktop's password dialog at once. Started while the window
    // is still being made (in `ScannerApp::new`), the dialog comes up first and the window opens on
    // top of it.
    let source = window_source();
    let new_start = source.find("fn new(").expect("ScannerApp::new");
    let new_end = new_start + source[new_start..].find("\n    fn busy(").expect("end of new");
    let new = &source[new_start..new_end];
    // the only start in it is the one for a picture of the window, which opens no dialog
    let starts: Vec<&str> = new.lines().filter(|l| l.contains("start_scan(")).collect();
    assert_eq!(starts.len(), 1, "{starts:?}");
    let before = &new[..new.find("start_scan(").expect("start")];
    let near = &before[before.len().saturating_sub(200)..];
    assert!(near.contains("if app.shot.is_some()"), "{near}");
    assert!(new.contains("first_scan_pending = true"), "the first scan waits");
    // and it starts from the drawing loop, after a delay
    assert!(source.contains("fn start_first_scan(") && source.contains("FIRST_SCAN_DELAY"));
    assert!(source.contains("self.start_first_scan(&ctx);"));
}
