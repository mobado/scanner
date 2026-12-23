//! No function in `src` is longer than the limit. A function that does several things one after the
//! other is a function for each, with its inputs and outputs named, so that a change to one rule is a
//! change to one place. The functions that were longer when the limit came are named below with the
//! length they had: they may get shorter, never longer, and a new function is held to the limit.

use std::fs;
use std::path::{Path, PathBuf};

/// The longest a function may be, in lines, from its `fn` line to its closing brace.
const LIMIT: usize = 130;

/// The functions that were longer than the limit when it came to all of `src`: file, name, and the
/// most lines they may have. Lower a number when a function is made shorter; remove the line when
/// it is within the limit. (`default` is the table of the default whitelist: data, one entry a line.)
const LONGER: &[(&str, &str, usize)] = &[
    ("src/autobaseline.rs", "complete_existing", 236),
    ("src/baseline/compare.rs", "compare_access", 184),
    ("src/config/defaults.rs", "default", 904),
    ("src/gui/findings.rs", "finding_detail", 138),
    ("src/gui/findings.rs", "findings_view", 165),
    ("src/helper/mod.rs", "perform", 149),
    ("src/main.rs", "real_main", 166),
    ("src/main.rs", "cli_scan", 165),
    ("src/modules/auth_logs.rs", "evaluate", 227),
    ("src/modules/common.rs", "analyze_command", 196),
    ("src/modules/fs_perms.rs", "run", 145),
    ("src/modules/net_proc/hidden.rs", "check_hidden_processes", 137),
    ("src/modules/net_proc/masquerade.rs", "check_masquerade", 131),
    ("src/modules/persistence/apt.rs", "check_hooks", 133),
    ("src/modules/persistence/cron.rs", "check_cron", 230),
    ("src/modules/persistence/ssh.rs", "check_sshd_config", 242),
    ("src/modules/persistence/ssh.rs", "check_authorized_keys", 228),
    ("src/modules/persistence/system.rs", "check_pam", 224),
    ("src/modules/proc_audit.rs", "audit_process", 145),
    ("src/pkgverify.rs", "owners", 131),
    ("src/pkgverify.rs", "apply", 143),
    ("src/reading.rs", "report", 215),
    ("src/report.rs", "write_text", 184),
    ("src/sandbox.rs", "build_fixture", 216),
];

/// Every function of a source file: its name, the line it starts on and its length in lines.
fn functions(text: &str) -> Vec<(String, usize, usize)> {
    let lines: Vec<&str> = text.lines().collect();
    let mut found = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let trimmed = line.trim_start();
        let Some(at) = fn_keyword(trimmed) else { continue };
        let name: String = trimmed[at + 3..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
        // a declaration without a body (in a trait or an extern block)
        if name.is_empty() || trimmed.ends_with(';') {
            continue;
        }
        // a function on one line
        if trimmed.ends_with('}') && trimmed.contains('{') {
            found.push((name, i + 1, 1));
            continue;
        }
        let indent = &line[..line.len() - trimmed.len()];
        let end = format!("{indent}}}");
        let mut j = i;
        while j < lines.len() && lines[j] != end {
            // a declaration whose signature takes several lines
            if j > i && lines[j].trim_end().ends_with(';') && !lines[i..=j].iter().any(|l| l.contains('{')) {
                break;
            }
            j += 1;
        }
        if j < lines.len() && lines[j] == end {
            found.push((name, i + 1, j - i + 1));
        }
    }
    found
}

/// Where `fn ` starts in a line that begins a function (after `pub`, `pub(crate)`, `const`,
/// `async`, `unsafe`, `extern "C"` and the like), or None.
fn fn_keyword(trimmed: &str) -> Option<usize> {
    let mut rest = trimmed;
    loop {
        if rest.starts_with("fn ") {
            return Some(trimmed.len() - rest.len());
        }
        let word_end = if rest.starts_with("pub(") {
            rest.find(')')? + 1
        } else if let Some(abi) = rest.strip_prefix("extern \"") {
            8 + abi.find('"')? + 1
        } else {
            let word = ["pub", "const", "async", "unsafe", "default", "extern"]
                .into_iter()
                .find(|w| rest.starts_with(w) && rest[w.len()..].starts_with(' '))?;
            word.len()
        };
        rest = rest[word_end..].trim_start();
    }
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("src") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn no_function_in_src_is_longer_than_the_limit() {
    let mut files = Vec::new();
    sources(Path::new("src"), &mut files);
    files.sort();
    let mut too_long = Vec::new();
    let mut seen = Vec::new();
    for file in &files {
        let shown = file.to_string_lossy().replace('\\', "/");
        let text = fs::read_to_string(file).expect("source");
        for (name, line, length) in functions(&text) {
            let named = LONGER.iter().find(|(f, n, _)| *f == shown && *n == name);
            if let Some((f, n, _)) = named {
                seen.push((*f, *n));
            }
            let allowed = named.map_or(LIMIT, |(_, _, most)| *most);
            if length > allowed {
                too_long.push(format!("{shown}:{line} {name}: {length} lines, at most {allowed}"));
            }
        }
    }
    assert!(too_long.is_empty(), "functions over the limit (split them by what they do):\n{}", too_long.join("\n"));
    let stale: Vec<_> = LONGER.iter().filter(|(f, n, _)| !seen.contains(&(*f, *n))).collect();
    assert!(stale.is_empty(), "named in LONGER but not found (remove them): {stale:?}");
}

#[test]
fn the_named_longer_functions_are_still_longer_than_the_limit() {
    for (file, name, most) in LONGER {
        assert!(*most > LIMIT, "{file} {name}: {most} is within the limit; remove the line");
        let text = fs::read_to_string(file).expect("source");
        let lengths: Vec<usize> =
            functions(&text).into_iter().filter(|(n, _, _)| n == name).map(|(_, _, l)| l).collect();
        assert!(
            lengths.iter().any(|l| *l > LIMIT),
            "{file} {name} is within the limit now ({lengths:?}); remove the line"
        );
    }
}

#[test]
fn the_limit_finds_long_functions_of_every_kind() {
    let body = "    let x = 1;\n".repeat(LIMIT);
    for start in [
        "fn a() {",
        "pub fn a() {",
        "pub(crate) fn a() {",
        "pub(super) fn a() {",
        "const fn a() {",
        "pub async fn a() {",
        "unsafe fn a() {",
        "pub(crate) unsafe extern \"C\" fn a() {",
    ] {
        let text = format!("{start}\n{body}}}\n");
        assert_eq!(functions(&text), vec![("a".to_string(), 1, LIMIT + 2)], "{start}");
    }
    // a method, a one-line function, a signature over several lines and a declaration without a body
    let text = format!(
        "impl X {{\n    fn b(&self) -> u8 {{ 1 }}\n    fn c(\n        &self,\n    ) {{\n{body}    }}\n}}\ntrait T {{\n    fn d(&self);\n    fn e(\n        &self,\n    );\n}}\n"
    );
    assert_eq!(functions(&text), vec![("b".to_string(), 2, 1), ("c".to_string(), 3, LIMIT + 4)]);
}
