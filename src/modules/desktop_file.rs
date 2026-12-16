//! Desktop entry files (`*.desktop`) read as the specification and GLib's key file parser read
//! them, so that no spelling the desktop accepts hides a command from the checks:
//!
//! * white space around the `=` and at the ends of a line is allowed (`Exec = /bin/x`);
//! * keys are compared exactly (`Exec` is not `exec`, and not `Exec[de]`);
//! * a key given twice in one group has its last line count (that is the one that runs), but every
//!   `Exec` of the file is returned, and every one of them is judged: a harmless line first and a
//!   harmful one last is a harmful file, and so is the reverse, since another reader may take
//!   the first.

/// One `key=value` line of a desktop file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pair {
    /// The group it is in (`Desktop Entry`, `Desktop Action new-window` ...).
    pub group: String,
    pub key: String,
    pub value: String,
    /// The line as it stands in the file, without the white space at its ends.
    pub line: String,
}

/// Every `key=value` line of the file, in order.
pub fn parse(text: &str) -> Vec<Pair> {
    let mut group = String::new();
    let mut out = Vec::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            group = name.to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        out.push(Pair {
            group: group.clone(),
            key: key.trim().to_string(),
            value: value.trim().to_string(),
            line: line.to_string(),
        });
    }
    out
}

/// Every `Exec` value of the file (all groups, all lines), in order.
pub fn exec_values(text: &str) -> Vec<String> {
    parse(text).into_iter().filter(|p| p.key == "Exec").map(|p| p.value).collect()
}

/// Every `Exec` line of the file with its value, in order.
pub fn exec_lines(text: &str) -> Vec<(String, String)> {
    parse(text).into_iter().filter(|p| p.key == "Exec").map(|p| (p.line, p.value)).collect()
}

/// The `Exec` that runs when the entry is started: the last in `[Desktop Entry]`.
pub fn effective_exec(text: &str) -> Option<String> {
    parse(text).into_iter().rev().find(|p| p.key == "Exec" && p.group == "Desktop Entry").map(|p| p.value)
}

/// Is the entry switched off with `Hidden=true` (the last such line counts)?
pub fn is_hidden(text: &str) -> bool {
    parse(text)
        .into_iter()
        .rev()
        .find(|p| p.key == "Hidden" && p.group == "Desktop Entry")
        .is_some_and(|p| p.value.eq_ignore_ascii_case("true"))
}
