//! Commands that tools run from their settings each time they start: tmux's `run-shell`,
//! `if-shell` and `default-command`, gdb's `shell`, `!`, `pipe` and `python`, and cargo's `runner`
//! and `rustc-wrapper`. Ordinary ones (a plugin manager, `sccache`, `qemu-…`) are common, so only
//! commands that look like a backdoor are told.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, analyze_user_command, clip, max_severity, reasons, shq, CmdIssue};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{verify_paths, Verdict};
use crate::verify::Verify;
use std::time::SystemTime;

/// The most that is read of one settings file.
const FILE_BYTES: u64 = 1024 * 1024;

/// A command found in a file: the line number, the line shown and the command alone.
type Found = (usize, String, String);

/// Logical lines: a line that ends in `\` goes on in the next, as tmux reads it. With the number
/// of the line each began on.
fn joined_lines(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut line) = pending.take().unwrap_or((i + 1, String::new()));
        match raw.strip_suffix('\\').filter(|r| !r.ends_with('\\')) {
            Some(before) => {
                line.push_str(before);
                pending = Some((start, line));
            }
            None => {
                line.push_str(raw);
                out.push((start, line));
            }
        }
    }
    out.extend(pending);
    out
}

/// The commands of a tmux line, each as its words: `'…'` as it stands, `"…"` with `\` escapes, a
/// `;` at the end of a word (or `\;`) between commands, and `#` at the start of a word a comment.
fn tmux_commands_of(line: &str) -> Vec<Vec<String>> {
    let mut commands = vec![Vec::new()];
    let mut word = String::new();
    let mut started = false;
    let mut chars = line.chars().peekable();
    let end_word = |word: &mut String, started: &mut bool, commands: &mut Vec<Vec<String>>| {
        if *started {
            let w = std::mem::take(word);
            *started = false;
            if let Some(stripped) = w.strip_suffix(';').filter(|_| !w.ends_with("\\;")) {
                if !stripped.is_empty() {
                    if let Some(c) = commands.last_mut() {
                        c.push(stripped.to_string());
                    }
                }
                commands.push(Vec::new());
            } else if w == "\\;" {
                commands.push(Vec::new());
            } else {
                if let Some(c) = commands.last_mut() {
                    c.push(w);
                }
            }
        }
    };
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' => end_word(&mut word, &mut started, &mut commands),
            '#' if !started => break,
            '\'' => {
                started = true;
                for q in chars.by_ref() {
                    if q == '\'' {
                        break;
                    }
                    word.push(q);
                }
            }
            '"' => {
                started = true;
                while let Some(q) = chars.next() {
                    match q {
                        '"' => break,
                        '\\' => word.extend(chars.next()),
                        q => word.push(q),
                    }
                }
            }
            c => {
                word.push(c);
                started = true;
            }
        }
    }
    end_word(&mut word, &mut started, &mut commands);
    commands.retain(|c| !c.is_empty());
    commands
}

/// The shell commands of a tmux file: `run-shell` (`run`) without `-C`, the condition of
/// `if-shell` (`if`) without `-F`, and the option `default-command`.
fn tmux_commands(text: &str) -> Vec<Found> {
    let mut out = Vec::new();
    for (line, logical) in joined_lines(text) {
        let shown = logical.trim().to_string();
        for words in tmux_commands_of(&logical) {
            let (name, rest) = (words[0].as_str(), &words[1..]);
            let command = match name {
                "run-shell" | "run" | "if-shell" | "if" => {
                    // the flags, some with a value of their own; -C and -F are no shell command
                    let with_value: &[&str] = if name.starts_with("run") { &["-d", "-t", "-c"] } else { &["-t"] };
                    let mut i = 0;
                    let mut shell = true;
                    while let Some(flag) = rest.get(i).filter(|w| w.starts_with('-') && w.len() > 1) {
                        if flag.contains('C') && name.starts_with("run") || flag.contains('F') && name.starts_with("if")
                        {
                            shell = false;
                        }
                        i += if with_value.contains(&flag.as_str()) { 2 } else { 1 };
                    }
                    rest.get(i).filter(|_| shell).cloned()
                }
                "set" | "set-option" | "setw" | "set-window-option" => {
                    rest.iter().position(|w| w == "default-command").and_then(|p| rest.get(p + 1)).cloned()
                }
                _ => None,
            };
            if let Some(command) = command.filter(|c| !c.trim().is_empty()) {
                out.push((line, shown.clone(), command));
            }
        }
    }
    out
}

/// The shell commands and Python code of a gdb file: `shell …`, `!…`, `pipe … | …`, `python …`
/// (`py`) on one line, and the lines between `python` and `end`. Python is judged as
/// `python3 -c '…'`, so that what it does is seen.
fn gdb_commands(text: &str) -> Vec<Found> {
    let mut out = Vec::new();
    let mut block: Option<(usize, Vec<String>)> = None;
    for (i, raw) in text.lines().enumerate() {
        let t = raw.trim();
        if let Some((start, code)) = &mut block {
            if t == "end" {
                let code = code.join("\n");
                out.push((*start, clip(&code, 300), format!("python3 -c {}", shq(&code))));
                block = None;
            } else {
                code.push(raw.to_string());
            }
            continue;
        }
        if t.starts_with('#') || t.is_empty() {
            continue;
        }
        let (word, rest) = t.split_once(char::is_whitespace).map_or((t, ""), |(w, r)| (w, r.trim()));
        let command = match word {
            "python" | "py" | "python-interactive" | "pi" if rest.is_empty() => {
                block = Some((i + 1, Vec::new()));
                None
            }
            "python" | "py" | "python-interactive" | "pi" => Some(format!("python3 -c {}", shq(rest))),
            "shell" => Some(rest.to_string()),
            "pipe" | "|" => rest.split_once('|').map(|(_, shell)| shell.trim().to_string()),
            w if w.starts_with('!') => Some(t[1..].trim().to_string()),
            w if w.starts_with('|') => t[1..].split_once('|').map(|(_, shell)| shell.trim().to_string()),
            _ => None,
        };
        if let Some(command) = command.filter(|c| !c.is_empty()) {
            out.push((i + 1, t.to_string(), command));
        }
    }
    out
}

/// The programs of a cargo file: `build.rustc-wrapper`, `rustc-workspace-wrapper` and `rustc`, and
/// each `target.<…>.runner` (a string, or a list of words). A file cargo cannot read runs nothing.
fn cargo_commands(text: &str) -> Vec<Found> {
    let Ok(table) = text.parse::<toml::Table>() else { return Vec::new() };
    let command = |value: &toml::Value| match value {
        toml::Value::String(s) => Some(s.clone()),
        toml::Value::Array(words) => {
            let words: Vec<String> = words.iter().filter_map(|w| w.as_str().map(shq)).collect();
            (!words.is_empty()).then(|| words.join(" "))
        }
        _ => None,
    };
    let line_of = |key: &str| text.lines().position(|l| l.trim_start().starts_with(key)).map_or(1, |i| i + 1);
    let mut out = Vec::new();
    if let Some(build) = table.get("build").and_then(|b| b.as_table()) {
        for key in ["rustc-wrapper", "rustc-workspace-wrapper", "rustc"] {
            if let Some(c) = build.get(key).and_then(command) {
                out.push((line_of(key), format!("build.{key} = {c}"), c));
            }
        }
    }
    if let Some(targets) = table.get("target").and_then(|t| t.as_table()) {
        for (name, target) in targets {
            if let Some(c) = target.get("runner").and_then(command) {
                out.push((line_of("runner"), format!("target.{name}.runner = {c}"), c));
            }
        }
    }
    out
}

/// One settings file, how its commands are read, and whose it is.
struct Settings {
    path: String,
    tool: &'static str,
    own: bool,
    found: Vec<Found>,
}

pub(crate) fn check_tool_settings(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    type Reader = fn(&str) -> Vec<Found>;
    let mut places: Vec<(String, &'static str, bool, Reader)> = vec![
        ("/etc/tmux.conf".into(), "tmux", false, tmux_commands),
        ("/etc/gdb/gdbinit".into(), "gdb", false, gdb_commands),
    ];
    let mut more: Vec<String> = ctx.sys.dir_names("/etc/gdb/gdbinit.d");
    more.sort();
    places.extend(more.into_iter().map(|n| (format!("/etc/gdb/gdbinit.d/{n}"), "gdb", false, gdb_commands as Reader)));
    for (_, _, home) in homes {
        for (file, tool, reader) in [
            (".tmux.conf", "tmux", tmux_commands as Reader),
            (".config/tmux/tmux.conf", "tmux", tmux_commands),
            (".gdbinit", "gdb", gdb_commands),
            (".config/gdb/gdbinit", "gdb", gdb_commands),
            (".cargo/config.toml", "cargo", cargo_commands),
            (".cargo/config", "cargo", cargo_commands),
        ] {
            places.push((format!("{home}/{file}"), tool, true, reader));
        }
    }
    let mut all: Vec<Settings> = Vec::new();
    for (path, tool, own, reader) in places {
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        record(ctx, col, &path);
        all.push(Settings { found: reader(&text), path, tool, own });
    }
    all.retain(|s| !s.found.is_empty());
    let paths: Vec<String> = all.iter().filter(|s| !s.own).map(|s| s.path.clone()).collect();
    let verdicts = verify_paths(ctx.sys, &paths, SystemTime::UNIX_EPOCH);
    for s in all {
        // a file that a package ships unchanged is the package's own (gdb's /etc/gdb/gdbinit)
        if matches!(verdicts.get(&s.path), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })) {
            continue;
        }
        report(ctx, col, s);
    }
}

/// The finding for one file's suspicious commands: High or more for the system's files, Medium or
/// more for a person's own (where a program from a hidden file or the download folder counts too).
fn report(ctx: &ScanCtx, col: &mut Collector, s: Settings) {
    let least = if s.own { Severity::Medium } else { Severity::High };
    let mut issues: Vec<CmdIssue> = Vec::new();
    let mut lines = Vec::new();
    for (line, shown, command) in &s.found {
        let found = if s.own { analyze_user_command(command, ctx.cfg) } else { analyze_command(command, ctx.cfg) };
        // gdb's Python is code by its nature: only what the code does counts, not that it is code
        let least = if command.starts_with("python3 -c ") { least.max(Severity::High) } else { least };
        let found: Vec<CmdIssue> = found.into_iter().filter(|i| i.severity >= least).collect();
        if found.is_empty() {
            continue;
        }
        lines.push(format!("{line}: {}", clip(shown, 300)));
        for i in found {
            if !issues.contains(&i) {
                issues.push(i);
            }
        }
    }
    let Some(severity) = max_severity(&issues) else { return };
    let path = &s.path;
    let when = match s.tool {
        "tmux" => "tmux runs it each time it starts (or opens a window)",
        "gdb" => "gdb runs it each time it starts",
        _ => "cargo runs it for every build, test or run",
    };
    col.push(
        Finding::new(severity, MODULE, "PERS-TOOL-COMMAND", format!("Suspicious command in the {} settings: {path}", s.tool))
            .path(path)
            .evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
            .about(lines.iter().map(|l| format!("{path}:{l}")))
            .description(format!("{when}, as the person who uses it. A backdoor placed here runs again whenever the tool is used. Suspicious: {}.", reasons(&issues)))
            .verify(Verify::cmd("cat").arg(path)),
    );
}
