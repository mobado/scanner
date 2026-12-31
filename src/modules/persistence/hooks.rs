//! Less obvious ways to run code: systemd generators and drop-ins, extra binary formats
//! (binfmt_misc), git hooks, installer settings (dpkg, pip, npm) and the boot image (initramfs).
//! Files are only read; `lsinitramfs` only lists what is in a boot image.

use super::{parse_systemd_unit, record, EXEC_KEYS, MODULE};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, analyze_user_command, capped, clip, clip_id, max_severity, reasons, CmdIssue,
};
use crate::modules::secrets::{hide_secrets, is_proxy_variable, judge_proxy, judge_variable_on};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use jiff::civil::DateTime;
use jiff::Timestamp;
use std::collections::{BTreeSet, HashSet};
use std::os::unix::fs::MetadataExt;

type Homes = [(String, u32, String)];

fn files_below(ctx: &ScanCtx, dir: &str, depth: usize) -> Vec<String> {
    if !ctx.sys.may_read(dir) {
        return Vec::new();
    }
    let walk =
        ctx.sys.walk(&ctx.sys.path(dir)).max_depth(depth).filter_map(|e| e.ok()).filter(|e| !e.file_type().is_dir());
    let mut out: Vec<String> = capped(ctx.sys, walk, 2000, dir).map(|e| ctx.sys.display(e.path())).collect();
    out.sort();
    out
}

/// Problems of at least High on the non-comment lines of a file: (problems, lines).
pub(super) fn serious_lines(ctx: &ScanCtx, text: &str) -> (Vec<CmdIssue>, Vec<String>) {
    let mut issues: Vec<CmdIssue> = Vec::new();
    let mut lines = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let found: Vec<CmdIssue> =
            analyze_command(line, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
        if !found.is_empty() {
            lines.push(line.to_string());
        }
        for i in found {
            if !issues.contains(&i) {
                issues.push(i);
            }
        }
    }
    (issues, lines)
}

/// The subject that represents a script's whole content.
fn content(text: &str) -> String {
    format!("content {}", crate::finding::fingerprint(text))
}

/// A finding about one file; `about` lists each part of it the finding covers.
fn simple(
    severity: Severity,
    rule: &str,
    title: String,
    path: &str,
    about: &[String],
    evidence: String,
    description: String,
) -> Finding {
    Finding::new(severity, MODULE, rule, title)
        .evidence(evidence)
        .about(std::iter::once(path.to_string()).chain(about.iter().map(|line| format!("{path}: {line}"))))
        .description(description)
        .verify(Verify::cmd("cat").arg(path))
        .verify(Verify::cmd("dpkg -S").arg(path))
}

// ---------------------------------------------------------------- systemd generators and drop-ins

/// The generators' folders, and the environment generators', whose output becomes the environment
/// of every service (system) or of the user's services (user).
const GENERATOR_DIRS: [&str; 16] = [
    "/etc/systemd/system-generators",
    "/etc/systemd/user-generators",
    "/run/systemd/system-generators",
    "/run/systemd/user-generators",
    "/usr/local/lib/systemd/system-generators",
    "/usr/local/lib/systemd/user-generators",
    "/usr/lib/systemd/system-generators",
    "/usr/lib/systemd/user-generators",
    "/etc/systemd/system-environment-generators",
    "/etc/systemd/user-environment-generators",
    "/run/systemd/system-environment-generators",
    "/run/systemd/user-environment-generators",
    "/usr/local/lib/systemd/system-environment-generators",
    "/usr/local/lib/systemd/user-environment-generators",
    "/usr/lib/systemd/system-environment-generators",
    "/usr/lib/systemd/user-environment-generators",
];

/// Settings of a service that change what it runs, or what it is given, without an `Exec` line:
/// another root folder or image, files laid over others, extensions, another search path for its
/// programs, another PAM service, and its input. (`StandardInput` counts only as `file:`.)
pub(super) const REPLACING_KEYS: [&str; 12] = [
    "RootDirectory",
    "RootImage",
    "MountImages",
    "BindPaths",
    "BindReadOnlyPaths",
    "ExtensionImages",
    "ExtensionDirectories",
    "ExecSearchPath",
    "PAMName",
    "StandardInput",
    "StandardInputText",
    "StandardInputData",
];

/// Places whose programs and rules the system's own services use: a file laid over one there
/// takes its place.
pub(super) const SYSTEM_PLACES: [&str; 5] = ["/usr/", "/bin/", "/sbin/", "/lib", "/etc/"];

/// What a replacing setting of a drop-in or a unit file does: High when it lays a file over a system program or
/// rule, or what it points to can be changed by others than root; Medium otherwise.
pub(super) fn replacing(
    ctx: &ScanCtx,
    people: &super::python::Accounts,
    key: &str,
    value: &str,
) -> Option<(Severity, String)> {
    let trusted: BTreeSet<u32> = super::python::copy_owner(ctx).into_iter().collect();
    let changeable =
        |path: &str| path.starts_with('/').then(|| super::python::writable_by(ctx, people, &trusted, path)).flatten();
    let mut worst: Option<(Severity, String)> = None;
    let mut note = |severity: Severity, why: String| {
        if worst.as_ref().is_none_or(|(s, _)| severity > *s) {
            worst = Some((severity, why));
        }
    };
    match key {
        "StandardInput" if !value.starts_with("file:") => return None,
        "BindPaths" | "BindReadOnlyPaths" | "MountImages" => {
            for entry in value.split_whitespace() {
                let mut parts = entry.trim_start_matches(['-', '+']).split(':');
                let source = parts.next().unwrap_or("");
                let target = parts.next().filter(|t| t.starts_with('/')).unwrap_or(source);
                // a system place, or a folder above one (`/etc`, `/usr/`, `/`)
                let folder = format!("{}/", target.trim_end_matches('/'));
                let system = SYSTEM_PLACES.iter().any(|p| folder.starts_with(p) || p.starts_with(&folder));
                if let Some(why) = changeable(source) {
                    note(Severity::High, format!("{key} lays {source} over {target}, and {why}"));
                } else if source != target && system {
                    note(Severity::High, format!("{key} lays {source} over the system's {target}"));
                } else {
                    note(Severity::Medium, format!("{key} lays {source} over {target}"));
                }
            }
        }
        "RootDirectory" | "RootImage" | "ExtensionImages" | "ExtensionDirectories" | "ExecSearchPath" => {
            let separator = if key == "ExecSearchPath" { ':' } else { ' ' };
            for entry in value.split(separator).filter(|e| !e.is_empty()) {
                let path = entry.trim_start_matches(['-', '+']).split(':').next().unwrap_or("");
                match changeable(path) {
                    Some(why) => note(Severity::High, format!("{key}={path}, and {why}")),
                    None => note(Severity::Medium, format!("{key}={path} changes what the service runs")),
                }
            }
        }
        _ => note(Severity::Medium, format!("{key} changes what the service runs or is given")),
    }
    worst
}

/// The text a setting feeds to a service's input, line by line, which a shell reads as commands
/// (`StandardInputText=`, and `StandardInputData=` in base64); `None` for any other setting.
pub(super) fn input_commands(key: &str, value: &str) -> Option<Vec<String>> {
    match key {
        "StandardInputText" => Some(vec![value.to_string()]),
        "StandardInputData" => Some(
            crate::modules::common::base64_decode(value)
                .map(|bytes| String::from_utf8_lossy(&bytes).lines().map(str::to_string).collect())
                .unwrap_or_default(),
        ),
        _ => None,
    }
}

fn check_generators(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    let files: Vec<String> = GENERATOR_DIRS.iter().flat_map(|d| files_below(ctx, d, 1)).collect();
    let owned = owned_paths(ctx.sys, &files);
    for path in files {
        let packaged_dir = path.starts_with("/usr/lib/");
        if ctx.sys.read_link(&path).as_deref() == Some("/dev/null") {
            continue; // switched off
        }
        if !packaged_dir {
            record(ctx, col, &path);
        }
        if owned.contains(&path) || (packaged_dir && !has_dpkg) {
            continue;
        }
        let text = ctx.sys.read_string(&path).unwrap_or_default();
        let (issues, mut lines) = serious_lines(ctx, &text);
        lines.push(content(&text));
        let severity = max_severity(&issues).unwrap_or(Severity::High).max(Severity::High);
        col.push(simple(
            severity,
            "PERS-SYSTEMD-GENERATOR",
            format!("systemd generator that no package installed: {path}"),
            &path,
            &lines,
            format!("{path}\n{}", clip(&lines.join("\n"), 600)),
            "systemd runs generators as root very early at every boot and reload, and they can create services out of thin air. Local ones are rare; make sure you know this one.".into(),
        ));
    }
}

const DROPIN_DIRS: [&str; 12] = [
    "/etc/systemd/system.control",
    "/run/systemd/system.control",
    "/etc/systemd/system",
    "/etc/systemd/user",
    "/etc/xdg/systemd/user",
    "/run/systemd/system",
    "/run/systemd/user",
    "/usr/local/lib/systemd/system",
    "/usr/local/lib/systemd/user",
    "/usr/local/share/systemd/user",
    "/usr/lib/systemd/system",
    "/usr/lib/systemd/user",
];

fn check_dropins(ctx: &ScanCtx, col: &mut Collector, homes: &Homes, has_dpkg: bool) {
    let mut dirs: Vec<(String, bool)> = DROPIN_DIRS.iter().map(|d| (d.to_string(), false)).collect();
    for (_, uid, home) in homes {
        dirs.push((format!("{home}/.config/systemd/user.control"), true));
        dirs.push((format!("{home}/.config/systemd/user"), true));
        dirs.push((format!("{home}/.local/share/systemd/user"), true));
        dirs.push((format!("/run/user/{uid}/systemd/user.control"), true));
        dirs.push((format!("/run/user/{uid}/systemd/user"), true));
    }
    let mut found: Vec<(String, bool)> = Vec::new();
    let mut seen = HashSet::new();
    for (dir, own) in dirs {
        for path in files_below(ctx, &dir, 2) {
            let in_dropin = path.rsplit('/').nth(1).map(|d| d.ends_with(".d")).unwrap_or(false);
            if in_dropin && path.ends_with(".conf") && seen.insert(path.clone()) {
                found.push((path, own));
            }
        }
    }
    let mut env_seen: HashSet<String> = HashSet::new();
    let people = super::python::accounts(ctx);
    let owned = owned_paths(ctx.sys, &found.iter().map(|f| f.0.clone()).collect::<Vec<_>>());
    for (path, own) in found {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let from_package = owned.contains(&path);
        if !path.starts_with("/usr/lib/") && !path.starts_with("/run/") {
            record(ctx, col, &path);
        }
        // the environment a drop-in sets is judged as a unit's own is
        let entries = parse_systemd_unit(&text);
        let unit_of = path.rsplit('/').nth(1).unwrap_or("?").trim_end_matches(".d").to_string();
        super::environment_findings(ctx, col, &unit_of, &path, &entries, &HashSet::new(), &mut env_seen);
        let lines: Vec<(String, String)> = entries
            .into_iter()
            .filter(|(_, k, v)| {
                !v.is_empty()
                    && (EXEC_KEYS.contains(&k.as_str())
                        || k == "Environment"
                        || k == "EnvironmentFile"
                        || REPLACING_KEYS.contains(&k.as_str()))
            })
            .map(|(_, k, v)| (k, v))
            .collect();
        let mut issues: Vec<CmdIssue> = Vec::new();
        let host = super::hostname_of(ctx);
        for (key, value) in &lines {
            // the text fed to the service's input is read as commands (a shell reads it so)
            let commands: Vec<String> = match input_commands(key, value) {
                Some(lines) => lines,
                None if REPLACING_KEYS.contains(&key.as_str()) => continue,
                None => vec![value.trim_start_matches(['-', '@', ':', '+', '!', '|']).to_string()],
            };
            for command in &commands {
                // as the file says it, and as systemd runs it (escapes, quotes, %T)
                let more = super::analyze_as_systemd_runs(command, own, ctx.cfg, &unit_of, &host, !own);
                for i in more {
                    if !issues.contains(&i) {
                        issues.push(i);
                    }
                }
            }
        }
        let replaced: Option<(Severity, String)> = lines
            .iter()
            .filter_map(|(k, v)| REPLACING_KEYS.contains(&k.as_str()).then(|| replacing(ctx, &people, k, v)).flatten())
            .max_by_key(|(severity, _)| *severity);
        let unit = path.rsplit('/').nth(1).unwrap_or("?").trim_end_matches(".d").to_string();
        let body: Vec<String> = lines.iter().map(|(k, v)| format!("{k}={v}")).collect();
        let evidence = format!("{path} changes {unit}\n{}", clip(&body.join("\n"), 600));
        let adds_code = lines
            .iter()
            .any(|(k, v)| EXEC_KEYS.contains(&k.as_str()) || v.contains("LD_PRELOAD") || v.contains("LD_LIBRARY_PATH"));
        let worst = max_severity(&issues);
        let local = !from_package && has_dpkg && !path.starts_with("/run/");
        // what no package explains: the runtime folder is no excuse for a setting that replaces
        // what the service runs (systemd's own runtime drop-ins set none of them)
        let local_replaced = !from_package && has_dpkg;
        // package files are only reported for clear backdoor patterns
        let severity = match worst {
            Some(s) if s >= Severity::High && (!from_package || s == Severity::Critical) => {
                s.max(replaced.as_ref().filter(|_| local_replaced).map(|(r, _)| *r).unwrap_or(s))
            }
            _ if local_replaced && replaced.is_some() => {
                replaced.as_ref().map(|(r, _)| *r).unwrap_or(Severity::Medium).max(Severity::Medium)
            }
            _ if adds_code && local => Severity::Medium,
            _ => continue,
        };
        let mut why = if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) };
        if let Some((_, what)) = replaced.as_ref().filter(|_| local_replaced) {
            why.push_str(&format!(" It changes what the service runs without an Exec line: {what}."));
        }
        col.push(simple(
            severity,
            "PERS-SYSTEMD-DROPIN",
            format!("Drop-in adds commands to {unit}: {path}"),
            &path,
            &body,
            evidence,
            format!("A drop-in changes a service without touching its file, so the service looks untouched. This one adds a command or loads a library, and no package accounts for it.{why}"),
        ).verify(super::unit_cat(&path, &unit)));
    }
}

/// What a path or socket unit waits for, and what it starts. (Used for transient units made with
/// `systemd-run`, which leave no unit file behind after a restart; desktops start apps this way
/// too, so only suspicious ones are reported.)
pub fn trigger_lines(text: &str) -> Vec<String> {
    parse_systemd_unit(text)
        .into_iter()
        .filter(|(section, key, _)| {
            (section == "Path" || section == "Socket")
                && (key == "Unit"
                    || key == "Service"
                    || key == "Accept"
                    || key.starts_with("Listen")
                    || key.starts_with("Path")
                    || key == "DirectoryNotEmpty")
        })
        .map(|(_, key, value)| format!("{key}={value}"))
        .collect()
}

/// Does a socket unit accept connections from the network? A bare port number, or an address other
/// than this computer's own.
pub fn listens_to_network(lines: &[String]) -> bool {
    lines.iter().filter_map(|l| l.strip_prefix("ListenStream=").or_else(|| l.strip_prefix("ListenDatagram="))).any(
        |v| {
            !(v.starts_with('/')
                || v.starts_with('@')
                || v.starts_with('%')
                || v.starts_with("127.")
                || v.starts_with("[::1]")
                || v.starts_with("vsock:"))
        },
    )
}

fn check_transient(ctx: &ScanCtx, col: &mut Collector) {
    let host = super::hostname_of(ctx);
    let mut dirs = vec![("/run/systemd/transient".to_string(), false)];
    dirs.extend(ctx.sys.dir_names("/run/user").into_iter().map(|u| (format!("/run/user/{u}/systemd/transient"), true)));
    for (dir, own) in dirs {
        // "systemd-run --path-property=..." or "--socket-property=..." create a trigger on the fly
        for path in files_below(ctx, &dir, 1).into_iter().filter(|p| p.ends_with(".path") || p.ends_with(".socket")) {
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            col.push(simple(
                if own { Severity::Low } else { Severity::Medium },
                "PERS-TRIGGER-UNIT",
                format!("A trigger created on the fly: {path}"),
                &path,
                &trigger_lines(&text),
                format!("{path}\n{}", clip(&trigger_lines(&text).join("\n"), 500)),
                "A path or socket unit that exists only while the system runs starts a service when a file changes or someone connects. Check that you made it.".into(),
            ));
        }
        for path in files_below(ctx, &dir, 1).into_iter().filter(|p| p.ends_with(".service")) {
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            let mut issues: Vec<CmdIssue> = Vec::new();
            let mut lines = Vec::new();
            for (_, key, value) in
                parse_systemd_unit(&text).into_iter().filter(|(_, k, _)| EXEC_KEYS.contains(&k.as_str()))
            {
                // systemd writes ExecStart="/bin/sh" "-c" "..."
                let command =
                    value.trim_start_matches(['-', '@', ':', '+', '!', '|']).replace("\" \"", " ").replace('"', "");
                let name = path.rsplit('/').next().unwrap_or("?");
                let found = super::analyze_as_systemd_runs(&command, own, ctx.cfg, name, &host, !own);
                let serious: Vec<CmdIssue> = found
                    .into_iter()
                    .filter(|i| i.severity >= Severity::High || i.reason.starts_with("runs a program from"))
                    .collect();
                if !serious.is_empty() {
                    lines.push(format!("{key}={value}"));
                    issues.extend(serious);
                }
            }
            let Some(severity) = max_severity(&issues) else { continue };
            col.push(simple(
                severity,
                "PERS-TRANSIENT-UNIT",
                format!("Suspicious service started on the fly: {path}"),
                &path,
                &lines,
                format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                format!(
                    "A service that was created while the system ran, without a unit file on disk. Suspicious: {}.",
                    reasons(&issues)
                ),
            ));
        }
    }
}

/// The commands of a shell line, split at `;`, `&&`, `||` and `&` outside quotes, each as written
/// (`[ -f /x ] && export A=1` is two). A `#` that starts a word outside quotes ends the line.
pub fn shell_commands(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let bytes = line.as_bytes();
    let (mut start, mut i) = (0, 0);
    let mut quote: Option<u8> = None;
    while i < bytes.len() {
        let c = bytes[i];
        match quote {
            Some(q) if c == q => quote = None,
            Some(b'"') if c == b'\\' => i += 1,
            Some(_) => {}
            None if c == b'\\' => i += 1,
            None if c == b'"' || c == b'\'' => quote = Some(c),
            None if c == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace() || bytes[i - 1] == b';') => break,
            None if c == b';' || c == b'&' || (c == b'|' && bytes.get(i + 1) == Some(&b'|')) => {
                out.push(&line[start..i]);
                if c != b';' && bytes.get(i + 1) == Some(&c) {
                    i += 1;
                }
                start = i + 1;
            }
            None => {}
        }
        i += 1;
    }
    out.push(&line[start..i.min(line.len())]);
    out.into_iter().map(str::trim).filter(|c| !c.is_empty()).collect()
}

/// The words of one shell command, quotes taken away (a quoted blank stays in its word).
pub fn command_words(command: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = command.chars();
    while let Some(c) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('"') if c == '\\' => cur.extend(chars.next()),
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => {
                quote = Some(c);
                started = true;
            }
            None if c == '\\' => {
                cur.extend(chars.next());
                started = true;
            }
            None if c.is_whitespace() => {
                if started || !cur.is_empty() {
                    words.push(std::mem::take(&mut cur));
                }
                started = false;
            }
            None => cur.push(c),
        }
    }
    if started || !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// The words of one shell command past what only leads into it: the shell's keywords (`if`,
/// `then`, `else`, `elif`, `do`, `while`, `until`, `{`, `!`, `time`) and the builtins that run
/// the next word as a builtin (`builtin`, `command`), so that `if [ -f /x ]; then export
/// LD_PRELOAD=/x; fi` and `{ export LD_PRELOAD=/x; }` are read as the `export` they hold.
pub fn command_body(command: &str) -> Vec<String> {
    let words = command_words(command);
    let skipped = words
        .iter()
        .take_while(|w| {
            matches!(
                w.as_str(),
                "if" | "then" | "else" | "elif" | "do" | "while" | "until" | "{" | "!" | "time" | "builtin" | "command"
            )
        })
        .count();
    words[skipped..].to_vec()
}

/// Is this a shell variable's name?
fn variable_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Every assignment of a shell line, as (name, value without quotes): in each of its commands
/// ([`shell_commands`]) the `NAME=value` words before the program, and the names given to
/// `export`, `declare`, `typeset`, `readonly` or `local` after their options (`export A=1
/// LD_PRELOAD=/x`, `declare -x LD_PRELOAD=/x`, `export -- X=1`).
pub fn assignments(line: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for command in shell_commands(line) {
        let words = command_body(command);
        let declares = words
            .first()
            .is_some_and(|w| matches!(w.as_str(), "export" | "declare" | "typeset" | "readonly" | "local"));
        let mut rest = words.iter().skip(usize::from(declares)).peekable();
        if declares {
            while rest.next_if(|w| w.starts_with(['-', '+'])).is_some() {}
        }
        for word in rest {
            // `NAME+=value` adds to the variable
            match word.split_once('=').map(|(name, value)| (name.strip_suffix('+').unwrap_or(name), value)) {
                Some((name, value)) if variable_name(name) => out.push((name.to_string(), value.to_string())),
                // a name without a value after `export`, or the program after the assignments
                _ if declares => continue,
                _ => break,
            }
        }
    }
    out
}

/// The variables of `/etc/environment` as `pam_env` reads it (`readenv`): (the line, the name, the
/// value). It is no shell file: the value is the whole rest of the line, blanks, `;` and `&&` too,
/// up to a `#`, which also ends the line (a `\` before it goes on with nothing). A line that ends
/// in `\` (blanks after it allowed) goes on with the next, one the file ends in gives nothing,
/// `export ` before the name is skipped, and of the quotes only one at the start of the value and
/// one at its very end are taken away (`A="q r" s` is `q r" s`). Tried against libpam 1.7.
pub fn pam_env_file_values(text: &str) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    // the line as written and what it gives, its comments cut
    let (mut shown, mut pending) = (String::new(), String::new());
    for raw in text.split('\n') {
        // a `#` cuts the rest of its line and ends it, a `\` before it too; otherwise a `\` at the
        // end (blanks after it allowed) goes on with the next line
        let (part, commented) = match raw.find('#') {
            Some(at) => (&raw[..at], true),
            None => (raw, false),
        };
        if let Some(before) = part.trim_end_matches(|c: char| c.is_ascii_whitespace()).strip_suffix('\\') {
            if !commented {
                pending.push_str(before);
                shown.push_str(before);
                continue;
            }
        }
        pending.push_str(part);
        shown.push_str(raw);
        let (line, key) = (std::mem::take(&mut shown), std::mem::take(&mut pending));
        let key = key.trim_start_matches(|c: char| c.is_ascii_whitespace());
        let key = key.strip_prefix("export ").unwrap_or(key);
        let Some((name, value)) = key.split_once('=') else { continue };
        if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        let value = match value.strip_prefix(['"', '\'']) {
            Some(rest) => rest.strip_suffix(['"', '\'']).unwrap_or(rest),
            None => value,
        };
        out.push((line.trim().to_string(), name.to_string(), value.to_string()));
    }
    out
}

/// The variables of an `environment.d` file as systemd reads it (environment.d(5)): (the line, the
/// name, the value). The value is the rest of the line without the blanks around it; quotes count
/// only at its start (`"…"` with `\` escapes, `'…'` as written), a `\` outside them keeps the next
/// character, and one before the end of the line goes on with the next. Comments are lines that
/// begin with `#` or `;` and end at their line end, a `\` there too; a value the file ends in
/// (an open quote, a last `\`, no line end) is kept. `export` is no part of the form. `$NAME`,
/// `${NAME}`, `${NAME:-x}` and `${NAME:+x}` take what the file set before. Tried against systemd
/// 257's generator.
pub fn environment_d_values(text: &str) -> Vec<(String, String, String)> {
    environment_d_values_capped(text).0
}

/// The most an expanded `environment.d` value keeps: `A=$A$A` on line after line would double it
/// each time.
pub const EXPANDED_VALUE: usize = 64 * 1024;

/// As [`environment_d_values`], and whether a value was cut at [`EXPANDED_VALUE`].
pub fn environment_d_values_capped(text: &str) -> (Vec<(String, String, String)>, bool) {
    #[derive(PartialEq)]
    enum At {
        Start,
        Comment,
        Key,
        BeforeValue,
        Value,
        Single,
        Double,
    }
    let mut out: Vec<(String, String, String)> = Vec::new();
    let mut cut = false;
    let mut set: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let (mut at, mut line, mut key, mut value) = (At::Start, String::new(), String::new(), String::new());
    let mut kept = 0; // the value's length without its blanks at the end
    let mut chars = text.chars().peekable();
    let mut emit = |line: &mut String,
                    key: &mut String,
                    value: &mut String,
                    kept: usize,
                    set: &mut std::collections::HashMap<String, String>| {
        let name = key.trim().to_string();
        let valid = name.chars().next().is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
            && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
        value.truncate(kept);
        if valid {
            let mut expanded = expand_variables(value, set);
            if expanded.len() > EXPANDED_VALUE {
                let mut end = EXPANDED_VALUE;
                while !expanded.is_char_boundary(end) {
                    end -= 1;
                }
                expanded.truncate(end);
                cut = true;
            }
            set.insert(name.clone(), expanded.clone());
            out.push((line.trim().to_string(), name, expanded));
        }
        line.clear();
        key.clear();
        value.clear();
    };
    while let Some(c) = chars.next() {
        if c != '\n' || at != At::Start {
            line.push(c);
        }
        match at {
            At::Start if c.is_whitespace() => {}
            At::Start if c == '#' || c == ';' => at = At::Comment,
            At::Start => {
                key.push(c);
                at = At::Key;
            }
            At::Comment if c == '\n' => {
                line.clear();
                at = At::Start;
            }
            At::Comment => {}
            At::Key if c == '=' => at = At::BeforeValue,
            At::Key if c == '\n' => {
                line.clear();
                key.clear();
                at = At::Start;
            }
            At::Key => key.push(c),
            At::BeforeValue | At::Value if c == '\n' => {
                emit(&mut line, &mut key, &mut value, kept, &mut set);
                kept = 0;
                at = At::Start;
            }
            At::BeforeValue if c.is_whitespace() => {}
            At::BeforeValue | At::Value if c == '\\' => {
                match chars.next() {
                    // a `\` that goes on with the next line, or ends the file, keeps the blanks
                    // before it
                    Some('\n') | None => kept = value.len(),
                    Some(next) => {
                        line.push(next);
                        value.push(next);
                        kept = value.len();
                    }
                }
                at = At::Value;
            }
            At::BeforeValue if c == '"' => at = At::Double,
            At::BeforeValue if c == '\'' => at = At::Single,
            At::BeforeValue | At::Value => {
                value.push(c);
                if !c.is_whitespace() {
                    kept = value.len();
                }
                at = At::Value;
            }
            At::Single if c == '\'' => {
                kept = value.len();
                at = At::BeforeValue;
            }
            At::Single => value.push(c),
            At::Double if c == '"' => {
                kept = value.len();
                at = At::BeforeValue;
            }
            At::Double if c == '\\' => match chars.next() {
                Some('\n') | None => {}
                Some(next) if "\"\\`$".contains(next) => value.push(next),
                Some(next) => {
                    value.push('\\');
                    value.push(next);
                }
            },
            At::Double => value.push(c),
        }
    }
    // the file may end inside a value, without a line end or in an open quote: systemd keeps
    // what the value has so far (a quote keeps its blanks)
    match at {
        At::BeforeValue | At::Value => emit(&mut line, &mut key, &mut value, kept, &mut set),
        At::Single | At::Double => {
            let all = value.len();
            emit(&mut line, &mut key, &mut value, all, &mut set);
        }
        At::Start | At::Comment | At::Key => {}
    }
    (out, cut)
}

/// `$NAME`, `${NAME}`, `${NAME:-default}` and `${NAME:+other}` with the values set so far; a name
/// not set is empty, and `$$` is a `$`.
fn expand_variables(value: &str, set: &std::collections::HashMap<String, String>) -> String {
    let name_char = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find('$') {
        if out.len() > EXPANDED_VALUE {
            return out;
        }
        out.push_str(&rest[..at]);
        let after = &rest[at + 1..];
        // `$$` is a `$`
        if let Some(more) = after.strip_prefix('$') {
            out.push('$');
            rest = more;
            continue;
        }
        if let Some(inner) = after.strip_prefix('{') {
            let Some(end) = inner.find('}') else {
                out.push_str(&rest[at..]);
                return out;
            };
            let body = &inner[..end];
            let (name, op) = match body.find(":-").or_else(|| body.find(":+")) {
                Some(i) => (&body[..i], Some((&body[i..i + 2], &body[i + 2..]))),
                None => (body, None),
            };
            let current = set.get(name).map(String::as_str).unwrap_or("");
            out.push_str(match op {
                Some((":-", other)) if current.is_empty() => other,
                Some((":+", other)) if !current.is_empty() => other,
                Some((":+", _)) => "",
                _ => current,
            });
            rest = &inner[end + 1..];
        } else {
            let len = after.find(|c: char| !name_char(c)).unwrap_or(after.len());
            if len == 0 {
                out.push('$');
            } else {
                out.push_str(set.get(&after[..len]).map(String::as_str).unwrap_or(""));
            }
            rest = &after[len..];
        }
    }
    out.push_str(rest);
    out
}

/// The values a line of `pam_env.conf` gives its variable: `NAME DEFAULT=value OVERRIDE=value`,
/// each value quoted or not (pam_env(8)). A line of `NAME=value` form (`~/.pam_environment` takes
/// both) is read as an assignment.
pub fn pam_env_values(line: &str) -> Vec<(String, String)> {
    let words = command_words(line.trim());
    let Some(name) = words.first() else { return Vec::new() };
    if name.starts_with('#') {
        return Vec::new();
    }
    if let Some((name, value)) = name.split_once('=') {
        return if variable_name(name) { vec![(name.to_string(), value.to_string())] } else { Vec::new() };
    }
    words[1..]
        .iter()
        .filter_map(|w| w.strip_prefix("DEFAULT=").or_else(|| w.strip_prefix("OVERRIDE=")))
        .filter(|v| !v.is_empty())
        .map(|v| (name.clone(), v.to_string()))
        .collect()
}

/// "NAME=value" (also after `export`) -> (name, value without quotes): the first of [`assignments`]
/// when a line has one only. Kept for the callers that ask about a single setting.
pub fn assignment(line: &str) -> Option<(&str, &str)> {
    let line = line.trim();
    let line = line.strip_prefix("export ").unwrap_or(line);
    let (name, value) = line.split_once('=')?;
    (!name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_'))
        .then(|| (name, value.trim().trim_matches(['"', '\''])))
}

/// Files that set the environment of every program: `environment.d`, `/etc/environment` and shell
/// startup files. Variables there that load code are persistence.
fn check_environment_files(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut files: Vec<String> = crate::modules::common::SYSTEM_SHELL_FILES.map(String::from).to_vec();
    // the folders systemd's user environment generator reads, the package's own too
    let mut folders = vec![
        "/etc/environment.d".to_string(),
        "/run/environment.d".to_string(),
        "/usr/local/lib/environment.d".to_string(),
        "/usr/lib/environment.d".to_string(),
    ];
    files.extend(files_below(ctx, "/etc/profile.d", 1));
    for (_, _, home) in homes {
        folders.push(format!("{home}/.config/environment.d"));
        files.push(format!("{home}/.pam_environment"));
        files.extend(crate::modules::common::HOME_SHELL_FILES.iter().map(|f| format!("{home}/{f}")));
    }
    for folder in folders {
        for path in files_below(ctx, &folder, 1) {
            // what is in /run is gone at the next start
            if !folder.starts_with("/run/") {
                record(ctx, col, &path);
            }
            files.push(path);
        }
    }
    for (_, _, home) in homes {
        let path = format!("{home}/.pam_environment");
        record(ctx, col, &path);
    }
    // PAM's own file, in its own form (`LD_PRELOAD DEFAULT=/x`); `su` sets what it names
    files.push("/etc/security/pam_env.conf".to_string());
    // the package's own files as it ships them are nothing to report
    let usr: Vec<String> = files.iter().filter(|f| f.starts_with("/usr/lib/environment.d/")).cloned().collect();
    let shipped = if usr.is_empty() || !ctx.sys.exists("/var/lib/dpkg/status") {
        Default::default()
    } else {
        crate::pkgverify::owners(ctx.sys, &usr, crate::pkgverify::Check::Content)
    };
    // one file read once, under its first name (`/usr/lib/environment.d/99-environment.conf` is a
    // link to `/etc/environment`)
    let mut seen = std::collections::HashSet::new();
    for path in files {
        if shipped.contains_key(&path) {
            continue;
        }
        if let Ok(real) = ctx.sys.canonicalize_real(&ctx.sys.path(&path)) {
            if !seen.insert(real) {
                continue;
            }
        }
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let pam_form = path.ends_with("/pam_env.conf") || path.ends_with("/.pam_environment");
        let mut worst = None;
        let mut lines = Vec::new();
        let mut proxies = Vec::new();
        // each file in its own form: /etc/environment as pam_env reads it, environment.d as
        // systemd does, PAM's files in theirs, and the shell's start files as shell lines
        // the line is borrowed, not copied for each of its assignments: a long line of many
        // assignments would otherwise take memory by the square of its length
        let found: Vec<(std::borrow::Cow<str>, String, String)> = if path == "/etc/environment" {
            pam_env_file_values(&text).into_iter().map(|(l, n, v)| (l.into(), n, v)).collect()
        } else if path.contains("/environment.d/") {
            let (values, cut) = environment_d_values_capped(&text);
            if cut {
                ctx.sys.note_cut_short(&path, EXPANDED_VALUE);
            }
            values.into_iter().map(|(l, n, v)| (l.into(), n, v)).collect()
        } else {
            let read = |line: &str| if pam_form { pam_env_values(line) } else { assignments(line) };
            text.lines()
                .filter(|l| !l.trim_start().starts_with('#'))
                .flat_map(|line| read(line).into_iter().map(move |(name, value)| (line.into(), name, value)))
                .collect()
        };
        for (line, name, value) in found {
            let (line, value) = (line.as_ref(), value.as_str());
            if is_proxy_variable(&name) && !value.is_empty() {
                proxies.push((judge_proxy(value), clip_id(&hide_secrets(line.trim()), 220)));
            }
            // a line that appends to an existing value ("$PYTHONPATH:/x") still adds the rest
            let judged = judge_variable_on(Some(ctx.sys), ctx.cfg, &name, value)
                .or_else(|| judge_loader_variable(ctx, &path, &name, value));
            if let Some((severity, why)) = judged {
                worst = worst.max(Some(severity));
                lines.push(format!("{}  ← {}", clip_id(&hide_secrets(line.trim()), 220), hide_secrets(&why)));
            }
        }
        if let Some(severity) = proxies.iter().map(|p| p.0).max() {
            let proxies: Vec<String> = proxies.into_iter().map(|p| p.1).collect();
            col.push(simple(
                severity,
                "PERS-ENV-PROXY",
                format!("Environment setting sends traffic through a proxy: {path}"),
                &path,
                &proxies,
                format!("{path}\n{}", clip(&proxies.join("\n"), 500)),
                "Programs that start with this environment send their web traffic through the named server, which can watch or change it. Company networks and debugging tools use proxies; check that you set it.".into(),
            ));
        }
        let Some(severity) = worst else { continue };
        col.push(simple(
            severity,
            "PERS-ENV-INJECT",
            format!("Environment setting loads extra code: {path}"),
            &path,
            &lines,
            format!("{path}\n{}", clip(&lines.join("\n"), 700)),
            "Every program that starts with this environment loads or runs the named code. It is a way to stay on a machine that checks for LD_PRELOAD alone would miss.".into(),
        ));
    }
}

/// `LD_PRELOAD` and `LD_LIBRARY_PATH` in the files [`check_environment_files`] reads. `LD_PRELOAD`
/// is judged here only in environment.d and `~/.pam_environment` (the shell's files,
/// `/etc/environment` and `pam_env.conf` report it as `PERS-SHELLRC`): each library it names that
/// the settings do not allow is High, Critical in a temporary folder or a home folder. A folder of
/// `LD_LIBRARY_PATH` that is temporary is High in every file; other folders are everyday (CUDA).
fn judge_loader_variable(ctx: &ScanCtx, path: &str, name: &str, value: &str) -> Option<(Severity, String)> {
    match name {
        "LD_PRELOAD" if path.contains("/environment.d/") || path.ends_with("/.pam_environment") => {
            let odd: Vec<&str> = value
                .split([':', ' ', '\t'])
                .filter(|l| !l.is_empty() && !ctx.cfg.allowed_preload(Some(ctx.sys), None, l))
                .collect();
            odd.first()?;
            let bad_place = odd.iter().any(|l| ctx.cfg.is_temp_path(l) || l.starts_with("/home/"));
            Some((
                if bad_place { Severity::Critical } else { Severity::High },
                format!("every program loads the library {}", odd.join(" ")),
            ))
        }
        "LD_LIBRARY_PATH" => {
            let temp = value.split(':').find(|p| ctx.cfg.is_temp_path(p))?;
            Some((Severity::High, format!("programs load libraries from the temporary folder {temp}")))
        }
        _ => None,
    }
}

/// Record the manifest files of browser helpers, so that a new one is noticed.
fn record_native_hosts(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut folders: Vec<String> = crate::modules::browsers::NATIVE_SYSTEM.iter().map(|d| d.to_string()).collect();
    for (_, _, home) in homes {
        folders.extend(crate::modules::browsers::native_home().map(|d| format!("{home}/{d}")));
    }
    for folder in folders {
        for path in files_below(ctx, &folder, 1).into_iter().filter(|p| p.ends_with(".json")) {
            record(ctx, col, &path);
        }
    }
}

// ---------------------------------------------------------------- kernel hooks and unified kernel images

/// Scripts that run as root whenever a kernel is installed or a boot image is rebuilt, and unified
/// kernel images on the EFI partition.
fn check_kernel_hooks(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    let files: Vec<String> = [
        "/etc/kernel/preinst.d",
        "/etc/kernel/postinst.d",
        "/etc/kernel/prerm.d",
        "/etc/kernel/postrm.d",
        "/etc/initramfs/post-update.d",
        "/etc/kernel/install.d",
    ]
    .iter()
    .flat_map(|d| files_below(ctx, d, 1))
    .collect();
    let owned = owned_paths(ctx.sys, &files);
    for path in files {
        record(ctx, col, &path);
        let runs = ctx.sys.metadata(&path).map(|m| crate::perms::executable(m.mode())).unwrap_or(false);
        if !runs || owned.contains(&path) {
            continue;
        }
        let text = ctx.sys.read_string(&path).unwrap_or_default();
        let (issues, lines) = serious_lines(ctx, &text);
        let severity = match max_severity(&issues) {
            Some(s) => s,
            None if !has_dpkg => continue,
            None => Severity::Medium,
        };
        col.push(simple(
            severity,
            "PERS-KERNEL-HOOK",
            format!("Kernel installation script that no package installed: {path}"),
            &path,
            &[lines.clone(), vec![content(&text)]].concat(),
            format!("{path}\n{}", clip(&lines.join("\n"), 600)),
            "It runs as root every time a kernel or boot image is installed, and can change what starts at boot. Drivers built by hand and boot signing use such scripts.".into(),
        ));
    }
    for path in ["/etc/kernel/cmdline", "/etc/kernel/uki.conf", "/etc/kernel/install.conf"] {
        record(ctx, col, path);
    }
    let images: Vec<String> = ["/boot/efi/EFI/Linux", "/efi/EFI/Linux", "/boot/EFI/Linux"]
        .iter()
        .flat_map(|d| files_below(ctx, d, 1))
        .filter(|p| p.to_ascii_lowercase().ends_with(".efi"))
        .collect();
    if !images.is_empty() {
        for path in &images {
            record(ctx, col, path);
        }
        col.push(simple(
            Severity::Info,
            "PERS-UKI",
            "Unified kernel images are used".into(),
            &images[0],
            &[],
            images.join("\n"),
            "Kernel, start options and boot image are one file on the EFI partition. apt's checksums do not cover it, so the baseline watches it for changes; Secure Boot with your own signature protects it.".into(),
        ).about(&images));
    }
}

/// The settings that update-grub and update-initramfs read with the shell's `.`: every command in
/// them runs as root when the boot menu or the boot image is made.
fn check_boot_settings(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = vec!["/etc/default/grub".to_string()];
    files.extend(files_below(ctx, "/etc/default/grub.d", 1).into_iter().filter(|p| p.ends_with(".cfg")));
    files.push("/etc/initramfs-tools/initramfs.conf".to_string());
    for path in files_below(ctx, "/etc/initramfs-tools/conf.d", 1) {
        record(ctx, col, &path);
        files.push(path);
    }
    record(ctx, col, "/etc/initramfs-tools/initramfs.conf");
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let (issues, lines) = serious_lines(ctx, &text);
        let Some(severity) = max_severity(&issues) else { continue };
        col.push(simple(
            severity,
            "PERS-BOOT-SETTINGS",
            format!("Suspicious command in a boot setting: {path}"),
            &path,
            &lines,
            format!("{path}\n{}", clip(&lines.join("\n"), 600)),
            format!(
                "update-grub and update-initramfs read this file as shell code, so its commands run as root at every kernel update. Suspicious: {}.",
                crate::modules::common::reasons(&issues)
            ),
        ));
    }
}

// ---------------------------------------------------------------- Podman quadlets

/// What a Quadlet file asks for beyond an ordinary container.
pub fn quadlet_risks(text: &str) -> Vec<String> {
    parse_systemd_unit(text)
        .into_iter()
        .filter(|(section, _, _)| section == "Container" || section == "Kube" || section == "Pod")
        .filter_map(|(_, key, value)| {
            let privileged = key == "PodmanArgs" && value.contains("--privileged")
                || key == "SecurityLabelDisable" && value == "true";
            let host_folder = key == "Volume"
                && ["/", "/etc", "/home", "/root", "%h", "/var/run/docker.sock", "/run/docker.sock"]
                    .iter()
                    .any(|h| value.split(':').next() == Some(*h));
            let host_network = key == "Network" && value == "host";
            let capability =
                key == "AddCapability" && ["ALL", "CAP_SYS_ADMIN", "SYS_ADMIN"].iter().any(|c| value.contains(c));
            (privileged || host_folder || host_network || capability).then(|| format!("{key}={value}"))
        })
        .collect()
}

fn check_quadlets(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut files: Vec<String> = ["/etc/containers/systemd", "/usr/local/share/containers/systemd"]
        .iter()
        .flat_map(|d| files_below(ctx, d, 3))
        .collect();
    for (_, _, home) in homes {
        files.extend(files_below(ctx, &format!("{home}/.config/containers/systemd"), 3));
    }
    for path in files
        .into_iter()
        .filter(|p| [".container", ".kube", ".pod", ".volume", ".network", ".image"].iter().any(|e| p.ends_with(e)))
    {
        record(ctx, col, &path);
        if !path.ends_with(".container") && !path.ends_with(".kube") && !path.ends_with(".pod") {
            continue;
        }
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let commands: Vec<String> = parse_systemd_unit(&text)
            .into_iter()
            .filter(|(_, k, _)| k == "Exec" || k.starts_with("ExecStart"))
            .map(|(_, _, v)| v)
            .collect();
        let issues: Vec<CmdIssue> = commands
            .iter()
            .flat_map(|c| analyze_command(c, ctx.cfg))
            .filter(|i| i.severity >= Severity::High)
            .collect();
        let risks = quadlet_risks(&text);
        let severity =
            max_severity(&issues).unwrap_or(if risks.is_empty() { Severity::Info } else { Severity::Medium });
        let mut lines = vec![path.clone()];
        lines.extend(risks);
        lines.extend(commands.iter().map(|c| format!("Exec={}", clip_id(c, 200))));
        if !issues.is_empty() {
            lines.push(reasons(&issues));
        }
        col.push(simple(
            severity,
            "PERS-QUADLET",
            format!("A container starts with the system or at login: {path}"),
            &path,
            &lines[1..],
            clip(&lines.join("\n"), 700),
            "Podman turns this file into a service. A container with host folders, the host network or full privileges is not shut off from the computer.".into(),
        ));
    }
}

// ---------------------------------------------------------------- binfmt_misc

/// (enabled, interpreter, flags) from a `/proc/sys/fs/binfmt_misc/<name>` file.
pub fn parse_binfmt(text: &str) -> Option<(bool, String, String)> {
    let enabled = text.lines().next()?.trim() == "enabled";
    let value = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)).map(|v| v.trim().to_string());
    Some((enabled, value("interpreter ")?, value("flags:").unwrap_or_default()))
}

fn check_binfmt(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    for dir in ["/etc/binfmt.d", "/usr/local/lib/binfmt.d"] {
        for path in files_below(ctx, dir, 1) {
            record(ctx, col, &path);
        }
    }
    let base = "/proc/sys/fs/binfmt_misc";
    let formats: Vec<(String, String, String)> = ctx
        .sys
        .dir_names(base)
        .into_iter()
        .filter(|n| n != "register" && n != "status")
        .filter_map(|name| {
            let (enabled, interpreter, flags) = parse_binfmt(&ctx.sys.read_string(format!("{base}/{name}")).ok()?)?;
            enabled.then_some((name, interpreter, flags))
        })
        .collect();
    let owned = owned_paths(ctx.sys, &formats.iter().map(|f| f.1.clone()).collect::<Vec<_>>());
    for (name, interpreter, flags) in formats {
        let odd_place = ctx.cfg.is_temp_path(&interpreter)
            || ["/home/", "/root/", "/var/www/"].iter().any(|p| interpreter.starts_with(p));
        let system = crate::exceptions::comes_from(
            &interpreter,
            &[crate::exceptions::Origin::Package, crate::exceptions::Origin::Opt],
        );
        // the 'C' flag runs the interpreter with the rights of the started file (including SUID)
        let severity = if odd_place {
            Severity::Critical
        } else if has_dpkg && !owned.contains(&interpreter) && (flags.contains('C') || !system) {
            Severity::High
        } else if has_dpkg && !owned.contains(&interpreter) {
            Severity::Medium
        } else {
            continue;
        };
        col.push(
            Finding::new(severity, MODULE, "PERS-BINFMT", format!("Extra file format runs a program of its own: {name}"))
                .evidence(format!("{base}/{name}\ninterpreter {interpreter}\nflags: {flags}"))
                .about([format!("{name}: interpreter {interpreter}, flags {flags}")])
                .description("The kernel starts this interpreter automatically whenever a matching file is run. Registering one is a quiet way to have your code started by other people's programs; check where the interpreter came from.")
                .verify(Verify::cmd("cat").arg(format!("{base}/{name}")))
                .verify(Verify::cmd("dpkg -S").arg(&interpreter))
                .verify("grep -r . /etc/binfmt.d /usr/lib/binfmt.d 2>/dev/null"),
        );
    }
}

// ---------------------------------------------------------------- git

/// The entries of a git configuration as git's config reader takes them: `section.name` (and
/// `section.subsection.name`) with the section and name in small letters and a quoted subsection as
/// written, and the value without its quotes, escapes and comment. A key may stand on the header's
/// line (`[core] hooksPath = /x`); a key without `=` is `true`. A line git cannot read is skipped
/// (git refuses the whole file).
pub fn git_entries(text: &str) -> Vec<(String, String)> {
    // git skips a UTF-8 byte order mark at the start, and reads `\r\n` as the end of a line
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let chars: Vec<char> = text.replace("\r\n", "\n").chars().collect();
    let mut out = Vec::new();
    let mut section = String::new();
    let mut i = 0;
    let skip_line = |i: &mut usize| {
        while *i < chars.len() && chars[*i] != '\n' {
            *i += 1;
        }
    };
    while i < chars.len() {
        let c = chars[i];
        if c.is_whitespace() {
            i += 1;
        } else if c == '#' || c == ';' {
            skip_line(&mut i);
        } else if c == '[' {
            i += 1;
            let mut name = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || matches!(chars[i], '-' | '.')) {
                name.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                i += 1;
            }
            if chars.get(i) == Some(&'"') {
                i += 1;
                name.push('.');
                while i < chars.len() && !matches!(chars[i], '"' | '\n') {
                    if chars[i] == '\\' && i + 1 < chars.len() {
                        i += 1;
                    }
                    name.push(chars[i]);
                    i += 1;
                }
                i += usize::from(chars.get(i) == Some(&'"'));
            }
            if chars.get(i) == Some(&']') {
                i += 1;
                section = name;
            } else {
                section.clear();
                skip_line(&mut i);
            }
        } else if c.is_ascii_alphabetic() {
            let mut key = String::new();
            while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '-') {
                key.push(chars[i].to_ascii_lowercase());
                i += 1;
            }
            while i < chars.len() && matches!(chars[i], ' ' | '\t') {
                i += 1;
            }
            let value = if chars.get(i) == Some(&'=') {
                i += 1;
                git_value(&chars, &mut i)
            } else {
                skip_line(&mut i);
                "true".to_string()
            };
            if !section.is_empty() {
                out.push((format!("{section}.{key}"), value));
            }
        } else {
            skip_line(&mut i);
        }
    }
    out
}

/// A value of a git setting from `i` to the end of its line: quotes taken away, `\n`, `\t`, `\b`,
/// `\\` and `\"` read, a `\` at the end of a line goes on to the next, a `#` or `;` outside quotes
/// begins a comment, and blanks outside quotes at the ends are left out.
fn git_value(chars: &[char], i: &mut usize) -> String {
    let mut value = String::new();
    let (mut quoted, mut blanks) = (false, 0usize);
    while let Some(&c) = chars.get(*i) {
        *i += 1;
        match c {
            '\n' => break,
            '#' | ';' if !quoted => {
                while *i < chars.len() && chars[*i] != '\n' {
                    *i += 1;
                }
                break;
            }
            ' ' | '\t' if !quoted => blanks += usize::from(!value.is_empty()),
            _ => {
                value.extend(std::iter::repeat_n(' ', std::mem::take(&mut blanks)));
                match c {
                    '"' => quoted = !quoted,
                    '\\' => {
                        let next = chars.get(*i).copied();
                        *i += 1;
                        match next {
                            Some('\n') => {}
                            Some('n') => value.push('\n'),
                            Some('t') => value.push('\t'),
                            Some('b') => value.push('\u{8}'),
                            Some(n @ ('\\' | '"')) => value.push(n),
                            // git refuses any other escape
                            _ => break,
                        }
                    }
                    c => value.push(c),
                }
            }
        }
    }
    value
}

/// Settings in a git configuration that make git run something whatever they hold, such as
/// "core.hooksPath = ...".
pub fn git_run_settings(text: &str) -> Vec<(String, String)> {
    git_run_settings_of(&git_entries(text))
}

fn git_run_settings_of(entries: &[(String, String)]) -> Vec<(String, String)> {
    entries
        .iter()
        .filter(|(key, value)| {
            // a folder of hooks, or of the hooks `git init` copies into every new repository
            ["core.hookspath", "core.fsmonitor", "core.sshcommand", "init.templatedir"].contains(&key.as_str())
                && !GIT_BOOLEANS.contains(&value.to_ascii_lowercase().as_str())
        })
        .cloned()
        .collect()
}

/// The values git reads as yes or no (and the empty one): with them a setting names no program.
const GIT_BOOLEANS: [&str; 9] = ["", "true", "false", "yes", "no", "on", "off", "1", "0"];

/// The shell command a git setting gives git to run, if it is one: an alias of `!command`, the
/// pager and the editor, a credential helper of `!command` or a path (a short name is git's own
/// `git credential-<name>`), the external diff program, a diff, filter or merge driver's command,
/// a diff or merge tool's, the program of gpg (`gpg.program`, `gpg.<format>.program`), the askpass
/// program, the proxy command (`core.gitProxy`, without its `for <host>`), a submodule's
/// `update = !command` and the hook of `git upload-pack`.
pub fn git_command_setting(key: &str, value: &str) -> Option<String> {
    let last = key.rsplit('.').next().unwrap_or("");
    let shell = value.strip_prefix('!').map(str::to_string);
    if key.starts_with("alias.") || (key.starts_with("submodule.") && last == "update") {
        return shell;
    }
    if key.starts_with("credential.") && last == "helper" {
        let first = value.split_whitespace().next().unwrap_or("");
        return shell.or_else(|| first.contains('/').then(|| value.to_string()));
    }
    if key == "core.gitproxy" {
        let command = value.split(" for ").next().unwrap_or("").trim();
        return (!command.is_empty()).then(|| command.to_string());
    }
    let runs = matches!(
        key,
        "core.pager"
            | "core.editor"
            | "sequence.editor"
            | "diff.external"
            | "core.askpass"
            | "uploadpack.packobjectshook"
    ) || key.starts_with("pager.")
        || (key.starts_with("diff.") && matches!(last, "command" | "textconv"))
        || (key.starts_with("filter.") && matches!(last, "clean" | "smudge" | "process"))
        || (key.starts_with("merge.") && last == "driver")
        || ((key.starts_with("difftool.") || key.starts_with("mergetool.")) && last == "cmd")
        || (key.starts_with("gpg.") && last == "program");
    (runs && !value.is_empty()).then(|| value.to_string())
}

/// The file an `include.path` or `includeIf.<condition>.path` names, from the file it stands in:
/// `~/` is the home folder, a relative path is beside the including file.
fn git_include(key: &str, value: &str, from: &str, home: &str) -> Option<String> {
    let include = key == "include.path" || key.starts_with("includeif.") && key.ends_with(".path");
    if !include || value.is_empty() || value.starts_with("%(") {
        return None;
    }
    let path = if let Some(rest) = value.strip_prefix("~/") {
        format!("{}/{rest}", home.trim_end_matches('/'))
    } else if value.starts_with('/') {
        value.to_string()
    } else {
        format!("{}/{value}", from.rsplit_once('/').map_or("", |(dir, _)| dir))
    };
    Some(path)
}

/// How deep includes are followed (git's own limit; deeper, git refuses to run) and how many
/// included files are read for one configuration.
const GIT_INCLUDE_DEPTH: usize = 10;
const GIT_INCLUDE_FILES: usize = 100;

fn check_git(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut repos: Vec<String> = vec!["/etc".into(), "/root".into()];
    for parent in ["/opt", "/srv", "/usr/local", "/usr/local/src", "/var/www"] {
        repos.push(parent.into());
        repos.extend(ctx.sys.dir_names(parent).into_iter().map(|n| format!("{parent}/{n}")));
    }
    // each settings file, whether it is the system's, and the home folder its `~/` stands for
    // (root's for the system's files and the repositories in system folders)
    let mut configs: Vec<(String, bool, String)> = vec![("/etc/gitconfig".into(), true, "/root".into())];
    for (_, _, home) in homes {
        configs.push((format!("{home}/.gitconfig"), false, home.clone()));
        configs.push((format!("{home}/.config/git/config"), false, home.clone()));
    }
    let mut seen = BTreeSet::new();
    for repo in repos {
        let git = format!("{repo}/.git");
        if !seen.insert(git.clone()) || !ctx.sys.exists(&git) {
            continue;
        }
        configs.push((format!("{git}/config"), false, "/root".into()));
        for path in files_below(ctx, &format!("{git}/hooks"), 1) {
            if path.ends_with(".sample") {
                continue;
            }
            let Ok(meta) = ctx.sys.metadata(&path) else { continue };
            if !crate::perms::executable(meta.mode()) {
                continue;
            }
            record(ctx, col, &path);
            let text = ctx.sys.read_string(&path).unwrap_or_default();
            let (issues, lines) = serious_lines(ctx, &text);
            // etckeeper installs its own pre-commit hook in /etc
            if issues.is_empty() && git == "/etc/.git" && text.contains("etckeeper") {
                continue;
            }
            let why = if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) };
            col.push(simple(
                max_severity(&issues).unwrap_or(Severity::Low),
                "PERS-GIT-HOOK",
                format!("Git hook in a system folder: {path}"),
                &path,
                &[lines.clone(), vec![content(&text)]].concat(),
                format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                format!("Git runs this script, with the rights of whoever uses the repository (often root here).{why}"),
            ));
        }
    }
    let mut read = BTreeSet::new();
    for (top, system, home) in configs {
        // the file, then the files it includes (depth first, as git reads them), each once
        let mut stack = vec![(top.clone(), 0usize)];
        let mut included = 0usize;
        while let Some((path, depth)) = stack.pop() {
            let path = super::system::walked(ctx, &path);
            if !read.insert(path.clone()) {
                continue;
            }
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            if system && depth == 0 {
                record(ctx, col, &path);
            }
            let entries = git_entries(&text);
            git_findings(ctx, col, &path, &entries);
            for (key, value) in entries.iter().rev() {
                let Some(next) = git_include(key, value, &path, &home) else { continue };
                if depth + 1 > GIT_INCLUDE_DEPTH {
                    continue;
                }
                included += 1;
                if included > GIT_INCLUDE_FILES {
                    col.push(simple(
                        Severity::Low,
                        "PERS-GIT-HOOK",
                        format!("Git settings include more than {GIT_INCLUDE_FILES} files: {top}"),
                        &top,
                        &[format!("include.path = {value}")],
                        format!("{top}\nmore than {GIT_INCLUDE_FILES} included files; the scanner read the first {GIT_INCLUDE_FILES}"),
                        "Git reads every file these settings include. The scanner reads a limited number of them; the rest were not judged.".into(),
                    ));
                    stack.clear();
                    break;
                }
                stack.push((next, depth + 1));
            }
        }
    }
}

/// What one git settings file makes git run: the settings that run something whatever they hold,
/// and commands given to aliases, the pager, the editor, helpers and drivers that look like an
/// intruder's (only High and above: these are everyday settings).
fn git_findings(ctx: &ScanCtx, col: &mut Collector, path: &str, entries: &[(String, String)]) {
    for (key, value) in entries {
        let Some(command) = git_command_setting(key, value) else { continue };
        let issues: Vec<CmdIssue> =
            analyze_user_command(&command, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
        let Some(severity) = max_severity(&issues) else { continue };
        col.push(simple(
            severity,
            "PERS-GIT-HOOK",
            format!("Git is set to run a suspicious command: {key} in {path}"),
            path,
            &[format!("{key} = {value}")],
            format!("{path}\n{key} = {}", clip(value, 300)),
            format!("Git runs this command whenever the setting is used, with the rights of whoever runs git. Suspicious: {}.", reasons(&issues)),
        ));
    }
    for (key, value) in git_run_settings_of(entries) {
        let issues = analyze_user_command(&value, ctx.cfg);
        col.push(simple(
            max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium),
            "PERS-GIT-HOOK",
            format!("Git is set to run something: {key} in {path}"),
            path,
            &[format!("{key} = {value}")],
            format!("{path}\n{key} = {}", clip(&value, 300)),
            "With this setting git runs a program or hooks from another place whenever it is used. Some developer tools set it; so can someone who wants their code run.".into(),
        ));
    }
}

// ---------------------------------------------------------------- dpkg, pip, npm

/// Settings in a pip or npm configuration that change where packages come from or what runs. Tokens
/// and passwords are never returned.
pub fn package_settings(text: &str, npm: bool) -> Vec<(Severity, String)> {
    let usual = |url: &str| {
        let host = super::apt::host_of(url).unwrap_or_default();
        ["pypi.org", "files.pythonhosted.org", "pypi.python.org", "registry.npmjs.org", "www.piwheels.org"]
            .contains(&host.as_str())
    };
    let mut out = Vec::new();
    let mut key = String::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with(['#', ';', '[']) {
            continue;
        }
        // pip continues a value on indented lines
        let value = match trimmed.split_once('=') {
            Some((k, v)) if !line.starts_with(char::is_whitespace) => {
                key = k.trim().to_ascii_lowercase().replace('_', "-");
                v.trim()
            }
            _ if line.starts_with(char::is_whitespace) => trimmed,
            _ => continue,
        }
        .trim_matches('"');
        if value.is_empty() {
            continue;
        }
        let urls = value.split_whitespace().filter(|v| v.contains("://"));
        if !npm && ["index-url", "extra-index-url", "find-links"].contains(&key.as_str()) {
            out.extend(
                urls.filter(|u| !usual(u))
                    .map(|u| (Severity::Medium, format!("{key} = {}", crate::modules::common::without_credentials(u)))),
            );
        } else if !npm && key == "trusted-host" {
            out.push((Severity::Medium, format!("trusted-host = {value} (no certificate check)")));
        } else if npm && key == "registry" && !usual(value) {
            out.push((Severity::Medium, format!("registry = {}", crate::modules::common::without_credentials(value))));
        } else if npm && key.ends_with(":registry") && !usual(value) {
            out.push((Severity::Low, format!("{key} = {}", crate::modules::common::without_credentials(value))));
        } else if npm && ["script-shell", "onload-script", "init-module"].contains(&key.as_str()) {
            out.push((Severity::High, format!("{key} = {}", crate::modules::common::without_credentials(value))));
        } else if npm && key == "strict-ssl" && value == "false" {
            out.push((Severity::Medium, "strict-ssl = false (no certificate check)".into()));
        }
    }
    out
}

fn check_package_tools(ctx: &ScanCtx, col: &mut Collector, homes: &Homes, has_dpkg: bool) {
    let mut files: Vec<(String, bool, bool)> = vec![
        ("/etc/pip.conf".into(), false, true),
        ("/etc/xdg/pip/pip.conf".into(), false, true),
        ("/etc/npmrc".into(), true, true),
        ("/usr/etc/npmrc".into(), true, true),
        ("/usr/local/etc/npmrc".into(), true, true),
    ];
    for (_, _, home) in homes {
        files.push((format!("{home}/.pip/pip.conf"), false, false));
        files.push((format!("{home}/.config/pip/pip.conf"), false, false));
        files.push((format!("{home}/.npmrc"), true, false));
    }
    for (path, npm, system) in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if system {
            record(ctx, col, &path);
        }
        let found = package_settings(&text, npm);
        let Some(severity) = found.iter().map(|f| f.0).max() else { continue };
        let lines: Vec<String> = found.into_iter().map(|f| f.1).collect();
        col.push(
            Finding::new(severity, MODULE, "PERS-PKG-CONFIG", format!("{} is set to use other sources or run scripts: {path}", if npm { "npm" } else { "pip" }))
                .path(&path)
.evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description("Packages installed with this tool come from another server, skip the certificate check or run an extra script. Company and test setups do this; an attacker does it to slip in their own code.")
                // only the settings, never the lines that hold tokens
                .verify(Verify::cmd("grep -vi -E 'token|auth|password'").arg(&path)),
        );
    }
    let mut dpkg = vec!["/etc/dpkg/dpkg.cfg".to_string()];
    dpkg.extend(files_below(ctx, "/etc/dpkg/dpkg.cfg.d", 1));
    let owned = owned_paths(ctx.sys, &dpkg);
    for path in dpkg {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        let hooks: Vec<&str> = text
            .lines()
            .map(str::trim)
            .filter(|l| ["pre-invoke", "post-invoke", "status-logger"].iter().any(|k| l.starts_with(k)))
            .collect();
        if hooks.is_empty() {
            continue;
        }
        let issues: Vec<CmdIssue> = hooks
            .iter()
            .filter_map(|l| l.split_once([' ', '=']))
            .flat_map(|(_, c)| analyze_command(c, ctx.cfg))
            .collect();
        let severity = match max_severity(&issues) {
            Some(s) if s >= Severity::High => s,
            _ if has_dpkg && !owned.contains(&path) => Severity::Medium,
            _ => continue,
        };
        let about: Vec<String> = hooks.iter().map(|h| h.to_string()).collect();
        col.push(simple(
            severity,
            "PERS-DPKG-HOOK",
            format!("dpkg runs a command at every installation: {path}"),
            &path,
            &about,
            format!("{path}\n{}", clip(&hooks.join("\n"), 600)),
            "dpkg runs this as root whenever a package is installed or removed.".into(),
        ));
    }
}

// ---------------------------------------------------------------- initramfs

fn check_initramfs_sources(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    let local: Vec<String> = ["/etc/initramfs-tools/hooks", "/etc/initramfs-tools/scripts"]
        .iter()
        .flat_map(|d| files_below(ctx, d, 3))
        .collect();
    let shipped: Vec<String> = ["/usr/share/initramfs-tools/hooks", "/usr/share/initramfs-tools/scripts"]
        .iter()
        .flat_map(|d| files_below(ctx, d, 3))
        .collect();
    let all: Vec<String> = local.iter().chain(shipped.iter()).cloned().collect();
    let owned = owned_paths(ctx.sys, &all);
    for path in all {
        let is_local = path.starts_with("/etc/");
        if is_local {
            record(ctx, col, &path);
        }
        if owned.contains(&path) {
            continue;
        }
        let text = ctx.sys.read_string(&path).unwrap_or_default();
        let (issues, lines) = serious_lines(ctx, &text);
        let severity = match max_severity(&issues) {
            Some(s) => s,
            None if !has_dpkg => continue,
            None if is_local => Severity::Medium,
            None => Severity::High,
        };
        col.push(simple(
            severity,
            "PERS-INITRAMFS-HOOK",
            format!("Script added to the boot image that no package installed: {path}"),
            &path,
            &[lines.clone(), vec![content(&text)]].concat(),
            format!("{path}\n{}", clip(&lines.join("\n"), 600)),
            "Scripts here are built into the boot image (initramfs) and run as root before the system disk is even mounted. Disk unlocking and special hardware use this; so can a boot-level backdoor.".into(),
        ));
    }
}

/// Entries of a boot image (as `lsinitramfs` lists them) that no source on the system explains.
/// `exists` says whether a path exists on the system; `applets` are busybox's commands.
pub fn unknown_in_initramfs(entries: &[&str], exists: &dyn Fn(&str) -> bool, applets: &HashSet<String>) -> Vec<String> {
    let entries: Vec<&str> = entries.iter().map(|e| e.trim().trim_start_matches("./")).collect();
    let folders: HashSet<&str> = entries.iter().filter_map(|e| e.rsplit_once('/').map(|(d, _)| d)).collect();
    let mut out = BTreeSet::new();
    for entry in &entries {
        if entry.is_empty() || *entry == "." || folders.contains(entry) {
            continue;
        }
        let plain = entry.strip_prefix("usr/").unwrap_or(entry);
        let name = crate::procinfo::basename(entry);
        if let Some(script) = plain.strip_prefix("scripts/") {
            let known = name == "ORDER"
                || ["/usr/share/initramfs-tools/scripts", "/etc/initramfs-tools/scripts"]
                    .iter()
                    .any(|d| exists(&format!("{d}/{script}")));
            if !known {
                out.insert(entry.to_string());
            }
        } else if (plain.starts_with("bin/") || plain.starts_with("sbin/")) && !applets.is_empty() {
            let known = applets.contains(name)
                || ["/usr/bin", "/usr/sbin", "/usr/lib/klibc/bin", "/usr/lib/initramfs-tools/bin"]
                    .iter()
                    .any(|d| exists(&format!("{d}/{name}")));
            if !known {
                out.insert(entry.to_string());
            }
        } else if plain.starts_with("tmp/") || plain.starts_with("home/") || plain.starts_with("root/") {
            out.insert(entry.to_string());
        }
    }
    out.into_iter().collect()
}

/// Was a package installed or changed within two days of this time?
fn package_activity_near(log: &str, time: DateTime) -> Option<bool> {
    let times: Vec<DateTime> = log.lines().filter_map(|l| clock::parse_wall(l.get(..19)?)).collect();
    // an image older than the log cannot be judged by it
    if times.iter().min().map(|first| *first > time).unwrap_or(true) {
        return None;
    }
    Some(times.iter().any(|t| t.duration_since(time).as_hours().abs() <= 48))
}

fn check_boot_images(ctx: &ScanCtx, col: &mut Collector) {
    let mut images: Vec<(std::time::SystemTime, String)> = ctx
        .sys
        .dir_names("/boot")
        .into_iter()
        .filter(|n| n.starts_with("initrd.img-"))
        .filter_map(|n| {
            let path = format!("/boot/{n}");
            Some((ctx.sys.metadata(&path).ok()?.modified().ok()?, path))
        })
        .collect();
    images.sort_by_key(|i| std::cmp::Reverse(i.0));
    let log: String = ["/var/log/dpkg.log.1", "/var/log/dpkg.log"]
        .iter()
        .filter_map(|p| ctx.sys.read_string(p).ok())
        .collect::<Vec<_>>()
        .join("\n");
    for (modified, path) in &images {
        // a time outside the supported range cannot be compared with the log
        let Ok(time) = Timestamp::try_from(*modified).map(clock::wall) else { continue };
        if package_activity_near(&log, time) == Some(false) {
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-INITRAMFS-REBUILT", format!("Boot image changed without any package activity: {path}"))
                    .path(path)
.evidence(format!("{path} was written {}; /var/log/dpkg.log shows nothing within two days of that", time.strftime("%Y-%m-%d %H:%M")))
                    .about([format!("{path} sha256 {}", ctx.sys.sha256_real(&ctx.sys.path(path), 512 * 1024 * 1024).unwrap_or_else(|| "(content not checked)".into()))])
                    .description("The boot image is normally rebuilt when a kernel or a driver package is installed. Running update-initramfs by hand also does this; if nobody did, find out what changed it.")
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                    .verify("grep -E ' (install|upgrade|trigproc) ' /var/log/dpkg.log | tail -20"),
            );
        }
    }
    // listing the contents takes a few seconds per image: full scan only
    if !ctx.sys.is_live() || images.is_empty() {
        return;
    }
    if !ctx.deep_pid_scan || !ctx.privileged {
        col.note("The contents of the boot images are checked in a full scan as root");
        return;
    }
    let Some(lister) = crate::external_tools::find_binary("lsinitramfs") else {
        col.gap("lsinitramfs is missing – the contents of the boot images were not checked");
        return;
    };
    let applets: HashSet<String> = ["/usr/lib/initramfs-tools/bin/busybox", "/usr/bin/busybox"]
        .iter()
        .find_map(|b| {
            crate::external_tools::run_capture(std::path::Path::new(b), &["--list"], 20)
                .ok()
                .filter(|o| o.status == Some(0))
        })
        .map(|o| o.stdout.lines().map(|l| l.trim().to_string()).collect())
        .unwrap_or_default();
    for (_, path) in images.iter().take(2) {
        let listing = match crate::external_tools::run_capture(&lister, &[path], 120) {
            Ok(o) if o.status == Some(0) => o.stdout,
            _ => {
                col.note(format!("The contents of {path} could not be listed"));
                continue;
            }
        };
        let entries: Vec<&str> = listing.lines().collect();
        let unknown = unknown_in_initramfs(&entries, &|p| ctx.sys.exists(p), &applets);
        if !unknown.is_empty() {
            col.push(
                Finding::new(Severity::Medium, MODULE, "PERS-INITRAMFS-UNKNOWN", format!("Files in the boot image that the system does not explain: {path}"))
                    .evidence(clip(&unknown.join("\n"), 1500))
                    .about(unknown.iter().map(|u| format!("{path}: {u}")))
                    .description("These scripts or programs are inside the boot image but have no source on the system. A removed package can leave an old image like this; a file planted in the image runs before anything else. Rebuilding with update-initramfs -u removes foreign files, so keep a copy first.")
                    .verify(Verify::cmd("lsinitramfs").arg(path))
                    .verify(Verify::cmd("unmkinitramfs").arg(path).fixed("/root/initramfs-copy").comment("unpack a copy to look at")),
            );
        }
    }
}

pub fn check_hooks(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    check_generators(ctx, col, has_dpkg);
    check_dropins(ctx, col, homes, has_dpkg);
    check_binfmt(ctx, col, has_dpkg);
    check_git(ctx, col, homes);
    check_package_tools(ctx, col, homes, has_dpkg);
    check_initramfs_sources(ctx, col, has_dpkg);
    check_kernel_hooks(ctx, col, has_dpkg);
    check_boot_settings(ctx, col);
    check_quadlets(ctx, col, homes);
    check_boot_images(ctx, col);
    // saved firewall rules and boot loader settings are recorded in the baseline too
    for path in [
        "/etc/nftables.conf",
        "/etc/iptables/rules.v4",
        "/etc/iptables/rules.v6",
        "/etc/default/grub",
        "/etc/kernel/cmdline",
    ] {
        record(ctx, col, path);
    }
    for path in files_below(ctx, "/etc/default/grub.d", 1).into_iter().chain(files_below(ctx, "/etc/grub.d", 1)) {
        record(ctx, col, &path);
    }
    check_transient(ctx, col);
    check_environment_files(ctx, col, homes);
    record_native_hosts(ctx, col, homes);
}
