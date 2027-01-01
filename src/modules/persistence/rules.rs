//! Machine-wide hooks that also matter on servers: network and sleep scripts, and polkit rules.
//! The script helpers are shared with the desktop_session module.

use super::{check_perms, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, analyze_user_command, capped, clip, max_severity, reasons, CmdIssue};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;

/// Folders (and single files) with scripts that the system runs as root on network changes, on
/// sleep and on other events: NetworkManager's, systemd's, ifupdown's, ppp's, dhclient's,
/// dhcpcd's and resolvconf's; ca-certificates' after an update, libvirt's when a machine starts,
/// needrestart's (its settings are Perl), certbot's at a renewal, and bash's completions, which
/// every bash that completes a command reads. networkd-dispatcher's are found by name in its
/// folder ([`machine_dirs`]).
const MACHINE_DIRS: [&str; 29] = [
    "/etc/NetworkManager/dispatcher.d",
    "/etc/systemd/system-sleep",
    "/usr/lib/systemd/system-sleep",
    "/etc/network/if-pre-up.d",
    "/etc/network/if-up.d",
    "/etc/network/if-down.d",
    "/etc/network/if-post-down.d",
    "/etc/ppp/ip-pre-up.d",
    "/etc/ppp/ip-up.d",
    "/etc/ppp/ip-down.d",
    "/etc/ppp/ipv6-up.d",
    "/etc/ppp/ipv6-down.d",
    "/etc/ppp/auth-up.d",
    "/etc/ppp/auth-down.d",
    "/etc/dhcp/dhclient-enter-hooks.d",
    "/etc/dhcp/dhclient-exit-hooks.d",
    "/etc/resolvconf/update.d",
    "/etc/resolvconf/update-libc.d",
    "/etc/dhcpcd.enter-hook",
    "/etc/dhcpcd.exit-hook",
    "/etc/ca-certificates/update.d",
    "/etc/libvirt/hooks",
    "/etc/needrestart/needrestart.conf",
    "/etc/needrestart/conf.d",
    "/etc/needrestart/hook.d",
    "/etc/needrestart/notify.d",
    "/etc/needrestart/restart.d",
    "/etc/letsencrypt/renewal-hooks",
    "/etc/bash_completion.d",
];

/// The commands that settings files give to run as root on an event: `action=` of acpid's events,
/// `PROGRAM` of mdadm's settings (any case, shortened to three letters or more), and `-M exec` of
/// smartd's (a `\` at the end continues the line): (file, line, command).
fn event_commands(ctx: &ScanCtx) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let events = ctx.sys.dir_names("/etc/acpi/events");
    for name in capped(ctx.sys, events.into_iter(), 500, "/etc/acpi/events") {
        let path = format!("/etc/acpi/events/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("action") && !value.trim().is_empty() {
                    out.push((path.clone(), line.to_string(), value.trim().to_string()));
                }
            }
        }
    }
    if let Ok(text) = ctx.sys.read_string("/etc/mdadm/mdadm.conf") {
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
            let word = word.to_ascii_uppercase();
            if word.len() >= 3 && "PROGRAM".starts_with(&word) && !rest.trim().is_empty() {
                out.push(("/etc/mdadm/mdadm.conf".into(), line.to_string(), rest.trim().to_string()));
            }
        }
    }
    if let Ok(text) = ctx.sys.read_string("/etc/smartd.conf") {
        let joined = text.replace("\\\n", " ");
        for line in joined.lines().map(str::trim).filter(|l| !l.starts_with('#')) {
            let words: Vec<&str> = line.split_whitespace().collect();
            for pair in words.windows(3).filter(|w| w[0] == "-M" && w[1] == "exec") {
                let program = pair[2].trim_matches('"');
                out.push(("/etc/smartd.conf".into(), line.to_string(), program.to_string()));
            }
        }
    }
    out
}

/// [`event_commands`] that are suspicious; the files are recorded.
fn check_event_commands(ctx: &ScanCtx, col: &mut Collector) {
    for path in ["/etc/mdadm/mdadm.conf", "/etc/smartd.conf"] {
        record(ctx, col, path);
    }
    for name in ctx.sys.dir_names("/etc/acpi/events") {
        record(ctx, col, &format!("/etc/acpi/events/{name}"));
    }
    let mut by_file: std::collections::BTreeMap<String, (Vec<CmdIssue>, Vec<String>)> = Default::default();
    for (path, line, command) in event_commands(ctx) {
        let found: Vec<CmdIssue> =
            analyze_command(&command, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
        if found.is_empty() {
            continue;
        }
        let entry = by_file.entry(path).or_default();
        entry.1.push(line);
        for i in found {
            if !entry.0.contains(&i) {
                entry.0.push(i);
            }
        }
    }
    for (path, (issues, lines)) in by_file {
        let Some(severity) = max_severity(&issues) else { continue };
        col.push(
            session_finding(
                severity,
                format!("Suspicious command run on an event: {path}"),
                format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                format!(
                    "The system runs this command as root when the event happens (a button, a disk failure, a warning of a disk). Suspicious: {}.",
                    reasons(&issues)
                ),
                &path,
            )
            .about(lines.iter().map(|l| format!("{path}: {l}"))),
        );
    }
}

/// [`MACHINE_DIRS`] and networkd-dispatcher's folders, one per state (`routable.d`, `off.d` …).
fn machine_dirs(ctx: &ScanCtx) -> Vec<String> {
    let mut out: Vec<String> = MACHINE_DIRS.map(String::from).to_vec();
    for name in ctx.sys.dir_names("/etc/networkd-dispatcher").into_iter().filter(|n| n.ends_with(".d")) {
        out.push(format!("/etc/networkd-dispatcher/{name}"));
    }
    out
}

/// The commands that ifupdown runs as root from `/etc/network/interfaces` and the files of
/// `interfaces.d`: `up`, `pre-up`, `post-up`, `down`, `pre-down` and `post-down` (`\` continues a
/// line), with the line number each began on and the line as it stands.
fn interface_commands(text: &str) -> Vec<(usize, String, String)> {
    const RUN: [&str; 6] = ["pre-up", "up", "post-up", "pre-down", "down", "post-down"];
    let mut joined: Vec<(usize, String)> = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut line) = pending.take().unwrap_or((i + 1, String::new()));
        match raw.trim_end().strip_suffix('\\') {
            Some(before) => {
                line.push_str(before);
                pending = Some((start, line));
            }
            None => {
                line.push_str(raw);
                joined.push((start, line));
            }
        }
    }
    joined.extend(pending);
    // a `mapping` stanza's `script` runs too (until the next stanza begins)
    let mut mapping = false;
    joined
        .into_iter()
        .filter_map(|(lineno, line)| {
            let t = line.trim();
            let (word, command) = t.split_once(char::is_whitespace).unwrap_or((t, ""));
            if STANZAS.contains(&word) || word.starts_with("allow-") {
                mapping = word == "mapping";
            }
            let runs = RUN.contains(&word) || (mapping && word == "script");
            (runs && !t.starts_with('#') && !command.trim().is_empty())
                .then(|| (lineno, t.to_string(), command.trim().to_string()))
        })
        .collect()
}

/// The words that begin a stanza of `/etc/network/interfaces` (and `allow-*`).
const STANZAS: [&str; 8] =
    ["iface", "mapping", "auto", "source", "source-directory", "rename", "no-auto-down", "no-scripts"];

/// The files a file of interfaces settings takes in: `source` (one or more paths, each of which
/// may hold `*`, `?` and `[…]` in any part, as ifupdown expands them) and `source-directory` (the files of a folder whose names are letters, digits,
/// `_` and `-`, as run-parts takes them). A relative path is beside the file.
fn interface_sources(ctx: &ScanCtx, path: &str, text: &str) -> Vec<String> {
    let dir = path.rsplit_once('/').map_or("", |(d, _)| d);
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let (word, rest) = line.split_once(char::is_whitespace).unwrap_or((line, ""));
        let rest = rest.trim();
        if rest.is_empty() || !matches!(word, "source" | "source-directory") {
            continue;
        }
        if word == "source-directory" {
            let target = if rest.starts_with('/') { rest.to_string() } else { format!("{dir}/{rest}") };
            let mut names: Vec<String> = ctx
                .sys
                .dir_names(&target)
                .into_iter()
                .filter(|n| n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .collect();
            names.sort();
            out.extend(names.into_iter().map(|n| format!("{target}/{n}")));
            continue;
        }
        // `source` is expanded as the shell expands words: each path, a wildcard in any part
        for path in rest.split_whitespace() {
            let target = if path.starts_with('/') { path.to_string() } else { format!("{dir}/{path}") };
            out.extend(expanded(ctx, &target));
        }
    }
    out
}

/// The files a path with `*`, `?` or `[…]` in any of its parts names, as glob(3) finds them (a
/// hidden name only for a part that starts with `.`), sorted; a path without one as it is.
fn expanded(ctx: &ScanCtx, pattern: &str) -> Vec<String> {
    if !pattern.contains(['*', '?', '[']) {
        return vec![pattern.to_string()];
    }
    let mut found = vec![String::new()];
    for part in pattern.split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        for base in &found {
            if part.contains(['*', '?', '[']) {
                let mut names: Vec<String> = ctx
                    .sys
                    .dir_names(if base.is_empty() { "/" } else { base.as_str() })
                    .into_iter()
                    .filter(|name| super::ssh::glob_name_matches(part, name))
                    .collect();
                names.sort();
                next.extend(names.into_iter().map(|name| format!("{base}/{name}")));
            } else {
                next.push(format!("{base}/{part}"));
            }
            if next.len() > INTERFACE_FILES {
                break;
            }
        }
        found = next;
    }
    found
}

/// The most files of interfaces settings read, with what they take in.
const INTERFACE_FILES: usize = 200;

/// The commands ifupdown runs from this file, if it is `/etc/network/interfaces` or one of
/// `interfaces.d`: (the line, the command).
pub(crate) fn interfaces_file_commands(file: &str, text: &str) -> Option<Vec<(String, String)>> {
    let interfaces = file == "/etc/network/interfaces" || file.starts_with("/etc/network/interfaces.d/");
    interfaces.then(|| interface_commands(text).into_iter().map(|(_, shown, command)| (shown, command)).collect())
}

/// The commands of `/etc/network/interfaces` and `interfaces.d` that look like a backdoor.
fn check_interfaces(ctx: &ScanCtx, col: &mut Collector) {
    let mut files = vec!["/etc/network/interfaces".to_string()];
    files.extend(
        ctx.sys.dir_names("/etc/network/interfaces.d").into_iter().map(|n| format!("/etc/network/interfaces.d/{n}")),
    );
    // the files in order, then what each takes in; each once
    let mut queue: std::collections::VecDeque<(String, bool)> = files.into_iter().map(|f| (f, true)).collect();
    let mut seen = std::collections::BTreeSet::new();
    while let Some((path, own)) = queue.pop_front() {
        if !seen.insert(super::system::walked(ctx, &path)) {
            continue;
        }
        if seen.len() > INTERFACE_FILES {
            col.note(format!(
                "The network interfaces settings take in more than {INTERFACE_FILES} files; the scanner read the first {INTERFACE_FILES}."
            ));
            break;
        }
        let Ok(text) = ctx.sys.read_string_max(&path, 1024 * 1024) else { continue };
        // interfaces and interfaces.d are recorded; a file they take in from elsewhere is only read
        if own {
            record(ctx, col, &path);
        }
        queue.extend(interface_sources(ctx, &path, &text).into_iter().map(|f| (f, false)));
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut lines = Vec::new();
        for (lineno, line, command) in interface_commands(&text) {
            let mut found: Vec<CmdIssue> =
                analyze_command(&command, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
            // a mapping script is a program of its own: what it holds is judged too
            if line.starts_with("script") {
                let script = command.split_whitespace().next().unwrap_or("");
                if let Ok(body) = ctx.sys.read_string_max(script, 1024 * 1024) {
                    found.extend(script_issues(ctx, &body, false).0);
                }
            }
            if found.is_empty() {
                continue;
            }
            lines.push(format!("{lineno}: {line}"));
            for i in found {
                if !issues.contains(&i) {
                    issues.push(i);
                }
            }
        }
        let Some(severity) = max_severity(&issues) else { continue };
        col.push(
            session_finding(
                severity,
                format!("Suspicious command in the network settings: {path}"),
                format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                format!(
                    "ifupdown runs this command as root each time the interface comes up or goes down. Suspicious: {}.",
                    reasons(&issues)
                ),
                &path,
            )
            .path(&path)
            .about(lines.iter().map(|l| format!("{path}:{l}"))),
        );
    }
}

/// The files at or below a path.
pub(crate) fn files_at(ctx: &ScanCtx, path: &str) -> Vec<String> {
    if !ctx.sys.may_read(path) {
        return Vec::new();
    }
    let walk =
        ctx.sys.walk(&ctx.sys.path(path)).max_depth(3).filter_map(|e| e.ok()).filter(|e| !e.file_type().is_dir());
    let mut out: Vec<String> = capped(ctx.sys, walk, 500, path).map(|e| ctx.sys.display(e.path())).collect();
    out.sort();
    out
}

/// Serious problems on any non-comment line of a script: (problems, lines).
pub(crate) fn script_issues(ctx: &ScanCtx, text: &str, in_home: bool) -> (Vec<CmdIssue>, Vec<String>) {
    let mut issues: Vec<CmdIssue> = Vec::new();
    let mut lines = Vec::new();
    // the lines as the shell reads them: `curl … |` and `sh` on the next line are one command
    let all: Vec<&str> = text.lines().collect();
    for line in crate::modules::common::joined_lines(&all).iter().filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let line = line.as_str();
        let found = if in_home { analyze_user_command(line, ctx.cfg) } else { analyze_command(line, ctx.cfg) };
        let found: Vec<CmdIssue> = found.into_iter().filter(|i| i.severity >= Severity::High).collect();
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

pub(crate) fn session_finding(
    severity: Severity,
    title: String,
    evidence: String,
    description: String,
    path: &str,
) -> Finding {
    Finding::new(severity, MODULE, "PERS-SESSION-SCRIPT", title)
        .evidence(evidence)
        .description(description)
        .verify(Verify::cmd("cat").arg(path))
        .verify(Verify::cmd("dpkg -S").arg(path))
}

/// Scripts in system folders that run automatically: suspicious ones, and ones from no package.
pub(crate) fn check_system_scripts(ctx: &ScanCtx, col: &mut Collector, places: &[&str], has_dpkg: bool) {
    let system: Vec<String> = places.iter().flat_map(|d| files_at(ctx, d)).collect();
    let owned = owned_paths(ctx.sys, &system);
    for path in system {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-SESSION-PERMS", "Session script");
        let (issues, lines) = script_issues(ctx, &text, false);
        if let Some(severity) = max_severity(&issues) {
            // package scripts are checked against their package elsewhere; show only clear backdoors
            if !owned.contains(&path) || severity == Severity::Critical {
                col.push(
                    session_finding(
                        severity,
                        format!("Suspicious command in a session script: {path}"),
                        format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                        format!(
                            "The system runs this script by itself at login, sleep, network changes or another event. Suspicious: {}.",
                            reasons(&issues)
                        ),
                        &path,
                    )
                    .about(lines.iter().map(|l| format!("{path}: {l}"))),
                );
            }
        } else if has_dpkg && !owned.contains(&path) {
            col.push(session_finding(
                Severity::Low,
                format!("Session script that no package installed: {path}"),
                path.clone(),
                "The system runs this script by itself, and it was not installed by a package. Check that you or an administrator added it.".into(),
                &path,
            )
            .about([format!("{path} content {}", crate::finding::fingerprint(&text))]));
        }
    }
}

/// The code of a polkit rule without its comments, and whether a block comment was never closed.
/// Read as JavaScript reads it, as far as comments go: `//` to the end of the line and `/* */`
/// are comments, except inside a string (`'…'`, `"…"`, or a template string `…`), where a `\`
/// takes the next character as it is. Strings are kept, so that what they say is judged.
fn without_comments(text: &str) -> (String, bool) {
    enum State {
        Code,
        Line,
        Block,
        Str(char),
    }
    let (mut code, mut state) = (String::new(), State::Code);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match state {
            State::Code => match (c, chars.peek()) {
                ('/', Some('/')) => {
                    chars.next();
                    state = State::Line;
                }
                ('/', Some('*')) => {
                    chars.next();
                    // a comment separates words as white space does
                    code.push(' ');
                    state = State::Block;
                }
                ('\'' | '"' | '`', _) => {
                    code.push(c);
                    state = State::Str(c);
                }
                _ => code.push(c),
            },
            State::Line => {
                if c == '\n' {
                    code.push('\n');
                    state = State::Code;
                }
            }
            State::Block => {
                if c == '*' && chars.peek() == Some(&'/') {
                    chars.next();
                    state = State::Code;
                }
            }
            State::Str(quote) => {
                code.push(c);
                if c == '\\' {
                    if let Some(next) = chars.next() {
                        code.push(next);
                    }
                } else if c == quote {
                    state = State::Code;
                }
            }
        }
    }
    (code, matches!(state, State::Block))
}

/// Does the code answer YES: `polkit.Result.YES` (also `polkit.Result["YES"]` or with single
/// quotes), or `return "yes"` / `return 'yes'`?
fn answers_yes(code: &str) -> bool {
    let compact: String = code.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("polkit.Result.YES")
        || ["polkit.Result[\"YES\"]", "polkit.Result['YES']"].iter().any(|p| compact.contains(p))
        || ["return\"yes\"", "return'yes'"].iter().any(|p| compact.contains(p))
}

/// What a polkit rule does that is worth knowing: (severity, reason). `None` for harmless rules.
pub fn judge_polkit_rule(text: &str) -> Option<(Severity, &'static str)> {
    // comments are left out, so that an explanation does not count as code
    let (code, unclosed) = without_comments(text);
    let judged = if code.contains("polkit.spawn(") {
        Some((Severity::High, "runs a program when someone asks for permission"))
    } else if answers_yes(&code) {
        let limits_action = code.contains("action.id") || code.contains("action.lookup");
        let limits_who = code.contains("subject.");
        Some(match (limits_action, limits_who) {
            (false, false) => (Severity::Critical, "lets everyone do everything without a password"),
            (false, true) => (Severity::High, "lets a user or group do every administrator action without a password"),
            _ => (Severity::Medium, "allows some administrator actions without a password"),
        })
    } else {
        code.contains("addAdminRule").then_some((Severity::Medium, "changes who counts as administrator"))
    };
    // a comment that is never closed hides the rest of the file from the judging, and from nobody
    // else: that is something to look at, whatever else the file says
    match (judged, unclosed) {
        (None, true) => {
            Some((Severity::Medium, "has a comment that is never closed, which hides the rest of the file"))
        }
        (judged, _) => judged,
    }
}

fn check_polkit(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)], has_dpkg: bool) {
    let files: Vec<String> =
        ["/etc/polkit-1", "/usr/local/share/polkit-1", "/run/polkit-1"].iter().flat_map(|d| files_at(ctx, d)).collect();
    let owned = owned_paths(ctx.sys, &files);
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-POLKIT-PERMS", "polkit file");
        if owned.contains(&path) {
            continue;
        }
        let judged = if path.ends_with(".rules") {
            judge_polkit_rule(&text)
        } else if path.ends_with(".pkla")
            && text.lines().any(|l| l.trim().starts_with("Result") && l.trim().ends_with("=yes"))
        {
            Some((Severity::Medium, "allows actions without a password"))
        } else {
            None
        };
        let (severity, why) = match judged {
            Some(found) => found,
            None if has_dpkg && (path.ends_with(".rules") || path.ends_with(".policy")) => {
                (Severity::Low, "is a local rule that no package installed")
            }
            None => continue,
        };
        col.push(
            Finding::new(severity, MODULE, "PERS-POLKIT", format!("polkit rule to check: {path}"))
                .path(&path)
.evidence(format!("{path}: {why}\n{}", clip(text.trim(), 600)))
                .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                .description(format!("polkit decides who may do administrator tasks from the desktop. This rule {why}. Attackers add such rules to get root back without a password."))
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("dpkg -S").arg(&path)),
        );
    }
    for (_, _, home) in homes {
        for place in [".local/share/polkit-1", ".config/polkit-1"] {
            let found = files_at(ctx, &format!("{home}/{place}"));
            if found.is_empty() {
                continue;
            }
            for path in &found {
                record(ctx, col, path);
            }
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-POLKIT", format!("polkit files in a home folder: {home}/{place}"))
                    .evidence(clip(&found.join("\n"), 600))
                    .about(&found)
                    .description("polkit does not read rules from home folders, so these have no effect there. Something put them there anyway; check what.")
                    .verify(Verify::cmd("ls -laR").arg(format!("{home}/{place}"))),
            );
        }
    }
}

pub(crate) fn check_machine_rules(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let dirs = machine_dirs(ctx);
    check_system_scripts(ctx, col, &dirs.iter().map(String::as_str).collect::<Vec<_>>(), has_dpkg);
    check_interfaces(ctx, col);
    check_event_commands(ctx, col);
    check_polkit(ctx, col, homes, has_dpkg);
}
