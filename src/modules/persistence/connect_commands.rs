//! Commands that connection programs run from their settings: SSH's `ProxyCommand`,
//! `LocalCommand` (when `PermitLocalCommand` allows it), `KnownHostsCommand` and `Match exec`;
//! wg-quick's `PreUp`, `PostUp`, `PreDown` and `PostDown`; OpenVPN's `up`, `down`, `route-up`,
//! `tls-verify`, `auth-user-pass-verify` and its other script options. Only commands that look like
//! a backdoor are told. The files hold keys: only the command lines are ever shown.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, analyze_user_command, capped, clip, max_severity, reasons, without_credentials, CmdIssue,
};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{verify_paths, Verdict};
use crate::verify::Verify;
use std::collections::HashSet;
use std::time::SystemTime;

/// The most that is read of one settings file; a larger file is cut and the cut is noted.
const FILE_BYTES: u64 = 1024 * 1024;
/// The most SSH files that are read for one person (their `config` and what it includes), and
/// for the system.
const SSH_FILES: usize = 64;
/// The most WireGuard or OpenVPN files that are read in one folder.
const VPN_FILES: usize = 500;

/// SSH options whose value is a command that ssh hands to the shell.
const SSH_COMMANDS: [&str; 3] = ["proxycommand", "localcommand", "knownhostscommand"];
/// wg-quick's options in `[Interface]` whose value is a command that bash runs as root.
const WIREGUARD_COMMANDS: [&str; 4] = ["preup", "postup", "predown", "postdown"];
/// OpenVPN's options whose first value is a command that it runs (as root, or as the user it
/// changes to) once `script-security 2` allows it.
const OPENVPN_COMMANDS: [&str; 11] = [
    "up",
    "down",
    "route-up",
    "route-pre-down",
    "ipchange",
    "tls-verify",
    "auth-user-pass-verify",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "tls-crypt-v2-verify",
];

/// A command found in a file: the line number, the line as shown and the command alone.
struct Command {
    line: usize,
    shown: String,
    command: String,
}

/// The words of a line as ssh and OpenVPN split them: blanks separate, `"…"` and `'…'` keep a
/// word together, and `\` keeps the next character.
fn words(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (None, ' ' | '\t') => {
                if started {
                    out.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
            (_, '\\') => {
                word.extend(chars.next());
                started = true;
            }
            (_, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if started {
        out.push(word);
    }
    out
}

/// An SSH line split into its keyword (lower case) and the rest: `Key value` or `Key=value`, the
/// keyword also in quotes (`"ProxyCommand" cmd`, as ssh reads it).
fn ssh_option(line: &str) -> Option<(String, &str)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    if let Some(quoted) = t.strip_prefix('"') {
        let (key, rest) = quoted.split_once('"')?;
        let rest = rest.trim_start_matches([' ', '\t']);
        let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
        return Some((key.to_ascii_lowercase(), rest));
    }
    let end = t.find([' ', '\t', '=']).unwrap_or(t.len());
    let (key, rest) = t.split_at(end);
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('=').unwrap_or(rest).trim();
    Some((key.to_ascii_lowercase(), rest))
}

/// Does this SSH file let `LocalCommand` run?
fn permits_local_command(text: &str) -> bool {
    // ssh takes `yes` and `true` in any case
    text.lines().filter_map(ssh_option).any(|(k, v)| {
        let v = v.trim_matches('"');
        k == "permitlocalcommand" && (v.eq_ignore_ascii_case("yes") || v.eq_ignore_ascii_case("true"))
    })
}

/// The commands of an SSH file. `LocalCommand` counts only when `local` is true.
fn ssh_commands(text: &str, local: bool) -> Vec<Command> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let Some((key, rest)) = ssh_option(raw) else { continue };
        let mut found = Vec::new();
        if SSH_COMMANDS.contains(&key.as_str()) && (key != "localcommand" || local) {
            if !rest.eq_ignore_ascii_case("none") && !rest.is_empty() {
                found.push(rest.to_string());
            }
        } else if key == "match" {
            let ws = words(rest);
            for pair in ws.windows(2) {
                if ["exec", "!exec"].contains(&pair[0].to_ascii_lowercase().as_str()) {
                    found.push(pair[1].clone());
                }
            }
            // `exec="cmd"`: the criterion and its command in one word
            for word in &ws {
                let lower = word.to_ascii_lowercase();
                if lower.starts_with("exec=") || lower.starts_with("!exec=") {
                    let command = &word[word.find('=').map_or(word.len(), |at| at + 1)..];
                    if !command.is_empty() {
                        found.push(command.to_string());
                    }
                }
            }
        }
        out.extend(found.into_iter().map(|command| Command { line: i + 1, shown: raw.trim().to_string(), command }));
    }
    out
}

/// The files that an SSH file includes, by `Include`: relative names are read in `base`, and `*`
/// and `?` are expanded in the file's name.
fn ssh_includes(ctx: &ScanCtx, text: &str, base: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    for (key, rest) in text.lines().filter_map(ssh_option) {
        if key != "include" {
            continue;
        }
        for name in words(rest) {
            let name = match name.strip_prefix("~/") {
                Some(r) if !home.is_empty() => format!("{home}/{r}"),
                _ if name.starts_with('/') => name,
                _ => format!("{base}/{name}"),
            };
            let Some((dir, file)) = name.rsplit_once('/') else { continue };
            if file.contains(['*', '?']) {
                let mut names: Vec<String> = ctx.sys.dir_names(dir).into_iter().filter(|n| wildcard(file, n)).collect();
                names.sort();
                out.extend(names.into_iter().map(|n| format!("{dir}/{n}")));
            } else {
                out.push(name);
            }
        }
    }
    out
}

/// `*` and `?` as ssh matches file names.
fn wildcard(pattern: &str, name: &str) -> bool {
    let p: Vec<char> = pattern.chars().collect();
    let n: Vec<char> = name.chars().collect();
    !name.starts_with('.') && crate::config::wildcard_match(&p, &n, Some('?'))
}

/// The commands of a wg-quick file: `#` starts a comment anywhere on a line, as wg-quick reads it,
/// and only `[Interface]` holds commands.
fn wireguard_commands(text: &str) -> Vec<Command> {
    let mut out = Vec::new();
    let mut interface = false;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.starts_with('[') {
            interface = line.eq_ignore_ascii_case("[interface]");
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let key = key.trim().to_ascii_lowercase();
        if interface && WIREGUARD_COMMANDS.contains(&key.as_str()) && !value.trim().is_empty() {
            out.push(Command { line: i + 1, shown: line.to_string(), command: value.trim().to_string() });
        }
    }
    out
}

/// The commands of an OpenVPN file. What stands between `<key>` and `</key>` (and the other
/// inline blocks) is a key or a certificate: it is skipped and never shown.
fn openvpn_commands(text: &str) -> Vec<Command> {
    let mut out = Vec::new();
    let mut inside: Option<String> = None;
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if let Some(tag) = &inside {
            if line == format!("</{tag}>") {
                inside = None;
            }
            continue;
        }
        if let Some(tag) = line.strip_prefix('<').and_then(|t| t.strip_suffix('>')) {
            if !tag.starts_with('/') {
                inside = Some(tag.to_string());
            }
            continue;
        }
        if line.starts_with(['#', ';']) {
            continue;
        }
        let ws = words(line.strip_prefix("--").unwrap_or(line));
        let Some((option, values)) = ws.split_first() else { continue };
        if OPENVPN_COMMANDS.contains(&option.as_str()) {
            if let Some(command) = values.first().filter(|c| !c.is_empty()) {
                out.push(Command { line: i + 1, shown: line.to_string(), command: command.clone() });
            }
        }
    }
    out
}

/// The commands an SSH, wg-quick or OpenVPN settings file runs, by where it is: (the line, the
/// command). `None` for any other file.
pub(crate) fn connect_file_commands(file: &str, text: &str) -> Option<Vec<(String, String)>> {
    let ssh =
        file == "/etc/ssh/ssh_config" || file.starts_with("/etc/ssh/ssh_config.d/") || file.ends_with("/.ssh/config");
    let found = if ssh {
        ssh_commands(text, permits_local_command(text))
    } else if file == "/etc/ssh/sshd_config" || file.starts_with("/etc/ssh/sshd_config.d/") {
        // sshd's ForceCommand runs at every login it applies to, as the user who logs in
        return Some(
            text.lines()
                .map(str::trim)
                .filter_map(|line| {
                    let (key, value) = line.split_once(|c: char| c.is_whitespace() || c == '=')?;
                    let value = value.trim_start_matches(|c: char| c.is_whitespace() || c == '=').trim();
                    (key.eq_ignore_ascii_case("forcecommand") && !value.is_empty() && value != "none")
                        .then(|| (line.to_string(), value.to_string()))
                })
                .collect(),
        );
    } else if file.starts_with("/etc/wireguard/") && file.ends_with(".conf") {
        wireguard_commands(text)
    } else if file.starts_with("/etc/openvpn/") && (file.ends_with(".conf") || file.ends_with(".ovpn")) {
        openvpn_commands(text)
    } else {
        return None;
    };
    Some(found.into_iter().map(|c| (c.shown, c.command)).collect())
}

/// What is wrong with the commands, and the lines that hold the wrong ones.
fn judge(commands: &[Command], own: bool, ctx: &ScanCtx) -> (Vec<CmdIssue>, Vec<String>) {
    let mut issues: Vec<CmdIssue> = Vec::new();
    let mut lines = Vec::new();
    for c in commands {
        let found = if own { analyze_user_command(&c.command, ctx.cfg) } else { analyze_command(&c.command, ctx.cfg) };
        let found: Vec<CmdIssue> = found.into_iter().filter(|i| i.severity >= Severity::High).collect();
        if found.is_empty() {
            continue;
        }
        lines.push(format!("{}: {}", c.line, without_credentials(&clip(&c.shown, 300))));
        for i in found {
            if !issues.contains(&i) {
                issues.push(i);
            }
        }
    }
    (issues, lines)
}

/// One settings file: which program reads it, how its commands are read, and the `grep` that
/// shows only the command lines.
struct Settings {
    path: String,
    program: &'static str,
    commands: Vec<Command>,
    own: bool,
    pattern: &'static str,
}

/// SSH's files for one person (`home` set) or for the system: the first file and all it includes.
fn ssh_files(ctx: &ScanCtx, first: Vec<String>, base: &str, home: &str) -> Vec<(String, String)> {
    let mut queue = first;
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let what = if home.is_empty() { "SSH settings".to_string() } else { format!("SSH settings for {home}") };
    let mut left = capped(ctx.sys, std::iter::repeat(()), SSH_FILES, what);
    while let Some(path) = queue.pop() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        if left.next().is_none() {
            break;
        }
        let mut more = ssh_includes(ctx, &text, base, home);
        more.reverse();
        queue.extend(more);
        out.push((path, text));
    }
    out
}

/// The files in an OpenVPN or WireGuard folder whose name ends in one of `endings`.
fn vpn_files(ctx: &ScanCtx, dir: &str, endings: &[&str]) -> Vec<String> {
    let mut names: Vec<String> =
        ctx.sys.dir_names(dir).into_iter().filter(|n| endings.iter().any(|e| n.ends_with(e))).collect();
    names.sort();
    capped(ctx.sys, names.into_iter(), VPN_FILES, dir.to_string()).map(|n| format!("{dir}/{n}")).collect()
}

pub(crate) fn check_connect_commands(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    const SSH_PATTERN: &str = "^[[:space:]]*(proxycommand|localcommand|knownhostscommand|match)";
    const WG_PATTERN: &str = "^[[:space:]]*(preup|postup|predown|postdown)[[:space:]]*=";
    const VPN_PATTERN: &str = "^[[:space:]]*(--)?(up|down|route-up|route-pre-down|ipchange|tls-verify|auth-user-pass-verify|client-connect|client-disconnect|learn-address|tls-crypt-v2-verify)[[:space:]]";
    let mut first = vec!["/etc/ssh/ssh_config".to_string()];
    first.extend(vpn_files(ctx, "/etc/ssh/ssh_config.d", &[".conf"]));
    first.reverse();
    let system = ssh_files(ctx, first, "/etc/ssh", "");
    let system_local = system.iter().any(|(_, t)| permits_local_command(t));
    let mut all: Vec<Settings> = Vec::new();
    for (path, text) in &system {
        let commands = ssh_commands(text, system_local);
        all.push(Settings { path: path.clone(), program: "ssh", commands, own: false, pattern: SSH_PATTERN });
    }
    for (_, _, home) in homes {
        let files = ssh_files(ctx, vec![format!("{home}/.ssh/config")], &format!("{home}/.ssh"), home);
        let local = system_local || files.iter().any(|(_, t)| permits_local_command(t));
        for (path, text) in files {
            let commands = ssh_commands(&text, local);
            all.push(Settings { path, program: "ssh", commands, own: true, pattern: SSH_PATTERN });
        }
    }
    for path in vpn_files(ctx, "/etc/wireguard", &[".conf"]) {
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        let commands = wireguard_commands(&text);
        all.push(Settings { path, program: "wg-quick", commands, own: false, pattern: WG_PATTERN });
    }
    for dir in ["/etc/openvpn", "/etc/openvpn/client", "/etc/openvpn/server"] {
        for path in vpn_files(ctx, dir, &[".conf", ".ovpn"]) {
            let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
            let commands = openvpn_commands(&text);
            all.push(Settings { path, program: "OpenVPN", commands, own: false, pattern: VPN_PATTERN });
        }
    }
    for s in &all {
        record(ctx, col, &s.path);
    }
    let paths: Vec<String> = all.iter().map(|s| s.path.clone()).collect();
    let verdicts = verify_paths(ctx.sys, &paths, SystemTime::UNIX_EPOCH);
    for s in all {
        // a file that a package ships unchanged is the package's own settings
        if matches!(verdicts.get(&s.path), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })) {
            continue;
        }
        let (issues, lines) = judge(&s.commands, s.own, ctx);
        let Some(severity) = max_severity(&issues) else { continue };
        let path = &s.path;
        col.push(
            Finding::new(severity, MODULE, "PERS-CONNECT-COMMAND", format!("Suspicious command in the {} settings: {path}", s.program))
                .evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
                .about(lines.iter().map(|l| format!("{path}:{l}")))
                .path(path)
                .description(format!(
                    "{} runs this command each time it connects (or for wg-quick and OpenVPN, as root when the tunnel comes up or goes down). A backdoor placed here runs again with every connection. Suspicious: {}. Only the command lines are shown: the file can hold keys.",
                    s.program,
                    reasons(&issues)
                ))
                .verify(Verify::cmd("grep -n -i -E --").arg(s.pattern).arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::wildcard;

    #[test]
    fn twenty_stars_against_255_characters_take_under_a_millisecond() {
        let name = "a".repeat(255);
        let pattern = "*a".repeat(20) + "b";
        assert!(!wildcard(&pattern, &name));
        // the least of three runs: one run may be slowed by another program
        let took = (0..3)
            .map(|_| {
                let started = std::time::Instant::now();
                wildcard(&pattern, &name);
                started.elapsed()
            })
            .min()
            .unwrap_or_default();
        assert!(took < std::time::Duration::from_millis(1), "{took:?}");
        assert!(wildcard("*.conf", "x.conf"));
        assert!(wildcard("a?c*", "abcdef"));
        assert!(!wildcard("a?c", "ac"));
        assert!(!wildcard("*", ".hidden"));
        assert!(wildcard("*a*", "banana"));
        assert!(!wildcard("*x*", "banana"));
    }
}
