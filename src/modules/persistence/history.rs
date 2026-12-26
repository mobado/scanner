//! Shell command histories: commands an intruder typically types. Only the matching lines are shown;
//! nothing else from a history is stored or reported.

use super::MODULE;
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, clip_id, makes_root_account, programs_and_arguments, MINER_REASON};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

const FILES: [&str; 4] = [".bash_history", ".zsh_history", ".sh_history", ".local/share/fish/fish_history"];
/// Only the end of a very large history is read.
const HISTORY_READ: u64 = 4 * 1024 * 1024;
const SHOWN: usize = 15;
/// The most commands of one history that a finding lists (worst first, newest first among equals);
/// it counts them all and says how many it does not list.
const LISTED: usize = 500;

/// The command part of a history line (zsh writes ": time:0;command", fish "- cmd: command").
fn command_of(line: &str) -> Option<&str> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') || line.starts_with("when:") || line.starts_with("paths:") {
        return None;
    }
    if let Some(cmd) = line.strip_prefix("- cmd: ") {
        return Some(cmd);
    }
    if line.starts_with(": ") {
        return line.split_once(';').map(|(_, c)| c);
    }
    Some(line)
}

/// Commands that only search for text must not match what they search for.
const SEARCHES: [&str; 8] = ["grep", "egrep", "fgrep", "rg", "ag", "man", "apt", "apt-cache"];

/// The commands of a line, split where the shell runs one after another (`;`, `&&`, `||`, a new
/// line), outside quotes and parentheses; a pipeline stays one command.
fn commands_in(line: &str) -> Vec<&str> {
    let bytes = line.as_bytes();
    let (mut out, mut start, mut depth, mut quote) = (Vec::new(), 0, 0usize, None::<u8>);
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(b'"') if b == b'\\' => i += 1,
            Some(_) => {}
            None => match b {
                b'\\' => i += 1,
                b'\'' | b'"' => quote = Some(b),
                b'(' => depth += 1,
                b')' => depth = depth.saturating_sub(1),
                b';' | b'\n' if depth == 0 => {
                    out.push(&line[start..i]);
                    start = i + 1;
                }
                b'&' | b'|' if depth == 0 && bytes.get(i + 1) == Some(&b) => {
                    out.push(&line[start..i]);
                    i += 1;
                    start = i + 1;
                }
                // a lone `&` runs the command before it in the background; in `2>&1`, `>&2`,
                // `<&0`, `&>file` and `|&` it is part of a redirection
                b'&' if depth == 0
                    && !matches!(i.checked_sub(1).map(|p| bytes[p]), Some(b'>' | b'<' | b'|'))
                    && bytes.get(i + 1) != Some(&b'>') =>
                {
                    out.push(&line[start..i]);
                    start = i + 1;
                }
                _ => {}
            },
        }
        i += 1;
    }
    out.push(&line[start.min(line.len())..]);
    out
}

/// Whether one command only searches for text (and so must not match what it searches for).
fn only_searches(command: &str) -> bool {
    let lower = command.to_lowercase();
    let first = lower.split_whitespace().find(|w| *w != "sudo").unwrap_or("");
    SEARCHES.contains(&crate::procinfo::basename(first)) && !lower.contains('|')
}

/// Why a typed command is suspicious, if it is: a search on the line is skipped, the commands
/// before and after it are judged.
pub fn judge_command(ctx: &ScanCtx, command: &str) -> Option<(Severity, String)> {
    let parts = commands_in(command);
    if !parts.iter().any(|p| only_searches(p)) {
        return judge_commands(ctx, command);
    }
    let kept: Vec<&str> = parts.into_iter().filter(|p| !only_searches(p) && !p.trim().is_empty()).collect();
    if kept.is_empty() {
        return None;
    }
    judge_commands(ctx, &kept.join("; "))
}

/// Whether a `history` command clears the list (`-c`, `-cw`, `-wc`).
fn clears_history(words: &[&str]) -> bool {
    words.iter().enumerate().any(|(i, w)| {
        crate::procinfo::basename(w) == "history"
            && words[i + 1..].iter().take_while(|a| a.starts_with('-')).any(|a| !a.starts_with("--") && a.contains('c'))
    })
}

fn judge_commands(ctx: &ScanCtx, command: &str) -> Option<(Severity, String)> {
    let lower = command.to_lowercase();
    let first = lower.split_whitespace().find(|w| *w != "sudo").unwrap_or("");
    let words: Vec<&str> = lower.split_whitespace().collect();
    let high = |r: &str| Some((Severity::High, r.to_string()));
    let medium = |r: &str| Some((Severity::Medium, r.to_string()));

    let programs = programs_and_arguments(command);
    if lower.contains("histfile=/dev/null")
        || lower.contains("unset histfile")
        || lower.contains("histsize=0")
        || lower.contains("histfilesize=0")
        || lower.split_whitespace().collect::<Vec<_>>().windows(3).any(|w| w == ["set", "+o", "history"])
    {
        return high("switches off the command history");
    }
    if (lower.contains(">") || lower.contains("tee ")) && lower.contains("/etc/ld.so.preload") {
        return high("writes to /etc/ld.so.preload (rootkit technique)");
    }
    if let Some(reason) = programs.iter().find_map(|(name, args)| makes_root_account(name, args)) {
        return high(reason);
    }
    if (words.contains(&"rm") || words.contains(&"shred") || words.contains(&"truncate"))
        && ["/var/log/auth", "/var/log/wtmp", "/var/log/btmp", "/var/log/lastlog", "/var/log/journal"]
            .iter()
            .any(|p| lower.contains(p))
    {
        return high("deletes login records or logs");
    }
    // reuse the command rules, but only those that rarely match honest use
    for issue in analyze_command(command, ctx.cfg) {
        let r = issue.reason.as_str();
        if r.starts_with("netcat with")
            || r.starts_with("socat with")
            || r.starts_with("uses /dev/tcp")
            || r.ends_with("(reverse shell pattern)")
            || r == MINER_REASON
        {
            return high(r);
        }
        if r.starts_with("downloads and runs code") {
            // from a bare IP address it is far less likely to be a normal installer
            let bare_ip = words.iter().any(|w| {
                let w = w.trim_matches(|c| c == '"' || c == '\'');
                let host = w.split_once("://").map(|(_, r)| r).unwrap_or(w).split(['/', ':']).next().unwrap_or("");
                host.parse::<std::net::Ipv4Addr>().is_ok()
            });
            return if bare_ip {
                high("downloads code from an IP address and runs it")
            } else {
                Some((Severity::Low, r.to_string()))
            };
        }
        if r == "adds SSH keys" {
            return medium(r);
        }
    }
    // the mode as chmod reads it (04755, 6755, ug+s, u+xs …), not the text
    match crate::modules::common::special_modes(command) {
        (true, _) => return medium("sets the SUID bit"),
        (false, true) => return medium("sets the SGID bit"),
        _ => {}
    }
    if clears_history(&words) {
        return medium("clears the command history");
    }
    if words.contains(&"chattr") && words.contains(&"+i") {
        return medium("locks a file so it cannot be changed or deleted");
    }
    if let Some(name) = ctx.cfg.known_malware_names.iter().find(|n| {
        words.iter().any(|w| {
            crate::procinfo::basename(w) == n.as_str() && (w.starts_with('/') || w.starts_with("./") || *w == first)
        })
    }) {
        return high(&format!("starts known malware '{name}'"));
    }
    None
}

pub fn check_histories(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    for (user, _, home) in homes {
        for name in FILES {
            let path = format!("{home}/{name}");
            // the newest commands are at the end
            let Ok(bytes) = ctx.sys.read_tail(&path, HISTORY_READ) else { continue };
            let text = String::from_utf8_lossy(&bytes);
            // (severity, line number, what is shown): the worst and newest are kept
            let mut hits: Vec<(Severity, usize, String)> = Vec::new();
            // what was seen already, by a digest with a key of this run's own (so that no history can
            // be written to make two lines look the same); looked up, not searched, so that the time
            // is in proportion to the number of lines
            let mut seen: std::collections::HashSet<u64> = std::collections::HashSet::new();
            let keyed = std::collections::hash_map::RandomState::new();
            let mut worst: Option<Severity> = None;
            let mut total = 0usize;
            let best_first = |hits: &mut Vec<(Severity, usize, String)>| {
                hits.sort_by_key(|(severity, n, _)| (std::cmp::Reverse(*severity), std::cmp::Reverse(*n)));
            };
            for (n, line) in text.lines().enumerate() {
                let Some(command) = command_of(line) else { continue };
                let Some((severity, why)) = judge_command(ctx, command) else { continue };
                // what somebody typed may hold a token or a password: it is not copied into a report that the window,
                // which runs as the user, receives and may save
                let shown =
                    format!("{}  ← {why}", clip_id(&crate::modules::secrets::hide_command_secrets(command), 200));
                if !seen.insert(std::hash::BuildHasher::hash_one(&keyed, &shown)) {
                    continue;
                }
                total += 1;
                worst = worst.max(Some(severity));
                hits.push((severity, n, shown));
                // kept to the ones that will be listed, now and then, so that memory stays small
                if hits.len() >= 2 * LISTED {
                    best_first(&mut hits);
                    hits.truncate(LISTED);
                }
            }
            let Some(worst) = worst else { continue };
            // worst first, newest first among equals
            best_first(&mut hits);
            hits.truncate(LISTED);
            // all that are listed, including those the evidence leaves out, and how many more there are
            let mut about: Vec<String> = hits.iter().map(|(_, _, line)| format!("{path}: {line}")).collect();
            if total > hits.len() {
                about.push(format!("{path}: … and {} more not listed", total - hits.len()));
            }
            let lines: Vec<String> = hits.into_iter().take(SHOWN).map(|(_, _, l)| l).collect();
            col.push(
                Finding::new(worst, MODULE, "PERS-HISTORY", format!("{total} suspicious command(s) in {user}'s shell history: {path}"))
                    .path(&path)
.evidence(format!("{path}\n{}", lines.join("\n")))
                    .about(about)
                    .description("These commands were typed in a shell. If you or an installer you trust ran them, that is fine; if you do not recognise them, someone else has used the account.")
                    .verify(Verify::cmd("less").arg(&path))
                    .verify("sudo journalctl -t systemd-logind | tail -20"),
            );
        }
    }
}
