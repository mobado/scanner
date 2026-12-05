//! Shared helpers: assessing command lines (systemd, cron, rc.local, shell files), file
//! permissions, quoting, log times and a small base64 decoder.

use crate::clock;
use crate::config::Config;
use crate::finding::Severity;
use jiff::civil::DateTime;
use jiff::SignedDuration;
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

thread_local! {
    /// Searches in the running scan that stopped at their limit.
    static CUT_SHORT: RefCell<BTreeSet<String>> = const { RefCell::new(BTreeSet::new()) };
}

/// Record that a search stopped at its limit, so that an incomplete scan does not look clean.
pub fn cut_short(what: &str, limit: usize) {
    CUT_SHORT.with(|s| {
        s.borrow_mut().insert(format!(
            "Incomplete: the search of {what} stopped at its limit of {limit}; the rest was not looked at"
        ))
    });
}

/// Add a note for the report from code that has no collector at hand.
pub fn note_later(note: String) {
    CUT_SHORT.with(|s| s.borrow_mut().insert(note));
}

/// The notes about searches that stopped early, since the last call.
pub fn take_cut_short() -> Vec<String> {
    CUT_SHORT.with(|s| std::mem::take(&mut *s.borrow_mut())).into_iter().collect()
}

/// Like `take(limit)`, but records when there was more.
pub fn capped<I: Iterator>(items: I, limit: usize, what: impl Into<String>) -> Capped<I> {
    Capped { items, left: limit, limit, what: Some(what.into()) }
}

pub struct Capped<I> {
    items: I,
    left: usize,
    limit: usize,
    what: Option<String>,
}

impl<I: Iterator> Iterator for Capped<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        if self.left == 0 {
            // look one item further, once, to know whether anything was left out
            if let Some(what) = self.what.take() {
                if self.items.next().is_some() {
                    cut_short(&what, self.limit);
                }
            }
            return None;
        }
        self.left -= 1;
        self.items.next()
    }
}

/// Is this a program of the Steam client in a home folder? Valve installs it there (also for
/// Debian's `steam-installer` package and the Flatpak), so no package owns it.
pub fn is_steam_path(exe: &str) -> bool {
    exe.starts_with("/home/")
        && ["/.local/share/Steam/", "/.steam/debian-installation/", "/.steam/steam/", "/.steam/root/"]
            .iter()
            .any(|d| exe.contains(d))
}

/// Ports the Steam client uses: games and Remote Play (27000-27100) and local discovery of other
/// Steam machines (4380).
pub fn is_steam_port(port: u16) -> bool {
    (27000..=27100).contains(&port) || port == 4380
}

/// The reason given for settings that only a cryptocurrency miner uses (also matched in shell histories).
pub const MINER_REASON: &str = "cryptocurrency miner settings";

/// A suspicious trait in a command.
#[derive(Debug, Clone, PartialEq)]
pub struct CmdIssue {
    pub severity: Severity,
    pub reason: String,
}

/// The highest severity in a list, if any.
pub fn max_severity(issues: &[CmdIssue]) -> Option<Severity> {
    issues.iter().map(|i| i.severity).max()
}

pub fn reasons(issues: &[CmdIssue]) -> String {
    issues.iter().map(|i| i.reason.as_str()).collect::<Vec<_>>().join("; ")
}

fn is_b64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
}

const HOME_REASON: &str = "points to a home directory (/home)";

/// The words of a command that name a program to run: the first word of every command, and what a
/// shell, interpreter or wrapper is given.
pub fn program_words(cmd: &str) -> Vec<String> {
    const WRAPPERS: [&str; 15] = [
        "sh", "bash", "dash", "zsh", "env", "nohup", "setsid", "exec", "nice", "ionice", "python", "python3", "perl",
        "source", ".",
    ];
    let mut out = Vec::new();
    let mut expect = true;
    for word in split_quoted(cmd) {
        if matches!(word.as_str(), "&&" | "||" | ";" | "|" | "&") {
            expect = true;
            continue;
        }
        // options and NAME=value settings come between a wrapper and its program
        if !expect || word.starts_with('-') || (word.contains('=') && !word.starts_with('/')) {
            continue;
        }
        // sh -c "program arguments"
        if word.contains(char::is_whitespace) && !word.starts_with('/') {
            out.extend(program_words(&word));
            expect = false;
            continue;
        }
        let word = word.trim_end_matches(';').to_string();
        expect = WRAPPERS.contains(&crate::procinfo::basename(&word));
        out.push(word);
    }
    out
}

/// Is a program in a home folder kept in a place where programs do not belong?
pub fn risky_home_place(path: &str, cfg: &Config) -> Option<&'static str> {
    let rest = match path.strip_prefix("/home/") {
        Some(r) => r.split_once('/')?.1,
        None => path.strip_prefix("/root/")?,
    };
    if cfg.download_dirs.iter().any(|d| rest.starts_with(&format!("{d}/"))) {
        Some("the download folder")
    } else if rest.starts_with(".local/share/Trash/") {
        Some("the wastebasket")
    } else if rest.starts_with(".cache/") {
        Some("a cache folder")
    } else if crate::procinfo::basename(rest).starts_with('.') {
        Some("a hidden file")
    } else {
        None
    }
}

/// Like [`analyze_command`], for what a user starts from their own files (autostart, user services,
/// own cron jobs, shell files): pointing into a home folder is normal there, but running something
/// from the download folder, a cache or a hidden file is not.
pub fn analyze_user_command(cmd: &str, cfg: &Config) -> Vec<CmdIssue> {
    let mut out = analyze_command(cmd, cfg);
    out.retain(|i| i.reason != HOME_REASON);
    for word in program_words(cmd) {
        let path = ["%h/", "~/", "$HOME/", "${HOME}/"]
            .iter()
            .find_map(|p| word.strip_prefix(p))
            .map(|rest| format!("/home/user/{rest}"))
            .unwrap_or(word);
        if let Some(place) = risky_home_place(&path, cfg) {
            let reason = format!("runs a program from {place}");
            if !out.iter().any(|i| i.reason == reason) {
                out.push(CmdIssue { severity: Severity::Medium, reason });
            }
        }
    }
    out
}

/// Is this a program inside a mounted AppImage (its own file system under /tmp)?
pub fn is_appimage_mount(sys: &crate::sys::SysRoot, exe: &str) -> bool {
    exe.starts_with("/tmp/.mount_")
        && sys.read_string("/proc/mounts").unwrap_or_default().lines().any(|line| {
            let mut f = line.split_whitespace().skip(1);
            match (f.next(), f.next()) {
                (Some(point), Some(kind)) => {
                    kind.starts_with("fuse")
                        && point.starts_with("/tmp/.mount_")
                        && exe.starts_with(&format!("{point}/"))
                }
                _ => false,
            }
        })
}

/// Assess a command or script line. An empty list means nothing suspicious.
pub fn analyze_command(cmd: &str, cfg: &Config) -> Vec<CmdIssue> {
    let mut out = Vec::new();
    let lower = cmd.to_lowercase();
    let mut add = |sev: Severity, reason: &str| {
        if !out.iter().any(|i: &CmdIssue| i.reason == reason) {
            out.push(CmdIssue { severity: sev, reason: reason.to_string() });
        }
    };

    // programs in temporary folders
    for d in &cfg.temp_dirs {
        let needle = format!("{d}/");
        // desktops keep sockets and settings under /run; only a program started from there counts
        if (d == "/run/user" || d == "/run/lock") && !program_words(cmd).iter().any(|w| w.starts_with(&needle)) {
            continue;
        }
        if let Some(pos) = cmd.find(&needle) {
            let after = &cmd[pos + needle.len()..];
            let hidden = after.starts_with('.');
            if d.contains("shm") || hidden {
                add(Severity::Critical, &format!("runs from {d}{}", if hidden { " (hidden file)" } else { "" }));
            } else {
                add(Severity::High, &format!("points to temporary directory {d}"));
            }
        }
    }
    if cmd.contains("/home/") {
        add(Severity::High, HOME_REASON);
    }

    // decoding and obfuscation
    if lower.contains("base64 -d")
        || lower.contains("base64 --decode")
        || lower.contains("b64decode")
        || lower.contains("frombase64")
        || lower.contains("base64 -di")
    {
        add(Severity::Critical, "decodes base64 at run time");
    }
    let long_blob = cmd.split(|c: char| !is_b64_char(c)).any(|tok| {
        tok.len() >= 60 && tok.chars().any(|c| c.is_ascii_digit()) && tok.chars().any(|c| c.is_ascii_uppercase())
    });
    if long_blob {
        add(Severity::High, "contains a long base64-like string");
    }
    if cmd.matches("\\x").count() >= 8 {
        add(Severity::High, "contains hex-encoded characters (\\x..)");
    }
    if lower.contains("eval ") || lower.contains("eval(") || lower.contains("exec(") {
        add(Severity::Medium, "uses eval/exec");
    }

    // reverse shells and downloads
    if cmd.contains("/dev/tcp/") || cmd.contains("/dev/udp/") {
        add(Severity::Critical, "uses /dev/tcp or /dev/udp (bash networking, typical reverse shell)");
    }
    // quotes around words must not hide them: sh -c 'curl ... | sh'
    let tokens: Vec<&str> = cmd.split_whitespace().map(|t| t.trim_matches(|c| c == '\'' || c == '"')).collect();
    let has_tool = |names: &[&str]| tokens.iter().any(|t| names.contains(&crate::procinfo::basename(t)));
    // the options must be netcat's own: "sh -c 'echo x | nc -U socket | sh'" gives -c to the shell
    // (cloud-init writes its units like that)
    let netcat_runs_a_program = tokens.iter().enumerate().any(|(i, t)| {
        ["nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"].contains(&crate::procinfo::basename(t)) && {
            let own: Vec<&&str> =
                tokens[i + 1..].iter().take_while(|a| !["|", "||", "&&", ";", "&"].contains(a)).collect();
            own.iter().enumerate().any(|(n, a)| {
                // "-e", "-c", "--exec", "--sh-exec", and combined as in "-lvpe /bin/sh"
                ["-e", "-c", "--exec", "--sh-exec", "--lua-exec"].contains(*a)
                    || a.starts_with('-')
                        && !a.starts_with("--")
                        && a.ends_with('e')
                        && own.get(n + 1).is_some_and(|next| next.starts_with("/bin") || next.starts_with("/usr/bin"))
            })
        }
    });
    if netcat_runs_a_program {
        add(Severity::Critical, "netcat with -e/-c (starts a shell over the network)");
    }
    if has_tool(&["socat"]) && (lower.contains("exec:") || lower.contains("system:")) {
        add(Severity::Critical, "socat with exec:/system: (shell over the network)");
    }
    if lower.contains("mkfifo") || lower.contains("mknod") && lower.contains(" p") {
        add(Severity::High, "creates a named pipe (common in reverse shells)");
    }
    let downloads = has_tool(&["curl", "wget", "fetch", "tftp", "lwp-download"]);
    let pipes_to_shell =
        ["| sh", "|sh", "| bash", "|bash", "| python", "|python", "| perl", "|perl", "| /bin/sh", "| /bin/bash"]
            .iter()
            .any(|p| lower.contains(p));
    if downloads && pipes_to_shell {
        add(Severity::Critical, "downloads and runs code directly (curl/wget | sh)");
    } else if pipes_to_shell {
        add(Severity::High, "pipes data straight into a shell");
    } else if downloads {
        add(Severity::Medium, "downloads files (curl/wget)");
    }
    let inline_interp = [("python", "-c"), ("python3", "-c"), ("perl", "-e"), ("ruby", "-e"), ("php", "-r")];
    for (interp, flag) in inline_interp {
        if tokens.iter().any(|t| {
            let b = crate::procinfo::basename(t);
            b == interp || (b.starts_with(interp) && b[interp.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
        }) && tokens.contains(&flag)
        {
            if lower.contains("socket")
                || lower.contains("pty")
                || lower.contains("subprocess")
                || lower.contains("connect")
            {
                add(Severity::Critical, &format!("{interp} {flag} with socket/pty (reverse shell pattern)"));
            } else {
                add(Severity::Medium, &format!("runs inline {interp} code ({flag})"));
            }
        }
    }
    if lower.contains("chmod +s")
        || lower.contains("chmod u+s")
        || lower.contains("chmod 4755")
        || lower.contains("chmod 4777")
        || lower.contains("chmod 6755")
    {
        add(Severity::High, "sets the SUID bit");
    }
    if cmd.contains("LD_PRELOAD") {
        add(Severity::High, "sets LD_PRELOAD");
    }
    if lower.contains("/etc/shadow") {
        add(Severity::High, "touches /etc/shadow");
    }
    if lower.contains("authorized_keys") && (lower.contains(">>") || lower.contains("echo")) {
        add(Severity::Critical, "adds SSH keys");
    }
    if lower.contains("iptables -f") || lower.contains("ufw disable") || lower.contains("setenforce 0") {
        add(Severity::High, "disables firewall/protection");
    }
    if lower.contains("history -c") || lower.contains("unset histfile") || lower.contains("histfile=/dev/null") {
        add(Severity::High, "hides shell history");
    }
    for name in &cfg.known_malware_names {
        if lower.contains(name.as_str()) {
            add(Severity::Critical, &format!("mentions known malware '{name}'"));
        }
    }
    if lower.contains("stratum+tcp") || lower.contains("--donate-level") {
        add(Severity::Critical, MINER_REASON);
    }
    out
}

/// Can others write to a file that controls the system?
pub fn writable_by_others(meta: &std::fs::Metadata) -> bool {
    meta.mode() & 0o022 != 0
}

pub fn mode_string(mode: u32) -> String {
    format!("{:04o}", mode & 0o7777)
}

/// Short description of owner and permissions.
pub fn perm_summary(path: &Path) -> Option<String> {
    let m = std::fs::symlink_metadata(path).ok()?;
    Some(format!("mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
}

/// Small standard base64 decoder (to read the length of SSH keys).
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| *b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in clean {
        buf = (buf << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Split a line into words, respecting quotes ("a b" is one word).
pub fn split_quoted(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    for c in line.chars() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c.is_whitespace() => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            None => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The time of a log line: ISO ("2026-11-25T10:00:00+01:00", journal or rsyslog) or the old syslog
/// format "Nov 25 10:00:00", whose year is taken from `reference` (the previous year when that
/// would put the line in the future).
pub fn log_line_time(line: &str, reference: DateTime) -> Option<DateTime> {
    let mut words = line.split_whitespace();
    let first = words.next()?;
    if first.starts_with(|c: char| c.is_ascii_digit()) {
        return clock::parse_iso(first).map(|(_, wall)| wall);
    }
    let stamp = format!("{first} {} {}", words.next()?, words.next()?);
    let with_year = |year: i16| DateTime::strptime("%Y %b %d %H:%M:%S", format!("{year} {stamp}")).ok();
    match with_year(reference.year()) {
        Some(t) if t.duration_since(reference) <= SignedDuration::from_hours(24) => Some(t),
        _ => with_year(reference.year() - 1),
    }
}

/// Keep only the log lines of the last `days` days. On the running system, "now" is the end of that
/// window; for a mounted disk or test folder, it is the newest line in the log. Lines without a
/// readable time are kept.
pub fn recent_lines(lines: Vec<&str>, days: u32, live: bool) -> Vec<&str> {
    let now = clock::wall(clock::now());
    let reference = if live { now } else { lines.iter().filter_map(|l| log_line_time(l, now)).max().unwrap_or(now) };
    // more days than the calendar supports: keep everything
    let oldest =
        reference.checked_sub(SignedDuration::from_hours(24 * i64::from(days.max(1)))).unwrap_or(DateTime::MIN);
    lines.into_iter().filter(|l| log_line_time(l, reference).map(|t| t >= oldest).unwrap_or(true)).collect()
}

/// Shorten long evidence.
pub fn clip(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let cut: String = s.chars().take(max).collect();
        format!("{cut}…")
    }
}

/// [`clip`] for text that is also a finding's subject: a cut text ends with a fingerprint of the
/// whole text, so that a change after the cut is still a change.
pub fn clip_id(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        format!("{} ({})", clip(s, max), crate::finding::fingerprint(s))
    }
}

/// Quote a path or name for a shell command. A name with hidden characters is written as `$'...'`
/// with escapes, so that nothing in a copied command can end bracketed paste mode or look like
/// something else. Otherwise single quotes are used, with quotes and backslashes outside them,
/// which bash, zsh, dash and fish all parse the same way.
///
/// fish does not support `$'...'`: there such a command (only for names with hidden characters)
/// fails without running anything; run it in bash. No single form works in every shell.
pub fn shq(s: &str) -> String {
    if !s.is_empty() && s.chars().all(|c| c.is_ascii_alphanumeric() || "/._-+:@%".contains(c)) {
        return s.to_string();
    }
    if !s.chars().any(crate::display::is_hidden) {
        let inside: String = s
            .chars()
            .map(|c| match c {
                '\'' => "'\\''".to_string(),
                '\\' => "'\\\\'".to_string(),
                c => c.to_string(),
            })
            .collect();
        return format!("'{inside}'");
    }
    let mut out = String::from("$'");
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\'' => out.push_str("\\'"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            // the character's bytes, so the command means the same in every locale; also "!",
            // which an interactive shell may expand
            c if crate::display::is_hidden(c) || c == '!' => {
                for byte in c.to_string().bytes() {
                    out.push_str(&format!("\\x{byte:02x}"));
                }
            }
            c => out.push(c),
        }
    }
    out.push('\'');
    out
}
