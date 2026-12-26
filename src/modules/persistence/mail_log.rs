//! Mail and log services that hand what they get to a program: `|program` in `/etc/aliases`
//! (and the files it includes with `:include:`) and in `~/.forward`, `pipe` in an Exim filter, and
//! rsyslog's `omprog` (`action(type="omprog" binary="…")`, `$ActionOMProgBinary`) and its old `^`
//! action. Such a program runs again with every mail or log line that reaches it. A file that a
//! package ships unchanged is quiet.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, analyze_user_command, capped, clip, max_severity, reasons, CmdIssue};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{verify_paths, Verdict};
use crate::verify::Verify;
use std::time::SystemTime;

/// The most that is read of one file: aliases, a forward file, an rsyslog file.
const FILE_BYTES: u64 = 1024 * 1024;
/// The most files that `:include:` lines are followed to.
const INCLUDED: usize = 20;
/// The most rsyslog files read from `/etc/rsyslog.d`.
const RSYSLOG_FILES: usize = 500;

/// The alias files that the mail servers of Debian read (Exim, Postfix, OpenSMTPD; Sendmail's).
const ALIAS_FILES: [&str; 2] = ["/etc/aliases", "/etc/mail/aliases"];

/// The places a mail address list splits at: commas and line ends outside quotes.
fn addresses(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for c in text.chars() {
        match c {
            '"' => {
                quoted = !quoted;
                current.push(c);
            }
            ',' | '\n' if !quoted => out.push(std::mem::take(&mut current)),
            c => current.push(c),
        }
    }
    out.push(current);
    out.into_iter().map(|a| a.trim().to_string()).filter(|a| !a.is_empty()).collect()
}

/// The program an address hands mail to: `|program` or `"|program"`.
fn piped(address: &str) -> Option<String> {
    let a = address.trim();
    let a = a.strip_prefix('"').and_then(|a| a.strip_suffix('"')).unwrap_or(a);
    let command = a.strip_prefix('|')?.trim();
    (!command.is_empty()).then(|| command.to_string())
}

/// The entries of an alias file, continuation lines (which start with a blank) joined to theirs:
/// the line number each began on and its addresses. Comment lines are skipped.
fn alias_entries(text: &str) -> Vec<(usize, String)> {
    let mut out: Vec<(usize, String)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim_start().starts_with('#') || line.trim().is_empty() {
            continue;
        }
        match out.last_mut() {
            Some((_, entry)) if line.starts_with([' ', '\t']) => {
                entry.push('\n');
                entry.push_str(line);
            }
            _ => out.push((i + 1, line.to_string())),
        }
    }
    out.into_iter().filter_map(|(n, e)| e.split_once(':').map(|(_, rest)| (n, rest.to_string()))).collect()
}

/// A command found in a file: the line number, the line shown and the command alone.
type Found = (usize, String, String);

/// The programs of an alias file, and the files its `:include:` lines name.
fn alias_programs(text: &str) -> (Vec<Found>, Vec<String>) {
    let (mut found, mut included) = (Vec::new(), Vec::new());
    for (line, entry) in alias_entries(text) {
        for address in addresses(&entry) {
            if let Some(file) = address.strip_prefix(":include:") {
                included.push(file.trim().to_string());
            } else if let Some(command) = piped(&address) {
                found.push((line, entry.trim().to_string(), command));
            }
        }
    }
    (found, included)
}

/// The programs of a list of addresses: a forward file or a file that aliases include. An Exim
/// filter (its first line `# Exim filter`) names its programs with `pipe "…"`.
fn listed_programs(text: &str) -> Vec<Found> {
    let exim = text.lines().next().is_some_and(|l| l.trim().to_ascii_lowercase().starts_with("# exim filter"));
    let mut found = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let t = line.trim();
        if exim {
            let words = quoted_words(t);
            for pair in words.windows(2).filter(|w| w[0] == "pipe") {
                found.push((i + 1, t.to_string(), pair[1].clone()));
            }
            continue;
        }
        if t.starts_with('#') {
            continue;
        }
        found.extend(addresses(t).iter().filter_map(|a| piped(a)).map(|c| (i + 1, t.to_string(), c)));
    }
    found
}

/// Words split at blanks, with `"…"` and `'…'` kept together (and their quotes dropped).
fn quoted_words(text: &str) -> Vec<String> {
    let (mut out, mut word, mut quote, mut started) = (Vec::new(), String::new(), None, false);
    for c in text.chars() {
        match (quote, c) {
            (None, ' ' | '\t') if started => {
                out.push(std::mem::take(&mut word));
                started = false;
            }
            (None, ' ' | '\t') => {}
            (None, '"' | '\'') => {
                quote = Some(c);
                started = true;
            }
            (Some(q), c) if c == q => quote = None,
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

/// The parameters of an rsyslog `action(…)`: names in lower case, values without their quotes.
fn parameters(inside: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rest = inside;
    while let Some(eq) = rest.find('=') {
        let name = rest[..eq].split_whitespace().next_back().unwrap_or("").to_ascii_lowercase();
        let after = rest[eq + 1..].trim_start();
        let Some(q) = after.chars().next().filter(|c| *c == '"' || *c == '\'') else {
            rest = after;
            continue;
        };
        let Some(end) = after[1..].find(q) else { break };
        out.push((name, after[1..end + 1].to_string()));
        rest = &after[end + 2..];
    }
    out
}

/// The programs an rsyslog settings file runs: (the line, the program with its arguments). `None`
/// for any other file.
pub(crate) fn rsyslog_file_programs(file: &str, text: &str) -> Option<Vec<(String, String)>> {
    let rsyslog = file == "/etc/rsyslog.conf" || file.starts_with("/etc/rsyslog.d/") && file.ends_with(".conf");
    rsyslog.then(|| rsyslog_programs(text).into_iter().map(|(_, shown, program)| (shown, program)).collect())
}

/// An rsyslog file without its comment lines.
fn rsyslog_kept(text: &str) -> Vec<String> {
    text.lines().map(|l| if l.trim_start().starts_with('#') { String::new() } else { l.to_string() }).collect()
}

/// One rsyslog statement: the line it begins on, as shown, and its parameters.
type Statement = (usize, String, Vec<(String, String)>);

/// Each `name(…)` statement of an rsyslog text (over several lines too, the name in any case): the
/// line it begins on, the statement as shown, and its parameters.
fn statements(joined: &str, name: &str) -> Vec<Statement> {
    let lower = joined.to_ascii_lowercase();
    let mut out = Vec::new();
    let mut from = 0;
    while let Some(at) = lower[from..].find(name).map(|a| a + from) {
        from = at + name.len();
        // a whole word: not the end of another name
        if lower[..at].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
            continue;
        }
        let rest = &joined[from..];
        let Some(open) = rest.strip_prefix(|c: char| c.is_whitespace()).unwrap_or(rest).trim_start().strip_prefix('(')
        else {
            continue;
        };
        let start = joined.len() - open.len();
        let mut quote = None;
        let end = open
            .char_indices()
            .find(|(_, c)| {
                match (quote, *c) {
                    (None, '"' | '\'') => quote = Some(*c),
                    (Some(q), c) if c == q => quote = None,
                    (None, ')') => return true,
                    _ => {}
                }
                false
            })
            .map_or(open.len(), |(i, _)| i);
        let params = parameters(&open[..end]);
        let line = joined[..at].matches('\n').count() + 1;
        // up to the `)`, or to the end of the text when the statement is not closed
        let close = (start + end + 1).min(joined.len());
        let shown = joined[at..close].split_whitespace().collect::<Vec<_>>().join(" ");
        out.push((line, shown, params));
        from = start + end;
    }
    out
}

/// The programs an rsyslog file runs: `action(type="omprog" binary="…")` (over several lines too,
/// names in any case), `$ActionOMProgBinary`, and the old `^program` action; and the libraries it
/// loads by their path (`module(load="/x.so")`, `$ModLoad /x.so`), which run inside rsyslog.
fn rsyslog_programs(text: &str) -> Vec<Found> {
    let mut found = Vec::new();
    let kept = rsyslog_kept(text);
    let joined = kept.join("\n");
    for (line, shown, params) in statements(&joined, "action") {
        let omprog = params.iter().any(|(n, v)| n == "type" && v.eq_ignore_ascii_case("omprog"));
        if let Some((_, binary)) = params.iter().find(|(n, _)| n == "binary").filter(|_| omprog) {
            found.push((line, shown, binary.clone()));
        }
    }
    for (line, shown, params) in statements(&joined, "module") {
        if let Some((_, library)) = params.iter().find(|(n, v)| n == "load" && v.contains('/')) {
            found.push((line, shown, library.clone()));
        }
    }
    for (i, line) in kept.iter().enumerate() {
        let t = line.trim();
        let mut words = t.splitn(2, char::is_whitespace);
        let first = words.next().unwrap_or("");
        let rest = words.next().unwrap_or("").trim();
        if (first.eq_ignore_ascii_case("$actionomprogbinary")
            || first.eq_ignore_ascii_case("$modload") && rest.contains('/'))
            && !rest.is_empty()
        {
            found.push((i + 1, t.to_string(), rest.to_string()));
        } else if !first.starts_with(['$', ':']) && !t.contains('(') {
            // the old selector line: `facility.level  ^program;template`
            if let Some(program) = rest.strip_prefix('^') {
                let program = program.split(';').next().unwrap_or("").trim();
                if !program.is_empty() {
                    found.push((i + 1, t.to_string(), program.to_string()));
                }
            }
        }
    }
    found
}

/// The files an rsyslog file takes in: `include(file="…")` and `$IncludeConfig`, a `*` or `?` in
/// the file's name matching names in its folder (sorted, as rsyslog's glob does).
fn rsyslog_includes(ctx: &ScanCtx, text: &str) -> Vec<String> {
    let kept = rsyslog_kept(text);
    let joined = kept.join("\n");
    let mut patterns: Vec<String> = statements(&joined, "include")
        .into_iter()
        .filter_map(|(_, _, params)| params.into_iter().find(|(n, _)| n == "file").map(|(_, v)| v))
        .collect();
    for line in &kept {
        let t = line.trim();
        if let Some((first, rest)) = t.split_once(char::is_whitespace) {
            if first.eq_ignore_ascii_case("$includeconfig") {
                patterns.push(rest.trim().to_string());
            }
        }
    }
    let mut out = Vec::new();
    for pattern in patterns.into_iter().filter(|p| p.starts_with('/')) {
        let Some((dir, name)) = pattern.rsplit_once('/') else { continue };
        if name.contains(['*', '?']) {
            let wanted: Vec<char> = name.chars().collect();
            let mut names: Vec<String> = ctx
                .sys
                .dir_names(if dir.is_empty() { "/" } else { dir })
                .into_iter()
                .filter(|n| crate::config::wildcard_match(&wanted, &n.chars().collect::<Vec<_>>(), Some('?')))
                .collect();
            names.sort();
            out.extend(names.into_iter().map(|n| format!("{dir}/{n}")));
        } else if name.is_empty() {
            let mut names = ctx.sys.dir_names(dir);
            names.sort();
            out.extend(names.into_iter().map(|n| format!("{dir}/{n}")));
        } else {
            out.push(pattern);
        }
    }
    out
}

/// One file to judge: what it is, who the program runs as, and what was found in it.
struct Place {
    path: String,
    service: &'static str,
    own: bool,
    found: Vec<Found>,
}

pub(crate) fn check_mail_and_log_programs(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let mut places: Vec<Place> = Vec::new();
    let mut included = Vec::new();
    for path in ALIAS_FILES {
        let Ok(text) = ctx.sys.read_string_max(path, FILE_BYTES) else { continue };
        record(ctx, col, path);
        let (found, more) = alias_programs(&text);
        included.extend(more);
        places.push(Place { path: path.to_string(), service: "mail server", own: false, found });
    }
    included.sort();
    included.dedup();
    for path in capped(ctx.sys, included.into_iter(), INCLUDED, "files that mail aliases include") {
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        places.push(Place { found: listed_programs(&text), path, service: "mail server", own: false });
    }
    for (_, _, home) in homes {
        let path = format!("{home}/.forward");
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        record(ctx, col, &path);
        places.push(Place { found: listed_programs(&text), path, service: "mail server", own: true });
    }
    let mut rsyslog = vec!["/etc/rsyslog.conf".to_string()];
    let mut names: Vec<String> =
        ctx.sys.dir_names("/etc/rsyslog.d").into_iter().filter(|n| n.ends_with(".conf")).collect();
    names.sort();
    rsyslog.extend(
        capped(ctx.sys, names.into_iter(), RSYSLOG_FILES, "/etc/rsyslog.d").map(|n| format!("/etc/rsyslog.d/{n}")),
    );
    // the settings files are recorded; what they include from elsewhere is read too, each once
    let mut seen: std::collections::HashSet<String> = rsyslog.iter().cloned().collect();
    let mut queue: std::collections::VecDeque<(String, bool)> = rsyslog.into_iter().map(|p| (p, true)).collect();
    let mut more = 0usize;
    while let Some((path, recorded)) = queue.pop_front() {
        let Ok(text) = ctx.sys.read_string_max(&path, FILE_BYTES) else { continue };
        if recorded {
            record(ctx, col, &path);
        }
        for next in rsyslog_includes(ctx, &text) {
            if !seen.insert(next.clone()) {
                continue;
            }
            more += 1;
            if more > RSYSLOG_FILES {
                if more == RSYSLOG_FILES + 1 {
                    ctx.sys.note_cut_short("the files rsyslog includes", RSYSLOG_FILES);
                }
                break;
            }
            queue.push_back((next, false));
        }
        places.push(Place { found: rsyslog_programs(&text), path, service: "rsyslog", own: false });
    }
    places.retain(|p| !p.found.is_empty());
    let paths: Vec<String> = places.iter().map(|p| p.path.clone()).collect();
    let verdicts = verify_paths(ctx.sys, &paths, SystemTime::UNIX_EPOCH);
    for place in places {
        // a file that a package ships unchanged is the package's own
        if matches!(verdicts.get(&place.path), Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })) {
            continue;
        }
        report(ctx, col, place);
    }
}

/// The finding for the programs of one file: Medium, more when a command looks like a backdoor.
fn report(ctx: &ScanCtx, col: &mut Collector, place: Place) {
    let mut issues: Vec<CmdIssue> = Vec::new();
    let mut lines = Vec::new();
    for (line, shown, command) in &place.found {
        let found = if place.own { analyze_user_command(command, ctx.cfg) } else { analyze_command(command, ctx.cfg) };
        for i in found {
            if !issues.contains(&i) {
                issues.push(i);
            }
        }
        lines.push(format!("{line}: {}", clip(shown, 300)));
    }
    let severity = max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium);
    let path = &place.path;
    let who = match (place.service, place.own) {
        ("rsyslog", _) => "rsyslog starts it as root and hands it every log line that the rule selects",
        (_, true) => "The mail server starts it as the owner of the home folder for every mail that arrives",
        _ => "The mail server starts it for every mail to the address",
    };
    let suspicious = if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) };
    col.push(
        Finding::new(severity, MODULE, "PERS-MAIL-LOG-PROGRAM", format!("The {} hands what it gets to a program: {path}", place.service))
            .path(path)
            .evidence(format!("{path}\n{}", clip(&lines.join("\n"), 600)))
            .about(lines.iter().map(|l| format!("{path}:{l}")))
            .description(format!("{who}. Mailing-list software and mail filters are set up like this; a backdoor placed here runs again whenever mail or a log line arrives, and anyone who can send mail or write to the log can trigger it.{suspicious}"))
            .verify(Verify::cmd("cat").arg(path))
            .verify(Verify::cmd("dpkg -S").arg(path).fixed("2>/dev/null || echo 'not from any package'")),
    );
}
