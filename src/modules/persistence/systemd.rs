//! Systemd units: reading them as systemd does, and judging what they start.

use super::*;

/// Parse a unit file into (section, key, value), reading lines as systemd's `config_parse` does:
///
/// * leading white space is skipped, and a line starting with `#` or `;` is a comment, also in the
///   middle of a continuation (it is left out and the continuation goes on);
/// * a line goes on in the next one only when it ends in an odd number of `\` as it stands: no
///   white space is trimmed first, so a line ending in `\ ` (a backslash and a space) is whole;
/// * the `\` that continues a line becomes a space, and the lines are joined;
/// * a continuation that reaches the end of the file is read as it is.
pub fn parse_unit(text: &str) -> Vec<(String, String, String)> {
    parse_lines(text.lines())
}

/// [`parse_unit`] for a file that systemd reads: lines end at `\n`, at a `\r` that is alone, at a
/// `\r\n` and at a NUL, as systemd ends them. `# note\rExecStart=/x` has a command in it.
pub fn parse_systemd_unit(text: &str) -> Vec<(String, String, String)> {
    parse_lines(systemd_lines(text).into_iter())
}

/// The lines of a file that systemd reads: at `\n`, `\r` and NUL, with `\r\n` one line end.
pub fn systemd_lines(text: &str) -> Vec<&str> {
    split_lines(text, true)
}

/// The lines of an `EnvironmentFile`: at `\n` and `\r` (systemd's env-file reader ends a line at a
/// lone `\r` too), with `\r\n` one line end.
pub fn environment_lines(text: &str) -> Vec<&str> {
    split_lines(text, false)
}

pub(crate) fn split_lines(text: &str, nul: bool) -> Vec<&str> {
    let mut lines = Vec::new();
    let (mut start, mut chars) = (0, text.char_indices().peekable());
    while let Some((at, c)) = chars.next() {
        if c == '\n' || c == '\r' || (nul && c == '\0') {
            lines.push(&text[start..at]);
            start = at + 1;
            if c == '\r' && chars.peek().is_some_and(|(_, next)| *next == '\n') {
                chars.next();
                start += 1;
            }
        }
    }
    if start < text.len() {
        lines.push(&text[start..]);
    }
    lines
}

pub(crate) fn parse_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    let mut pending = String::new();
    let mut continuing = false;
    let finish = |full: String, section: &mut String, out: &mut Vec<(String, String, String)>| {
        let t = full.trim();
        if t.starts_with('[') && t.ends_with(']') {
            *section = t[1..t.len() - 1].to_string();
        } else if let Some((k, v)) = full.split_once('=') {
            out.push((section.clone(), k.trim().to_string(), v.trim().to_string()));
        }
    };
    for raw in lines {
        let line = raw.trim_start_matches([' ', '\t', '\r', '\n']);
        if line.starts_with(['#', ';']) {
            continue;
        }
        if !continuing && line.trim_end().is_empty() {
            continue;
        }
        let slashes = line.bytes().rev().take_while(|b| *b == b'\\').count();
        if slashes % 2 == 1 {
            pending.push_str(&line[..line.len() - 1]);
            pending.push(' ');
            continuing = true;
            continue;
        }
        pending.push_str(line);
        continuing = false;
        finish(std::mem::take(&mut pending), &mut section, &mut out);
    }
    if continuing {
        finish(std::mem::take(&mut pending), &mut section, &mut out);
    }
    out
}

/// The text of a command as systemd runs it, which can differ from what the file says: quotes are
/// taken off, C escapes are decoded (`\xHH`, `\NNN` octal, `\uXXXX`, `\UXXXXXXXX`, `\s`, `\t`, `\n`,
/// `\\` ...), `%%` is `%`, `%T` is `/tmp` and `%V` is `/var/tmp`. `/t\x6dp/evil`, `/t"m"p/evil` and
/// `%T/evil` all run `/tmp/evil`. What cannot be read (a bad escape, a quote that is never closed)
/// is left as it stands. A command is judged as it stands and as this gives it.
pub fn systemd_sees(text: &str) -> String {
    let unescaped = unescape_command(text);
    let mut out = String::new();
    let mut chars = unescaped.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            out.push(c);
            continue;
        }
        match chars.peek().copied() {
            Some('%') => {
                chars.next();
                out.push('%');
            }
            Some('T') => {
                chars.next();
                out.push_str("/tmp");
            }
            Some('V') => {
                chars.next();
                out.push_str("/var/tmp");
            }
            _ => out.push('%'),
        }
    }
    out
}

/// [`systemd_sees`] for a unit with a name, which also has its other specifiers filled in
/// ([`fill_specifiers`]).
pub fn systemd_sees_in(text: &str, name: &str, hostname: &str, system: bool) -> String {
    let unescaped = unescape_command(text);
    // %T and %V first, with a %% kept as two characters until fill_specifiers turns it into one
    let mut early = String::new();
    let mut chars = unescaped.chars().peekable();
    while let Some(c) = chars.next() {
        if early.len() >= FILLED_LIMIT {
            note_filled_cut(unescaped.len());
            break;
        }
        if c == '%' {
            match chars.peek().copied() {
                Some('%') => {
                    chars.next();
                    early.push_str("%%");
                    continue;
                }
                Some('T') => {
                    chars.next();
                    early.push_str("/tmp");
                    continue;
                }
                Some('V') => {
                    chars.next();
                    early.push_str("/var/tmp");
                    continue;
                }
                _ => {}
            }
        }
        early.push(c);
    }
    fill_specifiers(&early, name, hostname, system)
}

/// Take quotes off and decode C escapes, as systemd's `extract_first_word` does for a command line.
/// The text as it is when it cannot be read.
pub(crate) fn unescape_command(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(bytes.len());
    let mut quote: Option<u8> = None;
    let mut i = 0;
    let hex = |digits: &[u8]| -> Option<u32> {
        (!digits.is_empty() && digits.iter().all(u8::is_ascii_hexdigit))
            .then(|| u32::from_str_radix(std::str::from_utf8(digits).ok()?, 16).ok())
            .flatten()
    };
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\\' {
            let rest = &bytes[i + 1..];
            let simple = |c: u8| -> Option<u8> {
                Some(match c {
                    b'a' => 0x07,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'v' => 0x0b,
                    b'\\' => b'\\',
                    b'"' => b'"',
                    b'\'' => b'\'',
                    b's' => b' ',
                    _ => return None,
                })
            };
            if let Some(c) = rest.first().copied().and_then(simple) {
                out.push(c);
                i += 2;
                continue;
            }
            match rest.first().copied() {
                Some(b'x') if rest.len() >= 3 => {
                    if let Some(v) = hex(&rest[1..3]) {
                        out.push(v as u8);
                        i += 4;
                        continue;
                    }
                }
                Some(b'u') if rest.len() >= 5 => {
                    if let Some(c) = hex(&rest[1..5]).and_then(char::from_u32) {
                        out.extend_from_slice(c.to_string().as_bytes());
                        i += 6;
                        continue;
                    }
                }
                Some(b'U') if rest.len() >= 9 => {
                    if let Some(c) = hex(&rest[1..9]).and_then(char::from_u32) {
                        out.extend_from_slice(c.to_string().as_bytes());
                        i += 10;
                        continue;
                    }
                }
                Some(d @ b'0'..=b'7') => {
                    let digits: Vec<u8> =
                        rest.iter().take(3).take_while(|c| (b'0'..=b'7').contains(c)).copied().collect();
                    if digits.len() == 3 && d <= b'3' {
                        let value = digits.iter().fold(0u32, |acc, c| acc * 8 + u32::from(c - b'0'));
                        out.push(value as u8);
                        i += 4;
                        continue;
                    }
                }
                _ => {}
            }
            // not an escape that can be read: as it stands
            out.push(b);
            i += 1;
        } else if (b == b'"' || b == b'\'') && quote.is_none() {
            quote = Some(b);
            i += 1;
        } else if Some(b) == quote {
            quote = None;
            i += 1;
        } else {
            out.push(b);
            i += 1;
        }
    }
    if quote.is_some() {
        return text.to_string();
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The host name, as systemd's `%H` has it.
pub fn hostname_of(ctx: &ScanCtx) -> String {
    ["/proc/sys/kernel/hostname", "/etc/hostname"]
        .iter()
        .find_map(|f| ctx.sys.read_string(f).ok())
        .map(|h| h.trim().to_string())
        .filter(|h| !h.is_empty())
        .unwrap_or_else(|| "localhost".to_string())
}

/// A command judged as it stands in the file and as systemd runs it.
pub fn analyze_as_systemd_runs(
    cmd: &str,
    own: bool,
    cfg: &Config,
    name: &str,
    hostname: &str,
    system: bool,
) -> Vec<CmdIssue> {
    let judge = |c: &str| if own { analyze_user_command(c, cfg) } else { analyze_command(c, cfg) };
    let mut issues = judge(cmd);
    let seen = systemd_sees_in(cmd, name, hostname, system);
    if seen != cmd {
        merge_issues(&mut issues, judge(&seen));
    }
    issues
}

pub const EXEC_KEYS: [&str; 8] = [
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecStop",
    "ExecStopPre",
    "ExecStopPost",
    "ExecReload",
    "ExecCondition",
];

pub(crate) fn is_unit_name(n: &str) -> bool {
    [".service", ".timer", ".socket", ".path"].iter().any(|e| n.ends_with(e))
}

/// The suffixes of every kind of unit that can be enabled or start something.
pub(crate) const UNIT_ENDINGS: [&str; 9] =
    [".service", ".timer", ".socket", ".path", ".mount", ".automount", ".target", ".swap", ".slice"];

/// Is it the name of a unit file?
pub(crate) fn is_any_unit(name: &str) -> bool {
    UNIT_ENDINGS.iter().any(|e| name.ends_with(e))
}

/// Where the unit file a link leads to is, for what is said about the link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Place {
    /// In one of the places `check_systemd` goes through, or `/dev/null` (masked).
    Ok,
    /// The file is not there (a package was removed and its enable links were left), but its folder
    /// is one of the places: nothing to read, and nothing unusual.
    Gone,
    /// Anywhere else, or where it cannot be told.
    Odd,
}

/// Where the unit file that a link leads to is. The target is followed for real (links and `..`
/// all along the chain, as the kernel does), and its folder must be exactly one of `places` (also
/// followed): not "begins with", so that `/usr/lib/systemd/../../../tmp/x.service` is `/tmp`, and
/// `/usr/share/misc` or `~/.config/systemd-evil` are not systemd's. A target that is not there
/// is placed by its written path (`..` taken out, `/lib/` as `/usr/lib/`): in a unit folder it is a
/// link left behind, otherwise as unusual as ever. Any other reason it cannot be followed (no right
/// to look) is not approved.
pub(crate) fn unit_place(ctx: &ScanCtx, target: &str, places: &HashSet<PathBuf>) -> Place {
    if target == "/dev/null" {
        return Place::Ok;
    }
    match ctx.sys.canonicalize_real(&ctx.sys.path(target)) {
        Ok(real) => {
            let real = PathBuf::from(ctx.sys.display(&real));
            if real == Path::new("/dev/null") || real.parent().is_some_and(|folder| places.contains(folder)) {
                Place::Ok
            } else {
                Place::Odd
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let written = crate::pkgverify::tidy(target);
            // merged /usr: /lib is /usr/lib
            let written = match written.strip_prefix("/lib/") {
                Some(rest) => format!("/usr/lib/{rest}"),
                None => written,
            };
            if Path::new(&written).parent().is_some_and(|folder| places.contains(folder)) {
                Place::Gone
            } else {
                Place::Odd
            }
        }
        Err(_) => Place::Odd,
    }
}

/// The finding for an enable link that leads to a unit file that is not there.
pub(crate) fn dangling_finding(link: &str, written: &str, name: &str) -> Finding {
    Finding::new(
        Severity::Low,
        MODULE,
        "PERS-SYSTEMD-DANGLING",
        format!("Enabled unit link leads to a unit file that does not exist: {name}"),
    )
    .evidence(format!("{link} -> {written}"))
    .about([format!("{link} -> {written}")])
    .description("The unit is enabled by a link that was left behind when the package with the unit was removed (apt remove keeps them). It starts nothing, but it would start the unit if a file came back there.")
    .verify(Verify::cmd("ls -l").arg(link))
    .verify("systemctl list-unit-files --state=not-found")
}

/// The target of a link as it is for real, for reading what it leads to (the written target, with
/// `..` taken out, when it cannot be followed).
pub(crate) fn followed(ctx: &ScanCtx, target: &str) -> String {
    ctx.sys
        .canonicalize_real(&ctx.sys.path(target))
        .map(|real| ctx.sys.display(&real))
        .unwrap_or_else(|_| crate::pkgverify::tidy(target))
}

/// A `NAME=value` setting of a service's environment, without comment lines and the quotes around
/// the value.
pub(crate) fn setting(line: &str) -> Option<(&str, &str)> {
    let t = line.trim();
    if t.starts_with('#') || t.starts_with(';') {
        return None;
    }
    let (name, value) = t.split_once('=')?;
    Some((name.trim(), value.trim().trim_matches(|c| c == '"' || c == '\'')))
}

/// What a variable setting does that loads code into a service or a session: everything
/// [`secrets::judge_variable`] knows, as for `/etc/environment`, and more: `LD_PRELOAD`/`LD_AUDIT`
/// are Critical here, and library paths High wherever they point.
///
/// [`secrets::judge_variable`]: super::super::secrets::judge_variable
pub fn judge_environment_code(cfg: &Config, line: &str) -> Option<(Severity, String)> {
    let (name, value) = setting(line)?;
    let general = super::super::secrets::judge_variable(cfg, name, value)
        .map(|(severity, why)| (severity, format!("{name}: {}", super::super::secrets::hide_secrets(&why))));
    let here = match name {
        "LD_PRELOAD" | "LD_AUDIT" if !value.is_empty() => {
            Some((Severity::Critical, format!("{name}={value} loads that file into the service")))
        }
        "LD_LIBRARY_PATH" | "BASH_ENV" | "PYTHONPATH" | "PERL5LIB" if !value.is_empty() => {
            Some((Severity::High, format!("{name}={value} makes the service load code from there")))
        }
        _ => None,
    };
    match (general, here) {
        (Some(general), Some(here)) => Some(if here.0 >= general.0 { here } else { general }),
        (general, here) => here.or(general),
    }
}

/// A line of an `EnvironmentFile`: [`judge_environment_code`], and a variable that points at a
/// place where anyone can write.
pub fn judge_environment_line(cfg: &Config, line: &str) -> Option<(Severity, String)> {
    let (name, value) = setting(line)?;
    let writable = ["/tmp", "/var/tmp", "/dev/shm", "/home/", "/run/user/"];
    let place = value
        .split([':', ' '])
        .find(|part| writable.iter().any(|d| part.starts_with(d)))
        .map(|part| (Severity::High, format!("{name} points to {part}, where a user can write")));
    match (judge_environment_code(cfg, line), place) {
        (Some(code), Some(place)) => Some(if code.0 >= place.0 { code } else { place }),
        (code, place) => code.or(place),
    }
}

/// The files a path with `*`, `?` or `[...]` in it names, as systemd expands them (one level at a time).
pub(crate) fn expand_glob(ctx: &ScanCtx, col: &mut Collector, pattern: &str) -> Vec<String> {
    let mut found = vec![String::new()];
    for part in pattern.split('/').filter(|p| !p.is_empty()) {
        let mut next = Vec::new();
        for base in &found {
            if part.contains(['*', '?', '[']) {
                let dir = if base.is_empty() { "/" } else { base.as_str() };
                next.extend(
                    ctx.sys
                        .dir_names(dir)
                        .into_iter()
                        .filter(|name| ssh::glob_name_matches(part, name))
                        .map(|name| format!("{base}/{name}")),
                );
            } else {
                next.push(format!("{base}/{part}"));
            }
        }
        found = next;
        if found.len() > 1000 {
            col.gap(format!("EnvironmentFile={pattern} names more than 1000 files: only the first 1000 were read"));
            found.truncate(1000);
        }
    }
    found
}

/// A name as `systemd-escape -u` gives it back: `-` is `/`, and `\xNN` is the character with that
/// code.
pub(crate) fn unescape_unit(name: &str) -> String {
    let bytes = name.as_bytes();
    let mut out = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        if bytes[at] == b'-' {
            out.push(b'/');
            at += 1;
        } else if bytes[at] == b'\\' && bytes.get(at + 1) == Some(&b'x') {
            match name.get(at + 2..at + 4).and_then(|hex| u8::from_str_radix(hex, 16).ok()) {
                Some(byte) => {
                    out.push(byte);
                    at += 4;
                }
                None => {
                    out.push(bytes[at]);
                    at += 1;
                }
            }
        } else {
            out.push(bytes[at]);
            at += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The longest text [`fill_specifiers`] and [`systemd_sees_in`] give: as much as a command is
/// analyzed in ([`crate::modules::common::ANALYZED_LINE`]), and systemd reads no longer line.
pub const FILLED_LIMIT: usize = crate::modules::common::ANALYZED_LINE;

fn note_filled_cut(written: usize) {
    crate::cutshort::note_later(format!(
        "Incomplete: a systemd line of {written} bytes came to more than {} MiB with its specifiers (%n, %i, ...) filled in; only its first {} MiB was looked at",
        FILLED_LIMIT / (1024 * 1024),
        FILLED_LIMIT / (1024 * 1024)
    ));
}

/// Fill in the specifiers of systemd (`%n`, `%N`, `%p`, `%P`, `%i`, `%I` (`%P` and `%I` are the unescaped forms), `%H`, `%h`, `%u`, `%U`,
/// `%t`, `%S`, `%C`, `%L`, `%E`, `%%`) in `text` for the unit `name` (the full name, with its
/// instance if it has one). The ones about the manager (`%h`, `%u`, `%U`, `%t`, `%S`, `%C`, `%L`,
/// `%E`) are given for a system unit only: a user's unit has other values. A specifier that is
/// not known or not given is left as it is, so that the caller sees that something is unfilled.
///
/// The text filled in stops at [`FILLED_LIMIT`] bytes (a note says so): `%n` is one byte per
/// specifier in the file and the name of the unit in what systemd reads, so a short line could
/// otherwise give a very long one.
pub fn fill_specifiers(text: &str, name: &str, hostname: &str, system: bool) -> String {
    let (stem, _suffix) = name.rsplit_once('.').unwrap_or((name, ""));
    let (prefix, instance) = stem.split_once('@').unwrap_or((stem, ""));
    let (unescaped_prefix, unescaped_instance) = (unescape_unit(prefix), unescape_unit(instance));
    let mut out = String::new();
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if out.len() >= FILLED_LIMIT {
            note_filled_cut(text.len());
            break;
        }
        if c != '%' {
            out.push(c);
            continue;
        }
        let Some(spec) = chars.next() else {
            out.push('%');
            break;
        };
        let given: Option<&str> = match spec {
            '%' => Some("%"),
            'n' => Some(name),
            'N' => Some(stem),
            'p' => Some(prefix),
            'P' => Some(unescaped_prefix.as_str()),
            'i' => (!instance.is_empty()).then_some(instance),
            'I' => (!instance.is_empty()).then_some(unescaped_instance.as_str()),
            'H' => Some(hostname),
            'h' => system.then_some("/root"),
            'u' => system.then_some("root"),
            'U' => system.then_some("0"),
            't' => system.then_some("/run"),
            'S' => system.then_some("/var/lib"),
            'C' => system.then_some("/var/cache"),
            'L' => system.then_some("/var/log"),
            'E' => system.then_some("/etc"),
            _ => None,
        };
        match given {
            Some(value) => out.push_str(value),
            None => {
                out.push('%');
                out.push(spec);
            }
        }
    }
    out
}

/// What a unit sets in its environment, from `Environment=` and from the files `EnvironmentFile=`
/// names (wildcards expanded, `%i` and `%I` filled in with each instance enabled or running): a service that
/// loads `LD_PRELOAD` or code from where anyone can write. The same for a unit file and a drop-in,
/// where none of it shows in a command. What cannot be expanded is noted.
/// `systemctl cat NAME` for the unit whose file is `path`: a unit in a user folder (`/etc/systemd/user`,
/// `~/.config/systemd/user`, `/run/user/...`) belongs to the user manager, and `systemctl cat` without
/// `--user` shows another unit, or none.
pub fn unit_cat(path: &str, name: &str) -> Verify {
    if is_user_unit_path(path) {
        Verify::cmd("systemctl --user cat").arg(name)
    } else {
        Verify::cmd("systemctl cat").arg(name)
    }
}

/// `systemctl status NAME`, in the same scope as [`unit_cat`].
pub fn unit_status(path: &str, name: &str) -> Verify {
    if is_user_unit_path(path) {
        Verify::cmd("systemctl --user status").arg(name)
    } else {
        Verify::cmd("systemctl status").arg(name)
    }
}

/// Is a unit file at this path one of the user manager's?
pub fn is_user_unit_path(path: &str) -> bool {
    path.contains("/systemd/user/") || path.contains("/systemd/user.control/") || path.starts_with("/run/user/")
}

pub(crate) fn environment_findings(
    ctx: &ScanCtx,
    col: &mut Collector,
    unit: &str,
    source: &str,
    entries: &[(String, String, String)],
    enabled: &HashSet<String>,
    seen: &mut HashSet<String>,
) {
    for (_, _, value) in entries.iter().filter(|(_, k, _)| k == "Environment") {
        for word in super::super::common::split_quoted(value) {
            let Some((severity, what)) = judge_environment_code(ctx.cfg, &word) else { continue };
            if !seen.insert(format!("{source}\0{word}")) {
                continue;
            }
            col.push(
                Finding::new(
                    severity,
                    MODULE,
                    "PERS-SYSTEMD-ENVFILE",
                    format!("{unit} sets a variable that loads code: {word}"),
                )
                .evidence(format!("{source}: Environment={value}"))
                .about([format!("{source}: Environment={value}")])
                .description(format!("The unit sets {what}."))
                .verify(unit_cat(source, unit)),
            );
        }
    }
    for (_, _, value) in entries.iter().filter(|(_, k, _)| k == "EnvironmentFile") {
        let named = value.trim().trim_start_matches('-');
        if !named.starts_with('/') {
            continue;
        }
        let mut patterns = vec![named.to_string()];
        if named.contains('%') {
            let hostname = hostname_of(ctx);
            // the manager's own values hold for a system unit, not for one of a user's
            let system = !source.contains("/systemd/user/") && !source.contains("/.config/systemd/");
            // a template: %i, %I, %n, %N ... are filled in for each instance that is enabled
            let (stem, suffix) = unit.split_once("@.").map(|(s, x)| (s.to_string(), x.to_string())).unwrap_or_default();
            let names: Vec<String> = if stem.is_empty() {
                vec![unit.to_string()]
            } else {
                enabled
                    .iter()
                    .filter_map(|n| {
                        n.strip_prefix(&format!("{stem}@"))?.strip_suffix(&format!(".{suffix}"))?;
                        Some(n.clone())
                    })
                    .collect()
            };
            patterns = names
                .iter()
                .map(|name| fill_specifiers(named, name, &hostname, system))
                .filter(|p| !p.contains('%'))
                .collect();
            if patterns.is_empty() {
                col.gap_outside_baseline(format!("{source}: EnvironmentFile={named} could not be read: it names an instance or a specifier (%) that no enabled unit fills in"));
                continue;
            }
        }
        let mut files: Vec<String> = Vec::new();
        for pattern in &patterns {
            files.extend(expand_glob(ctx, col, pattern));
        }
        files.sort();
        files.dedup();
        for file in files {
            if !seen.insert(file.clone()) {
                continue;
            }
            let Ok(body) = ctx.sys.read_string(&file) else { continue };
            // a file in /run is written again at every start: its contents are judged, but it is not
            // compared with the baseline
            if !system::walked(ctx, &file).starts_with("/run/") {
                // the target can lie anywhere, so what says that it is a new kind of file to an
                // older baseline is why it is recorded, not where it is
                record_as(ctx, col, &file, "environment-file");
            }
            for (n, line) in environment_lines(&body).into_iter().enumerate() {
                let Some((severity, what)) = judge_environment_line(ctx.cfg, line) else { continue };
                col.push(
                    Finding::new(severity, MODULE, "PERS-SYSTEMD-ENVFILE", format!("{file}, read by {unit}, {}", if severity == Severity::Critical { "loads code into the service" } else { "sets a risky variable" }))
                        .path(&file)
.evidence(format!("{file}:{}: {}\n(read by {source} through EnvironmentFile)", n + 1, line.trim()))
                        .about([format!("{file}: {}", line.trim())])
                        .description(format!("The unit reads this file for its environment: {what}. Debian's own files in /etc/default hold settings, not code to load."))
                        .verify(Verify::cmd("cat").arg(&file))
                        .verify(unit_cat(source, unit)),
                );
            }
        }
    }
}

pub(crate) fn active_units(ctx: &ScanCtx, col: &mut Collector) -> Option<HashSet<String>> {
    if !ctx.sys.is_live() {
        return None;
    }
    let bin = crate::external_tools::find_binary("systemctl")?;
    let args = [
        "list-units",
        "--all",
        "--type=service,timer,socket,path",
        "--state=active",
        "--no-legend",
        "--plain",
        "--no-pager",
    ];
    match crate::external_tools::run_capture(&bin, &args, 30) {
        Ok(o) => Some(o.stdout.lines().filter_map(|l| l.split_whitespace().next()).map(|s| s.to_string()).collect()),
        Err(e) => {
            col.note(format!("systemctl could not run: {e}"));
            None
        }
    }
}

pub(crate) struct UnitRef {
    abs: String,
    name: String,
    scope: &'static str,
    local: bool,
}

/// The folders unit files are read from, with their scope and whether the files in them are local.
fn unit_dirs(homes: &[(String, u32, String)]) -> Vec<(String, &'static str, bool)> {
    // in systemd's own order of precedence: the "control" folders (systemctl set-property) first
    let mut dirs: Vec<(String, &'static str, bool)> = vec![
        ("/etc/systemd/system.control".into(), "system", true),
        ("/run/systemd/system.control".into(), "system", true),
        ("/etc/systemd/system".into(), "system", true),
        // portable services' units (portablectl attach); the generators' folders in /run are not
        // read: their units are made from files read where they are (/etc/init.d, /etc/fstab)
        ("/etc/systemd/system.attached".into(), "system", true),
        ("/run/systemd/system".into(), "system", true),
        ("/run/systemd/system.attached".into(), "system", true),
        ("/usr/local/lib/systemd/system".into(), "system", true),
        ("/usr/lib/systemd/system".into(), "system", false),
        ("/lib/systemd/system".into(), "system", false),
        ("/etc/systemd/user".into(), "user", true),
        ("/etc/xdg/systemd/user".into(), "user", true),
        ("/run/systemd/user".into(), "user", true),
        ("/usr/local/lib/systemd/user".into(), "user", true),
        ("/usr/local/share/systemd/user".into(), "user", true),
        ("/usr/share/systemd/user".into(), "user", false),
        ("/usr/lib/systemd/user".into(), "user", false),
    ];
    for (_, uid, home) in homes {
        dirs.push((format!("{home}/.config/systemd/user.control"), "user", true));
        dirs.push((format!("{home}/.config/systemd/user"), "user", true));
        dirs.push((format!("{home}/.local/share/systemd/user"), "user", true));
        // "systemctl --user --runtime": gone at logout, and the user can write there
        dirs.push((format!("/run/user/{uid}/systemd/user.control"), "user", true));
        dirs.push((format!("/run/user/{uid}/systemd/user"), "user", true));
    }
    dirs
}

/// What step 1 found: the unit files to read, the units that are enabled, and what is switched on.
struct FoundUnits {
    enabled: HashSet<String>,
    units: Vec<UnitRef>,
    switched_on: std::collections::BTreeMap<String, String>,
}

/// Step 1: find unit files and enabled units (links in *.wants/*.requires).
fn find_units(
    ctx: &ScanCtx,
    col: &mut Collector,
    dirs: &[(String, &'static str, bool)],
    places: &HashSet<PathBuf>,
) -> FoundUnits {
    let mut enabled: HashSet<String> = HashSet::new();
    let mut seen_real = HashSet::new();
    let mut units: Vec<UnitRef> = Vec::new();
    let mut switched_on = std::collections::BTreeMap::new();
    for (dir, scope, local) in dirs {
        let real = ctx.sys.path(dir);
        let canon = ctx.sys.canonicalize_real(&real).unwrap_or_else(|_| real.clone());
        if !seen_real.insert(canon) || !ctx.sys.may_read(dir) {
            continue;
        }
        for e in ctx.sys.walk(&real).max_depth(2).filter_map(|e| e.ok()) {
            let name = e.file_name().to_string_lossy().into_owned();
            if !is_any_unit(&name) {
                continue;
            }
            let abs = ctx.sys.display(e.path());
            let parent = e
                .path()
                .parent()
                .and_then(|p| p.file_name())
                .map(|f| f.to_string_lossy().into_owned())
                .unwrap_or_default();
            let in_wants = e.depth() == 2
                && (parent.ends_with(".wants") || parent.ends_with(".requires") || parent.ends_with(".upholds"));
            // what is enabled, for the baseline; /run is empty again after a restart
            if in_wants && !abs.starts_with("/run/") {
                let target = match ctx.sys.read_link(&abs) {
                    Some(t) => crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&abs, &t)),
                    None => format!(
                        "a file, sha256 {}",
                        ctx.sys
                            .open_entry(&e)
                            .ok()
                            .and_then(|f| ctx.sys.sha256_once(f, 1024 * 1024).map(|h| h.0))
                            .unwrap_or_else(|| "(content not checked)".into())
                    ),
                };
                switched_on.insert(abs.clone(), target);
            }
            if in_wants {
                if is_unit_name(&name) {
                    enabled.insert(name.clone());
                }
                // every kind of unit (a .mount or .target can start things too), not only four
                if e.path_is_symlink() {
                    if let Some(t) = ctx.sys.read_link(&abs) {
                        let target = ctx.sys.resolve_link_target(&abs, &t);
                        let place = unit_place(ctx, &target, places);
                        if place == Place::Gone {
                            col.push(dangling_finding(&abs, &t, &name));
                        }
                        if place == Place::Odd {
                            col.push(
                                Finding::new(Severity::High, MODULE, "PERS-SYSTEMD-LINK", format!("Enabled unit points to an unusual location: {name}"))
                                    .path(&abs)
.evidence(format!("{abs} -> {t}"))
                                    .about([format!("{abs} -> {t}")])
                                    .description("The unit is enabled through a symlink pointing outside systemd's normal directories. That way a unit file can be hidden in e.g. /tmp or /opt.")
                                    .verify(Verify::cmd("ls -l").arg(&abs))
                                    .verify(unit_cat(&abs, &name)),
                            );
                            // what it leads to is read in any case
                            units.push(UnitRef { abs: followed(ctx, &target), name: name.clone(), scope, local: true });
                        }
                    }
                }
                continue;
            }
            if !is_unit_name(&name) {
                continue;
            }
            if e.depth() == 1 {
                units.push(UnitRef { abs, name, scope, local: *local });
            }
        }
    }
    FoundUnits { enabled, units, switched_on }
}

/// Follows a unit file that is a link: (is it a link, the file that is read, the target when it is outside
/// systemd's own folders). None for a masked unit.
fn follow_unit_link(
    ctx: &ScanCtx,
    col: &mut Collector,
    u: &UnitRef,
    places: &HashSet<PathBuf>,
) -> Option<(bool, String, Option<String>)> {
    let is_link = ctx.sys.symlink_metadata(&u.abs).map(|m| m.file_type().is_symlink()).unwrap_or(false);
    let mut read_from = u.abs.clone();
    // a unit file that is a link to a file outside systemd's own folders (`systemctl link
    // /opt/app/x.service`) is a local unit like any other, and the file it leads to is the unit
    let mut linked_out: Option<String> = None;
    if is_link {
        if let Some(t) = ctx.sys.read_link(&u.abs) {
            let target = ctx.sys.resolve_link_target(&u.abs, &t);
            if target == "/dev/null" {
                return None; // masked unit
            }
            let place = unit_place(ctx, &target, places);
            if u.local && place == Place::Gone {
                col.push(dangling_finding(&u.abs, &t, &u.name));
            }
            if u.local && place == Place::Odd {
                col.push(
                        Finding::new(Severity::High, MODULE, "PERS-SYSTEMD-LINK", format!("Unit file is a link to an unusual location: {}", u.name))
                            .evidence(format!("{} -> {t}", u.abs))
                            .about([format!("{} -> {t}", u.abs)])
                            .description("The unit file is a symlink to a file outside systemd's normal directories, so the unit can live anywhere, in /tmp or /opt, say.")
                            .verify(Verify::cmd("ls -l").arg(&u.abs))
                            .verify(unit_cat(&u.abs, &u.name)),
                    );
                linked_out = Some(target.clone());
            }
            read_from = target;
        }
    }
    Some((is_link, read_from, linked_out))
}

/// What `report_unit` knows about one unit that has been read.
struct UnitFacts<'a> {
    exec: &'a [String],
    envs: &'a [String],
    timer_info: &'a [String],
    text: &'a str,
    read_from: &'a str,
    is_enabled: bool,
    is_active: Option<bool>,
    real_local: bool,
    runtime_link: bool,
    /// The settings that change what the service runs without an `Exec` line (see `hooks::replacing`).
    replacing: &'a [(String, String)],
}

/// What is suspicious in a unit's commands and environment, and in the text it feeds its service.
fn unit_issues<'a>(
    ctx: &ScanCtx,
    u: &UnitRef,
    lines: impl Iterator<Item = &'a String>,
    replacing: &[(String, String)],
    own: bool,
) -> Vec<CmdIssue> {
    let mut issues = Vec::new();
    let host = hostname_of(ctx);
    let lines: Vec<&String> = lines.collect();
    for line in &lines {
        let cmd =
            line.split_once('=').map(|(_, v)| v.trim_start_matches(['-', '@', ':', '+', '!', '|'])).unwrap_or(line);
        // as the file says it, and as systemd runs it (escapes, quotes, %T)
        merge_issues(&mut issues, analyze_as_systemd_runs(cmd, own, ctx.cfg, &u.name, &host, u.scope == "system"));
    }
    // a file one command line of the unit downloads and a later one runs (`ExecStartPre=wget -O
    // /opt/a …`, `ExecStart=/opt/a`), in the order systemd runs them, whatever the file's order
    let mut in_order = lines.clone();
    in_order.sort_by_key(|line| run_order(line.split_once('=').map_or("", |(key, _)| key)));
    let commands: Vec<&str> = in_order
        .iter()
        .map(|line| {
            line.split_once('=').map(|(_, v)| v.trim_start_matches(['-', '@', ':', '+', '!', '|'])).unwrap_or(line)
        })
        .collect();
    if let Some((severity, reason)) = crate::modules::common::runs_saved_download(&commands.join("\n")) {
        merge_issues(&mut issues, vec![CmdIssue { severity, reason }]);
    }
    // the text fed to the service's input is read as commands (a shell reads it so), as in a drop-in
    for command in replacing.iter().filter_map(|(k, v)| hooks::input_commands(k, v)).flatten() {
        merge_issues(&mut issues, analyze_as_systemd_runs(&command, own, ctx.cfg, &u.name, &host, u.scope == "system"));
    }
    issues
}

/// When systemd runs the command lines of a key: the check, those before the start, the start,
/// those after it, then reload and stop. Other keys come last.
fn run_order(key: &str) -> usize {
    ["ExecCondition", "ExecStartPre", "ExecStart", "ExecStartPost", "ExecReload", "ExecStop", "ExecStopPost"]
        .iter()
        .position(|k| *k == key)
        .unwrap_or(usize::MAX)
}

/// What a local unit lays over the system or feeds its service, judged as a drop-in's is (the
/// worst of its settings, see `hooks::replacing`).
fn replaced_by(ctx: &ScanCtx, replacing: &[(String, String)], local: bool) -> Option<(Severity, String)> {
    if !local || replacing.is_empty() {
        return None;
    }
    let people = super::python::accounts(ctx);
    replacing.iter().filter_map(|(k, v)| hooks::replacing(ctx, &people, k, v)).max_by_key(|(s, _)| *s)
}

/// The findings of one unit: a suspicious command, or a local unit that is not allowed by name.
fn report_unit(ctx: &ScanCtx, col: &mut Collector, u: &UnitRef, f: &UnitFacts) {
    let UnitFacts {
        exec,
        envs,
        timer_info,
        text,
        read_from,
        is_enabled,
        is_active,
        real_local,
        runtime_link,
        replacing,
    } = *f;
    // a user's own services naturally point into the home folder
    let own = u.scope == "user" && ["/home/", "/root/", "/run/user/"].iter().any(|d| u.abs.starts_with(d));
    let mut issues = unit_issues(ctx, u, exec.iter().chain(envs.iter()), replacing, own);
    let replaced = replaced_by(ctx, replacing, real_local || runtime_link);
    let replaced_high = replaced.as_ref().is_some_and(|(s, _)| *s >= Severity::High);
    let replaced_note = replaced
        .as_ref()
        .map(|(_, what)| format!("\nIt changes what the service runs without an Exec line: {what}"))
        .unwrap_or_default();
    if !u.local {
        // units from packages (/usr/lib/systemd): debsums catches changes; report clear backdoors only
        issues.retain(|i| i.severity == Severity::Critical);
    }
    let state = format!(
        "{}{}",
        if is_enabled { "enabled" } else { "not enabled" },
        match is_active {
            Some(true) => ", active",
            Some(false) => ", inactive",
            None => "",
        }
    );
    // what a path or socket unit waits for
    let triggers =
        if u.name.ends_with(".path") || u.name.ends_with(".socket") { hooks::trigger_lines(text) } else { Vec::new() };
    let replacing_lines = replacing.iter().map(|(k, v)| format!("{k}={v}"));
    let body: Vec<String> = exec
        .iter()
        .chain(envs.iter())
        .chain(timer_info.iter())
        .chain(triggers.iter())
        .cloned()
        .chain(replacing_lines)
        .collect();
    let evidence = format!(
        "{}{} ({}, {state})\n{}{replaced_note}",
        u.abs,
        if read_from != u.abs { format!(" -> {read_from}") } else { String::new() },
        u.scope,
        clip(&body.join("\n"), 800)
    );
    // the unit, and each thing it runs or waits for
    let from = if read_from != u.abs { format!("{} -> {read_from}", u.abs) } else { u.abs.clone() };
    let about: Vec<String> =
        std::iter::once(from).chain(body.iter().map(|line| format!("{}: {line}", u.abs))).collect();
    let kind = match u.name.rsplit('.').next() {
        Some("timer") => "timer",
        Some("path") => "path trigger",
        Some("socket") => "socket",
        _ => "unit",
    };

    if let Some(mut f) = issue_finding(
        "PERS-SYSTEMD-EXEC",
        format!("Suspicious command in systemd {kind}: {}", u.name),
        &issues,
        evidence.clone(),
        "The unit starts something that looks like a backdoor or a downloaded script.",
    ) {
        if is_enabled && f.severity == Severity::High {
            f.severity = Severity::Critical;
        }
        f.severity = f.severity.max(replaced.as_ref().map(|(s, _)| *s).unwrap_or(f.severity));
        col.push(
            f.about(&about)
                .verify(unit_cat(&u.abs, &u.name))
                .verify(unit_status(&u.abs, &u.name))
                .verify(Verify::cmd("dpkg -S").arg(read_from)),
        );
    } else if real_local && u.scope == "system" && (replaced_high || !ctx.cfg.allowed_systemd_units.contains(&u.name)) {
        // timers and path triggers run things later; a socket lets the network start them; a name
        // that is allowed does not cover a unit that lays files over the system's
        let sev = if is_enabled
            && (kind == "timer" || kind == "path trigger" || kind == "socket" && hooks::listens_to_network(&triggers))
        {
            Severity::Medium
        } else {
            Severity::Low
        };
        let sev = sev.max(replaced.as_ref().map(|(s, _)| *s).unwrap_or(sev));
        col.push(
                Finding::new(sev, MODULE, "PERS-SYSTEMD-LOCAL", format!("Locally created systemd {kind}: {}", u.name))
                    .evidence(evidence.clone())
                    .about(&about)
                    .description("The unit file is in /etc/systemd/system (or /usr/local) and does not come from a package. Check that it is intended and otherwise add it to allowed_systemd_units.")
                    .verify(unit_cat(&u.abs, &u.name))
                    .verify(Verify::cmd("dpkg -S").arg(&u.abs))
                    .verify("systemctl list-timers --all"),
            );
    } else if (real_local || runtime_link)
        && u.scope == "user"
        && !u.abs.starts_with("/etc/")
        && (replaced_high || !ctx.cfg.allowed_systemd_units.contains(&u.name))
    {
        let place = if u.abs.starts_with("/run/user/") {
            "systemd user unit that lasts until logout"
        } else if own {
            "systemd user unit in a home directory"
        } else {
            "Locally added systemd user unit"
        };
        col.push(
                Finding::new((if is_enabled { Severity::Medium } else { Severity::Low }).max(replaced.as_ref().map(|(s, _)| *s).unwrap_or(Severity::Low)), MODULE, "PERS-SYSTEMD-USER", format!("{place}: {}", u.name))
                    .evidence(evidence.clone())
                    .about(&about)
                    .description("User units start when the user logs in (or at boot with lingering) and need no root privileges – a common way to survive reboots.")
                    .verify(Verify::cmd("cat").arg(&u.abs))
                    .verify("loginctl list-users; ls /var/lib/systemd/linger"),
            );
    }
}

/// What step 2 needs to know about all the units while it reads one of them.
struct Reading<'a> {
    places: &'a HashSet<PathBuf>,
    enabled: &'a HashSet<String>,
    active: &'a Option<HashSet<String>>,
    instances: &'a HashSet<String>,
    env_files_seen: HashSet<String>,
}

/// Step 2 for one unit: read it, report what is wrong with it, and return its line for the inventory
/// (None for a masked or unreadable unit, or one that is not local).
fn assess_unit(ctx: &ScanCtx, col: &mut Collector, u: UnitRef, rd: &mut Reading) -> Option<UnitSummary> {
    let (places, enabled, active, instances) = (rd.places, rd.enabled, rd.active, rd.instances);
    {
        let (is_link, read_from, linked_out) = follow_unit_link(ctx, col, &u, places)?;
        let Ok(text) = ctx.sys.read_string(&read_from) else { return None };
        let entries = parse_systemd_unit(&text);
        environment_findings(ctx, col, &u.name, &u.abs, &entries, instances, &mut rd.env_files_seen);
        let exec: Vec<String> = entries
            .iter()
            .filter(|(_, k, _)| EXEC_KEYS.contains(&k.as_str()))
            .map(|(_, k, v)| format!("{k}={v}"))
            .collect();
        let envs: Vec<String> = entries
            .iter()
            .filter(|(_, k, _)| k == "Environment" || k == "EnvironmentFile")
            .map(|(_, k, v)| format!("{k}={v}"))
            .collect();
        let replacing: Vec<(String, String)> = entries
            .iter()
            .filter(|(_, k, v)| !v.is_empty() && hooks::REPLACING_KEYS.contains(&k.as_str()))
            .map(|(_, k, v)| (k.clone(), v.clone()))
            .collect();
        let timer_info: Vec<String> =
            entries.iter().filter(|(s, _, _)| s == "Timer").map(|(_, k, v)| format!("{k}={v}")).collect();
        let is_enabled = enabled.contains(&u.name);
        let is_active = active.as_ref().map(|a| a.contains(&u.name));
        let real_local = u.local && (!is_link || linked_out.is_some());
        // folders emptied at every logout or boot are not recorded in the baseline
        let passing =
            ["/run/user/", "/run/systemd/user/", "/run/systemd/system.control/"].iter().any(|d| u.abs.starts_with(d));
        // a unit linked until logout ("systemctl --user --runtime link") counts like a file
        let runtime_link = is_link && u.abs.starts_with("/run/user/");

        if real_local {
            if !passing {
                record(ctx, col, &u.abs);
            }
            check_perms(ctx, col, &u.abs, "PERS-SYSTEMD-PERMS", "systemd unit");
        }

        let facts = UnitFacts {
            exec: &exec,
            envs: &envs,
            timer_info: &timer_info,
            text: &text,
            read_from: &read_from,
            is_enabled,
            is_active,
            real_local,
            runtime_link,
            replacing: &replacing,
        };
        report_unit(ctx, col, &u, &facts);

        u.local.then(|| UnitSummary {
            name: u.name,
            path: u.abs,
            scope: u.scope.to_string(),
            enabled: is_enabled,
            active: is_active,
            local: real_local,
            exec,
        })
    }
}

pub(crate) fn check_systemd(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let active = active_units(ctx, col);
    let dirs = unit_dirs(homes);
    // the folders a unit link may lead into, as they are for real
    let places: HashSet<PathBuf> = dirs
        .iter()
        .filter_map(|(dir, _, _)| ctx.sys.canonicalize_real(&ctx.sys.path(dir)).ok())
        .map(|real| PathBuf::from(ctx.sys.display(&real)))
        .collect();
    let FoundUnits { enabled, units, switched_on } = find_units(ctx, col, &dirs, &places);
    // a template is filled in with each instance there is: enabled, or running now (started by a
    // socket or another unit without being enabled)
    let instances: HashSet<String> = enabled.iter().chain(active.iter().flatten()).cloned().collect();
    let mut rd = Reading {
        places: &places,
        enabled: &enabled,
        active: &active,
        instances: &instances,
        env_files_seen: HashSet::new(),
    };
    let mut summaries: Vec<UnitSummary> = units.into_iter().filter_map(|u| assess_unit(ctx, col, u, &mut rd)).collect();
    summaries.sort_by(|a, b| a.name.cmp(&b.name));
    col.inventory.units = summaries;
    col.inventory.enabled_units = Some(switched_on);
}

// ---------------------------------------------------------------- cron
