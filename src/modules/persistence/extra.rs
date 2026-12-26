//! More persistence locations: udev rules, queued at jobs, added certificate authorities, TLS and
//! SSH host keys, and accounts with privileged groups (for the baseline).

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, clip, max_severity, mode_string, reasons};
use crate::modules::{Collector, ScanCtx};
use crate::procinfo::Account;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

/// Groups that give (nearly) root power.
pub const PRIVILEGED_GROUPS: [&str; 12] =
    ["root", "sudo", "wheel", "adm", "shadow", "disk", "docker", "lxd", "libvirt", "kmem", "incus-admin", "incus"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub name: String,
    pub uid: u32,
    pub shell: String,
    /// Has a usable password (`None` when /etc/shadow could not be read).
    pub password: Option<bool>,
    /// Privileged groups the account belongs to.
    pub groups: Vec<String>,
}

pub fn is_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or("");
    !matches!(base, "nologin" | "false" | "true" | "sync" | "halt" | "shutdown" | "")
}

pub fn collect_accounts(ctx: &ScanCtx, accounts: &[Account]) -> Vec<AccountEntry> {
    let shadow = ctx.sys.read_string("/etc/shadow").ok();
    let group = ctx.sys.read_string("/etc/group").unwrap_or_default();
    let groups = crate::account_lines::groups(&group).0;
    let mut out: Vec<AccountEntry> = accounts
        .iter()
        .map(|a| {
            let password = shadow.as_ref().and_then(|s| {
                s.split('\n').find_map(|l| {
                    let mut f = l.trim_start().split(':');
                    (f.next() == Some(a.name.as_str())).then(|| {
                        let p = f.next().unwrap_or("");
                        !(p.starts_with('!') || p.starts_with('*'))
                    })
                })
            });
            // read as glibc reads the file; GID 0 is the root group under any name (`sudox:x: 0:anna`)
            let member_of: Vec<String> = groups
                .iter()
                .filter(|g| g.gid == 0 || PRIVILEGED_GROUPS.contains(&g.name))
                .filter(|g| g.gid == a.gid || g.members.contains(&a.name.as_str()))
                .map(|g| g.name.to_string())
                .collect();
            AccountEntry { name: a.name.clone(), uid: a.uid, shell: a.shell.clone(), password, groups: member_of }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Lines of a rules file as udev reads them: a line that ends in `\` goes on with the next. Each is
/// the number of the line it began on and its text.
pub fn joined_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        let part = raw.trim_end();
        if let Some(before) = part.strip_suffix('\\') {
            joined.push_str(before);
            pending = Some((start, joined));
        } else {
            joined.push_str(part);
            out.push((start, joined));
        }
    }
    out.extend(pending);
    out
}

/// Rules as udev reads them (systemd's udev-rules.c): a line whose first character that is not a
/// space is `#` is skipped before lines are joined, so a comment never starts a continuation and
/// never takes the next line with it, and one inside a continued rule is left out without ending
/// it. Then a line that ends in `\` goes on with the next.
pub fn udev_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        if raw.trim_start().starts_with('#') {
            continue;
        }
        let (start, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        let part = raw.trim_end();
        if let Some(before) = part.strip_suffix('\\') {
            joined.push_str(before);
            pending = Some((start, joined));
        } else {
            joined.push_str(part);
            out.push((start, joined));
        }
    }
    out.extend(pending);
    out
}

/// The parts of a udev rule: (key, the word in `{...}` after it, operator, value). Spaces around the
/// operator are allowed, as udev allows them. A value may have a prefix: `e"…"` with C escapes
/// (`\"`, `\\`, `\n`, `\t`, `\xHH` …) and `i"…"` (a match without case), as systemd 257 takes them.
/// A part that cannot be read is passed over up to the next `,`, and the rest of the rule is read.
pub fn udev_rule_parts(rule: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let mut chars = rule.chars().peekable();
    // past what cannot be read: to the next `,` outside a quoted value
    let skip_part = |chars: &mut std::iter::Peekable<std::str::Chars>| {
        let mut quoted = false;
        while let Some(c) = chars.next() {
            match c {
                '\\' if quoted => {
                    chars.next();
                }
                '"' => quoted = !quoted,
                ',' if !quoted => break,
                _ => {}
            }
        }
    };
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        if chars.peek().is_none() {
            break;
        }
        let mut key = String::new();
        while let Some(c) = chars.peek().copied().filter(|c| c.is_ascii_alphanumeric() || *c == '_') {
            key.push(c);
            chars.next();
        }
        let mut attr = String::new();
        if chars.peek() == Some(&'{') {
            chars.next();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                attr.push(c);
            }
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut op = String::new();
        while let Some(c) = chars.peek().copied().filter(|c| "=!+-:".contains(*c)) {
            op.push(c);
            chars.next();
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let escapes = match chars.peek() {
            Some('e') => {
                chars.next();
                true
            }
            Some('i') => {
                chars.next();
                false
            }
            _ => false,
        };
        if key.is_empty() || op.is_empty() || chars.peek() != Some(&'"') {
            skip_part(&mut chars);
            continue;
        }
        chars.next();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' if escapes => match chars.next() {
                    Some('n') => value.push('\n'),
                    Some('t') => value.push('\t'),
                    Some('r') => value.push('\r'),
                    Some('a') => value.push('\u{7}'),
                    Some('b') => value.push('\u{8}'),
                    Some('f') => value.push('\u{c}'),
                    Some('v') => value.push('\u{b}'),
                    Some('x') => {
                        let hex: String = (0..2).filter_map(|_| chars.next_if(char::is_ascii_hexdigit)).collect();
                        if let Some(c) = u8::from_str_radix(&hex, 16).ok().map(char::from) {
                            value.push(c);
                        }
                    }
                    Some(other) => value.push(other),
                    None => {}
                },
                '\\' if chars.peek() == Some(&'"') => {
                    value.push('"');
                    chars.next();
                }
                '"' => break,
                c => value.push(c),
            }
        }
        out.push((key, attr, op, value));
    }
    out
}

/// The command a rule part runs: `RUN` (but not `RUN{builtin}`), `PROGRAM` and `IMPORT{program}`.
fn udev_command(key: &str, attr: &str) -> bool {
    match key {
        "RUN" => attr.is_empty() || attr == "program",
        "PROGRAM" => true,
        "IMPORT" => attr == "program",
        _ => false,
    }
}

/// Where udev reads rules, the packages' own folder last.
const UDEV_RULES: [&str; 4] =
    ["/etc/udev/rules.d", "/usr/local/lib/udev/rules.d", "/run/udev/rules.d", "/usr/lib/udev/rules.d"];

/// What one finding of a rule file is about: a program that some lines run, or the variable that
/// another rule runs as a command.
struct UdevGroup {
    program: String,
    /// The variable (`ENV{NAME}`) this is the value of, if it is.
    variable: Option<String>,
    severity: Severity,
    why: String,
    shown: String,
    lines: Vec<(usize, String)>,
}

/// A rules file that was read.
struct RuleFile {
    dir: &'static str,
    path: String,
    name: String,
    text: String,
    from_package: bool,
}

/// The programs a command runs, as udev finds them: the first by its path (a bare name is one of
/// udev's own, in /usr/lib/udev); one it starts, by the system's folders.
fn resolved_programs(ctx: &ScanCtx, command: &str) -> Vec<String> {
    run_programs(command)
        .into_iter()
        .enumerate()
        .map(|(n, word)| {
            if n == 0 || word.contains('/') {
                return word;
            }
            ["/usr/bin", "/bin", "/usr/sbin", "/sbin"]
                .iter()
                .map(|d| format!("{d}/{word}"))
                .find(|p| ctx.sys.exists(p))
                .unwrap_or_else(|| format!("/usr/bin/{word}"))
        })
        .collect()
}

/// Judge the command of a rule (or the value of a variable another rule runs): (severity, what is
/// wrong, the program shown), or `None` when it is safe.
fn judge_command(ctx: &ScanCtx, command: &str, from_package: bool) -> Option<(Severity, String, String)> {
    let issues = analyze_command(command, ctx.cfg);
    let programs = resolved_programs(ctx, command);
    let program = programs.last().cloned().unwrap_or_default();
    match max_severity(&issues) {
        Some(s) if s >= Severity::High => Some((s, format!("Suspicious: {}.", reasons(&issues)), program)),
        // an interpreter and the script it is given, a wrapper and what it starts: all of it runs
        _ => programs
            .iter()
            .filter_map(|p| judge_udev_program(ctx, p, from_package))
            .max_by_key(|(severity, _)| *severity)
            .map(|(severity, why)| (severity, why, program)),
    }
}

pub fn check_udev(ctx: &ScanCtx, col: &mut Collector) {
    let has_dpkg = ctx.sys.exists("/var/lib/dpkg/status");
    let mut files: Vec<RuleFile> = Vec::new();
    for dir in UDEV_RULES {
        let paths: Vec<String> = super::listed(ctx, col, dir)
            .into_iter()
            .filter(|n| n.ends_with(".rules"))
            .map(|n| format!("{dir}/{n}"))
            .collect();
        // the rule files a package ships, as it ships them (checked against dpkg's checksums)
        let owned = has_dpkg.then(|| crate::pkgverify::owned_paths(ctx.sys, &paths));
        for path in paths {
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            let from_package = owned.as_ref().is_some_and(|owned| owned.contains(&path));
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            files.push(RuleFile { dir, path, name, text, from_package });
        }
    }
    // the packages' folder: a file there that no package ships was put there by hand
    for file in files.iter().filter(|f| f.dir == "/usr/lib/udev/rules.d" && has_dpkg && !f.from_package) {
        let (path, name) = (&file.path, &file.name);
        col.push(
            Finding::new(Severity::Medium, MODULE, "PERS-UDEV-UNOWNED", format!("A udev rule among the packages' that no package ships: {name}"))
                .evidence(path.clone())
                .about([format!("{path} content {}", crate::finding::fingerprint(&file.text))])
                .description("Rules in /usr/lib/udev/rules.d come from packages. This one is listed by no installed package with its checksum, so it was put there another way; udev runs what it says as root when a device appears.")
                .verify(Verify::cmd("dpkg -S").arg(path))
                .verify(Verify::cmd("cat").arg(path)),
        );
    }
    // the variables whose value some rule runs as a command (`RUN+="$env{REMOVE_CMD}"`): a rule that
    // sets one of them decides what runs as root
    let mut run_from: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for file in &files {
        for (_, rule) in udev_lines(&file.text) {
            for (key, attr, _, value) in udev_rule_parts(rule.trim()) {
                if udev_command(&key, &attr) {
                    run_from.extend(super::udev_command::env_names_in(&value));
                }
            }
        }
    }
    for file in &files {
        let RuleFile { path, name, text, from_package, .. } = file;
        // one finding for each program a file runs (or variable it sets), with every line that does:
        // the same thing is not to be approved once for each line
        let mut groups: Vec<UdevGroup> = Vec::new();
        for (lineno, rule) in udev_lines(text) {
            let t = rule.trim();
            for (key, attr, op, value) in udev_rule_parts(t) {
                let variable = (key == "ENV" && matches!(op.as_str(), "=" | "+=" | ":=") && run_from.contains(&attr))
                    .then(|| attr.clone());
                if !udev_command(&key, &attr) && variable.is_none() {
                    continue;
                }
                let Some((sev, why, program)) = judge_command(ctx, &value, *from_package) else { continue };
                let shown = if variable.is_some() {
                    format!("ENV{{{attr}}}, which another rule runs")
                } else if attr.is_empty() {
                    key.clone()
                } else {
                    format!("{key}{{{attr}}}")
                };
                let line = (lineno, t.to_string());
                match groups.iter_mut().find(|g| g.program == program && g.variable == variable) {
                    Some(group) => {
                        group.lines.push(line);
                        if sev > group.severity {
                            (group.severity, group.why, group.shown) = (sev, why, shown);
                        }
                    }
                    None => groups.push(UdevGroup { program, variable, severity: sev, why, shown, lines: vec![line] }),
                }
            }
        }
        for group in groups {
            let evidence: Vec<String> =
                group.lines.iter().map(|(n, t)| format!("{path}:{n}: {}", clip(t, 300))).collect();
            let title = match &group.variable {
                Some(variable) => format!("udev rule sets the command that another rule runs ({variable}): {name}"),
                None => format!(
                    "udev rule runs {}: {name}",
                    if group.severity >= Severity::High { "a suspicious command" } else { "a program of no package" }
                ),
            };
            col.push(
                Finding::new(group.severity, MODULE, "PERS-UDEV", title)
                    .evidence(evidence.join("\n"))
                    .about(group.lines.iter().map(|(_, t)| format!("{path}: {t}")))
                    .description(format!(
                        "udev runs this ({}) as root when a device appears (also at every boot). {}",
                        group.shown, group.why
                    ))
                    .verify(Verify::cmd("cat").arg(path))
                    .verify(Verify::cmd("dpkg -S").arg(path))
                    .verify(Verify::cmd("ls -l").arg(&group.program)),
            );
        }
    }
}

pub use super::udev_command::run_programs;

/// What is wrong with a program a udev rule starts, when the command line itself is not
/// suspicious: (severity, what is wrong, said plainly). `None` when it is safe: it belongs to root
/// and nobody else can change it (nor the folders it is in), and it is a file that an installed
/// package ships unchanged (udev's own helpers in /usr/lib/udev among them), or one of the scripts
/// console-setup writes, with nothing else in it, started by the package's own unchanged rule (see
/// `exceptions::CONSOLE_SETUP_SCRIPTS`). Where there is no package database to ask (a folder that
/// is not a system), a file in the system's own folders, `/usr/local` apart, counts as safe.
fn judge_udev_program(ctx: &ScanCtx, program: &str, rule_from_package: bool) -> Option<(Severity, String)> {
    // a bare name is one of udev's own helpers in /usr/lib/udev
    let path = if program.starts_with('/') { program.to_string() } else { format!("/usr/lib/udev/{program}") };
    let real = super::system::walked(ctx, &path);
    if let Ok(m) = ctx.sys.metadata(&real) {
        let others =
            crate::perms::group_or_others_write(m.mode()) && !(m.gid() == 0 && !crate::perms::others_write(m.mode()));
        if others || ctx.sys.is_live() && m.uid() != 0 {
            return Some((
                Severity::High,
                format!("{program} can be changed by others than root (owner {}:{}, mode {}): whoever can write it has their code run as root at every boot.", m.uid(), m.gid(), mode_string(m.mode())),
            ));
        }
    }
    let folder = real.rsplit_once('/').map_or("/", |(f, _)| if f.is_empty() { "/" } else { f });
    if let Some(why) = super::unsafe_library_folder(ctx, folder) {
        return Some((
            Severity::High,
            format!("{program} is in {why}: whoever can write there can put their own program in its place, run as root at every boot."),
        ));
    }
    // a program that is not there runs nothing: a rule of a package often names the program of a
    // package that is only recommended (the folder it would be in is judged above). Another error
    // is not "not there": then the program was not looked at
    match ctx.sys.metadata(&real) {
        Ok(_) => {}
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound) || e.raw_os_error() == Some(20) => {
            return if rule_from_package {
                None
            } else {
                Some((
                    Severity::Low,
                    format!("{program} does not exist, so nothing runs for this rule until someone puts a program there, which would then run as root."),
                ))
            };
        }
        Err(e) => {
            return Some((
                Severity::Low,
                format!("{program} could not be looked at ({e}), so it was not judged. Check it by hand."),
            ));
        }
    }
    if crate::exceptions::CONSOLE_SETUP_SCRIPTS.contains(&real.as_str()) {
        let text = ctx.sys.read_string(&real).unwrap_or_default();
        let strange: Vec<&str> = text.lines().filter(|line| !console_setup_line(line)).collect();
        if !strange.is_empty() {
            return Some((
                Severity::High,
                format!("{program} is a script console-setup writes to set the console's font and keyboard, but it holds other commands too: {}. It runs as root at every boot.", clip(&strange.join(" | "), 300)),
            ));
        }
        if rule_from_package {
            return None;
        }
    } else if ctx.sys.exists("/var/lib/dpkg/status") {
        // the file as a package ships it, checked against dpkg's checksum: a new file among the
        // system's own, which debsums does not see, is no package's
        if crate::pkgverify::owned_paths(ctx.sys, std::slice::from_ref(&real)).contains(&real) {
            return None;
        }
    } else if crate::exceptions::is_package_program(&real) {
        return None;
    }
    let place = if real.starts_with("/etc/") {
        "a file in /etc"
    } else if crate::exceptions::comes_from(&real, &[crate::exceptions::Origin::UsrLocal]) {
        "a file in /usr/local"
    } else if crate::exceptions::is_package_program(&real) {
        "a file among the system's own programs"
    } else {
        "a file outside the system's own folders"
    };
    Some((
        Severity::Medium,
        format!(
            "{program} is {place} that no installed package ships as it is{}. Check what it does and who put it there.",
            if rule_from_package { "" } else { ", started by a rule no package ships as it is" }
        ),
    ))
}

/// Is the line one that setupcon writes into the console-setup scripts: setting the console's
/// font or keyboard, the UTF-8 escape, its marker files in /run/console-setup, and the shell around
/// them (`if`, `for`, `{ : ... }`), with input and output only to devices and those markers?
pub fn console_setup_line(line: &str) -> bool {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return true;
    }
    if t.contains('`') || t.contains("$(") || t.contains('|') || t.contains('&') {
        return false;
    }
    // the only variables setupcon writes: the console a loop or the rule names
    let t = t.replace("${i#/dev/vcs}", "N").replace("${1#vcs}", "N");
    if t.contains('$') {
        return false;
    }
    let unquote = |w: &str| w.trim_matches('\'').to_string();
    let allowed_target = |w: &str| {
        let w = unquote(w);
        w.starts_with("/dev/") || w.starts_with("/run/console-setup/")
    };
    for segment in t.split(';') {
        let mut words = Vec::new();
        let mut parts = segment.split_whitespace().peekable();
        while let Some(word) = parts.next() {
            let redirect = word.trim_start_matches(|c: char| c.is_ascii_digit());
            if let Some(rest) = redirect.strip_prefix('<').or_else(|| redirect.strip_prefix('>')) {
                let target = if rest.is_empty() { parts.next().unwrap_or("") } else { rest };
                if !allowed_target(target) {
                    return false;
                }
                continue;
            }
            words.push(word);
        }
        let start = words.iter().position(|w| !["if", "then", "do", "else", "fi", "done", "{", ":", "}"].contains(w));
        let Some(start) = start else { continue };
        let (command, args) = (words[start], &words[start + 1..]);
        let fine = match command {
            "setfont" | "loadkeys" => args.iter().all(|a| {
                let a = unquote(a);
                a.starts_with('-') || a.starts_with("/usr/share/") || a.starts_with("/etc/console-setup/")
            }),
            "kbd_mode" => args.iter().all(|a| ["-u", "-a"].contains(&unquote(a).as_str())),
            "printf" => true,
            "mkdir" | "rm" => {
                args.iter().all(|a| *a == "-p" || *a == "-f" || unquote(a).starts_with("/run/console-setup"))
            }
            "exit" => args.iter().all(|a| a.chars().all(|c| c.is_ascii_digit())),
            "ls" => args.iter().all(|a| a.starts_with("/dev/")),
            "[" => args.iter().all(|a| ["-f", "-e", "]"].contains(a) || a.starts_with("/run/console-setup/")),
            "for" => {
                args.len() >= 3 && args[0] == "i" && args[1] == "in" && args[2..].iter().all(|a| a.starts_with("/dev/"))
            }
            _ => false,
        };
        if !fine
            || !(crate::exceptions::CONSOLE_SETUP_COMMANDS.contains(&command) || ["ls", "[", "for"].contains(&command))
        {
            return false;
        }
    }
    true
}

pub fn check_keys_and_certificates(ctx: &ScanCtx, col: &mut Collector) {
    for name in ctx.sys.dir_names("/usr/local/share/ca-certificates") {
        let path = format!("/usr/local/share/ca-certificates/{name}");
        if ctx.sys.metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
            record(ctx, col, &path);
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-CA-ADDED", format!("Added certificate authority: {name}"))
                    .evidence(path.clone())
                    .about([format!("{path} sha256 {}", ctx.sys.sha256_real(&ctx.sys.path(&path), 16 * 1024 * 1024).unwrap_or_else(|| "(content not checked)".into()))])
                    .description("A locally added certificate authority is trusted for every HTTPS connection. Companies add their own; an attacker's would let them read encrypted traffic.")
                    .verify(Verify::cmd("openssl x509 -in").arg(&path).fixed("-noout -subject -issuer -dates")),
            );
        }
    }
    let mut keys: Vec<(String, u32)> = Vec::new();
    for name in ctx.sys.dir_names("/etc/ssh") {
        if name.starts_with("ssh_host_") {
            let path = format!("/etc/ssh/{name}");
            if name.ends_with(".pub") {
                record(ctx, col, &path);
            } else {
                keys.push((path, 0o077));
            }
        }
    }
    for name in ctx.sys.dir_names("/etc/ssl/private") {
        let path = format!("/etc/ssl/private/{name}");
        record(ctx, col, &path);
        // the ssl-cert group may read these
        keys.push((path, 0o007));
    }
    for (path, mask) in keys {
        let Ok(m) = ctx.sys.metadata(&path) else { continue };
        if m.is_file() && m.mode() & mask != 0 {
            col.push(
                Finding::new(
                    Severity::High,
                    MODULE,
                    "PERS-KEY-PERMS",
                    format!("Private key readable by others: {path}"),
                )
                .path(&path)
                .evidence(format!("{path} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                .description("Whoever can read a private key can impersonate this server.")
                .verify(Verify::cmd("stat").arg(&path)),
            );
        }
    }
}
