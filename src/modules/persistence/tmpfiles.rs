//! systemd's tmpfiles.d, PAM's pam_env.conf, the name service switch and bash's completion scripts:
//! places that start or shape what runs at boot or in every shell. They are recorded for the
//! baseline, and a tmpfiles line that writes where root keeps its rules and keys is judged.

use super::{listed, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// The folders systemd-tmpfiles reads at boot, in its order. The ones in /etc, /run and /usr/local
/// are recorded; /usr/lib belongs to the packages, whose files the package checks compare.
const TMPFILES_DIRS: [&str; 4] =
    ["/etc/tmpfiles.d", "/run/tmpfiles.d", "/usr/local/lib/tmpfiles.d", "/usr/lib/tmpfiles.d"];

/// Where a line of tmpfiles may not write, each a file or a folder and what is in it: root's rules
/// (sudo, PAM), its timed jobs (`/etc/cron*`), systemd's units, the accounts and their passwords,
/// the libraries loaded into every program, udev's rules, the login scripts, and root's keys and
/// shell files. Whatever writes there runs as root, or logs in as root.
const GUARDED: [&str; 22] = [
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/cron",
    "/etc/systemd",
    "/run/systemd/system",
    "/etc/pam.d",
    "/etc/passwd",
    "/etc/shadow",
    "/etc/ld.so.preload",
    "/etc/profile.d",
    "/etc/udev",
    "/root/.ssh",
    "/root/.bashrc",
    "/root/.bash_profile",
    "/root/.bash_login",
    "/root/.bash_logout",
    "/root/.profile",
    "/root/.zshrc",
    "/root/.zshenv",
    "/root/.zprofile",
    "/root/.zlogin",
    "/root/.zlogout",
];

/// Single files of these places, recorded for the baseline.
const FILES: [&str; 2] = ["/etc/security/pam_env.conf", "/etc/nsswitch.conf"];

/// What a tmpfiles line does to its path, from its type (the letter, without `+`, `!`, `-`, `=`,
/// `~` or `^`): `None` for the types that only remove, exclude or age files.
fn changes(kind: &str) -> Option<&'static str> {
    let letter = kind.trim_end_matches(['+', '!', '-', '=', '~', '^']);
    Some(match letter {
        "f" | "F" | "w" => "writes a file",
        "C" => "copies files",
        "L" => "makes a link",
        "d" | "D" | "v" | "q" | "Q" => "makes a folder",
        "p" | "c" | "b" => "makes a special file",
        "z" | "Z" => "sets owner and mode",
        "t" | "T" | "h" | "H" | "a" | "A" => "sets attributes or access rules",
        _ => return None,
    })
}

/// The character a C escape stands for, the `\\` taken (systemd's `cunescape_one`): `None` for
/// one systemd does not know, and for a NUL. An octal or `\\x` value is a byte, kept as the
/// character of that number.
fn unescape(chars: &mut std::iter::Peekable<std::str::Chars>) -> Option<char> {
    fn number(chars: &mut std::iter::Peekable<std::str::Chars>, digits: usize, radix: u32) -> Option<u32> {
        let mut value = 0u32;
        for _ in 0..digits {
            value = value * radix + chars.next()?.to_digit(radix)?;
        }
        Some(value)
    }
    let c = match chars.next()? {
        'a' => '\u{7}',
        'b' => '\u{8}',
        'f' => '\u{c}',
        'n' => '\n',
        'r' => '\r',
        't' => '\t',
        'v' => '\u{b}',
        's' => ' ',
        c @ ('\\' | '"' | '\'') => c,
        'x' => char::from_u32(number(chars, 2, 16)?)?,
        'u' => char::from_u32(number(chars, 4, 16)?)?,
        'U' => char::from_u32(number(chars, 8, 16)?)?,
        first @ '0'..='7' => {
            let rest = number(chars, 2, 8)?;
            char::from_u32(first.to_digit(8)? * 64 + rest)?
        }
        _ => return None,
    };
    (c != '\0').then_some(c)
}

/// The first `n` words of a tmpfiles line as systemd reads them (`extract_many_words` with
/// `EXTRACT_UNQUOTE | EXTRACT_CUNESCAPE`): quotes group, anywhere in a word, and C escapes are
/// read inside and outside them. `None` when systemd rejects the line: an escape it does not know,
/// a NUL, a quote that is not closed.
fn tmpfiles_words(line: &str, n: usize) -> Option<Vec<String>> {
    let separator = |c: char| matches!(c, ' ' | '\t' | '\n' | '\r');
    let mut words = Vec::new();
    let mut chars = line.chars().peekable();
    while words.len() < n {
        while chars.next_if(|c| separator(*c)).is_some() {}
        if chars.peek().is_none() {
            break;
        }
        let mut word = String::new();
        let mut quote: Option<char> = None;
        loop {
            match chars.next() {
                None if quote.is_some() => return None,
                None => break,
                Some('\\') => word.push(unescape(&mut chars)?),
                Some(c) if Some(c) == quote => quote = None,
                Some(c @ ('\'' | '"')) if quote.is_none() => quote = Some(c),
                Some(c) if quote.is_none() && separator(c) => break,
                Some(c) => word.push(c),
            }
        }
        words.push(word);
    }
    Some(words)
}

/// A path as systemd-tmpfiles carries it out, as root: the specifiers of folders filled in (`%h`
/// is root's home), `//` and `/./` taken out, and `..` taken back, as the kernel does on the way
/// (lexically: a link on the way is not followed). `None` for a path that is not absolute.
fn carried_out(path: &str) -> Option<String> {
    let mut filled = String::new();
    let mut chars = path.chars();
    while let Some(c) = chars.next() {
        if c != '%' {
            filled.push(c);
            continue;
        }
        match chars.next() {
            Some('h') => filled.push_str("/root"),
            Some('t') => filled.push_str("/run"),
            Some('S') => filled.push_str("/var/lib"),
            Some('C') => filled.push_str("/var/cache"),
            Some('L') => filled.push_str("/var/log"),
            Some('T') => filled.push_str("/tmp"),
            Some('V') => filled.push_str("/var/tmp"),
            Some('%') => filled.push('%'),
            Some(other) => {
                filled.push('%');
                filled.push(other);
            }
            None => filled.push('%'),
        }
    }
    if !filled.starts_with('/') {
        return None;
    }
    let mut parts: Vec<&str> = Vec::new();
    for part in filled.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    Some(format!("/{}", parts.join("/")))
}

/// A tmpfiles line that writes in [`GUARDED`], read as systemd reads it: (what it does, the path
/// it is carried out on).
pub fn guarded_change(line: &str) -> Option<(&'static str, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    // the type, the path, the mode, the user, the group and the age; the rest is the argument
    let words = tmpfiles_words(line, 6)?;
    let what = changes(words.first()?)?;
    let path = carried_out(words.get(1)?)?;
    let inside = GUARDED
        .iter()
        .any(|g| path == *g || path.starts_with(&format!("{g}/")) || (*g == "/etc/cron" && path.starts_with(g)));
    inside.then_some((what, path))
}

pub fn check_tmpfiles(ctx: &ScanCtx, col: &mut Collector) {
    for path in FILES {
        record(ctx, col, path);
    }
    for name in listed(ctx, col, "/etc/bash_completion.d") {
        record(ctx, col, &format!("/etc/bash_completion.d/{name}"));
    }
    let mut files: Vec<String> = Vec::new();
    for dir in TMPFILES_DIRS {
        for name in listed(ctx, col, dir).into_iter().filter(|n| n.ends_with(".conf")) {
            let path = format!("{dir}/{name}");
            if !dir.starts_with("/usr/lib/") {
                record(ctx, col, &path);
            }
            files.push(path);
        }
    }
    // a file a package owns as it is: its lines are the package's (systemd's provision.conf writes
    // root's keys from a credential); a change of it is the package checks' to report
    let owned = crate::pkgverify::packages_of(ctx.sys, &files);
    for path in files.iter().filter(|p| !owned.contains_key(*p)) {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        let found: Vec<(usize, &str, &'static str, String)> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| guarded_change(line).map(|(what, target)| (i + 1, line.trim(), what, target)))
            .collect();
        if found.is_empty() {
            continue;
        }
        let lines: Vec<String> = found.iter().map(|(n, line, _, _)| format!("{path}:{n}: {line}")).collect();
        let targets: Vec<String> = found.iter().map(|(_, _, what, target)| format!("{what} in {target}")).collect();
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-TMPFILES", format!("A tmpfiles rule writes where root keeps its rules or keys: {path}"))
                .path(path)
                .evidence(clip(&lines.join("\n"), 800))
                .about(found.iter().map(|(_, line, _, _)| format!("{path}: {line}")))
                .description(format!(
                    "systemd-tmpfiles carries out these lines as root at every boot ({}). A file written this way in the rules of sudo or PAM, /etc/cron*, /etc/systemd or /run/systemd/system, the accounts or their passwords, /etc/ld.so.preload, /etc/profile.d, /etc/udev, or root's keys or shell files gives root, or a login as root, and comes back after it is removed. No package owns this file as it is.",
                    targets.join("; ")
                ))
                .verify(Verify::cmd("cat").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path).fixed("2>/dev/null || echo 'not from any package'")),
        );
    }
}
