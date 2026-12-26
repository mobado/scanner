//! SSH: sshd_config (with Include) and authorized_keys.

use super::{check_perms, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, base64_decode, clip, max_severity, mode_string, reasons, writable_by_others,
};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;
use std::collections::HashSet;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq)]
pub struct SshdSetting {
    pub key: String,
    pub value: String,
    /// The file as shown: bytes that are not text as `\xNN`.
    pub file: String,
    pub in_match: bool,
    /// The file's name is text, so `file` is a path a command can be given.
    pub file_is_text: bool,
    /// The words of the value as sshd splits them, as the bytes they are: nothing replaced, and the
    /// borders between words kept (`value` joins them and shows them as text).
    pub words: Vec<Vec<u8>>,
}

/// Read sshd_config, following Include in the right order. sshd uses the first value of each setting.
/// How many lines of a key file that cannot be read are kept one by one (in the baseline and the
/// finding), and how many keys a finding lists: the file is the user's, and as large as is read.
const UNREADABLE_KEPT: usize = 1000;
const SHOWN_KEYS: usize = 200;

pub fn read_sshd_config(ctx: &ScanCtx, col: &mut Collector) -> Vec<SshdSetting> {
    let mut out = Vec::new();
    let mut state = IncludeState::default();
    read_sshd_file(ctx, col, Path::new("/etc/ssh/sshd_config"), &mut out, &mut state, 0, false);
    out
}

/// The most file reads that all the `Include` lines of sshd_config may cause together. Every
/// place a file is included from is read (sshd does too, and what the file says depends on where it
/// stands), so a web of files that include one another could take very long.
pub const MOST_READS: usize = 5000;

/// What the reading of sshd_config has done so far.
#[derive(Default)]
struct IncludeState {
    /// The files being read now, from the top: a file that includes itself, directly or through
    /// others, is not read again inside itself. It is read again from any other place.
    reading: HashSet<PathBuf>,
    /// How many files have been read.
    reads: usize,
    /// Has the limit been reported?
    cut: bool,
}

/// The most files one `Include` pattern is taken to name: a pattern matching more is cut there,
/// and `PERS-SSHD-INCLUDE-LIMIT` says so.
pub const MOST_INCLUDED: usize = 1000;

/// How deep `Include` goes: sshd's own limit (`SERVCONF_MAX_DEPTH`), beyond which sshd refuses to
/// start. A deeper one is not read, and `PERS-SSHD-INCLUDE-LIMIT` says so.
pub const MOST_DEPTH: u32 = 16;

/// The files an `Include` pattern names, as sshd finds them: a pattern that does not start with `/`
/// or `~` is relative to `/etc/ssh`, and it is expanded with glob(3) as sshd calls it (no flags):
/// `*`, `?` and `[...]` (ranges, `!` or `^` to negate) in any part of the path, folders included,
/// `\` taking the next character as it is, and a name starting with `.` matched only by a pattern
/// part that starts with `.`. The matches come in sorted order; a pattern matching nothing names
/// nothing.
pub fn expand_include(ctx: &ScanCtx, pattern: &str) -> Vec<PathBuf> {
    expand_include_counted(ctx, &as_chars(pattern.as_bytes())).0
}

// sshd reads its files as bytes, and so does the scanner: a byte that is not text, written right in
// sshd_config, reaches sshd's glob(3) as it is. Inside this module each byte is carried as the
// character of the same number (U+0000 to U+00FF), so quotes, spaces, `#` and wildcards are found as
// before, and [`raw_bytes`] gives back exactly the bytes for a path.

/// Bytes as characters of the same numbers.
fn as_chars(bytes: &[u8]) -> String {
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// The bytes that [`as_chars`] made characters of.
fn raw_bytes(chars: &str) -> Vec<u8> {
    chars.chars().map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?')).collect()
}

/// Bytes-as-characters as text for a report: valid UTF-8 as it is, anything else replaced.
fn as_text(chars: &str) -> String {
    String::from_utf8_lossy(&raw_bytes(chars)).into_owned()
}

/// [`expand_include`] for a pattern as bytes-as-characters (see [`as_chars`]), and whether more
/// than [`MOST_INCLUDED`] matched, so that some were left out. Names are matched as the bytes they
/// are, as glob(3) matches them: a name that is not valid UTF-8 is read like any other.
fn expand_include_counted(ctx: &ScanCtx, pattern: &str) -> (Vec<PathBuf>, bool) {
    let abs = if pattern.starts_with('/') {
        pattern.to_string()
    } else if pattern.starts_with('~') {
        // sshd passes it to glob(3) as it is, from its working folder `/`
        format!("/{pattern}")
    } else {
        format!("/etc/ssh/{pattern}")
    };
    if abs.ends_with('/') || too_many_stars(&abs) {
        return (Vec::new(), false);
    }
    let mut found = vec![PathBuf::from("/")];
    let mut cut = false;
    let parts: Vec<&str> = abs.split('/').filter(|part| !part.is_empty()).collect();
    if parts.is_empty() {
        return (Vec::new(), false);
    }
    for (i, part) in parts.iter().enumerate() {
        let last = i + 1 == parts.len();
        let mut next = Vec::new();
        for base in &found {
            if !has_glob_magic(part) {
                next.push(base.join(std::ffi::OsStr::from_bytes(&raw_bytes(&unescape_glob(part)))));
                continue;
            }
            for name in ctx.sys.dir_names_os(base) {
                if glob_chars_match(part, name.as_bytes()) {
                    let path = base.join(&name);
                    // only folders lead on; sshd reads what the last part names
                    if last || ctx.sys.metadata(&path).is_ok_and(|m| m.is_dir()) {
                        next.push(path);
                    }
                }
            }
        }
        next.sort_by(|a, b| a.as_os_str().as_bytes().cmp(b.as_os_str().as_bytes()));
        if next.len() > MOST_INCLUDED {
            next.truncate(MOST_INCLUDED);
            cut = true;
        }
        found = next;
    }
    (found, cut)
}

/// Does a part of a pattern contain a wildcard glob(3) acts on (`*`, `?`, or `[` with a closing `]`)?
fn has_glob_magic(part: &str) -> bool {
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '*' | '?' => return true,
            '[' if chars.clone().skip(1).any(|c| c == ']') => return true,
            _ => {}
        }
    }
    false
}

/// A part without wildcards, with glob(3)'s `\` escapes removed.
fn unescape_glob(part: &str) -> String {
    let mut out = String::new();
    let mut chars = part.chars();
    while let Some(c) = chars.next() {
        out.push(if c == '\\' { chars.next().unwrap_or('\\') } else { c });
    }
    out
}

/// Does one name in a folder match one part of a glob(3) pattern? A leading `.` must be matched by
/// a literal `.`.
pub fn glob_name_matches(pattern: &str, name: &str) -> bool {
    glob_bytes_match(pattern, name.as_bytes())
}

/// [`glob_name_matches`] for a name as bytes. Pattern and name are both matched byte by byte, as
/// glob(3) matches them in the C locale sshd runs in (sshd never calls setlocale): `?` is one byte,
/// so `å` (two bytes) is matched by `??`, and a class or range holds bytes. Each byte is taken as
/// the character of the same number, so the classes (`[:alpha:]`...) hold ASCII only, as in C.
pub fn glob_bytes_match(pattern: &str, name: &[u8]) -> bool {
    glob_chars_match(&as_chars(pattern.as_bytes()), name)
}

/// [`glob_bytes_match`] for a pattern already as bytes-as-characters.
fn glob_chars_match(pattern: &str, name: &[u8]) -> bool {
    if too_many_stars(pattern) {
        return false;
    }
    let pattern: Vec<char> = pattern.chars().collect();
    let name: Vec<char> = name.iter().map(|&b| char::from(b)).collect();
    if name.first() == Some(&'.') && pattern.first() != Some(&'.') && !pattern.starts_with(&['\\', '.']) {
        return false;
    }
    glob_from(&pattern, &name)
}

/// One element of a compiled glob pattern.
enum Piece {
    /// `*`
    Star,
    /// `?`
    Any,
    /// A bracket expression.
    Class(Box<dyn Fn(char) -> bool>),
    /// A character that stands for itself (also an escaped one, and a `[` without a closing `]`).
    Literal(char),
}

fn compile(pattern: &[char]) -> Vec<Piece> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < pattern.len() {
        match pattern[i] {
            '*' => {
                // a run of stars is one star
                if !matches!(out.last(), Some(Piece::Star)) {
                    out.push(Piece::Star);
                }
                i += 1;
            }
            '?' => {
                out.push(Piece::Any);
                i += 1;
            }
            '[' => match bracket(&pattern[i + 1..]) {
                Some((matches, used)) => {
                    out.push(Piece::Class(matches));
                    i += 1 + used;
                }
                // no closing `]`: the `[` is an ordinary character
                None => {
                    out.push(Piece::Literal('['));
                    i += 1;
                }
            },
            '\\' if i + 1 < pattern.len() => {
                out.push(Piece::Literal(pattern[i + 1]));
                i += 2;
            }
            c => {
                out.push(Piece::Literal(c));
                i += 1;
            }
        }
    }
    out
}

/// Matching with the classic two-pointer walk: on a mismatch go back only to the last `*` and let
/// it take one more character. The time is at most the pattern times the name, however many `*`
/// the pattern has (a recursive match takes exponential time for `*a*a*a*a*b`).
fn glob_from(pattern: &[char], name: &[char]) -> bool {
    let pieces = compile(pattern);
    let (mut p, mut n) = (0usize, 0usize);
    // where the last `*` was, and how much of the name it has taken
    let mut star: Option<(usize, usize)> = None;
    while n < name.len() {
        let step = match pieces.get(p) {
            Some(Piece::Any) => true,
            Some(Piece::Class(matches)) => matches(name[n]),
            Some(Piece::Literal(c)) => *c == name[n],
            Some(Piece::Star) => {
                star = Some((p, n));
                p += 1;
                continue;
            }
            None => false,
        };
        if step {
            p += 1;
            n += 1;
        } else if let Some((at, taken)) = star {
            star = Some((at, taken + 1));
            p = at + 1;
            n = taken + 1;
        } else {
            return false;
        }
    }
    pieces[p.min(pieces.len())..].iter().all(|piece| matches!(piece, Piece::Star))
}

/// The most `*` a pattern may hold: more is not matched, and the caller says it was not checked.
pub const MOST_STARS: usize = 32;

/// Does the pattern hold more `*` than [`MOST_STARS`]? (A `\*` is no wildcard.)
pub fn too_many_stars(pattern: &str) -> bool {
    let mut stars = 0;
    let mut chars = pattern.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                chars.next();
            }
            '*' => stars += 1,
            _ => {}
        }
    }
    stars > MOST_STARS
}

/// A bracket expression after its `[`: a test for one character, and how many pattern characters
/// it used (up to and including `]`). `None` when it has no closing `]`.
#[allow(clippy::type_complexity)]
fn bracket(pattern: &[char]) -> Option<(Box<dyn Fn(char) -> bool>, usize)> {
    let mut i = 0;
    let negate = matches!(pattern.first(), Some('!' | '^'));
    if negate {
        i += 1;
    }
    let mut ranges: Vec<(char, char)> = Vec::new();
    let mut classes: Vec<fn(&char) -> bool> = Vec::new();
    let mut first = true;
    loop {
        let c = *pattern.get(i)?;
        if c == ']' && !first {
            break;
        }
        first = false;
        // a character class such as [:digit:]
        if c == '[' && pattern.get(i + 1) == Some(&':') {
            let rest: String = pattern[i + 2..].iter().collect();
            if let Some(end) = rest.find(":]") {
                let class: fn(&char) -> bool = match &rest[..end] {
                    "alpha" => char::is_ascii_alphabetic,
                    "digit" => char::is_ascii_digit,
                    "alnum" => char::is_ascii_alphanumeric,
                    "upper" => char::is_ascii_uppercase,
                    "lower" => char::is_ascii_lowercase,
                    "space" => |c: &char| c.is_ascii_whitespace() || *c == '\u{b}',
                    "blank" => |c: &char| *c == ' ' || *c == '\t',
                    "punct" => char::is_ascii_punctuation,
                    "xdigit" => char::is_ascii_hexdigit,
                    "print" => |c: &char| c.is_ascii_graphic() || *c == ' ',
                    "graph" => char::is_ascii_graphic,
                    "cntrl" => char::is_ascii_control,
                    // an unknown class matches nothing, as in glibc
                    _ => |_: &char| false,
                };
                classes.push(class);
                i += 2 + rest[..end].chars().count() + 2;
                continue;
            }
        }
        let c = if c == '\\' {
            i += 1;
            *pattern.get(i)?
        } else {
            c
        };
        if pattern.get(i + 1) == Some(&'-') && pattern.get(i + 2).is_some_and(|&end| end != ']') {
            let end = pattern[i + 2];
            ranges.push((c, end));
            i += 3;
        } else {
            ranges.push((c, c));
            i += 1;
        }
    }
    let test = move |c: char| {
        (ranges.iter().any(|&(from, to)| from <= c && c <= to) || classes.iter().any(|class| class(&c))) != negate
    };
    Some((Box::new(test), i + 1))
}

/// The words of a setting's value as sshd splits them (OpenSSH's `argv_split`, which sshd uses for
/// every setting since 8.7): at spaces and tabs; `"..."` and `'...'` keep spaces and are removed; `\`
/// before a quote, a `\` or (outside quotes) a space gives that character, and before anything else
/// is kept as it is (glob(3) reads it next); a word that starts with `#` ends the line. `None` for
/// a quote that is never closed, which sshd refuses.
pub fn config_words(value: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = value.chars().collect();
    let mut words = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == ' ' || chars[i] == '\t' {
            i += 1;
            continue;
        }
        if chars[i] == '#' {
            break;
        }
        let (mut word, mut quote) = (String::new(), None);
        while i < chars.len() {
            let c = chars[i];
            match (c, quote) {
                ('\\', _) => {
                    let next = chars.get(i + 1).copied();
                    match next {
                        Some(n @ ('\'' | '"' | '\\')) => {
                            word.push(n);
                            i += 1;
                        }
                        Some(' ') if quote.is_none() => {
                            word.push(' ');
                            i += 1;
                        }
                        _ => word.push('\\'),
                    }
                }
                (' ' | '\t', None) => break,
                ('"' | '\'', None) => quote = Some(c),
                (c, Some(open)) if c == open => quote = None,
                (c, _) => word.push(c),
            }
            i += 1;
        }
        if quote.is_some() {
            return None;
        }
        words.push(word);
    }
    Some(words)
}

/// The words of an `Include` line: [`config_words`], or none for a line sshd refuses.
pub fn include_words(value: &str) -> Vec<String> {
    config_words(value).unwrap_or_default()
}

/// A line of sshd_config as sshd reads it: the keyword (lower case) and the words of its value. The
/// keyword ends at a space, a tab or `=`, and one `=` between it and the value is skipped. Spaces,
/// tabs, `\r`, `\n` and `\f` at the end of the line are taken off first. `None` for an empty line
/// or a comment.
pub fn sshd_line(line: &str) -> Option<(String, Option<Vec<String>>)> {
    // sshd first takes spaces, tabs, line ends and form feeds off the end of the line, so neither a
    // \f nor a \r left by a CRLF file becomes part of a value
    let line = line.trim_end_matches([' ', '\t', '\r', '\n', '\x0c']);
    let t = line.trim_start_matches([' ', '\t']);
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    // a keyword in double quotes ends at the closing quote, with the value right after it or past
    // blanks (`"PermitRootLogin"yes`); an empty one (`""`) is passed over, as `sshd -T` shows
    if let Some(quoted) = t.strip_prefix('"') {
        if let Some((keyword, rest)) = quoted.split_once('"') {
            if keyword.is_empty() {
                return sshd_line(rest);
            }
            return Some((keyword.to_lowercase(), config_words(rest.trim_start_matches([' ', '\t']))));
        }
    }
    let end = t.find([' ', '\t', '=']).unwrap_or(t.len());
    let (keyword, rest) = t.split_at(end);
    let rest = rest.trim_start_matches([' ', '\t']);
    let rest = rest.strip_prefix('=').unwrap_or(rest);
    Some((keyword.to_lowercase(), config_words(rest)))
}

fn read_sshd_file(
    ctx: &ScanCtx,
    col: &mut Collector,
    path: &Path,
    out: &mut Vec<SshdSetting>,
    state: &mut IncludeState,
    depth: u32,
    in_match: bool,
) {
    // only a loop is refused; the same file included from another place is read again, as sshd does
    if !state.reading.insert(path.to_path_buf()) {
        return;
    }
    if state.reads >= MOST_READS {
        if !std::mem::replace(&mut state.cut, true) {
            let shown = crate::sys::shown_name(path);
            col.push(include_limit(
                &shown,
                format!(
                    "The Include lines of sshd_config cause more than {MOST_READS} file reads; the rest were not read"
                ),
            ));
        }
        state.reading.remove(path);
        return;
    }
    state.reads += 1;
    read_sshd_contents(ctx, col, path, out, state, depth, in_match);
    state.reading.remove(path);
}

fn read_sshd_contents(
    ctx: &ScanCtx,
    col: &mut Collector,
    path: &Path,
    out: &mut Vec<SshdSetting>,
    state: &mut IncludeState,
    depth: u32,
    mut in_match: bool,
) {
    let shown = crate::sys::shown_name(path);
    // a file sshd reads whose name is not text is reported, also when no folder listing found it
    ctx.sys.note_odd_name(path);
    if depth > MOST_DEPTH {
        col.push(include_limit(
            &shown,
            format!("{shown} is included more than {MOST_DEPTH} levels deep, where sshd stops reading and refuses to start; it was not read"),
        ));
        return;
    }
    // as bytes, as sshd reads it: nothing in it is replaced on the way
    let text = match ctx.sys.read_bytes(path) {
        Ok(bytes) => as_chars(&bytes),
        Err(e) => {
            if path == Path::new("/etc/ssh/sshd_config") && !e.is_not_found() {
                col.note(e.to_string());
            }
            return;
        }
    };
    if let Some(text_path) = path.to_str() {
        record(ctx, col, text_path);
    }
    for line in text.lines() {
        let Some((k, words)) = sshd_line(line) else { continue };
        let Some(words) = words else {
            col.note(format!(
                "{MODULE}: a line of {shown} has a quote that is never closed, which sshd refuses: {}",
                clip(&as_text(line.trim()), 200)
            ));
            continue;
        };
        let v = as_text(&words.join(" "));
        if k == "match" {
            in_match = !v.eq_ignore_ascii_case("all");
            continue;
        }
        if k == "include" {
            for pat in &words {
                if too_many_stars(pat) {
                    let pat = crate::sys::shown_name(Path::new(std::ffi::OsStr::from_bytes(&raw_bytes(pat))));
                    col.gap(format!(
                        "sshd: NOT CHECKED – Include {pat} in {shown} has more than {MOST_STARS} '*'; the files it names were not read"
                    ));
                    continue;
                }
                let (files, cut) = expand_include_counted(ctx, pat);
                if cut {
                    let pat = crate::sys::shown_name(Path::new(std::ffi::OsStr::from_bytes(&raw_bytes(pat))));
                    col.push(include_limit(
                        &shown,
                        format!("Include {pat} in {shown} names more than {MOST_INCLUDED} files; only the first {MOST_INCLUDED} were read"),
                    ));
                }
                for f in files {
                    read_sshd_file(ctx, col, &f, out, state, depth + 1, in_match);
                }
            }
            continue;
        }
        let raw_words = words.iter().map(|word| raw_bytes(word)).collect();
        out.push(SshdSetting {
            key: k,
            value: v,
            file: shown.clone(),
            in_match,
            file_is_text: path.to_str().is_some(),
            words: raw_words,
        });
    }
}

/// `PERS-SSHD-INCLUDE-LIMIT`: sshd's settings go further than the scanner read.
fn include_limit(place: &str, what: String) -> Finding {
    Finding::new(Severity::High, MODULE, "PERS-SSHD-INCLUDE-LIMIT", "sshd's settings include more than the scanner reads")
        .about([what.clone()])
        .evidence(what)
        .description("sshd_config can pull in other files with Include. These lines go deeper, or name more files, than any ordinary setup does, and the scanner stopped there, so settings sshd may use were not checked. That is a way to hide one setting among many files. Look at the Include lines and the files they name.")
        .verify(Verify::cmd("grep -rn Include").arg("/etc/ssh"))
        .verify(Verify::cmd("ls -lb").arg(place.rsplit_once('/').map_or(place, |(folder, _)| folder)))
}

pub fn sshd_effective<'a>(settings: &'a [SshdSetting], key: &str) -> Option<&'a SshdSetting> {
    settings.iter().find(|s| s.key == key && !s.in_match)
}

/// A program or library sshd uses in place of its own: the programs it runs for every connection
/// and every login (`SshdSessionPath`, `SshdAuthPath`, OpenSSH 10; the manual says they are
/// "intended for use by tests"), the library it loads for security keys and the program it runs
/// for X11 forwarding (High when no package ships it, else Medium): (level, title, description).
fn sshd_helper(ctx: &ScanCtx, key: &str, value: &str) -> Option<(Severity, String, String)> {
    if key == "sshdsessionpath" || key == "sshdauthpath" {
        let (default, what) = if key == "sshdsessionpath" {
            ("/usr/lib/openssh/sshd-session", "every connection")
        } else {
            ("/usr/lib/openssh/sshd-auth", "every login")
        };
        return (value.trim() != default).then(|| {
            (
                Severity::High,
                format!("sshd runs another program for {what}: {value}"),
                format!("sshd hands {what} to this program, as root, instead of {default}. The manual says the setting is meant for tests; a program of someone else's here sees every password and decides every login."),
            )
        });
    }
    let (default, what) = if key == "securitykeyprovider" {
        ("internal", "loads this library for security keys")
    } else {
        ("/usr/bin/xauth", "runs this program for X11 forwarding")
    };
    let file = value.trim().trim_matches('"').to_string();
    if file == default {
        return None;
    }
    let owned =
        file.starts_with('/') && crate::pkgverify::owned_paths(ctx.sys, std::slice::from_ref(&file)).contains(&file);
    Some((
        if owned { Severity::Medium } else { Severity::High },
        format!("sshd {what}: {value}"),
        format!(
            "sshd {what}, as root, instead of its own ({default}).{} Debian leaves it as it is.",
            if owned { "" } else { " No installed package ships it." }
        ),
    ))
}

/// Review sshd_config and return the AuthorizedKeysFile patterns.
pub fn check_sshd_config(ctx: &ScanCtx, col: &mut Collector) -> Vec<Vec<u8>> {
    let settings = read_sshd_config(ctx, col);
    check_perms(ctx, col, "/etc/ssh/sshd_config", "PERS-SSHD-PERMS", "sshd_config");
    let mk = |sev, rule: &str, title: String, s: &SshdSetting, desc: &str| {
        Finding::new(sev, MODULE, rule, title)
            .about([format!(
                "{}: {} {}{}",
                s.file,
                s.key,
                s.value,
                if s.in_match { " (inside a Match block)" } else { "" }
            )])
            .evidence(format!(
                "{}: {} {}{}",
                s.file,
                s.key,
                s.value,
                if s.in_match { " (inside a Match block)" } else { "" }
            ))
            .description(desc.to_string())
            .verify("sshd -T | grep -Ei 'permitrootlogin|authorizedkeys|passwordauth|permitempty|subsystem'")
            .verify(if s.file_is_text {
                Verify::cmd("grep -n -i").arg(&s.key).arg(&s.file)
            } else {
                // a name with \xNN in it names no file: search the whole folder
                Verify::cmd("grep -rn -i").arg(&s.key).arg("/etc/ssh")
            })
    };
    // sshd uses the first occurrence: report only the effective one (or Match blocks). Each
    // Subsystem name is a setting of its own (sshd keeps the first line per name, and names are
    // compared exactly), so `Subsystem support /bin/bash` after Debian's `sftp` line counts too.
    let mut seen_keys = HashSet::new();
    for s in &settings {
        let key = match s.key.as_str() {
            "subsystem" => format!("subsystem {}", s.value.split_whitespace().next().unwrap_or("")),
            _ => s.key.clone(),
        };
        if !s.in_match && !seen_keys.insert(key) {
            continue;
        }
        let v = s.value.to_lowercase();
        match s.key.as_str() {
            "permitrootlogin" if v == "yes" => col.push(mk(
                Severity::High,
                "PERS-SSHD-ROOTLOGIN",
                "sshd allows root login with a password (PermitRootLogin yes)".into(),
                s,
                "Debian 13 defaults to prohibit-password. 'yes' allows password guessing directly against root.",
            )),
            "permitemptypasswords" if v == "yes" => col.push(mk(
                Severity::Critical,
                "PERS-SSHD-EMPTYPW",
                "sshd allows empty passwords".into(),
                s,
                "Accounts without a password can log in over the network.",
            )),
            "authorizedkeysfile" => {
                // `none` turns key files off: it moves no key file anywhere
                let default_like = s.words.iter().all(|word| {
                    word.eq_ignore_ascii_case(b"none")
                        || [
                            &b".ssh/authorized_keys"[..],
                            b".ssh/authorized_keys2",
                            b"%h/.ssh/authorized_keys",
                            b"%h/.ssh/authorized_keys2",
                        ]
                        .contains(&word.as_slice())
                });
                if !default_like {
                    col.push(mk(Severity::High, "PERS-SSHD-AKF", format!("Changed AuthorizedKeysFile: {}", s.value), s, "The key file has been moved from its default location. Attackers do this to put their keys where nobody looks."));
                }
            }
            "authorizedkeyscommand" if v != "none" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-AKC",
                format!("AuthorizedKeysCommand is used: {}", s.value),
                s,
                "An external program decides which keys are accepted. Check that the program is known and protected.",
            )),
            "passwordauthentication" if v == "yes" => col.push(mk(
                Severity::Low,
                "PERS-SSHD-PASSWORD",
                "Password login is explicitly enabled in sshd".into(),
                s,
                "Password login makes the server vulnerable to password guessing. Consider key-only login.",
            )),
            "trustedusercakeys" if v != "none" => {
                let file = s.value.trim().trim_matches('"').to_string();
                let owned = file.starts_with('/')
                    && crate::pkgverify::owned_paths(ctx.sys, std::slice::from_ref(&file)).contains(&file);
                if !owned {
                    col.push(mk(
                        Severity::High,
                        "PERS-SSHD-CA",
                        format!("sshd trusts certificates signed by the keys in {}", s.value),
                        s,
                        "Every certificate that one of these certificate authorities signs can log in, and none of them shows in any authorized_keys. A CA of an intruder's own is a back door; keep this only if you set it up.",
                    ));
                }
                if file.starts_with('/') {
                    super::record_as(ctx, col, &file, "ssh-trust");
                }
            }
            "authorizedprincipalscommand" if v != "none" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-APC",
                format!("AuthorizedPrincipalsCommand is used: {}", s.value),
                s,
                "An external program decides which certificate names may log in. Check that the program is known and protected.",
            )),
            "authorizedprincipalsfile" if v != "none" => col.push(mk(
                Severity::Low,
                "PERS-SSHD-PRINCIPALS",
                format!("AuthorizedPrincipalsFile is used: {}", s.value),
                s,
                "The file lists which certificate names may log in to an account. It matters together with TrustedUserCAKeys; check who can write it.",
            )),
            "setenv"
                if crate::modules::common::split_quoted(&s.value)
                    .iter()
                    .any(|word| super::judge_environment_code(ctx.cfg, word).is_some()) =>
            {
                col.push(mk(
                    Severity::High,
                    "PERS-SSHD-SETENV",
                    format!("sshd sets a variable that loads code for every session: {}", s.value),
                    s,
                    "SetEnv gives the variable to every SSH session, so what it names is loaded into the programs of everyone who logs in.",
                ));
            }
            "permituserenvironment" if v != "no" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-USERENV",
                "PermitUserEnvironment is enabled".into(),
                s,
                "Users can set environment variables (e.g. LD_PRELOAD) through ~/.ssh/environment.",
            )),
            "gatewayports" if v == "yes" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-GATEWAY",
                "GatewayPorts yes".into(),
                s,
                "Forwarded ports become reachable from other computers – can be used as a tunnel into the network.",
            )),
            "forcecommand" if !s.in_match => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-FORCECMD",
                format!("ForceCommand for every login: {}", s.value),
                s,
                "A command runs at every SSH login.",
            )),
            "sshdsessionpath" | "sshdauthpath" | "securitykeyprovider" | "xauthlocation" => {
                if let Some((severity, title, text)) = sshd_helper(ctx, &s.key, &s.value) {
                    col.push(mk(severity, "PERS-SSHD-HELPER", title, s, &text));
                }
            }
            "pamservicename" if s.value.trim() != "sshd" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-PAM-SERVICE",
                format!("sshd checks logins with the PAM rules of another service: {}", s.value),
                s,
                &format!("With UsePAM, sshd follows /etc/pam.d/{} instead of /etc/pam.d/sshd, so what is set for SSH logins there does not count. Debian leaves it at sshd.", s.value.trim()),
            )),
            "hostbasedauthentication" if v == "yes" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-HOSTBASED",
                "sshd lets other computers vouch for their users (HostbasedAuthentication yes)".into(),
                s,
                "A user of a computer named in /etc/hosts.equiv, /etc/ssh/shosts.equiv or a user's .rhosts/.shosts logs in without a password or key of this computer. Debian has it off.",
            )),
            "ignorerhosts" if v != "yes" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-HOSTBASED",
                format!("sshd reads the users' own .rhosts/.shosts files (IgnoreRhosts {})", s.value),
                s,
                "With host-based logins, each user's own file can then name computers whose users may log in as them. Debian ignores those files.",
            )),
            "strictmodes" if v == "no" => col.push(mk(
                Severity::Medium,
                "PERS-SSHD-STRICTMODES",
                "sshd does not check who can write the users' key files (StrictModes no)".into(),
                s,
                "sshd then accepts an authorized_keys file, or a home folder, that others can write to: whoever can write it can add a key and log in as that user. Debian checks them.",
            )),
            "subsystem" => {
                let ok = [
                    "/usr/lib/openssh/sftp-server",
                    "internal-sftp",
                    "/usr/libexec/openssh/sftp-server",
                    "/usr/libexec/sftp-server",
                ];
                let prog = s.value.split_whitespace().nth(1).unwrap_or("");
                if !ok.contains(&prog) {
                    col.push(mk(
                        Severity::High,
                        "PERS-SSHD-SUBSYSTEM",
                        format!("Unusual SSH subsystem: {}", s.value),
                        s,
                        "The subsystem program runs on connection. An unknown program here can be a backdoor.",
                    ));
                }
            }
            _ => {}
        }
    }
    let rc = "/etc/ssh/sshrc";
    if ctx.sys.exists(rc) {
        record(ctx, col, rc);
        let text = ctx.sys.read_string(rc).unwrap_or_default();
        let (issues, _) = super::hooks::serious_lines(ctx, &text);
        col.push(
            Finding::new(
                crate::modules::common::max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium),
                MODULE,
                "PERS-SSH-RC",
                format!("{rc} exists (runs at every SSH login)"),
            )
            .evidence(clip(&text, 600))
            .about([format!("{rc} content {}", crate::finding::fingerprint(&text))])
            .description("sshrc runs for every user at login and is rarely used on Debian.")
            .verify(Verify::cmd("cat").arg(rc)),
        );
    }
    // the words as sshd split them, as bytes: a path in quotes keeps its spaces, and a byte that is
    // not text reaches the file as it is
    sshd_effective(&settings, "authorizedkeysfile")
        .map(|s| s.words.clone())
        .unwrap_or_else(|| vec![b".ssh/authorized_keys".to_vec(), b".ssh/authorized_keys2".to_vec()])
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuthKey {
    pub options: Vec<String>,
    pub key_type: String,
    pub key_b64: String,
    pub comment: String,
}

impl AuthKey {
    pub fn option(&self, name: &str) -> Option<&str> {
        self.options.iter().find_map(|o| {
            let (k, v) = o.split_once('=').unwrap_or((o.as_str(), ""));
            // the quotes around the value, not the quote characters (`\\"`) in it
            k.eq_ignore_ascii_case(name).then_some(v.strip_prefix('"').and_then(|v| v.strip_suffix('"')).unwrap_or(v))
        })
    }

    pub fn has_option(&self, name: &str) -> bool {
        self.options.iter().any(|o| o.split('=').next().map(|k| k.eq_ignore_ascii_case(name)).unwrap_or(false))
    }

    /// Size in bits of an RSA key (read from the modulus in the key blob).
    pub fn rsa_bits(&self) -> Option<u32> {
        if self.key_type != "ssh-rsa" {
            return None;
        }
        let blob = base64_decode(&self.key_b64)?;
        let mut pos = 0usize;
        let mut parts: Vec<&[u8]> = Vec::new();
        for _ in 0..3 {
            let len_bytes: [u8; 4] = blob.get(pos..pos + 4)?.try_into().ok()?;
            let len = u32::from_be_bytes(len_bytes) as usize;
            parts.push(blob.get(pos + 4..pos + 4 + len)?);
            pos += 4 + len;
        }
        let n: Vec<u8> = parts[2].iter().copied().skip_while(|b| *b == 0).collect();
        let first = *n.first()?;
        Some((n.len() as u32 - 1) * 8 + (8 - first.leading_zeros()))
    }

    /// The OpenSSH fingerprint (SHA256:...), the same as `ssh-keygen -lf`.
    pub fn fingerprint(&self) -> Option<String> {
        use sha2::{Digest, Sha256};
        let blob = base64_decode(&self.key_b64)?;
        Some(format!("SHA256:{}", base64_encode_nopad(&Sha256::digest(&blob))))
    }
}

fn base64_encode_nopad(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        let n = (u32::from(chunk[0]) << 16) | (u32::from(b1) << 8) | u32::from(b2);
        for i in 0..=chunk.len() {
            out.push(T[((n >> (18 - 6 * i)) & 63) as usize] as char);
        }
    }
    out
}

fn is_key_type(t: &str) -> bool {
    ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-", "webauthn-sk-"].iter().any(|start| t.starts_with(start))
}

/// The options at the start of an authorized_keys line, split at the commas outside quotes, and what
/// follows them. As sshd reads them (`sshkey_advance_past_options`): `\"` is a quote character of
/// the value and neither opens nor closes the quoting.
fn split_options(line: &str) -> (Vec<String>, &str) {
    let mut options = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    let mut end = line.len();
    let mut chars = line.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        if c == '\\' && chars.peek().is_some_and(|(_, next)| *next == '"') {
            current.push(c);
            current.push('"');
            chars.next();
        } else if c == '"' {
            quoted = !quoted;
            current.push(c);
        } else if c.is_whitespace() && !quoted {
            end = i;
            break;
        } else if c == ',' && !quoted {
            options.push(std::mem::take(&mut current));
        } else {
            current.push(c);
        }
    }
    if !current.is_empty() {
        options.push(current);
    }
    (options, line[end..].trim_start())
}

/// Parse an authorized_keys line: [options] type base64 [comment].
pub fn parse_authorized_key(line: &str) -> Option<AuthKey> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') {
        return None;
    }
    let (options, rest) =
        if t.split_whitespace().next().map(is_key_type).unwrap_or(false) { (Vec::new(), t) } else { split_options(t) };
    let mut parts = rest.splitn(3, char::is_whitespace);
    let key_type = parts.next()?.to_string();
    if !is_key_type(&key_type) {
        return None;
    }
    let key_b64 = parts.next()?.to_string();
    let comment = parts.next().unwrap_or("").trim().to_string();
    Some(AuthKey { options, key_type, key_b64, comment })
}

/// An `AuthorizedKeysFile` pattern for one user, as sshd expands it: `%%`, `%h` (home), `%u` (user
/// name) and `%U` (user id); a pattern that is not an absolute path is below the home folder.
fn expand_key_file(pattern: &[u8], user: &str, uid: u32, home: &str) -> PathBuf {
    let mut out = Vec::new();
    let mut bytes = pattern.iter().copied();
    while let Some(b) = bytes.next() {
        if b != b'%' {
            out.push(b);
            continue;
        }
        match bytes.next() {
            Some(b'%') => out.push(b'%'),
            Some(b'h') => out.extend_from_slice(home.as_bytes()),
            Some(b'u') => out.extend_from_slice(user.as_bytes()),
            Some(b'U') => out.extend_from_slice(uid.to_string().as_bytes()),
            // sshd refuses the pattern; it is kept as written, so the same file is looked for
            Some(other) => out.extend_from_slice(&[b'%', other]),
            None => out.push(b'%'),
        }
    }
    if out.first() != Some(&b'/') {
        out = [home.as_bytes(), b"/", &out].concat();
    }
    PathBuf::from(std::ffi::OsString::from_vec(out))
}

pub fn check_authorized_keys(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)], akf: &[Vec<u8>]) {
    let mut seen = HashSet::new();
    // present even when empty, so that a first key shows up against the baseline
    col.inventory.ssh_keys.get_or_insert_with(Vec::new);
    for (user, uid, home) in homes {
        for pat in akf {
            // `none` means no key file at all, not a file called none
            if pat.eq_ignore_ascii_case(b"none") {
                continue;
            }
            let real = expand_key_file(pat, user, *uid, home);
            if !seen.insert(real.clone()) {
                continue;
            }
            let path = crate::sys::shown_name(&real);
            let text = match ctx.sys.read_bytes(&real) {
                Ok(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                Err(e) => {
                    if e.is_permission_denied() {
                        col.gap(format!("{path} could not be read (needs root)"));
                    }
                    continue;
                }
            };
            // a name that is not text is reported (FS-NAME-NOT-UTF8); the checks that take a path as
            // text are for the names that are
            ctx.sys.note_odd_name(&real);
            if real.to_str().is_some() {
                record(ctx, col, &path);
                check_key_file_perms(ctx, col, &path, *uid);
            }
            let mut inventory = Vec::new();
            // the lines that cannot be read: (line number, text, digest), the first UNREADABLE_KEPT
            // of them; the others are counted and kept as one digest
            let mut unreadable: Vec<(usize, String, String)> = Vec::new();
            let mut rest: Vec<&str> = Vec::new();
            for (lineno, line) in text.lines().enumerate() {
                let Some(k) = parse_authorized_key(line) else {
                    let written = line.trim();
                    if !written.is_empty() && !written.starts_with('#') {
                        // sshd may accept what cannot be read here: it must not vanish unsaid, and a new
                        // such line shows against the baseline like a new key
                        if unreadable.len() < UNREADABLE_KEPT {
                            let print = crate::finding::fingerprint(written);
                            col.inventory
                                .ssh_keys
                                .get_or_insert_with(Vec::new)
                                .push(format!("{path} unreadable-line {print}"));
                            unreadable.push((lineno + 1, clip(written, 400), print));
                        } else {
                            rest.push(written);
                        }
                    }
                    continue;
                };
                let fp = k.fingerprint().unwrap_or_else(|| "?".into());
                let bits = k.rsa_bits();
                col.inventory
                    .ssh_keys
                    .get_or_insert_with(Vec::new)
                    .push(format!("{path} {} {fp} {}", k.key_type, k.comment));
                inventory.push(format!(
                    "{} {}{} \"{}\"{}",
                    k.key_type,
                    bits.map(|b| format!("{b} bits ")).unwrap_or_default(),
                    fp,
                    k.comment,
                    if k.options.is_empty() { String::new() } else { format!(" [{}]", k.options.join(",")) }
                ));
                let ev = format!("{path}:{} ({user})\n{}", lineno + 1, clip(line.trim(), 400));
                // the key by its fingerprint, with its options
                let about = [format!(
                    "{path}: {} {fp}{}",
                    k.key_type,
                    if k.options.is_empty() { String::new() } else { format!(" [{}]", k.options.join(",")) }
                )];
                let verify = if real.to_str().is_some() {
                    vec![
                        Verify::cmd("ssh-keygen -lf").arg(&path),
                        Verify::cmd("sed -n").arg(format!("{}p", lineno + 1)).arg(&path),
                    ]
                } else {
                    // a path with \xNN in it names no file: look at the folder
                    let folder = real.parent().map_or(String::from("/"), crate::sys::shown_name);
                    vec![Verify::cmd("ls -lb").arg(folder)]
                };

                if let Some(cmd) = k.option("command") {
                    let issues = analyze_command(cmd, ctx.cfg);
                    let sev = max_severity(&issues).unwrap_or(Severity::High).max(Severity::High);
                    col.push(
                        Finding::new(sev, MODULE, "PERS-SSH-COMMAND", format!("SSH key with command= for {user}"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description(format!(
                                "The key runs a forced command at login: {cmd}. Legitimate for e.g. backups, but attackers use it to start backdoors quietly.{}",
                                if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) }
                            ))
                            .verify_all(verify.clone()),
                    );
                }
                if k.has_option("cert-authority") {
                    col.push(
                        Finding::new(Severity::High, MODULE, "PERS-SSH-CA", format!("SSH certificate authority trusted for {user}"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description("cert-authority means that this is not a key that logs in itself: every certificate it signs is accepted for the user. Whoever holds it can make new logins at any time.")
                            .verify_all(verify.clone()),
                    );
                }
                if k.has_option("environment") {
                    col.push(
                        Finding::new(
                            Severity::High,
                            MODULE,
                            "PERS-SSH-ENV",
                            format!("SSH key with environment= for {user}"),
                        )
                        .evidence(ev.clone())
                        .about(&about)
                        .description("The key sets environment variables at login (e.g. LD_PRELOAD).")
                        .verify_all(verify.clone()),
                    );
                }
                if k.has_option("permitopen") || k.has_option("permitlisten") || k.has_option("tunnel") {
                    col.push(
                        Finding::new(Severity::Medium, MODULE, "PERS-SSH-TUNNEL", format!("SSH key that allows tunnels for {user}"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description("The key is limited to port or tunnel forwarding – can be used as a hidden way into the network.")
                            .verify_all(verify.clone()),
                    );
                }
                if k.key_type == "ssh-dss" || bits.map(|b| b < 2048).unwrap_or(false) {
                    col.push(
                        Finding::new(Severity::Medium, MODULE, "PERS-SSH-WEAK", format!("Weak SSH key for {user}"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description("DSA keys and RSA keys under 2048 bits are obsolete and not accepted by OpenSSH in Debian 13 – unusual on a freshly installed system.")
                            .verify_all(verify.clone()),
                    );
                }
                if k.comment.is_empty() {
                    col.push(
                        Finding::new(Severity::Low, MODULE, "PERS-SSH-NOCOMMENT", format!("SSH key without a comment for {user}"))
                            .evidence(ev.clone())
                            .about(&about)
                            .description("The key has no comment, so you cannot see whose it is. Attackers often add keys without a comment.")
                            .verify_all(verify.clone()),
                    );
                } else if !ctx.cfg.allowed_ssh_key_comments.is_empty()
                    && !ctx.cfg.allowed_ssh_key_comments.contains(&k.comment)
                {
                    col.push(
                        Finding::new(
                            if *uid == 0 { Severity::High } else { Severity::Medium },
                            MODULE,
                            "PERS-SSH-UNKNOWN-KEY",
                            format!("Unknown SSH key for {user}: \"{}\"", k.comment),
                        )
                        .evidence(ev.clone())
                        .about(&about)
                        .description("The key's comment is not in allowed_ssh_key_comments.")
                        .verify_all(verify.clone()),
                    );
                }
            }
            if !rest.is_empty() {
                col.inventory.ssh_keys.get_or_insert_with(Vec::new).push(format!(
                    "{path} unreadable-rest {} {}",
                    rest.len(),
                    crate::finding::fingerprint(&rest.join("\n"))
                ));
            }
            if let Some((first, _, _)) = unreadable.first() {
                let total = unreadable.len() + rest.len();
                let listed: Vec<String> =
                    unreadable.iter().take(20).map(|(n, text, _)| format!("{path}:{n}: {text}")).collect();
                let more = if total > listed.len() {
                    format!("\n… and {} more", total - listed.len())
                } else {
                    String::new()
                };
                let mut about: Vec<String> =
                    unreadable.iter().map(|(_, _, print)| format!("{path} content {print}")).collect();
                if !rest.is_empty() {
                    about.push(format!("{path}: {} more lines that cannot be read", rest.len()));
                }
                col.push(
                    Finding::new(Severity::Medium, MODULE, "PERS-SSH-UNREADABLE", format!("{total} line(s) in {user}'s key file that cannot be read (first: line {first})"))
                        .path(&path)
                        .evidence(format!("{path} ({user})\n{}{more}", listed.join("\n")))
                        .about(about)
                        .description("The lines are not comments, and not keys the scanner can read. sshd may still accept one as a key, so look at them.")
                        .verify(Verify::cmd("ssh-keygen -lf").arg(&path)),
                );
            }
            if !inventory.is_empty() && ctx.cfg.allowed_ssh_key_comments.is_empty() {
                let mut about: Vec<String> =
                    inventory.iter().take(SHOWN_KEYS).map(|key| format!("{path}: {key}")).collect();
                if inventory.len() > SHOWN_KEYS {
                    about.push(format!("{path}: … and {} more keys not listed", inventory.len() - SHOWN_KEYS));
                }
                col.push(
                    Finding::new(if *uid == 0 { Severity::Medium } else { Severity::Low }, MODULE, "PERS-SSH-KEYS", format!("{} SSH key(s) allow login as {user}", inventory.len()))
                        .path(&path)
.evidence(format!("{path}\n{}", clip(&inventory.join("\n"), 4000)))
                        // each key, with its comment and options
                        .about(about)
                        .description("Overview of keys that can log in. Fill allowed_ssh_key_comments with known comments and only unknown keys will be reported.")
                        .verify(Verify::cmd("ssh-keygen -lf").arg(&path)),
                );
            }
        }
        let rc = format!("{home}/.ssh/rc");
        if ctx.sys.exists(&rc) {
            record(ctx, col, &rc);
            let text = ctx.sys.read_string(&rc).unwrap_or_default();
            col.push(
                Finding::new(Severity::Medium, MODULE, "PERS-SSH-RC", format!("{rc} exists (runs at every SSH login)"))
                    .evidence(clip(&text, 600))
                    .about([format!("{rc} content {}", crate::finding::fingerprint(&text))])
                    .description("~/.ssh/rc runs at every login for the user and is a known persistence method.")
                    .verify(Verify::cmd("cat").arg(&rc)),
            );
        }
    }
}

fn check_key_file_perms(ctx: &ScanCtx, col: &mut Collector, path: &str, uid: u32) {
    if let Ok(m) = ctx.sys.metadata(path) {
        let wrong_owner = uid != u32::MAX && m.uid() != uid && m.uid() != 0;
        if writable_by_others(&m) || wrong_owner {
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-SSH-PERMS", format!("Unsafe permissions on {path}"))
                    .path(path)
                    .evidence(format!("{path} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                    .description(
                        "If others can write to authorized_keys they can add their own keys and log in as the user.",
                    )
                    .verify(Verify::cmd("stat").arg(path)),
            );
        }
    }
}
