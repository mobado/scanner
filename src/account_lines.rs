//! The lines of `/etc/passwd` and `/etc/group`, read as glibc's `files` service reads them (Debian
//! 13, glibc 2.41, tried with `getent` and Python's `pwd`/`grp` on a file mounted over them in a
//! namespace of its own). The system is more lenient than a split at `:` with a strict number:
//!
//! * blanks before a line are skipped, and so is a line that then starts with `#`;
//! * an id is read as `strtoul` reads it: blanks, then `+` or `-`, then digits, the whole field
//!   (`evil:x: 0:0::/root:/bin/bash` and `evil:x:-0:…` are UID 0); a value past 4294967295, a
//!   negative one other than `-0`, `0x0` or `0 ` is no id, and the line is left out;
//! * four fields are enough (`evil:x:0:0` is root with an empty home and shell), and the shell is
//!   the rest of the line, colons and all;
//! * a name that starts with `+` or `-` alone on its line (a leftover of NIS) is an entry with UID
//!   and GID 0, and such a name may leave an id empty when a `:` follows;
//! * a line ends at a newline only: a carriage return is part of the last field.
//!
//! Every reader of these files in the scanner reads through here, so that none of them misses an
//! account the system has.

/// What a line of one of the files is.
pub enum Line<T> {
    /// An entry the system takes.
    Entry(T),
    /// A blank line or a comment.
    Nothing,
    /// A line the system leaves out: it does not parse.
    Unreadable,
}

/// An account of `/etc/passwd`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PasswdEntry<'a> {
    pub name: &'a str,
    /// `None` for a `+name` line, which has no password field at all.
    pub password: Option<&'a str>,
    pub uid: u32,
    pub gid: u32,
    pub gecos: &'a str,
    pub home: &'a str,
    pub shell: &'a str,
}

/// A group of `/etc/group`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GroupEntry<'a> {
    pub name: &'a str,
    pub gid: u32,
    /// The members as glibc gives them: blanks before each are skipped, empty ones left out.
    pub members: Vec<&'a str>,
}

/// The blanks C's `isspace` knows.
fn blank(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\x0b' | '\x0c' | '\r')
}

/// The lines of a file, numbered from 1, split at newlines only.
pub fn lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.split('\n').enumerate().map(|(n, l)| (n + 1, l))
}

/// The line without the blanks before it; `None` for a blank line or a comment.
fn content(line: &str) -> Option<&str> {
    let line = line.trim_start_matches(blank);
    (!line.is_empty() && !line.starts_with('#')).then_some(line)
}

/// An id as glibc reads one with `strtoul`: blanks, an optional `+` or `-`, digits, and nothing after
/// them in the field. Past 32 bits it is no id; a minus wraps around, so only `-0` stays one.
pub fn id(field: &str) -> Option<u32> {
    let rest = field.trim_start_matches(blank);
    let (negative, digits) = match rest.as_bytes().first() {
        Some(b'-') => (true, &rest[1..]),
        Some(b'+') => (false, &rest[1..]),
        _ => (false, rest),
    };
    if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let digits = digits.trim_start_matches('0');
    if digits.len() > 10 {
        return None;
    }
    let value: u64 = if digits.is_empty() { 0 } else { digits.parse().ok()? };
    if negative && value != 0 {
        return None;
    }
    u32::try_from(value).ok()
}

/// The id in field `at` of `parts`: missing is unreadable; empty is 0 only for a `+`/`-` name and
/// when a `:` follows it.
fn id_field(parts: &[&str], at: usize, compat: bool) -> Option<u32> {
    let field = parts.get(at)?;
    if field.is_empty() {
        return (compat && parts.len() > at + 1).then_some(0);
    }
    id(field)
}

/// One line of `/etc/passwd`.
pub fn passwd_line(line: &str) -> Line<PasswdEntry<'_>> {
    let Some(line) = content(line) else { return Line::Nothing };
    let parts: Vec<&str> = line.splitn(7, ':').collect();
    let name = parts[0];
    let compat = name.starts_with(['+', '-']);
    if parts.len() == 1 && compat {
        let entry = PasswdEntry { name, password: None, uid: 0, gid: 0, gecos: "", home: "", shell: "" };
        return Line::Entry(entry);
    }
    let (Some(uid), Some(gid)) = (id_field(&parts, 2, compat), id_field(&parts, 3, compat)) else {
        return Line::Unreadable;
    };
    let field = |at: usize| parts.get(at).copied().unwrap_or("");
    Line::Entry(PasswdEntry {
        name,
        password: Some(field(1)),
        uid,
        gid,
        gecos: field(4),
        home: field(5),
        shell: field(6),
    })
}

/// One line of `/etc/group`.
pub fn group_line(line: &str) -> Line<GroupEntry<'_>> {
    let Some(line) = content(line) else { return Line::Nothing };
    let parts: Vec<&str> = line.splitn(4, ':').collect();
    let name = parts[0];
    let compat = name.starts_with(['+', '-']);
    if parts.len() == 1 && compat {
        return Line::Entry(GroupEntry { name, gid: 0, members: Vec::new() });
    }
    let Some(gid) = id_field(&parts, 2, compat) else { return Line::Unreadable };
    let members = parts
        .get(3)
        .map(|list| list.split(',').map(|m| m.trim_start_matches(blank)).filter(|m| !m.is_empty()).collect())
        .unwrap_or_default();
    Line::Entry(GroupEntry { name, gid, members })
}

/// The accounts of a passwd file, with the numbers of the lines the system leaves out.
pub fn passwd(text: &str) -> (Vec<PasswdEntry<'_>>, Vec<usize>) {
    let (mut entries, mut unreadable) = (Vec::new(), Vec::new());
    for (n, line) in lines(text) {
        match passwd_line(line) {
            Line::Entry(e) => entries.push(e),
            Line::Unreadable => unreadable.push(n),
            Line::Nothing => {}
        }
    }
    (entries, unreadable)
}

/// The groups of a group file, with the numbers of the lines the system leaves out.
pub fn groups(text: &str) -> (Vec<GroupEntry<'_>>, Vec<usize>) {
    let (mut entries, mut unreadable) = (Vec::new(), Vec::new());
    for (n, line) in lines(text) {
        match group_line(line) {
            Line::Entry(e) => entries.push(e),
            Line::Unreadable => unreadable.push(n),
            Line::Nothing => {}
        }
    }
    (entries, unreadable)
}
