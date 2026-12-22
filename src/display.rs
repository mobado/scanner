//! Making text from the system safe to show.
//!
//! File and process names are chosen by whoever creates them, and may contain escape sequences
//! that move the terminal cursor and erase a finding, end bracketed paste mode, or reverse the
//! text direction so that one name looks like another. All text shown to the user, or copied by
//! them, has such characters written as escapes, such as `\x1b`.

use std::fmt::Write as _;

/// Unicode's Default_Ignorable_Code_Point characters: shown as nothing (soft hyphen, joiners and
/// fillers, variation selectors, the tag characters ...), so text can hide in them.
const DEFAULT_IGNORABLE: [(u32, u32); 17] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
];

/// A character that is not displayed as itself: control characters, line and paragraph separators,
/// and the characters that change the text direction, break lines or have no width of their own
/// (Unicode's Default_Ignorable_Code_Point, see [`DEFAULT_IGNORABLE`]).
pub fn is_hidden(c: char) -> bool {
    let code = u32::from(c);
    c.is_control()
        || matches!(c, '\u{2028}' | '\u{2029}')
        || DEFAULT_IGNORABLE.iter().any(|&(from, to)| (from..=to).contains(&code))
}

fn write_out(out: &mut String, c: char) {
    match c {
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if u32::from(c) <= 0xff => {
            let _ = write!(out, "\\x{:02x}", u32::from(c));
        }
        c if u32::from(c) <= 0xffff => {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
        }
        c => {
            let _ = write!(out, "\\u{{{:x}}}", u32::from(c));
        }
    }
}

fn replace(text: &str, keep: &[char]) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_hidden(c) && !keep.contains(&c) {
            write_out(&mut out, c);
        } else {
            out.push(c);
        }
    }
    out
}

/// Multi-line text (evidence, notes): line breaks and tabs are kept.
pub fn text(s: &str) -> String {
    replace(&s.replace("\r\n", "\n"), &['\n', '\t'])
}

/// Single-line text (a title, a command to copy, a table cell).
pub fn line(s: &str) -> String {
    replace(s, &[])
}

/// JSON as `serde_json` writes it, with the remaining hidden characters as `\u....` escapes:
/// the same data, safe to `cat`. Only strings can contain them; line breaks between values stay.
pub fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '\n' && is_hidden(c) {
            // JSON writes a character beyond the first plane as two escapes (a surrogate pair)
            let mut units = [0u16; 2];
            for unit in c.encode_utf16(&mut units) {
                let _ = write!(out, "\\u{:04x}", unit);
            }
        } else {
            out.push(c);
        }
    }
    out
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
        // a fingerprint of a text is of what may be shown of it, never of a secret in it
        format!("{} ({})", clip(s, max), fingerprint(&crate::redact::text(s)))
    }
}

/// A short fingerprint of a text.
pub fn fingerprint(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}
