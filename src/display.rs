//! Making text from the system safe to show.
//!
//! File and process names are chosen by whoever creates them, and may contain escape sequences
//! that move the terminal cursor and erase a finding, end bracketed paste mode, or reverse the
//! text direction so that one name looks like another. All text shown to the user, or copied by
//! them, has such characters written as escapes, such as `\x1b`.

use std::fmt::Write as _;

/// A character that is not displayed as itself: control characters, and characters that change
/// the text direction, break lines or have zero width.
pub fn is_hidden(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}' | '\u{2066}'..='\u{2069}' | '\u{feff}')
}

fn write_out(out: &mut String, c: char) {
    match c {
        '\n' => out.push_str("\\n"),
        '\r' => out.push_str("\\r"),
        '\t' => out.push_str("\\t"),
        c if u32::from(c) <= 0xff => {
            let _ = write!(out, "\\x{:02x}", u32::from(c));
        }
        c => {
            let _ = write!(out, "\\u{:04x}", u32::from(c));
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
            let _ = write!(out, "\\u{:04x}", u32::from(c));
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
        format!("{} ({})", clip(s, max), crate::finding::fingerprint(s))
    }
}
