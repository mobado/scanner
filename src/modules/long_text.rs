//! A long text of letters and digits in a command line: coded text (base64) hides what a command
//! does, but a long path looks the same (`/srv/Build2024/release/…`). A path is told apart by being
//! there: the file or folder it names exists in the system that is scanned.
//!
//! The commands are judged from some forty places that hold only the line and the settings, so the
//! system is kept for the thread while a module (or the linking of findings) runs, as its deadline
//! is (`crate::deadline`). Without one (a line judged on its own) no path is known to exist.

use crate::sys::SysRoot;
use std::cell::RefCell;

thread_local! {
    static SCANNED: RefCell<Option<SysRoot>> = const { RefCell::new(None) };
}

/// Shorter texts are too common to say anything.
const LONG: usize = 60;

/// How many different paths of one line are looked up; the ones after them are judged as text. No
/// ordinary line names more, and a line made of nothing but paths must not make the scan slow.
const MOST_LOOKUPS: usize = 64;

/// Run `work` with `sys` as the system whose files the judged lines may name.
pub fn with_system<T>(sys: &SysRoot, work: impl FnOnce() -> T) -> T {
    /// Puts back what was there before, also when `work` panics.
    struct Before(Option<SysRoot>);
    impl Drop for Before {
        fn drop(&mut self) {
            SCANNED.set(self.0.take());
        }
    }
    let _before = Before(SCANNED.replace(Some(sys.clone())));
    work()
}

fn is_base64(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=')
}

/// Is `text`, all of base64's signs, long and mixed enough to be coded text?
fn looks_coded(text: &str) -> bool {
    text.len() >= LONG && text.contains(|c: char| c.is_ascii_digit()) && text.contains(|c: char| c.is_ascii_uppercase())
}

/// What ends a word of a command line, besides blanks.
fn ends_word(c: char) -> bool {
    c.is_whitespace() || "'\"`;|&<>(){}".contains(c)
}

/// Does `cmd` hold a long text that looks like base64, and is not the path of something that exists?
pub fn holds_coded_text(cmd: &str) -> bool {
    let (mut start, mut known) = (0, Vec::new());
    // every word; a path with blanks in it is not one word, and is judged as text
    while start < cmd.len() {
        let rest = &cmd[start..];
        let word = &rest[..rest.find(ends_word).unwrap_or(rest.len())];
        if word.split(|c| !is_base64(c)).any(looks_coded) && !is_known_path(word, &mut known) {
            return true;
        }
        start += word.len() + rest[word.len()..].chars().next().map_or(0, char::len_utf8);
    }
    false
}

/// Is `word` the path of something that exists, without a part that is itself long enough to be
/// coded text (anyone can name a folder after what they want to hide)?
fn is_known_path<'a>(word: &'a str, known: &mut Vec<&'a str>) -> bool {
    if !word.starts_with('/') || word.split(|c| c == '/' || !is_base64(c)).any(looks_coded) {
        return false;
    }
    if known.contains(&word) {
        return true;
    }
    if known.len() >= MOST_LOOKUPS {
        return false;
    }
    let exists = SCANNED.with_borrow(|sys| sys.as_ref().is_some_and(|sys| sys.exists(word)));
    if exists {
        known.push(word);
    }
    exists
}
