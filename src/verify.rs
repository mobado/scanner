//! The commands a finding offers to verify it by hand ("Check it yourself").
//!
//! They are built from parts, never by joining text: fixed text can only be a `&'static str`
//! written in this source, and everything from the scanned system (a path, a user name, a package
//! name, a process name) is added with [`Verify::arg`], which always quotes it as one word. A file
//! named `x; rm -rf ~` therefore stays one harmless argument in a copied command.
//!
//! ```
//! use scanner::verify::Verify;
//! let line = Verify::cmd("stat -c '%a %U'").arg("/etc/sudoers.d/my file")
//!     .pipe(Verify::cmd("grep -F --").arg("0440"));
//! assert_eq!(line.text(), "stat -c '%a %U' '/etc/sudoers.d/my file' | grep -F -- 0440");
//! ```

use serde::{Deserialize, Serialize};
use std::fmt;

/// One part of a command.
#[derive(Clone, Debug)]
enum Part {
    /// Fixed text from this source: command names, options, file names that never change.
    Fixed(&'static str),
    /// A value from the system: always one quoted word.
    Arg(String),
    /// The output of another command, as one word: `"$(...)"`.
    Output(Verify),
    /// `|`, `&&` or `;` between two commands.
    Join(&'static str),
    /// A comment after the command, from `#` on.
    Comment(&'static str),
}

/// A command built from parts (see the module documentation).
#[derive(Clone, Debug)]
pub struct Verify {
    parts: Vec<Part>,
}

impl Verify {
    /// Start with fixed text: the command and its fixed options.
    pub fn cmd(fixed: &'static str) -> Self {
        Verify { parts: vec![Part::Fixed(fixed)] }
    }

    /// Start with a program found on the system (a path on disk), quoted as one word.
    pub fn run(program: impl fmt::Display) -> Self {
        Verify { parts: vec![Part::Arg(program.to_string())] }
    }

    /// Append fixed text (options, a fixed file name).
    pub fn fixed(mut self, fixed: &'static str) -> Self {
        self.parts.push(Part::Fixed(fixed));
        self
    }

    /// Append a value from the system, quoted as exactly one word.
    pub fn arg(mut self, value: impl fmt::Display) -> Self {
        self.parts.push(Part::Arg(value.to_string()));
        self
    }

    /// Append several values, each quoted as its own word.
    pub fn args<I, S>(mut self, values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: fmt::Display,
    {
        self.parts.extend(values.into_iter().map(|v| Part::Arg(v.to_string())));
        self
    }

    /// The output of `inner` as one word: `"$(inner)"`.
    pub fn output_of(mut self, inner: Verify) -> Self {
        self.parts.push(Part::Output(inner));
        self
    }

    /// `self | next`
    pub fn pipe(self, next: Verify) -> Self {
        self.join("|", next)
    }

    /// `self && next`
    pub fn and(self, next: Verify) -> Self {
        self.join("&&", next)
    }

    /// `self; next`
    pub fn then(self, next: Verify) -> Self {
        self.join(";", next)
    }

    fn join(mut self, how: &'static str, next: Verify) -> Self {
        self.parts.push(Part::Join(how));
        self.parts.extend(next.parts);
        self
    }

    /// Append a comment for the reader (`   # note`).
    pub fn comment(mut self, note: &'static str) -> Self {
        self.parts.push(Part::Comment(note));
        self
    }

    /// The parts, with `--` put before a value that starts with `-` so that the program cannot read
    /// it as an option: a file or unit that a user named `--help` or `-rf` stays a name in the command
    /// that is copied. Not after an option that takes a value (`journalctl -t -x`: the value may
    /// start with `-`), not where `--` already is, and not for the few programs that do not know `--`.
    fn effective(&self) -> Vec<Part> {
        let mut out: Vec<Part> = Vec::new();
        // the words of the command so far (it starts again after `|`, `&&` and `;`)
        let mut words_so_far: Vec<String> = Vec::new();
        for part in &self.parts {
            match part {
                Part::Fixed(text) => words_so_far.extend(words(text).unwrap_or_default()),
                Part::Join(_) => words_so_far.clear(),
                Part::Arg(value) if value.starts_with('-') => {
                    let program = words_so_far.first().map(String::as_str).unwrap_or("");
                    let last = words_so_far.last().map(String::as_str).unwrap_or("");
                    let after_double_dash = words_so_far.iter().any(|w| w == "--");
                    if !after_double_dash && !takes_value(program, last) && !NO_END_OF_OPTIONS.contains(&program) {
                        out.push(Part::Fixed("--"));
                        words_so_far.push("--".to_string());
                    }
                    words_so_far.push(value.clone());
                }
                Part::Arg(value) => words_so_far.push(value.clone()),
                _ => {}
            }
            out.push(part.clone());
        }
        out
    }

    /// The command as shown and copied.
    pub fn text(&self) -> String {
        let mut out = String::new();
        for part in &self.effective() {
            let piece = match part {
                Part::Fixed(text) => text.to_string(),
                Part::Arg(value) => shq(value),
                Part::Output(inner) => format!("\"$({})\"", inner.text()),
                Part::Join(";") => {
                    out.push(';');
                    continue;
                }
                Part::Join(how) => how.to_string(),
                Part::Comment(note) => {
                    out.push_str("   # ");
                    out.push_str(note);
                    continue;
                }
            };
            if piece.is_empty() {
                continue;
            }
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&piece);
        }
        out
    }

    /// The words a shell reads in [`Verify::text`], derived from the parts: the fixed text split as a
    /// shell splits it, and every value as exactly one word. `None` when the fixed text itself
    /// cannot be parsed (a mistake in this source).
    pub fn intended_words(&self) -> Option<Vec<String>> {
        let mut out = Vec::new();
        for part in &self.effective() {
            match part {
                Part::Fixed(text) => out.extend(words(text)?),
                Part::Arg(value) => out.push(value.clone()),
                Part::Output(inner) => {
                    out.push("$(".to_string());
                    out.extend(inner.intended_words()?);
                    out.push(")".to_string());
                }
                Part::Join(how) => out.push(how.to_string()),
                Part::Comment(note) => out.push(format!("# {note}")),
            }
        }
        Some(out)
    }

    /// The same command with each value from the system passed through `change`.
    pub fn change_values(&self, change: &dyn Fn(&mut String)) -> Verify {
        let parts = self
            .parts
            .iter()
            .map(|part| match part {
                Part::Arg(value) => {
                    let mut value = value.clone();
                    change(&mut value);
                    Part::Arg(value)
                }
                Part::Output(inner) => Part::Output(inner.change_values(change)),
                other => other.clone(),
            })
            .collect();
        Verify { parts }
    }

    /// The values from the system, in order.
    pub fn values(&self) -> Vec<String> {
        let mut out = Vec::new();
        for part in &self.parts {
            match part {
                Part::Arg(value) => out.push(value.clone()),
                Part::Output(inner) => out.extend(inner.values()),
                _ => {}
            }
        }
        out
    }
}

/// Is this command (as it reads, its first word and what follows) one that needs root? `visudo` does,
/// and the word `sudo` inside `visudo` or in a path under `/etc/sudoers.d` does not matter.
fn needs_root(command: &str) -> bool {
    let command = command.trim_start();
    ROOT_COMMANDS.iter().any(|p| command.starts_with(p)) && command.split_whitespace().next() != Some("sudo")
}

impl Verify {
    /// The same command with `sudo` before each command that needs root, found by the command's own
    /// parts: a command of its own is what follows the start, a `|`, `&&` or `;` that is a part, or a
    /// `; ` or ` && ` in fixed text outside quotes. A value from the system is one word and is never
    /// cut or searched.
    pub fn as_root(&self) -> Verify {
        // the commands, as runs of parts: (the parts, whether sudo is already there)
        let mut out: Vec<Part> = Vec::new();
        let mut at = 0;
        let parts = self.effective();
        while at < parts.len() {
            // one command: up to the next join
            let end = parts[at..].iter().position(|p| matches!(p, Part::Join(_))).map_or(parts.len(), |i| at + i);
            let command = &parts[at..end];
            out.extend(rooted_command(command));
            if end < parts.len() {
                out.push(parts[end].clone());
            }
            at = end + 1;
        }
        Verify { parts: out }
    }
}

/// One command's parts, with `sudo` before it, or before each of the commands that fixed text in it
/// joins with `; ` or ` && `, when it needs root.
fn rooted_command(command: &[Part]) -> Vec<Part> {
    let mut out = Vec::new();
    // the text of the command as it reads, to judge what it starts with
    let render = |parts: &[Part]| Verify { parts: parts.to_vec() }.text();
    let mut first = true;
    for (i, part) in command.iter().enumerate() {
        match part {
            Part::Fixed(text) if first || text.contains("; ") || text.contains(" && ") => {
                // fixed text may join commands: cut it there, outside quotes
                let mut rest: &'static str = text;
                let mut starts = first;
                let mut tail_parts: Vec<Part> = Vec::new();
                loop {
                    let cut = split_at_join(rest);
                    let (segment, joiner, after) = match cut {
                        Some((a, j, b)) => (a, Some(j), b),
                        None => (rest, None, ""),
                    };
                    if starts && !segment.trim().is_empty() {
                        // what the command reads like from here: this text, and (when this is the last
                        // piece of fixed text) the parts after it
                        let reads = if joiner.is_none() {
                            let mut parts = vec![Part::Fixed(segment)];
                            parts.extend(command[i + 1..].iter().cloned());
                            render(&parts)
                        } else {
                            segment.to_string()
                        };
                        if needs_root(&reads) {
                            tail_parts.push(Part::Fixed("sudo"));
                        }
                        tail_parts.push(Part::Fixed(segment.trim()));
                    } else {
                        tail_parts.push(Part::Fixed(segment.trim()));
                    }
                    match joiner {
                        Some(j) => {
                            tail_parts.push(Part::Join(if j == "; " { ";" } else { "&&" }));
                            rest = after;
                            starts = true;
                        }
                        None => break,
                    }
                }
                out.extend(tail_parts.into_iter().filter(|p| !matches!(p, Part::Fixed(""))));
                first = false;
            }
            other => {
                out.push(other.clone());
                first = false;
            }
        }
    }
    out
}

/// Cut fixed text at the first `; ` or ` && ` that is not inside quotes: (before, the joiner, after).
fn split_at_join(text: &'static str) -> Option<(&'static str, &'static str, &'static str)> {
    let mut quote: Option<char> = None;
    for (i, c) in text.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if text[i..].starts_with("; ") => return Some((&text[..i], "; ", &text[i + 2..])),
            None if text[i..].starts_with(" && ") => return Some((&text[..i], " && ", &text[i + 4..])),
            None => {}
        }
    }
    None
}

/// Programs that do not take `--` to end their options.
const NO_END_OF_OPTIONS: [&str; 3] = ["getcap", "echo", "sudo"];

/// Is `word` an option of `program` that the next word is the value of? Whatever follows it is that
/// value, also when it starts with `-`. Only options that are known to take one: the same letter
/// means something else for another program (`ls -f`, `grep -f`).
fn takes_value(program: &str, word: &str) -> bool {
    let options: &[&str] = match program {
        "journalctl" => &["-t", "-u", "-n", "-p", "--since", "--until", "--unit", "-g", "-o"],
        "stat" => &["-c", "--format"],
        "grep" => &["-e", "-f", "-m"],
        "find" => &["-name", "-path", "-user", "-group", "-newer", "-perm", "-type"],
        "head" | "tail" => &["-n", "-c"],
        "ps" => &["-p", "-u", "-o"],
        "ss" | "lsof" => &["-p", "-u"],
        "getent" | "id" => &[],
        _ => &[],
    };
    options.contains(&word)
}

impl From<&'static str> for Verify {
    /// A command made of fixed text only.
    fn from(fixed: &'static str) -> Self {
        Verify::cmd(fixed)
    }
}

/// A command as it crosses from a module's own process to the scan (see [`crate::worker`]): its
/// parts, so that `sudo` is added and values are hidden by them as for a command made in the scan's
/// own process.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum WirePart {
    Fixed(String),
    Arg(String),
    Output(Vec<WirePart>),
    Join(String),
    Comment(String),
}

/// A [`Line`] with all it holds, for the same crossing.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WireLine {
    text: String,
    intended: Option<Vec<String>>,
    built: Option<Vec<WirePart>>,
}

/// The most text of fixed parts that commands from modules' own processes may add to this process,
/// in all. Fixed text is written in this source, so the same few thousand texts come back from every
/// module and every scan, and are kept once; more than this, and a command keeps only its text.
const INTERNED_MAX: usize = 4 << 20;

/// Fixed text that came back from a module's own process, as the `&'static str` a [`Part`] holds:
/// each distinct text is kept once, for the life of the process.
fn interned(text: String) -> Option<&'static str> {
    use std::collections::HashSet;
    use std::sync::{Mutex, OnceLock};
    static KEPT: OnceLock<Mutex<(HashSet<&'static str>, usize)>> = OnceLock::new();
    let mut kept = KEPT.get_or_init(Default::default).lock().unwrap_or_else(|broken| broken.into_inner());
    if let Some(known) = kept.0.get(text.as_str()) {
        return Some(known);
    }
    if kept.1 + text.len() > INTERNED_MAX {
        return None;
    }
    kept.1 += text.len();
    let leaked: &'static str = Box::leak(text.into_boxed_str());
    kept.0.insert(leaked);
    Some(leaked)
}

impl Verify {
    fn to_wire(&self) -> Vec<WirePart> {
        self.parts
            .iter()
            .map(|part| match part {
                Part::Fixed(text) => WirePart::Fixed(text.to_string()),
                Part::Arg(value) => WirePart::Arg(value.clone()),
                Part::Output(inner) => WirePart::Output(inner.to_wire()),
                Part::Join(how) => WirePart::Join(how.to_string()),
                Part::Comment(note) => WirePart::Comment(note.to_string()),
            })
            .collect()
    }

    fn from_wire(parts: Vec<WirePart>) -> Option<Verify> {
        let parts = parts
            .into_iter()
            .map(|part| {
                Some(match part {
                    WirePart::Fixed(text) => Part::Fixed(interned(text)?),
                    WirePart::Arg(value) => Part::Arg(value),
                    WirePart::Output(inner) => Part::Output(Verify::from_wire(inner)?),
                    WirePart::Join(how) => Part::Join(interned(how)?),
                    WirePart::Comment(note) => Part::Comment(interned(note)?),
                })
            })
            .collect::<Option<Vec<Part>>>()?;
        Some(Verify { parts })
    }
}

impl Line {
    /// All it holds, to cross to the scan's process.
    pub fn to_wire(&self) -> WireLine {
        WireLine {
            text: self.text.clone(),
            intended: self.intended.clone(),
            built: self.built.as_ref().map(Verify::to_wire),
        }
    }

    /// The line again, on the scan's side. Its parts are kept only if they still make its text.
    pub fn from_wire(wire: WireLine) -> Line {
        let built = wire.built.and_then(Verify::from_wire).filter(|built| built.text() == wire.text);
        let intended = if built.is_some() { wire.intended } else { None };
        Line { text: wire.text, intended, built }
    }
}

/// A finished command, as stored in a finding and its report.
///
/// Made only from a [`Verify`] (or fixed text), or read back from a saved report. The intended
/// words are kept with it, so tests can check that a shell splits it the same way.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Line {
    text: String,
    #[serde(skip)]
    intended: Option<Vec<String>>,
    /// What it was built from, so that `sudo` can be added to the commands that need it by their own
    /// parts, never by looking in the text (a value from the system may hold "sudo"). `None` for a
    /// command read back from a saved report.
    #[serde(skip)]
    built: Option<Verify>,
}

impl Line {
    pub fn as_str(&self) -> &str {
        &self.text
    }

    /// The intended words; `None` for a command read back from a saved report.
    pub fn intended_words(&self) -> Option<&[String]> {
        self.intended.as_deref()
    }

    /// The same command with `sudo` before the parts that need root (see
    /// [`crate::finding::sudoize`]). The intended words are updated accordingly.
    pub fn sudoized(&self) -> Line {
        match &self.built {
            Some(built) => built.as_root().into(),
            // read back from a report: made as root already, or nothing is known of its parts
            None => self.clone(),
        }
    }

    /// Pass each value from the system through `change` (see [`crate::redact`]); the command is built
    /// again from its parts, so a changed value is still one quoted word and the command still reads
    /// as built. A command read back from a saved report is left as it is: it was hidden when made.
    pub fn change_values(&mut self, change: &dyn Fn(&mut String)) {
        let Some(built) = &self.built else { return };
        let changed = built.change_values(change);
        if changed.text() != self.text {
            *self = changed.into();
        }
    }

    /// Escape hidden characters (see [`crate::display::line`]). A command built here has none:
    /// every value containing one is written as `$'...'`.
    pub fn make_visible(&mut self) {
        let shown = crate::display::line(&self.text);
        if shown != self.text {
            self.text = shown;
            self.intended = None;
            self.built = None;
        }
    }
}

impl From<Verify> for Line {
    fn from(command: Verify) -> Self {
        Line { text: command.text(), intended: command.intended_words(), built: Some(command) }
    }
}

impl From<&'static str> for Line {
    fn from(fixed: &'static str) -> Self {
        Verify::cmd(fixed).into()
    }
}

impl std::ops::Deref for Line {
    type Target = str;
    fn deref(&self) -> &str {
        &self.text
    }
}

impl AsRef<str> for Line {
    fn as_ref(&self) -> &str {
        &self.text
    }
}

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl PartialEq for Line {
    fn eq(&self, other: &Line) -> bool {
        self.text == other.text
    }
}

impl PartialEq<str> for Line {
    fn eq(&self, other: &str) -> bool {
        self.text == other
    }
}

impl PartialEq<&str> for Line {
    fn eq(&self, other: &&str) -> bool {
        self.text == *other
    }
}

impl PartialEq<String> for Line {
    fn eq(&self, other: &String) -> bool {
        &self.text == other
    }
}

/// Split a command into the words a POSIX shell (bash, dash) reads, for the quoting this module
/// writes: `'...'`, `"..."`, `$'...'` with `\\ \' \n \t \r \xHH`, a backslash before one character,
/// `"$(...)"` as the words `$(`, the inner words and `)`, the separators `|`, `&&` and `;` as words
/// of their own, and a `#` at the start of a word as a comment to the end, written `# note`. `None`
/// for a command it cannot parse (an open quote, a `$(` that never closes).
pub fn words(line: &str) -> Option<Vec<String>> {
    let chars: Vec<char> = line.chars().collect();
    let (out, end) = words_until(&chars, 0, false)?;
    (end == chars.len()).then_some(out)
}

fn words_until(chars: &[char], mut i: usize, inner: bool) -> Option<(Vec<String>, usize)> {
    let mut out = Vec::new();
    let mut word = String::new();
    let mut in_word = false;
    let finish = |out: &mut Vec<String>, word: &mut String, in_word: &mut bool| {
        if *in_word {
            out.push(std::mem::take(word));
            *in_word = false;
        }
    };
    while i < chars.len() {
        let c = chars[i];
        match c {
            ' ' | '\t' => {
                finish(&mut out, &mut word, &mut in_word);
                i += 1;
            }
            ')' if inner => {
                finish(&mut out, &mut word, &mut in_word);
                return Some((out, i));
            }
            '#' if !in_word => {
                let note: String = chars[i + 1..].iter().collect();
                out.push(format!("# {}", note.trim()));
                return (!inner).then_some((out, chars.len()));
            }
            '|' | ';' => {
                finish(&mut out, &mut word, &mut in_word);
                if c == '|' && chars.get(i + 1) == Some(&'|') {
                    out.push("||".into());
                    i += 2;
                } else {
                    out.push(c.to_string());
                    i += 1;
                }
            }
            '&' if chars.get(i + 1) == Some(&'&') => {
                finish(&mut out, &mut word, &mut in_word);
                out.push("&&".into());
                i += 2;
            }
            '\'' => {
                in_word = true;
                let close = chars[i + 1..].iter().position(|&q| q == '\'')? + i + 1;
                word.extend(&chars[i + 1..close]);
                i = close + 1;
            }
            '$' if chars.get(i + 1) == Some(&'\'') => {
                in_word = true;
                i += 2;
                let mut bytes = Vec::new();
                loop {
                    let c = *chars.get(i)?;
                    match c {
                        '\'' => break,
                        '\\' => {
                            let e = *chars.get(i + 1)?;
                            i += 2;
                            match e {
                                'n' => bytes.push(b'\n'),
                                't' => bytes.push(b'\t'),
                                'r' => bytes.push(b'\r'),
                                'x' => {
                                    let hex: String = chars.get(i..i + 2)?.iter().collect();
                                    bytes.push(u8::from_str_radix(&hex, 16).ok()?);
                                    i += 2;
                                }
                                other => bytes.extend(other.to_string().bytes()),
                            }
                            continue;
                        }
                        other => bytes.extend(other.to_string().bytes()),
                    }
                    i += 1;
                }
                word.push_str(&String::from_utf8(bytes).ok()?);
                i += 1;
            }
            '"' if chars.get(i + 1) == Some(&'$') && chars.get(i + 2) == Some(&'(') => {
                finish(&mut out, &mut word, &mut in_word);
                out.push("$(".into());
                let (inside, close) = words_until(chars, i + 3, true)?;
                out.extend(inside);
                out.push(")".into());
                if chars.get(close + 1) != Some(&'"') {
                    return None;
                }
                i = close + 2;
            }
            '"' => {
                in_word = true;
                i += 1;
                loop {
                    let c = *chars.get(i)?;
                    match c {
                        '"' => break,
                        '\\' if matches!(chars.get(i + 1), Some('"' | '\\' | '$' | '`')) => {
                            word.push(chars[i + 1]);
                            i += 2;
                            continue;
                        }
                        other => word.push(other),
                    }
                    i += 1;
                }
                i += 1;
            }
            '\\' => {
                in_word = true;
                word.push(*chars.get(i + 1)?);
                i += 2;
            }
            other => {
                in_word = true;
                word.push(other);
                i += 1;
            }
        }
    }
    finish(&mut out, &mut word, &mut in_word);
    (!inner).then_some((out, i))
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

/// Commands that only work, or only show everything, as root.
pub(crate) const ROOT_COMMANDS: [&str; 24] = [
    "ss -w",
    "lynis",
    "sshd ",
    "visudo",
    "passwd ",
    "dmesg",
    "debsums",
    "unhide",
    "cat /proc/",
    "ls -l /proc/",
    "sha256sum /proc/",
    "cp /proc/",
    "find /proc/",
    "ss -tulp",
    "ss -tunap",
    "crontab -l -u",
    "cat /var/spool",
    "cat /root",
    "ssh-keygen -lf /root",
    "stat /root",
    "grep suggestion /var/log/lynis-report.dat",
    "grep -c warning /var/log/lynis",
    "cat /var/log/lynis",
    "ls -l /var/spool/cron",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_is_one_word_whatever_it_holds() {
        for name in [
            "plain",
            "with space",
            "it's",
            "a;b",
            "$(id)",
            "`id`",
            "a|b",
            "new\nline",
            "back\\slash",
            "*",
            "-rf",
            "",
            "tab\there",
            "ä ö",
            "\u{202e}rtl",
            "x' ; id ; '",
        ] {
            let line: Line = Verify::cmd("stat -c '%a'").arg(name).pipe(Verify::cmd("grep -F --").arg(name)).into();
            let read = words(line.as_str()).unwrap_or_else(|| panic!("unreadable: {line}"));
            // a value that starts with a dash is kept from being an option: `--` before it
            let mut expected: Vec<&str> = vec!["stat", "-c", "%a"];
            if name.starts_with('-') {
                expected.push("--");
            }
            expected.extend([name, "|", "grep", "-F", "--", name]);
            assert_eq!(read, expected, "{line}");
            assert_eq!(line.intended_words().unwrap(), read.as_slice());
            assert!(!line.contains('\n'), "{line}");
        }
    }

    #[test]
    fn the_output_of_a_command_is_one_word() {
        let line: Line = Verify::cmd("debsums -s")
            .output_of(Verify::cmd("dpkg -S").arg("/usr/bin/a b").pipe(Verify::cmd("cut -d: -f1")))
            .comment("only changed files")
            .into();
        assert_eq!(line.as_str(), "debsums -s \"$(dpkg -S '/usr/bin/a b' | cut -d: -f1)\"   # only changed files");
        assert_eq!(words(&line).unwrap(), line.intended_words().unwrap());
    }

    #[test]
    fn separators_are_written_as_a_shell_expects() {
        let line: Line = Verify::cmd("ls -l").arg("a").then(Verify::cmd("cat").arg("b")).and(Verify::cmd("id")).into();
        assert_eq!(line.as_str(), "ls -l a; cat b && id");
        assert_eq!(words(&line).unwrap(), ["ls", "-l", "a", ";", "cat", "b", "&&", "id"]);
    }

    #[test]
    fn sudo_keeps_the_words() {
        let line: Line = Verify::cmd("cat /proc/1/environ").pipe(Verify::cmd("grep -F --").arg("a b")).into();
        let root = line.sudoized();
        assert_eq!(root.as_str(), "sudo cat /proc/1/environ | grep -F -- 'a b'");
        assert_eq!(words(&root).unwrap(), root.intended_words().unwrap());
    }

    #[test]
    fn a_saved_line_reads_back_as_text() {
        let line: Line = Verify::cmd("cat").arg("x y").into();
        let json = serde_json::to_string(&line).unwrap();
        assert_eq!(json, "\"cat 'x y'\"");
        let back: Line = serde_json::from_str(&json).unwrap();
        assert_eq!(back, line);
        assert!(back.intended_words().is_none());
    }
}
