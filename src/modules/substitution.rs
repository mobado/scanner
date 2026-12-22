//! Downloaded code run without a pipe: `sh -c "$(curl URL)"`, `bash <(curl URL)`, `eval \`wget -qO- URL\``.
//!
//! The line is read as the shell reads it, as far as this question needs: commands, words, quotes and
//! substitutions (`$(...)`, backticks, `<(...)`). A word holds downloaded content when a
//! substitution in it runs a downloader, or when it uses a variable that was set from one. The line
//! runs downloaded code when such a word is run: as a command, by `eval` or `source`, or as the code or
//! the script of a shell or an interpreter. Saving it in a variable, printing it or passing it to a
//! script as data does not run it.

use super::common::{program_and_arguments, reads_code_from_stdin};
use std::collections::BTreeSet;

const DOWNLOADERS: [&str; 5] = ["curl", "wget", "fetch", "tftp", "lwp-download"];
const SHELLS: [&str; 8] = ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "busybox"];
const INTERPRETERS: [&str; 6] = ["python", "perl", "ruby", "php", "node", "nodejs"];
/// Words of shell syntax that a command may follow.
const KEYWORDS: [&str; 10] = ["if", "then", "else", "elif", "do", "while", "until", "!", "time", "coproc"];
/// Substitutions and quoted code inside each other, followed this far.
const DEPTH: usize = 4;

/// One word, with the text of each substitution in it: a part of the text is `\u{1}`.
#[derive(Default)]
struct Word {
    text: String,
    subs: Vec<String>,
}

#[derive(Default)]
struct Cmd {
    words: Vec<Word>,
    /// What is redirected to its standard input (`< file`, `< <(...)`, `<<< word`).
    input: Vec<Word>,
    piped: bool,
}

/// Does the line run something that it downloads?
pub(super) fn runs_downloaded(line: &str) -> bool {
    let mut saved = BTreeSet::new();
    analyze(line, 0, &mut saved)
}

fn analyze(line: &str, depth: usize, saved: &mut BTreeSet<String>) -> bool {
    if depth > DEPTH {
        return false;
    }
    // whether an earlier command of the pipeline puts downloaded content into the pipe
    let mut in_pipe = false;
    for cmd in commands(line) {
        // the module's time is up: what is left of the line is not analyzed (the module says so)
        if crate::deadline::passed() {
            return false;
        }
        for word in cmd.words.iter().chain(&cmd.input) {
            for body in &word.subs {
                if analyze(body, depth + 1, saved) {
                    return true;
                }
            }
            // a quoted word that is a command line of its own: `sh -c '...'`, a unit's Exec= value
            if word.subs.is_empty() && word.text.contains(char::is_whitespace) && analyze(&word.text, depth + 1, saved)
            {
                return true;
            }
        }
        if !cmd.piped {
            in_pipe = false;
        }
        if run_here(&cmd, in_pipe, saved) {
            return true;
        }
        remember(&cmd, saved);
        in_pipe |= downloads(&cmd) || cmd.words.iter().any(|w| downloaded(w, saved));
    }
    false
}

/// Is this command a download?
fn downloads(cmd: &Cmd) -> bool {
    let words: Vec<String> = cmd.words.iter().map(|w| w.text.clone()).collect();
    let words = &words[assignments(&words)..];
    // `command -v curl` only asks where it is
    if words.first().is_some_and(|w| w == "command") && words.get(1).is_some_and(|w| w == "-v" || w == "-V") {
        return false;
    }
    let after_limits = words.iter().position(|w| !matches!(crate::procinfo::basename(w), "timeout" | "stdbuf"));
    let start = match after_limits {
        // the time limit or the buffer setting that follows them
        Some(n) if n > 0 => n + 1,
        _ => 0,
    };
    program_and_arguments(words.get(start..).unwrap_or_default())
        .is_some_and(|(program, _)| DOWNLOADERS.contains(&program))
}

/// Does the text of this substitution download?
fn body_downloads(body: &str, depth: usize) -> bool {
    depth <= DEPTH
        && commands(body)
            .iter()
            .any(|c| downloads(c) || c.words.iter().any(|w| w.subs.iter().any(|b| body_downloads(b, depth + 1))))
}

/// Does this word hold downloaded content?
fn downloaded(word: &Word, saved: &BTreeSet<String>) -> bool {
    word.subs.iter().any(|body| body_downloads(body, 0))
        || (!saved.is_empty() && variables_used(&word.text).any(|name| saved.contains(name)))
}

/// The variables a word uses, `$name` and `${name}`, in one pass over it (each name looked up in
/// the saved ones, rather than each saved one searched for in the word). `${name:-x}` and the like
/// are not counted, as before.
fn variables_used(text: &str) -> impl Iterator<Item = &str> {
    let is_name = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = text.as_bytes();
    text.match_indices('$').filter_map(move |(at, _)| {
        let rest = &bytes[at + 1..];
        let braced = rest.first() == Some(&b'{');
        let from = at + 1 + usize::from(braced);
        let len = bytes[from..].iter().take_while(|b| is_name(**b)).count();
        let closed = !braced || bytes.get(from + len) == Some(&b'}');
        (len > 0 && closed).then(|| &text[from..from + len])
    })
}

/// How many words at the start are keywords and `NAME=value` settings.
fn assignments(words: &[String]) -> usize {
    words
        .iter()
        .take_while(|w| KEYWORDS.contains(&w.as_str()) || assigned(w).is_some() || *w == "export" || *w == "local")
        .count()
}

/// The name in `NAME=value`.
fn assigned(word: &str) -> Option<&str> {
    let (name, _) = word.split_once('=')?;
    let valid = !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    valid.then_some(name)
}

/// Variables set from a download, for later commands of the line.
fn remember(cmd: &Cmd, saved: &mut BTreeSet<String>) {
    for word in &cmd.words {
        if let Some(name) = assigned(&word.text) {
            if downloaded(word, saved) {
                saved.insert(name.to_string());
            }
        }
    }
}

/// Is downloaded content run by this command?
fn run_here(cmd: &Cmd, in_pipe: bool, saved: &BTreeSet<String>) -> bool {
    let texts: Vec<String> = cmd.words.iter().map(|w| w.text.clone()).collect();
    let skip = assignments(&texts);
    let words = &cmd.words[skip..];
    let texts = &texts[skip..];
    let Some((program, args)) = program_and_arguments(texts) else { return false };
    let at = texts.len() - args.len() - 1;
    let args = &words[at + 1..];
    // the output of a download is the command itself
    if downloaded(&words[at], saved) {
        return true;
    }
    let input = cmd.input.iter().any(|w| downloaded(w, saved));
    match program {
        "eval" => return args.iter().any(|w| downloaded(w, saved)),
        "source" | "." => {
            return args.first().is_some_and(|w| downloaded(w, saved))
                || (input || in_pipe) && args.first().is_some_and(|w| w.text == "/dev/stdin");
        }
        _ => {}
    }
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let shell = SHELLS.contains(&base);
    if !(shell || INTERPRETERS.contains(&base)) {
        return false;
    }
    let code_options: &[char] = match base {
        "python" => &['c'],
        "perl" => &['e', 'E'],
        "ruby" | "node" | "nodejs" => &['e'],
        "php" => &['r'],
        _ => &['c'],
    };
    let mut takes_code = false;
    for arg in args {
        let text = arg.text.as_str();
        if let Some(options) = text.strip_prefix('-').filter(|o| !o.is_empty() && !o.starts_with('-')) {
            takes_code |= options.chars().any(|c| code_options.contains(&c));
            continue;
        }
        if text == "--eval" {
            takes_code = true;
            continue;
        }
        if text.starts_with("--") || text == "-" {
            continue;
        }
        // the first word that is no option: the code, or the script
        return downloaded(arg, saved) || reads_stdin(base, args) && (input || in_pipe);
    }
    !takes_code && reads_stdin(base, args) && (input || in_pipe)
}

fn reads_stdin(program: &str, args: &[Word]) -> bool {
    let texts: Vec<String> = args.iter().map(|w| w.text.clone()).collect();
    reads_code_from_stdin(program, &texts)
}

/// The text up to the parenthesis that closes one already opened, and the rest after it.
fn closing(text: &str) -> (&str, &str) {
    let mut open = 1;
    let mut quote = None;
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        match quote {
            Some(q) if c == q => quote = None,
            Some('\'') => {}
            _ if c == '\\' => {
                chars.next();
            }
            Some(_) => {}
            None => match c {
                '"' | '\'' => quote = Some(c),
                '(' => open += 1,
                ')' => {
                    open -= 1;
                    if open == 0 {
                        return (&text[..at], &text[at + 1..]);
                    }
                }
                _ => {}
            },
        }
    }
    (text, "")
}

/// The commands of a line.
fn commands(line: &str) -> Vec<Cmd> {
    #[derive(Default)]
    struct State {
        out: Vec<Cmd>,
        cmd: Cmd,
        word: Word,
        /// The next word is redirected input.
        redirected: bool,
    }
    impl State {
        fn end_word(&mut self) {
            if self.word.text.is_empty() {
                return;
            }
            let word = std::mem::take(&mut self.word);
            if std::mem::take(&mut self.redirected) {
                self.cmd.input.push(word);
            } else {
                self.cmd.words.push(word);
            }
        }
        fn end_command(&mut self, pipe: bool) {
            self.end_word();
            if !self.cmd.words.is_empty() {
                self.out.push(std::mem::take(&mut self.cmd));
                self.cmd.piped = pipe;
            } else {
                self.cmd.piped |= pipe;
            }
        }
        fn substitution(&mut self, body: &str) {
            self.word.text.push('\u{1}');
            self.word.subs.push(body.to_string());
        }
    }
    let mut s = State::default();
    let mut rest = line;
    let mut quoted = false;
    while let Some(c) = rest.chars().next() {
        let after = &rest[c.len_utf8()..];
        // what is substituted inside double quotes as well
        if c == '$' && after.starts_with('(') {
            let (body, left) = closing(&after[1..]);
            s.substitution(body);
            rest = left;
            continue;
        }
        if c == '`' {
            let end = after.find('`').unwrap_or(after.len());
            s.substitution(&after[..end]);
            rest = after.get(end + 1..).unwrap_or("");
            continue;
        }
        if c == '\\' {
            if let Some(next) = after.chars().next() {
                s.word.text.push(next);
                rest = &after[next.len_utf8()..];
                continue;
            }
        }
        rest = after;
        if quoted {
            if c == '"' {
                quoted = false;
            } else {
                s.word.text.push(c);
            }
            continue;
        }
        match c {
            '"' => quoted = true,
            '\'' => {
                let end = rest.find('\'').unwrap_or(rest.len());
                s.word.text.push_str(&rest[..end]);
                rest = rest.get(end + 1..).unwrap_or("");
            }
            '<' | '>' if rest.starts_with('(') => {
                s.end_word();
                let (body, left) = closing(&rest[1..]);
                s.substitution(body);
                rest = left;
            }
            '<' => {
                s.end_word();
                rest = rest.trim_start_matches('<');
                s.redirected = true;
            }
            '|' | ';' | '&' | '\n' | '(' | ')' => {
                let pipe = c == '|' && !rest.starts_with('|');
                if (c == '|' || c == '&') && rest.starts_with(['|', '&']) {
                    rest = &rest[1..];
                }
                s.end_command(pipe);
            }
            c if c.is_whitespace() => s.end_word(),
            c => s.word.text.push(c),
        }
    }
    s.end_command(false);
    s.out
}
