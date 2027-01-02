//! Downloaded code run without a pipe: `sh -c "$(curl URL)"`, `bash <(curl URL)`, `eval \`wget -qO- URL\``.
//!
//! The line is read as the shell reads it, as far as this question needs: commands, words, quotes and
//! substitutions (`$(...)`, backticks, `<(...)`). A word holds downloaded content when a
//! substitution in it runs a downloader, or when it uses a variable that was set from one. The line
//! runs downloaded code when such a word is run: as a command, by `eval` or `source`, or as the code or
//! the script of a shell or an interpreter. Saving it in a variable, printing it or passing it to a
//! script as data does not run it.

use super::common::{program_and_arguments, reads_code_from_stdin};
use std::collections::{BTreeSet, HashMap};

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

/// Programs that check a file against a checksum or a signature: a download that was checked
/// before it is run is how installers are meant to be used.
const CHECKERS: [&str; 11] = [
    "sha256sum",
    "sha512sum",
    "sha384sum",
    "sha224sum",
    "sha1sum",
    "md5sum",
    "b2sum",
    "gpg",
    "gpgv",
    "minisign",
    "cosign",
];

/// The files downloads were saved as, and whether each came from a bare address (no name). Looked
/// up by path, so that a script of many downloads is read in time that grows with its length.
#[derive(Default)]
struct Saved {
    files: HashMap<String, bool>,
}

impl Saved {
    /// A name as it is kept: without `./` before it.
    fn key(name: &str) -> &str {
        name.strip_prefix("./").unwrap_or(name)
    }

    fn add(&mut self, path: &str, bare_address: bool) {
        self.files.entry(Self::key(path).to_string()).or_insert(bare_address);
    }

    /// The saved file that `word`, as a command or a script, names.
    fn named(&self, word: &str) -> Option<(&String, bool)> {
        self.files.get_key_value(Self::key(word)).map(|(path, bare)| (path, *bare))
    }
}

/// The longest folder name that `cd` is followed to (the longest path the kernel takes).
const LONGEST_PATH: usize = 4096;

/// Whether the server in a web address is a bare IPv4 or IPv6 address.
fn bare_address(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let server = rest.split(['/', '?', '#']).next().unwrap_or("");
    let server = server.rsplit_once('@').map_or(server, |(_, s)| s);
    if server.starts_with('[') {
        return true;
    }
    let host = server.split(':').next().unwrap_or("");
    host.parse::<std::net::Ipv4Addr>().is_ok()
}

/// The last part of a web address's path: the name `wget URL` and `curl -O URL` save it as.
fn url_name(url: &str) -> Option<String> {
    let rest = url.split_once("://").map_or(url, |(_, r)| r);
    let path = rest.split(['?', '#']).next().unwrap_or("");
    let (_, name) = path.split_once('/')?;
    let name = name.rsplit('/').next().unwrap_or("");
    (!name.is_empty()).then(|| name.to_string())
}

/// The files a curl or wget command saves what it downloads as, and its web address.
fn download_targets(program: &str, args: &[String]) -> (Vec<String>, Option<String>) {
    let curl = program == "curl";
    let (long, short) = if curl { ("--output", 'o') } else { ("--output-document", 'O') };
    // the short options that take a value, in the rest of the word or the next one
    let valued = if curl { "AbcCdDeEFHKmorTuUwxXyYzPQt" } else { "OoaPtTweiBUQlARDIX" };
    let (mut files, mut url, mut by_name) = (Vec::new(), None, !curl);
    let mut words = args.iter().peekable();
    while let Some(a) = words.next() {
        if a == ">" || a == ">>" {
            files.extend(words.next().cloned());
        } else if let Some(file) = a.strip_prefix(">>").or_else(|| a.strip_prefix('>')).filter(|f| !f.is_empty()) {
            files.push(file.to_string());
        } else if a == long {
            files.extend(words.next().cloned());
            by_name = false;
        } else if let Some(file) = a.strip_prefix(&format!("{long}=")) {
            files.push(file.to_string());
            by_name = false;
        } else if curl && a == "--remote-name" {
            by_name = true;
        } else if let Some(cluster) = a.strip_prefix('-').filter(|c| !c.starts_with('-') && !c.is_empty()) {
            for (at, c) in cluster.char_indices() {
                if curl && c == 'O' {
                    by_name = true;
                }
                if !valued.contains(c) {
                    continue;
                }
                let rest = &cluster[at + c.len_utf8()..];
                let value = if rest.is_empty() { words.next().cloned() } else { Some(rest.to_string()) };
                if c == short {
                    files.extend(value);
                    by_name = false;
                }
                break;
            }
        } else if a.starts_with("--") {
            // a long option with its value in the next word is not known here; its value is no address
        } else if url.is_none() {
            url = Some(a.clone());
        }
    }
    files.retain(|f| f != "-" && f != "/dev/null" && !f.starts_with("/dev/std"));
    if by_name && files.is_empty() {
        files.extend(url.as_deref().and_then(url_name));
    }
    (files, url)
}

/// Where the commands so far stand: the folder they are in, when it is known.
struct Place {
    cwd: Option<String>,
}

impl Place {
    /// A file name as a full path from the folder the commands are in; as it is when the name is
    /// relative and the folder is not known.
    fn resolve(&self, word: &str) -> String {
        let word = word.strip_prefix("./").unwrap_or(word);
        match &self.cwd {
            Some(cwd) if !word.starts_with('/') => format!("{}/{word}", cwd.trim_end_matches('/')),
            _ => word.to_string(),
        }
    }

    /// Follow `cd`: to a folder named in full or from a known folder; anything else (`cd`, `cd -`,
    /// `cd "$X"`) leaves the folder unknown.
    fn change(&mut self, args: &[String]) {
        let dir = args.iter().find(|a| !a.starts_with('-') || a.as_str() == "-");
        self.cwd = dir.filter(|d| !d.contains(['$', '`', '~', '*', '?']) && d.as_str() != "-").and_then(|d| {
            let full = self.resolve(d);
            full.starts_with('/')
                .then(|| full.trim_end_matches('/').to_string())
                .filter(|f| !f.is_empty() && f.len() <= LONGEST_PATH)
        });
    }
}

/// The code a shell is given on its command line (`sh -c "…"`, `bash -ec "…"`).
fn shell_code(args: &[String]) -> Option<&String> {
    let at = args.iter().position(|a| a.strip_prefix('-').is_some_and(|o| !o.starts_with('-') && o.contains('c')))?;
    args[at + 1..].iter().find(|a| !a.starts_with('-'))
}

/// Does a command line or a script run a file that it downloaded before (`curl -o /opt/.x URL; sh
/// /opt/.x`, `wget -O a URL && chmod +x a && ./a`), also after moving or copying it, in the code of
/// `sh -c "…"`, or after `cd` into its folder? The level: High, Critical when it came from a bare
/// address. A file whose checksum or signature is checked first is not counted (a check that names
/// it, or one that reads a list of sums with `-c`), nor one that is only unpacked.
pub(super) fn runs_saved_download(text: &str) -> Option<(crate::finding::Severity, String)> {
    saved_download_run(text, 0, &mut Saved::default(), &mut Place { cwd: None })
}

fn saved_download_run(
    text: &str,
    depth: usize,
    saved: &mut Saved,
    place: &mut Place,
) -> Option<(crate::finding::Severity, String)> {
    use crate::finding::Severity;
    if depth > DEPTH {
        return None;
    }
    for cmd in commands(text) {
        if crate::deadline::passed() {
            return None;
        }
        // what a substitution runs: `x=$(curl -o a …; sh a)`
        for body in cmd.words.iter().chain(&cmd.input).flat_map(|w| &w.subs) {
            if let Some(found) = saved_download_run(body, depth + 1, &mut Saved::default(), &mut Place { cwd: None }) {
                return Some(found);
            }
        }
        let texts: Vec<String> = cmd.words.iter().map(|w| w.text.clone()).collect();
        let Some((program, args)) = program_and_arguments(&texts) else { continue };
        let at = texts.len() - args.len() - 1;
        let base = program.trim_end_matches(|c: char| c.is_ascii_digit() || c == '.');
        // the code of `sh -c "…"` runs in the same place, after what came before
        if SHELLS.contains(&base) {
            if let Some(code) = shell_code(args) {
                if let Some(found) = saved_download_run(code, depth + 1, saved, place) {
                    return Some(found);
                }
                continue;
            }
        }
        // what is run: the program itself, the script of a shell or interpreter, or what is sourced
        let script = if SHELLS.contains(&base) || INTERPRETERS.contains(&base) || matches!(program, "source" | ".") {
            args.iter().find(|a| !a.starts_with('-'))
        } else {
            None
        };
        let run = std::iter::once(&texts[at]).chain(script).find_map(|word| saved.named(&place.resolve(word)));
        if let Some((path, bare_address)) = run {
            let severity = if bare_address { Severity::Critical } else { Severity::High };
            let from = if bare_address { " from a bare address" } else { "" };
            return Some((severity, format!("runs a file it downloaded{from} ({path})")));
        }
        follow_files(program, args, saved, place);
    }
    None
}

/// What a command that runs none of the downloads does with them: saves another, moves or copies
/// one, checks some, or changes the folder.
fn follow_files(program: &str, args: &[String], saved: &mut Saved, place: &mut Place) {
    if DOWNLOADERS[..2].contains(&program) {
        let (files, url) = download_targets(program, args);
        let bare = url.as_deref().is_some_and(bare_address);
        for path in files {
            saved.add(&place.resolve(&path), bare);
        }
    } else if matches!(program, "mv" | "cp" | "install") {
        let plain: Vec<&String> = args.iter().filter(|a| !a.starts_with('-')).collect();
        if let Some((target, sources)) = plain.split_last() {
            for src in sources {
                let src = place.resolve(src);
                let Some((_, bare)) = saved.named(&src) else { continue };
                let name = src.rsplit('/').next().unwrap_or(&src).to_string();
                let target = place.resolve(target);
                let to = if target.ends_with('/') { format!("{target}{name}") } else { target };
                saved.add(&to, bare);
            }
        }
    } else if CHECKERS.contains(&program) {
        checked(args, saved, place);
    } else if program == "cd" {
        place.change(args);
    }
}

/// What a checksum or signature program checks: a list of sums read with `-c` (`sha256sum -c
/// x.sha256`, `… | sha256sum --check`) may name any file, so everything downloaded so far counts as
/// checked; otherwise only the files it names (`gpg --verify x.sh.asc x.sh`, or a signature named
/// after the file, `x.sh.asc`). `md5sum /etc/hostname` checks nothing that was downloaded.
fn checked(args: &[String], saved: &mut Saved, place: &Place) {
    let reads_list = args
        .iter()
        .any(|a| a == "--check" || a.strip_prefix('-').is_some_and(|o| !o.starts_with('-') && o.contains('c')));
    if reads_list {
        saved.files.clear();
        return;
    }
    for arg in args.iter().filter(|a| !a.starts_with('-')) {
        let named = place.resolve(arg);
        let named = Saved::key(&named);
        saved.files.remove(named);
        // the file a signature is named after: what stands before one of its last dots
        for (dot, _) in named.rmatch_indices('.').take(8) {
            saved.files.remove(&named[..dot]);
        }
    }
}
