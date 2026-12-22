//! Reading Python startup code as code, not as text.
//!
//! `.pth` lines, `sitecustomize.py` and `usercustomize.py` run at every start of every Python
//! program. Searching their lines for words (`subprocess`, `exec(`) both over-reports (a word in a
//! comment, a docstring or a string of settings) and under-reports (a name built from pieces, a
//! string that continues over several lines). This lexer reads comments, strings, names and
//! operators the way Python does, and the checks look at names and at how they are used.
//!
//! It is not a Python parser: it does not follow imports or run anything, and code that is
//! encoded or encrypted is only recognised by how it is unpacked (`exec` of `base64`, `marshal`).
//! A program that hides its intent well enough is still hidden; what it cannot hide is that it
//! decodes, builds names, or runs text.

/// One token of Python code.
#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// A name or keyword.
    Name(String),
    /// A string literal: its text without prefix and quotes, escapes left as written.
    Str(String),
    /// Anything else of one character that matters: `( ) [ ] , . ; = +` and so on.
    Op(char),
    Number,
}

/// A token and the line it starts on (from 0).
#[derive(Debug, Clone, PartialEq)]
pub struct Token {
    pub tok: Tok,
    pub line: usize,
}

/// Split Python source into tokens. Comments are dropped; a string keeps its content but is one
/// token, so what is inside it is never taken for a name. A string that is never closed runs to the
/// end of the text, as the rest of the file would be unreadable to Python too.
pub fn tokens(source: &str) -> Vec<Token> {
    let chars: Vec<char> = source.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut line) = (0, 0);
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\n' => {
                line += 1;
                i += 1;
            }
            // a backslash at the end of a line joins it to the next
            '\\' if chars.get(i + 1) == Some(&'\n') => {
                line += 1;
                i += 2;
            }
            c if c.is_whitespace() => i += 1,
            '#' => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
            }
            c if c.is_alphabetic() || c == '_' => {
                let start = i;
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '_') {
                    i += 1;
                }
                let word: String = chars[start..i].iter().collect();
                // a string prefix (r, b, u, f, rb, br, fr, rf...) glued to a quote
                let prefix = word.len() <= 2 && word.chars().all(|c| "rRbBuUfF".contains(c));
                if prefix && matches!(chars.get(i), Some('"' | '\'')) {
                    let (text, next, lines) = string(&chars, i);
                    out.push(Token { tok: Tok::Str(text), line });
                    line += lines;
                    i = next;
                } else {
                    out.push(Token { tok: Tok::Name(word), line });
                }
            }
            '"' | '\'' => {
                let (text, next, lines) = string(&chars, i);
                out.push(Token { tok: Tok::Str(text), line });
                line += lines;
                i = next;
            }
            c if c.is_ascii_digit() => {
                while i < chars.len() && (chars[i].is_alphanumeric() || chars[i] == '.' || chars[i] == '_') {
                    i += 1;
                }
                out.push(Token { tok: Tok::Number, line });
            }
            c => {
                out.push(Token { tok: Tok::Op(c), line });
                i += 1;
            }
        }
    }
    out
}

/// The string starting at `chars[at]` (a quote): its text, where it ends, and how many line breaks
/// it holds.
fn string(chars: &[char], at: usize) -> (String, usize, usize) {
    let quote = chars[at];
    let triple = chars.get(at + 1) == Some(&quote) && chars.get(at + 2) == Some(&quote);
    let mut i = at + if triple { 3 } else { 1 };
    let (mut text, mut lines) = (String::new(), 0);
    while i < chars.len() {
        let c = chars[i];
        if c == '\\' && i + 1 < chars.len() {
            text.push(c);
            text.push(chars[i + 1]);
            if chars[i + 1] == '\n' {
                lines += 1;
            }
            i += 2;
            continue;
        }
        if c == quote && (!triple || (chars.get(i + 1) == Some(&quote) && chars.get(i + 2) == Some(&quote))) {
            return (text, i + if triple { 3 } else { 1 }, lines);
        }
        // a one-quote string ends at the end of its line, closed or not
        if c == '\n' {
            lines += 1;
            if !triple {
                return (text, i, lines - 1);
            }
        }
        text.push(c);
        i += 1;
    }
    (text, i, lines)
}

/// Names, and what use of each says about code (the first part of a dotted name, or the whole).
const RUNS_TEXT: [&str; 3] = ["exec", "eval", "compile"];
const UNPACKS: [&str; 8] = ["marshal", "base64", "zlib", "binascii", "bz2", "lzma", "pickle", "codecs"];
const STARTS_PROGRAMS: [&str; 5] = ["subprocess", "pty", "popen2", "commands", "pexpect"];
const NETWORK: [&str; 10] =
    ["socket", "urllib", "urllib2", "urlopen", "requests", "httplib", "ftplib", "smtplib", "telnetlib", "paramiko"];
const NATIVE: [&str; 2] = ["ctypes", "cffi"];

/// The words of the table above, and of the `os` calls that start programs, as text, for a name
/// built from a string: `__import__("subprocess")`, `getattr(os, "system")`.
const NAMED_IN_STRINGS: [&str; 18] = [
    "subprocess",
    "socket",
    "urllib",
    "urlopen",
    "requests",
    "pty",
    "ctypes",
    "marshal",
    "base64",
    "zlib",
    "system",
    "popen",
    "exec",
    "eval",
    "execv",
    "execve",
    "spawn",
    "compile",
];

/// Calls that pick a name while the program runs.
const PICKS_BY_NAME: [&str; 5] = ["getattr", "__import__", "import_module", "setattr", "delattr"];

/// What the code in `source` does that a Python startup file has no business doing, each reason with
/// the line it was found on (from 0). Reasons are short and the same words for the same thing:
/// "runs text as code", "unpacks encoded data", "starts programs", "talks to the network", "loads
/// native code", "picks what it uses while running", "builds text from character codes".
pub fn dangers(source: &str) -> Vec<(usize, &'static str)> {
    let toks = tokens(source);
    let brackets = Brackets::of(&toks);
    // each reason once per line
    let mut found: std::collections::BTreeSet<(usize, &'static str)> = std::collections::BTreeSet::new();
    let mut add = |line: usize, why: &'static str| {
        found.insert((line, why));
    };
    let mut chr_calls = 0;
    let mut i = 0;
    while i < toks.len() {
        // the module's time is up: the rest of the file is not looked at (the module says so)
        if crate::deadline::passed() {
            break;
        }
        let Tok::Name(name) = &toks[i].tok else {
            i += 1;
            continue;
        };
        let line = toks[i].line;
        // the dotted name that starts here: a.b.c
        let mut chain = vec![name.as_str()];
        let mut j = i + 1;
        while let (Some(Token { tok: Tok::Op('.'), .. }), Some(Token { tok: Tok::Name(next), .. })) =
            (toks.get(j), toks.get(j + 1))
        {
            chain.push(next);
            j += 2;
        }
        let called = matches!(toks.get(j), Some(Token { tok: Tok::Op('('), .. }));
        let first = chain[0];
        let last = *chain.last().unwrap_or(&first);
        // attribute access on something else (`x.exec`) is not the name
        let own = !matches!(i.checked_sub(1).map(|p| &toks[p].tok), Some(Tok::Op('.')));
        if own {
            if RUNS_TEXT.contains(&first) && chain.len() == 1 && called {
                add(line, "runs text as code");
            }
            if UNPACKS.contains(&first) && (chain.len() > 1 || first != "codecs" && first != "pickle") {
                add(line, "unpacks encoded data");
            }
            if first == "pickle" && matches!(last, "loads" | "load") || first == "codecs" && last == "decode" {
                add(line, "unpacks encoded data");
            }
            if STARTS_PROGRAMS.contains(&first) {
                add(line, "starts programs");
            }
            if first == "os"
                && chain.len() > 1
                && (matches!(chain[1], "system" | "popen" | "posix_spawn" | "posix_spawnp")
                    || chain[1].starts_with("exec")
                    || chain[1].starts_with("spawn"))
            {
                add(line, "starts programs");
            }
            if NETWORK.contains(&first) && !(first == "requests" && chain.len() == 1) {
                add(line, "talks to the network");
            }
            if first == "http" && chain.get(1) == Some(&"client") {
                add(line, "talks to the network");
            }
            if NATIVE.contains(&first) {
                add(line, "loads native code");
            }
            if first == "chr" && chain.len() == 1 && called {
                chr_calls += 1;
                if chr_calls == 3 {
                    add(line, "builds text from character codes");
                }
            }
            if first == "__builtins__" || (matches!(first, "globals" | "locals" | "vars") && called) {
                // used by name: __builtins__["ex"+"ec"], globals()["os"]
                if matches!(toks.get(j + usize::from(called) * 2), Some(Token { tok: Tok::Op('['), .. }))
                    || first == "__builtins__"
                {
                    add(line, "picks what it uses while running");
                }
            }
            if PICKS_BY_NAME.contains(&last) && called {
                // `name(` then the arguments up to the matching `)`
                let pick = if last == "getattr" || last == "setattr" || last == "delattr" { 1 } else { 0 };
                match brackets.argument(&toks, j, pick) {
                    // a plain string, named in clear
                    Some(arg) if arg.len() == 1 && matches!(arg[0].tok, Tok::Str(_)) => {
                        if let Tok::Str(text) = &arg[0].tok {
                            if NAMED_IN_STRINGS.contains(&text.as_str()) {
                                add(line, reason_for(text));
                            }
                        }
                    }
                    // anything else decides the name while running
                    Some(_) => add(line, "picks what it uses while running"),
                    None => {}
                }
            }
        }
        i = j.max(i + 1);
    }
    found.into_iter().collect()
}

/// What a name stands for, by the words of the tables above.
fn reason_for(word: &str) -> &'static str {
    match word {
        "exec" | "eval" | "compile" => "runs text as code",
        "marshal" | "base64" | "zlib" => "unpacks encoded data",
        "subprocess" | "pty" | "system" | "popen" | "execv" | "execve" | "spawn" => "starts programs",
        "socket" | "urllib" | "urlopen" | "requests" => "talks to the network",
        "ctypes" => "loads native code",
        _ => "picks what it uses while running",
    }
}

/// The brackets of a source, matched in one pass: for each opening one, its closing one (if any)
/// and the commas directly inside it. A call's arguments are then looked up, not read again to the
/// end of the file at each nested `getattr(` (which took time by the square of the file's length).
struct Brackets {
    close: std::collections::HashMap<usize, usize>,
    commas: std::collections::HashMap<usize, Vec<usize>>,
}

impl Brackets {
    fn of(toks: &[Token]) -> Brackets {
        let mut open: Vec<usize> = Vec::new();
        let mut close = std::collections::HashMap::new();
        let mut commas: std::collections::HashMap<usize, Vec<usize>> = std::collections::HashMap::new();
        for (i, t) in toks.iter().enumerate() {
            match t.tok {
                Tok::Op('(' | '[' | '{') => open.push(i),
                Tok::Op(')' | ']' | '}') => {
                    if let Some(o) = open.pop() {
                        close.insert(o, i);
                    }
                }
                Tok::Op(',') => {
                    if let Some(&o) = open.last() {
                        commas.entry(o).or_default().push(i);
                    }
                }
                _ => {}
            }
        }
        Brackets { close, commas }
    }

    /// The `n`th argument (from 0) of the call whose `(` is at `open`, as its tokens; empty
    /// arguments (`f(, x)`) are not counted. A call that is not closed runs to the end.
    fn argument<'t>(&self, toks: &'t [Token], open: usize, n: usize) -> Option<&'t [Token]> {
        let end = self.close.get(&open).copied().unwrap_or(toks.len());
        let commas = self.commas.get(&open).map(Vec::as_slice).unwrap_or_default();
        let mut from = open + 1;
        commas
            .iter()
            .copied()
            .chain(std::iter::once(end))
            .map(|stop| {
                let range = from..stop;
                from = stop + 1;
                range
            })
            .filter(|r| !r.is_empty())
            .nth(n)
            .map(|r| &toks[r])
    }
}

/// Why a line of Python startup code is dangerous, if it is (the first reason; see [`dangers`]).
pub fn python_danger(line: &str) -> Option<&'static str> {
    dangers(line).first().map(|(_, why)| *why)
}
