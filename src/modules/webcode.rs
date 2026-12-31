//! What a web visitor sends, followed through the code of one file to where it is run: PHP's
//! `system`, `exec`, `passthru`, `shell_exec`, `popen`, `proc_open`, `eval`, `assert`, `include`
//! and backquotes, and Python CGI scripts' `os.system`, `subprocess` and `eval`. The code is read
//! as tokens, not run; a value counts as the visitor's when it comes from `$_GET`, `$_POST`,
//! `$_REQUEST`, `$_COOKIE`, `php://input` or a `$_SERVER["HTTP_…"]` header, directly or through a
//! variable it was given to (in the same function), through a few functions that hand it on as it
//! is (`trim`, `base64_decode` …), or a function of the file it is passed to. `escapeshellarg`,
//! `escapeshellcmd`, `intval` and `(int)` make it harmless, and so does any other function: what
//! it gives back is not known to be the visitor's text.
//!
//! Also the settings that make PHP run other files: `.user.ini` and `.htaccess`.

/// How directly a sink gets what the visitor sends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Reach {
    /// Through a variable (or a function's parameter) that was given it.
    Variable,
    /// As it is, or through functions that hand it on.
    Direct,
}

/// Where a file runs what a visitor sends: how, the sink, and the line (from 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Taint {
    pub reach: Reach,
    pub sink: String,
    pub line: usize,
}

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    Var(String),
    Ident(String),
    /// A string: its text, the variables in it (double quotes and heredocs only).
    Str(String, Vec<String>),
    /// Backquotes: a shell command, with the variables in it.
    Tick(Vec<String>),
    /// `(int)`, `(float)`, `(bool)`: what follows is no longer text.
    Cast,
    Punct(char),
    Other,
}

#[derive(Debug, Clone)]
struct T {
    tok: Tok,
    line: usize,
}

/// What a visitor sends, as PHP names it.
const SUPERGLOBALS: [&str; 4] = ["$_GET", "$_POST", "$_REQUEST", "$_COOKIE"];

/// Functions that hand on what they are given, decoded or trimmed: a value through them is still
/// the visitor's text.
const PASSING: [&str; 30] = [
    "trim",
    "ltrim",
    "rtrim",
    "base64_decode",
    "str_rot13",
    "gzinflate",
    "gzuncompress",
    "gzdecode",
    "urldecode",
    "rawurldecode",
    "hex2bin",
    "stripslashes",
    "stripcslashes",
    "strrev",
    "strtolower",
    "strtoupper",
    "sprintf",
    "implode",
    "join",
    "str_replace",
    "array",
    "pack",
    "convert_uudecode",
    "html_entity_decode",
    "file_get_contents",
    "fopen",
    "stream_get_contents",
    "fread",
    "fgets",
    "unserialize",
];

/// The calls that run what they are given (the first argument).
const SINKS: [&str; 8] = ["system", "exec", "passthru", "shell_exec", "popen", "proc_open", "eval", "assert"];

/// Files PHP reads and runs, written without parentheses as well.
const INCLUDES: [&str; 4] = ["include", "include_once", "require", "require_once"];

/// Calls that call a function named by a string: `array_map("assert", …)`.
const CALLERS: [&str; 10] = [
    "array_map",
    "array_filter",
    "array_walk",
    "call_user_func",
    "call_user_func_array",
    "usort",
    "uasort",
    "uksort",
    "register_shutdown_function",
    "iterator_apply",
];

fn ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || !c.is_ascii()
}

fn ident_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_' || !c.is_ascii()
}

/// The variables named in a double-quoted string or a heredoc: `$x`, `{$x}`, `$x[…]`.
fn string_vars(text: &str) -> Vec<String> {
    let chars: Vec<char> = text.chars().collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' {
            i += 2;
            continue;
        }
        if chars[i] == '$' && chars.get(i + 1).is_some_and(|c| ident_start(*c)) {
            let start = i;
            i += 1;
            while chars.get(i).is_some_and(|c| ident_char(*c)) {
                i += 1;
            }
            out.push(chars[start..i].iter().collect());
            continue;
        }
        i += 1;
    }
    out
}

/// A heredoc (variables in it) or a nowdoc (`<<<'END'`, none) whose name starts at `i`, after the
/// `<<<`: the token, where the code goes on, and the line breaks it took.
fn heredoc(chars: &[char], mut i: usize) -> (Tok, usize, usize) {
    let mut line = 0;
    while chars.get(i).is_some_and(|c| *c == ' ' || *c == '\t') {
        i += 1;
    }
    let quote = chars.get(i).copied().filter(|q| *q == '\'' || *q == '"');
    if quote.is_some() {
        i += 1;
    }
    let start = i;
    while chars.get(i).is_some_and(|c| ident_char(*c)) {
        i += 1;
    }
    let end: String = chars[start..i].iter().collect();
    let mut text = String::new();
    // the rest of the opening line, then the lines up to the one that starts with the end word
    while chars.get(i).is_some_and(|c| *c != '\n') {
        i += 1;
    }
    loop {
        if i >= chars.len() || end.is_empty() {
            break;
        }
        i += 1;
        line += 1;
        let from = i;
        while chars.get(i).is_some_and(|c| *c != '\n') {
            i += 1;
        }
        let l: String = chars[from..i].iter().collect();
        let trimmed = l.trim_start();
        if trimmed.starts_with(&end) && !trimmed[end.len()..].starts_with(ident_char) {
            // counted in characters, as `i` is
            i = from + (l.chars().count() - trimmed.chars().count()) + end.chars().count();
            break;
        }
        text.push_str(&l);
        text.push('\n');
    }
    let vars = if quote == Some('\'') { Vec::new() } else { string_vars(&text) };
    (Tok::Str(text, vars), i, line)
}

/// The tokens with `(int)` and the other casts that make a number or a truth of a value as one.
fn with_casts(out: Vec<T>) -> Vec<T> {
    let mut toks: Vec<T> = Vec::with_capacity(out.len());
    let mut k = 0;
    while k < out.len() {
        let cast = matches!(&out[k].tok, Tok::Punct('('))
            && matches!(out.get(k + 1).map(|t| &t.tok), Some(Tok::Ident(n)) if ["int", "integer", "float", "double", "bool", "boolean"].contains(&n.as_str()))
            && matches!(out.get(k + 2).map(|t| &t.tok), Some(Tok::Punct(')')));
        if cast {
            toks.push(T { tok: Tok::Cast, line: out[k].line });
            k += 3;
        } else {
            toks.push(out[k].clone());
            k += 1;
        }
    }
    toks
}

/// The tokens of PHP code (comments already taken out, lines kept). Outside `<?php … ?>` is the
/// page, which is left out; a text without `<?` is code throughout.
fn lex(code: &str) -> Vec<T> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut php = !code.contains("<?");
    let (mut i, mut line) = (0, 1);
    let at = |i: usize, s: &str| s.chars().enumerate().all(|(k, c)| chars.get(i + k) == Some(&c));
    while i < chars.len() {
        let c = chars[i];
        if c == '\n' {
            line += 1;
            i += 1;
            continue;
        }
        if !php {
            if at(i, "<?") {
                php = true;
                i += 2;
                if chars.get(i..i + 3).is_some_and(|w| w.iter().collect::<String>().eq_ignore_ascii_case("php")) {
                    i += 3;
                } else if chars.get(i) == Some(&'=') {
                    i += 1;
                }
            } else {
                i += 1;
            }
            continue;
        }
        let start_line = line;
        let push = |out: &mut Vec<T>, tok: Tok| out.push(T { tok, line: start_line });
        if c.is_whitespace() {
            i += 1;
        } else if at(i, "?>") {
            php = false;
            i += 2;
            push(&mut out, Tok::Punct(';'));
        } else if c == '$' && chars.get(i + 1).is_some_and(|c| ident_start(*c)) {
            let start = i;
            i += 1;
            while chars.get(i).is_some_and(|c| ident_char(*c)) {
                i += 1;
            }
            push(&mut out, Tok::Var(chars[start..i].iter().collect()));
        } else if ident_start(c) || c == '\\' && chars.get(i + 1).is_some_and(|c| ident_start(*c)) {
            let start = i;
            i += 1;
            while chars.get(i).is_some_and(|c| ident_char(*c) || *c == '\\') {
                i += 1;
            }
            let word: String = chars[start..i].iter().collect();
            // a name with its namespace (`\system`) is the same function
            let name = word.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
            push(&mut out, Tok::Ident(name));
        } else if c.is_ascii_digit() {
            while chars.get(i).is_some_and(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '_') {
                i += 1;
            }
            push(&mut out, Tok::Other);
        } else if c == '\'' || c == '"' || c == '`' {
            let mut text = String::new();
            i += 1;
            while let Some(&s) = chars.get(i) {
                i += 1;
                if s == '\n' {
                    line += 1;
                }
                if s == '\\' {
                    if let Some(&n) = chars.get(i) {
                        if c != '\'' || n == '\'' || n == '\\' {
                            if c != '\'' {
                                text.push('\\');
                            }
                            text.push(n);
                            i += 1;
                            continue;
                        }
                    }
                } else if s == c {
                    break;
                }
                text.push(s);
            }
            let vars = if c == '\'' { Vec::new() } else { string_vars(&text) };
            let tok = if c == '`' { Tok::Tick(vars) } else { Tok::Str(text, vars) };
            push(&mut out, tok);
        } else if at(i, "<<<") {
            let (tok, next, lines) = heredoc(&chars, i + 3);
            i = next;
            line += lines;
            push(&mut out, tok);
        } else {
            i += 1;
            push(&mut out, Tok::Punct(c));
        }
    }
    with_casts(out)
}

fn is_punct(t: Option<&T>, c: char) -> bool {
    matches!(t.map(|t| &t.tok), Some(Tok::Punct(p)) if *p == c)
}

/// The index of the bracket that closes the one at `open`, or the last token.
fn group_end(toks: &[T], open: usize) -> usize {
    let mut depth = 0i32;
    for (k, t) in toks.iter().enumerate().skip(open) {
        match t.tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                depth -= 1;
                if depth <= 0 {
                    return k;
                }
            }
            _ => {}
        }
    }
    toks.len().saturating_sub(1)
}

/// Where an expression that starts at `from` ends (exclusive): at a `;` or `,` at its own depth,
/// or a bracket that closes one it is in.
fn expression_end(toks: &[T], from: usize) -> usize {
    let mut depth = 0i32;
    for (k, t) in toks.iter().enumerate().skip(from) {
        match t.tok {
            Tok::Punct('(' | '[' | '{') => depth += 1,
            Tok::Punct(')' | ']' | '}') => {
                if depth == 0 {
                    return k;
                }
                depth -= 1;
            }
            Tok::Punct(';') if depth == 0 => return k,
            Tok::Punct(',') if depth == 0 => return k,
            _ => {}
        }
    }
    toks.len()
}

/// The arguments of a call whose `(` is at `open`: (start, end) of each, exclusive.
fn arguments(toks: &[T], open: usize) -> Vec<(usize, usize)> {
    let close = group_end(toks, open);
    let mut out = Vec::new();
    let mut start = open + 1;
    while start < close {
        let end = expression_end(toks, start).min(close);
        out.push((start, end));
        start = end + 1;
    }
    out
}

/// A call of a method or a function's definition, not of the function of that name.
fn not_a_call_of_the_function(toks: &[T], at: usize) -> bool {
    let before = |n: usize| at.checked_sub(n).and_then(|k| toks.get(k));
    (is_punct(before(1), '>') && is_punct(before(2), '-'))
        || (is_punct(before(1), ':') && is_punct(before(2), ':'))
        || matches!(before(1).map(|t| &t.tok), Some(Tok::Ident(n)) if n == "function" || n == "new")
}

struct Code {
    toks: Vec<T>,
    /// The function each token is in (its `function` token's index + 1), 0 outside any.
    scope: Vec<usize>,
    /// The file's functions: name -> (scope, parameters).
    functions: std::collections::HashMap<String, (usize, Vec<String>)>,
    /// The variables that hold what the visitor sent: (scope, name).
    tainted: std::collections::HashSet<(usize, String)>,
}

impl Code {
    fn new(code: &str) -> Self {
        let toks = lex(code);
        let mut scope = vec![0; toks.len()];
        let mut functions = std::collections::HashMap::new();
        for f in 0..toks.len() {
            if !matches!(&toks[f].tok, Tok::Ident(n) if n == "function") {
                continue;
            }
            let name = match toks.get(f + 1).map(|t| &t.tok) {
                Some(Tok::Ident(n)) => Some(n.clone()),
                _ => None,
            };
            let Some(open) = (f + 1..toks.len().min(f + 3)).find(|k| is_punct(toks.get(*k), '(')) else { continue };
            let close = group_end(&toks, open);
            let params: Vec<String> = toks[open..close]
                .iter()
                .filter_map(|t| if let Tok::Var(v) = &t.tok { Some(v.clone()) } else { None })
                .collect();
            // the body: the first `{` before a `;` (an abstract function has none)
            let body =
                (close..toks.len()).take_while(|k| !is_punct(toks.get(*k), ';')).find(|k| is_punct(toks.get(*k), '{'));
            let end = body.map(|b| group_end(&toks, b)).unwrap_or(close);
            for s in &mut scope[open..=end.min(toks.len() - 1)] {
                *s = f + 1;
            }
            if let Some(name) = name {
                functions.entry(name).or_insert((f + 1, params));
            }
        }
        let mut code = Code { toks, scope, functions, tainted: Default::default() };
        code.spread();
        code
    }

    /// How much of the visitor's text the tokens from..to carry.
    fn reach(&self, from: usize, to: usize) -> Option<Reach> {
        let toks = &self.toks;
        let mut worst: Option<Reach> = None;
        let mut note = |r: Reach| worst = worst.max(Some(r));
        let mut i = from;
        while i < to.min(toks.len()) {
            let scope = self.scope[i];
            let held = |v: &String| self.tainted.contains(&(scope, v.clone()));
            match &toks[i].tok {
                Tok::Var(v) if SUPERGLOBALS.contains(&v.as_str()) => note(Reach::Direct),
                Tok::Var(v) if v == "$_SERVER" => {
                    if is_punct(toks.get(i + 1), '[') {
                        if let Some(Tok::Str(key, _)) = toks.get(i + 2).map(|t| &t.tok) {
                            if key.to_ascii_uppercase().starts_with("HTTP_") {
                                note(Reach::Direct);
                            }
                        }
                    }
                }
                Tok::Var(v) if held(v) => note(Reach::Variable),
                Tok::Str(text, vars) => {
                    if text.to_ascii_lowercase().contains("php://input") {
                        note(Reach::Direct);
                    }
                    for v in vars {
                        if SUPERGLOBALS.contains(&v.as_str()) {
                            note(Reach::Direct);
                        } else if held(v) {
                            note(Reach::Variable);
                        }
                    }
                }
                Tok::Tick(vars) => {
                    for v in vars {
                        if SUPERGLOBALS.contains(&v.as_str()) {
                            note(Reach::Direct);
                        } else if held(v) {
                            note(Reach::Variable);
                        }
                    }
                }
                Tok::Cast => {
                    // the value cast: a variable with its keys, or a bracket
                    i += 1;
                    if is_punct(toks.get(i), '(') {
                        i = group_end(toks, i) + 1;
                    } else {
                        i += 1;
                        while is_punct(toks.get(i), '[') {
                            i = group_end(toks, i) + 1;
                        }
                    }
                    continue;
                }
                Tok::Ident(name) if is_punct(toks.get(i + 1), '(') => {
                    let passes = PASSING.contains(&name.as_str()) && !not_a_call_of_the_function(toks, i);
                    if !passes {
                        // a function of the file is followed through its parameters (see `spread`);
                        // what any other gives back is not known to be the visitor's text
                        i = group_end(toks, i + 1) + 1;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        worst
    }

    /// Marks the variables that are given what the visitor sent, until nothing more changes.
    fn spread(&mut self) {
        for _ in 0..6 {
            let mut more: Vec<(usize, String)> = Vec::new();
            let toks = &self.toks;
            for i in 0..toks.len() {
                match &toks[i].tok {
                    // `$x = …`, `$x .= …`, `$x[…] = …`, `$x ??= …`
                    Tok::Var(v) if !SUPERGLOBALS.contains(&v.as_str()) && v != "$this" => {
                        let mut k = i + 1;
                        while is_punct(toks.get(k), '[') {
                            k = group_end(toks, k) + 1;
                        }
                        if is_punct(toks.get(k), '.') || is_punct(toks.get(k), '?') && is_punct(toks.get(k + 1), '?') {
                            k += if is_punct(toks.get(k), '.') { 1 } else { 2 };
                        }
                        // not `==`, nor `=>` (an array's key)
                        let assigns = is_punct(toks.get(k), '=')
                            && !is_punct(toks.get(k + 1), '=')
                            && !is_punct(toks.get(k + 1), '>');
                        if assigns {
                            let end = expression_end(toks, k + 1);
                            if self.reach(k + 1, end).is_some() {
                                more.push((self.scope[i], v.clone()));
                            }
                        }
                    }
                    // `foreach ($_GET as $k => $v)`
                    Tok::Ident(n) if n == "foreach" && is_punct(toks.get(i + 1), '(') => {
                        let close = group_end(toks, i + 1);
                        if let Some(as_at) =
                            (i + 2..close).find(|k| matches!(&toks[*k].tok, Tok::Ident(a) if a == "as"))
                        {
                            if self.reach(i + 2, as_at).is_some() {
                                for t in &toks[as_at..close] {
                                    if let Tok::Var(v) = &t.tok {
                                        more.push((self.scope[i], v.clone()));
                                    }
                                }
                            }
                        }
                    }
                    // a function of the file given what the visitor sent: its parameter has it
                    Tok::Ident(n) if is_punct(toks.get(i + 1), '(') && !not_a_call_of_the_function(toks, i) => {
                        if let Some((scope, params)) = self.functions.get(n) {
                            for (k, (a, b)) in arguments(toks, i + 1).into_iter().enumerate() {
                                if let Some(p) = params.get(k) {
                                    if self.reach(a, b).is_some() {
                                        more.push((*scope, p.clone()));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let before = self.tainted.len();
            self.tainted.extend(more);
            if self.tainted.len() == before {
                break;
            }
        }
    }

    /// Every place where what the visitor sent is run.
    fn sinks(&self) -> Vec<Taint> {
        let toks = &self.toks;
        let mut out = Vec::new();
        let mut found = |reach: Option<Reach>, sink: &str, at: usize| {
            if let Some(reach) = reach {
                out.push(Taint { reach, sink: sink.to_string(), line: toks[at].line });
            }
        };
        for i in 0..toks.len() {
            match &toks[i].tok {
                Tok::Ident(n) if SINKS.contains(&n.as_str()) && is_punct(toks.get(i + 1), '(') => {
                    if not_a_call_of_the_function(toks, i) {
                        continue;
                    }
                    if let Some((a, b)) = arguments(toks, i + 1).first() {
                        found(self.reach(*a, *b), n, i);
                    }
                }
                Tok::Ident(n) if INCLUDES.contains(&n.as_str()) => {
                    if not_a_call_of_the_function(toks, i) {
                        continue;
                    }
                    // a file under a folder the code names (`WP_PLUGIN_DIR . '/' . $plugin`) is how
                    // applications load their parts; a web shell runs the file the visitor names
                    let mut first = i + 1;
                    while is_punct(toks.get(first), '(') {
                        first += 1;
                    }
                    let fixed_folder = match toks.get(first).map(|t| &t.tok) {
                        Some(Tok::Ident(_)) => !is_punct(toks.get(first + 1), '('),
                        Some(Tok::Str(text, _)) => !text.starts_with('$') && !text.starts_with("{$"),
                        _ => false,
                    };
                    if !fixed_folder {
                        found(self.reach(i + 1, expression_end(toks, i + 1)), n, i);
                    }
                }
                Tok::Ident(n) if CALLERS.contains(&n.as_str()) && is_punct(toks.get(i + 1), '(') => {
                    if not_a_call_of_the_function(toks, i) {
                        continue;
                    }
                    let args = arguments(toks, i + 1);
                    let named = args.iter().find_map(|(a, b)| match (b - a, &toks[*a].tok) {
                        (1, Tok::Str(f, _)) if SINKS.contains(&f.to_ascii_lowercase().as_str()) => {
                            Some((f.to_ascii_lowercase(), *a))
                        }
                        _ => None,
                    });
                    if let Some((sink, at)) = named {
                        for (a, b) in args.iter().filter(|(a, _)| *a != at) {
                            found(self.reach(*a, *b), &format!("{n}(\"{sink}\")"), i);
                        }
                    }
                }
                Tok::Tick(_) => found(self.reach(i, i + 1), "`…`", i),
                _ => {}
            }
        }
        out
    }
}

/// Where PHP code (comments taken out, lines kept) runs what a visitor sends, the most direct first.
pub fn php_taints(code: &str) -> Vec<Taint> {
    let mut found = Code::new(code).sinks();
    found.sort_by(|a, b| b.reach.cmp(&a.reach).then(a.line.cmp(&b.line)));
    found
}

/// What a Python CGI or web script gets from the visitor (lower case).
const PYTHON_SOURCES: [&str; 14] = [
    "fieldstorage(",
    ".getvalue(",
    ".getfirst(",
    ".getlist(",
    "query_string",
    "environ[\"http_",
    "environ['http_",
    "environ.get(\"http_",
    "environ.get('http_",
    "request.args",
    "request.form",
    "request.values",
    "request.get",
    "request.post",
];

/// What runs a command or code in Python.
const PYTHON_SINKS: [&str; 12] = [
    "os.system(",
    "os.popen(",
    "subprocess.call(",
    "subprocess.run(",
    "subprocess.popen(",
    "subprocess.check_output(",
    "subprocess.check_call(",
    "subprocess.getoutput(",
    "subprocess.getstatusoutput(",
    "commands.getoutput(",
    "eval(",
    "exec(",
];

/// Whether `word` stands in `text` as a whole name.
fn has_word(text: &str, word: &str) -> bool {
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
            && !after.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_')
    })
}

/// Where a Python script runs what a visitor sends: the names given the visitor's values on a line
/// of their own (`cmd = form.getvalue("c")`), and the calls that run a command or code with them.
pub fn python_taints(text: &str) -> Vec<Taint> {
    let lines: Vec<String> =
        text.lines().map(|l| l.split_once('#').map_or(l, |(code, _)| code).to_ascii_lowercase()).collect();
    let mut names: Vec<String> = Vec::new();
    for _ in 0..4 {
        let before = names.len();
        for l in &lines {
            let Some((left, right)) = l.split_once('=') else { continue };
            let left = left.trim();
            if right.starts_with('=') || left.is_empty() || !left.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            let carries = PYTHON_SOURCES.iter().any(|s| right.contains(s)) || names.iter().any(|n| has_word(right, n));
            if carries && !names.iter().any(|n| n == left) {
                names.push(left.to_string());
            }
        }
        if names.len() == before {
            break;
        }
    }
    let mut out = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        for sink in PYTHON_SINKS {
            for (at, _) in l.match_indices(sink) {
                let before = l[..at].chars().next_back();
                if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    continue;
                }
                let args = &l[at + sink.len()..];
                let reach = if PYTHON_SOURCES.iter().any(|s| args.contains(s)) {
                    Some(Reach::Direct)
                } else if names.iter().any(|name| has_word(args, name)) {
                    Some(Reach::Variable)
                } else {
                    None
                };
                if let Some(reach) = reach {
                    out.push(Taint { reach, sink: sink.trim_end_matches('(').to_string(), line: n + 1 });
                }
            }
        }
    }
    out.sort_by(|a, b| b.reach.cmp(&a.reach).then(a.line.cmp(&b.line)));
    out
}

/// The endings PHP runs as PHP by default (Debian's Apache and PHP-FPM configuration, and older
/// ones still seen).
pub const PHP_ENDINGS: [&str; 11] =
    ["php", "phtml", "php3", "php4", "php5", "php7", "php8", "pht", "phps", "phar", "inc"];

/// What a `.user.ini` or `.htaccess` file makes PHP run: the files it adds before or after every
/// page (`auto_prepend_file`, `auto_append_file`), and the endings it hands to PHP (`AddType`,
/// `AddHandler`, `SetHandler` in a `<FilesMatch>`, or for every file of the folder).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct PhpSettings {
    /// (the line, the file named)
    pub added_files: Vec<(String, String)>,
    /// (the line, the endings made PHP, without the dot; `*` for every file)
    pub endings: Vec<(String, Vec<String>)>,
}

/// A handler or type that is PHP: `application/x-httpd-php`, `php-script`, `php8.2-fcgi` …
fn is_php_handler(word: &str) -> bool {
    let w = word.trim_matches(['"', '\'']).to_ascii_lowercase();
    w.contains("x-httpd-php") || w.starts_with("php") && !w.contains("source") || w.contains("php-fpm")
}

/// The endings a `<FilesMatch "\.(jpg|png)$">` pattern names.
fn pattern_endings(pattern: &str) -> Vec<String> {
    let p = pattern.trim_matches(['"', '\'', '>', '<']).to_ascii_lowercase();
    let Some((_, after)) = p.split_once("\\.") else { return vec!["*".into()] };
    after
        .trim_start_matches(['(', '?', ':'])
        .split(['|', ')', '$'])
        .map(|e| e.trim_matches(|c: char| !c.is_ascii_alphanumeric()).to_string())
        .filter(|e| !e.is_empty())
        .collect()
}

/// Reads a `.user.ini` (`ini`) or `.htaccess` file's PHP settings.
pub fn php_settings(text: &str, ini: bool) -> PhpSettings {
    let mut out = PhpSettings::default();
    let mut files_match: Option<Vec<String>> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        let words: Vec<&str> = line.split_whitespace().collect();
        let value_of = |key: &str| -> Option<String> {
            if ini {
                let (k, v) = line.split_once('=')?;
                (k.trim().eq_ignore_ascii_case(key)).then(|| v.trim().trim_matches(['"', '\'']).to_string())
            } else {
                let at = words.iter().position(|w| w.eq_ignore_ascii_case(key))?;
                let first = words.first()?.to_ascii_lowercase();
                (first == "php_value" || first == "php_admin_value")
                    .then(|| words.get(at + 1).map(|v| v.trim_matches(['"', '\'']).to_string()))
                    .flatten()
            }
        };
        for key in ["auto_prepend_file", "auto_append_file"] {
            if let Some(file) = value_of(key).filter(|f| !f.is_empty() && !f.eq_ignore_ascii_case("none")) {
                out.added_files.push((line.to_string(), file));
            }
        }
        if ini {
            continue;
        }
        if lower.starts_with("<filesmatch") || lower.starts_with("<files ") {
            let pattern = words.get(1).copied().unwrap_or("");
            files_match = Some(if lower.starts_with("<files ") {
                pattern
                    .trim_matches(['"', '\'', '>'])
                    .rsplit('.')
                    .next()
                    .map(|e| vec![e.to_ascii_lowercase()])
                    .unwrap_or_default()
            } else {
                pattern_endings(pattern)
            });
            continue;
        }
        if lower.starts_with("</files") {
            files_match = None;
            continue;
        }
        let first = words.first().map(|w| w.to_ascii_lowercase()).unwrap_or_default();
        match first.as_str() {
            "addtype" | "addhandler" if words.get(1).is_some_and(|h| is_php_handler(h)) => {
                let endings: Vec<String> = words[2..]
                    .iter()
                    .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
                    .filter(|e| !e.is_empty())
                    .collect();
                out.endings.push((line.to_string(), endings));
            }
            "sethandler" | "forcetype" if words.get(1).is_some_and(|h| is_php_handler(h)) => {
                out.endings.push((line.to_string(), files_match.clone().unwrap_or_else(|| vec!["*".into()])));
            }
            _ => {}
        }
    }
    out
}

/// The endings of `settings` that are not PHP's own: the files that become PHP because of it.
pub fn unusual_endings(settings: &PhpSettings) -> Vec<(String, Vec<String>)> {
    settings
        .endings
        .iter()
        .map(|(line, endings)| {
            (line.clone(), endings.iter().filter(|e| !PHP_ENDINGS.contains(&e.as_str())).cloned().collect::<Vec<_>>())
        })
        .filter(|(_, e)| !e.is_empty())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reach(code: &str) -> Option<Reach> {
        php_taints(code).first().map(|t| t.reach)
    }

    #[test]
    fn visitor_text_is_followed_to_where_it_runs() {
        assert_eq!(reach("<?php $c=$_GET['c']; system($c);"), Some(Reach::Variable));
        assert_eq!(reach("<?php system(trim($_GET['c']));"), Some(Reach::Direct));
        assert_eq!(reach("<?php eval($_SERVER[\"HTTP_X\"]);"), Some(Reach::Direct));
        assert_eq!(reach("<?php eval(file_get_contents(\"php://input\"));"), Some(Reach::Direct));
        assert_eq!(reach("<?php array_map(\"assert\", array($_POST[\"x\"]));"), Some(Reach::Direct));
        assert_eq!(reach("<?php $a = base64_decode($_POST['a']); $b = \"x $a\"; `$b`;"), Some(Reach::Variable));
        assert_eq!(reach("<?php function run($c) { passthru($c); } run($_REQUEST['c']);"), Some(Reach::Variable));
        assert_eq!(reach("<?php foreach ($_COOKIE as $k => $v) { include $v; }"), Some(Reach::Variable));
    }

    #[test]
    fn cleaned_or_unrelated_values_do_not_count() {
        assert_eq!(reach("<?php system('ls ' . escapeshellarg($_GET['d']));"), None);
        assert_eq!(reach("<?php exec('kill ' . (int) $_GET['pid']);"), None);
        assert_eq!(reach("<?php $db->exec($_GET['q']);"), None);
        assert_eq!(reach("<?php $p = plugin_basename($_GET['page']); include $p;"), None);
        assert_eq!(reach("<?php function f($c) { system($c); } $c = $_GET['c'];"), None);
        assert_eq!(reach("<?php if (isset($_GET['x'])) { include 'a.php'; }"), None);
        assert_eq!(reach("<?php echo 'system($_GET[1])'; ?> system($_GET[1])"), None);
        assert_eq!(reach("<?php $x = $_GET['x'] == 'a'; include $file;"), None);
        assert_eq!(reach("<?php $plugin = trim($_REQUEST['plugin']); include WP_PLUGIN_DIR . '/' . $plugin;"), None);
        assert_eq!(reach("<?php $p = $_GET['p']; require \"pages/$p.php\";"), None);
        assert_eq!(reach("<?php $p = $_GET['p']; require \"$p.php\";"), Some(Reach::Variable));
    }

    #[test]
    fn heredocs_are_strings() {
        let code =
            "<?php\n$t = <<<EOT\n  system($_GET[1]);\n  EOT;\n$n = <<<'X'\n\u{a0}$_GET\nX;\nsystem($_POST['c']);\n";
        let found = php_taints(code);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].line, 8);
    }

    #[test]
    fn python_cgi() {
        let cgi = "import cgi, os\nform = cgi.FieldStorage()\ncmd = form.getvalue('c')\nos.system(cmd)\n";
        assert_eq!(python_taints(cgi).first().map(|t| t.reach), Some(Reach::Variable));
        assert!(python_taints("import os\nos.system('uptime')\n").is_empty());
    }

    #[test]
    fn settings_that_make_php_run_other_files() {
        let s = php_settings("auto_prepend_file = /var/www/up/logo.png\n", true);
        assert_eq!(s.added_files[0].1, "/var/www/up/logo.png");
        let h = php_settings("AddType application/x-httpd-php .jpg .php\n<FilesMatch \"\\.(png|gif)$\">\nSetHandler application/x-httpd-php\n</FilesMatch>\n", false);
        assert_eq!(unusual_endings(&h).iter().flat_map(|(_, e)| e.clone()).collect::<Vec<_>>(), ["jpg", "png", "gif"]);
        let normal = php_settings("<FilesMatch \".+\\.ph(ar|p|tml)$\">\nSetHandler \"proxy:unix:/run/php/php8.2-fpm.sock|fcgi://localhost\"\n</FilesMatch>\n", false);
        assert!(unusual_endings(&normal).is_empty(), "{normal:?}");
    }
}
