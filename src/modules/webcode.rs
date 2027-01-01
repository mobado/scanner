//! What a web visitor sends, followed through the code of one file to where it is run: PHP's
//! `system`, `exec`, `passthru`, `shell_exec`, `popen`, `proc_open`, `eval`, `assert`, `include`
//! and backquotes, and Python CGI scripts' `os.system`, `subprocess` and `eval`. The code is read
//! as tokens, not run; a value counts as the visitor's when it comes from `$_GET`, `$_POST`,
//! `$_REQUEST`, `$_COOKIE`, `php://input`, a `$_SERVER["HTTP_…"]` header, the query string,
//! `getallheaders()` or `filter_input(INPUT_GET, …)`, directly or through a variable it was given
//! to (in the same function, or shared with `global` or a closure's `use`; `list(…) =`; every
//! variable after `extract` or `parse_str`), through a few functions that hand it on as it is
//! (`trim`, `base64_decode`, `substr` …), or a function of the file it is passed to. A function
//! the visitor names (`$f(…)`) is a sink of its own. `escapeshellarg`,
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
const PASSING: [&str; 42] = [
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
    "substr",
    "mb_substr",
    "explode",
    "str_split",
    "preg_split",
    "array_pop",
    "array_shift",
    "array_values",
    "array_slice",
    "current",
    "reset",
    "end",
];

/// `$_SERVER` keys that the visitor writes: the headers (`HTTP_…`) and these parts of the address.
const SERVER_FROM_VISITOR: [&str; 3] = ["QUERY_STRING", "REQUEST_URI", "PATH_INFO"];

/// Calls that give what the visitor sent: the request's headers.
const SOURCE_CALLS: [&str; 2] = ["getallheaders", "apache_request_headers"];

/// `filter_input(INPUT_GET, …)`: the inputs that are the visitor's.
const INPUT_KINDS: [&str; 4] = ["INPUT_GET", "INPUT_POST", "INPUT_COOKIE", "INPUT_REQUEST"];

/// Filters that leave only a number or a truth value of what the visitor sent.
const NUMBER_FILTERS: [&str; 5] = [
    "FILTER_VALIDATE_INT",
    "FILTER_VALIDATE_FLOAT",
    "FILTER_VALIDATE_BOOL",
    "FILTER_SANITIZE_NUMBER_INT",
    "FILTER_VALIDATE_BOOLEAN",
];

/// Calls that make variables of what they are given: every variable of the scope after
/// `extract($_GET)` or `parse_str($q)` may hold what the visitor sent.
const MAKE_VARIABLES: [&str; 3] = ["extract", "parse_str", "mb_parse_str"];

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
fn with_casts(out: Vec<T>, clock: &Clock) -> Vec<T> {
    let mut toks: Vec<T> = Vec::with_capacity(out.len());
    let mut k = 0;
    while k < out.len() && !clock.out_of_time() {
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
fn lex(code: &str, clock: &Clock) -> Vec<T> {
    let chars: Vec<char> = code.chars().collect();
    let mut out = Vec::new();
    let mut php = !code.contains("<?");
    let (mut i, mut line) = (0, 1);
    let at = |i: usize, s: &str| s.chars().enumerate().all(|(k, c)| chars.get(i + k) == Some(&c));
    while i < chars.len() {
        if clock.out_of_time() {
            break;
        }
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
    with_casts(out, clock)
}

fn is_punct(t: Option<&T>, c: char) -> bool {
    matches!(t.map(|t| &t.tok), Some(Tok::Punct(p)) if *p == c)
}

/// No token: the top level has no enclosing bracket, an unclosed bracket no closing one.
const NONE: usize = usize::MAX;

/// How often the time is looked at, in steps of the analysis.
const STEPS_BETWEEN_LOOKS: u32 = 4096;

/// A call of a method or a function's definition, not of the function of that name.
fn not_a_call_of_the_function(toks: &[T], at: usize) -> bool {
    let before = |n: usize| at.checked_sub(n).and_then(|k| toks.get(k));
    (is_punct(before(1), '>') && is_punct(before(2), '-'))
        || (is_punct(before(1), ':') && is_punct(before(2), ':'))
        || matches!(before(1).map(|t| &t.tok), Some(Tok::Ident(n)) if n == "function" || n == "new")
}

/// Does a `[` after this token take a key of it (`$a[…]`, `f()[…]`, `"s"[…]`), rather than start an
/// array?
fn indexes(t: &T) -> bool {
    matches!(t.tok, Tok::Var(_) | Tok::Ident(_) | Tok::Str(..))
        || is_punct(Some(t), ']')
        || is_punct(Some(t), ')')
        || is_punct(Some(t), '}')
}

/// Is this token the end of `->` or `::` before a member's name, or a `$` before a variable
/// variable?
fn member(t: &T) -> bool {
    is_punct(Some(t), '>') || is_punct(Some(t), ':') || is_punct(Some(t), '$')
}

fn is_open(t: &T) -> bool {
    matches!(t.tok, Tok::Punct('(' | '[' | '{'))
}

fn is_close(t: &T) -> bool {
    matches!(t.tok, Tok::Punct(')' | ']' | '}'))
}

/// The brackets of a file, worked out once, so that each question about them takes one step: a
/// file of a megabyte must not take minutes because every call looks for its end from its start.
struct Brackets {
    /// For each opening bracket, the one that closes it (`NONE` when none does).
    close: Vec<usize>,
    /// For each token, the opening bracket it stands in (`NONE` at the top level).
    parent: Vec<usize>,
    /// For each token, the next `;` or `,` at its own level (`NONE` when there is none); a closing
    /// bracket that closes nothing ends the top level's expressions as well.
    next_end: Vec<usize>,
}

impl Brackets {
    fn of(toks: &[T], clock: &Clock) -> Self {
        let n = toks.len();
        let (mut close, mut parent) = (vec![NONE; n], vec![NONE; n]);
        let mut stray = vec![false; n];
        let mut stack: Vec<usize> = Vec::new();
        for (k, t) in toks.iter().enumerate() {
            if clock.out_of_time() {
                break;
            }
            if is_close(t) {
                match stack.pop() {
                    Some(open) => close[open] = k,
                    None => stray[k] = true,
                }
            }
            parent[k] = stack.last().copied().unwrap_or(NONE);
            if is_open(t) {
                stack.push(k);
            }
        }
        let mut next_end = vec![NONE; n];
        // the last end seen at each level, by the level's opening bracket + 1 (0 for the top)
        let mut last = vec![NONE; n + 1];
        for k in (0..n).rev() {
            if clock.out_of_time() {
                break;
            }
            let level = parent[k].wrapping_add(1);
            if matches!(toks[k].tok, Tok::Punct(';' | ',')) || stray[k] {
                last[level] = k;
            }
            next_end[k] = last[level];
        }
        Brackets { close, parent, next_end }
    }
}

/// When the analysis of one file must give up. Every step of it looks, every few thousand steps:
/// the tokens, the brackets, the functions and their scopes, the shared variables, the spreading
/// and the sinks, so that no step can take the file past its time.
struct Clock {
    limit: std::time::Instant,
    steps: std::cell::Cell<u32>,
    late: std::cell::Cell<bool>,
}

impl Clock {
    fn new(limit: std::time::Instant) -> Self {
        Clock { limit, steps: std::cell::Cell::new(0), late: std::cell::Cell::new(false) }
    }

    /// Whether the time for this file is up (looked at every few thousand steps).
    fn out_of_time(&self) -> bool {
        let steps = self.steps.get().wrapping_add(1);
        self.steps.set(steps);
        if steps.is_multiple_of(STEPS_BETWEEN_LOOKS)
            && (std::time::Instant::now() >= self.limit || crate::deadline::passed())
        {
            self.late.set(true);
        }
        self.late.get()
    }

    fn late(&self) -> bool {
        self.late.get()
    }
}

struct Code {
    toks: Vec<T>,
    br: Brackets,
    /// The function each token is in (its `function` token's index + 1), 0 outside any.
    scope: Vec<usize>,
    /// The file's functions: name -> (scope, parameters).
    functions: std::collections::HashMap<String, (usize, Vec<String>)>,
    /// For the brackets of `foreach (… as …)`: the `as`, and the variables after it.
    foreach_vars: std::collections::HashMap<usize, (usize, Vec<String>)>,
    /// The variables that hold what the visitor sent: (scope, name).
    tainted: std::collections::HashSet<(usize, String)>,
    /// Scopes where every variable may hold it (after `extract($_GET)`).
    open_scopes: std::collections::HashSet<usize>,
    /// A variable that is another scope's: `global $c` (the file's), `function () use ($c)` (the
    /// enclosing function's). (scope, name) -> the scope it belongs to.
    shared: std::collections::HashMap<(usize, String), usize>,
    /// What an expression that starts at a token carries, once worked out in this pass (0 not yet,
    /// 1 nothing, 2 through a variable, 3 directly): a later question about an expression that holds
    /// it takes the answer instead of reading it again.
    memo: std::cell::RefCell<Vec<u8>>,
    /// When the analysis of this file must give up.
    clock: Clock,
}

impl Code {
    fn new(code: &str, limit: std::time::Instant) -> Self {
        let clock = Clock::new(limit);
        let toks = lex(code, &clock);
        let br = Brackets::of(&toks, &clock);
        let n = toks.len();
        let mut code = Code {
            toks,
            br,
            scope: vec![0; n],
            functions: Default::default(),
            foreach_vars: Default::default(),
            tainted: Default::default(),
            open_scopes: Default::default(),
            shared: Default::default(),
            memo: std::cell::RefCell::new(vec![0; n]),
            clock,
        };
        // each step only while there is time: what a late step leaves half done is not used
        let steps: [fn(&mut Code); 4] =
            [Code::functions_and_scopes, Code::shared_variables, Code::foreach_variables, Code::spread];
        for step in steps {
            if code.clock.late() {
                break;
            }
            step(&mut code);
        }
        code
    }

    /// Whether the time for this file is up (looked at every few thousand steps).
    fn out_of_time(&self) -> bool {
        self.clock.out_of_time()
    }

    /// The index of the bracket that closes the one at `open`, or the last token.
    fn group_end(&self, open: usize) -> usize {
        match self.br.close.get(open) {
            Some(&close) if close != NONE => close,
            Some(_) if self.toks.get(open).is_some_and(is_open) => self.toks.len().saturating_sub(1),
            _ => open,
        }
    }

    /// Where an expression that starts at `from` ends (exclusive): at a `;` or `,` at its own
    /// level, or the bracket that closes the one it is in.
    fn expression_end(&self, from: usize) -> usize {
        let n = self.toks.len();
        if from >= n || is_close(&self.toks[from]) {
            return from.min(n);
        }
        let end = |k: usize| if k == NONE { n } else { k };
        let parent = self.br.parent[from];
        let closing = if parent == NONE { n } else { end(self.br.close[parent]) };
        end(self.br.next_end[from]).min(closing)
    }

    /// The arguments of a call whose `(` is at `open`: (start, end) of each, exclusive.
    fn arguments(&self, open: usize) -> Vec<(usize, usize)> {
        let close = self.group_end(open);
        let mut out = Vec::new();
        let mut start = open + 1;
        while start < close {
            let end = self.expression_end(start).min(close);
            out.push((start, end));
            start = end + 1;
        }
        out
    }

    /// The functions of the file, their parameters, and the function each token is in.
    fn functions_and_scopes(&mut self) {
        let toks = &self.toks;
        // (parameters' bracket, end of the body, the function's number)
        let mut ranges: Vec<(usize, usize, usize)> = Vec::new();
        let mut names: std::collections::HashMap<usize, String> = Default::default();
        for f in 0..toks.len() {
            if self.clock.out_of_time() {
                return;
            }
            if !matches!(&toks[f].tok, Tok::Ident(n) if n == "function") {
                continue;
            }
            let Some(open) = (f + 1..toks.len().min(f + 3)).find(|k| is_punct(toks.get(*k), '(')) else { continue };
            if let Some(Tok::Ident(n)) = toks.get(f + 1).map(|t| &t.tok) {
                names.insert(open, n.clone());
            }
            let close = self.group_end(open);
            // the body: a `{` soon after, past `use (…)` and a return type (an abstract function has none)
            let mut k = close + 1;
            let mut body = None;
            for _ in 0..32 {
                match toks.get(k) {
                    Some(t) if is_punct(Some(t), '{') => {
                        body = Some(k);
                        break;
                    }
                    Some(t) if is_punct(Some(t), ';') => break,
                    Some(t) if is_punct(Some(t), '(') => k = self.group_end(k) + 1,
                    Some(_) => k += 1,
                    None => break,
                }
            }
            let end = body.map(|b| self.group_end(b)).unwrap_or(close);
            ranges.push((open, end, f + 1));
        }
        // each token's innermost function, in one sweep
        let mut stack: Vec<(usize, usize)> = Vec::new();
        let mut next = 0;
        for (i, scope) in self.scope.iter_mut().enumerate() {
            if self.clock.out_of_time() {
                return;
            }
            while next < ranges.len() && ranges[next].0 == i {
                stack.push((ranges[next].1, ranges[next].2));
                next += 1;
            }
            while stack.last().is_some_and(|(end, _)| *end < i) {
                stack.pop();
            }
            *scope = stack.last().map_or(0, |(_, id)| *id);
        }
        // the parameters: the variables right inside the brackets
        let opens: std::collections::HashMap<usize, usize> = ranges.iter().map(|(open, _, id)| (*open, *id)).collect();
        let mut params: std::collections::HashMap<usize, Vec<String>> = Default::default();
        for (k, t) in toks.iter().enumerate() {
            if self.clock.out_of_time() {
                return;
            }
            if let Tok::Var(v) = &t.tok {
                if opens.contains_key(&self.br.parent[k]) {
                    params.entry(self.br.parent[k]).or_default().push(v.clone());
                }
            }
        }
        for (open, name) in names {
            let id = opens[&open];
            self.functions.entry(name).or_insert((id, params.remove(&open).unwrap_or_default()));
        }
    }

    /// The variables that are another scope's: `global $a, $b;` and `function (…) use ($a)`.
    fn shared_variables(&mut self) {
        let toks = &self.toks;
        let mut shared: std::collections::HashMap<(usize, String), usize> = Default::default();
        // the `global` statement the tokens are in (its scope), read once up to its `;`, however
        // many `global` words stand in it
        let mut global: Option<usize> = None;
        // the brackets of a closure's `use (…)`: the closure's scope, and the one it is in
        let mut uses: std::collections::HashMap<usize, (usize, usize)> = Default::default();
        for i in 0..toks.len() {
            if self.clock.out_of_time() {
                return;
            }
            match &toks[i].tok {
                Tok::Ident(n) if n == "global" => {
                    global.get_or_insert(self.scope[i]);
                }
                Tok::Punct(';' | '{' | '}') => global = None,
                Tok::Var(v) => {
                    if let Some(scope) = global {
                        shared.insert((scope, v.clone()), 0);
                    }
                    if let Some((closure, outer)) = uses.get(&self.br.parent[i]).copied() {
                        let owner = shared.get(&(outer, v.clone())).copied().unwrap_or(outer);
                        shared.insert((closure, v.clone()), owner);
                    }
                }
                Tok::Ident(n) if n == "function" => {
                    // a closure: `function (…) use ($a) {`
                    let Some(open) = (i + 1..toks.len().min(i + 3)).find(|k| is_punct(toks.get(*k), '(')) else {
                        continue;
                    };
                    let close = self.group_end(open);
                    if matches!(toks.get(close + 1).map(|t| &t.tok), Some(Tok::Ident(u)) if u == "use")
                        && is_punct(toks.get(close + 2), '(')
                    {
                        uses.insert(close + 2, (i + 1, self.scope[i]));
                    }
                }
                _ => {}
            }
        }
        self.shared = shared;
    }

    /// The scope a variable of this scope belongs to, and its name.
    fn key(&self, scope: usize, v: &str) -> (usize, String) {
        let v = v.to_string();
        let owner = self.shared.get(&(scope, v.clone())).copied().unwrap_or(scope);
        (owner, v)
    }

    /// Does this variable of this scope hold what the visitor sent?
    fn holds(&self, scope: usize, v: &str) -> bool {
        let key = self.key(scope, v);
        self.open_scopes.contains(&key.0) && v != "$this" || self.tainted.contains(&key)
    }

    /// For each `foreach (… as …)`: where its `as` is, and the variables right inside after it.
    fn foreach_variables(&mut self) {
        let toks = &self.toks;
        let mut opens: std::collections::HashMap<usize, (usize, Vec<String>)> = Default::default();
        for i in 0..toks.len() {
            if self.clock.out_of_time() {
                return;
            }
            if matches!(&toks[i].tok, Tok::Ident(n) if n == "foreach") && is_punct(toks.get(i + 1), '(') {
                opens.insert(i + 1, (NONE, Vec::new()));
            }
        }
        for (k, t) in toks.iter().enumerate() {
            if self.clock.out_of_time() {
                return;
            }
            let Some((as_at, vars)) = opens.get_mut(&self.br.parent[k]) else { continue };
            match &t.tok {
                Tok::Ident(a) if a == "as" && *as_at == NONE => *as_at = k,
                Tok::Var(v) if *as_at != NONE => vars.push(v.clone()),
                _ => {}
            }
        }
        self.foreach_vars = opens.into_iter().filter(|(_, (as_at, _))| *as_at != NONE).collect();
    }

    /// Is the call at `at` one that gives what the visitor sent: the request's headers, or
    /// `filter_input(INPUT_GET, …)` without a filter that leaves only a number?
    fn gives_visitor_text(&self, at: usize) -> bool {
        let toks = &self.toks;
        let Tok::Ident(name) = &toks[at].tok else { return false };
        if not_a_call_of_the_function(toks, at) {
            return false;
        }
        if SOURCE_CALLS.contains(&name.as_str()) {
            return true;
        }
        if name != "filter_input" && name != "filter_input_array" {
            return false;
        }
        let args = self.arguments(at + 1);
        let word = |k: usize| match &toks[k].tok {
            Tok::Ident(w) => Some(w.as_str()),
            _ => None,
        };
        // the lexer gives names in small letters
        let among = |list: &[&str], w: &str| list.iter().any(|l| l.eq_ignore_ascii_case(w));
        let kind = args.first().is_some_and(|(a, b)| (*a..*b).any(|k| word(k).is_some_and(|w| among(&INPUT_KINDS, w))));
        let numbers =
            args.iter().skip(1).any(|(a, b)| (*a..*b).any(|k| word(k).is_some_and(|w| among(&NUMBER_FILTERS, w))));
        kind && !numbers
    }

    /// Where a `function (…) use (…) { … }` at `f` ends (exclusive): past its body, or past its
    /// parameters when no body follows soon.
    fn closure_end(&self, f: usize) -> usize {
        let toks = &self.toks;
        let Some(open) = (f + 1..toks.len().min(f + 3)).find(|k| is_punct(toks.get(*k), '(')) else { return f + 1 };
        let mut k = self.group_end(open) + 1;
        for _ in 0..32 {
            match toks.get(k) {
                Some(t) if is_punct(Some(t), '{') => return self.group_end(k) + 1,
                Some(t) if is_punct(Some(t), '(') => k = self.group_end(k) + 1,
                Some(t) if is_punct(Some(t), ';') || is_punct(Some(t), ',') || is_close(t) => break,
                Some(_) => k += 1,
                None => break,
            }
        }
        self.group_end(open) + 1
    }

    /// The variables right inside the brackets from `open` to its end: `list($a, $b)`, `[$a, $b]`.
    fn variables_in(&self, open: usize) -> Vec<String> {
        (open + 1..self.group_end(open))
            .filter_map(|k| match &self.toks[k].tok {
                Tok::Var(v) => Some(v.clone()),
                _ => None,
            })
            .collect()
    }

    /// Is the token at `k` a `=` that gives a value: not `==`, nor `=>` (an array's key)?
    fn assigns_at(&self, k: usize) -> bool {
        let toks = &self.toks;
        is_punct(toks.get(k), '=') && !is_punct(toks.get(k + 1), '=') && !is_punct(toks.get(k + 1), '>')
    }

    /// How much of the visitor's text the tokens from..to carry.
    fn reach(&self, from: usize, to: usize) -> Option<Reach> {
        let toks = &self.toks;
        let to = to.min(toks.len());
        let whole_expression = from < to && self.expression_end(from) == to;
        let mut worst: Option<Reach> = None;
        let mut note = |r: Reach| worst = worst.max(Some(r));
        let mut i = from;
        while i < to {
            if self.out_of_time() {
                return worst;
            }
            // an expression inside this one that was read already in this pass
            if i != from {
                let known = self.memo.borrow()[i];
                if known != 0 {
                    let end = self.expression_end(i);
                    if end <= to && end > i {
                        match known {
                            2 => note(Reach::Variable),
                            3 => note(Reach::Direct),
                            _ => {}
                        }
                        i = end;
                        continue;
                    }
                }
            }
            let scope = self.scope[i];
            let held = |v: &String| self.holds(scope, v);
            match &toks[i].tok {
                Tok::Var(v) if SUPERGLOBALS.contains(&v.as_str()) => note(Reach::Direct),
                Tok::Var(v) if v == "$_SERVER" => {
                    if is_punct(toks.get(i + 1), '[') {
                        if let Some(Tok::Str(key, _)) = toks.get(i + 2).map(|t| &t.tok) {
                            let key = key.to_ascii_uppercase();
                            if key.starts_with("HTTP_") || SERVER_FROM_VISITOR.contains(&key.as_str()) {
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
                    // the value cast: a variable with its keys, or a bracket (never past the
                    // expression's end)
                    i += 1;
                    if is_punct(toks.get(i), '(') {
                        i = self.group_end(i) + 1;
                    } else if matches!(toks.get(i).map(|t| &t.tok), Some(Tok::Var(_))) {
                        i += 1;
                        while is_punct(toks.get(i), '[') {
                            i = self.group_end(i) + 1;
                        }
                    }
                    continue;
                }
                // a closure's code runs when it is called, with what it is given then
                Tok::Ident(n) if n == "function" => {
                    i = self.closure_end(i);
                    continue;
                }
                Tok::Ident(_) if is_punct(toks.get(i + 1), '(') && self.gives_visitor_text(i) => {
                    note(Reach::Direct);
                    i = self.group_end(i + 1) + 1;
                    continue;
                }
                Tok::Ident(name) if is_punct(toks.get(i + 1), '(') => {
                    let passes = PASSING.contains(&name.as_str()) && !not_a_call_of_the_function(toks, i);
                    if !passes {
                        // a function of the file is followed through its parameters (see `spread`);
                        // what any other gives back is not known to be the visitor's text
                        i = self.group_end(i + 1) + 1;
                        continue;
                    }
                }
                _ => {}
            }
            i += 1;
        }
        if whole_expression && !self.clock.late() {
            self.memo.borrow_mut()[from] = match worst {
                None => 1,
                Some(Reach::Variable) => 2,
                Some(Reach::Direct) => 3,
            };
        }
        worst
    }

    /// Marks the variables that are given what the visitor sent, until nothing more changes. Each
    /// pass reads from the end, so that an expression inside another is read first.
    fn spread(&mut self) {
        for _ in 0..6 {
            self.memo.borrow_mut().iter_mut().for_each(|m| *m = 0);
            let mut more: Vec<(usize, String)> = Vec::new();
            let mut opened: Vec<usize> = Vec::new();
            let toks = &self.toks;
            for i in (0..toks.len()).rev() {
                if self.out_of_time() {
                    return;
                }
                match &toks[i].tok {
                    // `$x = …`, `$x .= …`, `$x[…] = …`, `$x ??= …`
                    Tok::Var(v) if !SUPERGLOBALS.contains(&v.as_str()) && v != "$this" => {
                        let mut k = i + 1;
                        while is_punct(toks.get(k), '[') {
                            k = self.group_end(k) + 1;
                        }
                        if is_punct(toks.get(k), '.') || is_punct(toks.get(k), '?') && is_punct(toks.get(k + 1), '?') {
                            k += if is_punct(toks.get(k), '.') { 1 } else { 2 };
                        }
                        // not `==`, nor `=>` (an array's key)
                        let assigns = is_punct(toks.get(k), '=')
                            && !is_punct(toks.get(k + 1), '=')
                            && !is_punct(toks.get(k + 1), '>');
                        if assigns && self.reach(k + 1, self.expression_end(k + 1)).is_some() {
                            more.push(self.key(self.scope[i], v));
                        }
                    }
                    // `list($a, $b) = …`, `[$a, $b] = …`
                    Tok::Ident(n) if n == "list" && is_punct(toks.get(i + 1), '(') => {
                        let close = self.group_end(i + 1);
                        if self.assigns_at(close + 1) && self.reach(close + 2, self.expression_end(close + 2)).is_some()
                        {
                            more.extend(self.variables_in(i + 1).iter().map(|v| self.key(self.scope[i], v)));
                        }
                    }
                    Tok::Punct('[') if !i.checked_sub(1).is_some_and(|b| indexes(&toks[b])) => {
                        let close = self.group_end(i);
                        if self.assigns_at(close + 1) && self.reach(close + 2, self.expression_end(close + 2)).is_some()
                        {
                            more.extend(self.variables_in(i).iter().map(|v| self.key(self.scope[i], v)));
                        }
                    }
                    // `extract($_GET)`, `parse_str($q)`: any variable; `parse_str($q, $a)`: `$a`
                    Tok::Ident(n)
                        if MAKE_VARIABLES.contains(&n.as_str())
                            && is_punct(toks.get(i + 1), '(')
                            && !not_a_call_of_the_function(toks, i) =>
                    {
                        let args = self.arguments(i + 1);
                        if args.first().is_some_and(|(a, b)| self.reach(*a, *b).is_some()) {
                            match args.get(1).map(|(a, _)| &toks[*a].tok) {
                                Some(Tok::Var(v)) if n != "extract" => more.push(self.key(self.scope[i], v)),
                                _ => opened.push(self.key(self.scope[i], "").0),
                            }
                        }
                    }
                    // `foreach ($_GET as $k => $v)`
                    Tok::Ident(n) if n == "foreach" && is_punct(toks.get(i + 1), '(') => {
                        if let Some((as_at, vars)) = self.foreach_vars.get(&(i + 1)) {
                            if self.reach(i + 2, *as_at).is_some() {
                                more.extend(vars.iter().map(|v| self.key(self.scope[i], v)));
                            }
                        }
                    }
                    // a function of the file given what the visitor sent: its parameter has it
                    Tok::Ident(n) if is_punct(toks.get(i + 1), '(') && !not_a_call_of_the_function(toks, i) => {
                        if let Some((scope, params)) = self.functions.get(n) {
                            for (k, (a, b)) in self.arguments(i + 1).into_iter().enumerate() {
                                if let Some(p) = params.get(k) {
                                    if self.reach(a, b).is_some() {
                                        more.push(self.key(*scope, p));
                                    }
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            let before = (self.tainted.len(), self.open_scopes.len());
            self.tainted.extend(more);
            self.open_scopes.extend(opened);
            if (self.tainted.len(), self.open_scopes.len()) == before {
                break;
            }
        }
    }

    /// Every place where what the visitor sent is run (read from the end, as `spread` reads).
    fn sinks(&self) -> Vec<Taint> {
        self.memo.borrow_mut().iter_mut().for_each(|m| *m = 0);
        let toks = &self.toks;
        let mut out = Vec::new();
        let mut found = |reach: Option<Reach>, sink: &str, at: usize| {
            if let Some(reach) = reach {
                out.push(Taint { reach, sink: sink.to_string(), line: toks[at].line });
            }
        };
        for i in (0..toks.len()).rev() {
            if self.out_of_time() {
                break;
            }
            match &toks[i].tok {
                Tok::Ident(n) if SINKS.contains(&n.as_str()) && is_punct(toks.get(i + 1), '(') => {
                    if not_a_call_of_the_function(toks, i) {
                        continue;
                    }
                    if let Some((a, b)) = self.arguments(i + 1).first() {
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
                        // `"./"` and `""` name no folder: the visitor's part is the whole path
                        Some(Tok::Str(text, _)) => {
                            !text.starts_with('$')
                                && !text.starts_with("{$")
                                && !matches!(text.as_str(), "" | "." | "./")
                        }
                        _ => false,
                    };
                    if !fixed_folder {
                        found(self.reach(i + 1, self.expression_end(i + 1)), n, i);
                    }
                }
                Tok::Ident(n) if CALLERS.contains(&n.as_str()) && is_punct(toks.get(i + 1), '(') => {
                    if not_a_call_of_the_function(toks, i) {
                        continue;
                    }
                    let args = self.arguments(i + 1);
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
                // `$f($x)`, `$_GET["f"](…)`: a function the visitor names
                Tok::Var(v) if v != "$this" && !i.checked_sub(1).is_some_and(|b| member(&toks[b])) => {
                    let mut k = i + 1;
                    while is_punct(toks.get(k), '[') {
                        k = self.group_end(k) + 1;
                    }
                    if is_punct(toks.get(k), '(') {
                        found(self.reach(i, k), v, i);
                    }
                }
                _ => {}
            }
        }
        out.reverse();
        out
    }
}

/// The words of PHP that the analysis knows: every list it reads names from, and the words it
/// looks for by themselves. A test repeats each of them to a large file, so that a step whose time
/// grows faster than the file is found for every word, also one added later.
#[doc(hidden)]
pub fn known_words() -> Vec<&'static str> {
    let own: [&[&str]; 11] = [
        &SUPERGLOBALS,
        &PASSING,
        &SINKS,
        &INCLUDES,
        &CALLERS,
        &SERVER_FROM_VISITOR,
        &SOURCE_CALLS,
        &INPUT_KINDS,
        &NUMBER_FILTERS,
        &MAKE_VARIABLES,
        &["function", "use", "global", "foreach", "as", "list", "new", "fn", "$this", "$_SERVER", "php://input"],
    ];
    let casts: &[&str] = &["int", "integer", "float", "double", "bool", "boolean"];
    own.into_iter().chain([casts]).flatten().copied().collect()
}

/// Where PHP code (comments taken out, lines kept) runs what a visitor sends, the most direct first.
pub fn php_taints(code: &str) -> Vec<Taint> {
    php_taints_by(code, std::time::Instant::now() + std::time::Duration::from_secs(3600)).unwrap_or_default()
}

/// [`php_taints`], or `None` when it could not be worked out by `limit` (or the module's time ran
/// out): the file is left out, and the caller says so.
pub fn php_taints_by(code: &str, limit: std::time::Instant) -> Option<Vec<Taint>> {
    let code = Code::new(code, limit);
    let mut found = code.sinks();
    if code.clock.late() {
        return None;
    }
    found.sort_by(|a, b| b.reach.cmp(&a.reach).then(a.line.cmp(&b.line)));
    Some(found)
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

/// The names in a piece of Python code that stand as whole names (not after a `.`).
fn names_in(text: &str) -> impl Iterator<Item = &str> {
    let bytes = text.as_bytes();
    let name = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut i = 0;
    std::iter::from_fn(move || {
        while i < bytes.len() {
            if name(bytes[i]) && (i == 0 || !name(bytes[i - 1]) && bytes[i - 1] != b'.') {
                let start = i;
                while i < bytes.len() && name(bytes[i]) {
                    i += 1;
                }
                return Some(&text[start..i]);
            }
            i += 1;
        }
        None
    })
}

/// Where a Python script runs what a visitor sends: the names given the visitor's values on a line
/// of their own (`cmd = form.getvalue("c")`), and the calls that run a command or code with them.
pub fn python_taints(text: &str) -> Vec<Taint> {
    python_taints_by(text, std::time::Instant::now() + std::time::Duration::from_secs(3600)).unwrap_or_default()
}

/// [`python_taints`], or `None` when it could not be worked out by `limit`.
pub fn python_taints_by(text: &str, limit: std::time::Instant) -> Option<Vec<Taint>> {
    let late = || std::time::Instant::now() >= limit || crate::deadline::passed();
    let lines: Vec<String> =
        text.lines().map(|l| l.split_once('#').map_or(l, |(code, _)| code).to_ascii_lowercase()).collect();
    let mut names: std::collections::HashSet<String> = Default::default();
    let holds = |names: &std::collections::HashSet<String>, code: &str| names_in(code).any(|n| names.contains(n));
    for _ in 0..4 {
        let before = names.len();
        for (n, l) in lines.iter().enumerate() {
            if n % 4096 == 0 && late() {
                return None;
            }
            let Some((left, right)) = l.split_once('=') else { continue };
            let left = left.trim();
            if right.starts_with('=') || left.is_empty() || !left.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            {
                continue;
            }
            if !names.contains(left) && (PYTHON_SOURCES.iter().any(|s| right.contains(s)) || holds(&names, right)) {
                names.insert(left.to_string());
            }
        }
        if names.len() == before {
            break;
        }
    }
    let mut out = Vec::new();
    for (n, l) in lines.iter().enumerate() {
        if n % 4096 == 0 && late() {
            return None;
        }
        // where the last of the visitor's values and the last name that holds one start on the line:
        // the arguments of a call hold one when it starts after the call's bracket (worked out once,
        // not again for every call on a long line)
        let last_source = PYTHON_SOURCES.iter().filter_map(|s| l.rfind(s)).max();
        let last_name = names_in(l)
            .filter(|name| names.contains(*name))
            .map(|name| name.as_ptr() as usize - l.as_ptr() as usize)
            .last();
        for sink in PYTHON_SINKS {
            for (at, _) in l.match_indices(sink) {
                let before = l[..at].chars().next_back();
                if before.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.') {
                    continue;
                }
                let args = at + sink.len();
                let reach = if last_source.is_some_and(|s| s >= args) {
                    Some(Reach::Direct)
                } else if last_name.is_some_and(|s| s >= args) {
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
    Some(out)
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
