//! The code of a script in Python, Ruby, PHP, Node or Lua as words, strings and signs, read once from
//! its start to its end: comments are left out, and what stands in a string is no word. The tokens
//! point into the text, so they take memory in proportion to it. This is no parser of any of the
//! languages: it knows where strings, comments and regular expressions begin and end, which is what
//! the questions in [`super::script_languages`] need. Each search for an end that fails (a quote or
//! a bracket that is never closed) is made once for the whole text, or once for a line, so that no
//! text makes the reading start over at every place.

use super::script_languages::Language;

/// One token and where it starts.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) struct Tok<'a> {
    pub at: usize,
    pub kind: Kind<'a>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub(super) enum Kind<'a> {
    /// A name or a number, with what it is reached through (`os.system`, `c.pipe`, `$sock`); a
    /// backquote or `%x` before the command text it holds.
    Word(&'a str),
    /// What a string holds, as written (backslashes too).
    Str(&'a str),
    Op(u8),
}

impl<'a> Tok<'a> {
    pub fn word(&self) -> Option<&'a str> {
        match self.kind {
            Kind::Word(w) => Some(w),
            _ => None,
        }
    }

    pub fn is(&self, op: u8) -> bool {
        self.kind == Kind::Op(op)
    }
}

/// After how many tokens the time is looked at.
const TOKENS_BETWEEN_LOOKS: usize = 4096;

fn in_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b == b'@' || b >= 0x80
}

/// The reader and what it has given up looking for.
struct Lexer<'a> {
    text: &'a str,
    b: &'a [u8],
    language: Language,
    at: usize,
    out: Vec<Tok<'a>>,
    /// The next line is a here-document's body: where the code goes on after it.
    body_end: Option<usize>,
    /// No regular expression ends on the line that ends here.
    no_regex_until: usize,
    /// Searches that reached the end of the text without finding their end.
    no_more: [bool; 256],
}

/// The tokens of `text`. `inside` says that PHP code starts at once (the text of an `eval`), not
/// after `<?php`. Stops when the time is up (see [`crate::deadline`]).
pub(super) fn tokens(text: &str, language: Language, inside: bool) -> Vec<Tok<'_>> {
    let mut l = Lexer {
        text,
        b: text.as_bytes(),
        language,
        at: 0,
        out: Vec::new(),
        body_end: None,
        no_regex_until: 0,
        no_more: [false; 256],
    };
    if text.starts_with("#!") {
        l.at = l.line_end(0);
    }
    if language == Language::Php && !inside {
        l.enter_php();
    }
    let mut looked = 0;
    while l.at < l.b.len() {
        if l.out.len() >= looked + TOKENS_BETWEEN_LOOKS {
            looked = l.out.len();
            if crate::deadline::passed() {
                break;
            }
        }
        l.step();
    }
    l.out
}

impl<'a> Lexer<'a> {
    fn peek(&self, n: usize) -> u8 {
        self.b.get(self.at + n).copied().unwrap_or(0)
    }

    fn line_end(&self, from: usize) -> usize {
        self.text[from..].find('\n').map_or(self.b.len(), |n| from + n)
    }

    fn push(&mut self, at: usize, kind: Kind<'a>) {
        self.out.push(Tok { at, kind });
    }

    fn op(&mut self) {
        let op = self.b[self.at];
        self.push(self.at, Kind::Op(op));
        self.at += 1;
    }

    /// Where `end` next stands from `from` on; the search is given up for good once it finds none
    /// (`key` names it).
    fn find(&mut self, from: usize, end: &str, key: u8) -> Option<usize> {
        if self.no_more[usize::from(key)] {
            return None;
        }
        let found = self.text.get(from..).and_then(|rest| rest.find(end)).map(|n| from + n);
        self.no_more[usize::from(key)] = found.is_none();
        found
    }

    /// Past the page's own text to PHP's next code.
    fn enter_php(&mut self) {
        self.at = match self.text[self.at..].find("<?") {
            Some(n) => {
                let code = self.at + n + 2;
                code + [("php", 3), ("=", 1)]
                    .iter()
                    .find(|(tag, _)| {
                        self.b[code..].get(..tag.len()).is_some_and(|t| t.eq_ignore_ascii_case(tag.as_bytes()))
                    })
                    .map_or(0, |(_, len)| *len)
            }
            None => self.b.len(),
        };
    }

    fn step(&mut self) {
        use Language::{Lua, Node, Php, Python, Ruby};
        let (c, l) = (self.b[self.at], self.language);
        match c {
            b'\n' => self.at = (self.at + 1).max(self.body_end.take().unwrap_or(0)),
            b' ' | b'\t' | b'\r' | 0x0b | 0x0c => self.at += 1,
            b'\\' if self.peek(1) == b'\n' => self.at += 2,
            b'?' if l == Php && self.peek(1) == b'>' => {
                self.push(self.at, Kind::Op(b';'));
                self.at += 2;
                self.enter_php();
            }
            b'#' if matches!(l, Python | Ruby) || l == Php && self.peek(1) != b'[' => self.line_comment(),
            b'/' if matches!(l, Node | Php) && self.peek(1) == b'/' => self.line_comment(),
            b'/' if matches!(l, Node | Php) && self.peek(1) == b'*' => {
                self.at = self.find(self.at + 2, "*/", b'*').map_or(self.b.len(), |end| end + 2);
            }
            b'/' if matches!(l, Node | Ruby) => self.regex(),
            b'-' if l == Lua && self.peek(1) == b'-' => {
                let long = (self.peek(2) == b'[' && self.peek(3) == b'[')
                    .then(|| self.find(self.at + 4, "]]", b']'))
                    .flatten();
                self.at = long.map_or_else(|| self.line_end(self.at), |end| end + 2);
            }
            b'[' if l == Lua && self.peek(1) == b'[' => match self.find(self.at + 2, "]]", b']') {
                Some(end) => self.string(self.at, self.at + 2, end, 2),
                None => self.op(),
            },
            b'=' if l == Ruby && self.text[self.at..].starts_with("=begin") && self.starts_line() => {
                self.at = self.find(self.at, "\n=end", b'=').map_or(self.b.len(), |end| end + 5);
            }
            b'<' if matches!(l, Php | Ruby) && self.peek(1) == b'<' => self.here_document(),
            b'"' | b'\'' => self.quoted(c),
            b'`' if matches!(l, Php | Ruby | Node) => self.backquoted(),
            b'%' if l == Ruby => self.percent(),
            b'.' if l != Php && self.starts_member() => self.word(),
            _ if in_word(c) => self.word(),
            _ => self.op(),
        }
    }

    fn starts_line(&self) -> bool {
        self.at == 0 || self.b[self.at - 1] == b'\n'
    }

    /// Is the dot here one before a name (`.system`), not Lua's `..`?
    fn starts_member(&self) -> bool {
        let next = self.peek(1);
        (next.is_ascii_alphabetic() || next == b'_' || next == b'$') && (self.at == 0 || self.b[self.at - 1] != b'.')
    }

    fn line_comment(&mut self) {
        let mut end = self.line_end(self.at);
        // `?>` ends PHP's code inside a line comment too
        if self.language == Language::Php {
            end = self.text[self.at..end].find("?>").map_or(end, |n| self.at + n);
        }
        self.at = end;
    }

    fn word(&mut self) {
        let start = self.at;
        self.at += 1;
        while self.at < self.b.len()
            && (in_word(self.b[self.at])
                || self.b[self.at] == b'.' && self.language != Language::Php && self.starts_member())
        {
            self.at += 1;
        }
        let word = &self.text[start..self.at];
        // a prefix of Python's strings (`f"…"`, `rb'…'`)
        let prefix = self.language == Language::Python
            && word.len() <= 2
            && matches!(self.peek(0), b'"' | b'\'')
            && word.bytes().all(|b| b"rRbBuUfF".contains(&b));
        if !prefix {
            self.push(start, Kind::Word(word));
        }
    }

    fn string(&mut self, at: usize, from: usize, end: usize, closer: usize) {
        self.push(at, Kind::Str(&self.text[from..end]));
        self.at = (end + closer).min(self.b.len());
    }

    /// May a string that starts here go on past its line? In Ruby and PHP it may, but only where a
    /// value is expected: an apostrophe in a regular expression or in plain text starts none.
    fn may_span_lines(&self) -> bool {
        matches!(self.language, Language::Ruby | Language::Php)
            && !self.no_more[b'"' as usize]
            && match self.out.last() {
                None => false,
                Some(t) => match t.kind {
                    Kind::Op(op) => b"([{,=.+>;&|?:".contains(&op),
                    Kind::Word(_) => self.at > 0 && self.b[self.at - 1] == b' ',
                    Kind::Str(_) => false,
                },
            }
    }

    fn quoted(&mut self, quote: u8) {
        let at = self.at;
        if self.language == Language::Python && self.peek(1) == quote && self.peek(2) == quote {
            let (mut i, three) = (at + 3, [quote; 3]);
            while i < self.b.len() && !self.b[i..].starts_with(&three) {
                i += if self.b[i] == b'\\' { 2 } else { 1 };
            }
            return self.string(at, at + 3, self.boundary(i), 3);
        }
        let spans = self.may_span_lines();
        let (mut i, mut line_end) = (at + 1, None);
        while i < self.b.len() {
            match self.b[i] {
                b'\\' => i += 1,
                b'\n' => {
                    line_end = line_end.or(Some(i));
                    if !spans {
                        break;
                    }
                }
                c if c == quote => return self.string(at, at + 1, i, 1),
                _ => {}
            }
            i += 1;
        }
        // never closed: it ends with its line, and no other string is looked for past its own
        self.no_more[b'"' as usize] |= spans;
        let end = line_end.unwrap_or(self.b.len());
        self.string(at, at + 1, self.boundary(end), 0);
    }

    /// The nearest place at or after `i` where the text can be cut (a backslash may skip into a
    /// character of several bytes).
    fn boundary(&self, mut i: usize) -> usize {
        i = i.min(self.b.len());
        while !self.text.is_char_boundary(i) {
            i += 1;
        }
        i
    }

    fn backquoted(&mut self) {
        let at = self.at;
        if self.no_more[b'`' as usize] {
            return self.op();
        }
        let mut i = at + 1;
        while i < self.b.len() && self.b[i] != b'`' {
            i += if self.b[i] == b'\\' { 2 } else { 1 };
        }
        if i >= self.b.len() {
            self.no_more[b'`' as usize] = true;
            return self.op();
        }
        // in Ruby and PHP the system's shell runs what it holds; in Node it is a string
        if self.language != Language::Node {
            self.push(at, Kind::Word(&self.text[at..at + 1]));
        }
        self.string(at, at + 1, i, 1);
    }

    /// Ruby's `%x(…)`, `%q(…)`, `%w[…]`: a string, with `%x` a command.
    fn percent(&mut self) {
        let at = self.at;
        let letter = self.peek(1);
        let value = self.out.last().is_none_or(|t| match t.kind {
            Kind::Op(op) => !b")]}".contains(&op),
            Kind::Word(_) => self.b[at - 1] == b' ' && self.peek(1) != b' ',
            Kind::Str(_) => false,
        });
        let named = b"xqQwWiI".contains(&letter);
        let open = if named { self.peek(2) } else { letter };
        if !value || self.no_more[b'%' as usize] || !open.is_ascii_punctuation() || open == b'=' {
            return self.op();
        }
        let close = match open {
            b'(' => b')',
            b'[' => b']',
            b'{' => b'}',
            b'<' => b'>',
            other => other,
        };
        let from = at + 2 + usize::from(named);
        let (mut i, mut depth) = (from, 1);
        while i < self.b.len() {
            match self.b[i] {
                b'\\' => i += 1,
                c if c == close => {
                    depth -= 1;
                    if depth == 0 {
                        if letter == b'x' {
                            self.push(at, Kind::Word(&self.text[at..at + 2]));
                        }
                        return self.string(at, from, i, 1);
                    }
                }
                c if c == open => depth += 1,
                _ => {}
            }
            i += 1;
        }
        self.no_more[b'%' as usize] = true;
        self.op();
    }

    /// A regular expression, whose quotes start no string; or a division.
    fn regex(&mut self) {
        let value = self.out.last().is_none_or(|t| match t.kind {
            Kind::Op(op) => !b"]}".contains(&op),
            Kind::Word(w) => {
                ["return", "typeof", "case", "in", "of", "when", "if", "unless", "and", "or", "not"].contains(&w)
            }
            Kind::Str(_) => false,
        });
        let after_bracket = self.out.last().is_some_and(|t| t.is(b')'));
        if !value || self.at < self.no_regex_until {
            return self.op();
        }
        let (mut i, mut class) = (self.at + 1, false);
        while i < self.b.len() && self.b[i] != b'\n' {
            match self.b[i] {
                b'\\' => i += 1,
                b'[' => class = true,
                b']' => class = false,
                b'/' if !class => {
                    // `(a) / b` divides; `if (x) /y/.test(z)` does not
                    let next = self.b[i + 1..].iter().find(|b| !b.is_ascii_alphabetic());
                    if after_bracket && !next.is_some_and(|b| b".),;".contains(b)) {
                        self.no_regex_until = i;
                        return self.op();
                    }
                    self.push(self.at, Kind::Op(b'/'));
                    self.at = i + 1;
                    return;
                }
                _ => {}
            }
            i += 1;
        }
        self.no_regex_until = i;
        self.op();
    }

    /// PHP's `<<<WORD` and Ruby's `<<~WORD`: the body is a string, and the code goes on in the rest
    /// of the line and after the body.
    fn here_document(&mut self) {
        let at = self.at;
        let php = self.language == Language::Php;
        let mut i = at + 2;
        if php {
            if self.peek(2) != b'<' {
                return self.op();
            }
            i += 1;
            while matches!(self.b.get(i), Some(b' ' | b'\t')) {
                i += 1;
            }
        } else if matches!(self.b.get(i), Some(b'~' | b'-')) {
            i += 1;
        }
        let quote = self.b.get(i).copied().filter(|q| b"'\"`".contains(q));
        i += usize::from(quote.is_some());
        let start = i;
        while self.b.get(i).is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_') {
            i += 1;
        }
        let word = &self.text[start..i];
        i += usize::from(quote.is_some());
        let named = word.starts_with(|c: char| c.is_ascii_uppercase() || php || quote.is_some());
        if !named || self.no_more[b'<' as usize] || self.body_end.is_some() {
            return self.op();
        }
        let from = (self.line_end(i.min(self.b.len())) + 1).min(self.b.len());
        let mut line = from;
        while line < self.b.len() {
            let end = self.line_end(line);
            let text = self.text[line..end].trim_start();
            if text.strip_prefix(word).is_some_and(|r| !r.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            {
                let after = end - text.len() + word.len();
                if quote == Some(b'`') {
                    self.push(at, Kind::Word("`"));
                }
                self.push(at, Kind::Str(&self.text[from..line]));
                self.body_end = Some(after);
                self.at = i;
                return;
            }
            line = end + 1;
        }
        self.no_more[b'<' as usize] = true;
        self.op();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn shown(text: &str, language: Language) -> Vec<String> {
        tokens(text, language, false)
            .iter()
            .map(|t| match t.kind {
                Kind::Word(w) => w.to_string(),
                Kind::Str(s) => format!("<{s}>"),
                Kind::Op(c) => char::from(c).to_string(),
            })
            .collect()
    }

    #[test]
    fn strings_comments_and_words_of_each_language() {
        use Language::{Lua, Node, Php, Python, Ruby};
        assert_eq!(shown("os.system(f'a \\' b') # c 'd\nx", Python), ["os.system", "(", "<a \\' b>", ")", "x"]);
        assert_eq!(shown("f(\"\"\"a\n'b\"\"\", 'c\nd", Python), ["f", "(", "<a\n'b>", ",", "<c>", "d"]);
        assert_eq!(
            shown("<b>don't</b><?php /* ' */ f('a\nb'); // ' ?> it's", Php),
            ["f", "(", "<a\nb>", ")", ";", ";"]
        );
        assert_eq!(shown("<?php f(<<<E\na 'b\nE);", Php), ["f", "(", "<a 'b\n>", ")", ";"]);
        assert_eq!(
            shown("a = b.replace(/['\"]/g, `x\ny`)", Node),
            ["a", "=", "b.replace", "(", "/", "g", ",", "<x\ny>", ")"]
        );
        assert_eq!(
            shown("if(a)/'/.test(b);c('d')", Node)[4..],
            ["/", ".test", "(", "b", ")", ";", "c", "(", "<d>", ")"]
        );
        assert_eq!(shown("x = (a) / b + c / d\ne('f')", Node).last().map(String::as_str), Some(")"));
        assert_eq!(
            shown("%x(a (b)); `c`; %w[d e]; 5 % 3", Ruby),
            ["%x", "<a (b)>", ";", "`", "<c>", ";", "<d e>", ";", "5", "%", "3"]
        );
        assert_eq!(shown("run <<~A, 1\n  it's\nA\nb", Ruby), ["run", "<  it's\n>", ",", "1", "b"]);
        assert_eq!(shown("a..'b' --[[ ' ]] c [[d\ne]] -- f", Lua), ["a", ".", ".", "<b>", "c", "<d\ne>"]);
    }
}
