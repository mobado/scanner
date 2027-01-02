//! What a script gets over the network and runs: a command read from a connection (`$c =
//! fgets($s)`, `c.on('data', d => …)`, `s.recv(1024)`) or the answer to a web request, handed to
//! the system's shell or run as code. Only a command that begins with what came in counts
//! (`exec(d)`, `sh -c "$c"`), not a program of the script's own with it as an argument.

use super::reverse_shells::{last, root, Reader, Side, ARGUMENTS, NEAR};
use super::script_languages::{code_calls, command_calls, is_call, Language};
use super::script_tokens::Kind;
use crate::modules::common::starts_bare_shell;

/// The functions that read from the connection they are given.
const PHP_READS: [&str; 7] =
    ["fgets", "fread", "stream_get_contents", "stream_get_line", "stream_socket_recvfrom", "socket_read", "fgetc"];
/// The functions that read from the connection they are called on.
const MEMBER_READS: [&str; 9] =
    ["recv", "recvfrom", "receive", "gets", "read", "readline", "readpartial", "readlines", "text"];
/// What an event says that brings text, and not that something happened.
const DATA_EVENTS: [&str; 5] = ["data", "message", "line", "text", "readable"];
/// Calls that put text at the end of what they are called on.
const ADDS: [&str; 3] = ["push", "append", "concat"];

/// Node's modules for web requests and for programs.
const WEB: [&str; 4] = ["http", "https", "node:http", "node:https"];
const PROGRAMS: [&str; 2] = ["child_process", "node:child_process"];

/// The words this reading knows in a language, for a test that repeats each of them.
pub(super) fn known_words(language: Language) -> Vec<&'static str> {
    match language {
        Language::Php => vec!["fgets", "stream_get_contents", "a.=fgets"],
        Language::Python => vec!["a.recv", "a.accept", "a.append", "socket.socket", "__import__"],
        Language::Ruby => vec!["a.gets", "a.readpartial"],
        Language::Node => vec!["http.get", "fetch", "a.then", "a.push", "a.text", "child_process", "a+="],
        Language::Lua => vec!["a:receive", "a.receive"],
        Language::Shell | Language::Perl => Vec::new(),
    }
}

impl<'a> Reader<'a> {
    /// Names of Node's modules for web requests and programs, and functions taken out of the latter.
    pub(super) fn name_node_modules(&mut self, i: usize) {
        if self.language != Language::Node {
            return;
        }
        if let Some((names, taken_out)) = self.names_of_module(i, &WEB) {
            self.web.extend(names.into_iter().filter(|_| !taken_out));
        } else if let Some((names, _)) = self.names_of_module(i, &PROGRAMS) {
            self.programs.extend(names);
        }
    }

    /// Does the word at `i` ask for something over the web and give the answer to a function?
    fn asks(&self, i: usize) -> bool {
        let Some(word) = self.word(i).filter(|_| self.language == Language::Node) else { return false };
        if word == "fetch" {
            return self.is(i + 1, b'(');
        }
        let name = last(word);
        if name != "get" && name != "request" {
            return false;
        }
        if word.starts_with('.') {
            return self.required(i, &WEB);
        }
        word.contains('.') && (WEB.contains(&root(word)) || self.web.contains(root(word)))
    }

    /// Does the call at `i` read from a connection?
    fn reads(&self, i: usize) -> bool {
        let Some(word) = self.word(i) else { return false };
        let name = last(word);
        if self.language == Language::Php {
            return PHP_READS.contains(&name.as_str())
                && self.arguments(i, 8).first().is_some_and(|&j| self.side(j) == Some(Side::Connection));
        }
        MEMBER_READS.contains(&name.as_str())
            && (self.before(i) == Some(Side::Connection) || self.answers.contains(root(word)))
    }

    /// Is what stands at `i` text that came over the network: a name's, or a call's that reads it?
    fn came_in(&self, i: usize) -> bool {
        self.word(i).is_some_and(|w| !w.starts_with('.') && self.received.contains(root(w))) || self.reads(i)
    }

    /// Does the string at `i` begin with the value of a name that came in: `"$c 2>&1"`, `"#{c}"`?
    fn holds_received(&self, text: &str) -> bool {
        let rest = text.trim_start_matches(['"', '\'', '\\', ' ', '(']);
        let name = match self.language {
            Language::Php => {
                rest.strip_prefix("{$").or_else(|| rest.strip_prefix("${")).or_else(|| rest.strip_prefix('$'))
            }
            Language::Ruby => rest.strip_prefix("#{"),
            Language::Node => rest.strip_prefix("${"),
            Language::Python => rest.strip_prefix('{'),
            _ => None,
        };
        let Some(name) = name else { return false };
        let end = name.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_')).unwrap_or(name.len());
        self.received.contains(&name[..end])
    }

    /// The name that holds what came in, when the word at `i` gives it: `c = s.recv(9)`, `b += d`,
    /// `b.push(d)`. A name that is given something else stops being one.
    pub(super) fn follow(&mut self, i: usize) {
        let Some(word) = self.word(i) else { return };
        if self.asks(i) {
            let names = self.parameters(i).into_iter().chain(self.assigned(i)).map(root);
            self.answers.extend(names);
            return;
        }
        // `b = d`, `b += d`, `$b .= $d`, `local b, e = c:receive()`
        let adds = (self.is(i + 1, b'+') || self.is(i + 1, b'.')) && self.is(i + 2, b'=');
        let equals = i + 1 + usize::from(adds);
        if self.is(equals, b'=') && !self.is(equals + 1, b'=') && !self.arrow(equals) {
            let value = self.arguments(equals, NEAR);
            // `if ((c = s.recv()) == x)` ends at its bracket; a list's first name holds the text
            if value.iter().any(|&j| self.came_in(j)) {
                self.received.insert(root(word));
            } else if value.iter().any(|&j| self.word(j).is_some_and(|w| self.answers.contains(root(w)))) {
                self.answers.insert(root(word));
            } else if !adds {
                self.received.remove(root(word));
            }
            return;
        }
        let name = last(word);
        if self.reads(i) {
            let names = self.assigned(i);
            if names.len() > 1 {
                self.received.extend(names.into_iter().map(root));
            }
        }
        if ADDS.contains(&name.as_str()) && word.contains('.') && !word.starts_with('.') {
            if self.arguments(i, 8).into_iter().any(|j| self.came_in(j)) {
                self.received.insert(root(word));
            }
            return;
        }
        let event = self.toks.get(i + 2).map(|t| t.kind);
        let brings = match name.as_str() {
            "on" | "once" | "addlistener" => matches!(event, Some(Kind::Str(s)) if DATA_EVENTS.contains(&s)),
            "each_line" | "then" => true,
            _ => false,
        };
        if brings {
            let answer = self.answers.contains(root(word)) || word.starts_with('.') && self.follows_answer(i);
            if answer || self.before(i) == Some(Side::Connection) {
                let names = self.parameters(i).into_iter().map(root);
                if answer && name == "then" {
                    // the answer itself, or its text one step further on
                    self.answers.extend(names.clone());
                }
                self.received.extend(names);
            } else {
                for name in self.parameters(i) {
                    self.received.remove(root(name));
                }
            }
        }
    }

    /// Does `.then(` at `i` go on from a web request: `fetch(u).then(r => r.text()).then(t => …)`?
    fn follows_answer(&self, i: usize) -> bool {
        (i.saturating_sub(NEAR)..i)
            .rev()
            .take_while(|&j| j + 1 == i || !self.toks[j].is(b';'))
            .any(|j| self.asks(j) || self.word(j).is_some_and(|w| self.answers.contains(root(w))))
    }

    /// Does the call at `i` run a command or code?
    pub(super) fn runs_text(&self, i: usize) -> bool {
        if self.language == Language::Node {
            return self.node_runs_text(i);
        }
        let called = |calls: &[&str]| is_call(&self.toks, i, calls, self.language);
        called(command_calls(self.language))
            || called(code_calls(self.language))
            || self.full_name(i).is_some_and(|full| {
                [command_calls(self.language), code_calls(self.language)].concat().contains(&full.as_str())
            })
    }

    /// In Node most things have an `exec`: a regular expression's is no command.
    fn node_runs_text(&self, i: usize) -> bool {
        let Some(word) = self.word(i).filter(|_| self.is(i + 1, b'(')) else { return false };
        if let Some(code) = ["eval", "Function"].iter().find(|c| word.ends_with(**c)) {
            let own = word[..word.len() - code.len()].trim_end_matches('.');
            return ["", "global", "globalThis", "window"].contains(&own);
        }
        if !command_calls(Language::Node).contains(&last(word).as_str()) {
            return false;
        }
        if word.starts_with('.') {
            return self.required(i, &PROGRAMS);
        }
        self.programs.contains(root(word))
    }

    /// Does the command or code of the call at `i` begin with what came in over the network?
    pub(super) fn runs_received(&self, i: usize) -> bool {
        // nothing came in (the most common script by far)
        if self.received.is_empty() && !self.connects {
            return false;
        }
        // the brackets that are open, and whether each holds a function's arguments (`trim("\n", $c)`),
        // whose strings are no words of the command
        let (mut open, mut first) = (Vec::new(), i + 1);
        if self.is(first, b'(') {
            first += 1;
        }
        for j in first..(first + ARGUMENTS).min(self.toks.len()) {
            match self.toks[j].kind {
                Kind::Op(b'(') => open.push(j > first && self.word(j - 1).is_some_and(|w| w != "array")),
                Kind::Op(b'[' | b'{') => open.push(false),
                Kind::Op(b')' | b']' | b'}') => {
                    if open.pop().is_none() {
                        return false;
                    }
                }
                Kind::Op(b'@' | b'&' | b'+' | b'.' | b',') => {}
                Kind::Op(_) => return false,
                // what a function makes of it: `trim($c)`, `(string) $c`, `shlex.split(c)`
                Kind::Word(_) if self.came_in(j) => return true,
                Kind::Word("await" | "new" | "string" | "String" | "array") => {}
                Kind::Word(w) if self.is(j + 1, b'(') || w == "__import__" => {}
                Kind::Word(_) => return false,
                // a shell that is given it: `sh -c "$c"`, `["/bin/sh", "-c", c]`
                Kind::Str(s) => {
                    if self.holds_received(s) {
                        return true;
                    }
                    let (head, given) = s.rsplit_once("-c ").map_or((s, None), |(h, g)| (h, Some(g)));
                    if given.is_some_and(|given| self.holds_received(given)) {
                        return true;
                    }
                    let goes_on = given.is_some_and(|g| g.trim_matches(['"', '\'', '\\', ' ']).is_empty());
                    let shell = s.len() <= 64 && starts_bare_shell(head);
                    if !goes_on && !shell && !matches!(s, "-c" | "/c" | "") && !open.contains(&true) {
                        return false;
                    }
                }
            }
        }
        false
    }

    /// The names that what the command at `i` prints is given to.
    pub(super) fn answers_of(&mut self, i: usize) {
        self.give(self.assigned(i), Side::Shell);
        self.give(self.parameters(i), Side::Shell);
        // PHP's `exec($c, $lines)`
        if self.language == Language::Php {
            let second = self.argument(i, 1).and_then(|second| self.word(second));
            self.give(second.into_iter().collect(), Side::Shell);
        }
    }

    /// Does the web request at `i` carry what a command printed?
    pub(super) fn carries_answer(&self, i: usize) -> bool {
        self.asks(i) && self.arguments(i, NEAR).into_iter().any(|j| self.side(j) == Some(Side::Shell))
    }
}
