//! Coded text (base64) that a script decodes and runs at once: `exec(base64.b64decode("…"))`,
//! `eval(Buffer.from("…", "base64").toString())`. It hides what the script does from who reads it.
//! When the text stands in the script it is decoded and judged as the code or command it is. Coded
//! text that a program is only given, as its input or an argument (`gpg --import`), is data.

use super::reverse_shells::{last, root, Reader, ARGUMENTS, NEAR};
use super::script_languages::{command_calls, is_call, unescaped, Language, COMMAND_BYTES};
use super::script_tokens::Kind;
use crate::modules::common::{base64_decode, command_line_code, programs_and_arguments, reads_code_from_stdin};

/// Stands for coded text in a command line that is put together to see where the text is used.
const CODED: &str = "CODED-TEXT";
/// How much of a command line is looked at for that; in a longer one coded text counts as the command.
const LINE_BYTES: usize = 4096;
/// The names of what a program gets as its input: Python's and Node's, and Ruby's.
const INPUTS: [&str; 2] = ["input", "stdin_data"];
/// Calls and signs that put a command line together of what they are given, by their last name.
const JOINERS: [&str; 7] = ["sprintf", "format", "split", "join", "implode", "array", "quote"];

/// How a command that is started uses coded text.
#[derive(Default)]
struct Use {
    /// The words of the command line, with [`CODED`] where coded text stands.
    words: Vec<String>,
    /// The call that decodes what stands in the line, and the one that decodes the program's input.
    in_line: Option<usize>,
    input: Option<usize>,
    bytes: usize,
}

impl Use {
    /// Put `text` at the end of the last word, or where a `%s` or `{}` before it asks for it.
    fn add(&mut self, text: &str, fills: bool) {
        self.bytes += text.len();
        if self.bytes > LINE_BYTES {
            return;
        }
        if fills {
            for word in &mut self.words {
                if let Some((at, sign)) = ["%s", "{}", "{0}"].iter().filter_map(|s| Some((word.find(s)?, s))).min() {
                    word.replace_range(at..at + sign.len(), text);
                    return;
                }
            }
        }
        match self.words.last_mut() {
            Some(last) => last.push_str(text),
            None => self.words.push(text.to_string()),
        }
    }

    /// The command line: each word after the first is one argument, whatever blanks it holds.
    fn line(&self) -> String {
        let quoted = |(n, word): (usize, &String)| {
            let word = word.trim();
            if n > 0 && word.contains(char::is_whitespace) {
                format!("'{}'", word.replace('\'', " "))
            } else {
                word.to_string()
            }
        };
        self.words.iter().enumerate().map(quoted).collect::<Vec<_>>().join(" ").replace('\n', ";")
    }

    /// The call whose text is the command itself, or is read as commands or code by a shell or an
    /// interpreter.
    fn run(&self) -> Option<usize> {
        if self.bytes > LINE_BYTES {
            return self.in_line.or(self.input);
        }
        let commands = programs_and_arguments(&self.line());
        let coded = |arg: &String| arg.contains(CODED);
        let in_line = self.in_line.filter(|_| {
            commands.iter().any(|(program, args)| {
                let given = args.iter().position(coded);
                program.contains(CODED)
                    || given.is_some_and(|k| is_code_of(program, args, k))
                    // `echo … | sh`
                    || given.is_none() && reads_code_from_stdin(program, args)
            })
        });
        let reads = || commands.iter().any(|(program, args)| reads_code_from_stdin(program, args));
        in_line.or_else(|| self.input.filter(|_| reads()))
    }
}

/// Is argument `k` of a shell or an interpreter the code it runs: `sh -c …`, `python3 -c …`?
fn is_code_of(program: &str, args: &[String], k: usize) -> bool {
    let shell = program.ends_with("sh");
    if shell && args[k].trim().contains(char::is_whitespace) {
        // its commands are looked at one by one
        return false;
    }
    let other_shell = || ["fish", "csh", "tcsh"].contains(&program) && k > 0 && args[k - 1] == "-c";
    if args[k].starts_with('-') {
        return command_line_code(program, &args[..=k]);
    }
    k > 0 && args[k - 1].starts_with('-') && command_line_code(program, &args[..k]) || other_shell()
}

/// The interpreter that a name stands for which every script of the language has.
fn own_interpreter(word: &str) -> Option<&'static str> {
    match word {
        "sys.executable" => Some("python3"),
        "process.execPath" | "process.argv0" => Some("node"),
        "PHP_BINARY" => Some("php"),
        "RbConfig.ruby" => Some("ruby"),
        _ => None,
    }
}

/// A place where coded text is run.
pub(super) struct Decoded {
    pub at: usize,
    /// The text, when the script holds it.
    pub text: Option<String>,
    /// Whether it is run as code of the script's language, not as a command.
    pub code: bool,
}

/// The last name of the calls that decode base64.
fn decoders(language: Language) -> &'static [&'static str] {
    match language {
        Language::Python => &["b64decode", "urlsafe_b64decode", "standard_b64decode", "decodebytes"],
        Language::Ruby => &["decode64", "strict_decode64", "urlsafe_decode64"],
        Language::Php => &["base64_decode"],
        Language::Node => &["atob"],
        _ => &[],
    }
}

/// The words this reading knows in a language, for a test that repeats each of them.
pub(super) fn known_words(language: Language) -> Vec<&'static str> {
    let node: &[&str] = if language == Language::Node { &["Buffer.from"] } else { &[] };
    decoders(language).iter().chain(node).copied().collect()
}

impl<'a> Reader<'a> {
    /// Does the call at `i` decode base64?
    fn decodes(&self, i: usize) -> bool {
        let Some(word) = self.word(i).filter(|_| self.is(i + 1, b'(')) else { return false };
        // an import may have given it another name
        let full = self.full_name(i);
        decoders(self.language).contains(&last(full.as_deref().unwrap_or(word)).as_str())
            || self.language == Language::Node
                && word == "Buffer.from"
                && self
                    .arguments(i, NEAR)
                    .iter()
                    .any(|&j| matches!(self.toks[j].kind, Kind::Str("base64" | "base64url")))
    }

    /// The name that decoded text is given to: `x = base64.b64decode("…")`.
    pub(super) fn name_coded(&mut self, i: usize) {
        let given = self.is(i + 1, b'=') && !self.is(i + 2, b'=') && !self.arrow(i + 1);
        let Some(word) = self.word(i).filter(|_| given) else { return };
        match self.arguments(i + 1, NEAR / 2).into_iter().find(|&j| self.decodes(j)) {
            Some(call) => self.coded.insert(root(word), call),
            None => self.coded.remove(root(word)),
        };
    }

    /// The call that decodes the text at `j`: the one there, or the one whose text the name there is.
    fn coded_at(&self, j: usize) -> Option<usize> {
        if self.decodes(j) {
            return Some(j);
        }
        self.word(j).and_then(|w| self.coded.get(root(w))).copied()
    }

    /// The name that what follows is given to in a call or a list: `input=`, `{input: …}`, `"A" => …`.
    fn key(&self, j: usize, open: Option<u8>) -> Option<&'a str> {
        let (name, word) = match self.toks[j].kind {
            Kind::Word(w) => (w, true),
            Kind::Str(s) => (s, false),
            Kind::Op(_) => return None,
        };
        let object = open == Some(b'{');
        let named = match self.language {
            Language::Python if word && open.is_none() => self.is(j + 1, b'=') && !self.is(j + 2, b'='),
            Language::Python => object && self.is(j + 1, b':'),
            // `{input}` is `{input: input}`
            Language::Node => object && (self.is(j + 1, b':') || word && !self.is(j + 1, b'(')),
            Language::Ruby | Language::Php => {
                self.is(j + 1, b'=') && self.is(j + 2, b'>')
                    // `stdin_data: x`, not `a ? b : x`
                    || word && self.is(j + 1, b':') && self.toks[j + 1].at == self.toks[j].at + name.len()
            }
            _ => false,
        };
        named.then_some(name)
    }

    /// How the command that the call at `i` starts uses coded text, among the tokens up to `end`.
    fn coded_use(&self, i: usize, end: usize) -> Use {
        let mut found = Use::default();
        // the brackets that are open, each with whether a function that is not known makes something of
        // what stands in it; the name the value is given to, with the brackets open there
        let mut open: Vec<(u8, bool)> = Vec::new();
        let mut key: Option<(usize, &str)> = None;
        let mut fills = false;
        let mut j = i + 1 + usize::from(self.is(i + 1, b'('));
        while j <= end {
            let named = key.is_none().then(|| self.key(j, open.last().map(|(sign, _)| *sign))).flatten();
            if let Some(name) = named.filter(|name| *name != "args") {
                key = Some((open.len(), name));
            }
            let call = self.coded_at(j);
            if let Some(call) = call {
                match key {
                    Some((_, name)) if INPUTS.contains(&name) => found.input = found.input.or(Some(call)),
                    Some(_) => {}
                    None => {
                        found.in_line = found.in_line.or(Some(call));
                        found.add(CODED, fills);
                        // what is put right after it is no part of its name: `x + "/bin"`
                        found.add(" ", false);
                        fills = false;
                    }
                }
                if self.decodes(j) {
                    j = self.past_brackets(j + 1, end);
                    continue;
                }
            }
            match self.toks[j].kind {
                Kind::Op(sign @ (b'(' | b'[' | b'{')) => {
                    let called = self.word(j - 1).filter(|_| sign == b'(');
                    open.push((sign, called.is_some_and(|w| !JOINERS.contains(&last(w).as_str()))));
                    fills = true;
                }
                Kind::Op(b')' | b']' | b'}') => {
                    open.pop();
                    key = key.filter(|(depth, _)| *depth <= open.len());
                }
                Kind::Op(b',') => {
                    if key.is_some_and(|(depth, _)| depth == open.len()) {
                        key = None;
                    }
                    if key.is_none() && !open.iter().any(|(_, unknown)| *unknown) {
                        found.words.push(String::new());
                    }
                    fills = true;
                }
                Kind::Op(sign) => fills = sign == b'%',
                _ if call.is_some() || named.is_some() || key.is_some() || open.iter().any(|(_, unknown)| *unknown) => {
                }
                Kind::Str(s) => {
                    found.add(&unescaped(&s.chars().take(LINE_BYTES + 1).collect::<String>()).0, fills);
                    fills = false;
                }
                Kind::Word(w) => {
                    let quiet =
                        w.starts_with('.') || self.is(j + 1, b'(') || ["await", "new", "if", "else"].contains(&w);
                    if !quiet {
                        found.add(own_interpreter(w).or(self.texts.get(w).copied()).unwrap_or("?"), fills);
                        fills = false;
                    }
                }
            }
            j += 1;
        }
        found
    }

    /// The token after the bracket that closes the one at `j`, at most the one after `end`.
    fn past_brackets(&self, j: usize, end: usize) -> usize {
        let mut depth = 0usize;
        for (k, t) in self.toks.iter().enumerate().take(end + 1).skip(j) {
            match t.kind {
                Kind::Op(b'(' | b'[' | b'{') => depth += 1,
                Kind::Op(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                _ => {}
            }
            if depth == 0 {
                return k + 1;
            }
        }
        end + 1
    }

    /// The call that decodes the code which the call at `i` runs: in its first argument (Python's
    /// `exec(code, names)`), and not compared there (`assert(base64_decode($a) === "x")`).
    fn coded_code(&self, i: usize, end: usize) -> Option<usize> {
        let (mut depth, mut call, mut compared) = (0usize, None, false);
        for j in i + 1 + usize::from(self.is(i + 1, b'('))..=end {
            call = call.or_else(|| self.coded_at(j));
            match self.toks[j].kind {
                Kind::Op(b'(' | b'[' | b'{') => depth += 1,
                Kind::Op(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                Kind::Op(b',') if depth == 0 => break,
                Kind::Op(b'=' | b'!') if depth == 0 => compared |= self.is(j + 1, b'='),
                _ => {}
            }
        }
        let asserts = self.word(i).is_some_and(|w| last(w) == "assert");
        call.filter(|_| !(asserts && compared))
    }

    /// The coded text that the call at `i`, which runs a command or code, runs. `left`: how many
    /// bytes may still be decoded.
    pub(super) fn decoded_at(&self, i: usize, left: &mut usize, cut: &mut Option<&'static str>) -> Option<Decoded> {
        let arguments = self.arguments(i, ARGUMENTS);
        // most calls have none
        arguments.iter().find(|&&j| self.coded_at(j).is_some())?;
        let end = *arguments.last()?;
        // Node's `exec` and the other languages' calls that take a command
        let command = is_call(&self.toks, i, command_calls(self.language), self.language)
            || self.full_name(i).is_some_and(|full| command_calls(self.language).contains(&full.as_str()));
        let call = if command {
            let used = self.coded_use(i, end);
            // a program whose name is one of several texts, a shell's among them
            let shell = used.words.first().is_some_and(|w| w.starts_with('?')) && self.shells.contains_key(&i);
            used.run().or(used.input.filter(|_| shell))?
        } else {
            self.coded_code(i, end)?
        };
        let mut coded = String::new();
        for t in self.toks.iter().skip(call + 2).take(ARGUMENTS) {
            let part = match t.kind {
                Kind::Str(s) => s,
                Kind::Word(w) if coded.is_empty() => self.texts.get(w).copied().unwrap_or_default(),
                // `"…" + "…"`, and strings side by side
                Kind::Op(b'+' | b'.') => continue,
                _ => break,
            };
            if coded.len() + part.len() > COMMAND_BYTES.min(*left) {
                *cut = Some("its coded text is longer than what is judged");
                coded.clear();
                break;
            }
            coded.push_str(part);
        }
        *left = left.saturating_sub(coded.len());
        let coded = coded.replace("\\n", "").replace('-', "+").replace('_', "/");
        let text = base64_decode(&coded).map(|b| String::from_utf8_lossy(&b).into_owned());
        Some(Decoded { at: self.toks[i].at, text: text.filter(|t| !t.trim().is_empty()), code: !command })
    }
}
