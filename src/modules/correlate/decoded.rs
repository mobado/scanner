//! Coded text (base64) that a script decodes and runs at once: `exec(base64.b64decode("…"))`,
//! `eval(Buffer.from("…", "base64").toString())`. It hides what the script does from who reads it.
//! When the text stands in the script it is decoded and judged as the code or command it is.

use super::reverse_shells::{last, root, Reader, ARGUMENTS, NEAR};
use super::script_languages::{command_calls, is_call, Language, COMMAND_BYTES};
use super::script_tokens::Kind;
use crate::modules::common::base64_decode;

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

    /// The coded text that the call at `i`, which runs a command or code, is given. `left`: how many
    /// bytes may still be decoded.
    pub(super) fn decoded_at(&self, i: usize, left: &mut usize, cut: &mut Option<&'static str>) -> Option<Decoded> {
        let arguments = self.arguments(i, ARGUMENTS);
        let call = arguments.into_iter().find_map(|j| {
            if self.decodes(j) {
                return Some(j);
            }
            self.word(j).and_then(|w| self.coded.get(root(w))).copied()
        })?;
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
        // Node's `exec` and the other languages' calls that take a command
        let command = is_call(&self.toks, i, command_calls(self.language), self.language)
            || self.full_name(i).is_some_and(|full| command_calls(self.language).contains(&full.as_str()));
        Some(Decoded { at: self.toks[i].at, text: text.filter(|t| !t.trim().is_empty()), code: !command })
    }
}
