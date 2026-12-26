//! Every command line of the test suite, changed at random: letters of more than one byte (`å`,
//! `é`, `–`, an emoji), quotes, parentheses, backquotes, `$(`, `$X` and redirections put in, characters taken out. The analysis of
//! a command may judge them as it likes, but must never stop: a panic in it stops the module that
//! reads a user's `.bashrc` or shell history (0.40.63, `usermod -å`). The changes come from a fixed
//! seed, so a failing line is the same at every run.

use scanner::config::Config;
use scanner::modules::common::analyze_command;
use std::panic::{catch_unwind, AssertUnwindSafe};

/// A small fixed random sequence (an LCG).
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> usize {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (self.0 >> 33) as usize
    }
}

/// The string literals of the test sources that look like command lines: a blank and a letter,
/// and no longer than a line in a start file usually is.
fn commands_of_the_suite() -> Vec<String> {
    let folder = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/checks");
    let mut sources: Vec<_> = std::fs::read_dir(folder).expect("tests").flatten().map(|e| e.path()).collect();
    sources.sort();
    let mut out = std::collections::BTreeSet::new();
    for path in sources.iter().filter(|p| p.extension().is_some_and(|e| e == "rs")) {
        let text = std::fs::read_to_string(path).expect("source");
        let mut chars = text.chars();
        while let Some(c) = chars.next() {
            if c != '"' {
                continue;
            }
            let mut literal = String::new();
            let mut closed = false;
            while let Some(c) = chars.next() {
                match c {
                    '\\' => match chars.next() {
                        Some('n') => literal.push('\n'),
                        Some('t') => literal.push('\t'),
                        Some(other) => literal.push(other),
                        None => break,
                    },
                    '"' => {
                        closed = true;
                        break;
                    }
                    c => literal.push(c),
                }
            }
            let line = literal.lines().next().unwrap_or("").to_string();
            if closed && (4..=400).contains(&line.len()) && line.contains(' ') && line.contains(char::is_alphabetic) {
                out.insert(line);
            }
        }
    }
    out.into_iter().collect()
}

/// The line with one to four changes at places on letter boundaries.
fn changed(line: &str, rng: &mut Rng) -> String {
    const PUT_IN: [&str; 21] = [
        "å", "é", "–", "😀", "\"", "'", "$(", ")", ">", "2>", "<", "|", "-", "-é", "\\", "ß", "(", "`", "$X", "${X}",
        " $X ",
    ];
    let mut text = line.to_string();
    for _ in 0..1 + rng.next() % 4 {
        let bounds: Vec<usize> = text.char_indices().map(|(i, _)| i).chain([text.len()]).collect();
        let at = bounds[rng.next() % bounds.len()];
        if rng.next().is_multiple_of(4) && at < text.len() {
            let c = text[at..].chars().next().map_or(1, char::len_utf8);
            text.replace_range(at..at + c, "");
        } else {
            text.insert_str(at, PUT_IN[rng.next() % PUT_IN.len()]);
        }
    }
    text
}

#[test]
fn a_hundred_thousand_changed_command_lines_stop_no_analysis() {
    let commands = commands_of_the_suite();
    assert!(commands.len() > 500, "only {} command lines found in the tests", commands.len());
    let cfg = Config::default();
    let mut rng = Rng(0x5eed_0064);
    for n in 0..100_000 {
        let line = changed(&commands[rng.next() % commands.len()], &mut rng);
        let done = catch_unwind(AssertUnwindSafe(|| analyze_command(&line, &cfg)));
        assert!(done.is_ok(), "line {n} stopped the analysis: {line:?}");
    }
    scanner::cutshort::take_cut_short();
}

#[test]
fn a_command_of_the_suite_in_parentheses_or_a_substitution_is_judged_as_written_out() {
    // 0.40.64 gave nothing for `(nc -e /bin/sh x) &` or `$(python3 -c …)`: the parenthesis stuck to
    // the program's name
    let cfg = Config::default();
    let worst = |line: &str| analyze_command(line, &cfg).into_iter().map(|i| i.severity).max();
    let mut differ = Vec::new();
    let mut tried = 0;
    for line in commands_of_the_suite() {
        let Some(bare) = worst(&line) else { continue };
        tried += 1;
        // backquotes do not nest unescaped: a line that holds one means something else inside them
        let quoted = (!line.contains('`')).then(|| format!("`{line}`"));
        for wrapped in [format!("({line})"), format!("$({line})"), format!("x=$({line})")].into_iter().chain(quoted) {
            if worst(&wrapped) < Some(bare) {
                differ.push(format!("{wrapped}: {:?} for {:?}", worst(&wrapped), bare));
            }
        }
    }
    scanner::cutshort::take_cut_short();
    assert!(tried > 200, "only {tried} lines with a finding");
    assert!(differ.is_empty(), "{} of {tried}:\n{}", differ.len(), differ.join("\n"));
}

/// The places between two words of a line, outside quotes and substitutions, where a word can be
/// put in the middle of a command: not before a command's first word, and not after an option
/// that may take the next word as its value.
fn middles(line: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let (mut quote, mut depth) = (None::<char>, 0usize);
    let mut word = String::new();
    let mut previous = String::new();
    let mut words_in_command = 0usize;
    let chars: Vec<(usize, char)> = line.char_indices().collect();
    for (k, &(at, c)) in chars.iter().enumerate() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '(' => depth += 1,
            None if c == ')' => depth = depth.saturating_sub(1),
            None if c == '`' => depth = if depth == 0 { 1 } else { depth - 1 },
            None => {}
        }
        let blank = quote.is_none() && depth == 0 && c.is_whitespace();
        if !blank {
            word.push(c);
            continue;
        }
        if word.is_empty() {
            continue;
        }
        previous = std::mem::take(&mut word);
        if previous.ends_with([';', '|', '&']) || matches!(previous.as_str(), "|" | ";" | "&&" | "||" | "&") {
            words_in_command = 0;
            continue;
        }
        words_in_command += 1;
        let next_is_word = chars.get(k + 1).is_some_and(|(_, n)| !n.is_whitespace());
        let wrapper = matches!(
            previous.as_str(),
            "sudo"
                | "doas"
                | "env"
                | "exec"
                | "nohup"
                | "nice"
                | "setsid"
                | "command"
                | "timeout"
                | "stdbuf"
                | "ionice"
                | "!"
        );
        if words_in_command >= 1 && next_is_word && !previous.starts_with('-') && !wrapper && !previous.contains('=') {
            out.push(at);
        }
    }
    let _ = previous;
    out
}

#[test]
fn a_substitution_put_in_the_middle_of_a_command_of_the_suite_lowers_nothing() {
    // 0.40.65 split `useradd -p $(openssl passwd x) -o -u 0 evil` in two at the substitution
    let cfg = Config::default();
    let worst = |line: &str| analyze_command(line, &cfg).into_iter().map(|i| i.severity).max();
    let mut differ = Vec::new();
    let mut tried = 0;
    for line in commands_of_the_suite() {
        let Some(bare) = worst(&line) else { continue };
        for at in middles(&line) {
            tried += 1;
            for word in ["$(true) ", "\"$(true)\" ", "`true` "] {
                let mut changed = line.clone();
                changed.insert_str(at + 1, word);
                if worst(&changed) < Some(bare) {
                    differ.push(format!("{changed}: {:?} for {bare:?}", worst(&changed)));
                }
            }
        }
    }
    // 0.40.67: also glued to the program's name, before and after it, with no blank
    for line in commands_of_the_suite() {
        let Some(bare) = worst(&line) else { continue };
        for (start, end) in program_names(&line) {
            tried += 1;
            for (at, word) in [(start, "$(true)"), (end, "$(true)"), (start, "`true`")] {
                if word.starts_with('`') && line.contains('`') {
                    continue;
                }
                let mut changed = line.clone();
                changed.insert_str(at, word);
                if worst(&changed) < Some(bare) {
                    differ.push(format!("{changed}: {:?} for {bare:?}", worst(&changed)));
                }
            }
        }
    }
    scanner::cutshort::take_cut_short();
    assert!(tried > 500, "only {tried} places");
    assert!(differ.is_empty(), "{} of {tried}:\n{}", differ.len(), differ.join("\n"));
}

/// Where the first word of each command of a line starts and ends (outside quotes and
/// parentheses): at the line's start and after `;`, `|`, `&`.
fn program_names(line: &str) -> Vec<(usize, usize)> {
    let mut out = Vec::new();
    let (mut quote, mut depth) = (None::<char>, 0usize);
    let mut start: Option<usize> = None;
    let mut expect = true;
    for (at, c) in line.char_indices().chain(std::iter::once((line.len(), ' '))) {
        let outside = quote.is_none() && depth == 0;
        if let Some(from) = start {
            if outside && (c.is_whitespace() || matches!(c, ';' | '|' | '&')) {
                out.push((from, at));
                start = None;
            }
        } else if expect
            && outside
            && !c.is_whitespace()
            && !matches!(c, ';' | '|' | '&' | '(' | ')' | '`' | '$' | '"' | '\'')
        {
            start = Some(at);
            expect = false;
        }
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None if c == '"' || c == '\'' => quote = Some(c),
            None if c == '(' => depth += 1,
            None if c == ')' => depth = depth.saturating_sub(1),
            None if c == '`' => depth = if depth == 0 { 1 } else { depth - 1 },
            None => {}
        }
        if quote.is_none() && depth == 0 && matches!(c, ';' | '|' | '&') {
            expect = true;
        }
    }
    out
}
