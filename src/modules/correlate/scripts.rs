//! The scripts that starter files run, judged by what they hold. A unit with
//! `ExecStart=/opt/a/run.sh`, a cron job that runs `/usr/local/sbin/x` or a `. ~/.cache/.x` in a
//! `.bashrc` only names a file; the reverse shell is in the file. Each such script is read (through
//! the shell or interpreter that runs it, and the scripts it runs in turn, up to three steps), and
//! what it holds counts as if the line stood in the starter file itself.

use super::starts::{
    bare_name, defined_functions, found_in, line_subject, runs, written_out, Ran, Start, Starts, PROGRAMS_PER_FILE,
};
#[allow(unused_imports)]
use super::*;
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

/// How many steps of scripts that start scripts are read: the starter's script and two more.
pub(super) const STEPS: usize = 3;
/// The part of each script that is read.
const SCRIPT_BYTES: u64 = 1024 * 1024;
/// How many scripts are read in one scan, at most.
const SCRIPTS_READ: usize = 400;
/// The shell's own search path, for a script that names a program without a path.
const SHELL_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

use super::script_languages::{command_text_issues, joined_lines, language, Judged, Language};

/// What a Python script does that only a backdoor does: a reverse shell (a socket made the
/// program's input and output, and a shell or terminal started), or code fetched and run.
fn python_issues(text: &str) -> Vec<(Severity, String, String)> {
    let lower = text.to_ascii_lowercase();
    let connects = lower.contains("socket") && lower.contains("connect");
    let redirected = lower.contains("dup2(");
    let shell = lower.contains("pty.spawn")
        || ["/bin/sh", "/bin/bash", "\"sh\"", "'sh'", "\"bash\"", "'bash'"].iter().any(|s| lower.contains(s));
    let mut out = Vec::new();
    // the first needle that a line holds, in the order given
    let line_with = |needles: &[&str]| {
        let line = needles.iter().find_map(|n| text.lines().map(str::trim).find(|l| l.contains(n)));
        clip(line.unwrap_or(""), 400)
    };
    if connects && redirected && shell {
        let line = line_with(&["pty.spawn", "/bin/sh", "/bin/bash", "dup2"]);
        out.push((
            Severity::Critical,
            "a reverse shell: a network socket made the program's input and a shell started".to_string(),
            line,
        ));
    }
    if ["urlopen", "requests.get", "urllib", "http.client"].iter().any(|n| lower.contains(n)) {
        let runs = crate::modules::persistence::pycode::dangers(text);
        // the first few lines: each is found by reading the text from its start
        for (at, _) in runs.into_iter().filter(|(_, why)| *why == "runs text as code").take(8) {
            let line = clip(text.lines().nth(at).unwrap_or("").trim(), 400);
            out.push((Severity::Critical, "downloads code and runs it".to_string(), line));
        }
    }
    out
}

/// The time reading one script may take, and all the scripts one starter file leads to.
const SCRIPT_TIME: Duration = Duration::from_secs(10);
const STARTER_TIME: Duration = Duration::from_secs(60);
/// How many of a script's serious lines are kept (a finding shows the first few).
const LINES_KEPT: usize = 50;

/// What one script holds that a starter file would be judged by: (severity, reason, line).
fn judge(ctx: &ScanCtx, path: &str, text: &str, language: Language, in_home: bool) -> Judged {
    let mut judged = Judged::default();
    let out = &mut judged.issues;
    match language {
        Language::Shell => {
            // the lines as the shell reads them: `curl … |` and `sh` on the next line are one
            let all: Vec<&str> = text.lines().collect();
            for line in joined_lines(&all).iter().filter(|l| !l.is_empty() && !l.starts_with('#')) {
                let (issues, _) = crate::modules::persistence::rules::script_issues(ctx, line, in_home);
                for issue in issues {
                    let worst = out.iter().all(|(severity, _, _)| issue.severity > *severity);
                    if out.len() < LINES_KEPT || worst {
                        out.push((issue.severity, issue.reason, clip(line, 400)));
                    }
                }
            }
            // a file downloaded on one line and run on another
            let lines = joined_lines(&outside_here_documents(text));
            let code: Vec<&str> = lines.iter().map(String::as_str).filter(|l| !l.starts_with('#')).collect();
            if let Some((severity, reason)) = crate::modules::common::runs_saved_download(&code.join("\n")) {
                out.push((severity, reason, format!("(in {path})")));
            }
        }
        Language::Python => {
            out.extend(python_issues(text));
            let commands = command_text_issues(ctx, text, language);
            out.extend(commands.issues);
            judged.cut = commands.cut;
        }
        Language::Perl => out.extend(
            crate::modules::persistence::perl_code_issues(ctx, text)
                .into_iter()
                .map(|reason| (Severity::Critical, reason, format!("(in {path})"))),
        ),
        Language::Ruby | Language::Php | Language::Node | Language::Lua => {
            out.extend(super::reverse_shells::reverse_shell(text, language, false));
            let commands = command_text_issues(ctx, text, language);
            out.extend(commands.issues);
            judged.cut = commands.cut;
        }
    }
    judged
}

/// What reading the scripts of one start found.
#[derive(Default)]
struct Chain {
    /// Whether the starter file is in a user's home.
    in_home: bool,
    /// The worst script on the way, with the steps that lead to it.
    worst: Option<(Severity, Vec<String>)>,
    /// (script, line, reason) for each serious line.
    lines: Vec<(String, String, String)>,
    /// `<script> content <fingerprint>` for each script read.
    subjects: Vec<String>,
    /// The scripts that lead to the one read now.
    way: Vec<String>,
    /// Every file met on the way, each read once in each language it is given to (a script that
    /// starts itself ends there).
    seen: BTreeSet<(String, Option<Language>)>,
}

/// The shared state of a scan's script reading: what may still be read, and what could not be.
struct Reading<'a> {
    ctx: &'a ScanCtx<'a>,
    left: usize,
    unreadable: BTreeSet<String>,
    /// Scripts in a language no rule reads: (script, its interpreter).
    unjudged: BTreeSet<(String, String)>,
    /// Scripts that were judged only in part, and why.
    partly: BTreeMap<String, String>,
    /// script -> its verdict, so that a script started from many places is read once
    owned: BTreeMap<String, bool>,
}

impl Reading<'_> {
    /// Is this file a package's, as the package ships it? Those are not read.
    fn packaged(&mut self, path: &str) -> bool {
        if let Some(&known) = self.owned.get(path) {
            return known;
        }
        let packaged = unpackaged(self.ctx, &[path.to_string()]).is_empty();
        self.owned.insert(path.to_string(), packaged);
        packaged
    }

    /// Read the script at `path` (step `step`, the first is 1) and what it starts, into `chain`.
    fn follow(&mut self, (path, by): (&str, Option<Language>), home: Option<&str>, step: usize, chain: &mut Chain) {
        let ctx = self.ctx;
        let target = followed(ctx, path);
        if step > STEPS || !chain.seen.insert((target.clone(), by)) {
            return;
        }
        // nothing but regular files (no FIFO, no device), and no compiled program: those are
        // `raise_compiled_starts`'s; then nothing a package ships as it is
        if !ctx.sys.metadata(&target).is_ok_and(|m| m.is_file())
            || ctx.sys.open(&target).is_ok_and(|file| programs::starts_as(&file).0 || programs::is_java_archive(&file))
            || self.packaged(&target)
        {
            return;
        }
        if self.left == 0 {
            crate::modules::common::cut_short(ctx.sys, "scripts that starter files run", SCRIPTS_READ);
            return;
        }
        self.left -= 1;
        let Ok(text) = ctx.sys.read_string_max(&target, SCRIPT_BYTES) else {
            self.unreadable.insert(path.to_string());
            return;
        };
        let language = match language(&target, &text, by) {
            Ok(language) => language,
            Err(interpreter) => {
                self.unjudged.insert((path.to_string(), interpreter));
                return;
            }
        };
        chain.way.push(path.to_string());
        let subject = format!("{path} content {}", crate::display::fingerprint(&text));
        if !chain.subjects.contains(&subject) {
            chain.subjects.push(subject);
        }
        let (judged, late) = crate::deadline::within(SCRIPT_TIME, || judge(ctx, path, &text, language, chain.in_home));
        let why = if late { Some(format!("it took longer than {} s", SCRIPT_TIME.as_secs())) } else { None };
        if let Some(why) = why.or_else(|| judged.cut.map(String::from)) {
            self.partly.insert(path.to_string(), why);
        }
        for (severity, reason, line) in judged.issues {
            if chain.worst.as_ref().is_none_or(|(worst, _)| severity > *worst) {
                chain.worst = Some((severity, chain.way.clone()));
            }
            if chain.lines.len() < LINES_KEPT {
                chain.lines.push((path.to_string(), line, reason));
            }
        }
        if language == Language::Shell && step < STEPS {
            let (started, more) = started_by(&text);
            if more {
                self.partly.insert(path.to_string(), format!("it names more than {PROGRAMS_PER_FILE} programs"));
            }
            let found = |ran: &Ran| Some((script_starts(ctx, &ran.word, home, SHELL_PATH)?, ran.by));
            for (next, by) in started.iter().filter_map(found) {
                if crate::deadline::passed() {
                    break;
                }
                self.follow((&next, by), home, step + 1, chain);
            }
        }
        chain.way.pop();
    }
}

/// The programs and files a shell script starts, each once, as it writes them, and whether there
/// were more than are followed ([`PROGRAMS_PER_FILE`]). What the script defines itself is none of
/// them, and what a here-document holds is the input of a command (`python3 - <<'PY'`), not lines the
/// shell runs: a file it names is data.
pub(super) fn started_by(text: &str) -> (Vec<Ran>, bool) {
    let defined = defined_functions(text);
    let (mut seen, mut out) = (HashSet::new(), Vec::new());
    for line in joined_lines(&outside_here_documents(text))
        .iter()
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with("alias "))
    {
        if crate::deadline::passed() {
            break;
        }
        for ran in runs(line).into_iter().filter(|ran| !defined.contains(&ran.word)) {
            if seen.contains(&ran) {
                continue;
            }
            if out.len() == PROGRAMS_PER_FILE {
                return (out, true);
            }
            seen.insert(ran.clone());
            out.push(ran);
        }
    }
    (out, false)
}

/// The file a word of a script starts: its path, or the program of that name in the folders of `path`.
pub(super) fn script_starts(ctx: &ScanCtx, word: &str, home: Option<&str>, path: &str) -> Option<String> {
    written_out(word, home, "").or_else(|| found_in(ctx, bare_name(word)?, path))
}

/// The lines of a shell script that the shell runs: without the bodies of here-documents
/// (`<<WORD`, `<<-WORD`, `<<'WORD'`, `<<"WORD"`; not the here-string `<<<`), which end at a line
/// that is the word alone (with tabs before it after `<<-`).
pub(super) fn outside_here_documents(text: &str) -> Vec<&str> {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = Vec::new();
    // where each line stands that may end a here-document, as the two kinds read it: each word is
    // looked up, not searched for to the end of the text
    let mut ends: [Option<HashMap<&str, Vec<usize>>>; 2] = [None, None];
    let mut at = 0;
    while at < lines.len() {
        let line = lines[at];
        out.push(line);
        at += 1;
        // each here-document of the line in turn; one without its end word is none (the shell
        // would read to the end of the file as its body, so its lines are read as they stand)
        for (word, tabs) in here_documents_opened(line) {
            let places = ends[usize::from(tabs)].get_or_insert_with(|| {
                let mut places: HashMap<&str, Vec<usize>> = HashMap::new();
                for (n, l) in lines.iter().enumerate() {
                    let l = if tabs { l.trim_start_matches('\t') } else { l };
                    places.entry(l.trim_end()).or_default().push(n);
                }
                places
            });
            let found = places
                .get(word.as_str())
                .and_then(|at_lines| at_lines.get(at_lines.partition_point(|&n| n < at)).copied());
            if let Some(n) = found {
                at = n + 1;
            }
        }
    }
    out
}

/// The here-documents a line opens, in order: (the end word without its quotes, whether tabs may
/// stand before it, `<<-`). A `<<` in quotes, in a comment or in arithmetic (`$((1<<2))`,
/// `((x<<=1))`) opens none, nor does the here-string `<<<`.
fn here_documents_opened(line: &str) -> Vec<(String, bool)> {
    let chars: Vec<char> = line.chars().collect();
    let mut out = Vec::new();
    let (mut i, mut quote, mut arithmetic) = (0, None::<char>, 0usize);
    while i < chars.len() {
        let c = chars[i];
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                i += 1;
            } else if c == q {
                quote = None;
            }
            i += 1;
            continue;
        }
        if arithmetic > 0 {
            match c {
                '(' => arithmetic += 1,
                ')' => arithmetic -= 1,
                _ => {}
            }
            i += 1;
            continue;
        }
        let word_start = i == 0 || chars[i - 1].is_whitespace() || ";&|(".contains(chars[i - 1]);
        match c {
            '\\' => i += 1,
            '\'' | '"' => quote = Some(c),
            '#' if word_start => break,
            '(' if chars.get(i + 1) == Some(&'(') => {
                arithmetic = 2;
                i += 1;
            }
            '<' if chars.get(i + 1) == Some(&'<') => {
                if chars.get(i + 2) == Some(&'<') {
                    i += 3;
                    continue;
                }
                let mut k = i + 2;
                let tabs = chars.get(k) == Some(&'-');
                k += usize::from(tabs);
                while chars.get(k).is_some_and(|c| *c == ' ' || *c == '\t') {
                    k += 1;
                }
                let mut word = String::new();
                while let Some(&w) = chars.get(k) {
                    if w.is_whitespace() || ";&|<>()".contains(w) {
                        break;
                    }
                    if !"'\"\\".contains(w) {
                        word.push(w);
                    }
                    k += 1;
                }
                if !word.is_empty() {
                    out.push((word, tabs));
                }
                i = k;
                continue;
            }
            _ => {}
        }
        i += 1;
    }
    out
}

/// Raise the findings about each start whose script holds a serious line (or make one), as if
/// the line stood in the starter file: the steps to the script and its lines are the evidence,
/// and each script read is a subject, so that an approved finding comes back when one changes.
pub(super) fn raise_started_scripts(ctx: &ScanCtx, col: &mut Collector, starts: &Starts) {
    let mut reading = Reading {
        ctx,
        left: SCRIPTS_READ,
        unreadable: BTreeSet::new(),
        unjudged: BTreeSet::new(),
        partly: BTreeMap::new(),
        owned: BTreeMap::new(),
    };
    let mut made = Vec::new();
    // the time each starter file's scripts have taken: one user's files take none from another's
    let mut spent: BTreeMap<&str, Duration> = BTreeMap::new();
    for ((file, program), Start { line, home, written, by, .. }) in starts {
        let in_home = ["/home/", "/root/"].iter().any(|d| file.starts_with(d));
        let mut chain = Chain { in_home, ..Chain::default() };
        let taken = spent.entry(file.as_str()).or_default();
        let began = Instant::now();
        let ((), late) = crate::deadline::within(STARTER_TIME.saturating_sub(*taken), || {
            for by in by {
                reading.follow((program, *by), home.as_deref(), 1, &mut chain);
            }
        });
        *taken += began.elapsed();
        if late {
            let why = format!("the scripts that {file} starts took longer than {} s", STARTER_TIME.as_secs());
            reading.partly.insert(program.clone(), why);
        }
        let Some((severity, way)) = chain.worst.clone() else { continue };
        let shown: Vec<String> = chain
            .lines
            .iter()
            .take(8)
            .map(|(script, line, why)| format!("{script}: {} ({why})", clip(line, 200)))
            .collect();
        let told = format!("\n{file} starts {}, which runs:\n{}", way.join(" -> "), shown.join("\n"));
        let mut ways = forms(program, home.as_deref(), file);
        ways.push(written.clone());
        let about_it: Vec<usize> = (0..col.findings.len())
            .filter(|&at| {
                let f = &col.findings[at];
                [persistence::MODULE, desktop_session::MODULE].contains(&f.module.as_str())
                    && f.evidence.contains(file.as_str())
                    && ways.iter().any(|way| names(&f.evidence, way))
            })
            .collect();
        // the finding of the start carries it, as far as its rule reaches; one whose rule cannot
        // reach the script's level gets a finding of its own beside it
        let mut carried = false;
        for &at in &about_it {
            let f = &mut col.findings[at];
            let reach = crate::rules::most(&f.rule).unwrap_or(f.severity);
            f.severity = f.severity.max(severity.min(reach));
            carried |= reach >= severity;
            f.evidence.push_str(&told);
            f.add_subjects(&chain.subjects);
        }
        if !carried {
            made.push(
                Finding::new(severity, persistence::MODULE, STARTS_SCRIPT, format!("{file} starts a script that looks like a backdoor: {program}"))
                    .path(file)
                    .evidence(format!("{file}: {}{told}", clip(line, 300)))
                    .about([line_subject(file, line)])
                    .about(&chain.subjects)
                    .description("Something starts this script by itself, and the script holds what the scanner would call a backdoor if it stood in the starting file. Check both the line that starts it and the script.")
                    .verify(Verify::cmd("cat").arg(file))
                    .verify(Verify::cmd("cat").arg(program)),
            );
        }
    }
    col.findings.extend(made);
    if !reading.partly.is_empty() {
        let shown: Vec<String> =
            reading.partly.iter().take(8).map(|(script, why)| format!("{script} ({why})")).collect();
        col.gap(format!(
            "{} script(s) that something starts were judged only in part: {}{}",
            reading.partly.len(),
            shown.join(", "),
            if reading.partly.len() > shown.len() { ", …" } else { "" }
        ));
    }
    if !reading.unjudged.is_empty() {
        let shown: Vec<String> =
            reading.unjudged.iter().take(8).map(|(script, interpreter)| format!("{script} ({interpreter})")).collect();
        col.note(format!(
            "{} script(s) that something starts are written in a language no rule reads, so what they hold was not judged: {}{}",
            reading.unjudged.len(),
            shown.join(", "),
            if reading.unjudged.len() > shown.len() { ", …" } else { "" }
        ));
    }
    if !reading.unreadable.is_empty() {
        let shown: Vec<&str> = reading.unreadable.iter().take(8).map(String::as_str).collect();
        col.note(format!(
            "{} script(s) that something starts could not be read, so what they hold was not judged: {}{}",
            reading.unreadable.len(),
            shown.join(", "),
            if reading.unreadable.len() > shown.len() { ", …" } else { "" }
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn here_documents_are_left_out_and_shifts_quotes_and_comments_are_not_ones() {
        let outside = |text: &str| outside_here_documents(text).join("\n");
        // no here-document: every line is read
        for text in [
            "a=$((1<<2))\nrun /opt/x\nEOF",
            "((x <<= 1))\nrun /opt/x\n2",
            "# see <<x\nrun /opt/x\nx",
            "echo \"a << b\"\nrun /opt/x\nb",
            "echo 'a <<b'\nrun /opt/x\nb",
            "cat <<<\"$v\"\nrun /opt/x\n\"$v\"",
            // without its end word
            "cat <<END\nrun /opt/x\n",
            "cat <<END\nrun /opt/x\n  END",
        ] {
            assert_eq!(outside(text), text.trim_end_matches('\n'), "{text}");
        }
        assert_eq!(outside("cat <<'PY'\nopen('/x')\nPY\nrun /opt/x"), "cat <<'PY'\nrun /opt/x");
        assert_eq!(outside("cat <<A <<\"B\"\na\nA\nb\nB\nrun"), "cat <<A <<\"B\"\nrun");
        assert_eq!(outside("\tcat <<-E\n\tbody\n\tE\nrun"), "\tcat <<-E\nrun");
        assert_eq!(outside("x=$(cat <<\\E\nbody\nE\n)\nrun"), "x=$(cat <<\\E\n)\nrun");
        assert_eq!(outside("echo a # <<x\ncat <<y\nbody\ny\nrun"), "echo a # <<x\ncat <<y\nrun");
    }
}
