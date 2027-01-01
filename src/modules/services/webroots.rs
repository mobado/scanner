//! The web folders (`web_roots`): the settings files that make PHP run other files, then every code
//! file, first for the plain forms of web shells (quick, for all files), then by following what a
//! visitor sends through each file (`webcode`), with a time limit for each file so that one file
//! made to be slow to read cannot keep the others from being read.

use super::{pattern_line, webshell_pattern, without_php_comments, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{clip, clip_id};
use crate::modules::{webcode, Collector, ScanCtx};
use crate::verify::Verify;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::time::{Duration, Instant};

const MAX_FILES: usize = 40_000;
const MAX_BYTES: u64 = 1024 * 1024;
/// The most web shell findings.
const MOST_FOUND: usize = 50;
/// The longest the following of a visitor's values may take for one file.
pub const FILE_TIME: Duration = Duration::from_secs(10);
/// The most files with PHP in them named in one settings file's finding.
const MOST_HIDDEN: usize = 10;

/// The endings of the files in web folders that are read as code.
fn code_ending(ext: &str) -> bool {
    webcode::PHP_ENDINGS.contains(&ext) || ["jsp", "jspx", "cgi", "py"].contains(&ext)
}

/// A file of a web folder: where it is on this computer, and as it is shown.
struct WebFile {
    real: std::path::PathBuf,
    shown: String,
}

impl WebFile {
    fn ending(&self) -> String {
        let name = self.shown.rsplit('/').next().unwrap_or("");
        name.rsplit_once('.').map(|(_, e)| e.to_ascii_lowercase()).unwrap_or_default()
    }
}

/// The folders above a path, the nearest first.
fn folders_of(path: &str) -> impl Iterator<Item = &str> {
    let mut rest = path;
    std::iter::from_fn(move || {
        let (dir, _) = rest.rsplit_once('/')?;
        rest = dir;
        (!dir.is_empty()).then_some(dir)
    })
}

/// The first `MAX_BYTES` of a file, if it can be read.
fn read_start(ctx: &ScanCtx, real: &std::path::Path) -> Option<String> {
    let file = ctx.sys.open_real(real).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_BYTES).read_to_end(&mut buf).ok()?;
    Some(String::from_utf8_lossy(&buf).into_owned())
}

/// Whether a text holds PHP code that PHP would run.
fn holds_php(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("<?php") || lower.contains("<?=")
}

/// What `.user.ini` and `.htaccess` files make PHP run besides its own files.
#[derive(Default)]
struct MadePhp {
    /// folder -> the endings handed to PHP in it and below (`*` for every file)
    endings: HashMap<String, Vec<String>>,
    /// the files added to every page
    files: HashSet<String>,
    /// The files added to every page that are outside the web folders, read as well.
    outside: Vec<WebFile>,
}

impl MadePhp {
    fn covers(&self, shown: &str, ext: &str) -> bool {
        self.files.contains(shown)
            || folders_of(shown).any(|d| self.endings.get(d).is_some_and(|e| e.iter().any(|e| e == "*" || e == ext)))
    }
}

/// One settings file that makes PHP run what is not PHP: its lines, and the files it adds.
struct Setting<'a> {
    file: &'a WebFile,
    dir: String,
    lines: Vec<String>,
    runs: Vec<String>,
    endings: Vec<String>,
    hidden: Vec<String>,
}

/// Reads the settings files among `files`, reports the ones that make PHP run files that are not
/// PHP's own, and returns what they make PHP run. Each file of the folders is looked at once.
fn php_settings_files(ctx: &ScanCtx, col: &mut Collector, files: &[WebFile]) -> MadePhp {
    let mut made = MadePhp::default();
    let known: HashSet<&str> = files.iter().map(|f| f.shown.as_str()).collect();
    let mut settings: Vec<Setting> = Vec::new();
    for f in files {
        let name = f.shown.rsplit('/').next().unwrap_or("");
        let ini = name.eq_ignore_ascii_case(".user.ini");
        if !ini && !name.eq_ignore_ascii_case(".htaccess") {
            continue;
        }
        if crate::deadline::passed() {
            break;
        }
        let Some(text) = read_start(ctx, &f.real) else { continue };
        let read = webcode::php_settings(&text, ini);
        let dir = f.shown.rsplit_once('/').map(|(d, _)| d.to_string()).unwrap_or_default();
        let mut setting =
            Setting { file: f, dir, lines: Vec::new(), runs: Vec::new(), endings: Vec::new(), hidden: Vec::new() };
        for (line, file) in &read.added_files {
            let path = if file.starts_with('/') { file.clone() } else { format!("{}/{file}", setting.dir) };
            let ext = path.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
            if !webcode::PHP_ENDINGS.contains(&ext.as_str()) || path.contains("/.") {
                setting.lines.push(line.clone());
                if !known.contains(path.as_str()) && made.files.insert(path.clone()) {
                    made.outside.push(WebFile { real: ctx.sys.path(&path), shown: path.clone() });
                }
                setting.runs.push(path.clone());
            }
            made.files.insert(path);
        }
        for (line, endings) in webcode::unusual_endings(&read) {
            setting.lines.push(line);
            made.endings.entry(setting.dir.clone()).or_default().extend(endings.iter().cloned());
            setting.endings.extend(endings);
        }
        if !setting.lines.is_empty() {
            settings.push(setting);
        }
    }
    if settings.is_empty() {
        return made;
    }
    // a file a setting makes PHP that holds PHP code: an image or text with a program hidden in it
    let mut by_dir: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut by_file: HashMap<&str, Vec<usize>> = HashMap::new();
    for (n, s) in settings.iter().enumerate() {
        if !s.endings.is_empty() {
            by_dir.entry(s.dir.as_str()).or_default().push(n);
        }
        for r in &s.runs {
            by_file.entry(r.as_str()).or_default().push(n);
        }
    }
    let mut hidden: Vec<Vec<String>> = vec![Vec::new(); settings.len()];
    for w in files.iter().chain(made.outside.iter()) {
        if crate::deadline::passed() {
            col.gap(
                "Incomplete: the time for this check ran out before all files that PHP settings files name were read",
            );
            break;
        }
        let ext = w.ending();
        let name = w.shown.rsplit('/').next().unwrap_or("");
        if webcode::PHP_ENDINGS.contains(&ext.as_str())
            || name.eq_ignore_ascii_case(".htaccess")
            || name.eq_ignore_ascii_case(".user.ini")
        {
            continue;
        }
        let mut which: Vec<usize> = by_file.get(w.shown.as_str()).cloned().unwrap_or_default();
        for d in folders_of(&w.shown) {
            for &n in by_dir.get(d).into_iter().flatten() {
                if settings[n].endings.iter().any(|e| e == "*" || *e == ext) {
                    which.push(n);
                }
            }
        }
        which.sort_unstable();
        which.dedup();
        which.retain(|n| hidden[*n].len() < MOST_HIDDEN);
        if !which.is_empty() && read_start(ctx, &w.real).is_some_and(|t| holds_php(&t)) {
            for n in which {
                hidden[n].push(w.shown.clone());
            }
        }
    }
    for (s, found) in settings.iter_mut().zip(hidden) {
        s.hidden = found;
    }
    for s in &settings {
        let severity = if s.hidden.is_empty() { Severity::High } else { Severity::Critical };
        let mut evidence =
            format!("{}\n{}", s.file.shown, s.lines.iter().map(|l| clip(l, 200)).collect::<Vec<_>>().join("\n"));
        for w in &s.hidden {
            evidence.push_str(&format!("\nholds PHP code: {w}"));
        }
        col.push(
            Finding::new(severity, MODULE, "SVC-PHP-SETTING", format!("PHP is made to run files that are not PHP: {}", s.file.shown))
                .path(&s.file.shown)
                .evidence(evidence)
                .about(s.lines.iter().map(|l| format!("{}: {}", s.file.shown, clip_id(l, 200))))
                .description("A .user.ini or .htaccess file makes PHP run a file before every page, or run images or text files as programs. Attackers use it to hide a web shell in a file that does not look like code, such as an uploaded picture.")
                .verify(Verify::cmd("cat").arg(&s.file.shown)),
        );
    }
    made
}

/// Where a file runs what a visitor sends, by following the visitor's values: (the level, what,
/// the line), `Ok(None)` for nothing, `Err(())` when it took longer than `limit`.
fn followed_taint(text: &str, python: bool, limit: Instant) -> Result<Option<(Severity, String, String)>, ()> {
    let found = if python {
        webcode::python_taints_by(text, limit)
    } else {
        webcode::php_taints_by(&without_php_comments(text), limit)
    };
    let found = found.ok_or(())?;
    let Some(first) = found.first() else { return Ok(None) };
    let (severity, how) = match first.reach {
        webcode::Reach::Direct => (Severity::Critical, "what a visitor sends"),
        webcode::Reach::Variable => (Severity::High, "a variable that holds what a visitor sends"),
    };
    let line = text.lines().nth(first.line.saturating_sub(1)).unwrap_or("").to_string();
    Ok(Some((severity, format!("{}(…) with {how}", first.sink), line)))
}

fn web_shell(shown: &str, severity: Severity, pattern: &str, line: &str) -> Finding {
    Finding::new(severity, MODULE, "SVC-WEBSHELL", format!("Possible web shell: {shown}"))
        .evidence(format!("{shown}: contains {pattern}\n{}", clip(line.trim(), 240)))
        .about([format!("{shown}: {pattern}: {}", clip_id(line.trim(), 200))])
        .description("The file runs commands or code that a web visitor sends – the way attackers keep control of a web server. Some obfuscated plug-ins look similar; compare with a clean copy of the application.")
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(shown))
        .verify(Verify::cmd("grep -nE 'eval|system|exec|base64_decode'").arg(shown))
}

/// Where Apache's `userdir` module serves the users' own pages, when it is enabled
/// (`/etc/apache2/mods-enabled/userdir.load`): the folder of each `UserDir` line (`public_html`
/// when none names one) in each home folder, except the users it is disabled for.
fn user_web_folders(ctx: &ScanCtx) -> Vec<String> {
    let enabled = "/etc/apache2/mods-enabled";
    if !ctx.sys.exists(format!("{enabled}/userdir.load")) {
        return Vec::new();
    }
    let text = ctx.sys.read_string_max(format!("{enabled}/userdir.conf"), MAX_BYTES).unwrap_or_default();
    let (mut folders, mut disabled, mut only): (Vec<String>, HashSet<String>, Option<HashSet<String>>) =
        (Vec::new(), HashSet::new(), None);
    let mut all_disabled = false;
    for line in text.lines().map(str::trim) {
        let mut words = line.split_whitespace();
        if !words.next().is_some_and(|w| w.eq_ignore_ascii_case("UserDir")) {
            continue;
        }
        let rest: Vec<String> = words.map(|w| w.trim_matches('"').to_string()).collect();
        match rest.first().map(|w| w.to_ascii_lowercase()).as_deref() {
            Some("disabled") if rest.len() == 1 => all_disabled = true,
            Some("disabled") => disabled.extend(rest[1..].iter().cloned()),
            Some("enabled") => only.get_or_insert_with(HashSet::new).extend(rest[1..].iter().cloned()),
            Some(_) => folders.extend(rest.iter().filter(|f| !f.starts_with('/') && !f.contains("://")).cloned()),
            None => {}
        }
    }
    if folders.is_empty() {
        folders.push("public_html".into());
    }
    let wanted =
        |name: &str| !disabled.contains(name) && (!all_disabled || only.as_ref().is_some_and(|o| o.contains(name)));
    crate::modules::persistence::home_dirs(ctx, &ctx.accounts)
        .into_iter()
        .filter(|(name, _, _)| wanted(name))
        .flat_map(|(_, _, home)| folders.iter().map(move |f| format!("{}/{f}", home.trim_end_matches('/'))))
        .collect()
}

pub(super) fn check_web_roots(ctx: &ScanCtx, col: &mut Collector) {
    check_web_roots_with(ctx, col, FILE_TIME);
}

/// [`check_web_roots`] with the time each file may take to follow (shorter in tests).
pub fn check_web_roots_with(ctx: &ScanCtx, col: &mut Collector, file_time: Duration) {
    let mut files: Vec<WebFile> = Vec::new();
    let roots: Vec<String> = ctx.cfg.web_roots.iter().cloned().chain(user_web_folders(ctx)).collect();
    'roots: for root in &roots {
        let real = ctx.sys.path(root);
        // checked first: it keeps out of file systems that must not be touched
        if !ctx.sys.may_read(root) || !ctx.sys.metadata_real(&real).is_ok_and(|m| m.is_dir()) {
            continue;
        }
        for entry in ctx.sys.walk(&real).max_depth(10).filter_map(|e| e.ok()) {
            if !entry.file_type().is_file() {
                continue;
            }
            if files.len() >= MAX_FILES {
                col.note(format!("services: stopped after {MAX_FILES} web files"));
                break 'roots;
            }
            files.push(WebFile { real: entry.path().to_path_buf(), shown: ctx.sys.display(entry.path()) });
        }
    }
    let made = php_settings_files(ctx, col, &files);
    let code: Vec<&WebFile> = files
        .iter()
        .chain(made.outside.iter())
        .filter(|f| {
            let ext = f.ending();
            code_ending(&ext) || made.covers(&f.shown, &ext)
        })
        .collect();
    // first the plain forms, in every file: a web shell as it is usually written is found whatever
    // the other files are like
    let mut found = 0usize;
    let mut judged: HashSet<&str> = HashSet::new();
    for f in &code {
        if crate::deadline::passed() {
            col.gap("Incomplete: the time for this check ran out before all web files were read");
            return;
        }
        let Some(text) = read_start(ctx, &f.real) else { continue };
        if let Some(pattern) = webshell_pattern(&text) {
            judged.insert(&f.shown);
            found += 1;
            if found <= MOST_FOUND {
                let direct = pattern.contains("$_") || pattern.contains("request");
                let severity = if direct { Severity::Critical } else { Severity::High };
                col.push(web_shell(&f.shown, severity, pattern, pattern_line(&text)));
            }
        }
    }
    // then what the visitor sends, followed through each of the others
    let mut too_slow: Vec<&str> = Vec::new();
    for f in code.iter().filter(|f| !judged.contains(f.shown.as_str())) {
        if crate::deadline::passed() {
            col.gap("Incomplete: the time for this check ran out before all web files were followed for what a visitor sends");
            break;
        }
        let Some(text) = read_start(ctx, &f.real) else { continue };
        let ext = f.ending();
        let python = ext == "py" || ext == "cgi" && !holds_php(&text);
        match followed_taint(&text, python, Instant::now() + file_time) {
            Ok(Some((severity, what, line))) => {
                found += 1;
                if found <= MOST_FOUND {
                    col.push(web_shell(&f.shown, severity, &what, &line));
                }
            }
            Ok(None) => {}
            Err(()) if crate::deadline::passed() => {
                col.gap("Incomplete: the time for this check ran out before all web files were followed for what a visitor sends");
                break;
            }
            Err(()) => too_slow.push(&f.shown),
        }
    }
    if !too_slow.is_empty() {
        let shown: Vec<&str> = too_slow.iter().take(5).copied().collect();
        col.gap(format!(
            "Incomplete: {} web file(s) took longer than {} s to follow for what a visitor sends and were only checked for the plain forms of web shells: {}{}",
            too_slow.len(),
            file_time.as_secs(),
            shown.join(", "),
            if too_slow.len() > shown.len() { ", …" } else { "" }
        ));
    }
}
