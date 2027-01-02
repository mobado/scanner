//! What starts programs of no package by itself: cron files, systemd units, login scripts and
//! `@reboot` jobs, read for the commands they run and linked to the program each starts.

#[allow(unused_imports)]
use super::*;
use std::collections::HashMap;
use std::rc::Rc;

use super::root_starts::{is_root, Runner};
use super::script_languages::{named, Language};
use crate::modules::common::started_words;

/// Where scripts that run automatically are kept.
const SCRIPT_PLACES: [&str; 27] = [
    "/etc/profile",
    "/etc/bash.bashrc",
    "/etc/zsh/",
    "/etc/rc.local",
    "/etc/init.d/",
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/cron.yearly/",
    "/etc/anacrontab",
    "/etc/X11/",
    "/etc/update-motd.d/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/network/if-",
    "/etc/ppp/ip-",
    "/etc/ppp/ipv6-",
    "/etc/ppp/auth-",
    "/etc/dhcp/dhclient-enter-hooks.d/",
    "/etc/dhcp/dhclient-exit-hooks.d/",
    "/etc/networkd-dispatcher/",
    "/usr/lib/systemd/system-sleep/",
    "/etc/systemd/system-sleep/",
    "/var/spool/cron/atjobs/",
    "/etc/gdm3/",
    "/etc/lightdm/",
    "/etc/sddm/",
];

/// Scripts in a home folder that run at login or when a shell starts.
const OWN_SCRIPTS: [&str; 3] = [".xinitrc", ".xsession", ".xprofile"];

/// Does the file start things without anyone asking? A menu entry, or the list of programs that
/// open files and links, starts something only when a user chooses it.
pub(super) fn starts_by_itself(file: &str) -> bool {
    let on_request = files::runs_only_on_request(file) || file.ends_with("/globalkeyshortcuts.conf");
    !(on_request || file.ends_with("mimeapps.list") || file.ends_with(".desktop") && !file.contains("/autostart/"))
}

/// The lines of a starter file: as systemd ends them for a systemd file (at `\n`, a lone `\r` and
/// NUL), as text does for any other.
pub(super) fn file_lines<'a>(file: &str, text: &'a str) -> Vec<&'a str> {
    if file.contains("/systemd/") && (is_any_unit(basename(file)) || basename(file).ends_with(".conf")) {
        systemd_lines(text)
    } else {
        text.lines().collect()
    }
}

/// What a starter file runs: (the line, the command in it).
pub(super) fn commands(file: &str, text: &str) -> Vec<(String, String)> {
    if !starts_by_itself(file) {
        return Vec::new();
    }
    let name = basename(file);
    let lines = || text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';']));
    if file.contains("/systemd/") && (is_any_unit(name) || name.ends_with(".conf")) {
        parse_systemd_unit(text)
            .into_iter()
            .filter(|(_, key, _)| EXEC_KEYS.contains(&key.as_str()))
            .map(|(_, key, value)| {
                // the line as it stands; the command as systemd runs it, which is what it starts
                let command = systemd_sees(value.trim_start_matches(['-', '@', ':', '+', '!', '|']));
                (format!("{key}={value}"), command)
            })
            .collect()
    } else if files::is_extension(file) {
        // a Python extension names what it starts in quotes
        files::quoted_strings(text)
    } else if file.ends_with("/lxqt/session.conf") {
        desktops::lxqt_window_manager(text)
            .map(|program| (format!("window_manager={program}"), program))
            .into_iter()
            .collect()
    } else if environments::is_window_manager_file(file) {
        environments::window_manager_commands(file, text)
            .into_iter()
            .map(|command| (command.clone(), command))
            .collect()
    } else if name.ends_with(".desktop") {
        // every Exec of the file, read as the desktop reads it (`Exec = ...` too)
        crate::modules::desktop_file::exec_lines(text)
    } else if name.ends_with(".rules") && file.contains("udev") {
        lines()
            .flat_map(|l| {
                l.split(',').filter_map(move |part| {
                    Some((
                        l.to_string(),
                        part.trim().strip_prefix("RUN")?.split_once('=')?.1.trim().trim_matches('"').to_string(),
                    ))
                })
            })
            .collect()
    } else if file == "/etc/crontab" || file.starts_with("/etc/cron.d/") || file.starts_with(CRONTABS) {
        let system = !file.starts_with(CRONTABS);
        lines().filter_map(|l| Some((l.to_string(), parse_cron_line(l, system)?.2))).collect()
    } else if let Some(found) = crate::modules::persistence::hook_file_commands(file, text) {
        // ifupdown's up lines, ssh's ProxyCommand, wg-quick's PostUp, OpenVPN's up, rsyslog's omprog
        found
    } else if SCRIPT_PLACES.iter().any(|place| file.starts_with(place))
        || OWN_SCRIPTS.contains(&name)
        || crate::modules::common::is_home_shell_file(file)
        // (not /etc/environment: it holds settings, not commands)
        || crate::modules::common::SYSTEM_SHELL_FILES.iter().any(|f| *f == file && !f.ends_with("/environment"))
        || ["/.config/plasma-workspace/", "/.config/autostart-scripts/"].iter().any(|d| file.contains(d))
    {
        // an alias runs nothing until someone types it
        lines().filter(|l| !l.starts_with("alias ")).map(|l| (l.to_string(), l.to_string())).collect()
    } else {
        Vec::new()
    }
}

/// A command with the braces of its variables (`${NAME}`, `${NAME:-x}`) left out: they group no
/// commands, so what follows such a variable is no command of its own.
fn without_variable_braces(command: &str) -> String {
    let (mut out, mut depth, mut chars) = (String::new(), 0usize, command.chars().peekable());
    while let Some(c) = chars.next() {
        match c {
            '$' if chars.peek() == Some(&'{') => {
                chars.next();
                depth += 1;
                out.push('$');
            }
            '}' if depth > 0 => depth -= 1,
            c => out.push(c),
        }
    }
    out
}

/// Commands that run a program named later in the line.
const HANDS_ON: [&str; 6] = ["timeout", "sudo", "flock", "stdbuf", "start-stop-daemon", "runuser"];

/// A program or script that a command runs.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(super) struct Ran {
    /// As the command writes it.
    pub word: String,
    /// The language of the interpreter that the command gives it to: `sh /opt/x.js` is a shell script.
    pub by: Option<Language>,
    /// The user the command changes to first: `sudo -u anna /opt/x`.
    pub user: Option<String>,
}

/// The programs a command runs: its first word, and those after separators and wrappers.
pub(super) fn run_by(command: &str) -> Vec<String> {
    runs(command).into_iter().map(|ran| ran.word).collect()
}

/// [`run_by`], with how each is run.
pub(super) fn runs(command: &str) -> Vec<Ran> {
    let mut run = given_to(command);
    let others = crate::modules::common::words_of_other_users(command);
    if !others.is_empty() {
        for ran in &mut run {
            ran.user = others.get(&ran.word).cloned();
        }
    }
    run
}

/// The programs a command runs, with the interpreter each is given to.
fn given_to(command: &str) -> Vec<Ran> {
    let mut spaced = format!(" {} ", without_variable_braces(command));
    for separator in [";", "&", "|", "(", ")", "{", "}"] {
        spaced = spaced.replace(separator, " ; ");
    }
    for keyword in [" then ", " do ", " else "] {
        spaced = spaced.replace(keyword, " ; ");
    }
    let interpreter = |name: &str| if name == "." || name == "source" { Some(Language::Shell) } else { named(name) };
    let mut run: Vec<Ran> = started_words(&spaced)
        .into_iter()
        .map(|(word, by)| Ran { word, by: by.as_deref().and_then(interpreter), user: None })
        .collect();
    let words = split_quoted(&spaced);
    if words.iter().any(|w| HANDS_ON.contains(&basename(w))) {
        // the word before it, past that one's options: `timeout 60 sh -e /opt/x`
        let mut by = None;
        for word in &words {
            if word.starts_with('/') {
                run.push(Ran { word: word.clone(), by, user: None });
            }
            if !word.starts_with('-') {
                by = named(basename(word));
            }
        }
    }
    // how init scripts name their program
    let daemon = |w: &String| Some(Ran { word: w.strip_prefix("DAEMON=")?.to_string(), by: None, user: None });
    run.extend(words.iter().filter_map(daemon));
    // sh -c '/path --option'
    for pair in words.windows(2).filter(|pair| pair[0] == "-c" && pair[1].trim().contains(' ')) {
        run.extend(given_to(&pair[1]));
    }
    run
}

/// Where cron looks for a program that is named without a path, unless the file sets `PATH=`.
const CRON_PATH: &str = "/usr/bin:/bin";
/// Where systemd looks for one, unless the unit sets `ExecSearchPath=`.
const SYSTEMD_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin";
/// Where a shell file, an autostart entry or anything else looks.
const SHELL_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// How many folders of a `PATH=` are looked in, and how many programs one starter file is linked to.
/// Both can be set by any user, and each name is looked for in each folder.
const PATH_FOLDERS: usize = 50;
pub(super) const PROGRAMS_PER_FILE: usize = 1000;

/// The folders a word without a `/` is looked for in when `file` starts it, by line: cron's
/// `PATH=` set above the line in the same file (else Debian's), a unit's `ExecSearchPath=` (else
/// systemd's fixed list), the usual list for the rest. The file is read once for all its lines.
pub(super) struct SearchPaths<'a> {
    /// The path where the file sets none (above a line).
    first: String,
    /// For a cron table: each line where it stands first, and the path set above it.
    by_line: HashMap<&'a str, usize>,
    paths: Vec<String>,
}

impl<'a> SearchPaths<'a> {
    pub fn of(file: &str, text: &'a str) -> Self {
        let name = basename(file);
        let (mut by_line, mut paths) = (HashMap::new(), Vec::new());
        let first = if file == "/etc/crontab" || file.starts_with("/etc/cron.d/") || file.starts_with(CRONTABS) {
            for line in text.lines().map(str::trim) {
                by_line.entry(line).or_insert(paths.len());
                if let Some((variable, value)) = persistence::cron_variable(line) {
                    if variable == "PATH" {
                        paths.push(value);
                    }
                }
            }
            CRON_PATH.to_string()
        } else if file.contains("/systemd/") && (is_any_unit(name) || name.ends_with(".conf")) {
            let set: Vec<String> = parse_systemd_unit(text)
                .into_iter()
                .filter(|(_, key, _)| key == "ExecSearchPath")
                .flat_map(|(_, _, value)| {
                    value.split([':', ' ']).filter(|d| !d.is_empty()).map(str::to_string).collect::<Vec<_>>()
                })
                .collect();
            if set.is_empty() {
                SYSTEMD_PATH.to_string()
            } else {
                set.join(":")
            }
        } else {
            SHELL_PATH.to_string()
        };
        SearchPaths { first, by_line, paths }
    }

    /// The folders for what `line` starts (a line that is not in the file: the last path set).
    pub fn at(&self, line: &str) -> &str {
        let set_above = self.by_line.get(line).copied().unwrap_or(self.paths.len());
        set_above.checked_sub(1).map_or(self.first.as_str(), |at| self.paths[at].as_str())
    }
}

/// Is this a command word to look for in the folders of a path: a plain name, not a shell word?
pub(super) fn bare_name(word: &str) -> Option<&str> {
    // the shell's keywords and the commands that are part of it: none of them is a file to look for
    const SHELL_WORDS: &[&str] = &[
        "cd", "echo", "test", "[", "[[", "exit", "export", "set", "unset", "true", "false", "if", "then", "elif",
        "else", "fi", "do", "done", "for", "while", "until", "case", "esac", "in", "select", "function", "time",
        "exec", "eval", "command", "type", "read", "return", "shift", "source", "alias", "unalias", "local",
        "readonly", "declare", "typeset", "trap", "wait", "umask", "ulimit", "getopts", "break", "continue", "let",
        "hash", "builtin", "pushd", "popd", "pwd", "printf", "kill", "fg", "bg", "jobs",
    ];
    (!word.is_empty()
        && !word.contains('/')
        && word.chars().all(|c| c.is_ascii_alphanumeric() || "_.+-".contains(c))
        && !word.starts_with(['-', '.'])
        && !SHELL_WORDS.contains(&word))
    .then_some(word)
}

/// The functions that a shell script defines for itself (`has_option() {`, `function errormsg {`):
/// what the script calls by these names is no program to look for.
pub fn defined_functions(text: &str) -> BTreeSet<String> {
    let mut defined = BTreeSet::new();
    for line in text.lines().map(str::trim) {
        let after_keyword = line.strip_prefix("function ").map(str::trim_start);
        let name = match after_keyword {
            Some(rest) => rest.split(|c: char| c.is_whitespace() || c == '(' || c == '{').next(),
            // `name() {`, `name () {`
            None => {
                line.split_once('(').filter(|(_, rest)| rest.trim_start().starts_with(')')).map(|(name, _)| name.trim())
            }
        };
        if let Some(name) =
            name.filter(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_alphanumeric() || "_.-:".contains(c)))
        {
            defined.insert(name.to_string());
        }
    }
    defined
}

/// The first executable file with this name in the folders of `path`, looked for as the system
/// would, inside the root that is scanned.
pub(super) fn found_in(ctx: &ScanCtx, name: &str, path: &str) -> Option<String> {
    path.split(':')
        .filter(|folder| folder.starts_with('/'))
        .take(PATH_FOLDERS)
        .map(|folder| format!("{}/{name}", folder.trim_end_matches('/')))
        .find(|file| ctx.sys.metadata(file).is_ok_and(|m| m.is_file() && crate::perms::executable(m.mode())))
}

/// The path a command word refers to.
pub(super) fn written_out(word: &str, home: Option<&str>, file: &str) -> Option<String> {
    let in_home = ["~/", "$HOME/", "${HOME}/", "%h/"]
        .iter()
        .find_map(|start| word.strip_prefix(start))
        .or_else(|| word.strip_prefix("./").filter(|_| file.starts_with(CRONTABS)));
    match (in_home, home) {
        (Some(rest), Some(home)) => Some(format!("{home}/{rest}")),
        _ => word.starts_with('/').then(|| word.to_string()),
    }
}

/// The final target of the links that start at `path`.
pub(super) fn followed(ctx: &ScanCtx, path: &str) -> String {
    let mut at = crate::pkgverify::tidy(path);
    for _ in 0..8 {
        let Some(target) = ctx.sys.read_link(&at) else { break };
        at = crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&at, &target));
    }
    at
}

/// How a file starts a program.
pub(super) struct Start {
    /// The line that starts it, shared by all the programs that line starts.
    pub line: Rc<str>,
    /// The home folder the file refers to.
    pub home: Option<String>,
    /// The program as the line writes it.
    pub written: String,
    /// What it is given to, in each of the ways the file starts it.
    pub by: Vec<Option<Language>>,
    /// The lines that start it as root, one for each thing it is given to.
    pub as_root: Vec<(Rc<str>, Option<Language>)>,
}

/// What the files that start things start: (file, program) -> how.
pub(super) type Starts = BTreeMap<(String, String), Start>;

/// The subject of a finding for a line of a starter file. A line of many thousand bytes is known by
/// its beginning and a fingerprint of the whole.
pub(super) fn line_subject(file: &str, line: &str) -> String {
    if line.len() <= 4096 {
        return format!("{file}: {line}");
    }
    format!("{file}: {}", crate::display::clip_id(line, 300))
}

/// Whatever automatically starts a compiled program (or a Java archive) of no package is High, with or without a
/// baseline: the findings about it are raised, and where there is none, one is created. A script
/// it starts is judged by its content ([`super::scripts::raise_started_scripts`]).
pub fn raise_unpackaged_starts(ctx: &ScanCtx, col: &mut Collector) {
    let starts = gather_starts(ctx, col);
    raise_compiled_starts(ctx, col, &starts);
    super::scripts::raise_started_scripts(ctx, col, &starts);
    super::root_starts::raise_changeable_root_starts(ctx, col, &starts);
}

/// The programs that the recorded starter files start, and a note of the names not found.
fn gather_starts(ctx: &ScanCtx, col: &mut Collector) -> Starts {
    let mut starts: Starts = BTreeMap::new();
    // names no folder of their path has
    let mut missing: BTreeSet<(String, String)> = BTreeSet::new();
    // files that name more programs than are linked
    let mut crowded: BTreeSet<String> = BTreeSet::new();
    for file in col.inventory.persistence_files.keys() {
        let Ok(text) = ctx.sys.read_string_max(file, STARTER_BYTES) else { continue };
        let defined = defined_functions(&text);
        let system_table = file == "/etc/crontab" || file.starts_with("/etc/cron.d/");
        let paths = SearchPaths::of(file, &text);
        let runner = Runner::of(ctx, file, &text);
        let mut linked = BTreeSet::new();
        'file: for (line, command) in commands(file, &text) {
            if crate::deadline::passed() {
                break;
            }
            let path = paths.at(&line);
            let line: Rc<str> = line.into();
            let user = system_table.then(|| parse_cron_line(&line, true).and_then(|c| c.1)).flatten();
            let home = home_for(ctx, file, user.as_deref());
            let root = runner.is_root(ctx, &line);
            for ran in runs(&command) {
                let root = root && ran.user.as_deref().is_none_or(|user| is_root(ctx, user));
                let start = (home.clone(), ran.clone(), root);
                if linked.contains(&start) {
                    continue;
                }
                if linked.len() == PROGRAMS_PER_FILE {
                    crowded.insert(file.clone());
                    break 'file;
                }
                linked.insert(start);
                let Ran { word, by, .. } = ran;
                let program = match written_out(&word, home.as_deref(), file) {
                    Some(program) => program,
                    // a name without a path: found where the way it is started looks for it, or not
                    // linked at all (a guess would link the wrong file)
                    None => match bare_name(&word).filter(|name| !defined.contains(*name)) {
                        Some(name) => match found_in(ctx, name, path) {
                            Some(found) => found,
                            None => {
                                missing.insert((file.clone(), name.to_string()));
                                continue;
                            }
                        },
                        None => continue,
                    },
                };
                let start = starts.entry((file.clone(), program)).or_insert_with(|| Start {
                    line: line.clone(),
                    home: home.clone(),
                    written: word.clone(),
                    by: Vec::new(),
                    as_root: Vec::new(),
                });
                if !start.by.contains(&by) {
                    start.by.push(by);
                }
                if root && !start.as_root.iter().any(|(_, given_to)| *given_to == by) {
                    start.as_root.push((line.clone(), by));
                }
            }
        }
    }
    if !crowded.is_empty() {
        let shown: Vec<&str> = crowded.iter().take(8).map(String::as_str).collect();
        col.gap(format!(
            "{} file(s) that start things name more than {PROGRAMS_PER_FILE} programs; the rest were not linked: {}{}",
            crowded.len(),
            shown.join(", "),
            if crowded.len() > shown.len() { ", …" } else { "" }
        ));
    }
    if !missing.is_empty() {
        let shown: Vec<String> = missing.iter().take(8).map(|(file, name)| format!("{name} (in {file})")).collect();
        col.note(format!(
            "{} program name(s) in files that start things were not found in the folders they are looked for in, so what they start was not linked: {}{}",
            missing.len(),
            shown.join(", "),
            if missing.len() > shown.len() { ", …" } else { "" }
        ));
    }
    starts
}

/// [`raise_unpackaged_starts`] for the compiled programs.
fn raise_compiled_starts(ctx: &ScanCtx, col: &mut Collector, starts: &Starts) {
    let own = crate::procinfo::own_exe(ctx.sys);
    let targets: BTreeMap<&str, String> =
        starts.keys().map(|(_, program)| (program.as_str(), followed(ctx, program))).collect();
    let paths: BTreeSet<String> = targets.values().cloned().collect();
    // compiled programs only: a user's own script is judged by its content; an AppImage is an
    // application a user keeps wherever they downloaded it
    let compiled: BTreeSet<String> = unpackaged(ctx, &paths.into_iter().collect::<Vec<_>>())
        .into_iter()
        .filter(|path| own.as_deref() != Some(path.as_str()) && !path.to_ascii_lowercase().ends_with(".appimage"))
        .filter(|path| {
            ctx.sys.open(path).is_ok_and(|file| {
                programs::starts_as(&file).0 || path.ends_with(".jar") && programs::is_java_archive(&file)
            })
        })
        .collect();
    let mut made = Vec::new();
    for ((file, program), Start { line, home, written, .. }) in starts {
        let Some(target) = targets.get(program.as_str()).filter(|t| compiled.contains(*t)) else { continue };
        let facts = programs::at(ctx.sys, target);
        let content = facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into());
        let subject = format!(
            "{program} {}",
            facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into())
        );
        let poses = if among_packaged_programs(target) {
            "\nit lies among the system's own programs, where only packages put them, so that it looks like part of the system"
        } else {
            ""
        };
        let mut ways = forms(program, home.as_deref(), file);
        // the file may write it without a path
        ways.push(written.clone());
        let about_it: Vec<usize> = (0..col.findings.len())
            .filter(|&at| {
                let f = &col.findings[at];
                [persistence::MODULE, desktop_session::MODULE].contains(&f.module.as_str())
                    && !f.rule.starts_with("PERS-UNOWNED")
                    && f.rule != STARTS_UNOWNED
                    && f.evidence.contains(file.as_str())
                    && ways.iter().any(|way| names(&f.evidence, way))
            })
            .collect();
        for &at in &about_it {
            let f = &mut col.findings[at];
            f.severity = f.severity.max(Severity::High);
            f.evidence.push_str(&format!(
                "\n{file} starts a program that no package installed: {program} ({content}){poses}"
            ));
            f.add_subjects([&subject]);
        }
        if about_it.is_empty() {
            made.push(
                Finding::new(Severity::High, persistence::MODULE, STARTS_UNOWNED, format!("{file} starts a program that no package installed: {program}"))
                    .path(file)
.evidence(format!("{file}: {}\nthe program: {content}{poses}", clip(line, 300)))
                    .about([line_subject(file, line), subject])
                    .description("Something starts this program by itself, and no package installed it. Programs you install by hand are started like this; so is malware that wants to survive a restart. Check that you know both the line and the program, and look the hash up on VirusTotal or MalwareBazaar if not.")
                    .verify(Verify::cmd("cat").arg(file))
                    .verify(Verify::cmd("sha256sum").arg(program))
                    .verify(Verify::cmd("dpkg -S").arg(target)),
            );
        }
    }
    col.findings.extend(made);
}

/// The programs an `@reboot` line of this crontab starts, with full paths.
fn reboot_programs(ctx: &ScanCtx, file: &str, line: &str) -> Vec<String> {
    let system = !file.starts_with(CRONTABS);
    let Some((_, user, command)) = parse_cron_line(line, system) else { return Vec::new() };
    let home = home_for(ctx, file, user.as_deref());
    let text = ctx.sys.read_string_max(file, STARTER_BYTES).unwrap_or_default();
    let defined = defined_functions(&text);
    let paths = SearchPaths::of(file, &text);
    program_words(&command)
        .iter()
        .filter_map(|word| {
            written_out(word, home.as_deref(), file).or_else(|| {
                let name = bare_name(word).filter(|name| !defined.contains(*name))?;
                found_in(ctx, name, paths.at(line))
            })
        })
        .collect()
}

/// An `@reboot` job that starts a compiled program of no package, in a place users can write to,
/// added or changed after the baseline was made, is reported (High).
pub fn raise_new_reboot_jobs(ctx: &ScanCtx, col: &mut Collector, baseline_made: SystemTime) {
    let since = baseline_made.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(i64::MAX);
    for at in 0..col.findings.len() {
        if col.findings[at].rule != "PERS-CRON-REBOOT" {
            continue;
        }
        let Some((file, line)) = col.findings[at]
            .evidence
            .lines()
            .next()
            .and_then(|l| l.split_once(": "))
            .map(|(f, l)| (f.to_string(), l.to_string()))
        else {
            continue;
        };
        let candidates: Vec<String> =
            reboot_programs(ctx, &file, &line).into_iter().filter(|p| in_writable_place(p)).collect();
        for program in unpackaged(ctx, &candidates) {
            // the time of the last change to the file or its permissions, which cannot be set back
            // without setting the clock back
            let Ok(meta) = ctx.sys.metadata(&program) else { continue };
            if !meta.is_file() || meta.ctime() <= since {
                continue;
            }
            // compiled programs only: users write and change their own scripts
            if !ctx.sys.open(&program).is_ok_and(|file| programs::starts_as(&file).0) {
                continue;
            }
            let changed = u64::try_from(meta.ctime())
                .map(|secs| clock::stamp(UNIX_EPOCH + std::time::Duration::from_secs(secs)))
                .unwrap_or_default();
            let facts = programs::at(ctx.sys, &program);
            let content = facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into());
            let finding = &mut col.findings[at];
            finding.severity = Severity::High;
            finding
                .evidence
                .push_str(&format!("\n{program} came or changed after the baseline ({changed}): {content}"));
            finding.add_subjects([format!(
                "{program} {}",
                facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into())
            )]);
            finding.description.push_str(" The program it starts belongs to no package, lies where a user can write, and is newer than the baseline.");
        }
    }
}
