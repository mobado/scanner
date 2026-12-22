//! Shared XDG standards: autostart entries, session scripts and display manager hooks.

use super::MODULE;
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, analyze_user_command, capped, clip, max_severity, program_words, reasons, risky_home_place,
    CmdIssue,
};
use crate::modules::desktop_file;
use crate::modules::persistence::record;
use crate::modules::persistence::rules::{check_system_scripts, files_at, script_issues, session_finding};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use std::collections::{HashMap, HashSet};

/// Folders and files with scripts that run when a graphical session or the login screen starts.
const SESSION_DIRS: [&str; 9] = [
    "/etc/X11/Xsession.d",
    "/etc/X11/xinit/xinitrc.d",
    "/etc/gdm3/Init",
    "/etc/gdm3/PostLogin",
    "/etc/gdm3/PreSession",
    "/etc/gdm3/PostSession",
    "/etc/sddm",
    "/etc/X11/xinit/xinitrc",
    "/etc/X11/Xsession",
];

/// The same in a home folder.
const HOME_SESSION: [&str; 8] = [
    ".config/plasma-workspace/env",
    ".config/plasma-workspace/shutdown",
    ".config/autostart-scripts",
    ".config/xfce4/xinitrc",
    ".xinitrc",
    ".xsession",
    ".xsessionrc",
    ".xprofile",
];

/// The settings of LightDM, SDDM and GDM whose value is a command the login screen runs.
const DM_KEYS: [&str; 16] = [
    // LightDM
    "greeter-setup-script",
    "session-setup-script",
    "session-cleanup-script",
    "display-setup-script",
    "display-stopped-script",
    "xserver-command",
    "session-wrapper",
    "greeter-wrapper",
    // SDDM
    "DisplayCommand",
    "DisplayStopCommand",
    "SessionCommand",
    "EnterCommand",
    "ServerPath",
    "CompositorCommand",
    "HaltCommand",
    "RebootCommand",
];

/// greetd's sections whose `command` it starts: the login screen, and the session it logs in to by
/// itself.
const GREETD_SECTIONS: [&str; 2] = ["default_session", "initial_session"];

/// The commands a display manager's file names: (line number, line, command). greetd's TOML file
/// has them as `command = "..."` in [`GREETD_SECTIONS`]; the others as `key=value`.
fn dm_commands(path: &str, text: &str) -> Vec<(usize, String, String)> {
    let mut out = Vec::new();
    let mut section = String::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        let (key, value) = (key.trim(), value.trim());
        let command = if path.starts_with("/etc/greetd/") {
            if key != "command" || !GREETD_SECTIONS.contains(&section.as_str()) {
                continue;
            }
            let quoted = |q: char| value.strip_prefix(q).and_then(|v| v.rfind(q).map(|end| &v[..end]));
            quoted('"').or_else(|| quoted('\'')).unwrap_or(value)
        } else if DM_KEYS.contains(&key) {
            value
        } else {
            continue;
        };
        if !command.is_empty() {
            out.push((i + 1, line.to_string(), command.to_string()));
        }
    }
    out
}

const SYSTEM_PREFIXES: [&str; 6] = ["/usr/", "/bin/", "/sbin/", "/opt/", "/snap/", "/var/lib/flatpak/"];

fn check_session_scripts(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)], has_dpkg: bool) {
    check_system_scripts(ctx, col, &SESSION_DIRS, has_dpkg);
    for (user, _, home) in homes {
        for place in HOME_SESSION {
            for path in files_at(ctx, &format!("{home}/{place}")) {
                let Ok(text) = ctx.sys.read_string(&path) else { continue };
                record(ctx, col, &path);
                let (issues, lines) = script_issues(ctx, &text, true);
                if let Some(severity) = max_severity(&issues) {
                    col.push(session_finding(
                        severity,
                        format!("Suspicious command in a session script: {path}"),
                        format!("{path}\n{}", clip(&lines.join("\n"), 600)),
                        format!(
                            "The script runs when {user}'s desktop session starts or ends. Suspicious: {}.",
                            reasons(&issues)
                        ),
                        &path,
                    ));
                } else {
                    col.push(session_finding(
                        Severity::Low,
                        format!("Own script that runs with the desktop session: {path}"),
                        path.clone(),
                        format!(
                            "The script runs when {user}'s desktop session starts or ends. Check that you know it."
                        ),
                        &path,
                    ));
                }
            }
        }
    }
}

fn check_display_manager(ctx: &ScanCtx, col: &mut Collector) {
    let mut files: Vec<String> =
        ["/etc/lightdm/lightdm.conf", "/etc/sddm.conf", "/etc/gdm3/daemon.conf", "/etc/greetd/config.toml"]
            .map(String::from)
            .to_vec();
    // the packages' own folders too, as the display managers read them (as `session::check_autologin`
    // does); only the files in /etc are recorded
    for dir in [
        "/usr/lib/sddm/sddm.conf.d",
        "/etc/sddm.conf.d",
        "/usr/share/lightdm/lightdm.conf.d",
        "/etc/lightdm/lightdm.conf.d",
    ] {
        files.extend(ctx.sys.dir_names(dir).into_iter().map(|n| format!("{dir}/{n}")));
    }
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if path.starts_with("/etc/") {
            record(ctx, col, &path);
        }
        for (lineno, line, value) in dm_commands(&path, &text) {
            let (i, value) = (lineno - 1, value.as_str());
            let issues: Vec<CmdIssue> = analyze_command(value, ctx.cfg);
            let program = value.split_whitespace().next().unwrap_or("");
            // a bare name (`X`, `kwin_wayland`) is looked up where the display manager finds it
            let installed = !program.contains('/')
                && ["/usr/bin", "/usr/sbin", "/bin", "/sbin"].iter().any(|d| ctx.sys.exists(format!("{d}/{program}")));
            let usual = installed || ["/usr/", "/etc/X11/", "/etc/sddm/"].iter().any(|d| program.starts_with(d));
            let severity = match max_severity(&issues) {
                Some(s) if s >= Severity::High => s,
                _ if !usual => Severity::Medium,
                _ => continue,
            };
            col.push(
                Finding::new(severity, MODULE, "PERS-DM-SCRIPT", format!("The login screen runs a script: {path}"))
                    .path(&path)
.evidence(format!("{path}:{}: {}", i + 1, clip(line.trim(), 300)))
                    .about([format!("{path}: {}", line.trim())])
                    .description("The display manager runs this command, often as root, every time the login screen starts or someone logs in. An unusual program here is a way to survive reboots.")
                    .verify(Verify::cmd("cat").arg(&path))
                    .verify(Verify::cmd("ls -l").arg(program)),
            );
        }
    }
}

/// The `Exec` that runs, and whether the entry is disabled, from the `[Desktop Entry]` group (read
/// as [`desktop_file`] reads it). The other `Exec` lines of the file are judged too, see
/// [`other_execs`].
fn desktop_entry(text: &str) -> (Option<String>, bool) {
    (desktop_file::effective_exec(text), desktop_file::is_hidden(text))
}

/// The `Exec` values of the file besides the one that runs: another line that a reader of the
/// file may take, or an action of the entry. Each is judged like the one that runs.
fn other_execs(text: &str) -> Vec<String> {
    let effective = desktop_file::effective_exec(text);
    let mut all = desktop_file::exec_values(text);
    // the one that runs is judged on its own; take it out once
    if let Some(at) = effective.as_ref().and_then(|e| all.iter().rposition(|v| v == e)) {
        all.remove(at);
    }
    all
}

/// Of these `Exec` values, the one whose command is the most suspicious (the first of equals).
fn worst_exec(ctx: &ScanCtx, execs: impl Iterator<Item = String>) -> String {
    let mut best: Option<(Option<Severity>, String)> = None;
    for exec in execs {
        let level = max_severity(&analyze_user_command(&exec, ctx.cfg));
        if best.as_ref().is_none_or(|(b, _)| level > *b) {
            best = Some((level, exec));
        }
    }
    best.map(|(_, e)| e).unwrap_or_default()
}

/// Does the command start an installed program (and not a script of its own)?
fn starts_installed_program(ctx: &ScanCtx, exec: &str) -> bool {
    let words = program_words(exec);
    words.iter().all(|w| {
        if w.starts_with('/') {
            SYSTEM_PREFIXES.iter().any(|d| w.starts_with(d))
        } else {
            // a bare name is looked up in the system folders
            ["/usr/bin", "/usr/sbin", "/bin", "/usr/games"].iter().any(|d| ctx.sys.exists(format!("{d}/{w}")))
        }
    }) && !words.is_empty()
}

/// Folders whose entries start for every user.
const SYSTEM_AUTOSTART: [&str; 4] =
    ["/etc/xdg/autostart", "/usr/share/autostart", "/usr/share/gnome/autostart", "/usr/local/share/autostart"];

/// The file a program word refers to, following links; `None` when there is no such program.
fn program_file(ctx: &ScanCtx, word: &str) -> Option<String> {
    let mut path = if word.starts_with('/') {
        word.to_string()
    } else {
        ["/usr/local/bin", "/usr/bin", "/usr/sbin", "/bin", "/usr/games"]
            .iter()
            .map(|d| format!("{d}/{word}"))
            .find(|p| ctx.sys.exists(p))?
    };
    for _ in 0..8 {
        let Some(target) = ctx.sys.read_link(&path) else { break };
        path = ctx.sys.resolve_link_target(&path, &target);
    }
    // "dir/../x" would not match a package's file list
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    let path = format!("/{}", parts.join("/"));
    ctx.sys.exists(&path).then_some(path)
}

struct Entry {
    path: String,
    exec: String,
    in_home: bool,
    /// Programs in system folders that the command starts.
    programs: Vec<String>,
}

/// The entries that start programs at a desktop login. Without a desktop only users' own entries
/// are read, and only suspicious ones are reported: nothing runs them there, but a dropped program
/// writes one anyway, and the baseline records each.
pub(super) fn check_autostart(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)], desktop: bool) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let system: &[&str] = if desktop { &SYSTEM_AUTOSTART } else { &[] };
    let mut dirs: Vec<(String, bool)> = system.iter().map(|d| (d.to_string(), false)).collect();
    for (_, _, home) in homes {
        dirs.push((format!("{home}/.config/autostart"), true));
    }
    let mut seen = HashSet::new();
    let mut entries = Vec::new();
    // file name -> program of the system-wide entry with that name
    let mut system_programs: HashMap<String, String> = HashMap::new();
    for (dir, in_home) in dirs {
        for name in ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(".desktop")) {
            let path = format!("{dir}/{name}");
            if !seen.insert(path.clone()) {
                continue;
            }
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            let (Some(exec), hidden) = desktop_entry(&text) else { continue };
            // every other Exec of the file is judged as well (the last one in the entry runs)
            if !hidden {
                for extra in other_execs(&text) {
                    let programs = program_words(&extra)
                        .iter()
                        .filter_map(|w| program_file(ctx, w))
                        .filter(|p| ["/usr/", "/bin/", "/sbin/", "/opt/"].iter().any(|d| p.starts_with(d)))
                        .collect();
                    entries.push(Entry { path: path.clone(), exec: extra, in_home, programs });
                }
            }
            let words = program_words(&exec);
            if !in_home {
                if let Some(first) = words.first() {
                    system_programs.insert(name.clone(), crate::procinfo::basename(first).to_string());
                }
            }
            if hidden {
                continue;
            }
            let programs = words
                .iter()
                .filter_map(|w| program_file(ctx, w))
                .filter(|p| ["/usr/", "/bin/", "/sbin/", "/opt/"].iter().any(|d| p.starts_with(d)))
                .collect();
            entries.push(Entry { path, exec, in_home, programs });
        }
    }
    let wanted: Vec<String> =
        entries.iter().flat_map(|e| std::iter::once(e.path.clone()).chain(e.programs.iter().cloned())).collect();
    let owned = owned_paths(ctx.sys, &wanted);
    for Entry { path, exec, in_home, programs } in entries {
        // what a package installed system-wide is checked against its package, not here
        let packaged = !in_home && owned.contains(&path);
        let issues = if in_home { analyze_user_command(&exec, ctx.cfg) } else { analyze_command(&exec, ctx.cfg) };
        let unknown: Vec<&String> = programs.iter().filter(|p| has_dpkg && !owned.contains(*p)).collect();
        let name = crate::procinfo::basename(&path).to_string();
        let first = program_words(&exec).first().map(|w| crate::procinfo::basename(w).to_string()).unwrap_or_default();
        let replaced = system_programs.get(&name).filter(|p| in_home && **p != first);
        let mut evidence = format!("{path}\nExec={}", clip(&exec, 400));
        let (severity, title, description) = match max_severity(&issues) {
            Some(severity) if severity >= Severity::Medium && (in_home || severity >= Severity::High) => (
                severity,
                format!("Suspicious autostart entry: {path}"),
                format!("The program starts automatically when a user logs in to the desktop. Suspicious: {}.{}", reasons(&issues), if desktop { "" } else { " This machine has no graphical desktop to run it: check what put the file there." }),
            ),
            _ if !desktop => continue,
            _ if !packaged && !unknown.is_empty() => {
                evidence.push_str(&format!("\nno package installed: {}", unknown.iter().map(|p| p.as_str()).collect::<Vec<_>>().join(", ")));
                (
                    Severity::Medium,
                    format!("Autostart runs a program that no package installed: {name}"),
                    "At every desktop login this runs a program from a system folder that apt did not put there. Software installed by hand looks like this; so does a planted program.".to_string(),
                )
            }
            _ if replaced.is_some() => {
                evidence.push_str(&format!("\nthe system-wide entry of the same name starts {}", replaced.map(String::as_str).unwrap_or("?")));
                (
                    Severity::Medium,
                    format!("Autostart entry replaces a system entry: {name}"),
                    "A file in the home folder takes the place of a system autostart entry with the same name and starts something else. Check that you changed it.".to_string(),
                )
            }
            _ if in_home && starts_installed_program(ctx, &exec) => (
                Severity::Low,
                format!("Autostart entry in a home directory: {name}"),
                "An installed program starts when the user logs in to the desktop. Usually normal; check that you know it.".to_string(),
            ),
            _ if in_home => (
                Severity::Medium,
                format!("Autostart runs a script or program of its own: {name}"),
                "At every desktop login this runs something that is not an installed program (a file in a home folder, a command line, or a program that is not found). Check that you set it up.".to_string(),
            ),
            _ if has_dpkg && !packaged => (
                Severity::Medium,
                format!("Autostart entry for all users that no package installed: {name}"),
                "This starts for every user who logs in to the desktop and did not come with a package. Check that an administrator added it.".to_string(),
            ),
            _ => continue,
        };
        let about = [format!("{path}: Exec={}", crate::modules::common::clip_id(&exec, 400))];
        col.push(
            Finding::new(severity, MODULE, "PERS-AUTOSTART", title)
                .path(&path)
                .about(about)
                .evidence(evidence)
                .description(description)
                .verify(Verify::cmd("cat").arg(&path)),
        );
    }
}

/// Menu entries in a user's own folder: they can replace an installed program's entry, so that
/// clicking the usual icon starts something else.
pub(super) fn check_user_launchers(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    for (_, _, home) in homes {
        let dir = format!("{home}/.local/share/applications");
        for name in
            capped(ctx.sys, ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(".desktop")), 500, dir.as_str())
        {
            let path = format!("{dir}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            let (Some(effective), hidden) = desktop_entry(&text) else { continue };
            if hidden {
                continue;
            }
            // the Exec with the worst command among all of the file's is the one shown and judged
            let exec = worst_exec(ctx, std::iter::once(effective).chain(other_execs(&text)));
            let issues: Vec<CmdIssue> =
                analyze_user_command(&exec, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
            let words = program_words(&exec);
            let odd: Vec<&String> =
                words.iter().filter(|w| w.starts_with('/') && risky_home_place(w, ctx.cfg).is_some()).collect();
            let first = words.first().map(|w| crate::procinfo::basename(w).to_string()).unwrap_or_default();
            let usual = ctx
                .sys
                .read_string(format!("/usr/share/applications/{name}"))
                .ok()
                .and_then(|t| desktop_entry(&t).0)
                .and_then(|e| program_words(&e).first().map(|w| crate::procinfo::basename(w).to_string()));
            let mut evidence = format!("{path}\nExec={}", clip(&exec, 400));
            let (severity, title) = if let Some(severity) = max_severity(&issues) {
                evidence.push_str(&format!("\n{}", reasons(&issues)));
                (severity, format!("Menu entry with a suspicious command: {name}"))
            } else if !odd.is_empty() {
                (
                    Severity::Medium,
                    format!("Menu entry starts something from a hidden, cache or download folder: {name}"),
                )
            } else if let Some(usual) = usual.filter(|u| *u != first && !starts_installed_program(ctx, &exec)) {
                evidence.push_str(&format!("\nthe installed entry of the same name starts {usual}"));
                (Severity::Medium, format!("Menu entry replaces an installed program: {name}"))
            } else {
                continue;
            };
            col.push(
                Finding::new(severity, MODULE, "PERS-LAUNCHER", title)
                    .path(&path)
                    .about([format!("{path}: Exec={}", crate::modules::common::clip_id(&exec, 400))])
                    .evidence(evidence)
                    .description("This file in your own folder decides what starts when you click the entry or open a file with it. Programs you installed by hand add such entries; so can malware.")
                    .verify(Verify::cmd("cat").arg(&path)),
            );
        }
    }
}

/// File and link types where a planted handler would see or run the most.
const SENSITIVE_TYPES: [&str; 12] = [
    "x-scheme-handler/http",
    "x-scheme-handler/https",
    "x-scheme-handler/mailto",
    "x-scheme-handler/file",
    "x-scheme-handler/ssh",
    "x-scheme-handler/ftp",
    "x-scheme-handler/terminal",
    "text/html",
    "application/pdf",
    "inode/directory",
    "text/plain",
    "application/x-shellscript",
];

/// (type, desktop file) pairs of the defaults and added associations in a `mimeapps.list`.
pub fn mime_handlers(text: &str) -> Vec<(String, String)> {
    let mut wanted = false;
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with('[') {
            wanted = line == "[Default Applications]" || line == "[Added Associations]";
        } else if let Some((kind, apps)) = line.split_once('=').filter(|_| wanted) {
            out.extend(
                apps.split(';')
                    .map(str::trim)
                    .filter(|a| !a.is_empty())
                    .map(|a| (kind.trim().to_string(), a.to_string())),
            );
        }
    }
    out
}

/// Which programs open links and files: a user's own entries that take over common types, and
/// handlers with suspicious commands.
pub(super) fn check_mime_handlers(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let mut lists: Vec<(String, String)> = ["/etc/xdg/mimeapps.list", "/usr/local/share/applications/mimeapps.list"]
        .iter()
        .map(|p| (p.to_string(), String::new()))
        .collect();
    for (_, _, home) in homes {
        let config = format!("{home}/.config");
        // "kde-mimeapps.list" and similar apply to one desktop
        let names = ctx.sys.dir_names(&config).into_iter().filter(|n| n.ends_with("mimeapps.list"));
        lists.extend(names.map(|n| (format!("{config}/{n}"), home.clone())));
        lists.push((format!("{home}/.local/share/applications/mimeapps.list"), home.clone()));
    }
    for (list, home) in lists {
        let Ok(text) = ctx.sys.read_string(&list) else { continue };
        record(ctx, col, &list);
        let mut found: Vec<(Severity, String)> = Vec::new();
        for (kind, app) in mime_handlers(&text) {
            if app.contains('/') {
                continue;
            }
            // the first folder that has the file decides, a user's own before the system's
            let mut places = vec![
                ("/usr/local/share/applications".to_string(), true),
                ("/usr/share/applications".to_string(), false),
            ];
            if !home.is_empty() {
                places.insert(0, (format!("{home}/.local/share/applications"), true));
            }
            let Some((path, own)) =
                places.into_iter().map(|(d, own)| (format!("{d}/{app}"), own)).find(|(p, _)| ctx.sys.exists(p))
            else {
                continue;
            };
            let Some(exec) = ctx.sys.read_string(&path).ok().and_then(|t| {
                let (effective, _) = desktop_entry(&t);
                effective.map(|e| worst_exec(ctx, std::iter::once(e).chain(other_execs(&t))))
            }) else {
                continue;
            };
            let issues: Vec<CmdIssue> =
                analyze_user_command(&exec, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
            let line = format!("{kind} → {path}\n  Exec={}", crate::modules::common::clip_id(&exec, 200));
            if let Some(severity) = max_severity(&issues) {
                found.push((severity, format!("{line}  ← {}", reasons(&issues))));
            } else if own {
                let sensitive = SENSITIVE_TYPES.contains(&kind.as_str());
                found.push((if sensitive { Severity::Medium } else { Severity::Info }, line));
            }
        }
        let Some(severity) = found.iter().map(|f| f.0).max() else { continue };
        found.sort_by_key(|f| std::cmp::Reverse(f.0));
        found.dedup();
        let lines: Vec<String> = found.into_iter().map(|f| f.1).collect();
        col.push(
            Finding::new(severity, MODULE, "PERS-MIME-HANDLER", format!("Own programs open some links or files: {list}"))
                .evidence(format!("{list}\n{}", clip(&lines.join("\n"), 900)))
                .about(lines.iter().map(|line| format!("{list}: {line}")))
                .description("Clicking a link or opening a file of these types starts a program from your own menu entries, not an installed one. Installers add such handlers for sign-in links; a planted one sees every link you open.")
                .verify(Verify::cmd("cat").arg(&list))
                .verify("xdg-mime query default x-scheme-handler/https"),
        );
    }
}

pub(super) fn check_xdg(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    check_autostart(ctx, col, homes, true);
    check_session_scripts(ctx, col, homes, has_dpkg);
    check_display_manager(ctx, col);
}
