//! What file managers run from their own menus: right-click actions and scripts (Dolphin,
//! Nautilus, Nemo, Caja, Thunar, PCManFM-Qt), and the Python extensions that Nautilus, Nemo and
//! Caja load every time they start.

use super::environments::{judge_desktop_command, report_commands};
use super::MODULE;
use crate::finding::{Finding, Severity};
use crate::modules::common::capped;
use crate::modules::persistence::{parse_unit, record};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

type Homes = [(String, u32, String)];

/// Folders of scripts that the right-click menu offers: (folder in a home, what it is).
const SCRIPTS: [(&str, &str); 3] = [
    (".local/share/nautilus/scripts", "A Nautilus script in the right-click menu"),
    (".local/share/nemo/scripts", "A Nemo script in the right-click menu"),
    (".config/caja/scripts", "A Caja script in the right-click menu"),
];

/// Folders of menu actions: (folder in a home, the ending of an action's file, what it is).
/// Other files there are the scripts those actions run.
const ACTIONS: [(&str, &str, &str); 4] = [
    (".local/share/kio/servicemenus", ".desktop", "A Dolphin right-click action"),
    (".local/share/kservices5/ServiceMenus", ".desktop", "A Dolphin right-click action"),
    (".local/share/nemo/actions", ".nemo_action", "A Nemo right-click action"),
    (".local/share/file-manager/actions", ".desktop", "A file manager's right-click action"),
];

/// Folders of Python extensions: (folder in a home, the file manager that loads them).
const EXTENSIONS: [(&str, &str); 3] = [
    (".local/share/nautilus-python/extensions", "Nautilus"),
    (".local/share/nemo-python/extensions", "Nemo"),
    (".local/share/caja-python/extensions", "Caja"),
];

/// Thunar keeps its menu actions in one file.
const THUNAR: &str = ".config/Thunar/uca.xml";

/// The most files looked at in one such folder.
const MOST: usize = 500;

/// Is it a file whose commands run only when somebody chooses them in a menu?
pub fn runs_only_on_request(path: &str) -> bool {
    SCRIPTS
        .iter()
        .map(|s| s.0)
        .chain(ACTIONS.iter().map(|a| a.0))
        .chain([THUNAR])
        .any(|place| path.contains(&format!("/{place}")))
}

/// Is it a Python extension, which runs as soon as its file manager starts?
pub fn is_extension(path: &str) -> bool {
    path.ends_with(".py") && EXTENSIONS.iter().any(|(place, _)| path.contains(&format!("/{place}/")))
}

/// The text inside the quotes of each line that is not a comment: where a Python file names the
/// programs it starts.
pub fn quoted_strings(text: &str) -> Vec<(String, String)> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.starts_with('#'))
        .flat_map(|line| {
            line.split(['\'', '"'])
                .skip(1)
                .step_by(2)
                .filter(|s| !s.trim().is_empty())
                .map(move |s| (line.to_string(), s.to_string()))
        })
        .collect()
}

/// The `<command>` of each action in Thunar's `uca.xml`.
pub fn thunar_commands(text: &str) -> Vec<String> {
    text.split("<command>")
        .skip(1)
        .filter_map(|rest| rest.split_once("</command>"))
        .map(|(command, _)| {
            command
                .replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&")
        })
        .filter(|command| !command.trim().is_empty())
        .collect()
}

/// The commands a script holds, line by line.
fn lines_of(text: &str) -> Vec<String> {
    text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_string).collect()
}

/// The files in a folder and its subfolders (menus can have submenus).
fn files_in(ctx: &ScanCtx, dir: &str) -> Vec<String> {
    if !ctx.sys.may_read(dir) {
        return Vec::new();
    }
    let walk = ctx.sys.walk(&ctx.sys.path(dir)).max_depth(4).filter_map(|e| e.ok()).filter(|e| !e.file_type().is_dir());
    capped(walk, MOST, dir).map(|e| ctx.sys.display(e.path())).collect()
}

fn check_extension(ctx: &ScanCtx, col: &mut Collector, path: &str, manager: &str, text: &str) {
    let mut commands = lines_of(text);
    commands.extend(quoted_strings(text).into_iter().map(|(_, s)| s));
    if commands.iter().any(|c| judge_desktop_command(ctx, c).is_some()) {
        report_commands(ctx, col, path, &format!("A Python extension that {manager} loads"), &commands);
        return;
    }
    col.push(
        Finding::new(Severity::Low, MODULE, "PERS-FM-EXTENSION", format!("Python extension that loads every time {manager} starts: {path}"))
            .evidence(path.to_string())
            .about([format!("{path} content {}", crate::finding::fingerprint(text))])
            .description(format!("{manager} runs this code as you each time it starts, so it works like an autostart entry. Some programs add one (cloud sync, version control menus). Check that you know it."))
            .verify(Verify::cmd("less").arg(path)),
    );
}

pub(super) fn check_file_managers(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    for (_, _, home) in homes {
        for (place, kind) in SCRIPTS {
            for path in files_in(ctx, &format!("{home}/{place}")) {
                record(ctx, col, &path);
                if let Ok(text) = ctx.sys.read_string(&path) {
                    report_commands(ctx, col, &path, kind, &lines_of(&text));
                }
            }
        }
        for (place, ending, kind) in ACTIONS {
            for path in files_in(ctx, &format!("{home}/{place}")) {
                record(ctx, col, &path);
                let Ok(text) = ctx.sys.read_string(&path) else { continue };
                let commands: Vec<String> = if path.ends_with(ending) {
                    parse_unit(&text)
                        .into_iter()
                        .filter(|(_, key, value)| key == "Exec" && !value.is_empty())
                        .map(|(_, _, value)| value.trim_matches(['<', '>']).to_string())
                        .collect()
                } else {
                    lines_of(&text)
                };
                report_commands(ctx, col, &path, kind, &commands);
            }
        }
        for (place, manager) in EXTENSIONS {
            for path in files_in(ctx, &format!("{home}/{place}")).into_iter().filter(|p| p.ends_with(".py")) {
                record(ctx, col, &path);
                let Ok(text) = ctx.sys.read_string(&path) else { continue };
                check_extension(ctx, col, &path, manager, &text);
            }
        }
        let thunar = format!("{home}/{THUNAR}");
        if let Ok(text) = ctx.sys.read_string(&thunar) {
            let commands = thunar_commands(&text);
            // Thunar writes the file itself the first time, with the system's own actions
            let usual = ctx.sys.read_string("/etc/xdg/Thunar/uca.xml").map(|t| thunar_commands(&t)).unwrap_or_default();
            if commands.iter().any(|command| !usual.contains(command)) {
                record(ctx, col, &thunar);
            }
            report_commands(ctx, col, &thunar, "A Thunar right-click action", &commands);
        }
    }
}
