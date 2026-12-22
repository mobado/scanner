//! Path rules for Cinnamon, MATE and LXQt, and the screen locks of Xfce, LightDM's light-locker,
//! Cinnamon and MATE. (KDE and GNOME are in `environments`.)

use super::environments::{judge_desktop_command, report_commands, setting_finding};
use super::gvdb::Setting;
use crate::finding::Severity;
use crate::modules::common::{capped, program_words};
use crate::modules::persistence::{parse_unit, record};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use std::collections::BTreeMap;

const LOCK_OFF: &str = "Anyone at the keyboard gets your session. Switch the lock on again if you did not choose this.";

fn lock_finding(col: &mut Collector, path: &str, who: &str, lines: Vec<String>) {
    setting_finding(
        col,
        Severity::Low,
        "PERS-SCREEN-LOCK",
        format!("The screen lock of {who} is switched off: {path}"),
        path,
        lines,
        LOCK_OFF,
    );
}

/// Cinnamon, MATE and light-locker settings, from a user database or a system key file.
pub(super) fn judge_settings(ctx: &ScanCtx, col: &mut Collector, path: &str, settings: &BTreeMap<String, Setting>) {
    let commands = |wanted: &dyn Fn(&str) -> bool| -> Vec<String> {
        settings
            .iter()
            .filter(|(k, _)| wanted(k))
            .filter_map(|(_, v)| v.text().filter(|t| !t.is_empty()).map(str::to_string))
            .collect()
    };
    let cinnamon = commands(&|k| {
        k.starts_with("/org/cinnamon/desktop/keybindings/custom-keybindings/") && k.ends_with("/command")
    });
    report_commands(ctx, col, path, "A Cinnamon keyboard shortcut", &cinnamon);
    let mate = commands(&|k| k.starts_with("/org/mate/desktop/keybindings/") && k.ends_with("/action"));
    report_commands(ctx, col, path, "A MATE keyboard shortcut", &mate);
    let panel = commands(&|k| {
        k.starts_with("/org/mate/panel/objects/") && (k.ends_with("/command") || k.ends_with("/launcher-location"))
    });
    report_commands(ctx, col, path, "A MATE panel button", &panel);
    let off = |key: &str| settings.get(key) == Some(&Setting::Flag(false));
    for (key, who) in
        [("/org/cinnamon/desktop/screensaver/lock-enabled", "Cinnamon"), ("/org/mate/screensaver/lock-enabled", "MATE")]
    {
        if off(key) {
            lock_finding(col, path, who, vec![format!("{key} = false")]);
        }
    }
    let mut light = Vec::new();
    if settings.get("/apps/light-locker/lock-after-screensaver") == Some(&Setting::Number(0)) {
        light.push("/apps/light-locker/lock-after-screensaver = 0".to_string());
    }
    if off("/apps/light-locker/lock-on-suspend") {
        light.push("/apps/light-locker/lock-on-suspend = false".to_string());
    }
    if !light.is_empty() {
        lock_finding(col, path, "light-locker", light);
    }
}

/// The deepest nesting of properties that is read: Xfce's own files nest a few levels.
pub const XFCONF_DEPTH: usize = 32;
/// The most the properties of one file may come to, paths and values together.
pub const XFCONF_OUTPUT: usize = 4 * 1024 * 1024;

/// The properties in an Xfce settings file, such as ("/lock/enabled", "false"), and whether some
/// were left out: those nested deeper than [`XFCONF_DEPTH`], and all after [`XFCONF_OUTPUT`] bytes.
pub fn xfconf_properties(text: &str) -> (Vec<(String, String)>, bool) {
    let attribute = |line: &str, name: &str| {
        line.split_once(&format!(" {name}=\"")).and_then(|(_, rest)| rest.split('"').next()).map(str::to_string)
    };
    // the path of the open properties, and where each level begins in it
    let mut path = String::new();
    let mut levels: Vec<usize> = Vec::new();
    // open properties too deep to be read: only counted, so that their ends are matched
    let mut too_deep = 0usize;
    let mut cut = false;
    let mut given = 0usize;
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.starts_with("<property") {
            let open = !line.ends_with("/>");
            if too_deep > 0 || levels.len() >= XFCONF_DEPTH {
                cut = true;
                too_deep += usize::from(open);
                continue;
            }
            let name = attribute(line, "name").unwrap_or_default();
            let value = attribute(line, "value");
            given = given.saturating_add(path.len() + 1 + name.len() + value.as_ref().map_or(0, String::len));
            if given > XFCONF_OUTPUT {
                cut = true;
                break;
            }
            if let Some(value) = value {
                out.push((format!("{path}/{name}"), value));
            }
            if open {
                levels.push(path.len());
                path.push('/');
                path.push_str(&name);
            }
        } else if line.starts_with("</property") {
            if too_deep > 0 {
                too_deep -= 1;
            } else if let Some(at) = levels.pop() {
                path.truncate(at);
            }
        }
    }
    (out, cut)
}

/// A user's own `autostart` file that disables the screen locker.
const LOCKERS: [(&str, &str); 4] = [
    ("light-locker.desktop", "light-locker"),
    ("xfce4-screensaver.desktop", "Xfce"),
    ("cinnamon-screensaver.desktop", "Cinnamon"),
    ("mate-screensaver.desktop", "MATE"),
];

fn check_locks(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let path = format!("{home}/.config/xfce4/xfconf/xfce-perchannel-xml/xfce4-screensaver.xml");
    if let Ok(text) = ctx.sys.read_string(&path) {
        let (properties, cut) = xfconf_properties(&text);
        if cut {
            col.gap(format!(
                "Incomplete: {path} nests properties deeper than {XFCONF_DEPTH} levels or holds more than {} MiB of them; those were not looked at",
                XFCONF_OUTPUT / (1024 * 1024)
            ));
        }
        let off: Vec<String> = properties
            .into_iter()
            .filter(|(key, value)| ["/lock/enabled", "/saver/enabled"].contains(&key.as_str()) && value == "false")
            .map(|(key, value)| format!("{key} = {value}"))
            .collect();
        if !off.is_empty() {
            lock_finding(col, &path, "Xfce", off);
        }
    }
    for (name, who) in LOCKERS {
        let path = format!("{home}/.config/autostart/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let off: Vec<String> = parse_unit(&text)
            .into_iter()
            .filter(|(_, key, value)| {
                key == "Hidden" && value.eq_ignore_ascii_case("true")
                    || key == "Exec" && value.contains("--lock-after-screensaver=0")
            })
            .map(|(_, key, value)| format!("{key}={value}"))
            .collect();
        if !off.is_empty() {
            lock_finding(col, &path, who, off);
        }
    }
}

fn check_mate_launchers(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let dir = format!("{home}/.config/mate/panel2.d");
    if !ctx.sys.may_read(&dir) {
        return;
    }
    let walk =
        ctx.sys.walk(&ctx.sys.path(&dir)).max_depth(4).filter_map(|e| e.ok()).filter(|e| !e.file_type().is_dir());
    let files: Vec<String> = capped(ctx.sys, walk, 500, dir.as_str())
        .map(|e| ctx.sys.display(e.path()))
        .filter(|p| p.ends_with(".desktop"))
        .collect();
    for path in files {
        record(ctx, col, &path);
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let commands: Vec<String> =
            parse_unit(&text).into_iter().filter(|(_, key, _)| key == "Exec").map(|(_, _, value)| value).collect();
        report_commands(ctx, col, &path, "A MATE panel button", &commands);
    }
}

/// The program LXQt's session file names as its window manager.
pub fn lxqt_window_manager(text: &str) -> Option<String> {
    parse_unit(text)
        .into_iter()
        .find(|(group, key, _)| key == "window_manager" && (group.is_empty() || group == "General"))
        .map(|(_, _, value)| value.trim_matches('"').to_string())
        .filter(|v| !v.is_empty())
}

/// Is the program an installed one that a package owns?
fn packaged_program(ctx: &ScanCtx, command: &str) -> bool {
    let Some(word) = program_words(command).into_iter().next() else { return true };
    let places = ["/usr/local/bin", "/usr/bin", "/usr/sbin", "/bin"];
    let path = if word.starts_with('/') {
        Some(word)
    } else {
        places.iter().map(|d| format!("{d}/{word}")).find(|p| ctx.sys.exists(p))
    };
    let Some(path) = path else { return false };
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return crate::exceptions::comes_from(&path, &[crate::exceptions::Origin::Package]);
    }
    // a link from update-alternatives leads to the packaged program
    let mut at = path;
    for _ in 0..8 {
        let Some(target) = ctx.sys.read_link(&at) else { break };
        at = crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&at, &target));
    }
    owned_paths(ctx.sys, std::slice::from_ref(&at)).contains(&at)
}

fn check_lxqt(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let shortcuts = format!("{home}/.config/lxqt/globalkeyshortcuts.conf");
    if let Ok(text) = ctx.sys.read_string(&shortcuts) {
        // a list: "program, argument, argument"
        let exec = |text: &str| -> Vec<String> {
            parse_unit(text)
                .into_iter()
                .filter(|(_, key, _)| key == "Exec")
                .map(|(_, _, value)| value.replace(", ", " "))
                .collect()
        };
        let commands = exec(&text);
        // LXQt writes the file itself at the first login, with the system's own shortcuts
        let usual = ctx.sys.read_string("/etc/xdg/lxqt/globalkeyshortcuts.conf").map(|t| exec(&t)).unwrap_or_default();
        if commands.iter().any(|command| !usual.contains(command)) {
            record(ctx, col, &shortcuts);
        }
        report_commands(ctx, col, &shortcuts, "An LXQt keyboard shortcut", &commands);
    }
    check_lxqt_session(ctx, col, &format!("{home}/.config/lxqt/session.conf"));
}

fn check_lxqt_session(ctx: &ScanCtx, col: &mut Collector, path: &str) {
    let Ok(text) = ctx.sys.read_string(path) else { return };
    let command = lxqt_window_manager(&text);
    let judged = command.as_deref().and_then(|command| judge_desktop_command(ctx, command));
    let installed = command.as_deref().is_none_or(|command| judged.is_none() && packaged_program(ctx, command));
    // LXQt writes the file at the first login: only a user's own choice is worth watching
    let usual = ctx.sys.read_string("/etc/xdg/lxqt/session.conf").ok().and_then(|t| lxqt_window_manager(&t));
    if path.starts_with("/etc/") || !installed || command != usual && usual.is_some() {
        record(ctx, col, path);
    }
    let Some(command) = command.filter(|_| !installed) else { return };
    let severity = judged.as_ref().map_or(Severity::Medium, |(severity, _)| (*severity).max(Severity::Medium));
    let mut lines = vec![format!("window_manager={command}")];
    lines.push(judged.map_or_else(|| "this is not a program that a package installed".to_string(), |(_, why)| why));
    setting_finding(col, severity, "PERS-WINDOW-MANAGER", format!("LXQt starts a program of its own as window manager: {path}"), path, lines, "LXQt starts this at every login. It is meant to name an installed window manager such as openbox; anything else can be a way to start a program unnoticed.");
}

pub(super) fn check_system(ctx: &ScanCtx, col: &mut Collector) {
    check_lxqt_session(ctx, col, "/etc/xdg/lxqt/session.conf");
}

pub(super) fn check_home(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    check_locks(ctx, col, home);
    check_mate_launchers(ctx, col, home);
    check_lxqt(ctx, col, home);
}
