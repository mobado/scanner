//! Path rules for individual desktops: session D-Bus services and portals (all desktops), KDE
//! Plasma, GNOME, Xfce and the lighter window managers. Only commands that are suspicious or start
//! something from an unusual place are reported, plus settings that redirect traffic, share the
//! screen or disable the screen lock.

use super::gvdb::{self, Setting};
use super::{addons, desktops, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_user_command, clip, clip_id};
use crate::modules::persistence::{parse_unit, record};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use std::collections::{BTreeMap, HashSet};

type Homes = [(String, u32, String)];

/// Why a command found in a desktop setting deserves a look.
pub fn judge_desktop_command(ctx: &ScanCtx, command: &str) -> Option<(Severity, String)> {
    let issues: Vec<_> = analyze_user_command(command, ctx.cfg)
        .into_iter()
        .filter(|i| i.severity >= Severity::High || i.reason.starts_with("runs a program from"))
        .collect();
    let worst = issues.iter().map(|i| i.severity).max()?;
    Some((worst, crate::modules::common::reasons(&issues)))
}

/// One finding for the commands in one file that deserve a look.
pub(super) fn report_commands(ctx: &ScanCtx, col: &mut Collector, path: &str, kind: &str, commands: &[String]) {
    let mut worst = None;
    let mut lines = Vec::new();
    for command in commands {
        if let Some((severity, why)) = judge_desktop_command(ctx, command) {
            worst = worst.max(Some(severity));
            lines.push(format!("{}  ← {why}", clip_id(command, 250)));
        }
    }
    let Some(severity) = worst else { return };
    let about: Vec<String> = lines.iter().map(|line| format!("{path}: {line}")).collect();
    lines.truncate(10);
    col.push(
        Finding::new(severity, MODULE, "PERS-DESKTOP-COMMAND", format!("{kind} runs a suspicious command: {path}"))
            .path(path)
            .evidence(format!("{path}\n{}", lines.join("\n")))
            .about(about)
            .description(format!(
                "{kind} runs this as you, without asking first. Check that you set it up; remove it if not."
            ))
            .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
            .verify(Verify::cmd("less").arg(path)),
    );
}

pub(super) fn setting_finding(
    col: &mut Collector,
    severity: Severity,
    rule: &str,
    title: String,
    path: &str,
    evidence: Vec<String>,
    description: &str,
) {
    col.push(
        Finding::new(severity, MODULE, rule, title)
            .about(evidence.iter().map(|line| format!("{path}: {line}")))
            .path(path)
            .evidence(format!("{path}\n{}", clip(&evidence.join("\n"), 800)))
            .description(description.to_string())
            .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path)),
    );
}

// ---------------------------------------------------------------- D-Bus services and portals

/// Service names whose owner receives passwords, files or the screen.
const SENSITIVE_NAMES: [&str; 6] = [
    "org.freedesktop.secrets",
    "org.kde.kwalletd5",
    "org.kde.kwalletd6",
    "org.freedesktop.portal.Desktop",
    "org.freedesktop.impl.portal.Secret",
    "org.freedesktop.impl.portal.PermissionStore",
];

fn check_dbus_and_portals(ctx: &ScanCtx, col: &mut Collector, homes: &Homes, has_dpkg: bool) {
    // names the installed system already provides
    let system: HashSet<String> = ctx
        .sys
        .dir_names("/usr/share/dbus-1/services")
        .iter()
        .filter_map(|n| ctx.sys.read_string(format!("/usr/share/dbus-1/services/{n}")).ok())
        .flat_map(|t| parse_unit(&t).into_iter().filter(|(_, k, _)| k == "Name").map(|(_, _, v)| v))
        .collect();
    // (the system bus's services are persistence's: PERS-DBUS-SYSTEM)
    let mut dirs = vec!["/usr/local/share/dbus-1/services".to_string()];
    dirs.extend(homes.iter().map(|(_, _, h)| format!("{h}/.local/share/dbus-1/services")));
    for dir in dirs {
        for name in ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(".service")) {
            let path = format!("{dir}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            let entries = parse_unit(&text);
            let get =
                |key: &str| entries.iter().find(|(_, k, _)| k == key).map(|(_, _, v)| v.clone()).unwrap_or_default();
            let (service, exec) = (get("Name"), get("Exec"));
            let judged = judge_desktop_command(ctx, &exec);
            let replaces = system.contains(&service);
            // whoever owns these names receives passwords, files or the screen
            let sensitive = SENSITIVE_NAMES.contains(&service.as_str());
            let severity = match &judged {
                _ if sensitive => Severity::High,
                Some((s, _)) => (*s).max(Severity::Medium),
                None if replaces => Severity::Medium,
                None => Severity::Low,
            };
            let mut evidence = vec![format!("Name={service}"), format!("Exec={exec}")];
            evidence.extend(judged.map(|(_, why)| why));
            if sensitive {
                evidence.push("this name hands out saved passwords or access to files and the screen".into());
            }
            if replaces {
                evidence
                    .push("a service with this name is installed with the system; this file takes its place".into());
            }
            setting_finding(col, severity, "PERS-DBUS-SERVICE", format!("Own D-Bus service: {path}"), &path, evidence, "The session starts this program by itself as soon as anything asks for the service, for example a portal or a notification. A file here can quietly replace a system service.");
        }
    }
    let mut portal_dirs = vec!["/usr/local/share/xdg-desktop-portal/portals".to_string()];
    portal_dirs.extend(homes.iter().map(|(_, _, h)| format!("{h}/.local/share/xdg-desktop-portal/portals")));
    for dir in portal_dirs {
        for name in ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(".portal")) {
            let path = format!("{dir}/{name}");
            record(ctx, col, &path);
            if !has_dpkg || !owned_paths(ctx.sys, std::slice::from_ref(&path)).contains(&path) {
                let text = ctx.sys.read_string(&path).unwrap_or_default();
                setting_finding(col, Severity::Medium, "PERS-PORTAL", format!("Desktop portal added outside the packages: {path}"), &path, text.lines().map(str::to_string).collect(), "Portals hand programs files, screen pictures and key presses. One that no package installed can see all of that.");
            }
        }
    }
    for (_, _, home) in homes {
        let dir = format!("{home}/.config/xdg-desktop-portal");
        for name in ctx.sys.dir_names(&dir) {
            // the portal choice is recorded so that the baseline notices a change
            record(ctx, col, &format!("{dir}/{name}"));
        }
    }
}

// ---------------------------------------------------------------- KDE Plasma

/// The "key=value" lines whose key starts with `prefix`.
fn values_of(text: &str, prefix: &str) -> Vec<String> {
    parse_unit(text).into_iter().filter(|(_, k, v)| k.starts_with(prefix) && !v.is_empty()).map(|(_, _, v)| v).collect()
}

/// Settings in kscreenlockerrc that weaken the lock.
pub fn weak_kde_lock(text: &str) -> Vec<String> {
    parse_unit(text)
        .into_iter()
        .filter(|(g, k, v)| {
            g == "Daemon"
                && match k.as_str() {
                    "Autolock" | "LockOnResume" | "RequirePassword" => v == "false",
                    "Timeout" => v == "0",
                    // seconds after locking during which no password is required
                    "LockGrace" => v.parse::<u64>().map(|n| n > 300).unwrap_or(false),
                    _ => false,
                }
        })
        .map(|(_, k, v)| format!("{k}={v}"))
        .collect()
}

/// Window rules that make windows invisible: the names of the rule groups.
pub fn hiding_window_rules(text: &str) -> Vec<String> {
    let mut rules: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    for (group, key, value) in parse_unit(text) {
        rules.entry(group).or_default().insert(key, value);
    }
    rules
        .into_iter()
        .filter(|(_, r)| {
            let is = |k: &str, v: &str| r.get(k).map(|x| x == v).unwrap_or(false);
            is("opacityactive", "0") || (is("opacityinactive", "0") && is("skiptaskbar", "true"))
        })
        .map(|(group, r)| format!("rule {group}: {}", r.get("Description").cloned().unwrap_or_default()))
        .collect()
}

/// How many plasmoids are read for one person.
const PLASMOIDS: usize = 200;
/// How deep below contents/ui and contents/code a plasmoid's code files are looked for.
const PLASMOID_DEPTH: usize = 8;
/// How many code files of one plasmoid are read.
const PLASMOID_FILES: usize = 100;
/// The most that is read of one file of these.
const ADDON_BYTES: u64 = 1024 * 1024;

/// The commands a plasmoid's QML or JavaScript gives Plasma's `executable` data engine, which runs
/// them in a shell: the quoted strings on the lines that connect a source (`connectSource("…")`,
/// `connectedSources: ["…"]`), in a file that uses that engine.
pub fn plasmoid_commands(code: &str) -> Vec<String> {
    if !code.contains("\"executable\"") && !code.contains("'executable'") {
        return Vec::new();
    }
    code.lines()
        .filter(|l| l.contains("connectSource") || l.contains("connectedSources"))
        .flat_map(|l| quoted(l).map(str::to_string).collect::<Vec<_>>())
        .filter(|s| !s.trim().is_empty())
        .collect()
}

/// The commands Plasma's power management runs: the "run a script" action of powerdevilrc
/// (Plasma 6) and powermanagementprofilesrc (Plasma 5).
pub fn power_commands(text: &str) -> Vec<String> {
    const KEYS: [&str; 4] = ["scriptCommand", "ProfileLoadCommand", "ProfileUnloadCommand", "IdleTimeoutCommand"];
    parse_unit(text)
        .into_iter()
        .filter(|(_, k, v)| KEYS.contains(&k.as_str()) && !v.is_empty())
        .map(|(_, _, v)| v)
        .collect()
}

/// KDE's add-ons that run code or commands: plasmoids (Plasma widgets of one's own), Konsole
/// profiles (the program each new tab starts), KRunner's D-Bus plugins and the scripts of power
/// management. Each is recorded for the baseline and judged by the commands it holds; one's own
/// add-on is no alarm for being there.
fn check_kde_addons(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let plasmoids = format!("{home}/.local/share/plasma/plasmoids");
    let mut ids = ctx.sys.dir_names(&plasmoids);
    ids.sort();
    if ids.len() > PLASMOIDS {
        col.note(format!("{plasmoids} holds more than {PLASMOIDS} plasmoids; the scanner read the first {PLASMOIDS}"));
        ids.truncate(PLASMOIDS);
    }
    for id in ids {
        let dir = format!("{plasmoids}/{id}");
        let mut files = vec![format!("{dir}/metadata.json"), format!("{dir}/metadata.desktop")];
        // the code files below contents/ui and contents/code, in folders below them too
        for sub in ["contents/ui", "contents/code"] {
            let top = ctx.sys.path(format!("{dir}/{sub}"));
            let mut names: Vec<String> = ctx
                .sys
                .walk(&top)
                .max_depth(PLASMOID_DEPTH)
                .filter_map(|e| e.ok())
                .filter(|e| e.file_type().is_file())
                .map(|e| ctx.sys.display(e.path()))
                .filter(|n| n.ends_with(".qml") || n.ends_with(".js"))
                .take(PLASMOID_FILES + 1)
                .collect();
            names.sort();
            files.extend(names);
        }
        if files.len() > PLASMOID_FILES {
            col.note(format!("The plasmoid {dir} has more than {PLASMOID_FILES} code files; the scanner read the first {PLASMOID_FILES}"));
            files.truncate(PLASMOID_FILES);
        }
        let mut commands = Vec::new();
        for path in &files {
            let Ok(text) = ctx.sys.read_string_max(path, ADDON_BYTES) else { continue };
            record(ctx, col, path);
            commands.extend(plasmoid_commands(&text));
        }
        report_commands(ctx, col, &dir, "A Plasma widget (plasmoid)", &commands);
    }
    for (dir, ending, key, kind) in [
        (
            format!("{home}/.local/share/konsole"),
            ".profile",
            "Command",
            "A Konsole profile (the program each new tab starts)",
        ),
        (format!("{home}/.local/share/krunner/dbusplugins"), ".desktop", "Exec", "A KRunner plugin"),
    ] {
        let mut names: Vec<String> = ctx.sys.dir_names(&dir).into_iter().filter(|n| n.ends_with(ending)).collect();
        names.sort();
        for name in names.into_iter().take(PLASMOIDS) {
            let path = format!("{dir}/{name}");
            let Ok(text) = ctx.sys.read_string_max(&path, ADDON_BYTES) else { continue };
            record(ctx, col, &path);
            report_commands(ctx, col, &path, kind, &values_of(&text, key));
        }
    }
    for name in ["powerdevilrc", "powermanagementprofilesrc"] {
        let path = format!("{home}/.config/{name}");
        let Ok(text) = ctx.sys.read_string_max(&path, ADDON_BYTES) else { continue };
        let commands = power_commands(&text);
        // the file changes with every power setting: it is recorded only while it runs a script,
        // so that a script added later shows as new
        if !commands.is_empty() {
            record(ctx, col, &path);
        }
        report_commands(ctx, col, &path, "Plasma's power management (a script it runs)", &commands);
    }
}

fn check_kde(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let config = format!("{home}/.config");
    let restore = format!("{config}/ksmserverrc");
    if let Ok(text) = ctx.sys.read_string(&restore) {
        // programs that Plasma restarts at login
        let commands: Vec<String> = values_of(&text, "restoreCommand").iter().map(|v| v.replace(',', " ")).collect();
        report_commands(ctx, col, &restore, "Plasma's saved session", &commands);
    }
    // "run a command" actions of notifications, such as when the screen locks
    for name in ctx.sys.dir_names(&config).into_iter().filter(|n| n.ends_with(".notifyrc")) {
        let path = format!("{config}/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        report_commands(ctx, col, &path, "A Plasma notification (lock, login …)", &values_of(&text, "Execute"));
    }
    let hotkeys = format!("{config}/khotkeysrc");
    if let Ok(text) = ctx.sys.read_string(&hotkeys) {
        report_commands(ctx, col, &hotkeys, "A Plasma keyboard shortcut", &values_of(&text, "CommandURL"));
    }
    let accel = format!("{home}/.local/share/kglobalaccel");
    for name in ctx.sys.dir_names(&accel).into_iter().filter(|n| n.ends_with(".desktop")) {
        let path = format!("{accel}/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        report_commands(ctx, col, &path, "A Plasma keyboard shortcut", &values_of(&text, "Exec"));
    }
    let enabled: Vec<String> = ctx
        .sys
        .read_string(format!("{config}/kwinrc"))
        .map(|t| {
            parse_unit(&t)
                .into_iter()
                .filter(|(g, k, v)| g == "Plugins" && k.ends_with("Enabled") && v == "true")
                .map(|(_, k, _)| k.trim_end_matches("Enabled").to_string())
                .collect()
        })
        .unwrap_or_default();
    let effects = format!("{home}/.local/share/kwin/effects");
    for id in ctx.sys.dir_names(&effects) {
        record(ctx, col, &format!("{effects}/{id}/metadata.json"));
        record(ctx, col, &format!("{effects}/{id}/contents/code/main.js"));
    }
    let scripts = format!("{home}/.local/share/kwin/scripts");
    for id in ctx.sys.dir_names(&scripts) {
        let mut code = String::new();
        for file in ["contents/code/main.js", "contents/ui/main.qml"] {
            let path = format!("{scripts}/{id}/{file}");
            if let Ok(text) = ctx.sys.read_string(&path) {
                record(ctx, col, &path);
                code.push_str(&text);
            }
        }
        if !enabled.contains(&id) {
            continue;
        }
        // callDBus can ask systemd or the launcher to start programs
        let starts = code.contains("callDBus")
            && ["systemd1", "klauncher", "krunner", "org.freedesktop.Flatpak"].iter().any(|s| code.contains(s));
        let path = format!("{scripts}/{id}");
        setting_finding(
            col,
            if starts { Severity::Medium } else { Severity::Low },
            "PERS-KWIN-SCRIPT",
            format!("Own KWin script is switched on: {id}"),
            &path,
            vec![if starts { "the script can ask other services to start programs (callDBus)".to_string() } else { "switched on in kwinrc".to_string() }],
            "KWin scripts run inside the window manager and see every window. Ones from the KDE store are normal; check that you added it.",
        );
        if let Some(made) = col.findings.last_mut() {
            made.add_subjects([format!("{path} content {}", crate::finding::fingerprint(&code))]);
        }
    }
    let rules = format!("{config}/kwinrulesrc");
    if let Ok(text) = ctx.sys.read_string(&rules) {
        let hiding = hiding_window_rules(&text);
        if !hiding.is_empty() {
            setting_finding(col, Severity::Low, "PERS-KWIN-RULE", format!("Window rules make windows invisible: {rules}"), &rules, hiding, "A rule makes certain windows fully transparent. Some people do that on purpose; it can also hide a window you should see.");
        }
    }
    let locker = format!("{config}/kscreenlockerrc");
    if let Ok(text) = ctx.sys.read_string(&locker) {
        let weak = weak_kde_lock(&text);
        if !weak.is_empty() {
            let severity =
                if weak.iter().any(|w| w.starts_with("RequirePassword")) { Severity::Medium } else { Severity::Low };
            setting_finding(col, severity, "PERS-SCREEN-LOCK", format!("The screen lock is weakened: {locker}"), &locker, weak, "The screen can stay open, or open again without a password, when you leave. Change it in System Settings, Screen Locking, if you did not choose this.");
        }
    }
    let proxy = format!("{config}/kioslaverc");
    if let Ok(text) = ctx.sys.read_string(&proxy) {
        let entries: Vec<(String, String)> =
            parse_unit(&text).into_iter().filter(|(g, _, _)| g == "Proxy Settings").map(|(_, k, v)| (k, v)).collect();
        if entries.iter().any(|(k, v)| k == "ProxyType" && (v == "1" || v == "2")) {
            let lines = entries
                .iter()
                .filter(|(_, v)| !v.is_empty())
                .map(|(k, v)| format!("{k}={}", crate::modules::common::without_credentials(v)))
                .collect();
            setting_finding(col, Severity::Medium, "PERS-DESKTOP-PROXY", format!("KDE sends traffic through a proxy: {proxy}"), &proxy, lines, "Programs that follow the desktop's settings send their traffic through this server. VPNs and company networks do that; malware does it to read traffic.");
        }
    }
}

// ---------------------------------------------------------------- GNOME

/// Evaluate GNOME settings (from a user database or a system key file).
fn judge_gnome(ctx: &ScanCtx, col: &mut Collector, path: &str, settings: &BTreeMap<String, Setting>) {
    let text = |key: &str| settings.get(key).and_then(Setting::text).unwrap_or("");
    let flag = |key: &str, value: bool| settings.get(key) == Some(&Setting::Flag(value));
    let commands: Vec<String> = settings
        .iter()
        .filter(|(k, _)| {
            k.starts_with("/org/gnome/")
                && (k.contains("/custom-keybindings/") && k.ends_with("/command")
                    || k.ends_with("/default-applications/terminal/exec"))
        })
        .filter_map(|(_, v)| v.text().map(str::to_string))
        .collect();
    report_commands(ctx, col, path, "A GNOME keyboard shortcut or default program", &commands);
    let mode = text("/system/proxy/mode");
    if mode == "manual" || mode == "auto" {
        let lines = settings
            .iter()
            .filter(|(k, _)| k.starts_with("/system/proxy/") && !k.ends_with("password") && !k.ends_with("user"))
            .filter_map(|(k, v)| {
                v.text()
                    .filter(|v| !v.is_empty())
                    .map(|v| format!("{k} = {}", crate::modules::common::without_credentials(v)))
            })
            .collect();
        setting_finding(col, Severity::Medium, "PERS-DESKTOP-PROXY", format!("GNOME settings send traffic through a proxy: {path}"), path, lines, "Programs that follow the desktop's settings send their traffic through this server. VPNs and company networks do that; malware does it to read traffic.");
    }
    let sharing: Vec<String> = ["rdp", "vnc"]
        .iter()
        .filter(|p| flag(&format!("/org/gnome/desktop/remote-desktop/{p}/enable"), true))
        .map(|p| format!("remote desktop ({p}) is on"))
        .collect();
    if !sharing.is_empty() {
        setting_finding(col, Severity::Medium, "PERS-REMOTE-DESKTOP", format!("Remote desktop is switched on: {path}"), path, sharing, "Others on the network can see and control the screen. Switch it off in the sharing settings if you do not use it.");
    }
    if flag("/org/gnome/desktop/screensaver/lock-enabled", false)
        || flag("/org/gnome/desktop/lockdown/disable-lock-screen", true)
    {
        setting_finding(
            col,
            Severity::Low,
            "PERS-SCREEN-LOCK",
            format!("The screen lock is switched off: {path}"),
            path,
            vec!["lock-enabled = false or disable-lock-screen = true".into()],
            "Anyone at the keyboard gets your session. Switch the lock on again if you did not choose this.",
        );
    }
}

fn check_gnome(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let database = format!("{home}/.config/dconf/user");
    if let Ok(bytes) = ctx.sys.read_bytes(&database) {
        match gvdb::read_database(&bytes) {
            Some(gvdb::Database { settings, cut }) => {
                if cut {
                    col.gap(format!(
                        "Incomplete: {database} holds more than can be read (over {} settings, a key over {} bytes, or over {} MiB in all); the rest of it was not looked at",
                        gvdb::LIMIT_ITEMS,
                        gvdb::KEY_LIMIT,
                        gvdb::OUTPUT_LIMIT / (1024 * 1024)
                    ));
                }
                judge_gnome(ctx, col, &database, &settings);
                desktops::judge_settings(ctx, col, &database, &settings);
                addons::check_own(ctx, col, home, &database, &settings);
            }
            None => col.note(format!("{database} is not a settings database that can be read")),
        }
    }
    // GNOME restarts saved-session programs at login
    for dir in [format!("{home}/.config/gnome-session/saved-session"), format!("{home}/.config/gnome-session/sessions")]
    {
        for name in ctx.sys.dir_names(&dir) {
            let path = format!("{dir}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            report_commands(ctx, col, &path, "GNOME's saved session", &values_of(&text, "Exec"));
        }
    }
}

// ---------------------------------------------------------------- XFCE

fn xml_text(value: &str) -> String {
    value.replace("&quot;", "\"").replace("&apos;", "'").replace("&lt;", "<").replace("&gt;", ">").replace("&amp;", "&")
}

fn attribute<'a>(line: &'a str, name: &str) -> Option<&'a str> {
    line.split_once(&format!(" {name}=\""))?.1.split('"').next()
}

/// Commands in an Xfce settings file: the values of `Client..._Command` lists (joined) and of
/// string properties.
pub fn xfconf_commands(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut list: Option<Vec<String>> = None;
    for line in text.lines().map(str::trim) {
        let value = attribute(line, "value").map(xml_text);
        if line.starts_with("<property")
            && attribute(line, "name").map(|n| n.ends_with("_Command")).unwrap_or(false)
            && !line.ends_with("/>")
        {
            list = Some(Vec::new());
        } else if let Some(parts) = list.as_mut() {
            if line.starts_with("<value") {
                parts.extend(value);
            } else if line.starts_with("</property") {
                out.push(list.take().unwrap_or_default().join(" "));
            }
        } else if line.starts_with("<property") && attribute(line, "type") == Some("string") {
            out.extend(value);
        }
    }
    out
}

fn check_xfce(ctx: &ScanCtx, col: &mut Collector, home: &str) {
    let settings = format!("{home}/.config/xfce4/xfconf/xfce-perchannel-xml");
    for name in
        ["xfce4-session.xml", "xfce4-keyboard-shortcuts.xml", "xfce4-power-manager.xml", "xfce4-screensaver.xml"]
    {
        let path = format!("{settings}/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        report_commands(ctx, col, &path, "An XFCE setting (session or shortcut)", &xfconf_commands(&text));
    }
    let sessions = format!("{home}/.cache/sessions");
    for name in ctx.sys.dir_names(&sessions).into_iter().filter(|n| n.starts_with("xfce4-session")) {
        let path = format!("{sessions}/{name}");
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let commands: Vec<String> =
            text.lines().filter_map(|l| l.split_once("_RestartCommand=")).map(|(_, v)| v.replace(',', " ")).collect();
        report_commands(ctx, col, &path, "XFCE's saved session", &commands);
    }
    let panel = format!("{home}/.config/xfce4/panel");
    // the generic monitor runs its command again and again to show what it prints
    let mut monitors: Vec<String> =
        ctx.sys.dir_names(&panel).into_iter().filter(|n| n.starts_with("genmon-") && n.ends_with(".rc")).collect();
    monitors.sort();
    for name in monitors.into_iter().take(PLASMOIDS) {
        let path = format!("{panel}/{name}");
        let Ok(text) = ctx.sys.read_string_max(&path, ADDON_BYTES) else { continue };
        record(ctx, col, &path);
        report_commands(ctx, col, &path, "An XFCE panel monitor (genmon)", &values_of(&text, "Command"));
    }
    for launcher in ctx.sys.dir_names(&panel).into_iter().filter(|n| n.starts_with("launcher-")) {
        for name in ctx.sys.dir_names(format!("{panel}/{launcher}")) {
            let path = format!("{panel}/{launcher}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            report_commands(ctx, col, &path, "An XFCE panel button", &values_of(&text, "Exec"));
        }
    }
}

// ---------------------------------------------------------------- window managers

/// The quoted parts of a line.
fn quoted(line: &str) -> impl Iterator<Item = &str> {
    line.split(['\'', '"']).skip(1).step_by(2)
}

/// Is it a window manager file whose commands run automatically?
pub fn is_window_manager_file(path: &str) -> bool {
    HOME_MANAGERS.iter().any(|f| path.ends_with(&format!("/{f}")))
        || path.starts_with("/etc/sway/")
        || path.contains("/.config/sway/config.d/")
        || path.ends_with("/autostart") && (path.contains("/openbox/") || path.contains("/lxsession/"))
}

/// The commands a window manager or idle daemon configuration starts. Shell-like files (openbox,
/// LXDE, labwc, fluxbox autostart) contain one command per line.
pub fn window_manager_commands(path: &str, text: &str) -> Vec<String> {
    // bspwm's, river's and qtile's start scripts are shell scripts
    let shell_like = path.ends_with("/autostart")
        || path.ends_with("/startup")
        || path.ends_with("/bspwmrc")
        || path.ends_with("/river/init")
        || path.ends_with("/qtile/autostart.sh");
    if path.ends_with("/awesome/rc.lua") || path.ends_with("/qtile/config.py") {
        return code_commands(text);
    }
    let idle = path.ends_with("swayidle/config");
    let mut out = Vec::new();
    let mut section = String::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])) {
        if shell_like {
            out.push(line.trim_start_matches('@').trim_end_matches('&').trim().to_string());
        } else if idle {
            out.extend(quoted(line).map(str::to_string));
        } else if path.ends_with("wayfire.ini") {
            if line.starts_with('[') {
                section = line.to_string();
            } else if section == "[autostart]" || line.starts_with("command") {
                out.extend(line.split_once('=').map(|(_, v)| v.trim().to_string()));
            }
        } else if path.ends_with(".xscreensaver") {
            if line.starts_with("lock-command") || line.starts_with("unlock-command") {
                out.extend(line.split_once(':').map(|(_, v)| v.trim().to_string()));
            }
        } else {
            // sway, i3 and Hyprland: "exec ...", "bindsym ... exec ...", "bind = ..., exec, ...",
            // "lock_cmd = ...", and Hyprland's compositor plugins ("plugin = /path.so")
            let command = if let Some(rest) = line.strip_prefix("exec_always ").or_else(|| line.strip_prefix("exec ")) {
                Some(rest)
            } else if line.starts_with("exec-once")
                || line.starts_with("exec =")
                || line.starts_with("exec=")
                || line.starts_with("plugin =")
            {
                line.split_once('=').map(|(_, v)| v)
            } else if ["lock_cmd", "unlock_cmd", "on-timeout", "on-resume", "before_sleep_cmd", "after_sleep_cmd"]
                .iter()
                .any(|k| line.starts_with(k))
            {
                line.split_once('=').map(|(_, v)| v)
            } else if let Some(rest) =
                ["status_command ", "swaybar_command ", "i3bar_command "].iter().find_map(|k| line.strip_prefix(k))
            {
                // the bar's program, started with the bar (in a `bar { }` block)
                Some(rest)
            } else {
                line.split_once(", exec, ").or_else(|| line.split_once(" exec ")).map(|(_, v)| v)
            };
            out.extend(command.map(|c| c.trim().trim_start_matches("--no-startup-id ").trim_matches('"').to_string()));
        }
    }
    out
}

/// The commands of awesome's `rc.lua` and qtile's `config.py`: the quoted text of a line that
/// starts a program (`awful.spawn(…)`, `awful.spawn.with_shell(…)`, `os.execute(…)`,
/// `io.popen(…)`, `subprocess.…(…)`, `os.system(…)`, `lazy.spawn(…)`).
fn code_commands(text: &str) -> Vec<String> {
    const CALLS: [&str; 10] = [
        "spawn(",
        "spawn.with_shell(",
        "spawn.easy_async(",
        "os.execute(",
        "io.popen(",
        "subprocess.",
        "os.system(",
        "os.popen(",
        "lazy.spawn(",
        "check_output(",
    ];
    text.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with("--") && !l.starts_with('#'))
        .filter(|l| CALLS.iter().any(|c| l.contains(c)))
        .flat_map(|l| quoted(l).map(str::to_string).collect::<Vec<_>>())
        .collect()
}

/// The files that a sway, i3 or Hyprland configuration takes in: `include <path>` (sway and i3,
/// `~/` the home folder, `*` and `?` in the file's name) and Hyprland's `source = <path>`.
fn included_configs(ctx: &ScanCtx, text: &str, home: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let target = line
            .strip_prefix("include ")
            .or_else(|| line.strip_prefix("source").and_then(|r| r.trim_start().strip_prefix('=')))
            .map(|t| t.trim().trim_matches('"'));
        let Some(target) = target.filter(|t| !t.is_empty()) else { continue };
        let target = match target.strip_prefix("~/").or_else(|| target.strip_prefix("$HOME/")) {
            Some(rest) => format!("{}/{rest}", home.trim_end_matches('/')),
            None => target.to_string(),
        };
        let Some((dir, name)) = target.rsplit_once('/').filter(|_| target.starts_with('/')) else { continue };
        if name.contains(['*', '?']) {
            let wanted: Vec<char> = name.chars().collect();
            let mut names: Vec<String> = ctx
                .sys
                .dir_names(dir)
                .into_iter()
                .filter(|n| crate::config::wildcard_match(&wanted, &n.chars().collect::<Vec<_>>(), Some('?')))
                .collect();
            names.sort();
            out.extend(names.into_iter().map(|n| format!("{dir}/{n}")));
        } else {
            out.push(target);
        }
    }
    out
}

/// The most files that window manager settings take in, for all homes.
const INCLUDED_CONFIGS: usize = 100;

const HOME_MANAGERS: [&str; 16] = [
    ".config/sway/config",
    ".config/i3/config",
    ".i3/config",
    ".config/hypr/hyprland.conf",
    ".config/hypr/hypridle.conf",
    ".config/swayidle/config",
    ".config/openbox/autostart",
    ".config/labwc/autostart",
    ".config/wayfire.ini",
    ".fluxbox/startup",
    ".xscreensaver",
    ".config/bspwm/bspwmrc",
    ".config/awesome/rc.lua",
    ".config/qtile/config.py",
    ".config/qtile/autostart.sh",
    ".config/river/init",
];

fn check_window_managers(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut files = vec!["/etc/xdg/openbox/autostart".to_string()];
    files.extend(
        ctx.sys.dir_names("/etc/xdg/lxsession").into_iter().map(|p| format!("/etc/xdg/lxsession/{p}/autostart")),
    );
    files.extend(ctx.sys.dir_names("/etc/sway/config.d").into_iter().map(|n| format!("/etc/sway/config.d/{n}")));
    // each file with the home folder its `~/` stands for, and whether it is recorded
    let mut queue: std::collections::VecDeque<(String, String, bool)> =
        files.into_iter().map(|f| (f, "/root".to_string(), true)).collect();
    for (_, _, home) in homes {
        let mut own: Vec<String> = HOME_MANAGERS.iter().map(|f| format!("{home}/{f}")).collect();
        let lx = format!("{home}/.config/lxsession");
        own.extend(ctx.sys.dir_names(&lx).into_iter().map(|p| format!("{lx}/{p}/autostart")));
        let sway = format!("{home}/.config/sway/config.d");
        own.extend(ctx.sys.dir_names(&sway).into_iter().map(|n| format!("{sway}/{n}")));
        queue.extend(own.into_iter().map(|f| (f, home.clone(), true)));
    }
    let mut seen = std::collections::HashSet::new();
    let mut included = 0usize;
    while let Some((path, home, recorded)) = queue.pop_front() {
        if !seen.insert(path.clone()) {
            continue;
        }
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        // a session's copy of the system's own list, made at the first login, starts nothing new
        let copied = path.split_once("/.config/lxsession/").is_some_and(|(_, rest)| {
            ctx.sys.read_string(format!("/etc/xdg/lxsession/{rest}")).is_ok_and(|usual| usual == text)
        });
        if recorded && !copied {
            record(ctx, col, &path);
        }
        // what sway, i3 and Hyprland take in is read as their own settings
        let reads_includes = path.contains("/sway/") || path.contains("/i3/") || path.contains("/hypr/");
        if reads_includes {
            for next in included_configs(ctx, &text, &home) {
                included += 1;
                if included > INCLUDED_CONFIGS {
                    if included == INCLUDED_CONFIGS + 1 {
                        ctx.sys.note_cut_short("the files window manager settings include", INCLUDED_CONFIGS);
                    }
                    break;
                }
                queue.push_back((next, home.clone(), false));
            }
        }
        // an included file is read in the syntax of the file that took it in (sway's, i3's and
        // Hyprland's are read alike)
        let as_path = if recorded { path.clone() } else { format!("{home}/.config/sway/config") };
        let commands = window_manager_commands(&as_path, &text);
        report_commands(ctx, col, &path, "The window manager or screen lock", &commands);
    }
}

// ---------------------------------------------------------------- X11 access

/// Does a line let other users or programs into the X11 display (`xhost +`)?
pub fn opens_x11(line: &str) -> bool {
    let words: Vec<&str> = line.split_whitespace().collect();
    words.windows(2).any(|w| {
        crate::procinfo::basename(w[0]) == "xhost" && w[1].starts_with('+') && !w[1].to_lowercase().starts_with("+si:")
    })
}

fn check_x11_access(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut files: Vec<String> =
        ctx.sys.dir_names("/etc/X11/Xsession.d").into_iter().map(|n| format!("/etc/X11/Xsession.d/{n}")).collect();
    files.push("/etc/profile".into());
    for (_, _, home) in homes {
        files.extend(
            [".xprofile", ".xinitrc", ".xsessionrc", ".xsession", ".profile", ".bashrc", ".config/openbox/autostart"]
                .iter()
                .map(|f| format!("{home}/{f}")),
        );
    }
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let lines: Vec<String> =
            text.lines().map(str::trim).filter(|l| !l.starts_with('#') && opens_x11(l)).map(str::to_string).collect();
        if !lines.is_empty() {
            setting_finding(col, Severity::Medium, "PERS-X11-OPEN", format!("The X11 display is opened to others: {path}"), &path, lines, "xhost + lets other users, or the whole network, read the keyboard and screen and type into your windows. Remove the line, or allow only a named user (xhost +si:localuser:name).");
        }
    }
}

pub fn check_environments(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    check_dbus_and_portals(ctx, col, homes, has_dpkg);
    for (_, _, home) in homes {
        check_kde(ctx, col, home);
        check_kde_addons(ctx, col, home);
        check_gnome(ctx, col, home);
        check_xfce(ctx, col, home);
        desktops::check_home(ctx, col, home);
    }
    desktops::check_system(ctx, col);
    // settings an administrator (or anyone with root) imposes on every GNOME user
    for database in ctx.sys.dir_names("/etc/dconf/db") {
        if !database.ends_with(".d") {
            continue;
        }
        let dir = format!("/etc/dconf/db/{database}");
        for name in ctx.sys.dir_names(&dir) {
            let path = format!("{dir}/{name}");
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            let settings = gvdb::read_keyfile(&text);
            judge_gnome(ctx, col, &path, &settings);
            desktops::judge_settings(ctx, col, &path, &settings);
        }
    }
    check_window_managers(ctx, col, homes);
    check_x11_access(ctx, col, homes);
}
