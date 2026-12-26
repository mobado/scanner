//! desktop_session: everything tied to a graphical session. Shared XDG standards (autostart,
//! portals, session and login screen scripts), path rules for KDE Plasma, GNOME, Cinnamon, MATE,
//! Xfce, LXQt and lighter window managers, what file managers run from their menus, code inside the
//! desktop shells, keyboard readers, and whether sessions run Wayland or X11. Every finding is
//! labelled with its desktop ([kde], [gnome], [cinnamon], [mate], [xfce], [lxqt], [wm]) or subject
//! ([xdg], [login], [x11], [input]...). On a machine without a graphical desktop (a server), only
//! the checks of keyboard readers, remote screens and users' own autostart entries run, and the
//! baseline notices when a desktop appears.

pub mod addons;
pub mod apps;
pub mod desktops;
pub mod environments;
pub mod files;
pub mod gvdb;
pub mod input;
pub mod media;
pub mod session;
pub mod xdg;

use super::persistence::home_dirs;
use super::{Collector, ScanCtx};

pub const MODULE: &str = crate::names::DESKTOP_SESSION;

const LOGIN_SCREENS: [(&str, &str); 6] = [
    ("/usr/bin/sddm", "sddm"),
    ("/usr/sbin/gdm3", "gdm3"),
    ("/usr/sbin/lightdm", "lightdm"),
    ("/usr/sbin/lxdm", "lxdm"),
    ("/usr/sbin/greetd", "greetd"),
    ("/usr/bin/greetd", "greetd"),
];

/// Display servers, window managers and remote-screen servers.
const GRAPHICAL_PROCESSES: [&str; 20] = [
    "Xorg",
    "Xwayland",
    "gnome-shell",
    "kwin_wayland",
    "kwin_x11",
    "plasmashell",
    "xfce4-session",
    "sway",
    "Hyprland",
    "labwc",
    "wayfire",
    "weston",
    "openbox",
    "i3",
    "lxqt-session",
    "cinnamon",
    "mate-session",
    "Xvnc",
    "x11vnc",
    "Xvfb",
];

/// Evidence that this machine has (or runs) a graphical desktop. Empty on a plain server.
pub fn graphical_signs(ctx: &ScanCtx) -> Vec<String> {
    let mut signs = Vec::new();
    for dir in ["/usr/share/xsessions", "/usr/share/wayland-sessions"] {
        signs.extend(
            ctx.sys
                .dir_names(dir)
                .into_iter()
                .filter(|n| n.ends_with(".desktop"))
                .map(|n| format!("installed: session {n}")),
        );
    }
    signs.extend(
        LOGIN_SCREENS.iter().filter(|(p, _)| ctx.sys.exists(p)).map(|(_, n)| format!("installed: login screen {n}")),
    );
    if ctx.sys.exists("/usr/lib/xorg/Xorg") {
        signs.push("installed: X server".into());
    }
    for p in ctx.processes {
        let name = p.display_name();
        if GRAPHICAL_PROCESSES.contains(&name.as_str()) {
            signs.push(format!("running: {name}"));
        }
    }
    signs.sort();
    signs.dedup();
    signs
}

/// Is this a file that the desktop_session module records for the baseline?
pub fn is_desktop_path(path: &str) -> bool {
    const PARTS: [&str; 58] = [
        "/flatpak/overrides/",
        "/autostart/",
        "/autostart-scripts/",
        "/plasma-workspace/",
        "/etc/X11/",
        "/etc/gdm3/",
        "/etc/sddm",
        "/etc/lightdm/",
        "/dbus-1/",
        "/xdg-desktop-portal/",
        "/.config/sway/",
        "/.config/swayidle/",
        "/.config/i3/",
        "/.i3/",
        "openbox/",
        "lxsession/",
        "/.config/hypr/",
        "/.config/bspwm/",
        "/.config/awesome/",
        "/.config/qtile/",
        "/.config/river/",
        "/.config/labwc/",
        "/.config/wayfire.ini",
        "/.fluxbox/",
        "/.xscreensaver",
        "/etc/sway/",
        "/kwin/",
        "/kglobalaccel/",
        "/plasma/plasmoids/",
        "/.local/share/konsole/",
        "/krunner/dbusplugins/",
        "/.config/powerdevilrc",
        "/.config/powermanagementprofilesrc",
        "/.config/xfce4/",
        "/gnome-session/",
        "/etc/dconf/",
        "/.xprofile",
        "/.xinitrc",
        "/.xsession",
        "/pipewire/",
        "/wireplumber/",
        "/.local/share/applications/",
        "/systemd/linger/",
        "mimeapps.list",
        "/kio/servicemenus/",
        "/kservices5/ServiceMenus/",
        "/share/nautilus/",
        "/nautilus-python/",
        "/share/nemo/",
        "/nemo-python/",
        "/.config/caja/",
        "/caja-python/",
        "/.config/Thunar/",
        "/file-manager/actions/",
        "/.config/mate/",
        "/lxqt/",
        "/share/gnome-shell/extensions/",
        "/share/cinnamon/",
    ];
    PARTS.iter().any(|p| path.contains(p))
}

/// Findings about what a desktop is told to run name the desktop in their title: one settings
/// database holds the settings of several desktops.
fn named_in(title: &str) -> Option<&'static str> {
    const NAMES: [(&str, &str); 10] = [
        ("A Cinnamon ", "cinnamon"),
        ("A Nemo ", "cinnamon"),
        ("A MATE ", "mate"),
        ("A Caja ", "mate"),
        ("An LXQt ", "lxqt"),
        ("A Dolphin ", "kde"),
        ("A Nautilus ", "gnome"),
        ("A Thunar ", "xfce"),
        ("The screen lock of light-locker ", "xfce"),
        ("The screen lock of MATE ", "mate"),
    ];
    NAMES.iter().find(|(start, _)| title.starts_with(start)).map(|(_, label)| *label)
}

/// The label of a finding, from its rule and the file it is about (the first evidence line).
pub fn label_of(rule: &str, evidence: &str) -> &'static str {
    match rule {
        "PERS-KWIN-SCRIPT" | "PERS-KWIN-RULE" => return "kde",
        "PERS-GNOME-EXTENSION" => return "gnome",
        "PERS-CINNAMON-ADDON" => return "cinnamon",
        "PERS-WINDOW-MANAGER" => return "lxqt",
        "DESK-X11-SESSION" => return "x11",
        "DESK-REMOTE-SCREEN" => return "remote",
        "DESK-FLATPAK-OVERRIDE" | "DESK-FLATPAK-REMOTE" | "DESK-FLATPAK-ACCESS" => return "flatpak",
        "DESK-SNAP" => return "snap",
        "DESK-APPIMAGE" => return "appimage",
        "PERS-DM-SCRIPT" => return "login",
        "PERS-X11-OPEN" => return "x11",
        "PROC-INPUT-READER" | "DESK-INPUT-INJECT" | "DESK-INPUT-GROUP" | "DESK-INPUT-OPEN" => return "input",
        "DESK-AUTOLOGIN" | "DESK-LINGER" | "DESK-SESSION-REMOTE" | "DESK-SESSION-ROOT" => return "login",
        "DESK-XSERVER-OPEN" => return "x11",
        "DESK-XWAYLAND-KEYS" => return "kde",
        "DESK-AUDIO-EXEC" | "DESK-AUDIO-NETWORK" | "DESK-AUDIO-VIRTUAL" | "DESK-AUDIO-SCRIPT" | "DESK-RECORDING"
        | "DESK-DEVICE-OPEN" => return "media",
        "DESK-PORTAL-GRANT" => return "portal",
        _ => {}
    }
    let path = evidence.lines().next().unwrap_or("");
    let has = |parts: &[&str]| parts.iter().any(|p| path.contains(p));
    // one settings database holds the settings of several desktops
    let keys = |part: &str| evidence.lines().skip(1).any(|line| line.starts_with(part));
    if keys("/org/cinnamon/") {
        "cinnamon"
    } else if keys("/org/mate/") {
        "mate"
    } else if keys("/apps/light-locker/") {
        "xfce"
    } else if has(&[
        "plasma",
        "autostart-scripts",
        "ksmserverrc",
        "notifyrc",
        "khotkeysrc",
        "kglobalaccel",
        "kioslaverc",
        "kwin",
        "kscreenlocker",
        "/kio/",
        "ServiceMenus",
    ]) {
        "kde"
    } else if has(&["/etc/gdm3", "/etc/sddm", "/etc/lightdm"]) {
        "login"
    } else if has(&["/nemo", "cinnamon"]) {
        "cinnamon"
    } else if has(&["/caja", "/mate"]) {
        "mate"
    } else if has(&["lxqt", "file-manager/actions"]) {
        "lxqt"
    } else if has(&["dconf", "gnome", "nautilus"]) {
        "gnome"
    } else if has(&["xfce", "Thunar"]) {
        "xfce"
    } else if has(&[
        "/sway",
        "/i3/",
        "/.i3/",
        "/hypr/",
        "openbox",
        "lxsession",
        "labwc",
        "wayfire",
        "fluxbox",
        "xscreensaver",
    ]) {
        "wm"
    } else {
        "xdg"
    }
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let first = col.findings.len();
    // a program that records the keyboard or shares the screen matters on every machine
    input::check_input(ctx, col);
    let sessions = input::sessions(ctx);
    apps::check_remote_screens(ctx, col);
    session::check_input_reach(ctx, col);
    let signs = graphical_signs(ctx);
    let homes = home_dirs(ctx, &ctx.accounts);
    if signs.is_empty() {
        col.note("desktop_session: no graphical desktop was found on this machine, so the desktop checks were skipped, except for autostart entries in home folders (the baseline reports if a desktop appears)");
        xdg::check_autostart(ctx, col, &homes, false);
    } else {
        col.inventory.shell_addons.get_or_insert_default();
        xdg::check_xdg(ctx, col, &homes);
        environments::check_environments(ctx, col, &homes);
        files::check_file_managers(ctx, col, &homes);
        addons::check_system(ctx, col);
        apps::check_apps(ctx, col, &homes);
        session::check_session(ctx, col, &homes);
        media::check_media(ctx, col, &homes);
        xdg::check_user_launchers(ctx, col, &homes);
        xdg::check_mime_handlers(ctx, col, &homes);
        input::report_sessions(ctx, col, &sessions);
    }
    if sessions.iter().any(|s| s.x11) {
        input::weigh_for_x11(ctx, &mut col.findings[first..]);
    }
    col.inventory.desktop = Some(signs);
    for f in col.findings.iter_mut().skip(first) {
        let label = named_in(&f.title).unwrap_or_else(|| label_of(&f.rule, &f.evidence));
        f.title = format!("[{label}] {}", f.title);
        f.module = MODULE.to_string();
    }
}
