//! Who reads the keyboard, and what kind of session (Wayland or X11) is running.

use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::secrets::foreign_note;
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use std::collections::BTreeSet;

/// Programs that read the keyboard and mouse devices as part of their job.
pub(crate) const INPUT_READERS: [&str; 34] = [
    "systemd",
    "systemd-logind",
    "Xorg",
    "Xwayland",
    "kwin_wayland",
    "gnome-shell",
    "mutter",
    "sway",
    "Hyprland",
    "wayfire",
    "labwc",
    "weston",
    "cosmic-comp",
    "upowerd",
    "thermald",
    "acpid",
    "thd",
    "keyd",
    "input-remapper-service",
    "interception",
    "ydotoold",
    "org_kde_powerdevil",
    "gsd-media-keys",
    "steam",
    "sddm",
    "lightdm",
    "gdm3",
    "bluetoothd",
    "solaar",
    "brltty",
    "touchegg",
    "logid",
    "iio-sensor-proxy",
    "systemd-udevd",
];

/// Names of programs written to record what is typed.
const KEYLOGGERS: [&str; 6] = ["logkeys", "xspy", "lkl", "uberkey", "xkbcat", "xmacrorec2"];

/// Report programs that read the keyboard directly.
pub(super) fn check_input(ctx: &ScanCtx, col: &mut Collector) {
    for p in ctx.processes.iter().filter(|p| !p.is_kernel_thread()) {
        let name = p.display_name();
        let exe = p.exe_path().unwrap_or("");
        let system = ["/usr/", "/opt/"].iter().any(|d| exe.starts_with(d)) && !exe.starts_with("/usr/local/");
        // "xinput test <keyboard>" prints every key pressed in an X11 session
        let spying = KEYLOGGERS.contains(&name.as_str())
            || (name == "xinput"
                && p.cmdline.iter().any(|a| a == "test" || a.starts_with("test-xi") || a == "--test-xi2"));
        let devices: Vec<String> = ctx
            .sys
            .dir_names(format!("/proc/{}/fd", p.pid))
            .into_iter()
            .filter_map(|fd| ctx.sys.read_link(format!("/proc/{}/fd/{fd}", p.pid)))
            .filter(|t| {
                t.starts_with("/dev/input/event")
                    || t.starts_with("/dev/input/mice")
                    || t.starts_with("/dev/input/mouse")
            })
            .collect();
        let expected = system && p.is_clean_program(ctx, &INPUT_READERS);
        if !spying && (devices.is_empty() || expected) {
            continue;
        }
        // an expected reader that runs foreign code is no longer excused, and weighs more; nor
        // is one whose code cannot be seen
        let unexcused = (system && p.is_program(&INPUT_READERS) && !expected).then(|| p.foreign_code(ctx));
        let tainted = unexcused.as_ref().is_some_and(|code| code.is_some());
        let severity = if spying || !system || tainted { Severity::High } else { Severity::Medium };
        let foreign = unexcused.as_ref().map(foreign_note).unwrap_or_else(|| p.mount_note());
        col.push(
            Finding::new(severity, super::MODULE, "PROC-INPUT-READER", format!("Program reads the keyboard or mouse directly: {name}"))
                .evidence(format!(
                    "PID {} UID {} exe={}\ncmdline=\"{}\"\n{}{foreign}",
                    p.pid,
                    p.uid,
                    p.exe.as_deref().unwrap_or("?"),
                    clip(&p.cmdline_str(), 300),
                    clip(&devices.join(", "), 300)
                ))
                .about(std::iter::once(p.subject(ctx)).chain(unexcused.iter().flatten().flatten().map(|code| format!("{} runs {code}", p.subject(ctx)))))
                .description("A program that reads the input devices sees everything typed, passwords included, under both Wayland and X11. Key remappers and game or mouse tools do this on purpose; check that you installed this one. A program written in a script language runs as python3 or similar and cannot be recognised by its file: hide the finding if it is yours.")
                .verify(Verify::cmd("ls -l").arg(format!("/proc/{}/fd", p.pid)).pipe(Verify::cmd("grep input")))
                .verify(Verify::cmd("ps -o pid,user,etime,cmd -p").arg(p.pid)),
        );
    }
}

/// A user's desktop session, from `XDG_SESSION_TYPE` of their programs.
pub(super) struct Session {
    pub uid: u32,
    pub x11: bool,
    pub desktop: String,
}

pub(super) fn sessions(ctx: &ScanCtx) -> Vec<Session> {
    let mut found = BTreeSet::new();
    for p in ctx.processes.iter().filter(|p| !p.is_kernel_thread() && p.uid >= 1000) {
        let Ok(env) = ctx.sys.read_bytes(format!("/proc/{}/environ", p.pid)) else { continue };
        let value = |key: &str| {
            env.split(|b| *b == 0).find_map(|v| String::from_utf8_lossy(v).strip_prefix(key).map(String::from))
        };
        if let Some(kind) = value("XDG_SESSION_TYPE=").filter(|k| k == "x11" || k == "wayland") {
            found.insert((
                p.uid,
                kind == "x11",
                value("XDG_CURRENT_DESKTOP=").unwrap_or_else(|| "unknown desktop".into()),
            ));
        }
    }
    // programs of one session may name the desktop differently ("X-Cinnamon", "Cinnamon"):
    // one entry for each person and kind of session
    let mut one: Vec<Session> = Vec::new();
    for (uid, x11, desktop) in found {
        match one.iter_mut().find(|s| s.uid == uid && s.x11 == x11) {
            Some(session) if session.desktop == "unknown desktop" => session.desktop = desktop,
            Some(_) => {}
            None => one.push(Session { uid, x11, desktop }),
        }
    }
    one
}

/// Say which kind of session each user runs, and for X11 what that means.
pub(super) fn report_sessions(ctx: &ScanCtx, col: &mut Collector, sessions: &[Session]) {
    for session in sessions {
        let Session { uid, desktop, .. } = session;
        if !session.x11 {
            col.note(format!("Desktop session of user {uid}: Wayland ({desktop}). Programs cannot read each other's keyboard input; only the input devices themselves would give that away"));
            continue;
        }
        col.note(format!("Desktop session of user {uid}: X11 ({desktop}). In X11 every program in the session can read what is typed and take pictures of the screen, so an unknown program matters more"));
        let user =
            ctx.accounts.iter().find(|a| a.uid == *uid).map_or_else(|| format!("user {uid}"), |a| a.name.clone());
        let wayland = ["GNOME", "KDE"].iter().any(|name| desktop.to_ascii_uppercase().contains(name));
        let advice = if wayland {
            "Choose the Wayland session at the login screen to close this."
        } else {
            "Cinnamon, MATE, Xfce and LXQt with Openbox use X11 on Debian 13; GNOME and KDE offer a Wayland session at the login screen, which closes this."
        };
        col.push(
            Finding::new(Severity::Info, super::MODULE, "DESK-X11-SESSION", format!("{user}'s session is X11: programs can read each other's typing and screen"))
                .evidence(format!("user {uid}: X11 ({desktop})"))
                .about([format!("user {uid}: X11")])
                .description(format!("In an X11 session every program you run can read everything you type, passwords included, take pictures of the screen and send key presses to other windows, without asking. That makes a program you do not know more dangerous. {advice}"))
                .verify("echo $XDG_SESSION_TYPE"),
        );
    }
}

/// Findings about reading the keyboard or typing into windows weigh more where X11 lets such a
/// program reach every window: Low becomes Medium, and Medium High for a program that no
/// package installed.
pub(super) fn weigh_for_x11(ctx: &ScanCtx, findings: &mut [Finding]) {
    const RULES: [&str; 3] = ["PROC-INPUT-READER", "DESK-INPUT-INJECT", "PERS-X11-OPEN"];
    for f in findings.iter_mut().filter(|f| RULES.contains(&f.rule.as_str())) {
        let process =
            f.evidence.strip_prefix("PID ").and_then(|rest| rest.split_whitespace().next()?.parse::<u32>().ok());
        let exe = process
            .and_then(|pid| ctx.processes.iter().find(|p| p.pid == pid))
            .and_then(|p| p.exe_path().map(str::to_string));
        let packaged = exe.is_some_and(|exe| owned_paths(ctx.sys, std::slice::from_ref(&exe)).contains(&exe));
        let raised = match f.severity {
            Severity::Low => Severity::Medium,
            Severity::Medium if !packaged => Severity::High,
            _ => continue,
        };
        f.severity = raised;
        f.evidence.push_str("\nweighs more here: an X11 session is running, where such a program reaches every window");
    }
}
