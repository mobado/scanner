//! Files that root runs by itself and others can change: whoever may change them becomes root the
//! next time they run. The programs and scripts that cron (`/etc/crontab`, `/etc/cron.d`, root's
//! crontab and the `cron.daily` folders), the system's systemd units, udev rules and init scripts
//! start as root, and the files those scripts run in turn, are checked as sudo's commands are
//! (`persistence::python::writable_by`): High when everyone can change the file or a folder above
//! it, Medium when a particular user or group other than root can.

use super::script_languages::{language, Language};
use super::scripts::{script_starts, started_by, STEPS};
use super::starts::{Ran, Start, Starts};
#[allow(unused_imports)]
use super::*;
use crate::modules::persistence::python::{accounts, copy_owner, writable_by, Accounts};

pub const ROOT_RUNS_CHANGEABLE: &str = "PERS-ROOT-CHANGEABLE";

/// The folders whose scripts run-parts runs as root.
const ROOT_SCRIPT_FOLDERS: [&str; 6] = [
    "/etc/cron.hourly/",
    "/etc/cron.daily/",
    "/etc/cron.weekly/",
    "/etc/cron.monthly/",
    "/etc/cron.yearly/",
    "/etc/init.d/",
];

/// The folders of the system's own units (not a user's).
const SYSTEM_UNIT_FOLDERS: [&str; 6] = [
    "/etc/systemd/system/",
    "/run/systemd/system/",
    "/usr/local/lib/systemd/system/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
    "/etc/systemd/system.control/",
];

/// The search path of a script that root runs, for a name written without a path.
const ROOT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Does root run the commands of this line of this starter file?
fn runs_as_root(ctx: &ScanCtx, file: &str, line: &str) -> bool {
    if file == "/etc/crontab" || file.starts_with("/etc/cron.d/") {
        return parse_cron_line(line, true).and_then(|c| c.1).as_deref() == Some("root");
    }
    if file == format!("{CRONTABS}root") || file == "/etc/rc.local" || file == "/etc/anacrontab" {
        return true;
    }
    if ROOT_SCRIPT_FOLDERS.iter().any(|d| file.starts_with(d)) || file.contains("/udev/rules.d/") {
        return true;
    }
    if SYSTEM_UNIT_FOLDERS.iter().any(|d| file.starts_with(d)) {
        // a unit that names another user (or a dynamic one) does not run as root
        let Ok(text) = ctx.sys.read_string_max(file, 1024 * 1024) else { return false };
        return !parse_systemd_unit(&text).iter().any(|(_, key, value)| {
            (key == "User" && !value.is_empty() && value != "root" && value != "0")
                || key == "DynamicUser" && ["yes", "true", "1", "on"].contains(&value.as_str())
        });
    }
    false
}

/// What is found along the files a start leads to: (the file, why it can be changed, the way).
type Changeable = Vec<(String, String, Vec<String>)>;

/// How many files one start is followed to, and how long: a script that others can change may name any
/// number of them.
const FILES_WALKED: usize = 2000;
const START_TIME: std::time::Duration = std::time::Duration::from_secs(30);

/// What a walk from one root start needs and gathers.
struct Walk<'a> {
    ctx: &'a ScanCtx<'a>,
    people: &'a Accounts,
    trusted: &'a BTreeSet<u32>,
    way: Vec<String>,
    seen: BTreeSet<(String, Option<Language>)>,
    found: Changeable,
    /// Whether the start leads to more files than are looked at.
    cut: bool,
}

/// The files a root start leads to, from `path` (step `step`, the first is 1): each checked, and a
/// shell script's own starts followed up to [`STEPS`].
fn walk(w: &mut Walk, (path, by): (&str, Option<Language>), step: usize) {
    if step > STEPS || crate::deadline::passed() || !w.seen.insert((path.to_string(), by)) {
        return;
    }
    if w.seen.len() > FILES_WALKED {
        w.cut = true;
        return;
    }
    let ctx = w.ctx;
    w.way.push(path.to_string());
    // a file on a file system mounted read-only as a whole can only be changed by root
    let fixed = || ctx.sys.on_read_only_file_system(path);
    if let Some(why) = writable_by(ctx, w.people, w.trusted, path).filter(|_| !fixed()) {
        w.found.push((path.to_string(), why, w.way.clone()));
    }
    let target = followed(ctx, path);
    let script = ctx.sys.metadata(&target).is_ok_and(|m| m.is_file())
        && !ctx.sys.open(&target).is_ok_and(|f| programs::starts_as(&f).0 || programs::is_java_archive(&f));
    let text = script.then(|| ctx.sys.read_string_max(&target, 1024 * 1024).ok()).flatten();
    // a shell script's own starts (a script in another language names its files in its own way)
    if let Some(text) = text.filter(|t| language(&target, t, by) == Ok(Language::Shell)) {
        let (started, more) = started_by(&text);
        w.cut |= more;
        let found = |ran: &Ran| Some((script_starts(ctx, &ran.word, None, ROOT_PATH)?, ran.by));
        for (next, by) in started.iter().filter_map(found) {
            walk(w, (&next, by), step + 1);
        }
    }
    w.way.pop();
}

/// One finding for each file that root starts (or that a script root starts runs) and others can
/// change.
pub(super) fn raise_changeable_root_starts(ctx: &ScanCtx, col: &mut Collector, starts: &Starts) {
    let people = accounts(ctx);
    let trusted: BTreeSet<u32> = copy_owner(ctx).into_iter().collect();
    let mut reported: BTreeSet<(String, String)> = BTreeSet::new();
    let mut partly: BTreeSet<String> = BTreeSet::new();
    for ((file, program), Start { line, by, .. }) in starts {
        if !runs_as_root(ctx, file, line) {
            continue;
        }
        let mut w = Walk {
            ctx,
            people: &people,
            trusted: &trusted,
            way: Vec::new(),
            seen: BTreeSet::new(),
            found: Changeable::new(),
            cut: false,
        };
        let ((), late) = crate::deadline::within(START_TIME, || {
            for by in by {
                walk(&mut w, (program, *by), 1);
            }
        });
        if w.cut || late {
            partly.insert(format!("{file} -> {program}"));
        }
        for (path, why, way) in w.found {
            if !reported.insert((file.clone(), path.clone())) {
                continue;
            }
            let everyone = why.starts_with("everyone can write");
            let severity = if everyone { Severity::High } else { Severity::Medium };
            let who = if everyone { "anyone on this computer" } else { "someone other than root" };
            col.push(
                Finding::new(severity, persistence::MODULE, ROOT_RUNS_CHANGEABLE, format!("Root runs a file that others can change: {path}"))
                    .path(file)
                    .evidence(format!("{file}: {}\nroot runs {}\n{why}", clip(line, 300), way.join(" -> ")))
                    .about([format!("{file}: {path}: {why}")])
                    .description(format!("{file} makes root run this file by itself, and {who} can change it (or a folder above it): whoever does becomes root the next time it runs. Make the file and its folders root's own, writable by root only (chown root:root, chmod go-w)."))
                    .verify(Verify::cmd("ls -ld").arg(&path))
                    .verify(Verify::cmd("namei -l").arg(&path))
                    .verify(Verify::cmd("getfacl").arg(&path)),
            );
        }
    }
    if !partly.is_empty() {
        let shown: Vec<&str> = partly.iter().take(8).map(String::as_str).collect();
        col.gap(format!(
            "{} start(s) by root lead to more files than were looked at for who can change them: {}{}",
            partly.len(),
            shown.join(", "),
            if partly.len() > shown.len() { ", …" } else { "" }
        ));
    }
}
