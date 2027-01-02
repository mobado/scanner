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

/// The folders of the system's own units (not a user's), the first that has a file counting.
const SYSTEM_UNIT_FOLDERS: [&str; 6] = [
    "/etc/systemd/system.control/",
    "/etc/systemd/system/",
    "/run/systemd/system/",
    "/usr/local/lib/systemd/system/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
];

/// The search path of a script that root runs, for a name written without a path.
const ROOT_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";

/// Is this user root, by name, number or an account of its own with root's number?
pub(super) fn is_root(ctx: &ScanCtx, user: &str) -> bool {
    ["root", "0", "#0"].contains(&user) || ctx.accounts.iter().any(|a| a.uid == 0 && a.name == user)
}

/// Whose rights the commands of a starter file run with.
pub(super) enum Runner {
    Root,
    /// Each line of the table names its user.
    Table,
    /// A system unit: whether its user is root. A command's own `+` or `!` gives it root's rights.
    Unit(bool),
    /// Someone other than root.
    Other,
}

impl Runner {
    pub fn of(ctx: &ScanCtx, file: &str, text: &str) -> Self {
        if file == "/etc/crontab" || file.starts_with("/etc/cron.d/") {
            return Runner::Table;
        }
        if file == format!("{CRONTABS}root") || file == "/etc/rc.local" || file == "/etc/anacrontab" {
            return Runner::Root;
        }
        if ROOT_SCRIPT_FOLDERS.iter().any(|d| file.starts_with(d)) || file.contains("/udev/rules.d/") {
            return Runner::Root;
        }
        if SYSTEM_UNIT_FOLDERS.iter().any(|d| file.starts_with(d)) {
            return Runner::Unit(unit_runs_as_root(ctx, file, text));
        }
        Runner::Other
    }

    /// Does root run what this line starts?
    pub fn is_root(&self, ctx: &ScanCtx, line: &str) -> bool {
        match self {
            Runner::Root => true,
            Runner::Other => false,
            Runner::Table => parse_cron_line(line, true).and_then(|c| c.1).is_some_and(|user| is_root(ctx, &user)),
            Runner::Unit(root) => {
                let command = line.split_once('=').map_or("", |(_, value)| value.trim_start());
                *root || command.chars().take_while(|c| "-@:+!|".contains(*c)).any(|c| c == '+' || c == '!')
            }
        }
    }
}

/// How many bytes of a unit file or a drop-in are read, and how many drop-ins of one unit.
const UNIT_BYTES: u64 = 1024 * 1024;
const DROP_INS: usize = 200;

/// Does a system unit run its commands as root: `User=` and `DynamicUser=` from the unit's file and
/// all its drop-ins in systemd's order, the last one counting and an empty `User=` being root again?
/// `file` is the unit's file or one of its drop-ins.
fn unit_runs_as_root(ctx: &ScanCtx, file: &str, text: &str) -> bool {
    let folder = file.rsplit_once('/').map_or("", |(folder, _)| folder);
    let drop_in_of = basename(folder).strip_suffix(".d");
    let unit = drop_in_of.unwrap_or(basename(file));
    let (stem, kind) = unit.rsplit_once('.').unwrap_or((unit, ""));
    // `service.d` and `foo-.service.d` hold settings for many units: judged by themselves
    let many = kind.is_empty() || stem.ends_with('-');
    let mut texts = Vec::new();
    if drop_in_of.is_none() || many {
        texts.push(text.to_string());
    } else {
        // the unit's own file, or its template's
        let template = stem.split_once('@').map(|(name, _)| format!("{name}@.{kind}"));
        let own = [Some(unit.to_string()), template].into_iter().flatten().find_map(|name| {
            let mut places = SYSTEM_UNIT_FOLDERS.iter().map(|d| format!("{d}{name}"));
            places.find_map(|path| ctx.sys.read_string_max(&path, UNIT_BYTES).ok())
        });
        texts.extend(own);
    }
    if !many {
        texts.extend(drop_ins(ctx, stem, kind).iter().filter_map(|p| ctx.sys.read_string_max(p, UNIT_BYTES).ok()));
    }
    let (mut user, mut dynamic) = (String::new(), false);
    for (section, key, value) in texts.iter().flat_map(|text| parse_systemd_unit(text)) {
        match key.as_str() {
            _ if section != "Service" => {}
            "User" => user = value,
            "DynamicUser" => {
                dynamic = ["yes", "true", "1", "on", "y", "t"].contains(&value.to_ascii_lowercase().as_str());
            }
            _ => {}
        }
    }
    if user.is_empty() {
        return !dynamic;
    }
    let as_root = |unit: &str| is_root(ctx, &persistence::fill_specifiers(&user, unit, "", true));
    // a template's user may be named by the instance: `User=%i`
    let template = stem.ends_with('@') && (user.contains("%i") || user.contains("%I"));
    as_root(unit) || template && instances(ctx, stem, kind).iter().any(|instance| as_root(instance))
}

/// The drop-ins of a unit in the order systemd reads them: by file name, where the one in the
/// folder that names the unit most closely, and then the first of the unit folders, counts.
fn drop_ins(ctx: &ScanCtx, stem: &str, kind: &str) -> Vec<String> {
    let mut names = vec![format!("{stem}.{kind}.d")];
    if let Some((name, _)) = stem.split_once('@').filter(|(_, instance)| !instance.is_empty()) {
        names.push(format!("{name}@.{kind}.d"));
    }
    names.extend(stem.rmatch_indices('-').take(16).map(|(at, _)| format!("{}.{kind}.d", &stem[..=at])));
    names.push(format!("{kind}.d"));
    let mut found: BTreeMap<String, String> = BTreeMap::new();
    for folder in names.iter().flat_map(|name| SYSTEM_UNIT_FOLDERS.iter().map(move |d| format!("{d}{name}"))) {
        for name in ctx.sys.dir_names(&folder).into_iter().filter(|n| n.ends_with(".conf")) {
            if found.len() < DROP_INS {
                found.entry(name.clone()).or_insert_with(|| format!("{folder}/{name}"));
            }
        }
    }
    found.into_values().collect()
}

/// The instances of a template that are started at boot, by the links in the `.wants` folders.
fn instances(ctx: &ScanCtx, stem: &str, kind: &str) -> BTreeSet<String> {
    let end = format!(".{kind}");
    let mut found = BTreeSet::new();
    for folder in SYSTEM_UNIT_FOLDERS {
        let wants = ctx.sys.dir_names(folder.trim_end_matches('/'));
        for name in wants.iter().filter(|n| n.ends_with(".wants") || n.ends_with(".requires")) {
            let links = ctx.sys.dir_names(format!("{folder}{name}"));
            found.extend(
                links
                    .into_iter()
                    .filter(|l| l.len() > stem.len() + end.len() && l.starts_with(stem) && l.ends_with(&end)),
            );
        }
    }
    found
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
        let as_root = |ran: &&Ran| ran.user.as_deref().is_none_or(|user| is_root(ctx, user));
        let found = |ran: &Ran| Some((script_starts(ctx, &ran.word, None, ROOT_PATH)?, ran.by));
        for (next, by) in started.iter().filter(as_root).filter_map(found) {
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
    for ((file, program), Start { as_root, .. }) in starts {
        let Some((line, _)) = as_root.first() else { continue };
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
            for (_, by) in as_root {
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
