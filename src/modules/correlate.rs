//! Correlation after the modules have run: findings about the same program, linked by file,
//! process and time.
//!
//! Taken one at a time, a program in a home folder that listens on a port and a cron job that
//! starts it are each something a user may well have set up. Together with a program that removed
//! itself, or one started from a temporary or download folder in the same minute, they are what an
//! intrusion looks like. [`link`] reports that as one Critical finding, and [`fold`] lists the
//! findings it builds on under it.
//!
//! [`raise_unpackaged_starts`] needs no baseline: whatever automatically starts a program of no
//! package is High. [`raise_new_reboot_jobs`] needs one: an `@reboot` job that starts a new program.

use super::common::{clip, is_appimage_mount, program_words, risky_home_place, split_quoted};
use super::desktop_session::{desktops, environments, files};
use super::net_proc::{exposure, ip_is_link_local, ip_is_loopback, names_match, Connection};
use super::netwatch::{is_public, SENDING};
use super::persistence::keys::in_writable_place;
use super::persistence::{is_any_unit, parse_cron_line, parse_unit, EXEC_KEYS};
use super::{desktop_session, persistence, sandboxes, Collector, ScanCtx};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::pkgverify::packages_of;
use crate::procinfo::{basename, ProcInfo};
use crate::programs;
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MODULE: &str = "correlation";
/// Rule id: several findings point to the same program.
pub const SAME_PROGRAM: &str = "CORR-SAME-PROGRAM";
/// Rule id: something automatically starts a program of no package, and no other finding covers it.
pub const STARTS_UNOWNED: &str = "PERS-STARTS-UNOWNED";
/// Rule id: a program of no package runs from the download folder and connects to the internet.
pub const DOWNLOAD_CALLS_OUT: &str = "CORR-DOWNLOAD-CALLS-OUT";

/// Processes started within this many ticks of each other started together (the kernel counts in
/// 1/100 seconds).
const SAME_TIME_TICKS: u64 = 60 * 100;

/// The maximum part of a file that starts programs that is read.
const STARTER_BYTES: u64 = 1024 * 1024;

/// Where packages install programs: without dpkg's records to check, these count as packaged.
const PACKAGE_PLACES: [&str; 6] = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/"];

/// Other package systems, which dpkg knows nothing about.
const OTHER_PACKAGES: [&str; 4] = ["/snap/", "/app/", "/var/lib/flatpak/", "/nix/store/"];

const CRONTABS: &str = "/var/spool/cron/crontabs/";

/// Is a path where packages install programs (and not in /usr/local)?
pub(crate) fn among_packaged_programs(path: &str) -> bool {
    ["/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/", "/lib/"]
        .iter()
        .any(|d| path.starts_with(d))
}

/// [`unpackaged`], plus the programs running from memory, which no package can own.
pub(crate) fn of_no_package(ctx: &ScanCtx, paths: &[String]) -> BTreeSet<String> {
    let mut found = unpackaged(ctx, paths);
    found.extend(paths.iter().filter(|p| p.starts_with("/memfd:")).cloned());
    found
}

/// Which of these programs belong to no package?
pub(crate) fn unpackaged(ctx: &ScanCtx, paths: &[String]) -> BTreeSet<String> {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let owned = if has_dpkg { packages_of(ctx.sys, paths) } else { Default::default() };
    paths
        .iter()
        .filter(|p| p.starts_with('/') && !["/proc/", "/memfd:"].iter().any(|d| p.starts_with(d)))
        .filter(|p| !OTHER_PACKAGES.iter().any(|d| p.starts_with(d)) && !is_appimage_mount(ctx.sys, p))
        .filter(|p| !owned.contains_key(*p) && (has_dpkg || !PACKAGE_PLACES.iter().any(|d| p.starts_with(d))))
        .cloned()
        .collect()
}

/// The home folder that "~" stands for in a file: the crontab's user, or the home the file is in.
fn home_for(ctx: &ScanCtx, file: &str, user: Option<&str>) -> Option<String> {
    let of = |name: &str| ctx.accounts.iter().find(|a| a.name == name).map(|a| a.home.clone());
    if let Some(name) = file.strip_prefix(CRONTABS).or(user) {
        return of(name);
    }
    if let Some(rest) = file.strip_prefix("/home/") {
        return Some(format!("/home/{}", rest.split_once('/')?.0));
    }
    // the system's own files run as root
    Some("/root".into())
}

/// Does this line name the program as a separate word?
fn names(line: &str, program: &str) -> bool {
    // (a finding's evidence has several lines)
    const BEFORE: &str = " \t\n=\"';&|(:-@+!`";
    const AFTER: &str = " \t\n\"';&|)<>`";
    line.match_indices(program).any(|(at, _)| {
        line[..at].chars().next_back().is_none_or(|c| BEFORE.contains(c))
            && line[at + program.len()..].chars().next().is_none_or(|c| AFTER.contains(c))
    })
}

/// The ways a file may write a program's path: "~/x" for one in the home folder it refers to.
fn forms(program: &str, home: Option<&str>, file: &str) -> Vec<String> {
    let mut forms = vec![program.to_string()];
    if let Some(rest) = home.and_then(|h| program.strip_prefix(&format!("{h}/"))) {
        forms.extend(["~/", "$HOME/", "${HOME}/", "%h/"].iter().map(|start| format!("{start}{rest}")));
        // cron starts its jobs in the home folder
        if file.starts_with(CRONTABS) {
            forms.push(format!("./{rest}"));
        }
    }
    forms
}

/// The lines of the starter files that start this program: (file, line).
fn starters(program: &str, files: &[(String, String, Option<String>)]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (file, text, home) in files {
        let forms = forms(program, home.as_deref(), file);
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
            if forms.iter().any(|form| names(line, form)) {
                found.push((file.clone(), clip(line, 200)));
            }
        }
    }
    found
}

/// Is it a raw socket that sends packets the program builds itself?
fn sends_its_own(c: &Connection) -> bool {
    c.proto.starts_with("raw") && SENDING.iter().any(|&p| c.state == super::netwatch::protocol_name(p))
}

/// What connects the program to the internet: a connection to an address there, one being set up,
/// or a raw socket that sends there.
fn to_the_internet(c: &Connection) -> Option<String> {
    if sends_its_own(c) {
        return Some(format!("sends packets it builds itself through a raw socket ({})", c.state));
    }
    let remote: IpAddr = c.remote_addr.parse().ok()?;
    (!c.listening
        && ["ESTABLISHED", "SYN_SENT"].contains(&c.state.as_str())
        && c.remote_port != 0
        && is_public(&remote))
    .then(|| format!("connects to {} port {}", c.remote_addr, c.remote_port))
}

/// What a socket of the program shows: who it talks to, or who can reach it.
fn on_network(c: &Connection) -> Option<String> {
    if sends_its_own(c) {
        return to_the_internet(c);
    }
    let local: IpAddr = c.local_addr.parse().ok()?;
    if c.listening {
        return (!ip_is_loopback(&local) && !ip_is_link_local(&local))
            .then(|| format!("listens on {} port {}, reachable from {}", c.proto, c.local_port, exposure(&local)));
    }
    let remote: IpAddr = c.remote_addr.parse().ok()?;
    (c.remote_port != 0 && !remote.is_unspecified() && !ip_is_loopback(&remote))
        .then(|| format!("connects to {} port {}", c.remote_addr, c.remote_port))
}

/// Has the program file been deleted, with nothing put in its place? (An update replaces the file.)
pub(crate) fn removed_itself(ctx: &ScanCtx, p: &ProcInfo) -> bool {
    p.exe_deleted() && p.exe_path().is_some_and(|path| ctx.sys.symlink_metadata(path).is_err())
}

/// The program that started this one, directly or through shells ("program -> sh -c -> what it
/// dropped"), and deleted its own file from a place users can write to (or ran from memory).
fn removed_starter<'a>(ctx: &ScanCtx<'a>, p: &ProcInfo) -> Option<&'a ProcInfo> {
    let processes: &'a [ProcInfo] = ctx.processes;
    let parent = |p: &ProcInfo| processes.iter().find(|q| q.pid == p.ppid && p.ppid > 1);
    let mut q = parent(p)?;
    for _ in 0..4 {
        let hid = q.claimed().is_none()
            && removed_itself(ctx, q)
            && q.exe_path()
                .is_some_and(|e| (in_writable_place(e) || e.starts_with("/memfd:")) && !updated_away(ctx, e));
        if hid {
            return Some(q);
        }
        if !ctx.cfg.is_shell(&q.display_name()) {
            break;
        }
        q = parent(q)?;
    }
    None
}

/// The system program a process claims to be while it runs another file: its command line names a
/// path among the system's programs ("/usr/bin/sshd"), or the bare name of an installed one
/// ("sshd"). Shells and interpreters, which name scripts that way, are excluded.
fn borrowed_name<'a>(ctx: &ScanCtx, p: &'a ProcInfo) -> Option<&'a str> {
    let exe = basename(p.exe_path()?);
    let word = p.cmdline.first()?.split([' ', ':']).next()?.trim_start_matches('-');
    let name = basename(word);
    let runs_scripts = |name: &str| ctx.cfg.is_interpreter(name) || ctx.cfg.is_shell(name);
    if name.is_empty() || names_match(name, exe) || runs_scripts(name) || runs_scripts(exe) {
        return None;
    }
    if word.starts_with('/') {
        return ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"]
            .iter()
            .any(|folder| word.starts_with(folder))
            .then_some(word);
    }
    let installed: Vec<String> = ["/usr/sbin", "/usr/bin"]
        .iter()
        .map(|folder| format!("{folder}/{word}"))
        .filter(|path| ctx.sys.exists(path))
        .collect();
    (!word.contains('/') && !packages_of(ctx.sys, &installed).is_empty()).then_some(word)
}

/// Hidden files with the content of a running program, among the programs the file checks found
/// hidden in home and temporary folders: copies the program made of itself. A hidden name, or a
/// hidden folder of its own (not just ".cache" or ".config"), counts as hidden.
fn hidden_copies(ctx: &ScanCtx, col: &Collector, program: &str, facts: &programs::Facts) -> Vec<String> {
    let mut found = BTreeSet::new();
    for finding in col.findings.iter().filter(|f| ["FS-HOME-HIDDEN-PROGRAM", "FS-TMP-EXEC"].contains(&f.rule.as_str()))
    {
        for line in finding.evidence.lines() {
            let path = line.split(" (").next().unwrap_or("");
            let hidden = path.split('/').any(|part| {
                part.starts_with('.') && part.len() > 1 && ![".cache", ".config", ".local", ".var"].contains(&part)
            });
            if !path.starts_with('/')
                || path == program
                || !hidden
                || !ctx.sys.metadata(path).is_ok_and(|m| m.len() == facts.bytes)
            {
                continue;
            }
            if programs::at(ctx.sys, path).is_some_and(|copy| copy.sha256 == facts.sha256 && copy.whole == facts.whole)
            {
                found.insert(path.to_string());
            }
        }
    }
    found.into_iter().collect()
}

/// "app-1.2.3" and "app-1.10.0" are the same name with other numbers: "app-#.#.#".
fn without_numbers(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        match c.is_ascii_digit() {
            false => out.push(c),
            true if !out.ends_with('#') => out.push('#'),
            true => {}
        }
    }
    out
}

/// Does the name contain a version number ("2.1.0", "tool-1.4")?
fn versioned(name: &str) -> bool {
    name.as_bytes().windows(3).any(|w| w[0].is_ascii_digit() && w[1] == b'.' && w[2].is_ascii_digit())
}

/// Did an update most likely remove the file? An update leaves another version next to what is
/// gone: next to the file ("versions/2.1.9" -> "2.1.10"), or next to the folder that went with it
/// ("app-1.2/" -> "app-1.3/"). A missing folder alone proves nothing: a program can remove its
/// whole folder.
pub(crate) fn updated_away(ctx: &ScanCtx, program: &str) -> bool {
    if ctx.cfg.is_temp_path(program) || program.starts_with("/memfd:") {
        return false;
    }
    // the first component of the path that is gone
    let mut there = String::new();
    for name in program.split('/').filter(|part| !part.is_empty()) {
        let path = format!("{there}/{name}");
        if ctx.sys.symlink_metadata(&path).is_ok() {
            there = path;
            continue;
        }
        let file = path == program;
        // a file name needs a version number; a folder name a digit among other characters
        let numbered = if file { versioned(name) } else { name.bytes().any(|b| b.is_ascii_digit()) };
        let same = without_numbers(name);
        let parent = if there.is_empty() { "/" } else { there.as_str() };
        return numbered
            && same != "#"
            && ctx.sys.dir_names(parent).iter().any(|other| {
                without_numbers(other) == same
                    && (file || ctx.sys.symlink_metadata(format!("{there}/{other}")).is_ok_and(|m| m.is_dir()))
            });
    }
    false
}

/// Is the path directly in a home folder?
fn loose_in_home(path: &str) -> bool {
    path.strip_prefix("/home/")
        .and_then(|r| r.split_once('/'))
        .map(|(_, rest)| rest)
        .or_else(|| path.strip_prefix("/root/"))
        .is_some_and(|rest| !rest.contains('/'))
}

/// How strongly a linked program indicates something about this one.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Sign {
    /// It deleted itself, or runs from a temporary or download folder or the trash: starting at the
    /// same time as it is a sign.
    Strong,
    /// It is directly in a home folder or has a hidden name. Many of a user's own programs start
    /// together at login, so only a parent or child counts.
    Family,
}

fn sign(ctx: &ScanCtx, path: &str, removed: bool) -> Option<Sign> {
    // an AppImage is an application a user keeps wherever they downloaded it
    let app_image = path.to_ascii_lowercase().ends_with(".appimage");
    let place = risky_home_place(path, ctx.cfg);
    if removed
        || ctx.cfg.is_temp_path(path)
        || !app_image && matches!(place, Some("the download folder" | "the wastebasket"))
    {
        Some(Sign::Strong)
    } else if !app_image && (loose_in_home(path) || place == Some("a hidden file")) {
        Some(Sign::Family)
    } else {
        None
    }
}

/// What ties `program` to something that hides itself: it deleted its own file, or it started
/// together with, or is the parent or child of, a program that hides (see [`Sign`]).
fn linked<'a>(
    ctx: &ScanCtx,
    program: &str,
    group: &[&ProcInfo],
    programs: &BTreeMap<String, Vec<&'a ProcInfo>>,
) -> Vec<(String, Option<&'a ProcInfo>)> {
    let mut out = Vec::new();
    if let Some(p) = group.iter().find(|p| removed_itself(ctx, p)) {
        out.push((format!("PID {} removed the file it was started from: {program}", p.pid), None));
    }
    let folder = program.rsplit_once('/').map(|(dir, _)| dir).unwrap_or("");
    for (other, processes) in programs.iter().filter(|(other, _)| other.as_str() != program) {
        for q in processes {
            let removed = removed_itself(ctx, q);
            // the parts of one application start together from its folder
            let same_application = !removed && !loose_in_home(program) && other.starts_with(&format!("{folder}/"));
            let Some(sign) = sign(ctx, other, removed).filter(|_| !same_application) else { continue };
            let what = format!("PID {} runs {other}{}", q.pid, if removed { ", which has been deleted" } else { "" });
            let family = group.iter().find(|p| q.ppid == p.pid || p.ppid == q.pid);
            let together = group
                .iter()
                .filter_map(|p| Some((p, p.start_ticks?.abs_diff(q.start_ticks?))))
                .filter(|(_, apart)| sign == Sign::Strong && *apart <= SAME_TIME_TICKS)
                .min_by_key(|(_, apart)| *apart);
            let how = match (together, family) {
                (Some((p, apart)), _) => format!("started {} s apart from PID {}", apart / 100, p.pid),
                (None, Some(p)) => format!("parent or child of PID {}", p.pid),
                (None, None) => continue,
            };
            out.push((format!("{what}; {how}"), Some(*q)));
            // one line per program is enough
            break;
        }
    }
    out
}

/// The start time of a process, in seconds since 1970.
fn started(boot: i64, p: &ProcInfo) -> Option<i64> {
    // the kernel counts these in 1/100 seconds
    Some(boot + i64::try_from(p.start_ticks? / 100).ok()?)
}

/// For a program run by root: what ties it to the rest of the scan's findings, as (description,
/// file). The program and the unit that starts it pose as parts of the system, or a world-writable
/// file was changed in the minute it started.
fn system_signs(
    ctx: &ScanCtx,
    col: &Collector,
    program: &str,
    group: &[&ProcInfo],
    starts: &[(String, String)],
) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let found = |rule: &'static str| col.findings.iter().filter(move |f| f.rule == rule);
    if among_packaged_programs(program) {
        let units: BTreeSet<&str> = found("PERS-UNOWNED-UNIT").filter_map(|f| f.evidence.lines().next()).collect();
        // a unit that only a package's file list claims belongs to no package either
        let listed = ctx.sys.false_listings();
        if let Some((unit, _)) = starts
            .iter()
            .find(|(file, _)| units.contains(file.as_str()) || is_any_unit(basename(file)) && listed.contains_key(file))
        {
            out.push((format!("{program} and {unit}, which starts it, both lie among the packages' files, and no package installed either"), unit.clone()));
        }
    }
    let boot = ctx
        .sys
        .read_string("/proc/stat")
        .ok()
        .and_then(|t| t.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse::<i64>().ok());
    let Some(boot) = boot else { return out };
    for file in
        found("FS-WORLD-WRITABLE").filter_map(|f| f.title.strip_prefix("World-writable file in a system location: "))
    {
        let Ok(meta) = ctx.sys.symlink_metadata(file) else { continue };
        let near = group.iter().filter_map(|p| {
            let start = started(boot, p)?;
            let apart = (meta.mtime() - start).abs().min((meta.ctime() - start).abs());
            (apart <= SAME_TIME_TICKS as i64 / 100 && file != program).then_some((apart, p.pid))
        });
        if let Some((apart, pid)) = near.min() {
            out.push((
                format!("{file}, a file everyone may write to, changed {apart} s from when PID {pid} started"),
                file.to_string(),
            ));
        }
    }
    out
}

/// What identifies the findings about one linked program (see [`fold`]).
#[derive(Debug, Clone, Default)]
pub struct Linked {
    /// The title of the Critical finding.
    pub title: String,
    /// The program, and the programs linked to it.
    pub programs: Vec<String>,
    pub hashes: Vec<String>,
    pub pids: Vec<u32>,
    /// The lines that start it, as "file: line".
    pub entries: Vec<String>,
    /// The files that start it, the links that enable those, and the files that tie it to other findings.
    pub files: Vec<String>,
}

impl Linked {
    /// Is the finding only about this program and what belongs to it?
    fn covers(&self, f: &Finding) -> bool {
        let shown = crate::display::line;
        let mentions = |text: &str| {
            self.programs.iter().any(|p| names(text, &shown(p)))
                || self.hashes.iter().any(|h| text.contains(h.as_str()))
                || self.entries.iter().any(|e| text.contains(&shown(e)))
        };
        let about_file = |text: &str| {
            self.files.iter().map(|file| shown(file)).any(|file| {
                // a unit or a menu entry starts one thing; a table or a script may start others
                let whole = file.ends_with(".service") || file.ends_with(".desktop");
                text == file || text.starts_with(&format!("{file} ")) || whole && text.starts_with(&format!("{file}:"))
            })
        };
        if !f.subjects.is_empty() {
            return f.subjects.iter().all(|s| mentions(s) || about_file(s));
        }
        let first = f.evidence.lines().next().unwrap_or("");
        self.pids.iter().any(|pid| first.starts_with(&format!("PID {pid} ")))
            || mentions(&f.evidence)
            || about_file(first)
    }
}

/// List each finding that a linked Critical finding builds on under it.
pub fn fold(findings: &mut [Finding], linked: &[Linked]) {
    for link in linked {
        let title = crate::display::line(&link.title);
        // a Critical finding that is hidden or approved takes nothing with it
        if !findings.iter().any(|f| f.rule == SAME_PROGRAM && f.title == title) {
            continue;
        }
        for f in findings.iter_mut().filter(|f| f.rule != SAME_PROGRAM && f.part_of.is_none()) {
            if link.covers(f) {
                f.part_of = Some(title.clone());
            }
        }
    }
}

/// The processes that run a file posing as another, with nothing to explain it, keyed by that file
/// as reachable from here: key -> (the path it shows, the processes).
fn pretenders<'a>(ctx: &ScanCtx<'a>) -> BTreeMap<String, (String, Vec<&'a ProcInfo>)> {
    sandboxes::posing(ctx)
        .into_iter()
        .filter(|posing| posing.unexplained)
        .filter_map(|posing| {
            let exe = posing.processes[0].exe_path()?;
            let real = if exe.starts_with("/proc/") {
                exe.to_string()
            } else {
                format!("/proc/{}/root{exe}", posing.processes[0].pid)
            };
            let processes: Vec<&ProcInfo> = posing.processes.into_iter().filter(|p| p.state != 'Z').collect();
            (!processes.is_empty()).then(|| (real, (posing.claimed.to_string(), processes)))
        })
        .collect()
}

/// A Critical finding for each program of no package that shows one of these sets of signs:
///
/// * it starts automatically, is on the network, and deleted its own file, is linked to a program
///   that hides (see [`linked`]), or is run by root and tied to other findings (see
///   [`system_signs`]);
/// * root runs it from a place users can write to, and it talks to the internet. Nothing needs to
///   start it: Mirai and much other post-intrusion malware lives only until a restart;
/// * its file poses as another program (see [`sandboxes::posing`]), or it cleared its name and
///   command line, and it is on the network;
/// * it deleted its own file from a place users can write to (or runs from memory), and it is on
///   the network. Nothing needs to start it either;
/// * it is directly in a home folder, in a temporary or download folder, or has a hidden name; it
///   is on the network; and such a deleted program started it (see [`removed_starter`]) or it
///   claims to be a system program (see [`borrowed_name`]); a UPX-packed program started that way
///   needs no network;
/// * it runs from such a place, and a hidden copy of the same file is in a home or temporary
///   folder (see [`hidden_copies`]). Nothing needs to be on the network.
pub fn link(ctx: &ScanCtx, col: &mut Collector) {
    let own = crate::procinfo::own_exe(ctx.sys);
    let mut processes: BTreeMap<String, Vec<&ProcInfo>> = BTreeMap::new();
    for p in ctx.processes.iter().filter(|p| !p.is_kernel_thread() && p.state != 'Z' && !p.forged()) {
        if let Some(exe) = p.exe_path().filter(|e| own.as_deref() != Some(*e)) {
            processes.entry(exe.to_string()).or_default().push(p);
        }
    }
    let paths: Vec<String> = processes.keys().cloned().collect();
    let free = of_no_package(ctx, &paths);
    processes.retain(|path, _| free.contains(path));
    // a path invented in a namespace is not trusted: such processes are keyed by the file that really runs
    let mut pretends: BTreeMap<String, String> = BTreeMap::new();
    for (real, (claimed, group)) in pretenders(ctx) {
        pretends.insert(real.clone(), claimed);
        processes.insert(real, group);
    }
    if processes.is_empty() {
        return;
    }
    let files: Vec<(String, String, Option<String>)> = col
        .inventory
        .persistence_files
        .keys()
        .filter(|file| starts_by_itself(file))
        .filter_map(|file| {
            Some((file.clone(), ctx.sys.read_string_max(file, STARTER_BYTES).ok()?, home_for(ctx, file, None)))
        })
        .collect();
    let mut found = Vec::new();
    let mut folds = Vec::new();
    for (program, group) in &processes {
        // something starts it automatically
        let starts = starters(program, &files);
        let sockets: BTreeSet<u64> = group.iter().flat_map(|p| p.socket_fds.iter().map(|(_, inode)| *inode)).collect();
        let its: Vec<&Connection> = col
            .inventory
            .connections
            .iter()
            .filter(|c| sockets.contains(&c.inode) || c.pid.is_some_and(|pid| group.iter().any(|p| p.pid == pid)))
            .collect();
        let mut network: BTreeSet<String> = its.iter().filter_map(|c| on_network(c)).collect();
        // root runs it (a program in a container runs the container's files)
        let as_root = group.iter().find(|p| (p.uid == 0 || p.euid == Some(0)) && p.claimed().is_none());
        let internet: BTreeSet<String> = its.iter().filter_map(|c| to_the_internet(c)).collect();
        let loose_root = as_root.filter(|_| in_writable_place(program) && !internet.is_empty());
        // what hides, or ties it to the system's files
        let mut ties = linked(ctx, program, group, &processes);
        let mut tie_files = Vec::new();
        if as_root.is_some() {
            for (what, file) in system_signs(ctx, col, program, group, &starts) {
                ties.push((what, None));
                tie_files.push(file);
            }
        }
        // a package's file list claims it, or what starts it, without a checksum
        let listed = ctx.sys.false_listings();
        for file in std::iter::once(program).chain(starts.iter().map(|(file, _)| file).collect::<BTreeSet<_>>()) {
            if let Some((package, _)) = listed.get(file.as_str()) {
                ties.push((format!("{file} is listed as part of {package}, but nothing else bears that out"), None));
                tie_files.push(file.clone());
            }
        }
        let claimed = pretends.get(program);
        let disguised = claimed.filter(|_| !network.is_empty());
        if let Some(claimed) = claimed {
            ties.insert(0, (format!("PID {}'s program file pretends to be {claimed}", group[0].pid), None));
        }
        let erased = group.iter().find(|p| claimed.is_none() && p.name_erased()).filter(|_| !network.is_empty());
        if let Some(p) = erased {
            ties.insert(0, (format!("PID {} wiped its name and command line", p.pid), None));
        }
        let persisted = !starts.is_empty() && !network.is_empty() && !ties.is_empty();
        let vanished = !network.is_empty()
            && group.iter().any(|p| p.claimed().is_none() && removed_itself(ctx, p))
            && (in_writable_place(program) || program.starts_with("/memfd:"))
            && !updated_away(ctx, program);
        // a program dropped and started by one that deleted itself does the talking for it; a
        // UPX-packed one needs no network to be reported (Prometei, seen in the offline lab
        // before it reached the network)
        let packed = || group.iter().find_map(|p| programs::of_process(ctx.sys, p)).is_some_and(|f| f.upx);
        let dropped = ((!network.is_empty() || packed()) && sign(ctx, program, false).is_some())
            .then(|| group.iter().find_map(|p| Some((p.pid, removed_starter(ctx, p)?))))
            .flatten()
            .filter(|(_, starter)| starter.exe_path() != Some(program.as_str()));
        // a hidden copy of itself in a home or temporary folder
        let copies = if sign(ctx, program, false).is_some() {
            group
                .iter()
                .find_map(|p| programs::of_process(ctx.sys, p))
                .map(|facts| hidden_copies(ctx, col, program, &facts))
                .unwrap_or_default()
        } else {
            Vec::new()
        };
        if !copies.is_empty() {
            ties.insert(
                0,
                (
                    format!(
                        "a copy of the same file is hidden at {}",
                        copies.iter().take(4).cloned().collect::<Vec<_>>().join(", ")
                    ),
                    None,
                ),
            );
        }
        // from such a place, on the network, and posing as a system program
        let borrowed = (!network.is_empty() && sign(ctx, program, false).is_some())
            .then(|| group.iter().filter(|p| p.claimed().is_none()).find_map(|p| Some((p.pid, borrowed_name(ctx, p)?))))
            .flatten();
        if let Some((pid, name)) = borrowed {
            ties.insert(0, (format!("PID {pid} calls itself {name}, which is not the program it runs"), None));
        }
        if !persisted
            && loose_root.is_none()
            && disguised.is_none()
            && erased.is_none()
            && borrowed.is_none()
            && copies.is_empty()
            && !vanished
            && dropped.is_none()
        {
            // not a whole intrusion, but how one starts: a program of no package run straight
            // from the download folder that connects to an address on the internet. Users keep
            // downloaded applications elsewhere (~/Applications, ~/.local, ~/bin), and AppImages
            // are excluded. Snowlight and many droppers look like this when they start.
            let from_downloads = !program.to_ascii_lowercase().ends_with(".appimage")
                && risky_home_place(program, ctx.cfg) == Some("the download folder");
            if from_downloads && !internet.is_empty() {
                found.push(download_calls_out(ctx, program, group, &internet));
            }
            continue;
        }
        if let Some((pid, starter)) = dropped {
            let gone = starter.exe_path().unwrap_or("?");
            ties.retain(|(_, other)| other.is_none_or(|q| q.pid != starter.pid));
            ties.insert(
                0,
                (
                    format!(
                        "PID {pid} was started by PID {}, which removed the file it was started from: {gone}",
                        starter.pid
                    ),
                    Some(starter),
                ),
            );
        }
        network.extend(internet);
        let first = group[0];
        let facts = group.iter().find_map(|p| programs::of_process(ctx.sys, p));
        let pids: Vec<String> = group.iter().take(8).map(|p| p.pid.to_string()).collect();
        let mut evidence = format!(
            "PID {} runs {program}  (processes: {})\ncmdline=\"{}\"",
            first.pid,
            pids.join(", "),
            clip(&first.cmdline_str(), 300)
        );
        evidence.push_str(&format!(
            "\nthe program: {}",
            facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into())
        ));
        if let Some(p) = loose_root {
            evidence.push_str(&format!("\nroot runs it (PID {}) from a place users can write to, no package installed it, and it talks to the internet", p.pid));
        }
        for (file, line) in starts.iter().take(8) {
            evidence.push_str(&format!("\nstarts by itself: {file}: {line}"));
        }
        for socket in network.iter().take(8) {
            evidence.push_str(&format!("\non the network: {socket}"));
        }
        // a port reachable only from this computer often prevents a second copy from starting
        let local: BTreeSet<String> = its
            .iter()
            .filter(|c| c.listening && c.local_addr.parse().is_ok_and(|a: IpAddr| ip_is_loopback(&a)))
            .map(|c| format!("listens on {} port {}", c.proto, c.local_port))
            .collect();
        for socket in local.iter().take(4) {
            evidence.push_str(&format!("\non this computer only: {socket}"));
        }
        // process ids change between runs, so they are not part of the title
        let named =
            claimed.map_or_else(|| program.clone(), |claimed| format!("a program that pretends to be {claimed}"));
        let title = format!("Several signs point to the same program: {named}");
        let mut belongs = Linked {
            title: title.clone(),
            // each process of a posing program is reached by a path of its own
            programs: std::iter::once(program.clone())
                .chain(group.iter().filter(|_| claimed.is_some()).filter_map(|p| p.exe_path().map(str::to_string)))
                .collect(),
            hashes: facts.iter().map(|f| f.sha256.clone()).collect(),
            pids: group.iter().map(|p| p.pid).collect(),
            entries: starts.iter().map(|(file, line)| format!("{file}: {line}")).collect(),
            files: starts.iter().map(|(file, _)| file.clone()).chain(tie_files).collect(),
        };
        let switched_on: Vec<String> = col
            .inventory
            .enabled_units
            .iter()
            .flatten()
            .filter(|(_, target)| belongs.files.contains(target))
            .map(|(link, _)| link.clone())
            .collect();
        belongs.files.extend(switched_on);
        for (what, other) in ties.iter().take(8) {
            evidence.push_str(&format!("\nlinked: {what}"));
            let Some(q) = other else { continue };
            belongs.programs.extend(q.exe_path().map(str::to_string));
            belongs.pids.push(q.pid);
            if let Some(hash) = programs::of_process(ctx.sys, q) {
                evidence.push_str(&format!(" ({})", hash.line()));
                belongs.hashes.push(hash.sha256);
            }
        }
        belongs.programs.extend(copies.iter().cloned());
        folds.push(belongs);
        let content = facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into());
        found.push(
            Finding::new(Severity::Critical, MODULE, SAME_PROGRAM, title)
                .evidence(evidence)
                .about([format!("{named} {content}")])
                .about(starts.iter().map(|(file, line)| format!("{named} starts from {file}: {line}")))
                .description(if disguised.is_some() {
                    "The file this program runs is not the one its path names: it arranged a view of the file system of its own, so that it looks like another program, and it is on the network. Containers, Steam and Flatpak bring files of their own and are not counted here. Disconnect the computer from the network. Before you delete or restart anything, copy the program (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar."
                } else if persisted {
                    "This program belongs to no package, something starts it by itself, it is on the network, and something else ties it to an intrusion (the lines starting \"linked\"): it removed its own file, it is linked to a program that hides, a package's list claims it or what starts it with nothing else to bear that out, or, for a program root runs, it and its unit pose as parts of the system or a file everyone may write to changed in the minute it started. That is what malware that installed itself looks like. Disconnect the computer from the network. Before you delete or restart anything, copy the program and note the hashes (look them up on VirusTotal or MalwareBazaar): a restart removes evidence."
                } else if erased.is_some() && loose_root.is_none() && !vanished && dropped.is_none() {
                    "This program belongs to no package, is on the network, and erased its own name and command line, so that a process list shows nothing to know it by. Malware that arrives as a download does this. Disconnect the computer from the network. Before you stop it or restart, copy the program (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar. If it is a program you know, approve this finding."
                } else if !copies.is_empty() && borrowed.is_none() && loose_root.is_none() && !vanished && dropped.is_none() {
                    "This program belongs to no package, runs from a place users can write to, and has copied itself to a hidden place in a home or temporary folder (the lines starting \"linked\"). Malware does this so that it lives on when the file it arrived as is removed, and starts again from the copy. Disconnect the computer from the network if it is connected. Before you stop it or restart, copy the program (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar. If it is a program you know, approve this finding."
                } else if borrowed.is_some() && loose_root.is_none() && !vanished && dropped.is_none() {
                    "This program belongs to no package, runs from a place users can write to, is on the network, and calls itself a program of the system, so that a process list looks ordinary. Malware such as Tsunami does this. Disconnect the computer from the network. Before you stop it or restart, copy the program (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar. If it is a program you know, approve this finding."
                } else if network.is_empty() && dropped.is_some() && loose_root.is_none() && !vanished {
                    "This program belongs to no package, is packed with UPX so that its contents cannot be read, lies loose in a home, temporary or download folder, and was started by a program that removed its own file after it started. Malware that arrives as a download does this: it drops a second program, starts it and leaves nothing of the first on the disk. Disconnect the computer from the network. Before you stop anything or restart, copy both programs (cp /proc/PID/exe, as root) and note their hashes to look up on VirusTotal or MalwareBazaar."
                } else if loose_root.is_none() && !vanished {
                    "This program belongs to no package, is on the network, and was started by a program that removed its own file after it started. Malware that arrives as a download does this: it drops a second program, lets that one do the talking and leaves nothing of the first on the disk. Disconnect the computer from the network. Before you stop anything or restart, copy both programs (cp /proc/PID/exe, as root) and note their hashes to look up on VirusTotal or MalwareBazaar. If you know both programs, approve this finding."
                } else if loose_root.is_none() {
                    "This program belongs to no package, removed its own file after it started, and is on the network. Malware that arrives as a download does this so that there is nothing to find on the disk; it needs nothing to start it again. Disconnect the computer from the network. The program still runs from memory: before you stop it or restart, copy it (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar. If you removed the file yourself, of a program you know, approve this finding."
                } else {
                    "Root runs this program from a place users can write to, no package installed it, and it talks to the internet. Each of these happens; all four at once hardly ever do, except after a break-in. Malware such as Mirai sets up nothing to start it again and lives only until the next restart. Disconnect the computer from the network. Before you restart or delete anything, copy the program (cp /proc/PID/exe, as root) and note its hash to look up on VirusTotal or MalwareBazaar. If it is a program you built or fetched and run as root yourself, approve this finding."
                })
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(program))
                .verify(Verify::cmd("sha256sum").arg(format!("/proc/{}/exe", first.pid)))
                .verify(Verify::cmd("cp").arg(format!("/proc/{}/exe", first.pid)).arg(format!("/root/pid{}-exe.bin", first.pid)).comment("keep a copy for analysis"))
                .verify(Verify::cmd("grep -rnF").arg(basename(program)).fixed("/var/spool/cron /etc/cron* /etc/systemd /home/*/.config 2>/dev/null"))
                .verify(Verify::cmd("ss -tunap").pipe(Verify::cmd("grep").arg(format!("pid={},", first.pid)))),
        );
    }
    col.findings.extend(found);
    col.linked = folds;
}

/// [`DOWNLOAD_CALLS_OUT`]: a program run from the download folder that connects to the internet.
fn download_calls_out(ctx: &ScanCtx, program: &str, group: &[&ProcInfo], internet: &BTreeSet<String>) -> Finding {
    let first = group[0];
    let facts = group.iter().find_map(|p| programs::of_process(ctx.sys, p));
    let mut evidence = format!("PID {} runs {program}\ncmdline=\"{}\"", first.pid, clip(&first.cmdline_str(), 300));
    evidence.push_str(&format!(
        "\nthe program: {}",
        facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into())
    ));
    for socket in internet.iter().take(8) {
        evidence.push_str(&format!("\non the network: {socket}"));
    }
    let content = facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into());
    Finding::new(Severity::High, MODULE, DOWNLOAD_CALLS_OUT, format!("A program in the download folder reaches out to the internet: {program}"))
        .evidence(evidence)
        .about([format!("{program} {content}")])
        .about(internet.iter().map(|socket| format!("{program} {socket}")))
        .description(
            "This program belongs to no package, runs straight from the download folder, and connects (or tries to connect) to an address on the internet. \
             Installed applications are rarely started from there; malware that was downloaded and run often is, and its first step is to call home. \
             Check what the program is and where it came from: look up its hash on VirusTotal or MalwareBazaar. If you do not know it, disconnect the computer \
             from the network and copy the program (cp /proc/PID/exe, as root) before you stop it. If it is a program you trust, move it out of the download \
             folder, or approve this finding.",
        )
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(program))
        .verify(Verify::cmd("sha256sum").arg(format!("/proc/{}/exe", first.pid)))
        .verify(Verify::cmd("ss -tunap").pipe(Verify::cmd("grep").arg(format!("pid={},", first.pid))))
}

/// Where scripts that run automatically are kept.
const SCRIPT_PLACES: [&str; 21] = [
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
    "/usr/lib/systemd/system-sleep/",
    "/etc/systemd/system-sleep/",
    "/var/spool/cron/atjobs/",
    "/etc/gdm3/",
    "/etc/lightdm/",
    "/etc/sddm/",
];

/// Scripts in a home folder that run at login or when a shell starts.
const OWN_SCRIPTS: [&str; 11] = [
    ".bashrc",
    ".profile",
    ".bash_profile",
    ".bash_login",
    ".bash_logout",
    ".zshrc",
    ".zprofile",
    ".zshenv",
    ".xinitrc",
    ".xsession",
    ".xprofile",
];

/// Does the file start things without anyone asking? A menu entry, or the list of programs that
/// open files and links, starts something only when a user chooses it.
fn starts_by_itself(file: &str) -> bool {
    let on_request = files::runs_only_on_request(file) || file.ends_with("/globalkeyshortcuts.conf");
    !(on_request || file.ends_with("mimeapps.list") || file.ends_with(".desktop") && !file.contains("/autostart/"))
}

/// What a starter file runs: (the line, the command in it).
fn commands(file: &str, text: &str) -> Vec<(String, String)> {
    if !starts_by_itself(file) {
        return Vec::new();
    }
    let name = basename(file);
    let lines = || text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';']));
    if file.contains("/systemd/") && (is_any_unit(name) || name.ends_with(".conf")) {
        parse_unit(text)
            .into_iter()
            .filter(|(_, key, _)| EXEC_KEYS.contains(&key.as_str()))
            .map(|(_, key, value)| {
                (format!("{key}={value}"), value.trim_start_matches(['-', '@', ':', '+', '!', '|']).to_string())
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
        lines().filter_map(|l| Some((l.to_string(), l.strip_prefix("Exec=")?.to_string()))).collect()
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
    } else if SCRIPT_PLACES.iter().any(|place| file.starts_with(place))
        || OWN_SCRIPTS.contains(&name)
        || ["/.config/plasma-workspace/", "/.config/autostart-scripts/"].iter().any(|d| file.contains(d))
    {
        // an alias runs nothing until someone types it
        lines().filter(|l| !l.starts_with("alias ")).map(|l| (l.to_string(), l.to_string())).collect()
    } else {
        Vec::new()
    }
}

/// Commands that run a program named later in the line.
const HANDS_ON: [&str; 6] = ["timeout", "sudo", "flock", "stdbuf", "start-stop-daemon", "runuser"];

/// The programs a command runs: its first word, and those after separators and wrappers.
fn run_by(command: &str) -> Vec<String> {
    let mut spaced = format!(" {command} ");
    for separator in [";", "&", "|", "(", ")", "{", "}"] {
        spaced = spaced.replace(separator, " ; ");
    }
    for keyword in [" then ", " do ", " else "] {
        spaced = spaced.replace(keyword, " ; ");
    }
    let mut run = program_words(&spaced);
    let words = split_quoted(&spaced);
    if words.iter().any(|w| HANDS_ON.contains(&basename(w))) {
        run.extend(words.iter().filter(|w| w.starts_with('/')).cloned());
    }
    // how init scripts name their program
    run.extend(words.iter().filter_map(|w| w.strip_prefix("DAEMON=").map(str::to_string)));
    // sh -c '/path --option'
    for pair in words.windows(2).filter(|pair| pair[0] == "-c" && pair[1].trim().contains(' ')) {
        run.extend(run_by(&pair[1]));
    }
    run
}

/// The path a command word refers to.
fn written_out(word: &str, home: Option<&str>, file: &str) -> Option<String> {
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
fn followed(ctx: &ScanCtx, path: &str) -> String {
    let mut at = crate::pkgverify::tidy(path);
    for _ in 0..8 {
        let Some(target) = ctx.sys.read_link(&at) else { break };
        at = crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&at, &target));
    }
    at
}

/// Whatever automatically starts a compiled program of no package is High, with or without a
/// baseline: the findings about it are raised, and where there is none, one is created.
pub fn raise_unpackaged_starts(ctx: &ScanCtx, col: &mut Collector) {
    let own = crate::procinfo::own_exe(ctx.sys);
    // (file, program) -> (the line, the home folder the file refers to)
    let mut starts: BTreeMap<(String, String), (String, Option<String>)> = BTreeMap::new();
    for file in col.inventory.persistence_files.keys() {
        let Ok(text) = ctx.sys.read_string_max(file, STARTER_BYTES) else { continue };
        let system_table = file == "/etc/crontab" || file.starts_with("/etc/cron.d/");
        for (line, command) in commands(file, &text) {
            let user = system_table.then(|| parse_cron_line(&line, true).and_then(|c| c.1)).flatten();
            let home = home_for(ctx, file, user.as_deref());
            for program in run_by(&command).iter().filter_map(|word| written_out(word, home.as_deref(), file)) {
                starts.entry((file.clone(), program)).or_insert_with(|| (line.clone(), home.clone()));
            }
        }
    }
    let targets: BTreeMap<&str, String> =
        starts.keys().map(|(_, program)| (program.as_str(), followed(ctx, program))).collect();
    let paths: BTreeSet<String> = targets.values().cloned().collect();
    // compiled programs only: a user's own script is judged by its content; an AppImage is an
    // application a user keeps wherever they downloaded it
    let compiled: BTreeSet<String> = unpackaged(ctx, &paths.into_iter().collect::<Vec<_>>())
        .into_iter()
        .filter(|path| own.as_deref() != Some(path.as_str()) && !path.to_ascii_lowercase().ends_with(".appimage"))
        .filter(|path| ctx.sys.open(path).is_ok_and(|file| programs::starts_as(&file).0))
        .collect();
    let mut made = Vec::new();
    for ((file, program), (line, home)) in &starts {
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
        let ways = forms(program, home.as_deref(), file);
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
                    .evidence(format!("{file}: {}\nthe program: {content}{poses}", clip(line, 300)))
                    .about([format!("{file}: {line}"), subject])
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
    program_words(&command).iter().filter_map(|word| written_out(word, home.as_deref(), file)).collect()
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_program_is_named_only_as_a_whole_word() {
        let program = "/home/anna/crashed.dump";
        for line in [
            "@reboot /home/anna/crashed.dump",
            "ExecStart=-/home/anna/crashed.dump -Dcomsvc",
            "Exec=env A=1 \"/home/anna/crashed.dump\"",
            "sh -c '/home/anna/crashed.dump&'",
        ] {
            assert!(names(line, program), "{line}");
        }
        for line in [
            "@reboot /home/anna/crashed.dump.old",
            "@reboot /srv/home/anna/crashed.dump",
            "PATH=/home/anna/crashed.dump/bin",
        ] {
            assert!(!names(line, program), "{line}");
        }
        assert!(loose_in_home("/home/anna/crashed.dump") && loose_in_home("/root/x"));
        assert!(!loose_in_home("/home/anna/app/x") && !loose_in_home("/home/anna") && !loose_in_home("/usr/bin/x"));
    }

    #[test]
    fn the_programs_a_command_runs_are_found() {
        for command in [
            "/opt/x/agent",
            "nohup /opt/x/agent >/dev/null 2>&1 &",
            "(/opt/x/agent &)",
            "if [ -x /opt/x/agent ]; then /opt/x/agent; fi",
            "test -f /etc/x && /opt/x/agent --quiet",
            "timeout 60 /opt/x/agent",
            "sh -c '/opt/x/agent -d'",
            "DAEMON=/opt/x/agent",
        ] {
            assert!(run_by(command).iter().any(|p| p == "/opt/x/agent"), "{command}: {:?}", run_by(command));
        }
        // a program that is only mentioned is not run
        for command in ["cat /opt/x/agent", "rm -f /opt/x/agent", "echo /opt/x/agent"] {
            assert!(!run_by(command).iter().any(|p| p == "/opt/x/agent"), "{command}");
        }
        assert!(commands("/home/anna/.bashrc", "alias a=/opt/x/agent\n# /opt/x/agent\n").is_empty());
        assert!(commands("/etc/sudoers", "anna ALL=(root) /opt/x/agent\n").is_empty());
    }
}
