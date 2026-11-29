//! After the modules: signs that are about the same program, linked by file, process and time.
//!
//! One finding at a time, a program in a home folder that listens on a port and a cron job that
//! starts it are each something a person may well have set up. Together with a program that
//! removed itself, or one started from a temporary or download folder in the same minute, they
//! are what an intrusion looks like. [`link`] says so in one Critical finding.
//!
//! [`raise_new_reboot_jobs`] needs the baseline: an `@reboot` job that starts a new program.

use super::common::{clip, is_appimage_mount, program_words, risky_home_place, shq};
use super::net_proc::{exposure, ip_is_link_local, ip_is_loopback, Connection};
use super::persistence::keys::in_writable_place;
use super::persistence::parse_cron_line;
use super::{Collector, ScanCtx};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::pkgverify::packages_of;
use crate::procinfo::{basename, ProcInfo};
use crate::programs;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::unix::fs::MetadataExt;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MODULE: &str = "correlation";
/// Several signs point to the same program.
pub const SAME_PROGRAM: &str = "CORR-SAME-PROGRAM";

/// Processes started this close to each other started together (the kernel counts in
/// hundredths of a second).
const SAME_TIME_TICKS: u64 = 60 * 100;

/// The most of a file that starts programs that is read.
const STARTER_BYTES: u64 = 1024 * 1024;

/// Where packages put programs: without dpkg's records to ask, these count as theirs.
const PACKAGE_PLACES: [&str; 6] = ["/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/"];

/// Other package systems, which dpkg knows nothing about.
const OTHER_PACKAGES: [&str; 4] = ["/snap/", "/app/", "/var/lib/flatpak/", "/nix/store/"];

const CRONTABS: &str = "/var/spool/cron/crontabs/";

/// Does a path lie where packages put programs (and not in /usr/local)?
pub(crate) fn among_packaged_programs(path: &str) -> bool {
    ["/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/lib/", "/bin/", "/sbin/", "/lib/"].iter().any(|d| path.starts_with(d))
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

/// The home folder a file's "~" stands for: the crontab's user, or whose home it lies in.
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

/// Does this line name the program as a word of its own?
fn names(line: &str, program: &str) -> bool {
    const BEFORE: &str = " \t=\"';&|(:-@+!`";
    const AFTER: &str = " \t\"';&|)<>`";
    line.match_indices(program).any(|(at, _)| {
        line[..at].chars().next_back().is_none_or(|c| BEFORE.contains(c)) && line[at + program.len()..].chars().next().is_none_or(|c| AFTER.contains(c))
    })
}

/// The lines of the files that start things which start this program: (file, line).
fn starters(program: &str, files: &[(String, String, Option<String>)]) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for (file, text, home) in files {
        let mut forms = vec![program.to_string()];
        if let Some(rest) = home.as_ref().and_then(|h| program.strip_prefix(&format!("{h}/"))) {
            forms.extend(["~/", "$HOME/", "${HOME}/", "%h/"].iter().map(|start| format!("{start}{rest}")));
            // cron starts its jobs in the home folder
            if file.starts_with(CRONTABS) {
                forms.push(format!("./{rest}"));
            }
        }
        for line in text.lines().map(str::trim).filter(|l| !l.starts_with(['#', ';'])) {
            if forms.iter().any(|form| names(line, form)) {
                found.push((file.clone(), clip(line, 200)));
            }
        }
    }
    found
}

/// What a socket of the program says: whom it talks to, or who can reach it.
fn on_network(c: &Connection) -> Option<String> {
    let local: IpAddr = c.local_addr.parse().ok()?;
    if c.listening {
        return (!ip_is_loopback(&local) && !ip_is_link_local(&local)).then(|| format!("listens on {} port {}, reachable from {}", c.proto, c.local_port, exposure(&local)));
    }
    let remote: IpAddr = c.remote_addr.parse().ok()?;
    (c.remote_port != 0 && !remote.is_unspecified() && !ip_is_loopback(&remote)).then(|| format!("connects to {} port {}", c.remote_addr, c.remote_port))
}

/// Has the program been removed, and nothing put in its place? (An update replaces the file.)
fn removed_itself(ctx: &ScanCtx, p: &ProcInfo) -> bool {
    p.exe_deleted() && p.exe_path().is_some_and(|path| ctx.sys.symlink_metadata(path).is_err())
}

/// The folder of a home that a path lies directly in, if it does.
fn loose_in_home(path: &str) -> bool {
    path.strip_prefix("/home/").and_then(|r| r.split_once('/')).map(|(_, rest)| rest).or_else(|| path.strip_prefix("/root/")).is_some_and(|rest| !rest.contains('/'))
}

/// How much it says that a program is linked to this one.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Sign {
    /// It removed itself, or runs from a temporary or download folder or the wastebasket:
    /// starting together with it is a sign.
    Strong,
    /// It lies loose in a home folder or has a hidden name. Many of one's own programs start
    /// together at login, so only a parent or child counts.
    Family,
}

fn sign(ctx: &ScanCtx, path: &str, removed: bool) -> Option<Sign> {
    // an AppImage is an application a person keeps wherever they downloaded it to
    let app_image = path.to_ascii_lowercase().ends_with(".appimage");
    let place = risky_home_place(path, ctx.cfg);
    if removed || ctx.cfg.is_temp_path(path) || !app_image && matches!(place, Some("the download folder" | "the wastebasket")) {
        Some(Sign::Strong)
    } else if !app_image && (loose_in_home(path) || place == Some("a hidden file")) {
        Some(Sign::Family)
    } else {
        None
    }
}

/// What ties `program` to something that hides itself: it removed its own file, or it started
/// together with, or is parent or child of, a program that hides (see [`Sign`]).
fn linked<'a>(ctx: &ScanCtx, program: &str, group: &[&ProcInfo], programs: &BTreeMap<String, Vec<&'a ProcInfo>>) -> Vec<(String, Option<&'a ProcInfo>)> {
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
            let together = group.iter().filter_map(|p| Some((p, p.start_ticks?.abs_diff(q.start_ticks?)))).filter(|(_, apart)| sign == Sign::Strong && *apart <= SAME_TIME_TICKS).min_by_key(|(_, apart)| *apart);
            let how = match (together, family) {
                (Some((p, apart)), _) => format!("started {} s apart from PID {}", apart / 100, p.pid),
                (None, Some(p)) => format!("parent or child of PID {}", p.pid),
                (None, None) => continue,
            };
            out.push((format!("{what}; {how}"), Some(*q)));
            // one line for each program is enough
            break;
        }
    }
    out
}

/// When a process started, in seconds since 1970.
fn started(boot: i64, p: &ProcInfo) -> Option<i64> {
    // Linux counts these in hundredths of a second
    Some(boot + i64::try_from(p.start_ticks? / 100).ok()?)
}

/// For a program root runs: what ties it to the rest of what the scan found. It and the unit
/// that starts it pose as parts of the system; or a file everyone may write to was changed in
/// the minute it started.
fn system_signs(ctx: &ScanCtx, col: &Collector, program: &str, group: &[&ProcInfo], starts: &[(String, String)]) -> Vec<String> {
    let mut out = Vec::new();
    let found = |rule: &'static str| col.findings.iter().filter(move |f| f.rule == rule);
    if among_packaged_programs(program) {
        let units: BTreeSet<&str> = found("PERS-UNOWNED-UNIT").filter_map(|f| f.evidence.lines().next()).collect();
        if let Some((unit, _)) = starts.iter().find(|(file, _)| units.contains(file.as_str())) {
            out.push(format!("{program} and {unit}, which starts it, both lie among the packages' files, and no package installed either"));
        }
    }
    let boot = ctx.sys.read_string("/proc/stat").ok().and_then(|t| t.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse::<i64>().ok());
    let Some(boot) = boot else { return out };
    for file in found("FS-WORLD-WRITABLE").filter_map(|f| f.title.strip_prefix("World-writable file in a system location: ")) {
        let Ok(meta) = ctx.sys.symlink_metadata(file) else { continue };
        let near = group.iter().filter_map(|p| {
            let start = started(boot, p)?;
            let apart = (meta.mtime() - start).abs().min((meta.ctime() - start).abs());
            (apart <= SAME_TIME_TICKS as i64 / 100 && file != program).then_some((apart, p.pid))
        });
        if let Some((apart, pid)) = near.min() {
            out.push(format!("{file}, a file everyone may write to, changed {apart} s from when PID {pid} started"));
        }
    }
    out
}

/// A Critical finding for each program of no package that starts by itself, is on the network
/// and either removed its own file, is linked to a program that hides (see [`linked`]), or is
/// root's and tied to other findings (see [`system_signs`]).
pub fn link(ctx: &ScanCtx, col: &mut Collector) {
    let own = crate::procinfo::own_exe(ctx.sys);
    let mut processes: BTreeMap<String, Vec<&ProcInfo>> = BTreeMap::new();
    for p in ctx.processes.iter().filter(|p| !p.is_kernel_thread() && p.state != 'Z' && !p.forged()) {
        if let Some(exe) = p.exe_path().filter(|e| own.as_deref() != Some(*e)) {
            processes.entry(exe.to_string()).or_default().push(p);
        }
    }
    let paths: Vec<String> = processes.keys().cloned().collect();
    let free = unpackaged(ctx, &paths);
    processes.retain(|path, _| free.contains(path));
    if processes.is_empty() {
        return;
    }
    let files: Vec<(String, String, Option<String>)> = col
        .inventory
        .persistence_files
        .keys()
        .filter_map(|file| Some((file.clone(), ctx.sys.read_string_max(file, STARTER_BYTES).ok()?, home_for(ctx, file, None))))
        .collect();
    let mut found = Vec::new();
    for (program, group) in &processes {
        // (a) something starts it by itself
        let starts = starters(program, &files);
        if starts.is_empty() {
            continue;
        }
        // (b) it is on the network
        let sockets: BTreeSet<u64> = group.iter().flat_map(|p| p.socket_fds.iter().map(|(_, inode)| *inode)).collect();
        let network: BTreeSet<String> = col
            .inventory
            .connections
            .iter()
            .filter(|c| sockets.contains(&c.inode) || c.pid.is_some_and(|pid| group.iter().any(|p| p.pid == pid)))
            .filter_map(on_network)
            .collect();
        if network.is_empty() {
            continue;
        }
        // (c) something hides
        let mut ties = linked(ctx, program, group, &processes);
        if group.iter().any(|p| p.uid == 0 && p.claimed().is_none()) {
            ties.extend(system_signs(ctx, col, program, group, &starts).into_iter().map(|what| (what, None)));
        }
        if ties.is_empty() {
            continue;
        }
        let first = group[0];
        let facts = group.iter().find_map(|p| programs::of_process(ctx.sys, p));
        let pids: Vec<String> = group.iter().take(8).map(|p| p.pid.to_string()).collect();
        let mut evidence = format!("PID {} runs {program}  (processes: {})\ncmdline=\"{}\"", first.pid, pids.join(", "), clip(&first.cmdline_str(), 300));
        evidence.push_str(&format!("\nthe program: {}", facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into())));
        for (file, line) in starts.iter().take(8) {
            evidence.push_str(&format!("\nstarts by itself: {file}: {line}"));
        }
        for socket in network.iter().take(8) {
            evidence.push_str(&format!("\non the network: {socket}"));
        }
        for (what, other) in ties.iter().take(8) {
            evidence.push_str(&format!("\nlinked: {what}"));
            if let Some(hash) = other.and_then(|q| programs::of_process(ctx.sys, q)) {
                evidence.push_str(&format!(" ({})", hash.line()));
            }
        }
        let content = facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into());
        found.push(
            Finding::new(Severity::Critical, MODULE, SAME_PROGRAM, format!("Several signs point to the same program: {program}"))
                .evidence(evidence)
                .about([format!("{program} {content}")])
                .about(starts.iter().map(|(file, line)| format!("{program} starts from {file}: {line}")))
                .description("This program belongs to no package, something starts it by itself, it is on the network, and something else ties it to an intrusion (the lines starting \"linked\"): it removed its own file, it is linked to a program that hides, or, for a program root runs, it and its unit pose as parts of the system or a file everyone may write to changed in the minute it started. That is what malware that installed itself looks like. Disconnect the computer from the network. Before you delete or restart anything, copy the program and note the hashes (look them up on VirusTotal or MalwareBazaar): a restart removes evidence.")
                .verify(format!("ls -l --time-style=full-iso {}", shq(program)))
                .verify(format!("sha256sum /proc/{}/exe", first.pid))
                .verify(format!("grep -rnF {} /var/spool/cron /etc/cron* /etc/systemd /home/*/.config 2>/dev/null", shq(basename(program))))
                .verify(format!("ss -tunap | grep 'pid={},'", first.pid)),
        );
    }
    col.findings.extend(found);
}

/// The program an `@reboot` line of this crontab starts, written out.
fn reboot_programs(ctx: &ScanCtx, file: &str, line: &str) -> Vec<String> {
    let system = !file.starts_with(CRONTABS);
    let Some((_, user, command)) = parse_cron_line(line, system) else { return Vec::new() };
    let home = home_for(ctx, file, user.as_deref());
    program_words(&command)
        .into_iter()
        .filter_map(|word| match (["~/", "$HOME/", "${HOME}/", "./"].iter().find_map(|start| word.strip_prefix(start)), &home) {
            (Some(rest), Some(home)) => Some(format!("{home}/{rest}")),
            _ => word.starts_with('/').then_some(word),
        })
        .collect()
}

/// An `@reboot` job that starts a program of no package, in a place where users can write, that
/// came or changed after the baseline was made, is High.
pub fn raise_new_reboot_jobs(ctx: &ScanCtx, col: &mut Collector, baseline_made: SystemTime) {
    let since = baseline_made.duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(i64::MAX);
    for at in 0..col.findings.len() {
        if col.findings[at].rule != "PERS-CRON-REBOOT" {
            continue;
        }
        let Some((file, line)) = col.findings[at].evidence.lines().next().and_then(|l| l.split_once(": ")).map(|(f, l)| (f.to_string(), l.to_string())) else { continue };
        let candidates: Vec<String> = reboot_programs(ctx, &file, &line).into_iter().filter(|p| in_writable_place(p)).collect();
        for program in unpackaged(ctx, &candidates) {
            // the time of the last change to the file or its rights, which cannot be set back
            // without setting the clock back
            let Ok(meta) = ctx.sys.metadata(&program) else { continue };
            if !meta.is_file() || meta.ctime() <= since {
                continue;
            }
            let changed = u64::try_from(meta.ctime()).map(|secs| clock::stamp(UNIX_EPOCH + std::time::Duration::from_secs(secs))).unwrap_or_default();
            let facts = programs::at(ctx.sys, &program);
            let content = facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "(content not checked)".into());
            let finding = &mut col.findings[at];
            finding.severity = Severity::High;
            finding.evidence.push_str(&format!("\n{program} came or changed after the baseline ({changed}): {content}"));
            finding.add_subjects([format!("{program} {}", facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into()))]);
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
        for line in ["@reboot /home/anna/crashed.dump", "ExecStart=-/home/anna/crashed.dump -Dcomsvc", "Exec=env A=1 \"/home/anna/crashed.dump\"", "sh -c '/home/anna/crashed.dump&'"] {
            assert!(names(line, program), "{line}");
        }
        for line in ["@reboot /home/anna/crashed.dump.old", "@reboot /srv/home/anna/crashed.dump", "PATH=/home/anna/crashed.dump/bin"] {
            assert!(!names(line, program), "{line}");
        }
        assert!(loose_in_home("/home/anna/crashed.dump") && loose_in_home("/root/x"));
        assert!(!loose_in_home("/home/anna/app/x") && !loose_in_home("/home/anna") && !loose_in_home("/usr/bin/x"));
    }
}
