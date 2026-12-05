//! Context added to findings after the modules have run: ordinary desktop activity becomes Info,
//! findings about a user's own files are marked as user level, and every finding about a process
//! or file gets its parent process, package and start or change time.

use crate::clock;
use crate::exceptions;
use crate::finding::{Finding, Severity};
use crate::modules::common::{clip, is_appimage_mount};
use crate::modules::net_proc::names_match;
use crate::modules::persistence::keys::in_writable_place;
use crate::modules::Collector;
use crate::pkgverify::packages_of;
use crate::procinfo::{basename, ProcInfo};
use crate::programs;
use crate::sys::SysRoot;
use std::collections::HashMap;
use std::time::{Duration, UNIX_EPOCH};

/// Modules whose findings about files under /home are for the user to review.
const USER_MODULES: [&str; 4] = ["persistence", "desktop_session", "fs_perms", "proc_audit"];

/// "PID 123 …" in a line of evidence.
fn pid_in(evidence: &str) -> Option<u32> {
    evidence.split("PID ").nth(1)?.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// The file a finding is about: its evidence starts with the path.
fn file_in(evidence: &str) -> Option<String> {
    let first = evidence.lines().next()?;
    if !first.starts_with('/') {
        return None;
    }
    let end = [" mode ", " sha256 ", " (", ": "].iter().filter_map(|s| first.find(s)).min().unwrap_or(first.len());
    let path = first[..end].trim();
    // "path:12" refers to line 12 of the file
    Some(
        path.rsplit_once(':')
            .filter(|(_, n)| n.chars().all(|c| c.is_ascii_digit()))
            .map(|(p, _)| p)
            .unwrap_or(path)
            .to_string(),
    )
}

/// The start time of a process: the boot time plus the start ticks in /proc/<pid>/stat.
fn started(sys: &SysRoot, pid: u32) -> Option<String> {
    let stat = sys.read_string(format!("/proc/{pid}/stat")).ok()?;
    // field 22; the process name in parentheses may contain spaces
    let ticks: u64 = stat.rsplit_once(')')?.1.split_whitespace().nth(19)?.parse().ok()?;
    let boot: u64 =
        sys.read_string("/proc/stat").ok()?.lines().find_map(|l| l.strip_prefix("btime "))?.trim().parse().ok()?;
    // the kernel reports these at 100 ticks per second
    Some(clock::stamp(UNIX_EPOCH + Duration::from_secs(boot + ticks / 100)))
}

/// The program file of a process, without the "(deleted)" mark.
fn program(p: &ProcInfo) -> Option<String> {
    p.exe_path().filter(|e| e.starts_with('/')).map(str::to_string)
}

/// The name a process from a home or temporary folder (or from memory) uses in its command line,
/// when that name does not resemble the name of its program file.
fn other_name(sys: &SysRoot, p: &ProcInfo) -> Option<String> {
    let exe = program(p)?;
    if !(in_writable_place(&exe) || exe.starts_with("/memfd:")) || p.claimed().is_some() || is_appimage_mount(sys, &exe)
    {
        return None;
    }
    let said = p.cmdline.first()?.trim_start_matches('-');
    // the full path (including spaces), or how browsers start their helper processes
    if said == exe || said == "/proc/self/exe" {
        return None;
    }
    let name = basename(said.split([':', ' ']).next().unwrap_or(said));
    let file = basename(&exe).to_ascii_lowercase();
    let lower = name.to_ascii_lowercase();
    // some programs install themselves as "~/.local/share/<name>/versions/1.2.3"
    let alike = names_match(&lower, &file) || exe.to_ascii_lowercase().contains(&format!("/{lower}/"));
    (!name.is_empty() && !alike).then(|| clip(name, 60))
}

/// Set the levels and add the context lines. `processes` is the snapshot the modules used.
pub fn add(sys: &SysRoot, processes: &[ProcInfo], col: &mut Collector) {
    let by_pid: HashMap<u32, &ProcInfo> = processes.iter().map(|p| (p.pid, p)).collect();
    let mut paths: Vec<String> = Vec::new();
    for f in &col.findings {
        if let Some(p) = pid_in(&f.evidence).and_then(|pid| by_pid.get(&pid)) {
            paths.extend(program(p));
        }
        paths.extend(file_in(&f.evidence));
    }
    paths.sort();
    paths.dedup();
    let has_dpkg = !sys.dir_names("/var/lib/dpkg/info").is_empty();
    let packages = if has_dpkg { packages_of(sys, &paths) } else { HashMap::new() };
    let package = |path: &str| packages.get(path).map(|p| p.split(':').next().unwrap_or(p).to_string());

    for f in col.findings.iter_mut() {
        let mut lines = Vec::new();
        let mut packaged = false;
        if let Some(p) = pid_in(&f.evidence).and_then(|pid| by_pid.get(&pid)) {
            let parent = by_pid.get(&p.ppid).map(|q| format!(" ({})", q.display_name())).unwrap_or_default();
            let mut line = format!("context: PID {} PPID {}{parent} UID {}", p.pid, p.ppid, p.uid);
            if let Some(exe) = program(p) {
                packaged = package(&exe).is_some();
                if has_dpkg {
                    line.push_str(&format!(", package: {}", package(&exe).unwrap_or_else(|| "none".into())));
                }
            }
            if let Some(time) = started(sys, p.pid) {
                line.push_str(&format!(", started {time}"));
            }
            lines.push(line);
            // not a rule of its own (programs may rename themselves), but useful beside other findings
            if !packaged {
                lines.extend(other_name(sys, p).map(|name| {
                    format!("context: PID {} calls itself \"{name}\", which is not the name of its program file", p.pid)
                }));
            }
            // the hash to look the program up by, also when its file has been deleted
            if f.severity >= Severity::High {
                if let Some(facts) = programs::of_process(sys, p).filter(|facts| !f.evidence.contains(&facts.sha256)) {
                    lines.push(format!("context: program of PID {}: {}", p.pid, facts.line()));
                }
            }
        } else if let Some(path) = file_in(&f.evidence) {
            if let Ok(meta) = sys.symlink_metadata(&path) {
                // only where packages install files: "package: none" means nothing for a log
                // or a file in a home folder
                let packaged_place = ["/usr/", "/etc/", "/bin/", "/sbin/", "/lib/", "/boot/", "/opt/"]
                    .iter()
                    .any(|d| path.starts_with(d));
                let owner = match package(&path) {
                    Some(p) => format!("package: {p}, "),
                    None if has_dpkg && meta.is_file() && packaged_place => "package: none, ".to_string(),
                    None => String::new(),
                };
                if let Ok(modified) = meta.modified() {
                    lines.push(format!("context: {owner}modified {}", clock::stamp(modified)));
                }
                if f.severity >= Severity::High && meta.is_file() {
                    let facts = programs::program_at(sys, &path).filter(|facts| !f.evidence.contains(&facts.sha256));
                    if let Some(facts) = facts {
                        lines.push(format!("context: {}", facts.line()));
                    }
                }
            }
        }
        let own_installation =
            f.rule == "PROC-HOME-EXE" && exceptions::OWN_INSTALLATIONS.iter().any(|d| f.title.contains(d));
        let ordinary = own_installation
            || exceptions::ORDINARY_RULES.contains(&rule_key(f).as_str())
            || (packaged && exceptions::ORDINARY_WHEN_PACKAGED.contains(&f.rule.as_str()));
        if f.severity == Severity::Low && ordinary {
            f.severity = Severity::Info;
        }
        let own_file = file_in(&f.evidence).map(|p| p.starts_with("/home/")).unwrap_or(false);
        f.user_level = own_file && f.severity <= Severity::Medium && USER_MODULES.contains(&f.module.as_str());
        for line in lines {
            f.evidence.push('\n');
            f.evidence.push_str(&line);
        }
    }
}

/// The rule id, or a separate key for its ordinary cases: a user's own session script, a
/// system account created by a package, and the sockets of the kernel's NFS client.
fn rule_key(f: &Finding) -> String {
    let ordinary = match f.rule.as_str() {
        "PERS-SESSION-SCRIPT" => f.evidence.starts_with("/home/"),
        "AUTH-NEW-USER" => system_account(&f.evidence),
        "NET-ORPHAN-LISTEN" => f.title.contains("kernel NFS client"),
        _ => false,
    };
    if ordinary {
        format!("{}-ORDINARY", f.rule)
    } else {
        f.rule.clone()
    }
}

/// "new user: name=tcpdump, UID=117, …, shell=/usr/sbin/nologin, …"
fn system_account(line: &str) -> bool {
    let uid = line.split("UID=").nth(1).and_then(|r| r.split(',').next()).and_then(|v| v.trim().parse::<u32>().ok());
    uid.is_some_and(|u| u > 0 && u < 1000)
        && ["shell=/usr/sbin/nologin", "shell=/sbin/nologin", "shell=/bin/false", "shell=/usr/bin/false"]
            .iter()
            .any(|s| line.contains(s))
}
