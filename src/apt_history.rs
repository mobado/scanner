//! What apt and aptitude did and when: their logs read into runs, and which packages or files a
//! run explains. Kept apart from the persistence checks so that the package verification, which
//! the checks build on, does not depend on them.

use crate::clock;
use crate::sys::SysRoot;
use crate::sys::LARGE_READ;
use jiff::Timestamp;
use std::collections::{HashMap, HashSet};
use std::io::{BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime};

/// One run of apt or aptitude.
#[derive(Debug, Clone, Default)]
pub struct Run {
    /// When it started and ended (aptitude logs only the start).
    pub began: Option<SystemTime>,
    pub ended: Option<SystemTime>,
    /// (name, version) of what it installed or upgraded from the sources.
    pub installed: Vec<(String, String)>,
    /// It was given a `.deb` file: `installed` holds only what came from a source along with it.
    pub from_file: bool,
    /// The names of the packages it removed or purged.
    pub removed: Vec<String>,
}

pub fn local_time(text: &str) -> Option<SystemTime> {
    let text = text.split_whitespace().collect::<Vec<_>>().join(" ");
    clock::latest(clock::parse_wall(&text)?)
}

/// The runs in `/var/log/apt/history.log`. For a command that was given a `.deb` file, only what apt
/// installed as "automatic" counts: apt took those from a source to satisfy the file, while the
/// file itself, which someone supplied, is marked as manually requested.
pub fn history_runs(text: &str) -> Vec<Run> {
    text.split("\n\n")
        .map(|block| {
            let from_file = block.lines().filter_map(|l| l.strip_prefix("Commandline: ")).any(|c| {
                // the software centre logs "install-files" instead of naming the file
                c.contains("install-files")
                    || c.split_whitespace().any(|w| w.trim_matches(['"', '\'']).ends_with(".deb"))
            });
            let time = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)).and_then(local_time);
            let mut run = Run { began: time("Start-Date: "), ended: time("End-Date: "), from_file, ..Run::default() };
            for line in block.lines() {
                // "Remove: name:amd64 (1.0), other:amd64 (2.0)"
                if let Some(list) = ["Remove: ", "Purge: "].iter().find_map(|k| line.strip_prefix(k)) {
                    for entry in list.split("), ") {
                        let name = entry.split(" (").next().unwrap_or(entry);
                        run.removed.push(name.split(':').next().unwrap_or(name).trim().to_string());
                    }
                    continue;
                }
                // "Upgrade: name:amd64 (old, new), ..." gives the new version second
                let Some((list, second)) =
                    ["Install: ", "Reinstall: "].iter().find_map(|k| line.strip_prefix(k).map(|l| (l, false))).or_else(
                        || ["Upgrade: ", "Downgrade: "].iter().find_map(|k| line.strip_prefix(k).map(|l| (l, true))),
                    )
                else {
                    continue;
                };
                let new = line.starts_with("Install: ");
                for entry in list.split("), ") {
                    let Some((name, versions)) = entry.split_once(" (") else { continue };
                    if from_file && !(new && versions.trim_end_matches(')').ends_with(", automatic")) {
                        continue;
                    }
                    let name = name.split(':').next().unwrap_or(name);
                    let mut versions = versions.trim_end_matches(')').split(", ");
                    let first = versions.next();
                    let Some(version) = (if second { versions.next() } else { first }) else { continue };
                    run.installed.push((name.to_string(), version.to_string()));
                }
            }
            run
        })
        .collect()
}

/// The runs in aptitude's log: a date line, then "[INSTALL] name:amd64 1.0" or
/// "[UPGRADE] name:amd64 1.0 -> 1.1".
pub fn aptitude_runs(text: &str) -> Vec<Run> {
    let mut runs: Vec<Run> = vec![Run::default()];
    for line in text.lines() {
        if let Ok(date) =
            Timestamp::strptime("%a, %b %d %Y %H:%M:%S %z", line.split_whitespace().collect::<Vec<_>>().join(" "))
        {
            runs.push(Run { began: clock::system_time(date), ..Run::default() });
            continue;
        }
        let Some((tag, entry)) = line.strip_prefix('[').and_then(|l| l.split_once("] ")) else { continue };
        if ["REMOVE", "PURGE"].contains(&tag.split(',').next().unwrap_or("")) {
            if let (Some(name), Some(run)) = (entry.split_whitespace().next(), runs.last_mut()) {
                run.removed.push(name.split(':').next().unwrap_or(name).to_string());
            }
            continue;
        }
        if !["INSTALL", "UPGRADE", "DOWNGRADE", "REINSTALL"].contains(&tag.split(',').next().unwrap_or("")) {
            continue;
        }
        let mut words = entry.split_whitespace();
        let (Some(name), Some(version)) = (words.next(), words.last()) else { continue };
        if let Some(run) = runs.last_mut() {
            run.installed.push((name.split(':').next().unwrap_or(name).to_string(), version.to_string()));
        }
    }
    runs.retain(|r| !r.installed.is_empty() || !r.removed.is_empty());
    runs
}

/// Of these packages (names without the architecture), those that apt or aptitude removed or purged
/// in a run that ended after `since`. Removing a package with `dpkg` leaves no such run.
pub fn removed_by_apt(sys: &SysRoot, since: SystemTime, names: &[String]) -> HashSet<String> {
    let mut removed = HashSet::new();
    if names.is_empty() {
        return removed;
    }
    let mut take = |runs: &[Run]| {
        for run in runs {
            let Some(ended) = run.ended.or_else(|| run.began.map(|b| b + Duration::from_secs(6 * 3600))) else {
                continue;
            };
            if ended >= since {
                removed.extend(run.removed.iter().filter(|r| names.contains(r)).cloned());
            }
        }
    };
    let mut unread = Vec::new();
    for path in aptitude_logs(sys) {
        if let Some(text) = read_log(sys, &mut unread, &path) {
            take(&aptitude_runs(&text));
        }
    }
    for path in std::iter::once("/var/log/apt/history.log".to_string()).chain(older_histories(sys)) {
        let Some(text) = read_log(sys, &mut unread, &path) else { continue };
        let runs = history_runs(&text);
        take(&runs);
        // a file older than `since` is the last one that matters
        if runs.iter().any(|r| r.began.is_some_and(|b| b < since)) {
            break;
        }
    }
    removed
}

/// The text of a log file that may be compressed.
pub fn read_log(sys: &SysRoot, notes: &mut Vec<String>, path: &str) -> Option<String> {
    if !compressed_file(path) {
        return match sys.read_string_max(path, LARGE_READ) {
            Ok(text) => Some(text),
            Err(e) if e.is_permission_denied() => {
                notes.push(format!("{path} can only be read as root, so some old packages may be listed as local"));
                None
            }
            Err(_) => None,
        };
    }
    let mut text = Vec::new();
    match unpack(sys, &sys.path(path), |reader| {
        let _ = reader.read_to_end(&mut text);
    }) {
        Ok(()) => Some(String::from_utf8_lossy(&text).into_owned()),
        Err(why) => {
            notes.push(format!("The packed log {path} could not be read: {why}"));
            None
        }
    }
}

/// The older, compressed apt history files, newest first ("history.log.1.gz" is the newest).
pub fn older_histories(sys: &SysRoot) -> Vec<String> {
    let mut older: Vec<(u32, String)> = sys
        .dir_names("/var/log/apt")
        .into_iter()
        .filter_map(|n| {
            Some((n.strip_prefix("history.log.")?.split('.').next()?.parse().ok()?, format!("/var/log/apt/{n}")))
        })
        .collect();
    older.sort();
    older.into_iter().map(|o| o.1).collect()
}

pub fn aptitude_logs(sys: &SysRoot) -> Vec<String> {
    sys.dir_names("/var/log")
        .into_iter()
        .filter(|n| n == "aptitude" || n.starts_with("aptitude."))
        .map(|n| format!("/var/log/{n}"))
        .collect()
}

/// Of these (name, version) pairs, the packages whose current state apt explains: apt or aptitude
/// installed exactly this version from a source after `since`, and none of dpkg's files about the
/// package have been written since that run ended.
pub fn explained_by_apt(sys: &SysRoot, since: SystemTime, wanted: &[(String, String)]) -> HashSet<String> {
    let mut explained = HashSet::new();
    if wanted.is_empty() {
        return explained;
    }
    // when dpkg's files for each requested package were last written (the ctime cannot be set back)
    let mut written: HashMap<&str, SystemTime> = HashMap::new();
    let names: HashSet<&str> = wanted.iter().map(|w| w.0.as_str()).collect();
    for file in sys.dir_names("/var/lib/dpkg/info") {
        let Some((package, kind)) = file.rsplit_once('.') else { continue };
        let Some(name) = names.get(package.split(':').next().unwrap_or(package)) else { continue };
        if !SCRIPTS.iter().chain(&SETTINGS).any(|k| *k == kind) {
            continue;
        }
        let Some(changed) = changed_at(sys, &format!("/var/lib/dpkg/info/{file}")) else { continue };
        let latest = written.entry(name).or_insert(changed);
        *latest = (*latest).max(changed);
    }
    // a file list is also rewritten when a later run moves a file to another package
    let lists: Vec<(String, String)> = sys
        .dir_names("/var/lib/dpkg/info")
        .into_iter()
        .filter_map(|file| {
            let package = file.strip_suffix(".list")?;
            let name = package.split(':').next().unwrap_or(package);
            names.contains(name).then(|| (name.to_string(), format!("/var/lib/dpkg/info/{file}")))
        })
        .collect();
    // taken from a source to satisfy a supplied file, with the file list written in that run
    let mut pulled: HashSet<String> = HashSet::new();
    let mut accounts_for = |runs: Vec<Run>| {
        for run in runs {
            // aptitude logs no end time, and an interrupted apt run has none either
            let Some(ended) = run.ended.or_else(|| run.began.map(|b| b + Duration::from_secs(6 * 3600))) else {
                continue;
            };
            if ended < since {
                continue;
            }
            for (name, version) in &run.installed {
                let in_time = written.get(name.as_str()).is_some_and(|w| *w <= ended + Duration::from_secs(60));
                if in_time && wanted.iter().any(|w| w.0 == *name && w.1 == *version) {
                    explained.insert(name.clone());
                    if run.from_file
                        && lists
                            .iter()
                            .filter(|(n, _)| n == name)
                            .all(|(_, file)| changed_at(sys, file).is_some_and(|t| during(&run, t)))
                    {
                        pulled.insert(name.clone());
                    }
                }
            }
        }
        wanted.iter().all(|w| explained.contains(&w.0))
    };
    let mut unread = Vec::new();
    for path in aptitude_logs(sys) {
        if let Some(text) = read_log(sys, &mut unread, &path) {
            accounts_for(aptitude_runs(&text));
        }
    }
    for path in std::iter::once("/var/log/apt/history.log".to_string()).chain(older_histories(sys)) {
        let Some(text) = read_log(sys, &mut unread, &path) else { continue };
        let runs = history_runs(&text);
        // a file older than `since` is the last one that matters
        let reaches_back = runs.iter().any(|r| r.began.is_some_and(|b| b < since));
        if accounts_for(runs) || reaches_back {
            break;
        }
    }
    let files: Vec<String> = lists.iter().map(|(_, file)| file.clone()).collect();
    let by_apt = written_during_apt(sys, since, &files);
    for (name, file) in lists {
        // a file from before `since` is as it was then
        if changed_at(sys, &file).is_some_and(|t| t >= since) && !by_apt.contains(&file) && !pulled.contains(&name) {
            explained.remove(&name);
        }
    }
    explained
}

/// What dpkg keeps about a package: the checksums of its files and the scripts it runs as root.
pub const SCRIPTS: [&str; 5] = ["md5sums", "preinst", "postinst", "prerm", "postrm"];
/// The debconf script, also run as root, and the triggers that start `postinst` again.
pub const SETTINGS: [&str; 2] = ["config", "triggers"];
/// The package's file list, which decides which files count as the package's.
pub const LIST: [&str; 1] = ["list"];

/// When a file was last changed (the ctime cannot be set back).
pub fn changed_at(sys: &SysRoot, file: &str) -> Option<SystemTime> {
    let meta = sys.symlink_metadata(file).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::new(meta.ctime().max(0) as u64, meta.ctime_nsec() as u32))
}

/// Was a file written while this apt or aptitude run was in progress?
pub fn during(run: &Run, time: SystemTime) -> bool {
    !run.installed.is_empty() && within(run, time)
}

/// Is `time` within the run (a minute either side)?
fn within(run: &Run, time: SystemTime) -> bool {
    let Some(began) = run.began else { return false };
    // aptitude logs no end time, and an interrupted apt run has none either
    let ended = run.ended.unwrap_or(began + Duration::from_secs(6 * 3600));
    time + Duration::from_secs(60) >= began && time <= ended + Duration::from_secs(60)
}

/// Which of these files were last written while apt or aptitude was installing, after `since`?
pub fn written_during_apt(sys: &SysRoot, since: SystemTime, files: &[String]) -> HashSet<String> {
    written_during(sys, since, files, during)
}

/// Of these files, those last changed (ctime after `since`) while apt or aptitude was removing
/// packages, as [`written_during_apt`] for installs.
pub fn written_while_removing(sys: &SysRoot, since: SystemTime, files: &[String]) -> HashSet<String> {
    written_during(sys, since, files, |run, time| !run.removed.is_empty() && within(run, time))
}

fn written_during(
    sys: &SysRoot,
    since: SystemTime,
    files: &[String],
    counts: impl Fn(&Run, SystemTime) -> bool,
) -> HashSet<String> {
    let times: Vec<(&String, SystemTime)> =
        files.iter().filter_map(|f| Some((f, changed_at(sys, f)?))).filter(|(_, t)| *t >= since).collect();
    let mut found = HashSet::new();
    let mut unread = Vec::new();
    // a run that was given a file explains no file: what that file's own scripts wrote happened
    // during the run too
    let mut runs: Vec<Run> = aptitude_logs(sys)
        .iter()
        .filter_map(|path| read_log(sys, &mut unread, path))
        .flat_map(|text| aptitude_runs(&text))
        .collect();
    for path in std::iter::once("/var/log/apt/history.log".to_string()).chain(older_histories(sys)) {
        let Some(text) = read_log(sys, &mut unread, &path) else { continue };
        let more = history_runs(&text);
        let reaches_back = more.iter().any(|r| r.began.is_some_and(|b| b < since));
        runs.extend(more.into_iter().filter(|r| !r.from_file));
        if reaches_back {
            break;
        }
    }
    for (file, time) in times {
        if runs.iter().any(|run| counts(run, time)) {
            found.insert(file.clone());
        }
    }
    found
}

pub const PACKED: [&str; 6] = [".lz4", ".gz", ".xz", ".zst", ".bz2", ".lzma"];

pub fn compressed_file(name: &str) -> bool {
    PACKED.iter().any(|e| name.ends_with(e))
}

/// A package list that apt keeps compressed (`Acquire::GzipIndexes`, common in containers).
pub fn compressed(name: &str) -> bool {
    PACKED.iter().any(|e| name.strip_suffix(e).is_some_and(|n| n.ends_with("_Packages")))
}

/// The program that unpacks a file of each packed kind, from the system's own folders.
pub const UNPACKERS: [(&str, &str); 6] = [
    (".gz", "/usr/bin/gzip"),
    (".xz", "/usr/bin/xz"),
    (".lzma", "/usr/bin/xz"),
    (".bz2", "/usr/bin/bzip2"),
    (".zst", "/usr/bin/zstd"),
    (".lz4", "/usr/bin/lz4"),
];

/// Unpack a file and hand its text to `read`. The file is opened as every other file is (never in a
/// user's FUSE file system) and given to the unpacker on its input. Not apt's own helper: it reads
/// apt's settings, where `APT::Compressor::*::Binary` can name any program, which would then run
/// with the scanner's rights; and nothing of the caller's environment (`APT_CONFIG`...) is passed.
pub fn unpack(
    sys: &SysRoot,
    path: &Path,
    read: impl FnOnce(&mut BufReader<std::io::Take<std::process::ChildStdout>>),
) -> Result<(), String> {
    let name = path.to_string_lossy();
    let program = UNPACKERS
        .iter()
        .find(|(ending, _)| name.ends_with(ending))
        .map(|(_, program)| *program)
        .ok_or_else(|| "not a packed kind the scanner knows".to_string())?;
    let mut command = crate::external_tools::trusted_command(program)
        .map_err(|_| format!("{program} is not installed, or can be changed by someone other than root"))?;
    let file = sys.open_real(path).map_err(|e| e.to_string())?;
    let mut child = command
        .args(["-d", "-c"])
        .env_clear()
        .env("PATH", crate::external_tools::system_path())
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::from(file))
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("{program}: {e}"))?;
    // no more than the limit: a small file can unpack to more than the memory holds
    let limit = sys.packed_limit();
    let mut more = false;
    if let Some(stdout) = child.stdout.take() {
        let mut reader = BufReader::new(stdout.take(limit));
        read(&mut reader);
        let mut rest = reader.into_inner();
        more = rest.limit() == 0 && rest.get_mut().read(&mut [0]).is_ok_and(|n| n > 0);
    }
    if more {
        // it would wait for its output to be read
        let _ = child.kill();
        let _ = child.wait();
        sys.note_incomplete(format!("Incomplete: {name} unpacks to more than {limit} bytes; the rest was not read"));
        return Ok(());
    }
    match child.wait() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{program} ended with {status}")),
        Err(e) => Err(e.to_string()),
    }
}
