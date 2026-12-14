//! Installed packages that no software source offers: a `.deb` installed from a file, or a version
//! newer than anything the sources have. Compared with apt's package lists.

use super::{apt, MODULE};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::{Collector, ScanCtx};
use crate::sys::SysRoot;
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use jiff::Timestamp;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::Stdio;
use std::time::{Duration, SystemTime};

/// How the baseline list marks a Debian package that the sources no longer carry.
pub const RETIRED: &str = " (retired by Debian)";

/// Packages whose replacement by a "newer" local build would matter most.
const CORE: [&str; 17] = [
    "openssh-server",
    "openssh-client",
    "sudo",
    "libpam-modules",
    "libpam-runtime",
    "libpam0g",
    "systemd",
    "libc6",
    "coreutils",
    "bash",
    "login",
    "passwd",
    "apt",
    "dpkg",
    "polkitd",
    "gpgv",
    "curl",
];

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Installed {
    pub name: String,
    pub version: String,
    pub maintainer: String,
}

/// The states in which a package's files are in place. All but the first are transient states
/// while apt works: the first nightly scan starts while apt is still configuring the scanner, and a
/// baseline that left such a package out would report it as new forever.
const IN_PLACE: [&str; 5] = ["installed", "unpacked", "half-configured", "triggers-awaited", "triggers-pending"];

/// The installed packages in `/var/lib/dpkg/status`.
pub fn installed_packages(status: &str) -> Vec<Installed> {
    status
        .split("\n\n")
        .filter_map(|block| {
            let field = |key: &str| block.lines().find_map(|l| l.strip_prefix(key)).map(|v| v.trim().to_string());
            // "wanted state, error flag, status"
            let state = field("Status:")?;
            let mut words = state.split(' ').skip(1);
            if words.next() != Some("ok") || !words.next().is_some_and(|w| IN_PLACE.contains(&w)) {
                return None;
            }
            Some(Installed {
                name: field("Package:")?,
                version: field("Version:")?,
                maintainer: field("Maintainer:").unwrap_or_default(),
            })
        })
        .collect()
}

fn order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => c as i32,
        Some(c) => c as i32 + 256,
    }
}

/// dpkg's comparison of one part of a version: text and numbers alternately, "~" sorting first.
fn compare_part(a: &[u8], b: &[u8]) -> Ordering {
    let digit = |s: &[u8], i: usize| s.get(i).is_some_and(u8::is_ascii_digit);
    let (mut i, mut j) = (0, 0);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let (x, y) = (order(a.get(i).copied()), order(b.get(j).copied()));
            if x != y {
                return x.cmp(&y);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first = Ordering::Equal;
        while digit(a, i) && digit(b, j) {
            first = first.then(a[i].cmp(&b[j]));
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return Ordering::Greater;
        }
        if digit(b, j) {
            return Ordering::Less;
        }
        if first != Ordering::Equal {
            return first;
        }
    }
    Ordering::Equal
}

/// Compare two Debian versions ("epoch:upstream-revision") as dpkg does.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    let parts = |v: &str| {
        let (epoch, rest) =
            v.split_once(':').map(|(e, r)| (e.parse().unwrap_or(0u64), r.to_string())).unwrap_or((0, v.to_string()));
        let (upstream, revision) =
            rest.rsplit_once('-').map(|(u, r)| (u.to_string(), r.to_string())).unwrap_or((rest.clone(), String::new()));
        (epoch, upstream, revision)
    };
    let (a, b) = (parts(a), parts(b));
    a.0.cmp(&b.0)
        .then_with(|| compare_part(a.1.as_bytes(), b.1.as_bytes()))
        .then_with(|| compare_part(a.2.as_bytes(), b.2.as_bytes()))
}

const PACKED: [&str; 6] = [".lz4", ".gz", ".xz", ".zst", ".bz2", ".lzma"];

fn compressed_file(name: &str) -> bool {
    PACKED.iter().any(|e| name.ends_with(e))
}

/// A package list that apt keeps compressed (`Acquire::GzipIndexes`, common in containers).
fn compressed(name: &str) -> bool {
    PACKED.iter().any(|e| name.strip_suffix(e).is_some_and(|n| n.ends_with("_Packages")))
}

/// Add the versions a package list offers for the requested packages.
fn read_list(reader: &mut impl BufRead, wanted: &HashMap<&str, &str>, out: &mut HashMap<String, Vec<String>>) {
    let mut line = Vec::new();
    let mut package: Option<String> = None;
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if let Some(value) = line.strip_prefix(b"Package: ") {
            let value = String::from_utf8_lossy(value).trim().to_string();
            package = wanted.contains_key(value.as_str()).then_some(value);
        } else if let (Some(p), Some(value)) = (&package, line.strip_prefix(b"Version: ")) {
            out.entry(p.clone()).or_default().push(String::from_utf8_lossy(value).trim().to_string());
        }
    }
}

/// The program that unpacks a file of each packed kind, from the system's own folders.
const UNPACKERS: [(&str, &str); 6] = [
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
fn unpack(
    sys: &SysRoot,
    path: &Path,
    read: impl FnOnce(&mut BufReader<std::process::ChildStdout>),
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
    if let Some(stdout) = child.stdout.take() {
        read(&mut BufReader::new(stdout));
    }
    match child.wait() {
        Ok(status) if status.success() => Ok(()),
        Ok(status) => Err(format!("{program} ended with {status}")),
        Err(e) => Err(e.to_string()),
    }
}

/// The versions apt's lists offer for the requested packages. `None` when there are no lists.
fn offered(ctx: &ScanCtx, col: &mut Collector, wanted: &HashMap<&str, &str>) -> Option<HashMap<String, Vec<String>>> {
    let lists: Vec<String> = ctx
        .sys
        .dir_names("/var/lib/apt/lists")
        .into_iter()
        .filter(|n| n.ends_with("_Packages") || compressed(n))
        .collect();
    if lists.is_empty() {
        return None;
    }
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for name in lists {
        let path = ctx.sys.path(format!("/var/lib/apt/lists/{name}"));
        if !ctx.sys.metadata_real(&path).is_ok_and(|m| m.is_file()) {
            continue;
        }
        if !compressed(&name) {
            let Ok(file) = ctx.sys.open_real(&path) else { continue };
            read_list(&mut BufReader::new(file), wanted, &mut out);
        } else if let Err(why) = unpack(ctx.sys, &path, |reader| read_list(reader, wanted, &mut out)) {
            col.note(format!("The compressed package list {name} could not be read: {why}"));
        }
    }
    Some(out)
}

/// Is the package maintained by Debian itself (a debian.org address or a Debian team list)?
pub fn from_debian(maintainer: &str) -> bool {
    let Some((_, address)) = maintainer.rsplit_once('@') else { return false };
    let domain = address.trim_end().trim_end_matches('>').to_ascii_lowercase();
    domain == "debian.org" || domain.ends_with(".debian.org") || domain == "alioth-lists.debian.net"
}

/// The installed packages that no source offers as expected.
#[derive(Debug, Default)]
pub struct Local {
    /// Offered by no source.
    pub unknown: Vec<Installed>,
    /// Newer than any offered version, with that version.
    pub newer: Vec<(Installed, String)>,
    /// Kernels from earlier updates.
    pub kernels: Vec<String>,
    /// Debian packages the sources no longer carry, usually after an upgrade.
    pub retired: Vec<Installed>,
}

/// What apt's own records say it installed. `dpkg -i` writes to neither of them.
#[derive(Debug, Default)]
pub struct AptRecords {
    /// Packages apt marked as installed to satisfy another package (`/var/lib/apt/extended_states`).
    pub automatic: HashSet<String>,
    /// (name, version) pairs that apt's history says it installed from its sources.
    pub history: HashSet<(String, String)>,
}

impl AptRecords {
    /// Read the names in `extended_states`.
    pub fn read_states(&mut self, text: &str) {
        self.automatic.extend(text.lines().filter_map(|l| l.strip_prefix("Package: ")).map(|n| n.trim().to_string()));
    }

    /// Read `/var/log/apt/history.log`.
    pub fn read_history(&mut self, text: &str) {
        self.history.extend(history_runs(text).into_iter().flat_map(|r| r.installed));
    }

    /// Read `/var/log/installer/status`: what the Debian installer installed.
    pub fn read_installer(&mut self, status: &str) {
        self.history.extend(installed_packages(status).into_iter().map(|p| (p.name, p.version)));
    }

    /// Read aptitude's own log.
    pub fn read_aptitude(&mut self, text: &str) {
        self.history.extend(aptitude_runs(text).into_iter().flat_map(|r| r.installed));
    }

    pub fn installed_by_apt(&self, p: &Installed) -> bool {
        self.automatic.contains(&p.name) || self.history.contains(&(p.name.clone(), p.version.clone()))
    }
}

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
}

fn local_time(text: &str) -> Option<SystemTime> {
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
            let mut run =
                Run { began: time("Start-Date: "), ended: time("End-Date: "), installed: Vec::new(), from_file };
            for line in block.lines() {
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
        if !["INSTALL", "UPGRADE", "DOWNGRADE", "REINSTALL"].contains(&tag.split(',').next().unwrap_or("")) {
            continue;
        }
        let mut words = entry.split_whitespace();
        let (Some(name), Some(version)) = (words.next(), words.last()) else { continue };
        if let Some(run) = runs.last_mut() {
            run.installed.push((name.split(':').next().unwrap_or(name).to_string(), version.to_string()));
        }
    }
    runs.retain(|r| !r.installed.is_empty());
    runs
}

/// The text of a log file that may be compressed.
fn read_log(sys: &SysRoot, notes: &mut Vec<String>, path: &str) -> Option<String> {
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
fn older_histories(sys: &SysRoot) -> Vec<String> {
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

fn aptitude_logs(sys: &SysRoot) -> Vec<String> {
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

/// What apt, aptitude and the installer recorded. The older apt history files are only read while
/// one of the `wanted` packages is still unexplained, newest first.
fn apt_records(ctx: &ScanCtx, col: &mut Collector, wanted: &[&Installed]) -> AptRecords {
    let mut records = AptRecords::default();
    if wanted.is_empty() {
        return records;
    }
    if let Ok(text) = ctx.sys.read_string("/var/lib/apt/extended_states") {
        records.read_states(&text);
    }
    let mut notes = Vec::new();
    if let Some(text) = read_log(ctx.sys, &mut notes, "/var/log/apt/history.log") {
        records.read_history(&text);
    }
    if let Some(text) = read_log(ctx.sys, &mut notes, "/var/log/installer/status") {
        records.read_installer(&text);
    }
    for path in aptitude_logs(ctx.sys) {
        if let Some(text) = read_log(ctx.sys, &mut notes, &path) {
            records.read_aptitude(&text);
        }
    }
    for path in older_histories(ctx.sys) {
        if wanted.iter().all(|p| records.installed_by_apt(p)) {
            break;
        }
        if let Some(text) = read_log(ctx.sys, &mut notes, &path) {
            records.read_history(&text);
        }
    }
    for note in notes {
        col.note(note);
    }
    records
}

/// What dpkg keeps about a package: the checksums of its files and the scripts it runs as root.
const SCRIPTS: [&str; 5] = ["md5sums", "preinst", "postinst", "prerm", "postrm"];
/// The debconf script, also run as root, and the triggers that start `postinst` again.
const SETTINGS: [&str; 2] = ["config", "triggers"];
/// The package's file list, which decides which files count as the package's.
const LIST: [&str; 1] = ["list"];

/// A fingerprint of what dpkg keeps about each installed package, keyed as dpkg names the files
/// ("name" or "name:arch"): "checksums and scripts+debconf script and triggers+file list". Older
/// versions recorded only the first part, or the first two.
pub fn package_sums(ctx: &ScanCtx, installed: &[Installed]) -> BTreeMap<String, String> {
    let names: HashSet<&str> = installed.iter().map(|p| p.name.as_str()).collect();
    let mut files: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in ctx.sys.dir_names("/var/lib/dpkg/info") {
        let Some((package, kind)) = file.rsplit_once('.') else { continue };
        if SCRIPTS.iter().chain(&SETTINGS).chain(&LIST).any(|k| *k == kind)
            && names.contains(package.split(':').next().unwrap_or(package))
        {
            files.entry(package.to_string()).or_default().push(kind.to_string());
        }
    }
    files
        .into_iter()
        .filter(|(_, kinds)| kinds.iter().any(|k| SCRIPTS.contains(&k.as_str())))
        .map(|(package, mut kinds)| {
            kinds.sort();
            let part = |wanted: &[&str]| {
                let mut sum = Sha256::new();
                for kind in kinds.iter().filter(|k| wanted.contains(&k.as_str())) {
                    let data = ctx.sys.read_bytes(format!("/var/lib/dpkg/info/{package}.{kind}")).unwrap_or_default();
                    sum.update(format!("{kind} {}\n", data.len()));
                    sum.update(&data);
                }
                sum.finalize().iter().map(|b| format!("{b:02x}")).collect::<String>()
            };
            let sum = format!("{}+{}+{}", part(&SCRIPTS), part(&SETTINGS), part(&LIST));
            (package, sum)
        })
        .collect()
}

/// Do two fingerprints differ? Only the parts both have are compared, since an older one has fewer.
pub fn sums_differ(before: &str, now: &str) -> bool {
    before.split('+').zip(now.split('+')).any(|(b, n)| b != n)
}

/// Do two fingerprints differ in the file list and nothing else?
pub fn only_the_list_differs(before: &str, now: &str) -> bool {
    let (b, n): (Vec<&str>, Vec<&str>) = (before.split('+').collect(), now.split('+').collect());
    b.len() == 3 && n.len() == 3 && b[..2] == n[..2] && b[2] != n[2]
}

/// When a file was last changed (the ctime cannot be set back).
fn changed_at(sys: &SysRoot, file: &str) -> Option<SystemTime> {
    let meta = sys.symlink_metadata(file).ok()?;
    Some(SystemTime::UNIX_EPOCH + Duration::new(meta.ctime().max(0) as u64, meta.ctime_nsec() as u32))
}

/// Was a file written while this apt or aptitude run was in progress?
fn during(run: &Run, time: SystemTime) -> bool {
    let Some(began) = run.began else { return false };
    // aptitude logs no end time, and an interrupted apt run has none either
    let ended = run.ended.unwrap_or(began + Duration::from_secs(6 * 3600));
    !run.installed.is_empty() && time + Duration::from_secs(60) >= began && time <= ended + Duration::from_secs(60)
}

/// Which of these files were last written while apt or aptitude was installing, after `since`?
pub fn written_during_apt(sys: &SysRoot, since: SystemTime, files: &[String]) -> HashSet<String> {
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
        if runs.iter().any(|run| during(run, time)) {
            found.insert(file.clone());
        }
    }
    found
}

/// Sort the installed packages against what the sources offer. A package counts as an old Debian
/// package only when its maintainer is Debian and apt's records show that apt installed it: the
/// maintainer field is only what the package says about itself.
pub fn local_packages(installed: &[Installed], offered: &HashMap<String, Vec<String>>, apt: &AptRecords) -> Local {
    let mut out = Local::default();
    for p in installed {
        match offered.get(&p.name) {
            // kernels from earlier updates leave the sources while they stay installed
            None if p.name.starts_with("linux-")
                && p.maintainer.contains("Debian Kernel")
                && apt.installed_by_apt(p) =>
            {
                out.kernels.push(p.name.clone())
            }
            None if from_debian(&p.maintainer) && apt.installed_by_apt(p) => out.retired.push(p.clone()),
            None => out.unknown.push(p.clone()),
            Some(versions) if !versions.contains(&p.version) => {
                // older than offered: an update is pending
                if let Some(highest) = versions.iter().max_by(|a, b| compare_versions(a, b)) {
                    if compare_versions(&p.version, highest) == Ordering::Greater {
                        out.newer.push((p.clone(), highest.clone()));
                    }
                }
            }
            Some(_) => {}
        }
    }
    out
}

pub fn check_packages(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(status) = ctx.sys.read_string_max("/var/lib/dpkg/status", LARGE_READ) else { return };
    let installed = installed_packages(&status);
    if installed.is_empty() {
        return;
    }
    // what was installed when the baseline was made tells a new package from one a source dropped
    col.inventory.installed_packages = Some(installed.iter().map(|p| format!("{} {}", p.name, p.version)).collect());
    // and the fingerprints reveal a package that was replaced without a new version
    col.inventory.package_sums = Some(package_sums(ctx, &installed));
    let wanted: HashMap<&str, &str> = installed.iter().map(|p| (p.name.as_str(), p.version.as_str())).collect();
    let Some(offered) = offered(ctx, col, &wanted) else {
        col.note("Locally installed packages were not looked for: apt has no package lists here (run apt update)");
        return;
    };
    // without the distribution's lists, every package would look local
    if !offered.contains_key("dpkg") && wanted.contains_key("dpkg") {
        col.note(
            "Locally installed packages were not looked for: apt's package lists look incomplete (run apt update)",
        );
        return;
    }
    // only packages that claim to be Debian's and that no source offers need apt's records
    let claiming: Vec<&Installed> = installed
        .iter()
        .filter(|p| {
            !offered.contains_key(&p.name) && (from_debian(&p.maintainer) || p.maintainer.contains("Debian Kernel"))
        })
        .collect();
    let Local { mut unknown, newer, kernels, retired } =
        local_packages(&installed, &offered, &apt_records(ctx, col, &claiming));
    // the scanner installed from its .deb brings its own source, which apt has not fetched yet:
    // until it has, nothing proves that no source offers it
    if unknown.iter().any(|p| p.name == apt::OWN_PACKAGE) && apt::own_source_not_fetched(ctx) {
        unknown.retain(|p| p.name != apt::OWN_PACKAGE);
        col.note("scanner's own software source is set up, but apt has not fetched its package list yet (sudo apt update), so scanner is not listed as a package from outside the sources");
    }
    let line = |p: &Installed| {
        format!(
            "{} {} (maintainer: {})",
            p.name,
            p.version,
            if p.maintainer.is_empty() { "not stated" } else { &p.maintainer }
        )
    };
    // the baseline records Debian's retired packages too, marked as such
    col.inventory.local_packages = Some(
        unknown
            .iter()
            .map(|p| p.name.clone())
            .chain(newer.iter().map(|n| n.0.name.clone()))
            .chain(retired.iter().map(|p| format!("{}{RETIRED}", p.name)))
            .collect(),
    );
    if !kernels.is_empty() {
        col.note(format!(
            "{} installed kernel package(s) are no longer offered by any source (kernels of earlier updates)",
            kernels.len()
        ));
    }
    if !retired.is_empty() {
        let names: Vec<&str> = retired.iter().map(|p| p.name.as_str()).collect();
        col.push(
            Finding::new(Severity::Info, MODULE, "PERS-RETIRED-PACKAGE", format!("{} Debian package(s) installed that the sources no longer carry", retired.len()))
                .evidence(clip(&names.join(", "), 1500))
                .about(&names)
                .description("Packages with a Debian maintainer that apt installed and no source offers any more, usually left over from an upgrade to a new Debian release. They get no more updates; apt autoremove or apt purge removes the ones you do not need.")
                .verify("apt list '~o'")
                .verify(Verify::cmd("apt-cache policy").arg(&retired[0].name)),
        );
    }
    if !unknown.is_empty() {
        let lines: Vec<String> = unknown.iter().map(line).collect();
        col.push(
            Finding::new(Severity::Low, MODULE, "PERS-LOCAL-PACKAGE", format!("{} package(s) installed that no software source offers", unknown.len()))
                .evidence(clip(&lines.join("\n"), 1500))
                // a new version from a file is a new subject
                .about(unknown.iter().map(|p| format!("{} {}", p.name, p.version)))
                .description("These were installed from a .deb file, or their source has been removed. apt never updates them and nothing checks who made them. Their install scripts ran as root: check that you know each one.")
                .verify(Verify::cmd("apt-cache policy").arg(&unknown[0].name))
                .verify("grep ' install ' /var/log/dpkg.log | tail -30"),
        );
    }
    if !newer.is_empty() {
        let core = newer.iter().any(|(p, _)| CORE.contains(&p.name.as_str()));
        let lines: Vec<String> =
            newer.iter().map(|(p, highest)| format!("{} – newest offered: {highest}", line(p))).collect();
        col.push(
            Finding::new(if core { Severity::Medium } else { Severity::Low }, MODULE, "PERS-PKG-NEWER", format!("{} package(s) newer than anything the sources offer", newer.len()))
                .evidence(clip(&lines.join("\n"), 1500))
                .about(newer.iter().map(|(p, _)| format!("{} {}", p.name, p.version)))
                .description(if core {
                    "A central system package has a version no source offers, so apt will not replace it. A removed backports source can leave this; so can a planted build."
                } else {
                    "These versions come from a file or from a source that is gone, so apt does not update them."
                })
                .verify(Verify::cmd("apt-cache policy").arg(&newer[0].0.name)),
        );
    }
}
