//! Was a changed file changed by apt? When the baseline comparison finds a changed (or new)
//! SUID or persistence file, this checks it against dpkg's own records:
//!
//! 1. which installed package owns the file (`/var/lib/dpkg/info/*.md5sums`, and the
//!    conffile checksums in `/var/lib/dpkg/status`),
//! 2. whether the file's content is exactly what that package ships (MD5, which is what dpkg
//!    records – the same check debsums does), and
//! 3. whether apt/dpkg installed or upgraded that package after the baseline was made
//!    (`/var/log/dpkg.log`, otherwise the time the package's file list was written).
//!
//! Only a file that passes all three is accepted as "changed by an upgrade". Everything else is
//! still reported, with the reason.

use crate::baseline::{FROM_A_SOURCE, ONLY_THE_LIST, PACKAGE_CHANGED, PACKAGE_REPLACED, UNIT_ENABLED};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::modules::debianfs;
use crate::modules::persistence::packages::{explained_by_apt, written_during_apt};
use crate::sys::SysRoot;
use crate::sys::{Unproven, LARGE_READ};
use crate::verify::Verify;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::time::SystemTime;

/// A file that a package lists without a checksum for it.
pub const FALSE_LISTING: &str = "PERS-FALSE-LISTING";

/// The rules this module checks.
const CHECKED: [&str; 4] = ["BASE-SUID-CHANGED", "BASE-SUID-NEW", "BASE-PERSIST-CHANGED", "BASE-PERSIST-NEW"];

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// Content equals the package's file and the package was installed/upgraded after the baseline.
    Upgraded { package: String, how: String },
    /// Content equals the package's file, but there is no apt/dpkg operation since the baseline.
    MatchesButNoUpgrade { package: String },
    /// A package owns the file, but the content differs from what the package ships.
    Differs { package: String },
    /// No installed package owns the file.
    NotPackaged,
}

/// "/usr/bin/su" → the ways dpkg may list it (merged-/usr moved files from /bin to /usr/bin).
fn dpkg_names(path: &str) -> Vec<String> {
    let rel = path.trim_start_matches('/').to_string();
    let mut v = vec![rel.clone()];
    let moved = ["bin/", "sbin/", "lib/", "lib64/"];
    if let Some(rest) = rel.strip_prefix("usr/") {
        if moved.iter().any(|m| rest.starts_with(m)) {
            v.push(rest.to_string());
        }
    } else if moved.iter().any(|m| rel.starts_with(m)) {
        v.push(format!("usr/{rel}"));
    }
    v
}

/// The MD5 of what an open file holds, as dpkg records it. `None` if it cannot be read, or is
/// larger than any packaged file (4 GB).
fn md5_of_file(file: std::fs::File) -> Option<String> {
    const MOST: u64 = 4 << 30;
    let mut reader = std::io::Read::take(file, MOST + 1);
    let mut hasher = Md5::new();
    let (mut buf, mut total) = (vec![0u8; 64 * 1024], 0u64);
    loop {
        let n = std::io::Read::read(&mut reader, &mut buf).ok()?;
        if n == 0 {
            break;
        }
        total += n as u64;
        hasher.update(&buf[..n]);
    }
    (total <= MOST).then(|| hasher.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// For each wanted path: the (package, md5) records dpkg has for it.
fn package_records(sys: &SysRoot, paths: &[String]) -> HashMap<String, Vec<(String, String)>> {
    let mut wanted: HashMap<String, String> = HashMap::new(); // dpkg name → path
    for p in paths {
        for n in dpkg_names(p) {
            wanted.insert(n, p.clone());
        }
    }
    let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for file in sys.dir_names("/var/lib/dpkg/info") {
        let Some(pkg) = file.strip_suffix(".md5sums") else { continue };
        let Ok(text) = sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
        for line in text.lines() {
            let Some((sum, name)) = line.split_once("  ") else { continue };
            if let Some(path) = wanted.get(name.trim_start_matches("./")) {
                out.entry(path.clone()).or_default().push((pkg.to_string(), sum.to_string()));
            }
        }
    }
    // Configuration files (conffiles) have their checksum in the status file.
    if let Ok(status) = sys.read_string_max("/var/lib/dpkg/status", LARGE_READ) {
        let mut pkg = String::new();
        let mut in_conf = false;
        for line in status.lines() {
            if let Some(name) = line.strip_prefix("Package: ") {
                pkg = name.trim().to_string();
                in_conf = false;
            } else if line.starts_with("Conffiles:") {
                in_conf = true;
            } else if in_conf && line.starts_with(' ') {
                let mut f = line.split_whitespace();
                if let (Some(path), Some(sum)) = (f.next(), f.next()) {
                    if paths.iter().any(|p| p == path) && f.next() != Some("obsolete") {
                        out.entry(path.to_string()).or_default().push((pkg.clone(), sum.to_string()));
                    }
                }
            } else {
                in_conf = false;
            }
        }
    }
    out
}

fn bare(pkg: &str) -> &str {
    pkg.split(':').next().unwrap_or(pkg)
}

/// Packages that dpkg.log says were installed or upgraded after `since`.
fn log_operations(sys: &SysRoot, since: SystemTime) -> BTreeMap<String, String> {
    let mut ops = BTreeMap::new();
    for log in ["/var/log/dpkg.log.1", "/var/log/dpkg.log"] {
        let Ok(text) = sys.read_string_max(log, LARGE_READ) else { continue };
        for line in text.lines() {
            let f: Vec<&str> = line.split_whitespace().collect();
            if f.len() < 6 || !matches!(f[2], "install" | "upgrade") {
                continue;
            }
            let stamp = format!("{} {}", f[0], f[1]);
            let Some(time) = clock::parse_wall(&stamp).and_then(clock::earliest) else { continue };
            if time >= since {
                ops.insert(bare(f[3]).to_string(), format!("{} {} {} → {} on {stamp}", f[2], f[3], f[4], f[5]));
            }
        }
    }
    ops
}

/// "/a/b/../c" → "/a/c"
pub(crate) fn tidy(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
        if part == ".." {
            parts.pop();
        } else {
            parts.push(part);
        }
    }
    format!("/{}", parts.join("/"))
}

/// Links that a package ships (debian-archive-keyring has "x.gpg → x.pgp") have no checksum of
/// their own, so the file behind them is checked: (link, file), only when one package owns both.
fn packaged_links(sys: &SysRoot, paths: &[String]) -> HashMap<String, String> {
    let links: Vec<(String, String)> = paths
        .iter()
        .filter_map(|path| {
            let mut at = path.clone();
            for _ in 0..8 {
                let Some(target) = sys.read_link(&at) else { break };
                at = tidy(&sys.resolve_link_target(&at, &target));
            }
            (at != *path).then(|| (path.clone(), at))
        })
        .collect();
    let all: Vec<String> = links.iter().flat_map(|(a, b)| [a.clone(), b.clone()]).collect();
    let owners = packages_of(sys, &all);
    links
        .into_iter()
        .filter(|(link, file)| owners.get(link).is_some_and(|p| owners.get(file).is_some_and(|q| bare(p) == bare(q))))
        .collect()
}

/// Check one set of paths against dpkg's records.
pub fn verify_paths(sys: &SysRoot, paths: &[String], baseline_time: SystemTime) -> HashMap<String, Verdict> {
    let links = packaged_links(sys, paths);
    if !links.is_empty() {
        let files: Vec<String> = paths.iter().map(|p| links.get(p).unwrap_or(p).clone()).collect();
        let verdicts = verify_files(sys, &files, baseline_time);
        return paths
            .iter()
            .filter_map(|p| Some((p.clone(), verdicts.get(links.get(p).unwrap_or(p))?.clone())))
            .collect();
    }
    verify_files(sys, paths, baseline_time)
}

fn verify_files(sys: &SysRoot, paths: &[String], baseline_time: SystemTime) -> HashMap<String, Verdict> {
    let records = package_records(sys, paths);
    let ops = log_operations(sys, baseline_time);
    paths
        .iter()
        .map(|path| {
            let verdict = match records.get(path) {
                None => Verdict::NotPackaged,
                Some(list) => {
                    // program files can be large: summed piece by piece, never held in memory
                    let actual = sys.open(path).ok().and_then(md5_of_file);
                    match list.iter().find(|(_, sum)| Some(sum) == actual.as_ref()) {
                        None => Verdict::Differs { package: list[0].0.clone() },
                        Some((pkg, _)) => {
                            let list_file = sys.path(format!("/var/lib/dpkg/info/{pkg}.list"));
                            let rewritten = sys
                                .metadata_real(&list_file)
                                .and_then(|m| m.modified())
                                .map(|m| m > baseline_time)
                                .unwrap_or(false);
                            if let Some(op) = ops.get(bare(pkg)) {
                                Verdict::Upgraded { package: pkg.clone(), how: op.clone() }
                            } else if rewritten {
                                Verdict::Upgraded {
                                    package: pkg.clone(),
                                    how: format!("{pkg} was (re)installed after the baseline"),
                                }
                            } else {
                                Verdict::MatchesButNoUpgrade { package: pkg.clone() }
                            }
                        }
                    }
                }
            };
            (path.clone(), verdict)
        })
        .collect()
}

/// How closely a file is held against dpkg's records.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Check {
    /// The content has to match the recorded checksum.
    Content,
    /// A checksum has to be recorded; the content is not read.
    Recorded,
}

/// Where code and settings lie. A file here counts as a package's only with its checksum.
const CHECKED_PLACES: [&str; 10] = [
    "/etc/",
    "/usr/bin/",
    "/usr/sbin/",
    "/usr/libexec/",
    "/usr/lib/",
    "/usr/lib64/",
    "/bin/",
    "/sbin/",
    "/lib/",
    "/lib64/",
];

/// Names of systemd units, which start things although they are not programs.
const UNITS: [&str; 4] = [".service", ".timer", ".socket", ".path"];

/// Is this a program: something that can be run, compiled code or a script?
fn is_code(sys: &SysRoot, path: &str, mode: u32) -> bool {
    mode & 0o111 != 0
        || sys.open(path).is_ok_and(|file| {
            let (elf, script) = crate::programs::starts_as(&file);
            elf || script
        })
}

/// The package that each of these files belongs to. A file belongs to a package that lists it,
/// and a plain file that holds code or settings only when that package also records its checksum
/// (in its `md5sums`, or as one of its settings files in /etc) or records no checksums at all.
/// A listed link belongs to the package unless it leads to a program or a unit that is no
/// package's. The
/// list alone says nothing: someone with root can add a line to it. Files that are listed
/// without a checksum are noted for the report ([`SysRoot::note_false_listing`]).
///
/// Packages write some data files elsewhere themselves (spelling dictionaries, keyrings): those
/// are known by the list.
pub fn owners(sys: &SysRoot, paths: &[String], check: Check) -> HashMap<String, String> {
    if paths.is_empty() {
        return HashMap::new();
    }
    let mut wanted: HashMap<String, Vec<&String>> = HashMap::new(); // dpkg name → paths
    let diverted = sys.read_string("/var/lib/dpkg/diversions").map(|t| debianfs::diversions(&t)).unwrap_or_default();
    for p in paths {
        // a diverted file lies under another name than its package knows
        let names = dpkg_names(p);
        let known = diverted
            .iter()
            .filter(|(_, to, _)| dpkg_names(to).iter().any(|n| names.contains(n)))
            .map(|(from, _, _)| from.as_str());
        for name in names.iter().cloned().chain(known.flat_map(dpkg_names)) {
            let entry = wanted.entry(name).or_default();
            if !entry.contains(&p) {
                entry.push(p);
            }
        }
    }
    let files = sys.dir_names("/var/lib/dpkg/info");
    let (known, settings) = status(sys);
    // path → the packages that list it, and the lists of what dpkg does not know as a package
    let mut listed: HashMap<&String, Vec<String>> = HashMap::new();
    let mut unknown: HashMap<&String, String> = HashMap::new();
    for file in &files {
        let Some(pkg) = file.strip_suffix(".list") else { continue };
        let Ok(text) = sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
        // without a status file there is nothing to hold a list against
        let installed = known.is_empty() || known.contains(bare(pkg));
        for line in text.lines() {
            for path in wanted.get(line.trim_start_matches('/')).into_iter().flatten() {
                if !installed {
                    unknown.insert(path, pkg.to_string());
                    continue;
                }
                let by = listed.entry(path).or_default();
                if !by.iter().any(|p| p == pkg) {
                    by.push(pkg.to_string());
                }
            }
        }
    }
    // the checksums the listing packages record for these files
    let listing: BTreeSet<&String> = listed.values().flatten().collect();
    let with_sums: HashSet<&str> = files.iter().filter_map(|f| f.strip_suffix(".md5sums")).collect();
    let mut recorded: HashMap<&String, Vec<(String, String)>> = HashMap::new();
    for pkg in listing.iter().filter(|p| with_sums.contains(p.as_str())) {
        let Ok(text) = sys.read_string(format!("/var/lib/dpkg/info/{pkg}.md5sums")) else { continue };
        for line in text.lines() {
            let Some((sum, name)) = line.split_once("  ") else { continue };
            for path in wanted.get(name.trim_start_matches("./")).into_iter().flatten() {
                if listed.get(path).is_some_and(|by| by.contains(pkg)) {
                    recorded.entry(path).or_default().push(((*pkg).clone(), sum.to_string()));
                }
            }
        }
    }
    for (path, package) in unknown.into_iter().filter(|(path, _)| !listed.contains_key(path)) {
        if sys.symlink_metadata(path).is_ok_and(|m| {
            !m.is_dir() && (CHECKED_PLACES.iter().any(|d| path.starts_with(d)) || is_code(sys, path, m.mode()))
        }) {
            sys.note_false_listing(path, bare(&package), Unproven::NoSuchPackage);
        }
    }
    let mut out = HashMap::new();
    // listed links that lead to a program: (link, program, package)
    let mut links: Vec<(String, String, String)> = Vec::new();
    for (path, by) in listed {
        let Some(first) = by.first().cloned() else { continue };
        // folders hold nothing of their own, and a missing file nothing at all
        let Ok(meta) = sys.symlink_metadata(path) else {
            out.insert(path.clone(), first);
            continue;
        };
        if meta.file_type().is_symlink() {
            let runs = |to: &String| {
                sys.symlink_metadata(to)
                    .is_ok_and(|m| m.is_file() && (is_code(sys, to, m.mode()) || UNITS.iter().any(|u| to.ends_with(u))))
            };
            match leads_to(sys, path).filter(runs) {
                Some(target) => links.push((path.clone(), target, first)),
                None => drop(out.insert(path.clone(), first)),
            }
            continue;
        }
        if !meta.is_file() || !(CHECKED_PLACES.iter().any(|d| path.starts_with(d)) || is_code(sys, path, meta.mode())) {
            out.insert(path.clone(), first);
            continue;
        }
        if let Some(package) = by
            .iter()
            .find(|p| settings.contains(&(bare(p).to_string(), path.clone())) || !with_sums.contains(p.as_str()))
        {
            out.insert(path.clone(), package.clone());
            continue;
        }
        let sums = recorded.get(path).map(Vec::as_slice).unwrap_or_default();
        let Some((package, _)) = sums.first() else {
            sys.note_false_listing(path, bare(&first), Unproven::NoChecksum);
            continue;
        };
        let owner = match check {
            Check::Recorded => Some(package),
            // what cannot be read cannot be held against the record
            Check::Content => match sys.md5_once(path) {
                None => Some(package),
                Some(actual) => sums.iter().find(|(_, sum)| *sum == actual).map(|(package, _)| package),
            },
        };
        if let Some(package) = owner {
            out.insert(path.clone(), package.clone());
        }
    }
    if !links.is_empty() {
        let targets: Vec<String> = links.iter().map(|l| l.1.clone()).collect();
        let owned = owners(sys, &targets, check);
        for (link, target, package) in links {
            if owned.contains_key(&target) {
                out.insert(link, package);
            } else {
                sys.note_false_listing(&link, bare(&package), Unproven::LinksTo(target));
            }
        }
    }
    out
}

/// Where a link ends up.
fn leads_to(sys: &SysRoot, path: &str) -> Option<String> {
    let mut at = path.to_string();
    for _ in 0..8 {
        let Some(target) = sys.read_link(&at) else { break };
        at = tidy(&sys.resolve_link_target(&at, &target));
    }
    (at != path).then_some(at)
}

/// What dpkg's status file says: the packages it knows, and their settings files as
/// (package, path).
fn status(sys: &SysRoot) -> (HashSet<String>, HashSet<(String, String)>) {
    let (mut known, mut settings) = (HashSet::new(), HashSet::new());
    let Ok(text) = sys.read_string_max("/var/lib/dpkg/status", LARGE_READ) else { return (known, settings) };
    let (mut package, mut inside) = (String::new(), false);
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("Package: ") {
            package = name.trim().to_string();
            known.insert(package.clone());
            inside = false;
        } else if line.starts_with("Conffiles:") {
            inside = true;
        } else if inside && line.starts_with(' ') {
            // only in /etc: a "settings file" among the programs would excuse its content
            if let Some(path) = line.split_whitespace().next().filter(|p| p.starts_with("/etc/")) {
                settings.insert((package.clone(), path.to_string()));
            }
        } else {
            inside = false;
        }
    }
    // while dpkg is at work, the newest entries wait in a journal before they reach that file
    if !known.is_empty() {
        for name in sys.dir_names("/var/lib/dpkg/updates") {
            let Ok(text) = sys.read_string(format!("/var/lib/dpkg/updates/{name}")) else { continue };
            known.extend(text.lines().filter_map(|l| l.strip_prefix("Package: ")).map(|n| n.trim().to_string()));
        }
    }
    (known, settings)
}

/// The package that owns each path, by its content (see [`owners`]).
pub fn packages_of(sys: &SysRoot, paths: &[String]) -> HashMap<String, String> {
    owners(sys, paths, Check::Content)
}

/// Which of these paths does an installed package own (see [`owners`])?
pub fn owned_paths(sys: &SysRoot, paths: &[String]) -> HashSet<String> {
    packages_of(sys, paths).into_keys().collect()
}

/// Most files listed without a matching checksum that get a finding of their own.
const FALSE_ONE_BY_ONE: usize = 20;

/// A High finding for each file that a package lists without a checksum for it.
pub fn report_false_listings(sys: &SysRoot, findings: &mut Vec<Finding>) {
    let mut noted: Vec<(String, (String, Unproven))> = sys.take_false_listings().into_iter().collect();
    let rest = noted.split_off(noted.len().min(FALSE_ONE_BY_ONE));
    for (path, (package, why)) in noted {
        let read = match &why {
            Unproven::LinksTo(target) => target,
            _ => &path,
        };
        let content =
            crate::programs::at(sys, read).map(|f| f.line()).unwrap_or_else(|| "(content not checked)".into());
        let (title, what) = match &why {
            Unproven::NoChecksum => {
                (format!("{package} has no checksum for it"), format!("{package} has no checksum for it"))
            }
            Unproven::LinksTo(target) => {
                ("links to a program of no package".into(), format!("it links to {target}, which is no package's"))
            }
            Unproven::NoSuchPackage => {
                (format!("no package {package} is installed"), format!("dpkg knows no package {package}"))
            }
        };
        let (title, what) = (
            format!("Listed as part of {package}, but {title}: {path}"),
            format!("listed as part of {package}, but {what}"),
        );
        findings.push(
            Finding::new(Severity::High, crate::modules::persistence::MODULE, FALSE_LISTING, title)
                .evidence(format!("{path}\n{what}\n{content}"))
                .about([format!("{path} {content}")])
                .description("One of dpkg's lists of files says this file came with a package, but nothing else bears that out: apt writes a package's list, checksums and entry together. Someone who has root can write such a list to make a planted file look installed. The scanner treats it as a file of no package.")
                .verify(Verify::cmd("grep -x -l -F").arg(&path).fixed("/var/lib/dpkg/info/*.list"))
                .verify(Verify::cmd("dpkg --verify").arg(&package))
                .verify(Verify::cmd("sha256sum").arg(&path)),
        );
    }
    if let Some((first, _)) = rest.first() {
        findings.push(
            Finding::new(
                Severity::High,
                crate::modules::persistence::MODULE,
                FALSE_LISTING,
                "More files that packages list without a checksum for them",
            )
            .evidence(
                rest.iter()
                    .take(30)
                    .map(|(path, (package, _))| format!("{path} (listed by {package})"))
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
            .about(rest.iter().map(|(path, (package, _))| format!("{path} listed by {package}")))
            .description("Many files that packages list have no checksum. Check a few of them.")
            .verify(Verify::cmd("sha256sum").arg(first)),
        );
    }
}

/// The path a baseline finding is about (it starts the evidence).
fn path_of(f: &Finding) -> Option<String> {
    let first = f.evidence.lines().next()?;
    let end = [" mode ", " sha256 "].iter().filter_map(|s| first.find(s)).min().unwrap_or(first.len());
    first.starts_with('/').then(|| first[..end].trim().to_string())
}

/// What `apply` did.
#[derive(Debug, Default)]
pub struct Applied {
    /// Files confirmed as changed by apt (removed from the findings), with the package.
    pub upgraded: Vec<(String, String)>,
    /// Kinds of files the baseline did not hold yet that are exactly what their package ships
    /// (removed from the findings), with the package.
    pub matching: Vec<(String, String)>,
    /// One line per confirmed package operation, for the report notes.
    pub operations: Vec<String>,
    /// Boot files written again after their package was updated (kept as Info findings).
    pub rewritten: Vec<String>,
    /// Packages whose present version apt installed from a source after the baseline.
    pub packages: Vec<String>,
}

/// Drop the package changes that apt's history explains and gather the others in one finding.
fn explain_packages(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    let (changed, mut kept): (Vec<Finding>, Vec<Finding>) = findings.drain(..).partition(|f| f.rule == PACKAGE_CHANGED);
    // evidence: the name, "before: x  now: y", whether a source offers it
    let parts = |f: &Finding| {
        let mut lines = f.evidence.lines();
        let name = lines.next().unwrap_or("").to_string();
        let change = lines.next().unwrap_or("").to_string();
        let offered = lines.next() == Some(FROM_A_SOURCE);
        (name, change, offered)
    };
    let versions = |change: &str| {
        let now = change.split_once("now: ").map(|(_, v)| v.split(" (new files").next().unwrap_or(v)).unwrap_or("");
        now.split(", ").map(String::from).collect::<Vec<_>>()
    };
    let wanted: Vec<(String, String)> = changed
        .iter()
        .map(parts)
        .filter(|p| p.2)
        .flat_map(|(name, change, _)| versions(&change).into_iter().map(move |v| (name.clone(), v)))
        .collect();
    let explained = explained_by_apt(sys, created, &wanted);
    let mut open = Vec::new();
    for finding in &changed {
        let (name, change, offered) = parts(finding);
        if offered && explained.contains(&name) {
            applied.packages.push(name);
        } else {
            open.push(format!("{name}: {change}{}", if offered { "" } else { "  (no source offers it)" }));
        }
    }
    if let Some(first) = changed.iter().map(parts).find(|p| !applied.packages.contains(&p.0)) {
        // every package, also those the evidence only counts
        let about = open.clone();
        let more = open.len().saturating_sub(40);
        open.truncate(40);
        if more > 0 {
            open.push(format!("… and {more} more"));
        }
        let count = changed.len() - applied.packages.len();
        // a new version of the scanner is trusted no more than any other .deb: say how to check it
        let own = changed.iter().map(parts).find(|p| p.0 == "scanner" && !applied.packages.contains(&p.0));
        let itself = if own.is_some() {
            "One of these is scanner itself. If you installed a new version, check the .deb file you installed with the first command below (it succeeds only for a file that this project built), then save a new baseline. If you installed none, take it seriously: someone may have put their own build here. "
        } else {
            ""
        };
        let mut finding = Finding::new(Severity::Medium, crate::baseline::MODULE, PACKAGE_CHANGED, format!("{count} package(s) changed since the baseline without apt installing them from a source"))
            .about(about)
            .evidence(open.join("\n"))
            .description(format!("{itself}apt's history does not show that apt installed these versions from a software source after the baseline, or dpkg's files for them were written again afterwards. Installing a .deb file or using dpkg does this, so does very old history that has been removed. Check each one; when they are yours, save a new baseline. A very long list can mean that the system was moved to a new disk or restored from a backup, which makes all of dpkg's files look rewritten: after such a move, check a few and save a new baseline."));
        if let Some((_, change, _)) = &own {
            let version = versions(change).first().cloned().unwrap_or_default();
            let file = format!("scanner_{version}_amd64.deb");
            finding = finding.verify(Verify::cmd("gh attestation verify").arg(&file).fixed("--repo mobado/scanner"));
        }
        kept.push(
            finding
                .verify(Verify::cmd("apt-cache policy").arg(&first.0))
                .verify(Verify::cmd("grep -B4 -A2").arg(format!("{}:", first.0)).fixed("/var/log/apt/history.log"))
                .verify(Verify::cmd("dpkg -V").arg(&first.0)),
        );
    }
    *findings = kept;
}

/// A boot file that GRUB or fwupd writes itself: Info when dpkg.log shows that its package was
/// installed or upgraded after the baseline.
fn explain_boot_files(sys: &SysRoot, findings: &mut [Finding], created: SystemTime, applied: &mut Applied) {
    if !findings.iter().any(|f| f.rule == "BASE-EFI-FILE-CHANGED") {
        return;
    }
    let ops = log_operations(sys, created);
    for f in findings.iter_mut().filter(|f| f.rule == "BASE-EFI-FILE-CHANGED") {
        let Some(path) = path_of(f) else { continue };
        let file = crate::procinfo::basename(&path).to_ascii_lowercase();
        // the packages whose installation writes this file again
        let writers: &[&str] = if file.starts_with("grub") {
            &["grub-efi", "grub-common", "grub2-common"]
        } else if file.starts_with("fwupd") {
            &["fwupd"]
        } else {
            &[]
        };
        if let Some((_, how)) = ops.iter().find(|(package, _)| writers.iter().any(|w| package.starts_with(w))) {
            f.severity = Severity::Info;
            f.description =
                format!("Checked: dpkg.log shows an update after the baseline that writes this file again ({how}).");
            applied.rewritten.push(path);
        }
    }
}

/// Drop the units switched on since the baseline whose own unit file came with an apt install
/// or upgrade: installing a package switches its services on.
fn explain_enabled_units(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    // evidence: the link, then "-> what it points to"
    let parts = |f: &Finding| {
        let mut lines = f.evidence.lines();
        Some((lines.next()?.to_string(), lines.next()?.strip_prefix("-> ")?.to_string()))
    };
    let targets: Vec<String> =
        findings.iter().filter(|f| f.rule == UNIT_ENABLED).filter_map(|f| Some(parts(f)?.1)).collect();
    if targets.is_empty() {
        return;
    }
    let verdicts = verify_paths(sys, &targets, created);
    findings.retain(|f| {
        let Some((link, target)) = parts(f).filter(|_| f.rule == UNIT_ENABLED) else { return true };
        let Some(Verdict::Upgraded { package, how }) = verdicts.get(&target) else { return true };
        applied.upgraded.push((link, package.clone()));
        if !applied.operations.contains(how) {
            applied.operations.push(how.clone());
        }
        false
    });
}

/// A package's list of files is written again when another package takes a file over from it.
/// Drop the changes of a list alone that were written while apt was installing.
fn explain_file_lists(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    // evidence: the key dpkg names the package's files by, ..., ONLY_THE_LIST
    let key = |f: &Finding| {
        (f.rule == PACKAGE_REPLACED && f.evidence.contains(ONLY_THE_LIST))
            .then(|| f.evidence.lines().next().unwrap_or("").to_string())
    };
    let keys: Vec<String> = findings.iter().filter_map(key).collect();
    if keys.is_empty() {
        return;
    }
    let files: Vec<String> = keys.iter().map(|k| format!("/var/lib/dpkg/info/{k}.list")).collect();
    let during = written_during_apt(sys, created, &files);
    findings.retain(|f| {
        let Some(key) = key(f) else { return true };
        if !during.contains(&format!("/var/lib/dpkg/info/{key}.list")) {
            return true;
        }
        applied.packages.push(bare(&key).to_string());
        false
    });
}

/// Drop the baseline findings that apt explains; annotate the others with what was checked.
pub fn apply(sys: &SysRoot, findings: &mut Vec<Finding>, baseline_created: &str) -> Applied {
    let mut applied = Applied::default();
    let Some(created) = clock::parse_stamp(baseline_created).and_then(clock::system_time) else { return applied };
    explain_boot_files(sys, findings, created, &mut applied);
    explain_packages(sys, findings, created, &mut applied);
    explain_enabled_units(sys, findings, created, &mut applied);
    explain_file_lists(sys, findings, created, &mut applied);
    let paths: Vec<String> =
        findings.iter().filter(|f| CHECKED.contains(&f.rule.as_str())).filter_map(path_of).collect();
    if paths.is_empty() {
        return applied;
    }
    let verdicts = verify_paths(sys, &paths, created);
    let mut ops: HashSet<String> = HashSet::new();
    let mut kept = Vec::new();
    // newly watched files of no package that have not changed since before the baseline
    let mut watched = Vec::new();
    let since = created.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    // the change time can't be set back without changing the clock
    let unchanged = |path: &str| sys.symlink_metadata(path).map(|m| m.ctime() <= since).unwrap_or(false);
    for mut f in findings.drain(..) {
        let Some(path) = path_of(&f).filter(|_| CHECKED.contains(&f.rule.as_str())) else {
            kept.push(f);
            continue;
        };
        // the comparison marks kinds of files that older versions did not record as Low
        let new_kind = f.rule == "BASE-PERSIST-NEW" && f.severity == Severity::Low;
        match verdicts.get(&path) {
            Some(Verdict::Upgraded { package, how }) => {
                applied.upgraded.push((path.clone(), package.clone()));
                ops.insert(how.clone());
                // A brand-new SUID program is still worth knowing about, even from apt.
                if f.rule == "BASE-SUID-NEW" {
                    f.severity = Severity::Low;
                    f.title = format!("New SUID/SGID file installed by package {}: {path}", bare(package));
                    f.description = format!("Checked: the file is exactly what package {} ships, and apt installed it after the baseline ({how}).", bare(package));
                    kept.push(f);
                }
            }
            Some(Verdict::MatchesButNoUpgrade { package }) if new_kind => {
                applied.matching.push((path.clone(), package.clone()))
            }
            Some(Verdict::MatchesButNoUpgrade { package }) => {
                if f.rule == "BASE-PERSIST-NEW" {
                    f.severity = Severity::Low;
                    f.description = format!(
                        "Checked: the file is new to the baseline, but its content is exactly what package {} ships.",
                        bare(package)
                    );
                } else if f.rule == "BASE-SUID-NEW" {
                    f.description = format!("Checked: the content matches package {}, but apt did not install or upgrade it after the baseline – so the SUID/SGID bit was most likely set by hand (chmod). Treat this as serious.", bare(package));
                } else {
                    f.severity = Severity::Medium;
                    f.description = format!("Checked: the content matches package {}, but there is no apt install or upgrade of it since the baseline (the dpkg log may have been rotated). Check when it changed.", bare(package));
                }
                kept.push(f);
            }
            Some(Verdict::Differs { package }) if new_kind && unchanged(&path) => {
                f.severity = Severity::Medium;
                f.description = format!("Checked: the file differs from what package {} ships, but it has not changed since before the baseline was made – usually a setting changed on purpose. Look at it once.", bare(package));
                kept.push(f);
            }
            Some(Verdict::Differs { package }) => {
                f.severity = Severity::Critical;
                f.description = format!("Checked: the file does NOT match what package {} ships. It was changed outside apt – an upgrade does not explain this. Reinstalling the package restores the original, but investigate first.", bare(package));
                f.verify.push(Verify::cmd("debsums -s").arg(bare(package)).into());
                kept.push(f);
            }
            Some(Verdict::NotPackaged) | None if new_kind && unchanged(&path) => watched.push(path.clone()),
            Some(Verdict::NotPackaged) | None => {
                // a unit of no package among the packages' units is not made harmless by an
                // older baseline that did not record such files
                if new_kind && path.starts_with("/usr/lib/systemd/") {
                    f.severity = Severity::High;
                    f.description = "A unit file appeared among the packages' units after the baseline.".into();
                }
                f.description
                    .push_str(" Checked: no installed package owns this file, so an apt upgrade does not explain it.");
                kept.push(f);
            }
        }
    }
    if !watched.is_empty() {
        watched.sort();
        kept.push(
            Finding::new(Severity::Info, crate::baseline::MODULE, "BASE-PERSIST-WATCHED", format!("{} file(s) are watched from now on", watched.len()))
                .about(&watched)
                .evidence(format!("not in the baseline, unchanged since before it was made, from no package:\n{}", watched.join("\n")))
                .description("An older version of the scanner made the baseline and did not record these kinds of files. They are added to it after a clean scan as root, and changes are reported from then on.")
                .verify("ls -l --time-style=full-iso <file>"),
        );
    }
    *findings = kept;
    ops.extend(applied.operations.drain(..));
    let mut ops: Vec<String> = ops.into_iter().collect();
    ops.sort();
    applied.operations = ops;
    applied
}
