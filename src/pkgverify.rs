//! Was a changed file changed by apt? When the baseline comparison finds a changed (or new) SUID
//! or persistence file, this module checks it against dpkg's own records:
//!
//! 1. which installed package owns the file (`/var/lib/dpkg/info/*.md5sums`, and the conffile
//!    checksums in `/var/lib/dpkg/status`);
//! 2. whether the file's content is exactly what that package ships (MD5, as dpkg records it,
//!    the same check debsums does);
//! 3. whether apt or dpkg installed or upgraded that package after the baseline was made
//!    (`/var/log/dpkg.log`, otherwise the time the package's file list was written).
//!
//! Only a file that passes all three is accepted as "changed by an upgrade". Everything else is
//! still reported, with the reason.

use crate::apt_history::{explained_by_apt, removed_by_apt, written_during_apt, written_while_removing};
use crate::baseline_terms::{
    protecting_package, PACKAGE_CHANGED, PACKAGE_REMOVED, PACKAGE_REPLACED, PROTECTING_UNITS, UNIT_DISABLED,
    UNIT_ENABLED,
};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::sys::SysRoot;
use crate::sys::{Unproven, LARGE_READ};
use crate::verify::Verify;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::os::unix::fs::MetadataExt;
use std::time::SystemTime;

/// Rule id for a file that a package lists without a checksum.
pub const FALSE_LISTING: &str = "PERS-FALSE-LISTING";

/// The rules this module checks.
const CHECKED: [&str; 4] = ["BASE-SUID-CHANGED", "BASE-SUID-NEW", "BASE-PERSIST-CHANGED", "BASE-PERSIST-NEW"];

/// The rules about SUID and SGID files, among [`CHECKED`].
const SUID: [&str; 2] = ["BASE-SUID-CHANGED", "BASE-SUID-NEW"];

#[derive(Debug, Clone, PartialEq)]
pub enum Verdict {
    /// The content equals the package's file, and the package was installed or upgraded after the baseline.
    Upgraded { package: String, how: String },
    /// The content equals the package's file, but there was no apt or dpkg operation since the baseline.
    MatchesButNoUpgrade { package: String },
    /// A package owns the file, but the content differs from what the package ships.
    Differs { package: String },
    /// No installed package owns the file.
    NotPackaged,
    /// A package records a checksum for the file, but the file could not be read (or is larger
    /// than any packaged file): nothing is known about it. Neither "owned" nor "differs".
    Unreadable { package: String },
}

/// "/usr/bin/su" -> the paths dpkg may list it under (merged /usr moved files from /bin to /usr/bin).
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

/// For each requested path: the (package, md5) records dpkg has for it.
fn package_records(sys: &SysRoot, paths: &[String]) -> HashMap<String, Vec<(String, String)>> {
    let index = sys.dpkg_index();
    let mut out: HashMap<String, Vec<(String, String)>> = HashMap::new();
    for p in paths {
        for name in dpkg_names(p) {
            if let Some(records) = index.sums.get(name.as_str()) {
                out.entry(p.clone())
                    .or_default()
                    .extend(records.iter().map(|(pkg, sum)| (pkg.to_string(), sum.clone())));
            }
        }
        // configuration files (conffiles) have their checksum in the status file
        if let Some(records) = index.conffile_sums.get(p) {
            out.entry(p.clone()).or_default().extend(records.iter().cloned());
        }
    }
    out
}

fn bare(pkg: &str) -> &str {
    pkg.split(':').next().unwrap_or(pkg)
}

/// Packages that dpkg.log shows as installed or upgraded after `since`.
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

/// "/a/b/../c" -> "/a/c"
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

/// Links a package ships (debian-archive-keyring has "x.gpg -> x.pgp") have no checksum of their
/// own, so the target file is checked instead: (link, file), only when one package owns both.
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

/// The module that reports a false listing (`modules::persistence::MODULE`; a test keeps the two equal).
pub const PERSISTENCE: &str = "persistence";

/// Say, as a gap, which of the files could not be read and so were not compared with their package
/// (`who` names the check): neither owned nor changed, just not checked.
pub fn gap_unreadable(col: &mut dyn crate::notes::Notes, who: &str, verdicts: &HashMap<String, Verdict>) {
    let mut files: Vec<&str> =
        verdicts.iter().filter(|(_, v)| matches!(v, Verdict::Unreadable { .. })).map(|(p, _)| p.as_str()).collect();
    if files.is_empty() {
        return;
    }
    files.sort();
    col.gap(format!(
        "{who}: NOT CHECKED \u{2013} {} file(s) could not be read to compare them with their package: {}",
        files.len(),
        crate::display::clip(&files.join(", "), 400)
    ));
}

/// Check a set of paths against dpkg's records.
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
                    // program files can be large: hashed in chunks, never held in memory, once per
                    // file state, and none over 4 GiB (see SysRoot::md5_once)
                    let actual = sys.md5_once(path);
                    match list.iter().find(|(_, sum)| Some(sum) == actual.as_ref()) {
                        None if actual.is_none() => Verdict::Unreadable { package: list[0].0.clone() },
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

/// How strictly a file is checked against dpkg's records.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Check {
    /// The content must match the recorded checksum.
    Content,
    /// A checksum must be recorded; the content is not read.
    Recorded,
}

/// Where code and settings are installed. A file here counts as a package's only with its checksum.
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

/// Suffixes of systemd units, which start things although they are not programs.
const UNITS: [&str; 4] = [".service", ".timer", ".socket", ".path"];

/// Is this code: an executable, compiled code or a script?
fn is_code(sys: &SysRoot, path: &str, mode: u32) -> bool {
    crate::perms::executable(mode)
        || sys.open(path).is_ok_and(|file| {
            let (elf, script) = crate::programs::starts_as(&file);
            elf || script
        })
}

/// The package each of these files belongs to. A file belongs to a package that lists it; a
/// regular file that holds code or settings only when that package also records its checksum (in
/// its `md5sums`, or as one of its conffiles in /etc) or records no checksums at all. A listed link
/// belongs to the package unless it leads to a program or unit that no package owns. The list alone
/// proves nothing: anyone with root can add a line to it. Files listed without a checksum are noted
/// for the report ([`SysRoot::note_false_listing`]).
///
/// Packages write some data files elsewhere themselves (spelling dictionaries, keyrings); those are
/// accepted by the list.
pub fn owners(sys: &SysRoot, paths: &[String], check: Check) -> HashMap<String, String> {
    if paths.is_empty() {
        return HashMap::new();
    }
    let index = sys.dpkg_index();
    let (known, settings) = (&index.known, &index.settings);
    let with_sums = &index.with_sums;
    // path -> the dpkg names it goes by (a diverted file has a different name than its package knows)
    let mut names_of: HashMap<&String, Vec<String>> = HashMap::new();
    for p in paths {
        let names = dpkg_names(p);
        let diverted = index
            .diversions
            .iter()
            .filter(|(_, to, _)| dpkg_names(to).iter().any(|n| names.contains(n)))
            .map(|(from, _, _)| from.as_str());
        let mut all: Vec<String> = Vec::new();
        for name in names.iter().cloned().chain(diverted.flat_map(dpkg_names)) {
            if !all.contains(&name) {
                all.push(name);
            }
        }
        names_of.insert(p, all);
    }
    // path -> the packages that list it, and lists of names dpkg does not know as packages
    let mut listed: HashMap<&String, Vec<String>> = HashMap::new();
    let mut unknown: HashMap<&String, String> = HashMap::new();
    for (path, names) in &names_of {
        for pkg in names.iter().filter_map(|n| index.listed.get(n.as_str())).flatten() {
            // without a status file there is nothing to check a list against
            if !(known.is_empty() || known.contains(bare(pkg))) {
                unknown.insert(path, pkg.to_string());
                continue;
            }
            let by = listed.entry(path).or_default();
            if !by.iter().any(|p| **p == **pkg) {
                by.push(pkg.to_string());
            }
        }
    }
    // the checksums the listing packages record for these files
    let mut recorded: HashMap<&String, Vec<(String, String)>> = HashMap::new();
    for (path, by) in &listed {
        for (pkg, sum) in names_of[path].iter().filter_map(|n| index.sums.get(n.as_str())).flatten() {
            if by.iter().any(|b| **b == **pkg) {
                recorded.entry(path).or_default().push((pkg.to_string(), sum.clone()));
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
        // folders hold nothing themselves, and a missing file holds nothing at all
        let Ok(meta) = sys.symlink_metadata(path) else {
            out.insert(path.clone(), first);
            continue;
        };
        if meta.file_type().is_symlink() {
            // a package that records a checksum for this path ships a regular file here: a link
            // in its place is a replacement, whatever it points at (a program of the system, say)
            if names_of.get(path).is_some_and(|names| names.iter().any(|n| index.sums.contains_key(n.as_str()))) {
                sys.note_replaced_by_link(path, bare(&first));
                continue;
            }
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
            // a file that cannot be read cannot be compared with the record
            Check::Content => match sys.md5_once(path) {
                // a file that cannot be read is never counted as the package's: nothing is known
                // about its content, and it is noted as not checked. Without root on the running
                // system many files cannot be read, which says nothing about them.
                None if sys.is_live() && !crate::sys::is_root() => Some(package),
                None => {
                    sys.note_unread(path);
                    None
                }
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

/// The final target of a link.
fn leads_to(sys: &SysRoot, path: &str) -> Option<String> {
    let mut at = path.to_string();
    for _ in 0..8 {
        let Some(target) = sys.read_link(&at) else { break };
        at = tidy(&sys.resolve_link_target(&at, &target));
    }
    (at != path).then_some(at)
}

/// The package that owns each path, judged by content (see [`owners`]).
pub fn packages_of(sys: &SysRoot, paths: &[String]) -> HashMap<String, String> {
    owners(sys, paths, Check::Content)
}

/// Which of these paths an installed package owns (see [`owners`]).
pub fn owned_paths(sys: &SysRoot, paths: &[String]) -> HashSet<String> {
    packages_of(sys, paths).into_keys().collect()
}

/// The maximum number of files listed without a matching checksum that get a finding each.
const FALSE_ONE_BY_ONE: usize = 20;

/// A High finding for each file a package lists without a checksum.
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
            Finding::new(Severity::High, PERSISTENCE, FALSE_LISTING, title)
                .path(&path)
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
                PERSISTENCE,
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

/// The result of `apply`.
#[derive(Debug, Default)]
pub struct Applied {
    /// Files confirmed as changed by apt (removed from the findings), with their package.
    pub upgraded: Vec<(String, String)>,
    /// Newly tracked kinds of files that are exactly what their package ships (removed from the
    /// findings), with their package.
    /// Files of newly watched kinds that were made or changed after the baseline.
    pub new_since: Vec<String>,
    pub matching: Vec<(String, String)>,
    /// One line per confirmed package operation, for the report notes.
    pub operations: Vec<String>,
    /// Boot files rewritten after their package was updated (kept as Info findings).
    pub rewritten: Vec<String>,
    /// Files that could not be read, so that they could not be compared with their package.
    pub unreadable: Vec<String>,
    /// Packages whose current version apt installed from a source after the baseline.
    pub packages: Vec<String>,
}

/// Drop the package changes that apt's history explains, and collect the others in one finding.
fn explain_packages(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    let (changed, mut kept): (Vec<Finding>, Vec<Finding>) = findings.drain(..).partition(|f| f.rule == PACKAGE_CHANGED);
    // what is decided goes by the facts (the package, its versions now, whether a source offers it);
    // the evidence's second line, "before: x  now: y", is only shown
    let parts = |f: &Finding| {
        let name = f.facts.package.clone().unwrap_or_default();
        let change = f.evidence.lines().nth(1).unwrap_or("").to_string();
        (name, change, f.facts.offered)
    };
    let versions_of = |name: &str| {
        changed
            .iter()
            .find(|f| f.facts.package.as_deref() == Some(name))
            .map(|f| f.facts.versions.clone())
            .unwrap_or_default()
    };
    let wanted: Vec<(String, String)> = changed
        .iter()
        .filter(|f| f.facts.offered)
        .filter_map(|f| Some((f.facts.package.clone()?, &f.facts.versions)))
        .flat_map(|(name, versions)| versions.iter().map(move |v| (name.clone(), v.clone())))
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
        // every package, including those the evidence only counts
        let about = open.clone();
        let more = open.len().saturating_sub(40);
        open.truncate(40);
        if more > 0 {
            open.push(format!("… and {more} more"));
        }
        let count = changed.len() - applied.packages.len();
        // a new scanner version is trusted no more than any other .deb: say how to verify it
        let own = changed.iter().map(parts).find(|p| p.0 == "scanner" && !applied.packages.contains(&p.0));
        let itself = if own.is_some() {
            "One of these is scanner itself. If you installed a new version, check the .deb file you installed with the first command below (it succeeds only for a file that this project built), then save a new baseline. If you installed none, take it seriously: someone may have put their own build here. "
        } else {
            ""
        };
        let mut finding = Finding::new(Severity::Medium, crate::names::BASELINE, PACKAGE_CHANGED, format!("{count} package(s) changed since the baseline without apt installing them from a source"))
            .about(about)
            .evidence(open.join("\n"))
            .description(format!("{itself}apt's history does not show that apt installed these versions from a software source after the baseline, or dpkg's files for them were written again afterwards. Installing a .deb file or using dpkg does this, so does very old history that has been removed. Check each one; when they are yours, save a new baseline. A very long list can mean that the system was moved to a new disk or restored from a backup, which makes all of dpkg's files look rewritten: after such a move, check a few and save a new baseline."));
        if let Some((name, _, _)) = &own {
            let version = versions_of(name).first().cloned().unwrap_or_default();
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
        let Some(path) = f.path.clone() else { continue };
        let file = crate::procinfo::basename(&path).to_ascii_lowercase();
        // the packages whose installation rewrites this file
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

/// Drop units enabled since the baseline whose unit file came with an apt install or upgrade and whose
/// link was made while apt ran: installing a package enables its services. That the package was
/// upgraded says nothing about who made the link.
fn explain_enabled_units(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    let parts = |f: &Finding| Some((f.facts.link.clone()?, f.facts.target.clone()?));
    let targets: Vec<String> =
        findings.iter().filter(|f| f.rule == UNIT_ENABLED).filter_map(|f| Some(parts(f)?.1)).collect();
    if targets.is_empty() {
        return;
    }
    let verdicts = verify_paths(sys, &targets, created);
    let links: Vec<String> =
        findings.iter().filter(|f| f.rule == UNIT_ENABLED).filter_map(|f| Some(parts(f)?.0)).collect();
    let during = written_during_apt(sys, created, &links);
    findings.retain(|f| {
        let Some((link, target)) = parts(f).filter(|_| f.rule == UNIT_ENABLED) else { return true };
        let Some(Verdict::Upgraded { package, how }) = verdicts.get(&target) else { return true };
        if !during.contains(&link) {
            return true;
        }
        applied.upgraded.push((link, package.clone()));
        if !applied.operations.contains(how) {
            applied.operations.push(how.clone());
        }
        false
    });
}

/// Packages removed since the baseline that apt or aptitude removed after it: the ordinary ones are
/// gathered in one Info finding, and one that protects the system stays a finding of its own at
/// Medium (whoever had root could have run apt too). Removed otherwise (`dpkg -r`), they stay as
/// they are.
fn explain_removed_packages(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime) {
    let name = |f: &Finding| f.facts.package.clone().unwrap_or_default();
    let bare = |n: &str| n.split(':').next().unwrap_or(n).to_string();
    let names: Vec<String> = findings
        .iter()
        .filter(|f| f.rule == PACKAGE_REMOVED && f.facts.package.is_some())
        .map(|f| bare(&name(f)))
        .collect();
    let by_apt = removed_by_apt(sys, created, &names);
    if by_apt.is_empty() {
        return;
    }
    let mut ordinary = Vec::new();
    findings.retain_mut(|f| {
        if f.rule != PACKAGE_REMOVED || f.facts.package.is_none() || !by_apt.contains(&bare(&name(f))) {
            return true;
        }
        if protecting_package(&name(f)) {
            f.severity = Severity::Medium;
            f.description = "apt's history shows that apt removed this package after the baseline. It protects the system (auditing, AppArmor, a firewall, automatic updates or file checks): check that you removed it, and why.".into();
            return true;
        }
        ordinary.push(name(f));
        false
    });
    if ordinary.is_empty() {
        return;
    }
    let first = bare(&ordinary[0]);
    let mut shown = ordinary.clone();
    if shown.len() > 40 {
        let more = shown.len() - 40;
        shown.truncate(40);
        shown.push(format!("… and {more} more"));
    }
    findings.push(
        Finding::new(
            Severity::Info,
            crate::names::BASELINE,
            PACKAGE_REMOVED,
            format!("{} package(s) were removed with apt since the baseline", ordinary.len()),
        )
        .about(ordinary.iter().map(|n| format!("{n} removed")))
        .evidence(shown.join("\n"))
        .description("apt's history shows that apt removed these packages after the baseline.")
        .verify(Verify::cmd("grep -B4 -A2").arg(format!("{first}:")).fixed("/var/log/apt/history.log")),
    );
}

/// Units switched off since the baseline: a link that cannot be seen to be gone (a folder this scan
/// may not read) is not reported but counted as unreadable. One whose unit file is gone too, while
/// the folder of its link was last changed during an apt run after the baseline, went with its
/// package: Info, or Medium for one that protects the system.
fn explain_disabled_units(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    let parts = |f: &Finding| Some((f.facts.link.clone()?, f.facts.target.clone()?));
    let gone = |path: &str| matches!(sys.symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    // the nearest folder above the link that is still there
    let folder = |link: &str| {
        let mut at = link.to_string();
        while let Some((up, _)) = at.rsplit_once('/') {
            at = up.to_string();
            if at.is_empty() || !gone(&at) {
                break;
            }
        }
        at
    };
    let mut folders = Vec::new();
    findings.retain(|f| {
        let Some((link, target)) = parts(f).filter(|_| f.rule == UNIT_DISABLED) else { return true };
        if !gone(&link) {
            applied.unreadable.push(link);
            return false;
        }
        if gone(&target) {
            folders.push(folder(&link));
        }
        true
    });
    let during = written_while_removing(sys, created, &folders);
    for f in findings.iter_mut().filter(|f| f.rule == UNIT_DISABLED) {
        let Some((link, target)) = parts(f) else { continue };
        if !gone(&target) || !during.contains(&folder(&link)) {
            continue;
        }
        let name = link.rsplit('/').next().unwrap_or(&link);
        let protecting = PROTECTING_UNITS.contains(&name);
        f.severity = if protecting { Severity::Medium } else { Severity::Info };
        f.description = format!("Its unit file is gone too, and the folder of the link was last changed while apt was running after the baseline: it went with its package.{}", if protecting { " It protects the system: check that you removed it, and why." } else { "" });
    }
}

/// A package's file list is rewritten when another package takes over one of its files. Drop
/// changes of only the list that were written while apt was installing.
fn explain_file_lists(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    // the key dpkg uses for the package's files
    let key = |f: &Finding| f.facts.package.clone().filter(|_| f.rule == PACKAGE_REPLACED && f.facts.only_list);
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

/// The scripts dpkg runs as root for a package, by the ends of their names.
pub const MAINTAINER_SCRIPTS: [&str; 4] = [".preinst", ".postinst", ".prerm", ".postrm"];

/// Is this one of the packages' maintainer scripts (`/var/lib/dpkg/info/<package>.postinst` …)?
pub fn is_maintainer_script(path: &str) -> bool {
    path.strip_prefix("/var/lib/dpkg/info/").is_some_and(|name| {
        !name.contains('/') && MAINTAINER_SCRIPTS.iter().any(|end| name.ends_with(end) && name.len() > end.len())
    })
}

/// [`explain_file_lists`] and [`explain_maintainer_scripts`]: what dpkg itself wrote in its folder.
fn explain_lists_and_scripts(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    explain_file_lists(sys, findings, created, applied);
    explain_maintainer_scripts(sys, findings, created, applied);
}

/// A package's maintainer script that changed, came or went since the baseline: dpkg has no
/// checksums of these, so one written while apt ran is apt's doing (and goes into the baseline),
/// and one that is gone went with its package. A change without an apt run stays a finding.
fn explain_maintainer_scripts(sys: &SysRoot, findings: &mut Vec<Finding>, created: SystemTime, applied: &mut Applied) {
    let script = |f: &Finding| {
        f.path.clone().filter(|p| {
            ["BASE-PERSIST-CHANGED", "BASE-PERSIST-NEW", "BASE-PERSIST-REMOVED"].contains(&f.rule.as_str())
                && is_maintainer_script(p)
        })
    };
    let paths: Vec<String> = findings.iter().filter_map(script).collect();
    if paths.is_empty() {
        return;
    }
    let during = written_during_apt(sys, created, &paths);
    findings.retain(|f| {
        let Some(path) = script(f) else { return true };
        if f.rule == "BASE-PERSIST-REMOVED" {
            return false;
        }
        if !during.contains(&path) {
            return true;
        }
        let package = path.rsplit('/').next().and_then(|n| n.rsplit_once('.')).map_or("", |(p, _)| p);
        applied.upgraded.push((path.clone(), bare(package).to_string()));
        false
    });
}

/// Drop the baseline findings that apt explains, and annotate the others with what was checked.
pub fn apply(sys: &SysRoot, findings: &mut Vec<Finding>, baseline_created: &str) -> Applied {
    let mut applied = Applied::default();
    let Some(created) = clock::parse_stamp(baseline_created).and_then(clock::system_time) else { return applied };
    explain_boot_files(sys, findings, created, &mut applied);
    explain_packages(sys, findings, created, &mut applied);
    explain_enabled_units(sys, findings, created, &mut applied);
    explain_removed_packages(sys, findings, created);
    explain_disabled_units(sys, findings, created, &mut applied);
    explain_lists_and_scripts(sys, findings, created, &mut applied);
    let paths: Vec<String> =
        findings.iter().filter(|f| CHECKED.contains(&f.rule.as_str())).filter_map(|f| f.path.clone()).collect();
    if paths.is_empty() {
        return applied;
    }
    let verdicts = verify_paths(sys, &paths, created);
    // who set a SUID bit is not told by the package: only a file changed while apt ran is apt's doing
    let suid: Vec<String> =
        findings.iter().filter(|f| SUID.contains(&f.rule.as_str())).filter_map(|f| f.path.clone()).collect();
    let during = written_during_apt(sys, created, &suid);
    let mut ops: HashSet<String> = HashSet::new();
    let mut kept = Vec::new();
    // newly tracked files of no package that have not changed since before the baseline
    let mut watched = Vec::new();
    let since = created.duration_since(SystemTime::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    // the ctime cannot be set back without changing the clock
    // (each link on the way and the file at its end: an old link to a file written since is new)
    let unchanged = |path: &str| {
        let mut at = path.to_string();
        for _ in 0..40 {
            let Ok(m) = sys.symlink_metadata(&at) else { return false };
            if m.ctime() > since {
                return false;
            }
            if !m.file_type().is_symlink() {
                return true;
            }
            let Some(target) = sys.read_link(&at) else { return false };
            at = sys.resolve_link_target(&at, &target);
        }
        false
    };
    for mut f in findings.drain(..) {
        let Some(path) = f.path.clone().filter(|_| CHECKED.contains(&f.rule.as_str())) else {
            kept.push(f);
            continue;
        };
        // the comparison marks kinds of files older versions did not record as Low
        let new_kind = f.rule == "BASE-PERSIST-NEW" && f.severity == Severity::Low;
        match verdicts.get(&path) {
            Some(Verdict::Upgraded { package, .. }) if SUID.contains(&f.rule.as_str()) && !during.contains(&path) => {
                f.description = format!("Checked: the content matches package {}, and the package was upgraded after the baseline, but the file's owner or mode was last changed while apt was not installing – so the upgrade does not explain its SUID/SGID bit. Treat this as serious.", bare(package));
                kept.push(f);
            }
            Some(Verdict::Upgraded { package, how }) => {
                applied.upgraded.push((path.clone(), package.clone()));
                ops.insert(how.clone());
                // a brand-new SUID program is still worth knowing about, even from apt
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
            Some(Verdict::Unreadable { package }) => {
                // not read: neither called owned nor changed; the finding stays as it is
                applied.unreadable.push(path.clone());
                f.description.push_str(&format!(
                    " NOT CHECKED: the file could not be read, so it could not be compared with the checksum that package {} records.",
                    bare(package)
                ));
                kept.push(f);
            }
            Some(Verdict::Differs { package }) if new_kind && unchanged(&path) => {
                f.severity = Severity::Medium;
                f.description = format!("Checked: the file differs from what package {} ships, but it has not changed since before the baseline was made – usually a setting changed on purpose. Look at it once.", bare(package));
                kept.push(f);
            }
            Some(Verdict::Differs { package }) => {
                if new_kind {
                    applied.new_since.push(path.clone());
                }
                f.severity = Severity::Critical;
                f.description = format!("Checked: the file does NOT match what package {} ships. It was changed outside apt – an upgrade does not explain this. Reinstalling the package restores the original, but investigate first.", bare(package));
                f.verify.push(Verify::cmd("debsums -s").arg(bare(package)).into());
                kept.push(f);
            }
            Some(Verdict::NotPackaged) | None if new_kind && unchanged(&path) => watched.push(path.clone()),
            Some(Verdict::NotPackaged) | None => {
                // a unit of no package among the packages' units is not made harmless by an older
                // baseline that did not record such files
                if new_kind {
                    // made or changed after the baseline: not a file that was merely not watched yet
                    applied.new_since.push(path.clone());
                    if path.starts_with("/usr/lib/systemd/") {
                        f.severity = Severity::High;
                        f.description = "A unit file appeared among the packages' units after the baseline.".into();
                    } else {
                        f.severity = Severity::Medium;
                        f.description = "This kind of file was not watched when the baseline was made, but the file was made or changed after it, so it is new. It is not added to the baseline by itself; check it, then save a new baseline as root.".into();
                    }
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
            Finding::new(Severity::Info, crate::names::BASELINE, "BASE-PERSIST-WATCHED", format!("{} file(s) are watched from now on", watched.len()))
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
