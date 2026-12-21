//! Installed packages that no software source offers: a `.deb` installed from a file, or a version
//! newer than anything the sources have. Compared with apt's package lists.

use super::{apt, MODULE};
use crate::apt_history::{aptitude_logs, compressed, older_histories, read_log, unpack, LIST, SCRIPTS, SETTINGS};
pub use crate::apt_history::{aptitude_runs, explained_by_apt, history_runs, written_during_apt, Run};
use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::{Collector, ScanCtx};
use crate::sys::LARGE_READ;
use crate::verify::Verify;
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader};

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

/// The longest line of a package list that is read; Debian's longest are some tens of kilobytes.
const LIST_LINE: usize = 1024 * 1024;

/// Add the versions a package list offers for the requested packages. False when a line was longer
/// than [`LIST_LINE`]: it was passed over, not held in memory.
fn read_list(reader: &mut impl BufRead, wanted: &HashMap<&str, &str>, out: &mut HashMap<String, Vec<String>>) -> bool {
    let mut whole = true;
    let mut line = Vec::new();
    let mut package: Option<String> = None;
    loop {
        line.clear();
        match std::io::Read::take(&mut *reader, LIST_LINE as u64 + 1).read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        if line.len() > LIST_LINE {
            whole = false;
            if !line.ends_with(b"\n") {
                skip_line(reader);
            }
            continue;
        }
        if let Some(value) = line.strip_prefix(b"Package: ") {
            let value = String::from_utf8_lossy(value).trim().to_string();
            package = wanted.contains_key(value.as_str()).then_some(value);
        } else if let (Some(p), Some(value)) = (&package, line.strip_prefix(b"Version: ")) {
            out.entry(p.clone()).or_default().push(String::from_utf8_lossy(value).trim().to_string());
        }
    }
    whole
}

/// Pass over the rest of a line.
fn skip_line(reader: &mut impl BufRead) {
    loop {
        let Ok(buffer) = reader.fill_buf() else { return };
        let (used, ended) = match buffer.iter().position(|&b| b == b'\n') {
            Some(at) => (at + 1, true),
            None => (buffer.len(), buffer.is_empty()),
        };
        reader.consume(used);
        if ended {
            return;
        }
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
        let mut whole = true;
        if !compressed(&name) {
            let Ok(file) = ctx.sys.open_real(&path) else { continue };
            whole = read_list(&mut BufReader::new(file), wanted, &mut out);
        } else if let Err(why) = unpack(ctx.sys, &path, |reader| whole = read_list(reader, wanted, &mut out)) {
            col.gap(format!("The compressed package list {name} could not be read: {why}"));
        }
        if !whole {
            col.gap(format!("The package list {name} has a line over {LIST_LINE} bytes, which was not read"));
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
        col.gap(note);
    }
    records
}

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

#[cfg(test)]
mod list_tests {
    use super::*;

    #[test]
    fn an_endless_line_of_a_package_list_is_passed_over_and_said() {
        let text = format!("Package: a\nVersion: 1\n{}\nPackage: b\nVersion: 2\n", "x".repeat(LIST_LINE * 2));
        let wanted = HashMap::from([("a", ""), ("b", "")]);
        let mut out = HashMap::new();
        assert!(!read_list(&mut text.as_bytes(), &wanted, &mut out));
        assert_eq!(out["a"], ["1"]);
        assert_eq!(out["b"], ["2"], "what follows the line is read");
    }
}
