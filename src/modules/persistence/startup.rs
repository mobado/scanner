//! More things that run or redirect automatically: login message scripts, log rotation scripts,
//! proxy settings of command line tools, proxy auto-config files, and programs and units in
//! system folders that no package installed.

use super::hooks::serious_lines;
use super::{is_any_unit, parse_systemd_unit, record, EXEC_KEYS, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{capped, clip, cut_short, max_severity, reasons};
use crate::modules::secrets::{hide_secrets, judge_proxy};
use crate::modules::{debianfs, homeindex, Collector, ScanCtx};
use crate::pkgverify::{owners, tidy, verify_paths, Check, Verdict};
use crate::programs;
use crate::verify::Verify;
use md5::{Digest, Md5};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::time::SystemTime;

type Homes = [(String, u32, String)];

/// What dpkg says about a script: `None` when it is exactly what its package ships.
fn changed_or_foreign(verdict: Option<&Verdict>) -> Option<Option<String>> {
    match verdict {
        Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. }) => None,
        Some(Verdict::Differs { package }) => Some(Some(package.clone())),
        _ => Some(None),
    }
}

fn origin(package: &Option<String>) -> String {
    package.as_ref().map(|p| format!("differs from what package {p} ships")).unwrap_or_else(|| "from no package".into())
}

// ---------------------------------------------------------------- login message scripts

fn check_motd(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    let files: Vec<String> =
        ctx.sys.dir_names("/etc/update-motd.d").into_iter().map(|n| format!("/etc/update-motd.d/{n}")).collect();
    let verdicts = verify_paths(ctx.sys, &files, SystemTime::UNIX_EPOCH);
    crate::pkgverify::gap_unreadable(col, "motd", &verdicts);
    for path in files {
        record(ctx, col, &path);
        let Some(package) = changed_or_foreign(verdicts.get(&path)) else { continue };
        if !ctx.sys.metadata(&path).map(|m| m.is_file() && crate::perms::executable(m.mode())).unwrap_or(false) {
            continue;
        }
        let text = ctx.sys.read_string(&path).unwrap_or_default();
        let (issues, lines) = serious_lines(ctx, &text);
        let severity = match max_severity(&issues) {
            Some(s) => s,
            None if has_dpkg => Severity::Medium,
            None => continue,
        };
        let why = if issues.is_empty() { String::new() } else { format!("\n{}", reasons(&issues)) };
        col.push(
            Finding::new(severity, MODULE, "PERS-MOTD", format!("Script that runs as root at every login: {path}"))
                .path(&path)
.evidence(format!("{path}\n{}\n{}{why}", origin(&package), clip(&lines.join("\n"), 600)))
                .about(lines.iter().map(|l| format!("{path}: {l}")).chain([format!("{path} content {}", crate::finding::fingerprint(&text))]))
                .description("The scripts in /etc/update-motd.d build the login message and run as root whenever someone logs in on the console or over SSH.")
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("dpkg -S").arg(&path)),
        );
    }
}

// ---------------------------------------------------------------- log rotation

/// The command lines between "postrotate" (or "prerotate"...) and "endscript".
pub fn logrotate_scripts(text: &str) -> Vec<String> {
    let mut inside = false;
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let first = line.split_whitespace().next().unwrap_or("");
        if ["postrotate", "prerotate", "firstaction", "lastaction", "preremove"].contains(&first) {
            inside = true;
        } else if first == "endscript" {
            inside = false;
        } else if inside && !line.is_empty() && !line.starts_with('#') {
            out.push(line.to_string());
        }
    }
    out
}

/// The programs logrotate runs as root to compress and uncompress (`compresscmd`, `uncompresscmd`),
/// outside the scripts.
pub fn logrotate_programs(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter_map(|line| {
            let (word, rest) = line.split_once(char::is_whitespace)?;
            (matches!(word, "compresscmd" | "uncompresscmd") && !rest.trim().is_empty())
                .then(|| rest.trim().to_string())
        })
        .collect()
}

/// What `include` lines of a logrotate file name: a file, or every file of a folder.
fn logrotate_includes(ctx: &ScanCtx, text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines().map(str::trim) {
        let Some(("include", target)) = line.split_once(char::is_whitespace) else { continue };
        let target = target.trim().trim_matches('"');
        if !target.starts_with('/') {
            continue;
        }
        if ctx.sys.metadata(target).is_ok_and(|m| m.is_dir()) {
            out.extend(ctx.sys.dir_names(target).into_iter().map(|n| format!("{}/{n}", target.trim_end_matches('/'))));
        } else {
            out.push(target.to_string());
        }
    }
    out
}

/// How deep and how many files logrotate's `include` lines are followed (as git's are).
const LOGROTATE_INCLUDE_DEPTH: usize = 10;
const LOGROTATE_INCLUDE_FILES: usize = 100;

/// logrotate's files: its settings and `logrotate.d` (recorded), then what their `include` lines
/// take in, each once: (path, recorded).
fn logrotate_files(ctx: &ScanCtx) -> Vec<(String, bool)> {
    let mut files: Vec<(String, bool)> = vec![("/etc/logrotate.conf".to_string(), true)];
    files.extend(ctx.sys.dir_names("/etc/logrotate.d").into_iter().map(|n| (format!("/etc/logrotate.d/{n}"), true)));
    let mut seen: BTreeSet<String> = files.iter().map(|(p, _)| p.clone()).collect();
    let mut stack: Vec<(String, usize)> = files.iter().map(|(p, _)| (p.clone(), 0)).collect();
    let mut included = 0usize;
    while let Some((path, depth)) = stack.pop() {
        if depth >= LOGROTATE_INCLUDE_DEPTH {
            continue;
        }
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        for next in logrotate_includes(ctx, &text) {
            if !seen.insert(next.clone()) {
                continue;
            }
            included += 1;
            if included > LOGROTATE_INCLUDE_FILES {
                ctx.sys.note_cut_short("the files logrotate includes", LOGROTATE_INCLUDE_FILES);
                return files;
            }
            files.push((next.clone(), false));
            stack.push((next, depth + 1));
        }
    }
    files
}

fn check_logrotate(ctx: &ScanCtx, col: &mut Collector, has_dpkg: bool) {
    let files = logrotate_files(ctx);
    let paths: Vec<String> = files.iter().map(|(p, _)| p.clone()).collect();
    let verdicts = verify_paths(ctx.sys, &paths, SystemTime::UNIX_EPOCH);
    crate::pkgverify::gap_unreadable(col, "logrotate", &verdicts);
    for (path, recorded) in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if recorded {
            record(ctx, col, &path);
        }
        let Some(package) = changed_or_foreign(verdicts.get(&path)) else { continue };
        let script = logrotate_scripts(&text);
        let programs = logrotate_programs(&text);
        if script.is_empty() && programs.is_empty() {
            continue;
        }
        let (issues, _) = serious_lines(ctx, &[script.clone(), programs.clone()].concat().join("\n"));
        let severity = match max_severity(&issues) {
            Some(s) => s,
            // an ordinary compressor is no script
            None if !has_dpkg || script.is_empty() => continue,
            // an edited configuration file of an installed package
            None if package.is_some() => Severity::Low,
            None => Severity::Medium,
        };
        let shown: Vec<String> =
            script.iter().cloned().chain(programs.iter().map(|p| format!("(compress program) {p}"))).collect();
        let why = if issues.is_empty() { String::new() } else { format!("\n{}", reasons(&issues)) };
        col.push(
            Finding::new(severity, MODULE, "PERS-LOGROTATE", format!("Log rotation runs a script from this file: {path}"))
                .path(&path)
                .evidence(format!("{path}\n{}\n{}{why}", origin(&package), clip(&shown.join("\n"), 600)))
                .about(script.iter().chain(&programs).map(|l| format!("{path}: {}", l.trim())))
                .description("logrotate runs these commands as root, usually once a day. Check that they belong to a program you installed.")
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("dpkg -S").arg(&path)),
        );
    }
}

// ---------------------------------------------------------------- proxies

/// Proxy settings of curl, wget or git: (the line, the proxy).
pub fn proxy_settings(path: &str, text: &str) -> Vec<(String, String)> {
    let git = path.ends_with("gitconfig") || path.ends_with("git/config");
    let curl = path.ends_with("curlrc");
    let mut section = String::new();
    let mut out = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(['#', ';'])) {
        if let Some(name) = line.strip_prefix('[') {
            section = name.to_ascii_lowercase();
            continue;
        }
        let (key, value) = line.split_once(['=', ' ', '\t']).unwrap_or((line, ""));
        let key = key.trim_start_matches('-').to_ascii_lowercase();
        let value = value.trim_start_matches([' ', '=', '\t']).trim().trim_matches('"');
        let wanted = if git {
            section.starts_with("http") && key == "proxy"
        } else if curl {
            ["proxy", "x", "preproxy", "socks5", "socks5-hostname"].contains(&key.as_str())
        } else {
            ["http_proxy", "https_proxy", "ftp_proxy"].contains(&key.as_str())
        };
        if wanted && !value.is_empty() {
            out.push((line.to_string(), value.to_string()));
        }
    }
    out
}

fn check_proxy_files(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut files: Vec<String> = ["/etc/curlrc", "/etc/wgetrc", "/etc/gitconfig"].map(String::from).to_vec();
    for (_, _, home) in homes {
        files.extend([".curlrc", ".wgetrc", ".gitconfig", ".config/git/config"].iter().map(|f| format!("{home}/{f}")));
    }
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if !path.contains("git") {
            record(ctx, col, &path);
        }
        let found: Vec<(Severity, String)> = proxy_settings(&path, &text)
            .into_iter()
            .map(|(line, value)| (judge_proxy(&value), hide_secrets(&line)))
            .collect();
        let Some(severity) = found.iter().map(|f| f.0).max() else { continue };
        let lines: Vec<String> = found.into_iter().map(|f| f.1).collect();
        col.push(
            Finding::new(severity, MODULE, "PERS-ENV-PROXY", format!("A command line tool sends its traffic through a proxy: {path}"))
                .path(&path)
.evidence(format!("{path}\n{}", clip(&lines.join("\n"), 500)))
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description("Downloads and uploads of this tool pass through the named server, which can watch or change them. Company networks and debugging tools use proxies; check that you set it.")
                .verify(Verify::cmd("grep -i proxy").arg(&path).pipe(Verify::cmd("sed -E 's#//[^@/]*@#//#'"))),
        );
    }
}

/// Proxy auto-config files, which tell browsers which server their traffic goes through.
fn check_pac_files(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let walk = ctx
        .sys
        .walk(&ctx.sys.path("/etc"))
        .max_depth(3)
        .filter_entry(|e| {
            e.depth() == 0 || !e.file_type().is_dir() || !e.file_name().to_string_lossy().starts_with('.')
        })
        .filter_map(|e| e.ok());
    let mut candidates: Vec<String> =
        capped(ctx.sys, walk, 30_000, "/etc for proxy auto-config files (files and folders)")
            .filter(|e| {
                let name = e.file_name().to_string_lossy().to_ascii_lowercase();
                e.file_type().is_file() && (name.ends_with(".pac") || name == "wpad.dat")
            })
            .map(|e| ctx.sys.display(e.path()))
            .collect();
    for (_, _, home) in homes {
        candidates.extend(homeindex::of(ctx, home).pac_files.iter().cloned());
    }
    let mut found = Vec::new();
    for path in candidates {
        if ctx.sys.read_string(&path).map(|t| t.contains("FindProxyForURL")).unwrap_or(false) {
            record(ctx, col, &path);
            found.push(path);
        }
    }
    if !found.is_empty() {
        found.sort();
        found.dedup();
        col.push(
            Finding::new(Severity::Low, MODULE, "PERS-PAC-FILE", "Proxy auto-config files are on this computer")
                .evidence(clip(&found.join("\n"), 700))
                .about(&found)
                .description("Such a file tells browsers which server to send each address through. It only acts where a browser or the desktop is set to use it; check that you know why it is here.")
                .verify(Verify::cmd("cat").arg(&found[0])),
        );
    }
}

// ---------------------------------------------------------------- files of no package

/// "/lib/x" and "/usr/lib/x" are the same file on a merged-/usr system, as are /bin and /sbin.
fn merged(path: &str) -> String {
    if ["/lib/", "/bin/", "/sbin/"].iter().any(|d| path.starts_with(d)) {
        format!("/usr{path}")
    } else {
        path.to_string()
    }
}

/// The program folders that belong to packages: anything no package put there does not belong.
const PROGRAM_FOLDERS: [&str; 3] = ["/usr/bin", "/usr/sbin", "/usr/libexec"];

/// The folders where only packages install units.
const PACKAGE_UNITS: [&str; 2] = ["/usr/lib/systemd/system", "/usr/lib/systemd/user"];

/// Where administrators install programs by hand.
const LOCAL_FOLDERS: [&str; 2] = ["/usr/local/bin", "/usr/local/sbin"];

/// Every path in the packages' file lists that is in the checked folders.
fn listed_paths(ctx: &ScanCtx) -> HashSet<String> {
    let mut owned = HashSet::new();
    for file in ctx.sys.dir_names("/var/lib/dpkg/info").into_iter().filter(|n| n.ends_with(".list")) {
        let Ok(text) = ctx.sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
        const SWEPT: [&str; 7] = ["/usr/lib/", "/lib/", "/etc/systemd/", "/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];
        owned.extend(
            text.lines()
                .filter(|l| SWEPT.iter().any(|d| l.starts_with(d)) || l.starts_with("/usr/libexec/"))
                .map(merged),
        );
    }
    // a diverted file is under its new name
    if let Ok(text) = ctx.sys.read_string("/var/lib/dpkg/diversions") {
        owned.extend(debianfs::diversions(&text).into_iter().map(|d| merged(&d.1)));
    }
    owned
}

fn checksum(ctx: &ScanCtx, path: &str) -> Option<String> {
    let mut data = Vec::new();
    ctx.sys.open(path).ok()?.take(64 * 1024 * 1024).read_to_end(&mut data).ok()?;
    Some(Md5::digest(&data).iter().map(|b| format!("{b:02x}")).collect())
}

/// Leave out copies and hard links of files a package ships (some packages create them when they are
/// installed).
fn without_copies(ctx: &ScanCtx, candidates: Vec<String>) -> Vec<String> {
    if candidates.is_empty() {
        return candidates;
    }
    // several candidates may have the same content (two links to one file)
    let sums: HashMap<String, String> =
        candidates.iter().filter_map(|p| Some((p.clone(), checksum(ctx, p)?))).collect();
    let wanted: HashSet<&str> = sums.values().map(String::as_str).collect();
    let mut shipped = HashSet::new();
    for file in ctx.sys.dir_names("/var/lib/dpkg/info").into_iter().filter(|n| n.ends_with(".md5sums")) {
        let Ok(text) = ctx.sys.read_string(format!("/var/lib/dpkg/info/{file}")) else { continue };
        shipped.extend(
            text.lines()
                .filter_map(|l| l.split_once("  "))
                .filter(|(sum, _)| wanted.contains(sum))
                .map(|(sum, _)| sum.to_string()),
        );
    }
    candidates.into_iter().filter(|p| !sums.get(p).is_some_and(|sum| shipped.contains(sum))).collect()
}

fn is_program(ctx: &ScanCtx, path: &str, mode: u32) -> bool {
    let name = crate::procinfo::basename(path);
    let mut head = [0u8; 4];
    crate::perms::executable(mode)
        || name.ends_with(".so")
        || name.contains(".so.")
        || ctx.sys.open(path).and_then(|mut f| f.read_exact(&mut head)).is_ok() && head == *b"\x7fELF"
}

/// Note the files here that a package lists without a checksum: the list is the only evidence that
/// they belong to the package, and anyone with root can write to it.
fn note_false_listings(ctx: &ScanCtx, listed: Vec<String>) {
    owners(ctx.sys, &listed, Check::Recorded);
}

/// Programs of no package in /usr/bin, /usr/sbin and /usr/libexec. Links (including those of
/// update-alternatives) and copies of packaged files are left out.
fn check_unowned_programs(ctx: &ScanCtx, col: &mut Collector, owned: &HashSet<String>) {
    let (mut candidates, mut listed) = (Vec::new(), Vec::new());
    for dir in PROGRAM_FOLDERS {
        let walk = ctx.sys.walk(&ctx.sys.path(dir)).filter_map(|e| e.ok());
        for entry in capped(ctx.sys, walk, 100_000, dir).filter(|e| !e.file_type().is_dir()) {
            let path = ctx.sys.display(entry.path());
            if owned.contains(&path) {
                listed.push(path);
                continue;
            }
            if !entry.file_type().is_file() {
                continue;
            }
            let mode = entry.metadata().map(|m| m.mode()).unwrap_or(0);
            if is_program(ctx, &path, mode) {
                candidates.push(path);
                if candidates.len() >= 2000 {
                    cut_short(ctx.sys, "the program folders for programs of no package (unlisted programs)", 2000);
                    break;
                }
            }
        }
    }
    note_false_listings(ctx, listed);
    let mut found = without_copies(ctx, candidates);
    found.sort();
    if found.is_empty() {
        return;
    }
    let each = EachProgram {
        rule: "PERS-UNOWNED-BIN",
        title: "Program in a system folder that no package installed",
        rest: "More programs in /usr/bin, /usr/sbin or /usr/libexec that no package installed",
        description: "/usr/bin, /usr/sbin and /usr/libexec hold the programs that packages install, and apt knows nothing of this file. What you or an administrator install by hand belongs in /usr/local; malware that gains root puts itself here to look like part of the system. Look the hash up on VirusTotal or MalwareBazaar.",
    };
    each.report(ctx, col, found);
}

/// The maximum number of programs of no package that get a finding each; the rest share one.
const ONE_BY_ONE: usize = 20;

/// How to report serious programs of no package one by one, so that each is named in its title.
struct EachProgram {
    rule: &'static str,
    /// Followed by ": " and the program's path.
    title: &'static str,
    /// The title of the finding for those beyond [`ONE_BY_ONE`].
    rest: &'static str,
    description: &'static str,
}

impl EachProgram {
    /// A High finding for each of these files, in order.
    fn report(&self, ctx: &ScanCtx, col: &mut Collector, mut files: Vec<String>) {
        let others = files.split_off(files.len().min(ONE_BY_ONE));
        let finding = |title: String, told: &[(String, Option<programs::Facts>)]| {
            let about = told.iter().map(|(path, facts)| {
                format!(
                    "{path} {}",
                    facts.as_ref().map(programs::Facts::hash).unwrap_or_else(|| "(content not checked)".into())
                )
            });
            let mut lines: Vec<String> = told
                .iter()
                .take(30)
                .map(|(path, facts)| {
                    format!(
                        "{path} ({})",
                        facts.as_ref().map(programs::Facts::line).unwrap_or_else(|| "content not checked".into())
                    )
                })
                .collect();
            if told.len() > 30 {
                lines.push(format!("… and {} more", told.len() - 30));
            }
            Finding::new(Severity::High, MODULE, self.rule, title)
                .about(about)
                .evidence(lines.join("\n"))
                .description(self.description)
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&told[0].0))
                .verify(Verify::cmd("dpkg -S").arg(&told[0].0))
        };
        let facts = |path: String| {
            let facts = programs::at(ctx.sys, &path);
            (path, facts)
        };
        for path in files {
            let title = format!("{}: {path}", self.title);
            col.push(finding(title, &[facts(path)]));
        }
        if !others.is_empty() {
            let told: Vec<_> = others.into_iter().map(facts).collect();
            col.push(finding(self.rest.to_string(), &told));
        }
    }
}

/// Units of no package in the folders where only packages install units. A unit there looks like
/// part of the system.
fn check_unowned_units(ctx: &ScanCtx, col: &mut Collector, owned: &HashSet<String>) {
    let units: Vec<String> = PACKAGE_UNITS
        .iter()
        .flat_map(|dir| {
            ctx.sys.dir_names(dir).into_iter().filter(|n| is_any_unit(n)).map(move |n| format!("{dir}/{n}"))
        })
        .collect();
    let listed: Vec<String> = units.iter().filter(|u| owned.contains(*u)).cloned().collect();
    let packaged = owners(ctx.sys, &listed, Check::Content);
    // a unit that only a file list claims is treated like one that nothing claims
    for path in listed.iter().filter(|u| !packaged.contains_key(*u)) {
        record(ctx, col, path);
    }
    for dir in PACKAGE_UNITS {
        for name in ctx.sys.dir_names(dir).into_iter().filter(|n| is_any_unit(n)) {
            let path = format!("{dir}/{name}");
            if owned.contains(&path) {
                continue;
            }
            let Ok(meta) = ctx.sys.symlink_metadata(&path) else { continue };
            let read_from = if meta.file_type().is_symlink() {
                let Some(target) = ctx.sys.read_link(&path).map(|t| tidy(&ctx.sys.resolve_link_target(&path, &t)))
                else {
                    continue;
                };
                // a masked unit, or an alias for a package's unit
                if target == "/dev/null"
                    || owned.contains(&merged(&target))
                        && !owners(ctx.sys, std::slice::from_ref(&target), Check::Content).is_empty()
                {
                    continue;
                }
                target
            } else if meta.is_file() {
                path.clone()
            } else {
                continue;
            };
            let text = ctx.sys.read_string(&read_from).unwrap_or_default();
            let runs: Vec<String> = parse_systemd_unit(&text)
                .into_iter()
                .filter(|(_, key, _)| EXEC_KEYS.contains(&key.as_str()))
                .map(|(_, key, value)| format!("{key}={value}"))
                .collect();
            record(ctx, col, &path);
            let switched_on: Vec<&String> = col
                .inventory
                .enabled_units
                .iter()
                .flatten()
                .filter(|(link, _)| link.ends_with(&format!("/{name}")))
                .map(|(link, _)| link)
                .collect();
            let state = match switched_on.first() {
                Some(link) => format!("switched on by {link}"),
                None => "not switched on".into(),
            };
            let link = if read_from != path { format!(" -> {read_from}") } else { String::new() };
            let content = format!(
                "sha256 {}",
                ctx.sys
                    .sha256_real(&ctx.sys.path(&read_from), 1024 * 1024)
                    .unwrap_or_else(|| "(content not checked)".into())
            );
            let finding = Finding::new(Severity::High, MODULE, "PERS-UNOWNED-UNIT", format!("Unit file of no package among the packages' units: {path}"))
                .path(&path)
.evidence(format!("{path}\n{content}{link}\n{state}\n{}", clip(&runs.join("\n"), 600)))
                .about([format!("{path}{link} {content}")])
                .about(runs.iter().map(|line| format!("{path}: {line}")))
                .description("Packages put their units in this folder, and no package installed this one. Units you write belong in /etc/systemd. Malware that gains root puts its service here to look like part of the system. Check what it starts.")
                .verify(super::unit_cat(&path, &name))
                .verify(Verify::cmd("dpkg -S").arg(&path))
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&path));
            col.push(finding);
        }
    }
}

/// Where the links that start at `path` lead, followed inside the computer looked at (at most 8).
fn leads_to(ctx: &ScanCtx, path: &str) -> String {
    let mut at = tidy(path);
    for _ in 0..8 {
        let Some(target) = ctx.sys.read_link(&at) else { break };
        at = tidy(&ctx.sys.resolve_link_target(&at, &target));
    }
    at
}

/// System commands that a program of the same name earlier in the search path stands in for:
/// `/usr/local/bin` comes before `/usr/bin` for everyone, and Debian's `.profile` puts `~/bin` and
/// `~/.local/bin` first of all. Those that take a password (or a passphrase) are High, the others,
/// which can hide or change what is shown or done, Medium.
const SHADOWED_COMMANDS: [(&str, Severity); 24] = [
    ("sudo", Severity::High),
    ("su", Severity::High),
    ("ssh", Severity::High),
    ("scp", Severity::High),
    ("passwd", Severity::High),
    ("pkexec", Severity::High),
    ("doas", Severity::High),
    ("run0", Severity::High),
    ("gpg", Severity::High),
    ("login", Severity::High),
    ("apt", Severity::Medium),
    ("dpkg", Severity::Medium),
    ("systemctl", Severity::Medium),
    ("ps", Severity::Medium),
    ("ls", Severity::Medium),
    ("ss", Severity::Medium),
    ("lsof", Severity::Medium),
    ("scanner", Severity::Medium),
    ("apt-get", Severity::Medium),
    ("journalctl", Severity::Medium),
    ("lsmod", Severity::Medium),
    ("netstat", Severity::Medium),
    ("find", Severity::Medium),
    ("top", Severity::Medium),
];

/// The folders where the system's own commands are.
const SYSTEM_COMMAND_FOLDERS: [&str; 4] = ["/usr/bin", "/usr/sbin", "/bin", "/sbin"];

/// Programs and links that take the name of a system command in a folder that comes before the
/// system's folders in the search path: a `sudo` there reads the password typed for the real one.
/// A link to the system's own program is that program, and gives nothing. Only the fixed names are
/// looked up, so the number of files read does not depend on what the folders hold.
pub fn check_command_shadows(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let mut folders: Vec<String> = LOCAL_FOLDERS.map(String::from).to_vec();
    for (_, _, home) in homes {
        folders.push(format!("{home}/.local/bin"));
        folders.push(format!("{home}/bin"));
    }
    folders.sort();
    folders.dedup();
    for folder in folders {
        for (name, severity) in SHADOWED_COMMANDS {
            let path = format!("{folder}/{name}");
            let Ok(meta) = ctx.sys.symlink_metadata(&path) else { continue };
            let link = meta.file_type().is_symlink();
            // where the links lead, inside the computer looked at
            let target = if link { leads_to(ctx, &path) } else { path.clone() };
            let Ok(found) = ctx.sys.metadata(&target) else { continue };
            if !found.is_file() || !crate::perms::executable(found.mode()) {
                continue;
            }
            let system = SYSTEM_COMMAND_FOLDERS.iter().any(|dir| {
                ctx.sys
                    .metadata(format!("{dir}/{name}"))
                    .is_ok_and(|real| real.dev() == found.dev() && real.ino() == found.ino())
            });
            if system {
                continue;
            }
            let what = if link {
                format!("link to {target}")
            } else {
                programs::at(ctx.sys, &path).map(|f| f.line()).unwrap_or_else(|| "file".into())
            };
            let password = if severity == Severity::High {
                "It is run in place of the real one, so it sees the password typed for it, and can then start the real one so that nothing looks wrong."
            } else {
                "It is run in place of the real one, so it can hide files, processes or connections, or do something else besides."
            };
            col.push(
                Finding::new(severity, MODULE, "PERS-COMMAND-SHADOW", format!("A program takes the name of the command {name}: {path}"))
                    .path(&path)
                    .evidence(format!("{path}: {what}\nowner UID {}, mode {}", meta.uid(), crate::perms::octal(found.mode())))
                    .about([format!("{path} {what}")])
                    .description(format!("{folder} comes before the system's folders in the search path, so typing {name} runs this program instead of the system's. {password} Remove it unless you put it there yourself."))
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&path))
                    .verify(Verify::cmd("file -L").arg(&path))
                    .verify(Verify::cmd("dpkg -S").arg(&target).fixed("2>/dev/null || echo 'not from any package'")),
            );
        }
    }
}

/// The folders whose links stand for the system's commands.
const COMMAND_LINK_FOLDERS: [&str; 3] = ["/etc/alternatives", "/usr/bin", "/usr/sbin"];
/// The most entries read in one of [`COMMAND_LINK_FOLDERS`].
const COMMAND_LINKS: usize = 20_000;

/// Where `path` leads with every link on the way followed, folders too, inside the computer looked
/// at, as `realpath` does; `None` after 40 links (a loop).
fn real_place(ctx: &ScanCtx, path: &str) -> Option<String> {
    let mut todo: std::collections::VecDeque<String> =
        path.split('/').filter(|p| !p.is_empty()).map(String::from).collect();
    let mut done = String::new();
    let mut followed = 0;
    while let Some(part) = todo.pop_front() {
        if part == "." {
            continue;
        }
        if part == ".." {
            done.truncate(done.rfind('/').unwrap_or(0));
            continue;
        }
        let next = format!("{done}/{part}");
        let Some(target) = ctx.sys.read_link(&next) else {
            done = next;
            continue;
        };
        followed += 1;
        if followed > 40 {
            return None;
        }
        for p in target.split('/').filter(|p| !p.is_empty()).rev() {
            todo.push_front(p.to_string());
        }
        if target.starts_with('/') {
            done.clear();
        }
    }
    Some(if done.is_empty() { "/".into() } else { done })
}

/// Links among the system's commands (`/etc/alternatives`, `/usr/bin`, `/usr/sbin`) whose final
/// file no package installed: `sudo` or `vi` then runs that file instead. High when it lies in a
/// temporary folder, a home folder or a place others than root can change; Low otherwise.
pub fn check_command_links(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return;
    }
    let mut found: Vec<(String, String)> = Vec::new();
    for dir in COMMAND_LINK_FOLDERS {
        let mut names = ctx.sys.dir_names(dir);
        names.sort();
        for name in capped(ctx.sys, names.into_iter(), COMMAND_LINKS, dir) {
            let path = format!("{dir}/{name}");
            if !ctx.sys.symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let Some(target) = real_place(ctx, &path) else { continue };
            if ctx.sys.metadata(&target).is_ok_and(|m| m.is_file()) {
                found.push((path, target));
            }
        }
    }
    let targets: Vec<String> = found.iter().map(|(_, t)| t.clone()).collect();
    let owned = owners(ctx.sys, &targets, Check::Recorded);
    let people = super::python::accounts(ctx);
    let trusted: std::collections::BTreeSet<u32> = super::python::copy_owner(ctx).into_iter().collect();
    for (path, target) in found.into_iter().filter(|(_, t)| !owned.contains_key(t)) {
        let temporary = ctx.cfg.temp_dirs.iter().find(|d| target.starts_with(&format!("{d}/")));
        let home = homes.iter().map(|(_, _, h)| h).find(|h| target.starts_with(&format!("{h}/")));
        let (severity, why) = if let Some(d) = temporary {
            (Severity::High, format!("it lies in the temporary folder {d}"))
        } else if let Some(h) = home {
            (Severity::High, format!("it lies in the home folder {h}"))
        } else if let Some(who) = super::python::writable_by(ctx, &people, &trusted, &target) {
            (Severity::High, who)
        } else {
            (Severity::Low, "only root can change it".to_string())
        };
        let name = path.rsplit('/').next().unwrap_or(&path).to_string();
        col.push(
            Finding::new(severity, MODULE, "PERS-COMMAND-SHADOW", format!("A system command leads to a file of no package: {path}"))
                .path(&path)
                .evidence(format!("{path} -> {target}\n{target}: no package installed it; {why}"))
                .about([format!("{path} -> {target}")])
                .description(format!("Running {name} runs {target} through this link, and no package installed that file. Software installed by hand can do this; malware does it to stand in for a system command and see what is typed to it, such as a password. Point the link back to the package's program (update-alternatives --config or reinstall the package) unless you made it yourself."))
                .verify(Verify::cmd("ls -l").arg(&path))
                .verify(Verify::cmd("readlink -f").arg(&path))
                .verify(Verify::cmd("dpkg -S").arg(&target).fixed("2>/dev/null || echo 'not from any package'")),
        );
    }
}

/// Record the contents of /usr/local/bin and /usr/local/sbin, so that the baseline shows new files.
fn record_local_programs(ctx: &ScanCtx, col: &mut Collector) {
    let mut found = BTreeMap::new();
    for dir in LOCAL_FOLDERS {
        if !ctx.sys.may_read(dir) {
            continue;
        }
        let walk = ctx.sys.walk(&ctx.sys.path(dir)).max_depth(2).filter_map(|e| e.ok());
        for entry in capped(ctx.sys, walk, 2000, dir) {
            let path = ctx.sys.display(entry.path());
            if entry.path_is_symlink() {
                if let Some(target) = ctx.sys.read_link(&path) {
                    found.insert(path, format!("link to {target}"));
                }
            } else if entry.file_type().is_file() {
                let what = programs::at(ctx.sys, &path)
                    .map(|f| f.line())
                    .unwrap_or_else(|| "file, (content not checked)".into());
                found.insert(path, what);
            }
        }
    }
    col.inventory.local_programs = Some(found);
}

fn check_unowned(ctx: &ScanCtx, col: &mut Collector) {
    let owned = listed_paths(ctx);
    if owned.is_empty() {
        return;
    }
    check_unowned_units(ctx, col, &owned);
    check_unowned_programs(ctx, col, &owned);
    // Python packages and kernel modules have their own checks
    const SKIPPED: [&str; 5] = ["__pycache__", "dist-packages", "site-packages", "node_modules", "modules"];
    let walk = ctx
        .sys
        .walk(&ctx.sys.path("/usr/lib"))
        .filter_entry(|e| {
            !(e.file_type().is_dir()
                && SKIPPED.iter().any(|s| e.file_name() == *s)
                && (e.file_name() != "modules" || e.depth() == 1))
        })
        .filter_map(|e| e.ok());
    let walk = capped(ctx.sys, walk, 600_000, "/usr/lib for programs of no package (files and folders)");
    let (mut candidates, mut listed) = (Vec::new(), Vec::new());
    for entry in walk.filter(|e| !e.file_type().is_dir()) {
        let path = ctx.sys.display(entry.path());
        let mode = entry.metadata().map(|m| m.mode()).unwrap_or(0);
        if owned.contains(&path) {
            let name = crate::procinfo::basename(&path);
            if entry.path_is_symlink()
                || crate::perms::executable(mode)
                || name.ends_with(".so")
                || name.contains(".so.")
            {
                listed.push(path);
            }
            continue;
        }
        if entry.file_type().is_file() && is_program(ctx, &path, mode) {
            candidates.push(path);
            if candidates.len() >= 2000 {
                cut_short(ctx.sys, "/usr/lib for programs of no package (unlisted programs)", 2000);
                break;
            }
        }
    }
    note_false_listings(ctx, listed);
    let mut found = without_copies(ctx, candidates);
    found.sort();
    let serious = |p: &String| {
        ["/security/", "/systemd/"].iter().any(|d| p.contains(d)) || p.split('/').any(|part| part.starts_with('.'))
    };
    let (serious, others): (Vec<String>, Vec<String>) = found.into_iter().partition(serious);
    const NOT_FROM_APT: &str = "apt did not put this file in the system's library folder, and apt never checks or updates it. Software installed by hand does this; so does a planted program.";
    // many libraries installed by hand are one thing to look at
    if let Some(first) = others.first().cloned() {
        let more = others.len().saturating_sub(30);
        let mut lines: Vec<String> = others.iter().take(30).cloned().collect();
        if more > 0 {
            lines.push(format!("… and {more} more"));
        }
        col.push(
            Finding::new(Severity::Medium, MODULE, "PERS-UNOWNED-LIB", "Programs and libraries in /usr/lib that no package installed")
                .evidence(lines.join("\n"))
                // all of them, including those the evidence only counts
                .about(others)
                .description("apt did not put these files in the system's library folder, and apt never checks or updates them. Software installed by hand does this; so does a planted program.")
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&first))
                .verify(Verify::cmd("dpkg -S").arg(&first)),
        );
    }
    let each = EachProgram {
        rule: "PERS-UNOWNED-LIB",
        title: "Program of no package among the login and system service files",
        rest: "More programs of no package among the login and system service files",
        description: NOT_FROM_APT,
    };
    each.report(ctx, col, serious);
    // other files that an administrator, or someone else, added to systemd's folders
    let mut added = Vec::new();
    for dir in ["/etc/systemd/system", "/etc/systemd/user"] {
        let walk = ctx.sys.walk(&ctx.sys.path(dir)).max_depth(3).filter_map(|e| e.ok());
        for entry in capped(ctx.sys, walk, 2000, dir).filter(|e| e.file_type().is_file()) {
            let path = ctx.sys.display(entry.path());
            // units, drop-ins and generators have their own checks
            let covered = [".service", ".timer", ".socket", ".path", ".conf"].iter().any(|e| path.ends_with(e))
                || path.contains("-generators/");
            if !covered && !owned.contains(&path) {
                let program = entry.metadata().map(|m| crate::perms::executable(m.mode())).unwrap_or(false);
                record(ctx, col, &path);
                added.push((program, path));
            }
        }
    }
    if !added.is_empty() {
        added.sort();
        let severity = if added.iter().any(|a| a.0) { Severity::Medium } else { Severity::Low };
        let lines: Vec<String> =
            added.iter().map(|(program, p)| format!("{p}{}", if *program { " (can be run)" } else { "" })).collect();
        col.push(
            Finding::new(severity, MODULE, "PERS-UNOWNED-SYSTEM", "Other files of no package in systemd's folders")
                .evidence(clip(&lines.join("\n"), 800))
                .about(&lines)
                .description("Mount units, targets and scripts here change what the system starts. Check that you or an administrator added them.")
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&added[0].1)),
        );
    }
}

pub fn check_startup(ctx: &ScanCtx, col: &mut Collector, homes: &Homes) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    check_motd(ctx, col, has_dpkg);
    check_logrotate(ctx, col, has_dpkg);
    check_proxy_files(ctx, col, homes);
    check_pac_files(ctx, col, homes);
    record_local_programs(ctx, col);
    if has_dpkg {
        check_unowned(ctx, col);
    }
}
