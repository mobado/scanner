//! Report notes about what reading left out (see [`crate::sys::SysRoot::take_read_log`]): files
//! cut short because of their size, files not read on behalf of a user who may not read them, and
//! files that kept changing while they were hashed, and names that are not text (UTF-8).

use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::Collector;
use crate::sys::ReadLog;
use crate::verify::Verify;
use std::collections::BTreeSet;

/// The maximum number of notes of one kind per module; a user can create any number of files.
const NOTES: usize = 20;

/// What has been reported already, so a file read by several modules is named once.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Reported {
    cut: BTreeSet<String>,
    refused: BTreeSet<String>,
    fuse: BTreeSet<String>,
    unsteady: BTreeSet<String>,
    odd_names: BTreeSet<String>,
    big_dirs: BTreeSet<String>,
    deep_dirs: BTreeSet<String>,
    #[serde(default)]
    unreadable: BTreeSet<String>,
}

/// What a file whose name is not text holds, checked here, since the checks that go by name left it
/// out: the lines with commands of at least High, and the worst of them.
fn odd_file_lines(
    sys: &crate::sys::SysRoot,
    cfg: &crate::config::Config,
    path: &std::path::Path,
    budget: &mut u64,
) -> (Option<Severity>, Vec<String>) {
    use std::io::Read;
    // only the first part of each file, and only so much in all: commands to run are at the start,
    // and padding must not make the scan read gigabytes as root
    let Ok(file) = sys.open(path) else { return (None, Vec::new()) };
    let mut bytes = Vec::new();
    if file.take(ODD_FILE_BYTES.min(*budget)).read_to_end(&mut bytes).is_err() {
        return (None, Vec::new());
    }
    *budget = budget.saturating_sub(bytes.len() as u64);
    let text = String::from_utf8_lossy(&bytes);
    let mut worst = None;
    let mut lines = Vec::new();
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let issues = crate::modules::common::analyze_command(line, cfg);
        if let Some(most) = issues.iter().map(|i| i.severity).filter(|s| *s >= Severity::High).max() {
            worst = worst.max(Some(most));
            lines.push(clip(line, 200));
        }
    }
    (worst, lines)
}

/// The nearest folder above `shown` whose path is all text, for a command that lists it.
fn text_folder(shown: &str) -> &str {
    let mut folder = shown.rsplit_once('/').map_or("/", |(folder, _)| if folder.is_empty() { "/" } else { folder });
    while folder.contains("\\x") {
        folder = folder.rsplit_once('/').map_or("/", |(up, _)| if up.is_empty() { "/" } else { up });
    }
    folder
}

fn size(bytes: u64) -> String {
    format!("{} MB", bytes >> 20)
}

impl Reported {
    pub fn report(
        &mut self,
        module: &str,
        log: ReadLog,
        col: &mut Collector,
        sys: &crate::sys::SysRoot,
        cfg: &crate::config::Config,
    ) {
        let (mut notes, mut padded, mut links) = (Vec::new(), Vec::new(), Vec::new());
        for (path, cut) in log.cut {
            if !self.cut.insert(path.clone()) {
                continue;
            }
            notes.push(format!(
                "read only the {} {} of {path}",
                if cut.end { "last" } else { "first" },
                size(cut.limit)
            ));
            // logs and histories grow large on their own; settings files and scripts do not
            if cut.by_person && !cut.end {
                padded.push((path, cut.limit));
            }
        }
        add_notes(module, notes, col);
        for dir in log.big_dirs.into_iter().filter(|dir| self.big_dirs.insert(dir.clone())) {
            col.push(
                Finding::new(Severity::Medium, module, "SCAN-DIR-TOO-BIG", format!("A folder was not searched in full: {dir}"))
                    .evidence(format!(
                        "{dir} holds more than {} names; the scan took up the first {} of them and went on in the other folders",
                        crate::walk::MAX_NAMES_PER_DIR,
                        crate::walk::MAX_NAMES_PER_DIR
                    ))
                    .about([dir.clone()])
                    .description("A folder with this many files is not normal on a system. Someone may have filled it so that what is hidden among the files is never reached, or a program has made a mess. What is in the rest of the folder was not looked at.")
                    .verify(Verify::cmd("ls -f").arg(&dir).pipe(Verify::cmd("wc -l")))
                    .verify(Verify::cmd("ls -ld").arg(&dir)),
            );
        }
        for (path, package) in log.replaced_by_link {
            let program =
                ["/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/"].iter().any(|d| path.starts_with(d));
            col.push(
                Finding::new(
                    if program { Severity::High } else { Severity::Medium },
                    module,
                    "FS-PACKAGE-LINK",
                    format!("A file of package {package} has been replaced by a link: {path}"),
                )
                .path(&path)
.evidence(format!("{path} is a link now, but package {package} ships a regular file there (it records a checksum for it)"))
                .about([path.clone()])
                .description("Packages ship a link as a link; here a regular file was shipped and a link stands in its place. Such a replacement makes a system program run something else, or hides the change from a check that only reads where the link leads. Wherever it points, look at who made it. Reinstalling the package restores the file.")
                .verify(Verify::cmd("ls -l").arg(&path))
                .verify(Verify::cmd("dpkg -S").arg(&path))
                .verify(Verify::cmd("debsums -s").arg(&package)),
            );
        }
        if !log.unhashed.is_empty() {
            let files: Vec<String> = log.unhashed.iter().take(10).cloned().collect();
            let count = log.unhashed.len();
            col.gap(format!(
                "{module}: NOT CHECKED \u{2013} {count} file(s) of users were not hashed, because the scan had already hashed as much of such files as it may ({} GB): {}",
                crate::sys::HASH_BUDGET >> 30,
                clip(&files.join(", "), 400)
            ));
            col.push(
                Finding::new(Severity::Medium, module, "SCAN-DIR-TOO-BIG", format!("The scan stopped hashing files of users after {} GB", crate::sys::HASH_BUDGET >> 30))
                    .evidence(format!("{count} file(s) were not hashed, for example:\n{}", files.join("\n")))
                    .about(log.unhashed.iter().cloned())
                    .description("A scan hashes at most this much of the files that root does not own: someone who can make many large files, even sparse ones, could otherwise keep it busy for hours. These files stay in the report, as SUID or startup files, with their content marked as not read; look at them, and at who made so many.")
                    .verify(Verify::cmd("ls -l").arg(files.first().map_or("/", String::as_str))),
            );
        }
        if !log.unread.is_empty() {
            let files: Vec<String> = log.unread.iter().take(20).cloned().collect();
            col.gap(format!(
                "{module}: NOT CHECKED \u{2013} {} file(s) could not be read to compare them with their package, so no package was counted as their owner: {}",
                log.unread.len(),
                clip(&files.join(", "), 400)
            ));
        }
        for dir in log.deep_dirs.into_iter().filter(|dir| self.deep_dirs.insert(dir.clone())) {
            col.gap(format!(
                "{module}: NOT CHECKED \u{2013} {dir} lies more than {} folders deep, and nothing below it was searched",
                crate::walk::MAX_DEPTH
            ));
            col.push(
                Finding::new(Severity::Medium, module, "SCAN-DIR-TOO-DEEP", format!("A folder was not searched below: {dir}"))
                    .evidence(format!(
                        "{dir} lies more than {} folders below where the search started; the scan went no further down",
                        crate::walk::MAX_DEPTH
                    ))
                    .about([dir.clone()])
                    .description("No ordinary system has folders this deep. Someone may have built a very deep tree so that what is hidden at the bottom is never reached, or so that the scan runs out of memory. What lies below was not looked at.")
                    .verify(Verify::cmd("find").arg(&dir).arg("-maxdepth").arg("300").arg("-type").arg("f")),
            );
        }
        let odd: Vec<(String, std::path::PathBuf)> =
            log.odd_names.into_iter().filter(|(shown, _)| self.odd_names.insert(shown.clone())).collect();
        let (system, elsewhere): (Vec<_>, Vec<_>) =
            odd.into_iter().partition(|(_, path)| !a_users_own(&sys.system_path(path)));
        let elsewhere: Vec<String> = elsewhere.into_iter().map(|(shown, _)| shown).collect();
        add_notes(
            module,
            elsewhere
                .iter()
                .map(|path| {
                    format!("{path} has a name that is not text (UTF-8), in a place of a user's own (/home, /media, /mnt); it was left out of the checks that go by name")
                })
                .collect(),
            col,
        );
        if let Some((first, _)) = system.first() {
            // what each holds is checked here, since the checks that go by name left it out: every one
            // of them (up to a bound) before the level is decided, the ones that run something listed
            // first, so that harmless files sorted before it cannot push it out of sight
            let mut severity = Severity::High;
            let (mut running, mut plain) = (Vec::new(), Vec::new());
            let mut budget = ODD_TOTAL_BYTES;
            let mut unchecked = system.len().saturating_sub(MOST_ODD_READ);
            for (shown, path) in system.iter().take(MOST_ODD_READ) {
                if budget == 0 {
                    unchecked += 1;
                    continue;
                }
                let (worst, commands) = odd_file_lines(sys, cfg, path, &mut budget);
                if worst.is_some() {
                    severity = Severity::Critical;
                    running.push(shown.clone());
                    running.extend(commands.into_iter().take(5).map(|line| format!("  runs: {line}")));
                } else {
                    plain.push(shown.clone());
                }
            }
            if unchecked > 0 {
                col.note(format!(
                    "{module}: {} of {} files with names that are not text were not read: at most {MOST_ODD_READ} files and {} MB in all are checked, the first {} MB of each",
                    unchecked,
                    system.len(),
                    ODD_TOTAL_BYTES >> 20,
                    ODD_FILE_BYTES >> 20
                ));
            }
            let mut lines = running;
            lines.extend(plain.into_iter().take(NOTES));
            let folders: BTreeSet<&str> = system.iter().map(|(shown, _)| text_folder(shown)).collect();
            let mut finding = Finding::new(severity, module, "FS-NAME-NOT-UTF8", format!("A system file has a name that is not text: {first}"))
                .about(system.iter().map(|(shown, _)| shown))
                .evidence(clip(&format!("{}{}", lines.join("\n"), more(system.len())), 1500))
                .description(if severity == Severity::Critical {
                    "Programs such as sshd, sudo and the shell read a folder's files by their bytes, whatever the name, and Debian names none of its files this way. This one also holds a command typical of a break-in (shown above): a file hidden from tools that go by text, with something to run. Treat the machine as broken into."
                } else {
                    "Programs such as sshd, sudo and the shell read a folder's files by their bytes, whatever the name, and Debian names none of its files this way. A name that is not text (UTF-8) is easily missed by tools that go by text, the scanner's checks by name included, so it is a way to hide a settings file or program. The scanner looked at what it holds and found no command typical of a break-in; look at it yourself."
                });
            // a path with \xNN in it names no file: list the folder, and search it
            for folder in folders.iter().take(3) {
                finding =
                    finding.verify(Verify::cmd("ls -lb").arg(folder)).verify(Verify::cmd("grep -rn .").arg(folder));
            }
            col.push(finding);
        }
        let unsteady = log.unsteady.into_iter().filter(|path| self.unsteady.insert(path.clone()));
        add_notes(
            module,
            unsteady
                .map(|path| format!("{path} changed while it was being read, twice, so its checksum was not checked"))
                .collect(),
            col,
        );
        self.report_unread(module, (log.fuse, log.root_fuse), log.unreadable, log.unreadable_more, &log.unread, col);
        let mut notes = Vec::new();
        for (path, refusal) in log.refused {
            if !self.refused.insert(path.clone()) {
                continue;
            }
            let user = refusal.user;
            if refusal.through_link {
                notes.push(format!("{path} leads to a file that user {user} cannot read, so it was not read for them"));
                links.push((path, user));
            } else {
                notes.push(format!("{path} cannot be read by user {user}, so it was not read for them"));
            }
        }
        add_notes(module, notes, col);
        if let Some((first, _)) = links.first().cloned() {
            let lines: Vec<String> = links
                .iter()
                .take(NOTES)
                .map(|(path, user)| format!("{path} (chosen by what user {user} can change)"))
                .collect();
            col.push(
                Finding::new(Severity::Medium, module, "FS-LINK-UNREADABLE", format!("A link leads to a file its owner cannot read: {first}"))
                    .about(links.iter().map(|(path, _)| path))
                    .evidence(clip(&format!("{}{}", lines.join("\n"), more(links.len())), 1500))
                    .description("The scanner runs as root and was led to a file that the person who controls this path may not read. It was not read. Programs do not make such links; one may be an attempt to get root to copy a secret into the report.")
                    .verify(Verify::cmd("namei -l").arg(&first)),
            );
        }
        if let Some((first, _)) = padded.first().cloned() {
            let lines: Vec<String> = padded
                .iter()
                .take(NOTES)
                .map(|(path, limit)| format!("{path}: only the first {} were read", size(*limit)))
                .collect();
            col.push(
                Finding::new(Severity::Medium, module, "FS-READ-CUT", format!("A file is too large to be read whole: {first}"))
                    .about(padded.iter().map(|(path, _)| path))
                    .evidence(clip(&format!("{}{}", lines.join("\n"), more(padded.len())), 1500))
                    .description("Settings files and scripts are small. This one is so large that its end was not checked, where commands can be hidden behind padding. Look at what it holds.")
                    .verify(Verify::cmd("ls -ls").arg(&first))
                    .verify(Verify::cmd("tail -c 4096").arg(&first)),
            );
        }
    }
}

impl Reported {
    /// The FUSE file systems that were met (a user's, and those root mounted), and the files that could not be read
    /// (those that could not be compared with their package are named there), each once.
    fn report_unread(
        &mut self,
        module: &str,
        (fuse, root_fuse): (std::collections::BTreeMap<String, String>, BTreeSet<String>),
        unreadable: std::collections::BTreeMap<String, String>,
        more: usize,
        unread: &BTreeSet<String>,
        col: &mut Collector,
    ) {
        let mounts = fuse.into_iter().filter(|(point, _)| self.fuse.insert(point.clone()));
        add_notes(module, mounts.map(|(point, user)| format!("{point} is a FUSE file system that user {user} mounted: nothing in it was looked at, since its program decides whether a question is ever answered")).collect(), col);
        let root_mounts = root_fuse.into_iter().filter(|point| self.fuse.insert(point.clone()));
        add_notes(module, root_mounts.map(|point| format!("{point} is a FUSE file system that root mounted: no file in it was opened, since its program decides when a read ends")).collect(), col);
        let unreadable =
            unreadable.into_iter().filter(|(path, _)| !unread.contains(path) && self.unreadable.insert(path.clone()));
        add_notes(
            module,
            unreadable.map(|(path, why)| format!("{path} could not be read: {}", clip(&why, 120))).collect(),
            col,
        );
        if more > 0 {
            col.note(format!("{module}: and {more} more files that could not be read"));
        }
    }
}

/// The most files with names that are not text whose content is checked for one finding.
const MOST_ODD_READ: usize = 2000;

/// How much of each such file is read, and how much of all of them together (a file may be 16 MB or
/// more, and 2000 of them would be gigabytes read as root).
const ODD_FILE_BYTES: u64 = 1 << 20;
const ODD_TOTAL_BYTES: u64 = 64 << 20;

/// Is this a file in a place that is a user's own by where it is: under `/home`, or where drives and
/// shares are mounted for users (`/media`, `/mnt`, `/run/media`)? There a name that is not text may be
/// an old file of theirs, and it is a note. Anywhere else (`/etc`, `/usr`, `/tmp`, `/var/tmp`,
/// `/dev/shm`, `/opt`, `/srv`, `/var`, `/run`...) it is a finding, whoever owns the folder: sshd, sudo,
/// systemd or a web server may be pointed at it, Debian names none of its files this way, and code
/// that runs as a user or as root puts its files in such folders and can give them any owner.
fn a_users_own(path: &std::path::Path) -> bool {
    ["/home", "/media", "/mnt", "/run/media"].iter().any(|place| path.starts_with(place))
}

fn more(count: usize) -> String {
    if count > NOTES {
        format!("\n… and {} more", count - NOTES)
    } else {
        String::new()
    }
}

fn add_notes(module: &str, notes: Vec<String>, col: &mut Collector) {
    let left = notes.len().saturating_sub(NOTES);
    for note in notes.into_iter().take(NOTES) {
        col.note(format!("{module}: {note}"));
    }
    if left > 0 {
        col.note(format!("{module}: and {left} more such files"));
    }
}
