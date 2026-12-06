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
#[derive(Default)]
pub struct Reported {
    cut: BTreeSet<String>,
    refused: BTreeSet<String>,
    fuse: BTreeSet<String>,
    unsteady: BTreeSet<String>,
    odd_names: BTreeSet<String>,
}

/// What a file whose name is not text holds, checked here, since the checks that go by name left it
/// out: the lines with commands of at least High, and the worst of them.
fn odd_file_lines(
    sys: &crate::sys::SysRoot,
    cfg: &crate::config::Config,
    path: &std::path::Path,
) -> (Option<Severity>, Vec<String>) {
    let Ok(text) = sys.read_string(path) else { return (None, Vec::new()) };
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
        let mounts = log.fuse.into_iter().filter(|(point, _)| self.fuse.insert(point.clone()));
        let odd: Vec<(String, std::path::PathBuf)> =
            log.odd_names.into_iter().filter(|(shown, _)| self.odd_names.insert(shown.clone())).collect();
        let (system, elsewhere): (Vec<_>, Vec<_>) = odd.into_iter().partition(|(_, path)| !a_users_own(sys, path));
        let elsewhere: Vec<String> = elsewhere.into_iter().map(|(shown, _)| shown).collect();
        add_notes(
            module,
            elsewhere
                .iter()
                .map(|path| {
                    format!("{path} has a name that is not text (UTF-8), in a folder of a user's own; it was left out of the checks that go by name")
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
            for (shown, path) in system.iter().take(MOST_ODD_READ) {
                let (worst, commands) = odd_file_lines(sys, cfg, path);
                if worst.is_some() {
                    severity = Severity::Critical;
                    running.push(shown.clone());
                    running.extend(commands.into_iter().take(5).map(|line| format!("  runs: {line}")));
                } else {
                    plain.push(shown.clone());
                }
            }
            if system.len() > MOST_ODD_READ {
                col.note(format!(
                    "{module}: {} files have names that are not text; what the first {MOST_ODD_READ} hold was checked",
                    system.len()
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
        add_notes(module, mounts.map(|(point, user)| format!("{point} is a FUSE file system that user {user} mounted: nothing in it was looked at, since its program decides whether a question is ever answered")).collect(), col);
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

/// The most files with names that are not text whose content is checked for one finding.
const MOST_ODD_READ: usize = 2000;

/// Is this a file in a folder of a user's own: under `/home`, or in a folder that a regular user
/// (an id from 1000, not `nobody`) owns, such as their own drive under `/media`? There a name that is
/// not text may be an old file of theirs, and it is a note. Anywhere else (`/etc`, `/usr`, `/tmp`,
/// `/dev/shm`, `/opt`, `/srv`, `/var`, `/run`...) sshd, sudo, systemd or a web server may be
/// pointed at it, and Debian names none of its files this way, so it is a finding.
fn a_users_own(sys: &crate::sys::SysRoot, path: &std::path::Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    if path.starts_with("/home") {
        return true;
    }
    let folder = path.parent().unwrap_or(std::path::Path::new("/"));
    // in a copy of a system (not the running one), whoever owns its top folder stands in for root:
    // a copy unpacked by a normal user belongs to that user throughout
    let stands_for_root = (!sys.is_live()).then(|| sys.metadata("/").ok().map(|m| m.uid())).flatten();
    sys.symlink_metadata(folder).is_ok_and(|m| m.uid() >= 1000 && m.uid() != 65534 && Some(m.uid()) != stands_for_root)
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
