//! Report notes about what reading left out (see [`crate::sys::SysRoot::take_read_log`]): files
//! cut short because of their size, files not read on behalf of a user who may not read them, and
//! files that kept changing while they were hashed.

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
}

fn size(bytes: u64) -> String {
    format!("{} MB", bytes >> 20)
}

impl Reported {
    pub fn report(&mut self, module: &str, log: ReadLog, col: &mut Collector) {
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
