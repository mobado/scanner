//! The nightly run's watch over what it compares with: the whitelist and the automatic baseline.
//!
//! The order is what matters, and it is kept here, in the library, where it can be tested with
//! temporary paths (`Watched`, the lock folder):
//!
//! 1. [`NightWatch::start`]: under the whitelist lock, for a moment, the whitelist and the baseline
//!    are read and compared with what the last run recorded (`watch::check`). The lock is let go
//!    before the scan, which takes a long time.
//! 2. the scan runs, with what step 1 read (the hash of the baseline, the text of the whitelist);
//! 3. [`NightWatch::after_scan`]: the lock is taken again, and held until step 4 has recorded, so
//!    that a change made through the window in between is the next night's and not written over.
//!    Did either file change while the scan ran (`watch::while_running`)?
//! 4. [`NightWatch::finish`]: the notes of window changes that were told are removed, and what the
//!    next night compares with is recorded (as step 1 read it, never as it is now) unless a change
//!    was found: then it is left as it was, until root has seen it.
//!
//! A run that cannot get the lock goes on, and says so in its report's notes: a change made through
//! the window at that moment may then be reported as someone else's.

use crate::finding::Finding;
use crate::report::Report;
use crate::watch::{self, Snapshot, Watched};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The state of the watch from step 1 to step 4.
pub struct NightWatch<'a> {
    enabled: bool,
    watched: &'a Watched,
    lock_dir: PathBuf,
    wait: Duration,
    /// What step 1 read: the whitelist's text, the baseline's hash, the notes of window changes.
    pub snapshot: Snapshot,
    /// What was found changed (and the broken whitelist, if the run added that).
    pub changed: Vec<Finding>,
    notes: Vec<String>,
    lock: Option<std::fs::File>,
    shut: bool,
}

impl<'a> NightWatch<'a> {
    /// Step 1. `enabled` is false for a run that is not the nightly run of this system: then nothing
    /// is read and nothing is recorded.
    pub fn start(enabled: bool, watched: &'a Watched, lock_dir: &Path, wait: Duration) -> NightWatch<'a> {
        let mut watch = NightWatch {
            enabled,
            watched,
            lock_dir: lock_dir.to_path_buf(),
            wait,
            snapshot: Snapshot::default(),
            changed: Vec::new(),
            notes: Vec::new(),
            lock: None,
            shut: false,
        };
        if enabled {
            // for a moment: the lock is let go at the end of this block
            let _lock = watch.take_lock();
            let (changed, snapshot) = watch::check(watched);
            watch.changed = changed;
            watch.snapshot = snapshot;
        }
        watch
    }

    fn take_lock(&mut self) -> Option<std::fs::File> {
        match crate::whitelist_file::lock_whitelist_waiting(&self.lock_dir, self.wait) {
            Ok(lock) => Some(lock),
            Err(why) => {
                self.notes.push(format!("the whitelist lock was not taken, so a change made through the window at this moment may be reported as a change by someone else: {why}"));
                None
            }
        }
    }

    /// Is this the nightly run of this system?
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The SHA-256 of the baseline as step 1 read it: the scan compares with that file only.
    pub fn baseline_read(&self) -> Option<&str> {
        self.enabled.then_some(self.snapshot.baseline.as_str())
    }

    /// Why the run must not save the automatic baseline, if a change was found.
    pub fn hold(&self) -> Option<String> {
        watch::hold_baseline(&self.changed)
    }

    /// What step 1 found, for the report that the scan's watchdog writes when a module hangs (see
    /// `scan::TimeLimits::on_hang`): its findings, with secrets hidden as in [`Self::after_scan`],
    /// and its notes. Nothing is recorded for the next night, so each change is told again then.
    pub fn found_before(&self) -> FoundBefore {
        let mut changed = self.changed.clone();
        hide_secrets(&mut changed);
        FoundBefore { changed, notes: self.notes.clone() }
    }

    /// Step 3. Takes the lock again and keeps it; the findings of what changed meanwhile, and of
    /// what step 1 found, go into the report.
    pub fn after_scan(&mut self, report: &mut Report) {
        if self.enabled {
            self.lock = self.take_lock();
        }
        report.notes.extend(std::mem::take(&mut self.notes));
        if self.enabled {
            self.changed.extend(watch::while_running(self.watched, &self.snapshot, report.baseline_written.as_deref()));
        }
        // a change keeps the watch shut until root has seen it
        self.shut = watch::stays_shut(&self.changed);
        if !self.changed.is_empty() {
            // added after the whitelist was applied, so nothing in it can hide them; they quote the
            // whitelist, so secrets in it are hidden as in every other finding
            hide_secrets(&mut self.changed);
            report.findings.extend(std::mem::take(&mut self.changed));
            report.finalize();
        }
    }

    /// Step 4. The messages for the person (the run's standard error); the lock is let go last.
    pub fn finish(self, report: &Report) -> Vec<String> {
        let mut said = Vec::new();
        if self.enabled {
            // the changes made through the window that this run has told are told
            if let Err(e) = watch::consume_helper_notes(self.watched, &self.snapshot.helper_notes) {
                said.push(e.to_string());
            }
            if self.shut {
                said.push("what the nightly scan compares with was left as it was, since a change was found: look at it, then say that it is known (sudo scanner --acknowledge-watch, which lists what it approves); saving a baseline (sudo scanner --cli --baseline-save /var/lib/scanner/baseline.json) clears only the baseline".into());
            } else if let Err(e) = watch::record(self.watched, &self.snapshot, report.baseline_written.as_deref()) {
                said.push(format!(
                    "what the next nightly scan compares the whitelist and baseline with could not be kept: {e}"
                ));
            }
        }
        // recorded: the next change through the window is the next night's
        drop(self.lock);
        said
    }
}

/// What the nightly watch found before the scan (see [`NightWatch::found_before`]).
#[derive(Debug, Clone, Default)]
pub struct FoundBefore {
    changed: Vec<Finding>,
    notes: Vec<String>,
}

impl FoundBefore {
    /// Put them into a report that the watchdog wrote.
    pub fn add_to(&self, report: &mut Report) {
        report.notes.extend(self.notes.iter().cloned());
        if !self.changed.is_empty() {
            report.findings.extend(self.changed.iter().cloned());
            report.finalize();
        }
    }
}

/// The watch's findings quote the whitelist, so secrets in it are hidden as in every other finding.
fn hide_secrets(findings: &mut [Finding]) {
    for f in findings {
        crate::redact::hide(&mut f.title);
        crate::redact::hide(&mut f.evidence);
        f.subjects.iter_mut().for_each(|s| {
            crate::redact::hide(s);
        });
    }
}
