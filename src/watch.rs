//! What the nightly scan keeps an eye on between two of its runs: the system whitelist and the
//! automatic baseline. Both decide what the scanner shows; a program that can change them can
//! make its own traces "known". So each change is a High finding that nothing in the whitelist
//! can hide (see [`crate::config::UNHIDEABLE`]):
//!
//! * `CFG-WHITELIST-CHANGED`: the whitelist is not the one the last nightly run saw. The finding
//!   lists what it hides now that it did not hide before (and what it shows again).
//! * `CFG-BASELINE-CHANGED`: the automatic baseline is not the one the last nightly run left.
//!   Only the nightly run itself saves it; anything else changing it is worth a look.
//!
//! [`check`] reads both once, before the scan, and compares them with what the last nightly run
//! kept. A scan can take half an hour, and anything could change them meanwhile (malware can see
//! when `scanner-diff.service` runs). So after the scan [`while_running`] compares them again with
//! that same reading, and with what the run itself wrote to the baseline; and [`record`] keeps
//! that reading (and what the run wrote), never the files as they are after the run. A change
//! while the run went on is reported at once, and again the next night.
//!
//! The first run has nothing to compare with and finds nothing.

use crate::config::Config;
use crate::finding::Finding;
use crate::verify::Verify;
use crate::Severity;
use sha2::{Digest, Sha256};
use std::io;
use std::path::{Path, PathBuf};

pub const MODULE: &str = "integrity";
pub const WHITELIST_CHANGED: &str = "CFG-WHITELIST-CHANGED";
pub const BASELINE_CHANGED: &str = "CFG-BASELINE-CHANGED";
/// What a baseline record says when there was no baseline.
const NONE: &str = "none";

/// The files watched, and where the last nightly run's view of them is kept.
#[derive(Debug, Clone)]
pub struct Watched {
    pub whitelist: PathBuf,
    /// The copy of the whitelist as the last nightly run saw it.
    pub whitelist_copy: PathBuf,
    pub baseline: PathBuf,
    /// The SHA-256 of the baseline as the last nightly run left it (or "none").
    pub baseline_record: PathBuf,
}

impl Watched {
    pub fn system() -> Watched {
        Watched {
            whitelist: PathBuf::from(crate::config::SYSTEM_WHITELIST),
            whitelist_copy: PathBuf::from("/var/lib/scanner/whitelist-last-night.toml"),
            baseline: PathBuf::from(crate::autobaseline::DEFAULT_PATH),
            baseline_record: PathBuf::from("/var/lib/scanner/baseline-last-night.sha256"),
        }
    }
}

fn read(path: &Path) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

fn digest(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => format!("{:x}", Sha256::digest(&bytes)),
        Err(_) => NONE.to_string(),
    }
}

/// The whitelist and the baseline as one nightly run read them, before its scan.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    /// The whitelist's text; None when there was none.
    pub whitelist: Option<String>,
    /// The baseline's SHA-256, or "none".
    pub baseline: String,
}

/// Read both once, before the scan, which may save the automatic baseline itself, and give the
/// findings for what changed since the last nightly run.
pub fn check(w: &Watched) -> (Vec<Finding>, Snapshot) {
    let snapshot = Snapshot { whitelist: read(&w.whitelist), baseline: digest(&w.baseline) };
    let mut out = Vec::new();
    if let Some(before) = read(&w.whitelist_copy) {
        // a whitelist that is not there is kept as an empty copy
        if snapshot.whitelist.as_deref().unwrap_or("") != before {
            out.push(whitelist_finding(w, &before, snapshot.whitelist.as_deref(), false));
        }
    }
    if let Some(recorded) = read(&w.baseline_record).map(|r| r.trim().to_string()) {
        if snapshot.baseline != recorded {
            out.push(baseline_finding(w, &recorded, &snapshot.baseline, false));
        }
    }
    (out, snapshot)
}

/// After the scan: did either change while it ran? `written` is the SHA-256 of what this run
/// wrote to the baseline itself (none when it did not write it).
pub fn while_running(w: &Watched, snapshot: &Snapshot, written: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let now = read(&w.whitelist);
    if now != snapshot.whitelist {
        out.push(whitelist_finding(w, snapshot.whitelist.as_deref().unwrap_or(""), now.as_deref(), true));
    }
    let expected = written.unwrap_or(&snapshot.baseline);
    let baseline_now = digest(&w.baseline);
    if baseline_now != expected {
        out.push(baseline_finding(w, expected, &baseline_now, true));
    }
    out
}

fn parse(text: &str) -> Config {
    toml::from_str(text).unwrap_or_default()
}

fn whitelist_finding(w: &Watched, before: &str, now: Option<&str>, during: bool) -> Finding {
    let changes = crate::config::whitelist_changes(&parse(before), &now.map(parse).unwrap_or_default());
    let mut lines = Vec::new();
    match now {
        None => lines.push(format!("{} was removed: the defaults apply", w.whitelist.display())),
        Some(_) if changes.is_empty() => lines.push("only comments or the order of entries changed".to_string()),
        Some(_) => {}
    }
    lines.extend(changes.hidden_now.iter().map(|e| format!("hidden now: {e}")));
    lines.extend(changes.settings.iter().map(|e| format!("setting: {e}")));
    lines.extend(changes.shown_again.iter().map(|e| format!("shown again: {e}")));
    let evidence = crate::modules::common::clip(&lines.join("\n"), 4000);
    let when = if during { "while the nightly scan ran" } else { "since the last nightly scan" };
    Finding::new(Severity::High, MODULE, WHITELIST_CHANGED, format!("The whitelist changed {when}: {} newly hidden", changes.hidden_now.len()))
        .about(changes.hidden_now.iter().map(|e| format!("hidden now: {e}")))
        .evidence(evidence)
        .description(
            "The system whitelist decides what the scanner, and the nightly scan, do not report. It is not what the last nightly scan saw. \
             If you hid or approved these yourself, this is expected and goes away at the next nightly scan. If not, a program with an \
             administrator's rights may be hiding its traces: look at what is hidden now. This finding cannot be hidden.",
        )
        .verify(Verify::cmd("diff -u").arg(w.whitelist_copy.display()).arg(w.whitelist.display()))
        .verify(Verify::cmd("journalctl -t scanner-helper --since=-2days"))
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(w.whitelist.display()))
}

fn baseline_finding(w: &Watched, recorded: &str, now: &str, during: bool) -> Finding {
    let then = if during { "as the nightly scan read or wrote it" } else { "after the last nightly scan" };
    let evidence = format!("{}\nSHA-256 {then}: {recorded}\nSHA-256 now: {now}", w.baseline.display());
    let title = if during {
        "The automatic baseline was changed while the nightly scan ran"
    } else {
        "The automatic baseline was changed outside the nightly scan"
    };
    Finding::new(Severity::High, MODULE, BASELINE_CHANGED, title.to_string())
        .about([format!("{} {now}", w.baseline.display())])
        .evidence(evidence)
        .description(
            "Later scans compare with the automatic baseline and report only what is new since it. Only the nightly scan saves it, \
             and it is not what that scan left. Something that rewrites it can make its own traces part of what is \"known\". \
             If you saved it on purpose (as root, with --baseline-save), this goes away at the next nightly scan. This finding cannot be hidden.",
        )
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(w.baseline.display()))
        .verify(Verify::cmd("sha256sum").arg(w.baseline.display()))
        .verify(Verify::cmd("journalctl -t scanner-helper --since=-2days"))
}

/// After a nightly run: keep the whitelist as it was read before the scan, and the baseline's
/// SHA-256 as the run read it or, if it wrote the baseline, as it wrote it. Never the files as
/// they are now: a change made while the run went on is then still a change the next night.
/// Written whole and readable by root alone.
pub fn record(w: &Watched, snapshot: &Snapshot, written: Option<&str>) -> io::Result<()> {
    write(&w.whitelist_copy, snapshot.whitelist.as_deref().unwrap_or(""))?;
    write(&w.baseline_record, &format!("{}\n", written.unwrap_or(&snapshot.baseline)))
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    std::fs::rename(&new, path)
}
