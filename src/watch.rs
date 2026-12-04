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
//! After each nightly run, [`record`] keeps a copy of the whitelist and the SHA-256 of the
//! baseline in /var/lib/scanner (root's alone) for the next run to compare with. The first run
//! has nothing to compare with and finds nothing.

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

/// The findings for what changed since the last nightly run. Called before the scan, which may
/// save the automatic baseline itself.
pub fn check(w: &Watched) -> Vec<Finding> {
    let mut out = Vec::new();
    if let Some(before) = read(&w.whitelist_copy) {
        // a whitelist that is not there is kept as an empty copy
        let now = read(&w.whitelist);
        if now.as_deref().unwrap_or("") != before {
            out.push(whitelist_finding(w, &before, now.as_deref()));
        }
    }
    if let Some(recorded) = read(&w.baseline_record).map(|r| r.trim().to_string()) {
        let now = digest(&w.baseline);
        if now != recorded {
            out.push(baseline_finding(w, &recorded, &now));
        }
    }
    out
}

fn parse(text: &str) -> Config {
    toml::from_str(text).unwrap_or_default()
}

fn whitelist_finding(w: &Watched, before: &str, now: Option<&str>) -> Finding {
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
    Finding::new(Severity::High, MODULE, WHITELIST_CHANGED, format!("The whitelist changed since the last nightly scan: {} newly hidden", changes.hidden_now.len()))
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

fn baseline_finding(w: &Watched, recorded: &str, now: &str) -> Finding {
    let evidence = format!("{}\nSHA-256 after the last nightly scan: {recorded}\nSHA-256 now: {now}", w.baseline.display());
    Finding::new(Severity::High, MODULE, BASELINE_CHANGED, "The automatic baseline was changed outside the nightly scan".to_string())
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

/// After a nightly run: keep the whitelist and the baseline's SHA-256 as they are now, written
/// whole and readable by root alone.
pub fn record(w: &Watched) -> io::Result<()> {
    match read(&w.whitelist) {
        Some(text) => write(&w.whitelist_copy, &text)?,
        None => write(&w.whitelist_copy, "")?,
    }
    write(&w.baseline_record, &format!("{}\n", digest(&w.baseline)))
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
