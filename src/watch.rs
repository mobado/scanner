//! What the nightly scan watches between its runs: the system whitelist and the automatic
//! baseline. Both decide what the scanner reports, so a program that can change them can make
//! its own traces look known. Each change is therefore a High finding that the whitelist cannot
//! hide (see [`crate::rules::UNHIDEABLE`]):
//!
//! * `CFG-WHITELIST-CHANGED`: the whitelist differs from the one the last nightly run saw. The
//!   finding lists what it hides now that it did not hide before (and what it shows again).
//! * `CFG-BASELINE-CHANGED`: the automatic baseline differs from the one the last nightly run
//!   left. Only the nightly run saves it, so any other change is worth a look.
//!
//! [`check`] reads both once, before the scan, and compares them with what the last nightly run
//! recorded. A scan can take half an hour, and either file could change meanwhile (malware can
//! see when `scanner-diff.service` runs). So after the scan, [`while_running`] compares them again
//! with that same reading and with what the run itself wrote to the baseline, and [`record`]
//! stores that reading (and what the run wrote), never the files as they are after the run. A
//! change during the run is reported at once, and again the next night.
//!
//! The first run has nothing to compare with and reports nothing.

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
pub const UNSAFE: &str = "CFG-WATCH-UNSAFE";
pub const WHITELIST_BROKEN: &str = "CFG-WHITELIST-BROKEN";
/// The whitelist was changed through the scanner's own window (the helper): told for one night.
pub const WHITELIST_VIA_WINDOW: &str = "CFG-WHITELIST-WINDOW";
/// A change through the window that hides something that can be High or Critical (an approval of such
/// a finding, a rule that can find one turned off, a program trusted for all its ports): told as High.
pub const WHITELIST_VIA_WINDOW_SERIOUS: &str = "CFG-WHITELIST-WINDOW-SERIOUS";
/// Starts the note of such a change in the helper's notes.
pub const SERIOUS_NOTE: &str = "[hides something that can be High or Critical] ";
/// The baseline record when there was no baseline.
const NONE: &str = "none";

/// The watched files, and where the last nightly run's view of them is stored.
#[derive(Debug, Clone)]
pub struct Watched {
    pub whitelist: PathBuf,
    /// Copy of the whitelist as the last nightly run saw it.
    pub whitelist_copy: PathBuf,
    pub baseline: PathBuf,
    /// SHA-256 of the baseline as the last nightly run left it (or "none").
    pub baseline_record: PathBuf,
    /// Why a file of the watch must not be trusted or written (`None`: it may be). The system
    /// one asks [`crate::saving::writer`], as the nightly run does for what it saves: someone other
    /// than root can change the file or a folder above it.
    pub guard: fn(&Path) -> Option<String>,
}

/// The rule of the nightly run (`saving::writer`): as root, a file in a place that someone else can
/// change is not read or written as root.
pub fn root_only(path: &Path) -> Option<String> {
    match crate::saving::writer(path) {
        Ok(None) => None,
        Ok(Some(user)) => Some(format!("{} can be changed by user id {}", path.display(), user.uid)),
        Err(e) => Some(e.to_string()),
    }
}

impl Watched {
    pub fn system() -> Watched {
        Watched {
            whitelist: PathBuf::from(crate::config::SYSTEM_WHITELIST),
            whitelist_copy: PathBuf::from("/var/lib/scanner/whitelist-last-night.toml"),
            baseline: PathBuf::from(crate::autobaseline::DEFAULT_PATH),
            baseline_record: PathBuf::from("/var/lib/scanner/baseline-last-night.sha256"),
            guard: root_only,
        }
    }

    /// Why the references (the copy of the whitelist and the baseline's record) must not be read
    /// or written: the first of the two files, with its folders, that someone other than root can
    /// change.
    pub fn unsafe_references(&self) -> Option<String> {
        [&self.whitelist_copy, &self.baseline_record, &self.baseline].into_iter().find_map(|p| (self.guard)(p))
    }
}

/// A regular file opened without following a link at its end (`O_NOFOLLOW`): a link planted in
/// place of it is not read, and neither is a pipe or a device.
fn open_plain(path: &Path) -> io::Result<std::fs::File> {
    use rustix::fs::{Mode, OFlags};
    let file = std::fs::File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )?);
    if !file.metadata()?.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a plain file"));
    }
    Ok(file)
}

/// The most that is read of any watched file.
const MOST: u64 = 1 << 30;

fn read_bytes(path: &Path) -> io::Result<Vec<u8>> {
    use std::io::Read;
    let mut bytes = Vec::new();
    open_plain(path)?.take(MOST).read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn read(path: &Path) -> Option<String> {
    read_bytes(path).ok().map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

/// SHA-256 of a text, as hex: of the whitelist as the watch reads it.
pub fn text_digest(text: &str) -> String {
    format!("{:x}", Sha256::digest(text.as_bytes()))
}

/// SHA-256 of the file as the nightly run records it, or "none" when it cannot be read.
pub fn digest(path: &Path) -> String {
    match read_bytes(path) {
        Ok(bytes) => format!("{:x}", Sha256::digest(&bytes)),
        Err(_) => NONE.to_string(),
    }
}

/// The whitelist and baseline as one nightly run read them, before its scan.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    /// The whitelist text; `None` when there was none.
    pub whitelist: Option<String>,
    /// SHA-256 of the baseline, or "none".
    pub baseline: String,
    /// The notes of changes through the window that the run read (and reports), as the lines they
    /// are; see [`consume_helper_notes`].
    pub helper_notes: Vec<String>,
    /// The nightly run's copy of the whitelist as the run read it: `None` when there was none.
    pub copy: Option<String>,
}

/// Read both files once, before the scan (which may save the automatic baseline itself), and
/// report what changed since the last nightly run.
pub fn check(w: &Watched) -> (Vec<Finding>, Snapshot) {
    let notes = helper_notes(w);
    let snapshot = Snapshot {
        whitelist: read(&w.whitelist),
        baseline: digest(&w.baseline),
        helper_notes: notes.clone(),
        copy: read(&w.whitelist_copy),
    };
    let mut out = Vec::new();
    // references that someone else can change are not to be believed: they are not read
    if let Some(why) = w.unsafe_references() {
        out.push(unsafe_finding(w, &why));
        return (out, snapshot);
    }
    if let Some(before) = read(&w.whitelist_copy) {
        // a missing whitelist is stored as an empty copy
        if snapshot.whitelist.as_deref().unwrap_or("") != before {
            out.push(whitelist_finding(w, &before, snapshot.whitelist.as_deref(), false));
        }
    }
    if let Some(recorded) = read(&w.baseline_record).map(|r| r.trim().to_string()) {
        if snapshot.baseline != recorded {
            out.push(baseline_finding(w, &recorded, &snapshot.baseline, false));
        }
    }
    if !notes.is_empty() {
        out.extend(window_finding(&notes));
    }
    (out, snapshot)
}

/// The whitelist for the nightly run, made from the text `check` read and hashed (`snapshot`), not
/// from the file read a second time: what the run judges by is what it records for the next night,
/// even when the file is swapped between the two. `chosen` is the whitelist the run was to use;
/// `None` when it is not the watched one or there was no text (the caller loads it as before).
pub fn config_from_snapshot(
    w: &Watched,
    snapshot: &Snapshot,
    chosen: Option<&Path>,
) -> Option<Result<(crate::config::Config, Vec<String>), crate::error::ScanError>> {
    let text = snapshot.whitelist.as_deref()?;
    (chosen? == w.whitelist.as_path()).then(|| crate::config::Config::from_text(&w.whitelist, text))
}

/// The whitelist the run was to use is the watched one, and it is there, but the watch could not
/// read it. The run then does not read it a second time (that would judge by a text nobody hashed):
/// it runs with the defaults and reports a broken whitelist.
pub fn snapshot_unreadable(w: &Watched, snapshot: &Snapshot, chosen: Option<&Path>) -> bool {
    chosen == Some(w.whitelist.as_path())
        && snapshot.whitelist.is_none()
        && std::fs::symlink_metadata(&w.whitelist).is_ok()
}

/// Where the helper notes what it changed in the whitelist, next to the nightly run's copy of it.
fn helper_notes_path(w: &Watched) -> PathBuf {
    w.whitelist_copy.with_file_name("whitelist-helper-changes")
}

/// The changes made through the window since the last nightly run, one line each.
fn helper_notes(w: &Watched) -> Vec<String> {
    if w.unsafe_references().is_some() {
        return Vec::new();
    }
    read(&helper_notes_path(w)).map(|text| text.lines().map(str::to_string).collect()).unwrap_or_default()
}

/// The nightly run has reported these notes of changes through the window: exactly these lines go
/// (the list is cut at 50 and may have changed since they were read; a note made meanwhile stays).
pub fn consume_helper_notes(w: &Watched, reported: &[String]) -> io::Result<()> {
    if reported.is_empty() {
        return Ok(());
    }
    let mut left = reported.to_vec();
    let rest: Vec<String> = helper_notes(w)
        .into_iter()
        .filter(|line| match left.iter().position(|r| r == line) {
            Some(at) => {
                left.remove(at);
                false
            }
            None => true,
        })
        .collect();
    if rest.is_empty() {
        match std::fs::remove_file(helper_notes_path(w)) {
            Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
            _ => Ok(()),
        }
    } else {
        write(&helper_notes_path(w), &format!("{}\n", rest.join("\n")))
    }
}

fn window_finding(notes: &[String]) -> Vec<Finding> {
    let (serious, ordinary): (Vec<&String>, Vec<&String>) = notes.iter().partition(|n| n.contains(SERIOUS_NOTE));
    let mut out = Vec::new();
    if !serious.is_empty() {
        out.push(
            Finding::new(Severity::High, MODULE, WHITELIST_VIA_WINDOW_SERIOUS, "A change through the scanner window hides something that can be High or Critical")
                .evidence(serious.iter().map(|n| n.replace(SERIOUS_NOTE, "")).collect::<Vec<_>>().join("\n"))
                .about(serious.iter().map(|n| n.replace(SERIOUS_NOTE, "")))
                .description("These changes were made in the scanner's own window with an administrator's password, and each hides what a break-in could show: the approval of a High or Critical finding, a rule that can find such things turned off, or a program trusted for all its listening ports. A program running as you can ask the window's helper for a change while you are typing the password for another, so look at each line: if you did not make it, undo it in the window (\"Hidden\" tab) and treat the computer as possibly compromised. The change is told once, here; what stays hidden is named in every report. This finding cannot be hidden.")
                .verify("journalctl -t scanner-helper --since=-2days")
                .verify(Verify::cmd("diff -u").arg("/var/lib/scanner/whitelist-last-night.toml").arg("/etc/scanner/whitelist.toml")),
        );
    }
    if !ordinary.is_empty() {
        out.push(window_info_finding(&ordinary.into_iter().cloned().collect::<Vec<_>>()));
    }
    out
}

fn window_info_finding(notes: &[String]) -> Finding {
    Finding::new(Severity::Info, MODULE, WHITELIST_VIA_WINDOW, "The whitelist was changed through the scanner window")
        .evidence(notes.join("\n"))
        .about(notes.iter().map(String::as_str))
        .description("These changes were made in the scanner's own window, by someone who proved they were an administrator (a password asked by the system). The helper wrote them and recorded them in the system log (journalctl -t scanner-helper). They are told once. A change made any other way is reported as CFG-WHITELIST-CHANGED.")
        .verify("journalctl -t scanner-helper --since=-2days")
}

/// The helper has changed the whitelist (`old` is the file as it was, `new` as it is, `note` what
/// was changed). The nightly run's copy follows it, so the change does not look like someone
/// else's, and the change is noted for one night. Only when the copy is exactly the old file: a
/// change made by hand before this one is still different from it, and is reported. Returns whether
/// the copy followed.
pub fn follow_helper_change(w: &Watched, old: Option<&str>, new: &str, note: &str, serious: bool) -> io::Result<bool> {
    if w.unsafe_references().is_some() {
        return Ok(false);
    }
    // a missing whitelist is stored as an empty copy; no copy at all means no night has run yet
    match read(&w.whitelist_copy) {
        Some(copy) if copy == old.unwrap_or("") => {}
        _ => return Ok(false),
    }
    write(&w.whitelist_copy, new)?;
    let mut lines = helper_notes(w);
    lines.push(format!(
        "{}: {}",
        crate::clock::local(crate::clock::now(), crate::clock::STAMP),
        if serious { format!("{SERIOUS_NOTE}{}", crate::display::line(note)) } else { crate::display::line(note) }
    ));
    let keep = lines.len().saturating_sub(50);
    write(&helper_notes_path(w), &format!("{}\n", lines[keep..].join("\n")))?;
    Ok(true)
}

/// Why this run must not save or update the automatic baseline, given what [`check`] found: the
/// whitelist or the baseline is not what the last nightly run left (or the references cannot be
/// trusted). A baseline taken now could make what changed look normal; the next run that finds
/// nothing changed (after the person has looked at the finding and saved a baseline of their own)
/// goes on as before.
pub fn hold_baseline(found: &[Finding]) -> Option<String> {
    let rule = found
        .iter()
        .map(|f| f.rule.as_str())
        .find(|r| [WHITELIST_CHANGED, BASELINE_CHANGED, UNSAFE, WHITELIST_BROKEN].contains(r))?;
    Some(format!(
        "The automatic baseline was not saved or updated in this run, because {rule} was found before the scan: look at that finding first. If the change is yours, say that it is known: in the window with \"Acknowledge…\", or as root with sudo scanner --acknowledge-watch (it lists what it approves). Saving a baseline of your own (sudo scanner --cli --baseline-save /var/lib/scanner/baseline.json) clears only the baseline, not a changed whitelist."
    ))
}

/// `scanner --update-config` has written new default entries to the system whitelist (`old` is the
/// file as it was, `new` as it is). The nightly run's copy of the whitelist is brought along, so
/// that an upgrade does not look like someone changed the whitelist. Only when the copy is exactly
/// the old file: a change made by hand before the upgrade is still different from the copy, and the
/// next nightly run reports it. Nothing is written where the references cannot be trusted.
/// Returns whether the copy was changed.
pub fn follow_update(w: &Watched, old: &str, new: &str) -> io::Result<bool> {
    if w.unsafe_references().is_some() {
        return Ok(false);
    }
    match read(&w.whitelist_copy) {
        Some(copy) if copy == old => {
            crate::saving::save(&w.whitelist_copy, new.as_bytes())?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

/// After the scan: did either file change while it ran? `written` is the SHA-256 of what this run
/// wrote to the baseline (`None` when it wrote nothing).
pub fn while_running(w: &Watched, snapshot: &Snapshot, written: Option<&str>) -> Vec<Finding> {
    let mut out = Vec::new();
    let now = read(&w.whitelist);
    // a change that the helper or a package upgrade made during the run brought the copy along: the
    // copy was the whitelist at the start and is the whitelist now. That is not someone else's
    // change (the helper told it for the next night). A change by hand leaves the copy as it was.
    let followed = snapshot.copy.as_deref().is_some_and(|start| start == snapshot.whitelist.as_deref().unwrap_or(""))
        && read(&w.whitelist_copy).is_some_and(|copy| copy == now.as_deref().unwrap_or(""));
    if now != snapshot.whitelist && !followed {
        out.push(whitelist_finding(w, snapshot.whitelist.as_deref().unwrap_or(""), now.as_deref(), true));
    }
    let expected = written.unwrap_or(&snapshot.baseline);
    let baseline_now = digest(&w.baseline);
    if baseline_now != expected {
        out.push(baseline_finding(w, expected, &baseline_now, true));
    }
    out
}

/// The nightly run could not read the whitelist: it ran with the defaults, and this says why.
pub fn broken_whitelist_finding(path: &str, why: &str) -> Finding {
    Finding::new(Severity::High, MODULE, WHITELIST_BROKEN, "The nightly scan could not read the whitelist")
        .path(path)
.evidence(format!("{path}: {why}\nThe scan ran with the built-in defaults, and no baseline was saved in this run."))
        .about([path.to_string()])
        .description("A whitelist that cannot be read is not used, and the scan must not stop because of it: that would be a way to silence the nightly scan. This run used the defaults (nothing of yours is hidden), so findings you had hidden may show again, and no automatic baseline was saved. Fix the file, or put it back from /etc/scanner/whitelist.toml.bak, and the next night is as before.")
        .verify(Verify::cmd("ls -l").arg(path))
}

fn unsafe_finding(w: &Watched, why: &str) -> Finding {
    let folder = w.whitelist_copy.parent().unwrap_or(Path::new("/")).display().to_string();
    Finding::new(Severity::High, MODULE, UNSAFE, "Nightly integrity references are in a folder others can change")
        .evidence(format!(
            "{folder}: {why}\nThe copies of the whitelist and the baseline that the nightly run compares with were not read, and no new ones were written."
        ))
        .about([folder.clone()])
        .description("The nightly scan compares the whitelist and the baseline with what it saw the night before, stored in this folder. Someone other than root can change the folder or the files in it, so what they say cannot be believed and was not used; nothing new was stored either, since root would be writing where someone else decides. Whoever can change them can also make their own changes to the whitelist look unchanged.")
        .verify(Verify::cmd("ls -ld").arg(folder.clone()))
        .verify(Verify::cmd("namei -l").arg(folder))
}

fn parse(text: &str) -> Config {
    toml::from_str(text).unwrap_or_default()
}

/// The most of the list of changes a finding shows (it goes into every report and the window).
const SHOWN_CHANGES: usize = 4000;

/// What a finding says when its list of changes is longer than it shows.
pub const NOT_ALL_SHOWN: &str = "NOT ALL SHOWN:";

/// The lines of a change of the whitelist, every one of them.
fn whitelist_change_lines(
    w: &Watched,
    before: &str,
    now: Option<&str>,
) -> (Vec<String>, crate::config::WhitelistChanges) {
    let changes = crate::config::whitelist_changes(&parse(before), &now.map(parse).unwrap_or_default());
    let mut lines = Vec::new();
    match now {
        None => lines.push(format!("{} was removed: the defaults apply", w.whitelist.display())),
        Some(_) if changes.is_empty() => lines.push("only comments or the order of entries changed".to_string()),
        Some(_) => {}
    }
    lines.extend(changes.hidden_now.iter().map(|e| format!("hidden now: {e}{}", breadth(e))));
    lines.extend(changes.settings.iter().map(|e| format!("setting: {e}")));
    lines.extend(changes.shown_again.iter().map(|e| format!("shown again: {e}")));
    // when: the file's own time, so that a change is told with the day it was made
    if let Some(at) = std::fs::metadata(&w.whitelist).and_then(|m| m.modified()).ok().map(crate::clock::stamp) {
        lines.insert(0, format!("{} was last changed at {at}", w.whitelist.display()));
    }
    (lines, changes)
}

/// The lines, when they all fit in [`SHOWN_CHANGES`]; otherwise (`Err`) as many as fit and a last
/// line that says how many more there are.
fn shown_lines(lines: &[String]) -> Result<String, String> {
    let all = lines.join("\n");
    if all.len() <= SHOWN_CHANGES {
        return Ok(all);
    }
    let mut shown = String::new();
    let mut count = 0;
    for line in lines {
        if shown.len() + line.len() + 1 > SHOWN_CHANGES - 300 {
            break;
        }
        shown.push_str(line);
        shown.push('\n');
        count += 1;
    }
    shown.push_str(&format!(
        "{NOT_ALL_SHOWN} {} more change(s) are not shown here. They cannot be acknowledged in the window: as root, `sudo scanner --acknowledge-watch` lists every one before it asks.",
        lines.len() - count
    ));
    Err(shown)
}

/// The whole list of what changed in the whitelist since the nightly run's copy, as `check` sees it.
fn whitelist_changes_now(w: &Watched) -> Option<Vec<String>> {
    let before = read(&w.whitelist_copy)?;
    let now = read(&w.whitelist);
    (now.as_deref().unwrap_or("") != before).then(|| whitelist_change_lines(w, &before, now.as_deref()).0)
}

fn whitelist_finding(w: &Watched, before: &str, now: Option<&str>, during: bool) -> Finding {
    let (lines, changes) = whitelist_change_lines(w, before, now);
    let broad = changes.hidden_now.iter().any(|e| !breadth(e).is_empty());
    let evidence = shown_lines(&lines).unwrap_or_else(|cut| cut);
    let when = if during { "while the nightly scan ran" } else { "since the last nightly scan" };
    Finding::new(Severity::High, MODULE, WHITELIST_CHANGED, format!("The whitelist changed {when}: {} newly hidden{}", changes.hidden_now.len(), if broad { ", some of it for every future finding" } else { "" }))
        .sha256(text_digest(now.unwrap_or("")))
        .about(changes.hidden_now.iter().map(|e| format!("hidden now: {e}")))
        .evidence(evidence)
        .description(
            "The system whitelist decides what the scanner, and the nightly scan, do not report. It is not what the last nightly scan saw, \
             and no change through the scanner's own window or an upgrade of the package explains it. A program with an administrator's \
             rights may be hiding its traces: look at what is hidden now. This finding comes every night, and no automatic baseline is saved, \
             until you have looked at it and say that it is known: in the window with \"Acknowledge\", or as root with \
             `sudo scanner --acknowledge-watch`. This finding cannot be hidden.",
        )
        .verify(Verify::cmd("diff -u").arg(w.whitelist_copy.display()).arg(w.whitelist.display()))
        .verify(Verify::cmd("journalctl -t scanner-helper --since=-2days"))
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(w.whitelist.display()))
}

/// What a newly hidden entry hides that goes beyond one finding: a whole rule that can find something
/// High or Critical, or every listener of a program. Empty for an entry that is only one thing.
fn breadth(entry: &str) -> &'static str {
    if let Some(rule) = entry.strip_prefix("ignore_rules: ") {
        if crate::rules::can_be_serious(rule) {
            return "  (a rule that can find something High or Critical: none of its findings will show)";
        }
        return "  (every finding of this rule is hidden from now on)";
    }
    if entry.starts_with("allowed_listen_processes: ") {
        return "  (every listening port of this program is trusted from now on, whatever it is started to do)";
    }
    ""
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
        .sha256(now)
        .about([format!("{} {now}", w.baseline.display())])
        .evidence(evidence)
        .description(
            "Later scans compare with the automatic baseline and report only what is new since it. Only the nightly scan saves it, \
             and it is not what that scan left. Something that rewrites it can make its own traces part of what is \"known\". \
             This finding comes every night, and no automatic baseline is saved, until you have looked at it and say that it is known: \
             in the window with \"Acknowledge\", or as root with `sudo scanner --acknowledge-watch` (saving a baseline of your own as \
             root with --baseline-save at the automatic baseline's place does the same, for the baseline only). This finding cannot be hidden.",
        )
        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(w.baseline.display()))
        .verify(Verify::cmd("sha256sum").arg(w.baseline.display()))
        .verify(Verify::cmd("journalctl -t scanner-helper --since=-2days"))
}

/// Did the watch find the whitelist or the baseline changed (this night, or while the scan ran)?
/// Then what the next night compares with is not brought forward: the finding is shown every night
/// and no automatic baseline is saved, until root has looked at it and either saved a baseline of
/// its own (`--baseline-save` to the automatic baseline's place) or said that the change is known
/// (`--acknowledge-watch`, see [`acknowledge`]).
pub fn stays_shut(found: &[Finding]) -> bool {
    found.iter().any(|f| f.rule == WHITELIST_CHANGED || f.rule == BASELINE_CHANGED)
}

/// What `acknowledge` would approve: one line for each of the whitelist and the baseline that the
/// nightly watch finds changed, with what changed. Empty when nothing is pending.
pub fn pending_changes(w: &Watched) -> Vec<String> {
    check(w)
        .0
        .into_iter()
        .filter(|f| f.rule == WHITELIST_CHANGED || f.rule == BASELINE_CHANGED)
        .map(|f| {
            let what = if f.rule == WHITELIST_CHANGED { "the whitelist" } else { "the automatic baseline" };
            crate::display::text(&format!(
                "{what}: {}\n  {}",
                f.title,
                f.evidence.lines().collect::<Vec<_>>().join("\n  ")
            ))
        })
        .collect()
}

/// How `scanner --acknowledge-watch` ended.
#[derive(Debug, PartialEq, Eq)]
pub enum Acknowledged {
    /// Nothing was reported as changed: nothing was done.
    NothingPending,
    /// The changes that were shown are acknowledged.
    Done,
    /// Nobody said yes (or there was nobody to ask): nothing was changed.
    Declined,
}

/// `scanner --acknowledge-watch`: show what changed, ask, and only on a yes acknowledge exactly what
/// was shown. The changes are read once (`check`); each is acknowledged with the hash it was shown
/// with (`acknowledge_shown`), so a file that changed after it was shown is not approved, and the
/// answer says to look again. `terminal` is whether `input` is a person at a terminal: without one,
/// and without `yes` (`--yes`, which approves what this run printed and nothing else), nothing is
/// changed. The caller holds the whitelist lock.
pub fn acknowledge_asked(
    w: &Watched,
    input: &mut dyn io::BufRead,
    out: &mut dyn io::Write,
    terminal: bool,
    yes: bool,
) -> Result<Acknowledged, String> {
    let shown: Vec<(&'static str, String, String)> = check(w)
        .0
        .into_iter()
        .filter(|f| f.rule == WHITELIST_CHANGED || f.rule == BASELINE_CHANGED)
        .filter_map(|f| {
            let (rule, what) = if f.rule == WHITELIST_CHANGED {
                (WHITELIST_CHANGED, "the whitelist")
            } else {
                (BASELINE_CHANGED, "the automatic baseline")
            };
            // every change, not only as many as the finding shows
            let lines: Vec<String> = match (rule, whitelist_changes_now(w)) {
                (WHITELIST_CHANGED, Some(all)) => all,
                _ => f.evidence.lines().map(str::to_string).collect(),
            };
            let text = format!("{what}: {}\n  {}", f.title, lines.join("\n  "));
            f.sha256.map(|sha| (rule, sha, text))
        })
        .collect();
    // everything printed has its control and direction characters written out: the whitelist's own
    // entries are in the evidence, and a person approves what they read here
    let say = |out: &mut dyn io::Write, text: &str| {
        writeln!(out, "{}", crate::display::text(text)).map_err(|e| e.to_string())
    };
    if shown.is_empty() {
        say(out, "The nightly watch has found no change of the whitelist or the baseline: nothing to acknowledge.")?;
        return Ok(Acknowledged::NothingPending);
    }
    say(out, "These changes were reported by the nightly watch:")?;
    for (_, _, text) in &shown {
        say(out, text)?;
    }
    let approved = if yes {
        true
    } else if terminal {
        write!(out, "Acknowledge them, so that the nightly scan compares with the files as they are now? [y/N] ")
            .and_then(|()| out.flush())
            .map_err(|e| e.to_string())?;
        let mut answer = String::new();
        input.read_line(&mut answer).map_err(|e| e.to_string())?;
        matches!(answer.trim().to_lowercase().as_str(), "y" | "yes" | "j" | "ja")
    } else {
        say(out, "There is no terminal to ask at, so nothing was changed. Run it in a terminal, or add --yes to approve what is listed above.")?;
        false
    };
    if !approved {
        say(out, "Nothing was changed.")?;
        return Ok(Acknowledged::Declined);
    }
    for (rule, sha, _) in &shown {
        acknowledge_file(w, rule, sha)?;
    }
    say(out, "Acknowledged. The nightly scan compares with the whitelist and the baseline as they were shown, from tonight on.")?;
    Ok(Acknowledged::Done)
}

/// Root saved a baseline of its own at the automatic baseline's place: only the baseline is looked
/// at. The reference of the baseline moves forward; the whitelist is not touched, and a change of it
/// is reported next night as before (`acknowledge` or the window's "Acknowledge…" says it is known).
pub fn acknowledge_baseline(w: &Watched) -> io::Result<()> {
    if let Some(why) = w.unsafe_references() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("not written, because {why} (reported as {UNSAFE})"),
        ));
    }
    write(&w.baseline_record, &format!("{}\n", digest(&w.baseline)))
}

/// Root has looked at the change: from now on the whitelist and the baseline as they are count as
/// what the nightly run compares with. The next nightly run saves the baseline again as before.
pub fn acknowledge(w: &Watched) -> io::Result<()> {
    let snapshot =
        Snapshot { whitelist: read(&w.whitelist), baseline: digest(&w.baseline), helper_notes: Vec::new(), copy: None };
    record_as_asked(w, &snapshot, None, true)
}

/// Acknowledge one reported change, bound to what was shown: `rule` is `CFG-WHITELIST-CHANGED` or
/// `CFG-BASELINE-CHANGED`, `sha256` the hash the finding carried. The file is read once; if it is not
/// the one that was shown, nothing is written and the answer says to scan again. Only that file's
/// reference moves forward (from the same reading): the other one is judged next night as before.
/// The caller holds the whitelist lock.
///
/// This is what the window asks for, and it shows the finding: a change whose list is longer than a
/// finding shows is refused here, as it would approve what was not shown. The terminal
/// (`acknowledge_asked`) lists every change first.
pub fn acknowledge_shown(w: &Watched, rule: &str, sha256: &str) -> Result<(), String> {
    if rule == WHITELIST_CHANGED && whitelist_changes_now(w).is_some_and(|lines| shown_lines(&lines).is_err()) {
        return Err("the change has more entries than the window can show, so it cannot be acknowledged there: as root, run `sudo scanner --acknowledge-watch`, which lists every one before it asks".into());
    }
    acknowledge_file(w, rule, sha256)
}

/// [`acknowledge_shown`] for a change that was shown in full.
fn acknowledge_file(w: &Watched, rule: &str, sha256: &str) -> Result<(), String> {
    if let Some(why) = w.unsafe_references() {
        return Err(format!("not written, because {why} (reported as {UNSAFE})"));
    }
    let changed = "the file is not the one that was shown (it has changed since): scan again, look at what changed, and acknowledge that";
    match rule {
        WHITELIST_CHANGED => {
            let text = read(&w.whitelist);
            if text_digest(text.as_deref().unwrap_or("")) != sha256 {
                return Err(changed.into());
            }
            write(&w.whitelist_copy, text.as_deref().unwrap_or("")).map_err(|e| e.to_string())
        }
        BASELINE_CHANGED => {
            let now = digest(&w.baseline);
            if now != sha256 {
                return Err(changed.into());
            }
            write(&w.baseline_record, &format!("{now}\n")).map_err(|e| e.to_string())
        }
        other => Err(format!("{other} is not a change that can be acknowledged")),
    }
}

/// After a nightly run: store the whitelist as read before the scan, and the baseline's SHA-256 as
/// the run read it, or as it wrote it if it wrote the baseline. Never the files as they are now:
/// a change made during the run is then still reported the next night. Written atomically and
/// readable by root only.
pub fn record(w: &Watched, snapshot: &Snapshot, written: Option<&str>) -> io::Result<()> {
    record_as_asked(w, snapshot, written, false)
}

/// [`record`], and with `overwrite` the copy of the whitelist is written even if it was changed
/// since the run read it (acknowledging a change does that). Without it a copy that the helper or
/// a package upgrade has brought forward during the run is left as it is: writing back what the run
/// read at its start would make the change look like someone else's.
fn record_as_asked(w: &Watched, snapshot: &Snapshot, written: Option<&str>, overwrite: bool) -> io::Result<()> {
    if let Some(why) = w.unsafe_references() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            format!("not written, because {why} (reported as {UNSAFE})"),
        ));
    }
    if overwrite || read(&w.whitelist_copy) == snapshot.copy {
        write(&w.whitelist_copy, snapshot.whitelist.as_deref().unwrap_or(""))?;
    }
    write(&w.baseline_record, &format!("{}\n", written.unwrap_or(&snapshot.baseline)))
}

fn write(path: &Path, text: &str) -> io::Result<()> {
    if let Some(folder) = path.parent() {
        std::fs::create_dir_all(folder)?;
    }
    crate::saving::atomic_write(path, text.as_bytes(), crate::saving::FileMode::Exactly(0o600))
}
