//! The nightly scan and how its result reaches a person.
//!
//! * A **mark** is kept while a run scans and removed once its report is written. A mark that is
//!   still there at the next run means that one did not finish: it was stopped by its time limit,
//!   crashed, or the computer went down.
//! * The full report is root's alone. A **summary** that everyone may read holds the time, the
//!   verdict and how many findings there are of each severity: no names, paths or details.
//! * The window shows the summary, and [`notice`] says when a person should be told: High or
//!   Critical findings, a run that did not finish, or no finished run for days.
//! * Old reports are removed, the newest kept.

use crate::report::{Report, VerdictLevel};
use crate::sys::{SysRoot, LARGE_READ};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Where the nightly service writes the summary (systemd's `CacheDirectory=`, open to read).
pub const SUMMARY_PATH: &str = "/var/cache/scanner/last-summary";

/// Where the nightly service writes its reports.
pub const REPORT_DIR: &str = "/var/log/scanner";

/// After this many days without a finished run a person is told.
const STALE_DAYS: i64 = 3;

/// Leave this run's mark at `mark`. Gives when the earlier run started, if its mark was there.
pub fn begin(mark: &Path) -> io::Result<Option<String>> {
    let mark = std::path::absolute(mark)?;
    let earlier = match SysRoot::live().read_string(&mark) {
        Ok(text) => Some(text.lines().next().unwrap_or("").chars().take(80).collect()),
        Err(e) if e.is_not_found() => None,
        // a mark that cannot be read is still a mark
        Err(_) if mark.exists() => Some("at an unknown time".to_string()),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    let now = Local::now().format("%Y-%m-%d %H:%M:%S %z");
    crate::saving::save(&mark, format!("{now}\n").as_bytes())?;
    Ok(earlier)
}

/// The report is written: remove this run's mark.
pub fn finish(mark: &Path) -> io::Result<()> {
    match std::fs::remove_file(mark) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// What anyone may know about a run.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Summary {
    /// When it finished (RFC 3339).
    pub time: String,
    /// "ok", "notice", "attention" or "alarm".
    pub verdict: String,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    /// The run before this one did not finish.
    pub previous_unfinished: bool,
}

impl Summary {
    pub fn of(report: &Report) -> Summary {
        let s = &report.summary;
        let verdict = match report.verdict().level {
            VerdictLevel::Clean => "ok",
            VerdictLevel::Minor => "notice",
            VerdictLevel::Attention => "attention",
            VerdictLevel::Alarm => "alarm",
        };
        Summary {
            time: Local::now().to_rfc3339(),
            verdict: verdict.into(),
            critical: s.critical,
            high: s.high,
            medium: s.medium,
            low: s.low,
            info: s.info,
            previous_unfinished: report.has_rule("INT-SCAN-UNFINISHED"),
        }
    }

    fn finished(&self) -> Option<DateTime<Local>> {
        DateTime::parse_from_rfc3339(&self.time).ok().map(|t| t.with_timezone(&Local))
    }

    /// "29 Nov 03:12"
    pub fn when(&self) -> String {
        self.finished().map(|t| t.format("%-d %b %H:%M").to_string()).unwrap_or_else(|| "at an unknown time".into())
    }

    /// Has no run finished for days?
    pub fn is_stale(&self, now: DateTime<Local>) -> bool {
        self.finished().is_some_and(|t| now.signed_duration_since(t).num_days() >= STALE_DAYS)
    }

    /// "1 Critical, 2 High", or what else there is to say about the findings.
    fn counts(&self) -> String {
        let named = |list: &[(usize, &str)]| list.iter().filter(|(n, _)| *n > 0).map(|(n, name)| format!("{n} {name}")).collect::<Vec<_>>().join(", ");
        let serious = named(&[(self.critical, "Critical"), (self.high, "High")]);
        if !serious.is_empty() {
            return serious;
        }
        match named(&[(self.medium, "Medium"), (self.low, "Low")]) {
            rest if rest.is_empty() => "nothing found".into(),
            rest => format!("nothing serious ({rest})"),
        }
    }

    /// One line for the window.
    pub fn headline(&self, now: DateTime<Local>) -> String {
        let mut line = format!("Nightly scan {}: {}", self.when(), self.counts());
        if self.previous_unfinished {
            line.push_str(" · the one before it did not finish");
        }
        if self.is_stale(now) {
            line.push_str(" · no nightly scan has finished since");
        }
        line
    }
}

/// Write the summary of `report` so that everyone can read it. Only into a folder nobody but root
/// can change, when the scanner is root.
pub fn write_summary(path: &Path, report: &Report) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let path = std::path::absolute(path)?;
    if crate::saving::writer(&path)?.is_some() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "others can change that folder, so root does not write the summary there"));
    }
    let open_to_read = |p: &Path, mode: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
    if let Some(folder) = path.parent().filter(|f| !f.exists()) {
        std::fs::create_dir_all(folder)?;
        open_to_read(folder, 0o755)?;
    }
    let text = serde_json::to_string(&Summary::of(report)).map_err(io::Error::other)?;
    // complete at once, also for a reader that looks right now
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    // whatever the service's umask is
    open_to_read(&new, 0o644)?;
    std::fs::rename(&new, &path)
}

/// The summary at `path`, if there is a readable one.
pub fn read_summary(path: &Path) -> Option<Summary> {
    let path = std::path::absolute(path).ok()?;
    serde_json::from_str(&SysRoot::live().read_string_max(&path, 64 * 1024).ok()?).ok()
}

/// "report-20261129-0312.json", as the nightly service names them.
fn is_nightly_report(name: &str) -> bool {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("report-").and_then(|r| r.strip_suffix(".json")).and_then(|r| r.split_once('-')).is_some_and(|(day, time)| digits(day, 8) && digits(time, 4))
}

/// The nightly reports in a folder, oldest first.
fn reports_in(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(is_nightly_report) && e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .collect();
    found.sort();
    Ok(found)
}

/// Remove all but the newest `keep` nightly reports beside `report`. Nothing else is touched, and
/// nothing in a folder that others can change when the scanner is root. Gives how many went.
pub fn remove_old_reports(report: &Path, keep: usize) -> io::Result<usize> {
    let report = std::path::absolute(report)?;
    if crate::saving::writer(&report)?.is_some() {
        return Ok(0);
    }
    let Some(folder) = report.parent() else { return Ok(0) };
    let found = reports_in(folder)?;
    let old = found.len().saturating_sub(keep.max(1));
    for path in &found[..old] {
        std::fs::remove_file(path)?;
    }
    Ok(old)
}

/// The newest nightly report in `folder`, ready to be shown.
pub fn latest_report(folder: &Path) -> Result<(PathBuf, Report), String> {
    let found = reports_in(folder).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => format!("{} can only be read as root", folder.display()),
        _ => format!("{} could not be read: {e}", folder.display()),
    })?;
    let path = found.into_iter().next_back().ok_or_else(|| format!("there is no nightly report in {}", folder.display()))?;
    // as root, only a report that nobody else could have written
    if crate::sys::is_root() {
        if let Some(why) = crate::trust::changeable_by_others(&path) {
            return Err(format!("{} was not opened: {why}", path.display()));
        }
    }
    let text = SysRoot::live().read_string_max(&path, LARGE_READ).map_err(|e| e.to_string())?;
    let report: Report = serde_json::from_str(&text).map_err(|e| format!("{} is not a report: {e}", path.display()))?;
    Ok((path, report.shown()))
}

/// Something to tell the person.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    /// The same key is told only once.
    pub key: String,
    pub title: String,
    pub body: String,
    pub urgent: bool,
}

/// What, if anything, a person should be told about this summary. `uptime` is how long the
/// computer has been on, in seconds: right after a start, the missed night is about to be run.
pub fn notice(summary: &Summary, now: DateTime<Local>, uptime: u64) -> Option<Notice> {
    let open = "Open Scanner to see the report.";
    if summary.is_stale(now) && uptime > 3600 {
        return Some(Notice {
            key: format!("stale {}", summary.time),
            title: "The nightly scan has stopped".into(),
            body: format!("No nightly scan has finished since {}. Check it with: systemctl status scanner-diff", summary.when()),
            urgent: false,
        });
    }
    let serious = summary.critical + summary.high > 0;
    if !serious && !summary.previous_unfinished {
        return None;
    }
    let title = if serious { format!("Nightly scan: {}", summary.counts()) } else { "A nightly scan did not finish".into() };
    let unfinished = if summary.previous_unfinished { "The nightly scan before the one of this time did not finish. " } else { "" };
    Some(Notice { key: format!("result {}", summary.time), title, body: format!("{}. {unfinished}{open}", summary.when()), urgent: summary.critical > 0 })
}

/// Tell the person on this desktop about the summary at `path`, once for each result, with
/// `notify-send`. `told` remembers what was said. Runs as the person and needs no rights.
/// Gives what was shown; an error only when something should have been shown and could not.
pub fn notify(path: &Path, told: &Path) -> Result<Option<Notice>, String> {
    let Some(summary) = read_summary(path) else { return Ok(None) };
    let uptime = std::fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split('.').next()?.parse().ok()).unwrap_or(0);
    let Some(notice) = notice(&summary, Local::now(), uptime) else { return Ok(None) };
    if std::fs::read_to_string(told).is_ok_and(|t| t.lines().any(|l| l == notice.key)) {
        return Ok(None);
    }
    let program = crate::external_tools::find_binary("notify-send").ok_or("notify-send is not installed (package libnotify-bin)")?;
    let urgency = if notice.urgent { "critical" } else { "normal" };
    let args = ["--app-name=Scanner", "--icon=scanner", "--urgency", urgency, "--", notice.title.as_str(), notice.body.as_str()];
    crate::external_tools::run_checked(&program, &args, 20).map_err(|why| format!("the notification could not be shown: {why}"))?;
    // only now: one that could not be shown is tried again
    if let Some(folder) = told.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    let _ = std::fs::write(told, format!("{}\n", notice.key));
    Ok(Some(notice))
}
