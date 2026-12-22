//! The nightly scan and how its result reaches the user.
//!
//! * A **mark** file exists while a run scans and is removed once its report is written. A mark
//!   still present at the next run means that run did not finish: it hit its time limit, crashed,
//!   or the computer shut down.
//! * The full report is readable by root only. A **summary** that everyone can read holds the time,
//!   the verdict and the number of findings per severity: no names, paths or details.
//! * The window shows the summary, and [`notice`] decides when to notify the user: High or Critical
//!   findings, an unfinished run, or no finished run for days. The notification is a convenience:
//!   it runs as the user, so the user's programs can stop it.
//! * Root's own alarm ([`run_alert`]) is out of their reach.
//! * Old reports are removed; the newest are kept.

use crate::clock;
use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::report::{Report, VerdictLevel};
use crate::sys::{SysRoot, LARGE_READ};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// Where the nightly service writes the summary (systemd's `CacheDirectory=`, world-readable).
pub const SUMMARY_PATH: &str = "/var/cache/scanner/last-summary";

/// Where the nightly service writes its reports.
pub const REPORT_DIR: &str = "/var/log/scanner";

/// After this many days without a finished run, the user is notified.
const STALE_DAYS: i64 = 3;

/// Create this run's mark at `mark`. Returns when the previous run started, if its mark was still there.
pub fn begin(mark: &Path) -> io::Result<Option<String>> {
    let mark = std::path::absolute(mark)?;
    let earlier = match SysRoot::live().read_string(&mark) {
        Ok(text) => Some(text.lines().next().unwrap_or("").chars().take(80).collect()),
        Err(e) if e.is_not_found() => None,
        // a mark that cannot be read still counts as a mark
        Err(_) if mark.exists() => Some("at an unknown time".to_string()),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    let now = clock::local(clock::now(), clock::STAMP);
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
    /// How many of the Critical findings are new since the last run that was reported.
    #[serde(default)]
    pub new_critical: usize,
    /// How many of the High findings are new.
    #[serde(default)]
    pub new_high: usize,
    /// Rules the whitelist turns off entirely.
    #[serde(default)]
    pub hidden_rules: usize,
    /// Single findings the whitelist hides or has approved.
    #[serde(default)]
    pub hidden_findings: usize,
    /// The scan was incomplete: a core module failed or the baseline could not be read.
    #[serde(default)]
    pub incomplete: bool,
}

/// The verdict of a run that left no result of its own.
pub const FAILED: &str = "failed";

impl Summary {
    /// The summary of a run that did not finish or was stopped: nothing was found, and nothing
    /// is known. The window and the notification say so instead of showing the night before.
    pub fn failed() -> Summary {
        Summary {
            time: clock::local(clock::now(), clock::ISO),
            verdict: FAILED.into(),
            critical: 0,
            high: 0,
            medium: 0,
            low: 0,
            info: 0,
            previous_unfinished: true,
            new_critical: 0,
            new_high: 0,
            hidden_rules: 0,
            hidden_findings: 0,
            incomplete: true,
        }
    }

    pub fn of(report: &Report) -> Summary {
        let s = &report.summary;
        let verdict = match report.verdict().level {
            VerdictLevel::Clean => "ok",
            VerdictLevel::Minor => "notice",
            VerdictLevel::Attention => "attention",
            VerdictLevel::Alarm => "alarm",
            VerdictLevel::Incomplete => "incomplete",
        };
        Summary {
            time: clock::local(clock::now(), clock::ISO),
            verdict: verdict.into(),
            critical: s.critical,
            high: s.high,
            medium: s.medium,
            low: s.low,
            info: s.info,
            previous_unfinished: report.has_rule("INT-SCAN-UNFINISHED"),
            // with nothing to compare with, everything is new
            new_critical: s.critical,
            new_high: s.high,
            hidden_rules: report.hidden.rules,
            hidden_findings: report.hidden.findings,
            incomplete: report.incomplete().is_some(),
        }
    }

    fn finished(&self) -> Option<Timestamp> {
        clock::parse_iso(&self.time).map(|(t, _)| t)
    }

    /// "29 Nov 03:12"
    pub fn when(&self) -> String {
        self.finished().map(|t| clock::local(t, "%-d %b %H:%M")).unwrap_or_else(|| "at an unknown time".into())
    }

    /// Is this the summary of a run that just ended?
    fn is_of_this_run(&self, now: Timestamp) -> bool {
        self.finished().is_some_and(|t| now.duration_since(t).as_hours() < FRESH_HOURS)
    }

    /// Has no run finished for days?
    pub fn is_stale(&self, now: Timestamp) -> bool {
        self.finished().is_some_and(|t| now.duration_since(t).as_hours() / 24 >= STALE_DAYS)
    }

    /// "1 Critical, 2 High (1 new)", or another description of the findings.
    fn counts(&self) -> String {
        let named = |list: &[(usize, &str)]| {
            list.iter().filter(|(n, _)| *n > 0).map(|(n, name)| format!("{n} {name}")).collect::<Vec<_>>().join(", ")
        };
        let serious = named(&[(self.critical, "Critical"), (self.high, "High")]);
        if !serious.is_empty() {
            let new = self.new_critical + self.new_high;
            return match new {
                0 => format!("{serious} (nothing new)"),
                _ if new < self.critical + self.high => format!("{serious} ({new} new)"),
                _ => format!("{serious} (new)"),
            };
        }
        match named(&[(self.medium, "Medium"), (self.low, "Low")]) {
            rest if rest.is_empty() => "nothing found".into(),
            rest => format!("nothing serious ({rest})"),
        }
    }

    /// One line for the window.
    pub fn headline(&self, now: Timestamp) -> String {
        let mut line = format!("Nightly scan {}: {}", self.when(), self.counts());
        if self.incomplete {
            line.push_str(" · scan incomplete");
        }
        if self.previous_unfinished {
            line.push_str(" · the one before it did not finish");
        }
        if self.is_stale(now) {
            line.push_str(" · no nightly scan has finished since");
        }
        line
    }
}

/// The serious findings already reported, stored next to the run's mark (in a root-owned folder).
const KNOWN: &str = "known-findings";

/// The serious findings of the run just made, until they have been reported.
const PENDING: &str = "pending-findings";

/// How often a subject of a High or Critical finding was present.
#[derive(Debug, Serialize, Deserialize)]
struct Seen {
    critical: bool,
    /// "RULE#subject" for each subject of a finding; "RULE|title" for one without subjects.
    finding: String,
    count: usize,
}

/// What identifies a finding from one night to the next.
fn identities(f: &Finding) -> Vec<String> {
    if f.subjects.is_empty() {
        vec![Config::finding_key(f)]
    } else {
        f.subjects.iter().map(|subject| format!("{}#{subject}", f.rule)).collect()
    }
}

fn serious(report: &Report) -> Vec<Seen> {
    let mut counted: BTreeMap<(bool, String), usize> = BTreeMap::new();
    for f in report.findings.iter().filter(|f| f.severity >= Severity::High) {
        for identity in identities(f) {
            *counted.entry((f.severity == Severity::Critical, identity)).or_default() += 1;
        }
    }
    counted.into_iter().map(|((critical, finding), count)| Seen { critical, finding, count }).collect()
}

/// (new Critical, new High) findings of `report` compared with `before`: a finding is new when the
/// same rule did not have one of its subjects then (for a finding without subjects: when there was
/// no finding with its rule and title). A High finding that was Critical before is not new; a
/// Critical finding that was High is.
fn new_since(before: &[Seen], report: &Report) -> (usize, usize) {
    // what was present before, counted, so each occurrence is matched once
    let mut left: BTreeMap<(bool, String), usize> = BTreeMap::new();
    for seen in before {
        *left.entry((seen.critical, seen.finding.clone())).or_default() += seen.count;
    }
    let mut take = |critical: bool, identity: &str| match left.get_mut(&(critical, identity.to_string())) {
        Some(n) if *n > 0 => {
            *n -= 1;
            true
        }
        _ => false,
    };
    let mut count = |severity: Severity| {
        let mut new = 0;
        for f in report.findings.iter().filter(|f| f.severity == severity) {
            // a finding that cannot be identified is new every time
            let mut unknown = f.cannot_be_approved();
            for identity in identities(f) {
                let known = if severity == Severity::Critical {
                    take(true, &identity)
                } else {
                    take(false, &identity) || take(true, &identity)
                };
                unknown |= !known;
            }
            new += usize::from(unknown);
        }
        new
    };
    // Critical first: the remaining entries may match a finding that became High
    let critical = count(Severity::Critical);
    (critical, count(Severity::High))
}

/// Compare the run's serious findings with those last reported, and keep them until [`settle`]
/// records that these have been reported too.
fn compare_with_passed_on(mark: &Path, report: &Report) -> io::Result<(usize, usize)> {
    let folder = std::path::absolute(mark)?;
    let folder = folder.parent().ok_or_else(|| io::Error::other("the mark lies in no folder"))?;
    let now = serious(report);
    let pending = folder.join(PENDING);
    if crate::saving::writer(&pending)?.is_some() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "others can change the folder of the mark"));
    }
    // saved first: even if the old list cannot be read, this run's list replaces it
    crate::saving::save(&pending, serde_json::to_string(&now).map_err(io::Error::other)?.as_bytes())?;
    let before: Vec<Seen> = match SysRoot::live().read_string_max(folder.join(KNOWN), LARGE_READ) {
        Ok(text) => serde_json::from_str(&text).map_err(io::Error::other)?,
        Err(e) if e.is_not_found() => Vec::new(),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    Ok(new_since(&before, report))
}

/// The last run's findings have been reported: from now on they are old.
fn settle(mark: &Path) -> io::Result<()> {
    let Some(folder) = mark.parent() else { return Ok(()) };
    match std::fs::rename(folder.join(PENDING), folder.join(KNOWN)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        renamed => {
            if renamed.is_ok() {
                let _ = std::fs::File::open(folder).and_then(|f| f.sync_all());
            }
            Ok(())
        }
    }
}

/// Write a summary atomically, readable by everyone; as root, only into a folder nobody but root
/// can change.
fn write_summary_file(path: &Path, summary: &Summary) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::absolute(path)?;
    if crate::saving::writer(&path)?.is_some() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "others can change that folder, so root does not write the summary there",
        ));
    }
    let open_to_read = |p: &Path, mode: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode));
    if let Some(folder) = path.parent().filter(|f| !f.exists()) {
        std::fs::create_dir_all(folder)?;
        open_to_read(folder, 0o755)?;
    }
    let text = serde_json::to_string(summary).map_err(io::Error::other)?;
    // written atomically, so a reader never sees a partial file, with the same mode whatever the service's umask
    crate::saving::atomic_write(&path, format!("{text}\n").as_bytes(), crate::saving::FileMode::Exactly(0o644))?;
    Ok(())
}

/// After a nightly run: when it left no result (its mark is still there because it was stopped or
/// died, or the summary is not of this run), the summary says "failed" instead of keeping last
/// night's, so that the window and the notification do not show an old "all well". Returns whether
/// it was written.
pub fn mark_failed(summary: &Path, mark: &Path) -> io::Result<bool> {
    let mark = std::path::absolute(mark)?;
    let unfinished = std::fs::symlink_metadata(&mark).is_ok();
    let has_result = read_summary(summary).is_some_and(|s| s.is_of_this_run(clock::now()));
    if !unfinished && has_result {
        return Ok(false);
    }
    write_summary_file(summary, &Summary::failed())?;
    Ok(true)
}

/// Write the summary of `report`, readable by everyone; as root, only into a folder nobody but root
/// can change. With the run's `mark`, the summary says how many of the serious findings are new.
/// The summary is written even when that cannot be determined; the error is then returned.
pub fn write_summary(path: &Path, report: &Report, mark: Option<&Path>) -> io::Result<()> {
    let mut summary = Summary::of(report);
    let compared = mark.map(|mark| compare_with_passed_on(mark, report));
    if let Some(Ok((critical, high))) = &compared {
        (summary.new_critical, summary.new_high) = (*critical, *high);
    }
    write_summary_file(path, &summary)?;
    match compared {
        Some(Err(e)) => Err(io::Error::other(format!(
            "written, with everything counted as new, because what is new could not be told: {e}"
        ))),
        _ => Ok(()),
    }
}

/// The summary at `path`, if it exists and is readable.
pub fn read_summary(path: &Path) -> Option<Summary> {
    let path = std::path::absolute(path).ok()?;
    serde_json::from_str(&SysRoot::live().read_string_max(&path, 64 * 1024).ok()?).ok()
}

/// "report-20261129-0312.json", the nightly service's report names.
fn is_nightly_report(name: &str) -> bool {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("report-")
        .and_then(|r| r.strip_suffix(".json"))
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(day, time)| digits(day, 8) && digits(time, 4))
}

/// How far ahead of the clock a report file's time may be before the clock it was written by is not
/// believed.
const FUTURE_SLACK: std::time::Duration = std::time::Duration::from_secs(300);

/// The nightly reports in a folder, oldest first: by when each file was written, not by the local time
/// in its name. A file written by a clock that was ahead (its time is still in the future) counts as
/// the oldest, so that it is neither shown as the newest nor kept for ever.
fn reports_in(folder: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = std::fs::read_dir(folder)?
        .filter_map(|e| e.ok())
        .filter(|e| e.file_name().to_str().is_some_and(is_nightly_report) && e.file_type().is_ok_and(|t| t.is_file()))
        .map(|e| e.path())
        .collect();
    let limit = std::time::SystemTime::now() + FUTURE_SLACK;
    let written = |p: &PathBuf| {
        let time = std::fs::metadata(p).and_then(|m| m.modified()).ok().filter(|t| *t <= limit);
        time.unwrap_or(std::time::UNIX_EPOCH)
    };
    found.sort_by_cached_key(|p| (written(p), p.clone()));
    Ok(found)
}

/// Remove all but the newest `keep` nightly reports in the folder of `report`. Nothing else is
/// touched, and as root nothing in a folder others can change. Returns how many were removed.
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

/// The newest nightly report in `folder`, ready to show.
pub fn latest_report(folder: &Path) -> Result<(PathBuf, Report), String> {
    let found = reports_in(folder).map_err(|e| match e.kind() {
        io::ErrorKind::PermissionDenied => format!("{} can only be read as root", folder.display()),
        _ => format!("{} could not be read: {e}", folder.display()),
    })?;
    let path =
        found.into_iter().next_back().ok_or_else(|| format!("there is no nightly report in {}", folder.display()))?;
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

/// Root's own alarm: a program an administrator puts here runs after a nightly run that found High
/// or Critical findings, or left no result. Unlike the desktop notification, nothing a user's
/// programs do can stop it.
pub const ALERT_PROGRAM: &str = crate::names::ALERT_PROGRAM;

/// How long the alert program may run (systemd gives the post-run step 90 seconds).
const ALERT_SECONDS: u64 = 60;

/// A summary older than this is not from the run that just ended (a run may take two hours).
const FRESH_HOURS: i64 = 3;

/// A line in the alert program that makes it run after every run, also a quiet one: for a dead
/// man's switch, which raises the alarm elsewhere when it stops hearing from this computer.
pub const ALWAYS_LINE: &str = "#scanner:always";

/// The arguments passed to the alert program.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertCall {
    /// `VERDICT CRITICAL HIGH MEDIUM LOW INFO`
    pub arguments: [String; 6],
    /// Passed in the environment as `NEW_CRITICAL` and `NEW_HIGH`.
    pub new_critical: usize,
    pub new_high: usize,
}

impl AlertCall {
    fn new(verdict: &str, counts: [usize; 5], new_critical: usize, new_high: usize) -> AlertCall {
        let [critical, high, medium, low, info] = counts.map(|n| n.to_string());
        AlertCall { arguments: [verdict.to_string(), critical, high, medium, low, info], new_critical, new_high }
    }
}

/// What to pass to the alert program after a run: the verdict "alarm", "attention" or "failed" (the
/// run left no result), and with `always` also "notice" or "ok". `None` when it should not run.
/// `unfinished` means the run's mark is still there.
pub fn alert_call(summary: Option<&Summary>, unfinished: bool, now: Timestamp, always: bool) -> Option<AlertCall> {
    match summary.filter(|s| s.is_of_this_run(now)) {
        Some(s) if !unfinished => (always || s.critical + s.high > 0 || s.incomplete).then(|| {
            AlertCall::new(&s.verdict, [s.critical, s.high, s.medium, s.low, s.info], s.new_critical, s.new_high)
        }),
        _ => Some(AlertCall::new("failed", [0; 5], 0, 0)),
    }
}

/// The alert program, ready to run.
struct AlertProgram {
    path: PathBuf,
    /// It contains the [`ALWAYS_LINE`].
    always: bool,
}

/// The alert program at `path`, if there is one. As root it must be changeable only by root.
fn alert_program(path: &Path) -> Result<Option<AlertProgram>, String> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        // a dangling link is a broken alarm, not a missing one
        Err(e) if e.kind() == io::ErrorKind::NotFound && std::fs::symlink_metadata(&path).is_err() => return Ok(None),
        Err(e) => return Err(format!("{} cannot be run: {e}", path.display())),
    };
    if crate::sys::is_root() {
        if let Some(why) = crate::trust::changeable_by_others(&path) {
            return Err(format!("{} was not run as root: {why}", path.display()));
        }
    }
    if !meta.is_file() || !crate::perms::executable(meta.permissions().mode()) {
        return Err(format!("{} is not an executable file (chmod 0700)", path.display()));
    }
    // the start of a script; a program that cannot be read has no such line
    let mut start = Vec::new();
    if let Ok(file) = crate::sys::find_file(&path).and_then(|found| crate::sys::read_found(&found)) {
        let _ = file.take(64 * 1024).read_to_end(&mut start);
    }
    let always = String::from_utf8_lossy(&start).lines().any(|line| line.trim() == ALWAYS_LINE);
    Ok(Some(AlertProgram { path, always }))
}

impl AlertProgram {
    fn run(&self, call: &AlertCall) -> Result<crate::external_tools::CmdOutput, String> {
        let args: Vec<&str> = call.arguments.iter().map(String::as_str).collect();
        let (critical, high) = (call.new_critical.to_string(), call.new_high.to_string());
        let env = [("NEW_CRITICAL", critical.as_str()), ("NEW_HIGH", high.as_str())];
        crate::external_tools::run_with_env(&self.path, &args, &env, ALERT_SECONDS).map_err(|e| e.to_string())
    }
}

/// The outcome of calling the alert program.
#[derive(Debug)]
pub enum Alert {
    /// There is no alert program.
    NotSetUp,
    /// There was nothing to alert about.
    Quiet,
    /// It ran and succeeded, with its output.
    Raised(String),
}

/// Run the alert program, if there is one and the run that just ended calls for it. As root it
/// must be changeable only by root. `summary` and `mark` are the run's files.
pub fn run_alert(program: &Path, summary: &Path, mark: &Path) -> Result<Alert, String> {
    let mark = std::path::absolute(mark).map_err(|e| e.to_string())?;
    let unfinished = std::fs::symlink_metadata(&mark).is_ok();
    let (summary, now) = (read_summary(summary), clock::now());
    // only a run with a result has anything to report
    let has_result = !unfinished && summary.as_ref().is_some_and(|s| s.is_of_this_run(now));
    let outcome = (|| {
        let Some(program) = alert_program(program)? else { return Ok(Alert::NotSetUp) };
        let Some(call) = alert_call(summary.as_ref(), unfinished, now, program.always) else { return Ok(Alert::Quiet) };
        let out = program.run(&call)?;
        if out.status == Some(0) {
            Ok(Alert::Raised(format!("{}{}", out.stdout, out.stderr)))
        } else {
            Err(format!("{} failed: {}", program.path.display(), out.reason()))
        }
    })();
    // what was reported becomes old from the next run; what could not be reported stays new
    if has_result && outcome.is_ok() {
        settle(&mark).map_err(|e| format!("what has been passed on could not be noted: {e}"))?;
    }
    outcome
}

/// Run the alert program once as a test, with the verdict "test" and made-up numbers, under the
/// same checks and time limit as after a nightly run. Returns its arguments and its output.
pub fn test_alert(program: &Path) -> Result<(AlertCall, crate::external_tools::CmdOutput), String> {
    let program = alert_program(program)?.ok_or_else(|| {
        format!(
            "there is no alert program at {}; an example is /usr/share/doc/scanner/examples/alert",
            program.display()
        )
    })?;
    let call = AlertCall::new("test", [1, 1, 0, 0, 0], 1, 1);
    let out = program.run(&call)?;
    Ok((call, out))
}

/// A notification for the user.
#[derive(Debug, Clone, PartialEq)]
pub struct Notice {
    /// A notification with the same key is shown only once.
    pub key: String,
    pub title: String,
    pub body: String,
    pub urgent: bool,
}

/// The notification, if any, the user should get for this summary. `uptime` is the time since boot
/// in seconds: right after boot, the missed nightly run is about to start.
pub fn notice(summary: &Summary, now: Timestamp, uptime: u64) -> Option<Notice> {
    let open = "Open Scanner to see the report.";
    if summary.verdict == FAILED {
        return Some(Notice {
            key: format!("failed {}", summary.time),
            title: "The nightly scan failed".into(),
            body: format!(
                "{}: the nightly scan did not finish, so nothing is known about this night. Check it with: systemctl status scanner-diff",
                summary.when()
            ),
            urgent: true,
        });
    }
    if summary.is_stale(now) && uptime > 3600 {
        return Some(Notice {
            key: format!("stale {}", summary.time),
            title: "The nightly scan has stopped".into(),
            body: format!(
                "No nightly scan has finished since {}. Check it with: systemctl status scanner-diff",
                summary.when()
            ),
            urgent: false,
        });
    }
    let serious = summary.critical + summary.high > 0;
    if !serious && !summary.previous_unfinished && !summary.incomplete {
        return None;
    }
    let title = if serious {
        format!("Nightly scan: {}{}", summary.counts(), if summary.incomplete { " (scan incomplete)" } else { "" })
    } else if summary.incomplete {
        "Nightly scan incomplete".into()
    } else {
        "A nightly scan did not finish".into()
    };
    let unfinished =
        if summary.previous_unfinished { "The nightly scan before the one of this time did not finish. " } else { "" };
    // hidden rules and findings are mentioned too, so a short list is not mistaken for everything
    let hidden = if summary.hidden_rules + summary.hidden_findings > 0 {
        format!("Your whitelist hides {} rule(s) and {} finding(s). ", summary.hidden_rules, summary.hidden_findings)
    } else {
        String::new()
    };
    // a persistent notification is used for a Critical finding not reported before
    Some(Notice {
        key: format!("result {}", summary.time),
        title,
        body: format!("{}. {unfinished}{hidden}{open}", summary.when()),
        urgent: summary.new_critical > 0,
    })
}

/// Notify the user on this desktop about the summary at `path`, once per result, with
/// `notify-send`. `told` records what was shown. Runs as the user and needs no privileges. Returns
/// what was shown; an error only when something should have been shown and could not be.
pub fn notify(path: &Path, told: &Path) -> Result<Option<Notice>, String> {
    let Some(summary) = read_summary(path) else { return Ok(None) };
    let uptime =
        std::fs::read_to_string("/proc/uptime").ok().and_then(|t| t.split('.').next()?.parse().ok()).unwrap_or(0);
    let Some(notice) = notice(&summary, clock::now(), uptime) else { return Ok(None) };
    if std::fs::read_to_string(told).is_ok_and(|t| t.lines().any(|l| l == notice.key)) {
        return Ok(None);
    }
    let program = crate::external_tools::find_binary("notify-send")
        .ok_or("notify-send is not installed (package libnotify-bin)")?;
    let urgency = if notice.urgent { "critical" } else { "normal" };
    let args = [
        "--app-name=Scanner",
        "--icon=scanner",
        "--urgency",
        urgency,
        "--",
        notice.title.as_str(),
        notice.body.as_str(),
    ];
    crate::external_tools::run_checked(&program, &args, 20)
        .map_err(|why| format!("the notification could not be shown: {why}"))?;
    // recorded only now, so a notification that failed is tried again
    if let Some(folder) = told.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    let _ = std::fs::write(told, format!("{}\n", notice.key));
    Ok(Some(notice))
}
