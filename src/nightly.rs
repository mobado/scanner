//! The nightly scan and how its result reaches a person.
//!
//! * A **mark** is kept while a run scans and removed once its report is written. A mark that is
//!   still there at the next run means that one did not finish: it was stopped by its time limit,
//!   crashed, or the computer went down.
//! * The full report is root's alone. A **summary** that everyone may read holds the time, the
//!   verdict and how many findings there are of each severity: no names, paths or details.
//! * The window shows the summary, and [`notice`] says when a person should be told: High or
//!   Critical findings, a run that did not finish, or no finished run for days. That
//!   notification is a convenience: it runs as the person, so their programs can stop it.
//! * Root's own alarm ([`run_alert`]) is out of their reach.
//! * Old reports are removed, the newest kept.

use crate::clock;
use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::report::{Report, VerdictLevel};
use crate::sys::{SysRoot, LARGE_READ};
use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Read, Write};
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
    /// How many of the Critical findings are new since the last run that was passed on.
    #[serde(default)]
    pub new_critical: usize,
    /// How many of the High findings are.
    #[serde(default)]
    pub new_high: usize,
    /// Rules your whitelist switches off as a whole.
    #[serde(default)]
    pub hidden_rules: usize,
    /// Single findings your whitelist hides or approved.
    #[serde(default)]
    pub hidden_findings: usize,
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
            time: clock::local(clock::now(), clock::ISO),
            verdict: verdict.into(),
            critical: s.critical,
            high: s.high,
            medium: s.medium,
            low: s.low,
            info: s.info,
            previous_unfinished: report.has_rule("INT-SCAN-UNFINISHED"),
            // with nothing to compare with, all of it is new
            new_critical: s.critical,
            new_high: s.high,
            hidden_rules: report.hidden.rules,
            hidden_findings: report.hidden.findings,
        }
    }

    fn finished(&self) -> Option<Timestamp> {
        clock::parse_iso(&self.time).map(|(t, _)| t)
    }

    /// "29 Nov 03:12"
    pub fn when(&self) -> String {
        self.finished().map(|t| clock::local(t, "%-d %b %H:%M")).unwrap_or_else(|| "at an unknown time".into())
    }

    /// Is this the summary of a run that has just ended?
    fn is_of_this_run(&self, now: Timestamp) -> bool {
        self.finished().is_some_and(|t| now.duration_since(t).as_hours() < FRESH_HOURS)
    }

    /// Has no run finished for days?
    pub fn is_stale(&self, now: Timestamp) -> bool {
        self.finished().is_some_and(|t| now.duration_since(t).as_hours() / 24 >= STALE_DAYS)
    }

    /// "1 Critical, 2 High (1 new)", or what else there is to say about the findings.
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
        if self.previous_unfinished {
            line.push_str(" · the one before it did not finish");
        }
        if self.is_stale(now) {
            line.push_str(" · no nightly scan has finished since");
        }
        line
    }
}

/// The serious findings already passed on, beside the run's mark (a folder of root's).
const KNOWN: &str = "known-findings";

/// Those of the run just made, until it has been passed on.
const PENDING: &str = "pending-findings";

/// How often something a High or Critical finding is about was there.
#[derive(Debug, Serialize, Deserialize)]
struct Seen {
    critical: bool,
    /// "RULE#subject" for each subject of a finding; "RULE|title" for one without subjects.
    finding: String,
    count: usize,
}

/// What a finding is told apart by from one night to the next.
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

/// (new Critical, new High) findings of `report` compared with what was there `before`: a
/// finding is new when the same rule did not have one of its subjects then (without subjects:
/// when there was no finding of its rule and title). A High finding that was Critical before is
/// not news; a Critical one that was High is.
fn new_since(before: &[Seen], report: &Report) -> (usize, usize) {
    // what was there, each time it was there, to be matched once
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
            // what cannot be told from other things is new every time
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
    // the Critical ones first: what is left of them may stand for a finding that became High
    let critical = count(Severity::Critical);
    (critical, count(Severity::High))
}

/// Compare the run's serious findings with those last passed on, and keep them until
/// [`settle`] says that these have been too.
fn compare_with_passed_on(mark: &Path, report: &Report) -> io::Result<(usize, usize)> {
    let folder = std::path::absolute(mark)?;
    let folder = folder.parent().ok_or_else(|| io::Error::other("the mark lies in no folder"))?;
    let now = serious(report);
    let pending = folder.join(PENDING);
    if crate::saving::writer(&pending)?.is_some() {
        return Err(io::Error::new(io::ErrorKind::PermissionDenied, "others can change the folder of the mark"));
    }
    // kept first: also after a list that cannot be read, this run's takes its place
    crate::saving::save(&pending, serde_json::to_string(&now).map_err(io::Error::other)?.as_bytes())?;
    let before: Vec<Seen> = match SysRoot::live().read_string_max(folder.join(KNOWN), LARGE_READ) {
        Ok(text) => serde_json::from_str(&text).map_err(io::Error::other)?,
        Err(e) if e.is_not_found() => Vec::new(),
        Err(e) => return Err(io::Error::other(e.to_string())),
    };
    Ok(new_since(&before, report))
}

/// The last run's findings have been passed on: from now they are old.
fn settle(mark: &Path) -> io::Result<()> {
    let Some(folder) = mark.parent() else { return Ok(()) };
    match std::fs::rename(folder.join(PENDING), folder.join(KNOWN)) {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Write the summary of `report` so that everyone can read it. Only into a folder nobody but root
/// can change, when the scanner is root. With the run's `mark`, the summary says how many of the
/// serious findings are new; the summary is written also when that cannot be told, which is then
/// the error.
pub fn write_summary(path: &Path, report: &Report, mark: Option<&Path>) -> io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let mut summary = Summary::of(report);
    let compared = mark.map(|mark| compare_with_passed_on(mark, report));
    if let Some(Ok((critical, high))) = &compared {
        (summary.new_critical, summary.new_high) = (*critical, *high);
    }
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
    let text = serde_json::to_string(&summary).map_err(io::Error::other)?;
    // complete at once, also for a reader that looks right now
    let new = path.with_extension("new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new)?;
    file.write_all(text.as_bytes())?;
    file.write_all(b"\n")?;
    // whatever the service's umask is
    open_to_read(&new, 0o644)?;
    std::fs::rename(&new, &path)?;
    match compared {
        Some(Err(e)) => Err(io::Error::other(format!(
            "written, with everything counted as new, because what is new could not be told: {e}"
        ))),
        _ => Ok(()),
    }
}

/// The summary at `path`, if there is a readable one.
pub fn read_summary(path: &Path) -> Option<Summary> {
    let path = std::path::absolute(path).ok()?;
    serde_json::from_str(&SysRoot::live().read_string_max(&path, 64 * 1024).ok()?).ok()
}

/// "report-20261129-0312.json", as the nightly service names them.
fn is_nightly_report(name: &str) -> bool {
    let digits = |s: &str, n: usize| s.len() == n && s.bytes().all(|b| b.is_ascii_digit());
    name.strip_prefix("report-")
        .and_then(|r| r.strip_suffix(".json"))
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(day, time)| digits(day, 8) && digits(time, 4))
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

/// Root's own alarm: a program an administrator puts here is run after a nightly run that found
/// High or Critical findings, or that left no result. Unlike the desktop notification, nothing a
/// user's programs can do stops it.
pub const ALERT_PROGRAM: &str = "/etc/scanner/alert";

/// How long the alert program may take (systemd gives the step after a run 90 seconds).
const ALERT_SECONDS: u64 = 60;

/// A summary older than this is not of the run that just ended (a run may take two hours).
const FRESH_HOURS: i64 = 3;

/// A line of the alert program's own that has it run after every run, also a quiet one: for a
/// dead man's switch, which raises the alarm elsewhere when it stops hearing from this computer.
pub const ALWAYS_LINE: &str = "#scanner:always";

/// What the alert program is told.
#[derive(Debug, Clone, PartialEq)]
pub struct AlertCall {
    /// `VERDICT CRITICAL HIGH MEDIUM LOW INFO`
    pub arguments: [String; 6],
    /// In the environment as `NEW_CRITICAL` and `NEW_HIGH`.
    pub new_critical: usize,
    pub new_high: usize,
}

impl AlertCall {
    fn new(verdict: &str, counts: [usize; 5], new_critical: usize, new_high: usize) -> AlertCall {
        let [critical, high, medium, low, info] = counts.map(|n| n.to_string());
        AlertCall { arguments: [verdict.to_string(), critical, high, medium, low, info], new_critical, new_high }
    }
}

/// What to tell the alert program after a run: the verdict "alarm", "attention" or "failed" (the
/// run left no result), with `always` also "notice" or "ok". `None` when it is not to be run.
/// `unfinished` says that the run's mark is still there.
pub fn alert_call(summary: Option<&Summary>, unfinished: bool, now: Timestamp, always: bool) -> Option<AlertCall> {
    match summary.filter(|s| s.is_of_this_run(now)) {
        Some(s) if !unfinished => (always || s.critical + s.high > 0).then(|| {
            AlertCall::new(&s.verdict, [s.critical, s.high, s.medium, s.low, s.info], s.new_critical, s.new_high)
        }),
        _ => Some(AlertCall::new("failed", [0; 5], 0, 0)),
    }
}

/// The alert program, ready to be run.
struct AlertProgram {
    path: PathBuf,
    /// It has the [`ALWAYS_LINE`].
    always: bool,
}

/// The program at `path`, if there is one. As root it has to be one that only root can change.
fn alert_program(path: &Path) -> Result<Option<AlertProgram>, String> {
    use std::os::unix::fs::PermissionsExt;
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    let meta = match std::fs::metadata(&path) {
        Ok(meta) => meta,
        // a link that leads nowhere is a broken alarm, not a missing one
        Err(e) if e.kind() == io::ErrorKind::NotFound && std::fs::symlink_metadata(&path).is_err() => return Ok(None),
        Err(e) => return Err(format!("{} cannot be run: {e}", path.display())),
    };
    if crate::sys::is_root() {
        if let Some(why) = crate::trust::changeable_by_others(&path) {
            return Err(format!("{} was not run as root: {why}", path.display()));
        }
    }
    if !meta.is_file() || meta.permissions().mode() & 0o111 == 0 {
        return Err(format!("{} is not an executable file (chmod 0700)", path.display()));
    }
    // a script's first part; a program that cannot be read has no such line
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

/// What became of a call to the alert program.
#[derive(Debug)]
pub enum Alert {
    /// There is no alert program.
    NotSetUp,
    /// There was nothing to raise the alarm about.
    Quiet,
    /// It ran and succeeded: what it wrote.
    Raised(String),
}

/// Run the alert program, if there is one and the run that just ended calls for it. As root it
/// has to be a program that only root can change. `summary` and `mark` are the files of the run.
pub fn run_alert(program: &Path, summary: &Path, mark: &Path) -> Result<Alert, String> {
    let mark = std::path::absolute(mark).map_err(|e| e.to_string())?;
    let unfinished = std::fs::symlink_metadata(&mark).is_ok();
    let (summary, now) = (read_summary(summary), clock::now());
    // only a run with a result has anything to pass on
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
    // what has been passed on is old from the next run; what could not be stays new until it is
    if has_result && outcome.is_ok() {
        settle(&mark).map_err(|e| format!("what has been passed on could not be noted: {e}"))?;
    }
    outcome
}

/// Run the alert program once as a try, with the verdict "test" and made-up numbers, under the
/// same checks and time limit as after a nightly run. Gives what it was told and what it did.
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
pub fn notice(summary: &Summary, now: Timestamp, uptime: u64) -> Option<Notice> {
    let open = "Open Scanner to see the report.";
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
    if !serious && !summary.previous_unfinished {
        return None;
    }
    let title =
        if serious { format!("Nightly scan: {}", summary.counts()) } else { "A nightly scan did not finish".into() };
    let unfinished =
        if summary.previous_unfinished { "The nightly scan before the one of this time did not finish. " } else { "" };
    // what is switched off is said too, so that a short list is not mistaken for all there is
    let hidden = if summary.hidden_rules + summary.hidden_findings > 0 {
        format!("Your whitelist hides {} rule(s) and {} finding(s). ", summary.hidden_rules, summary.hidden_findings)
    } else {
        String::new()
    };
    // a notification that insists is for a Critical finding not told before
    Some(Notice {
        key: format!("result {}", summary.time),
        title,
        body: format!("{}. {unfinished}{hidden}{open}", summary.when()),
        urgent: summary.new_critical > 0,
    })
}

/// Tell the person on this desktop about the summary at `path`, once for each result, with
/// `notify-send`. `told` remembers what was said. Runs as the person and needs no rights.
/// Gives what was shown; an error only when something should have been shown and could not.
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
    // only now: one that could not be shown is tried again
    if let Some(folder) = told.parent() {
        let _ = std::fs::create_dir_all(folder);
    }
    let _ = std::fs::write(told, format!("{}\n", notice.key));
    Ok(Some(notice))
}
