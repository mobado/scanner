//! The root helper. The window runs as the logged-in user; only this narrow helper runs as root
//! (see docs/privilege-separation.md).
//!
//! It has two modes. Each is started by its own wrapper, allowed by its own polkit action, and
//! asks for an administrator password every time (`auth_admin`, nothing is cached):
//!
//! * **read** (`/usr/libexec/scanner/scan-helper-read`, `org.scanner.helper.scan`): `scan` and
//!   `nightly-report`. They change nothing on the system; a scan keeps its report as
//!   `/var/lib/scanner/last-scan.json` (see below).
//! * **change** (`/usr/libexec/scanner/scan-helper-change`, `org.scanner.helper.change`): one
//!   small change to the whitelist at a time. This changes what the scanner hides, also in the
//!   nightly scan. Baselines are not saved here: the nightly scan maintains the automatic one, and
//!   other baselines are saved as root in a terminal (`--baseline-save`). A root function that
//!   nothing calls only adds to what a compromised window could make the helper do.
//!
//! The window may be compromised: Debian lets a program attach to the same user's other processes
//! (`kernel.yama.ptrace_scope = 0`), so malware running as the user can change what the window
//! sends. Therefore a request never contains the whole whitelist: the helper reads the whitelist
//! itself, makes the one change the request names, and writes it. One password typed for one
//! change can hide one thing, never silence every rule at once. To edit the file freely, edit it
//! as root in a terminal.
//!
//! A wrapper runs `/usr/bin/scanner --scan-helper=read` (or `=change`), ignoring the caller's
//! arguments. The helper reads one JSON request from stdin, refuses it unless it belongs to its
//! mode, validates it, carries it out, logs it to the journal (identifier `scanner-helper`, with
//! the caller's user id from pkexec), writes one JSON reply to stdout and exits. It opens no
//! window and reads nothing else from the caller's environment.
//!
//! Both modes run in the sandbox of the nightly service (see [`enter_sandbox`]), where the system is
//! read-only except what each mode writes, on purpose, and nothing else:
//!
//! * both modes: one line per request to the journal (through `logger`);
//! * read: Lynis, when the scan asks for it, gets a private folder in `/run` for its log and report,
//!   removed after the run (see [`crate::external_tools`]); the scan never writes a baseline or
//!   anything in `/var/log`. It keeps its report as `/var/lib/scanner/last-scan.json` (root only,
//!   replaced by each scan), so that an approval can be checked against what root itself found;
//! * change: the whitelist, its backup (`.bak`) and the record of offered defaults
//!   (`.defaults.json`), in `/etc/scanner`, as described at [`save_whitelist`].
//!
//! A request is a wish, not a fact: the window may be compromised (see above), so what it says
//! about a finding is checked against a report that root wrote. An `approve-finding` is carried out
//! only for a finding that the last scan through the helper, or the last nightly report, holds with
//! the same rule, title, subjects and level (see [`check_approval`]): a request cannot approve in
//! advance what was never found, such as `/etc/cron.d/evil` under a Critical rule. A
//! `trust-listen-process` likewise needs an unknown listener of that very program in such a report
//! (see [`check_trust`]); trusting a name such as `python3` in advance would hide every listener of
//! it. Hiding a whole rule (`hide-rule`) is the one change that is "in advance" by nature: it is
//! guarded by the password and, for a rule that can be High or Critical, by the typed id, and it is
//! shown in every report afterwards (`Hidden::serious_rules`) and by the next nightly
//! `CFG-WHITELIST-CHANGED`.
//!
//! The requests, each validated before anything runs; anything else is refused:
//!
//! * `scan`: modules and tools from the fixed lists, the deep process scan on or off, and a
//!   baseline to compare with by name: `baseline` for the automatic one, any other name for a
//!   saved one in `/var/lib/scanner/saved/`;
//! * `nightly-report`: the newest nightly report;
//! * `approve-finding` (rule, title, severity and subjects) and `unapprove-finding` (rule and
//!   title); `hide-rule` and `show-rule` (a rule id listed in `docs/CHECKS.md`; hiding a rule
//!   that can be High or Critical needs `confirm_rule_id` equal to it); `trust-listen-process`
//!   and `untrust-listen-process` (a program name); `show-finding` (a finding hidden by key) and
//!   `show-everything` (show everything hidden again). Each makes that one change to
//!   `/etc/scanner/whitelist.toml`, writes the whole file, and keeps the old file as `.bak`.

use crate::config::Config;
use crate::report::Report;
use crate::{ModuleId, ScanOptions, Severity, SysRoot};
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// pkexec at Debian's fixed path. Never looked up in PATH.
pub const PKEXEC: &str = "/usr/bin/pkexec";
/// The maximum request size.
pub const MOST_REQUEST: usize = 2 * 1024 * 1024;
/// The maximum reply size the window reads.
pub const MOST_REPLY: usize = 128 * 1024 * 1024;
/// How long the window waits for a reply (a full scan with every tool can take a while).
pub const TIME_LIMIT: Duration = Duration::from_secs(45 * 60);
/// How long the helper itself works, less than the window's wait. It is root's and the window may
/// not signal it, so the window cannot stop it: when the time is up the helper stops its tools and
/// answers with an error by itself.
pub const HELPER_LIMIT: Duration = Duration::from_secs(40 * 60);
/// What of the helper's time is kept for the modules; the tools share the rest.
const TIME_FOR_MODULES: Duration = Duration::from_secs(5 * 60);

/// The most seconds one tool may run in a scan of the helper with this many tools, so that all of
/// them together fit in the helper's time (but at least a minute each).
pub fn tool_time_cap(tools: usize) -> u64 {
    ((HELPER_LIMIT - TIME_FOR_MODULES).as_secs() / tools.max(1) as u64).max(60)
}
/// The name of the automatic baseline in a scan request.
pub const AUTOMATIC: &str = "baseline";
/// The journal identifier of the helper's log lines.
pub const JOURNAL_ID: &str = "scanner-helper";

/// What a helper started by one wrapper may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Look, change nothing on the system: `scan` (which keeps its report for checking approvals
    /// against), `nightly-report`.
    Read,
    /// Change what the scanner hides: one change to the whitelist at a time.
    Change,
}

impl Mode {
    /// `read` or `change`, as in `--scan-helper=read`.
    pub fn parse(word: &str) -> Option<Mode> {
        match word {
            "read" => Some(Mode::Read),
            "change" => Some(Mode::Change),
            _ => None,
        }
    }

    pub fn word(self) -> &'static str {
        match self {
            Mode::Read => "read",
            Mode::Change => "change",
        }
    }

    /// The wrapper that pkexec starts for this mode.
    pub fn wrapper(self) -> &'static str {
        match self {
            Mode::Read => "/usr/libexec/scanner/scan-helper-read",
            Mode::Change => "/usr/libexec/scanner/scan-helper-change",
        }
    }

    /// The polkit action that allows this mode.
    pub fn action(self) -> &'static str {
        match self {
            Mode::Read => "org.scanner.helper.scan",
            Mode::Change => "org.scanner.helper.change",
        }
    }
}

/// One request from the window to the helper.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Scan {
        /// Module ids (`net_proc`, `persistence`...); an empty list is refused.
        modules: Vec<String>,
        /// External tools (`debsums`, `lynis`).
        #[serde(default)]
        tools: Vec<String>,
        #[serde(default)]
        deep_pid_scan: bool,
        /// `baseline` for the automatic baseline, or a saved one by name. When absent, the automatic
        /// one, as the nightly scan uses.
        #[serde(default)]
        baseline: Option<String>,
    },
    NightlyReport {},
    /// Approve one finding as it is now ("Hide this finding").
    ApproveFinding {
        rule: String,
        title: String,
        severity: Severity,
        #[serde(default)]
        subjects: Vec<String>,
    },
    /// Remove the approvals of one finding.
    UnapproveFinding {
        rule: String,
        title: String,
    },
    /// Hide every finding of one rule. A rule that can be High or Critical (docs/CHECKS.md) needs
    /// `confirm_rule_id` equal to it: the id the user typed in the window.
    HideRule {
        rule: String,
        #[serde(default)]
        confirm_rule_id: Option<String>,
    },
    /// Show the findings of one hidden rule again.
    ShowRule {
        rule: String,
    },
    /// Trust the listening ports of one program installed under /usr.
    TrustListenProcess {
        name: String,
    },
    UntrustListenProcess {
        name: String,
    },
    /// Show a finding hidden by key ("RULE|title") again.
    ShowFinding {
        key: String,
    },
    /// Show everything the user hid again; the defaults stay.
    ShowEverything {},
    /// Say that the change the nightly watch reported (`CFG-WHITELIST-CHANGED` or
    /// `CFG-BASELINE-CHANGED`) is known: the same as `scanner --acknowledge-watch`.
    AcknowledgeWatch {
        /// `CFG-WHITELIST-CHANGED` or `CFG-BASELINE-CHANGED`.
        rule: String,
        /// The SHA-256 the finding carried, of the file that was shown.
        sha256: String,
    },
}

impl Request {
    /// The mode of the helper that may carry it out.
    pub fn mode(&self) -> Mode {
        match self {
            Request::Scan { .. } | Request::NightlyReport {} => Mode::Read,
            _ => Mode::Change,
        }
    }

    /// Its name in the request (`hide-rule`).
    pub fn name(&self) -> &'static str {
        match self {
            Request::Scan { .. } => "scan",
            Request::NightlyReport {} => "nightly-report",
            Request::ApproveFinding { .. } => "approve-finding",
            Request::UnapproveFinding { .. } => "unapprove-finding",
            Request::HideRule { .. } => "hide-rule",
            Request::ShowRule { .. } => "show-rule",
            Request::TrustListenProcess { .. } => "trust-listen-process",
            Request::UntrustListenProcess { .. } => "untrust-listen-process",
            Request::ShowFinding { .. } => "show-finding",
            Request::ShowEverything {} => "show-everything",
            Request::AcknowledgeWatch { .. } => "acknowledge-watch",
        }
    }
}

/// The helper's reply.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Box<Report>>,
    /// Path of a saved file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<String>,
    /// The line written to the journal (also kept here for tests).
    #[serde(skip)]
    pub logged: Option<String>,
}

impl Reply {
    fn refused(why: impl Into<String>) -> Reply {
        Reply { ok: false, error: Some(why.into()), ..Reply::default() }
    }
}

/// Where the helper reads and writes: the real paths as root, a temporary folder in tests.
#[derive(Debug, Clone)]
pub struct Places {
    pub root: SysRoot,
    pub whitelist: PathBuf,
    /// /var/lib/scanner; the automatic baseline is `baseline.json` in it.
    pub baselines: PathBuf,
    pub reports: PathBuf,
    /// The report of the last scan through the helper, which approvals are checked against.
    pub last_scan: PathBuf,
    /// The folder of the lock that serialises whitelist changes (root's, mode 0700).
    pub lock_dir: PathBuf,
    /// Send log lines to the journal (off in tests).
    pub journal: bool,
}

impl Places {
    pub fn system() -> Places {
        Places {
            root: SysRoot::live(),
            whitelist: PathBuf::from(crate::config::SYSTEM_WHITELIST),
            baselines: PathBuf::from("/var/lib/scanner"),
            reports: PathBuf::from(crate::nightly::REPORT_DIR),
            last_scan: PathBuf::from("/var/lib/scanner/last-scan.json"),
            lock_dir: PathBuf::from(WHITELIST_LOCK_DIR),
            journal: true,
        }
    }

    /// The automatic baseline, which the nightly scan compares with.
    pub fn automatic_baseline(&self) -> PathBuf {
        self.baselines.join("baseline.json")
    }

    /// The folder of saved baselines.
    pub fn saved(&self) -> PathBuf {
        self.baselines.join("saved")
    }

    fn saved_baseline(&self, name: &str) -> PathBuf {
        self.saved().join(format!("{name}.json"))
    }
}

/// A baseline name: `[a-z0-9-]{1,40}`, so it can never be a path.
pub fn valid_name(name: &str) -> bool {
    (1..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Parse a request: exactly one JSON object, of a reasonable size.
pub fn parse_request(bytes: &[u8]) -> Result<Request, String> {
    if bytes.len() > MOST_REQUEST {
        return Err("the request is too large".into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|e| format!("not a request the helper takes: {e}"))?;
    check(&request)?;
    Ok(request)
}

/// Validate every value of a request before anything is done.
pub fn check(request: &Request) -> Result<(), String> {
    let bad_name = "a baseline is named with a-z, 0-9 and - (at most 40), never a path";
    match request {
        Request::Scan { modules, tools, baseline, .. } => {
            if modules.is_empty() && tools.is_empty() {
                return Err("a scan needs at least one module or tool".into());
            }
            for m in modules {
                m.parse::<ModuleId>().map_err(|_| format!("there is no module called {m:?}"))?;
            }
            // the same name twice would run the same thing twice, as root
            let mut named = std::collections::BTreeSet::new();
            for m in modules {
                if !named.insert(m.as_str()) {
                    return Err(format!("the module {m:?} is named twice"));
                }
            }
            named.clear();
            for t in tools {
                t.parse::<crate::external_tools::Tool>().map_err(|_| format!("there is no tool called {t:?}"))?;
                if !named.insert(t.as_str()) {
                    return Err(format!("the tool {t:?} is named twice"));
                }
            }
            if baseline.as_deref().is_some_and(|name| !valid_name(name)) {
                return Err(bad_name.into());
            }
            Ok(())
        }
        Request::NightlyReport {} | Request::ShowEverything {} => Ok(()),
        Request::AcknowledgeWatch { rule, sha256 } => {
            if rule != crate::watch::WHITELIST_CHANGED && rule != crate::watch::BASELINE_CHANGED {
                return Err("only CFG-WHITELIST-CHANGED and CFG-BASELINE-CHANGED can be acknowledged".into());
            }
            // a SHA-256 as hex, or "none" for a baseline that is not there
            if !(sha256 == "none" || sha256.len() == 64 && sha256.bytes().all(|b| b.is_ascii_hexdigit())) {
                return Err("the hash of what was shown is 64 hex digits".into());
            }
            Ok(())
        }
        Request::ApproveFinding { rule, title, subjects, .. } => {
            hideable_rule(rule)?;
            plain_text("the title", title, 500)?;
            if subjects.len() > MOST_SUBJECTS {
                return Err(format!("a finding is about at most {MOST_SUBJECTS} things"));
            }
            subjects.iter().try_for_each(|s| plain_text("a subject", s, 2000))
        }
        Request::UnapproveFinding { rule, title } => {
            rule_shaped(rule)?;
            plain_text("the title", title, 500)
        }
        Request::HideRule { rule, confirm_rule_id } => {
            hideable_rule(rule)?;
            if crate::rules::can_be_serious(rule) && confirm_rule_id.as_deref() != Some(rule.as_str()) {
                return Err(format!("{rule} can be High or Critical: hiding it needs confirm_rule_id equal to the rule's id, as the person typed it"));
            }
            Ok(())
        }
        Request::ShowRule { rule } => rule_shaped(rule),
        Request::TrustListenProcess { name } | Request::UntrustListenProcess { name } => {
            if (1..=64).contains(&name.chars().count())
                && name.chars().all(|c| c.is_alphanumeric() || "._+-:@".contains(c))
            {
                Ok(())
            } else {
                Err("a program is named with letters, digits and . _ + - : @ (at most 64)".into())
            }
        }
        Request::ShowFinding { key } => {
            plain_text("the finding", key, 1000)?;
            if key.contains('|') {
                Ok(())
            } else {
                Err("a finding hidden by name is RULE|title".into())
            }
        }
    }
}

/// The maximum number of subjects in one approval.
pub const MOST_SUBJECTS: usize = 200;

/// Text of at most `most` characters, without control characters.
fn plain_text(what: &str, text: &str, most: usize) -> Result<(), String> {
    if text.is_empty() || text.chars().count() > most || text.chars().any(char::is_control) {
        Err(format!("{what} must be 1 to {most} characters without control characters"))
    } else {
        Ok(())
    }
}

/// Something shaped like a rule id, such as `PERS-CRON-CMD`.
fn rule_shaped(rule: &str) -> Result<(), String> {
    let ok = (3..=60).contains(&rule.len())
        && rule.contains('-')
        && rule.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-')
        && !rule.starts_with('-')
        && !rule.ends_with('-');
    if ok {
        Ok(())
    } else {
        Err("a rule id is written like PERS-CRON-CMD".into())
    }
}

/// A rule listed in docs/CHECKS.md that the whitelist may hide.
fn hideable_rule(rule: &str) -> Result<(), String> {
    rule_shaped(rule)?;
    if !crate::rules::known(rule) {
        return Err(format!("{rule} is not a rule docs/CHECKS.md lists"));
    }
    if !crate::rules::can_be_hidden(rule) {
        return Err(format!("{rule} reports changes to the whitelist or baseline and cannot be hidden"));
    }
    Ok(())
}

/// Carry out a request if it belongs to `mode` and passes validation. `caller` is the user id from
/// pkexec (`PKEXEC_UID`), used for the log only.
pub fn handle(request: &Request, mode: Mode, caller: Option<u32>, places: &Places) -> Reply {
    let mut reply = if request.mode() != mode {
        Reply::refused(format!(
            "the {} helper does not take {}: it belongs to the {} helper",
            mode.word(),
            request.name(),
            request.mode().word()
        ))
    } else if let Err(why) = check(request) {
        Reply::refused(why)
    } else {
        perform(request, places)
    };
    let who = caller.map(|uid| uid.to_string()).unwrap_or_else(|| "unknown".into());
    let outcome = match (&reply.ok, &reply.error) {
        (true, _) => "done".to_string(),
        (false, Some(why)) => format!("refused: {why}"),
        (false, None) => "refused".to_string(),
    };
    let mut line = format!("request={} mode={} caller_uid={who} {outcome}", request.name(), mode.word());
    if let Some(extra) = &reply.logged {
        line.push_str("; ");
        line.push_str(extra);
    }
    let line = crate::display::line(&crate::modules::common::clip(&line, 4000));
    if places.journal {
        journal(&line);
    }
    reply.logged = Some(line);
    reply
}

fn perform(request: &Request, places: &Places) -> Reply {
    match request {
        Request::Scan { modules, tools, deep_pid_scan, baseline } => {
            let cfg = match load_whitelist(places) {
                Ok(mut cfg) => {
                    // all the tools together within the helper's time
                    cfg.external_tool_timeout_secs = cfg.external_tool_timeout_secs.min(tool_time_cap(tools.len()));
                    cfg
                }
                Err(why) => return Reply::refused(why),
            };
            let compare = match baseline.as_deref() {
                Some(AUTOMATIC) => Some(places.automatic_baseline()),
                Some(name) => Some(places.saved_baseline(name)),
                // none named: the automatic baseline if there is one, as the nightly scan compares
                None => Some(places.automatic_baseline()).filter(|p| p.is_file()),
            };
            if let Some(path) = &compare {
                if !path.is_file() {
                    return Reply::refused(format!("there is no baseline {}", path.display()));
                }
            }
            let opts = ScanOptions {
                modules: modules.iter().filter_map(|m| m.parse().ok()).collect(),
                tools: tools.iter().filter_map(|t| t.parse().ok()).collect(),
                deep_pid_scan: *deep_pid_scan,
                watch_wallet_secs: None,
                baseline_compare: compare,
                baseline_sha256: None,
                min_severity: Severity::Info,
            };
            // never saves the automatic baseline; only the nightly scan does
            let report = crate::scan::run_scan_auto(&places.root, &cfg, &opts, crate::scan::Upkeep::Off, &|_| {});
            // kept for checking approvals against; a scan that cannot be kept is still a scan
            let kept = serde_json::to_vec(&report)
                .map_err(|e| e.to_string())
                .and_then(|json| {
                    let folder = places.last_scan.parent().ok_or("no folder")?;
                    // a folder made here is private, as the one the automatic baseline lives in
                    if !folder.exists() {
                        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
                        std::fs::DirBuilder::new()
                            .recursive(true)
                            .mode(0o700)
                            .create(folder)
                            .map_err(|e| e.to_string())?;
                        std::fs::set_permissions(folder, std::fs::Permissions::from_mode(0o700))
                            .map_err(|e| e.to_string())?;
                    }
                    replace_file(&places.last_scan, &json, 0o600).map_err(|e| e.to_string())
                })
                .err()
                .map(|why| format!("the report was not kept for checking approvals: {why}"));
            Reply { ok: true, report: Some(Box::new(report)), logged: kept, ..Reply::default() }
        }
        Request::NightlyReport {} => match crate::nightly::latest_report(&places.reports) {
            Ok((_, report)) => Reply { ok: true, report: Some(Box::new(report)), ..Reply::default() },
            Err(why) => Reply::refused(why),
        },
        Request::AcknowledgeWatch { rule, sha256 } => {
            let _lock = match lock_whitelist(places) {
                Ok(lock) => lock,
                Err(why) => return Reply::refused(why),
            };
            // the file is read once, under the lock, and only if it is what was shown
            match crate::watch::acknowledge_shown(&watched_for(places), rule, sha256) {
                Ok(()) => Reply {
                    ok: true,
                    logged: Some(format!("acknowledged {rule} (the file with SHA-256 {sha256})")),
                    ..Reply::default()
                },
                Err(why) => Reply::refused(why),
            }
        }
        change => {
            // one change at a time: a second helper waits until this one has written its change,
            // and then reads the whitelist with it
            let _lock = match lock_whitelist(places) {
                Ok(lock) => lock,
                Err(why) => return Reply::refused(why),
            };
            // the whitelist as it is on disk, read here, never sent by the window
            let before = match load_whitelist(places) {
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            // an approval is for a finding that root's own report holds, and trusting a program for an
            // unknown listener of it that one holds
            match change {
                Request::ApproveFinding { rule, title, severity, subjects } => {
                    if let Err(why) = check_approval(places, rule, title, *severity, subjects) {
                        return Reply::refused(why);
                    }
                }
                Request::TrustListenProcess { name } => {
                    if let Err(why) = check_trust(places, name) {
                        return Reply::refused(why);
                    }
                }
                _ => {}
            }
            let mut after = before.clone();
            apply(change, &mut after);
            let text_before = std::fs::read_to_string(&places.whitelist).ok();
            match save_whitelist(places, &after) {
                Ok(path) => {
                    let changes = crate::config::whitelist_changes(&before, &after);
                    let list =
                        |items: &[String]| if items.is_empty() { "nothing".to_string() } else { items.join(", ") };
                    let logged = format!(
                        "hidden now: {}; shown again: {}",
                        list(&changes.hidden_now),
                        list(&changes.shown_again)
                    );
                    // the nightly watch is told, so that this change is not taken for someone else's
                    let text_after = std::fs::read_to_string(&places.whitelist).unwrap_or_default();
                    let followed = crate::watch::follow_helper_change(
                        &watched_for(places),
                        text_before.as_deref(),
                        &text_after,
                        &format!("{}: {logged}", change.name()),
                        hides_something_serious(change, &before),
                    );
                    let logged = match followed {
                        Ok(_) => logged,
                        Err(e) => format!("{logged} (the nightly watch was not told: {e})"),
                    };
                    Reply {
                        ok: true,
                        saved: Some(path.display().to_string()),
                        logged: Some(logged),
                        ..Reply::default()
                    }
                }
                Err(why) => Reply::refused(why),
            }
        }
    }
}

/// How old a report may be and still vouch for a finding.
const MOST_REPORT_AGE_DAYS: i64 = 30;

/// A report root wrote, read for checking a request: as root only if nobody else could have written
/// it, at most [`MOST_REPORT_AGE_DAYS`] old, with its texts as the window shows them.
fn root_report(path: &Path) -> Result<crate::report::Report, String> {
    if crate::sys::is_root() {
        if let Some(why) = crate::trust::changeable_by_others(path) {
            return Err(format!("{} was not opened: {why}", path.display()));
        }
    }
    let text = SysRoot::live()
        .read_string_max(path, crate::sys::LARGE_READ)
        .map_err(|e| format!("{} could not be read: {e}", path.display()))?;
    let report: crate::report::Report =
        serde_json::from_str(&text).map_err(|e| format!("{} is not a report: {e}", path.display()))?;
    recent(&report).map_err(|why| format!("{} {why}", path.display()))?;
    Ok(report.shown())
}

/// How far ahead of this computer's clock a report's time may be.
const FUTURE_SLACK_SECS: i64 = 300;

/// Is a report recent enough to vouch for a finding? `Err` says why not.
fn recent(report: &crate::report::Report) -> Result<(), String> {
    let made = crate::clock::parse_stamp(&report.generated_at).ok_or("does not say when it was made")?;
    let since = crate::clock::now().duration_since(made).as_secs();
    // a report dated ahead of the clock never gets old: it cannot be believed (a few minutes of
    // difference between clocks are allowed)
    if since < -FUTURE_SLACK_SECS {
        return Err("is dated in the future".to_string());
    }
    let age = since / 86_400;
    if age > MOST_REPORT_AGE_DAYS {
        return Err(format!("is {age} days old"));
    }
    Ok(())
}

/// The reports root wrote that can vouch for a request (the last scan through the helper, the last
/// nightly report; each recent), with why the others cannot.
fn vouching_reports(places: &Places) -> (Vec<(&'static str, crate::report::Report)>, Vec<String>) {
    let mut reports = Vec::new();
    let mut unusable = Vec::new();
    for (name, read) in [
        ("the last scan as administrator", root_report(&places.last_scan)),
        (
            "the last nightly report",
            crate::nightly::latest_report(&places.reports)
                .and_then(|(path, r)| recent(&r).map(|_| r).map_err(|why| format!("{} {why}", path.display()))),
        ),
    ] {
        match read {
            Ok(report) => reports.push((name, report)),
            Err(why) => unusable.push(format!("{name}: {why}")),
        }
    }
    (reports, unusable)
}

/// Why a request was not vouched for: no usable report, or none of them holds what it names.
fn not_vouched(
    reports: &[(&'static str, crate::report::Report)],
    unusable: &[String],
    what: &str,
    then: &str,
) -> String {
    if reports.is_empty() {
        format!(
            "no report that root wrote can vouch for this ({}). Scan as administrator first, then {then}",
            unusable.join("; ")
        )
    } else {
        let held = reports.iter().map(|(name, _)| *name).collect::<Vec<_>>().join(" and ");
        format!("{what} is not in {held}, so it was not done: only what root's own report holds can be. Scan as administrator again, then {then}")
    }
}

/// May this approval be carried out? Only if the last scan through the helper, or the last nightly
/// report, holds a finding with this rule, title and level and exactly these subjects. The
/// whitelist is the user's to change, but not to change in advance of a finding: a request for a
/// finding that no report of root's holds is refused, however plausible it reads.
pub fn check_approval(
    places: &Places,
    rule: &str,
    title: &str,
    severity: Severity,
    subjects: &[String],
) -> Result<(), String> {
    use std::collections::BTreeSet;
    let (reports, unusable) = vouching_reports(places);
    let wanted: BTreeSet<&String> = subjects.iter().collect();
    for (_, report) in &reports {
        for f in &report.findings {
            let level = f.severity == severity || f.lowered_from == Some(severity) || f.approved_as == Some(severity);
            if f.rule == rule && f.title == title && level && f.subjects.iter().collect::<BTreeSet<_>>() == wanted {
                return Ok(());
            }
        }
    }
    Err(not_vouched(
        &reports,
        &unusable,
        &format!("{rule} \"{}\" with these subjects and this level", crate::modules::common::clip(title, 120)),
        "hide it",
    ))
}

/// May this program be trusted for its listening ports? Only if the last scan through the helper, or
/// the last nightly report, holds an unknown listener of exactly that program: trusting a name that
/// nothing listens under is trusting it in advance, and trusting `python3` hides every listener of
/// every Python program.
/// Does this finding say that `name` is the file name of a program under `/usr` that listens? Read
/// from the finding's own fields (`program`, `program_path`), never from its title: a program in a
/// home folder called `python3` must not be an excuse to trust every Python program under `/usr`, and
/// a name with parentheses must not read as another. A report made before findings had these fields
/// vouches for nothing: the person is told to scan again.
pub fn is_installed_program(f: &crate::finding::Finding, name: &str) -> bool {
    let (Some(program), Some(path)) = (&f.program, &f.program_path) else { return false };
    program == name
        && path.starts_with("/usr/")
        && !path.split('/').any(|part| part == ".." || part == ".")
        && path.rsplit('/').next() == Some(name)
}

pub fn check_trust(places: &Places, name: &str) -> Result<(), String> {
    let (reports, unusable) = vouching_reports(places);
    let held = reports
        .iter()
        .flat_map(|(_, report)| report.findings.iter())
        .any(|f| f.rule == "NET-LISTEN-UNKNOWN" && is_installed_program(f, name));
    if held {
        Ok(())
    } else {
        Err(not_vouched(&reports, &unusable, &format!("an unknown listener of {name}"), "trust it"))
    }
}

/// Make the one change a request names to `cfg` (also used by the window for a personal whitelist).
pub fn apply(request: &Request, cfg: &mut Config) {
    match request {
        Request::ApproveFinding { rule, title, severity, subjects } => {
            let finding =
                crate::finding::Finding::new(*severity, "window", rule.as_str(), title.as_str()).about(subjects);
            cfg.approve(&finding);
        }
        Request::UnapproveFinding { rule, title } => {
            cfg.approved_findings.retain(|a| !(a.rule == *rule && a.title == *title))
        }
        Request::HideRule { rule, .. } => {
            if !cfg.ignore_rules.contains(rule) {
                cfg.ignore_rules.push(rule.clone());
            }
        }
        Request::ShowRule { rule } => {
            cfg.show_rule_again(rule);
        }
        Request::TrustListenProcess { name } => {
            if !cfg.allowed_listen_processes.contains(name) {
                cfg.allowed_listen_processes.push(name.clone());
            }
        }
        Request::UntrustListenProcess { name } => {
            cfg.untrust_process(name);
        }
        Request::ShowFinding { key } => {
            cfg.show_finding_again(key);
        }
        Request::ShowEverything {} => cfg.show_everything_again(),
        Request::Scan { .. } | Request::NightlyReport {} | Request::AcknowledgeWatch { .. } => {}
    }
}

/// What the nightly watch compares with, as the helper sees it: the whitelist and the automatic
/// baseline of these places, and the nightly run's copies of them.
pub fn watched_for(places: &Places) -> crate::watch::Watched {
    crate::watch::Watched {
        whitelist: places.whitelist.clone(),
        whitelist_copy: places.baselines.join("whitelist-last-night.toml"),
        baseline: places.automatic_baseline(),
        baseline_record: places.baselines.join("baseline-last-night.sha256"),
        guard: if places.journal { crate::watch::root_only } else { |_| None },
    }
}

/// Write one line to the journal as `scanner-helper`.
fn journal(line: &str) {
    let Ok(mut logger) = crate::external_tools::trusted_command("/usr/bin/logger") else { return };
    let _ = logger
        .args(["--id", "-t", JOURNAL_ID, "-p", "authpriv.notice", "--"])
        .arg(line)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

/// The system whitelist, if there is one that only root can change.
fn load_whitelist(places: &Places) -> Result<Config, String> {
    if !places.whitelist.exists() {
        return Ok(Config::default());
    }
    crate::config::load_whitelist(&places.whitelist).map_err(|e| e.to_string())
}

/// The folder of the whitelist, created if needed, but only where root alone can change every
/// folder on the path: checked before anything is created.
fn whitelist_folder(places: &Places) -> Result<&Path, String> {
    let path = &places.whitelist;
    let folder = path.parent().ok_or("the whitelist has no folder")?;
    let refuse = |uid: u32| format!("{} was not written: user id {uid} can change the folder it is in", path.display());
    if let Some(user) = crate::saving::writer(path).map_err(|e| e.to_string())? {
        return Err(refuse(user.uid));
    }
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    // and again now that it exists
    if let Some(user) = crate::saving::writer(path).map_err(|e| e.to_string())? {
        return Err(refuse(user.uid));
    }
    Ok(folder)
}

/// The folder of the whitelist lock: made by root, mode 0700, in /run (cleared at every boot).
pub const WHITELIST_LOCK_DIR: &str = "/run/scanner";

/// How long a change waits for another one to finish.
const LOCK_WAIT: std::time::Duration = std::time::Duration::from_secs(10);

/// Hold an exclusive lock on `whitelist.lock` in `dir` until the returned handle is dropped, so that
/// two changes made at the same time are both kept, one after the other. The lock is a file of its
/// own in a folder only its owner can enter (the whitelist's folder is not used: a lock there could
/// be held by anyone who may read it, to keep every change waiting). A folder or file that is not
/// the owner's alone is refused. A busy lock is tried again for ten seconds, then it is an error.
pub fn lock_whitelist_in(dir: &Path) -> Result<std::fs::File, String> {
    lock_whitelist_waiting(dir, LOCK_WAIT)
}

/// [`lock_whitelist_in`] with the time to wait given (the tests do not wait ten seconds).
pub fn lock_whitelist_waiting(dir: &Path, wait: std::time::Duration) -> Result<std::fs::File, String> {
    use rustix::fs::{FlockOperation, Mode as FileMode, OFlags};
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let shown = dir.join("whitelist.lock");
    let me = rustix::process::geteuid().as_raw();
    match std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir) {
        Ok(()) => {}
        Err(e) => return Err(format!("{}: {e}", dir.display())),
    }
    // the folder must be ours and closed to others, whatever was there before
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.is_dir() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a folder of user id {me} alone (mode 0700): the whitelist was not changed",
            dir.display()
        ));
    }
    let handle = rustix::fs::open(
        &shown,
        OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        FileMode::from_raw_mode(0o600),
    )
    .map_err(|e| format!("{}: {e}", shown.display()))?;
    let file = std::fs::File::from(handle);
    let meta = file.metadata().map_err(|e| format!("{}: {e}", shown.display()))?;
    if !meta.is_file() || meta.uid() != me || meta.mode() & 0o077 != 0 {
        return Err(format!(
            "{} is not a file of user id {me} alone (mode 0600): the whitelist was not changed",
            shown.display()
        ));
    }
    let started = std::time::Instant::now();
    loop {
        match rustix::fs::flock(&file, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => return Ok(file),
            Err(e) if e == rustix::io::Errno::WOULDBLOCK => {
                if started.elapsed() >= wait {
                    return Err(format!(
                        "another change to the whitelist did not finish within {} s ({}): try again",
                        wait.as_secs(),
                        shown.display()
                    ));
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(format!("{}: {e}", shown.display())),
        }
    }
}

fn lock_whitelist(places: &Places) -> Result<std::fs::File, String> {
    // the whitelist's own folder must be one that only root can change, as before
    whitelist_folder(places)?;
    lock_whitelist_in(&places.lock_dir)
}

/// Write `data` to `path` whole (see [`crate::saving::atomic_write`]), with exactly this mode.
fn replace_file(path: &Path, data: &[u8], mode: u32) -> std::io::Result<()> {
    crate::saving::atomic_write(path, data, crate::saving::FileMode::Exactly(mode))
}

/// Flush a folder's entries to disk.
fn sync_folder(folder: &Path) -> std::io::Result<()> {
    crate::saving::sync_folder(folder)
}

/// Write the whole whitelist, as one transaction as far as a file system allows:
///
/// 1. the new whitelist is written next to it (`.toml.new`) and flushed;
/// 2. the record of offered defaults is replaced (it only grows, so an old whitelist with a newer
///    record is offered nothing it already had; the opposite would offer removed defaults again);
/// 3. the old whitelist is copied to `.bak` the same way;
/// 4. the new whitelist is renamed over the old one and the folder flushed.
///
/// A failure before step 4 leaves the whitelist as it was, and says so; only step 4 changes it.
/// Refused when others could change the folder.
pub fn save_whitelist(places: &Places, cfg: &Config) -> Result<PathBuf, String> {
    let unchanged = |why: String| format!("the whitelist was not changed: {why}");
    let path = &places.whitelist;
    // the file as it is: comments, layout and keys the scanner does not know are kept
    let existing = std::fs::read_to_string(path).ok();
    let header = "# Whitelist for scanner (Debian 13 \"Trixie\"). Changed one entry at a time by the window's\n# administrator helper; edit it freely as root in a terminal.\n";
    let text = crate::config_update::edited_whitelist(existing.as_deref(), cfg, header)
        .map_err(|e| unchanged(e.to_string()))?;
    let folder = whitelist_folder(places).map_err(unchanged)?;
    let new = path.with_extension("toml.new");
    let written = crate::saving::write_new_file(&new, text.as_bytes(), 0o644);
    let fail = |why: String| {
        let _ = std::fs::remove_file(&new);
        unchanged(why)
    };
    written.map_err(|e| fail(format!("{}: {e}", new.display())))?;
    // the record of offered defaults, as the window and --update-config maintain it
    let record = crate::config_update::record_path(path);
    let offered = crate::config_update::record_text().map_err(|e| fail(e.to_string()))?;
    replace_file(&record, offered.as_bytes(), 0o644).map_err(|e| fail(format!("{}: {e}", record.display())))?;
    if let Ok(old) = std::fs::read(path) {
        let backup = path.with_extension("toml.bak");
        replace_file(&backup, &old, 0o644).map_err(|e| fail(format!("{}: {e}", backup.display())))?;
    }
    std::fs::rename(&new, path).map_err(|e| fail(format!("{}: {e}", path.display())))?;
    // renamed: the whitelist has changed, whatever flushing the folder says
    if let Err(e) = sync_folder(folder) {
        return Err(format!(
            "the whitelist was changed, but {} could not be flushed to disk ({e}): after a power cut it may be the old one again",
            folder.display()
        ));
    }
    Ok(path.clone())
}

/// The caller's user id from pkexec (`PKEXEC_UID`): pkexec's own variable, the only one the helper
/// reads, and only for the log.
fn caller() -> Option<u32> {
    std::env::var("PKEXEC_UID").ok().filter(|v| (1..=10).contains(&v.len())).and_then(|v| v.parse().ok())
}

/// Set when the helper has begun to write its reply.
static ANSWERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Does this change hide something that can be High or Critical: the approval of a finding of that
/// level, a rule that can find such things turned off (that was not turned off before), or a program
/// trusted for all its listening ports? Such a change is told as High by the next nightly scan, and
/// not only as Info (`CFG-WHITELIST-WINDOW-SERIOUS`).
pub fn hides_something_serious(change: &Request, before: &Config) -> bool {
    match change {
        Request::ApproveFinding { severity, .. } => *severity >= crate::finding::Severity::High,
        Request::HideRule { rule, .. } => {
            crate::rules::can_be_serious(rule) && !before.ignore_rules.iter().any(|r| r == rule)
        }
        Request::TrustListenProcess { name } => !before.trusted_by_you().iter().any(|t| t == name),
        _ => false,
    }
}

/// What the helper does when its sandbox cannot be made. The change helper refuses: it writes the
/// whitelist, which decides what the scanner and the nightly scan report, and it does not do that
/// unprotected; the person is told what to fix, and can edit the whitelist as root in a terminal.
/// The scan helper goes on without (a scan is worth having, and changes nothing), and says so in the
/// notes of its report, in the journal and in the window.
pub fn without_sandbox_reply(mode: Mode, why: &str) -> Option<Reply> {
    (mode == Mode::Change).then(|| {
        Reply::refused(format!(
            "the helper's sandbox could not be made ({why}), so the whitelist was not changed. The sandbox needs systemd running and /usr/bin/systemd-run; or edit /etc/scanner/whitelist.toml as root in a terminal"
        ))
    })
}

/// Does this control-group listing (`/proc/self/cgroup`) say that the process is in the transient
/// service that [`enter_sandbox`] starts (`scanner-helper-<pid>.service`)? Only systemd puts a
/// process in a service, and no process can move itself into another's: an environment variable, which
/// anyone who starts the helper by other means can set, says nothing.
pub fn cgroup_is_sandbox(listing: &str) -> bool {
    listing.lines().any(|line| {
        let path = line.rsplit(':').next().unwrap_or("");
        path.split('/').any(|part| {
            part.strip_prefix("scanner-helper-")
                .and_then(|rest| rest.strip_suffix(".service"))
                .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
        })
    })
}

/// Is this process inside the helper's sandbox (the service that [`enter_sandbox`] made)?
pub fn in_sandbox() -> bool {
    std::fs::read_to_string("/proc/self/cgroup").is_ok_and(|text| cgroup_is_sandbox(&text))
}

/// The sandbox of the helper: the properties of the nightly service (`packaging/scanner-diff.service`)
/// for what it may touch, and nothing writable beyond what the mode writes on purpose. Read: the
/// scanner's state folder (`/var/lib/scanner`, for the report it keeps). Change: also `/etc/scanner`
/// (the whitelist, its backup and its record of offered defaults), and the lock in `/run/scanner`.
/// Each is started as a transient service by `systemd-run`, which is how the nightly one is run.
pub fn sandbox_properties(mode: Mode) -> Vec<String> {
    let mut properties: Vec<String> = [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "PrivateTmp=no",
        "NoNewPrivileges=yes",
        "ProtectKernelTunables=yes",
        "ProtectKernelModules=yes",
        "ProtectKernelLogs=yes",
        "ProtectControlGroups=yes",
        "ProtectClock=yes",
        "ProtectHostname=yes",
        "RestrictRealtime=yes",
        "RestrictSUIDSGID=yes",
        "LockPersonality=yes",
        "MemoryDenyWriteExecute=yes",
        "SystemCallArchitectures=native",
        "CapabilityBoundingSet=CAP_DAC_READ_SEARCH CAP_DAC_OVERRIDE CAP_SYS_PTRACE CAP_NET_ADMIN CAP_SETUID CAP_SETGID",
        "AmbientCapabilities=",
        "UMask=0077",
        "MemoryMax=2G",
        // systemd makes these (root only) and keeps them writable
        "StateDirectory=scanner",
        "StateDirectoryMode=0700",
        "RuntimeDirectory=scanner",
        "RuntimeDirectoryMode=0700",
        "RuntimeDirectoryPreserve=yes",
    ]
    .iter()
    .map(|p| p.to_string())
    .collect();
    match mode {
        // `journalctl --verify` and Lynis make their temporary files here
        Mode::Read => properties.push("ReadWritePaths=-/tmp -/var/tmp".into()),
        // `-`: a folder that is not there does not make the sandbox fail (the helper would then have
        // run without it); systemd makes /etc/scanner before the service starts
        Mode::Change => properties.extend([
            "ConfigurationDirectory=scanner".to_string(),
            "ConfigurationDirectoryMode=0755".to_string(),
            "ReadWritePaths=-/etc/scanner".to_string(),
        ]),
    }
    properties
}

/// The arguments of `systemd-run` that run `scanner --scan-helper=<mode>` inside the sandbox, the
/// request and the reply going through it (`--pipe`). `probe` runs `/usr/bin/true` instead, to see
/// whether the sandbox can be made at all.
pub fn sandbox_arguments(mode: Mode, caller: Option<u32>, probe: bool) -> Vec<String> {
    let mut args: Vec<String> = ["--pipe", "--wait", "--quiet", "--collect", "--description=scanner helper"]
        .iter()
        .map(|a| a.to_string())
        .collect();
    for property in sandbox_properties(mode) {
        args.push(format!("--property={property}"));
    }
    if let Some(uid) = caller {
        args.push(format!("--setenv=PKEXEC_UID={uid}"));
    }
    args.push("--".into());
    if probe {
        args.push("/usr/bin/true".into());
    } else {
        args.extend(["/usr/bin/scanner".to_string(), format!("--scan-helper={}", mode.word())]);
    }
    args
}

/// What came of trying to run the helper in its sandbox.
#[derive(Debug, PartialEq, Eq)]
pub enum Sandbox {
    /// This process is the one inside it.
    Inside,
    /// The helper ran in the sandbox and ended with this code: nothing more to do here.
    Ran(u8),
    /// No sandbox could be made (the reason): the helper goes on as it is, and says so.
    Unavailable(String),
}

/// Run the helper of `mode` in its sandbox, if there is one to be had: `systemd-run` and a running
/// systemd, and a probe that shows that the properties are accepted. Called first, before the
/// request is read, so that nothing of the request is handled outside it.
pub fn enter_sandbox(mode: Mode, caller: Option<u32>) -> Sandbox {
    if in_sandbox() {
        return Sandbox::Inside;
    }
    if !Path::new("/run/systemd/system").is_dir() {
        return Sandbox::Unavailable("systemd is not running".into());
    }
    let Ok(mut probe) = crate::external_tools::trusted_command("/usr/bin/systemd-run") else {
        return Sandbox::Unavailable(
            "systemd-run is not installed, or can be changed by someone other than root".into(),
        );
    };
    let probed = probe
        .args(sandbox_arguments(mode, caller, true))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output();
    match probed {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let said = String::from_utf8_lossy(&out.stderr);
            let first = said.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("it failed");
            return Sandbox::Unavailable(format!("systemd-run could not make it: {}", crate::display::line(first)));
        }
        Err(e) => return Sandbox::Unavailable(format!("systemd-run could not be started: {e}")),
    }
    let Ok(mut run) = crate::external_tools::trusted_command("/usr/bin/systemd-run") else {
        return Sandbox::Unavailable("systemd-run is not installed".into());
    };
    // the request on this process's stdin goes to the sandboxed helper, and its reply comes back;
    // the service has a name of its own, so that it can be stopped when the window is gone
    let unit = sandbox_unit(std::process::id());
    let mut args = sandbox_arguments(mode, caller, false);
    args.insert(0, format!("--unit={unit}"));
    let child = match run.args(args).spawn() {
        Ok(child) => child,
        Err(e) => return Sandbox::Unavailable(format!("systemd-run could not be started: {e}")),
    };
    let parent = rustix::process::getppid();
    let code = follow_helper(
        child,
        &|| rustix::process::getppid() != parent,
        &|| {
            // the whole service goes: the scan and everything it started (debsums, Lynis ...)
            if let Ok(mut stop) = crate::external_tools::trusted_command("/usr/bin/systemctl") {
                let _ = stop
                    .args(["stop", &format!("{unit}.service")])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        },
        HELPER_LIMIT + Duration::from_secs(60),
    );
    if code == WINDOW_GONE {
        journal("stopped: the window that asked has gone");
    }
    Sandbox::Ran(code)
}

/// The name of the transient service the sandboxed helper of this process runs as.
pub fn sandbox_unit(pid: u32) -> String {
    format!("scanner-helper-{pid}")
}

/// What [`follow_helper`] returns when it stopped the helper because the window was gone.
pub const WINDOW_GONE: u8 = 2;

/// Wait for the sandboxed helper (`systemd-run`, the child) to end, and its exit code. Every half
/// second it looks whether the window that started this process is gone (`window_gone`): then
/// `stop` is called (it stops the transient service and everything in it), the child is stopped
/// and [`WINDOW_GONE`] is the answer. Inside the sandbox the parent is systemd, which never
/// changes, so only this outer process can see it. `limit` is a last resort: the helper stops
/// itself after [`HELPER_LIMIT`] (its own clock), and this is a little later.
pub fn follow_helper(
    mut child: std::process::Child,
    window_gone: &dyn Fn() -> bool,
    stop: &dyn Fn(),
    limit: Duration,
) -> u8 {
    let started = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(1),
            Ok(None) => {}
            Err(_) => return 1,
        }
        let gone = window_gone();
        if gone || started.elapsed() > limit {
            stop();
            let _ = child.kill();
            let _ = child.wait();
            return if gone { WINDOW_GONE } else { 1 };
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Why this helper does not run in its sandbox, when it does not; said in the journal and in the
/// notes of a report it makes.
static WITHOUT_SANDBOX: std::sync::OnceLock<String> = std::sync::OnceLock::new();

/// `scanner --scan-helper=read|change`: only as root (through pkexec), with the request on a pipe,
/// never typed in a terminal. Returns the exit code.
pub fn serve_stdio(mode: Mode) -> u8 {
    let mut out = std::io::stdout();
    let reply = if !rustix::process::getuid().is_root() {
        Reply::refused("the helper runs only as root, through pkexec")
    } else if std::io::stdin().is_terminal() {
        Reply::refused("the helper reads its request from the window, not from a terminal")
    } else {
        // inside the sandbox of the nightly service if there is one to be had; the request is read there
        match enter_sandbox(mode, caller()) {
            Sandbox::Ran(code) => return code,
            Sandbox::Inside => {}
            Sandbox::Unavailable(why) => {
                journal(&format!("mode={} runs without its sandbox: {}", mode.word(), crate::display::line(&why)));
                if let Some(refused) = without_sandbox_reply(mode, &why) {
                    let text = serde_json::to_string(&refused).unwrap_or_default();
                    let _ = writeln!(out, "{text}");
                    let _ = out.flush();
                    return 1;
                }
                let _ = WITHOUT_SANDBOX.set(why);
            }
        }
        // the clock starts before the request is read: a window that never sends it, or never
        // closes the pipe, must not leave a root process waiting for ever
        watchdog(&ANSWERED);
        let mut bytes = Vec::new();
        match std::io::stdin().take(MOST_REQUEST as u64 + 1).read_to_end(&mut bytes) {
            Ok(_) => match parse_request(&bytes) {
                Ok(request) => {
                    let mut reply = handle(&request, mode, caller(), &Places::system());
                    if let (Some(why), Some(report)) = (WITHOUT_SANDBOX.get(), reply.report.as_mut()) {
                        report.notes.push(format!("The administrator helper ran WITHOUT the sandbox of the nightly scan ({why}): this scan could write to the system. Install or start what is missing (systemd, systemd-run) to have it back."));
                    }
                    reply
                }
                Err(why) => {
                    journal(&format!(
                        "request=unreadable mode={} caller_uid={} refused: {}",
                        mode.word(),
                        caller().map(|u| u.to_string()).unwrap_or_else(|| "unknown".into()),
                        crate::display::line(&why)
                    ));
                    Reply::refused(why)
                }
            },
            Err(e) => Reply::refused(format!("the request could not be read: {e}")),
        }
    };
    // one of the two says the reply, never both: if the watchdog was first, it writes its own and
    // ends the process, and this thread waits for that
    if !claim_the_reply(&ANSWERED) {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    let ok = reply.ok;
    let text = serde_json::to_string(&reply)
        .unwrap_or_else(|_| r#"{"ok":false,"error":"the reply could not be written"}"#.into());
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
    if ok {
        0
    } else {
        1
    }
}

/// The programs the helper depends on: pkexec, both wrappers, and the scanner itself, which is what
/// the wrappers run as root (`exec /usr/bin/scanner ...`).
pub fn helper_programs() -> [&'static str; 4] {
    [PKEXEC, Mode::Read.wrapper(), Mode::Change.wrapper(), "/usr/bin/scanner"]
}

/// Is the helper installed: pkexec, both wrappers and the scanner, all files that only root can change?
pub fn available() -> bool {
    helper_programs()
        .iter()
        .all(|p| Path::new(p).is_file() && crate::trust::changeable_by_others(Path::new(p)).is_none())
}

/// Send a request to the helper of its mode through pkexec; the desktop's polkit agent asks for the
/// password. Blocks until the helper replies (at most [`TIME_LIMIT`]).
pub fn call(request: &Request) -> Result<Reply, String> {
    check(request)?;
    if !available() {
        return Err("pkexec or the scanner's helper is not installed (apt install pkexec polkitd)".into());
    }
    if let Some(why) = crate::trust::changeable_by_others(Path::new(PKEXEC)) {
        return Err(format!("pkexec is not run: {why}"));
    }
    // pkexec: checked just above (`changeable_by_others`), and it must be run by its own path
    #[allow(clippy::disallowed_methods)]
    let mut command = Command::new(PKEXEC);
    command.arg(request.mode().wrapper());
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    exchange(command, body, TIME_LIMIT)
}

/// Run `command`, give it `body` on its standard input and read its reply, for at most `limit`.
/// The request is written by a thread of its own while the reply and the error output are read,
/// so a helper that does not read its input (it has stopped, or it answers without waiting for
/// the request) cannot hold the window in a write that never ends: the time limit holds either way.
pub fn exchange(mut command: Command, body: Vec<u8>, limit: Duration) -> Result<Reply, String> {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pkexec could not be started: {e}"))?;
    // the thread ends when the whole request is written or the helper's end of the pipe is closed;
    // it is not waited for after the time is up
    let sender = child.stdin.take().map(|mut input| {
        std::thread::spawn(move || input.write_all(&body).and_then(|()| input.flush()).map_err(|e| e.to_string()))
    });
    let mut stdout = child.stdout.take().ok_or("no reply")?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        let _ = (&mut stdout).take(MOST_REPLY as u64 + 1).read_to_end(&mut bytes);
        bytes
    });
    let mut stderr = child.stderr.take().ok_or("no reply")?;
    let errors = std::thread::spawn(move || {
        let mut text = String::new();
        let _ = (&mut stderr).take(64 * 1024).read_to_string(&mut text);
        text
    });
    let started = Instant::now();
    let status = wait_until(&mut child, started, limit)?;
    let bytes = reader.join().unwrap_or_default();
    let said = errors.join().unwrap_or_default();
    // the helper has ended, so the pipe is closed and the sender is done; one that is not (something
    // else holds the pipe open) is left to end by itself
    let sent = match sender {
        Some(t) if t.is_finished() => t.join().unwrap_or_else(|_| Err("the sending stopped".into())),
        _ => Ok(()),
    };
    match status.code() {
        // pkexec's own exit codes: not allowed, or the dialog was closed
        Some(126) => {
            return Err(
                "not allowed: the administrator password was not given, or this account is not an administrator".into(),
            )
        }
        Some(127) => {
            return Err(format!("no administrator password could be asked for (no polkit agent?){}", last_line(&said)))
        }
        _ => {}
    }
    if bytes.len() > MOST_REPLY {
        return Err("the helper's reply is too large".into());
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| match &sent {
        Err(e) => format!("the request could not be sent: {e}{}", last_line(&said)),
        Ok(()) => format!("the helper gave no reply{}", last_line(&said)),
    })?;
    match (reply.ok, &reply.error) {
        (true, _) => Ok(reply),
        (false, Some(why)) => Err(why.clone()),
        (false, None) => Err("the helper refused".into()),
    }
}

/// Wait for the helper to end, at most until `limit` has passed since `started`. The helper is
/// root's: a user's process may not signal it (`kill` fails with EPERM), so it is not waited for
/// either after the time is up, or the window would hang until the helper is done. The helper
/// stops itself at [`HELPER_LIMIT`], before this.
fn wait_until(
    child: &mut std::process::Child,
    started: Instant,
    limit: Duration,
) -> Result<std::process::ExitStatus, String> {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return Ok(status),
            Ok(None) if started.elapsed() > limit => {
                // best effort; the answer, if one still comes, is not read
                let _ = child.kill();
                return Err("the helper did not answer in time".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    }
}

/// The helper's own clock: when [`HELPER_LIMIT`] has passed, it stops its tools, says so and
/// ends; the same when the process that started it has gone (the window was closed or crashed),
/// since nobody is left to answer.
/// Claim the right to write the reply (`true` for the first caller only): the watchdog and the main
/// thread both may, at the time limit, and a reply written by both, or cut by `exit`, is no reply.
pub fn claim_the_reply(flag: &std::sync::atomic::AtomicBool) -> bool {
    !flag.swap(true, std::sync::atomic::Ordering::SeqCst)
}

fn watchdog(answered: &'static std::sync::atomic::AtomicBool) {
    use std::sync::atomic::Ordering;
    let parent = rustix::process::getppid();
    let started = Instant::now();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_secs(1));
        if answered.load(Ordering::SeqCst) {
            return;
        }
        let orphaned = rustix::process::getppid() != parent;
        if !orphaned && started.elapsed() < HELPER_LIMIT {
            continue;
        }
        // the reply is the watchdog's only if the main thread has not begun on its own
        if !claim_the_reply(answered) {
            return;
        }
        crate::offspring::stop_all();
        journal(&format!(
            "stopped: {}",
            if orphaned { "the window that asked has gone" } else { "its time of 40 minutes was up" }
        ));
        if !orphaned {
            let _ = writeln!(
                std::io::stdout(),
                r#"{{"ok":false,"error":"the helper stopped its tools and itself after 40 minutes"}}"#
            );
            let _ = std::io::stdout().flush();
        }
        std::process::exit(1);
    });
}

fn last_line(text: &str) -> String {
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| format!(" ({})", crate::display::line(l.trim())))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_report_dated_in_the_future_does_not_vouch() {
        let mut report = crate::report::Report::default();
        let at = |secs: i64| {
            let now = crate::clock::now();
            crate::clock::local(
                now.checked_add(jiff::SignedDuration::from_secs(secs)).unwrap_or(now),
                crate::clock::STAMP,
            )
        };
        report.generated_at = at(0);
        assert!(super::recent(&report).is_ok());
        report.generated_at = at(86_400 * 30);
        assert!(super::recent(&report).is_err_and(|why| why.contains("future")));
        report.generated_at = at(-60 * 86_400);
        assert!(super::recent(&report).is_err_and(|why| why.contains("days old")));
    }

    use super::*;

    #[test]
    fn the_window_does_not_wait_for_a_helper_it_cannot_stop() {
        // a child that runs for a long time, and a limit that has passed: the answer is an error at
        // once, and nothing waits for the child to end
        #[allow(clippy::disallowed_methods)] // a test starts a child of its own
        let mut child = Command::new("sleep").arg("30").spawn().expect("start");
        let began = Instant::now();
        let answer = wait_until(&mut child, Instant::now() - Duration::from_secs(10), Duration::from_secs(1));
        assert_eq!(answer.unwrap_err(), "the helper did not answer in time");
        assert!(began.elapsed() < Duration::from_secs(5), "it waited");
        let _ = child.kill();
        let _ = child.wait();
    }
}
