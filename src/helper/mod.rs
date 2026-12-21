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
//!   that can be High or Critical needs `confirm_rule_id` equal to it, which only guards against a
//!   mis-click: the password is bound to the change by the dialog's text, see [`describe`]); `trust-listen-process`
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

/// What a request does, in words that go into the password dialog (polkit's `$(command_line)`) and
/// that the helper checks the request against: the window passes this text to `pkexec` as the
/// argument of the wrapper, the dialog shows it, and the helper refuses a request on its standard
/// input whose own description is not exactly this text (`serve_stdio`). A window that changes
/// the request after the person has seen the dialog cannot change what the dialog said. The words are
/// the request's own (rule, title, program name), cleaned of control and direction characters
/// (`display::line`), and a hash of the whole request ends it, so that nothing that the words leave out
/// (the subjects of an approval, the rest of a long title) can be changed either.
pub fn describe(request: &Request) -> String {
    use sha2::{Digest, Sha256};
    let words = |text: &str| crate::display::clip(&crate::display::line(text), 90);
    let human = match request {
        Request::ApproveFinding { rule, title, severity, subjects } => {
            format!("Hide the finding \"{}\" ({rule}, {severity:?}, {} subject(s))", words(title), subjects.len())
        }
        Request::UnapproveFinding { rule, title } => format!("Stop hiding the finding \"{}\" ({rule})", words(title)),
        Request::HideRule { rule, .. } => format!(
            "Hide EVERY finding of the rule {}{}",
            words(rule),
            if crate::rules::can_be_serious(rule) { " (it can find something High or Critical)" } else { "" }
        ),
        Request::ShowRule { rule } => format!("Show the findings of the rule {} again", words(rule)),
        Request::TrustListenProcess { name } => format!("Trust ALL listening ports of the program {}", words(name)),
        Request::UntrustListenProcess { name } => format!("Stop trusting the listening ports of {}", words(name)),
        Request::ShowFinding { key } => format!("Show the finding {} again", words(key)),
        Request::ShowEverything {} => "Show everything that was hidden again".to_string(),
        Request::AcknowledgeWatch { rule, sha256 } => {
            format!(
                "Say that the change {} is known (file {})",
                words(rule),
                words(&sha256.chars().take(12).collect::<String>())
            )
        }
        Request::Scan { .. } => "Scan this computer".to_string(),
        Request::NightlyReport {} => "Read the last nightly report".to_string(),
    };
    let whole = serde_json::to_vec(request).unwrap_or_default();
    let digest: String = Sha256::digest(&whole).iter().take(6).map(|b| format!("{b:02x}")).collect();
    format!("{human} [{digest}]")
}

/// Is this request the one that the password dialog showed? A change must have exactly the description
/// that was passed to the wrapper; a look (a scan, the nightly report) shows a fixed text and is not
/// checked.
pub fn is_what_was_shown(mode: Mode, described: Option<&str>, request: &Request) -> bool {
    mode != Mode::Change || described == Some(describe(request).as_str())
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
            if key.contains('|') || key.contains('#') {
                Ok(())
            } else {
                Err("a finding hidden by name is RULE|title, or its stable key RULE#...".into())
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

/// A rule in the registry (by its exact id) that the whitelist may hide.
fn hideable_rule(rule: &str) -> Result<(), String> {
    rule_shaped(rule)?;
    if !crate::rules::known(rule) {
        return Err(format!(
            "{rule} is not a rule of the scanner (exactly as written: an id that only starts like one is not)"
        ));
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
                    // the scan before this one is kept, so that a scan of a few modules does not take
                    // away what a request is checked against for the others
                    keep_earlier_scan(&places.last_scan);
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
    REPORTS_READ.with(|n| n.set(n.get() + 1));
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

thread_local! {
    static REPORTS_READ: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many of the helper's saved reports this thread has read (for tests).
pub fn reports_read() -> usize {
    REPORTS_READ.with(std::cell::Cell::get)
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

/// The reports root wrote that can vouch for a request (the scans through the helper, the last nightly
/// report; each recent), read one at a time, the newest first: the answer is usually settled by the
/// last scan, and each report can be large.
struct Vouching {
    /// The helper's saved scans that are not read yet, the newest first.
    scans: std::collections::VecDeque<(&'static str, PathBuf)>,
    next_scan: Option<(&'static str, crate::report::Report)>,
    nightly: Option<(&'static str, crate::report::Report)>,
    nightly_unusable: Option<String>,
    /// Why some of them cannot vouch.
    unusable: Vec<String>,
    /// Those that have been read and looked at, the newest first.
    read: Vec<(&'static str, crate::report::Report)>,
}

impl Vouching {
    fn of(places: &Places) -> Vouching {
        let mut scans =
            std::collections::VecDeque::from([("the last scan as administrator", places.last_scan.clone())]);
        scans.extend(earlier_scans(&places.last_scan).into_iter().map(|p| ("an earlier scan as administrator", p)));
        let name = "the last nightly report";
        let (nightly, nightly_unusable) = match crate::nightly::latest_report(&places.reports)
            .and_then(|(path, r)| recent(&r).map(|_| r).map_err(|why| format!("{} {why}", path.display())))
        {
            Ok(report) => (Some((name, report)), None),
            Err(why) => (None, Some(format!("{name}: {why}"))),
        };
        Vouching { scans, next_scan: None, nightly, nightly_unusable, unusable: Vec::new(), read: Vec::new() }
    }

    /// Read and take the newest report that is left.
    fn next(&mut self) -> Option<(&'static str, crate::report::Report)> {
        while self.next_scan.is_none() {
            let Some((name, path)) = self.scans.pop_front() else { break };
            match root_report(&path) {
                Ok(report) => self.next_scan = Some((name, report)),
                // a missing earlier scan is nothing to say; the last one and the nightly report are
                Err(_) if name.starts_with("an earlier") => {}
                Err(why) => self.unusable.push(format!("{name}: {why}")),
            }
        }
        let made = |r: &Option<(&str, crate::report::Report)>| {
            r.as_ref().and_then(|(_, r)| crate::clock::parse_stamp(&r.generated_at))
        };
        let nightly_is_newer = self.next_scan.is_none() || made(&self.nightly) > made(&self.next_scan);
        let taken =
            if nightly_is_newer && self.nightly.is_some() { self.nightly.take() } else { self.next_scan.take() };
        if taken.is_none() {
            self.unusable.extend(self.nightly_unusable.take());
        }
        taken
    }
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
/// The folder that holds the scans before the last one.
fn earlier_folder(last_scan: &Path) -> PathBuf {
    last_scan.with_file_name("earlier-scans")
}

/// How many earlier scans are kept.
const EARLIER_SCANS: usize = 6;

/// The scans before the last one, newest first.
pub fn earlier_scans(last_scan: &Path) -> Vec<PathBuf> {
    let found: Vec<PathBuf> = std::fs::read_dir(earlier_folder(last_scan))
        .map(|entries| {
            entries.flatten().map(|e| e.path()).filter(|p| p.extension().is_some_and(|e| e == "json")).collect()
        })
        .unwrap_or_default();
    newest_first(found)
}

/// Order saved scans, newest first: by when the file was written (a file that is moved keeps it), and
/// among equal times by name, which `keep_earlier_scan` makes a fixed-width count that sorts as the
/// numbers do. Not by a name made of the local time, which repeats an hour when the summer time ends and
/// sorts `-1` before no suffix.
pub fn newest_first(mut found: Vec<PathBuf>) -> Vec<PathBuf> {
    let written = |p: &PathBuf| std::fs::metadata(p).and_then(|m| m.modified()).unwrap_or(std::time::UNIX_EPOCH);
    found.sort_by(|a, b| written(b).cmp(&written(a)).then_with(|| b.file_name().cmp(&a.file_name())));
    found
}

/// Before a new scan replaces the last one: move the last one among the earlier ones, and keep the
/// newest few. Failing to do so only means that there is less to check against.
fn keep_earlier_scan(last_scan: &Path) {
    if !last_scan.is_file() {
        return;
    }
    let folder = earlier_folder(last_scan);
    let made = {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(&folder).is_ok()
            && std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).is_ok()
    };
    if !made {
        return;
    }
    // the time in nanoseconds since 1970 (no time zone, no summer time), as a fixed-width number, and a
    // fixed-width count for a name that is taken: the names sort as the scans happened
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let mut n = 0u32;
    let mut target = folder.join(format!("{nanos:020}-{n:04}.json"));
    while target.exists() {
        n += 1;
        target = folder.join(format!("{nanos:020}-{n:04}.json"));
    }
    if std::fs::rename(last_scan, &target).is_err() {
        return;
    }
    for old in earlier_scans(last_scan).into_iter().skip(EARLIER_SCANS) {
        let _ = std::fs::remove_file(old);
    }
}

/// Is what a request names held by a report of root's, the newest first? A report that a newer one
/// of the same module has replaced does not vouch: if a newer scan covered the module of the finding
/// and no longer holds it, the finding is gone, and approving it would be approving in advance.
/// `Err(Some(why))` says that; `Err(None)` that no report holds it.
fn vouched(reports: &mut Vouching, holds: &dyn Fn(&crate::finding::Finding) -> bool) -> Result<(), Option<String>> {
    while let Some((name, report)) = reports.next() {
        let Some(found) = report.findings.iter().find(|f| holds(f)) else {
            reports.read.push((name, report));
            continue;
        };
        // a newer scan that did less (no deep check, not the tool that found it) did not look for it
        let looked = |newer: &crate::report::Report| {
            newer.modules.contains(&found.module)
                && (newer.deep_pid_scan || !report.deep_pid_scan)
                && report.tools_run.iter().all(|tool| newer.tools_run.contains(tool))
        };
        if let Some((newer, _)) = reports.read.iter().find(|(_, r)| looked(r)) {
            return Err(Some(format!(
                "{newer} covered {} and no longer holds it (it was in {name}), so it is gone",
                found.module
            )));
        }
        return Ok(());
    }
    Err(None)
}

pub fn check_approval(
    places: &Places,
    rule: &str,
    title: &str,
    severity: Severity,
    subjects: &[String],
) -> Result<(), String> {
    use std::collections::BTreeSet;
    let mut reports = Vouching::of(places);
    let wanted: BTreeSet<&String> = subjects.iter().collect();
    let holds = |f: &crate::finding::Finding| {
        let level = f.severity == severity || f.lowered_from == Some(severity) || f.approved_as == Some(severity);
        f.rule == rule && f.title == title && level && f.subjects.iter().collect::<BTreeSet<_>>() == wanted
    };
    match vouched(&mut reports, &holds) {
        Ok(()) => return Ok(()),
        Err(Some(gone)) => {
            return Err(format!(
                "{rule} \"{}\": {gone}. Scan as administrator again, then hide it",
                crate::modules::common::clip(title, 120)
            ))
        }
        Err(None) => {}
    }
    Err(not_vouched(
        &reports.read,
        &reports.unusable,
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
        && crate::exceptions::is_under_usr(path)
        && !path.split('/').any(|part| part == ".." || part == ".")
        && path.rsplit('/').next() == Some(name)
}

pub fn check_trust(places: &Places, name: &str) -> Result<(), String> {
    let mut reports = Vouching::of(places);
    let holds = |f: &crate::finding::Finding| f.rule == "NET-LISTEN-UNKNOWN" && is_installed_program(f, name);
    match vouched(&mut reports, &holds) {
        Ok(()) => Ok(()),
        Err(Some(gone)) => {
            Err(format!("an unknown listener of {name}: {gone}. Scan as administrator again, then trust it"))
        }
        Err(None) => {
            Err(not_vouched(&reports.read, &reports.unusable, &format!("an unknown listener of {name}"), "trust it"))
        }
    }
}

/// Make one change to a whitelist file that the caller writes itself (the window's own, or root's when
/// the window runs as root), and give `cfg` what the file then says. The change is made to the file as
/// it is on disk now, so that what was edited by hand since `cfg` was loaded stays; `cfg` is what the
/// change starts from only where there is no file yet. When the file cannot be read or saved, `cfg`
/// is left as it was: what was not saved hides nothing.
pub fn change_file(change: &Request, path: &std::path::Path, cfg: &mut Config, header: &str) -> Result<(), String> {
    // the file as it is: comments, layout and keys the scanner does not know are kept
    let existing = match std::fs::read_to_string(path) {
        Ok(text) => Some(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("{}: {e}", path.display())),
    };
    let mut new = match existing {
        Some(_) => crate::config::load_whitelist(path).map_err(|e| e.to_string())?,
        None => cfg.clone(),
    };
    apply(change, &mut new);
    let text = crate::config_update::edited_whitelist(existing.as_deref(), &new, header).map_err(|e| e.to_string())?;
    // a personal whitelist is written as the user, also when the window runs as root
    crate::saving::save(path, text.as_bytes()).map_err(|e| e.to_string())?;
    crate::config_update::write_record(path).map_err(|e| e.to_string())?;
    *cfg = new;
    Ok(())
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
///
/// The whitelist, its `.bak` and its record are written with mode 0644, on purpose: the window runs
/// as the person and reads the file itself, so a file only root can read stops it from working
/// (this happened, and was fixed in 0.40.45). It is no secret (the default entries are public in the
/// source, approvals hold fingerprints), and what protects it is that only root can change it: a
/// password every time, the check against root's own reports, and the nightly watch. Do not make it
/// 0600.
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

mod lock;
mod sandbox;
mod serve;
mod window;
pub use lock::*;
pub use sandbox::*;
pub use serve::*;
pub use window::*;

pub(crate) fn last_line(text: &str) -> String {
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
