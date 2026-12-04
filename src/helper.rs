//! The root helper: the window runs as the logged-in user, and only this narrow helper runs as
//! root (see docs/privilege-separation.md).
//!
//! It has two modes, each started by its own wrapper and allowed by its own polkit action, and
//! each asks for an administrator's password every time (`auth_admin`, nothing kept):
//!
//! * **read** (`/usr/libexec/scanner/scan-helper-read`, `org.scanner.helper.scan`): `scan` and
//!   `nightly-report`. They change nothing.
//! * **change** (`/usr/libexec/scanner/scan-helper-change`, `org.scanner.helper.change`): one
//!   small change to the whitelist at a time, or `save-baseline`. They change what the scanner
//!   hides or compares with, also in the nightly check.
//!
//! The window may be compromised: Debian lets a program of the user attach to the user's other
//! processes (`kernel.yama.ptrace_scope = 0`), so malware of the user's can change what the
//! window sends. So a request never carries the whole whitelist: the helper reads the whitelist
//! itself, makes the one change the request names, and writes it. One password typed for one
//! change can then hide one thing, never silence every rule at once. Whoever wants to edit the
//! file freely does it as root in a terminal.
//!
//! A wrapper runs `/usr/bin/scanner --scan-helper=read` (or `=change`), whatever arguments the
//! caller gave. The helper reads one request as JSON on stdin, refuses it unless it belongs to
//! its mode, checks it, does that one thing, logs it to the journal (identifier
//! `scanner-helper`, with the caller's user id as pkexec gives it), writes one reply as JSON on
//! stdout and exits. It opens no window and reads nothing else of the caller's environment.
//!
//! The requests, each checked before anything runs; anything else is refused:
//!
//! * `scan`: modules and tools from the fixed lists, the deep process scan on or off, and a
//!   baseline to compare with by name: `baseline` for the automatic one, any other name from the
//!   saved ones in `/var/lib/scanner/saved/`;
//! * `nightly-report`: the newest nightly report;
//! * `approve-finding` (a rule, title, severity and subjects) and `unapprove-finding` (rule and
//!   title); `hide-rule` and `show-rule` (a rule id that `docs/CHECKS.md` lists; hiding a rule
//!   that can be High or Critical there needs `confirm_rule_id` equal to it);
//!   `trust-listen-process` and `untrust-listen-process` (a program name); `show-finding` (a
//!   finding hidden by name) and `show-everything` (everything hidden shown again). Each changes
//!   `/etc/scanner/whitelist.toml` by that one thing, written whole, the old file kept as `.bak`;
//! * `save-baseline`: a baseline made from a scan of the helper's own, saved under a name in
//!   `/var/lib/scanner/saved/`. Never the automatic baseline (the name `baseline` is refused),
//!   and an existing one only with `replace: true`.

use crate::config::Config;
use crate::report::Report;
use crate::{ModuleId, ScanOptions, Severity, SysRoot};
use serde::{Deserialize, Serialize};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// pkexec as Debian installs it. Never looked up in PATH.
pub const PKEXEC: &str = "/usr/bin/pkexec";
/// The largest request read.
pub const MOST_REQUEST: usize = 2 * 1024 * 1024;
/// The largest reply the window reads.
pub const MOST_REPLY: usize = 128 * 1024 * 1024;
/// How long the window waits for a reply (a full scan with every tool can take a while).
pub const TIME_LIMIT: Duration = Duration::from_secs(45 * 60);
/// The name that stands for the automatic baseline in a scan request.
pub const AUTOMATIC: &str = "baseline";
/// The journal's identifier for what the helper did.
pub const JOURNAL_ID: &str = "scanner-helper";

/// What a helper started by one wrapper may do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Look, change nothing: `scan`, `nightly-report`.
    Read,
    /// Change what the scanner hides or compares with: `save-whitelist`, `save-baseline`.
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

    /// The wrapper pkexec starts for this mode.
    pub fn wrapper(self) -> &'static str {
        match self {
            Mode::Read => "/usr/libexec/scanner/scan-helper-read",
            Mode::Change => "/usr/libexec/scanner/scan-helper-change",
        }
    }

    /// The polkit action that allows it.
    pub fn action(self) -> &'static str {
        match self {
            Mode::Read => "org.scanner.helper.scan",
            Mode::Change => "org.scanner.helper.change",
        }
    }
}

/// One thing the window asks the helper to do.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "request", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Request {
    Scan {
        /// Module ids (`net_proc`, `persistence` …); empty is refused.
        modules: Vec<String>,
        /// External tools (`debsums`, `lynis`).
        #[serde(default)]
        tools: Vec<String>,
        #[serde(default)]
        deep_pid_scan: bool,
        /// `baseline` for the automatic one, or a saved one by name; none: the automatic one,
        /// as the nightly scan uses it.
        #[serde(default)]
        baseline: Option<String>,
    },
    NightlyReport {},
    /// Approve one finding as it is now (`Hide this finding`).
    ApproveFinding {
        rule: String,
        title: String,
        severity: Severity,
        #[serde(default)]
        subjects: Vec<String>,
    },
    /// Take back the approvals of one finding.
    UnapproveFinding {
        rule: String,
        title: String,
    },
    /// Hide every finding of one rule. A rule that can be High or Critical (docs/CHECKS.md)
    /// needs `confirm_rule_id` equal to it: the id the person typed in the window.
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
    /// Show a finding hidden by its name ("RULE|title") again.
    ShowFinding {
        key: String,
    },
    /// Show everything you hid again; the defaults stay.
    ShowEverything {},
    SaveBaseline {
        name: String,
        /// Replace a saved baseline of that name (the window asks first).
        #[serde(default)]
        replace: bool,
    },
}

impl Request {
    /// The mode whose helper may do it.
    pub fn mode(&self) -> Mode {
        match self {
            Request::Scan { .. } | Request::NightlyReport {} => Mode::Read,
            _ => Mode::Change,
        }
    }

    /// Its name, as in the request (`hide-rule`).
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
            Request::SaveBaseline { .. } => "save-baseline",
        }
    }
}

/// The helper's answer.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Reply {
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<Box<Report>>,
    /// Where a file was saved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub saved: Option<String>,
    /// A saved baseline of that name is there already, and `replace` was not asked for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub already_there: bool,
    /// What was written to the journal about it (also kept here for tests).
    #[serde(skip)]
    pub logged: Option<String>,
}

impl Reply {
    fn refused(why: impl Into<String>) -> Reply {
        Reply { ok: false, error: Some(why.into()), ..Reply::default() }
    }
}

/// Where the helper reads and writes. The real places as root; a temporary folder in tests.
#[derive(Debug, Clone)]
pub struct Places {
    pub root: SysRoot,
    pub whitelist: PathBuf,
    /// /var/lib/scanner: the automatic baseline is `baseline.json` in it.
    pub baselines: PathBuf,
    pub reports: PathBuf,
    /// Send the log line to the journal (off in tests).
    pub journal: bool,
}

impl Places {
    pub fn system() -> Places {
        Places {
            root: SysRoot::live(),
            whitelist: PathBuf::from(crate::config::SYSTEM_WHITELIST),
            baselines: PathBuf::from("/var/lib/scanner"),
            reports: PathBuf::from(crate::nightly::REPORT_DIR),
            journal: true,
        }
    }

    /// The automatic baseline, which the nightly scan compares with.
    pub fn automatic_baseline(&self) -> PathBuf {
        self.baselines.join("baseline.json")
    }

    /// The folder of the baselines saved from the window.
    pub fn saved(&self) -> PathBuf {
        self.baselines.join("saved")
    }

    fn saved_baseline(&self, name: &str) -> PathBuf {
        self.saved().join(format!("{name}.json"))
    }
}

/// A baseline's name: `[a-z0-9-]{1,40}`, so it can never be a path.
pub fn valid_name(name: &str) -> bool {
    (1..=40).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// Read a request: one JSON object, nothing more, of a size to be expected.
pub fn parse_request(bytes: &[u8]) -> Result<Request, String> {
    if bytes.len() > MOST_REQUEST {
        return Err("the request is too large".into());
    }
    let request: Request = serde_json::from_slice(bytes).map_err(|e| format!("not a request the helper takes: {e}"))?;
    check(&request)?;
    Ok(request)
}

/// Check every value of a request before anything is done.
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
            for t in tools {
                t.parse::<crate::external_tools::Tool>().map_err(|_| format!("there is no tool called {t:?}"))?;
            }
            if baseline.as_deref().is_some_and(|name| !valid_name(name)) {
                return Err(bad_name.into());
            }
            Ok(())
        }
        Request::NightlyReport {} | Request::ShowEverything {} => Ok(()),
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
            if rule_needs_confirmation(rule) && confirm_rule_id.as_deref() != Some(rule.as_str()) {
                return Err(format!("{rule} can be High or Critical: hiding it needs confirm_rule_id equal to the rule's id, as the person typed it"));
            }
            Ok(())
        }
        Request::ShowRule { rule } => rule_shaped(rule),
        Request::TrustListenProcess { name } | Request::UntrustListenProcess { name } => {
            if (1..=64).contains(&name.chars().count()) && name.chars().all(|c| c.is_alphanumeric() || "._+-:@".contains(c)) {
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
        Request::SaveBaseline { name, .. } => {
            if !valid_name(name) {
                Err(bad_name.into())
            } else if name == AUTOMATIC {
                Err("the automatic baseline is the nightly scan's own: a baseline from the window is saved under another name".into())
            } else {
                Ok(())
            }
        }
    }
}

/// The most subjects an approval may hold.
pub const MOST_SUBJECTS: usize = 200;

/// Text of at most `most` characters without control characters.
fn plain_text(what: &str, text: &str, most: usize) -> Result<(), String> {
    if text.is_empty() || text.chars().count() > most || text.chars().any(char::is_control) {
        Err(format!("{what} must be 1 to {most} characters without control characters"))
    } else {
        Ok(())
    }
}

/// Something shaped like a rule id: `PERS-CRON-CMD`.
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

/// A rule docs/CHECKS.md lists, that the whitelist may hide.
fn hideable_rule(rule: &str) -> Result<(), String> {
    rule_shaped(rule)?;
    if !rule_known(rule) {
        return Err(format!("{rule} is not a rule docs/CHECKS.md lists"));
    }
    if !crate::config::can_be_hidden(rule) {
        return Err(format!("{rule} reports changes to the whitelist or baseline and cannot be hidden"));
    }
    Ok(())
}

/// The rules of docs/CHECKS.md (built into the program): each id, or a prefix ending in `*`,
/// and whether its usual level can be High or Critical.
struct KnownRule {
    id: String,
    serious: bool,
}

fn known_rules() -> &'static [KnownRule] {
    static RULES: std::sync::OnceLock<Vec<KnownRule>> = std::sync::OnceLock::new();
    RULES.get_or_init(|| rules_of(include_str!("../docs/CHECKS.md")))
}

/// The rule table rows of CHECKS.md: `| `ID` / `-SUFFIX` / `OTHER-ID` | level | meaning |`. The
/// tables write a suffix two ways: replacing the last part of the id before it
/// (`PERS-SSH-COMMAND` / `-ENV` is `PERS-SSH-ENV`) or added to it (`KERN-EBPF` / `-PINNED` is
/// `KERN-EBPF-PINNED`); both are taken.
fn rules_of(text: &str) -> Vec<KnownRule> {
    let mut out = Vec::new();
    for line in text.lines().filter(|l| l.starts_with("| `")) {
        let cells: Vec<&str> = line.split('|').collect();
        let (Some(names), Some(level)) = (cells.get(1), cells.get(2)) else { continue };
        let serious = level.contains("High") || level.contains("Critical");
        let mut last: Option<String> = None;
        for (i, part) in names.split('`').enumerate() {
            if i % 2 == 0 {
                continue;
            }
            let ids = match (part.strip_prefix('-'), &last) {
                (Some(suffix), Some(full)) => {
                    let mut both = vec![format!("{full}-{suffix}")];
                    if let Some((stem, _)) = full.rsplit_once('-') {
                        both.push(format!("{stem}-{suffix}"));
                    }
                    both
                }
                (Some(_), None) => continue,
                (None, _) => vec![part.to_string()],
            };
            for id in ids {
                let shaped = id.split('-').count() >= 2 && id.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'-' || b == b'*');
                if shaped {
                    if part.strip_prefix('-').is_none() {
                        last = Some(id.clone());
                    }
                    out.push(KnownRule { id, serious });
                }
            }
        }
    }
    out
}

fn matching(rule: &str) -> impl Iterator<Item = &'static KnownRule> + '_ {
    known_rules().iter().filter(move |k| match k.id.strip_suffix('*') {
        Some(prefix) => rule.starts_with(prefix),
        None => k.id == rule,
    })
}

/// Does docs/CHECKS.md list this rule?
pub fn rule_known(rule: &str) -> bool {
    matching(rule).next().is_some()
}

/// Can findings of this rule be High or Critical, by docs/CHECKS.md? Hiding such a rule needs the
/// rule's id typed by the person (`confirm_rule_id`).
pub fn rule_needs_confirmation(rule: &str) -> bool {
    matching(rule).any(|k| k.serious)
}

/// Do what a request asks, if it belongs to `mode` and passes its checks. `caller` is the user
/// id pkexec gives (PKEXEC_UID), for the log only.
pub fn handle(request: &Request, mode: Mode, caller: Option<u32>, places: &Places) -> Reply {
    let mut reply = if request.mode() != mode {
        Reply::refused(format!("the {} helper does not take {}: it belongs to the {} helper", mode.word(), request.name(), request.mode().word()))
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
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            let compare = match baseline.as_deref() {
                Some(AUTOMATIC) => Some(places.automatic_baseline()),
                Some(name) => Some(places.saved_baseline(name)),
                // none named: the automatic one when there is one, as the nightly scan compares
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
                min_severity: Severity::Info,
            };
            // never saves the automatic baseline: that is the nightly scan's
            let report = crate::scan::run_scan_auto(&places.root, &cfg, &opts, crate::scan::Upkeep::Off, &|_| {});
            Reply { ok: true, report: Some(Box::new(report)), ..Reply::default() }
        }
        Request::NightlyReport {} => match crate::nightly::latest_report(&places.reports) {
            Ok((_, report)) => Reply { ok: true, report: Some(Box::new(report)), ..Reply::default() },
            Err(why) => Reply::refused(why),
        },
        Request::SaveBaseline { .. } => save_baseline(request, places),
        change => {
            // the whitelist as it is, read here, never sent by the window
            let before = match load_whitelist(places) {
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            let mut after = before.clone();
            apply(change, &mut after);
            match save_whitelist(places, &after) {
                Ok(path) => {
                    let changes = crate::config::whitelist_changes(&before, &after);
                    let list = |items: &[String]| if items.is_empty() { "nothing".to_string() } else { items.join(", ") };
                    let logged = format!("hidden now: {}; shown again: {}", list(&changes.hidden_now), list(&changes.shown_again));
                    Reply { ok: true, saved: Some(path.display().to_string()), logged: Some(logged), ..Reply::default() }
                }
                Err(why) => Reply::refused(why),
            }
        }
    }
}

/// The one change a request names, made to `cfg` (also by the window, for a whitelist of its own).
pub fn apply(request: &Request, cfg: &mut Config) {
    match request {
        Request::ApproveFinding { rule, title, severity, subjects } => {
            let finding = crate::finding::Finding::new(*severity, "window", rule.as_str(), title.as_str()).about(subjects);
            cfg.approve(&finding);
        }
        Request::UnapproveFinding { rule, title } => cfg.approved_findings.retain(|a| !(a.rule == *rule && a.title == *title)),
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
        Request::Scan { .. } | Request::NightlyReport {} | Request::SaveBaseline { .. } => {}
    }
}

fn save_baseline(request: &Request, places: &Places) -> Reply {
    match request {
        Request::SaveBaseline { name, replace } => {
            let path = places.saved_baseline(name);
            if path.exists() && !replace {
                return Reply { already_there: true, ..Reply::refused(format!("a saved baseline called {name} is there already")) };
            }
            let cfg = match load_whitelist(places) {
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            // made from a scan of the helper's own, never from a report the window sends
            let opts = ScanOptions { modules: ModuleId::CORE.to_vec(), ..ScanOptions::default() };
            let report = crate::scan::run_scan(&places.root, &cfg, &opts, &|_| {});
            match crate::baseline::Baseline::from_report(&report).save(&path) {
                Ok(_) => Reply { ok: true, saved: Some(path.display().to_string()), logged: Some(format!("saved {}{}", path.display(), if *replace { ", replacing the one there" } else { "" })), ..Reply::default() },
                Err(e) => Reply::refused(format!("the baseline could not be saved: {e}")),
            }
        }
        _ => Reply::refused("not a baseline request"),
    }
}

/// One line to the journal, as `scanner-helper`.
fn journal(line: &str) {
    let _ = Command::new("/usr/bin/logger")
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

/// Write the whitelist whole: a temporary file beside it, then a rename; the old one stays as
/// `.bak`. Refused when others could change the folder.
fn save_whitelist(places: &Places, cfg: &Config) -> Result<PathBuf, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let body = cfg.to_toml().map_err(|e| e.to_string())?;
    let text = format!("# Whitelist for scanner (Debian 13 \"Trixie\"). Changed one entry at a time by the window's\n# administrator helper; edit it freely as root in a terminal.\n\n{body}");
    let path = &places.whitelist;
    let folder = path.parent().ok_or("the whitelist has no folder")?;
    std::fs::create_dir_all(folder).map_err(|e| e.to_string())?;
    // as root, only where root alone can change the folders on the way
    if let Some(user) = crate::saving::writer(path).map_err(|e| e.to_string())? {
        return Err(format!("{} was not written: user id {} can change the folder it is in", path.display(), user.uid));
    }
    let new = path.with_extension("toml.new");
    let _ = std::fs::remove_file(&new);
    let mut file = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o644).open(&new).map_err(|e| e.to_string())?;
    file.write_all(text.as_bytes()).and_then(|_| file.sync_all()).map_err(|e| e.to_string())?;
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    if path.exists() {
        std::fs::copy(path, path.with_extension("toml.bak")).map_err(|e| e.to_string())?;
    }
    std::fs::rename(&new, path).map_err(|e| e.to_string())?;
    // the record of the defaults it holds, as the window and --update-config keep it
    crate::config_update::write_record(path).map_err(|e| e.to_string())?;
    Ok(path.clone())
}

/// The caller's user id as pkexec sets it (PKEXEC_UID): pkexec's own variable, the only one the
/// helper reads, and only for the log.
fn caller() -> Option<u32> {
    std::env::var("PKEXEC_UID").ok().filter(|v| (1..=10).contains(&v.len())).and_then(|v| v.parse().ok())
}

/// `scanner --scan-helper=read|change`: only as root (pkexec), with the request on a pipe, never
/// typed in a terminal. Returns the exit code.
pub fn serve_stdio(mode: Mode) -> u8 {
    let mut out = std::io::stdout();
    let reply = if !rustix::process::getuid().is_root() {
        Reply::refused("the helper runs only as root, through pkexec")
    } else if std::io::stdin().is_terminal() {
        Reply::refused("the helper reads its request from the window, not from a terminal")
    } else {
        let mut bytes = Vec::new();
        match std::io::stdin().take(MOST_REQUEST as u64 + 1).read_to_end(&mut bytes) {
            Ok(_) => match parse_request(&bytes) {
                Ok(request) => handle(&request, mode, caller(), &Places::system()),
                Err(why) => {
                    journal(&format!("request=unreadable mode={} caller_uid={} refused: {}", mode.word(), caller().map(|u| u.to_string()).unwrap_or_else(|| "unknown".into()), crate::display::line(&why)));
                    Reply::refused(why)
                }
            },
            Err(e) => Reply::refused(format!("the request could not be read: {e}")),
        }
    };
    let ok = reply.ok;
    let text = serde_json::to_string(&reply).unwrap_or_else(|_| r#"{"ok":false,"error":"the reply could not be written"}"#.into());
    let _ = writeln!(out, "{text}");
    let _ = out.flush();
    if ok {
        0
    } else {
        1
    }
}

/// Is the helper there: pkexec and both wrappers, all of them files only root can change?
pub fn available() -> bool {
    [PKEXEC, Mode::Read.wrapper(), Mode::Change.wrapper()].iter().all(|p| Path::new(p).is_file() && crate::trust::changeable_by_others(Path::new(p)).is_none())
}

/// Ask the helper of the request's mode, through pkexec: the desktop's polkit agent asks for the
/// password. Blocks until the helper answers (at most [`TIME_LIMIT`]). A saved baseline that is
/// there already comes back as `Ok` with `already_there`, so the window can ask.
pub fn call(request: &Request) -> Result<Reply, String> {
    check(request)?;
    if !available() {
        return Err("pkexec or the scanner's helper is not installed (apt install pkexec polkitd)".into());
    }
    let mut child = Command::new(PKEXEC)
        .arg(request.mode().wrapper())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("pkexec could not be started: {e}"))?;
    let body = serde_json::to_vec(request).map_err(|e| e.to_string())?;
    if let Some(mut input) = child.stdin.take() {
        input.write_all(&body).map_err(|e| format!("the request could not be sent: {e}"))?;
    }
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
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if started.elapsed() > TIME_LIMIT => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("the helper did not answer in time".into());
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    let bytes = reader.join().unwrap_or_default();
    let said = errors.join().unwrap_or_default();
    match status.code() {
        // pkexec's own: not allowed, or the dialog was closed
        Some(126) => return Err("not allowed: the administrator password was not given, or this account is not an administrator".into()),
        Some(127) => return Err(format!("no administrator password could be asked for (no polkit agent?){}", last_line(&said))),
        _ => {}
    }
    if bytes.len() > MOST_REPLY {
        return Err("the helper's reply is too large".into());
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| format!("the helper gave no reply{}", last_line(&said)))?;
    match (reply.ok, reply.already_there, &reply.error) {
        (true, _, _) | (false, true, _) => Ok(reply),
        (false, false, Some(why)) => Err(why.clone()),
        (false, false, None) => Err("the helper refused".into()),
    }
}

fn last_line(text: &str) -> String {
    text.lines().rev().find(|l| !l.trim().is_empty()).map(|l| format!(" ({})", crate::display::line(l.trim()))).unwrap_or_default()
}
