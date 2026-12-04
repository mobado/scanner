//! The root helper: the window runs as the logged-in user, and only this narrow helper runs as
//! root (see docs/privilege-separation.md).
//!
//! The window starts `pkexec /usr/libexec/scanner/scan-helper`. polkit asks for the password in
//! the desktop's own dialog (policy `org.scanner.helper.run`), and the wrapper runs
//! `/usr/bin/scanner --scan-helper`, whatever arguments the caller gave. The helper reads one
//! request as JSON on stdin, checks it, does that one thing, writes one reply as JSON on stdout and
//! exits. It opens no window and reads nothing of the caller's environment (pkexec clears it).
//!
//! The requests, each checked before anything runs; anything else is refused:
//!
//! * `scan`: modules and tools from the fixed lists, the deep process scan on or off, and a
//!   baseline to compare with only by name, from `/var/lib/scanner/`;
//! * `save-whitelist`: new text for `/etc/scanner/whitelist.toml`, parsed as the whitelist first
//!   (unknown keys refused), at most 1 MiB, written whole, the old file kept as `.bak`;
//! * `nightly-report`: the newest nightly report;
//! * `save-baseline`: a baseline made from a scan of the helper's own, saved under a name in
//!   `/var/lib/scanner/`.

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
/// The program the polkit policy allows: it runs `/usr/bin/scanner --scan-helper` and nothing else.
pub const WRAPPER: &str = "/usr/libexec/scanner/scan-helper";
/// The polkit action.
pub const ACTION: &str = "org.scanner.helper.run";
/// The largest request read.
pub const MOST_REQUEST: usize = 2 * 1024 * 1024;
/// The largest whitelist accepted.
pub const MOST_WHITELIST: usize = 1024 * 1024;
/// The largest reply the window reads.
pub const MOST_REPLY: usize = 128 * 1024 * 1024;
/// How long the window waits for a reply (a full scan with every tool can take a while).
pub const TIME_LIMIT: Duration = Duration::from_secs(45 * 60);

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
        /// A baseline in /var/lib/scanner/ by name (`baseline` is the automatic one); none:
        /// the automatic one, as the nightly scan uses it.
        #[serde(default)]
        baseline: Option<String>,
    },
    SaveWhitelist {
        text: String,
    },
    NightlyReport {},
    SaveBaseline {
        name: String,
    },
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
    pub baselines: PathBuf,
    pub reports: PathBuf,
}

impl Places {
    pub fn system() -> Places {
        Places {
            root: SysRoot::live(),
            whitelist: PathBuf::from(crate::config::SYSTEM_WHITELIST),
            baselines: PathBuf::from("/var/lib/scanner"),
            reports: PathBuf::from(crate::nightly::REPORT_DIR),
        }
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
            if let Some(name) = baseline {
                if !valid_name(name) {
                    return Err("a baseline is named with a-z, 0-9 and - (at most 40), never a path".into());
                }
            }
            Ok(())
        }
        Request::SaveWhitelist { text } => whitelist_from(text).map(|_| ()),
        Request::NightlyReport {} => Ok(()),
        Request::SaveBaseline { name } => {
            if valid_name(name) {
                Ok(())
            } else {
                Err("a baseline is named with a-z, 0-9 and - (at most 40), never a path".into())
            }
        }
    }
}

/// The text as a whitelist: TOML whose every key is one the whitelist has.
pub fn whitelist_from(text: &str) -> Result<Config, String> {
    if text.len() > MOST_WHITELIST {
        return Err("the whitelist is larger than 1 MiB".into());
    }
    let value: toml::Table = toml::from_str(text).map_err(|e| format!("the whitelist is not valid TOML: {e}"))?;
    let known: toml::Table = toml::from_str(&Config::default().to_toml().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    for key in value.keys() {
        if !known.contains_key(key) && key != "approved_findings" {
            return Err(format!("the whitelist has a key it does not know: {key:?}"));
        }
    }
    if let Some(approvals) = value.get("approved_findings") {
        let list = approvals.as_array().ok_or("approved_findings must be a list of tables")?;
        for entry in list {
            let table = entry.as_table().ok_or("approved_findings must be a list of tables")?;
            if let Some(key) = table.keys().find(|k| !["rule", "title", "severity", "subjects"].contains(&k.as_str())) {
                return Err(format!("an approved finding has a key it does not know: {key:?}"));
            }
        }
    }
    toml::from_str::<Config>(text).map_err(|e| format!("the whitelist could not be read: {e}"))
}

fn baseline_path(places: &Places, name: &str) -> PathBuf {
    places.baselines.join(format!("{name}.json"))
}

/// Do what a checked request asks.
pub fn handle(request: &Request, places: &Places) -> Reply {
    if let Err(why) = check(request) {
        return Reply::refused(why);
    }
    match request {
        Request::Scan { modules, tools, deep_pid_scan, baseline } => {
            let cfg = match load_whitelist(places) {
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            let opts = ScanOptions {
                modules: modules.iter().filter_map(|m| m.parse().ok()).collect(),
                tools: tools.iter().filter_map(|t| t.parse().ok()).collect(),
                deep_pid_scan: *deep_pid_scan,
                watch_wallet_secs: None,
                baseline_compare: baseline.as_deref().map(|name| baseline_path(places, name)),
                min_severity: Severity::Info,
            };
            if let Some(path) = &opts.baseline_compare {
                if !path.is_file() {
                    return Reply::refused(format!("there is no baseline {}", path.display()));
                }
            }
            let report = crate::scan::run_scan_auto(&places.root, &cfg, &opts, true, &|_| {});
            Reply { ok: true, report: Some(Box::new(report)), ..Reply::default() }
        }
        Request::SaveWhitelist { text } => match save_whitelist(places, text) {
            Ok(path) => Reply { ok: true, saved: Some(path.display().to_string()), ..Reply::default() },
            Err(why) => Reply::refused(why),
        },
        Request::NightlyReport {} => match crate::nightly::latest_report(&places.reports) {
            Ok((_, report)) => Reply { ok: true, report: Some(Box::new(report)), ..Reply::default() },
            Err(why) => Reply::refused(why),
        },
        Request::SaveBaseline { name } => {
            let cfg = match load_whitelist(places) {
                Ok(cfg) => cfg,
                Err(why) => return Reply::refused(why),
            };
            // made from a scan of the helper's own, never from a report the window sends
            let opts = ScanOptions { modules: ModuleId::CORE.to_vec(), ..ScanOptions::default() };
            let report = crate::scan::run_scan(&places.root, &cfg, &opts, &|_| {});
            let path = baseline_path(places, name);
            match crate::baseline::Baseline::from_report(&report).save(&path) {
                Ok(()) => Reply { ok: true, saved: Some(path.display().to_string()), ..Reply::default() },
                Err(e) => Reply::refused(format!("the baseline could not be saved: {e}")),
            }
        }
    }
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
fn save_whitelist(places: &Places, text: &str) -> Result<PathBuf, String> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    whitelist_from(text)?;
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

/// `scanner --scan-helper`: only as root (pkexec), with the request on a pipe, never typed in
/// a terminal. Returns the exit code.
pub fn serve_stdio() -> u8 {
    let mut out = std::io::stdout();
    let reply = if !rustix::process::getuid().is_root() {
        Reply::refused("the helper runs only as root, through pkexec")
    } else if std::io::stdin().is_terminal() {
        Reply::refused("the helper reads its request from the window, not from a terminal")
    } else {
        let mut bytes = Vec::new();
        match std::io::stdin().take(MOST_REQUEST as u64 + 1).read_to_end(&mut bytes) {
            Ok(_) => match parse_request(&bytes) {
                Ok(request) => handle(&request, &Places::system()),
                Err(why) => Reply::refused(why),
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

/// Is the helper there: pkexec and the wrapper, both of them files only root can change?
pub fn available() -> bool {
    [PKEXEC, WRAPPER].iter().all(|p| Path::new(p).is_file() && crate::trust::changeable_by_others(Path::new(p)).is_none())
}

/// Ask the helper, through pkexec: the desktop's polkit agent asks for the password. Blocks
/// until the helper answers (at most [`TIME_LIMIT`]).
pub fn call(request: &Request) -> Result<Reply, String> {
    check(request)?;
    if !available() {
        return Err("pkexec or the scanner's helper is not installed (apt install pkexec polkitd)".into());
    }
    let mut child = Command::new(PKEXEC)
        .arg(WRAPPER)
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
        Some(126) => return Err("not allowed: the password was not given, or this account may not do it".into()),
        Some(127) => return Err(format!("no administrator password could be asked for (no polkit agent?){}", last_line(&said))),
        _ => {}
    }
    if bytes.len() > MOST_REPLY {
        return Err("the helper's reply is too large".into());
    }
    let reply: Reply = serde_json::from_slice(&bytes).map_err(|_| format!("the helper gave no reply{}", last_line(&said)))?;
    match (reply.ok, &reply.error) {
        (true, _) => Ok(reply),
        (false, Some(why)) => Err(why.clone()),
        (false, None) => Err("the helper refused".into()),
    }
}

fn last_line(text: &str) -> String {
    text.lines().rev().find(|l| !l.trim().is_empty()).map(|l| format!(" ({})", crate::display::line(l.trim()))).unwrap_or_default()
}
