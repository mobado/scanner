//! External Debian tools: debsums and lynis.
//!
//! Each tool is looked up in the system folders. If it is missing, a note is added and the scan
//! continues. The tools run with a timeout, and their output is turned into [`Finding`]s.

use crate::display::clip;
use crate::error::ScanError;
use crate::finding::{Facts, Finding, Severity};
use crate::notes::Notes;
use crate::offspring;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::io::Read;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{mpsc, Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Tool {
    Debsums,
    Lynis,
}

impl Tool {
    pub const ALL: [Tool; 2] = [Tool::Debsums, Tool::Lynis];

    pub fn binary(&self) -> &'static str {
        match self {
            Tool::Debsums => "debsums",
            Tool::Lynis => "lynis",
        }
    }

    pub fn args(&self) -> &'static [&'static str] {
        match self {
            Tool::Debsums => &["-c"],
            Tool::Lynis => &["audit", "system", "--quick", "--no-colors"],
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            Tool::Debsums => "Compares installed files with the package checksums",
            Tool::Lynis => {
                "Security audit of the system (its log and report go to a private folder that is removed afterwards)"
            }
        }
    }

    pub fn module(&self) -> String {
        format!("external:{}", self.binary())
    }
}

impl std::str::FromStr for Tool {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let name = s.trim().to_ascii_lowercase();
        if name == "chkrootkit" || name == "rkhunter" {
            return Err(format!("{name} is no longer run by the scanner (since 0.14.0); use --tools debsums,lynis"));
        }
        Tool::ALL
            .iter()
            .find(|t| t.binary() == name)
            .copied()
            .ok_or_else(|| format!("unknown tool '{s}' (debsums, lynis)"))
    }
}

/// The only folders programs are run from: Debian's own, which only root can write to.
pub const SYSTEM_DIRS: [&str; 4] = ["/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// The PATH used by the scanner and by every program it starts.
pub fn system_path() -> String {
    SYSTEM_DIRS.join(":")
}

/// What a search for a program in the system folders found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Located {
    /// The program, which only root can change (the file and every folder above it, along links).
    Trusted(PathBuf),
    /// A program that someone other than root can change, and why: it is not run.
    Changeable {
        path: PathBuf,
        why: String,
    },
    Missing,
}

/// Look for `name` in `dirs`: the first executable file, which must be one that nobody but root can
/// change ([`crate::trust::changeable_by_others`]).
pub fn locate_in(dirs: &[&str], name: &str) -> Located {
    use std::os::unix::fs::PermissionsExt;
    if name.contains('/') {
        return Located::Missing;
    }
    let found = dirs.iter().map(|d| Path::new(d).join(name)).find(|p| {
        std::fs::metadata(p).map(|m| m.is_file() && crate::perms::executable(m.permissions().mode())).unwrap_or(false)
    });
    match found {
        None => Located::Missing,
        Some(path) => match crate::trust::changeable_by_others(&path) {
            None => Located::Trusted(path),
            Some(why) => Located::Changeable { path, why },
        },
    }
}

pub use crate::trust::{forget_changeable, note_changeable, take_changeable};

/// Find a program in the system folders. The caller's PATH is ignored: it may start with a folder
/// in the home folder (`~/.local/bin`), where any program of the user could put a fake `ss` that
/// hides its own connections. A program that someone other than root can change is not returned
/// (and the scan reports it); every program the scanner starts by name comes through here.
pub fn find_binary(name: &str) -> Option<PathBuf> {
    match locate_in(&SYSTEM_DIRS, name) {
        Located::Trusted(path) => Some(path),
        Located::Changeable { path, why } => {
            note_changeable(name, path, why);
            None
        }
        Located::Missing => None,
    }
}

/// The one way the scanner starts a program (clippy forbids `Command::new` elsewhere). `program` is
/// a name, looked for in the system folders ([`find_binary`]), or an absolute path the scanner
/// knows, which must be a regular file. Either way nobody but root may be able to change it: if
/// someone can, nothing is started and the scan reports the program (`SCAN-TOOL-CHANGEABLE`). The
/// command has an environment of its own and nothing of the caller's: PATH is the system folders only,
/// and the language is C.
#[allow(clippy::disallowed_methods)] // the one place a program is started
pub fn trusted_command(program: &str) -> Result<Command, String> {
    let path = if program.starts_with('/') {
        trusted_program(program)
            .ok_or_else(|| format!("{program} is not installed, or can be changed by someone other than root"))?
    } else {
        find_binary(program)
            .ok_or_else(|| format!("{program} is not installed, or can be changed by someone other than root"))?
    };
    let mut command = Command::new(path);
    // nothing from the caller's environment: `LD_PRELOAD`, `BASH_ENV`, `PERL5LIB`, `GZIP` and the like
    // would change what a program does; what is set here is all it has
    command.env_clear().env("PATH", system_path()).env("LC_ALL", "C").env("LANG", "C");
    Ok(command)
}

/// The command for the program an administrator set up to be told of alarms. It is not one of the
/// system's own: its owner decides where it is, and `nightly::alert_program` has already required,
/// when this runs as root, that nobody but root can change it. Same environment as
/// [`trusted_command`], with `HOME` and `SERVICE_RESULT` added.
#[allow(clippy::disallowed_methods)] // vetted by the caller, see above
fn vetted_command(program: &Path) -> Command {
    let mut command = Command::new(program);
    // an empty environment and these: what the scanner sets, the service's `SERVICE_RESULT` for the
    // alarm program (it tells how the nightly service ended), and `HOME`; whatever `run_with_env` adds
    // comes after this
    command.env_clear().env("PATH", system_path()).env("LC_ALL", "C").env("LANG", "C");
    for key in ["HOME", "SERVICE_RESULT"] {
        if let Some(value) = std::env::var_os(key) {
            command.env(key, value);
        }
    }
    command
}

/// Is this program (an absolute path the scanner knows, such as `/usr/bin/gzip`) a regular file
/// that only root can change? Returns the path when it may be run.
pub fn trusted_program(program: &str) -> Option<PathBuf> {
    let path = Path::new(program);
    if !path.is_file() {
        return None;
    }
    match crate::trust::changeable_by_others(path) {
        None => Some(path.to_path_buf()),
        Some(why) => {
            note_changeable(program, path.to_path_buf(), why);
            None
        }
    }
}

pub fn availability() -> Vec<(Tool, Option<PathBuf>)> {
    Tool::ALL.iter().map(|t| (*t, find_binary(t.binary()))).collect()
}

#[derive(Debug, Clone, Default)]
pub struct CmdOutput {
    pub status: Option<i32>,
    pub stdout: String,
    pub stderr: String,
    pub timed_out: bool,
    /// The program wrote more output than was kept.
    pub cut: bool,
    /// The program, or a process it started, was still running after it ended or was stopped.
    pub unfinished: bool,
}

impl CmdOutput {
    /// A short reason why the program failed, for a note.
    pub fn reason(&self) -> String {
        if self.timed_out {
            return "it did not answer in time".into();
        }
        if self.cut {
            return "it wrote more than the scanner reads".into();
        }
        if self.unfinished {
            return "it did not finish".into();
        }
        let said = self.stderr.lines().chain(self.stdout.lines()).map(str::trim).find(|l| !l.is_empty());
        match (said, self.status) {
            (Some(line), _) => clip(line, 160),
            (None, Some(code)) => format!("it ended with status {code}"),
            (None, None) => "it was stopped".into(),
        }
    }
}

/// Run a program and return its output if it succeeded, or the reason it failed.
pub fn run_checked(program: &Path, args: &[&str], timeout_secs: u64) -> Result<String, String> {
    match run_capture(program, args, timeout_secs) {
        Ok(out) if out.status == Some(0) => Ok(out.stdout),
        Ok(out) => Err(out.reason()),
        Err(e) => Err(e.to_string()),
    }
}

/// The maximum output kept from a program (for each of stdout and stderr).
pub const OUTPUT_LIMIT: usize = 64 * 1024 * 1024;

/// How long a program's output may take to close after the program ended or was stopped.
const GRACE: Duration = Duration::from_secs(5);

/// One of a program's pipes, read by its own thread: the output so far, whether more came than
/// was kept, and a signal when the pipe closed.
struct Pipe {
    data: Arc<Mutex<(Vec<u8>, bool)>>,
    closed: mpsc::Receiver<()>,
}

fn gather(pipe: Option<impl Read + Send + 'static>, limit: usize) -> Pipe {
    let data = Arc::new(Mutex::new((Vec::new(), false)));
    let (send, closed) = mpsc::channel();
    let shared = data.clone();
    std::thread::spawn(move || {
        if let Some(mut pipe) = pipe {
            let mut buf = [0u8; 64 * 1024];
            loop {
                let n = match pipe.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                let mut kept = shared.lock().unwrap_or_else(|broken| broken.into_inner());
                let room = limit.saturating_sub(kept.0.len());
                kept.0.extend_from_slice(&buf[..n.min(room)]);
                // keep reading and discard, so the program does not block on a full pipe
                kept.1 |= n > room;
            }
        }
        let _ = send.send(());
    });
    Pipe { data, closed }
}

impl Pipe {
    fn wait(&self, until: Instant) -> bool {
        match self.closed.recv_timeout(until.saturating_duration_since(Instant::now())) {
            // disconnected: the reader already signalled
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => true,
            Err(mpsc::RecvTimeoutError::Timeout) => false,
        }
    }

    fn take(&self) -> (String, bool) {
        let mut kept = self.data.lock().unwrap_or_else(|broken| broken.into_inner());
        let data = std::mem::take(&mut kept.0);
        (String::from_utf8_lossy(&data).into_owned(), kept.1)
    }
}

/// Run a program, read stdout and stderr, and stop it (with every process it started) after
/// `timeout_secs`. `status` is set only when the program ended in time and all output was read.
pub fn run_capture(program: &Path, args: &[&str], timeout_secs: u64) -> Result<CmdOutput, ScanError> {
    run_limited(program, args, timeout_secs, OUTPUT_LIMIT)
}

/// [`run_capture`] with these variables besides the scanner's own.
pub fn run_capture_with(
    program: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<CmdOutput, ScanError> {
    run(program, args, Some(env), timeout_secs, OUTPUT_LIMIT, false)
}

/// [`run_capture`] for the program the administrator set up to be told of alarms: it gets the
/// scanner's `HOME`, the service's `SERVICE_RESULT` and extra variables, and nothing else of the
/// scanner's environment.
pub fn run_with_env(
    program: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    timeout_secs: u64,
) -> Result<CmdOutput, ScanError> {
    run(program, args, Some(env), timeout_secs, OUTPUT_LIMIT, true)
}

/// [`run_capture`] with its own output limit.
pub fn run_limited(program: &Path, args: &[&str], timeout_secs: u64, limit: usize) -> Result<CmdOutput, ScanError> {
    run(program, args, None, timeout_secs, limit, false)
}

fn run(
    program: &Path,
    args: &[&str],
    env: Option<&[(&str, &str)]>,
    timeout_secs: u64,
    limit: usize,
    vetted: bool,
) -> Result<CmdOutput, ScanError> {
    let tool = program.display().to_string();
    let mut command = if vetted {
        vetted_command(program)
    } else {
        trusted_command(&tool).map_err(|msg| ScanError::Tool { tool: tool.clone(), msg })?
    };
    // a tool gets nothing from the caller's environment (`env` is `None`): a variable of it (PERL5OPT
    // for debsums, which is Perl, BASH_ENV for lynis, a shell script) could make it give a wrong
    // answer
    if env.is_none() {
        command.env_clear().envs(std::env::var_os("HOME").map(|home| ("HOME", home)));
        // what `trusted_command` set was cleared with the rest
        command.env("PATH", system_path()).env("LC_ALL", "C").env("LANG", "C");
    }
    command
        .args(args)
        // never the folder the scanner was started in: a tool must not find files of someone's there
        .current_dir("/")
        .envs(env.unwrap_or_default().iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        // its own process group, so that everything it starts can be stopped with it
        .process_group(0);
    if crate::deadline::passed() {
        return Err(ScanError::Tool { tool, msg: "not started: the time of the module was up".into() });
    }
    let (mut child, run) =
        offspring::start(&mut command).map_err(|e| ScanError::Tool { tool: tool.clone(), msg: e.to_string() })?;

    let out = gather(child.stdout.take(), limit);
    let err = gather(child.stderr.take(), limit);

    let start = Instant::now();
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st.code(),
            Ok(None) => {
                // also when the time of the module that started it is up (see `deadline`)
                if start.elapsed() > Duration::from_secs(timeout_secs) || crate::deadline::passed() {
                    run.stop();
                    // a process stuck in the kernel cannot be waited for
                    let until = Instant::now() + GRACE;
                    while Instant::now() < until && matches!(child.try_wait(), Ok(None)) {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    timed_out = true;
                    break None;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                run.stop();
                return Err(ScanError::Tool { tool, msg: e.to_string() });
            }
        }
    };
    // the pipes close when every process holding them has exited
    let closed = |until: Instant| out.wait(until) & err.wait(until);
    let mut finished = closed(Instant::now() + GRACE);
    let mut left_behind = false;
    if !finished {
        // a process it started is still running or writing
        left_behind = true;
        run.stop();
        finished = closed(Instant::now() + GRACE);
    }
    let ((stdout, cut_out), (stderr, cut_err)) = (out.take(), err.take());
    let cut = cut_out || cut_err;
    let name = crate::procinfo::basename(&tool);
    if cut {
        crate::cutshort::note_later(format!(
            "Incomplete: {name} wrote more than {} MB; the rest was left out",
            limit >> 20
        ));
    }
    if left_behind {
        let how = if finished { "it was stopped" } else { "it could not be stopped, and was left behind" };
        crate::cutshort::note_later(format!("Incomplete: {name}, or something it started, did not finish; {how}"));
    }
    // reap processes that exited meanwhile
    drop(run);
    Ok(CmdOutput {
        status: status.filter(|_| !cut && !left_behind),
        stdout,
        stderr,
        timed_out,
        cut,
        unfinished: left_behind,
    })
}

/// Run a tool if it is installed and add its findings to `col`.
/// Returns whether the tool was run (false: it is missing, had no folder for its report, or could
/// not be started).
/// `timeout_secs` is how long it may run (`external_tool_timeout_secs`).
pub fn run_tool(tool: Tool, timeout_secs: u64, col: &mut dyn Notes) -> bool {
    let Some(bin) = find_binary(tool.binary()) else {
        col.note(format!("{} is missing – skipped (install with: apt install {})", tool.binary(), tool.binary()));
        return false;
    };
    // Lynis writes its log and report to /var/log unless told otherwise: the scanner gives it a
    // private folder of its own instead, read afterwards and removed, so a scan (also one through
    // the read-only helper) leaves nothing behind, and an older report is never mistaken for this
    // run's. As root that folder is made in /run, where only root can create or move anything.
    let private = match tool {
        Tool::Lynis => {
            // in the helper's sandbox only /run/scanner can be written
            let base = if crate::sys::is_root() {
                std::path::PathBuf::from(if crate::cgroup::in_sandbox() { "/run/scanner" } else { "/run" })
            } else {
                std::env::temp_dir()
            };
            match tempfile::Builder::new().prefix("scanner-lynis-").tempdir_in(&base) {
                Ok(folder) => Some(folder),
                Err(e) => {
                    col.note(format!(
                        "lynis was not run: no private folder for its report in {} ({e})",
                        base.display()
                    ));
                    return false;
                }
            }
        }
        Tool::Debsums => None,
    };
    let (log, report_file) = match &private {
        Some(folder) => (folder.path().join("lynis.log"), folder.path().join("report.dat")),
        None => Default::default(),
    };
    let mut args: Vec<&str> = tool.args().to_vec();
    if private.is_some() {
        args.extend([
            "--logfile",
            log.to_str().unwrap_or_default(),
            "--report-file",
            report_file.to_str().unwrap_or_default(),
        ]);
    }
    let out = match run_capture(&bin, &args, timeout_secs) {
        Ok(o) => o,
        Err(e) => {
            col.note(e.to_string());
            return false;
        }
    };
    if out.timed_out {
        col.note(format!("{} was stopped after {} s", tool.binary(), timeout_secs));
    }
    // debsums ends with 0 (all well) or 2 (it found changed files); anything else, a stop, or cut
    // output means it did not look at everything: a gap, and the tool is not counted as run (what it
    // did print is kept)
    if !tool_completed(tool, &out) {
        col.gap(format!(
            "{}: NOT CHECKED \u{2013} the run did not finish ({}){}",
            tool.binary(),
            out.reason(),
            if tool == Tool::Debsums { "; only what it printed before is reported" } else { "" }
        ));
        if tool == Tool::Debsums {
            // what it printed before it stopped, with the same care for what it could not see
            let live = crate::sys::SysRoot::live();
            let release =
                live.read_string("/proc/sys/kernel/osrelease").map(|r| r.trim().to_string()).unwrap_or_default();
            let counts = listed_file_counts(&live);
            let (found, unseen) = settle_missing(
                parse_debsums(&out.stdout, &out.stderr),
                &release,
                &|package| counts.get(package.split(':').next().unwrap_or(package)).copied(),
                &|path| seen_to_be_gone(&live, path),
            );
            for line in unseen {
                col.gap(line);
            }
            col.add_findings(found);
        }
        return false;
    }
    let findings = match tool {
        Tool::Debsums => {
            let live = crate::sys::SysRoot::live();
            let release =
                live.read_string("/proc/sys/kernel/osrelease").map(|r| r.trim().to_string()).unwrap_or_default();
            let counts = listed_file_counts(&live);
            let (mut found, unseen) = settle_missing(
                parse_debsums(&out.stdout, &out.stderr),
                &release,
                &|package| counts.get(package.split(':').next().unwrap_or(package)).copied(),
                &|path| seen_to_be_gone(&live, path),
            );
            for line in unseen {
                col.gap(line);
            }
            // record a changed file with its current content, so that a further change is reported again
            for f in &mut found {
                if let Some(path) = f.facts.file.clone().filter(|_| f.rule == "EXT-DEBSUMS-CHANGED") {
                    let hash = live
                        .sha256_real(std::path::Path::new(&path), 256 * 1024 * 1024)
                        .unwrap_or_else(|| "(content not checked)".into());
                    f.add_subjects([format!("{path} sha256 {hash}")]);
                }
            }
            found
        }
        Tool::Lynis => {
            let report = std::fs::read_to_string(&report_file).unwrap_or_default();
            parse_lynis(&out.stdout, &report)
        }
    };
    col.note(format!("{} ran ({}) and gave {} finding(s)", tool.binary(), bin.display(), findings.len()));
    col.add_findings(findings);
    true
}

/// Did `debsums -c` run to the end? Only exit code 0 and 2 say so, and only when nothing was cut,
/// stopped or left running.
pub fn debsums_completed(out: &CmdOutput) -> bool {
    tool_completed(Tool::Debsums, out)
}

/// Did the tool run to the end? `debsums` ends with 0 (all well) or 2 (changed files); `lynis` with
/// 0. Any other exit code, a stop by the time limit, cut output or something left running is not
/// "ran": a gap, and the tool is not counted as run.
pub fn tool_completed(tool: Tool, out: &CmdOutput) -> bool {
    let codes: &[i32] = match tool {
        Tool::Debsums => &[0, 2],
        Tool::Lynis => &[0],
    };
    !out.timed_out && !out.cut && !out.unfinished && out.status.is_some_and(|code| codes.contains(&code))
}

/// Folders under /usr/share whose files decide what runs as root or who may do what: polkit's rules and
/// actions, the services the system bus starts, and the scripts put into the boot image.
const OBEYED_BY_ROOT: [&str; 3] =
    ["/usr/share/polkit-1/", "/usr/share/dbus-1/system-services/", "/usr/share/initramfs-tools/"];

fn debsums_severity(path: &str) -> Severity {
    let bin_dirs =
        ["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/libexec/", "/lib/modules/", "/usr/lib/modules/", "/boot/"];
    if bin_dirs.iter().any(|d| path.starts_with(d))
        || path.ends_with(".so")
        || path.contains(".so.")
        || path.contains("/security/")
    {
        Severity::Critical
    } else if OBEYED_BY_ROOT.iter().any(|d| path.starts_with(d)) {
        Severity::High
    } else if path.starts_with("/usr/share/") {
        Severity::Low
    } else if path.starts_with("/etc/") {
        Severity::Medium
    } else {
        Severity::High
    }
}

/// Findings of "missing file" that are not findings: debsums says a file is missing when it could not
/// see it (a folder that the sandbox hides, a file system that was not mounted), and then reports
/// every file of what it could not see. Such findings are taken out and said once, as what could
/// not be seen, so that a thousand Low findings neither bury the report nor stand in for a changed
/// file: files of the kernel that is running (`release`, as `uname -r` says it), and files of a
/// package of which nearly all (90 %, and at least 10) are said to be missing (`files_of(package)` is how
/// many files the package lists; `None` when that is not known). A file that the scanner itself sees
/// to be gone (`removed(path)`, see [`seen_to_be_gone`]) stays a finding all the same: it was removed.
/// Returns the findings that are left and one line for each thing that was not seen.
pub fn settle_missing(
    findings: Vec<Finding>,
    release: &str,
    files_of: &dyn Fn(&str) -> Option<usize>,
    removed: &dyn Fn(&str) -> bool,
) -> (Vec<Finding>, Vec<String>) {
    let package_of = |f: &Finding| f.facts.package.clone();
    let path_of = |f: &Finding| f.facts.file.clone().unwrap_or_default();
    let is_missing = |f: &Finding| f.rule == "EXT-DEBSUMS-MISSING";
    let mut per_package: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
    for f in findings.iter().filter(|f| is_missing(f)) {
        if let Some(package) = package_of(f) {
            *per_package.entry(package).or_default() += 1;
        }
    }
    let kernel_folders = [format!("/usr/lib/modules/{release}/"), format!("/lib/modules/{release}/")];
    let nearly_all = |package: &str| {
        let missing = per_package.get(package).copied().unwrap_or(0);
        missing >= 10 && files_of(package).is_some_and(|all| all > 0 && missing * 10 >= all * 9)
    };
    let (mut kept, mut gone): (Vec<Finding>, Vec<Finding>) = (Vec::new(), Vec::new());
    for f in findings {
        let unseen = is_missing(&f)
            && !removed(&path_of(&f))
            && (!release.is_empty() && kernel_folders.iter().any(|d| path_of(&f).starts_with(d))
                || package_of(&f).is_some_and(|p| nearly_all(&p)));
        if unseen {
            gone.push(f);
        } else {
            kept.push(f);
        }
    }
    let mut said = Vec::new();
    let mut by_why: std::collections::BTreeMap<String, Vec<String>> = std::collections::BTreeMap::new();
    for f in &gone {
        let path = path_of(f);
        let why = if !release.is_empty() && kernel_folders.iter().any(|d| path.starts_with(d)) {
            format!("the kernel that is running ({release})")
        } else {
            format!("the package {}", package_of(f).unwrap_or_default())
        };
        by_why.entry(why).or_default().push(path);
    }
    for (why, paths) in by_why {
        said.push(format!(
            "debsums: NOT CHECKED \u{2013} {} file(s) of {why} were reported as missing, which means that they could not be seen, not that they were removed (for example {}); a changed one would still be reported as changed",
            paths.len(),
            paths.first().map(String::as_str).unwrap_or("")
        ));
    }
    (kept, said)
}

/// Does the scanner see that this file was removed: it is not there, and the nearest folder above it
/// that is there can be listed and holds something? An empty folder is a file system that is not
/// mounted or one that a sandbox hides, and a folder that cannot be listed shows nothing: then the
/// file was not seen, which says nothing about whether it is there.
pub fn seen_to_be_gone(sys: &crate::sys::SysRoot, path: &str) -> bool {
    let absent = |p: &str| matches!(sys.symlink_metadata(p), Err(e) if e.kind() == std::io::ErrorKind::NotFound);
    if !path.starts_with('/') || !absent(path) {
        return false;
    }
    let mut folder = path;
    while let Some((up, _)) = folder.rsplit_once('/') {
        folder = if up.is_empty() { "/" } else { up };
        if !absent(folder) {
            return sys.metadata(folder).is_ok_and(|m| m.is_dir()) && !sys.dir_names(folder).is_empty();
        }
        if folder == "/" {
            break;
        }
    }
    false
}

/// How many files each package lists, by the package's name without its architecture: from the dpkg
/// records of the running system.
pub fn listed_file_counts(sys: &crate::sys::SysRoot) -> std::collections::HashMap<String, usize> {
    let index = sys.dpkg_index();
    let mut counts: std::collections::HashMap<String, usize> = std::collections::HashMap::new();
    for packages in index.listed.values() {
        for package in packages {
            *counts.entry(package.split(':').next().unwrap_or(package).to_string()).or_default() += 1;
        }
    }
    counts
}

/// `debsums -c` prints changed files on stdout (one per line), and
/// "debsums: missing file X (from Y package)" or "changed file" on stderr.
pub fn parse_debsums(stdout: &str, stderr: &str) -> Vec<Finding> {
    let module = Tool::Debsums.module();
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    let mut changed = |path: &str, pkg: Option<&str>, out: &mut Vec<Finding>| {
        if !seen.insert(path.to_string()) {
            return;
        }
        let sev = debsums_severity(path);
        let facts = Facts { file: Some(path.to_string()), package: pkg.map(str::to_string), ..Facts::default() };
        out.push(
            Finding::new(sev, &module, "EXT-DEBSUMS-CHANGED", format!("Changed package file: {path}"))
                .facts(facts)
                .evidence(format!("debsums -c: {path}{}", pkg.map(|p| format!(" (package {p})")).unwrap_or_default()))
                .description("The file's checksum does not match the installed .deb package. System binaries and libraries changed outside apt are a strong sign of intrusion (or a local change that should be documented).")
                .verify(Verify::cmd("dpkg -S").arg(path))
                .verify(Verify::cmd("debsums -s").output_of(Verify::cmd("dpkg -S").arg(path).pipe(Verify::cmd("cut -d: -f1"))))
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                .verify(Verify::cmd("apt-get download").output_of(Verify::cmd("dpkg -S").arg(path).pipe(Verify::cmd("cut -d: -f1"))).comment("compare with the original")),
        );
    };
    for line in stdout.lines().map(|l| l.trim()) {
        if line.starts_with('/') {
            changed(line, None, &mut out);
        }
    }
    for line in stderr.lines().map(|l| l.trim()) {
        let rest = line.strip_prefix("debsums: ").unwrap_or(line);
        let pkg = rest.split("(from ").nth(1).and_then(|r| r.split_whitespace().next());
        if let Some(r) = rest.strip_prefix("changed file ") {
            let path = r.split(" (from").next().unwrap_or(r).trim();
            changed(path, pkg, &mut out);
        } else if let Some(r) = rest.strip_prefix("missing file ") {
            let path = r.split(" (from").next().unwrap_or(r).trim();
            out.push(
                Finding::new(Severity::Low, &module, "EXT-DEBSUMS-MISSING", format!("Missing package file: {path}"))
                    .facts(Facts { file: Some(path.to_string()), package: pkg.map(str::to_string), ..Facts::default() })
                    .evidence(line.to_string())
                    .description("A file the package installed no longer exists. Usually removed documentation (dpkg path-exclude), but a removed system file can also be a trace of an intrusion.")
                    .verify(Verify::cmd("dpkg -S").arg(path)),
            );
        }
    }
    // several changed documentation or theme files (Low, under /usr/share) become one finding
    let (low, mut rest): (Vec<Finding>, Vec<Finding>) =
        out.into_iter().partition(|f| f.rule == "EXT-DEBSUMS-CHANGED" && f.severity == Severity::Low);
    if low.len() >= 3 {
        let files: Vec<String> = low.iter().filter_map(|f| f.facts.file.clone()).collect();
        rest.push(
            Finding::new(Severity::Low, &module, "EXT-DEBSUMS-CHANGED", format!("{} documentation/data files differ from their packages", files.len()))
                .about(&files)
                .evidence(files.join("\n"))
                .description("These files under /usr/share do not match their .deb packages. They are not programs, so this is usually a local edit or a package script that rewrote them. Programs and libraries that differ are reported separately and are far more serious.")
                .verify("debsums -c")
                .verify("dpkg -S <file>"),
        );
    } else {
        rest.extend(low);
    }
    rest
}

/// What a Lynis warning id means, in plain words.
fn lynis_note(id: &str) -> String {
    match id {
        "PKGS-7392" => "Lynis found installed packages with known vulnerabilities, which usually means security updates are waiting. The \"updates\" check of this scanner lists them; install them with: apt update && apt upgrade (as root).".into(),
        "TIME-3185" => "systemd-timesyncd has not synchronised the clock recently (for example because the computer was offline). A wrong clock breaks logs and certificates. Check: timedatectl timesync-status.".into(),
        _ => "Lynis reports a warning in the security audit. Run the command below for Lynis's own explanation.".into(),
    }
}

/// Lynis warnings, from the report file (`warning[]=ID|text|...`) or from the output (`! text [ID]`).
pub fn parse_lynis(stdout: &str, report_dat: &str) -> Vec<Finding> {
    let module = Tool::Lynis.module();
    let mut warnings: Vec<(String, String)> = report_dat
        .lines()
        .filter_map(|l| l.strip_prefix("warning[]="))
        .map(|w| {
            let mut p = w.split('|');
            let id = p.next().unwrap_or("").to_string();
            let text = p.next().unwrap_or("").to_string();
            (id, text)
        })
        .collect();
    if warnings.is_empty() {
        for l in stdout.lines().map(|l| l.trim()) {
            if let Some(rest) = l.strip_prefix("! ") {
                let id = rest.rsplit('[').next().map(|s| s.trim_end_matches(']').to_string()).unwrap_or_default();
                let text = rest.split(" [").next().unwrap_or(rest).to_string();
                warnings.push((id, text));
            }
        }
    }
    let suggestions = report_dat.lines().filter(|l| l.starts_with("suggestion[]=")).count();
    let mut out: Vec<Finding> = warnings
        .into_iter()
        .map(|(id, text)| {
            Finding::new(Severity::Medium, &module, "EXT-LYNIS-WARN", format!("Lynis: {}", clip(&text, 120)))
                .evidence(format!("{id}: {text}"))
                .description(lynis_note(&id))
                .verify(Verify::cmd("sudo lynis show details").arg(&id))
                .verify(Verify::cmd("sudo lynis audit system --quick"))
        })
        .collect();
    if suggestions > 0 {
        out.push(
            Finding::new(Severity::Low, &module, "EXT-LYNIS-SUGGEST", format!("Lynis has {suggestions} hardening suggestions"))
                // each suggestion, including those the evidence only counts
                .about(report_dat.lines().filter_map(|l| l.strip_prefix("suggestion[]=")).map(|l| l.split('|').take(2).collect::<Vec<_>>().join(": ")))
                .evidence({
                    let mut lines: Vec<String> = report_dat
                        .lines()
                        .filter_map(|l| l.strip_prefix("suggestion[]="))
                        .map(|l| {
                            let mut p = l.split('|');
                            format!("{}: {}", p.next().unwrap_or(""), p.next().unwrap_or(""))
                        })
                        .take(15)
                        .collect();
                    if suggestions > 15 {
                        lines.push(format!("… and {} more (see the verification command)", suggestions - 15));
                    }
                    lines.join("\n")
                })
                .description("Hardening suggestions – no signs of intrusion in themselves. The first ones are listed below; each ID can be looked up with lynis show details.")
                .verify(Verify::cmd("sudo lynis audit system --quick").comment("the suggestions are listed at the end")),
        );
    }
    out
}
