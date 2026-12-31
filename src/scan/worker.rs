//! A process for each module. The scanner starts itself again (`/proc/self/exe --module-worker`)
//! for every module, hands it what the module needs (the processes read at the start, the accounts,
//! the whitelist, the time left), and takes back what it found. A module that hangs, crashes, uses
//! up its memory or sends back too much takes only its own checks with it: it is stopped, the scan
//! goes on with the next module, the findings of the others are kept, and the report says that it
//! is incomplete and which module is missing. No baseline is made from such a report.
//!
//! What a module's process may use: [`MODULE_MEMORY`] of memory (`RLIMIT_DATA`, which the programs
//! it starts inherit), its time limit and the grace after it (then it and everything it started are
//! stopped, as a tool is: see [`crate::offspring`]), and [`MODULE_OUTPUT`] for what it sends back.
//! It writes no core file. It dies with the scanner (`PR_SET_PDEATHSIG`).
//!
//! What the scan keeps for the thread it runs on (the time limit, the key that hidden values are
//! told apart by, the programs found changeable, the searches cut short) is handed over in one piece,
//! [`Inherited`] going in and [`Handover`] coming back, the same way for a module's process and for
//! the thread of the external tools.
//!
//! The library runs the modules in its own process unless [`ScanOptions::module_program`] names
//! the program; the scanner's `main` sets it ([`enable`]) before anything else, so every scan of the
//! program (the window, the command line, the helper, the nightly run) runs its modules apart.
//!
//! [`ScanOptions::module_program`]: super::ScanOptions::module_program

use crate::finding::Finding;
use crate::modules::{Collector, Inventory, ModuleId, ScanCtx};
use crate::procinfo::{Account, ProcInfo};
use crate::report::ModuleStatus;
use crate::scan::Stall;
use crate::sys::{SysRoot, Unproven};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

/// The argument that makes the scanner a module's process. Nothing else may be on its command line.
pub const ARG: &str = "--module-worker";

/// The most memory a module's process may use (`RLIMIT_DATA`: what it allocates, not the program
/// or the files it maps). A module that needs more ends, and is reported missing. Well under the
/// `MemoryMax=2G` of the nightly service and the helper's sandbox, so that a module reaches its own
/// limit before the kernel kills a process of the unit for memory (and with `OOMPolicy=continue`
/// the kernel's kill takes only that process too).
pub const MODULE_MEMORY: u64 = 1 << 30;

/// The most a module's process may send back. More, and nothing of it is taken.
pub const MODULE_OUTPUT: u64 = 256 << 20;

/// The most the scan hands to a module's process (the processes and the whitelist are most of it).
const INPUT_MAX: u64 = 1 << 30;

/// How the reason of a module whose process ended without a result begins.
pub const LOST: &str = crate::names::LOST;

/// How the reason of a module whose process sent back too much begins.
pub const TOO_MUCH: &str = crate::names::TOO_MUCH;

/// How long, after a module's process has ended, what it sent back is waited for.
const READ_AFTER_END: Duration = Duration::from_secs(10);

static PROGRAM: OnceLock<PathBuf> = OnceLock::new();

/// Run every module of every scan of this program in a process of its own, started from `program`
/// (the scanner itself). Called once, by `main`, before anything else.
pub fn enable(program: PathBuf) {
    let _ = PROGRAM.set(program);
}

/// The program that runs the modules, if [`enable`] was called.
pub fn program() -> Option<PathBuf> {
    PROGRAM.get().cloned()
}

/// What a thread or a process takes from the scan's thread before it does the scan's work.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inherited {
    /// What hidden values are told apart by (see [`crate::redact`]).
    pub redact_key: Option<Vec<u8>>,
}

impl Inherited {
    /// What the current thread has.
    pub fn of_this_thread() -> Inherited {
        Inherited { redact_key: crate::redact::key() }
    }

    /// Give it to the current thread.
    pub fn apply(&self) {
        crate::redact::set_key(self.redact_key.clone());
    }
}

/// What a thread or a process that did some of the scan's work hands back to the scan's thread:
/// the programs it did not run because someone other than root can change them, and the notes of
/// searches that it cut short.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Handover {
    /// (path, why), the path as bytes (it need not be text).
    pub changeable: Vec<(Vec<u8>, String)>,
    pub cut_short: Vec<String>,
}

impl Handover {
    /// Take what the current thread noted, and forget it there.
    pub fn take() -> Handover {
        Handover {
            changeable: crate::trust::take_changeable()
                .into_iter()
                .map(|(path, why)| (path.into_os_string().into_vec(), why))
                .collect(),
            cut_short: crate::cutshort::take_cut_short(),
        }
    }

    /// Start with nothing noted on the current thread.
    pub fn forget() {
        crate::trust::forget_changeable();
        crate::cutshort::take_cut_short();
    }

    /// Note it all on the current thread, as if it had been noted here.
    pub fn give(self) {
        for (path, why) in self.changeable {
            let path = PathBuf::from(std::ffi::OsString::from_vec(path));
            crate::trust::note_changeable(&path.display().to_string(), path, why);
        }
        for note in self.cut_short {
            crate::cutshort::note_later(note);
        }
    }
}

/// What a module's process is given.
#[derive(Serialize, Deserialize)]
struct Job {
    module: String,
    /// The root of the system that is scanned, as bytes.
    root: Vec<u8>,
    cfg: crate::config::Config,
    deep_pid_scan: bool,
    wallet_watch_secs: u64,
    privileged: bool,
    processes: Vec<ProcInfo>,
    /// The secrets with spaces of each cut command line ([`ProcInfo::spaced_cut`]), which a report
    /// never holds and so are not in `processes`.
    spaced_cut: Vec<Vec<(String, String)>>,
    accounts: Vec<Account>,
    inherited: Inherited,
    /// Until its time limit.
    millis_left: u64,
    stall: Option<Stall>,
    memory: u64,
    packed_limit: u64,
    hash_budget: u64,
    reads: crate::reading::Reported,
}

/// What a module's process sends back.
#[derive(Serialize, Deserialize)]
struct Done {
    findings: Vec<Finding>,
    /// [`Finding::files`] of each finding, which a report does not hold.
    files: Vec<Vec<String>>,
    /// The commands of each finding with the parts they were built from (see
    /// [`crate::verify::WireLine`]), which a report does not hold either.
    verify: Vec<Vec<crate::verify::WireLine>>,
    notes: Vec<String>,
    gaps: Vec<String>,
    outside_baseline: Vec<String>,
    inventory: Inventory,
    status: ModuleStatus,
    /// It ended at its time limit.
    cut: bool,
    reads: crate::reading::Reported,
    false_listings: BTreeMap<String, (String, Unproven)>,
    hashed: u64,
    left_notes: Vec<String>,
    handover: Handover,
}

/// How a module's process went, when it brought nothing back.
#[derive(Debug)]
pub(crate) enum Lost {
    /// It could not be started: the module runs in the scanner's own process instead.
    NotStarted(String),
    /// It ended without a usable result.
    Failed(String),
    /// It did not end within its time limit and the grace after it, and was stopped.
    Unended(String),
}

/// The limits of a module's process.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Limits {
    pub memory: u64,
    pub output: u64,
}

/// Run module `m` in a process of its own, started from `program`. Its findings, notes and
/// inventory go into `col`, what it read into `reads`, and what it noted for the scan into `ctx.sys`
/// and the current thread. Returns its status and whether it ended at its time limit (`until`); it
/// is stopped at `kill_at`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_module(
    program: &Path,
    m: ModuleId,
    ctx: &ScanCtx,
    col: &mut Collector,
    reads: &mut crate::reading::Reported,
    stall: Option<Stall>,
    until: Instant,
    kill_at: Instant,
    limits: Limits,
) -> Result<(ModuleStatus, bool), Lost> {
    let job = Job {
        module: m.id().to_string(),
        root: ctx.sys.root().as_os_str().as_bytes().to_vec(),
        cfg: ctx.cfg.clone(),
        deep_pid_scan: ctx.deep_pid_scan,
        wallet_watch_secs: ctx.wallet_watch_secs,
        privileged: ctx.privileged,
        processes: ctx.processes.to_vec(),
        spaced_cut: ctx.processes.iter().map(|p| p.spaced_cut.clone()).collect(),
        accounts: ctx.accounts.clone(),
        inherited: Inherited::of_this_thread(),
        millis_left: until.saturating_duration_since(Instant::now()).as_millis() as u64,
        stall,
        memory: limits.memory,
        packed_limit: ctx.sys.packed_limit(),
        hash_budget: ctx.sys.hash_budget_left(),
        reads: std::mem::take(reads),
    };
    let input =
        serde_json::to_vec(&job).map_err(|e| Lost::NotStarted(format!("its work could not be written: {e}")))?;
    // what was read so far stays the scan's if the process brings nothing back
    *reads = job.reads;
    let bytes = exchange(program, input, kill_at, limits)?;
    let done: Done = serde_json::from_slice(&bytes)
        .map_err(|e| Lost::Failed(format!("{LOST} (what it sent back could not be read: {e})")))?;
    Ok(absorb(done, ctx.sys, col, reads))
}

/// Start the process, give it `input`, and take what it writes, within the limits.
fn exchange(program: &Path, input: Vec<u8>, kill_at: Instant, limits: Limits) -> Result<Vec<u8>, Lost> {
    use std::os::unix::process::CommandExt;
    use std::process::Stdio;
    // the scanner itself, as `main` restarts itself to update a whitelist as its owner
    #[allow(clippy::disallowed_methods)]
    let mut command = std::process::Command::new(program);
    command.arg(ARG).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).process_group(0);
    let (mut child, run) = crate::offspring::start(&mut command).map_err(|e| Lost::NotStarted(e.to_string()))?;
    let mut stdin = child.stdin.take();
    let writer = std::thread::spawn(move || {
        if let Some(stdin) = stdin.as_mut() {
            // a process that ended early does not read it: what it did is told below
            let _ = stdin.write_all(&input);
        }
    });
    let stdout = child.stdout.take();
    let (sent, received) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut bytes = Vec::new();
        if let Some(stdout) = stdout {
            let _ = stdout.take(limits.output + 1).read_to_end(&mut bytes);
        }
        let _ = sent.send(bytes);
    });
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= kill_at => {
                run.stop();
                let _ = child.wait();
                let _ = writer.join();
                return Err(Lost::Unended(
                    "did not end within its time limit and the grace after it; its process was stopped, so nothing of it is in this report".into(),
                ));
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(20)),
            Err(e) => {
                run.stop();
                return Err(Lost::Failed(format!("{LOST} (it could not be waited for: {e})")));
            }
        }
    };
    // what it started and left behind goes with it
    run.stop();
    let _ = writer.join();
    let bytes = received.recv_timeout(READ_AFTER_END).unwrap_or_default();
    if bytes.len() as u64 > limits.output {
        return Err(Lost::Failed(format!(
            "{TOO_MUCH} {} MiB, the most a module may; nothing of it was taken",
            limits.output >> 20
        )));
    }
    if !status.success() {
        return Err(Lost::Failed(format!(
            "{LOST} ({}; a module that needs more than its {} MiB of memory ends so)",
            ended(status),
            limits.memory >> 20
        )));
    }
    Ok(bytes)
}

/// How a process ended, in words.
fn ended(status: std::process::ExitStatus) -> String {
    use std::os::unix::process::ExitStatusExt;
    match (status.code(), status.signal()) {
        (Some(code), _) => format!("exit code {code}"),
        (_, Some(6)) => "aborted, signal 6".into(),
        (_, Some(9)) => "killed, signal 9".into(),
        (_, Some(11)) => "a memory fault, signal 11".into(),
        (_, Some(signal)) => format!("signal {signal}"),
        _ => "unknown".into(),
    }
}

/// Put what a module's process sent back where the module would have put it in this process.
fn absorb(
    done: Done,
    sys: &SysRoot,
    col: &mut Collector,
    reads: &mut crate::reading::Reported,
) -> (ModuleStatus, bool) {
    let Done {
        findings,
        files,
        verify,
        notes,
        gaps,
        outside_baseline,
        inventory,
        status,
        cut,
        reads: read,
        false_listings,
        hashed,
        left_notes,
        handover,
    } = done;
    let mut files = files.into_iter();
    let mut verify = verify.into_iter();
    col.findings.extend(findings.into_iter().map(|mut f| {
        f.files = files.next().unwrap_or_default();
        if let Some(lines) = verify.next().filter(|lines| lines.len() == f.verify.len()) {
            f.verify = lines.into_iter().map(crate::verify::Line::from_wire).collect();
        }
        f
    }));
    col.notes.extend(notes);
    col.gaps.extend(gaps);
    col.outside_baseline.extend(outside_baseline);
    merge(&mut col.inventory, inventory);
    *reads = read;
    for (path, (package, why)) in false_listings {
        sys.note_false_listing(&path, &package, why);
    }
    sys.spend_hash_budget(hashed);
    for note in left_notes {
        sys.note_incomplete(note);
    }
    handover.give();
    (status, cut)
}

/// Put what a module collected with a collector of its own in this process into the scan's, as
/// [`absorb`] does with what a module's process sent back.
pub(crate) fn merge_collector(col: &mut Collector, own: Collector) {
    let Collector { findings, notes, gaps, outside_baseline, inventory, linked } = own;
    col.findings.extend(findings);
    col.notes.extend(notes);
    col.gaps.extend(gaps);
    col.outside_baseline.extend(outside_baseline);
    col.linked.extend(linked);
    merge(&mut col.inventory, inventory);
}

/// Add the inventory of one module to the scan's. Each module owns the fields it fills, so a field
/// the module filled takes what it found; lists and tables that two modules fill get both.
fn merge(into: &mut Inventory, from: Inventory) {
    fn list<T>(into: &mut Option<Vec<T>>, from: Option<Vec<T>>) {
        if let Some(from) = from {
            into.get_or_insert_with(Vec::new).extend(from);
        }
    }
    fn table(into: &mut Option<BTreeMap<String, String>>, from: Option<BTreeMap<String, String>>) {
        if let Some(from) = from {
            into.get_or_insert_with(BTreeMap::new).extend(from);
        }
    }
    let Inventory {
        connections,
        suid,
        persistence_files,
        record_reasons,
        units,
        accounts,
        boot,
        desktop,
        ssh_keys,
        bluetooth,
        addons,
        editor_plugins,
        capabilities,
        home_programs,
        enabled_units,
        local_programs,
        shell_addons,
        local_packages,
        installed_packages,
        package_sums,
        firewall_rules,
        firewall_packaged,
        peripherals,
        process_count,
        fs_files_scanned,
        left_alone,
    } = from;
    into.connections.extend(connections);
    into.suid.extend(suid);
    into.persistence_files.extend(persistence_files);
    for (path, reasons) in record_reasons {
        into.record_reasons.entry(path).or_default().extend(reasons);
    }
    into.units.extend(units);
    into.accounts.extend(accounts);
    into.boot.extend(boot);
    list(&mut into.desktop, desktop);
    list(&mut into.ssh_keys, ssh_keys);
    list(&mut into.bluetooth, bluetooth);
    list(&mut into.addons, addons);
    list(&mut into.editor_plugins, editor_plugins);
    table(&mut into.capabilities, capabilities);
    table(&mut into.home_programs, home_programs);
    table(&mut into.enabled_units, enabled_units);
    table(&mut into.local_programs, local_programs);
    list(&mut into.shell_addons, shell_addons);
    list(&mut into.local_packages, local_packages);
    list(&mut into.installed_packages, installed_packages);
    table(&mut into.package_sums, package_sums);
    list(&mut into.firewall_rules, firewall_rules);
    list(&mut into.firewall_packaged, firewall_packaged);
    list(&mut into.peripherals, peripherals);
    if process_count != 0 {
        into.process_count = process_count;
    }
    into.fs_files_scanned += fs_files_scanned;
    into.left_alone.extend(left_alone);
}

/// The module's process: read the work from stdin, run the module, write what it found to stdout.
/// Returns the exit code.
pub fn serve() -> u8 {
    use rustix::process::{setrlimit, Resource, Rlimit, Signal};
    // it ends with the scan that started it
    let _ = rustix::process::set_parent_process_death_signal(Some(Signal::KILL));
    // no core file: its memory holds what it read, as root
    setrlimit(Resource::Core, Rlimit { current: Some(0), maximum: Some(0) }).ok();
    let mut input = Vec::new();
    if std::io::stdin().lock().take(INPUT_MAX).read_to_end(&mut input).is_err() {
        return 3;
    }
    let Ok(job) = serde_json::from_slice::<Job>(&input) else { return 3 };
    drop(input);
    setrlimit(Resource::Data, Rlimit { current: Some(job.memory), maximum: Some(job.memory) }).ok();
    let Some(m) = ModuleId::ALL.iter().copied().find(|m| m.id() == job.module) else { return 3 };
    let done = work(m, job);
    let Ok(bytes) = serde_json::to_vec(&done) else { return 3 };
    let mut out = std::io::stdout().lock();
    if out.write_all(&bytes).and_then(|()| out.flush()).is_err() {
        return 3;
    }
    0
}

fn work(m: ModuleId, job: Job) -> Done {
    let sys = SysRoot::new(PathBuf::from(std::ffi::OsString::from_vec(job.root)));
    sys.set_packed_limit(job.packed_limit);
    sys.set_hash_budget(job.hash_budget);
    job.inherited.apply();
    Handover::forget();
    let mut processes = job.processes;
    for (p, spaced) in processes.iter_mut().zip(job.spaced_cut) {
        p.spaced_cut = spaced;
    }
    let ctx = ScanCtx {
        sys: &sys,
        cfg: &job.cfg,
        deep_pid_scan: job.deep_pid_scan,
        wallet_watch_secs: job.wallet_watch_secs,
        privileged: job.privileged,
        processes: &processes,
        accounts: job.accounts,
    };
    let until = Instant::now() + Duration::from_millis(job.millis_left);
    crate::deadline::set(Some(until));
    let mut col = Collector::default();
    let mut reads = job.reads;
    let status = crate::scan::run_module(m, &ctx, &mut col, &mut reads, job.stall);
    let cut = crate::deadline::reached() || Instant::now() >= until;
    crate::deadline::set(None);
    let Collector { findings, notes, gaps, outside_baseline, inventory, linked: _ } = col;
    let files = findings.iter().map(|f| f.files.clone()).collect();
    let verify = findings.iter().map(|f| f.verify.iter().map(crate::verify::Line::to_wire).collect()).collect();
    Done {
        findings,
        files,
        verify,
        notes,
        gaps,
        outside_baseline,
        inventory,
        status,
        cut,
        reads,
        false_listings: sys.take_false_listings(),
        hashed: sys.hashed_bytes(),
        left_notes: sys.take_cut_short(),
        handover: Handover::take(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_field_of_the_inventory_is_merged() {
        // the same inventory merged into an empty one is itself, field for field
        let mut from = Inventory::default();
        from.persistence_files.insert("/etc/a".into(), "x".into());
        from.record_reasons.insert("/etc/a".into(), ["path".to_string()].into());
        from.boot.insert("secure_boot".into(), "on".into());
        from.desktop = Some(vec!["kde".into()]);
        from.capabilities = Some([("/usr/bin/ping".to_string(), "cap_net_raw".to_string())].into());
        from.peripherals = Some(Vec::new());
        from.process_count = 7;
        from.fs_files_scanned = 9;
        let mut into = Inventory::default();
        merge(&mut into, from.clone());
        assert_eq!(serde_json::to_value(&into).unwrap(), serde_json::to_value(&from).unwrap());
        // two modules' reasons for one file are both kept
        let mut more = Inventory::default();
        more.record_reasons.insert("/etc/a".into(), ["include".to_string()].into());
        merge(&mut into, more);
        assert_eq!(into.record_reasons["/etc/a"].len(), 2);
        assert_eq!(into.fs_files_scanned, 9);
        assert_eq!(into.process_count, 7);
    }

    #[test]
    fn a_handover_gives_back_what_was_taken() {
        Handover::forget();
        crate::trust::note_changeable("/usr/bin/x", PathBuf::from("/usr/bin/x"), "group-writable".into());
        crate::cutshort::note_later("a search stopped".into());
        let taken = Handover::take();
        assert!(Handover::take().changeable.is_empty());
        let through: Handover = serde_json::from_slice(&serde_json::to_vec(&taken).unwrap()).unwrap();
        through.give();
        assert_eq!(crate::trust::take_changeable(), vec![(PathBuf::from("/usr/bin/x"), "group-writable".to_string())]);
        assert_eq!(crate::cutshort::take_cut_short(), vec!["a search stopped".to_string()]);
    }
}
