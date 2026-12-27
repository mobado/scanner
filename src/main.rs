//! `scanner`: the command line (clap) and, with the `gui` feature, the window.
//!
//! Without flags, the window opens when a display is available; otherwise a terminal scan runs.
//! Flags such as --json, --output and --baseline-* always select terminal mode.

mod elevate;
#[cfg(feature = "gui")]
mod gui;
#[cfg(feature = "gui")]
mod offscreen;

use anyhow::{bail, Context, Result};
use clap::Parser;
use scanner::baseline::Baseline;
use scanner::external_tools::{self, Tool};
use scanner::{Config, ModuleId, ScanOptions, Severity, SysRoot};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser, Debug, Clone)]
#[command(
    name = "scanner",
    version,
    about = "Read-only intrusion and backdoor scanner for Debian 13 (Trixie)",
    long_about = "Read-only intrusion and backdoor scanner for Debian 13 (Trixie).\n\
The scanner only reads – it never changes anything on the system. Run as root for full coverage.\n\n\
Exit codes: 0 = no high/critical findings, 1 = at least one high, 2 = at least one critical, 3 = error, or nothing serious found but the scan was incomplete."
)]
struct Cli {
    /// Write the report as JSON instead of readable text
    #[arg(long)]
    json: bool,

    /// Write the report to a file instead of the terminal
    #[arg(long, short = 'o', value_name = "FILE")]
    output: Option<PathBuf>,

    /// Save a baseline (SUID/SGID, listening ports, persistence files) as JSON
    #[arg(long, value_name = "FILE")]
    baseline_save: Option<PathBuf>,

    /// Compare against a previously saved baseline
    #[arg(long, value_name = "FILE")]
    baseline_compare: Option<PathBuf>,

    /// Show only what differs from a baseline: new SUID files, changed services, new users …
    /// (without FILE the automatic baseline, which needs root). Changes no baseline
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = scanner::autobaseline::DEFAULT_PATH, conflicts_with_all = ["baseline_compare", "baseline_save"])]
    baseline_diff: Option<PathBuf>,

    /// Whitelist/configuration in TOML or JSON
    #[arg(long, short = 'c', value_name = "FILE")]
    config: Option<PathBuf>,

    /// Modules to run, comma separated (net_proc,proc_audit,fs_perms,persistence,desktop_session,kernel,services,auth_logs,integrity,updates). Default: all
    #[arg(long, value_delimiter = ',', value_name = "MODULES")]
    modules: Option<Vec<String>>,

    /// External tools to run, comma separated (debsums,lynis) or "all"
    #[arg(long, value_delimiter = ',', value_name = "TOOLS")]
    tools: Option<Vec<String>>,

    /// Walk the whole PID range to find hidden processes (slower)
    #[arg(long)]
    deep_pid_scan: bool,

    /// Listen this many seconds for programs asking the password wallet (the full scan does it for 15)
    #[arg(long, value_name = "SECS")]
    watch_wallet: Option<u64>,

    /// Run everything: all modules, all installed external tools and the deep PID scan
    #[arg(long)]
    full: bool,

    /// Write the report as a self-contained HTML page instead of text
    #[arg(long)]
    html: bool,

    /// Print only one summary line (OK/NOTICE/ATTENTION/ALARM) – handy for monitoring and cron
    #[arg(long)]
    summary: bool,

    /// Do not save or use the automatic baseline (/var/lib/scanner/baseline.json)
    #[arg(long)]
    no_auto_baseline: bool,

    /// Scan another root file system (e.g. a mounted disk or a test directory)
    #[arg(long, value_name = "DIR", default_value = "/")]
    root: PathBuf,

    /// Only show findings from this level and up (info, low, medium, high, critical)
    #[arg(long, value_name = "LEVEL", default_value = "info")]
    min_severity: String,

    /// No colours in terminal output
    #[arg(long)]
    no_color: bool,

    /// Print the default whitelist as TOML and exit
    #[arg(long)]
    print_config: bool,

    /// Create or update the whitelist with this version's new default entries and exit
    /// (default file: /etc/scanner/whitelist.toml; your own entries and comments are kept)
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = "/etc/scanner/whitelist.toml")]
    update_config: Option<PathBuf>,

    /// Run the safe self-test in a temporary sandbox and exit
    #[arg(long)]
    self_test: bool,

    /// Show which external tools are installed and exit
    #[arg(long)]
    list_tools: bool,

    /// As root: say that the change the nightly watch reported (CFG-WHITELIST-CHANGED or
    /// CFG-BASELINE-CHANGED) is known. Until then the finding is shown every night and no
    /// automatic baseline is saved
    #[arg(long)]
    acknowledge_watch: bool,

    /// With --acknowledge-watch: approve, without asking, the changes that are listed in the same
    /// run (and only those)
    #[arg(long, requires = "acknowledge_watch")]
    yes: bool,

    /// For the nightly run: keep a mark in FILE until the report is written, and say in the
    /// report when the mark of an earlier run is still there (it did not finish)
    #[arg(long, value_name = "FILE")]
    nightly_mark: Option<PathBuf>,

    /// Also write a summary that everyone may read (time, verdict and number of findings per
    /// severity, nothing else) to FILE
    #[arg(long, value_name = "FILE")]
    summary_file: Option<PathBuf>,

    /// After writing --output, keep only the newest N reports named report-*.json beside it
    #[arg(long, value_name = "N", requires = "output")]
    keep_reports: Option<usize>,

    /// Show a desktop notification if the nightly summary (FILE) has High or Critical findings,
    /// and exit. Needs no root
    #[arg(long, value_name = "FILE", num_args = 0..=1, default_missing_value = scanner::nightly::SUMMARY_PATH)]
    notify_nightly: Option<PathBuf>,

    /// For the nightly service, after a run: execute PROGRAM (as root it must be one only root
    /// can change) if the run found High or Critical findings or left no result. Needs
    /// --summary-file and --nightly-mark of that run
    #[arg(long, value_name = "PROGRAM", requires_all = ["summary_file", "nightly_mark"])]
    nightly_alert: Option<PathBuf>,

    /// Run the alert program once as a try (verdict "test", made-up numbers), with the same
    /// checks and time limit as at night, show what it answers, and exit
    #[arg(long, value_name = "PROGRAM", num_args = 0..=1, default_missing_value = scanner::nightly::ALERT_PROGRAM)]
    test_alert: Option<PathBuf>,

    /// Open the window with the last nightly report (needs root to read it)
    #[arg(long)]
    show_nightly: bool,

    /// Force terminal mode
    #[arg(long, conflicts_with = "gui")]
    cli: bool,

    /// Force window mode
    #[arg(long)]
    gui: bool,

    /// Do not ask for the sudo password – run with the privileges the program was started with
    #[arg(long)]
    no_sudo: bool,

    /// Open the window, draw about 120 frames, save a screenshot as PNG and exit
    #[arg(long, value_name = "FILE.png")]
    screenshot: Option<PathBuf>,
}

fn main() -> ExitCode {
    // everything the scanner starts comes from the system folders, also what those programs start
    // by name; set first, before any thread exists
    std::env::set_var("PATH", external_tools::system_path());
    // the root helper (see scanner::helper), started by pkexec through one of the two wrappers with
    // --scan-helper=read or --scan-helper=change and nothing else; any other argument is refused
    // before anything is read
    let words: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
    // a module's own process (see scanner::worker): started by a scan of this program, it reads its
    // work from stdin and writes what it found to stdout; nothing else is on its command line
    if words.first().is_some_and(|w| w == scanner::scan::worker::ARG) {
        if words.len() != 1 {
            eprintln!("scanner: {} takes no other argument", scanner::scan::worker::ARG);
            return ExitCode::from(3);
        }
        return ExitCode::from(scanner::scan::worker::serve());
    }
    // a file written for root as the user it started as (see scanner::saving::save_as)
    if words.first().is_some_and(|w| w == scanner::saving::WRITE_ARG) {
        return ExitCode::from(match words.as_slice() {
            [_, path, mode, length] => {
                scanner::saving::serve_write(std::path::Path::new(path), mode.to_str(), length.to_str())
            }
            _ => {
                eprintln!("scanner: {} takes a path, a mode and a length", scanner::saving::WRITE_ARG);
                3
            }
        });
    }
    // every scan of this program runs each module in a process of its own: this very program
    scanner::scan::worker::enable(std::path::PathBuf::from("/proc/self/exe"));
    // and writes a file for root as a user with it too
    scanner::saving::enable(std::path::PathBuf::from("/proc/self/exe"));
    if words.iter().any(|w| w.to_string_lossy().starts_with("--scan-helper")) {
        // `--scan-helper=MODE`, and for a change also `--described=TEXT`: what the password dialog showed
        let (mode, described) = match words.as_slice() {
            [only] => (
                only.to_str().and_then(|w| w.strip_prefix("--scan-helper=")).and_then(scanner::helper::Mode::parse),
                None,
            ),
            [first, second] => (
                first.to_str().and_then(|w| w.strip_prefix("--scan-helper=")).and_then(scanner::helper::Mode::parse),
                second.to_str().and_then(|w| w.strip_prefix("--described=")),
            ),
            _ => (None, None),
        };
        return match mode.filter(|m| described.is_none() || *m == scanner::helper::Mode::Change) {
            Some(mode) => ExitCode::from(scanner::helper::serve_stdio(mode, described)),
            None => {
                eprintln!(
                    "scanner: the helper is started as --scan-helper=read or --scan-helper=change, with no other flag"
                );
                ExitCode::from(3)
            }
        };
    }
    // a flag that is wrong is a mistake in the command, not a finding: its own exit code (64, as
    // sysexits.h calls EX_USAGE), never 2, which means Critical, or 1, which means High
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            use clap::error::ErrorKind;
            let asked = matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion);
            let _ = e.print();
            return ExitCode::from(if asked { 0 } else { 64 });
        }
    };
    match real_main(cli) {
        Ok(code) => ExitCode::from(code),
        Err(e) => {
            // errors may contain file names, which may contain characters that fool a terminal
            eprintln!("scanner: error: {}", shown(&format!("{e:#}")));
            ExitCode::from(3)
        }
    }
}

/// Text for the terminal, with hidden characters escaped.
fn shown(text: &str) -> String {
    scanner::display::text(text)
}

/// A path for the terminal, on one line.
fn name(path: &std::path::Path) -> String {
    scanner::display::line(&path.display().to_string())
}

fn wants_cli(cli: &Cli) -> bool {
    cli.cli
        || cli.json
        || cli.output.is_some()
        || cli.baseline_save.is_some()
        || cli.baseline_compare.is_some()
        || cli.baseline_diff.is_some()
        || cli.modules.is_some()
        || cli.tools.is_some()
        || cli.deep_pid_scan
        || cli.watch_wallet.is_some()
        || cli.full
        || cli.nightly_mark.is_some()
        || cli.summary_file.is_some()
        || cli.summary
        || cli.html
        || cli.root.as_os_str() != "/"
}

fn has_display() -> bool {
    std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
}

/// Load the whitelist: --config, otherwise /etc/scanner/whitelist.toml, otherwise
/// ~/.config/scanner/whitelist.toml. Returns the path that was read, if any, and a warning when
/// root ignored a whitelist that others can change (for a file given with --config this is an
/// error instead, since the scan was asked to use it).
fn load_config(path: &Option<PathBuf>) -> Result<(Config, Option<PathBuf>, Option<String>)> {
    if path.is_none() {
        if let Some(why) = scanner::config::default_whitelist_path().and_then(|p| scanner::config::distrust(&p)) {
            eprintln!("scanner: {}", shown(&why));
            return Ok((Config::default(), None, Some(why)));
        }
    }
    let chosen = path.clone().or_else(scanner::config::default_whitelist_path);
    match chosen {
        Some(p) => {
            let (cfg, warnings) = scanner::config::load_whitelist_checked(&p)
                .with_context(|| format!("could not read the whitelist {}", p.display()))?;
            let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
            if let Some(w) = &warning {
                eprintln!("scanner: {}", shown(w));
            }
            Ok((cfg, Some(p), warning))
        }
        None => Ok((Config::default(), None, None)),
    }
}

fn real_main(cli: Cli) -> Result<u8> {
    if cli.print_config {
        print!("{}", Config::default().to_toml()?);
        return Ok(0);
    }
    if cli.acknowledge_watch {
        if !scanner::sys::is_root() {
            bail!("--acknowledge-watch is for root: run it with sudo");
        }
        // one change at a time: the same lock the window's helper takes
        let _lock = scanner::whitelist_file::lock_whitelist_in(std::path::Path::new(
            scanner::whitelist_file::WHITELIST_LOCK_DIR,
        ))
        .map_err(anyhow::Error::msg)?;
        // what is approved is shown first, then asked; only what was shown is acknowledged
        let watched = scanner::watch::Watched::system();
        let stdin = std::io::stdin();
        let terminal = stdin.is_terminal() && std::io::stdout().is_terminal();
        let mut input = stdin.lock();
        let result = scanner::watch::acknowledge_asked(&watched, &mut input, &mut std::io::stdout(), terminal, cli.yes)
            .map_err(anyhow::Error::msg)
            .context("the nightly run's references could not be brought up to date")?;
        // nobody said yes: nothing was changed, which is not a success
        return Ok(if result == scanner::watch::Acknowledged::Declined { 1 } else { 0 });
    }
    if let Some(path) = &cli.update_config {
        use scanner::config_update::{update_file, Update};
        // a whitelist in a folder someone else can change is updated as that user, so that root
        // neither reads nor writes through a link planted there
        if let Some(user) = scanner::saving::writer(path)? {
            use std::os::unix::process::CommandExt;
            // the scanner itself, started again as the user who owns the file
            #[allow(clippy::disallowed_methods)]
            let status = std::process::Command::new("/proc/self/exe")
                .arg("--update-config")
                .arg(std::path::absolute(path)?)
                .gid(user.gid)
                .uid(user.uid)
                .status()
                .with_context(|| format!("could not update {} as user id {}", path.display(), user.uid))?;
            return Ok(status.code().and_then(|c| u8::try_from(c).ok()).unwrap_or(3));
        }
        // as root, one change at a time, as the helper does: the same lock
        let _lock = if scanner::sys::is_root() {
            Some(
                scanner::whitelist_file::lock_whitelist_in(std::path::Path::new(
                    scanner::whitelist_file::WHITELIST_LOCK_DIR,
                ))
                .map_err(anyhow::Error::msg)?,
            )
        } else {
            None
        };
        let before = std::fs::read_to_string(path).ok();
        match update_file(path).with_context(|| format!("could not update {}", path.display()))? {
            Update::Created => println!("Whitelist created: {}", name(path)),
            Update::Added { entries, backup } => {
                // the upgrade changed the whitelist, and is not what the nightly run should report
                if scanner::sys::is_root() && path.as_path() == std::path::Path::new(scanner::config::SYSTEM_WHITELIST)
                {
                    let after = std::fs::read_to_string(path).ok();
                    if let (Some(old), Some(new)) = (&before, &after) {
                        if let Err(e) = scanner::watch::follow_update(&scanner::watch::Watched::system(), old, new) {
                            eprintln!(
                                "scanner: the nightly run's copy of the whitelist was not brought along: {}",
                                shown(&e.to_string())
                            );
                        }
                    }
                }
                println!(
                    "Whitelist updated: {} new default entries added to {} (old file saved as {})",
                    entries.len(),
                    name(path),
                    name(&backup)
                );
                for e in entries {
                    println!("  + {}", shown(&e));
                }
            }
            Update::UpToDate => println!("Whitelist is up to date: {}", name(path)),
            Update::SwitchedOff => println!("Whitelist left unchanged (add_new_defaults = false): {}", name(path)),
        }
        return Ok(0);
    }
    if cli.list_tools {
        for (t, p) in external_tools::availability() {
            match p {
                Some(p) => println!("{:<11} found: {}", t.binary(), p.display()),
                None => println!("{:<11} missing (apt install {})", t.binary(), t.binary()),
            }
        }
        return Ok(0);
    }
    if cli.self_test {
        return self_test(&cli);
    }
    if let Some(summary) = &cli.notify_nightly {
        return notify_nightly(summary);
    }
    if let Some(program) = &cli.test_alert {
        return test_alert(program);
    }
    if let (Some(program), Some(summary), Some(mark)) = (&cli.nightly_alert, &cli.summary_file, &cli.nightly_mark) {
        use scanner::nightly::Alert;
        // a run that left no result of its own must not leave last night's "all well" to be shown
        if let Err(e) = scanner::nightly::mark_failed(summary, mark) {
            eprintln!("scanner: the summary could not be marked as failed: {}", shown(&e.to_string()));
        }
        match scanner::nightly::run_alert(program, summary, mark) {
            Ok(Alert::Raised(said)) => {
                print!("{}", shown(&said));
                println!("scanner: the alert program {} was run", name(program));
            }
            Ok(Alert::NotSetUp | Alert::Quiet) => {}
            // the service is then marked as failed: a broken alarm must be noticed
            Err(why) => bail!("{why}"),
        }
        return Ok(0);
    }

    let use_gui = cli.gui || cli.screenshot.is_some() || cli.show_nightly || (!wants_cli(&cli) && has_display());

    // The window always runs as the logged-in user and scans as root through the pkexec helper
    // (scanner::helper); without the helper it scans without root and says why. Only a terminal scan
    // (--cli) restarts itself with sudo, which asks in the terminal. Skipped for screenshots, for
    // roots other than "/", and with --no-sudo or SCANNER_NO_SUDO=1.
    let mut sudo_note: Option<String> = None;
    if use_gui && !scanner::sys::is_root() && !scanner::helper::available() {
        sudo_note = Some(
            "Scanning without administrator rights: the administrator helper is not installed (it needs pkexec and polkitd: sudo apt install pkexec polkitd, and the scanner from its .deb package). For a scan as root, run  sudo scanner --cli  in a terminal.".into(),
        );
    }
    let wants_root = !use_gui
        && !scanner::sys::is_root()
        && !cli.no_sudo
        && cli.root.as_os_str() == "/"
        && std::env::var_os("SCANNER_NO_SUDO").is_none();
    if wants_root {
        let args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).collect();
        match elevate::relaunch_with_sudo(&args) {
            // the root process has finished (the report written)
            elevate::Outcome::Ran(code) => return Ok(code),
            elevate::Outcome::Declined(msg) => {
                eprintln!("scanner: {}", shown(&msg));
            }
        }
    }
    #[cfg(not(feature = "gui"))]
    let _ = &sudo_note;

    if use_gui {
        #[cfg(feature = "gui")]
        {
            let (cfg, cfg_path, warning) = load_config(&cli.config)?;
            // both notes stay visible at the top of the window
            gui::run(cfg, cfg_path, cli.screenshot.clone(), sudo_note.or(warning), cli.show_nightly)?;
            return Ok(0);
        }
        #[cfg(not(feature = "gui"))]
        if cli.gui || cli.screenshot.is_some() {
            bail!("this binary is built without a window (--no-default-features); run without --gui");
        }
    }
    cli_scan(&cli)
}

fn parse_opts(cli: &Cli) -> Result<ScanOptions> {
    let modules = match &cli.modules {
        Some(list) => {
            list.iter().map(|m| m.parse::<ModuleId>()).collect::<Result<Vec<_>, _>>().map_err(anyhow::Error::msg)?
        }
        None => ModuleId::ALL.to_vec(),
    };
    let tools = match &cli.tools {
        Some(list) if list.iter().any(|t| t.eq_ignore_ascii_case("all")) => Tool::ALL.to_vec(),
        Some(list) => {
            list.iter().map(|t| t.parse::<Tool>()).collect::<Result<Vec<_>, _>>().map_err(anyhow::Error::msg)?
        }
        None => Vec::new(),
    };
    let min_severity: Severity = cli.min_severity.parse().map_err(anyhow::Error::msg)?;
    if let Some(b) = &cli.baseline_compare {
        if !b.exists() {
            bail!("the baseline file {} does not exist", b.display());
        }
    }
    // as root, only a baseline that nobody but root can change, as with --config
    for b in cli.baseline_compare.iter().chain(&cli.baseline_diff) {
        if let Some(why) = scanner::baseline::distrust(b).filter(|_| b.exists()) {
            bail!("{why}");
        }
    }
    if let Some(b) = &cli.baseline_diff {
        if let Err(e) = Baseline::load(b) {
            bail!("cannot show changes: {e}. Save a baseline first (sudo scanner --cli --baseline-save FILE), or run as root to use the automatic one");
        }
    }
    let baseline_compare = cli.baseline_diff.clone().or_else(|| cli.baseline_compare.clone());
    if cli.full {
        return Ok(ScanOptions {
            modules: ModuleId::ALL.to_vec(),
            tools: Tool::ALL.to_vec(),
            deep_pid_scan: true,
            watch_wallet_secs: cli.watch_wallet,
            baseline_compare,
            baseline_sha256: None,
            min_severity,
            time: Default::default(),
            module_program: scanner::scan::worker::program(),
        });
    }
    Ok(ScanOptions {
        modules,
        tools,
        deep_pid_scan: cli.deep_pid_scan,
        watch_wallet_secs: cli.watch_wallet,
        baseline_compare,
        baseline_sha256: None,
        min_severity,
        time: Default::default(),
        module_program: scanner::scan::worker::program(),
    })
}

/// The report as the command line asked for it (to the terminal or `--output`), the nightly summary,
/// and the removal of old reports. Also what the watchdog writes when a module hangs.
fn write_outputs(cli: &Cli, report: &scanner::report::Report) -> Result<()> {
    let color = !cli.no_color && cli.output.is_none() && std::io::stdout().is_terminal();
    // the minimum severity cuts what is shown, not what the verdict, the summary file and the
    // baseline are decided from
    let min_severity: Severity = cli.min_severity.parse().map_err(anyhow::Error::msg)?;
    let view = report.at_least(min_severity);
    let text = if cli.summary {
        view.summary_line()
    } else if cli.html {
        view.to_html()
    } else if cli.json {
        view.to_json()?
    } else {
        view.to_text(color)
    };
    match &cli.output {
        Some(path) => {
            scanner::saving::save(path, text.as_bytes())
                .with_context(|| format!("could not write {}", path.display()))?;
            eprintln!(
                "Report saved: {} – {} critical, {} high, {} medium, {} low, {} info",
                name(path),
                report.summary.critical,
                report.summary.high,
                report.summary.medium,
                report.summary.low,
                report.summary.info
            );
        }
        None => println!("{text}"),
    }
    // the report is saved: later failures are reported, and do not undo the run
    if let Some(path) = &cli.summary_file {
        if let Err(e) = scanner::nightly::write_summary(path, report, cli.nightly_mark.as_deref()) {
            eprintln!("scanner: the summary could not be written to {}: {}", name(path), shown(&e.to_string()));
        }
    }
    if let (Some(keep), Some(output)) = (cli.keep_reports, &cli.output) {
        if let Err(e) = scanner::nightly::remove_old_reports(output, keep) {
            eprintln!("scanner: old reports could not be removed: {}", shown(&e.to_string()));
        }
    }
    Ok(())
}

/// What the scan's watchdog does when a module does not end after its time limit: the report and
/// the summary of what was done are written first (the summary is what raises the alarm), and the
/// process ends after that (see `TimeLimits::on_hang`).
fn on_hang(
    cli: &Cli,
    notes: Vec<String>,
    found_before: scanner::night::FoundBefore,
    unfinished: Option<String>,
) -> scanner::scan::OnHang {
    let cli = cli.clone();
    scanner::scan::OnHang {
        write: std::sync::Arc::new(move |mut report: scanner::report::Report| {
            report.notes.extend(notes.iter().cloned());
            // what the nightly watch found before the scan (a changed whitelist or baseline): told
            // although the scan did not end, and not recorded as seen, so told again the next night
            found_before.add_to(&mut report);
            if let Some(started) = &unfinished {
                report.previous_scan_unfinished(started);
            }
            eprintln!("scanner: a module did not end after its time limit: the report of what was done is written, and the scan ends");
            if let Err(e) = write_outputs(&cli, &report) {
                eprintln!("scanner: {}", shown(&format!("{e:#}")));
            }
            if let Some(mark) = &cli.nightly_mark {
                if let Err(e) = scanner::nightly::finish(mark) {
                    eprintln!("scanner: could not remove the mark {}: {}", mark.display(), shown(&e.to_string()));
                }
            }
        }),
        end_process: true,
    }
}

/// The time limits of a command line scan: all modules together within the nightly service's
/// limit when it is the nightly run, and the watchdog. On a test root (not "/") only, a test may
/// shorten the limits and make modules hang (`SCANNER_TEST_MODULE_SECS=limit,grace`,
/// `SCANNER_TEST_STALL=module:lines|never|abort,...`); the scan ignores both on the real system.
fn time_limits(cli: &Cli, on_hang: scanner::scan::OnHang) -> scanner::scan::TimeLimits {
    let mut time = scanner::scan::TimeLimits {
        all_modules: cli.nightly_mark.is_some().then_some(scanner::scan::NIGHTLY_MODULE_TIME),
        whole_scan: cli.nightly_mark.is_some().then_some(scanner::scan::NIGHTLY_SCAN_TIME),
        on_hang: Some(on_hang),
        ..Default::default()
    };
    if cli.root.as_os_str() != "/" {
        let secs = |s: &str| s.trim().parse::<u64>().ok().map(std::time::Duration::from_secs);
        if let Some((limit, grace)) =
            std::env::var("SCANNER_TEST_MODULE_SECS").ok().as_deref().and_then(|v| v.split_once(','))
        {
            time.test_times = secs(limit).zip(secs(grace));
        }
        for one in std::env::var("SCANNER_TEST_STALL").unwrap_or_default().split(',') {
            let Some((module, how)) = one.split_once(':') else { continue };
            let stall = match how {
                "lines" => scanner::scan::Stall::Lines,
                "never" => scanner::scan::Stall::Never,
                // the module's own process ends without a result
                "abort" => scanner::scan::Stall::Abort,
                _ => continue,
            };
            if let Some(m) = ModuleId::ALL.iter().find(|m| m.id() == module) {
                time.test_stalls.push((*m, stall));
            }
        }
    }
    time
}

fn cli_scan(cli: &Cli) -> Result<u8> {
    // created first: a run that fails anywhere before its report leaves the mark behind
    let mut mark_error = None;
    let unfinished = match &cli.nightly_mark {
        Some(mark) => scanner::nightly::begin(mark).unwrap_or_else(|e| {
            mark_error = Some(format!("The mark of this run could not be kept in {}: {e}", name(mark)));
            None
        }),
        None => None,
    };
    // the nightly run: did the whitelist or the automatic baseline change since the last run?
    // Checked before the scan, which may save the baseline itself.
    let nightly_on_this_system = cli.nightly_mark.is_some() && cli.root.as_os_str() == "/";
    let watched = scanner::watch::Watched::system();
    // the whitelist and baseline as they are now: compared with last night, and stored for the
    // next night as they are now, not as they are after this run (so a change during the run is
    // still reported); the order of it all is in scanner::night
    let mut night = scanner::night::NightWatch::start(
        nightly_on_this_system,
        &watched,
        std::path::Path::new(scanner::whitelist_file::WHITELIST_LOCK_DIR),
        std::time::Duration::from_secs(10),
    );
    // the nightly run does not stop for a whitelist it cannot read (that would silence it): it runs
    // with the defaults, says so, and saves no baseline
    let mut broken: Option<scanner::finding::Finding> = None;
    // the nightly run judges by the whitelist text it hashed for the watch, not by a second reading
    let chosen = cli.config.clone().or_else(scanner::config::default_whitelist_path);
    let distrusted = chosen.as_deref().and_then(scanner::config::distrust).is_some();
    let from_snapshot = if nightly_on_this_system && !distrusted {
        scanner::watch::config_from_snapshot(&watched, &night.snapshot, chosen.as_deref())
    } else {
        None
    };
    let loaded = match from_snapshot {
        Some(Ok((cfg, warnings))) => {
            let warning = (!warnings.is_empty()).then(|| warnings.join("; "));
            if let Some(w) = &warning {
                eprintln!("scanner: {}", shown(w));
            }
            Ok((cfg, chosen.clone(), warning))
        }
        Some(Err(e)) => Err(anyhow::Error::new(e).context(format!(
            "could not read the whitelist {}",
            chosen.as_deref().map(|p| p.display().to_string()).unwrap_or_default()
        ))),
        None if nightly_on_this_system
            && scanner::watch::snapshot_unreadable(&watched, &night.snapshot, chosen.as_deref()) =>
        {
            Err(anyhow::anyhow!(
                "the nightly watch could not read the whitelist, and the run does not read it a second time"
            ))
        }
        None => load_config(&cli.config),
    };
    let (cfg, _, warning) = match loaded {
        Ok(loaded) => loaded,
        Err(e) if cli.nightly_mark.is_some() => {
            let shown_path = cli
                .config
                .clone()
                .or_else(scanner::config::default_whitelist_path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "the whitelist".into());
            let why = format!("{e:#}");
            eprintln!("scanner: {}", shown(&why));
            broken = Some(scanner::watch::broken_whitelist_finding(&shown_path, &why));
            (Config::default(), None, Some(why))
        }
        Err(e) => return Err(e),
    };
    let mut opts = parse_opts(cli)?;
    if !cli.root.is_dir() {
        bail!("the root {} is not a directory", cli.root.display());
    }
    let sys = SysRoot::new(&cli.root);
    let interactive = std::io::stderr().is_terminal();
    // only the nightly scan writes the automatic baseline; showing changes updates nothing
    let upkeep = if cli.no_auto_baseline || cli.baseline_diff.is_some() {
        scanner::scan::Upkeep::Off
    } else if nightly_on_this_system {
        scanner::scan::Upkeep::Keep
    } else {
        scanner::scan::Upkeep::Compare
    };
    night.changed.extend(broken);
    let hang_notes = warning.iter().chain(&mark_error).cloned().collect();
    opts.time = time_limits(cli, on_hang(cli, hang_notes, night.found_before(), unfinished.clone()));
    let hold = night.hold();
    let mut report =
        scanner::scan::run_scan_guarded(&sys, &cfg, &opts, upkeep, hold.as_deref(), night.baseline_read(), &|msg| {
            if interactive {
                eprintln!("» {}", shown(msg));
            }
        });
    report.notes.extend(warning);
    report.notes.extend(mark_error);
    // from looking again to recording: one change at a time, until the recording is made
    night.after_scan(&mut report);
    if cli.baseline_diff.is_some() {
        if report.baseline_compared.is_none() {
            bail!("the baseline could not be compared");
        }
        report.keep_only_changes();
    }

    if let Some(path) = &cli.baseline_save {
        // as the automatic baseline decides; the old baseline and the nightly references stay
        let cut = report.kept_from_a_baseline();
        if !cut.is_empty() {
            bail!(
                "the baseline {} was not saved: {} failed or did not finish, and a baseline from this scan would count what was not seen as known (scan again, or raise module_time_limit_secs in the whitelist)",
                path.display(),
                cut.join(", ")
            );
        }
        let _ = Baseline::from_report(&report)
            .save(path)
            .with_context(|| format!("could not save the baseline {}", path.display()))?;
        eprintln!(
            "Baseline saved: {} ({} SUID/SGID files, {} persistence files)",
            name(path),
            report.inventory.suid.len(),
            report.inventory.persistence_files.len()
        );
        // root has saved the automatic baseline itself: that is looking at the baseline, not at the
        // whitelist (a changed whitelist is acknowledged on its own)
        if scanner::sys::is_root() && path.as_path() == std::path::Path::new(scanner::autobaseline::DEFAULT_PATH) {
            let _lock = match scanner::whitelist_file::lock_whitelist_in(std::path::Path::new(
                scanner::whitelist_file::WHITELIST_LOCK_DIR,
            )) {
                Ok(lock) => Some(lock),
                Err(why) => {
                    // the same as the nightly run says when it goes on without the lock
                    eprintln!("scanner: the whitelist lock was not taken, so a change made through the window at this moment may be reported as a change by someone else: {}", shown(&why));
                    None
                }
            };
            if let Err(e) = scanner::watch::acknowledge_baseline(&scanner::watch::Watched::system()) {
                eprintln!(
                    "scanner: the nightly run's references could not be brought up to date: {}",
                    shown(&e.to_string())
                );
            }
        }
        if scanner::baseline::distrust(path).is_some() {
            eprintln!("Note: others can change that file, so a scan as root will not compare against it. Save it in /var/lib/scanner/ for that.");
        }
    }

    if let Some(started) = &unfinished {
        eprintln!("scanner: the previous nightly scan did not finish (it started {})", shown(started));
        report.previous_scan_unfinished(started);
    }

    write_outputs(cli, &report)?;
    // what the next night compares with is recorded, and the lock is let go
    for said in night.finish(&report) {
        eprintln!("scanner: {}", shown(&said));
    }
    if let Some(mark) = &cli.nightly_mark {
        scanner::nightly::finish(mark).with_context(|| format!("could not remove the mark {}", mark.display()))?;
    }
    Ok(report.exit_code())
}

/// `--test-alert`: show the alert program's arguments, its output, and whether it succeeded.
fn test_alert(program: &std::path::Path) -> Result<u8> {
    // the nightly alarm runs as root, with root's program
    if !scanner::sys::is_root() && program == std::path::Path::new(scanner::nightly::ALERT_PROGRAM) {
        bail!("the alarm runs as root: try it with  sudo scanner --test-alert");
    }
    let started = std::time::Instant::now();
    let (call, out) = scanner::nightly::test_alert(program).map_err(anyhow::Error::msg)?;
    println!(
        "Running {} with: {}   (NEW_CRITICAL={} NEW_HIGH={})",
        name(program),
        call.arguments.join(" "),
        call.new_critical,
        call.new_high
    );
    for (stream, text) in [("It wrote", &out.stdout), ("It wrote to stderr", &out.stderr)] {
        if !text.trim().is_empty() {
            println!("{stream}:");
            for line in shown(text).lines() {
                println!("  {line}");
            }
        }
    }
    let seconds = started.elapsed().as_secs_f64();
    if out.status != Some(0) {
        println!("The alarm FAILED after {seconds:.1} s: {}", shown(&out.reason()));
        return Ok(3);
    }
    println!("The alarm ran and reported success after {seconds:.1} s. Check that the message reached you.");
    Ok(0)
}

/// `--notify-nightly`: for the desktop of the user who runs it. A computer without a desktop to
/// show it on is not a failure.
fn notify_nightly(summary: &std::path::Path) -> Result<u8> {
    let state = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .filter(|p| p.is_absolute())
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")));
    let told = state.context("neither XDG_STATE_HOME nor HOME is set")?.join("scanner/nightly-told");
    match scanner::nightly::notify(summary, &told) {
        Ok(Some(notice)) => println!("{}: {}", shown(&notice.title), shown(&notice.body)),
        Ok(None) => {}
        Err(why) => eprintln!("scanner: {}", shown(&why)),
    }
    Ok(0)
}

fn self_test(cli: &Cli) -> Result<u8> {
    let res = scanner::sandbox::run_self_test(&|m| eprintln!("» {m}"))?;
    if cli.json {
        println!("{}", serde_json::to_string_pretty(&res)?);
    } else {
        println!("Self-test in a sandbox (nothing on the real system is read or changed):\n");
        for c in &res.checks {
            println!("  [{}] {:<22} {}", if c.passed { "OK  " } else { "FAIL" }, c.rule, c.what);
        }
        println!("\n{} of {} rules fired as expected.", res.passed, res.checks.len());
    }
    Ok(if res.failed == 0 { 0 } else { 1 })
}
