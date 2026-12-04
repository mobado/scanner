//! The window (eframe/egui): choose modules and tools, run scans in the
//! background, read the findings with evidence and verification commands, manage
//! baselines, export reports and run the self-test.

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use scanner::baseline::Baseline;
use scanner::external_tools::{self, Tool};
use scanner::nightly;
use scanner::report::{Report, VerdictLevel};
use scanner::sandbox::SelfTestResult;
use scanner::{Config, Finding, ModuleId, ScanOptions, Severity, SysRoot};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};

const BG: Color32 = Color32::from_rgb(0x12, 0x16, 0x1c);
const PANEL: Color32 = Color32::from_rgb(0x19, 0x1f, 0x27);
const CARD: Color32 = Color32::from_rgb(0x20, 0x27, 0x31);
const CARD_HI: Color32 = Color32::from_rgb(0x27, 0x30, 0x3c);
const BORDER: Color32 = Color32::from_rgb(0x2f, 0x39, 0x46);
const TEXT: Color32 = Color32::from_rgb(0xdc, 0xe3, 0xea);
const MUTED: Color32 = Color32::from_rgb(0x8b, 0x98, 0xa8);
const ACCENT: Color32 = Color32::from_rgb(0x3d, 0xa5, 0x8a);
const OK: Color32 = Color32::from_rgb(0x4c, 0xb8, 0x6b);
const WARN: Color32 = Color32::from_rgb(0xe0, 0x9b, 0x2d);

/// Which levels the list shows at first: all but Info (order as `Severity::ALL_DESC`).
const DEFAULT_SHOWN: [bool; 5] = [true, true, true, true, false];

fn sev_color(s: Severity) -> Color32 {
    match s {
        Severity::Critical => Color32::from_rgb(0xe0, 0x3e, 0x52),
        Severity::High => Color32::from_rgb(0xf0, 0x7a, 0x3a),
        Severity::Medium => Color32::from_rgb(0xe4, 0xc0, 0x3c),
        Severity::Low => Color32::from_rgb(0x4a, 0x9a, 0xd4),
        Severity::Info => Color32::from_rgb(0x8b, 0x98, 0xa8),
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Findings,
    Network,
    Suid,
    Persistence,
    Notes,
    SelfTest,
}

enum Msg {
    /// A finished scan, and why it ran without root if the helper was asked and could not.
    Scan(Box<Report>, Option<String>),
    SelfTest(Result<Box<SelfTestResult>, String>),
}

struct Shot {
    path: PathBuf,
    frames: u32,
    requested: bool,
    done: Arc<AtomicBool>,
}

pub struct ScannerApp {
    cfg: Config,
    cfg_path: String,
    modules: Vec<(ModuleId, bool)>,
    tools: Vec<(Tool, Option<PathBuf>, bool)>,
    deep_pid: bool,
    root_path: String,
    baseline_compare: String,
    baseline_save: String,
    export_path: String,
    /// Save the report automatically when the scan is done ("Full scan + save report").
    auto_export: bool,
    rx: Option<Receiver<Msg>>,
    progress: Arc<Mutex<String>>,
    report: Option<Report>,
    self_test: Option<SelfTestResult>,
    show_sev: [bool; 5],
    module_filter: String,
    /// Show only what differs from the baseline.
    only_changes: bool,
    search: String,
    tab: Tab,
    status: String,
    is_root: bool,
    /// The root helper (pkexec) can be asked: the window then scans as administrator through it.
    helper: bool,
    /// Scan as administrator (through the helper) when the next scan starts.
    as_admin: bool,
    shot: Option<Shot>,
    /// Result of "Restart with sudo" (runs in its own thread so the window does not freeze).
    sudo_result: Option<Receiver<Result<(), String>>>,
    /// A warning from the start (why the scanner runs without root, or why a whitelist was not
    /// used); stays in view.
    sudo_note: Option<String>,
    /// Why the last scan was not started (a baseline that others can change).
    scan_warning: Option<String>,
    /// Index of the finding shown in the detail panel.
    selected: Option<usize>,
    /// "Hide every … finding" waiting for the person to confirm it.
    rule_confirm: Option<RuleConfirm>,
    /// A saved baseline of this name is there already: replace it? (asked in a dialog)
    replace_confirm: Option<String>,
    /// The administrator helper at work: the desktop's password dialog, then what was asked.
    /// It runs in a thread of its own, so that the window goes on drawing (a baseline takes a
    /// scan of the helper's own, which can take minutes).
    helper_job: Option<HelperJob>,
    /// For the offline lab's test of the helper (SCANNER_LAB_REPORT): after the first scan, the
    /// report is written here as JSON and what the window said about root beside it
    /// (`FILE.note`), and the window closes. Written as the user who runs the window.
    lab_report: Option<PathBuf>,
    /// Close the window at the next frame.
    close_now: bool,
    /// The findings (by title) whose related findings are unfolded in the list.
    unfolded: std::collections::HashSet<String>,
    /// What the nightly scan found, as everyone may know it.
    nightly: Option<nightly::Summary>,
}

impl ScannerApp {
    fn new(egui_ctx: &egui::Context, cfg: Config, cfg_path: Option<PathBuf>, shot: Option<PathBuf>, sudo_note: Option<String>, show_nightly: bool) -> Self {
        let mut visuals = egui::Visuals::dark();
        visuals.panel_fill = PANEL;
        visuals.window_fill = PANEL;
        visuals.extreme_bg_color = BG;
        visuals.override_text_color = Some(TEXT);
        visuals.selection.bg_fill = ACCENT.linear_multiply(0.6);
        visuals.widgets.inactive.bg_fill = CARD_HI;
        visuals.widgets.inactive.weak_bg_fill = CARD_HI;
        visuals.widgets.hovered.weak_bg_fill = Color32::from_rgb(0x30, 0x3b, 0x49);
        egui_ctx.set_theme(egui::Theme::Dark);
        egui_ctx.set_visuals_of(egui::Theme::Dark, visuals);
        egui_ctx.all_styles_mut(|s| {
            s.spacing.item_spacing = egui::vec2(8.0, 6.0);
            s.spacing.button_padding = egui::vec2(10.0, 5.0);
        });

        let mut app = ScannerApp {
            cfg,
            cfg_path: cfg_path.map(|p| p.display().to_string()).unwrap_or_default(),
            modules: ModuleId::ALL.iter().map(|m| (*m, *m != ModuleId::FsPerms)).collect(),
            tools: external_tools::availability().into_iter().map(|(t, p)| (t, p, false)).collect(),
            deep_pid: false,
            root_path: "/".into(),
            baseline_compare: String::new(),
            // a baseline saved from the window goes beside the automatic one, never over it
            baseline_save: if !scanner::sys::is_root() && scanner::helper::available() { SAVED_EXAMPLE.into() } else { scanner::autobaseline::DEFAULT_PATH.into() },
            export_path: default_report_path().display().to_string(),
            auto_export: false,
            rx: None,
            progress: Arc::new(Mutex::new(String::new())),
            report: None,
            self_test: None,
            // Info is ordinary activity: hidden until asked for
            show_sev: DEFAULT_SHOWN,
            module_filter: "all".into(),
            only_changes: false,
            search: String::new(),
            tab: Tab::Findings,
            status: "Quick scan started (add the file system walk in the list on the left).".into(),
            is_root: scanner::sys::is_root(),
            helper: !scanner::sys::is_root() && scanner::helper::available(),
            as_admin: !scanner::sys::is_root() && scanner::helper::available(),
            shot: shot.map(|path| Shot { path, frames: 0, requested: false, done: Arc::new(AtomicBool::new(false)) }),
            sudo_result: None,
            sudo_note,
            scan_warning: None,
            selected: None,
            rule_confirm: None,
            replace_confirm: None,
            helper_job: None,
            lab_report: std::env::var_os(LAB_REPORT_ENV).map(PathBuf::from),
            close_now: false,
            unfolded: Default::default(),
            nightly: nightly::read_summary(Path::new(nightly::SUMMARY_PATH)),
        };
        if app.shot.is_some() {
            app.as_admin = false;
        }
        // asked for the nightly report: it takes the place of the first scan, if it can be read
        if !(show_nightly && app.load_nightly()) {
            let why = app.status.clone();
            app.start_scan(egui_ctx);
            if show_nightly {
                app.sudo_note = Some(format!("The nightly report is not shown: {why}. A new scan was started instead."));
            }
        }
        app
    }

    fn busy(&self) -> bool {
        self.rx.is_some()
    }

    /// Show the last nightly report. If it cannot be read, the status line says why. Without
    /// root it is read by the helper, which asks for the password.
    fn load_nightly(&mut self) -> bool {
        if self.helper {
            // the answer comes in poll_helper; the window goes on meanwhile
            return self.start_helper(scanner::helper::Request::NightlyReport {}, AfterHelper::Nightly, "opening the nightly report");
        }
        self.show_nightly_report(nightly::latest_report(Path::new(nightly::REPORT_DIR)))
    }

    fn show_nightly_report(&mut self, read: Result<(PathBuf, Report), String>) -> bool {
        match read {
            Ok((path, report)) => {
                self.status = format!("Showing the nightly report of {} ({}).", report.generated_at, scanner::display::line(&path.display().to_string()));
                self.report = Some(report);
                self.selected = None;
                self.tab = Tab::Findings;
                true
            }
            Err(why) => {
                self.status = scanner::display::line(&why);
                false
            }
        }
    }

    /// One line about the nightly scan, with the way to its report.
    fn nightly_line(&mut self, ui: &mut egui::Ui) {
        let Some(summary) = &self.nightly else { return };
        let now = scanner::clock::now();
        let colour = if summary.critical > 0 {
            sev_color(Severity::Critical)
        } else if summary.high > 0 || summary.previous_unfinished || summary.is_stale(now) {
            sev_color(Severity::High)
        } else {
            MUTED
        };
        let headline = summary.headline(now);
        let enabled = !self.busy() && self.sudo_result.is_none();
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(headline).strong().color(colour));
            let (label, hover) = if self.is_root {
                ("Show report", "Opens the full report of the last nightly scan.")
            } else if self.helper {
                ("🔑  Show report", "The full report can only be read as root: the desktop asks for your password and the report opens here.")
            } else {
                ("🔑  Show report", "The full report can only be read as root: asks for your password and opens it in a new window.")
            };
            clicked = ui.add_enabled(enabled, egui::Button::new(label)).on_hover_text(hover).clicked();
        });
        if clicked && (self.is_root || self.helper) {
            self.load_nightly();
        } else if clicked {
            let ctx = ui.ctx().clone();
            self.restart_with_sudo(&ctx, Some("--show-nightly"));
        }
    }

    /// Ask for the password and open a root window, with one more flag if given.
    fn restart_with_sudo(&mut self, ctx: &egui::Context, flag: Option<&'static str>) {
        let (tx, rx) = channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let mut args: Vec<std::ffi::OsString> = std::env::args_os().skip(1).filter(|a| a != "--no-sudo" && a != "--show-nightly").collect();
            args.extend(flag.map(Into::into));
            let _ = tx.send(crate::elevate::spawn_with_sudo(&args));
            ctx.request_repaint();
        });
        self.sudo_result = Some(rx);
    }

    fn set_progress(&self, s: &str) {
        if let Ok(mut p) = self.progress.lock() {
            *p = s.to_string();
        }
    }

    fn start_scan(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let opts = ScanOptions {
            modules: self.modules.iter().filter(|(_, on)| *on).map(|(m, _)| *m).collect(),
            tools: self.tools.iter().filter(|(_, p, on)| *on && p.is_some()).map(|(t, _, _)| *t).collect(),
            deep_pid_scan: self.deep_pid,
            watch_wallet_secs: None,
            baseline_compare: (!self.baseline_compare.trim().is_empty()).then(|| PathBuf::from(self.baseline_compare.trim())),
            min_severity: Severity::Info,
        };
        if opts.modules.is_empty() && opts.tools.is_empty() {
            self.status = "Choose at least one module or tool.".into();
            return;
        }
        self.scan_warning = opts.baseline_compare.as_deref().filter(|p| p.exists()).and_then(scanner::baseline::distrust);
        if self.scan_warning.is_some() {
            self.auto_export = false;
            self.status = "The scan was not started: see the warning about the baseline at the top.".into();
            return;
        }
        let root = if self.root_path.trim().is_empty() { "/".to_string() } else { self.root_path.trim().to_string() };
        // as administrator through the helper: this computer only, and a baseline only from
        // /var/lib/scanner, by name
        let ask_helper = (self.helper && self.as_admin && root == "/").then(|| helper_scan(&opts)).flatten();
        let cfg = self.cfg.clone();
        let (tx, rx) = channel();
        let progress = self.progress.clone();
        let ctx2 = ctx.clone();
        self.set_progress(if ask_helper.is_some() { "Asking for the administrator password …" } else { "Starting …" });
        std::thread::spawn(move || {
            let mut note = None;
            if let Some(request) = ask_helper {
                if let Ok(mut p) = progress.lock() {
                    *p = "Scanning as administrator …".into();
                }
                ctx2.request_repaint();
                match scanner::helper::call(&request) {
                    Ok(scanner::helper::Reply { report: Some(report), .. }) => {
                        let _ = tx.send(Msg::Scan(report, None));
                        ctx2.request_repaint();
                        return;
                    }
                    Ok(_) => note = Some("The administrator scan sent no report – scanned without root instead, which does not see everything.".to_string()),
                    Err(why) => note = Some(format!("Not scanned as administrator: {why}. Scanned without root instead, which does not see everything.")),
                }
            }
            let sys = SysRoot::new(root);
            // compares with the automatic baseline, never writes it: only the nightly scan does
            let report = scanner::scan::run_scan_auto(&sys, &cfg, &opts, scanner::scan::Upkeep::Compare, &|m| {
                if let Ok(mut p) = progress.lock() {
                    *p = m.to_string();
                }
                ctx2.request_repaint();
            });
            let _ = tx.send(Msg::Scan(Box::new(report), note));
            ctx2.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn start_self_test(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let (tx, rx) = channel();
        let progress = self.progress.clone();
        let ctx2 = ctx.clone();
        self.set_progress("Building the sandbox …");
        std::thread::spawn(move || {
            let res = scanner::sandbox::run_self_test(&|m| {
                if let Ok(mut p) = progress.lock() {
                    *p = m.to_string();
                }
                ctx2.request_repaint();
            });
            let _ = tx.send(Msg::SelfTest(res.map(Box::new).map_err(|e| format!("{e:#}"))));
            ctx2.request_repaint();
        });
        self.rx = Some(rx);
    }

    fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        if let Ok(msg) = rx.try_recv() {
            match msg {
                Msg::Scan(r, note) => {
                    if note.is_some() {
                        // asked once: the button asks again
                        self.as_admin = false;
                    }
                    self.sudo_note = note;
                    self.status = format!(
                        "Scan done in {:.1} s: {} findings ({} critical, {} high).",
                        r.duration_ms as f64 / 1000.0,
                        r.summary.total,
                        r.summary.critical,
                        r.summary.high
                    );
                    if let Some(p) = &r.baseline_auto_saved {
                        self.status.push_str(&format!(" A baseline was saved automatically ({p})."));
                    }
                    self.report = Some(*r);
                    self.selected = None;
                    if let Some(path) = self.lab_report.take() {
                        self.write_lab_report(&path);
                    }
                    if std::mem::take(&mut self.auto_export) {
                        self.export(false);
                        let txt_status = self.status.clone();
                        self.export(true);
                        self.status = format!("{} · {}", self.status, txt_status);
                    }
                    if self.tab == Tab::SelfTest {
                        self.tab = Tab::Findings;
                    }
                }
                Msg::SelfTest(Ok(res)) => {
                    self.status = format!("Self-test done: {} of {} rules fired as expected.", res.passed, res.checks.len());
                    self.self_test = Some(*res);
                    self.tab = Tab::SelfTest;
                }
                Msg::SelfTest(Err(e)) => self.status = format!("The self-test failed: {e}"),
            }
            self.rx = None;
        }
    }

    fn poll_sudo(&mut self, ctx: &egui::Context) {
        let Some(rx) = &self.sudo_result else { return };
        if let Ok(res) = rx.try_recv() {
            self.sudo_result = None;
            match res {
                // The root version has started in a new window – close this one.
                Ok(()) => ctx.send_viewport_cmd(egui::ViewportCommand::Close),
                Err(msg) => self.sudo_note = Some(msg),
            }
        }
    }

    fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let busy = self.busy();
        let Some(shot) = &mut self.shot else { return };
        shot.frames += 1;
        ctx.request_repaint();
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
        if shot.done.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        // a fast screen draws thousands of frames while the scan runs, so the limit is a time
        let ready = (shot.frames >= 120 && !busy) || ctx.input(|i| i.time) >= 15.0;
        if ready && !shot.requested {
            shot.requested = true;
            let path = shot.path.clone();
            let done = shot.done.clone();
            let ctx2 = ctx.clone();
            ctx.request_screenshot(move |img| {
                if let Err(e) = save_png(&path, &img) {
                    eprintln!("scanner: could not save the screenshot: {}", scanner::display::text(&e));
                }
                done.store(true, Ordering::SeqCst);
                ctx2.request_repaint();
            });
        }
    }

    // ------------------------------------------------------------- vyer

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            shield(ui);
            ui.vertical(|ui| {
                ui.label(RichText::new("Scanner").size(22.0).strong().color(Color32::WHITE));
                ui.label(RichText::new("Read-only intrusion and backdoor scanner for Debian 13 (Trixie)").color(MUTED));
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let as_root = self.is_root || self.report.as_ref().is_some_and(|r| r.running_as_root);
                let (txt, col) = if self.is_root {
                    ("● Running as root – full coverage", OK)
                } else if as_root {
                    ("● Scanned as administrator – full coverage", OK)
                } else {
                    ("● Not root – limited view", WARN)
                };
                if self.helper {
                    let b = egui::Button::new(RichText::new("🔑  Scan as administrator").strong().color(Color32::WHITE)).fill(ACCENT);
                    if ui
                        .add_enabled(!self.busy(), b)
                        .on_hover_text("The desktop asks for the administrator password; the scan then runs as root in a small helper, and this window stays yours.")
                        .clicked()
                    {
                        self.as_admin = true;
                        let ctx = ui.ctx().clone();
                        self.start_scan(&ctx);
                    }
                } else if !self.is_root {
                    let waiting = self.sudo_result.is_some();
                    let label = if waiting { "Waiting for password …" } else { "🔑  Restart with sudo" };
                    let b = egui::Button::new(RichText::new(label).strong().color(Color32::WHITE)).fill(ACCENT);
                    if ui
                        .add_enabled(!waiting, b)
                        .on_hover_text("Asks for your sudo password and restarts the scanner with root privileges.")
                        .clicked()
                    {
                        let ctx = ui.ctx().clone();
                        self.restart_with_sudo(&ctx, None);
                    }
                }
                pill(ui, txt, col);
                if let Some(r) = &self.report {
                    ui.label(RichText::new(format!("{}  ·  {}  ·  kernel {}", r.hostname, r.os, r.kernel)).color(MUTED));
                }
            });
        });
        for note in self.sudo_note.iter().chain(&self.scan_warning) {
            ui.label(RichText::new(scanner::display::text(note)).color(WARN));
        }
        // the helper works in the background: say so, so that nobody thinks the window hangs
        if let Some(job) = &self.helper_job {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new());
                ui.label(RichText::new(format!("Administrator helper: waiting for the password, then {} …", job.doing)).color(ACCENT));
            });
        }
        self.nightly_line(ui);
        ui.add_space(6.0);
    }

    fn side_panel(&mut self, ui: &mut egui::Ui) {
        let ctx = ui.ctx().clone();
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            ui.add_space(6.0);
            let full = egui::Button::new(RichText::new("⚡  Full scan + save report").size(15.0).strong().color(Color32::WHITE))
                .fill(ACCENT)
                .min_size(egui::vec2(ui.available_width(), 34.0));
            if ui
                .add_enabled(!self.busy(), full)
                .on_hover_text("Runs everything: all modules, the deep PID scan and every installed external tool (can take a few minutes), and saves the report as JSON and text.")
                .clicked()
            {
                for (_, on) in &mut self.modules {
                    *on = true;
                }
                self.deep_pid = true;
                for (_, path, on) in &mut self.tools {
                    *on = path.is_some();
                }
                self.auto_export = true;
                self.start_scan(&ctx);
            }
            ui.label(RichText::new(format!("Saved to {}", self.export_path)).small().color(MUTED));
            ui.add_space(8.0);
            section(ui, "Modules");
            for (m, on) in &mut self.modules {
                ui.checkbox(on, RichText::new(m.label()).strong());
                ui.indent(m.id(), |ui| {
                    ui.label(RichText::new(m.describe()).small().color(MUTED));
                });
            }
            ui.checkbox(&mut self.deep_pid, "Deep PID scan (slow)");

            ui.add_space(8.0);
            section(ui, "External Debian tools");
            for (t, path, on) in &mut self.tools {
                let found = path.is_some();
                ui.add_enabled_ui(found, |ui| {
                    ui.checkbox(on, RichText::new(t.binary()).strong());
                });
                ui.indent(t.binary(), |ui| {
                    if found {
                        ui.label(RichText::new(t.describe()).small().color(MUTED));
                    } else {
                        ui.label(RichText::new(format!("missing – apt install {}", t.binary())).small().color(WARN));
                    }
                });
            }

            ui.add_space(8.0);
            section(ui, "Baseline");
            match scanner::autobaseline::default_if_exists() {
                Some(p) => ui.label(RichText::new(format!("✔ Automatic baseline in use: {}", p.display())).small().color(OK)),
                None if self.is_root => ui.label(RichText::new("The nightly scan saves a baseline by itself.").small().color(MUTED)),
                None => ui.label(RichText::new("The baseline is made automatically by the nightly scan.").small().color(MUTED)),
            };
            ui.label(RichText::new("A baseline helps most when it is saved on a freshly installed computer you trust: later scans then show only what changed.").small().color(MUTED));
            let which = if self.is_root { "Compare with another file that only root can change, e.g. in /var/lib/scanner (empty = the automatic baseline)" } else { "Compare with another file (empty = the automatic baseline)" };
            ui.label(RichText::new(which).small().color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut self.baseline_compare).hint_text(scanner::autobaseline::DEFAULT_PATH).desired_width(f32::INFINITY));
            ui.label(RichText::new("Save the latest scan as the new baseline (e.g. after updates)").small().color(MUTED));
            ui.add(egui::TextEdit::singleline(&mut self.baseline_save).desired_width(f32::INFINITY));
            let can_save = self.report.is_some() && !self.baseline_save.trim().is_empty();
            if ui.add_enabled(can_save, egui::Button::new("Save baseline")).clicked() {
                let target = Path::new(self.baseline_save.trim()).to_path_buf();
                if self.helper && target.starts_with("/var/lib/scanner") {
                    // root's folder: the helper scans and saves it itself, only among the saved ones
                    match saved_baseline_name(&target) {
                        Some(name) => self.save_baseline_as_admin(name, false),
                        None => {
                            self.status = format!(
                                "Not saved: a baseline from the window goes in /var/lib/scanner/saved/NAME.json (a-z, 0-9 and -), such as {SAVED_EXAMPLE}. The automatic baseline is the nightly scan's own."
                            )
                        }
                    }
                } else if let Some(r) = &self.report {
                    let path = PathBuf::from(self.baseline_save.trim());
                    self.status = match Baseline::from_report(r).save(&path) {
                        Ok(_) => {
                            let missing: Vec<&str> = ModuleId::CORE.iter().filter(|m| !r.modules.iter().any(|x| x == m.id())).map(|m| m.id()).collect();
                            let others = if scanner::baseline::distrust(&path).is_some() { " – others can change that file, so a scan as root will not compare against it; save it in /var/lib/scanner/ for that" } else { "" };
                            format!(
                                "Baseline saved to {} ({} SUID/SGID files, {} persistence files){}{others}",
                                path.display(),
                                r.inventory.suid.len(),
                                r.inventory.persistence_files.len(),
                                if missing.is_empty() { String::new() } else { format!(" – note: {} was not included", missing.join(", ")) }
                            )
                        }
                        Err(e) => format!("Could not save the baseline: {e}"),
                    };
                }
            }

            ui.add_space(8.0);
            section(ui, "Whitelist");
            ui.add(egui::TextEdit::singleline(&mut self.cfg_path).hint_text("/etc/scanner/whitelist.toml").desired_width(f32::INFINITY));
            ui.horizontal(|ui| {
                if ui.button("Load").clicked() {
                    let p = PathBuf::from(self.cfg_path.trim());
                    self.status = match scanner::config::load_whitelist(&p) {
                        Ok(c) => {
                            self.cfg = c;
                            format!("Whitelist {} loaded.", p.display())
                        }
                        Err(e) => format!("{e}"),
                    };
                }
                if ui.button("Defaults").clicked() {
                    self.cfg = Config::default();
                    self.status = "The Debian 13 default whitelist is used.".into();
                }
            });
            ui.label(RichText::new(format!("{} known SUID files · {} allowed ports", self.cfg.allowed_suid.len(), self.cfg.allowed_listen_ports.len())).small().color(MUTED));
            let findings = self.cfg.ignore_findings.len() + self.cfg.approved_findings.len();
            let trusted = self.cfg.trusted_by_you();
            ui.label(RichText::new(format!("Hidden by you: {findings} finding(s), {} rule(s), {} trusted program(s)", self.cfg.ignore_rules.len(), trusted.len())).small().color(MUTED));
            ui.label(RichText::new(format!("\"Hide\" saves to {}", self.whitelist_target().display())).small().color(MUTED));
            self.hidden_list(ui, &trusted);

            ui.add_space(8.0);
            section(ui, "Root to scan");
            ui.add(egui::TextEdit::singleline(&mut self.root_path).desired_width(f32::INFINITY));
            ui.label(RichText::new("\"/\" = this system. Another directory is for mounted disks or tests.").small().color(MUTED));

            ui.add_space(14.0);
            let busy = self.busy();
            let big = egui::Button::new(RichText::new("▶  Start scan").size(16.0).strong().color(Color32::WHITE)).fill(ACCENT).min_size(egui::vec2(ui.available_width(), 36.0));
            if ui.add_enabled(!busy, big).clicked() {
                self.start_scan(&ctx);
            }
            let st = egui::Button::new("🧪  Run self-test in a sandbox").min_size(egui::vec2(ui.available_width(), 30.0));
            if ui.add_enabled(!busy, st).on_hover_text("Builds a made-up system with harmless test artefacts in a temporary directory and checks that the rules fire. Nothing on the computer is changed.").clicked() {
                self.start_self_test(&ctx);
            }
            ui.add_space(6.0);
            ui.label(RichText::new("The scanner only reads. It never changes, stops or removes anything.").small().color(MUTED));
        });
    }

    fn verdict_banner(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        let v = r.verdict();
        let (col, icon) = match v.level {
            VerdictLevel::Clean => (OK, "✔"),
            VerdictLevel::Minor => (sev_color(Severity::Low), "ℹ"),
            VerdictLevel::Attention => (sev_color(Severity::High), "⚠"),
            VerdictLevel::Alarm => (sev_color(Severity::Critical), "✖"),
        };
        egui::Frame::new()
            .fill(col.linear_multiply(0.14))
            .stroke(Stroke::new(1.0, col))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(14, 10))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(icon).size(26.0).strong().color(col));
                    ui.add_space(4.0);
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&v.headline).size(17.0).strong().color(Color32::WHITE));
                        ui.label(RichText::new(&v.detail).color(TEXT));
                    });
                });
            });
    }

    /// The four severity cards (click one to show only that severity) and the totals card.
    fn summary_cards(&mut self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        let counts: Vec<usize> = Severity::ALL_DESC.iter().map(|s| r.summary.count(*s)).collect();
        let (total, secs, procs) = (r.summary.total, r.duration_ms as f64 / 1000.0, r.inventory.process_count);
        let mut clicked: Option<usize> = None;
        let only = |show: &[bool; 5], i: usize| show.iter().enumerate().all(|(j, on)| *on == (j == i));
        let show = self.show_sev;
        ui.columns(6, |cols| {
            for (i, sev) in Severity::ALL_DESC.iter().enumerate() {
                let n = counts[i];
                let active = only(&show, i);
                let resp = egui::Frame::new()
                    .fill(if active { CARD_HI } else { CARD })
                    .stroke(Stroke::new(if active { 2.0 } else { 1.0 }, if n > 0 || active { sev_color(*sev) } else { BORDER }))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(&mut cols[i], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(n.to_string()).size(26.0).strong().color(if n > 0 { sev_color(*sev) } else { MUTED }));
                            ui.label(RichText::new(sev.label()).color(MUTED));
                        });
                    })
                    .response
                    .interact(egui::Sense::click())
                    .on_hover_text(format!("Show only {} findings (click again to show all)", sev.label().to_lowercase()));
                if resp.clicked() {
                    clicked = Some(i);
                }
            }
            egui::Frame::new().fill(CARD).stroke(Stroke::new(1.0, BORDER)).corner_radius(CornerRadius::same(8)).inner_margin(Margin::symmetric(12, 8)).show(&mut cols[5], |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(total.to_string()).size(26.0).strong());
                    ui.vertical(|ui| {
                        ui.label(RichText::new(format!("in {secs:.0} s")).small().color(MUTED));
                        ui.label(RichText::new(format!("{procs} PIDs")).small().color(MUTED));
                    });
                });
            });
        });
        if let Some(i) = clicked {
            if only(&self.show_sev, i) {
                self.show_sev = DEFAULT_SHOWN;
            } else {
                self.show_sev = [false; 5];
                self.show_sev[i] = true;
            }
            self.tab = Tab::Findings;
        }
    }

    fn findings_view(&mut self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else {
            ui.label("No scan yet.");
            return;
        };
        let mut modules: Vec<String> = r.findings.iter().map(|f| f.module.clone()).collect();
        modules.sort();
        modules.dedup();
        ui.horizontal(|ui| {
            for (i, sev) in Severity::ALL_DESC.iter().enumerate() {
                let on = self.show_sev[i];
                let b = egui::Button::new(RichText::new(sev.label()).color(if on { Color32::BLACK } else { MUTED }).strong())
                    .fill(if on { sev_color(*sev) } else { CARD })
                    .corner_radius(CornerRadius::same(10));
                if ui.add(b).clicked() {
                    self.show_sev[i] = !on;
                }
            }
            ui.add_space(10.0);
            egui::ComboBox::from_id_salt("modfilter").selected_text(format!("Module: {}", self.module_filter)).show_ui(ui, |ui| {
                ui.selectable_value(&mut self.module_filter, "all".to_string(), "all");
                for m in &modules {
                    ui.selectable_value(&mut self.module_filter, m.clone(), m);
                }
            });
            ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search title, evidence, rule …").desired_width(240.0));
            if r.baseline_compared.is_some() {
                ui.checkbox(&mut self.only_changes, "Only changes since the baseline");
            }
        });
        ui.add_space(6.0);
        let q = self.search.to_lowercase();
        let visible: Vec<usize> = r
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                let idx = Severity::ALL_DESC.iter().position(|s| *s == f.severity).unwrap_or(4);
                self.show_sev[idx]
                    && (self.module_filter == "all" || f.module == self.module_filter)
                    && (!self.only_changes || r.baseline_compared.is_none() || f.module == scanner::baseline::MODULE)
                    && (q.is_empty() || f.title.to_lowercase().contains(&q) || f.evidence.to_lowercase().contains(&q) || f.rule.to_lowercase().contains(&q))
            })
            .map(|(i, _)| i)
            .collect();
        if visible.is_empty() {
            ui.add_space(20.0);
            ui.label(RichText::new(if r.findings.is_empty() { "No findings. Compare against a baseline regularly to detect changes." } else { "No findings match the filter." }).color(MUTED));
            return;
        }
        // findings that a linked one builds on are listed under it, folded away, as long as that
        // one is shown itself
        let parent_of: Vec<Option<usize>> = r
            .findings
            .iter()
            .map(|f| {
                let title = f.part_of.as_ref()?;
                visible.iter().copied().find(|&i| r.findings[i].rule == scanner::modules::correlate::SAME_PROGRAM && &r.findings[i].title == title)
            })
            .collect();
        let top: Vec<usize> = visible.iter().copied().filter(|&i| parent_of[i].is_none()).collect();
        let selected = match self.selected {
            Some(s) if visible.contains(&s) => s,
            _ => top.first().copied().unwrap_or(visible[0]),
        };
        let ctx = ui.ctx().clone();
        let mut new_sel = None;
        let mut action = None;
        let mut fold = None;
        let height = ui.available_height();
        let list_w = (ui.available_width() * 0.44).clamp(300.0, 600.0);
        ui.horizontal_top(|ui| {
            ui.allocate_ui_with_layout(egui::vec2(list_w, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.set_min_height(height);
                egui::ScrollArea::vertical().id_salt("finding-list").auto_shrink([false, false]).show(ui, |ui| {
                    for &i in &top {
                        if list_row(ui, &r.findings[i], i == selected).clicked() {
                            new_sel = Some(i);
                        }
                        let under: Vec<usize> = visible.iter().copied().filter(|&j| parent_of[j] == Some(i)).collect();
                        if under.is_empty() {
                            continue;
                        }
                        let title = &r.findings[i].title;
                        let open = self.unfolded.contains(title);
                        let label = format!("{}  {}", if open { "⏷" } else { "⏵" }, scanner::report::related(under.len()));
                        ui.horizontal(|ui| {
                            ui.add_space(14.0);
                            if ui.add(egui::Button::new(RichText::new(label).color(MUTED)).frame(false)).clicked() {
                                fold = Some(title.clone());
                            }
                        });
                        if open {
                            for j in under {
                                ui.horizontal(|ui| {
                                    ui.add_space(18.0);
                                    if list_row(ui, &r.findings[j], j == selected).clicked() {
                                        new_sel = Some(j);
                                    }
                                });
                            }
                        }
                    }
                });
            });
            ui.add_space(6.0);
            let w = ui.available_width();
            ui.allocate_ui_with_layout(egui::vec2(w, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::Frame::new().fill(CARD).stroke(Stroke::new(1.0, BORDER)).corner_radius(CornerRadius::same(8)).inner_margin(Margin::same(14)).show(ui, |ui| {
                    ui.set_min_size(egui::vec2(ui.available_width(), height - 30.0));
                    egui::ScrollArea::vertical().id_salt("finding-detail").auto_shrink([false, false]).show(ui, |ui| {
                        action = finding_detail(ui, &ctx, &r.findings[selected]);
                    });
                });
            });
        });
        self.selected = Some(new_sel.unwrap_or(selected));
        if let Some(title) = fold {
            if !self.unfolded.remove(&title) {
                self.unfolded.insert(title);
            }
        }
        match action {
            // a whole rule is hidden only after the person confirmed it
            Some(HideAction::AskRule { rule, severity }) => {
                // the id is typed for a High or Critical finding, and for every rule that can be one
                let strict = severity >= Severity::High || scanner::helper::rule_needs_confirmation(&rule);
                self.rule_confirm = Some(RuleConfirm { rule, strict, typed: String::new() })
            }
            Some(a) => self.apply_hide(a),
            None => {}
        }
    }

    /// Where "Hide" saves the whitelist: the file that was loaded, else the system file as
    /// root (also used by the systemd timer), else ~/.config/scanner/whitelist.toml.
    fn whitelist_target(&self) -> PathBuf {
        if !self.cfg_path.trim().is_empty() {
            return PathBuf::from(self.cfg_path.trim());
        }
        if self.is_root || self.helper {
            PathBuf::from(scanner::config::SYSTEM_WHITELIST)
        } else {
            scanner::config::user_whitelist_path().unwrap_or_else(|| PathBuf::from("whitelist.toml"))
        }
    }

    /// Make one change to the whitelist and save it. Root's whitelist, as yourself, is changed by
    /// the helper: the window sends only the change (never the whole file), the helper reads the
    /// whitelist itself, and the window reads the result back.
    fn change_whitelist(&mut self, change: scanner::helper::Request, after: AfterHelper) {
        let path = self.whitelist_target();
        if !self.is_root && self.helper && path == Path::new(scanner::config::SYSTEM_WHITELIST) {
            // answered in poll_helper, which then reads the whitelist again
            self.start_helper(change, after, "changing the whitelist");
            return;
        }
        let saved = self.change_own_whitelist(&change, &path);
        self.whitelist_changed(after, saved);
    }

    /// A whitelist of the window's own (or root's, when the window runs as root): changed here.
    fn change_own_whitelist(&mut self, change: &scanner::helper::Request, path: &Path) -> Result<PathBuf, String> {
        let path = path.to_path_buf();
        scanner::helper::apply(change, &mut self.cfg);
        let body = self.cfg.to_toml().map_err(|e| e.to_string())?;
        let text = format!("# Whitelist for scanner (Debian 13 \"Trixie\"), saved from the window.\n# Remove a line from ignore_findings / ignore_rules, or an [[approved_findings]] entry, to show\n# those findings again.\n\n{body}");
        // a personal whitelist is written as the person, also from the window running as root
        scanner::saving::save(&path, text.as_bytes()).map_err(|e| e.to_string())?;
        scanner::config_update::write_record(&path).map_err(|e| e.to_string())?;
        self.cfg_path = path.display().to_string();
        Ok(path)
    }

    /// The offline lab's test of the helper: the report and the window's note, then close.
    fn write_lab_report(&mut self, path: &Path) {
        let json = self.report.as_ref().and_then(|r| r.to_json().ok()).unwrap_or_default();
        let note = self.sudo_note.clone().unwrap_or_default();
        let written = std::fs::write(path, json).and_then(|_| std::fs::write(path.with_extension("note"), note));
        if let Err(e) = written {
            eprintln!("scanner: the lab report could not be written: {e}");
        }
        self.close_now = true;
    }

    /// Save a baseline in /var/lib/scanner/saved through the helper. One of that name that is
    /// there already is replaced only after the person said yes.
    fn save_baseline_as_admin(&mut self, name: String, replace: bool) {
        let request = scanner::helper::Request::SaveBaseline { name: name.clone(), replace };
        self.start_helper(request, AfterHelper::Baseline { name }, "saving the baseline (the helper scans first; this takes a few minutes)");
    }

    /// Ask the helper in a thread of its own. False when another request is still going on.
    fn start_helper(&mut self, request: scanner::helper::Request, after: AfterHelper, doing: &'static str) -> bool {
        if self.helper_job.is_some() {
            self.status = "The administrator helper is still busy with the last request: wait for it to finish.".into();
            return false;
        }
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            let _ = tx.send(scanner::helper::call(&request));
        });
        self.status = format!("Waiting for the administrator password, then {doing} …");
        self.helper_job = Some(HelperJob { rx, after, doing });
        true
    }

    /// The helper's answer, when it has come.
    fn poll_helper(&mut self) {
        let Some(job) = &self.helper_job else { return };
        let Ok(answer) = job.rx.try_recv() else { return };
        let Some(job) = self.helper_job.take() else { return };
        match job.after {
            AfterHelper::Baseline { name } => {
                self.status = match answer {
                    Ok(reply) if reply.already_there => {
                        self.replace_confirm = Some(name);
                        "A saved baseline of that name is there already.".to_string()
                    }
                    Ok(reply) => format!("Baseline saved by the administrator helper to {}", reply.saved.unwrap_or_default()),
                    Err(why) => format!("Could not save the baseline: {why}"),
                };
            }
            AfterHelper::Nightly => {
                let read = answer.and_then(|reply| reply.report.map(|r| (PathBuf::from(nightly::REPORT_DIR), *r)).ok_or_else(|| "the helper sent no report".to_string()));
                self.show_nightly_report(read);
            }
            after @ AfterHelper::Whitelist { .. } => {
                let path = PathBuf::from(scanner::config::SYSTEM_WHITELIST);
                let saved = answer.and_then(|_| {
                    // read back what the helper wrote
                    self.cfg = scanner::config::load_whitelist(&path).map_err(|e| format!("it was changed, but could not be read again: {e}"))?;
                    self.cfg_path = path.display().to_string();
                    Ok(path)
                });
                self.whitelist_changed(after, saved);
            }
        }
    }

    /// After a change to the whitelist: what it hides is taken out of the report shown, and the
    /// status line says what happened.
    fn whitelist_changed(&mut self, after: AfterHelper, saved: Result<PathBuf, String>) {
        let AfterHelper::Whitelist { action, what } = after else { return };
        let saved = match saved {
            Ok(path) => path,
            Err(e) => {
                self.status = if action.is_some() { format!("Nothing was hidden: the whitelist could not be changed: {e}") } else { format!("{what} for now, but the whitelist could not be saved: {e}") };
                return;
            }
        };
        let Some(action) = action else {
            self.status = format!("{what} ({}). Run a scan to see it.", saved.display());
            return;
        };
        if let Some(r) = &mut self.report {
            let cfg = &self.cfg;
            // trust covers the installed program: while another one of the same name listens,
            // its finding has to stay
            let connections = &r.inventory.connections;
            let installed_only = |name: &str| connections.iter().filter(|c| c.listening && c.process.as_deref() == Some(name)).all(|c| cfg.is_listen_process_allowed(name, c.exe.as_deref()));
            r.findings.retain_mut(|f| {
                let trusted_process = matches!(&action, HideAction::Process(n) if f.rule == "NET-LISTEN-UNKNOWN" && process_in_title(&f.title).as_deref() == Some(n.as_str()) && installed_only(n));
                // hidden, or marked at once with what the approvals now leave of it
                cfg.judge(f) && !trusted_process
            });
            r.finalize();
        }
        self.selected = None;
        self.status = format!("{what}. Saved in {} – later scans and the nightly timer use it too.", saved.display());
    }

    /// Ask before a saved baseline is replaced.
    fn replace_dialog(&mut self, ctx: &egui::Context) {
        let Some(name) = self.replace_confirm.clone() else { return };
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("replace-baseline")).show(ctx, |ui| {
            ui.set_max_width(440.0);
            ui.label(RichText::new(format!("Replace the saved baseline \"{name}\"?")).size(17.0).strong());
            ui.add_space(6.0);
            ui.label("A saved baseline of that name is there already. Scans that compare with it will then show only what changed after now.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.button("Replace it").clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => {
                self.replace_confirm = None;
                self.save_baseline_as_admin(name, true);
            }
            Some(false) => {
                self.replace_confirm = None;
                self.status = "The saved baseline was left as it was.".into();
            }
            None => {}
        }
    }

    /// Everything you hid, each with its own "Show again", and a button for all of it.
    fn hidden_list(&mut self, ui: &mut egui::Ui, trusted: &[String]) {
        enum Undo {
            Rule(String),
            Approval(usize),
            Finding(String),
            Process(String),
            Everything,
        }
        let mut undo = None;
        let row = |ui: &mut egui::Ui, kind: &str, text: &str, undo: &mut Option<Undo>, what: Undo| {
            ui.horizontal(|ui| {
                if ui.small_button("Show again").clicked() {
                    *undo = Some(what);
                }
                ui.label(RichText::new(format!("{kind}: {text}")).small()).on_hover_text(text);
            });
        };
        let nothing = self.cfg.ignore_rules.is_empty() && self.cfg.approved_findings.is_empty() && self.cfg.ignore_findings.is_empty() && trusted.is_empty();
        if !nothing {
            egui::CollapsingHeader::new("Hidden by you").id_salt("hidden-by-you").show(ui, |ui| {
                for rule in &self.cfg.ignore_rules {
                    row(ui, "rule", rule, &mut undo, Undo::Rule(rule.clone()));
                }
                for (i, a) in self.cfg.approved_findings.iter().enumerate() {
                    row(ui, "approved", &format!("{} · {}", a.rule, a.title), &mut undo, Undo::Approval(i));
                }
                for key in &self.cfg.ignore_findings {
                    row(ui, "finding", &key.replace('|', " · "), &mut undo, Undo::Finding(key.clone()));
                }
                for name in trusted {
                    row(ui, "trusted program", name, &mut undo, Undo::Process(name.clone()));
                }
                ui.add_space(4.0);
                if ui.button("Show everything again").clicked() {
                    undo = Some(Undo::Everything);
                }
            });
        }
        let Some(undo) = undo else { return };
        use scanner::helper::Request;
        let (what, change) = match undo {
            Undo::Rule(rule) => (format!("{rule} findings are shown again"), Request::ShowRule { rule }),
            Undo::Approval(i) => match self.cfg.approved_findings.get(i) {
                Some(a) => (format!("The approval of \"{}\" is taken back", a.title), Request::UnapproveFinding { rule: a.rule.clone(), title: a.title.clone() }),
                None => return,
            },
            Undo::Finding(key) => ("The finding is shown again".to_string(), Request::ShowFinding { key }),
            Undo::Process(name) => (format!("{name}'s listening ports are no longer trusted"), Request::UntrustListenProcess { name }),
            Undo::Everything => ("Nothing is hidden any more".to_string(), Request::ShowEverything {}),
        };
        self.change_whitelist(change, AfterHelper::Whitelist { action: None, what });
    }

    fn apply_hide(&mut self, action: HideAction) {
        use scanner::helper::Request;
        let change = match &action {
            HideAction::One(f) => Request::ApproveFinding { rule: f.rule.clone(), title: f.title.clone(), severity: f.severity, subjects: f.subjects.clone() },
            HideAction::AskRule { .. } => return,
            HideAction::Rule { rule, confirmed } => Request::HideRule { rule: rule.clone(), confirm_rule_id: confirmed.clone() },
            HideAction::Process(name) => Request::TrustListenProcess { name: name.clone() },
        };
        let what = match &action {
            HideAction::One(finding) => {
                if finding.severity >= Severity::High && finding.rests_on_claim() {
                    "The finding is approved. It stays listed as Low, because it rests on what the process says about itself"
                } else if finding.subjects.is_empty() {
                    "The finding is hidden unless it grows more serious"
                } else {
                    "The finding is hidden until something new is added to it or it grows more serious"
                }
            }
            HideAction::AskRule { .. } => return,
            HideAction::Rule { .. } => "Every finding of that rule is hidden",
            HideAction::Process(_) => "The program's listening ports are trusted",
        };
        // refused, or not saved: nothing is hidden (whitelist_changed says so)
        self.change_whitelist(change, AfterHelper::Whitelist { action: Some(action), what: what.to_string() });
    }

    fn tabs(&mut self, ui: &mut egui::Ui) {
        let (nf, nn, ns, np, nnotes) = match &self.report {
            Some(r) => (r.findings.len(), r.inventory.connections.len(), r.inventory.suid.len(), r.inventory.units.len(), r.notes.len()),
            None => (0, 0, 0, 0, 0),
        };
        ui.horizontal(|ui| {
            for (tab, label) in [
                (Tab::Findings, format!("Findings ({nf})")),
                (Tab::Network, format!("Network ({nn})")),
                (Tab::Suid, format!("SUID/SGID ({ns})")),
                (Tab::Persistence, format!("Persistence ({np})")),
                (Tab::Notes, format!("Notes ({nnotes})")),
                (Tab::SelfTest, "Self-test".to_string()),
            ] {
                let selected = self.tab == tab;
                let text = RichText::new(label).strong().color(if selected { Color32::WHITE } else { MUTED });
                let b = egui::Button::new(text).fill(if selected { CARD_HI } else { Color32::TRANSPARENT }).stroke(if selected { Stroke::new(1.0, ACCENT) } else { Stroke::NONE });
                if ui.add(b).clicked() {
                    self.tab = tab;
                }
            }
        });
    }

    fn network_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        if r.inventory.connections.is_empty() {
            ui.label(RichText::new("No connections (run the Network and hidden processes module).").color(MUTED));
            return;
        }
        let mut conns = r.inventory.connections.clone();
        conns.sort_by(|a, b| b.listening.cmp(&a.listening).then(a.local_port.cmp(&b.local_port)));
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("net").striped(true).num_columns(8).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["Proto", "Local address", "Remote address", "State", "PID", "UID", "Process", "Command line"] {
                    ui.label(RichText::new(h).strong().color(MUTED));
                }
                ui.end_row();
                for c in conns.iter().take(2000) {
                    ui.label(&c.proto);
                    ui.monospace(format!("{}:{}", c.local_addr, c.local_port));
                    ui.monospace(if c.listening { "—".to_string() } else { format!("{}:{}", c.remote_addr, c.remote_port) });
                    ui.label(RichText::new(&c.state).color(if c.listening { ACCENT } else { TEXT }));
                    ui.label(c.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()));
                    ui.label(c.uid.to_string());
                    ui.label(scanner::display::line(c.process.as_deref().unwrap_or("unknown")));
                    ui.label(RichText::new(scanner::modules::common::clip(&scanner::display::line(c.cmdline.as_deref().unwrap_or("")), 70)).small().color(MUTED));
                    ui.end_row();
                }
            });
        });
    }

    fn suid_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        if r.inventory.suid.is_empty() {
            ui.label(RichText::new("No SUID/SGID list yet – tick \"File permissions and SUID/SGID\" and scan again.").color(MUTED));
            return;
        }
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("suid").striped(true).num_columns(6).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["Path", "Type", "Mode", "Owner", "Known", "SHA-256"] {
                    ui.label(RichText::new(h).strong().color(MUTED));
                }
                ui.end_row();
                for e in &r.inventory.suid {
                    let known = self.cfg.is_suid_allowed(&e.path);
                    ui.monospace(scanner::display::line(&e.path));
                    ui.label(match (e.suid, e.sgid) {
                        (true, true) => "SUID+SGID",
                        (true, false) => "SUID",
                        _ => "SGID",
                    });
                    ui.monospace(&e.mode);
                    ui.label(format!("{}:{}", e.uid, e.gid));
                    ui.label(RichText::new(if known { "yes" } else { "no" }).color(if known { OK } else { WARN }));
                    ui.monospace(RichText::new(e.sha256.as_deref().map(|h| &h[..16.min(h.len())]).unwrap_or("?")).color(MUTED));
                    ui.end_row();
                }
            });
        });
    }

    fn persistence_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        ui.label(RichText::new(format!("{} files that control automatic execution were hashed for the baseline.", r.inventory.persistence_files.len())).color(MUTED));
        ui.add_space(4.0);
        if r.inventory.units.is_empty() {
            ui.label(RichText::new("No locally created systemd units were found.").color(MUTED));
            return;
        }
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("units").striped(true).num_columns(5).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["Unit", "Type", "Enabled", "Active", "Command"] {
                    ui.label(RichText::new(h).strong().color(MUTED));
                }
                ui.end_row();
                for u in &r.inventory.units {
                    ui.monospace(scanner::display::line(&u.name));
                    ui.label(scanner::display::line(&u.scope));
                    ui.label(if u.enabled { "yes" } else { "no" });
                    ui.label(match u.active {
                        Some(true) => "yes",
                        Some(false) => "no",
                        None => "?",
                    });
                    ui.label(RichText::new(scanner::modules::common::clip(&scanner::display::line(&u.exec.join(" | ")), 90)).small().color(MUTED));
                    ui.end_row();
                }
            });
        });
    }

    fn notes_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            if r.notes.is_empty() {
                ui.label("No notes – everything could be read.");
            }
            for n in &r.notes {
                ui.label(format!("•  {}", scanner::display::text(n)));
            }
            ui.add_space(10.0);
            ui.label(RichText::new(format!("Modules: {}", r.modules.join(", "))).color(MUTED));
            if !r.tools_run.is_empty() {
                ui.label(RichText::new(format!("External tools: {}", r.tools_run.join(", "))).color(MUTED));
            }
            if let Some(b) = &r.baseline_compared {
                ui.label(RichText::new(format!("Baseline: {b}")).color(MUTED));
            }
        });
    }

    fn self_test_view(&mut self, ui: &mut egui::Ui) {
        let Some(st) = &self.self_test else {
            ui.add_space(8.0);
            ui.label("The self-test builds a made-up Debian system in a temporary directory with harmless test artefacts:");
            for l in [
                "• a bash process whose standard input/output is connected to a TCP connection (reverse shell)",
                "• a deleted binary in /tmp listening on port 31337, a fileless memfd process and a fake [kworker]",
                "• a systemd service with base64, a cron job with curl | sh and an rc.local that starts from /dev/shm",
                "• authorized_keys with command=, PermitRootLogin yes, pam_permit and an extra UID 0 account",
                "• a SUID file in /tmp and a new SUID file compared against a baseline",
            ] {
                ui.label(RichText::new(l).color(MUTED));
            }
            ui.add_space(8.0);
            ui.label("Then it checks that every rule fires. Nothing on the real system is read or changed.");
            ui.add_space(8.0);
            let ctx = ui.ctx().clone();
            if ui.add_enabled(!self.busy(), egui::Button::new("Run self-test now")).clicked() {
                self.start_self_test(&ctx);
            }
            return;
        };
        let all_ok = st.failed == 0;
        ui.label(RichText::new(format!("{} of {} rules fired as expected", st.passed, st.checks.len())).size(18.0).strong().color(if all_ok { OK } else { WARN }));
        ui.add_space(6.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("selftest").striped(true).num_columns(3).spacing([14.0, 4.0]).show(ui, |ui| {
                for c in &st.checks {
                    ui.label(RichText::new(if c.passed { "✔ OK" } else { "✘ FEL" }).strong().color(if c.passed { OK } else { sev_color(Severity::Critical) }));
                    ui.monospace(&c.rule);
                    ui.label(&c.what);
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            ui.label(RichText::new(format!("Sandbox report: {} findings ({} critical, {} high).", st.report.summary.total, st.report.summary.critical, st.report.summary.high)).color(MUTED));
        });
    }

    fn bottom_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
            if self.busy() {
                ui.add(egui::Spinner::new());
                let p = self.progress.lock().map(|p| p.clone()).unwrap_or_default();
                ui.label(RichText::new(p).color(ACCENT));
            } else {
                ui.label(RichText::new(scanner::display::line(&self.status)).color(MUTED));
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let has = self.report.is_some();
                if ui.add_enabled(has, egui::Button::new("Export text")).clicked() {
                    self.export(false);
                }
                if ui.add_enabled(has, egui::Button::new("Export HTML")).clicked() {
                    self.export_html();
                }
                if ui.add_enabled(has, egui::Button::new("Export JSON")).clicked() {
                    self.export(true);
                }
                ui.add(egui::TextEdit::singleline(&mut self.export_path).desired_width(240.0));
                ui.label(RichText::new("Report file:").color(MUTED));
            });
        });
        ui.add_space(4.0);
    }

    fn export_html(&mut self) {
        let Some(r) = &self.report else { return };
        let mut path = PathBuf::from(self.export_path.trim());
        path.set_extension("html");
        self.status = match scanner::saving::save(&path, r.to_html().as_bytes()) {
            Ok(()) => format!("The report was saved to {}", path.display()),
            Err(e) => format!("Could not save the report: {e}"),
        };
    }

    fn export(&mut self, json: bool) {
        let Some(r) = &self.report else { return };
        let mut path = PathBuf::from(self.export_path.trim());
        if !json && path.extension().map(|e| e == "json").unwrap_or(false) {
            path.set_extension("txt");
        }
        let text = if json { r.to_json().map_err(|e| e.to_string()) } else { Ok(r.to_text(false)) };
        let result = text.and_then(|t| scanner::saving::save(&path, t.as_bytes()).map_err(|e| e.to_string()));
        self.status = match result {
            Ok(()) => format!("The report was saved to {}", path.display()),
            Err(e) => format!("Could not save the report: {e}"),
        };
    }
}

impl eframe::App for ScannerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll();
        self.poll_sudo(&ctx);
        self.poll_helper();
        if self.helper_job.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
        if self.close_now {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
        self.handle_screenshot(&ctx);
        if self.busy() {
            ctx.request_repaint_after(std::time::Duration::from_millis(120));
        }
        self.draw(ui);
    }
}

impl ScannerApp {
    /// The whole window content.
    fn draw(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top").frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 4))).show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("bottom").frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 2))).show(ui, |ui| self.bottom_bar(ui));
        egui::Panel::left("left")
            .default_size(300.0)
            .resizable(true)
            .frame(egui::Frame::new().fill(PANEL).inner_margin(Margin::symmetric(12, 6)).stroke(Stroke::new(1.0, BORDER)))
            .show(ui, |ui| self.side_panel(ui));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(16, 10))).show(ui, |ui| {
            if self.report.is_none() && self.busy() {
                ui.add_space(60.0);
                ui.vertical_centered(|ui| {
                    ui.add(egui::Spinner::new().size(36.0));
                    ui.label(RichText::new(self.progress.lock().map(|p| p.clone()).unwrap_or_default()).size(16.0));
                });
                return;
            }
            self.verdict_banner(ui);
            ui.add_space(8.0);
            self.summary_cards(ui);
            ui.add_space(8.0);
            self.tabs(ui);
            ui.separator();
            match self.tab {
                Tab::Findings => self.findings_view(ui),
                Tab::Network => self.network_view(ui),
                Tab::Suid => self.suid_view(ui),
                Tab::Persistence => self.persistence_view(ui),
                Tab::Notes => self.notes_view(ui),
                Tab::SelfTest => self.self_test_view(ui),
            }
        });
        self.rule_dialog(ui.ctx());
        self.replace_dialog(ui.ctx());
    }

    /// Confirm hiding a whole rule (see [`RuleConfirm`]).
    fn rule_dialog(&mut self, ctx: &egui::Context) {
        let Some(ask) = &mut self.rule_confirm else { return };
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("hide-rule")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.label(RichText::new(format!("Hide every {} finding?", ask.rule)).size(17.0).strong());
            ui.add_space(6.0);
            ui.label(rule_warning(&ask.rule));
            ui.add_space(6.0);
            let allowed = if ask.strict {
                ui.label(RichText::new(format!("This rule can find something High or Critical. To hide it anyway, type {} below.", ask.rule)).strong());
                ui.add(egui::TextEdit::singleline(&mut ask.typed).hint_text(ask.rule.as_str()));
                ask.typed.trim() == ask.rule
            } else {
                true
            };
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                if ui.add_enabled(allowed, egui::Button::new(format!("Hide every {} finding", ask.rule))).clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => {
                let rule = std::mem::take(&mut ask.rule);
                let confirmed = ask.strict.then(|| ask.typed.trim().to_string());
                self.rule_confirm = None;
                self.apply_hide(HideAction::Rule { rule, confirmed });
            }
            Some(false) => self.rule_confirm = None,
            None => {}
        }
    }
}

/// The helper's scan request for these options, or None when the helper cannot do it (a
/// baseline outside /var/lib/scanner).
fn helper_scan(opts: &ScanOptions) -> Option<scanner::helper::Request> {
    let baseline = match &opts.baseline_compare {
        None => None,
        Some(path) => Some(baseline_name(path)?),
    };
    Some(scanner::helper::Request::Scan {
        modules: opts.modules.iter().map(|m| m.id().to_string()).collect(),
        tools: opts.tools.iter().map(|t| t.binary().to_string()).collect(),
        deep_pid_scan: opts.deep_pid_scan,
        baseline,
    })
}

/// The offline lab's test of the helper sets this (see `ScannerApp::lab_report`).
const LAB_REPORT_ENV: &str = "SCANNER_LAB_REPORT";

/// What the window offers to save a baseline as, when the helper saves it.
const SAVED_EXAMPLE: &str = "/var/lib/scanner/saved/my-baseline.json";

/// A baseline to compare with, by the name the helper takes: the automatic one
/// (/var/lib/scanner/baseline.json) is `baseline`, a saved one
/// (/var/lib/scanner/saved/NAME.json) is NAME.
fn baseline_name(path: &Path) -> Option<String> {
    if path == Path::new(scanner::autobaseline::DEFAULT_PATH) {
        return Some(scanner::helper::AUTOMATIC.to_string());
    }
    saved_baseline_name(path)
}

/// /var/lib/scanner/saved/NAME.json → NAME.
fn saved_baseline_name(path: &Path) -> Option<String> {
    let name = path.strip_prefix("/var/lib/scanner/saved").ok()?.to_str()?.strip_suffix(".json")?;
    (scanner::helper::valid_name(name) && name != scanner::helper::AUTOMATIC).then(|| name.to_string())
}

enum HideAction {
    One(Box<Finding>),
    /// "Hide every … finding" was pressed: ask first.
    AskRule { rule: String, severity: Severity },
    /// Confirmed: hide the whole rule. `confirmed` is the rule id the person typed, for a rule that
    /// can be High or Critical (the helper refuses such a rule without it).
    Rule { rule: String, confirmed: Option<String> },
    Process(String),
}

/// A request to the administrator helper that is going on, and what to do with its answer.
struct HelperJob {
    rx: Receiver<Result<scanner::helper::Reply, String>>,
    after: AfterHelper,
    /// What it is doing, for the window to say.
    doing: &'static str,
}

/// What the window does with the helper's answer.
enum AfterHelper {
    /// Saving a baseline: say where it went, or ask about replacing one of that name.
    Baseline { name: String },
    /// Opening the nightly report.
    Nightly,
    /// A change to the whitelist: from a hide button (`action`) or a "Show again".
    Whitelist { action: Option<HideAction>, what: String },
}

/// The question before a whole rule is hidden.
struct RuleConfirm {
    rule: String,
    /// For a rule of a High or Critical finding the rule's id has to be typed.
    strict: bool,
    typed: String,
}

/// What hiding a whole rule does, said before it is done.
fn rule_warning(rule: &str) -> String {
    format!(
        "Every {rule} finding will be hidden: in this window, in every later scan, and in the nightly scan, which then no longer \
         notifies you or runs your alert program about it. A new {rule} finding on this computer, including a real intrusion, \
         will not be shown until you choose \"Show again\" for this rule under Whitelist."
    )
}

/// "Unknown listening port tcp/1716 (kdeconnectd)" → "kdeconnectd"
fn process_in_title(title: &str) -> Option<String> {
    let start = title.rfind('(')?;
    let end = title.rfind(')')?;
    (end > start + 1).then(|| title[start + 1..end].to_string())
}

/// One compact, clickable row in the finding list.
fn list_row(ui: &mut egui::Ui, f: &Finding, selected: bool) -> egui::Response {
    let w = ui.available_width();
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(w, 50.0), egui::Sense::click());
    let card = rect.shrink2(egui::vec2(0.0, 2.0));
    let p = ui.painter_at(rect);
    let bg = if selected {
        CARD_HI
    } else if resp.hovered() {
        Color32::from_rgb(0x24, 0x2c, 0x37)
    } else {
        CARD
    };
    p.rect_filled(card, CornerRadius::same(6), bg);
    if selected {
        p.rect_stroke(card, CornerRadius::same(6), Stroke::new(1.0, ACCENT), egui::StrokeKind::Inside);
    }
    let c = sev_color(f.severity);
    p.rect_filled(egui::Rect::from_min_size(card.min, egui::vec2(4.0, card.height())), CornerRadius::same(2), c);
    let badge = p.layout_no_wrap(f.severity.label().to_uppercase(), egui::FontId::proportional(10.0), Color32::BLACK);
    let brect = egui::Rect::from_min_size(card.min + egui::vec2(12.0, 7.0), badge.size() + egui::vec2(10.0, 4.0));
    p.rect_filled(brect, CornerRadius::same(4), c);
    p.galley(brect.min + egui::vec2(5.0, 2.0), badge, Color32::BLACK);
    p.text(
        egui::pos2(brect.right() + 8.0, brect.center().y),
        egui::Align2::LEFT_CENTER,
        match f.approval_mark() {
            Some(mark) => format!("{} · {mark}", f.rule),
            None => format!("{} · {}", f.module, f.rule),
        },
        egui::FontId::proportional(11.0),
        if f.approval_mark().is_none() { MUTED } else { ACCENT },
    );
    p.text(
        egui::pos2(card.left() + 12.0, card.bottom() - 13.0),
        egui::Align2::LEFT_CENTER,
        &f.title,
        egui::FontId::proportional(14.0),
        Color32::WHITE,
    );
    resp.on_hover_text(&f.title)
}

/// The detail panel for the selected finding. Returns what to hide, if a button was pressed.
fn finding_detail(ui: &mut egui::Ui, ctx: &egui::Context, f: &Finding) -> Option<HideAction> {
    let mut action = None;
    let c = sev_color(f.severity);
    ui.horizontal_wrapped(|ui| {
        egui::Frame::new().fill(c).corner_radius(CornerRadius::same(4)).inner_margin(Margin::symmetric(8, 2)).show(ui, |ui| {
            ui.label(RichText::new(f.severity.label().to_uppercase()).small().strong().color(Color32::BLACK));
        });
        let level = if f.user_level { " · user level" } else { "" };
        ui.label(RichText::new(format!("{} · {}{level}", f.module, f.rule)).color(MUTED));
    });
    ui.add_space(6.0);
    ui.label(RichText::new(&f.title).size(18.0).strong().color(Color32::WHITE));
    ui.add_space(6.0);
    if let Some(mark) = f.approval_mark() {
        ui.label(RichText::new(mark).strong().color(ACCENT));
        if !f.new_since_approval.is_empty() {
            egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(4)).inner_margin(Margin::same(8)).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(f.new_since_approval.join("\n")).monospace().size(12.0));
            });
        }
        ui.add_space(8.0);
    }
    if !f.description.is_empty() {
        ui.label(RichText::new("What it means").strong().color(MUTED));
        ui.label(&f.description);
        ui.add_space(8.0);
    }
    if !f.evidence.is_empty() {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Evidence").strong().color(MUTED));
            if ui.small_button("Copy").clicked() {
                ctx.copy_text(f.evidence.clone());
            }
        });
        egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(4)).inner_margin(Margin::same(8)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(&f.evidence).monospace().size(12.0));
        });
        ui.add_space(8.0);
    }
    if !f.verify.is_empty() {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Check it yourself (run in a terminal)").strong().color(MUTED));
            if ui.small_button("Copy all").clicked() {
                ctx.copy_text(f.verify.iter().map(|v| v.as_str()).collect::<Vec<_>>().join("\n"));
            }
        });
        for v in &f.verify {
            ui.horizontal(|ui| {
                if ui.small_button("Copy").clicked() {
                    ctx.copy_text(v.to_string());
                }
                ui.label(RichText::new(format!("$ {v}")).monospace().size(12.0).color(ACCENT));
            });
        }
        ui.add_space(8.0);
    }
    ui.separator();
    // a change to the whitelist or the baseline: nothing may hide its report
    if !scanner::config::can_be_hidden(&f.rule) {
        ui.label(RichText::new("This finding cannot be hidden: it reports a change to what the scanner hides or compares with, and hiding it would let such a change silence itself. If you made the change, it goes away at the next nightly scan.").color(MUTED));
        return None;
    }
    ui.label(RichText::new("Checked it and it is fine on this machine?").strong().color(MUTED));
    ui.horizontal_wrapped(|ui| {
        if f.cannot_be_approved() {
            ui.label("This one cannot be approved: part of what it is about cannot be identified.");
        // approved already, and listed all the same: there is nothing more to approve
        } else if f.lowered_from.is_some() {
            ui.label("Approved. It stays listed because it rests on what the process says about itself.");
        } else if ui
            .button("Hide this finding")
            .on_hover_text(if f.severity >= Severity::High && f.rests_on_claim() {
                "Saved in the whitelist. It stays listed, as Low: another program can claim the same command line."
            } else if f.subjects.is_empty() {
                "Saved in the whitelist. It shows again if it grows more serious."
            } else {
                "Saved in the whitelist with what it is about now. It shows again if something new is added to it or it grows more serious."
            })
            .clicked()
        {
            action = Some(HideAction::One(Box::new(f.clone())));
        }
        if f.rule == "NET-LISTEN-UNKNOWN" {
            if let Some(name) = process_in_title(&f.title) {
                if ui
                    .button(format!("Trust all ports of {name}"))
                    .on_hover_text("Only while the program is installed under /usr; a copy elsewhere with the same name is still reported.")
                    .clicked()
                {
                    action = Some(HideAction::Process(name));
                }
            }
        }
        // for a serious finding the whole rule is out of the way, behind one more click
        if f.severity < Severity::High
            && ui
                .button(format!("Hide every {} finding", f.rule))
                .on_hover_text("Hides the whole rule, also in the nightly scan. You are asked to confirm.")
                .clicked()
        {
            action = Some(HideAction::AskRule { rule: f.rule.clone(), severity: f.severity });
        }
    });
    if f.severity >= Severity::High {
        ui.collapsing("More options…", |ui| {
            if ui
                .button(format!("Hide every {} finding", f.rule))
                .on_hover_text("Hides the whole rule, also in the nightly scan. You are asked to type the rule's id to confirm.")
                .clicked()
            {
                action = Some(HideAction::AskRule { rule: f.rule.clone(), severity: f.severity });
            }
        });
    }
    action
}

/// Where the report is saved by default: in the project's reports/ directory when the program runs
/// from its build directory (…/app/target/…), otherwise in the home directory of whoever started it
/// (also when it runs through sudo).
fn default_report_path() -> PathBuf {
    if let Ok(exe) = std::env::current_exe() {
        let s = exe.display().to_string();
        if let Some(idx) = s.find("/target/") {
            return PathBuf::from(&s[..idx]).join("reports").join("scanner-report.json");
        }
    }
    let home = std::env::var("SUDO_USER")
        .ok()
        .and_then(|u| scanner::procinfo::read_accounts(&SysRoot::live()).into_iter().find(|a| a.name == u).map(|a| a.home))
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join("scanner-report.json")
}

fn section(ui: &mut egui::Ui, title: &str) {
    ui.label(RichText::new(title.to_uppercase()).small().strong().color(ACCENT));
    ui.add_space(2.0);
}

fn pill(ui: &mut egui::Ui, text: &str, color: Color32) {
    egui::Frame::new().fill(color.linear_multiply(0.18)).stroke(Stroke::new(1.0, color)).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(10, 3)).show(ui, |ui| {
        ui.label(RichText::new(text).color(color).strong());
    });
}

/// A simple shield drawn with shapes (no image file).
fn shield(ui: &mut egui::Ui) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(40.0, 44.0), egui::Sense::hover());
    let p = ui.painter();
    let c = rect.center();
    let pts = vec![
        egui::pos2(c.x, rect.top() + 2.0),
        egui::pos2(rect.right() - 3.0, rect.top() + 9.0),
        egui::pos2(rect.right() - 5.0, c.y + 6.0),
        egui::pos2(c.x, rect.bottom() - 2.0),
        egui::pos2(rect.left() + 5.0, c.y + 6.0),
        egui::pos2(rect.left() + 3.0, rect.top() + 9.0),
    ];
    p.add(egui::Shape::convex_polygon(pts, ACCENT.linear_multiply(0.35), Stroke::new(2.0, ACCENT)));
    p.circle_stroke(egui::pos2(c.x - 2.0, c.y - 2.0), 7.0, Stroke::new(2.5, Color32::WHITE));
    p.line_segment([egui::pos2(c.x + 3.0, c.y + 3.0), egui::pos2(c.x + 9.0, c.y + 9.0)], Stroke::new(3.0, Color32::WHITE));
}

fn save_png(path: &std::path::Path, img: &egui::ColorImage) -> Result<(), String> {
    let [w, h] = img.size;
    let mut bytes = Vec::with_capacity(w * h * 4);
    for px in &img.pixels {
        bytes.extend_from_slice(&px.to_srgba_unmultiplied());
    }
    crate::offscreen::save_rgba(path, &bytes, w as u32, h as u32)
}

pub fn run(cfg: Config, cfg_path: Option<PathBuf>, screenshot: Option<PathBuf>, sudo_note: Option<String>, show_nightly: bool) -> anyhow::Result<()> {
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("Scanner – intrusion and backdoor scanner for Debian 13")
        .with_inner_size([1360.0, 860.0])
        .with_min_inner_size([960.0, 620.0]);
    if screenshot.is_some() {
        // Do not take focus from what the person is doing while the picture is taken.
        viewport = viewport.with_active(false);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    // Debian lets a program of the user's attach to the user's other processes
    // (kernel.yama.ptrace_scope = 0). Not dumpable, the window can only be attached to by root.
    // This narrows the way in; it is not what keeps the whitelist safe (the helper takes one
    // checked change at a time, see scanner::helper).
    if let Err(e) = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable) {
        eprintln!("scanner: the window could not be closed to other programs (PR_SET_DUMPABLE): {e}");
    }
    // Set when the window has saved its picture.
    let pictured = Arc::new(AtomicBool::new(false));
    if let Some(path) = screenshot.clone() {
        picture_without_screen_after(WINDOW_PATIENCE, pictured.clone(), cfg.clone(), cfg_path.clone(), path);
    }
    eframe::run_native(
        "scanner",
        options,
        Box::new(move |cc| {
            let mut app = ScannerApp::new(&cc.egui_ctx, cfg, cfg_path, screenshot, sudo_note, show_nightly);
            if let Some(shot) = &mut app.shot {
                shot.done = pictured;
            }
            Ok(Box::new(app))
        }),
    )
    .map_err(|e| anyhow::anyhow!("the window could not start: {e}"))
}

/// How long `--screenshot` waits for the window to paint itself.
const WINDOW_PATIENCE: std::time::Duration = std::time::Duration::from_secs(20);

/// If the window has not saved its picture in time (a locked screen takes no frames and painting
/// then blocks), draw the same content without a screen, save that and end the program.
fn picture_without_screen_after(wait: std::time::Duration, pictured: Arc<AtomicBool>, cfg: Config, cfg_path: Option<PathBuf>, path: PathBuf) {
    std::thread::spawn(move || {
        std::thread::sleep(wait);
        if pictured.load(Ordering::SeqCst) {
            return;
        }
        eprintln!("scanner: the window could not be painted (is the screen locked?) – drawing the picture without a screen");
        let ctx = egui::Context::default();
        // arrows and icons come from the system's fonts, which the window adds the same way
        ctx.add_font_provider(Arc::new(egui_system_font_provider::SystemFontProvider::new()));
        let mut app = ScannerApp::new(&ctx, cfg, cfg_path, None, None, false);
        // a failure in here must end the program too, not leave it hanging behind the window
        let saved = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            crate::offscreen::save_picture(&ctx, [1360, 860], BG, &path, |ui| {
                app.poll();
                app.draw(ui);
                !app.busy()
            })
        }))
        .unwrap_or_else(|_| Err("drawing the picture failed".into()));
        match saved {
            Ok(()) => std::process::exit(0),
            Err(e) => {
                eprintln!("scanner: could not save the screenshot: {}", scanner::display::text(&e));
                std::process::exit(1);
            }
        }
    });
}

// ------------------------------------------------------------------ password window

/// Small window that sudo uses as SUDO_ASKPASS: prints the password on stdout.
struct AskPass {
    prompt: String,
    password: String,
    answer: Arc<Mutex<Option<String>>>,
    focus_set: bool,
    shot: Option<Shot>,
}

impl eframe::App for AskPass {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        if let Some(shot) = &mut self.shot {
            shot.frames += 1;
            ctx.request_repaint();
            if shot.done.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else if shot.frames >= 60 && !shot.requested {
                shot.requested = true;
                let (path, done) = (shot.path.clone(), shot.done.clone());
                ctx.request_screenshot(move |img| {
                    let _ = save_png(&path, &img);
                    done.store(true, Ordering::SeqCst);
                });
            }
        }
        let mut submit = false;
        let mut cancel = false;
        egui::CentralPanel::default().frame(egui::Frame::new().fill(PANEL).inner_margin(Margin::same(18))).show(ui, |ui| {
            ui.horizontal(|ui| {
                shield(ui);
                ui.vertical(|ui| {
                    ui.label(RichText::new("Scanner needs root privileges").size(18.0).strong().color(Color32::WHITE));
                    ui.label(RichText::new("To see every process, key and scheduled job the scanner starts with sudo. It still changes nothing.").color(MUTED));
                });
            });
            ui.add_space(12.0);
            ui.label(RichText::new(&self.prompt).strong());
            let resp = ui.add(egui::TextEdit::singleline(&mut self.password).password(true).desired_width(f32::INFINITY).hint_text("sudo password"));
            if !self.focus_set {
                resp.request_focus();
                self.focus_set = true;
            }
            if resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                submit = true;
            }
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                if ui.add(egui::Button::new(RichText::new("Start with sudo").strong().color(Color32::WHITE)).fill(ACCENT)).clicked() {
                    submit = true;
                }
                if ui.button("Cancel (run without root)").clicked() {
                    cancel = true;
                }
            });
        });
        if ui.input(|i| i.key_pressed(egui::Key::Escape)) {
            cancel = true;
        }
        if submit {
            if let Ok(mut a) = self.answer.lock() {
                *a = Some(std::mem::take(&mut self.password));
            }
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else if cancel {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        }
    }
}

/// Show the password window. Exit code 0 = password printed on stdout, 1 = cancelled.
pub fn run_askpass(prompt: String) -> u8 {
    use std::io::Write;
    let answer: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let shot = std::env::var_os("SCANNER_ASKPASS_SHOT")
        .map(|p| Shot { path: PathBuf::from(p), frames: 0, requested: false, done: Arc::new(AtomicBool::new(false)) });
    let viewport = egui::ViewportBuilder::default()
        .with_title("Scanner – sudo password")
        .with_inner_size([480.0, 240.0])
        .with_resizable(false)
        .with_active(shot.is_none());
    let options = eframe::NativeOptions { viewport, centered: true, ..Default::default() };
    let a2 = answer.clone();
    let prompt = if prompt.trim().is_empty() { "Password:".to_string() } else { prompt };
    let res = eframe::run_native(
        "scanner-askpass",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_theme(egui::Theme::Dark);
            Ok(Box::new(AskPass { prompt, password: String::new(), answer: a2, focus_set: false, shot }))
        }),
    );
    if res.is_err() {
        return 1;
    }
    let pw = answer.lock().ok().and_then(|mut a| a.take());
    match pw {
        Some(pw) => {
            let mut out = std::io::stdout();
            if writeln!(out, "{pw}").and_then(|_| out.flush()).is_ok() {
                0
            } else {
                1
            }
        }
        None => 1,
    }
}
