//! The window (eframe/egui): choose modules and tools, run scans in the background, read the
//! findings with evidence and verification commands, hide findings through the administrator
//! helper, export reports and run the self-test.
//!
//! This file holds the application state (`ScannerApp`), the frame that draws it, and starting
//! the window. The parts:
//!
//! * `theme`: colours and small drawing helpers;
//! * `scan`: scans, the self-test and the nightly report, run in the background;
//! * `findings`: the verdict, the summary, the list of findings and one finding's detail;
//! * `changes`: changes to the whitelist through the helper, and the hidden findings;
//! * `views`: the top bar, side panel, other tabs, bottom bar and exports;
//! * `askpass`: the password window for `SUDO_ASKPASS`.

mod askpass;
mod changes;
mod findings;
mod scan;
mod theme;
mod views;

pub use askpass::run_askpass;
use changes::*;
use findings::*;
use scan::*;
use theme::*;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use scanner::external_tools::{self, Tool};
use scanner::nightly;
use scanner::report::{Report, VerdictLevel};
use scanner::sandbox::SelfTestResult;
use scanner::{Config, Finding, ModuleId, ScanOptions, Severity, SysRoot};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex};

/// Which levels the list shows at first: all but Info (order as `Severity::ALL_DESC`).
const DEFAULT_SHOWN: [bool; 5] = [true, true, true, true, false];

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
    fn new(
        egui_ctx: &egui::Context,
        cfg: Config,
        cfg_path: Option<PathBuf>,
        shot: Option<PathBuf>,
        sudo_note: Option<String>,
        show_nightly: bool,
    ) -> Self {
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
                app.sudo_note =
                    Some(format!("The nightly report is not shown: {why}. A new scan was started instead."));
            }
        }
        app
    }

    fn busy(&self) -> bool {
        self.rx.is_some()
    }

    // ------------------------------------------------------------- vyer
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
        egui::Panel::top("top")
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 4)))
            .show(ui, |ui| self.top_bar(ui));
        egui::Panel::bottom("bottom")
            .frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(14, 2)))
            .show(ui, |ui| self.bottom_bar(ui));
        egui::Panel::left("left")
            .default_size(300.0)
            .resizable(true)
            .frame(
                egui::Frame::new().fill(PANEL).inner_margin(Margin::symmetric(12, 6)).stroke(Stroke::new(1.0, BORDER)),
            )
            .show(ui, |ui| self.side_panel(ui));
        egui::CentralPanel::default().frame(egui::Frame::new().fill(BG).inner_margin(Margin::symmetric(16, 10))).show(
            ui,
            |ui| {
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
            },
        );
        self.rule_dialog(ui.ctx());
    }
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
        .and_then(|u| {
            scanner::procinfo::read_accounts(&SysRoot::live()).into_iter().find(|a| a.name == u).map(|a| a.home)
        })
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home).join("scanner-report.json")
}

fn save_png(path: &std::path::Path, img: &egui::ColorImage) -> Result<(), String> {
    let [w, h] = img.size;
    let mut bytes = Vec::with_capacity(w * h * 4);
    for px in &img.pixels {
        bytes.extend_from_slice(&px.to_srgba_unmultiplied());
    }
    crate::offscreen::save_rgba(path, &bytes, w as u32, h as u32)
}

pub fn run(
    cfg: Config,
    cfg_path: Option<PathBuf>,
    screenshot: Option<PathBuf>,
    sudo_note: Option<String>,
    show_nightly: bool,
) -> anyhow::Result<()> {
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
fn picture_without_screen_after(
    wait: std::time::Duration,
    pictured: Arc<AtomicBool>,
    cfg: Config,
    cfg_path: Option<PathBuf>,
    path: PathBuf,
) {
    std::thread::spawn(move || {
        std::thread::sleep(wait);
        if pictured.load(Ordering::SeqCst) {
            return;
        }
        eprintln!(
            "scanner: the window could not be painted (is the screen locked?) – drawing the picture without a screen"
        );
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
