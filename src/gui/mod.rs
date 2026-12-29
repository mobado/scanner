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

mod changes;
mod findings;
pub mod fonts;
mod scan;
mod theme;
mod views;

use changes::*;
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

/// Which severities the list shows at first: all but Info (in the order of `Severity::ALL_DESC`).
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
    /// A finished scan, and why it ran without root if the helper was asked and failed.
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
    /// The root helper (pkexec) is available: the window then scans as administrator through it.
    helper: bool,
    /// Scan as administrator (through the helper) when the next scan starts.
    as_admin: bool,
    shot: Option<Shot>,
    /// Result of "Restart with sudo" (runs in its own thread so the window does not freeze).
    /// A warning from startup (why the scanner runs without root, or why a whitelist was not used);
    /// stays visible.
    sudo_note: Option<String>,
    /// Why the last scan was not started (a baseline that others can change).
    scan_warning: Option<String>,
    /// Said after a scan as administrator: it used the system whitelist, not the one loaded here.
    admin_whitelist: Option<String>,
    /// Index of the finding shown in the detail panel.
    selected: Option<usize>,
    /// "Hide every ... finding", waiting for the user to confirm.
    rule_confirm: Option<RuleConfirm>,
    /// "Acknowledge" on a change of the whitelist or the baseline, waiting for the user to confirm.
    ack_confirm: Option<AckConfirm>,
    /// The administrator helper at work: the desktop's password dialog, then the request. It runs
    /// in its own thread, so the window keeps drawing (a scan as administrator can take minutes).
    helper_job: Option<HelperJob>,
    /// For the offline lab's helper test (`SCANNER_LAB_REPORT`, read only on a machine with the lab's
    /// mark, `LAB_MARK`): after the first scan, the report is
    /// written here as JSON and the window's note about root next to it (`FILE.note`), then the
    /// window closes. Written as the user who runs the window.
    lab_report: Option<PathBuf>,
    /// Also for the lab's helper test (`SCANNER_LAB_HIDE`): after that first scan, the first finding
    /// whose title holds this text is hidden the way the "Hide" button does it (as a normal user,
    /// through the helper and the desktop's password dialog), and the report is written when the
    /// change has been answered.
    lab_hide: Option<String>,
    /// The lab report waits for the change of the whitelist ([`Self::lab_hide`]).
    lab_report_after_change: Option<PathBuf>,
    /// Close the window at the next frame.
    close_now: bool,
    /// The findings (by title) whose related findings are unfolded in the list.
    unfolded: std::collections::HashSet<String>,
    /// Changed with `unfolded`, so that the list is worked out again.
    unfolded_version: u64,
    /// Changed with the report (see `report_changed`).
    report_version: u64,
    /// The list for the report and the filter it was worked out for (see `listing`).
    list_cache: Option<((u64, findings::ListFilter, u64), std::rc::Rc<findings::Listing>)>,
    /// Each finding's text in lower case for the search, for the report version it was made for.
    search_cache: Option<(u64, Vec<String>)>,
    /// The nightly scan's result, as everyone may know it.
    nightly: Option<nightly::Summary>,
    /// The first scan waits until the window has been on screen for [`FIRST_SCAN_DELAY`]. A scan as
    /// administrator asks for the password at once, and the desktop's dialog for it must appear
    /// after the window, not while the window is still being made: it then ends up behind it.
    first_scan_pending: bool,
    /// When the window drew its first frame.
    first_frame: Option<std::time::Instant>,
}

/// How long the window is on screen before the first scan starts (and with it, for a scan as
/// administrator, the password dialog).
const FIRST_SCAN_DELAY: std::time::Duration = std::time::Duration::from_millis(900);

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
            // Info is ordinary activity: hidden until requested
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
            sudo_note,
            scan_warning: None,
            admin_whitelist: None,
            selected: None,
            rule_confirm: None,
            ack_confirm: None,
            helper_job: None,
            // only on the lab's machine (see LAB_MARK)
            lab_report: lab_variable(Path::new(LAB_MARK), LAB_REPORT_ENV).map(PathBuf::from),
            lab_hide: lab_variable(Path::new(LAB_MARK), LAB_HIDE_ENV)
                .and_then(|text| text.into_string().ok())
                .filter(|text| !text.is_empty()),
            lab_report_after_change: None,
            close_now: false,
            unfolded: Default::default(),
            unfolded_version: 0,
            report_version: 0,
            list_cache: None,
            search_cache: None,
            nightly: nightly::read_summary(Path::new(nightly::SUMMARY_PATH)),
            first_scan_pending: false,
            first_frame: None,
        };
        if app.shot.is_some() {
            app.as_admin = false;
        }
        // the lab's finding to hide is a SUID program, which only the file system checks see; they
        // are off by default
        if app.lab_hide.is_some() {
            app.modules.iter_mut().for_each(|(_, on)| *on = true);
        }
        // the nightly report was requested: it replaces the first scan, if it can be read
        if !(show_nightly && app.load_nightly()) {
            let why = app.status.clone();
            if app.shot.is_some() {
                // a picture of the window is made at once, there is no dialog to keep clear of
                app.start_scan(egui_ctx);
            } else {
                app.first_scan_pending = true;
            }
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

    // ------------------------------------------------------------- views
}

impl eframe::App for ScannerApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.poll();
        self.poll_helper();
        self.start_first_scan(&ctx);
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
    /// Start the first scan once the window has been on screen for [`FIRST_SCAN_DELAY`], so that
    /// the desktop's password dialog, which a scan as administrator opens, appears above it.
    fn start_first_scan(&mut self, ctx: &egui::Context) {
        if !self.first_scan_pending {
            return;
        }
        let shown = *self.first_frame.get_or_insert_with(std::time::Instant::now);
        match FIRST_SCAN_DELAY.checked_sub(shown.elapsed()) {
            None => {
                self.first_scan_pending = false;
                self.start_scan(ctx);
            }
            Some(left) => ctx.request_repaint_after(left),
        }
    }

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
        self.acknowledge_dialog(ui.ctx());
    }
}

/// The default report location: the project's reports/ folder when the program runs from its build
/// folder (.../app/target/...), otherwise the home folder of the user who started it (also through
/// sudo).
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
        // do not take focus from what the user is doing while the picture is taken
        viewport = viewport.with_active(false);
    }
    let options = eframe::NativeOptions { viewport, ..Default::default() };
    // without a font the window would show only boxes: it does not start, and says what to install
    let font_definitions = fonts::definitions().map_err(|why| anyhow::anyhow!("the window could not start: {why}"))?;
    // Debian lets a program attach to the same user's other processes (kernel.yama.ptrace_scope =
    // 0). A non-dumpable process can only be attached to by root. This narrows the attack surface;
    // it is not what keeps the whitelist safe (the helper accepts one validated change at a time,
    // see scanner::helper).
    if let Err(e) = rustix::process::set_dumpable_behavior(rustix::process::DumpableBehavior::NotDumpable) {
        eprintln!("scanner: the window could not be closed to other programs (PR_SET_DUMPABLE): {e}");
    }
    // set when the window has saved its picture
    let pictured = Arc::new(AtomicBool::new(false));
    if let Some(path) = screenshot.clone() {
        picture_without_screen_after(WINDOW_PATIENCE, pictured.clone(), cfg.clone(), cfg_path.clone(), path);
    }
    eframe::run_native(
        "scanner",
        options,
        Box::new(move |cc| {
            cc.egui_ctx.set_fonts(font_definitions);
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

/// If the window has not saved its picture in time (a locked screen takes no frames, and painting
/// then blocks), draw the same content without a display, save that, and exit.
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
        // the window's fonts, which it was able to load before it started
        if let Ok(defs) = fonts::definitions() {
            ctx.set_fonts(defs);
        }
        // arrows and icons come from the system fonts, which the window adds the same way
        ctx.add_font_provider(Arc::new(egui_system_font_provider::SystemFontProvider::new()));
        let mut app = ScannerApp::new(&ctx, cfg, cfg_path, None, None, false);
        // a panic in here must end the program too, not leave it hanging behind the window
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
