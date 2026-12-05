//! The small password window used as `SUDO_ASKPASS` when the scanner restarts itself with sudo
//! (only where pkexec or the helper is missing).

use super::*;

/// Small window that sudo uses as `SUDO_ASKPASS`: prints the password to stdout.
pub(super) struct AskPass {
    pub(super) prompt: String,
    pub(super) password: String,
    pub(super) answer: Arc<Mutex<Option<String>>>,
    pub(super) focus_set: bool,
    pub(super) shot: Option<Shot>,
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

/// Show the password window. Exit code 0: the password was printed to stdout; 1: cancelled.
pub fn run_askpass(prompt: String) -> u8 {
    use std::io::Write;
    let answer: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));
    let shot = std::env::var_os("SCANNER_ASKPASS_SHOT").map(|p| Shot {
        path: PathBuf::from(p),
        frames: 0,
        requested: false,
        done: Arc::new(AtomicBool::new(false)),
    });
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
