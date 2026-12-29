//! The top bar, the side panel with modules and tools, the tabs other than the findings, the
//! bottom bar, and exporting reports.

use super::*;

impl ScannerApp {
    pub(super) fn top_bar(&mut self, ui: &mut egui::Ui) {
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
                    let b = egui::Button::new(RichText::new("Scan as administrator").strong().color(Color32::WHITE)).fill(ACCENT);
                    if ui
                        .add_enabled(!self.busy(), b)
                        .on_hover_text("The desktop asks for the administrator password; the scan then runs as root in a small helper, and this window stays yours. The helper uses the system whitelist, /etc/scanner/whitelist.toml.")
                        .clicked()
                    {
                        self.as_admin = true;
                        let ctx = ui.ctx().clone();
                        self.start_scan(&ctx);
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
        // the helper works in the background: say so, so that nobody thinks the window is frozen
        if let Some(job) = &self.helper_job {
            ui.horizontal(|ui| {
                ui.add(egui::Spinner::new());
                ui.label(
                    RichText::new(format!("Administrator helper: waiting for the password, then {} …", job.doing))
                        .color(ACCENT),
                );
            });
        }
        self.nightly_line(ui);
        ui.add_space(6.0);
    }

    pub(super) fn side_panel(&mut self, ui: &mut egui::Ui) {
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
            ui.label(
                RichText::new("The nightly scan keeps the baseline up to date by itself, also after updates. To save another one to compare with, do it as root in a terminal: sudo scanner --cli --baseline-save /var/lib/scanner/saved/NAME.json")
                    .small()
                    .color(MUTED),
            );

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
            // the same named lines as in the report: a rule turned off or a program trusted keeps showing
            // here, the one place it does after the first night
            for line in scanner::report::Hidden::of(&self.cfg, 0).named() {
                ui.label(RichText::new(line).small().color(WARN));
            }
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
            let st = egui::Button::new("Run self-test in a sandbox").min_size(egui::vec2(ui.available_width(), 30.0));
            if ui.add_enabled(!busy, st).on_hover_text("Builds a made-up system with harmless test artefacts in a temporary directory and checks that the rules fire. Nothing on the computer is changed.").clicked() {
                self.start_self_test(&ctx);
            }
            ui.add_space(6.0);
            ui.label(RichText::new("The scanner only reads. It never changes, stops or removes anything.").small().color(MUTED));
        });
    }

    pub(super) fn tabs(&mut self, ui: &mut egui::Ui) {
        let (nf, nn, ns, np, nnotes) = match &self.report {
            Some(r) => (
                r.findings.len(),
                r.inventory.connections.len(),
                r.inventory.suid.len(),
                r.inventory.units.len(),
                r.notes.len(),
            ),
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
                let b = egui::Button::new(text)
                    .fill(if selected { CARD_HI } else { Color32::TRANSPARENT })
                    .stroke(if selected { Stroke::new(1.0, ACCENT) } else { Stroke::NONE });
                if ui.add(b).clicked() {
                    self.tab = tab;
                }
            }
        });
    }

    pub(super) fn network_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        if r.inventory.connections.is_empty() {
            ui.label(RichText::new("No connections (run the Network and hidden processes module).").color(MUTED));
            return;
        }
        let mut conns = r.inventory.connections.clone();
        conns.sort_by(|a, b| b.listening.cmp(&a.listening).then(a.local_port.cmp(&b.local_port)));
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("net").striped(true).num_columns(8).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in ["Proto", "Local address", "Remote address", "State", "PID", "UID", "Process", "Command line"]
                {
                    ui.label(RichText::new(h).strong().color(MUTED));
                }
                ui.end_row();
                for c in conns.iter().take(2000) {
                    ui.label(&c.proto);
                    ui.monospace(format!("{}:{}", c.local_addr, c.local_port));
                    ui.monospace(if c.listening {
                        "—".to_string()
                    } else {
                        format!("{}:{}", c.remote_addr, c.remote_port)
                    });
                    ui.label(RichText::new(&c.state).color(if c.listening { ACCENT } else { TEXT }));
                    ui.label(c.pid.map(|p| p.to_string()).unwrap_or_else(|| "?".into()));
                    ui.label(c.uid.to_string());
                    ui.label(scanner::display::line(c.process.as_deref().unwrap_or("unknown")));
                    ui.label(
                        RichText::new(scanner::modules::common::clip(
                            &scanner::display::line(c.cmdline.as_deref().unwrap_or("")),
                            70,
                        ))
                        .small()
                        .color(MUTED),
                    );
                    ui.end_row();
                }
            });
        });
    }

    pub(super) fn suid_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        if r.inventory.suid.is_empty() {
            ui.label(
                RichText::new("No SUID/SGID list yet – tick \"File permissions and SUID/SGID\" and scan again.")
                    .color(MUTED),
            );
            return;
        }
        egui::ScrollArea::both().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("suid").striped(true).num_columns(6).spacing([14.0, 4.0]).show(ui, |ui| {
                for h in SUID_COLUMNS {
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
                    ui.label(RichText::new(if known { "yes" } else { "no" }).color(if known { OK } else { WARN }))
                        .on_hover_text("Only the path is compared with the list of expected SUID/SGID programs; the file's content is checked by the scan's findings, not here.");
                    ui.monospace(
                        RichText::new(e.sha256.as_deref().map(|h| &h[..16.min(h.len())]).unwrap_or("?")).color(MUTED),
                    );
                    ui.end_row();
                }
            });
        });
    }

    pub(super) fn persistence_view(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        ui.label(
            RichText::new(format!(
                "{} files that control automatic execution were hashed for the baseline.",
                r.inventory.persistence_files.len()
            ))
            .color(MUTED),
        );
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
                    ui.label(
                        RichText::new(scanner::modules::common::clip(&scanner::display::line(&u.exec.join(" | ")), 90))
                            .small()
                            .color(MUTED),
                    );
                    ui.end_row();
                }
            });
        });
    }

    pub(super) fn notes_view(&self, ui: &mut egui::Ui) {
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

    pub(super) fn self_test_view(&mut self, ui: &mut egui::Ui) {
        let Some(st) = &self.self_test else {
            ui.add_space(8.0);
            ui.label(
                "The self-test builds a made-up Debian system in a temporary directory with harmless test artefacts:",
            );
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
        ui.label(
            RichText::new(format!("{} of {} rules fired as expected", st.passed, st.checks.len()))
                .size(18.0)
                .strong()
                .color(if all_ok { OK } else { WARN }),
        );
        ui.add_space(6.0);
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
            egui::Grid::new("selftest").striped(true).num_columns(3).spacing([14.0, 4.0]).show(ui, |ui| {
                for c in &st.checks {
                    ui.label(RichText::new(self_test_mark(c.passed)).strong().color(if c.passed {
                        OK
                    } else {
                        sev_color(Severity::Critical)
                    }));
                    ui.monospace(&c.rule);
                    ui.label(&c.what);
                    ui.end_row();
                }
            });
            ui.add_space(8.0);
            ui.label(
                RichText::new(format!(
                    "Sandbox report: {} findings ({} critical, {} high).",
                    st.report.summary.total, st.report.summary.critical, st.report.summary.high
                ))
                .color(MUTED),
            );
        });
    }

    /// The bar at the bottom: the buttons and the report file on the right are laid out first, and
    /// the status gets what is left of the row. A status that does not fit ends in … and is shown
    /// whole when the pointer is on it, so it never runs under the buttons (down to 960×620).
    pub(super) fn bottom_bar(&mut self, ui: &mut egui::Ui) {
        ui.add_space(4.0);
        ui.horizontal(|ui| {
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
                // narrower in a small window, so that the status keeps room
                let field = (ui.available_width() * 0.3).clamp(140.0, 240.0);
                ui.add(egui::TextEdit::singleline(&mut self.export_path).desired_width(field));
                ui.label(RichText::new("Report file:").color(MUTED));
                ui.add_space(12.0);
                ui.with_layout(egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    let status = if self.busy() {
                        ui.add(egui::Spinner::new());
                        RichText::new(self.progress.lock().map(|p| p.clone()).unwrap_or_default()).color(ACCENT)
                    } else {
                        RichText::new(scanner::display::line(&self.status)).color(MUTED)
                    };
                    ui.add(egui::Label::new(status).truncate());
                });
            });
        });
        ui.add_space(4.0);
    }

    pub(super) fn export_html(&mut self) {
        let Some(r) = &self.report else { return };
        let mut path = PathBuf::from(self.export_path.trim());
        path.set_extension("html");
        self.status = match scanner::saving::save(&path, r.to_html().as_bytes()) {
            Ok(()) => format!("The report was saved to {}", path.display()),
            Err(e) => format!("Could not save the report: {e}"),
        };
    }

    pub(super) fn export(&mut self, json: bool) {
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

/// What the self-test's list says of a check.
fn self_test_mark(passed: bool) -> &'static str {
    if passed {
        "✔ OK"
    } else {
        "✘ FAILED"
    }
}

/// The headings of the SUID/SGID list. "Expected path": only the path is compared with the list of
/// expected programs, not the file, so the column must not say the file is known.
const SUID_COLUMNS: [&str; 6] = ["Path", "Type", "Mode", "Owner", "Expected path", "SHA-256"];

#[cfg(test)]
mod tests {
    #[test]
    fn a_failed_self_test_check_says_so_in_english() {
        assert_eq!(super::self_test_mark(false), "✘ FAILED");
        assert_eq!(super::self_test_mark(true), "✔ OK");
    }

    #[test]
    fn the_suid_column_says_it_judges_only_the_path() {
        assert!(super::SUID_COLUMNS.contains(&"Expected path"));
        assert!(!super::SUID_COLUMNS.contains(&"Known"));
    }
}
