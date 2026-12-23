//! Running scans, the self-test and the nightly report in the background, and taking the window's
//! picture for `--screenshot`.

use super::*;

/// The helper's scan request for these options, or `None` when the helper cannot run it (a baseline
/// outside /var/lib/scanner).
pub(super) fn helper_scan(opts: &ScanOptions) -> Option<scanner::helper::Request> {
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

/// The helper's request for a scan as administrator, or why the helper cannot run it (told in the
/// window, so that a scan without root is never taken for one as administrator).
pub(super) fn admin_request(opts: &ScanOptions, root: &str) -> Result<scanner::helper::Request, String> {
    if root != "/" {
        return Err(format!(
            "the administrator helper scans only this computer, not the folder {}",
            scanner::display::line(root)
        ));
    }
    helper_scan(opts).ok_or_else(|| {
        let path = opts.baseline_compare.as_deref().map(|p| p.display().to_string()).unwrap_or_default();
        format!(
            "the administrator helper compares only with a baseline in /var/lib/scanner (the automatic one, or one saved as /var/lib/scanner/saved/NAME.json), and {} is not one",
            scanner::display::line(&path)
        )
    })
}

/// What the window says after a scan as administrator when it has another whitelist loaded: the
/// helper reads only the system whitelist, never a file the window names.
pub(super) fn admin_whitelist_note(loaded: &str) -> Option<String> {
    let loaded = loaded.trim();
    (!loaded.is_empty() && Path::new(loaded) != Path::new(scanner::config::SYSTEM_WHITELIST)).then(|| {
        format!(
            "The scan as administrator used the system whitelist {}, not the whitelist loaded in this window ({}).",
            scanner::config::SYSTEM_WHITELIST,
            scanner::display::line(loaded)
        )
    })
}

/// The mark of a lab machine: a file that only the offline lab's machine makes, as root
/// (guest-detonate.sh, before its helper test). No package installs it. Without it the lab's
/// variables below are not read, so the published window cannot be steered by them; with it the
/// lab still tests the real package.
pub(super) const LAB_MARK: &str = "/etc/scanner-lab-machine";

/// Is `path` a lab mark: a regular file (not a link) of root's that only root can change? A user
/// cannot make one; whoever can is root already.
pub(super) fn lab_mark_valid(path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_file() && m.uid() == 0 && m.mode() & 0o022 == 0)
}

/// A lab variable, only when the mark is there.
pub(super) fn lab_variable(mark: &Path, name: &str) -> Option<std::ffi::OsString> {
    if lab_mark_valid(mark) {
        std::env::var_os(name)
    } else {
        None
    }
}

/// Set by the offline lab's helper test (see `ScannerApp::lab_report`).
pub(super) const LAB_REPORT_ENV: &str = "SCANNER_LAB_REPORT";
/// Set by the offline lab's helper test (see `ScannerApp::lab_hide`).
pub(super) const LAB_HIDE_ENV: &str = "SCANNER_LAB_HIDE";

/// A baseline to compare with, by the name the helper accepts: the automatic one
/// (/var/lib/scanner/baseline.json) is `baseline`, a saved one (/var/lib/scanner/saved/NAME.json)
/// is NAME.
pub(super) fn baseline_name(path: &Path) -> Option<String> {
    if path == Path::new(scanner::autobaseline::DEFAULT_PATH) {
        return Some(scanner::helper::AUTOMATIC.to_string());
    }
    saved_baseline_name(path)
}

/// /var/lib/scanner/saved/NAME.json -> NAME.
pub(super) fn saved_baseline_name(path: &Path) -> Option<String> {
    let name = path.strip_prefix("/var/lib/scanner/saved").ok()?.to_str()?.strip_suffix(".json")?;
    (scanner::helper::valid_name(name) && name != scanner::helper::AUTOMATIC).then(|| name.to_string())
}

impl ScannerApp {
    /// Show the last nightly report. If it cannot be read, the status line says why. Without root it
    /// is read through the helper, which asks for the password.
    pub(super) fn load_nightly(&mut self) -> bool {
        if self.helper {
            // the reply is handled in poll_helper; the window keeps running meanwhile
            return self.start_helper(
                scanner::helper::Request::NightlyReport {},
                AfterHelper::Nightly,
                "opening the nightly report",
            );
        }
        self.show_nightly_report(nightly::latest_report(Path::new(nightly::REPORT_DIR)))
    }

    pub(super) fn show_nightly_report(&mut self, read: Result<(PathBuf, Report), String>) -> bool {
        match read {
            Ok((path, report)) => {
                self.status = format!(
                    "Showing the nightly report of {} ({}).",
                    report.generated_at,
                    scanner::display::line(&path.display().to_string())
                );
                self.report = Some(report);
                self.report_changed();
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

    /// One line about the nightly scan, with a button to open its report.
    pub(super) fn nightly_line(&mut self, ui: &mut egui::Ui) {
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
        let enabled = !self.busy();
        let mut clicked = false;
        ui.horizontal(|ui| {
            ui.label(RichText::new(headline).strong().color(colour));
            let (label, hover) = if self.is_root {
                ("Show report", "Opens the full report of the last nightly scan.")
            } else if self.helper {
                ("🔑  Show report", "The full report can only be read as root: the desktop asks for your password and the report opens here.")
            } else {
                ("🔑  Show report", "The full report can only be read as root, and the administrator helper is not installed (sudo apt install pkexec polkitd).")
            };
            clicked = ui.add_enabled(enabled, egui::Button::new(label)).on_hover_text(hover).clicked();
        });
        if clicked && (self.is_root || self.helper) {
            self.load_nightly();
        } else if clicked {
            self.sudo_note = Some("The nightly report can only be read as root, and the administrator helper is not installed (sudo apt install pkexec polkitd). As root in a terminal you can read the newest file in /var/log/scanner/ (report-*.json).".into());
        }
    }

    pub(super) fn set_progress(&self, s: &str) {
        if let Ok(mut p) = self.progress.lock() {
            *p = s.to_string();
        }
    }

    pub(super) fn start_scan(&mut self, ctx: &egui::Context) {
        if self.busy() {
            return;
        }
        let opts = ScanOptions {
            modules: self.modules.iter().filter(|(_, on)| *on).map(|(m, _)| *m).collect(),
            tools: self.tools.iter().filter(|(_, p, on)| *on && p.is_some()).map(|(t, _, _)| *t).collect(),
            deep_pid_scan: self.deep_pid,
            watch_wallet_secs: None,
            baseline_compare: (!self.baseline_compare.trim().is_empty())
                .then(|| PathBuf::from(self.baseline_compare.trim())),
            baseline_sha256: None,
            min_severity: Severity::Info,
            time: Default::default(),
            module_program: scanner::scan::worker::program(),
        };
        if opts.modules.is_empty() && opts.tools.is_empty() {
            self.status = "Choose at least one module or tool.".into();
            return;
        }
        self.scan_warning =
            opts.baseline_compare.as_deref().filter(|p| p.exists()).and_then(scanner::baseline::distrust);
        if self.scan_warning.is_some() {
            self.auto_export = false;
            self.status = "The scan was not started: see the warning about the baseline at the top.".into();
            return;
        }
        let root = if self.root_path.trim().is_empty() { "/".to_string() } else { self.root_path.trim().to_string() };
        // as administrator through the helper: only for this computer, and only with a baseline
        // from /var/lib/scanner, by name; otherwise the window says why the scan is without root
        let (ask_helper, refused) = match (self.helper && self.as_admin).then(|| admin_request(&opts, &root)) {
            Some(Ok(request)) => (Some(request), None),
            Some(Err(why)) => (
                None,
                Some(format!(
                    "Not scanned as administrator: {why}. Scanned without root instead, which does not see everything."
                )),
            ),
            None => (None, None),
        };
        self.admin_whitelist = ask_helper.as_ref().and_then(|_| admin_whitelist_note(&self.cfg_path));
        let cfg = self.cfg.clone();
        let (tx, rx) = channel();
        let progress = self.progress.clone();
        let ctx2 = ctx.clone();
        self.set_progress(if ask_helper.is_some() {
            "Asking for the administrator password …"
        } else {
            "Starting …"
        });
        std::thread::spawn(move || {
            let mut note = refused;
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
            // compares with the automatic baseline but never writes it; only the nightly scan does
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

    pub(super) fn start_self_test(&mut self, ctx: &egui::Context) {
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

    pub(super) fn poll(&mut self) {
        let Some(rx) = &self.rx else { return };
        // a thread that ended without sending (it panicked) must not leave the window waiting
        let msg = match rx.try_recv() {
            Ok(msg) => Some(msg),
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            Err(std::sync::mpsc::TryRecvError::Disconnected) => None,
        };
        if let Some(msg) = msg {
            match msg {
                Msg::Scan(r, note) => {
                    if note.is_some() {
                        // asked once; the button asks again
                        self.as_admin = false;
                    }
                    // a scan as administrator ran with the system whitelist: say so when the
                    // window has another one loaded
                    let whitelist = self.admin_whitelist.take().filter(|_| note.is_none() && r.running_as_root);
                    self.sudo_note = note.or(whitelist);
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
                    self.report_changed();
                    self.selected = None;
                    if let Some(path) = self.lab_report.take() {
                        let text = self.lab_hide.take();
                        let found = text.and_then(|text| {
                            self.report.as_ref()?.findings.iter().find(|f| f.title.contains(&text)).cloned()
                        });
                        match found {
                            Some(finding) => {
                                self.lab_report_after_change = Some(path);
                                self.apply_hide(HideAction::One(Box::new(finding)));
                            }
                            None => self.write_lab_report(&path),
                        }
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
                    self.status =
                        format!("Self-test done: {} of {} rules fired as expected.", res.passed, res.checks.len());
                    self.self_test = Some(*res);
                    self.tab = Tab::SelfTest;
                }
                Msg::SelfTest(Err(e)) => self.status = format!("The self-test failed: {e}"),
            }
        } else {
            self.status = "The scan failed: it stopped without a result. Nothing was changed; try again.".into();
            self.sudo_note = Some("The scan stopped without a result.".into());
        }
        self.rx = None;
    }

    pub(super) fn handle_screenshot(&mut self, ctx: &egui::Context) {
        let busy = self.busy();
        let Some(shot) = &mut self.shot else { return };
        shot.frames += 1;
        ctx.request_repaint();
        ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaintWhileHidden);
        if shot.done.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            return;
        }
        // a fast display draws thousands of frames while the scan runs, so there is also a time limit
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

    /// The offline lab's helper test: write the report and the window's note, then close.
    pub(super) fn write_lab_report(&mut self, path: &Path) {
        let json = self.report.as_ref().and_then(|r| r.to_json().ok()).unwrap_or_default();
        // the window's note about root, and its status line (what came of a change)
        let note = format!("{}\nstatus: {}", self.sudo_note.clone().unwrap_or_default(), self.status);
        let written = std::fs::write(path, json).and_then(|_| std::fs::write(path.with_extension("note"), note));
        if let Err(e) = written {
            eprintln!("scanner: the lab report could not be written: {e}");
        }
        self.close_now = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(baseline: Option<&str>) -> ScanOptions {
        ScanOptions { baseline_compare: baseline.map(PathBuf::from), ..ScanOptions::default() }
    }

    #[test]
    fn a_scan_as_administrator_that_the_helper_cannot_run_says_why() {
        assert!(admin_request(&options(None), "/").is_ok());
        assert!(admin_request(&options(Some("/var/lib/scanner/baseline.json")), "/").is_ok());
        assert!(admin_request(&options(Some("/var/lib/scanner/saved/before-update.json")), "/").is_ok());
        let elsewhere = admin_request(&options(Some("/home/anna/baseline.json")), "/").expect_err("refused");
        assert!(
            elsewhere.contains("/var/lib/scanner") && elsewhere.contains("/home/anna/baseline.json"),
            "{elsewhere}"
        );
        let other_root = admin_request(&options(None), "/mnt/disk").expect_err("refused");
        assert!(other_root.contains("/mnt/disk"), "{other_root}");
    }

    #[test]
    fn the_lab_variables_count_only_on_a_machine_with_roots_lab_mark() {
        // a file of root's that only root can change counts; this one is root's on every system
        assert!(lab_mark_valid(Path::new("/etc/passwd")));
        let dir = std::env::temp_dir().join(format!("lab-mark-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        // the user's own file, a link to root's file, and no file: not the lab
        let own = dir.join("mark");
        std::fs::write(&own, "").expect("write");
        let link = dir.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink("/etc/passwd", &link).expect("link");
        if !scanner::sys::is_root() {
            assert!(!lab_mark_valid(&own));
        }
        assert!(!lab_mark_valid(&link));
        assert!(!lab_mark_valid(&dir.join("missing")));
        let _ = std::fs::remove_dir_all(&dir);
        // without the mark the variables are not read
        assert_eq!(lab_variable(Path::new("/nonexistent/lab-mark"), "PATH"), None);
        assert!(lab_variable(Path::new("/etc/passwd"), "PATH").is_some());
    }

    #[test]
    fn a_whitelist_loaded_in_the_window_is_said_not_to_be_the_administrator_scans() {
        let note = admin_whitelist_note("/home/anna/my-whitelist.toml").expect("told");
        assert!(
            note.contains("/etc/scanner/whitelist.toml") && note.contains("/home/anna/my-whitelist.toml"),
            "{note}"
        );
        assert_eq!(admin_whitelist_note("/etc/scanner/whitelist.toml"), None);
        assert_eq!(admin_whitelist_note("  "), None);
    }
}
