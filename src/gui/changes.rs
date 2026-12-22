//! Changes to what the scanner hides: one change at a time through the administrator helper (or
//! to the user's own whitelist), the list of hidden findings, and the dialog that confirms hiding
//! a serious rule.

use super::*;

pub(super) enum HideAction {
    One(Box<Finding>),
    /// "Hide every ... finding" was pressed: ask first.
    AskRule {
        rule: String,
        severity: Severity,
    },
    /// Confirmed: hide the whole rule. `confirmed` is the rule id the user typed, for a rule that
    /// can be High or Critical (the helper refuses such a rule without it).
    Rule {
        rule: String,
        confirmed: Option<String>,
    },
    Process(String),
    /// "Acknowledge" was pressed on a change of the whitelist or the baseline: show it, then ask.
    AskAcknowledge {
        rule: String,
        /// What the finding says changed (the difference), shown before anything is done.
        evidence: String,
        /// The hash of the file the finding showed; `None` in a report from an older version.
        sha256: Option<String>,
    },
}

/// The dialog that shows a reported change of the whitelist or the baseline before it is acknowledged.
pub(super) struct AckConfirm {
    pub(super) rule: String,
    pub(super) evidence: String,
    /// What the acknowledgement is bound to: the file as it was shown.
    pub(super) sha256: Option<String>,
}

/// A running request to the administrator helper, and what to do with its reply.
pub(super) struct HelperJob {
    pub(super) rx: Receiver<Result<scanner::helper::Reply, String>>,
    pub(super) after: AfterHelper,
    /// What it is doing, shown in the window.
    pub(super) doing: &'static str,
}

/// What the window does with the helper's reply.
pub(super) enum AfterHelper {
    /// Open the nightly report.
    Nightly,
    /// A whitelist change: from a hide button (`action`) or a "Show again".
    Whitelist { action: Option<HideAction>, what: String },
}

/// The confirmation dialog before hiding a whole rule.
pub(super) struct RuleConfirm {
    pub(super) rule: String,
    /// For a rule of a High or Critical finding, the rule id must be typed.
    pub(super) strict: bool,
    pub(super) typed: String,
}

/// What hiding a whole rule does, shown before it is done.
pub(super) fn rule_warning(rule: &str) -> String {
    format!(
        "Every {rule} finding will be hidden: in this window, in every later scan, and in the nightly scan, which then no longer \
         notifies you or runs your alert program about it. A new {rule} finding on this computer, including a real intrusion, \
         will not be shown until you choose \"Show again\" for this rule under Whitelist."
    )
}

impl ScannerApp {
    /// Where "Hide" saves the whitelist: the file that was loaded, otherwise the system file as root
    /// (also used by the nightly timer), otherwise ~/.config/scanner/whitelist.toml.
    pub(super) fn whitelist_target(&self) -> PathBuf {
        if !self.cfg_path.trim().is_empty() {
            return PathBuf::from(self.cfg_path.trim());
        }
        if self.is_root || self.helper {
            PathBuf::from(scanner::config::SYSTEM_WHITELIST)
        } else {
            scanner::config::user_whitelist_path().unwrap_or_else(|| PathBuf::from("whitelist.toml"))
        }
    }

    /// Make one change to the whitelist and save it. As a normal user, root's whitelist is changed
    /// by the helper: the window sends only the change (never the whole file), the helper reads the
    /// whitelist itself, and the window reads the result back.
    pub(super) fn change_whitelist(&mut self, change: scanner::helper::Request, after: AfterHelper) {
        let path = self.whitelist_target();
        if !self.is_root && self.helper && path == Path::new(scanner::config::SYSTEM_WHITELIST) {
            // the reply is handled in poll_helper, which then reloads the whitelist
            self.start_helper(change, after, "changing the whitelist");
            return;
        }
        let saved = self.change_own_whitelist(&change, &path);
        self.whitelist_changed(after, saved);
    }

    /// The window's own whitelist (or root's, when the window runs as root): changed here.
    pub(super) fn change_own_whitelist(
        &mut self,
        change: &scanner::helper::Request,
        path: &Path,
    ) -> Result<PathBuf, String> {
        let header = "# Whitelist for scanner (Debian 13 \"Trixie\"), saved from the window.\n# Remove a line from ignore_findings / ignore_rules, or an [[approved_findings]] entry, to show\n# those findings again.\n";
        scanner::helper::change_file(change, path, &mut self.cfg, header)?;
        self.cfg_path = path.display().to_string();
        Ok(path.to_path_buf())
    }

    /// Send a request to the helper in a separate thread. False when another request is still running.
    pub(super) fn start_helper(
        &mut self,
        request: scanner::helper::Request,
        after: AfterHelper,
        doing: &'static str,
    ) -> bool {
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

    /// Handle the helper's reply, once it has arrived.
    pub(super) fn poll_helper(&mut self) {
        let Some(job) = &self.helper_job else { return };
        let answer = match job.rx.try_recv() {
            Ok(answer) => answer,
            Err(std::sync::mpsc::TryRecvError::Empty) => return,
            // the thread that asked the helper ended without an answer (it panicked)
            Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                Err("the request stopped without an answer".to_string())
            }
        };
        let Some(job) = self.helper_job.take() else { return };
        match job.after {
            AfterHelper::Nightly => {
                let read = answer.and_then(|reply| {
                    reply
                        .report
                        .map(|r| (PathBuf::from(nightly::REPORT_DIR), *r))
                        .ok_or_else(|| "the helper sent no report".to_string())
                });
                self.show_nightly_report(read);
            }
            after @ AfterHelper::Whitelist { .. } => {
                let path = PathBuf::from(scanner::config::SYSTEM_WHITELIST);
                let saved = answer.and_then(|_| {
                    // read back what the helper wrote
                    self.cfg = scanner::config::load_whitelist(&path)
                        .map_err(|e| format!("it was changed, but could not be read again: {e}"))?;
                    self.cfg_path = path.display().to_string();
                    Ok(path)
                });
                self.whitelist_changed(after, saved);
            }
        }
    }

    /// After a whitelist change: remove what it now hides from the displayed report, and say in the
    /// status line what happened.
    pub(super) fn whitelist_changed(&mut self, after: AfterHelper, saved: Result<PathBuf, String>) {
        self.show_whitelist_change(after, saved);
        // the lab's helper test waited for this answer (`lab_hide`)
        if let Some(path) = self.lab_report_after_change.take() {
            self.write_lab_report(&path);
        }
    }

    fn show_whitelist_change(&mut self, after: AfterHelper, saved: Result<PathBuf, String>) {
        let AfterHelper::Whitelist { action, what } = after else { return };
        let saved = match saved {
            Ok(path) => path,
            Err(e) => {
                self.status = if action.is_some() {
                    format!("Nothing was hidden: the whitelist could not be changed: {e}")
                } else {
                    format!("Nothing was changed: the whitelist could not be saved: {e}")
                };
                return;
            }
        };
        let Some(action) = action else {
            self.status = format!("{what} ({}). Run a scan to see it.", saved.display());
            return;
        };
        if let Some(r) = &mut self.report {
            let cfg = &self.cfg;
            // the trust covers the installed program: while another program with the same name
            // listens, its finding must stay
            let connections = &r.inventory.connections;
            let installed_only = |name: &str| {
                connections
                    .iter()
                    .filter(|c| c.listening && c.process.as_deref() == Some(name))
                    .all(|c| cfg.is_listen_process_allowed(name, c.exe.as_deref()))
            };
            r.findings.retain_mut(|f| {
                let trusted_process = matches!(&action, HideAction::Process(n) if f.rule == "NET-LISTEN-UNKNOWN" && f.program.as_deref() == Some(n.as_str()) && installed_only(n));
                // hidden, or marked right away with what the approvals now leave of it
                cfg.judge(f) && !trusted_process
            });
            r.finalize();
        }
        self.report_changed();
        self.selected = None;
        self.status = format!("{what}. Saved in {} – later scans and the nightly timer use it too.", saved.display());
    }

    /// Everything the user hid, each with its own "Show again", and a button for all of it.
    pub(super) fn hidden_list(&mut self, ui: &mut egui::Ui, trusted: &[String]) {
        pub(super) enum Undo {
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
        let nothing = self.cfg.ignore_rules.is_empty()
            && self.cfg.approved_findings.is_empty()
            && self.cfg.ignore_findings.is_empty()
            && trusted.is_empty();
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
                Some(a) => (
                    format!("The approval of \"{}\" is taken back", a.title),
                    Request::UnapproveFinding { rule: a.rule.clone(), title: a.title.clone() },
                ),
                None => return,
            },
            Undo::Finding(key) => ("The finding is shown again".to_string(), Request::ShowFinding { key }),
            Undo::Process(name) => {
                (format!("{name}'s listening ports are no longer trusted"), Request::UntrustListenProcess { name })
            }
            Undo::Everything => ("Nothing is hidden any more".to_string(), Request::ShowEverything {}),
        };
        self.change_whitelist(change, AfterHelper::Whitelist { action: None, what });
    }

    pub(super) fn apply_hide(&mut self, action: HideAction) {
        use scanner::helper::Request;
        let change = match &action {
            HideAction::One(f) => Request::ApproveFinding {
                rule: f.rule.clone(),
                title: f.title.clone(),
                severity: f.severity,
                subjects: f.subjects.clone(),
            },
            HideAction::AskRule { .. } | HideAction::AskAcknowledge { .. } => return,
            HideAction::Rule { rule, confirmed } => {
                Request::HideRule { rule: rule.clone(), confirm_rule_id: confirmed.clone() }
            }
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
            HideAction::AskRule { .. } | HideAction::AskAcknowledge { .. } => return,
            HideAction::Rule { .. } => "Every finding of that rule is hidden",
            HideAction::Process(_) => "The program's listening ports are trusted",
        };
        // refused or not saved: nothing is hidden (whitelist_changed says so)
        self.change_whitelist(change, AfterHelper::Whitelist { action: Some(action), what: what.to_string() });
    }

    /// The dialog that shows what changed, and acknowledges it when the administrator says so: the
    /// nightly scan then compares with the whitelist and baseline as they are now, and saves a
    /// baseline again (`scanner --acknowledge-watch`).
    pub(super) fn acknowledge_dialog(&mut self, ctx: &egui::Context) {
        let Some(ask) = &self.ack_confirm else { return };
        let (rule, sha256) = (ask.rule.clone(), ask.sha256.clone());
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("acknowledge-watch")).show(ctx, |ui| {
            ui.set_max_width(520.0);
            ui.label(RichText::new("Acknowledge this change?").size(17.0).strong());
            ui.add_space(6.0);
            ui.label("This is what the nightly watch found changed:");
            egui::ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                ui.label(RichText::new(ask.evidence.as_str()).monospace().size(12.0));
            });
            ui.add_space(6.0);
            ui.label(format!(
                "If you made this change, or know who did, acknowledge it: the nightly scan then takes the whitelist and the baseline as they are now and saves a baseline again. If you do not know it, do not: look at it first ({}).",
                ask.rule
            ));
            ui.add_space(8.0);
            if ask.sha256.is_none() {
                ui.label(
                    RichText::new("This report does not say which file was shown (it is from an older version). Scan again, or acknowledge as root with: sudo scanner --acknowledge-watch")
                        .strong(),
                );
            }
            // what is not shown here cannot be acknowledged here
            let cut = ask.evidence.contains(scanner::watch::NOT_ALL_SHOWN);
            if cut {
                ui.label(
                    RichText::new("The change has more entries than this window can show, so it cannot be acknowledged here. As root, run: sudo scanner --acknowledge-watch – it lists every entry before it asks.")
                        .strong(),
                );
            }
            ui.horizontal(|ui| {
                if ui.add_enabled(ask.sha256.is_some() && !cut, egui::Button::new("Acknowledge")).clicked() {
                    answer = Some(true);
                }
                if ui.button("Cancel").clicked() {
                    answer = Some(false);
                }
            });
        });
        match answer {
            Some(true) => {
                self.ack_confirm = None;
                let what = "The change is acknowledged: the nightly scan compares with it from tonight on".to_string();
                let Some(sha256) = sha256 else { return };
                if self.is_root {
                    let held = scanner::whitelist_file::lock_whitelist_in(Path::new(
                        scanner::whitelist_file::WHITELIST_LOCK_DIR,
                    ))
                    .map_err(|e| e.to_string());
                    let done = held.and_then(|_lock| {
                        scanner::watch::acknowledge_shown(&scanner::watch::Watched::system(), &rule, &sha256)
                    });
                    match done {
                        Ok(()) => self.status = format!("{what}."),
                        Err(e) => self.status = format!("The change was not acknowledged: {e}"),
                    }
                } else if self.helper {
                    self.start_helper(
                        scanner::helper::Request::AcknowledgeWatch { rule, sha256 },
                        AfterHelper::Whitelist { action: None, what },
                        "acknowledging the change",
                    );
                } else {
                    self.status =
                        "Acknowledging needs the administrator helper or root: run sudo scanner --acknowledge-watch"
                            .into();
                }
            }
            Some(false) => self.ack_confirm = None,
            None => {}
        }
    }

    /// The dialog that confirms hiding a whole rule (see [`RuleConfirm`]).
    pub(super) fn rule_dialog(&mut self, ctx: &egui::Context) {
        let Some(ask) = &mut self.rule_confirm else { return };
        let mut answer = None;
        egui::Modal::new(egui::Id::unique("hide-rule")).show(ctx, |ui| {
            ui.set_max_width(460.0);
            ui.label(RichText::new(format!("Hide every {} finding?", ask.rule)).size(17.0).strong());
            ui.add_space(6.0);
            ui.label(rule_warning(&ask.rule));
            ui.add_space(6.0);
            let allowed = if ask.strict {
                ui.label(
                    RichText::new(format!(
                        "This rule can find something High or Critical. To hide it anyway, type {} below.",
                        ask.rule
                    ))
                    .strong(),
                );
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
