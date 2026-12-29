//! The verdict, the summary cards, the list of findings and the detail of one finding.

use super::*;

/// The height of a finding's row in the list, and of the line that folds its related findings.
const ROW_HEIGHT: f32 = 50.0;
const FOLD_HEIGHT: f32 = 22.0;

/// What the list shows, from the filter: worked out when the report or the filter changes, not
/// every frame (see `ScannerApp::listing`).
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub(super) struct ListFilter {
    pub(super) shown: [bool; 5],
    pub(super) module: String,
    /// Lower case.
    pub(super) search: String,
    pub(super) only_changes: bool,
}

/// A line of the list.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Row {
    /// A finding, indented when it is listed under a linked finding.
    Finding { index: usize, under: bool },
    /// The line that folds or unfolds the findings under a linked finding.
    Fold { index: usize, count: usize, open: bool },
}

impl Row {
    fn height(self) -> f32 {
        match self {
            Row::Finding { .. } => ROW_HEIGHT,
            Row::Fold { .. } => FOLD_HEIGHT,
        }
    }
}

/// The findings the filter lets through, and the lines of the list.
#[derive(Clone, Debug, Default, PartialEq)]
pub(super) struct Listing {
    pub(super) visible: Vec<usize>,
    /// The findings not listed under another one.
    pub(super) top: Vec<usize>,
    pub(super) rows: Vec<Row>,
}

/// Each finding's title, evidence and rule in lower case, for the search: made once per report.
pub(super) fn search_texts(r: &Report) -> Vec<String> {
    r.findings.iter().map(|f| format!("{}\n{}\n{}", f.title, f.evidence, f.rule).to_lowercase()).collect()
}

/// The list for a filter, in time proportional to the number of findings. Findings that a linked
/// finding builds on are listed under it, folded, as long as that finding is shown itself.
pub(super) fn arrange(
    r: &Report,
    texts: &[String],
    filter: &ListFilter,
    unfolded: &std::collections::HashSet<String>,
) -> Listing {
    let visible: Vec<usize> = r
        .findings
        .iter()
        .enumerate()
        .filter(|(i, f)| {
            let idx = Severity::ALL_DESC.iter().position(|s| *s == f.severity).unwrap_or(4);
            filter.shown[idx]
                && (filter.module == "all" || f.module == filter.module)
                && (!filter.only_changes || r.baseline_compared.is_none() || f.module == scanner::baseline::MODULE)
                && (filter.search.is_empty() || texts.get(*i).is_some_and(|t| t.contains(&filter.search)))
        })
        .map(|(i, _)| i)
        .collect();
    // the first shown linked finding of each title
    let mut linked: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
    for &i in &visible {
        let f = &r.findings[i];
        if f.rule == scanner::modules::correlate::SAME_PROGRAM {
            linked.entry(f.title.as_str()).or_insert(i);
        }
    }
    let parent_of = |i: usize| r.findings[i].part_of.as_deref().and_then(|t| linked.get(t).copied());
    let mut under: std::collections::HashMap<usize, Vec<usize>> = std::collections::HashMap::new();
    let mut top = Vec::new();
    for &i in &visible {
        match parent_of(i) {
            Some(p) => under.entry(p).or_default().push(i),
            None => top.push(i),
        }
    }
    let mut rows = Vec::with_capacity(visible.len() + under.len());
    for &i in &top {
        rows.push(Row::Finding { index: i, under: false });
        let Some(children) = under.get(&i) else { continue };
        let open = unfolded.contains(&r.findings[i].title);
        rows.push(Row::Fold { index: i, count: children.len(), open });
        if open {
            rows.extend(children.iter().map(|&j| Row::Finding { index: j, under: true }));
        }
    }
    Listing { visible, top, rows }
}

/// One compact, clickable row in the finding list.
pub(super) fn list_row(ui: &mut egui::Ui, f: &Finding, selected: bool) -> egui::Response {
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

/// The detail panel of the selected finding. Returns what to hide, if a button was pressed.
pub(super) fn finding_detail(ui: &mut egui::Ui, ctx: &egui::Context, f: &Finding) -> Option<HideAction> {
    let mut action = None;
    let c = sev_color(f.severity);
    ui.horizontal_wrapped(|ui| {
        egui::Frame::new().fill(c).corner_radius(CornerRadius::same(4)).inner_margin(Margin::symmetric(8, 2)).show(
            ui,
            |ui| {
                ui.label(RichText::new(f.severity.label().to_uppercase()).small().strong().color(Color32::BLACK));
            },
        );
        let level = if f.user_level { " · user level" } else { "" };
        ui.label(RichText::new(format!("{} · {}{level}", f.module, f.rule)).color(MUTED));
    });
    ui.add_space(6.0);
    ui.label(RichText::new(&f.title).size(18.0).strong().color(Color32::WHITE));
    ui.add_space(6.0);
    if let Some(mark) = f.approval_mark() {
        ui.label(RichText::new(mark).strong().color(ACCENT));
        if !f.new_since_approval.is_empty() {
            egui::Frame::new().fill(BG).corner_radius(CornerRadius::same(4)).inner_margin(Margin::same(8)).show(
                ui,
                |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(f.new_since_approval.join("\n")).monospace().size(12.0));
                },
            );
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
    if !scanner::rules::can_be_hidden(&f.rule) {
        ui.label(RichText::new("This finding cannot be hidden: it reports a change to what the scanner hides or compares with, and hiding it would let such a change silence itself. It comes every night, and no baseline is saved, until you have looked at the change and acknowledged it.").color(MUTED));
        if (f.rule == scanner::watch::WHITELIST_CHANGED || f.rule == scanner::watch::BASELINE_CHANGED)
            && ui
                .button("Acknowledge…")
                .on_hover_text("Shows what changed, and asks. Acknowledging says that the change is known: the same as sudo scanner --acknowledge-watch.")
                .clicked()
        {
            return Some(HideAction::AskAcknowledge {
                rule: f.rule.clone(),
                evidence: f.evidence.clone(),
                sha256: f.sha256.clone(),
            });
        }
        return None;
    }
    ui.label(RichText::new("Checked it and it is fine on this machine?").strong().color(MUTED));
    ui.horizontal_wrapped(|ui| {
        if f.cannot_be_approved() {
            ui.label("This one cannot be approved: part of what it is about cannot be identified.");
        // already approved, but still listed: there is nothing more to approve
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
            if let Some(name) = f.program.clone() {
                if ui
                    .button(format!("Trust all ports of {name}"))
                    .on_hover_text("Only while the program is installed under /usr; a copy elsewhere with the same name is still reported.")
                    .clicked()
                {
                    action = Some(HideAction::Process(name));
                }
            }
        }
        // for a serious finding, hiding the whole rule is one more click away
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
                .on_hover_text(
                    "Hides the whole rule, also in the nightly scan. You are asked to type the rule's id to confirm.",
                )
                .clicked()
            {
                action = Some(HideAction::AskRule { rule: f.rule.clone(), severity: f.severity });
            }
        });
    }
    action
}

impl ScannerApp {
    pub(super) fn verdict_banner(&self, ui: &mut egui::Ui) {
        let Some(r) = &self.report else { return };
        let v = r.verdict();
        let (col, icon) = match v.level {
            VerdictLevel::Clean => (OK, "✔"),
            VerdictLevel::Minor => (sev_color(Severity::Low), "ℹ"),
            VerdictLevel::Attention => (sev_color(Severity::High), "⚠"),
            VerdictLevel::Alarm => (sev_color(Severity::Critical), "✖"),
            VerdictLevel::Incomplete => (sev_color(Severity::High), "⚠"),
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
    pub(super) fn summary_cards(&mut self, ui: &mut egui::Ui) {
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
                    .stroke(Stroke::new(
                        if active { 2.0 } else { 1.0 },
                        if n > 0 || active { sev_color(*sev) } else { BORDER },
                    ))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::symmetric(12, 8))
                    .show(&mut cols[i], |ui| {
                        ui.set_min_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(RichText::new(n.to_string()).size(26.0).strong().color(if n > 0 {
                                sev_color(*sev)
                            } else {
                                MUTED
                            }));
                            ui.label(RichText::new(sev.label()).color(MUTED));
                        });
                    })
                    .response
                    .interact(egui::Sense::click())
                    .on_hover_text(format!(
                        "Show only {} findings (click again to show all)",
                        sev.label().to_lowercase()
                    ));
                if resp.clicked() {
                    clicked = Some(i);
                }
            }
            egui::Frame::new()
                .fill(CARD)
                .stroke(Stroke::new(1.0, BORDER))
                .corner_radius(CornerRadius::same(8))
                .inner_margin(Margin::symmetric(12, 8))
                .show(&mut cols[5], |ui| {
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

    /// The list for the report and filter as they are: worked out again only when one of them
    /// changed (the report's version, the filter, or what is unfolded).
    pub(super) fn listing(&mut self) -> std::rc::Rc<Listing> {
        let filter = ListFilter {
            shown: self.show_sev,
            module: self.module_filter.clone(),
            search: self.search.to_lowercase(),
            only_changes: self.only_changes,
        };
        let key = (self.report_version, filter, self.unfolded_version);
        if let Some((cached, listing)) = &self.list_cache {
            if *cached == key {
                return listing.clone();
            }
        }
        let Some(r) = &self.report else { return Default::default() };
        if self.search_cache.as_ref().is_none_or(|(version, _)| *version != self.report_version) {
            self.search_cache = Some((self.report_version, search_texts(r)));
        }
        let texts = self.search_cache.as_ref().map(|(_, t)| t.as_slice()).unwrap_or_default();
        let listing = std::rc::Rc::new(arrange(r, texts, &key.1, &self.unfolded));
        self.list_cache = Some((key, listing.clone()));
        listing
    }

    /// The report was replaced or changed: the list is worked out again.
    pub(super) fn report_changed(&mut self) {
        self.report_version += 1;
    }

    pub(super) fn findings_view(&mut self, ui: &mut egui::Ui) {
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
                let b = egui::Button::new(
                    RichText::new(sev.label()).color(if on { Color32::BLACK } else { MUTED }).strong(),
                )
                .fill(if on { sev_color(*sev) } else { CARD })
                .corner_radius(CornerRadius::same(10));
                if ui.add(b).clicked() {
                    self.show_sev[i] = !on;
                }
            }
            ui.add_space(10.0);
            egui::ComboBox::from_id_salt("modfilter").selected_text(format!("Module: {}", self.module_filter)).show_ui(
                ui,
                |ui| {
                    ui.selectable_value(&mut self.module_filter, "all".to_string(), "all");
                    for m in &modules {
                        ui.selectable_value(&mut self.module_filter, m.clone(), m);
                    }
                },
            );
            ui.add(
                egui::TextEdit::singleline(&mut self.search)
                    .hint_text("Search title, evidence, rule …")
                    .desired_width(240.0),
            );
            if r.baseline_compared.is_some() {
                ui.checkbox(&mut self.only_changes, "Only changes since the baseline");
            }
        });
        ui.add_space(6.0);
        let listing = self.listing();
        let Some(r) = &self.report else { return };
        let Listing { visible, top, rows } = &*listing;
        if visible.is_empty() {
            ui.add_space(20.0);
            ui.label(
                RichText::new(if r.findings.is_empty() {
                    "No findings. Compare against a baseline regularly to detect changes."
                } else {
                    "No findings match the filter."
                })
                .color(MUTED),
            );
            return;
        }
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
                // only the rows in view are drawn: a list of many thousand findings costs no more
                // per frame than one screenful
                egui::ScrollArea::vertical().id_salt("finding-list").auto_shrink([false, false]).show_viewport(
                    ui,
                    |ui, viewport| {
                        let total: f32 = rows.iter().map(|row| row.height()).sum();
                        let origin = ui.max_rect().min;
                        let width = ui.available_width();
                        ui.set_height(total);
                        let mut y = 0.0;
                        for &row in rows.iter() {
                            let h = row.height();
                            if y + h >= viewport.min.y && y <= viewport.max.y {
                                let indent = match row {
                                    Row::Finding { under: true, .. } => 18.0,
                                    Row::Finding { under: false, .. } => 0.0,
                                    Row::Fold { .. } => 14.0,
                                };
                                let rect = egui::Rect::from_min_size(
                                    origin + egui::vec2(indent, y),
                                    egui::vec2((width - indent).max(10.0), h),
                                );
                                match row {
                                    Row::Finding { index, .. } => {
                                        let clicked = ui
                                            .scope_builder(egui::UiBuilder::new().max_rect(rect), |ui| {
                                                list_row(ui, &r.findings[index], index == selected).clicked()
                                            })
                                            .inner;
                                        if clicked {
                                            new_sel = Some(index);
                                        }
                                    }
                                    Row::Fold { index, count, open } => {
                                        let label = format!(
                                            "{}  {}",
                                            if open { "▾" } else { "▸" },
                                            scanner::report::related(count)
                                        );
                                        let button = egui::Button::new(RichText::new(label).color(MUTED)).frame(false);
                                        let place = egui::UiBuilder::new()
                                            .max_rect(rect)
                                            .layout(egui::Layout::left_to_right(egui::Align::Center));
                                        if ui.scope_builder(place, |ui| ui.add(button).clicked()).inner {
                                            fold = Some(r.findings[index].title.clone());
                                        }
                                    }
                                }
                            }
                            y += h;
                            if y > viewport.max.y {
                                break;
                            }
                        }
                    },
                );
            });
            ui.add_space(6.0);
            let w = ui.available_width();
            ui.allocate_ui_with_layout(egui::vec2(w, height), egui::Layout::top_down(egui::Align::Min), |ui| {
                egui::Frame::new()
                    .fill(CARD)
                    .stroke(Stroke::new(1.0, BORDER))
                    .corner_radius(CornerRadius::same(8))
                    .inner_margin(Margin::same(14))
                    .show(ui, |ui| {
                        ui.set_min_size(egui::vec2(ui.available_width(), height - 30.0));
                        egui::ScrollArea::vertical().id_salt("finding-detail").auto_shrink([false, false]).show(
                            ui,
                            |ui| {
                                action = finding_detail(ui, &ctx, &r.findings[selected]);
                            },
                        );
                    });
            });
        });
        self.selected = Some(new_sel.unwrap_or(selected));
        if let Some(title) = fold {
            if !self.unfolded.remove(&title) {
                self.unfolded.insert(title);
            }
            self.unfolded_version += 1;
        }
        match action {
            // a whole rule is hidden only after the user confirmed it
            Some(HideAction::AskRule { rule, severity }) => {
                // the rule id must be typed for a High or Critical finding, and for every rule that can be one
                let strict = severity >= Severity::High || scanner::rules::can_be_serious(&rule);
                self.rule_confirm = Some(RuleConfirm { rule, strict, typed: String::new() })
            }
            Some(HideAction::AskAcknowledge { rule, evidence, sha256 }) => {
                self.ack_confirm = Some(AckConfirm { rule, evidence, sha256 })
            }
            Some(a) => self.apply_hide(a),
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;
    use std::time::Duration;

    /// The processor time of this thread: what a piece of work costs, whatever else the computer is
    /// doing (the wall clock also counts the time other programs had the processor).
    fn thread_cpu() -> Duration {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::ThreadCPUTime);
        Duration::new(t.tv_sec.unsigned_abs(), t.tv_nsec.unsigned_abs() as u32)
    }

    /// The list as the window worked it out every frame before (L4): kept here to show that the
    /// new way gives the same list, and to measure the two.
    fn every_frame(r: &Report, filter: &ListFilter, unfolded: &HashSet<String>) -> Listing {
        let q = &filter.search;
        let visible: Vec<usize> = r
            .findings
            .iter()
            .enumerate()
            .filter(|(_, f)| {
                let idx = Severity::ALL_DESC.iter().position(|s| *s == f.severity).unwrap_or(4);
                filter.shown[idx]
                    && (filter.module == "all" || f.module == filter.module)
                    && (!filter.only_changes || r.baseline_compared.is_none() || f.module == scanner::baseline::MODULE)
                    && (q.is_empty()
                        || f.title.to_lowercase().contains(q)
                        || f.evidence.to_lowercase().contains(q)
                        || f.rule.to_lowercase().contains(q))
            })
            .map(|(i, _)| i)
            .collect();
        let parent_of: Vec<Option<usize>> = r
            .findings
            .iter()
            .map(|f| {
                let title = f.part_of.as_ref()?;
                visible.iter().copied().find(|&i| {
                    r.findings[i].rule == scanner::modules::correlate::SAME_PROGRAM && &r.findings[i].title == title
                })
            })
            .collect();
        let top: Vec<usize> = visible.iter().copied().filter(|&i| parent_of[i].is_none()).collect();
        let mut rows = Vec::new();
        for &i in &top {
            rows.push(Row::Finding { index: i, under: false });
            let under: Vec<usize> = visible.iter().copied().filter(|&j| parent_of[j] == Some(i)).collect();
            if under.is_empty() {
                continue;
            }
            let open = unfolded.contains(&r.findings[i].title);
            rows.push(Row::Fold { index: i, count: under.len(), open });
            if open {
                rows.extend(under.iter().map(|&j| Row::Finding { index: j, under: true }));
            }
        }
        Listing { visible, top, rows }
    }

    fn report(n: usize) -> Report {
        let mut r = Report::default();
        for i in 0..n {
            let mut f = if i % 10 == 0 {
                Finding::new(
                    Severity::High,
                    "correlate",
                    scanner::modules::correlate::SAME_PROGRAM,
                    format!("program {}", i / 10),
                )
            } else {
                let mut f = Finding::new(Severity::Medium, "persistence", "PERS-CRON-CMD", format!("job {i}"));
                f.part_of = Some(format!("program {}", i / 10));
                f
            };
            f.evidence = format!("/etc/cron.d/job{i} {}", "x".repeat(2000));
            r.findings.push(f);
        }
        r
    }

    #[test]
    fn the_list_is_the_same_as_before_and_worked_out_in_linear_time() {
        let r = report(20_000);
        let unfolded: HashSet<String> = ["program 3".to_string(), "program 1999".to_string()].into();
        let texts = search_texts(&r);
        for search in ["", "job1", "program 7", "nothing"] {
            let filter =
                ListFilter { shown: [true; 5], module: "all".into(), search: search.into(), only_changes: false };
            assert_eq!(arrange(&r, &texts, &filter, &unfolded), every_frame(&r, &filter, &unfolded), "{search}");
        }
        let filter = ListFilter { shown: [true; 5], module: "all".into(), search: "job1".into(), only_changes: false };
        let began = thread_cpu();
        let old = every_frame(&r, &filter, &unfolded);
        let before = thread_cpu() - began;
        let began = thread_cpu();
        let new = arrange(&r, &texts, &filter, &unfolded);
        let after = thread_cpu() - began;
        assert_eq!(old, new);
        // measured (debug build, 20000 findings of 2 KB): printed with --nocapture
        println!("L4: every frame before {before:?}; once per change of report or filter now {after:?}");
        assert!(after * 5 < before, "before {before:?}, after {after:?}");
    }

    #[test]
    fn a_long_list_is_drawn_without_working_it_out_or_drawing_every_row_each_frame() {
        let ctx = egui::Context::default();
        // the fonts the window writes with, loaded as the window loads them
        ctx.set_fonts(crate::gui::fonts::definitions().expect("fonts"));
        let mut app = ScannerApp::new(&ctx, Config::default(), None, None, None, false);
        // no scan of this computer: the made-up report is the one shown
        app.first_scan_pending = false;
        app.report = Some(report(20_000));
        app.report_changed();
        app.tab = Tab::Findings;
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(1360.0, 860.0));
        let frame = |app: &mut ScannerApp| {
            let input = egui::RawInput { screen_rect: Some(screen), ..Default::default() };
            let began = thread_cpu();
            let mut output = ctx.run_ui(input, |ui| app.draw(ui));
            output.textures_delta.clear();
            thread_cpu() - began
        };
        // the first frame works the list out; the next ones only draw what is in view
        let first = frame(&mut app);
        let later: Vec<_> = (0..10).map(|_| frame(&mut app)).collect();
        let slowest = later.iter().max().copied().unwrap_or_default();
        println!("L4: 20000 findings drawn: first frame {first:?}, the slowest of the next ten {slowest:?}");
        assert!(slowest < Duration::from_millis(250), "{slowest:?}");
        if let Some(path) = std::env::var_os("SCANNER_L4_PICTURE") {
            let saved = crate::offscreen::save_picture(&ctx, [1360, 860], BG, std::path::Path::new(&path), |ui| {
                app.draw(ui);
                true
            });
            println!("picture: {saved:?}");
        }
    }
}
