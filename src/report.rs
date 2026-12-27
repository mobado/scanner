//! The final report: summary, sorting (Critical first), JSON and readable text.

use crate::finding::{sort_findings, Finding, Severity};
use crate::modules::Inventory;
use serde::{Deserialize, Serialize};
use std::fmt::Write as _;

/// "8 related findings"
pub fn related(count: usize) -> String {
    format!("{count} related finding{}", if count == 1 { "" } else { "s" })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Summary {
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    #[serde(default)]
    pub info: usize,
    pub total: usize,
}

/// What the whitelist hides, shown in every report, so that a quiet report is never quiet only
/// because something was turned off.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Hidden {
    /// Rules turned off entirely (`ignore_rules`).
    pub rules: usize,
    /// Single findings hidden or approved (`ignore_findings` and `approved_findings`).
    pub findings: usize,
    /// Findings of this scan that the whitelist removed.
    pub left_out: usize,
    /// The rules turned off that can find something High or Critical, by name: the ones most
    /// worth knowing about, since turning one off hides what a break-in would show.
    #[serde(default)]
    pub serious_rules: Vec<String>,
    /// Programs whose listening ports you trusted, by name: each hides every listener of the program,
    /// whatever it is started to do.
    #[serde(default)]
    pub trusted_programs: Vec<String>,
    /// Approvals of findings that were High or Critical, as "RULE · title": a finding approved at
    /// that level stays out of every report, so each report names it.
    #[serde(default)]
    pub serious_approvals: Vec<String>,
}

impl Hidden {
    /// What a whitelist hides, as the report and the window both say it; `left_out` is the number of
    /// findings of a scan that it removed (0 where there is no scan).
    pub fn of(cfg: &crate::config::Config, left_out: usize) -> Self {
        Hidden {
            rules: cfg.ignore_rules.len(),
            findings: cfg.ignore_findings.len() + cfg.approved_findings.len(),
            left_out,
            serious_rules: cfg.ignore_rules.iter().filter(|rule| crate::rules::can_be_serious(rule)).cloned().collect(),
            trusted_programs: cfg.trusted_by_you(),
            serious_approvals: cfg
                .approved_findings
                .iter()
                .filter(|a| a.severity.is_some_and(|s| s >= Severity::High))
                .map(|a| format!("{} · {}", a.rule, a.title))
                .collect(),
        }
    }

    /// "2 rules and 3 findings are hidden by your whitelist; 4 findings of this scan were left out",
    /// or `None` when nothing is hidden.
    pub fn sentence(&self) -> Option<String> {
        if self.rules + self.findings + self.left_out == 0 {
            return None;
        }
        let plural = |n: usize, one: &str, many: &str| format!("{n} {}", if n == 1 { one } else { many });
        Some(format!(
            "{} and {} hidden by your whitelist; {} of this scan left out",
            plural(self.rules, "rule", "rules"),
            plural(self.findings, "finding", "findings"),
            plural(self.left_out, "finding was", "findings were"),
        ))
    }

    /// What is hidden that is worth naming, each as a line of its own: the rules turned off that can
    /// find something High or Critical, and the programs trusted for all their listening ports.
    /// Empty when there are none.
    pub fn named(&self) -> Vec<String> {
        let mut lines = Vec::new();
        if !self.serious_rules.is_empty() {
            lines.push(format!(
                "Turned off, though they can find something High or Critical: {}",
                self.serious_rules.join(", ")
            ));
        }
        if !self.trusted_programs.is_empty() {
            lines.push(format!(
                "Trusted for every listening port, whatever they are started to do: {}",
                self.trusted_programs.join(", ")
            ));
        }
        if !self.serious_approvals.is_empty() {
            lines.push(format!("Approved though they were High or Critical: {}", self.serious_approvals.join("; ")));
        }
        lines
    }
}

impl Summary {
    pub fn count(&self, s: Severity) -> usize {
        match s {
            Severity::Critical => self.critical,
            Severity::High => self.high,
            Severity::Medium => self.medium,
            Severity::Low => self.low,
            Severity::Info => self.info,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerdictLevel {
    Clean,
    Minor,
    Attention,
    Alarm,
    /// The scan could not look at all it should (a core module failed, or the baseline could not
    /// be read) and found nothing serious in what it did look at: not to be taken for "clean".
    Incomplete,
}

/// The modules whose failure makes a scan incomplete: what the verdict mostly rests on.
pub const CORE_MODULES: [&str; 5] = ["net_proc", "proc_audit", "fs_perms", "persistence", "desktop_session"];

/// The exit code of a scan that is incomplete and found nothing serious (1 and 2 are findings).
pub const EXIT_INCOMPLETE: u8 = 3;

#[derive(Debug, Clone)]
pub struct Verdict {
    pub level: VerdictLevel,
    pub headline: String,
    pub detail: String,
}

/// How one module's run went.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ModuleStatus {
    pub module: String,
    /// `complete`; `limited` (it ran, but some things were not looked at, see `gaps` and the
    /// notes); or `failed` (it stopped with an internal error: its checks are missing, and the
    /// module is not listed among those that ran).
    pub outcome: String,
    /// What was not looked at, in a few words each.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gaps: Vec<String>,
    /// Those of `gaps` that concern nothing the automatic baseline records (the comparison of
    /// the scheduler with `/proc`, a sound server that could not be asked): they do not keep a
    /// baseline from being saved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub not_in_baseline: Vec<String>,
    pub duration_ms: u128,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Report {
    pub scanner: String,
    pub version: String,
    pub generated_at: String,
    /// Important notes, shown at the top.
    #[serde(default)]
    pub warnings: Vec<String>,
    pub hostname: String,
    pub kernel: String,
    pub os: String,
    pub running_as_root: bool,
    pub scan_root: String,
    pub duration_ms: u128,
    pub modules: Vec<String>,
    /// Was the deep check of every process number asked for (`--deep-pid-scan`)? A finding of it
    /// (`NET-HIDDEN-PID`) is not gone because a scan without it did not find it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deep_pid_scan: bool,
    /// How each module that was asked for went, in the order they ran.
    #[serde(default)]
    pub module_status: Vec<ModuleStatus>,
    /// When the processes were read (`/proc`), which the process and network checks look at:
    /// what started or ended after that is not in this report.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes_read_at: Option<String>,
    /// How many seconds before the end of the scan the processes were read, when that is long
    /// enough (a minute) for the process and network checks to be out of date by the end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub processes_age_secs: Option<u64>,
    pub tools_run: Vec<String>,
    pub baseline_compared: Option<String>,
    /// A baseline was named for the comparison and could not be read.
    #[serde(default)]
    pub baseline_unreadable: bool,
    /// Steps after the modules (the comparison with the baseline, the correlation of findings, the
    /// context lines) that failed inside: the findings from before the step are kept, and the scan
    /// is incomplete.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_steps: Vec<String>,
    /// Files of newly watched kinds that were made or changed after the compared baseline: the
    /// automatic baseline does not take them in.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_since_baseline: Vec<String>,
    /// Set when the scanner saved a baseline on its own during this scan.
    #[serde(default)]
    pub baseline_auto_saved: Option<String>,
    /// Files changed since the baseline that were verified as apt upgrades.
    #[serde(default)]
    pub upgraded_files: Vec<String>,
    /// Packages whose current version was verified as installed by apt from a source.
    #[serde(default)]
    pub updated_packages: Vec<String>,
    pub summary: Summary,
    /// What the whitelist hides.
    #[serde(default)]
    pub hidden: Hidden,
    /// SHA-256 of what this scan wrote to the automatic baseline (the nightly scan only).
    #[serde(skip)]
    pub baseline_written: Option<String>,
    pub findings: Vec<Finding>,
    /// What was skipped or could not be read.
    pub notes: Vec<String>,
    pub inventory: Inventory,
}

impl Report {
    /// Sort the findings and recompute the summary.
    pub fn finalize(&mut self) {
        sort_findings(&mut self.findings);
        let mut s = Summary::default();
        for f in &self.findings {
            match f.severity {
                Severity::Critical => s.critical += 1,
                Severity::High => s.high += 1,
                Severity::Medium => s.medium += 1,
                Severity::Low => s.low += 1,
                Severity::Info => s.info += 1,
            }
        }
        s.total = self.findings.len();
        self.summary = s;
    }

    /// The previous nightly run, started at `started`, ended without a report.
    pub fn previous_scan_unfinished(&mut self, started: &str) {
        self.warnings.push(format!("the previous nightly scan did not finish (it started {started})"));
        self.findings.push(
            Finding::new(Severity::Medium, crate::modules::integrity::MODULE, "INT-SCAN-UNFINISHED", "The previous nightly scan did not finish")
                .evidence(format!("the run that started {started} left no report"))
                .description("It was stopped by its time limit, a crash, a shutdown or something that held it up on purpose, so that night was not checked. The log of the nightly service says more; a scan that hangs again deserves a close look.")
                .verify("journalctl -u scanner-diff.service"),
        );
        self.finalize();
    }

    /// A copy for display with only the findings of this level and above, and its summary counted
    /// again. The report itself, and what is decided from it, is not cut.
    pub fn at_least(&self, min: Severity) -> Report {
        let mut shown = self.clone();
        shown.findings.retain(|f| f.severity >= min);
        shown.finalize();
        shown
    }

    /// Keep only what differs from the baseline (`--baseline-diff`).
    pub fn keep_only_changes(&mut self) {
        let before = self.findings.len();
        self.findings.retain(|f| f.module == crate::names::BASELINE);
        let others = before - self.findings.len();
        let against = self.baseline_compared.clone().unwrap_or_default();
        self.notes.insert(
            0,
            format!(
                "Changes only: {} difference(s) from {against}. {others} other finding(s) of this scan are not shown.",
                self.findings.len()
            ),
        );
        self.finalize();
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self).map(|json| crate::display::json(&json))
    }

    /// A copy for display, with hidden characters escaped in every text.
    pub(crate) fn shown(&self) -> Report {
        let mut r = self.clone();
        r.findings.iter_mut().for_each(Finding::make_visible);
        r.notes = r.notes.iter().map(|n| crate::display::text(n)).collect();
        r.warnings = r.warnings.iter().map(|w| crate::display::line(w)).collect();
        for fact in [&mut r.hostname, &mut r.kernel, &mut r.os, &mut r.generated_at, &mut r.scan_root] {
            *fact = crate::display::line(fact);
        }
        r.baseline_compared = r.baseline_compared.map(|b| crate::display::line(&b));
        r
    }

    /// Why the scan is incomplete, if it is: a module failed (a core module, or any module whose own
    /// process ended without a result), or the baseline could not be read. Not the same as a module
    /// that was limited (something not looked at, said in its notes).
    pub fn incomplete(&self) -> Option<String> {
        let failed: Vec<&str> = self
            .module_status
            .iter()
            .filter(|s| {
                s.outcome == "failed"
                    && (CORE_MODULES.contains(&s.module.as_str())
                        || s.gaps
                            .iter()
                            .any(|g| g.starts_with(crate::names::LOST) || g.starts_with(crate::names::TOO_MUCH)))
            })
            .map(|s| s.module.as_str())
            .collect();
        let mut why = Vec::new();
        if !failed.is_empty() {
            why.push(format!("the checks of {} failed", failed.join(", ")));
        }
        let short = self.cut_by_time();
        if !short.is_empty() {
            why.push(format!("{} did not finish within the time limit", short.join(", ")));
        }
        if self.baseline_unreadable {
            why.push("the baseline could not be read".to_string());
        }
        if !self.failed_steps.is_empty() {
            why.push(format!("{} failed", self.failed_steps.join(", ")));
        }
        (!why.is_empty()).then(|| why.join("; "))
    }

    /// The modules that were stopped at their time limit or not checked for lack of time.
    pub fn cut_by_time(&self) -> Vec<&str> {
        self.module_status
            .iter()
            .filter(|s| s.outcome == crate::names::STOPPED || s.outcome == crate::names::NOT_CHECKED)
            .map(|s| s.module.as_str())
            .collect()
    }

    /// The modules and steps whose trouble keeps any baseline from being made from this report, by
    /// hand or automatically: a module that failed (a crash, its memory or output limit), was
    /// stopped at its time limit or was not checked, and a step after the modules that failed. A
    /// baseline made from it would count what was not seen as known. A module that is only
    /// `limited` is not among them: the automatic baseline weighs its gaps itself.
    pub fn kept_from_a_baseline(&self) -> Vec<&str> {
        self.module_status
            .iter()
            .filter(|s| {
                [crate::names::FAILED, crate::names::STOPPED, crate::names::NOT_CHECKED].contains(&s.outcome.as_str())
            })
            .map(|s| s.module.as_str())
            .chain(self.failed_steps.iter().map(String::as_str))
            .collect()
    }

    /// 0 = nothing serious, 1 = at least one High, 2 = at least one Critical, 3 = nothing serious
    /// found but the scan was incomplete ([`Self::incomplete`]): a code of its own, so that an alarm
    /// program and the notice can tell it from findings.
    pub fn exit_code(&self) -> u8 {
        if self.summary.critical > 0 {
            2
        } else if self.summary.high > 0 {
            1
        } else if self.incomplete().is_some() {
            EXIT_INCOMPLETE
        } else {
            0
        }
    }

    /// The findings listed under `parent`, the linked Critical finding that builds on them.
    pub fn under(&self, parent: &Finding) -> Vec<&Finding> {
        if parent.rule != crate::modules::correlate::SAME_PROGRAM {
            return Vec::new();
        }
        self.findings.iter().filter(|f| f.part_of.as_deref() == Some(parent.title.as_str())).collect()
    }

    /// Is it listed under another finding of this report? Not when that finding is gone (hidden, or
    /// left out of a changes-only report); then it stands on its own.
    pub fn is_listed_under_another(&self, f: &Finding) -> bool {
        f.part_of.as_ref().is_some_and(|title| {
            self.findings.iter().any(|p| p.rule == crate::modules::correlate::SAME_PROGRAM && &p.title == title)
        })
    }

    pub fn has_rule(&self, rule: &str) -> bool {
        self.findings.iter().any(|f| f.rule == rule)
    }

    /// One line for monitoring: `OK|NOTICE|ATTENTION|ALARM host: headline (counts)`.
    pub fn summary_line(&self) -> String {
        let v = self.verdict();
        let tag = match v.level {
            VerdictLevel::Clean => "OK",
            VerdictLevel::Minor => "NOTICE",
            VerdictLevel::Attention => "ATTENTION",
            VerdictLevel::Alarm => "ALARM",
            VerdictLevel::Incomplete => "INCOMPLETE",
        };
        let s = &self.summary;
        let warnings: String = self.warnings.iter().map(|w| format!(" – {}", crate::display::line(w))).collect();
        format!(
            "{tag} {}: {} ({} critical, {} high, {} medium, {} low, {} info){warnings}",
            crate::display::line(&self.hostname),
            v.headline,
            s.critical,
            s.high,
            s.medium,
            s.low,
            s.info
        )
    }

    /// A plain-language conclusion for users who do not read every finding.
    pub fn verdict(&self) -> Verdict {
        let s = &self.summary;
        let not_root = if self.running_as_root || self.scan_root != "/" {
            ""
        } else {
            " This scan did not run as root, so parts of the system could not be checked."
        };
        let linked = self
            .findings
            .iter()
            .any(|f| f.rule == crate::modules::correlate::SAME_PROGRAM && f.severity == Severity::Critical);
        let (level, headline, detail) = if linked {
            (
                VerdictLevel::Alarm,
                "This computer is probably compromised – several signs point to the same program".to_string(),
                "Disconnect it from the network now. Read the finding \"Several signs point to the same program\": before you delete or restart anything, copy the program and note the hashes. The safe way back is to reinstall from trusted media and to change your passwords from another computer.".to_string(),
            )
        } else if s.critical > 0 {
            (
                VerdictLevel::Alarm,
                format!("Possible intrusion – {} critical finding(s) need attention now", s.critical),
                "Read the critical findings first and run their verification commands. Do not reboot or delete anything before you have looked: evidence can disappear.".to_string(),
            )
        } else if s.high > 0 {
            (
                VerdictLevel::Attention,
                format!("{} finding(s) should be checked", s.high),
                "Nothing clearly shows an intrusion, but the high findings can be serious. Check each one with its verification commands.".to_string(),
            )
        } else if s.medium > 0 {
            (
                VerdictLevel::Minor,
                if self.has_rule("UPD-SECURITY") {
                    "No signs of intrusion – but security updates are waiting".to_string()
                } else {
                    "No signs of intrusion – a few things are worth a look".to_string()
                },
                "The medium findings are mostly exposure, settings or missing updates, not intrusion.".to_string(),
            )
        } else {
            (
                VerdictLevel::Clean,
                "No signs of intrusion found".to_string(),
                if self.baseline_compared.is_some() {
                    "Compared with the saved baseline, nothing suspicious changed.".to_string()
                } else {
                    "Later scans are compared with a baseline that is saved automatically after the first clean scan as root.".to_string()
                },
            )
        };
        let updates = if self.has_rule("UPD-SECURITY") {
            " Security updates are available – install them with: sudo apt update && sudo apt upgrade."
        } else if self.has_rule("UPD-AVAILABLE") {
            " Package updates are available – sudo apt update && sudo apt upgrade."
        } else if self.has_rule("UPD-REBOOT") {
            " A reboot is needed to finish installed updates."
        } else {
            ""
        };
        // nothing serious found, but not everything was looked at: never "clean"
        if let (Some(why), VerdictLevel::Clean | VerdictLevel::Minor) = (self.incomplete(), level) {
            return Verdict {
                level: VerdictLevel::Incomplete,
                headline: "Scan incomplete – this is not a clean result".to_string(),
                detail: format!(
                    "{why}. What was looked at showed nothing serious, but the rest was not looked at. Run the scan again, and read the notes for why.{updates}{not_root}"
                ),
            };
        }
        let also = match self.incomplete() {
            Some(why) if level != VerdictLevel::Clean => format!(" The scan was also incomplete: {why}."),
            _ => String::new(),
        };
        Verdict { level, headline, detail: format!("{detail}{updates}{not_root}{also}") }
    }

    /// Readable terminal report. `color` enables ANSI colours.
    pub fn to_text(&self, color: bool) -> String {
        self.shown().write_text(color)
    }

    fn write_text(&self, color: bool) -> String {
        let (bold, dim, reset) = if color { ("\x1b[1m", "\x1b[2m", "\x1b[0m") } else { ("", "", "") };
        let mut o = String::new();
        let line = "═".repeat(78);
        let _ = writeln!(o, "{line}");
        let _ = writeln!(o, "{bold} SCANNER – intrusion and backdoor report (read-only){reset}");
        let _ = writeln!(o, "{line}");
        for warning in &self.warnings {
            let _ = writeln!(o, "{bold} WARNING:   {warning}{reset}");
        }
        let _ = writeln!(o, " Host:      {}   Kernel: {}", self.hostname, self.kernel);
        let _ = writeln!(o, " System:    {}", self.os);
        let _ = writeln!(o, " Time:      {}   Duration: {:.1} s", self.generated_at, self.duration_ms as f64 / 1000.0);
        let _ = writeln!(
            o,
            " Root:      {}{}",
            if self.running_as_root { "yes" } else { "NO – the result is incomplete" },
            if self.scan_root != "/" { format!("   Scanned root: {}", self.scan_root) } else { String::new() }
        );
        let _ = writeln!(o, " Modules:   {}", self.modules.join(", "));
        let with = |outcome: &str| -> Vec<&str> {
            self.module_status.iter().filter(|s| s.outcome == outcome).map(|s| s.module.as_str()).collect()
        };
        let (limited, failed) = (with("limited"), with("failed"));
        if !failed.is_empty() {
            let _ = writeln!(o, " FAILED:    {} – their checks are missing (see the notes)", failed.join(", "));
        }
        if !limited.is_empty() {
            let _ = writeln!(o, " Limited:   {} – some things were not looked at (see the notes)", limited.join(", "));
        }
        let (stopped, unchecked) = (with(crate::names::STOPPED), with(crate::names::NOT_CHECKED));
        if !stopped.is_empty() {
            let _ = writeln!(
                o,
                " STOPPED:   {} – stopped at the time limit, what they had not looked at is missing",
                stopped.join(", ")
            );
        }
        if !unchecked.is_empty() {
            let _ = writeln!(o, " NOT CHECKED: {} – they did not run or did not end in time", unchecked.join(", "));
        }
        if let Some(at) = &self.processes_read_at {
            let _ = writeln!(o, " Processes: read at {at}");
        }
        if !self.tools_run.is_empty() {
            let _ = writeln!(o, " Tools:     {}", self.tools_run.join(", "));
        }
        if let Some(b) = &self.baseline_compared {
            let _ = writeln!(o, " Baseline:  {b}");
        }
        if let Some(hidden) = self.hidden.sentence() {
            let _ = writeln!(o, " Hidden:    {hidden}");
        }
        for line in self.hidden.named() {
            let _ = writeln!(o, "            {line}");
        }
        let _ = writeln!(o);
        let s = &self.summary;
        let _ = writeln!(
            o,
            "{bold} SUMMARY:{reset} {} critical · {} high · {} medium · {} low · {} info  ({} findings in total)",
            s.critical, s.high, s.medium, s.low, s.info, s.total
        );
        let listed_under = self.findings.iter().filter(|f| self.is_listed_under_another(f)).count();
        if listed_under > 0 {
            let _ = writeln!(
                o,
                "          {listed_under} of them are listed under the critical finding that builds on them."
            );
        }
        let v = self.verdict();
        let _ = writeln!(o, "{bold} VERDICT:{reset} {}", v.headline);
        let _ = writeln!(o, "          {}", v.detail);
        let _ = writeln!(o, "{line}");

        for sev in Severity::ALL_DESC {
            let group: Vec<&Finding> =
                self.findings.iter().filter(|f| f.severity == sev && !self.is_listed_under_another(f)).collect();
            if group.is_empty() {
                continue;
            }
            let _ = writeln!(o);
            let tag = if color {
                format!("{} {} {reset}", sev.ansi(), sev.label().to_uppercase())
            } else {
                format!("[{}]", sev.label().to_uppercase())
            };
            let _ = writeln!(o, "{tag} {bold}{} finding(s){reset}", group.len());
            let _ = writeln!(o, "{}", "─".repeat(78));
            // ordinary activity: one line each, so it does not bury the rest
            if sev == Severity::Info {
                let _ =
                    writeln!(o, "   Ordinary activity, listed for review. The JSON and HTML reports have the details.");
                for f in &group {
                    let new = match f.approval_mark() {
                        Some(mark) if f.new_since_approval.is_empty() => format!("  [{mark}]"),
                        Some(mark) => format!(
                            "  [{mark}: {}]",
                            crate::modules::common::clip(&f.new_since_approval.join("; "), 200)
                        ),
                        None => String::new(),
                    };
                    let _ = writeln!(
                        o,
                        "  • {}{}  {dim}({}){reset}{new}",
                        if f.user_level { "[user] " } else { "" },
                        f.title,
                        f.rule
                    );
                }
                continue;
            }
            for (i, f) in group.iter().enumerate() {
                let _ = writeln!(o, "{bold}{}. {}{reset}", i + 1, f.title);
                let _ = writeln!(
                    o,
                    "   {dim}module {} · rule {}{}{reset}",
                    f.module,
                    f.rule,
                    if f.user_level { " · user level (your own files): review" } else { "" }
                );
                if let Some(mark) = f.approval_mark() {
                    let colon = if f.new_since_approval.is_empty() { "" } else { ":" };
                    let _ = writeln!(o, "   {bold}{mark}{colon}{reset}");
                    for subject in &f.new_since_approval {
                        let _ = writeln!(o, "     + {subject}");
                    }
                }
                if !f.description.is_empty() {
                    let _ = writeln!(o, "   {}", f.description);
                }
                if !f.evidence.is_empty() {
                    let _ = writeln!(o, "   Evidence:");
                    for l in f.evidence.lines() {
                        let _ = writeln!(o, "     {l}");
                    }
                }
                if !f.verify.is_empty() {
                    let _ = writeln!(o, "   Verify manually:");
                    for v in &f.verify {
                        let _ = writeln!(o, "     $ {v}");
                    }
                }
                let under = self.under(f);
                if !under.is_empty() {
                    let _ = writeln!(
                        o,
                        "   {bold}{}{reset}, listed here only (the JSON and HTML reports have their details):",
                        related(under.len())
                    );
                    for other in under {
                        let mark = other.approval_mark().map(|mark| format!("  [{mark}]")).unwrap_or_default();
                        let _ = writeln!(
                            o,
                            "     • [{}] {}  {dim}({}){reset}{mark}",
                            other.severity.label(),
                            other.title,
                            other.rule
                        );
                    }
                }
                let _ = writeln!(o);
            }
        }
        if self.findings.is_empty() {
            let _ = writeln!(
                o,
                "\n No findings. That does not guarantee the system is clean – compare against a baseline regularly.\n"
            );
        }
        if !self.notes.is_empty() {
            let _ = writeln!(o, "{line}");
            let _ = writeln!(o, "{bold} NOTES (skipped / could not be read){reset}");
            for n in &self.notes {
                let _ = writeln!(o, "  • {n}");
            }
        }
        let _ = writeln!(o, "{line}");
        let _ = writeln!(
            o,
            " The scanner changes nothing on the system. Every action is done manually after verification."
        );
        o
    }
}
