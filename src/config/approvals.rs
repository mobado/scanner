//! What the whitelist hides: judging a finding against it, approvals, and taking them back.

use super::*;

impl Config {
    /// Apply the whitelist to a finding: `false` when it is hidden. A shown finding is marked with
    /// what changed since it was approved. An approved High or Critical finding that depends on
    /// what a process says about itself is not hidden but listed as Low, since another program
    /// can say the same.
    pub fn judge(&self, f: &mut crate::finding::Finding) -> bool {
        // judge the finding as it is, also when this was done before
        if let Some(was) = f.lowered_from.take() {
            f.severity = was;
        }
        // findings about changes to the whitelist or baseline cannot be hidden by them
        if !can_be_hidden(&f.rule) {
            f.new_since_approval.clear();
            f.approved_as = None;
            return true;
        }
        if self.suppresses(f) {
            return false;
        }
        if self.unapproved(f).is_some_and(|left| left.nothing()) {
            f.new_since_approval.clear();
            f.approved_as = None;
            f.lowered_from = Some(f.severity);
            f.severity = Severity::Low;
        } else {
            self.mark_approval(f);
        }
        true
    }

    /// Is the finding hidden by the whitelist? Turning off a whole rule, or everything with some
    /// text in its evidence, hides it; an approval of the single finding (also by key) never hides
    /// a finding with a subject that cannot be identified.
    pub fn suppresses(&self, f: &crate::finding::Finding) -> bool {
        can_be_hidden(&f.rule) && self.suppresses_any(f)
    }

    fn suppresses_any(&self, f: &crate::finding::Finding) -> bool {
        // turning a rule off hides nothing more severe than the rule is registered for
        self.ignore_rules.iter().any(|r| r == &f.rule) && crate::rules::within(&f.rule, f.severity)
            || f.severity < Severity::Critical && self.evidence_text_matches(f)
            || !f.cannot_be_approved()
                && (self.ignores_by_name(f)
                    || self.unapproved(f).is_some_and(|left| left.nothing())
                        && !(f.severity >= Severity::High && f.rests_on_claim()))
    }

    /// Does a text in `ignore_evidence_containing` occur in the finding's evidence? Such a text hides
    /// findings below Critical only: a word chosen to quiet one program's findings must not also hide
    /// a Critical finding about malware that happens to name it. A Critical finding is hidden by its
    /// rule or by approving it.
    pub fn evidence_text_matches(&self, f: &crate::finding::Finding) -> bool {
        self.ignore_evidence_containing.iter().any(|needle| !needle.is_empty() && f.evidence.contains(needle.as_str()))
    }

    /// Is it hidden by key alone (`ignore_findings`)?
    pub fn ignores_by_name(&self, f: &crate::finding::Finding) -> bool {
        let keys = Config::finding_keys(f);
        self.ignore_findings.iter().any(|k| keys.contains(k))
    }

    /// For a finding that is fully or partly approved: what is left of it. `None` when no approval
    /// covers it. Approvals of the same rule apply; one with the same title belongs to the finding
    /// even when none of its subjects match any more. A finding without subjects is approved by
    /// its title.
    pub fn unapproved(&self, f: &crate::finding::Finding) -> Option<Unapproved> {
        let same_rule: Vec<&Approval> = self.approved_findings.iter().filter(|a| a.rule == f.rule).collect();
        let covers = |a: &Approval| a.severity.is_none_or(|approved| approved >= f.severity);
        if f.subjects.is_empty() {
            let named: Vec<&&Approval> =
                same_rule.iter().filter(|a| a.title == f.title && a.subjects.is_empty()).collect();
            if named.is_empty() {
                return None;
            }
            let approved_as =
                if named.iter().any(|a| covers(a)) { None } else { named.iter().filter_map(|a| a.severity).max() };
            return Some(Unapproved { new: Vec::new(), approved_as });
        }
        let mut left = Unapproved::default();
        for subject in &f.subjects {
            let mark = approval_mark(subject);
            let held: Vec<&&Approval> =
                same_rule.iter().filter(|a| a.subjects.iter().any(|s| s == subject || *s == mark)).collect();
            // a subject that cannot be identified is never approved, whatever the whitelist says
            if held.is_empty() || crate::finding::is_unidentified(subject) {
                left.new.push(subject.clone());
            } else if !held.iter().any(|a| covers(a)) {
                left.approved_as = left.approved_as.max(held.iter().filter_map(|a| a.severity).max());
            }
        }
        (left.new.len() < f.subjects.len() || same_rule.iter().any(|a| a.title == f.title)).then_some(left)
    }

    /// Is it hidden by approvals of which at least one has no severity?
    pub fn approved_without_severity(&self, f: &crate::finding::Finding) -> bool {
        let unsaid = || self.approved_findings.iter().filter(|a| a.rule == f.rule && a.severity.is_none());
        self.unapproved(f).is_some_and(|left| left.nothing())
            && if f.subjects.is_empty() {
                unsaid().any(|a| a.title == f.title)
            } else {
                f.subjects
                    .iter()
                    .any(|s| unsaid().any(|a| a.subjects.iter().any(|held| held == s || *held == approval_mark(s))))
            }
    }

    /// Mark a shown finding with what changed since it was approved.
    pub fn mark_approval(&self, f: &mut crate::finding::Finding) {
        let left = self.unapproved(f).unwrap_or_default();
        (f.new_since_approval, f.approved_as) = (left.new, left.approved_as);
    }

    /// Show every finding of a rule again (remove it from `ignore_rules`). False when it was not
    /// hidden.
    pub fn show_rule_again(&mut self, rule: &str) -> bool {
        let before = self.ignore_rules.len();
        self.ignore_rules.retain(|r| r != rule);
        self.ignore_rules.len() != before
    }

    /// Remove one approval, by its index in `approved_findings`.
    pub fn remove_approval(&mut self, index: usize) -> Option<Approval> {
        (index < self.approved_findings.len()).then(|| self.approved_findings.remove(index))
    }

    /// Show a finding hidden by key ("RULE|title") again.
    pub fn show_finding_again(&mut self, key: &str) -> bool {
        let before = self.ignore_findings.len();
        self.ignore_findings.retain(|k| k != key);
        self.ignore_findings.len() != before
    }

    /// The programs whose listening ports the user trusted: those not trusted by default.
    pub fn trusted_by_you(&self) -> Vec<String> {
        let default = Config::default().allowed_listen_processes;
        self.allowed_listen_processes.iter().filter(|p| !default.contains(p)).cloned().collect()
    }

    /// Stop trusting a program's listening ports that the user trusted. A program trusted by
    /// default stays trusted.
    pub fn untrust_process(&mut self, name: &str) -> bool {
        if !self.trusted_by_you().iter().any(|p| p == name) {
            return false;
        }
        self.allowed_listen_processes.retain(|p| p != name);
        true
    }

    /// Show everything the user hid again: rules, single findings, approvals and trusted programs.
    /// The defaults stay.
    pub fn show_everything_again(&mut self) {
        self.ignore_rules.clear();
        self.ignore_findings.clear();
        self.approved_findings.clear();
        for name in self.trusted_by_you() {
            self.untrust_process(&name);
        }
    }

    /// Approve a finding as it is now: its subjects and its severity. It is shown again when it
    /// gains a subject or becomes more severe.
    pub fn approve(&mut self, f: &crate::finding::Finding) {
        if f.cannot_be_approved() || !can_be_hidden(&f.rule) {
            return;
        }
        // an entry by key would keep hiding whatever the finding contains later
        let keys = Config::finding_keys(f);
        self.ignore_findings.retain(|k| !keys.contains(k));
        let marks: Vec<String> = f.subjects.iter().map(|s| approval_mark(s)).collect();
        // approvals this one replaces: the same subjects, approved at no higher severity
        self.approved_findings.retain_mut(|a| {
            let replaced = a.rule == f.rule && a.severity.is_none_or(|s| s < f.severity);
            if !replaced {
                return true;
            }
            if f.subjects.is_empty() {
                return !(a.title == f.title && a.subjects.is_empty());
            }
            let had = !a.subjects.is_empty();
            a.subjects.retain(|s| !marks.contains(s) && !f.subjects.contains(s));
            !had || !a.subjects.is_empty()
        });
        let at = self
            .approved_findings
            .iter()
            .position(|a| {
                a.rule == f.rule
                    && a.title == f.title
                    && a.severity == Some(f.severity)
                    && a.subjects.is_empty() == f.subjects.is_empty()
            })
            .unwrap_or_else(|| {
                self.approved_findings.push(Approval {
                    rule: f.rule.clone(),
                    title: f.title.clone(),
                    severity: Some(f.severity),
                    subjects: Vec::new(),
                });
                self.approved_findings.len() - 1
            });
        let entry = &mut self.approved_findings[at];
        // previously approved subjects stay approved, in case they come back
        entry.subjects.extend(marks);
        entry.subjects.sort();
        entry.subjects.dedup();
    }
}
