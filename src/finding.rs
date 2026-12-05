//! The common finding structure that every module produces.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Severity. The order is Info < Low < Medium < High < Critical,
/// so `sort` + `rev` puts Critical first. Info is ordinary activity worth knowing about: it
/// never changes the verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    /// From most to least severe.
    pub const ALL_DESC: [Severity; 5] =
        [Severity::Critical, Severity::High, Severity::Medium, Severity::Low, Severity::Info];

    pub fn as_str(&self) -> &'static str {
        match self {
            Severity::Info => "INFO",
            Severity::Low => "LOW",
            Severity::Medium => "MEDIUM",
            Severity::High => "HIGH",
            Severity::Critical => "CRITICAL",
        }
    }

    /// Label for the terminal and the window.
    pub fn label(&self) -> &'static str {
        match self {
            Severity::Info => "Info",
            Severity::Low => "Low",
            Severity::Medium => "Medium",
            Severity::High => "High",
            Severity::Critical => "Critical",
        }
    }

    /// ANSI colour code for terminal output.
    pub fn ansi(&self) -> &'static str {
        match self {
            Severity::Info => "\x1b[37m",
            Severity::Low => "\x1b[36m",
            Severity::Medium => "\x1b[33m",
            Severity::High => "\x1b[31m",
            Severity::Critical => "\x1b[1;37;41m",
        }
    }

    /// Raise one step (Critical stays).
    pub fn bump(self) -> Severity {
        match self {
            Severity::Info => Severity::Low,
            Severity::Low => Severity::Medium,
            Severity::Medium => Severity::High,
            Severity::High | Severity::Critical => Severity::Critical,
        }
    }
}

impl fmt::Display for Severity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Severity {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_lowercase().as_str() {
            "info" | "i" => Ok(Severity::Info),
            "low" | "l" => Ok(Severity::Low),
            "medium" | "med" | "m" => Ok(Severity::Medium),
            "high" | "h" => Ok(Severity::High),
            "critical" | "crit" | "c" => Ok(Severity::Critical),
            other => Err(format!("unknown severity '{other}' (use info, low, medium, high or critical)")),
        }
    }
}

/// A finding from a module.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    pub severity: Severity,
    /// The module that found it (net_proc, proc_audit, fs_perms, persistence, baseline, external:debsums ...).
    pub module: String,
    /// Stable rule id, e.g. `NET-REVSHELL`. Used by tests and whitelists.
    #[serde(default)]
    pub rule: String,
    pub title: String,
    /// Raw evidence: paths, command lines, file lines.
    pub evidence: String,
    /// Explanation of why it is suspicious.
    pub description: String,
    /// Concrete commands for manual verification.
    #[serde(default)]
    pub verify: Vec<crate::verify::Line>,
    /// About a user's own files (autostart, shell files, settings): something to review,
    /// not a change to the system.
    #[serde(default)]
    pub user_level: bool,
    /// What the finding is about, when its title does not say it all: paths, host names,
    /// command lines, libraries, keys. Stable between scans (no process numbers or times).
    /// A subject that was not there before is news, and shows an approved finding again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    /// The subjects of a finding you approved that were not there when you did.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_since_approval: Vec<String>,
    /// The lower severity you approved it as, when it has grown more serious since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_as: Option<Severity>,
    /// You approved it, but it rests on what a process says about itself, so it is listed as
    /// Low instead of hidden: how serious it is without the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowered_from: Option<Severity>,
    /// The title of the Critical finding that builds on this one: it is listed under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_of: Option<String>,
}

/// Marks a subject that does not tell one thing from another: a program that has already ended,
/// what came through a pipe, a file that could not be read. Such a subject cannot be approved,
/// its finding is never hidden by an approval and counts as new every night.
pub const UNKNOWN: &str = "(cannot be identified)";

/// What a subject holds when it says too little to approve (see [`UNKNOWN`]).
const UNIDENTIFIED: [&str; 4] =
    [UNKNOWN, "(content not checked)", "(file not found)", "(changed after the process started)"];

/// Is this a subject that cannot be approved?
pub fn is_unidentified(subject: &str) -> bool {
    UNIDENTIFIED.iter().any(|mark| subject.contains(mark))
}

/// A subject longer than this is cut, and told apart by a fingerprint of all of it.
const SUBJECT_CHARS: usize = 400;

/// More subjects than this are summed up in one, which changes when any of the rest does.
const SUBJECTS: usize = 2000;

/// A short fingerprint of a text.
pub fn fingerprint(text: &str) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(text.as_bytes()).iter().take(16).map(|b| format!("{b:02x}")).collect()
}

/// An AppImage's folder in /tmp gets a new name at every start.
fn steady(subject: &str) -> String {
    let mut out = String::with_capacity(subject.len());
    let mut rest = subject;
    while let Some(at) = rest.find("/.mount_") {
        let end = at + "/.mount_".len();
        out.push_str(&rest[..end]);
        out.push('*');
        rest = rest[end..].trim_start_matches(|c: char| c.is_ascii_alphanumeric());
    }
    out.push_str(rest);
    out
}

impl Finding {
    pub fn new(severity: Severity, module: &str, rule: &str, title: impl Into<String>) -> Self {
        Finding {
            severity,
            module: module.to_string(),
            rule: rule.to_string(),
            title: title.into(),
            evidence: String::new(),
            description: String::new(),
            verify: Vec::new(),
            user_level: false,
            subjects: Vec::new(),
            new_since_approval: Vec::new(),
            approved_as: None,
            lowered_from: None,
            part_of: None,
        }
    }

    /// Add things the finding is about. Give all of them, also those its evidence leaves out.
    pub fn about<I, S>(mut self, subjects: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.add_subjects(subjects);
        self
    }

    /// [`Finding::about`] for a finding that is already made.
    pub fn add_subjects<I, S>(&mut self, subjects: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let new = subjects.into_iter().map(|s| steady(s.as_ref().trim())).filter(|s| !s.is_empty());
        self.subjects.extend(new);
    }

    /// Put the subjects in order, each once, none too long and not too many.
    fn tidy_subjects(&mut self) {
        for subject in &mut self.subjects {
            if subject.chars().count() > SUBJECT_CHARS {
                let print = fingerprint(subject);
                let start: String = subject.chars().take(SUBJECT_CHARS - 80).collect();
                // that it rests on the process's own word, or cannot be identified, must survive
                // the cut
                let claim = crate::procinfo::CLAIM;
                let mut mark = if subject.contains(claim) && !start.contains(claim) {
                    format!(" {claim}: cut]")
                } else {
                    String::new()
                };
                if is_unidentified(subject) && !is_unidentified(&start) {
                    mark.push_str(&format!(" {UNKNOWN}"));
                }
                *subject = format!("{start}…{mark} ({print})");
            }
        }
        self.subjects.sort();
        self.subjects.dedup();
        if self.subjects.len() > SUBJECTS {
            let rest = self.subjects.split_off(SUBJECTS - 1);
            let unknown = if rest.iter().any(|s| is_unidentified(s)) { format!(" {UNKNOWN}") } else { String::new() };
            self.subjects.push(format!("{} more ({}){unknown}", rest.len(), fingerprint(&rest.join("\n"))));
        }
    }

    /// Does it rest on what a process says about itself, such as its command line? Anyone who
    /// runs a program can say anything there.
    pub fn rests_on_claim(&self) -> bool {
        self.subjects.iter().any(|subject| subject.contains(crate::procinfo::CLAIM))
    }

    /// Is something it is about impossible to tell from other things? Then no approval hides it
    /// (see [`UNKNOWN`]).
    pub fn cannot_be_approved(&self) -> bool {
        self.subjects.iter().any(|subject| is_unidentified(subject))
    }

    /// "now High, approved as Medium" and "1 new since you approved it", for an approved
    /// finding that has grown more serious or gained something; or why an approved one is
    /// still listed.
    pub fn approval_mark(&self) -> Option<String> {
        if let Some(was) = self.lowered_from {
            return Some(format!("approved; rests on what the process says about itself (otherwise {})", was.label()));
        }
        let raised = self.approved_as.map(|was| format!("now {}, approved as {}", self.severity.label(), was.label()));
        let new = (!self.new_since_approval.is_empty())
            .then(|| format!("{} new since you approved it", self.new_since_approval.len()));
        let marks: Vec<String> = raised.into_iter().chain(new).collect();
        (!marks.is_empty()).then(|| marks.join(" · "))
    }

    pub fn evidence(mut self, e: impl Into<String>) -> Self {
        self.evidence = e.into();
        self
    }

    pub fn description(mut self, d: impl Into<String>) -> Self {
        self.description = d.into();
        self
    }

    /// A command to check it by hand: a [`crate::verify::Verify`] (values from the system
    /// always quoted) or fixed text.
    pub fn verify(mut self, cmd: impl Into<crate::verify::Line>) -> Self {
        self.verify.push(cmd.into());
        self
    }

    /// Write out the control and direction characters that names from the system may carry,
    /// before the finding is shown or copied.
    pub fn make_visible(&mut self) {
        self.title = crate::display::line(&self.title);
        self.evidence = crate::display::text(&self.evidence);
        self.description = crate::display::text(&self.description);
        for command in &mut self.verify {
            command.make_visible();
        }
        for subject in self.subjects.iter_mut().chain(&mut self.new_since_approval) {
            *subject = crate::display::line(subject);
        }
        if let Some(parent) = &mut self.part_of {
            *parent = crate::display::line(parent);
        }
        self.tidy_subjects();
    }

    pub fn verify_all<I, S>(mut self, cmds: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<crate::verify::Line>,
    {
        self.verify.extend(cmds.into_iter().map(Into::into));
        self
    }
}

/// Commands that only work (or only show everything) as root.
const ROOT_COMMANDS: [&str; 24] = [
    "ss -w",
    "lynis",
    "sshd ",
    "visudo",
    "passwd ",
    "dmesg",
    "debsums",
    "unhide",
    "cat /proc/",
    "ls -l /proc/",
    "sha256sum /proc/",
    "cp /proc/",
    "find /proc/",
    "ss -tulp",
    "ss -tunap",
    "crontab -l -u",
    "cat /var/spool",
    "cat /root",
    "ssh-keygen -lf /root",
    "stat /root",
    "grep suggestion /var/log/lynis-report.dat",
    "grep -c warning /var/log/lynis",
    "cat /var/log/lynis",
    "ls -l /var/spool/cron",
];

fn sudo_segment(seg: &str) -> String {
    let t = seg.trim_start();
    let lead = &seg[..seg.len() - t.len()];
    if ROOT_COMMANDS.iter().any(|p| t.starts_with(p)) {
        format!("{lead}sudo {t}")
    } else {
        seg.to_string()
    }
}

/// Put `sudo` in front of the commands that need root, so a copied command just works:
/// `lynis show details X` becomes `sudo lynis show details X`. Commands chained with
/// `;` or `&&` are handled one by one; a command that already uses sudo is left alone.
pub fn sudoize(cmd: &str) -> String {
    if cmd.contains("sudo") {
        return cmd.to_string();
    }
    let mut out = String::new();
    let mut rest = cmd;
    loop {
        let next = [("; ", rest.find("; ")), (" && ", rest.find(" && "))]
            .into_iter()
            .filter_map(|(sep, i)| i.map(|i| (i, sep)))
            .min();
        match next {
            Some((i, sep)) => {
                out.push_str(&sudo_segment(&rest[..i]));
                out.push_str(sep);
                rest = &rest[i + sep.len()..];
            }
            None => {
                out.push_str(&sudo_segment(rest));
                break;
            }
        }
    }
    out
}

/// Sort: most severe first, then module and title for a stable order.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
}
