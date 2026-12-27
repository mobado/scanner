//! The finding type that every module produces.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;

/// Severity, ordered Info < Low < Medium < High < Critical, so `sort` then `rev` puts Critical
/// first. Info is ordinary activity worth knowing about; it never changes the verdict.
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

    /// One level higher (Critical stays Critical).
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
    /// The module that reported it (net_proc, proc_audit, fs_perms, persistence, external:debsums...).
    pub module: String,
    /// Stable rule id, such as `NET-REVSHELL`, used by tests and the whitelist.
    #[serde(default)]
    pub rule: String,
    pub title: String,
    /// Raw evidence: paths, command lines, lines from files.
    pub evidence: String,
    /// Why it is suspicious.
    pub description: String,
    /// Commands to verify it by hand.
    #[serde(default)]
    pub verify: Vec<crate::verify::Line>,
    /// About a user's own files (autostart, shell files, settings): something to review, not a
    /// change to the system.
    #[serde(default)]
    pub user_level: bool,
    /// What the finding is about, where the title does not say: paths, host names, command lines,
    /// libraries, keys. Stable between scans (no process ids or times). A subject that was not
    /// there before is new, and makes an approved finding show again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub subjects: Vec<String>,
    /// Subjects of an approved finding that were not there when it was approved.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub new_since_approval: Vec<String>,
    /// The lower severity it was approved at, when it has become more severe since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved_as: Option<Severity>,
    /// It was approved, but it depends on what a process says about itself, so it is listed as Low
    /// instead of hidden. Holds its severity without the approval.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lowered_from: Option<Severity>,
    /// Title of the Critical finding that builds on this one; this one is listed under it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_of: Option<String>,
    /// The file the finding is about, as a machine-readable value (set by the baseline comparison).
    /// Code that needs the file reads this, never the evidence text, which a file name can shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    /// The process the finding is about. Set where the finding is made: code that needs the process
    /// (the context lines, the sockets shown) reads this, never the evidence text, which a file name
    /// can shape ("/home/u/Downloads/PID 1 x/run.sh").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    /// Every file the finding is about, in full: the evidence lists only some of them. Not in the
    /// report.
    #[serde(skip)]
    pub files: Vec<String>,
    /// SHA-256 of the file as the nightly watch read it, for the two findings about a changed
    /// whitelist or baseline: what an acknowledgement has to name, so that it is bound to what was
    /// shown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// The program the finding is about, by its file name (`node`), set where the finding is made.
    /// What trusts a program, and what groups findings by program, reads this, never the title,
    /// which is only text to show (a program called `evil (sshd` made a title that read as `sshd`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program: Option<String>,
    /// The path of that program's file (`/usr/bin/node`), as the process runs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub program_path: Option<String>,
    /// A key that stays the same when the title is reworded, for hiding the finding by key
    /// (`Config::finding_keys`). Without one, the key is made of the rule and the title, as before.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<String>,
    /// What the code that decides on the finding afterwards needs, as values set where it is made
    /// (see [`Facts`]). Travels with it from a module's process and in the report.
    #[serde(default, skip_serializing_if = "Facts::is_empty")]
    pub facts: Facts,
}

/// Facts of a finding as values, set where the finding is made, for the code that decides on it
/// afterwards: the explanations by apt (`pkgverify`), the automatic baseline, debsums and the
/// grouping of ports. That code reads these, never the evidence or the title, which are text to
/// show and which a file, package or program name can shape. A report from before they were
/// recorded reads with none.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Facts {
    /// The package (`name` or `name:arch`, as dpkg's records name it).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<String>,
    /// Its versions now.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub versions: Vec<String>,
    /// A software source offers the package.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub offered: bool,
    /// Only the list of the package's files changed, nothing else of dpkg's records of it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub only_list: bool,
    /// The link that enables a unit, and where it leads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub link: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// A package's file the finding is about (debsums).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    /// The listening port, as `tcp/111`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub port: Option<String>,
    /// A kernel thread of the NFS client and an NFS mount explain a socket without an owner.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub kernel_thread: bool,
}

impl Facts {
    pub fn is_empty(&self) -> bool {
        *self == Facts::default()
    }
}

/// Marks a subject that cannot identify what it refers to: a process that has already exited,
/// data from a pipe, a file that could not be read. Such a subject cannot be approved; its finding
/// is never hidden by an approval and counts as new every night.
pub const UNKNOWN: &str = "(cannot be identified)";

/// Subject texts that identify too little to approve (see [`UNKNOWN`]).
const UNIDENTIFIED: [&str; 4] =
    [UNKNOWN, "(content not checked)", "(file not found)", "(changed after the process started)"];

/// Is this a subject that cannot be approved?
pub fn is_unidentified(subject: &str) -> bool {
    UNIDENTIFIED.iter().any(|mark| subject.contains(mark))
}

/// Subjects longer than this are cut, and kept distinct by a fingerprint of the whole text.
const SUBJECT_CHARS: usize = 400;

/// More subjects than this are summarised in one, which changes when any of the others does. The
/// helper takes an approval of as many (`helper::MOST_SUBJECTS`).
pub const SUBJECTS: usize = 2000;

/// A short fingerprint of a text (it lives with the other text helpers).
pub use crate::display::fingerprint;

/// An AppImage's mount folder in /tmp gets a new name at every start; use a stable one.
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
            path: None,
            pid: None,
            files: Vec::new(),
            sha256: None,
            program: None,
            program_path: None,
            key: None,
            facts: Facts::default(),
        }
    }

    /// Set the facts that code deciding on the finding reads (see [`Facts`]).
    pub fn facts(mut self, facts: Facts) -> Self {
        self.facts = facts;
        self
    }

    /// Set the process the finding is about.
    pub fn pid(mut self, pid: u32) -> Self {
        self.pid = Some(pid);
        self
    }

    /// Set every file the finding is about.
    pub fn files<I, S>(mut self, files: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.files = files.into_iter().map(|f| f.as_ref().to_string()).collect();
        self
    }

    /// Set the program the finding is about: its file name and the path of its file.
    pub fn program(mut self, name: impl Into<String>, path: Option<&str>) -> Self {
        self.program = Some(name.into());
        self.program_path = path.map(str::to_string);
        self
    }

    /// Set the key that hides the finding, one that does not change with the wording of the title.
    pub fn key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }

    /// Set the hash of the file the finding showed.
    pub fn sha256(mut self, sha256: impl Into<String>) -> Self {
        self.sha256 = Some(sha256.into());
        self
    }

    /// Set the file the finding is about.
    pub fn path(mut self, path: impl AsRef<str>) -> Self {
        self.path = Some(path.as_ref().to_string());
        self
    }

    /// Add subjects. Give all of them, including those the evidence leaves out.
    pub fn about<I, S>(mut self, subjects: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        self.add_subjects(subjects);
        self
    }

    /// [`Finding::about`] for an existing finding.
    pub fn add_subjects<I, S>(&mut self, subjects: I)
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let new = subjects.into_iter().map(|s| steady(s.as_ref().trim())).filter(|s| !s.is_empty());
        self.subjects.extend(new);
    }

    /// Sort and deduplicate the subjects, and limit their length and number.
    fn tidy_subjects(&mut self) {
        for subject in &mut self.subjects {
            if subject.chars().count() > SUBJECT_CHARS {
                // of what may be shown of it, never of a secret in it
                let print = fingerprint(&crate::redact::text(subject));
                let start: String = subject.chars().take(SUBJECT_CHARS - 80).collect();
                // the marks for "rests on the process's own word" and "cannot be identified"
                // must survive the cut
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

    /// Does it depend on what a process says about itself, such as its command line? Anyone who
    /// starts a program can put anything there.
    pub fn rests_on_claim(&self) -> bool {
        self.subjects.iter().any(|subject| subject.contains(crate::procinfo::CLAIM))
    }

    /// Does it have a subject that cannot be identified? Then no approval hides it (see [`UNKNOWN`]).
    pub fn cannot_be_approved(&self) -> bool {
        self.subjects.iter().any(|subject| is_unidentified(subject))
    }

    /// "now High, approved as Medium" and "1 new since you approved it", for an approved finding
    /// that has become more severe or has new subjects; or why an approved finding is still listed.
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

    /// Add a command to verify it by hand: a [`crate::verify::Verify`] (values from the system are
    /// always quoted) or fixed text.
    pub fn verify(mut self, cmd: impl Into<crate::verify::Line>) -> Self {
        self.verify.push(cmd.into());
        self
    }

    /// Escape the control and text-direction characters that names from the system may contain,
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

    /// Hide the secret values in what the finding shows (see [`crate::redact`]): its title, evidence,
    /// description, subjects and the values in its commands to verify it, which stay commands that
    /// read as they were built. `spaced` are the secrets with spaces of the processes' command lines
    /// ([`crate::redact::Known`]).
    pub fn hide_secrets(&mut self, spaced: &crate::redact::Known) {
        self.hide_secrets_with(&|text: &mut String| {
            spaced.hide(text);
            crate::redact::hide(text);
        });
    }

    /// [`Self::hide_secrets`] with `hide` doing the hiding of each text.
    pub fn hide_secrets_with(&mut self, hide: &dyn Fn(&mut String)) {
        hide(&mut self.title);
        hide(&mut self.evidence);
        hide(&mut self.description);
        self.subjects.iter_mut().for_each(hide);
        for command in &mut self.verify {
            command.change_values(&hide);
        }
        let facts = &mut self.facts;
        facts.link.iter_mut().chain(&mut facts.target).chain(&mut facts.file).for_each(hide);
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

/// Sort: most severe first, then by module and title for a stable order.
pub fn sort_findings(findings: &mut [Finding]) {
    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.module.cmp(&b.module))
            .then_with(|| a.title.cmp(&b.title))
            .then_with(|| a.evidence.cmp(&b.evidence))
    });
}
