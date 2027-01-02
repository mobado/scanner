//! The detection modules and the types they share.

pub mod auth_logs;
pub mod bootchain;
pub mod browsers;
pub mod common;
pub mod correlate;
pub mod debianfs;
pub mod desktop_file;
pub mod desktop_session;
pub mod filemarks;
pub mod firewall;
pub mod fs_perms;
pub mod hardware;
pub mod homefiles;
pub mod homeindex;
pub mod integrity;
pub mod journal;
pub mod kernel;
pub mod kernelstate;
pub mod long_text;
pub mod net_group;
pub mod net_proc;
pub mod netlocal;
pub mod netwatch;
pub mod persistence;
pub mod proc_audit;
pub mod procrights;
pub mod procwatch;
pub mod sandboxes;
pub mod secrets;
pub mod services;
mod substitution;
pub mod tunnels;
pub mod updates;
pub mod wallet;
pub mod webcode;

use crate::finding::Finding;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub use crate::scanctx::ScanCtx;

/// Data collected besides findings, needed for baselines and the window.
///
/// Kept flat because the report's JSON and the baseline file use the same names. Each module owns
/// the fields it fills; a new field is for data a baseline compares or the window shows, and is
/// `None` (not empty) when its module did not run or could not read it. See "`Inventory` and the
/// baseline" in docs/module-map.md.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub connections: Vec<net_proc::Connection>,
    pub suid: Vec<fs_perms::SuidEntry>,
    /// Path -> SHA-256 of files that control persistence (cron, systemd, ssh, pam...).
    pub persistence_files: BTreeMap<String, String>,
    /// Why each of those files is recorded: `path` (for where it is), `environment-file` or
    /// `include`, several if several checks lead to it. A baseline made before every one of a
    /// file's reasons was recorded treats it as new to it, not as new on the computer (see
    /// `baseline::newly_watched`).
    #[serde(default)]
    pub record_reasons: BTreeMap<String, std::collections::BTreeSet<String>>,
    pub units: Vec<persistence::UnitSummary>,
    /// Accounts with their privileged groups (compared with the baseline).
    #[serde(default)]
    pub accounts: Vec<persistence::extra::AccountEntry>,
    /// Secure Boot, lockdown and the firmware's boot entries (compared with the baseline).
    #[serde(default)]
    pub boot: BTreeMap<String, String>,
    /// Signs of a graphical desktop (empty on a server); `None` when desktop_session did not run.
    #[serde(default)]
    pub desktop: Option<Vec<String>>,
    /// Accepted SSH keys ("file key-type fingerprint comment"); `None` when persistence did not run.
    #[serde(default)]
    pub ssh_keys: Option<Vec<String>>,
    /// Paired Bluetooth devices; `None` when they could not be read.
    #[serde(default)]
    pub bluetooth: Option<Vec<String>>,
    /// Enabled browser add-ons ("profile: id name"); `None` when not read.
    #[serde(default)]
    pub addons: Option<Vec<String>>,
    /// Editor extensions ("folder: id"); `None` when persistence did not run.
    #[serde(default)]
    pub editor_plugins: Option<Vec<String>>,
    /// The files that have capabilities: path -> the capabilities, comma separated; `None` when
    /// fs_perms did not run (compared with the baseline).
    #[serde(default)]
    pub capabilities: Option<BTreeMap<String, String>>,
    /// Programs in home folders, their download folders and `~/.local/bin`: path -> description and
    /// SHA-256; `None` when fs_perms did not run.
    #[serde(default)]
    pub home_programs: Option<BTreeMap<String, String>>,
    /// The links that enable units (`*.wants`, `*.requires`, `*.upholds`): link -> target; `None`
    /// when persistence did not run.
    #[serde(default)]
    pub enabled_units: Option<BTreeMap<String, String>>,
    /// The contents of `/usr/local/bin` and `/usr/local/sbin`: path -> description; `None` when
    /// persistence did not run.
    #[serde(default)]
    pub local_programs: Option<BTreeMap<String, String>>,
    /// Enabled add-ons of the desktop shells installed by users ("home: kind id").
    #[serde(default)]
    pub shell_addons: Option<Vec<String>>,
    /// Names of packages no software source offers; `None` when they could not be compared.
    #[serde(default)]
    pub local_packages: Option<Vec<String>>,
    /// Every installed package as "name version"; `None` when dpkg's list was not read.
    #[serde(default)]
    pub installed_packages: Option<Vec<String>>,
    /// A fingerprint of dpkg's checksums and scripts for each installed package.
    #[serde(default)]
    pub package_sums: Option<BTreeMap<String, String>>,
    /// Loaded firewall rules that accept traffic, without counters; `None` when they were not read.
    #[serde(default)]
    pub firewall_rules: Option<Vec<String>>,
    /// Of those, the rules that are in ufw's own `before.rules` and `before6.rules`, which dpkg
    /// checks against the package (both unchanged); `None` when they are not.
    #[serde(default)]
    pub firewall_packaged: Option<Vec<String>>,
    /// USB keyboards and Thunderbolt devices; `None` when the machine's buses were not read.
    #[serde(default)]
    pub peripherals: Option<Vec<String>>,
    pub process_count: usize,
    pub fs_files_scanned: u64,
    /// The mount points of FUSE file systems that were not read (a user's, or one mounted by root):
    /// what the baseline holds below them is not reported as gone (see `baseline::compare_with`).
    #[serde(default, skip_serializing_if = "std::collections::BTreeSet::is_empty")]
    pub left_alone: std::collections::BTreeSet<String>,
}

/// Collects the findings and notes of the modules.
#[derive(Debug, Clone, Default)]
pub struct Collector {
    pub findings: Vec<Finding>,
    /// What was skipped or could not be read.
    pub notes: Vec<String>,
    /// What a check could not look at (also in the notes): the module's outcome is then `limited`.
    pub gaps: Vec<String>,
    /// The gaps (as they were said) that concern nothing the automatic baseline records.
    pub outside_baseline: Vec<String>,
    pub inventory: Inventory,
    /// Programs that several findings point to, with what belongs to each.
    pub linked: Vec<correlate::Linked>,
}

impl Collector {
    /// What the scan's watchdog keeps after each module: everything but the inventory, which is
    /// only for the baseline and the window's lists, and is the largest part (no baseline is made
    /// from a scan the watchdog ends).
    pub fn without_inventory(&self) -> Collector {
        Collector {
            findings: self.findings.clone(),
            notes: self.notes.clone(),
            gaps: self.gaps.clone(),
            outside_baseline: self.outside_baseline.clone(),
            inventory: Inventory::default(),
            linked: self.linked.clone(),
        }
    }
}

impl crate::notes::Notes for Collector {
    fn note(&mut self, text: String) {
        Collector::note(self, text);
    }
    fn gap(&mut self, text: String) {
        Collector::gap(self, text);
    }
    fn add_findings(&mut self, findings: Vec<Finding>) {
        self.findings.extend(findings);
    }
}

impl Collector {
    /// Add a finding. In debug builds (every test), one above the level its rule is registered
    /// for in docs/CHECKS.md stops right here, where it was made (see [`crate::rules`]).
    pub fn push(&mut self, f: Finding) {
        debug_assert!(crate::rules::within(&f.rule, f.severity), "{}", crate::rules::beyond([&f]).join(""));
        self.findings.push(f);
    }

    pub fn note(&mut self, s: impl Into<String>) {
        self.notes.push(s.into());
    }

    /// A note about something a check could not look at: it is told like any note, and the module
    /// that made it is `limited` (not `complete`). Use [`Self::note`] for anything else.
    pub fn gap_outside_baseline(&mut self, s: impl Into<String>) {
        let s = s.into();
        self.outside_baseline.push(s.clone());
        self.gap(s);
    }

    pub fn gap(&mut self, s: impl Into<String>) {
        let s = s.into();
        self.gaps.push(s.clone());
        self.notes.push(s);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum ModuleId {
    NetProc,
    ProcAudit,
    FsPerms,
    Persistence,
    DesktopSession,
    Updates,
    AuthLogs,
    Kernel,
    Services,
    Integrity,
}

impl ModuleId {
    pub const ALL: [ModuleId; 10] = [
        ModuleId::NetProc,
        ModuleId::ProcAudit,
        ModuleId::FsPerms,
        ModuleId::Persistence,
        ModuleId::DesktopSession,
        ModuleId::Kernel,
        ModuleId::Services,
        ModuleId::AuthLogs,
        ModuleId::Integrity,
        ModuleId::Updates,
    ];
    /// The modules a baseline needs (the updates check reports nothing about changes).
    pub const CORE: [ModuleId; 5] =
        [ModuleId::NetProc, ModuleId::ProcAudit, ModuleId::FsPerms, ModuleId::Persistence, ModuleId::DesktopSession];

    pub fn id(&self) -> &'static str {
        match self {
            ModuleId::NetProc => "net_proc",
            ModuleId::ProcAudit => "proc_audit",
            ModuleId::FsPerms => "fs_perms",
            ModuleId::Persistence => "persistence",
            ModuleId::DesktopSession => "desktop_session",
            ModuleId::Updates => "updates",
            ModuleId::AuthLogs => "auth_logs",
            ModuleId::Kernel => "kernel",
            ModuleId::Services => "services",
            ModuleId::Integrity => "integrity",
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            ModuleId::NetProc => "Network and hidden processes",
            ModuleId::ProcAudit => "Processes and run paths",
            ModuleId::FsPerms => "File permissions and SUID/SGID",
            ModuleId::Persistence => "Persistence (systemd, cron, SSH, PAM)",
            ModuleId::DesktopSession => "Desktop session (autostart, KDE, GNOME, XFCE)",
            ModuleId::Updates => "Pending updates",
            ModuleId::AuthLogs => "Login attempts",
            ModuleId::Kernel => "Kernel and modules",
            ModuleId::Services => "Web files and containers",
            ModuleId::Integrity => "Logs and clock",
        }
    }

    pub fn describe(&self) -> &'static str {
        match self {
            ModuleId::NetProc => "Reverse/bind shells, unknown ports, hidden PIDs, disguised names",
            ModuleId::ProcAudit => "Programs from /tmp or /dev/shm, deleted binaries, LD_PRELOAD",
            ModuleId::FsPerms => "Walks local file systems (takes the longest)",
            ModuleId::Persistence => "Services, scheduled jobs, keys and login",
            ModuleId::DesktopSession => "What starts with the desktop, keyboard readers; little of it on servers",
            ModuleId::Updates => "Security updates and reboot needed (apt simulation, installs nothing)",
            ModuleId::AuthLogs => "Wrong passwords, unknown users, break-ins in the system logs",
            ModuleId::Kernel => "Hidden or unknown modules, dangerous kernel settings",
            ModuleId::Services => "Web shells, privileged containers, Docker access",
            ModuleId::Integrity => "Cleared or damaged logs, journal check, clock",
        }
    }
}

impl std::str::FromStr for ModuleId {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ModuleId::ALL
            .iter()
            .find(|m| m.id().eq_ignore_ascii_case(s.trim()))
            .copied()
            .ok_or_else(|| format!("unknown module '{s}' (net_proc, proc_audit, fs_perms, persistence, desktop_session, updates, auth_logs, kernel, services, integrity)"))
    }
}
