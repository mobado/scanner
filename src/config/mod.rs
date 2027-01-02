//! The whitelist (TOML or JSON), with defaults for Debian 13.
//!
//! `scanner --print-config > /etc/scanner/whitelist.toml` writes the defaults as a starting
//! point; load the file with `--config /etc/scanner/whitelist.toml`.

use crate::error::ScanError;
use crate::finding::Severity;
// which rules the whitelist may hide is decided by the rule registry
use crate::rules::can_be_hidden;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// The format of this file (see [`FORMAT_VERSION`]). Missing means the
    /// first; a file of a newer format than the scanner knows is not used.
    pub format_version: u32,
    /// Add default entries that newer versions bring (see `config_update`). Set to false to use
    /// exactly the lists in this file.
    pub add_new_defaults: bool,
    /// Expected listening ports, such as "tcp/22", "udp/68" or a range "udp/1714-1764".
    pub allowed_listen_ports: Vec<String>,
    /// Programs (file name) whose listening ports are trusted, as long as the program is installed
    /// under /usr (a copy elsewhere with the same name is still reported).
    pub allowed_listen_processes: Vec<String>,
    /// Also report listening ports bound only to loopback (127.0.0.1/::1).
    pub report_loopback_listeners: bool,
    /// Remote ports often used by backdoors and reverse shells.
    pub suspicious_remote_ports: Vec<u16>,
    /// Directories where executables do not belong.
    pub temp_dirs: Vec<String>,
    /// Shells and network tools that are suspicious when they hold network sockets.
    pub shell_names: Vec<String>,
    pub script_interpreters: Vec<String>,
    /// Known malware names (e.g. crypto miners).
    pub known_malware_names: Vec<String>,
    /// Programs that legitimately rewrite their argv[0] (such as "sshd: user@pts/0").
    pub allowed_argv0_mismatch: Vec<String>,
    /// Known kernel thread name prefixes.
    pub kernel_thread_prefixes: Vec<String>,
    /// Known SUID/SGID files (full path; '*' matches one path segment).
    pub allowed_suid: Vec<String>,
    /// Where the file system walk starts.
    pub fs_roots: Vec<String>,
    /// Paths that are never walked (virtual file systems, snapshots etc.).
    pub fs_exclude_paths: Vec<String>,
    /// Known locally created systemd units (file name, e.g. "myapp.service").
    pub allowed_systemd_units: Vec<String>,
    /// Known cron files (file names in /etc/cron.d and /etc/cron.*), or "crontabs/<user>".
    pub allowed_cron_files: Vec<String>,
    /// Known SSH key comments. An empty list reports every key as information.
    pub allowed_ssh_key_comments: Vec<String>,
    /// Known PAM modules (without .so).
    pub allowed_pam_modules: Vec<String>,
    /// Known harmless LD_PRELOAD libraries (part of the path), such as Firefox's sandbox and Flatpak.
    pub allowed_ld_preload: Vec<String>,
    /// Programs that may have file capabilities (full path; '*' matches one path segment).
    pub allowed_capability_files: Vec<String>,
    /// Software source hosts that are not reported ("*.debian.org" covers every mirror).
    pub trusted_apt_hosts: Vec<String>,
    /// Report processes whose average CPU use since they started is at least this (0 = off):
    /// programs outside the system folders after 10 minutes, installed ones after
    /// `high_cpu_minutes`.
    pub high_cpu_percent: u32,
    pub high_cpu_minutes: u32,
    /// Installed programs that are busy by nature (browsers, compilers, players, indexers).
    pub cpu_heavy_programs: Vec<String>,
    /// Names of the download folder inside a home folder.
    pub download_dirs: Vec<String>,
    /// Programs that tunnel traffic past the firewall.
    pub tunnel_programs: Vec<String>,
    /// Programs that let someone elsewhere see or control the screen.
    pub remote_desktop_programs: Vec<String>,
    /// Remote ports used by ordinary outgoing connections (others are listed per program).
    pub common_remote_ports: Vec<u16>,
    /// Public DNS servers that are expected in /etc/resolv.conf.
    pub trusted_resolvers: Vec<String>,
    /// Module name prefixes that may be built outside the kernel (drivers).
    pub allowed_out_of_tree_modules: Vec<String>,
    /// Names of known kernel rootkits.
    pub known_rootkit_modules: Vec<String>,
    /// Folders searched for web shells.
    pub web_roots: Vec<String>,
    /// Time limit in seconds for verifying the journal in a full scan (0 = never).
    pub journal_verify_secs: u64,
    /// Time limit in seconds for one module of a scan ([`MODULE_TIME_RANGE`]; 600 = ten minutes).
    pub module_time_limit_secs: u64,
    /// Seconds a full scan watches for programs asking the password wallet (0 = never).
    pub wallet_watch_secs: u64,
    /// How many days back the log checks look (28 = four weeks).
    pub log_days: u32,
    /// Failed logins from one address (or for one user) that raise a finding to Medium.
    pub login_fail_threshold: usize,
    /// Timeout in seconds for external tools.
    pub external_tool_timeout_secs: u64,
    /// Hide every finding of these rule ids.
    pub ignore_rules: Vec<String>,
    /// Hide findings whose evidence contains any of these strings.
    pub ignore_evidence_containing: Vec<String>,
    /// Single findings hidden by key ("RULE|title"), whatever they contain later. The window uses
    /// this for findings without subjects; for the others it writes `approved_findings`.
    pub ignore_findings: Vec<String>,
    /// Findings approved with "Hide this finding", with their subjects at the time. A finding that
    /// gains a subject is shown again. (A list of tables, so it must come last in TOML.)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub approved_findings: Vec<Approval>,
}

/// What one whitelist hides that another did not, and the reverse: every entry of every list
/// (`ignore_rules: PERS-X`, `approved_findings: RULE · title`, `allowed_suid: /usr/bin/x`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WhitelistChanges {
    /// In `new` but not in `old`: hidden or allowed now.
    pub hidden_now: Vec<String>,
    /// In `old` but not in `new`: shown again.
    pub shown_again: Vec<String>,
    /// A setting that is not a list changed (`report_loopback_listeners: false -> true`).
    pub settings: Vec<String>,
}

impl WhitelistChanges {
    pub fn is_empty(&self) -> bool {
        self.hidden_now.is_empty() && self.shown_again.is_empty() && self.settings.is_empty()
    }
}

/// Compare two whitelists entry by entry.
pub fn whitelist_changes(old: &Config, new: &Config) -> WhitelistChanges {
    fn table(cfg: &Config) -> toml::Table {
        cfg.to_toml().ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default()
    }
    fn entry(key: &str, value: &toml::Value) -> String {
        match value {
            toml::Value::String(s) => format!("{key}: {s}"),
            toml::Value::Table(t) => {
                let get = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("");
                format!("{key}: {} · {}", get("rule"), get("title"))
            }
            other => format!("{key}: {other}"),
        }
    }
    let (old, new) = (table(old), table(new));
    let mut out = WhitelistChanges::default();
    let keys: std::collections::BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for key in keys {
        match (old.get(key), new.get(key)) {
            (Some(toml::Value::Array(_)) | None, Some(toml::Value::Array(_)) | None) => {
                let list = |v: Option<&toml::Value>| v.and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let (before, after) = (list(old.get(key)), list(new.get(key)));
                out.hidden_now.extend(after.iter().filter(|v| !before.contains(v)).map(|v| entry(key, v)));
                out.shown_again.extend(before.iter().filter(|v| !after.contains(v)).map(|v| entry(key, v)));
            }
            (before, after) if before != after => {
                let shown = |v: Option<&toml::Value>| v.map(|v| v.to_string()).unwrap_or_else(|| "(none)".into());
                out.settings.push(format!("{key}: {} → {}", shown(before), shown(after)));
            }
            _ => {}
        }
    }
    out
}

/// An approved finding.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Approval {
    pub rule: String,
    pub title: String,
    /// Severity when it was approved: the same subjects in a more severe finding are shown again.
    /// Without it (0.21.0 wrote none), they stay approved at any severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Its subjects at the time: fingerprints ("sha256:...", as the window writes them, so that the
    /// whitelist, which everyone can read, does not reveal what only root can read), or the
    /// subjects as a JSON report shows them.
    pub subjects: Vec<String>,
}

/// What the approvals leave of a finding they cover.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unapproved {
    /// Subjects never approved.
    pub new: Vec<String>,
    /// Approved before, but at this lower severity than it has now.
    pub approved_as: Option<Severity>,
}

impl Unapproved {
    /// Nothing is left: the finding is fully approved.
    pub fn nothing(&self) -> bool {
        self.new.is_empty() && self.approved_as.is_none()
    }
}

/// How the whitelist records a subject.
pub fn approval_mark(subject: &str) -> String {
    format!("sha256:{}", crate::finding::fingerprint(subject))
}

/// The largest whitelist, or record of offered defaults, read. A whitelist is a few hundred KB.
pub const MOST_BYTES: u64 = 4 * 1024 * 1024;

impl Config {
    /// Load from a file: `.json` as JSON, anything else as TOML. Missing fields get their default.
    /// A file larger than [`MOST_BYTES`] is refused.
    pub fn load(path: &Path) -> Result<Self, ScanError> {
        Self::load_checked(path).map(|(cfg, _)| cfg)
    }

    /// The top-level keys of a whitelist that this version does not know (a misspelt name, or one
    /// from a newer version): they are ignored, so what the person meant to set is not set.
    pub fn unknown_keys(text: &str, is_json: bool) -> Vec<String> {
        // a field that is left out when empty (`approved_findings`) is in the list only with an entry
        let all = Config { approved_findings: vec![Approval::default()], ..Config::default() };
        let known: std::collections::BTreeSet<String> = match serde_json::to_value(all) {
            Ok(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
            _ => return Vec::new(),
        };
        let found: Vec<String> = if is_json {
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
                _ => Vec::new(),
            }
        } else {
            toml::from_str::<toml::Table>(text).map(|table| table.keys().cloned().collect()).unwrap_or_default()
        };
        found.into_iter().filter(|key| !known.contains(key)).collect()
    }

    /// [`Self::load`], and the warnings about the file: one for each key it does not know.
    pub fn load_checked(path: &Path) -> Result<(Self, Vec<String>), ScanError> {
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(MOST_BYTES + 1).read_to_string(&mut text))
            .map_err(|e| ScanError::io(path, e))?;
        Self::from_text(path, &text)
    }

    /// [`Self::load_checked`] for a whitelist whose text has been read already (`path` says what
    /// it is, and whether it is JSON): the same checks and the same result, without reading the
    /// file again. The nightly run uses the text it hashed for the watch, so that the whitelist it
    /// judged is the whitelist it recorded.
    pub fn from_text(path: &Path, text: &str) -> Result<(Self, Vec<String>), ScanError> {
        if text.len() as u64 > MOST_BYTES {
            return Err(ScanError::Config(format!(
                "{} is larger than any whitelist ({} MB); it was not used",
                path.display(),
                MOST_BYTES >> 20
            )));
        }
        let is_json = path.extension().map(|e| e.eq_ignore_ascii_case("json")).unwrap_or(false);
        let warnings: Vec<String> = Self::unknown_keys(text, is_json)
            .into_iter()
            .map(|key| format!("unknown key '{key}' in {} is ignored", path.display()))
            .collect();
        let parsed: Result<Config, String> = if is_json {
            serde_json::from_str(text).map_err(|e| e.to_string())
        } else {
            toml::from_str(text).map_err(|e| e.to_string())
        };
        let mut cfg = parsed.map_err(|e| ScanError::Config(format!("{}: {e}", path.display())))?;
        if let Some(why) = cfg.too_new() {
            return Err(ScanError::Config(format!("{} was not used: {why}", path.display())));
        }
        // defaults added by a newer version apply even before the file is rewritten; with a record
        // that cannot be trusted, none are added (the file is used as it is)
        if let Ok(seen) = crate::config_update::read_record(path) {
            crate::config_update::merge(&mut cfg, &seen);
        }
        Ok((cfg, warnings))
    }

    pub fn to_toml(&self) -> Result<String, ScanError> {
        toml::to_string_pretty(self).map_err(|e| ScanError::Config(e.to_string()))
    }

    /// Is this loaded module allowed by `allowed_out_of_tree_modules`? An entry is the module's own
    /// name (`wl` allows `wl` and not `wlhelper`) or, with a `*`, a pattern (`nvidia_*`). Case and
    /// the difference between `-` and `_` do not matter.
    pub fn is_out_of_tree_module_allowed(&self, name: &str) -> bool {
        let norm = |t: &str| t.to_lowercase().replace('-', "_");
        let name = norm(name);
        self.allowed_out_of_tree_modules.iter().any(|entry| glob_match(&norm(entry), &name))
    }

    /// Is the module allowed only by the names the scanner comes with, and by none the person wrote?
    /// An intruder can read that list too, and name a module after one of them.
    pub fn is_module_allowed_by_default_only(&self, name: &str) -> bool {
        let mut own = self.clone();
        let built_in = Config::default().allowed_out_of_tree_modules;
        own.allowed_out_of_tree_modules.retain(|entry| !built_in.contains(entry));
        self.is_out_of_tree_module_allowed(name) && !own.is_out_of_tree_module_allowed(name)
    }

    /// An entry of `allowed_out_of_tree_modules` without a `*` that is the start of this module's
    /// name: from an older version such an entry allowed every module that starts with it.
    pub fn out_of_tree_entry_that_used_to_match(&self, name: &str) -> Option<&str> {
        let norm = |t: &str| t.to_lowercase().replace('-', "_");
        let name = norm(name);
        self.allowed_out_of_tree_modules
            .iter()
            .find(|e| !e.contains('*') && !e.is_empty() && name.starts_with(&norm(e)) && name != norm(e))
            .map(String::as_str)
    }

    /// Is the path in `allowed_suid`? '*' matches one path segment (not '/').
    pub fn is_suid_allowed(&self, path: &str) -> bool {
        self.allowed_suid.iter().any(|p| glob_match(p, path))
    }

    /// Is the path allowed only by the built-in entries of `allowed_suid` (the ones this version
    /// ships, exact paths and patterns alike), and by no entry the person added? A built-in entry
    /// excuses a file only when a package owns it and it is what the package ships; an entry of the
    /// person's own holds for the file it names, as it is.
    pub fn is_suid_allowed_by_builtin_only(&self, path: &str) -> bool {
        static BUILTIN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let builtin = BUILTIN.get_or_init(|| Config::default().allowed_suid);
        let mine = self.allowed_suid.iter().any(|p| !builtin.contains(p) && glob_match(p, path));
        self.is_suid_allowed(path) && !mine
    }

    /// Is the path allowed by an entry of `allowed_capability_files` that the person added (one the
    /// scanner does not ship)? Such an entry holds for the file as it is. The built-in entries hold
    /// only for the capabilities they expect, on a file its package ships.
    pub fn is_capability_allowed_by_person(&self, path: &str) -> bool {
        static BUILTIN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let builtin = BUILTIN.get_or_init(|| Config::default().allowed_capability_files);
        self.allowed_capability_files.iter().any(|p| !builtin.contains(p) && glob_match(p, path))
    }

    /// Is the path in `allowed_capability_files`?
    pub fn is_capability_allowed(&self, path: &str) -> bool {
        self.allowed_capability_files.iter().any(|p| glob_match(p, path))
    }

    /// How long one module of a scan may take: `module_time_limit_secs`, kept within
    /// [`MODULE_TIME_RANGE`] (neither none nor without end).
    pub fn module_time_limit(&self) -> std::time::Duration {
        let (low, high) = MODULE_TIME_RANGE;
        std::time::Duration::from_secs(self.module_time_limit_secs.clamp(low, high))
    }

    /// Is the path skipped by the file system walk? Supports '*' like `is_suid_allowed`.
    pub fn is_fs_excluded(&self, path: &str) -> bool {
        self.is_fs_excluded_besides(path, &[])
    }

    /// [`Self::is_fs_excluded`] by the entries other than `besides` (a whitelist written before
    /// 0.40.68 still has `/mnt` and `/media`, which are now walked on the root's file system).
    pub fn is_fs_excluded_besides(&self, path: &str, besides: &[&str]) -> bool {
        self.fs_exclude_paths.iter().filter(|x| !besides.contains(&x.as_str())).any(|x| {
            glob_match(x, path)
                || (!x.contains('*') && path.strip_prefix(x.as_str()).is_some_and(|rest| rest.starts_with('/')))
        })
    }

    pub fn is_listen_allowed(&self, proto: &str, port: u16) -> bool {
        self.listen_allowed(proto, port, true)
    }

    /// [`Self::is_listen_allowed`] for a listening program. The built-in ports of applications
    /// ([`BUILTIN_PORTS`]) hold only when the program belongs to a package (`packaged`): a
    /// program in a home folder is not KDE Connect because it listens on KDE Connect's port. A port
    /// the person added to the whitelist holds for every program, as before.
    pub fn is_listen_allowed_for(&self, proto: &str, port: u16, packaged: bool) -> bool {
        self.listen_allowed(proto, port, packaged)
    }

    fn listen_allowed(&self, proto: &str, port: u16, packaged: bool) -> bool {
        self.allowed_listen_ports.iter().filter(|entry| packaged || !BUILTIN_PORTS.contains(&entry.as_str())).any(
            |entry| {
                let Some((p, ports)) = entry.split_once('/') else { return false };
                if p != proto {
                    return false;
                }
                match ports.split_once('-') {
                    Some((lo, hi)) => match (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
                        (Ok(lo), Ok(hi)) => (lo..=hi).contains(&port),
                        _ => false,
                    },
                    None => ports.trim().parse::<u16>() == Ok(port),
                }
            },
        )
    }

    /// Is this a trusted program for listening ports? Only when its program file is under /usr.
    pub fn is_listen_process_allowed(&self, name: &str, exe: Option<&str>) -> bool {
        // the name must be the installed program file's own name
        exe.is_some_and(|e| crate::exceptions::is_under_usr(e) && crate::procinfo::is_program_path(e, &[name]))
            && self.allowed_listen_processes.iter().any(|p| p == name)
    }

    /// The key that a new entry hiding one finding gets: the finding's own stable key where it has one
    /// (it does not change when the title is reworded), otherwise "RULE|title".
    pub fn finding_key(f: &crate::finding::Finding) -> String {
        f.key.clone().unwrap_or_else(|| Config::title_key(f))
    }

    /// The key that every entry made before findings had a stable key has: "RULE|title".
    fn title_key(f: &crate::finding::Finding) -> String {
        format!("{}|{}", f.rule, f.title)
    }

    /// Every key under which a whitelist may hide this finding: the stable one, and the older forms
    /// that existing whitelists hold ("RULE|title", and the title without a desktop label). All that is
    /// kept for old whitelists is here.
    pub fn finding_keys(f: &crate::finding::Finding) -> Vec<String> {
        let mut keys: Vec<String> = f.key.iter().cloned().collect();
        keys.push(Config::title_key(f));
        keys.extend(Config::unlabelled_key(f));
        keys
    }

    /// The key a desktop finding had before titles got a [label], so hidden findings stay hidden.
    fn unlabelled_key(f: &crate::finding::Finding) -> Option<String> {
        let rest = f.title.strip_prefix('[')?.split_once("] ")?.1;
        (f.module == crate::names::DESKTOP_SESSION).then(|| format!("{}|{rest}", f.rule))
    }

    /// A preload path as it is loaded: under `/app/` (a Flatpak's own, read-only folder) `..` is
    /// taken out lexically; anywhere else the path is followed for real, links and `..` as the kernel
    /// walks them, so neither can lead out of a system folder. A path that does not exist is only
    /// normalized.
    pub fn preload_path(&self, sys: Option<&crate::sys::SysRoot>, path: &str) -> String {
        let lexical = |path: &str| {
            let mut parts: Vec<&str> = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other),
                }
            }
            format!("/{}", parts.join("/"))
        };
        if !path.starts_with('/') {
            return path.to_string();
        }
        let tidy = lexical(path);
        if tidy.starts_with("/app/") && path.starts_with("/app/") {
            return tidy;
        }
        match sys.map(|sys| sys.canonicalize_real(&sys.path(path)).map(|real| sys.display(&real))) {
            Some(Ok(real)) => real,
            _ => tidy,
        }
    }

    /// Is this the name of a library on the list: exactly, or the listed name followed by `.` or `-`
    /// (`libzypak-preload` is `libzypak-preload-host.so`, `libjemalloc` is `libjemalloc.so.2`)?
    fn preload_name_listed(&self, name: &str) -> bool {
        self.allowed_ld_preload.iter().any(|a| {
            name == a
                || name.strip_prefix(a.as_str()).is_some_and(|rest| rest.starts_with('.') || rest.starts_with('-'))
        })
    }

    /// May this LD_PRELOAD / LD_AUDIT entry be left unreported? Not by its name alone: a library
    /// whose name is on the list must also lie where that library belongs, as the path is walked
    /// ([`Self::preload_path`]). Either a system library folder with a file an installed package
    /// owns (needs `sys`, to ask the package lists), a Flatpak's `/app/` (only for a process that
    /// runs in a Flatpak: `process`; a computer has no `/app`), or Steam's overlay in Steam's own
    /// folders. A bare file name is resolved by the loader through folders we do not know, so it is
    /// never approved.
    pub fn allowed_preload(
        &self,
        sys: Option<&crate::sys::SysRoot>,
        process: Option<&crate::procinfo::ProcInfo>,
        path: &str,
    ) -> bool {
        if !path.starts_with('/') {
            return false;
        }
        let path = self.preload_path(sys, path);
        let name = path.rsplit('/').next().unwrap_or("");
        if !self.preload_name_listed(name) {
            return false;
        }
        if path.starts_with("/app/") {
            return matches!((sys, process), (Some(sys), Some(p)) if p.in_flatpak(sys));
        }
        let system =
            ["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/", "/usr/libexec/"].iter().any(|dir| path.starts_with(dir));
        match sys {
            Some(sys) if system => crate::pkgverify::owned_paths(sys, std::slice::from_ref(&path)).contains(&path),
            _ => false,
        }
    }

    /// Is this a library of the Steam client (its overlay) at the place Steam puts it? It names a
    /// library the whitelist knows and lies in Steam's own folders in a home folder. That alone
    /// excuses nothing: a Steam library is Low only in a process that started from the Steam client
    /// (see `proc_audit`); anywhere else it is judged as any library in a home folder.
    pub fn is_steam_library(&self, sys: Option<&crate::sys::SysRoot>, path: &str) -> bool {
        if !path.starts_with('/') {
            return false;
        }
        let path = self.preload_path(sys, path);
        let name = path.rsplit('/').next().unwrap_or("");
        let steam =
            name.starts_with("gameoverlayrenderer") || name.starts_with("libsteam") || name.starts_with("steamclient");
        steam
            && self.preload_name_listed(name)
            && ["/.steam/", "/.local/share/Steam/", "/.var/app/com.valvesoftware.Steam/"]
                .iter()
                .any(|at| path.contains(at))
            && path.starts_with("/home/")
    }

    pub fn is_temp_path(&self, path: &str) -> bool {
        self.temp_dirs.iter().any(|d| path == d || path.starts_with(&format!("{d}/")))
    }

    pub fn is_shell(&self, name: &str) -> bool {
        self.shell_names.iter().any(|s| s == name)
    }

    /// Is this a script interpreter? The exact name, or the name with a version (python3.13, perl5.40).
    pub fn is_interpreter(&self, name: &str) -> bool {
        self.script_interpreters.iter().any(|s| {
            name == s
                || (name.starts_with(s.as_str()) && name[s.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
    }
}

/// The format of the whitelist file. Fields are only ever added (with a default), so an older file
/// loads in a newer scanner unchanged; a file that says it is newer than this is refused (see
/// `config_check`).
pub const FORMAT_VERSION: u32 = 1;

/// The time limit of a module may be set from one minute to half an hour.
pub const MODULE_TIME_RANGE: (u64, u64) = (60, 1800);

/// Simple glob: '*' matches any characters except '/'. In time in proportion to the lengths: the
/// pattern and the text are matched part by part between the `/`, which `*` does not cross.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    // without making strings: the file system walk asks this for every file it meets
    let (mut parts, mut texts) = (pattern.split('/'), text.split('/'));
    loop {
        match (parts.next(), texts.next()) {
            (None, None) => return true,
            (Some(p), Some(t)) if wildcard_match(p.as_bytes(), t.as_bytes(), None) => {}
            _ => return false,
        }
    }
}

/// `*` (any run) and, when `any_one` is given, that character for exactly one, matched with two
/// pointers: on a mismatch the last `*` takes one more character, so it takes time in proportion
/// to the lengths times the number of `*`, never exponential.
pub fn wildcard_match<T: PartialEq + Copy + From<u8>>(pattern: &[T], text: &[T], any_one: Option<T>) -> bool {
    let star = T::from(b'*');
    let (mut p, mut t) = (0, 0);
    let mut back: Option<(usize, usize)> = None;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == star {
            back = Some((p, t));
            p += 1;
        } else if p < pattern.len() && (pattern[p] == text[t] || Some(pattern[p]) == any_one) {
            p += 1;
            t += 1;
        } else if let Some((sp, st)) = back {
            p = sp + 1;
            t = st + 1;
            back = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|c| *c == star)
}

mod approvals;
mod defaults;
mod load;
pub use defaults::*;
pub use load::*;
