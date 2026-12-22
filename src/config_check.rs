//! Checking a whitelist's values: what a typo or a stale entry would silently do nothing about.
//!
//! The whitelist is read leniently (a field the scanner does not know is ignored, so a file written
//! for a newer version still loads), and an entry that matches nothing is just an entry. That makes
//! a misspelt port or a rule id that no longer exists look like a working exception. [`Config::problems`]
//! lists such entries and values out of range; a scan reports each as a note, and the nightly summary
//! carries the notes. Only a file from a newer format than the scanner knows is refused
//! ([`FORMAT_VERSION`]), since it may mean something else.

use crate::config::Config;

/// The format of the whitelist file. Fields are only ever added (with a default), so an older file
/// loads in a newer scanner unchanged; a file that says it is newer than this is refused.
pub const FORMAT_VERSION: u32 = 1;

impl Config {
    /// Why this whitelist may not do what its writer meant: entries that match nothing, and numbers
    /// out of range. Empty for a whitelist with nothing wrong.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for entry in &self.allowed_listen_ports {
            if let Some(why) = bad_port_entry(entry) {
                out.push(format!("allowed_listen_ports: {entry:?} {why}; it matches no port"));
            }
        }
        // lists of paths, which must be absolute to match anything
        for (list, entries) in [
            ("allowed_suid", &self.allowed_suid),
            ("fs_exclude_paths", &self.fs_exclude_paths),
            ("fs_roots", &self.fs_roots),
            ("web_roots", &self.web_roots),
            ("temp_dirs", &self.temp_dirs),
            ("allowed_capability_files", &self.allowed_capability_files),
        ] {
            for entry in entries.iter().filter(|e| !e.starts_with('/')) {
                out.push(format!("{list}: {entry:?} is not a full path (it must start with /); it matches nothing"));
            }
        }
        // every list of text: no empty entry, no control characters
        for (list, entries) in self.text_lists() {
            for entry in entries {
                if entry.is_empty() {
                    out.push(format!("{list} has an empty entry; it matches nothing"));
                } else if entry.chars().any(char::is_control) {
                    out.push(format!("{list}: {entry:?} holds a control character; it matches nothing a person wrote"));
                }
            }
        }
        for rule in &self.ignore_rules {
            if !crate::rules::known(rule) {
                out.push(format!(
                    "ignore_rules: {rule} is not a rule of the scanner (docs/CHECKS.md); it hides nothing"
                ));
            } else if !crate::rules::can_be_hidden(rule) {
                out.push(format!(
                    "ignore_rules: {rule} reports changes to the whitelist or baseline and cannot be hidden"
                ));
            }
        }
        for approval in &self.approved_findings {
            if !crate::rules::known(&approval.rule) {
                out.push(format!(
                    "approved_findings: {} is not a rule of the scanner; the approval hides nothing",
                    approval.rule
                ));
            }
        }
        let range = |name: &str, value: u64, low: u64, high: u64, out: &mut Vec<String>| {
            if value < low || value > high {
                out.push(format!("{name} = {value} is outside {low} to {high}"));
            }
        };
        range("high_cpu_percent", u64::from(self.high_cpu_percent), 0, 100, &mut out);
        if self.high_cpu_percent > 0 {
            range("high_cpu_minutes", u64::from(self.high_cpu_minutes), 1, 1440, &mut out);
        }
        range("log_days", u64::from(self.log_days), 1, 3650, &mut out);
        range("login_fail_threshold", self.login_fail_threshold as u64, 1, 100_000, &mut out);
        range("external_tool_timeout_secs", self.external_tool_timeout_secs, 1, 86_400, &mut out);
        range("journal_verify_secs", self.journal_verify_secs, 0, 3600, &mut out);
        let (low, high) = crate::config::MODULE_TIME_RANGE;
        range("module_time_limit_secs", self.module_time_limit_secs, low, high, &mut out);
        range("wallet_watch_secs", self.wallet_watch_secs, 0, 600, &mut out);
        if self.format_version == 0 {
            out.push("format_version = 0 is no version of the whitelist format".into());
        }
        out
    }

    /// The whitelist is from a newer format than this scanner knows: what it says may mean
    /// something else, so it is not used.
    pub fn too_new(&self) -> Option<String> {
        (self.format_version > FORMAT_VERSION).then(|| {
            format!(
                "it is of format {}, newer than the {FORMAT_VERSION} this scanner knows; upgrade the scanner, or remove format_version if the file was written for this one",
                self.format_version
            )
        })
    }

    /// Every list of text in the whitelist, by name.
    fn text_lists(&self) -> Vec<(&'static str, &Vec<String>)> {
        vec![
            ("allowed_listen_processes", &self.allowed_listen_processes),
            ("temp_dirs", &self.temp_dirs),
            ("shell_names", &self.shell_names),
            ("script_interpreters", &self.script_interpreters),
            ("known_malware_names", &self.known_malware_names),
            ("allowed_argv0_mismatch", &self.allowed_argv0_mismatch),
            ("kernel_thread_prefixes", &self.kernel_thread_prefixes),
            ("allowed_suid", &self.allowed_suid),
            ("fs_roots", &self.fs_roots),
            ("fs_exclude_paths", &self.fs_exclude_paths),
            ("allowed_systemd_units", &self.allowed_systemd_units),
            ("allowed_cron_files", &self.allowed_cron_files),
            ("allowed_ssh_key_comments", &self.allowed_ssh_key_comments),
            ("allowed_pam_modules", &self.allowed_pam_modules),
            ("allowed_ld_preload", &self.allowed_ld_preload),
            ("allowed_capability_files", &self.allowed_capability_files),
            ("trusted_apt_hosts", &self.trusted_apt_hosts),
            ("cpu_heavy_programs", &self.cpu_heavy_programs),
            ("download_dirs", &self.download_dirs),
            ("tunnel_programs", &self.tunnel_programs),
            ("remote_desktop_programs", &self.remote_desktop_programs),
            ("trusted_resolvers", &self.trusted_resolvers),
            ("allowed_out_of_tree_modules", &self.allowed_out_of_tree_modules),
            ("known_rootkit_modules", &self.known_rootkit_modules),
            ("web_roots", &self.web_roots),
            ("ignore_evidence_containing", &self.ignore_evidence_containing),
            ("ignore_findings", &self.ignore_findings),
        ]
    }
}

/// Why a `tcp/22`, `udp/68` or `udp/1714-1764` entry is not one, if it is not.
fn bad_port_entry(entry: &str) -> Option<&'static str> {
    let Some((proto, ports)) = entry.split_once('/') else { return Some("is not PROTOCOL/PORT") };
    if proto != "tcp" && proto != "udp" {
        return Some("does not start with tcp/ or udp/");
    }
    let port = |text: &str| text.trim().parse::<u16>().ok().filter(|p| *p > 0);
    match ports.split_once('-') {
        Some((low, high)) => match (port(low), port(high)) {
            (Some(low), Some(high)) if low <= high => None,
            (Some(_), Some(_)) => Some("is a range that ends before it starts"),
            _ => Some("has a port that is not 1 to 65535"),
        },
        None => port(ports).is_none().then_some("has a port that is not 1 to 65535"),
    }
}
