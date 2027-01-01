//! persistence: how an attacker can survive a reboot.
//!
//! * systemd units and timers (system and user)
//! * cron (/etc/crontab, /etc/cron.d, /etc/cron.*, /var/spool/cron/crontabs) and at
//! * /etc/rc.local and /etc/ld.so.preload
//! * SSH: authorized_keys and sshd_config ([`ssh`])
//! * PAM, shell files, autostart, accounts and sudo ([`system`])
//!
//! Every file that controls persistence is hashed (SHA-256) into the inventory, so that a baseline
//! can show what changed.

pub mod apt;
mod connect_commands;
pub mod editors;
mod extensions;
pub mod extra;
pub mod getty;
pub mod history;
pub mod hooks;
pub mod keys;
mod mail_log;
pub mod mounts;
pub mod packages;
mod pam_eval;
mod perl;
pub mod pycode;
pub mod python;
pub mod root_starters;
pub mod rules;
pub mod ssh;
pub mod startup;
mod sudo_rules;
pub(crate) use sudo_rules::SUDO_CODE_VARIABLES;
pub mod system;
mod sysv;
pub mod tmpfiles;
mod tool_settings;
pub mod udev_command;
mod userdb;

mod cron;
mod ldso;
mod systemd;
pub use cron::*;
pub use ldso::*;
pub use systemd::*;

use super::common::{
    analyze_command, analyze_user_command, clip, max_severity, mode_string, reasons, writable_by_others, CmdIssue,
};
use super::{Collector, ScanCtx};
use crate::config::Config;
use crate::finding::{Finding, Severity};
use crate::procinfo::Account;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

pub(crate) use perl::perl_code_issues;
pub use ssh::{parse_authorized_key, AuthKey};
pub use system::{pam_lines, parse_pam_line};

/// The commands a network, VPN, SSH or log settings file has its program run: (the line, the
/// command), or `None` for a file of none of these kinds.
pub(crate) fn hook_file_commands(file: &str, text: &str) -> Option<Vec<(String, String)>> {
    rules::interfaces_file_commands(file, text)
        .or_else(|| connect_commands::connect_file_commands(file, text))
        .or_else(|| mail_log::rsyslog_file_programs(file, text))
}

pub const MODULE: &str = "persistence";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct UnitSummary {
    pub name: String,
    pub path: String,
    /// "system" or "user"
    pub scope: String,
    pub enabled: bool,
    pub active: Option<bool>,
    /// Created locally (in /etc or a home folder) rather than by a package.
    pub local: bool,
    pub exec: Vec<String>,
}

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    let accounts = &ctx.accounts;
    if accounts.is_empty() {
        col.gap("/etc/passwd could not be read – per-user checks will be incomplete");
    }
    let homes = home_dirs(ctx, accounts);

    check_systemd(ctx, col, &homes);
    mounts::check_fstab(ctx, col);
    mounts::check_mount_units(ctx, col);
    check_cron(ctx, col);
    check_rc_local(ctx, col);
    sysv::check_init_scripts(ctx, col);
    root_starters::check_tcp_wrappers(ctx, col);
    root_starters::check_system_dbus_services(ctx, col);
    root_starters::check_maintainer_scripts(ctx, col);
    check_ld_preload(ctx, col);
    check_ld_conf(ctx, col);
    check_local_libraries(ctx, col);
    let akf = ssh::check_sshd_config(ctx, col);
    ssh::check_authorized_keys(ctx, col, &homes, &akf);
    system::check_pam(ctx, col);
    system::check_shell_files(ctx, col, &homes);
    startup::check_command_shadows(ctx, col, &homes);
    startup::check_command_links(ctx, col, &homes);
    system::check_accounts(ctx, col, accounts);
    userdb::check_userdb(ctx, col);
    extra::check_udev(ctx, col);
    extra::check_keys_and_certificates(ctx, col);
    rules::check_machine_rules(ctx, col, &homes);
    extensions::check_extensions(ctx, col);
    apt::check_apt(ctx, col);
    hooks::check_hooks(ctx, col, &homes);
    keys::check_keys(ctx, col, &homes);
    connect_commands::check_connect_commands(ctx, col, &homes);
    mail_log::check_mail_and_log_programs(ctx, col, &homes);
    python::check_python(ctx, col, &homes);
    perl::check_perl(ctx, col);
    startup::check_startup(ctx, col, &homes);
    editors::check_editors(ctx, col, &homes);
    tool_settings::check_tool_settings(ctx, col, &homes);
    packages::check_packages(ctx, col);
    record_system_files(ctx, col);
    tmpfiles::check_tmpfiles(ctx, col);
    tmpfiles::check_credstore(ctx, col);
    getty::check_console_autologin(ctx, col);
    history::check_histories(ctx, col, &homes);
    system::check_duplicate_ids(ctx, col, accounts);
    col.inventory.accounts = extra::collect_accounts(ctx, accounts);
}

/// (user name, uid, home folder) for root, normal users, folders under /home, and service accounts
/// that have a .ssh folder. The uid is u32::MAX when the account is not in passwd.
pub(crate) fn home_dirs(ctx: &ScanCtx, accounts: &[Account]) -> Vec<(String, u32, String)> {
    let mut out: Vec<(String, u32, String)> = Vec::new();
    let mut seen = HashSet::new();
    for a in accounts {
        if a.home.is_empty() || a.home == "/" || a.home == "/nonexistent" {
            continue;
        }
        let wanted =
            a.uid == 0 || a.uid >= 1000 || a.home.starts_with("/home/") || ctx.sys.exists(format!("{}/.ssh", a.home));
        if wanted && ctx.sys.exists(&a.home) && seen.insert(a.home.clone()) {
            out.push((a.name.clone(), a.uid, a.home.clone()));
        }
    }
    if ctx.sys.exists("/root") && seen.insert("/root".into()) {
        out.push(("root".into(), 0, "/root".into()));
    }
    for name in ctx.sys.dir_names("/home") {
        let h = format!("/home/{name}");
        if seen.insert(h.clone()) {
            out.push((name, u32::MAX, h));
        }
    }
    out
}

/// Record files that other modules judge (diversions, kernel module settings, firewall rules). The
/// baseline compares files whenever persistence ran, so they are recorded here: a module left out
/// of one scan must not make them look new or removed in the next.
fn record_system_files(ctx: &ScanCtx, col: &mut Collector) {
    // the last one is run as root by the nightly service, if it exists
    for path in ["/var/lib/dpkg/diversions", "/etc/modules", "/etc/sysctl.conf", crate::names::ALERT_PROGRAM] {
        record(ctx, col, path);
    }
    // kernel module files of no package (judged in `kernel`)
    for (_, path) in crate::modules::kernel::unpackaged_module_files(ctx) {
        record(ctx, col, &path);
    }
    // Firefox's own default settings and the autoconfig script they may name (judged in `browsers`)
    for path in crate::modules::browsers::firefox_system_files(ctx) {
        record(ctx, col, &path);
    }
    for dir in [
        "/etc/sysctl.d",
        "/usr/local/lib/sysctl.d",
        "/etc/modprobe.d",
        "/run/modprobe.d",
        "/usr/local/lib/modprobe.d",
        "/usr/lib/modprobe.d",
        "/etc/modules-load.d",
        "/run/modules-load.d",
        "/usr/local/lib/modules-load.d",
        "/usr/lib/modules-load.d",
        "/etc/firewalld",
        "/etc/firewalld/zones",
        "/etc/firewalld/direct",
    ] {
        for name in listed(ctx, col, dir) {
            record(ctx, col, &format!("{dir}/{name}"));
        }
    }
    // ufw's own files are not recorded here: a firewall rule starts no program, and turning ufw on or
    // adding a rule that closes something is not what this list is for. The firewall's rules are
    // compared by `firewall` (BASE-FIREWALL-*), where a rule that opens something is reported and one
    // that closes or switches on is not.
}

/// Record the file's SHA-256 in the inventory (for the baseline).
/// Keep a file's hash for the baseline because of where it is: what a check records by its path.
pub(crate) fn record(ctx: &ScanCtx, col: &mut Collector, abs: &str) {
    record_as(ctx, col, abs, "path");
}

/// Keep a file's hash for the baseline, and why: `path` (see [`record`]), or one of
/// `baseline::RECORDED_KINDS` for a file that is only recorded because something leads to it. A file
/// can have several reasons, and one by its path means that a baseline of an older version had it.
pub(crate) fn record_as(ctx: &ScanCtx, col: &mut Collector, abs: &str, reason: &str) {
    let real = ctx.sys.path(abs);
    if let Ok(m) = ctx.sys.metadata_real(&real) {
        if m.is_file() {
            // always kept: a file that is too large, or cannot be read, is recorded as that, so
            // that it never drops out of the baseline and a change in it is seen
            let content = crate::content::Content::of_file(ctx.sys, &real, HASH_LIMIT);
            // a scan without root cannot read every file, and that says nothing about the file
            if content == crate::content::Content::Unreadable && !ctx.privileged {
                return;
            }
            let size = m.len();
            if size > HASH_LIMIT && !col.inventory.persistence_files.contains_key(abs) {
                col.push(
                    Finding::new(Severity::Medium, MODULE, "PERS-FILE-HUGE", format!("A file that runs at login or start is very large: {abs}"))
                        .path(abs)
.evidence(format!("{abs} is {size} bytes ({} MB); the limit for reading it whole is {} MB", size >> 20, HASH_LIMIT >> 20))
                        .about([abs.to_string()])
                        .description("Settings, scripts and startup files are a few kilobytes. A file this large that something runs automatically may hide code among padding, or be a program in disguise. Only the first part of it is hashed; its size is compared as well.")
                        .verify(Verify::cmd("ls -l").arg(abs))
                        .verify(Verify::cmd("head -c 2000").arg(abs)),
                );
            }
            col.inventory.persistence_files.insert(abs.to_string(), content.encode());
            col.inventory.record_reasons.entry(abs.to_string()).or_default().insert(reason.to_string());
        }
    }
}

/// How much of a persistence file is hashed (a larger one is kept as its size and the hash of its
/// beginning, and reported as `PERS-FILE-HUGE`).
const HASH_LIMIT: u64 = 64 * 1024 * 1024;

pub(crate) fn check_perms(ctx: &ScanCtx, col: &mut Collector, abs: &str, rule: &str, what: &str) {
    if let Ok(m) = ctx.sys.symlink_metadata(abs) {
        if m.file_type().is_symlink() {
            return;
        }
        if writable_by_others(&m) {
            col.push(
                Finding::new(Severity::High, MODULE, rule, format!("{what} can be changed by others than the owner: {abs}"))
                    .path(abs)
.evidence(format!("{abs} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                    .description("The file controls what runs automatically. If the group or everyone can write to it, anyone can add their own commands.")
                    .verify(Verify::cmd("stat").arg(abs)),
            );
        }
    }
}

pub(crate) fn issue_finding(
    rule: &str,
    title: String,
    issues: &[CmdIssue],
    evidence: String,
    base_desc: &str,
) -> Option<Finding> {
    let sev = max_severity(issues)?;
    Some(
        Finding::new(sev, MODULE, rule, title)
            .evidence(evidence)
            .description(format!("{base_desc} Suspicious: {}.", reasons(issues))),
    )
}

fn merge_issues(into: &mut Vec<CmdIssue>, found: Vec<CmdIssue>) {
    for i in found {
        if !into.contains(&i) {
            into.push(i);
        }
    }
}

/// A script that keeps a software source's signing key installed carries the key as base64 text
/// and decodes it; Google Chrome's daily script does, and so do those of browsers built like it.
/// Returns the script without those lines: an OpenPGP public key held in a here-document, the line
/// that decodes only that key into a file, and apt's folders read with
/// `eval $(apt-config shell ...)`. Everything else is judged as it is.
pub fn without_key_installation(script: &str) -> String {
    let lines: Vec<&str> = script.lines().collect();
    let mut keep: Vec<&str> = lines.clone();
    let mut keys: Vec<&str> = Vec::new();
    let base64 = |l: &str| l.bytes().all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b));
    for (start, line) in lines.iter().enumerate() {
        // NAME=$(cat <<TAG ... TAG
        let Some((name, tag)) = line.trim().split_once("=$(cat <<") else { continue };
        let tag = tag.trim_start_matches('-').trim().trim_matches(['\'', '"']);
        let Some(length) = lines[start + 1..].iter().position(|l| l.trim() == tag) else { continue };
        let body = &lines[start + 1..start + 1 + length];
        let text: Vec<&str> = body
            .iter()
            .map(|l| l.trim())
            .filter(|l| !l.is_empty() && !l.starts_with("-----") && !l.starts_with("Version:"))
            .collect();
        // how a public key starts, in base64
        let key =
            text.first().is_some_and(|first| ["mQ", "mD", "xs", "xj"].iter().any(|start| first.starts_with(start)))
                && text.iter().all(|l| base64(l));
        if key {
            keys.push(name);
            keep[start + 1..start + 1 + length].fill("");
        }
    }
    for line in keep.iter_mut() {
        let t = line.trim();
        let decodes_a_key = keys.iter().any(|name| {
            [format!("echo \"${name}\" | base64 "), format!("echo \"${{{name}}}\" | base64 ")].iter().any(|start| {
                t.strip_prefix(start.as_str())
                    .and_then(|rest| rest.strip_prefix("-d >").or_else(|| rest.strip_prefix("--decode >")))
                    // into one file and nothing more
                    .is_some_and(|target| {
                        !target.contains(['|', ';', '&', '`', '(', '<']) && target.split_whitespace().count() == 1
                    })
            })
        });
        let asks_apt = t
            .strip_prefix("eval $(")
            .and_then(|rest| rest.strip_suffix(')'))
            .and_then(|inner| {
                inner.strip_prefix("apt-config shell ").or_else(|| inner.strip_prefix("\"$APT_CONFIG\" shell "))
            })
            .is_some_and(|asked| !asked.contains(['|', ';', '&', '`', '$', '(', ')', '<', '>']));
        if decodes_a_key || asks_apt {
            *line = "";
        }
    }
    keep.join("\n")
}

// ---------------------------------------------------------------- systemd

/// The names in a folder that decides what is checked (cron, PAM, sudoers, udev, modprobe ...). A
/// folder that cannot be listed is said so, in a note: it is not an empty folder, and the checks
/// would otherwise find nothing in it and say nothing.
pub(crate) fn listed(ctx: &ScanCtx, col: &mut Collector, dir: &str) -> Vec<String> {
    match ctx.sys.dir_names_checked(dir) {
        Ok(names) => names,
        // not there (or a part of its path is no folder): nothing to list
        Err(e) if e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(20) => Vec::new(),
        Err(e) => {
            col.gap(format!(
                "{dir} could not be read as a list of files ({e}{}): it was not taken for an empty folder",
                if e.kind() == std::io::ErrorKind::PermissionDenied { ", needs root" } else { "" }
            ));
            Vec::new()
        }
    }
}

/// The most files that `include` lines may bring in, in a configuration that follows them (PAM,
/// sudoers, apt, ld.so.conf). The files of the folder itself are not counted: a hundred of them
/// must not use up what the files they include would get.
pub(crate) const MOST_INCLUDED_FILES: usize = 300;

/// Queue a file that an `include` names, unless that is more than [`MOST_INCLUDED_FILES`]: then say
/// so, once, with a finding, since what lies in the files left out was not read.
pub(crate) fn add_included(
    col: &mut Collector,
    files: &mut Vec<String>,
    listed: usize,
    kind: &str,
    cut: &mut bool,
    file: String,
) {
    if files.len() - listed < MOST_INCLUDED_FILES {
        files.push(file);
    } else if !std::mem::replace(cut, true) {
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-INCLUDE-LIMIT", format!("{kind} files include more than the scanner reads"))
                .evidence(format!("More than {MOST_INCLUDED_FILES} files are brought in by include lines; the rest were not read"))
                .about([format!("{kind} include limit")])
                .description("These configuration files can pull in others with include lines. Here they pull in more than any ordinary setup does, and the scanner stopped there, so settings the system uses were not checked. That is a way to hide one setting among many files.")
                .verify(Verify::cmd("grep -rn include").arg(match kind {
                    "PAM" => "/etc/pam.d",
                    "sudoers" => "/etc/sudoers.d",
                    "apt" => "/etc/apt",
                    _ => "/etc/ld.so.conf.d",
                })),
        );
    }
}
