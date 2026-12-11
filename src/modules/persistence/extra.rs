//! More persistence locations: udev rules, queued at jobs, added certificate authorities, TLS and
//! SSH host keys, and accounts with privileged groups (for the baseline).

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, clip, max_severity, mode_string, reasons};
use crate::modules::{Collector, ScanCtx};
use crate::procinfo::Account;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::os::unix::fs::MetadataExt;

/// Groups that give (nearly) root power.
pub const PRIVILEGED_GROUPS: [&str; 10] =
    ["root", "sudo", "wheel", "adm", "shadow", "disk", "docker", "lxd", "libvirt", "kmem"];

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountEntry {
    pub name: String,
    pub uid: u32,
    pub shell: String,
    /// Has a usable password (`None` when /etc/shadow could not be read).
    pub password: Option<bool>,
    /// Privileged groups the account belongs to.
    pub groups: Vec<String>,
}

pub fn is_login_shell(shell: &str) -> bool {
    let base = shell.rsplit('/').next().unwrap_or("");
    !matches!(base, "nologin" | "false" | "true" | "sync" | "halt" | "shutdown" | "")
}

pub fn collect_accounts(ctx: &ScanCtx, accounts: &[Account]) -> Vec<AccountEntry> {
    let shadow = ctx.sys.read_string("/etc/shadow").ok();
    let groups = ctx.sys.read_string("/etc/group").unwrap_or_default();
    let mut out: Vec<AccountEntry> = accounts
        .iter()
        .map(|a| {
            let password = shadow.as_ref().and_then(|s| {
                s.lines().find_map(|l| {
                    let mut f = l.split(':');
                    (f.next() == Some(a.name.as_str())).then(|| {
                        let p = f.next().unwrap_or("");
                        !(p.starts_with('!') || p.starts_with('*'))
                    })
                })
            });
            let member_of: Vec<String> = groups
                .lines()
                .filter_map(|l| {
                    let f: Vec<&str> = l.split(':').collect();
                    if f.len() < 4 || !PRIVILEGED_GROUPS.contains(&f[0]) {
                        return None;
                    }
                    let primary = f[2].parse::<u32>().ok() == Some(a.gid);
                    (primary || f[3].split(',').any(|m| m.trim() == a.name)).then(|| f[0].to_string())
                })
                .collect();
            AccountEntry { name: a.name.clone(), uid: a.uid, shell: a.shell.clone(), password, groups: member_of }
        })
        .collect();
    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Lines of a rules file as udev reads them: a line that ends in `\` goes on with the next. Each is
/// the number of the line it began on and its text.
pub fn joined_lines(text: &str) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    let mut pending: Option<(usize, String)> = None;
    for (i, raw) in text.lines().enumerate() {
        let (start, mut joined) = pending.take().unwrap_or((i + 1, String::new()));
        let part = raw.trim_end();
        if let Some(before) = part.strip_suffix('\\') {
            joined.push_str(before);
            pending = Some((start, joined));
        } else {
            joined.push_str(part);
            out.push((start, joined));
        }
    }
    out.extend(pending);
    out
}

/// The parts of a udev rule: (key, the word in `{...}` after it, operator, value). Spaces around the
/// operator are allowed, as udev allows them.
pub fn udev_rule_parts(rule: &str) -> Vec<(String, String, String, String)> {
    let mut out = Vec::new();
    let mut chars = rule.chars().peekable();
    loop {
        while chars.peek().is_some_and(|c| c.is_whitespace() || *c == ',') {
            chars.next();
        }
        let mut key = String::new();
        while let Some(c) = chars.peek().copied().filter(|c| c.is_ascii_alphanumeric() || *c == '_') {
            key.push(c);
            chars.next();
        }
        if key.is_empty() {
            break;
        }
        let mut attr = String::new();
        if chars.peek() == Some(&'{') {
            chars.next();
            for c in chars.by_ref() {
                if c == '}' {
                    break;
                }
                attr.push(c);
            }
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        let mut op = String::new();
        while let Some(c) = chars.peek().copied().filter(|c| "=!+-:".contains(*c)) {
            op.push(c);
            chars.next();
        }
        while chars.peek().is_some_and(|c| c.is_whitespace()) {
            chars.next();
        }
        if op.is_empty() || chars.peek() != Some(&'"') {
            break;
        }
        chars.next();
        let mut value = String::new();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&'"') => {
                    value.push('"');
                    chars.next();
                }
                '"' => break,
                c => value.push(c),
            }
        }
        out.push((key, attr, op, value));
    }
    out
}

/// The command a rule part runs: `RUN` (but not `RUN{builtin}`), `PROGRAM` and `IMPORT{program}`.
fn udev_command(key: &str, attr: &str) -> bool {
    match key {
        "RUN" => attr.is_empty() || attr == "program",
        "PROGRAM" => true,
        "IMPORT" => attr == "program",
        _ => false,
    }
}

/// Where udev reads rules, the packages' own folder last.
const UDEV_RULES: [&str; 4] =
    ["/etc/udev/rules.d", "/usr/local/lib/udev/rules.d", "/run/udev/rules.d", "/usr/lib/udev/rules.d"];

pub fn check_udev(ctx: &ScanCtx, col: &mut Collector) {
    let has_dpkg = ctx.sys.exists("/var/lib/dpkg/status");
    for dir in UDEV_RULES {
        let files: Vec<String> = ctx
            .sys
            .dir_names(dir)
            .into_iter()
            .filter(|n| n.ends_with(".rules"))
            .map(|n| format!("{dir}/{n}"))
            .collect();
        // the packages' folder: a file there that no package ships was put there by hand
        let owned = if dir == "/usr/lib/udev/rules.d" && has_dpkg {
            Some(crate::pkgverify::owned_paths(ctx.sys, &files))
        } else {
            None
        };
        for path in files {
            let name = path.rsplit('/').next().unwrap_or("").to_string();
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            if owned.as_ref().is_some_and(|owned| !owned.contains(&path)) {
                col.push(
                    Finding::new(Severity::Medium, MODULE, "PERS-UDEV-UNOWNED", format!("A udev rule among the packages' that no package ships: {name}"))
                        .evidence(path.clone())
                        .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                        .description("Rules in /usr/lib/udev/rules.d come from packages. This one is listed by no installed package with its checksum, so it was put there another way; udev runs what it says as root when a device appears.")
                        .verify(Verify::cmd("dpkg -S").arg(&path))
                        .verify(Verify::cmd("cat").arg(&path)),
                );
            }
            for (lineno, rule) in joined_lines(&text) {
                let t = rule.trim();
                if t.starts_with('#') {
                    continue;
                }
                for (key, attr, _, command) in udev_rule_parts(t).into_iter().filter(|p| udev_command(&p.0, &p.1)) {
                    let issues = analyze_command(&command, ctx.cfg);
                    let program = command.split_whitespace().next().unwrap_or("");
                    let odd = program.starts_with('/')
                        && !["/usr/", "/lib/", "/bin/", "/sbin/", "/etc/udev/"].iter().any(|d| program.starts_with(d));
                    let severity = match max_severity(&issues) {
                        Some(s) if s >= Severity::High => Some(s),
                        _ if odd => Some(Severity::Medium),
                        _ => None,
                    };
                    let Some(sev) = severity else { continue };
                    let shown = if attr.is_empty() { key.clone() } else { format!("{key}{{{attr}}}") };
                    col.push(
                        Finding::new(sev, MODULE, "PERS-UDEV", format!("udev rule runs a suspicious command: {name}"))
                            .evidence(format!("{path}:{lineno}: {}", clip(t, 300)))
                            .about([format!("{path}: {t}")])
                            .description(format!(
                                "udev runs this ({shown}) as root when a device appears (also at every boot).{}",
                                if issues.is_empty() {
                                    " The program is outside the system folders.".to_string()
                                } else {
                                    format!(" Suspicious: {}.", reasons(&issues))
                                }
                            ))
                            .verify(Verify::cmd("cat").arg(&path))
                            .verify(Verify::cmd("dpkg -S").arg(&path)),
                    );
                }
            }
        }
    }
}

pub fn check_keys_and_certificates(ctx: &ScanCtx, col: &mut Collector) {
    for name in ctx.sys.dir_names("/usr/local/share/ca-certificates") {
        let path = format!("/usr/local/share/ca-certificates/{name}");
        if ctx.sys.metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
            record(ctx, col, &path);
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-CA-ADDED", format!("Added certificate authority: {name}"))
                    .evidence(path.clone())
                    .about([format!("{path} sha256 {}", ctx.sys.sha256_real(&ctx.sys.path(&path), 16 * 1024 * 1024).unwrap_or_else(|| "(content not checked)".into()))])
                    .description("A locally added certificate authority is trusted for every HTTPS connection. Companies add their own; an attacker's would let them read encrypted traffic.")
                    .verify(Verify::cmd("openssl x509 -in").arg(&path).fixed("-noout -subject -issuer -dates")),
            );
        }
    }
    let mut keys: Vec<(String, u32)> = Vec::new();
    for name in ctx.sys.dir_names("/etc/ssh") {
        if name.starts_with("ssh_host_") {
            let path = format!("/etc/ssh/{name}");
            if name.ends_with(".pub") {
                record(ctx, col, &path);
            } else {
                keys.push((path, 0o077));
            }
        }
    }
    for name in ctx.sys.dir_names("/etc/ssl/private") {
        let path = format!("/etc/ssl/private/{name}");
        record(ctx, col, &path);
        // the ssl-cert group may read these
        keys.push((path, 0o007));
    }
    for (path, mask) in keys {
        let Ok(m) = ctx.sys.metadata(&path) else { continue };
        if m.is_file() && m.mode() & mask != 0 {
            col.push(
                Finding::new(
                    Severity::High,
                    MODULE,
                    "PERS-KEY-PERMS",
                    format!("Private key readable by others: {path}"),
                )
                .evidence(format!("{path} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                .description("Whoever can read a private key can impersonate this server.")
                .verify(Verify::cmd("stat").arg(&path)),
            );
        }
    }
}
