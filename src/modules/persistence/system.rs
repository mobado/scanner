//! PAM, shell files, accounts and sudo.

use super::{check_perms, issue_finding, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{
    analyze_command, analyze_user_command, clip, max_severity, mode_string, reasons, split_quoted, writable_by_others,
    CmdIssue,
};
use crate::modules::{Collector, ScanCtx};
use crate::procinfo::Account;
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::os::unix::fs::MetadataExt;

// ---------------------------------------------------------------- PAM

/// (type, control, module, arguments) from a PAM line. Handles controls like `[success=1 default=ignore]`.
pub fn parse_pam_line(line: &str) -> Option<(String, String, String, Vec<String>)> {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('@') {
        return None;
    }
    let mut tokens: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut depth = 0i32;
    for c in t.chars() {
        match c {
            '[' => {
                depth += 1;
                cur.push(c)
            }
            ']' => {
                depth -= 1;
                cur.push(c)
            }
            c if c.is_whitespace() && depth <= 0 => {
                if !cur.is_empty() {
                    tokens.push(std::mem::take(&mut cur));
                }
            }
            _ => cur.push(c),
        }
    }
    if !cur.is_empty() {
        tokens.push(cur);
    }
    if tokens.len() < 3 {
        return None;
    }
    let ty = tokens[0].trim_start_matches('-').to_lowercase();
    Some((ty, tokens[1].clone(), tokens[2].clone(), tokens[3..].to_vec()))
}

pub const PAM_DIRS: [&str; 4] =
    ["/usr/lib/x86_64-linux-gnu/security", "/lib/x86_64-linux-gnu/security", "/usr/lib/security", "/lib/security"];

pub fn check_pam(ctx: &ScanCtx, col: &mut Collector) {
    let mut files: Vec<String> =
        ctx.sys.dir_names("/etc/pam.d").into_iter().map(|n| format!("/etc/pam.d/{n}")).collect();
    files.push("/etc/pam.conf".into());
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-PAM-PERMS", "PAM file");
        for (lineno, line) in text.lines().enumerate() {
            if line.trim_start().starts_with('#') {
                continue;
            }
            let line_txt = if path == "/etc/pam.conf" {
                // pam.conf has the service name first
                line.trim().split_once(char::is_whitespace).map(|(_, r)| r).unwrap_or("")
            } else {
                line
            };
            let Some((ty, control, module, args)) = parse_pam_line(line_txt) else { continue };
            if control == "include" || control == "substack" {
                continue; // the module is the name of another PAM file here
            }
            let modname = crate::procinfo::basename(&module).trim_end_matches(".so").to_string();
            let ev = format!("{path}:{}: {}", lineno + 1, line.trim());
            // the line itself, wherever in the file it stands
            let about = [format!("{path}: {}", line.trim())];
            let verify = vec![Verify::cmd("cat").arg(&path), Verify::cmd("dpkg -V libpam-modules libpam-runtime")];
            let ctl = control.to_lowercase();
            let lets_through = ctl == "sufficient" || ctl.contains("success=done") || ctl.contains("default=done");
            if modname == "pam_permit" && (ty == "auth" || ty == "account") && lets_through {
                col.push(
                    Finding::new(Severity::Critical, MODULE, "PERS-PAM-PERMIT", format!("pam_permit.so lets logins through in {path}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description("pam_permit always succeeds. As 'sufficient' in auth/account you can log in without the right password – a classic PAM backdoor. (Debian's default 'required pam_permit.so' after pam_deny is normal.)")
                        .verify_all(verify.clone()),
                );
            }
            if modname == "pam_exec" {
                let cmd = args
                    .iter()
                    .filter(|a| !a.contains('=') || a.starts_with('/'))
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                let issues = analyze_command(&cmd, ctx.cfg);
                let sev = max_severity(&issues).unwrap_or(Severity::Medium).max(Severity::Medium);
                col.push(
                    Finding::new(sev, MODULE, "PERS-PAM-EXEC", format!("pam_exec runs a program in {path}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description(format!(
                            "pam_exec runs an external program at login – sometimes used to steal passwords (expose_authtok).{}",
                            if issues.is_empty() { String::new() } else { format!(" Suspicious: {}.", reasons(&issues)) }
                        ))
                        .verify_all(verify.clone()),
                );
            }
            if module.starts_with('/') && !PAM_DIRS.iter().any(|d| module.starts_with(d)) {
                col.push(
                    Finding::new(Severity::High, MODULE, "PERS-PAM-PATH", format!("PAM module from an unusual path: {module}"))
                        .evidence(ev.clone())
                        .about(&about)
                        .description("PAM modules are loaded into the login with root privileges. A module outside the normal directories is very suspicious.")
                        .verify_all(verify.clone())
                        .verify(Verify::cmd("dpkg -S").arg(&module)),
                );
            } else if !ctx.cfg.allowed_pam_modules.contains(&modname) {
                col.push(
                    Finding::new(
                        Severity::Medium,
                        MODULE,
                        "PERS-PAM-UNKNOWN",
                        format!("Unknown PAM module {modname} in {path}"),
                    )
                    .evidence(ev.clone())
                    .about(&about)
                    .description(
                        "The module is not in the list of known PAM modules. Check which package it comes from.",
                    )
                    .verify_all(verify.clone())
                    .verify(Verify::cmd("dpkg -S").arg(format!("{modname}.so"))),
                );
            }
        }
    }
    // The module files themselves are hashed into the baseline so replaced modules are detected
    let mut seen = HashSet::new();
    for dir in PAM_DIRS {
        let Ok(canon) = ctx.sys.canonicalize_real(&ctx.sys.path(dir)) else { continue };
        if !seen.insert(canon) {
            continue;
        }
        for name in ctx.sys.dir_names(dir) {
            if !name.ends_with(".so") {
                continue;
            }
            let p = format!("{dir}/{name}");
            record(ctx, col, &p);
            if let Ok(m) = ctx.sys.metadata(&p) {
                if writable_by_others(&m) || (ctx.sys.is_live() && m.uid() != 0) {
                    col.push(
                        Finding::new(
                            Severity::Critical,
                            MODULE,
                            "PERS-PAM-PERMS",
                            format!("PAM module can be changed by others than root: {p}"),
                        )
                        .evidence(format!("{p} mode {} owner {}:{}", mode_string(m.mode()), m.uid(), m.gid()))
                        .description("Whoever can overwrite a PAM module controls every login.")
                        .verify(Verify::cmd("stat").arg(&p)),
                    );
                }
            }
        }
    }
}

// ---------------------------------------------------------------- shell files

pub fn check_shell_files(ctx: &ScanCtx, col: &mut Collector, homes: &[(String, u32, String)]) {
    let mut files: Vec<String> = [
        "/etc/profile",
        "/etc/bash.bashrc",
        "/etc/environment",
        "/etc/zsh/zshrc",
        "/etc/zsh/zprofile",
        "/etc/zsh/zshenv",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect();
    for n in ctx.sys.dir_names("/etc/profile.d") {
        files.push(format!("/etc/profile.d/{n}"));
    }
    for (_, _, home) in homes {
        for f in
            [".bashrc", ".profile", ".bash_profile", ".bash_login", ".bash_logout", ".zshrc", ".zprofile", ".zshenv"]
        {
            files.push(format!("{home}/{f}"));
        }
    }
    for path in files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        let mut issues: Vec<CmdIssue> = Vec::new();
        let mut lines = Vec::new();
        for line in text.lines().map(|l| l.trim()).filter(|l| !l.is_empty() && !l.starts_with('#')) {
            // files in a home folder naturally mention that folder
            let own = path.starts_with("/home/") || path.starts_with("/root/");
            let judged = if own { analyze_user_command(line, ctx.cfg) } else { analyze_command(line, ctx.cfg) };
            let mut found: Vec<CmdIssue> = judged.into_iter().filter(|i| i.severity >= Severity::High).collect();
            let words = split_quoted(line);
            if words.first().map(|w| w == "alias").unwrap_or(false) {
                let target = words.get(1).map(|s| s.as_str()).unwrap_or("");
                if ["sudo=", "su=", "ssh=", "passwd="].iter().any(|p| target.starts_with(p)) {
                    found.push(CmdIssue {
                        severity: Severity::High,
                        reason: format!("alias that replaces {}", target.split('=').next().unwrap_or("")),
                    });
                }
            }
            if path == "/etc/environment" && line.contains("LD_PRELOAD") {
                found.push(CmdIssue { severity: Severity::Critical, reason: "LD_PRELOAD in /etc/environment".into() });
            }
            if !found.is_empty() {
                lines.push(line.to_string());
            }
            for i in found {
                if !issues.contains(&i) {
                    issues.push(i);
                }
            }
        }
        if let Some(f) = issue_finding(
            "PERS-SHELLRC",
            format!("Suspicious content in {path}"),
            &issues,
            format!("{path}\n{}", clip(&lines.join("\n"), 800)),
            "The file runs every time a shell or a login starts.",
        ) {
            col.push(
                f.about(lines.iter().map(|l| format!("{path}: {l}")))
                    .verify(Verify::cmd("cat").arg(&path))
                    .verify(Verify::cmd("dpkg -S").arg(&path).fixed("2>/dev/null || echo 'not from any package'")),
            );
        }
    }
}

// ---------------------------------------------------------------- accounts and sudo

/// Two accounts or groups with the same number or name share their files and rights.
pub fn check_duplicate_ids(ctx: &ScanCtx, col: &mut Collector, accounts: &[Account]) {
    let groups: Vec<(String, u32)> = ctx
        .sys
        .read_string("/etc/group")
        .unwrap_or_default()
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            Some((f.first()?.to_string(), f.get(2)?.parse().ok()?))
        })
        .collect();
    let users: Vec<(String, u32)> = accounts.iter().map(|a| (a.name.clone(), a.uid)).collect();
    for (list, file, thing, number, severity) in [
        (users, "/etc/passwd", "account", "UID", Severity::High),
        (groups, "/etc/group", "group", "GID", Severity::Medium),
    ] {
        let mut by_id: BTreeMap<u32, Vec<&str>> = BTreeMap::new();
        let mut by_name: BTreeMap<&str, usize> = BTreeMap::new();
        for (name, id) in &list {
            by_id.entry(*id).or_default().push(name);
            *by_name.entry(name).or_default() += 1;
        }
        // extra UID 0 accounts have their own, more serious finding
        for (id, names) in by_id.iter().filter(|(id, n)| n.len() > 1 && !(thing == "account" && **id == 0)) {
            col.push(
                Finding::new(severity, MODULE, "PERS-DUP-ID", format!("Several {thing}s share {number} {id}: {}", names.join(", ")))
                    .evidence(format!("{file}: {number} {id} is used by {}", names.join(", ")))
                    .description(format!("To the system, {thing}s with the same {number} are the same: they can read and change each other's files. A hidden second name for an existing {thing} is a way to keep access."))
                    .verify(Verify::cmd("awk -F:").arg(format!("$3 == {id}")).arg(file)),
            );
        }
        for (name, count) in by_name.iter().filter(|(_, c)| **c > 1) {
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-DUP-ID", format!("The {thing} name {name} appears {count} times in {file}"))
                    .evidence(format!("{file}: {count} lines for {name}"))
                    .description("A name should appear once. A second line can give the same name other rights, and is usually added by hand.")
                    .verify(Verify::cmd("grep -n").arg(format!("^{name}:")).arg(file)),
            );
        }
    }
}

pub fn check_accounts(ctx: &ScanCtx, col: &mut Collector, accounts: &[Account]) {
    for p in ["/etc/passwd", "/etc/group", "/etc/sudoers"] {
        record(ctx, col, p);
    }
    let login_shells = [
        "/bin/bash",
        "/usr/bin/bash",
        "/bin/sh",
        "/usr/bin/sh",
        "/bin/zsh",
        "/usr/bin/zsh",
        "/bin/dash",
        "/usr/bin/dash",
        "/bin/ksh",
        "/usr/bin/fish",
    ];
    for a in accounts {
        if a.uid == 0 && a.name != "root" {
            col.push(
                Finding::new(Severity::Critical, MODULE, "PERS-UID0", format!("Extra account with UID 0: {}", a.name))
                    .evidence(format!("/etc/passwd: {}:x:{}:{}:…:{}:{}", a.name, a.uid, a.gid, a.home, a.shell))
                    .description("Every account with UID 0 is root. An extra root account is a common backdoor.")
                    .verify("awk -F: '$3 == 0' /etc/passwd"),
            );
        } else if a.uid > 0 && a.uid < 1000 && login_shells.contains(&a.shell.as_str()) && a.name != "postgres" {
            col.push(
                Finding::new(Severity::Low, MODULE, "PERS-SYSACCT-SHELL", format!("System account with a login shell: {}", a.name))
                    .evidence(format!("{}: UID {} shell {}", a.name, a.uid, a.shell))
                    .description("System accounts normally have /usr/sbin/nologin. A real shell makes it possible to log in as the account if it gets a password or a key.")
                    .verify(Verify::cmd("getent passwd").arg(&a.name))
                    .verify(Verify::cmd("passwd -S").arg(&a.name)),
            );
        }
    }
    if let Ok(shadow) = ctx.sys.read_string("/etc/shadow") {
        for line in shadow.lines() {
            let f: Vec<&str> = line.split(':').collect();
            if f.len() > 1 && f[1].is_empty() {
                col.push(
                    Finding::new(
                        Severity::High,
                        MODULE,
                        "PERS-EMPTY-PASSWORD",
                        format!("Account without a password: {}", f[0]),
                    )
                    .evidence(format!("/etc/shadow: {}::…", f[0]))
                    .description(
                        "The account has an empty password field and can in some cases log in without a password.",
                    )
                    .verify(Verify::cmd("passwd -S").arg(f[0])),
                );
            }
        }
    }
    let mut sudo_files = vec!["/etc/sudoers".to_string()];
    sudo_files.extend(ctx.sys.dir_names("/etc/sudoers.d").into_iter().map(|n| format!("/etc/sudoers.d/{n}")));
    let mut seen = BTreeSet::new();
    for path in sudo_files {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        for line in text.lines().map(|l| l.trim()).filter(|l| !l.starts_with('#') && !l.is_empty()) {
            if line.contains("NOPASSWD") && seen.insert(line.to_string()) {
                let all = line.split("NOPASSWD:").nth(1).map(|r| r.trim() == "ALL").unwrap_or(false);
                col.push(
                    Finding::new(
                        if all { Severity::Medium } else { Severity::Low },
                        MODULE,
                        "PERS-SUDO-NOPASSWD",
                        format!("sudo without a password in {path}"),
                    )
                    .evidence(format!("{path}: {line}"))
                    .about([format!("{path}: {line}")])
                    .description(
                        "The rule gives root privileges without a password. Attackers add such lines to keep root.",
                    )
                    .verify("sudo -l -U <user>")
                    .verify(Verify::cmd("cat").arg(&path)),
                );
            }
        }
    }
}
