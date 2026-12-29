//! Settings that start programs as root and were not read: TCP wrappers' `spawn` and `twist`
//! options (Debian's sshd and inetd-style daemons run them at every connection), the system bus's
//! D-Bus services (started as soon as anything asks for their name), and the packages' maintainer
//! scripts (run as root at the next upgrade or removal of the package).

use super::rules::script_issues;
use super::{parse_unit, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, capped, clip, max_severity, reasons};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{is_maintainer_script, owned_paths, MAINTAINER_SCRIPTS};
use crate::verify::Verify;

/// The TCP wrappers' files.
const TCP_WRAPPERS: [&str; 2] = ["/etc/hosts.allow", "/etc/hosts.deny"];

/// The commands of a hosts.allow or hosts.deny file: (the rule as written, the command). A rule is
/// `daemons : clients [: option : option …]`, continued over lines that end in `\`; the options
/// are separated by `:` (a `\:` is a colon in a command), and `spawn` and `twist` take a shell
/// command (hosts_options(5)).
pub fn tcp_wrapper_commands(text: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut rule = String::new();
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(head) = line.strip_suffix('\\') {
            rule.push_str(head);
            rule.push(' ');
            continue;
        }
        rule.push_str(line);
        let whole = std::mem::take(&mut rule);
        let shown = whole.trim();
        if shown.is_empty() || shown.starts_with('#') {
            continue;
        }
        // the fields, split at the colons that are not escaped
        let mut fields: Vec<String> = vec![String::new()];
        let mut chars = shown.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&':') => {
                    if let Some(field) = fields.last_mut() {
                        field.push(':');
                    }
                    chars.next();
                }
                ':' => fields.push(String::new()),
                _ => {
                    if let Some(field) = fields.last_mut() {
                        field.push(c);
                    }
                }
            }
        }
        for option in fields.iter().skip(2) {
            let option = option.trim();
            let Some((name, value)) = option.split_once(|c: char| c.is_whitespace() || c == '=') else { continue };
            if name.eq_ignore_ascii_case("spawn") || name.eq_ignore_ascii_case("twist") {
                let command = value.trim();
                if !command.is_empty() {
                    out.push((shown.to_string(), command.to_string()));
                }
            }
        }
    }
    out
}

/// `spawn` and `twist` in the TCP wrappers' files: a command that root runs at every connection to
/// a daemon that checks them. At least Medium, more when the command itself is worse.
pub(crate) fn check_tcp_wrappers(ctx: &ScanCtx, col: &mut Collector) {
    for path in TCP_WRAPPERS {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        record(ctx, col, path);
        let commands = tcp_wrapper_commands(&text);
        if commands.is_empty() {
            continue;
        }
        let mut worst = Severity::Medium;
        let mut lines = Vec::new();
        for (rule, command) in &commands {
            let issues = analyze_command(command, ctx.cfg);
            worst = worst.max(max_severity(&issues).unwrap_or(Severity::Medium));
            let why = if issues.is_empty() { String::new() } else { format!(" ({})", reasons(&issues)) };
            lines.push(format!("{}{why}", clip(rule, 300)));
        }
        col.push(
            Finding::new(worst, MODULE, "PERS-TCPWRAP", format!("TCP wrappers run a command at each connection: {path}"))
                .path(path)
                .evidence(format!("{path}\n{}", lines.join("\n")))
                .about(commands.iter().map(|(rule, _)| format!("{path}: {rule}")))
                .description("A `spawn` or `twist` option in /etc/hosts.allow or /etc/hosts.deny runs a shell command as root whenever someone connects to a service that checks these files (sshd on Debian, and services started through tcpd). It is rarely used on purpose; a backdoor can wait there for a knock on the SSH port.")
                .verify(Verify::cmd("grep -nE 'spawn|twist'").arg(path)),
        );
    }
}

/// Where the system bus looks for services it can start.
const SYSTEM_SERVICES: [&str; 3] =
    ["/usr/share/dbus-1/system-services", "/usr/local/share/dbus-1/system-services", "/etc/dbus-1/system-services"];

/// The system bus's services, judged as the session's are: the `Exec=` line as a command (a
/// `SystemdService=` names a unit, which is judged as a unit). A package's file as it ships is not
/// reported; one of no package is Low, a suspicious command its own level, at least Medium.
pub(crate) fn check_system_dbus_services(ctx: &ScanCtx, col: &mut Collector) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    for dir in SYSTEM_SERVICES {
        let names = ctx.sys.dir_names(dir);
        let paths: Vec<String> = capped(ctx.sys, names.into_iter(), 2000, dir)
            .filter(|n| n.ends_with(".service"))
            .map(|n| format!("{dir}/{n}"))
            .collect();
        let owned = owned_paths(ctx.sys, &paths);
        for path in paths {
            let Ok(text) = ctx.sys.read_string(&path) else { continue };
            record(ctx, col, &path);
            if owned.contains(&path) {
                continue;
            }
            let entries = parse_unit(&text);
            let get =
                |key: &str| entries.iter().find(|(_, k, _)| k == key).map(|(_, _, v)| v.clone()).unwrap_or_default();
            let (name, exec, user) = (get("Name"), get("Exec"), get("User"));
            let issues: Vec<_> =
                analyze_command(&exec, ctx.cfg).into_iter().filter(|i| i.severity >= Severity::High).collect();
            let severity = match max_severity(&issues) {
                Some(s) => s.max(Severity::Medium),
                None if has_dpkg => Severity::Low,
                None => continue,
            };
            let user = if user.is_empty() { "root".to_string() } else { user };
            let mut evidence = vec![format!("Name={name}"), format!("Exec={exec}"), format!("runs as {user}")];
            if !issues.is_empty() {
                evidence.push(reasons(&issues));
            }
            col.push(
                Finding::new(severity, MODULE, "PERS-DBUS-SYSTEM", format!("System D-Bus service of no package: {path}"))
                    .path(&path)
                    .evidence(format!("{path}\n{}", clip(&evidence.join("\n"), 800)))
                    .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                    .description("The system bus starts this program, as the user it names (root when none), as soon as any program asks for the service's name. No package installed the file.")
                    .verify(Verify::cmd("cat").arg(&path))
                    .verify(Verify::cmd("dpkg -S").arg(&path)),
            );
        }
    }
}

/// How much later than its package's file list a maintainer script may have been written by dpkg
/// itself: dpkg puts both in place at the end of one unpack.
const WRITTEN_WITH_LIST: i64 = 60;

/// Was this maintainer script written after its package was unpacked: later than the package's
/// file list (`<package>.list`, which dpkg writes at the same time), or with no file list at all?
fn written_after_unpack(ctx: &ScanCtx, path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Some(stem) = MAINTAINER_SCRIPTS.iter().find_map(|end| path.strip_suffix(end)) else { return false };
    let Ok(script) = ctx.sys.symlink_metadata(path) else { return false };
    match ctx.sys.symlink_metadata(format!("{stem}.list")) {
        Ok(list) => script.ctime() > list.ctime() + WRITTEN_WITH_LIST,
        Err(_) => true,
    }
}

/// The packages' maintainer scripts: each is recorded for the baseline (a change without an
/// upgrade of its package is reported by the comparison). A script written after its package was
/// unpacked is judged too, and a High or Critical line in it is reported, as it runs as root at
/// the next upgrade or removal. The scripts as dpkg wrote them are not judged: packages do in them
/// what only packages may do (set SUID bits, write sudo's rules, unpack base64 data).
pub(crate) fn check_maintainer_scripts(ctx: &ScanCtx, col: &mut Collector) {
    let names = ctx.sys.dir_names("/var/lib/dpkg/info");
    let scripts: Vec<String> = capped(ctx.sys, names.into_iter(), 40_000, "/var/lib/dpkg/info")
        .map(|n| format!("/var/lib/dpkg/info/{n}"))
        .filter(|p| is_maintainer_script(p))
        .collect();
    for path in scripts {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        record(ctx, col, &path);
        if !written_after_unpack(ctx, &path) {
            continue;
        }
        let (issues, lines) = script_issues(ctx, &text, false);
        let Some(severity) = max_severity(&issues) else { continue };
        col.push(
            Finding::new(severity, MODULE, "PERS-DPKG-SCRIPT", format!("A package's maintainer script holds a suspicious command: {path}"))
                .path(&path)
                .evidence(format!("{path}\n{}\n{}", clip(&lines.join("\n"), 600), reasons(&issues)))
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description("dpkg runs this script as root when the package is next upgraded, reinstalled or removed. It was written after the package was unpacked (later than the package's file list, or with none), and a line in it does what a backdoor does: one changed afterwards waits there for the next update.")
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&path)),
        );
    }
}
