//! SysV init scripts. Debian 13 still has `systemd-sysv-generator`: a script in /etc/init.d with
//! an `S` link in /etc/rc2.d … rc5.d becomes a unit (in /run/systemd/generator.late) that root
//! runs at every boot. The scripts are read here, where they are, and the generated units are not
//! read a second time.

use super::rules::script_issues;
use super::{check_perms, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{capped, clip, max_severity, reasons};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;
use std::collections::{BTreeMap, BTreeSet};

const INIT_D: &str = "/etc/init.d";
/// The runlevel folders; a script linked as `S…` in one of these starts at boot.
const RUNLEVELS: [&str; 8] =
    ["/etc/rcS.d", "/etc/rc0.d", "/etc/rc1.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d", "/etc/rc6.d"];
/// The runlevels the generator starts scripts for at boot (and rcS, which older systems used).
const BOOT: [&str; 5] = ["/etc/rcS.d", "/etc/rc2.d", "/etc/rc3.d", "/etc/rc4.d", "/etc/rc5.d"];
/// The most entries read from each folder.
const ENTRIES: usize = 500;

/// The init scripts: path -> whether a boot runlevel starts it. The scripts in /etc/init.d, and
/// whatever a runlevel link leads to, also outside /etc/init.d.
fn init_scripts(ctx: &ScanCtx) -> BTreeMap<String, bool> {
    let mut scripts: BTreeMap<String, bool> = BTreeMap::new();
    let names = ctx.sys.dir_names(INIT_D);
    for name in capped(ctx.sys, names.into_iter(), ENTRIES, INIT_D) {
        // README and the like are no scripts; `.` files are left by editors
        if name == "README" || name.starts_with('.') {
            continue;
        }
        let path = format!("{INIT_D}/{name}");
        if ctx.sys.metadata(&path).is_ok_and(|m| m.is_file()) {
            scripts.insert(path, false);
        }
    }
    for folder in RUNLEVELS {
        let names = ctx.sys.dir_names(folder);
        for name in capped(ctx.sys, names.into_iter(), ENTRIES, folder) {
            let link = format!("{folder}/{name}");
            let Some(written) = ctx.sys.read_link(&link) else { continue };
            let target = crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&link, &written));
            if !ctx.sys.metadata(&target).is_ok_and(|m| m.is_file()) {
                continue;
            }
            let starts = name.starts_with('S') && BOOT.contains(&folder);
            *scripts.entry(target).or_insert(false) |= starts;
        }
    }
    scripts
}

/// The runlevel links that lead to `script`.
fn links_to(ctx: &ScanCtx, script: &str) -> Vec<String> {
    let mut out = Vec::new();
    for folder in RUNLEVELS {
        for name in ctx.sys.dir_names(folder).into_iter().take(ENTRIES) {
            let link = format!("{folder}/{name}");
            if let Some(written) = ctx.sys.read_link(&link) {
                if crate::pkgverify::tidy(&ctx.sys.resolve_link_target(&link, &written)) == script {
                    out.push(format!("{link} -> {written}"));
                }
            }
        }
    }
    out
}

/// Every init script is recorded for the baseline; a suspicious one is reported (a package's only
/// when it is a clear backdoor: debsums checks the rest), and one of no package is Medium when a
/// boot runlevel starts it and Low otherwise.
pub(crate) fn check_init_scripts(ctx: &ScanCtx, col: &mut Collector) {
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    let scripts = init_scripts(ctx);
    let paths: Vec<String> = scripts.keys().cloned().collect();
    let owned = owned_paths(ctx.sys, &paths);
    let mut seen = BTreeSet::new();
    for (path, starts) in scripts {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        if !seen.insert(path.clone()) {
            continue;
        }
        record(ctx, col, &path);
        check_perms(ctx, col, &path, "PERS-INIT-SCRIPT", "Init script");
        let (issues, lines) = script_issues(ctx, &text, false);
        let packaged = owned.contains(&path);
        let (severity, why) = match max_severity(&issues) {
            Some(s) if !packaged || s == Severity::Critical => (s, format!("Suspicious: {}.", reasons(&issues))),
            None if has_dpkg && !packaged => {
                (if starts { Severity::Medium } else { Severity::Low }, "No package installed it.".to_string())
            }
            _ => continue,
        };
        let state = if starts { "started at boot" } else { "not started at boot" };
        let links = links_to(ctx, &path);
        let shown = if lines.is_empty() { String::new() } else { format!("\n{}", clip(&lines.join("\n"), 600)) };
        col.push(
            Finding::new(severity, MODULE, "PERS-INIT-SCRIPT", format!("Init script to check: {path}"))
                .path(&path)
                .evidence(format!("{path} ({state}){}{shown}", links.iter().map(|l| format!("\n{l}")).collect::<String>()))
                .about([format!("{path} content {}", crate::finding::fingerprint(&text))])
                .about(lines.iter().map(|l| format!("{path}: {l}")))
                .description(format!("systemd still runs SysV init scripts: one in /etc/init.d with an S link in /etc/rc2.d to rc5.d runs as root at every boot. {why}"))
                .verify(Verify::cmd("cat").arg(&path))
                .verify(Verify::cmd("ls -l").arg("/etc/rc2.d"))
                .verify(Verify::cmd("dpkg -S").arg(&path)),
        );
    }
}
