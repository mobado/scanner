//! systemd's tmpfiles.d, PAM's pam_env.conf, the name service switch and bash's completion scripts:
//! places that start or shape what runs at boot or in every shell. They are recorded for the
//! baseline, and a tmpfiles line that writes where root keeps its rules and keys is judged.

use super::{listed, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::clip;
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// The folders systemd-tmpfiles reads at boot, in its order. The ones in /etc, /run and /usr/local
/// are recorded; /usr/lib belongs to the packages, whose files the package checks compare.
const TMPFILES_DIRS: [&str; 4] =
    ["/etc/tmpfiles.d", "/run/tmpfiles.d", "/usr/local/lib/tmpfiles.d", "/usr/lib/tmpfiles.d"];

/// Where a line of tmpfiles may not write: root's rules, its timed jobs, systemd's units and root's
/// keys. Whatever writes there runs as root, or logs in as root.
const GUARDED: [&str; 4] = ["/etc/sudoers.d", "/etc/cron", "/etc/systemd", "/root/.ssh"];

/// Single files of these places, recorded for the baseline.
const FILES: [&str; 2] = ["/etc/security/pam_env.conf", "/etc/nsswitch.conf"];

/// What a tmpfiles line does to its path, from its type (the letter, without `+`, `!`, `-`, `=`,
/// `~` or `^`): `None` for the types that only remove, exclude or age files.
fn changes(kind: &str) -> Option<&'static str> {
    let letter = kind.trim_end_matches(['+', '!', '-', '=', '~', '^']);
    Some(match letter {
        "f" | "F" | "w" => "writes a file",
        "C" => "copies files",
        "L" => "makes a link",
        "d" | "D" | "v" | "q" | "Q" => "makes a folder",
        "p" | "c" | "b" => "makes a special file",
        "z" | "Z" => "sets owner and mode",
        "t" | "T" | "h" | "H" | "a" | "A" => "sets attributes or access rules",
        _ => return None,
    })
}

/// A tmpfiles line that writes in [`GUARDED`]: (what it does, the path).
pub fn guarded_change(line: &str) -> Option<(&'static str, String)> {
    let line = line.trim();
    if line.is_empty() || line.starts_with('#') {
        return None;
    }
    let mut words = line.split_whitespace();
    let what = changes(words.next()?)?;
    let path = words.next()?;
    let inside = GUARDED
        .iter()
        .any(|g| path == *g || path.starts_with(&format!("{g}/")) || (*g == "/etc/cron" && path.starts_with(g)));
    inside.then(|| (what, path.to_string()))
}

pub fn check_tmpfiles(ctx: &ScanCtx, col: &mut Collector) {
    for path in FILES {
        record(ctx, col, path);
    }
    for name in listed(ctx, col, "/etc/bash_completion.d") {
        record(ctx, col, &format!("/etc/bash_completion.d/{name}"));
    }
    let mut files: Vec<String> = Vec::new();
    for dir in TMPFILES_DIRS {
        for name in listed(ctx, col, dir).into_iter().filter(|n| n.ends_with(".conf")) {
            let path = format!("{dir}/{name}");
            if !dir.starts_with("/usr/lib/") {
                record(ctx, col, &path);
            }
            files.push(path);
        }
    }
    // a file a package owns as it is: its lines are the package's (systemd's provision.conf writes
    // root's keys from a credential); a change of it is the package checks' to report
    let owned = crate::pkgverify::packages_of(ctx.sys, &files);
    for path in files.iter().filter(|p| !owned.contains_key(*p)) {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        let found: Vec<(usize, &str, &'static str, String)> = text
            .lines()
            .enumerate()
            .filter_map(|(i, line)| guarded_change(line).map(|(what, target)| (i + 1, line.trim(), what, target)))
            .collect();
        if found.is_empty() {
            continue;
        }
        let lines: Vec<String> = found.iter().map(|(n, line, _, _)| format!("{path}:{n}: {line}")).collect();
        let targets: Vec<String> = found.iter().map(|(_, _, what, target)| format!("{what} in {target}")).collect();
        col.push(
            Finding::new(Severity::High, MODULE, "PERS-TMPFILES", format!("A tmpfiles rule writes where root keeps its rules or keys: {path}"))
                .path(path)
                .evidence(clip(&lines.join("\n"), 800))
                .about(found.iter().map(|(_, line, _, _)| format!("{path}: {line}")))
                .description(format!(
                    "systemd-tmpfiles carries out these lines as root at every boot ({}). A file in /etc/sudoers.d, /etc/cron*, /etc/systemd or /root/.ssh written this way gives root, or a login as root, and comes back after it is removed. No package owns this file as it is.",
                    targets.join("; ")
                ))
                .verify(Verify::cmd("cat").arg(path))
                .verify(Verify::cmd("dpkg -S").arg(path).fixed("2>/dev/null || echo 'not from any package'")),
        );
    }
}
