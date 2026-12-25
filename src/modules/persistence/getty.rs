//! A text console that logs a user in by itself: `agetty --autologin USER` in a systemd unit or in
//! a drop-in for `getty@`/`serial-getty@`. Whoever reaches the console or the serial line gets that
//! user's shell without a password: root's is High, that of a user who can become root (a member of
//! a group that gives root power) Medium, any other Low. An unchanged file of a package says
//! nothing (Debian's own getty units log no one in).

use super::extra::collect_accounts;
use super::systemd::parse_systemd_unit;
use super::MODULE;
use crate::finding::{Finding, Severity};
use crate::modules::common::{clip, split_quoted};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{verify_paths, Verdict};
use crate::verify::Verify;
use std::time::SystemTime;

/// The folders system units are read from, and whether the files in them are a package's.
const UNIT_DIRS: [(&str, bool); 7] = [
    ("/etc/systemd/system.control", false),
    ("/run/systemd/system.control", false),
    ("/etc/systemd/system", false),
    ("/run/systemd/system", false),
    ("/usr/local/lib/systemd/system", false),
    ("/usr/lib/systemd/system", true),
    ("/lib/systemd/system", true),
];
/// At most this many unit files and drop-ins are read, each up to this size.
const UNIT_FILES: usize = 5000;
const UNIT_BYTES: u64 = 1024 * 1024;

/// agetty's short options that take a value (`8a:cC:d:Ef:hH:iI:Jl:L::mnNo:pP:r:Rst:Uw`).
const VALUE_OPTIONS: &str = "aCdfHIlopPrt";
/// Its long options that take a value, besides `--autologin`.
const LONG_VALUES: [&str; 10] = [
    "chdir",
    "issue-file",
    "init-string",
    "login-program",
    "login-options",
    "nice",
    "chroot",
    "timeout",
    "erase-chars",
    "kill-chars",
];

/// The user `agetty` logs in by itself in one command line, if any.
pub fn autologin_user(command: &str) -> Option<String> {
    let mut words = split_quoted(command);
    let first = words.first()?.clone();
    let prefixes: String = first.chars().take_while(|c| "-@:+!".contains(*c)).collect();
    words[0] = first[prefixes.len()..].to_string();
    if prefixes.contains('@') && words.len() > 1 {
        // `@/sbin/agetty getty ...`: the second word is only the name the program sees
        words.remove(1);
    }
    let program = words.first()?.rsplit('/').next()?;
    if !matches!(program, "agetty" | "getty") {
        return None;
    }
    let mut args = words[1..].iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            return None;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (name, value) = long.split_once('=').map_or((long, None), |(n, v)| (n, Some(v)));
            if name == "autologin" {
                return value.map(str::to_string).or_else(|| args.next().cloned());
            }
            if value.is_none() && LONG_VALUES.contains(&name) {
                args.next();
            }
            continue;
        }
        let Some(cluster) = arg.strip_prefix('-').filter(|c| !c.is_empty()) else { continue };
        for (at, c) in cluster.char_indices() {
            if c == 'L' {
                // an optional value, only attached
                break;
            }
            if VALUE_OPTIONS.contains(c) {
                let rest = &cluster[at + c.len_utf8()..];
                let value = if rest.is_empty() { args.next().cloned() } else { Some(rest.to_string()) };
                if c == 'a' {
                    return value;
                }
                break;
            }
        }
    }
    None
}

/// The unit files and drop-ins to read: (path, whether a package may own it).
fn unit_files(ctx: &ScanCtx, col: &mut Collector) -> Vec<(String, bool)> {
    let mut out = Vec::new();
    for (dir, packaged) in UNIT_DIRS {
        for name in ctx.sys.dir_names(dir) {
            let path = format!("{dir}/{name}");
            if name.ends_with(".service") {
                out.push((path, packaged));
            } else if name.ends_with(".service.d") {
                let confs = ctx.sys.dir_names(&path).into_iter().filter(|n| n.ends_with(".conf"));
                out.extend(confs.map(|n| (format!("{path}/{n}"), packaged)));
            }
        }
    }
    if out.len() > UNIT_FILES {
        col.note(format!("Automatic console login: only the first {UNIT_FILES} of {} unit files were read", out.len()));
        out.truncate(UNIT_FILES);
    }
    out
}

/// Whether the file is a package's and unchanged.
fn unchanged_package_file(ctx: &ScanCtx, path: &str) -> bool {
    matches!(
        verify_paths(ctx.sys, &[path.to_string()], SystemTime::UNIX_EPOCH).remove(path),
        Some(Verdict::Upgraded { .. } | Verdict::MatchesButNoUpgrade { .. })
    )
}

pub(super) fn check_console_autologin(ctx: &ScanCtx, col: &mut Collector) {
    let mut found: Vec<(String, String, String)> = Vec::new();
    for (path, packaged) in unit_files(ctx, col) {
        let Ok(text) = ctx.sys.read_string_max(&path, UNIT_BYTES) else { continue };
        let logins: Vec<(String, String)> = parse_systemd_unit(&text)
            .into_iter()
            .filter(|(section, key, _)| section.eq_ignore_ascii_case("Service") && key.starts_with("Exec"))
            .filter_map(|(_, key, value)| autologin_user(&value).map(|user| (format!("{key}={value}"), user)))
            .collect();
        if logins.is_empty() || (packaged && unchanged_package_file(ctx, &path)) {
            continue;
        }
        found.extend(logins.into_iter().map(|(line, user)| (path.clone(), line, user)));
    }
    if found.is_empty() {
        return;
    }
    let accounts = collect_accounts(ctx, &ctx.accounts);
    for (path, line, user) in found {
        let account = accounts.iter().find(|a| a.name == user);
        let (severity, who) = match account {
            _ if user == "root" => (Severity::High, "root".to_string()),
            Some(a) if a.uid == 0 => (Severity::High, format!("{user}, who has root's user id 0")),
            Some(a) if !a.groups.is_empty() => {
                (Severity::Medium, format!("{user}, who can become root (group {})", a.groups.join(", ")))
            }
            _ => (Severity::Low, user.clone()),
        };
        col.push(
            Finding::new(severity, MODULE, "PERS-GETTY-AUTOLOGIN", format!("A text console logs {who} in by itself: {path}"))
                .about([format!("{path}: {user}")])
                .evidence(clip(&format!("{path}\n{line}"), 900))
                .description(format!("agetty's --autologin gives whoever reaches this console (or serial line) the shell of {who} without a password. Remove the option or the drop-in if you did not set it up."))
                .verify(Verify::cmd("cat").arg(&path)),
        );
    }
}
