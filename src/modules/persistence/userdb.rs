//! systemd's userdb drop-in folders: accounts (`NAME.user`), groups (`NAME.group`) and
//! memberships (`USER:GROUP.membership`) beside `/etc/passwd` and `/etc/group`. `libnss-systemd`
//! hands them to every program that asks the name service, sudo and polkit among them, when
//! `nsswitch.conf` asks `systemd`; Debian installs none of these files.

use super::extra::PRIVILEGED_GROUPS;
use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// The folders, in the order systemd reads them (nss-systemd(8), userdb).
const USERDB_DIRS: [&str; 5] =
    ["/etc/userdb", "/run/userdb", "/run/host/userdb", "/usr/local/lib/userdb", "/usr/lib/userdb"];

/// At most this many files of one folder are read, each up to this size.
const USERDB_FILES: usize = 500;
const USERDB_BYTES: u64 = 64 * 1024;

/// Does `nsswitch.conf` ask systemd for accounts or groups (so that these files count)?
fn read_by_nss(ctx: &ScanCtx) -> bool {
    let text = ctx.sys.read_string_max("/etc/nsswitch.conf", USERDB_BYTES).unwrap_or_default();
    text.lines().any(|line| {
        let line = line.split('#').next().unwrap_or("");
        let Some((db, sources)) = line.split_once(':') else { return false };
        matches!(db.trim(), "passwd" | "group") && sources.split_whitespace().any(|s| s == "systemd")
    })
}

/// The strings of a JSON array field (`"memberOf"`, `"members"`).
fn strings(value: &serde_json::Value, key: &str) -> Vec<String> {
    value
        .get(key)
        .and_then(|v| v.as_array())
        .into_iter()
        .flatten()
        .filter_map(|v| v.as_str().map(String::from))
        .collect()
}

/// What one file adds, and how serious it is where the name service reads it.
fn judge(ctx: &ScanCtx, path: &str, name: &str) -> Option<(Severity, String)> {
    if let Some((user, group)) = name.strip_suffix(".membership").and_then(|n| n.split_once(':')) {
        let severity = if PRIVILEGED_GROUPS.contains(&group) { Severity::High } else { Severity::Low };
        return Some((severity, format!("makes {user} a member of the group {group}")));
    }
    let text = ctx.sys.read_string_max(path, USERDB_BYTES).ok()?;
    let record: serde_json::Value = serde_json::from_str(&text).unwrap_or(serde_json::Value::Null);
    if name.ends_with(".user") {
        let user = record.get("userName").and_then(|v| v.as_str()).unwrap_or("?");
        let uid = record.get("uid").and_then(|v| v.as_u64());
        let groups = strings(&record, "memberOf");
        let privileged: Vec<&String> = groups.iter().filter(|g| PRIVILEGED_GROUPS.contains(&g.as_str())).collect();
        let mut what = format!("adds the account {user}");
        if let Some(uid) = uid {
            what.push_str(&format!(" with UID {uid}"));
        }
        if !groups.is_empty() {
            what.push_str(&format!(", a member of {}", groups.join(", ")));
        }
        let severity = if uid == Some(0) || !privileged.is_empty() { Severity::High } else { Severity::Medium };
        return Some((severity, what));
    }
    if name.ends_with(".group") {
        let group = record.get("groupName").and_then(|v| v.as_str()).unwrap_or("?");
        let members = strings(&record, "members");
        let severity =
            if PRIVILEGED_GROUPS.contains(&group) && !members.is_empty() { Severity::High } else { Severity::Low };
        return Some((severity, format!("adds the group {group} with the members {}", members.join(", "))));
    }
    None
}

pub(super) fn check_userdb(ctx: &ScanCtx, col: &mut Collector) {
    let counts = read_by_nss(ctx);
    for dir in USERDB_DIRS {
        let names: Vec<String> =
            crate::modules::common::capped(ctx.sys, ctx.sys.dir_names(dir).into_iter(), USERDB_FILES, dir).collect();
        for name in &names {
            let path = format!("{dir}/{name}");
            // `UID.user` and `GID.group` are links to the named file beside them, which is judged
            // itself; any other link is judged as the file it is
            if let Some(target) = ctx.sys.read_link(&path) {
                let beside = target.strip_prefix(&format!("{dir}/")).unwrap_or(&target);
                // only systemd's index by number (`1000.user`, `1000.group`); a membership is its
                // name, whatever it leads to
                let index = name
                    .strip_suffix(".user")
                    .or_else(|| name.strip_suffix(".group"))
                    .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()));
                let judged_beside = index
                    && !beside.contains('/')
                    && names.iter().any(|n| n == beside)
                    && ctx.sys.symlink_metadata(format!("{dir}/{beside}")).is_ok_and(|m| m.is_file())
                    && [".user", ".group"].iter().any(|kind| beside.ends_with(kind));
                if judged_beside {
                    continue;
                }
            }
            let name = name.as_str();
            let Some((severity, what)) = judge(ctx, &path, name) else { continue };
            record(ctx, col, &path);
            let (severity, state) = if counts {
                (severity, "nsswitch.conf asks systemd, so every program that looks accounts up sees this")
            } else {
                (Severity::Low, "nsswitch.conf does not ask systemd now, so it has no effect until it does")
            };
            col.push(
                Finding::new(severity, MODULE, "PERS-USERDB", format!("A userdb file {what}: {path}"))
                    .path(&path)
                    .evidence(format!("{path}: {what}\n{state}"))
                    .about([format!("{path} {what}")])
                    .description("systemd's userdb folders add accounts, groups and memberships that /etc/passwd and /etc/group do not show; sudo and polkit see them through libnss-systemd. Membership of sudo, adm, docker or the like this way is root that `cat /etc/group` hides. Debian installs none of these files.")
                    .verify(Verify::cmd("ls -l").arg(dir))
                    .verify(Verify::cmd("userdbctl user")),
            );
        }
    }
}
