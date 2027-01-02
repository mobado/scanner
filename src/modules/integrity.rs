//! integrity: signs that logs were cleared or logging stopped, damaged login records, and a clock
//! that cannot be trusted (which breaks the timeline of an investigation).

use super::{Collector, ScanCtx};
use crate::clock;
use crate::finding::{Finding, Severity};
use crate::verify::Verify;
use jiff::Timestamp;
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, SystemTime};

pub const MODULE: &str = crate::names::INTEGRITY;

/// Size of one record in wtmp/btmp (struct utmp on x86_64 and arm64).
const UTMP_RECORD: usize = 384;

pub fn run(ctx: &ScanCtx, col: &mut Collector) {
    check_silenced_logs(ctx, col);
    check_journal_storage(ctx, col);
    check_empty_logs(ctx, col);
    check_wtmp(ctx, col);
    check_time_order(ctx, col);
    super::bootchain::run(ctx, col);
    if ctx.sys.is_live() {
        check_journal(ctx, col);
        check_clock(col);
    }
}

fn check_silenced_logs(ctx: &ScanCtx, col: &mut Collector) {
    let mut paths: Vec<(String, Severity)> = [
        "/var/log/auth.log",
        "/var/log/syslog",
        "/var/log/wtmp",
        "/var/log/btmp",
        "/var/log/lastlog",
        "/var/log/dpkg.log",
        "/var/log/journal",
    ]
    .iter()
    .map(|p| (p.to_string(), Severity::High))
    .collect();
    // the same homes as the other checks of a home look in: every account's, /root and /home/*,
    // each once
    let homes: Vec<String> =
        super::persistence::home_dirs(ctx, &ctx.accounts).into_iter().map(|(_, _, home)| home).collect();
    for h in &homes {
        for f in [".bash_history", ".zsh_history"] {
            paths.push((format!("{h}/{f}"), Severity::Medium));
        }
    }
    for (path, sev) in paths {
        if let Some(target) = ctx.sys.read_link(&path) {
            if target == "/dev/null" {
                col.push(
                    Finding::new(sev, MODULE, "INT-LOG-DEVNULL", format!("Log or history thrown away: {path}"))
                        .path(&path)
.evidence(format!("{path} -> /dev/null"))
                        .description("The file points to /dev/null, so nothing is saved. Intruders do this to hide what they did (some people do it for privacy).")
                        .verify(Verify::cmd("ls -l").arg(&path)),
                );
            }
        }
    }
}

/// The folders of journald's drop-ins, the first winning for a name (systemd's order).
const JOURNALD_DROPINS: [&str; 4] = [
    "/etc/systemd/journald.conf.d",
    "/run/systemd/journald.conf.d",
    "/usr/local/lib/systemd/journald.conf.d",
    "/usr/lib/systemd/journald.conf.d",
];

/// journald's setting `key` (`Storage`, `MaxLevelStore`) as it takes it: from `journald.conf`, then each drop-in (`*.conf`, by
/// name, the first folder's file for a name) overriding, the last in the `[Journal]` section of
/// each file counting: (value, the file that set it).
pub fn journal_setting(ctx: &ScanCtx, key: &str) -> Option<(String, String)> {
    let mut names: std::collections::BTreeMap<String, String> = std::collections::BTreeMap::new();
    for folder in JOURNALD_DROPINS {
        for name in ctx.sys.dir_names(folder).into_iter().filter(|n| n.ends_with(".conf")) {
            names.entry(name.clone()).or_insert_with(|| format!("{folder}/{name}"));
        }
    }
    let mut found = None;
    for path in std::iter::once("/etc/systemd/journald.conf".to_string()).chain(names.into_values()) {
        let Ok(text) = ctx.sys.read_string(&path) else { continue };
        let mut journal = false;
        for line in text.lines().map(str::trim) {
            if line.starts_with('[') {
                journal = line == "[Journal]";
            } else if let Some((name, value)) = line.split_once('=').filter(|_| journal) {
                if name.trim_end() == key {
                    found = Some((value.trim().to_string(), path.clone()));
                }
            }
        }
    }
    found
}

/// `MaxLevelStore=crit` and above keeps next to nothing: logins, sudo and the kernel's warnings are
/// all below it.
fn check_journal_level(ctx: &ScanCtx, col: &mut Collector) {
    let Some((value, path)) = journal_setting(ctx, "MaxLevelStore") else { return };
    if !["emerg", "alert", "crit", "0", "1", "2"].contains(&value.to_ascii_lowercase().as_str()) {
        return;
    }
    col.push(
        Finding::new(Severity::Medium, MODULE, "INT-JOURNAL-OFF", format!("The system journal keeps almost nothing (MaxLevelStore={value})"))
            .path(&path)
            .evidence(format!("{path}: MaxLevelStore={value}"))
            .about([format!("{path}: MaxLevelStore={value}")])
            .description("journald keeps only the gravest messages and throws the others away: logins, sudo and programs that fail are not logged. Intruders set this to work unseen; Debian keeps everything.")
            .verify(Verify::cmd("grep -rn MaxLevelStore").arg("/etc/systemd/journald.conf").fixed("/etc/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d 2>/dev/null")),
    );
}

/// `Storage=none` throws every log message away.
fn check_journal_storage(ctx: &ScanCtx, col: &mut Collector) {
    check_journal_level(ctx, col);
    let Some((value, path)) = journal_setting(ctx, "Storage") else { return };
    if !value.eq_ignore_ascii_case("none") {
        return;
    }
    col.push(
        Finding::new(Severity::Medium, MODULE, "INT-JOURNAL-OFF", "The system journal keeps nothing (Storage=none)")
            .path(&path)
            .evidence(format!("{path}: Storage={value}"))
            .about([format!("{path}: Storage={value}")])
            .description("journald throws every message away, so nothing that happens is logged (rsyslog also gets nothing it does not read itself). Intruders set this to work unseen; Debian keeps the journal.")
            .verify(Verify::cmd("grep -rn Storage").arg("/etc/systemd/journald.conf").fixed("/etc/systemd/journald.conf.d /usr/lib/systemd/journald.conf.d 2>/dev/null")),
    );
}

fn age(ctx: &ScanCtx, path: &str) -> Option<(u64, Duration)> {
    let m = ctx.sys.metadata(path).ok()?;
    let age = SystemTime::now().duration_since(m.modified().ok()?).unwrap_or_default();
    Some((m.len(), age))
}

fn check_empty_logs(ctx: &ScanCtx, col: &mut Collector) {
    for log in ["/var/log/auth.log", "/var/log/syslog", "/var/log/wtmp"] {
        let Some((len, since)) = age(ctx, log) else { continue };
        let older = age(ctx, &format!("{log}.1")).map(|(l, _)| l > 0).unwrap_or(false);
        // right after rotation a new log is briefly empty
        if len == 0 && older && since > Duration::from_secs(2 * 86_400) {
            col.push(
                Finding::new(
                    Severity::Medium,
                    MODULE,
                    "INT-LOG-EMPTY",
                    format!("Log is empty and has stayed so: {log}"),
                )
                .evidence(format!(
                    "{log} is 0 bytes (last changed {} days ago), {log}.1 has content",
                    since.as_secs() / 86_400
                ))
                .description(
                    "The log was emptied or logging stopped. Check that rsyslog runs and whether someone truncated it.",
                )
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(format!("{log}*")))
                .verify("systemctl status rsyslog systemd-journald"),
            );
        }
    }
}

/// (the size is damaged, number of completely empty records)
pub fn utmp_damage(data: &[u8]) -> (bool, usize) {
    let torn = !data.len().is_multiple_of(UTMP_RECORD);
    let zero = data.as_chunks::<UTMP_RECORD>().0.iter().filter(|r| r.iter().all(|b| *b == 0)).count();
    (torn, zero)
}

/// The last `max` bytes of a file (rounded to start at a multiple of `align`), and its size. Logs on
/// a server under attack can be gigabytes, so they are never read whole.
fn read_tail(ctx: &ScanCtx, path: &str, max: u64, align: u64) -> Option<(Vec<u8>, u64)> {
    let mut f = ctx.sys.open(path).ok()?;
    let len = f.metadata().ok()?.len();
    let mut start = len.saturating_sub(max);
    start -= start % align.max(1);
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut data = Vec::new();
    f.take(max + align).read_to_end(&mut data).ok()?;
    Some((data, len))
}

fn check_wtmp(ctx: &ScanCtx, col: &mut Collector) {
    for path in ["/var/log/wtmp", "/var/log/btmp"] {
        let Some((data, len)) = read_tail(ctx, path, 16 * 1024 * 1024, UTMP_RECORD as u64) else { continue };
        let (torn, zero) = utmp_damage(&data);
        if torn || zero > 0 {
            col.push(
                Finding::new(if torn { Severity::Medium } else { Severity::Low }, MODULE, "INT-WTMP", format!("Damaged login records in {path}"))
                    .path(path)
.evidence(format!("{path}: {len} bytes{}, {zero} empty record(s)", if torn { " (not a whole number of records)" } else { "" }))
                    .about([torn.then(|| format!("{path}: not a whole number of records")), (zero > 0).then(|| format!("{path}: {zero} empty record(s)"))].into_iter().flatten())
                    .description("Login history with holes can mean entries were erased to hide a login; a crash or power cut also does it.")
                    .verify("sudo journalctl -t systemd-logind | tail -40"),
            );
        }
    }
}

/// Login and administrator events logged within ten minutes of the given times.
pub fn logins_near(lines: &[&str], times: &[Timestamp]) -> Vec<String> {
    const SIGNS: [&str; 7] = ["sshd", "sudo", "su[", "pkexec", "polkitd", "authentication failure", "session opened"];
    lines
        .iter()
        .filter(|l| SIGNS.iter().any(|s| l.contains(s)))
        .filter(|l| {
            let stamp = l.split_whitespace().next().and_then(clock::parse_iso);
            stamp.map(|(t, _)| times.iter().any(|j| t.duration_since(*j).as_secs().abs() <= 600)).unwrap_or(false)
        })
        .take(8)
        .map(|l| crate::modules::common::clip(l, 180))
        .collect()
}

/// Backward jumps of more than an hour in an ISO-stamped log.
pub fn backward_jumps(text: &str) -> Vec<String> {
    let mut last: Option<(Timestamp, &str)> = None;
    let mut out = Vec::new();
    for line in text.lines() {
        let Some(stamp) = line.split_whitespace().next() else { continue };
        let Some((t, _)) = clock::parse_iso(stamp) else { continue };
        if let Some((prev, prev_line)) = last {
            if prev.duration_since(t).as_secs() > 3600 && out.len() < 5 {
                out.push(format!(
                    "{}\n  then: {}",
                    crate::modules::common::clip(prev_line, 140),
                    crate::modules::common::clip(line, 140)
                ));
            }
        }
        last = Some((t, line));
    }
    out
}

fn check_time_order(ctx: &ScanCtx, col: &mut Collector) {
    for log in ["/var/log/auth.log", "/var/log/syslog"] {
        let Some((data, _)) = read_tail(ctx, log, 16 * 1024 * 1024, 1) else { continue };
        let text = String::from_utf8_lossy(&data);
        let recent = crate::modules::common::recent_lines(text.lines().collect(), ctx.cfg.log_days, ctx.sys.is_live());
        let jumps = backward_jumps(&recent.join("\n"));
        if !jumps.is_empty() {
            // the times on both sides of each jump, to show what happened around them
            let times: Vec<_> = jumps
                .iter()
                .flat_map(|j| j.split_whitespace().filter_map(|w| clock::parse_iso(w).map(|(t, _)| t)))
                .collect();
            let mut evidence = jumps.join("\n");
            let near = logins_near(&recent, &times);
            if !near.is_empty() {
                evidence
                    .push_str(&format!("\nlogins and administrator actions within 10 minutes:\n{}", near.join("\n")));
            }
            col.push(
                Finding::new(Severity::Medium, MODULE, "INT-TIME-BACKWARDS", format!("Time jumps backwards in {log}"))
                    .evidence(evidence)
                    .about(jumps.iter().map(|jump| format!("{log}: {jump}")))
                    .description("Later lines carry an earlier time. The clock was set back (or lines were inserted), so the order of events can't be trusted around these points.")
                    .verify(Verify::cmd("grep -n .").arg(log).pipe(Verify::cmd("head -50")))
                    .verify("journalctl -u systemd-timesyncd --since=-28days"),
            );
        }
    }
}

/// Where `journalctl --verify` makes its temporary files. Its own choice is `/var/tmp`, which the nightly
/// service may not write: the journal was then not checked. This folder is the nightly service's and
/// the helper's own. Where it does not exist, `journalctl` uses `/var/tmp` as before.
pub const JOURNAL_TMPDIR: &str = "/run/scanner";

fn check_journal(ctx: &ScanCtx, col: &mut Collector) {
    if !ctx.sys.exists("/var/log/journal") {
        col.push(
            Finding::new(Severity::Low, MODULE, "INT-JOURNAL-VOLATILE", "The system journal is not saved across reboots")
                .evidence("/var/log/journal does not exist")
                .description("Logs disappear at every restart, so there is little to investigate afterwards. Create it with: mkdir -p /var/log/journal && systemctl restart systemd-journald (as root).")
                .verify("journalctl --list-boots"),
        );
        return;
    }
    if !ctx.privileged {
        col.note("integrity: the journal is only verified as root");
        return;
    }
    // verifying reads every journal file and can take minutes on a large journal, so it only runs in
    // the full (deep) scan, with a time limit
    let limit = ctx.cfg.journal_verify_secs;
    if !ctx.deep_pid_scan || limit == 0 {
        col.note("integrity: the journal is verified only in the full scan (it can take a minute)");
        return;
    }
    let Some(journalctl) = crate::external_tools::find_binary("journalctl") else { return };
    let temporary = [("TMPDIR", JOURNAL_TMPDIR)];
    match crate::external_tools::run_capture_with(&journalctl, &["--verify", "-q"], &temporary, limit) {
        Ok(o) => {
            if o.timed_out {
                col.gap(format!("integrity: verifying the journal was stopped after {limit} s (journal_verify_secs); run 'sudo journalctl --verify' to check all of it"));
            }
            let fails: Vec<&str> = o.stderr.lines().chain(o.stdout.lines()).filter(|l| l.starts_with("FAIL")).collect();
            let (damaged, blocked) = split_journal_fails(&fails);
            if let Some(reason) = blocked.first() {
                // The files could not be opened (a read-only service sandbox, no permission): nothing
                // is known about them, so this is a gap and not a damaged journal.
                col.gap(format!(
                    "journal: NOT CHECKED \u{2013} journalctl --verify could not open the files ({reason})"
                ));
            }
            if !damaged.is_empty() {
                let shown: Vec<&str> = damaged.into_iter().take(10).collect();
                col.push(journal_finding(&shown));
            }
        }
        Err(e) => col.note(format!("integrity: journalctl --verify could not run: {e}")),
    }
}

/// The reason in a "FAIL: <file> (<reason>)" line: the last parenthesis group, if any.
fn journal_fail_reason(line: &str) -> Option<&str> {
    let line = line.trim_end();
    let inner = line.strip_suffix(')')?;
    let start = inner.rfind('(')?;
    Some(inner[start + 1..].trim())
}

/// Whether the reason says the file could not be opened (about access), not that it is damaged.
fn is_access_reason(reason: &str) -> bool {
    let r = reason.to_ascii_lowercase();
    ["read-only file system", "permission denied", "operation not permitted"].iter().any(|a| r.contains(a))
}

/// Split "FAIL" lines of `journalctl --verify` into damaged files and the reasons (first of each
/// kind, in order, without repeats) why files could not be opened at all.
pub fn split_journal_fails<'a>(fails: &[&'a str]) -> (Vec<&'a str>, Vec<String>) {
    let mut damaged = Vec::new();
    let mut blocked: Vec<String> = Vec::new();
    for line in fails {
        match journal_fail_reason(line) {
            Some(reason) if is_access_reason(reason) => {
                if !blocked.iter().any(|b| b == reason) {
                    blocked.push(reason.to_string());
                }
            }
            _ => damaged.push(*line),
        }
    }
    (damaged, blocked)
}

/// The finding for "FAIL: /var/log/journal/..." lines. journald itself renames a file that was not
/// closed properly (crash, power loss) to "....journal~" and starts a new one.
pub fn journal_finding(failed: &[&str]) -> Finding {
    let leftovers =
        failed.iter().all(|l| l.split_whitespace().nth(1).map(|path| path.ends_with(".journal~")).unwrap_or(false));
    let (severity, title, text) = if leftovers {
        (Severity::Low, "Journal files left over from an unclean shutdown", "Only files that journald set aside itself (ending in '~') are damaged. That happens after a crash, a power cut or holding the power button, and old files are removed in time.")
    } else {
        (
            Severity::Medium,
            "The system journal fails verification",
            "Journal files are damaged. A crash can cause this; so can someone editing logs.",
        )
    };
    Finding::new(severity, MODULE, "INT-JOURNAL-CORRUPT", title)
        .about(failed)
        .evidence(failed.join("\n"))
        .description(text)
        .verify("sudo journalctl --verify")
        .verify("journalctl --list-boots | tail -20")
}

fn check_clock(col: &mut Collector) {
    let Some(timedatectl) = crate::external_tools::find_binary("timedatectl") else { return };
    let Ok(o) = crate::external_tools::run_capture(&timedatectl, &["show", "-p", "NTP", "-p", "NTPSynchronized"], 20)
    else {
        return;
    };
    let value = |k: &str| {
        o.stdout.lines().find_map(|l| l.strip_prefix(k).and_then(|v| v.strip_prefix('=')).map(|v| v.trim().to_string()))
    };
    if value("NTPSynchronized").as_deref() == Some("no") {
        let off = value("NTP").as_deref() == Some("no");
        col.push(
            Finding::new(if off { Severity::Medium } else { Severity::Low }, MODULE, "INT-CLOCK", if off { "Automatic time setting is switched off" } else { "The clock is not synchronised right now" })
                .evidence(o.stdout.trim().to_string())
                .description("A wrong clock makes logs misleading and can break certificate checks. Switch on with: timedatectl set-ntp true (as root).")
                .verify("timedatectl status")
                .verify("timedatectl timesync-status"),
        );
    }
}
