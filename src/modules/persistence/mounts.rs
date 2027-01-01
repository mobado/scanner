//! The mounts the system makes at every boot: `/etc/fstab` and local `.mount` units. A bind mount
//! (or an overlay, or an image file mounted through a loop device) over a system folder lays other
//! files over its programs and rules, so the system runs them as its own; a FUSE mount runs a
//! program as root at boot to serve it, judged as other programs started at boot are: of no
//! package Medium, changeable by others than root High.

use super::hooks::SYSTEM_PLACES;
use super::{parse_systemd_unit, record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::common::{analyze_command, capped, clip, max_severity, reasons};
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::owned_paths;
use crate::verify::Verify;

pub const FSTAB: &str = "/etc/fstab";

/// One mount, as fstab(5) or a `.mount` unit writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mount {
    pub what: String,
    pub place: String,
    pub kind: String,
    pub options: String,
}

/// fstab writes a space in a field as `\040` (and a tab, a backslash and so on in octal).
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let octal = bytes.get(i + 1..i + 4).filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)));
        match (bytes[i], octal) {
            (b'\\', Some(digits)) => {
                let value = digits.iter().fold(0u32, |n, c| n * 8 + u32::from(c - b'0'));
                out.push(u8::try_from(value).unwrap_or(b'?'));
                i += 4;
            }
            (c, _) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The mounts of an fstab, each with its line.
pub fn fstab_mounts(text: &str) -> Vec<(String, Mount)> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|line| {
            let mut fields = line.split_whitespace().map(unescape);
            let (what, place, kind) = (fields.next()?, fields.next()?, fields.next()?);
            let options = fields.next().unwrap_or_default();
            Some((line.to_string(), Mount { what, place, kind, options }))
        })
        .collect()
}

/// A `.mount` unit's mount, from its `[Mount]` section.
pub fn unit_mount(entries: &[(String, String, String)]) -> Option<Mount> {
    let get = |key: &str| {
        entries.iter().rev().find(|(s, k, _)| s == "Mount" && k == key).map(|(_, _, v)| v.clone()).unwrap_or_default()
    };
    let mount = Mount { what: get("What"), place: get("Where"), kind: get("Type"), options: get("Options") };
    (!mount.place.is_empty()).then_some(mount)
}

/// Folders besides the system's programs and rules ([`SYSTEM_PLACES`]) whose files root runs or
/// trusts: cron's and at's jobs, dpkg's records, root's home and the boot files.
const MORE_SYSTEM_PLACES: [&str; 5] = ["/var/spool/cron/", "/var/spool/at/", "/var/lib/dpkg/", "/root/", "/boot/"];

/// Whether a folder is one of the system's places, or a folder above one (`/`, `/usr`).
fn system_place(path: &str) -> bool {
    let folder = format!("{}/", path.trim_end_matches('/'));
    SYSTEM_PLACES.iter().chain(&MORE_SYSTEM_PLACES).any(|p| folder.starts_with(p) || p.starts_with(&folder))
}

/// The folders mount.fuse(8) finds a FUSE program in by its name.
const FUSE_PROGRAM_DIRS: [&str; 6] = ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"];

/// The file of a FUSE mount's program: the path it is given, or the first file of that name in the
/// folders of [`FUSE_PROGRAM_DIRS`]. `None` for a name that is in none of them.
fn fuse_program_file(ctx: &ScanCtx, program: &str) -> Option<String> {
    if program.starts_with('/') {
        return Some(program.to_string());
    }
    if program.contains('/') || program.is_empty() {
        return None;
    }
    FUSE_PROGRAM_DIRS.iter().map(|d| format!("{d}/{program}")).find(|p| ctx.sys.metadata(p).is_ok_and(|m| m.is_file()))
}

/// What is wrong with the file of a FUSE mount's program: changeable by others than root (High),
/// or installed by no package on a system with dpkg (Medium).
fn fuse_program_issue(ctx: &ScanCtx, program: &str) -> Option<(Severity, String)> {
    let file = fuse_program_file(ctx, program)?;
    let people = super::python::accounts(ctx);
    let trusted: std::collections::BTreeSet<u32> = super::python::copy_owner(ctx).into_iter().collect();
    if let Some(who) = super::python::writable_by(ctx, &people, &trusted, &file) {
        return Some((Severity::High, format!("its program {file} can be changed by others than root: {who}")));
    }
    let has_dpkg = !ctx.sys.dir_names("/var/lib/dpkg/info").is_empty();
    (has_dpkg && !owned_paths(ctx.sys, std::slice::from_ref(&file)).contains(&file))
        .then(|| (Severity::Medium, format!("its program {file} was installed by no package")))
}

/// Is this mount an image file, mounted through a loop device (`loop` among its options, or a
/// file as its source)?
fn image_mount(ctx: &ScanCtx, m: &Mount, options: &[&str]) -> bool {
    options.iter().any(|o| *o == "loop" || o.starts_with("loop="))
        || m.what.starts_with('/') && ctx.sys.metadata(&m.what).is_ok_and(|meta| meta.is_file())
}

/// The program a FUSE mount runs: `fuse.sshfs` runs `sshfs`; the old form `sshfs#user@host:/`
/// names it before the `#`. Also as the command mount.fuse(8) makes of it, without the options: a
/// key file in a home folder is how sshfs is set up, not a sign of anything.
fn fuse_command(m: &Mount) -> Option<(String, String)> {
    let program = match m.kind.strip_prefix("fuse.").or_else(|| m.kind.strip_prefix("fuseblk.")) {
        Some(program) => program.to_string(),
        None if m.kind == "fuse" || m.kind == "fuseblk" => m.what.split_once('#')?.0.to_string(),
        None => return None,
    };
    let source = m.what.split_once('#').map(|(_, s)| s).unwrap_or(&m.what);
    Some((program.clone(), format!("{program} {source} {}", m.place)))
}

/// What is wrong with one mount: (rule, level, why).
pub fn judge_mount(ctx: &ScanCtx, m: &Mount) -> Option<(&'static str, Severity, String)> {
    let options: Vec<&str> = m.options.split(',').map(str::trim).collect();
    let bind = options.iter().any(|o| *o == "bind" || *o == "rbind");
    let image = !bind && image_mount(ctx, m, &options);
    if (bind || image || m.kind == "overlay") && system_place(&m.place) {
        // a folder bound over itself (to make it read-only) lays nothing over it
        let same = m.what.trim_end_matches('/') == m.place.trim_end_matches('/');
        if !same {
            let how = if bind {
                "binds"
            } else if image {
                "mounts the image"
            } else {
                "lays an overlay of"
            };
            return Some((
                "PERS-MOUNT-BIND",
                Severity::High,
                format!("{how} {} over the system's {}", m.what, m.place),
            ));
        }
    }
    let (program, command) = fuse_command(m)?;
    let mut issues = analyze_command(&command, ctx.cfg);
    // the options that give sshfs another program to run in place of ssh
    for (key, value) in m.options.split(',').filter_map(|o| o.split_once('=')) {
        if ["ssh_command", "sshfs_command", "ssh_program"].contains(&key.trim()) {
            issues.extend(analyze_command(value, ctx.cfg));
        }
    }
    let mut why: Vec<String> = Vec::new();
    let mut severity = max_severity(&issues).filter(|s| *s >= Severity::Medium);
    if severity.is_some() {
        why.push(reasons(&issues));
    }
    if let Some((level, reason)) = fuse_program_issue(ctx, &program) {
        severity = severity.max(Some(level));
        why.push(reason);
    }
    Some(("PERS-MOUNT-FUSE", severity?, format!("the FUSE mount on {} runs {program}: {}", m.place, why.join("; "))))
}

/// Reports what is wrong with a mount of `path` (the fstab line, or the unit's settings in `shown`).
pub fn report_mount(ctx: &ScanCtx, col: &mut Collector, path: &str, m: &Mount, shown: &str) {
    let Some((rule, severity, why)) = judge_mount(ctx, m) else { return };
    let (title, description) = if rule == "PERS-MOUNT-BIND" {
        (
            format!("A mount lays other files over a system folder: {}", m.place),
            "At every boot this mount puts other files where the system's programs, settings or root's files are, so the system runs and reads them as its own while the real files stay untouched on disk. Bind mounts or image files over /usr, /etc, /lib, /root, /boot or cron's folders are not part of a normal installation; an own partition there is.",
        )
    } else {
        (
            format!("A FUSE mount runs a suspicious program at boot: {}", m.place),
            "A FUSE mount starts the program that serves it as root whenever the system mounts it, at boot for a line in /etc/fstab or an enabled .mount unit. Its program is judged as other programs started at boot are: one that no package installed is Medium, one that others than root can change High.",
        )
    };
    col.push(
        Finding::new(severity, MODULE, rule, title)
            .path(path)
            .evidence(format!("{path}\n{}\n{why}", clip(shown, 600)))
            .about([format!("{path}: {}", clip(shown, 300))])
            .description(description)
            .verify(Verify::cmd("findmnt").arg(&m.place))
            .verify(Verify::cmd("cat").arg(path)),
    );
}

/// The folders of the system's local units, where a `.mount` unit of no package can be.
const MOUNT_UNIT_DIRS: [&str; 5] = [
    "/etc/systemd/system",
    "/etc/systemd/system.attached",
    "/run/systemd/system",
    "/run/systemd/system.attached",
    "/usr/local/lib/systemd/system",
];

/// The most `.mount` units read in one folder.
const MOST_MOUNT_UNITS: usize = 2000;

/// The local `.mount` units of no package, each judged. (The units systemd makes of `/etc/fstab`
/// at boot are judged from the file itself.)
pub(crate) fn check_mount_units(ctx: &ScanCtx, col: &mut Collector) {
    let mut paths = Vec::new();
    for dir in MOUNT_UNIT_DIRS {
        let names = ctx.sys.dir_names(dir);
        paths.extend(
            capped(ctx.sys, names.into_iter(), MOST_MOUNT_UNITS, dir)
                .filter(|n| n.ends_with(".mount"))
                .map(|n| format!("{dir}/{n}")),
        );
    }
    let owned = owned_paths(ctx.sys, &paths);
    for path in paths.iter().filter(|p| !owned.contains(*p)) {
        let Ok(text) = ctx.sys.read_string(path) else { continue };
        let Some(m) = unit_mount(&parse_systemd_unit(&text)) else { continue };
        let shown = format!("What={}\nWhere={}\nType={}\nOptions={}", m.what, m.place, m.kind, m.options);
        report_mount(ctx, col, path, &m, &shown);
    }
}

/// `/etc/fstab`: recorded for the baseline, and each line judged.
pub(crate) fn check_fstab(ctx: &ScanCtx, col: &mut Collector) {
    let Ok(text) = ctx.sys.read_string(FSTAB) else { return };
    record(ctx, col, FSTAB);
    for (line, mount) in fstab_mounts(&text) {
        report_mount(ctx, col, FSTAB, &mount, &line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_are_read_as_fstab_writes_them() {
        let got = fstab_mounts("# comment\n/srv/My\\040Files /mnt/x none bind 0 0\nproc /proc proc\n");
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].1.what, "/srv/My Files");
        assert_eq!(got[0].1.options, "bind");
        assert_eq!(got[1].1.options, "");
    }

    #[test]
    fn the_program_of_a_fuse_mount() {
        let m = |what: &str, kind: &str| Mount {
            what: what.into(),
            place: "/mnt/a".into(),
            kind: kind.into(),
            options: "ro".into(),
        };
        assert_eq!(fuse_command(&m("u@h:/", "fuse.sshfs")).map(|c| c.1), Some("sshfs u@h:/ /mnt/a".into()));
        assert_eq!(fuse_command(&m("/dev/shm/x#src", "fuse")).map(|c| c.0), Some("/dev/shm/x".into()));
        assert_eq!(fuse_command(&m("/dev/sdb1", "ntfs-3g")), None);
        assert_eq!(fuse_command(&m("/dev/sdb1", "fuse")), None);
    }
}
