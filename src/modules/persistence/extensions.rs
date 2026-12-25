//! systemd's system extensions (`systemd-sysext`) and configuration extensions (`systemd-confext`):
//! images or folders whose files are laid over `/usr` and `/opt`, or over `/etc`, as if the system
//! had shipped them. Debian installs none and leaves both services off.

use super::{record, MODULE};
use crate::finding::{Finding, Severity};
use crate::modules::{Collector, ScanCtx};
use crate::verify::Verify;

/// One kind of extension: where it is looked for, as Debian 13's systemd-sysext(8) names the
/// folders, its service, the folders it lays files over and where a folder extension keeps its
/// release file.
struct Kind {
    name: &'static str,
    folders: &'static [&'static str],
    service: &'static str,
    over: &'static [&'static str],
    release: &'static str,
}

const KINDS: [Kind; 2] = [
    Kind {
        name: "system extension",
        folders: &["/etc/extensions", "/run/extensions", "/var/lib/extensions"],
        service: "systemd-sysext.service",
        over: &["/usr", "/opt"],
        release: "usr/lib/extension-release.d",
    },
    Kind {
        name: "configuration extension",
        folders: &["/run/confexts", "/var/lib/confexts", "/usr/lib/confexts", "/usr/local/lib/confexts"],
        service: "systemd-confext.service",
        over: &["/etc"],
        release: "etc/extension-release.d",
    },
];

/// At most this many entries of one folder are reported; the rest are counted.
const SHOWN: usize = 50;

/// Is the service switched on at boot: a link to it in a `.wants` folder of systemd's?
fn switched_on(ctx: &ScanCtx, unit: &str) -> bool {
    ["/etc/systemd/system", "/usr/lib/systemd/system"].iter().any(|dir| {
        ctx.sys
            .dir_names(dir)
            .into_iter()
            .filter(|name| name.ends_with(".wants"))
            .any(|wants| ctx.sys.symlink_metadata(format!("{dir}/{wants}/{unit}")).is_ok())
    })
}

/// The folders that an overlay is mounted on now, from init's table of mounts.
fn overlaid(ctx: &ScanCtx) -> Vec<String> {
    let table = ctx.sys.read_string_max("/proc/1/mountinfo", 4 * 1024 * 1024).unwrap_or_default();
    table
        .lines()
        .filter_map(|line| {
            let (before, after) = line.split_once(" - ")?;
            let point = before.split_whitespace().nth(4)?;
            (after.split_whitespace().next() == Some("overlay")).then(|| point.to_string())
        })
        .collect()
}

pub(super) fn check_extensions(ctx: &ScanCtx, col: &mut Collector) {
    let mounted = overlaid(ctx);
    for Kind { name: kind, folders, service, over, release } in KINDS {
        let on = switched_on(ctx, service);
        let laid = over.iter().any(|place| mounted.iter().any(|m| m == place));
        // a layer that lies there now while no folder holds an extension: loaded, then removed
        let empty = folders.iter().all(|folder| ctx.sys.dir_names(folder).is_empty());
        // a file that would explain it, named and not trusted: anyone with root can make it
        let explained = crate::exceptions::LAYER_EXPLAINED_BY.iter().find(|p| ctx.sys.symlink_metadata(p).is_ok());
        if empty {
            for place in over.iter().filter(|place| mounted.iter().any(|m| m == *place)) {
                let service_name = service.trim_end_matches(".service");
                let (severity, evidence, why) = match explained {
                    Some(file) => (
                        Severity::Low,
                        format!("{place}: an overlay in the mount table\nnone of {} holds a {kind}\n{file} is there, which a live system or a container has", folders.join(", ")),
                        format!("{file} is there, which a live system or a container has and which would explain the layer; anyone with root can also make that file, so check that this computer is one"),
                    ),
                    None => (
                        Severity::High,
                        format!("{place}: an overlay in the mount table\nnone of {} holds a {kind}", folders.join(", ")),
                        "A live system or a container would explain it, and this is neither".to_string(),
                    ),
                };
                col.push(
                    Finding::new(severity, MODULE, "PERS-SYSEXT", format!("A layer lies over {place}, and no {kind} is installed"))
                        .path(place)
                        .evidence(evidence)
                        .about([format!("{place} layer without {kind}")])
                        .description(format!("Files are laid over {place} as a {kind} lays them, but the folders such files are kept in are empty. That is what a {kind} looks like that was loaded and then deleted to hide it: its programs still take the place of the system's until the next start or `{service_name} unmerge`. {why}."))
                        .verify(Verify::cmd("findmnt").arg(place))
                        .verify(Verify::cmd(if kind.starts_with("system") { "systemd-sysext status" } else { "systemd-confext status" })),
                );
            }
        }
        for folder in folders {
            let names = ctx.sys.dir_names(folder);
            let left = names.len().saturating_sub(SHOWN);
            for name in names.into_iter().take(SHOWN) {
                let path = format!("{folder}/{name}");
                let Ok(meta) = ctx.sys.symlink_metadata(&path) else { continue };
                let what = if meta.file_type().is_symlink() {
                    format!("link to {}", ctx.sys.read_link(&path).unwrap_or_default())
                } else if meta.is_dir() {
                    // the small file that names it is kept for the baseline, not the files it holds
                    for file in ctx.sys.dir_names(format!("{path}/{release}")) {
                        record(ctx, col, &format!("{path}/{release}/{file}"));
                    }
                    "folder".to_string()
                } else {
                    format!("image, {} bytes", meta.len())
                };
                let (severity, state) = if laid {
                    (Severity::High, format!("{kind}s are laid over {} now", over.join(" and ")))
                } else if on {
                    (
                        Severity::High,
                        format!("{service} is switched on, so it is laid over {} at every start", over.join(" and ")),
                    )
                } else {
                    (
                        Severity::Medium,
                        format!(
                            "{service} is off; `{} merge` would lay it over {}",
                            service.trim_end_matches(".service"),
                            over.join(" and ")
                        ),
                    )
                };
                col.push(
                    Finding::new(severity, MODULE, "PERS-SYSEXT", format!("A systemd {kind} is installed: {path}"))
                        .path(&path)
                        .evidence(format!("{path}: {what}\n{state}"))
                        .about([format!("{path} {what}")])
                        .description(format!("The files of a {kind} appear in {} as if Debian had installed them, and dpkg does not know them: a program in it can take the place of a system command. Debian installs none. Remove it unless you put it there yourself.", over.join(" and ")))
                        .verify(Verify::cmd("ls -la").arg(folder))
                        .verify(Verify::cmd(if kind.starts_with("system") { "systemd-sysext status" } else { "systemd-confext status" })),
                );
            }
            if left > 0 {
                col.push(
                    Finding::new(
                        Severity::Medium,
                        MODULE,
                        "PERS-SYSEXT",
                        format!("{left} more systemd {kind}s in {folder}"),
                    )
                    .path(folder)
                    .evidence(format!("{folder}: {left} more entries than the {SHOWN} shown"))
                    .about([format!("{folder} {left} more")])
                    .description(format!("Only the first {SHOWN} of a folder are shown one by one."))
                    .verify(Verify::cmd("ls -la").arg(folder)),
                );
            }
        }
    }
}
