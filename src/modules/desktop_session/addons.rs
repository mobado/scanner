//! Code that runs inside the desktop shell: GNOME Shell extensions, and Cinnamon's applets,
//! desklets and extensions. A user's own are listed (and are more severe when added after the
//! baseline); those in system folders must come from a package.

use super::gvdb::Setting;
use super::MODULE;
use crate::finding::{Finding, Severity};
use crate::modules::common::{capped, clip};
use crate::modules::persistence::record;
use crate::modules::{Collector, ScanCtx};
use crate::pkgverify::{verify_paths, Verdict};
use crate::verify::Verify;
use std::collections::BTreeMap;
use std::time::SystemTime;

/// A kind of add-on: its name, the setting that lists the enabled ones, which part of a list entry
/// is the add-on's id, and its folder under `.local/share` or `/usr/share`.
struct Kind {
    rule: &'static str,
    shell: &'static str,
    what: &'static str,
    setting: &'static str,
    field: usize,
    folder: &'static str,
}

const KINDS: [Kind; 4] = [
    Kind {
        rule: "PERS-GNOME-EXTENSION",
        shell: "GNOME Shell",
        what: "extension",
        setting: "/org/gnome/shell/enabled-extensions",
        field: 0,
        folder: "gnome-shell/extensions",
    },
    // "panel1:left:0:menu@cinnamon.org:0"
    Kind {
        rule: "PERS-CINNAMON-ADDON",
        shell: "Cinnamon",
        what: "applet",
        setting: "/org/cinnamon/enabled-applets",
        field: 3,
        folder: "cinnamon/applets",
    },
    // "clock@cinnamon.org:0:100:100"
    Kind {
        rule: "PERS-CINNAMON-ADDON",
        shell: "Cinnamon",
        what: "desklet",
        setting: "/org/cinnamon/enabled-desklets",
        field: 0,
        folder: "cinnamon/desklets",
    },
    Kind {
        rule: "PERS-CINNAMON-ADDON",
        shell: "Cinnamon",
        what: "extension",
        setting: "/org/cinnamon/enabled-extensions",
        field: 0,
        folder: "cinnamon/extensions",
    },
];

/// The enabled add-ons in this home folder, one finding per shell. Each is recorded in the
/// inventory, so that the baseline shows which were added later.
pub(super) fn check_own(
    ctx: &ScanCtx,
    col: &mut Collector,
    home: &str,
    database: &str,
    settings: &BTreeMap<String, Setting>,
) {
    let mut found: BTreeMap<(&str, &str), Vec<String>> = BTreeMap::new();
    for kind in KINDS {
        let Some(Setting::List(enabled)) = settings.get(kind.setting) else { continue };
        for id in enabled.iter().filter_map(|entry| entry.split(':').nth(kind.field)) {
            // an id is a folder name, never a path
            if !id.is_empty()
                && !id.contains('/')
                && id != ".."
                && ctx.sys.exists(format!("{home}/.local/share/{}/{id}", kind.folder))
            {
                found.entry((kind.rule, kind.shell)).or_default().push(format!("{home}: {} {id}", kind.what));
            }
        }
    }
    for ((rule, shell), mut addons) in found {
        addons.sort();
        addons.dedup();
        col.inventory.shell_addons.get_or_insert_default().extend(addons.iter().cloned());
        let lines: Vec<&str> = addons.iter().filter_map(|a| a.split_once(": ")).map(|(_, what)| what).collect();
        let title = if shell == "GNOME Shell" {
            format!("Own GNOME Shell extensions are switched on for {home}")
        } else {
            format!("Own Cinnamon applets or extensions are switched on for {home}")
        };
        col.push(
            Finding::new(Severity::Low, MODULE, rule, title)
                .evidence(format!("{database}\n{}", clip(&lines.join("\n"), 800)))
                .about(&addons)
                .description(format!("These are programs (JavaScript) that run inside {shell} as you and see everything on screen. Check that you installed each of them."))
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(format!("{home}/.local/share"))),
        );
    }
}

/// Add-ons in the system folders that no package installed, or that were changed.
pub(super) fn check_system(ctx: &ScanCtx, col: &mut Collector) {
    if ctx.sys.dir_names("/var/lib/dpkg/info").is_empty() {
        return;
    }
    for kind in KINDS {
        let base = format!("/usr/share/{}", kind.folder);
        for id in capped(ctx.sys, ctx.sys.dir_names(&base).into_iter(), 500, base.as_str()) {
            let folder = format!("{base}/{id}");
            let walk = ctx
                .sys
                .walk(&ctx.sys.path(&folder))
                .max_depth(4)
                .filter_map(|e| e.ok())
                .filter(|e| !e.file_type().is_dir());
            // the code and its manifest; packages generate other files when they are installed
            let files: Vec<String> = capped(ctx.sys, walk, 500, folder.as_str())
                .map(|e| ctx.sys.display(e.path()))
                .filter(|p| p.ends_with(".js") || p.ends_with("/metadata.json"))
                .collect();
            let verdicts = verify_paths(ctx.sys, &files, SystemTime::UNIX_EPOCH);
            let mut odd: Vec<String> = files
                .iter()
                .filter(|f| matches!(verdicts.get(*f), None | Some(Verdict::NotPackaged | Verdict::Differs { .. })))
                .cloned()
                .collect();
            if odd.is_empty() {
                continue;
            }
            odd.sort();
            for file in &odd {
                record(ctx, col, file);
            }
            let about: Vec<String> = odd
                .iter()
                .map(|f| {
                    format!(
                        "{f} sha256 {}",
                        ctx.sys
                            .sha256_real(&ctx.sys.path(f), 4 * 1024 * 1024)
                            .unwrap_or_else(|| "(content not checked)".into())
                    )
                })
                .collect();
            col.push(
                Finding::new(Severity::High, MODULE, "PERS-UNOWNED-EXTENSION", format!("{} {} in a system folder that no package installed: {folder}", kind.shell, kind.what))
                    .evidence(format!("{folder}\n{}", clip(&odd.join("\n"), 800)))
                    .about(about)
                    .description("Code here runs inside the desktop shell of every user who switches it on, and only packages put files here. Software installed by hand for all users does this; so does a planted program.")
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&folder))
                    .verify(Verify::cmd("dpkg -S").arg(&odd[0])),
            );
        }
    }
}

/// A user's own add-ons that the baseline does not know are more severe: they were added since.
pub fn raise_new(findings: &mut [Finding], known: &[String]) {
    for f in findings.iter_mut().filter(|f| KINDS.iter().any(|k| k.rule == f.rule)) {
        let new: Vec<String> = f
            .subjects
            .iter()
            .filter(|addon| !known.contains(addon))
            .filter_map(|addon| addon.split_once(": "))
            .map(|(_, what)| what.to_string())
            .collect();
        if !new.is_empty() {
            f.severity = f.severity.max(Severity::Medium);
            f.evidence.push_str(&format!("\nadded since the baseline: {}", clip(&new.join(", "), 400)));
        }
    }
}
