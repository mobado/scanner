//! The automatic baseline: after its first complete run, the nightly scan saves a baseline of the
//! machine, and every later scan compares against it, so nobody has to remember to save one.
//! Only the nightly scan writes it ([`crate::scan::Upkeep::Keep`]); a change made by anything
//! else is reported as `CFG-BASELINE-CHANGED`.

use crate::baseline::Baseline;
use crate::modules::ModuleId;
use crate::report::Report;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Path of the automatic baseline (readable by root only; the folder has mode 0700).
pub const DEFAULT_PATH: &str = crate::names::AUTOMATIC_BASELINE;

pub fn default_path() -> PathBuf {
    PathBuf::from(DEFAULT_PATH)
}

/// The automatic baseline, if it exists and this user can read it.
pub fn default_if_exists() -> Option<PathBuf> {
    let p = default_path();
    p.is_file().then_some(p)
}

/// The result of `auto_save`.
#[derive(Debug, Clone, PartialEq)]
pub enum AutoBaseline {
    /// A baseline already exists, or this is not a scan of the live system: nothing to do.
    NotNeeded,
    /// A new baseline was saved here.
    Saved(PathBuf),
    /// An existing baseline lacked these parts and they were added from this scan.
    Completed(PathBuf, Vec<String>),
    /// Not saved, with the reason (shown to the user).
    Skipped(String),
}

/// Save a baseline after the first complete scan as root. It is deliberately not saved when the
/// scan is incomplete or found something serious: a baseline of a compromised system would make
/// the intrusion look normal.
pub fn auto_save(report: &Report) -> AutoBaseline {
    auto_save_to(report, &default_path())
}

/// [`auto_save`] to this file.
pub fn auto_save_to(report: &Report, path: &std::path::Path) -> AutoBaseline {
    auto_save_written(report, path).0
}

/// The core modules that ran but did not look at everything (`limited`), or failed: a baseline made
/// from such a scan would count what they did not see as known. With the reason, naming them.
fn not_everything_seen(report: &Report) -> Option<String> {
    let cut = report.cut_by_time();
    if !cut.is_empty() {
        return Some(format!(
            "No baseline saved, completed or updated automatically, because {} did not finish within the time limit: what they did not see would count as known or as gone the next night.",
            cut.join(", ")
        ));
    }
    let names: Vec<String> = report
        .module_status
        .iter()
        .filter(|s| ModuleId::CORE.iter().any(|m| m.id() == s.module))
        .filter_map(|s| match s.outcome.as_str() {
            "failed" => Some(format!("{} (failed)", s.module)),
            // a gap that concerns nothing the baseline records does not keep it from being saved
            "limited" => {
                let mut relevant = s.gaps.iter().filter(|g| !s.not_in_baseline.contains(g));
                relevant.next().map(|first| {
                    format!("{} (limited: {})", s.module, crate::display::clip(&crate::display::line(first), 120))
                })
            }
            _ => None,
        })
        .collect();
    (!names.is_empty()).then(|| {
        format!(
            "No baseline saved or completed automatically, because {} did not look at everything: what they did not see would count as known the next night. Look at what they say they could not check; a baseline can still be saved by hand with --baseline-save.",
            names.join("; ")
        )
    })
}

/// [`auto_save_to`], plus the SHA-256 of the file it wrote, if it wrote one.
pub fn auto_save_written(report: &Report, path: &std::path::Path) -> (AutoBaseline, Option<String>) {
    if report.scan_root != "/" {
        return (AutoBaseline::NotNeeded, None);
    }
    if path.exists() {
        return complete_existing(report, path);
    }
    auto_save_new(report, path)
}

fn auto_save_new(report: &Report, path: &std::path::Path) -> (AutoBaseline, Option<String>) {
    let skipped = |why: String| (AutoBaseline::Skipped(why), None);
    if !report.running_as_root {
        return skipped("No baseline yet – the nightly scan saves one by itself.".into());
    }
    let missing: Vec<&str> =
        ModuleId::CORE.iter().map(|m| m.id()).filter(|id| !report.modules.iter().any(|m| m == id)).collect();
    if !missing.is_empty() {
        return skipped(format!("No baseline yet – it is saved after a scan that includes {}.", missing.join(", ")));
    }
    if let Some(why) = not_everything_seen(report) {
        return skipped(why);
    }
    if report.summary.critical > 0 || report.summary.high > 0 {
        return skipped(
            "No baseline saved automatically because this scan found critical or high findings – a baseline taken now would treat them as normal. Check them first; the nightly scan saves it once a scan is clean, or save one as root with --baseline-save.".into(),
        );
    }
    if let Some(dir) = path.parent() {
        if let Err(e) = std::fs::create_dir_all(dir) {
            return skipped(format!("The automatic baseline could not be saved: {e}"));
        }
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
    }
    match Baseline::from_report(report).save(path) {
        Ok(digest) => (AutoBaseline::Saved(path.to_path_buf()), Some(digest)),
        Err(e) => skipped(format!("The automatic baseline could not be saved: {e}")),
    }
}

/// Record the current state of files verified as apt upgrades in the baseline.
pub fn refresh_upgraded(report: &Report, path: &std::path::Path) -> Result<usize, crate::error::ScanError> {
    refresh_upgraded_written(report, path).map(|refresh| refresh.updated)
}

/// The result of [`refresh_upgraded_written`].
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Refresh {
    /// Number of files and packages updated in the baseline.
    pub updated: usize,
    /// SHA-256 of the written baseline, if it was written.
    pub written: Option<String>,
    /// Why nothing was updated although there were verified upgrades or removed packages.
    pub held_back: Option<String>,
}

/// Where apt's trust is configured: the software sources, their signing keys, the pin
/// preferences and apt's own settings. Whoever can change these files can make apt install
/// packages of their own.
const APT_TRUST: &str = "/etc/apt/";

/// May the upgrades verified by this scan be recorded in the baseline? Not when the scan found
/// anything Critical or High: the system may be compromised, and whatever is recorded now would
/// later look normal. Not when apt's sources, keys, preferences or settings changed since the
/// baseline other than through a verified package upgrade: a source added by an intruder offers
/// "upgrades" that apt installs and that match dpkg's checksums. Until the user has checked
/// (and saved a new baseline as root), the upgrades are verified in each report but not recorded.
pub fn may_take_in(report: &Report, base: &Baseline) -> Result<(), String> {
    let cut = report.cut_by_time();
    if !cut.is_empty() {
        return Err(format!(
            "{} did not finish within the time limit, so this scan did not see everything",
            cut.join(", ")
        ));
    }
    if report.summary.critical > 0 || report.summary.high > 0 {
        return Err(format!(
            "this scan found {} critical and {} high finding(s), and a baseline must not take in anything while the system may be compromised",
            report.summary.critical, report.summary.high
        ));
    }
    let then: BTreeMap<&String, &String> =
        base.persistence_files.iter().filter(|(p, _)| p.starts_with(APT_TRUST)).collect();
    let now: BTreeMap<&String, &String> =
        report.inventory.persistence_files.iter().filter(|(p, _)| p.starts_with(APT_TRUST)).collect();
    let verified = |path: &str| report.upgraded_files.iter().any(|f| f == path);
    let mut changed: Vec<String> = Vec::new();
    for (path, hash) in &now {
        match then.get(path) {
            Some(before) if before == hash => {}
            Some(_) if verified(path) => {}
            Some(_) => changed.push(format!("{path} changed")),
            None if verified(path) => {}
            None => changed.push(format!("{path} is new")),
        }
    }
    changed.extend(then.keys().filter(|p| !now.contains_key(*p)).map(|p| format!("{p} was removed")));
    // only compare when both sides have file states (an apt module run without file checks has none)
    if !changed.is_empty() && !now.is_empty() {
        changed.truncate(5);
        return Err(format!(
            "apt's software sources, keys or settings changed since the baseline ({})",
            changed.join("; ")
        ));
    }
    Ok(())
}

/// [`refresh_upgraded`], plus what it wrote. Nothing is recorded when [`may_take_in`] refuses: not an
/// upgrade, and not a removed package either.
pub fn refresh_upgraded_written(report: &Report, path: &std::path::Path) -> Result<Refresh, crate::error::ScanError> {
    let mut base = Baseline::load(path)?;
    // asked of the baseline as it was, before anything is changed in it
    let allowed = may_take_in(report, &base);
    let mut n = 0;
    for file in &report.upgraded_files {
        // a boot file that GRUB or fwupd rewrote after their own update
        let key = format!("efi_file {file}");
        if let Some(hash) = report.inventory.boot.get(&key) {
            base.boot.insert(key, hash.clone());
            n += 1;
        }
        if let Some(e) = report.inventory.suid.iter().find(|e| &e.path == file) {
            base.suid.retain(|x| &x.path != file);
            base.suid.push(e.clone());
            n += 1;
        }
        if let Some(hash) = report.inventory.persistence_files.get(file) {
            base.persistence_files.insert(file.clone(), hash.clone());
            n += 1;
        }
        if let Some((now, known)) =
            report.inventory.enabled_units.as_ref().and_then(|u| u.get(file)).zip(base.enabled_units.as_mut())
        {
            known.insert(file.clone(), now.clone());
            n += 1;
        }
    }
    base.suid.sort_by(|a, b| a.path.cmp(&b.path));
    // packages installed from an apt source: their new version and fingerprint are recorded too
    let name_of = |p: &str| p.split([' ', ':']).next().unwrap_or(p).to_string();
    if let (Some(then), Some(now)) = (&mut base.installed_packages, &report.inventory.installed_packages) {
        for package in &report.updated_packages {
            then.retain(|p| name_of(p) != *package);
            then.extend(now.iter().filter(|p| name_of(p) == *package).cloned());
            if let (Some(sums), Some(fresh)) = (&mut base.package_sums, &report.inventory.package_sums) {
                sums.retain(|key, _| name_of(key) != *package);
                sums.extend(
                    fresh.iter().filter(|(key, _)| name_of(key) == *package).map(|(k, v)| (k.clone(), v.clone())),
                );
            }
            n += 1;
        }
    }
    // a removed package is dropped from the baseline, so a different package with its name is noticed
    let mut removed = false;
    if let (Some(then), Some(now)) =
        (&mut base.installed_packages, report.inventory.installed_packages.as_ref().filter(|n| !n.is_empty()))
    {
        let installed: std::collections::HashSet<String> = now.iter().map(|p| name_of(p)).collect();
        let before = then.len();
        then.retain(|p| installed.contains(&name_of(p)));
        removed = then.len() != before;
        if let Some(sums) = &mut base.package_sums {
            sums.retain(|key, _| installed.contains(&name_of(key)));
        }
    }
    // a unit switched off since the baseline (seen to be gone, see `pkgverify`) is struck out too
    let switched_off: Vec<&str> = report
        .findings
        .iter()
        .filter(|f| f.rule == crate::baseline::UNIT_DISABLED)
        .filter_map(|f| f.facts.link.as_deref())
        .collect();
    if let Some(known) = base.enabled_units.as_mut() {
        let before = known.len();
        known.retain(|link, _| !switched_off.contains(&link.as_str()));
        removed |= known.len() != before;
    }
    if n == 0 && !removed {
        // verified upgrades that touch nothing recorded: say why, as before
        let upgrades = !report.upgraded_files.is_empty() || !report.updated_packages.is_empty();
        return Ok(Refresh { held_back: allowed.err().filter(|_| upgrades), ..Refresh::default() });
    }
    if let Err(why) = allowed {
        return Ok(Refresh { held_back: Some(why), ..Refresh::default() });
    }
    let written = Some(base.save(path)?);
    Ok(Refresh { updated: n, written, held_back: None })
}

/// An old baseline may lack a part (made by a quick scan without the file system walk). After a
/// clean scan as root that included that part, add it, so that it is compared from now on.
fn complete_existing(report: &Report, path: &std::path::Path) -> (AutoBaseline, Option<String>) {
    if !report.running_as_root || report.summary.critical > 0 || report.summary.high > 0 {
        return (AutoBaseline::NotNeeded, None);
    }
    // (a baseline that lacks a part is completed only from a scan that saw everything)
    if not_everything_seen(report).is_some() {
        return (AutoBaseline::NotNeeded, None);
    }
    let Ok(mut base) = Baseline::load(path) else { return (AutoBaseline::NotNeeded, None) };
    let mut added = Vec::new();
    // each part in its turn: what one adds, the next may rely on
    add_core_modules(&mut base, report, &mut added);
    add_missing_parts(&mut base, report, &mut added);
    add_listener_paths(&mut base, report, &mut added);
    add_built_boot_files(&mut base, report, &mut added);
    add_packages(&mut base, report, &mut added);
    if let Some(done) = add_newly_tracked(&mut base, report, &mut added, path) {
        return done;
    }
    if added.is_empty() {
        return (AutoBaseline::NotNeeded, None);
    }
    match base.save(path) {
        Ok(digest) => (AutoBaseline::Completed(path.to_path_buf(), added), Some(digest)),
        Err(_) => (AutoBaseline::NotNeeded, None),
    }
}

/// The core modules the baseline lacks and the scan ran: their parts (SUID files, listening ports,
/// persistence files, the desktop).
fn add_core_modules(base: &mut Baseline, report: &Report, added: &mut Vec<String>) {
    for m in ModuleId::CORE {
        let id = m.id();
        if base.modules.iter().any(|x| x == id) || !report.modules.iter().any(|x| x == id) {
            continue;
        }
        match m {
            ModuleId::FsPerms => base.suid = report.inventory.suid.clone(),
            ModuleId::NetProc => base.listeners = crate::baseline::listener_keys(&report.inventory),
            ModuleId::Persistence => base.persistence_files.extend(report.inventory.persistence_files.clone()),
            ModuleId::DesktopSession => {
                // older versions recorded the same files under persistence; add only what is missing
                let had_persistence = base.modules.iter().any(|x| x == "persistence");
                for (path, hash) in &report.inventory.persistence_files {
                    if crate::modules::desktop_session::is_desktop_path(path)
                        && !report.new_since_baseline.contains(path)
                        && (!had_persistence
                            || crate::baseline::newly_watched(&report.inventory, path, &base.scanner_version))
                    {
                        base.persistence_files.entry(path.clone()).or_insert_with(|| hash.clone());
                    }
                }
                base.desktop = report.inventory.desktop.clone();
            }
            _ => {}
        }
        base.modules.push(id.to_string());
        added.push(id.to_string());
    }
}

/// Parts that later versions record and the baseline lacks, from the module that saw them.
fn add_missing_parts(base: &mut Baseline, report: &Report, added: &mut Vec<String>) {
    let ran = |id: &str| report.modules.iter().any(|m| m == id);
    if base.firewall_rules.is_none() && report.inventory.firewall_rules.is_some() && ran("net_proc") {
        base.firewall_rules = report.inventory.firewall_rules.clone();
        added.push("the firewall rules".to_string());
    }
    if base.capabilities.is_none() && report.inventory.capabilities.is_some() && ran("fs_perms") {
        base.capabilities = report.inventory.capabilities.clone();
        added.push("the capabilities of files".to_string());
    }
    if base.home_programs.is_none() && report.inventory.home_programs.is_some() && ran("fs_perms") {
        base.home_programs = report.inventory.home_programs.clone();
        added.push("the programs in home folders".to_string());
    }
    if base.enabled_units.is_none() && report.inventory.enabled_units.is_some() && ran("persistence") {
        base.enabled_units = report.inventory.enabled_units.clone();
        added.push("the switched-on units".to_string());
    }
    if base.shell_addons.is_none() && report.inventory.shell_addons.is_some() && ran("desktop_session") {
        base.shell_addons = report.inventory.shell_addons.clone();
        added.push("the desktop's own add-ons".to_string());
    }
    if base.local_programs.is_none() && report.inventory.local_programs.is_some() && ran("persistence") {
        base.local_programs = report.inventory.local_programs.clone();
        added.push("the programs in /usr/local".to_string());
    }
}

/// Listening ports recorded before their program paths were: the paths of installed programs.
fn add_listener_paths(base: &mut Baseline, report: &Report, added: &mut Vec<String>) {
    let ran = |id: &str| report.modules.iter().any(|m| m == id);
    if ran("net_proc") {
        let now = crate::baseline::listener_keys(&report.inventory);
        let mut paths = Vec::new();
        for old in base.listeners.iter().filter(|l| l.exe.is_empty()) {
            paths.extend(
                now.iter()
                    .filter(|n| {
                        n.proto == old.proto && n.process == old.process && crate::exceptions::is_under_usr(&n.exe)
                    })
                    .map(|n| crate::baseline::ListenerKey { exe: n.exe.clone(), ..old.clone() }),
            );
        }
        if !paths.is_empty() {
            base.listeners.retain(|l| {
                !(l.exe.is_empty()
                    && paths.iter().any(|p| p.proto == l.proto && p.port == l.port && p.process == l.process))
            });
            base.listeners.extend(paths);
            base.listeners.sort();
            base.listeners.dedup();
            added.push("the program paths of listening ports".to_string());
        }
    }
}

/// The boot files built on this computer, recorded once by a newer version.
fn add_built_boot_files(base: &mut Baseline, report: &Report, added: &mut Vec<String>) {
    let ran = |id: &str| report.modules.iter().any(|m| m == id);
    if base.scanner_version != env!("CARGO_PKG_VERSION") && ran("integrity") {
        let fresh: Vec<_> = report
            .inventory
            .boot
            .iter()
            .filter(|(k, _)| k.starts_with("efi_file ") && !base.boot.contains_key(*k))
            .collect();
        if !fresh.is_empty() {
            base.boot.extend(fresh.into_iter().map(|(k, v)| (k.clone(), v.clone())));
            added.push("the boot files built on this computer".to_string());
        }
    }
}

/// The installed packages and their fingerprints.
fn add_packages(base: &mut Baseline, report: &Report, added: &mut Vec<String>) {
    let ran = |id: &str| report.modules.iter().any(|m| m == id);
    if ran("persistence") {
        // packages that the comparison still has to report are not recorded as known
        let name = |p: &str| p.strip_suffix(crate::modules::persistence::packages::RETIRED).unwrap_or(p).to_string();
        let known: Vec<String> = base.local_packages.iter().flatten().map(|p| name(p)).collect();
        let news: Vec<String> = report
            .inventory
            .local_packages
            .iter()
            .flatten()
            .map(|p| name(p))
            .filter(|p| base.local_packages.is_some() && !known.contains(p))
            .collect();
        let reported = |package: &str| news.iter().any(|x| x == package);
        if let (None, Some(now)) = (&base.installed_packages, &report.inventory.installed_packages) {
            base.installed_packages =
                Some(now.iter().filter(|p| !p.split(' ').next().is_some_and(reported)).cloned().collect());
            added.push("the installed packages".to_string());
        }
        // fingerprints recorded before the debconf script, triggers and file list were included
        // get those parts, as long as the parts that were recorded still match
        if let (Some(sums), Some(now)) = (&mut base.package_sums, &report.inventory.package_sums) {
            let mut upgraded = 0;
            for (key, before) in sums.iter_mut().filter(|(_, v)| v.matches('+').count() < 2) {
                if let Some(current) = now.get(key).filter(|c| c.starts_with(&format!("{before}+"))) {
                    *before = current.clone();
                    upgraded += 1;
                }
            }
            if upgraded > 0 {
                added.push("the file lists, debconf scripts and triggers to the package fingerprints".to_string());
            }
        }
        if let (None, Some(now)) = (&base.package_sums, &report.inventory.package_sums) {
            // only for packages still at the version the baseline recorded
            let then: Vec<&String> = base.installed_packages.iter().flatten().collect();
            let current: std::collections::BTreeSet<&String> =
                report.inventory.installed_packages.iter().flatten().collect();
            let unchanged: std::collections::BTreeSet<&str> =
                then.into_iter().filter(|p| current.contains(p)).filter_map(|p| p.split(' ').next()).collect();
            base.package_sums = Some(
                now.iter()
                    .filter(|(key, _)| unchanged.contains(key.split(':').next().unwrap_or(key)))
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect(),
            );
            added.push("the package fingerprints".to_string());
        }
    }
}

/// Kinds of files and parts that later versions started to track, and the baseline's version.
/// `Some` when that ends the completion (the baseline was saved with nothing added).
fn add_newly_tracked(
    base: &mut Baseline,
    report: &Report,
    added: &mut Vec<String>,
    path: &std::path::Path,
) -> Option<(AutoBaseline, Option<String>)> {
    if base.scanner_version != env!("CARGO_PKG_VERSION") && report.modules.iter().any(|m| m == "persistence") {
        let mut new_files = 0;
        // a file made or changed after the baseline is new, whatever its kind: it is not taken in
        base.held_back.extend(report.new_since_baseline.iter().cloned());
        for (path, hash) in &report.inventory.persistence_files {
            if crate::baseline::newly_watched(&report.inventory, path, &base.scanner_version)
                && !base.persistence_files.contains_key(path)
                && !base.held_back.contains(path)
            {
                base.persistence_files.insert(path.clone(), hash.clone());
                new_files += 1;
            }
        }
        if new_files > 0 {
            added.push(format!("{new_files} newly tracked file(s)"));
        }
        if base.accounts.is_empty() && !report.inventory.accounts.is_empty() {
            base.accounts = report.inventory.accounts.clone();
            added.push("the account list".to_string());
        }
        if base.boot.is_empty() && !report.inventory.boot.is_empty() {
            base.boot = report.inventory.boot.clone();
            if !base.modules.iter().any(|m| m == "kernel") {
                base.modules.push("kernel".to_string());
            }
            added.push("the boot settings".to_string());
        }
        if base.ssh_keys.is_none() && report.inventory.ssh_keys.is_some() {
            base.ssh_keys = report.inventory.ssh_keys.clone();
            added.push("the SSH keys".to_string());
        }
        if base.editor_plugins.is_none() && report.inventory.editor_plugins.is_some() {
            base.editor_plugins = report.inventory.editor_plugins.clone();
            added.push("the editor extensions".to_string());
        }
        // editor plugins, which earlier versions did not record
        if let (Some(known), Some(now)) = (&mut base.editor_plugins, &report.inventory.editor_plugins) {
            let fresh: Vec<String> =
                now.iter().filter(|p| p.contains("/.local/share/JetBrains/") && !known.contains(p)).cloned().collect();
            if !fresh.is_empty() {
                known.extend(fresh);
                added.push("the JetBrains plugins".to_string());
            }
        }
        if base.local_packages.is_none() && report.inventory.local_packages.is_some() {
            base.local_packages = report.inventory.local_packages.clone();
            added.push("the packages from outside the sources".to_string());
        }
        if let Some(state) = report
            .inventory
            .boot
            .get("firewall")
            .filter(|_| !base.boot.is_empty() && !base.boot.contains_key("firewall"))
        {
            base.boot.insert("firewall".to_string(), state.clone());
            added.push("the firewall state".to_string());
        }
        if base.addons.is_none() && report.inventory.addons.is_some() {
            base.addons = report.inventory.addons.clone();
            added.push("the browser add-ons".to_string());
        }
        if base.peripherals.is_none() && report.inventory.peripherals.is_some() {
            base.peripherals = report.inventory.peripherals.clone();
            added.push("the connected hardware".to_string());
        }
        if base.bluetooth.is_none() && report.inventory.bluetooth.is_some() {
            base.bluetooth = report.inventory.bluetooth.clone();
            added.push("the Bluetooth devices".to_string());
        }
        // until every module that records files has run, new kinds of files stay "newly tracked";
        // otherwise a scan that left a module out would report them as new
        if report.modules.iter().any(|m| m == "desktop_session") {
            base.scanner_version = env!("CARGO_PKG_VERSION").to_string();
            if added.is_empty() {
                if let Ok(digest) = base.save(path) {
                    return Some((AutoBaseline::NotNeeded, Some(digest)));
                }
            }
        }
    }
    None
}
