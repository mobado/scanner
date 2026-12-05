//! Automatic baseline: the nightly scan saves a baseline of the machine by itself after its first
//! complete run, and every scan compares against it afterwards, so nobody has to remember to.
//! Only the nightly scan writes it ([`crate::scan::Upkeep::Keep`]): a change by anything else is
//! reported as `CFG-BASELINE-CHANGED`.

use crate::baseline::Baseline;
use crate::report::Report;
use crate::scan::ModuleId;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Where the automatic baseline lives (root only; the folder is mode 0700).
pub const DEFAULT_PATH: &str = "/var/lib/scanner/baseline.json";

pub fn default_path() -> PathBuf {
    PathBuf::from(DEFAULT_PATH)
}

/// The automatic baseline, if it exists and can be read by this user.
pub fn default_if_exists() -> Option<PathBuf> {
    let p = default_path();
    p.is_file().then_some(p)
}

/// What `auto_save` did.
#[derive(Debug, Clone, PartialEq)]
pub enum AutoBaseline {
    /// A baseline already exists (or this is not a scan of the live system) – nothing to do.
    NotNeeded,
    /// A new baseline was saved here.
    Saved(PathBuf),
    /// An existing baseline lacked these parts and they were added from this scan.
    Completed(PathBuf, Vec<String>),
    /// Not saved, and why (shown to the person).
    Skipped(String),
}

/// Save a baseline after the first complete scan as root. It is deliberately NOT saved when
/// the scan is incomplete or found something serious: a baseline made on a compromised
/// system would make the intrusion look normal.
pub fn auto_save(report: &Report) -> AutoBaseline {
    auto_save_to(report, &default_path())
}

pub fn auto_save_to(report: &Report, path: &std::path::Path) -> AutoBaseline {
    auto_save_written(report, path).0
}

/// [`auto_save_to`], and the SHA-256 of what it wrote, if it wrote the baseline.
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

/// Put the current state of files verified as apt upgrades into the baseline.
pub fn refresh_upgraded(report: &Report, path: &std::path::Path) -> Result<usize, crate::error::ScanError> {
    refresh_upgraded_written(report, path).map(|refresh| refresh.updated)
}

/// What [`refresh_upgraded_written`] did.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Refresh {
    /// Files and packages brought into the baseline.
    pub updated: usize,
    /// The SHA-256 of what was written, if the baseline was written.
    pub written: Option<String>,
    /// Why nothing was brought in although there was something to bring.
    pub held_back: Option<String>,
}

/// Where apt's trust lies: the software sources, their signing keys, the preferences that pick
/// between them and apt's own settings. A package counts as from "a source" when one of these
/// offers it; whoever can change them can offer their own.
const APT_TRUST: &str = "/etc/apt/";

/// May the upgrades this scan verified go into the baseline? Not when the scan found something
/// Critical or High: the system may be compromised, and what is taken in now would be taken as
/// normal. Not when apt's sources, keys, preferences or settings changed since the baseline,
/// other than by a verified package upgrade: a source added by an intruder offers "upgrades"
/// that apt installs and dpkg's checksums agree with. Until a person has looked (and saved a new
/// baseline as root), the upgrades stay verified in each scan's report but are not taken in.
pub fn may_take_in(report: &Report, base: &Baseline) -> Result<(), String> {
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
    // an apt module that ran no file check knows nothing of them: only when both sides have them
    if !changed.is_empty() && !now.is_empty() {
        changed.truncate(5);
        return Err(format!(
            "apt's software sources, keys or settings changed since the baseline ({})",
            changed.join("; ")
        ));
    }
    Ok(())
}

/// [`refresh_upgraded`], and what it wrote. Nothing is taken in when [`may_take_in`] says no.
pub fn refresh_upgraded_written(report: &Report, path: &std::path::Path) -> Result<Refresh, crate::error::ScanError> {
    let mut base = Baseline::load(path)?;
    if !report.upgraded_files.is_empty() || !report.updated_packages.is_empty() {
        if let Err(why) = may_take_in(report, &base) {
            return Ok(Refresh { held_back: Some(why), ..Refresh::default() });
        }
    }
    let mut n = 0;
    for file in &report.upgraded_files {
        // a boot file that GRUB or fwupd wrote again after their update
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
    // packages apt installed from a source: their new version and fingerprint are protected too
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
    // a removed package is forgotten, so that putting something back under its name is seen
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
    let written = if n > 0 || removed { Some(base.save(path)?) } else { None };
    Ok(Refresh { updated: n, written, held_back: None })
}

/// An old baseline may lack a part (made by a quick scan without the file system walk). After a
/// clean scan as root that did run the part, add it, so everything is compared from now on.
fn complete_existing(report: &Report, path: &std::path::Path) -> (AutoBaseline, Option<String>) {
    if !report.running_as_root || report.summary.critical > 0 || report.summary.high > 0 {
        return (AutoBaseline::NotNeeded, None);
    }
    let Ok(mut base) = Baseline::load(path) else { return (AutoBaseline::NotNeeded, None) };
    let mut added = Vec::new();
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
                // older versions recorded the same files under persistence; only add what is missing
                let had_persistence = base.modules.iter().any(|x| x == "persistence");
                for (path, hash) in &report.inventory.persistence_files {
                    if crate::modules::desktop_session::is_desktop_path(path)
                        && (!had_persistence || crate::baseline::newly_tracked(path))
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
    let ran = |id: &str| report.modules.iter().any(|m| m == id);
    if base.firewall_rules.is_none() && report.inventory.firewall_rules.is_some() && ran("net_proc") {
        base.firewall_rules = report.inventory.firewall_rules.clone();
        added.push("the firewall rules".to_string());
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
    // listening ports recorded before their programs' paths were: installed programs get theirs
    if ran("net_proc") {
        let now = crate::baseline::listener_keys(&report.inventory);
        let mut paths = Vec::new();
        for old in base.listeners.iter().filter(|l| l.exe.is_empty()) {
            paths.extend(
                now.iter()
                    .filter(|n| n.proto == old.proto && n.process == old.process && n.exe.starts_with("/usr/"))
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
    if ran("persistence") {
        // packages the comparison still has to report are not taken as known back then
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
        // fingerprints from before the debconf script, triggers and file list were included get
        // them, when the parts that were recorded still match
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
            // only for packages still in the version the baseline knows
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
    // Kinds of files that later versions started to track.
    if base.scanner_version != env!("CARGO_PKG_VERSION") && report.modules.iter().any(|m| m == "persistence") {
        let mut new_files = 0;
        for (path, hash) in &report.inventory.persistence_files {
            if crate::baseline::newly_tracked(path) && !base.persistence_files.contains_key(path) {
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
        // plugins of editors that earlier versions did not look at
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
        // Until every module that records files has run, new kinds of files stay "newly
        // tracked": otherwise a scan with a module left out would turn them into alarms.
        if report.modules.iter().any(|m| m == "desktop_session") {
            base.scanner_version = env!("CARGO_PKG_VERSION").to_string();
            if added.is_empty() {
                if let Ok(digest) = base.save(path) {
                    return (AutoBaseline::NotNeeded, Some(digest));
                }
            }
        }
    }
    if added.is_empty() {
        return (AutoBaseline::NotNeeded, None);
    }
    match base.save(path) {
        Ok(digest) => (AutoBaseline::Completed(path.to_path_buf(), added), Some(digest)),
        Err(_) => (AutoBaseline::NotNeeded, None),
    }
}
