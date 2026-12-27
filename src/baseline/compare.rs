//! Comparing what a scan found with a baseline: one function per part of the inventory (SUID
//! files, ports, persistence files, accounts, boot files, packages, keys, programs in home folders,
//! enabled units...), each turning what changed into findings. [`compare_with`] runs them all.

#[allow(unused_imports)]
use super::*;
pub use crate::baseline_terms::{
    protecting_package, FROM_A_SOURCE, ONLY_THE_LIST, PACKAGE_CHANGED, PACKAGE_REMOVED, PACKAGE_REPLACED,
    PROTECTING_PACKAGES, PROTECTING_UNITS, UNIT_DISABLED, UNIT_ENABLED,
};
use crate::finding::Facts;

/// The editors' extension folders read since 0.40.68.
const NEW_EXTENSION_ROOTS: [&str; 2] = [".vscode-insiders/extensions", ".windsurf/extensions"];

/// The parts of a recorded SSH key that identify it: the file and the fingerprint.
fn key_identity(entry: &str) -> (String, String) {
    let words: Vec<&str> = entry.split_whitespace().collect();
    let at = words.iter().position(|w| w.starts_with("SHA256:")).unwrap_or(0);
    // the file name may contain spaces; the key type comes just before the fingerprint
    (words[..at.saturating_sub(1)].join(" "), words.get(at).unwrap_or(&"").to_string())
}

/// New SSH keys and new Bluetooth devices: both give someone a way to act as a user.
fn compare_access(base: &Baseline, inv: &Inventory, both: &dyn Fn(&str) -> bool, src: &str, out: &mut Vec<Finding>) {
    if let (true, Some(old), Some(new)) = (both("persistence"), &base.ssh_keys, &inv.ssh_keys) {
        let known: BTreeSet<(String, String)> = old.iter().map(|k| key_identity(k)).collect();
        for key in new.iter().filter(|k| !known.contains(&key_identity(k))) {
            let file = key_identity(key).0;
            out.push(
                Finding::new(Severity::Critical, MODULE, "BASE-SSH-KEY-NEW", format!("New SSH key since the baseline: {file}"))
                    .evidence(format!("{key}\n(compared with {src})"))
                    .about([key_identity(key)].map(|(file, key)| format!("{file}: {key}")))
                    .description("Whoever holds the private half of this key can log in as this user without a password. Unless you added it, remove the line and treat the machine as broken into.")
                    .verify(Verify::cmd("ssh-keygen -lf").arg(&file))
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(&file)),
            );
        }
    }
    if let (true, Some(old), Some(new)) = (both("fs_perms"), &base.addons, &inv.addons) {
        for addon in new.iter().filter(|a| !old.contains(a)) {
            out.push(
                Finding::new(
                    Severity::Medium,
                    MODULE,
                    "BASE-ADDON-NEW",
                    format!(
                        "New browser add-on since the baseline: {}",
                        crate::modules::common::clip(addon.rsplit(": ").next().unwrap_or(addon), 80)
                    ),
                )
                .evidence(format!("{addon}\n(compared with {src})"))
                .about([addon])
                .description(
                    "Add-ons can read pages and passwords as you type them. Check that you installed this one.",
                )
                .verify("Open the browser's add-on page and look for it"),
            );
        }
    }
    if let (true, Some(old), Some(new)) = (both("persistence"), &base.editor_plugins, &inv.editor_plugins) {
        // extension folders read only since 0.40.68 have nothing new to a baseline made before
        let newly_read = |plugin: &str| {
            older_than(&base.scanner_version, "0.40.68")
                && NEW_EXTENSION_ROOTS.iter().any(|root| plugin.contains(&format!("/{root}: ")))
        };
        for plugin in new.iter().filter(|p| !old.contains(p) && !newly_read(p)) {
            out.push(
                Finding::new(
                    Severity::Low,
                    MODULE,
                    "BASE-EDITOR-NEW",
                    format!(
                        "New editor extension since the baseline: {}",
                        crate::modules::common::clip(plugin.rsplit(": ").next().unwrap_or(plugin), 80)
                    ),
                )
                .evidence(format!("{plugin}\n(compared with {src})"))
                .about([plugin])
                .description("An extension can read your files and run programs. Check that you installed this one.")
                .verify("Open the editor's extension view and look for it"),
            );
        }
    }
    if let (true, Some(old), Some(new)) = (both("persistence"), &base.local_packages, &inv.local_packages) {
        let name = |p: &str| p.strip_suffix(RETIRED).unwrap_or(p).to_string();
        let known: BTreeSet<String> = old.iter().map(|p| name(p)).collect();
        for entry in new.iter().filter(|p| !known.contains(&name(p))) {
            let package = name(entry);
            // installed at this exact version when the baseline was made: only its source is gone
            let installed_then =
                base.installed_packages.as_ref().zip(inv.installed_packages.as_ref()).is_some_and(|(then, now)| {
                    now.iter().filter(|p| p.split(' ').next() == Some(package.as_str())).any(|p| then.contains(p))
                });
            if installed_then {
                continue;
            }
            // apt cannot install a package no source offers, so a new package that looks retired is suspicious
            let claims = if entry.ends_with(RETIRED) {
                " It looks like an old Debian package, but it was not installed like this when the baseline was made."
            } else {
                ""
            };
            out.push(
                Finding::new(Severity::Medium, MODULE, "BASE-LOCAL-PACKAGE", format!("New package from outside the software sources since the baseline: {package}"))
                    .evidence(format!("{package}\n(compared with {src})"))
                    .description(format!("A .deb from a file runs its install scripts as root, and apt never checks or updates it. Check that you installed it.{claims}"))
                    .verify(Verify::cmd("apt-cache policy").arg(&package))
                    .verify(Verify::cmd("grep").arg(format!(" install {package}:")).fixed("/var/log/dpkg.log")),
            );
        }
    }
    if both("persistence") {
        compare_package_sums(base, inv, src, out);
        compare_package_versions(base, inv, src, out);
    }
    // "off" is only recorded when it is certain (as root)
    if both("net_proc")
        && base.boot.get("firewall").map(String::as_str) == Some("on")
        && inv.boot.get("firewall").map(String::as_str) == Some("off")
    {
        out.push(
            Finding::new(Severity::High, MODULE, "BASE-FIREWALL-OFF", "The firewall has been switched off since the baseline")
                .evidence(format!("firewall: on → off\n(compared with {src})"))
                .description("Incoming connections that were refused before are now let through. Switch it on again if you did not switch it off.")
                .verify("nft list ruleset")
                .verify("ufw status verbose"),
        );
    }
    // a firewall that was not there, now switched on: the computer got more closed, not less
    if both("net_proc")
        && base.boot.get("firewall").map(String::as_str) == Some("off")
        && inv.boot.get("firewall").map(String::as_str) == Some("on")
    {
        out.push(
            Finding::new(Severity::Info, MODULE, "BASE-FIREWALL-ON", "Firewall turned on since the baseline")
                .evidence(format!("firewall: off → on\nincoming policy: connections are refused unless a rule lets them in (before: nothing refused them)\n(compared with {src})"))
                .description("Nothing refused incoming connections when the baseline was made, and now something does. The rules that ufw brings with it are not listed as new; rules of your own (ufw allow ...) still are.")
                .verify("ufw status verbose")
                .verify("nft list ruleset"),
        );
    }
    if let (true, Some(old), Some(new)) = (both("net_proc"), &base.firewall_rules, &inv.firewall_rules) {
        let mut known: BTreeSet<String> = old.iter().map(|r| comparable_rule(r)).collect();
        // the rules of ufw's own files, as the package ships them, are nothing the person added
        known.extend(inv.firewall_packaged.iter().flatten().map(|r| comparable_rule(r)));
        for (into, severity, title) in [
            (true, Severity::Medium, "New firewall rule(s) that let traffic in since the baseline"),
            (false, Severity::Low, "New firewall rule(s) that accept forwarded or other traffic since the baseline"),
        ] {
            // one line for rules that differ only in a container's address
            let mut shown = BTreeSet::new();
            let fresh: Vec<&str> = new
                .iter()
                .filter(|r| r.starts_with("incoming ") == into)
                .filter(|r| {
                    let form = comparable_rule(r);
                    !known.contains(&form) && shown.insert(form)
                })
                .map(String::as_str)
                .collect();
            if fresh.is_empty() {
                continue;
            }
            out.push(
                Finding::new(severity, MODULE, "BASE-FIREWALL-RULE", title)
                    .evidence(format!("{}\n(compared with {src})", crate::modules::common::clip(&fresh.join("\n"), 1200)))
                    .about(fresh.iter().map(|r| comparable_rule(r)))
                    .description("An accept rule opens a way through the firewall. Adding a rule of your own, a VPN, containers or virtual machines do this; check that you know each one. Save a new baseline when they are yours.")
                    .verify("nft list ruleset")
                    .verify("iptables-legacy-save"),
            );
        }
    }
    if both("integrity") {
        compare_efi_files(base, inv, src, out);
    }
    if let (true, Some(old), Some(new)) = (both("kernel"), &base.peripherals, &inv.peripherals) {
        for device in new.iter().filter(|d| !old.contains(d)) {
            out.push(
                Finding::new(Severity::Medium, MODULE, "BASE-DEVICE-NEW", format!("New hardware since the baseline: {device}"))
                    .evidence(format!("{device}\n(compared with {src})"))
                    .description("A keyboard can type commands and a Thunderbolt device can reach memory. A new dock, keyboard or receiver of your own is normal; anything else is not.")
                    .verify("lsusb; ls /sys/bus/thunderbolt/devices"),
            );
        }
    }
    if let (true, Some(old), Some(new)) = (both("net_proc"), &base.bluetooth, &inv.bluetooth) {
        for device in new.iter().filter(|d| !old.contains(d)) {
            let keyboard = device.ends_with("[keyboard]");
            out.push(
                Finding::new(if keyboard { Severity::High } else { Severity::Medium }, MODULE, "BASE-BLUETOOTH-NEW", format!("New paired Bluetooth device since the baseline: {device}"))
                    .evidence(format!("{device}\n(compared with {src})"))
                    .description("A paired device may connect by itself; a keyboard can type commands. Remove it if it is not yours.")
                    .verify("bluetoothctl devices Paired"),
            );
        }
    }
}

/// Packages whose checksums or scripts changed while their version did not. apt only does that
/// when a source rebuilds a package under the same version. High for packages no source offers.
fn compare_package_sums(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (&base.package_sums, &inv.package_sums) else { return };
    let (Some(then), Some(now)) = (&base.installed_packages, &inv.installed_packages) else { return };
    let then: BTreeSet<&String> = then.iter().collect();
    // packages installed at the same version as when the baseline was made
    let same: BTreeSet<&str> = now.iter().filter(|p| then.contains(p)).filter_map(|p| p.split(' ').next()).collect();
    let local: BTreeSet<&str> =
        inv.local_packages.iter().flatten().map(|p| p.strip_suffix(RETIRED).unwrap_or(p)).collect();
    for (key, sum) in new {
        let package = key.split(':').next().unwrap_or(key);
        let Some(before) = old.get(key).filter(|b| sums_differ(b, sum) && same.contains(package)) else { continue };
        let only_list = only_the_list_differs(before, sum);
        let severity = if local.contains(package) || only_list { Severity::High } else { Severity::Medium };
        let which = if only_list { format!("\n{ONLY_THE_LIST}") } else { String::new() };
        out.push(
            Finding::new(severity, MODULE, PACKAGE_REPLACED, format!("A package changed without a new version since the baseline: {package}"))
                .evidence(format!("{key}\nfingerprint now {sum}\nbefore {before}{which}\n(compared with {src})"))
                .facts(Facts { package: Some(key.clone()), only_list, ..Facts::default() })
                .about([format!("{key} fingerprint {sum}")])
                .description(if only_list {
                    "The list of files that dpkg keeps for this package is different, but nothing else, and apt did not write it. A line added to such a list makes a planted file look as if the package had installed it."
                } else {
                    "The list of files, the checksums or the install scripts that dpkg keeps for this package are different, but the version is the same. Installing another build of the package does this, and so does editing dpkg's records to hide a changed file."
                })
                .verify(Verify::cmd("dpkg -V").arg(package))
                .verify(Verify::cmd("grep -E").arg(format!(" (install|upgrade) {package}:")).fixed("/var/log/dpkg.log"))
                .verify(Verify::cmd("sudo apt install --reinstall").arg(package).comment("restores the source's build, if a source offers it")),
        );
    }
}

/// The maximum number of new or changed home folder programs listed one by one.
const HOME_PROGRAMS_SHOWN: usize = 30;

/// A file whose capabilities are not what the baseline had: new ones, or other ones. A file that
/// lost them is not reported.
fn compare_capabilities(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (&base.capabilities, &inv.capabilities) else { return };
    for (path, now) in new {
        let before = old.get(path);
        if before == Some(now) {
            continue;
        }
        // root's power in the capabilities (or a file in a place a user writes) is serious
        let root_power = now.split(',').any(crate::modules::filemarks::is_root_capability);
        let (rule, title) = match before {
            None => ("BASE-CAPS-NEW", format!("A file has capabilities that it did not have at the baseline: {path}")),
            Some(_) => ("BASE-CAPS-CHANGED", format!("The capabilities of a file changed since the baseline: {path}")),
        };
        out.push(
            Finding::new(if root_power { Severity::High } else { Severity::Medium }, MODULE, rule, title)
                .path(path)
                .evidence(format!("{path} now {now}\npreviously {}\n(compared with {src})", before.map_or("none", String::as_str)))
                .about([format!("{path} {now}")])
                .description("Capabilities give a program parts of root's power without SUID. A program that gets them, or gets other ones, may have been given a way to take over the machine. After a package upgrade that is expected for the programs below; otherwise remove them with setcap -r.")
                .verify(Verify::cmd("/usr/sbin/getcap").arg(path).comment("package libcap2-bin"))
                .verify(Verify::cmd("dpkg -S").arg(path)),
        );
    }
}

/// Programs added to a home folder, its download folders, `~/.local/bin` or `~/bin` since the baseline,
/// and compiled programs that changed. Packed programs are High and listed first.
fn compare_home_programs(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (&base.home_programs, &inv.home_programs) else { return };
    let packed = |what: &str| what.contains("packed with UPX");
    // a baseline older than 0.40.62 did not record ~/bin: what is there is not new to it
    let without_home_bin = older_than(&base.scanner_version, HOME_BIN_SINCE);
    let mut news: Vec<(&String, &String, bool)> = new
        .iter()
        .filter(|(path, _)| !(without_home_bin && in_home_bin(path)))
        .filter_map(|(path, now)| match old.get(path) {
            None => Some((path, now, false)),
            Some(before) => (before != now && now.starts_with("ELF")).then_some((path, now, true)),
        })
        .collect();
    news.sort_by_key(|(path, now, changed)| (!packed(now), *changed, *path));
    let rest = news.split_off(news.len().min(HOME_PROGRAMS_SHOWN));
    for (path, now, changed) in news {
        let (rule, title) = if changed {
            ("BASE-HOME-PROGRAM-CHANGED", format!("A program in a home folder changed since the baseline: {path}"))
        } else {
            ("BASE-HOME-PROGRAM-NEW", format!("New program in a home folder since the baseline: {path}"))
        };
        out.push(
            Finding::new(if packed(now) { Severity::High } else { Severity::Medium }, MODULE, rule, title)
                .path(path)
                .evidence(format!("{path}\n{now}\n(compared with {src})"))
                .about([format!("{path} {now}")])
                .description("A program lies where you keep your own files, and it was not there, or was different, when the baseline was made. Downloads, builds and updates of your own do this; so does malware. Check that you know it, and look the hash up on VirusTotal or MalwareBazaar if not.")
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                .verify(Verify::cmd("file").arg(path))
                .verify(Verify::cmd("sha256sum").arg(path)),
        );
    }
    push_rest(
        out,
        &rest.iter().map(|(p, n, c)| (p.as_str(), n.as_str(), *c, packed(n))).collect::<Vec<_>>(),
        "BASE-HOME-PROGRAM-CHANGED",
        "BASE-HOME-PROGRAM-NEW",
        "home folders",
        src,
    );
}

/// What the limit left out of the programs list: one finding for the changed ones and one for the
/// new ones, with the rule id of the findings above, the highest level among those left out and
/// every path as a subject, so that a whitelist entry or a later comparison still sees them all.
fn push_rest(
    out: &mut Vec<Finding>,
    rest: &[(&str, &str, bool, bool)],
    changed_rule: &str,
    new_rule: &str,
    place: &str,
    src: &str,
) {
    for (changed, rule) in [(true, changed_rule), (false, new_rule)] {
        let part: Vec<&(&str, &str, bool, bool)> = rest.iter().filter(|r| r.2 == changed).collect();
        if part.is_empty() {
            continue;
        }
        let severity = if part.iter().any(|r| r.3) { Severity::High } else { Severity::Medium };
        let kind = if changed { "changed" } else { "new" };
        let listed: Vec<String> = part.iter().take(30).map(|r| r.0.to_string()).collect();
        let more = if part.len() > 30 { format!("\n… and {} more", part.len() - 30) } else { String::new() };
        out.push(
            Finding::new(severity, MODULE, rule, format!("{} more {kind} programs in {place} since the baseline: not listed one by one", part.len()))
                .evidence(format!("{}{more}\n(compared with {src})", listed.join("\n")))
                .about(part.iter().map(|r| format!("{} {}", r.0, r.1)))
                .description(format!("The first {HOME_PROGRAMS_SHOWN} are listed one by one; these are the rest, of the same kind and as serious as the most serious of them. Check that you know them, and look the hash up on VirusTotal or MalwareBazaar if not.")),
        );
    }
}

fn compare_enabled_units(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (&base.enabled_units, &inv.enabled_units) else { return };
    for (link, target) in new {
        let before = old.get(link);
        if before == Some(target) {
            continue;
        }
        let name = link.rsplit('/').next().unwrap_or(link);
        let title = match before {
            None => format!("A unit was switched on since the baseline: {name}"),
            Some(_) => format!("A switched-on unit points elsewhere since the baseline: {name}"),
        };
        let was = before.map(|b| format!("\nbefore: {b}")).unwrap_or_default();
        out.push(
            Finding::new(Severity::High, MODULE, UNIT_ENABLED, title)
                .evidence(format!("{link}\n-> {target}{was}\n(compared with {src})"))
                .facts(Facts { link: Some(link.clone()), target: Some(target.clone()), ..Facts::default() })
                .about([format!("{link} -> {target}")])
                .description("A switched-on unit starts by itself, at boot or at login. No apt install or upgrade since the baseline explains this one: check that you switched it on.")
                .verify(Verify::cmd("ls -l").arg(link))
                .verify(crate::modules::persistence::unit_cat(link, name))
                .verify(Verify::cmd("dpkg -S").arg(target)),
        );
    }
    // a link that is gone: the unit no longer starts by itself
    for (link, target) in old.iter().filter(|(link, _)| !new.contains_key(*link) && !link.starts_with("/run/")) {
        let name = link.rsplit('/').next().unwrap_or(link);
        let protecting = PROTECTING_UNITS.contains(&name);
        // a person may switch off their own units
        let severity = if protecting {
            Severity::High
        } else if link.starts_with("/home/") {
            Severity::Low
        } else {
            Severity::Medium
        };
        let why = if protecting {
            " It protects the system (auditing, AppArmor, a firewall, updates or this scanner's nightly scan): while it is off, that protection is gone."
        } else {
            ""
        };
        out.push(
            Finding::new(severity, MODULE, UNIT_DISABLED, format!("A unit was switched off since the baseline: {name}"))
                .evidence(format!("{link}\n-> {target}\n(link in {src}, gone now)"))
                .facts(Facts { link: Some(link.clone()), target: Some(target.clone()), ..Facts::default() })
                .about([format!("{link} -> {target} switched off")])
                .description(format!("A unit that started by itself when the baseline was made no longer does. No apt removal since the baseline explains it: check that you switched it off.{why}"))
                .verify(Verify::cmd("systemctl is-enabled").arg(name))
                .verify(Verify::cmd("grep -B4 -A2").arg(name.rsplit_once('.').map_or(name, |(stem, _)| stem)).fixed("/var/log/apt/history.log")),
        );
    }
}

/// New and changed files in /usr/local/bin and /usr/local/sbin.
fn compare_local_programs(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (&base.local_programs, &inv.local_programs) else { return };
    let news: Vec<(&String, &String, bool)> = new
        .iter()
        .filter(|(path, now)| old.get(*path) != Some(*now))
        .map(|(path, now)| (path, now, old.contains_key(path)))
        .collect();
    let mut news = news;
    let rest = news.split_off(news.len().min(HOME_PROGRAMS_SHOWN));
    for (path, now, changed) in news {
        let (rule, title) = if changed {
            ("BASE-LOCAL-PROGRAM-CHANGED", format!("A program in /usr/local changed since the baseline: {path}"))
        } else {
            ("BASE-LOCAL-PROGRAM-NEW", format!("New program in /usr/local since the baseline: {path}"))
        };
        out.push(
            Finding::new(if now.contains("packed with UPX") { Severity::High } else { Severity::Medium }, MODULE, rule, title)
                .path(path)
                .evidence(format!("{path}\n{now}\n(compared with {src})"))
                .about([format!("{path} {now}")])
                .description("/usr/local holds what was installed by hand, outside apt. Check that you or an administrator put it there.")
                .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                .verify(Verify::cmd("sha256sum").arg(path)),
        );
    }
    push_rest(
        out,
        &rest.iter().map(|(p, n, c)| (p.as_str(), n.as_str(), *c, n.contains("packed with UPX"))).collect::<Vec<_>>(),
        "BASE-LOCAL-PROGRAM-CHANGED",
        "BASE-LOCAL-PROGRAM-NEW",
        "/usr/local",
        src,
    );
}

/// Packages installed at a different version than the baseline recorded, newly installed, or with
/// a new architecture.
fn compare_package_versions(base: &Baseline, inv: &Inventory, src: &str, out: &mut Vec<Finding>) {
    let (Some(then), Some(now)) = (&base.installed_packages, &inv.installed_packages) else { return };
    let by_name = |list: &[String]| {
        let mut found: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for (name, version) in list.iter().filter_map(|p| p.split_once(' ')) {
            found.entry(name.to_string()).or_default().insert(version.to_string());
        }
        found
    };
    let (then, now) = (by_name(then), by_name(now));
    let bare = |p: &str| p.strip_suffix(RETIRED).unwrap_or(p).to_string();
    let local: BTreeSet<String> = inv.local_packages.iter().flatten().map(|p| bare(p)).collect();
    let known: Option<BTreeSet<String>> = base.local_packages.as_ref().map(|l| l.iter().map(|p| bare(p)).collect());
    let mut added: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    if let (Some(old), Some(new)) = (&base.package_sums, &inv.package_sums) {
        for key in new.keys().filter(|k| !old.contains_key(*k)) {
            added.entry(key.split(':').next().unwrap_or(key)).or_default().push(key);
        }
    }
    for (name, versions) in &now {
        let before = then.get(name);
        let new_keys = added.get(name.as_str());
        if before == Some(versions) && new_keys.is_none() {
            continue;
        }
        // a new package that no source offers has its own finding (BASE-LOCAL-PACKAGE)
        if local.contains(name) && known.as_ref().is_some_and(|k| !k.contains(name)) {
            continue;
        }
        let list = |v: &BTreeSet<String>| v.iter().cloned().collect::<Vec<_>>().join(", ");
        let was = before.map(list).unwrap_or_else(|| "not installed".into());
        let arch = new_keys
            .filter(|_| before == Some(versions))
            .map(|k| format!(" (new files: {})", k.join(", ")))
            .unwrap_or_default();
        let source = if local.contains(name) { "a source offers this package: no" } else { FROM_A_SOURCE };
        out.push(
            Finding::new(
                Severity::Medium,
                MODULE,
                PACKAGE_CHANGED,
                format!("Package changed since the baseline: {name}"),
            )
            .about([format!("{name} {}", list(versions))])
            .evidence(format!("{name}\nbefore: {was}  now: {}{arch}\n{source}\n(compared with {src})", list(versions)))
            .facts(Facts {
                package: Some(name.clone()),
                versions: versions.iter().cloned().collect(),
                offered: source == FROM_A_SOURCE,
                ..Facts::default()
            })
            .description("The installed package is not the one the baseline recorded.")
            .verify(Verify::cmd("apt-cache policy").arg(name))
            .verify(Verify::cmd("grep -E").arg(format!(" (install|upgrade) {name}:")).fixed("/var/log/dpkg.log")),
        );
    }
    // a package that is gone: what it did is no longer done
    let list = |v: &BTreeSet<String>| v.iter().cloned().collect::<Vec<_>>().join(", ");
    for (name, versions) in then.iter().filter(|(name, _)| !now.contains_key(*name)) {
        let protecting = protecting_package(name);
        let why = if protecting {
            " It protects the system (auditing, AppArmor, a firewall, automatic updates or file checks): without it, that protection is gone."
        } else {
            ""
        };
        let bare = name.split(':').next().unwrap_or(name);
        out.push(
            Finding::new(
                if protecting { Severity::High } else { Severity::Medium },
                MODULE,
                PACKAGE_REMOVED,
                format!("A package was removed since the baseline: {name}"),
            )
            .about([format!("{name} removed")])
            .evidence(format!("{name}\nbefore: {}  now: not installed\n(compared with {src})", list(versions)))
            .facts(Facts { package: Some(name.clone()), ..Facts::default() })
            .description(format!("The package that the baseline recorded is no longer installed, and apt's history does not show that apt removed it after the baseline. Removing it with dpkg does this.{why}"))
            .verify(Verify::cmd("grep -B4 -A2").arg(format!("{bare}:")).fixed("/var/log/apt/history.log"))
            .verify(Verify::cmd("grep -E").arg(format!(" (remove|purge) {bare}:")).fixed("/var/log/dpkg.log")),
        );
    }
}

/// Compare the current inventory against the baseline. Only categories scanned both then and now
/// are compared; the others get a note.
pub fn compare(base: &Baseline, inv: &Inventory, modules_now: &[String]) -> (Vec<Finding>, Vec<String>) {
    compare_with(base, inv, modules_now, &|_, _| false)
}

/// What the comparison with a baseline looks at, and the ways it does: each kind of thing the baseline
/// holds is compared by a function of its own, which adds findings (`out`) and notes about what was
/// not compared. `compare_with` calls them in an order that matters (what is lowered afterwards must
/// already be there).
struct Comparing<'a> {
    base: &'a Baseline,
    inv: &'a Inventory,
    modules_now: &'a [String],
    src: String,
}

impl Comparing<'_> {
    /// Did the module run in the scan of the baseline and in this one?
    fn both(&self, module: &str) -> bool {
        self.base.modules.iter().any(|x| x == module) && self.modules_now.iter().any(|x| x == module)
    }

    /// SUID and SGID files (`fs_perms`): new and changed ones, and the note when `fs_perms` did not run in both scans.
    fn compare_suid(&self, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
        let (base, inv) = (self.base, self.inv);
        let src = self.src.as_str();
        let both = |m: &str| self.both(m);
        if both("fs_perms") {
            let old: BTreeMap<&str, &SuidEntry> = base.suid.iter().map(|e| (e.path.as_str(), e)).collect();
            let new: BTreeMap<&str, &SuidEntry> = inv.suid.iter().map(|e| (e.path.as_str(), e)).collect();
            for (path, e) in &new {
                let ev = format!(
                    "{path} mode {} owner {}:{} sha256 {}",
                    e.mode,
                    e.uid,
                    e.gid,
                    e.sha256.as_deref().unwrap_or("(content not checked)")
                );
                let verify = vec![
                    Verify::cmd("stat").arg(path),
                    Verify::cmd("dpkg -S").arg(path),
                    Verify::cmd("sha256sum").arg(path),
                ];
                match old.get(path) {
                None => out.push(
                    Finding::new(Severity::Critical, MODULE, "BASE-SUID-NEW", format!("New SUID/SGID file since the baseline: {path}"))
                        .path(path)
                        .evidence(format!("{ev}\n(missing from {src})"))
                        .about([&ev])
                        .description("The file got SUID/SGID after the baseline was created. Unless it comes from a known package installation, this is a strong sign of a root backdoor.")
                        .verify_all(verify),
                ),
                Some(o) if o.sha256.is_some() && e.sha256.is_some() && o.sha256 != e.sha256 => out.push(
                    Finding::new(Severity::Critical, MODULE, "BASE-SUID-CHANGED", format!("SUID/SGID file content changed: {path}"))
                        .path(path)
                        .evidence(format!("{ev}\npreviously {}", o.sha256.as_deref().map(crate::content::Content::describe).unwrap_or_else(|| "?".into())))
                        .about([&ev])
                        .description("The content of a SUID/SGID file has changed since the baseline. After a package update that is expected (check with debsums); otherwise the binary may have been replaced.")
                        .verify_all(verify)
                        .verify("grep -E ' (upgrade|install) ' /var/log/dpkg.log | tail -20"),
                ),
                Some(o) if o.mode != e.mode || o.uid != e.uid || o.gid != e.gid => out.push(
                    Finding::new(Severity::High, MODULE, "BASE-SUID-PERMS", format!("SUID/SGID file permissions changed: {path}"))
                        .path(path)
                        .evidence(format!("now: {} {}:{}  before: {} {}:{}", e.mode, e.uid, e.gid, o.mode, o.uid, o.gid))
                        .about([format!("{path} mode {} owner {}:{}", e.mode, e.uid, e.gid)])
                        .description("Permissions or owner have changed since the baseline.")
                        .verify_all(verify),
                ),
                _ => {}
            }
            }
            for path in old.keys().filter(|p| !new.contains_key(*p)) {
                out.push(
                    Finding::new(
                        Severity::Low,
                        MODULE,
                        "BASE-SUID-REMOVED",
                        format!("SUID/SGID file gone since the baseline: {path}"),
                    )
                    .path(path)
                    .evidence(format!("{path} was in {src}"))
                    .description("The file was removed or lost SUID/SGID – usually an uninstall.")
                    .verify(Verify::cmd("ls -l").arg(path)),
                );
            }
        } else {
            notes.push("SUID/SGID was not compared with the baseline (fs_perms did not run in both scans)".into());
        }
    }

    /// Capabilities, and the programs in home folders (`fs_perms`).
    fn compare_file_programs(&self, out: &mut Vec<Finding>) {
        let (base, inv) = (self.base, self.inv);
        let src = self.src.as_str();
        let both = |m: &str| self.both(m);
        if both("fs_perms") {
            compare_capabilities(base, inv, src, out);
            compare_home_programs(base, inv, src, out);
        }
    }

    /// Listening ports (`net_proc`), and the note that the firewall's rules could not be read.
    fn compare_listeners(&self, trusted: &dyn Fn(&str, &str) -> bool, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
        let (base, inv) = (self.base, self.inv);
        let src = self.src.as_str();
        let both = |m: &str| self.both(m);
        if both("net_proc") {
            // Programs such as KDE Connect, Tailscale or the NFS client pick a random (ephemeral)
            // port at every start. A random port of a program that already listened when the baseline
            // was made is not new, as long as it is no more reachable than the program's ports were
            // then; any other new port is reported, grouped per program. Programs are identified by
            // their full path, since anyone can name a program after another one, and an interpreter
            // (python3, node, a shell) is never known this way: what it runs is not its program file.
            // Each (protocol, program) is kept with whether one of its ports was reachable from the
            // network then (or said nothing, in older baselines).
            let mut known: BTreeMap<(&str, &str), bool> = BTreeMap::new();
            // sockets without a readable path, and all entries of older baselines, only have a name:
            // the name is trusted for installed programs (and where there is no path now either)
            let mut named: BTreeMap<(&str, &str), bool> = BTreeMap::new();
            for l in &base.listeners {
                let wide = l.reach != "local";
                let (map, who) =
                    if l.exe.is_empty() { (&mut named, l.process.as_str()) } else { (&mut known, l.exe.as_str()) };
                let entry = map.entry((l.proto.as_str(), who)).or_insert(false);
                *entry |= wide;
            }
            let mut fresh: BTreeMap<(String, String), Vec<ListenerKey>> = BTreeMap::new();
            for l in listener_keys(inv) {
                // the same port and program as at baseline time, and no more reachable than then
                if crate::baseline::listener_known(&base.listeners, &l) {
                    continue;
                }
                let installed = l.exe.is_empty() || crate::exceptions::is_under_usr(&l.exe);
                let name = if l.exe.is_empty() { l.process.as_str() } else { crate::procinfo::basename(&l.exe) };
                let no_wider = |wide: &bool| *wide || l.reach != "reachable";
                let before = known
                    .get(&(l.proto.as_str(), l.exe.as_str()))
                    .or_else(|| installed.then(|| named.get(&(l.proto.as_str(), l.process.as_str()))).flatten());
                if l.port >= 32768 && !crate::procinfo::runs_any_code(name) && before.is_some_and(no_wider) {
                    continue;
                }
                fresh.entry((l.process.clone(), l.exe.clone())).or_default().push(l);
            }
            for ((process, exe), list) in fresh {
                // new ports of a program the user trusts (by name and program file) are not reported
                if trusted(&process, &exe) {
                    continue;
                }
                let fixed = list.iter().any(|l| l.port < 32768);
                // a port reachable only from this computer (a development server, a program's own
                // helper) is worth a look but is not a way in (found by the lab's false-alarm test)
                let only_here = list.iter().all(|l| {
                    let mut seen = inv
                        .connections
                        .iter()
                        .filter(|c| c.listening && c.local_port == l.port && c.proto.starts_with(l.proto.as_str()))
                        .peekable();
                    seen.peek().is_some()
                        && seen
                            .all(|c| c.local_addr.parse().is_ok_and(|a| crate::modules::net_proc::ip_is_loopback(&a)))
                });
                let ports: Vec<String> = list.iter().map(|l| format!("{}/{}", l.proto, l.port)).collect();
                out.push(
                Finding::new(
                    if fixed && !only_here { Severity::High } else { Severity::Medium },
                    MODULE,
                    "BASE-LISTEN-NEW",
                    format!("New listening port(s) since the baseline: {} ({process})", ports.join(", ")),
                )
                .about(list.iter().map(|l| {
                    // who runs the program and who can reach the port, as the scan saw it
                    // (a process name alone is whatever the program chose)
                    let program = if exe.is_empty() { format!("{process} {}", crate::finding::UNKNOWN) } else { exe.clone() };
                    let seen: BTreeSet<String> = inv
                        .connections
                        .iter()
                        .filter(|c| c.listening && c.local_port == l.port && c.proto.starts_with(l.proto.as_str()))
                        .map(|c| match c.local_addr.parse() {
                            Ok(address) => format!("uid {}: {program} {}/{}, reachable from {}", c.uid, l.proto, l.port, crate::modules::net_proc::exposure(&address)),
                            Err(_) => format!("uid {}: {program} {}/{}", c.uid, l.proto, l.port),
                        })
                        .collect();
                    if seen.is_empty() { format!("{program} {}/{}", l.proto, l.port) } else { seen.into_iter().collect::<Vec<_>>().join("; ") }
                }))
                .evidence(format!("{} owned by {process}{}\n(missing from {src})", ports.join(", "), if exe.is_empty() { String::new() } else { format!(" ({exe})") }))
                .description(format!(
                    "{} A program is recognised by its file. Where that cannot be read (kernel threads and programs that have ended; in a scan without root, every other user's program), random ports are matched by the name alone, as for an installed program.",
                    if fixed {
                        "A service listens on a port that did not exist when the baseline was created."
                    } else {
                        "A program that did not listen at baseline time now listens on random ports. Check that you know it."
                    }
                ))
                // the program chose its own name, so it is quoted
                .verify(Verify::cmd("ss -tulpn").pipe(Verify::cmd("grep -F --").arg(&process))),
            );
            }
        } else {
            notes.push(
                "Listening ports were not compared with the baseline (net_proc did not run in both scans)".into(),
            );
        }
        if both("net_proc") && base.firewall_rules.is_some() && inv.firewall_rules.is_none() {
            notes.push(
                "The firewall rules were NOT compared with the baseline: they could not be read in this scan.".into(),
            );
        }
    }

    /// Persistence files (desktop files too, which `desktop_session` records), enabled units, programs in /usr/local and accounts.
    fn compare_persistence(&self, out: &mut Vec<Finding>, notes: &mut Vec<String>) {
        let (base, inv) = (self.base, self.inv);
        let src = self.src.as_str();
        let both = |m: &str| self.both(m);
        let modules_now = self.modules_now;
        // desktop files are recorded by desktop_session (by persistence in older versions)
        let now = |m: &str| modules_now.iter().any(|x| x == m);
        let desktop =
            now("desktop_session") && base.modules.iter().any(|m| m == "desktop_session" || m == "persistence");
        // a baseline from before 0.40.50 holds ufw's files as persistence files; the firewall's own comparison
        // (BASE-FIREWALL-*) judges them now, and a rule that closes or switches on is no alarm
        let covered = |path: &str| {
            !path.starts_with("/etc/ufw/") && if is_desktop_path(path) { desktop } else { both("persistence") }
        };
        if both("persistence") || desktop {
            for (path, hash) in inv.persistence_files.iter().filter(|(p, _)| covered(p)) {
                match base.persistence_files.get(path) {
                None => out.push(
                    Finding::new(Severity::High, MODULE, "BASE-PERSIST-NEW", format!("New persistence file since the baseline: {path}"))
                        .path(path)
                        .evidence(format!("{path} {}\n(missing from {src})", crate::content::Content::describe(hash)))
                        .about([format!("{path} sha256 {hash}")])
                        .description("A file that controls automatic execution (systemd, cron, ssh, pam, shell files …) has appeared.")
                        .verify(Verify::cmd("cat").arg(path))
                        .verify(Verify::cmd("dpkg -S").arg(path)),
                ),
                Some(old) if old != hash => out.push(
                    Finding::new(Severity::High, MODULE, "BASE-PERSIST-CHANGED", format!("Persistence file changed since the baseline: {path}"))
                        .path(path)
                        .evidence(format!("{path}\nnow {}\npreviously {}", crate::content::Content::describe(hash), crate::content::Content::describe(old)))
                        .about([format!("{path} sha256 {hash}")])
                        .description("The file controls automatic execution or login and has changed. Check the change.")
                        .verify(Verify::cmd("cat").arg(path))
                        .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path)),
                ),
                _ => {}
            }
            }
            // (environment files in /run were recorded by 0.40.5 to 0.40.7: gone from the list, not removed)
            for path in base.persistence_files.keys().filter(|p| {
                covered(p)
                    && !inv.persistence_files.contains_key(*p)
                    && !(p.starts_with("/run/") && !p.starts_with("/run/systemd/"))
            }) {
                out.push(
                    Finding::new(
                        Severity::Low,
                        MODULE,
                        "BASE-PERSIST-REMOVED",
                        format!("Persistence file gone since the baseline: {path}"),
                    )
                    .path(path)
                    .evidence(format!("{path} was in {src}"))
                    .description("The file has been removed since the baseline.")
                    .verify(Verify::cmd("ls -l").arg(path)),
                );
            }
        } else {
            notes.push(
                "Persistence files were not compared with the baseline (persistence did not run in both scans)".into(),
            );
        }
        if both("persistence") {
            compare_enabled_units(base, inv, src, out);
            compare_local_programs(base, inv, src, out);
        }
        if both("persistence") && !base.accounts.is_empty() && !inv.accounts.is_empty() {
            compare_accounts(&base.accounts, &inv.accounts, src, out);
        }
    }

    /// A user's own desktop settings change in daily use: findings about them are lowered; system files and others are not.
    fn lower_own_desktop_settings(&self, out: &mut [Finding]) {
        // a user's own desktop settings change in daily use; system files and other files do not
        for f in out.iter_mut().filter(|f| f.rule == "BASE-PERSIST-NEW" || f.rule == "BASE-PERSIST-CHANGED") {
            // the file the finding is about, from its own field: never cut out of the evidence text, which
            // a file name can shape (and which starts with a size, not a hash, for a large file); a
            // finding without it is not lowered
            let path = f.path.as_deref().unwrap_or("");
            let own = path.starts_with("/home/") || path.starts_with("/root/");
            if is_desktop_path(path) && own {
                f.severity = Severity::Medium;
                f.description = "A file that starts things in a desktop session is new or changed. Adding an autostart entry or changing a desktop setting does this; check that it was you.".into();
            } else if own
                && (path.ends_with("mimeapps.list")
                    || path.ends_with("/.vimrc")
                    || path.contains("/.vim/")
                    || path.contains("/.config/nvim/"))
            {
                f.severity = Severity::Medium;
                f.description = "Your editor's settings or the list of programs that open your files is new or changed. Using the editor or choosing a default program does this; check that it was you.".into();
            } else if path.ends_with("/tasks.json") && own {
                f.severity = Severity::Medium;
                f.description =
                    "A task that runs when a folder is opened is new or changed. Check the command it runs.".into();
            } else if path.ends_with(".pth") && own {
                f.severity = Severity::Medium;
                f.description = "A Python path file in your home folder is new or changed. Installing or removing a Python package does this; check the folders and lines it names.".into();
            } else if path.ends_with("/pkcs11.txt") && own {
                // browsers and mail clients write these themselves; PERS-KEY-MODULE judges the libraries
                f.severity = Severity::Medium;
                f.description = "The list of key libraries of a browser or mail program is new or changed. The program writes it itself; check that the library= lines name nothing you do not know.".into();
            }
        }
    }

    /// Who may log in or use what, the desktop, and the boot settings.
    fn compare_access_and_boot(&self, out: &mut Vec<Finding>) {
        let (base, inv) = (self.base, self.inv);
        let src = self.src.as_str();
        let both = |m: &str| self.both(m);
        compare_access(base, inv, &both, src, out);
        if both("desktop_session") {
            compare_desktop(base.desktop.as_deref(), inv.desktop.as_deref(), src, out);
        }

        if both("kernel") && !base.boot.is_empty() && !inv.boot.is_empty() {
            compare_boot(&base.boot, &inv.boot, src, out);
        }
    }

    /// A baseline from an older version did not record every kind of file: what is new for that reason is Low.
    fn lower_what_the_baseline_did_not_track(&self, out: &mut [Finding]) {
        let (base, inv) = (self.base, self.inv);
        // a baseline made by an older version did not record every kind of file yet (the library path
        // files /etc/ld.so.conf* were added later); those are "newly tracked", not suspicious
        // (what was held back from the baseline stays what it was, whatever version it now says)
        let older = base.scanner_version != env!("CARGO_PKG_VERSION");
        if older || !base.held_back.is_empty() {
            for f in out.iter_mut() {
                let Some(path) = f.path.as_deref() else { continue };
                if f.rule == "BASE-PERSIST-NEW"
                    && (base.held_back.contains(path) || older && newly_watched(inv, path, &base.scanner_version))
                {
                    f.severity = Severity::Low;
                    f.description = "This kind of file was not tracked yet when the baseline was made by an older scanner version, so it is new to the baseline, not necessarily new on the machine. It is added to the baseline automatically after a clean scan as root.".into();
                }
            }
        }
    }
}

/// [`compare`], leaving out new listening ports of programs accepted by
/// `trusted(name, program file)`.
pub fn compare_with(
    base: &Baseline,
    inv: &Inventory,
    modules_now: &[String],
    trusted: &dyn Fn(&str, &str) -> bool,
) -> (Vec<Finding>, Vec<String>) {
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let comparing =
        Comparing { base, inv, modules_now, src: format!("baseline from {} ({})", base.created_at, base.hostname) };

    comparing.compare_suid(&mut out, &mut notes);

    comparing.compare_file_programs(&mut out);

    comparing.compare_listeners(trusted, &mut out, &mut notes);

    comparing.compare_persistence(&mut out, &mut notes);

    comparing.lower_own_desktop_settings(&mut out);
    comparing.compare_access_and_boot(&mut out);

    comparing.lower_what_the_baseline_did_not_track(&mut out);
    keep_what_was_not_read(&mut out, &mut notes, inv);
    (out, notes)
}

/// Nothing below a FUSE file system that was not read is gone: it was not looked at. Those findings
/// are left out, and a note says how many.
fn keep_what_was_not_read(out: &mut Vec<Finding>, notes: &mut Vec<String>, inv: &Inventory) {
    if inv.left_alone.is_empty() {
        return;
    }
    let below = |path: &str| {
        inv.left_alone
            .iter()
            .any(|point| path == point || path.strip_prefix(point.as_str()).is_some_and(|rest| rest.starts_with('/')))
    };
    let before = out.len();
    out.retain(|f| gone_from(f).is_none() || !f.path.as_deref().is_some_and(below));
    let left_out = before - out.len();
    if left_out > 0 {
        let points: Vec<&str> = inv.left_alone.iter().map(String::as_str).collect();
        notes.push(format!(
            "{left_out} thing(s) that the baseline holds were NOT reported as removed: they are in a FUSE file system that was not read ({})",
            points.join(", ")
        ));
    }
}

/// [`compare_with`] for a scan in which the modules `partial` were stopped at their time limit: what
/// they saw that is new or changed is reported, but nothing they would have seen is reported as gone
/// (they may simply not have got to it). The note says what was left out.
pub fn compare_partial(
    base: &Baseline,
    inv: &Inventory,
    modules_now: &[String],
    partial: &[String],
    trusted: &dyn Fn(&str, &str) -> bool,
) -> (Vec<Finding>, Vec<String>) {
    let (found, mut notes) = compare_with(base, inv, modules_now, trusted);
    let mut left_out = 0;
    let found: Vec<Finding> = found
        .into_iter()
        .filter(|f| {
            let keep = gone_from(f).is_none_or(|m| !partial.iter().any(|p| p == m));
            left_out += usize::from(!keep);
            keep
        })
        .collect();
    if left_out > 0 {
        notes.push(format!(
            "{left_out} thing(s) that the baseline holds and this scan did not see were NOT reported as removed: {} stopped at its time limit before it could have seen them all",
            partial.join(", ")
        ));
    }
    (found, notes)
}

/// The module whose inventory a "gone since the baseline" finding comes from, if `f` is one.
fn gone_from(f: &Finding) -> Option<&'static str> {
    match f.rule.as_str() {
        "BASE-SUID-REMOVED" => Some("fs_perms"),
        "BASE-PERSIST-REMOVED" if f.path.as_deref().is_some_and(is_desktop_path) => Some("desktop_session"),
        "BASE-PERSIST-REMOVED" | UNIT_DISABLED | PACKAGE_REMOVED | "BASE-ACCOUNT-REMOVED" => Some("persistence"),
        _ => None,
    }
}

/// A graphical desktop on a machine that had none, or a new program that shares the screen with
/// others.
fn compare_desktop(old: Option<&[String]>, new: Option<&[String]>, src: &str, out: &mut Vec<Finding>) {
    let (Some(old), Some(new)) = (old, new) else { return };
    let fresh: Vec<&str> = new
        .iter()
        .filter(|s| !old.contains(s) && (old.is_empty() || ["x11vnc", "Xvnc", "Xvfb"].iter().any(|r| s.ends_with(r))))
        .map(String::as_str)
        .collect();
    if fresh.is_empty() {
        return;
    }
    let (severity, title) = if old.is_empty() {
        (Severity::High, "A graphical desktop appeared on a machine that had none")
    } else {
        (Severity::Medium, "A virtual or remote screen is running that was not there before")
    };
    out.push(
        Finding::new(severity, MODULE, "BASE-DESKTOP-NEW", title)
            .evidence(format!("{}\n(compared with {src})", fresh.join("\n")))
            .about(&fresh)
            .description("Servers do not grow a desktop by themselves. Someone installed or started graphical software, which can be a way to control the machine remotely.")
            .verify("grep ' install ' /var/log/dpkg.log | tail -30")
            .verify("ps -e -o pid,user,lstart,cmd | grep -iE 'xorg|vnc|wayland|xvfb'"),
    );
}

/// Secure Boot, kernel lockdown and the firmware's boot entries.
fn compare_boot(old: &BTreeMap<String, String>, new: &BTreeMap<String, String>, src: &str, out: &mut Vec<Finding>) {
    let mut push = |severity: Severity, rule: &str, title: String, evidence: String| {
        out.push(
            Finding::new(severity, MODULE, rule, title)
                .about([&evidence])
                .evidence(format!("{evidence}\n(compared with {src})"))
                .description("How the machine starts has changed since the baseline. Firmware updates, new operating systems and changes in the firmware setup do this; a boot-level attack does too.")
                .verify("efibootmgr -v")
                .verify("cat /sys/kernel/security/lockdown; mokutil --sb-state"),
        );
    };
    let get = |m: &BTreeMap<String, String>, k: &str| m.get(k).cloned().unwrap_or_default();
    if get(old, "secure_boot") == "on" && get(new, "secure_boot") == "off" {
        push(
            Severity::High,
            "BASE-SECUREBOOT-OFF",
            "Secure Boot has been switched off since the baseline".into(),
            "secure_boot: on → off".into(),
        );
    }
    if ["integrity", "confidentiality"].contains(&get(old, "lockdown").as_str()) && get(new, "lockdown") == "none" {
        push(
            Severity::High,
            "BASE-LOCKDOWN-OFF",
            "The kernel lockdown is gone since the baseline".into(),
            format!("lockdown: {} → none", get(old, "lockdown")),
        );
    }
    for (key, name) in [("apparmor", "AppArmor"), ("selinux", "SELinux")] {
        if ["on", "enforcing"].contains(&get(old, key).as_str())
            && ["off", "permissive"].contains(&get(new, key).as_str())
        {
            push(
                Severity::High,
                "BASE-APPARMOR-OFF",
                format!("{name} stopped protecting since the baseline"),
                format!("{key}: {} → {}", get(old, key), get(new, key)),
            );
        }
    }
    for (key, value) in new.iter().filter(|(k, _)| k.starts_with("boot_entry ")) {
        let name = key.trim_start_matches("boot_entry ");
        match old.get(key) {
            None => push(
                Severity::Medium,
                "BASE-BOOT-ENTRY-NEW",
                format!("New firmware boot entry since the baseline: Boot{name}"),
                format!("Boot{name}: {value}"),
            ),
            Some(before) if before != value => push(
                Severity::Medium,
                "BASE-BOOT-ENTRY-CHANGED",
                format!("Firmware boot entry changed since the baseline: Boot{name}"),
                format!("Boot{name}\nnow: {value}\nbefore: {before}"),
            ),
            _ => {}
        }
    }
    if !get(old, "boot_order").is_empty()
        && !get(new, "boot_order").is_empty()
        && get(old, "boot_order") != get(new, "boot_order")
    {
        push(
            Severity::Low,
            "BASE-BOOT-ORDER",
            "The firmware boot order changed since the baseline".into(),
            format!("{} → {}", get(old, "boot_order"), get(new, "boot_order")),
        );
    }
}

fn describe_account(a: &AccountEntry) -> String {
    format!(
        "{}: UID {} shell {} password {} groups [{}]",
        a.name,
        a.uid,
        a.shell,
        match a.password {
            Some(true) => "yes",
            Some(false) => "locked",
            None => "?",
        },
        a.groups.join(", ")
    )
}

/// Accounts added, removed and changed since the baseline.
fn compare_accounts(old: &[AccountEntry], new: &[AccountEntry], src: &str, out: &mut Vec<Finding>) {
    let finding = |sev, rule: &str, title: String, evidence: String, text: &str, name: &str| {
        Finding::new(sev, MODULE, rule, title)
            .about([&evidence])
            .evidence(format!("{evidence}\n(compared with {src})"))
            .description(text)
            .verify(Verify::cmd("getent passwd").arg(name).then(Verify::cmd("id").arg(name)))
            .verify("grep -E 'useradd|usermod|groupadd|gpasswd|chsh|passwd' /var/log/auth.log; journalctl -t useradd -t usermod -t groupadd")
    };
    for a in new {
        let Some(o) = old.iter().find(|o| o.name == a.name) else {
            let system = a.uid < 1000
                && a.uid != 0
                && !is_login_shell(&a.shell)
                && a.groups.is_empty()
                && a.password != Some(true);
            let sev = if a.uid == 0 {
                Severity::Critical
            } else if system {
                Severity::Low
            } else {
                Severity::High
            };
            out.push(finding(
                sev,
                "BASE-ACCOUNT-NEW",
                format!("New account since the baseline: {}", a.name),
                describe_account(a),
                if system {
                    "A new system account without login – normally created by installing a package."
                } else {
                    "An account that can log in or has special rights was added. Make sure you created it."
                },
                &a.name,
            ));
            continue;
        };
        if o.uid != a.uid {
            let sev = if a.uid == 0 { Severity::Critical } else { Severity::High };
            out.push(finding(
                sev,
                "BASE-ACCOUNT-UID",
                format!("User id changed: {}", a.name),
                format!("UID {} → {}", o.uid, a.uid),
                "Changing an account's user id (especially to 0, root) is how hidden root accounts are made.",
                &a.name,
            ));
        }
        if o.shell != a.shell {
            let opened = !is_login_shell(&o.shell) && is_login_shell(&a.shell);
            let sev = if opened && a.uid < 1000 {
                Severity::Critical
            } else if opened {
                Severity::High
            } else {
                Severity::Low
            };
            out.push(finding(sev, "BASE-ACCOUNT-SHELL", format!("Login shell changed: {}", a.name), format!("{} → {}", o.shell, a.shell), if opened { "An account that could not log in now has a shell – a common way to turn a service account into a backdoor." } else { "The shell of the account changed." }, &a.name));
        }
        let gained: Vec<&String> = a.groups.iter().filter(|g| !o.groups.contains(g)).collect();
        if !gained.is_empty() {
            let list: Vec<&str> = gained.iter().map(|s| s.as_str()).collect();
            out.push(finding(
                Severity::High,
                "BASE-ACCOUNT-GROUP",
                format!("Account gained powerful group(s): {}", a.name),
                format!("{} joined {}", a.name, list.join(", ")),
                "Membership in these groups gives root or near-root power.",
                &a.name,
            ));
        }
        // root and the service accounts (below 1000) are High: root is locked on many Debian
        // installs, and a service account never needs a password; an ordinary account is Medium
        if o.password == Some(false) && a.password == Some(true) {
            let ordinary = a.uid >= 1000;
            out.push(finding(
                if ordinary { Severity::Medium } else { Severity::High },
                "BASE-ACCOUNT-PASSWORD",
                format!("Account got a password: {}", a.name),
                describe_account(a),
                if a.uid == 0 {
                    "root was locked and can now log in with a password: whoever knows it is root, also over the network where root logins are allowed."
                } else if ordinary {
                    "The account was locked (or had no password) and can now log in with a password. Make sure you set it."
                } else {
                    "A service account that was locked can now log in with a password."
                },
                &a.name,
            ));
        }
    }
    for o in old.iter().filter(|o| !new.iter().any(|a| a.name == o.name)) {
        out.push(finding(
            Severity::Low,
            "BASE-ACCOUNT-REMOVED",
            format!("Account removed since the baseline: {}", o.name),
            describe_account(o),
            "The account no longer exists.",
            &o.name,
        ));
    }
}

/// Boot files on the EFI partition that the baseline records by their content (built on this
/// computer, or in other folders): a changed one, and one new to a baseline that read the partition.
fn compare_efi_files(base: &Baseline, inv: &crate::modules::Inventory, src: &str, out: &mut Vec<Finding>) {
    for (key, hash) in inv.boot.iter().filter(|(k, _)| k.starts_with("efi_file ")) {
        // a file the baseline did not have, when that baseline read the partition (0.40.68)
        if !base.boot.contains_key(key) && base.boot.contains_key("efi_read") {
            let path = key.trim_start_matches("efi_file ");
            out.push(
                Finding::new(Severity::Medium, MODULE, "BASE-EFI-FILE-CHANGED", format!("A new boot file since the baseline: {path}"))
                    .path(path)
                    .evidence(format!("{path}\nsha256 {hash}\n(compared with {src})"))
                    .about([format!("{path} sha256 {hash}")])
                    .description("The file is on the EFI partition, where the firmware starts what comes before the operating system. Another operating system, a firmware update or a boot tool puts files here; check that you know this one.")
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                    .verify("efibootmgr -v"),
            );
        }
        if let Some(before) = base.boot.get(key).filter(|b| *b != hash) {
            let path = key.trim_start_matches("efi_file ");
            out.push(
                Finding::new(Severity::Medium, MODULE, "BASE-EFI-FILE-CHANGED", format!("A boot file built on this computer changed since the baseline: {path}"))
                    .path(path)
                    .evidence(format!("{path}\nnow sha256 {hash}\npreviously sha256 {before}\n(compared with {src})"))
                    .about([format!("{path} sha256 {hash}")])
                    .description("grub-install writes this file again after a GRUB update. If GRUB was not updated, something else changed what starts before the operating system.")
                    .verify(Verify::cmd("ls -l --time-style=full-iso").arg(path))
                    .verify("grep -E ' (upgrade|install) grub' /var/log/dpkg.log | tail"),
            );
        }
    }
}
