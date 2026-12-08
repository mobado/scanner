//! Baselines: a JSON snapshot of the machine (SUID/SGID files, listening ports, persistence files,
//! packages, accounts, boot state and more). A later scan is compared against it, and what is new
//! or changed is reported.

use crate::error::ScanError;
use crate::finding::{Finding, Severity};
use crate::modules::desktop_session::is_desktop_path;
use crate::modules::firewall::comparable_rule;
use crate::modules::fs_perms::SuidEntry;
use crate::modules::persistence::extra::{is_login_shell, AccountEntry};
use crate::modules::persistence::packages::{only_the_list_differs, sums_differ, RETIRED};
use crate::modules::Inventory;
use crate::report::Report;
use crate::verify::Verify;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

mod compare;
pub use compare::*;

pub const MODULE: &str = "baseline";
pub const FORMAT_VERSION: u32 = 1;

/// The largest baseline read. One of a large desktop with every package file is tens of MB; a
/// larger file is not one the scanner wrote.
pub const MOST_BYTES: u64 = 512 * 1024 * 1024;

/// The most entries (files, packages, ports, keys...) a baseline may hold in all.
pub const MOST_ENTRIES: usize = 5_000_000;

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListenerKey {
    pub proto: String,
    pub port: u16,
    pub process: String,
    /// The program's full path; empty when it could not be read, and in older baselines.
    #[serde(default)]
    pub exe: String,
}

/// A program path that stays the same between starts: an AppImage is mounted in a folder with a
/// new name each time, and an upgraded program that still runs is marked "(deleted)".
fn program_path(exe: &str) -> String {
    let exe = exe.strip_suffix(" (deleted)").unwrap_or(exe);
    // a path seen through a process's own namespace contains its process id, which changes
    if let Some((pid, inside)) = exe.strip_prefix("/proc/").and_then(|rest| rest.split_once("/root/")) {
        if !pid.is_empty() && pid.chars().all(|c| c.is_ascii_digit()) {
            return format!("/proc/*/root/{inside}");
        }
    }
    match exe.strip_prefix("/tmp/.mount_").and_then(|rest| rest.split_once('/')) {
        Some((_, inside)) => format!("/tmp/.mount_*/{inside}"),
        None => exe.to_string(),
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Baseline {
    pub format_version: u32,
    pub created_at: String,
    pub hostname: String,
    pub kernel: String,
    pub os: String,
    pub scanner_version: String,
    /// Modules that ran when the baseline was made.
    pub modules: Vec<String>,
    pub suid: Vec<SuidEntry>,
    pub listeners: Vec<ListenerKey>,
    pub persistence_files: BTreeMap<String, String>,
    #[serde(default)]
    pub accounts: Vec<AccountEntry>,
    #[serde(default)]
    pub boot: BTreeMap<String, String>,
    /// Signs of a graphical desktop; empty means the machine had none.
    #[serde(default)]
    pub desktop: Option<Vec<String>>,
    #[serde(default)]
    pub ssh_keys: Option<Vec<String>>,
    #[serde(default)]
    pub bluetooth: Option<Vec<String>>,
    #[serde(default)]
    pub peripherals: Option<Vec<String>>,
    #[serde(default)]
    pub addons: Option<Vec<String>>,
    #[serde(default)]
    pub editor_plugins: Option<Vec<String>>,
    #[serde(default)]
    pub local_packages: Option<Vec<String>>,
    #[serde(default)]
    pub firewall_rules: Option<Vec<String>>,
    #[serde(default)]
    pub installed_packages: Option<Vec<String>>,
    #[serde(default)]
    pub package_sums: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub home_programs: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enabled_units: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub local_programs: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub shell_addons: Option<Vec<String>>,
}

/// The reasons to record a file that came later than the paths ([`Inventory::record_reasons`]), with
/// the first version that records all of them. Such files can be anywhere.
///
/// [`Inventory::record_reasons`]: crate::modules::Inventory::record_reasons
pub const RECORDED_KINDS: [(&str, &str); 2] = [("environment-file", "0.40.8"), ("include", "0.40.6")];

/// Is the file new to a baseline made by `version` only because that version did not record it? By
/// its reasons that is so only if every one is newer than that version: a cron file that a unit also
/// reads with `EnvironmentFile=` is still recorded for where it is, and new there is new.
pub fn newly_watched(inventory: &crate::modules::Inventory, path: &str, version: &str) -> bool {
    let numbers = |v: &str| v.split(['.', '-']).map(|n| n.parse::<u64>().unwrap_or(0)).collect::<Vec<_>>();
    newly_tracked(path)
        || inventory.record_reasons.get(path).is_some_and(|reasons| {
            !reasons.is_empty()
                && reasons.iter().all(|reason| {
                    RECORDED_KINDS.iter().any(|(known, since)| known == reason && numbers(version) < numbers(since))
                })
        })
}

/// Is this a kind of file that an earlier version did not record yet?
pub fn newly_tracked(path: &str) -> bool {
    // entries starting with "/." are folders inside any home folder
    NEWLY_TRACKED.iter().any(|p| if p.starts_with("/.") { path.contains(p) } else { path.starts_with(p) })
        // folders and files that can be under different parents
        || ["/pkcs11/modules/", "/p11-kit/modules/", "/pipewire/", "/wireplumber/", "/systemd/linger/", "/EFI/Linux/", "/containers/systemd/", "/kwin/effects/"].iter().any(|p| path.contains(p))
        // recorded since 0.30: file manager menus and extensions, MATE, LXQt, shell add-ons
        || ["/kio/servicemenus/", "/kservices5/ServiceMenus/", "/share/nautilus/", "/nautilus-python/", "/share/nemo/", "/nemo-python/", "/.config/caja/", "/caja-python/", "/.config/Thunar/", "/file-manager/actions/", "/.config/mate/", "/lxqt/", "/share/gnome-shell/extensions/", "/share/cinnamon/"].iter().any(|p| path.contains(p))
        || path.ends_with("/pkcs11.txt")
        // recorded since 0.13: Python startup files, editors, file handlers, login and log rotation
        // scripts, firewall and proxy settings
        || [".pth", "customize.py", "/.vimrc", "/.gvimrc", "/.exrc", "mimeapps.list", "/.curlrc", "/.wgetrc", "/etc/curlrc", "/etc/wgetrc", ".pac", "/wpad.dat", "/etc/vim/vimrc.local"].iter().any(|e| path.ends_with(e))
        || ["/.vim/", "/.config/nvim/", "/etc/xdg/nvim/"].iter().any(|p| path.contains(p))
        || ["/etc/update-motd.d/", "/etc/logrotate", "/etc/ufw/", "/etc/firewalld/"].iter().any(|p| path.starts_with(p))
        // other files in systemd's folders; units and drop-ins were recorded before
        || path.starts_with("/etc/systemd/") && ![".service", ".timer", ".socket", ".path", ".conf"].iter().any(|e| path.ends_with(e))
        // window manager files in /etc
        ||["/etc/xdg/openbox/", "/etc/xdg/lxsession/", "/etc/sway/", "/usr/local/share/autostart/"].iter().any(|p| path.starts_with(p))
        || path.contains("-generators/")
        || path.contains("/.git/hooks/")
        // project tasks and the user's own VS Code tasks
        || path.ends_with("/tasks.json")
        // Python startup files as packages or compiled
        || ["customize/__init__.py", "customize.pyc"].iter().any(|e| path.ends_with(e))
        || path.contains("customize.cpython")
        || path == "/etc/kernel/cmdline"
        || path.contains("/NativeMessagingHosts/")
        || path.contains("/native-messaging-hosts/")
        || (path.contains("/systemd/") && path.contains(".d/") && path.ends_with(".conf"))
        // recorded since 0.40.5: the files units read through EnvironmentFile= (in practice
        // /etc/default/*), anacron's table and sudo's settings
        || path.starts_with("/etc/default/")
        || path == "/etc/anacrontab"
        || path == "/etc/sudo.conf"
}

/// Kinds of files that later versions started to record. In a baseline made by an older version
/// they are new to the baseline, not suspicious.
pub const NEWLY_TRACKED: [&str; 83] = [
    "/usr/lib/systemd/system/",
    "/usr/lib/systemd/user/",
    "/usr/local/lib/systemd/user/",
    "/usr/local/share/systemd/user/",
    "/etc/xdg/systemd/",
    "/etc/systemd/system.control/",
    "/.config/systemd/user.control/",
    "/.local/share/applications/",
    "/.gnupg/",
    "/var/lib/dpkg/diversions",
    "/usr/share/keyrings/",
    "/etc/kernel/",
    "/etc/initramfs/post-update.d/",
    "/etc/greetd/",
    "/etc/sddm.conf.d/",
    "/etc/environment.d/",
    "/usr/local/lib/environment.d/",
    "/.config/environment.d/",
    "/.pam_environment",
    "/.mozilla/native-messaging-hosts/",
    "/etc/default/grub",
    "/etc/grub.d/",
    "/var/lib/flatpak/overrides/",
    "/.local/share/flatpak/overrides/",
    "/.local/share/dbus-1/",
    "/usr/local/share/dbus-1/",
    "/.local/share/xdg-desktop-portal/",
    "/.config/xdg-desktop-portal/",
    "/usr/local/share/xdg-desktop-portal/",
    "/.config/sway/",
    "/.config/swayidle/",
    "/.config/i3/",
    "/.i3/",
    "/.config/openbox/",
    "/.config/lxsession/",
    "/.config/hypr/",
    "/.config/labwc/",
    "/.config/wayfire.ini",
    "/.fluxbox/",
    "/.xscreensaver",
    "/.local/share/kwin/",
    "/.local/share/kglobalaccel/",
    "/.config/xfce4/xinitrc",
    "/.config/gnome-session/",
    "/usr/share/autostart/",
    "/usr/share/gnome/autostart/",
    "/etc/dconf/",
    "/etc/binfmt.d/",
    "/usr/local/lib/binfmt.d/",
    "/etc/initramfs-tools/",
    "/etc/dpkg/",
    "/etc/pip.conf",
    "/etc/xdg/pip/",
    "/etc/npmrc",
    "/usr/local/etc/npmrc",
    "/etc/gitconfig",
    "/etc/nftables.conf",
    "/etc/iptables/",
    "/.local/share/polkit-1/",
    "/.config/polkit-1/",
    "/.xinitrc",
    "/.xsession",
    "/etc/apt/",
    "/etc/X11/",
    "/etc/gdm3/",
    "/etc/sddm",
    "/etc/lightdm/",
    "/etc/NetworkManager/dispatcher.d/",
    "/etc/systemd/system-sleep/",
    "/usr/lib/systemd/system-sleep/",
    "/etc/polkit-1/",
    "/usr/local/share/polkit-1/",
    "/run/polkit-1/",
    "/.config/plasma-workspace/",
    "/.config/autostart-scripts/",
    "/etc/ld.so.conf",
    "/etc/udev/",
    "/etc/modprobe.d/",
    "/etc/modules",
    "/usr/local/share/ca-certificates/",
    "/etc/ssl/private/",
    "/etc/ssh/ssh_host_",
    "/var/spool/cron/atjobs/",
];

pub fn listener_keys(inv: &Inventory) -> Vec<ListenerKey> {
    let set: BTreeSet<ListenerKey> = inv
        .connections
        .iter()
        .filter(|c| c.listening)
        .map(|c| ListenerKey {
            proto: if c.proto.starts_with("tcp") { "tcp".into() } else { "udp".into() },
            port: c.local_port,
            process: c.process.clone().unwrap_or_else(|| "?".into()),
            exe: c.exe.as_deref().map(program_path).unwrap_or_default(),
        })
        .collect();
    set.into_iter().collect()
}

impl Baseline {
    pub fn from_report(r: &Report) -> Baseline {
        Baseline {
            format_version: FORMAT_VERSION,
            created_at: r.generated_at.clone(),
            hostname: r.hostname.clone(),
            kernel: r.kernel.clone(),
            os: r.os.clone(),
            scanner_version: r.version.clone(),
            modules: r.modules.clone(),
            suid: r.inventory.suid.clone(),
            listeners: listener_keys(&r.inventory),
            persistence_files: r.inventory.persistence_files.clone(),
            accounts: r.inventory.accounts.clone(),
            boot: r.inventory.boot.clone(),
            desktop: r.inventory.desktop.clone(),
            ssh_keys: r.inventory.ssh_keys.clone(),
            bluetooth: r.inventory.bluetooth.clone(),
            peripherals: r.inventory.peripherals.clone(),
            addons: r.inventory.addons.clone(),
            editor_plugins: r.inventory.editor_plugins.clone(),
            local_packages: r.inventory.local_packages.clone(),
            firewall_rules: r.inventory.firewall_rules.clone(),
            installed_packages: r.inventory.installed_packages.clone(),
            package_sums: r.inventory.package_sums.clone(),
            home_programs: r.inventory.home_programs.clone(),
            enabled_units: r.inventory.enabled_units.clone(),
            local_programs: r.inventory.local_programs.clone(),
            shell_addons: r.inventory.shell_addons.clone(),
        }
    }

    /// Save the baseline. Returns the SHA-256 of the written bytes, so that the nightly scan can
    /// recognise its own write (see [`crate::watch`]). The file is replaced whole (a new file,
    /// renamed over it), and the one it replaces is kept as `<name>.bak`, so an interrupted or
    /// damaged write never leaves no usable baseline behind.
    pub fn save(&self, path: &Path) -> Result<String, ScanError> {
        use sha2::{Digest, Sha256};
        let json =
            crate::display::json(&serde_json::to_string_pretty(self).map_err(|e| ScanError::Baseline(e.to_string()))?);
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            let old = std::fs::read(path).map_err(|e| ScanError::io(path, e))?;
            let backup = backup_path(path);
            crate::saving::save(&backup, &old).map_err(|e| ScanError::io(&backup, e))?;
        }
        crate::saving::save(path, json.as_bytes()).map_err(|e| ScanError::io(path, e))?;
        Ok(format!("{:x}", Sha256::digest(json.as_bytes())))
    }

    /// Read a baseline, checking that it is one the scanner could have written: at most
    /// [`MOST_BYTES`] and [`MOST_ENTRIES`], a known format version, and unchanged
    /// while it was read. Each refusal says what is wrong and what to do.
    pub fn load(path: &Path) -> Result<Baseline, ScanError> {
        use std::io::Read;
        use std::os::unix::fs::MetadataExt;
        let shown = path.display();
        let advice = format!(
            "Use the previous one ({}) if it is intact, or save a new baseline as root: sudo scanner --cli --baseline-save {shown}",
            backup_path(path).display()
        );
        let refuse = |what: String| ScanError::Baseline(format!("the baseline {shown} {what}. {advice}"));
        let file = std::fs::File::open(path).map_err(|e| ScanError::io(path, e))?;
        let before = file.metadata().map_err(|e| ScanError::io(path, e))?;
        if !before.is_file() {
            return Err(refuse("is not a regular file".into()));
        }
        if before.len() > MOST_BYTES {
            return Err(refuse(format!(
                "is {} MB, larger than any baseline the scanner writes (at most {} MB)",
                before.len() >> 20,
                MOST_BYTES >> 20
            )));
        }
        let mut bytes = Vec::new();
        (&file).take(MOST_BYTES + 1).read_to_end(&mut bytes).map_err(|e| ScanError::io(path, e))?;
        let after = file.metadata().map_err(|e| ScanError::io(path, e))?;
        let state = |m: &std::fs::Metadata| (m.len(), m.mtime(), m.mtime_nsec(), m.ctime(), m.ctime_nsec());
        if state(&before) != state(&after) || bytes.len() as u64 != after.len() {
            return Err(ScanError::Baseline(format!(
                "the baseline {shown} changed while it was being read; it was not used. Scan again."
            )));
        }
        let b: Baseline = serde_json::from_slice(&bytes).map_err(|e| {
            use serde_json::error::Category;
            refuse(match e.classify() {
                Category::Eof => {
                    format!("ends too early (line {}), as after a full disk or an interrupted write", e.line())
                }
                Category::Syntax | Category::Io => format!("is damaged at line {}, column {}", e.line(), e.column()),
                Category::Data => format!("holds something a baseline does not: {e}"),
            })
        })?;
        if b.format_version == 0 {
            return Err(refuse("has no valid format version".into()));
        }
        if b.format_version > FORMAT_VERSION {
            return Err(ScanError::Baseline(format!(
                "the baseline has a newer version ({}) than the scanner supports",
                b.format_version
            )));
        }
        if b.entries() > MOST_ENTRIES {
            return Err(refuse(format!("holds {} entries, more than any machine has ({MOST_ENTRIES})", b.entries())));
        }
        Ok(b)
    }

    /// How many entries it holds in all.
    pub fn entries(&self) -> usize {
        let list = |l: &Option<Vec<String>>| l.as_ref().map_or(0, Vec::len);
        let map = |m: &Option<BTreeMap<String, String>>| m.as_ref().map_or(0, BTreeMap::len);
        self.modules.len()
            + self.suid.len()
            + self.listeners.len()
            + self.persistence_files.len()
            + self.accounts.len()
            + self.boot.len()
            + list(&self.desktop)
            + list(&self.ssh_keys)
            + list(&self.bluetooth)
            + list(&self.peripherals)
            + list(&self.addons)
            + list(&self.editor_plugins)
            + list(&self.local_packages)
            + list(&self.firewall_rules)
            + list(&self.installed_packages)
            + map(&self.package_sums)
            + map(&self.home_programs)
            + map(&self.enabled_units)
            + map(&self.local_programs)
            + list(&self.shell_addons)
    }
}

/// Where [`Baseline::save`] keeps the baseline it replaced: `<name>.bak` next to it.
pub fn backup_path(path: &Path) -> std::path::PathBuf {
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".bak");
    path.with_file_name(name)
}

/// Why someone other than root can change a baseline. Root must not compare against such a file:
/// anything it lists would count as having been there all along.
pub fn untrusted(path: &Path) -> Option<String> {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let why = crate::trust::follow(&full).err()?;
    let own = Path::new(crate::autobaseline::DEFAULT_PATH).parent().unwrap_or(Path::new("/var/lib/scanner"));
    let quoted = |p: &Path| crate::modules::common::shq(&p.display().to_string());
    let advice = if full.starts_with(own) {
        format!("Check it, then give it back to root: sudo chown root:root {0} && sudo chmod 0600 {0}", quoted(&full))
    } else {
        // a separate name, so that the automatic baseline is never overwritten
        let name = full.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "baseline.json".into());
        let copy = own.join(if name.starts_with("saved-") { name } else { format!("saved-{name}") });
        format!(
            "Only if you are sure nothing has changed it, install a copy for root and compare with that: sudo install -D -m 0600 {} {1}. Safer: save new baselines there from the start (sudo scanner --cli --baseline-save {1}).",
            quoted(&full),
            quoted(&copy)
        )
    };
    Some(format!(
        "The baseline {} was not used, because {why}: a program could have added its own service, package or firewall rule to it, which would then look as if it had always been there. {advice}",
        full.display()
    ))
}

/// Why this process must not compare against a baseline. Who can change the file only matters
/// when the scanner runs as root.
pub fn distrust(path: &Path) -> Option<String> {
    if crate::sys::is_root() {
        untrusted(path)
    } else {
        None
    }
}
