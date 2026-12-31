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

pub const MODULE: &str = crate::names::BASELINE;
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
    /// Who can reach the port: `local` (only this computer, or the attached link), `reachable`
    /// (the network, on at least one address); empty in older baselines, which say nothing.
    #[serde(default)]
    pub reach: String,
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
    /// The files that have capabilities (path -> capabilities); `None` in a baseline made before
    /// they were kept.
    #[serde(default)]
    pub capabilities: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub enabled_units: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub local_programs: Option<BTreeMap<String, String>>,
    #[serde(default)]
    pub shell_addons: Option<Vec<String>>,
    /// Files of newly watched kinds that were made or changed after the baseline: they are not taken
    /// into it by itself, and stay "new" (Medium) until a baseline is saved as root.
    #[serde(default)]
    pub held_back: std::collections::BTreeSet<String>,
}

/// The reasons to record a file that came later than the paths ([`Inventory::record_reasons`]), with
/// the first version that records all of them. Such files can be anywhere.
///
/// [`Inventory::record_reasons`]: crate::modules::Inventory::record_reasons
pub const RECORDED_KINDS: [(&str, &str); 6] = [
    ("environment-file", "0.40.8"),
    ("include", "0.40.6"),
    ("apt-include", "0.40.12"),
    ("ld-include", "0.40.12"),
    ("ssh-trust", "0.40.12"),
    ("apt-trust", "0.40.14"),
];

/// The first version that records the programs in `~/bin` with the other programs of a home folder.
pub const HOME_BIN_SINCE: &str = "0.40.62";

/// Is `path` a program directly in `bin` of a home folder (`/home/<name>/bin/<file>` or
/// `/root/bin/<file>`), which a baseline older than [`HOME_BIN_SINCE`] did not record?
pub fn in_home_bin(path: &str) -> bool {
    let parts: Vec<&str> = path.split('/').collect();
    matches!(parts.as_slice(), ["", "home", name, "bin", file] if !name.is_empty() && !file.is_empty())
        || matches!(parts.as_slice(), ["", "root", "bin", file] if !file.is_empty())
}

/// Did the baseline made by `version` leave out what `since` began to record?
pub fn older_than(version: &str, since: &str) -> bool {
    numbers(version) < numbers(since)
}

/// Is the file new to a baseline made by `version` only because that version did not record it? By
/// its reasons that is so only if every one is newer than that version: a cron file that a unit also
/// reads with `EnvironmentFile=` is still recorded for where it is, and new there is new.
pub fn newly_watched(inventory: &crate::modules::Inventory, path: &str, version: &str) -> bool {
    let older_than = |since: &str| numbers(version) < numbers(since);
    newly_tracked_since(path).is_some_and(older_than)
        || inventory.record_reasons.get(path).is_some_and(|reasons| {
            !reasons.is_empty()
                && reasons
                    .iter()
                    .all(|reason| RECORDED_KINDS.iter().any(|(known, since)| known == reason && older_than(since)))
        })
}

/// Where in a path a pattern of [`ALSO_TRACKED`] is looked for.
enum Part {
    Starts,
    Contains,
    Ends,
    Whole,
}

/// More kinds of files that later versions started to record, with the version, besides
/// [`NEWLY_TRACKED`]: folders that can be under different parents, endings, single files.
const ALSO_TRACKED: &[(Part, &str, &str)] = &[
    (Part::Contains, "-generators/", "0.7.0"),
    (Part::Contains, "/.git/hooks/", "0.7.0"),
    // window manager files in /etc
    (Part::Starts, "/etc/xdg/openbox/", "0.8.0"),
    (Part::Starts, "/etc/xdg/lxsession/", "0.8.0"),
    (Part::Starts, "/etc/sway/", "0.8.0"),
    (Part::Starts, "/usr/local/share/autostart/", "0.8.0"),
    (Part::Contains, "/NativeMessagingHosts/", "0.11.0"),
    (Part::Contains, "/native-messaging-hosts/", "0.11.0"),
    (Part::Contains, "/p11-kit/modules/", "0.12.0"),
    (Part::Contains, "/pipewire/", "0.12.0"),
    (Part::Contains, "/wireplumber/", "0.12.0"),
    (Part::Contains, "/systemd/linger/", "0.12.0"),
    (Part::Contains, "/EFI/Linux/", "0.12.0"),
    (Part::Contains, "/containers/systemd/", "0.12.0"),
    (Part::Contains, "/kwin/effects/", "0.12.0"),
    (Part::Contains, "/pkcs11/modules/", "0.12.1"),
    (Part::Ends, "/pkcs11.txt", "0.12.1"),
    // Python startup files, editors, file handlers, login and log rotation scripts, firewall and
    // proxy settings
    (Part::Ends, ".pth", "0.13.0"),
    (Part::Ends, "customize.py", "0.13.0"),
    (Part::Ends, "/.vimrc", "0.13.0"),
    (Part::Ends, "/.gvimrc", "0.13.0"),
    (Part::Ends, "/.exrc", "0.13.0"),
    (Part::Ends, "mimeapps.list", "0.13.0"),
    (Part::Ends, "/.curlrc", "0.13.0"),
    (Part::Ends, "/.wgetrc", "0.13.0"),
    (Part::Ends, "/etc/curlrc", "0.13.0"),
    (Part::Ends, "/etc/wgetrc", "0.13.0"),
    (Part::Ends, ".pac", "0.13.0"),
    (Part::Ends, "/wpad.dat", "0.13.0"),
    (Part::Ends, "/etc/vim/vimrc.local", "0.13.0"),
    (Part::Contains, "/.vim/", "0.13.0"),
    (Part::Contains, "/.config/nvim/", "0.13.0"),
    (Part::Contains, "/etc/xdg/nvim/", "0.13.0"),
    (Part::Starts, "/etc/update-motd.d/", "0.13.0"),
    (Part::Starts, "/etc/logrotate", "0.13.0"),
    (Part::Starts, "/etc/ufw/", "0.13.0"),
    (Part::Starts, "/etc/firewalld/", "0.13.0"),
    (Part::Whole, "/etc/kernel/cmdline", "0.15.0"),
    // project tasks and the user's own VS Code tasks; Python startup files as packages or compiled
    (Part::Ends, "/tasks.json", "0.16.0"),
    (Part::Ends, "customize/__init__.py", "0.16.0"),
    (Part::Ends, "customize.pyc", "0.16.0"),
    (Part::Contains, "customize.cpython", "0.16.0"),
    // file manager menus and extensions, MATE, LXQt, shell add-ons
    (Part::Contains, "/kio/servicemenus/", "0.30.0"),
    (Part::Contains, "/kservices5/ServiceMenus/", "0.30.0"),
    (Part::Contains, "/share/nautilus/", "0.30.0"),
    (Part::Contains, "/nautilus-python/", "0.30.0"),
    (Part::Contains, "/share/nemo/", "0.30.0"),
    (Part::Contains, "/nemo-python/", "0.30.0"),
    (Part::Contains, "/.config/caja/", "0.30.0"),
    (Part::Contains, "/caja-python/", "0.30.0"),
    (Part::Contains, "/.config/Thunar/", "0.30.0"),
    (Part::Contains, "/file-manager/actions/", "0.30.0"),
    (Part::Contains, "/.config/mate/", "0.30.0"),
    (Part::Contains, "/lxqt/", "0.30.0"),
    (Part::Contains, "/share/gnome-shell/extensions/", "0.30.0"),
    (Part::Contains, "/share/cinnamon/", "0.30.0"),
    // the files units read through EnvironmentFile= (in practice /etc/default/*), anacron's table
    // and sudo's settings
    (Part::Starts, "/etc/default/", "0.40.5"),
    (Part::Whole, "/etc/anacrontab", "0.40.5"),
    (Part::Whole, "/etc/sudo.conf", "0.40.5"),
];

/// A version as numbers, to compare; what is not a number counts as 0 (an unknown old version).
fn numbers(version: &str) -> Vec<u64> {
    version.split(['.', '-']).map(|n| n.parse().unwrap_or(0)).collect()
}

/// The version that began to record the kind of file at `path`, or `None` for a kind that was always
/// recorded. When several kinds fit, the oldest: a version that records one of them records the file.
pub fn newly_tracked_since(path: &str) -> Option<&'static str> {
    // entries starting with "/." are folders inside any home folder
    let listed = NEWLY_TRACKED
        .iter()
        .filter(|(p, _)| if p.starts_with("/.") { path.contains(p) } else { path.starts_with(p) })
        // KWin's folder was listed before its effects were recorded (0.12.0, in ALSO_TRACKED)
        .filter(|(p, _)| !(*p == "/.local/share/kwin/" && path.contains("/kwin/effects/")))
        // sway's config.d was recorded only from 0.40.68
        .filter(|(p, _)| !(*p == "/.config/sway/" && path.contains("/.config/sway/config.d/")))
        // the initramfs settings were recorded only from 0.40.68, the hooks and scripts long before
        .filter(|(p, _)| {
            !(*p == "/etc/initramfs-tools/"
                && (path == "/etc/initramfs-tools/initramfs.conf" || path.starts_with("/etc/initramfs-tools/conf.d/")))
        })
        .map(|(_, since)| *since);
    let also = ALSO_TRACKED
        .iter()
        // the environment generators' folders were recorded only from 0.40.62 (in NEWLY_TRACKED)
        .filter(|(_, p, _)| !(*p == "-generators/" && path.contains("-environment-generators/")))
        // these folders of vim's were recorded only from 0.40.68 (in NEWLY_TRACKED)
        .filter(|(_, p, _)| {
            !(*p == "/.vim/"
                && ["/.vim/ftdetect/", "/.vim/indent/", "/.vim/syntax/", "/.vim/colors/"]
                    .iter()
                    .any(|f| path.contains(f)))
        })
        .filter(|(part, p, _)| match part {
            Part::Starts => path.starts_with(p),
            Part::Contains => path.contains(p),
            Part::Ends => path.ends_with(p),
            Part::Whole => path == *p,
        })
        .map(|(_, _, since)| *since);
    // other files in systemd's folders (units and drop-ins were recorded before), and drop-ins
    let other_in_systemd = (path.starts_with("/etc/systemd/")
        && !path.contains("-environment-generators/")
        && ![".service", ".timer", ".socket", ".path", ".conf"].iter().any(|e| path.ends_with(e)))
    .then_some("0.13.0");
    let drop_in = (path.contains("/systemd/") && path.contains(".d/") && path.ends_with(".conf")).then_some("0.7.0");
    listed.chain(also).chain(other_in_systemd).chain(drop_in).min_by_key(|since| numbers(since))
}

/// Is this a kind of file that some earlier version did not record yet?
pub fn newly_tracked(path: &str) -> bool {
    newly_tracked_since(path).is_some()
}

/// Kinds of files that later versions started to record, each with the first version that records
/// it: in a baseline made before that version they are new to the baseline, not suspicious. In one
/// made by that version or a later one, a new file of the kind is new on the computer.
pub const NEWLY_TRACKED: [(&str, &str); 204] = [
    ("/etc/fstab", "0.40.77"),
    ("/etc/hosts.allow", "0.40.74"),
    ("/etc/hosts.deny", "0.40.74"),
    ("/usr/share/dbus-1/system-services/", "0.40.74"),
    ("/etc/dbus-1/system-services/", "0.40.74"),
    ("/var/lib/dpkg/info/", "0.40.74"),
    ("/etc/init.d/", "0.40.74"),
    ("/etc/systemd/system.attached/", "0.40.74"),
    ("/usr/lib/modules/", "0.40.74"),
    ("/usr/local/lib/lib", "0.40.68"),
    ("/usr/local/lib/ld-", "0.40.68"),
    ("/usr/local/lib/glibc-hwcaps/", "0.40.68"),
    (concat!("/usr/local/lib/", crate::multiarch!(), "/lib"), "0.40.68"),
    (concat!("/usr/local/lib/", crate::multiarch!(), "/ld-"), "0.40.68"),
    (concat!("/usr/local/lib/", crate::multiarch!(), "/glibc-hwcaps/"), "0.40.68"),
    ("/usr/lib/environment.d/", "0.40.68"),
    ("/etc/initramfs-tools/initramfs.conf", "0.40.68"),
    ("/etc/initramfs-tools/conf.d/", "0.40.68"),
    ("/etc/ca-certificates/update.d/", "0.40.68"),
    ("/etc/dhcpcd.enter-hook", "0.40.68"),
    ("/etc/dhcpcd.exit-hook", "0.40.68"),
    ("/etc/libvirt/hooks/", "0.40.68"),
    ("/etc/needrestart/", "0.40.68"),
    ("/etc/letsencrypt/renewal-hooks/", "0.40.68"),
    ("/etc/acpi/events/", "0.40.68"),
    ("/etc/mdadm/mdadm.conf", "0.40.68"),
    ("/etc/smartd.conf", "0.40.68"),
    ("/.bash_completion", "0.40.68"),
    ("/.local/share/bash-completion/", "0.40.68"),
    ("/.config/fish/conf.d/", "0.40.68"),
    ("/.config/fish/functions/", "0.40.68"),
    ("/.vim/ftdetect/", "0.40.68"),
    ("/.vim/indent/", "0.40.68"),
    ("/.vim/syntax/", "0.40.68"),
    ("/.vim/colors/", "0.40.68"),
    ("/.config/vim/vimrc", "0.40.68"),
    ("/.config/sway/config.d/", "0.40.68"),
    ("/.config/bspwm/", "0.40.68"),
    ("/.config/awesome/", "0.40.68"),
    ("/.config/qtile/", "0.40.68"),
    ("/.config/river/", "0.40.68"),
    ("/etc/sysctl.conf", "0.40.65"),
    ("/etc/sysctl.d/", "0.40.65"),
    ("/usr/local/lib/sysctl.d/", "0.40.65"),
    ("/usr/lib/firefox-esr/", "0.40.65"),
    ("/usr/lib/firefox/", "0.40.65"),
    ("/opt/firefox/", "0.40.65"),
    ("/etc/firefox-esr/", "0.40.65"),
    ("/.local/share/plasma/plasmoids/", "0.40.65"),
    ("/.local/share/konsole/", "0.40.65"),
    ("/.local/share/krunner/dbusplugins/", "0.40.65"),
    ("/.config/powerdevilrc", "0.40.65"),
    ("/.config/powermanagementprofilesrc", "0.40.65"),
    ("/.config/xfce4/panel/genmon-", "0.40.65"),
    ("/etc/perl/", "0.40.65"),
    (concat!("/usr/local/lib/", crate::multiarch!(), "/perl/"), "0.40.65"),
    ("/usr/local/share/perl/", "0.40.65"),
    ("/etc/systemd/system-environment-generators/", "0.40.62"),
    ("/etc/systemd/user-environment-generators/", "0.40.62"),
    ("/run/systemd/system-environment-generators/", "0.40.62"),
    ("/run/systemd/user-environment-generators/", "0.40.62"),
    ("/usr/local/lib/systemd/system-environment-generators/", "0.40.62"),
    ("/usr/local/lib/systemd/user-environment-generators/", "0.40.62"),
    ("/etc/userdb/", "0.40.62"),
    ("/run/userdb/", "0.40.62"),
    ("/run/host/userdb/", "0.40.62"),
    ("/usr/local/lib/userdb/", "0.40.62"),
    ("/usr/lib/userdb/", "0.40.62"),
    ("/etc/extensions/", "0.40.62"),
    ("/run/extensions/", "0.40.62"),
    ("/var/lib/extensions/", "0.40.62"),
    ("/run/confexts/", "0.40.62"),
    ("/var/lib/confexts/", "0.40.62"),
    ("/usr/lib/confexts/", "0.40.62"),
    ("/usr/local/lib/confexts/", "0.40.62"),
    ("/etc/network/if-pre-up.d/", "0.40.62"),
    ("/etc/network/if-up.d/", "0.40.62"),
    ("/etc/network/if-down.d/", "0.40.62"),
    ("/etc/network/if-post-down.d/", "0.40.62"),
    ("/etc/network/interfaces", "0.40.62"),
    ("/etc/ppp/", "0.40.62"),
    ("/etc/networkd-dispatcher/", "0.40.62"),
    ("/etc/dhcp/dhclient-enter-hooks.d/", "0.40.62"),
    ("/etc/dhcp/dhclient-exit-hooks.d/", "0.40.62"),
    ("/etc/resolvconf/update.d/", "0.40.62"),
    ("/etc/resolvconf/update-libc.d/", "0.40.62"),
    ("/etc/doas.conf", "0.40.62"),
    ("/etc/ssh/ssh_config", "0.40.62"),
    ("/etc/wireguard/", "0.40.62"),
    ("/etc/openvpn/", "0.40.62"),
    ("/.ssh/config", "0.40.62"),
    ("/etc/aliases", "0.40.62"),
    ("/etc/mail/aliases", "0.40.62"),
    ("/etc/rsyslog.conf", "0.40.62"),
    ("/etc/rsyslog.d/", "0.40.62"),
    ("/.forward", "0.40.62"),
    ("/etc/tmux.conf", "0.40.62"),
    ("/etc/gdb/", "0.40.62"),
    ("/.tmux.conf", "0.40.62"),
    ("/.config/tmux/tmux.conf", "0.40.62"),
    ("/.gdbinit", "0.40.62"),
    ("/.config/gdb/gdbinit", "0.40.62"),
    ("/.cargo/config", "0.40.62"),
    ("/etc/tmpfiles.d/", "0.40.60"),
    ("/run/tmpfiles.d/", "0.40.60"),
    ("/usr/local/lib/tmpfiles.d/", "0.40.60"),
    ("/etc/security/pam_env.conf", "0.40.60"),
    ("/etc/nsswitch.conf", "0.40.60"),
    ("/etc/bash_completion.d/", "0.40.60"),
    ("/.bash_aliases", "0.40.59"),
    ("/.zlogin", "0.40.59"),
    ("/.zlogout", "0.40.59"),
    ("/.config/fish/config.fish", "0.40.59"),
    ("/etc/zsh/zlogin", "0.40.59"),
    ("/etc/zsh/zlogout", "0.40.59"),
    ("/etc/fish/config.fish", "0.40.59"),
    ("/usr/lib/systemd/system/", "0.23.0"),
    ("/usr/lib/systemd/user/", "0.23.0"),
    ("/usr/local/lib/systemd/user/", "0.19.0"),
    ("/usr/local/share/systemd/user/", "0.19.0"),
    ("/etc/xdg/systemd/", "0.19.0"),
    ("/etc/systemd/system.control/", "0.19.0"),
    ("/.config/systemd/user.control/", "0.19.0"),
    ("/.local/share/applications/", "0.12.0"),
    ("/.gnupg/", "0.12.0"),
    ("/var/lib/dpkg/diversions", "0.12.0"),
    ("/usr/share/keyrings/", "0.12.0"),
    ("/etc/kernel/", "0.12.0"),
    ("/etc/initramfs/post-update.d/", "0.12.0"),
    ("/etc/greetd/", "0.12.0"),
    ("/etc/sddm.conf.d/", "0.12.0"),
    ("/etc/environment.d/", "0.11.0"),
    ("/usr/local/lib/environment.d/", "0.11.0"),
    ("/.config/environment.d/", "0.11.0"),
    ("/.pam_environment", "0.11.0"),
    ("/.mozilla/native-messaging-hosts/", "0.11.0"),
    ("/etc/default/grub", "0.10.0"),
    ("/etc/grub.d/", "0.10.0"),
    ("/var/lib/flatpak/overrides/", "0.10.0"),
    ("/.local/share/flatpak/overrides/", "0.10.0"),
    ("/.local/share/dbus-1/", "0.8.0"),
    ("/usr/local/share/dbus-1/", "0.8.0"),
    ("/.local/share/xdg-desktop-portal/", "0.8.0"),
    ("/.config/xdg-desktop-portal/", "0.8.0"),
    ("/usr/local/share/xdg-desktop-portal/", "0.8.0"),
    ("/.config/sway/", "0.8.0"),
    ("/.config/swayidle/", "0.8.0"),
    ("/.config/i3/", "0.8.0"),
    ("/.i3/", "0.8.0"),
    ("/.config/openbox/", "0.8.0"),
    ("/.config/lxsession/", "0.8.0"),
    ("/.config/hypr/", "0.8.0"),
    ("/.config/labwc/", "0.8.0"),
    ("/.config/wayfire.ini", "0.8.0"),
    ("/.fluxbox/", "0.8.0"),
    ("/.xscreensaver", "0.8.0"),
    ("/.local/share/kwin/", "0.8.0"),
    ("/.local/share/kglobalaccel/", "0.8.0"),
    ("/.config/xfce4/xinitrc", "0.8.0"),
    ("/.config/gnome-session/", "0.8.0"),
    ("/usr/share/autostart/", "0.8.0"),
    ("/usr/share/gnome/autostart/", "0.8.0"),
    ("/etc/dconf/", "0.8.0"),
    ("/etc/binfmt.d/", "0.7.0"),
    ("/usr/local/lib/binfmt.d/", "0.7.0"),
    ("/etc/initramfs-tools/", "0.7.0"),
    ("/etc/dpkg/", "0.7.0"),
    ("/etc/pip.conf", "0.7.0"),
    ("/etc/xdg/pip/", "0.7.0"),
    ("/etc/npmrc", "0.7.0"),
    ("/usr/local/etc/npmrc", "0.7.0"),
    ("/etc/gitconfig", "0.7.0"),
    ("/etc/nftables.conf", "0.7.0"),
    ("/etc/iptables/", "0.7.0"),
    ("/.local/share/polkit-1/", "0.6.0"),
    ("/.config/polkit-1/", "0.6.0"),
    ("/.xinitrc", "0.6.0"),
    ("/.xsession", "0.6.0"),
    ("/etc/apt/", "0.5.0"),
    ("/etc/X11/", "0.6.0"),
    ("/etc/gdm3/", "0.6.0"),
    ("/etc/sddm", "0.6.0"),
    ("/etc/lightdm/", "0.6.0"),
    ("/etc/NetworkManager/dispatcher.d/", "0.6.0"),
    ("/etc/systemd/system-sleep/", "0.6.0"),
    ("/usr/lib/systemd/system-sleep/", "0.6.0"),
    ("/etc/polkit-1/", "0.6.0"),
    ("/usr/local/share/polkit-1/", "0.6.0"),
    ("/run/polkit-1/", "0.6.0"),
    ("/.config/plasma-workspace/", "0.6.0"),
    ("/.config/autostart-scripts/", "0.6.0"),
    ("/etc/ld.so.conf", "0.4.0"),
    ("/etc/udev/", "0.4.0"),
    ("/etc/modprobe.d/", "0.4.0"),
    ("/etc/modules", "0.4.0"),
    ("/usr/local/share/ca-certificates/", "0.4.0"),
    ("/etc/ssl/private/", "0.4.0"),
    ("/etc/ssh/ssh_host_", "0.4.0"),
    ("/var/spool/cron/atjobs/", "0.4.0"),
    ("/usr/lib/udev/rules.d/", "0.40.18"),
    ("/usr/local/lib/modprobe.d/", "0.40.18"),
    ("/usr/lib/modprobe.d/", "0.40.18"),
    ("/usr/local/lib/modules-load.d/", "0.40.18"),
    ("/usr/lib/modules-load.d/", "0.40.18"),
];

pub fn listener_keys(inv: &Inventory) -> Vec<ListenerKey> {
    // a port that listens on several addresses is reachable if any of them is
    let mut keys: BTreeMap<(String, u16, String, String), bool> = BTreeMap::new();
    for c in inv.connections.iter().filter(|c| c.listening) {
        let reachable = c
            .local_addr
            .parse()
            .map(|a: std::net::IpAddr| {
                !crate::modules::net_proc::ip_is_loopback(&a) && !crate::modules::net_proc::ip_is_link_local(&a)
            })
            // an address that cannot be read is not taken to be a local one
            .unwrap_or(true);
        let key = (
            if c.proto.starts_with("tcp") { "tcp".to_string() } else { "udp".to_string() },
            c.local_port,
            c.process.clone().unwrap_or_else(|| "?".into()),
            c.exe.as_deref().map(program_path).unwrap_or_default(),
        );
        *keys.entry(key).or_insert(false) |= reachable;
    }
    keys.into_iter()
        .map(|((proto, port, process, exe), reachable)| ListenerKey {
            proto,
            port,
            process,
            exe,
            reach: if reachable { "reachable" } else { "local" }.to_string(),
        })
        .collect()
}

/// Does the baseline hold this listener: the same protocol, port and program, and not one that was
/// only local and is now reachable from outside? A program is its file; an entry of an older
/// baseline without a path counts for a program of the same name that is installed (under /usr) or
/// whose path cannot be read now either.
pub fn listener_known(base: &[ListenerKey], now: &ListenerKey) -> bool {
    base.iter()
        .filter(|old| old.proto == now.proto && old.port == now.port)
        .filter(|old| {
            if !old.exe.is_empty() && !now.exe.is_empty() {
                old.exe == now.exe
            } else if old.exe.is_empty() {
                old.process == now.process && (now.exe.is_empty() || crate::exceptions::is_under_usr(&now.exe))
            } else {
                // the path cannot be read now: the name has to be the same
                old.process == now.process
            }
        })
        .any(|old| !(old.reach == "local" && now.reach == "reachable"))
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
            held_back: Default::default(),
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
            capabilities: r.inventory.capabilities.clone(),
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
        let json =
            crate::display::json(&serde_json::to_string_pretty(self).map_err(|e| ScanError::Baseline(e.to_string()))?);
        if std::fs::symlink_metadata(path).is_ok_and(|m| m.is_file()) {
            let old = std::fs::read(path).map_err(|e| ScanError::io(path, e))?;
            let backup = backup_path(path);
            crate::saving::save(&backup, &old).map_err(|e| ScanError::io(&backup, e))?;
        }
        crate::saving::save(path, json.as_bytes()).map_err(|e| ScanError::io(path, e))?;
        Ok(crate::sys::sha256_bytes(json.as_bytes()))
    }

    /// Read a baseline, checking that it is one the scanner could have written: at most
    /// [`MOST_BYTES`] and [`MOST_ENTRIES`], a known format version, and unchanged
    /// while it was read. Each refusal says what is wrong and what to do.
    pub fn load(path: &Path) -> Result<Baseline, ScanError> {
        Self::load_hashed(path).map(|(baseline, _)| baseline)
    }

    /// [`Self::load`], and the SHA-256 of the bytes that were read and used (the same hash the
    /// nightly watch makes of the file), so that a caller can tell whether it is the file that was
    /// looked at before.
    pub fn load_hashed(path: &Path) -> Result<(Baseline, String), ScanError> {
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
        Ok((b, crate::sys::sha256_bytes(&bytes)))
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
            + map(&self.capabilities)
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
    let own = Path::new(crate::names::AUTOMATIC_BASELINE).parent().unwrap_or(Path::new("/var/lib/scanner"));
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
