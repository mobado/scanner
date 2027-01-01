//! Exceptions: where a program's file, name or place makes a rule weigh less, or not report.
//!
//! These lists are the scanner's built-in trust. They are kept in one place so that they can be
//! read, reviewed and changed together. Each one names the rules it relaxes. The checks that
//! use them still require more than a name where a name could be forged: the program file must
//! be an installed one (under `/usr`, from a package), and where the program runs foreign code,
//! it loses the exception (see `ProcInfo::is_clean_program`).
//!
//! What a person allows on their own computer goes in the whitelist
//! (`/etc/scanner/whitelist.toml`, see `config.rs`), not here.

// ------------------------------------------------------------
// Where a program comes from. One place says what "installed" means: the other files ask here.

/// Where a program's file lies, by its path: what decides whether a name can be trusted for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// Where packages put programs: `/usr` (not `/usr/local`), and `/bin`, `/sbin`, `/lib*` on a system that
    /// has not merged them into `/usr`.
    Package,
    /// `/opt`: vendors' own folders, not apt's.
    Opt,
    /// `/app`: a Flatpak's own, read-only folder.
    Flatpak,
    /// `/snap`: a Snap's.
    Snap,
    /// `/usr/local`: put there by an administrator, outside apt.
    UsrLocal,
    /// Anywhere else: a home folder, a temporary folder, a mount.
    Other,
}

/// A program's origin and whether its file has been deleted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProgramOrigin {
    pub origin: Origin,
    /// `/proc/<pid>/exe` says `... (deleted)` for a file that is gone (an upgrade replaced it, or it was
    /// removed). The suffix is not part of the path: the program keeps the origin its path had, and
    /// this says that the file is gone. Whether that matters is for the rule that looks at deleted
    /// programs (`PROC-DELETED`); a caller that only asks where a program comes from is not asking that.
    pub deleted: bool,
}

/// Where the program at `exe` comes from (`exe` as `/proc/<pid>/exe` or a path shows it).
pub fn program_origin(exe: &str) -> ProgramOrigin {
    let (path, deleted) = match exe.strip_suffix(" (deleted)") {
        Some(path) => (path, true),
        None => (exe, false),
    };
    let under = |folder: &str| path.starts_with(folder) && path.len() > folder.len();
    let origin = if under("/usr/local/") {
        Origin::UsrLocal
    } else if under("/usr/") || ["/bin/", "/sbin/", "/lib/", "/lib32/", "/lib64/", "/libexec/"].iter().any(|f| under(f))
    {
        Origin::Package
    } else if under("/opt/") {
        Origin::Opt
    } else if under("/app/") {
        Origin::Flatpak
    } else if under("/snap/") {
        Origin::Snap
    } else {
        Origin::Other
    };
    ProgramOrigin { origin, deleted }
}

/// Is this a program from where packages put theirs? (A deleted file keeps its origin.)
pub fn is_package_program(exe: &str) -> bool {
    program_origin(exe).origin == Origin::Package
}

/// Does this program come from one of these origins? (A deleted file keeps its origin.)
pub fn comes_from(exe: &str, accepted: &[Origin]) -> bool {
    accepted.contains(&program_origin(exe).origin)
}

/// Is this a program under `/usr`, `/usr/local` included? What a trusted name has always meant
/// (`Config::is_listen_process_allowed`): the folder is root's, so only an administrator can have
/// put it there.
pub fn is_under_usr(exe: &str) -> bool {
    exe.starts_with("/usr/") && matches!(program_origin(exe).origin, Origin::Package | Origin::UsrLocal)
}

// ------------------------------------------------------------
// How findings are shown (context.rs), not whether they are reported.

/// Rules whose Low findings are everyday life on a desktop: listed, but out of the way.
pub const ORDINARY_RULES: [&str; 18] = [
    "AUTH-ADMIN-ACTIONS",
    "FS-DOWNLOAD-PROGRAM",
    "DESK-APPIMAGE",
    "DESK-FLATPAK-ACCESS",
    "DESK-SNAP",
    "PERS-AUTOSTART",
    "PERS-SESSION-SCRIPT-ORDINARY",
    "PROC-APPIMAGE",
    "PROC-ENV-SECRETS",
    "KERN-THUNDERBOLT",
    "NET-LOCAL-SERVER",
    "NET-BLUETOOTH",
    "EXT-LYNIS-SUGGEST",
    "PERS-GNOME-EXTENSION",
    "PERS-SYSTEMD-USER",
    "PROC-HIGH-CPU",
    "AUTH-NEW-USER-ORDINARY",
    "NET-ORPHAN-LISTEN-ORDINARY",
];

/// Rules whose Low findings are ordinary when the program comes from a package.
pub const ORDINARY_WHEN_PACKAGED: [&str; 5] =
    ["NET-OUTBOUND-UNUSUAL", "NET-LISTEN-UNKNOWN", "PROC-DELETED", "PROC-ROOT-ODD-PATH", "PROC-IO-URING"];

/// The ports of IRC (6660-6669 and 7000), which chat programs use as much as IRC botnets do: a
/// connection there is no NET-SUSP-PORT finding when the program file, and the script an
/// interpreter runs, is a package's and unchanged (see `net_proc::chat`). Never for shells,
/// interpreters running code of their own, or general network tools.
pub fn is_chat_port(port: u16) -> bool {
    (6660..=6669).contains(&port) || port == 7000
}

/// Folders in a home where installed programs live: the Steam client and Rust's toolchains.
pub const OWN_INSTALLATIONS: [&str; 3] = ["/.local/share/Steam/", "/.steam/", "/.rustup/toolchains/"];

// ------------------------------------------------------------
// Code from writable places or memory (`ProcInfo::foreign_code`: PROC-SECRET-ACCESS, PROC-INPUT-READER,
// the wallet and session rules): memory or files that installed programs run as part of their job.

/// Installed programs whose QML is compiled to machine code in memory files while they run.
pub const QML_PROGRAMS: [&str; 17] = [
    "plasmashell",
    "kwin_wayland",
    "kwin_x11",
    "systemsettings",
    "krunner",
    "kscreenlocker_greet",
    "ksmserver-logout-greeter",
    "ksplashqml",
    "plasma-discover",
    "plasma-systemmonitor",
    "kinfocenter",
    "plasmawindowed",
    "spectacle",
    "sddm-greeter",
    "sddm-greeter-qt6",
    "xdg-desktop-portal-kde",
    "polkit-kde-authentication-agent-1",
];

/// The memory file in which the graphics driver (OpenGL/EGL) of an installed program writes the
/// code it makes while it runs: the name is the driver's file name template, left unfilled.
pub const GL_DRIVER_MEMFD: &str = "/memfd:/.glXXXXXX (deleted)";

/// The installed OpenGL/EGL libraries whose loading makes [`GL_DRIVER_MEMFD`] the driver's own:
/// libglvnd's dispatcher, and NVIDIA's own GL and EGL libraries (matched as file name prefixes).
pub const GL_LIBRARIES: [&str; 5] =
    ["libGLdispatch.so", "libnvidia-glcore.so", "libnvidia-eglcore.so", "libGLX_nvidia.so", "libEGL_nvidia.so"];

/// Browsers that fetch the Widevine module (protected video) into their profile and load it:
/// (program file, profile folder in the user's home).
pub const BROWSER_PROFILES: [(&str, &str); 9] = [
    ("/opt/google/chrome/chrome", ".config/google-chrome"),
    ("/opt/google/chrome-beta/chrome", ".config/google-chrome-beta"),
    ("/opt/google/chrome-unstable/chrome", ".config/google-chrome-unstable"),
    // the Flatpak of Google Chrome
    ("/app/extra/chrome", ".var/app/com.google.Chrome/config/google-chrome"),
    ("/usr/lib/chromium/chromium", ".config/chromium"),
    ("/opt/brave.com/brave/brave", ".config/BraveSoftware/Brave-Browser"),
    ("/opt/microsoft/msedge/msedge", ".config/microsoft-edge"),
    ("/opt/vivaldi/vivaldi-bin", ".config/vivaldi"),
    ("/opt/vivaldi-snapshot/vivaldi-bin", ".config/vivaldi-snapshot"),
];

// ------------------------------------------------------------
// The keyboard and input devices (DESK-* input rules, PROC-INPUT-READER): installed programs that read
// them or make input as part of their job.

/// Programs that read the keyboard and mouse devices as part of their job.
pub const INPUT_READERS: [&str; 34] = [
    "systemd",
    "systemd-logind",
    "Xorg",
    "Xwayland",
    "kwin_wayland",
    "gnome-shell",
    "mutter",
    "sway",
    "Hyprland",
    "wayfire",
    "labwc",
    "weston",
    "cosmic-comp",
    "upowerd",
    "thermald",
    "acpid",
    "thd",
    "keyd",
    "input-remapper-service",
    "interception",
    "ydotoold",
    "org_kde_powerdevil",
    "gsd-media-keys",
    "steam",
    "sddm",
    "lightdm",
    "gdm3",
    "bluetoothd",
    "solaar",
    "brltty",
    "touchegg",
    "logid",
    "iio-sensor-proxy",
    "systemd-udevd",
];

/// Programs that open raw HID devices (`/dev/hidraw*`) as part of their job: browsers (security
/// keys and WebHID), the tools of security keys and smart cards, and device managers. A keyboard has
/// a raw HID device too, so others that hold one are told like readers of the keyboard.
pub const HIDRAW_READERS: [&str; 24] = [
    "firefox",
    "firefox-esr",
    "firefox-bin",
    "chrome",
    "chromium",
    "brave",
    "msedge",
    "vivaldi-bin",
    "opera",
    "ssh-sk-helper",
    "ssh-agent",
    "gpg-agent",
    "scdaemon",
    "pcscd",
    "ykman",
    "keepassxc",
    "fwupd",
    "ratbagd",
    "openrgb",
    "solaar",
    "steam",
    "upowerd",
    "bluetoothd",
    "systemd-logind",
];

/// Programs that create virtual input devices as part of their job.
pub const UINPUT_USERS: [&str; 16] = [
    "systemd",
    "systemd-logind",
    "systemd-udevd",
    "keyd",
    "input-remapper-service",
    "input-remapper-reader-service",
    "steam",
    "kwin_wayland",
    "gnome-shell",
    "Xwayland",
    "solaar",
    "logid",
    "sunshine",
    "bluetoothd",
    "interception",
    "udevmon",
];

// ------------------------------------------------------------
// Rights (PROC-CAPABILITIES): installed services and tools that hold special rights.

/// Installed services and tools that hold such rights as part of their job.
pub const CAPABILITY_HOLDERS: [&str; 34] = [
    "systemd",
    "systemd-networkd",
    "systemd-network",
    "systemd-resolved",
    "systemd-resolve",
    "systemd-timesyncd",
    "systemd-timesyn",
    "systemd-oomd",
    "rtkit-daemon",
    "dnsmasq",
    "avahi-daemon",
    "chronyd",
    "NetworkManager",
    "ping",
    "dumpcap",
    "gnome-keyring-daemon",
    "gnome-keyring-d",
    "kwin_wayland",
    "ksysguardd",
    "ksgrd_network_helper",
    // (shortened names are how the kernel shows them, for processes whose file cannot be read)
    "ksgrd_network_h",
    "dbus-daemon",
    "polkitd",
    "named",
    "unbound",
    "squid",
    "haproxy",
    "tor",
    "openvpn",
    "ntpd",
    "lldpd",
    "mtr-packet",
    "fping",
    "wpa_supplicant",
];

// ------------------------------------------------------------
// Namespaces and sandboxes (PROC-NAMESPACE and the sandbox rules): programs that isolate
// themselves or others.

/// Programs that isolate themselves or others as part of their job (matched as prefixes for
/// families like `systemd-` and `containerd-`).
pub const SANDBOXES: [&str; 40] = [
    "systemd",
    "bwrap",
    "flatpak",
    "xdg-",
    "chrome",
    "chromium",
    "brave",
    "firefox",
    "thunderbird",
    "msedge",
    "vivaldi",
    "opera",
    "electron",
    "code",
    "codium",
    "slack",
    "discord",
    "Discord",
    "signal-desktop",
    "spotify",
    "steam",
    "pressure-vessel",
    "docker",
    "containerd",
    "podman",
    "conmon",
    "runc",
    "crun",
    "snap",
    "lxc",
    "lxd",
    "incus",
    "libvirt",
    "qemu",
    "waydroid",
    "firejail",
    "evince",
    "glycin",
    "tracker",
    "localsearch",
];

/// The parts of the Steam Linux Runtime that start the client inside a container.
pub const STEAM_RUNTIME: [&str; 4] = ["srt-bwrap", "pv-bwrap", "pv-adverb", "pressure-vessel-wrap"];

/// Files that lie beside the program in every Chromium, Electron and CEF app.
pub const CHROMIUM_FILES: [&str; 5] =
    ["resources.pak", "chrome_100_percent.pak", "icudtl.dat", "v8_context_snapshot.bin", "snapshot_blob.bin"];

// ------------------------------------------------------------
// The session bus (the wallet rules): the programs that normally own names that receive passwords
// or hand out files and the screen.

/// Names on the session bus that receive passwords or hand out files and the screen, with the
/// programs that normally provide them.
pub const SESSION_BUS_OWNERS: [(&str, &[&str]); 4] = [
    (
        "org.freedesktop.secrets",
        &["gnome-keyring-daemon", "ksecretd", "kwalletd5", "kwalletd6", "keepassxc", "oo7-daemon"],
    ),
    ("org.kde.kwalletd6", &["ksecretd", "kwalletd6"]),
    ("org.kde.kwalletd5", &["ksecretd", "kwalletd5", "kwalletd6"]),
    ("org.freedesktop.portal.Desktop", &["xdg-desktop-portal"]),
];

// ------------------------------------------------------------
// Programs that packaged udev rules start (PERS-UDEV).

/// Scripts that `setupcon` (console-setup) writes into /etc and that the package's own udev rule
/// `90-console-setup.rules` runs as root when a console appears, at every boot. They are made on the
/// computer, so no package lists them: they count as expected only when the rule file is the
/// package's own and unchanged, the script belongs to root and nobody else can write it, and every
/// line is one of [`CONSOLE_SETUP_COMMANDS`] in the shapes setupcon writes. Anything else in them
/// is reported higher than an unknown program, since it runs as root at every boot.
pub const CONSOLE_SETUP_SCRIPTS: [&str; 3] = [
    "/etc/console-setup/cached_setup_font.sh",
    "/etc/console-setup/cached_setup_terminal.sh",
    "/etc/console-setup/cached_setup_keyboard.sh",
];

/// The commands setupcon writes into those scripts: the console's font and keyboard, the escape
/// that switches it to UTF-8, and its own marker files in /run/console-setup.
pub const CONSOLE_SETUP_COMMANDS: [&str; 7] = ["setfont", "loadkeys", "kbd_mode", "printf", "mkdir", "rm", "exit"];

// ------------------------------------------------------------
// Files in temporary folders (FS-TMP-EXEC): copies of files that packages ship.

/// Where git keeps the hooks it copies into a new repository.
pub const GIT_HOOK_TEMPLATES: &str = "/usr/share/git-core/templates/hooks";

// ------------------------------------------------------------
// PAM (PERS-PAM-BYPASS): services that let someone in without a password by design.

/// Services whose PAM file lets the login through without a password on purpose: the automatic
/// login and the login screen's own session. They are passed over only while their file is the one
/// their package installed, checked against its checksum; the name alone is not enough.
pub const PAM_PASSWORDLESS_BY_DESIGN: [&str; 7] = [
    "sddm-autologin",
    "sddm-greeter",
    "gdm-autologin",
    "gdm-launch-environment",
    "lightdm-autologin",
    "lightdm-greeter",
    "lxdm-autologin",
];

/// Services where `pam_rootok` is there to let root become someone else without a password: the
/// caller is a user, and only root passes. Anywhere else the line lets in whoever logs in through a
/// program that runs as root (sshd, login, a display manager).
pub const PAM_ROOTOK_QUIET: [&str; 6] = ["su", "su-l", "runuser", "runuser-l", "chsh", "chfn"];

/// Services where `pam_rootok` lets in only a caller that already is root (tried with sudo: it
/// let no one in), so the line weighs High there, not Critical.
pub const PAM_ROOTOK_HIGH: [&str; 2] = ["sudo", "sudo-i"];

/// Parts of a control group's path that mark a container or a sandbox: a process in a mount
/// namespace of its own under one of them sees the container's files, not the host's, so its paths
/// are not judged as the host's (proc_audit, PROC-ODD-PLACE).
pub const CONTAINER_CGROUP_MARKS: [&str; 9] =
    ["docker", "libpod", "containerd", "crio", "kubepods", "lxc", "machine.slice", "systemd-nspawn", "snap."];

/// Files whose presence explains a layer (an overlay) over `/usr`, `/opt` or `/etc` without an
/// extension in systemd's folders: a live system (live-boot keeps its medium in `/run/live`) and
/// a container (Docker, Podman, and systemd's own mark of any container).
/// They lower the finding to Low and are named in it; they do not silence it, since anyone with
/// root can make such a file.
pub const LAYER_EXPLAINED_BY: [&str; 4] = ["/run/live", "/.dockerenv", "/run/.containerenv", "/run/systemd/container"];
