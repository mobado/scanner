//! The whitelist (TOML or JSON), with defaults for Debian 13.
//!
//! `scanner --print-config > /etc/scanner/whitelist.toml` writes the defaults as a starting
//! point; load the file with `--config /etc/scanner/whitelist.toml`.

use crate::error::ScanError;
use crate::finding::Severity;
// which rules the whitelist may hide is decided by the rule registry
use crate::rules::can_be_hidden;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Config {
    /// The format of this file (see [`crate::config_check::FORMAT_VERSION`]). Missing means the
    /// first; a file of a newer format than the scanner knows is not used.
    pub format_version: u32,
    /// Add default entries that newer versions bring (see `config_update`). Set to false to use
    /// exactly the lists in this file.
    pub add_new_defaults: bool,
    /// Expected listening ports, such as "tcp/22", "udp/68" or a range "udp/1714-1764".
    pub allowed_listen_ports: Vec<String>,
    /// Programs (file name) whose listening ports are trusted, as long as the program is installed
    /// under /usr (a copy elsewhere with the same name is still reported).
    pub allowed_listen_processes: Vec<String>,
    /// Also report listening ports bound only to loopback (127.0.0.1/::1).
    pub report_loopback_listeners: bool,
    /// Remote ports often used by backdoors and reverse shells.
    pub suspicious_remote_ports: Vec<u16>,
    /// Directories where executables do not belong.
    pub temp_dirs: Vec<String>,
    /// Shells and network tools that are suspicious when they hold network sockets.
    pub shell_names: Vec<String>,
    pub script_interpreters: Vec<String>,
    /// Known malware names (e.g. crypto miners).
    pub known_malware_names: Vec<String>,
    /// Programs that legitimately rewrite their argv[0] (such as "sshd: user@pts/0").
    pub allowed_argv0_mismatch: Vec<String>,
    /// Known kernel thread name prefixes.
    pub kernel_thread_prefixes: Vec<String>,
    /// Known SUID/SGID files (full path; '*' matches one path segment).
    pub allowed_suid: Vec<String>,
    /// Where the file system walk starts.
    pub fs_roots: Vec<String>,
    /// Paths that are never walked (virtual file systems, snapshots etc.).
    pub fs_exclude_paths: Vec<String>,
    /// Known locally created systemd units (file name, e.g. "myapp.service").
    pub allowed_systemd_units: Vec<String>,
    /// Known cron files (file names in /etc/cron.d and /etc/cron.*), or "crontabs/<user>".
    pub allowed_cron_files: Vec<String>,
    /// Known SSH key comments. An empty list reports every key as information.
    pub allowed_ssh_key_comments: Vec<String>,
    /// Known PAM modules (without .so).
    pub allowed_pam_modules: Vec<String>,
    /// Known harmless LD_PRELOAD libraries (part of the path), such as Firefox's sandbox and Flatpak.
    pub allowed_ld_preload: Vec<String>,
    /// Programs that may have file capabilities (full path; '*' matches one path segment).
    pub allowed_capability_files: Vec<String>,
    /// Software source hosts that are not reported ("*.debian.org" covers every mirror).
    pub trusted_apt_hosts: Vec<String>,
    /// Report processes whose average CPU use since they started is at least this (0 = off):
    /// programs outside the system folders after 10 minutes, installed ones after
    /// `high_cpu_minutes`.
    pub high_cpu_percent: u32,
    pub high_cpu_minutes: u32,
    /// Installed programs that are busy by nature (browsers, compilers, players, indexers).
    pub cpu_heavy_programs: Vec<String>,
    /// Names of the download folder inside a home folder.
    pub download_dirs: Vec<String>,
    /// Programs that tunnel traffic past the firewall.
    pub tunnel_programs: Vec<String>,
    /// Programs that let someone elsewhere see or control the screen.
    pub remote_desktop_programs: Vec<String>,
    /// Remote ports used by ordinary outgoing connections (others are listed per program).
    pub common_remote_ports: Vec<u16>,
    /// Public DNS servers that are expected in /etc/resolv.conf.
    pub trusted_resolvers: Vec<String>,
    /// Module name prefixes that may be built outside the kernel (drivers).
    pub allowed_out_of_tree_modules: Vec<String>,
    /// Names of known kernel rootkits.
    pub known_rootkit_modules: Vec<String>,
    /// Folders searched for web shells.
    pub web_roots: Vec<String>,
    /// Time limit in seconds for verifying the journal in a full scan (0 = never).
    pub journal_verify_secs: u64,
    /// Seconds a full scan watches for programs asking the password wallet (0 = never).
    pub wallet_watch_secs: u64,
    /// How many days back the log checks look (28 = four weeks).
    pub log_days: u32,
    /// Failed logins from one address (or for one user) that raise a finding to Medium.
    pub login_fail_threshold: usize,
    /// Timeout in seconds for external tools.
    pub external_tool_timeout_secs: u64,
    /// Hide every finding of these rule ids.
    pub ignore_rules: Vec<String>,
    /// Hide findings whose evidence contains any of these strings.
    pub ignore_evidence_containing: Vec<String>,
    /// Single findings hidden by key ("RULE|title"), whatever they contain later. The window uses
    /// this for findings without subjects; for the others it writes `approved_findings`.
    pub ignore_findings: Vec<String>,
    /// Findings approved with "Hide this finding", with their subjects at the time. A finding that
    /// gains a subject is shown again. (A list of tables, so it must come last in TOML.)
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub approved_findings: Vec<Approval>,
}

/// What one whitelist hides that another did not, and the reverse: every entry of every list
/// (`ignore_rules: PERS-X`, `approved_findings: RULE · title`, `allowed_suid: /usr/bin/x`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct WhitelistChanges {
    /// In `new` but not in `old`: hidden or allowed now.
    pub hidden_now: Vec<String>,
    /// In `old` but not in `new`: shown again.
    pub shown_again: Vec<String>,
    /// A setting that is not a list changed (`report_loopback_listeners: false -> true`).
    pub settings: Vec<String>,
}

impl WhitelistChanges {
    pub fn is_empty(&self) -> bool {
        self.hidden_now.is_empty() && self.shown_again.is_empty() && self.settings.is_empty()
    }
}

/// Compare two whitelists entry by entry.
pub fn whitelist_changes(old: &Config, new: &Config) -> WhitelistChanges {
    fn table(cfg: &Config) -> toml::Table {
        cfg.to_toml().ok().and_then(|t| toml::from_str(&t).ok()).unwrap_or_default()
    }
    fn entry(key: &str, value: &toml::Value) -> String {
        match value {
            toml::Value::String(s) => format!("{key}: {s}"),
            toml::Value::Table(t) => {
                let get = |k: &str| t.get(k).and_then(|v| v.as_str()).unwrap_or("");
                format!("{key}: {} · {}", get("rule"), get("title"))
            }
            other => format!("{key}: {other}"),
        }
    }
    let (old, new) = (table(old), table(new));
    let mut out = WhitelistChanges::default();
    let keys: std::collections::BTreeSet<&String> = old.keys().chain(new.keys()).collect();
    for key in keys {
        match (old.get(key), new.get(key)) {
            (Some(toml::Value::Array(_)) | None, Some(toml::Value::Array(_)) | None) => {
                let list = |v: Option<&toml::Value>| v.and_then(|v| v.as_array()).cloned().unwrap_or_default();
                let (before, after) = (list(old.get(key)), list(new.get(key)));
                out.hidden_now.extend(after.iter().filter(|v| !before.contains(v)).map(|v| entry(key, v)));
                out.shown_again.extend(before.iter().filter(|v| !after.contains(v)).map(|v| entry(key, v)));
            }
            (before, after) if before != after => {
                let shown = |v: Option<&toml::Value>| v.map(|v| v.to_string()).unwrap_or_else(|| "(none)".into());
                out.settings.push(format!("{key}: {} → {}", shown(before), shown(after)));
            }
            _ => {}
        }
    }
    out
}

/// An approved finding.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Approval {
    pub rule: String,
    pub title: String,
    /// Severity when it was approved: the same subjects in a more severe finding are shown again.
    /// Without it (0.21.0 wrote none), they stay approved at any severity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    /// Its subjects at the time: fingerprints ("sha256:...", as the window writes them, so that the
    /// whitelist, which everyone can read, does not reveal what only root can read), or the
    /// subjects as a JSON report shows them.
    pub subjects: Vec<String>,
}

/// What the approvals leave of a finding they cover.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Unapproved {
    /// Subjects never approved.
    pub new: Vec<String>,
    /// Approved before, but at this lower severity than it has now.
    pub approved_as: Option<Severity>,
}

impl Unapproved {
    /// Nothing is left: the finding is fully approved.
    pub fn nothing(&self) -> bool {
        self.new.is_empty() && self.approved_as.is_none()
    }
}

/// How the whitelist records a subject.
pub fn approval_mark(subject: &str) -> String {
    format!("sha256:{}", crate::finding::fingerprint(subject))
}

/// The ports the whitelist expects by default (SSH, DHCP, NTP, mDNS, CUPS, DNS, LLMNR, KDE Connect,
/// Tailscale ...). Each of these entries excuses a listening program only when a package owns it
/// and it is what the package ships: a program in a home folder is not CUPS because it listens
/// on port 631. A port the person added to the whitelist (any entry not in this list) holds for
/// every program.
pub const BUILTIN_PORTS: [&str; 16] = [
    "tcp/22",
    "udp/68",
    "udp/546",
    "udp/123",
    "udp/5353",
    "tcp/631",
    "udp/631",
    "udp/323",
    "tcp/25",
    "tcp/53",
    "udp/53",
    "tcp/5355",
    "udp/5355",
    // KDE Connect / GSConnect
    "tcp/1714-1764",
    "udp/1714-1764",
    // Tailscale
    "udp/41641",
];

fn s(list: &[&str]) -> Vec<String> {
    list.iter().map(|x| x.to_string()).collect()
}

impl Default for Config {
    fn default() -> Self {
        Config {
            add_new_defaults: true,
            allowed_listen_ports: s(&BUILTIN_PORTS),
            allowed_listen_processes: s(&[
                "avahi-daemon",
                "kdeconnectd",
                "chronyd",
                "systemd-resolved",
                "systemd-timesyncd",
                "systemd-networkd",
                "NetworkManager",
                "dhclient",
                "cupsd",
                "cups-browsed",
                "tailscaled",
                "pipewire",
                "wireplumber",
                "gsd-sharing",
                "firefox-esr",
                "firefox",
                "chromium",
                "thunderbird",
                "chrome",
                "brave",
                "msedge",
                "vivaldi-bin",
                "opera",
                // cloud sync, music, chat
                "syncthing",
                "nextcloud",
                "dropbox",
                "insync",
                "megasync",
                "spotify",
                "Discord",
                "discord",
                "zoom",
                // Bluetooth and printing
                "bluetoothd",
                "obexd",
                "ipp-usb",
                // LXQt's clipboard manager
                "qlipper",
            ]),
            report_loopback_listeners: false,
            suspicious_remote_ports: vec![
                1337, 31337, 4444, 4445, 5555, 6666, 6667, 6668, 6669, 7777, 9001, 12345, 54321,
            ],
            temp_dirs: s(&["/tmp", "/var/tmp", "/dev/shm", "/run/shm", "/run/user", "/run/lock"]),
            shell_names: s(&[
                "sh",
                "bash",
                "dash",
                "zsh",
                "ksh",
                "mksh",
                "csh",
                "tcsh",
                "fish",
                "busybox",
                "nc",
                "ncat",
                "netcat",
                "nc.openbsd",
                "nc.traditional",
                "socat",
                "telnet",
                "rbash",
            ]),
            script_interpreters: s(&[
                "python", "python2", "python3", "perl", "ruby", "php", "lua", "node", "nodejs", "awk", "gawk", "mawk",
                "tclsh", "expect", "openssl",
            ]),
            known_malware_names: s(&[
                "xmrig",
                "kinsing",
                "kdevtmpfsi",
                "kthreaddi",
                "watchbog",
                "xmr-stak",
                "minerd",
                "cpuminer",
                "dbused",
                "kerberods",
                "tsunami",
                "mirai",
                "gafgyt",
                "kaiten",
            ]),
            allowed_argv0_mismatch: s(&[
                "sshd",
                "sshd-session",
                "sshd-auth",
                "postgres",
                "postmaster",
                "nginx",
                "apache2",
                "httpd",
                "php-fpm",
                "php-fpm8.4",
                "systemd",
                "(sd-pam)",
                "sd-pam",
                "dovecot",
                "postfix",
                "master",
                "qmgr",
                "pickup",
                "exim4",
                "chrome",
                "chromium",
                "firefox",
                "firefox-esr",
                "electron",
                "code",
                "Xorg",
                "Xwayland",
                "gnome-shell",
                "plasmashell",
                "kdeinit5",
                "kdeinit6",
                "mysqld",
                "mariadbd",
                "redis-server",
                "uwsgi",
                "gunicorn",
                "unicorn",
                "puma",
                "java",
                "dbus-daemon",
                "dbus-broker",
                "dbus-broker-launch",
                "login",
                "agetty",
                "gdm-session-worker",
                "lightdm",
                "sddm-helper",
                "cron",
                "containerd-shim",
                "runc",
                "spamd",
                "amavisd",
                "clamd",
                "fail2ban-server",
                "python3",
                "perl",
                "ruby",
                "node",
                "bwrap",
                "flatpak",
                "steam",
                "wine",
                "wineserver",
                "pipewire",
                "wireplumber",
                "snapd",
                "rsyslogd",
                "polkitd",
                "systemd-executor",
            ]),
            kernel_thread_prefixes: s(&[
                "kthreadd",
                "kworker",
                "ksoftirqd",
                "migration",
                "rcu_",
                "rcub",
                "rcuc",
                "rcuo",
                "rcuog",
                "rcuop",
                "cpuhp",
                "idle_inject",
                "kdevtmpfs",
                "netns",
                "kauditd",
                "khungtaskd",
                "oom_reaper",
                "writeback",
                "kcompactd",
                "ksmd",
                "khugepaged",
                "kintegrityd",
                "kblockd",
                "blkcg_punt_bio",
                "tpm_dev_wq",
                "ata_sff",
                "md",
                "edac-poller",
                "devfreq_wq",
                "watchdogd",
                "kswapd",
                "ecryptfs",
                "kthrotld",
                "irq/",
                "scsi_",
                "acpi_thermal_pm",
                "ipv6_addrconf",
                "kstrp",
                "zswap",
                "charger_manager",
                "jbd2/",
                "ext4-rsv-conver",
                "card",
                "nvme",
                "xfs",
                "btrfs",
                "dm",
                "kverityd",
                "cryptd",
                "ttm",
                "gfx",
                "i915",
                "amdgpu",
                "nv_",
                "psimon",
                "hwrng",
                "khvcd",
                "pool_workqueue_release",
                "kmpath",
                "kaluad",
                "mld",
                "inet_frag_wq",
                "krfcommd",
                "napi/",
                "kipmi",
                "iprt",
                "spl_",
                "z_",
                "loop",
                "mm_percpu_wq",
                "sugov",
                "kdmflush",
                "kcryptd",
                "dmcrypt_write",
                "kstrp",
                "ext4",
                "usb-storage",
                "uas",
                "hci",
                "cfg80211",
                "iwlwifi",
                "ath",
                "mt76",
                "rtw",
                "brcmf",
                "kvm",
                "vhost",
                "virtio",
                "vfio",
                "nfsiod",
                "nfsd",
                "lockd",
                "rpciod",
                "xprtiod",
                "cifsd",
                "cifsiod",
                "smb",
                "fsnotify",
                "kintegrity",
                "ksgxd",
                "kpktgend",
                "tls-strp",
                "erofs",
                "f2fs",
                "nvidia",
                "UVM",
                "kmemleak",
                "khidpd",
                "kcompactd",
                "slub_flushwq",
                "events",
                "krdsd",
                "ib",
                "rdma",
                "bond",
                "wg-crypt",
                "wireguard",
                "kthrotld",
                "scsi_eh",
                "scsi_tmf",
                "dio/",
                "sdma",
                "mlx",
                "ice",
                "i40e",
                "ixgbe",
                "bnxt",
                "tg3",
                "r8169",
                "e1000",
                "gve",
                "ena",
                "hv_",
                "storvsc",
                "vmw",
                "vmbus",
                "xen",
                "kxen",
                "ttm_swap",
                "pr/",
                "rcu_tasks",
                "rcu_exp",
                "rcu_par",
                "torture",
                "kunit",
                "drbd",
                "bch",
                "bcachefs",
                "zfs",
                "arc_",
                "dbu",
                "txg",
                "mmp",
                "l2arc",
                "z_",
                "spl",
                "kdamond",
                "khugepaged",
                "kfence",
                "irq_work",
                "edac",
                "intel_",
                "amd_",
                "ccp-",
                "NFSv4",
                "nfsv4",
                "lockd",
                "nfsd",
                "sev",
                "psp",
                "qat",
                "nitro",
                "tpm",
                "kpsmoused",
                "ipmi",
                "acpi",
                "kacpi",
                "kacpid",
                "kacpi_notify",
                "kacpi_hotplug",
                "kmmpd",
                "jfs",
                "reiserfs",
                "gfs2",
                "ocfs2",
                "dlm",
                "kafs",
                "ceph",
                "rbd",
                "nbd",
                "md_",
                "raid",
                "bioset",
                "kdmremove",
                "kvub300",
                "ksgx",
                "kgraft",
                "livepatch",
                "kprobe",
                "uprobe",
                "bpf",
                "kcs",
                "vdpa",
                "nvmet",
                "target_",
                "iscsi",
                "ksmbd",
                "kthread",
                "swapper",
            ]),
            allowed_suid: s(&[
                // util-linux, shadow, sudo
                "/usr/bin/su",
                "/usr/bin/mount",
                "/usr/bin/umount",
                "/usr/bin/sudo",
                "/usr/bin/passwd",
                "/usr/bin/chsh",
                "/usr/bin/chfn",
                "/usr/bin/gpasswd",
                "/usr/bin/newgrp",
                "/usr/bin/expiry",
                "/usr/bin/chage",
                "/usr/sbin/unix_chkpwd",
                "/usr/bin/newuidmap",
                "/usr/bin/newgidmap",
                "/usr/bin/sudoedit",
                // cron, at, mail, tty
                "/usr/bin/crontab",
                "/usr/bin/at",
                "/usr/bin/dotlockfile",
                "/usr/bin/wall",
                "/usr/bin/write",
                "/usr/bin/bsd-write",
                "/usr/bin/write.ul",
                "/usr/bin/ssh-agent",
                "/usr/bin/mlocate",
                "/usr/bin/plocate",
                "/usr/bin/locate",
                // fuse, polkit, dbus, openssh
                "/usr/bin/fusermount",
                "/usr/bin/fusermount3",
                "/usr/bin/pkexec",
                "/usr/bin/nvidia-modprobe",
                "/usr/lib/polkit-1/polkit-agent-helper-1",
                "/usr/libexec/polkit-agent-helper-1",
                "/usr/lib/dbus-1.0/dbus-daemon-launch-helper",
                "/usr/lib/openssh/ssh-keysign",
                "/usr/libexec/openssh/ssh-keysign",
                // desktop and other common Debian 13 packages
                "/usr/lib/xorg/Xorg.wrap",
                "/usr/sbin/pppd",
                "/usr/bin/ntfs-3g",
                "/usr/lib/chromium/chrome-sandbox",
                "/usr/sbin/mount.cifs",
                "/usr/sbin/mount.nfs",
                "/usr/lib/snapd/snap-confine",
                "/usr/bin/vmware-user-suid-wrapper",
                "/usr/sbin/exim4",
                "/usr/lib/eject/dmcrypt-get-device",
                "/usr/bin/staprun",
                "/usr/sbin/postdrop",
                "/usr/sbin/postqueue",
                "/usr/lib/x86_64-linux-gnu/utempter/utempter",
                "/usr/lib/utempter/utempter",
                "/usr/bin/screen",
                "/usr/sbin/mount.ecryptfs_private",
                "/usr/lib/spice-gtk/spice-client-glib-usb-acl-helper",
                "/usr/libexec/spice-client-glib-usb-acl-helper",
                "/usr/lib/kde4/libexec/kcheckpass",
                "/usr/lib/x86_64-linux-gnu/libexec/kf6/kcheckpass",
                "/usr/bin/kismet_cap_linux_wifi",
                "/usr/sbin/userhelper",
                "/usr/bin/firejail",
                "/usr/lib/virtualbox/VBoxHeadless",
                "/usr/lib/virtualbox/VBoxNetAdpCtl",
                "/usr/lib/virtualbox/VBoxNetDHCP",
                "/usr/lib/virtualbox/VBoxNetNAT",
                "/usr/lib/virtualbox/VBoxSDL",
                "/usr/lib/virtualbox/VirtualBoxVM",
                "/usr/bin/X",
                "/usr/sbin/sensible-mda",
                "/usr/bin/procmail",
                "/usr/bin/lockfile",
                "/usr/bin/mutt_dotlock",
                "/usr/libexec/Xorg.wrap",
                "/usr/sbin/pam_extrausers_chkpwd",
                "/usr/bin/bwrap",
                "/usr/lib/x86_64-linux-gnu/lxc/lxc-user-nic",
                "/usr/lib/qemu/qemu-bridge-helper",
                "/usr/libexec/qemu-bridge-helper",
                "/usr/lib/opera/opera_sandbox",
                "/usr/share/code/chrome-sandbox",
                "/opt/google/chrome/chrome-sandbox",
                "/usr/bin/traceroute6.iputils",
                "/usr/bin/ping",
                "/usr/bin/fping",
                "/usr/bin/xiterm+thai",
                // the password check of xscreensaver, which the LXQt installation brings
                "/usr/libexec/xscreensaver/xscreensaver-auth",
                // Electron/Chromium apps ship their own SUID sandbox ('*' matches one directory level)
                "/usr/lib/*/chrome-sandbox",
                "/opt/*/chrome-sandbox",
                "/usr/share/*/chrome-sandbox",
            ]),
            allowed_capability_files: s(&[
                "/usr/bin/ping",
                "/usr/bin/fping",
                "/usr/bin/mtr-packet",
                "/usr/sbin/arping",
                "/usr/bin/arping",
                "/usr/bin/newuidmap",
                "/usr/bin/newgidmap",
                "/usr/bin/dumpcap",
                "/usr/bin/i3status",
                "/usr/bin/kwin_wayland",
                "/usr/bin/gnome-shell",
                "/usr/bin/gnome-keyring-daemon",
                "/usr/bin/sway",
                "/usr/lib/*/gstreamer1.0/gstreamer-1.0/gst-ptp-helper",
                "/usr/lib/*/libexec/ksystemstats_intel_helper",
                "/usr/lib/*/libexec/ksgrd_network_helper",
                "/usr/lib/*/libexec/ksysguard/ksgrd_network_helper",
                "/usr/lib/*/libexec/org_kde_powerdevil",
                "/usr/lib/*/libexec/kf6/ksystemstats_intel_helper",
                "/usr/lib/*/libexec/kf6/kdenetwork-filesharing",
                "/usr/libexec/ksysguard/ksgrd_network_helper",
                "/usr/lib/nmap/nmap",
                "/usr/bin/rcp",
                "/usr/bin/rsh",
                "/usr/bin/rlogin",
            ]),
            trusted_apt_hosts: s(&["*.debian.org"]),
            high_cpu_percent: 70,
            high_cpu_minutes: 60,
            cpu_heavy_programs: s(&[
                // browsers
                "firefox",
                "firefox-esr",
                "chromium",
                "chrome",
                "brave",
                "msedge",
                "vivaldi-bin",
                "opera",
                "thunderbird",
                // building software
                "cc1",
                "cc1plus",
                "rustc",
                "cargo",
                "ld",
                "lto1",
                "make",
                "ninja",
                "cmake",
                "javac",
                "go",
                "clang",
                "gcc",
                "g++",
                // video, sound, pictures
                "ffmpeg",
                "mpv",
                "vlc",
                "obs",
                "HandBrakeCLI",
                "ghb",
                "melt",
                "kdenlive",
                "blender",
                "gimp",
                "darktable",
                "pipewire",
                // file indexing, archives, virus scans
                "baloo_file",
                "baloo_file_extractor",
                "tracker-miner-fs-3",
                "tracker-extract-3",
                "localsearch-3",
                "tracker-extract",
                "updatedb",
                "clamscan",
                "7z",
                "xz",
                "zstd",
                "rsync",
                "borg",
                "restic",
                // virtual machines and desktops
                "qemu-system-x86_64",
                "VirtualBoxVM",
                "vmware-vmx",
                "Xorg",
                "kwin_wayland",
                "gnome-shell",
            ]),
            download_dirs: s(&["Downloads", "downloads", "Hämtningar", "Hämtade", "Hämtade filer"]),
            remote_desktop_programs: s(&[
                "anydesk",
                "rustdesk",
                "teamviewerd",
                "TeamViewer",
                "x11vnc",
                "Xvnc",
                "Xtigervnc",
                "vncserver",
                "wayvnc",
                "krfb",
                "krdpserver",
                "xrdp",
                "xrdp-sesman",
                "nxserver",
                "nxserver.bin",
                "chrome-remote-desktop-host",
                "sunshine",
                "parsecd",
                "dwagent",
                "meshagent",
                "splashtop",
                "screenconnect",
            ]),
            tunnel_programs: s(&[
                "ngrok",
                "cloudflared",
                "chisel",
                "frpc",
                "frps",
                "bore",
                "rathole",
                "gost",
                "pagekite",
                "zrok",
                "inlets",
                "sish",
                "pinggy",
                "ligolo",
                "ligolo-agent",
                "revsocks",
                "iodine",
                "dnscat",
                "ptunnel",
                "wstunnel",
            ]),
            fs_roots: s(&["/"]),
            fs_exclude_paths: s(&[
                "/proc",
                "/sys",
                "/dev",
                "/run",
                "/var/lib/docker/overlay2",
                "/var/lib/containers/storage/overlay",
                "/snap",
                "/var/lib/lxcfs",
                "/media",
                "/mnt",
                "/var/lib/flatpak/repo",
                "/timeshift",
                "/.snapshots",
                "/var/lib/snapper",
                "/var/lib/docker/btrfs",
                "/var/lib/lxc/*/rootfs",
            ]),
            allowed_systemd_units: Vec::new(),
            allowed_cron_files: s(&[
                "e2scrub_all",
                "php",
                "popularity-contest",
                "sysstat",
                "anacron",
                "apt-compat",
                "dpkg",
                "logrotate",
                "man-db",
                "exim4-base",
                "bsdmainutils",
                "passwd",
                "mlocate",
                "plocate",
                "locate",
                "apache2",
                "aptitude",
                "debsums",
                "rkhunter",
                "chkrootkit",
                "certbot",
                "ntp",
                "spamassassin",
                "0anacron",
                "dlocate",
                "mdadm",
                "quota",
                "apt-show-versions",
                "clamav-freshclam",
                "samba",
                "texlive-base",
                "tmpreaper",
                "unattended-upgrades",
                "zfsutils-linux",
                "lynis",
                ".placeholder",
                "fake-hwclock",
                "raspi-config",
                "btrfsmaintenance",
                "smartmontools",
                "timeshift-hourly",
                "timeshift-boot",
                "sendmail",
                "ntpsec",
                "chrony",
                "vnstat",
                "needrestart",
            ]),
            allowed_ssh_key_comments: Vec::new(),
            allowed_pam_modules: s(&[
                "pam_unix",
                "pam_deny",
                "pam_permit",
                "pam_env",
                "pam_limits",
                "pam_systemd",
                "pam_loginuid",
                "pam_keyinit",
                "pam_selinux",
                "pam_motd",
                "pam_mail",
                "pam_lastlog",
                "pam_lastlog2",
                "pam_wtmpdb",
                "pam_securetty",
                "pam_nologin",
                "pam_rootok",
                "pam_succeed_if",
                "pam_umask",
                "pam_xauth",
                "pam_wheel",
                "pam_faildelay",
                "pam_cap",
                "pam_gnome_keyring",
                "pam_kwallet5",
                "pam_kwallet6",
                "pam_fprintd",
                "pam_sss",
                "pam_winbind",
                "pam_ldap",
                "pam_krb5",
                "pam_mkhomedir",
                "pam_systemd_home",
                "pam_pwquality",
                "pam_cracklib",
                "pam_faillock",
                "pam_shells",
                "pam_listfile",
                "pam_time",
                "pam_access",
                "pam_group",
                "pam_namespace",
                "pam_tty_audit",
                "pam_echo",
                "pam_exec",
                "pam_ecryptfs",
                "pam_google_authenticator",
                "pam_u2f",
                "pam_timestamp",
                "pam_issue",
                "pam_ftp",
                "pam_localuser",
                "pam_pwhistory",
                "pam_userdb",
                "pam_warn",
                "pam_setquota",
                "pam_sepermit",
                "pam_gdm",
                "pam_fscrypt",
                "pam_mount",
                "pam_env_conf",
                "pam_systemd_loadkey",
                "pam_debug",
                "pam_filter",
                "pam_rhosts",
                "pam_stress",
                "pam_unix2",
                "pam_oath",
                "pam_yubico",
                "pam_ssh_agent_auth",
                "pam_cgfs",
                "pam_sm3",
                "pam_extrausers",
                "pam_snapper",
                "pam_tally2",
                "pam_mysql",
                "pam_radius_auth",
                "pam_script",
                "pam_pkcs11",
                "pam_p11",
                "pam_ccreds",
                "pam_smbpass",
                "pam_chroot",
                "pam_abl",
                "pam_afs_session",
            ]),
            allowed_ld_preload: s(&[
                "libmozsandbox.so",
                "libzypak-preload",
                "gameoverlayrenderer.so",
                "libgtk3-nocsd",
                "libjemalloc",
                "libtcmalloc",
                "libtcmalloc_minimal",
                "libmimalloc",
                "libfakeroot",
                "libeatmydata",
                "libstdbuf",
                "vgpreload_memcheck-amd64-linux",
                "vgpreload_core-amd64-linux",
                "vgpreload_helgrind-amd64-linux",
                "vgpreload_drd-amd64-linux",
                "vgpreload_massif-amd64-linux",
                "libgamemodeauto",
                "libMangoHud",
                "libvkbasalt",
                "libsnoopy",
                "libfaketime",
                "libsteam",
                "libsteam_api",
                "steamclient",
            ]),
            common_remote_ports: vec![
                22, 25, 53, 80, 123, 143, 443, 465, 587, 853, 993, 995, 110, 119, 389, 636, 563, 873,
                // chat, push and calls
                3478, 3479, 5222, 5223, 5228, 5229, 5230, 19302, 8883,
                // web alternatives, git, printing, sync
                8080, 8443, 9418, 11371, 631, 2049, 111, 445, // Syncthing, Spotify, Zoom, Google push
                22000, 21027, 4070, 8801, 8802, 5230,
            ],
            trusted_resolvers: s(&[
                "1.1.1.1",
                "1.0.0.1",
                "8.8.8.8",
                "8.8.4.4",
                "9.9.9.9",
                "149.112.112.112",
                "208.67.222.222",
                "208.67.220.220",
                "94.140.14.14",
                "94.140.15.15",
                "2606:4700:4700::1111",
                "2606:4700:4700::1001",
                "2001:4860:4860::8888",
                "2001:4860:4860::8844",
                "2620:fe::fe",
                "2620:fe::9",
            ]),
            allowed_out_of_tree_modules: s(&[
                // a name is the module of that name and no other; `*` makes a pattern (`nvidia_*`)
                "nvidia",
                "nvidia_*",
                "vboxdrv",
                "vboxnetflt",
                "vboxnetadp",
                "vboxpci",
                "vboxguest",
                "vboxsf",
                "vboxvideo",
                "vmmon",
                "vmnet",
                "zfs",
                "zunicode",
                "zzstd",
                "zlua",
                "zcommon",
                "znvpair",
                "zavl",
                "icp",
                "spl",
                "wl",
                "evdi",
                "v4l2loopback",
                "razer*",
                "xpadneo",
                "hid_xpadneo",
                "ddcci",
                "ddcci_backlight",
                "acpi_call",
                "tp_smapi",
                "zenpower",
                "it87",
                "r8125",
                "r8168",
                "rtl88*",
                "rtl89*",
                "8812au",
                "8821au",
                "88x2bu",
                "xone",
                "xone_*",
                "new_lg4ff",
                "lttng_*",
                "digimend*",
                "snd_virtmic",
                "kvmfr",
                "amneziawg",
                "ryzen_smu",
            ]),
            known_rootkit_modules: s(&[
                "diamorphine",
                "reptile",
                "reptile_module",
                "suterusu",
                "knark",
                "adore",
                "adore_ng",
                "rkit",
                "kovid",
                "kbeast",
                "azazel",
                "enyelkm",
                "modhide",
                "phalanx",
                "mood_nt",
                "sutekh",
                "nurupo",
                "rootkit",
                "rtkit_hide",
                "singularity",
                "puma",
                "brokepkg",
            ]),
            web_roots: s(&["/var/www", "/srv/www", "/srv/http", "/usr/share/nginx/html"]),
            format_version: crate::config_check::FORMAT_VERSION,
            journal_verify_secs: 90,
            wallet_watch_secs: 15,
            log_days: 28,
            login_fail_threshold: 10,
            external_tool_timeout_secs: 900,
            ignore_rules: Vec::new(),
            ignore_evidence_containing: Vec::new(),
            ignore_findings: Vec::new(),
            approved_findings: Vec::new(),
        }
    }
}

/// The largest whitelist, or record of offered defaults, read. A whitelist is a few hundred KB.
pub const MOST_BYTES: u64 = 4 * 1024 * 1024;

impl Config {
    /// Load from a file: `.json` as JSON, anything else as TOML. Missing fields get their default.
    /// A file larger than [`MOST_BYTES`] is refused.
    pub fn load(path: &Path) -> Result<Self, ScanError> {
        Self::load_checked(path).map(|(cfg, _)| cfg)
    }

    /// The top-level keys of a whitelist that this version does not know (a misspelt name, or one
    /// from a newer version): they are ignored, so what the person meant to set is not set.
    pub fn unknown_keys(text: &str, is_json: bool) -> Vec<String> {
        // a field that is left out when empty (`approved_findings`) is in the list only with an entry
        let all = Config { approved_findings: vec![Approval::default()], ..Config::default() };
        let known: std::collections::BTreeSet<String> = match serde_json::to_value(all) {
            Ok(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
            _ => return Vec::new(),
        };
        let found: Vec<String> = if is_json {
            match serde_json::from_str::<serde_json::Value>(text) {
                Ok(serde_json::Value::Object(map)) => map.keys().cloned().collect(),
                _ => Vec::new(),
            }
        } else {
            toml::from_str::<toml::Table>(text).map(|table| table.keys().cloned().collect()).unwrap_or_default()
        };
        found.into_iter().filter(|key| !known.contains(key)).collect()
    }

    /// [`Self::load`], and the warnings about the file: one for each key it does not know.
    pub fn load_checked(path: &Path) -> Result<(Self, Vec<String>), ScanError> {
        use std::io::Read;
        let mut text = String::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(MOST_BYTES + 1).read_to_string(&mut text))
            .map_err(|e| ScanError::io(path, e))?;
        Self::from_text(path, &text)
    }

    /// [`Self::load_checked`] for a whitelist whose text has been read already (`path` says what
    /// it is, and whether it is JSON): the same checks and the same result, without reading the
    /// file again. The nightly run uses the text it hashed for the watch, so that the whitelist it
    /// judged is the whitelist it recorded.
    pub fn from_text(path: &Path, text: &str) -> Result<(Self, Vec<String>), ScanError> {
        if text.len() as u64 > MOST_BYTES {
            return Err(ScanError::Config(format!(
                "{} is larger than any whitelist ({} MB); it was not used",
                path.display(),
                MOST_BYTES >> 20
            )));
        }
        let is_json = path.extension().map(|e| e.eq_ignore_ascii_case("json")).unwrap_or(false);
        let warnings: Vec<String> = Self::unknown_keys(text, is_json)
            .into_iter()
            .map(|key| format!("unknown key '{key}' in {} is ignored", path.display()))
            .collect();
        let parsed: Result<Config, String> = if is_json {
            serde_json::from_str(text).map_err(|e| e.to_string())
        } else {
            toml::from_str(text).map_err(|e| e.to_string())
        };
        let mut cfg = parsed.map_err(|e| ScanError::Config(format!("{}: {e}", path.display())))?;
        if let Some(why) = cfg.too_new() {
            return Err(ScanError::Config(format!("{} was not used: {why}", path.display())));
        }
        // defaults added by a newer version apply even before the file is rewritten; with a record
        // that cannot be trusted, none are added (the file is used as it is)
        if let Ok(seen) = crate::config_update::read_record(path) {
            crate::config_update::merge(&mut cfg, &seen);
        }
        Ok((cfg, warnings))
    }

    pub fn to_toml(&self) -> Result<String, ScanError> {
        toml::to_string_pretty(self).map_err(|e| ScanError::Config(e.to_string()))
    }

    /// Is this loaded module allowed by `allowed_out_of_tree_modules`? An entry is the module's own
    /// name (`wl` allows `wl` and not `wlhelper`) or, with a `*`, a pattern (`nvidia_*`). Case and
    /// the difference between `-` and `_` do not matter.
    pub fn is_out_of_tree_module_allowed(&self, name: &str) -> bool {
        let norm = |t: &str| t.to_lowercase().replace('-', "_");
        let name = norm(name);
        self.allowed_out_of_tree_modules.iter().any(|entry| glob_match(&norm(entry), &name))
    }

    /// An entry of `allowed_out_of_tree_modules` without a `*` that is the start of this module's
    /// name: from an older version such an entry allowed every module that starts with it.
    pub fn out_of_tree_entry_that_used_to_match(&self, name: &str) -> Option<&str> {
        let norm = |t: &str| t.to_lowercase().replace('-', "_");
        let name = norm(name);
        self.allowed_out_of_tree_modules
            .iter()
            .find(|e| !e.contains('*') && !e.is_empty() && name.starts_with(&norm(e)) && name != norm(e))
            .map(String::as_str)
    }

    /// Is the path in `allowed_suid`? '*' matches one path segment (not '/').
    pub fn is_suid_allowed(&self, path: &str) -> bool {
        self.allowed_suid.iter().any(|p| glob_match(p, path))
    }

    /// Is the path allowed only by the built-in entries of `allowed_suid` (the ones this version
    /// ships, exact paths and patterns alike), and by no entry the person added? A built-in entry
    /// excuses a file only when a package owns it and it is what the package ships; an entry of the
    /// person's own holds for the file it names, as it is.
    pub fn is_suid_allowed_by_builtin_only(&self, path: &str) -> bool {
        static BUILTIN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let builtin = BUILTIN.get_or_init(|| Config::default().allowed_suid);
        let mine = self.allowed_suid.iter().any(|p| !builtin.contains(p) && glob_match(p, path));
        self.is_suid_allowed(path) && !mine
    }

    /// Is the path allowed by an entry of `allowed_capability_files` that the person added (one the
    /// scanner does not ship)? Such an entry holds for the file as it is. The built-in entries hold
    /// only for the capabilities they expect, on a file its package ships.
    pub fn is_capability_allowed_by_person(&self, path: &str) -> bool {
        static BUILTIN: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
        let builtin = BUILTIN.get_or_init(|| Config::default().allowed_capability_files);
        self.allowed_capability_files.iter().any(|p| !builtin.contains(p) && glob_match(p, path))
    }

    /// Is the path in `allowed_capability_files`?
    pub fn is_capability_allowed(&self, path: &str) -> bool {
        self.allowed_capability_files.iter().any(|p| glob_match(p, path))
    }

    /// Is the path skipped by the file system walk? Supports '*' like `is_suid_allowed`.
    pub fn is_fs_excluded(&self, path: &str) -> bool {
        self.fs_exclude_paths
            .iter()
            .any(|x| glob_match(x, path) || (!x.contains('*') && path.starts_with(&format!("{x}/"))))
    }

    pub fn is_listen_allowed(&self, proto: &str, port: u16) -> bool {
        self.listen_allowed(proto, port, true)
    }

    /// [`Self::is_listen_allowed`] for a listening program. The built-in ports of applications
    /// ([`BUILTIN_PORTS`]) hold only when the program belongs to a package (`packaged`): a
    /// program in a home folder is not KDE Connect because it listens on KDE Connect's port. A port
    /// the person added to the whitelist holds for every program, as before.
    pub fn is_listen_allowed_for(&self, proto: &str, port: u16, packaged: bool) -> bool {
        self.listen_allowed(proto, port, packaged)
    }

    fn listen_allowed(&self, proto: &str, port: u16, packaged: bool) -> bool {
        self.allowed_listen_ports.iter().filter(|entry| packaged || !BUILTIN_PORTS.contains(&entry.as_str())).any(
            |entry| {
                let Some((p, ports)) = entry.split_once('/') else { return false };
                if p != proto {
                    return false;
                }
                match ports.split_once('-') {
                    Some((lo, hi)) => match (lo.trim().parse::<u16>(), hi.trim().parse::<u16>()) {
                        (Ok(lo), Ok(hi)) => (lo..=hi).contains(&port),
                        _ => false,
                    },
                    None => ports.trim().parse::<u16>() == Ok(port),
                }
            },
        )
    }

    /// Is this a trusted program for listening ports? Only when its program file is under /usr.
    pub fn is_listen_process_allowed(&self, name: &str, exe: Option<&str>) -> bool {
        // the name must be the installed program file's own name
        exe.is_some_and(|e| crate::exceptions::is_under_usr(e) && crate::procinfo::is_program_path(e, &[name]))
            && self.allowed_listen_processes.iter().any(|p| p == name)
    }

    /// The key that a new entry hiding one finding gets: the finding's own stable key where it has one
    /// (it does not change when the title is reworded), otherwise "RULE|title".
    pub fn finding_key(f: &crate::finding::Finding) -> String {
        f.key.clone().unwrap_or_else(|| Config::title_key(f))
    }

    /// The key that every entry made before findings had a stable key has: "RULE|title".
    fn title_key(f: &crate::finding::Finding) -> String {
        format!("{}|{}", f.rule, f.title)
    }

    /// Every key under which a whitelist may hide this finding: the stable one, and the older forms
    /// that existing whitelists hold ("RULE|title", and the title without a desktop label). All that is
    /// kept for old whitelists is here.
    pub fn finding_keys(f: &crate::finding::Finding) -> Vec<String> {
        let mut keys: Vec<String> = f.key.iter().cloned().collect();
        keys.push(Config::title_key(f));
        keys.extend(Config::unlabelled_key(f));
        keys
    }

    /// The key a desktop finding had before titles got a [label], so hidden findings stay hidden.
    fn unlabelled_key(f: &crate::finding::Finding) -> Option<String> {
        let rest = f.title.strip_prefix('[')?.split_once("] ")?.1;
        (f.module == crate::modules::desktop_session::MODULE).then(|| format!("{}|{rest}", f.rule))
    }

    /// A preload path as it is loaded: under `/app/` (a Flatpak's own, read-only folder) `..` is
    /// taken out lexically; anywhere else the path is followed for real, links and `..` as the kernel
    /// walks them, so neither can lead out of a system folder. A path that does not exist is only
    /// normalized.
    pub fn preload_path(&self, sys: Option<&crate::sys::SysRoot>, path: &str) -> String {
        let lexical = |path: &str| {
            let mut parts: Vec<&str> = Vec::new();
            for part in path.split('/') {
                match part {
                    "" | "." => {}
                    ".." => {
                        parts.pop();
                    }
                    other => parts.push(other),
                }
            }
            format!("/{}", parts.join("/"))
        };
        if !path.starts_with('/') {
            return path.to_string();
        }
        let tidy = lexical(path);
        if tidy.starts_with("/app/") && path.starts_with("/app/") {
            return tidy;
        }
        match sys.map(|sys| sys.canonicalize_real(&sys.path(path)).map(|real| sys.display(&real))) {
            Some(Ok(real)) => real,
            _ => tidy,
        }
    }

    /// Is this the name of a library on the list: exactly, or the listed name followed by `.` or `-`
    /// (`libzypak-preload` is `libzypak-preload-host.so`, `libjemalloc` is `libjemalloc.so.2`)?
    fn preload_name_listed(&self, name: &str) -> bool {
        self.allowed_ld_preload.iter().any(|a| {
            name == a
                || name.strip_prefix(a.as_str()).is_some_and(|rest| rest.starts_with('.') || rest.starts_with('-'))
        })
    }

    /// May this LD_PRELOAD / LD_AUDIT entry be left unreported? Not by its name alone: a library
    /// whose name is on the list must also lie where that library belongs, as the path is walked
    /// ([`Self::preload_path`]). Either a system library folder with a file an installed package
    /// owns (needs `sys`, to ask the package lists), a Flatpak's `/app/` (only for a process that
    /// runs in a Flatpak: `process`; a computer has no `/app`), or Steam's overlay in Steam's own
    /// folders. A bare file name is resolved by the loader through folders we do not know, so it is
    /// never approved.
    pub fn allowed_preload(
        &self,
        sys: Option<&crate::sys::SysRoot>,
        process: Option<&crate::procinfo::ProcInfo>,
        path: &str,
    ) -> bool {
        if !path.starts_with('/') {
            return false;
        }
        let path = self.preload_path(sys, path);
        let name = path.rsplit('/').next().unwrap_or("");
        if !self.preload_name_listed(name) {
            return false;
        }
        if path.starts_with("/app/") {
            return matches!((sys, process), (Some(sys), Some(p)) if p.in_flatpak(sys));
        }
        let system =
            ["/usr/lib/", "/usr/lib64/", "/lib/", "/lib64/", "/usr/libexec/"].iter().any(|dir| path.starts_with(dir));
        match sys {
            Some(sys) if system => crate::pkgverify::owned_paths(sys, std::slice::from_ref(&path)).contains(&path),
            _ => false,
        }
    }

    /// Is this a library of the Steam client (its overlay) at the place Steam puts it? It names a
    /// library the whitelist knows and lies in Steam's own folders in a home folder. That alone
    /// excuses nothing: a Steam library is Low only in a process that started from the Steam client
    /// (see `proc_audit`); anywhere else it is judged as any library in a home folder.
    pub fn is_steam_library(&self, sys: Option<&crate::sys::SysRoot>, path: &str) -> bool {
        if !path.starts_with('/') {
            return false;
        }
        let path = self.preload_path(sys, path);
        let name = path.rsplit('/').next().unwrap_or("");
        let steam =
            name.starts_with("gameoverlayrenderer") || name.starts_with("libsteam") || name.starts_with("steamclient");
        steam
            && self.preload_name_listed(name)
            && ["/.steam/", "/.local/share/Steam/", "/.var/app/com.valvesoftware.Steam/"]
                .iter()
                .any(|at| path.contains(at))
            && path.starts_with("/home/")
    }

    pub fn is_temp_path(&self, path: &str) -> bool {
        self.temp_dirs.iter().any(|d| path == d || path.starts_with(&format!("{d}/")))
    }

    pub fn is_shell(&self, name: &str) -> bool {
        self.shell_names.iter().any(|s| s == name)
    }

    /// Is this a script interpreter? The exact name, or the name with a version (python3.13, perl5.40).
    pub fn is_interpreter(&self, name: &str) -> bool {
        self.script_interpreters.iter().any(|s| {
            name == s
                || (name.starts_with(s.as_str()) && name[s.len()..].chars().all(|c| c.is_ascii_digit() || c == '.'))
        })
    }

    /// Apply the whitelist to a finding: `false` when it is hidden. A shown finding is marked with
    /// what changed since it was approved. An approved High or Critical finding that depends on
    /// what a process says about itself is not hidden but listed as Low, since another program
    /// can say the same.
    pub fn judge(&self, f: &mut crate::finding::Finding) -> bool {
        // judge the finding as it is, also when this was done before
        if let Some(was) = f.lowered_from.take() {
            f.severity = was;
        }
        // findings about changes to the whitelist or baseline cannot be hidden by them
        if !can_be_hidden(&f.rule) {
            f.new_since_approval.clear();
            f.approved_as = None;
            return true;
        }
        if self.suppresses(f) {
            return false;
        }
        if self.unapproved(f).is_some_and(|left| left.nothing()) {
            f.new_since_approval.clear();
            f.approved_as = None;
            f.lowered_from = Some(f.severity);
            f.severity = Severity::Low;
        } else {
            self.mark_approval(f);
        }
        true
    }

    /// Is the finding hidden by the whitelist? Turning off a whole rule, or everything with some
    /// text in its evidence, hides it; an approval of the single finding (also by key) never hides
    /// a finding with a subject that cannot be identified.
    pub fn suppresses(&self, f: &crate::finding::Finding) -> bool {
        can_be_hidden(&f.rule) && self.suppresses_any(f)
    }

    fn suppresses_any(&self, f: &crate::finding::Finding) -> bool {
        // turning a rule off hides nothing more severe than the rule is registered for
        self.ignore_rules.iter().any(|r| r == &f.rule) && crate::rules::within(&f.rule, f.severity)
            || f.severity < Severity::Critical && self.evidence_text_matches(f)
            || !f.cannot_be_approved()
                && (self.ignores_by_name(f)
                    || self.unapproved(f).is_some_and(|left| left.nothing())
                        && !(f.severity >= Severity::High && f.rests_on_claim()))
    }

    /// Does a text in `ignore_evidence_containing` occur in the finding's evidence? Such a text hides
    /// findings below Critical only: a word chosen to quiet one program's findings must not also hide
    /// a Critical finding about malware that happens to name it. A Critical finding is hidden by its
    /// rule or by approving it.
    pub fn evidence_text_matches(&self, f: &crate::finding::Finding) -> bool {
        self.ignore_evidence_containing.iter().any(|needle| !needle.is_empty() && f.evidence.contains(needle.as_str()))
    }

    /// Is it hidden by key alone (`ignore_findings`)?
    pub fn ignores_by_name(&self, f: &crate::finding::Finding) -> bool {
        let keys = Config::finding_keys(f);
        self.ignore_findings.iter().any(|k| keys.contains(k))
    }

    /// For a finding that is fully or partly approved: what is left of it. `None` when no approval
    /// covers it. Approvals of the same rule apply; one with the same title belongs to the finding
    /// even when none of its subjects match any more. A finding without subjects is approved by
    /// its title.
    pub fn unapproved(&self, f: &crate::finding::Finding) -> Option<Unapproved> {
        let same_rule: Vec<&Approval> = self.approved_findings.iter().filter(|a| a.rule == f.rule).collect();
        let covers = |a: &Approval| a.severity.is_none_or(|approved| approved >= f.severity);
        if f.subjects.is_empty() {
            let named: Vec<&&Approval> =
                same_rule.iter().filter(|a| a.title == f.title && a.subjects.is_empty()).collect();
            if named.is_empty() {
                return None;
            }
            let approved_as =
                if named.iter().any(|a| covers(a)) { None } else { named.iter().filter_map(|a| a.severity).max() };
            return Some(Unapproved { new: Vec::new(), approved_as });
        }
        let mut left = Unapproved::default();
        for subject in &f.subjects {
            let mark = approval_mark(subject);
            let held: Vec<&&Approval> =
                same_rule.iter().filter(|a| a.subjects.iter().any(|s| s == subject || *s == mark)).collect();
            // a subject that cannot be identified is never approved, whatever the whitelist says
            if held.is_empty() || crate::finding::is_unidentified(subject) {
                left.new.push(subject.clone());
            } else if !held.iter().any(|a| covers(a)) {
                left.approved_as = left.approved_as.max(held.iter().filter_map(|a| a.severity).max());
            }
        }
        (left.new.len() < f.subjects.len() || same_rule.iter().any(|a| a.title == f.title)).then_some(left)
    }

    /// Is it hidden by approvals of which at least one has no severity?
    pub fn approved_without_severity(&self, f: &crate::finding::Finding) -> bool {
        let unsaid = || self.approved_findings.iter().filter(|a| a.rule == f.rule && a.severity.is_none());
        self.unapproved(f).is_some_and(|left| left.nothing())
            && if f.subjects.is_empty() {
                unsaid().any(|a| a.title == f.title)
            } else {
                f.subjects
                    .iter()
                    .any(|s| unsaid().any(|a| a.subjects.iter().any(|held| held == s || *held == approval_mark(s))))
            }
    }

    /// Mark a shown finding with what changed since it was approved.
    pub fn mark_approval(&self, f: &mut crate::finding::Finding) {
        let left = self.unapproved(f).unwrap_or_default();
        (f.new_since_approval, f.approved_as) = (left.new, left.approved_as);
    }

    /// Show every finding of a rule again (remove it from `ignore_rules`). False when it was not
    /// hidden.
    pub fn show_rule_again(&mut self, rule: &str) -> bool {
        let before = self.ignore_rules.len();
        self.ignore_rules.retain(|r| r != rule);
        self.ignore_rules.len() != before
    }

    /// Remove one approval, by its index in `approved_findings`.
    pub fn remove_approval(&mut self, index: usize) -> Option<Approval> {
        (index < self.approved_findings.len()).then(|| self.approved_findings.remove(index))
    }

    /// Show a finding hidden by key ("RULE|title") again.
    pub fn show_finding_again(&mut self, key: &str) -> bool {
        let before = self.ignore_findings.len();
        self.ignore_findings.retain(|k| k != key);
        self.ignore_findings.len() != before
    }

    /// The programs whose listening ports the user trusted: those not trusted by default.
    pub fn trusted_by_you(&self) -> Vec<String> {
        let default = Config::default().allowed_listen_processes;
        self.allowed_listen_processes.iter().filter(|p| !default.contains(p)).cloned().collect()
    }

    /// Stop trusting a program's listening ports that the user trusted. A program trusted by
    /// default stays trusted.
    pub fn untrust_process(&mut self, name: &str) -> bool {
        if !self.trusted_by_you().iter().any(|p| p == name) {
            return false;
        }
        self.allowed_listen_processes.retain(|p| p != name);
        true
    }

    /// Show everything the user hid again: rules, single findings, approvals and trusted programs.
    /// The defaults stay.
    pub fn show_everything_again(&mut self) {
        self.ignore_rules.clear();
        self.ignore_findings.clear();
        self.approved_findings.clear();
        for name in self.trusted_by_you() {
            self.untrust_process(&name);
        }
    }

    /// Approve a finding as it is now: its subjects and its severity. It is shown again when it
    /// gains a subject or becomes more severe.
    pub fn approve(&mut self, f: &crate::finding::Finding) {
        if f.cannot_be_approved() || !can_be_hidden(&f.rule) {
            return;
        }
        // an entry by key would keep hiding whatever the finding contains later
        let keys = Config::finding_keys(f);
        self.ignore_findings.retain(|k| !keys.contains(k));
        let marks: Vec<String> = f.subjects.iter().map(|s| approval_mark(s)).collect();
        // approvals this one replaces: the same subjects, approved at no higher severity
        self.approved_findings.retain_mut(|a| {
            let replaced = a.rule == f.rule && a.severity.is_none_or(|s| s < f.severity);
            if !replaced {
                return true;
            }
            if f.subjects.is_empty() {
                return !(a.title == f.title && a.subjects.is_empty());
            }
            let had = !a.subjects.is_empty();
            a.subjects.retain(|s| !marks.contains(s) && !f.subjects.contains(s));
            !had || !a.subjects.is_empty()
        });
        let at = self
            .approved_findings
            .iter()
            .position(|a| {
                a.rule == f.rule
                    && a.title == f.title
                    && a.severity == Some(f.severity)
                    && a.subjects.is_empty() == f.subjects.is_empty()
            })
            .unwrap_or_else(|| {
                self.approved_findings.push(Approval {
                    rule: f.rule.clone(),
                    title: f.title.clone(),
                    severity: Some(f.severity),
                    subjects: Vec::new(),
                });
                self.approved_findings.len() - 1
            });
        let entry = &mut self.approved_findings[at];
        // previously approved subjects stay approved, in case they come back
        entry.subjects.extend(marks);
        entry.subjects.sort();
        entry.subjects.dedup();
    }
}

/// Simple glob: '*' matches any characters except '/'.
pub fn glob_match(pattern: &str, text: &str) -> bool {
    fn rec(p: &[u8], t: &[u8]) -> bool {
        match p.first() {
            None => t.is_empty(),
            Some(b'*') => (0..=t.len()).take_while(|i| *i == 0 || t[i - 1] != b'/').any(|i| rec(&p[1..], &t[i..])),
            Some(c) => t.first() == Some(c) && rec(&p[1..], &t[1..]),
        }
    }
    rec(pattern.as_bytes(), text.as_bytes())
}

/// The system-wide whitelist, also used by the nightly timer.
pub const SYSTEM_WHITELIST: &str = "/etc/scanner/whitelist.toml";

/// The personal whitelist: `~/.config/scanner/whitelist.toml` of the user who started the program
/// (also through sudo, found via `SUDO_USER`).
pub fn user_whitelist_path() -> Option<std::path::PathBuf> {
    let home = std::env::var("SUDO_USER")
        .ok()
        .and_then(|u| {
            crate::procinfo::read_accounts(&crate::sys::SysRoot::live())
                .into_iter()
                .find(|a| a.name == u)
                .map(|a| a.home)
        })
        .or_else(|| std::env::var("HOME").ok())?;
    Some(std::path::Path::new(&home).join(".config/scanner/whitelist.toml"))
}

/// Why someone other than root can change a whitelist file. Root must not use such a file: it
/// decides which findings are hidden.
pub fn untrusted(path: &Path) -> Option<String> {
    let full = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let why = crate::trust::follow(&full).err()?;
    let advice = if full == Path::new(SYSTEM_WHITELIST) {
        format!("Check what it says, then give it back to root: sudo chown root:root {SYSTEM_WHITELIST} && sudo chmod 0644 {SYSTEM_WHITELIST}")
    } else {
        format!(
            "To use it as root, check what it says, then install it: sudo install -m 0644 {} {SYSTEM_WHITELIST}",
            crate::modules::common::shq(&full.display().to_string())
        )
    };
    Some(format!(
        "The whitelist {} was not used, because {why} and another program could use it to hide findings. {advice}",
        full.display()
    ))
}

/// Why this process must not use a whitelist. Who can change it only matters when running as root.
pub fn distrust(path: &Path) -> Option<String> {
    if crate::sys::is_root() {
        untrusted(path)
    } else {
        None
    }
}

/// Load a whitelist for a scan; as root, only one that nobody but root can change.
pub fn load_whitelist(path: &Path) -> Result<Config, ScanError> {
    load_whitelist_checked(path).map(|(cfg, _)| cfg)
}

/// [`load_whitelist`], with the warnings about the file (see [`Config::load_checked`]).
pub fn load_whitelist_checked(path: &Path) -> Result<(Config, Vec<String>), ScanError> {
    match distrust(path) {
        Some(why) => Err(ScanError::Config(why)),
        None => Config::load_checked(path),
    }
}

/// The whitelist to use when none is given: the system one, otherwise the personal one.
pub fn default_whitelist_path() -> Option<std::path::PathBuf> {
    let sys = std::path::PathBuf::from(SYSTEM_WHITELIST);
    if sys.exists() {
        return Some(sys);
    }
    // checked without touching a file system the user mounted over their folder
    user_whitelist_path().filter(|p| crate::sys::SysRoot::live().exists(p))
}
