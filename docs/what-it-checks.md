# What scanner checks

The modules, what each one looks for, when the report says the computer is probably compromised, and the two forms of the program. Back to the [README](../README.md).

`scanner` looks for signs of intrusion, backdoors and persistence mechanisms on Debian 13. It is
**strictly read-only**. It reads `/proc`, `/etc`, systemd files and the file system, but never
changes, stops or removes anything. The only files it writes are reports and baselines you ask
for (`--output`, `--baseline-save`, the export buttons).

## What it checks

| Module | Looks for |
|--------|-----------|
| `net_proc` | Reverse/bind shells, unknown listening ports (mapped to PID, UID and command line), unusual outgoing connections, direct DNS, resolvers and `/etc/hosts`, ARP/routing anomalies, sniffing (promiscuous cards and raw packet sockets), raw sockets that send packets of a program's own making, port forwarding, undeclared tunnels, tunnel tools and reverse SSH, hidden processes, disguised process names, Bluetooth, shared folders, DNS settings and VPN leaks, local-only services open to the network, LLMNR, separate routing tables, whether a firewall (nftables or iptables-legacy) refuses incoming connections and which addresses it lets in |
| `kernel` | Hidden, rootkit or out-of-tree modules, dangerous kernel settings (`core_pattern`, `modprobe`), modprobe commands, eBPF programs, taint marks, Secure Boot, lockdown and UEFI boot entries, AppArmor and SELinux, USB devices that are both keyboard and drive, Thunderbolt devices |
| `services` | Web shells in web folders, container socket and Docker API exposure, privileged containers, rootless sockets and the Podman API |
| `integrity` | Cleared or silenced logs, damaged login records, journal verification, clock and time jumps, kernel start options, GRUB scripts, the kernel file against its package, disk errors, shim and GRUB on the EFI partition |
| `proc_audit` | Programs running from `/tmp`, `/dev/shm`, deleted from disk or from memory, `LD_PRELOAD`, `LD_LIBRARY_PATH`, long-running high CPU use (miners), traced processes, mounts that hide or replace files, shells and download tools started by browsers or document viewers, other programs holding saved passwords, cookies or wallets open, environment variables that load code, who asks the password wallet (listens briefly), SSH agent sockets, tokens in environments, io_uring and unexplained namespaces, libraries loaded into key programs, who answers as the wallet and desktop portal, root-like capabilities, proxy variables |
| `fs_perms` | SUID/SGID files, file capabilities, locked (immutable) files, programs in temporary folders, replaced system programs and PAM modules, dangerous permissions, downloads and hidden programs in home folders, new programs there since the baseline, browser add-ons, settings and helper programs (native messaging), private keys, logins and `.env` files that others can read, rewritten programs and backdated files, the merged /usr links and diversions |
| `persistence` | systemd units and timers (system and user), cron, `at`, udev rules, `rc.local`, `ld.so.preload`/`ld.so.conf`, SSH keys (all home folders) and `sshd_config`, TLS keys and added CAs, PAM, shell files, accounts, groups and sudoers, apt software sources and hooks, shell command histories, network and sleep scripts, polkit rules, systemd generators and drop-ins, binfmt_misc, git hooks, dpkg/pip/npm settings, environment files that load code, the boot image (initramfs), kernel hooks and unified kernel images, Podman Quadlets, GnuPG helpers and PKCS#11 libraries, apt settings and signing keys, Python startup files, login and rotation scripts, proxies, files of no package in system folders (also units and programs among the packages' own, and files that only a package's list claims), units switched on and files in `/usr/local` that are new since the baseline, local packages, editor plugins (Vim, Neovim, VS Code, JetBrains) and project tasks that run when a folder is opened |
| `desktop_session` | Autostart, session and login-screen scripts, session D-Bus services and portals, settings of KDE Plasma, GNOME, Cinnamon, MATE, Xfce, LXQt and window managers, file managers' menu actions, scripts and Python extensions, shell extensions, screen locks, programs reading the keyboard, remote desktop programs, Flatpak, Snap and AppImage, Wayland or X11 (and what X11 means), automatic login and sessions, open X servers, typing tools, menu entries, PipeWire, recording, camera and microphone, portal permissions, programs that open links and files. Findings are labelled `[xdg]`, `[kde]`, `[gnome]` …; on servers without a desktop only keyboard readers, remote desktop programs and users' autostart entries |
| `updates` | Pending security updates, other updates, reboot needed, old package lists, missing security source, processor microcode and firmware updates |
| `auth_logs` | Failed logins in the journal (only lines from the programs that write them) / `auth.log`: SSH guessing, unknown users, a success after many failures, logins from the internet, wrong sudo/su/desktop passwords, pkexec and polkit approvals, forged-looking lines |
| external tools | `debsums` and `lynis` (if installed) |

When root runs a program of no package from a place users can write to and it talks to the
internet (what Mirai looks like, which starts nothing by itself), or when a program of no
package starts by itself, is on the network and has one more sign (it deleted itself, it is tied
to a program that did or that runs from a temporary or download folder, a package's list claims
it with no checksum for it, or, run by root, it poses as part of the system or came with a file
everyone may write to), or when a program on the network pretends to be another one, has wiped
its name and command line, calls itself a program of the system while it runs from a place
users can write to, has copied itself to a hidden file in a home or temporary folder, or has
removed its own file after it started, or was dropped and started by one that did, the report
says **this computer is probably compromised**, in one Critical finding. High and
Critical findings about programs give their SHA-256, also for deleted ones, to look up on
VirusTotal or MalwareBazaar. The findings that Critical one builds on are listed under it,
folded, instead of once more among the others.

None of this needs a baseline: whatever starts a compiled program that no package installed (a
cron job, unit, autostart entry or login script) is High on the very first scan.

Every rule is listed in [docs/CHECKS.md](CHECKS.md). What changed between versions is in
[CHANGELOG.md](../CHANGELOG.md).

The same code comes in two forms:

| Form | Build | Use |
|------|-------|-----|
| Window + CLI | `cargo build --release` | Opens a window when a screen is available, otherwise terminal mode |
| Static CLI binary | `scripts/build-static.sh` | A single file without dependencies for servers and the systemd timer |
