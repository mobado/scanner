# Architecture

How the source is laid out and how a scan runs. Back to the [README](../README.md).

## Architecture

```
src/
├── lib.rs              the library (all detection)
├── main.rs             CLI with clap (+ the window with the "gui" feature)
├── gui/                the window (eframe/egui): mod.rs (state and frame), scan.rs (background scans),
│                       findings.rs, changes.rs (whitelist changes through the helper), views.rs,
│                       theme.rs; the window never runs as root
├── offscreen.rs        draws the window's picture without a screen (--screenshot when locked)
├── elevate.rs          a terminal scan (--cli) asks sudo, in the terminal, and restarts as root; the window
│                       asks the helper instead
├── finding.rs          Finding { severity, module, rule, title, evidence, description, verify }
├── display.rs          control and direction characters written out before anything is shown
├── error.rs            ScanError (thiserror); anyhow is only used in main
├── config/             whitelist in TOML/JSON: mod.rs (the settings and what changed), defaults.rs (Debian 13's
│                       defaults), approvals.rs (what the whitelist hides), load.rs (where it is, whether it can be trusted)
├── config_check.rs     mistakes in the whitelist (entries that match nothing)
├── config_update.rs    new defaults added to an existing whitelist, its record and backup
├── exceptions.rs       the built-in allowances, in one place
├── redact.rs           secret values are hidden before anything goes into a report
├── cgroup.rs           which service this process runs in (the helper's sandbox)
├── getent.rs           asks who is in a group, for trust.rs
├── clock.rs            dates and times in the machine's time zone
├── sys/                all file access goes through a selectable root (/ or a test directory); access.rs
│                       decides who may use a file (access lists, owner, mode)
│   ├── mounttable.rs   the one reader of /proc/mounts, which decodes it
│   ├── dpkg_index.rs   dpkg's records read once per scan
│   └── walk.rs         folder walks that ask before they open
├── procinfo.rs         reads /proc/<pid>/{stat,status,cmdline,exe,fd,environ}
├── scanctx.rs          what a check is given to run (the system, the settings, the processes)
├── claims.rs           a process's subject, what it was told to run, and code that is not its own
├── notes.rs            the trait the lower layers write notes, gaps and findings to
├── cutshort.rs         searches that stopped at their limit, kept for the running scan
├── deadline.rs         the running module's time limit, asked by every long loop
├── names.rs            names and paths several layers share (module names, status words, files)
├── baseline_terms.rs   rule ids and protecting units and packages that the baseline and pkgverify share
├── apt_history.rs      what apt and aptitude did and when (their logs)
├── content.rs          what a file holds, read once, with the reason when it could not be
├── mounts.rs           are a process's paths the files they name? (mount namespaces, Flatpak)
├── reading.rs          what was read in part, or not read for a person, said in the report
├── perms.rs            what a file mode says (executable, others can write, sticky...), asked in one place
├── mapped.rs           where a process's code comes from (`/proc/<pid>/maps`), well-known libraries
├── nightly.rs          the nightly run's mark, summary and notification; old reports
├── offspring.rs        finds and stops everything a tool started
├── modules/
│   ├── net_proc/       /proc/net/{tcp,tcp6,udp,udp6} ↔ socket inodes ↔ PID/UID/command line,
│   │                   reverse/bind shells (mod.rs); socket tables (sockets.rs); ss, ps and
│   │                   scheduler comparisons (hidden.rs); disguised names (masquerade.rs)
│   ├── proc_audit.rs   run paths in /tmp,/var/tmp,/dev/shm,/run, "(deleted)", memfd, LD_PRELOAD
│   ├── fs_perms.rs    SUID/SGID (0o4000/0o2000) on local file systems (by the covering mount, so btrfs subvolumes are walked), dangerous permissions
│   ├── filemarks.rs   capabilities, immutable files, programs in temp folders, system program checksums
│   ├── homefiles.rs   download folder, ~/.local/bin, hidden programs in home folders
│   ├── browsers.rs    Firefox and Chromium-family add-ons, settings, launchers, policies
│   ├── procwatch.rs   traced processes, mounts that hide or replace files
│   ├── tunnels.rs     tunnel interfaces, WireGuard peers, tunnel tools, reverse SSH
│   ├── kernelstate.rs  eBPF, taint marks, Secure Boot, lockdown, UEFI boot entries, AppArmor
│   ├── netlocal.rs    Bluetooth, shared folders, DNS settings, DNS around a VPN
│   ├── secrets.rs     open password stores, readable keys, environment variables
│   ├── sandboxes.rs   io_uring, posing programs, namespaces no known sandbox explains
│   ├── wallet.rs      listens for programs asking the password wallet
│   ├── hardware.rs    USB keyboard-and-drive devices, Thunderbolt
│   ├── bootchain.rs   kernel start options, GRUB scripts, kernel file, disk errors
│   ├── debianfs.rs    merged /usr links, diversions
│   ├── firewall.rs    whether incoming connections are refused, odd allow rules
│   ├── journal.rs     login messages in the journal, only from the programs that write them
│   ├── procrights.rs   root-like capabilities of running programs
│   ├── desktop_session/    the desktop module (labels, server detection)
│   │   ├── xdg.rs      autostart, session and login-screen scripts
│   │   ├── environments.rs  D-Bus services, portals, KDE, GNOME, XFCE and window managers
│   │   ├── gvdb.rs     reader for GNOME's dconf settings database
│   │   ├── input.rs    keyboard readers, Wayland or X11
│   │   ├── session.rs  automatic login, sessions, open X servers, typing tools
│   │   └── media.rs    PipeWire, recording, camera and microphone, portal permissions
│   ├── auth_logs.rs   logins, sudo and su from the journal or auth.log
│   ├── kernel.rs      kernel modules, sysctl settings, FUSE
│   ├── netwatch.rs    routes, NAT redirects, connections that change
│   ├── services.rs    what runs as a service, and as whom
│   ├── integrity.rs   the scan's own state: unfinished runs, searches that stopped
│   ├── homeindex.rs   which home folders there are (shared by the modules)
│   ├── desktop_file.rs reading .desktop files
│   ├── persistence.rs  systemd units and timers, cron, at, rc.local, ld.so.preload
│   │   ├── systemd.rs  systemd units read as systemd reads them, and what they start
│   │   ├── cron.rs     cron, anacron, at, rc.local
│   │   ├── ldso.rs     ld.so.conf, the library cache, ld.so.preload
│   │   ├── keys.rs     GnuPG programs, PKCS#11 libraries
│   │   ├── python.rs   .pth, sitecustomize, usercustomize
│   │   ├── startup.rs  login and rotation scripts, proxies, files of no package
│   │   ├── editors.rs  Vim, Neovim and VS Code plugins
│   │   ├── packages.rs packages no software source offers
│   │   ├── ssh.rs      sshd_config (with Include) and authorized_keys
│   │   ├── system.rs   PAM, shell files, UID 0, shared IDs, sudo NOPASSWD
│   │   ├── rules.rs    network and sleep scripts, polkit rules
│   │   ├── hooks.rs    systemd generators/drop-ins, binfmt, git and installer hooks, initramfs
│   │   ├── apt.rs      software sources (.list and .sources) and apt hooks
│   │   └── history.rs  suspicious commands in shell histories
│   └── common.rs      assessment of command lines (base64, /dev/tcp, curl|sh, nc -e …)
├── external_tools.rs   debsums -c and lynis; tools only from system folders, with a timeout
├── trust.rs            only root may be able to change sudo, what runs as root and its whitelist
├── verify.rs           the check-it-yourself commands: built from parts, every value from the system quoted as one word
├── helper/             the root helper the window starts with pkexec: one checked request, one reply
│                       requests and changes in mod.rs, then sandbox.rs, serve.rs and window.rs
├── whitelist_file.rs   the system whitelist as a file: the lock of changes, a change of it, saving it whole
├── night.rs            the nightly run's watch over the whitelist and the baseline, in its order
├── saving.rs           root writes only where root alone can; elsewhere as the person
├── baseline/           baseline in JSON: reading, checking and saving it (mod.rs), and the
│                       comparison with a scan (compare.rs; new SUID/SGID files = Critical)
├── autobaseline.rs     the automatic baseline: save, complete, take in verified upgrades
├── pkgverify.rs        was a changed file changed by apt? (dpkg checksums + dpkg.log)
├── second_look.rs      runs Lynis' failed package check again
├── context.rs          Info level, user level, who and which package behind a finding
├── programs.rs         SHA-256, compiled program or script, packed with UPX
├── report.rs           sorted final report (Critical first), verdict, JSON and readable text
├── html.rs             self-contained HTML report
├── scan.rs             orchestration (run_scan, run_scan_auto); scan/worker.rs runs each module
│                       in a process of its own (the scanner started again with --module-worker)
└── sandbox.rs          safe self-test in a temporary directory
tests/                  one file per subject, each named for what it checks; they use made-up /proc and systemd files in
                        temporary folders (tempfile). They are modules of one test program, tests/checks/
                        (`ls tests/checks`; integration_test.rs is the first and general one); the few that
                        change or count what the whole process shares (current folder, environment, allocator)
                        are programs of their own in tests/. tests/checks/function_size_checks.rs holds every
                        function in src to 130 lines
packaging/              systemd service + timer, example whitelist, deb/ (control files, man page,
                        icon), builder/ (the image the .deb is built in)
scripts/                static build, .deb build, publish to GitHub, tests (reproducible build,
                        disposable VM, ...)
docs/CHECKS.md         every rule and what it means
docs/module-map.md     how the modules depend on each other, what needs root or the running
                        system, how sure each kind of rule is, known false alarms and bypasses
.github/workflows/     CI: build, tests, static binary, reproducible .deb and releases
```

The module list above also has `modules/net_group.rs` (groups per-port findings) and
`modules/updates.rs` (apt simulation, reboot needed).

No code uses `.unwrap()`: missing `/proc` files, processes that disappear mid-scan
and unreadable files become notes in the report, never a crash.

Each module runs in a process of its own (`src/scan/worker.rs`): the scanner starts itself again for it,
hands it the processes read at the start, the accounts, the whitelist and the time left, and takes
back its findings, notes and inventory. A module may use 4 GiB of memory (`RLIMIT_DATA`), its time
limit and the minute of grace after it (then it and what it started are stopped), and may send back
256 MiB; it writes no core file. A module whose process ends without a result is missing from the
report, which says that it is incomplete and which module is missing; the other modules' findings
are kept, and no automatic baseline is saved or updated from such a scan. Hidden secrets, linked
findings and everything else are made after the modules, in the scanner's own process, as before.
The library (and so the tests) runs the modules in its own process unless `ScanOptions::module_program`
names the program; `main` sets it for every scan of the program. `tests/module_process_checks.rs`
checks that a scan gives the same report both ways, and what happens to a module that crashes, runs
out of memory, sends back too much or never ends.
