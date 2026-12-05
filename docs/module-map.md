# How the modules fit together, and where their limits are

This note is for whoever changes or reviews the checks. [CHECKS.md](CHECKS.md) says what each
rule reports; this says what the modules depend on, what they need, how sure their findings are,
and what they are known to get wrong or miss.

## The ten modules and the code they use

`src/scan.rs` runs the modules one after another, each under `catch_unwind`: a module that stops
with an internal error is reported as `failed` (see `module_status` in the report) and the others
still run. They share one `ScanCtx` (the root, the whitelist, the processes read once at the
start, the accounts) and write into one `Collector` (findings, notes, and the `Inventory` that
becomes the baseline).

| Module | Entry | Uses (besides `common`) |
|---|---|---|
| `net_proc` | `net_proc/` | `netwatch`, `netlocal`, `net_group`, `tunnels`, `sandboxes`, `correlate` |
| `proc_audit` | `proc_audit.rs` | `procrights`, `procwatch`, `wallet`, `secrets`, `sandboxes`, `persistence`, `correlate` |
| `fs_perms` | `fs_perms.rs` | `filemarks`, `debianfs`, `homefiles`, `browsers`, `secrets`, `persistence` |
| `persistence` | `persistence.rs` and `persistence/*` | `homeindex`, `pkgverify` |
| `desktop_session` | `desktop_session/*` | `persistence`, `procinfo` |
| `updates` | `updates.rs` | `persistence` (apt sources) |
| `auth_logs` | `auth_logs.rs` | `journal`, `netwatch` |
| `kernel` | `kernel.rs` | `kernelstate`, `hardware` |
| `services` | `services.rs` | – |
| `integrity` | `integrity.rs` | `bootchain` |

`correlate` (`correlate/`, with what starts programs of no package in `starts.rs`) runs inside
`net_proc` and `proc_audit` and again after all modules
(`correlate::fold`), linking findings about one program. `src/baseline/compare.rs` compares the
`Inventory` with a baseline after the modules have run. Everything reads files through
`SysRoot` (`src/sys.rs`), which confines paths to the root, never asks a user's FUSE file system
anything, and refuses to read a file for a user who could not read it.

## What needs root, and what works on another root

| Module | Without root | With `--root /mnt/disk` |
|---|---|---|
| `net_proc` | only the user's own processes and their sockets | nothing: there are no running processes on a disk |
| `proc_audit` | only the user's own processes | nothing, as above |
| `fs_perms` | other users' private folders are skipped | works |
| `persistence` | other users' crontabs (`/var/spool/cron`), `/root` and private homes are skipped | works; `systemctl` is not asked |
| `desktop_session` | other users' sessions are not seen | files only; no running session |
| `updates` | works | not run (asks `apt-get`) |
| `auth_logs` | needs the `adm` group or root for the journal and `auth.log` | reads the disk's log files; not the journal |
| `kernel` | many `/proc` and `/sys` files and `bpftool` need root | only boot files and configuration on the disk |
| `services` | other users' web roots may be unreadable | works |
| `integrity` | journal verification needs root | log files only; no clock or journal |

External programs the modules ask (only on the running system, from the system folders, with a
time limit): `ss`, `ps`, `ip`, `nft`, `wg`, `systemctl`, `journalctl`, `timedatectl`, `apt-get`,
`lsinitramfs`, `bpftool`, `busctl`, `dbus-monitor`, `pw-dump`, `setpriv`. One that is missing
or times out leaves a note, and the module's outcome is `limited`.

## How sure a finding is

Rules rest on one of three kinds of evidence. A finding's level reflects this: verifiable facts
can be Critical on their own; heuristics are at most High unless several signs agree
(`correlation`).

* **Verifiable facts** – the kernel or a package database says so, and the scanner checks it:
  a file's checksum against dpkg's (`FS-PACKAGE-CHANGED`, `FS-SYSTEM-CHANGED`, `BASE-*` with verified upgrades), owner, mode,
  capabilities, access lists and SUID bits (`FS-*`), a socket held by a process
  (`NET-LISTEN-*`), a new SSH key or SUID file since the baseline (`BASE-SSH-KEY-NEW`,
  `BASE-SUID-NEW`), a running program whose file is deleted, a kernel module with no file,
  whitelist and baseline changes (`CFG-*`).
* **Facts that something else could forge** – true as read, but a program or user could have
  written them: a process's name and command line (`NET-ARGV0-MASK`, impostor checks), file
  times (`FS-TIMESTAMP`), log lines (`AUTH-*`, `INT-LOG-*`), a package's file list without a
  checksum. The scanner says which, and never lets them earn an exception (see "Which program
  is it?" in CHECKS.md).
* **Heuristics** – patterns that usually mean trouble: commands in cron lines, shell histories and
  scripts matched against known misuse (`PERS-CRON-CMD`, `PERS-HISTORY`, `analyze_command`), Python
  startup files scanned for code, miners recognised by name or CPU use, "a program in the
  download folder that calls out" (`CORR-DOWNLOAD-CALLS-OUT`), UPX packing. Python and shell
  code is matched as text, not parsed: a command spelled differently (variables, base64 decoded
  at run time) is not recognised, and a harmless line that names such a command can be reported.

## Known false alarms

Each is handled by an exception in `src/exceptions.rs` (one place, each with its reason) or by a
test in `tests/` that keeps it quiet; the offline lab's false-alarm test
(`as-scanlab.sh clean`, and `clean --desktop all`) runs ordinary programs on clean machines.

* Programs users install in their home folder (development servers, self-updating apps, Firefox
  from Mozilla's archive, AppImages, Steam and its runtime) – listed quietly, not High.
* Graphics drivers that run code from a memory file (`/memfd:/.glXXXXXX`) in browsers and the
  desktop – accepted only for installed programs that load the GL driver.
* The user's own crontab, scripts and Python environments – worth a look and no more.
* Packages from vendors' own sources (Google Chrome, VS Code), whose daily scripts install
  signing keys – their key text is not a suspicious command.
* Left after upgrades: configuration files apt changed, old kernels, programs still running from
  a replaced file.

Still expected: a hand-installed program that listens on the network (`NET-LISTEN-UNKNOWN`
until trusted), a SUID bit set by hand, and the first scan of a desktop without a baseline,
which lists much that a baseline later explains.

## Known ways around the checks

* **A kernel rootkit** can lie to every program; scan the disk from trusted boot media with
  `--root`.
* **Before the baseline:** whatever was already there when the baseline was made looks normal.
* **Between scans:** a program that runs and ends between two scans, or reads a password file and
  closes it, leaves at most files behind.
* **What is skipped:** users' FUSE file systems, the folders and caches named in CHECKS.md ("What
  it cannot see"), files beyond the read limits (noted), and anything the whitelist hides. A
  `fs_exclude_paths` or `allowed_*` entry is trusted as written.
* **Text matching:** obfuscated commands (see "Heuristics" above).
* **Malware running as the user** can change what the window sends to the helper (with
  `kernel.yama.ptrace_scope = 0`); the nightly `CFG-WHITELIST-CHANGED` report and
  `KERN-PTRACE-SCOPE` are the answer (see privilege-separation.md).

## Settings that weaken detection

Every whitelist entry hides or quiets something; these do so most broadly, so the nightly scan
reports any change to the system whitelist (`CFG-WHITELIST-CHANGED`):

* `ignore_rules`, `ignore_findings`, `approved_findings` without a severity, and
  `ignore_evidence_containing` (which never hides a Critical finding);
* `allowed_listen_processes`, `allowed_listen_ports`, `allowed_suid`, `allowed_capability_files`,
  `allowed_ld_preload`, `allowed_argv0_mismatch`, `allowed_systemd_units`, `allowed_cron_files`,
  `allowed_ssh_key_comments`, `allowed_out_of_tree_modules`, `trusted_apt_hosts`,
  `trusted_resolvers`;
* `fs_exclude_paths`, `cpu_heavy_programs`, `tunnel_programs`, `remote_desktop_programs`;
* `log_days` and `external_tool_timeout_secs` (how far back and how long the scanner looks).

## The whitelist's format over versions

The whitelist has no version number of its own. Fields added later have defaults, so an older
file loads unchanged. A field the scanner does not know is ignored, so a whitelist written for a
newer version still loads; the price is that a misspelt field name silently does nothing. New default entries are offered once per file, recorded in
`whitelist.defaults.json`: an entry the user removed is never added again, and a record that is
damaged or that others can change adds nothing (see `config_update.rs`). `add_new_defaults =
false` stops it. The baseline has `format_version`; a newer one than the scanner knows is
refused.
