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
`SysRoot` (`src/sys/`), which confines paths to the root, never asks a user's FUSE file system
anything, and refuses to read a file for a user who could not read it.

## Layers

Dependencies point one way, from the detection modules down to the core, never back:

1. **The window and the command line** (`src/gui/`, `src/main.rs`) start scans and show reports.
2. **The scan** (`src/scan.rs`, `src/report.rs`, `src/baseline/`, `src/autobaseline.rs`, `src/nightly.rs`,
   `src/helper/`, `src/night.rs`) runs the modules and turns what they found into a report.
3. **The detection modules** (`src/modules/`) each look at one part of the system and write findings
   and inventory into a `Collector`. They may use the layers below, and a few of each other as the
   table above shows.
4. **The core** that every module reads the system through and judges it with: `sys` (files, confined
   to the root, never asking a user's FUSE file system), `walk`, `procinfo` (processes), `mapped`
   (what a process has mapped), `pkgverify` (dpkg's records), `trust` (what only root may change),
   `perms` (what a file mode says), `display` and `verify` (text), `rules` (the registry of rule
   ids and levels) and `exceptions` (the built-in allowances, and where a program comes from: `program_origin`). Also in the core, so that no
   core file has to name a module: `scanctx` (what a check is given to run), `notes` (the `Notes`
   trait that tools and package comparisons write notes, gaps and findings to; `Collector`
   implements it), `cutshort` (searches that stopped at their limit), `apt_history` (what apt and
   aptitude did and when), `dpkg_index` (dpkg's records, with the parser of its diversions),
   `external_tools`, `mounttable`, `content`, `programs`, `offspring` and `second_look`.

`tests/checks/layers_checks.rs` keeps the lowest of these (`sys`, `walk`, `trust`, `perms`, `mapped`,
`display`, `verify`, `saving`, `clock`, `error`, `exceptions`, `config_update`, `rules`) and the core
files listed above them (`CORE` in the test: `procinfo`, `external_tools`, `pkgverify`, `dpkg_index`,
`apt_history`...) from naming
`crate::modules`, `crate::scan`, `crate::report` or `crate::gui`, and keeps permission masks out of the
modules: a mode is asked about through `src/perms.rs` (`executable`, `others_write`,
`group_or_others_write`, `sticky`, `octal`...), so every check means the same by it.

The same test looks for cycles between all top modules of `src` (`config`, `modules`, `scan`,
`report`...): there is none, except the ones `ALLOWED_CYCLES` in the test names with a reason
(`config` and `config_update`, which are one thing in two files). Names that several layers share
(module names, status words, the automatic baseline's path, root's alarm program) are in
`src/names.rs`, and the rule ids and protecting units and packages that the baseline and
`pkgverify` share in `src/baseline_terms.rs`, so that the core never names what is built on it.

Text helpers (`clip`, `shq`) and the access-list reader live in the core; `modules::common` and
`modules::persistence::python` re-export them under their old names.

## `Inventory` and the baseline

`Inventory` (`src/modules/mod.rs`) is what a scan keeps besides findings: the data a baseline
compares with and the window shows. It is a flat list of fields on purpose, since the report's JSON
and the baseline file are built from the same names, and a regrouping would change both formats.
Rules for it:

* The fields, and the code that fills them (read from the code, kept in step by hand):

  | Field | Filled by |
  |---|---|
  | `connections`, `process_count` | `net_proc` (with `netwatch`), `proc_audit` |
  | `suid`, `home_programs`, `fs_files_scanned` | `fs_perms` (`homefiles` for `home_programs`) |
  | `persistence_files`, `record_reasons`, `units`, `accounts`, `enabled_units` | `persistence` |
  | `ssh_keys`, `editor_plugins`, `local_programs` | `persistence/ssh`, `persistence/editors`, `persistence/startup` |
  | `local_packages`, `installed_packages`, `package_sums` | `persistence/packages` |
  | `desktop`, `shell_addons` | `desktop_session` (`addons`) |
  | `addons` | `browsers` |
  | `bluetooth` | `netlocal` |
  | `firewall_rules` | `firewall` |
  | `peripherals` | `hardware` |
  | `boot` | `bootchain`, `firewall`, `kernelstate` (each its own keys) |
  | `left_alone` | `scan::run_module`, from the read log: FUSE file systems that were not read, whose contents the comparison does not report as gone |

* A new field needs a reason: it is compared with a baseline (then `Baseline` gets it too, as an
  `Option` with a default, so older baselines still load), or the window shows it. Data only one
  module needs stays in that module.
* A field is `None`, not empty, when its module did not run or could not read it, so that "not
  looked at" is never taken as "nothing there".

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
  startup files, miners recognised by name or CPU use, "a program in the download folder that calls
  out" (`CORR-DOWNLOAD-CALLS-OUT`), UPX packing. Shell commands are matched as text: a command
  spelled differently (variables, decoded at run time) is not recognised, and a harmless line that
  names such a command can be reported. Python startup code is read with a lexer
  (`persistence/pycode.rs`), so a word in a comment or a string is not code, and `exec` of decoded
  text, `__import__('sub' + 'process')`, `getattr(os, name)` and `__builtins__[...]` are seen for
  what they do. It is not a Python parser: it follows no imports, and code that is encrypted or
  built by arithmetic is only recognised by the call that runs it.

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

* **The deep check for hidden processes** (`--deep-pid-scan`, also the nightly run) looks up
  `/proc/<pid>/status` for every number up to `pid_max`, and does not ask `kill(pid, 0)` first: that
  would be quicker by about eight seconds in a run of 4,194,304 numbers (about 3.4 s against 11 s,
  measured), but a rootkit that hides a process from the `/proc` listing and from `kill` would then
  pass the check. The nightly run can afford the time, so the coverage was kept.
* **A kernel rootkit** can lie to every program; scan the disk from trusted boot media with
  `--root`.
* **Before the baseline:** whatever was already there when the baseline was made looks normal.
* **Between scans:** a program that runs and ends between two scans, or reads a password file and
  closes it, leaves at most files behind.
* **What is skipped:** users' FUSE file systems, the folders and caches named in CHECKS.md ("What
  it cannot see"), files beyond the read limits (noted), and anything the whitelist hides. A
  `fs_exclude_paths` or `allowed_*` entry is trusted as written.
* **Text matching:** obfuscated shell commands, and Python that hides even how it is unpacked
  (see "Heuristics" above).
* **Address ranges:** the ranges set aside for documentation (`192.0.2/24`, `198.51.100/24`,
  `203.0.113/24`, `2001:db8::/32`) count as the internet on purpose, since the tests and the lab use
  them as such; every other private, shared, reserved or carrier range does not
  (`netwatch::is_public`, `tests/checks/address_checks.rs`).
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
* `log_days` and `external_tool_timeout_secs` (how far back and how long the scanner looks);
* `module_time_limit_secs` (how long one module may run: 600 by default, kept between 60 and 1,800).
  A module stops at its limit (status `stopped`): folder walks, loops over files, lines and
  processes, and programs it started ask `deadline::passed()`. debsums and Lynis run beside the
  modules with their own limits. One that does not end a minute after its limit is given up by a
  watchdog (`scan::Watch`), which writes the report of what was done (that module and the ones
  after it `not checked`) before the process ends. The reading of the processes before the
  modules and the steps after them (`scan::Step`) have the same limit and watchdog: one that is
  stopped or hangs is a failed step. The whole scan fits in the helper's 38 minutes and the
  nightly run's 110 minutes. All modules together fit in the helper's
  35 minutes and the nightly run's 100 minutes. A stopped or unchecked module makes the scan
  incomplete (the alarm), no baseline is saved or updated from it, and nothing it would have seen
  is reported as gone since the baseline.

## Severity across similar rules

The level of each rule is its ceiling in the registry (`src/rules/table.rs`, which `docs/CHECKS.md` is checked against), which the code may not go above
(`rules::beyond`; every test stops on a finding above it). `tests/checks/rules_checks.rs` also keeps the
rules that go together consistent: the same finding from two modules has the same ceiling
(`PERS-ENV-INJECT`, `PROC-ENV-INJECT`), something new since the baseline is at least as serious as
the same thing changed, something removed no more than something new, failed logins never above
Medium, and anything world-writable at least High.

## The whitelist's format over versions

The whitelist has a `format_version` (1; a file without it is the first format). Fields added later
have defaults, so an older file loads unchanged, and the version is raised only if a change could
make an old file mean something else; a file of a newer format than the scanner knows is not used.
Entries that match nothing (a misspelt port, a rule id that does not exist, a path that is not
absolute, a number out of range) are listed by `Config::problems` and reported as notes at the top
of every scan (`whitelist: ...`). A field the scanner does not know is ignored, so a whitelist written for a
newer version still loads; the price is that a misspelt field name silently does nothing. New default entries are offered once per file, recorded in
`whitelist.defaults.json`: an entry the user removed is never added again, and a record that is
damaged or that others can change adds nothing (see `config_update.rs`). `add_new_defaults =
false` stops it. The baseline has `format_version`; a newer one than the scanner knows is
refused.

## A new kind of recorded file

A file that `persistence` starts to record is missing from every baseline made before, and would be
reported as new (`BASE-PERSIST-NEW`, High) until the baseline is replaced, which a High finding
prevents. So with the `record()` call, say how an older baseline knows it is new to it: by its path
(a line with the version in `baseline::NEWLY_TRACKED` or `ALSO_TRACKED`), or, when it can lie anywhere, by why it is recorded
(`record_as` instead of `record`, and `baseline::RECORDED_KINDS` with the version that records it).
A file counts as new to an older baseline only when every reason it is recorded for is newer than it.
