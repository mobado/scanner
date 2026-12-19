# Using scanner

The command line, the window, the whitelist, the baseline and the full scan. Back to the [README](../README.md).

## Usage

```sh
scanner                                       # window (as you; "Scan as administrator" asks the desktop for the password)
scanner --cli                                 # readable report in the terminal
scanner --json --output report.json           # JSON to a file
scanner --modules net_proc,persistence        # only some modules
scanner --tools debsums,lynis                 # external tools too ("all" = both)
scanner --deep-pid-scan                       # walk the whole PID range for hidden processes
scanner --watch-wallet 60                     # listen 60 s for programs asking the password wallet
scanner --min-severity high                   # only high and critical
scanner --min-severity low                    # leave out the Info lines (ordinary activity)
scanner --html --output report.html          # a self-contained, colourful report page
scanner --summary                             # one line: OK / NOTICE / ATTENTION / ALARM (for monitoring)
scanner --full                                # everything: all modules, deep PID scan, all tools
scanner --list-tools                          # which external tools are installed?
scanner --print-config                        # print the default whitelist
scanner --self-test                           # safe self-test in a sandbox
scanner --root /mnt/disk --cli                # scan a mounted disk (e.g. from a rescue system)
```

**The window stays yours.** The window always runs as you. To see everything, it asks a small
helper to scan as root. That helper is started with `pkexec`, so your desktop's own password
dialog asks for an administrator's password, every time. The helper only does a few narrow,
checked things. To look, it scans or reads the nightly report. To change something, it changes
one entry of the whitelist in `/etc/scanner` (one approval, one hidden rule, one trusted
program, or showing something again), or saves a baseline in `/var/lib/scanner/saved/`. The window sends
only that one change, never the whole whitelist; to edit the file freely, do it as root in a
terminal. Hiding a rule that can be High or Critical needs its id typed. The dialog then
says *"Change what the scanner hides or compares with, also in the nightly check"*. It answers
the window and exits, and writes what it did to the journal (`journalctl -t scanner-helper`).
If you cancel, the scan runs without root, and *Scan as administrator* in the window asks
again. The design and its threat model are in [privilege-separation.md](privilege-separation.md).

The window does not save baselines: the nightly scan keeps the automatic one up to date by
itself, also after updates. To keep another one to compare with, save it as root in a terminal,
for example `sudo scanner --cli --baseline-save /var/lib/scanner/saved/after-updates.json`, and
give that path under *Baseline* in the window.

**sudo in a terminal:** in terminal mode (`--cli`), a scanner started as a normal user asks for
your sudo password in the terminal and restarts itself with sudo; without a terminal it scans
without root and says so. `--no-sudo` (or `SCANNER_NO_SUDO=1`) turns the question off. The window
never runs as root and has no password window of its own: where the helper is not installed it
scans without root and says what to install (`sudo apt install pkexec polkitd`).

Before asking for a sudo password the program checks two things, and runs without root
(telling you why) if either fails:

- sudo is `/usr/bin/sudo` and nothing else: owned by root, set-uid, and not writable
  by others. A `sudo` found in `$PATH`, such as one in `~/.local/bin`, is never used.
- only root can change the scanner itself and every folder above it, so no other
  program of yours can swap it and get root next time. The `.deb` package
  (`/usr/bin/scanner`) and the `install` line above meet this; a copy run from
  `target/release/` or a download folder does not.

External tools (`ss`, `journalctl`, `debsums` and the others) are only taken from
`/usr/sbin`, `/usr/bin`, `/sbin` and `/bin`, also in a scan without root, and `$PATH`
is set to those folders when the program starts.

**What root writes and obeys:**

- Reports, baselines, pictures and whitelists are written as root only where root alone
  can change the whole path (such as `/var/log/scanner`). Anywhere else, such as your
  home folder or `/tmp`, a link planted there could point at `/etc/passwd`, so the file is
  written by a child process that has dropped to your user first: it belongs to you, and
  the kernel's ordinary permissions apply. Your user is the one who ran `sudo`, otherwise
  the owner of the folder. An old file there that belongs to root is not overwritten;
  remove it first.
- As root a whitelist is only read if nobody but root can change it. If
  `/etc/scanner/whitelist.toml` is missing, your personal one is left alone (the defaults
  are used, with a warning), and `--config` with such a file is an error. Check what it
  says, then install it: `sudo install -m 0644 my.toml /etc/scanner/whitelist.toml`.
- The same goes for a baseline: whatever it lists counts as having been there all along,
  so as root `--baseline-compare`, `--baseline-diff` and *Compare with* in the window
  refuse a file that others can change. Keep baselines in `/var/lib/scanner/`.

`sh scripts/root-write-test.sh target/release/scanner` tries these attacks in a private
user namespace, without real root. `sh scripts/namespace-test.sh target/release/scanner` tries
to pass other programs off as installed ones with bubblewrap, and
`sh scripts/fuse-test.sh target/release/scanner` scans past a FUSE file system that never
answers.

**Exit codes:** `0` no high/critical findings · `1` at least one high · `2` at least one critical · `3` error, or a scan that found nothing serious but was incomplete (a core module failed, or the baseline could not be read: the verdict says "Scan incomplete") · `64` a flag or value of the command that is wrong (nothing was scanned).

Every finding has *evidence* (paths, command lines, file lines) and *concrete
commands for manual verification*, e.g. `ls -l /proc/1234/exe`, `dpkg -S`,
`debsums -s`, `systemctl cat`, `ssh-keygen -lf`.

## In the window

* **Verdict** at the top: a plain-language conclusion (no signs of intrusion / worth a
  look / should be checked / possible intrusion). The text report has the same `VERDICT:` line.
* **Summary cards**: click a severity to show only those findings (click again for all).
  *Info* (ordinary activity) is hidden until you click it.
* **Findings**: a compact list on the left and the selected finding on the right – what it
  means, the evidence and the commands to check it yourself, each with a *Copy* button.
* **Hide what is fine on your machine**: *Hide this finding*, *Trust all ports of …*
  (listening ports of a program installed under `/usr`) or *Hide every … finding*.
  The choice is saved in the whitelist – `/etc/scanner/whitelist.toml` when running as
  root (also used by the nightly timer), otherwise `~/.config/scanner/whitelist.toml`.
  *Hide every … finding* hides a whole rule, also in the nightly scan and its alert, so it
  asks you to confirm first. For a High or Critical finding it is under *More options…*,
  and you confirm by typing the rule's id.
  Under *Whitelist*, *Hidden by you* lists every hidden rule, approved finding and trusted
  program, each with its own *Show again*; *Show everything again* at the bottom brings all
  of it back. Every report, the HTML export and the nightly notification say how many rules
  and findings the whitelist hides. *Hide this finding* approves what the finding is
  about **now**, as serious as it is now: when something is added to it or it grows more
  serious, it comes back, marked *1 new since you approved it* or *now High, approved as
  Medium* (see below).
* **Full scan + save report** runs everything (all modules, the deep PID scan and every
  installed tool) and saves the report as JSON and text.
* **Export** as text, JSON or a self-contained **HTML** page.
* The **Baseline** box shows whether the automatic baseline is in use, and can compare with
  another saved one instead. Only the nightly scan writes the automatic baseline.

Run as **root** – otherwise the scanner cannot read other users' processes,
`/var/spool/cron/crontabs`, `/root/.ssh` or `/sys/kernel/debug/sched/debug`.
What was skipped is listed under *Notes*.

## Whitelist (fewer false alarms)

```sh
sudo mkdir -p /etc/scanner
scanner --print-config | sudo tee /etc/scanner/whitelist.toml
```

`/etc/scanner/whitelist.toml` is read automatically if it exists, otherwise
`~/.config/scanner/whitelist.toml` (or pass `--config`). As root only a whitelist that
nobody but root can change is read, so a personal one is not used then.

**The whitelist follows new versions.** New default entries (a newly recognised harmless
program, a new PAM module …) apply as soon as the newer program loads your file, and
`scanner --update-config [FILE]` writes them into it (the `.deb` does this on every install
and upgrade). Your own entries, settings and comments are kept, the previous file is saved as
`whitelist.toml.bak`, and entries you remove stay removed (remembered in
`whitelist.defaults.json`). Set `add_new_defaults = false` to use exactly your own lists.

**The whitelist is readable by everyone, on purpose.** `/etc/scanner/whitelist.toml`, its `.bak` and
its record of offered defaults (`whitelist.defaults.json`) have mode 0644. The window runs as you
and reads the file itself (to show what is hidden and to judge findings), so a file only root can read
would stop the window from working (as in 0.40.43 and 0.40.44, fixed in 0.40.45: the window then said "could not read the
whitelist: Permission denied"). It is not a secret: the default entries are public in the source,
and a finding is hidden by a fingerprint of what it is about, not by the text of what root saw.
What protects the whitelist is that only root can *change* it: a change through the window needs an
administrator's password every time and is checked against root's own reports
(`approve-finding`, `trust-listen-process`), and the nightly scan reports every change (`CFG-WHITELIST-CHANGED`,
`CFG-WHITELIST-WINDOW`, `CFG-WHITELIST-WINDOW-SERIOUS`). Do not "tighten" the mode to 0600.

**Changes the nightly scan reports.** The nightly scan keeps a copy of the whitelist and the
baseline's checksum. A change made through the window (the helper) or by a package upgrade is
followed by the copy, and told once as an Info finding (`CFG-WHITELIST-WINDOW`, also in
`journalctl -t scanner-helper`); one that hides something that can be High or Critical (an approved
High or Critical finding, a serious rule turned off, a program trusted for all its ports) is told
once as High (`CFG-WHITELIST-WINDOW-SERIOUS`), and what stays hidden is named in every report. Any other change gives `CFG-WHITELIST-CHANGED` or
`CFG-BASELINE-CHANGED` (High) every night, and no automatic baseline is saved, until you have
looked at it and acknowledged it: the "Acknowledge…" button in the window (it shows what
changed first) or, as root, `sudo scanner --acknowledge-watch`, which lists what it approves and asks
"[y/N]" at the terminal (no, or no terminal, changes nothing; `--yes` approves what the same run listed, nothing else). Saving a baseline of your own to `/var/lib/scanner/baseline.json` as root clears only
the baseline's change, never a changed whitelist.
Important fields: `allowed_listen_ports` (`"tcp/22"` or a range `"udp/1714-1764"`),
`allowed_listen_processes` (trusted programs under `/usr`, by the name of the program file;
never an interpreter), `allowed_suid` (supports `*`),
`allowed_capability_files`, `trusted_apt_hosts`, `high_cpu_percent` (0 = off),
`high_cpu_minutes`, `cpu_heavy_programs`, `download_dirs`, `tunnel_programs`, `remote_desktop_programs`,
`allowed_systemd_units`, `allowed_cron_files`, `allowed_ssh_key_comments`,
`allowed_ld_preload`, `allowed_argv0_mismatch`, `fs_exclude_paths`,
`log_days` (how far back the log checks look, 28) and `login_fail_threshold` (login check), `common_remote_ports`,
`trusted_resolvers`, `allowed_out_of_tree_modules` (a module's own name, or a pattern with `*` such as
`nvidia_*`: a name does not allow longer names that start with it), `known_rootkit_modules`, `web_roots`,
`ignore_rules` (rule ids), `approved_findings` and `ignore_findings` (single findings, see
below) and `ignore_evidence_containing`.

### Mistakes in the whitelist

An entry that matches nothing looks like a working exception, so every scan checks the whitelist and
lists what is wrong under *Notes*, each line starting with `whitelist:`: a port that is not
`tcp/PORT`, `udp/PORT` or a range, a path that does not start with `/`, an empty entry, a rule
id that does not exist (or that cannot be hidden), a number out of range (`log_days = 0`,
`high_cpu_percent = 150`). The whitelist is still used; only a `format_version` newer than the
scanner's makes it refuse the file. The file written by the scanner starts with `format_version = 1`.

### What a finding is about

Many findings gather several things: the redirected names in `/etc/hosts`, the libraries in
`/etc/ld.so.preload`, the lines of a crontab, the keys that can log in. Such a finding lists
them in `subjects` (in the JSON report): paths, host names, command lines, programs and where
they connect, never process numbers. Where a finding is about a file as a whole (a hook script,
a SUID program, a system program that differs from its package, a preload library), the
fingerprint of its content is among them, so a replaced file counts as something new.
A finding without subjects is about what its title says.

**Subjects of running programs** say who runs which program file, `uid 1000: /usr/bin/python3`,
and so the same thing run by root is another thing. For a shell, an interpreter or `java` they
add what it was told to run: the code after `-c`, or the script file with the fingerprint of
its content, `uid 1000: /usr/bin/python3.13 [command line: /home/anna/dev/server.py (sha256 …)]
listens on tcp port 8000, reachable from every network this computer is on`. A script that has
been written over is a new thing, and so is a listener that becomes reachable from further away.
The file is read as the process's user could read it, never more, and at most its first 16 MiB
(the subject then also gives its size).

* **Changed after the start.** A script (or a link on the way to it) whose change time is later
  than the process's start does not show what the process read, for example because it was
  written over, run and put back. The subject then ends in *(changed after the process
  started)* and no earlier approval covers it. Only turning the clock back could forge a change
  time. Swapping a whole folder out and back is not seen. A script you edit while it runs shows
  up this way too. The start is worked out with the present clock: for a program started before
  the clock was set (NTP does that shortly after boot), a change made close to its start can be
  judged wrongly by as much as the clock moved.
* **No script named** (`python3`, `python3 -`, `curl … | python3`, `bash < x`): the subject says
  where the program comes from: *reads its program from a pipe, written by uid 1000:
  /usr/bin/curl* (the writer's arguments are left out, they may hold passwords), *from a socket*,
  a file with its fingerprint, or *interactive* for a terminal. Your approved Python prompt does
  not cover a program piped into Python. (A program typed or fed into a terminal looks like any
  prompt.)

**What cannot be identified cannot be approved.** What came through a pipe or a socket is gone,
whether or not the writer is still there, so `curl … | python3` always looks like this: *(cannot
be identified)*. The same goes for a script or file that could not be read *(content not
checked)*, is no longer there *(file not found)* or has changed since the start, an input that
could not be seen, and a program that ended before it could be looked at. No approval, also none
by name, hides a finding about such a thing, however mild it is; it counts as new every night,
and the window offers no *Hide this finding* for it. Only switching a whole rule off
(`ignore_rules`, `ignore_evidence_containing`) hides it.

**An approval cannot hide what rests on the process's own word.** The user and the program file
are the kernel's word. **The command line is only what the process says**: it can be rewritten
after the start (`setproctitle` does that), so a program can claim to run your approved script
and run something else, and nothing can detect that. Other files a script loads (modules,
libraries, a Java class path) are not looked at either. So when you approve a **High or
Critical** finding whose subject holds `[command line …]`, it is not hidden: it is listed as
**Low**, marked *approved; rests on what the process says about itself*. It no longer raises the
alarm, and you still see it. Below High such an approval hides the finding as usual, and
approvals that rest only on the program file and the user hide it as before.

*Hide this finding* writes an entry like this at the end of the whitelist:

```toml
[[approved_findings]]
rule = "NET-HOSTS-OVERRIDE"
title = "/etc/hosts redirects update or security sites"
severity = "High"             # how serious it was when you approved it
subjects = ["sha256:5b0c…"]   # one for each thing it was about
```

The finding stays hidden (or, for the claims above, listed as Low) while everything it is about
is approved (by an entry of the same rule) at its severity or a higher one. When something is added, it is shown again with *1 new
since you approved it* and what is new; when it grows more serious, with *now High, approved as
Medium*. Hide it again to approve it as it is then. The fingerprints keep root's own file
contents out of a whitelist that everyone may read; by hand you may also write the subjects as
the JSON report shows them. Keep your other settings above the `[[approved_findings]]` entries.

Lines in `ignore_findings` (`"RULE|title"`, which earlier versions wrote) work as before:
they hide the finding **whatever it comes to hold and however serious it grows**, and so does
an approval without a `severity` (version 0.21.0 wrote none) when the finding grows more
serious. When such an entry hides a High or Critical finding, or one about several things, the
scan says so under *Notes*; to be told, remove the entry, scan again and hide the finding.
`ignore_rules` and `ignore_evidence_containing` also hide whatever comes later, with one limit:
a text in `ignore_evidence_containing` hides findings below Critical only. A word chosen to quiet
one program must not also hide a Critical finding about malware that happens to name it; the scan
says under *Notes* when such a text matched a Critical finding that it therefore left shown.

On GitHub, every push runs the tests, builds the static binary and runs the self-test;
the static binary can be downloaded from the run's *Artifacts*.

## The automatic baseline

**A baseline from a freshly installed, trusted computer helps the most**, above all on a
desktop, where your own files and apps give much ordinary noise: later scans then point at what
changed. A new SSH key is *Critical*; a new program in a home folder, its download folder or
`~/.local/bin` is *Medium*, *High* when it is packed with UPX.

The scanner makes the baseline itself: the first complete **nightly** scan (all five core
modules, `desktop_session` included) saves `/var/lib/scanner/baseline.json` (folder mode 0700),
and every later scan, in the window, on the command line and from the nightly timer, compares
against it automatically. New SUID/SGID files since then are *Critical*. **Only the nightly
scan writes it**; a scan from the window or with `sudo scanner` only compares. So any other
change of the file is reported the next night as `CFG-BASELINE-CHANGED`.

* It is **not** saved when the first scan has critical or high findings – a baseline taken
  on a compromised system would make the intrusion look normal. Check the findings; the
  nightly scan saves it once a scan is clean (or save one as root with `--baseline-save`).
* **apt upgrades are checked automatically.** For every changed or new SUID/persistence file the
  scanner looks up the owning package in dpkg's records, compares the file with the package's
  checksum, and checks `/var/log/dpkg.log` for an install/upgrade after the baseline. Verified
  upgrades are **not flagged** (they are listed under *Notes*, and the nightly scan adds them to
  the baseline). Files that do not match their package, that no package owns, or that apt did
  not touch (for example a SUID bit set by hand) are still flagged. A new SUID program installed
  by apt is shown as Low.
* **A compromise is never taken into the baseline as an "upgrade".** The nightly scan brings
  verified upgrades into the baseline only when that same scan found nothing Critical or High,
  and only when apt's sources, signing keys, preferences and settings (everything under
  `/etc/apt/`) are as they were when the baseline was made, except where a verified package
  upgrade changed them. A source added by an intruder would offer "upgrades" whose checksums
  dpkg agrees with; those are not taken in. Until then the upgrades stay verified in each scan
  and *Notes* says why the baseline was not updated. If the change is yours, check it, then
  save a new baseline as root.
* **A scan where a module failed is not complete.** The report lists each module's outcome
  (`module_status` in JSON; *FAILED* and *Limited* lines in the text): `complete`, `limited`
  (it ran, but some files could not be looked at; the notes say which) or `failed` (it stopped
  with an internal error). A failed module is left out of the modules that ran, so no baseline
  is saved from that scan and nothing is compared for it.
* **The baseline file is checked before it is used.** One larger than 512 MB, with more than 5
  million entries, without a known format version, or that changed while it was read is
  refused, and so is one that is cut off or damaged; the message says where and what to do.
  Every save writes a new file and renames it over the old one, and keeps the baseline it
  replaced as `baseline.json.bak`, so a damaged baseline can be replaced by the previous one
  (as root: `cp -p /var/lib/scanner/baseline.json.bak /var/lib/scanner/baseline.json`, which the
  next night reports as `CFG-BASELINE-CHANGED`, as it should).
* `--no-auto-baseline` turns the automatic baseline off; `--baseline-compare FILE` compares
  with another file. As root it has to be a file only root can change:
  `sudo scanner --cli --baseline-save /var/lib/scanner/saved-before.json`, later
  `sudo scanner --cli --baseline-compare /var/lib/scanner/saved-before.json`. A baseline in
  your home folder is yours (also when saved with `sudo`), so root refuses it.

The steps below are the manual way, for a machine you want to verify more strictly:

```sh
# 1. Install the program and (optionally) the external tools
sudo apt install debsums lynis
sudo install -m 0755 scanner /usr/local/sbin/scanner
sudo mkdir -p /etc/scanner /var/lib/scanner /var/log/scanner
scanner --print-config | sudo tee /etc/scanner/whitelist.toml >/dev/null

# 2. Check that the package files are untouched and nothing is already wrong
sudo debsums -c                      # should print nothing
sudo scanner --cli --tools debsums   # review the findings, adjust the whitelist

# 3. Save the baseline (all modules must run for everything to be compared)
sudo scanner --cli --baseline-save /var/lib/scanner/baseline.json --output /var/log/scanner/first-report.txt

# 4. Protect the baseline: make it read-only and keep a copy off the machine
sudo chmod 0400 /var/lib/scanner/baseline.json
sha256sum /var/lib/scanner/baseline.json   # write the sum down somewhere else
```

After `apt upgrade` nothing needs to be done: verified upgrades are recognised (see above).

## Show only what changed

```sh
sudo scanner --baseline-diff                         # against the automatic baseline
sudo scanner --baseline-diff /var/lib/scanner/saved-before.json   # against one you saved there
scanner --no-sudo --baseline-diff my-baseline.json   # against your own file, without root
```

Only the differences are listed (new SUID files, new or changed services and startup files,
new users and groups, new listening ports, Secure Boot and boot entries), the exit code follows
them, and the baseline is not touched. In the window, tick *Only changes since the baseline*.

## Updates

The *Pending updates* check runs `apt-get -s upgrade` (a simulation – nothing is installed)
and reports **security updates** (Medium), other updates (Low), a needed **reboot**, and
package lists that are more than a week old. Install updates with
`sudo apt update && sudo apt upgrade`.

## Full scan

`scanner --full` (the window's *Full scan + save report* button) runs everything: all modules,
the deep PID scan and every installed external tool.
