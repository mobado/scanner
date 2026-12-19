# Privilege separation: history

**This file is the record of how the design came to be, kept as it was written, version by
version. It is not a description of how things work now: for that read
[privilege-separation.md](privilege-separation.md).**

Status: **approved and implemented in 0.32.0** (`src/helper.rs`, `packaging/deb/`), changed in
0.34.0 (save-whitelist replaced by one small change at a time: see "Changed in 0.34.0"), **and
changed in 0.33.0** after a hole was found: see "Changed in 0.33.0". The proposal below is kept
as it was approved; where the implementation differs, the last sections say so.

## Today

`scanner` (the window) asks for root by restarting **itself** as root (`src/elevate.rs`):
`sudo -v` asks for the password, in the terminal or in a small password window of our own
(the program acts as sudo's `SUDO_ASKPASS`), and then `sudo -n -- env DISPLAY=… scanner …`
starts the whole window again as root.

That has three problems:

* **The whole window runs as root**: egui, the font loading, the clipboard, file dialogs, the
  X11 or Wayland connection. A bug in any of them, or in a library they load, runs with root's
  rights. A window that runs as root on the user's X11 display can also be reached by every other
  program on that display.
* **Our own password window** asks for the user's password. Users cannot tell it from a fake
  one, and it is code of ours that handles the password.
* Root's window writes files (reports, exports) with root as their owner in the user's folders.

## Threat model

What we protect: root on the computer, and the user's password.

* **A program of the user's, already compromised** (malware without root): it can read and
  change anything the user can, inject input into the user's X11 session, and run programs as
  the user. It must not get root through the scanner, and must not learn the password.
* **A local user without admin rights** must not be able to use the scanner to read files only
  root can read (shadow, other users' keys), or to write anywhere as root.
* Not in scope: an attacker who already has root (the scanner reports on that, it cannot stop
  it), or one who can change the scanner's own files in `/usr`.

## Proposed flow

1. **The window always runs as the logged-in user**, also when started from the menu by an
   admin. It never restarts itself as root.
2. **The scan runs in a root helper**: the same binary in an internal mode,
   `scanner --scan-helper`, started with `pkexec`. It reads one request on stdin, writes one
   reply as JSON on stdout and exits. It opens no window, reads no environment of the caller
   (pkexec clears it), and writes no file except the ones a request names below.
3. **pkexec and a polkit policy** ask for the password, with the desktop's own dialog (KDE,
   GNOME, Xfce, Cinnamon, MATE and LXQt each bring a polkit agent):
   `packaging/deb/` installs
   `/usr/share/polkit-1/actions/org.scanner.helper.policy` with one action,
   `org.scanner.helper.run`, for `/usr/libexec/scanner/scan-helper` (a small wrapper that
   execs `/usr/bin/scanner --scan-helper`), with `auth_admin_keep` for active sessions and
   `auth_admin` otherwise (no access for inactive or remote sessions). `auth_admin_keep` lets a
   second scan within a few minutes go without the password.
4. **The askpass window is removed** when pkexec and a polkit agent are there. In a terminal
   without a desktop, `sudo` stays as the fallback (`scanner --cli`); its password is then typed
   in the terminal, never in a window of ours.

## The helper's requests

Narrow, each validated before anything runs. A request is one JSON object; anything else,
an unknown field or a value out of range is refused with an error reply and nothing is done.

| request | what it does | validated |
|---|---|---|
| `scan` | runs the scan and returns the report as JSON | modules from the fixed list, booleans for deep scan and external tools, a baseline to compare with only from `/var/lib/scanner/` (by name, no path) |
| `save-whitelist` | writes `/etc/scanner/whitelist.toml` | the new text is parsed as the whitelist (unknown keys refused), at most 1 MiB; written whole (temporary file, `rename`), mode 0644, root:root; the old file is kept as `.bak` |
| `nightly-report` | returns the newest nightly report from `/var/lib/scanner/` | no arguments; the file is read as root and returned as JSON; size limited |
| `save-baseline` | saves the baseline of the last scan in `/var/lib/scanner/` (removed in 0.38.1, see below) | a name of `[a-z0-9-]{1,40}`; the report it is made from is the helper's own, not one sent by the window |

| `acknowledge-watch` | says that a change the nightly watch reported is known (the window's "Acknowledge…") | `rule` is `CFG-WHITELIST-CHANGED` or `CFG-BASELINE-CHANGED`, `sha256` the hash that finding carried: of the file as it was shown. A request without both is refused. Under the whitelist lock the helper reads that one file once, compares its hash, and only if it is the file that was shown moves that file's reference forward (from the same reading); if it has changed since, nothing is written and the reply says to scan again. The other file is not touched: it alarms next night as before |

The window writes exports and reports in the user's folders itself, as the user.

The report travels from root to the user. It holds what root could see (for example the names of
files only root can list), which is what the scan is for, and it never holds secret values
(that rule of the scanner stays). The window shows it; it does not hand it to other programs.

## Effects on the code

* `src/elevate.rs`: `relaunch_with_sudo` and the askpass window go; a `helper` module starts
  `pkexec /usr/libexec/scanner/scan-helper`, writes the request and reads the reply, with a time
  limit, and reports "not allowed" or "no polkit agent" plainly. `spawn_with_sudo` stays for the
  terminal fallback.
* `src/main.rs`: the `--scan-helper` mode, accepted only when the real user id is 0 and stdin is
  not a terminal; it refuses every other flag.
* `src/gui.rs`: "Restart with sudo" becomes "Scan as administrator"; saving the whitelist in
  `/etc` and opening the nightly report go through the helper.
* `packaging/deb`: the policy file, the wrapper, and `policykit-1` (or `polkitd` + `pkexec`) in
  `Recommends`; the CLI keeps working without them.

## Tests

* Unit tests of the request parser: unknown fields, wrong types, names with `/`, `..`, spaces,
  oversized text, a whitelist with unknown keys: each refused, nothing written.
* The helper in a temporary root (as the other tests do) for `save-whitelist` and
  `nightly-report`.
* In the offline lab, on KDE, GNOME and Xfce: the window starts as the user, the desktop's own
  password dialog appears, a scan as root comes back, the whitelist is saved, and no process of
  the window runs as root (`ps` while it runs).

## Decisions

1. ~~`auth_admin_keep` is used: a second scan within a few minutes needs no password.~~
   **Changed in 0.33.0: every use of the helper asks for the password (`auth_admin`), and there
   are two actions instead of one.** See "Changed in 0.33.0" below for why.
3. ~~`save-whitelist` takes the whole new whitelist from the window.~~ **Changed in 0.34.0: the
   window sends one small change at a time, and the helper makes it to the whitelist it reads
   itself.** See "Changed in 0.34.0".
2. A user who is not an administrator can still start the window and scan without root, with a
   note that root sees more.

## Changed in 0.33.0

### Why decision 1 was wrong

In 0.32.0 all four requests shared one polkit action, `org.scanner.helper.run`, with
`auth_admin_keep`. polkit keeps such an answer for the whole session for a few minutes, not for
the window. So in the minutes after a scan, **any program running as the user** could call
`pkexec /usr/libexec/scanner/scan-helper` without a password and:

* rewrite `/etc/scanner/whitelist.toml` to hide its own traces, also from the nightly scan;
* save a baseline as `baseline`, which was `/var/lib/scanner/baseline.json`: the automatic
  baseline the nightly scan compares with, so its traces became "known";
* read root's nightly report.

That is exactly the attacker of the threat model above: a compromised program of the user's,
without root. It must not get root's help through the scanner, and here it did.

### What changed

* **Two actions, two wrappers, two modes**, each asking for an administrator's password every
  time (`auth_admin`; nothing is kept):

  | action | wrapper | helper mode | requests |
  |---|---|---|---|
  | `org.scanner.helper.scan` | `/usr/libexec/scanner/scan-helper-read` | `--scan-helper=read` | `scan`, `nightly-report` |
  | `org.scanner.helper.change` | `/usr/libexec/scanner/scan-helper-change` | `--scan-helper=change` | `save-whitelist`, `save-baseline` (both since removed) |

  The change action's dialog says *"Change what the scanner hides or compares with, also in the
  nightly check"*, so a password typed for a scan is never taken as a yes to a change. The
  helper refuses every request that does not belong to its mode. The window starts the wrapper
  of the request's mode.
* **Saved baselines have a folder of their own**, `/var/lib/scanner/saved/`. `save-baseline`
  never writes the automatic baseline (the name `baseline` is refused), and replaces a saved one
  only with `replace: true`, which the window sends after asking. A `scan` compares with
  `baseline` (the automatic one) or a saved one by name, and never saves the automatic one: only
  the nightly scan does.
* **Every request is logged** to the journal as `scanner-helper` (`journalctl -t
  scanner-helper`): the request, its mode, the caller's user id as pkexec gives it
  (`PKEXEC_UID`) and the outcome; for `save-whitelist` also what is hidden now and what is shown
  again.
* **The nightly scan watches both files.** `CFG-WHITELIST-CHANGED` (High): the whitelist is not
  the one the last nightly scan saw, with what is hidden now that was not before.
  `CFG-BASELINE-CHANGED` (High): the automatic baseline is not what the last nightly scan left.
  Nothing in the whitelist can hide either, so a change cannot silence its own report.

## Changed in 0.34.0

### Why sending the whole whitelist was wrong

The threat model's attacker is a program of the user's. **Debian sets
`kernel.yama.ptrace_scope = 0`**, so such a program may attach to any other process of the same
user, the window included, and change what it does: rewrite the request it is about to send,
or send its own while a polkit dialog the person expects is open. The window must therefore be
treated as possibly compromised. With `save-whitelist`, a request carried the whole whitelist, so
**one password the person typed for hiding one finding could silence every rule in the nightly
scan** at once, and the dialog could not show what would really change.

### What changed

* `save-whitelist` is gone. The change helper takes only small changes, each naming one thing:

  | request | what it changes | checked |
  |---|---|---|
  | `approve-finding` / `unapprove-finding` | one approval (rule, title, severity, subjects) | the rule must be one `docs/CHECKS.md` lists and may be hidden; title at most 500 characters, at most 200 subjects of at most 2000, no control characters |
  | `hide-rule` / `show-rule` | one entry of `ignore_rules` | the rule must be one `docs/CHECKS.md` lists; a rule whose usual level there can be High or Critical needs `confirm_rule_id` equal to it, the id the person typed in the window |
  | `trust-listen-process` / `untrust-listen-process` | one program in `allowed_listen_processes` | letters, digits and `. _ + - : @`, at most 64 |
  | `show-finding` | one entry of `ignore_findings` (only taken away) | `RULE|title`, at most 1000 characters |
  | `show-everything` | shows everything hidden again; the defaults stay | no fields |

  The helper reads `/etc/scanner/whitelist.toml` itself, makes the one change, and writes it
  whole (the old file kept as `.bak`). A request never holds the whitelist. The journal says
  what is hidden now and what is shown again. `docs/CHECKS.md` is built into the program, so a
  rule it does not list cannot be hidden from the window, and a test keeps every rule of the
  source listed there.
* Every other setting of the whitelist (allowed files, ports, evidence filters…) is not changed
  through the helper at all. **Whoever wants to edit the file freely does it as root in a
  terminal**, where nothing between them and the file can rewrite what they type.
* The window marks itself not dumpable (`PR_SET_DUMPABLE`), so with `ptrace_scope = 0` a program
  of the same user can no longer attach to it. That only narrows the way in: a program of the
  user's can still start a window of its own, so the narrow requests, the password every time
  and the nightly `CFG-WHITELIST-CHANGED` report are what keep the whitelist safe.

## Changed in 0.38.1

### Why `save-baseline` went

The window stopped saving baselines in 0.36.3: the nightly scan keeps the automatic baseline up
to date by itself. The helper still took `save-baseline`. A root function that nothing calls
only adds to what can go wrong: a compromised window, or a bug, could still have made the helper
scan and write a baseline under `/var/lib/scanner/saved/` with one password typed for something
else.

### What changed

* `save-baseline` is gone from the helper. A request for it, in any form, is refused like any
  unknown request, and the reply no longer carries `already_there`.
* The change action asks *"Change what the scanner hides, also in the nightly check"*: the helper
  in change mode only changes the whitelist, one thing at a time.
* A saved baseline to compare with is made as root in a terminal:
  `sudo scanner --cli --baseline-save /var/lib/scanner/saved/NAME.json`. A scan from the window
  can still compare with it by name.

### What no helper can fix

If malware already runs as the person (possible with Debian's `kernel.yama.ptrace_scope = 0`), it
can start a window of its own, or make the real one send a change the person did not mean. The
person only sees a password dialog for "a change to what the scanner hides". What protects them
then is the nightly `CFG-WHITELIST-CHANGED` report, which nothing in the whitelist can hide. To
narrow it further, set `kernel.yama.ptrace_scope = 1` (the scanner suggests it as
`KERN-PTRACE-SCOPE`): a program can then only attach to its own children.

## Changed in 0.40.48

**A change through the helper that hides something serious is told as High.** The threat model
says that a program running as the user can get a change through with a password that was typed for
another, and that the nightly report catches it. Since 0.34.0 the helper brings the nightly copy of
the whitelist along, so such a change was told only as an Info finding (`CFG-WHITELIST-WINDOW`):
no desktop notification, no alarm program. Now a change that hides something that can be High or
Critical (`helper::hides_something_serious`: an approval of a High or Critical finding, a rule that
can find such things turned off, a program trusted for all its ports) is told the next night as a
High finding, `CFG-WHITELIST-WINDOW-SERIOUS`, which the whitelist cannot hide, and is named in every
report (`Hidden::serious_rules`, `trusted_programs` and `serious_approvals`). Changes that only
show more, or hide only lower levels, stay Info.

## Changed in 0.40.47

**The sandbox and the window that goes away.** Inside the sandbox of 0.40.46 the helper's parent is
systemd, so its own check of whether the process that started it has changed (`watchdog`) could
never find the window gone, and the requirement of "Changed in 0.40.24" (the helper ends when the
window is gone) was not met. The outer process, the one pkexec started, now runs `systemd-run` as a
child with the unit name `scanner-helper-<pid>` (`helper::follow_helper`) and every half second
looks at its own parent; when that is gone it runs `systemctl stop scanner-helper-<pid>.service`,
which ends the scan and everything it started, and writes "stopped: the window that asked has
gone" to the journal. Without a sandbox the old check applies as before. The time limit (40
minutes, the helper's own clock inside, plus a minute for the outer one) is unchanged.

The helper tells that it is inside the sandbox by `/proc/self/cgroup` naming
`scanner-helper-<pid>.service` (`helper::in_sandbox`), no longer by an environment variable.

## Changed in 0.40.46

**The helper runs in the sandbox of the nightly service.** `scanner --scan-helper=read|change` starts
itself once more through `systemd-run --pipe --wait` (`helper::enter_sandbox`), as a transient
service with the properties of `packaging/scanner-diff.service` (`ProtectSystem=strict`,
`ProtectHome=read-only`, `NoNewPrivileges`, the Protect\*/Restrict\* settings, the same capability
bounding set, `MemoryDenyWriteExecute`, `MemoryMax=2G`, `UMask=0077`; a test fails if the helper
lacks one the service has). The request and the reply go through the pipe; the polkit action, the
wrappers and the one-line wrappers' "no argument of the caller" rule are unchanged. What is
writable, and nothing else:

| mode | writable |
|---|---|
| read | `/var/lib/scanner` (`StateDirectory`: the report it keeps as `last-scan.json`), `/run/scanner` (`RuntimeDirectory`: the folder Lynis gets for its log and report) |
| change | the same, and `/etc/scanner` (`ReadWritePaths`: the whitelist, its `.bak`, its record of offered defaults); the lock is in `/run/scanner`, and the nightly run's copy of the whitelist and its notes are in `/var/lib/scanner` |

Before the real run a probe (`systemd-run … /usr/bin/true` with the same properties) shows whether the
sandbox can be made. If systemd is not running, `systemd-run` is missing or changeable by others, or
the properties are refused, the helper runs as before, says so in the journal
(`journalctl -t scanner-helper`) and adds a note to the report of a scan. Known limits: `/tmp` is
read-only inside the sandbox (as for the nightly service), so a Lynis run that needs it says it was
not checked; the sandbox is tried in the offline lab (`as-scanlab.sh helper`), not in CI.

## Changed in 0.40.4

* A process whose start time could not be read is no longer taken for the same one: on the running
  system `ProcInfo::is_still_there` answers `false` without a kept start time, and `read_proc`
  accepts no process without one. (In a folder that is not the running system there is no process
  to be replaced, so it answers `true`.)
* The test that keeps `/proc/<pid>/...` reads inside `ProcInfo` (`tests/layers_checks.rs`) now flags
  any path built as `/proc/{...}` whatever the variable or the reading function, on one line or
  several. A read outside `ProcInfo` carries a `// proc-unchecked: <why>` comment on the line or the
  one above, instead of a whole file being exempt.

## Changed in 0.40.24

* **The helper keeps its own time.** The window waits at most 45 minutes, but the helper is root's
  and the window may not signal it, so a window that gave up could neither stop it nor (without
  hanging) wait for it. The helper now stops its tools and answers with an error after 40 minutes,
  and ends the same way when the window that started it has gone. All tools of a request together are
  held within that time (`external_tool_timeout_secs` is cut to what each may have), and the window,
  when its own 45 minutes pass, no longer waits for the helper.
* A request that names a tool or a module twice is refused.

## Changed in 0.40.3

* The window names what is hidden, as the reports do: the rules turned off though they can find
  something High or Critical, and the programs trusted for every listening port, in the warning
  colour under the counts (`Hidden::of`, one place for the window and the report). It is the one
  place that keeps showing them after the first night.
* A limit that stays: `trust-listen-process` accepts any unknown listener of the program from root's
  report, so a backdoor started as `/usr/bin/python3` itself makes trusting `python3` look
  justified. The guard stops trust in advance; it cannot know that the person understood. That is
  why the trust is named in every report, in the window and in `CFG-WHITELIST-CHANGED`.

## Changed in 0.40.2

### Two requests that are "in advance" by nature

* **`trust-listen-process`** trusts a program name, so it hides every listener of that program:
  trusting `python3` hides every Python listener, `python3 -m http.server` and a backdoor script
  among them. It is now carried out only for a program that has an unknown listener
  (`NET-LISTEN-UNKNOWN`) in a report root wrote, the same reports that approvals are checked against
  (`check_trust`). A request for a name nothing listens under is refused.
* **`hide-rule`** turns a whole rule off for good, and cannot be tied to a finding. It stays guarded
  by the password, and by the typed rule id for a rule that can be High or Critical (a guard against
  a mis-click, not a boundary). What it does is not left quiet: every report names the rules that
  are off though they can find something High or Critical, and the programs trusted for all their
  listening ports (`Hidden::serious_rules`, `Hidden::trusted_programs`, a line each in the text
  and HTML report and in the JSON), and the next nightly `CFG-WHITELIST-CHANGED` (High, which the
  whitelist cannot hide) says when the file was last changed and marks such a change as one that
  hides every future finding.

### What the password dialog says

The read helper's dialog said "It only reads; it never changes the system". It now says that it
changes nothing on the system and keeps the report of its scan in `/var/lib/scanner`, which a later
request to hide something is checked against.

## Changed in 0.40.1

### Why an approval has to be checked

The helper cannot know that a request came from a person: the window may be compromised, and the
password dialog only says *"Change what the scanner hides"*, not what. A request for `approve-finding`
used to be checked only for plausible text, so it could approve in advance what had never been
found, for example `/etc/cron.d/evil` under a Critical rule, and the one password typed for
something else would carry it. (Hiding a whole serious rule needs its id typed, which only guards
against a mis-click; the password is the real barrier.)

### What changed

* An `approve-finding` is carried out only for a finding that a report written by root holds: the
  last scan through the helper (kept as `/var/lib/scanner/last-scan.json`, readable by root only and
  replaced by each scan) or the last nightly report, at most 30 days old. The rule, the title, the
  level and the subjects, as a whole, must all be the same. Otherwise the request is refused and says
  to scan as administrator first.
* So a finding seen only in a scan without root cannot be hidden until it has been found by an
  administrator scan.
* What was hidden is told the next night: `CFG-WHITELIST-CHANGED` lists what the whitelist hides
  now that it did not hide the night before (and what it shows again), and nothing in the
  whitelist can hide that finding.

## Changed in 0.39.0

### What each mode writes

The read helper changes nothing on the system, and writes one file of its own (from 0.40.1: the
report of its scan, `/var/lib/scanner/last-scan.json`, which approvals are checked against; the
password dialog says so). A scan with Lynis once left Lynis's log and report in
`/var/log`, and an older report there could be read as this run's. Now everything a mode writes is
listed, and nothing else is written:

* both modes: one journal line per request (`scanner-helper`, through `logger`);
* read: the report of a scan, as `/var/lib/scanner/last-scan.json` (from 0.40.1, root only, replaced
  by each scan, for checking approvals against); and when the scan includes Lynis, a private folder
  `/run/scanner-lynis-*` for its log and report, read and removed after the run (Lynis gets
  `--logfile` and `--report-file`);
* change: `/etc/scanner/whitelist.toml`, its backup `whitelist.toml.bak` and the record of offered
  defaults `whitelist.defaults.json`.

`tests/helper_checks.rs` scans through the read helper and checks that no file in its folders but that report
changed.

### How a change is written

* The folder is checked before anything is created in it: every folder on the path must be
  changeable by root only, and it is checked again once it exists.
* Two changes at the same time wait for each other: the helper holds an exclusive lock on the
  folder from reading the whitelist until its change is written, so neither change is lost.
* The new whitelist is written next to the old one and flushed; then the record of offered
  defaults and the backup are replaced the same way (a new file, flushed, renamed); only then is
  the new whitelist renamed over the old one, and the folder flushed so that the rename survives
  a power cut.
* Until that last rename the whitelist is unchanged, and an error says so ("the whitelist was not
  changed: ..."). After it, an error says that the whitelist was changed. Leftovers of an
  interrupted run (`.new` files) are replaced by the next change.

## As implemented

* The window asks for the administrator scan at its first scan, and again with *Scan as
  administrator*. When the helper is refused or cannot be asked, the window scans without root
  and says why. It does not ask again by itself.
* The password window of our own and the restart with sudo remain only where `pkexec` or the
  wrappers are missing (the package recommends `pkexec` and `polkitd`). In a terminal, sudo
  asks in the terminal as before.
* `nightly-report` takes no argument at all; a request with an extra field is refused.
* The window reads the whitelist itself (everyone may read it), sends one change to the helper,
  and reads the whitelist again afterwards. Writing is refused when anyone but root could change
  a folder on the way.
* `tests/helper_checks.rs` covers the request parser (also duplicated, trailing and deeply nested
  input), the modes, that the read helper writes only its report, that an approval needs a finding
  in a report root wrote (and a recent one), writing the whitelist and its log,
  changes made at the same time, a change that cannot be finished, that `save-baseline` is
  refused, the nightly report, and the policy, wrappers and their install modes in the package. `tests/watch_checks.rs` covers the two nightly rules.
* The lab test on KDE, GNOME and Xfce is `sh scripts/offline-lab/as-scanlab.sh helper --desktop
  all` (see the lab's README and docs/development.md).
