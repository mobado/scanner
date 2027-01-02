# Privilege separation: the window, the helper and the nightly watch

How things work now. Back to the [README](../README.md). The history of how the design came to be
(and what was wrong at each step) is in [privilege-separation-history.md](privilege-separation-history.md).

## What runs as whom

* **The window** (`scanner`, the program with `src/gui/`) always runs as the person who is logged
  in. It never restarts itself as root. When it needs root it asks the helper, through `pkexec`.
  Where the helper is not installed (it needs `pkexec`, `polkitd` and the scanner from its `.deb`),
  the window scans without root and says what to install. It never asks for a password itself.
* **The helper** (`scanner --scan-helper=read|change`, `src/helper/`) runs as root, started by
  `pkexec` through one of two wrappers. It reads one request on standard input, writes one reply
  on standard output and ends. It opens no window and reads nothing from the caller's environment.
* **The command line** (`scanner --cli`) in a terminal restarts itself with `sudo`, which asks in
  the terminal (`src/elevate.rs`). Without a terminal it scans without root and says so.
* **The nightly scan** (`scanner-diff.service`) runs as root under systemd, with the sandbox that
  the helper copies (see below).

## Threat model

What is protected: root on the computer, and the person's password.

* **A program of the person's own, already compromised** (malware without root) can read and change
  what the person can, and, with Debian's `kernel.yama.ptrace_scope = 0`, attach to the window
  and change what it sends, or start a window of its own. It must not get root's help through the
  scanner, and must not learn the password. The helper therefore treats the window as possibly
  compromised: a request names one small thing, is checked against what root itself found, and
  asks for a password every time.
* **A local user without administrator rights** must not be able to use the scanner to read what
  only root can read, or to write anywhere as root.
* Not in scope: someone who already has root, or who can change the scanner's own files in `/usr`.

## The two modes

Each mode has its own polkit action (`packaging/deb/org.scanner.helper.policy`), its own wrapper and
asks for an administrator's password **every time** (`auth_admin`, nothing is kept). The helper
refuses every request that does not belong to its mode.

| mode | action | wrapper | requests |
|---|---|---|---|
| read | `org.scanner.helper.scan` | `/usr/libexec/scanner/scan-helper-read` | `scan`, `nightly-report` |
| change | `org.scanner.helper.change` | `/usr/libexec/scanner/scan-helper-change` | `approve-finding`, `unapprove-finding`, `hide-rule`, `show-rule`, `trust-listen-process`, `untrust-listen-process`, `show-finding`, `show-everything`, `acknowledge-watch` |

The wrapper of a look is one line, `exec /usr/bin/scanner --scan-helper=read`: no argument of the
caller is passed on. The wrapper of a change takes one argument, the text that the password dialog
shows, and hands it on: `exec /usr/bin/scanner --scan-helper=change "--described=$1"` (below). The window uses the helper only when `pkexec`, both wrappers and the scanner are files
that only root can change (`helper::available`).

## What a request can do

A request is one JSON object; an unknown field, a value out of range or a request of the other mode
is refused with a reply and nothing is done. The helper never receives the whitelist: it reads
`/etc/scanner/whitelist.toml` itself, makes the one change, and writes it whole (a new file renamed
over the old, the old one kept as `.bak`, `saving::atomic_write`).

| request | what it changes | checks |
|---|---|---|
| `scan` | runs the scan, returns the report; keeps it as `/var/lib/scanner/last-scan.json` (root only, replaced by each scan) | modules and tools from the fixed lists, each at most once; a baseline to compare with only by name from `/var/lib/scanner/` |
| `nightly-report` | returns the newest nightly report | no arguments |
| `approve-finding` / `unapprove-finding` | one approval (rule, title, level, subjects) | the rule is one `docs/CHECKS.md` lists and may be hidden; the finding must be held by a report that root wrote, with the same rule, title, level and subjects (`check_approval`) |
| `hide-rule` / `show-rule` | one entry of `ignore_rules` | the rule is listed in `docs/CHECKS.md`; a rule that can be High or Critical needs its id typed (`confirm_rule_id`: a safeguard against a mis-click in the window, nothing more; what binds the password to the change is the dialog's text, below) |
| `trust-listen-process` / `untrust-listen-process` | one program in `allowed_listen_processes` | the report must hold an unknown listener whose program file is under `/usr` with exactly that file name, read from the finding's fields `program` and `program_path`, never from its title (`check_trust`) |
| `show-finding` | takes one entry of `ignore_findings` away | `RULE\|title` or the finding's stable key |
| `show-everything` | shows everything hidden again; the defaults stay | no fields |
| `acknowledge-watch` | says that a change the nightly watch reported is known | `rule` is `CFG-WHITELIST-CHANGED` or `CFG-BASELINE-CHANGED`, and `sha256` the hash that finding carried; the file is read once under the lock and only if it is the file that was shown |

"A report that root wrote" is the last scan through the helper, the six scans before it (kept in
`/var/lib/scanner/earlier-scans/`, so that a scan of a few modules does not take away what the
others found), or the last nightly report, at most 30 days old, opened only if nobody but root could have written it. A request for something no such
report holds is refused: nothing can be approved or trusted in advance. A report that a newer one
of the same module has replaced does not vouch: if a newer scan covered the finding's module and no
longer holds it, the finding is gone and the request is refused. Every other setting of the
whitelist is changed by editing the file as root in a terminal; the helper does not.

Every request is logged to the journal (`journalctl -t scanner-helper`) with its mode, the caller's
user id as pkexec gives it, the outcome, and for a change what is hidden now and shown again.

## The password is for the change that was shown

The window may be compromised, and it writes the request. So the dialog's text, which the window cannot
steer once `pkexec` has started, says what is asked for, and the helper does only that. For a change the
window starts `pkexec /usr/libexec/scanner/scan-helper-change "<description>"`, where the description is
made from the request (`helper::describe`): the request in words (the rule, the finding's title, the
program name, for an approval also the level, how many subjects and the first of them, which says which
file or program it is about), shortened, with secrets hidden (a command line can be read by every user)
and cleaned of control and direction characters, and ending with a hash of the whole request: 32
characters, 128 bits, so that no second request with the same words and hash can be made (48 bits up to
0.40.80). A finding's rule and level come before its title,
and the title is quoted with its own quotes and brackets replaced (`"` by `'`, `[ ]` by `( )`), so a
title cannot end its quote and pose as another rule, level or hash. The polkit message (`$(command_line)` in
`org.scanner.helper.policy`) shows it. The wrapper passes it to the helper as `--described=`, and the
helper compares it with the description of the request that it reads on standard input: not exactly the
same, nothing is done (and the journal says so). A window that changes the request after the dialog came
up (a harmless "Hide this finding" turned into `hide-rule` of a serious rule, or `show-everything`)
gets a refusal. What this does not do: a program of the person's that starts `pkexec` itself with its own
request shows the dialog for that request, and the person is asked about what is true. The hash makes
every part of the request count, but only the words are read by a person. The way the dialog shows the
text is the desktop's polkit agent's: the offline lab has not looked at it on the screen.

## The sandbox

Both modes start themselves once more through `systemd-run --pipe --wait` as a transient service,
`scanner-helper-<pid>` (`helper::enter_sandbox`), with the protections of `scanner-diff.service`:
a read-only system and read-only homes, no new privileges, few capabilities, no loading of
kernel modules (`SystemCallFilter=~@module`; `ProtectKernelModules=yes` would hide
`/usr/lib/modules`, and debsums then calls every module file missing), no writable and executable
memory, 2 GB of memory, `UMask=0077` (a test fails if the service has a protection the
helper lacks). What each mode can write, and nothing else:

| mode | writable |
|---|---|
| read | `/var/lib/scanner` (the kept report), `/run/scanner`, and `/tmp` and `/var/tmp` (where `journalctl --verify` and Lynis make their temporary files) |
| change | `/var/lib/scanner` (the nightly watch's copy of the whitelist and its notes), `/run/scanner` (the lock), `/etc/scanner` (the whitelist, its `.bak`, its record of offered defaults) |

The read helper has the nightly service's capabilities: `CAP_DAC_READ_SEARCH` and `CAP_SYS_PTRACE` to
read files and processes, `CAP_NET_ADMIN` for the firewall rules, `CAP_SETUID` and `CAP_SETGID`.
`scripts/rights-test.sh` (run in CI) shows that a scan reports the same without `CAP_DAC_OVERRIDE`. The
change helper scans nothing and has only `CAP_DAC_READ_SEARCH`.

A folder that is not there does not make the sandbox fail (`-` before the path; systemd makes
`/etc/scanner` itself for the change helper). A probe, `systemd-run` with the same properties
running `/usr/bin/true`, shows first whether the sandbox can be made. If it cannot (systemd is not
running, `systemd-run` is missing or can be changed by others, the properties are refused):

* the **change helper refuses**: it writes the whitelist, and does not do that unprotected. The
  reply says why, and that the file can be edited as root in a terminal;
* the **read helper goes on** without (a scan changes nothing that matters, and is worth having)
  and says so: in the journal, and as a note in the scan's report ("ran WITHOUT the sandbox").

The helper knows that it is inside by `/proc/self/cgroup` naming `scanner-helper-<pid>.service`,
which only systemd can arrange; an environment variable says nothing.

## Time, and the window that goes away

The helper stops itself, and everything it started, after 40 minutes (`HELPER_LIMIT`); the window
gives up after 45. The outer process (the one pkexec started) follows `systemd-run`, looks every half
second whether the process that started it is gone (the window closed or crashed), and then stops
the whole service (`systemctl stop scanner-helper-<pid>.service`), so a root scan does not go on for
nobody; it writes that to the journal. Without a sandbox the helper looks at its own parent.
One reply is written, by the main thread or, at the time limit, by the clock, never both.

## One change at a time

A change takes the whitelist lock (`/run/scanner/whitelist.lock`, root's folder, mode 0700) and
reads the whitelist under it; the nightly scan takes the same lock around its two looks. The
request itself is written to the helper by a thread of its own while the reply is read, so a helper
that never reads its input cannot hold the window past the time limit.

## What the nightly scan reports

The nightly scan keeps a copy of the whitelist and the baseline's hash from its last run
(`src/night.rs`, `src/watch.rs`), reads both once before the scan (the scan judges by that text,
and compares with the baseline of that hash), and again after it.

| finding | level | meaning |
|---|---|---|
| `CFG-WHITELIST-CHANGED` | High | the whitelist is not what the last run saw, or changed while it ran, and no change through the helper or a package upgrade explains it. Comes every night, and no automatic baseline is saved, until acknowledged |
| `CFG-BASELINE-CHANGED` | High | the automatic baseline is not what the last run left |
| `CFG-WHITELIST-WINDOW-SERIOUS` | High | a change through the helper hid something that can be High or Critical (an approval of such a finding, a serious rule turned off, a program trusted for all its ports). Told once; cannot be hidden |
| `CFG-WHITELIST-WINDOW` | Info | any other change through the helper. Told once |
| `CFG-WATCH-UNSAFE`, `CFG-WHITELIST-BROKEN` | High | the references cannot be trusted, or the whitelist cannot be read |

None of them can be hidden by the whitelist. A change is acknowledged in the window ("Acknowledge…",
which shows what changed first, and sends `acknowledge-watch`) or by `sudo scanner --acknowledge-watch`
(it lists the changes, asks in the terminal, and approves exactly what it listed). What stays hidden
is named in every report (`Hidden`: serious rules turned off, programs trusted, approvals of High or
Critical findings).

## The whitelist is readable by everyone

`/etc/scanner/whitelist.toml`, `whitelist.toml.bak` and `whitelist.defaults.json` have mode 0644 on
purpose (`saving::save_readable`, `config_update`). The window runs as the person and reads the
whitelist directly (`src/gui/changes.rs`, `src/gui/views.rs`), and so does every scan of an ordinary
user; a 0600 file made the window stop with "could not read the whitelist" (fixed in 0.40.45). It is
not secret: the default entries are in the public source, and approvals hold fingerprints of what
only root can read. The protection is that only root can change it: a password every time, a check
against root's own reports, and the nightly watch (see above). Do not change the mode.

## What a report from the helper may hold

The report of a scan as administrator goes to the window, which runs as the person, may be
compromised, and can save it. So it holds what root can see and the person cannot: names of files
and folders that only root can list, which programs run, which account did what. It never holds a
secret value. The fields that carry text from the system are `title`, `evidence`, `description` and
`subjects` of a finding, the notes, the gaps, and the command lines of connections and units in the
inventory. `scan::run_scan` passes all of them through `redact::text` once, after everything has been
judged on the original text, so a new check cannot leave one out. A hidden value reads
`<hidden>#1a2b3c4d`; the digits are made from the value and the computer's `machine-id`, so two
commands that differ only in a password stay apart. What is recognized (also listed at the top
of `src/redact.rs`):

* `NAME=value` with a name that says it is secret (`DB_PWD`, `API_TOKEN`, `PRIVATE_KEY`; not
  `PWD`, and not a key given as the file that holds it), also among several pairs
  (`?user=1&token=x`, `host=h;password=x`);
* the value of an option that names a secret (`--password x`, `--key=x`) and of `-u user:password`,
  `mysql -px`, `7z -px`, `smbclient -U user%password`, `sshpass -p x`, `redis-cli -a x`,
  `docker login -p x` and `ldapsearch -w x` (and OpenLDAP's other programs);
* the headers `Authorization`, `Proxy-Authorization`, `Api-Key`, `Private-Token` and `X-...` headers
  with a secret name, and a `Cookie` header to its end;
* curl's `-b`/`--cookie` when the value has a `=` (`-b cookies.txt` is a file and stays);
* the login part of a URL, which ends where the host does, at `/`, `\`, `?` or `#`
  (`https://x.example?mail=a@b.example` stays);
* the id and token of a Discord or Slack webhook and a Telegram bot's token in their addresses; the
  host stays (`https://discord.com/api/webhooks/<hidden>`);
* a GitHub or Slack token standing by itself (`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`,
  `github_pat_`, `xoxb-`, `xoxp-`, `xoxa-`, `xoxr-`, `xoxs-`, `xoxe-`, `xapp-`, with at least 16
  characters after the prefix);
* a secret key's value in JSON.

A secret typed in another way (a bare argument of a program the scanner does not know, an AWS key
id, a `/` in a URL's password) is not recognized. `tests/checks/redaction_checks.rs` shows the
forms.

## Known limits

* A program running as the person can start the helper with a request of its own, and the dialog then
  shows that request (see "The password is for the change that was shown"); it cannot change a request
  after the dialog is up. What also limits it: the narrowness of the requests, the check against root's
  own report, the password every time, and the nightly findings above, which tell High what is serious. `kernel.yama.ptrace_scope
  = 1` narrows it further (the scanner suggests it as `KERN-PTRACE-SCOPE`).
* Malware that already has root is outside all of this.
* The sandbox is made by systemd and is tried in the offline lab's helper test, not in CI.
* `/tmp` is writable for the read helper's tools; a Lynis that needs more is reported as not checked.

## Where it is in the code

`src/helper/mod.rs` (requests, checks, the changes), `helper/sandbox.rs`, `helper/serve.rs` (the
helper's side), `helper/window.rs` (the window's side); `src/whitelist_file.rs` (the lock of
whitelist changes, a change of the file, saving it whole); `src/night.rs` and
`src/watch.rs` (the nightly watch); `src/elevate.rs` (the terminal's sudo);
`packaging/deb/` (wrappers, policy). Tests: `tests/checks/helper_checks.rs`, `tests/helper_sandbox_checks.rs`,
`tests/checks/night_flow_checks.rs`, `tests/checks/watch_helper_and_guard_checks.rs`.
