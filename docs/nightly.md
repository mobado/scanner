# The nightly scan

The read-only systemd timer, the summary it leaves, the alert program and the desktop notification. Back to the [README](../README.md).

## Regular diff runs with a read-only systemd timer

```sh
sudo install -m 0644 packaging/scanner-diff.service packaging/scanner-diff.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now scanner-diff.timer
systemctl list-timers scanner-diff.timer
sudo systemctl start scanner-diff.service     # run once right away
journalctl -u scanner-diff.service
ls /var/log/scanner/
```

With the `.deb` all of this is already set up: the timer is enabled on first install and
the first run saves the baseline. The unit needs no baseline file to exist – the scanner makes
and uses it itself (`StateDirectory=scanner`, `LogsDirectory=scanner`), and runs with the deep PID scan.

The service runs with `ProtectSystem=strict` (the whole file system read-only except
`/var/lib/scanner`, `/var/log/scanner` and `/var/cache/scanner`), `ProtectHome=read-only`, `NoNewPrivileges=yes` and only these
capabilities: `CAP_DAC_READ_SEARCH`, `CAP_DAC_OVERRIDE` and `CAP_SYS_PTRACE` to read, `CAP_NET_ADMIN` to list
the firewall rules, and `CAP_SETUID`/`CAP_SETGID` to ask a person's session bus and sound server as that
person. Listing every eBPF program would also need `CAP_SYS_ADMIN`, nearly all of root, which is left out:
add it to `CapabilityBoundingSet` if you want it. A check that could not ask is listed in the notes as
**NOT CHECKED**, so that an empty check does not look like a clean one.
`PrivateTmp=no` is deliberate: otherwise the service would not see the real `/tmp`.
Critical findings give exit code 2 and the service is marked as failed. A scan that found nothing serious
but could not look at everything (a core module failed, or the baseline could not be read) gives exit
code 3, also marked as failed, and the summary says `incomplete`: an incomplete scan is never "ok". For e-mail or other
alerts, also about High findings, make `/etc/scanner/alert` (see below).

A run may take at most two hours (`TimeoutStartSec=2h`; `RuntimeMaxSec=` has no effect on a
one-shot service). A run that is stopped marks the service as failed, so the timer can start the
next one, whose report says at the top that the previous nightly scan did not finish
(`--nightly-mark`). If you installed the unit files by hand, install them again to get both.

## What the nightly scan found

The full reports in `/var/log/scanner/` can only be read as root; the newest 90 are kept
(`--keep-reports 90`). So that a finding at three in the night reaches you, each run also writes
a summary that everyone may read, `/var/cache/scanner/last-summary`:

```json
{"time":"2026-11-29T03:12:00+01:00","verdict":"attention","critical":0,"high":2,"medium":1,"low":5,"info":3,"previous_unfinished":false,"new_critical":0,"new_high":1}
```

It holds no names, paths or details. Everyone may read it, also a program that wants to know
whether it was found; that is the price of showing it without a password.

**The alarm to rely on is root's.** The desktop notification below is a convenience: it runs as
you, so a program running as you (which is what an intrusion may look like) can switch it off,
mark a result as already told or take over the desktop's notification service. Put your own
program at `/etc/scanner/alert`, which only root can change, and the nightly service runs it
after a run with High or Critical findings, and after one that left no result (failed, stopped
at the time limit):

```sh
sudo install -m 0700 -o root -g root /usr/share/doc/scanner/examples/alert /etc/scanner/alert
sudo nano /etc/scanner/alert     # e-mail, webhook, wall, the system log
sudo scanner --test-alert        # try it now, not on the night it is needed
```

It gets the arguments `VERDICT CRITICAL HIGH MEDIUM LOW INFO` (`alarm`, `attention` or
`failed`) and has 60 seconds. It is run without the service's sandbox. If it fails, the
service is marked as failed; adding or changing it shows up in the next comparison with the
baseline.

`--test-alert` runs the program once with the verdict `test` and made-up numbers (one Critical,
one High, both new), under the same checks of owner and permissions and the same time limit as
at night, prints what it answered and says whether it succeeded. It really sends whatever your
program sends.

**What is new.** The same High finding every night soon goes unread, so the program is also told
how many are new, in `NEW_CRITICAL` and `NEW_HIGH`: findings that are about something (a
[subject](usage.md#what-a-finding-is-about)) that the same rule did not report in the last night that
was passed on, so a second name redirected in `/etc/hosts` is new although the title is the
same. Findings without subjects are told apart by rule and title. A High finding that becomes
Critical is new; a Critical one that becomes High is not. If the program fails, that night is
not passed on and its findings stay new. The example is loud (system log as critical, `wall`)
for what is new, for a run without a result and for a test, and logs a short reminder otherwise.
The first night after installing 0.20.2 or 0.21.0 may count known findings as new once. The
known ones are kept in `/var/lib/scanner/known-findings` (root only).

**Silence does not mean that all is well.** A switched-off timer, a removed alert file or
package, or a computer that is off raises no alarm. Give the program a line that says only
`#scanner:always` (the example has it ready: remove one `#`) and it is run after every night,
with the verdict `ok` or `notice` after a quiet one. It can then ping a *dead man's switch*
outside the computer, such as healthchecks.io or a small script on another machine of yours,
which raises the alarm when the ping stays away. That is the only kind of alarm that still works
when somebody with root has silenced everything here (somebody who reads your program could also
send the ping themselves). The example contains the lines, commented out.

**If you send titles of findings on**, know that they can hold what an attacker chose, such as
a file name. Take them from the text report, where hidden characters are written out
(`src/display.rs`), escape them for JSON, and for a Discord webhook keep
`"allowed_mentions": {"parse": []}`, so that a file named `@everyone` pings nobody. The program
itself is only given numbers.

The summary is also used in two places:

* **The window** shows it at the top ("Nightly scan 29 Nov 03:12: 2 High") with *Show report*,
  which opens the full report. Without root it asks for your password first and opens a new
  window (`scanner --show-nightly`).
* **A notification** on your desktop when a run found High or Critical things, when a run did
  not finish, or when none has finished for three days. The user units
  `scanner-notify.path` (at once) and `scanner-notify.timer` (shortly after login, then
  hourly) run `scanner --notify-nightly` as you, which needs no root and needs `notify-send`
  (package `libnotify-bin`). Each result is told once. The `.deb` switches them on for every
  person, from their next login (not for system accounts such as the login screen's:
  `ConditionUser=!@system`); start them right away or switch them off for yourself with:

  ```sh
  systemctl --user daemon-reload
  systemctl --user start scanner-notify.path scanner-notify.timer
  systemctl --user mask scanner-notify.path scanner-notify.timer      # off
  ```

  With a hand installation, put `packaging/scanner-notify.*` in `/etc/systemd/user/` and run
  `sudo systemctl --global enable scanner-notify.path scanner-notify.timer`.

The scanner itself sends nothing anywhere; what leaves the computer is what your alert program
sends.
