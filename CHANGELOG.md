# Changelog

The current series. Older minor versions are kept in [docs/changelog/](docs/changelog/), one file each (`docs/changelog/0.39.md`, ...).

## 0.40.59
* **A connection no longer keeps its own copy of its process's whole command line** (`net_proc::Cmdlines`, `connection_cmdline`): each socket held the full text, so one process with 1.8 MiB of arguments and 900 sockets came to 1.6 GiB, and an ordinary user could have the nightly service (`MemoryMax=2G`) killed without a report. A connection now keeps at most 2 KiB of it, made once per process; a longer one ends with its full length and a digest, so two long command lines stay apart. Secrets are hidden on the whole text before it is cut, so a cut never leaves part of one in the clear. The scan's watchdog also no longer copies the lists of connections and files after each module (a report it writes has never made a baseline). `tests/connection_memory_checks.rs` (300 sockets each for two processes with 256 KiB of arguments kept 150 MB before).
* **Three more analyses take time in proportion to what they read** (`modules::substitution`, `redact`, `modules::persistence::pycode`): each saved variable was searched for in each word (`a1=$(wget);a2=$(wget);... echo b b b` of 256 KiB took 74 s), the closing quote was searched for again from every ` -\"` (512 KiB took 93 s, up to 520 s measured here), and every nested `getattr(` read its arguments to the end of the file (files are read up to 16 MiB), with each finding compared with all earlier ones. A line in an ordinary user's `~/.bash_history` or `usercustomize.py` could have the watchdog give up `persistence` and everything after it. Variables are now looked up by name, unescaped quotes are found once per line, brackets are matched once per file, and the loops of the substitution and Python analyses also stop at the module's time limit (the module then says it was stopped). What is found and hidden is unchanged. `tests/long_line_checks.rs` checks that twice the length takes about twice the time for these three and for combined patterns.
* **A process that runs itself again no longer drops out of the scan** (`procinfo::read_proc_checked`, new rule `PROC-PROGRAM-CHANGING`): a process whose program file changed while it was read was dropped without a word, although `execve` keeps its id and start time. One that ran another program at every reading (eight copies taking turns, read in 3 of 5,000 tries) was missing from the process and network checks, and its connections had no owner. A process with the same start time that runs another program is now read again, up to five times; a program that runs another once when it starts is then read as the second, and is no finding. One that changes at every reading is kept with what belongs to the process (its user, parent, start time and sockets), nothing of any of its programs (file, name, command line, environment) and nothing read later, so that two programs are never mixed, and is a Medium finding. A new process with the same id is left out as before. `tests/exec_change_checks.rs`.
* **The report of a night whose scan hung holds what the nightly watch found** (`night::NightWatch::found_before`, `main::on_hang`): a changed whitelist or baseline is found before the scan and was added only after it, so when the watchdog ended a hung scan, `CFG-WHITELIST-CHANGED`, `CFG-BASELINE-CHANGED` and `CFG-WHITELIST-BROKEN` were missing on just that night. The watchdog's report and summary now hold them, with secrets hidden as usual. Nothing is recorded for the next night, so the change is told again then. `tests/night_flow_checks.rs`.

## 0.40.58
* **Each module has a time limit, and a module that hangs no longer takes the whole scan with it** (`src/deadline.rs`, `scan::TimeLimits`, `module_time_limit_secs`): a module that looped or waited for a disk that never answered held up the scan until the nightly service (2 hours) or the helper (40 minutes) was stopped, and then there was no report at all. Now:
  * A module may run for `module_time_limit_secs` (600 by default; kept between 60 and 1,800, never 0 and never unlimited). At its limit it stops softly: folder walks, loops over files, lines and processes, the analysis of a command line and the programs it started (stopped, and none started after the limit) all ask the time. Its status is `stopped`, and what it saw is in the report. debsums and Lynis run beside the modules with their own limits and are not stopped when a module's time is up.
  * All modules together fit in the time they run in: 35 minutes in the helper (of its 40) and 100 minutes in the nightly run (of the service's 2 hours), with time left for the steps after the modules and the report. A module with no time left is `not checked`.
  * A module that has not ended a minute after its limit is given up by a watchdog: it writes the report and the summary of the modules that had finished (the one that hung and those after it `not checked`), and then ends the process and the programs it started. The report is written before the process ends. The helper answers the window with that report. The window's own scan (without the helper) only has the soft stop.
  * A stopped or unchecked module makes the scan incomplete: exit code 3 (unless something High or Critical was found), the verdict "Scan incomplete – this is not a clean result", the summary marked incomplete and `/etc/scanner/alert` run. No baseline is saved, completed or updated from such a scan, also not by hand with `--baseline-save`.
  * A stopped module reports nothing as gone since the baseline (`baseline::compare_partial`): `BASE-PERSIST-REMOVED`, `BASE-SUID-REMOVED`, `BASE-UNIT-DISABLED`, `BASE-PACKAGE-REMOVED` and `BASE-ACCOUNT-REMOVED` are left out for it, and a note says so. What it saw that is new or changed is still reported.
  * `tests/time_limit_checks.rs`, with seconds for minutes (only on a test root): a module that loops over lines without walking folders is stopped softly; a module that never answers leaves a report and a summary that raises the alarm, and the baseline is untouched; a hung command line scan (the binary) writes both and ends with exit code 3; a stopped persistence module reports nothing as gone; with every module slow the scan stays within the time of all modules; and the limits fit in the helper's and the service's time.

Lab tests run for 0.40.58: `as-scanlab.sh clean` (7 of 7 clean) and `as-scanlab.sh helper --desktop all` (30 checks passed on KDE, GNOME and Xfce).

## 0.40.57
* **The password dialog's text reaches the helper unchanged** (`helper::sandbox_arguments`): `systemd-run` expanded `$$` and `${...}` in the helper's arguments, so the text the dialog showed (`--described=`) could differ from the one the helper compared the request with, and a finding with `$$` or `${...}` in its title could not be hidden. `systemd-run` is now given `--expand-environment=no`. `tests/helper_sandbox_checks.rs` sends `$$`, `${X}`, `${text with spaces}`, `$HOME`, `$(id)` and backquotes through a real `systemd-run --user` (skipped where there is none).
* **One long line can no longer stop the scan** (`modules::common::analyze_command`): the netcat check started over at every `nc` in a line, so a line that repeated `nc ` took time by the square of its length (512 KiB took 36 s; a shell history is read up to 4 MiB), and an ordinary user could run the nightly scan into its time limit. It now goes through the line once, with the same findings. A line longer than 1 MiB is analyzed in its first 1 MiB, and the rest is reported as a gap of the module. The same kind of search was looked for in `substitution.rs` and `redact.rs`: twelve repeated patterns take well under two seconds for 4 MiB there. `tests/long_line_checks.rs`.
* **One process can no longer spoil the whole report** (`redact::spaced_arguments`, `redact::hide_known`): a secret with spaces from any process's command line was hidden wherever its characters stood in any finding, so a process started with `--password " "` had every space of the report replaced, and approved findings showed again. Such a value is now hidden only where it follows its option (`--password `, `--password=`, `-p` for mysql), that is where that process's command line is quoted; the scanner's own text is not touched. `tests/redaction_checks.rs` (a scan with such a process leaves the other findings as they are, and a real password with spaces is still hidden).
* **The listener on a user's bus is read within fixed limits** (`modules::wallet::listen_with`): what `dbus-monitor` printed was read with no limit on a line, on the whole or on the queue, and the user's own programs choose what it prints, so they could fill the memory until the nightly run was killed. A line is now read up to 64 KiB, the output up to 64 MiB, and at most 1,024 lines wait to be looked at (then the reader waits). When a limit is reached, listening stops and the report says so as a gap. `tests/listen_checks.rs` (200 MB without a line break: it stopped after 30 s and held it all in memory before; now it stops at once).
* **A removed package is no longer dropped from the automatic baseline while the scan finds something serious** (`autobaseline::refresh_upgraded_written`): the check that holds the baseline back (a Critical or High finding, apt's sources or keys changed) was asked only when there were upgrades, so a removed package was struck out even then. It is now asked before any change of the baseline in that step, and nothing is written when it refuses. `tests/baseline_refresh_checks.rs`.
* **Protection that is gone is reported** (`baseline::compare`, `pkgverify`): the comparison with the baseline looked only at what is there now, so an uninstalled package or a switched-off unit gave no finding. New rules `BASE-PACKAGE-REMOVED` and `BASE-UNIT-DISABLED`: Medium; High for what protects the system (auditd, AppArmor, ufw, firewalld, nftables, fail2ban, AIDE, unattended-upgrades, debsums, rkhunter, chkrootkit, usbguard, apt's daily timers and scanner's own timers); Low for a unit link in a home folder. When apt's or aptitude's history shows that apt removed the package after the baseline, the ordinary ones are one Info finding with the list, and a protecting one is Medium, never High: whoever had root could have run apt too. A unit is explained the same way when its unit file is gone and the folder of its link was last changed while apt was removing packages. A link this scan may not look for is a gap, not a finding. A clean nightly scan as root strikes a switched-off unit out of the automatic baseline, as it does a removed package. `tests/removed_protection_checks.rs`, `tests/baseline_refresh_checks.rs`.
* **More common forms of secrets are hidden, in the commands to verify too** (`redact`, `Finding::hide_secrets`, `verify::Line::change_values`): `DB_PWD=`, `MYSQL_PWD=`, `PRIVATE_KEY=`, `AWS_SECRET_ACCESS_KEY=`, `--key=`, `--key x`, `--private-key=`, `redis-cli -a x` and `docker login -p x` (also podman) were shown as typed, and the commands of "Check it yourself" were not hidden at all. Not touched: `PWD=` and `OLDPWD=`, `docker run -p 8080:80`, a key given as its file (`--private-key=/etc/ssl/private/site.key`, `openssl -key site.key`), public keys, `KEYMAP=`, `--keyserver`, and a bare `"key":` in JSON. A command to verify is built again from its parts with the hidden value as one quoted word, so it still runs and reads as built (it may then find nothing, as the secret is not in it). An approved finding whose text holds one of these forms shows again once. `tests/redaction_checks.rs`.
* **The lab's helper test hides a finding through the whole chain** (`scripts/offline-lab`, `SCANNER_LAB_HIDE` in the window): it only ran scans before, never a change of the whitelist. On KDE, GNOME and Xfce, the window now hides a finding the way the "Hide" button does, through the change helper and the desktop's password dialog: a SUID program named `lab-hide-me $$ ${X} ${text with spaces}`. Three new checks: `hide-dialog-text` (the text polkit hands the dialog, read on the system bus, names the change with the name as it is), `hide-helper-done` (the helper took it, so it was what the dialog showed) and `hide-result` (root's whitelist holds it, the finding is gone from the window's report and the window said so). The window's lab note now also holds its status line, and with `SCANNER_LAB_HIDE` the window runs every module, the file system checks included (off by default, and the only ones that see the SUID program; the first lab run failed the three checks on every desktop for that reason).
* **A package file that is really gone is a finding** (`external_tools::settle_missing`, `seen_to_be_gone`): files of the running kernel and of a package with nearly all files "missing" were always taken as not seen, even when the file had been removed. A missing file stays `EXT-DEBSUMS-MISSING` when the scanner itself sees that it is not there and the nearest folder above it that is there can be listed and holds something; an empty folder (a file system that is not mounted, or one a sandbox hides) still counts as not seen. `tests/debsums_unseen_checks.rs`.
* **dpkg's index takes about half the memory** (`sys::dpkg_index`): a package's name was stored again for every file it lists and every checksum, and each path twice. Names and paths are now kept once and shared; on a desktop with half a million listed paths the index went from about 330 MB to about 170 MB. `tests/dpkg_index_checks.rs`.
* **The file system walk no longer makes a string for every file it asks about** (`Config::is_fs_excluded`): each excluded folder was written out again with a `/` for every path; it is now compared in place, with the same answers. `tests/fs_exclude_alloc_checks.rs` (190,000 allocations for 80,000 questions before, none now).
* **The whitelist's lock and its change and save are a module of their own** (`src/whitelist_file.rs`, out of `helper/`): the lock of whitelist changes, a change of the file as it is on disk, and saving it whole. The helper keeps the requests and how each is checked, and calls it; the nightly run, the command line and the window take the lock from there and no longer depend on the helper for it. No behaviour changes.

Lab tests run for 0.40.57: `as-scanlab.sh clean` (7 of 7 clean) and `as-scanlab.sh helper --desktop all` (30 checks passed on KDE, GNOME and Xfce, the three new hiding checks included; a first run failed those three everywhere because the window did not run the file system checks, fixed above).

## 0.40.56
* **The check of `getent` no longer runs `getent` again without end** (`trust::nss_has_members`): when `/`, `/usr`, `/usr/bin` or `getent` itself was writable by a group with no members in `/etc/group` (`root:root 0775`, say), checking `getent` asked the name service, which checked `getent`, until the stack ran out and the process was aborted; the nightly run, the helper and the window all died that way, and `catch_unwind` cannot catch it. The check of `getent` now never asks the name service: a group that may write on the way counts as having other members, `getent` is not run and is reported (`SCAN-TOOL-CHANGEABLE`). The other group checks are as before. `tests/getent_recursion_checks.rs` reproduces the stack overflow in a user namespace (`bwrap`) and is skipped where one cannot be made.
* **The window no longer keeps a change that could not be saved** (`helper::change_file`, used by `gui::changes`): the window changed its own configuration before saving, so after "Nothing was hidden" the finding was still hidden in the next scan. A change now starts from the whitelist file as it is on disk at that moment (so a line edited by hand since the window was opened is not written over), and the window takes the new configuration only when the file has been saved; a file that cannot be read is left alone. `tests/window_whitelist_checks.rs`.
* **Downloaded code run through a substitution is Critical** (`modules::substitution`): `curl URL | sh` was, but `sh -c "$(curl URL)"`, `bash <(curl URL)`, `source <(curl URL)`, `eval \`wget -qO- URL\``, a downloaded command (`$(curl URL)`), a here-string or redirect into a shell, `echo "$(curl URL)" | sh` and a variable set from a download and then run gave no finding. Saving the output in a variable, printing it, comparing it or passing it to a script as data does not. Tests in `tests/command_analysis_checks.rs`.
* **A package upgrade no longer explains a SUID bit or a switched-on service it did not set** (`pkgverify::apply`, `explain_enabled_units`): the right checksum and a package upgraded since the baseline says nothing about who set the bit or made the link, so a hand-set SUID bit on `/usr/bin/cp` was lowered to Low and taken into the baseline, and a service switched on by hand disappeared from the report. A SUID/SGID finding or an enabled unit is now explained only when the file's or link's change time falls within an apt or aptitude run; otherwise it keeps its level and nothing is taken into the baseline. A package installed with `dpkg -i` or from a file leaves no such run, so its new SUID files and services stay reported until you have looked. `tests/upgrade_evidence_checks.rs`.
* **The journal is verified in the nightly run too** (`integrity::JOURNAL_TMPDIR`): `journalctl --verify` makes temporary files in `/var/tmp`, which the nightly service (`ProtectSystem=strict`) may not write, so every file came back `FAIL ... (Read-only file system)` and the journal was a gap. Only that call now gets `TMPDIR=/run/scanner`; `/var/tmp` is not opened to the service. The mechanism was reproduced with a read-only `/var/tmp` (`bwrap`), not read from a nightly report of a real computer. `tests/helper_sandbox_checks.rs` compares what the nightly service and the helper may write, both ways.
* **Secrets are hidden in every finding, note and gap** (`src/redact.rs`, run once by `scan::run_scan` after everything has been judged on the original text): cron lines and command lines were quoted as they were, and the hiding that existed missed two spaces or a tab after `--password`, quoted passwords with spaces, `mysql -pX`, `sshpass -p X`, `curl -uname:password`, `X-Api-Key:` and passwords in JSON. A hidden value reads `<hidden>#1a2b3c4d`, the digits made from the value and the computer's `machine-id`, so two different commands keep two subjects. **Approvals:** an approved finding whose text holds a secret (or `<hidden>` from before) shows again once, because its text changed; approve it again. Other approvals are not affected. A value typed as a bare argument of a program the scanner does not know is not recognized. `tests/redaction_checks.rs`.
* **Changed polkit, system bus and boot image files are High** (`external_tools::debsums_severity`): under `/usr/share/polkit-1`, `/usr/share/dbus-1/system-services` and `/usr/share/initramfs-tools` they were Low and folded into "documentation/data files differ". Each is now a finding of its own. Documentation and themes stay Low. `tests/debsums_place_checks.rs`.
* **Packed logs and package lists are read up to a limit** (`apt_history::unpack`, `packages::read_list`): what a `.gz` unpacked to was held or read without bound, so a small file on a disk examined with `--root` could fill the memory. Unpacking now stops at the limit of other large files (256 MB) and a line of a package list at 1 MB; what is left out is said in the report. `tests/packed_limit_checks.rs` and a test in `packages.rs`.
* **The change helper reads the saved reports only as far as it has to** (`helper::Vouching`): every saved scan was read and parsed for each change. They are now read one at a time, the newest first, until the answer is settled. A newer scan that covered the module still makes an older finding gone. Test in `tests/helper_checks.rs`.
* **The newest nightly report is the one written last** (`nightly::reports_in`): the newest was chosen by the local time in the file name, so a report written while the clock was wrong stayed "newest" and was never thinned out. Reports are now ordered by when the file was written, and one dated in the future counts as the oldest. Test in `tests/nightly_checks.rs`.
* **One dpkg index for a whole scan** (`SysRoot::dpkg_index`): it was read again after two minutes, so a long scan could judge files of one report by two versions of dpkg's records. It is now kept until the next scan starts. `tests/dpkg_index_checks.rs` (the slow test is run by hand with `-- --ignored`).
* **Check-it-yourself commands work on Debian 13** (`auth_logs`, `integrity`, `history`): they offered `last`, which a standard installation does not have. They use `journalctl`. The scanner does not read wtmpdb, where Debian 13 keeps logins; `docs/CHECKS.md` says so. `tests/verify_tip_checks.rs`.
* **Comments on the right functions, and an English placeholder** (`helper`, `sys`, `common`, `autobaseline`; `at -c <job-number>` in `cron`).
* **The files of the core no longer depend on each other in circles.** `trust` does not depend on `external_tools`, and `external_tools` does not depend on `helper`; `walk.rs`, `mounttable.rs` and `dpkg_index.rs` now belong to `sys/`, and what is told about a process with the scan's settings is in `claims.rs`. The layer test finds such circles. No behaviour changes.

Lab tests run for 0.40.56: `as-scanlab.sh clean` (7 of 7 clean), `as-scanlab.sh clean --desktop all` (6 of 6 clean) and `as-scanlab.sh helper --desktop all` (22 passed).

## 0.40.55
* **`check_systemd` is seven functions** (`persistence::systemd`, a pure split; the behaviour is the same, which the persistence tests show): the folders, finding the unit files, following a unit link, reading one unit and the findings of one unit were 300 lines in one function. `tests/function_size_checks.rs` keeps each function of the file under 140 lines.

* **`correlate::link` is seven functions** (a pure split; the behaviour is the same, which the correlation and offline tests show): grouping the running programs, reading the files that start things, collecting the signs of one program (`signs_of`, with `Signs::is_case` deciding whether they add up), building the finding (`same_program`) and the text that goes with each combination (`what_it_means`) were 330 lines in one function. The function-size test now covers `correlate/mod.rs` (140 lines).

* **`check_socket_owner` is a small struct with one method per rule group** (`net_proc::SocketOwner`, a pure split; the behaviour is the same, which the network tests show): what is worked out once for a socket and its process (shell, interpreter, standard input, loopback) is in the struct; `established`, `listening` (with `is_unexpected_listener` and `report_unknown_listener`) and `odd_place` hold the rules. The function-size test covers `net_proc/mod.rs` (130 lines).

* **`run_scan` is six functions** (`scan.rs`, a pure split; the behaviour is the same, which the scan tests show): the modules with the external tools beside them (`run_modules_and_tools`, with `slow_note`), the steps after the modules (`steps_after_modules`), what was left out (`left_out_notes`) and the debug check of the verify commands (`check_verify_commands`) are functions of their own. With this the six long functions of M4 are split, and the function-size test covers all six files.

* Lab tests run for 0.40.55: `as-scanlab.sh clean` (7 clean, 0 other verdicts), since 0.40.54 was published without one. The helper and desktop labs were not run: the helper, the windows and polkit are not touched, and 0.40.53's were clean.

## 0.40.54
* **`NET-HIDDEN-PID`: the protections against a misread list no longer blind the check** (`net_proc::parse_sched_list`, `hidden_level`): (1) a task that the list names at two looks on a running system (the second look drops what ended meanwhile) is High, not Medium; Medium stays for a list read once (a root that is not the running system) and nothing else that knows the number. (2) Twenty or more tasks, and a fifth of the list, missing from `/proc` is no longer only a note, which would also have hidden a real mass hiding on a small machine: it is one finding at High that says that either the list could not be read right or a great many processes are hidden. (3) The kernel writes a task's name as it is, so a name with a line break makes a row of two lines. Such a row is read as one (the PID stands where the header says, the line break counting as one byte of the name), many of them cannot make the list not understood, and a name with a line break or another control character is a finding in itself, `NET-TASK-NAME-ODD` (High): nothing but a program that sets its own name does that, and it is what breaks a line by line reading. (4) Every table counts: a later table without a header has its rows counted as not understood, and the note says that a table has no header. Tests: `tests/sched_table_checks.rs` (12). Not done: real excerpts of `sched/debug` of Debian 13's default kernel and of a kernel with the weight column as test data, since the file needs root and debugfs and none was at hand; the tables are made as the kernel prints them (`%15s %5d`), and real ones can be added to the test when someone has them. Lab tests run: see the end of this section.

* **The defaults have one source; the shipped example is checked against it** (`tests/config_versions.rs`): the built-in defaults (`src/config/defaults.rs`) and the example that the package ships (`packaging/whitelist.toml`) were two lists kept by hand, and had drifted: the example had `vgpreload` where the defaults name the six Valgrind libraries, and lacked `libtcmalloc_minimal`, `libsteam_api` and the port 5230. A test now fails when the two differ and says which settings; `cargo test --test config_versions -- --ignored refresh_the_shipped_example` writes the example again from the defaults and keeps its comments. The example is refreshed. Lab tests run: none needed (the example is documentation and the test is a test).

* **`compare_with` is seven functions** (`baseline::compare`, a pure split; the behaviour is the same, which the baseline tests show): 292 lines that went through the kinds of things a baseline holds one after the other are now one function for each (`compare_suid`, `compare_file_programs`, `compare_listeners`, `compare_persistence`, `lower_own_desktop_settings`, `compare_access_and_boot`, `lower_what_the_baseline_did_not_track`) with what they share (`Comparing`: the baseline, the inventory, the modules of this scan, where the baseline is from) named, and `compare_with` itself is 25 lines that say in which order they run. `tests/function_size_checks.rs` keeps a split file split. Lab tests run: see the end of this section.

* **`proc_audit::run` is four functions** (a pure split, the behaviour is the same, which the process tests show): the loop over the processes did 240 lines of checks of one process after another. `audit_process` (malware names, library paths, processor time, memory that can be written and run, the program's place, a deleted or replaced program), `audit_preload` (`LD_PRELOAD`) and `audit_place` (the working directory in shared memory, root from an odd path) each take the process and say what they need; `run` is 49 lines that go through the processes and then the checks of the system. A process with no program file is passed over by all three, as before. Lab tests run: see the end of this section.





## 0.40.53
* **The rule registry is in code, not read from the documentation** (`src/rules/table.rs`, `rules::rule`): `rules.rs` parsed `docs/CHECKS.md` every time the program ran, and the table decided `known`, `can_be_serious` and `within`: whether hiding a rule needed its id typed, whether the nightly run told a whitelist change as High or Info, and which findings `ignore_rules` may hide. A misspelling or a changed layout in the page changed that without anything showing, and a family row such as `PERS-SSHD-*` made every id with that start a known rule that could be hidden (`PERS-SSHD-ANYTHING`). The registry is now a table of the 378 rules by their exact ids, each with the highest level, and whether it may be hidden is a property of the entry (`UNHIDEABLE`); the family row is the fifteen ids the source writes. `docs/CHECKS.md` is not read by the program any more: a test reads it and fails when it and the table differ (a rule in one and not the other, or another highest level), and the tests that every id written in the source is in the table, and every id in the table is written in the source, hold for exact ids. `hide-rule` accepts only exact ids. `AGENTS.md` and `docs/module-map.md` say where a new rule is added. Tests: `tests/rules_checks.rs`, `tests/helper_checks.rs`. Lab tests run: see the end of this section.
* **Notes of searches that stopped early, and the index of a home folder, belong to the system that is scanned** (`SysRoot::note_cut_short`, `take_cut_short`, `take_cut_user_places`, `memo`, `forget_scan_notes`; `capped` and `cut_short` take the system): they were variables of a thread (`thread_local!` in `common.rs`, `cutshort.rs`, `homeindex.rs`), which `run_scan` and the tool thread had to take out and empty in the right order, which a module's own thread would have lost without anything showing, and which a caught panic left half full. They are kept with the system, like the read log, so no thread can lose them and a scan starts with none (`forget_scan_notes`). The reports are the same. Not moved: the notes of the external tools (`external_tools::note_changeable`, the "did not finish" notes of `cutshort`), which are made by code that has neither a collector nor a system (`external_tools::run`, started from some sixty places); they stay per thread, and `run_scan` takes them where the tools run, until the tools are given what they need to hand. Test: `tests/scan_state_checks.rs`. Lab tests run: see the end of this section.
* Lab tests run for 0.40.53: `as-scanlab.sh helper` (22 passed), `clean` (7 clean, 0 other verdicts) and `clean --desktop all` (6 clean, 0 other verdicts).

## 0.40.52
* **Fix: `NET-HIDDEN-PID` read the wrong column on newer kernels, and gave 867 High findings** (`net_proc::parse_sched_table`): the PID of a row of `/sys/kernel/debug/sched/debug` was the first whole number that is followed by a decimal number, and a kernel with a `weight` column puts the weight (1048576, the default) between the PID and the `vruntime`, so the weights were taken for PIDs and every task looked hidden (on a Debian 13 computer with kernel 7.3.4: 867 High findings, among them "PID 1048576"), while the real comparison with the scheduler no longer worked. The PID is now the whole number that ends under the header's `PID` (the kernel prints it right-aligned there; a PID with more digits ends a little to the right), whatever columns come before or after and however many words the task's name has. A table whose header has no `PID`, or of whose rows a tenth do not have a PID where the header says, is not understood: a note that the comparison was skipped, never findings. Far too many tasks missing from `/proc` (twenty, and a fifth of the list) are taken for a misread list: a note, not hundreds of High. And a task that only the scheduler's list knows, with nothing in `/proc` about its number, is Medium (High when `/proc/<pid>/status` answers for it); a hidden process that the deep check finds is High as before. Tests: `tests/sched_table_checks.rs`, with tables made as the kernel prints them (`%15s %5d`) for the default 6.12 kernel and for one with a weight column: no real file from a computer was read, since the list needs root and debugfs. Lab tests run: see the end of this section.
* **Lab tests run for 0.40.52** (the .deb as built, on 2026-12-20): `clean`: all 7 programs clean, nothing at High or Critical. `helper --desktop all` and `clean --desktop all` were not run: nothing in the helper, the window or `desktop_session` was changed.

## 0.40.51
* **Documentation: `elevate.rs` describes what it does** (the root process is started as `sudo -n -- <program> <flags> --no-sudo`, not through `env`; the display variables went with the window). Lab tests run: none needed (a comment).
* **Fix: the clean-up of earlier scans could remove a newer scan** (`helper::keep_earlier_scan`, `earlier_scans`, `newest_first`): the files were named with the local time and sorted as text, so a name that was taken (`...-1.json`) sorted before the one without a suffix, and the hour that comes twice when the summer time ends sorted wrong; the six that are kept are then not the newest. They are now ordered by when the file was written (a moved file keeps it), then by a fixed-width count in the name, and named with the time since 1970 in nanoseconds (no time zone). Tests in `tests/helper_checks.rs`: names made as the old version made them, equal times, and nine scans of which the six newest are kept. Lab tests run: see the end of this section.
* **Fix: a shell history's secrets were copied into the report** (`persistence::history::check_histories`, `secrets::hide_command_secrets`): the commands that somebody typed (a token in a header, `curl -u user:pass`, `--password x`, a password in a URL) went into the evidence and the subjects of `PERS-HISTORY` as typed, in a report from root that the window, which runs as the person and may be compromised, receives and may save. They go through the same hiding as the other modules' quotes, with the options and headers that a history holds added. `docs/privilege-separation.md` says which fields of a report may hold what only root can read, and that no secret value is among it. Tests: `tests/history_secrets_checks.rs`. Lab tests run: see the end of this section.
* **Fix: `sudo` is added to the commands that need root by their own parts** (`Verify::as_root`, `Line::sudoized`; `finding::sudoize` is gone): the text of a command was searched for "sudo", which `visudo` and any path under `/etc/sudoers.d` contain, so `visudo -c` was shown without `sudo` and failed for an ordinary user, and the text was cut at `; ` and ` && ` also inside a quoted value from the system, so a value could be changed or the wrong file checked. Now each command of a line (a join that is a part, or `; ` or ` && ` in the fixed text outside quotes) is judged by how it starts, a value from the system is one word that is never cut or searched, and the intended words are those of the parts. A line read back from a saved report is not guessed at. Tests in `tests/integration_test.rs`. Lab tests run: see the end of this section.
* **A quicker scan does not make a deep finding "gone"** (`helper::vouched`, `Report::deep_pid_scan`): a newer scan of the same module replaced an older one at once, so a `NET-HIDDEN-PID` from the night's deep scan could not be hidden after an ordinary scan in the window, which never looked that deep, and the message said that the finding was gone. The report now says whether the deep check was asked for, and a newer scan counts only if it looked at least as much: the module, the deep check if the older one had it, and the tools that the older one ran. Test in `tests/helper_checks.rs`. Lab tests run: see the end of this section.
* **Group members from the name service count too** (`trust::nss_has_members`, `Accounts::nss`): a group that `/etc/group` shows empty can have members through sssd, LDAP or NIS, and a file that such a group may write was judged "only root's". For a group with no one else in the local lists, `getent group GID` is asked (once for each group, 5 s at most, with an empty environment); if it cannot be asked the group counts as having others, as a damaged line does. Limit, also written in the code: accounts whose *primary* group is this one only through the service cannot be listed when the service does not allow listing its accounts (the usual setting), so they are not found. Tests in `tests/trust_checks.rs`. Lab tests run: see the end of this section.
* **The password is for the change that the person saw** (`helper::describe`, `is_what_was_shown`, the wrapper `scan-helper-change`, the polkit message): the window may be compromised, and it wrote both the request and, as far as the dialog went, nothing the person saw: the polkit message was fixed, `confirm_rule_id` came in the same JSON, so a window could turn a harmless "Hide this finding" into `hide-rule` of a serious rule, `show-everything` or `acknowledge-watch` while the password was typed. Now `pkexec` is started with the description of the request as the wrapper's argument, the dialog shows it (`$(command_line)`), the wrapper hands it on as `--described=`, and the helper refuses a request on its standard input that does not have exactly that description. The text is made of the request's own words, cleaned of control and direction characters, and ends with a hash of the whole request. The sentences about `confirm_rule_id` and "Known limits" in `docs/privilege-separation.md` and the module comment are corrected: it guards against a mis-click only. Tests in `tests/helper_checks.rs`. Not done: the offline lab has not looked at how the KDE, GNOME and Xfce polkit agents show the text on the screen (see the note in the privilege-separation document); the lab's helper test runs a scan, which is a look. Lab tests run: see the end of this section.
* **Lab tests run for 0.40.51** (the .deb as built, on 2026-12-20): `helper --desktop all` (kde, gnome, xfce): passed, 22 of 22 checks, with the new wrapper and polkit message in place (the lab's checks run a scan, which is a look; it does not exercise the dialog of a change, and not how each desktop's polkit agent shows the text); `clean`: all 7 programs clean, nothing at High or Critical. `clean --desktop all` was not run: nothing in `desktop_session` was changed.

## 0.40.50
* **Fix: the sandbox hid the kernel's modules from debsums** (`helper/sandbox.rs`, `scanner-diff.service`): `ProtectKernelModules=yes` makes `/usr/lib/modules` inaccessible, and debsums then reported every module file as missing: 8,466 Low findings on a real computer, also for the kernel that was running, and a changed module would have been "missing/Low" instead of "changed/Critical", in the window and in the nightly run. Both now use `SystemCallFilter=~@module` instead (loading a module stays impossible, as `CAP_SYS_MODULE` is not in the capability set either), and a test keeps the helper's sandbox and the service alike on this. And what debsums says is missing but could not be seen is not a finding (`external_tools::settle_missing`): files of the kernel that is running (`uname -r`), and files of a package of which nearly all (90 %, at least 10) are said to be missing, are one gap that says that they could not be seen; a changed file is still reported (a kernel module: Critical). Tests: `tests/debsums_unseen_checks.rs`, `tests/helper_sandbox_checks.rs`. The offline lab's helper test has a new check, `kernel-module`: a kernel module changed by one byte must be a Critical finding in a scan through the helper's sandbox, with no module file called missing (the test machines get debsums and jq). Lab tests run: see the end of this section.
* **Fix: switching ufw on was the most serious thing in a report** (`persistence::record_system_files`, `baseline::compare`): `/etc/ufw/ufw.conf`, `user.rules` and `user6.rules` were recorded as persistence files, so a person who turned the firewall on got `BASE-PERSIST-CHANGED` at High, although a firewall rule starts no program. They are no longer recorded, and a baseline from an older version that holds them is not compared on them: the firewall's own comparison (`BASE-FIREWALL-ON`, `BASE-FIREWALL-RULE`) judges them, where a rule that opens something is reported and one that closes, or switches the firewall on, is not. Tests: `tests/firewall_files_checks.rs` (a file that does start something, `/etc/cron.d`, is still a persistence change). Lab tests run: see the end of this section.
* **The scanner's own administrator dialogs say that they are the scanner's** (`auth_logs`, `AUTH-POLKIT-FAILED`, `AUTH-PKEXEC-DENIED`): a cancelled dialog, or a wrong password, for `org.scanner.helper.*` or `/usr/libexec/scanner/scan-helper-*` was told as if someone else had tried to become administrator. The findings are still shown, with "(all of them the scanner's own)" or "(some of them ...)" in the title and the reason in the text. Tests: `tests/scanner_dialogs_checks.rs`. Lab tests run: see the end of this section.
* **Shell words are not taken for programs in the files that start things** (`correlate::starts::bare_name`, `defined_functions`): the note "N program name(s) ... were not found" listed `elif`, `command`, `Please`, `has_option` and `errormsg` from `/etc/X11/Xsession`. The shell's keywords (`elif`, `until`, `in`, `select`, `function` ...) and built-in commands (`command`, `type`, `read`, `local`, `trap` ...) are not programs to look for, and neither is a function that the script defines itself (`has_option() {`, `function errormsg {`). A name that is none of these and found nowhere is still said. Tests: `tests/start_path_checks.rs`. Lab tests run: see the end of this section.
* **`guarded_step` no longer copies the findings before each step** (`scan::guarded_step`): it keeps the length and cuts off what the step added when it fails (0.40.49 measured the copy at about 5 ms for 8,500 findings, growing with the findings). A step changes some findings in place, each whole in itself, so a failed step leaves at worst some findings with part of what it would have added; one that had taken findings away cannot be put back, and the gap says that findings may be missing. The reasons, and why a failed *module* keeps its partial findings, are in the comment. Test: `tests/watch_helper_and_guard_checks.rs`. Lab tests run: see the end of this section.
* **The change log is split by minor version** (`CHANGELOG.md`, `docs/changelog/`): 158 kB in one file was a lot of context for whoever read or changed it. `CHANGELOG.md` keeps the current series (0.40.x), and each older minor version is a file of its own, `docs/changelog/0.39.md` and so on, with the sections as they were; the package installs them under `/usr/share/doc/scanner/changelog/`. A test fails if a version is lost or told twice, an older series is left in `CHANGELOG.md`, or the newest heading is not the version that is built; the version check and the release checks (`scripts/check-version-bump.py`, `scripts/test_release_checks.py`) were run and pass. Lab tests run: none needed (documentation only).
* **Lab tests run for 0.40.50** (the .deb as built, on 2026-12-19): `helper --desktop all` (kde, gnome, xfce, with the machines built again, now with debsums and jq): passed, 22 of 22 checks, among them the new `kernel-module` on all three (a kernel module changed by one byte is a Critical finding through the helper's sandbox, with no module file called missing); `clean`: all 7 programs clean, nothing at High or Critical. `clean --desktop all` was not run: nothing in `desktop_session` was changed. No separate lab test of the nightly run exists; the sandbox of the nightly service is checked against the helper's by a test (`tests/helper_sandbox_checks.rs`).

## 0.40.49
* **Fix: the helper could be made to believe that it was in its sandbox** (`helper::cgroup_is_sandbox`): any path segment named `scanner-helper-<digits>.service` counted, so a service that a user started in their own manager (`systemd-run --user --unit=scanner-helper-1`) and started `pkexec` from made the helper skip the sandbox without a word. Only `/system.slice/scanner-helper-<digits>.service` counts now, where only root can start a service. Test: paths below `user@1000.service` and other slices are refused. Lab tests run: see the end of this section.
* **A program the scanner starts gets an empty environment** (`external_tools::trusted_command`, `vetted_command`): before, only `PATH`, `LC_ALL` and `LANG` were set and everything else (`LD_PRELOAD`, `BASH_ENV`, `ENV`, `GZIP`, `PERL5LIB` ...) was inherited, except in `run` and the helper's `journal`. Now every start clears it first; the alarm program gets `HOME`, the service's `SERVICE_RESULT` and what `run_with_env` adds. Test: planted variables do not reach `/usr/bin/env` through any of the three ways of starting a program. Lab tests run: see the end of this section.
* **A scan's notes of changeable programs belong to the scan** (`external_tools::note_changeable`, `forget_changeable`): the list was a process-wide `Mutex` while the other notes of a scan are per thread, and `run_scan` did not empty it, so a program noted before a scan was blamed on it (`SCAN-TOOL-CHANGEABLE`), and one test could take another's notes. It is per thread now and emptied when a scan starts. Tests: `tests/scan_state_checks.rs`. Lab tests run: see the end of this section.
* **Documented: the whitelist is readable by everyone on purpose** (docs/usage.md, docs/privilege-separation.md, a comment at `helper::save_whitelist`): the window reads it as the person, the default entries are public, and what protects it is that only root can change it. No code or mode changed. Lab tests run: none needed (documentation only).
* **"Hide this finding" works after a scan of a few modules** (`helper::keep_earlier_scan`, `vouched`): every scan through the helper replaced `/var/lib/scanner/last-scan.json`, so after a scan of only the tools or of a few modules the findings of the last full scan could not be hidden until the next night. The scan before is now kept (the newest six, in `/var/lib/scanner/earlier-scans/`, root only), and a request is checked against the newest report that holds the finding. Nothing can be approved that root has not seen: a report is not vouching if a newer scan covered the finding's module and no longer holds it. Tests in `tests/helper_checks.rs` (`approvals_after_a_partial_scan`). Lab tests run: see the end of this section.
* **Command lines are judged word by word, not by pieces of text** (`modules::common::analyze_command`): false alarms gone: a download piped into a *filter* (`| python3 -m json.tool`, `| perl -pe '...'`, `| sh script.sh`) was Critical, `medieval` matched `eval `, and any mention of `/home/` was High (now: a program started from a home folder, or a path given as what to run, but not `ls /home/anna` or `tar czf x.tgz /home/anna`). Misses found: `| dash`, `| zsh`, `| sudo sh`, `|sh -s`, `openssl base64 -d`, `openssl enc -d -a`, `base64 -D` (Critical as `base64 -d` is) and `xxd -r -p` (High). A pipe leads into code only when a shell or an interpreter has no script, module or code of its own on its command line, and commands inside quotes (`sh -c '... | sh'`) are read too. Tests: `tests/command_analysis_checks.rs`, one for each example. Lab tests run: see the end of this section.
* **"Is this an installed program" is decided in one place** (`exceptions::program_origin`, `Origin`, `is_package_program`, `is_under_usr`, `comes_from`): about twenty files had their own `starts_with("/usr/") && !starts_with("/usr/local/")`, and they differed (`/opt`, `/snap`, `/app` and `/lib` counted by some and not by others, and none said what ` (deleted)` is). A path has an origin (package, `/opt`, Flatpak, Snap, `/usr/local`, other); the suffix ` (deleted)` is not part of the path, the program keeps its origin and `ProgramOrigin::deleted` says that the file is gone (`PROC-DELETED` is the rule that looks at that). Each place now says which origins it accepts. Test: `tests/program_origin_checks.rs` fails for a source file that tests such a folder itself. The accepted sets are those the places had, except where they disagreed by accident: `sandboxes` no longer counts `/usr/local` as a system program of systemd, and `/lib` and `/bin` count as the system's in every file. Lab tests run: see the end of this section.
* **The external tools run beside the modules** (`scan::run_scan`): they wait for programs that take minutes (debsums, Lynis) and the modules did not wait for them. Measured as an ordinary user, one run each: modules alone took 57 s (`fs_perms` 40 s of it, a walk that is work, not waiting; the other modules between 0.2 and 5 s), and with debsums 93 s before and 57 s after. The tools have a collector of their own and hand over their findings, notes and the notes that a thread keeps for itself (`cutshort`, changeable programs), put after the modules' as before. The password wallet's listening (up to 600 s) and `journalctl --verify` are inside modules and were not moved: they only happen in a deep scan, and the threads' own notes would have to be handed over for every module. `guarded_step` still copies the findings: measured, 8,500 findings take about 5 ms, and a step changes them in place, so an undo needs the originals (the reason, and why a failed module keeps its partial findings, are in the comment). Lab tests run: see the end of this section.
* **Three large files are split by what they do, with no change of behaviour** (all tests pass as they were, except the four that read a source file by name): `modules/persistence.rs` (1,970 lines) into `persistence/systemd.rs`, `cron.rs` and `ldso.rs`; `config.rs` (1,730 lines) into `config/` (`mod.rs`, `defaults.rs` with Debian 13's defaults, `approvals.rs` with what the whitelist hides, `load.rs` with where it is and whether it can be trusted); `sys.rs` (1,640 lines) into `sys/` with `access.rs` (access lists and who may use a file). Everything is re-exported under the old paths. `CHANGELOG.md` was not split: the release checks and the version check read its top, and moving old sections would be a change of its own. Lab tests run: see the end of this section.
* **Lab tests run for 0.40.49** (the .deb as built, on 2026-12-19): `helper --desktop all` (kde, gnome, xfce): passed, 19 of 19 checks, with the sandbox, the cgroup check and the earlier-scans folder; `clean`: all 7 programs clean, nothing at High or Critical; `clean --desktop all` (kde, gnome, xfce, cinnamon, mate, lxqt): all 6 desktops clean (only the Medium findings of the test setup itself: an automatic login, a group change, a security update).

## 0.40.48
* **The window never runs as root, and the scanner has no password window of its own** (`elevate.rs`, `main.rs`): without the administrator helper (`pkexec`/`polkitd` are only recommended, and the static binary has none) the window used to restart itself as root through `sudo`, with its own password box, passing the user's display variables on, without a word. Now it scans without root and says what to install; only `scanner --cli` in a terminal restarts itself with `sudo`, which asks in the terminal. `gui/askpass.rs`, the restart button and `SUDO_ASKPASS` are gone. `pkexec` and `polkitd` stay Recommends: the window explains what is missing, and a server without a desktop should not have to install them.
* **The helper's sandbox is no longer lost for a small reason, and not silently** (`helper::sandbox`): `ReadWritePaths=` names a folder with `-` before it, and systemd makes `/etc/scanner` itself, so a missing folder no longer fails the probe. When the sandbox cannot be made, the change helper refuses and says why (it writes the whitelist, and does not do that unprotected), and the scan helper goes on and says so in the journal and in its report's notes. The scan helper may write `/tmp` and `/var/tmp`: `journalctl --verify` and Lynis failed with "Read-only file system" in the sandbox (seen in a real report: the `integrity` module was limited and Lynis was not run). Unverified: whether that is all that `journalctl --verify` needed; the next scan through the helper shows it.
* **A finding carries what it is about as fields, not in its title** (`Finding::program`, `program_path`, `key`): the helper, the window and `net_group` read the program from the fields instead of cutting it out of the title with `rfind('(')` (a program called `evil (sshd` made a title that read as `sshd`). Hiding a finding by key uses a stable key where the finding has one (`NET-LISTEN-UNKNOWN#tcp/8080#node`), so a reworded title no longer shows a hidden finding again; whitelists that hold `RULE|title` still work, and everything kept for them is in `Config::finding_keys`. A report made before these fields vouches for no trust: scan again.
* **Fix: the helper trusted a program by its title** (`helper::is_installed_program`): a program called `python3` in a home folder was an excuse to trust every Python program under `/usr`. The report's finding must now name a program file under `/usr` with exactly that file name, without `..`.
* **Verify commands show the right scope and cannot be read as options** (`Verify::effective`, `persistence::unit_cat`): a unit of the user's own manager is shown with `systemctl --user cat`/`status` (it showed another unit, or none), and a value that starts with `-` gets `--` before it (not after an option that takes a value, and not for the programs that have no `--`). A test builds every fixed command in the source with such a value.
* **A little less memory for a large login log** (`auth_logs`): the log is one text that its lines borrow from, instead of the bytes, a copy of them and a copy of every line. A 247 MiB `auth.log` of which 10 % is recent: peak 604 MiB before, 330 MiB after; one that is all recent: 1257 MiB before and 1256 MiB after (the events are then the weight; not changed). The helper's reading of two reports for an approval was not changed.
* **The nightly run's order is a function in the library** (`night::NightWatch`), tested with temporary paths: the lock free during the scan and held from the second look to the recording, a change through the window during the run (no alarm, told once next night), a change by hand (reported, reference left as it was), a run that cannot get the lock (goes on, says so), and a run that is not the nightly one (reads and records nothing). `main.rs` calls it. `helper.rs` is split into `helper/` (`mod.rs`, `sandbox.rs`, `serve.rs`, `window.rs`, `lock.rs`) without a change of behaviour.
* **One reply from the helper, a lock that says so, one `LARGE_READ`:** the watchdog and the main thread claim the right to write the reply (`helper::claim_the_reply`), so at the time limit only one writes and `exit` cannot cut the other; `--baseline-save`'s whitelist lock says so when it was not taken, as the nightly run does; `dpkg_index` uses the `LARGE_READ` of `sys`.
* **docs/privilege-separation.md describes how it works now**, checked against the code (the history is in `docs/privilege-separation-history.md`), and docs/architecture.md names `helper/`, `night.rs` and the test files.
* **Fix: a change through the window's helper that hides something serious is told as High, not only as Info** (`CFG-WHITELIST-WINDOW-SERIOUS`, `helper::hides_something_serious`): the helper brings the nightly copy of the whitelist along, so such a change (an approval of a High or Critical finding, a rule that can find such things turned off, a program trusted for all its ports) was told the next night only as `CFG-WHITELIST-WINDOW` (Info): no desktop notification and no alarm program, while the design note promised that the nightly report would catch a change made with a password typed for something else. The new finding is High, cannot be hidden, and is told once; every report now also names the approvals of High or Critical findings (`Hidden::serious_approvals`), as it names the serious rules turned off and the trusted programs. Changes that only show more or hide lower levels stay Info.

## 0.40.47
* **The sandboxed helper stops when the window that started it is gone** (`helper::follow_helper`): inside the sandbox the parent is systemd, which never changes, so the helper's own look at its parent (`getppid`) could not see that the window had closed or crashed, and the root scan (debsums, Lynis) went on for up to 40 minutes. The outer process now follows `systemd-run`, which runs the service under the name `scanner-helper-<pid>`, looks every half second whether its own parent is gone, and then stops the whole service (everything the scan started) and says so in the journal. The time limit of 40 minutes still holds. Described in docs/privilege-separation.md under "Changed in 0.40.47". Needs the offline lab's helper test before release.
* **The helper knows that it is in its sandbox by the service it is in, not by a variable** (`helper::in_sandbox`, `cgroup_is_sandbox`): `/proc/self/cgroup` must name `scanner-helper-<pid>.service`, which only systemd can arrange. The variable `SCANNER_HELPER_SANDBOXED` of 0.40.46 is gone; a helper started in another way can no longer skip the sandbox by having it set.
* **A journal answer that was cut keeps the newest lines** (`auth_logs::journal_logs`): `journalctl` asks for the newest lines first, so when its output went over what the scanner reads, 0.40.46 threw the whole group away, also the successful login after many failed ones (`AUTH-SSH-SUCCESS-AFTER-FAIL`). The whole lines that were read are used (the last, half line is left out), and the gap says how far back they reach (`back to 2023-11-14 ...`); a cut that leaves no whole line gives nothing and falls back to the files. Other failures are gaps as before.
* **A gap that concerns nothing the automatic baseline records no longer keeps it from being saved** (`Collector::gap_outside_baseline`, `ModuleStatus::not_in_baseline`): 0.40.45 saved or completed no baseline when a core module was `limited`, and gaps that can come every night on an ordinary computer would have stopped it for good. Marked as outside the baseline: the scheduler comparison without `sched_debug` (net_proc), a sound server that could not be asked (desktop_session) and an `EnvironmentFile=` that names a specifier (persistence). Any other gap, and a failed module, still stops it, and the note now names the first gap that did. The real nightly reports were not available to this change: which gaps come on an ordinary Debian night was worked out from the code, not measured, so look at `module_status` in a nightly report and say if another gap comes every night.
* **The deep check for hidden processes asks `/proc` about every number again, not `kill(pid, 0)` first** (`net_proc::find_hidden_deep`): the prefilter of 0.40.46 would have let a rootkit that hides a process from both the `/proc` listing and `kill` pass. It saved about eight seconds in a run over 4,194,304 numbers (measured: about 3.4 s with it, about 11 s without, one million numbers about 0.8 s against 2.7 s), which the nightly run can afford. The decision is in docs/module-map.md under "Known ways around the checks"; a test fails if the check asks `kill` again.
* **`--acknowledge-watch` prints the whitelist's own entries with control and direction characters written out** (`watch::acknowledge_asked`): an entry with escape codes could wipe the lines above it, and the person approves what they read there. The other direct prints of finding text were looked at: the rest go through `display` already (`shown`, `name`), and a report is made visible before it is shown (`Finding::make_visible`).
* **The nightly run does not read the whitelist a second time when the watch could not** (`watch::snapshot_unreadable`): it runs with the defaults and reports a broken whitelist (`CFG-WHITELIST-BROKEN`), as for any whitelist it cannot use.
* **`saving::atomic_write` never writes through a link:** a link where a state file goes (the watch's references, the nightly summary, the helper's files) is replaced by the new file, and a folder or a device there is refused with a plain error. Only a report to a device or pipe (`--output /dev/stdout`, `/dev/null`) is written directly.
* **More that a limit left out is said:** the folders on devices that no mount covers beyond the first twenty are one more gap with their number and paths, and the hash budget for the baseline's list of programs is per home folder, with a gap that names the home when it ran out.

## 0.40.46
* **Three tests no longer go stale with the date:** the tests of "a removal explains a deleted program" wrote a fixed removal date into a made-up dpkg log, so once the real date had moved on they failed (in CI first); the removal is now a day ago by the clock of the machine that runs them.
* **The administrator helper runs in the sandbox of the nightly service** (`helper::enter_sandbox`, `helper::sandbox_properties`): `--scan-helper=read|change` starts itself through `systemd-run --pipe` with the properties of `scanner-diff.service` (read-only system and homes, no new privileges, the same capabilities, 2 GB memory, and so on; a test fails if one that the service has is missing). The scan helper writes only `/var/lib/scanner` and `/run/scanner`; the change helper also `/etc/scanner` (the whitelist, its backup and record). A probe checks first that the sandbox can be made; if not (no systemd, no `systemd-run`, properties refused) the helper runs as before and says so in the journal and in the scan's notes. Described in docs/privilege-separation.md under "Changed in 0.40.46". Tried in the offline lab's helper test, not in CI.
* **Fix: SUID/SGID files in btrfs subvolumes were never looked at** (`fs_perms::LocalDevices`, `mounttable::covering`): the walk went only into directories whose device number was a mount point's, but every btrfs subvolume has a device number of its own and is not a mount unless it is mounted (nested subvolumes, snapshots, `/var/lib/machines`, containers). A directory is now judged by the mount that covers it: on a local file system (also a btrfs on a loop device) it is walked and its device is known from then on; network and FUSE mounts are still left out and listed in a note; a directory on a device that no mount of the table covers is a gap with its path. The temporary-folder walks of `filemarks` go by path and were not affected. A rule that finds more now: it needs the offline lab's false-alarm test before it is released.
* **The nightly run reads the whitelist and the baseline once** (`watch::config_from_snapshot`, `Baseline::load_hashed`, `ScanOptions::baseline_sha256`): the whitelist the scan judges by is made from the text the watch hashed (and stored for the next night), not from a second reading, and the automatic baseline it compares with must be the file with the hash the watch read; a file swapped in between is not used for the comparison, the report says so (`CFG-BASELINE-CHANGED`), and the watch reports the change as before. The check before saving the baseline is kept. Nothing changes for a scan that is not the nightly run.
* **One way to replace a file** (`saving::atomic_write`, with `write_new_file` and `sync_folder`): reports, the whitelist's record and backup, the helper's last scan, the nightly summary and the watch's references are written by the same code (a new file next to it, flushed, renamed, the folder flushed; a leftover or a planted link there is replaced, never followed), and a test fails for any other file that writes a new file and renames it over another. The temporary file is now `.NAME.new-PID` for all of them.
* **`package_times` (file times) uses the scan's dpkg index instead of reading every `.list` again:** the same result, and where the index already exists (every scan builds it for package ownership) the time of that step went from about 240 ms to about 13 ms on the author's computer for the 2,449 programs in /usr/bin (measured with the ignored test in `tests/package_times_checks.rs`; a cold start, which also builds the index, took 686 ms before and 1.6 s after, because the index is built then instead of in the scan's other steps).
* **docs/architecture.md describes what is there** (`src/gui/` with its files, the password window and `elevate.rs` as the fallback where pkexec or the helper is missing, and the files added since), and a test fails when the page names a file or folder that does not exist.
* **The tests are named for what they check**, not for the version they were written in (`review_fixes_0_40_38` ... `0_40_43` and `tasks_phase1`); no test was removed or changed in what it checks (except that the helper test that looks for a leftover temporary file names it the new way).
* **The window no longer hangs on a helper that does not read its request** (`helper::exchange`): the request is written by a thread of its own while the reply and the error output are read, so the time limit holds even when the helper never reads its input (a request over the pipe's 64 KB used to block the write for ever); the messages for a refused or cancelled password are the same.
* **The core no longer imports the detection modules** (a refactor, nothing changes for a scan): `procinfo`, `external_tools`, `pkgverify`, `dpkg_index`, `second_look` and the files they needed are free of `crate::modules`, which ends the cycle `sys` → `dpkg_index` → `modules::debianfs` → `sys`. `ScanCtx` moved to `scanctx`, the notes and gaps that tools and package comparisons write go through the `notes::Notes` trait (`Collector` implements it), the cut-short state to `cutshort`, apt's history to `apt_history` and the diversions parser to `dpkg_index`; the modules re-export them under their old names. `tests/layers_checks.rs` now keeps a list of these core files from naming a module.
* **`allowed_out_of_tree_modules` no longer allows every module whose name starts with an entry** (`Config::is_out_of_tree_module_allowed`): an entry is the module of that name (`wl` is the Wi-Fi driver, no longer also `wlhelper`), and `*` makes a pattern (`nvidia_*`, `razer*`). The built-in list names the modules of each driver (the VirtualBox, ZFS and NVIDIA families) or uses such patterns, and a computer whose whitelist follows the defaults gets them added by `--update-config`. An older entry of your own that used to work as a prefix keeps working for its own name only; the finding says which entry it was and to write `name*` for the old meaning.
* **A failed `journalctl` is a gap, not "the journal was read"** (`auth_logs::journal_logs`): a query that ends with an error, is cut short, stopped, or whose answer has lines that cannot be read gives a gap that names the group of senders ("sudo, su and pkexec", "root programs" ...), and then the note that the journal was read is not made; when no sender group could be read the log files are used. The same for `ps` (net_proc), the kernel-log reads of `bootchain` and `hardware`, and `apt-get -s upgrade` (updates), which were silent or notes.
* **`sudo scanner --acknowledge-watch` asks before it acknowledges, and approves only what it showed** (`watch::acknowledge_asked`): it lists the changes, asks "[y/N]" at the terminal, and on a yes moves each file's reference forward only if the file is still the one that was shown (`acknowledge_shown`, by its hash). A no, an empty answer or no terminal changes nothing (exit code 1); `--yes` approves, without asking, what the same run listed. Nothing pending changes nothing.
* **What a limit leaves out is a finding or a gap, no longer a note that counts it away:** programs added to home folders or `/usr/local` beyond 30, world-writable files in system locations beyond 50 and SSH brute-force addresses beyond 20 now give one more finding of the same rule, as serious as the most serious of what was left out, with every path or address as a subject (so a whitelist entry or a later comparison still sees them). The baseline's list of programs in home folders has its limit (5000) per home folder, and a home that goes over gives a gap naming it; more than 1000 files from an `EnvironmentFile=` pattern is a gap too.
* **The deep check for hidden processes no longer reports a process that began and ended during it, or whose number another took, and is quicker** (`net_proc::find_hidden_deep`): a PID counts as hidden only if it is still missing when `/proc` is listed again and still answers at `/proc/<pid>/status` as the same process (same start time); the evidence says whether it was found in the scheduler's list or only by its status file. (A first version also asked `kill(pid, 0)` before looking at a number, to save time; that was taken out again, see below.)
* **One reader of the mount table, which decodes it** (`mounttable`): `\040`, `\011`, `\012` and `\134` in a mount point are a space, tab, newline and backslash for `is_appimage_mount`, the walk of temporary folders (`foreign_mounts`), the choice of local file systems in `fs_perms`, the NFS check of `net_proc` and the FUSE mounts of `sys`; the two copies of `unescape_mount` are gone. An AppImage whose folder has a space in its name is no longer a program from /tmp on the network (`NET-TMP-SOCKET`), and a test fails for new code that reads `/proc/mounts` itself.
* **No automatic baseline is saved or completed from a scan in which a core module was `limited` or `failed`** (`autobaseline::not_everything_seen`): what such a module did not see would count as known the next night. The note names the modules; a baseline can still be saved by hand with `--baseline-save`.

## 0.40.45
* **Fix: the system whitelist was unreadable for everyone but root since 0.40.43.** `saving::save` gave a new file mode 0600 (right for a report), and `--update-config`, which the package runs, made `/etc/scanner/whitelist.toml`, its record of defaults and its `.bak` with it: the window and every scan of an ordinary user then stopped with "could not read the whitelist: Permission denied" (exit 3). Those files are written by `saving::save_readable` (0644 when new); reports stay 0600. A computer that has such a whitelist from 0.40.43 or 0.40.44 gets the mode back when this version is installed (`update_file` gives the whitelist, its record and its `.bak` mode 0644 again); `sudo chmod 0644 /etc/scanner/whitelist.toml /etc/scanner/whitelist.defaults.json` does it at once. The offline lab's helper test found it: its guest script now also prints what the window said.

## 0.40.44
* **Saving a baseline by hand clears only the baseline's change, and `--acknowledge-watch` says what it approves:** `--baseline-save` to the automatic baseline's place moves only the baseline's reference forward (`watch::acknowledge_baseline`), so a changed whitelist still alarms next night; `sudo scanner --acknowledge-watch` lists the pending changes (`watch::pending_changes`) before it approves both. The hold's note, the finding's text, docs/usage.md, the man page, README and CHECKS.md say so.
* **A step after the modules that goes wrong inside no longer throws the report away:** the comparison with the baseline, the linking of findings and the context lines each run on their own (`scan::guarded_step`); a panic in one puts the findings back as they were before it, names the step in `Report.failed_steps` (a gap, and the scan is incomplete, so the exit code is 3 when nothing serious was found), and no automatic baseline is saved or updated in that run. A normal scan gives the same report as before.
* **An acknowledgement in the window is bound to what was shown:** the two findings about a changed whitelist or baseline carry the SHA-256 of the file as the watch read it (`Finding.sha256`); the helper's `acknowledge-watch` request names the rule (only `CFG-WHITELIST-CHANGED` or `CFG-BASELINE-CHANGED`) and that hash, and under the whitelist lock reads that file once, refuses with "scan again" if it has changed since, and moves only that file's reference forward. A request without them is refused, and a report from an older version, with no hash, sends the window to `sudo scanner --acknowledge-watch` (the command line is as before). Run `sh scripts/offline-lab/as-scanlab.sh helper --desktop all` before the next release.
* **A finding says which process and which files it is about in fields, and the context is not read out of the evidence text any more:** `Finding.pid` (in the report, left out when there is none) and `Finding.files` (the full list, not in the report) join `Finding.path`; `context::add`, `correlate::hidden_copies` and the sockets shown for a finding read them, and `pid_in` and `file_in` are gone. `/home/u/Downloads/PID 1 x/run.sh` is no longer process 1, `/usr/bin/ping (evil` is no longer the packaged `ping`, and a hidden copy that is the eleventh file of a folder is still linked. Old reports are read as before.
* **No false `CFG-WHITELIST-CHANGED` when the whitelist changes through the window or a package upgrade during the nightly run** (`while_running` leaves out a change that the copy followed; `record` does not write back an older copy over one that moved on, while acknowledging still overwrites it). The nightly run takes the whitelist lock for a moment around its first reading and from its second reading to the recording, never during the scan (and `--acknowledge-watch` and the acknowledgement after `--baseline-save` take it too; a run that cannot get it goes on and notes it). The notes of changes through the window that a run told are removed by their lines, not by a count; the copy's folder is flushed after the rename; `scanner-diff.service` has `RuntimeDirectory=scanner`, `RuntimeDirectoryMode=0700` and `RuntimeDirectoryPreserve=yes` for the lock's folder.
* **Why a program was deleted is worked out once per process, and the dpkg logs are read once per scan:** a process with a deleted program and thousands of sockets no longer reads both logs and the folder of the program for each socket (`SysRoot::dpkg_removals`; the later sockets are only added as subjects), and `correlate::link` asks once per process whether it deleted its own file. The levels are as before.
* **A scan hashes at most 16 GB of files that root does not own** (`HASH_BUDGET`, per scan, in `sha256_once`): a user can make sparse files of any size for free, and enough of them would have used up the nightly service's two hours. Files that root owns never count. When the budget is used up the files stay in the inventory as not read and stay findings (SUID, startup files), with a gap and one Medium `SCAN-DIR-TOO-BIG` that gives their number.
* **When a list of findings is cut, the most serious come first and the rest is one finding, not a note:** `FS-TMP-EXEC` lists the 40 most serious folders (by level, then path); `FS-DOWNLOAD-DISGUISED` and `FS-SCRIPT-SUSPICIOUS` are counted apart (20 each), and `FS-HOME-HIDDEN-PROGRAM` too. What was left out is one finding of the same rule, as serious as the most serious of it, with its count and every path as a subject.
* **A systemd command is judged as systemd runs it:** besides the text as it stands, the text with quotes taken off, C escapes decoded (`\x6d`, octal, `\u`, `\s`) and `%T` (`/tmp`), `%V` (`/var/tmp`) and the unit's other specifiers filled in (`systemd_sees`), for units, drop-ins, transient units and the starts of programs; `/t\x6dp/evil` is `/tmp/evil`. The evidence and subjects keep the text as written. The rule gets stricter: run `sh scripts/offline-lab/as-scanlab.sh clean` before the next release.
* **Systemd files are split into lines as systemd splits them:** at `\n`, a lone `\r` and NUL (`parse_systemd_unit`, `systemd_lines`), and `EnvironmentFile` contents at `\n` and `\r`, so `# note\rExecStart=/tmp/x` is a command to the scanner as it is to systemd. Desktop and ini files are read as before.
* **Polkit rules are read with their comments and strings as JavaScript reads them** (`judge_polkit_rule`): a `/*` in a `//` comment or in a string no longer hides the rest of the file, `return 'yes'`, `"yes"` and `polkit.Result['YES']` are found, `action.id` or `subject.` in a comment narrow nothing, and a block comment that is never closed is at least Medium.
* **The baseline comparison reads a finding's file from its `path` field, not from the evidence text** (`compare_with`): a drop-in named `…/tasks.json sha256 x.conf` stays High, and a large file (whose text starts with its size) is lowered by `newly_watched` and `held_back` as any other.

## 0.40.43
* **A change through the window is no alarm for the nightly watch:** the helper brings the nightly run's copy of the whitelist along (only when the copy was the file as it was), notes the change for one night (`CFG-WHITELIST-WINDOW`, Info; also in `journalctl -t scanner-helper`) and holds nothing. A change made any other way is `CFG-WHITELIST-CHANGED` (High) every night, with no automatic baseline, until it is acknowledged: the window's "Acknowledge…" button (it shows what changed first, and asks the helper) or `sudo scanner --acknowledge-watch`. The finding's text says so, and docs/usage.md, README, the man page and CHECKS.md describe it.
* **Desktop files are read as the specification says** (`modules/desktop_file.rs`): white space around `=`, keys compared exactly, every `Exec` of the file (all groups, all lines) judged, the last one in the entry being the one that runs. Used for autostart, menu entries, the starts of persistence and desktop icons.
* **A built-in capability exception holds only for the capabilities it expects** (`EXPECTED_CAPS`, per program) and for a file its package ships; other capabilities are `FS-CAPABILITY`. The capabilities of files are kept in the baseline; a new or changed set is `BASE-CAPS-NEW` / `BASE-CAPS-CHANGED`.
* **A link where a package's file was is `FS-PACKAGE-LINK`:** when dpkg records a checksum for a path (a regular file) and a link stands there, whatever it points at (High for programs in bin/sbin/libexec, else Medium).
* **A limit reached in a folder a user controls** (home folders, autostart and menu folders) is a Medium `SCAN-DIR-TOO-BIG`, not only a gap.
* **Small:** folder listings (`dir_names`) stop at the most names a walk takes up, with the folder noted; a report written by the child that dropped root is 0600 (`umask 077` before `tee`); a wrong flag exits with 64 (not 2, which means Critical); CI runs `root-write-test.sh` and `fuse-test.sh` as root, and `namespace-test.sh` as an ordinary user made in the container (it refuses to run as root, and stops with an error when the scanner wrote no report), in a Debian 13 container (job `root-tests`, which a release waits for; its log is checked to show that the namespace checks ran and were not skipped).

## 0.40.42
* **A file larger than the hash limit stays in the baseline and its comparison** (`content::Content`: the hash of the whole file, the hash of its beginning with its size, or "unreadable"; an older baseline's plain hash reads as the whole): a startup file or SUID file that grows, shrinks, turns large or cannot be read is a change (`BASE-PERSIST-CHANGED` High, `BASE-SUID-CHANGED`), and a new large persistence file is `BASE-PERSIST-NEW`. A persistence file over 64 MB is `PERS-FILE-HUGE` (Medium) by itself. A file that cannot be read is never counted as its package's (it is noted as not checked). A change beyond the first 64 MB that keeps the size is not seen.
* **A listening interpreter is judged as a bind shell at least:** the general level (`NET-LISTEN-UNKNOWN`, `NET-BINDSHELL`) is worked out for every listener and `local_only_service` only raises it; an interpreter run by root and open to the network is at least High.
* **One time budget (20 s) for everything asked of a user's permission store;** the first question not answered in time ends the asking, with a gap.
* **A removal explains a deleted program only after the process started and for its own package** (the package's list of files names the path, or the package has the program's name): similar names are not enough. No list of files survives a purge, so only the name of the program itself can be shown then.
* **Built-in SUID exceptions, exact paths too, need a package owner whose checksum matches** (always under /opt, elsewhere when dpkg has records); an entry you added holds as before.
* **The nightly run with a whitelist it cannot read** runs with the defaults, reports `CFG-WHITELIST-BROKEN` (High, cannot be hidden) and saves no baseline; a run that was stopped leaves a summary that says "failed", and the notification says so.
* **The watch stays shut:** after `CFG-WHITELIST-CHANGED` or `CFG-BASELINE-CHANGED` the references are not moved forward, so the finding comes every night and no automatic baseline is saved, until root saves a baseline to the automatic baseline's place or runs `scanner --acknowledge-watch`.
* **Small:** new report files are 0600; `--min-severity` cuts only what is shown (`Report::at_least`), not the summary, the verdict, the exit code or the baseline decision; the once-per-process key of `net_proc` is apart from the rule id.

## 0.40.41
* **Only the scanner's own process is left out of the checks** (`is_own_process`: its process id, not its program file): another process that runs `/usr/bin/scanner` (the window, or a program under that name with a `LD_PRELOAD` of its own) is checked like any other.
* **A listener is known by its program and its reach:** a baseline entry holds the protocol, port, program file and who can reach the port (`reach`, `local` or `reachable`; older baselines say nothing). A port that another program now holds, or that was only local and is now reachable, is `BASE-LISTEN-NEW`; an entry without a program file counts only for an installed program of the same name. All built-in whitelist ports (`BUILTIN_PORTS`: 22, 25, 53, 631, 5353, 5355 ...) excuse a listener only when a package owns the program; ports you added hold for every program as before.
* **`PROC-DELETED` and `NET-DELETED-SOCKET` are lowered only when a package explains the deletion:** a file lies at the same path again and a package owns it, or the dpkg log shows a removal of the package; `/usr/local` and temporary folders never count. Otherwise High (Critical for the socket).
* **The command line never lowers the level of a listener:** `NET-LOCAL-EXPOSED` is raised to what the general judgement of an unpackaged program gives (a program in a home folder on 0.0.0.0 with `--name gradio` is High).
* **A hash read in part is not passed on as the file's hash:** the cache holds how much was read, and `sha256_real` gives nothing for a file larger than its limit (`sha256_real_part` says so).
* **A file that could not be read is `Verdict::Unreadable`,** neither owned nor changed, with a gap; `lynis` counts as run only with exit code 0, as `debsums` only with 0 or 2.

## 0.40.40
* **The apt repository job can verify the packages again** (`apt-repo.yml`): the version in a file name has Debian's revision (`0.40.39-1`), the tag does not (`v0.40.39`); the revision is cut off before `gh attestation verify --source-ref`, which failed for every release since 0.40.38. CI runs the same lines on the real file name from `build-deb.sh` and checks that the result is the version in `Cargo.toml`.
* **`LD_PRELOAD` entries beyond the limit always give a finding:** a process that names more than 64 different libraries gets `PROC-LD-PRELOAD` (at least Medium) with the number left out, whatever the judged ones were. Steam's overlay is no longer approved by its place: in a process started from the Steam client it is a Low finding (listed, never left out), anywhere else it is judged as any library in a home folder.
* **An upgrade that adds default whitelist entries is not a whitelist change:** `--update-config` brings the nightly run's copy of the whitelist along, but only when the copy is exactly the file as it was before; a change made by hand is still reported as `CFG-WHITELIST-CHANGED`.
* **The nightly run does not write over a baseline that changed after the watch read it:** the baseline is neither saved nor updated, and the watch reports `CFG-BASELINE-CHANGED` as before.

## 0.40.39
* **A glob pattern can no longer stall the scan** (`persistence/ssh.rs`): matching goes back only to the last `*` (time at most pattern times name, `/d/*a*a*a*a*a*a*a*a*a*ab` against 255 `a` takes microseconds), with the same `?`, `[...]` and `\`; a pattern with more than 32 `*` is not matched and an `Include` of one is a gap ("NOT CHECKED").
* **Unit files are read as systemd reads them** (`parse_unit`): a line goes on only after an odd number of trailing `\` with no white space trimmed first (`\ ` ends the line), comment lines (`#`, `;`) are skipped inside a continuation too, and leading white space of continued lines is dropped. Not yet compared with `systemd-analyze` in the lab.
* **A walk holds one path, and goes at most 256 levels deep:** the folders of a walk keep only their names (one `PathBuf` grows and shrinks), a deeper folder is not entered and gives a gap and a Medium `SCAN-DIR-TOO-DEEP`; `scanner-diff.service` has `MemoryMax=2G` (a guess, not measured on a large machine).
* **Whitelist changes lock a file of their own:** `/run/scanner/whitelist.lock` (folder 0700, file 0600, checked to be root's alone), `LOCK_NB` retried for 10 s, then a clear error; `--update-config` as root takes the same lock.
* **The nightly run does not save a baseline after a warning:** when the watch found the whitelist or the baseline changed (or its references unsafe), the baseline is neither saved nor updated in that run, with a note why.
* **Whitelist changes keep what is there:** the helper and the window edit the file with `toml_edit` (`config_update::edited_whitelist`): comments, layout and keys the scanner does not know stay; only settings that changed are rewritten.
* **Small:** a wildcard SUID exception needs a package owner wherever dpkg has records (always under /opt); `debsums` counts as run only with exit 0 or 2 (else a gap); the window shows a scan or helper request that ended without an answer; the helper's watchdog starts before it reads the request; a report dated in the future does not vouch for a request; the nightly summary is flushed to disk before and after the rename.

## 0.40.38
* **A baseline finding is never read back out of its evidence text:** `Finding` has a machine-readable `path` (set on the file findings of the baseline comparison: SUID/SGID, persistence, boot files, programs in home folders and /usr/local); `pkgverify::apply` reads only that, and `path_of` is gone. A new file named `/etc/sudoers.d/README sha256 x` or `/usr/bin/ping mode 4755` can no longer borrow the verdict of the packaged file its name starts with.
* **dpkg's records are read once per scan** (`dpkg_index`, kept in `SysRoot` until the next scan starts): `owners`, `owned_paths`, `packages_of`, `verify_paths` and `package_records` share one index of the package lists, checksums, diversions and status. A process's `LD_PRELOAD` is judged by its distinct entries, at most 64 of them, the rest noted.
* **The journal is read newest first** (`--reverse`), so an output that is too big loses the oldest lines, not the newest.
* **`AUTH-SSH-SUCCESS-AFTER-FAIL` counts the failures in the hour before a login,** since the last login from the same address, and reports every such login; typing mistakes spread over weeks give nothing.
* **Every temporary folder has its own file budget** (`check_temp_programs`): 50,000 files in /tmp no longer hide a program in /dev/shm. A folder whose budget runs out is a gap and a Medium `SCAN-DIR-TOO-BIG`.
* **The built-in ports of applications (KDE Connect 1714-1764, Tailscale 41641) excuse a listening program only when a package owns it;** ports you added to the whitelist hold for every program as before.
* **`FS-SUID-SHELL` is judged before the whitelist,** by name, `#!` or content equal to a shell or interpreter of the system, so a copy of bash named `/opt/x/chrome-sandbox` is Critical. A file under /opt that only a wildcard entry excuses and no package owns is at least Medium (`FS-SUID-UNKNOWN`).
* **Small:** `busctl` and `pw-dump` run as the user under `timeout -k 2` like the listener; "Dold process" and "namn" are English, and a test looks for å, ä and ö in finding text; `apt-repo.yml` accepts only an attestation from `ci.yml` for the version tag of the file itself.

## 0.40.37
* **`INT-JOURNAL-CORRUPT` is no longer a false alarm in the nightly scan:** only `FAIL` lines whose reason shows damage ("Bad message", "Invalid argument", ...) count; lines about access ("Read-only file system", "Permission denied", "Operation not permitted") give no finding but a gap ("journal: NOT CHECKED"), so the module is `limited`. The service stays fully read-only (no `ReadWritePaths`).

## 0.40.36
* **The nightly scan no longer hangs on a bus listener it cannot kill** (`wallet.rs`): the listener runs under `timeout -k 2` as the same user (so the service needs no CAP_KILL), and nothing waits for it without a limit (a few seconds after the kill, then it is left and noted). Every other program started as another user already runs under the time limit of `run_capture`.
* **An incomplete scan is never "ok":** when a core module (`net_proc`, `proc_audit`, `fs_perms`, `persistence`, `desktop_session`) failed, or the baseline could not be read, and nothing serious was found, the verdict is "Scan incomplete" (in the window, the HTML report and the notice), the exit code is 3, and the nightly summary has `incomplete: true`. Findings still come first (exit codes 1 and 2).
* **A module is `limited` because it says so (`Collector::gap`), not because a note's words look like it:** the notes about what could not be looked at (`NOT CHECKED`, `Incomplete:`, ...) are made with `gap`; `is_gap` is gone.
* **The package puts the nightly timer back as it was:** `prerm` notes whether `scanner-diff.timer` was on (or deliberately off), `postinst` switches it on again if it was, leaves it off if it was, and a package that comes back is not a first installation; the CI job checks both after remove and install.
* **More invisible characters are shown as escapes:** all of Unicode's Default_Ignorable_Code_Point (soft hyphen, joiners, variation selectors, tag characters ...) in a table of their own; JSON writes those beyond the first plane as surrogate pairs.

## 0.40.35
* **Switching on ufw is one Info finding, not a list of "new" rules:** when nothing refused incoming connections at the baseline and now something does, `BASE-FIREWALL-ON` ("Firewall turned on since the baseline") says so with the new policy, and the accept rules of ufw's own `before.rules` and `before6.rules` (unchanged from the package, by dpkg's records) are no longer counted as new; a rule of your own (`ufw allow 8080`) is still `BASE-FIREWALL-RULE`.

## 0.40.34
* **An enable link left behind by a removed package is no longer High:** a `*.wants` link whose target file is not there but whose folder is a unit folder (also `/lib/` as `/usr/lib/`) gives at most a Low `PERS-SYSTEMD-DANGLING`; a missing target anywhere else is `PERS-SYSTEMD-LINK` as before, and so is any other reason the target cannot be followed.
* **`%I` and `%P` in `EnvironmentFile=` are the unescaped forms** (as `systemd-escape -u`: `-` is `/`, `\xNN` the character); `%i` and `%p` stay as written.
* **`NET-OUTBOUND-SWEEP` takes the program file from the scan's own reading of the process (`exe_id`, the device and inode of `/proc/<pid>/exe`),** so processes in containers and namespaces count towards the right file.

## 0.40.33
* **A unit link is judged by where it leads for real** (`unit_place_ok`): the target is followed (links and `..` all along the chain) and its folder must be exactly one of the folders `check_systemd` goes through, compared as paths, not as the beginning of a text. `/usr/lib/systemd/../../../tmp/evil.service`, `/usr/share/misc/`, `/var/lib/systemd/` and `~/.config/systemd-evil/` are no longer taken for systemd's own places; a link that cannot be followed is not approved; what a refused link leads to is always read; every kind of unit (also `.mount`, `.target` ...) is checked, and `/usr/share/systemd/user` is searched.
* **`NET-OUTBOUND-SWEEP` counts a program by its file, not by the name of its process** (which the program can change): by the file's device and inode, else its path, and a connection with no known program by process id; and it counts exactly the public `ESTABLISHED` and `SYN_SENT` connections, so private ones on the same port neither hide a sweep nor dilute the share of unanswered attempts.

## 0.40.32
* **`approved_findings` is no longer called an unknown whitelist key** (the list is left out of the default settings when empty, so it was missing from the known keys); a misspelt key still gets the warning.
* **`NET-OUTBOUND-SWEEP` is High only when at least half of the program's connections on that port are unanswered attempts** (`SYN_SENT`, as in a search for computers to break into); otherwise Medium, and Low for a program of `/usr`, `/opt` or `/snap`.
* **A process is in a Flatpak only if its own `/app` is mounted from a Flatpak installation** (`/var/lib/flatpak/app/` or `~/.local/share/flatpak/app/`, by its mount table), not merely because it has a `/.flatpak-info`, which anyone can put in a root of their own.
* **Every external tool starts in `/`**, not in the folder the scanner was started in.
* **More systemd specifiers are filled in the file names of `EnvironmentFile=`:** `%n %N %p %P %i %I %H` for every unit and `%h %u %U %t %S %C %L %E` (and `%%`) for a system unit, so a unit that names its file with them is read instead of noted as unreadable.

## 0.40.31
* **The nightly run's references are used only from a place nobody but root can change** (`watch.rs`): the folder of the whitelist copy and the baseline record is judged by the rule the nightly run uses for what it saves (`saving::writer`); if someone else can change it, the references are neither read nor written, and the new High finding `CFG-WATCH-UNSAFE` ("Nightly integrity references are in a folder others can change"), which the whitelist cannot hide, names the folder and why. The watched files are read without following a link at their end.
* **An unknown key in the whitelist is warned about** ("unknown key 'allowed_ld_preloads' in /etc/scanner/whitelist.toml is ignored") in the report instead of being ignored silently; the rest of the file is used.

## 0.40.30
* **A program the scanner starts must be one nobody but root can change.** `find_binary` (every program started by name: `ss`, `ps`, `debsums`, `lynis`, `journalctl` ...) and the programs started by path (unpackers, `mkdir`/`tee`, `logger`, `pkexec`) are checked with `trust::changeable_by_others`; one that someone else can change, in the file or in a folder above it, along links, is not run, and the new High finding `SCAN-TOOL-CHANGEABLE` ("System program changeable by non-root") gives the path and the reason.
* **A step onto a mount that is not in the mount table is refused when the table is in doubt, without asking the file system** (no `fstatfs` any more at that step; `is_fuse` stays only as `read_found`'s own guard), and a file without a mount id (`STATX_MNT_ID` is always given since Linux 5.8) is treated as such an unknown mount.
* **Every program is started through one function, `external_tools::trusted_command`,** which finds it, requires that nobody but root can change it and sets PATH and the language; clippy forbids `Command::new` anywhere else (`clippy.toml`; sudo, pkexec and the scanner itself are the commented exceptions). The helper's `available()` now also checks `/usr/bin/scanner`, the file the wrappers run as root, and a test reads the wrappers to keep the list and the scripts from drifting apart.

## 0.40.29
* **New rule `NET-OUTBOUND-SWEEP`:** one program that connects, or tries to, to 20 or more different internet addresses on the same port (not 53, 80, 443, 853) is a sweep, as a worm or botnet looking for computers to break into: High for a program outside the system folders, Low for an installed one. Found with the offline lab's 30-sample run: an XorDDoS sample tried SSH on about 1000 addresses and was reported only as one Medium finding, because port 22 is a usual port.
* **A folder with more than 200,000 names is no longer collected whole** (`walk.rs`, `MAX_NAMES_PER_DIR`): the first 200,000 are taken up, the rest of that folder is left, the walk goes on in the other folders, and a Medium finding `SCAN-DIR-TOO-BIG` names the folder (the report's gaps count it too).
* **The checksum of a packaged file is made by `SysRoot::md5_once`** (hashed once per file state, never over 4 GiB) in the package verification, instead of a second copy of the same code (`md5_of_file`, removed).
* **`run_tool` says whether the tool was run**, and the report lists under "External tools" only those that were (a missing tool or one that could not be started was listed as run).

## 0.40.28
* **`LD_PRELOAD`/`LD_AUDIT` exceptions: a Flatpak's `/app/bin/../lib/...` is no longer a false alarm, and `/app/` is approved only for a process that runs in a Flatpak** (`/.flatpak-info` in its own root), never in a file of the computer. The path is walked before it is judged (`..` lexically under `/app/`, links and `..` for real elsewhere, so `/usr/lib/../../../tmp/x.so` is seen as `/tmp` and Critical), and a listed name matches exactly or followed by `.` or `-`, not as any part of a name.

## 0.40.27
* Formatting only: 0.40.26's tag was set on a commit that `cargo fmt --check` refused, so no release was built from it. Its changes are in this release.

## 0.40.26
* **A connection is "incoming" only to a listener of its own protocol, family and address.** A program
  that connects out over UDP from a port a TCP service listens on was excused as an answer to that
  service. Now `tcp`/`tcp6` and `udp`/`udp6` are told apart, and the listener must be on the
  connection's own local address or the wildcard of its family (an IPv6 wildcard also serves IPv4).
* **A library on the `LD_PRELOAD`/`LD_AUDIT` exception list is excused only where it belongs** (`Config::allowed_preload`):
  not by a part of its path any more, but by its file name together with its place: a system library
  folder and a file an installed package owns, a Flatpak runtime (`/app/`), or Steam's overlay in
  Steam's own folders. A bare file name (Firefox sets `LD_PRELOAD=libmozsandbox.so`) is looked for beside the program that runs and approved only if that file is where it belongs.
* **New rule `NET-HIDDEN-CONN`:** an established TCP connection that `ss` (netlink) shows and
  `/proc/net/tcp`/`tcp6` has no socket of (matched by inode, three looks in a row) is a connection
  hidden from the files.
* **New rule `PROC-ANON-EXEC`:** memory that is writable and executable at once and belongs to no file,
  in a program that never builds code (sshd, cron, systemd, bash and a few more; not browsers, Java,
  Python or anything with a JIT), is injected code.

## 0.40.25
* **A program started by a name without a path is linked to the file it is.** `evil` in a cron line,
  not `/usr/local/bin/evil`, was never tied to the process that runs the file, so the link
  (`CORR-SAME-PROGRAM`) and the finding about a program of no package could be missing. The name is
  now looked for where that way of starting looks: cron's `PATH=` above the line (else `/usr/bin:/bin`),
  a unit's `ExecSearchPath=` (else systemd's `/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin`), the
  usual list for anything else. The first executable file is taken; a name found nowhere is not guessed,
  and a note says so.
* **A script in a mount namespace of its own is read as its user could read it,** with the groups the
  process holds and the file's access list, not only when everyone may read it or the owner runs it.
  And when its content cannot be reviewed (a FUSE file system, a table that could not be read, a user who
  may not read it) the finding says "the content of ... could not be reviewed: own mount namespace, why"
  instead of leaving it out.
* **An empty mount table is not "no FUSE file systems".** A table is now read as whole, cut (at
  256 MiB) or unavailable. Where it could not tell, the scanner does not step onto a FUSE file system,
  does not read a process's view of its files, and the report says that mount tables were not read in
  full. As a second guard that does not depend on any table, a file in a FUSE file system is never opened
  for reading (`fstatfs`). Not tried with a real FUSE mount here (`scripts/fuse-test.sh` does).
* **A folder that cannot be listed is not an empty folder** in the cron, PAM, sudoers, udev, modprobe,
  `ld.so.conf.d` and `at` checks, and the baseline's files: a note says it could not be read.

## 0.40.24
* **The administrator helper stops itself on time.** The window gave the helper 45 minutes and then
  tried to stop it, which a user's process may not do to root's (the error was ignored), and then
  waited for it anyway, so the window hung until the helper was done, and the tools ran to their own
  limit, up to 24 hours. The helper now has its own limit of 40 minutes, stops its tools and answers
  with an error, ends by itself when the window that started it is gone, and a request keeps all its
  tools within that time. The window does not wait for the helper after its own time is up.
* A request to the helper that names a tool or a module twice is refused.

## 0.40.23
* **udev: the value of `$env{NAME}` is judged where it is set.** A rule runs `RUN+="$env{REMOVE_CMD}"`
  and the value comes from another rule; 0.40.20 said that it was judged where it is set, but it was
  not. Every `ENV{NAME}=` or `ENV{NAME}+=` of a variable that some rule runs as a command is now judged
  as that command, in every rules file. Someone's own `ENV{REMOVE_CMD}="/var/tmp/x"` would have run as
  root whenever a device was removed, unseen.
* **udev: commands are split as udev splits them, and wrappers are followed.** `RUN+="/usr/bin/env
  python3 /opt/x.py"`, options with values (`python3 -W ignore x.py`, `perl -I dir`, `node -r mod`),
  single quotes round a name with a space, versioned names (`python3.13`) and programs that only start
  another (`nohup`, `setsid`, `timeout`, `nice`, `ionice`, `stdbuf`, `flock`, `runuser`, `systemd-run`,
  `busybox sh`) hid the script or program that really runs.
* **udev: a program that could not be looked at is not "missing".** Only "no such file" means that
  nothing runs; any other error is a Low finding that the program was not judged.

## 0.40.22
* **udev: a program that is not there is not "a file no package ships".** A package's rule often names
  the program of a package that is only recommended (indi-dsi's rule runs `/sbin/fxload`); two Medium
  findings said wrongly that such a file was among the system's own programs. A program that does not
  exist now gives nothing when the rule comes unchanged from a package, and Low, saying that nothing
  runs until someone puts one there, when it does not. A folder that others can write to is still High.
* **udev: one finding for each program in a rule file,** with every line that runs it in the evidence,
  not one for each line. The title is the same, and each line is still a subject, so what was approved
  before stays approved.

## 0.40.21
* owned_ttf_parser 0.25.3: 0.25.1 was yanked, which stopped the build, so 0.40.20 was not released.
  ab_glyph 0.2.33 with it: 0.2.32 does not compile against owned_ttf_parser 0.25.3.
  Contains everything listed under 0.40.20.

## 0.40.20
* **udev: a comment ending in `\` no longer hides the next rule.** udev skips comment lines before it
  joins continued lines, so such a comment never takes the next line with it; the scanner joined them
  and skipped the rule.
* **udev: only a program a package ships unchanged is safe.** Every root-owned file under `/usr`,
  `/lib`, `/bin` or `/sbin` passed, `/usr/local` and new files among the system's programs included,
  which debsums does not see either. Such a program is now Medium wherever it lies.
* **udev: a script run through an interpreter is judged.** With `RUN+="/bin/sh /var/lib/x/run.sh"` only
  `/bin/sh` was looked at; the script given to `sh`, `bash`, `python3`, `perl` and the like is judged
  too (not after `-c`, also within `-ec`, whose text is judged as a command). A command that is a udev
  substitution such as `$env{REMOVE_CMD}` names no file.

## 0.40.19
* **No false alarm for Debian's console-setup rule.** `PERS-UDEV` judged only where a rule's program
  lies, so `90-console-setup.rules`, which runs a script setupcon writes into `/etc/console-setup`,
  gave a Medium finding on nearly every Debian computer, saying wrongly that the program was outside
  the system's folders. It now judges what the program is: nothing when it belongs to root and nobody
  else can change it, and it is a system program, a package's own file started by a package's
  unchanged rule, or one of console-setup's scripts with only font and keyboard commands in it. Such a
  script with anything else in it, or a program others can change, is High; a program of no package
  is Medium, and the finding says which.

## 0.40.18
* **udev rules are read as udev reads them.** `RUN{program}+=`, spaces around the operator and lines
  continued with `\` passed unseen; each rule is now split into key, operator and value.
  `/usr/lib/udev/rules.d` is read too, and a file there that no package ships is `PERS-UDEV-UNOWNED`.
* **modprobe:** `/usr/local/lib/modprobe.d` and `/usr/lib/modprobe.d` are read and kept in the
  baseline, tabs and `\` continuations are understood, and an `install` or `remove` command in a file
  no package ships is Medium even when it looks harmless. The `modules-load.d` folders under `/run`,
  `/usr/local/lib` and `/usr/lib` are kept in the baseline as well.
* The old check of `at` jobs is gone: the newer one (0.40.6) judges every line, and the same job no
  longer gives two findings.

## 0.40.17
* **apt's unpacker is judged.** `APT::Compressor::<name>::Binary` names a program apt runs as root at
  every update; one outside the system's folders, in a folder others can change, or that no package
  ships is High (`PERS-APT-BIN`).
* **The scanner no longer unpacks package lists and logs with apt's helper.** `apt-helper cat-file`
  reads apt's settings, so such a line would have made the scanner itself run that program, as root
  at night; and it inherited the caller's environment (`APT_CONFIG`). The files are now opened by the
  scanner and given to gzip, xz, bzip2, zstd or lz4 from the system's folders, with a clean
  environment.

## 0.40.16
* **A file included twice in sshd_config is read twice.** The scanner read each included file once,
  wherever it first appeared; sshd reads it every time, and inside a `Match` block its settings apply
  to some users only, outside one to everybody. A file first included inside `Match User nobody` and
  then outside it was seen only with the first, so for instance an `AuthorizedKeysFile` set there
  was missed. Only a file that includes itself is now refused inside itself, and the number of
  reads is limited (`PERS-SSHD-INCLUDE-LIMIT`).
* **Too many included files is a finding.** PAM, sudoers, apt and `ld.so.conf` only wrote a note when
  300 files were reached, and counted the files of the folder too, so 300 empty ones could keep the
  real files from being read. Only included files count now, and `PERS-INCLUDE-LIMIT` (High) says so.
* **A process that runs another program is not taken for the same process.** The start time stays
  the same across `execve()`; the program file's device and inode are now compared too.
* **The tools the scanner runs get a clean environment** (`PATH`, `LC_ALL`, `LANG`, `HOME`), so that a
  variable such as `PERL5OPT` or `BASH_ENV` cannot make debsums or lynis give a wrong answer. The
  alarm program of the administrator still gets the scanner's own, with `SERVICE_RESULT`.

## 0.40.15
* **One judge for environment variables.** Units, drop-ins, sshd's `SetEnv` and crontabs knew only a
  few of them, so `JAVA_TOOL_OPTIONS=-javaagent:…`, `NODE_OPTIONS=--require …` or `GCONV_PATH` there
  passed although the same line in `/etc/environment` was reported. They now use the same rules.
  `APT_CONFIG` outside `/etc/apt` (High) and a `LESSOPEN`/`LESSCLOSE` that runs something other than
  Debian's filters are new.
* apt reads `apt.conf` last, so it wins over `apt.conf.d` when a moved `Dir` is worked out.

## 0.40.14
* **apt settings that move where apt looks.** `Dir` and `Dir::Etc::*` are reported (High when they
  lead outside `/etc/apt`), keys in a moved `Trusted` or `TrustedParts` show like those in
  `trusted.gpg.d`, and a `DPkg::Path` with a folder others can change is High.
* **Folders above a library folder count.** A user who can write to any folder above it can move it
  aside and put their own there, and a folder that is not there yet can be made by whoever can write
  to the nearest one that is.
* An old link to a file written after the baseline is no longer taken as unchanged: the link, every
  link on the way and the file itself must be older.

## 0.40.13
* serde 1.0.230: its authors withdrew (yanked) 1.0.229, which CI refuses, so 0.40.12 was not released.
  Contains everything listed under 0.40.12.

## 0.40.12
* **Only files that were there before an old baseline are taken into it.** A file of a kind the
  baseline did not watch yet is added by itself only if it has not changed since the baseline was
  made (its change time cannot be set back without root and a clock change). One made or changed
  after it is reported as new (Medium) and held out of the automatic baseline.
* **A quote in an SSH key's option no longer hides the key.** sshd reads `"` inside a quoted value as a
  quote character; the scanner closed the quoting there and skipped the whole line, with its key. A
  line that is no comment and cannot be read is now reported, and a `cert-authority` entry is High.
* **apt: names in any case, `#include`, `Dir::Bin::*`.** `dpkg::post-invoke` passed unseen; included
  files are read; a program apt is told to run is judged; a hook in a file of no package is reported
  even when its command looks harmless.
* **Library paths:** `include` lines of `ld.so.conf` are followed, any folder others than root can
  write to is High (not only temporary and home folders), and folders in the loader's cache that no
  configuration names are reported.
* **sshd:** `TrustedUserCAKeys` (High when no package ships the file), `AuthorizedPrincipalsCommand`
  and `AuthorizedPrincipalsFile`, and `SetEnv` of a variable that loads code are reported.

## 0.40.11
* **Every upgrade opened a window in which a new file of a "newly tracked" kind was only Low, and was
  then taken into the baseline.** The kinds did not say since which version they are recorded, so
  after any upgrade, also from the version before, a new systemd drop-in, `/etc/grub.d/` script,
  `/etc/default/` file, generator or native messaging host was Low and joined the baseline after a
  clean night. Each kind now has the version that began to record it (from the history), and only a
  baseline made before that version treats such a file as new to it; later ones report it as new
  on the computer (High), and it is not added to the baseline.

## 0.40.10
* **`EnvironmentFile=` could lower another file's alarm.** Since 0.40.8 a file that a unit reads that
  way counted as new to an older baseline (Low), even when it was also recorded for where it is: a
  new `/etc/cron.d/` file named in a drop-in's `EnvironmentFile=` lost its High "new persistence
  file". A file is now new to an older baseline only when every reason it is recorded for is newer
  than the baseline.

## 0.40.9
* serde_json 1.0.157 (RUSTSEC-2026-0649, -0650); 0.40.8 was not released because of them. Contains
  everything listed under 0.40.8.

## 0.40.8
* **An `at` job could hide its commands behind a made-up delimiter.** The scanner stopped reading a job
  at the first line beginning with `marcinDELIMITER`, but the shell ends it only at the exact delimiter
  `at` chose, so a line such as `marcinDELIMITERfake` hid the commands after it, with no root needed.
  The delimiter is now read from the job's start line and only a line equal to it ends the text; and
  every line of the file that is not one `at` writes itself (before the job, after the delimiter, a
  command dressed up as a variable) is judged as a command.
* **Files read through `EnvironmentFile=` can be anywhere, so the path cannot say that they are new.**
  The report now keeps why such a file, or a file a PAM or sudoers include leads to, is recorded, and
  a baseline made before that kind was recorded counts it as new to the baseline (Low), not new on
  the computer (High). Files under `/run`, which are written again at every start, are judged but no
  longer recorded.
* A template's `%i` is filled in with the running instances too, not only the enabled ones, and a
  wildcard that names more than 1000 files is noted.

## 0.40.7
* **Two false alarms from a real report are gone.** A baseline made before 0.40.5 does not hold the
  files that units read through `EnvironmentFile=` (in practice `/etc/default/*`), `/etc/anacrontab`
  and `/etc/sudo.conf`, which 0.40.5 began to record; they were reported as new (`BASE-PERSIST-NEW`,
  High), three of them on a real computer, and the High findings kept the nightly scan from saving
  a new baseline, so they came back every night. They now count as newly tracked: Low, like the
  other kinds added later, and the contents of `/etc/default/*` is still judged by
  `PERS-SYSTEMD-ENVFILE`. Debian's `@yearly 20 cron.yearly run-parts --report /etc/cron.yearly` line
  of `/etc/anacrontab` is no longer `PERS-CRON-UNKNOWN`. A test makes a new kind of recorded file
  fail until `newly_tracked()` knows it.

## 0.40.6
* **Comments and links no longer hide a line.** A PAM line with a comment ending in `\` no longer
  swallows the next one (PAM cuts the comment off before it looks for the `\`), nor does a sudoers
  comment; PAM and sudoers includes, module paths and `sudo.conf` files are judged where the kernel
  takes them (links followed), so a link inside `/etc/pam.d` or `/etc/sudoers.d` that leads out is
  seen. Any `pam_succeed_if` in auth that lets a login through or jumps is High; `NOPASSWD:SETENV: ALL`
  is ALL; `env_keep -= …, env_keep += "LD_PRELOAD"` is read part by part.
* **At jobs are split where `at` splits them.** What lies between `${SHELL:-/bin/sh} <<
  'marcinDELIMITER…'` and the delimiter is the job's own and all of it is judged, including commands
  that start with `cd`; the saved environment before it is judged as variables.
* **`Environment=` and `EnvironmentFile=` count in drop-ins too**, wildcards are expanded and `%i`
  is filled in with each enabled instance (what cannot be expanded is noted). A job in
  `/etc/anacrontab` that is not one of Debian's four is `PERS-CRON-UNKNOWN`, and `PERS-CRON-ENV` is
  Low or Medium in a person's own crontab.

## 0.40.5
* **PAM: includes are followed, paths are judged as walked, jumps are caught.** `include`,
  `substack` and `@include` are followed (an include outside `/etc/pam.d` is `PERS-PAM-INCLUDE`,
  High, and the file is read too); lines ending in `\` are joined before they are read; a module path
  with `..` is `PERS-PAM-PATH` (PAM follows it out of the module folder) and absolute paths are
  worked out before they are compared; `pam_permit` with `[success=N …]` and `pam_succeed_if` with a
  condition that always holds are `PERS-PAM-JUMP`, Critical; a module no package installed is
  `PERS-PAM-UNOWNED`, Medium.
* **sudo: includes, `!authenticate`, environment, `sudo.conf`.** `#include`, `#includedir`,
  `@include` and `@includedir` are followed, and one outside `/etc/sudoers.d` is `PERS-SUDO-INCLUDE`;
  `Defaults !authenticate` counts like `NOPASSWD`; `!env_reset`, `env_keep` of a variable that loads
  code and the `SETENV:` tag are `PERS-SUDO-ENV`; `/etc/sudo.conf`'s `Plugin` and `Path` files must
  belong to the system (`PERS-SUDO-PLUGIN`); `NOPASSWD : ALL` with a space is read as ALL.
* **cron: variables, anacron, package-owned scripts.** `SHELL`, `PATH`, `BASH_ENV` and `LD_*` lines of
  a crontab are judged against Debian's values (`PERS-CRON-ENV`); `/etc/anacrontab` is read; a
  script in `cron.daily` and the like is known by its name only when a package owns the file as it
  is; what a pending `at` job runs is judged too, not only how many there are.
* **systemd: linked units and `EnvironmentFile`.** A unit file that is a link to a place outside
  systemd's folders is a local unit and `PERS-SYSTEMD-LINK`; the files named by `EnvironmentFile=`
  are read, and `LD_PRELOAD` or a path where anyone can write in them is `PERS-SYSTEMD-ENVFILE`;
  `ExecStopPre` is read as a command.

## 0.40.4
* **A process whose start time cannot be read is not trusted to be the same one.** On the running
  system the check that a process is still the one read at the start of the scan said "yes" when no
  start time had been kept; it now says no, and a process whose start time cannot be read is not
  accepted at all.
* **The guard against unchecked `/proc/<pid>` reads is tighter.** Reads through `read_string_max`,
  `FileId::of` and `std::fs`, other variable names and multi-line calls are caught, and each read
  outside the checked ones names its reason in a comment instead of a whole file being exempt.

## 0.40.3
* **The window names what you have hidden.** Under the counts it now lists, in the warning colour,
  the rules turned off though they can find something High or Critical and the programs trusted for
  every listening port, the same lines as the reports.
* **Every later read of a process checks that it is still the same one.** The remaining reads of
  `cgroup`, `status`, `mountinfo`, descriptors, `fdinfo` and `environ` in the services, kernel state,
  desktop session and mounts checks were made without it; they now go through the checked reads,
  and a test stops a new `/proc/<pid>/...` read made anywhere else.

## 0.40.2
* **Trusting a program needs a listener of it in root's own report.** `trust-listen-process` hides
  every listener of a program name, so trusting `python3` in advance would hide every Python
  listener, a backdoor script among them. The helper now carries it out only for a program with an
  unknown listener in the last scan as administrator or the last nightly report, as it already did
  for approvals.
* **Hiding a whole rule, or trusting a program, is no longer quiet.** Every report now names the
  rules that are turned off though they can find something High or Critical, and the programs
  trusted for all their listening ports, not only how many rules are hidden. The nightly finding
  `CFG-WHITELIST-CHANGED` says when the whitelist was last changed and marks a change that hides
  every future finding of a rule or every listener of a program.
* **Later reads of a process check that it is still the same one.** The process list is read at the
  start of the scan, and the modules read more of each process (`maps`, `environ`, descriptors,
  `status`) seconds or minutes later, when a process id may have been given to a new process. Each
  such read is now followed by a check of the process's start time, and nothing is used if it
  changed; the start time shown for a process is the one kept, not read again.
* **`ss` and `/proc/net` are compared by socket.** `ss -e` gives each socket's inode, which
  `/proc/net` has too, so two sockets on exactly the same address and port (`SO_REUSEPORT`) are two,
  and one of them hidden is found. Without an inode the comparison by address and port from 0.40.1
  is used.
* **The password dialog says what the read helper writes.** It kept saying "it never changes the
  system" though a scan keeps its report in `/var/lib/scanner`; the dialog, the man page and the
  privilege-separation notes now say so.

## 0.40.1
* **A finding can only be hidden if root's own report holds it.** The helper could not know that
  an `approve-finding` request came from a person, and only checked that its text was plausible,
  so a request could approve in advance what had never been found, such as `/etc/cron.d/evil`
  under a Critical rule. The helper now carries out an approval only for a finding that the last
  scan as administrator, or the last nightly report, holds with the same rule, title, level and
  subjects. A finding seen only in a scan without root has to be found by an administrator scan
  first; the refusal says so.
* **The comparison between `ss` and `/proc/net` looks at the address and the family.** It compared
  protocol and port only, so a listener hidden on `[::]:8080` was covered by a visible one on
  `0.0.0.0:8080`, and a hidden one next to sshd on port 22 was not seen. A TCP listener is now
  compared by protocol, family, local address and port; UDP is still compared by port alone.
* **A process replaced while it is read is not taken for the first.** The files of a process are
  read one after another, and a pid can be given to a new process in between. The start time is
  read again at the end, and nothing of a process whose start time changed, or that is gone, is
  used.

## 0.40.0
* **Python startup code is read as code.** `.pth` lines, `sitecustomize.py` and `usercustomize.py`
  were searched line by line for words. A word in a comment, a docstring or a string was reported,
  and a name built from pieces was not: `__import__('sub' + 'process')`, `getattr(os, 'sys' + 'tem')`,
  `__builtins__['exec']` or a call spread over several lines. A lexer now reads comments, strings and
  names as Python does, and the checks look at how names are used. It is not a Python parser, and
  `docs/module-map.md` says what it still cannot see.
* **More addresses that are not the internet.** `198.18.0.0/15` (proxy programs use it for fake
  addresses), `0.0.0.0/8`, `192.0.0.0/24`, `240.0.0.0/4` and `fec0::/10` counted as internet, and an
  IPv6 address carrying an IPv4 one (NAT64, 6to4, compatible) is now as public as that address.
* **Mistakes in the whitelist are reported.** A misspelt port, a path that is not absolute, an empty
  entry, a rule id that does not exist or cannot be hidden, and a number out of range look like a
  working exception but match nothing. Every scan now lists them under Notes (`whitelist: ...`). The
  file has a `format_version`; one of a newer format than the scanner knows is not used.
* **A scan says when its process list has grown old** (a minute or more by the end), and tests now
  cover every module with every file of a made-up system damaged in turn, a whole scan from modules
  to report, whitelists as four versions wrote them, and that no finding is reported twice.
* **The source has layers, and a test keeps them.** No change in what the scanner does. The core
  that reads files and judges them (`sys`, `walk`, `trust`, `perms`, `mapped`, `display`,
  `verify`...) no longer names the detection modules built on it: the access-list reader, the text
  helpers, the process-mapping questions and the program-name comparison moved down to it, and
  stay available under their old names. File modes are asked about in one place (`src/perms.rs`:
  executable, others can write, sticky...), so about thirty hand-written masks in the checks now
  mean the same thing. `docs/module-map.md` describes the layers and who fills each field of
  `Inventory`.
