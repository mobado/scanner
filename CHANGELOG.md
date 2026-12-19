# Changelog

## 0.40.50
* **Fix: the sandbox hid the kernel's modules from debsums** (`helper/sandbox.rs`, `scanner-diff.service`): `ProtectKernelModules=yes` makes `/usr/lib/modules` inaccessible, and debsums then reported every module file as missing: 8,466 Low findings on a real computer, also for the kernel that was running, and a changed module would have been "missing/Low" instead of "changed/Critical", in the window and in the nightly run. Both now use `SystemCallFilter=~@module` instead (loading a module stays impossible, as `CAP_SYS_MODULE` is not in the capability set either), and a test keeps the helper's sandbox and the service alike on this. And what debsums says is missing but could not be seen is not a finding (`external_tools::settle_missing`): files of the kernel that is running (`uname -r`), and files of a package of which nearly all (90 %, at least 10) are said to be missing, are one gap that says that they could not be seen; a changed file is still reported (a kernel module: Critical). Tests: `tests/debsums_unseen_checks.rs`, `tests/helper_sandbox_checks.rs`. The offline lab's helper test has a new check, `kernel-module`: a kernel module changed by one byte must be a Critical finding in a scan through the helper's sandbox, with no module file called missing (the test machines get debsums and jq). Lab tests run: see the end of this section.
* **Fix: switching ufw on was the most serious thing in a report** (`persistence::record_system_files`, `baseline::compare`): `/etc/ufw/ufw.conf`, `user.rules` and `user6.rules` were recorded as persistence files, so a person who turned the firewall on got `BASE-PERSIST-CHANGED` at High, although a firewall rule starts no program. They are no longer recorded, and a baseline from an older version that holds them is not compared on them: the firewall's own comparison (`BASE-FIREWALL-ON`, `BASE-FIREWALL-RULE`) judges them, where a rule that opens something is reported and one that closes, or switches the firewall on, is not. Tests: `tests/firewall_files_checks.rs` (a file that does start something, `/etc/cron.d`, is still a persistence change). Lab tests run: see the end of this section.
* **The scanner's own administrator dialogs say that they are the scanner's** (`auth_logs`, `AUTH-POLKIT-FAILED`, `AUTH-PKEXEC-DENIED`): a cancelled dialog, or a wrong password, for `org.scanner.helper.*` or `/usr/libexec/scanner/scan-helper-*` was told as if someone else had tried to become administrator. The findings are still shown, with "(all of them the scanner's own)" or "(some of them ...)" in the title and the reason in the text. Tests: `tests/scanner_dialogs_checks.rs`. Lab tests run: see the end of this section.
* **Shell words are not taken for programs in the files that start things** (`correlate::starts::bare_name`, `defined_functions`): the note "N program name(s) ... were not found" listed `elif`, `command`, `Please`, `has_option` and `errormsg` from `/etc/X11/Xsession`. The shell's keywords (`elif`, `until`, `in`, `select`, `function` ...) and built-in commands (`command`, `type`, `read`, `local`, `trap` ...) are not programs to look for, and neither is a function that the script defines itself (`has_option() {`, `function errormsg {`). A name that is none of these and found nowhere is still said. Tests: `tests/start_path_checks.rs`. Lab tests run: see the end of this section.
* **`guarded_step` no longer copies the findings before each step** (`scan::guarded_step`): it keeps the length and cuts off what the step added when it fails (0.40.49 measured the copy at about 5 ms for 8,500 findings, growing with the findings). A step changes some findings in place, each whole in itself, so a failed step leaves at worst some findings with part of what it would have added; one that had taken findings away cannot be put back, and the gap says that findings may be missing. The reasons, and why a failed *module* keeps its partial findings, are in the comment. Test: `tests/watch_helper_and_guard_checks.rs`. Lab tests run: see the end of this section.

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

## 0.39.6
* **sshd's `AuthorizedKeysFile` keeps the borders between its words.** The words were joined into
  one line and split at every space again, so `AuthorizedKeysFile "/etc/ssh/keys dir/%u"` made
  the scanner look for `/etc/ssh/keys` and `dir/anna`, and the keys in the real file, such as one
  with `command=`, were never checked. The words now reach the key search as the bytes they are
  (so a byte that is not text in the path reaches the file too), `%U` is expanded as sshd expands
  it, and `AuthorizedKeysFile none` looks for no file and no longer counts as a moved key file.
* **A file name that is not text is a finding wherever the folder is, not by who owns it.** A
  folder in `/tmp`, `/var/tmp`, `/dev/shm`, `/var/lib` or `/opt` that a user owns counted as the
  user's own and gave only a note, though malicious code puts its files there and can give them
  any owner. Only `/home`, `/media`, `/mnt` and `/run/media` give a note now.
* **What is read to check such files has a cap.** At most the first 1 MB of each file and 64 MB
  in all (2000 files at 16 MB could have been 32 GB read as root); a note says when the cap is
  reached.

## 0.39.5
* **The password dialog is no longer hidden behind the window at start.** The first scan was
  started while the window was still being made, so a scan as administrator asked for the
  password at once: the desktop's dialog came up first, and the window then opened on top of
  it. The first scan now starts when the window has been on screen for a moment (0.9 s), so the
  dialog appears above it.

## 0.39.4
* **sshd's files are read as bytes.** A byte that is not text written right in sshd_config, as in
  `Include /var/lib/\xff.conf`, was replaced before the pattern was read, so the scanner looked for
  a file that does not exist while sshd read the real one: a `PermitEmptyPasswords yes` there went
  unchecked. The words now reach `Include` as the bytes they are, and a file sshd reads whose name
  is not text is reported even when no folder listing found it.
* **A file name that is not text is High almost everywhere.** Only `/etc`, `/usr` and a few more
  counted before; `/tmp`, `/dev/shm`, `/opt`, `/srv`, `/var` and `/run` gave a note. Now it is a
  finding anywhere but under `/home` and in folders a regular user owns.
* **Every such file is checked before the level is set.** Only the first 20, by name, were; now all
  of them are (up to 2000), and the ones that run something are listed first.

## 0.39.3
* **A file name that is not text is reported wherever it is found.** 0.39.2 noted such names only
  when a folder was listed by name; folders the scanner walks (among them
  `/etc/NetworkManager/dispatcher.d`, `/etc/polkit-1`, `/etc/grub.d`, `/etc/dpkg/dpkg.cfg.d`,
  systemd generators and git hooks) still turned them into a name that does not exist, and said
  nothing; and the files sshd reads through `Include` were read but not reported. Every listing,
  walk and shown path now notes them, `FS-NAME-NOT-UTF8` checks what such a file holds and is
  Critical when it holds a command typical of a break-in, and the commands to check it yourself
  list or search the folder instead of naming a path that does not exist.
* **`\f` and `\r` at the end of an sshd line are no longer part of the value.** sshd takes them off
  first, so `PermitRootLogin yes` followed by a form feed, or a CRLF file with a stray `\r`, slipped
  past the checks.
* **`Include` wildcards match bytes, as sshd's glob(3) does.** `?` is one byte, so `å.conf` (two
  bytes) is matched by `??.conf`, not by `?.conf`.

## 0.39.2
* **sshd settings are read word by word, as sshd reads them.** `PermitRootLogin yes # for now`,
  `PermitRootLogin "yes"` and `PermitEmptyPasswords 'yes'` slipped past the checks for High and
  Critical settings, because the value was compared as a whole line. Values are now split as sshd
  splits them: quotes removed, `\\` as one backslash, and a word starting with `#` ends the line,
  so `Include a.conf # not` reads only `a.conf`.
* **Files whose names are not text are no longer passed over in silence.** A name that is not
  valid UTF-8 (such as `\xff.conf`) was turned into one that does not exist, and the file was
  never read, while sshd, sudo and the shell read it. sshd's `Include` now reads such files, every
  folder listing notes them, and in system folders they are a High finding (`FS-NAME-NOT-UTF8`).
* **sshd's `Include` limits are said when they are reached.** The scanner follows includes as
  deep as sshd does (16 levels, not 8), and reports `PERS-SSHD-INCLUDE-LIMIT` when the includes
  go deeper or one pattern names more than 1000 files, instead of leaving the rest out unsaid.

## 0.39.1
* **Every file sshd reads through `Include` is checked.** Only a `*` in the file name was
  understood, so a line such as `Include /etc/ssh/q[0-9].conf` or `Include /etc/*/x.conf` made
  sshd read a file the scanner never looked at. Patterns are now expanded as sshd expands them,
  with glob(3): `?`, `[...]`, character classes and wildcards in folder names, relative paths,
  quoted names and several patterns on one line. A `*` never crosses a `/`, a pattern that matches
  nothing is no error, and the files are read in sorted order, as sshd reads them, so the value
  shown for a setting is the first one sshd uses.
* **Turning a rule off hides nothing more severe than the rule is documented for.** Whether a
  rule needs its id typed before it is hidden depends on the highest level `docs/CHECKS.md` gives
  it, but the level of each finding is set in the code, and nothing checked that the two agreed.
  Now a finding above its rule's documented level is not hidden by turning the rule off, every
  test stops on one, and the three rules that could go higher than documented (`PERS-RC-LOCAL`,
  `PERS-SSH-COMMAND` and `FS-SCRIPT-SUSPICIOUS` can be Critical) are documented as they are. The
  registry no longer lists rule ids that do not exist.

## 0.39.0
* **Root trusts nothing it cannot check.** A user in the root group, an account list that is
  missing or damaged, and an access list that cannot be read or is not valid now all count as
  "someone else could change this". Before, the root group was taken to have no other members,
  and an unreadable access list was taken as none.
* **A FUSE file system mounted during a scan can no longer stop it.** Every step of every lookup
  and walk checks the mount it enters by its id, which the kernel gives without asking the file
  system, and reads the mount table again when the mount is new. Before, a mount made after the
  table was read (at most once a second) could hold the scan forever.
* **The administrator helper writes only what it says.** Its read mode writes nothing but its
  journal line: Lynis now gets a private folder for its log and report, removed after the run,
  instead of writing in `/var/log`. A change to the whitelist is one transaction: the folder is
  locked, so two changes at once are both kept; the new file is flushed and renamed last; and
  until then an error says the whitelist was not changed.
* **Nothing unchecked is taken as clean.** A capability attribute or access list that cannot be
  read is noted as not checked, never as "none"; a file that changes while it is hashed gets no
  checksum and a note; each module's outcome (complete, limited, failed) is in the report, and a
  module that stops with an internal error no longer ends the scan.
* **A text in `ignore_evidence_containing` no longer hides Critical findings.** Hide those by
  their rule or with "Hide this finding".
* **Baselines and whitelists are checked before they are used.** Files that are too large,
  damaged, from an unknown format version or changed while read are refused with a reason; a
  baseline save keeps the previous one as `.bak`; and a damaged record of offered defaults no
  longer makes the next update bring back defaults you removed.

## 0.38.2
* **Clearer comments, no change in behaviour.** The comments in the source code and the tests are
  rewritten in plain technical English, so the code is easier to read and review. Nothing the
  scanner does has changed.

## 0.38.1
* **The administrator helper no longer saves baselines.** The window stopped asking for it in
  0.36.3, but the helper still took the request. A root function nobody calls only adds to what
  could go wrong, so it is gone, and the password dialog for changes now says "Change what the
  scanner hides, also in the nightly check". A baseline to compare with is saved as root in a
  terminal with `scanner --cli --baseline-save /var/lib/scanner/saved/NAME.json`.
* **Easier to work on, no change in behaviour.** The code is formatted with rustfmt (checked in
  CI), the window is split into parts by what they do, what the program knows about its rules is
  in one registry (`src/rules.rs`), and its built-in exceptions are gathered in one place
  (`src/exceptions.rs`).

## 0.38.0
* **Root reads nothing for a person that an access list keeps from them.** The check of what a
  person may read went by owner, group and rights only, so an access list entry such as
  `user:anna:---` was passed over when anna's group allowed reading. It now decides as the kernel
  does, with named users, groups and the mask.
* **A folder or file swapped while it is walked cannot lead the scanner elsewhere.** Walks find
  each file and folder by its name in the folder that listed it, never through a link, and keep
  a handle on it: its facts are those it had when found, a folder is walked through that handle,
  and a file is read through it, so what is put at the same path later is not what is read.
* **`--root` stays inside the root.** Scanning a mounted disk, an absolute link on it
  (`/etc/shadow`) now means that path on the disk, never the computer the scanner runs on; `..`
  does not climb above the disk's root; links of the kernel's own are not followed; and paths
  outside the root are refused. Before, a link on the disk could make the scanner read and show
  the rescue system's own files.

## 0.37.1
* **No false alarm for the graphics driver's code in browsers and the desktop.** Some graphics
  drivers write the code they make while a program draws into a memory file named
  `/.glXXXXXX`. Firefox was reported as `PROC-SECRET-ACCESS` Critical and KWin as
  `PROC-INPUT-READER` High because that memory file counted as foreign code. It is now accepted,
  by that name only, in installed programs that have an installed OpenGL or EGL library loaded.
  Programs that handle keys and the password wallet still get no exceptions.
* **Better at malware from the offline lab's third series of 50 samples.**
  * A program of no package that runs straight from the download folder and hides behind
    another name (`NET-ARGV0-MASK`) is High, not Medium. A miner did that and was found as
    Medium only.
  * A program packed with UPX, dropped into a home, temporary or download folder and started
    by a program that removed its own file, is `CORR-SAME-PROGRAM` Critical also before it
    reaches the network. A Prometei sample that had not opened its ports yet was High only.

## 0.37.0
* **A compromise is not taken into the automatic baseline as an upgrade.** The nightly scan
  brought every verified apt upgrade into the baseline, also when the same scan found
  something Critical or High, and also after apt's software sources or signing keys had changed.
  A source an intruder added could offer "upgrades" whose checksums dpkg agrees with, and they
  would then look normal. Now nothing is taken in while the scan finds something Critical or
  High, or while anything under `/etc/apt/` differs from the baseline other than by a verified
  package upgrade. The upgrades stay verified, and *Notes* says why the baseline was not updated.

## 0.36.3
* **The window no longer saves baselines.** The nightly scan keeps the automatic baseline up to
  date by itself, also after updates, so *Save baseline* and its *Replace it* question are gone.
  Comparing with another saved baseline is still there; to save one, do it as root in a
  terminal (`sudo scanner --cli --baseline-save /var/lib/scanner/saved/NAME.json`).

## 0.36.2
* **Git's sample hooks in a temporary folder are no longer reported** (`FS-TMP-EXEC`). Every
  `git init` copies them into the new repository as executable scripts, but git never runs a
  hook whose name ends in `.sample`. Only unchanged copies of git's own templates are left out;
  a changed one, or a hook git would run, is still reported.

## 0.36.1
* **The window no longer hangs when you replace a saved baseline.** Choosing *Replace it* asked
  the administrator helper from the window's own thread: the window stood still while the
  password dialog waited and the helper scanned for the new baseline (a few minutes), and it
  looked as if it hung. Every request to the helper (a baseline, a change to the whitelist, the
  nightly report) now runs in the background, and the window shows what it is waiting for.

## 0.36.0
* **A program in the download folder that calls the internet is High** (`CORR-DOWNLOAD-CALLS-OUT`).
  In the offline lab, five samples of the Snowlight dropper ran from the download folder and
  tried to reach addresses on the internet, and every finding about them was only Medium.
  AppImages, and applications kept elsewhere in the home folder, are not reported this way.
  The lab's false-alarm test (`as-scanlab.sh clean`) is to pass before this is released.

## 0.35.0
* **No more false High alarm after an update.** A scan from the window or with `sudo scanner`
  brought verified apt upgrades into the automatic baseline. The next nightly scan then reported
  `CFG-BASELINE-CHANGED` ("may be hiding its traces") for an ordinary update. Now only the
  nightly scan writes the automatic baseline; every other scan only compares with it.
* **A change made while the nightly scan runs is reported.** The nightly scan compared the
  whitelist and baseline before its scan, but kept them as they were after it, up to half an
  hour later, so a change made meanwhile was never reported. Now it keeps what it compared and
  what it wrote itself, and reports such a change at the end of that run and again the next night.

## 0.34.0
**Security fix for the administrator helper. Upgrade from 0.32.0 or 0.33.0.**

The hole: Debian lets a program running as you attach to your other programs
(`kernel.yama.ptrace_scope = 0`), so malware of yours can change what the window sends to the
administrator helper. In 0.32.0 and 0.33.0 the window sent the whole whitelist to save. One
password you typed to hide a single finding could then hide every rule from the nightly scan.

The fix:
* **The window sends one small change at a time**: approve one finding, hide or show one rule,
  trust or stop trusting one program, or show something hidden again. The helper reads the
  whitelist itself, makes that one change and saves it. The whole whitelist is never sent.
  To edit the file freely, do it as root in a terminal.
* **Only rules the scanner knows** (`docs/CHECKS.md`, now built into the program) can be hidden.
  Hiding a rule that can be High or Critical needs its id typed in the window, and the helper
  checks that.
* The window can no longer be attached to by other programs of yours (`PR_SET_DUMPABLE`).
* `docs/CHECKS.md` now also lists `NET-NAME-ERASED`, `PERS-POLKIT-PERMS` and
  `PERS-SESSION-PERMS`.

Not in the package: the apt repository has one suite again, `stable`, which gets each release as
soon as CI has built it; the 3-day wait in `testing` is gone. `testing` stays as an exact copy of
`stable` for computers that chose it; switch back with `Suites: stable` (docs/install.md). A
broken release is withdrawn by marking it as a pre-release on GitHub (docs/development.md).

## 0.33.0
**Security fix for the administrator helper of 0.32.0. Upgrade from 0.32.0.**

The hole: in 0.32.0 all the helper's requests shared one polkit action, which kept the
administrator's "yes" for a few minutes (`auth_admin_keep`) for the whole session, not just the
window. In those minutes after a scan, any program running as you could, without a password,
rewrite the system whitelist to hide its own traces (also from the nightly scan), save a
baseline over the automatic one the nightly scan compares with, and read root's nightly report.

The fix:
* **Two polkit actions, each asking for the password every time.** Looking (a scan, the nightly
  report) and changing (the whitelist, a saved baseline) are separate actions with separate
  helpers, and the helper refuses any request that is not of its kind. Changing says so in the
  dialog: *"Change what the scanner hides or compares with, also in the nightly check"*.
* **Saved baselines have a folder of their own**, `/var/lib/scanner/saved/`. A baseline saved
  from the window never replaces the automatic one, and replaces a saved one only after you
  confirm it.
* **Every request to the helper is logged** to the journal (`journalctl -t scanner-helper`), with
  the user who asked; a saved whitelist also logs what is hidden now and what is shown again.
* **Two new nightly rules that nothing can hide:** `CFG-WHITELIST-CHANGED` (High) when the
  whitelist changed since the last nightly scan, listing what is hidden now that was not, and
  `CFG-BASELINE-CHANGED` (High) when the automatic baseline was changed outside the nightly scan.
  Neither can be switched off, matched away or approved, and the window offers no button to
  hide them.

Not in the package: the offline lab tests the helper on KDE, GNOME and Xfce
(`as-scanlab.sh helper --desktop all`), and from 0.32.0 on a version reaches the stable apt suite
only after that test passed (`docs/lab-passed/<version>.txt`).

## 0.32.0
* **The window runs as you.** It no longer starts itself again as root. To see everything it
  asks a small helper to scan as root, started with `pkexec`, so your desktop's own password
  dialog asks for an administrator's password. A second scan within a few minutes needs none.
* The helper does only a few checked things: a scan, saving the whitelist in `/etc/scanner`,
  reading the nightly report, and saving a baseline in `/var/lib/scanner`. Anything else in a
  request is refused. The design and its threat model are in `docs/privilege-separation.md`.
* *Restart with sudo* is now *Scan as administrator*. The scanner's own password window is only
  used where `pkexec` is not installed; the package now recommends `pkexec` and `polkitd`.
  In a terminal, sudo asks as before.

## 0.31.0
* **Check-it-yourself commands quote every name.** They are built from parts: fixed text from
  the scanner's source, and every path, user, package or process name as one quoted word. Some
  were pasted in unquoted before (a stat in `/etc/sudoers.d`, `grep '^name:'`, `dpkg -S name.so`,
  package names in `grep`): a file named to hold `;`, `$( )` or `|` could turn a copied command
  into another one. A test plants such names and checks every command a scan offers.
* **Hiding a whole rule asks first.** *Hide every … finding* says that the rule is then silenced
  in later scans, in the nightly scan and in its alert, and waits for a yes. For a High or
  Critical finding it is under *More options…*, and you type the rule's id to confirm.
* **Show hidden things again one by one.** Under *Whitelist*, *Hidden by you* lists each hidden
  rule, approved finding and program you trusted, each with *Show again*. *Show everything
  again* is at the bottom.
* **Every report says what the whitelist hides**: the number of rules and findings, and how many
  findings of that scan were left out. So do the HTML export, the nightly summary and its
  notification.

Not in the package: releases are made only from a version tag; the apt repository has a
**testing** suite (every release at once) beside **stable** (after 3 days in testing); and the
offline lab has a desktop false-alarm test (`as-scanlab.sh clean --desktop all`).

## 0.30.14
* Build: pin-project-lite updated, since 0.2.18 was yanked. The scanner is unchanged.

## 0.30.13
False alarms that the offline lab's new false-alarm test found, with ordinary programs people
install in their home folder (no new rule fired; older ones did):
* A new listening port that only this computer reaches (a development server: conda's Python,
  Node, Caddy) is Medium, not High, since the baseline. One the network reaches stays High.
* A program whose file is gone while it runs, with a newer version beside the folder it was in
  (an application that updated itself), is Low (`PROC-DELETED`) and Medium
  (`NET-DELETED-SOCKET`), not High and Critical.
* Firefox or Thunderbird as Mozilla's archive unpacks in the home folder (its own `libxul.so`
  and `application.ini`, the user's own files), and Chromium-like browsers unpacked the same way,
  holding their own cookies are Medium, not High.
* An AppImage that brings its own loader is not called a disguised process (`NET-ARGV0-MASK`).

The offline lab (run `setup-scanlab.sh` again once: the record of `scanlab`'s files has a new form):
* **The test machine's images are checked.** Their SHA-256 are kept in `/opt/scanner-lab` after
  each build and counted again before every run and update; a change is an ALARM (exit 3) and
  nothing is touched. `lab.py prepare` uses a `base.qcow2` that is there only when it has the
  recorded (`--base-known`) or pinned checksum; any other is set aside and a new one fetched.
* **More is looked at in `scanlab`:** `.curlrc`, `.wgetrc`, `.ssh`, `.pam_environment`,
  `.forward`, `.config/systemd`, `.config/environment.d`, `.local/share/systemd/user`, at jobs,
  and its files in `/tmp`, `/var/tmp` and `/dev/shm`. The lab's `curl` reads no `~/.curlrc` (`-q`).
* **The false-alarm test**, `as-scanlab.sh clean` (or `clean NAME…`): Kdenlive (AppImage),
  VS Code, Firefox, Miniforge, Node, Caddy and a self-updating application, each checked against
  its publisher's SHA-256, installed and started as a person would in a fresh machine. It passes
  only when none gets a Critical or High finding; it passes with this version. Every rule built
  on a lab sample has to pass it before it is released (`AGENTS.md`, `CLAUDE.md`).
* `summary.txt` gives each sample a verdict: it left nothing behind (no miss), found (the worst
  severity), or did something the scanner did not report; and it names missing libraries and
  other kinds of complaint from fixed lists.

## 0.30.12
The scanner is unchanged. The offline lab's `summary.txt`:
* counts the complaints a sample made and the crashes the kernel saw, and tells what they mean
  from fixed lists only (a library is missing, a segmentation fault, it reports that something
  failed …). Empty sections of the machine's log were counted wrong, and the system's own
  spinner on the same console was counted too; both are fixed.
* a sample run once more (`as-scanlab.sh again`) keeps its family name from the earlier summary.

Looked at with it: the sample MalwareBazaar calls Rekoobe (`1adee8d0…`) is a program that checks
whether an attack on the kernel can work ("precheck failed") and stops, so on Debian 13 it
leaves nothing behind and there is nothing for the scanner to find.

## 0.30.11
* A program of no package that runs from a home, temporary or download folder and has copied
  itself to a hidden file in a home or temporary folder (the same content, found by the file
  checks) is a Critical finding, also when it is not on the network. Found with a real sample
  in the offline lab: it copied itself to `~/.cache/.<name>` and `/tmp/.<name>`, kept running
  and gave Medium and High findings only.
* Offline lab: `summary.txt` also tells what the sample did, in a fixed vocabulary only: new
  connections (address and port, kind of program), new files by kind of place and name shape,
  the sizes of the program files, what ran afterwards. Names, paths and command lines are
  sorted into classes and never copied, so an agent can use it to see what a sample did.

## 0.30.10
The offline lab (`scripts/offline-lab`) keeps itself up to date and is more careful with what
comes out of `scanlab`. The scanner is unchanged. Run `sh scripts/offline-lab/setup-scanlab.sh`
again once.

* **Kept up to date.** The lab's code and the scanner `.deb` of the highest version (`sort -V`)
  live in `/opt/scanner-lab`, a folder that is yours and that `scanlab` can only read; the lab
  stays out of the `.deb`. `as-scanlab.sh update` copies them there, each file whole or not at
  all, and prepares the test machine when they changed or when it is 14 days old (then with a
  new Debian image). Every run does this first, and only one runs at a time (a lock). Git hooks
  (`post-commit`, `post-merge`, `post-checkout`) and `scripts/build-deb.sh` start it in the
  background; a hook of yours is left alone, and nothing happens in CI.
* **The reports come back safely.** Not as an archive any more: the files that are needed
  (`report.json`, `before.json`, `console.log`, `series-*.txt`), by names the script builds
  itself, only if `scanlab` says each is a regular file and not a link, read with a limit (40 MB
  each, 200 MB in all) into plain files of yours. No link is made, no mode taken.
* **Reports are untrusted text.** Each run gets a `summary.txt` with only what can be checked
  (SHA-256, family name, who ran it, rule ids with severity, counts) and no text from a report.
  Notes for agents say to read it and nothing else: `target/scanlab-results/AGENTS.md`, and
  `AGENTS.md` and `CLAUDE.md` of the project.
* **Alarm if `scanlab` has something left.** Before and after every run and update: no process
  as `scanlab`, no lingering, no cron jobs, and unchanged `.bashrc`, `.profile`, autostart and
  user units. If not: ALARM, exit code 3, nothing run, nothing stopped. Setting
  `kernel.yama.ptrace_scope = 1` is recommended.
* **The computer is up to date before a run.** `qemu-system-x86`, `qemu-system-common`,
  `qemu-utils`, `bubblewrap`, `linux-image-amd64`, `intel-microcode` and `amd64-microcode` may
  not have an update waiting (checked with `apt-get -s`, no root); apt's lists older than three
  days only give a warning.

## 0.30.9
* A program of no package that runs from a home, temporary or download folder, is on the network
  and calls itself a program of the system (`/usr/bin/sshd`, or `sshd`) is a Critical finding.
  Found with a real sample (Tsunami) in the offline lab, which only gave High.
* Offline lab: `as-scanlab.sh again SHA256` runs a sample it fetched before once more.

## 0.30.8
The offline lab can be run as its own user with one command. The scanner is unchanged.

* `sh scripts/offline-lab/setup-scanlab.sh`, once, in your own terminal: creates the user
  `scanlab` if needed, gives it a MalwareBazaar key and lets your account act as `scanlab`
  without a password (one rule, checked with `visudo`; `remove` takes it back).
* `sh scripts/offline-lab/as-scanlab.sh` then needs no password and no root: it prepares the
  test machine when needed, runs a sample not run before and copies the reports back.

## 0.30.7
* Offline lab: a report nested deeper than any report is counts as none, with every Python.
  Python 3.14 with a large stack, as on GitHub's machines, read one that 0.30.6's tests expected
  it to refuse, so the build failed there and 0.30.6 was not released.
* A process that wiped both its name and its command line is High (`NET-NAME-ERASED`), and
  Critical when it is a program of no package on the network. Found with a real sample (Gafgyt)
  in the offline lab, which only gave Medium findings.
* Offline lab: `series` takes no sample an earlier series in the same work folder ran, and
  tries families not seen before first; `--not` leaves out a family or a sample.

## 0.30.6
The offline lab (`scripts/offline-lab`) is closed off further, after a review. The scanner
itself is unchanged. Run `prepare` again: the virtual machine is another one.

* `run` and `series` refuse to start in an account that can become root (`--own-account`
  overrides); the lab's README describes a user of its own.
* Less pretended hardware: `q35` without VMware port and USB, no screen without a desktop,
  `bochs-display` with one.
* No new user namespaces inside the sandbox, checked before each run together with the home
  folders, the desktop sockets and the network. No file the machine writes grows past 12 GB.
* Refuses when a newer kernel is installed than the one running; names open processor flaws.
* The machine's log is saved without control characters; a broken report counts as none.
* `prepare` shows the SHA-512 of the Debian image, and `--base-sha512` pins it.
* `series` runs each sample as a normal user only; root is `--users root` or `both`.

## 0.30.5
Two false alarms found by installing Google Chrome in a virtual machine and scanning it:
* Chrome's own daily script (`/etc/cron.daily/google-chrome`) was **Critical**: it keeps the
  signing key of Google's software source as text and decodes it. A public key held in a
  script, decoding just that key into a file, and asking `apt-config` for apt's folders are no
  longer judged. Decoding anything else, or running what is decoded, is as before.
* Dependencies that apt took from a software source while installing a `.deb` file (as with
  `apt install ./google-chrome…deb`) were all listed as installed without a source. Those apt
  marked as installed automatically count as from a source; the file you handed over does not.

The same machine settled how Chrome treats the Widevine module for protected video: loaded
from the profile, it is in several of Chrome's processes but not in the one holding the
cookies, and the scanner shows only `PROC-BROWSER-MODULE` (Info). `scripts/chrome-check`
repeats the check.

## 0.30.4
* A program on the network that lies loose in a home folder (or in a temporary or download
  folder, or has a hidden name) and was started by a program that removed its own file, also
  through a shell, is a Critical finding. Found with a real sample (Prometei) run as a normal
  user in the offline lab: it drops a second program, lets that one use the network and removes
  itself, and was only High.
* Offline lab: `series` runs only 64-bit x86 Linux programs, each as a normal user and as root,
  in fresh machines. The machine's log says which files a sample made or changed.

## 0.30.3
* A machine without a graphical desktop (a server) no longer ignores users' autostart entries:
  a suspicious one is reported, and a new one since the baseline too. After the upgrade, an
  entry that was there before is listed as new once.
* A program outside the system folders whose calls to the internet get no answer is reported
  like one that is connected: a bot whose server is gone keeps trying.
* Offline lab: `lab.py key` saves your MalwareBazaar key without showing it; `lab.py series`
  fetches and runs samples of different families and says what the scanner found that was not
  there before each sample ran. A program made for another processor is not started.
* Offline lab: a mistyped command says how to save the key, and never repeats what was typed
  (it may be the key).

## 0.30.2
* The offline lab can list and fetch Linux samples from MalwareBazaar with your own Auth-Key
  (`lab.py samples`, `lab.py fetch`). A sample stays in its password-protected zip until it is
  inside the lab machine, and the run says whether the program with the asked-for hash started.

## 0.30.1
* The `-c` of `sh -c '… | nc -U …'` is no longer taken for netcat's own: the units of
  `cloud-init` on cloud servers are no longer Critical. Netcat's `-e`/`-c`/`--sh-exec`
  (also bundled, as in `-lvpe /bin/sh`) are still Critical.
* `scripts/offline-lab` runs a sample in a throwaway virtual machine without a network and
  reads back the report.

## 0.30.0
Every desktop that Debian's installer offers:
* File managers' right-click actions and scripts (Dolphin, Nautilus, Nemo, Caja, Thunar,
  PCManFM-Qt) are checked and recorded for the baseline. Python extensions of Nautilus, Nemo
  and Caja count as autostart (`PERS-FM-EXTENSION`, and the linked Critical finding).
* Cinnamon and MATE shortcuts, screen locks and panel buttons; Cinnamon applets, desklets and
  extensions; LXQt shortcuts and window manager (`PERS-WINDOW-MANAGER`).
* Screen locks also of xfce4-screensaver and light-locker.
* Own GNOME and Cinnamon add-ons that are new since the baseline are Medium; unpackaged ones in
  system folders are High (`PERS-UNOWNED-EXTENSION`).
* X11 sessions are explained (`DESK-X11-SESSION`), and keyboard findings weigh more there.
* What a window manager's configuration or LXQt's session file starts is judged like other
  autostart, also without a baseline.
* The self-test covers every desktop.
* Found in test machines and fixed: the rights Debian's own `slock` has (`suckless-tools`,
  unchanged) are no finding, and systemd's `(udev-worker)` and `(sd-pam)` process names are not
  called disguised. LXQt's `qlipper` port and `xscreensaver-auth` are known. A desktop session
  whose programs name it differently is explained once.

## 0.29.1
* A program that removed its whole folder is linked into the Critical finding too. It counts as
  an update only when another version lies beside the removed folder (`app-1.2` → `app-1.3`),
  not merely because the folder is gone.

## 0.29.0
No more false alarms about scanner's own package:
* The package switches the notification units on before the first nightly scan makes the
  baseline, so they cannot show up later as switched on since then.
* A package that apt is still setting up counts as installed, so a baseline made during the
  installation does not report scanner as new afterwards.
* scanner installed from its `.deb` is not listed as a package from outside the sources while
  apt has not yet fetched the list of the source the package set up (a note says so).

## 0.28.0
After a test of a downloaded program that removed itself, took another name and called home:
* A program of no package that removed its own file from a place users can write to and is on
  the network is the linked Critical finding, with the other findings about it listed under it,
  although nothing starts it. Updates that remove an old version do not count.
* `NET-DELETED-SOCKET` and `NET-TMP-SOCKET` show all of the process's sockets, connections to
  other computers first, and the linked finding also shows ports only this computer reaches.
* An unusual outgoing connection of a program that is gone from disk is High.
* A program from a home or temporary folder that calls itself something unlike its file gets a
  line in the evidence saying so.

## 0.27.0
* The package installs its own apt source and signing key (`scanner.sources`,
  `/usr/share/keyrings/scanner-archive-keyring.gpg`), so updates arrive with `apt upgrade`. The
  scanner does not report that source while it uses the package's unchanged key.
* The package carries checksums of its files (`md5sums`).
* The apt repository's `Release` file now expires after 30 days (it is signed again weekly), a
  failure in the middle of a pipeline stops the run, the signature is also checked with the key
  the newest package ships, and the Pages site has a start page.

## 0.26.0
* A line in a package's file list no longer makes a file the package's. Code and settings also
  need the package's checksum (and matching content), and the package has to be installed. A
  file that only a list claims is High (`PERS-FALSE-LISTING`), counts as no package's, and is a
  sign for the linked Critical finding.
* The package fingerprints include the file lists, so the baseline sees a list that changed
  without apt (`BASE-PACKAGE-REPLACED`). Older baselines get them from the next clean scan as
  root.
* A program whose file pretends to be another one and that is on the network is the linked
  Critical finding.
* The unchanged guest agents of virtual machines (SPICE, VMware, VirtualBox, QEMU) at their
  usual paths are Info instead of Medium.

## 0.25.1
* Programs of no package in the system folders (`PERS-UNOWNED-BIN`, and the High ones of
  `PERS-UNOWNED-LIB`) are one finding each, with the path in the title (past 20, the rest share
  one). Approvals of the earlier grouped finding no longer apply, so they show once more.
* A person's own crontab is Low (was Medium; root's stays Medium).
* An `@reboot` job is raised for being newer than the baseline only when it starts a compiled
  program, not one of your own scripts.

## 0.25.0
After a test run of Mirai in a virtual machine:
* Root running a program of no package from a place users can write to, which talks to the
  internet, is the linked Critical finding even when nothing starts it again.
* Raw IP sockets are read (`/proc/net/raw`, `raw6`) and mapped to their programs
  (`NET-RAW-SOCKET`): High for a program of no package sending TCP, UDP or any protocol, as
  Mirai does to look for victims.
* An unusual outgoing connection of a program of no package that root runs is High.
* `PROC-ROOT-ODD-PATH`, `PROC-TMP-EXE` and `PROC-DELETED` give one finding for each program,
  naming all its processes.

## 0.24.0
After a test run of Catstorm in a virtual machine:
* What starts a compiled program of no package by itself is High without any baseline: the
  findings about it (cron, systemd units, autostart …) are raised, and one is made
  (`PERS-STARTS-UNOWNED`) where there was none, such as for a script in `/etc/profile.d`. A
  program among the system's own is pointed out as posing as part of it.
* The findings that the linked Critical finding builds on are listed under it: as one line each
  in the text report, folded in the window and the HTML page, and not again among the High and
  Medium findings. In JSON they have a `part_of` field.
* All listening ports of one program are one finding, however many processes run it.
* A new version of scanner that apt does not explain says that it is the scanner itself, and
  how to check the file.

## 0.23.0
After a test run of Prometei as root in a virtual machine:
* A unit of no package in `/usr/lib/systemd/system` or `user` is High (`PERS-UNOWNED-UNIT`),
  and kept in the baseline.
* Programs of no package in `/usr/bin`, `/usr/sbin` and `/usr/libexec` are High
  (`PERS-UNOWNED-BIN`).
* The baseline records which units are switched on (the links in `*.wants` and the like) with
  what they point to; a new or redirected one that no apt install or upgrade explains is High
  (`BASE-UNIT-ENABLED`). It also records `/usr/local/bin` and `/usr/local/sbin`; new and changed
  files there are reported.
* A program of no package that root runs and the network can reach is High, also under a
  whitelisted name among the packages' programs.
* The linked Critical finding also counts, for a root program, that it and its unit pose as part
  of the system, or that a file everyone may write to was changed in the minute it started.
* An older baseline gets the new lists from the next clean scan as root.

## 0.22.0
After a test run of the Prometei botnet's program in a virtual machine:
* Signs about the same program are linked. A program of no package that starts by itself, is on
  the network and removed its own file, or is tied to a program that hides, gives one Critical
  finding (`CORR-SAME-PROGRAM`), and the conclusion says the computer is probably compromised.
* A program in a home folder that listens to the network is High (was Medium).
* An `@reboot` job that starts a program of no package, newer than the baseline, is High.
* Every program running from a home folder is reported, also one directly in it
  (`PROC-HOME-EXE`, now once for each program). A UPX-packed program running from a folder users
  can write to is High (`PROC-PACKED`).
* The baseline records the programs in home folders, their download folders and `~/.local/bin`;
  new and changed ones are reported (`BASE-HOME-PROGRAM-NEW`, `-CHANGED`). An older baseline
  gets the list from the next clean scan as root.
* High and Critical findings about programs give their SHA-256, also for deleted programs.
* A program's finding about several listening ports now lists every port as a subject, so an
  approval of such a finding shows it once as having new ones.

## 0.21.5
* The `.deb` is reproducible: the same commit built in `packaging/builder/Dockerfile` gives the
  same file, byte for byte (see "Rebuild it yourself" in the README). Dates come from the commit
  (`SOURCE_DATE_EPOCH`), the building computer's folders are no longer written into the program,
  and owners, rights, order and compression are fixed.
* GitHub builds the package a second time on another machine, and releases only if both are
  identical.
* The build image is pinned by digest, with Debian's packages as of the image's day and a Rust
  download checked by its SHA-256.
* Dependabot also proposes updates of the Rust dependencies and of the build image, with the
  same week's wait as for the actions.

## 0.21.4
* Dates and times are handled by `jiff`; `chrono`, which is declared unmaintained
  (RUSTSEC-2026-0543), is gone, and `cargo deny` passes without exceptions.
* A file with a modification time far outside the calendar could stop the whole scan; it is now
  shown as modified "at an unknown time".
* In the hour that is repeated when summer time ends, a time in the apt and dpkg logs is now read
  as intended (the old library gave the later moment for the earlier one and the reverse).

## 0.21.3
* What cannot be identified cannot be approved: a program read from a pipe or socket (also with
  its writer still running), a file that could not be read, is gone or changed after the start,
  and a program that ended too soon. No approval hides such a finding, and it is new every night.
* The limit of start times when the clock is set after boot is explained in the code and README.
* Releases carry `SHA256SUMS` and a signed record of where they were built
  (`gh attestation verify`).
* Build: actions pinned to commits (Dependabot proposes updates), only a separate release job
  may publish, `cargo deny` checks the dependencies (also weekly), `cargo clippy` with warnings
  as errors, one stated Rust version. A released version's files are no longer replaced.
* `chrono` is declared unmaintained (RUSTSEC-2026-0543); no vulnerability is known. Excepted in
  `deny.toml` until it is replaced.

## 0.21.2
* A script changed after its process started (written over, run and put back) is no longer
  taken for what was read: the subject says *(changed after the process started)*.
* An interpreter that names no script says where its program comes from: a pipe and who writes
  into it, a socket, a file with its fingerprint, or a terminal. `curl … | python3` is no longer
  the same thing as your Python prompt.
* Approving a High or Critical finding that rests on a command line no longer hides it: it is
  listed as Low, "approved; rests on what the process says about itself".
* At most 16 MiB of each script are hashed (was 256 MiB), so that many large files cannot hold
  up the nightly scan.
* Subjects of such processes have changed: approvals of them made earlier show once more, and the
  first night may count such High and Critical findings as new once.

## 0.21.1
* An approval no longer covers a finding that has grown more serious. It records the severity,
  and the finding shows again as "now High, approved as Medium". Findings without subjects are
  approved the same way (`[[approved_findings]]`, no longer by name).
* Subjects of running programs name the user, so the same program run by root is news, and the
  content of the script a shell or interpreter was told to run, so a rewritten script is news.
  The documentation says what this rests on: the command line is only the process's own word.
* Listening ports say who can reach them, so an approved port on this computer only that opens
  to the network is news. A single public address is now called out as reachable from the
  internet.
* Approvals of running programs made with 0.21.0 show once more (their subjects have changed),
  and the first night may count such High and Critical findings as new once.

## 0.21.0
* Findings now list what they are about (`subjects`): redirected names, preload libraries,
  crontab lines, keys, programs and destinations, and so on, all of them, also those the
  evidence leaves out.
* A new thing is now told as new: the alarm, the summary and the notification count a finding
  as new when its rule did not report one of its subjects the night before. Before, another
  name in `/etc/hosts` under the same title counted as "none new".
* The whitelist no longer hides what comes later. *Hide this finding* approves what the finding
  is about then; when something is added, it shows again with "1 new since you approved it".
  Approvals hold fingerprints, not file contents.
* Findings about a whole file (hook scripts, SUID and changed system programs, preload
  libraries and the like) show again when the file's content changes.
* Old `ignore_findings` lines work as before; the notes say which of them hide findings about
  several things.
* The first night after the update may count known High and Critical findings as new once.

## 0.20.2
* The alarm is told what is new: `NEW_CRITICAL` and `NEW_HIGH` count the findings that were not
  there on the last night that was passed on. The summary, the window's line and the
  notification say it too, and a notification insists only for a new Critical finding. The
  example alarm is loud for what is new and sends a short reminder otherwise.
* An alert program with a line `#scanner:always` is run after every nightly run, also a quiet
  one, for a dead man's switch outside the computer (example included). Silence on the computer
  itself proves nothing, and the documentation now says so.
* `sudo scanner --test-alert` tries the alert program with made-up numbers and shows what it
  answered.
* The documentation warns about sending titles of findings on: they can hold an attacker's file
  names.
* An alert program installed from the earlier example keeps working. Copy the new example to get
  the new behaviour.

## 0.20.1
* Root's own alarm, which your programs cannot silence: if `/etc/scanner/alert` exists (only
  root can change it), the nightly service runs it after a run with High or Critical findings
  and after one that left no result (`--nightly-alert`, example in the documentation). The
  desktop notification is described as what it is: a convenience.
* The notification units no longer run for system accounts, such as the login screen's
  (`ConditionUser=!@system`).
* Fixed: stopping a tool's processes signalled process numbers, which could have passed to an
  unrelated process in between. They are now signalled through a pidfd after checking that it
  is the same process.

## 0.20.0
* The nightly scan's result now reaches you. Each run writes a summary that everyone may read
  (`/var/cache/scanner/last-summary`: time, verdict and counts only). The window shows it with
  *Show report* (`--show-nightly`, asks for your password), and a desktop notification
  (`--notify-nightly`, user units `scanner-notify.*`) tells you about High and Critical
  findings, a run that did not finish, and a nightly scan that has stopped.
* The newest 90 nightly reports are kept (`--keep-reports`).
* At a tool's time limit everything it started is stopped, also processes that left its process
  group or lost their parent.
* `fuseblk` mounts made by users are left alone like other FUSE mounts.

## 0.19.7
* Fixed: a tool that reached its time limit was stopped without what it had started, which could
  keep its output open and hold the scan for ever. The whole process group is stopped, the
  readers have a limit of their own, and at most 64 MB of output is kept.
* Fixed: a nightly scan that hung stayed "running", so no later one ever started. The service
  has a two hour limit (`TimeoutStartSec=`), and the next report says at the top that the
  previous nightly scan did not finish (`INT-SCAN-UNFINISHED`).
* Fixed: with `user_allow_other`, a user's FUSE file system that never answers could stop a root
  scan. Nothing in FUSE file systems that users mounted is looked at, also not by folder walks
  (a new walker asks before it opens a folder). New `KERN-FUSE-ALLOW-OTHER` (Low).

## 0.19.6
* Fixed: a huge file that takes no room on the disk (`truncate -s 64G ~/.bashrc`), or a link to
  `/proc/kcore`, could use up all memory and stop a scan. At most 16 MB of a file is read (more
  for the few large system files), with a note; a person's settings file or script that large is
  also reported (`FS-READ-CUT`). Shell histories and login logs are read from their end.
* Fixed: root read, and could quote in the report, files that the person who had linked to them
  could not read (`ln -s /root/.bash_history ~/.bash_history`). Where a person chooses what is at
  a path, they must be able to read it themselves; otherwise it is skipped, noted, and a link is
  reported (`FS-LINK-UNREADABLE`).

## 0.19.5
* Fixed: a pipe or a link put where the scanner reads could make a scan (also the nightly one)
  wait for ever or open a device. Every file is now found first, checked to be a plain file
  through that handle, and then opened. Files in a process's own root are reached without
  following links, and read only when they are the ones loaded.
* Fixed: a control group name that a person chose themselves (under `user@….service`, or run by
  `cron` or `atd`) no longer quiets or hides anything. Rootless containers' posing programs are
  High; programs from home folders inside Flatpak apps (game launchers and the like) are High
  in `PROC-NAMESPACE`; installed programs your systemd runs in their own namespaces are listed
  as Low.
* `PROC-NAMESPACE` lists the worst spaces first, and says when there are more than it lists.

## 0.19.4
* Fixed: a program could be passed off as an installed one by mounting it at that path in a
  namespace of one's own (`bwrap`, no root needed), and so read saved passwords or answer as the
  wallet without a finding. Program files and loaded libraries of processes with their own mount
  namespace are now compared by device and inode with the real files; Flatpak programs only count
  when they are files under `/var/lib/flatpak`. Flatpaks installed for one person no longer get
  exceptions.
* New `PROC-FAKE-PROGRAM`: a program that shows another's path. `PROC-NAMESPACE` no longer lets
  bubblewrap explain programs from home or temporary folders, or posing ones.
* The browser video module's checksum is that of the file the browser loaded.
* The user list is read once per scan.

## 0.19.3
* Chrome and browsers like it load the Widevine video module from the profile in the home
  folder, which 0.19.2 would have reported as Critical code in the process holding the cookies.
  It is now accepted at exactly that path, for that browser and user, and listed as
  `PROC-BROWSER-MODULE` (Info). Not yet tried on a computer where Chrome has downloaded it.
* A program whose memory maps cannot be read no longer counts as clean (its finding says it
  could not be checked); key programs that could not be read are listed as **NOT CHECKED**.
* Qt's `JITCode:` memory files are only accepted in installed programs known to compile QML,
  never for key programs or the password wallet.

## 0.19.2
* An installed program with foreign code in it no longer gets its exception in the sensitive
  checks (saved passwords and cookies, who answers as the wallet, keyboard readers, the virtual
  keyboard): code from a temporary or home folder, `/run/user` or memory. The finding weighs
  more and lists the code. Installed programs asking the wallet are reported then too.
* `PROC-KEY-LIBRARY` counts every executable mapping, not only files named `.so`, also from
  `/run/user` and `memfd`.
* New `KERN-PTRACE-SCOPE` (Low): `kernel.yama.ptrace_scope = 0` lets your programs write code
  into each other; set it to 1.

## 0.19.1
Programs were approved by names they choose themselves: `exec -a firefox sqlite3 …/cookies.sqlite`
or a Python script renaming itself passed as the browser, as the password wallet and more.
* Wherever a name earns an exception, only the program file now counts, never `comm` or
  `argv[0]`, and never an interpreter, shell or loader: saved passwords and cookies, who answers
  as the wallet or portal, keyboard readers, typing tools, camera and microphone, CPU use,
  root-like rights, packet sniffers, direct DNS, trusted listening ports (also in baseline
  comparisons), debuggers and Wine's server, sandboxes and namespaces, Steam, eBPF holders,
  OpenVPN and the renamed-process list.
* Chromium's `--type=` option explains a sandbox only for a program whose folder holds
  Chromium's files.
* Tools written in a script language (for example `solaar` or `input-remapper`) can no longer
  be recognised and may show up; hide the finding if it is yours.
* Without root, services whose program file cannot be read are listed as **NOT CHECKED**.
* `BASE-LISTEN-NEW` says how sockets without a readable program file are matched.

## 0.19.0
What others write can no longer pose as something else, and checks that fail say so.
* Login logs: anyone could add lines with `logger` to raise a Critical alarm, or flood the
  journal so that real lines were never read. Lines now count only when the journal's own
  fields show that the right program sent them, and each group of programs is read by itself.
  Others are listed in `AUTH-LOG-UNCONFIRMED` (Low). Findings from `auth.log` say that they
  may be forged. The suggested `journalctl` commands filter the same way.
* Control and direction characters in file names, command lines and process names are written
  out (`\x1b`, `‮`) in the terminal, the HTML and JSON reports, the window and copied text,
  so a name cannot erase its finding or run pasted text. Commands to copy quote such names
  with `$'…'`; quoting also works in fish now.
* A command in `BASE-LISTEN-NEW` put the program's own name into the shell unquoted.
* Random ports are only ignored for a program known by its full path, so a back door named
  like `kdeconnectd` is seen. Older baselines get the paths of installed programs after a clean
  scan as root.
* The nightly timer may now list the firewall rules (`CAP_NET_ADMIN`) and ask sessions and
  sound servers (`CAP_SETUID`, `CAP_SETGID`). Checks that could not ask (firewall, port
  forwarding, eBPF, session bus, portal, recording) say **NOT CHECKED** in the notes, and an
  unreadable firewall is no longer recorded as switched off.
* systemd units and drop-ins are also looked for in `system.control`, `user.control`,
  `/etc/xdg/systemd/user`, `/usr/local/lib/systemd/user`, `/usr/local/share/systemd/user`,
  `/run/systemd/user` and `/run/user/<uid>/systemd/user`.

## 0.18.5
* As root, a baseline that others can change is no longer used. Since 0.18.4 a baseline saved
  to your home folder with `sudo` belongs to you, so a program of yours could add its own
  service, package or firewall rule to it and a later comparison would take it as always
  there. `--baseline-compare`, `--baseline-diff` and *Compare with* in the window now refuse
  such a file and say how to keep one in `/var/lib/scanner/`; saving one elsewhere warns.
  The automatic baseline is not affected.
* `scripts/sandbox-vm-test.sh` works again: it keeps its files in a folder only root can change.

## 0.18.4
Another program of yours could get root through files the scanner saved as root:
* A link planted as `~/scanner-report.json` (or any report, baseline, screenshot or whitelist
  path) made root overwrite the file it pointed to, and the window then gave it to you, so
  `/etc/passwd` could be taken over. Root now writes only where root alone can change the whole
  path; everything else is written by a child process that has dropped to your user first, and
  nothing is handed over with `chown` any more.
* `--update-config` on a file in such a place runs entirely as that user.
* As root, a whitelist that others can change is no longer read (for example your personal one
  when `/etc/scanner/whitelist.toml` is missing): the defaults are used with a warning, and
  `--config` with such a file is an error.
* Files in your home folder that an older version left owned by root are not overwritten;
  remove them first.

## 0.18.3
Another program of yours could use the root question to steal your password or get root:
* sudo is only `/usr/bin/sudo`, checked to be owned by root, set-uid and not writable by others.
  A fake `sudo` in `~/.local/bin` (first in Debian's `PATH`) is never started.
* Root rights are only asked for when only root can change the scanner and every folder above
  it. A copy in `target/release/` or a download folder now runs without root and says why;
  install the `.deb` package.
* External tools (`ss`, `journalctl`, `debsums` …) are only taken from the system folders, also
  in scans without root, so a fake one cannot hide what it does. `PATH` is set to those folders.

## 0.18.2
* The Steam exceptions of 0.18.1 were too wide: Steam's folder can be written by any program of
  yours. Ports and connections are now Low (visible), only for `steam`/`steamwebhelper` started
  by Steam's main program; Steam's containers and games are listed as Low instead of hidden.
  A program that merely lies in Steam's folder gets no exception.
* `/proc/self/exe` is only accepted when the process shows `exe` or its own name, or is
  installed; a home program posing as another is reported again.
* The Python permission warning only mentions root for system folders; the package change
  warning explains what a moved or restored system looks like.

## 0.18.1
Fewer false alarms on a gaming desktop:
* Steam's helpers started as `/proc/self/exe` are no longer "disguised process names".
* The Steam Linux Runtime container (`srt-bwrap`, `pv-adverb`) and Steam's own browser sandbox
  explain their namespaces.
* Steam's game and Remote Play ports are Info.
* NVIDIA's kernel thread `vidmem lazy free` is known while the driver is loaded.
* `sshd_config` and other settings that still are what their package put there are no longer
  reported for keeping the package's date.
* A login attempt without a user name says "(none given)".

## 0.18.0
* Packages stay protected after updates: a new version that apt installed from a source (shown
  by its history, with dpkg's files untouched since) is written into the automatic baseline with
  its fingerprint. Other changes are reported (`BASE-PACKAGE-CHANGED`), including `.deb` files
  installed by hand.
* The package fingerprint also covers the debconf script (`config`) and `triggers`; older
  baselines are completed without false alarms.
* Python: others being able to write to Python's own folders, `.pth` or `sitecustomize` files is
  High (`PERS-PYTHON-WRITABLE`); access lists (`setfacl`) are read.
* The home folder search only skips caches, games and containers at their usual place; project
  folders with such names are searched.

## 0.17.0
* The home folder search reaches your projects first: package caches are skipped, ordinary
  folders come before hidden ones, and the hidden folders with Python environments are searched
  on their own.
* `PERS-PYTHON-PATH` now looks at who can write: a folder added by a `.pth` file, or one above
  it, that everyone, a group with other members or another user can change is High, wherever it
  is.
* Packages installed by the Debian installer or aptitude are recognised (`/var/log/installer/status`,
  `/var/log/aptitude*`), so they no longer show as local.
* The baseline keeps a fingerprint of dpkg's checksums and scripts for each package; a package
  that changed without a new version is reported (`BASE-PACKAGE-REPLACED`).

## 0.16.0
Fixes:
* A planted `.deb` could hide by naming a Debian maintainer. A package now only counts as an old
  Debian package (or old kernel) when apt's records show that apt installed it, and the baseline
  reports every package no source offers that was not installed in that version when it was made.
* Python: `.pth` files that only add folders are recorded too; `sitecustomize`/`usercustomize`
  are looked for in the added folders; a folder in `/tmp`, `/dev/shm` or another user's home is
  High (`PERS-PYTHON-PATH`).
* A GRUB (or fwupd) update that writes its boot file again is Info, not Medium.
* Docker and libvirt rules that only differ in container addresses or interface names no longer
  count as new firewall rules.

Improvements:
* Home folders are walked once per scan for Python environments, VS Code tasks, `.env` and proxy
  auto-config files.
* VS Code: the user's own `tasks.json` is checked; `task.allowAutomaticTasks: "on"` makes folder
  tasks High and is reported (`PERS-VSCODE-AUTOTASKS`).

## 0.15.0
Fixes:
* Firewall: a rule that lets an internet address in is flagged also when it names a port or a
  set; chains reached by `jump` count. `iptables-legacy` rules are read too, so they no longer
  give a false "No firewall". Every accept rule is kept in the baseline, and new ones are
  reported (`BASE-FIREWALL-RULE`).
* Python: a `.pth` line is only skipped when it is exactly what setuptools, virtualenv or
  coverage write; searching for words let obfuscated code through.
* Boot files: a `grubx64.efi` built by `grub-install` (without the signed GRUB package) is no
  longer reported as High; the baseline remembers it instead.
* Capabilities: rights a program holds but has switched off (`CapPrm`) count, and so does
  `cap_fowner`.
* Proxies: only this computer's exact names and addresses count as local
  (`localhost.evil.example` no longer does).
* Debian packages that the sources no longer carry (after an upgrade) are one Info line.
* Editors: lazy.nvim plugins and `vim.cmd("!…")` are checked; a folder named like an extension
  with another ending no longer hides.
* Searches that stop at a limit now say so in the notes. Two remaining Swedish messages are in
  English.

New checks:
* Kernel options: `systemd.debug_shell`, `lsm=` without AppArmor, `intel_iommu=off`,
  `amd_iommu=off`, `kgdboc=`, `kgdbwait`, `rd.shell`, `rd.break`, `break`; also in
  `/etc/default/grub.d/*.cfg` and `/etc/kernel/cmdline`.
* VS Code tasks that run when a project folder is opened.
* JetBrains plugins.
* Packed apt package lists (`.lz4`, `.gz`, `.xz` …).

## 0.14.1
* Fixed a false High alarm `NET-SS-MISMATCH` for short-lived sockets (for example a UDP socket on a
  random port): `/proc/net` was read well before `ss` ran. Now `/proc/net` is read just before and
  just after `ss`, and a port is only reported when it is missing in three comparisons in a row.
  Ports that differ only for a moment are mentioned in a note.

## 0.14.0
* `chkrootkit` and `rkhunter` are removed: the scanner no longer runs them or suggests them.
  The full scan runs `debsums` and `lynis`.

## 0.13.1
* Fixed a false High alarm: `/var/lib/dpkg/diversions` was only recorded by the file permission
  module, which the window's ordinary scan leaves out. That scan still marked the automatic
  baseline as up to date, so the next full scan reported the file as new. Files the baseline
  compares are now always recorded by `persistence`, and the baseline is only marked as updated
  after a scan with both `persistence` and `desktop_session`.

## 0.13.0
* Python code that runs at every start: `.pth` files, `sitecustomize.py`, `usercustomize.py`,
  also in virtual environments.
* Packages no software source offers, and versions newer than the sources.
* `/etc/update-motd.d` and logrotate scripts; `.path` and `.socket` triggers, also ones created
  on the fly; stronger check of `/etc/ssh/sshrc`.
* Proxy variables, curl, wget and git proxies, PAC files.
* Programs of no package in `/usr/lib` and other files of no package in `/etc/systemd`.
* MIME and link handlers; Vim, Neovim and VS Code-family plugins.
* Firewall: whether anything refuses incoming connections, and rules that let single internet
  addresses in.
* shim and GRUB on the EFI partition compared with their packages.
* Root-like capabilities of running programs.
* Baseline: new editor extensions, new local packages, firewall switched off.

## 0.12.1
* Fixed false alarms after upgrading from an older version: browser and mail key lists
  (`pkcs11.txt`) were reported as new High changes, and unchanged package files (kernel hooks,
  signing keys, p11-kit modules) as Medium. Package files are now checked, including links to
  them; other files unchanged since before the baseline become one Info line, and the
  baseline takes them in.
* A changed `pkcs11.txt` in a home folder is Medium.
* Accounts without a login made by packages and the kernel NFS client's sockets are Info.

## 0.12.0
* New level **Info** for ordinary desktop activity: one line each, never changes the verdict,
  hidden in the window until switched on. Findings about your own files are marked user level.
* Every finding about a process or file says parent process, user, package and time.
* Desktop: automatic login, lingering users, remote and root sessions, weakened KDE screen
  lock, open X servers, KDE's X11 key access, programs that type for you, the input group,
  menu entries in home folders.
* Sound and screen: PipeWire/WirePlumber commands and network audio, programs recording,
  camera and microphone devices, portal permissions.
* Keys: GnuPG helper programs, PKCS#11 and p11-kit libraries, libraries loaded into key
  programs, who answers as the password wallet and desktop portal.
* Network: services that should only listen locally (debuggers, databases, AI and development
  servers), LLMNR, separate routing tables.
* Containers: Podman Quadlets, rootless sockets and the Podman API; scripts in `~/bin`.
* Debian: merged `/usr` links, hand-made diversions, apt download settings and signing keys,
  kernel installation hooks, unified kernel images.
* Baseline: new browser add-ons.

## 0.11.1
Fewer false alarms:
* KDE screen lock: the password box closing after a fingerprint or smart card unlock is no
  longer counted as a failed login.
* rkhunter "file properties have changed": files that match their package and were updated by
  apt become one Low finding; files that do not match are High.
* Lynis "apt-get check failed" is tried again; Low when the package system is fine.
* Journal files set aside after an unclean shutdown are Low.
* The same gap in the login records is reported once.
* AppArmor profiles shipped in complain mode and systemd's own eBPF filter are no longer listed.

Publishing: releases were missing because tags without a message were not pushed. The publish
script now sends the version tag by name, and GitHub also releases a new version when only
`main` is pushed.

## 0.11.0
* Password stores: programs other than the browser or wallet that have saved passwords,
  cookies or wallet files open.
* Keys and logins that other users can read (`~/.ssh`, `~/.gnupg`, cloud, Kubernetes, GitHub,
  Docker and package tokens, `.netrc`, `.env`).
* Environment variables that load code, in running programs and in environment files; SSH agent
  sockets in unusual places; tokens carried by programs (names only).
* Password wallet: the full scan listens 15 s for programs asking the Secret Service or
  KWallet for secrets (`--watch-wallet SECS`, setting `wallet_watch_secs`).
* io_uring in programs outside the system folders; user, network and mount namespaces that no
  known sandbox explains.
* Hardware: USB devices that are both keyboard and drive (now and in the kernel log),
  Thunderbolt security and devices; raw packet sockets that read all traffic.
* Browser helper scripts with break-in commands are Critical; helper descriptions are recorded.
* Baseline: new USB keyboards and Thunderbolt devices.

## 0.10.0
* Desktop apps: running remote desktop programs, KDE unattended screen sharing and screen lock,
  Flatpak permissions and sources, unsigned and classic snaps, AppImages, Hyprland plugins,
  files and icons on the desktop, services created on the fly.
* Browsers: native messaging hosts, replaced search engine, unfamiliar DNS-over-HTTPS server.
* Network: Bluetooth keyboards and visibility, shared folders, DNS settings and VPN leaks,
  SSH agent forwarding, who can reach each port; a script's server on this computer only is
  Low instead of a bind shell.
* Shells and download tools started by browsers or document viewers.
* Integrity: kernel start options, GRUB scripts, the kernel file against its package, disk
  errors, logins near time jumps. AppArmor and SELinux.
* Logins and updates: pkexec and polkit approvals and failures, missing security source, old
  sources, processor microcode, firmware updates.
* Baseline: new SSH keys (Critical), new Bluetooth devices, AppArmor switched off. A program
  deleted while running from a temporary folder is Critical.
* New setting `remote_desktop_programs`.

## 0.9.1
* `--screenshot` also works when the screen is locked or the window cannot be painted: after
  20 seconds the same content is drawn without a screen and saved.

## 0.9.0
* New module `desktop_session`: all desktop checks (autostart, session and login-screen
  scripts, D-Bus services, portals, KDE, GNOME, XFCE, window managers, keyboard readers,
  Wayland/X11) are gathered there, with titles labelled `[xdg]`, `[kde]`, `[gnome]` and so on.
  Findings you hid earlier stay hidden. `persistence` keeps network and sleep scripts and
  polkit rules.
* Servers without a graphical desktop skip the desktop checks; the baseline reports a desktop
  that appears (`BASE-DESKTOP-NEW`).
* A new or changed desktop startup file in a home folder is a Medium difference from the
  baseline (system files stay High).
* The baseline now needs `desktop_session` too; older automatic baselines are completed after
  the next clean root scan.

## 0.8.0
* Autostart: more system folders, programs that no package installed, and user entries that
  replace system entries.
* All desktops: session D-Bus services, portals, `xhost +`.
* KDE Plasma: saved session, notification actions (lock and login hooks), shortcuts, KWin
  scripts and window rules, proxy. GNOME: dconf settings (shortcuts, proxy, remote desktop,
  screen lock, extensions) and saved session. XFCE: session, shortcuts, panel and saved
  session. sway, i3, Hyprland, openbox, LXDE, labwc, wayfire, fluxbox and idle/lock daemons.
* Programs that read the keyboard directly, keyloggers; the report says whether a session is
  Wayland or X11.

## 0.7.0
* `--baseline-diff [FILE]` (and a checkbox in the window) shows only what changed since the
  baseline. The baseline now also records Secure Boot, lockdown and UEFI boot entries.
* Startup: systemd generators and drop-ins, `binfmt_misc`, git hooks, dpkg/pip/npm settings,
  initramfs hooks, unexplained files inside boot images and boot images rebuilt on their own.
* Processes and network: traced processes, mounts that hide processes or replace files, `ps`
  compared with `/proc`, undeclared tunnels and WireGuard peers, tunnel tools, reverse SSH,
  old-style iptables redirects.
* Kernel: eBPF programs, decoded taint marks, Secure Boot, lockdown, boot entries.
* Files: programs rewritten after installation, timestamps that do not fit, more system files
  (systemd, polkit, `pkexec`, libpam, libc) compared with their packages.
* New setting `tunnel_programs`.

## 0.6.0
* Desktop startup: XDG autostart is judged by what it runs, plus login, sleep and network
  scripts, login-screen settings and polkit rules (all part of the baseline).
* Home folders: downloads (programs, disguised files, suspicious scripts), hidden programs, and
  browser add-ons, proxy and remote-control settings, launchers and policies.
* Fewer false alarms on desktops: users' own services, scripts and cron jobs may point into
  their home folder; sockets under `/run/user` are normal; AppImages are Low; high CPU needs an
  hour for installed programs and skips browsers, compilers and indexers; more cloud sync, music,
  Bluetooth and printing programs are trusted; link-local listeners are not reported.
* `chkrootkit` and `rkhunter` findings are a second opinion: at most High and Medium.
* Login messages say where it happened (display manager, screen lock …); refused `pkexec`.
* New settings `high_cpu_minutes`, `cpu_heavy_programs`, `download_dirs`.

## 0.5.0
* Files: executable programs in temporary folders (also when `/tmp` is held in memory, including
  SUID files there), file capabilities, locked (immutable) files, SUID shells and interpreters,
  and system programs and PAM modules compared with their package checksums.
* Processes: long-running high CPU use, `LD_LIBRARY_PATH` into temporary folders.
* Persistence: apt software sources (unsigned, outside Debian) and apt hooks, suspicious
  commands in shell histories, accounts or groups that share an ID or name. The apt files are
  part of the baseline.
* Logins and network: SSH logins from the internet, firewall port forwarding.
* New settings `allowed_capability_files`, `trusted_apt_hosts`, `high_cpu_percent`.

## 0.4.2
* The log checks look back four weeks (28 days) and no further, for the journal and for
  `auth.log`/`syslog` files. The setting is now called `log_days` (it replaces `login_days`).

## 0.4.1
* Fixed: the scan seemed to hang at *Logs and clock*. Verifying the whole system journal (which
  can take minutes) now runs only in the full scan, stops after `journal_verify_secs` (90 s) and
  says so while it runs. Large log files are only read at the end.

## 0.4.0
* Network: unusual outgoing connections, direct DNS (tunnelling), unknown resolvers,
  `/etc/hosts` redirects, ARP duplicates, default routes, promiscuous interfaces.
* New **Kernel and modules** check: hidden/rootkit/out-of-tree modules, dangerous sysctls,
  modprobe commands.
* New **Web files and containers** check: web shells, container socket/API, privileged containers.
* New **Logs and clock** check: silenced/empty logs, login records, journal verification,
  clock and time jumps.
* Persistence: udev rules, `at` job contents, added certificate authorities, private key rights.
* Accounts: the baseline records accounts and powerful groups (new accounts, UID/shell/group/
  password changes); account creation and group additions are read from the logs.
* Quoted commands (`sh -c 'curl … | sh'`) are recognised.

## 0.3.4
* New check **Login attempts** (`auth_logs`): reads the journal (or `auth.log`) for SSH password
  guessing, unknown user names, a login that succeeded after many failures (Critical), root
  password logins, and wrong or refused sudo, su, console, desktop and screen-lock passwords.
  New settings `login_days` (7) and `login_fail_threshold` (10).

## 0.3.3
* The whitelist follows new versions: new default entries apply when the file is loaded and are
  written into it by `scanner --update-config` (run by the `.deb` on every install and upgrade).
  Own entries and comments are kept, a `.bak` copy is saved, and removed entries stay removed.
  `add_new_defaults = false` switches this off.

## 0.3.2
* Changed files are verified against apt: if the file matches its package and apt installed or
  upgraded that package after the baseline, it is no longer flagged (listed in the notes and taken
  into the automatic baseline). Everything else is still flagged, with what was checked.
* Lynis suggestions are listed; several changed documentation files from debsums are grouped.
* The *Scan again* button is removed – *Start scan* does the same thing.
* README, rule reference (`docs/CHECKS.md`) and changelog.

## 0.3.1
* A baseline made by an older version no longer gives High findings for kinds of files it did not
  track yet (`/etc/ld.so.conf*`); they are Low and added to the baseline automatically.
* Browsers and libvirt's dnsmasq are recognised as normal listeners; new ports of whitelisted
  programs are not "new since the baseline".

## 0.3.0
* **Automatic baseline**: saved by the scanner after the first clean complete scan as root and
  used automatically afterwards; completed automatically when it lacks a part. Not saved when the
  scan has critical/high findings.
* **Pending updates** check (security updates, other updates, reboot needed, old package lists).
* **Full scan** runs everything including the deep PID scan (`--full`, and the window button).
* Verification commands that need root are shown with `sudo`.
* Ports of one program and the NFS client's sockets are grouped into one finding; several
  "updated on disk" programs become one restart finding.
* Known Debian false alarms handled (rkhunter, chkwtmp, `pam_wtmpdb`, `nvidia-modprobe`, …).
* New: `--summary` (one line for monitoring), `--html` / *Export HTML*, *Scan again*, `ld.so.conf`
  check, Lynis suggestions listed, manual page.
* The `.deb` enables the nightly timer on first install and runs it once to create the baseline.

## 0.2.0
* Debian package (`scripts/build-deb.sh`), menu entry and icon, nightly systemd timer.
* Window: plain-language verdict, clickable severity cards, list + detail view, *Hide this
  finding* / *Trust all ports of …* saved in the whitelist, port ranges and trusted programs.
* GitHub Actions: build, tests, static binary, self-test; a version tag builds the `.deb`.
* Everything in English.

## 0.1.0
* First version: four modules (`net_proc`, `proc_audit`, `fs_perms`, `persistence`), external
  tools (debsums, chkrootkit, rkhunter, lynis), baselines, JSON and text reports, window and CLI,
  sandbox self-test, integration tests.
