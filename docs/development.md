# Testing, contributing and limitations

How the scanner is tested, how to contribute, and what it cannot see. Back to the [README](../README.md).

## Testing

```sh
cargo test                     # unit and integration tests (mocked /proc and systemd files)
scanner --self-test            # builds a made-up system in a temporary directory, 48 rules
```

To try the scanner against a sample, [`scripts/offline-lab`](../scripts/offline-lab/README.md)
builds a throwaway virtual machine and runs each sample in a fresh copy of it without a network,
shared folders or access to your files. No virtual machine is a perfect wall: read its notes
before using real malware.

For a test against a real system, use a **disposable VM or container** with Debian 13:

```sh
sudo SCANNER=/usr/local/sbin/scanner sh scripts/sandbox-vm-test.sh --i-am-in-a-test-machine
```

The script saves a baseline, creates harmless test artefacts (a systemd service
pointing to `/tmp`, a cron file, a deleted running binary in `/tmp`, a SUID copy of
`/bin/true` and a python server on 127.0.0.1:31337), checks that the rules fire and
removes everything afterwards. It refuses to run without the flag and warns on physical hardware.

## From testing to stable: the lab test of the helper

The window scans as root through a pkexec helper ([privilege-separation.md](privilege-separation.md)).
How that behaves depends on each desktop's polkit agent, which no test on GitHub can try. So,
from 0.32.0 on, **a version goes from the apt repository's testing suite to stable only when
`docs/lab-passed/<version>.txt` is on `main`**. Without it, the version stays in testing, also
when the repository workflow is started by hand with `promote`.

To give a version that file:

1. Build the `.deb` of the release tag (`git checkout vX.Y.Z && sh scripts/build-deb.sh`), so
   the lab installs exactly that version.
2. Run `sh scripts/offline-lab/as-scanlab.sh helper --desktop all`. On KDE, GNOME and Xfce it
   logs in `anna`, an administrator, and starts the window. Her password is typed into the
   desktop's own polkit dialog inside the lab machine, never through the scanner. It then checks
   that the scan comes back as root, that no process of the window runs as root, that `bo`, who
   is not an administrator, gets a plain no and a scan without root, and that the window says why.
3. If it passed (exit 0, and `summary.txt` ends with `helper test: passed`), copy that
   `summary.txt` as it is to `docs/lab-passed/X.Y.Z.txt` and commit it to `main`. CI checks that
   the file is the summary of a passing run on all three desktops
   (`scripts/check-lab-passed.py`).

The next daily run of the repository workflow then moves the version to stable, once it has
been in testing for 3 days. A failing run means the version stays in testing: fix it in a new
version.

## Contributing and licence

Issues and pull requests are welcome at <https://github.com/mobado/scanner>. Please keep the
scanner **read-only** (it must never change the system), run `cargo test` and add a test with
made-up `/proc`/`/etc` files for every new rule. New false alarms are best fixed in the
default whitelist (`src/config.rs`) with a short comment on why the thing is normal.

Licensed under the **GNU General Public License v3.0** – see [LICENSE](../LICENSE).

## Limitations

* A kernel rootkit can lie to every user-space program. The comparisons
  `ss` ↔ `/proc/net` and `sched_debug` ↔ `/proc` catch simpler variants; for full
  certainty, scan the disk from trusted boot media with `--root /mnt/disk`.
* `/sys/kernel/debug/sched/debug` needs root and a mounted debugfs.
* Shell histories are read to find suspicious commands. Matching lines appear in the report,
  so treat saved reports as private (a typed password could be on such a line).
* A scan is a short moment: the password wallet is only heard while the scanner listens (15 s in
  the full scan), and a program that read a password file and closed it again is not seen.
* lynis writes its own log and report in `/var/log` – the scanner itself writes nothing.
* The window version cannot be linked statically; the static binary is CLI-only.
