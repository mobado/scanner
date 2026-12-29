# Testing, contributing and limitations

How the scanner is tested, how to help, and what it cannot see. Back to the [README](../README.md).

## Testing

```sh
cargo test                     # unit and integration tests (mocked /proc and systemd files)
scanner --self-test            # builds a made-up system in a temporary directory, 48 rules
```

To try the scanner against a sample, [`scripts/offline-lab`](../scripts/offline-lab/README.md)
builds a throwaway virtual machine and runs each sample in a fresh copy of it without a network,
shared folders or access to your files. No virtual machine is a perfect wall: read its notes
before using real malware.

The code is checked with clippy (every warning an error) and the package with Debian's own tool,
`lintian`, which CI runs on the built `.deb` in a plain Debian 13 and which fails the build on an
error. The one tag the package tells lintian to accept, with its reason, is
`package-installs-apt-sources` (`packaging/deb/lintian-overrides`): the package installs the
project's own apt source on purpose. The warnings it still shows are listed in the release notes
of 0.40.73.

For a test against a real system, use a **disposable VM or container** with Debian 13:

```sh
sudo SCANNER=/usr/local/sbin/scanner sh scripts/sandbox-vm-test.sh --i-am-in-a-test-machine
```

The script saves a baseline, creates harmless test artefacts (a systemd service
pointing to `/tmp`, a cron file, a deleted running binary in `/tmp`, a SUID copy of
`/bin/true` and a python server on 127.0.0.1:31337), checks that the rules fire and
removes everything afterwards. It refuses to run without the flag and warns on physical hardware.

`python3 -I scripts/lexer-test.py` asks sudo (`visudo -c -f`) and libpam (`pam_start_confdir`, with
only `pam_permit`, `pam_deny` and `pam_debug`) how they read comments, `\` continuations, `NOPASSWD`
tags, controls in brackets and the errors they name, which the PAM and sudoers checks assume. It reads files of its own in a private
temporary folder and changes nothing on the computer.

The lab's lexer test (`sh scripts/offline-lab/as-scanlab.sh lexers`) also runs
`scripts/offline-lab/guest-compare.py` in its machine: 3000 random PAM services and 3000 random
sudo files, made from a seed it prints, judged by that machine's libpam and sudo and by the
scanner. The summary says `compare-pam` and `compare-sudo` passed when the scanner missed none,
with the numbers of missed cases and false alarms. The script refuses to run outside the lab
machine; `python3 -I scripts/offline-lab/guest-compare.py --print pam --seed N --case K` prints
a case again without running anything, so that a missed one can become an ordinary test.

## Withdrawing a broken release

Every release reaches the apt repository as soon as CI has built it. If one turns out to be
broken:

1. On GitHub, open the release on the Releases page, choose *Edit*, tick **Set as a
   pre-release**, and save. The repository workflow leaves pre-releases out, so the next run
   takes that version out of the repository. Its files stay on the Releases page.
2. To make that happen at once instead of at the next weekly run, start the workflow by hand:
   ```sh
   gh workflow run apt-repo.yml --repo mobado/scanner
   ```
3. Fix the problem in a new version and release that. Computers that already installed the
   broken version get the new one with their next update; apt does not go back to an older
   version by itself.

## Testing the nightly service

`sh scripts/offline-lab/as-scanlab.sh nightly` runs `scanner-diff.service` as systemd runs it in
a lab machine without a network: twice from a clean state (the first run saves the baseline, the
second compares with it), then after an upgrade from the version before this one, with that
version's baseline. It needs both `.deb` files in `dist/`. See
[scripts/offline-lab/README.md](../scripts/offline-lab/README.md#the-test-of-the-nightly-service).

## Testing the administrator helper on real desktops

The window scans as root through a pkexec helper ([privilege-separation.md](privilege-separation.md)).
How that behaves depends on each desktop's polkit agent, which no test on GitHub can try. Before
a release that changes the helper, the window or the polkit policy, build its `.deb` and run
`sh scripts/offline-lab/as-scanlab.sh helper --desktop all`. On KDE, GNOME and Xfce it logs in
`anna`, an administrator, and starts the window. Her password is typed into the desktop's own
polkit dialog inside the lab machine, never through the scanner. It then checks that the scan
comes back as root, that no process of the window runs as root, that `bo`, who is not an
administrator, gets a plain no and a scan without root, and that the window says why.

## The licence list

`packaging/deb/copyright`, installed as `/usr/share/doc/scanner/copyright`, lists the licence and
copyright of everything linked into the program: the scanner, each Rust library `cargo tree` says
is linked (no build scripts, procedural macros or test-only libraries), and Rust's standard
library with the libraries it links. It is made, never edited by hand:

    rustup component add rust-src     # once: the standard library's sources
    python3 -I scripts/licences.py    # after any change to Cargo.lock or to RUST_VERSION

`scripts/build-deb.sh` gives the same package with rust-src installed and without it: the standard
library's sources are given the name the compiler's own build uses (`/rustc/<commit>`), and the
script stops when the program still holds a folder of the computer that built it.

The script reads each library's licence files from cargo's copy of it. A library whose package
has no licence file, holds several licences in one file or names no copyright holder stops the
script, which names it; it is then given in `packaging/licences/overrides.toml`, with its texts
in `packaging/licences/texts/` and the source they come from. CI makes the list again
(`--check`) and fails if it differs from the one in the repository, so a library that Dependabot
changes is noticed. The same `Cargo.lock` and Rust give the same file, byte for byte. The static
CLI-only program also holds glibc (LGPL-2.1-or-later); it is not published, so it is not listed.

## Contributing and licence

**This project does not accept code.** Pull requests are closed without being merged, however good
they are.

Code used to be expensive to write, and a finished patch was a real gift. Today it costs almost
nothing to produce, so a patch saves little work. What remains is the risk: this program reads the
whole system as root, and every line from outside has to be checked as if it were hostile.

What helps is what you have seen. Please open an issue at <https://github.com/mobado/scanner/issues>
for:

* a false alarm: the rule, the finding's text, and why the thing is normal on your system
* something the scanner missed, and how it can be recognised
* a crash, a wrong result or an unclear text
* an idea for a check

Describe the problem rather than the solution, and leave patches out. Remove passwords, names and
addresses from anything you paste: issues are public.

You are free to fork the scanner and change it as you like, under the GNU General Public License
v3.0 – see [LICENSE](../LICENSE).

## Limitations

* A kernel rootkit can lie to every user-space program. The comparisons
  `ss` ↔ `/proc/net` and `sched_debug` ↔ `/proc` catch simpler variants; for full
  certainty, scan the disk from trusted boot media with `--root /mnt/disk`.
* `/sys/kernel/debug/sched/debug` needs root and a mounted debugfs.
* Shell histories are read to find suspicious commands. Matching lines appear in the report,
  so treat saved reports as private (a typed password could be on such a line).
* A scan is a short moment: the password wallet is only heard while the scanner listens (15 s in
  the full scan), and a program that read a password file and closed it again is not seen.
* lynis is given a private folder for its log and report (in `/run` as root), which is read and
  removed after the run: a scan leaves nothing in `/var/log`.
* The window version cannot be linked statically; the static binary is CLI-only.
