# Offline lab: the scanner against a sample, in a throwaway machine

`lab.py` builds a Debian 13 virtual machine with the scanner, then starts a fresh copy of it
for each sample, without a network, and reads back the scanner's report.

**This is not a perfect wall.** Read "What it does not protect against" before you put real
malware in it.

## A user of its own

**Run the lab as a user made for it, not as yourself.** A sample that got out of both the
virtual machine and the sandbox, for example through a hole in the kernel, would have what the
account running the lab has: with yours, the browser, the keys and the documents. A user of the
lab's own has none of that, and its samples stay out of your home folder, where file indexers
such as Baloo would open them.

From the project folder, in your own terminal, **once**:

```sh
sudo apt install qemu-system-x86 qemu-utils genisoimage bubblewrap curl
sh scripts/offline-lab/setup-scanlab.sh
```

The setup asks for your password, creates `scanlab` if it is missing (its own group and `kvm`,
never `sudo`), gives it your MalwareBazaar key if you say yes (or lets you paste one), and adds
one rule, `/etc/sudoers.d/scanner-lab` (checked with `visudo` first): your account may act as
`scanlab` without a password.

**What that rule allows:** every program running as you can then do anything `scanlab` can,
without asking. `scanlab` has less than you (no `sudo`, none of your files) but holds the
lab's samples and its copy of the key. The rule gives no way to become root or you. Take it
back with `sh scripts/offline-lab/setup-scanlab.sh remove`.

After that, **one command does the rest**, without a password, so a program such as a coding
assistant can run it too:

```sh
sh scripts/offline-lab/as-scanlab.sh        # one sample not run before; "as-scanlab.sh 3" for three
sh scripts/offline-lab/as-scanlab.sh again <sha256>    # one of them once more, after a change
```

It gives `scanlab` fresh copies of the lab and the newest `.deb` (in `/home/scanlab/lab-code`),
prepares the test machine when either is new, runs `series` leaving out the families and samples
of earlier summaries, and copies the reports (not the samples) to `target/scanlab-results/`.

`run` and `series` refuse to start in an account that can become root (one in the group `sudo`,
`wheel` or `admin`); `--own-account` runs them there anyway. They never run as root.

## Use

The commands one at a time. Each starts with `sudo -iu scanlab`, which runs it as the lab's
user; the lab's copy there is the one `as-scanlab.sh` left.

```sh
# once, while no sample is near (uses the network, takes a few minutes):
sudo -iu scanlab python3 -I lab-code/lab.py --work lab prepare --desktop xfce --deb lab-code/scanner_VERSION_amd64.deb
# for each sample (a program, a script, or a password-protected .zip/.7z with password "infected"):
sudo -iu scanlab python3 -I lab-code/lab.py --work lab run /path/the/user/can/read/sample.zip
```

The report is saved in `/home/scanlab/lab/results/<time>/report.json`, with the report from
before the sample ran (`before.json`) and the machine's log beside it (the log ends with what
the program complained about, crashes, the files made or changed on the disk since it started,
and the processes and connections left; it is saved without control characters). Every run
starts from the clean prepared machine; its disk and the disc with the sample are deleted
afterwards. Get samples yourself (for example from MalwareBazaar) and keep them zipped: the
lab only unpacks them inside the machine.

`prepare` prints the SHA-512 of the Debian image it used. The checksum it compared with came
over the same connection as the image; `--base-sha512 <that value>` makes a later `prepare`
accept exactly this image and no other.

### As a normal user or as root

Samples run as a normal user in the machine unless you say otherwise. **`--as-root` (and
`series --users root` or `both`) really raises the risk:** root in the machine talks to the
pretended devices directly, which is where escapes begin; a sample run as a normal user first
has to break the machine's own kernel. Run unknown samples as a normal user, unless what root
does with them is what you are testing.

## Samples from MalwareBazaar

[MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) shares real samples with researchers. It
needs your own free Auth-Key from <https://auth.abuse.ch/>. Keep it in a file only you can
read, never in this project and never in a chat:

```sh
sudo -iu scanlab python3 -I lab-code/lab.py key     # to paste another key; it stays hidden
# five 64-bit x86 samples, of as many families as can be found (after "prepare"):
sudo -iu scanlab python3 -I lab-code/lab.py --work lab series --count 5
# or one at a time:
sudo -iu scanlab python3 -I lab-code/lab.py --work lab samples                 # recent Linux programs
sudo -iu scanlab python3 -I lab-code/lab.py --work lab samples --tag mirai
sudo -iu scanlab python3 -I lab-code/lab.py --work lab fetch <sha256>
sudo -iu scanlab python3 -I lab-code/lab.py --work lab run lab/samples/<sha256>.zip
```

The download is the service's password-protected zip. It stays locked on your computer and is
only unpacked inside the lab machine; the run says whether the program that started there has
the hash you asked for. Only Linux programs are listed: Windows samples do nothing here.

`series` runs only 64-bit programs for Linux on x86 processors. Families take turns, those
whose files say they are made for such processors first, until enough samples have proved to
be that. The machine looks at each file: 32-bit, ARM or MIPS programs, scripts and programs
for other systems are not started, not counted and deleted, with at most eight downloads for
each sample wanted. Each counted sample runs as a normal user; with `--users both` it runs a
second time as root, in a fresh machine (see above). The summary says for each run what the
scanner found that it had not found before the sample ran. A series of five takes about half
an hour. What earlier series in the same work folder ran is not taken again, and their families
come last; `--not Mirai` (a family, or a SHA-256; may be given again) leaves out more.

The free service is for fair, non-commercial use and has a daily download limit; abuse.ch sees your
address and key.

## How a run is closed off

* **No network card** (`-nic none`). Inside the machine a pretend network leads nowhere, so a
  program that calls home shows its attempt, and nothing leaves.
* **No shared folder, no clipboard, no USB.** The sample goes in on a read-only disc image;
  the report comes out as text on a virtual serial port into one file.
* **Little pretended hardware**, since that is where nearly every escape goes: the machine type
  `q35` without the VMware port and without USB; in a run no screen at all without a desktop,
  and the plainest one (`bochs-display`) with it. (`prepare`, which sees no sample, has that
  screen in any case and sets the boot loader up to do without.)
* **The virtual machine program is itself sandboxed** (bubblewrap): no network, no home
  folders and no desktop sockets, only the system's programs read-only, the prepared images
  read-only and the run's own folder, and no new user namespaces (a way to more of the kernel).
  `lab.py` checks all of this from inside the sandbox before every run and refuses to go on
  otherwise. It needs bubblewrap 0.8 or later (Debian 13 has it).
* QEMU runs as a user without rights (never as root), with only the devices it needs and its
  own system-call filter (`-sandbox`).
* **Limits:** no file QEMU writes grows past 12 GB; a sample that writes without end stops the
  run instead of filling the disk.
* **The computer is checked before every run:** the lab refuses when a newer kernel is
  installed than the one running (restart first), and warns about processor flaws that are
  open according to `/sys/devices/system/cpu/vulnerabilities`.
* The report is read only as data, with a size limit; a broken one counts as none. The report
  and the machine's log are saved and shown without control characters.

## What it does not protect against

* **Escapes.** The machine shares your processor, memory and Linux kernel. QEMU, KVM or the
  processor can have unknown (or not yet patched) holes through which code gets out. Keep the
  computer fully updated before a run (`sudo apt update && sudo apt full-upgrade`, then
  restart). The lab cannot tell whether updates are waiting to be installed.
* **Processor side channels** can in principle leak information across the border.
* **The sample file itself** lies on your computer. Don't open, unpack or make it runnable here.
* **The report** comes from an infected machine. A sample that runs as root there can forge or
  withhold it; check `console.log` if something looks too clean.
* Malware that needs a real server to answer, or that checks for virtual machines, may do
  nothing.

For dangerous samples (worms, ransomware, anything unknown that matters), the only way to be
close to certain is a **separate computer** with no network, no shared drives, nothing of yours
on it, that you wipe afterwards.
