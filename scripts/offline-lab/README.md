# Offline lab: the scanner against a sample, in a throwaway machine

`lab.py` builds a Debian 13 virtual machine with the scanner, then starts a fresh copy of it
for each sample, without a network, and reads back the scanner's report.

**This is not a perfect wall.** Read "What it does not protect against" before you put real
malware in it.

## Use

```sh
sudo apt install qemu-system-x86 qemu-utils genisoimage bubblewrap curl
# once, while no sample is near (uses the network, takes a few minutes):
python3 -I lab.py --work ~/scanner-lab prepare --desktop xfce     # or none, gnome, kde …
# for each sample (a program, a script, or a password-protected .zip/.7z with password "infected"):
python3 -I lab.py --work ~/scanner-lab run /path/to/sample.zip
python3 -I lab.py --work ~/scanner-lab run /path/to/sample.zip --as-root --seconds 600
```

The report is saved in `~/scanner-lab/results/<time>/report.json`, with the report from
before the sample ran (`before.json`) and the machine's log beside it (the log ends with what
the program complained about, crashes, the files made or changed on the disk since it started,
and the processes and connections left). Every run starts from the clean prepared machine; its disk and the disc with the
sample are deleted afterwards. Get samples yourself (for example from MalwareBazaar) and keep
them zipped: the lab only unpacks them inside the machine.

## Samples from MalwareBazaar

[MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) shares real samples with researchers. It
needs your own free Auth-Key from <https://auth.abuse.ch/>. Keep it in a file only you can
read, never in this project and never in a chat:

```sh
python3 -I lab.py key                 # exactly so; paste the key when it asks (it stays hidden)
# five 64-bit x86 samples, of as many families as can be found (after "prepare"):
python3 -I lab.py --work ~/scanner-lab series --count 5
# or one at a time:
python3 -I lab.py --work ~/scanner-lab samples                 # recent Linux programs
python3 -I lab.py --work ~/scanner-lab samples --tag mirai
python3 -I lab.py --work ~/scanner-lab fetch <sha256>
python3 -I lab.py --work ~/scanner-lab run ~/scanner-lab/samples/<sha256>.zip
```

The download is the service's password-protected zip. It stays locked on your computer and is
only unpacked inside the lab machine; the run says whether the program that started there has
the hash you asked for. Only Linux programs are listed: Windows samples do nothing here.

`series` runs only 64-bit programs for Linux on x86 processors. Families take turns, those
whose files say they are made for such processors first, until enough samples have proved to
be that. The machine looks at each file: 32-bit, ARM or MIPS programs, scripts and programs
for other systems are not started, not counted and deleted, with at most eight downloads for
each sample wanted. Each counted sample runs twice, in a fresh machine each: as a normal user
and as root (`--users normal` or `--users root` for one of them). The summary says for each
run what the scanner found that it had not found before the sample ran. A series of five takes
the better part of an hour.

The free service is for fair, non-commercial use and has a daily download limit; abuse.ch sees your
address and key.

## How a run is closed off

* **No network card** (`-nic none`). Inside the machine a pretend network leads nowhere, so a
  program that calls home shows its attempt, and nothing leaves.
* **No shared folder, no clipboard, no USB, no screen.** The sample goes in on a read-only disc
  image; the report comes out as text on a virtual serial port into one file.
* **The virtual machine program is itself sandboxed** (bubblewrap): no network, no home
  folders, only the system's programs read-only, the prepared images read-only and the run's own
  folder. `lab.py` checks this from inside the sandbox before every run and refuses to go on if
  it sees a home folder or a network.
* QEMU runs as you (never as root), with only the devices it needs and its own system-call
  filter (`-sandbox`).
* The report is read only as data, with a size limit, and shown without control characters.

## What it does not protect against

* **Escapes.** The machine shares your processor, memory and Linux kernel. QEMU, KVM or the
  processor can have unknown (or not yet patched) holes through which code gets out. Keep the
  computer fully updated before a run (`sudo apt update && sudo apt full-upgrade`, then
  restart).
* **Processor side channels** can in principle leak information across the border.
* **The sample file itself** lies on your computer. Don't open, unpack or make it runnable here.
* **The report** comes from an infected machine. A sample that runs as root there can forge or
  withhold it; check `console.log` if something looks too clean.
* Malware that needs a real server to answer, or that checks for virtual machines, may do
  nothing.

For dangerous samples (worms, ransomware, anything unknown that matters), the only way to be
close to certain is a **separate computer** with no network, no shared drives, nothing of yours
on it, that you wipe afterwards.
