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
before the sample ran (`before.json`) and the machine's log beside it. Every run starts from the clean prepared machine; its disk and the disc with the
sample are deleted afterwards. Get samples yourself (for example from MalwareBazaar) and keep
them zipped: the lab only unpacks them inside the machine.

## Samples from MalwareBazaar

[MalwareBazaar](https://bazaar.abuse.ch/) (abuse.ch) shares real samples with researchers. It
needs your own free Auth-Key from <https://auth.abuse.ch/>. Keep it in a file only you can
read, never in this project and never in a chat:

```sh
python3 -I lab.py key                 # exactly so; paste the key when it asks (it stays hidden)
# five samples of different families, each in its own fresh machine (after "prepare"):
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

`series` picks one sample from each of several families and ends with a summary of what the
scanner said about each that it had not said before the sample ran. A program made for another
processor (much of this malware is for ARM or MIPS routers) is not started and not counted;
the series then tries another, with at most three downloads for each sample wanted.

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
