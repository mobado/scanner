#!/usr/bin/env python3
"""An offline lab for trying the scanner against a sample in a throwaway virtual machine.

  python3 -I lab.py key                                  (save your MalwareBazaar Auth-Key)
  python3 -I lab.py --work DIR prepare [--desktop xfce] [--deb scanner_*.deb]
                                       [--base-sha512 HEX]
  python3 -I lab.py --work DIR run SAMPLE [--as-root] [--seconds 180]
  python3 -I lab.py --work DIR samples [--tag mirai]     (MalwareBazaar, needs your Auth-Key)
  python3 -I lab.py --work DIR fetch SHA256
  python3 -I lab.py --work DIR series [--count 5] [--users normal|root|both]

"prepare" builds a clean Debian 13 machine with the scanner. It uses the network and must be
done before any sample is near. "run" starts a copy of that machine with no network card, no
shared folder and no clipboard, hands it the sample on a read-only disc, and reads back the
scanner's report. The virtual machine program itself runs inside a bubblewrap sandbox that
has no network and cannot see your files. "run" and "series" belong in a user account of the
lab's own, one that cannot become root. Read README.md first: no virtual machine is a perfect
wall.
"""
import argparse
import base64
import getpass
import grp
import gzip
import hashlib
import io
import json
import os
import pathlib
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

HERE = pathlib.Path(__file__).resolve().parent
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
HASH = re.compile(r"[0-9a-f]{64}")
# asked besides the newest Linux programs, so that a series is not only one family
FAMILY_TAGS = ["x86-64", "x86_64", "x64", "amd64", "xmrig", "CoinMiner", "Tsunami", "Gafgyt", "XorDDoS", "backdoor"]
# what a file's name or tags say about what it was made for; plain "x86" says too little
OURS = re.compile(r"(?<![a-z0-9])(x86[-_]64|x8664|x64|amd64)(?![a-z0-9])")
FOREIGN = re.compile(r"(?<![a-z0-9])(arm[0-9]*[a-z]?|aarch64|mips(el|64)?|mpsl|ppc|powerpc|sh4|m68k|spc|sparc|riscv(64)?|i[3-6]86|x86[-_]32|android|freebsd)(?![a-z0-9])")
TRIES = 4  # samples of one family tried in a row before the next family gets its turn
MOST_TRIES = 8  # downloads for each sample a series should run, at most
# a family whose samples prove this many times not to be 64-bit x86 programs is left out for the
# rest of a series (XorDDoS, for one, is mostly 32-bit), and goes last in later series
WRONG_KIND_LIMIT = 2
MOST_SAMPLE = 100 * 1024 * 1024
DEBIAN_IMAGES = "https://cloud.debian.org/images/cloud/trixie/latest"
BASE = "debian-13-generic-amd64.qcow2"
DESKTOPS = ["none", "gnome", "kde", "xfce", "cinnamon", "mate", "lxde", "lxqt"]
# the desktops of the desktop false-alarm test (as-scanlab.sh clean --desktop all)
TESTED_DESKTOPS = ["kde", "gnome", "xfce", "cinnamon", "mate", "lxqt"]
# the desktops of the test of the scanner's pkexec helper (as-scanlab.sh helper --desktop all)
HELPER_DESKTOPS = ["kde", "gnome", "xfce"]
MOST_REPORT = 40 * 1024 * 1024
MOST_LOG = 20 * 1024 * 1024
# the timeline of a sample run (guest-detonate.sh, timeline_start) stops itself at 10 MB
MOST_TIMELINE = 11 * 1024 * 1024
# The lab's own harmless program for the test of the timeline (timeline-test): a shell, a
# connection attempt that leads nowhere (the machine has no network card), and the end with code 3
TIMELINE_PROGRAM = b"""#!/bin/sh
# the offline lab's own test program (lab.py timeline-test): it does nothing else
/bin/sh -c 'exit 0'
nc -z -w 2 10.77.0.1 9 </dev/null >/dev/null 2>&1
exit 3
"""
# no file the machine with the sample writes grows past this: the run stops instead
LARGEST_FILE = 12 * 1024 ** 3
# members of these may become root
MAY_RULE = ["sudo", "wheel", "admin"]
# The fewer devices, the fewer ways out: nearly every escape from a virtual machine goes
# through a pretended device. No VMware port, no USB, and no screen unless there is a desktop.
MACHINE = ["qemu-system-x86_64", "-machine", "q35,vmport=off,usb=off", "-nodefaults", "-no-user-config",
           "-enable-kvm", "-cpu", "host", "-smp", "4", "-m", "3072",
           "-display", "none", "-monitor", "none", "-no-reboot",
           "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]


# the plainest screen QEMU has
SCREEN = ["-device", "bochs-display"]


def screen(desktop):
    """Only a desktop needs a screen. (A machine without one boots because guest-system.sh
    tells its boot loader to use the serial port; Debian's image as it comes does not.)"""
    return [] if desktop == "none" else SCREEN


def stop(why):
    sys.exit(f"lab: {why}")


def sha512(path):
    digest = hashlib.sha512()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


def iso(output, label, files):
    """A disc image holding these (name on the disc, file on this computer) pairs."""
    command = ["genisoimage", "-quiet", "-output", str(output), "-volid", label, "-joliet", "-rock", "-graft-points"]
    command += [f"{name}={source}" for name, source in files]
    subprocess.run(command, check=True)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while block := f.read(1 << 20):
            digest.update(block)
    return digest.hexdigest()


# Where the finished machines are read from (--images; as-scanlab.sh gives a folder of the owner's
# that this account can only read), and the owner's record of their SHA-256 (--image-record).
IMAGES = {"dir": None, "record": None}
# path -> (what the file was when it was last hashed, its SHA-256): hashed again only when changed
HASHED = {}


def images_of(work):
    return IMAGES["dir"] or work / "images"


def same_as_built(images, names):
    """Before every machine starts: the images it is made from (names below `images`) are still
    what the owner's record says, and this account cannot change them. A file is hashed again
    whenever anything about it changed (its inode, size, times, owner or mode: writing to it
    changes its ctime, which only root can set back), so the check holds between every two runs
    of a series without hashing gigabytes each time."""
    record = IMAGES["record"]
    if record is None:
        return
    try:
        lines = record.read_text().splitlines()
    except OSError:
        stop("the record of the test machine's images could not be read; nothing was run")
    expected = {}
    for line in lines:
        if found := re.fullmatch(r"([0-9a-f]{64})  (\S+)", line):
            expected[found.group(2)] = found.group(1)
    for name in names:
        path = images / name
        try:
            info = path.lstat()
        except OSError:
            stop(f"the test machine's image {name} is gone; nothing more is run (as-scanlab.sh says ALARM)")
        if not stat.S_ISREG(info.st_mode) or os.access(path, os.W_OK):
            stop(f"the test machine's image {name} is not a file that only its owner can change; nothing more is run")
        if name not in expected:
            stop(f"the record of the test machine's images names no {name}; nothing was run")
        key = (info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_uid, info.st_mode)
        if HASHED.get(path, (None, None))[0] != key:
            HASHED[path] = (key, sha256(path))
        if HASHED[path][1] != expected[name]:
            stop(f"the test machine's image {name} changed between two runs; nothing more is run (as-scanlab.sh says ALARM)")


def curl(url, output):
    """Download with curl, which reads no settings file of the user's (-q: a planted ~/.curlrc
    could name a proxy or switch checks off) and follows only https."""
    subprocess.run(["curl", "-q", "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "--proto-redir", "=https",
                    "-o", str(output), url], check=True)


def fetch_base(base, work, pin, known=None):
    """The official Debian image at `base`, checked against its published checksum and, when
    given, against the one you pinned. An image that is there already is used only when it is
    the pinned one (SHA-512) or the one recorded when the test machine was built (`known`, its
    SHA-256): this account may have been taken over and have put its own there. Any other is set
    aside under another name, kept as evidence, and a new one is fetched."""
    download = None
    if base.exists():
        accepted = (pin and sha512(base) == pin.lower()) or (known and sha256(base) == known.lower())
        if not accepted:
            aside = base.with_name(f"base.qcow2.rejected-{time.strftime('%Y%m%d-%H%M%S')}")
            base.rename(aside)
            print(f"WARNING: the Debian image here is not one that was pinned or recorded: set aside as {aside.name}, and a new one is fetched")
    try:
        image = base
        if not base.exists():
            print("Fetching the official Debian image …")
            download = pathlib.Path(tempfile.mkdtemp(dir=work))
            for name in ["SHA512SUMS", BASE]:
                curl(f"{DEBIAN_IMAGES}/{name}", download / name)
            image = download / BASE
            wanted = next(line.split()[0] for line in (download / "SHA512SUMS").read_text().splitlines() if line.endswith(f"  {BASE}"))
            if sha512(image) != wanted:
                stop("the downloaded image does not match its checksum")
        digest = sha512(image)
        if pin and digest != pin.lower():
            stop(f"this Debian image is not the one you pinned with --base-sha512; its SHA-512 is {digest}")
        if image != base:
            image.rename(base)
    finally:
        if download:
            shutil.rmtree(download, ignore_errors=True)
    # the checksum came over the same connection as the image: pinning it fixes what you have
    print(f"Debian image SHA-512: {digest}")
    if not pin:
        print(f"To build from exactly this image again, add:  --base-sha512 {digest}")


def find_deb(deb):
    if deb is None:
        found = sorted([*HERE.glob("scanner_*_amd64.deb"), *HERE.parents[1].glob("dist/scanner_*_amd64.deb")], key=lambda p: p.stat().st_mtime)
        deb = found[-1] if found else stop("no scanner .deb found: build one with scripts/build-deb.sh or give --deb")
    return deb


def check_folder(folder):
    if folder is not None and folder not in [f"desktop-{d}" for d in TESTED_DESKTOPS]:
        stop("--folder takes desktop-<name> for a desktop of the desktop false-alarm test")
    return f"{folder}/" if folder else ""


# The exit code of `prepare --layer scanner` when the desktop layer lacks what the scanner needs:
# as-scanlab.sh makes the desktop layer again, then the scanner layer.
NEEDS_SYSTEM = 4


def prepare(work, desktop, deb, pin=None, known=None, folder=None, hold=False, layer="both"):
    """The test machine, in two layers on the Debian image (images/base.qcow2), each in
    images/[<folder>/]: system.qcow2, the desktop layer (Debian, the desktop, the tools, the test
    accounts, the waiting updates and what the scanner needs), made with the network; and
    golden.qcow2, the scanner layer on top (the scanner and the lab's scripts), made without a
    network in the tests' own sandbox. With `folder` (desktop-<name>) the machine is beside the
    main one. With `hold` the waiting updates are only downloaded, for the desktop false-alarm
    test's apt-get upgrade."""
    if layer in ("system", "both"):
        prepare_system(work, desktop, deb, pin, known, folder, hold)
    if layer in ("scanner", "both"):
        prepare_scanner(work, desktop, deb, folder, hold)


def prepare_system(work, desktop, deb, pin=None, known=None, folder=None, hold=False):
    """The desktop layer, images/[<folder>/]system.qcow2, in this account's work folder."""
    if pin and not re.fullmatch(r"[0-9a-fA-F]{128}", pin):
        stop("--base-sha512 takes the 128 hexadecimal characters of a SHA-512")
    if known and not re.fullmatch(r"[0-9a-fA-F]{64}", known):
        stop("--base-known takes the 64 hexadecimal characters of a SHA-256")
    deb = find_deb(deb)
    check_folder(folder)
    images = work / "images"
    images.mkdir(parents=True, exist_ok=True)
    base = images / "base.qcow2"
    fetch_base(base, work, pin, known)
    place = images / folder if folder else images
    place.mkdir(exist_ok=True)
    system = place / "system.qcow2"
    for old in (system, place / "golden.qcow2", place / "desktop"):
        old.unlink(missing_ok=True)
    # the backing file is named relative to the folder, so it also works inside the sandbox
    backing = "../base.qcow2" if folder else "base.qcow2"
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", backing, str(system), "30G"], check=True)
    with tempfile.TemporaryDirectory(dir=work) as seed:
        seed = pathlib.Path(seed)
        (seed / "meta-data").write_text(f"instance-id: lab-{int(time.time())}\nlocal-hostname: lab\n")
        (seed / "user-data").write_text(f"""#cloud-config
users:
  - name: anna
    gecos: Anna
    shell: /bin/bash
    lock_passwd: false
    plain_text_passwd: lab-{hashlib.sha256(str(time.time_ns()).encode()).hexdigest()[:20]}
ssh_pwauth: false
runcmd:
  # the log goes out on the serial port, which a login prompt would otherwise take over
  - systemctl mask --now serial-getty@ttyS0.service
  - mkdir -p /mnt/cidata
  - mount -o ro /dev/disk/by-label/cidata /mnt/cidata
  - sh /mnt/cidata/system.sh {desktop}{" hold" if hold else ""} > /dev/ttyS0 2>&1
power_state:
  mode: poweroff
""")
        disc = seed / "seed.iso"
        # the scanner's package only for what it depends on: it is not installed in this layer
        iso(disc, "cidata", [("meta-data", seed / "meta-data"), ("user-data", seed / "user-data"), ("scanner.deb", deb.resolve()),
                             ("system.sh", HERE / "guest-system.sh")])
        console = place / "prepare.log"
        print(f"Preparing the desktop layer ({desktop}); it takes a few minutes, longer with a desktop. Log: {console}")
        # this machine has the network (to install packages); no sample is anywhere near it
        # a screen here in any case: the image as it comes does not boot without one
        subprocess.run(["timeout", "5400", *MACHINE, *SCREEN,
                        "-netdev", "user,id=net", "-device", "virtio-net-pci,netdev=net",
                        "-drive", f"file={system},if=virtio,format=qcow2", "-drive", f"file={disc},if=virtio,format=raw,readonly=on",
                        "-serial", f"file:{console}"], check=False)
    if "LAB-SYSTEM-READY" not in console.read_text(errors="replace"):
        system.unlink(missing_ok=True)
        stop(f"the preparation of the desktop layer failed, see {console}")
    system.chmod(0o400)
    base.chmod(0o400)
    print("Desktop layer prepared.")


def prepare_scanner(work, desktop, deb, folder=None, hold=False):
    """The scanner layer, images/[<folder>/]golden.qcow2 in this account's work folder, on the
    desktop layer in the images folder (--images): made in the tests' own sandbox, without a
    network, after the images it is made from were checked against the owner's record."""
    deb = find_deb(deb)
    prefix = check_folder(folder)
    images = images_of(work)
    if not (images / f"{prefix}system.qcow2").exists():
        stop(f"there is no desktop layer {prefix}system.qcow2: prepare it first (--layer system)")
    place = work / "images" / folder if folder else work / "images"
    place.mkdir(parents=True, exist_ok=True)
    golden = place / "golden.qcow2"
    golden.unlink(missing_ok=True)
    run = pathlib.Path(tempfile.mkdtemp(prefix="layer-", dir=work))
    try:
        # the desktop layer's lab-layer service reads this disc and runs scanner.sh with the options
        (run / "options").write_text(f"{desktop}{' hold' if hold else ''}\n")
        files = [("options", run / "options"), ("scanner.deb", deb.resolve()), ("scanner.sh", HERE / "guest-scanner.sh"),
                 ("detonate.sh", HERE / "guest-detonate.sh"), ("lab-detonate.service", HERE / "lab-detonate.service")]
        iso(run / "layer.iso", "LABLAYER", files)
        box = sandbox(images, run)
        check_isolation(box)
        same_as_built(images, ["base.qcow2", f"{prefix}system.qcow2"])
        subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", f"/images/{prefix}system.qcow2",
                        "/run-dir/golden.qcow2"], check=True)
        print(f"Adding the scanner layer ({desktop}) without a network …")
        subprocess.run(["timeout", "1800", *box, *MACHINE, *screen(desktop), "-nic", "none",
                        "-drive", "file=/run-dir/golden.qcow2,if=virtio,format=qcow2",
                        "-drive", "file=/run-dir/layer.iso,if=virtio,format=raw,readonly=on",
                        "-serial", "file:/run-dir/console.log"], check=False)
        log = (run / "console.log").read_text(errors="replace") if (run / "console.log").exists() else ""
        (place / "prepare-scanner.log").write_text(log)
        if "LAB-NEEDS-SYSTEM" in log:
            print("lab: the desktop layer does not have what the scanner needs: it must be made again", file=sys.stderr)
            sys.exit(NEEDS_SYSTEM)
        if "LAB-PREPARED" not in log:
            stop(f"the scanner layer could not be added, see {place / 'prepare-scanner.log'}")
        # named beside it, as the desktop layer names the Debian image: the same in any folder
        subprocess.run([*box, "qemu-img", "rebase", "-u", "-F", "qcow2", "-b", "system.qcow2", "/run-dir/golden.qcow2"], check=True)
        (run / "golden.qcow2").rename(golden)
    finally:
        shutil.rmtree(run, ignore_errors=True)
    golden.chmod(0o400)
    (place / "desktop").write_text(desktop)
    print("Prepared.")


def may_become_root():
    """Why this account can become root, or None when it cannot (as far as its groups tell)."""
    if os.geteuid() == 0:
        return "it is root"
    user = pwd.getpwuid(os.getuid())
    groups = set(os.getgroups()) | set(os.getgrouplist(user.pw_name, user.pw_gid))
    for name in MAY_RULE:
        try:
            if grp.getgrnam(name).gr_gid in groups:
                return f"it is in the group {name}"
        except KeyError:
            pass
    return None


def check_account(own_account):
    """Whatever gets out of the machine and the sandbox has what this account has."""
    why = may_become_root()
    if os.geteuid() == 0:
        stop("never run the lab as root; nothing was run")
    if why and not own_account:
        stop(f"this account can become root ({why}). Run the lab as a user of its own (README.md, \"A user of its own\"), "
             "or add --own-account to run it as yourself anyway; nothing was run")


def newer_kernel(running, boot=pathlib.Path("/boot")):
    """The newest installed kernel of the running one's kind, if it is newer than what runs."""
    def order(release):
        return [int(n) for n in re.findall(r"\d+", release)]

    def kind(release):
        return re.sub(r"\d+", "", release)

    installed = [p.name.removeprefix("vmlinuz-") for p in boot.glob("vmlinuz-*")]
    newer = [r for r in installed if kind(r) == kind(running) and order(r) > order(running)]
    return max(newer, key=order) if newer else None


def open_processor_flaws(folder=pathlib.Path("/sys/devices/system/cpu/vulnerabilities")):
    """The processor flaws the kernel says are open on this computer."""
    found = []
    for entry in sorted(folder.glob("*")):
        try:
            state = entry.read_text().strip()
        except OSError:
            continue
        if "vulnerable" in state.lower() and not state.startswith("Not affected"):
            found.append(f"{entry.name}: {state}")
    return found


def microcode_package(cpuinfo=pathlib.Path("/proc/cpuinfo")):
    try:
        text = cpuinfo.read_text()
    except OSError:
        return None
    return "intel-microcode" if "GenuineIntel" in text else "amd64-microcode" if "AuthenticAMD" in text else None


# what holds the machine in: the virtual machine program, the sandbox, the kernel and the processor
WATCHED = ["qemu-system-x86", "qemu-system-common", "qemu-utils", "bubblewrap", "linux-image-amd64", "intel-microcode", "amd64-microcode"]
# apt's lists older than this say nothing about what is waiting
LISTS_STALE_DAYS = 3


def waiting_updates(output):
    """The watched packages an `apt-get -s upgrade` would upgrade or keep back: (name, now, then)."""
    found, kept = [], False
    for line in output.splitlines():
        match = re.match(r"Inst (\S+) \[([^\]]+)\] \((\S+)", line)
        if match and match.group(1).split(":")[0] in WATCHED:
            found.append((match.group(1).split(":")[0], match.group(2), match.group(3)))
        if line.startswith("The following packages have been kept back"):
            kept = True
        elif kept and line.startswith("  "):
            found += [(name, "?", "kept back") for name in line.split() if name.split(":")[0] in WATCHED]
        else:
            kept = False
    return found


def pending_updates(lists=pathlib.Path("/var/lib/apt/lists")):
    """(what is waiting, or None when apt could not be asked, and how many days old apt's lists
    are, or None when that is not known). Asks apt for a simulation, which needs no root."""
    try:
        out = subprocess.run(["apt-get", "-s", "-o", "Debug::NoLocking=1", "upgrade"], capture_output=True, text=True,
                             timeout=120, env={**os.environ, "LC_ALL": "C"}).stdout
        waiting = waiting_updates(out)
    except (OSError, subprocess.SubprocessError):
        waiting = None
    newest = max((p.stat().st_mtime for p in lists.glob("*") if p.is_file()), default=None) if lists.is_dir() else None
    return waiting, None if newest is None else (time.time() - newest) / 86400


def check_host():
    """The computer under the lab: its kernel is the newest one installed, and nothing that holds
    the machine in has an update waiting."""
    running = os.uname().release
    newer = newer_kernel(running)
    if newer:
        stop(f"a newer kernel ({newer}) is installed than the one running ({running}). An update that "
             "has not been started protects nothing: restart the computer first; nothing was run")
    waiting, age = pending_updates()
    if waiting:
        names = ", ".join(f"{plain(n)} ({plain(old)} → {plain(new)})" for n, old, new in waiting)
        stop(f"an update is waiting for {names}. These are what holds a sample in: update them first "
             "(sudo apt update && sudo apt full-upgrade; restart if the kernel or the microcode was among them); nothing was run")
    if waiting is None:
        print("WARNING: apt could not be asked whether updates are waiting.")
    elif age is None or age > LISTS_STALE_DAYS:
        print(f"WARNING: apt's package lists are {'of unknown age' if age is None else f'{int(age)} days old'}, so the check for waiting "
              "updates says nothing. Run:  sudo apt update")
    flaws = open_processor_flaws()
    if flaws:
        print("WARNING: this processor has flaws that are open, through which a sample could learn what the computer holds:")
        for flaw in flaws:
            print(f"  {plain(flaw)}")
        package = microcode_package()
        if package and not pathlib.Path(f"/usr/share/doc/{package}").exists():
            print(f"  Installing the package {package} (in Debian's non-free-firmware) and restarting may close some.")


def sandbox(images, run):
    """bubblewrap: no network, no home folders, only the system's programs (read-only), the
    prepared images (read-only) and this run's own folder. No new user namespaces inside: they
    are a way to more of the kernel."""
    return ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--unshare-user", "--disable-userns",
            "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm", "--tmpfs", "/tmp",
            "--ro-bind", str(images), "/images", "--bind", str(run), "/run-dir", "--chdir", "/run-dir"]


# run inside the sandbox: folders it must not see, networks, and whether a user namespace can be made
PROBE = ("ls -d /home /root /media /mnt /run/user 2>/dev/null; echo ---; "
         "tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '; echo ---; "
         "command -v unshare >/dev/null || echo cannot-be-checked; "
         "if unshare --user true 2>/dev/null; then echo can-be-made; fi")


def check_isolation(box):
    """Look from inside the sandbox: it must have no network but loopback, no home folders and
    no way to make a user namespace."""
    try:
        out = subprocess.run([*box, "/bin/sh", "-c", PROBE], capture_output=True, text=True, check=True).stdout
    except (subprocess.CalledProcessError, OSError) as error:
        said = getattr(error, "stderr", "") or str(error)
        stop(f"bubblewrap could not make the sandbox (version 0.8 or later is needed): {plain(said.strip())[:300]}; nothing was run")
    parts = [part.split() for part in out.split("---")]
    if len(parts) != 3 or parts[0] or parts[1] != ["lo"] or parts[2]:
        stop(f"the sandbox is not closed (it saw: {plain(parts)}); nothing was run")
    print("Sandbox checked: no home folders, no network except loopback, no new user namespaces.")


# a report of the scanner is a handful of levels deep
MOST_DEEP = 32


def too_deep(value, most=MOST_DEEP):
    """Is it nested further than a report ever is? (How deep Python itself reads differs: from
    3.14 on it depends on how large the program's stack may grow.)"""
    level = [value]
    for _ in range(most):
        level = [child for item in level if isinstance(item, (dict, list))
                 for child in (item.values() if isinstance(item, dict) else item)]
        if not level:
            return False
    return True


def read_report(path, name="REPORT"):
    """A report the machine sent. Everything here comes from a machine that ran a sample:
    it is only ever read as data, with a limit on its size, and anything else than a report is
    no report."""
    if not path.exists() or path.stat().st_size > MOST_REPORT:
        return None
    text = path.read_bytes().replace(b"\r", b"")
    begin, end = f"BEGIN-{name}\n".encode(), f"\nEND-{name}".encode()
    if begin not in text or end not in text:
        return None
    body = text.split(begin, 1)[1].split(end, 1)[0]
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(base64.b64decode(body))) as f:
            data = f.read(MOST_REPORT + 1)
        if len(data) > MOST_REPORT:
            return None
        report = json.loads(data)
        if not isinstance(report, dict) or not isinstance(report.get("findings"), list) or too_deep(report):
            return None
        report["findings"] = [finding for finding in report["findings"] if isinstance(finding, dict)]
        for finding in report["findings"]:
            for key in ("rule", "title", "severity"):
                if key in finding and not isinstance(finding[key], str):
                    finding[key] = "?"
        json.dumps(report, indent=2)  # it has to be writable again, too
        return report
    except (ValueError, OSError, EOFError, zlib.error, RecursionError):
        return None


def plain(text):
    """Without control characters that could act on your terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


# the codes a machine's own log colours and moves its text with
TERMINAL_CODE = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]")


def clean_log(source, target, most=MOST_LOG):
    """The machine's log without control characters, so that showing the file can do nothing to
    a terminal (a root sample writes to the serial port directly). Of a very long one, the
    beginning and the end. Returns what was written."""
    with open(source, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size <= most:
            data = f.read(most)
        else:
            data = f.read(most // 2)
            f.seek(size - most // 2)
            data += b"\n[... the middle of a very long log is left out ...]\n" + f.read(most // 2)
    text = TERMINAL_CODE.sub(b"", data).decode("utf-8", "replace").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(c if c.isprintable() or c in "\n\t" else "?" for c in text)
    target.write_text(text, encoding="utf-8")
    return text.encode()


def save_key(key_file):
    """Ask for the key without showing it and keep it where only this person can read it."""
    key = getpass.getpass("Paste your MalwareBazaar Auth-Key (it stays hidden), then press Enter: ").strip()
    if not key or not key.isprintable() or " " in key:
        stop("that does not look like a key; nothing was saved")
    key_file.parent.mkdir(parents=True, exist_ok=True)
    key_file.unlink(missing_ok=True)
    with os.fdopen(os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as out:
        out.write(key + "\n")
    print(f"Saved, readable only by you: {key_file}")


def read_key(key_file):
    """The person's own MalwareBazaar key, from the environment or a file only they can read.
    It is never shown, and sent only to the service."""
    key = os.environ.get("MALWAREBAZAAR_AUTH_KEY", "").strip()
    if key:
        return key
    if not key_file.is_file():
        stop(f"MalwareBazaar needs your own free Auth-Key (https://auth.abuse.ch/): save it in {key_file}, see README.md")
    if key_file.stat().st_mode & 0o077:
        stop(f"others can read your key file: chmod 600 {key_file}")
    return key_file.read_text().strip() or stop(f"{key_file} is empty")


class NoRedirects(urllib.request.HTTPRedirectHandler):
    """A redirect would send the key on to wherever it points."""

    def redirect_request(self, *args, **kwargs):
        return None


def ask(key, fields, most):
    """One question to MalwareBazaar: the answer's bytes."""
    request = urllib.request.Request(BAZAAR, data=urllib.parse.urlencode(fields).encode(),
                                     headers={"Auth-Key": key, "User-Agent": "scanner-offline-lab"})
    try:
        with urllib.request.build_opener(NoRedirects).open(request, timeout=120) as reply:
            data = reply.read(most + 1)
    except urllib.error.HTTPError as error:
        stop("MalwareBazaar refused the Auth-Key" if error.code in (401, 403) else f"MalwareBazaar answered {error.code}")
    except (urllib.error.URLError, OSError) as error:
        stop(f"MalwareBazaar could not be reached: {plain(error)}")
    if len(data) > most:
        stop("the answer is larger than expected")
    return data


def answer(data):
    try:
        parsed = json.loads(data)
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, RecursionError):
        return {}


def list_samples(key, tag, limit):
    """Recent Linux programs (ELF) in MalwareBazaar, newest first."""
    fields = {"query": "get_taginfo", "tag": tag} if tag else {"query": "get_file_type", "file_type": "elf"}
    reply = answer(ask(key, {**fields, "limit": limit}, MOST_REPORT))
    if reply.get("query_status") != "ok":
        stop(f"no list: {plain(reply.get('query_status', 'unreadable answer'))}")
    for entry in reply.get("data", []):
        if isinstance(entry, dict) and entry.get("file_type") == "elf" and HASH.fullmatch(str(entry.get("sha256_hash"))):
            print(f"{entry['sha256_hash']}  {plain(entry.get('first_seen'))[:19]}  {plain(entry.get('signature') or 'unnamed')[:20]:20}  {plain(entry.get('file_size'))} bytes")


def fetch(work, key, sample_hash):
    """Download one sample as the password-protected zip the service gives, and keep it so: it
    is only ever unpacked inside the lab machine."""
    sample_hash = sample_hash.lower()
    if not HASH.fullmatch(sample_hash):
        stop("give the sample's SHA-256 (64 hexadecimal characters)")
    data = ask(key, {"query": "get_file", "sha256_hash": sample_hash}, MOST_SAMPLE)
    if not data.startswith(b"PK\x03\x04"):
        stop(f"no sample: {plain(answer(data).get('query_status', 'the answer is not a zip file'))}")
    folder = work / "samples"
    folder.mkdir(mode=0o700, exist_ok=True)
    target = folder / f"{sample_hash}.zip"
    target.unlink(missing_ok=True)
    with os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as out:
        out.write(data)
    print(f"Saved, still locked with its password: {target}")
    print("Do not unpack it here. Run it with:  lab.py --work DIR run " + str(target))


def fresh(before, after):
    """The findings of the second report that the first did not have."""
    seen = {(f.get("rule"), f.get("title"), f.get("severity")) for f in before.get("findings", [])}
    return [f for f in after.get("findings", []) if (f.get("rule"), f.get("title"), f.get("severity")) not in seen]


def linux_programs(reply):
    """The entries of an answer that are Linux programs of a size the lab takes."""
    rows = reply.get("data") if reply.get("query_status") == "ok" else None
    for entry in rows if isinstance(rows, list) else []:
        if (isinstance(entry, dict) and entry.get("file_type") == "elf" and HASH.fullmatch(str(entry.get("sha256_hash")))
                and str(entry.get("file_size", 0)).isdigit() and int(entry.get("file_size", 0)) <= MOST_SAMPLE):
            yield entry


def hint(entry):
    """2: said to be for 64-bit x86, 1: nothing sure said, 0: said to be for something else."""
    tags = entry.get("tags") if isinstance(entry.get("tags"), list) else []
    words = " ".join([str(entry.get("file_name") or ""), *map(str, tags)]).lower()
    if OURS.search(words):
        return 2
    return 0 if FOREIGN.search(words) else 1


def families(key):
    """Recent Linux samples by family, the families most likely to run here first. Within a
    family: those said to be for 64-bit x86 first, then the newest."""
    queries = [{"query": "get_file_type", "file_type": "elf", "limit": 1000}]
    queries += [{"query": "get_taginfo", "tag": tag, "limit": 100} for tag in FAMILY_TAGS]
    found = {}
    for fields in queries:
        for entry in linux_programs(answer(ask(key, fields, MOST_REPORT))):
            found.setdefault(entry["sha256_hash"], entry)
    groups = {}
    for entry in sorted(found.values(), key=lambda e: (hint(e), str(e.get("first_seen"))), reverse=True):
        if hint(entry):
            groups.setdefault(str(entry.get("signature") or "unnamed").lower(), []).append(entry)
    return sorted(groups.values(), key=lambda g: (g[0].get("signature") is None, -hint(g[0])))


def summarise(outcome):
    """One line about what the scanner said that it did not say before the sample ran."""
    if not outcome["reported"]:
        return "the machine sent no report"
    if outcome["new"] is None:
        return "no report from before the sample, so nothing to compare with"
    worst = [f for f in outcome["new"] if str(f.get("severity", "")).lower() in ("critical", "high", "medium")]
    if not worst:
        return "NOTHING new at Medium or above"
    count = {level: sum(str(f.get("severity", "")).lower() == level for f in worst) for level in ("critical", "high", "medium")}
    rules = sorted({plain(f.get("rule")) for f in worst})
    return ", ".join(f"{n} {level}" for level, n in count.items() if n) + "  (" + ", ".join(rules) + ")"


def family_of(entry):
    return plain(entry.get("signature") or "unnamed")[:30]


def tried_before(work):
    """The samples earlier series in this folder ran, as their summaries name them, and those that
    proved not to be 64-bit x86 programs (not-x86-64.txt): their hashes, and their families. A
    family counts as seen when one of its samples ran, or when WRONG_KIND_LIMIT of them did not
    count."""
    hashes, seen = set(), set()
    for summary in (work / "results").glob("series-*.txt"):
        for family, sample_hash in re.findall(r"^(\S.*?)  ([0-9a-f]{64})$", summary.read_text(errors="replace"), re.M):
            hashes.add(sample_hash)
            seen.add(family.lower())
    wrong = {}
    record = work / "results" / WRONG_KIND_RECORD
    if record.is_file():
        for sample_hash, family in re.findall(r"^([0-9a-f]{64})  (\S.*)$", record.read_text(errors="replace"), re.M):
            hashes.add(sample_hash)
            wrong[family.lower()] = wrong.get(family.lower(), 0) + 1
    seen |= {family for family, n in wrong.items() if n >= WRONG_KIND_LIMIT}
    return hashes, seen


# the samples that proved not to be 64-bit x86 programs: "<sha256>  <family>", one per line
WRONG_KIND_RECORD = "not-x86-64.txt"


def series(work, key, count, users, seconds, avoid=(), later=()):
    """Fetch samples until `count` of them proved to be 64-bit x86 Linux programs and ran, each
    in fresh machines: one for each of `users` (False: a normal user, True: root). Families
    take turns, so the samples are of as many families as can be found. A sample an earlier
    series ran is left out and its family comes last; so is nothing named in `avoid` (families
    or hashes), and the families named in `later` come last too."""
    if not (images_of(work) / "golden.qcow2").exists():
        stop("prepare the lab first")
    (work / "results").mkdir(exist_ok=True)
    target = work / "results" / f"series-{RUN['name'] or time.strftime('%Y%m%d-%H%M%S')}.txt"
    hashes, seen = tried_before(work)
    avoid = {word.lower() for word in avoid}
    groups = [[entry for entry in group
               if entry["sha256_hash"] not in hashes | avoid and family_of(entry).lower() not in avoid]
              for group in families(key)]
    # families not tried yet first, each kind in the order found
    seen |= {word.lower() for word in later}
    groups.sort(key=lambda group: bool(group) and family_of(group[0]).lower() in seen)
    if not any(groups):
        print("No sample left to try: MalwareBazaar's recent Linux samples were all run before, tried and not 64-bit x86, "
              "or left out with --not. Try again in a day or two, when there are new ones.")
    lines, ran, downloads, most = [], 0, 0, count * MOST_TRIES
    wrong_kind = {}

    def tell():
        text = "\n".join([f"{ran} of {count} wanted samples ran ({downloads} downloaded).", *lines]) + "\n"
        target.write_text(text)
        return text

    def attempt(entry):
        sample_hash, family = entry["sha256_hash"], family_of(entry)
        print(f"\n=== {family}  {sample_hash}")
        try:
            fetch(work, key, sample_hash)
        except SystemExit as why:
            print(why)
            return False
        sample = work / "samples" / f"{sample_hash}.zip"
        said = []
        for as_root in users:
            outcome = detonate(work, sample, as_root, seconds, "x86-64")
            kind = outcome["files"].get(sample_hash)
            if not said and kind != "x86-64":
                why = {"another-processor": "was made for another processor", "x86": "is a 32-bit program",
                       "not-linux": "was made for another system", None: "was not found in the machine"}.get(kind, "is not a Linux program")
                print(f"Not counted: this file {why}; trying another.")
                sample.unlink(missing_ok=True)
                # remembered, so that no later series fetches it again
                if kind is not None:
                    with open(work / "results" / WRONG_KIND_RECORD, "a") as record:
                        record.write(f"{sample_hash}  {family}\n")
                    wrong_kind[family.lower()] = wrong_kind.get(family.lower(), 0) + 1
                return False
            said.append(f"  as {'root' if as_root else 'a normal user'}: {summarise(outcome)}\n    {outcome['result']}")
        lines.append("\n".join([f"{family}  {sample_hash}", *said]))
        return True

    # in each turn, at most one more sample of each family
    while ran < count and downloads < most and any(groups):
        for group in groups:
            tries = 0
            while group and ran < count and downloads < most and tries < TRIES:
                family = family_of(group[0])
                if wrong_kind.get(family.lower(), 0) >= WRONG_KIND_LIMIT:
                    print(f"\nLeaving out {family} for this series: {WRONG_KIND_LIMIT} of its samples were not 64-bit x86 programs.")
                    group.clear()
                    break
                tries += 1
                downloads += 1
                if attempt(group.pop(0)):
                    ran += 1
                    tell()
                    break
    print(f"\n{tell()}Summary: {target}")


# With a name given (--run-name), the folders of the runs are NAME-1, NAME-2 … in the order the
# machines ran, and the summary of a series is series-NAME.txt: whoever started the lab knows the
# names without asking this account, which may no longer be trusted.
RUN = {"name": None, "count": 0}
RUN_NAME = re.compile(r"[A-Za-z0-9-]{1,40}")


def next_result_folder(work):
    if RUN["name"]:
        RUN["count"] += 1
        return work / "results" / f"{RUN['name']}-{RUN['count']}"
    return work / "results" / time.strftime("%Y%m%d-%H%M%S")


CLEAN_NAME = re.compile(r"[a-z0-9-]{1,30}")


def clean_programs(listing):
    """(name, file, sha256, url) of the ordinary programs of the false-alarm test; "-" for file,
    sha256 and url when the program is made in the machine."""
    programs = []
    for number, line in enumerate(listing.read_text().splitlines(), 1):
        words = line.split()
        if not words or words[0].startswith("#"):
            continue
        if len(words) != 4:
            stop(f"{listing}, line {number}: give name, file, sha256 and url")
        name, file, digest, url = words
        made_here = (file, digest, url) == ("-", "-", "-")
        plain_file = re.fullmatch(r"[A-Za-z0-9._+-]{1,100}", file) and not file.startswith(".")
        if not CLEAN_NAME.fullmatch(name) or not made_here and not (plain_file and HASH.fullmatch(digest) and url.startswith("https://")):
            stop(f"{listing}, line {number}: not a program the false-alarm test takes")
        programs.append((name, file, digest, url))
    return programs


def clean(work, listing, seconds, only=()):
    """The false-alarm test: each ordinary program of the list runs in a fresh machine, as a
    person would start it. The files are fetched here (and kept), each checked against its
    SHA-256 before it goes near a machine."""
    programs = [p for p in clean_programs(listing) if not only or p[0] in only]
    if not programs:
        stop("no program of the list has that name")
    if not (images_of(work) / "golden.qcow2").exists():
        stop("prepare the lab first")
    cache = work / "clean-files"
    cache.mkdir(mode=0o700, exist_ok=True)
    files = {}
    for name, file, digest, url in programs:
        if file == "-":
            files[name] = None
            continue
        target = cache / file
        if not (target.is_file() and sha256(target) == digest):
            print(f"Fetching {name} …")
            part = cache / f".{file}.part"
            part.unlink(missing_ok=True)
            try:
                curl(url, part)
            except subprocess.CalledProcessError:
                part.unlink(missing_ok=True)
                stop(f"{name} could not be fetched; nothing was run")
            if sha256(part) != digest:
                part.unlink()
                stop(f"{name}: the file does not have the SHA-256 the list gives; nothing was run")
            part.rename(target)
        files[name] = target
    for name, *_ in programs:
        print(f"\n=== {name}")
        detonate(work, files[name], False, seconds, program=name)


def detonate(work, sample, as_root, seconds, only="any", program=None, audit=True):
    images = images_of(work)
    if not (images / "golden.qcow2").exists():
        stop("prepare the lab first")
    if sample is not None and not sample.is_file():
        stop(f"no such file: {sample}")
    check_host()
    desktop = (images / "desktop").read_text().strip()
    result = next_result_folder(work)
    result.mkdir(parents=True)
    log = b""
    run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
    try:
        options = run / "options"
        options.write_text(f"RUN_AS={'root' if as_root else 'anna'}\nWAIT={seconds}\nDESKTOP={desktop}\nONLY={only}\n"
                           + (f"CLEAN={program}\n" if program else "") + ("" if audit else "AUDIT=no\n"))
        # the sample is copied onto a disc image; it is never opened or run on this computer
        on_disc = [("options", options)] + ([(f"sample/{sample.name.replace('=', '_')}", sample.resolve())] if sample else [])
        iso(run / "sample.iso", "SAMPLE", on_disc)
        box = sandbox(images, run)
        check_isolation(box)
        same_as_built(images, ["base.qcow2", "system.qcow2", "golden.qcow2"])
        subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "/images/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
        print(f"Running {plain(sample.name if sample else program)} as {'root' if as_root else 'a normal user'} for {seconds} s in a machine without a network …")
        subprocess.run(["prlimit", f"--fsize={LARGEST_FILE}", "--", "timeout", "--kill-after=10", str(seconds + 900),
                        *box, *MACHINE, *screen(desktop), "-nic", "none",
                        "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                        "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                        "-serial", "file:/run-dir/console.log", "-serial", "file:/run-dir/report.b64",
                        "-serial", "file:/run-dir/timeline.log"], check=False)
        if any(f.stat().st_size >= LARGEST_FILE for f in run.iterdir() if f.is_file()):
            print(f"WARNING: the machine wrote a file up to the limit of {LARGEST_FILE // 1024 ** 3} GB and was stopped.")
        report = read_report(run / "report.b64")
        before = read_report(run / "report.b64", "BEFORE")
        if (run / "console.log").exists():
            log = clean_log(run / "console.log", result / "console.log")
        # the timeline as the console log: text the sample may have written, never shown here
        if (run / "timeline.log").is_file():
            clean_log(run / "timeline.log", result / "timeline.log", MOST_TIMELINE)
    finally:
        # the infected disk and the disc with the sample are thrown away
        shutil.rmtree(run, ignore_errors=True)
    files = {h.decode(): kind.decode() for h, kind in re.findall(rb"LAB: file ([0-9a-f]{64}) is ([a-z0-9-]+)", log)}
    # a fetched sample is named after its hash: did that very program start?
    wanted = sample.stem.lower() if sample else ""
    idle = b"LAB: nothing to run" in log
    if HASH.fullmatch(wanted) and not idle:
        started = f"LAB: starting {wanted}".encode() in log
        print("The program started in the machine has the hash you asked for." if started else "WARNING: the log does not show that the program with this hash was started.")
    outcome = {"result": result, "files": files, "reported": report is not None, "new": None}
    if report is None:
        print("Nothing was started: the sample holds no program this run starts." if idle else f"The machine sent no readable report, see {result / 'console.log'}")
        return outcome
    (result / "report.json").write_text(json.dumps(report, indent=2))
    if before is not None:
        (result / "before.json").write_text(json.dumps(before, indent=2))
        outcome["new"] = fresh(before, report)
    print(f"Report: {result / 'report.json'}")
    for finding in report.get("findings", []):
        if str(finding.get("severity", "")).lower() in ("critical", "high", "medium"):
            old = "  (also before the sample)" if outcome["new"] is not None and finding not in outcome["new"] else ""
            under = "  (under a Critical finding)" if finding.get("part_of") else ""
            print(f"  {plain(finding.get('severity')):8} {plain(finding.get('rule')):24} {plain(finding.get('title'))[:110]}{under}{old}")
    return outcome


def timeline_test(work, seconds):
    """The test of the timeline: the lab's own harmless program (TIMELINE_PROGRAM) run as a real
    sample twice, in a fresh machine each time, first with the timeline and then without it.
    summarize.py --timeline-test checks that the timeline shows what it did in order, and that the
    findings and the verdict are the same without the timeline."""
    program = work / "timeline-test.sh"
    program.write_bytes(TIMELINE_PROGRAM)
    try:
        for audit in (True, False):
            print(f"\n=== the lab's test program, {'with' if audit else 'without'} the timeline")
            detonate(work, program, False, seconds, audit=audit)
    finally:
        program.unlink(missing_ok=True)


def desktop_clean(work, desktops, settle):
    """The desktop false-alarm test: in a fresh machine for each desktop, anna logs in by herself
    and the scanner runs as root once the session has started, again after a restart, and again
    after apt-get upgrade (see guest-detonate.sh). No program is started and there is no network."""
    images = images_of(work)
    for desktop in desktops:
        if not (images / f"desktop-{desktop}" / "golden.qcow2").exists():
            stop(f"prepare the {desktop} machine first: prepare --desktop {desktop} --folder desktop-{desktop} --hold-upgrades")
    for desktop in desktops:
        print(f"\n=== {desktop}")
        check_host()
        result = next_result_folder(work)
        result.mkdir(parents=True)
        (result / "desktop.txt").write_text(f"{desktop}\n")
        run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
        reports = {}
        try:
            options = run / "options"
            options.write_text(f"DESKTOP_CLEAN=1\nDESKTOP={desktop}\nWAIT={settle}\nRUN_AS=anna\nONLY=any\n")
            iso(run / "sample.iso", "SAMPLE", [("options", options)])
            box = sandbox(images, run)
            check_isolation(box)
            same_as_built(images, ["base.qcow2", f"desktop-{desktop}/system.qcow2", f"desktop-{desktop}/golden.qcow2"])
            subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", f"/images/desktop-{desktop}/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
            # two starts of the same disk: the machine restarts itself in between, which ends the first
            for start in (1, 2):
                print(f"Start {start} of 2: the {desktop} desktop as anna, the scanner as root, without a network …")
                subprocess.run(["prlimit", f"--fsize={LARGEST_FILE}", "--", "timeout", "--kill-after=10", str(2 * settle + 2400),
                                *box, *MACHINE, *SCREEN, "-nic", "none",
                                "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                                "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                                "-serial", f"file:/run-dir/console-{start}.log", "-serial", f"file:/run-dir/report-{start}.b64"], check=False)
            reports = {"direct": read_report(run / "report-1.b64", "DIRECT"), "reboot": read_report(run / "report-2.b64", "REBOOT"),
                       "upgrade": read_report(run / "report-2.b64", "UPGRADE")}
            for start, name in ((1, "console.log"), (2, "console-2.log")):
                if (run / f"console-{start}.log").exists():
                    clean_log(run / f"console-{start}.log", result / name)
        finally:
            shutil.rmtree(run, ignore_errors=True)
        for when, report in reports.items():
            if report is None:
                print(f"  {when}: no readable report came back")
                continue
            (result / f"report-{when}.json").write_text(json.dumps(report, indent=2))
            serious = [f for f in report.get("findings", []) if str(f.get("severity", "")).lower() in ("critical", "high")]
            print(f"  {when}: {len(report.get('findings', []))} findings, {len(serious)} critical or high")


def helper_test(work, desktops, settle):
    """The test of the scanner's pkexec helper: in a fresh machine for each desktop, without a
    network, anna (an administrator) logs in and starts the window, and the desktop's own polkit
    dialog gets her password typed into it; then bo, who is not one, starts it too (see
    guest-detonate.sh, HELPER_TEST). Only the console log comes back: its fixed lines say which
    checks passed."""
    images = images_of(work)
    for desktop in desktops:
        if not (images / f"desktop-{desktop}" / "golden.qcow2").exists():
            stop(f"prepare the {desktop} machine first: prepare --desktop {desktop} --folder desktop-{desktop} --hold-upgrades")
    for desktop in desktops:
        print(f"\n=== {desktop}")
        check_host()
        result = next_result_folder(work)
        result.mkdir(parents=True)
        (result / "desktop.txt").write_text(f"{desktop}\n")
        run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
        try:
            options = run / "options"
            options.write_text(f"HELPER_TEST=1\nDESKTOP={desktop}\nWAIT={settle}\nRUN_AS=anna\nONLY=any\n")
            iso(run / "sample.iso", "SAMPLE", [("options", options)])
            box = sandbox(images, run)
            check_isolation(box)
            same_as_built(images, ["base.qcow2", f"desktop-{desktop}/system.qcow2", f"desktop-{desktop}/golden.qcow2"])
            subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", f"/images/desktop-{desktop}/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
            print(f"The {desktop} desktop: the window as anna, then as bo, without a network …")
            subprocess.run(["prlimit", f"--fsize={LARGEST_FILE}", "--", "timeout", "--kill-after=10", str(settle + 3600),
                            *box, *MACHINE, *SCREEN, "-nic", "none",
                            "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                            "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                            "-serial", "file:/run-dir/console.log", "-serial", "file:/run-dir/unused.b64"], check=False)
            log = clean_log(run / "console.log", result / "console.log") if (run / "console.log").exists() else b""
        finally:
            shutil.rmtree(run, ignore_errors=True)
        for name, outcome in re.findall(rb"LAB: helper check ([a-z-]+) (passed|failed)", log):
            print(f"  {name.decode()}: {outcome.decode()}")


def lexer_test(work, desktop):
    """How sudo reads its rules, in a fresh machine without a network (a desktop machine, which has
    sudo and an administrator, anna): see guest-detonate.sh, LEXER_TEST. Only the console log comes
    back; its fixed lines say which checks passed."""
    images = images_of(work)
    if not (images / f"desktop-{desktop}" / "golden.qcow2").exists():
        stop(f"prepare the {desktop} machine first: prepare --desktop {desktop} --folder desktop-{desktop} --hold-upgrades")
    print(f"\n=== {desktop}")
    check_host()
    result = next_result_folder(work)
    result.mkdir(parents=True)
    (result / "desktop.txt").write_text(f"{desktop}\n")
    run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
    try:
        options = run / "options"
        options.write_text(f"LEXER_TEST=1\nDESKTOP={desktop}\nWAIT=30\nRUN_AS=anna\nONLY=any\n")
        # the comparison of random PAM and sudo files with libpam and sudo (guest-compare.py)
        iso(run / "sample.iso", "SAMPLE", [("options", options), ("compare.py", HERE / "guest-compare.py")])
        box = sandbox(images, run)
        check_isolation(box)
        same_as_built(images, ["base.qcow2", f"desktop-{desktop}/system.qcow2", f"desktop-{desktop}/golden.qcow2"])
        subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", f"/images/desktop-{desktop}/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
        print("sudo -l -U on files of rules, and random PAM and sudo files, without a network …")
        subprocess.run(["prlimit", f"--fsize={LARGEST_FILE}", "--", "timeout", "--kill-after=10", "3600",
                        *box, *MACHINE, *SCREEN, "-nic", "none",
                        "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                        "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                        "-serial", "file:/run-dir/console.log", "-serial", "file:/run-dir/unused.b64"], check=False)
        log = clean_log(run / "console.log", result / "console.log") if (run / "console.log").exists() else b""
    finally:
        shutil.rmtree(run, ignore_errors=True)
    for name, outcome in re.findall(rb"LAB: lexer check ([a-z-]+) (passed|failed)", log):
        print(f"  {name.decode()}: {outcome.decode()}")


def nightly_test(work, deb, previous):
    """The nightly service as systemd runs it, in a fresh main machine without a network: see
    guest-detonate.sh, NIGHTLY_TEST. The scanner of the machine runs scanner-diff.service twice;
    then `previous` (the version before it) is installed and makes a baseline, `deb` (the scanner of
    the machine) is installed over it and runs again. Only the console log comes back; its fixed
    lines say which checks passed."""
    images = images_of(work)
    if not (images / "golden.qcow2").exists():
        stop("prepare the main machine first: prepare --desktop none")
    for package in (deb, previous):
        if not package.is_file():
            stop(f"{package} is not there")
    check_host()
    result = next_result_folder(work)
    result.mkdir(parents=True)
    run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
    try:
        options = run / "options"
        options.write_text("NIGHTLY_TEST=1\nWAIT=0\nRUN_AS=anna\nONLY=any\n")
        iso(run / "sample.iso", "SAMPLE", [("options", options), ("scanner.deb", deb.resolve()), ("previous.deb", previous.resolve())])
        box = sandbox(images, run)
        check_isolation(box)
        same_as_built(images, ["base.qcow2", "system.qcow2", "golden.qcow2"])
        subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "/images/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
        print("scanner-diff.service twice, and after an upgrade from the version before, without a network …")
        subprocess.run(["prlimit", f"--fsize={LARGEST_FILE}", "--", "timeout", "--kill-after=10", "5400",
                        *box, *MACHINE, "-nic", "none",
                        "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                        "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                        "-serial", "file:/run-dir/console.log", "-serial", "file:/run-dir/unused.b64"], check=False)
        log = clean_log(run / "console.log", result / "console.log") if (run / "console.log").exists() else b""
    finally:
        shutil.rmtree(run, ignore_errors=True)
    for name, outcome in re.findall(rb"LAB: nightly check ([a-z-]+) (passed|failed)", log):
        print(f"  {name.decode()}: {outcome.decode()}")


class Parser(argparse.ArgumentParser):
    """What was typed wrong is not repeated: someone who reads "key" as "your key" has put the
    Auth-Key there, and it should not be shown on the screen again."""

    def error(self, message):
        if message.startswith(("argument command: invalid choice", "unrecognized arguments")):
            command = shlex.join(["python3", "-I", str(HERE / "lab.py"), "key"])
            message = ("a word on the line is not one the lab knows (it is not repeated here, in case it is your Auth-Key).\n"
                       "To save the key, run exactly this, with the word key as it stands:\n\n"
                       f"    {command}\n\n"
                       "Paste your Auth-Key only when it asks for it. All commands: --help")
        super().error(message)


def main():
    parser = Parser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", type=pathlib.Path, help="folder for the images and results")
    parser.add_argument("--run-name", help="letters, digits and -: the results go to folders called NAME-1, NAME-2 …")
    parser.add_argument("--images", type=pathlib.Path, help="read the finished machines from this folder (default: WORK/images)")
    parser.add_argument("--image-record", type=pathlib.Path, help="the owner's record of the images' SHA-256: checked before every machine starts")
    commands = parser.add_subparsers(dest="command", required=True)
    save = commands.add_parser("key", help="save your MalwareBazaar Auth-Key, without showing it")
    ready = commands.add_parser("prepare")
    ready.add_argument("--desktop", choices=DESKTOPS, default="none")
    ready.add_argument("--deb", type=pathlib.Path)
    ready.add_argument("--base-sha512", help="build only from the Debian image with this SHA-512")
    ready.add_argument("--base-known", help="the SHA-256 of the Debian image recorded when the machine was last built: one that is there is used only if it has it")
    ready.add_argument("--folder", help="desktop-<name>: make the machine in images/<folder>/, beside the main one")
    ready.add_argument("--hold-upgrades", action="store_true", help="only download the waiting updates (for the desktop false-alarm test)")
    ready.add_argument("--layer", choices=["system", "scanner", "both"], default="both",
                       help="the desktop layer (with the network), the scanner layer on it (without), or both")
    go = commands.add_parser("run")
    go.add_argument("sample", type=pathlib.Path)
    go.add_argument("--as-root", action="store_true", help="run the sample as root in the machine: riskier, see README.md")
    go.add_argument("--seconds", type=int, default=180)
    listing = commands.add_parser("samples", help="list recent Linux samples in MalwareBazaar")
    listing.add_argument("--tag", help="only those with this tag, such as mirai")
    listing.add_argument("--limit", type=int, default=20)
    get = commands.add_parser("fetch", help="download one sample from MalwareBazaar, kept locked")
    get.add_argument("sha256")
    many = commands.add_parser("series", help="fetch and run 64-bit x86 Linux samples of different families")
    many.add_argument("--count", type=int, default=5)
    many.add_argument("--users", choices=["normal", "root", "both"], default="normal",
                      help="who runs each sample, in a fresh machine each; root is riskier, see README.md (default: normal)")
    many.add_argument("--seconds", type=int, default=180)
    many.add_argument("--not", dest="avoid", action="append", default=[], metavar="FAMILY_OR_SHA256",
                      help="leave this family or sample out (may be given again); what earlier series in the work folder ran is left out by itself")
    many.add_argument("--later", action="append", default=[], metavar="FAMILY",
                      help="try this family only after the others (may be given again); families earlier series ran come last by themselves")
    honest = commands.add_parser("clean", help="the false-alarm test: ordinary programs that must give no Critical or High finding")
    honest.add_argument("--list", type=pathlib.Path, default=HERE / "clean-programs.txt")
    honest.add_argument("--seconds", type=int, default=120)
    honest.add_argument("--only", action="append", default=[], metavar="NAME", help="only this program of the list (may be given again)")
    screens = commands.add_parser("desktop-clean", help="the desktop false-alarm test: log in to each desktop and scan, restart, upgrade")
    screens.add_argument("--desktop", action="append", required=True, choices=TESTED_DESKTOPS, help="a desktop to test (may be given again)")
    screens.add_argument("--settle", type=int, default=90, help="seconds to wait once the session is up, and after the upgrade")
    helped = commands.add_parser("helper-test", help="the test of the scanner's pkexec helper on a desktop")
    helped.add_argument("--desktop", action="append", required=True, choices=HELPER_DESKTOPS, help="a desktop to test (may be given again)")
    helped.add_argument("--settle", type=int, default=60, help="seconds to wait once the session is up")
    lexed = commands.add_parser("lexer-test", help="how sudo reads its rules (sudo -l -U), in a machine without a network")
    lexed.add_argument("--desktop", choices=HELPER_DESKTOPS, default="xfce", help="the machine to use (it has sudo and an administrator)")
    timed = commands.add_parser("timeline-test", help="the lab's own harmless program, with and without the timeline")
    timed.add_argument("--seconds", type=int, default=30)
    nightly = commands.add_parser("nightly-test", help="the nightly service, twice and after an upgrade, in a machine without a network")
    nightly.add_argument("--deb", type=pathlib.Path, required=True, help="the scanner of the main machine")
    nightly.add_argument("--previous", type=pathlib.Path, required=True, help="the version before it")
    for command in (go, many, honest, screens, helped, lexed, nightly, timed):
        command.add_argument("--own-account", action="store_true", help="run the lab although this account can become root")
    for command in (save, listing, get, many):
        command.add_argument("--key-file", type=pathlib.Path, default=pathlib.Path.home() / ".config/malwarebazaar.key")
    args = parser.parse_args()
    if args.command == "key":
        return save_key(args.key_file)
    if args.work is None:
        parser.error("--work DIR is needed")
    if args.run_name is not None:
        if not RUN_NAME.fullmatch(args.run_name):
            parser.error("--run-name takes letters, digits and - (at most 40)")
        RUN["name"] = args.run_name
    if args.command in ("run", "series", "clean", "desktop-clean", "helper-test", "lexer-test", "nightly-test", "timeline-test"):
        # before anything is downloaded or touched
        check_account(args.own_account)
    args.work.mkdir(parents=True, exist_ok=True)
    work = args.work.resolve()
    IMAGES["dir"] = args.images.resolve() if args.images else None
    IMAGES["record"] = args.image_record
    if args.command == "samples":
        return list_samples(read_key(args.key_file), args.tag, max(1, min(args.limit, 1000)))
    if args.command == "fetch":
        return fetch(work, read_key(args.key_file), args.sha256)
    tools = ["qemu-system-x86_64", "qemu-img", "genisoimage", "bwrap", "curl", "prlimit", "unshare"]
    if sys.platform != "linux" or any(shutil.which(t) is None for t in tools):
        stop("needs qemu-system-x86, qemu-utils, genisoimage, bubblewrap, curl and util-linux")
    if args.command == "prepare":
        prepare(work, args.desktop, args.deb, args.base_sha512, args.base_known, args.folder, args.hold_upgrades, args.layer)
    elif args.command == "helper-test":
        check_host()
        helper_test(work, list(dict.fromkeys(args.desktop)), max(30, min(args.settle, 900)))
    elif args.command == "lexer-test":
        check_host()
        lexer_test(work, args.desktop)
    elif args.command == "nightly-test":
        nightly_test(work, args.deb, args.previous)
    elif args.command == "desktop-clean":
        check_host()
        desktop_clean(work, list(dict.fromkeys(args.desktop)), max(30, min(args.settle, 900)))
    elif args.command == "clean":
        check_host()
        clean(work, args.list, max(30, min(args.seconds, 1800)), args.only)
    elif args.command == "timeline-test":
        check_host()
        timeline_test(work, max(30, min(args.seconds, 300)))
    elif args.command == "series":
        check_host()
        users = {"both": [False, True], "normal": [False], "root": [True]}[args.users]
        series(work, read_key(args.key_file), max(1, min(args.count, 20)), users, args.seconds, args.avoid, args.later)
    elif not detonate(work, args.sample, args.as_root, args.seconds)["reported"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
