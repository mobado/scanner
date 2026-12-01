#!/usr/bin/env python3
"""An offline lab for trying the scanner against a sample in a throwaway virtual machine.

  python3 -I lab.py key                                  (save your MalwareBazaar Auth-Key)
  python3 -I lab.py --work DIR prepare [--desktop xfce] [--deb scanner_*.deb]
  python3 -I lab.py --work DIR run SAMPLE [--as-root] [--seconds 180]
  python3 -I lab.py --work DIR samples [--tag mirai]     (MalwareBazaar, needs your Auth-Key)
  python3 -I lab.py --work DIR fetch SHA256
  python3 -I lab.py --work DIR series [--count 5]        (fetch and run 64-bit x86 samples)

"prepare" builds a clean Debian 13 machine with the scanner. It uses the network and must be
done before any sample is near. "run" starts a copy of that machine with no network card, no
shared folder and no clipboard, hands it the sample on a read-only disc, and reads back the
scanner's report. The virtual machine program itself runs inside a bubblewrap sandbox that
has no network and cannot see your files. Read README.md first: no virtual machine is a
perfect wall.
"""
import argparse
import base64
import getpass
import gzip
import hashlib
import json
import os
import pathlib
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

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
MOST_SAMPLE = 100 * 1024 * 1024
IMAGES = "https://cloud.debian.org/images/cloud/trixie/latest"
BASE = "debian-13-generic-amd64.qcow2"
DESKTOPS = ["none", "gnome", "kde", "xfce", "cinnamon", "mate", "lxde", "lxqt"]
MOST_REPORT = 40 * 1024 * 1024
MACHINE = ["qemu-system-x86_64", "-nodefaults", "-no-user-config", "-enable-kvm", "-cpu", "host", "-smp", "4", "-m", "3072",
           "-display", "none", "-monitor", "none", "-device", "virtio-vga", "-no-reboot",
           "-sandbox", "on,obsolete=deny,elevateprivileges=deny,spawn=deny,resourcecontrol=deny"]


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


def prepare(work, desktop, deb):
    images = work / "images"
    images.mkdir(parents=True, exist_ok=True)
    base = images / "base.qcow2"
    if not base.exists():
        print("Fetching the official Debian image …")
        download = pathlib.Path(tempfile.mkdtemp(dir=work))
        for name in ["SHA512SUMS", BASE]:
            subprocess.run(["curl", "--silent", "--show-error", "--fail", "--location", "--proto", "=https", "-o", str(download / name), f"{IMAGES}/{name}"], check=True)
        wanted = next(line.split()[0] for line in (download / "SHA512SUMS").read_text().splitlines() if line.endswith(f"  {BASE}"))
        if sha512(download / BASE) != wanted:
            stop("the downloaded image does not match its checksum")
        (download / BASE).rename(base)
        shutil.rmtree(download)
    if deb is None:
        found = sorted(HERE.parents[1].glob("dist/scanner_*_amd64.deb"), key=lambda p: p.stat().st_mtime)
        deb = found[-1] if found else stop("no scanner .deb found: build one with scripts/build-deb.sh or give --deb")
    golden = images / "golden.qcow2"
    golden.unlink(missing_ok=True)
    # the backing file is named relative to the folder, so it also works inside the sandbox
    subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "base.qcow2", str(golden), "30G"], check=True)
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
  - sh /mnt/cidata/prepare.sh {desktop} > /dev/ttyS0 2>&1
power_state:
  mode: poweroff
""")
        disc = seed / "seed.iso"
        iso(disc, "cidata", [("meta-data", seed / "meta-data"), ("user-data", seed / "user-data"), ("scanner.deb", deb.resolve()),
                             ("prepare.sh", HERE / "guest-prepare.sh"), ("detonate.sh", HERE / "guest-detonate.sh"),
                             ("lab-detonate.service", HERE / "lab-detonate.service")])
        console = images / "prepare.log"
        print(f"Preparing a machine ({desktop}); it takes a few minutes, longer with a desktop. Log: {console}")
        # this machine has the network (to install packages); no sample is anywhere near it
        subprocess.run(["timeout", "5400", *MACHINE,
                        "-netdev", "user,id=net", "-device", "virtio-net-pci,netdev=net",
                        "-drive", f"file={golden},if=virtio,format=qcow2", "-drive", f"file={disc},if=virtio,format=raw,readonly=on",
                        "-serial", f"file:{console}"], check=False)
    if "LAB-PREPARED" not in console.read_text(errors="replace"):
        golden.unlink(missing_ok=True)
        stop(f"the preparation failed, see {console}")
    golden.chmod(0o400)
    base.chmod(0o400)
    (images / "desktop").write_text(desktop)
    print("Prepared.")


def sandbox(images, run):
    """bubblewrap: no network, no home folders, only the system's programs (read-only), the
    prepared images (read-only) and this run's own folder."""
    return ["bwrap", "--die-with-parent", "--new-session", "--unshare-all", "--cap-drop", "ALL", "--clearenv",
            "--ro-bind", "/usr", "/usr", "--symlink", "usr/bin", "/bin", "--symlink", "usr/sbin", "/sbin",
            "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib64", "/lib64",
            "--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache",
            "--proc", "/proc", "--dev", "/dev", "--dev-bind", "/dev/kvm", "/dev/kvm", "--tmpfs", "/tmp",
            "--ro-bind", str(images), "/images", "--bind", str(run), "/run-dir", "--chdir", "/run-dir"]


def check_isolation(box):
    """Look from inside the sandbox: it must have no network but loopback, and no home folders."""
    probe = "ls -d /home /root /media /mnt 2>/dev/null; echo ---; tail -n +3 /proc/net/dev | cut -d: -f1 | tr -d ' '"
    out = subprocess.run([*box, "/bin/sh", "-c", probe], capture_output=True, text=True, check=True).stdout
    folders, interfaces = (part.split() for part in out.split("---"))
    if folders or interfaces != ["lo"]:
        stop(f"the sandbox is not closed (sees folders {folders}, network {interfaces}); nothing was run")
    print("Sandbox checked: no home folders, no network except loopback.")


def read_report(path, name="REPORT"):
    """A report the machine sent. Everything here comes from a machine that ran a sample:
    it is only ever read as data, with a limit on its size."""
    if not path.exists() or path.stat().st_size > MOST_REPORT:
        return None
    text = path.read_bytes().replace(b"\r", b"")
    begin, end = f"BEGIN-{name}\n".encode(), f"\nEND-{name}".encode()
    if begin not in text or end not in text:
        return None
    body = text.split(begin, 1)[1].split(end, 1)[0]
    try:
        with gzip.GzipFile(fileobj=__import__("io").BytesIO(base64.b64decode(body))) as f:
            data = f.read(MOST_REPORT + 1)
        return json.loads(data) if len(data) <= MOST_REPORT else None
    except (ValueError, OSError):
        return None


def plain(text):
    """Without control characters that could act on your terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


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
    except ValueError:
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


def series(work, key, count, users, seconds):
    """Fetch samples until `count` of them proved to be 64-bit x86 Linux programs and ran, each
    in fresh machines: one for each of `users` (False: a normal user, True: root). Families
    take turns, so the samples are of as many families as can be found."""
    if not (work / "images" / "golden.qcow2").exists():
        stop("prepare the lab first")
    (work / "results").mkdir(exist_ok=True)
    target = work / "results" / f"series-{time.strftime('%Y%m%d-%H%M%S')}.txt"
    groups = families(key)
    lines, ran, downloads, most = [], 0, 0, count * MOST_TRIES

    def tell():
        text = "\n".join([f"{ran} of {count} wanted samples ran ({downloads} downloaded).", *lines]) + "\n"
        target.write_text(text)
        return text

    def attempt(entry):
        sample_hash, family = entry["sha256_hash"], plain(entry.get("signature") or "unnamed")[:30]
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
                return False
            said.append(f"  as {'root' if as_root else 'a normal user'}: {summarise(outcome)}\n    {outcome['result']}")
        lines.append("\n".join([f"{family}  {sample_hash}", *said]))
        return True

    # in each turn, at most one more sample of each family
    while ran < count and downloads < most and any(groups):
        for group in groups:
            tries = 0
            while group and ran < count and downloads < most and tries < TRIES:
                tries += 1
                downloads += 1
                if attempt(group.pop(0)):
                    ran += 1
                    tell()
                    break
    print(f"\n{tell()}Summary: {target}")


def detonate(work, sample, as_root, seconds, only="any"):
    images = work / "images"
    if not (images / "golden.qcow2").exists():
        stop("prepare the lab first")
    if not sample.is_file():
        stop(f"no such file: {sample}")
    desktop = (images / "desktop").read_text().strip()
    result = work / "results" / time.strftime("%Y%m%d-%H%M%S")
    result.mkdir(parents=True)
    log = b""
    run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
    try:
        options = run / "options"
        options.write_text(f"RUN_AS={'root' if as_root else 'anna'}\nWAIT={seconds}\nDESKTOP={desktop}\nONLY={only}\n")
        # the sample is copied onto a disc image; it is never opened or run on this computer
        iso(run / "sample.iso", "SAMPLE", [("options", options), (f"sample/{sample.name.replace('=', '_')}", sample.resolve())])
        box = sandbox(images, run)
        check_isolation(box)
        subprocess.run([*box, "qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", "/images/golden.qcow2", "/run-dir/disk.qcow2"], check=True)
        print(f"Running {plain(sample.name)} as {'root' if as_root else 'a normal user'} for {seconds} s in a machine without a network …")
        subprocess.run(["timeout", "--kill-after=10", str(seconds + 900), *box, *MACHINE, "-nic", "none",
                        "-drive", "file=/run-dir/disk.qcow2,if=virtio,format=qcow2",
                        "-drive", "file=/run-dir/sample.iso,if=virtio,format=raw,readonly=on",
                        "-serial", "file:/run-dir/console.log", "-serial", "file:/run-dir/report.b64"], check=False)
        report = read_report(run / "report.b64")
        before = read_report(run / "report.b64", "BEFORE")
        if (run / "console.log").exists():
            shutil.copyfile(run / "console.log", result / "console.log")
            log = (result / "console.log").read_bytes()
    finally:
        # the infected disk and the disc with the sample are thrown away
        shutil.rmtree(run, ignore_errors=True)
    files = {h.decode(): kind.decode() for h, kind in re.findall(rb"LAB: file ([0-9a-f]{64}) is ([a-z0-9-]+)", log)}
    # a fetched sample is named after its hash: did that very program start?
    wanted = sample.stem.lower()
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
    commands = parser.add_subparsers(dest="command", required=True)
    save = commands.add_parser("key", help="save your MalwareBazaar Auth-Key, without showing it")
    ready = commands.add_parser("prepare")
    ready.add_argument("--desktop", choices=DESKTOPS, default="none")
    ready.add_argument("--deb", type=pathlib.Path)
    go = commands.add_parser("run")
    go.add_argument("sample", type=pathlib.Path)
    go.add_argument("--as-root", action="store_true")
    go.add_argument("--seconds", type=int, default=180)
    listing = commands.add_parser("samples", help="list recent Linux samples in MalwareBazaar")
    listing.add_argument("--tag", help="only those with this tag, such as mirai")
    listing.add_argument("--limit", type=int, default=20)
    get = commands.add_parser("fetch", help="download one sample from MalwareBazaar, kept locked")
    get.add_argument("sha256")
    many = commands.add_parser("series", help="fetch and run 64-bit x86 Linux samples of different families")
    many.add_argument("--count", type=int, default=5)
    many.add_argument("--users", choices=["both", "normal", "root"], default="both", help="who runs each sample, in a fresh machine each")
    many.add_argument("--seconds", type=int, default=180)
    for command in (save, listing, get, many):
        command.add_argument("--key-file", type=pathlib.Path, default=pathlib.Path.home() / ".config/malwarebazaar.key")
    args = parser.parse_args()
    if args.command == "key":
        return save_key(args.key_file)
    if args.work is None:
        parser.error("--work DIR is needed")
    args.work.mkdir(parents=True, exist_ok=True)
    work = args.work.resolve()
    if args.command == "samples":
        return list_samples(read_key(args.key_file), args.tag, max(1, min(args.limit, 1000)))
    if args.command == "fetch":
        return fetch(work, read_key(args.key_file), args.sha256)
    if sys.platform != "linux" or any(shutil.which(t) is None for t in ["qemu-system-x86_64", "qemu-img", "genisoimage", "bwrap", "curl"]):
        stop("needs qemu-system-x86, qemu-utils, genisoimage, bubblewrap and curl")
    if args.command == "prepare":
        prepare(work, args.desktop, args.deb)
    elif args.command == "series":
        users = {"both": [False, True], "normal": [False], "root": [True]}[args.users]
        series(work, read_key(args.key_file), max(1, min(args.count, 20)), users, args.seconds)
    elif not detonate(work, args.sample, args.as_root, args.seconds)["reported"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
