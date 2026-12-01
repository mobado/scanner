#!/usr/bin/env python3
"""An offline lab for trying the scanner against a sample in a throwaway virtual machine.

  python3 -I lab.py --work DIR prepare [--desktop xfce] [--deb scanner_*.deb]
  python3 -I lab.py --work DIR run SAMPLE [--as-root] [--seconds 180]

"prepare" builds a clean Debian 13 machine with the scanner. It uses the network and must be
done before any sample is near. "run" starts a copy of that machine with no network card, no
shared folder and no clipboard, hands it the sample on a read-only disc, and reads back the
scanner's report. The virtual machine program itself runs inside a bubblewrap sandbox that
has no network and cannot see your files. Read README.md first: no virtual machine is a
perfect wall.
"""
import argparse
import base64
import gzip
import hashlib
import json
import pathlib
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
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


def read_report(path):
    """The report the machine sent. Everything here comes from a machine that ran a sample:
    it is only ever read as data, with a limit on its size."""
    if not path.exists() or path.stat().st_size > MOST_REPORT:
        return None
    text = path.read_bytes().replace(b"\r", b"")
    if b"BEGIN-REPORT\n" not in text or b"\nEND-REPORT" not in text:
        return None
    body = text.split(b"BEGIN-REPORT\n", 1)[1].split(b"\nEND-REPORT", 1)[0]
    try:
        with gzip.GzipFile(fileobj=__import__("io").BytesIO(base64.b64decode(body))) as f:
            data = f.read(MOST_REPORT + 1)
        return json.loads(data) if len(data) <= MOST_REPORT else None
    except (ValueError, OSError):
        return None


def plain(text):
    """Without control characters that could act on your terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def detonate(work, sample, as_root, seconds):
    images = work / "images"
    if not (images / "golden.qcow2").exists():
        stop("prepare the lab first")
    if not sample.is_file():
        stop(f"no such file: {sample}")
    desktop = (images / "desktop").read_text().strip()
    result = work / "results" / time.strftime("%Y%m%d-%H%M%S")
    result.mkdir(parents=True)
    run = pathlib.Path(tempfile.mkdtemp(prefix="run-", dir=work))
    try:
        options = run / "options"
        options.write_text(f"RUN_AS={'root' if as_root else 'anna'}\nWAIT={seconds}\nDESKTOP={desktop}\n")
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
        if (run / "console.log").exists():
            shutil.copyfile(run / "console.log", result / "console.log")
        if report is None:
            stop(f"the machine sent no readable report, see {result / 'console.log'}")
        (result / "report.json").write_text(json.dumps(report, indent=2))
    finally:
        # the infected disk and the disc with the sample are thrown away
        shutil.rmtree(run, ignore_errors=True)
    print(f"Report: {result / 'report.json'}")
    for finding in report.get("findings", []):
        if finding.get("severity", "").lower() in ("critical", "high", "medium"):
            under = "  (under a Critical finding)" if finding.get("part_of") else ""
            print(f"  {plain(finding.get('severity')):8} {plain(finding.get('rule')):24} {plain(finding.get('title'))[:110]}{under}")


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", required=True, type=pathlib.Path, help="folder for the images and results")
    commands = parser.add_subparsers(dest="command", required=True)
    ready = commands.add_parser("prepare")
    ready.add_argument("--desktop", choices=DESKTOPS, default="none")
    ready.add_argument("--deb", type=pathlib.Path)
    go = commands.add_parser("run")
    go.add_argument("sample", type=pathlib.Path)
    go.add_argument("--as-root", action="store_true")
    go.add_argument("--seconds", type=int, default=180)
    args = parser.parse_args()
    if sys.platform != "linux" or any(shutil.which(t) is None for t in ["qemu-system-x86_64", "qemu-img", "genisoimage", "bwrap", "curl"]):
        stop("needs qemu-system-x86, qemu-utils, genisoimage, bubblewrap and curl")
    args.work.mkdir(parents=True, exist_ok=True)
    work = args.work.resolve()
    if args.command == "prepare":
        prepare(work, args.desktop, args.deb)
    else:
        detonate(work, args.sample, args.as_root, args.seconds)


if __name__ == "__main__":
    main()
