#!/usr/bin/env python3
"""Try the scanner against Google Chrome playing protected (Widevine) video, in a throwaway
virtual machine.

  python3 -I check.py --work DIR [--deb scanner_*.deb]

DIR is a work folder of the offline lab (scripts/offline-lab): its Debian image is used, and
fetched by "lab.py prepare". The machine has the network, to download Chrome and the public
test video; no sample belongs anywhere near it. Its disk is deleted afterwards. Chrome fetched
this way is Google's, under Google's terms.
"""
import argparse
import importlib.util
import json
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import time

HERE = pathlib.Path(__file__).resolve().parent
sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("lab", HERE.parent / "offline-lab" / "lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)

USER_DATA = """#cloud-config
users:
  - name: anna
    gecos: Anna
    shell: /bin/bash
    lock_passwd: true
ssh_pwauth: false
runcmd:
  - systemctl mask --now serial-getty@ttyS0.service
  - mkdir -p /mnt/cidata
  - mount -o ro /dev/disk/by-label/cidata /mnt/cidata
  - sh /mnt/cidata/guest.sh > /dev/ttyS0 2>&1
power_state:
  mode: poweroff
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", required=True, type=pathlib.Path)
    parser.add_argument("--deb", type=pathlib.Path)
    args = parser.parse_args()
    work = args.work.resolve()
    base = work / "images" / "base.qcow2"
    if not base.exists():
        lab.stop('no Debian image: run "lab.py --work DIR prepare" first')
    deb = args.deb
    if deb is None:
        built = sorted(HERE.parents[1].glob("dist/scanner_*_amd64.deb"), key=lambda p: p.stat().st_mtime)
        deb = built[-1] if built else lab.stop("no scanner .deb found: build one with scripts/build-deb.sh or give --deb")
    result = work / "chrome-check" / time.strftime("%Y%m%d-%H%M%S")
    result.mkdir(parents=True)
    run = pathlib.Path(tempfile.mkdtemp(prefix="chrome-", dir=work))
    try:
        (run / "meta-data").write_text(f"instance-id: chrome-{int(time.time())}\nlocal-hostname: check\n")
        (run / "user-data").write_text(USER_DATA)
        lab.iso(run / "seed.iso", "cidata", [("meta-data", run / "meta-data"), ("user-data", run / "user-data"), ("scanner.deb", deb.resolve()),
                                             ("guest.sh", HERE / "guest.sh"), ("serve.py", HERE / "serve.py"), ("play.html", HERE / "play.html")])
        subprocess.run(["qemu-img", "create", "-q", "-f", "qcow2", "-F", "qcow2", "-b", str(base), str(run / "disk.qcow2"), "20G"], check=True)
        console = result / "console.log"
        print(f"Running the check; it takes about ten minutes. Log: {console}")
        subprocess.run(["timeout", "--kill-after=10", "2400", *lab.MACHINE, *lab.SCREEN,
                        "-netdev", "user,id=net", "-device", "virtio-net-pci,netdev=net",
                        "-drive", f"file={run / 'disk.qcow2'},if=virtio,format=qcow2",
                        "-drive", f"file={run / 'seed.iso'},if=virtio,format=raw,readonly=on",
                        "-serial", f"file:{console}", "-serial", f"file:{run / 'report.b64'}"], check=False)
        report = lab.read_report(run / "report.b64")
        before = lab.read_report(run / "report.b64", "BEFORE")
    finally:
        shutil.rmtree(run, ignore_errors=True)
    for line in console.read_text(errors="replace").replace("\r", "").splitlines():
        said = re.search(r"CHECK: .*", line)
        if said:
            print(lab.plain(said.group())[:300])
    if report is None or before is None:
        lab.stop(f"the machine sent no readable report, see {console}")
    (result / "report.json").write_text(json.dumps(report, indent=2))
    (result / "before.json").write_text(json.dumps(before, indent=2))
    print("\nFindings about the browser, and everything new at Medium or above:")
    new = lab.fresh(before, report)
    for finding in report.get("findings", []):
        about_browser = finding.get("rule") in ("PROC-BROWSER-MODULE", "PROC-SECRET-ACCESS") or "chrome" in json.dumps(finding).lower()
        worst = finding in new and str(finding.get("severity", "")).lower() in ("critical", "high", "medium")
        if about_browser or worst:
            print(f"  {lab.plain(finding.get('severity')):8} {lab.plain(finding.get('rule')):24} {lab.plain(finding.get('title'))[:130]}")
    print(f"\nReports: {result}")


if __name__ == "__main__":
    main()
