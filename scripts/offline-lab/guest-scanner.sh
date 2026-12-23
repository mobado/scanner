#!/bin/sh
# The scanner layer of a lab machine (images/[desktop-NAME/]golden.qcow2): a thin layer on top of
# the desktop layer, made for every new package, in a machine without a network and in the same
# sandbox as the tests. Run by the desktop layer's lab-layer service from the disc labelled
# LABLAYER: guest-scanner.sh <desktop|none> [hold]
#
# Everything the scanner needs must already be in the desktop layer. If it is not, this says
# LAB-NEEDS-SYSTEM and installs nothing: the desktop layer is made again, never half an install.
set -u
desktop=$1
hold=${2:-}
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
fail() { echo "LAB-FAILED: $1"; exit 1; }
deb=/mnt/layer/scanner.deb

# asked first, without changing anything: the scanner is the only package it would install
if ! plan=$(apt-get install -s "$deb" 2>&1); then
    echo "LAB-NEEDS-SYSTEM: apt cannot install the scanner from what the desktop layer has"
    exit 1
fi
more=$(printf '%s\n' "$plan" | sed -n 's/^Inst \([^ ]*\).*/\1/p' | grep -vx scanner | tr '\n' ' ')
if [ -n "$more" ]; then
    echo "LAB-NEEDS-SYSTEM: the scanner needs $more"
    exit 1
fi
# the machine has no network, and the plan above holds nothing to fetch (apt's --no-download
# would refuse a package given as a file: "Pathname to install is not absolute")
apt-get install -y "$deb" || fail "scanner"
# the lab runs its own scans: no nightly one in the middle of a run
systemctl disable --now scanner-diff.timer
systemctl stop scanner-diff.service
rm -f /var/lib/scanner/scan-running
install -m 0755 /mnt/layer/detonate.sh /usr/local/sbin/lab-detonate
install -m 0644 /mnt/layer/lab-detonate.service /etc/systemd/system/lab-detonate.service
systemctl enable lab-detonate.service || fail "service"
# this layer is added once: the service that added it is not in any machine a sample runs in
systemctl disable lab-layer.service
rm -f /etc/systemd/system/lab-layer.service /usr/local/sbin/lab-layer
# the downloaded updates of the desktop false-alarm test stay in apt's cache
[ "$hold" = hold ] || apt-get clean
sync
echo "LAB-PREPARED"
