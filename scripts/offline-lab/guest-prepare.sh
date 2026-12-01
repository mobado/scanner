#!/bin/sh
# Runs once inside the new lab machine, as root, while it still has the network and before any
# sample exists: guest-prepare.sh <desktop|none>
set -u
desktop=$1
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
fail() { echo "LAB-FAILED: $1"; exit 1; }

apt-get update || fail "apt update"
apt-get dist-upgrade -y || fail "upgrade"
apt-get purge -y openssh-server
apt-get install -y 7zip netcat-openbsd || fail "tools"
if [ "$desktop" != none ]; then
    apt-get install -y "task-$desktop-desktop" task-desktop || fail "desktop"
    case "$desktop" in
        gnome)
            sed -i 's/^\[daemon\]/[daemon]\nAutomaticLoginEnable=true\nAutomaticLogin=anna/' /etc/gdm3/daemon.conf ;;
        kde | lxqt)
            session=plasma
            [ "$desktop" = lxqt ] && session=lxqt
            mkdir -p /etc/sddm.conf.d
            printf '[Autologin]\nUser=anna\nSession=%s\n' "$session" >/etc/sddm.conf.d/zz-lab-autologin.conf ;;
        *)
            session=$desktop
            [ "$desktop" = lxde ] && session=LXDE
            mkdir -p /etc/lightdm/lightdm.conf.d
            printf '[Seat:*]\nautologin-user=anna\nautologin-session=%s\n' "$session" >/etc/lightdm/lightdm.conf.d/zz-lab-autologin.conf ;;
    esac
fi
apt-get install -y /mnt/cidata/scanner.deb || fail "scanner"
# the lab runs its own scans: no nightly one in the middle of a run
systemctl disable --now scanner-diff.timer
systemctl stop scanner-diff.service
rm -f /var/lib/scanner/scan-running
install -m 0755 /mnt/cidata/detonate.sh /usr/local/sbin/lab-detonate
install -m 0644 /mnt/cidata/lab-detonate.service /etc/systemd/system/lab-detonate.service
systemctl enable lab-detonate.service || fail "service"
systemctl set-default graphical.target
# without a desktop the runs have no screen at all: the boot loader must not ask for one
if [ "$desktop" = none ]; then
    printf 'GRUB_TERMINAL="serial"\nGRUB_GFXPAYLOAD_LINUX="text"\n' >/etc/default/grub.d/99-lab-serial.cfg
    update-grub || fail "boot loader"
fi
touch /etc/cloud/cloud-init.disabled
apt-get clean
sync
echo "LAB-PREPARED"
