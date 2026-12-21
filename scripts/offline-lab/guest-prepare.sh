#!/bin/sh
# Runs once inside the new lab machine, as root, while it still has the network and before any
# sample exists: guest-prepare.sh <desktop|none> [hold]
#
# With "hold" (the desktop false-alarm test) the updates that are waiting are not installed but
# only downloaded, so the test can install them later with apt-get upgrade in a machine without
# a network, as a person's computer installs its updates.
set -u
desktop=$1
hold=${2:-}
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
fail() { echo "LAB-FAILED: $1"; exit 1; }

apt-get update || fail "apt update"
if [ "$hold" != hold ]; then
    apt-get dist-upgrade -y || fail "upgrade"
fi
apt-get purge -y openssh-server
apt-get install -y 7zip netcat-openbsd || fail "tools"
# for the false-alarm test: a screen without a monitor, FUSE for AppImages, and the libraries that
# programs people download (Electron, Firefox, Qt) expect to find
apt-get install -y --no-install-recommends xvfb xauth fuse3 libfuse2t64 libgtk-3-0t64 libnss3 libgbm1 libasound2t64 \
    libxss1 libsecret-1-0 libxkbfile1 libxtst6 libegl1 libgl1 libdrm2 libxshmfence1 libfontconfig1 libxcb-cursor0 \
    libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 \
    libxcb-xinerama0 libxcb-xkb1 libdbus-1-3 libpci3 libopengl0 libglx0 || fail "libraries for the false-alarm test"
# AppImages call "fusermount", which FUSE 3 names fusermount3
[ -e /usr/bin/fusermount ] || ln -s fusermount3 /usr/bin/fusermount
if [ "$desktop" != none ]; then
    apt-get install -y "task-$desktop-desktop" task-desktop || fail "desktop"
    # For the test of the scanner's pkexec helper: anna is an administrator (group sudo, as the
    # first user of a Debian desktop is), bo is not. Their passwords are new for each machine and
    # stay in it, readable by root alone. ydotool types anna's into the desktop's own password
    # dialog, as a person would (it works under X11 and Wayland); the scanner never sees it.
    # xdotool gives the dialog the focus under X11 before the password is typed
    # debsums and jq: a changed kernel module must be Critical through the helper's sandbox (check kernel-module)
    # dbus-monitor (dbus-bin): the text that polkit hands the password dialog (check hide-dialog-text)
    apt-get install -y --no-install-recommends ydotool xdotool pkexec polkitd debsums jq dbus-bin || fail "tools for the helper test"
    usermod -aG sudo anna || fail "anna as administrator"
    id bo >/dev/null 2>&1 || adduser --disabled-password --gecos Bo bo || fail "the user bo"
    for who in anna bo; do
        secret=$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 20)
        printf '%s:%s\n' "$who" "$secret" | chpasswd || fail "password of $who"
        umask 077
        printf '%s' "$secret" >"/root/lab-$who-password"
    done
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
if [ "$hold" = hold ]; then
    # kept in apt's cache for the test's apt-get upgrade, which has no network
    apt-get upgrade -y --download-only || fail "downloading the updates"
    echo "LAB: updates waiting: $(apt-get -s upgrade | grep -c '^Inst ' || true)"
else
    apt-get clean
fi
sync
echo "LAB-PREPARED"
