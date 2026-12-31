#!/bin/sh
# The desktop layer of a lab machine (images/[desktop-NAME/]system.qcow2): runs once inside it, as
# root, while it still has the network and before any sample exists: guest-system.sh <desktop|none> [hold]
#
# Debian, the desktop, the tools, the test accounts, the waiting updates and what the scanner
# depends on, but not the scanner: guest-scanner.sh adds that in a thin layer on top, without a
# network, for every new package. This layer is made again only when the Debian image or this
# script changes, or after 14 days.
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
# the fonts the scanner's window writes with (it has none of its own), which the package recommends:
# in the layer before the scanner, so that the helper test sees the window as a person does
apt-get install -y --no-install-recommends fonts-dejavu-core fonts-dejavu-mono || fail "the window's fonts"
# for the false-alarm test: a screen without a monitor, FUSE for AppImages, and the libraries that
# programs people download (Electron, Firefox, Qt) expect to find
apt-get install -y --no-install-recommends xvfb xauth fuse3 libfuse2t64 libgtk-3-0t64 libnss3 libgbm1 libasound2t64 \
    libxss1 libsecret-1-0 libxkbfile1 libxtst6 libegl1 libgl1 libdrm2 libxshmfence1 libfontconfig1 libxcb-cursor0 \
    libxkbcommon-x11-0 libxcb-icccm4 libxcb-image0 libxcb-keysyms1 libxcb-randr0 libxcb-render-util0 libxcb-shape0 \
    libxcb-xinerama0 libxcb-xkb1 libdbus-1-3 libpci3 libopengl0 libglx0 || fail "libraries for the false-alarm test"
# AppImages call "fusermount", which FUSE 3 names fusermount3
[ -e /usr/bin/fusermount ] || ln -s fusermount3 /usr/bin/fusermount
# The timeline of a sample run (guest-detonate.sh, timeline_start): the audit daemon, switched off.
# Only a run of a real sample starts it, with its own settings under /run; the false-alarm,
# nightly, helper and lexer runs never do. Not in the machines of the desktop false-alarm test
# ("hold"), which must stay as a person's desktop is.
if [ "$hold" != hold ]; then
    apt-get install -y --no-install-recommends auditd || fail "the audit daemon"
    systemctl disable --now auditd.service || fail "switching the audit daemon off"
    if [ -e /usr/lib/systemd/system/audit-rules.service ]; then
        systemctl disable audit-rules.service || fail "switching the audit rules off"
    fi
fi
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
# what the scanner depends on and recommends, from its package, so that the scanner layer needs
# nothing from the network; a later scanner that needs more makes this layer again
needs=$(dpkg-deb -f /mnt/cidata/scanner.deb Pre-Depends Depends Recommends | sed 's/^[A-Za-z-]*: //' | paste -sd, -)
if [ -n "$needs" ]; then
    apt-get satisfy -y "$needs" || fail "what the scanner depends on"
fi
systemctl set-default graphical.target
# without a desktop the runs have no screen at all: the boot loader must not ask for one
if [ "$desktop" = none ]; then
    printf 'GRUB_TERMINAL="serial"\nGRUB_GFXPAYLOAD_LINUX="text"\n' >/etc/default/grub.d/99-lab-serial.cfg
    update-grub || fail "boot loader"
fi
# The next start, without a network, adds the scanner layer from a disc labelled LABLAYER
# (guest-scanner.sh), and that removes this service again: no machine a sample runs in has it.
cat >/usr/local/sbin/lab-layer <<'LAYER'
#!/bin/sh
for _ in $(seq 60); do
    [ -e /dev/disk/by-label/LABLAYER ] && break
    sleep 1
done
[ -e /dev/disk/by-label/LABLAYER ] || exit 0
mkdir -p /mnt/layer
mount -o ro /dev/disk/by-label/LABLAYER /mnt/layer || { echo "LAB-FAILED: the layer's disc" >/dev/ttyS0; systemctl poweroff; exit 1; }
# shellcheck disable=SC2046 # the desktop and "hold", as separate words
sh /mnt/layer/scanner.sh $(cat /mnt/layer/options) >/dev/ttyS0 2>&1
sync
systemctl poweroff
LAYER
chmod 0755 /usr/local/sbin/lab-layer
printf '[Unit]\nDescription=Lab: add the scanner layer\nAfter=local-fs.target systemd-udevd.service\n\n[Service]\nType=oneshot\nExecStart=/usr/local/sbin/lab-layer\n\n[Install]\nWantedBy=multi-user.target\n' \
    >/etc/systemd/system/lab-layer.service
systemctl enable lab-layer.service || fail "the layer service"
touch /etc/cloud/cloud-init.disabled
if [ "$hold" = hold ]; then
    # kept in apt's cache for the test's apt-get upgrade, which has no network
    apt-get upgrade -y --download-only || fail "downloading the updates"
    echo "LAB: updates waiting: $(apt-get -s upgrade | grep -c '^Inst ' || true)"
else
    apt-get clean
fi
sync
echo "LAB-SYSTEM-READY"
