#!/bin/sh
# Runs inside the lab machine, which has no network card: scan, start the sample, wait, scan
# again and send the report out on the second serial port. Then the machine switches off.
exec >/dev/ttyS0 2>&1
echo "LAB: starting"
finish() {
    sync
    systemctl poweroff &
    sleep 60
    echo o >/proc/sysrq-trigger
}
mkdir -p /run/lab
mount -o ro,nosuid,nodev /dev/disk/by-label/SAMPLE /run/lab || finish
. /run/lab/options

# A pretend network that leads nowhere: a program that calls home shows its attempt, and not a
# single packet leaves the machine (there is no network card at all).
ip link add lab0 type dummy
ip addr add 10.77.0.2/24 dev lab0
ip link set lab0 up
ip route add default via 10.77.0.1 dev lab0
ip neigh add 10.77.0.1 lladdr 02:00:00:00:00:01 dev lab0
rm -f /etc/resolv.conf
echo "nameserver 10.77.0.1" >/etc/resolv.conf
echo "LAB: network interfaces:"
ip -o link | cut -d: -f2

# What is this file? "x86-64" is a 64-bit program for Linux on an x86 processor, no other.
part() { od -An -j"$2" -N"$3" -tx1 "$1" | tr -d ' \n'; }
kind() {
    if [ "$(part "$1" 0 4)" != 7f454c46 ]; then
        echo not-elf
        return
    fi
    case "$(part "$1" 18 2)" in
    3e00) ;;
    0300) echo x86 && return ;;
    *) echo another-processor && return ;;
    esac
    case "$(part "$1" 4 1) $(part "$1" 7 1) $(part "$1" 16 2)" in
    "01 "*) echo x86 ;;
    # 2 and 3 are programs, for Linux (0 or 3 says so); others say here which system they are for
    "02 00 0200" | "02 00 0300" | "02 03 0200" | "02 03 0300")
        if grep -qaF /system/bin/linker "$1"; then echo not-linux; else echo x86-64; fi ;;
    "02 00 "* | "02 03 "*) echo not-a-program ;;
    *) echo not-linux ;;
    esac
}
# Is this one to start? A series wants 64-bit x86 programs only; a single run also takes
# scripts and 32-bit programs. What cannot run here is never started.
wanted() {
    case "$(kind "$1")" in
    x86-64) true ;;
    x86 | not-elf) [ "${ONLY:-any}" != x86-64 ] ;;
    *) false ;;
    esac
}

# unpacked where only root looks, to see what there is before anything is done with it
unpacked=/root/lab-unpacked
mkdir -p "$unpacked"
cp /run/lab/sample/* "$unpacked/"
cd "$unpacked" || finish
# sample collections hand out password-protected archives (the usual password: infected)
for archive in ./*.zip ./*.7z; do
    [ -f "$archive" ] || continue
    7z x -y -pinfected "$archive" && rm -f "$archive"
done
cd /
found=0
for file in "$unpacked"/*; do
    [ -f "$file" ] || continue
    echo "LAB: file $(sha256sum "$file" | cut -c1-64) is $(kind "$file")"
    if wanted "$file"; then found=1; fi
done
if [ $found = 0 ]; then
    echo "LAB: nothing to run"
    finish
    exit 0
fi

if [ "$DESKTOP" != none ]; then
    i=0
    while [ $i -lt 60 ] && ! loginctl list-sessions --no-legend | grep -q anna; do sleep 5; i=$((i + 1)); done
    sleep 60
fi

scan() { scanner --cli --no-sudo --no-auto-baseline --deep-pid-scan --config /etc/scanner/whitelist.toml --json "$@"; }
scan --output /root/before-report.json --baseline-save /root/before.json
echo "LAB: scan before the sample ended with $?"

home=$(getent passwd anna | cut -d: -f6)
downloads=$home/Downloads
install -d -o anna -g anna "$downloads"
mv "$unpacked"/* "$downloads/"
cd "$downloads" || finish
chown -R anna:anna "$downloads"
userhome=$(getent passwd "$RUN_AS" | cut -d: -f6)
for file in "$downloads"/*; do
    [ -f "$file" ] && wanted "$file" && chmod +x "$file"
done
touch /root/lab-started
for file in "$downloads"/*; do
    [ -f "$file" ] && wanted "$file" || continue
    echo "LAB: starting $(sha256sum "$file" | cut -c1-64) as $RUN_AS"
    runuser -u "$RUN_AS" -- env "HOME=$userhome" "USER=$RUN_AS" setsid -f "$file" </dev/null >/dev/null 2>>/root/lab-errors
done
sleep "$WAIT"
# what the sample did, for the one who reads the log: also what the scanner may not mention
echo "LAB: what the program complained about:"
head -c 2000 /root/lab-errors | tr -c '[:print:]\n' '?'
echo "LAB: crashes the kernel saw:"
dmesg | grep -E "segfault|traps:|Out of memory" | tail -n 5
echo "LAB: files made or changed since the start:"
find / -xdev -cnewer /root/lab-started \( -type f -o -type l \) ! -path '/var/log/*' ! -path '/var/lib/systemd/*' ! -path /root/lab-errors 2>/dev/null | head -n 60 | tr -c '[:print:]\n' '?'
echo "LAB: processes and sockets after $WAIT s:"
ps -eo user,pid,ppid,cmd --forest | tail -n 40
ss -tunap | head -n 60

scan --output /root/after-report.json --baseline-compare /root/before.json
echo "LAB: scan after the sample ended with $?"
stty -F /dev/ttyS1 raw -echo
send() {
    echo "BEGIN-$1"
    gzip -c "$2" | base64
    echo "END-$1"
}
{
    send BEFORE /root/before-report.json
    send REPORT /root/after-report.json
} >/dev/ttyS1
echo "LAB: done"
finish
