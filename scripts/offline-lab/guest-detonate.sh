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
install -d -o anna -g anna "$downloads" /run/lab-unpacked
cp /run/lab/sample/* "$downloads/"
cd "$downloads" || finish
# sample collections hand out password-protected archives (the usual password: infected)
for archive in ./*.zip ./*.7z; do
    [ -f "$archive" ] || continue
    7z x -y -pinfected "$archive" && rm -f "$archive"
done
chown -R anna:anna "$downloads"
userhome=$(getent passwd "$RUN_AS" | cut -d: -f6)
# Which processor is a program made for? One made for another is not started: it would not
# run, and a shell might try to read it as a script.
kind() {
    if [ "$(head -c 4 "$1" | od -An -tx1 | tr -d ' \n')" != 7f454c46 ]; then
        echo not-elf
        return
    fi
    case "$(od -An -j18 -N2 -tx1 "$1" | tr -d ' \n')" in
    3e00) echo x86-64 ;;
    0300) echo x86 ;;
    *) echo another-processor ;;
    esac
}
for file in "$downloads"/*; do
    [ -f "$file" ] || continue
    hash=$(sha256sum "$file" | cut -c1-64)
    cpu=$(kind "$file")
    echo "LAB: file $hash is $cpu"
    [ "$cpu" = another-processor ] && continue
    chmod +x "$file"
    echo "LAB: starting $hash as $RUN_AS"
    runuser -u "$RUN_AS" -- env "HOME=$userhome" "USER=$RUN_AS" setsid -f "$file" </dev/null >/dev/null 2>&1
done
sleep "$WAIT"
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
