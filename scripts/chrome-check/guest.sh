#!/bin/sh
# Runs once, as root, inside a throwaway machine: install Google Chrome, play protected video
# from the profile of a normal user and scan the machine. Everything is written to the first
# serial port, the scanner's reports to the second.
set -u
export DEBIAN_FRONTEND=noninteractive LANG=C.UTF-8
say() { echo "CHECK: $*"; }
fail() { say "FAILED: $*"; exit 1; }
profile=/home/anna/.config/google-chrome
module=_platform_specific/linux_x64/libwidevinecdm.so

apt-get update -q || fail "apt update"
apt-get install -y -q xvfb xauth curl /mnt/cidata/scanner.deb || fail "packages"
systemctl disable --now scanner-diff.timer
systemctl stop scanner-diff.service
rm -f /var/lib/scanner/scan-running

scan() { scanner --cli --no-sudo --no-auto-baseline --config /etc/scanner/whitelist.toml --json "$@"; }
scan --output /root/before-report.json --baseline-save /root/before.json
say "scan before Chrome ended with $?"

dpkg-divert --list | sort >/root/diversions-before
curl -fsSL --proto '=https' -o /root/chrome.deb https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb || fail "download of Chrome"
apt-get install -y -q /root/chrome.deb || fail "Chrome"
say "installed: $(google-chrome --version)"
say "diversions the installation added:"
dpkg-divert --list | sort | comm -13 /root/diversions-before - | sed 's/^/CHECK:   /'
say "module that came with Chrome: $(grep -o '"version": *"[^"]*"' /opt/google/chrome/WidevineCdm/manifest.json)"

install -d /srv/check
cp /mnt/cidata/play.html /mnt/cidata/serve.py /srv/check/
setsid -f runuser -u nobody -- python3 -I /srv/check/serve.py /srv/check </dev/null >/dev/ttyS0 2>&1

start_chrome() {
    runuser -u anna -- env HOME=/home/anna setsid -f xvfb-run -a google-chrome --no-first-run --no-default-browser-check \
        --password-store=basic --autoplay-policy=no-user-gesture-required --component-updater=fast-update \
        --enable-logging=stderr http://localhost:8000/play.html </dev/null >>/tmp/chrome.log 2>&1
}
stop_chrome() {
    pkill -u anna -x chrome
    sleep 10
    pkill -9 -u anna -f 'chrome|Xvfb|xvfb-run'
    sleep 3
}
fetched() { ls "$profile"/WidevineCdm/*/$module 2>/dev/null; }

start_chrome
say "waiting for Chrome to fetch the module into the profile"
n=0
while [ $n -lt 36 ] && [ -z "$(fetched)" ]; do sleep 10; n=$((n + 1)); done
sleep 30
if [ -n "$(fetched)" ]; then
    say "Chrome itself fetched the module into the profile after about $((n * 10)) s"
    stop_chrome
else
    say "Chrome fetched no newer module of its own: putting a copy where its updater puts one"
    stop_chrome
    version=$(sed -n 's/.*"version": *"\([0-9.]*\)".*/\1/p' /opt/google/chrome/WidevineCdm/manifest.json)
    runuser -u anna -- mkdir -p "$profile/WidevineCdm"
    runuser -u anna -- cp -r /opt/google/chrome/WidevineCdm "$profile/WidevineCdm/$version"
    printf '{"Path":"%s"}' "$profile/WidevineCdm/$version" | runuser -u anna -- tee "$profile/WidevineCdm/latest-component-updated-widevine-cdm" >/dev/null
fi
say "the profile's module folder:"
find "$profile/WidevineCdm" -maxdepth 4 | sed 's/^/CHECK:   /'
say "its note: $(cat "$profile/WidevineCdm/latest-component-updated-widevine-cdm" 2>/dev/null)"

# started again, Chrome takes the module in the profile from the beginning
start_chrome
sleep 90

say "Chrome's processes that hold the cookies or have a Widevine module in memory:"
for p in /proc/[0-9]*; do
    [ "$(readlink "$p/exe")" = /opt/google/chrome/chrome ] || continue
    kind=$(tr '\0' ' ' <"$p/cmdline" | grep -o -e '--type=[^ ]*' -e '--utility-sub-type=[^ ]*' | tr '\n' ' ')
    loaded=$(grep -o '/[^ ]*libwidevinecdm\.so' "$p/maps" | sort -u | tr '\n' ' ')
    cookies=$(ls -l "$p/fd" 2>/dev/null | grep -c '/Cookies')
    if [ -n "$loaded" ] || [ "$cookies" != 0 ]; then
        say "  pid ${p#/proc/} [${kind:-browser}] cookie files open: $cookies, module: ${loaded:-none}"
    fi
done

scan --output /root/after-report.json --baseline-compare /root/before.json
say "scan with Chrome running ended with $?"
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
say "done"
