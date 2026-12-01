#!/bin/sh
# Runs the offline lab as its own user, scanlab, on samples not run before, and brings the
# reports back here. It needs no root.
#
#   sh scripts/offline-lab/as-scanlab.sh        one new sample
#   sh scripts/offline-lab/as-scanlab.sh 3      three new samples
#   sh scripts/offline-lab/as-scanlab.sh again SHA256    one fetched before, once more
#
# Run setup-scanlab.sh once first. After it this runs without a password, also when a program of
# yours runs it. Each time it gives scanlab fresh copies of the lab and the newest .deb,
# prepares the test machine when either is new, and leaves out the families and samples run
# before.
set -eu
# these two are changed by the tests only
SUDO=${SUDO:-sudo}
lab_home=${LAB_HOME:-/home/scanlab}
here=$(cd "$(dirname "$0")" && pwd)
app=$(cd "$here/../.." && pwd)
count=${1:-1}

fail() {
    echo "as-scanlab: $1" >&2
    exit 2
}
again=
if [ "$count" = again ]; then
    again=${2:-}
    case "$again" in
    *[!0-9a-f]* | "") fail "after \"again\" give the SHA-256 of a sample run before" ;;
    esac
    [ ${#again} = 64 ] || fail "a SHA-256 is 64 characters"
else
    case "$count" in
    *[!0-9]* | "") fail "give the number of samples, such as 1" ;;
    esac
fi
[ "$(id -u)" != 0 ] || fail "run this as yourself, not as root"
[ -d "$lab_home" ] || fail "there is no user scanlab yet: run setup-scanlab.sh in your terminal"
deb=$(ls -t "$app"/dist/scanner_*_amd64.deb 2>/dev/null | head -n 1)
[ -n "$deb" ] || fail "no .deb in dist/: build one with scripts/build-deb.sh"
deb_name=$(basename "$deb")
# scanlab cannot look into your folders, so nothing is run from one
cd /

as_lab() { "$SUDO" -u scanlab -H "$@"; }
# without a terminal there is nobody to type a password
if [ ! -t 0 ] && ! "$SUDO" -n -u scanlab true 2>/dev/null; then
    fail "acting as scanlab asks for a password: run setup-scanlab.sh once, in your own terminal"
fi

# fresh copies every time, written by scanlab into its own folder
code=$lab_home/lab-code
files="lab.py guest-prepare.sh guest-detonate.sh lab-detonate.service"
as_lab mkdir -p "$code"
for f in $files; do
    as_lab sh -c 'cat >"$1"' sh "$code/$f" <"$here/$f"
done
as_lab sh -c 'cat >"$1"' sh "$code/$deb_name" <"$deb"
lab() { as_lab python3 -I "$code/lab.py" "$@"; }

as_lab test -s "$lab_home/.config/malwarebazaar.key" || fail "scanlab has no MalwareBazaar key: run setup-scanlab.sh in your terminal"

# a test machine made from just these files and this scanner
made=$({
    for f in $files; do sha256sum <"$here/$f"; done
    sha256sum <"$deb"
} | sha256sum | cut -c1-64)
work=$lab_home/lab
if ! as_lab test -f "$work/images/golden.qcow2" || [ "$(as_lab cat "$work/images/made-from" 2>/dev/null)" != "$made" ]; then
    echo "» Preparing the test machine (a few minutes)"
    lab --work "$work" prepare --desktop none --deb "$code/$deb_name"
    as_lab sh -c 'echo "$1" >"$2"' sh "$made" "$work/images/made-from"
fi

status=0
if [ -n "$again" ]; then
    # the same sample once more, as a normal user in a fresh machine
    lab --work "$work" run "$work/samples/$again.zip" || status=$?
else
    # what was run before, here or as you: left out, and its families too
    seen=$(cat "$app"/target/lab/results/series-*.txt "$app"/target/scanlab-results/*/results/series-*.txt 2>/dev/null |
        sed -n 's/^\([^ ].*\)  \([0-9a-f]\{64\}\)$/\1\n\2/p' | sort -u)
    set --
    while IFS= read -r word; do
        if [ -n "$word" ]; then
            set -- "$@" --not "$word"
        fi
    done <<END
$seen
END
    lab --work "$work" series --count "$count" "$@" || status=$?
fi

# the reports, as files of your own; the samples stay where they are
if as_lab test -d "$work/results"; then
    back=$app/target/scanlab-results/$(date +%Y%m%d-%H%M%S)
    mkdir -p "$back"
    as_lab tar -C "$work" -cf - results | tar --no-same-owner -xf - -C "$back"
    echo "» Reports copied to $back"
fi
exit "$status"
