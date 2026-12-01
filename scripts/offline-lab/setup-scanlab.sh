#!/bin/sh
# One-time setup, run by you in your own terminal (sudo asks for your password):
#
#   * creates the user scanlab if it is missing (no password; its own group and kvm),
#   * lets your account act as scanlab without a password, so that as-scanlab.sh also works
#     when a program of yours (such as the builder in Craft Anything) runs it,
#   * gives scanlab a MalwareBazaar key.
#
#   sh scripts/offline-lab/setup-scanlab.sh
#   sh scripts/offline-lab/setup-scanlab.sh remove     takes the permission back
#
# What this allows: every program running as you can then do anything scanlab can, and nothing
# more. scanlab has less than you (no sudo, none of your files), but it holds the lab's samples
# and its copy of the key. The rule gives no way to become root, or to become you.
set -eu
# these are changed by the tests only
SUDO=${SUDO:-sudo}
lab_home=${LAB_HOME:-/home/scanlab}
rules=${SUDOERS_DIR:-/etc/sudoers.d}
rule=$rules/scanner-lab
here=$(cd "$(dirname "$0")" && pwd)

fail() {
    echo "setup-scanlab: $1" >&2
    exit 2
}
[ "$(id -u)" != 0 ] || fail "run this as yourself, not as root: it asks for the password when it needs it"
cd /
if [ "${1:-}" = remove ]; then
    "$SUDO" rm -f "$rule"
    "$SUDO" -k
    echo "Removed: acting as scanlab asks for your password again."
    exit 0
fi
[ $# = 0 ] || fail "the only word it takes is: remove"
user=$(id -un)
# the name goes into a rule of sudo: nothing but a plain account name
case "$user" in
"" | [!a-z_]* | *[!a-z0-9_-]*) fail "this account's name cannot be written into a rule safely" ;;
scanlab) fail "run this as your own account, not as scanlab" ;;
esac

as_lab() { "$SUDO" -u scanlab -H "$@"; }

if [ ! -d "$lab_home" ]; then
    echo "» Creating the user scanlab"
    "$SUDO" adduser --disabled-password --comment "Scanner lab" scanlab
    "$SUDO" adduser scanlab kvm
fi

new=$(mktemp)
trap 'rm -f "$new"' EXIT
cat >"$new" <<END
# scanner's offline lab: $user may act as the lab's user, scanlab, without a password.
# Take it back with: sh scripts/offline-lab/setup-scanlab.sh remove
$user ALL=(scanlab) NOPASSWD: ALL
END
# a mistake in these files would stop sudo from working: checked before it is put there
"$SUDO" visudo -cf "$new" || fail "the rule did not pass visudo's check; nothing was changed"
"$SUDO" install -m 0440 -o root -g root "$new" "$rule"
echo "» Added $rule: $user may act as scanlab without a password"

if ! as_lab test -s "$lab_home/.config/malwarebazaar.key"; then
    key=$HOME/.config/malwarebazaar.key
    answer=n
    if [ -s "$key" ]; then
        printf 'scanlab has no MalwareBazaar key. Copy yours to it? [y/N] '
        read -r answer || answer=n
    fi
    case "$answer" in
    # read by you, written by scanlab: the key never shows, not on a command line either
    [yYjJ]*) as_lab sh -c 'umask 077; mkdir -p "$HOME/.config" && cat >"$HOME/.config/malwarebazaar.key"' <"$key" ;;
    *)
        as_lab mkdir -p "$lab_home/lab-code"
        as_lab sh -c 'cat >"$1"' sh "$lab_home/lab-code/lab.py" <"$here/lab.py"
        as_lab python3 -I "$lab_home/lab-code/lab.py" key
        ;;
    esac
fi

# forget the password just typed, so that this shows the rule itself works
"$SUDO" -k
"$SUDO" -n -u scanlab true || fail "the rule is in place, but acting as scanlab still asks for a password"
echo "Done. Test one sample with:  sh scripts/offline-lab/as-scanlab.sh"
