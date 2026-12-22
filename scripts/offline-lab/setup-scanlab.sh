#!/bin/sh
# One-time setup, run by you in your own terminal (sudo asks for your password). Run it again
# after an update of these scripts: it also repairs what it set up.
#
#   * creates the user scanlab if it is missing (no password; its own group and kvm),
#   * makes /opt/scanner-lab yours (0755): the lab's code and the scanner .deb live there, which
#     scanlab can read but not change, and as-scanlab.sh keeps them up to date,
#   * lets your account act as scanlab without a password, so that as-scanlab.sh also works
#     when a program of yours (such as the builder in Craft Anything) runs it,
#   * takes away the git hooks that older versions of this setup installed (marked
#     "# scanner-lab"); it installs none, and a hook of yours is never touched,
#   * records scanlab's login files, to see later that nothing was added to them,
#   * gives scanlab a MalwareBazaar key.
#
#   sh scripts/offline-lab/setup-scanlab.sh
#   sh scripts/offline-lab/setup-scanlab.sh remove     takes the permission back
#
# What the rule allows: every program running as you can then do anything scanlab can, and
# nothing more. scanlab has less than you (no sudo, none of your files), but it holds the lab's
# samples and its copy of the key. The rule gives no way to become root, or to become you.
set -eu
# these are changed by the tests only
SUDO=${SUDO:-sudo}
lab_home=${LAB_HOME:-/home/scanlab}
rules=${SUDOERS_DIR:-/etc/sudoers.d}
install=${LAB_INSTALL:-/opt/scanner-lab}
rule=$rules/scanner-lab
here=$(cd "$(dirname "$0")" && pwd)
app=$(cd "$here/../.." && pwd)

fail() {
    echo "setup-scanlab: $1" >&2
    exit 2
}
[ "$(id -u)" != 0 ] || fail "run this as yourself, not as root: it asks for the password when it needs it"
cd /

as_lab() { "$SUDO" -u scanlab -H "$@"; }
# shellcheck source=lab-common.sh
. "$here/lab-common.sh"

# Older versions of this setup installed these git hooks. A hook runs whatever is in it on every
# commit, merge and checkout, so this setup installs none any more and only takes ours away: a
# hook of ours is the one with a line "# scanner-lab"; any other hook is the owner's and is left.
hook_names="post-commit post-merge post-checkout"
hooks_folder() {
    folder=$(git -C "$app" rev-parse --git-path hooks 2>/dev/null) || return 1
    case "$folder" in
    /*) ;;
    *) folder=$app/$folder ;;
    esac
    printf '%s\n' "$folder"
}

remove_old_hooks() {
    folder=$(hooks_folder) || return 0
    for hook in $hook_names; do
        # a link is never ours: what it points at is left alone
        if [ -f "$folder/$hook" ] && [ ! -L "$folder/$hook" ] && grep -q '^# scanner-lab$' "$folder/$hook"; then
            rm -f "$folder/$hook"
            echo "» Took away the old git hook $hook of this setup"
        fi
    done
}

if [ "${1:-}" = remove ]; then
    "$SUDO" rm -f "$rule"
    remove_old_hooks
    "$SUDO" -k
    echo "Removed: acting as scanlab asks for your password again."
    exit 0
fi
[ $# = 0 ] || fail "the only word it takes is: remove"
user=$(id -un)
group=$(id -gn)
# the name goes into a rule of sudo: nothing but a plain account name
case "$user" in
"" | [!a-z_]* | *[!a-z0-9_-]*) fail "this account's name cannot be written into a rule safely" ;;
scanlab) fail "run this as your own account, not as scanlab" ;;
esac

if [ ! -d "$lab_home" ]; then
    echo "» Creating the user scanlab"
    "$SUDO" adduser --disabled-password --comment "Scanner lab" scanlab
    "$SUDO" adduser scanlab kvm
fi

# the lab's code: yours to write, scanlab's to read. A folder that is there already is taken over.
"$SUDO" install -d -o "$user" -g "$group" -m 0755 "$install"
"$SUDO" chown -R "$user:$group" "$install"
chmod -R go-w "$install"
echo "» $install is yours now"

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

# the copy of the lab that older versions of this setup left in scanlab's home
as_lab rm -rf "$lab_home/lab-code"

remove_old_hooks
echo "» No git hooks: bring the lab up to date with: sh scripts/offline-lab/as-scanlab.sh update"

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
        cp "$here/lab.py" "$install/lab.py"
        chmod 0644 "$install/lab.py"
        as_lab python3 -I "$install/lab.py" key
        ;;
    esac
fi

# What scanlab's login files are now, kept where it cannot write; as-scanlab.sh compares with it.
login_files >"$install/.files.new"
mv -f "$install/.files.new" "$install/scanlab-files.sha256"
echo "» Recorded scanlab's login files"

# forget the password just typed, so that this shows the rule itself works
"$SUDO" -k
"$SUDO" -n -u scanlab true || fail "the rule is in place, but acting as scanlab still asks for a password"
echo "Done. Bring the lab up to date and try one sample with:  sh scripts/offline-lab/as-scanlab.sh"
