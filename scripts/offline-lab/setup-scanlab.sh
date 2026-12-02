#!/bin/sh
# One-time setup, run by you in your own terminal (sudo asks for your password). Run it again
# after an update of these scripts: it also repairs what it set up.
#
#   * creates the user scanlab if it is missing (no password; its own group and kvm),
#   * makes /opt/scanner-lab yours (0755): the lab's code and the scanner .deb live there, which
#     scanlab can read but not change, and as-scanlab.sh keeps them up to date,
#   * lets your account act as scanlab without a password, so that as-scanlab.sh also works
#     when a program of yours (such as the builder in Craft Anything) runs it,
#   * installs git hooks (post-commit, post-merge, post-checkout) that update the lab in the
#     background after each change; a hook of yours that is there already is left alone,
#   * records scanlab's login files, to see later that nothing was added to them,
#   * gives scanlab a MalwareBazaar key.
#
#   sh scripts/offline-lab/setup-scanlab.sh
#   sh scripts/offline-lab/setup-scanlab.sh remove     takes the permission and our hooks back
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

# The hooks start the update in the background: nothing waits for it, and what it says goes to
# target/scanlab-update.log.
hook_names="post-commit post-merge post-checkout"
hooks_folder() {
    folder=$(git -C "$app" rev-parse --git-path hooks 2>/dev/null) || return 1
    case "$folder" in
    /*) ;;
    *) folder=$app/$folder ;;
    esac
    printf '%s\n' "$folder"
}

if [ "${1:-}" = remove ]; then
    "$SUDO" rm -f "$rule"
    if folder=$(hooks_folder); then
        for hook in $hook_names; do
            if [ -f "$folder/$hook" ] && grep -q '^# scanner-lab$' "$folder/$hook"; then
                rm -f "$folder/$hook"
            fi
        done
    fi
    "$SUDO" -k
    echo "Removed: acting as scanlab asks for your password again, and the git hooks of this setup are gone."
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

if folder=$(hooks_folder); then
    mkdir -p "$folder"
    for hook in $hook_names; do
        if [ -e "$folder/$hook" ] && ! grep -q '^# scanner-lab$' "$folder/$hook"; then
            echo "» The git hook $hook is yours and was left alone: it does not update the lab (sh scripts/offline-lab/as-scanlab.sh update does)"
            continue
        fi
        cat >"$folder/$hook" <<'END'
#!/bin/sh
# scanner-lab
# Keeps the offline lab up to date after a change, in the background (see scripts/offline-lab).
# What it does is written to target/scanlab-update.log. Take it out with setup-scanlab.sh remove.
top=$(git rev-parse --show-toplevel 2>/dev/null) || exit 0
[ -f "$top/scripts/offline-lab/as-scanlab.sh" ] || exit 0
mkdir -p "$top/target"
nohup sh "$top/scripts/offline-lab/as-scanlab.sh" update >>"$top/target/scanlab-update.log" 2>&1 </dev/null &
exit 0
END
        chmod 0755 "$folder/$hook"
    done
    echo "» The lab now updates itself after commits, merges and checkouts (target/scanlab-update.log)"
else
    echo "» This folder is not a git repository: no hooks. Update the lab with: sh scripts/offline-lab/as-scanlab.sh update"
fi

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
