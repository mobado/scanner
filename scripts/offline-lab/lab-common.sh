# Shared by setup-scanlab.sh and as-scanlab.sh (read with ".", never run on its own).
# It needs as_lab: a function that runs a command as the lab's user.

# What the lab's user could use to start something by itself later, as a list that changes when
# any of it does: its shell files and its folders of autostart and user units, with what is in
# them. The list is made by that user's own files and the system's programs; it is compared with
# the one made at setup, which lies in a folder the user cannot write to.
login_files() {
    as_lab sh -c '
        export LC_ALL=C
        cd "$HOME" || exit 1
        for p in .bashrc .profile .config/autostart .config/systemd/user; do
            if [ -L "$p" ]; then
                echo "link $p"
            elif [ -f "$p" ]; then
                sha256sum -- "$p"
            elif [ -d "$p" ]; then
                echo "folder $p"
                find "$p" -type f -exec sha256sum -- {} + | sort -k 2
                find "$p" ! -type f ! -type d -print | sort | sed "s/^/other /"
            else
                echo "absent $p"
            fi
        done'
}
