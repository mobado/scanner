# Shared by setup-scanlab.sh and as-scanlab.sh (read with ".", never run on its own).
# It needs as_lab: a function that runs a command as the lab's user.

# The form of the list below; a record of an older form is made again by setup-scanlab.sh.
LOGIN_FILES_FORMAT="format 2"

# What the lab's user could use to start something by itself later, or to change what the lab
# downloads, as a list that changes when any of it does: shell and download-tool settings, ssh,
# mail forwarding, the environment of its sessions, autostart and user units, with what is in the
# folders. The list is made with the system's programs; it is compared with the one made at setup,
# which lies in a folder the user cannot write to.
login_files() {
    as_lab sh -c '
        export LC_ALL=C
        cd "$HOME" || exit 1
        echo "$1"
        for p in .bashrc .profile .curlrc .wgetrc .pam_environment .forward .ssh .config/autostart .config/systemd \
            .config/environment.d .local/share/systemd/user; do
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
        done' sh "$LOGIN_FILES_FORMAT"
}
