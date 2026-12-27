#!/bin/sh
# Mounts a FUSE file system that never answers, open to root (`allow_other`), and checks that a
# scan of a made-up system holding it finishes without asking it anything. A second one is left
# out of the made-up system's mount table, as one mounted after the scanner read it: the scanner
# must recognise it by its mount id before it asks it anything. A third one is mounted by root and
# answers (scripts/fuse-answer.py): the scanner may look at it, but must open no file in it, and
# must name it once, however many files lead there. Needs no root:
# everything happens in a private user and mount namespace, in a new temporary folder.
#
#   sh scripts/fuse-test.sh target/release/scanner
#
# Needs unprivileged user namespaces, /dev/fuse and the package uidmap.
set -eu
scanner=$(readlink -f "${1:?path of the scanner program}")
here=$(dirname "$(readlink -f "$0")")
[ -c /dev/fuse ] || { echo "skipped: no /dev/fuse"; exit 0; }

if [ "${2:-}" != "--inside" ]; then
    exec unshare --map-root-user --map-auto --mount -- sh "$(readlink -f "$0")" "$scanner" --inside
fi

d=$(mktemp -d)
r="$d/system"
mnt="$r/home/anna/mnt"
late="$r/home/anna/late"
srv="$r/srv/fuse"
server=
cleanup() {
    exec 3>&- 4>&- 5>&- || true
    umount -l "$mnt" 2>/dev/null || true
    umount -l "$late" 2>/dev/null || true
    umount -l "$srv" 2>/dev/null || true
    [ -z "$server" ] || kill "$server" 2>/dev/null || true
    rm -rf -- "$d"
}
trap cleanup EXIT
failed=0
check() { # description, command that must succeed
    what=$1
    shift
    if "$@"; then echo "  [OK  ] $what"; else echo "  [FAIL] $what"; failed=1; fi
}

mkdir -p "$r/etc" "$r/proc/self" "$mnt" "$late" "$srv" "$r/root"
printf 'root:x:0:0:root:/root:/bin/bash\nanna:x:1000:1000::/home/anna:/bin/bash\n' >"$r/etc/passwd"
ln -s /srv/fuse/bashrc "$r/root/.bashrc"
ln -s /srv/fuse/profile "$r/root/.profile"
printf '# comment\nuser_allow_other\n' >"$r/etc/fuse.conf"
ln -s "$mnt/bashrc" "$r/home/anna/.bashrc"
ln -s late/profile "$r/home/anna/.profile"
chmod 755 "$d"
chown -R -h 1000:1000 "$r/home/anna"

# the file system: the kernel's end is open on descriptor 3, and nobody ever reads from it
exec 3<>/dev/fuse
mount -i -t fuse -o fd=3,rootmode=40000,user_id=1000,group_id=1000,allow_other never "$mnt"
exec 4<>/dev/fuse
mount -i -t fuse -o fd=4,rootmode=40000,user_id=1000,group_id=1000,allow_other never "$late"
# root's, which answers
exec 5<>/dev/fuse
python3 -I "$here/fuse-answer.py" 5 "$d/requests" 3>&- 4>&- &
server=$!
mount -i -t fuse -o fd=5,rootmode=40000,user_id=0,group_id=0,allow_other answers "$srv"
# what the kernel would list in the made-up system
printf '90 80 0:99 / /home/anna/mnt rw,nosuid,nodev - fuse never rw,user_id=1000,group_id=1000,allow_other\n91 80 0:98 / /srv/fuse rw - fuse answers rw,user_id=0,group_id=0,allow_other\n' >"$r/proc/self/mountinfo"

asks() { timeout 3 stat "$mnt/x" >/dev/null 2>&1; [ "$?" = 124 ]; }
check "a question to this file system is never answered" asks
check "root's file system answers" sh -c 'timeout 3 cat "$1" | grep -q "echo from fuse"' - "$srv/bashrc"
: >"$d/requests"

"$scanner" --cli --no-sudo --no-auto-baseline --root "$r" --modules persistence,desktop_session,fs_perms,kernel --json >"$d/report.json" 2>"$d/out" 3>&- 4>&- 5>&- &
scan=$!
waited=0
while kill -0 "$scan" 2>/dev/null && [ "$waited" -lt 60 ]; do sleep 1; waited=$((waited + 1)); done
stuck=no
if kill -0 "$scan" 2>/dev/null && grep -qv ' Z ' "/proc/$scan/stat"; then
    stuck=yes
    echo "  --- the scan waits in:"
    # the system call it is in, and the names it was given
    python3 -I -c '
import os, sys
pid = sys.argv[1]
for task in os.listdir(f"/proc/{pid}/task"):
    call = open(f"/proc/{pid}/task/{task}/syscall").read().split()
    wchan = open(f"/proc/{pid}/task/{task}/wchan").read()
    print("   ", task, wchan, call[:5])
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for arg in call[1:5]:
            try:
                mem.seek(int(arg, 16)); text = mem.read(200).split(b"\0")[0]
                if text[:1] in (b"/", b".") or text.isalnum(): print("      ", text)
            except (OSError, ValueError, OverflowError): pass
' "$scan" || true
    kill -9 "$scan" 2>/dev/null || true
fi
wait "$scan" 2>/dev/null || true
check "the scan finishes" [ "$stuck" = no ]
check "... with a report" grep -q '"findings"' "$d/report.json"
check "... noting the file system it left alone" grep -q "/home/anna/mnt is a FUSE file system that user anna mounted" "$d/report.json"
check "... and the one missing from its mount table" grep -q "/home/anna/late is a FUSE file system that user anna mounted" "$d/report.json"
check "user_allow_other is reported" grep -q "KERN-FUSE-ALLOW-OTHER" "$d/report.json"
once() { [ "$(grep -o '/srv/fuse is a FUSE file system that root mounted' "$d/report.json" | wc -l)" = 1 ]; }
check "the file system root mounted is named once" once
check "... as a gap" grep -q "FUSE file system mounted by root whose files were not opened" "$d/report.json"
check "... and no file in it was opened or read" sh -c '! grep -Eqx "14|15" "$1"' - "$d/requests"
[ -s "$d/report.json" ] || { echo "  --- what the scan said:"; tail -n 5 "$d/out"; }

[ "$failed" = 0 ] && echo "All checks passed." || echo "Some checks FAILED."
exit "$failed"
