#!/bin/sh
# Does the program hold a folder of the computer that built it? Then another builder gets other
# bytes, and build-deb.sh stops.
#
#   ROOT=… TARGET=… CARGO_DIR=… REAL_CARGO_DIR=… SYSROOT=… REAL_SYSROOT=… HOME=… \
#       sh scripts/builder-folders.sh PROGRAM
#
# Each folder is looked for with what only the build has in it: the sources ($ROOT/src/), the build
# ($TARGET/), cargo's copies (registry/, git/) and the standard library (lib/rustlib/). A folder
# alone is part of the program's own text: /src is in /usr/src, and the scanner names /usr/local/,
# which is the sysroot in CI. The home folder is looked for as it is, but not / or /root, which the
# program names on its own. Exit 1, naming the folder, when one is there; 0 otherwise.
set -eu
program=$1
for dir in "$ROOT/src" "$TARGET" "$CARGO_DIR/registry" "$CARGO_DIR/git" "$REAL_CARGO_DIR/registry" "$REAL_CARGO_DIR/git" \
    "$SYSROOT/lib/rustlib" "$REAL_SYSROOT/lib/rustlib" "${HOME:-/}"; do
    case "$dir" in /|/root|"") continue ;; esac
    if grep -a -F -q -e "$dir/" "$program"; then
        echo "The program holds the folder $dir of this computer: it would not be the same when built elsewhere." >&2
        exit 1
    fi
done
