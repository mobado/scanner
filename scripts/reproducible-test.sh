#!/bin/sh
# Builds the .deb twice and checks that the two files are the same, byte for byte, although
# the second time everything that should not matter is different: the folder of the sources,
# the folder of the dependencies (CARGO_HOME), the umask, language and time zone, and only one
# processor. Needs what scripts/build-deb.sh needs, and has fetched the dependencies once.
#
#   sh scripts/reproducible-test.sh
#
# This shows that the build does not depend on those. That another computer gets the same file
# also needs the same compiler and libraries: packaging/builder/Dockerfile.
set -eu
cd "$(dirname "$0")/.."
ROOT="$(pwd -P)"
WORK="$ROOT/target/reproducible"
CARGO_FROM="${CARGO_HOME:-$HOME/.cargo}"

SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-$(git log -1 --format=%ct)}"
export SOURCE_DATE_EPOCH

rm -rf -- "$WORK"
ONE="$WORK/one"
TWO="$WORK/somewhere else/much deeper/two"
OTHER_CARGO="$WORK/other cargo home"
for copy in "$ONE" "$TWO"; do
    mkdir -p "$copy"
    # the files of the project as they are now, without what is ignored (build output, reports)
    git ls-files -z --cached --others --exclude-standard | xargs -0 cp --parents --target-directory="$copy"
done
# the downloaded dependencies; cargo unpacks them again in the new place
mkdir -p "$OTHER_CARGO/registry"
cp -R "$CARGO_FROM/registry/index" "$CARGO_FROM/registry/cache" "$OTHER_CARGO/registry/"

echo "» First build …"
( umask 022; sh "$ONE/scripts/build-deb.sh" )
echo "» Second build, in other folders …"
( umask 077; cd /; CARGO_HOME="$OTHER_CARGO" CARGO_NET_OFFLINE=true TZ=Pacific/Chatham LANG=sv_SE.UTF-8 \
    taskset -c 0 sh "$TWO/scripts/build-deb.sh" )

first="$(ls "$ONE"/dist/*.deb)"
second="$(ls "$TWO"/dist/*.deb)"
if cmp -s "$first" "$second"; then
    echo "[OK  ] the same file twice: $(sha256sum < "$first" | cut -d ' ' -f 1)"
else
    echo "[FAIL] the two packages differ. Unpacked in $WORK for comparison."
    dpkg-deb --raw-extract "$first" "$WORK/first-unpacked"
    dpkg-deb --raw-extract "$second" "$WORK/second-unpacked"
    diff -r "$WORK/first-unpacked" "$WORK/second-unpacked" || true
    exit 1
fi
# nothing of this computer's folders in the program
dpkg-deb --raw-extract "$first" "$WORK/unpacked"
for folder in "$ROOT" "$CARGO_FROM" "$HOME/"; do
    if grep -r -a -q -F -e "$folder" "$WORK/unpacked"; then
        echo "[FAIL] the package holds the path $folder"
        exit 1
    fi
done
echo "[OK  ] no folder of this computer is written into the package"
rm -rf -- "$WORK"
