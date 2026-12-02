#!/bin/sh
# Called at the end of scripts/build-deb.sh: brings the offline lab up to date in the background.
# It does nothing unless the lab is set up on this computer (setup-scanlab.sh made /opt/scanner-lab
# yours) and nothing runs in a CI service. Never fails the build.
here=$(cd "$(dirname "$0")" && pwd)
app=$(cd "$here/../.." && pwd)
install=${LAB_INSTALL:-/opt/scanner-lab}
[ -z "${CI:-}" ] && [ -z "${GITHUB_ACTIONS:-}" ] || exit 0
[ -d "$install" ] && [ ! -L "$install" ] && [ -O "$install" ] || exit 0
[ -f "$here/as-scanlab.sh" ] || exit 0
mkdir -p "$app/target"
nohup sh "$here/as-scanlab.sh" update >>"$app/target/scanlab-update.log" 2>&1 </dev/null &
exit 0
