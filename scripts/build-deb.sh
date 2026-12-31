#!/bin/sh
# Builds a Debian package (.deb) of scanner with Debian's own tool dpkg-deb.
#
#   sh scripts/build-deb.sh
#
# Result: dist/scanner_<version>-1_<arch>.deb
# Install it on any Debian 13 machine with:
#   sudo apt install ./scanner_<version>-1_<arch>.deb
#
# The package contains:
#   /usr/bin/scanner                                   the program (window + CLI)
#   /usr/share/applications/scanner.desktop            menu entry
#   /usr/share/icons/hicolor/scalable/apps/scanner.svg icon
#   /etc/scanner/whitelist.toml                        whitelist (made/updated at install)
#   /usr/lib/systemd/system/scanner-diff.{service,timer} nightly check (enabled on install; saves the baseline itself)
#   /usr/lib/systemd/user/scanner-notify.{service,path,timer} notification about its result (enabled for all users)
#   /usr/share/man/man1/scanner.1.gz                   manual page (man scanner)
#   /etc/apt/sources.list.d/scanner.sources            where apt finds new versions (a settings file)
#   /usr/share/keyrings/scanner-archive-keyring.gpg    the public key those versions are signed with
#   /usr/libexec/scanner/scan-helper-{read,change}     the root helpers the window starts with pkexec
#   /usr/share/polkit-1/actions/org.scanner.helper.policy  who may start them (an administrator's password, each time)
#   /usr/share/doc/scanner/                            README, copyright, changelog, VM test script
#
# The same commit built in the same image (packaging/builder/Dockerfile) gives the same file,
# byte for byte: see "Rebuild it yourself" in docs/install.md. For that, every date in the package is
# the commit's (or SOURCE_DATE_EPOCH, if set), the folders of this computer are not written into
# the program, and nothing depends on the user's umask, language, time zone or processors.
set -eu
cd "$(dirname "$0")/.."
umask 022
export LC_ALL=C TZ=UTC
ROOT="$(pwd -P)"

VERSION="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -n 1)"
ARCH="$(dpkg --print-architecture)"
DEB_VERSION="${VERSION}-1"
NAME="scanner_${DEB_VERSION}_${ARCH}"

# The date of the package. safe.directory: in a container the folder belongs to someone else.
if [ -z "${SOURCE_DATE_EPOCH:-}" ]; then
    SOURCE_DATE_EPOCH="$(git -c safe.directory="$ROOT" log -1 --format=%ct 2>/dev/null || true)"
    if [ -z "$SOURCE_DATE_EPOCH" ]; then
        echo "» No git history and no SOURCE_DATE_EPOCH: dated now, so the file cannot be rebuilt exactly."
        SOURCE_DATE_EPOCH="$(date +%s)"
    elif [ -n "$(git -c safe.directory="$ROOT" status --porcelain 2>/dev/null)" ]; then
        echo "» There are changes that are not committed: this package is not exactly the commit's."
    fi
fi
case "$SOURCE_DATE_EPOCH" in
    *[!0-9]*) echo "SOURCE_DATE_EPOCH must be a number of seconds" >&2; exit 1 ;;
esac
export SOURCE_DATE_EPOCH

echo "» Building scanner $VERSION (release) …"
# From nothing, in a folder of its own: leftovers of another compiler or C library never get in.
TARGET="$ROOT/target/deb"
cargo clean --quiet --target-dir "$TARGET"
# The folders of the sources, the dependencies and the build are written into the program (where
# a panic happened, for one), so they get the same names everywhere. The later of two prefixes
# wins. Separated by the byte 0x1f, so that a space in a path does no harm; flags of the user's
# own (RUSTFLAGS) are not used.
CARGO_DIR="${CARGO_HOME:-$HOME/.cargo}"
REAL_CARGO_DIR="$(cd "$CARGO_DIR" 2>/dev/null && pwd -P || echo "$CARGO_DIR")"
SEP="$(printf '\037')"
FLAGS="--remap-path-prefix=$ROOT=/scanner"
FLAGS="$FLAGS$SEP--remap-path-prefix=$CARGO_DIR=/cargo"
FLAGS="$FLAGS$SEP--remap-path-prefix=$REAL_CARGO_DIR=/cargo"
FLAGS="$FLAGS$SEP--remap-path-prefix=$TARGET=/target"
# The standard library's sources, when rustup's rust-src is installed, are where the panics inside
# it point: they get the name the compiler's own build gives them (/rustc/<commit>), so that a
# package is the same with rust-src and without it.
SYSROOT="$(rustc --print sysroot)"
REAL_SYSROOT="$(cd "$SYSROOT" 2>/dev/null && pwd -P || echo "$SYSROOT")"
RUSTC_COMMIT="$(rustc -vV | sed -n 's/^commit-hash: //p')"
for dir in "$SYSROOT" "$REAL_SYSROOT"; do
    FLAGS="$FLAGS$SEP--remap-path-prefix=$dir/lib/rustlib/src/rust=/rustc/$RUSTC_COMMIT"
done
env -u CARGO_BUILD_TARGET CARGO_ENCODED_RUSTFLAGS="$FLAGS" cargo build --release --locked --target-dir "$TARGET"

# A folder of this computer in the program means another builder gets other bytes: stop. Each is
# looked for with what lies in it (the sources, cargo's copies, the standard library), as a short
# folder alone is part of the program's own text (/src is in /usr/src). The home folder itself
# only where it is no folder the program names on its own (/root).
for dir in "$ROOT/src" "$TARGET/release" "$CARGO_DIR/registry" "$REAL_CARGO_DIR/registry" \
    "$SYSROOT/lib/rustlib" "$REAL_SYSROOT/lib/rustlib" "${HOME:-/}"; do
    case "$dir" in /|/root) continue ;; esac
    if grep -a -F -q -e "$dir/" "$TARGET/release/scanner"; then
        echo "The program holds the folder $dir of this computer: it would not be the same when built elsewhere." >&2
        exit 1
    fi
done

STAGE="$(mktemp -d)"
trap 'rm -rf "$STAGE"' EXIT
PKG="$STAGE/$NAME"

echo "» Putting the files in place …"
install -D -m 0755 "$TARGET/release/scanner"                  "$PKG/usr/bin/scanner"
install -D -m 0644 packaging/deb/scanner.desktop              "$PKG/usr/share/applications/scanner.desktop"
install -D -m 0644 packaging/deb/scanner.svg                  "$PKG/usr/share/icons/hicolor/scalable/apps/scanner.svg"
install -D -m 0644 packaging/deb/scanner.sources              "$PKG/etc/apt/sources.list.d/scanner.sources"
install -D -m 0644 packaging/deb/scanner-archive-keyring.gpg  "$PKG/usr/share/keyrings/scanner-archive-keyring.gpg"
# the root helpers the window starts with pkexec (look; change), and the polkit actions that allow them
install -D -m 0755 packaging/deb/scan-helper-read             "$PKG/usr/libexec/scanner/scan-helper-read"
install -D -m 0755 packaging/deb/scan-helper-change           "$PKG/usr/libexec/scanner/scan-helper-change"
install -D -m 0644 packaging/deb/org.scanner.helper.policy    "$PKG/usr/share/polkit-1/actions/org.scanner.helper.policy"
# The whitelist in /etc is created and kept up to date by postinst (scanner --update-config),
# so it is not shipped as a package file; an example goes with the documentation.
install -D -m 0644 packaging/whitelist.toml                   "$PKG/usr/share/doc/scanner/examples/whitelist.toml"
install -d -m 0755 "$PKG/usr/lib/systemd/system"
sed 's|/usr/local/sbin/scanner|/usr/bin/scanner|' packaging/scanner-diff.service > "$PKG/usr/lib/systemd/system/scanner-diff.service"
chmod 0644 "$PKG/usr/lib/systemd/system/scanner-diff.service"
install -m 0644 packaging/scanner-diff.timer                  "$PKG/usr/lib/systemd/system/scanner-diff.timer"
install -d -m 0755 "$PKG/usr/lib/systemd/user"
for unit in scanner-notify.service scanner-notify.path scanner-notify.timer; do
    sed 's|/usr/local/sbin/scanner|/usr/bin/scanner|' "packaging/$unit" > "$PKG/usr/lib/systemd/user/$unit"
    chmod 0644 "$PKG/usr/lib/systemd/user/$unit"
done
install -d -m 0755 "$PKG/usr/share/man/man1"
gzip -9n -c packaging/deb/scanner.1 > "$PKG/usr/share/man/man1/scanner.1.gz"
chmod 0644 "$PKG/usr/share/man/man1/scanner.1.gz"
install -D -m 0644 README.md                                 "$PKG/usr/share/doc/scanner/README.md"
install -D -m 0644 docs/CHECKS.md                             "$PKG/usr/share/doc/scanner/CHECKS.md"
# the rest of the documentation, which the README links to (docs/<name>.md)
for doc in docs/*.md; do
    [ "$doc" = docs/CHECKS.md ] || install -D -m 0644 "$doc" "$PKG/usr/share/doc/scanner/$doc"
done
# the upstream changelog under the name Debian gives it (policy 12.7), compressed as it says
mkdir -p "$PKG/usr/share/doc/scanner"
gzip -9n < CHANGELOG.md > "$PKG/usr/share/doc/scanner/changelog.gz"
chmod 0644 "$PKG/usr/share/doc/scanner/changelog.gz"
for older in docs/changelog/*.md; do
    install -D -m 0644 "$older" "$PKG/usr/share/doc/scanner/changelog/$(basename "$older")"
done
install -D -m 0644 packaging/deb/copyright                   "$PKG/usr/share/doc/scanner/copyright"
# what lintian is told to accept, and why (the package's own apt source)
install -D -m 0644 packaging/deb/lintian-overrides            "$PKG/usr/share/lintian/overrides/scanner"
install -D -m 0755 scripts/sandbox-vm-test.sh                 "$PKG/usr/share/doc/scanner/examples/sandbox-vm-test.sh"
install -D -m 0644 packaging/alert.example                    "$PKG/usr/share/doc/scanner/examples/alert"
{
    echo "scanner ($DEB_VERSION) unstable; urgency=medium"
    echo
    echo "  * Release $VERSION. See https://github.com/mobado/scanner for details."
    echo
    echo " -- mobado <mobado@users.noreply.github.com>  $(date -u -R -d "@$SOURCE_DATE_EPOCH")"
} | gzip -9n > "$PKG/usr/share/doc/scanner/changelog.Debian.gz"
chmod 0644 "$PKG/usr/share/doc/scanner/changelog.Debian.gz"

echo "» Working out the library dependencies …"
DEPENDS="libc6 (>= 2.36), libgcc-s1 (>= 4.2)"
if command -v dpkg-shlibdeps >/dev/null 2>&1; then
    mkdir -p "$STAGE/src/debian"
    printf 'Source: scanner\n\nPackage: scanner\nArchitecture: any\n' > "$STAGE/src/debian/control"
    FOUND="$(cd "$STAGE/src" && dpkg-shlibdeps -O "$PKG/usr/bin/scanner" 2>/dev/null | sed -n 's/^shlibs:Depends=//p')"
    [ -n "$FOUND" ] && DEPENDS="$FOUND"
fi

mkdir -p "$PKG/DEBIAN"
# counted as dpkg-gencontrol does (each file rounded up to KiB), not as this disk stores it
SIZE="$(find "$PKG" -path "$PKG/DEBIAN" -prune -o -printf '%y %s\n' | awk '$1 == "f" || $1 == "l" { kib += int(($2 + 1023) / 1024); next } { kib += 1 } END { print kib }')"
cat > "$PKG/DEBIAN/control" <<EOF
Package: scanner
Version: $DEB_VERSION
Architecture: $ARCH
Maintainer: mobado <mobado@users.noreply.github.com>
Installed-Size: $SIZE
Depends: $DEPENDS
Recommends: pkexec, polkitd, sudo, debsums, libnotify-bin, fonts-dejavu-core, fonts-dejavu-mono, libgl1, libegl1, libxkbcommon0, libwayland-client0, libwayland-egl1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxrandr2
Suggests: lynis
Section: admin
Priority: optional
Homepage: https://github.com/mobado/scanner
Description: read-only intrusion and backdoor scanner for Debian 13
 Looks for signs of intrusion, backdoors and persistence on Debian 13 "Trixie":
 reverse and bind shells, hidden or disguised processes, programs running from
 /tmp or deleted from disk, new SUID/SGID files, suspicious systemd units, cron
 jobs, SSH keys, sshd and PAM settings. It can also run debsums and lynis.
 Strictly read-only: it never changes the system.
 .
 Comes with a window and a command line (JSON and text reports, baselines) and
 a nightly systemd timer that compares the system against a saved baseline.
EOF
install -m 0755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm "$PKG/DEBIAN/"
# a settings file: your changes to it (such as "Enabled: no") survive upgrades
echo /etc/apt/sources.list.d/scanner.sources > "$PKG/DEBIAN/conffiles"
# the checksum of every file outside /etc, which dpkg --verify, debsums and scanner compare with
( cd "$PKG" && find usr -type f | sort | tr '\n' '\0' | xargs -0 md5sum ) > "$PKG/DEBIAN/md5sums"

# the same rights and dates on everything, whoever builds and whenever
find "$PKG" -type d -exec chmod 0755 {} +
chmod 0644 "$PKG/DEBIAN/control" "$PKG/DEBIAN/conffiles" "$PKG/DEBIAN/md5sums"
find "$PKG" -exec touch --no-dereference --date="@$SOURCE_DATE_EPOCH" {} +

mkdir -p dist
# one thread: xz writes other bytes when it splits the work
dpkg-deb --root-owner-group -Zxz -z6 --threads-max=1 --build "$PKG" "dist/$NAME.deb" >/dev/null
echo "» Done: dist/$NAME.deb"
sha256sum "dist/$NAME.deb"
echo "  Install: sudo apt install ./dist/$NAME.deb"

# bring the offline lab up to date in the background, where it is set up (and never in CI)
sh scripts/offline-lab/after-build.sh || true
