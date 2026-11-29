# The image the .deb is built in, so that whoever builds the same commit gets the same file:
#   * Debian 13, pinned by digest (Dependabot proposes newer ones, .github/dependabot.yml)
#   * its packages from Debian's archive as it was on the day that image was made (the image
#     names the day), so the same compiler, linker and C library are installed whenever this
#     is built
#   * one exact Rust, checked against its SHA-256
#
#   docker build -t scanner-builder packaging/builder
#   docker run --rm -v "$PWD:/src" -w /src scanner-builder sh scripts/build-deb.sh
FROM debian:trixie@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

# Raise together with RUST_VERSION in .github/workflows/ci.yml. The hash is the one in
# https://static.rust-lang.org/dist/rust-<version>-x86_64-unknown-linux-gnu.tar.xz.sha256
ENV RUST_VERSION=1.100.0
ENV RUST_SHA256=98ee6bec240e1cfe944f17e7092412dc5ef6e008484bb668c6936d35a7d15acd

# The image says where its packages can still be had as they were:
#   # http://snapshot.debian.org/archive/debian/<day>
#   URIs: http://deb.debian.org/debian
# Use that line instead of the one below it. apt checks the signatures as always; only the
# "valid until" date of an old list is not. Fails if the image stops saying it.
RUN set -eu; \
    sources=/etc/apt/sources.list.d/debian.sources; \
    sed -i '\|^# http://snapshot\.debian\.org/|{s|^# |URIs: |;n;d}' "$sources"; \
    [ "$(grep -c '^URIs: http://snapshot\.debian\.org/archive/' "$sources")" = "$(grep -c '^URIs:' "$sources")" ]; \
    printf 'Acquire::Check-Valid-Until "false";\nAcquire::Retries "5";\n' > /etc/apt/apt.conf.d/99snapshot; \
    apt-get -o APT::Update::Error-Mode=any update; \
    apt-get install -y --no-install-recommends build-essential ca-certificates curl dpkg-dev git pkg-config xz-utils

RUN set -eu; \
    [ "$(dpkg --print-architecture)" = amd64 ]; \
    curl -fsSL --proto '=https' --retry 5 -o /tmp/rust.tar.xz \
        "https://static.rust-lang.org/dist/rust-$RUST_VERSION-x86_64-unknown-linux-gnu.tar.xz"; \
    echo "$RUST_SHA256  /tmp/rust.tar.xz" | sha256sum --check -; \
    mkdir /tmp/rust; \
    tar -xJf /tmp/rust.tar.xz -C /tmp/rust --strip-components=1; \
    /tmp/rust/install.sh --prefix=/usr/local --components=rustc,cargo,rust-std-x86_64-unknown-linux-gnu; \
    rm -rf /tmp/rust /tmp/rust.tar.xz; \
    rustc --version
