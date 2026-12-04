# Installing, checking and building

Installing from the apt repository or the Releases page, checking what you downloaded, building it yourself and making a release. Back to the [README](../README.md).

## Install on Debian 13 (.deb)

### With apt, so that updates arrive by themselves

The project has its own signed apt repository on its GitHub Pages. Fetch its public key and
source file into an empty folder, and look at the key:

```sh
mkdir scanner-key && cd scanner-key
wget https://mobado.github.io/scanner/scanner-archive-keyring.gpg \
     https://mobado.github.io/scanner/scanner.sources
gpg --show-keys scanner-archive-keyring.gpg
```

Go on only if the fingerprint it shows is this one (spaces make no difference):

```
66F2 096F E223 0C40 254A 5A4A AAEF E49F 16B8 644A
```

```sh
sudo install -m 0644 scanner-archive-keyring.gpg /usr/share/keyrings/
sudo install -m 0644 scanner.sources /etc/apt/sources.list.d/
sudo apt update
sudo apt install scanner
```

`sudo apt upgrade` then brings new versions. The files are also at
[scanner.sources](https://mobado.github.io/scanner/scanner.sources) and
[scanner-archive-keyring.asc](https://mobado.github.io/scanner/scanner-archive-keyring.asc).

* From 0.27.0 the package itself installs both files (the key in `/usr/share/keyrings`, the
  source in `/etc/apt/sources.list.d`), so installing a `.deb` from the Releases page once gives
  updates too, and a new key can arrive as an ordinary update. To take no updates from it, add
  the line `Enabled: no` to `scanner.sources`; upgrades keep it. `apt remove` sets the source
  aside, so that apt does not complain about the missing key.
* The scanner does not report this source as outside Debian, as long as it is exactly this
  address, signed by the unchanged key of the installed package. Any other use of `github.io` is
  reported as before.
* The repository's signed lists of packages are valid for 30 days and are signed again every
  day, so nobody between you and the server can hold your computer on an old version unnoticed.
  If `apt update` says that the `Release` file has expired, the daily run has stopped.
* The repository has two suites; see [Choosing a suite](#choosing-a-suite-stable-or-testing).

#### Choosing a suite: stable or testing

* **stable** (the default): a new version arrives after it has been in testing for 3 days
  without being withdrawn, and only after it has passed the lab test of its administrator
  helper on KDE, GNOME and Xfce ([development.md](development.md#from-testing-to-stable-the-lab-test-of-the-helper)).
  Choose this unless you want to help try new versions.
* **testing**: every new version, as soon as it is released.

The suite is the `Suites:` line of `/etc/apt/sources.list.d/scanner.sources`. To follow
testing, change that line to `Suites: testing` and run `sudo apt update`. The file
[scanner-testing.sources](https://mobado.github.io/scanner/scanner-testing.sources) is the
same file with that line changed. Upgrades of the package keep your choice. To go back, change
the line to `Suites: stable` again; apt then waits until stable has caught up with the version
you have.
* If you added this repository by hand before, with a key in `/etc/apt/keyrings/scanner.gpg`,
  remove that source file and that key first: two entries for one repository that name different
  keys make `apt update` fail.
* The key expires on 29 November 2029; a version with a renewed key has to be out before then.

### From the Releases page

Download `scanner_<version>-1_amd64.deb` from the
[Releases page](https://github.com/mobado/scanner/releases) and install it:

```sh
sudo apt install ./scanner_0.34.0-1_amd64.deb
```

### Check what you downloaded

This program runs as root, so check that the file is the one GitHub built from this source.
From version 0.21.3 each release carries a signed record of the workflow and commit that built
it (needs the GitHub command line tool, `gh`, logged in):

```sh
gh attestation verify scanner_0.34.0-1_amd64.deb --repo mobado/scanner
```

It succeeds only for a file that this repository's workflow built, and with `--format json`
names the commit. `SHA256SUMS` beside it tells a damaged or swapped download, though whoever can
replace the files on the release page can replace it too:

```sh
sha256sum --check --ignore-missing SHA256SUMS
```

#### Rebuild it yourself

From version 0.21.5 the `.deb` is reproducible: the same commit gives the same file, byte for
byte, so you need not trust GitHub or whoever published it. With Docker (about ten minutes):

```sh
git clone https://github.com/mobado/scanner && cd scanner
git checkout v0.34.0                     # the version you downloaded
docker build -t scanner-builder packaging/builder
docker run --rm -v "$PWD:/src" -w /src scanner-builder sh scripts/build-deb.sh
sha256sum dist/*.deb                     # the same as in the release's SHA256SUMS
```

What makes it the same everywhere:

* the build image is Debian 13 pinned by digest, its packages come from
  [snapshot.debian.org](https://snapshot.debian.org/) as they were on the day the image was
  made, and Rust is one exact version checked against its SHA-256
  (`packaging/builder/Dockerfile`);
* every date in the package is the commit's (`SOURCE_DATE_EPOCH`; set it yourself if you build
  without the git history);
* the folders of the building computer are given fixed names (`--remap-path-prefix`), and the
  files in the package have fixed owners, rights, order and compression.

It lasts as long as Debian's snapshot archive, crates.io and Rust's download server keep
serving those files. A `.deb` built outside the image is only the same if the compiler, linker
and libraries are too. `sh scripts/reproducible-test.sh` checks on your own computer that the
folders, umask, language, time zone and number of processors do not change the file.

How the releases are built: every GitHub action is pinned to a commit and the build image to a
digest; Dependabot proposes updates of both and of the Rust dependencies, a week after they
appear. The jobs that run the program's and its dependencies' code may only read; only the last
job may publish, and it builds nothing. Before a release, a second machine builds the `.deb`
again and it must be identical. `cargo deny` checks the dependencies for known vulnerabilities,
unmaintained crates, licences and unknown sources (also every week); `cargo clippy` runs with
every warning an error. A released version's files are not replaced.

You then find **Scanner** in the application menu, `scanner` works in the terminal and
`man scanner` explains the options.
The package creates the whitelist `/etc/scanner/whitelist.toml` (and adds new default entries
to it on upgrades, keeping your changes) and
the nightly timer. On first installation the timer is switched on and runs once right
away: that first scan saves the **baseline of the machine by itself** (`/var/lib/scanner/baseline.json`),
and every later scan compares against it. You do not have to do anything. You are told about
serious findings: see [What the nightly scan found](nightly.md#what-the-nightly-scan-found) (the
notification starts at your next login).

Remove with `sudo apt remove scanner` (`sudo apt purge scanner` also removes baselines and reports).

### Build the .deb yourself

```sh
sh scripts/build-deb.sh          # → dist/scanner_<version>-1_amd64.deb
```

This uses your computer's own compiler; to get the release's exact file, see
[Rebuild it yourself](#rebuild-it-yourself). GitHub builds the package in that image, installs
it on a plain Debian 13, runs the self-test, builds it a second time and puts it on the Releases
page with its checksums – only when a version tag (`v0.11.1` …) is pushed; a push of `main`
alone builds and tests, but publishes nothing. A release is made only when the tests,
clippy, the dependency check and the second build pass. The Rust version is set in
`.github/workflows/ci.yml` (`RUST_VERSION`) and, with its SHA-256, in
`packaging/builder/Dockerfile`; the `cargo-deny` version beside its install step; raise them on
purpose. The signed record needs the repository to be public.

### Releasing a new version

A new version means a new `.deb` on every computer that takes updates. So the version in
`Cargo.toml` is raised only when what the package installs changes: `src/`, `packaging/`,
`scripts/build-deb.sh`, `docs/CHECKS.md` (built into the program), or the dependencies in `Cargo.toml` and `Cargo.lock`. Changes to the
offline lab, the tests, CI or the documentation go to `main` without a new version.
`scripts/check-version-bump.py` checks this against the last version tag; CI runs it, and so
does the publish script, and both fail on a version raised for nothing.

```sh
# 1. raise `version` in Cargo.toml and add a section to CHANGELOG.md
cargo test && cargo clippy --all-targets -- -D warnings
git commit -am "Release 0.12.0" -m "What changed for the user, and why."
sh scripts/publish-to-github.sh        # tags the version, pushes it; CI builds the .deb
```

The tag starts the release; the new version goes into the **testing** suite of the apt
repository at once. It goes into **stable** 3 days later (the repository is rebuilt every day),
but only once `docs/lab-passed/<version>.txt` is on `main`: see
[From testing to stable](development.md#from-testing-to-stable-the-lab-test-of-the-helper).
To move a version that passed the lab test to stable sooner, for example for an urgent fix:

```sh
gh workflow run apt-repo.yml --repo mobado/scanner -f promote=true
```

## Build

```sh
sudo apt install build-essential pkg-config libxkbcommon-dev libgl1-mesa-dev   # for the window
cargo build --release                       # window + CLI: target/release/scanner
scripts/build-static.sh                     # static CLI: target/static/.../scanner
sudo install -m 0755 target/static/x86_64-unknown-linux-gnu/release/scanner /usr/local/sbin/scanner
```
