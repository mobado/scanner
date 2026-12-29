//! Build pins stated in more than one file must agree.

use std::path::Path;

fn read(file: &str) -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join(file)).expect(file)
}

/// What follows `before` on the line that starts with it.
fn value<'a>(text: &'a str, before: &str) -> &'a str {
    text.lines()
        .find_map(|l| l.trim_start().strip_prefix(before))
        .unwrap_or_else(|| panic!("no line {before}"))
        .trim()
        .trim_matches('"')
}

fn is_hash(text: &str) -> bool {
    text.len() == 64 && text.chars().all(|c| c.is_ascii_hexdigit())
}

/// The software source is written in three places: the package, the repository's workflow and the
/// documentation. The scanner's own view of it is tested in `own_source_checks.rs`.
#[test]
fn the_apt_repository_offers_what_the_package_installs() {
    let workflow = read(".github/workflows/apt-repo.yml");
    // the source file the workflow writes next to the repository
    let written: String = workflow
        .lines()
        .skip_while(|l| !l.trim_start().starts_with("cat > scanner.sources <<EOF"))
        .skip(1)
        .take_while(|l| l.trim() != "EOF")
        .map(|l| {
            format!(
                "{}\n",
                l.trim().replace("${GITHUB_REPOSITORY_OWNER}", "mobado").replace("${GITHUB_REPOSITORY#*/}", "scanner")
            )
        })
        .collect();
    assert_eq!(written, read("packaging/deb/scanner.sources"));
    let fingerprint = value(&workflow, "FPR:");
    assert!(fingerprint.len() == 40 && fingerprint.chars().all(|c| c.is_ascii_hexdigit()), "{fingerprint}");
    assert!(read("README.md").replace(' ', "").contains(fingerprint));
    // a signed list that expires, and no step that continues after a failed command
    assert!(workflow.contains("APT::FTPArchive::Release::ValidTime=") && workflow.contains("grep -q '^Valid-Until: '"));
    assert_eq!(workflow.matches("run: |").count(), workflow.matches("set -euo pipefail").count());
    let build = read("scripts/build-deb.sh");
    for part in [
        "packaging/deb/scanner.sources",
        "packaging/deb/scanner-archive-keyring.gpg",
        "DEBIAN/conffiles",
        "DEBIAN/md5sums",
    ] {
        assert!(build.contains(part), "{part}");
    }
}

/// The repository is signed with exactly the key named in the workflow: the primary key, as today,
/// until a signing subkey is named (docs/signing-key.md). gpg would otherwise choose a subkey by
/// itself as soon as the key has one, and computers whose package ships the key without it would
/// stop accepting the repository. Every package the repository holds must accept the signature.
#[test]
fn the_repository_is_signed_with_the_named_key_only() {
    let workflow = read(".github/workflows/apt-repo.yml");
    assert!(workflow.contains("APT_SIGNING_SUBKEY: ${{ vars.APT_SIGNING_SUBKEY }}"));
    assert!(workflow.contains("key=\"$FPR!\""), "today's key, exactly");
    assert!(workflow.contains("key=\"$APT_SIGNING_SUBKEY!\""));
    assert!(workflow.contains("--local-user \"$key\""));
    assert!(!workflow.contains("--local-user \"$FPR\""), "gpg would choose a subkey by itself");
    // a subkey of another key is refused
    assert!(workflow.contains("is not a signing subkey of"));
    // every package in the repository, not only the newest, accepts the signature
    assert!(workflow.contains("for deb in pool/main/*.deb; do"));
    // a key that runs out soon is said in time
    assert!(workflow.contains("::warning::the signing key"));
    // the workflow never takes a secret key out of the runner
    assert!(!workflow.contains("--export-secret"));
    assert!(read("docs/signing-key.md").contains("66F2096FE2230C40254A5A4AAAEFE49F16B8644A"));
}

/// The first nightly scan makes the baseline: what the package enables must be enabled by then, or
/// the next scan reports the scanner's own units as enabled since.
#[test]
fn the_package_switches_its_units_on_before_the_first_scan() {
    let script = read("packaging/deb/postinst");
    let at = |text: &str| script.find(text).unwrap_or_else(|| panic!("no {text}"));
    let first_scan = at("systemctl start --no-block scanner-diff.service");
    for enable in ["systemctl --global enable scanner-notify.path", "systemctl enable scanner-diff.timer"] {
        assert!(at(enable) < first_scan, "{enable}");
    }
}

#[test]
fn the_package_is_built_with_the_rust_that_checks_it_in_a_pinned_image() {
    let builder = read("packaging/builder/Dockerfile");
    let workflow = read(".github/workflows/ci.yml");
    assert_eq!(value(&builder, "ENV RUST_VERSION="), value(&workflow, "RUST_VERSION:"));
    assert!(is_hash(value(&builder, "ENV RUST_SHA256=")));
    // the single image, by digest: Dependabot updates it, and the workflow reads it from here
    let images: Vec<&str> = builder.lines().filter_map(|l| l.strip_prefix("FROM ")).collect();
    assert_eq!(images.len(), 1);
    let digest = images[0].strip_prefix("debian:trixie@sha256:").expect("debian:trixie by digest");
    assert!(is_hash(digest), "{digest}");
    // nothing in the workflow runs in an image named only by a tag
    assert!(!workflow.lines().any(|l| l.trim_start().starts_with("container:")));
    let dependabot = read(".github/dependabot.yml");
    for kind in ["github-actions", "cargo", "docker"] {
        assert!(dependabot.contains(&format!("package-ecosystem: {kind}")), "{kind}");
    }
    assert_eq!(dependabot.matches("default-days: 7").count(), 3);
}

/// The nightly timer comes back as it was when the package was removed: prerm notes it, postinst
/// reads and clears the note, and a package that comes back is not a first installation.
#[test]
fn the_nightly_timer_comes_back_as_it_was() {
    let (prerm, postinst) = (read("packaging/deb/prerm"), read("packaging/deb/postinst"));
    assert!(prerm.contains("is-enabled") && prerm.contains("/var/lib/scanner/timer-state"));
    assert!(postinst.contains("/var/lib/scanner/timer-state") && postinst.contains("rm -f \"$state\""));
    assert!(postinst.contains("systemctl enable scanner-diff.timer"));
    // the first-installation branch is not taken for a package that comes back
    assert!(postinst.contains("[ -z \"${2:-}\" ] && [ -z \"$remembered\" ]"));
}

/// egui's built-in fonts hold Ubuntu-Light, under a licence Debian counts as non-free. The window
/// writes with Debian's DejaVu fonts instead, which the package recommends (as the window's other
/// libraries, so that a server without a screen is not made to install them), and which the CI job
/// that draws the window installs.
#[test]
fn no_built_in_font_is_linked_and_the_dejavu_fonts_are_recommended_and_installed_where_the_window_is_drawn() {
    assert!(!read("Cargo.lock").contains("epaint_default_fonts"), "egui's built-in fonts are back in Cargo.lock");
    let program = std::fs::read(env!("CARGO_BIN_EXE_scanner")).expect("the program");
    assert!(!program.windows(b"Ubuntu-Light".len()).any(|w| w == b"Ubuntu-Light"), "the program holds Ubuntu-Light");
    let deny = read("deny.toml");
    assert!(!deny.contains("Ubuntu-font-1.0"), "deny.toml lets the Ubuntu font licence through");
    assert!(deny.contains("name = \"epaint_default_fonts\""), "deny.toml does not keep the built-in fonts out");
    let recommends = value(&read("scripts/build-deb.sh"), "Recommends:").to_string();
    let depends = value(&read("scripts/build-deb.sh"), "Depends:").to_string();
    for package in ["fonts-dejavu-core", "fonts-dejavu-mono"] {
        assert!(recommends.split(", ").any(|p| p == package), "{package} is not recommended: {recommends}");
        assert!(!depends.contains(package), "{package} is a dependency: {depends}");
    }
    let ci = read(".github/workflows/ci.yml");
    let install = ci
        .lines()
        .skip_while(|l| !l.contains("name: Install window libraries"))
        .nth(1)
        .expect("the step that installs the window's libraries");
    for package in ["fonts-dejavu-core", "fonts-dejavu-mono"] {
        assert!(install.contains(package), "CI draws the window without {package}: {install}");
    }
}

/// The licence list (made by scripts/licences.py, which CI runs with --check) reaches the package
/// as Debian wants it: /usr/share/doc/scanner/copyright, UTF-8, not compressed and no link, in
/// the copyright-format, with the scanner's own licence first and Rust's standard library in it.
#[test]
fn the_licence_list_is_installed_whole_as_the_packages_copyright() {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/deb/copyright");
    assert!(std::fs::symlink_metadata(&path).expect("copyright").file_type().is_file(), "not a plain file");
    let bytes = std::fs::read(&path).expect("copyright");
    let text = String::from_utf8(bytes).expect("UTF-8");
    assert!(text.starts_with("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n"));
    assert!(text.contains("\nFiles: *\nCopyright: 2026 mobado\nLicense: GPL-3.0-only\n"));
    assert!(text.contains("\nFiles: rust-src/library/std/*\n"), "Rust's standard library is not listed");
    assert!(text.contains("\nFiles: cargo-registry/eframe-0.37.0/*\n"), "the window's library is not listed");
    let build = read("scripts/build-deb.sh");
    let line = build.lines().find(|l| l.contains("packaging/deb/copyright")).expect("the copyright is installed");
    assert!(line.starts_with("install -D -m 0644 packaging/deb/copyright"), "{line}");
    assert!(line.trim_end().ends_with("\"$PKG/usr/share/doc/scanner/copyright\""), "{line}");
    assert!(!build.contains("copyright.gz") && !build.contains("ln -s"), "the copyright is compressed or linked");
}

/// lintian checks the package in CI and fails on an error. The one tag accepted is the package's
/// own apt source, written with its reason in the overrides the package installs; CI also checks
/// that without that file the package fails. The upstream changelog has Debian's name.
#[test]
fn the_package_is_checked_by_lintian_with_one_override_for_its_own_apt_source() {
    let overrides = read("packaging/deb/lintian-overrides");
    let tags: Vec<&str> = overrides.lines().filter(|l| !l.starts_with('#') && !l.trim().is_empty()).collect();
    assert_eq!(tags, ["scanner: package-installs-apt-sources [etc/apt/sources.list.d/scanner.sources]"]);
    assert!(overrides.lines().any(|l| l.starts_with('#')), "the override says no reason");
    let build = read("scripts/build-deb.sh");
    assert!(build.contains("packaging/deb/lintian-overrides            \"$PKG/usr/share/lintian/overrides/scanner\""));
    assert!(build.contains("> \"$PKG/usr/share/doc/scanner/changelog.gz\""));
    assert!(!build.contains("usr/share/doc/scanner/CHANGELOG.md"));
    let ci = read(".github/workflows/ci.yml");
    assert!(ci.contains("lintian -EvIL +pedantic --profile debian --fail-on error /dist/*.deb"));
    assert!(ci.contains("rm /tmp/without/usr/share/lintian/overrides/scanner"));
}
