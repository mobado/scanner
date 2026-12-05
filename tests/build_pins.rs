//! What the build pins is stated in more than one file: they must agree.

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
/// description. The scanner's own idea of it is tried in `own_source_checks.rs`.
#[test]
fn the_apt_repository_offers_what_the_package_installs() {
    let workflow = read(".github/workflows/apt-repo.yml");
    // the source file the workflow writes beside the repository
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
    // a signed list that runs out, and no step that goes on after a failed command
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

/// The first nightly scan makes the baseline: what the package switches on has to be on by then,
/// or the next scan reports scanner's own units as switched on since.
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
    // the one image, by digest: Dependabot keeps it, and the workflow reads it from here
    let images: Vec<&str> = builder.lines().filter_map(|l| l.strip_prefix("FROM ")).collect();
    assert_eq!(images.len(), 1);
    let digest = images[0].strip_prefix("debian:trixie@sha256:").expect("debian:trixie by digest");
    assert!(is_hash(digest), "{digest}");
    // nothing in the workflow runs in an image named by a tag alone
    assert!(!workflow.lines().any(|l| l.trim_start().starts_with("container:")));
    let dependabot = read(".github/dependabot.yml");
    for kind in ["github-actions", "cargo", "docker"] {
        assert!(dependabot.contains(&format!("package-ecosystem: {kind}")), "{kind}");
    }
    assert_eq!(dependabot.matches("default-days: 7").count(), 3);
}
