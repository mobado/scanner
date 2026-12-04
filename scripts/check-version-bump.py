#!/usr/bin/env python3
"""Fails when the version in Cargo.toml was raised although nothing that gets installed changed
since the last release.  python3 -I scripts/check-version-bump.py [REPOSITORY]

A new version means a new .deb on every computer that takes updates, so it is only for changes
to what the package installs: src/, packaging/, scripts/build-deb.sh, docs/CHECKS.md (built
into the program), and Cargo.toml or
Cargo.lock beyond the version line itself. Changes to the offline lab, the tests, CI or the
documentation go to main without a new version. The last release is the newest v* tag before
the version in Cargo.toml (needs the tags: fetch-depth 0 in CI).
"""
import re
import subprocess
import sys

# docs/CHECKS.md is built into the program: the root helper takes only the rules it lists
INSTALLED = ("src/", "packaging/", "scripts/build-deb.sh", "docs/CHECKS.md")


def git(repository, *words):
    return subprocess.run(["git", "-C", repository, *words], capture_output=True, text=True, check=True).stdout


def package_version(cargo_toml):
    """The version of [package] in a Cargo.toml."""
    section = re.search(r"^\[package\]\n(.*?)(?=^\[|\Z)", cargo_toml, re.S | re.M)
    match = re.search(r'^version = "([^"]+)"', section.group(1) if section else "", re.M)
    return match.group(1) if match else None


def without_own_version(name, text, version):
    """Cargo.toml or Cargo.lock with the scanner's own version taken out, so that a version bump
    alone makes no difference."""
    if name == "Cargo.toml":
        return text.replace(f'version = "{version}"', 'version = "?"', 1)
    return text.replace(f'name = "scanner"\nversion = "{version}"', 'name = "scanner"\nversion = "?"')


def check(repository="."):
    current = package_version(open(f"{repository}/Cargo.toml").read())
    tags = git(repository, "tag", "--list", "v*", "--sort=-v:refname", "--merged", "HEAD").split()
    previous = next((tag for tag in tags if tag != f"v{current}"), None)
    if previous is None:
        return 0, "no earlier release to compare with"
    before = package_version(git(repository, "show", f"{previous}:Cargo.toml"))
    if before == current:
        return 0, f"the version is still {current}: nothing to check"
    changed = git(repository, "diff", "--name-only", previous, "HEAD").split()
    installed = [path for path in changed if path.startswith(INSTALLED)]
    for name, old_version, new_version in [("Cargo.toml", before, current), ("Cargo.lock", before, current)]:
        if name in changed:
            old = without_own_version(name, git(repository, "show", f"{previous}:{name}"), old_version)
            new = without_own_version(name, git(repository, "show", f"HEAD:{name}"), new_version)
            if old != new:
                installed.append(name)
    if installed:
        return 0, f"{before} → {current}: what is installed changed ({', '.join(installed[:5])})"
    return 1, (f"the version was raised from {before} to {current}, but nothing under src/, packaging/, "
               "Cargo.toml, Cargo.lock, docs/CHECKS.md or scripts/build-deb.sh changed since {previous}: a change that is not "
               "installed needs no new version (keep the version, and describe it in the commit only)").format(previous=previous)


if __name__ == "__main__":
    status, message = check(sys.argv[1] if len(sys.argv) > 1 else ".")
    print(("version check: " if status == 0 else "version check FAILED: ") + message)
    sys.exit(status)
