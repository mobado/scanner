#!/usr/bin/env python3
"""Tests of check-version-bump.py, in throwaway git repositories.
    python3 -I scripts/test_release_checks.py"""
import importlib.util
import pathlib
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
spec = importlib.util.spec_from_file_location("bump", pathlib.Path(__file__).resolve().parent / "check-version-bump.py")
bump = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bump)

CARGO = '[package]\nname = "scanner"\nversion = "{v}"\n\n[dependencies]\nserde = "1"\n'
LOCK = 'version = 4\n\n[[package]]\nname = "scanner"\nversion = "{v}"\n\n[[package]]\nname = "serde"\nversion = "1.0.0"\n'


class VersionBump(unittest.TestCase):
    def setUp(self):
        self.repo = tempfile.mkdtemp()
        self.git("init", "-q")
        self.git("config", "user.email", "t@example.org")
        self.git("config", "user.name", "t")
        self.write("Cargo.toml", CARGO.format(v="1.0.0"))
        self.write("Cargo.lock", LOCK.format(v="1.0.0"))
        self.write("src/main.rs", "fn main() {}\n")
        self.write("scripts/offline-lab/lab.py", "# lab\n")
        self.commit("first")
        self.git("tag", "-a", "v1.0.0", "-m", "1.0.0")

    def tearDown(self):
        subprocess.run(["rm", "-rf", self.repo], check=True)

    def git(self, *words):
        return subprocess.run(["git", "-C", self.repo, *words], capture_output=True, text=True, check=True).stdout

    def write(self, name, text):
        path = pathlib.Path(self.repo, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message):
        self.git("add", "-A")
        self.git("commit", "-q", "-m", message)

    def bump_to(self, version):
        self.write("Cargo.toml", CARGO.format(v=version))
        self.write("Cargo.lock", LOCK.format(v=version))

    def test_a_change_to_the_lab_or_docs_without_a_new_version_passes(self):
        self.write("scripts/offline-lab/lab.py", "# changed\n")
        self.commit("lab")
        self.assertEqual(bump.check(self.repo)[0], 0)

    def test_a_new_version_for_the_lab_or_docs_alone_fails(self):
        self.write("scripts/offline-lab/lab.py", "# changed\n")
        self.write("README.md", "docs\n")
        self.bump_to("1.0.1")
        self.commit("bump")
        status, message = bump.check(self.repo)
        self.assertEqual(status, 1)
        self.assertIn("1.0.0 to 1.0.1", message)

    def test_a_new_version_with_a_change_to_what_is_installed_passes(self):
        for name, text in [("src/main.rs", "fn main() { }\n"), ("packaging/deb/postinst", "#!/bin/sh\n"),
                           ("scripts/build-deb.sh", "#!/bin/sh\n")]:
            with self.subTest(name=name):
                self.setUp()
                self.write(name, text)
                self.bump_to("1.0.1")
                self.commit("change")
                self.assertEqual(bump.check(self.repo)[0], 0)

    def test_a_new_dependency_counts_but_the_version_line_alone_does_not(self):
        self.bump_to("1.0.1")
        self.write("Cargo.lock", LOCK.format(v="1.0.1").replace('version = "1.0.0"', 'version = "1.0.1"'))
        self.commit("serde updated")
        self.assertEqual(bump.check(self.repo)[0], 0)

    def test_the_release_tag_itself_is_not_its_own_previous_release(self):
        self.write("src/main.rs", "fn main() { }\n")
        self.bump_to("1.0.1")
        self.commit("release")
        self.git("tag", "-a", "v1.0.1", "-m", "1.0.1")
        status, message = bump.check(self.repo)
        self.assertEqual(status, 0, message)
        self.assertIn("1.0.0 → 1.0.1", message)


if __name__ == "__main__":
    unittest.main()
