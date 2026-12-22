#!/usr/bin/env python3
"""Tests of check-version-bump.py and publish-to-github.sh, in throwaway git repositories.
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


HERE = pathlib.Path(__file__).resolve().parent


class Publish(unittest.TestCase):
    """publish-to-github.sh against a bare repository as GitHub, with a gh that only says yes."""

    def setUp(self):
        self.top = pathlib.Path(tempfile.mkdtemp())
        self.origin = self.top / "origin.git"
        self.run_git(self.top, "init", "-q", "--bare", "-b", "main", str(self.origin))
        self.repo = self.top / "work"
        self.run_git(self.top, "init", "-q", "-b", "main", str(self.repo))
        for key, value in [("user.email", "t@example.org"), ("user.name", "t")]:
            self.run_git(self.repo, "config", key, value)
        self.write("Cargo.toml", CARGO.format(v="1.0.0"))
        self.write("Cargo.lock", LOCK.format(v="1.0.0"))
        self.write("src/main.rs", "fn main() {}\n")
        for name in ["publish-to-github.sh", "check-version-bump.py"]:
            self.write(f"scripts/{name}", (HERE / name).read_text())
        self.commit("first")
        self.run_git(self.repo, "tag", "-a", "v1.0.0", "-m", "1.0.0")
        self.run_git(self.repo, "remote", "add", "origin", str(self.origin))
        self.run_git(self.repo, "push", "-q", "origin", "main", "refs/tags/v1.0.0")
        # the new version, with a change to what is installed
        self.write("Cargo.toml", CARGO.format(v="1.0.1"))
        self.write("Cargo.lock", LOCK.format(v="1.0.1"))
        self.write("src/main.rs", "fn main() { println!(); }\n")
        self.commit("second")
        bin_dir = self.top / "bin"
        bin_dir.mkdir()
        (bin_dir / "gh").write_text("#!/bin/sh\nexit 0\n")
        (bin_dir / "gh").chmod(0o755)
        self.env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "HOME": str(self.top), "GIT_TERMINAL_PROMPT": "0"}

    def tearDown(self):
        subprocess.run(["rm", "-rf", str(self.top)], check=True)

    def run_git(self, where, *words):
        return subprocess.run(["git", "-C", str(where), *words], capture_output=True, text=True, check=True).stdout

    def write(self, name, text, where=None):
        path = pathlib.Path(where or self.repo, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)

    def commit(self, message, where=None):
        self.run_git(where or self.repo, "add", "-A")
        self.run_git(where or self.repo, "commit", "-q", "-m", message)

    def publish(self, answer=""):
        return subprocess.run(["sh", "scripts/publish-to-github.sh"], cwd=self.repo, env=self.env, input=answer,
                              capture_output=True, text=True, timeout=60)

    def tag_here(self, where=None):
        found = subprocess.run(["git", "-C", str(where or self.repo), "rev-parse", "-q", "--verify", "refs/tags/v1.0.1^{commit}"],
                               capture_output=True, text=True)
        return found.stdout.strip() or None

    def head(self, where=None, ref="HEAD"):
        return self.run_git(where or self.repo, "rev-parse", ref).strip()

    def test_it_pushes_main_and_then_tags_what_was_pushed(self):
        done = self.publish()
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertEqual(self.head(self.origin, "main"), self.head())
        self.assertEqual(self.tag_here(self.origin), self.head())

    def test_no_tag_is_made_when_github_refuses_main(self):
        hook = self.origin / "hooks" / "pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        done = self.publish()
        self.assertNotEqual(done.returncode, 0)
        self.assertIsNone(self.tag_here(), "a tag made before the push would be sent on the next run, for code GitHub never got")

    def test_a_tag_of_this_version_on_another_commit_stops_it(self):
        self.run_git(self.repo, "tag", "-a", "v1.0.1", "-m", "1.0.1", "HEAD~1")
        before = self.head(self.origin, "main")
        done = self.publish()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("v1.0.1", done.stdout + done.stderr)
        self.assertEqual(self.head(self.origin, "main"), before, "nothing is pushed")
        self.assertIsNone(self.tag_here(self.origin))

    def test_what_github_has_is_shown_and_merged_only_after_a_yes(self):
        other = self.top / "other"
        self.run_git(self.top, "clone", "-q", str(self.origin), str(other))
        for key, value in [("user.email", "o@example.org"), ("user.name", "o")]:
            self.run_git(other, "config", key, value)
        self.write("README.md", "added on github.com\n", where=other)
        self.commit("Add a README on GitHub", where=other)
        self.run_git(other, "push", "-q", "origin", "main")
        theirs = self.head(other)
        done = self.publish("n\n")
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("Add a README on GitHub", done.stdout)
        self.assertEqual(self.head(self.origin, "main"), theirs, "nothing is pushed without a yes")
        self.assertNotIn("README.md", self.run_git(self.repo, "ls-files"))
        self.assertIsNone(self.tag_here())
        done = self.publish("y\n")
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)
        self.assertIn("README.md", self.run_git(self.repo, "ls-files"))
        self.assertEqual(self.head(self.origin, "main"), self.head())
        self.assertEqual(self.tag_here(self.origin), self.head())


if __name__ == "__main__":
    unittest.main()
