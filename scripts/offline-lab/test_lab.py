#!/usr/bin/env python3
"""Tests of the sample listing and fetching in lab.py, against made-up answers: nothing is
asked of any service and no malware is involved.  python3 -I scripts/offline-lab/test_lab.py"""
import contextlib
import importlib.util
import io
import json
import os
import pathlib
import tempfile
import sys
import unittest
import urllib.error

sys.dont_write_bytecode = True  # no compiled files beside the sources
spec =importlib.util.spec_from_file_location("lab", pathlib.Path(__file__).resolve().parent / "lab.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)
HASH = "ab" * 32


class Service:
    """Stands in for the web service and keeps what it was asked."""

    def __init__(self, body=b"", error=None):
        self.body, self.error, self.requests = body, error, []

    def open(self, request, timeout):
        self.requests.append(request)
        if self.error:
            raise urllib.error.HTTPError(request.full_url, self.error, "no", {}, None)
        return io.BytesIO(self.body)


class Fetching(unittest.TestCase):
    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.opener = lab.urllib.request.build_opener
        os.environ.pop("MALWAREBAZAAR_AUTH_KEY", None)

    def tearDown(self):
        lab.urllib.request.build_opener = self.opener
        lab.shutil.rmtree(self.work)

    def service(self, **kwargs):
        service = Service(**kwargs)
        lab.urllib.request.build_opener = lambda *handlers: service
        return service

    def says(self, call, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            call(*args)
        return out.getvalue()

    def test_the_key_comes_from_a_private_file(self):
        key = self.work / "key"
        self.assertRaisesRegex(SystemExit, "needs your own free Auth-Key", lab.read_key, key)
        key.write_text("secret\n")
        key.chmod(0o644)
        self.assertRaisesRegex(SystemExit, "chmod 600", lab.read_key, key)
        key.chmod(0o600)
        self.assertEqual(lab.read_key(key), "secret")

    def test_a_sample_is_saved_locked_and_private(self):
        service = self.service(body=b"PK\x03\x04 made up")
        printed = self.says(lab.fetch, self.work, "secret", HASH.upper())
        saved = self.work / "samples" / f"{HASH}.zip"
        self.assertEqual(saved.read_bytes(), b"PK\x03\x04 made up")
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        self.assertNotIn("secret", printed)
        request = service.requests[0]
        self.assertEqual(request.full_url, lab.BAZAAR)
        self.assertEqual(request.get_header("Auth-key"), "secret")
        self.assertIn(f"sha256_hash={HASH}".encode(), request.data)

    def test_what_is_no_sample_is_not_saved(self):
        self.service(body=json.dumps({"query_status": "file_not_found"}).encode())
        self.assertRaisesRegex(SystemExit, "file_not_found", lab.fetch, self.work, "k", HASH)
        self.assertRaisesRegex(SystemExit, "SHA-256", lab.fetch, self.work, "k", "../../etc/passwd")
        self.service(error=401)
        self.assertRaisesRegex(SystemExit, "refused the Auth-Key", lab.fetch, self.work, "k", HASH)
        self.assertFalse((self.work / "samples" / f"{HASH}.zip").exists())

    def test_only_linux_programs_are_listed_without_control_characters(self):
        rows = [{"sha256_hash": HASH, "file_type": "elf", "signature": "Mirai\x1b[2J", "first_seen": "2026-01-01 00:00:00", "file_size": 7},
                {"sha256_hash": "cd" * 32, "file_type": "exe"}, {"sha256_hash": "rm -rf", "file_type": "elf"}]
        self.service(body=json.dumps({"query_status": "ok", "data": rows}).encode())
        printed = self.says(lab.list_samples, "k", None, 20)
        self.assertEqual(printed.count("\n"), 1)
        self.assertIn("Mirai?[2J", printed)

    def test_a_redirect_is_not_followed(self):
        self.assertIsNone(lab.NoRedirects().redirect_request(None, None, 302, "", {}, "https://example.org/"))


if __name__ == "__main__":
    unittest.main()
