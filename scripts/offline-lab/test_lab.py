#!/usr/bin/env python3
"""Tests of the sample listing, fetching and series in lab.py, against made-up answers: nothing
is asked of any service, no machine is started and no malware is involved.  python3 -I scripts/offline-lab/test_lab.py"""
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
spec = importlib.util.spec_from_file_location("lab", pathlib.Path(__file__).resolve().parent / "lab.py")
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

    def test_the_key_is_saved_privately_without_showing_it(self):
        key = self.work / "config" / "key"
        original = lab.getpass.getpass
        try:
            lab.getpass.getpass = lambda prompt: "  secret \n"
            printed = self.says(lab.save_key, key)
            self.assertNotIn("secret", printed)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            self.assertEqual(lab.read_key(key), "secret")
            lab.getpass.getpass = lambda prompt: ""
            self.assertRaisesRegex(SystemExit, "nothing was saved", lab.save_key, key)
            self.assertEqual(lab.read_key(key), "secret")
        finally:
            lab.getpass.getpass = original

    def test_a_key_typed_on_the_command_line_is_not_shown_again(self):
        original = lab.sys.argv
        try:
            for typed in (["0123456789abcdef"], ["key", "0123456789abcdef"]):
                lab.sys.argv = ["lab.py", *typed]
                out = io.StringIO()
                with contextlib.redirect_stderr(out), self.assertRaises(SystemExit):
                    lab.main()
                self.assertNotIn("0123456789abcdef", out.getvalue())
                self.assertRegex(out.getvalue(), r"lab\.py'? key\n")
        finally:
            lab.sys.argv = original

    def test_each_report_is_read_from_its_own_block(self):
        def block(name, value):
            return f"BEGIN-{name}\r\n".encode() + lab.base64.b64encode(lab.gzip.compress(json.dumps(value).encode())) + f"\r\nEND-{name}\r\n".encode()
        sent = self.work / "report.b64"
        sent.write_bytes(block("BEFORE", {"findings": []}) + block("REPORT", {"findings": [{"rule": "R"}]}))
        self.assertEqual(lab.read_report(sent), {"findings": [{"rule": "R"}]})
        self.assertEqual(lab.read_report(sent, "BEFORE"), {"findings": []})
        self.assertIsNone(lab.read_report(sent, "OTHER"))

    def test_a_series_runs_one_sample_of_each_family_that_runs_here(self):
        def row(digit, family, name):
            return {"sha256_hash": digit * 64, "file_type": "elf", "signature": family, "file_name": name,
                    "first_seen": f"2026-01-0{digit} 00:00:00", "file_size": 7, "tags": ["elf"]}
        # family A: a newer file with nothing said, which turns out to be for another processor
        rows = [row("1", "A", "bot.x86"), row("2", "A", "unknown"), row("3", "ArmOnly", "bot.arm7"), row("4", "B", "x"), row("5", "C", "y.x86_64")]
        asked = []

        def ask(key, fields, most):
            asked.append(fields)
            if fields["query"] == "get_file_type":
                return json.dumps({"query_status": "ok", "data": rows}).encode()
            if fields["query"] == "get_taginfo":
                return json.dumps({"query_status": "tag_not_found"}).encode()
            return b"PK\x03\x04" + fields["sha256_hash"].encode()

        ran = []

        def detonate(work, sample, as_root, seconds):
            digit = sample.stem[0]
            ran.append(digit)
            new = [{"severity": "critical", "rule": "NET-X"}] if digit == "5" else []
            return {"result": work / digit, "reported": True, "new": new,
                    "files": {sample.stem: "another-processor" if digit == "4" else "x86-64"}}

        original = lab.ask, lab.detonate
        lab.ask, lab.detonate = ask, detonate
        try:
            (self.work / "images").mkdir()
            (self.work / "images" / "golden.qcow2").touch()
            printed = self.says(lab.series, self.work, "k", 5, False, 1)
        finally:
            lab.ask, lab.detonate = original
        # those said to be for x86 first; nothing made for ARM is even downloaded
        self.assertEqual(ran, ["5", "1", "4"])
        self.assertIn("2 of 5 wanted samples ran (3 downloaded).", printed)
        self.assertIn("1 critical  (NET-X)", printed)
        self.assertIn("NOTHING new at Medium or above", printed)
        self.assertEqual(len(list((self.work / "results").glob("series-*.txt"))), 1)
        self.assertNotIn("3" * 64, [f.get("sha256_hash") for f in asked])

    def test_only_what_the_sample_changed_counts_as_new(self):
        old = {"rule": "A", "title": "a", "severity": "low"}
        new = {"rule": "B", "title": "b", "severity": "high"}
        self.assertEqual(lab.fresh({"findings": [old]}, {"findings": [old, new]}), [new])

    def test_a_redirect_is_not_followed(self):
        self.assertIsNone(lab.NoRedirects().redirect_request(None, None, 302, "", {}, "https://example.org/"))


if __name__ == "__main__":
    unittest.main()
