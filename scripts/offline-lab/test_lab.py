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

    def series(self, rows, kinds, count, users):
        """A series over these entries, in made-up machines: (digits and users run, printed)."""
        asked, ran = [], []

        def ask(key, fields, most):
            asked.append(fields)
            if fields["query"] == "get_file_type":
                return json.dumps({"query_status": "ok", "data": rows}).encode()
            if fields["query"] == "get_taginfo":
                return json.dumps({"query_status": "tag_not_found"}).encode()
            return b"PK\x03\x04" + fields["sha256_hash"].encode()

        def detonate(work, sample, as_root, seconds, only):
            self.assertEqual(only, "x86-64")
            digit = sample.stem[0]
            ran.append((digit, as_root))
            new = [{"severity": "critical", "rule": "NET-X"}] if as_root else []
            return {"result": work / digit, "reported": True, "new": new, "files": {sample.stem: kinds.get(digit, "x86-64")}}

        original = lab.ask, lab.detonate
        lab.ask, lab.detonate = ask, detonate
        try:
            (self.work / "images").mkdir()
            (self.work / "images" / "golden.qcow2").touch()
            printed = self.says(lab.series, self.work, "k", count, users, 1)
        finally:
            lab.ask, lab.detonate = original
        self.asked = [f.get("sha256_hash") for f in asked]
        return ran, printed

    @staticmethod
    def row(digit, family, name):
        return {"sha256_hash": digit * 64, "file_type": "elf", "signature": family, "file_name": name,
                "first_seen": f"2026-01-0{digit} 00:00:00", "file_size": 7, "tags": ["elf"]}

    def test_a_series_counts_only_64_bit_programs(self):
        row = self.row
        rows = [row("1", "A", "bot.x86_64"), row("2", "A", "unknown"), row("3", "ArmOnly", "bot.arm7"),
                row("4", "B", "x"), row("5", "C", "y.amd64"), row("6", "Old", "z.i686"), row("7", "Short", "q.x86")]
        ran, printed = self.series(rows, {"4": "another-processor", "7": "x86"}, 5, [False, True])
        # those said to be for 64-bit x86 first; one that proves not to be is run once only
        self.assertEqual(ran, [("5", False), ("5", True), ("1", False), ("1", True), ("7", False), ("4", False), ("2", False), ("2", True)])
        self.assertIn("3 of 5 wanted samples ran (5 downloaded).", printed)
        self.assertIn("this file is a 32-bit program", printed)
        self.assertIn("as a normal user: NOTHING new at Medium or above", printed)
        self.assertIn("as root: 1 critical  (NET-X)", printed)
        # what is said to be for ARM or 32-bit is not even downloaded, and what does not count is not kept
        self.assertNotIn("3" * 64, self.asked)
        self.assertNotIn("6" * 64, self.asked)
        self.assertEqual(sorted(p.stem[0] for p in (self.work / "samples").iterdir()), ["1", "2", "5"])
        self.assertEqual(len(list((self.work / "results").glob("series-*.txt"))), 1)

    def test_families_take_turns_until_there_are_enough(self):
        row = self.row
        rows = [row("9", "A", "a.x64"), row("8", "A", "b.x64"), row("7", "A", "c.x64"), row("6", "B", "d.x64")]
        ran, printed = self.series(rows, {}, 3, [False])
        self.assertEqual(ran, [("9", False), ("6", False), ("8", False)])
        self.assertIn("3 of 3 wanted samples ran (3 downloaded).", printed)

    def test_the_machine_tells_what_kind_of_program_a_file_is(self):
        script = (pathlib.Path(lab.__file__).parent / "guest-detonate.sh").read_text()
        functions = script[script.index("part() {"):script.index("# unpacked where only root looks")]

        def header(machine=0x3e, bits=2, system=0, kind=2, rest=b""):
            return b"\x7fELF" + bytes([bits, 1, 1, system]) + bytes(8) + bytes([kind, 0, machine, 0]) + bytes(44) + rest

        cases = [(header(), "x86-64", True), (header(system=3, kind=3), "x86-64", True), (header(machine=3, bits=1), "x86", False),
                 (header(bits=1), "x86", False), (header(machine=0x28, bits=1), "another-processor", False),
                 (header(system=9), "not-linux", False), (header(system=0x61), "not-linux", False),
                 (header(kind=3, rest=b"/system/bin/linker64\0"), "not-linux", False), (header(kind=1), "not-a-program", False),
                 (b"#!/bin/sh\n", "not-elf", False)]
        sample = self.work / "sample"
        for body, kind, in_series in cases:
            sample.write_bytes(body)
            for only, starts in [("x86-64", in_series), ("any", kind in ("x86-64", "x86", "not-elf"))]:
                said = lab.subprocess.run(["sh", "-c", functions + 'kind "$1"; wanted "$1" && echo start || echo leave', "sh", str(sample)],
                                          env={"ONLY": only, "PATH": "/usr/bin:/bin"}, capture_output=True, text=True, check=True).stdout.split()
                self.assertEqual(said, [kind, "start" if starts else "leave"], (body[:20], only))

    def test_only_what_the_sample_changed_counts_as_new(self):
        old = {"rule": "A", "title": "a", "severity": "low"}
        new = {"rule": "B", "title": "b", "severity": "high"}
        self.assertEqual(lab.fresh({"findings": [old]}, {"findings": [old, new]}), [new])

    def test_a_redirect_is_not_followed(self):
        self.assertIsNone(lab.NoRedirects().redirect_request(None, None, 302, "", {}, "https://example.org/"))


if __name__ == "__main__":
    unittest.main()
