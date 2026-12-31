#!/usr/bin/env python3
"""Tests of lab.py against made-up answers and a made-up computer: nothing is asked of any
service, no machine is started and no malware is involved.  python3 -I scripts/offline-lab/test_lab.py"""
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

    def series(self, rows, kinds, count, users, avoid=()):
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
            printed = self.says(lab.series, self.work, "k", count, users, 1, avoid)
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

    def test_what_was_tried_before_is_not_taken_again(self):
        row = self.row
        rows = [row("9", "Old", "a.x64"), row("8", "Old", "b.x64"), row("7", "Other", "c.x64"), row("6", "Named", "d.x64"), row("5", "New", "e")]
        (self.work / "results").mkdir()
        (self.work / "results" / "series-20260101-000000.txt").write_text(f"1 of 1 wanted samples ran (1 downloaded).\nOld  {'9' * 64}\n  as a normal user: x\n    /r\n")
        ran, _ = self.series(rows, {}, 5, [False], ["NAMED", "7" * 64])
        # the new family first, then another sample of the one seen; nothing named or run before
        self.assertEqual(ran, [("5", False), ("8", False)])
        for digit in "976":
            self.assertNotIn(digit * 64, self.asked)

    def test_a_family_of_32_bit_programs_is_left_out_and_not_fetched_again(self):
        row = self.row
        # like XorDDoS: many samples, none of them for 64-bit x86, though their names do not say so
        rows = [row(d, "Xor", f"s{d}") for d in "98765"] + [row("1", "Good", "a.x64")]
        ran, printed = self.series(rows, {d: "x86" for d in "98765"}, 2, [False])
        tried_xor = [r for r in ran if r[0] in "98765"]
        self.assertEqual(len(tried_xor), lab.WRONG_KIND_LIMIT, ran)
        self.assertIn("Leaving out Xor for this series", printed)
        self.assertIn(("1", False), ran)
        # remembered: a later series fetches neither those samples nor, first, that family
        record = (self.work / "results" / lab.WRONG_KIND_RECORD).read_text()
        self.assertEqual(record.count("  Xor\n"), lab.WRONG_KIND_LIMIT)
        hashes, seen = lab.tried_before(self.work)
        self.assertIn("9" * 64, hashes)
        self.assertIn("xor", seen)

    def test_families_take_turns_until_there_are_enough(self):
        row = self.row
        rows = [row("9", "A", "a.x64"), row("8", "A", "b.x64"), row("7", "A", "c.x64"), row("6", "B", "d.x64")]
        ran, printed = self.series(rows, {}, 3, [False])
        self.assertEqual(ran, [("9", False), ("6", False), ("8", False)])
        self.assertIn("3 of 3 wanted samples ran (3 downloaded).", printed)

    def test_the_helper_test_makes_the_lab_mark_the_window_asks_for_before_it_starts_the_window(self):
        here = pathlib.Path(lab.__file__).parent
        script = (here / "guest-detonate.sh").read_text()
        window = (here.parent.parent / "src" / "gui" / "scan.rs").read_text()
        self.assertIn('pub(super) const LAB_MARK: &str = "/etc/scanner-lab-machine";', window)
        made = script.index("install -o root -g root -m 0644 /dev/null /etc/scanner-lab-machine")
        self.assertLess(made, script.index("--setenv=SCANNER_LAB_REPORT="))
        self.assertLess(made, script.index("SCANNER_LAB_REPORT=/home/bo/"))
        # only in the helper test: the samples never run on a machine with the mark
        self.assertGreater(made, script.index('if [ -n "${HELPER_TEST:-}" ]; then'))

    def test_the_machine_tells_what_kind_of_program_a_file_is(self):
        script = (pathlib.Path(lab.__file__).parent / "guest-detonate.sh").read_text()
        functions = script[script.index("part() {"):script.index("scan() {")]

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


class Closing(unittest.TestCase):
    """What keeps a sample in."""

    def setUp(self):
        self.work = pathlib.Path(tempfile.mkdtemp())
        self.saved = []

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        lab.shutil.rmtree(self.work)

    def pretend(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def quietly(self, call, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            result = call(*args)
        return result, out.getvalue()

    def account(self, uid, groups):
        """Pretend to be an account with this number and these groups; group 27 may rule."""
        self.pretend(lab.os, "geteuid", lambda: uid)
        self.pretend(lab.os, "getgroups", lambda: groups)
        self.pretend(lab.os, "getgrouplist", lambda name, gid: groups)
        rulers = type("Group", (), {"gr_gid": 27})
        self.pretend(lab.grp, "getgrnam", lambda name: rulers if name == "sudo" else {}[name])

    def test_an_account_that_can_become_root_is_refused(self):
        self.account(1000, [1000, 993])
        lab.check_account(False)
        self.account(1000, [1000, 27])
        self.assertRaisesRegex(SystemExit, "group sudo.*--own-account", lab.check_account, False)
        lab.check_account(True)
        self.account(0, [0])
        self.assertRaisesRegex(SystemExit, "never run the lab as root", lab.check_account, True)

    def test_run_and_series_refuse_before_anything_is_touched(self):
        self.account(1000, [1000, 27])
        for command in (["run", "sample.zip"], ["series"]):
            work = self.work / command[0]
            self.pretend(lab.sys, "argv", ["lab.py", "--work", str(work), *command])
            self.assertRaisesRegex(SystemExit, "nothing was run", lab.main)
            self.assertFalse(work.exists())

    def series_users(self, *words):
        asked = []
        self.account(1000, [1000])
        self.pretend(lab, "series", lambda work, key, count, users, seconds, avoid, later=(): asked.append(users))
        self.pretend(lab, "read_key", lambda path: "k")
        self.pretend(lab, "check_host", lambda: None)
        self.pretend(lab.shutil, "which", lambda tool: "/usr/bin/" + tool)
        self.pretend(lab.sys, "argv", ["lab.py", "--work", str(self.work), "series", *words])
        lab.main()
        return asked[0]

    def test_root_in_the_machine_is_something_you_ask_for(self):
        self.assertEqual(self.series_users(), [False])
        self.assertEqual(self.series_users("--users", "both"), [False, True])

    def test_a_newer_kernel_than_the_running_one_is_found(self):
        for name in ["vmlinuz-6.12.9+deb13-amd64", "vmlinuz-6.12.48+deb13-amd64", "vmlinuz-6.99.1+deb13-rt-amd64", "initrd.img-7.0"]:
            (self.work / name).touch()
        self.assertEqual(lab.newer_kernel("6.12.9+deb13-amd64", self.work), "6.12.48+deb13-amd64")
        self.assertIsNone(lab.newer_kernel("6.12.48+deb13-amd64", self.work))
        self.pretend(lab, "newer_kernel", lambda running: "6.12.99+deb13-amd64")
        self.assertRaisesRegex(SystemExit, "restart the computer first", lab.check_host)

    def test_open_processor_flaws_are_named(self):
        for name, state in [("a", "Not affected"), ("b", "Mitigation: PTI"), ("c", "Vulnerable"),
                            ("d", "Mitigation: Clear CPU buffers; SMT vulnerable"), ("e", "Vulnerable: No microcode")]:
            (self.work / name).write_text(state + "\n")
        self.assertEqual([flaw.split(":")[0] for flaw in lab.open_processor_flaws(self.work)], ["c", "d", "e"])

    def test_the_sandbox_is_looked_at_from_inside(self):
        box = lab.sandbox(self.work, self.work)
        for word in ["--unshare-all", "--unshare-user", "--disable-userns"]:
            self.assertIn(word, box)
        self.assertIn("/run/user", lab.PROBE)

        def says(out):
            self.pretend(lab.subprocess, "run", lambda *a, **k: lab.subprocess.CompletedProcess(a, 0, out, ""))

        says("---\nlo\n---\n")
        self.quietly(lab.check_isolation, box)
        for out in ["/run/user\n---\nlo\n---\n", "---\nlo\neth0\n---\n", "---\nlo\n---\ncan-be-made\n",
                    "---\nlo\n---\ncannot-be-checked\n", ""]:
            says(out)
            self.assertRaisesRegex(SystemExit, "not closed", lab.check_isolation, box)

        def old(*a, **k):
            raise lab.subprocess.CalledProcessError(1, a, "", "bwrap: Unknown option --disable-userns")

        self.pretend(lab.subprocess, "run", old)
        self.assertRaisesRegex(SystemExit, "0.8 or later.*Unknown option", lab.check_isolation, box)

    def test_the_machine_has_little_hardware_and_a_run_has_limits(self):
        self.assertIn("q35,vmport=off,usb=off", lab.MACHINE)
        self.assertNotIn("virtio-vga", lab.MACHINE)
        self.assertEqual(lab.screen("none"), [])
        self.assertEqual(lab.screen("kde"), ["-device", "bochs-display"])
        (self.work / "images").mkdir()
        (self.work / "images" / "golden.qcow2").touch()
        (self.work / "images" / "desktop").write_text("none")
        sample = self.work / "x.zip"
        sample.touch()
        ran = []

        def run(command, **kwargs):
            ran.append(command)
            if command[0] == "prlimit":
                folder = pathlib.Path(command[command.index("/run-dir") - 1])
                (folder / "console.log").write_bytes(b"LAB: starting\r\n\x1b]52;c;ZXZpbA==\x07end\n")

        self.pretend(lab.subprocess, "run", run)
        for name in ["check_host", "iso"]:
            self.pretend(lab, name, lambda *args: None)
        self.pretend(lab, "check_isolation", lambda box: None)
        outcome, _ = self.quietly(lab.detonate, self.work, sample, False, 1)
        machine = ran[-1]
        self.assertEqual(machine[:3], ["prlimit", f"--fsize={12 * 1024 ** 3}", "--"])
        self.assertEqual(machine[machine.index("-nic") + 1], "none")
        self.assertNotIn("bochs-display", machine)
        saved = (outcome["result"] / "console.log").read_text()
        self.assertNotIn("\x1b", saved)
        self.assertNotIn("\x07", saved)
        self.assertIn("LAB: starting\n", saved)

    def detonate_with_timeline(self, timeline, audit=True):
        """detonate() with a machine that writes `timeline` (bytes, or None for no file) on its
        third serial port: (the outcome, the machine's command, the options on the sample disc)."""
        images = self.work / "images"
        images.mkdir(exist_ok=True)
        (images / "golden.qcow2").touch()
        (images / "desktop").write_text("none")
        sample = self.work / "x.zip"
        sample.touch()
        ran, options = [], []

        def run(command, **kwargs):
            ran.append(command)
            if command[0] == "prlimit":
                folder = pathlib.Path(command[command.index("/run-dir") - 1])
                (folder / "console.log").write_bytes(b"LAB: starting\n")
                if timeline is not None:
                    (folder / "timeline.log").write_bytes(timeline)

        def iso(path, label, files):
            options.append(dict(files)["options"].read_text())

        self.pretend(lab.subprocess, "run", run)
        self.pretend(lab, "iso", iso)
        self.pretend(lab, "check_host", lambda *args: None)
        self.pretend(lab, "check_isolation", lambda box: None)
        self.runs = getattr(self, "runs", 0) + 1
        self.pretend(lab, "next_result_folder", lambda work: work / "results" / f"run-{self.runs}")
        outcome, _ = self.quietly(lambda: lab.detonate(self.work, sample, False, 1, audit=audit))
        return outcome, ran[-1], options[-1]

    def test_the_timeline_comes_out_on_a_third_serial_port_and_is_kept_like_the_console_log(self):
        outcome, machine, options = self.detonate_with_timeline(b"LAB-TIMELINE start 1.5\r\n\x1b]52;c;ZXZpbA==\x07type=USER x\n")
        self.assertEqual(machine[machine.index("-nic") + 1], "none")
        self.assertEqual([machine[i + 1] for i, word in enumerate(machine) if word == "-serial"],
                         ["file:/run-dir/console.log", "file:/run-dir/report.b64", "file:/run-dir/timeline.log"])
        self.assertNotIn("AUDIT=", options)
        saved = (outcome["result"] / "timeline.log").read_text()
        self.assertNotIn("\x1b", saved)
        self.assertNotIn("\x07", saved)
        self.assertTrue(saved.startswith("LAB-TIMELINE start 1.5\n"))

    def test_a_timeline_that_is_too_big_empty_broken_or_missing_does_not_stop_the_run(self):
        big = b"LAB-TIMELINE start 1.5\n" + b"type=SYSCALL x\n" * (lab.MOST_TIMELINE // 10)
        outcome, _, _ = self.detonate_with_timeline(big)
        saved = (outcome["result"] / "timeline.log").read_bytes()
        self.assertLess(len(saved), lab.MOST_TIMELINE + 200)
        self.assertIn(b"[... the middle of a very long log is left out ...]", saved)
        for data in [b"", b"\xff\xfe\x00broken\x00\n"]:
            outcome, _, _ = self.detonate_with_timeline(data)
            self.assertTrue((outcome["result"] / "console.log").exists())
            self.assertNotIn("\x00", (outcome["result"] / "timeline.log").read_text())
        outcome, _, _ = self.detonate_with_timeline(None)
        self.assertFalse((outcome["result"] / "timeline.log").exists())
        self.assertTrue((outcome["result"] / "console.log").exists())

    def test_a_run_without_the_timeline_says_so_in_its_options(self):
        _, machine, options = self.detonate_with_timeline(None, audit=False)
        self.assertIn("AUDIT=no\n", options)
        self.assertEqual(machine[machine.index("-nic") + 1], "none")

    def test_the_timeline_test_runs_the_labs_own_program_with_and_without_the_timeline(self):
        calls = []

        def detonate(work, sample, as_root, seconds, audit=True, **kwargs):
            calls.append((sample.read_bytes(), as_root, seconds, audit))
            return {"reported": True}

        self.pretend(lab, "detonate", detonate)
        self.quietly(lab.timeline_test, self.work, 30)
        self.assertEqual(calls, [(lab.TIMELINE_PROGRAM, False, 30, True), (lab.TIMELINE_PROGRAM, False, 30, False)])
        self.assertFalse((self.work / "timeline-test.sh").exists())
        # a shell, a connection attempt that leads nowhere, and exit 3: nothing else
        self.assertTrue(lab.TIMELINE_PROGRAM.startswith(b"#!/bin/sh\n"))
        self.assertIn(b"nc -z -w 2 10.77.0.1 9", lab.TIMELINE_PROGRAM)
        self.assertTrue(lab.TIMELINE_PROGRAM.endswith(b"exit 3\n"))

    def test_the_nightly_test_runs_both_versions_without_a_network_on_the_checked_machine(self):
        images = self.work / "images"
        images.mkdir()
        for name in ["base.qcow2", "system.qcow2", "golden.qcow2"]:
            (images / name).write_bytes(name.encode())
            (images / name).chmod(0o444)
        record = self.work / "images.sha256"
        record.write_text("".join(f"{lab.sha256(images / n)}  {n}\n" for n in ["base.qcow2", "system.qcow2", "golden.qcow2"]))
        self.pretend(lab, "IMAGES", {"dir": images, "record": record})
        deb, previous = self.work / "new.deb", self.work / "previous.deb"
        deb.write_bytes(b"new")
        previous.write_bytes(b"old")
        ran, discs = [], []

        def run(command, **kwargs):
            ran.append(command)
            if "-serial" in command:
                folder = pathlib.Path(command[command.index("/run-dir") - 1])
                (folder / "console.log").write_bytes(b"LAB: nightly check first-ends passed\n")

        self.pretend(lab.subprocess, "run", run)
        self.pretend(lab, "iso", lambda target, label, files: discs.append((label, {n: pathlib.Path(p).read_bytes() for n, p in files})))
        self.pretend(lab, "check_isolation", lambda box: None)
        self.pretend(lab, "check_host", lambda: None)
        _, printed = self.quietly(lab.nightly_test, self.work, deb, previous)
        self.assertIn("first-ends: passed", printed)
        machine = ran[-1]
        self.assertEqual(machine[machine.index("-nic") + 1], "none")
        self.assertNotIn("-netdev", machine)
        self.assertEqual(ran[-2][ran[-2].index("-b") + 1], "/images/golden.qcow2")
        label, files = discs[-1]
        self.assertEqual(label, "SAMPLE")
        self.assertEqual((files["scanner.deb"], files["previous.deb"]), (b"new", b"old"))
        self.assertIn(b"NIGHTLY_TEST=1\n", files["options"])
        # an image that is not what the record says: nothing starts
        (images / "system.qcow2").chmod(0o644)
        (images / "system.qcow2").write_bytes(b"changed")
        (images / "system.qcow2").chmod(0o444)
        ran.clear()
        lab.shutil.rmtree(self.work / "results")
        self.assertRaisesRegex(SystemExit, "changed between two runs", self.quietly, lab.nightly_test, self.work, deb, previous)
        self.assertFalse([c for c in ran if "-serial" in c])

    def test_the_scanner_layer_is_made_without_a_network_on_the_checked_desktop_layer(self):
        images = self.work / "images"
        (images / "desktop-kde").mkdir(parents=True)
        for name in ["base.qcow2", "desktop-kde/system.qcow2"]:
            (images / name).write_bytes(name.encode())
            (images / name).chmod(0o444)
        record = self.work / "images.sha256"
        record.write_text("".join(f"{lab.sha256(images / n)}  {n}\n" for n in ["base.qcow2", "desktop-kde/system.qcow2"]))
        self.pretend(lab, "IMAGES", {"dir": images, "record": record})
        deb = self.work / "scanner.deb"
        deb.write_bytes(b"deb")
        ran, discs, console = [], [], {"text": b""}

        def run(command, **kwargs):
            ran.append(command)
            folder = pathlib.Path(command[command.index("/run-dir") - 1]) if "/run-dir" in command else None
            if "qemu-img" in command and "create" in command:
                (folder / "golden.qcow2").write_bytes(b"layer")
            elif "-serial" in command:
                (folder / "console.log").write_bytes(console["text"])

        self.pretend(lab.subprocess, "run", run)
        self.pretend(lab, "iso", lambda target, label, files: discs.append((label, {n: pathlib.Path(p).read_bytes() for n, p in files})))
        self.pretend(lab, "check_isolation", lambda box: None)
        # the desktop layer lacks what the scanner needs: exit 4, and no layer is kept
        console["text"] = b"LAB-NEEDS-SYSTEM: scanner wants libfoo\n"
        with self.assertRaises(SystemExit) as stopped:
            self.quietly(lab.prepare_scanner, self.work, "kde", deb, "desktop-kde", True)
        self.assertEqual(stopped.exception.code, lab.NEEDS_SYSTEM)
        self.assertFalse((images / "desktop-kde" / "golden.qcow2").exists())
        machine = ran[-1]
        self.assertEqual(machine[machine.index("-nic") + 1], "none")
        self.assertNotIn("-netdev", machine)
        self.assertIn("file=/run-dir/layer.iso,if=virtio,format=raw,readonly=on", machine)
        self.assertIn("-b", ran[-2])
        self.assertEqual(ran[-2][ran[-2].index("-b") + 1], "/images/desktop-kde/system.qcow2")
        label, files = discs[-1]
        self.assertEqual(label, "LABLAYER")
        self.assertEqual(files["options"], b"kde hold\n")
        self.assertEqual(files["scanner.sh"], (lab.HERE / "guest-scanner.sh").read_bytes())
        # done: the layer is kept, for as-scanlab.sh to copy into the owner's folder
        console["text"] = b"LAB-PREPARED\n"
        self.quietly(lab.prepare_scanner, self.work, "kde", deb, "desktop-kde", True)
        self.assertEqual((images / "desktop-kde" / "golden.qcow2").read_bytes(), b"layer")
        self.assertEqual((images / "desktop-kde" / "desktop").read_text(), "kde")
        self.assertEqual(ran[-1][-7:], ["rebase", "-u", "-F", "qcow2", "-b", "system.qcow2", "/run-dir/golden.qcow2"])
        # a desktop layer that is no longer what the record says: nothing starts
        (images / "desktop-kde" / "system.qcow2").chmod(0o644)
        (images / "desktop-kde" / "system.qcow2").write_bytes(b"changed")
        (images / "desktop-kde" / "system.qcow2").chmod(0o444)
        ran.clear()
        self.assertRaisesRegex(SystemExit, "changed between two runs", self.quietly, lab.prepare_scanner, self.work, "kde", deb, "desktop-kde", True)
        self.assertFalse([c for c in ran if "-serial" in c])

    def test_the_log_is_saved_without_control_characters_and_not_endlessly(self):
        source, target = self.work / "in", self.work / "out"
        source.write_bytes(b"\x1b[0;32m OK \x1b[0m\x1b]52;c;aGk=\x07 \xc2\x9b2J \xe2\x80\xae x\x00\ty\n")
        lab.clean_log(source, target)
        text = target.read_text()
        self.assertTrue(all(c.isprintable() or c in "\n\t" for c in text), repr(text))
        self.assertTrue(text.startswith(" OK ?]52;c;aGk=?"), repr(text))
        source.write_bytes(b"first\n" + b"x" * 10000 + b"\nlast\n")
        kept = lab.clean_log(source, target, 100)
        self.assertTrue(kept.startswith(b"first\n") and kept.endswith(b"last\n") and len(kept) < 200)
        self.assertIn(b"left out", kept)

    def test_a_broken_report_counts_as_none(self):
        good = lab.gzip.compress(json.dumps({"findings": []}).encode())
        # one deeper than most Pythons read (3.14 with a large stack does read it), and one that
        # every Python reads although no report is that deep
        deep = lab.gzip.compress(b'{"findings": ' + b"[" * 100000 + b"]" * 100000 + b"}")
        nested = lab.gzip.compress(b'{"findings": [], "extra": ' + b"[" * 100 + b"]" * 100 + b"}")
        sent = self.work / "report.b64"

        def send(body):
            sent.write_bytes(b"BEGIN-REPORT\n" + lab.base64.b64encode(body) + b"\nEND-REPORT\n")

        broken = [good[:-6], good[:10] + b"\x07" * 20, deep, nested, lab.gzip.compress(b"[1]"),
                  lab.gzip.compress(b'{"findings": 7}'), lab.gzip.compress(b"{}")]
        for body in broken:
            send(body)
            self.assertIsNone(lab.read_report(sent), body[:30])
        odd = {"findings": [7, {"rule": ["a"], "title": {"b": 1}, "severity": "high"}]}
        send(lab.gzip.compress(json.dumps(odd).encode()))
        report = lab.read_report(sent)
        self.assertEqual(report["findings"], [{"rule": "?", "title": "?", "severity": "high"}])
        self.assertEqual(len(lab.fresh({"findings": []}, report)), 1)

    def test_an_image_that_is_there_is_used_only_when_pinned_or_recorded(self):
        base = self.work / "base.qcow2"
        asked = []

        def curl(command, **kwargs):
            asked.append(command)
            target = pathlib.Path(command[command.index("-o") + 1])
            body = b"a fresh image"
            if target.name == "SHA512SUMS":
                target.write_text(f"{lab.hashlib.sha512(body).hexdigest()}  {lab.BASE}\n")
            else:
                target.write_bytes(body)

        self.pretend(lab.subprocess, "run", curl)
        # the recorded one (SHA-256) and the pinned one (SHA-512) are used as they are
        base.write_bytes(b"the recorded image")
        self.quietly(lab.fetch_base, base, self.work, None, lab.sha256(base))
        self.quietly(lab.fetch_base, base, self.work, lab.sha512(base).upper())
        self.assertEqual(asked, [])
        # one that is neither, planted by an account that may have been taken over, is set aside
        # (not used, not removed) and a fresh one is fetched; curl reads no ~/.curlrc
        base.write_bytes(b"a planted image")
        _, printed = self.quietly(lab.fetch_base, base, self.work, None, "0" * 64)
        self.assertEqual(base.read_bytes(), b"a fresh image")
        (aside,) = self.work.glob("base.qcow2.rejected-*")
        self.assertEqual(aside.read_bytes(), b"a planted image")
        self.assertIn("set aside", printed)
        self.assertEqual(asked[0][:2], ["curl", "-q"])
        self.assertEqual(asked[0][asked[0].index("--proto-redir") + 1], "=https")
        # from Debian's own address, whatever else the lab is told about its images
        self.assertEqual([c[-1] for c in asked], ["https://cloud.debian.org/images/cloud/trixie/latest/SHA512SUMS",
                                                  f"https://cloud.debian.org/images/cloud/trixie/latest/{lab.BASE}"])
        self.assertIn(f"--base-sha512 {lab.sha512(base)}", printed)
        # a download that is not the pinned image is not kept
        base.unlink()
        aside.unlink()
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertRaisesRegex(SystemExit, "not the one you pinned", lab.fetch_base, base, self.work, "0" * 128)
        self.assertEqual(list(self.work.iterdir()), [])
        self.assertRaisesRegex(SystemExit, "128 hexadecimal", lab.prepare, self.work, "none", None, "abc")
        self.assertRaisesRegex(SystemExit, "64 hexadecimal", lab.prepare, self.work, "none", None, None, "abc")

    def test_the_false_alarm_list_is_read_strictly_and_each_file_checked(self):
        listing = self.work / "list.txt"
        good = "a" * 64
        listing.write_text(f"# comment\nnode  node.tar.xz  {good}  https://example.org/node.tar.xz\nmade  -  -  -\n")
        self.assertEqual(lab.clean_programs(listing), [("node", "node.tar.xz", good, "https://example.org/node.tar.xz"), ("made", "-", "-", "-")])
        for bad in [f"node  ../x  {good}  https://e.org/x", f"node  x  {good}  http://e.org/x", "node  x  abc  https://e.org/x",
                    f"Node  x  {good}  https://e.org/x", f"node  .x  {good}  https://e.org/x", "node  x  y"]:
            listing.write_text(bad + "\n")
            self.assertRaises(SystemExit, lab.clean_programs, listing)
        # a file without the listed checksum is never run, nor kept
        (self.work / "images").mkdir()
        (self.work / "images" / "golden.qcow2").touch()
        listing.write_text(f"node  node.tar.xz  {good}  https://example.org/node.tar.xz\n")
        self.pretend(lab.subprocess, "run", lambda command, **k: pathlib.Path(command[command.index("-o") + 1]).write_bytes(b"other"))
        ran = []
        self.pretend(lab, "detonate", lambda *a, **k: ran.append(a))
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertRaisesRegex(SystemExit, "does not have the SHA-256", lab.clean, self.work, listing, 60)
        self.assertEqual((ran, list((self.work / "clean-files").iterdir())), ([], []))
        # with the right file, each program runs in its own machine, under its own name
        good = lab.hashlib.sha256(b"other").hexdigest()
        listing.write_text(f"node  node.tar.xz  {good}  https://example.org/node.tar.xz\nmade  -  -  -\n")
        with contextlib.redirect_stdout(io.StringIO()):
            lab.clean(self.work, listing, 60)
        self.assertEqual([(a[1].name if a[1] else None) for a in ran], ["node.tar.xz", None])


class HostChecks(unittest.TestCase):
    """Updates waiting for what holds a sample in are found from apt's own simulation."""

    ASKS_APT = staticmethod(lab.pending_updates)
    UPGRADE = """Reading package lists...
Calculating upgrade...
The following packages have been kept back:
  linux-image-amd64 libfoo1
The following packages will be upgraded:
  bubblewrap curl qemu-system-x86 qemu-system-x86:amd64 vim
Inst bubblewrap [0.11.0-2] (0.11.0-2+deb13u1 Debian-Security:13/stable-security [amd64])
Inst curl [8.14.1-2] (8.14.1-2+deb13u2 Debian-Security:13/stable-security [amd64])
Inst qemu-system-x86:amd64 [1:10.0.2+ds-1] (1:10.0.3+ds-1~deb13u1 Debian:13.2/stable [amd64])
Inst vim [2:9.1.1230] (2:9.1.1231 Debian:13.2/stable [amd64])
Inst intel-microcode (3.2025 Debian:13/stable [amd64])
Conf bubblewrap (0.11.0-2+deb13u1 Debian-Security:13/stable-security [amd64])
"""

    def setUp(self):
        self.lists = pathlib.Path(tempfile.mkdtemp())
        self.saved = []

    def tearDown(self):
        for owner, name, value in reversed(self.saved):
            setattr(owner, name, value)
        lab.shutil.rmtree(self.lists)

    def pretend(self, owner, name, value):
        self.saved.append((owner, name, getattr(owner, name)))
        setattr(owner, name, value)

    def apt_says(self, out, fail=False):
        asked = []

        def run(command, **kwargs):
            asked.append(command)
            if fail:
                raise OSError("no apt-get")
            return lab.subprocess.CompletedProcess(command, 0, out, "")

        self.pretend(lab.subprocess, "run", run)
        return asked

    def test_only_what_holds_the_machine_in_counts_and_kept_back_is_waiting_too(self):
        found = lab.waiting_updates(self.UPGRADE)
        self.assertEqual(sorted(n for n, *_ in found), ["bubblewrap", "linux-image-amd64", "qemu-system-x86"])
        self.assertIn(("qemu-system-x86", "1:10.0.2+ds-1", "1:10.0.3+ds-1~deb13u1"), found)
        self.assertIn(("linux-image-amd64", "?", "kept back"), found)
        # a package that is not installed is no update; nothing waiting is nothing
        self.assertEqual(lab.waiting_updates("Inst intel-microcode (3.2025 Debian:13/stable [amd64])\n"), [])
        self.assertEqual(lab.waiting_updates(""), [])

    def test_apt_is_asked_without_root_and_a_waiting_update_stops_the_run(self):
        asked = self.apt_says(self.UPGRADE)
        self.pretend(lab, "newer_kernel", lambda running: None)
        self.pretend(lab, "open_processor_flaws", lambda: [])
        with self.assertRaises(SystemExit) as why:
            lab.check_host()
        message = str(why.exception)
        self.assertEqual(asked[0][:4], ["apt-get", "-s", "-o", "Debug::NoLocking=1"])
        self.assertEqual(asked[0][-1], "upgrade")
        for part in ["qemu-system-x86", "bubblewrap", "linux-image-amd64", "sudo apt update && sudo apt full-upgrade", "nothing was run"]:
            self.assertIn(part, message)
        self.assertNotIn("curl", message)

    def check(self, out="", fail=False, age_days=0):
        """check_host's output, with apt saying this and its lists this old."""
        self.apt_says(out, fail)
        self.pretend(lab, "newer_kernel", lambda running: None)
        self.pretend(lab, "open_processor_flaws", lambda: [])
        for name in ["a_Packages", "b_Release"]:
            (self.lists / name).write_text("x")
            stamp = lab.time.time() - age_days * 86400
            os.utime(self.lists / name, (stamp, stamp))
        self.pretend(lab, "pending_updates", lambda: self.ASKS_APT(self.lists))
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            lab.check_host()
        return out.getvalue()

    def test_old_lists_warn_and_new_ones_say_nothing(self):
        self.assertEqual(self.check(age_days=1), "")
        warned = self.check(age_days=5)
        self.assertIn("5 days old", warned)
        self.assertIn("says nothing", warned)
        self.assertIn("sudo apt update", warned)

    def test_apt_that_cannot_be_asked_is_a_warning_not_a_stop(self):
        self.assertIn("could not be asked", self.check(fail=True, age_days=1))

    def test_a_missing_list_folder_is_unknown_not_an_error(self):
        self.apt_says("")
        waiting, age = lab.pending_updates(self.lists / "no-such-folder")
        self.assertEqual((waiting, age), ([], None))

    def test_a_run_name_gives_the_folders_their_names(self):
        self.pretend(lab, "RUN", {"name": "20260101-000000", "count": 0})
        work = pathlib.Path("/w")
        self.assertEqual([lab.next_result_folder(work).name for _ in range(2)], ["20260101-000000-1", "20260101-000000-2"])
        self.pretend(lab.sys, "argv", ["lab.py", "--work", str(self.lists), "--run-name", "../x", "series"])
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertRaises(SystemExit, lab.main)


class ImagesBetweenRuns(unittest.TestCase):
    """Before every machine starts, the images it is made from are still the ones the owner recorded."""

    def setUp(self):
        self.dir = pathlib.Path(tempfile.mkdtemp())
        self.images = self.dir / "images"
        (self.images / "desktop-kde").mkdir(parents=True)
        for name in ["base.qcow2", "golden.qcow2", "desktop-kde/golden.qcow2"]:
            (self.images / name).write_bytes(name.encode())
            (self.images / name).chmod(0o444)
        self.record = self.dir / "images.sha256"
        self.record.write_text("".join(f"{lab.sha256(self.images / n)}  {n}\n" for n in ["base.qcow2", "golden.qcow2"])
                               + "missing desktop\n" + f"{lab.sha256(self.images / 'desktop-kde/golden.qcow2')}  desktop-kde/golden.qcow2\n")
        self.saved = dict(lab.IMAGES)
        lab.IMAGES.update(dir=self.images, record=self.record)
        lab.HASHED.clear()

    def tearDown(self):
        lab.IMAGES.update(self.saved)
        lab.HASHED.clear()
        for path in self.images.rglob("*"):
            path.chmod(0o755 if path.is_dir() else 0o644)
        import shutil
        shutil.rmtree(self.dir)

    def stopped(self, names):
        with self.assertRaises(SystemExit) as stop:
            lab.same_as_built(self.images, names)
        return str(stop.exception.code)

    def test_unchanged_images_pass_and_are_hashed_once(self):
        lab.same_as_built(self.images, ["base.qcow2", "golden.qcow2"])
        lab.same_as_built(self.images, ["base.qcow2", "desktop-kde/golden.qcow2"])
        hashed = []
        real = lab.sha256
        lab.sha256 = lambda path: hashed.append(path) or real(path)
        try:
            lab.same_as_built(self.images, ["base.qcow2", "golden.qcow2"])
        finally:
            lab.sha256 = real
        self.assertEqual(hashed, [])

    def test_an_image_changed_between_two_runs_stops_the_series(self):
        lab.same_as_built(self.images, ["base.qcow2", "golden.qcow2"])
        path = self.images / "golden.qcow2"
        path.chmod(0o644)
        path.write_bytes(b"changed by a sample")
        path.chmod(0o444)
        self.assertIn("golden.qcow2 changed between two runs", self.stopped(["base.qcow2", "golden.qcow2"]))

    def test_an_image_gone_or_not_in_the_record_stops(self):
        (self.images / "golden.qcow2").chmod(0o644)
        (self.images / "golden.qcow2").unlink()
        self.assertIn("golden.qcow2 is gone", self.stopped(["golden.qcow2"]))
        (self.images / "desktop-xfce").mkdir()
        (self.images / "desktop-xfce" / "golden.qcow2").write_bytes(b"x")
        (self.images / "desktop-xfce" / "golden.qcow2").chmod(0o444)
        self.assertIn("names no desktop-xfce/golden.qcow2", self.stopped(["desktop-xfce/golden.qcow2"]))

    def test_an_image_this_account_can_change_or_a_link_stops(self):
        if os.geteuid() == 0:
            self.skipTest("root can write anything")
        (self.images / "base.qcow2").chmod(0o644)
        self.assertIn("only its owner can change", self.stopped(["base.qcow2"]))
        (self.images / "base.qcow2").chmod(0o444)
        (self.images / "golden.qcow2").chmod(0o644)
        (self.images / "golden.qcow2").unlink()
        (self.images / "golden.qcow2").symlink_to(self.images / "base.qcow2")
        self.assertIn("only its owner can change", self.stopped(["golden.qcow2"]))


class Comparison(unittest.TestCase):
    """guest-compare.py: the random cases come from the seed alone, and outside the lab machine it
    runs nothing and writes nothing."""

    script = pathlib.Path(__file__).resolve().parent / "guest-compare.py"

    def run_script(self, *args):
        import subprocess
        return subprocess.run([sys.executable, "-I", str(self.script), *args], capture_output=True, text=True, timeout=60)

    def test_it_refuses_to_run_outside_the_lab_machine(self):
        before = sorted(os.listdir("/etc/pam.d")) if os.path.isdir("/etc/pam.d") else []
        done = self.run_script("--lab", "--cases", "1")
        self.assertEqual(done.returncode, 2, done.stdout + done.stderr)
        self.assertIn("only in the lab machine", done.stderr)
        self.assertEqual(done.stdout, "")
        after = sorted(os.listdir("/etc/pam.d")) if os.path.isdir("/etc/pam.d") else []
        self.assertEqual(before, after)

    def test_libpam_is_found_by_its_name_without_asking_ldconfig(self):
        # find_library("pam") needs ldconfig or a compiler, which the lab machine may lack, and
        # then gives None: CDLL(None) is the program itself, without pam_start. Loading the
        # library runs nothing of it.
        source = self.script.read_text()
        self.assertIn('"libpam.so.0"', source)
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        self.assertTrue(callable(compare.libpam()))

    def test_its_work_is_in_a_folder_only_root_can_change(self):
        # as root the scanner writes no report below /tmp, which others can change
        self.assertIn('tempfile.mkdtemp(prefix="compare-", dir="/root")', self.script.read_text())

    def test_only_a_command_after_nopasswd_spares_the_password(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        spares = compare.spares_a_password
        self.assertTrue(spares("    (ALL) NOPASSWD: ALL"))
        self.assertTrue(spares("    (root) NOPASSWD: SETENV: /bin/ls *"))
        self.assertTrue(spares("    (ALL : ALL) PASSWD: /usr/bin/id, NOPASSWD: /bin/true"))
        self.assertTrue(spares("Matching Defaults entries for anna:\n    !authenticate, env_reset"))
        self.assertFalse(spares("    (bo) NOPASSWD: !/bin/ls"))
        self.assertFalse(spares("    (root) NOPASSWD: SETENV: !/bin/ls"))
        self.assertFalse(spares("    (ALL) NOPASSWD: !/bin/ls, PASSWD: ALL"))
        self.assertFalse(spares("    (ALL : ALL) ALL"))
        # an argument is no command (case 12997 of seed 1877698506: `NOPASSWD:! /bin/ls ALL`)
        self.assertFalse(spares("    (root) NOPASSWD: !/bin/ls ALL"))
        self.assertTrue(spares("    (root) NOPASSWD: !/bin/ls ALL, /bin/ls ALL"))

    def test_the_sudo_cases_hold_the_lines_0_40_62_misread(self):
        # quotes and escapes in names, blanks and lists after Defaults:, ! and @, several `!`,
        # IPv6 hosts, quotes and parentheses in arguments, folders and regular expressions, tags
        # without blanks, and aliases that negate each other: each in a run of 3000 cases
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        for seed in (1, 114422116):
            text = "".join(compare.sudo_case(seed, k) for k in range(3000))
            for marker in ['"x=y",anna', "x\\=y,anna", "Defaults: anna", "Defaults:bo , anna", "Defaults:bo, anna",
                           "Defaults! /usr/bin/whoami", "Defaults!/bin/ls, /usr/bin/whoami", "Defaults@", "!!ALL",
                           "!!!authenticate", "fe80::1", '/bin/echo ", ALL', "/bin/echo (, ALL", "/usr/bin/,",
                           "^/usr/bin/", "NOPASSWD:/", "NOPASSWD:SETENV:/", "_C = !FZ", "_C2 = !ALL"]:
                self.assertIn(marker, text, f"seed {seed}")
        spares = compare.spares_a_password
        self.assertTrue(spares("    (ALL) NOPASSWD: ^/usr/bin/(id|whoami)$"))
        self.assertTrue(spares("    (ALL) NOPASSWD: /usr/bin/"))

    def test_the_changed_lines_start_from_rules_that_spare_the_password_and_change_little(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        cases = [compare.mut_case(7, k) for k in range(2000)]
        # each differs from its rule in a few places, and the case's alias is its own
        self.assertTrue(all(c.endswith("\n") for c in cases))
        self.assertGreater(len(set(cases)), 1500)
        self.assertTrue(any("NOPASSWD" in c for c in cases) and any("authenticate" in c for c in cases))

    def test_the_account_lines_hold_the_spellings_glibc_takes_and_refuses(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        lines = [compare.passwd_case(1, k) for k in range(3000)]
        text = "\n".join(lines)
        for marker in [":x: 0:", ":-0:", ":+0:", ":0x0:", ":4294967296:", "\tpw", " pw", "+pw", "-pw"]:
            self.assertIn(marker, text)
        # four fields, and more than seven
        self.assertTrue(any(line.count(":") == 3 for line in lines) and any(line.count(":") > 6 for line in lines))
        self.assertTrue(all(f"pw{k:04d}" in line for k, line in enumerate(lines)))

    def test_the_apt_cases_spell_hooks_as_apt_allows_and_apt_config_decides(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        text = "".join(compare.apt_case(1, k) for k in range(3000))
        for marker in ['"DPkg::Post-Invoke"', "%2d", ':: "/opt/hk', "{ ", "/* x */", "Dir::Bin"]:
            self.assertIn(marker, text)
        self.assertTrue(compare.apt_hook('DPkg::Post-Invoke:: "/opt/hk00001";\n'))
        self.assertTrue(compare.apt_hook('Dir::Bin::gzip "/opt/hk00002";\n'))
        self.assertFalse(compare.apt_hook('Acquire::Retries "/opt/hk00003";\nDPkg::Post-Invoke "";\n'))
        # apt's own defaults (the dump with no file) are not the file's
        self.assertFalse(compare.apt_hook('Dir::Bin::dpkg "/usr/bin/dpkg";\n', ['Dir::Bin::dpkg "/usr/bin/dpkg";']))
        self.assertTrue(compare.apt_hook('APT::Compressor::gzip::Binary "/opt/x";\n'))
        self.assertFalse(compare.apt_hook('DPkg::Tools::Options::/opt/hk1 "";\n'.replace("Tools", "Pre-Install-Pkgs::Tools")))

    def test_the_environment_cases_hold_what_the_shell_and_pam_env_read_apart(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        cases = [compare.env_case(1, k) for k in range(1000)]
        text = "".join(cases)
        for marker in [";", "&&", " #", "export JAVA_TOOL_OPTIONS", "\\\n", "='", '="', "\tJAVA_TOOL_OPTIONS"]:
            self.assertIn(marker, text)
        self.assertTrue(all(f"/tmp/ag{k:05d}.jar" in case for k, case in enumerate(cases)))
        self.assertTrue(compare.env_hook("-Xmx1g -javaagent:/tmp/a.jar"))
        self.assertFalse(compare.env_hook("x-javaagent:/tmp/a.jar"))
        self.assertFalse(compare.env_hook(None))

    def test_the_environment_d_cases_hold_what_systemd_reads_its_own_way(self):
        spec = importlib.util.spec_from_file_location("compare", self.script)
        compare = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compare)
        cases = [compare.envd_case(1, k) for k in range(1000)]
        text = "".join(cases)
        # comments ending in `\`, quotes never closed, a last `\`, no line end at the end
        for marker in ["# c \\\n", "LD_AUDIT=\"", "LD_AUDIT='", "${CMPA:-/opt/d}", "$CMPX"]:
            self.assertIn(marker, text)
        self.assertTrue(any(case.endswith("\\") for case in cases))
        self.assertTrue(any(not case.endswith("\n") for case in cases))
        self.assertTrue(any(case.count('"') % 2 == 1 for case in cases))
        # what the generator prints, bare or quoted with escapes
        self.assertEqual(compare.systemd_value('"x \\$B\\n"'), "x $B\n")
        self.assertEqual(compare.systemd_value("/opt/a"), "/opt/a")
        self.assertEqual(compare.systemd_value('"a\\"b\\\\c"'), 'a"b\\c')
        self.assertEqual(compare.envd_scanned("x  \u2190 every program loads the audit library /opt/au x"), "/opt/au x")
        self.assertFalse(compare.envd_names_a_library(" : "))
        self.assertFalse(compare.envd_names_a_library("\t"))
        self.assertTrue(compare.envd_names_a_library("\tx"))

    def test_what_the_programs_print_is_read_even_when_it_is_no_utf8(self):
        # a random `%cc` in an apt case made apt-config print bytes that are no UTF-8, and the
        # comparison stopped (compare-error apt)
        text = self.script.read_text()
        self.assertGreater(text.count("text=True"), 5)
        self.assertEqual(text.count("text=True"), text.count('text=True, errors="replace"'))

    def test_a_case_is_made_again_from_its_seed_and_number(self):
        for kind in ("pam", "sudo", "mut", "passwd", "apt", "env", "envd"):
            first = self.run_script("--print", kind, "--seed", "12345", "--case", "17")
            again = self.run_script("--print", kind, "--seed", "12345", "--case", "17")
            other = self.run_script("--print", kind, "--seed", "12345", "--case", "18")
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(first.stdout, again.stdout)
            self.assertNotEqual(first.stdout, other.stdout)
        pam = self.run_script("--print", "pam", "--seed", "12345", "--case", "17").stdout
        self.assertIn("== /etc/pam.d/fz-0017\n", pam)
        sudo = self.run_script("--print", "sudo", "--seed", "12345", "--case", "17").stdout
        self.assertNotIn("FZ0018", sudo)


if __name__ == "__main__":
    unittest.main()
