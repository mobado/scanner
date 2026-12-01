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
        self.pretend(lab, "series", lambda work, key, count, users, seconds, avoid: asked.append(users))
        self.pretend(lab, "read_key", lambda path: "k")
        self.pretend(lab, "check_computer", lambda: None)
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
        self.assertRaisesRegex(SystemExit, "restart the computer first", lab.check_computer)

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
        for name in ["check_computer", "iso"]:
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

    def test_the_pinned_image_and_no_other_is_used(self):
        base = self.work / "base.qcow2"
        base.write_bytes(b"image")
        digest = lab.sha512(base)
        _, printed = self.quietly(lab.fetch_base, base, self.work, None)
        self.assertIn(f"--base-sha512 {digest}", printed)
        self.quietly(lab.fetch_base, base, self.work, digest.upper())
        self.assertRaisesRegex(SystemExit, "not the one you pinned", lab.fetch_base, base, self.work, "0" * 128)
        self.assertRaisesRegex(SystemExit, "128 hexadecimal", lab.prepare, self.work, "none", None, "abc")
        # a download that is not the pinned image is not kept; https also after a redirect
        base.unlink()
        asked = []

        def curl(command, **kwargs):
            asked.append(command)
            target = pathlib.Path(command[command.index("-o") + 1])
            body = b"another image"
            if target.name == "SHA512SUMS":
                target.write_text(f"{lab.hashlib.sha512(body).hexdigest()}  {lab.BASE}\n")
            else:
                target.write_bytes(body)

        self.pretend(lab.subprocess, "run", curl)
        with contextlib.redirect_stdout(io.StringIO()):
            self.assertRaisesRegex(SystemExit, "not the one you pinned", lab.fetch_base, base, self.work, digest)
        self.assertEqual(list(self.work.iterdir()), [])
        self.assertEqual(asked[0][asked[0].index("--proto-redir") + 1], "=https")


class AsTheLabUser(unittest.TestCase):
    """as-scanlab.sh and setup-scanlab.sh, with a stand-in for the program that switches user:
    nothing is elevated, nothing of the lab is run, and everything happens in a temporary
    folder."""

    STAND_IN = """#!/bin/sh
printf '%s\\n' "$*" >>"$STAND_IN_LOG"
quiet=
while :; do
    case "$1" in
    -k) exit 0 ;;
    -n) quiet=yes; shift ;;
    -u) shift 2 ;;
    -H) shift ;;
    *) break ;;
    esac
done
# "would ask for a password"
[ -z "$quiet" ] || [ ! -e "$STAND_IN_ASKS" ] || exit 1
case "$1" in
python3)
    case " $* " in
    *" prepare "*) mkdir -p "$LAB_HOME/lab/images" && : >"$LAB_HOME/lab/images/golden.qcow2" ;;
    *" series "*) mkdir -p "$LAB_HOME/lab/results/one" && echo report >"$LAB_HOME/lab/results/one/report.json" ;;
    esac ;;
adduser) mkdir -p "$LAB_HOME" ;;
visudo) [ ! -e "$STAND_IN_REFUSES" ] ;;
# install -m MODE -o root -g root FROM TO
install) mode=$3; shift 7; cp "$1" "$2" && chmod "$mode" "$2" ;;
*) HOME=$LAB_HOME exec "$@" ;;
esac
"""

    def setUp(self):
        if os.geteuid() == 0:
            self.skipTest("the scripts refuse root")
        self.root = pathlib.Path(tempfile.mkdtemp())
        self.app = self.root / "app"
        here = pathlib.Path(lab.__file__).parent
        scripts = self.app / "scripts" / "offline-lab"
        scripts.mkdir(parents=True)
        for name in ["as-scanlab.sh", "setup-scanlab.sh", "lab.py", "guest-prepare.sh", "guest-detonate.sh", "lab-detonate.service"]:
            lab.shutil.copy(here / name, scripts / name)
        (self.app / "dist").mkdir()
        (self.app / "dist" / "scanner_1.0-1_amd64.deb").write_text("a package")
        results = self.app / "target" / "lab" / "results"
        results.mkdir(parents=True)
        (results / "series-1.txt").write_text(f"1 of 1 wanted samples ran (1 downloaded).\nOld Family  {HASH}\n  as a normal user: x\n")
        for folder in ["home/.config", "labhome", "rules"]:
            (self.root / folder).mkdir(parents=True)
        (self.root / "home" / ".config" / "malwarebazaar.key").write_text("secret\n")
        stand_in = self.root / "stand-in"
        stand_in.write_text(self.STAND_IN)
        stand_in.chmod(0o755)
        self.env = {"PATH": "/usr/bin:/bin", "HOME": str(self.root / "home"), "SUDO": str(stand_in),
                    "LAB_HOME": str(self.root / "labhome"), "SUDOERS_DIR": str(self.root / "rules"),
                    "STAND_IN_LOG": str(self.root / "log"), "STAND_IN_ASKS": str(self.root / "asks"),
                    "STAND_IN_REFUSES": str(self.root / "refuses")}

    def tearDown(self):
        lab.shutil.rmtree(self.root)

    def script(self, name, *words, answer=""):
        (self.root / "log").write_text("")
        done = lab.subprocess.run(["sh", str(self.app / "scripts" / "offline-lab" / name), *words], env=self.env,
                                  input=answer, capture_output=True, text=True)
        return done, (self.root / "log").read_text()

    def give_the_key(self):
        (self.root / "labhome" / ".config").mkdir()
        (self.root / "labhome" / ".config" / "malwarebazaar.key").write_text("secret\n")

    def test_a_run_needs_no_root_and_brings_the_reports_back(self):
        self.give_the_key()
        done, asked = self.script("as-scanlab.sh")
        self.assertEqual(done.returncode, 0, done.stderr)
        # everything is done as scanlab: nothing is asked of root
        for line in asked.splitlines():
            self.assertRegex(line, r"^(-u scanlab -H |-n -u scanlab true$)")
        code = self.root / "labhome" / "lab-code"
        self.assertEqual((code / "lab.py").read_bytes(), pathlib.Path(lab.__file__).read_bytes())
        work = self.root / "labhome" / "lab"
        self.assertIn(f"--work {work} prepare --desktop none --deb {code}/scanner_1.0-1_amd64.deb\n", asked)
        self.assertIn(f"series --count 1 --not Old Family --not {HASH}\n", asked)
        self.assertNotIn("--own-account", asked)
        self.assertNotIn("secret", asked + done.stdout)
        self.assertEqual([p.read_text() for p in self.app.glob("target/scanlab-results/*/results/one/report.json")], ["report\n"])
        # the second time nothing is prepared again
        done, asked = self.script("as-scanlab.sh", "3")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertNotIn(" prepare ", asked)
        self.assertIn("series --count 3 ", asked)
        # another scanner: prepared again
        (self.app / "dist" / "scanner_1.0-1_amd64.deb").write_text("a newer package")
        _, asked = self.script("as-scanlab.sh")
        self.assertIn(" prepare ", asked)

    def test_a_sample_can_be_run_once_more(self):
        self.give_the_key()
        done, asked = self.script("as-scanlab.sh", "again", HASH)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn(f"run {self.root / 'labhome' / 'lab' / 'samples' / (HASH + '.zip')}\n", asked)
        self.assertNotIn("series", asked)
        for wrong in ["", "../../etc/passwd", "abc"]:
            done, asked = self.script("as-scanlab.sh", "again", wrong)
            self.assertEqual((done.returncode, asked), (2, ""), wrong)

    def test_without_the_permission_a_run_stops_before_touching_anything(self):
        (self.root / "asks").touch()
        done, asked = self.script("as-scanlab.sh")
        self.assertEqual((done.returncode, asked), (2, "-n -u scanlab true\n"))
        self.assertIn("setup-scanlab.sh", done.stderr)

    def test_without_a_key_a_run_says_where_to_get_one(self):
        done, asked = self.script("as-scanlab.sh")
        self.assertEqual(done.returncode, 2)
        self.assertIn("no MalwareBazaar key: run setup-scanlab.sh", done.stderr)
        self.assertNotIn("series", asked)

    def test_nonsense_is_refused_before_anything_happens(self):
        for name in ["as-scanlab.sh", "setup-scanlab.sh"]:
            done, asked = self.script(name, "all")
            self.assertEqual((done.returncode, asked), (2, ""), name)

    def test_setup_checks_its_one_rule_and_takes_it_back(self):
        (self.root / "labhome").rmdir()
        done, asked = self.script("setup-scanlab.sh", answer="y\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        rule = self.root / "rules" / "scanner-lab"
        user = lab.pwd.getpwuid(os.getuid()).pw_name
        lines = [line for line in rule.read_text().splitlines() if not line.startswith("#")]
        # to scanlab only, never to root
        self.assertEqual(lines, [f"{user} ALL=(scanlab) NOPASSWD: ALL"])
        self.assertEqual(rule.stat().st_mode & 0o777, 0o440)
        self.assertIn("adduser scanlab kvm\n", asked)
        self.assertLess(asked.index("visudo -cf"), asked.index("install -m 0440 -o root -g root"))
        self.assertTrue(asked.endswith("-n -u scanlab true\n"), asked)
        key = self.root / "labhome" / ".config" / "malwarebazaar.key"
        self.assertEqual((key.read_text(), key.stat().st_mode & 0o777), ("secret\n", 0o600))
        self.assertNotIn("secret", asked + done.stdout)
        done, _ = self.script("setup-scanlab.sh", "remove")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertFalse(rule.exists())

    def test_setup_without_a_yes_lets_you_type_the_key(self):
        done, asked = self.script("setup-scanlab.sh", answer="\n")
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertRegex(asked, r"python3 -I \S+/lab-code/lab\.py key\n")
        self.assertNotIn("adduser", asked)
        self.assertFalse((self.root / "labhome" / ".config").exists())

    def test_a_rule_that_fails_the_check_is_not_installed(self):
        (self.root / "refuses").touch()
        done, asked = self.script("setup-scanlab.sh", answer="y\n")
        self.assertEqual(done.returncode, 2)
        self.assertIn("nothing was changed", done.stderr)
        self.assertEqual(list((self.root / "rules").iterdir()), [])
        self.assertNotIn("install", asked)


if __name__ == "__main__":
    unittest.main()
