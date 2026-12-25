"""Random PAM stacks and sudo rules, judged by the real libpam and sudo and by the scanner.

Runs in the lab machine only (the lexer test, guest-detonate.sh), as root: it writes service files
into /etc/pam.d and rules into /etc/sudoers.d of that machine, which is thrown away afterwards. It
refuses to run anywhere else, so that it never touches the owner's /etc:

    python3 -I guest-compare.py --lab [--seed N] [--cases 3000] [--scanner scanner]

PAM: every service has only modules whose answer does not depend on the user (pam_deny stands in
for pam_unix given a wrong password, as both give PAM_AUTH_ERR), so libpam's answer for anna is the
answer for everyone. A service that libpam lets in (pam_authenticate gives 0) and that the
scanner's PERS-PAM-BYPASS does not name is missed; one it names that libpam does not let in is a
false alarm.

sudo: each case is one file in /etc/sudoers.d, alone. sudo's answer is what anna, an
administrator with a password (Debian's %sudo rule), gets: `sudo -n /usr/bin/whoami` run as her says
whether she gets any command as root without a password, `sudo -l -U anna` whether any rule or
setting spares her the password. The scanner reads all cases at once in a made-up root, each in
its own file with its own alias names, and its findings are matched to the files. Missed: sudo
gives anna any command as root without a password and the scanner says less than Medium about the
file, or sudo spares her the password for something and the scanner says nothing. A false alarm:
the scanner says Medium or more and sudo spares her nothing.

sudo, changed lines: well-written sudo rules that spare anna the password, with one to four
characters or words put in, taken out or changed. Only those that `visudo -c` accepts are kept,
until 3000 are; each is judged by sudo alone, as above, and its number is the number of the
changed line it was made from.

Only fixed lines come out ("LAB: lexer check compare-pam passed|failed", "LAB: lexer note
compare-… NUMBER"). The cases are made from the seed alone, so a case that a run names by its
number is printed again, without running anything, by

    python3 -I guest-compare.py --print pam|sudo|mut --seed N --case K
"""
import argparse
import ctypes
import ctypes.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile

MULTIARCH = "x86_64-linux-gnu"
MODULE_DIR = f"/usr/lib/{MULTIARCH}/security"
# modules whose auth answer does not depend on the user: (name, installed)
PAM_MODULES = [
    ("pam_permit.so", True),
    ("pam_deny.so", True),
    ("pam_deny.so", True),
    ("pam_debug.so", True),
    ("pam_env.so", True),
    ("pam_warn.so", True),
    ("pam_limits.so", True),
    ("pam_nonexistent.so", False),
]
PAM_KEYWORDS = ["required", "requisite", "sufficient", "optional"]
PAM_VALUES = ["success", "auth_err", "ignore", "module_unknown", "default", "new_authtok_reqd",
              "perm_denied", "maxtries", "user_unknown", "authinfo_unavail", "cred_insufficient", "service_err"]
PAM_ACTIONS = ["ignore", "ok", "done", "bad", "die", "reset", "1", "2", "3", "1", "2"]


def some_case(rng, word):
    """The word in small letters mostly, now and then in capitals or mixed."""
    pick = rng.random()
    if pick < 0.75:
        return word
    if pick < 0.85:
        return word.upper()
    return "".join(c.upper() if rng.random() < 0.5 else c for c in word)


def blank(rng):
    return rng.choice([" ", " ", " ", "  ", "\t", " \t "])


def pam_control(rng):
    pick = rng.random()
    if pick < 0.45:
        word = some_case(rng, rng.choice(PAM_KEYWORDS))
        return f"[{word}]" if rng.random() < 0.05 else word
    pairs = []
    for _ in range(rng.randint(1, 4)):
        eq = rng.choice(["=", "=", "=", " = ", "\t=", "= "])
        pairs.append(f"{rng.choice(PAM_VALUES)}{eq}{rng.choice(PAM_ACTIONS)}")
    if len(pairs) == 1 and " " not in pairs[0] and "\t" not in pairs[0] and rng.random() < 0.15:
        return pairs[0]  # one pair without brackets: libpam reads it as pairs too
    inside = blank(rng).join(pairs)
    pad = rng.choice(["", "", " ", "  "])
    return f"[{pad}{inside}{pad}]"


def pam_module(rng):
    name, _ = rng.choice(PAM_MODULES)
    pick = rng.random()
    if pick < 0.08:
        name = f"{MODULE_DIR}/{name}"
    elif pick < 0.13:
        name = f"[{name}]"
    if rng.random() < 0.15:
        name += " " + rng.choice(["debug", "quiet", "use_first_pass", "x=1"])
    return name


def pam_auth_line(rng, include_names):
    """One auth line, or an include or substack of one of `include_names`."""
    kind = some_case(rng, "auth")
    if rng.random() < 0.04:
        kind = f"[{kind}]"
    if rng.random() < 0.06:
        kind = "-" + kind
    if include_names and rng.random() < 0.15:
        word = some_case(rng, rng.choice(["include", "substack"]))
        return f"{kind}{blank(rng)}{word}{blank(rng)}{rng.choice(include_names)}"
    control = pam_control(rng)
    gap = "" if control.endswith("]") and rng.random() < 0.15 else blank(rng)
    return f"{kind}{blank(rng)}{control}{gap}{pam_module(rng)}"


def pam_file(rng, lines, include_names):
    out = []
    for _ in range(lines):
        pick = rng.random()
        if pick < 0.08:
            out.append(rng.choice(["# a comment", "#auth sufficient pam_permit.so", ""]))
            continue
        if pick < 0.14:
            out.append(f"{rng.choice(['account', 'session', 'password'])} required pam_permit.so")
            continue
        if include_names and pick < 0.18:
            out.append(f"@include {rng.choice(include_names)}")
            continue
        line = pam_auth_line(rng, include_names)
        if rng.random() < 0.05:
            line += " # note"
        if rng.random() < 0.06 and " " in line:
            at = line.index(" ")
            line = line[:at] + " \\\n" + line[at + 1:]
        out.append(line)
    return "\n".join(out) + "\n"


def pam_case(seed, k):
    """{file name in /etc/pam.d: text}: the service fz-K first, then the files it includes."""
    rng = random.Random(f"pam-{seed}-{k}")
    names = [f"common-fz{k:04d}{c}" for c in "ab"[: rng.randint(0, 2)]]
    files = {f"fz-{k:04d}": pam_file(rng, rng.randint(1, 7), names)}
    for i, name in enumerate(names):
        files[name] = pam_file(rng, rng.randint(1, 4), names[i + 1:])
    return files


# quotes and escapes in names: sudo takes the `=` inside them as part of the name (0.40.62 did not)
SUDO_USERS = ["anna", "anna", "%sudo", "%anna", "#UID", "ALL", "bo", "anna, bo", "ALL, !bo", "USERS",
              '"x=y",anna', "x\\=y,anna", '"anna"', 'bo,"anna"']
# IPv6 addresses hold `:`, which also ends a list of commands
SUDO_HOSTS = ["ALL"] * 17 + ["otherhost", "fe80::1,ALL", "::1, ALL", "ALL,fe80::1"]
SUDO_RUNAS = ["", "", "(ALL) ", "(ALL:ALL) ", "(root) ", "(bo) ", "(:sudo) ", "(ALL, !root) "]
SUDO_TAGS = ["", "", "", "NOPASSWD: ", "NOPASSWD: ", "PASSWD: ", "NOPASSWD:SETENV: ", "SETENV:NOPASSWD: ",
             "NOPASSWD : ", "NOEXEC: ", "EXEC:NOPASSWD: ",
             # tags without blanks before the command
             "NOPASSWD:", "NOPASSWD:SETENV:", "SETENV:NOPASSWD:", "PASSWD:NOPASSWD:"]
SUDO_COMMANDS = ["ALL", "ALL", "/bin/ls", "/usr/bin/id", "/bin/true", "!/bin/ls", "sudoedit /etc/motd", "/bin/ls *",
                 "CMDS", "CMDS2",
                 # several `!`: an even number is no negation
                 "!!ALL", "! !ALL", "!!!ALL",
                 # quotes and parentheses in arguments are ordinary characters to sudo
                 '/bin/echo ", ALL', "/bin/echo (, ALL", '/bin/echo "a b"',
                 # a folder is every program in it; `^…$` is a regular expression
                 "/usr/bin/", "/usr/sbin/", "^/usr/bin/(id|whoami)$", "^/usr/bin/w.*$"]
SUDO_DEFAULTS = ["Defaults !authenticate", "Defaults:anna !authenticate", "Defaults:bo !authenticate",
                 "Defaults ! authenticate", "Defaults !!authenticate", "Defaults authenticate",
                 "Defaults exempt_group=sudo", "Defaults exempt_group = sudo", "Defaults exempt_group=bo",
                 "Defaults env_reset", "Defaults>root !authenticate", "Defaults>bo !authenticate",
                 "Defaults!/bin/ls !authenticate", "Defaults:%sudo !authenticate", "Defaults:anna authenticate",
                 "Defaults !authenticate, authenticate", "Defaults authenticate, !authenticate",
                 # blanks and lists after Defaults:, Defaults! and Defaults@
                 "Defaults: anna !authenticate", "Defaults:bo, anna !authenticate", "Defaults:bo , anna !authenticate",
                 "Defaults:bo,anna !authenticate", 'Defaults:"anna" !authenticate',
                 "Defaults!/bin/ls, /usr/bin/whoami !authenticate", "Defaults! /usr/bin/whoami !authenticate",
                 "Defaults!/bin/ls !!authenticate", "Defaults@ALL !authenticate", "Defaults@ otherhost, ALL !authenticate",
                 "Defaults@otherhost !authenticate", "Defaults !!!authenticate"]


def sudo_commands(rng, prefix):
    out = []
    for _ in range(rng.randint(1, 3)):
        tags = rng.choice(SUDO_TAGS) if rng.random() < 0.4 or not out else ""
        out.append(tags + rng.choice(SUDO_COMMANDS).replace("CMDS", f"{prefix}_C"))
    return ", ".join(out)


def sudo_rule(rng, prefix):
    users = rng.choice(SUDO_USERS).replace("USERS", f"{prefix}_U")
    host = rng.choice(SUDO_HOSTS)
    specs = []
    for _ in range(1 if rng.random() < 0.85 else 2):
        specs.append(f"{host}{rng.choice([' = ', '=', '= '])}{rng.choice(SUDO_RUNAS)}{rng.choice(SUDO_TAGS)}{sudo_commands(rng, prefix)}")
    return f"{users} " + " : ".join(specs)


def sudo_case(seed, k):
    """The text of one file in /etc/sudoers.d, with #UID for anna's user id."""
    rng = random.Random(f"sudo-{seed}-{k}")
    prefix = f"FZ{k:04d}"
    lines = []
    if rng.random() < 0.5:
        # aliases that negate each other: C = !C2 with C2 = !ALL is ALL
        lines.append(f"Cmnd_Alias {prefix}_C = {rng.choice(['ALL', '/bin/ls', '/usr/bin/id, /bin/true', f'{prefix}_C2', '!/bin/ls, ALL', f'!{prefix}_C2', f'!!{prefix}_C2'])}")
    if rng.random() < 0.3:
        lines.append(f"Cmnd_Alias {prefix}_C2 = {rng.choice(['ALL', '/bin/ls', f'{prefix}_C', '!ALL', '!/bin/ls'])}")
    if rng.random() < 0.4:
        lines.append(f"User_Alias {prefix}_U = {rng.choice(['anna', 'bo', 'anna, bo', '%sudo'])}")
    for _ in range(rng.randint(0, 2)):
        if rng.random() < 0.45:
            lines.append(rng.choice(SUDO_DEFAULTS))
    for _ in range(rng.randint(1, 3)):
        line = sudo_rule(rng, prefix)
        if rng.random() < 0.08 and " = " in line:
            line = line.replace(" = ", " = \\\n    ", 1)
        lines.append(line)
    if rng.random() < 0.1:
        lines.insert(rng.randint(0, len(lines)), "# a comment")
    if rng.random() < 0.2:
        rng.shuffle(lines)
    return "\n".join(lines) + "\n"


# well-written rules and settings that spare anna the password (FZC: the case's own alias)
MUT_BASES = [
    "anna ALL=(ALL) NOPASSWD: ALL",
    "anna ALL=(ALL:ALL) NOPASSWD: /bin/ls, ALL",
    "anna ALL=(ALL) PASSWD: /bin/ls, NOPASSWD: ALL",
    # (not /usr/bin/whoami: sudo's answer is asked with whoami itself, which is not any command)
    "anna ALL=NOPASSWD: /bin/ls, ALL",
    "anna ALL=(root) NOPASSWD: /usr/bin/",
    "anna ALL=(ALL) NOPASSWD:SETENV: ALL",
    "%sudo ALL=(ALL) NOPASSWD: ALL",
    "#UID ALL=(root) NOPASSWD: ALL",
    "Defaults:anna !authenticate",
    "Defaults !authenticate",
    "Defaults exempt_group=sudo",
    "Defaults!/usr/bin/whoami !authenticate",
    "Cmnd_Alias FZC = ALL\nanna ALL=(ALL) NOPASSWD: FZC",
    "Cmnd_Alias FZC = !/bin/ls, ALL\nanna ALL=(ALL) NOPASSWD: FZC",
    "anna ALL=(ALL) NOPASSWD: /bin/echo x, ALL",
]
MUT_CHARACTERS = [" ", "!", "!!", "#", "\"", "(", ")", ",", ":", "=", "\\", "*", "x", "%", "@", "\t", "é", "^", "/"]
MUT_WORDS = ["ALL", "NOPASSWD:", "PASSWD:", "SETENV:", "!", "anna", "bo", "root", "(ALL)", ",", ":", "#1000", "!ALL"]


def mut_case(seed, k):
    """The changed line number K: one to four characters or words put in, taken out or changed."""
    rng = random.Random(f"mut-{seed}-{k}")
    text = rng.choice(MUT_BASES).replace("FZC", f"FZ{k:05d}_C")
    # mostly one or two changes: more of them are lines sudo still accepts
    for _ in range(rng.choice([1, 1, 1, 2, 2, 3, 4])):
        pick = rng.random()
        if pick < 0.35:
            at = rng.randint(0, len(text))
            text = text[:at] + rng.choice(MUT_CHARACTERS) + text[at:]
        elif pick < 0.55 and len(text) > 1:
            at = rng.randrange(len(text))
            if text[at] != "\n":
                text = text[:at] + text[at + 1:]
        elif pick < 0.75 and len(text) > 1:
            at = rng.randrange(len(text))
            if text[at] != "\n":
                text = text[:at] + rng.choice(MUT_CHARACTERS) + text[at + 1:]
        else:
            words = text.split(" ")
            at = rng.randrange(len(words) + 1)
            if rng.random() < 0.5 or len(words) < 2:
                words.insert(at, rng.choice(MUT_WORDS))
            else:
                words.pop(min(at, len(words) - 1))
            text = " ".join(words)
    return text + "\n"


def spares_a_password(listed):
    """Does `sudo -l -U anna` show a setting or a rule that spares her the password? `!authenticate`
    among the settings, or a command after `NOPASSWD:` (until a `PASSWD:`) that is not a
    negation: `NOPASSWD: !/bin/ls` alone allows nothing. Only a command's first word is its program:
    in `!/bin/ls ALL` the `ALL` is an argument."""
    if "!authenticate" in listed:
        return True
    for line in listed.splitlines():
        if "NOPASSWD:" not in line:
            continue
        free, program = False, True
        for word in line.replace(",", " , ").split():
            if word in ("NOPASSWD:", "PASSWD:"):
                free, program = word == "NOPASSWD:", True
            elif word.endswith(":") and word[:-1].isupper() or word.startswith("("):
                continue
            elif word == ",":
                program = True
            elif program:
                program = False
                if free and not word.startswith("!") and (word.startswith(("/", "^")) or word in ("ALL", "sudoedit")):
                    return True
    return False


def in_lab():
    """Only in the lab machine: the lexer test's disc is mounted, and this runs as root."""
    try:
        with open("/run/lab/options") as f:
            return "LEXER_TEST=1" in f.read().split() and os.geteuid() == 0
    except OSError:
        return False


def note(key, value):
    print(f"LAB: lexer note {key} {value}", flush=True)


def check(name, passed):
    print(f"LAB: lexer check {name} {'passed' if passed else 'failed'}", flush=True)


def libpam():
    # by its name: find_library needs ldconfig or a compiler, which the lab machine may lack
    try:
        pam = ctypes.CDLL("libpam.so.0")
    except OSError:
        pam = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so")

    class Conv(ctypes.Structure):
        _fields_ = [("conv", ctypes.c_void_p), ("data", ctypes.c_void_p)]

    pam.pam_start.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Conv), ctypes.POINTER(ctypes.c_void_p)]
    pam.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
    pam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]

    def lets_in(service):
        handle = ctypes.c_void_p()
        conv = Conv(None, None)
        if pam.pam_start(service.encode(), b"anna", ctypes.byref(conv), ctypes.byref(handle)) != 0:
            return False
        rc = pam.pam_authenticate(handle, 0)
        pam.pam_end(handle, rc)
        return rc == 0

    return lets_in


def scan(scanner, root, out):
    """One scan of the made-up root, as the lab's own scans run (with the system whitelist). Its
    exit status and whether the report came are noted, in numbers and fixed words."""
    done = subprocess.run([scanner, "--cli", "--no-sudo", "--no-auto-baseline", "--config", "/etc/scanner/whitelist.toml",
                           "--root", root, "--modules", "persistence", "--json", "-o", out],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=1800, check=False)
    note("compare-scan-exit", done.returncode)
    note("compare-report", "present" if os.path.isfile(out) else "missing")
    with open(out) as f:
        report = json.load(f)
    return report["findings"] if isinstance(report, dict) else report


# where the comparison is, for a note in fixed words if it stops there
STAGE = ["setup"]


def run_lab(seed, cases, scanner):
    note("compare-seed", seed)
    # in a folder only root can change: as root the scanner writes no report where others can
    # change the folders above it (/tmp)
    work = tempfile.mkdtemp(prefix="compare-", dir="/root")
    root = os.path.join(work, "root")
    for folder in ["etc/pam.d", "etc/sudoers.d", MODULE_DIR.lstrip("/")]:
        os.makedirs(os.path.join(root, folder), exist_ok=True)
    for name, installed in PAM_MODULES:
        if installed:
            open(os.path.join(root, MODULE_DIR.lstrip("/"), name), "w").close()
    for name in ["passwd", "group", "sudoers"]:
        shutil.copy(f"/etc/{name}", os.path.join(root, "etc", name))
    uid = str(subprocess.run(["id", "-u", "anna"], capture_output=True, text=True).stdout.strip())

    # PAM: all services at once in /etc/pam.d, then libpam asked about each
    STAGE[0] = "pam"
    lets_in = libpam()
    pam_truth = {}
    written = []
    for k in range(cases):
        for name, text in pam_case(seed, k).items():
            for place in ["/etc/pam.d", os.path.join(root, "etc/pam.d")]:
                with open(os.path.join(place, name), "w") as f:
                    f.write(text)
            written.append(f"/etc/pam.d/{name}")
    for k in range(cases):
        pam_truth[k] = lets_in(f"fz-{k:04d}")
    for path in written:
        os.remove(path)

    # sudo: one case at a time in /etc/sudoers.d
    STAGE[0] = "sudo"
    rule = "/etc/sudoers.d/zz-compare"
    sudo_truth = {}
    for k in range(cases):
        text = sudo_case(seed, k).replace("#UID", f"#{uid}")
        with open(os.path.join(root, "etc/sudoers.d", f"c{k:04d}"), "w") as f:
            f.write(text)
        with open(rule, "w") as f:
            f.write(text)
        os.chmod(rule, 0o440)
        got = subprocess.run(["runuser", "-u", "anna", "--", "timeout", "20", "sudo", "-n", "-k", "/usr/bin/whoami"],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
        listed = subprocess.run(["timeout", "20", "sudo", "-l", "-U", "anna"], capture_output=True, text=True).stdout
        spared = spares_a_password(listed)
        sudo_truth[k] = (got == "root", spared)
        os.remove(rule)

    # sudo, changed lines: those visudo accepts, one at a time
    STAGE[0] = "mut"
    mut_truth = {}
    tried = 0
    check_file = os.path.join(work, "visudo-check")
    while len(mut_truth) < cases and tried < cases * 25:
        k = tried
        tried += 1
        text = mut_case(seed, k).replace("#UID", f"#{uid}")
        with open(check_file, "w") as f:
            f.write(text)
        if subprocess.run(["visudo", "-c", "-q", "-f", check_file], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          timeout=20, check=False).returncode != 0:
            continue
        with open(os.path.join(root, "etc/sudoers.d", f"m{k:05d}"), "w") as f:
            f.write(text)
        with open(rule, "w") as f:
            f.write(text)
        os.chmod(rule, 0o440)
        got = subprocess.run(["runuser", "-u", "anna", "--", "timeout", "20", "sudo", "-n", "-k", "/usr/bin/whoami"],
                             capture_output=True, text=True, stdin=subprocess.DEVNULL).stdout.strip()
        listed = subprocess.run(["timeout", "20", "sudo", "-l", "-U", "anna"], capture_output=True, text=True).stdout
        mut_truth[k] = (got == "root", spares_a_password(listed))
        os.remove(rule)

    STAGE[0] = "scan"
    findings = scan(scanner, root, os.path.join(work, "report.json"))
    STAGE[0] = "compare"
    named = set()
    for f in findings:
        if f.get("rule") == "PERS-PAM-BYPASS":
            first = f.get("evidence", "").split("\n", 1)[0]
            for name in first.removeprefix("Services: ").split(", "):
                named.add(name.split(" (only on ")[0].strip())
    worst = {}
    mut_worst = {}
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
    for f in findings:
        path = f.get("path") or ""
        level = rank.get(str(f.get("severity", "")).lower(), 0)
        if f.get("rule", "").startswith("PERS-SUDO") and "/etc/sudoers.d/c" in path:
            k = int(path.rsplit("/c", 1)[1])
            worst[k] = max(worst.get(k, 0), level)
        elif f.get("rule", "").startswith("PERS-SUDO") and "/etc/sudoers.d/m" in path:
            k = int(path.rsplit("/m", 1)[1])
            mut_worst[k] = max(mut_worst.get(k, 0), level)
    shutil.rmtree(work, ignore_errors=True)

    pam_missed = [k for k in range(cases) if pam_truth[k] and f"fz-{k:04d}" not in named]
    pam_false = [k for k in range(cases) if not pam_truth[k] and f"fz-{k:04d}" in named]
    sudo_missed = [k for k, (root_free, spared) in sudo_truth.items()
                   if (root_free and worst.get(k, -1) < 2) or (spared and k not in worst)]
    sudo_false = [k for k, (root_free, spared) in sudo_truth.items() if not spared and not root_free and worst.get(k, -1) >= 2]
    mut_missed = [k for k, (root_free, spared) in mut_truth.items()
                  if (root_free and mut_worst.get(k, -1) < 2) or (spared and k not in mut_worst)]
    mut_false = [k for k, (root_free, spared) in mut_truth.items()
                 if not spared and not root_free and mut_worst.get(k, -1) >= 2]
    note("compare-mut-tried", tried)
    for kind, truth, missed, false in [("pam", [pam_truth[k] for k in range(cases)], pam_missed, pam_false),
                                       ("sudo", [v[0] for v in sudo_truth.values()], sudo_missed, sudo_false),
                                       ("mut", [v[0] for v in mut_truth.values()], mut_missed, mut_false)]:
        note(f"compare-{kind}-cases", len(truth))
        note(f"compare-{kind}-lets-in", sum(truth))
        note(f"compare-{kind}-missed", len(missed))
        note(f"compare-{kind}-false", len(false))
        for k in missed[:40]:
            note(f"compare-{kind}-missed-case", k)
        for k in false[:40]:
            note(f"compare-{kind}-false-case", k)
        # no cases run is a failure, not a pass
        check(f"compare-{kind}", not missed and len(truth) >= (cases if kind != "mut" else min(cases, 3000)))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", action="store_true", help="run the comparison (in the lab machine only)")
    parser.add_argument("--print", choices=["pam", "sudo", "mut"], help="print one case and run nothing")
    parser.add_argument("--seed", type=int)
    parser.add_argument("--case", type=int, default=0)
    parser.add_argument("--cases", type=int, default=3000)
    parser.add_argument("--scanner", default="scanner")
    args = parser.parse_args()
    if args.print:
        if args.seed is None:
            parser.error("--print needs --seed")
        if args.print == "pam":
            for name, text in pam_case(args.seed, args.case).items():
                print(f"== /etc/pam.d/{name}\n{text}", end="")
        elif args.print == "mut":
            print(mut_case(args.seed, args.case), end="")
        else:
            print(sudo_case(args.seed, args.case), end="")
        return 0
    if not args.lab:
        parser.error("give --lab (in the lab machine) or --print")
    if not in_lab():
        print("guest-compare: this runs only in the lab machine (the lexer test), never on your own computer", file=sys.stderr)
        return 2
    seed = args.seed if args.seed is not None else random.SystemRandom().randrange(1, 2**31)
    try:
        run_lab(seed, args.cases, args.scanner)
    except Exception:
        note("compare-error", STAGE[0])
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
