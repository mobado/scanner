"""Random PAM stacks, sudo rules, account lines, apt settings, /etc/environment and environment.d
files, judged by the real libpam, sudo, glibc, apt, pam_env and systemd and by the scanner.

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

passwd: one line per case, made up from the ways glibc reads an account (blanks, `+` and `-` before
an id, four to nine fields, blanks before the line, `+name` lines of NIS). All are put in one file,
which glibc reads in a mount namespace of its own (the machine's /etc/passwd stays as it is); the
UID each name has to glibc (`pwd`) is compared with the one the scanner's inventory gives it. Any
difference fails, and a name that is root to glibc and not to the scanner is missed.

apt: one apt.conf.d file per case, a hook or a program setting spelled as apt allows (a name quoted
whole or in parts or with `%xx`, a value with or without quotes, lists, blocks, comments) and
changed in up to two places. `apt-config dump` reads each alone; a case where apt accepts the file
and sets a hook (`…Invoke…`, `Pre-Install-Pkgs`) or a program (`Dir::Bin::…`) to /opt/hk is a hook.
Missed: the scanner's PERS-APT-HOOK or PERS-APT-BIN says nothing about that file.

env: one /etc/environment per case, a JAVA_TOOL_OPTIONS line whose value holds blanks, `;`, `&&`,
`#`, quotes, `export` or a line continued with `\\`, between other lines. The real pam_env (libpam
with a service of its own in a folder of the comparison, pam_start_confdir, so /etc/pam.d is not
touched) reads each file and says what JAVA_TOOL_OPTIONS is; a value with a `-javaagent:` word is a
hook. Each case is scanned in a root of its own, since /etc/environment is one file. Missed: the
scanner's PERS-ENV-INJECT says nothing about the file.

envd: one environment.d file per case, an LD_AUDIT line between other lines, with comments that
end in `\\`, quotes that are never closed, a `\\` as the file's last character, no line end at the
end, `$NAME` and `${NAME:-…}`. systemd's own generator (30-systemd-environment-d-generator, given
the case alone in an XDG_CONFIG_HOME of the comparison) says what LD_AUDIT is; the scanner reads all
cases at once, each in its own file of /etc/environment.d, and its PERS-ENV-INJECT names the whole
value it read ("loads the audit library VALUE"). The whole values are compared: any difference, a
value the scanner lacks or one it has that systemd does not set, is missed.

Only fixed lines come out ("LAB: lexer check compare-pam passed|failed", "LAB: lexer note
compare-… NUMBER"). The cases are made from the seed alone, so a case that a run names by its
number is printed again, without running anything, by

    python3 -I guest-compare.py --print pam|sudo|mut|passwd|apt|env|envd --seed N --case K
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
PAM_DEBUG_ANSWERS = ["success", "success", "auth_err", "ignore", "module_unknown", "perm_denied", "new_authtok_reqd",
                     "incomplete", "maxtries", "user_unknown", "authinfo_unavail", "bogus", "AUTH_ERR"]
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
    # pam_debug answers its first auth= (success when it names no return value)
    if "pam_debug" in name and rng.random() < 0.7:
        for _ in range(rng.choice([1, 1, 1, 2])):
            name += " " + rng.choice(["auth=", "auth=", "cred="]) + rng.choice(PAM_DEBUG_ANSWERS)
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
    # a continued line, a quote before a comment sign, an alias line of more than one part (0.40.65)
    "anna ALL=(ALL) CWD=/tmp\\\nNOPASSWD: ALL",
    "anna ALL=(ALL) NOPASSWD: /bin/echo \", ALL# x",
    "Cmnd_Alias FZC = /bin/\"ls : FZC_B = ALL\nanna ALL=(ALL) NOPASSWD: FZC_B",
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


# ids as glibc may read them, and as it does not (`0x0`, past 32 bits, a blank after the number)
PW_IDS = ["0", "0", "0", " 0", "\t0", "-0", "+0", "00", "000", "0x0", "0 ", "- 0", "+-0", "", "1000", "1000", "-1",
          "4294967295", "4294967296", "18446744073709551616", "1e3", "07", " +0", "-00"]
PW_LEADS = ["", "", "", "", " ", "\t", "  "]


def passwd_case(seed, k):
    """The account line of case K, for the name pwK (or +pwK and -pwK, NIS's)."""
    rng = random.Random(f"passwd-{seed}-{k}")
    name = f"pw{k:04d}"
    if rng.random() < 0.06:
        name = rng.choice("+-") + name
        if rng.random() < 0.5:
            return rng.choice(PW_LEADS) + name
    fields = [name, rng.choice(["x", "x", "", "*", "!"]), rng.choice(PW_IDS), rng.choice(PW_IDS), "",
              rng.choice(["/root", "/home/x", ""]), rng.choice(["/bin/bash", "/bin/sh", ""])]
    count = rng.choice([3, 4, 4, 5, 6, 7, 7, 7, 7, 8, 9])
    fields += ["more"] * max(0, count - 7)
    return rng.choice(PW_LEADS) + ":".join(fields[:count])


# apt's hook and program settings, and the folder each value is in
APT_HOOKS = ["APT::Update::Pre-Invoke", "APT::Update::Post-Invoke-Success", "DPkg::Post-Invoke", "DPkg::Pre-Invoke",
             "DPkg::Pre-Install-Pkgs", "Dir::Bin::gzip", "Dir::Bin::dpkg", "Acquire::Retries"]
APT_CHANGES = ["\"", ";", "{", "}", ":", "::", "%", "%2d", " ", "\n", "/", "#", "//", "\t"]


def apt_word(rng, word):
    """A name or value spelled as apt also reads it: quoted whole or in parts, or with `%xx`."""
    pick = rng.random()
    if pick < 0.2:
        return f'"{word}"'
    if pick < 0.35 and "::" in word:
        parts = word.split("::")
        at = rng.randrange(len(parts))
        parts[at] = f'"{parts[at]}"'
        return "::".join(parts)
    if pick < 0.5:
        return "".join(f"%{ord(c):02x}" if c in "-/ " and rng.random() < 0.5 else c for c in word)
    return word


def apt_case(seed, k):
    """The apt.conf.d file of case K: a hook or program setting for /opt/hkK in one of apt's forms."""
    rng = random.Random(f"apt-{seed}-{k}")
    name = rng.choice(APT_HOOKS)
    value = f"/opt/hk{k:05d}" + rng.choice(["", "", " --x", ";true"])
    quoted = rng.random() < 0.6 or " " in value or ";" in value
    shown = f'"{value}"' if quoted else apt_word(rng, value)
    form = rng.randrange(5)
    if form == 0:
        text = f"{apt_word(rng, name)} {shown};"
    elif form == 1:
        text = f"{apt_word(rng, name)} {{ {shown}; }};"
    elif form == 2:
        text = f"{apt_word(rng, name)}:: {shown};"
    else:
        parent, leaf = name.rsplit("::", 1)
        inner = f"{apt_word(rng, leaf)}{'::' if form == 4 else ''} {shown};"
        text = f"{apt_word(rng, parent)} {{ {inner} }};"
    text = rng.choice(["", "// a comment\n", "/* x */ ", "Acquire::Retries \"3\";\n"]) + text
    for _ in range(rng.choice([0, 0, 1, 1, 2])):
        at = rng.randint(0, len(text))
        if rng.random() < 0.7:
            text = text[:at] + rng.choice(APT_CHANGES) + text[at:]
        elif at < len(text):
            text = text[:at] + text[at + 1:]
    return text + "\n"


def apt_hook(dump, base=()):
    """Does `apt-config dump` set, to a value that is not empty, a name the scanner's apt checks judge
    (a hook, Dir::Bin… or APT::Compressor::…::Binary)? Empty values are the dump's parent nodes; the
    lines of `base` (the dump with no file at all: apt's own defaults) are not the file's."""
    base = set(base)
    for line in dump.splitlines():
        if line in base:
            continue
        key, _, value = line.partition(" ")
        lower = key.rstrip(":").lower()
        named = ("invoke" in lower or ("pre-install-pkgs" in lower and "tools::options" not in lower)
                 or lower.startswith("dir::bin")
                 or (lower.startswith("apt::compressor::") and lower.endswith("::binary")))
        if named and value not in ('"";', ""):
            return True
    return False


# the pieces a JAVA_TOOL_OPTIONS value is made of: words, separators of the shell that pam_env does
# not know, comments, quotes and line ends
ENV_PIECES = [" ", " ", "  ", "\t", ";", "&&", "||", "#", " #", "\"", "'", "\\\n", "\\", "-Xmx1g", "-Dx=1",
              "$X", "${X}", "=", "x", "\\ ", "|"]
ENV_OTHER = ["", "", "# a comment\n", "LANG=C.UTF-8\n", "PATH=\"/usr/bin:/bin\"\n", "A=1 \\\n", "\n",
             "export B=2\n", "  # x\n"]


def env_case(seed, k):
    """The /etc/environment of case K: a JAVA_TOOL_OPTIONS line naming /tmp/agK.jar."""
    rng = random.Random(f"env-{seed}-{k}")
    agent = f"-javaagent:/tmp/ag{k:05d}.jar"
    pieces = [agent] + [rng.choice(ENV_PIECES) for _ in range(rng.choice([0, 1, 2, 3, 4]))]
    rng.shuffle(pieces)
    value = "".join(pieces)
    quote = rng.choice(["", "", "\"", "'"])
    if quote and rng.random() < 0.8:
        value = quote + value + quote
    elif quote:
        value = quote + value
    lead = rng.choice(["", "", "", "export ", "export  ", " ", "\t", "export\t"])
    equals = rng.choice(["=", "=", "=", "= ", " ="])
    line = f"{lead}JAVA_TOOL_OPTIONS{equals}{value}"
    return rng.choice(ENV_OTHER) + line + rng.choice(["\n", "\n", "", " \\\n", "\nJAVA_TOOL_OPTIONS=\n"]) + rng.choice(ENV_OTHER)


def env_hook(value):
    """Does pam_env's value of JAVA_TOOL_OPTIONS load a Java agent (a word `-javaagent:…`)?"""
    return value is not None and any(word.startswith("-javaagent:") for word in value.split())


# the pieces of an environment.d case: an LD_AUDIT value, and the lines around it
ENVD_PIECES = ["/opt/au", "/opt/au", "x", " ", "  ", "\t", ":", "#", ";", "\\", "\\\n", "\"", "'", "$CMPA", "${CMPA}",
               "${CMPA:-/opt/d}", "${CMPB:+/opt/e}", "$", "=", "y z", "$CMPX"]
ENVD_OTHER = ["", "", "CMPA=/opt/a\n", "# c \\\n", "; c\n", "\n", "  \n", "CMPB=1\n", "#c\\\n", "export X=1\n",
              "CMPA=\"/opt/q r\"\n"]
ENVD_GENERATOR = "/usr/lib/systemd/user-environment-generators/30-systemd-environment-d-generator"


def envd_case(seed, k):
    """The environment.d file of case K: an LD_AUDIT line in one of the forms systemd reads."""
    rng = random.Random(f"envd-{seed}-{k}")
    value = "".join(rng.choice(ENVD_PIECES) for _ in range(rng.choice([1, 2, 3, 4, 5])))
    quote = rng.choice(["", "", "\"", "'"])
    if quote:
        value = quote + value + (quote if rng.random() < 0.6 else "")
    line = rng.choice(["", "", " ", "\t"]) + "LD_AUDIT" + rng.choice(["=", "=", " = ", "= "]) + value
    text = rng.choice(ENVD_OTHER) + rng.choice(ENVD_OTHER) + line
    return text + rng.choice(["\n", "\n", "", "\\", " \\\n", "\n# c \\", "\nLD_AUDIT=\n"]) + rng.choice(["", "", "\n"])


def systemd_value(printed):
    """A value as the generator prints it: bare, or in double quotes with `\\` escapes (`\\"`,
    `\\\\`, `\\$`, `\\n`, `\\t`, `\\xNN`, octal)."""
    if not (len(printed) >= 2 and printed.startswith('"') and printed.endswith('"')):
        return printed
    inner, out, at = printed[1:-1], [], 0
    named = {"n": "\n", "t": "\t", "r": "\r", "a": "\a", "b": "\b", "f": "\f", "v": "\v"}
    while at < len(inner):
        c = inner[at]
        if c != "\\" or at + 1 == len(inner):
            out.append(c)
            at += 1
            continue
        nxt = inner[at + 1]
        if nxt == "x" and at + 3 < len(inner) + 1:
            out.append(chr(int(inner[at + 2:at + 4], 16)))
            at += 4
        elif nxt in "01234567" and at + 4 <= len(inner):
            out.append(chr(int(inner[at + 1:at + 4], 8)))
            at += 4
        else:
            out.append(named.get(nxt, nxt))
            at += 2
    return "".join(out)


def generator_value(folder, text):
    """What systemd's generator sets LD_AUDIT to for the file `text` alone, or None."""
    place = os.path.join(folder, "environment.d")
    os.makedirs(place, exist_ok=True)
    with open(os.path.join(place, "50-case.conf"), "w") as f:
        f.write(text)
    done = subprocess.run([ENVD_GENERATOR], env={"XDG_CONFIG_HOME": folder, "PATH": "/usr/bin:/bin", "HOME": "/nonexistent"},
                          capture_output=True, text=True, errors="replace", timeout=20, check=False)
    # a value may hold a line end only inside quotes, where it is printed as `\\n`
    for line in done.stdout.splitlines():
        if line.startswith("LD_AUDIT="):
            return systemd_value(line[len("LD_AUDIT="):])
    return None


def envd_names_a_library(value):
    """Does an LD_AUDIT value name anything: not blank, and more than `:` and spaces?"""
    return bool(value.strip()) and any(part for part in value.replace(":", " ").split(" "))


def envd_scanned(evidence):
    """The value PERS-ENV-INJECT names for LD_AUDIT in a finding's evidence, or None."""
    marker = "\u2190 every program loads the audit library "
    return evidence.split(marker, 1)[1] if marker in evidence else None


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


def pam_env_reader(folder):
    """pam_env as libpam runs it (readenv=1, the system's pam_env.conf left out), in a service of
    its own in `folder`: the value it gives JAVA_TOOL_OPTIONS for the file `folder`/environment."""
    try:
        pam = ctypes.CDLL("libpam.so.0")
    except OSError:
        pam = ctypes.CDLL(ctypes.util.find_library("pam") or "libpam.so")

    class Conv(ctypes.Structure):
        _fields_ = [("conv", ctypes.c_void_p), ("data", ctypes.c_void_p)]

    pam.pam_start_confdir.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.POINTER(Conv), ctypes.c_char_p,
                                      ctypes.POINTER(ctypes.c_void_p)]
    pam.pam_setcred.argtypes = [ctypes.c_void_p, ctypes.c_int]
    pam.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
    pam.pam_getenv.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
    pam.pam_getenv.restype = ctypes.c_char_p
    open(os.path.join(folder, "empty"), "w").close()
    with open(os.path.join(folder, "envsvc"), "w") as f:
        f.write(f"auth required pam_env.so conffile={folder}/empty envfile={folder}/environment readenv=1 user_readenv=0\n")

    def value(text):
        with open(os.path.join(folder, "environment"), "w") as f:
            f.write(text)
        handle = ctypes.c_void_p()
        conv = Conv(None, None)
        if pam.pam_start_confdir(b"envsvc", b"anna", ctypes.byref(conv), folder.encode(), ctypes.byref(handle)) != 0:
            raise OSError("pam_start_confdir")
        rc = pam.pam_setcred(handle, 2)  # PAM_ESTABLISH_CRED
        got = pam.pam_getenv(handle, b"JAVA_TOOL_OPTIONS")
        pam.pam_end(handle, rc)
        if rc != 0:
            raise OSError("pam_setcred")
        return got.decode(errors="replace") if got is not None else None

    return value


def env_named(scanner, root):
    """Does a scan of `root` (its /etc/environment alone) name the file in PERS-ENV-INJECT?"""
    out = os.path.join(root, "..", "env-report.json")
    subprocess.run([scanner, "--cli", "--no-sudo", "--no-auto-baseline", "--config", "/etc/scanner/whitelist.toml",
                    "--root", root, "--modules", "persistence", "--json", "-o", out],
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=600, check=False)
    with open(out) as f:
        report = json.load(f)
    os.remove(out)
    findings = report["findings"] if isinstance(report, dict) else report
    return any(f.get("rule") == "PERS-ENV-INJECT" and f.get("evidence", "").split("\n", 1)[0] == "/etc/environment"
               for f in findings)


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
    uid = str(subprocess.run(["id", "-u", "anna"], capture_output=True, text=True, errors="replace").stdout.strip())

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
                             capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL).stdout.strip()
        listed = subprocess.run(["timeout", "20", "sudo", "-l", "-U", "anna"], capture_output=True, text=True, errors="replace").stdout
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
                             capture_output=True, text=True, errors="replace", stdin=subprocess.DEVNULL).stdout.strip()
        listed = subprocess.run(["timeout", "20", "sudo", "-l", "-U", "anna"], capture_output=True, text=True, errors="replace").stdout
        mut_truth[k] = (got == "root", spares_a_password(listed))
        os.remove(rule)

    # passwd: all lines in one file, read by glibc in a mount namespace of its own
    STAGE[0] = "passwd"
    other = os.path.join(work, "other")
    os.makedirs(os.path.join(other, "etc/apt/apt.conf.d"), exist_ok=True)
    os.makedirs(os.path.join(other, "var/lib/dpkg"), exist_ok=True)
    open(os.path.join(other, "var/lib/dpkg/status"), "w").close()
    lines = ["root:x:0:0:root:/root:/bin/bash"] + [passwd_case(seed, k) for k in range(cases)]
    with open(os.path.join(other, "etc/passwd"), "w") as f:
        f.write("\n".join(lines) + "\n")
    shutil.copy("/etc/group", os.path.join(other, "etc/group"))
    ask = ("import json, pwd\nprint(json.dumps({p.pw_name: p.pw_uid & 0xffffffff for p in pwd.getpwall()}))")
    said = subprocess.run(["unshare", "-m", "sh", "-c", 'mount --bind "$0" /etc/passwd && exec python3 -I -c "$1"',
                           os.path.join(other, "etc/passwd"), ask], capture_output=True, text=True, errors="replace", timeout=120, check=False)
    glibc = json.loads(said.stdout or "{}")
    names = [f"{lead}pw{k:04d}" for k in range(cases) for lead in ["", "+", "-"]]
    passwd_truth = {name: glibc.get(name) for name in names if name in glibc or not name.startswith(("+", "-"))}

    # apt: one file per case, read by apt-config alone
    STAGE[0] = "apt"
    empty = os.path.join(work, "no-parts")
    os.makedirs(empty, exist_ok=True)
    alone = os.path.join(work, "apt-case.conf")
    with open(alone, "w") as f:
        f.write(f'Dir::Etc::Parts "{empty}";\n')
    base = subprocess.run(["apt-config", "dump"], env={"APT_CONFIG": alone, "PATH": "/usr/bin:/bin"},
                          capture_output=True, text=True, errors="replace", timeout=20, check=False).stdout.splitlines()
    apt_truth = {}
    for k in range(cases):
        text = apt_case(seed, k)
        with open(os.path.join(other, "etc/apt/apt.conf.d", f"a{k:05d}"), "w") as f:
            f.write(text)
        with open(alone, "w") as f:
            f.write(f'Dir::Etc::Parts "{empty}";\n' + text)
        dumped = subprocess.run(["apt-config", "dump"], env={"APT_CONFIG": alone, "PATH": "/usr/bin:/bin"},
                                capture_output=True, text=True, errors="replace", timeout=20, check=False)
        # None: apt refuses the whole file (a syntax error), so a hook in it is neither missed nor false
        apt_truth[k] = apt_hook(dumped.stdout, base) if dumped.returncode == 0 and "\nE: " not in "\n" + dumped.stderr else None

    # env: one /etc/environment per case, read by pam_env, then scanned in a root of its own
    STAGE[0] = "env"
    env_cases = max(1, cases // 3)
    reader_folder = os.path.join(work, "pamenv")
    os.makedirs(reader_folder, exist_ok=True)
    read_env = pam_env_reader(reader_folder)
    env_truth = {}
    env_texts = {}
    for k in range(env_cases):
        env_texts[k] = env_case(seed, k)
        env_truth[k] = env_hook(read_env(env_texts[k]))

    # envd: one environment.d file per case, read by systemd's generator alone
    STAGE[0] = "envd"
    envd_cases = max(1, cases // 3)
    envd_folder = os.path.join(work, "envd-config")
    envd_root = os.path.join(work, "envdroot")
    os.makedirs(os.path.join(envd_root, "etc/environment.d"), exist_ok=True)
    with open(os.path.join(envd_root, "etc/passwd"), "w") as f:
        f.write("root:x:0:0:root:/root:/bin/bash\n")
    envd_truth = {}
    for k in range(envd_cases):
        text = envd_case(seed, k)
        with open(os.path.join(envd_root, "etc/environment.d", f"e{k:05d}.conf"), "w") as f:
            f.write(text)
        envd_truth[k] = generator_value(envd_folder, text)

    STAGE[0] = "scan"
    findings = scan(scanner, root, os.path.join(work, "report.json"))
    other_report = os.path.join(work, "other.json")
    other_findings = scan(scanner, other, other_report)
    with open(other_report) as f:
        whole = json.load(f)
    scanner_uids = {a.get("name"): a.get("uid") for a in (whole.get("inventory", {}).get("accounts", []) if isinstance(whole, dict) else [])}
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
    apt_named = set()
    for f in other_findings:
        path = f.get("path") or ""
        if f.get("rule") in ("PERS-APT-HOOK", "PERS-APT-BIN") and "/etc/apt/apt.conf.d/a" in path:
            apt_named.add(int(path.rsplit("/a", 1)[1]))
    envd_said = {}
    for f in scan(scanner, envd_root, os.path.join(work, "envd.json")):
        evidence = f.get("evidence", "")
        first, _, rest = evidence.partition("\n")
        if f.get("rule") == "PERS-ENV-INJECT" and first.startswith("/etc/environment.d/e"):
            k = int(first.rsplit("/e", 1)[1].split(".", 1)[0])
            envd_said[k] = envd_scanned(rest)
    env_root = os.path.join(work, "envroot")
    os.makedirs(os.path.join(env_root, "etc"), exist_ok=True)
    env_said = {}
    for k in range(env_cases):
        with open(os.path.join(env_root, "etc/environment"), "w") as f:
            f.write(env_texts[k])
        env_said[k] = env_named(scanner, env_root)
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
    # passwd: the case number of each name; root to glibc and not to the scanner is missed, any
    # other difference counts as false
    number = {name: int(name.lstrip("+-")[2:]) for name in passwd_truth}
    passwd_missed = sorted({number[n] for n, uid in passwd_truth.items() if uid == 0 and scanner_uids.get(n) != 0})
    passwd_false = sorted({number[n] for n, uid in passwd_truth.items() if scanner_uids.get(n) != uid} - set(passwd_missed))
    apt_missed = [k for k, hook in apt_truth.items() if hook and k not in apt_named]
    apt_false = [k for k, hook in apt_truth.items() if hook is False and k in apt_named]
    # envd: the whole value; one of only blanks or only `:` and spaces names no library, which the
    # scanner rightly leaves out
    meaningful = {k: v for k, v in envd_truth.items() if v is not None and envd_names_a_library(v)}
    envd_missed = sorted(k for k in envd_truth if envd_said.get(k) != meaningful.get(k))
    env_missed = [k for k, hook in env_truth.items() if hook and not env_said[k]]
    env_false = [k for k, hook in env_truth.items() if not hook and env_said[k]]
    note("compare-mut-tried", tried)
    for kind, truth, missed, false in [("pam", [pam_truth[k] for k in range(cases)], pam_missed, pam_false),
                                       ("sudo", [v[0] for v in sudo_truth.values()], sudo_missed, sudo_false),
                                       ("mut", [v[0] for v in mut_truth.values()], mut_missed, mut_false),
                                       ("passwd", [uid == 0 for uid in passwd_truth.values()], passwd_missed, passwd_false),
                                       ("apt", [v is True for v in apt_truth.values()], apt_missed, apt_false),
                                       ("env", list(env_truth.values()), env_missed, env_false),
                                       ("envd", [k in meaningful for k in envd_truth], envd_missed, [])]:
        note(f"compare-{kind}-cases", len(truth))
        note(f"compare-{kind}-lets-in", sum(truth))
        note(f"compare-{kind}-missed", len(missed))
        note(f"compare-{kind}-false", len(false))
        for k in missed[:40]:
            note(f"compare-{kind}-missed-case", k)
        for k in false[:40]:
            note(f"compare-{kind}-false-case", k)
        # no cases run is a failure, not a pass; for passwd any difference fails
        enough = len(truth) >= {"mut": min(cases, 3000), "env": max(1, cases // 3), "envd": max(1, cases // 3)}.get(kind, cases)
        check(f"compare-{kind}", not missed and enough and not (kind == "passwd" and false))


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--lab", action="store_true", help="run the comparison (in the lab machine only)")
    parser.add_argument("--print", choices=["pam", "sudo", "mut", "passwd", "apt", "env", "envd"], help="print one case and run nothing")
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
        elif args.print == "passwd":
            print(passwd_case(args.seed, args.case))
        elif args.print == "apt":
            print(apt_case(args.seed, args.case), end="")
        elif args.print == "env":
            print(env_case(args.seed, args.case), end="")
        elif args.print == "envd":
            print(envd_case(args.seed, args.case), end="")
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
