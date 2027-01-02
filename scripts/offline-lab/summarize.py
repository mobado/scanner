#!/usr/bin/env python3
"""Writes summary.txt for the reports the offline lab brought back.  python3 -I summarize.py FOLDER

FOLDER holds raw/<run>/{report.json,before.json,console.log} and raw/series-*.txt, which come
from an account that may have been taken over: everything in them is data a sample controls.
The summary therefore holds only what can be checked here: the sample's SHA-256 (64 hexadecimal
characters), a family name of letters, digits and . _ - (at most 40), who ran it (two fixed
phrases), rules by their id (capitals, digits and -) with a severity from a fixed list, and
counts. No text of the reports is ever copied: no titles, no evidence, no command lines.

    python3 -I summarize.py --clean clean-programs.txt FOLDER

is the false-alarm test: the runs are those of ordinary programs, in the order of the list, and
the test passes only when none of them got a Critical or High finding (exit code 1 otherwise).

    python3 -I summarize.py --desktops kde,gnome FOLDER

is the desktop false-alarm test: one run per desktop, in that order, each with a scan right
after login, one after a restart and one after apt-get upgrade. It passes only when no scan of
any desktop has a Critical or High finding. Each desktop also gets summary-<desktop>.txt.

    python3 -I summarize.py --helper kde,gnome,xfce FOLDER

is the test of the scanner's pkexec helper: for each desktop and check, only "passed" or
"failed". A check whose line is missing failed.
"""
import hashlib
import ipaddress
import json
import pathlib
import re
import sys

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RULE = re.compile(r"[A-Z0-9-]{1,40}")
FAMILY = re.compile(r"[A-Za-z0-9._-]{1,40}")
RUN = re.compile(r"[A-Za-z0-9-]{1,45}")
STARTED = re.compile(rb"LAB: starting ([0-9a-f]{64}) as (anna|root)\b")
EARLIER = re.compile(r"^sample ([0-9a-f]{64}) family ([A-Za-z0-9._-]{1,40}) ran as ", re.M)
IN_A_SERIES = re.compile(r"^([A-Za-z0-9._-]{1,40})  ([0-9a-f]{64})$", re.M)
MOST = 40 * 1024 * 1024
MOST_DEEP = 32
WHO = {b"anna": "a normal user", b"root": "root"}
# what the machine found the file to be, when it started nothing (guest-detonate.sh, kind())
FILE_KIND = re.compile(rb"^LAB: file ([0-9a-f]{64}) is (x86-64|x86|another-processor|not-linux|not-elf|not-a-program)\r?$", re.M)
NOTHING_RUN = re.compile(rb"^LAB: nothing to run\r?$", re.M)
KIND_WORDS = {b"x86-64": "a 64-bit x86 program", b"x86": "a 32-bit program", b"another-processor": "a program for another processor",
              b"not-linux": "a program for another system", b"not-elf": "not a program", b"not-a-program": "not a program"}


def too_deep(value):
    level = [value]
    for _ in range(MOST_DEEP):
        level = [child for item in level if isinstance(item, (dict, list)) for child in (item.values() if isinstance(item, dict) else item)]
        if not level:
            return False
    return True


def regular(path):
    """The bytes of a regular file of a size to be expected, or None."""
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MOST:
            return None
        return path.read_bytes()
    except OSError:
        return None


def load(path):
    """The report as a dict, or None when it is missing, broken or nested deeper than a report is."""
    data = regular(path)
    if data is None:
        return None
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list) or too_deep(parsed):
        return None
    parsed["findings"] = [f for f in parsed["findings"] if isinstance(f, dict)]
    return parsed


def identity(finding):
    """What tells two findings apart, for comparing; never printed."""
    return tuple(str(finding.get(key)) for key in ("rule", "title", "severity"))


def counted(findings):
    """{(severity, rule): number} of the findings whose rule and severity have the plain forms."""
    counts = {}
    for finding in findings:
        rule, severity = finding.get("rule"), str(finding.get("severity", "")).lower()
        if isinstance(rule, str) and RULE.fullmatch(rule) and severity in SEVERITIES:
            counts[(severity, rule)] = counts.get((severity, rule), 0) + 1
    return counts


# ---- what the sample did, in words of a fixed vocabulary only ----
# Names, paths and command lines are free text a sample controls. They are never copied: each is
# only sorted into a class, and what is printed is the name of the class.
PATH = re.compile(r"/[A-Za-z0-9._@+:/-]{1,300}")
SYSTEM_NAMES = frozenset("""sshd ssh systemd init bash sh dash zsh cron crond atd apache2 httpd nginx kworker kthreadd
python python3 perl udevd dbus-daemon rsyslogd agetty login sudo su nc ncat wget curl ls ps top netstat ss cat
bin busybox getty syslogd klogd watchdog mysqld php-fpm ntpd dhclient NetworkManager systemd-resolved http https""".split())
KINDS = ["connections", "home_programs", "local_programs", "persistence_files", "suid", "units", "enabled_units", "accounts",
         "ssh_keys", "addons", "shell_addons"]


def path_class(path):
    """The class of a path, from a fixed list; None when it is not a plain path at all."""
    if not isinstance(path, str):
        return None
    deleted = path.endswith(" (deleted)")
    path = path.removesuffix(" (deleted)")
    if not PATH.fullmatch(path):
        return None
    parts = path.split("/")
    home = parts[1] == "home" and len(parts) > 3
    if home and parts[3] == "Downloads":
        kind = "download folder"
    elif home and parts[3] == ".cache":
        kind = "cache folder"
    elif home and parts[3] in (".config", ".local", ".ssh") or path.startswith("/root/"):
        kind = "settings folder"
    elif home and parts[-1].startswith("."):
        kind = "hidden file in a home folder"
    elif home:
        kind = "home folder"
    elif path.startswith(("/tmp/", "/var/tmp/", "/dev/shm/", "/run/user/")):
        kind = "temp folder"
    elif path.startswith(("/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/opt/", "/snap/")):
        kind = "system folder"
    elif path.startswith("/etc/"):
        kind = "etc"
    elif path.startswith(("/proc/", "/dev/", "/run/", "/var/", "/sys/", "/mnt/", "/media/")):
        kind = "the " + path.split("/")[1] + " folder"
    else:
        kind = "another place"
    return kind + (", deleted" if deleted else "")


def name_shape(name):
    """What a file name is like, from a fixed list (or one of a short list of system names)."""
    if not isinstance(name, str) or not name:
        return "empty"
    if re.fullmatch(r"[0-9a-f]{32,64}(\.elf)?", name):
        return "hash-like"
    if name in SYSTEM_NAMES:
        return f"the name {name}"
    if name.startswith("."):
        return "hidden" if re.fullmatch(r"\.[A-Za-z0-9._-]{1,40}", name) else "hidden, odd characters"
    return "plain name" if re.fullmatch(r"[A-Za-z0-9._-]{1,40}", name) else "odd characters"


def described(path):
    """'temp folder, hash-like' for a path, or 'not a plain path'."""
    kind = path_class(path)
    if kind is None:
        return "not a plain path"
    return f"{kind}, {name_shape(path.removesuffix(' (deleted)').rsplit('/', 1)[-1])}"


def address(value):
    try:
        ip = ipaddress.ip_address(value)
    except (ValueError, TypeError):
        return None, None
    return str(ip), ("public" if ip.is_global else "private or reserved")


def port(value):
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= 65535 else None


def inventory(report):
    return report.get("inventory") if isinstance(report.get("inventory"), dict) else {}


def keys_of(value):
    if isinstance(value, dict):
        return [k for k in value if isinstance(k, str)]
    if isinstance(value, list):
        return [x for x in value if isinstance(x, str)]
    return []


def connection_lines(after, before):
    def key(c):
        return (c.get("proto"), c.get("state"), c.get("remote_addr"), c.get("remote_port"), c.get("exe"))
    seen = {key(c) for c in before if isinstance(c, dict)}
    out = []
    for c in after:
        if not isinstance(c, dict) or key(c) in seen:
            continue
        proto, state = c.get("proto"), c.get("state")
        if proto not in ("tcp", "tcp6", "udp", "udp6", "raw", "raw6") or not isinstance(state, str) or not re.fullmatch(r"[A-Z_]{1,12}", state):
            continue
        ip, scope = address(c.get("remote_addr"))
        local, remote = port(c.get("local_port")), port(c.get("remote_port"))
        if c.get("listening") is True:
            what = f"listening on port {local}"
        elif ip and remote is not None and remote != 0:
            what = f"to {ip} port {remote} ({scope} address)"
        else:
            continue
        # the machine has no network: a new connection is the sample's whatever program makes it
        # (one run as root may well use the system's own python3 or curl)
        exe = c.get("exe") if isinstance(c.get("exe"), str) else ""
        command = c.get("cmdline")
        if command in ("", "[]"):
            shape = "empty"
        elif command == exe:
            shape = "its own file"
        elif isinstance(command, str) and PATH.fullmatch(command.split(" ")[0]) and path_class(command.split(" ")[0]) == "system folder":
            shape = "a system path"
        else:
            shape = "something else"
        out.append(f"  new connection {proto} {state} {what} by a program ({described(exe)}), its command line is {shape}")
    return out


def subject_of(finding):
    """The class of the path a finding is about, from the first line of its evidence."""
    evidence = finding.get("evidence")
    if not isinstance(evidence, str):
        return None
    first = evidence.split("\n", 1)[0]
    match = re.search(r"exe=(/\S+)", first)
    path = match.group(1) if match else first.split(" (")[0]
    return described(path) if path_class(path) else None


PROGRAM_LINE = re.compile(r"(/[A-Za-z0-9._@+:/-]{1,300}) \((ELF program|script|launcher)(?:, mode [0-7]{3,4}, owner \d+)?, (\d{1,12}) bytes\)")


def program_files(findings):
    """(class of the place, kind, size in bytes) of the program files that findings of the file
    checks name. The sizes show whether files are copies of each other."""
    found = set()
    for finding in findings:
        if finding.get("rule") not in ("FS-DOWNLOAD-PROGRAM", "FS-HOME-HIDDEN-PROGRAM", "FS-TMP-EXEC") or not isinstance(finding.get("evidence"), str):
            continue
        for line in finding["evidence"].split("\n")[:12]:
            match = PROGRAM_LINE.fullmatch(line)
            if match and path_class(match.group(1)):
                found.add((described(match.group(1)), match.group(2), int(match.group(3))))
    return sorted(found)[:12]


# What a complaint or a crash says, from fixed lists: only the meaning is ever printed.
COMPLAINTS = [("No such file or directory", "a file is missing"), ("Permission denied", "permission denied"),
              ("Exec format error", "wrong kind of program for this processor"), ("error while loading shared libraries", "a library is missing"),
              ("Illegal instruction", "illegal instruction"), ("Segmentation fault", "segmentation fault"), ("Killed", "killed"),
              ("Bad system call", "a system call the system refuses"), ("failed", "it reports that something failed"), ("Aborted", "aborted"), ("not found", "something not found"),
              ("command not found", "a command is missing"), ("fusermount", "FUSE mounting failed"), ("fuse: ", "FUSE failed"),
              ("dlopen", "a library could not be opened"), ("Cannot mount AppImage", "the AppImage could not be mounted"),
              ("qt.qpa", "Qt found no way to show its windows"), ("xcb", "the X connection failed"),
              ("cannot open display", "no screen"), ("Could not connect to display", "no screen"), ("D-Bus", "D-Bus is missing"), ("session bus not found", "no D-Bus session bus"),
              ("GLIBC_", "the C library is too old"), ("Trace/breakpoint trap", "it stopped itself")]
CRASHES = [("segfault at", "segmentation fault"), ("invalid opcode", "invalid instruction"), ("general protection", "general protection fault"),
           ("Out of memory", "out of memory"), ("trap int3", "breakpoint trap"), ("divide error", "division by zero"), ("trap stack segment", "stack fault")]


def console_lines(log):
    """Files the sample made (by class) and processes it left, from the machine's log, as counts."""
    text = log.decode("utf-8", "replace").replace("\r", "")
    out = []
    # how much it said and whether the kernel saw it crash: numbers only
    for label, what, words in [("what the program complained about", "the program complained: {} lines", COMPLAINTS), ("crashes the kernel saw", "crashes the kernel saw: {}", CRASHES)]:
        section = re.search(rf"^LAB: {label}:\n(.*?)(?=^LAB: |\Z)", text, re.S | re.M)
        if section:
            # the system's own spinner writes to the same console while the sample runs
            body = "\n".join(line for line in section.group(1).splitlines() if "Job lab-detonate" not in line and line.strip("?MK [*]-\\|/ \t"))
            kinds = sorted({meaning for needle, meaning in words if needle in body})
            kinds += sorted({f"missing {lib}" for lib in re.findall(r"\b(lib[A-Za-z0-9_+-]{1,40}\.so(?:\.[0-9]{1,4}){0,3}): cannot open shared object", body)})[:5]
            out.append("  " + what.format(len([line for line in body.splitlines() if line.strip()])) + (f" ({', '.join(kinds)})" if kinds else ""))
    made, left, left_out, kept = activity(text)
    if made is not None:
        out.append("  files made or changed on the disk while it ran: " + (", ".join(f"{n} in {k}" for k, n in sorted(made.items())) or "none"))
    listing = lambda counts: ", ".join(f"{n} in {folder}" for folder, n in sorted(counts.items()))
    if left_out:
        out.append("  files under apt and dpkg folders left out as the machine's own work (the sample ran as the ordinary user and no root process was new): " + listing(left_out))
    if kept:
        out.append("  files under apt and dpkg folders kept in the list above (the sample may have had root): " + listing(kept))
    if left is not None:
        out.append("  processes of the sample's user left after the run: " + (", ".join(f"{n} from {k}" for k, n in sorted(left.items())) or "none"))
    out += cut_lines(text)
    return out


# Folders only root can write to, that the machine's own timers (apt's daily jobs) change while a
# sample runs. Such a file is left out of "what the sample made" only when the sample cannot have
# made it: it started as the ordinary user, the lists of processes from before its start and after
# the run are both there and whole, and no root process is new (see sample_had_root). Otherwise
# every one of these files is kept and counted, because the lab must not be blind in exactly the
# case that matters: a sample with root that changes a package script, swaps a .deb or touches a
# timer stamp. The summary says which folders were left out, and how many files.
ROOT_ONLY_BACKGROUND = ("/var/backups/", "/var/lib/apt/", "/var/lib/dpkg/", "/var/cache/apt/", "/var/lib/systemd/timers/")


def section(text, label):
    """The lines of a LAB: section of the machine's log, or None when it is not there."""
    found = re.search(rf"^LAB: {label}:\n(.*?)(?=^» |^LAB: |\Z)", text, re.S | re.M)
    return found.group(1).splitlines() if found else None


def triples(lines):
    """(user, pid, ppid) of the lines of a process list; the user only as a plain name."""
    out = []
    for line in lines:
        fields = line.split()
        if len(fields) >= 3 and re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", fields[0]) and fields[1].isdigit() and fields[2].isdigit():
            out.append((fields[0], int(fields[1]), int(fields[2])))
    return out


def sample_had_root(text):
    """Could the sample have had root? True unless it started as the ordinary user and no root
    process in the full list after the run is new since the list of before its start. A new root
    process counts whatever its parent is: one that escaped its parent has process 1 as parent.
    Not counted: the lab's own listing (children of the lab shell) and kernel threads (children of
    process 2). Without both lists, or with a cut one, anything could have had root."""
    started = re.search(r"^LAB: starting [0-9a-f]{64} as (anna|root)\b", text, re.M)
    shell = re.search(r"^LAB: lab shell (\d{1,9})$", text, re.M)
    before, after = section(text, "processes before"), section(text, "all processes after")
    if not started or started.group(1) != "anna" or not shell or before is None or after is None:
        return True
    if re.search(r"^LAB: cut: all processes ", text, re.M):
        return True
    known = {pid for _, pid, _ in triples(before)}
    lab = int(shell.group(1))
    return any(user == "root" and pid not in known and ppid not in (lab, 2) and pid != 2 for user, pid, ppid in triples(after))


# the lists of the machine's log that are cut at a number of lines: (name in the log, words)
CUT_LISTS = [("files", "files made or changed"), ("processes", "processes"), ("sockets", "sockets"), ("all processes", "all processes")]


def cut_lines(text):
    """A line for each list the machine cut, with the two numbers it gave."""
    out = []
    for name, words in CUT_LISTS:
        found = re.search(rf"^LAB: cut: {name} (\d{{1,6}}) of (\d{{1,9}})$", text, re.M)
        if found:
            out.append(f"  the list of {words} was cut at {int(found.group(1))} of {int(found.group(2))} lines: counts from it are too low")
    return out


def activity(text):
    """({class: number} of the files made while it ran, {class: number} of the processes of its
    user left after it, {folder: number} of the files left out as the machine's own work and
    {folder: number} of those kept although they are in such a folder), each None when the log does
    not say."""
    made = left = None
    left_out, kept = {}, {}
    root = sample_had_root(text)
    block = re.search(r"^LAB: files made or changed since the start:\n(.*?)(?=^LAB: |\Z)", text, re.S | re.M)
    if block:
        made = {}
        for line in block.group(1).splitlines():
            if PATH.fullmatch(line):
                folder = next((f for f in ROOT_ONLY_BACKGROUND if line.startswith(f)), None)
                if folder and not root:
                    left_out[folder] = left_out.get(folder, 0) + 1
                    continue
                if folder:
                    kept[folder] = kept.get(folder, 0) + 1
                kind = described(line)
                made[kind] = made.get(kind, 0) + 1
    after = re.search(r"^LAB: processes and sockets after \d+ s:\n(.*?)(?=^» |^LAB: |\Z)", text, re.S | re.M)
    if after:
        left = {}
        for line in after.group(1).splitlines():
            fields = line.split(None, 3)
            if len(fields) == 4 and fields[0] == "anna" and fields[1].isdigit() and fields[2].isdigit():
                command = fields[3].removeprefix("\\_ ").split(" ")[0]
                kind = described(command) if command.startswith("/") else "a command that is no path"
                left[kind] = left.get(kind, 0) + 1
    return made, left, left_out, kept


# what is said of the downloaded file itself, whatever it does
ABOUT_THE_FILE = {"BASE-HOME-PROGRAM-NEW", "FS-DOWNLOAD-PROGRAM"}


def own_copy_only(made):
    """Is the only file made the copy of the sample the lab put in the download folder? (Runs
    before the lab marked the start after placing it counted that copy.)"""
    return bool(made) and sum(made.values()) == 1 and all(kind.startswith("download folder") for kind in made)


# The test machine's resolver, by its whole path, asking the lab's own name server: its socket
# shows that some program looked up a name, nothing of the sample that lasts. No other program is
# taken for the machine's own: a sample may well use curl, python3 or bash.
RESOLVER, LAB_NAME_SERVER = "/usr/lib/systemd/systemd-resolved", "10.77.0.1"


def is_lookup(connection):
    return (connection.get("exe") == RESOLVER and connection.get("remote_addr") == LAB_NAME_SERVER
            and connection.get("remote_port") == 53 and connection.get("listening") is not True)


def verdict(new, connections, lookups, log):
    """Did the sample do anything that lasted, and did the scanner say so? `connections` are the
    new connections that are not lookups through the machine's resolver, `lookups` those that are."""
    text = log.decode("utf-8", "replace").replace("\r", "")
    made, left, _, _ = activity(text)
    if own_copy_only(made):
        made = {}
    # a sample that may have had root could have changed the resolver: then its sockets count
    if sample_had_root(text):
        connections, lookups = connections + lookups, []
    worst = [str(f.get("severity", "")).lower() for f in new if not (isinstance(f.get("rule"), str) and f["rule"] in ABOUT_THE_FILE)]
    did = bool(connections) or bool(made) or bool(left) or any(level in SEVERITIES[:3] for level in worst)
    if not did and lookups:
        return "verdict: the sample only tried to look up an address (through the machine's resolver): nothing lasting to find, not a miss"
    if not did:
        return "verdict: the sample left nothing behind (no process, file or connection): nothing to find, not a miss"
    for level in SEVERITIES[:3]:
        if level in worst:
            return f"verdict: found, the worst is {level}"
    return "verdict: the sample did something the scanner did not report: look closer"


def behaviour(after_report, before_report, log):
    """What the sample did, as lines of fixed words. Nothing here is text from a report."""
    out = []
    now, then = inventory(after_report), inventory(before_report)
    if isinstance(now.get("connections"), list):
        out += connection_lines(now["connections"], then.get("connections") if isinstance(then.get("connections"), list) else [])
    for kind in KINDS[1:]:
        fresh = sorted(set(keys_of(now.get(kind))) - set(keys_of(then.get(kind))))
        if fresh:
            classes = {}
            for item in fresh:
                label = described(item) if item.startswith("/") else "not a path"
                classes[label] = classes.get(label, 0) + 1
            out.append(f"  new in {kind}: " + ", ".join(f"{n} in {k}" for k, n in sorted(classes.items())))
    out += console_lines(log)
    return out


def new_connections(after_report, before_report, lookups=False):
    """The lines of the new connections that are lookups through the machine's resolver (with
    `lookups`) or the others."""
    now, then = inventory(after_report), inventory(before_report)
    if not isinstance(now.get("connections"), list):
        return []
    chosen = [c for c in now["connections"] if isinstance(c, dict) and is_lookup(c) == lookups]
    return connection_lines(chosen, then.get("connections") if isinstance(then.get("connections"), list) else [])


def file_lines(findings):
    return [f"  program file: {where}, {kind}, {size} bytes" for where, kind, size in program_files(findings)]


# ---- the timeline of a sample run (guest-detonate.sh, timeline_start) ----
# The kernel's audit records, as the machine sent them on its third serial port. Every field in
# them is data a sample may shape (a program's name, a path it chose, an address it tried): only
# numbers that are checked and classes of a fixed list are ever printed, as everywhere here.
TIMELINE_MOST = 11 * 1024 * 1024
TIMELINE_START = re.compile(r"^LAB-TIMELINE start (\d{1,12})\.\d{1,9}$")
AUDIT_RECORD = re.compile(r"^type=(SYSCALL|SOCKADDR|ANOM_ABEND|USER) msg=audit\((\d{1,12})\.(\d{3}):(\d{1,12})\): (.*)$")
AUDIT_FIELD = re.compile(r"([a-z0-9_]{1,20})=(\"[^\"]{0,4096}\"|'[^']{0,4096}'|[^ ]{0,8192})")
# the lab's marks (auditctl -m), wherever the record puts the text
MARK = re.compile(r"\blab-timeline (?:sample shell=(\d{1,9})|end lost=(\d{1,12}|unknown))[ '\"]")
LEFT_OUT_MIDDLE = "[... the middle of a very long log is left out ...]"
X86_64, I386 = "c000003e", "40000003"
CALLS = {X86_64: {59: "execve", 322: "execveat", 56: "clone", 435: "clone3", 57: "fork", 58: "vfork", 231: "exit_group",
                  62: "kill", 200: "tkill", 234: "tgkill", 42: "connect", 44: "sendto"},
         I386: {11: "execve", 358: "execveat", 120: "clone", 435: "clone3", 2: "fork", 190: "vfork", 252: "exit_group",
                37: "kill", 238: "tkill", 270: "tgkill", 362: "connect", 369: "sendto", 102: "socketcall"}}
SOCKETCALLS = {3: "connect", 11: "sendto"}
STARTS = ("clone", "clone3", "fork", "vfork")
LAUNCHER = ("/usr/bin/setsid", "/bin/setsid")
RESOLVER_SOCKET = "/run/systemd/resolve/io.systemd.Resolve"
RESOLVER_STUBS = ("127.0.0.53", "127.0.0.54")
ERRORS = {1: "not permitted", 2: "a file is missing", 8: "wrong kind of program", 12: "out of memory", 13: "permission denied",
          20: "a folder is missing", 26: "the file is busy"}
SIGNALS = {1: "hangup", 2: "interrupt", 3: "quit", 4: "illegal instruction", 5: "trap", 6: "aborted", 7: "bus error",
           8: "arithmetic error", 9: "killed", 11: "segmentation fault", 13: "broken pipe", 15: "terminated", 24: "CPU time limit",
           25: "file size limit", 31: "bad system call"}


def audit_fields(text):
    return {key: value for key, value in AUDIT_FIELD.findall(text)}


def audit_number(value, base=10):
    """A number of an audit field (hexadecimal ones with base 16), or None."""
    try:
        return int(value, base) if isinstance(value, str) and 0 < len(value) <= 20 else None
    except ValueError:
        return None


def audit_path(value):
    """A path field as the kernel writes it: quoted, or in hexadecimal when it holds odd characters."""
    if not isinstance(value, str):
        return None
    if len(value) >= 2 and value[0] == value[-1] == '"':
        return value[1:-1]
    if value and len(value) % 2 == 0 and re.fullmatch(r"[0-9A-F]{2,8192}", value):
        return bytes.fromhex(value).decode("utf-8", "replace")
    return None


def socket_address(saddr):
    """("inet", ip, port), ("unix", path) or None, from the hexadecimal sockaddr of a SOCKADDR record."""
    if not isinstance(saddr, str) or not re.fullmatch(r"(?:[0-9A-Fa-f]{2}){2,128}", saddr):
        return None
    raw = bytes.fromhex(saddr)
    family = int.from_bytes(raw[:2], "little")
    if family == 2 and len(raw) >= 8:
        return ("inet", str(ipaddress.IPv4Address(raw[4:8])), int.from_bytes(raw[2:4], "big"))
    if family == 10 and len(raw) >= 24:
        ip = ipaddress.IPv6Address(raw[8:24])
        return ("inet", str(ip.ipv4_mapped or ip), int.from_bytes(raw[2:4], "big"))
    if family == 1:
        path = raw[2:].split(b"\0", 1)[0] if raw[2:3] != b"\0" else b""
        return ("unix", path.decode("utf-8", "replace"))
    return None


def tries_network(where):
    """Is this address one of the network (a lookup through the machine's resolver counts)?"""
    if where[0] == "unix":
        return where[1].startswith(RESOLVER_SOCKET)
    _, ip, number = where
    if ip in RESOLVER_STUBS and number == 53:
        return True
    parsed = ipaddress.ip_address(ip)
    return not (parsed.is_loopback or parsed.is_unspecified)


def read_timeline(data):
    """What the timeline says of the sample's processes: a dict with "state" (missing, capped,
    unreadable or whole), "events" [(seconds since the start, kind, details)] of the sample's
    process tree only (the processes the lab shell's setsid started, all they started, also those
    that went on with process 1 as parent), "others" (records of other processes after the
    start), "lost" (the kernel's count, or None), "first" (the first process) and "ended" (the
    processes seen to end)."""
    out = {"state": "missing", "events": [], "others": 0, "lost": None, "first": None, "ended": set(), "tree": set()}
    if data is None or not data.strip():
        return out
    lines = data.decode("utf-8", "replace").splitlines()
    if not lines or not TIMELINE_START.fullmatch(lines[0]) or any(line == LEFT_OUT_MIDDLE for line in lines):
        out["state"] = "unreadable"
        return out
    records, shell, start, ended, capped = {}, None, None, False, False
    order = []
    for line in lines[1:]:
        if line == "LAB-TIMELINE capped":
            capped = capped or not ended
            continue
        if line == "LAB-TIMELINE end":
            break
        found = AUDIT_RECORD.fullmatch(line)
        if not found:
            continue  # a line cut short, or not a record
        kind, seconds, millis, serial, rest = found.groups()
        when = int(seconds) + int(millis) / 1000
        if kind == "USER":
            mark = MARK.search(rest + " ") if audit_fields(rest).get("uid") == "0" else None
            if mark and mark.group(1) and shell is None:
                shell, start = int(mark.group(1)), when
            elif mark and mark.group(2) and shell is not None:
                out["lost"] = None if mark.group(2) == "unknown" else int(mark.group(2))
                ended = True
            continue
        if shell is None or ended:
            continue
        key = int(serial)
        if key not in records:
            records[key] = {"when": when}
            order.append(key)
        records[key][kind] = audit_fields(rest)
    if capped:
        out["state"] = "capped"
        return out
    if shell is None or not ended:
        out["state"] = "unreadable"
        return out
    out["state"] = "whole"
    lab, tree, roots, exe_of = {shell}, set(), [], {}
    for key in order:
        record = records[key]
        when = round(record["when"] - start, 1)
        crash = record.get("ANOM_ABEND")
        if crash is not None:
            pid, signal = audit_number(crash.get("pid")), audit_number(crash.get("sig"))
            if pid in tree and signal is not None:
                out["events"].append((when, "crash", (pid, signal)))
                out["ended"].add(pid)
            else:
                out["others"] += 1
            continue
        call = record.get("SYSCALL")
        if call is None:
            continue
        pid, ppid = audit_number(call.get("pid")), audit_number(call.get("ppid"))
        number = audit_number(call.get("syscall"))
        name = CALLS.get(call.get("arch"), {}).get(number)
        if name == "socketcall":
            name = SOCKETCALLS.get(audit_number(call.get("a0"), 16))
        if pid is None or name is None:
            out["others"] += 1
            continue
        exe = audit_path(call.get("exe"))
        if pid not in tree and pid not in lab:
            if ppid in tree:
                tree.add(pid)
            elif ppid in lab and exe_of.get(ppid) in LAUNCHER:
                tree.add(pid)
                roots.append(pid)
            elif ppid in lab:
                lab.add(pid)
        if exe is not None:
            exe_of[pid] = exe
        result = audit_number(call.get("exit"))
        if name in STARTS and call.get("success") == "yes" and result and result > 0:
            if pid in tree:
                tree.add(result)
            elif pid in lab and exe in LAUNCHER:
                tree.add(result)
                roots.append(result)
            elif pid in lab:
                lab.add(result)
            continue
        if pid not in tree:
            out["others"] += 1
            continue
        if name in ("execve", "execveat"):
            if call.get("success") == "yes":
                out["events"].append((when, "started", (pid, exe)))
            else:
                out["events"].append((when, "failed", (pid, -result if result is not None and result < 0 else None)))
        elif name in ("connect", "sendto"):
            where = socket_address(record.get("SOCKADDR", {}).get("saddr"))
            if where is not None:
                out["events"].append((when, name, (pid, where)))
        elif name == "exit_group":
            code = audit_number(call.get("a0"), 16)
            out["events"].append((when, "exit", (pid, None if code is None else code & 0xFF)))
            out["ended"].add(pid)
        elif name in ("kill", "tkill", "tgkill"):
            target, signal = (call.get("a1"), call.get("a2")) if name == "tgkill" else (call.get("a0"), call.get("a1"))
            target, signal = audit_number(target, 16), audit_number(signal, 16)
            if signal:
                whom = "every" if target is not None and target >= 0x80000000 else "own" if target in tree else "other"
                out["events"].append((when, "signal", (pid, signal, whom)))
    out["first"] = roots[0] if roots else None
    out["tree"] = tree
    return out


CLEAN_NAME = re.compile(r"[a-z0-9-]{1,30}")


def clean_names(listing, only=()):
    """The names of the programs of the false-alarm test, in the order they run (only those in
    `only`, when it names any)."""
    names = []
    for line in pathlib.Path(listing).read_text().splitlines():
        words = line.split()
        if words and not words[0].startswith("#") and CLEAN_NAME.fullmatch(words[0]) and (not only or words[0] in only):
            names.append(words[0])
    return names


def lines_for(folder, clean=None):
    families = {}
    # a sample run once more has no series of its own: the family comes from an earlier summary
    for earlier in sorted(folder.parent.glob("*/summary.txt")):
        if earlier.parent != folder and not earlier.is_symlink():
            for sample, family in EARLIER.findall((regular(earlier) or b"").decode("utf-8", "replace")):
                if family != "not-known":
                    families.setdefault(sample, family)
    for series in sorted((folder / "raw").glob("series-*.txt")):
        text = (regular(series) or b"").decode("utf-8", "replace")
        for family, sample in IN_A_SERIES.findall(text):
            families.setdefault(sample, family)
    out = []
    runs = sorted(p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)) if (folder / "raw").is_dir() else []
    failed = []
    # the folders end in -1, -2 …: sorted by that number, as the runs went
    runs.sort(key=lambda p: int(p.name.rsplit("-", 1)[1]) if p.name.rsplit("-", 1)[-1].isdigit() else 0)
    for index, run in enumerate(runs):
        log = regular(run / "console.log") or b""
        if clean is not None:
            name = clean[index] if index < len(clean) else "unknown"
            out.append(f"program {name} ran as a normal user  folder {run.name}")
        else:
            started = STARTED.search(log)
            if not started and NOTHING_RUN.search(log):
                # an attempt of a series that did not count: nothing was started, nothing to judge
                kind = FILE_KIND.search(log)
                what = f"sample {kind.group(1).decode()} is {KIND_WORDS[kind.group(2)]}" if kind else "the sample held no program to start"
                out.append(f"not run: {what}; the series tried another  folder {run.name}")
                continue
            sample = started.group(1).decode() if started else None
            who = WHO[started.group(2)] if started else "unknown"
            family = families.get(sample, "not-known") if sample else "not-known"
            out.append(f"sample {sample or 'unknown'} family {family} ran as {who}  folder {run.name}")
        after_report, before_report = load(run / "report.json"), load(run / "before.json")
        # what the sample's processes did, from the timeline (lab.py, guest-detonate.sh)
        timeline = read_timeline(regular(run / "timeline.log")) if clean is None else None
        if after_report is None:
            if timeline is not None:
                out += timeline_lines(timeline) + [course(timeline, log)]
            out.append("  no report came back")
            if clean is not None:
                failed.append(name)
            continue
        after, before = after_report["findings"], (before_report or {"findings": []})["findings"]
        seen = {identity(f) for f in before}
        new = [f for f in after if identity(f) not in seen]
        counts = counted(new)
        out.append(f"  findings now {len(after)}, new since before the sample ran {len(new)}")
        shown = False
        for severity in SEVERITIES:
            for (level, rule), number in sorted(counts.items()):
                if level == severity:
                    about = sorted({s for f in new if f.get("rule") == rule and str(f.get("severity", "")).lower() == level and (s := subject_of(f))})[:3]
                    out.append(f"  new {severity} {rule} {number}" + (f"  about: {'; '.join(about)}" if about else ""))
                    shown = severity in SEVERITIES[:3] or shown
        if not shown:
            out.append("  nothing new at medium or above")
        out += behaviour(after_report, before_report or {}, log)
        out += file_lines(new)
        if clean is None:
            out += timeline_lines(timeline) + [course(timeline, log)]
            out.append("  " + verdict(new, new_connections(after_report, before_report or {}),
                                      new_connections(after_report, before_report or {}, lookups=True), log))
        elif any(level in ("critical", "high") for level, _ in counts):
            out.append("  verdict: FALSE ALARM, an ordinary program got a critical or high finding")
            failed.append(name)
        else:
            out.append("  verdict: clean (medium findings, if any, are listed for review)")
    if clean is not None:
        missing = clean[len(runs):]
        out.append("clean test: " + ("passed" if not failed and not missing and runs else
                                     "FAILED: " + " ".join(failed + [f"{n}-did-not-run" for n in missing])))
    return out


TIMELINE_SHOWN = 20
ROOT_NOTE = " (the sample may have had root: this can be forged)"


def timeline_words(kind, details, first):
    """One event of the sample's processes in words of a fixed list, with checked numbers only."""
    who = "the first process" if details[0] == first else "a process of the sample"
    if kind == "started":
        return f"{who} started a program ({described(details[1]) if details[1] else 'not a plain path'})"
    if kind == "failed":
        return f"{who} could not start a program ({ERRORS.get(details[1], f'error {details[1]}') if details[1] else 'an unknown error'})"
    if kind == "exit":
        return f"{who} ended with code {details[1]}" if details[1] is not None else f"{who} ended"
    if kind == "crash":
        return f"{who} crashed with signal {details[1]} ({SIGNALS.get(details[1], 'another signal')})"
    if kind == "signal":
        whom = {"own": "a process of the sample", "other": "another process", "every": "a group of processes or every process"}[details[2]]
        return f"{who} sent signal {details[1]} ({SIGNALS.get(details[1], 'another signal')}) to {whom}"
    where = details[1]
    verb = "tried a connection to" if kind == "connect" else "sent a datagram to"
    if where[0] == "unix":
        return f"{who} asked the machine's resolver to look up a name" if tries_network(where) else f"{who} {verb} a local socket"
    _, ip, number = where
    shown, scope = address(ip)
    if not tries_network(where):
        return f"{who} {verb} this machine port {port(number)}"
    lookup = ", a name lookup" if number == 53 else ""
    return f"{who} {verb} {shown} port {port(number)} ({scope} address{lookup})"


def timeline_lines(timeline):
    """Up to 20 lines of what the sample's processes did, in order, equal ones after each other
    told once with their number, and the line of counts."""
    state = timeline["state"]
    if state != "whole":
        return ["  timeline: " + {"missing": "missing", "capped": "capped before the end", "unreadable": "could not be read"}[state]]
    told = []
    for when, kind, details in timeline["events"]:
        words = timeline_words(kind, details, timeline["first"])
        if told and told[-1][1] == words:
            told[-1][2] += 1
        else:
            told.append([when, words, 1])
    out = [f"  timeline +{when:.1f} s {words}" + (f" ({n} times)" if n > 1 else "") for when, words, n in told[:TIMELINE_SHOWN]]
    left = len(told) - TIMELINE_SHOWN
    if left > 0 or timeline["others"]:
        out.append(f"  timeline: {max(left, 0)} more lines of the sample, {timeline['others']} records of other processes not shown")
    programs = sum(1 for _, kind, _ in timeline["events"] if kind == "started")
    attempts = sum(1 for _, kind, details in timeline["events"] if kind in ("connect", "sendto") and tries_network(details[1]))
    lost = "unknown" if timeline["lost"] is None else timeline["lost"]
    out.append(f"  timeline: {programs} programs started, {attempts} connection attempts, {lost} events lost")
    return out


def course(timeline, log):
    """The one line of how the run went, the first of the list that applies."""
    text = log.decode("utf-8", "replace").replace("\r", "")
    note = ROOT_NOTE if sample_had_root(text) else ""
    state = timeline["state"]
    if state != "whole":
        why = {"missing": "the timeline is missing", "capped": "the timeline was capped before the end", "unreadable": "the timeline could not be read"}[state]
        return f"  course: unknown ({why}){note}"
    first, events = timeline["first"], timeline["events"]
    if first is None or not any(kind == "started" and details[0] == first for _, kind, details in events):
        return f"  course: could not start (it never started){note}"
    complaints = "\n".join(section(text, "what the program complained about") or [])
    exits = [details[1] for _, kind, details in events if kind == "exit" and details[0] == first]
    started = sum(1 for _, kind, _ in events if kind == "started")
    if exits[:1] == [127] and started == 1 and "error while loading shared libraries" in complaints:
        return f"  course: could not start (a library is missing){note}"
    crashed = [details[1] for _, kind, details in events if kind == "crash" and details[0] == first]
    if crashed:
        return f"  course: crashed (signal {crashed[0]}, {SIGNALS.get(crashed[0], 'another signal')}){note}"
    after = section(text, "all processes after")
    if after is None or re.search(r"^LAB: cut: all processes ", text, re.M):
        return f"  course: unknown (the processes after the run are not known){note}"
    if (timeline["tree"] - timeline["ended"]) & {pid for _, pid, _ in triples(after)}:
        return f"  course: still running{note}"
    if any(kind in ("connect", "sendto") and tries_network(details[1]) for _, kind, details in events):
        return f"  course: ended after trying the network{note}"
    return f"  course: ended without trying the network{note}"


TIMELINE_CHECKS = ["recorded", "in-order", "course", "lost-counted", "quiet-logs", "serial-closed", "without-timeline", "same-findings"]
TIMELINE_NOTE_LOGS = re.compile(rb"^LAB: timeline note kernel-log (\d{1,9}) journal (\d{1,9})\r?$", re.M)
TIMELINE_NOTE_SERIAL = re.compile(rb"^LAB: timeline note serial ([0-7]{3,4}):([a-z_][a-z0-9_-]{0,31}) anna-writes (yes|no)\r?$", re.M)
TIMELINE_NOTE = re.compile(rb"^LAB: timeline (note (?:daemon (?:yes|no) stream (?:yes|no) rules \d{1,4}|daemon-failed|end-mark rc \d{1,3} in-log \d{1,6} sample-marks \d{1,6}|before-end stream (?:yes|no) log \d{1,12} records \d{1,12}|no-rule b(?:32|64) [a-z0-9_]{1,20})|recording|not recorded|stopped \(stream still running: (?:yes|no)\))\r?$", re.M)
SHELLS = ("/usr/bin/dash", "/usr/bin/bash", "/bin/dash", "/bin/bash", "/bin/sh", "/usr/bin/sh")


def in_order(timeline):
    """Did the lab's test program (lab.py, TIMELINE_PROGRAM) show, in this order: its start, a
    shell it started, its connection attempt to 10.77.0.1 port 9, and its own end with code 3?"""
    first = timeline["first"]
    wanted = [lambda kind, d: kind == "started" and d[0] == first,
              lambda kind, d: kind == "started" and d[0] != first and d[1] in SHELLS,
              lambda kind, d: kind == "connect" and d[1] == ("inet", "10.77.0.1", 9),
              lambda kind, d: kind == "exit" and d == (first, 3)]
    for _, kind, details in timeline["events"]:
        if wanted and wanted[0](kind, details):
            wanted.pop(0)
    return first is not None and not wanted


def timeline_test_lines(folder):
    """The test of the timeline (lab.py timeline-test): the lab's own program with the timeline
    (the first run) and without it (the second). One line per check, and the closing line."""
    runs = sorted((p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)),
                  key=lambda p: int(p.name.rsplit("-", 1)[1]) if p.name.rsplit("-", 1)[-1].isdigit() else 0) if (folder / "raw").is_dir() else []
    passed = dict.fromkeys(TIMELINE_CHECKS, False)
    differs = []
    if len(runs) == 2:
        (with_log, without_log) = (regular(r / "console.log") or b"" for r in runs)
        timeline = read_timeline(regular(runs[0] / "timeline.log"))
        passed["recorded"] = timeline["state"] == "whole"
        passed["in-order"] = passed["recorded"] and in_order(timeline)
        passed["course"] = course(timeline, with_log).startswith("  course: ended after trying the network")
        passed["lost-counted"] = passed["recorded"] and timeline["lost"] is not None
        logs = TIMELINE_NOTE_LOGS.findall(with_log)
        passed["quiet-logs"] = logs == [(b"0", b"0")]
        serial = TIMELINE_NOTE_SERIAL.findall(with_log)
        passed["serial-closed"] = serial == [(b"600", b"root", b"no")]
        passed["without-timeline"] = (b"LAB: timeline not recorded" in without_log and b"LAB: timeline recording" not in without_log
                                      and read_timeline(regular(runs[1] / "timeline.log"))["state"] == "missing")
        reports = [(load(r / "report.json"), load(r / "before.json")) for r in runs]
        if all(after is not None and before is not None for after, before in reports):
            news, verdicts = [], []
            for (after, before), log in zip(reports, (with_log, without_log)):
                seen = {identity(f) for f in before["findings"]}
                new = [f for f in after["findings"] if identity(f) not in seen]
                news.append(counted(new))
                verdicts.append(verdict(new, new_connections(after, before), new_connections(after, before, lookups=True), log))
            passed["same-findings"] = news[0] == news[1] and verdicts[0] == verdicts[1]
            for (level, rule) in sorted(set(news[0]) ^ set(news[1]) | {k for k in news[0] if news[0].get(k) != news[1].get(k)}):
                differs.append(f"note differs: {level} {rule} with {news[0].get((level, rule), 0)} without {news[1].get((level, rule), 0)}")
            if verdicts[0] != verdicts[1]:
                differs.append("note differs: the verdict")
    out = [f"timeline {check}: {'passed' if ok else 'failed'}" for check, ok in passed.items()] + differs
    if runs:
        # why, in checked numbers and fixed words: the machine's notes and the shape of the file
        log = regular(runs[0] / "console.log") or b""
        for note in TIMELINE_NOTE.findall(log):
            out.append("note " + note.decode())
        data = regular(runs[0] / "timeline.log")
        lines = data.decode("utf-8", "replace").splitlines() if data else []
        out.append(f"note timeline-file: {len(data) if data is not None else 'none'} bytes, {len(lines)} lines, "
                   f"{sum(1 for x in lines if AUDIT_RECORD.fullmatch(x))} records, start line {'yes' if lines and TIMELINE_START.fullmatch(lines[0]) else 'no'}, "
                   f"marks {sum(1 for x in lines if 'lab-timeline ' in x and x.startswith('type=USER '))}, end line {'yes' if 'LAB-TIMELINE end' in lines else 'no'}, "
                   f"state {read_timeline(data)['state']}")
        for x in lines:
            if x.startswith("type=USER ") and "lab-timeline " in x:
                shapes = [name for name, needle in [("msg-quote", "msg='lab-timeline "), ("msg-double", 'msg="lab-timeline '), ("msg-bare", "msg=lab-timeline "),
                                                    ("uid-0", " uid=0 "), ("record", "AUDIT_RECORD")] if (needle in x if name != "record" else AUDIT_RECORD.fullmatch(x))]
                out.append(f"note mark shape: {' '.join(shapes) or 'none'}, {len(x)} characters, field uid {audit_fields(x).get('uid', 'none') if re.fullmatch(r'[0-9]{1,10}', audit_fields(x).get('uid', '')) else 'odd'}")
    failed = [check for check, ok in passed.items() if not ok]
    return out, "timeline test: " + ("passed" if not failed else "FAILED: " + " ".join(failed))


DESKTOP_NAMES = ["kde", "gnome", "xfce", "cinnamon", "mate", "lxqt"]
# the scans of one desktop's run, in the order they ran
DESKTOP_SCANS = [("direct", "right after login"), ("reboot", "after a restart"), ("upgrade", "after apt-get upgrade")]
SESSION = re.compile(rb"LAB: desktop session started after (\d{1,4}) s")
UPGRADED = re.compile(rb"LAB: apt-get upgrade ended with (\d{1,3}) and installed (\d{1,5}) updates")


# The lab's own unit, which runs the desktop test on a clean machine (lab-detonate.service, from
# guest-scanner.sh). Its script makes SUID files and lets sudo keep LD_PRELOAD to test the scanner, so
# the scanner rightly calls the unit Critical (PERS-SYSTEMD-LOCAL), naming each file it follows by
# its content: the lab's script, the comparison it runs (/run/lab/compare.py) and the settings it
# reads in (/run/lab/options). Only in the desktop clean test, only that finding, and only when it
# names nothing but that unit and those files, the scripts with the content of the lab's own files
# and the settings as lab.py writes them for that desktop (every line one of its settings with a
# valid value), it is not judged. Any other finding, of this rule too, is judged as always. The
# test of samples does not use this.
LAB_UNIT = "/etc/systemd/system/lab-detonate.service"
LAB_SCRIPT = "/usr/local/sbin/lab-detonate"
# the seconds lab.py lets a desktop settle (--settle, kept within 30 and 900)
LAB_SETTLE = range(30, 901)


def fingerprint(data):
    """How the scanner names the content of a file it followed (the first 16 bytes of its SHA-256)."""
    return hashlib.sha256(data).hexdigest()[:32]


def lab_fingerprint(name):
    """The scanner's name for the content of the lab's own file."""
    try:
        return fingerprint((pathlib.Path(__file__).resolve().parent / name).read_bytes())
    except OSError:
        return None


def lab_options(desktop):
    """The scanner's names for every settings file lab.py writes for the desktop clean test of it."""
    return {fingerprint(f"DESKTOP_CLEAN=1\nDESKTOP={desktop}\nWAIT={wait}\nRUN_AS=anna\nONLY=any\n".encode()) for wait in LAB_SETTLE}


def is_lab_unit(finding, desktop):
    """Is this the scanner's finding about the lab's own unit, which starts the lab's own script?"""
    if finding.get("rule") != "PERS-SYSTEMD-LOCAL" or finding.get("title") != "Locally created systemd unit: lab-detonate.service":
        return False
    subjects = finding.get("subjects")
    script, compare = lab_fingerprint("guest-detonate.sh"), lab_fingerprint("guest-compare.py")
    if not isinstance(subjects, list) or not all(isinstance(s, str) for s in subjects) or not script or not compare:
        return False
    needed = {LAB_UNIT, f"{LAB_UNIT}: ExecStart={LAB_SCRIPT}", f"{LAB_SCRIPT} content {script}"}
    allowed = needed | {f"/run/lab/compare.py content {compare}"}
    options = [s for s in set(subjects) - allowed if s.startswith("/run/lab/options content ")]
    return (needed <= set(subjects) and set(subjects) <= allowed | set(options) and len(options) <= 1
            and all(s.removeprefix("/run/lab/options content ") in lab_options(desktop) for s in options))


def desktop_lines(folder, desktops):
    """{desktop: its lines}, and the closing line of the whole test."""
    runs = sorted(p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)) if (folder / "raw").is_dir() else []
    runs.sort(key=lambda p: int(p.name.rsplit("-", 1)[1]) if p.name.rsplit("-", 1)[-1].isdigit() else 0)
    sections, failed = {}, []
    for index, desktop in enumerate(desktops):
        if index >= len(runs):
            sections[desktop] = [f"desktop {desktop}", "  did not run", "  verdict: NOT TESTED"]
            failed.append(f"{desktop}-did-not-run")
            continue
        run = runs[index]
        log = (regular(run / "console.log") or b"") + b"\n" + (regular(run / "console-2.log") or b"")
        out = [f"desktop {desktop}  folder {run.name}"]
        starts = SESSION.findall(log)
        out.append(f"  session started: {len(starts)} of 2 starts" + (f", after {', '.join(s.decode() for s in starts)} s" if starts else ""))
        upgraded = UPGRADED.search(log)
        serious = False
        for when, words in DESKTOP_SCANS:
            report = load(run / f"report-{when}.json")
            if report is None:
                out.append(f"  scan {words}: no report came back")
                serious = True
                continue
            lab_own = [f for f in report["findings"] if is_lab_unit(f, desktop)]
            counts = counted([f for f in report["findings"] if not is_lab_unit(f, desktop)])
            extra = f"  (apt-get ended with {upgraded.group(1).decode()}, {upgraded.group(2).decode()} updates)" if when == "upgrade" and upgraded else ""
            out.append(f"  scan {words}: findings {len(report['findings'])}{extra}")
            if lab_own:
                out.append(f"    not judged: the lab's own unit lab-detonate.service (PERS-SYSTEMD-LOCAL) {len(lab_own)}")
            shown = False
            for severity in SEVERITIES[:3]:
                for (level, rule), number in sorted(counts.items()):
                    if level == severity:
                        out.append(f"    {severity} {rule} {number}")
                        shown = True
                        serious = serious or severity in ("critical", "high")
            if not shown:
                out.append("    nothing at medium or above")
        if len(starts) < 2:
            out.append("  verdict: NOT TESTED, the desktop session did not start every time")
            failed.append(f"{desktop}-no-session")
        elif serious:
            out.append("  verdict: FALSE ALARM, a scan got a critical or high finding (or no report)")
            failed.append(desktop)
        else:
            out.append("  verdict: clean (medium findings, if any, are listed for review)")
        sections[desktop] = out
    closing = "desktop clean test: " + ("passed" if not failed and desktops else "FAILED: " + " ".join(failed))
    return sections, closing


HELPER_DESKTOPS = ["kde", "gnome", "xfce"]
# the checks of the helper test, in order (guest-detonate.sh, HELPER_TEST)
HELPER_CHECKS = ["password-dialog", "window-report", "root-scan", "window-not-root", "hide-dialog-text", "hide-helper-done", "hide-result", "kernel-module", "change-requests", "non-admin-refused", "window-says-why"]
HELPER_LINE = re.compile(rb"^LAB: helper check (password-dialog|window-report|root-scan|window-not-root|hide-dialog-text|hide-helper-done|hide-result|kernel-module|change-requests|non-admin-refused|window-says-why) (passed|failed)\r?$", re.M)


# what the helper test notes to tell why a check failed: fixed words only, shown, never judged
HELPER_NOTE = re.compile(rb"^LAB: helper note (session|agent|focus|pkexec-left|change-requests) "
                         rb"(x11|wayland|other|kde|gnome-agent|xfce|lxqt|mate|lxpolkit|gnome-shell|none|given|asked|failed|yes|no|[01]{1,20})\r?$", re.M)


def helper_lines(folder, desktops):
    """One line per desktop and check, passed or failed, and the closing line."""
    runs = sorted(p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)) if (folder / "raw").is_dir() else []
    runs.sort(key=lambda p: int(p.name.rsplit("-", 1)[1]) if p.name.rsplit("-", 1)[-1].isdigit() else 0)
    out, failed = [], []
    for index, desktop in enumerate(desktops):
        log = regular(runs[index] / "console.log") or b"" if index < len(runs) else b""
        said = {}
        for name, outcome in HELPER_LINE.findall(log):
            # a check said twice counts only if it passed both times
            said[name.decode()] = said.get(name.decode(), True) and outcome == b"passed"
        for check in HELPER_CHECKS:
            passed = said.get(check, False)
            out.append(f"desktop {desktop} {check}: {'passed' if passed else 'failed'}")
            if not passed:
                failed.append(f"{desktop}/{check}")
        notes = {}
        for key, value in HELPER_NOTE.findall(log):
            notes.setdefault(key.decode(), []).append(value.decode())
        for key in ["session", "agent", "focus", "pkexec-left", "change-requests"]:
            if key in notes:
                out.append(f"desktop {desktop} note {key}: {' '.join(notes[key][:5])}")
    closing = "helper test: " + ("passed" if not failed and desktops else "FAILED: " + " ".join(failed))
    return out, closing


# the checks of the sudo test, in order (guest-detonate.sh, LEXER_TEST)
LEXER_CHECKS = ["baseline-has-no-nopasswd", "comment-backslash-rule", "rule-continued", "nopasswd-space", "nopasswd-tags",
                "authenticate", "env-keep", "include-at", "include-hash", "plain-comment-is-nothing", "uid-rule", "wrong-password-is-refused", "exempt-group", "authenticate-with-a-space", "authenticate-twice-negated", "pam-service", "cmnd-alias", "alias-through-alias", "second-list", "second-list-own-tags", "passwd-tag-asks-again",
                "compare-pam", "compare-sudo", "compare-mut", "compare-passwd", "compare-apt", "compare-env", "compare-envd"]
LEXER_LINE = re.compile(rb"^LAB: lexer check (" + b"|".join(c.encode() for c in LEXER_CHECKS) + rb") (passed|failed)\r?$", re.M)


# what the sudo test notes: the version of sudo and how visudo read one case (fixed words)
LEXER_NOTE = re.compile(rb"^LAB: lexer note (sudo-version) ([0-9][0-9A-Za-z.+~-]{0,40})\r?$|"
                        rb"^LAB: lexer note (visudo-comment-backslash) (separate|joined)\r?$|"
                        rb"^LAB: lexer note (userdb-nss) (yes|no)\r?$|"
                        rb"^LAB: lexer note (userdb-membership) (effective|ineffective)\r?$|"
                        # the comparison of random PAM, sudo, passwd, apt, environment and environment.d files (guest-compare.py): numbers only
                        rb"^LAB: lexer note (compare-seed) ([0-9]{1,10})\r?$|"
                        rb"^LAB: lexer note (compare-error) (setup|pam|sudo|mut|passwd|apt|env|envd|scan|compare)\r?$|"
                        rb"^LAB: lexer note (compare-scan-exit) ([0-9]{1,3})\r?$|"
                        rb"^LAB: lexer note (compare-report) (present|missing)\r?$|"
                        rb"^LAB: lexer note (compare-mut-tried) ([0-9]{1,6})\r?$|"
                        rb"^LAB: lexer note (compare-(?:pam|sudo|mut|passwd|apt|env|envd)-(?:cases|lets-in|missed|false|missed-case|false-case)) ([0-9]{1,6})\r?$", re.M)


def lexer_lines(folder):
    """One line per check of how sudo reads its rules, passed or failed, and the closing line."""
    runs = [p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)] if (folder / "raw").is_dir() else []
    log = regular(runs[0] / "console.log") or b"" if len(runs) == 1 else b""
    said = {}
    for name, outcome in LEXER_LINE.findall(log):
        said[name.decode()] = said.get(name.decode(), True) and outcome == b"passed"
    out, failed = [], []
    for check in LEXER_CHECKS:
        passed = said.get(check, False)
        out.append(f"sudo {check}: {'passed' if passed else 'failed'}")
        if not passed:
            failed.append(check)
    for groups in LEXER_NOTE.findall(log):
        key, value = next((groups[i], groups[i + 1]) for i in range(0, len(groups), 2) if groups[i])
        out.append(f"note {key.decode()}: {value.decode()}")
    return out, "lexer test: " + ("passed" if not failed else "FAILED: " + " ".join(failed))


# the checks of the nightly service test, in order (guest-detonate.sh, NIGHTLY_TEST)
NIGHTLY_CHECKS = ["approval-made", "first-ends", "first-mark-cleared", "first-report", "first-complete", "first-baseline",
                  "second-ends", "second-mark-cleared", "second-report", "second-complete", "second-compared", "approval-kept",
                  "previous-installs", "old-ends", "old-baseline",
                  "upgrade-installs", "upgraded-ends", "upgraded-mark-cleared", "upgraded-report", "upgraded-complete", "upgraded-compared",
                  "upgraded-approval-kept"]
# the Critical findings of the scan before the first run (a rule and a title of plain characters),
# and the one approval of the lab's own unit, with the fingerprints of the files it names
NIGHTLY_CRITICAL = re.compile(rb"^LAB: nightly critical ([A-Z0-9-]{1,40}|odd) \| ([A-Za-z0-9 .,:_/()+-]{1,160}|odd characters)\r?$", re.M)
NIGHTLY_APPROVAL = re.compile(rb"^LAB: nightly approval (?:lab-unit ([0-9a-f]{32}) ([0-9a-f]{32}|-) ([0-9a-f]{32}|-)|none(?: no-report)?)\r?$", re.M)
# what lab.py writes as the nightly test's settings
NIGHTLY_OPTIONS = b"NIGHTLY_TEST=1\nWAIT=0\nRUN_AS=anna\nONLY=any\n"
NIGHTLY_LINE = re.compile(rb"^LAB: nightly check (" + b"|".join(c.encode() for c in NIGHTLY_CHECKS) + rb") (passed|failed)\r?$", re.M)
# what it notes: each run's exit status, and the two versions (fixed words)
NIGHTLY_NOTE = re.compile(rb"^LAB: nightly note ((?:first|second|old|upgraded)-status) ([0-9]{1,3}|none)\r?$|"
                          rb"^LAB: nightly note ((?:previous|upgraded)-version) ([0-9][0-9A-Za-z.+~-]{0,40})\r?$", re.M)


def nightly_lines(folder):
    """One line per check of the nightly service test, passed or failed, its notes, and the closing line."""
    runs = [p for p in (folder / "raw").iterdir() if p.is_dir() and not p.is_symlink() and RUN.fullmatch(p.name)] if (folder / "raw").is_dir() else []
    log = regular(runs[0] / "console.log") or b"" if len(runs) == 1 else b""
    said = {}
    for name, outcome in NIGHTLY_LINE.findall(log):
        said[name.decode()] = said.get(name.decode(), True) and outcome == b"passed"
    out, failed = [], []
    for check in NIGHTLY_CHECKS:
        passed = said.get(check, False)
        out.append(f"nightly {check}: {'passed' if passed else 'failed'}")
        if not passed:
            failed.append(check)
    for first, status, second, version in NIGHTLY_NOTE.findall(log):
        key, value = (first, status) if first else (second, version)
        out.append(f"note {key.decode()}: {value.decode()}")
    for rule, title in NIGHTLY_CRITICAL.findall(log):
        out.append(f"critical before the first run: {rule.decode()} | {title.decode()}")
    # the approval names the lab's own files: this script, its settings and the comparison, with the
    # content they have here, or the test fails
    approvals = NIGHTLY_APPROVAL.findall(log)
    made = [a for a in approvals if a[0]]
    if made:
        script, options, compare = (part.decode() for part in made[0])
        right = (len(made) == 1 and script == lab_fingerprint("guest-detonate.sh")
                 and options in ("-", fingerprint(NIGHTLY_OPTIONS)) and compare in ("-", lab_fingerprint("guest-compare.py")))
        out.append("approved: the lab's own unit lab-detonate.service (PERS-SYSTEMD-LOCAL), one finding" if right
                   else "approved: something that is not the lab's own files")
        if not right:
            failed.append("approval-lab-files")
    elif approvals:
        out.append("approved: nothing")
    return out, "nightly test: " + ("passed" if not failed else "FAILED: " + " ".join(failed))


def main():
    args = sys.argv[1:]
    header = ["# Summary of an offline lab run, made by as-scanlab.sh from values it could check.",
              "# Everything else in this folder (raw/) is untrusted data from a machine that ran malware."]
    if args[:1] == ["--lexers"]:
        folder = pathlib.Path(args[1])
        lines, closing = lexer_lines(folder)
        (folder / "summary.txt").write_text("\n".join(header + lines + [closing]) + "\n")
        return 0 if closing.endswith("passed") else 1
    if args[:1] == ["--nightly"]:
        folder = pathlib.Path(args[1])
        lines, closing = nightly_lines(folder)
        (folder / "summary.txt").write_text("\n".join(header + lines + [closing]) + "\n")
        return 0 if closing.endswith("passed") else 1
    if args[:1] == ["--timeline-test"]:
        folder = pathlib.Path(args[1])
        lines, closing = timeline_test_lines(folder)
        (folder / "summary.txt").write_text("\n".join(header + lines + [closing]) + "\n")
        return 0 if closing.endswith("passed") else 1
    if args[:1] == ["--helper"]:
        desktops = [d for d in args[1].split(",") if d]
        if not desktops or any(d not in HELPER_DESKTOPS for d in desktops):
            sys.exit("summarize: --helper takes names from: " + " ".join(HELPER_DESKTOPS))
        folder = pathlib.Path(args[2])
        lines, closing = helper_lines(folder, desktops)
        (folder / "summary.txt").write_text("\n".join(header + lines + [closing]) + "\n")
        return 0 if closing.endswith("passed") else 1
    if args[:1] == ["--desktops"]:
        desktops = [d for d in args[1].split(",") if d]
        if not desktops or any(d not in DESKTOP_NAMES for d in desktops):
            sys.exit("summarize: --desktops takes names from: " + " ".join(DESKTOP_NAMES))
        folder = pathlib.Path(args[2])
        sections, closing = desktop_lines(folder, desktops)
        for desktop, lines in sections.items():
            verdict = lines[-1].removeprefix("  verdict: ")
            (folder / f"summary-{desktop}.txt").write_text("\n".join(header + lines + [f"desktop {desktop}: {verdict}"]) + "\n")
        everything = [line for lines in sections.values() for line in lines]
        (folder / "summary.txt").write_text("\n".join(header + everything + [closing]) + "\n")
        return 0 if closing.endswith("passed") else 1
    clean = None
    if args[:1] == ["--clean"]:
        only = args[3].split(",") if args[2:3] == ["--only"] else ()
        clean = clean_names(args[1], only)
        args = args[4:] if only else args[2:]
    folder = pathlib.Path(args[0])
    lines = ["# Summary of an offline lab run, made by as-scanlab.sh from values it could check.",
             "# Everything else in this folder (raw/) is untrusted data from a machine that ran malware."]
    lines += lines_for(folder, clean) or ["no run came back"]
    (folder / "summary.txt").write_text("\n".join(lines) + "\n")
    return 1 if clean is not None and not lines[-1].endswith("passed") else 0


if __name__ == "__main__":
    sys.exit(main())
