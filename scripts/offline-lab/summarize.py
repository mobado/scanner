#!/usr/bin/env python3
"""Writes summary.txt for the reports the offline lab brought back.  python3 -I summarize.py FOLDER

FOLDER holds raw/<run>/{report.json,before.json,console.log} and raw/series-*.txt, which come
from an account that may have been taken over: everything in them is data a sample controls.
The summary therefore holds only what can be checked here: the sample's SHA-256 (64 hexadecimal
characters), a family name of letters, digits and . _ - (at most 40), who ran it (two fixed
phrases), rules by their id (capitals, digits and -) with a severity from a fixed list, and
counts. No text of the reports is ever copied: no titles, no evidence, no command lines.
"""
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
bin busybox getty syslogd klogd watchdog mysqld php-fpm ntpd dhclient NetworkManager""".split())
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
        exe = c.get("exe") if isinstance(c.get("exe"), str) else ""
        # what the system's own programs do is not what is looked for
        if (path_class(exe) or "").startswith("system folder"):
            continue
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
              ("Bad system call", "a system call the system refuses"), ("failed", "it reports that something failed"), ("Aborted", "aborted"), ("not found", "something not found")]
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
            out.append("  " + what.format(len([line for line in body.splitlines() if line.strip()])) + (f" ({', '.join(kinds)})" if kinds else ""))
    block = re.search(r"^LAB: files made or changed since the start:\n(.*?)(?=^LAB: |\Z)", text, re.S | re.M)
    if block:
        classes = {}
        for line in block.group(1).splitlines():
            if PATH.fullmatch(line):
                kind = described(line)
                classes[kind] = classes.get(kind, 0) + 1
        out.append("  files made or changed on the disk while it ran: " + (", ".join(f"{n} in {k}" for k, n in sorted(classes.items())) or "none"))
    after = re.search(r"^LAB: processes and sockets after \d+ s:\n(.*?)(?=^» |^LAB: |\Z)", text, re.S | re.M)
    if after:
        classes = {}
        for line in after.group(1).splitlines():
            fields = line.split(None, 3)
            if len(fields) == 4 and fields[0] == "anna" and fields[1].isdigit() and fields[2].isdigit():
                command = fields[3].removeprefix("\\_ ").split(" ")[0]
                kind = described(command) if command.startswith("/") else "a command that is no path"
                classes[kind] = classes.get(kind, 0) + 1
        out.append("  processes of the sample's user left after the run: " + (", ".join(f"{n} from {k}" for k, n in sorted(classes.items())) or "none"))
    return out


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


def file_lines(findings):
    return [f"  program file: {where}, {kind}, {size} bytes" for where, kind, size in program_files(findings)]


def lines_for(folder):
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
    for run in runs:
        log = regular(run / "console.log") or b""
        started = STARTED.search(log)
        sample = started.group(1).decode() if started else None
        who = WHO[started.group(2)] if started else "unknown"
        family = families.get(sample, "not-known") if sample else "not-known"
        out.append(f"sample {sample or 'unknown'} family {family} ran as {who}  folder {run.name}")
        after_report, before_report = load(run / "report.json"), load(run / "before.json")
        if after_report is None:
            out.append("  no report came back")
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
    return out


def main():
    folder = pathlib.Path(sys.argv[1])
    lines = ["# Summary of an offline lab run, made by as-scanlab.sh from values it could check.",
             "# Everything else in this folder (raw/) is untrusted data from a machine that ran malware."]
    lines += lines_for(folder) or ["no run came back"]
    (folder / "summary.txt").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
