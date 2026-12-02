#!/usr/bin/env python3
"""Writes summary.txt for the reports the offline lab brought back.  python3 -I summarize.py FOLDER

FOLDER holds raw/<run>/{report.json,before.json,console.log} and raw/series-*.txt, which come
from an account that may have been taken over: everything in them is data a sample controls.
The summary therefore holds only what can be checked here: the sample's SHA-256 (64 hexadecimal
characters), a family name of letters, digits and . _ - (at most 40), who ran it (two fixed
phrases), rules by their id (capitals, digits and -) with a severity from a fixed list, and
counts. No text of the reports is ever copied: no titles, no evidence, no command lines.
"""
import json
import pathlib
import re
import sys

SEVERITIES = ["critical", "high", "medium", "low", "info"]
RULE = re.compile(r"[A-Z0-9-]{1,40}")
FAMILY = re.compile(r"[A-Za-z0-9._-]{1,40}")
RUN = re.compile(r"[A-Za-z0-9-]{1,45}")
STARTED = re.compile(rb"LAB: starting ([0-9a-f]{64}) as (anna|root)\b")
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


def report(path):
    data = regular(path)
    if data is None:
        return None
    try:
        parsed = json.loads(data)
    except (ValueError, RecursionError):
        return None
    if not isinstance(parsed, dict) or not isinstance(parsed.get("findings"), list) or too_deep(parsed):
        return None
    return [f for f in parsed["findings"] if isinstance(f, dict)]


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


def lines_for(folder):
    families = {}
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
        after, before = report(run / "report.json"), report(run / "before.json")
        if after is None:
            out.append("  no report came back")
            continue
        seen = {identity(f) for f in before or []}
        new = [f for f in after if identity(f) not in seen]
        counts = counted(new)
        out.append(f"  findings now {len(after)}, new since before the sample ran {len(new)}")
        shown = False
        for severity in SEVERITIES:
            for (level, rule), number in sorted(counts.items()):
                if level == severity:
                    out.append(f"  new {severity} {rule} {number}")
                    shown = severity in SEVERITIES[:3] or shown
        if not shown:
            out.append("  nothing new at medium or above")
    return out


def main():
    folder = pathlib.Path(sys.argv[1])
    lines = ["# Summary of an offline lab run, made by as-scanlab.sh from values it could check.",
             "# Everything else in this folder (raw/) is untrusted data from a machine that ran malware."]
    lines += lines_for(folder) or ["no run came back"]
    (folder / "summary.txt").write_text("\n".join(lines) + "\n")


if __name__ == "__main__":
    main()
