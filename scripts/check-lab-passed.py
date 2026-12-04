#!/usr/bin/env python3
"""Checks docs/lab-passed/<version>.txt: each must be the summary.txt of a passing run of
`as-scanlab.sh helper --desktop all`, so that the apt repository's stable suite takes only
versions whose pkexec helper was tried on KDE, GNOME and Xfce.
    python3 -I scripts/check-lab-passed.py [REPOSITORY]"""
import pathlib
import re
import sys

DESKTOPS = ["kde", "gnome", "xfce"]
CHECKS = ["root-scan", "window-not-root", "non-admin-refused", "window-says-why"]
VERSION = re.compile(r"\d+\.\d+\.\d+")


def problems(folder):
    found = []
    for path in sorted(folder.glob("*")):
        if path.name == "README.md":
            continue
        if path.suffix != ".txt" or not VERSION.fullmatch(path.stem):
            found.append(f"{path.name}: only <version>.txt files belong here")
            continue
        lines = [line for line in path.read_text(errors="replace").splitlines() if line and not line.startswith("#")]
        wanted = [f"desktop {d} {c}: passed" for d in DESKTOPS for c in CHECKS] + ["helper test: passed"]
        if lines != wanted:
            found.append(f"{path.name}: not the summary of a passing helper test on {', '.join(DESKTOPS)}")
    return found


def main():
    repository = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else ".")
    found = problems(repository / "docs" / "lab-passed")
    for problem in found:
        print(f"lab-passed check FAILED: {problem}")
    if not found:
        print("lab-passed check: every record is a passing helper test")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
