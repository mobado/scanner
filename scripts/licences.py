#!/usr/bin/env python3
"""Write packaging/deb/copyright: the licences of everything linked into /usr/bin/scanner.

    python3 -I scripts/licences.py           write the file
    python3 -I scripts/licences.py --check   fail if the file in the repository is not what it should be

The list covers the scanner itself, every Rust library that `cargo tree` says is linked into the
program as the .deb builds it (normal dependencies of the default features for
x86_64-unknown-linux-gnu; no build scripts, procedural macros or test-only libraries, whose code
is not in the program), and Rust's standard library with the libraries it links, from the
rust-src component of the Rust in .github/workflows/ci.yml (RUST_VERSION).

For each library: its name and version, its licence (from its Cargo.toml), the copyright lines of
its licence files and the texts of those files. A text that /usr/share/common-licenses holds
(Apache-2.0, GPL) is referred to; every other one is written out once, under its licence's name
(a second, different text of the same licence is named after the first library that has it).

A library whose package has no licence file, or a file that holds several licences, stops the
script, naming it. It is then resolved in packaging/licences/overrides.toml with the texts and the
copyright taken from a named source (the library's own repository at the commit it was published
from); a copyright is never guessed. A library without a copyright line in its licence files is
credited to the authors its Cargo.toml names, which the file says.

The same Cargo.lock and the same Rust give the same file, byte for byte. Debian's format:
https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/
"""

import json
import os
import re
import subprocess
import sys
import tomllib

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT = os.path.join(ROOT, "packaging/deb/copyright")
OVERRIDES = os.path.join(ROOT, "packaging/licences/overrides.toml")
TARGET = "x86_64-unknown-linux-gnu"

# texts every Debian system has in /usr/share/common-licenses: referred to, not written out
COMMON = {
    "Apache-2.0": "Apache-2.0",
    "GPL-2.0-only": "GPL-2",
    "GPL-2.0-or-later": "GPL-2",
    "GPL-3.0-only": "GPL-3",
    "GPL-3.0-or-later": "GPL-3",
}
# the exceptions a licence may have, as copyright-format writes them
EXCEPTIONS = {"LLVM-exception": "LLVM exception"}
LICENCE_FILE = re.compile(r"^(LICEN[CS]E|COPYING|UNLICENSE)", re.IGNORECASE)

THE_SCANNER = """\
 This program is free software: you can redistribute it and/or modify
 it under the terms of the GNU General Public License as published by
 the Free Software Foundation, version 3.
 .
 This program is distributed in the hope that it will be useful,
 but WITHOUT ANY WARRANTY; without even the implied warranty of
 MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 GNU General Public License for more details.
 .
 On Debian systems, the complete text of the GNU General Public
 License version 3 can be found in "/usr/share/common-licenses/GPL-3".
"""


class Stop(Exception):
    """Something the script will not decide by itself."""


def run(*args, cwd=ROOT, env=None):
    done = subprocess.run(args, cwd=cwd, env=env, capture_output=True, text=True, check=False)
    if done.returncode != 0:
        raise Stop(f"{' '.join(args[:3])} … failed:\n{done.stderr.strip()}")
    return done.stdout


# ---------------------------------------------------------------------------------- the libraries


def linked_libraries():
    """(name, version, folder, licence, authors) of every library linked into the program, the
    scanner itself left out, from `cargo tree` and `cargo metadata`."""
    tree = run("cargo", "tree", "--locked", "-e", "normal,no-proc-macro", "--target", TARGET,
               "--prefix", "none", "-f", "{p}")
    linked = set()
    for line in tree.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[1].startswith("v"):
            linked.add((parts[0], parts[1][1:]))
    meta = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked", "--filter-platform", TARGET))
    root = meta["resolve"]["root"]
    out = []
    for p in meta["packages"]:
        if p["id"] != root and (p["name"], p["version"]) in linked:
            out.append(library(p))
            linked.discard((p["name"], p["version"]))
    linked = {lib for lib in linked if lib[0] != "scanner"}
    if linked:
        raise Stop(f"cargo tree names libraries cargo metadata does not know: {sorted(linked)}")
    return out


def library(p):
    return {
        "name": p["name"],
        "version": p["version"],
        "folder": os.path.dirname(p["manifest_path"]),
        "licence": p["license"],
        "authors": p["authors"],
        "files": [p["license_file"]] if p.get("license_file") else [],
    }


def rust_version():
    """The Rust the release is built with, which must be the one that runs this."""
    ci = open(os.path.join(ROOT, ".github/workflows/ci.yml"), encoding="utf-8").read()
    wanted = re.search(r'RUST_VERSION: "([0-9.]+)"', ci).group(1)
    have = run("rustc", "--version").split()[1]
    if have != wanted:
        raise Stop(f"this is Rust {have}, the release is built with {wanted} (RUST_VERSION): "
                   "the standard library would be listed for the wrong Rust")
    return wanted


def standard_library():
    """The libraries of Rust's standard library that a program links: std and what it depends on
    with the features of Rust's own build (backtrace), and of those only the ones the toolchain
    ships compiled (a library the build does not use has no .rlib)."""
    sysroot = run("rustc", "--print", "sysroot").strip()
    library_dir = os.path.join(sysroot, "lib/rustlib/src/rust/library")
    if not os.path.isfile(os.path.join(library_dir, "Cargo.lock")):
        raise Stop("the rust-src component is missing: rustup component add rust-src")
    env = dict(os.environ, RUSTC_BOOTSTRAP="1")
    vendor = os.path.join(library_dir, "vendor")
    meta = json.loads(run(
        "cargo", "metadata", "--format-version", "1", "--locked", "--offline", "--filter-platform", TARGET,
        "--manifest-path", os.path.join(library_dir, "Cargo.toml"), "--features", "std/backtrace",
        "--config", "source.crates-io.replace-with='vendored'",
        "--config", f"source.vendored.directory='{vendor}'",
        env=env))
    packages = {p["id"]: p for p in meta["packages"]}
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    std = next(i for i, p in packages.items() if p["name"] == "std")
    shipped = set()
    for name in os.listdir(os.path.join(sysroot, "lib/rustlib", TARGET, "lib")):
        m = re.match(r"lib(.+)-[0-9a-f]+\.rlib$", name)
        if m:
            shipped.add(m.group(1))
    seen, todo = set(), [std]
    while todo:
        i = todo.pop()
        if i in seen or packages[i]["name"].replace("-", "_") not in shipped:
            continue
        seen.add(i)
        todo += [d["pkg"] for d in nodes[i]["deps"] if any(k["kind"] is None for k in d["dep_kinds"])]
    out = []
    for i in seen:
        lib = library(packages[i])
        lib["std"] = True
        # the copy of a library in the rust-src component lies under library/ or library/vendor/
        lib["shown"] = "rust-src/" + os.path.relpath(lib["folder"], os.path.dirname(library_dir))
        out.append(lib)
    return out


# ------------------------------------------------------------------------------------ the texts


def classify(text):
    """The licences a licence text is, by the words only that licence has."""
    found = set()
    if "Apache License" in text and "Version 2.0" in text:
        found.add("Apache-2.0")
    if "LLVM Exceptions to the Apache 2.0 License" in text:
        found.add("LLVM-exception")
    if "Permission is hereby granted, free of charge, to any" in " ".join(text.split()) \
            and "UNICODE LICENSE V3" not in text:
        found.add("MIT")
    if "Redistribution and use in source and binary forms" in " ".join(text.split()):
        found.add("BSD-3-Clause" if "Neither the name" in text or "names of its contributors" in text
                  else "BSD-2-Clause")
    flat = " ".join(text.split())
    if "Permission to use, copy, modify, and/or distribute this software for any purpose" in flat:
        found.add("ISC" if "provided that the above copyright notice" in flat else "0BSD")
    if "This software is provided 'as-is'" in flat:
        found.add("Zlib")
    if "UNICODE LICENSE V3" in text:
        found.add("Unicode-3.0")
    if "This is free and unencumbered software released into the public domain" in flat:
        found.add("Unlicense")
    if "Boost Software License" in text:
        found.add("BSL-1.0")
    if "GNU GENERAL PUBLIC LICENSE" in text:
        found.add("GPL-3.0-only" if "Version 3" in text else "GPL-2.0-only")
    if "Mozilla Public License Version 2.0" in text:
        found.add("MPL-2.0")
    return found


COPYRIGHT = re.compile(r"^(?:copyright|\(c\)|©)\s*(?:\(c\)|©)?\s*(.*)$", re.IGNORECASE)
NOT_A_HOLDER = re.compile(r"\[yyyy\]|\{yyyy\}|<year>|\[name|name of copyright owner|^(license|notice|holders?|owners?|"
                          r"and|statement|law|protection|the above|this|for)\b", re.IGNORECASE)


def uncommented(text):
    """A text written as comments (`// …`), without the comment signs."""
    lines = text.splitlines()
    signs = [line for line in lines if line.strip()]
    for sign in ("//", "#"):
        if signs and all(line.lstrip().startswith(sign) for line in signs):
            return "\n".join(re.sub(r"^\s*" + re.escape(sign) + r" ?", "", line) for line in lines)
    return text


def copyright_lines(text):
    """The holders a licence text names (`Copyright (c) 2018 Someone` gives `2018 Someone`)."""
    out = []
    for line in uncommented(text).splitlines():
        m = COPYRIGHT.match(line.strip())
        if not m:
            continue
        holder = re.sub(r"\s+", " ", m.group(1)).strip().rstrip(".")
        holder = re.sub(r"\s*All rights reserved$", "", holder, flags=re.IGNORECASE).rstrip(".,")
        if holder and not NOT_A_HOLDER.search(holder) and line.strip()[:9].lower() == "copyright":
            out.append(holder)
    return out


def body(text):
    """A licence text as it is written out: without its copyright lines and comment signs, lines
    without trailing blanks, at most one empty line in a row."""
    lines = []
    for line in uncommented(text).expandtabs().splitlines():
        line = line.rstrip()
        if copyright_lines(line):
            continue
        if not line and (not lines or not lines[-1]):
            continue
        lines.append(line)
    while lines and not lines[-1]:
        lines.pop()
    # the indentation all lines share
    indent = min((len(line) - len(line.lstrip()) for line in lines if line), default=0)
    return [line[indent:] for line in lines]


def same(lines):
    """What makes two texts the same text: the words, in order, without a title line."""
    words = " ".join(lines).split()
    for title in (["MIT", "License"], ["The", "MIT", "License", "(MIT)"], ["ISC", "License"]):
        if words[:len(title)] == title:
            words = words[len(title):]
    return " ".join(words)


# ------------------------------------------------------------------------------- the expressions


def tokens(expression):
    return re.findall(r"\(|\)|[A-Za-z0-9.+-]+(?:-exception)?|/", expression.replace("/", " / "))


def ids(expression):
    """The licences an SPDX expression names (exceptions apart)."""
    words = tokens(expression)
    out, skip = [], False
    for word in words:
        if word in ("(", ")", "/", "OR", "AND"):
            continue
        if word == "WITH":
            skip = True
            continue
        if skip:
            skip = False
            out.append(("exception", word))
            continue
        out.append(("licence", word))
    return out


def debian(expression):
    """An SPDX expression as copyright-format writes it: `MIT or Apache-2.0`,
    `Apache-2.0 with LLVM exception`; the old `MIT/Apache-2.0` is `MIT or Apache-2.0`."""
    out, words = [], tokens(expression)
    i = 0
    while i < len(words):
        word = words[i]
        if word in ("OR", "/"):
            out.append("or")
        elif word == "AND":
            out.append("and")
        elif word == "WITH":
            i += 1
            out.append(f"with {EXCEPTIONS[words[i]]}")
        else:
            out.append(word)
        i += 1
    return " ".join(out).replace("( ", "(").replace(" )", ")")


# --------------------------------------------------------------------------------------- the list


def overrides():
    with open(OVERRIDES, "rb") as f:
        listed = tomllib.load(f)
    return {(o["name"], o["version"]): o for o in listed.get("library", [])}


def licence_files(lib, fixed):
    """The licence files of a library: those of its package (or of an override), as paths."""
    if fixed and "files" in fixed:
        return [os.path.join(ROOT, f) for f in fixed["files"]]
    folder = lib["folder"]
    files = [os.path.join(folder, f) for f in sorted(os.listdir(folder)) if LICENCE_FILE.match(f)
             and os.path.isfile(os.path.join(folder, f))]
    sub = os.path.join(folder, "LICENSES")
    if os.path.isdir(sub):
        files += [os.path.join(sub, f) for f in sorted(os.listdir(sub))]
    files += [os.path.join(folder, f) for f in lib["files"] if os.path.join(folder, f) not in files]
    if fixed:
        files += [os.path.join(ROOT, f) for f in fixed.get("add_files", [])]
    return files


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


def gather(rust):
    """Every library with its licence, copyright and texts; raises Stop on what it cannot decide."""
    fixed_for = overrides()
    used_overrides = set()
    libraries = linked_libraries() + standard_library()
    stops = []
    entries = []
    texts = {}  # licence -> list of (same-key, lines, first library)
    for lib in sorted(libraries, key=lambda lib: (lib.get("std", False), lib["name"], lib["version"])):
        key = (lib["name"], lib["version"])
        fixed = fixed_for.get(key)
        if fixed:
            used_overrides.add(key)
            if fixed.get("rust", rust) != rust:
                stops.append(f"{lib['name']}: its entry was checked against Rust {fixed['rust']}, not {rust}: "
                             "look at the texts of the new Rust and raise it")
        files = licence_files(lib, fixed)
        if not files:
            stops.append(f"{lib['name']} {lib['version']}: its package has no licence file")
            continue
        expression = (fixed or {}).get("licence", lib["licence"])
        if not expression:
            stops.append(f"{lib['name']} {lib['version']}: its Cargo.toml names no licence")
            continue
        found = {}
        holders = []
        for path in files:
            text = read(path)
            if "THIRD-PARTY" in os.path.basename(path).upper():
                # the notices of code it took from others: their holders, under its own licences
                holders += [h for h in copyright_lines(text) if h not in holders]
                continue
            kinds = classify(text)
            if not kinds and len(text) < 1000:
                # a note that points to the licence files ("dual-licensed under the Unlicense and MIT")
                continue
            if len(kinds - {"Apache-2.0"}) > 1 or (len(kinds) > 1 and "LLVM-exception" not in kinds):
                stops.append(f"{lib['name']} {lib['version']}: {os.path.basename(path)} holds several licences "
                             f"({', '.join(sorted(kinds))})")
                continue
            if not kinds:
                stops.append(f"{lib['name']} {lib['version']}: {os.path.basename(path)} is no licence it knows")
                continue
            kind = sorted(kinds - {"Apache-2.0"} or kinds)[0]
            found.setdefault(kind, path)
            holders += [h for h in copyright_lines(text) if h not in holders]
        wanted = ids(expression)
        for kind, name in wanted:
            if kind == "licence" and name not in COMMON and name not in found:
                # an alternative of an "or" may come without its text; a needed one may not
                if not any(n in found or n in COMMON for k, n in wanted if k == "licence" and n != name) \
                        or " AND " in expression and "OR" not in expression:
                    stops.append(f"{lib['name']} {lib['version']}: no text of {name} among its licence files")
        if fixed and "copyright" in fixed:
            holders = list(fixed["copyright"])
            said = f"copyright as {fixed['source']} says"
        elif holders and lib["authors"] and all(re.fullmatch(r"[0-9 ,-]+", h) for h in holders):
            # a copyright line with years only ("Copyright (c) 2015"): the holders are its authors
            holders = [f"{', '.join(holders)} the authors named in its Cargo.toml: {', '.join(lib['authors'])}"]
            said = "its licence files give the years only: the holders are the authors its Cargo.toml names"
        elif holders and all(re.fullmatch(r"[0-9 ,-]+", h) for h in holders):
            stops.append(f"{lib['name']} {lib['version']}: its copyright line names years only and it has no authors; "
                         f"give its holders in {os.path.relpath(OVERRIDES, ROOT)} with their source")
            continue
        elif holders:
            said = "copyright from its licence files"
        elif lib["authors"]:
            holders = [f"the authors named in its Cargo.toml: {', '.join(lib['authors'])}"]
            said = "no copyright line in its licence files: credited to the authors its Cargo.toml names"
        else:
            stops.append(f"{lib['name']} {lib['version']}: no copyright line and no authors; give one in "
                         f"{os.path.relpath(OVERRIDES, ROOT)} with its source")
            continue
        if fixed and "copyright" not in fixed:
            said += f"; licence files from {fixed['source']}"
        variants = {}
        for kind, path in sorted(found.items()):
            if kind in COMMON:
                continue
            lines = body(read(path))
            if kind == "LLVM-exception":
                start = next(i for i, line in enumerate(lines) if "LLVM Exceptions" in line)
                end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("----")), len(lines))
                lines = lines[start:end]
            group = texts.setdefault(kind, [])
            for n, (seen, _, _) in enumerate(group):
                if seen == same(lines):
                    variants[kind] = n
                    break
            else:
                group.append((same(lines), lines, lib["name"]))
                variants[kind] = len(group) - 1
        entries.append((lib, expression, holders, said, variants))
    unused = set(fixed_for) - used_overrides
    if unused:
        stops.append(f"overrides of libraries no longer linked, to be removed: {sorted(unused)}")
    if stops:
        raise Stop("\n".join(stops))
    return entries, texts


def name_of(kind, n, texts):
    """The name a licence text goes by: the licence's own for the first text, then
    licence~library for another text of the same licence."""
    return kind if n == 0 else f"{kind}~{texts[kind][n][2]}"


def licence_field(expression, variants, texts):
    out = debian(expression)
    for kind, n in variants.items():
        if n and kind != "LLVM-exception":
            out = re.sub(rf"(?<![\w.~-]){re.escape(kind)}(?![\w.~-])", name_of(kind, n, texts), out)
    return out


def paragraph_text(lines):
    return "".join(f" {line}\n" if line else " .\n" for line in lines)


def write(entries, texts, rust):
    out = []
    add = out.append
    add("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n")
    add("Upstream-Name: scanner\n")
    add("Upstream-Contact: https://github.com/mobado/scanner/issues\n")
    add("Source: https://github.com/mobado/scanner\n")
    add("Comment: /usr/bin/scanner is built from this source and links the Rust libraries\n")
    add(" listed below, each with its version, licence and copyright, and Rust's standard\n")
    add(f" library from Rust {rust}. Made by scripts/licences.py from Cargo.lock; not to be\n")
    add(" edited by hand. The paths name each library as cargo and the rust-src component\n")
    add(" hold it.\n")
    add("\nFiles: *\nCopyright: 2026 mobado\nLicense: GPL-3.0-only\n")
    for lib, expression, holders, said, variants in entries:
        where = lib.get("shown") or f"cargo-registry/{lib['name']}-{lib['version']}"
        add(f"\nFiles: {where}/*\n")
        add("Copyright: " + "\n ".join(holders) + "\n")
        add(f"License: {licence_field(expression, variants, texts)}\n")
        part = "Rust's standard library" if lib.get("std") else "linked into /usr/bin/scanner"
        add(f"Comment: {lib['name']} {lib['version']}, {part}; {said}.\n")
    add("\nLicense: GPL-3.0-only\n" + THE_SCANNER)
    used = sorted({n for _, expression, _, _, _ in entries for k, n in ids(expression) if k == "licence"})
    for name in used:
        if name in COMMON:
            if name == "GPL-3.0-only":
                continue
            add(f"\nLicense: {name}\n")
            add(f" On Debian systems, the complete text of this licence can be found in\n")
            add(f" \"/usr/share/common-licenses/{COMMON[name]}\".\n")
    exceptions = sorted({n for _, expression, _, _, _ in entries for k, n in ids(expression) if k == "exception"})
    for name in exceptions:
        for n, (_, lines, _) in enumerate(texts.get(name, [])):
            add(f"\nLicense: Apache-2.0 with {EXCEPTIONS[name]}\n")
            add(" On Debian systems, the complete text of the Apache License 2.0 can be found\n")
            add(" in \"/usr/share/common-licenses/Apache-2.0\". The exception:\n .\n")
            add(paragraph_text(lines))
    for kind in sorted(texts):
        if kind in EXCEPTIONS:
            continue
        for n, (_, lines, _) in enumerate(texts[kind]):
            add(f"\nLicense: {name_of(kind, n, texts)}\n")
            add(paragraph_text(lines))
    return "".join(out)


def check_complete(text):
    """Every licence a License: field names has its own paragraph."""
    paragraphs = set(re.findall(r"\n\nLicense: (.+)\n", text))
    missing = []
    for field in re.findall(r"^Files: .*\nCopyright: (?:.*\n)(?: .*\n)*License: (.+)\n", text, re.MULTILINE):
        names = re.split(r"\s+(?:or|and)\s+", field.replace("(", "").replace(")", ""))
        for name in names:
            if name not in paragraphs:
                missing.append(f"{field}: no paragraph for {name}")
    if missing:
        raise Stop("\n".join(sorted(set(missing))))


def main(argv):
    try:
        rust = rust_version()
        entries, texts = gather(rust)
        text = write(entries, texts, rust)
        check_complete(text)
    except Stop as stop:
        print(f"licences.py: {stop}", file=sys.stderr)
        return 1
    if "--check" in argv:
        try:
            have = read(OUT)
        except OSError:
            have = ""
        if have != text:
            print("licences.py: packaging/deb/copyright is not what Cargo.lock gives; "
                  "run  python3 -I scripts/licences.py  and commit it", file=sys.stderr)
            return 1
        print(f"licences.py: packaging/deb/copyright is up to date ({len(entries)} libraries)")
        return 0
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print(f"licences.py: wrote {os.path.relpath(OUT, ROOT)} ({len(entries)} libraries)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
