#!/usr/bin/env python3
"""Tests of scripts/licences.py, with made-up libraries in a temporary folder (no cargo, no network).

    python3 -I scripts/test_licences.py
"""

import importlib.util
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location("licences", os.path.join(HERE, "licences.py"))
licences = importlib.util.module_from_spec(spec)
spec.loader.exec_module(licences)

MIT = """Copyright (c) 2019 Ann Example
Copyright (c) 2020 Bo Example. All rights reserved.

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction.

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.
"""
APACHE = """                                 Apache License
                           Version 2.0, January 2004

      2. Grant of Copyright License. Subject to the terms and conditions of
      this License, each Contributor hereby grants to You a perpetual,
      copyright license to reproduce, prepare Derivative Works of,

   Copyright [yyyy] [name of copyright owner]
"""
UNICODE = """UNICODE LICENSE V3

Copyright © 1991-2024 Unicode, Inc.

Permission is hereby granted, free of charge, to any person obtaining a
copy of data files and any associated documentation (the "Data Files")
"""


class Texts(unittest.TestCase):
    def test_a_text_is_the_licence_whose_words_it_has(self):
        self.assertEqual(licences.classify(MIT), {"MIT"})
        self.assertEqual(licences.classify(APACHE), {"Apache-2.0"})
        # the Unicode licence uses the MIT licence's first words
        self.assertEqual(licences.classify(UNICODE), {"Unicode-3.0"})
        bsd = "Redistribution and use in source and binary forms, with or without modification"
        self.assertEqual(licences.classify(bsd), {"BSD-2-Clause"})
        self.assertEqual(licences.classify(bsd + "\nNeither the name of Example"), {"BSD-3-Clause"})
        isc = "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee"
        self.assertEqual(licences.classify(isc + " is hereby granted, provided that the above copyright notice"), {"ISC"})
        self.assertEqual(licences.classify(isc + " is hereby granted."), {"0BSD"})
        self.assertEqual(licences.classify("This project is dual-licensed under the Unlicense and MIT licenses."), set())

    def test_the_holders_are_the_copyright_lines_and_not_the_words_of_a_licence(self):
        self.assertEqual(licences.copyright_lines(MIT), ["2019 Ann Example", "2020 Bo Example"])
        # Apache's template and its "copyright license" are no holders
        self.assertEqual(licences.copyright_lines(APACHE), [])
        self.assertEqual(licences.copyright_lines("// Copyright 2015 The Chromium Authors. All rights reserved."),
                         ["2015 The Chromium Authors"])
        self.assertEqual(licences.copyright_lines(UNICODE), ["1991-2024 Unicode, Inc"])

    def test_the_text_written_out_has_no_copyright_lines_and_one_empty_line_at_most(self):
        lines = licences.body(MIT)
        self.assertEqual(lines[0], "Permission is hereby granted, free of charge, to any person obtaining a copy")
        self.assertNotIn("Copyright (c) 2019 Ann Example", lines)
        self.assertNotIn(["", ""], [lines[i:i + 2] for i in range(len(lines) - 1)])
        # the same words in other lines, and with a title, are the same text
        rewrapped = "MIT License\n\n" + " ".join(MIT.split("\n", 3)[3].split())
        self.assertEqual(licences.same(licences.body(rewrapped)), licences.same(lines))

    def test_licences_are_written_as_debian_writes_them(self):
        self.assertEqual(licences.debian("MIT/Apache-2.0"), "MIT or Apache-2.0")
        self.assertEqual(licences.debian("(MIT OR Apache-2.0) AND Unicode-3.0"), "(MIT or Apache-2.0) and Unicode-3.0")
        self.assertEqual(licences.debian("Apache-2.0 WITH LLVM-exception OR MIT"), "Apache-2.0 with LLVM exception or MIT")
        self.assertEqual(licences.ids("Apache-2.0 WITH LLVM-exception OR MIT"),
                         [("licence", "Apache-2.0"), ("exception", "LLVM-exception"), ("licence", "MIT")])


class List(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.libraries = []
        self.saved = (licences.linked_libraries, licences.standard_library, licences.overrides)
        licences.linked_libraries = lambda: list(self.libraries)
        licences.standard_library = lambda: []
        licences.overrides = lambda: {}

    def tearDown(self):
        licences.linked_libraries, licences.standard_library, licences.overrides = self.saved
        self.folder.cleanup()

    def library(self, name, licence, files, authors=()):
        folder = os.path.join(self.folder.name, name)
        os.makedirs(folder)
        for file, text in files.items():
            with open(os.path.join(folder, file), "w", encoding="utf-8") as f:
                f.write(text)
        self.libraries.append({"name": name, "version": "1.0.0", "folder": folder, "licence": licence,
                               "authors": list(authors), "files": []})

    def test_a_library_without_a_licence_file_stops_the_list_and_is_named(self):
        self.library("good", "MIT", {"LICENSE": MIT})
        self.library("bare", "MIT OR Apache-2.0", {"README.md": "hello"}, authors=["Someone"])
        with self.assertRaises(licences.Stop) as stop:
            licences.gather("1.100.0")
        self.assertIn("bare 1.0.0: its package has no licence file", str(stop.exception))
        self.assertNotIn("good", str(stop.exception))

    def test_no_holder_at_all_stops_the_list_and_authors_stand_in_only_where_its_cargo_toml_names_them(self):
        no_holder = MIT.split("\n", 3)[3]
        self.library("named", "MIT", {"LICENSE-MIT": no_holder}, authors=["Ann Example"])
        entries, _ = licences.gather("1.100.0")
        self.assertEqual(entries[0][2], ["the authors named in its Cargo.toml: Ann Example"])
        self.library("nobody", "MIT", {"LICENSE-MIT": no_holder})
        with self.assertRaises(licences.Stop) as stop:
            licences.gather("1.100.0")
        self.assertIn("nobody 1.0.0: no copyright line and no authors", str(stop.exception))
        self.libraries.pop()
        self.library("years", "MIT", {"LICENSE-MIT": "Copyright (c) 2015\n\n" + no_holder})
        with self.assertRaises(licences.Stop) as stop:
            licences.gather("1.100.0")
        self.assertIn("years 1.0.0: its copyright line names years only", str(stop.exception))

    def test_each_text_is_written_once_and_each_licence_has_its_text_or_where_to_find_it(self):
        self.library("one", "MIT OR Apache-2.0", {"LICENSE-MIT": MIT, "LICENSE-APACHE": APACHE})
        self.library("two", "MIT", {"LICENSE": MIT.replace("Ann", "Cid")})
        self.library("three", "MIT", {"LICENSE": MIT + "\nAnd one more condition.\n"})
        self.library("four", "Unicode-3.0", {"LICENSE": UNICODE})
        entries, texts = licences.gather("1.100.0")
        text = licences.write(entries, texts, "1.100.0")
        licences.check_complete(text)
        self.assertEqual(text.count("\nLicense: MIT\n Permission is hereby granted"), 1)
        # another text of the same licence goes by the name of the first library that has it
        self.assertIn("\nLicense: MIT~three\n", text)
        self.assertIn("License: MIT~three\nComment: three", text)
        self.assertIn('License: Apache-2.0\n On Debian systems, the complete text of this licence can be found in\n'
                      ' "/usr/share/common-licenses/Apache-2.0".', text)
        self.assertIn("Copyright: 2019 Ann Example\n 2020 Bo Example\n", text)
        # the same input, the same bytes
        again = licences.write(*licences.gather("1.100.0"), "1.100.0")
        self.assertEqual(again, text)
        # a licence without a paragraph is found
        with self.assertRaises(licences.Stop):
            licences.check_complete(text.replace("\nLicense: Unicode-3.0\n UNICODE", "\nLicense: Other\n UNICODE"))


if __name__ == "__main__":
    sys.exit(0 if unittest.main(exit=False).result.wasSuccessful() else 1)
