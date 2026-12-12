# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 The GLASSCAGE Authors
"""Every file that states the version agrees.

`__version__` once stayed at 1.0.0rc3 after the package had moved on, and
docs/README.md still said 1.0.0rc3 at 1.1.0. The release workflow also refuses a tag
that does not match these files; this test catches the drift before tagging.
"""

from __future__ import annotations

import pathlib
import re
import unittest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

import glasscage

ROOT = pathlib.Path(__file__).resolve().parent.parent


def _read(rel: str) -> str:
    return (ROOT / rel).read_text(encoding="utf-8")


@unittest.skipIf(tomllib is None, "reading pyproject.toml needs tomllib (Python 3.11+)")
class VersionConsistencyTest(unittest.TestCase):
    def setUp(self):
        self.version = tomllib.loads(_read("pyproject.toml"))["project"]["version"]

    def test_package_version(self):
        self.assertEqual(glasscage.__version__, self.version)

    def test_citation_version(self):
        match = re.search(r"^version: (\S+)$", _read("CITATION.cff"), re.MULTILINE)
        self.assertIsNotNone(match)
        self.assertEqual(match[1], self.version)

    def test_docs_index_version(self):
        match = re.search(r"\*\*Version:\*\* (\S+)", _read("docs/README.md"))
        self.assertIsNotNone(match)
        self.assertEqual(match[1], self.version)

    def test_changelog_has_a_section(self):
        self.assertIn(f"## [{self.version}]", _read("CHANGELOG.md"))


if __name__ == "__main__":
    unittest.main()
