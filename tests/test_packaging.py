# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 The GLASSCAGE Authors
"""Packaging regression gate: bundled data must ship in the wheel.

1.1.0 added the knowledge-base JSON files under glasscage/data/, but
[tool.setuptools.package-data] did not list them. A normal `pip install .` therefore
built a wheel without them, and `glasscage --demo` failed with FileNotFoundError. The
rest of the suite never noticed because it imports from the source tree.

This test pins the declaration. CI's build job additionally installs the built wheel
outside the checkout and runs the README quickstart.
"""

from __future__ import annotations

import fnmatch
import pathlib
import unittest

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    tomllib = None  # type: ignore[assignment]

ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA = ROOT / "glasscage" / "data"


@unittest.skipIf(tomllib is None, "reading pyproject.toml needs tomllib (Python 3.11+)")
class PackageDataTest(unittest.TestCase):
    def _package_data(self) -> dict:
        cfg = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
        return cfg["tool"]["setuptools"]["package-data"]

    def test_every_knowledge_base_file_is_declared(self):
        package_data = self._package_data()
        files = sorted(DATA.glob("*.json"))
        self.assertTrue(files, "expected knowledge-base JSON files under glasscage/data/")
        undeclared = []
        for path in files:
            in_data_pkg = path.relative_to(DATA).as_posix()
            in_top_pkg = path.relative_to(ROOT / "glasscage").as_posix()
            declared = any(
                fnmatch.fnmatch(in_data_pkg, pattern)
                for pattern in package_data.get("glasscage.data", [])
            ) or any(
                fnmatch.fnmatch(in_top_pkg, pattern)
                for pattern in package_data.get("glasscage", [])
            )
            if not declared:
                undeclared.append(in_top_pkg)
        self.assertEqual(undeclared, [], "missing from [tool.setuptools.package-data]")


if __name__ == "__main__":
    unittest.main()
