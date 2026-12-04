"""Dependency tests: the 'no dependencies' claim, checked like any other.

The README says the demo is standard library only, plus Pillow for one PNG.
Until 0.6.0 that claim lived nowhere machine-readable: no pyproject, no
pinned Python, and Pillow was an import in a tools script that a fresh
checkout could not run. These tests scan the actual imports and compare
them with the actual declaration, so the claim can fail.
"""

from __future__ import annotations

import ast
import os
import sys
import tomllib
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
LOCAL = {"server", "probe", "consistency", "signals", "limits", "wall",
         "mirror", "correlate", "session", "wall2", "schemas", "watcher",
         "honeyfiles", "linecheck", "ladder", "labyrinth", "honeytokens"}

CORE_FILES = ["server.py", "probe.py", "consistency.py", "signals.py",
              "limits.py", "wall.py", "mirror.py", "correlate.py",
              "session.py", "wall2.py", "schemas.py", "watcher.py",
              "honeyfiles.py", "linecheck.py", "ladder.py",
              "labyrinth.py", "honeytokens.py",
              "tests/test_traps.py", "tests/test_bounds.py",
              "tests/test_regression.py", "tests/test_oracle.py",
              "tests/test_pilot.py", "tests/test_smoke.py",
              "tests/test_limits.py", "tests/test_mirror.py",
              "tests/test_wall.py", "tests/test_correlate.py",
              "tests/test_disclosed_canary_tarpit.py",
              "tests/test_session.py", "tests/test_wall2.py",
              "tests/test_schemas.py", "tests/test_watcher.py",
              "tests/test_honeyfiles.py", "tests/test_constraints.py",
              "tests/test_boundary.py", "tests/test_suggestions.py",
              "tests/test_trap_followup.py", "tests/test_ante.py"]


def imports_of(relpath: str) -> set[str]:
    with open(os.path.join(ROOT, relpath), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    found = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            found.update(a.name.split(".")[0] for a in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            found.add(node.module.split(".")[0])
    return found


class DependencyDeclarationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(os.path.join(ROOT, "pyproject.toml"), "rb") as fh:
            cls.project = tomllib.load(fh)

    def test_core_declares_no_runtime_dependencies(self):
        self.assertEqual(self.project["project"]["dependencies"], [])

    def test_python_floor_is_declared_and_is_this_python(self):
        floor = self.project["project"]["requires-python"]
        self.assertTrue(floor.startswith(">="))
        major, minor = (int(x) for x in floor[2:].split("."))
        self.assertGreaterEqual(sys.version_info[:2], (major, minor))

    def test_every_core_import_is_stdlib_or_local(self):
        for relpath in CORE_FILES:
            for name in imports_of(relpath):
                self.assertTrue(
                    name in sys.stdlib_module_names or name in LOCAL,
                    f"{relpath} imports undeclared third-party module {name!r}",
                )

    def test_pillow_is_confined_to_the_tools_script_and_declared(self):
        allowed = self.project["tool"]["one-pixel-tollbooth"]["pillow-allowed-in"]
        self.assertEqual(allowed, ["tools/make_price_png.py"])
        self.assertIn("PIL", imports_of("tools/make_price_png.py"))
        optional = self.project["project"]["optional-dependencies"]["tools"]
        self.assertTrue(any(dep.startswith("Pillow") for dep in optional), optional)
        for relpath in CORE_FILES:
            self.assertNotIn("PIL", imports_of(relpath), relpath)


if __name__ == "__main__":
    unittest.main(verbosity=2)
