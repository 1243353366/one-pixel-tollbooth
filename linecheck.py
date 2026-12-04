#!/usr/bin/env python3
"""The line, checked mechanically: a checker for the tollbooth itself.

docs/the-line.md and docs/constraints.md state the boundaries in prose.
Prose drifts. This script scans this repo's own production code (AST,
not regex over text) and fails if it finds the forbidden side of the
line:

  * an external URL literal in code (docstrings excluded — the docs
    *talk about* Grabify; the code must never point at it);
  * an outbound connection call (urlopen, create_connection) in a
    server-side module;
  * exec / eval / os.system / subprocess in a server-side module —
    nothing a client sends is ever executed;
  * a sleep with a large hard-coded constant, or a ``while True``
    outside an operator ``main()`` — delays and loops are bounded or
    operator-run, never client-driven and unbounded;
  * a decoy (synthetic admin) path wired into the real server's code.

It also *flags* (report only) public functions in the analysed modules
that no test names — the operator's code-review preference is to hunt
missing tests and untested assumptions, not just failures.

Legitimate exceptions are not silent: they are named in ALLOWLIST
below, with reasons, and the checker prints them as reviewed. probe.py
is the operator's own client simulator: it starts the local server and
points at it; it is analysed and its two exceptions are listed.

Run:  python3 linecheck.py [--root DIR]
Exit code 0 means the line holds.
"""

from __future__ import annotations

import argparse
import ast
import os
import sys

# Modules that run server-side or analyse what the server collected.
SERVER_MODULES = ("server.py", "mirror.py", "watcher.py", "session.py",
                  "schemas.py", "honeyfiles.py", "wall.py", "wall2.py",
                  "limits.py", "consistency.py", "correlate.py",
                  "signals.py", "ladder.py", "labyrinth.py",
                  "honeytokens.py")
ANALYSED = SERVER_MODULES + ("probe.py", "linecheck.py")

# Named, reasoned exceptions. Anything not listed here fails.
ALLOWLIST = {
    ("probe.py", "outbound-call"): "operator's client simulator; "
        "starts the local server and only ever requests from it",
    ("probe.py", "subprocess"): "starts the local server under test",
    ("linecheck.py", "outbound-call"): "the checker names the calls "
        "it looks for, as string data",
    ("linecheck.py", "subprocess"): "the checker names the construct "
        "it looks for, as string data",
    ("probe.py", "external-url"): "the real GPTBot user-agent string, "
        "sent as data by the simulator; never requested",
}

MAX_SLEEP_CONSTANT_S = 5.0
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1")


class Finding:
    def __init__(self, path: str, line: int, kind: str, detail: str):
        self.path, self.line, self.kind, self.detail = path, line, kind, detail

    def __str__(self) -> str:
        return f"{self.path}:{self.line}: {self.kind}: {self.detail}"


def _docstring_nodes(tree: ast.AST) -> set[int]:
    ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.FunctionDef,
                             ast.AsyncFunctionDef, ast.ClassDef)):
            if (node.body and isinstance(node.body[0], ast.Expr)
                    and isinstance(node.body[0].value, ast.Constant)
                    and isinstance(node.body[0].value.value, str)):
                ids.add(id(node.body[0].value))
    return ids


def _enclosing_function(tree: ast.AST, target: ast.AST) -> str | None:
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            if any(child is target for child in ast.walk(node)):
                return node.name
    return None


def check_file(path: str, rel: str) -> tuple[list[Finding], list[str]]:
    """Returns (violations, reviewed-allowlisted notes)."""
    with open(path, encoding="utf-8") as fh:
        tree = ast.parse(fh.read(), filename=rel)
    docstrings = _docstring_nodes(tree)
    violations: list[Finding] = []
    reviewed: list[str] = []

    def allow(kind: str) -> bool:
        return (rel, kind) in ALLOWLIST

    for node in ast.walk(tree):
        # External URL literals in code (not docstrings, not local).
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            if id(node) in docstrings:
                continue
            for scheme in ("http://", "https://"):
                if scheme in node.value:
                    rest = node.value.split(scheme, 1)[1]
                    host = rest.split("/", 1)[0].split(":", 1)[0]
                    if host and host not in LOCAL_HOSTS \
                            and not host.startswith("{"):
                        if allow("external-url"):
                            reviewed.append(
                                f"{rel}:{node.lineno}: external-url "
                                f"({ALLOWLIST[(rel, 'external-url')]})")
                        else:
                            violations.append(Finding(
                                rel, node.lineno, "external-url",
                                f"URL literal pointing at {host!r}"))
        if isinstance(node, ast.Call):
            func = node.func
            attr = func.attr if isinstance(func, ast.Attribute) else None
            name = func.id if isinstance(func, ast.Name) else None
            if attr in ("urlopen", "create_connection"):
                if allow("outbound-call"):
                    reviewed.append(f"{rel}:{node.lineno}: outbound-call "
                                    f"({ALLOWLIST[(rel, 'outbound-call')]})")
                else:
                    violations.append(Finding(
                        rel, node.lineno, "outbound-call",
                        f"{attr}() connects out; this repo only listens"))
            if name in ("exec", "eval"):
                violations.append(Finding(
                    rel, node.lineno, "execution",
                    f"{name}() of anything is forbidden here"))
            if attr in ("system", "popen") and isinstance(
                    func, ast.Attribute) and isinstance(
                    func.value, ast.Name) and func.value.id == "os":
                violations.append(Finding(
                    rel, node.lineno, "execution", f"os.{attr}() is forbidden"))
            if attr == "sleep" and node.args:
                arg = node.args[0]
                if isinstance(arg, ast.Constant) \
                        and isinstance(arg.value, (int, float)) \
                        and arg.value > MAX_SLEEP_CONSTANT_S:
                    violations.append(Finding(
                        rel, node.lineno, "unbounded-delay",
                        f"sleep({arg.value}) exceeds the named-constant "
                        f"ceiling of {MAX_SLEEP_CONSTANT_S}s"))
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] == "subprocess":
                    if allow("subprocess"):
                        reviewed.append(
                            f"{rel}:{node.lineno}: subprocess "
                            f"({ALLOWLIST[(rel, 'subprocess')]})")
                    else:
                        violations.append(Finding(
                            rel, node.lineno, "execution",
                            "subprocess import in a server-side module"))
        if isinstance(node, ast.ImportFrom) and node.module \
                and node.module.split(".")[0] == "subprocess":
            violations.append(Finding(
                rel, node.lineno, "execution", "subprocess import"))
        if isinstance(node, ast.While) and isinstance(node.test, ast.Constant) \
                and node.test.value is True:
            if _enclosing_function(tree, node) != "main":
                violations.append(Finding(
                    rel, node.lineno, "unbounded-loop",
                    "while True outside an operator main()"))
    return violations, reviewed


def check_decoy_wiring(root: str) -> list[Finding]:
    """No synthetic admin path may appear in the real server's code."""
    sys.path.insert(0, root)
    try:
        import schemas
    finally:
        sys.path.remove(root)
    with open(os.path.join(root, "server.py"), encoding="utf-8") as fh:
        server_src = fh.read()
    return [Finding("server.py", 0, "synthetic-wiring",
                    f"decoy path {path!r} appears in server.py")
            for path in schemas.decoy_paths() if path in server_src]


def untested_functions(root: str) -> list[str]:
    """Public functions in analysed modules that no test names."""
    tests_dir = os.path.join(root, "tests")
    corpus = ""
    if os.path.isdir(tests_dir):
        for name in os.listdir(tests_dir):
            if name.endswith(".py"):
                with open(os.path.join(tests_dir, name),
                          encoding="utf-8") as fh:
                    corpus += fh.read()
    missing: list[str] = []
    for rel in SERVER_MODULES:
        path = os.path.join(root, rel)
        if not os.path.exists(path):
            continue
        tree = ast.parse(open(path, encoding="utf-8").read(), filename=rel)
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) \
                    and not node.name.startswith("_") \
                    and node.name not in corpus:
                missing.append(f"{rel}:{node.name}")
    return missing


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--root", default=os.path.dirname(
        os.path.abspath(__file__)))
    args = parser.parse_args(argv)
    root = args.root

    violations: list[Finding] = []
    reviewed: list[str] = []
    for rel in ANALYSED:
        path = os.path.join(root, rel)
        if os.path.exists(path):
            found, notes = check_file(path, rel)
            violations += found
            reviewed += notes
    violations += check_decoy_wiring(root)

    for note in reviewed:
        print(f"reviewed: {note}")
    for finding in violations:
        print(f"LINE VIOLATION: {finding}")
    missing = untested_functions(root)
    if missing:
        print("untested public functions (flagged, not failed):")
        for item in missing:
            print(f"  {item}")
    print(f"linecheck: {len(violations)} violation(s), "
          f"{len(reviewed)} reviewed exception(s), "
          f"{len(missing)} untested function(s) flagged")
    return 1 if violations else 0


if __name__ == "__main__":
    raise SystemExit(main())
