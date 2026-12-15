"""Measure the inputs of the inc-4 law guards on the working tree (read-only).

Run from the repository root with the project interpreter:

    env -u NO_COLOR <python> .dev-flow/2026-12-12-ci-green/inc-4/evidence/measure_guards.py

It reuses each guard's own sweep (imported from the test modules, never
re-implemented) and prints, per guard, the measured set the guard compares
against its pinned value. Every path is repository-relative; the output is
redacted mechanically by the caller (REDACTION.txt) before it is committed.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path.cwd()
sys.path.insert(0, str(REPO))

from tests import test_b101_doc_hygiene as doc_hygiene  # noqa: E402
from tests import test_import_census as import_census  # noqa: E402
from tests import test_suite_hygiene as suite_hygiene  # noqa: E402
from tests import test_tui_patch_json as patch_json  # noqa: E402
from tests.test_b101_reach_and_reports_escape import _read_tree, census_sources  # noqa: E402


def dialogs() -> None:
    census = census_sources(_read_tree())
    print(f"## dialog census: {len(census.dialogs)} dialogs, pinned 23")
    for name in sorted(census.dialogs):
        print(f"dialog {name}")
    print(f"dialogs without opener: {census.dialogs_without_opener}")


def safe_text() -> None:
    names = import_census._census_names(
        import_census.PRODUCT_ROOT,
        import_census._product_package_of,
        import_census._product_module_of,
    )
    importers = names.get((import_census.UTILS_MODULE, "safe_text"), set())
    measured = import_census.MEASURED_SAFE_TEXT_CONSUMERS
    print(f"## safe_text importers: {len(importers)} measured, {len(measured)} pinned")
    for module in sorted(importers - measured):
        print(f"extra {module}")
    for module in sorted(measured - importers):
        print(f"missing {module}")


def hues() -> None:
    root = REPO / "s19_app"
    literal = re.compile(r"#[0-9a-fA-F]{6}\b")
    swept: dict[str, list[str]] = {}
    for path in sorted(root.rglob("*")):
        if path.suffix not in (".py", ".tcss"):
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            for match in literal.findall(line):
                swept.setdefault(match.lower(), []).append(
                    f"s19_app/{path.relative_to(root).as_posix()}:{number}"
                )
    accounted = (
        {c.lower() for c in patch_json._CLAIMED_HUES.values()}
        | set(patch_json._EXCLUDED_LITERALS)
        | {patch_json.MAGENTA.lower()}
    )
    unaccounted = {c: s for c, s in swept.items() if c not in accounted}
    print(f"## hue census: {len(swept)} distinct literals swept, {len(unaccounted)} unaccounted")
    for colour in sorted(unaccounted):
        print(f"unaccounted {colour} {' '.join(unaccounted[colour])}")


def identity() -> None:
    names = suite_hygiene._local_identity_names()
    hits = []
    for root in suite_hygiene._redaction_roots(REPO):
        rel_root = root.relative_to(REPO).as_posix()
        hits += [
            f"{rel_root}/{hit}"
            for hit in suite_hygiene._redaction_hits(root, names, suite_hygiene._git_ignored(root))
        ]
    files = sorted({hit.split(": ")[0] for hit in hits})
    print(f"## redaction gate (batch-101, batch-103 roots): {len(hits)} hits in {len(files)} files")
    for path in files:
        print(f"file {path}")
    archive = []
    for rel in doc_hygiene._ls(doc_hygiene._ARCHIVE_DIR):
        text = doc_hygiene._read(rel)
        if text is not None and doc_hygiene._local_identity_hits(text):
            archive.append(rel)
    print(f"## archive identity scan: {len(archive)} files")
    for path in archive:
        print(f"file {path}")


#: The account of the batch-100 WSL runs (`fix-3` evidence), the repository
#: owner's public handle; only its home path and pytest temp folder are leaks.
WSL_ACCOUNT = "jav201"


def records_leaks() -> None:
    """Every tracked text file of `.dev-flow/` holding the local account's
    home path, pytest temp folder or name (the guard's own identity names,
    read from this machine), or the WSL account's home path or temp folder."""
    import subprocess

    names = sorted(suite_hygiene._local_identity_names())
    forms = [
        (f"home path of {label}", re.compile(rf"/home/{re.escape(n)}(?![A-Za-z0-9._-])", re.I))
        for label, n in [(f"local identity {i}", n) for i, n in enumerate(names)] + [("WSL account", WSL_ACCOUNT)]
    ]
    forms += [
        (f"pytest temp folder of {label}", re.compile(rf"pytest-of-{re.escape(n)}(?![A-Za-z0-9._-])", re.I))
        for label, n in [(f"local identity {i}", n) for i, n in enumerate(names)] + [("WSL account", WSL_ACCOUNT)]
    ]
    forms += [
        (f"name of local identity {i}", re.compile(rf"(?<![A-Za-z0-9]){re.escape(n)}(?![A-Za-z0-9])", re.I))
        for i, n in enumerate(names)
    ]
    listed = subprocess.run(
        ["git", "ls-files", "-z", "--", ".dev-flow"], cwd=REPO, capture_output=True, check=True
    ).stdout.decode("utf-8")
    rows = []
    for rel in sorted(p for p in listed.split("\0") if p):
        path = REPO / rel
        if not path.is_file():
            continue
        data = path.read_bytes()
        if b"\x00" in data:
            continue
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            continue
        found = [(label, len(rx.findall(text))) for label, rx in forms]
        found = [(label, count) for label, count in found if count]
        if found:
            rows.append((rel, found))
    print(f"## tracked records with a local identity: {len(rows)} files")
    for rel, found in rows:
        print(f"file {rel} | " + "; ".join(f"{label} x{count}" for label, count in found))


if __name__ == "__main__":
    dialogs()
    safe_text()
    hues()
    identity()
    records_leaks()
