"""Mutant runner for s19_app validation hardening increment 3 (E4-5)."""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "-q",
    "-p",
    "no:cacheprovider",
    "-W",
    "ignore::DeprecationWarning",
    "tests/test_vh_inc3_a2l_geometry.py",
]
TIMEOUT = 180

ANCHORS = [
    (
        "R-VH-014",
        "tui/a2l.py",
        '            if cname == "AXIS_DESCR":\n'
        '                child_meta = child.get("meta") or ""\n'
        '                child_lines = child.get("lines") or []',
        '            if cname == "AXIS_DESCR":\n'
        '                child_meta = ""\n'
        '                child_lines = child.get("lines") or []',
    ),
    (
        "R-VH-015",
        "tui/a2l_definition.py",
        "    scope_filter = bool(entry_scopes) and own_scope is not None\n"
        "    for entry in _occupancy_candidates(index, definition, own_position):\n"
        "        if scope_filter and entry_scopes.get(entry[0], (0, 0)) != own_scope:\n"
        "            continue",
        "    scope_filter = False\n"
        "    for entry in _occupancy_candidates(index, definition, own_position):\n"
        "        if scope_filter and entry_scopes.get(entry[0], (0, 0)) != own_scope:\n"
        "            continue",
    ),
    (
        "R-VH-016",
        "tui/a2l.py",
        "    raw_items.sort(key=lambda pair: (pair[0], pair[1]))\n"
        "    return {\n"
        '        "layout_items": [item for _, _, item in raw_items],',
        "    raw_items.sort(key=lambda pair: pair[1])\n"
        "    return {\n"
        '        "layout_items": [item for _, _, item in raw_items],',
    ),
    (
        "R-VH-017",
        "tui/a2l.py",
        '        if kind == "RAM" or usage in {"VARIABLE", "VARIABLES", "SERAM", "PRG_RESERVED"}:\n'
        '            return "ram"',
        '        if kind == "RAM" or usage == "VARIABLE":\n'
        '            return "ram"',
    ),
    (
        "R-A2L-036.13",
        "tui/a2l.py",
        "                            and base >= 0\n"
        "                            and size > 0\n"
        "                            and base + size <= _MAX_ASAM_SPAN\n"
        "                        ):\n"
        '                            entry["base"] = base\n'
        '                            entry["size"] = size\n'
        '                            entry["raw_first_line"] = texts[words[k][1]].strip()',
        "                            and base >= 0\n"
        "                            and size > 0\n"
        "                            and base + size <= 2**32\n"
        "                        ):\n"
        '                            entry["base"] = base\n'
        '                            entry["size"] = size\n'
        '                            entry["raw_first_line"] = texts[words[k][1]].strip()',
    ),
    (
        "R-A2L-READ.68",
        "tui/a2l.py",
        '    if raw == "MSB_LAST_MSW_FIRST":\n'
        '        return "msb_last_msw_first"',
        '    if False and raw == "MSB_LAST_MSW_FIRST":\n'
        '        return "msb_last_msw_first"',
    ),
]


def _copy_minimal(root: str, work: str) -> None:
    os.makedirs(work, exist_ok=True)
    shutil.copytree(
        os.path.join(root, PACKAGE),
        os.path.join(work, PACKAGE),
        ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
    )
    os.makedirs(os.path.join(work, "tests"), exist_ok=True)
    shutil.copy2(
        os.path.join(root, "tests", "test_vh_inc3_a2l_geometry.py"),
        os.path.join(work, "tests", "test_vh_inc3_a2l_geometry.py"),
    )
    for cfg in ("pyproject.toml", "pytest.ini"):
        src = os.path.join(root, cfg)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(work, cfg))


def _sanitize_line(line: str) -> str:
    home = os.path.expanduser("~")
    return line.replace(home, "~")


def validate(root: str) -> list[str]:
    bad: list[str] = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (found {text.count(old)})")
    return bad


def scratch_run(root: str, edit=None) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        _copy_minimal(root, work)
        if edit is not None:
            edit(work)
        env = dict(os.environ)
        env["PYTHONPATH"] = work
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    lines = [ln for ln in (run.stdout + "\n" + run.stderr).splitlines() if ln.strip()]
    last = _sanitize_line(lines[-1]) if lines else "no output"
    return run.returncode, last


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: run_mutants.py <transcript-path>", file=sys.stderr)
        return 2
    out_path = sys.argv[1]
    root = os.getcwd()
    bad = validate(root)
    if bad:
        for line in bad:
            print(line, file=sys.stderr)
        return 2
    rc, detail = scratch_run(root)
    if rc != 0:
        print(f"the tests do not pass on the unmutated copy: {detail}", file=sys.stderr)
        return 2

    records = [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    survived = 0
    for name, rel, old, new in ANCHORS:
        def _apply(work: str, _rel=rel, _old=old, _new=new) -> None:
            p = os.path.join(work, PACKAGE, _rel)
            txt = open(p, encoding="utf-8").read()
            open(p, "w", encoding="utf-8").write(txt.replace(_old, _new, 1))

        try:
            mrc, mdetail = scratch_run(root, _apply)
            verdict = "KILLED" if mrc != 0 else "SURVIVED"
            if verdict == "SURVIVED":
                survived += 1
        except subprocess.TimeoutExpired:
            verdict = "TIMEOUT"
            mdetail = f"exceeded {TIMEOUT}s"
            survived += 1
        records.append(f"{name}: {verdict}")
        records.append(f"    {mdetail}")

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(records) + "\n")
    print("\n".join(records))
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
