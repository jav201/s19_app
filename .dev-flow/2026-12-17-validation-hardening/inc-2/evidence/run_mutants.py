"""Mutant runner for s19_app validation hardening increment 2 (E4-5)."""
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
    "tests/test_vh_inc2_plugin_hexview.py",
]
TIMEOUT = 180

ANCHORS = [
    (
        "R-VH-010",
        "folio_plugin/engine.py",
        '    if len(loader.records) == 0 and any(\n'
        '        str(err.get("segment") or "").lower() == "format"\n'
        '        and str(err.get("error") or "").startswith("Invalid UTF-8")\n'
        "        for err in all_errors\n"
        "    ):",
        '    if False and len(loader.records) == 0 and any(\n'
        '        str(err.get("segment") or "").lower() == "format"\n'
        '        and str(err.get("error") or "").startswith("Invalid UTF-8")\n'
        "        for err in all_errors\n"
        "    ):",
    ),
    (
        "R-FPLG-033",
        "folio_plugin/dossier.py",
        "    if has_errors:\n"
        "        return (\n"
        '            "IMG ERR",\n'
        '            "alert",',
        "    if has_errors:\n"
        "        return (\n"
        '            "CRC OK",\n'
        '            "warn",',
    ),
    (
        "R-VH-011",
        "folio_plugin/screen.py",
        "    label, role, other_errs, integrity_errs, _conflict_count = (\n"
        "        compute_snapshot_status_badge(snapshot)\n"
        "    )\n"
        "    return label, role, other_errs, integrity_errs",
        "    label, role, other_errs, integrity_errs, _conflict_count = (\n"
        "        compute_snapshot_status_badge(snapshot)\n"
        "    )\n"
        '    if label == "IMG ERR":\n'
        '        label = "CRC OK"\n'
        "    return label, role, other_errs, integrity_errs",
    ),
    (
        "R-VH-012",
        "folio_plugin/screen.py",
        "            diag = self._build_load_diagnostic_status(snapshot)\n"
        "            if diag is not None:",
        "            diag = self._build_load_diagnostic_status(snapshot)\n"
        "            if False and diag is not None:",
    ),
    (
        "R-VH-013",
        "render/hexview.py",
        '    if hasattr(hex_file, "invalid_addresses"):\n'
        "        invalid_addrs = hex_file.invalid_addresses\n"
        '    elif hasattr(hex_file, "records"):',
        '    if True:\n'
        '        return [not bool(hex_file.get_errors()) for _ in ranges]\n'
        '    elif hasattr(hex_file, "records"):',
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
        os.path.join(root, "tests", "test_vh_inc2_plugin_hexview.py"),
        os.path.join(work, "tests", "test_vh_inc2_plugin_hexview.py"),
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
