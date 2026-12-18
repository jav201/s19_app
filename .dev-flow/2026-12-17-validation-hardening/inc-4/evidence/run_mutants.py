"""Mutant runner for s19_app validation hardening increment 4 (E4-5)."""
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
    "tests/test_vh_inc4_validation_policy.py",
]
TIMEOUT = 180

ANCHORS = [
    (
        "R-VH-020",
        "validation/model.py",
        '    if "\\x1b" in cleaned:\n'
        '        cleaned = _ANSI_OSC_7BIT_RE.sub("", cleaned)\n'
        '    if not cleaned.isascii():\n'
        '        cleaned = _ANSI_OSC_8BIT_RE.sub("", cleaned)',
        '    if False and "\\x1b" in cleaned:\n'
        '        cleaned = _ANSI_OSC_7BIT_RE.sub("", cleaned)\n'
        '    if False and not cleaned.isascii():\n'
        '        cleaned = _ANSI_OSC_8BIT_RE.sub("", cleaned)',
    ),
    (
        "R-VH-021",
        "validation/rules.py",
        '    elif norm_endian == "MSB_LAST_MSW_FIRST":\n'
        "        if byte_length > 1 and byte_length % 2 != 0:\n"
        "            return None\n"
        "        mode = 3",
        '    elif norm_endian == "MSB_LAST_MSW_FIRST":\n'
        "        if byte_length > 1 and byte_length % 2 != 0:\n"
        "            return None\n"
        "        mode = 0",
    ),
    (
        "R-VH-022",
        "validation/rules.py",
        "        if mod_idx not in modules_with_segments:\n"
        "            addressed_counts_no_seg[mod_idx] += 1\n"
        "            continue",
        "        if False and mod_idx not in modules_with_segments:\n"
        "            addressed_counts_no_seg[mod_idx] += 1\n"
        "            continue",
    ),
    (
        "R-VAL.31",
        "validation/rules.py",
        "        if name:\n"
        "            by_mod_name[(mod_idx, name)].append(sym)",
        "        if name:\n"
        "            by_mod_name[(mod_idx, name.lower())].append(sym)",
    ),
    (
        "R-VAL.33",
        "validation/rules.py",
        '                for child in node.get("children") or []:\n'
        '                    child_name = str(child.get("name") or "").strip().upper()\n'
        "                    if child_name not in REFERENCE_KEYWORDS:\n"
        "                        continue",
        '                for child in ():\n'
        '                    child_name = str(child.get("name") or "").strip().upper()\n'
        "                    if child_name not in REFERENCE_KEYWORDS:\n"
        "                        continue",
    ),
    (
        "R-VH-023",
        "validation/engine.py",
        "        hit_addr = _span_first_overlap(eff_addr, span, sorted_overlaps)\n"
        "        if hit_addr is not None:",
        "        hit_addr = eff_addr if eff_addr in overlap_set else None\n"
        "        if hit_addr is not None:",
    ),
    (
        "R-VH-024",
        "tui/app/mac_view.py",
        '            if primary_file is not None and primary_file.file_type in {"s19", "hex"}:',
        '            if primary_file is not None and primary_file.file_type in {"s19"}:',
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
        os.path.join(root, "tests", "test_vh_inc4_validation_policy.py"),
        os.path.join(work, "tests", "test_vh_inc4_validation_policy.py"),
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
            bad.append(
                f"{name}: {rel} does not hold the anchor exactly once (found {text.count(old)})"
            )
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
