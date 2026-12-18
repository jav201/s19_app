"""Mutant runner for s19_app validation hardening increment 1 (E4-5)."""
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
    "tests/test_vh_inc1_s19_hex_cli.py",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-VH-001",
        "core.py",
        "if self.type in S19_NO_PAYLOAD_TYPES and data_len_bytes > 0:",
        "if False and self.type in S19_NO_PAYLOAD_TYPES and data_len_bytes > 0:",
    ),
    (
        "R-VH-002",
        "core.py",
        "        for record in reversed(self.records):",
        "        for record in self.records:",
    ),
    (
        "R-VH-003",
        "core.py",
        '                if s5_seen_count == 2:\n'
        '                    self.warnings.append(\n'
        '                        {\n'
        '                            "severity": "warning",\n'
        '                            "code": "S19_MULTIPLE_COUNT_RECORDS",',
        '                if False and s5_seen_count == 2:\n'
        '                    self.warnings.append(\n'
        '                        {\n'
        '                            "severity": "warning",\n'
        '                            "code": "S19_MULTIPLE_COUNT_RECORDS",',
    ),
    (
        "R-VH-004",
        "hexfile.py",
        "            if (\n"
        "                record_type in HEX_CONTROL_LENGTHS\n"
        "                and len(data_bytes) != HEX_CONTROL_LENGTHS[record_type]\n"
        "            ):",
        "            if (\n"
        "                False\n"
        "                and record_type in HEX_CONTROL_LENGTHS\n"
        "                and len(data_bytes) != HEX_CONTROL_LENGTHS[record_type]\n"
        "            ):",
    ),
    (
        "R-HEX.10",
        "hexfile.py",
        "            if not valid:\n"
        "                self._add_error(",
        "            if not valid:\n"
        "                if record_type == 0x04 and len(data_bytes) == 2:\n"
        "                    upper_address = (data_bytes[0] << 8) | data_bytes[1]\n"
        "                    use_segment = False\n"
        "                self._add_error(",
    ),
    (
        "R-VH-005",
        "hexfile.py",
        "        while remaining > 0:\n"
        "            chunk = min(remaining, 0x10000 - cur_off16)\n"
        "            spans.append((base + cur_off16, src_off, chunk))\n"
        "            src_off += chunk\n"
        "            remaining -= chunk\n"
        "            cur_off16 = (cur_off16 + chunk) & 0xFFFF",
        "        spans.append((base + cur_off16, 0, remaining))",
    ),
    (
        "R-VH-006",
        "core.py",
        '        state = self._ensure_overlap_state()\n'
        '        return sorted(\n'
        '            addr for addr, entry in state.items() if len(entry["values"]) > 1\n'
        '        )',
        '        state = self._ensure_overlap_state()\n'
        '        return sorted(addr for addr, entry in state.items())',
    ),
    (
        "R-VH-007",
        "core.py",
        "            if not _is_data_record(record) or not record.valid or not record.data:\n"
        "                continue",
        "            if not _is_data_record(record) or not record.valid:\n"
        "                continue",
    ),
    (
        "R-VH-008",
        "core.py",
        '        if any(err.get("severity", "error") == "error" for err in self.load_errors):\n'
        "            return False",
        '        if False and any(err.get("severity", "error") == "error" for err in self.load_errors):\n'
        "            return False",
    ),
    (
        "R-VH-009",
        "cli.py",
        "    if error_findings:\n"
        '        summary_style = "bold red"\n'
        "        exit_code = 1",
        "    if error_findings:\n"
        '        summary_style = "bold red"\n'
        "        exit_code = 0",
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
        os.path.join(root, "tests", "test_vh_inc1_s19_hex_cli.py"),
        os.path.join(work, "tests", "test_vh_inc1_s19_hex_cli.py"),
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
