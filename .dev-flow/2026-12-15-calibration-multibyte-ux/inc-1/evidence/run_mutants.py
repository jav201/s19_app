"""inc-1 mutant battery (R-PE-V2.15..R-PE-V2.22): runs every negative control in a scratch tree."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PACKAGE = "s19_app"
TEST_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "-q",
    "-p",
    "no:cacheprovider",
    "-k",
    "r_pe_v2_15 or r_pe_v2_16 or r_pe_v2_17 or r_pe_v2_18 or r_pe_v2_19 or r_pe_v2_20 or r_pe_v2_21 or r_pe_v2_22",
    "tests/test_patch_four_base.py",
    "tests/test_patch_v2_workbench.py",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-PE-V2.15",
        "tui/patch_four_base.py",
        "    dec = decode_definition(scalar_def, _scrub_a2l(a2l_data), synth_img)",
        "    dec = Decoded(0, int.from_bytes(chunk, 'little'), '0')",
    ),
    (
        "R-PE-V2.16",
        "tui/patch_four_base.py",
        "        if \"0x\" in raw.lower():\n            bs, err = _parse_logical_hex_word(raw, elem_sz, endian_name)",
        "        if False and \"0x\" in raw.lower():\n            bs, err = _parse_logical_hex_word(raw, elem_sz, endian_name)\n        else:\n            raw = raw.lower().replace(\"0x\", \"\")\n        if False:",
    ),
    (
        "R-PE-V2.17",
        "tui/patch_four_base.py",
        "    if refusal is None or definition.kind in (\"text\", \"none\"):",
        "    if True:",
    ),
    (
        "R-PE-V2.18",
        "tui/patch_four_base.py",
        "    if len(digits) > elem_sz * 2:",
        "    if False and len(digits) > elem_sz * 2:",
    ),
    (
        "R-PE-V2.19",
        "tui/screens_directionb/patch_editor/bench_sheet.py",
        "        if row is None or row.kind not in BENCH_KINDS or row.name not in self._bench_input_dirty:",
        "        if True:",
    ),
    (
        "R-PE-V2.20",
        "tui/definition_bench.py",
        "            if parsed is not None:\n                working[idx] = parsed",
        "            if False and parsed is not None:\n                working[idx] = parsed",
    ),
    (
        "R-PE-V2.21",
        "tui/screens_directionb/patch_editor/sheet.py",
        "            if focused is not None and focused in self._base_inputs() and not focused.disabled:\n                focused.action_select_all()",
        "            if False:\n                focused.action_select_all()",
    ),
    (
        "R-PE-V2.22",
        "tui/screens_directionb/patch_editor/sheet.py",
        "            with Horizontal(classes=\"v2-field-row\"):\n                yield Label(\"Phys\", id=\"v2_lbl_phys\", classes=\"v2-flbl -active\")\n                yield self._input\n                yield Static(\"\", id=\"v2_was_phys\", classes=\"v2-was\", markup=False)",
        "            with Horizontal(classes=\"v2-field-row\"):\n                yield Label(\"Phys\", id=\"v2_lbl_phys\", classes=\"v2-flbl -active\")\n                yield self._input\n            yield Static(\"\", id=\"v2_was_phys\", classes=\"v2-was\", markup=False)",
    ),
]


def _isolated_env(work: str, scratch: Path) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
        env.pop(key, None)
    env["HOME"] = str(scratch)
    env["XDG_STATE_HOME"] = str(scratch / "st")
    env["XDG_CONFIG_HOME"] = str(scratch / "cf")
    env["XDG_DATA_HOME"] = str(scratch / "dt")
    env["XDG_CACHE_HOME"] = str(scratch / "ca")
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env["PYTHONPATH"] = work
    for sub in ("st", "cf", "dt", "ca"):
        (scratch / sub).mkdir(parents=True, exist_ok=True)
    return env


def validate(root: str) -> list[str]:
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})")
    return bad


def scratch_run(root: str, edit=None) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        scratch = Path(tmp) / "home"
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".dev-flow"))
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            env=_isolated_env(work, scratch),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root: str) -> str:
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root: str, anchor) -> tuple[str, str]:
    _name, rel, old, new = anchor

    def mutate(work: str) -> None:
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) not in (1, 2):
        print("usage: run_mutants.py <mutants.txt> [only_name]", file=sys.stderr)
        return 2
    out_path = args[0]
    only_name = args[1] if len(args) == 2 else None
    targets = [a for a in ANCHORS if only_name is None or a[0] == only_name]
    if not targets:
        print(f"unknown mutant name: {only_name}", file=sys.stderr)
        return 2
    bad = validate(os.getcwd())
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    why = baseline(os.getcwd())
    if why:
        print(f"the tests do not pass on the unmutated copy: {why}", file=sys.stderr)
        return 2
    rerun = os.path.isfile(out_path) and os.path.getsize(out_path) > 0
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in targets:
        verdict, detail = run_one(os.getcwd(), anchor)
        print(f"{anchor[0]}: {verdict} ({detail})", flush=True)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
