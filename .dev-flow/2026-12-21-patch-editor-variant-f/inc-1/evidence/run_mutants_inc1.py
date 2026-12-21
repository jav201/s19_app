"""Mutant battery for Variant F inc-1 (R-PF1-001 .. R-PF1-009)."""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [sys.executable, "-m", "pytest", "tests/test_patch_f_inc1.py", "-q", "--tb=short"]
TIMEOUT = 120
ANCHORS = [
    (
        "R-PF1-001",
        "tui/patch_four_base.py",
        "out.append(_pad_cells(orig, col_w), style=VALUE)",
        "out.append(_pad_cells(clip(orig, 12), col_w), style=VALUE)",
    ),
    (
        "R-PF1-002",
        "tui/patch_four_base.py",
        "wide = width >= 44",
        "wide = False",
    ),
    (
        "R-PF1-003",
        "tui/patch_four_base.py",
        "lbl_w = 8 if wide else 7",
        "lbl_w = 8 if wide else 6",
    ),
    (
        "R-PF1-004",
        "tui/patch_four_base.py",
        'marker = "→"\n            pend = f"{after} ✗" if after else "✗"',
        'marker = "="\n            pend = after',
    ),
    (
        "R-PF1-005",
        "tui/screens_directionb/patch_editor/sheet.py",
        'max_length=FORMULA_MAX, id="patch_sheet_input", classes="v2-inp", compact=True',
        'max_length=FORMULA_MAX, id="patch_sheet_input", classes="v2-inp"',
    ),
    (
        "R-PF1-006",
        "tui/styles.tcss",
        "    scrollbar-size-vertical: 1;\n    scrollbar-size-horizontal: 0;",
        "    scrollbar-size-vertical: 0;\n    scrollbar-size-horizontal: 0;",
    ),
    (
        "R-PF1-007",
        "tui/screens_directionb/patch_editor/sheet.py",
        "compact_vp = self.is_attached and self.app.size.height < 30",
        "compact_vp = False",
    ),
    (
        "R-PF1-008",
        "tui/patch_four_base.py",
        "if view_width < 48:",
        "if False:",
    ),
    (
        "R-PF1-009",
        "tui/patch_four_base.py",
        'cleaned = _ANSI_CSI_RE.sub("", cleaned)',
        "cleaned = cleaned",
    ),
]


def validate(root):
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})")
    return bad


def scratch_run(root, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".dev-flow", "docs"))
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root):
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    name, rel, old, new = anchor

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def write(path, root, rerun):
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_mutants_inc1.py <out>", file=sys.stderr)
        return 2
    rerun = os.path.isfile(args[0]) and os.path.getsize(args[0]) > 0
    bad = validate(os.getcwd())
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    why = baseline(os.getcwd())
    if why:
        print(f"the tests do not pass on the unmutated copy: fix the test command ({why})", file=sys.stderr)
        return 2
    return write(args[0], os.getcwd(), rerun)


if __name__ == "__main__":
    sys.exit(main())
