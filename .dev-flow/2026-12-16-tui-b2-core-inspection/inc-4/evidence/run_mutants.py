"""Mutant runner for TUI Design 0.8.0 Batch 2, increment 4 (E4-5; 7 negative controls)."""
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
    "tests/test_tui_b2_core_inspection.py",
    "-k",
    "tb2_11 or tb2_12 or tb2_13 or tb2_14",
]
TIMEOUT = 150
ANCHORS = [
    (
        "R-TB2.11",
        "tui/styles.tcss",
        "#hex_controls,\n#alt_hex_controls,\n#mac_hex_controls {\n    height: 1;\n    padding-bottom: 0;\n}",
        "#hex_controls,\n#alt_hex_controls,\n#mac_hex_controls {\n    height: 3;\n    padding-bottom: 1;\n}",
    ),
    (
        "R-TB2.12",
        "tui/app/workspace_view.py",
        '            if is_valid:\n                content.append("✓ ", style=GREEN)\n            else:\n                content.append("✗ ", style=RED)',
        '            content.append("✓ ", style=GREEN)',
    ),
    (
        "R-TB2.12/2",
        "tui/app/workspace_view.py",
        "            microbar(stats.coverage_pct / 100.0, SECTIONS_COVERAGE_BAR_WIDTH, style=GREEN, floor=True)",
        "            microbar(stats.coverage_pct / 100.0, SECTIONS_COVERAGE_BAR_WIDTH, style=GREEN)",
    ),
    (
        "R-TB2.13",
        "tui/app/hex_view.py",
        '        stride = self._hex_target_stride("#hex_scroll")',
        "        stride = 16",
    ),
    (
        "R-TB2.13/2",
        "tui/app/hex_view.py",
        '        stride = self._hex_target_stride("#alt_hex_scroll")',
        "        stride = 16",
    ),
    (
        "R-TB2.14",
        "tui/app/workspace_view.py",
        '        if origin != "workspace" and origin in getattr(self, "SCREEN_CONTAINER_IDS", ()):\n            self.action_show_screen(origin)',
        "        pass",
    ),
    (
        "R-TB2.14/2",
        "tui/app/workspace_view.py",
        '        if not screen_key or screen_key == "workspace":',
        "        if not screen_key:",
    ),
]


def validate(root):
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once")
    return bad


def scratch_run(root, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__", ".pytest_cache"))
        if edit:
            edit(work)
        env = dict(os.environ)
        for k in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
            env.pop(k, None)
        env["HOME"] = tmp
        env["XDG_CONFIG_HOME"] = os.path.join(tmp, "cf")
        env["XDG_DATA_HOME"] = os.path.join(tmp, "dt")
        env["XDG_CACHE_HOME"] = os.path.join(tmp, "ca")
        env["DISPLAY"] = ""
        env["WAYLAND_DISPLAY"] = ""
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


def unknown_names(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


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
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_mutants.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    rerun = os.path.isfile(args[0]) and os.path.getsize(args[0]) > 0
    bad = validate(os.getcwd()) + (unknown_names(args[0]) if rerun else [])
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
