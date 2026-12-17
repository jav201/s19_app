"""Mutant runner for TUI Design 0.8.0 Batch 2, increment 5 (E4-5; 6 negative controls)."""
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
    "tb2_15 or tb2_16 or tb2_17 or tb2_18",
]
TIMEOUT = 150
ANCHORS = [
    (
        "R-TB2.15",
        "tui/styles.tcss",
        "#map_content {\n    border: none;\n    padding: 0 1;\n}",
        "#map_content {\n    border: round $rule;\n    padding: 0;\n}",
    ),
    (
        "R-TB2.15/2",
        "tui/screens_directionb/memory_map.py",
        "                microbar(frac, _REGION_MICROBAR_WIDTH, floor=True)",
        "                microbar(frac, _REGION_MICROBAR_WIDTH)",
    ),
    (
        "R-TB2.16",
        "tui/screens_directionb/map_parts.py",
        "        if self._run_bytes is not None and self._gap_before is not None:\n            layout = _compute_proportional_tick_layout(",
        "        if False and self._run_bytes is not None and self._gap_before is not None:\n            layout = _compute_proportional_tick_layout(",
    ),
    (
        "R-TB2.16/2",
        "tui/screens_directionb/map_parts.py",
        "    if ruler_width < (n_ticks - 1) * pitch + label_width:\n        return None",
        "    if ruler_width < n_ticks * label_width:\n        return None",
    ),
    (
        "R-TB2.17",
        "tui/screens_directionb/memory_map.py",
        "        if self._selected_cell_start is not None:\n            self.post_message(self.OpenInHexRequested(self._selected_cell_start))",
        "        pass",
    ),
    (
        "R-TB2.17/2",
        "tui/screens_directionb/memory_map.py",
        "        return max(1, content_height - _INSPECTOR_FIELD_ROWS - reserved - 1)",
        "        return max(1, content_height - _INSPECTOR_FIELD_ROWS - reserved)",
    ),
    (
        "R-TB2.18",
        "tui/screens_directionb/shared.py",
        '        if event.button.has_class("empty-cta-load"):\n            event.stop()\n            action = getattr(self.app, "action_load_file", None)\n            if callable(action):\n                action()',
        '        if event.button.has_class("empty-cta-load"):\n            event.stop()',
    ),
    (
        "R-TB2.18/2",
        "tui/screens_directionb/shared.py",
        '        if event.button.has_class("empty-cta-load"):\n            event.stop()\n            action = getattr(self.app, "action_load_file", None)',
        '        if event.button.has_class("empty-cta-load"):\n            action = getattr(self.app, "action_load_file", None)',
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
        return 1
    if not rerun:
        err = baseline(os.getcwd())
        if err:
            print(f"baseline failed: {err}", file=sys.stderr)
            return 1
    return write(args[0], os.getcwd(), rerun)


if __name__ == "__main__":
    sys.exit(main())
