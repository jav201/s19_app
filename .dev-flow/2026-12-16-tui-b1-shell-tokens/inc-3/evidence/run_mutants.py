"""Mutant runner for TUI Design 0.8.0 Batch 1, increment 3 (E4-5; 8 negative controls)."""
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
    "tests/test_tui_b1_shell_tokens.py",
    "-k",
    "tb1_13 or tb1_14 or tb1_15 or tb1_16 or tb1_17",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-TB1.13",
        "tui/screens_directionb/loaded_artifacts.py",
        '        yield Label("Loaded", id="loaded_title", markup=False)\n        yield Container(*rows, id="loaded_slots")\n\n    def on_mount(self) -> None:\n        """Skip redundant async re-mount on empty startup; refresh only if A2L is pre-attached.\n\n        Returns:\n            None\n\n        Dependencies:\n            Used by:\n                - Textual mount pipeline\n        """\n        if getattr(self.app, "current_a2l_path", None) is not None:\n            self.render_slots(None)',
        '        yield Label("Loaded", id="loaded_title", markup=False)\n        yield Container(id="loaded_slots")\n\n    def on_mount(self) -> None:\n        self.render_slots(None)',
    ),
    (
        "R-TB1.13/2",
        "tui/screens_directionb/loaded_artifacts.py",
        "        if key == self._rendered_key and len(slots.children) == 5:\n            return",
        "        if False:\n            return",
    ),
    (
        "R-TB1.14",
        "tui/screens_directionb/loaded_artifacts.py",
        '            return "HEX"\n        return default_kind',
        '            return default_kind\n        return default_kind',
    ),
    (
        "R-TB1.15",
        "tui/styles.tcss",
        "#workspace_body.width-narrow #loaded_slots {\n    layout: grid;\n    grid-size: 2;\n    grid-rows: 1;\n    grid-gutter: 0 1;\n    height: 2;\n    overflow-y: auto;\n}",
        "#workspace_body.width-narrow #loaded_slots {\n    height: 2;\n    overflow-y: auto;\n}",
    ),
    (
        "R-TB1.16/1",
        "tui/window_help.py",
        "        out.append(match.group(1), badge_style)",
        "        out.append(match.group(0))",
    ),
    (
        "R-TB1.16/2",
        "tui/window_help.py",
        '    cleaned = _ANSI_OSC_RE.sub("", cleaned)',
        "    cleaned = cleaned",
    ),
    (
        "R-TB1.16/3",
        "tui/window_help.py",
        "                format_window_help_body(\n                    self.section_key,\n                    badge_style=badge_style,\n                    code_style=code_style,\n                ),",
        "                format_window_help_body(\n                    self.section_key,\n                ),",
    ),
    (
        "R-TB1.17",
        "tui/window_help.py",
        '        Binding("f1", "open_all_keys", "All keys", show=False),',
        "        # mutant: removed f1 binding",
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
