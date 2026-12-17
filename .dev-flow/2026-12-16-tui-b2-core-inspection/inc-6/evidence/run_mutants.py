"""Mutant runner for TUI Design 0.8.0 Batch 2, increment 6 (E4-5; 8 negative controls)."""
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
    "tb2_19 or tb2_20 or tb2_21 or tb2_22",
]
TIMEOUT = 150
ANCHORS = [
    (
        "R-TB2.19",
        "tui/styles.tcss",
        "#a2l_tags_filters Button {\n    padding: 0;\n    margin-right: 0;",
        "#a2l_tags_filters Button {\n    padding: 0 2;\n    margin-right: 2;",
    ),
    (
        "R-TB2.19/2",
        "tui/styles.tcss",
        "#a2l_tags_filters Button:focus,\n#a2l_tags_filters Button.-on:focus {\n    background: $accent-calm;\n    color: $bg-base;\n    text-style: bold underline;\n}",
        "#a2l_tags_filters Button:focus,\n#a2l_tags_filters Button.-on:focus {\n    background: $rule;\n    color: $accent-calm;\n    text-style: bold;\n}",
    ),
    (
        "R-TB2.20",
        "tui/app/a2l_view.py",
        '        if text or self.a2l_tags_filter_mode != "all":\n            line.append("\\n")\n            line.append(self._a2l_mode_line())',
        '        line.append("\\n")\n        line.append(self._a2l_mode_line())',
    ),
    (
        "R-TB2.21",
        "tui/a2l_label_list.py",
        '        dlg.set_class(width < 100, "-stacked")',
        '        dlg.set_class(False, "-stacked")',
    ),
    (
        "R-TB2.21/2",
        "tui/styles.tcss",
        "#a2l_list_buttons,\n#a2l_curve_desc_buttons {\n    dock: bottom;\n    height: 1;\n    padding-top: 0;\n    margin-bottom: 1;\n}",
        "#a2l_list_buttons,\n#a2l_curve_desc_buttons {\n    dock: bottom;\n    height: 1;\n    padding-top: 0;\n    margin-bottom: 0;\n}",
    ),
    (
        "R-TB2.21/3",
        "tui/styles.tcss",
        "#a2l_list_apply:focus,\n#a2l_curve_desc_close:focus {\n    background: $fg-base;",
        "#a2l_list_apply:focus,\n#a2l_curve_desc_close:focus {\n    background: $accent-calm;",
    ),
    (
        "R-TB2.21/4",
        "tui/styles.tcss",
        "#a2l_list_dialog #a2l_list_similar {\n    max-height: 4;\n    overflow-y: auto;\n}",
        "#a2l_list_dialog #a2l_list_similar {\n    height: auto;\n}",
    ),
    (
        "R-TB2.22",
        "tui/a2l_describe.py",
        '        title = display_text(str(self.description.get("name") or "A2L tag"))',
        '        title = str(self.description.get("name") or "A2L tag")',
    ),
    (
        "R-TB2.22/2",
        "tui/a2l_describe.py",
        '        Binding("down", "scroll_down", "Scroll Down", show=False),',
        '        # Binding("down", "scroll_down", "Scroll Down", show=False),',
    ),
    (
        "R-TB2.22/3",
        "tui/a2l_describe.py",
        '        body_text = "\\n".join(\n            display_text(line)\n            for line in render_curve_description(self.description).splitlines()\n        )',
        "        body_text = render_curve_description(self.description)",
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
