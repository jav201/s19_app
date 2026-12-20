"""Mutant runner for TUI Design 0.8.0 Batch 1, increment 2 (E4-5; 7 negative controls)."""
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
    "tb1_8 or tb1_9 or tb1_10 or tb1_11 or tb1_12",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-TB1.8",
        "tui/styles.tcss",
        "#command_bar_slot {\n    layer: overlay;\n    width: 64;",
        "#command_bar_slot {\n    width: 64;",
    ),
    (
        "R-TB1.9",
        "tui/app/navigation.py",
        '            if action == "focus_palette" or action in seen_actions:',
        "            if action in seen_actions:",
    ),
    (
        "R-TB1.10",
        "tui/styles.tcss",
        "#n1_dropdown .n1-drop-item {\n    background: $bg-panel;\n    color: $fg-base;\n    text-align: left;\n    padding: 0;\n}",
        "#n1_dropdown .n1-drop-item {\n    background: $bg-panel;\n    color: $fg-base;\n    text-align: center;\n    padding: 0 1;\n}",
    ),
    (
        "R-TB1.11",
        "tui/top_menu.py",
        'NavScreen("flow_execution", "▸", "Flow Execution", "Flow Exec", "]", "flows"),',
        'NavScreen("flow_execution", "▸", "Flow Execution", "Flow Exec", "", "flows"),',
    ),
    (
        "R-TB1.11/2",
        "tui/app/navigation.py",
        "                        action_hints=action_hints,",
        "                        action_hints=None,",
    ),
    (
        "R-TB1.12/1",
        "tui/app/navigation.py",
        "        if next_group:\n            self._close_palette_and_settings_overlays(close_palette=True, close_settings=True)",
        "        if next_group:\n            pass",
    ),
    (
        "R-TB1.12/2",
        "tui/command_bar.py",
        '    cleaned = _ANSI_CSI_RE.sub("", cleaned)',
        "    cleaned = cleaned",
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
