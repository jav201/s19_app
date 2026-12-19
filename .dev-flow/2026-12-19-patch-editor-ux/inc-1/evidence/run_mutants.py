"""E4 Mutation Battery runner for Patch Editor UX inc-1 (R-PUX1-001..R-PUX1-015).

Adapted from dev-flow scripts/mutant_runner_template.py with PYTHONPATH pinned
to each scratch tree copy so editable installs never shadow mutated sources.
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    "/home/javiergranados/miniforge3/envs/s19env/bin/python",
    "-m",
    "pytest",
    "tests/test_patch_ux_inc1.py",
    "-n",
    "4",
    "-x",
    "-q",
    "--tb=line",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-PUX1-001",
        "tui/screens_directionb/patch_editor/panel.py",
        'count = len(getattr(self, "_entry_rows", ()))',
        "count = 0",
    ),
    (
        "R-PUX1-002",
        "tui/screens_directionb/patch_editor/panel.py",
        "for name in picker.filtered_params:",
        "for name in picker.visible_params:",
    ),
    (
        "R-PUX1-003",
        "tui/screens_directionb/patch_editor/panel.py",
        "        if not self._staged_only:\n            self._sheet.set_staged_only_empty_hint(False)",
        '        if not self._staged_only:\n            self._a2l_picker.query_one("#patch_param_filter", Input).value = ""\n            self._sheet.set_staged_only_empty_hint(False)',
    ),
    (
        "R-PUX1-004",
        "tui/screens_directionb/patch_editor/panel.py",
        "self._sheet.set_staged_only_empty_hint(True, empty_msg)",
        "self._sheet.set_staged_only_empty_hint(False, None)",
    ),
    (
        "R-PUX1-005",
        "tui/screens_directionb/patch_editor/sheet.py",
        '        elif self._row_is_staged(row):\n            label = "Unstage"',
        '        elif False and self._row_is_staged(row):\n            label = "Unstage"',
    ),
    (
        "R-PUX1-006",
        "tui/screens_directionb/patch_editor/sheet.py",
        '        elif self._has_pending_draft(row):\n            label = "Discard"',
        '        elif False and self._has_pending_draft(row):\n            label = "Discard"',
    ),
    (
        "R-PUX1-007",
        "tui/services/change_service.py",
        "if (symbol_matches and overlaps) or (contained and no_conflict):",
        "if overlaps:",
    ),
    (
        "R-PUX1-008",
        "tui/screens_directionb/patch_editor/sheet.py",
        "        if from_button and self._has_pending_draft(row):\n            self._revert_button_pressed()\n            return False",
        "        if False and from_button and self._has_pending_draft(row):\n            self._revert_button_pressed()\n            return False",
    ),
    (
        "R-PUX1-009",
        "tui/screens_directionb/patch_editor/sheet.py",
        "            if self.is_attached and isinstance(self.app.focused, (Input, TextArea)):\n                return False",
        "            if False and self.is_attached and isinstance(self.app.focused, (Input, TextArea)):\n                return False",
    ),
    (
        "R-PUX1-010",
        "tui/services/change_service.py",
        "removed = self.document.entries.pop(index)",
        "removed = self.document.entries.pop(0)",
    ),
    (
        "R-PUX1-011",
        "tui/services/change_service.py",
        "        self._push_history()\n        removed = self.document.entries.pop(index)",
        "        removed = self.document.entries.pop(index)",
    ),
    (
        "R-PUX1-012",
        "tui/screens_directionb/patch_editor/panel.py",
        "if not self._sheet.select_by_name(target, focus_body=True):",
        "if False and not self._sheet.select_by_name(target, focus_body=True):",
    ),
    (
        "R-PUX1-013",
        "tui/screens_directionb/patch_editor/panel.py",
        '        if target is None:\n            clean_addr = _sanitize_panel_token(addr_label)\n            self.post_message(\n                self.StatusMessageRequested(\n                    f"Patch Editor: no matching A2L parameter for {clean_addr}."\n                )\n            )\n            return None',
        "        if target is None:\n            return None",
    ),
    (
        "R-PUX1-014",
        "tui/app/patch.py",
        '        text = _ANSI_OSC_RE.sub("", text)\n        text = _ANSI_CSI_RE.sub("", text)\n        cleaned = safe_text(text).plain\n        if limit <= 0:\n            return ""\n        if len(cleaned) > limit:\n            return cleaned[: limit - 1] + "…"\n        return cleaned',
        "        return text",
    ),
    (
        "R-PUX1-015",
        "tui/services/change_service.py",
        '        if (\n            isinstance(byte_length, bool)\n            or not isinstance(byte_length, int)\n            or byte_length <= 0\n        ):\n            raise KeyError(f"invalid unstage byte length {byte_length!r}")',
        "        byte_length = max(1, int(byte_length)) if isinstance(byte_length, int) and not isinstance(byte_length, bool) else 1",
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
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".pytest_cache", ".dev-flow", "prototypes", "dist", "build"
            ),
        )
        if edit:
            edit(work)
        env = {
            **os.environ,
            "PYTHONPATH": work,
            "TERM": "xterm-256color",
            "TEXTUAL_COLOR_SYSTEM": "truecolor",
            "PYTHONUTF8": "1",
        }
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
        print(f"  {anchor[0]}: {verdict} ({detail})", flush=True)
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
