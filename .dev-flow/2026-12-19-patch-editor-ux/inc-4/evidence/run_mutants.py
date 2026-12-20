"""E4 Mutation Battery runner for Patch Editor UX inc-4 (R-PUX4-001..R-PUX4-012).

Adapted from dev-flow scripts/mutant_runner_template.py with PYTHONPATH pinned
to each scratch tree copy and isolated XDG_CACHE_HOME/XDG_STATE_HOME.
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
    "tests/test_patch_ux_inc4.py",
    "-n",
    "4",
    "-x",
    "-q",
    "--tb=line",
]
TIMEOUT = 180
ANCHORS = [
    (
        "R-PUX4-001",
        "tui/screens_directionb/patch_editor/panel.py",
        '                yield Button(\n                    "Funnel",\n                    id="patch_funnel_button",\n                    classes="patch-chip",\n                    compact=True,\n                )',
        "                pass",
    ),
    (
        "R-PUX4-002",
        "tui/changes/io.py",
        '    return {\n        "type": "string",\n        "address": address_text,\n        "value": placeholder,\n        "funnel_var": entry.funnel_var,\n        "funnel_mode": "text",\n        "funnel_default": entry.funnel_default_value(),\n    }',
        '    return {\n        "type": "string",\n        "address": address_text,\n        "value": placeholder,\n        "symbol": entry.symbol or "FORCED_SYM",\n        "funnel_var": entry.funnel_var,\n        "funnel_mode": "text",\n        "funnel_default": entry.funnel_default_value(),\n    }',
    ),
    (
        "R-PUX4-003",
        "tui/changes/io.py",
        "    # --- Document-level Funnel duplicate & quota checks (US-PUX4) ------------\n    if preserve_funnel:",
        "    # --- Document-level Funnel duplicate & quota checks (US-PUX4) ------------\n    if False and preserve_funnel:",
    ),
    (
        "R-PUX4-004",
        "tui/changes/io.py",
        '    if preserve_funnel:\n        raw_wire = (\n            element.get("bytes")\n            if entry_type == "bytes"\n            else element.get("value")\n        )',
        '    if True:\n        raw_wire = (\n            element.get("bytes")\n            if entry_type == "bytes"\n            else element.get("value")\n        )',
    ),
    (
        "R-PUX4-005",
        "tui/services/change_service.py",
        '        # Guard 2: Cross-entry uniqueness (excluding self).\n        if not raw_var:\n            unique_ok = False\n            unique_reason = "Enter variable name"\n        elif raw_var in other_vars:',
        '        # Guard 2: Cross-entry uniqueness (excluding self).\n        if not raw_var:\n            unique_ok = False\n            unique_reason = "Enter variable name"\n        elif False and raw_var in other_vars:',
    ),
    (
        "R-PUX4-006",
        "tui/screens_directionb/patch_editor/panel.py",
        '        elif action == "mode" and value in ("hex", "text"):\n            if self._mode != value:\n                self._mode = value\n                self._sync_layout_chrome()\n                self.request_preview()',
        '        elif action == "mode" and value in ("hex", "text"):\n            if self._mode != value:\n                self._mode = value\n                self._sync_layout_chrome()',
    ),
    (
        "R-PUX4-007",
        "tui/services/change_service.py",
        '        entry = self.document.entries[index]\n        if expected is not None:\n            if (\n                not isinstance(expected, tuple)\n                or len(expected) != 2\n                or (entry.address, entry.entry_type) != expected\n            ):\n                return ChangeActionResult(\n                    message=(\n                        "Funnel bind refused: selected entry changed before "',
        '        entry = self.document.entries[index]\n        if False and expected is not None:\n            if (\n                not isinstance(expected, tuple)\n                or len(expected) != 2\n                or (entry.address, entry.entry_type) != expected\n            ):\n                return ChangeActionResult(\n                    message=(\n                        "Funnel bind refused: selected entry changed before "',
    ),
    (
        "R-PUX4-008",
        "tui/app/patch.py",
        "        panel = self.query_one(\"#patch_editor_panel\", PatchEditorPanel)\n        result = service.validate(\n            loaded_ranges, a2l_context=self.current_a2l_data\n        )",
        "        panel = self.query_one(\"#patch_editor_panel\", PatchEditorPanel)\n        result = service.validate(\n            loaded_ranges, a2l_context=None\n        )",
    ),
    (
        "R-PUX4-009",
        "tui/app/patch.py",
        '        defaults = service.funnel_defaults()\n        if not defaults:\n            self.set_status(\n                "Send to Flow refused: bind at least one Funnel variable first."\n            )\n            return',
        '        defaults = service.funnel_defaults()\n        if not defaults:\n            self.action_show_screen("flow")\n            return',
    ),
    (
        "R-PUX4-010",
        "tui/flow_screens.py",
        "            defaults_set = candidate_defaults.get(var_name, set())\n            if len(defaults_set) == 1 and var_name not in bare_vars:",
        "            defaults_set = candidate_defaults.get(var_name, set())\n            if len(defaults_set) >= 1:",
    ),
    (
        "R-PUX4-011",
        "tui/flow_screens.py",
        '        if not name:\n            self._show_wiring_notice(\n                "Drop var refused: enter the variable name to remove."\n            )\n            return False',
        '        if not name:\n            if self._funnel:\n                del self._funnel[0]\n                self._refresh_funnel_list()\n            return True',
    ),
    (
        "R-PUX4-012",
        "tui/changes/model.py",
        '    if \'"\' in value or "\\\\" in value:\n        return "Funnel value cannot contain quotes or backslashes"',
        '    if False and (\'"\' in value or "\\\\" in value):\n        return "Funnel value cannot contain quotes or backslashes"',
    ),
]


def validate(root):
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(
                f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})"
            )
    return bad


def scratch_run(root, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(".git", "__pycache__", ".dev-flow", "prototypes"),
        )
        if edit:
            edit(work)
        env = os.environ.copy()
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        env["TERM"] = "xterm-256color"
        env["TEXTUAL_COLOR_SYSTEM"] = "truecolor"
        env["PYTHONUTF8"] = "1"
        env["PYTHONPATH"] = work
        env["XDG_CACHE_HOME"] = os.path.join(tmp, "xdg_cache")
        env["XDG_STATE_HOME"] = os.path.join(tmp, "xdg_state")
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
    lines = (run.stdout + "\n" + run.stderr).strip().splitlines()
    last = lines[-1] if lines else "no output"
    return run.returncode, last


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
        open(path, "w", encoding="utf-8", newline="\n").write(
            text.replace(old, new, 1)
        )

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
        print(f"{anchor[0]}: {verdict} ({detail})", flush=True)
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
