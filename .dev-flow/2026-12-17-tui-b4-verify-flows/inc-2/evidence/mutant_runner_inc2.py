"""Mutant runner for TUI Design 0.8.0 Batch 4, increment 2 (US-TB4-2, R-TB4.5..8)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "-n",
    "4",
    "-p",
    "no:cacheprovider",
    "-k",
    "test_r_tb4_5 or test_r_tb4_6 or test_r_tb4_7 or test_r_tb4_8",
    "tests/test_tui_b4_verify_flows.py",
]
TIMEOUT = 120
ANCHORS = [
    # R-TB4.5: responsive stacking, compact picker, stacked width, outer_size
    (
        "R-TB4.5/1",
        "tui/screens_directionb/check_editor.py",
        "stacked = panel_w < 92",
        "stacked = False",
    ),
    (
        "R-TB4.5/2",
        "tui/screens_directionb/check_editor.py",
        "narrow = panel_w < 108",
        "narrow = False",
    ),
    (
        "R-TB4.5/3",
        "tui/screens_directionb/check_editor.py",
        '("#check_param_include_button", "Include" if narrow else "Include parameter"),',
        '("#check_param_include_button", "Include parameter"),',
    ),
    (
        "R-TB4.5/4",
        "tui/styles.tcss",
        "#check_editor_panel.-stacked #check_right_column {\n    width: 100%;\n    min-width: 0;",
        "#check_editor_panel.-stacked #check_right_column {\n    width: 38%;\n    min-width: 42;",
    ),
    # R-TB4.6: AA ghost (no dim), exact 110c hint hide, outer_size off-by-1, wide caps
    (
        "R-TB4.6/1",
        "tui/screens_directionb/check_editor.py",
        'Text(self._APPLY_GHOST_TEXT, style="strike"),',
        'Text(self._APPLY_GHOST_TEXT, style="strike dim"),',
    ),
    (
        "R-TB4.6/5",
        "tui/screens_directionb/check_editor.py",
        'ghost.update(Text(ghost_target, style="strike"))',
        'ghost.update(Text(ghost_target, style="strike dim"))',
    ),
    (
        "R-TB4.6/2",
        "tui/screens_directionb/check_editor.py",
        "hide_hint = panel_w < 110",
        "hide_hint = False",
    ),
    (
        "R-TB4.6/3",
        "tui/screens_directionb/check_editor.py",
        "panel_w = self.outer_size.width",
        "panel_w = self.size.width",
    ),
    (
        "R-TB4.6/4",
        "tui/styles.tcss",
        "#check_editor_panel #check_file_name_input,\n#check_editor_panel #check_mem_address_input,\n#check_editor_panel #check_mem_label_input {\n    max-width: 48;\n}",
        "#check_editor_panel #check_file_name_input,\n#check_editor_panel #check_mem_address_input,\n#check_editor_panel #check_mem_label_input {\n    max-width: 200;\n}",
    ),
    # R-TB4.7: Validate/Report publish, source validation, Patch isolation, Patch undo preservation
    (
        "R-TB4.7/1",
        "tui/app/checks_diff.py",
        'self._change_service.publish_external_check_result(\n                result, source="check_editor"\n            )',
        "pass",
    ),
    (
        "R-TB4.7/5",
        "tui/app/checks_diff.py",
        'self._change_service.publish_external_check_result(\n                result, source="check_editor"\n            )\n            self.update_checks_view()',
        'self._change_service.publish_external_check_result(\n                result, source="check_editor"\n            )',
    ),
    (
        "R-TB4.7/6",
        "tui/services/change_service.py",
        "self._external_check_result = result\n        self._external_check_source = source_key",
        "self.last_check_result = None\n        self._external_check_result = result\n        self._external_check_source = source_key",
    ),
    (
        "R-TB4.7/2",
        "tui/services/change_service.py",
        'if not source_key or source_key == "patch":',
        "if False:",
    ),
    (
        "R-TB4.7/3",
        "tui/services/change_service.py",
        'if self._active_checks_view_source == "patch":\n            self._active_checks_view_source = ""\n        # HLR-157: the restored',
        'self._active_checks_view_source = ""\n        # HLR-157: the restored',
    ),
    (
        "R-TB4.7/4",
        "tui/services/change_service.py",
        "self._external_check_result = result\n        self._external_check_source = source_key",
        "self.last_check_result = result\n        self._external_check_result = result\n        self._external_check_source = source_key",
    ),
    # R-TB4.8: Upgrade U4 g jump, mem_table priority, Back origin, SR2-1 guard
    (
        "R-TB4.8/1",
        "tui/screens_directionb/check_editor.py",
        "if focused is mem_table:\n            addr = _mem_addr()",
        "if False:\n            addr = _mem_addr()",
    ),
    (
        "R-TB4.8/2",
        "tui/app/checks_diff.py",
        'self._record_nav_origin("check_editor")',
        "pass",
    ),
    (
        "R-TB4.8/3",
        "tui/screens_directionb/check_editor.py",
        "or self.app.screen is not self.screen",
        "or False",
    ),
    (
        "R-TB4.8/4",
        "tui/app/checks_diff.py",
        "if not isinstance(address, int) or isinstance(address, bool) or address < 0:",
        "if not isinstance(address, int):",
    ),
    (
        "R-TB4.8/5",
        "tui/screens_directionb/check_editor.py",
        "and all(\n                    anc.display is not False and not anc.has_class(\"hidden\")\n                    for anc in mem_table.ancestors_with_self\n                )",
        "and mem_table.display",
    ),
]


def _base_tmp() -> str:
    return os.environ.get("S19_MUTANT_TMP") or os.environ.get("TMPDIR") or tempfile.gettempdir()


def validate(root: str) -> list[str]:
    bad: list[str] = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})")
    return bad


def _copy_tree(root: str, work: str) -> None:
    def _ignore(dirpath: str, names: list[str]) -> set[str]:
        rel = os.path.relpath(dirpath, root)
        drop = {"__pycache__", ".pytest_cache", ".mypy_cache"}
        if rel == ".":
            drop |= {".git", ".dev-flow", "docs", "reviews", "out"}
        return drop & set(names)

    shutil.copytree(root, work, ignore=_ignore)


def scratch_run(root: str, edit=None) -> tuple[int, str]:
    env = dict(os.environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    with tempfile.TemporaryDirectory(dir=_base_tmp()) as tmp:
        work = os.path.join(tmp, "tree")
        _copy_tree(root, work)
        if edit:
            edit(work)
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
    last = (run.stdout + "\n" + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root: str) -> str:
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as exc:
        return f"the test command cannot start: {exc.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root: str, anchor: tuple[str, str, str, str]) -> tuple[str, str]:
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


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: mutant_runner_inc2.py <out-mutants.txt>", file=sys.stderr)
        return 2
    root = os.getcwd()
    bad = validate(root)
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    why = baseline(root)
    if why:
        print(f"the tests do not pass on the unmutated copy: {why}", file=sys.stderr)
        return 2
    lines = [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    survived = 0
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        print(f"{anchor[0]}: {verdict} ({detail})", flush=True)
        if verdict != "KILLED":
            survived += 1
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(args[0])), exist_ok=True)
    with open(args[0], "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(lines) + "\n")
    return 0 if survived == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
