"""Mutant runner template (E4-5; failure F23). Copy it into the project, fill the three placeholders and ANCHORS, run it.

  python3 mutant_runner_template.py <batch>/<inc>/evidence/mutants.txt

Each mutant swaps one anchor text for another in ONE file of a scratch copy of the tree (never the working tree), runs the test
command there, and gets a verdict: KILLED (the tests fail), SURVIVED (they pass), TIMEOUT (never a kill). Every anchor is
validated before the first run: one that is missing or not unique stops the run with exit 2 and writes nothing. Then the test
command runs once on the unmutated scratch copy: it must exit 0 within TIMEOUT, otherwise the run stops with exit 2 (`the tests do
not pass on the unmutated copy: fix the test command`) and writes nothing, so a KILLED always follows a green baseline. The command
is an argv list run without a shell. The transcript is the closed grammar of mutant_check.py:

  mutant-run: <N> mutant(s)
  <requirement id>[/<n>]: KILLED|SURVIVED|TIMEOUT|ANCHOR-MISSING[ <free text>]
      <detail>

A transcript path that does not exist or is empty is a first run (the header and one block per anchor). A transcript that holds
lines is a re-run after a fix: after the same validation and baseline, the blocks are APPENDED with no header and nothing already
in the file changes (a name's verdict is its last line). Every name of ANCHORS must already have a verdict line there; if one has
not, the run exits 2 and writes nothing: a changed battery is run whole into a new transcript.
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "."
H = "/tmp/claude-1000/s/539991627187/scratchpad/inc3mut_home"
TEST_ARGV = ["env", "-u", "NO_COLOR", "PYTHONDONTWRITEBYTECODE=1", f"HOME={H}", f"XDG_STATE_HOME={H}/st",
             f"XDG_CONFIG_HOME={H}/cf", f"XDG_DATA_HOME={H}/dt", f"XDG_CACHE_HOME={H}/ca", "DISPLAY=", "WAYLAND_DISPLAY=",
             sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "8",
             "tests/test_ci_green_inc3_g1g3_entries.py", "tests/test_ci_green_inc3_g1g3_paint.py",
             "tests/test_ci_green_inc3_g2.py", "tests/test_open_folder_chips.py", "tests/test_window_usage_help.py",
             "tests/test_u1_inc2_focus_chrome.py", "tests/test_tui_diff_screen.py", "tests/test_b97_chips_help.py",
             "--deselect", "tests/test_u1_inc2_focus_chrome.py::test_r_u1_10_dual_channel_focus_visible_delta_and_mac_controls",
             "--deselect", "tests/test_u1_inc2_focus_chrome.py::test_r_u1_11_css_append_only_c7_c17_and_zero_new_attrs"]
TIMEOUT = 900
T = "s19_app/tui/"
CSS = T + "styles.tcss"
OFC = T + "open_folder_chip.py"
NAV = T + "app/navigation.py"
FOS = T + "services/folder_open_service.py"
_RUNLIST = "#ab_diff_panel.diff-fallback #diff_range_list {\n    layer: overlay;"
_TAIL = "    border-left: thick $rule;\n}\n\n/* inc-3: the dimmed"
_SHORT = "    border-left: thick $rule;\n}\n\n/* inc-3: the dimmed"
_RAIL = "#rail_slot {\n    display: none;\n}"
_BODY = "#workspace_body {\n    width: 1fr;\n    height: 100%;\n}"
_TITLE = ".db-screen-header {\n    display: none;\n}"
_NOTE = 'name = _glyphless(chip_label(family, target))'
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    ("R-DIFF-SCR.21", CSS, _RUNLIST, "#ab_diff_panel.diff-fallback #diff_range_list {\n    layer: nosuchlayer;"),
    ("R-DIFF-SCR.24", CSS, _RUNLIST, "#ab_diff_panel.diff-fallback #diff_range_list {\n    layer: base;"),
    ("R-WHELP.27", T + "window_help.py", '"block # \u2014 the number of the block Copy takes; empty takes "', '"copy block # \u2014 the number of the block Copy takes; empty takes "'),
    ("R-WHELP.2", T + "top_menu.py", "btn.label = Text(help_lbl)", 'btn.label = Text(help_lbl)\n            btn.display = active_screen != "flow"'),
    ("R-WHELP.4.1", NAV, "if help_key is not None and open_window_help(self, help_key):", "if False and help_key is not None and open_window_help(self, help_key):"),
    ("R-WHELP.4.2", T + "screens.py", 'help_button=WindowHelpChip("reports"),', ""),
    ("R-NAV-N1.7.1", T + "top_menu.py", "TopMenuBar {\n        height: 1;", "TopMenuBar {\n        height: 2;"),
    ("R-NAV-N1.7.2", CSS, _BODY, "#workspace_body {\n    width: 1fr;\n    height: 100%;\n    margin-left: 24;\n}"),
    ("R-NAV-N1.7.3", CSS, _TITLE, ".db-screen-header {\n    display: block;\n}"),
    ("R-NAV-N1.7.4", CSS, _RAIL, "#rail_slot {\n    display: block;\n}"),
    ("R-NAV-N1.13", CSS, "ReportViewerScreen .db-screen-header {\n    display: block;", "ReportViewerScreen .db-screen-header {\n    display: none;"),
    ("R-NAV-N1.14", T + "app/compose_screens.py", 'titled_header("Flow Builder"),',
     'titled_header("Flow Builder", __import__("s19_app.tui.open_folder_chip", fromlist=["OpenFolderChip"]).OpenFolderChip("flows")),'),
    ("R-NAV-N1.10", NAV, '"flow_execution": "session",\n    }', '"flow_execution": "session",\n        "workspace": "reports",\n    }'),
    ("R-CHIP-001.1", OFC, _NOTE, 'name = _glyphless(chip_label(family, target)) if family == CHIP_FAMILY_SESSION else "Open " + family.title()'),
    ("R-CHIP-001.2", OFC, _NOTE, _NOTE + '\n    if family == CHIP_FAMILY_SESSION:\n        name = "Open flows/"'),
    ("R-CHIP-001.3", OFC, "target = _resolve_family_target(app, family)\n    if target is None:\n        return 0",
     "target = _resolve_family_target(app, CHIP_FAMILY_SESSION)\n    if target is None:\n        return 0"),
    ("R-CHIP-001.15", NAV, "open_chip_target(self, self._N1_FOLDER_CHIPS[active])",
     "open_chip_target(self, self._N1_FOLDER_CHIPS[active])\n            open_chip_target(self, self._N1_FOLDER_CHIPS[active])"),
    ("R-CHIP-001.4", T + "top_menu.py", 'btn.set_class(dimmed, "-dimmed")',
     'btn.set_class(dimmed and tooltip != "Load or save a project to open its folder", "-dimmed")'),
    ("R-CHIP-001.14", OFC, "FolderEntryState(name, None, True, TOOLTIP_NO_TARGET)", "FolderEntryState(name, None, True, TOOLTIP_NO_PROJECT)"),
    ("R-CHIP-001.16", OFC, 'app.notify(text, severity="warning", markup=False)', 'app.notify(text, severity="warning", markup=True)'),
    ("R-CHIP-001.19", OFC, "    app.set_status(text)\n    app.notify(text, severity=severity, markup=False)", "    app.notify(text, severity=severity, markup=False)"),
    ("R-CHIP-001.5", NAV, "self.set_status(no_project_reason(family))", "pass"),
    ("R-CHIP-001.6", OFC, "if _target_exists(target):", "if _target_exists(target) or (family != CHIP_FAMILY_SESSION and app.active_project_dir() is not None):"),
    ("R-CHIP-001.12", OFC, "tooltip = TOOLTIP_NO_PROJECT", "tooltip = TOOLTIP_MISSING_FOLDER"),
    ("R-CHIP-001.13", OFC, "tooltip = TOOLTIP_PROJECT_MISSING", "tooltip = None"),
    ("R-CHIP-001.7", OFC, "if not _target_exists(target) and family != CHIP_FAMILY_SESSION:", "if False and not _target_exists(target) and family != CHIP_FAMILY_SESSION:"),
    ("R-CHIP-001.23", OFC, "if _target_exists(target):", "if target.exists():"),
    ("R-CHIP-001.24", OFC, "if not _target_exists(target) and family != CHIP_FAMILY_SESSION:", "if not target.exists() and family != CHIP_FAMILY_SESSION:"),
    ("R-CHIP-001.25", OFC, "    text = safe_text(text).plain\n    app.set_status(text)", "    app.set_status(text)"),
    ("R-CHIP-001.8", OFC, 'app.set_status(f"Failed to create folder: {exc}")', "pass"),
    ("R-CHIP-001.9", FOS, "if _path_traverses_reparse_point(target, stop_at=root.parent):", "if False:"),
    ("R-CHIP-001.10", OFC, '_toast(app, text, "warning" if text.startswith("Failed") else "information")',
     '_toast(app, text, "warning") if text.startswith("Failed") else app.set_status(text)'),
    ("R-CHIP-001.11", FOS, 'except Exception as exc:\n        if set_status is not None:\n            set_status(f"Failed to open {label}: {exc}")\n        return False',
     "except Exception as exc:\n        raise SystemExit(str(exc))"),
    ("R-CHIP-001.21", FOS, "stdin=subprocess.DEVNULL,\n            stdout=subprocess.DEVNULL,\n            stderr=subprocess.DEVNULL,", ""),
    ("R-CHIP-001.22", OFC, "_resolved(target),\n            set_status=sink,", "target,\n            set_status=sink,"),
    ("R-CHIP-001.17", NAV, 'open_chip_target(self, "session")',
     'open_chip_target(self, self._N1_FOLDER_CHIPS.get(getattr(self, "_active_screen_key", "workspace"), "patch"))'),
    ("R-CHIP-001.18", NAV, 'announce_no_target(self, "Open project folder")', 'open_chip_target(self, "patch")'),
    ("R-CRC-TEMPLATE-001.17", NAV, '"crc_designer": "templates",', '"crc_designer": "patch",'),
    ("R-CHIP-001.20", T + "app/core.py", '        ("Open project folder", "open_project_folder"),\n', ""),
    ("R-U1.24", CSS, _TAIL, "    border-left: none;\n}\n\n/* inc-3: the dimmed"),
    ("R-U1.25", CSS, "#flow_panel:focus,\n#fx_panel:focus,\n#memory_map_panel:focus {\n    border-left: thick $accent-calm;",
     "#flow_panel:focus,\n#fx_panel:focus,\n#memory_map_panel:focus {\n    border-left: thick $rule;"),
    ("R-U1.26", CSS, _TAIL, "    border-left: thick $accent-calm;\n}\n\n/* inc-3: the dimmed"),
]


def validate(root):
    """-> the anchors that are not exactly once in their file."""
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once")
    return bad


def scratch_run(root, edit=None):
    """-> (exit code, last output line) of the test command in a scratch copy of root, after edit(work) if given; TimeoutExpired and
    OSError pass through."""
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        if edit:
            edit(work)
        run = subprocess.run(TEST_ARGV, cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace",
                             stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root):
    """-> the reason the test command is not green on the unmutated copy, or ''."""
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    """-> (verdict, detail) of one mutant, run in a scratch copy of root."""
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
    """-> one line per name of ANCHORS that the existing transcript has no verdict line for."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
            for a in ANCHORS if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))]


def write(path, root, rerun):
    """Run every anchor; write the blocks (with the header on a first run) to path, appending on a re-run."""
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
        print("usage: mutant_runner_template.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    if PACKAGE == "<package>" or any(a[2] == "<text to replace>" for a in ANCHORS):
        print("mutant_runner_template: fill PACKAGE and ANCHORS first", file=sys.stderr)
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
