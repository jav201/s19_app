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
H = "/tmp/claude-1000/s/539991627187/scratchpad/inc4mut_home"
# The records sweep reads `git ls-files -- .dev-flow`, and the scratch copy has no .git: the command makes the copy a fresh git
# repository with its records folder tracked before pytest runs (bash is invoked as a program; no shell expands the argv).
_PYTEST = (f"env -u NO_COLOR PYTHONDONTWRITEBYTECODE=1 HOME={H} XDG_STATE_HOME={H}/st XDG_CONFIG_HOME={H}/cf "
           f"XDG_DATA_HOME={H}/dt XDG_CACHE_HOME={H}/ca DISPLAY= WAYLAND_DISPLAY= {sys.executable} -m pytest -q "
           "-p no:cacheprovider -n 8 "
           "tests/test_b103_copy_quit_dialog.py::test_r_dlg_14_101_copy_quit_has_reachable_shared_opener "
           "tests/test_import_census.py tests/test_tui_patch_json.py::test_tc079_5c_hue_census_is_complete "
           "tests/test_ci_green_inc4_records_privacy.py tests/test_no_private_tokens.py")
# The detail line names every failed node id (E5 F-6): pytest's short summary is joined into the last output line, and
# the pipeline exits with pytest's own status.
TEST_ARGV = ["bash", "-c", f"git init -q && git add -A .dev-flow 2>/dev/null && {_PYTEST} -rf 2>&1 "
             "| grep -E '^FAILED|passed|failed' | sed 's/ - .*//' | paste -sd ' '; exit ${PIPESTATUS[0]}"]
TIMEOUT = 900
# R-HYG.10's mutant restores the login account's name; it is read here at run time and never written into the repository.
_LOGIN = __import__("pwd").getpwuid(os.getuid()).pw_name
_OPENER = """        modal = CdfxExportPatchScreen(
            modal_items,
            default_filename=default_filename,
            dest_label=dest_label,
            plan_fn=_plan_cb,
            write_fn=_write_cb,
            copy_fn=self.copy_to_clipboard,
        )
        self.push_screen(modal, callback=_on_dismiss)
"""
# The WSL account of batch-100 (its public handle); the home path form is joined at run time so this file holds none.
_WSL = "jav201"
_FIX3 = ".dev-flow/2026-10-26-batch-100/evidence/fix-3/wsl-02-fix-4-nodes-GREEN.txt"
_PLAN = ".dev-flow/2026-12-07-compare-cdfx-reports/PLAN.md"
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    ("R-DLG.14", "s19_app/tui/app/patch.py", _OPENER, "        modal = None\n"),
    ("R-HYG.7", "s19_app/tui/screens_directionb/full_cal_compare.py", "from ...utils import safe_text\n", ""),
    ("R-HYG.8", "s19_app/tui/services/check_report_service.py", "background:#0f131a;color:#e6edf3;margin:24px",
     "background:#0f131b;color:#e6edf3;margin:24px"),
    ("R-HYG.9", _FIX3, "<home>/s19fix3/s19_app/__init__.py 3.12.7", f"/home/{_WSL}/s19fix3/s19_app/__init__.py 3.12.7"),
    ("R-HYG.10", _PLAN, "- **Test interpreter:** `<home>/miniforge3", f"- **Test interpreter:** `{_LOGIN} <home>/miniforge3"),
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
