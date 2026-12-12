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
W = ".github/workflows/tui-ci.yml"
TEST_ARGV = ["env", "S19_TEST_SHARD=0/1", "PYTHONDONTWRITEBYTECODE=1", sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
             "-n", "8", "-m", "not slow", "tests/test_ci_green_shard.py", "tests/test_suite_hygiene.py",
             "--deselect", "tests/test_suite_hygiene.py::test_r_tst_002_2_parallel_lane_collection_prints_no_qc_tm_text"]
TIMEOUT = 600
_SERIAL = 'run: pytest -q -rs -m "serial_timing and not slow"'
_ENV = "        env:\n          S19_TEST_SHARD: ${{ matrix.shard }}/4\n"
_COMPILE = "run: python -m compileall -q -f s19_app tests"
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    ("R-TST.10", W, _SERIAL + "\n\n      - name: Run full test suite (pushes)", "run: echo skipped\n\n      - name: Run full test suite (pushes)"),
    ("R-TST.11", W, _SERIAL + "\n\n  # The heavy case_06", "run: echo skipped\n\n  # The heavy case_06"),
    ("R-TST.12", W, "if: github.event_name == 'push' && !cancelled() && steps.install.outcome == 'success'", "if: github.event_name == 'push' && success()"),
    ("R-TST.15", W, "timeout-minutes: 120\n" + _ENV + '        run: pytest -v -rs -n auto -m "not serial_timing"', "timeout-minutes: 220\n" + _ENV + '        run: pytest -v -rs -n auto -m "not serial_timing"'),
    ("R-TST.211", W, "if: github.event_name == 'pull_request' && !cancelled() && steps.install.outcome == 'success'\n        timeout-minutes: 45", "if: github.event_name == 'pull_request' && !cancelled() && steps.install.outcome == 'success'\n        timeout-minutes: 30"),
    ("R-TST.16", W, "    timeout-minutes: 300\n    strategy:", "    timeout-minutes: 150\n    strategy:"),
    ("R-TST.18", W, '"pytest-xdist==3.8.0"\n          python -m pip install -e ".[evidence]"\n          python -c "from PIL import Image, ImageDraw, ImageFont, features; import PIL; assert features.check(\'freetype2\'), \'freetype2 unavailable\'; print(PIL.__version__)"\n\n      - name: Compile every source on the supported Python floor\n        # R-TST.208: a syntax only a newer Python accepts (PEP 701 f-strings)\n        # fails here in seconds, before any lane. -f ignores cached .pyc files.\n        ' + _COMPILE + "\n\n      - name: Run lean", '"pytest-xdist"\n          python -m pip install -e ".[evidence]"\n          python -c "from PIL import Image, ImageDraw, ImageFont, features; import PIL; assert features.check(\'freetype2\'), \'freetype2 unavailable\'; print(PIL.__version__)"\n\n      - name: Compile every source on the supported Python floor\n        # R-TST.208: a syntax only a newer Python accepts (PEP 701 f-strings)\n        # fails here in seconds, before any lane. -f ignores cached .pyc files.\n        ' + _COMPILE + "\n\n      - name: Run lean"),
    ("R-TST.204", W, "shard: [0, 1, 2, 3]", "shard: [0, 1, 2]"),
    ("R-TST.208", W, _COMPILE + "\n\n      - name: Run lean test suite", "run: echo skipped\n\n      - name: Run lean test suite"),
    ("R-TST.209", W, _ENV + '        run: pytest -v -rs -n auto -m "not serial_timing"', '        run: pytest -v -rs -n auto -m "not serial_timing"'),
    ("R-TST.205", "tests/support/shard.py", "% count == index", "% count <= index"),
    ("R-TST.206", "tests/conftest.py", "parse_shard_setting(os.environ.get(SHARD_ENV))", 'parse_shard_setting(os.environ.get(SHARD_ENV, "0/2"))'),
    ("R-TST.207", "tests/support/shard.py", "if not 0 <= index < count <= MAX_SHARD_COUNT:", "if not 0 <= index <= count <= MAX_SHARD_COUNT:"),
    ("R-TST.210", "tests/conftest.py", "Path(config.rootpath).resolve() == _REPO_ROOT", "True"),
    ("R-TST.212", "tests/conftest.py", 'return f"{SHARD_ENV}: {shard[0]}/{shard[1]}"', "return None"),
    ("R-TST.213", "pyproject.toml", 'testpaths = ["tests"]\n', ""),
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
