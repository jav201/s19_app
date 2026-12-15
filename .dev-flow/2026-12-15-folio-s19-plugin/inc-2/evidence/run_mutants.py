"""Mutant runner for s19_app folio plugin, increment 2 (E4-5).

  python run_mutants.py .dev-flow/2026-12-15-folio-s19-plugin/inc-2/evidence/mutants.txt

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
TEST_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "tests/test_folio_plugin_dossier.py",
    "-q",
    "-W",
    "ignore::pytest.PytestDeprecationWarning",
]
TIMEOUT = 120
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    (
        "R-FPLG-032",
        "s19_app/folio_plugin/dossier.py",
        "if _HEX_COLOR_RE.fullmatch(plain) is not None:",
        "if re.match(r\"^#[0-9A-Fa-f]{6}$\", plain) is not None:",
    ),
    (
        "R-FPLG-033",
        "s19_app/folio_plugin/dossier.py",
        "    elif record_count == 0:\n"
        "        crc_label = \"CRC N/A\"\n"
        "        crc_style = \"alert\" if error_count > 0 else \"dim\"",
        "    elif record_count == 0:\n"
        "        crc_label = \"CRC OK\"\n"
        "        crc_style = \"ready\"",
    ),
    (
        "R-FPLG-034",
        "s19_app/folio_plugin/dossier.py",
        "    if not math.isfinite(ratio):\n"
        "        return 0.0",
        "    if False and not math.isfinite(ratio):\n"
        "        return 0.0",
    ),
    (
        "R-FPLG-035",
        "s19_app/folio_plugin/dossier.py",
        "    elif width >= 34:\n"
        "        bytes_per_row = 8\n"
        "    else:\n"
        "        bytes_per_row = 4",
        "    elif width >= 34:\n"
        "        bytes_per_row = 8\n"
        "    else:\n"
        "        bytes_per_row = 8",
    ),
    (
        "R-FPLG-036",
        "s19_app/folio_plugin/dossier.py",
        "    capped = lines[:max_lines]",
        "    capped = list(lines)",
    ),
    (
        "R-FPLG-037",
        "s19_app/folio_plugin/dossier.py",
        "    if (\n"
        "        byte_count <= 0\n"
        "        or snapshot.min_addr is None\n"
        "        or snapshot.max_addr is None\n"
        "    ):",
        "    if False and (\n"
        "        byte_count <= 0\n"
        "        or snapshot.min_addr is None\n"
        "        or snapshot.max_addr is None\n"
        "    ):",
    ),
    (
        "R-FPLG-038",
        "s19_app/folio_plugin/dossier.py",
        "    if error_text.startswith(_OVERSIZE_ERROR_PREFIX):",
        "    if _OVERSIZE_ERROR_PREFIX in error_text:",
    ),
    (
        "R-FPLG-039",
        "s19_app/folio_plugin/dossier.py",
        "    for raw_sample in snapshot.error_samples[:MAX_DOSSIER_ERROR_SAMPLES]:\n"
        "        cleaned_sample = sanitize_query_label(\n"
        "            str(raw_sample), max_len=effective_width * 2\n"
        "        )",
        "    for raw_sample in snapshot.error_samples[:MAX_DOSSIER_ERROR_SAMPLES]:\n"
        "        cleaned_sample = str(raw_sample)",
    ),
    (
        "R-FPLG-040",
        "s19_app/folio_plugin/__init__.py",
        "PLUGIN_API_VERSION: int = 1",
        "PLUGIN_API_VERSION: int = 2",
    ),
    (
        "R-FPLG-041",
        "s19_app/folio_plugin/dossier.py",
        "        return suffix_str.lower() in _SUPPORTED_EXTENSIONS_SET",
        "        return suffix_str in _SUPPORTED_EXTENSIONS_SET",
    ),
    (
        "R-FPLG-042",
        "s19_app/folio_plugin/dossier.py",
        "    if not issubclass(type(path), Path):\n"
        "        return False",
        "    if not issubclass(type(path), Path):\n"
        "        raise TypeError(\"expected Path\")",
    ),
    (
        "R-FPLG-043",
        "s19_app/folio_plugin/dossier.py",
        "    if not is_supported_image_path(path):\n"
        "        return None",
        "    if False and not is_supported_image_path(path):\n"
        "        return None",
    ),
    (
        "R-FPLG-044",
        "pyproject.toml",
        "[project.entry-points.\"folio.plugins\"]\n"
        "s19 = \"s19_app.folio_plugin:create_plugin\"",
        "# [project.entry-points.\"folio.plugins\"]\n"
        "# s19 = \"s19_app.folio_plugin:create_plugin\"",
    ),
    (
        "R-FPLG-045",
        "s19_app/folio_plugin/__init__.py",
        "from rich.text import Text\n\n"
        "from .dossier import is_supported_image_path, render_dossier_for_path",
        "import textual as _textual  # noqa: F401\n"
        "from rich.text import Text\n\n"
        "from .dossier import is_supported_image_path, render_dossier_for_path",
    ),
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
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(
                ".git",
                "__pycache__",
                ".dev-flow",
                "docs",
                ".s19tool",
                ".pytest_cache",
            ),
        )
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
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
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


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
        print("usage: run_mutants.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    if PACKAGE == "<package>" or any(a[2] == "<text to replace>" for a in ANCHORS):
        print("run_mutants: fill PACKAGE and ANCHORS first", file=sys.stderr)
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
