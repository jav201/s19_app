"""Mutant runner for s19_app folio plugin, increment 3 (E4-5).

  python .dev-flow/2026-12-15-folio-s19-plugin/inc-3/evidence/run_mutants.py \
      .dev-flow/2026-12-15-folio-s19-plugin/inc-3/evidence/mutants.txt

Each mutant swaps one anchor text for another in ONE file of a scratch copy of the tree (never the working tree), runs the test
command there, and gets a verdict: KILLED (the tests fail), SURVIVED (they pass), TIMEOUT (never a kill). Every anchor is
validated before the first run: one that is missing or not unique stops the run with exit 2 and writes nothing. Then the full
baseline test command (without -x) runs once on the unmutated scratch copy: it must exit 0 within TIMEOUT, otherwise the run stops
with exit 2 (`the tests do not pass on the unmutated copy: fix the test command`) and writes nothing, so a KILLED always follows
a green baseline. Mutant runs use -x (--exitfirst) in parallel worker threads while preserving deterministic ANCHORS order. The
command is an argv list run without a shell. The transcript is the closed grammar of mutant_check.py:

  mutant-run: <N> mutant(s)
  <requirement id>[/<n>]: KILLED|SURVIVED|TIMEOUT|ANCHOR-MISSING[ <free text>]
      <detail>

A transcript path that does not exist or is empty is a first run (the header and one block per anchor). A transcript that holds
lines is a re-run after a fix: after the same validation and baseline, the blocks are APPENDED with no header and nothing already
in the file changes (a name's verdict is its last line). Every name of ANCHORS must already have a verdict line there; if one has
not, the run exits 2 and writes nothing: a changed battery is run whole into a new transcript.
"""
import concurrent.futures
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "."
BASELINE_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "tests/test_folio_plugin_screen.py",
    "-q",
    "-W",
    "ignore::pytest.PytestDeprecationWarning",
]
TEST_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "tests/test_folio_plugin_screen.py",
    "-q",
    "-x",
    "--tb=no",
    "-W",
    "ignore::pytest.PytestDeprecationWarning",
]
TIMEOUT = 180
MAX_WORKERS = 4
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    (
        "R-FPLG-046",
        "s19_app/folio_plugin/__init__.py",
        "        from .screen import S19InspectorScreen\n\n"
        "        return S19InspectorScreen(path=path, pal=pal)",
        "        from .screen import S19InspectorScreen\n\n"
        "        if path.suffix.lower() == \".s19\":\n"
        "            return None\n"
        "        return S19InspectorScreen(path=path, pal=pal)",
    ),
    (
        "R-FPLG-047",
        "s19_app/folio_plugin/__init__.py",
        "        if not is_supported_image_path(path):\n"
        "            return None\n"
        "        from .screen import S19InspectorScreen\n\n"
        "        return S19InspectorScreen(path=path, pal=pal)",
        "        from .screen import S19InspectorScreen\n\n"
        "        if not is_supported_image_path(path):\n"
        "            return None\n"
        "        return S19InspectorScreen(path=path, pal=pal)",
    ),
    (
        "R-FPLG-048",
        "s19_app/folio_plugin/screen.py",
        "    if record_count == 0:\n"
        "        return (\n"
        "            \"CRC N/A\",\n"
        "            \"alert\" if error_count > 0 else \"dim\",\n"
        "            other_errs,\n"
        "            integrity_errs,\n"
        "        )",
        "    if record_count == 0:\n"
        "        return (\n"
        "            \"CRC OK\",\n"
        "            \"ready\",\n"
        "            other_errs,\n"
        "            integrity_errs,\n"
        "        )",
    ),
    (
        "R-FPLG-049",
        "s19_app/folio_plugin/screen.py",
        "            clean_err = (\n"
        "                sanitize_query_label(\n"
        "                    error or \"Failed to load firmware image\",\n"
        "                    max_len=_MAX_DIAG_LEN,\n"
        "                )\n"
        "                or \"Failed to load firmware image\"\n"
        "            )\n"
        "            self._load_error = clean_err",
        "            clean_err = error or \"Failed to load firmware image\"\n"
        "            self._load_error = clean_err",
    ),
    (
        "R-FPLG-050",
        "s19_app/folio_plugin/widgets.py",
        "    if n >= target_cols:\n"
        "        for col in range(target_cols):\n"
        "            lo = (col * n) // target_cols\n"
        "            hi = max(lo + 1, ((col + 1) * n) // target_cols)",
        "    if n >= target_cols:\n"
        "        for col in range(target_cols):\n"
        "            lo = col\n"
        "            hi = col + 1",
    ),
    (
        "R-FPLG-051",
        "s19_app/folio_plugin/screen.py",
        "        Binding(\"ctrl+enter\", \"run_query\", \"Run\", priority=True),",
        "        # Binding(\"ctrl+enter\", \"run_query\", \"Run\", priority=True),",
    ),
    (
        "R-FPLG-052",
        "s19_app/folio_plugin/screen.py",
        "                    Text(\n"
        "                        sanitize_query_label(hit.matched_text, max_len=128),\n"
        "                        style=Style(color=self._pal[\"ready\"]),\n"
        "                        no_wrap=True,\n"
        "                    ),",
        "                    sanitize_query_label(hit.matched_text, max_len=128),",
    ),
    (
        "R-FPLG-053",
        "s19_app/folio_plugin/screen.py",
        "        self._active_hit_region = region\n"
        "        self._render_hit_lens(region)",
        "        self._active_hit_region = region\n"
        "        return",
    ),
    (
        "R-FPLG-054",
        "s19_app/folio_plugin/widgets.py",
        "    if type(region.target_addr) is int and region.target_addr >= 0:\n"
        "        addr_text = f\"0x{region.target_addr:08X}\"\n"
        "    else:\n"
        "        addr_text = \"no addr\"",
        "    if type(region.target_addr) is int:\n"
        "        addr_text = f\"0x{region.target_addr:08X}\"\n"
        "    else:\n"
        "        addr_text = \"no addr\"",
    ),
    (
        "R-FPLG-055",
        "s19_app/folio_plugin/screen.py",
        "        if self._snapshot is None or self._last_result is None:\n"
        "            return\n\n"
        "        self._query_gen += 1\n"
        "        qgen = self._query_gen\n"
        "        snapshot = self._snapshot\n"
        "        prev_result = self._last_result",
        "        if True or self._snapshot is None or self._last_result is None:\n"
        "            return\n\n"
        "        self._query_gen += 1\n"
        "        qgen = self._query_gen\n"
        "        snapshot = self._snapshot\n"
        "        prev_result = self._last_result",
    ),
    (
        "R-FPLG-056",
        "s19_app/folio_plugin/widgets.py",
        "    def _on_key(self, event: events.Key) -> None:\n"
        "        \"\"\"Intercept run shortcuts without calling ``super()._on_key`` (Textual MRO rule).\"\"\"\n"
        "        if event.key in self._RUN_KEYS:",
        "    def _on_key(self, event: events.Key) -> None:\n"
        "        \"\"\"Intercept run shortcuts without calling ``super()._on_key`` (Textual MRO rule).\"\"\"\n"
        "        if event.key == \"question_mark\":\n"
        "            event.prevent_default()\n"
        "            event.stop()\n"
        "            return\n"
        "        if event.key in self._RUN_KEYS:",
    ),
    (
        "R-FPLG-057",
        "s19_app/folio_plugin/widgets.py",
        "    BINDINGS = [\n"
        "        Binding(\"escape\", \"close_guide\", \"Close\", priority=True),\n"
        "        Binding(\"question_mark\", \"close_guide\", \"Close\", priority=True),\n"
        "        Binding(\"q\", \"close_guide\", \"Close\", priority=True),\n"
        "    ]",
        "    BINDINGS = [\n"
        "        Binding(\"question_mark\", \"close_guide\", \"Close\", priority=True),\n"
        "        Binding(\"q\", \"close_guide\", \"Close\", priority=True),\n"
        "    ]",
    ),
    (
        "R-FPLG-058",
        "s19_app/folio_plugin/widgets.py",
        "                    if not entry.is_file(follow_symlinks=False):\n"
        "                        continue",
        "                    if not entry.is_file(follow_symlinks=True):\n"
        "                        continue",
    ),
    (
        "R-FPLG-059",
        "s19_app/folio_plugin/widgets.py",
        "                candidate = Path(stripped)\n"
        "                if not candidate.is_absolute():\n"
        "                    candidate = self._image_path.parent / candidate",
        "                candidate = Path(stripped)\n"
        "                if not candidate.is_absolute():\n"
        "                    candidate = (self._image_path.parent / candidate).resolve()",
    ),
    (
        "R-FPLG-060",
        "s19_app/folio_plugin/screen.py",
        "            self._a2l_error = clean_err\n"
        "            self._refresh_header()",
        "            self._a2l_error = clean_err\n"
        "            self._snapshot = None\n"
        "            self._refresh_header()",
    ),
    (
        "R-FPLG-061/1",
        "s19_app/folio_plugin/screen.py",
        "        try:\n"
        "            self.dismiss(False)\n"
        "        except _UI_GUARD_ERRORS:\n"
        "            pass",
        "        try:\n"
        "            self.dismiss(True)\n"
        "        except _UI_GUARD_ERRORS:\n"
        "            pass",
    ),
    (
        "R-FPLG-061/2",
        "s19_app/folio_plugin/screen.py",
        "        if worker.is_cancelled or load_gen != self._load_gen:\n"
        "            return\n\n"
        "        if snapshot is not None and error is None:\n"
        "            candidates = discover_sibling_a2l_files(\n"
        "                self._path, limit=MAX_SIBLING_A2L_CANDIDATES\n"
        "            )\n"
        "            initial_bins = build_heatmap_bins(snapshot)\n"
        "        else:\n"
        "            candidates = ()\n"
        "            initial_bins = ()\n\n"
        "        if worker.is_cancelled or load_gen != self._load_gen:\n"
        "            return\n\n"
        "        self._post_to_ui(\n"
        "            lambda: self._on_initial_load_complete(\n"
        "                load_gen, snapshot, error, candidates, initial_bins\n"
        "            )\n"
        "        )",
        "        candidates = ()\n"
        "        initial_bins = ()\n"
        "        self.app.call_from_thread(\n"
        "            lambda: self._on_initial_load_complete(\n"
        "                load_gen, snapshot, error, candidates, initial_bins\n"
        "            )\n"
        "        )",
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


def scratch_run(root, argv, edit=None):
    """-> (exit code, last output line) of argv in a scratch copy of root, after edit(work) if given; TimeoutExpired and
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
                ".ruff_cache",
                "prototypes",
                "examples",
                "_artifacts",
            ),
        )
        if edit:
            edit(work)
        env = dict(os.environ)
        existing_py = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = (
            work + os.pathsep + existing_py if existing_py else work
        )
        run = subprocess.run(
            argv,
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
    """-> the reason the full test command is not green on the unmutated copy, or ''."""
    try:
        code, last = scratch_run(root, BASELINE_ARGV)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    """-> (verdict, detail) of one mutant, run in a scratch copy of root."""
    _, rel, old, new = anchor

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, TEST_ARGV, mutate)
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
    """Run every anchor in parallel; write the blocks in deterministic ANCHORS order to path."""
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS) as pool:
        results = list(pool.map(lambda a: run_one(root, a), ANCHORS))

    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor, (verdict, detail) in zip(ANCHORS, results):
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
