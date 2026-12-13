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
H = "/tmp/claude-1000/s/539991627187/scratchpad/inc2mut_home"
# The node list is suite.json's argv. Deselected: the 11 nodes of tests/test_id_registry.py that take the `corpus`
# fixture, whose tools.id_registry.repo_root() needs a `.git` directory, which the scratch copy leaves out
# (test_tc608_tokenizer_and_normalizer_edge_cases needs no corpus and stays).
_IDREG = "tests/test_id_registry.py::"
_NEEDS_GIT = ("test_tc600_g1_every_named_node_id_is_registered", "test_tc601_g2_live_entries_name_existing_nodes",
              "test_tc602_g3_every_citation_is_registered", "test_tc604_g5_grammar_holds_or_is_registered_legacy",
              "test_tc605_g6_normalized_keys_are_unique", "test_tc606_g7_no_stem_exceeds_the_high_water_mark",
              "test_tc607_scanned_corpus_matches_the_declared_bound", "test_tc609_registry_file_is_well_formed",
              "test_tc610_reservations_are_recorded_and_respected",
              "test_at280_registry_and_repository_agree_in_both_directions", "test_at281_every_guard_rule_can_fail")
TEST_ARGV = ["env", "-u", "NO_COLOR", "PYTHONDONTWRITEBYTECODE=1", f"HOME={H}", f"XDG_STATE_HOME={H}/st",
             f"XDG_CONFIG_HOME={H}/cf", f"XDG_DATA_HOME={H}/dt", f"XDG_CACHE_HOME={H}/ca", "DISPLAY=", "WAYLAND_DISPLAY=",
             sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-n", "8",
             "tests/test_ci_green_inc2_g1.py", "tests/test_b103_inc7_mu_survivors.py", "tests/test_b103_inc8_a3_help.py",
             "tests/test_b103_inc8_at_help.py", "tests/test_b103_inc8_p_wiring.py", "tests/test_b103_inc8b_at.py",
             "tests/test_b103_inc8b_bw.py", "tests/test_b103_inc9_w_mutants.py", "tests/test_b103_inc9_w_stage.py",
             "tests/test_b97_patch_editor.py",
             "tests/test_b103_clipboard_core.py::test_r_paste_19_1_and_33_1_every_text_box_is_the_two_classes",
             "tests/test_b103_clipboard_core.py::test_r_tui_044_1_18_every_single_line_box_is_os_clipboard_input",
             "tests/test_b103_inc8_s2_sheet_rows.py::test_r_pe_def_24_4_a_text_row_erased_to_empty_is_pending",
             "tests/test_b103_inc8_s2_sheet_rows.py::test_r_pe_def_70_3_a_unit_with_brackets_shows_every_character",
             "tests/test_b103_inc9_w_jobs.py::test_r_pe_bench_20_2_the_bench_shows_its_values_when_the_decode_ends",
             "tests/test_b103_inc9b_w.py::test_e5_9b_busy_title_cuts_wide_names_by_painted_cells",
             "tests/test_b103_inc9b_w.py::test_e5_9b_busy_title_does_not_cut_combining_text_that_fits",
             "tests/test_b103_inc9b_w.py::test_r_pe_bench_105_1_to_3_a_300_character_name_is_cut_with_an_ellipsis_and_the_title_fits",
             "tests/test_b103_inc9b_w.py::test_r_pe_bench_105_4_a_one_character_name_is_not_cut",
             "tests/test_id_registry.py",
             "tests/test_b103_inc9_w_select.py::test_r_pe_bench_11_a_strip_of_more_columns_than_its_room_keeps_the_count_visible",
             ] + [a for n in _NEEDS_GIT for a in ("--deselect", _IDREG + n)]
TIMEOUT = 900
T = "s19_app/tui/"
PFB = T + "patch_four_base.py"
SHEET = T + "screens_directionb/patch_editor/sheet.py"
BENCH = T + "screens_directionb/patch_editor/bench_sheet.py"
CSS = T + "styles.tcss"
HELP = T + "window_help.py"
_REFUSED_SCALAR = "        return [Text(_REFUSED_LINE, style=_REFUSED_STYLE)]"
_TONE = "    tone = _tone(row, is_pending, preview) or DGRAY"
_NOTHING = '        return [Text(f"{_DELTA} — nothing new on this row", style=DGRAY)]'
_SPAN = ("    if not (math.isfinite(lower) and math.isfinite(upper) and math.isfinite(span) and span > 0):\n"
         '        return ""\n    percent = 100 * delta / span')
_DELTA_PANE = (
    "            yield delta\n"
    '            with Horizontal(classes="v2-field-row"):\n'
    '                yield Label("Phys", id="v2_lbl_phys", classes="v2-flbl -active")\n'
    "                yield self._input\n"
    '            yield Static("", id="v2_was_phys", classes="v2-was", markup=False)\n'
    "\n"
    '            with Horizontal(classes="v2-field-row"):\n'
    '                yield Label("Dec", id="v2_lbl_dec", classes="v2-flbl")\n'
    "                yield self._v2_dec\n"
    '            yield Static("", id="v2_was_dec", classes="v2-was", markup=False)\n'
    "\n"
    '            with Horizontal(classes="v2-field-row"):\n'
    '                yield Label("Hex", id="v2_lbl_hex", classes="v2-flbl")\n'
    "                yield self._v2_hex\n"
    '            yield Static("", id="v2_was_hex", classes="v2-was", markup=False)\n'
    "\n"
    '            with Horizontal(classes="v2-field-row"):\n'
    '                yield Label("UTF-8", id="v2_lbl_utf", classes="v2-flbl")\n'
    "                yield self._v2_utf\n"
    '            yield Static("", id="v2_was_utf", classes="v2-was", markup=False)\n'
    "\n"
    '            yield Static("", id="v2_verdict", markup=False)\n'
    '            yield Static("", id="v2_mem", markup=False)\n'
)
_CSS_TAIL = "#n1_menubar #n1_folder.-dimmed {\n    text-opacity: 0.75;\n}"
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    # --- canon-amended geometry, help and census rows (G2 + unchanged products)
    ("R-PE-DEF.1.1", CSS, "#patch_editor_panel #patch_inspector {\n    height: 6;",
     "#patch_editor_panel #patch_inspector {\n    height: 9;"),
    ("R-PE-DEF.85", HELP, '"input, ←→ choose an enum entry, esc returns from the formula "',
     '"input, ←→ choose an enum entry, home end scroll the grid to its "\n'
     '            "first and last columns, esc returns from the formula "'),
    ("R-PE-DEF.89", PFB, "    avail = max(40, view_width - 8)", "    avail = 143 - 8"),
    ("R-PE-DEF.93", SHEET, "height: 1fr; overflow-x: hidden; overflow-y: hidden;",
     "height: 1fr; overflow-x: scroll; overflow-y: hidden;"),
    ("R-PE.113", CSS, _CSS_TAIL, _CSS_TAIL + "\n\n#patch_sheet_body:focus {\n    border-left: thick $accent-calm;\n}"),
    ("R-PE.114", SHEET, "    def on_mount(self) -> None:\n        self._fill_input()",
     '    def _second_sheet_body(self) -> Static:\n        return Static("", id="patch_sheet_body")\n\n'
     "    def on_mount(self) -> None:\n        self._fill_input()"),
    ("R-HYG.3", SHEET, 'self._v2_hex = OsClipboardInput(id="v2_inp_hex", classes="v2-inp", compact=True)',
     'self._v2_hex = Input(id="v2_inp_hex", classes="v2-inp", compact=True)'),
    # --- Limits cell (adaptive_limits_cell) and bench Limits / strip
    ("R-PE-DEF.104", PFB, "    slot = 4 if width < 20 else (5 if width < 26 else 6)\n    track_w = width - 2 * slot - 2",
     "    slot = 7\n    track_w = 34 - 2 * slot - 2"),
    ("R-PE-DEF.105", PFB, '        if len(s) > slot:\n            s = f"{x:.0e}"', '        if False:\n            s = f"{x:.0e}"'),
    ("R-PE-DEF.114", PFB, "        if num is not None:\n            marks.append((num, glyph, st))",
     "        if num is not None and math.isfinite(num):\n            marks.append((num, glyph, st))"),
    ("R-PE-BENCH.11", BENCH, "if self._strip_widths.get(item.name) != want:", "if item.name not in self._strip_widths:"),
    ("R-PE-BENCH.17", PFB, "        limits_c = _fit(lim_raw, widths.limits)",
     "        limits_c = _fit(adaptive_limits_cell(row, None, widths.limits, tone), widths.limits)"),
    # --- scalar Delta lines (delta_lines -> _scalar_delta_lines / _scalar_delta_text / _percent_part)
    ("R-PE-DEF.26", PFB, "        delta = b - a if b is not None and math.isfinite(b) else math.inf",
     "        delta = a - b if b is not None and math.isfinite(b) else math.inf"),
    ("R-PE-DEF.27", PFB, _REFUSED_SCALAR, "        return [Text(str(pending), style=_REFUSED_STYLE)]"),
    ("R-PE-DEF.28.1", PFB, "    new_c.stylize(tone or DGRAY)",
     "    new_c = new_c if (row.is_staged or is_pending) else current_c.copy()\n    new_c.stylize(tone or DGRAY)"),
    ("R-PE-DEF.28.2", PFB, _NOTHING,
     '        return [Text(f"{_DELTA} n/a — current is NaN" if isinstance(row.current, Decoded) and '
     'math.isnan(_numeric(row.current.value) or 0.0) else f"{_DELTA} — nothing new on this row", style=DGRAY)]'),
    ("R-PE-DEF.77", PFB, _SPAN, _SPAN.replace("span > 0", "span >= 0").replace("delta / span", "delta / (span or 1.0)")),
    ("R-PE-DEF.98", PFB, _TONE, "    tone = (_tone(row, is_pending, preview) if is_pending else DGRAY) or DGRAY"),
    ("R-PE-DEF.99", PFB, _TONE, "    tone = _STAGED_STYLE if is_pending else (_tone(row, is_pending, preview) or DGRAY)"),
    ("R-PE-DEF.100", PFB, _REFUSED_SCALAR, "        return [Text(_REFUSED_LINE, style=_PENDING_STYLE)]"),
    ("R-PE-DEF.118", PFB, 'if math.isnan(a):\n            return f"{_DELTA} n/a — current is NaN"',
     'if math.isnan(a):\n            return f"{_DELTA} {_signed_delta(math.nan)}"'),
    ("R-PE-DEF.119", PFB, 'if math.isinf(a) or not math.isfinite(delta):\n            return f"{_DELTA} n/a — not finite"',
     'if math.isinf(a) or not math.isfinite(delta):\n            return f"{_DELTA} {_signed(str(delta))}"'),
    ("R-PE-DEF.121", PFB, '        return [Text(f"{_DELTA} n/a — no current value", style=tone)]',
     '        return [Text(f"{_DELTA} — nothing new on this row", style=tone)]'),
    ("R-PE-DEF.122", PFB, "        return _bench_delta_lines(row, state)\n    return []",
     '        return _bench_delta_lines(row, state)\n    return [Text(f"{_DELTA} — nothing new on this row", style=DGRAY)]'),
    # --- the pane (StagingSheet.compose / _paint_delta) and the bench pane verdict (four_base_for_row)
    ("R-PE-DEF.120", SHEET, _DELTA_PANE, _DELTA_PANE[len("            yield delta\n"):] + "            yield delta\n"),
    ("R-PE-DEF.123", SHEET, "            w.display = bool(lines)", "            w.display = True"),
    ("R-PE-BENCH.114", PFB, '        elif row.is_staged:\n            verdict, vstyle, refused = "● staged in patch script", GREEN, False',
     '        elif False:\n            verdict, vstyle, refused = "● staged in patch script", GREEN, False'),
    # --- bench Delta lines (_bench_delta_lines / _cursor_line / _summary_line)
    ("R-PE-BENCH.16.1", PFB, "        current = _number_of(values, index)\n        changed = _cell_differs(current, new)",
     "        current = _number_of(values, index)\n        new = current\n        changed = _cell_differs(current, new)"),
    ("R-PE-BENCH.16.2", PFB, '    if math.isnan(current):\n        return Text(f"{head} n/a — current is NaN", style=tone)',
     '    if math.isnan(current):\n        return Text(f"{head} {_signed_delta(new - current)}", style=tone)'),
    ("R-PE-BENCH.16.3", PFB, '    if math.isinf(current) or not math.isfinite(delta):\n'
     '        return Text(f"{head} n/a — not finite", style=tone)',
     '    if math.isinf(current) or not math.isfinite(delta):\n'
     '        return Text(f"{head} {_signed_delta(new - current)}", style=tone)'),
    ("R-PE-BENCH.16.9", PFB, '        if new is None:\n            return Text(f"{head} {_REFUSED_LINE}", style=_REFUSED_STYLE)',
     '        if new is None:\n            return Text(f"{head} unchanged", style=tone)'),
    ("R-PE-BENCH.16.10", PFB, "    if index in values.missing or not 0 <= index < len(values.numbers):\n"
     '        return Text(f"{head} n/a — no current value", style=tone)',
     "    if index in values.missing or not 0 <= index < len(values.numbers):\n"
     '        return Text(f"{head} n/a — current is NaN", style=tone)'),
    ("R-PE-BENCH.16.6", PFB, '    value = "n/a" if best is None else _cell_number(best)',
     '    value = "0" if best is None else _cell_number(best)'),
    ("R-PE-BENCH.16.7", PFB, "        if isinstance(state.preview, Refusal):\n            return Text(_REFUSED_LINE, style=_REFUSED_STYLE)",
     "        if False:\n            return Text(_REFUSED_LINE, style=_REFUSED_STYLE)"),
    ("R-PE-BENCH.16.8", PFB, "    if not isinstance(state, BenchState) or state.values is None:\n        return []",
     "    if not isinstance(state, BenchState):\n        return []"),
    ("R-PE-BENCH.16.4", PFB, "        count, best = _staged_changes(state.values, state.staged)",
     "        count, best = len(state.values.numbers), _staged_changes(state.values, state.staged)[1]"),
    ("R-PE-BENCH.16.5", PFB, '        word, style = "pending", _PENDING_STYLE', '        word, style = "staged", _STAGED_STYLE'),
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
