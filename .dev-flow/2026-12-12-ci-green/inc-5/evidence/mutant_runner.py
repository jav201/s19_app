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

inc-5 adaptation (the only one): the controls are spread over slow timing arms, so each anchor carries its OWN test argv as a 5th
element instead of one TEST_ARGV. Every distinct argv runs once on the unmutated copy before any mutant (all must exit 0).
"""
import os
import pwd
import shlex
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "."
H = "/tmp/claude-1000/s/539991627187/scratchpad/inc5mut_home/h"
_ENV = (f"env -u NO_COLOR -u S19_TEST_SHARD PYTHONDONTWRITEBYTECODE=1 HOME={H} XDG_STATE_HOME={H}/st XDG_CONFIG_HOME={H}/cf "
        f"XDG_DATA_HOME={H}/dt XDG_CACHE_HOME={H}/ca DISPLAY= WAYLAND_DISPLAY= ")
# The records and archive scans read `git ls-files`, and the scratch copy has no .git: those commands make the copy a fresh git
# repository with its records folder tracked before pytest runs (inc-4's wrapper; bash is invoked as a program).
_GIT = "git init -q && git add -A .dev-flow 2>/dev/null && "


def _cmd(*nodes, git=False, workers=None, extra=()):
    """-> the argv of one targeted pytest run. --tb=no keeps captured logs (which carry temp paths) out of the output; the detail
    line names every failed node id (E5 F-6) and the pipeline exits with pytest's own status."""
    py = f"{_ENV}{shlex.quote(sys.executable)} -m pytest -q -p no:cacheprovider --tb=no -rfE"
    if workers:
        py += f" -n {workers}"
    py += "".join(f" {shlex.quote(a)}" for a in (*extra, *nodes))
    return ["bash", "-c", f"{_GIT if git else ''}{py} 2>&1 | grep -E '^(FAILED|ERROR) |^[0-9]+ (passed|failed|errors?|skipped|deselected)' "
            "| sed 's/ - .*//' | paste -sd ' '; exit ${PIPESTATUS[0]}"]


TIMEOUT = 900

# -- G1: CI workflows, privacy scans, flow report ------------------------------------------------------------------------------
_HYG = "tests/test_suite_hygiene.py"
_DOC = "tests/test_b101_doc_hygiene.py"
_FRS = "tests/test_flow_report_service.py"
_TUI_CI = ".github/workflows/tui-ci.yml"
_CLIP_WF = ".github/workflows/clipboard-windows.yml"
_PUSH_SERIAL = ("if: github.event_name == 'push' && !cancelled() && steps.install.outcome == 'success' "
                "&& steps.compile.outcome == 'success'")
T_012 = _cmd(f"{_HYG}::test_r_tst_012_serial_lane_runs_after_a_red_lane", f"{_HYG}::test_r_tst_012_2_serial_lane_runs_after_a_red_lane_1")
T_214 = _cmd(f"{_HYG}::test_r_tst_214_a_failed_compile_starts_no_test_lane",
             f"{_HYG}::test_r_tst_214_lane_reader_names_a_serial_lane_after_a_failed_compile")
T_212 = _cmd("tests/test_ci_green_shard.py::test_valid_setting_prints_the_shard_header_first")
T_215 = _cmd(f"{_HYG}::test_r_tst_215_216_clipboard_workflow_limits")
T_P36 = _cmd(f"{_HYG}::test_r_tst_070_3_redaction_gate_names_each_leak_form", git=True)
T_218 = _cmd(f"{_HYG}::test_r_tst_218_redaction_gate_verdict_is_the_same_on_any_machine", git=True, workers=4)
T_DA4 = _cmd(f"{_DOC}::test_r_doc_archive_4_3_scan_reports_a_listed_account", git=True)
T_219 = _cmd(f"{_DOC}::test_r_tst_219_archive_scan_verdict_is_the_same_on_any_machine", git=True)
T_16B = _cmd(f"{_FRS}::test_tc016b_exception_diagnostics_do_not_leak_absolute_paths")
T_220 = _cmd("tests/test_b103_clipboard_core.py::test_r_tst_220_headless_files_give_one_verdict_with_display_variables_set")
_SESSIONSTART = '''def pytest_sessionstart(session: pytest.Session) -> None:
    """Name the shard this session runs, before the first result (R-TST.212).

    Writes through the terminal reporter, which ``-q`` does not silence (pytest
    prints no report header at ``-q``). Nothing is written when unsharded, in a
    session rooted elsewhere, or without a terminal reporter.
    """
    config = session.config
    shard = config.stash.get(_SHARD_KEY, None)
    if shard is None or not config.stash.get(_OWN_SESSION_KEY, False):
        return
    reporter = config.pluginmanager.getplugin("terminalreporter")
    if reporter is None:
        return
    reporter.write_line(f"{SHARD_ENV}: {shard[0]}/{shard[1]}")
'''
_REPORT_HEADER = '''def pytest_report_header(config: pytest.Config) -> Optional[str]:
    """Name the shard this session runs (R-TST.212); ``None`` when unsharded."""
    shard = config.stash.get(_SHARD_KEY, None)
    if shard is None or not config.stash.get(_OWN_SESSION_KEY, False):
        return None
    return f"{SHARD_ENV}: {shard[0]}/{shard[1]}"
'''
_HOME_WORD_SCAN = ('rf"(?<![A-Za-z0-9]){re.escape(Path.home().name)}(?![A-Za-z0-9])"')

# -- G2: Staging Sheet busy cue (all serial_timing: no -n) ----------------------------------------------------------------------
_SHEET = "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py"
_AT = "tests/test_b103_inc9b_at.py"
_W = "tests/test_b103_inc9b_w.py"
T_94 = _cmd(f"{_AT}::test_r_pe_bench_94_1_large_selected_shows_the_busy_border_and_title_within_half_a_second")
T_96 = _cmd(f"{_W}::test_r_pe_bench_96_2_the_pill_is_bold_dark_on_amber_and_the_title_keeps_its_colour")
T_97 = _cmd(f"{_AT}::test_r_pe_bench_97_1_every_tick_of_larges_real_decode_paints_a_different_title",
            f"{_AT}::test_r_pe_bench_97_3_the_gaps_between_changed_titles_stay_within_the_bounds")
T_98 = _cmd(f"{_AT}::test_r_pe_bench_98_1_the_cue_keeps_ticking_through_the_write_and_refresh_of_a_large_record")
T_100 = _cmd(f"{_AT}::test_r_pe_bench_100_3_a_written_record_returns_the_window_to_its_idle_look_within_0_3_s_of_the_last_step")
T_101 = _cmd(f"{_AT}::test_r_pe_bench_101_2_a_record_refused_by_its_encode_returns_the_window_to_its_idle_look_within_0_3_s",
             f"{_AT}::test_r_pe_bench_101_5_a_record_made_stale_by_an_undo_returns_the_window_to_its_idle_look_within_0_3_s")
_IDLE_LOOK = "    def _busy_idle_look(self, win) -> None:\n        if self._busy_idle_title is None:"
_IDLE_TITLE = "        if self._busy_idle_title is None:\n            self._busy_idle_title = win.border_title or \"\"\n"

# -- G3: A2L attach and cache (all serial_timing: no -n) ------------------------------------------------------------------------
_ALP = "tests/test_alp_inc2_a2l_attach.py"
_P51 = "tests/test_p279_i3_cache_load.py::test_r_a2l_cache_051_ui_ticks_stay_within_100ms_during_cache_work"
T_033 = _cmd(*(f"{_ALP}::test_r033_key_latency[{arm}]" for arm in ("copy", "parse", "enrichment", "context")))
T_217 = _cmd(f"{_ALP}::test_r_tst_217_a_failing_parse_arm_releases_its_held_worker")
T_051 = _cmd(*(f"{_P51}[{arm}]" for arm in ("software_a-attach-cold", "software_a-image-cold", "d171-attach-cold")), extra=("-s",))
_NAV_END = '        elif event.input.id == "a2l_tag_find_input":\n            self._a2l_tag_find_last_index = -1\n'
_CACHE_END = ('    except OSError as exc:\n        return CacheOff("cache folder is a link" if exc.errno in (errno.ELOOP, errno.ENOTDIR) '
              'else "no cache folder")\n')
_UI_SLEEP = '''
def _mut_ui_sleep(seconds):
    from textual.worker import get_current_worker
    try:
        node = get_current_worker().node
    except Exception:
        time.sleep(seconds)
        return
    node.call_from_thread(lambda: time.sleep(seconds))
'''

# -- G4: palette, help, picker (no timing marker) -------------------------------------------------------------------------------
T_PAL = _cmd("tests/test_tui_commandbar.py::test_tc007_palette_lists_every_bindings_action",
             "tests/test_tui_commandbar.py::test_at_b78_03_the_palette_action_set_matches_the_frozen_artifact",
             "tests/test_u1_inc3_palette_nav.py::test_r_u1_14_deduped_palette_labels_and_compare_hub_entries")
T_WH = _cmd("tests/test_b101_help_legend_docs.py::test_r_whelp_12_2_named_controls_exist")
T_PICK = _cmd("tests/test_b103_picker_editor.py::test_r011_patch_pick_controls_and_id_isolation[R-PICKER-CORRECT.011/1]",
              "tests/test_b102_patch_picker.py::test_tc_b102_pe_02_id_isolation_and_highlight_mode")

ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement, test argv)
    # G1
    ("R-TST.12", _TUI_CI, _PUSH_SERIAL, _PUSH_SERIAL.replace("!cancelled() && ", ""), T_012),
    ("R-TST.214", _TUI_CI, _PUSH_SERIAL, _PUSH_SERIAL.replace(" && steps.compile.outcome == 'success'", ""), T_214),
    ("R-TST.212", "tests/conftest.py", _SESSIONSTART, _REPORT_HEADER, T_212),
    ("R-TST.215", _CLIP_WF, "        timeout-minutes: 65\n", "        timeout-minutes: 45\n", T_215),
    ("R-TST.216", _CLIP_WF, "    timeout-minutes: 80\n", "    timeout-minutes: 60\n", T_215),
    ("R-PASTE.36", _HYG, "        for where in find_forbidden_tokens(rel, text_bytes(data), identity_digests):\n",
     "        for where in []:  # MUTANT: the digest-listed accounts removed from the gate\n", T_P36),
    ("R-TST.218", _HYG, "        if b\"\\x00\" in data:\n            continue\n        try:\n            text = data.decode(\"utf-8\")",
     f"        for _m in re.finditer({_HOME_WORD_SCAN}, data.decode(\"utf-8\", \"replace\"), re.I):  # MUTANT\n"
     "            hits.append(f\"{rel}: local account or host name: {_m.group(0)}\")\n"
     "        if b\"\\x00\" in data:\n            continue\n        try:\n            text = data.decode(\"utf-8\")", T_218),
    ("R-DOC-ARCHIVE.4", _DOC, "    for where in find_forbidden_tokens(\"\", text.encode(\"utf-8\"), identity_digests):\n",
     "    for where in []:  # MUTANT: the digest-listed accounts removed from the archive scan\n", T_DA4),
    ("R-TST.219", _DOC, "    for where in find_forbidden_tokens(\"\", text.encode(\"utf-8\"), identity_digests):\n",
     f"    for _m in re.finditer({_HOME_WORD_SCAN}, text, re.I):  # MUTANT\n"
     "        hits.append(f\"local account or host name: {_m.group(0)}\")\n"
     "    for where in find_forbidden_tokens(\"\", text.encode(\"utf-8\"), identity_digests):\n", T_219),
    ("R-FLOW-RPT.7", "s19_app/tui/services/flow_report_service.py",
     '    """\n    def _basename(match: "re.Match[str]") -> str:',
     '    """\n    return str(message)  # MUTANT: redaction returns each message unchanged\n    def _basename(match: "re.Match[str]") -> str:',
     T_16B),
    ("R-TST.221", _FRS, "    assert _PLANTED_ACCOUNT not in report\n",
     "    assert _PLANTED_ACCOUNT not in report\n"
     "    assert __import__('os').path.basename(__import__('os').path.expanduser('~')) not in report  # MUTANT\n", T_16B),
    ("R-TST.220", "tests/test_b103_copy_views.py",
     "        # CI-green inc-5 (R-TST.220): the same verdict on a desktop as on a\n"
     "        # headless runner; the ledger below still stands in for every OS write.\n"
     "        monkeypatch.delenv(\"DISPLAY\", raising=False)\n"
     "        monkeypatch.delenv(\"WAYLAND_DISPLAY\", raising=False)\n", "", T_220),
    # G2
    ("R-PE-BENCH.94", _SHEET, "        if job is None or pending < BUSY_GRACE_S:\n",
     "        if True:  # MUTANT M2 (was: job is None or pending < BUSY_GRACE_S)\n", T_94),
    ("R-PE-BENCH.96", "s19_app/tui/definition_bench_view.py", '    title = Text(idle + "  ")\n',
     '    title = Text(idle + "  ", style="#969aad")  # MUTANT M5\n', T_96),
    ("R-PE-BENCH.97", _SHEET, _IDLE_TITLE, "        if self._busy_idle_title is not None:\n            return  # MUTANT M3\n" + _IDLE_TITLE,
     T_97),
    ("R-PE-BENCH.98", _SHEET, '        """The record of ``name`` is staged: drop its edit when it still matches."""\n',
     '        """The record of ``name`` is staged: drop its edit when it still matches."""\n'
     "        if self._busy_timer is not None:\n            self._busy_timer.pause()  # MUTANT M4\n", T_98),
    ("R-PE-BENCH.100", _SHEET, _IDLE_LOOK,
     "    def _busy_idle_look(self, win) -> None:\n        return  # MUTANT M1\n        if self._busy_idle_title is None:", T_100),
    # M1r in one file: on a record that wrote nothing the sheet's idle look becomes a no-op, so the cue is kept after a refusal
    # (the tester's M1r also set its flag in the sheet's stale-record branch, a second file; that hunk has no one-file form here).
    ("R-PE-BENCH.101", "s19_app/tui/app/patch.py", "            if not wrote:\n                sheet.record_done(event.name)\n",
     "            if not wrote:\n                sheet._busy_idle_look = lambda win: None  # MUTANT M1r\n"
     "                sheet.record_done(event.name)\n", T_101),
    # G3
    ("R-A2L-REFRESH.033", "s19_app/tui/app/navigation.py", _NAV_END, _NAV_END + '''
# MUTANT M033_KEYSTALL: every key stalls the UI thread 1.5 s while an A2L attach is in flight.
import time as _mut_time
_mut_real_on_key = NavigationMixin.on_key
def _mut_on_key(self, event):
    if "a2l_load" in getattr(getattr(self, "_busy", None), "runs", ()):
        _mut_time.sleep(1.5)
    return _mut_real_on_key(self, event)
NavigationMixin.on_key = _mut_on_key
''', T_033),
    ("R-TST.217", _ALP, "    for hold in holds:\n        hold.release.set()\n    for gate in gates:\n        gate.set()",
     "    return  # MUTANT M217_SUCCESS_ONLY: only the success path's own release remains", T_217),
    ("R-A2L-CACHE.051", "s19_app/tui/a2l_cache.py", _CACHE_END,
     _CACHE_END + "\n# MUTANT M051_STORE: each cache store sleeps 150 ms on the UI thread.\n" + _UI_SLEEP + '''
_mut_real_store_entry = store_entry
def store_entry(*a, **k):
    _mut_ui_sleep(0.15)
    return _mut_real_store_entry(*a, **k)
''', T_051),
    # G4
    ("R-CHIP-001.20", "s19_app/tui/app/core.py", '        ("Open project folder", "open_project_folder"),\n', "", T_PAL),
    ("R-WHELP.12", "s19_app/tui/app/navigation.py", '        "crc_designer": "templates",\n', "", T_WH),
    ("R-PICKER-CORRECT.011", "s19_app/tui/a2l_parameter_picker.py",
     "        if name in self._picked_params:\n            self._picked_params.remove(name)\n        else:\n"
     "            self._picked_params.append(name)\n", "        self._picked_params.append(name)\n", T_PICK),
]


def _redact(line):
    """-> line with the login account and the home folder of the running machine replaced (both read at run time)."""
    for word, token in ((os.path.expanduser("~"), "<home>"), (pwd.getpwuid(os.getuid()).pw_name, "<user>")):
        line = line.replace(word, token)
    return line


def validate(root):
    """-> the anchors that are not exactly once in their file."""
    bad = []
    for name, rel, old, _, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once")
    return bad


def scratch_run(root, argv, edit=None):
    """-> (exit code, last output line) of the test command in a scratch copy of root, after edit(work) if given; TimeoutExpired and
    OSError pass through."""
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(root, work, ignore=shutil.ignore_patterns(".git", "__pycache__"))
        if edit:
            edit(work)
        run = subprocess.run(argv, cwd=work, capture_output=True, text=True, encoding="utf-8", errors="replace",
                             stdin=subprocess.DEVNULL, timeout=TIMEOUT)
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, _redact(last[0])


def baseline(root):
    """-> the reason a test command is not green on the unmutated copy, or ''. Each distinct argv runs once."""
    seen = []
    for name, _, _, _, argv in ANCHORS:
        if argv in seen:
            continue
        seen.append(argv)
        try:
            code, last = scratch_run(root, argv)
        except subprocess.TimeoutExpired:
            return f"{name}: no verdict within {TIMEOUT} s"
        except OSError as e:
            return f"{name}: the test command cannot start: {e.strerror}"
        if code:
            return f"{name}: exit {code}: {last}"
        print(f"baseline {name}: {last}", file=sys.stderr, flush=True)
    return ""


def run_one(root, anchor):
    """-> (verdict, detail) of one mutant, run in a scratch copy of root."""
    name, rel, old, new, argv = anchor

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, argv, mutate)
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
        print(f"{anchor[0]}: {verdict} | {detail}", file=sys.stderr, flush=True)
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
    for sub in ("", "st", "cf", "dt", "ca"):
        os.makedirs(os.path.join(H, sub), exist_ok=True)
    why = baseline(os.getcwd())
    if why:
        print(f"the tests do not pass on the unmutated copy: fix the test command ({why})", file=sys.stderr)
        return 2
    return write(args[0], os.getcwd(), rerun)


if __name__ == "__main__":
    sys.exit(main())
