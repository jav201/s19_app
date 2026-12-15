"""inc-5 suite: the changed nodes in the CI's two lanes, then one line `TESTS <n>`.

Lane 2 runs the `serial_timing` nodes that are not `slow` one at a time, on the quiet host, then lane 1
runs the nodes that are not `serial_timing` in parallel. The `slow` timing arms (R-PE-BENCH.94/97/98,
the case06 arms) exceed the stage's time limit; their runs are the group transcripts cited in
04-validation.md. Exit 0 only when both lanes pass; n = the tests that passed.
"""
from __future__ import annotations

import re
import subprocess
import sys

LANE_1 = [
    # G1
    "tests/test_suite_hygiene.py",
    "tests/test_ci_green_shard.py",
    "tests/test_b103_clipboard_core.py::test_r_tst_220_headless_files_give_one_verdict_with_display_variables_set",
    "tests/test_b103_clipboard_core.py::test_r_paste_36_1_redaction_gate_scans_batch_103_and_names_planted_leaks",
    "tests/test_b103_clipboard_core.py::test_r_paste_20_1_windows_workflow_runs_os_clipboard_tests",
    "tests/test_b103_copy_views.py",
    "tests/test_b101_doc_hygiene.py::test_r_doc_archive_4_1_archive_holds_no_local_identity",
    "tests/test_b101_doc_hygiene.py::test_r_doc_archive_4_2_scan_reports_a_local_path",
    "tests/test_b101_doc_hygiene.py::test_r_doc_archive_4_3_scan_reports_a_listed_account",
    "tests/test_b101_doc_hygiene.py::test_r_tst_219_archive_scan_verdict_is_the_same_on_any_machine",
    "tests/test_flow_report_service.py::test_tc016b_exception_diagnostics_do_not_leak_absolute_paths",
    # G4
    "tests/test_tui_commandbar.py::test_tc007_palette_lists_every_bindings_action",
    "tests/test_tui_commandbar.py::test_at_b78_03_the_palette_action_set_matches_the_frozen_artifact",
    "tests/test_u1_inc3_palette_nav.py::test_r_u1_14_deduped_palette_labels_and_compare_hub_entries",
    "tests/test_b101_help_legend_docs.py::test_r_whelp_12_2_named_controls_exist",
    "tests/test_b102_patch_picker.py::test_tc_b102_pe_02_id_isolation_and_highlight_mode",
    "tests/test_b103_picker_editor.py::test_r011_patch_pick_controls_and_id_isolation",
]

LANE_2 = [
    # G1 timing arms of its files
    "tests/test_suite_hygiene.py",
    "tests/test_ci_green_shard.py",
    "tests/test_b103_copy_views.py",
    # G2
    "tests/test_b103_inc9b_at.py",
    "tests/test_b103_inc9b_w.py",
    # G3
    "tests/test_alp_inc2_a2l_attach.py::test_r033_key_latency",
    "tests/test_alp_inc2_a2l_attach.py::test_r033_key_pair_moves_the_focus_and_a_one_widget_chain_fails_at_once",
    "tests/test_alp_inc2_a2l_attach.py::test_r_tst_217_a_failing_parse_arm_releases_its_held_worker",
    "tests/test_alp_inc2_a2l_attach.py::test_r034_progress_throughout",
    "tests/test_p279_i3_cache_load.py::test_r_a2l_cache_051_ui_ticks_stay_within_100ms_during_cache_work",
]

BASE = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-rf"]


def lane(extra: list[str], nodes: list[str]) -> tuple[int, int]:
    """Run one lane; -> (exit code, tests passed), echoing its output."""
    proc = subprocess.run(BASE + extra + nodes, capture_output=True, text=True, check=False)
    sys.stdout.write(proc.stdout[-4000:])
    sys.stdout.flush()
    tail = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    passed = re.search(r"(\d+) passed", tail[-1]) if tail else None
    return proc.returncode, int(passed.group(1)) if passed else 0


def main() -> int:
    """Both lanes, then `TESTS <n>` when both pass."""
    # Lane 2 first: a timing arm started right after lane 1 at -n 8 measures that load (about 5), not the
    # product (R-PE-BENCH.102/2: 0.109 s on a quiet host, over 0.3 s straight after lane 1; evidence/r102-2-ab.txt
    # shows the base and the inc-5 helpers alike). Lane 1 has no timing bound, so its place does not matter.
    code_2, n_2 = lane(["-m", "serial_timing and not slow"], LANE_2)
    code_1, n_1 = lane(["-n", "8", "-m", "not serial_timing"], LANE_1)
    if code_1 or code_2:
        print(f"lane 1 exit {code_1}, lane 2 exit {code_2}")
        return 1
    print(f"TESTS {n_1 + n_2}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
