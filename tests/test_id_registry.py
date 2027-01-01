"""
AT/TC id registry guard — ``AT-TC-REGISTRY.jsonl`` vs the repository.

The registry is the single authority for AT/TC id allocation
(`.dev-flow/AT-TC-REGISTRY-SPEC.md`). A document that claims that authority and
is not enforced is worse than no document: it drifts silently while everyone
believes it. This module is the enforcement — six rules, G1..G3 and G5..G7, each
of which fails **loud** and **names every offender with its locus** rather than
asserting a count (spec §5.4). G4 (citation -> liveness) was retired in batch-101
Inc 1: the strict-EARS ``REQUIREMENTS.md`` holds no verifier column for it to read.

Rules, and the failure each one closes::

    G1  node -> registry      an id on a test node that nobody registered
    G2  registry -> node      a LIVE entry naming a node that does not exist
    G3  citation -> registry  an id in circulation the registry never saw
    G5  grammar               a NEW legacy-shaped token
    G6  uniqueness            AT-065b and AT-65b both allocated
    G7  monotonicity          an id minted above the high-water mark

G1+G2 alone are what the backlog item asked for, and they are **not enough**:
the six phantoms the item presents as its own headline evidence are
``REQUIREMENTS.md`` <-> ``tests/`` divergences, and a registry<->``tests/``
guard never looks at ``REQUIREMENTS.md``. G3 reads ``REQUIREMENTS.md`` for ids
in circulation (spec §5.2); the phantom check G4 gave is now
``tests/test_requirements_canon.py`` R-DOC-CANON.10 (every test named in the
review files exists).

Every rule is a plain function returning a list of problem strings, so the same
code path is used twice: the ``TC-6xx`` tests assert it is empty on the real
tree, and ``AT-281`` feeds each rule a deliberately broken input and asserts it
is **not** empty. A guard that has never been observed to fail is
indistinguishable from one that cannot fail.

This module carries **no** ``slow`` marker: it must run in the PR lane, because
PRs are where ids get minted (spec §7.4).
"""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Dict, List, Optional, Sequence, Set, Tuple

import pytest

from tools.id_registry import (
    CONFORMING_BODY_RE,
    Registry,
    RegistryEntry,
    defined_names,
    derive_named_nodes,
    iter_tokens,
    load_registry,
    normalize,
    read_text,
    registry_path,
    repo_root,
    requirements_path,
    scanned_test_files,
)

# ---------------------------------------------------------------------------
# §7.3 — the CI budget as an executable threshold.
#
# A wall-clock assertion would be flaky and would fail on unrelated PRs. This
# bounds the thing that actually drives cost: how many files the guard opens.
# Pointing the guard at `.dev-flow/` (865 files) or adding a directory moves
# this number immediately, so the threshold can genuinely go red.
# ---------------------------------------------------------------------------
# batch-92 merge (2026-10-12): 160 -> 163, measured. batch-91's carry commit added
# ``tests/test_docs_canon.py`` (160); batch-92 adds ``tests/test_render_hexview.py``,
# ``tests/test_render_format.py``, ``tests/test_import_census.py`` (163, re-count
# verified by this guard). MEASURED, not incremented.
# batch-93 inc-003 (2026-10-13): 164 -> 166, measured — the bound had drifted to
# 164 before this increment (one module added without a bump); this increment
# adds ``tests/test_legend_map_sheet.py`` + ``tests/test_command_bar_interlock.py``.
# batch-95 inc-001 (2026-10-13): 166 -> 167, measured — the engine increment adds
# ``tests/test_segment_ops.py`` (the HLR-137 slice/join engine TCs); the A2L
# extractor TCs (TC-682) extend the existing ``tests/test_a2l_enriched.py``.
# batch-95 inc-002 (2026-10-13): 167 -> 168, measured — the change-1 increment
# adds ``tests/test_project_gather.py`` (the HLR-138 save-gather + scoped-homes
# TCs, TC-699..702).
# batch-95 inc-003a (2026-10-13): 168 -> 169, measured — the change-5 BACKEND
# increment adds ``tests/test_changes_symbol_entries.py`` (the HLR-141/142
# symbol-wire + picker-backend + flow-a2l-ref TCs, TC-712..715 + TC-718).
# batch-95 inc-003b (2026-10-13): 169 -> 170, measured — the change-2
# increment adds ``tests/test_open_folder_chips.py`` (the HLR-139 open-folder
# chip + cross-platform seam TCs, TC-703..705).
# batch-95 inc-003c (2026-10-13): 170 -> 171, measured — the change-3
# increment adds ``tests/test_window_usage_help.py`` (the HLR-140 per-window
# usage-help modal + section-census TCs, TC-706..707).
# batch-95 inc-004b (2026-10-13): 171 -> 172, measured — the change-4
# increment adds ``tests/test_segment_split_window.py`` (the HLR-135
# Split/Join/Export window TCs); inc-004b itself extends the existing
# ``tests/test_changes_symbol_entries.py`` (no new module).
# batch-94 Inc-001 (2026-10-13): 172 -> 175, measured — the editors increment
# adds ``tests/test_tui_check_editor.py``, ``tests/test_tui_patch_editor_b94.py``
# and ``tests/test_tui_check_chain_b94.py``; the RC-1 mid-batch rebase unions
# both lanes' additions (172 + 3 batch-94 = 175 at Inc-001).
# batch-94 Inc-002 (2026-10-14): 175 -> 177, measured — the flow-builder
# increment adds ``tests/test_tui_flow_builder_b94.py`` (AT-B94-15..18,
# TC-B94-20) and ``tests/test_flow_a2b_b94.py`` (TC-B94-04, 21..25).
# batch-94 Inc-003 (2026-10-14): 177 -> 179, measured — the flow-execution
# increment adds ``tests/test_tui_flow_execution_b94.py`` (AT-B94-02, 19..24,
# TC-B94-08, 26, 27, 29) and ``tests/test_flow_chainset_b94.py`` (TC-B94-05,
# 28, 30, 31).
# batch-94 Inc-004 (2026-10-14): 179 -> 180, measured — the issues-triage
# increment adds ``tests/test_tui_issues_triage_b94.py`` (AT-B94-14,
# TC-B94-18, 19).
# batch-96 pdf-bugs (2026-10-18): 180 -> 184, measured — the operator's
# 2026-10-18 scan ships four modules: ``tests/test_copy_into_workarea_content_dedup.py``
# (B8 content dedup, TC-1800), ``tests/test_diff_same_path_guard.py`` (B7 the
# same-file compare guard, TC-1801), ``tests/test_changes_file_notation_help.py``
# (the changes-file notation help section, TC-1802) and
# ``tests/test_a2l_record_layout_address.py`` (B6 the extended-kind header
# salvage, TC-1803).
# batch-96 features (2026-10-18): 184 -> 189, measured — five modules:
# ``tests/test_flow_external_step_b96.py`` (the external-step block port,
# TC-1804), ``tests/test_a2l_record_layout_walker.py`` (the per-component
# RECORD_LAYOUT walker, TC-1810/1811), ``tests/test_clipboard_tk_singleton.py``
# (the Tk root singleton, TC-1815), ``tests/test_a2l_curve_description.py``
# (the curve description, TC-1820..1822) and ``tests/test_flow_funnel_b96.py``
# (the funnel + block copy/paste, TC-1816..1819).
# batch-97 Inc-1 (2026-10-20): 189 -> 192, measured with ``scanned_test_files()``
# (and an independent ``ls tests/*.py tests/**/*.py | wc -l`` agreeing at 192) —
# the chips increment adds ``tests/test_b97_chips_help.py`` (TC-B97-27..30, 57,
# 65) and the two batch helpers ``tests/b97_fixtures.py`` and
# ``tests/b97_probes.py``, which the ``tests/**/*.py`` glob scans too.
# batch-97 Inc-2 (2026-10-20): 192 -> 194, measured with ``scanned_test_files()``
# (and ``ls tests/*.py tests/**/*.py | sort -u | wc -l`` agreeing at 194) — the
# flow foundations add ``tests/test_b97_flow_builder.py`` (TC-B97-62, TC-B97-18
# token arm) and ``tests/test_b97_flow_execution.py`` (TC-B97-25 service arm).
# batch-97 Inc-3 (2026-10-20): 194 -> 196, measured with ``scanned_test_files()``
# (and ``ls tests/*.py tests/**/*.py | sort -u | wc -l`` agreeing at 196) — the
# Check Editor increment adds ``tests/test_b97_check_editor.py`` (TC-B97-08..12,
# 43..46, 61; AT-B97-04/05/18/21) and ``tests/test_b97_width.py`` (TC-B97-34..38,
# 59, Check arms).
# batch-97 Inc-7 (2026-10-23): 198 -> 199, measured (the guard's own count): the
# out-of-band Inc-9 added ``tests/test_b97_load_project_dialog.py`` (LLR-151.1)
# without the bump; Inc-7's gate run caught it. Inc-7 adds no module.
# batch-99 (2026-10-25): 199 -> 206, measured (the guard's own count) on main after
# Inc-1, 2, 10 and 11 landed without the bump (the corpus, reader and test modules
# those increments added; the guard counts them, the list is not restated here).
# Each later batch-99 increment bumps it for its own module (BRIEF-COMMON rule).
# batch-99 Inc-9: 206 -> 207 (tests/test_b99_truncation.py).
# batch-99 Inc-4: 207 -> 208 (tests/test_b99_editor_image.py).
# batch-99 Inc-3a: 208 -> 209 (tests/test_b99_staging.py).
# batch-99 Inc-8: 209 -> 210 (tests/test_b99_patch_truth.py).
# batch-99 Inc-7: 210 -> 211 (tests/test_b99_load_project.py).
# batch-99 Inc-6: 211 -> 212 (tests/test_b99_export.py).
# batch-99 Inc-5: 212 -> 213 (tests/test_b99_crc_region.py).
# batch-100 Inc-1: 213 -> 215 (tests/test_b100_reuse.py, tests/support/b100_links.py).
# batch-100 Inc-2: 215 -> 216 (tests/test_b100_save_guards.py).
# batch-100 Inc-3: 216 -> 217 (tests/test_b100_session_reset.py).
# batch-100 Inc-4: 217 -> 218 (tests/test_b100_focus.py).
# batch-100 Inc-5: 218 -> 219 (tests/test_b100_save_image.py).
# batch-100 Inc-6: 219 -> 222 (tests/test_b100_active_variant.py, tests/test_b100_announce.py,
# tests/support/b100_projects.py).
# batch-100 Inc-7: 222 -> 224 (tests/test_b100_project_check.py, tests/support/b100_manifests.py).
# batch-100 Inc-8a: 224 -> 225 (tests/test_b100_document.py).
# batch-100 Inc 11: 231 -> 233 (tests/test_b100_save_dialog.py, tests/support/b100_save_dialog.py).
# batch-100 Inc 12a: 233 -> 234 (tests/test_b100_busy.py).
# batch-100 Inc 12b: 234 -> 237 (tests/test_b100_workers.py, tests/test_b100_a2l_progress.py,
# tests/support/b100_workers.py).
# batch-101 Inc 1: 237 -> 239, measured (the guard's own count). The base e273181
# already scanned 238 (tests/test_synth_release_case.py was added without the bump);
# this increment adds tests/test_requirements_canon.py.
# batch-102: 239 -> 246 (seven tests/test_b102_*.py modules); batch-101 Inc 2:
# 246 -> 248, measured (tests/support/suite_census.py, tests/test_suite_hygiene.py).
# batch-101 Inc 8 (merged after Inc 2): 248 -> 250, measured
# (tests/test_b101_crc_model_and_reasons.py, tests/test_b101_flow_ext_copy.py).
# batch-101 Inc 14 (merged after Inc 11): 253 -> 255, measured
# (tests/test_b101_help_legend_docs.py, tests/support/help_copy_i14.py).
# batch-101 Inc 13 (merged after Inc 14): 255 -> 261, measured (3 test files,
# 3 support modules: tests/test_b101_designer_recompute.py, test_b101_split_join_band.py,
# test_b101_inc13_perf.py, tests/support/b101_designer.py, b101_demo_image.py, b101_inc13_reference.py).
# batch-101 Inc 4 (merged after Inc 13): 261 -> 262, measured (tests/test_b101_symbol_reads.py).
# batch-101 Inc 16 (on main after Inc 4): 262 -> 263, measured (tests/test_b101_doc_hygiene.py).
# batch-101 Inc 5: 263 -> 265 at its merge (tests/test_b101_designer_writes.py,
# tests/test_b101_check_spec_keep.py); re-measured by the merge verification.
# batch-101 Inc 6: 265 -> 267, measured at E4 integration (tests/test_b101_patch_lifecycle.py,
# tests/test_b101_document_homes.py).
# batch-101 Inc 9: 267 -> 269, measured at E4 integration (tests/test_b101_flow_saves.py,
# tests/test_b101_flow_names_ui.py).
# batch-101 Inc 12b: 269 -> 270, measured at E4 integration (tests/test_b101_flow_shown_widgets.py).
# batch-101 Inc 10a: 270 -> 272, measured at E4 (round-2 run int-21 on 09b4808 + Inc 10a)
# (tests/test_b101_hex_jump.py, tests/test_b101_unload_focus.py).
# batch-101 Inc 10b: 272 -> 273, measured at E4 integration (tests/test_b101_inplace_views.py).
# batch-101 Inc 12: 273 -> 275 at the merge (measured 272 -> 274 at E4 integration on 6f1743c + Inc 12)
# (tests/test_b101_reach_and_reports_escape.py, tests/test_b101_shown_widgets.py).
# batch-103 Inc 4 E4: 275 -> 277 (tests/test_b103_label_match.py,
# tests/test_b103_label_match_perf.py); re-measured at integration.
# batch-103 Inc 1a E4: +3 net (retire tests/test_clipboard_tk_singleton.py; add
# tests/test_b103_clipboard_core.py, _windows.py, _matrix.py and tests/support/b103_clipboard.py); 277 -> 280.
# batch-103 Inc 2a: +3 (tests/test_b103_a2l_definition.py, tests/test_b103_a2l_definition_perf.py,
# tests/test_b103_synth_definitions.py; no support module); 280 -> 283.
# batch-103 Inc 11 E4 (tester): +3 (tests/test_b103_a2l_reader.py,
# tests/test_b103_a2l_reader_perf.py, tests/support/b103_a2l_ref.py); 283 -> 286.
# batch-103 Inc 11 E5 (tester): +1 (tests/test_b103_a2l_reader_e5.py); 286 -> 287.
# batch-103 Inc 11 E5 coverage: +1 (tests/test_b103_a2l_reader_coverage.py); 287 -> 288.
# batch-103 Inc 3a (E4): 288 -> 292, measured — three new test modules
# (test_b103_a2l_definition_arrays{,_decode,_scale}.py) plus the shared builder
# tests/support/b103_a2l_arrays.py.
# batch-103 Inc 3a E4 supplemental coverage: +1
# (tests/test_b103_a2l_definition_arrays_coverage.py); 292 -> 293.
# batch-103 Inc 3a E5 FIX cap coverage: +1
# (tests/test_b103_a2l_definition_arrays_fix_cap.py); 293 -> 294.
# batch-103 Inc 3b E4: 295 -> 296 (tests/test_b103_a2l_definition_arrays_write.py).
# batch-103 Inc 5 E4: 296 -> 297 (tests/test_b103_a2l_refresh.py).
# batch-103 Inc 1b E5: HEAD 305e5892 had 303; +4: tests/test_b103_e5_safety.py,
# tests/test_b103_winci_gate.py, tests/support/b103_winci_gate.py and
# tests/support/b103_artifact_safety.py (the JSON does not count); 303 -> 307.
# batch-modular P1c helper: +2 (tests/support/package_source.py,
# tests/test_package_source_helper.py); 307 -> 309.
# batch-modular E5 F2 seam law: +1 (tests/test_deps_seam_law.py); 309 -> 310.
# Squash onto main: main's tests/test_no_private_tokens.py (efeb69f2) was added
# without a bump; 310 -> 311.
# Merge of b103-inc1b-push into the modular base (b103-base2): +1
# (tests/test_b103_a2l_filter_teardown.py, Inc 1b E5 WinCI round 2); 311 -> 312.
# batch-103 Inc 7 E4: +4 (tests/test_b103_label_list.py, tests/test_b103_a2l_list_view.py,
# tests/test_b103_a2l_list_at.py, tests/support/b103_label_list.py); 312 -> 316.
# batch-103 Inc 7 E4 MU7: +1 (tests/test_b103_inc7_mu_survivors.py); 316 -> 317.
# batch-103 Inc 8 E4 integration: +18 (the 14 tests/test_b103_inc8_*.py modules and
# the four support modules tests/b103_inc8_a_support.py, tests/support/b103_inc8_{p,s1,s2}.py);
# 311 -> 329 on the Inc 8 branch.
# batch-103 Inc 9 E4 group B integration: +6 (tests/test_b103_inc9_b_{model,tools,cells,canvas,detail}.py
# and the support module tests/support/b103_inc9_b.py); 329 -> 335.
# batch-103 Inc 9 E4 widget / A9 / I integration: +7 (tests/test_b103_inc9_{a9,i,w_jobs,w_keys,w_select,w_stage}.py
# and the support module tests/support/b103_inc9_w.py); 335 -> 342.
# batch-103 Inc 9 MW9 mutant run: +1 (tests/test_b103_inc9_w_mutants.py); 342 -> 343.
# batch-103 Inc 9 FX9d O-B: +1 (tests/test_b103_inc9_ob_json_view.py); 343 -> 344.
# batch-103 Inc 8b E4: +5 (tests/test_b103_inc8b_s1.py, _s2.py, _bw.py, _at.py and the support module
# tests/support/b103_inc8b_r.py); 344 -> 349.
# batch-103 Inc 9b E4 correction: +3 (tests/test_b103_inc9b_at.py, _s.py, _w.py); 349 -> 352, measured.
# Final content merge of Inc 7 and Inc 9b: measured 358 (312 + 5 + 41).
# batch-103 Inc 10 E4 integration: +7 (the five tests/test_b103_inc10_{g1_panel,g1_controls,
# g2_arms,g2_write,g3_engine}.py modules, tests/support/b103_inc10.py and
# tests/test_b103_inc10_s0_written_name.py); 329 -> 336 on the Inc 10 branch.
# batch-103 Inc 10 MU10: +1 (tests/test_b103_inc10_mu_survivors.py); 336 -> 337.
# Final content merge with Inc 10: measured 366 (358 + 8).
# batch-2026-11-18-a2l-load-performance: +6 (test_alp_a2l_occupancy*.py x3,
# test_alp_inc2_a2l_attach.py, test_alp_inc3_snapshot_parity.py,
# test_alp_inc3_load_responsiveness.py); 366 -> 372.
# a2l-load-performance E4R FA-TICK2u: +1 (tests/test_alp_s19_read_once.py); 372 -> 373.
# batch-2026-11-20-p279 I1 E4: +3 (tests/test_p279_i1_{definition_context,picker_context,
# load_stage}.py); 374 -> 377.
# batch-2026-11-20-p279 I1f E4: +3 (tests/test_p279_i1f_{nav,bench,gc}.py); 377 -> 380.
# batch-2026-11-20-p279 I3 E4: +2 (tests/test_p279_i3_{parse_cache,cache_load}.py); 380 -> 382.
# batch-2026-12-07-compare-cdfx-reports Inc 1/2a/2b: +3 (tests/test_linux_clipboard.py,
# tests/test_mac_compare_service.py, tests/test_tui_mac_compare.py); 382 -> 385, measured.
# batch-2026-12-07-compare-cdfx-reports Inc 3: +1 (tests/test_a2l_compare_service.py); 385 -> 386, measured.
# batch-2026-12-07-compare-cdfx-reports Inc 4/5: +2 (tests/test_tui_a2l_compare.py,
# tests/test_cdfx_service.py); 386 -> 388, measured.
# batch-2026-12-07-compare-cdfx-reports Inc 6/7a: +2 (tests/test_tui_cdfx_import.py,
# tests/test_report_hub_service.py); 388 -> 390, measured.
# batch-2026-12-07-compare-cdfx-reports Inc 7b: +1 (tests/test_tui_report_hub.py);
# 390 -> 391, measured.
# batch-2026-12-07-compare-cdfx-reports Inc 8: +1 (tests/test_list_record_filter.py);
# 391 -> 392, measured.

# batch-2026-12-08-patch-v2-and-nav-n1 Inc 1: +1 (tests/test_patch_four_base.py);
# 396 -> 397, measured.

# batch-2026-12-08-patch-v2-and-nav-n1 Inc 2: +1 (tests/test_patch_v2_workbench.py);
# 397 -> 398, measured.

# batch-2026-12-08-patch-v2-and-nav-n1 Inc 3: +1 (tests/test_top_menu.py);
# 398 -> 399, measured.

# batch-2026-12-08-patch-v2-and-nav-n1 Inc 4: +1 (tests/test_nav_n1_cutover.py);
# 399 -> 400, measured.

# batch-2026-12-09-cdfx-patch-json-export Inc 1: +1 (tests/test_cdfx_patch_export.py);
# 400 -> 401, measured.

# batch-2026-12-09-u1-shell-focus-nav Inc 1: +1 (tests/test_u1_inc1_shell_chrome.py);
# 408 -> 409, measured.

# batch-2026-12-09-u1-shell-focus-nav Inc 2: +1 (tests/test_u1_inc2_focus_chrome.py);
# 409 -> 410, measured.

# batch-2026-12-09-u1-shell-focus-nav Inc 3: +1 (tests/test_u1_inc3_palette_nav.py);
# 410 -> 411, measured.

# batch-2026-12-09-u1-shell-focus-nav Inc 4: +1 (tests/test_u1_inc4_keybar_help_bracket.py);
# 411 -> 412, measured.

# batch-2026-12-10-u2-layout-linux-ergonomics Inc 4: +1 (tests/test_u2_inc4_static_gates_part1.py);
# 416 -> 417, measured.
# batch-2026-12-10-u2-layout-linux-ergonomics Inc 5: +1 (tests/test_u2_inc5_static_gates_part2.py);
# 417 -> 418, measured.
# batch-2026-12-10-u2-layout-linux-ergonomics Inc 6: +1 (tests/test_u2_inc6_static_gates_zero.py);
# 418 -> 419, measured.
# batch-2026-12-11-batch-c-n1-u1-focus-debt Inc 1: +1 (tests/test_batch_c_focus_and_css.py);
# 419 -> 420, measured.
# batch-2026-12-11-batch-d-tier1-hardening Inc 1: +1 (tests/test_batch_d_inc1_hardening.py);
# 420 -> 421, measured.
# batch-2026-12-11-batch-d-tier1-hardening Inc 2: +1 (tests/test_batch_d_inc2_hardening.py);
# 421 -> 422, measured.
# batch-2026-12-11-batch-d-tier1-hardening Inc 3: +1 (tests/test_batch_d_inc3_hardening.py);
# 422 -> 423, measured.
# batch-2026-12-11-batch-e-field-usability-fixes Inc 1: +1 (tests/test_batch_e_inc1_flow_usability.py);
# 423 -> 424, measured.
# batch-2026-12-11-batch-e-field-usability-fixes Inc 2: +1 (tests/test_batch_e_inc2_patch_multibyte.py);
# 424 -> 425, measured.
# batch-2026-12-11-batch-e-field-usability-fixes Inc 3a..5: +4 (inc3a, inc3b, inc4, inc5);
# 425 -> 429, measured.
# batch-2026-12-12-ci-green Inc 1: +2 (tests/test_ci_green_shard.py and the
# support module tests/support/shard.py); 429 -> 431, measured on the tester's
# scratch model of the tree (430 on the tester's tree, which lacks shard.py).
# batch-2026-12-12-ci-green Inc 3: +4 (tests/ci_green_inc3_probes.py,
# tests/test_ci_green_inc3_g1g3_entries.py, tests/test_ci_green_inc3_g1g3_paint.py,
# tests/test_ci_green_inc3_g2.py); 431 -> 435, measured with scanned_test_files().
# batch-2026-12-12-ci-green Inc 2: +1 (tests/test_ci_green_inc2_g1.py); 435 -> 436.
# batch-2026-12-12-ci-green Inc 4: +1 (tests/test_ci_green_inc4_records_privacy.py, the
# records privacy law guard R-HYG.9/.10); 436 -> 437, measured with scanned_test_files().
# batch-2026-12-15-folio-s19-plugin inc-1: +2 (tests/test_folio_plugin_query.py,
# tests/test_folio_plugin_engine.py); 437 -> 439, measured with scanned_test_files().
# batch-2026-12-15-folio-s19-plugin inc-2: +1 (tests/test_folio_plugin_dossier.py);
# 439 -> 440, measured with scanned_test_files().
# batch-2026-12-15-folio-s19-plugin inc-3: +1 (tests/test_folio_plugin_screen.py);
# 440 -> 441, measured with scanned_test_files().
# batch-2026-12-17-validation-hardening inc-1: +1 (tests/test_vh_inc1_s19_hex_cli.py);
# 441 -> 442, measured with scanned_test_files().
# batch-2026-12-17-validation-hardening inc-2: +1 (tests/test_vh_inc2_plugin_hexview.py);
# 442 -> 443, measured with scanned_test_files().
# batch-2026-12-17-validation-hardening inc-3: +1 (tests/test_vh_inc3_a2l_geometry.py);
# 443 -> 444, measured with scanned_test_files().
# batch-2026-12-17-validation-hardening inc-4: +1 (tests/test_vh_inc4_validation_policy.py);
# 444 -> 445, measured with scanned_test_files().
# batch-2026-12-16-tui-b1-shell-tokens: +1 (tests/test_tui_b1_shell_tokens.py);
# 445 -> 446 after merging origin/main, measured with scanned_test_files().
# batch-2026-12-16-tui-b2-core-inspection inc-1: +1 (tests/test_tui_b2_core_inspection.py);
# 446 -> 447 after merging feat/tui-b1-shell-tokens, measured with scanned_test_files().
# batch-2026-12-19-patch-editor-ux inc-1..inc-4: +4 (tests/test_patch_ux_inc1..4.py);
# 447 -> 451 after merging origin/main (#229+#230), measured with scanned_test_files().
# batch-2026-12-21-patch-editor-variant-f inc-1..inc-3: +3 (tests/test_patch_f_inc1..3.py);
# 451 -> 454, measured with scanned_test_files().
# fix/a2b-reports-and-s19-reload (#234): +1 (tests/test_s19_unload_reload_dataflow.py);
# 454 -> 455, measured with scanned_test_files().
# batch-2026-12-17-tui-b3-compare-reports inc-1: +1 (tests/test_tui_b3_compare_reports.py);
# 455 -> 456 after rebasing onto origin/main (#234), measured with scanned_test_files().
# batch-2026-12-17-tui-b4-verify-flows inc-1: +1 (tests/test_tui_b4_verify_flows.py);
# 456 -> 457 after transplanting onto origin/main (#235), measured with scanned_test_files().
# batch-2026-12-18-tui-b5-modals-patch-polish inc-1: +1 (tests/test_tui_b5_modals_patch.py);
# 457 -> 458 after transplanting onto origin/main (#236), measured with scanned_test_files().
# feat/audit-v2-integrity-reports (#240): +2 (tests/test_audit_v2_validation.py,
# tests/test_integrity_audit_report_and_cli.py); 458 -> 460, measured with scanned_test_files().
# batch-2026-12-06-flow-a2l-ref inc-1 (reconciled onto main #240): +2
# (tests/test_fb_a2l_at.py, tests/test_fb_a2l_ui.py); 460 -> 462, measured.
EXPECTED_SCANNED_TEST_FILES = 462

"""Test modules scanned, including this one.

batch-101 Inc 11: 250 -> 253. ``tests/test_b101_a2l_blocks_and_segments.py``,
``tests/test_b101_issues_severity_view.py`` and ``tests/test_b101_inc11_acceptance.py``
are added (no support module). MEASURED: the guard reports 253 on the LAN Linux host.

batch-101 Inc 2: 246 -> 248 (after batch-102). ``tests/support/suite_census.py`` and
``tests/test_suite_hygiene.py`` (R-TST.1 .. R-TST.82) are added. MEASURED: the
guard reports 241.

batch-101 Inc 8: 248 -> 250 on the merge after Inc 2. ``tests/test_b101_crc_model_and_reasons.py``
and ``tests/test_b101_flow_ext_copy.py`` are added. MEASURED by the guard on the merged tree.

batch-101 Inc 1: 237 -> 239. ``tests/test_synth_release_case.py`` was already on
the base (e273181 scanned 238, TC-607 red) and ``tests/test_requirements_canon.py``
(R-DOC-CANON.1..11) is added. MEASURED: the guard reports 239.

batch-100 Inc 12a: 233 -> 234. ``tests/test_b100_busy.py`` (TC-B100-50, -51
and AT-B100-17, HLR-176) was added. MEASURED: the guard reports 234.

batch-100 Inc 11: 231 -> 233. ``tests/test_b100_save_dialog.py``
(TC-B100-47, -48, -49, -65 and AT-B100-16, -21, HLR-175) and
``tests/support/b100_save_dialog.py`` (its drivers) were added.

batch-100 Inc 10: 230 -> 231. ``tests/test_b100_load_question.py``
(TC-B100-44, -45, -46, -72 and AT-B100-15, HLR-174) was added. MEASURED, not
incremented: ``scanned_test_files()`` reports 231.

batch-100 Inc 9b: 228 -> 230. ``tests/test_b100_load_dialog.py`` (TC-B100-40,
-41, -42, -43, -63, -64, -66 and AT-B100-14, HLR-173) and
``tests/support/b100_load_dialog.py`` (its drivers) were added. MEASURED, not
incremented: ``scanned_test_files()`` reports 230.

batch-100 Inc 9a: 227 -> 228. ``tests/test_b100_recents.py`` was added for
TC-B100-34/35/36/37/38/39 and AT-B100-12/13 (HLR-172, HLR-172a, HLR-172b).
MEASURED, not incremented: ``scanned_test_files()`` reports 228.

batch-100 Inc 8b E5 corrective pass 1: 226 -> 227. ``tests/support/timing.py``
was added (the CI factor for the 1 s timing bounds, LED .80). MEASURED, not
incremented: ``scanned_test_files()`` reports 227.

batch-100 Inc 8b: 225 -> 226. ``tests/test_b100_project_homes.py`` was added for
TC-B100-31/32/33/62 and AT-B100-09/10/11 (HLR-171, HLR-171a, HLR-171b). MEASURED,
not incremented: ``scanned_test_files()`` reports 226.

batch-97 Inc-8: 197 -> 198. ``tests/test_b97_key_bar.py`` was added for the
two-row key bar (HLR-150, D18). MEASURED, not incremented:
``scanned_test_files()`` reports 198, and ``ls tests/*.py tests/**/*.py | sort
-u | wc -l`` agrees at 198.

batch-97 Inc-4: 196 -> 197. ``tests/test_b97_patch_editor.py`` was added for
the Patch Editor re-composition (HLR-144, D18). MEASURED, not incremented:
``scanned_test_files()`` reports 197.

batch-91 Inc-3: 158 -> 159. This increment adds
``tests/test_batch91_registry_hygiene.py`` (AT-286, HLR-124's acceptance).
MEASURED, not incremented, and by two paths that do not share code:
``scanned_test_files()`` reports 159, and an independent re-derivation of the
same glob (``tests/**/*.py`` minus the four excluded directories) agrees at
159 — 156 ``test_*.py`` modules plus ``conftest.py``,
``generate_large_samples.py``, and ``__init__.py``.

batch-91 Inc-1: 156 -> 158, in two measured moves. The batch's P0 repair added
``tests/__init__.py`` (156 -> 157; the base suite could not collect until the
repo's own ``tests`` package won the import over an editable install's stray
one — 01-requirements.md premise P-3) without bumping this bound, and this
increment adds ``tests/test_batch91_adoption.py`` (157 -> 158, AT-284).
MEASURED, not incremented, and by two paths that do not share code:
``scanned_test_files()`` reports 158, and an independent re-derivation of the
same glob (``tests/**/*.py`` minus the four excluded directories) agrees at
158 — 155 ``test_*.py`` modules plus ``conftest.py``,
``generate_large_samples.py``, and ``__init__.py``.

evidence-sync increment: 155 -> 156. ``tests/test_sync_evidence.py`` was added
for the checked-in visual-evidence sync helper (``tools/sync_evidence.py``),
which moves the vault-gallery copy out of prose in ``visual-evidence.md`` §5 and
into code carrying its own guards. MEASURED, not incremented, and by two paths
that do not share code: ``scanned_test_files()`` reports 156, and an independent
re-derivation of the same glob (``tests/**/*.py`` minus the four excluded
directories) agrees at 156 — 154 ``test_*.py`` modules plus ``conftest.py`` and
``generate_large_samples.py``.

batch-84 Inc-1: 154 -> 155. ``tests/test_address_origin.py`` was added for the
bare-name address origin resolver (``AT-B84-01``..``AT-B84-07``). MEASURED, not
incremented, and by two paths that do not share code: ``scanned_test_files()``
reports 155, and an independent re-derivation of the same glob
(``tests/**/*.py`` minus the four excluded directories) agrees at 155 —
153 ``test_*.py`` modules plus ``conftest.py`` and ``generate_large_samples.py``.

batch-83 Inc-1: 153 -> 154. ``tests/test_address_census.py`` was added for the
computed-address detector (``AT-B83-01``..``AT-B83-09``). Same discipline as the
bump below it: the value is MEASURED, not incremented —
``scanned_test_files()`` reports 154, and an independent re-derivation of the
same glob (``tests/**/*.py`` minus the four excluded directories) agrees at 154.

batch-77 Inc-2: 152 -> 153. ``tests/test_tui_hostile_map.py`` was added for
``LLR-116.7``, and this guard's own failure message prescribes bumping the
bound in the same PR so it stays a decision rather than a rubber stamp. The
value is MEASURED, not incremented: ``scanned_test_files()`` reports 153, and
an independent re-derivation of the same glob (``tests/**/*.py`` minus the
four excluded directories) agrees at 153.
"""

EXPECTED_SCANNED_TOTAL = EXPECTED_SCANNED_TEST_FILES + 1  # + REQUIREMENTS.md

# ---------------------------------------------------------------------------
# Corpus loading — done once, reused by every rule.
# ---------------------------------------------------------------------------


class _Corpus:
    """Everything the rules read, gathered in one pass."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.registry: Registry = load_registry(registry_path(root))
        self.by_key: Dict[str, RegistryEntry] = self.registry.by_key()

        self.test_files: List[Path] = scanned_test_files(root)
        self.test_sources: Dict[str, str] = {
            path.relative_to(root).as_posix(): read_text(path) for path in self.test_files
        }
        self.requirements: str = read_text(requirements_path(root))

        # Every governed citation, with where it was seen.
        self.test_citations: Dict[str, List[str]] = {}
        self.requirement_citations: Dict[str, List[Tuple[str, int]]] = {}
        self.nonconforming: Dict[str, List[str]] = {}

        for rel, text in self.test_sources.items():
            self._scan(text, rel, self.test_citations, None)
        self._scan(
            self.requirements, "REQUIREMENTS.md", None, self.requirement_citations
        )

        attested = set(self.test_citations) | set(self.requirement_citations)
        self.named_nodes: Dict[str, Set[str]] = derive_named_nodes(
            self.test_files, root, attested=attested | set(self.by_key)
        )
        self.defined: Dict[str, Set[str]] = {
            rel: defined_names(src) for rel, src in self.test_sources.items()
        }

    def _scan(
        self,
        text: str,
        rel: str,
        into_simple: Optional[Dict[str, List[str]]],
        into_located: Optional[Dict[str, List[Tuple[str, int]]]],
    ) -> None:
        if "AT-" not in text and "TC-" not in text:
            return
        for token, line in iter_tokens(text):
            if not token.governed or token.key is None:
                continue
            if into_simple is not None:
                into_simple.setdefault(token.key, []).append(f"{rel}:{line}")
            if into_located is not None:
                into_located.setdefault(token.key, []).append((rel, line))
            if not token.conforming:
                self.nonconforming.setdefault(token.raw, []).append(f"{rel}:{line}")


@pytest.fixture(scope="module")
def corpus() -> _Corpus:
    """The scanned corpus and the parsed registry, built once per module."""
    return _Corpus(repo_root(Path(__file__)))


# ---------------------------------------------------------------------------
# The six rules. Each returns a list of human-locatable problem strings.
# ---------------------------------------------------------------------------


def g1_named_nodes_are_registered(corpus: _Corpus, registry: Registry) -> List[str]:
    """G1 — every id derivable from a test node name is registered."""
    known = set(registry.by_key())
    problems = []
    for key, refs in sorted(corpus.named_nodes.items()):
        if key not in known:
            problems.append(f"{key} carried by {sorted(refs)} is not in the registry")
    return problems


def g2_live_entries_have_nodes(corpus: _Corpus, registry: Registry) -> List[str]:
    """G2 — every LIVE entry's declared nodes exist.

    ``RESERVED`` / ``RETIRED`` / ``BURNED`` are exempt **by status, not by
    absence**: the exemption is a recorded decision, so a node that quietly
    vanishes still fails rather than being read as an intentional reservation.
    """
    problems = []
    for entry in registry.entries:
        if entry.status != "LIVE":
            continue
        if not entry.nodes:
            problems.append(f"{entry.id} is LIVE with an empty 'nodes' list")
            continue
        for ref in entry.nodes:
            rel, _, name = ref.partition("::")
            if rel not in corpus.defined:
                problems.append(f"{entry.id} names node {ref!r} but {rel} is not a scanned test file")
            elif name not in corpus.defined[rel]:
                problems.append(f"{entry.id} names node {ref!r} but {name!r} is not defined in {rel}")
    return problems


def g3_citations_are_registered(corpus: _Corpus, registry: Registry) -> List[str]:
    """G3 — every governed id cited in the scanned corpus is registered somehow."""
    known = set(registry.by_key())
    problems = []
    seen = dict(corpus.test_citations)
    for key, located in corpus.requirement_citations.items():
        seen.setdefault(key, []).extend(f"REQUIREMENTS.md:{line}" for _, line in located)
    for key, locations in sorted(seen.items()):
        if key not in known:
            problems.append(f"{key} is cited at {sorted(set(locations))[:3]} but is not registered")
    return problems


def g5_grammar_holds(corpus: _Corpus, registry: Registry) -> List[str]:
    """G5 — a governed token either parses per the grammar or is a registered
    ``conforming: false`` entry. Freezes the legacy mess at its current size."""
    legacy = {e.id for e in registry.entries if not e.conforming}
    legacy_keys = {e.key for e in registry.entries if not e.conforming}
    problems = []
    for raw, locations in sorted(corpus.nonconforming.items()):
        if raw in legacy:
            continue
        space, _, body = raw.partition("-")
        if normalize(space, body) in legacy_keys:
            continue
        problems.append(
            f"{raw} at {sorted(set(locations))[:3]} does not parse per the grammar and is "
            f"not a registered conforming:false entry"
        )
    return problems


def g6_keys_are_unique(corpus: _Corpus, registry: Registry) -> List[str]:
    """G6 — no two entries share a normalized key (zero-padding aliases)."""
    seen: Dict[str, str] = {}
    problems = []
    for entry in registry.entries:
        first = seen.get(entry.key)
        if first is not None:
            problems.append(f"{entry.id} and {first} normalize to the same key {entry.key!r}")
        else:
            seen[entry.key] = entry.id
    return problems


def g7_no_stem_exceeds_high_water(corpus: _Corpus, registry: Registry) -> List[str]:
    """G7 — no entry's stem exceeds the recorded high-water mark for its space."""
    declared = registry.meta.get("high_water", {})
    problems = []
    for space in ("AT", "TC"):
        mark = declared.get(space)
        if mark is None:
            problems.append(f"the registry _meta declares no high_water for {space}")
            continue
        for entry in registry.entries:
            if entry.space != space or not entry.conforming or entry.stem is None:
                continue
            if entry.stem > mark:
                problems.append(
                    f"{entry.id} has stem {entry.stem}, above the declared {space} "
                    f"high-water mark {mark} — minted out of band"
                )
    return problems


RULES = (
    ("G1", g1_named_nodes_are_registered),
    ("G2", g2_live_entries_have_nodes),
    ("G3", g3_citations_are_registered),
    ("G5", g5_grammar_holds),
    ("G6", g6_keys_are_unique),
    ("G7", g7_no_stem_exceeds_high_water),
)


def _report(rule: str, problems: Sequence[str]) -> str:
    listed = "\n  - ".join(problems[:40])
    tail = f"\n  ... and {len(problems) - 40} more" if len(problems) > 40 else ""
    return f"{rule} failed with {len(problems)} offender(s):\n  - {listed}{tail}"


# ---------------------------------------------------------------------------
# G1..G3, G5..G7 on the real tree.
# ---------------------------------------------------------------------------


def test_tc600_g1_every_named_node_id_is_registered(corpus: _Corpus) -> None:
    """TC-600 / G1 — no test node carries an id the registry has never seen."""
    problems = g1_named_nodes_are_registered(corpus, corpus.registry)
    assert not problems, _report("G1 (node -> registry)", problems)


def test_tc601_g2_live_entries_name_existing_nodes(corpus: _Corpus) -> None:
    """TC-601 / G2 — every LIVE entry's nodes exist; non-LIVE is exempt by status."""
    problems = g2_live_entries_have_nodes(corpus, corpus.registry)
    assert not problems, _report("G2 (registry -> node)", problems)


def test_tc602_g3_every_citation_is_registered(corpus: _Corpus) -> None:
    """TC-602 / G3 — no id circulates in tests/ or REQUIREMENTS.md unregistered."""
    problems = g3_citations_are_registered(corpus, corpus.registry)
    assert not problems, _report("G3 (citation -> registry)", problems)


def test_tc604_g5_grammar_holds_or_is_registered_legacy(corpus: _Corpus) -> None:
    """TC-604 / G5 — no NEW legacy-shaped token enters the corpus."""
    problems = g5_grammar_holds(corpus, corpus.registry)
    assert not problems, _report("G5 (grammar)", problems)


def test_tc605_g6_normalized_keys_are_unique(corpus: _Corpus) -> None:
    """TC-605 / G6 — AT-065b and AT-65b cannot both be allocated."""
    problems = g6_keys_are_unique(corpus, corpus.registry)
    assert not problems, _report("G6 (uniqueness)", problems)


def test_tc606_g7_no_stem_exceeds_the_high_water_mark(corpus: _Corpus) -> None:
    """TC-606 / G7 — nothing is minted above the recorded high-water mark."""
    problems = g7_no_stem_exceeds_high_water(corpus, corpus.registry)
    assert not problems, _report("G7 (monotonicity)", problems)


# ---------------------------------------------------------------------------
# Cost bound, grammar unit-checks, file well-formedness.
# ---------------------------------------------------------------------------


def test_tc607_scanned_corpus_matches_the_declared_bound(corpus: _Corpus) -> None:
    """TC-607 — the guard's corpus is bounded by a declared, executable constant.

    Asserting *how many files the guard opens* is deterministic where a
    wall-clock budget would be flaky. Widening the scan — most obviously to
    ``.dev-flow/``, which would make the guard's verdict depend on batch prose —
    moves this count and turns the threshold red immediately.
    """
    actual = len(corpus.test_files)
    assert actual == EXPECTED_SCANNED_TEST_FILES, (
        f"the guard scanned {actual} test modules, not the declared "
        f"{EXPECTED_SCANNED_TEST_FILES}. If tests/ legitimately grew, bump "
        f"EXPECTED_SCANNED_TEST_FILES in the same PR so the bound stays a "
        f"decision rather than a rubber stamp."
    )
    assert EXPECTED_SCANNED_TOTAL == actual + 1
    # Compare REPO-RELATIVE parts: this checkout itself lives under a directory
    # named ``s19_app``, so an absolute-path test would always trip on it.
    relative = [p.relative_to(corpus.root).parts for p in corpus.test_files]
    assert all(parts[0] == "tests" for parts in relative), (
        "the guard's corpus must stay inside tests/ — spec §7.1"
    )
    for excluded in ("goldens", "__snapshots__", "_artifacts", "__pycache__"):
        assert not any(excluded in parts for parts in relative), (
            f"tests/{excluded}/ carries no ids and must stay out of the corpus — spec §7.1"
        )


def test_tc608_tokenizer_and_normalizer_edge_cases() -> None:
    """TC-608 — the attested tokenizer/normalizer edge cases resolve as specified.

    Every case below was observed in this repository before it was written down;
    the two node-name cases are the ones an earlier draft got wrong, which is why
    they are pinned rather than assumed.
    """
    assert normalize("AT", "065b") == normalize("AT", "65b") == "AT-65b"
    assert normalize("TC", "046.1") == normalize("TC", "46.1") == "TC-46.1"

    def toks(text: str) -> List[str]:
        return [t.raw for t, _ in iter_tokens(text)]

    # A range must yield its endpoints, not one malformed token.
    assert toks("see TC-001..TC-004") == ["TC-001", "TC-004"]
    # A sentence period is prose, not part of the id.
    assert toks("as required by AT-039e.") == ["AT-039e"]
    # A dotted stem survives; the trailing sentence period does not.
    assert toks("pinned at TC-078.4.") == ["TC-078.4"]
    # Legacy tails stay attached rather than silently truncating to TC-024.
    assert toks("legacy TC-024-color") == ["TC-024-color"]

    from tools.id_registry import classify

    assert classify("AT", "B64-04").governed is False, "batch-scoped ids are ungoverned"
    assert classify("AT", "NNN").governed is False, "prose placeholders are ungoverned"
    assert classify("TC", "024-color").conforming is False
    assert classify("TC", "1728").conforming is True, (
        "TC-1728 parses fine — it is excluded from allocation by its registry "
        "entry's conforming:false, not by the grammar"
    )


def test_tc609_registry_file_is_well_formed(corpus: _Corpus) -> None:
    """TC-609 — the authority is structurally sound and status-complete."""
    registry = corpus.registry
    assert registry.meta.get("schema") == 1
    assert registry.entries, "the registry is empty"

    problems: List[str] = []
    for entry in registry.entries:
        if entry.status not in ("LIVE", "RESERVED", "RETIRED", "BURNED"):
            problems.append(f"{entry.id}: unknown status {entry.status!r}")
        if entry.space not in ("AT", "TC") or not entry.id.startswith(entry.space + "-"):
            problems.append(f"{entry.id}: space {entry.space!r} disagrees with the id")
        if entry.status in ("LIVE", "RESERVED") and not entry.statement:
            problems.append(f"{entry.id}: {entry.status} requires a 'statement'")
        if entry.status == "RESERVED" and not entry.reserved_by:
            problems.append(f"{entry.id}: RESERVED requires 'reserved_by'")
        if entry.status == "RETIRED" and not entry.retired_reason:
            problems.append(f"{entry.id}: RETIRED requires 'retired_reason'")
        if entry.status == "BURNED" and not entry.provenance:
            problems.append(f"{entry.id}: BURNED requires 'provenance'")
        if entry.conforming and entry.stem is not None:
            body = entry.id.partition("-")[2]
            if not CONFORMING_BODY_RE.fullmatch(body):
                problems.append(f"{entry.id}: marked conforming but does not parse")
    assert not problems, _report("registry well-formedness", problems)


#: The reserved block, and the batches entitled to spend it. batch-75 made the
#: reservation and shipped SPEC ONLY; batch-76 is the implementation of that
#: same spec and is the batch that actually writes the nodes.
_RESERVED_BLOCK = (("AT", 250, 279), ("TC", 552, 599))
_BLOCK_OWNERS = ("batch-75", "batch-76")


def test_tc610_reservations_are_recorded_and_respected(corpus: _Corpus) -> None:
    """TC-610 — the block is accounted for, and no stranger minted inside it.

    The registry had to be BORN knowing this reservation. batch-75 was chartered
    and might have been running concurrently; a registry seeded without its block
    would put ``next_free`` below work already in flight and then redden against
    it. A guard that fires on legitimate work is worse than no guard, because it
    teaches everyone to wave it through.

    AMENDED at batch-76 (operator ruling), and the reason is that the sentence
    above had come true **of this very guard**. As first written it required
    every id in the block to be ``RESERVED`` forever — which made the
    reservation's own purpose unreachable:

    * ``G4`` (retired in batch-101 Inc 1) required an id to be ``LIVE`` once
      ``REQUIREMENTS.md`` cited it as a verifier;
    * ``TC-610`` required it to stay ``RESERVED``.

    Both were executed against the tree and both reddened, so the two guards were
    **mutually unsatisfiable** for the work the block was reserved for. Worse,
    the backlog note shipped alongside the registry already promised the
    conversion — *"they convert to LIVE when its Inc-0…Inc-3 write the nodes"* —
    so the guard contradicted its own design intent.

    The invariant is therefore **reserved-or-spent-by-its-owner**, which is what
    the guard was always for: nobody OUTSIDE the reservation may take an id from
    the block. An owner spending its own reservation is the block working as
    designed, not a violation.
    """
    by_key = corpus.registry.by_key()
    unspent = 0
    spent = 0
    for space, low, high in _RESERVED_BLOCK:
        for stem in range(low, high + 1):
            key = f"{space}-{stem}"
            entry = by_key.get(key)
            # Accounted for at all: a hole in the block is how "free space"
            # becomes a matter of opinion again.
            assert entry is not None, f"{key} is not in the registry at all"
            if entry.status == "RESERVED":
                assert entry.reserved_by in _BLOCK_OWNERS, (
                    f"{key} is reserved by {entry.reserved_by!r}, which is not "
                    f"one of the block's owners {_BLOCK_OWNERS}"
                )
                unspent += 1
            elif entry.status == "LIVE":
                assert entry.origin in _BLOCK_OWNERS, (
                    f"{key} was spent by {entry.origin!r}, a stranger to the "
                    f"reservation — this is the exact collision the block exists "
                    f"to prevent"
                )
                spent += 1
            else:
                raise AssertionError(
                    f"{key} is {entry.status!r}; an id inside a live reservation "
                    f"may only be RESERVED or LIVE"
                )
    # Not decoration: without this the loop is satisfiable by a block that is
    # entirely unspent, which is the state the amendment exists to move past.
    assert spent > 0, (
        "no id in the block has been spent — TC-610 would then be asserting the "
        "same thing it did before the amendment"
    )
    assert spent + unspent == sum(high - low + 1 for _, low, high in _RESERVED_BLOCK)


# ---------------------------------------------------------------------------
# AT-280 / AT-281 — the black-box acceptances.
# ---------------------------------------------------------------------------


def test_at280_registry_and_repository_agree_in_both_directions(corpus: _Corpus) -> None:
    """AT-280 — the registry and the repository agree, both ways at once.

    The two directions are asserted together here, as one observable, because
    that is the property the backlog item actually asks for. The individual
    ``TC-6xx`` rules localise a failure; this one states the outcome.
    """
    failures = {
        name: rule(corpus, corpus.registry)
        for name, rule in RULES
        if rule(corpus, corpus.registry)
    }
    assert not failures, "\n\n".join(
        _report(name, problems) for name, problems in failures.items()
    )


def _mutate(registry: Registry, **_: object) -> Registry:
    """Return a deep copy of ``registry`` so a mutation cannot leak between cases."""
    return copy.deepcopy(registry)


def test_at281_every_guard_rule_can_fail(corpus: _Corpus) -> None:
    """AT-281 — each of G1..G3 and G5..G7 goes red under one targeted mutation.

    A rule that has never been observed to fail is indistinguishable from one
    that cannot. Each case below **records the substituted value**, not "the
    check was removed": ``max(a, b)`` has two one-token mutations and naming the
    deleted operator identifies neither.

    Every mutation is applied to a deep copy of the *passing* state, never to a
    pre-fix tree — an error raised on an old tree proves nothing about the rule.
    """
    baseline = {name: rule(corpus, corpus.registry) for name, rule in RULES}
    assert not any(baseline.values()), (
        "the counterfactual is only meaningful from a green baseline; "
        f"these rules were already red: {[n for n, p in baseline.items() if p]}"
    )

    survived: List[str] = []

    # G1 — substitute: drop one registered id that a node name carries, so a
    # live node becomes unregistered. (registry entry for the id -> absent)
    victim = next(
        e for e in corpus.registry.entries
        if e.status == "LIVE" and e.key in corpus.named_nodes
    )
    broken = _mutate(corpus.registry)
    broken.entries = [e for e in broken.entries if e.key != victim.key]
    if not g1_named_nodes_are_registered(corpus, broken):
        survived.append(f"G1 stayed green after removing entry {victim.id}")

    # G2 — substitute: node ref "tests/<file>.py::<name>" -> the same file with
    # name "test_this_node_does_not_exist_anywhere".
    broken = _mutate(corpus.registry)
    target = next(e for e in broken.entries if e.status == "LIVE" and e.nodes)
    rel = target.nodes[0].split("::", 1)[0]
    target.nodes = [f"{rel}::test_this_node_does_not_exist_anywhere"]
    if not g2_live_entries_have_nodes(corpus, broken):
        survived.append("G2 stayed green after repointing a LIVE entry at a missing node")

    # G3 — substitute: drop a registered id that is CITED in the corpus, so a
    # circulating id has no registry row at all.
    cited_key = next(iter(sorted(corpus.test_citations)))
    broken = _mutate(corpus.registry)
    broken.entries = [e for e in broken.entries if e.key != cited_key]
    if not g3_citations_are_registered(corpus, broken):
        survived.append(f"G3 stayed green after removing cited entry {cited_key}")

    # G5 — substitute: conforming false -> true on a legacy token, so the
    # corpus's non-conforming spelling loses its registered exemption.
    broken = _mutate(corpus.registry)
    legacy = next(
        e for e in broken.entries
        if not e.conforming and e.id in corpus.nonconforming
    )
    legacy.conforming = True
    if not g5_grammar_holds(corpus, broken):
        survived.append(f"G5 stayed green after un-exempting legacy token {legacy.id}")

    # G6 — substitute: append a duplicate of an existing entry whose id is
    # zero-padded differently ("AT-065b" alongside "AT-65b").
    broken = _mutate(corpus.registry)
    original = next(e for e in broken.entries if e.stem is not None and e.conforming)
    twin = copy.deepcopy(original)
    twin.id = f"{original.space}-{original.stem:04d}"
    broken.entries.append(twin)
    if not g6_keys_are_unique(corpus, broken):
        survived.append(f"G6 stayed green after adding padding alias {twin.id}")

    # G7 — substitute: high_water[TC] -> 1, so every real TC entry is above it.
    broken = _mutate(corpus.registry)
    broken.meta = dict(broken.meta)
    broken.meta["high_water"] = dict(broken.meta["high_water"])
    broken.meta["high_water"]["TC"] = 1
    if not g7_no_stem_exceeds_high_water(corpus, broken):
        survived.append("G7 stayed green after lowering the TC high-water mark to 1")

    assert not survived, (
        "these guard rules did NOT go red under a mutation that should break "
        "them, so they are vacuous:\n  - " + "\n  - ".join(survived)
    )
