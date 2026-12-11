# Batch Plan — Hardening Batch D: Tier 1 Real Bugs & CI Portability

- **Batch ID:** `2026-12-11-batch-d-tier1-hardening`
- **Branch:** `feat/batch-d-tier1-hardening` (base `main @ 81eb6c201`)
- **Goal:** Eliminate all 6 Tier 1 production/runtime/security/CI-portability defects surfaced by the full 11,056-test GitHub Actions CI run (`tui-ci`, `tui-ci-heavy`, `clipboard-windows`) without breaking frozen law guards, using ≤4 runtime source files per increment.

## User Stories

- **US-BD-1 (Inc 1):** As an engineer attaching large A2Ls repeatedly in one session, I want `ArrayBenchSheet` worker jobs to release `Definition` references as soon as a job finishes (and `test_p279_i1_definition_context.py` to clear its `@lru_cache` on teardown) so non-displayed A2L definitions never leak across loads, and I want `_FsSpy` in `test_p279_i3_cache_load.py` to scope `dir_fd` tracking strictly to cache descriptors so Linux XDG recent-source writes are not misattributed to `a2l_cache`.
- **US-BD-2 (Inc 1):** As an engineer inspecting a parameter with missing/unknown byte length in Patch Editor V2, I want `four_base_for_row` to perform zero image memory reads (no `lead`/`trail` context peeks when `byte_length` is missing or `<= 0`) so refusal paths never touch arbitrary image bytes.
- **US-BD-3 (Inc 2):** As an engineer using Patch Editor V2 (`JSON` / `Inspector` / `Checks` tabs and `80×24` viewports) and Flow Builder (symlinked folder refusals and report sinks), I want `#patch_inspector` never to clip `#patch_json_view` or `#patch_entry_add_button`, docked controls to remain reachable with chip classes, Flow symlink-refusal status checks to verify live painted status, and every Flow `render_result` sink to carry a `# SINK:` audit marker.
- **US-BD-4 (Inc 3):** As a maintainer running Linux and Windows GitHub Actions CI, I want U1/U2 static and EOL guards to be cross-platform portable (LF git blobs on Linux CI, clean skip when local-only `tui_lint`/`tui_audit` is absent), Windows clipboard lock tests to acquire the hold after app boot, and `tui-ci.yml` to finish reliably well under timeout with concurrency cancellation.

## Increment Split

| Increment | Scope | Target Runtime Source Files (≤4) | Key Verifications |
|---|---|---|---|
| **inc-1** | **B1 + B2 + B3:** `ArrayBenchSheet._run_job` `Definition` box release + xdist `lru_cache` teardown (`B1`); `_FsSpy` cache-fd scoping (`B2`); `four_base_for_row` zero-read guard when `span <= 0` (`B3`) | `2/4`: `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/patch_four_base.py` | `test_p279_i1_definition_context.py` + `test_p279_i1_load_stage.py::test_r_a2l_refresh_068_2`, `test_p279_i3_cache_load.py::test_r_a2l_cache_048`, `test_b103_picker_model.py::test_r005`, `test_p279_i1f_bench.py`, `test_batch_d_inc1_hardening.py`, `test_id_registry.py`, `tui_lint --strict` |
| **inc-2** | **B4 + B5:** Patch Editor V2 `#patch_inspector` non-script tab height & `80×24` button reachability + Flow `render_result` `# SINK:` marker & symlink-refusal status widget reconciliation | `<= 4` (TBD in Inc 2 E1–E2; `styles.tcss` strictly append-only after line `5510`) | `test_b103_copy_paste_matrix.py`, `test_b103_inc10_g2_arms.py`, `test_tui_patch_{card,layout,chips,editor_b94}.py`, `test_b101_flow_names_ui.py`, `test_flow_builder_render.py` |
| **inc-3** | **B6 + Tier 3 CI:** U1/U2 CI portability (git-blob LF / optional local lint tools), WinCI `_hold_clipboard` timing race fix, and `tui-ci.yml` concurrency + sharding evaluation | `0/4` runtime source (`tests/` + `.github/workflows/tui-ci.yml`) | `test_u1_inc2_focus_chrome.py`, `test_u2_inc{2,3,4,5,6}*.py`, `test_b103_clipboard_windows.py` |
