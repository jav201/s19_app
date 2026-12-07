# Flow Builder A2L Reference Input (`R-FB-ADD.17`) — Batch Plan

- **Base:** `b5ebdb0dbe5cacaee324c62f8387a90d4da3a2e9` (`main` at batch opening; untracked `docs/s19-patching-guide.html` outside batch scope until close).
- **Flow:** `dev-flow` v0.3.0 (`$HOME/.agents/skills/dev-flow/SKILL.md`); Code-Wire v3.2.0.
- **Code-Wire home:** `$HOME/Github/code-wire`, commit `b6cd30d62bf46abbe2f9375e8c04b296f1eeaf05`.
- **AT/TC registry high water:** `AT-304` / `TC-1822` (next free: `AT-305` / `TC-1823`); prefer batch-scoped ids (`AT-FB-A2L-01`, `TC-FB-A2L-01`) per `CLAUDE.md` so no global-pool reservation merge is required.
- **Execution & test host:** Offloaded to the LAN Linux runner (`s19ci` conda env: Python 3.11, `textual==8.2.8`, `pytest==8.4.2`, `pytest-xdist`; `pi` DeepSeek + `hermes` MiniMax verified ready). Zero `.venv` install and zero heavy CPU/test load on the local workstation; `HEAD` and Code-Wire sync via `git bundle` into a remote throwaway worktree. (Windows-only Win32/PowerShell clipboard paths remain CI-verified on `windows-latest`.)

---

## Commission

Close canon gap **`R-FB-ADD.17`** / **`S16 D16-25`** (origin: S0 `HLR-142`): let operators declare, browse, view, edit, and clear the optional `a2l_ref` on `LOAD` (`SourceBlock`) and `PATCH` (`PatchBlock`) blocks directly inside the TUI **Flow Builder (`8`)** and **Edit Block** modal — so symbol-checked funnel flows no longer require hand-editing `flows/<name>.json`.

Because the engine (`flow_model.py`, `flow_persistence_service.py`, `flow_execution_service.py`) already persists, validates, copies/pastes, and executes `a2l_ref` under `R-FLOW-SRC.8/.9/.10` and `R-FLOW-PATCH.4/.5`, this batch touches **only the TUI authoring surface and its window help**, preserving every engine and persistence invariant untouched.

**Mandatory pre-E1 UI Prototype Gate (`dev-flow` E0 + `S16 D16-25`):** Because this adds visible fields to the Flow Builder add form, block cards, and Edit Block modal, E1 does not start until the operator rules on the UI prototype round (layout, card display, and Browse behavior).

---

## Stories

### US-FB-A2L-01 — Configure `a2l_ref` on LOAD and PATCH blocks in the TUI

As an operator building a flow with A2L-symbol change-sets (including funnel templates), I want to type or browse an optional A2L file on `LOAD` and `PATCH` blocks in the Flow Builder and Edit Block modal — and see that A2L reference on the block card — so I can run symbol-checked flows without manually editing `flows/<name>.json`.

Existing stories and contracts that remain binding:
- **S0 `HLR-142` / `LLR-142.1/.2`:** No implicit A2L in flows; `a2l_ref` is explicit on `LOAD` (flow default) or `PATCH` (per-patch override).
- **`R-FB-ADD.1` … `R-FB-ADD.18`:** Add-form per-kind visibility, NUL refusal (`FLOW-UNSAFE-REF`), clearing used inputs on add, and `R-FB-ADD.17` (the A2L reference input).
- **`R-B102-FILE.*` (batch-102 Inc 7):** Unified `Browse` file-ref chooser (`project`, `temp`, `loaded`, `External path` import into `external/`).
- **`R-B102-EDIT.*` (batch-102 Inc 6):** `FlowBlockEditScreen` merges over the canonical `flow_to_dict` wire projection and validates via `dict_to_flow` before dismiss.
- **`R-WHELP.*`:** Code-authored `WINDOW_HELP_SECTIONS["flow"]` names every painted control label (`tests/test_window_usage_help.py`, `tests/test_b101_help_legend_docs.py`).

---

## Increment List and Order (Batch of 1)

| Inc | User-visible boundary | Stories | Scope (verified by DeepSeek + MiniMax censuses) | Source budget | Depends |
|---|---|---|---|---|---|
| **0 (Pre-E1 Prototype)** | Operator verdict on add-form placement, card rows, Flow Execution readout, and Browse behavior (`S16 D16-25`) | US-FB-A2L-01 | Throwaway UI prototype (HTML/SVG comparison or Textual headless capture at 118 cols + narrow width) covering LOAD/PATCH add row, card display, and Edit Block modal. Zero product edits. | 0 source | Env venv (if live Textual SVG capture desired) |
| **1** | Operators can add, browse, inspect on cards, edit, and clear `a2l_ref` on `LOAD` and `PATCH` blocks in Flow Builder | US-FB-A2L-01 | 1. `s19_app/tui/flow_screens.py`: add optional A2L input + Browse chip for `BLOCK_SOURCE`/`BLOCK_PATCH`, visibility sync (`_sync_kind_dependent_visibility`), NUL check (`_ADD_PATH_INPUTS`), `_make_flow_block(..., a2l_ref=...)`, clear on add, card row (`_card_rows`) + origin annotation (`_annotated_file_refs`), and (if approved in Prototype) read-only `a2l` line in `FlowExecutionPanel`.<br>2. `s19_app/tui/screens.py`: `FlowBlockEditScreen` optional A2L `_ref_row(..., browse=True)` for `SourceBlock`/`PatchBlock`, NUL refusal, and `_candidate_wire` set/pop (`candidate.pop("a2l_ref", None)` when cleared).<br>3. `s19_app/tui/window_help.py`: document the new A2L field label in `WINDOW_HELP_SECTIONS["flow"]` (required by law guards).<br>4. *(Conditional — 0 edits if unified chooser stays unchanged)* `s19_app/tui/app/flow.py`: only if Prototype approves `.a2l`-prioritized candidate ordering in `_flow_ref_candidates`. | **3 source** (max 4 if `app/flow.py` touched) | Inc 0 verdict |

Post-Inc-1 batch close also updates [docs/s19-patching-guide.html](../../docs/s19-patching-guide.html) Section 05 Option A to document the shipped UI field.

---

## Shared Interfaces and Frozen Contracts

1. **Engine & persistence untouched:** `s19_app/core.py`, `hexfile.py`, `range_index.py`, `validation/`, `tui/a2l.py`, `tui/mac.py`, `tui/color_policy.py` remain frozen (`tests/test_engine_unchanged.py`, `tests/test_tui_directionb.py::test_tc031_*`). `flow_model.py`, `flow_persistence_service.py`, and `flow_execution_service.py` require **zero edits** — their `SourceBlock.a2l_ref` / `PatchBlock.a2l_ref` contract is already live.
2. **Backward-compatible wire form:** Leaving the A2L input blank MUST omit `"a2l_ref"` (yielding `a2l_ref=None`), producing byte-identical `flows/<name>.json` files and identical cards for flows that do not use A2L symbols.
3. **Edit modal clear semantics:** Clearing an existing `a2l_ref` in `FlowBlockEditScreen` MUST delete `"a2l_ref"` from the candidate wire dict (`candidate.pop("a2l_ref", None)`), never emit `""` (which `dict_to_flow` rejects).
4. **Hostile input & markup safety:** Any user-typed or browsed `a2l_ref` passes through `nul_add_refusal` / NUL guard (never echoes raw NUL value), `dict_to_flow` containment/drive-relative validation on Edit/Save/Paste, and `safe_text(...)` / `markup=False` on every painted surface (C-7 / `test_filename_markup_safety.py`).
5. **Copy/Paste & Browse seams preserved:** `BrowseRequested(input_id)` stays the single browse message (`flow_screens.py` + `screens.py` → `app/flow.py::on_browse_requested` → `apply_browsed_ref`). Copy/Paste already round-trips `a2l_ref` through `flow_to_dict` / `dict_to_flow` and must keep doing so.
6. **`deps` seam & public API laws:** No direct imports bypassing `<pkg>.deps` (`tests/test_deps_seam_law.py`); exported `s19_app.tui` public API unchanged (`tests/test_tui_public_api.py`).

---

## Preserved Requirement Families & Law Guards

- **Preserved canon families:** `R-FLOW-RUN.1/.2`, `R-FLOW-SRC.1`…`.10`, `R-FLOW-PATCH.1`…`.11`, `R-FLOW-FILE.1`…`.11`, `R-FB-ADD.1`…`.18`, `R-B102-EDIT.*`, `R-B102-FILE.*`, `R-WHELP.*`.
- **Targeted regression suites (from MiniMax census):**
  - `tests/test_b97_flow_builder.py`, `tests/test_flow_builder_render.py`, `tests/test_tui_flow_builder_b94.py`
  - `tests/test_b101_flow_shown_widgets.py`, `tests/test_b102_flow_block_edit.py`, `tests/test_b102_flow_file_chooser.py`
  - `tests/test_changes_symbol_entries.py`, `tests/test_flow_funnel_b96.py`, `tests/test_b101_flow_ext_copy.py`
- **Law guards (E5 mandatory):**
  - `tests/test_window_usage_help.py`, `tests/test_b101_help_legend_docs.py`, `tests/test_deps_seam_law.py`, `tests/test_engine_unchanged.py`, `tests/test_requirements_canon.py`, `tests/test_id_registry.py`, `tests/test_filename_markup_safety.py`, `tests/test_import_census.py`, `tests/test_tui_public_api.py`, `tests/test_suite_hygiene.py`.

---

## E2 Code-Wire Tooling & Layered Baseline Graphs

Use Code-Wire v3.2.0 from `$HOME/Github/code-wire`. Per MiniMax's census of existing `.dev-flow/` graphs, layer the applicable prior `flow_screens.py` / `screens.py` graphs **oldest first** before the new Inc 1 graph in a throwaway clone:
1. `.dev-flow/2026-10-19-batch-97/design/codewire/graph-width.md`
2. `.dev-flow/2026-11-03-batch-102/inc-6/codewire-graph.md` (`FlowBlockEditScreen` + `flow_screens.py`)
3. `.dev-flow/2026-11-03-batch-102/inc-7/codewire-graph.md` (`BrowseRequested` + `flow_screens.py` + `screens.py`)
4. `.dev-flow/2026-11-01-batch-101/inc-12b/codewire/graph-inc12b.md` (if overlapping nodes exist — verify during E2 extraction)
5. New increment graph: `.dev-flow/2026-12-06-flow-a2l-ref/inc-1/codewire/graph-inc1.md`

Every graph edit runs `codewire_lint.py` (must exit 0 with `not read=0`), marks + extraction run **only** in a throwaway clone (never in the live working tree), and every requirement in `01-requirements.md` carries a concrete example and named owner group.

---

## Model Allocation (DeepSeek + MiniMax for Mechanical Tasks)

| Role / Task | Model & Invocation | Guardrails |
|---|---|---|
| **Conductor / E1–E3 Design & Review / Integration / Rulings** | Main session (Opus-class) | Owns all stage gates, strict EARS rulings, `interfaces.md`, E3/E5 reviews, independent re-runs of touched suites & `trace_check.py`, and git commits. |
| **DeepSeek mechanical worker** | `pi --model deepseek/deepseek-v4-pro --print --no-session` (or `deepseek-flash` for quick probes), closed stdin `</dev/null`, explicit timeout | Read-only code censuses, E2 Code-Wire throwaway-clone marks/extraction/lint runs, E4 implementation from approved Code-Wire graph (behind independent tester + reviewer), E4 mutation battery (`mutant_runner_template.py`). |
| **MiniMax mechanical worker** | `hermes chat -Q --oneshot --max-turns 12 --in $HOME/Github/s19_app -q ...`, closed stdin `</dev/null`, explicit timeout | Read-only test/law-guard/graph censuses, E1/E2 test-case matrix drafting (`02-test-cases-*.md`), `window_help` & canon copy checks, E4/E5 evidence transcript collection and `trace_check.py` pre-runs. |

No worker commits to git; every worker summary is verified by conductor re-execution (`dev-flow` §E4). If any worker loses content or causes a repeat pass, that task escalates to the main session.

---

## Stage Gates & Evidence

- **E0 (this file):** Operator approves increment scope, answers UI prototype questions, and approves `.venv` creation.
- **Inc 0 (UI Prototype):** Operator verdict on add-form layout, card display, Flow Execution scope, and Browse behavior.
- **E1:** Strict EARS requirements (`01-requirements.md`) with numeric thresholds (`3/3`), hostile-input `If` rows, negative controls (mutants), executed premises, and counted function slice.
- **E2:** Code-Wire graph (`graph-inc1.md`), `interfaces.md`, layered extraction in throwaway clone, `codewire_lint.py` clean (`not read=0`).
- **E3:** Code-free design & security review on graph + requirements + callers; 0 open BLOCKER/MAJOR; rulings file committed.
- **E4:** Parallel implementation (DeepSeek) ∥ independent test design + black-box ATs; RED verified on base, GREEN verified on tree, every E1 negative control executed in mutant battery (0 unruled survivors / 0 BAD).
- **E5:** Targeted suites + law guards + independent code/security review + real UI captures + `04-validation.md` + `trace_check.py` clean (0 gaps).
- **Batch end:** Sequential full-suite run, whole-batch extraction, `REQUIREMENTS.md` canon fold, `docs/s19-patching-guide.html` update, operator review page, and push only on approval.
