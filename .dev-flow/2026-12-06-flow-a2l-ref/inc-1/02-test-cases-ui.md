# INC 1 — Flow Builder A2L Reference Input (Variant C): UI test cases (E2, UI tester)

Author: UI tester (E2). One row per alternative of every active requirement (`R-FB-ADD.17`, `R-FB-A2L.1`…`.18`). Case format `<requirement id>/<n>`; test names are batch-scoped `test_tc_fb_a2l_<nn>_…`; Scope is `full` when the product itself paints/produces what the test asserts (rendered `Text` spans / real widget state / product route), `partial` when the test can only assert a proxy (e.g. a CSS class in place of the painted hue). Expected values are never retyped: label/role copy and `#fd8383` / `#7dd3fc` / `#b565f3` / `#bbc8e8` come from `interfaces.md`; refs come from committed fixtures or `b97_fixtures.py`.

Files: `tests/test_fb_a2l_ui.py` (add form, card, edit modal, execution, help — unit/UI) — exact `test_b<NN>_…` file name is assigned at E3.

**ID citation law (E3).** The `test_tc_fb_a2l_<nn>_…` stem encodes the `TC-FB-A2L-<nn>` group, not the requirement, so each test function's docstring must name the requirement id(s) it pins (`R-FB-ADD.17`, `R-FB-A2L.<n>`) exactly as batch-102 does in `tests/test_b102_flow_block_edit.py`. `trace_check.py` resolves the TEST check against the normalised text of the file, so a case whose requirement id appears nowhere under `tests/` leaves a `TEST` gap even when every assertion passes. Each TC stem maps 1:1 to the case rows below (`TC-FB-A2L-00` … `-18`). **Ranges do not resolve:** writing `R-FB-A2L.1 .. R-FB-A2L.18` satisfies only `.1` and `.18` — every one of the 19 ids must appear literally at least once in the group's docstrings (the same applies to the three `AT-FB-A2L-0<n>` ids in the AT file).

## Cases

| Case | Example | Test | Scope |
|---|---|---|---|
| R-FB-ADD.17/1 | TC-FB-A2L-01 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[source]` — LOAD shows `#flow_a2l_row` and `#flow_a2l_ref` (`display == True`) | full |
| R-FB-ADD.17/2 | TC-FB-A2L-02 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[patch]` — PATCH shows `#flow_a2l_row` and `#flow_a2l_ref` | full |
| R-FB-ADD.17/3 | TC-FB-A2L-00 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[check]` — CHECK hides `#flow_a2l_row` (`display == False`) | full |
| R-FB-ADD.17/4 | TC-FB-A2L-00 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[crc]` — CRC hides `#flow_a2l_row` | full |
| R-FB-ADD.17/5 | TC-FB-A2L-00 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[write-out]` — WRITE-OUT hides `#flow_a2l_row` | full |
| R-FB-ADD.17/6 | TC-FB-A2L-00 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[a2b-diff]` — A2B-DIFF hides `#flow_a2l_row` | full |
| R-FB-ADD.17/7 | TC-FB-A2L-00 | `test_tc_fb_a2l_00_a2l_row_shown_only_for_source_and_patch[ext-step]` — EXT-STEP hides `#flow_a2l_row` | full |
| R-FB-A2L.1/1 | TC-FB-A2L-01 | `test_tc_fb_a2l_01_source_shows_a2l_default_label_in_cyan` — LOAD label text equals `A2L default` | full |
| R-FB-A2L.1/2 | TC-FB-A2L-01 | `test_tc_fb_a2l_01_source_shows_a2l_default_label_in_cyan` — LOAD label/input painted foreground hue within 4° of `#7dd3fc` (span colour, not CSS class) | full |
| R-FB-A2L.1/3 | TC-FB-A2L-01 | `test_tc_fb_a2l_01_source_shows_a2l_default_label_in_cyan` — `#flow_a2l_browse` visible on LOAD | full |
| R-FB-A2L.2/1 | TC-FB-A2L-02 | `test_tc_fb_a2l_02_patch_shows_a2l_override_label_in_purple` — PATCH label text equals `A2L override` | full |
| R-FB-A2L.2/2 | TC-FB-A2L-02 | `test_tc_fb_a2l_02_patch_shows_a2l_override_label_in_purple` — PATCH label/input painted foreground hue within 4° of `#b565f3` | full |
| R-FB-A2L.2/3 | TC-FB-A2L-02 | `test_tc_fb_a2l_02_patch_shows_a2l_override_label_in_purple` — `#flow_a2l_browse` visible on PATCH | full |
| R-FB-A2L.3/1 | TC-FB-A2L-03 | `test_tc_fb_a2l_03_make_flow_block_trims_the_a2l_ref` — LOAD with `"  firmware.a2l  "` → `SourceBlock.a2l_ref == "firmware.a2l"` (layer-0 helper; full add-form flow in `AT-FB-A2L-01`) | partial |
| R-FB-A2L.3/2 | TC-FB-A2L-03 | `test_tc_fb_a2l_03_make_flow_block_trims_the_a2l_ref` — PATCH with `"  firmware.a2l  "` → `PatchBlock.a2l_ref == "firmware.a2l"` (layer-0 helper; full add-form flow in `AT-FB-A2L-01`) | partial |
| R-FB-A2L.4/1 | TC-FB-A2L-04 | `test_tc_fb_a2l_04_make_flow_block_stores_none_for_a_blank_a2l_ref` — LOAD `""` → `a2l_ref is None` and `flow_to_dict` omits `"a2l_ref"` | full |
| R-FB-A2L.4/2 | TC-FB-A2L-04 | `test_tc_fb_a2l_04_make_flow_block_stores_none_for_a_blank_a2l_ref` — LOAD `"   "` → `a2l_ref is None`, `"a2l_ref"` omitted | full |
| R-FB-A2L.4/3 | TC-FB-A2L-04 | `test_tc_fb_a2l_04_make_flow_block_stores_none_for_a_blank_a2l_ref` — PATCH `""` → `a2l_ref is None`, `"a2l_ref"` omitted | full |
| R-FB-A2L.4/4 | TC-FB-A2L-04 | `test_tc_fb_a2l_04_make_flow_block_stores_none_for_a_blank_a2l_ref` — PATCH `"   "` → `a2l_ref is None`, `"a2l_ref"` omitted | full |
| R-FB-A2L.5/1 | TC-FB-A2L-05 | `test_tc_fb_a2l_05_add_clears_the_a2l_input` — after successful Add of LOAD, `#flow_a2l_ref.value == ""` | full |
| R-FB-A2L.5/2 | TC-FB-A2L-05 | `test_tc_fb_a2l_05_add_clears_the_a2l_input` — after successful Add of PATCH, `#flow_a2l_ref.value == ""` | full |
| R-FB-A2L.6/1 | TC-FB-A2L-06 | `test_tc_fb_a2l_06_nul_a2l_in_the_add_form_refuses` — LOAD `"bad\x00.a2l"` → chain length unchanged, exact `Add refused: [FLOW-UNSAFE-REF] LOAD A2L default holds a NUL character - not a path`, raw NUL never echoed | full |
| R-FB-A2L.6/2 | TC-FB-A2L-06 | `test_tc_fb_a2l_06_nul_a2l_in_the_add_form_refuses` — PATCH `"bad\x00.a2l"` → `… PATCH A2L override holds a NUL character - not a path` | full |
| R-FB-A2L.7/1 | TC-FB-A2L-07 | `test_tc_fb_a2l_07_browse_writes_the_picked_ref_without_mutating_the_chain` — `#flow_a2l_browse` opens `FileRefChooserScreen`, picked ref lands in `#flow_a2l_ref`, block count unchanged until Add | full |
| R-FB-A2L.7/2 | TC-FB-A2L-07 | `test_tc_fb_a2l_07_browse_writes_the_picked_ref_without_mutating_the_chain` — `#flow_edit_a2l_browse` posts `BrowseRequested("#flow_edit_a2l_ref")`, picked ref lands in `#flow_edit_a2l_ref`, chain unchanged until Save | full |
| R-FB-A2L.8/1 | TC-FB-A2L-08 | `test_tc_fb_a2l_08_source_card_paints_a2l_default_in_cyan` — LOAD card shows `in · a2l default` | full |
| R-FB-A2L.8/2 | TC-FB-A2L-08 | `test_tc_fb_a2l_08_source_card_paints_a2l_default_in_cyan` — LOAD card paints the ref text `firmware.a2l` | full |
| R-FB-A2L.8/3 | TC-FB-A2L-08 | `test_tc_fb_a2l_08_source_card_paints_a2l_default_in_cyan` — span fg hue within 4° of `#7dd3fc`; when `a2l_ref is None` the row is absent (zero height growth) | full |
| R-FB-A2L.9/1 | TC-FB-A2L-09 | `test_tc_fb_a2l_09_patch_card_paints_a2l_override_in_purple` — PATCH card shows `in · a2l override` | full |
| R-FB-A2L.9/2 | TC-FB-A2L-09 | `test_tc_fb_a2l_09_patch_card_paints_a2l_override_in_purple` — PATCH card paints the ref text `cal_override.a2l` | full |
| R-FB-A2L.9/3 | TC-FB-A2L-09 | `test_tc_fb_a2l_09_patch_card_paints_a2l_override_in_purple` — span fg hue within 4° of `#b565f3` | full |
| R-FB-A2L.10/1 | TC-FB-A2L-10 | `test_tc_fb_a2l_10_patch_inherits_the_nearest_upstream_load_a2l` — LOAD #1 `firmware.a2l` + PATCH #2 (None) → PATCH card shows `in · a2l inherit` (label `DGRAY`) with `← #1 firmware.a2l` in `#bbc8e8` (`LBLUE`) | full |
| R-FB-A2L.10/2 | TC-FB-A2L-10 | `test_tc_fb_a2l_10_patch_inherits_the_nearest_upstream_load_a2l` — LOAD #1 (A2L) + LOAD #3 (None) + PATCH #4 (None) → PATCH #4 still inherits LOAD #1 (`E3-R1`, matching frozen `flow_execution_service.py:362-394`) | full |
| R-FB-A2L.10/3 | TC-FB-A2L-10 | `test_tc_fb_a2l_10_patch_inherits_the_nearest_upstream_load_a2l` — PATCH with its own override shows `in · a2l override`, not inherit; narrow `card_w=21` preserves `← #1 ` prefix on long ref (`E3-R5`) | full |
| R-FB-A2L.11/1 | TC-FB-A2L-11 | `test_tc_fb_a2l_11_card_origin_lines_stack_one_per_read_ref` — LOAD (`image_ref` + `a2l_ref`, both in project) → `↳ project: firmware.s19` and `↳ a2l project: firmware.a2l` on distinct rows (layer-0 helper; live painted card in `AT-FB-A2L-01`) | partial |
| R-FB-A2L.11/2 | TC-FB-A2L-11 | `test_tc_fb_a2l_11_card_origin_lines_stack_one_per_read_ref` — PATCH same; cards without A2L stay single-line (layer-0 helper; live painted card in `AT-FB-A2L-01`) | partial |
| R-FB-A2L.12/1 | TC-FB-A2L-12 | `test_tc_fb_a2l_12_missing_a2l_paints_bold_red` — LOAD `missing_cal.a2l` missing → line starts `✗ missing a2l: missing_cal.a2l`, strictly `<= inner`, bold `#fd8383` (layer-0 helper; live compositor red in `AT-FB-A2L-03`) | partial |
| R-FB-A2L.12/2 | TC-FB-A2L-12 | `test_tc_fb_a2l_12_missing_a2l_paints_bold_red` — PATCH missing `a2l_ref` → same `✗ missing a2l:` bold `#fd8383` (layer-0 helper; live compositor red in `AT-FB-A2L-03`) | partial |
| R-FB-A2L.13/1 | TC-FB-A2L-13 | `test_tc_fb_a2l_13_edit_prefills_saves_and_preserves_unexposed_fields` — open on LOAD (`a2l_ref="firmware.a2l"`) → `#flow_edit_a2l_ref.value == "firmware.a2l"`, label `A2L default` cyan, edit to `new.a2l` saves, `file_type="hex"` preserved | full |
| R-FB-A2L.13/2 | TC-FB-A2L-13 | `test_tc_fb_a2l_13_edit_prefills_saves_and_preserves_unexposed_fields` — PATCH: prefill matches, label `A2L override` purple, edit saves `block.a2l_ref` | full |
| R-FB-A2L.14/1 | TC-FB-A2L-14 | `test_tc_fb_a2l_14_edit_blank_removes_a2l_ref` — LOAD clear `"firmware.a2l"` to `""`/`"   "` → saves with `a2l_ref is None`, `"a2l_ref" not in flow_to_dict(...)` | full |
| R-FB-A2L.14/2 | TC-FB-A2L-14 | `test_tc_fb_a2l_14_edit_blank_removes_a2l_ref` — PATCH clear → `a2l_ref is None`, `"a2l_ref"` absent | full |
| R-FB-A2L.15/1 | TC-FB-A2L-15 | `test_tc_fb_a2l_15_edit_refuses_hostile_a2l_paths` — `"bad\x00.a2l"` → modal stays open, `#block_edit_refusal` non-empty, chain unchanged | full |
| R-FB-A2L.15/2 | TC-FB-A2L-15 | `test_tc_fb_a2l_15_edit_refuses_hostile_a2l_paths` — `"../escape.a2l"` → refused, modal open, chain unchanged | full |
| R-FB-A2L.15/3 | TC-FB-A2L-15 | `test_tc_fb_a2l_15_edit_refuses_hostile_a2l_paths` — `"C:drive.a2l"` → refused, modal open, chain unchanged | full |
| R-FB-A2L.16/1 | TC-FB-A2L-16 | `test_tc_fb_a2l_16_execution_lane_paints_a2l_badges_and_grows_height` — LOAD default lane paints `a2l <ref>` cyan, height `base + 1` | full |
| R-FB-A2L.16/2 | TC-FB-A2L-16 | `test_tc_fb_a2l_16_execution_lane_paints_a2l_badges_and_grows_height` — PATCH override lane paints `a2l <ref>` purple | full |
| R-FB-A2L.16/3 | TC-FB-A2L-16 | `test_tc_fb_a2l_16_execution_lane_paints_a2l_badges_and_grows_height` — PATCH inherit lane paints `a2l ← #<n> <ref>` light blue | full |
| R-FB-A2L.16/4 | TC-FB-A2L-16 | `test_tc_fb_a2l_16_execution_lane_paints_a2l_badges_and_grows_height` — regression lane with no A2L keeps base height (no status line clipped) | full |
| R-FB-A2L.17/1 | TC-FB-A2L-17 | `test_tc_fb_a2l_17_hostile_a2l_renders_literally_on_all_surfaces` — `FlowBuilderPanel` with `HOSTILE_CONTENT + HOSTILE_C1` in `a2l_ref` → 0 `MarkupError`, 0 foreign span colors/links/actions, 0 C0/C1 chars | full |
| R-FB-A2L.17/2 | TC-FB-A2L-17 | `test_tc_fb_a2l_17_hostile_a2l_renders_literally_on_all_surfaces` — `FlowBlockEditScreen` same | full |
| R-FB-A2L.17/3 | TC-FB-A2L-17 | `test_tc_fb_a2l_17_hostile_a2l_renders_literally_on_all_surfaces` — `FlowExecutionPanel` same | full |
| R-FB-A2L.18/1 | TC-FB-A2L-18 | `test_tc_fb_a2l_18_help_documents_a2l_and_edit_inputs_paint_unclipped` — `WINDOW_HELP_SECTIONS["flow"]` names `A2L default` and `A2L override` (passes `test_window_usage_help.py` + `test_b101_help_legend_docs.py`) | full |
| R-FB-A2L.18/2 | TC-FB-A2L-18 | `test_tc_fb_a2l_18_help_documents_a2l_and_edit_inputs_paint_unclipped` — `#flow_edit_ref` and `#flow_edit_a2l_ref` paint their value text on a 1-row line (`region.height == 1`, zero `╭` clipping) | full |

**Count:** 54 cases over 19 active requirements (`R-FB-ADD.17` 7 cases for the 7 block kinds; `R-FB-A2L.1` 3, `.2` 3, `.3` 2, `.4` 4, `.5` 2, `.6` 2, `.7` 2, `.8` 3, `.9` 3, `.10` 3, `.11` 2, `.12` 2, `.13` 2, `.14` 2, `.15` 3, `.16` 4, `.17` 3, `.18` 2). Test-name stem `test_tc_fb_a2l_<nn>_…` is batch-scoped to `TC-FB-A2L-<nn>` (letter-initial, outside the `AT`/`TC` global pool per `AT-TC-REGISTRY-SPEC.md` §2.3).

**Negative controls (per file).** Every row above names the mutant that turns it RED in `01-requirements.md` ("Negative control planned for E4"); the mutually exclusive pairs make the suite self-checking, e.g. LOAD `A2L default`/cyan vs PATCH `A2L override`/purple (`.1` vs `.2`), override-vs-inherit (`.9` vs `.10`), add-NUL vs edit-NUL (`.6` vs `.15`), and multi-LOAD inheritance LOAD #1 → LOAD #3 (None) → PATCH #4 vs no-A2L LOAD (`.10/1` vs `.10/2`, per `E3-R1`). `.4` passes trivially on base, so its discriminating power comes only paired with `.3` (whitespace normalisation).
