# Shared Interfaces — Batch `2026-12-06-flow-a2l-ref` (Pinned by Conductor)

Workers MUST follow these exact widget IDs, CSS class names, function signatures, and exact copy strings. Propose changes here; never diverge silently.

## 1. Flow Builder Add Form (`s19_app/tui/flow_screens.py` + `styles.tcss`)

- **Row container:** `Horizontal(id="flow_a2l_row")` mounted inside `.flow-add-fields` directly before `#flow_ext_row`.
  - Displayed (`display = True`) **iff** `kind in (BLOCK_SOURCE, BLOCK_PATCH)`.
- **Child widget IDs (pinned for tests & Browse):**
  - Label: `Label("A2L default", id="flow_a2l_label", classes="flow-field-label flow-a2l-default")`
    - On `BLOCK_SOURCE`: text `"A2L default"`, class `flow-a2l-default` (color `#7dd3fc`, bold).
    - On `BLOCK_PATCH`: text `"A2L override"`, class `flow-a2l-override` (color `#b565f3`, bold).
  - Input: `OsClipboardInput(placeholder=..., id="flow_a2l_ref", classes="flow-a2l-default", compact=True)`
    - On `BLOCK_SOURCE`: placeholder `"optional flow default, e.g. firmware.a2l"`, class `flow-a2l-default` (`border-left: thick #7dd3fc`).
    - On `BLOCK_PATCH`: placeholder `"optional per-patch override (blank inherits LOAD A2L)"`, class `flow-a2l-override` (`border-left: thick #b565f3`).
  - Browse chip: `FlowChip("Browse", id="flow_a2l_browse", classes="flow-browse flow-a2l-default")` (toggles `flow-a2l-override` on `BLOCK_PATCH`).
- **Browse map (`_BROWSE_INPUTS`):** `"flow_a2l_browse": "#flow_a2l_ref"`.
- **NUL check (`_ADD_PATH_INPUTS`):**
  - `BLOCK_SOURCE`: `(("#flow_ref", "image file"), ("#flow_a2l_ref", "A2L default"))`
  - `BLOCK_PATCH`: `(("#flow_ref", "change doc"), ("#flow_a2l_ref", "A2L override"))`
  - Refusal line (produced by `nul_add_refusal` unchanged formula):
    `Add refused: [FLOW-UNSAFE-REF] <LOAD or PATCH> <A2L default or A2L override> holds a NUL character - not a path`
- **Block builder signature:**
  ```python
  def _make_flow_block(
      kind: str,
      ref: str,
      gating: str = CHECK_GATING_ADVISORY,
      a2l_ref: Optional[str] = None,
  ) -> Optional[FlowBlock]:
  ```
  - Trims `a2l_ref`: `clean_a2l = a2l_ref.strip() if a2l_ref else ""`; passes `a2l_ref=clean_a2l or None` to `SourceBlock` / `PatchBlock` (ignored for other kinds).

## 2. Flow Builder Card & Origin Painting (`s19_app/tui/flow_screens.py`)

- **Helper signature:**
  ```python
  def _nearest_upstream_source_a2l(
      blocks: Sequence[FlowBlock], index: int
  ) -> Optional[Tuple[int, str]]:
  ```
  - Walks `j` from `index - 1` down to `0`; returns `(j + 1, b.a2l_ref)` for the **nearest** upstream `SourceBlock` carrying a truthy `a2l_ref`, else `None` (matches frozen `flow_execution_service.py:362-394`, where a `SourceBlock` without `a2l_ref` does NOT clear `declared_a2l`, `E3-R1`).
- **Card A2L rows (only painted when applicable; zero height growth when no card has A2L):**
  - `SourceBlock` with `a2l_ref`: label `"in · a2l default"` (`CYAN`), value `clip_tail(safe_text(a2l_ref).plain, inner)` (`bold CYAN`).
  - `PatchBlock` with `a2l_ref`: label `"in · a2l override"` (`PURPLE`), value `clip_tail(safe_text(a2l_ref).plain, inner)` (`bold PURPLE`).
  - `PatchBlock` without `a2l_ref` and `_nearest_upstream_source_a2l` returns `(n, ref)`: label `"in · a2l inherit"` (`DGRAY`), value preserves fixed prefix `f"← #{n} "` + `clip_tail(safe_text(ref).plain, max(1, inner - len(prefix)))` clamped to `<= inner` (`LBLUE`, `E3-R5`).
- **Stacked origin lines (when `resolver is not None`; every line STRICTLY `<= inner`, `E3-R4`):**
  - Each card produces a `List[Text]` of origin lines; chain height allocates `max(len(origins) for card)` origin rows (1 row when no card carries explicit `a2l_ref`, identical to shipped shape).
  - Primary read ref (`file`, `doc`, `tpl`, `A`/`B`) keeps exact shipped `_card_annotation` format (`↳ <source>: <ref>` dim or `missing: <ref>` bold `DGRAY`).
  - Explicit `a2l_ref` adds its own origin line strictly bounded to `<= inner`:
    - Resolved: `prefix = "↳ a2l "` (`CYAN` for LOAD, `PURPLE` for PATCH); if `inner > len(prefix) + 1`, append `clip_head(f"{source}: {safe_text(a2l_ref).plain}", inner - len(prefix))` (`LBLUE` for LOAD, `PURPLE` for PATCH); else `clip_head(prefix + f"{source}: {plain}", inner)`.
    - Missing: `prefix = "✗ missing a2l: "` (`bold RED`); if `inner > len(prefix) + 1`, append `clip_tail(safe_text(a2l_ref).plain, inner - len(prefix))` (`bold RED`); else `clip_head(prefix + plain, inner)`.

## 3. Edit Block Modal (`s19_app/tui/screens.py` + `styles.tcss`)

- **Widget IDs & `_ref_row` signature (for `SourceBlock` and `PatchBlock` only, `E3-R3`):**
  - `_ref_row(self, label, value, input_id, placeholder, *, browse=False, browse_id=None, role_class="")`: defaults `browse_id` to existing rule when `None` (backward-compatible), applies `role_class` to label, input (`edit-a2l-input {role_class}`), and browse chip when non-empty.
  - Input: `id="flow_edit_a2l_ref"` (`role_class="edit-a2l-default"` on `SourceBlock`, `"edit-a2l-override"` on `PatchBlock`).
  - Browse chip: `id="flow_edit_a2l_browse"` (passed via `browse_id="flow_edit_a2l_browse"`).
  - `on_button_pressed`: explicit `if button_id == "flow_edit_a2l_browse": self._browse_ref("flow_edit_a2l_ref"); return` **before** the generic `endswith("_browse")` branch (`E3-R3`).
  - Label text: `"A2L default"` (`SourceBlock`) / `"A2L override"` (`PatchBlock`).
  - Hint line: `Static("Leave A2L blank to remove a2l_ref on Save.", classes="edit-a2l-hint", markup=False)`.
- **Wire merge (`_candidate_wire`, `E3-R7`):**
  - Checks `"\x00" in raw_a2l` BEFORE `strip()`/`pop` → refuses with `f"Edit refused: [{fps.FLOW_UNSAFE_REF}] {kind_label} {role_label} holds a NUL character - not a path"`.
  - If `raw_a2l.strip()` is non-empty: `candidate["a2l_ref"] = raw_a2l.strip()`.
  - If blank: `candidate.pop("a2l_ref", None)`.
  - Preserves all unexposed keys (`file_type`, `fmt`, etc.) via merge over `flow_to_dict` original.

## 4. Flow Execution (`s19_app/tui/flow_screens.py`, `E3-R5` / `E3-R6`)

- Pure shared helper `_fx_card_a2l_text(blocks: Sequence[FlowBlock], j: int, inner: int) -> Optional[Text]`:
  - `SourceBlock` with `a2l_ref`: `"a2l "` (`CYAN`) + `clip_tail(safe_text(a2l_ref).plain, max(1, inner - 4))` (`bold CYAN`), clamped `<= inner`.
  - `PatchBlock` with `a2l_ref`: `"a2l "` (`PURPLE`) + `clip_tail(safe_text(a2l_ref).plain, max(1, inner - 4))` (`bold PURPLE`), clamped `<= inner`.
  - `PatchBlock` without `a2l_ref` and `_nearest_upstream_source_a2l(blocks, j)` returns `(n, ref)`: `prefix = f"a2l ← #{n} "` + `clip_tail(safe_text(ref).plain, max(1, inner - len(prefix)))` clamped `<= inner` (`LBLUE`).
  - Else `None`.
- `_lane_height(index)` returns `base + 1` iff any block in lane `index` is a `SourceBlock` or `PatchBlock` with non-empty `a2l_ref` (unchanged for lanes with zero `a2l_ref`).
- `_card_widget` mounts one read-only `Static(a2l_text, classes="fx-card-note fx-card-a2l nowrap-pipeline")` directly before `.fx-card-status` when `_fx_card_a2l_text` is non-None.
- `_repaint_lane(index)` updates every card's `.fx-card-a2l` `Static` (if present) using `_fx_card_a2l_text(blocks, j, inner)` so resize recalculations match `lane_paint_plain`.
- `lane_paint_plain(lane_index)` appends `_fx_card_a2l_text(blocks, j, inner).plain` before the status row when non-None.

## 5. Stylesheet & Help Copy (`styles.tcss`, `window_help.py`, `E3-R2` / `E3-R9`)

- `styles.tcss`: append all new rules at the **end of the file**.
  - Flow Builder rules MUST begin with `#flow_panel`.
  - Edit Block modal rules MUST begin with `#block_edit_dialog` and MUST NOT include `#flow_` in any selector (`test_tc_b97_flow_css_shared_rules_byte_equal_and_section_scoped`).
  - Fix `#block_edit_dialog .flow-edit-line Input { height: 1; border: none; padding: 0 1; background: $odd-row; }` AND `#block_edit_dialog .flow-edit-line Input:focus { background: $rule; }` so 1-row edit inputs render text cleanly with visible focus.
- `window_help.py`: add **two separate** `label — effect` entries in `WINDOW_HELP_SECTIONS["flow"]["steps"]` **after step 19** (`"External path — ..."`, preserving `FLOW_STEPS` index pins `1, 5, 12, 17, 18, 19`):
  - `"A2L default — optional A2L file on a load block; sets the default symbol context for downstream patch blocks."`
  - `"A2L override — optional A2L file on a patch block; overrides the load block's A2L for that patch block only."`
  - Update `_PINNED_STEP_COUNTS["flow"]` in `tests/test_window_usage_help.py` from `59` to `61` (`E3-R2`).
