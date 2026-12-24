# TUI Design 0.8.0 Batch 4, increment 5 graph

The prototype is this graph only, written against commit `371168f58` and revised after dual-family E3 design & security review (`gemini-4-neon` `6337901c` + `claude-sonnet-5-5`, folding every BLOCKER/MAJOR/MINOR finding before implementation). Exactly three source files are touched (`<= 4` budget): `s19_app/tui/flow_screens.py`, `s19_app/tui/screens.py`, and `s19_app/tui/styles.tcss`. Zero frozen core engines are modified, `S19TuiApp.BINDINGS == 42` stays intact, `0` new `S19TuiApp` `self.*` attributes are added, C-7 presentational purity and C-17 literal markup safety hold across every sink, and all standing Flow Builder, FlowBlockEditScreen, width, and CSS isolation contracts stay intact.

Measured live geometry regimes (`app.size` basis; shell chrome = 4 rows, panel border-left = 1 col):
- `80x24` (`panel 79x20`): `compact_cards=True` (`app_h < 36`), `compact_h=True` (`app_h < 28`), `narrow_w=True` (`app_w < 100`, `KindChip.set_narrow(True)` sets `line_pad=0` -> 8 full labels fit in `71 <= 75 <= 77` cols with `pal_h=1, max_scroll_x=0`), `rpt_narrow=True` (`app_w < 112`, stacked zones `3+6+7 = 16 <= 17` rows keeping presets, matrix, title, contract, and Save/Cancel painted at scroll 0).
- `104x30` (`panel 103x26`): `compact_cards=True`, `compact_h=False`, `narrow_w=False`, `rpt_narrow=True` (unclips Report presets).
- `120x30` (`panel 119x26`) & `120x34` (`panel 119x30`): `compact_cards=True`, `compact_h=False`, `narrow_w=False`, `rpt_narrow=False` (3-zone desktop Report modal).
- `118x54` (`panel 117x50`), `200x44` (`panel 199x40`), `220x60` (`panel 219x56`): `compact_cards=False`, `compact_h=False`, `narrow_w=False`, `rpt_narrow=False` (`#flow_ref` capped at `64` cols; full cards + `k = 3` named separator rows untouched).

## Nodes

_KIND_LOOK
req: R-TB4.19
in: none
out: Mapping[str, Tuple[str, str, str, str]]
func: maps all 8 block kinds to `(glyph, label, colour, short_desc)` with `BLOCK_CHECK` on `CYAN` (`#7dd3fc`, 160.1 deg from `WAITING_HUMAN`) and `BLOCK_WRITE_OUT` on `LBLUE` (`#bbc8e8`, 176.6 deg from `WAITING_HUMAN`), moving both off verdict `GREEN` while keeping `BLOCK_CRC` on `CRC_FAMILY` (23.0 deg from `WAITING_HUMAN`)
examples: (T-1) `_KIND_LOOK[BLOCK_CHECK][2] == CYAN` and `_KIND_LOOK[BLOCK_WRITE_OUT][2] == LBLUE`; `_KIND_LOOK[BLOCK_CRC][2] == CRC_FAMILY`
module: s19_app/tui/flow_screens.py

flow_kind_look
req: R-TB4.19, R-TB4.20
in: str kind
out: Tuple[str, str, str, str]
func: returns `_KIND_LOOK.get(kind, ("·", kind.upper(), DGRAY, ""))` for single-source glyph and role-color continuity between Flow Builder and `FlowBlockEditScreen`
examples: (T-2) `flow_kind_look(BLOCK_CHECK) == ("✓", "CHECK", CYAN, "verifies addresses")`; unknown kind falls back to `("·", "CUSTOM", DGRAY, "")`
module: s19_app/tui/flow_screens.py

_S_MISSING
req: R-TB4.19
in: none
out: str
func: alert-red style `"bold " + RED` (`#fd8383`, 39.3 deg from `WAITING_HUMAN`) for unresolved `missing: <ref>` file origin annotations on cards
examples: (T-3) `_S_MISSING == "bold " + RED` and differs from `_S_DIM`
module: s19_app/tui/flow_screens.py

_card_lines
req: R-TB4.17, R-TB4.19
in: Sequence[FlowBlock] blocks; int index; int card_w; int rows_in; Optional[Text] annotation; bool annotation_row; bool selected; bool compact
out: List[Text]
func: builds one card of exact `card_w` cells (`cell_len`-clamped `row_text`) in full mode (`7 + 2*rows_in (+1)` lines) or compact mode (`6 (+1)` lines: top `#N`, glyph+label, primary `in · <label>` or `A <val_a> · in · B` or `<mode> · human`, isolated primary value row, optional annotation row, `out · <value>` on `out_row = height - 2`, and bottom border); styles `#N` in `LBLUE` ONLY when `isinstance(block, A2BBlock)` and `binding.source == A2B_INPUT_FLOW` (never regex/prefix on untrusted filenames), using only `_FLOW_STRUCTURE` glyphs
examples: (T-4) `compact=True` on a 4-block chain with annotations returns 7 lines of exact `card_w` cells preserving `in · doc` / `in · B` / `out`; typed `A2B_INPUT_FLOW` `#1` renders in `LBLUE` while literal FILE ref `#1.s19` renders in `VALUE`
module: s19_app/tui/flow_screens.py

pipeline_text
req: R-TB4.17, R-TB4.19
in: Sequence[FlowBlock] blocks; int card_w; int spare; Optional[Callable[[str], str]] resolver; Optional[int] selected_index; bool compact
out: Text
func: joins all `_card_lines(..., compact=compact)` horizontally with `───▶` cables aligned on `out_row = height - 2`, clamping multi-file annotation budget within `inner = card_w - 4`
examples: (T-5) `pipeline_text(blocks, 21, compact=True)` renders 6-row cards (7 with annotations) with every row equal `cell_len` and cables on `height - 2`
module: s19_app/tui/flow_screens.py

pipeline_card_x_span
req: R-TB4.18
in: int index; int count; int card_w; int spare
out: Optional[Tuple[int, int]]
func: computes 0-based horizontal `(start_x, end_x)` span of card `index` accounting for `CABLE_W` and `spare` cells, returning `None` when out of bounds
examples: (T-6) `pipeline_card_x_span(0, 3, 21, 0) == (0, 21)`; `pipeline_card_x_span(1, 3, 21, 1) == (26, 47)`; `pipeline_card_x_span(3, 3, 21, 0) is None`
module: s19_app/tui/flow_screens.py

KindChip.set_narrow
req: R-TB4.17
in: bool narrow
out: None
func: toggles `self._narrow` and sets `self.styles.line_pad = 0 if narrow else 1` so all 8 full palette chip labels fit on one unclipped row at `80x24` (`71 <= 75 <= 77` cells) without invalid TCSS `line-pad` declarations
examples: (T-7) `chip.set_narrow(True)` sets `styles.line_pad == 0`; `chip.set_narrow(False)` restores `line_pad == 1`
module: s19_app/tui/flow_screens.py

KindChip.get_content_width
req: R-TB4.17
in: Size container; Size viewport
out: int
func: returns exact `cell_len(self.label.plain)` when `self._narrow` is `True` (bypassing `Button`'s hardcoded `+ 2`), else delegates to `super().get_content_width(container, viewport)`
examples: (T-8) narrow `KindChip("≡ REPORT")` reports width `8` instead of `10`
module: s19_app/tui/flow_screens.py

FlowPipelineCanvas
req: R-TB4.18
in: none
out: Static
func: focusable (`can_focus = True`) pipeline canvas posting `CardClicked(index, activate)` and `KeyAction(action)` messages for keyboard card navigation, edit, and remove
examples: (T-9) `FlowPipelineCanvas(id="flow_pipeline").can_focus is True`
module: s19_app/tui/flow_screens.py

FlowPipelineCanvas._is_interactive
req: R-TB4.18
in: none
out: bool
func: returns `True` iff mounted, `_card_count > 0`, `self.display`, `self.region.area > 0`, `self.app.screen is self.screen` (no covering modal), and every ancestor has `display` truthy (blocks stale focus when `#screen_flow` is hidden)
examples: (T-10) returns `False` when `#screen_flow` is hidden, when a modal is open, or when `_card_count == 0`
module: s19_app/tui/flow_screens.py

FlowPipelineCanvas.on_click
req: R-TB4.18
in: events.Click event
out: None
func: guards with `_is_interactive()`, maps `event.x` via `pipeline_card_index_at`, calls `self.focus(scroll_visible=False)` (never jumping `scroll_x` on scrolled clicks), stops the event, and posts `CardClicked(idx, activate=event.chain >= 2)`
examples: (T-11) clicking card 5 while scrolled focuses `#flow_pipeline` without changing `scroll_x` and posts `CardClicked(4, activate=False)`
module: s19_app/tui/flow_screens.py

FlowPipelineCanvas.on_key
req: R-TB4.18
in: events.Key event
out: None
func: requires `self.has_focus and self._is_interactive()`, maps only `left`/`right`/`home`/`end`/`enter`/`delete`/`backspace` to `KeyAction`, calling `event.stop()` and `event.prevent_default()`; returns untouched for all other keys or when guard fails
examples: (T-12) pressing `right` on a focused 3-card canvas posts `KeyAction("next")`; pressing `right` when hidden or empty does not stop event or post
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.compose
req: R-TB4.17, R-TB4.18
in: none
out: ComposeResult
func: adds `.flow-palette-label` to the `"add block"` prefix `Label` so narrow regime hides only the prefix while preserving all 8 full `KindChip` widgets and standing focus order
examples: (T-13) `#flow_palette .flow-palette-label` hides below 100 terminal cols while all 8 chips remain visible
module: s19_app/tui/flow_screens.py

FlowBuilderPanel._is_compact_cards
req: R-TB4.17
in: none
out: bool
func: derives compact card mode from `app.size.height` (fallback `self.size.height`), returning `True` iff `0 < h < 36` (`80x24`, `104x30`, `120x30`, `120x34` compact; `120x36`, `200x44`, `118x54`, `220x60` full)
examples: (T-14) returns `True` at `80x24`/`104x30`/`120x34` and `False` at `120x36`/`200x44`/`118x54`/`220x60`
module: s19_app/tui/flow_screens.py

FlowBuilderPanel._refresh_blocks
req: R-TB4.17, R-TB4.18
in: none
out: None
func: passes `compact=self._is_compact_cards()` into `pipeline_text(...)` and updates `FlowPipelineCanvas` geometry
examples: (T-15) at `80x24`, `#flow_pipeline` paints 6-to-7-row cards; at `118x54`, full 11-to-14-row cards
module: s19_app/tui/flow_screens.py

FlowBuilderPanel._select_block_index
req: R-TB4.18
in: int index
out: None
func: selects 0-based `index`, syncs `#flow_pick` with `prevent(Input.Changed)`, updates `#flow_clip_status` without marking dirty, repaints `#flow_pipeline`, and calls `scroller.scroll_to(x=..., animate=False)` when `pipeline_card_x_span(index, ...)` lies outside the visible horizontal viewport
examples: (T-16) `_select_block_index(4)` on a 6-block chain at `80x24` sets `#flow_pick` to `"5"`, keeps `is_dirty is False`, and scrolls `#flow_pipeline_scroll` deterministically
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.on_flow_pipeline_canvas_card_clicked
req: R-TB4.18
in: FlowPipelineCanvas.CardClicked event
out: None
func: delegates selection to `_select_block_index(event.index)` and opens Edit on `event.activate`
examples: (T-17) single click selects card; double click selects and posts `EditRequested`
module: s19_app/tui/flow_screens.py

FlowBuilderPanel.on_flow_pipeline_canvas_key_action
req: R-TB4.18
in: FlowPipelineCanvas.KeyAction event
out: None
func: handles `prev`/`next`/`first`/`last` (clamped to `[0, count - 1]`; when unselected `next`/`first` selects `0` and `prev`/`last` selects `count - 1`) and `edit`/`remove` (acting ONLY when `_selected_block_idx` is already set so Delete never removes an unselected block)
examples: (T-18) `next` moves `None -> 0 -> 1` and clamps at `count - 1`; `remove` when `_selected_block_idx is None` is a no-op; `edit`/`remove` when selected posts `EditRequested`/`RemoveRequested`
module: s19_app/tui/flow_screens.py

FlowBuilderPanel._apply_layout
req: R-TB4.17
in: none
out: None
func: derives `compact_cards` (`0 < app_h < 36`), `compact_h` (`0 < app_h < 28`), and `narrow_w` (`0 < app_w < 100`) from `app.size`, stores `(rail, ribbon, compact_cards, compact_h, narrow_w)` in `_layout_key` (preserving `[0]=rail`, `[1]=ribbon`), toggles `.flow-compact-h` / `.flow-narrow-w` on `self` and `KindChip.set_narrow(narrow_w)`, and repaints cards on any change
examples: (T-19) resizing `118x54 -> 80x24 -> 118x54` activates compact cards + 1-row narrow palette + collapsed margins at `80x24` and restores full desktop layout on return
module: s19_app/tui/flow_screens.py

FlowBlockEditScreen.BINDINGS
req: R-TB4.20
in: none
out: list[Binding]
func: binds `escape -> cancel` and `Binding("alt+s", "save", "Save", show=False, priority=True)` so `alt+s` saves cleanly even from focused `Input`, `Select`, or `DataTable`
examples: (T-20) pressing `alt+s` in focused `#flow_edit_ref` leaves Input value free of stray `"s"` and submits save
module: s19_app/tui/screens.py

FlowBlockEditScreen.compose
req: R-TB4.20
in: none
out: ComposeResult
func: builds `Text(f"EDIT BLOCK #{self._index + 1} — ")` + `Text(f"{glyph} {safe_text(self._block.kind).plain.upper()}", style=role_color)` from `flow_kind_look` (no `"bold"` in Rich span so `TC-B102-FB-06` passes; keeps `block.kind` so `TC-B102-FB-01` passes), omits `browse=True` on `WriteOutBlock`, and composes `#flow_edit_rpt_zones` for narrow reflow
examples: (T-21) `WriteOutBlock` modal has 0 `#flow_edit_browse` widgets; all 8 kinds render `EDIT BLOCK #<n> — <glyph> <KIND>` with Calm Dark role color and 0 forbidden markup spans
module: s19_app/tui/screens.py

FlowBlockEditScreen.on_mount
req: R-TB4.20
in: none
out: None
func: toggles `.rpt-modal-narrow` on both `#block_edit_dialog` and `#flow_edit_rpt_zones` (if present) when `app.size.width < 112` (unclipping Report modal at `80x24` and `104x30` while preserving 3-column desktop at `120x30+`)
examples: (T-22) opening `ReportBlock` edit modal at `80x24` or `104x30` sets `.rpt-modal-narrow`; at `120x30` keeps 3-column layout
module: s19_app/tui/screens.py

FlowBlockEditScreen.on_resize
req: R-TB4.20
in: none
out: None
func: syncs `.rpt-modal-narrow` on both `#block_edit_dialog` and `#flow_edit_rpt_zones` (if present) whenever terminal width crosses 112 columns
examples: (T-23) resizing an open `ReportBlock` modal between `120x30` and `80x24` switches reflow cleanly
module: s19_app/tui/screens.py

FlowBlockEditScreen.action_save
req: R-TB4.20
in: none
out: None
func: returns immediately if `self.app.screen is not self` (guarding against child `FileRefChooserScreen`), else delegates `alt+s` to `self._save()`
examples: (T-24) `alt+s` while `FileRefChooserScreen` covers `FlowBlockEditScreen` is a no-op; on top-most edit dialog validates and saves
module: s19_app/tui/screens.py

b4_flow_builder_modal_css
req: R-TB4.17, R-TB4.18, R-TB4.20
in: none
out: styles.tcss rules
func: appends Calm Dark token-only CSS (zero raw hexes, strictly respecting `_stray_flow_selectors`): `#flow_panel.flow-compact-h` margin collapse, `#flow_panel.flow-narrow-w` hidden `.flow-palette-label` + 1-row tight `.kind-chip` spacing (`#flow_palette_report { margin-right: 0; }`), `#flow_panel #flow_ref { max-width: 64; }`, `#flow_panel #flow_pipeline_scroll:focus-within { border: round $accent-calm; }`, `#block_edit_dialog.report-f2-dialog.rpt-modal-narrow` 23-row compact frame (0 `#flow_*` IDs), and `#flow_edit_rpt_zones.rpt-modal-narrow` 16/17-row vertical zone stack (keeping all 4 presets at `max_scroll_x == 0`, matrix, title, contract, and Save/Cancel painted at `80x24` scroll 0)
examples: (T-25) `_stray_flow_selectors` passes, `tui_lint --strict` 0E/0W, `80x24` palette `height == 1`/`max_scroll_x == 0`, `#flow_run` inside `#flow_panel` at scroll 0, `#flow_ref <= 64` at `200x44`, and `ReportBlock` presets/title/contract/Save/Cancel unclipped at `80x24` and `104x30`
module: s19_app/tui/styles.tcss
