# Code-Wire — Inc 1 — Flow Builder A2L Reference Input (Variant C)

Graph of the Flow Builder A2L reference slice (`R-FB-ADD.17`, `R-FB-A2L.1`..`.18`). Requirements: `../01-requirements.md`. Interfaces: `../../interfaces.md`. Owner groups: G1-flow (`s19_app/tui/flow_screens.py`), G2-modal (`s19_app/tui/screens.py`), G3-css-help (`s19_app/tui/styles.tcss`, `s19_app/tui/window_help.py`).

## Nodes

_make_flow_block
req: R-FB-A2L.3, R-FB-A2L.4
in: str kind; str ref; str gating = CHECK_GATING_ADVISORY; str? a2l_ref = None
out: FlowBlock? block
func: changed (G1-flow). Constructs a SourceBlock or PatchBlock with trimmed non-empty `a2l_ref` (or `None` when blank/whitespace), keeping all other block kinds unchanged.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-03) kind `"source"`, ref `"firmware.s19"`, a2l_ref `"  firmware.a2l  "` → `SourceBlock` with a2l_ref `"firmware.a2l"`
examples: (TC-FB-A2L-04) kind `"patch"`, ref `"p.json"`, a2l_ref `"   "` → `PatchBlock` with a2l_ref `None`

nul_add_refusal
req: R-FB-A2L.6
in: str kind; Mapping[str, str] values
out: str? refusal
func: changed (G1-flow). Checks `_ADD_PATH_INPUTS[kind]` in form order, including `#flow_a2l_ref` labeled `"A2L default"` (LOAD) and `"A2L override"` (PATCH); returns the `FLOW-UNSAFE-REF` line on NUL without echoing the value.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-06) kind `"source"`, values `#flow_a2l_ref` = `"bad\x00.a2l"` → refusal `"Add refused: [FLOW-UNSAFE-REF] LOAD A2L default holds a NUL character - not a path"`
examples: (TC-FB-A2L-06) kind `"patch"`, values `#flow_a2l_ref` = `"bad\x00.a2l"` → refusal `"Add refused: [FLOW-UNSAFE-REF] PATCH A2L override holds a NUL character - not a path"`

_nearest_upstream_source_a2l
req: R-FB-A2L.10, R-FB-A2L.16
in: Sequence[FlowBlock] blocks; int index
out: tuple(int load_num, str a2l_ref)? inherited
func: new pure helper (G1-flow, E3-R1). Scans backward from `index - 1` to `0` for the nearest upstream `SourceBlock` carrying a non-empty `a2l_ref` (matching frozen `flow_execution_service.py:362-394`); returns `(j + 1, b.a2l_ref)` or `None`.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-10) LOAD #1 (`a2l_ref="firmware.a2l"`) then PATCH #2 (`a2l_ref=None`) → `1`, `"firmware.a2l"`
examples: (TC-FB-A2L-10) LOAD #1 (`a2l_ref="firmware.a2l"`), LOAD #3 (`a2l_ref=None`), PATCH #4 (`a2l_ref=None`) → `1`, `"firmware.a2l"`

_card_annotations
req: R-FB-A2L.11, R-FB-A2L.12, R-FB-A2L.17
in: FlowBlock block; (Callable) str->str resolver; int width
out: list[Text] lines
func: new pure helper replacing single-line join for A2L cards (G1-flow, E3-R4). Produces one origin line per read ref strictly bounded to `<= width`: primary ref keeps shipped `_card_annotation` format; explicit `a2l_ref` appends `"↳ a2l <source>: <ref>"` (cyan/lblue or purple) or `"✗ missing a2l: <ref>"` (bold `#fd8383`); every ref rides `safe_text`.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-11) LOAD (`image_ref="firmware.s19"`, `a2l_ref="firmware.a2l"`) both in project → 2 lines: `"↳ project: firmware.s19"` and `"↳ a2l project: firmware.a2l"`
examples: (TC-FB-A2L-12) LOAD (`a2l_ref="missing_cal.a2l"`) at `width=17` → second line starts with `"✗ missing a2l:"`, `len <= 17`, bold `#fd8383`
examples: (TC-FB-A2L-17) LOAD with hostile markup in `a2l_ref` → literal plain text, 0 foreign markup spans, 0 control chars

_fx_card_a2l_text
req: R-FB-A2L.16, R-FB-A2L.17
in: Sequence[FlowBlock] blocks; int j; int inner
out: Text? badge
func: new pure helper (G1-flow, E3-R5/R6). Builds the read-only colored Flow Execution A2L line (`"a2l <ref>"` cyan/purple or `"a2l ← #<n> <ref>"` light blue) preserving prefix and clamping total plain length `<= inner`; `None` when block carries no explicit or inherited A2L.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-16) LOAD (`a2l_ref="firmware.a2l"`), `inner=17` → `"a2l firmware.a2l"` in `#7dd3fc`, `len <= 17`
examples: (TC-FB-A2L-16) PATCH inherit from LOAD #1 (`"very_long_firmware_name.a2l"`), `inner=17` → starts with `"a2l ← #1 "`, `len <= 17`, `#bbc8e8`

pipeline_text
req: R-FB-A2L.8, R-FB-A2L.9, R-FB-A2L.10, R-FB-A2L.11, R-FB-A2L.12, R-FB-A2L.17
in: Sequence[FlowBlock] blocks; int card_w; int spare = 0; Optional[Callable[[str], str]] resolver = None
out: Text rendered
func: changed (G1-flow). Paints equal-height cards with Variant C styled A2L input rows (`in · a2l default` cyan, `in · a2l override` purple, `in · a2l inherit` `← #<n>` light blue) and stacked `_card_annotations` rows; zero height growth when no card carries `a2l_ref`.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-08) LOAD with `a2l_ref="firmware.a2l"` → card paints `"in · a2l default"` and `"firmware.a2l"` in `#7dd3fc`
examples: (TC-FB-A2L-09) PATCH with `a2l_ref="cal_override.a2l"` → card paints `"in · a2l override"` and `"cal_override.a2l"` in `#b565f3`
examples: (TC-FB-A2L-10) LOAD #1 (`a2l_ref="firmware.a2l"`) + PATCH #2 (`a2l_ref=None`) → PATCH card paints `"in · a2l inherit"` and `"← #1 firmware.a2l"` in `#bbc8e8`

FlowBuilderPanel.compose
req: R-FB-ADD.17, R-FB-A2L.1, R-FB-A2L.2, R-FB-A2L.7
in: FlowBuilderPanel self
out: ComposeResult widgets
func: changed (G1-flow). Mounts `#flow_a2l_row` (`#flow_a2l_label`, `#flow_a2l_ref`, `#flow_a2l_browse`) inside `.flow-add-fields` directly before `#flow_ext_row`.
module: s19_app/tui/flow_screens.py
modify: [UI: Flow Builder add form] (replace)
examples: (TC-FB-A2L-01) mounted FlowBuilderPanel → `#flow_a2l_row`, `#flow_a2l_label`, `#flow_a2l_ref`, `#flow_a2l_browse` exist in DOM

FlowBuilderPanel._sync_kind_dependent_visibility
req: R-FB-ADD.17, R-FB-A2L.1, R-FB-A2L.2
in: FlowBuilderPanel self; str kind
out: None
func: changed (G1-flow). Shows `#flow_a2l_row` only for `BLOCK_SOURCE` and `BLOCK_PATCH`, hiding it for all other kinds; switches label, placeholder and CSS role class (`flow-a2l-default` cyan on LOAD vs `flow-a2l-override` purple on PATCH).
module: s19_app/tui/flow_screens.py
modify: [UI: Flow Builder add form] (replace)
examples: (TC-FB-A2L-01) kind `"source"` → `#flow_a2l_row` displayed `True`, label `"A2L default"`, class `"flow-a2l-default"`
examples: (TC-FB-A2L-02) kind `"patch"` → `#flow_a2l_row` displayed `True`, label `"A2L override"`, class `"flow-a2l-override"`
examples: (TC-FB-A2L-00) kind `"check"` → `#flow_a2l_row` displayed `False`

FlowBuilderPanel.on_button_pressed
req: R-FB-A2L.3, R-FB-A2L.4, R-FB-A2L.5, R-FB-A2L.6, R-FB-A2L.7
in: FlowBuilderPanel self; Button.Pressed event
out: None
func: changed (G1-flow). Routes `flow_a2l_browse` through `_browse_ref`; on `flow_add`, includes `#flow_a2l_ref` in NUL check, passes its value to `_make_flow_block`, and clears `#flow_a2l_ref` after successful Add.
module: s19_app/tui/flow_screens.py
modify: [UI: Flow Builder add form] (replace); [Data: FlowBuilderPanel._blocks] (append)
examples: (TC-FB-A2L-05) Add LOAD with `#flow_ref="firmware.s19"`, `#flow_a2l_ref="firmware.a2l"` → appended `SourceBlock.a2l_ref` is `"firmware.a2l"` and `#flow_a2l_ref.value` is `""`
examples: (TC-FB-A2L-07) Press `#flow_a2l_browse` → posts `BrowseRequested("#flow_a2l_ref")` without mutating `_blocks`

FlowExecutionPanel._lane_height
req: R-FB-A2L.16
in: FlowExecutionPanel self; int index
out: int height
func: changed (G1-flow). Returns `base_height + 1` when any LOAD or PATCH block in lane `index` carries a non-empty `a2l_ref`; returns unchanged `base_height` when no block in the lane carries `a2l_ref`.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-16) lane with `SourceBlock("firmware.s19", a2l_ref="firmware.a2l")` → height `6`; lane with no A2L → height `5`

FlowExecutionPanel._card_widget
req: R-FB-A2L.16, R-FB-A2L.17
in: FlowExecutionPanel self; int index; int j; int card_w; int height
out: Vertical card
func: changed (G1-flow, E3-R6). Mounts a read-only colored `Static` (`.fx-card-a2l`) built by `_fx_card_a2l_text` directly before `.fx-card-status` when non-None.
module: s19_app/tui/flow_screens.py
modify: [UI: Flow Execution lane cards] (replace)
examples: (TC-FB-A2L-16) LOAD default + PATCH inherit + PATCH override lanes → cyan, light-blue `← #1`, and purple `.fx-card-a2l` badges rendered without clipping status row

FlowExecutionPanel._repaint_lane
req: R-FB-A2L.16, R-FB-A2L.17
in: FlowExecutionPanel self; int index
out: None
func: changed (G1-flow, E3-R6). Re-renders each card's `.fx-card-a2l` `Static` using `_fx_card_a2l_text` at live `self._layout` width so resize updates stay synchronized with `lane_paint_plain`.
module: s19_app/tui/flow_screens.py
modify: [UI: Flow Execution lane cards] (replace)
examples: (TC-FB-A2L-16) resize Flow Execution pane → `.fx-card-a2l` updates to wider inner width matching `lane_paint_plain`

FlowExecutionPanel.lane_paint_plain
req: R-FB-A2L.16, R-FB-A2L.17
in: FlowExecutionPanel self; int lane_index
out: str painted
func: changed (G1-flow, E3-R6). Appends `_fx_card_a2l_text(...).plain` before the status row in the C-32 plain-text lane projection so widget and oracle stay identical.
module: s19_app/tui/flow_screens.py
examples: (TC-FB-A2L-16) `lane_paint_plain(0)` on lane with LOAD `firmware.a2l` + PATCH inherit → contains `"a2l firmware.a2l"` and `"a2l ← #1 firmware.a2l"`

FlowBlockEditScreen._ref_row
req: R-FB-A2L.7, R-FB-A2L.13, R-FB-A2L.17
in: FlowBlockEditScreen self; str label; str value; str input_id; str placeholder; bool browse = False; str? browse_id = None; str role_class = ""
out: ComposeResult widgets
func: changed (G2-modal, E3-R3). Supports explicit `browse_id` (defaulting to existing rule when `None`) and optional `role_class` (`edit-a2l-default` / `edit-a2l-override`) applied to label, input, and Browse chip; prefills via `safe_text`.
module: s19_app/tui/screens.py
examples: (TC-FB-A2L-13) `_ref_row("A2L default", "firmware.a2l", "flow_edit_a2l_ref", ..., browse=True, browse_id="flow_edit_a2l_browse", role_class="edit-a2l-default")` → mounts `#flow_edit_a2l_ref` and `#flow_edit_a2l_browse`

FlowBlockEditScreen.compose
req: R-FB-A2L.7, R-FB-A2L.13, R-FB-A2L.17, R-FB-A2L.18
in: FlowBlockEditScreen self
out: ComposeResult widgets
func: changed (G2-modal, E3-R3). For `SourceBlock` and `PatchBlock`, yields a second `_ref_row` for `#flow_edit_a2l_ref` (`browse_id="flow_edit_a2l_browse"`, role class cyan/purple) and the blank-clears hint line; other block kinds stay unchanged.
module: s19_app/tui/screens.py
modify: [UI: Edit Block modal] (replace)
examples: (TC-FB-A2L-13) open on `SourceBlock("img.s19", a2l_ref="firmware.a2l")` → `#flow_edit_a2l_ref.value` is `"firmware.a2l"`, label `"A2L default"`, `#flow_edit_a2l_browse` present

FlowBlockEditScreen._candidate_wire
req: R-FB-A2L.13, R-FB-A2L.14, R-FB-A2L.15
in: FlowBlockEditScreen self
out: tuple(dict? candidate, str? refusal)
func: changed (G2-modal, E3-R7). Reads `#flow_edit_a2l_ref` for `SourceBlock`/`PatchBlock`, checks NUL BEFORE `strip()` returning `"Edit refused: [FLOW-UNSAFE-REF] ..."`, sets trimmed `candidate["a2l_ref"]` when non-empty or calls `candidate.pop("a2l_ref", None)` when blank, preserving unexposed wire keys (`file_type`, `fmt`).
module: s19_app/tui/screens.py
examples: (TC-FB-A2L-13) edit `SourceBlock("img.hex", file_type="hex", a2l_ref="old.a2l")` to `"new.a2l"` → candidate has `"a2l_ref": "new.a2l"` and `"file_type": "hex"`
examples: (TC-FB-A2L-14) clear `#flow_edit_a2l_ref` to `"  "` → `"a2l_ref"` absent from candidate dict, `dict_to_flow` returns `a2l_ref=None`
examples: (TC-FB-A2L-15) type `"bad\x00.a2l"` → candidate `None`, refusal starts with `"Edit refused: [FLOW-UNSAFE-REF]"`

FlowBlockEditScreen.on_button_pressed
req: R-FB-A2L.7
in: FlowBlockEditScreen self; Button.Pressed event
out: None
func: changed (G2-modal, E3-R3). Explicitly routes `flow_edit_a2l_browse` to `_browse_ref("flow_edit_a2l_ref")` BEFORE the generic `endswith("_browse")` handler so Browse writes into `#flow_edit_a2l_ref`.
module: s19_app/tui/screens.py
modify: [UI: Edit Block modal] (replace)
examples: (TC-FB-A2L-07) press `#flow_edit_a2l_browse` → posts `BrowseRequested("#flow_edit_a2l_ref")`

section_for
req: R-FB-A2L.18
in: str window_key
out: Dict[str, object] section
func: unchanged signature; data updated (G3-css-help). `WINDOW_HELP_SECTIONS["flow"]["steps"]` documents `"A2L default"` and `"A2L override"` matching the painted Flow Builder labels.
module: s19_app/tui/window_help.py
examples: (TC-FB-A2L-18) `section_for("flow")` steps → contains entries for `"A2L default"` and `"A2L override"`

## Entities

[UI: Flow Builder add form]
in: kind chip + primary ref + optional A2L ref
desc: contextual add row hosting `#flow_ref` and `#flow_a2l_row` (LOAD/PATCH only).

[Data: FlowBuilderPanel._blocks]
in: validated FlowBlock instances
desc: ordered in-memory flow chain edited by Add, Edit, Paste, Remove.

[UI: Edit Block modal]
in: single FlowBlock + wire_blocks + project base_dir
desc: modal dialog editing one block and validating via `dict_to_flow`.

[UI: Flow Execution lane cards]
in: lane flows + runtime status
desc: multi-lane cards painting read-only colored A2L badges.

## Edges

FlowBuilderPanel.on_button_pressed ──▶ nul_add_refusal
FlowBuilderPanel.on_button_pressed ──▶ _make_flow_block
pipeline_text ──▶ _nearest_upstream_source_a2l
pipeline_text ──▶ _card_annotations
FlowExecutionPanel._card_widget ──▶ _nearest_upstream_source_a2l
FlowBuilderPanel.on_button_pressed ──▶ [Data: FlowBuilderPanel._blocks]
FlowBuilderPanel.compose ──▶ [UI: Flow Builder add form]
FlowBuilderPanel._sync_kind_dependent_visibility ──▶ [UI: Flow Builder add form]
FlowBlockEditScreen.compose ──▶ [UI: Edit Block modal]
FlowBlockEditScreen.on_button_pressed ──▶ [UI: Edit Block modal]
FlowExecutionPanel._card_widget ──▶ [UI: Flow Execution lane cards]

## Findings

finding F-FB-A2L-1 Flow Builder and Edit Block modal have no A2L input
anchor: FlowBuilderPanel.compose
seen: operator must hand-edit `flows/<name>.json` to set `a2l_ref` for symbol-checked funnel flows
cause: `R-FB-ADD.17` / `S16 D16-25` deferred pending UI prototype verdict
decision: implement Variant C 2-row `#flow_a2l_row` and Edit Block modal row with cyan/purple role cues and Browse

finding F-FB-A2L-2 Edit Block modal 1-row inputs clip value text under default border
anchor: FlowBlockEditScreen.compose
seen: `baseline__edit_patch.svg` painted only `╭───╮` top border inside `height: 1` `.flow-edit-line`
cause: `styles.tcss` lacked `border: none; height: 1;` on `#block_edit_dialog .flow-edit-line Input`
decision: append `#block_edit_dialog .flow-edit-line Input` rule at EOF of `styles.tcss` without using `#flow_` in modal selectors
