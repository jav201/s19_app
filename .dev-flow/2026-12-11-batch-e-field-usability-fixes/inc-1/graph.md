# Code-Wire delta — Batch E Inc 1 Flow Modals & Click-to-Select Builder (post-E3)

Stage E2 (updated with E3 rulings `R-E3-1`..`R-E3-14`). Base `main @ b9b4e7752`. Source file budget: `4/4` (`s19_app/tui/screens.py`, `s19_app/tui/flow_screens.py`, `s19_app/tui/app/flow.py`, `s19_app/tui/styles.tcss`).

## Nodes

screens.save_load_flow_enter
req: R-BE.5
in: SaveFlowScreen (#flow_save_name), LoadFlowScreen (#flow_list)
out: SaveFlowScreen focuses #flow_save_name on mount and submits trimmed non-empty name on Enter (empty/whitespace stays open); LoadFlowScreen focuses #flow_list (index 0 when non-empty) on mount and dismisses highlighted_child.name on Enter in on_key while preserving single-click highlight + #flow_load_ok (0 flows stays open)
func: In SaveFlowScreen focus #flow_save_name in on_mount and handle on_input_submitted via shared _submit_name(). In LoadFlowScreen add on_mount focusing #flow_list (index=0 when self.flows non-empty) and handle Enter in on_key when focused is #flow_list (R-E3-1: never dismiss in on_list_view_selected so single-click + #flow_load_ok stays green across test_b99_*).
module: s19_app/tui/screens.py
examples: (R-BE.5/1) SaveFlowScreen("demo") -> Enter dismisses "demo"; "   " + Enter stays open
examples: (R-BE.5/2) LoadFlowScreen(["alpha", "beta"], project_dir) -> focused=#flow_list, Enter dismisses "alpha"; single click keeps modal open until #flow_load_ok; empty list + Enter stays open

screens.file_ref_chooser_scroll_and_enter
req: R-BE.2a, R-BE.2b
in: FileRefChooserScreen(candidates, project_root)
out: Scrollable VerticalScroll(#file_ref_candidates) holding the 3 section headers and items, pinned .file-ref-external + #file_ref_status + Cancel below with zero overlap, and Enter in #flow_external_path_input runs _submit_external_import()
func: Wrap the three _SECTION_TITLES groups in VerticalScroll(id="file_ref_candidates", classes="file-ref-candidates") inside #file_ref_dialog while keeping .file-ref-external, #file_ref_status, and .modal-buttons outside the scroll region (R-E3-5). Extract _submit_external_import() called by both #flow_external_import button press and on_input_submitted for #flow_external_path_input.
module: s19_app/tui/screens.py
examples: (R-BE.2a/1) 20 project candidates at 80x24 -> #file_ref_candidates scrolls vertically while #flow_external_path_input, Import, #file_ref_status, and Cancel paint visibly with zero overlap
examples: (R-BE.2b/1) Type valid external path in #flow_external_path_input + Enter -> imports to <project>/external/<name> and dismisses FileRefChoice

screens.flow_block_edit_report_and_ext
req: R-BE.1a, R-BE.1b, R-BE.3a, R-BE.3b, R-BE.3c
in: FlowBlockEditScreen (ExternalStepBlock mode select, ReportBlock feeder/matrix/contract), _safe_multiline_text
out: ExternalStepBlock instruction label and placeholder reflect mode on compose and on_select_changed ("command"/"the exact command run outside the app" vs "instruction"/"what the human does"); ReportBlock matrix cells render literal Rich Text("[x]") / Text("[ ]"); feeder and contract render via _safe_multiline_text(lines) -> Text (spans == [], newlines intact)
func: Add pure _safe_multiline_text(lines: Sequence[str]) -> Text returning Text("\n".join(safe_text(ln).plain for ln in lines)) (R-E3-10, R-E3-12). In FlowBlockEditScreen mark ExternalStepBlock instruction Label with class "flow-edit-ext-instruction-label", set initial placeholder from block.mode, and update both label and placeholder in on_select_changed for #flow_edit_ext_mode (R-E3-13). In _refresh_report_f2_zones pass Text("[x]")/Text("[ ]") and Text(safe_text(...).plain) to DataTable.add_row and use _safe_multiline_text for feeder/contract.
module: s19_app/tui/screens.py
examples: (R-BE.1b/1) Open Manual ExternalStepBlock -> label="instruction", placeholder="what the human does"; toggle to Terminal -> label="command", placeholder="the exact command run outside the app"
examples: (R-BE.3a/1) ReportBlock matrix painted rows contain literal "[x]" and "[ ]"; 0 upstream blocks -> row_count == 0
examples: (R-BE.3b/1) _safe_multiline_text(["a\x1b[31m", "[bold]b[/]"]) -> Text with 2 lines, spans == [], 0 control bytes

flow_screens.clickable_pipeline_and_project_subfolders
req: R-BE.2c, R-BE.2d, R-BE.4a, R-BE.4b
in: FlowBuilderPanel (#flow_pipeline, #flow_pick, #flow_clip_row), FlowPipelineCanvas, pipeline_card_index_at, pipeline_text, _project_child_names
out: Clicking card i on FlowPipelineCanvas(Static) sets #flow_pick=str(i+1), highlights card i in closed HILITE palette without marking dirty, updates #flow_clip_status; double-click opens FlowBlockEditScreen; cable/empty/OOB clicks are no-ops; #flow_pick input sync parses via try/int safely; #flow_clip_row label reads "block #"; _project_child_names scans safe non-symlink patches/ and checks/ using _is_reparse_point
func: Add pure pipeline_card_index_at(x, count, card_w, spare) and FlowPipelineCanvas(Static) using event.x directly in content coords (never adding scroll_x, R-E3-10) and posting CardClicked(index, activate=event.chain >= 2). Sync canvas geometry (count, card_w, spare) in _refresh_blocks(). Extend pipeline_text with optional selected_index: Optional[int] = None (default None byte-identical; when set, card i top border uses "bold " + HILITE). Handle CardClicked and #flow_pick on_input_changed (try/int, never isdigit(), never _mark_dirty(), R-E3-8); reset/clamp _selected_block_idx on set_blocks/remove_block/clear. Relabel "copy block #" -> "block #". Import _is_reparse_point from .workspace and extend _project_child_names to scan safe non-symlink patches/ and checks/ subdirs with S_ISDIR/S_ISREG + trailing dot/space filter (R-E3-6).
module: s19_app/tui/flow_screens.py
examples: (R-BE.4a/1) Single click on card #2 sets #flow_pick == "2" and #flow_clip_status contains "selected block #2"; double click pushes FlowBlockEditScreen; scrolled click at scroll_x > 0 selects exact card; cable click is no-op
examples: (R-BE.2c/1) resolve_flow_ref_source("patches/cal.json", project_root, (), ()) == "project"

app_flow.project_and_workarea_patch_candidates
req: R-BE.2c, R-BE.2d
in: S19TuiApp._flow_project_file_names(project_dir), _flow_ref_candidates(project_dir)
out: Project candidates include regular non-symlink files in project root plus patches/ and checks/; Temp / workarea candidates include workarea/temp/ and workarea/patches/ regular non-symlink files (importable via source=Path); all filesystem checks use deps.os.lstat and deps._is_reparse_point with trailing dot/space filter
func: In _flow_project_file_names guard project_dir, each subdir in ("patches", "checks"), and each child exclusively via deps.os.lstat + S_ISDIR/S_ISREG + not deps._is_reparse_point + trailing dot/space check (R-E3-7), emitting sorted POSIX "patches/<name>" and "checks/<name>". In _flow_ref_candidates guard self.workarea and self.workarea / "patches" identically and append regular non-symlink children under origin="temp" with label="patches/<name>", ref=name, source=path.
module: s19_app/tui/app/flow.py
examples: (R-BE.2c/2) Project patches/cal.json and checks/base.chk.json appear under Project; workarea/patches/wa.json appears under Temp / workarea with source=path
examples: (R-BE.2d/1) Symlinked patches/link.json, symlinked checks/ subdir, or symlinked workarea/patches/ are omitted with zero errors

styles.flow_modals_and_palette_append
req: R-BE.1a, R-BE.2a, R-BE.3c, R-BE.4b
in: s19_app/tui/styles.tcss (append-only strictly after line 5515)
out: Unclipped borderless 1-row Inputs with explicit $odd-row/$rule focus cue in #block_edit_dialog and #file_ref_dialog, #file_ref_dialog height 90% with 1fr .file-ref-candidates and zero overlap with Cancel, #flow_edit_rpt_left width 22 / #flow_edit_rpt_right width 26 / #flow_edit_rpt_presets height auto overflow-x auto + compact Button padding 0, #flow_panel #flow_palette height auto overflow-x auto, and #fx_panel #fx_set_row height auto
func: Append strictly after line 5515 with zero raw 6-hex literals, zero "light" substring anywhere, and zero stray #flow_* selectors (R-E3-3, R-E3-4, R-E3-5, R-E3-9): override #block_edit_dialog .flow-edit-line and its Input (+ :focus background $rule); size #file_ref_dialog (width 78%, min-width 60, max-width 96, height 90%, max-height 92%), .file-ref-candidates (height 1fr, min-height 5, overflow-y auto), .file-ref-external (height auto, padding 1 1 0 1), .file-ref-external Input (+ :focus), and .file-ref-external Button (border none, height 1, min-width 8, width auto, padding 0 1); root report modal overrides directly on #flow_edit_rpt_left (width 22), #flow_edit_rpt_right (width 26), #flow_edit_rpt_presets (height auto, min-height 1, overflow-x auto, scrollbar-size-horizontal 1), #flow_edit_rpt_presets Button (padding 0); set #flow_panel #flow_palette (height auto, min-height 1, overflow-x auto, overflow-y hidden, scrollbar-size-horizontal 1); set #fx_panel #fx_set_row (height auto, min-height 1).
module: s19_app/tui/styles.tcss
examples: (R-BE.1a/1) All 8 block kinds in FlowBlockEditScreen paint full prefilled Input values at 80x24, 120x30, and 136x48
examples: (R-BE.3c/1) ReportBlock modal paints all 4 preset buttons with max_scroll_x == 0 and 0 feeder wrap at 120x30
