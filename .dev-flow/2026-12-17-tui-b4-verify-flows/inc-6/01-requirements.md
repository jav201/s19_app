# Requirements, TUI Design 0.8.0 Batch 4, increment 6

## User stories

**US-TB4-6.** As an operator executing multi-lane calibration flows in Flow Execution (`]`), I want a docked `[ Confirm #N (c) ]` action inside the required-actions banner, an always-visible `x=0` lane progress tracker, a 1-row set selector, and non-blocking off-thread execution for `run_flow` and `run_chain_set`, so that human-in-the-loop pauses are immediately actionable without horizontal hunting or UI freezes.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.21 | When any execution lane pauses for human confirmation across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall display a docked confirm action button naming the attention lane number and shortcut key inside the single-row required-actions banner at scroll zero, route activation through the existing single confirmation flow, keep controls disabled during an in-flight run, preserve the filled-button and waiting-human owner boundaries, and render hostile markup or control bytes in chain names literally without markup spans. [US-TB4-6] | 6/6 docked confirm visible at scroll zero across 80x24/104x30/120x34/200x44, click/enter/space confirmation routing through single confirmation flow, disabled state during in-flight run, preserved filled-button list and waiting-human owner boundary, and hostile-name literal rendering checks pass | a mutant that omits the docked confirm button, marks it primary or fill-accent, leaks waiting-human hue outside the required banner, or allows confirmation during an in-flight run |
| R-TB4.22 | When Flow Execution renders lane headers across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall paint a compact block-by-block progress tracker using only the closed execution cable glyph vocabulary right after the status label so the leading worst-status mark, done prefix, set-clock timestamp, and complete block-state progression remain legible at horizontal scroll zero without introducing foreign glyphs. [US-TB4-6] | 5/5 x=0 visibility of leading worst-status mark and block progress tracker across 80x24/104x30/120x34/200x44, closed cable glyph vocabulary compliance, preserved done-prefix and set-clock timestamp, accurate per-block ok/notices/waiting/error/unrun mapping, and zero stray waiting-human hue checks pass | a mutant that omits the progress tracker, introduces a glyph outside the closed cable vocabulary, shifts the leading worst-status mark off column zero, or breaks the done-prefix ordering |
| R-TB4.23 | When Flow Execution renders the ribbon and saved-set controls across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall constrain the saved-set selector to a single borderless row, cap the set-name entry width at 36 cells, keep all eight header controls inside the panel on two single rows at scroll zero, and render hostile saved-set names literally with zero markup spans or control bytes. [US-TB4-6] | 5/5 1-row set selector height across all 4 sizes, set-name width cap <= 36 cells at 200x44, 8/8 header controls inside panel on 2 single rows at scroll zero, strict lint 0E/0W with #fx_panel CSS scoping, and hostile saved-set option literal rendering checks pass | a mutant that lets the set selector expand past 1 row, removes the 36-cell set-name cap at 200x44, leaks an unscoped CSS selector, or parses saved-set names as markup |
| R-TB4.24 | While a Flow Builder single-flow run, a Flow Execution chain-set run, or a Flow Execution external-step confirm re-run executes, the system shall dispatch execution off the UI thread through an exclusive background worker without modifying the frozen execution service or adding application instance attributes, keep the UI event loop responsive with a live elapsed busy indicator that preserves the closed glyph vocabulary and retained log entries, enforce single-run exclusion, and recover cleanly with a single-line English error notice on worker exceptions. [US-TB4-6] | 6/6 off-thread worker dispatch proving live UI responsiveness during a slow run on Builder, Execution set run, and Execution confirm re-run, live elapsed busy feedback without log contamination, single-run exclusion under concurrent presses, clean single-line English exception recovery, zero edits to frozen execution service, and zero new application attributes checks pass | a mutant that runs execution synchronously blocking the UI event loop, drops single-run exclusion allowing concurrent runs, leaks a traceback or leaves controls permanently disabled after an exception, or mutates retained log lines with busy text |

## Slice

| Function | File | Requirements |
|---|---|---|
| `_FxRequiredBar` | `s19_app/tui/flow_screens.py` | R-TB4.21 |
| `_lane_progress_tracker` | `s19_app/tui/flow_screens.py` | R-TB4.22 |
| `FlowBuilderPanel.is_running` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowBuilderPanel.begin_run_busy` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowBuilderPanel.render_result` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.compose` | `s19_app/tui/flow_screens.py` | R-TB4.21, R-TB4.23 |
| `FlowExecutionPanel._lane_head_text` | `s19_app/tui/flow_screens.py` | R-TB4.22 |
| `FlowExecutionPanel._rearm_attention` | `s19_app/tui/flow_screens.py` | R-TB4.21 |
| `FlowExecutionPanel._run_controls` | `s19_app/tui/flow_screens.py` | R-TB4.21, R-TB4.24 |
| `FlowExecutionPanel._enable_runs` | `s19_app/tui/flow_screens.py` | R-TB4.21, R-TB4.24 |
| `FlowExecutionPanel.begin_run_busy` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel._end_run_busy` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.render_run` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.apply_confirmed_run` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.render_run_error` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.render_confirm_error` | `s19_app/tui/flow_screens.py` | R-TB4.24 |
| `FlowExecutionPanel.on_button_pressed` | `s19_app/tui/flow_screens.py` | R-TB4.21, R-TB4.24 |
| `FlowMixin.on_flow_builder_panel_run_requested` | `s19_app/tui/app/flow.py` | R-TB4.24 |
| `FlowMixin.on_flow_execution_panel_run_requested` | `s19_app/tui/app/flow.py` | R-TB4.24 |
| `CoreMixin.on_flow_execution_panel_external_step_confirmed` | `s19_app/tui/app/core.py` | R-TB4.24 |
| `b4_flow_execution_css` | `s19_app/tui/styles.tcss` | R-TB4.21, R-TB4.23 |
