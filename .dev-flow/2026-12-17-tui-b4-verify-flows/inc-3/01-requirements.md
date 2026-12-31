# Requirements, TUI Design 0.8.0 Batch 4, increment 3

## User stories

**US-TB4-3.** As an engineer auditing verification verdicts in Checks (`9`), I want live display of published Check Editor and Patch Editor runs, wrap-free adaptive hex peeks across `80x24`, `104x30`, `120x34`, and `200x44`, up/down/`j`/`k` row traversal with live hex preview, guided 3-part empty/no-run CTAs without dead panes, and a 1-key `g` jump to Workspace hex, so that every failing check is immediately inspectable in memory.

## Requirements

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TB4.9 | When Check Editor Validate, Check Editor Report, or Patch Editor Run Checks publishes a verification run, the system shall render the active run's grouped verdict rows and aggregate strip in Checks through the dedicated checks-view accessors with fail, uncheckable, and pass ordering preserved, literal C-17 safe rendering of hostile linkage and reason text, and zero leakage into Patch Editor or Reports Hub state. [US-TB4-3] | 6/6 Check Editor Validate live render, Check Editor Report live render, Patch Editor run precedence, Patch undo preservation of Check Editor runs, image-change invalidation, and hostile linkage/reason literal-text checks pass | a mutant that still reads Patch-only check accessors in Checks so Check Editor runs show no-run, or drops safe literal rendering of hostile reason/linkage strings |
| R-TB4.10 | When Checks displays a populated verification run across 80x24, 104x30, 120x34, and 200x44 viewports, the system shall select an adaptive wrap-free hex peek byte stride of 4, 8, or 16 bytes per row matching the live peek pane interior width, hide the hex peek pane by default below 104 columns with an interactive `i` key toggle into a stacked wrap-free peek, widen the hex peek proportionally at 160 columns and above for 16-byte rows, and update the live hex peek with a row marker on up, down, j, k, click, focus, Enter, and viewport resize. [US-TB4-3] | 8/8 stride boundary helper, 4B at 104x30, 8B at 120x34, 16B at 200x44, zero wrapped lines across all 4 viewports, compact-80x24 default collapse and `i`-key toggle, up/down/j/k live peek traversal, and dynamic resize re-stride checks pass | a mutant that hardcodes 16 bytes per row wrapping hex lines below 160 columns, ignores j/k or focus updates on check rows, or leaves the hex pane side-by-side at 80x24 |
| R-TB4.11 | When an image is loaded with no current verification run or with an empty zero-row run in Checks, the system shall collapse the empty hex peek pane, preserve the distinct no-run marker alongside a 3-part guided prompt with focusable Open Check Editor and Patch Editor action buttons in the no-run state, and navigate cleanly to the chosen allowlisted screen upon activation of either button. [US-TB4-3] | 6/6 no-run pane collapse, distinct `.checks-no-run-note` count equal to 1, Open Check Editor CTA navigation, Patch Editor CTA navigation, closed allowlist rejection of non-allowlisted targets, and empty-0/0/0-run distinction checks pass | a mutant that leaves the dead hex peek visible during no-run, omits or breaks either CTA button navigation, or drops the `.checks-no-run-note` distinction |
| R-TB4.12 | When focus rests on a visible check row with a valid non-negative integer address and no modal covers the Checks screen and the operator presses g, the system shall emit a presentational jump request carrying that row's address, record checks as the Workspace Back origin, switch to Workspace focused on that address, return cleanly via the Back breadcrumb, and ignore g under blurred focus, hidden visibility, an active modal, no loaded image, or an unaddressed row. [US-TB4-3] | 7/7 addressed-row g jump, checks Back-origin recording and round-trip, blurred-g app notice parity, hidden-screen guard, active-modal guard, unaddressed-row refusal, and boolean/negative address rejection checks pass | a mutant that fails to jump to Workspace hex on g, omits recording checks Back origin, intercepts blurred app-level g, or jumps while hidden or behind an active modal |

## Slice

| Function | File | Requirements |
|---|---|---|
| `adaptive_peek_bytes_per_row` | `s19_app/render/hexview.py` | R-TB4.10 |
| `render_hex_view_text` | `s19_app/render/hexview.py` | R-TB4.10 |
| `_valid_address` | `s19_app/tui/checks_view.py` | R-TB4.10, R-TB4.12 |
| `CheckRow.__init__` | `s19_app/tui/checks_view.py` | R-TB4.10, R-TB4.12 |
| `CheckRow.on_click` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `CheckRow.on_focus` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `CheckRow.on_key` | `s19_app/tui/checks_view.py` | R-TB4.10, R-TB4.12 |
| `GroupedChecksPanel.JumpToAddressRequested` | `s19_app/tui/checks_view.py` | R-TB4.12 |
| `GroupedChecksPanel.OpenScreenRequested` | `s19_app/tui/checks_view.py` | R-TB4.11 |
| `GroupedChecksPanel.PeekRefreshRequested` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `GroupedChecksPanel.render_groups` | `s19_app/tui/checks_view.py` | R-TB4.9, R-TB4.11 |
| `GroupedChecksPanel.render_no_run` | `s19_app/tui/checks_view.py` | R-TB4.11 |
| `GroupedChecksPanel.on_key` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `GroupedChecksPanel.on_button_pressed` | `s19_app/tui/checks_view.py` | R-TB4.11 |
| `GroupedChecksPanel.on_resize` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `GroupedChecksPanel.sync_layout_regime` | `s19_app/tui/checks_view.py` | R-TB4.10 |
| `IssuesChecksMixin.update_checks_view` | `s19_app/tui/app/issues_checks.py` | R-TB4.9, R-TB4.11 |
| `IssuesChecksMixin.on_check_row_selected` | `s19_app/tui/app/issues_checks.py` | R-TB4.10 |
| `IssuesChecksMixin._update_checks_hex_pane` | `s19_app/tui/app/issues_checks.py` | R-TB4.10 |
| `IssuesChecksMixin._refresh_checks_hex_for_viewport` | `s19_app/tui/app/issues_checks.py` | R-TB4.10 |
| `IssuesChecksMixin.on_grouped_checks_panel_jump_to_address_requested` | `s19_app/tui/app/issues_checks.py` | R-TB4.12 |
| `IssuesChecksMixin.on_grouped_checks_panel_open_screen_requested` | `s19_app/tui/app/issues_checks.py` | R-TB4.11 |
| `IssuesChecksMixin.on_grouped_checks_panel_peek_refresh_requested` | `s19_app/tui/app/issues_checks.py` | R-TB4.10 |
| `b4_checks_view_responsive_css` | `s19_app/tui/styles.tcss` | R-TB4.10, R-TB4.11 |
