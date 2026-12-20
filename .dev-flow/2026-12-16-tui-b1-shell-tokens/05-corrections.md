# Batch 1 Corrections & Extractor Notes

No product or test failures remained at Batch END (`inc-1`, `inc-2`, and `inc-3` all sealed `E5 PASS` with 0 open review findings and 100% mutant kill rates: `7/7`, `7/7`, `8/8`).

## Whole-Batch Code-Wire Extractor Notes (non-blocking carry-over)

1. `inc-1/graph.md` named `_init_app_theme` bare instead of class-qualified `S19TuiApp._init_app_theme`. The real method exists at `s19_app/tui/app/core.py:359` and is verified by `test_r_tb1_1` and `test_r_tb1_7`; `inc-2/graph.md` and `inc-3/graph.md` use class-qualified method names throughout.
2. `s19_app/tui/app/navigation.py:315` (`NavigationMixin._sync_top_menu`) carries the existing keyword-only parameter `rehome_subview: bool = True` omitted from the `inc-2` graph delta line.
3. `s19_app/tui/command_bar.py:113` (`format_palette_row`) and `s19_app/tui/top_menu.py:184,239` (`format_dropdown_screen_row`, `format_dropdown_action_row`) use named module constants `_PALETTE_ROW_WIDTH` (`= 58`) and `_DROPDOWN_ROW_WIDTH` (`= 38`) as parameter defaults matching the literal `58` and `38` in `inc-2/graph.md`.
4. Out-of-scope UX follow-up carried to Batch 5 (`s19_app/tui/screens.py:3629-3630`): while `HelpPanel` is open on `ReportViewerScreen`, pressing `?` opens `WindowHelpScreen("reports")` (from which `F1` toggles `HelpPanel` off cleanly); making `?` dismiss `HelpPanel` directly on `ReportViewerScreen` too can be folded into B5 modals work.
