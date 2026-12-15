# CI-green inc-4 graph

The prototype is this graph only. Measured facts it cites: `evidence/measured-guards.txt` (output of `evidence/measure_guards.py` on the working tree after inc-3), `evidence/guards-after-inc3.txt` and `evidence/privacy-guards-by-environment.txt`. Examples that name an account write it `<account>`: the real name is never written into the repository.

Worker group G1 (4 test files, no product source file): `tests/test_b103_copy_quit_dialog.py`, `tests/test_import_census.py`, `tests/test_tui_patch_json.py`, `tests/test_ci_green_inc4_records_privacy.py` (new). The redaction of the 82 records is data under `.dev-flow/`, done mechanically by the same group with the batch rule; no record of an active batch folder of another increment is touched (none of the 82 lies in `2026-12-12-ci-green`).

Shared interfaces: none. No product module changes; the product nodes below are unchanged and are listed because a negative control mutates them.

## Nodes

PatchMixin.on_cdfx_import_panel_export_json_requested
req: R-DLG.14
in: CdfxImportPanel.ExportJsonRequested event
out: None
func: unchanged; the opener of the CDFX export dialog: builds `CdfxExportPatchScreen` from the last reconciled plan and pushes it over the CDFX import panel (R-CDFX-EXP.13)
examples: (T-1) the Export JSON button pressed on a reconciled plan -> one `CdfxExportPatchScreen` pushed; in the dialog census this function is the dialog's only opener
module: s19_app/tui/app/patch.py

test_r_dlg_14_101_copy_quit_has_reachable_shared_opener
req: R-DLG.14
in: dict[str, str] tree
out: bool passed
func: the opener law over the dialog census of the package; its pinned count moves from 23 to 24 with a comment citing R-CDFX-EXP.13 (the CDFX export dialog and its opener, `62661e616`); every other assertion is kept as it is
examples: (T-2) the tree after inc-3 -> 24 dialogs, `CdfxExportPatchScreen` and `_CopyQuitScreen` among them, dialogs without opener `[]`, passed True (base pin 23: passed False, `assert 24 == 23`)
examples: (T-3) a mutant that removes the construction and the push of `CdfxExportPatchScreen` from `on_cdfx_import_panel_export_json_requested` -> dialogs without opener `['CdfxExportPatchScreen']`, passed False (the census counts the construction in a reached function as the opener, so removing the push alone leaves it counted)
module: tests/test_b103_copy_quit_dialog.py

MEASURED_SAFE_TEXT_CONSUMERS
req: R-HYG.7
in: set[str] measured
out: set[str] pinned
func: the declared safe-text consumer set; three modules are added with a comment citing R-CDFX-EXP.17 (`cdfx_export_modal`, `62661e616`), R-FULL-CMP.22 (`full_cal_compare`, `aa0c4537b`) and R-CHIP-001.25 (`open_folder_chip`, CI-green inc-3 E5), each importing the name at its module top; the set-equality assertion is kept, so drift either way still fails
examples: (T-4) measured 34 importers of `s19_app.utils.safe_text` -> pinned 34, extra `[]`, missing `[]` (base: pinned 31, extra `['s19_app.tui.open_folder_chip', 's19_app.tui.screens_directionb.cdfx_export_modal', 's19_app.tui.screens_directionb.full_cal_compare']`)
examples: (T-5) a mutant that removes `from ...utils import safe_text` from `full_cal_compare` -> missing `['s19_app.tui.screens_directionb.full_cal_compare']`, census fails
module: tests/test_import_census.py

_EXCLUDED_LITERALS
req: R-HYG.8
in: str literal
out: str reason
func: the reasoned exclusions of the hue census; the 11 literals of the Check Report HTML style sheet are added in one block with the reason `check_report_service HTML export (R-BE.10) — browser surface, not the TUI`, the wording of the diff, artifact diff and flow report blocks; no literal is claimed, and no entry is removed
examples: (T-6) literal `#0f131a` (page background, line 1011) -> reason `check_report_service HTML export (R-BE.10) — browser surface, not the TUI`; the other 10: `#e6edf3`, `#58d1eb`, `#161b24`, `#2b3445`, `#1b2230`, `#9ccfd8`, `#141922`, `#ff6b81`, `#f5c542`, `#2d2210`
examples: (T-7) the sweep of the package after inc-3 -> 82 distinct literals, unaccounted `{}` (base: 11 unaccounted, all in `check_report_service.py` lines 1011 to 1027); `#54efae` stays claimed as GREEN
examples: (T-8) a mutant that changes the page background to `#0f131b` -> unaccounted `{'#0f131b': ['tui/services/check_report_service.py:1011']}`, census fails
module: tests/test_tui_patch_json.py

records_identity_sweep
req: R-HYG.9, R-HYG.10
in: list[str] tracked; dict[str, int] digests; str wsl_account
out: list[str] hits
func: new law guard; reads every file `git ls-files -- .dev-flow` lists, none skipped: a UTF-16 file through its byte order mark, any other as bytes (an ASCII token appears as it is in UTF-8 and every 8-bit encoding); reports `<file>: <form>` for each home path (Linux, macOS, Windows, WSL-share spellings) and pytest temp folder of an operator account (R-HYG.9) and each word, or dashed part of a word, that is a listed token in any letter case (R-HYG.10); the accounts are the private-token list's digests (`tests/test_no_private_tokens.py`) plus the WSL account's path forms; nothing is read from the running machine
examples: (T-9) a tracked record holding `cd /home/<account>/Github/s19_app` with `<account>` listed -> 1 R-HYG.9 hit `home path of an operator account` and 1 R-HYG.10 hit `operator name`; `C:\Users\<ACCOUNT>\x` in capitals -> the same two hits; `/tmp/pytest-of-<account>/pytest-3` -> 1 R-HYG.9 hit `pytest temp folder of an operator account` and 1 name hit
examples: (T-10) a tracked record holding `/home/runner/work`, `<home>/Github`, `pytest-of-<user>`, `/home/end` and a GitHub link of the WSL account -> 0 hits
examples: (T-11) a record holding `home test build root runner user dev /home/test/x pytest-of-root`, swept with `HOME` a folder named `home`, `USER` `test`, the host `build` and the login `root` -> 0 hits (no name is read from the running machine)
examples: (T-12) the records folder at the parent of the redaction commit -> R-HYG.9 hits in 86 files, R-HYG.10 hits in 73 files (the 82 and 69 of `evidence/measured-guards.txt` plus 4 UTF-16 records of batch-102 holding the Windows account)
examples: (T-17) a UTF-16 record with its byte order mark holding `C:\Users\<account>\x` -> 1 home-path hit and 1 name hit; read as raw bytes it holds none
module: tests/test_ci_green_inc4_records_privacy.py

records_redaction
req: R-HYG.9, R-HYG.10
in: str line
out: str redacted
func: data change; the batch rule of `../evidence/REDACTION.txt` applied with sed to each of the 82 files of `evidence/measured-guards.txt`: the home path of an operator account becomes `<home>`, the account name `<user>`; substitution inside a line only, so every file keeps its line count and every registry provenance `file:line` stays valid
examples: (T-13) `cd /home/<account>/Github/s19_app` -> `cd <home>/Github/s19_app`
examples: (T-14) `/tmp/pytest-of-<account>/pytest-12/test_x0` -> `/tmp/pytest-of-<user>/pytest-12/test_x0`
examples: (T-15) a line `ran by <account> on Python 3.11` -> `ran by <user> on Python 3.11`
examples: (T-16) the 82 files -> 0 sweep hits, each file's line count equal before and after
module: .dev-flow/2026-12-12-ci-green/evidence/REDACTION.txt
