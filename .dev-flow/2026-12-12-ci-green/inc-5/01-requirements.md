# Requirements, CI-green batch, increment 5 (CI-only failures, timing oracles and same verdict on any machine)

## User stories

**US-1.** As an operator, I want every push to `main` to end with a CI verdict inside the time limits, so that a red run means a defect and not a timeout.

**US-2.** As an operator, I want CI to catch code that does not run on the supported Python before merge, and to give the same verdict on any machine, so that agent batches cannot merge a broken tree unnoticed.

**US-3.** As an operator, I want every test failing on `main` resolved as a product fix or a test updated to an approved requirement, so that the suite is a trustworthy gate for the CDFX and curve-editor batches that follow.

## Scope

Rule of the increment (rule of the plan): the product is brought into line, or a test is updated to an approved requirement, or a test is made independent of its environment; a guard is never weakened and no bound is loosened. The inventory is the full local run of the batch head `8cdbbbf1b` (incs 1 to 4 landed) in `evidence/head-full-run.txt`: 7 failures in lane 1 and 18 in lane 2. Each item below was measured by the conductor's diagnosis (items 1 to 15, root cause and chosen fix per item); `triage.md` of this folder is older and is superseded by this list where they differ: the key-latency failures are deterministic (a focus chain of 1 widget), not timing, and the Staging Sheet failures are a stale test oracle, not a product hang.

- In, test oracle updated to an approved requirement (rule b, items 1 and 2): 9 Staging Sheet ids of lane 2 (R-PE-BENCH.94/1, .97/1, .97/3, .98/1, .100/3, .101/2, .101/5 in the acceptance file; .101/1, .101/6 in the worker file) and R-PE-BENCH.96/2. Since U1 Inc 2 (`18dd2b503`, R-U1.10) the staging sheet window draws a `heavy` accent border while the focus is within it; the tests' idle-look reader strips only the `round` glyphs, and the top-row reader scrolls the window on every 10 ms poll when the `round` corner is absent. The readers recognise both border weights; 96/2 reads the idle title in the focus state the busy read has. The canon glossary CTX-PE-BENCH (idle look) is amended to the shipped border (Before and After in `03-rulings.md`); no bound changes. All 10 fail at `e9045696a` too.
- In, test key pair updated to an approved requirement (rule b, item 3): R-A2L-REFRESH.033 arms copy, parse, enrichment, context, case06-full-processing and AT-ALP-I2-2. The pair Tab then Shift+Tab cannot move the focus in the empty workspace, whose focus chain is 1 widget since R-U1.8.1 and R-U1.9; the pair becomes Alt+1 then Escape (0.039 s and 0.019 s measured), and the pair fails at once with the chain length if its first key opens no chain of more than 1 widget.
- In, test isolation (rule c, item 4): a failing timing arm leaves its held load worker blocked up to 180 s, after which the worker runs its parse CPU-bound while later tests run; the merge-save timing test of batch-100 (TC-B100-05, bound 1.0 s, 0.21 to 0.31 s alone) took 2.278 s in the lane, and one CPU-bound thread in the process reproduces 2.392 s. The arms release every held worker when they end (new row R-TST.217); the 1.0 s bound is kept. The source of the 2.278 s is not proven; the held workers are the strongest suspect.
- In, test made independent of timer phase (rule c, item 5): R-A2L-CACHE.051 warm image arm of `software_a`. The cache spans total 51 to 60 ms and one 50 ms timer makes the non-vacuity check a coin flip; five 50 ms timers at phase offsets of 10 ms make every span of 10 ms or more hold a due tick. The 50 ms tick of the canon row is kept.
- In, census re-pinned to an approved member (rule b, item 6): the 3 palette censuses miss `open_project_folder`, the command `Open project folder` that inc-3 approved as R-CHIP-001.20; each adds it citing that row; the frozen artifact of AT-B78-03 is not touched.
- In, help check updated to an approved requirement (rule b, item 7): the CRC Designer help names `Open templates/`, which since inc-3 is the folder entry of the top menu (R-NAV-N1.10), shown while a chip window is active and outside the window container the check reads; the check counts the folder entry's label for an active chip window. R-WHELP.12 is unchanged.
- In, test race removed (rule c, item 8): the two picker tests send Space then Enter about 175 ms apart, and the toolkit drops a button press while the button's 0.2 s pressed state lasts; the second key waits until the pressed state has ended. R-PICKER-CORRECT.011 is unchanged. Both fail at `e9045696a` too.
- In, test made independent of its environment (rule c, items 9, 10, 11): the flow report path test requires absent the last part of the home folder (`h` in the inventory run); the two privacy guards of R-PASTE.36 and R-DOC-ARCHIVE.4 take account and host names from the machine (76131 hit lines across the two with the home folder named `home`); the headless clipboard tests assert the display variables unset and fail on a desktop. The flow report test plants a synthetic account; the privacy guards take the accounts and hosts listed by digest in the private-token list (the shape of inc-4's records guard) and read nothing from the machine; the clipboard tests clear the display variables themselves. The canon definition local identity is amended (Before and After in `03-rulings.md`); the rows keep their text. Inc-4 handed these two guards to this increment (`../inc-4/03-rulings.md`, the R-PASTE.36 paragraph).
- In, deferred findings of inc-1 (items 12, 13): F-13, the shard line is not printed under `-q`, which both serial lanes use (R-TST.212 cases /1 and /2 are partial until fixed); F-14, the serial lanes start after a failed compile. Both close here (`../inc-1/03-rulings.md`).
- In, CI limit (item 14): the OS clipboard test step of the clipboard workflow (about 260 serial tests, about 10 s each, on the real Windows clipboard) reached its 45-minute limit at 95 % on run 48921232368 at `7d75a4588` (started 02:47:50, stopped 03:32:45); the step needs about 48 minutes. The step limit becomes 65 minutes and the job limit 80 (about 35 % headroom). No test pins either value today.
- Confirmed, text unchanged: R-PE-BENCH.94, .96, .97, .98, .100, .101; R-A2L-REFRESH.033; R-A2L-CACHE.051; R-WHELP.12; R-PICKER-CORRECT.011; R-PASTE.36; R-DOC-ARCHIVE.4; R-FLOW-RPT.7; R-CHIP-001.20 and R-NAV-N1.10 (inc-3); R-TST.208 (inc-1); R-U1.10; R-PASTE.21 (the clipboard tests still open no real OS clipboard).
- Amended thresholds of inc-1 rows (Before and After in `03-rulings.md`): R-TST.12 (the compile outcome joins the serial-lane condition) and R-TST.212 (the `-q` runs).
- No new test module: every new test lives in an existing file, so the id-registry's declared count of scanned test modules stays 437.
- Out (noted, item 15): the load-sensitive R-U1.10 dual-channel focus test (failed once under heavy contention, passes alone) and the R-PE-BENCH 94/4 and 95/1 timings seen earlier; none fails in the head run, so none is changed unless the batch-end full run shows it.
- Out: the E0 CI-only ids that pass in the full local run of the head; the first CI run of the batch head is their verdict at batch end. The snapshot job and branch protection (inc-1 F-8, batch-end note).
- Out, changed by inc-1 on the same branch and not edited here: `tests/support/shard.py`, `pyproject.toml`, `CLAUDE.md`.
- Out, changed by inc-2 and inc-3 on the same branch and not edited here: `s19_app/tui/patch_four_base.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/window_help.py`, `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/open_folder_chip.py`, `s19_app/tui/segment_split_view.py`, `s19_app/tui/services/folder_open_service.py`, `s19_app/tui/styles.tcss`, `s19_app/tui/top_menu.py`.
- Out, changed by inc-4 on the same branch and not edited here: `tests/test_no_private_tokens.py` (read for its digest list, never edited), `tests/test_ci_green_inc4_records_privacy.py`, `tests/test_import_census.py`, `tests/test_tui_patch_json.py`, `tests/test_b103_copy_quit_dialog.py`, `tests/test_id_registry.py`.

## Definitions

```text
chip window        (inc-3) A main window that has a folder entry: Patch
                   Editor, Check Editor, Checks, CRC Designer, Flow Builder,
                   Flow Execution.
idle look          (CTX-PE-BENCH, amended) The staging sheet window's border
                   and title with no busy cue: the border of the stylesheet
                   (round in the rule colour; heavy in the accent while the
                   focus is within, R-U1.10) and the title STAGING SHEET.
timing arm         One parametrized case of a test marked serial_timing.
held worker        A load worker a timing arm stops at a gate it opens later.
key pair           The two operator keys a key-latency arm delivers and times.
palette census     A test that pins the set of command palette actions:
                   the non-binding extras, the live deltas of the frozen
                   artifact, the 38 frozen action ids.
private-token list The sha256 digests and lengths of the operator's accounts,
                   host names and LAN addresses in the repository's private-
                   token law; a token itself is never written.
local identity     (canon, amended) a leak form of the redaction gate, an
                   account or host name listed in the private-token list, or
                   a drive-letter path into a synced cloud folder.
shard line         The line S19_TEST_SHARD: <index>/<count>.
display variables  DISPLAY and WAYLAND_DISPLAY.
headless clipboard The clipboard tests of the batch-103 core and copy-views
tests              files that drive the Linux path with no display.
clipboard workflow The GitHub workflow that runs the OS clipboard tests on a
                   Windows runner.
```

## Requirements

New rows take ids after R-TST.213, the last id inc-1 gave the test-infrastructure family (the canon ends at R-TST.203). Confirmed rows keep their canon text, R-TST.12 and R-TST.212 the text of inc-1 and R-CHIP-001.20 the text of inc-3.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-TST.12 | If lane 1 of a `tui-ci` shard job fails or reaches its time limit, then the system shall still run the serial lane of that shard job and mark the job failed. [US-1] | 2/2 serial-lane conditions read `!cancelled()`, the install outcome and the compile outcome, and neither reads lane 1's outcome | a mutant that gates the serial lane on lane 1 success |
| R-TST.214 | If the compile step of a `tui-ci` shard job fails, then the system shall start neither test lane of that shard job. [US-1, US-2] | 4/4 lane steps of the shard job are skipped on a failed compile: 2/2 serial-lane conditions require the compile outcome `success`, 2/2 lane-1 conditions hold no status function, and the compile step carries the id `compile` | a mutant that removes the compile outcome from the push serial-lane condition |
| R-TST.212 | While a test session runs with a valid shard setting, the system shall print the header line `S19_TEST_SHARD: <index>/<count>` before the first test result, with or without parallel workers. [US-1] | 4/4 runs print the line exactly once before the first test result: serial and 2 workers, each at `-v` and at `-q` | a mutant that prints the shard line from the report-header hook only |
| R-TST.215 | The system shall stop the OS clipboard test step of the clipboard workflow after 65 minutes. [US-1] | 1/1 step limit equals 65, at least 30 % above the 48 minutes the step needs (45 minutes reached at 95 % on run 48921232368) | a mutant that sets the step limit back to 45 |
| R-TST.216 | The system shall stop the clipboard workflow job after 80 minutes. [US-1] | 2/2 checks: the job limit equals 80, and the step limits of the job (5 plus 65) plus 10 minutes for the steps without a limit fit in it | a mutant that sets the job limit back to 60 |
| R-PASTE.36 | If a committed text file of the batch-101 or the batch-103 records folder holds a leak form of the redaction gate, then the system shall fail the redaction gate test. [US-3] | 2/2 checks: the two records folders give 0 hits on the batch head, and each of the 9 planted leak forms is named, the account form through a synthetic token listed by its digest | a mutant that removes the digest-listed accounts from the account and host form of the gate |
| R-TST.218 | The system shall give the redaction gate test the same verdict whatever the home folder, login account and host name of the machine that runs the suite. [US-2] | 3/3 environments give 0 hits on the batch head: the operator's, the home folder named `home` with the login `home`, and the login `test` with the host `build` | a mutant that adds the last part of the home folder to the names the gate searches |
| R-DOC-ARCHIVE.4 | The system shall hold no local identity in the files of the archive folder. [US-3] | 2/2 checks: the archive folder gives 0 hits on the batch head, and a planted line holding a synthetic token listed by its digest gives 1 hit | a mutant that removes the digest-listed accounts from the archive scan |
| R-TST.219 | The system shall give the archive identity scan the same verdict whatever the home folder, login account and host name of the machine that runs the suite. [US-2] | 3/3 environments give 0 hits on the batch head: the operator's, the home folder named `home` with the login `home`, and the login `test` with the host `build` | a mutant that adds the last part of the home folder to the names the archive scan searches |
| R-FLOW-RPT.7 | The system shall write paths into the flow report relative to the project folder, never absolute. [US-3] | 2/2 planted diagnostics, a Windows and a POSIX absolute path holding a synthetic account, reach the report with 0 occurrences of the account, `C:`, `Users` and `/home/`, and with `FileExistsError` and `reports` kept | a mutant that makes the absolute-path redaction of the flow report return each message unchanged |
| R-TST.221 | The system shall give the flow report path test the same verdict whatever the home folder and login account of the machine that runs the suite. [US-2] | 3/3 environments pass: the operator's, the home folder named `h`, and the home folder named `home` with the login `home` | a mutant that adds the last part of the home folder to the names the test requires absent |
| R-TST.220 | The system shall give the headless clipboard tests the same verdict with the display variables set or unset in the environment that runs the suite. [US-2] | 2/2 environments give the same passed count for the two headless clipboard files, `DISPLAY` `:0` with `WAYLAND_DISPLAY` `wayland-0` and both unset, with 0 writes reaching the real OS clipboard | a mutant that restores the display-unset assertion of the copy-views clipboard fixture |
| R-PE-BENCH.94 | When a busy job's pending time reaches the grace of CTX-PE-BENCH, the system shall show the busy cue. [US-3] | 1/1 key to LARGE with the focus within the sheet shows the busy cue within 0.5 s of the grace (0.225 s measured) | a mutant that never shows the busy cue |
| R-PE-BENCH.96 | The system shall write the busy title of CTX-PE-BENCH, with the busy pill in its style. [US-3] | 2/2 painted reads: the pill bold `#0a0e1b` on `#f5c26b`, and `STAGING SHEET` in the colour of the idle look read in the same focus state | a mutant that paints the title words of the busy title in the unfocused title colour `#969aad` |
| R-PE-BENCH.97 | While the busy cue shows, the system shall advance its spinner and its pending time at every cue tick. [US-3] | 2/2 arms of LARGE's real decode: every cue tick paints a different title, and the gaps between changed titles have a median of at most 0.2 s and a maximum of at most 0.5 s (0.096 s and 0.316 s measured) | a mutant that stops the spinner frame and the pending time from advancing |
| R-PE-BENCH.98 | While a record stage's write and refresh run, the system shall keep advancing the busy cue at least every 0.5 s. [US-3] | 1/1 large record stage: the largest gap between cue changes from the write to the leave is at most 0.5 s (0.226 s measured) | a mutant that stops the cue tick during the write and refresh |
| R-PE-BENCH.100 | When a busy job ends with its result, the system shall return the staging sheet window to its idle look within 0.3 s. [US-3] | 1/1 written record with the focus within the sheet returns to the idle look within 0.3 s of its last step (0.000 s measured) | a mutant that never clears the busy cue after a job ends with its result |
| R-PE-BENCH.101 | If a busy job ends with a refusal or an error, then the system shall return the staging sheet window to its idle look within 0.3 s. [US-3] | 4/4 arms return to the idle look within 0.3 s: a refused encode (0.013 s), a record made stale by an undo (0.043 s), a preview refusal (0.043 s) and a decode whose worker raises (0.081 s to 0.159 s) | a mutant that keeps the busy cue after a job ends with a refusal |
| R-A2L-REFRESH.033 | While a direct A2L attach copies, parses or performs post-parse work on its worker, the system shall acknowledge each operator key within 1.0 second of its delivery to the application. [US-3] | 6/6 key-latency cases (5 phase arms and AT-ALP-I2-2) acknowledge each key of the pair Alt+1 then Escape within 1.0 s (0.039 s and 0.019 s measured), each key moving the focus | a mutant that runs the A2L parse on the UI thread |
| R-TST.217 | If a timing arm that holds a load worker fails, then the system shall release that worker before the arm ends. [US-3] | 1/1 arm with a failure planted inside its parse hold leaves 0 held workers alive 5 s after it ends, against a wait of up to 180 s today | a mutant that releases the held worker on the success path only |
| R-A2L-CACHE.051 | While the system hashes an A2L file, reads an entry or stores an entry, the system shall fire each due 50 ms UI timer tick no more than 100 ms late. [US-3] | 8/8 CI arms: every due tick inside a hash, read or store span fires at most 100 ms late, and each of the 4 `software_a` arms holds at least 1 due tick inside its spans, with five 50 ms timers at phase offsets 0, 10, 20, 30 and 40 ms | a mutant that delays each cache store by 150 ms on the UI thread |
| R-CHIP-001.20 | The system shall list the command `Open project folder` in the command palette. [US-3] | 3/3 palette censuses list `open_project_folder` as an approved member citing this row, and the frozen artifact still holds 38 actions | a mutant that removes the palette entry |
| R-WHELP.12 | The system shall name in a help section only keys, controls and behaviour its window has. [US-3] | 39/39 named controls are painted by their window, the folder entry's label counted for the active chip window (CRC Designer: `Open templates/`) | a mutant that hides the folder entry while the CRC Designer is the active window |
| R-PICKER-CORRECT.011 | When the Patch Editor is shown, the system shall present the shared pick-mode selector with include and `Add list` controls and no duplicate Check ids. [US-3] | 2/2 picker tests: Space then Enter on the include control toggle the row on then off with 0 net picks, the second key sent after the first press's 0.2 s pressed state ended | a mutant whose include control adds the row on every press and never removes it |

## Worker groups

Four worker groups. Source files (the cap of 4 counts the workflow files and `tests/conftest.py`): G1 has 3, G2, G3 and G4 have none. Test files are listed by group; no test file is shared between groups.

### Slice G1, CI gate and same verdict on any machine

| Function | File | Requirements |
|---|---|---|
| tui-ci job: compile step id and the two serial-lane conditions | .github/workflows/tui-ci.yml | R-TST.12, R-TST.214 |
| clipboard-windows job: OS clipboard step limit and job limit | .github/workflows/clipboard-windows.yml | R-TST.215, R-TST.216 |
| pytest_sessionstart prints the shard line, replacing pytest_report_header | tests/conftest.py | R-TST.212 |
| LANE_2_IF_PR, LANE_2_IF_PUSH and a lane-gating test | tests/test_suite_hygiene.py | R-TST.12, R-TST.214 |
| clipboard workflow limit test | tests/test_suite_hygiene.py | R-TST.215, R-TST.216 |
| _redaction_hits over the private-token list, _local_identity_names removed | tests/test_suite_hygiene.py | R-PASTE.36, R-TST.218 |
| test_valid_setting_prints_the_shard_header_first with -q arms | tests/test_ci_green_shard.py | R-TST.212 |
| test_r_paste_36_1 caller of _redaction_hits; headless display fixture | tests/test_b103_clipboard_core.py | R-PASTE.36, R-TST.220 |
| clipboard fixture clears the display variables | tests/test_b103_copy_views.py | R-TST.220 |
| _local_identity_hits over the private-token list, _local_account_and_host_names removed | tests/test_b101_doc_hygiene.py | R-DOC-ARCHIVE.4, R-TST.219 |
| test_tc016b with a planted synthetic account | tests/test_flow_report_service.py | R-FLOW-RPT.7, R-TST.221 |

G1 has 3 source files (the two workflows and `tests/conftest.py`) and the tests `tests/test_suite_hygiene.py`, `tests/test_ci_green_shard.py`, `tests/test_b103_clipboard_core.py`, `tests/test_b103_copy_views.py`, `tests/test_b101_doc_hygiene.py` and `tests/test_flow_report_service.py`.

### Slice G2, Staging Sheet idle look

| Function | File | Requirements |
|---|---|---|
| title_of reads both border weights | tests/test_b103_inc9b_at.py | R-PE-BENCH.94, R-PE-BENCH.97, R-PE-BENCH.98, R-PE-BENCH.100, R-PE-BENCH.101 |
| top_row scrolls only with neither top corner painted | tests/test_b103_inc9b_w.py | R-PE-BENCH.101 |
| test_r_pe_bench_96_2 reads the idle title with the focus within | tests/test_b103_inc9b_w.py | R-PE-BENCH.96 |

G2 has no source file; its tests are `tests/test_b103_inc9b_at.py` and `tests/test_b103_inc9b_w.py`.

### Slice G3, A2L timing arms

| Function | File | Requirements |
|---|---|---|
| _focus_key_pair with Alt+1 then Escape and the chain check | tests/test_alp_inc2_a2l_attach.py | R-A2L-REFRESH.033 |
| _release_held_workers at the end of every key-latency arm | tests/test_alp_inc2_a2l_attach.py | R-TST.217 |
| _Ticks with five phase-offset timers | tests/test_p279_i3_cache_load.py | R-A2L-CACHE.051 |

G3 has no source file; its tests are `tests/test_alp_inc2_a2l_attach.py` and `tests/test_p279_i3_cache_load.py`.

### Slice G4, lane-1 ripple of inc-3 and the picker race

| Function | File | Requirements |
|---|---|---|
| tc007 extras and AT-B78-03 live deltas plus open_project_folder | tests/test_tui_commandbar.py | R-CHIP-001.20 |
| the live deltas of the palette-label test plus open_project_folder | tests/test_u1_inc3_palette_nav.py | R-CHIP-001.20 |
| test_r_whelp_12_2 counts the folder entry of an active chip window | tests/test_b101_help_legend_docs.py | R-WHELP.12 |
| tc_b102_pe_02 waits for the pressed state to end | tests/test_b102_patch_picker.py | R-PICKER-CORRECT.011 |
| r011 include case waits for the pressed state to end | tests/test_b103_picker_editor.py | R-PICKER-CORRECT.011 |

G4 has no source file; its tests are `tests/test_tui_commandbar.py`, `tests/test_u1_inc3_palette_nav.py`, `tests/test_b101_help_legend_docs.py`, `tests/test_b102_patch_picker.py` and `tests/test_b103_picker_editor.py`.
