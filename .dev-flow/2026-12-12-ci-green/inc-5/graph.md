# CI-green inc-5 graph

The prototype is this graph only, written as the differences from the code at `8cdbbbf1b`. Measured facts it cites: `evidence/head-full-run.txt` (the inventory) and the conductor's diagnosis of items 1 to 15 (`01-requirements.md`, Scope). Examples that name an account write a synthetic one; a real account, host or home path is never written into the repository.

Worker groups: G1 (CI gate and same verdict on any machine: `.github/workflows/tui-ci.yml`, `.github/workflows/clipboard-windows.yml`, `tests/conftest.py`, and six test files), G2 (Staging Sheet idle look: two test files), G3 (A2L timing arms: two test files), G4 (lane-1 ripple: five test files). No product module changes. Shared interfaces: none; every file has one owner group.

## Nodes

tui_ci_job
req: R-TST.12, R-TST.214
in: str event; str compile_outcome; str lane1_outcome
out: list[str] lanes_run
func: the tui-ci shard job; the compile step gets `id: compile`; both serial-lane conditions become `github.event_name == '<event>' && !cancelled() && steps.install.outcome == 'success' && steps.compile.outcome == 'success'`; the lane-1 conditions keep no status function, so the implicit success skips lane 1 after a failed compile; limits, matrix and commands unchanged
examples: (T-1) event `push`, compile `success`, lane 1 `failure` -> lanes run `[lane 1, serial lane]`, job failed (R-TST.12 kept)
examples: (T-2) event `pull_request`, compile `failure` (a planted PEP 701 f-string on Python 3.11) -> lanes run `[]`, job failed by the compile step; base: the serial lane still starts and runs up to 45 min on a tree that does not compile (inc-1 F-14)
examples: (T-3) event `push`, cancelled run -> lanes run `[]`
module: .github/workflows/tui-ci.yml

clipboard_windows_job
req: R-TST.215, R-TST.216
in: int step_minutes_needed
out: tuple[int, int] limits
func: the clipboard-windows job; the step `Run the OS clipboard tests and audit every JUnit outcome` goes from `timeout-minutes: 45` to 65 and the job from 60 to 80; the 5-minute manifest step is unchanged
examples: (T-4) run 48921232368 at `7d75a4588`: step started 02:47:50, stopped at its 45-minute limit 03:32:45 at 95 % -> about 48 min needed; limits `(65, 80)`, headroom 65 / 48 = 1.35
examples: (T-5) step limits 5 + 65 = 70, plus 10 min for checkout, setup and install -> 80 <= job limit 80
module: .github/workflows/clipboard-windows.yml

pytest_sessionstart
req: R-TST.212
in: pytest.Session session
out: None
func: in the repository's own session with a valid shard, writes the shard line through the terminal reporter, which `-q` does not silence; a session with no terminal reporter (an xdist worker) writes nothing; `pytest_report_header` is removed so `-v` prints the line once, not twice
examples: (T-6) setting `2/4`, `-q`, serial -> 1 line `S19_TEST_SHARD: 2/4` before the first result; base: 0 lines (`1 passed, 31 deselected` and no shard line, inc-1 F-13)
examples: (T-7) setting `2/4`, `-q -n 2` -> 1 line; setting `2/4`, `-v` -> 1 line (not 2)
examples: (T-8) no setting -> 0 lines; setting `0/4` in an inner session rooted outside the repository -> 0 lines
module: tests/conftest.py

pytest_report_header
req: R-TST.212
in: pytest.Config config
out: None
func: removed; the inc-1 node of this name and module is superseded by `pytest_sessionstart` above, because pytest prints no report header at `-q` and keeping both would print the shard line twice at `-v`
examples: (T-44) setting `2/4`, `-v` -> the shard line printed once, by `pytest_sessionstart`; no function of this name in `tests/conftest.py`
module: tests/conftest.py

test_valid_setting_prints_the_shard_header_first
req: R-TST.212
in: str verbosity; str | None workers
out: bool passed
func: parametrized over verbosity `-v`, `-q` and workers None, `2`: asserts exactly one shard line, before the first result line (`PASSED` under `-v`, the progress line under `-q`)
examples: (T-9) 4 arms `(-v, None)`, `(-v, 2)`, `(-q, None)`, `(-q, 2)` -> 4 passed; base: the 2 `-q` arms fail with 0 shard lines
module: tests/test_ci_green_shard.py

LANE_2_IF_PUSH
req: R-TST.12, R-TST.214
in: str event
out: str condition
func: the pinned serial-lane conditions `LANE_2_IF_PR` and `LANE_2_IF_PUSH` each gain `&& steps.compile.outcome == 'success'`; the R-TST.12 test compares the workflow with them unchanged in form
examples: (T-10) event `push` -> `github.event_name == 'push' && !cancelled() && steps.install.outcome == 'success' && steps.compile.outcome == 'success'`
module: tests/test_suite_hygiene.py

test_r_tst_214_a_failed_compile_starts_no_test_lane
req: R-TST.214
in: str workflow
out: bool passed
func: new; reads the tui-ci shard steps: the compile step has `id: compile`, both serial-lane conditions hold `steps.compile.outcome == 'success'`, and neither lane-1 condition holds `always()`, `!cancelled()`, `failure()` or `success()`
examples: (T-11) the workflow after G1 -> passed True; the workflow at `8cdbbbf1b` -> passed False (no `id: compile`)
examples: (T-12) a mutant that removes the compile outcome from the push serial-lane condition -> passed False
module: tests/test_suite_hygiene.py

test_r_tst_215_216_clipboard_workflow_limits
req: R-TST.215, R-TST.216
in: str workflow
out: bool passed
func: new; parses the clipboard workflow: the OS clipboard step limit equals 65 and the job limit 80, and the sum of the step limits plus 10 fits in the job limit
examples: (T-13) the workflow after G1 -> `(65, 80)`, 5 + 65 + 10 = 80 <= 80, passed True; the workflow at `8cdbbbf1b` -> `(45, 60)`, passed False
module: tests/test_suite_hygiene.py

_redaction_hits
req: R-PASTE.36, R-TST.218
in: Path root; dict[str, int] identity_digests; frozenset skip
out: list[str] hits
func: the account and host form now scans each file's bytes through `text_bytes` with `find_forbidden_tokens` against a digest map (the private-token list `FORBIDDEN_DIGESTS` in the gate, a synthetic map in the probes) and reports `<file>: local account or host name: line <n>`, never the token; `_local_identity_names` is removed, so nothing is read from HOME, USER, USERNAME, COMPUTERNAME, HOSTNAME or the host name; every other leak form is unchanged
examples: (T-14) the two records folders on the batch head, the home folder named `home` and the login `home` -> 0 hits; base: the hits of `home` across both privacy guards, 76131 lines in all
examples: (T-15) a planted file `probe-identity-xq7 ran it` with the map `{sha256("probe-identity-xq7"): 18}` -> 1 hit `local account or host name`; the same file with the map `{}` -> 0 hits
examples: (T-16) the login `test`, the host `build`, the records folders on the batch head -> 0 hits
module: tests/test_suite_hygiene.py

test_r_paste_36_1_redaction_gate_scans_batch_103_and_names_planted_leaks
req: R-PASTE.36
in: Path tmp_path
out: bool passed
func: the caller passes `FORBIDDEN_DIGESTS` in place of the removed `_local_identity_names()`; the two planted forms are still named
examples: (T-17) a planted batch-103 file with a LAN address and `cd /home/alice/work` -> named `lan address` and `posix home path outside the runner image`, passed True
module: tests/test_b103_clipboard_core.py

_headless_display
req: R-TST.220
in: pytest.MonkeyPatch monkeypatch
out: None
func: new autouse fixture of the core clipboard file; deletes DISPLAY and WAYLAND_DISPLAY for each test, so `_assert_linuxh_headless` holds on any machine and the product's Linux path never reaches a desktop clipboard; a test that needs a display sets it in its own body
examples: (T-18) DISPLAY `:0`, WAYLAND_DISPLAY `wayland-0` -> the file passes with the same count as with both unset; base: every test that calls `_assert_linuxh_headless` fails with `LinuxH requires DISPLAY unset`
module: tests/test_b103_clipboard_core.py

clipboard
req: R-TST.220
in: pytest.MonkeyPatch monkeypatch
out: ClipboardLedger ledger
func: the autouse fixture of the copy-views file deletes DISPLAY and WAYLAND_DISPLAY before its off-Windows assertion; the ledger stand-in of the OS write is unchanged, so 0 writes reach the real clipboard
examples: (T-19) DISPLAY `:0` -> ledger writes recorded, 0 OS clipboard writes, the file passes; base: every test errors in setup with `LinuxH requires DISPLAY unset`
module: tests/test_b103_copy_views.py

_local_identity_hits
req: R-DOC-ARCHIVE.4, R-TST.219
in: str text; dict[str, int] identity_digests
out: list[str] hits
func: the account and host part scans the text with `find_forbidden_tokens` against the digest map (default `FORBIDDEN_DIGESTS`) and reports `local account or host name: line <n>`; `_local_account_and_host_names` is removed; the leak forms and the cloud-drive form are unchanged
examples: (T-20) the archive folder on the batch head, the home folder named `home` and the login `home` -> 0 hits; the login `test` and the host `build` -> 0 hits
examples: (T-21) the text `ran by zq9plantedacct` with the map `{sha256("zq9plantedacct"): 14}` -> 1 hit; with `{}` -> 0 hits
module: tests/test_b101_doc_hygiene.py

test_tc016b_exception_diagnostics_do_not_leak_absolute_paths
req: R-FLOW-RPT.7, R-TST.221
in: str leaky
out: bool passed
func: parametrized over a Windows and a POSIX diagnostic, each holding the synthetic account `zq9PlantedAcct`; reads nothing from HOME, USERPROFILE, USER, USERNAME or the operating system; asserts the account, `C:`, `Users` and `/home/` absent and `FileExistsError` and `reports` kept
examples: (T-22) `FileExistsError: [Errno 17] File exists: '/home/zq9PlantedAcct/.cache/x/reports'` -> report without the account and `/home/`, with `FileExistsError` and `reports`, passed True
examples: (T-23) the Windows form `C:` + `Users` + `zq9PlantedAcct` + `AppData` path -> passed True; with the redaction replaced by the identity -> passed False (the account assertion fails)
examples: (T-24) the home folder named `h` -> passed True; base: `assert 'h' not in '# Flow report ...'` fails
module: tests/test_flow_report_service.py

title_of
req: R-PE-BENCH.94, R-PE-BENCH.97, R-PE-BENCH.98, R-PE-BENCH.100, R-PE-BENCH.101
in: str row
out: str title
func: strips spaces and every box-drawing character (U+2500 to U+257F) from both ends of the painted top border row, so the `round` and the `heavy` border both read as their title
examples: (T-25) `┏━ STAGING SHEET ━━━━┓` -> `STAGING SHEET`; base: the row unchanged, so the idle look is never seen
examples: (T-26) `╭─ STAGING SHEET ────╮` -> `STAGING SHEET`
examples: (T-27) after the fix, measured: 94/1 cue 0.225 s (bound 0.5); 97/3 median gap 0.096 s (0.2), max 0.316 s (0.5); 98/1 max gap 0.226 s (0.5), base `170 s` (the 180 s watch end); 100/3 idle 0.000 s (0.3); 101/2 0.013 s; 101/5 0.043 s (0.3)
module: tests/test_b103_inc9b_at.py

top_row
req: R-PE-BENCH.101
in: App app
out: str row
func: scrolls the window's top into view only when the painted top row holds neither `╭` nor `┏`; with the focus within (the heavy border) it no longer scrolls on every 10 ms poll
examples: (T-28) the row `┏━ STAGING SHEET ━┓` -> returned, no scroll; a row without either corner (the panel scrolled under the ribbon at 80x24) -> scroll, then returned
examples: (T-29) 101/1 idle 0.043 s and 101/6 idle 0.081 s to 0.159 s (bound 0.3); base 0.382 s and 0.390 s
module: tests/test_b103_inc9b_w.py

test_r_pe_bench_96_2_the_pill_is_bold_dark_on_amber_and_the_title_keeps_its_colour
req: R-PE-BENCH.96
in: str idle_colour; str busy_title_colour
out: bool passed
func: focuses `#patch_sheet_body` before reading the idle title, so the idle and the busy title are read in the same focus state; every assertion is kept
examples: (T-30) idle title read with the focus within `#91abec`, busy title `#91abec`, pill bold `#0a0e1b` on `#f5c26b` -> passed True; base: idle read with the focus outside `#969aad` against busy `#91abec` -> passed False
module: tests/test_b103_inc9b_w.py

_focus_key_pair
req: R-A2L-REFRESH.033
in: App app; float bound
out: tuple[float, float] latencies
func: delivers Alt+1 (opens the top menu, focus on a menu entry) then Escape (closes it, focus back); after the first key asserts the focus chain holds more than 1 widget, so a pair that cannot move the focus fails at once with the chain length, not after the 20 s acknowledgement wait
examples: (T-31) start focus `ListView#files_list`, chain `[EmptyStatePanel#empty_state_panel]` (1 widget): `alt+1` -> `Button#n1_go_workspace` in 0.039 s, chain 5; `escape` -> `EmptyStatePanel#empty_state_panel` in 0.019 s -> latencies `(0.039, 0.019)`
examples: (T-32) base pair: `tab` -> `EmptyStatePanel#empty_state_panel` in 0.009 s; `shift+tab` -> not changed after 3 s, `key 'shift+tab' never acknowledged` at 20 s, about 186 s per arm
module: tests/test_alp_inc2_a2l_attach.py

_release_held_workers
req: R-TST.217
in: list[Hold] holds; list[threading.Event] gates
out: None
func: new; each key-latency arm and AT-ALP-I2-2 register every `Hold` and the parse arm's `release_parse` gate and set them all in a `finally`, so a failing arm releases its held workers before it ends
examples: (T-33) the parse arm with a failure planted inside its hold -> `release_parse` set at the arm's end, the held parse returns, 0 held workers alive 5 s later; base: the worker waits in `release_parse.wait(180)` and then parses CPU-bound during later tests
examples: (T-34) TC-B100-05 merge, bound 1.0 s: 0.21 s to 0.31 s alone, 2.278 s in the lane, 2.392 s with one CPU-bound thread in the process
module: tests/test_alp_inc2_a2l_attach.py

_Ticks
req: R-A2L-CACHE.051
in: App app
out: list[tuple[float, float, float]] observations
func: five self-re-arming 50 ms timers started 0, 10, 20, 30 and 40 ms apart, all recording into one observation list; a due tick falls every 10 ms, so any span of 10 ms or more holds one; the lateness bound and the 50 ms period are unchanged
examples: (T-35) spans of 51 ms to 60 ms in total, one timer -> the `software_a` warm image arm sometimes holds no due tick (`no tick fell inside the cache spans`); five timers -> at least 5 due ticks inside 51 ms of spans
examples: (T-36) a mutant that delays each cache store by 150 ms on the UI thread -> a due tick inside the store fires about 150 ms late, 150 > 100, failed
module: tests/test_p279_i3_cache_load.py

test_tc007_palette_lists_every_bindings_action
req: R-CHIP-001.20
in: set[str] palette_actions
out: bool passed
func: the set of allowed non-binding palette actions gains `open_project_folder` with a comment citing R-CHIP-001.20 (CI-green inc-3); the set equality is kept, so drift either way fails
examples: (T-37) palette after inc-3 -> extra `{open_settings_menu, open_split_join_export, open_cdfx_import, open_reports_hub, open_full_cal_compare, open_a2l_compare, open_mac_compare, open_project_folder}`, passed True; base: `unexpected non-BINDINGS actions: [... 'open_project_folder']`
module: tests/test_tui_commandbar.py

test_at_b78_03_the_palette_action_set_matches_the_frozen_artifact
req: R-CHIP-001.20
in: list[str] observed
out: bool passed
func: the live deltas gain `open_project_folder` citing R-CHIP-001.20; the frozen artifact stays at 38 actions and is not regenerated
examples: (T-38) observed after inc-3 -> pre-change set equals the 38 frozen actions, passed True; base: `unexpected: ['open_project_folder']`
module: tests/test_tui_commandbar.py

test_r_u1_14_deduped_palette_labels_and_compare_hub_entries
req: R-CHIP-001.20
in: list[str] actions
out: bool passed
func: the live deltas gain `open_project_folder` citing R-CHIP-001.20; the frozen 38 ids in order are kept
examples: (T-39) actions after inc-3 -> `observed_pre == expected_frozen`, passed True; base: `extra={'open_project_folder'}`
module: tests/test_u1_inc3_palette_nav.py

test_r_whelp_12_2_named_controls_exist
req: R-WHELP.12
in: dict[str, set[str]] painted
out: bool passed
func: for a chip window (checks, patch, crc_designer of the windows read) the painted strings add the label of the top menu's folder entry `#n1_folder`, read while that window is active; the 39 named controls and the per-window container read are kept
examples: (T-40) CRC Designer active -> painted holds the folder entry label with `Open templates/`, missing `[]`, passed True; base: missing `[('crc_designer', 'Open templates/')]`
examples: (T-41) a mutant that hides the folder entry while the CRC Designer is active -> missing `[('crc_designer', 'Open templates/')]`, passed False
module: tests/test_b101_help_legend_docs.py

test_tc_b102_pe_02_id_isolation_and_highlight_mode
req: R-PICKER-CORRECT.011
in: Button include_btn
out: list[str] picked_after_keys
func: after `space`, waits with the real-time `wait_until` until the include button no longer has the class `-active` (the toolkit's 0.2 s pressed state, during which a press is dropped), then sends `enter`
examples: (T-42) space, pressed state ends after 0.2 s, enter -> picked after keys `[]`; base: enter about 175 ms after space is dropped -> `['P000']`
module: tests/test_b102_patch_picker.py

test_r011_patch_pick_controls_and_id_isolation
req: R-PICKER-CORRECT.011
in: Button include
out: list[str] picked_params
func: case /1 waits for the include button's pressed state to end before `enter`, as in the batch-102 test; the other assertions are kept
examples: (T-43) filter `ARR12`, space -> `['ARR12']`, wait, enter -> `[]`, events `[('ARR12',), ()]`; base: `assert ['ARR12'] == []`
module: tests/test_b103_picker_editor.py
