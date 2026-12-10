# Inc 2 Validation Record — Linux LoadDialog Recent Sources & OS-Aware Placeholder (`UX-09`)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-2` (`2/4` SOURCE files: `s19_app/tui/workspace.py`, `s19_app/tui/screens.py`)
- **E3 Reviewer:** Independent `research` subagent (`e9e86370-3a52-47fa-99fe-1b35118b949b`) — **`GO WITH RULINGS`** (`R1`–`R5`, all folded before E4)
- **E5 Reviewer:** Independent `research` subagent (`d40ab2e0-1bd2-4d0f-ba93-be8c3d892839`) — **`PASS WITH MINORS`** (`0 BLOCKER`, `0 MAJOR`, `3 MINOR` — all 3 minors polished and re-verified)

## E5 Minors Addressed
- **Minor 1:** Updated docstrings on `_recent_entry_ok`, `read_recent_sources`, and `record_recent_source` in `s19_app/tui/workspace.py` to match the Inc 2 POSIX path, `_recent_store_symlink_blocked`, and `_ensure_recent_store_folder` flow.
- **Minor 2:** Aligned `_real_recent_store_folders` in `tests/conftest.py` to use `PurePosixPath` (`len(parts) >= 2 and ".." not in parts`), matching `workspace.py:_posix_abs_text_ok`.
- **Minor 3:** Tightened all 5 symlink read-refusal assertions in `tests/test_u2_inc2_linux_recents.py::test_r_u2_9_posix_store_creation_symlink_refusal_and_atomic_write` to verify `entries == ()` alongside `RECENT_PROBLEM_UNREADABLE` plus a `builtins.open` spy verifying `0` `open()` calls on symlinked `.local/state`.

## Verification Summary
- **RED → GREEN:** `tests/test_u2_inc2_linux_recents.py` — `6/6 FAILED` before source edits → `6/6 PASSED` (`5.54s`) after implementation.
- **Semantic Negative-Control Mutants (`evidence/e4-mutants.txt`):** `12/12 KILLED`, `0 SURVIVED`, `0 CRASH` (caught and fixed a real vacuous-check gap on `M12` where `"xdg-state" in cur_xdg` matched the session dir `xdg-state-session0`; tightened to per-test non-session dir check).
- **Full Recents & LoadDialog Suites:** `tests/test_u2_inc2_linux_recents.py` + `tests/test_b100_recents.py` + `tests/test_b100_load_dialog.py` — **`284 passed, 75 skipped, 0 failed`** (`75` Windows-only arms skipped on Linux with named reasons).
- **Post-Polish Targeted Gates:** `tests/test_u2_inc2_linux_recents.py` + `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 415`) + `tests/test_b100_load_dialog.py::test_tc_b100_64_the_dialog_reads_nothing_itself` (`SCREENS_MODULES_AT_BASE` `0` new modules) + `tests/test_b100_session_reset.py` (`TC-B100-09`) + `tests/test_b99_staging.py -k "not stress"` (`_FINAL_NAME_ALLOWLIST`) — **`71 passed, 0 failed`**.
- **Security Probes (E5):** `10/10` live probes clean (trailing-slash symlink `XDG_STATE_HOME`, trailing-dot symlink, internal double-slash symlink, broken symlinks at `base` and `.local`, regular file at `base`/`.local`, dir at `recent_sources.json`, relative path lexical abspath, `//host/share` refusal; `0o700` dirs, `0o600` atomic file).
- **Static & Hygiene Gates:** Pure CRLF preserved on `s19_app/tui/workspace.py`, `tests/conftest.py`, `tests/test_b100_recents.py`; C-7 purity on `workspace.py` (`0` Textual/Rich imports); `tui_lint.py --strict s19_app/tui/workspace.py` `0E/0W`; `tui_lint.py s19_app/tui/screens.py` `1E/0W` (only untouched pre-existing `.notify(...)` queued for Inc 4).
- **Real GNOME VTE Visual Proof:**
  - `evidence/vte_u2_inc2_load_dialog_136x48.png` (`ready=True`, visually inspected: POSIX `#load_path` placeholder, live `Recent` entries `firmware.a2l (a2l)` & `firmware.s19 (s19)`, live POSIX preview pane).
  - `evidence/vte_u2_inc2_load_dialog_80x24.png` (`ready=True`, visually inspected: POSIX `#load_path` placeholder fitting cleanly inside 80-col stacked modal).
