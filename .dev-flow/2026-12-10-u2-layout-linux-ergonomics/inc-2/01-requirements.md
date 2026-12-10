# Inc 2 Requirements — Linux LoadDialog Recent Sources & OS-Aware Placeholder (`UX-09`)

- **Batch:** `2026-12-10-u2-layout-linux-ergonomics`
- **Increment:** `inc-2`
- **User Story:** `US-U2-2`
- **US-U2-2:** As a Linux/Pop!_OS operator opening `LoadDialog`, I want Recent Sources persisted cleanly under `XDG_STATE_HOME` / `~/.local/state/s19_app` (keeping Windows `LOCALAPPDATA` behavior verbatim) with an OS-appropriate path placeholder instead of hardcoded `C:\path\to\...`.
- **Target Source Files (`2/4`):**
  - `s19_app/tui/workspace.py` *(preserve CRLF line endings)*
  - `s19_app/tui/screens.py` *(LF line endings; zero new imported modules per E3 `R1`)*
- **Shared Interfaces & Contracts Preserved:**
  - `recent_store_path()`, `recent_kind()`, `read_recent_sources()`, `record_recent_source()`, `RecentEntry`, `RecentSources`, `RECENT_STORE_DIRNAME`, `RECENT_STORE_FILENAME`, `RECENT_LIMIT`, `RECENT_STORE_MAX_BYTES`, `RECENT_PROBLEM_TOO_LARGE`, `RECENT_PROBLEM_UNREADABLE` preserve their exact public signatures, return types, no-raise guarantees, and Windows (`win32`) behavior verbatim (E3 `R3`).
  - `os.replace` and `os.unlink` remain directly inside `record_recent_source()` (`tests/test_b99_staging.py` `_FINAL_NAME_ALLOWLIST`, E3 `R3`).
  - Tests that monkeypatch `s19_app.tui.workspace.recent_store_path` continue to route `read_recent_sources()` and `record_recent_source()` through the patched callable.
  - `LoadDialog` keeps all DOM IDs (`#load_path`, `#load_list`, `#load_preview`, `#load_reason`, `#load_ok`, `#load_cancel`), key bindings, `restrict=`, `max_length=4096`, `LoadChoice` semantics, and `SCREENS_MODULES_AT_BASE` (`LLR-173.6l`, E3 `R1`) unchanged.
  - `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, `TC-B100-09` session census (`0` new `self.*` attributes on `S19TuiApp`), and C-7 purity on `s19_app/tui/workspace.py` remain intact.
  - Registered legacy test updates:
    1. `tests/conftest.py`: extend `_recent_store_session_guard` and `_recent_store_isolated` to isolate `XDG_STATE_HOME` (without patching `HOME`) and guard BOTH real POSIX store locations (`$XDG_STATE_HOME/s19_app` when set and `$HOME/.local/state/s19_app` when distinct, E3 `R4`) alongside `LOCALAPPDATA` (preserve CRLF).
    2. `tests/test_b100_recents.py`: pin `_recent_is_windows -> True` inside the two Windows-specific `LOCALAPPDATA` refusal tests (`test_tc_b100_34_unusable_localappdata_gives_no_store_path`, `test_tc_b100_34_no_usable_localappdata_writes_no_store`) so Windows `LLR-172.1f` continues to be exercised on Linux hosts without colliding with POSIX XDG resolution, and set absent `XDG_STATE_HOME` alongside absent `LOCALAPPDATA` in `ab_template` (preserve CRLF per E3 `R4`).
    3. `tests/test_id_registry.py`: bump measured `EXPECTED_SCANNED_TEST_FILES` `414 -> 415` for `tests/test_u2_inc2_linux_recents.py`.

## EARS Requirements

### R-U2.7 — Pure POSIX `recent_store_path()` resolution under `XDG_STATE_HOME` / `HOME/.local/state` with Windows `LOCALAPPDATA` preserved
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M7a` / `M7b` / `M7c`):** (`M7a`) Ignore `XDG_STATE_HOME` / `HOME` and read `LOCALAPPDATA` with `_DRIVE_ROOTED_RE` on POSIX so `recent_store_path()` returns `None` on Linux; (`M7b`) fall back silently from an invalid non-empty `XDG_STATE_HOME` (such as `"relative/state"` or `"//host/share"`) into `HOME/.local/state` instead of returning `None`; (`M7c`) accept `"/"`, `"/."`, or `".."` segments in `XDG_STATE_HOME` / `HOME` (E3 `R2`).
- **Statement:** The system shall resolve `recent_store_path()` purely without touching the filesystem to `Path(XDG_STATE_HOME) / "s19_app" / "recent_sources.json"` when `not _recent_is_windows()` and `XDG_STATE_HOME` is a non-empty valid POSIX absolute base path (starting with `/`, not `//`, `len(PurePosixPath(text).parts) >= 2`, `".."` not in parts, and free of C0/DEL/C1 control and Unicode `Cf`/`Zl`/`Zp`/`Cs` characters per E3 `R2`), returning `None` without falling back to `HOME` whenever a non-empty `XDG_STATE_HOME` is invalid, falling back to `Path(HOME) / ".local" / "state" / "s19_app" / "recent_sources.json"` when `XDG_STATE_HOME` is unset or empty and `HOME` is a valid POSIX absolute base path, returning `None` otherwise, and preserving Windows `LOCALAPPDATA` drive-rooted resolution verbatim when `_recent_is_windows()` is true (E3 `R5`).

### R-U2.8 — POSIX absolute path validation in `_recent_entry_ok()` preserving strict Windows validation
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M8a` / `M8b`):** (`M8a`) Keep `_DRIVE_ROOTED_RE` mandatory on POSIX so valid `/tmp/x/fw.s19` entries are dropped by `_recent_entry_ok()`; (`M8b`) accept leading `//host/share/fw.s19`, directory-shaped trailing-slash `/tmp/x/fw.s19/` (E3 `R3`), or accept `/tmp/x/fw.s19` when `_recent_is_windows()` is true.
- **Statement:** While validating a decoded recent-source entry in `_recent_entry_ok()`, the system shall accept valid POSIX absolute file paths (starting with `/`, not `//`, not ending with `/` per E3 `R3`, free of C0/DEL/C1 control and Unicode `Cf`/`Zl`/`Zp`/`Cs` characters, with `recent_kind(Path(path))` matching `kind`) alongside valid Windows drive-rooted entries on non-Windows hosts (`not _recent_is_windows()`), reject relative paths, leading `//` network paths, trailing `/` paths, backslash-rooted/UNC/`\\?\`/`\\.\` paths, control or bidi/surrogate characters, and mismatched or unsupported kinds, and retain strict Windows drive-rooted-only validation rejecting POSIX `/...` paths whenever `_recent_is_windows()` is true.

### R-U2.9 — Safe POSIX store creation, symlink/reparse refusal, atomic write, and bounded read
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M9a` / `M9b`):** (`M9a`) Use `mkdir(parents=True)` without checking base existence so an absent `XDG_STATE_HOME` directory is created on disk; (`M9b`) omit symlink/reparse checks on `XDG_STATE_HOME`, `HOME`, `.local`, `.local/state`, `s19_app`, or `recent_sources.json` so a symlinked directory or store file is read or written instead of refused.
- **Statement:** When `record_recent_source()` or `read_recent_sources()` operates on a POSIX store path under `XDG_STATE_HOME` or `HOME/.local/state`, the system shall require the resolved base directory (`XDG_STATE_HOME` or `HOME`) to already exist as a non-symlink directory on write (creating only missing subdirectories `s19_app` or `.local`, `.local/state`, `s19_app` one level at a time with `mode=0o700` and `parents=False`, while returning `RecentSources((), None)` with `0` directories created on read when the base directory or store file is absent per E3 `R5`), refuse reads with `RECENT_PROBLEM_UNREADABLE` (`0` bytes read) and refuse writes before `mkdir` (returning `False` with `0` files or directories created or modified per E3 `R3`) whenever the base directory, any traversed intermediate directory, the store directory, or the store file is a symbolic link or reparse point, preserve verbatim Windows `LOCALAPPDATA` reparse handling when `_recent_is_windows()` is true, and persist deduplicated newest-first entries atomically inside `record_recent_source()` bounded by `RECENT_LIMIT` (`20`) and `RECENT_STORE_MAX_BYTES` (`65536`).

### R-U2.10 — Live Linux `LoadDialog` Recent Sources persistence, preview, and reload
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M10`):** Prevent `record_recent_source()` from writing POSIX paths or prevent `read_recent_sources()` from returning them so reopening `LoadDialog` after loading an outside `.s19` file paints `no recent sources` instead of listing the recorded file.
- **Statement:** When an outside `.s19`, `.hex`, `.mac`, or `.a2l` file is loaded on a POSIX host with an isolated writable `XDG_STATE_HOME` (or `HOME/.local/state`), the system shall persist its lexical absolute path in the POSIX recent-sources store, list it as a loadable row under the `Recent` section of `LoadDialog` upon reopen, preview its literal full path and kind with `0` filesystem probes on the recorded path, and load the file when the recent row is selected.

### R-U2.11 — OS-aware `LoadDialog` `#load_path` placeholder
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M11`):** Keep the hardcoded `r"C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder"` placeholder unconditionally in `LoadDialog.compose()` so Linux hosts still render a `C:\` Windows path hint.
- **Statement:** While composing `LoadDialog`, the system shall set the `#load_path` input placeholder via module-level `_load_dialog_path_placeholder()` (delegating to `_recent_is_windows()` imported from `.workspace` with zero new imported modules in `s19_app/tui/screens.py` per E3 `R1`) to `"/path/to/file.s19, .hex, .mac, .a2l, or a project folder"` on non-Windows hosts (`sys.platform != "win32"`) and to `r"C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder"` on Windows hosts (`sys.platform == "win32"`).

### R-U2.12 — POSIX test-store isolation guard, CRLF/LF preservation, C-7 purity & zero-regression static gates
- **Story:** `US-U2-2`
- **Pass threshold:** `3/3`
- **Negative control (`M12`):** Omit `XDG_STATE_HOME` isolation or dual-path session guard from `tests/conftest.py`, convert `s19_app/tui/workspace.py` from CRLF to LF, import a Textual module in `workspace.py`, add an unauthorized import to `screens.py`, or introduce a new `tui_lint.py` finding in modified code.
- **Statement:** The system shall isolate `XDG_STATE_HOME` per session and per test in `tests/conftest.py` (leaving `HOME` unpatched) while asserting at session teardown that all real per-user recent-sources store locations (`LOCALAPPDATA\s19_app` on Windows, and both `$XDG_STATE_HOME/s19_app` when set and `$HOME/.local/state/s19_app` when distinct on POSIX per E3 `R4`) had zero byte or directory-listing mutations, preserve CRLF line endings on `s19_app/tui/workspace.py`, `tests/conftest.py`, and `tests/test_b100_recents.py` (E3 `R4`), keep `s19_app/tui/workspace.py` free of Textual/UI imports (C-7), keep `s19_app/tui/screens.py` within `SCREENS_MODULES_AT_BASE` (E3 `R1`), add zero new `self.*` attributes on `S19TuiApp`, and introduce zero new `tui_lint.py` errors or warnings in `s19_app/tui/workspace.py` (`0E/0W`) or on modified lines of `s19_app/tui/screens.py` (leaving only the pre-existing untouched line `3891` finding queued for Inc 4).
