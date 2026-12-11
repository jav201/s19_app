# Code-Wire delta — Batch B U2 Inc 2 Linux LoadDialog Recent Sources & OS-Aware Placeholder (`UX-09`)

Stage E2 (E3 rulings `R1`–`R5` folded). Base `feat/u2-layout-linux-ergonomics @ f29812d81` (batch base `main @ a2188388c`). Source file budget: `2/4` (`s19_app/tui/workspace.py`, `s19_app/tui/screens.py`).

**Shared interfaces & invariants preserved:**
- `recent_store_path()`, `recent_kind()`, `read_recent_sources()`, `record_recent_source()`, `RecentEntry`, `RecentSources`, `RECENT_*` constants keep exact public signatures, no-raise guarantees, and Windows (`win32`) behavior verbatim (E3 `R3`).
- `os.replace` and `os.unlink` remain directly inside `record_recent_source()` (`test_b99_staging.py` `_FINAL_NAME_ALLOWLIST`, E3 `R3`).
- Tests monkeypatching `s19_app.tui.workspace.recent_store_path` keep routing `read_recent_sources()` and `record_recent_source()` through the patched callable.
- `LoadDialog` keeps all DOM IDs (`#load_path`, `#load_list`, `#load_preview`, `#load_reason`, `#load_ok`, `#load_cancel`), bindings, `restrict=`, `max_length=4096`, `LoadChoice` semantics, and `SCREENS_MODULES_AT_BASE` (zero new imported modules in `screens.py` per E3 `R1`).
- `s19_app/tui/workspace.py` preserves CRLF line endings and C-7 purity (zero Textual/UI imports). `0` new `S19TuiApp` `self.*` attributes.

## Nodes

workspace.posix_recent_store_path
req: R-U2.7, R-U2.12
in: os.environ (LOCALAPPDATA on win32; XDG_STATE_HOME and HOME on POSIX), _recent_is_windows(), PurePosixPath
out: Optional[Path] from recent_store_path() and Optional[tuple[Path, tuple[str, ...]]] from _recent_store_parts()
func: Import PurePosixPath from pathlib and add pure helpers _recent_is_windows() -> bool (sys.platform == "win32"), _posix_abs_text_ok(text: str) -> bool (non-empty, starts with "/", not "//", len(PurePosixPath(text).parts) >= 2 and ".." not in parts per E3 R2, free of C0/DEL/C1 control and Unicode Cf/Zl/Zp/Cs characters), and _recent_store_parts() -> Optional[tuple[Path, tuple[str, ...]]]. On Windows (_recent_is_windows()), preserve LOCALAPPDATA + _DRIVE_ROOTED_RE verbatim returning (Path(value), (RECENT_STORE_DIRNAME,)). On POSIX, if XDG_STATE_HOME is non-empty, return (Path(xdg), (RECENT_STORE_DIRNAME,)) when _posix_abs_text_ok(xdg) else None (fail-closed, never falling back to HOME); when XDG_STATE_HOME is unset or empty, read HOME and return (Path(home), (".local", "state", RECENT_STORE_DIRNAME)) when _posix_abs_text_ok(home) else None. recent_store_path() delegates to _recent_store_parts() and returns base.joinpath(*rel_parts, RECENT_STORE_FILENAME) with zero filesystem calls.
module: s19_app/tui/workspace.py
examples: (R-U2.7/1) POSIX XDG_STATE_HOME=/tmp/state -> /tmp/state/s19_app/recent_sources.json; XDG_STATE_HOME="" & HOME=/tmp/home -> /tmp/home/.local/state/s19_app/recent_sources.json; XDG_STATE_HOME="/" or "/tmp/link/.." or "relative/dir" -> None

workspace.posix_recent_entry_validation
req: R-U2.8, R-U2.12
in: raw decoded JSON entry dict in _recent_entry_ok(raw)
out: Optional[RecentEntry]
func: Keep dict/str checks, C0/DEL/C1 control check, and Unicode Cf/Zl/Zp/Cs check unconditional for every host. When _DRIVE_ROOTED_RE.match(path) succeeds, run the existing Windows checks (forbidden <>:"|?* after drive prefix and is_windows_device_name on every component after drive). Otherwise, when not _recent_is_windows() and path.startswith("/") and not path.startswith("//") and not path.endswith("/") (E3 R3), accept the POSIX absolute file path and proceed to recent_kind(Path(path)) == kind validation. Otherwise return None (so Windows hosts reject POSIX paths identically to before, and POSIX hosts reject relative, leading "//", trailing "/", backslash-rooted/UNC, control, bidi, and mismatched-kind paths).
module: s19_app/tui/workspace.py
examples: (R-U2.8/1) POSIX _recent_entry_ok({"path": "/tmp/x/fw.s19", "kind": "s19"}) -> RecentEntry; _recent_entry_ok({"path": "/tmp/x/fw.s19/", "kind": "s19"}) -> None; _recent_entry_ok({"path": "//host/share/fw.s19", "kind": "s19"}) -> None; Windows _recent_entry_ok({"path": "/tmp/x/fw.s19", "kind": "s19"}) -> None

workspace.posix_store_io_and_symlink_guards
req: R-U2.9, R-U2.10, R-U2.12
in: read_recent_sources(), record_recent_source(path)
out: RecentSources (bounded, symlink-refused) and bool (atomic replace, mode 0o700 dirs, symlink-refused)
func: Both read_recent_sources() and record_recent_source() continue to call recent_store_path() so monkeypatched tests remain wired. Add helper _recent_store_symlink_blocked(store: Path) -> bool checking _is_reparse_point(store.parent) or _is_reparse_point(store), plus ONLY on POSIX (not _recent_is_windows(), E3 R3) when _recent_store_parts() matches store (base.joinpath(*rel_parts, RECENT_STORE_FILENAME) == store), checking _is_reparse_point(base) or _path_traverses_reparse_point(store, stop_at=base). In read_recent_sources(), return RecentSources((), RECENT_PROBLEM_UNREADABLE) before opening if _recent_store_symlink_blocked(store). In record_recent_source(), call _recent_store_symlink_blocked(store) BEFORE folder creation (E3 R3), then call _ensure_recent_store_folder(store: Path) -> bool: on POSIX when _recent_store_parts() matches store, verify base is an existing non-symlink directory (not _is_reparse_point(base) and base.is_dir()) — returning False without creating an absent XDG_STATE_HOME or HOME — then create each component in rel_parts one level at a time with mkdir(mode=0o700, parents=False, exist_ok=True), refusing before and after each step if _is_reparse_point(current); on Windows or when recent_store_path() was monkeypatched, refuse if _is_reparse_point(folder) before mkdir, run folder.mkdir(mode=0o700, parents=False, exist_ok=True), and refuse if _is_reparse_point(folder) after mkdir (E3 R3). Keep read_recent_sources() unreadable guard, normcase deduplication, RECENT_LIMIT=20, RECENT_STORE_MAX_BYTES=65536, and mkstemp + os.replace + os.unlink directly inside record_recent_source() (E3 R3).
module: s19_app/tui/workspace.py
examples: (R-U2.9/1) record_recent_source(Path("/tmp/src/fw.s19")) with existing HOME=/tmp/h creates .local/.local/state/s19_app at 0o700 and writes recent_sources.json; symlinked .local/state returns False before mkdir and RECENT_PROBLEM_UNREADABLE on read

screens.load_dialog_os_placeholder
req: R-U2.11, R-U2.12
in: LoadDialog.compose() in s19_app/tui/screens.py
out: OsClipboardInput(id="load_path") with OS-aware placeholder text and zero new imported modules
func: Import _recent_is_windows from .workspace in s19_app/tui/screens.py (zero new imported modules, preserving SCREENS_MODULES_AT_BASE per E3 R1) and add module-level pure helper _load_dialog_path_placeholder() -> str returning r"C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder" when _recent_is_windows() else "/path/to/file.s19, .hex, .mac, .a2l, or a project folder". Pass placeholder=_load_dialog_path_placeholder() to OsClipboardInput(id="load_path", ...) in LoadDialog.compose(), leaving restrict, max_length, and all other lines of screens.py untouched.
module: s19_app/tui/screens.py
examples: (R-U2.11/1) On Linux LoadDialog #load_path.placeholder == "/path/to/file.s19, .hex, .mac, .a2l, or a project folder"; with sys.platform == "win32" returns r"C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder"
