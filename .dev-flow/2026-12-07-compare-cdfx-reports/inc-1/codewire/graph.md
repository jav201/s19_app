# Code-Wire Graph — INC 1 Cross-Platform OS Clipboard Parity

Batch `2026-12-07-compare-cdfx-reports`, increment 1. Product base `b5ebdb0dbe5cacaee324c62f8387a90d4da3a2e9`.

## Nodes

_resolve_linux_clipboard_tool
req: R-CLIP-LNX.5, R-CLIP-LNX.7
in: str tool_name
out: Optional[str] path
func: returns absolute executable path under `_LINUX_CLIPBOARD_BIN_DIRS` when on Linux and `tool_name` contains no separators; rejects `PATH` hijacks and non-executable files.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.5/1) `../xclip` or planted `PATH/xclip` → `None`; `0755` binary in trusted dir → absolute path

_run_linux_read
req: R-CLIP-LNX.1, R-CLIP-LNX.2, R-CLIP-LNX.4, R-CLIP-LNX.6
in: str tool_name; tuple[str, ...] args; str required_env
out: Optional[str] text
func: short-circuits with zero subprocesses when off Linux or `required_env` unset; executes resolved binary with `shell=False`, `capture_output=True`, `_LINUX_READ_TIMEOUT_S` under `_LINUX_SUBPROCESS_LOCK`; decodes UTF-8 verbatim and never logs payload.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.1/1) `DISPLAY` unset → `None`, 0 subprocesses
examples: (R-CLIP-LNX.2/1) `WAYLAND_DISPLAY=wayland-1` → `wl-paste --no-newline` decoded UTF-8

_run_linux_write
req: R-CLIP-LNX.1, R-CLIP-LNX.3, R-CLIP-LNX.4, R-CLIP-LNX.6
in: str tool_name; tuple[str, ...] args; str required_env; str text
out: bool written
func: short-circuits off Linux or when `required_env` unset; pipes UTF-8 stdin with `stdout=DEVNULL`, `stderr=DEVNULL`, `shell=False`, `_LINUX_WRITE_TIMEOUT_S` under `_LINUX_SUBPROCESS_LOCK`.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.3/1) `wl-copy` with UTF-8 stdin and DEVNULL pipes → `True`

_default_read_strategies
req: R-CLIP-LNX.4, R-CLIP-LNX.7
in: None
out: tuple strategies
func: returns overridden `_STRATEGIES` when monkeypatched, else `_LINUX_STRATEGIES` on Linux (`wl-paste` -> `xclip` -> `xsel`), else `_DEFAULT_WIN32_STRATEGIES`.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.7/1) monkeypatched `_STRATEGIES` on Linux → returns monkeypatched tuple

_default_write_strategies
req: R-CLIP-LNX.4, R-CLIP-LNX.7
in: None
out: tuple strategies
func: returns overridden `_WRITE_STRATEGIES` when monkeypatched, else `_LINUX_WRITE_STRATEGIES` on Linux (`wl-copy` -> `xclip` -> `xsel`), else `_DEFAULT_WIN32_WRITE_STRATEGIES`.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.4/2) `xclip` timeout → cascades to `xsel`

_mirror_and_write_os_clipboard
req: R-CLIP-LNX.6, R-CLIP-LNX.8
in: App app; str text
out: bool ok
func: refuses NUL payloads, caps at `_CLIPBOARD_CAP_CHARS`, writes OS clipboard off UI thread, and notifies with `markup=False`.
module: s19_app/tui/os_clipboard_input.py
examples: (R-CLIP-LNX.8/1) copy `"COPIED_FROM_LINUX_TUI"` → notice `"Copied 1 line to the clipboard."` with `markup=False`

## Edges

_default_read_strategies ──▶ _run_linux_read
_default_write_strategies ──▶ _run_linux_write
_run_linux_read ──▶ _resolve_linux_clipboard_tool
_run_linux_write ──▶ _resolve_linux_clipboard_tool
_mirror_and_write_os_clipboard ──▶ _default_write_strategies
