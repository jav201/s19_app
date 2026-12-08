# INC 1 — Cross-Platform OS Clipboard Parity (Wave 0): Requirements (E1)

Batch `2026-12-07-compare-cdfx-reports`, increment 1. Product base `b5ebdb0dbe5cacaee324c62f8387a90d4da3a2e9`. Canon module: **S7** (`REQUIREMENTS.md`). Plan: `../PLAN.md`. Interfaces: `../interfaces.md`.

## User Stories

### US-CMP-01 — Cross-platform OS clipboard copy and paste
As an operator switching between Windows and Linux desktops (Wayland or X11), I want OS clipboard copy and paste in every TUI input and view to work reliably without hanging on headless terminals or losing markup safety, so I can copy addresses, paths, and diff rows on either OS.

## Scope & Slice

- **Source file (1 / 4 max):** `s19_app/tui/os_clipboard_input.py`
  - Functions: `_resolve_linux_clipboard_tool`, `_run_linux_read`, `_run_linux_write`, `_read_via_wl_paste`, `_read_via_xclip`, `_read_via_xsel`, `_write_via_wl_copy`, `_write_via_xclip`, `_write_via_xsel`, `_default_read_strategies`, `_default_write_strategies`, `read_os_clipboard`, `write_os_clipboard`, `_mirror_and_write_os_clipboard`.
- **Out of scope:** Windows Win32/PowerShell read/write behavior changes; touching the live operator clipboard in tests; frozen engine modules.

## Requirements

| Id | Form | Requirement | Numeric pass threshold | Negative control planned for E4 | US |
|---|---|---|---|---|---|
| R-CLIP-LNX.1 | If | If the system runs on Linux with neither `WAYLAND_DISPLAY` nor `DISPLAY` set, then the system shall return no OS clipboard text on read and false on write without spawning any subprocess. | 3/3 (read None, write False, 0 subprocess calls) | Remove the `os.environ.get(required_env)` guard → headless test spawns subprocess → RED | US-CMP-01 |
| R-CLIP-LNX.2 | When | When the system reads the OS clipboard on desktop Linux with `WAYLAND_DISPLAY` set and `wl-paste` installed under a trusted binary directory, the system shall invoke `wl-paste --no-newline` with `shell=False` and decode binary stdout as UTF-8 verbatim. | 3/3 (exact argv, `shell=False`, verbatim UTF-8 + CRLF) | Drop `--no-newline` from `_read_via_wl_paste` → argv check fails → RED | US-CMP-01 |
| R-CLIP-LNX.3 | When | When the system writes the OS clipboard on desktop Linux via a clipboard utility, the system shall pipe UTF-8 bytes on stdin with `stdout=DEVNULL`, `stderr=DEVNULL`, and `shell=False`. | 3/3 (DEVNULL stdout/stderr, binary UTF-8 stdin, `shell=False`) | Replace `stdout=subprocess.DEVNULL` with `stdout=subprocess.PIPE` → DEVNULL check fails → RED | US-CMP-01 |
| R-CLIP-LNX.4 | If | If a higher-priority Linux clipboard utility is absent, exits non-zero, or times out while `DISPLAY` is set, then the system shall fall back in order from Wayland `wl-paste`/`wl-copy` to X11 `xclip` and then to `xsel`. | 3/3 (Wayland→xclip, xclip exit 1→xsel read, xclip timeout→xsel write) | Remove `xsel` from `_LINUX_STRATEGIES` → xclip-failure fallback returns None → RED | US-CMP-01 |
| R-CLIP-LNX.5 | If | If a Linux clipboard utility name contains a path separator, is non-executable, or resides only on `PATH` outside the trusted system binary directories, then the system shall reject resolution and return no executable path. | 3/3 (PATH hijack rejected, `../xclip` rejected, mode 0644 rejected, mode 0755 in trusted dir accepted) | Remove the path-separator guard or `os.access(..., os.X_OK)` check → hostile tool resolves → RED | US-CMP-01 |
| R-CLIP-LNX.6 | When | When the system reads or writes clipboard text on Linux, the system shall cap payloads at 65,536 characters and emit zero clipboard payload characters to log records. | 3/3 (read capped at 65,536, write capped at 65,536, secret token absent from DEBUG logs) | Log `text` in `_run_linux_write` or bypass cap → secret appears in caplog or length exceeds cap → RED | US-CMP-01 |
| R-CLIP-LNX.7 | While | While running on Windows or when test harnesses override the strategy tuples, the system shall keep Windows clipboard strategies unaffected and never invoke Linux clipboard utilities on `win32`. | 3/3 (win32 resolves None/False, strategy monkeypatch honored on Linux) | Drop `if not sys.platform.startswith("linux")` in `_resolve_linux_clipboard_tool` → win32 test resolves tool → RED | US-CMP-01 |
| R-CLIP-LNX.8 | When | When the system displays the copy confirmation notification after writing to the OS clipboard, the system shall pass `markup=False` to the notification call. | 3/3 (live Textual Pilot copy emits confirmation with `markup=False`) | Drop `markup=False` from `_mirror_and_write_os_clipboard` → Pilot notice check fails → RED | US-CMP-01 |
