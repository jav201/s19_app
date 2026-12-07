# INC 1 — Test Cases (`02-test-cases.md`)

| Case | Example and discriminating expectation | Test node | Coverage |
|---|---|---|---|
| R-CLIP-LNX.1/1 | `sys.platform="linux"`, `WAYLAND_DISPLAY` & `DISPLAY` unset → `read_os_clipboard() is None`, `write_os_clipboard("hello") is False`, 0 `subprocess.run` calls | `tests/test_linux_clipboard.py::test_headless_linux_spawns_no_subprocesses` | full |
| R-CLIP-LNX.2/1 | `WAYLAND_DISPLAY="wayland-1"`, UTF-8 + CRLF sample `"Ñoño\r\n日本語\nline3"` → exact `["/usr/bin/wl-paste", "--no-newline"]`, `shell=False`, verbatim string returned | `tests/test_linux_clipboard.py::test_wayland_read_and_write_utf8_verbatim` | full |
| R-CLIP-LNX.3/1 | `wl-copy` write of UTF-8 sample → binary stdin bytes match, `stdout=DEVNULL`, `stderr=DEVNULL`, `shell=False` | `tests/test_linux_clipboard.py::test_wayland_read_and_write_utf8_verbatim` | full |
| R-CLIP-LNX.4/1 | `WAYLAND_DISPLAY` + `DISPLAY` set, only `xclip` present → falls back to `xclip -selection clipboard -o/-i` | `tests/test_linux_clipboard.py::test_wayland_falls_back_to_xclip_on_xwayland` | full |
| R-CLIP-LNX.4/2 | `xclip` exits 1 on read and times out on write → falls back to `xsel --clipboard --output/--input` | `tests/test_linux_clipboard.py::test_xclip_failure_falls_back_to_xsel` | full |
| R-CLIP-LNX.5/1 | Planted `xclip` on `PATH`, traversal `../xclip`, and non-exec `0644` inside trusted dir rejected; `0755` inside trusted dir accepted | `tests/test_linux_clipboard.py::test_resolve_linux_tool_ignores_untrusted_path` | full |
| R-CLIP-LNX.6/1 | Oversized payload (>65,536 chars) carrying `SUPER_SECRET_CALIB_TOKEN_987654` → read & written lengths equal 65,536; token absent from DEBUG log | `tests/test_linux_clipboard.py::test_linux_cap_nul_and_no_clipboard_text_logged` | full |
| R-CLIP-LNX.7/1 | Overridden `_STRATEGIES`/`_WRITE_STRATEGIES` honored on Linux; `win32` never resolves or runs Linux tools | `tests/test_linux_clipboard.py::test_monkeypatched_strategies_override_linux_default`, `tests/test_linux_clipboard.py::test_windows_platform_never_invokes_linux_tools` | full |
| R-CLIP-LNX.8/1 | Live Textual Pilot Ctrl+V paste + Ctrl+C copy on Linux `OsClipboardInput` emits `"Copied 1 line to the clipboard."` with `markup=False` and refuses NUL copy | `tests/test_linux_clipboard.py::test_textual_pilot_linux_ctrl_v_and_ctrl_c` | full |
