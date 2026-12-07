"""Unit and Textual Pilot tests for Wave 0 Linux desktop OS clipboard parity.

Every test here isolates the OS boundary via fake ``subprocess.run`` and tool
resolvers so it NEVER reads or overwrites the operator's live clipboard.
"""
from __future__ import annotations

import asyncio
import logging
import subprocess
from pathlib import Path
from types import SimpleNamespace
from typing import Any, List, Optional

import pytest
from textual.app import App, ComposeResult

from s19_app.tui import os_clipboard_input as mod
from s19_app.tui.os_clipboard_input import (
    OsClipboardInput,
    _CLIPBOARD_CAP_CHARS,
    _mirror_and_write_os_clipboard,
    _resolve_linux_clipboard_tool,
    read_os_clipboard,
    write_os_clipboard,
)


def _completed(returncode: int = 0, stdout: bytes = b"", stderr: bytes = b"") -> SimpleNamespace:
    return SimpleNamespace(returncode=returncode, stdout=stdout, stderr=stderr)


# ---------------------------------------------------------------------------
# 1. Headless Linux contract (zero subprocesses when DISPLAY/WAYLAND_DISPLAY unset)
# ---------------------------------------------------------------------------


def test_headless_linux_spawns_no_subprocesses(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.1: Headless Linux CI must never start a subprocess when both display vars are unset."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.delenv("DISPLAY", raising=False)

    called: List[Any] = []
    monkeypatch.setattr(mod.subprocess, "run", lambda *a, **kw: called.append((a, kw)))

    assert read_os_clipboard() is None
    assert write_os_clipboard("hello") is False
    assert called == []


# ---------------------------------------------------------------------------
# 2. Wayland -> XWayland -> xsel cascade ordering and pipe-hang prevention
# ---------------------------------------------------------------------------


def test_wayland_read_and_write_utf8_verbatim(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.2, R-CLIP-LNX.3: Wayland uses wl-paste --no-newline and wl-copy with binary UTF-8 + DEVNULL pipes."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    monkeypatch.delenv("DISPLAY", raising=False)
    monkeypatch.setattr(
        mod,
        "_resolve_linux_clipboard_tool",
        lambda name: f"/usr/bin/{name}" if name in ("wl-paste", "wl-copy") else None,
    )

    calls: List[tuple[Any, dict[str, Any]]] = []
    sample = "Ñoño\r\n日本語\nline3"

    def fake_run(cmd: Any, **kwargs: Any) -> SimpleNamespace:
        calls.append((cmd, kwargs))
        if cmd[0].endswith("wl-paste"):
            return _completed(0, stdout=sample.encode("utf-8"))
        return _completed(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    assert read_os_clipboard() == sample
    assert write_os_clipboard(sample) is True

    assert calls[0][0] == ["/usr/bin/wl-paste", "--no-newline"]
    assert calls[0][1]["shell"] is False
    assert calls[0][1]["capture_output"] is True

    assert calls[1][0] == ["/usr/bin/wl-copy"]
    assert calls[1][1]["input"] == sample.encode("utf-8")
    assert calls[1][1]["stdout"] is subprocess.DEVNULL
    assert calls[1][1]["stderr"] is subprocess.DEVNULL
    assert calls[1][1]["shell"] is False


def test_wayland_falls_back_to_xclip_on_xwayland(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.4: When WAYLAND_DISPLAY and DISPLAY are set but wl-clipboard is absent, xclip handles both."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    monkeypatch.setenv("DISPLAY", ":1")
    monkeypatch.setattr(
        mod,
        "_resolve_linux_clipboard_tool",
        lambda name: "/usr/bin/xclip" if name == "xclip" else None,
    )

    seen_cmds: List[List[str]] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> SimpleNamespace:
        seen_cmds.append(cmd)
        if "-o" in cmd:
            return _completed(0, stdout=b"FROM_XCLIP")
        assert kwargs["stdout"] is subprocess.DEVNULL
        assert kwargs["stderr"] is subprocess.DEVNULL
        return _completed(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    assert read_os_clipboard() == "FROM_XCLIP"
    assert write_os_clipboard("TO_XCLIP") is True
    assert seen_cmds == [
        ["/usr/bin/xclip", "-selection", "clipboard", "-o"],
        ["/usr/bin/xclip", "-selection", "clipboard", "-i"],
    ]


def test_xclip_failure_falls_back_to_xsel(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.4: If xclip exits non-zero or times out, cascade falls back cleanly to xsel."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":0")
    monkeypatch.setattr(
        mod,
        "_resolve_linux_clipboard_tool",
        lambda name: f"/usr/bin/{name}" if name in ("xclip", "xsel") else None,
    )

    def fake_run(cmd: List[str], **kwargs: Any) -> SimpleNamespace:
        if cmd[0].endswith("xclip"):
            if "-o" in cmd:
                return _completed(1, stderr=b"Error: target STRING not available")
            raise subprocess.TimeoutExpired(cmd, 1.5)
        if "--output" in cmd:
            return _completed(0, stdout=b"FROM_XSEL")
        return _completed(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    assert read_os_clipboard() == "FROM_XSEL"
    assert write_os_clipboard("TO_XSEL") is True


# ---------------------------------------------------------------------------
# 3. Security: trusted binary dirs only, no secret/clipboard text in logs, caps & NUL
# ---------------------------------------------------------------------------


def test_resolve_linux_tool_ignores_untrusted_path(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """R-CLIP-LNX.5: _resolve_linux_clipboard_tool only searches _LINUX_CLIPBOARD_BIN_DIRS, never PATH."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    planted = tmp_path / "xclip"
    planted.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    planted.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path))

    empty_trusted = tmp_path / "trusted_empty"
    empty_trusted.mkdir()
    monkeypatch.setattr(mod, "_LINUX_CLIPBOARD_BIN_DIRS", (str(empty_trusted),))

    assert _resolve_linux_clipboard_tool("xclip") is None
    assert _resolve_linux_clipboard_tool("../xclip") is None

    # Non-executable file inside trusted dir is also rejected
    non_exec = empty_trusted / "xclip"
    non_exec.write_text("not executable", encoding="utf-8")
    non_exec.chmod(0o644)
    assert _resolve_linux_clipboard_tool("xclip") is None

    # Executable file inside trusted dir resolves cleanly
    non_exec.chmod(0o755)
    assert _resolve_linux_clipboard_tool("xclip") == str(non_exec)


def test_linux_cap_nul_and_no_clipboard_text_logged(
    monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """R-CLIP-LNX.6: 64 KiB cap applies to Linux read/write; clipboard text is never logged (R-TUI-043.13)."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":1")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setattr(
        mod,
        "_resolve_linux_clipboard_tool",
        lambda name: "/usr/bin/xclip" if name == "xclip" else None,
    )

    secret_token = "SUPER_SECRET_CALIB_TOKEN_987654"
    oversized = (secret_token + "X") * ((_CLIPBOARD_CAP_CHARS // len(secret_token)) + 5)
    written_payloads: List[bytes] = []

    def fake_run(cmd: List[str], **kwargs: Any) -> SimpleNamespace:
        if "-o" in cmd:
            return _completed(0, stdout=oversized.encode("utf-8"))
        written_payloads.append(kwargs["input"])
        return _completed(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    with caplog.at_level(logging.DEBUG, logger=mod.__name__):
        got = read_os_clipboard()
        ok = write_os_clipboard(oversized)

    assert got is not None and len(got) == _CLIPBOARD_CAP_CHARS
    assert ok is True
    assert len(written_payloads) == 1
    assert len(written_payloads[0].decode("utf-8")) == _CLIPBOARD_CAP_CHARS
    assert secret_token not in caplog.text


# ---------------------------------------------------------------------------
# 4. Backward compatibility: Windows platform + _STRATEGIES monkeypatch seam
# ---------------------------------------------------------------------------


def test_monkeypatched_strategies_override_linux_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """R-CLIP-LNX.7: Existing tests that monkeypatch mod._STRATEGIES / _WRITE_STRATEGIES keep working on Linux."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.setenv("DISPLAY", ":1")
    monkeypatch.setattr(mod, "_STRATEGIES", (("fake-read", lambda: "INJECTED"),))
    captured: List[str] = []
    monkeypatch.setattr(
        mod, "_WRITE_STRATEGIES", (("fake-write", lambda t: (captured.append(t) or True)),)
    )

    assert read_os_clipboard() == "INJECTED"
    assert write_os_clipboard("OUT") is True
    assert captured == ["OUT"]


def test_windows_platform_never_invokes_linux_tools(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.7: On win32, Linux clipboard tools are never queried or resolved."""
    monkeypatch.setattr(mod.sys, "platform", "win32")
    monkeypatch.setenv("DISPLAY", ":1")
    monkeypatch.setenv("WAYLAND_DISPLAY", "wayland-1")
    assert _resolve_linux_clipboard_tool("xclip") is None
    assert mod._read_via_xclip() is None
    assert mod._write_via_xclip("abc") is False
    assert mod._read_via_wl_paste() is None
    assert mod._write_via_wl_copy("abc") is False


# ---------------------------------------------------------------------------
# 5. Live Textual Pilot round-trip on Linux (OsClipboardInput Ctrl+V & Ctrl+C)
# ---------------------------------------------------------------------------


class _LinuxClipTestApp(App[None]):
    def compose(self) -> ComposeResult:
        yield OsClipboardInput(id="box")


def test_textual_pilot_linux_ctrl_v_and_ctrl_c(monkeypatch: pytest.MonkeyPatch) -> None:
    """R-CLIP-LNX.8: End-to-end OsClipboardInput paste + copy on Linux with mocked xclip and markup=False notice."""
    monkeypatch.setattr(mod.sys, "platform", "linux")
    monkeypatch.delenv("WAYLAND_DISPLAY", raising=False)
    monkeypatch.setenv("DISPLAY", ":99")
    monkeypatch.setattr(
        mod,
        "_resolve_linux_clipboard_tool",
        lambda name: "/usr/bin/xclip" if name == "xclip" else None,
    )

    clip_state: dict[str, bytes] = {"buf": b"ASAM.C.MAP.STD_AXIS"}

    def fake_run(cmd: List[str], **kwargs: Any) -> SimpleNamespace:
        if "-o" in cmd:
            return _completed(0, stdout=clip_state["buf"])
        clip_state["buf"] = kwargs["input"]
        return _completed(0)

    monkeypatch.setattr(mod.subprocess, "run", fake_run)

    async def _drive() -> tuple[str, bytes, List[str]]:
        notices: List[tuple[str, str, Optional[bool]]] = []
        app = _LinuxClipTestApp()
        orig_notify = app.notify

        def _capture_notify(message: str, **kwargs: Any) -> None:
            notices.append((str(kwargs.get("severity", "information")), message, kwargs.get("markup")))
            orig_notify(message, **kwargs)

        app.notify = _capture_notify  # type: ignore[method-assign]

        async with app.run_test(size=(80, 24)) as pilot:
            box = app.query_one("#box", OsClipboardInput)
            box.focus()
            await pilot.pause()

            # Paste from mocked Linux xclip via Ctrl+V
            await pilot.press("ctrl+v")
            await pilot.pause(0.05)
            pasted_val = box.value

            # Edit, select all, and copy back via Ctrl+C
            box.value = "COPIED_FROM_LINUX_TUI"
            box.select_all()
            await pilot.pause()
            await pilot.press("ctrl+c")
            await pilot.pause(0.05)

            # Verify NUL refusal still blocks before calling Linux writer
            await _mirror_and_write_os_clipboard(app, "bad\x00nul")
            return pasted_val, clip_state["buf"], notices

    pasted, written_bytes, notices = asyncio.run(_drive())
    assert pasted == "ASAM.C.MAP.STD_AXIS"
    assert written_bytes == b"COPIED_FROM_LINUX_TUI"
    assert any(
        sev == "information" and msg == "Copied 1 line to the clipboard." and mk is False
        for sev, msg, mk in notices
    ), notices
    assert any(sev == "warning" and "Clipboard copy refused" in msg for sev, msg, _ in notices), notices
