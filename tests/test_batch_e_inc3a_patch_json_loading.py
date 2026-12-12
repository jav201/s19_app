"""Batch E Increment 3a — Patch Editor relative/bare JSON loading, sync, and fail-closed refusals (R-BE.8a)."""

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path

import pytest
from textual.widgets import Button, Input, Static

from s19_app.tui.app import S19TuiApp
from s19_app.tui.screens_directionb import LoadGuardScreen, PatchEditorPanel
from s19_app.tui.workspace import WORKAREA_PATCHES, WORKAREA_TEMP


def _write_change_json(path: Path, addr: int, byte_val: int, *, kind: str = "change") -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    doc = {
        "format": "s19app-changeset",
        "version": "2.0",
        "kind": kind,
        "encoding": "utf-8",
        "value_mode": "text",
        "entries": [
            {
                "type": "bytes",
                "address": f"0x{addr:04X}",
                "bytes": f"{byte_val:02X}",
            }
        ],
    }
    path.write_text(json.dumps(doc, indent=2), encoding="utf-8")
    return path


def _make_active_project(workarea: Path, name: str = "demo_proj") -> Path:
    proj = workarea / name
    proj.mkdir(parents=True, exist_ok=True)
    (proj / "project.json").write_text(
        json.dumps({"schema_version": 1, "active_variant": None, "files": {}}, indent=2),
        encoding="utf-8",
    )
    return proj


def _safe_symlink(target: Path, link_path: Path) -> None:
    link_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.symlink(target, link_path)
    except (OSError, NotImplementedError) as exc:
        pytest.skip(f"symlink creation unavailable on this platform: {exc}")


def test_r_be_8a_relative_and_bare_patch_loading_plus_base_dir_fallback(tmp_path: Path) -> None:
    """R-BE.8a/1: Typed home-relative paths (patches/, checks/, library/, temp/) and bare home files load in Patch Editor preserving S-4 unresolved spelling; base_dir-only bare files are not hijacked; no-project temp/ and bare workarea files load."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        workarea = app.workarea
        proj = _make_active_project(workarea, "proj_a")

        _write_change_json(proj / "patches" / "p1.json", 0x1000, 0x11)
        _write_change_json(proj / "checks" / "c1.chk.json", 0x1001, 0x22, kind="check")
        _write_change_json(workarea / WORKAREA_PATCHES / "lib1.json", 0x1002, 0x33)
        _write_change_json(workarea / WORKAREA_TEMP / "t1.json", 0x1003, 0x44)
        _write_change_json(base_dir / "base_only.json", 0x1004, 0x55)

        async with app.run_test(size=(120, 40)) as pilot:
            app.current_project = "proj_a"
            app.action_show_screen("patch_editor")
            await pilot.pause()

            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            path_inp = panel.query_one("#patch_doc_path_input", Input)
            load_btn = panel.query_one("#patch_doc_load_button", Button)

            cases = [
                ("patches/p1.json", 0x1000, (0x11,), "change"),
                ("checks/c1.chk.json", 0x1001, (0x22,), "check"),
                ("library/lib1.json", 0x1002, (0x33,), "change"),
                ("temp/t1.json", 0x1003, (0x44,), "change"),
                ("p1.json", 0x1000, (0x11,), "change"),
                ("base_only.json", 0x1004, (0x55,), "change"),
            ]
            for typed, expected_addr, expected_bytes, expected_kind in cases:
                path_inp.value = typed
                load_btn.press()
                await pilot.pause()
                doc = app._change_service.document
                assert not doc.has_errors, (typed, doc.issues)
                assert doc.kind == expected_kind, (typed, doc.kind)
                assert len(doc.entries) == 1, (typed, doc.entries)
                assert doc.entries[0].address == expected_addr, (typed, doc.entries[0])
                assert doc.entries[0].encoded_bytes == expected_bytes, (typed, doc.entries[0])

            # S-4 unresolved path spelling check
            resolved_p1, refusal_p1 = app._resolve_change_input_path("patches/p1.json")
            assert refusal_p1 is None
            assert resolved_p1 == proj / "patches" / "p1.json"

            # No-project mode: temp/ and bare workarea/patches files still resolve
            app.current_project = None
            for typed, expected_addr, expected_bytes in [
                ("temp/t1.json", 0x1003, (0x44,)),
                ("lib1.json", 0x1002, (0x33,)),
                ("patches/lib1.json", 0x1002, (0x33,)),
            ]:
                path_inp.value = typed
                load_btn.press()
                await pilot.pause()
                doc = app._change_service.document
                assert not doc.has_errors, ("no-project", typed, doc.issues)
                assert len(doc.entries) == 1
                assert doc.entries[0].address == expected_addr
                assert doc.entries[0].encoded_bytes == expected_bytes

    asyncio.run(_run())


def test_r_be_8a_dropdown_pick_syncs_path_input_silently(tmp_path: Path) -> None:
    """R-BE.8a/2: Picking a change file from #patch_doc_file_select syncs #patch_doc_path_input without dirtying (clean and dirty-accept), while dirty-cancel preserves previous input."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        workarea = app.workarea
        proj = _make_active_project(workarea, "proj_b")
        _write_change_json(proj / "patches" / "alpha.json", 0x2000, 0xAA)
        _write_change_json(proj / "patches" / "beta.json", 0x2001, 0xBB)

        async with app.run_test(size=(120, 40)) as pilot:
            app.current_project = "proj_b"
            app.action_show_screen("patch_editor")
            await pilot.pause()
            app._prefill_patch_change_files()
            await pilot.pause()

            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            path_inp = panel.query_one("#patch_doc_path_input", Input)
            assert path_inp.value == ""

            # Clean dropdown pick -> loads alpha and mirrors into path input without dirtying
            panel.post_message(PatchEditorPanel.ChangeFileSelected("patches/alpha.json"))
            await pilot.pause()
            assert path_inp.value == "patches/alpha.json"
            assert panel.is_dirty is False
            assert app._change_service.document.entries[0].address == 0x2000

            # Dirty panel + cancel -> input keeps previous value and dirty stays True
            panel.mark_pasted()
            panel.post_message(PatchEditorPanel.ChangeFileSelected("patches/beta.json"))
            await pilot.pause()
            assert isinstance(app.screen, LoadGuardScreen)
            app.screen.query_one("#load_guard_cancel", Button).press()
            await pilot.pause()
            assert path_inp.value == "patches/alpha.json"
            assert panel.is_dirty is True
            assert app._change_service.document.entries[0].address == 0x2000

            # Dirty panel + accept -> loads beta, clears dirty, mirrors beta into path input
            panel.post_message(PatchEditorPanel.ChangeFileSelected("patches/beta.json"))
            await pilot.pause()
            assert isinstance(app.screen, LoadGuardScreen)
            app.screen.query_one("#load_guard_accept", Button).press()
            await pilot.pause()
            assert path_inp.value == "patches/beta.json"
            assert panel.is_dirty is False
            assert app._change_service.document.entries[0].address == 0x2001

    asyncio.run(_run())


def test_r_be_8a_empty_path_inline_hint_and_symlink_fail_closed(tmp_path: Path) -> None:
    """R-BE.8a/3: Empty Load shows unclobbered inline hint in #patch_doc_issues & #patch_doc_empty_state (clean & dirty-accept); symlinked/unmatched-quote/NUL/directory home attacks fail closed inline without losing active doc or hiding active controls."""

    async def _run() -> None:
        base_dir = tmp_path / "base"
        outside = tmp_path / "outside"
        base_dir.mkdir()
        outside.mkdir()
        app = S19TuiApp(base_dir=base_dir)
        workarea = app.workarea
        proj = _make_active_project(workarea, "proj_c")

        _write_change_json(proj / "patches" / "good.json", 0x3000, 0x77)
        secret = _write_change_json(outside / "secret.json", 0x3FFF, 0xEE)
        _safe_symlink(secret, proj / "patches" / "evil.json")
        (proj / "patches" / "adir").mkdir(parents=True, exist_ok=True)

        async with app.run_test(size=(120, 40)) as pilot:
            app.current_project = "proj_c"
            app.action_show_screen("patch_editor")
            await pilot.pause()

            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            path_inp = panel.query_one("#patch_doc_path_input", Input)
            load_btn = panel.query_one("#patch_doc_load_button", Button)
            issues_widget = panel.query_one("#patch_doc_issues", Static)
            empty_state = panel.query_one("#patch_doc_empty_state", Static)

            # 1. Empty path on clean empty panel -> inline hint in BOTH #patch_doc_issues
            #    and #patch_doc_empty_state, surviving post-action rendering.
            panel.show_before_after_prompt()
            path_inp.value = "   "
            load_btn.press()
            await pilot.pause()
            issues_text = str(issues_widget.render())
            assert "enter a change-file path" in issues_text.lower(), issues_text
            assert not issues_widget.has_class("hidden")
            assert "enter a change-file path" in str(empty_state.render()).lower()
            # Empty-path refusal must not hide active before/after controls
            assert not panel.query_one("#patch_before_after_row").has_class("hidden")

            # 2. Load valid good.json first, then arm active before/after control
            path_inp.value = "patches/good.json"
            load_btn.press()
            await pilot.pause()
            assert len(app._change_service.document.entries) == 1
            assert app._change_service.document.entries[0].address == 0x3000
            panel.show_before_after_prompt()
            assert not panel.query_one("#patch_before_after_row").has_class("hidden")

            # 3. Every symlink / unmatched-quote / NUL / directory / obfuscated attack
            #    fails closed inline without replacing active doc or hiding active controls.
            attacks = (
                "patches/evil.json",
                '"patches/evil.json"',
                'patches/evil.json"',
                '"patches/evil.json""',
                'patches/evil.json""',
                './patches/evil.json"',
                'PATCHES\\evil.json"',
                '"patches/evil.json',
                '""evil.json""',
                "./PATCHES/evil.json",
                "patches\\evil.json",
                "evil.json",
                "patches/../outside/secret.json",
                "patches/adir",
                'patches/adir"',
                "adir",
                "patches/evil\x00.json",
                "evil\x00.json",
                '""',
                '"   "',
            )
            for attack in attacks:
                path_inp.value = attack
                load_btn.press()
                await pilot.pause()
                assert len(app._change_service.document.entries) == 1, attack
                assert app._change_service.document.entries[0].address == 0x3000, attack
                issues_text = str(issues_widget.render())
                assert "not loaded" in issues_text.lower(), (attack, issues_text)
                assert not issues_widget.has_class("hidden"), attack
                assert not panel.query_one("#patch_before_after_row").has_class("hidden"), attack

            # 4. Dirty-guard accept with symlink / NUL refusal also fails closed without crash
            for dirty_attack in ("patches/evil.json", "patches/evil\x00.json"):
                panel.mark_pasted()
                path_inp.value = dirty_attack
                load_btn.press()
                await pilot.pause()
                assert isinstance(app.screen, LoadGuardScreen)
                app.screen.query_one("#load_guard_accept", Button).press()
                await pilot.pause()
                assert len(app._change_service.document.entries) == 1, dirty_attack
                assert app._change_service.document.entries[0].address == 0x3000, dirty_attack
                assert "not loaded" in str(issues_widget.render()).lower(), dirty_attack

            # 5. Empty path via dirty-load guard accept also paints inline hint
            panel.mark_pasted()
            path_inp.value = ""
            load_btn.press()
            await pilot.pause()
            assert isinstance(app.screen, LoadGuardScreen)
            app.screen.query_one("#load_guard_accept", Button).press()
            await pilot.pause()
            issues_text = str(issues_widget.render())
            assert "enter a change-file path" in issues_text.lower(), issues_text
            assert not issues_widget.has_class("hidden")

    asyncio.run(_run())
