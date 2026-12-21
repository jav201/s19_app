"""
Consolidated v2 Patch Editor screen tests — s19_app batch-07, increment E3a.

These tests verdict the single-JSON-flow Patch Editor (HLR-003) at the
screen + router + service seam:

- **TC-015** — panel composition (LLR-003.1): the 6 new ``patch_doc_*`` /
  ``patch_checks_run_button`` ids exist; the 7 retired batch-03/04 ids do
  not (13 queries).
- **TC-016** — action routing (LLR-003.2): the router routes exactly nine
  actions since E6 — the E3a eight plus the single ``execute_scope``
  extension (F-A-15) — the eight with observable effects here (the
  ``execute_scope`` behavior rides ``tests/test_variant_execution.py``); a
  retired action is a status error, never a crash.
- **TC-019** — legacy-load UX (LLR-003.5): a ``.cdfx`` XML path and a v1
  unified JSON each load as exactly one ERROR finding with the app
  responsive.
- **TC-051** — save-back prompt (LLR-002.7 UI half): the post-apply prompt
  appears with the editable ``<variant_id>-patched.s19`` suggestion;
  decline persists nothing (``saved_path`` ``None``); adversarial typed
  names are contained or refused (F-S-01).
- **TC-052** — declaration-fault persistence (LLR-002.8, F-Q-11 3 stages):
  faults render persistently, survive unrelated UI actions, and clear on a
  clean re-validate.
- **TC-024** — check-run display (LLR-004.5) fed by the REAL E4 engine on
  the loaded-image 2-1-2 fixture: per-row ``sev-*`` classes + the
  three-aggregate status line (re-pinned from the E3a stub at E4).

Engine unit behavior is covered by ``tests/test_changes_*``; service unit
behavior by ``tests/test_change_service.py``. This file covers the widget →
``app.py`` router → ``ChangeService`` seam.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path
from typing import Optional

import pytest

import s19_app.tui.services.change_service as change_service_module
from s19_app.compare import DiffRun, DiffStats
from s19_app.core import S19File
from s19_app.hexfile import IntelHexFile
from s19_app.tui.app import PATCH_ACTIONS_V2, S19TuiApp
from s19_app.tui.changes import (
    STATUS_MISMATCH,
    STATUS_VERIFIED,
    VerifyResult,
    emit_s19_from_mem_map,
)
from s19_app.tui.changes.io import (
    DUMMY_CHANGESET_TEXT,
    emit_intel_hex_from_mem_map,
    serialize_change_document,
)
from s19_app.tui.screens_directionb import PatchEditorPanel
from s19_app.tui.services.load_service import build_loaded_hex, build_loaded_s19
from tests.b97_probes import settled
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import click_visible, show_tab
from tests.support.b103_inc10 import shown as shown_widget  # Inc 10 (R-CHG-003.1)
from tests.support.timing import wait_until

NEW_WIDGET_IDS = (
    "patch_doc_path_input",
    "patch_doc_load_button",
    "patch_doc_validate_button",
    "patch_doc_apply_button",
    "patch_doc_save_button",
    "patch_checks_run_button",
)

RETIRED_WIDGET_IDS = (
    "patch_name_input",
    "patch_index_input",
    "patch_changelist_table",
    "patch_path_input",
    "patch_save_button",
    "patch_load_button",
    "patch_export_button",
)


def _write_v2_document(
    path: Path, entries: list[dict], kind: str = "change"
) -> Path:
    """Write a v2 ``s19app-changeset`` JSON document fixture."""
    path.write_text(
        json.dumps(
            {
                "format": "s19app-changeset",
                "version": "2.0",
                "kind": kind,
                "encoding": "utf-8",
                "value_mode": "text",
                "entries": entries,
            }
        ),
        encoding="utf-8",
    )
    return path


def _make_s19_image(tmp_path: Path, name: str = "img.s19") -> Path:
    """Emit a 16-byte synthetic S19 image at 0x100 (public data only)."""
    mem_map = {0x100 + offset: 0x00 for offset in range(16)}
    text = emit_s19_from_mem_map(mem_map, [(0x100, 0x110)])
    path = tmp_path / name
    path.write_text(text, encoding="ascii")
    return path


def _load_image(app: S19TuiApp, s19_path: Path) -> None:
    """Install an S19 ``LoadedFile`` snapshot on the app (test shortcut)."""
    s19 = S19File(str(s19_path))
    app.current_file = build_loaded_s19(s19_path, s19, a2l_path=None, a2l_data=None)


def _set_entry_inputs(
    app: S19TuiApp,
    address: str = "",
    value: str = "",
    bytes_text: str = "",
    path_text: Optional[str] = None,
) -> None:
    """Fill the panel's entry / path inputs."""
    from textual.widgets import Input

    app.query_one("#patch_entry_address_input", Input).value = address
    app.query_one("#patch_entry_value_input", Input).value = value
    app.query_one("#patch_entry_bytes_input", Input).value = bytes_text
    if path_text is not None:
        app.query_one("#patch_doc_path_input", Input).value = path_text


# ===========================================================================
# TC-015 — panel composition (LLR-003.1)
# ===========================================================================


def test_panel_composition(tmp_path: Path) -> None:
    """6 new widget ids exist; 7 retired ids resolve to no widget.

    Intent: R-TUI-063.1 — the Patch Editor presents exactly one v2 change-flow
    section. The 6 new control ids must be queryable; the batch-03 parameter
    section, the ``.cdfx`` file row, and the export control (7 retired ids)
    must not exist — 13 queries total.
    """

    async def _drive() -> tuple[list[str], list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            present = [
                wid for wid in NEW_WIDGET_IDS if len(app.query(f"#{wid}")) == 1
            ]
            absent = [
                wid
                for wid in RETIRED_WIDGET_IDS
                if len(app.query(f"#{wid}")) == 0
            ]
            return present, absent

    present, absent = asyncio.run(_drive())
    assert present == list(NEW_WIDGET_IDS), (
        f"missing new widget ids: {set(NEW_WIDGET_IDS) - set(present)}"
    )
    assert absent == list(RETIRED_WIDGET_IDS), (
        f"retired widget ids still present: "
        f"{set(RETIRED_WIDGET_IDS) - set(absent)}"
    )


# ===========================================================================
# TC-016 — action routing (LLR-003.2)
# ===========================================================================


def test_action_routing_pins_exactly_eleven_v2_actions() -> None:
    """The routable action set is exactly eleven actions at batch-37.

    Intent: LLR-003.2 + LLR-006.6 (F-A-15) + LLR-014.2 + LLR-064a.1 — the
    E3a eight {add_entry, edit_entry, remove_entry, load_doc, validate_doc,
    apply_doc, save_doc, run_checks} extended by ``execute_scope`` at
    increment E6 (the stated F-A-15 extension clause), by ``parse_paste`` at
    batch-13 (the paste-changeset surface), and by ``refresh_doc`` at
    batch-37 (US-064a re-read of the loaded file's own ``source_path``) — the
    action pin re-asserted as eleven here. Supersedes the batch-13 ten-action
    pin (rewrite-in-place, censused: the additive ``refresh_doc`` is the one
    behavior addition US-064a allows, LLR-064a.2).
    """
    assert PATCH_ACTIONS_V2 == frozenset(
        {
            "add_entry",
            "edit_entry",
            "remove_entry",
            "load_doc",
            "validate_doc",
            "apply_doc",
            "save_doc",
            "run_checks",
            "execute_scope",
            "parse_paste",
            "refresh_doc",
        }
    )


# ===========================================================================
# TC-205 — paste TextArea starts blank & collapsed (R-PUX2-001/.005/.006)
# ===========================================================================


def test_paste_textarea_preloads_dummy_changeset(tmp_path: Path) -> None:
    """The paste ``TextArea`` starts empty inside a collapsed drawer (R-PUX2-001).

    Intent: supersedes LLR-014.1 (HLR-014) dummy pre-load per R-PUX2-001,
    R-PUX2-005, and R-PUX2-006 — on mount ``#patch_paste_text`` is empty
    (never pre-filled with ``DUMMY_CHANGESET_TEXT``), ``#patch_win_json_body``
    starts collapsed (``hidden``), ``#patch_paste_heading`` reads
    ``PASTE BUFFER · empty``, and ``#patch_paste_parse_button`` starts
    disabled. Activating ``#patch_paste_toggle_button`` reveals the drawer
    with an editable, empty paste buffer.
    """
    from textual.widgets import Button, Static, TextArea

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            await show_tab(pilot, "patch_tab_json")
            body = app.query_one("#patch_win_json_body")
            paste = app.query_one("#patch_paste_text", TextArea)
            heading = str(
                app.query_one("#patch_paste_heading", Static).render()
            )
            parse_btn = app.query_one("#patch_paste_parse_button", Button)
            initial = {
                "text": paste.text,
                "collapsed": body.has_class("hidden"),
                "heading": heading,
                "parse_disabled": parse_btn.disabled,
                "read_only": paste.read_only,
            }
            app.query_one("#patch_paste_toggle_button", Button).press()
            await pilot.pause()
            initial["collapsed_after_toggle"] = body.has_class("hidden")
            initial["text_after_toggle"] = paste.text
            return initial

    out = asyncio.run(_drive())
    # R-PUX2-001: no mock prefill, collapsed drawer by default.
    assert out["text"] == ""
    assert out["text"] != DUMMY_CHANGESET_TEXT
    assert out["collapsed"] is True
    assert out["heading"] == "PASTE BUFFER · empty"
    # R-PUX2-006: Parse pasted disabled while buffer is blank.
    assert out["parse_disabled"] is True
    assert out["read_only"] is False
    # R-PUX2-005: Import Paste toggle opens the drawer without fabricating text.
    assert out["collapsed_after_toggle"] is False
    assert out["text_after_toggle"] == ""


# ===========================================================================
# TC-208 — paste parses then drives the EXISTING apply path (LLR-014.2/.3)
# ===========================================================================


def test_paste_parse_then_apply_matches_file_loaded(tmp_path: Path) -> None:
    """A parsed paste replaces the document and drives the existing apply
    path with the SAME save-back prompt name as a file-loaded document.

    Intent: LLR-014.2 — the ``parse_paste`` action routes the paste text
    through ``ChangeService.load_text``, replacing the owned document
    (entries present). LLR-014.3 (F-A-06) — the parsed document then drives
    the EXISTING ``apply_doc`` path, and the post-apply save-back prompt's
    pre-filled name is IDENTICAL to a file-loaded document's, since the
    name is ``<variant_id>-patched.s19`` (driven by the loaded image's stem,
    NOT by ``source_path``). No new write surface — the same apply path.
    """
    from textual.containers import Container
    from textual.widgets import Button, Input, TextArea

    image_path = _make_s19_image(tmp_path)
    # One entry inside the loaded image's [0x100, 0x110) range so apply
    # writes ≥1 entry and the save-back prompt opens (S19).
    entries = [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}]
    paste_text = json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        }
    )
    doc_path = _write_v2_document(tmp_path / "patch.json", entries)

    async def _apply_via(source: str) -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            if source == "paste":
                # R-PUX2-001 / R-PUX2-005 / R-PUX2-006: open the collapsed
                # Paste Import drawer and let TextArea.Changed enable Parse
                # pasted once non-blank JSON is entered.
                await show_tab(pilot, "patch_tab_json")
                app.query_one("#patch_paste_toggle_button", Button).press()
                await pilot.pause()
                app.query_one(
                    "#patch_paste_text", TextArea
                ).text = paste_text
                await settled(
                    pilot,
                    lambda: not app.query_one(
                        "#patch_paste_parse_button", Button
                    ).disabled,
                    "TC-208: non-blank paste text enabled Parse pasted",
                )
                app.query_one(
                    "#patch_paste_parse_button", Button
                ).press()
            else:
                _set_entry_inputs(app, path_text=str(doc_path))
                panel.request_action("load_doc")
            await pilot.pause()

            outcomes["entries"] = len(
                app._change_service.document.entries
            )

            panel.request_action("apply_doc")
            await settle_workers(pilot)

            prompt = app.query_one("#patch_saveback_row", Container)
            name_input = app.query_one("#patch_saveback_name_input", Input)
            # Inc 10 (R-CHG-003.1): a shown widget, not the absence of a class (the
            # class left in place while the row sat inside an undisplayed window).
            outcomes["prompt_shown"] = shown_widget(prompt)
            outcomes["saveback_name"] = name_input.value
        return outcomes

    pasted = asyncio.run(_apply_via("paste"))
    loaded = asyncio.run(_apply_via("file"))

    # parse_paste replaced the document with the parsed entries.
    assert pasted["entries"] == 1
    # The existing apply path opened the S19 save-back prompt.
    assert pasted["prompt_shown"] is True
    assert loaded["prompt_shown"] is True
    # F-A-06: paste-parsed and file-loaded produce the SAME save-back name
    # (source_path does not drive it).
    assert pasted["saveback_name"] == loaded["saveback_name"]
    assert pasted["saveback_name"] == f"{image_path.stem}-patched.s19"


def test_action_routing_observable_effects(tmp_path: Path) -> None:
    """Each of the eight v2 actions drives an observable effect; a retired
    action is a status error, not a crash.

    Intent: LLR-003.2 — entry actions mutate the table, load populates from
    a file, validate / apply / run_checks surface their status lines, save
    writes a work-area file; routing a retired batch-04 action (``export``)
    produces one status error and the app stays responsive (9 arms).
    """
    from textual.widgets import DataTable, Static

    doc_path = _write_v2_document(
        tmp_path / "two.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
            {"type": "string", "address": "0x200", "value": "REV"},
        ],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            table = app.query_one("#patch_doc_entries_table", DataTable)

            # add_entry
            _set_entry_inputs(app, address="0x100", bytes_text="AA")
            panel.request_action("add_entry")
            await pilot.pause()
            outcomes["add_rows"] = table.row_count

            # edit_entry
            _set_entry_inputs(app, address="0x100", bytes_text="CC DD")
            panel.request_action("edit_entry")
            await pilot.pause()
            outcomes["edited_bytes"] = (
                app._change_service.document.entries[0].encoded_bytes
            )

            # remove_entry
            _set_entry_inputs(app, address="0x100")
            panel.request_action("remove_entry")
            await pilot.pause()
            empty = app.query_one("#patch_doc_empty_state", Static)
            outcomes["empty_visible"] = shown_widget(empty)

            # load_doc
            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["loaded_rows"] = table.row_count

            # validate_doc
            panel.request_action("validate_doc")
            await pilot.pause()
            outcomes["validate_line"] = any(
                line.startswith("Validate:") for line in app.log_lines
            )

            # apply_doc (no image loaded -> skipped-no-image dispositions)
            panel.request_action("apply_doc")
            await settle_workers(pilot)
            summary = app._change_service.last_summary
            outcomes["apply_counts"] = (
                summary.counts["skipped-no-image"] if summary else None
            )
            outcomes["apply_line"] = any(
                line.startswith("Apply:") for line in app.log_lines
            )

            # save_doc
            panel.request_action("save_doc")
            await pilot.pause()
            workarea = tmp_path / ".s19tool" / "workarea"
            # HLR-031: change-file saves now land in the dedicated patches
            # folder, not the workarea root — assert via recursive glob so the
            # "one file saved" intent survives the placement move.
            outcomes["saved_files"] = len(
                list(workarea.rglob("changes*.json"))
            )

            # run_checks (real E4 engine; kind="change" document -> the
            # batch-33 loud doc-kind run block; the 50-char-capped log line
            # carries the "Checks: not run" prefix — the FULL reason is
            # asserted on #patch_checks_status by AT-051b, not here).
            # Supersedes the pre-batch-33 "0 passed, 0 failed, 2
            # uncheckable" literal (rewrite-in-place, censused).
            panel.request_action("run_checks")
            await pilot.pause()
            outcomes["checks_line"] = any(
                "Checks: not run" in line for line in app.log_lines
            )

            # retired action -> status error, not a crash
            panel.post_message(
                PatchEditorPanel.ActionRequested(action="export")
            )
            await pilot.pause()
            outcomes["retired_line"] = any(
                line.startswith("Patch Editor: unsupported action")
                for line in app.log_lines
            )
            _set_entry_inputs(app, address="0x900", bytes_text="01")
            panel.request_action("add_entry")
            await pilot.pause()
            outcomes["alive_after_retired"] = table.row_count
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["add_rows"] == 1
    assert outcomes["edited_bytes"] == (0xCC, 0xDD)
    assert outcomes["empty_visible"] is True
    assert outcomes["loaded_rows"] == 2
    assert outcomes["validate_line"] is True
    assert outcomes["apply_counts"] == 2
    assert outcomes["apply_line"] is True
    assert outcomes["saved_files"] == 1
    assert outcomes["checks_line"] is True
    assert outcomes["retired_line"] is True
    assert outcomes["alive_after_retired"] == 3


# ===========================================================================
# TC-019 — legacy .cdfx / v1 JSON load (LLR-003.5)
# ===========================================================================


@pytest.mark.parametrize(
    ("file_name", "content", "expected_code"),
    [
        (
            "legacy.cdfx",
            (
                "<?xml version=\"1.0\"?><MSRSW><SW-INSTANCE-TREE>"
                "</SW-INSTANCE-TREE></MSRSW>"
            ),
            "MF-JSON-PARSE",
        ),
        (
            "legacy-v1.json",
            json.dumps(
                {
                    "format": "s19app-unified-changeset",
                    "version": "1.0",
                    "parameters": [],
                    "memory": [],
                }
            ),
            "CHG-V1-FORMAT",
        ),
    ],
)
def test_legacy_load_rejected(
    tmp_path: Path, file_name: str, content: str, expected_code: str
) -> None:
    """A legacy ``.cdfx`` / v1 JSON load is one ERROR finding, app alive.

    Intent: R-CHG-001.7, R-CHG-001.9 — loading a retired format through the v2 Load
    control surfaces exactly one ERROR-severity unsupported-format finding
    (``MF-JSON-PARSE`` for XML, ``CHG-V1-FORMAT`` for v1 JSON) and the app
    stays responsive — the router's except-arm pattern, never a crash.
    """
    from s19_app.validation.model import ValidationSeverity
    from textual.widgets import DataTable

    legacy = tmp_path / file_name
    legacy.write_text(content, encoding="utf-8")

    async def _drive() -> tuple[list[str], int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(legacy))
            panel.request_action("load_doc")
            await pilot.pause()
            error_codes = [
                issue.code
                for issue in app._change_service.issues
                if issue.severity is ValidationSeverity.ERROR
            ]
            entry_count = len(app._change_service.document.entries)
            # Responsiveness: a follow-up action still works.
            _set_entry_inputs(app, address="0x100", bytes_text="AA")
            panel.request_action("add_entry")
            await pilot.pause()
            table = app.query_one("#patch_doc_entries_table", DataTable)
            return error_codes, entry_count, table.row_count

    error_codes, entry_count, rows_after = asyncio.run(_drive())
    assert error_codes == [expected_code], (
        f"expected exactly one ERROR ({expected_code}), got {error_codes}"
    )
    assert entry_count == 0, "a faulted envelope must carry zero entries"
    assert rows_after == 1, "the app must stay responsive after the rejection"


# ===========================================================================
# TC-051 — save-back prompt (LLR-002.7 UI half, F-S-01 adversarial names)
# ===========================================================================


def test_save_back_prompt(tmp_path: Path) -> None:
    """The post-apply prompt offers an editable suggestion; decline writes
    nothing; adversarial typed names are contained or refused.

    Intent: LLR-002.7 UI half (F-Q-10) — after an apply with ≥1 applied
    entry on an S19 image the prompt appears pre-filled with
    ``<variant_id>-patched.s19``; declining leaves ``saved_path`` ``None``
    and writes no file; the operator-typed name passes the F-S-01
    sanitizer — a traversal name and an absolute path are neutralised into
    the work area, a reserved device name is refused (3 adversarial cases —
    the v2 replacement for the retired batch-04 containment tests).

    Inc 15 (R-TST.160, R-TST.161, R-TST.162, R-TST.154, R-TST.155,
    R-TST.163): every read after an apply or a save-back answer waits
    through the shared wait for the prompt to show or hide.
    """
    from textual.containers import Container
    from textual.widgets import Button, Input

    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        workarea = tmp_path / ".s19tool" / "workarea"
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
            panel.request_action("add_entry")
            await pilot.pause()

            async def _apply() -> None:
                panel.request_action("apply_doc")
                await settled(
                    pilot,
                    lambda: not prompt.has_class("hidden"),
                    "TC-051: the apply showed the save-back prompt",
                )
                await settle_workers(pilot)

            prompt = app.query_one("#patch_saveback_row", Container)
            name_input = app.query_one("#patch_saveback_name_input", Input)

            # Stage 1 — prompt appears with the pre-filled suggestion.
            await _apply()
            await wait_until(
                pilot,
                lambda: shown_widget(prompt),
                "the layout pass gave the save-back prompt its region",
                pause_first=True,
            )
            outcomes["prompt_shown"] = shown_widget(prompt)  # Inc 10: a shown widget (R-CHG-003.1)
            outcomes["suggestion"] = name_input.value

            # Stage 2 — decline: nothing written, saved_path stays None.
            app.query_one("#patch_saveback_decline_button", Button).press()
            await settled(
                pilot,
                lambda: prompt.has_class("hidden"),
                "TC-051: the decline hid the save-back prompt",
            )
            outcomes["prompt_hidden_after_decline"] = prompt.has_class(
                "hidden"
            )
            outcomes["declined_saved_path"] = (
                app._change_service.last_summary.saved_path
            )
            outcomes["s19_after_decline"] = sorted(
                p.name for p in workarea.rglob("*.s19")
            )

            # Stage 3 — the suggestion is editable; adversarial names.
            async def _confirm_with(name: str) -> None:
                await _apply()
                name_input.value = name
                app.query_one(
                    "#patch_saveback_confirm_button", Button
                ).press()
                await settled(
                    pilot,
                    lambda: prompt.has_class("hidden"),
                    "TC-051: the confirm hid the save-back prompt",
                )

            await _confirm_with("..\\escape.s19")
            outcomes["traversal_saved_path"] = (
                app._change_service.last_summary.saved_path
            )
            outcomes["traversal_escaped"] = (
                (tmp_path / "escape.s19").exists()
                or (tmp_path.parent / "escape.s19").exists()
            )

            await _confirm_with("C:\\evil\\abs.s19")
            outcomes["absolute_saved_path"] = (
                app._change_service.last_summary.saved_path
            )

            await _confirm_with("CON.s19")
            outcomes["reserved_saved_path"] = (
                app._change_service.last_summary.saved_path
            )
            outcomes["reserved_files"] = sorted(
                p.name for p in workarea.rglob("CON*")
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    workarea = tmp_path / ".s19tool" / "workarea"

    assert outcomes["prompt_shown"] is True
    assert outcomes["suggestion"] == "img-patched.s19"
    assert outcomes["prompt_hidden_after_decline"] is True
    assert outcomes["declined_saved_path"] is None
    assert outcomes["s19_after_decline"] == [], (
        "declining the prompt must write no patched image"
    )

    traversal_path = outcomes["traversal_saved_path"]
    assert traversal_path is not None
    assert traversal_path.name.startswith("escape")
    assert workarea in traversal_path.parents, (
        "a traversal filename must stay contained in the work area"
    )
    assert outcomes["traversal_escaped"] is False

    absolute_path = outcomes["absolute_saved_path"]
    assert absolute_path is not None
    assert workarea in absolute_path.parents, (
        "an absolute filename must be reduced to a contained bare name"
    )

    assert outcomes["reserved_saved_path"] is None, (
        "a Windows reserved device name must be refused"
    )
    assert outcomes["reserved_files"] == []


# ===========================================================================
# TC-052 — declaration-fault persistence (LLR-002.8, F-Q-11)
# ===========================================================================


def test_declaration_faults_visible(tmp_path: Path) -> None:
    """Faults render, survive unrelated UI actions, clear on clean
    re-validate (3 stages).

    Intent: R-CHG-004.2, R-CHG-VAL.1 (F-Q-11) — declaration faults are widget state, not a
    transient status line: (1) a 2-fault document renders 2 fault lines plus
    the count; (2) a focus move and a table scroll leave them rendered;
    (3) re-validating a corrected document clears the listing and the
    count. The faults also ride ``ChangeSummary.to_dict()["issues"]``.
    """
    from textual.widgets import Label, Static

    faulted = _write_v2_document(
        tmp_path / "faulted.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA"},
            {"type": "bytes", "address": "0xZZ", "bytes": "BB"},
            {"type": "bytes", "address": "0x300", "bytes": "GG"},
        ],
    )
    corrected = _write_v2_document(
        tmp_path / "corrected.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA"},
            {"type": "bytes", "address": "0x200", "bytes": "BB"},
        ],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            count_label = app.query_one("#patch_doc_issue_count", Label)
            listing = app.query_one("#patch_doc_issues", Static)

            # Stage 1 — the 2-fault document renders faults + the count.
            _set_entry_inputs(app, path_text=str(faulted))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["stage1_count"] = str(count_label.render())
            outcomes["stage1_listing"] = str(listing.render())
            outcomes["stage1_visible"] = not listing.has_class("hidden")

            # The faults ride the apply summary (report carrier).
            panel.request_action("apply_doc")
            await settle_workers(pilot)
            summary = app._change_service.last_summary
            outcomes["summary_issue_codes"] = sorted(
                issue["code"] for issue in summary.to_dict()["issues"]
            )

            # Stage 2 — unrelated UI actions: focus move + table scroll.
            app.query_one("#patch_doc_entries_table").focus()
            await pilot.pause()
            await pilot.press("down")
            await pilot.pause()
            outcomes["stage2_count"] = str(count_label.render())
            outcomes["stage2_visible"] = not listing.has_class("hidden")

            # Stage 3 — a corrected document re-validates clean.
            _set_entry_inputs(app, path_text=str(corrected))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("validate_doc")
            await pilot.pause()
            outcomes["stage3_count"] = str(count_label.render())
            outcomes["stage3_visible"] = not listing.has_class("hidden")
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["stage1_count"] == "Declaration faults: 2"
    assert "CHG-ADDRESS-SYNTAX" in outcomes["stage1_listing"]
    assert "CHG-BYTES-SYNTAX" in outcomes["stage1_listing"]
    assert outcomes["stage1_visible"] is True
    assert outcomes["summary_issue_codes"] == [
        "CHG-ADDRESS-SYNTAX",
        "CHG-BYTES-SYNTAX",
    ]
    assert outcomes["stage2_count"] == "Declaration faults: 2", (
        "faults must persist across unrelated UI actions"
    )
    assert outcomes["stage2_visible"] is True
    assert outcomes["stage3_count"] == ""
    assert outcomes["stage3_visible"] is False


# ===========================================================================
# TC-024 — check-run display (LLR-004.5, fed by the REAL E4 engine)
# ===========================================================================


def test_check_run_display(tmp_path: Path) -> None:
    """A real check run renders coloured rows + the 3-count line.

    Intent: LLR-004.5 re-pinned at E4 — a ``kind="check"`` document loaded
    through the panel and executed by the REAL engine
    (``run_check_document``, the service's default ``check_runner``) on the
    loaded-image 2-1-2 fixture of LLR-004.2 renders one row per entry
    coloured through ``css_class_for_severity`` (pass→``sev-ok``,
    fail→``sev-error``, uncheckable→``sev-warning``) and a status line
    stating the three aggregate counts. No stub is injected anywhere.

    Traces: R-CHK-PE.1, R-CHK-PE.2, R-CHK-PE.3.
    """
    from textual.widgets import Label, Static

    # 2-1-2 against the all-zero 16-byte image at 0x100: two matching
    # expectations, one mismatch (expected 02, actual 00), one PARTIAL
    # straddle at the image edge, one fully OUTSIDE entry.
    check_path = _write_v2_document(
        tmp_path / "checks.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "00 00"},
            {"type": "bytes", "address": "0x104", "bytes": "00"},
            {"type": "bytes", "address": "0x106", "bytes": "02"},
            {"type": "bytes", "address": "0x10E", "bytes": "01 02 03 04"},
            {"type": "bytes", "address": "0x500", "bytes": "05 06"},
        ],
        kind="check",
    )
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(check_path))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("run_checks")
            await pilot.pause()
            result_rows = list(
                app.query("#patch_checks_results > Static").results(Static)
            )
            outcomes["row_classes"] = [
                ("sev-ok" if row.has_class("sev-ok") else "")
                + ("sev-error" if row.has_class("sev-error") else "")
                + ("sev-warning" if row.has_class("sev-warning") else "")
                for row in result_rows
            ]
            outcomes["row_count"] = len(result_rows)
            status = app.query_one("#patch_checks_status", Label)
            outcomes["status_line"] = str(status.render())
            result = app._change_service.last_check_result
            outcomes["engine_aggregates"] = dict(result.aggregates)
            outcomes["fail_actual"] = result.entries[2].actual_bytes
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["row_count"] == 5
    assert outcomes["row_classes"] == [
        "sev-ok",
        "sev-ok",
        "sev-error",
        "sev-warning",
        "sev-warning",
    ]
    assert outcomes["status_line"] == "Checks: 2 passed, 1 failed, 2 uncheckable"
    # The result came from the real engine, not a display stub: the actual
    # bytes of the failing entry were read from the loaded image.
    assert outcomes["engine_aggregates"] == {
        "passed": 2,
        "failed": 1,
        "uncheckable": 2,
    }
    assert outcomes["fail_actual"] == (0x00,)


# ===========================================================================
# I4 — verify-on-save surface (HLR-004) + format-aware filename (LLR-002.3)
# ===========================================================================


def _make_hex_image(tmp_path: Path, name: str = "img.hex") -> Path:
    """Emit a 16-byte synthetic Intel HEX image at 0x100 (public data only)."""
    mem_map = {0x100 + offset: 0x00 for offset in range(16)}
    text = emit_intel_hex_from_mem_map(mem_map, [(0x100, 0x110)])
    path = tmp_path / name
    path.write_text(text, encoding="ascii")
    return path


def _load_hex_image(app: S19TuiApp, hex_path: Path) -> None:
    """Install a HEX ``LoadedFile`` snapshot on the app (test shortcut)."""
    hex_file = IntelHexFile(str(hex_path))
    app.current_file = build_loaded_hex(
        hex_path, hex_file, a2l_path=None, a2l_data=None
    )


async def _apply_one_entry(app: S19TuiApp, pilot, panel: PatchEditorPanel) -> None:
    """Add one entry and apply it so the save-back prompt appears."""
    _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
    panel.request_action("add_entry")
    await pilot.pause()
    panel.request_action("apply_doc")
    await settle_workers(pilot)


# TC-007 — format-aware save filename suggestion (LLR-002.3)
def test_save_back_suggestion_is_format_aware(tmp_path: Path) -> None:
    """The post-apply prompt suggests ``.hex`` for a HEX image, ``.s19`` for
    an S19 image.

    Intent: LLR-002.3 — the suggested default filename suffix tracks
    ``LoadedFile.file_type`` (previously hard-coded ``.s19``); a HEX-loaded
    image must offer a ``.hex`` suggestion so the format-faithful save-back
    of US-008 is the default the operator sees.
    """
    from textual.widgets import Input

    hex_path = _make_hex_image(tmp_path)

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_hex_image(app, hex_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            await _apply_one_entry(app, pilot, panel)
            return app.query_one("#patch_saveback_name_input", Input).value

    suggestion = asyncio.run(_drive())
    assert suggestion.endswith(".hex"), suggestion
    assert suggestion == "img-patched.hex", suggestion


# TC-011a — quiet "saved + verified" status on a faithful save (LLR-004.1)
def test_verify_quiet_pass_on_faithful_hex_save(tmp_path: Path) -> None:
    """A faithful HEX save-back surfaces one "saved + verified" status line
    and raises NO error notification.

    Intent: LLR-004.1 (HLR-004 hybrid) — a clean verify is quiet: a single
    concise status line, no modal/notice. The real emitter + real
    verify_written_image round-trip cleanly here, so the status comes from
    a genuine ``verified`` VerifyResult riding ``last_summary``.
    """
    from textual.widgets import Button

    hex_path = _make_hex_image(tmp_path)
    workarea = tmp_path / ".s19tool" / "workarea"

    async def _drive() -> tuple[list[str], int, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_hex_image(app, hex_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            await _apply_one_entry(app, pilot, panel)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            error_notices = [
                n
                for n in app._notifications
                if getattr(n, "severity", None) == "error"
            ]
            return (
                list(app.log_lines),
                len(error_notices),
                app._change_service.last_summary.verify_result,
            )

    log_lines, error_count, verify_result = asyncio.run(_drive())

    assert verify_result is not None
    assert verify_result.status == STATUS_VERIFIED
    assert any("Saved + verified" in line for line in log_lines), log_lines
    assert error_count == 0, "a clean verify must raise no error notice"
    hex_files = sorted(p.name for p in workarea.rglob("*.hex"))
    assert hex_files == ["img-patched.hex"], hex_files


# TC-011b — loud mismatch notice on an injected verify mismatch (LLR-004.2)
def test_verify_loud_mismatch_notice(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A verify mismatch surfaces a prominent error notice naming the file
    and the per-kind run/byte summary, while the written file stays on disk.

    Intent: LLR-004.2 (HLR-004 hybrid) — on a mismatch the surface is loud:
    an error-severity notification that names the written file and carries
    a non-zero run/byte count built from ``DiffStats``. The save is NOT
    aborted (collect-don't-abort): the file written by the real save engine
    remains on disk. The mismatch is injected by substituting
    ``verify_written_image`` so the surfacing logic is exercised against a
    known ``mismatch`` VerifyResult (the file itself is faithfully written).
    """
    from textual.widgets import Button

    hex_path = _make_hex_image(tmp_path)
    workarea = tmp_path / ".s19tool" / "workarea"

    def _mismatch_verify(written_path, intended_mem_map, file_type):
        # One changed run of length 1 — the canonical one-byte-mutation fault.
        runs = [DiffRun(start=0x100, end=0x101, kind="changed")]
        stats = DiffStats(
            run_counts={"changed": 1, "only_a": 0, "only_b": 0},
            byte_counts={"changed": 1, "only_a": 0, "only_b": 0},
        )
        return VerifyResult(
            status=STATUS_MISMATCH,
            runs=runs,
            stats=stats,
            written_path=written_path,
        )

    monkeypatch.setattr(
        change_service_module, "verify_written_image", _mismatch_verify
    )

    async def _drive() -> tuple[list[str], list[str], list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_hex_image(app, hex_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            await _apply_one_entry(app, pilot, panel)
            app.query_one("#patch_saveback_confirm_button", Button).press()
            await pilot.pause()
            error_notices = [
                str(n.message)
                for n in app._notifications
                if getattr(n, "severity", None) == "error"
            ]
            written = sorted(p.name for p in workarea.rglob("*.hex"))
            return list(app.log_lines), error_notices, written

    log_lines, error_notices, written = asyncio.run(_drive())
    assert any("Verify MISMATCH" in line for line in log_lines), log_lines
    assert len(error_notices) == 1, error_notices
    notice = error_notices[0]
    assert "img-patched.hex" in notice, notice
    assert "changed 1 run / 1 byte" in notice, notice
    # collect-don't-abort: the file the real engine wrote is still on disk.
    assert written == ["img-patched.hex"], written


# ===========================================================================
# AT-015.1 / AT-015.3 — width selector → on-disk record width + S0 policy
# (US-015 / LLR-015.3, C3 black-box pilot). These observe the user-facing
# outcome through the SHIPPED save-back surface: the selector widget is set,
# the confirm button is pressed, then the WRITTEN .s19 file is read off disk
# and verified through the frozen ``S19File`` reader — never a service call.
# ===========================================================================


def _make_wide_s19_image(tmp_path: Path, name: str = "wide.s19") -> Path:
    """Emit a 40-byte contiguous S19 image — wide enough that a 32-byte
    record packs >16 data bytes (and a 16-byte record cannot)."""
    mem_map = {0x80001000 + offset: 0x00 for offset in range(40)}
    text = emit_s19_from_mem_map(mem_map, [(0x80001000, 0x80001000 + 40)])
    path = tmp_path / name
    path.write_text(text, encoding="ascii")
    return path


def _data_record_map(s19: S19File) -> dict[int, int]:
    """Memory map from S1/S2/S3 data records ONLY — the firmware-payload
    oracle that excludes the inert S0 header (§6.5 Amendment B)."""
    mem_map: dict[int, int] = {}
    for record in s19.records:
        if record.type in ("S1", "S2", "S3"):
            for offset, byte in enumerate(record.data):
                mem_map[record.address + offset] = byte
    return mem_map


def _drive_saveback_width(
    tmp_path: Path,
    image_path: Path,
    target_width: int,
    *,
    exercise_toggle: bool = False,
) -> tuple[Path, dict[int, int]]:
    """Drive the real Patch Editor save-back surface to ``target_width`` and
    return ``(written_path, intended_data_map)``.

    Adds one bytes entry inside the loaded image's range, applies it, cycles
    the width selector to ``target_width``, then presses the real confirm
    button. The intended DATA-record map is the post-apply ``mem_map`` the
    written file is checked against.

    When ``exercise_toggle`` is set, the selector is first cycled the whole
    way OFF its current value and back to ``target_width`` before confirming,
    asserting the displayed value actually changed mid-cycle (F1). This makes
    the test exercise the button's press path rather than relying on the
    default-32 value, so a wired-but-dead selector button would fail it.
    """
    from textual.widgets import Button

    async def _drive() -> tuple[Path, dict[int, int]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # Patch a run inside the wide range (INSIDE → applied → prompt).
            _set_entry_inputs(
                app, address="0x80001008", bytes_text="DE AD BE EF"
            )
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("apply_doc")
            await settle_workers(pilot)
            saveback_row = app.query_one("#patch_saveback_row")
            await settled(
                pilot,
                lambda: shown_widget(saveback_row),
                "AT-015: the apply showed the save-back prompt",
            )

            # Cycle the SHIPPED width selector to the target (default is 32).
            width_button = app.query_one(
                "#patch_saveback_width_button", Button
            )

            if exercise_toggle:
                # F1 — drive the button OFF its current value and back, so the
                # press path is exercised even when target == the default. A
                # dead button (no state change on press) would fail the
                # mid-cycle assertion below.
                start_width = panel._saveback_width
                width_button.press()
                await pilot.pause()
                assert panel._saveback_width != start_width, (
                    "pressing the width selector must change the displayed "
                    f"value, stayed at {start_width}"
                )

            while panel._saveback_width != target_width:
                width_button.press()
                await pilot.pause()

            app.query_one("#patch_saveback_confirm_button", Button).press()
            await settled(
                pilot,
                lambda: saveback_row.has_class("hidden"),
                "AT-015: the confirm dispatched the save-back decision",
            )

            written = app._change_service.last_summary.saved_path
            # The intended firmware map after the apply (the engine mutated
            # loaded.mem_map in place; copy it before the app tears down).
            intended = dict(app.current_file.mem_map)
            return written, intended

    return asyncio.run(_drive())


def test_saveback_width_32_packs_wide_records_and_populates_s0(
    tmp_path: Path,
) -> None:
    """AT-015.1 — selecting 32 bytes/line on the real save-back surface
    writes a .s19 whose S3 data records pack >16 (and ≤32) data bytes, whose
    S0 header is populated, and whose firmware DATA-record map re-parses
    byte-equal to the patched image.

    Intent (C3, two-layer): observe the user-facing US-015 outcome THROUGH the
    shipped Patch Editor save-back widget — cycle the selector OFF 32 and back
    (F1: exercise the button's press path, not the bare default), press the
    real Write-file button, then read the written file off disk and verify it
    with the frozen ``S19File`` reader. A service-level call would not prove
    the operator's selector choice reaches the bytes on disk.
    """
    image_path = _make_wide_s19_image(tmp_path)
    written, intended = _drive_saveback_width(
        tmp_path, image_path, 32, exercise_toggle=True
    )

    assert written is not None, "the 32-byte confirm must write a file"
    assert written.suffix == ".s19"

    reparsed = S19File(str(written))
    assert reparsed.get_errors() == []

    data_records = [r for r in reparsed.records if r.type == "S3"]
    assert data_records, "a >0xFFFFFF image emits S3 data records"
    # (a) at least one record packs >16 and ≤32 data bytes — only 32-byte
    #     mode can do this; 16-byte mode caps every record at 16.
    assert any(16 < len(r.data) <= 32 for r in data_records), (
        f"32-byte mode must pack a wide record, got widths "
        f"{[len(r.data) for r in data_records]}"
    )
    assert all(len(r.data) <= 32 for r in data_records)

    # (b) the S0 header is populated (non-empty data).
    s0 = next(r for r in reparsed.records if r.type == "S0")
    assert len(s0.data) > 0, "32-byte mode must populate the S0 header"

    # (c) the DATA-record map re-parses byte-equal to the patched map.
    assert _data_record_map(reparsed) == intended


def test_saveback_width_16_caps_records_and_empties_s0(tmp_path: Path) -> None:
    """AT-015.3 (reinforcement) — selecting 16 bytes/line on the real
    save-back surface writes a .s19 whose data records each carry ≤16 data
    bytes and whose S0 header is empty (legacy back-compat), still re-parsing
    byte-equal to the patched map.

    Intent: the 16-byte branch of the same shipped selector — confirms the
    operator's choice flips both the record width AND the S0 policy
    (``s0_header=None``) end-to-end, observed off disk.
    """
    image_path = _make_wide_s19_image(tmp_path)
    written, intended = _drive_saveback_width(tmp_path, image_path, 16)

    assert written is not None, "the 16-byte confirm must write a file"
    reparsed = S19File(str(written))
    assert reparsed.get_errors() == []

    data_records = [r for r in reparsed.records if r.type == "S3"]
    assert data_records
    assert all(len(r.data) <= 16 for r in data_records), (
        f"16-byte mode must cap every record at 16, got widths "
        f"{[len(r.data) for r in data_records]}"
    )

    s0 = next(r for r in reparsed.records if r.type == "S0")
    assert len(s0.data) == 0, "16-byte mode must write the legacy empty S0"

    assert _data_record_map(reparsed) == intended


# AT-015.1 PRESERVE-leg (F2) — a content-bearing source S0 must be carried
# through to disk verbatim in 32-byte mode, NOT replaced by the synthesized
# filename header. This is the genuine preserve branch of the save-back S0
# policy (``loaded.source_s0_header or _synth_s0_header_from_filename(...)``),
# observed black-box through the shipped surface rather than at the load seam.

_SOURCE_S0_BYTES = b"SRCHDR_PRESERVE_ME"


def _make_wide_s19_image_with_s0(
    tmp_path: Path, name: str = "wide_s0.s19"
) -> Path:
    """Emit a 40-byte contiguous S19 image carrying a populated source S0
    header (``_SOURCE_S0_BYTES``) — wide enough that a 32-byte record packs
    >16 data bytes, and with a content-bearing S0 the load seam will capture
    into ``LoadedFile.source_s0_header``."""
    mem_map = {0x80001000 + offset: 0x00 for offset in range(40)}
    text = emit_s19_from_mem_map(
        mem_map,
        [(0x80001000, 0x80001000 + 40)],
        bytes_per_line=32,
        s0_header=_SOURCE_S0_BYTES,
    )
    path = tmp_path / name
    path.write_text(text, encoding="ascii")
    return path


def test_saveback_width_32_preserves_source_s0_header(tmp_path: Path) -> None:
    """AT-015.1 (preserve leg, F2) — when the loaded image carries a
    content-bearing S0, saving in 32-byte mode through the shipped selector
    writes that SOURCE S0 verbatim, NOT a header synthesized from the
    destination filename.

    Intent: exercise the genuine preserve branch of the save-back S0 policy
    end-to-end. The synthesize branch is covered by AT-015.1's wide image
    (no source S0). Here the load seam captures ``source_s0_header`` and the
    handler must prefer it over ``_synth_s0_header_from_filename`` — observed
    black-box by reading the written S0 off disk. A regression that always
    synthesized would write the filename bytes and fail this assertion.
    """
    image_path = _make_wide_s19_image_with_s0(tmp_path)

    # Sanity: the load seam actually captured the source S0 (guards against a
    # vacuous pass where source_s0_header is None and the synth path is taken).
    captured = S19File(str(image_path))
    captured_loaded = build_loaded_s19(image_path, captured, None, None)
    assert captured_loaded.source_s0_header == _SOURCE_S0_BYTES

    written, intended = _drive_saveback_width(tmp_path, image_path, 32)

    assert written is not None, "the 32-byte confirm must write a file"
    reparsed = S19File(str(written))
    assert reparsed.get_errors() == []

    s0 = next(r for r in reparsed.records if r.type == "S0")
    # The written S0 is the SOURCE header, byte-for-byte — not the filename.
    assert bytes(s0.data) == _SOURCE_S0_BYTES, (
        f"32-byte save must preserve the source S0, got {bytes(s0.data)!r}"
    )
    # And it is NOT the synthesized-from-filename header (distinct content).
    assert bytes(s0.data) != written.name.encode("ascii", "ignore")

    # The firmware data-record map still round-trips byte-equal.
    assert _data_record_map(reparsed) == intended


# ===========================================================================
# AT-031 — dedicated patches folder (HLR-031 / US-027)
# ===========================================================================


def test_at031a_save_doc_lands_in_patches_folder(tmp_path: Path) -> None:
    """AT-031a (golden gate) — a change-document save lands under patches/.

    Intent: HLR-031 — the Patch Editor's change-document save (``save_doc``,
    NOT the save-back image prompt) must write the ``*.json`` into the
    dedicated ``…/.s19tool/workarea/patches/`` folder, created on demand. This
    drives the save through the shipped ``request_action("save_doc")`` surface
    with an in-memory doc holding one entry and asserts the on-disk file:
    (a) no ``*.json`` exists under patches/ before the save, (b) a ``*.json``
    exists there afterwards, and (c) it parses as an ``s19app-changeset`` v2
    envelope. (The folder itself may pre-exist — ``ensure_workarea`` scaffolds
    it at app startup per LLR-031.1 — so the pre-save witness is the absence of
    a saved file, not the absence of the folder.) Counterfactual: leaving the
    placement at the workarea root drops zero files under patches/ → this goes
    RED.
    """
    patches = tmp_path / ".s19tool" / "workarea" / "patches"

    async def _drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
            panel.request_action("add_entry")
            await pilot.pause()

            assert not (patches.exists() and list(patches.glob("*.json"))), (
                "no change file may exist under patches/ before the save"
            )

            panel.request_action("save_doc")
            await pilot.pause()

    asyncio.run(_drive())

    assert patches.is_dir(), "save_doc must create the patches folder"
    saved = list(patches.glob("*.json"))
    assert len(saved) == 1, f"expected one saved change file, found {saved}"

    written = json.loads(saved[0].read_bytes())
    assert written["format"] == "s19app-changeset"
    assert written["version"] == "2.0"
    assert isinstance(written["entries"], list) and written["entries"]


def test_at031b_two_saves_are_distinct_no_clobber(tmp_path: Path) -> None:
    """AT-031b (idempotent boundary) — re-pinned at batch-100 Inc 1 (G-005 /
    LLR-163.3).

    Two saves of an UNCHANGED document reuse the one on-disk file
    (byte-identical content dedup) — a repeated save leaves exactly one file.
    A save after an ADDED entry holds different bytes and must keep both
    files under distinct ``_<N>``-suffixed names — never one clobbered file
    and never an error. Counterfactual: dropping the dedup/excl guard makes
    the differing save clobber or raise → this goes RED.
    """
    patches = tmp_path / ".s19tool" / "workarea" / "patches"

    async def _drive() -> None:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()

            unchanged = list(patches.glob("*.json"))
            assert len(unchanged) == 1, (
                f"two saves of an unchanged document reuse one file, found {unchanged}"
            )

            _set_entry_inputs(app, address="0x200", bytes_text="CC DD")
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()

    asyncio.run(_drive())

    saved = list(patches.glob("*.json"))
    assert len(saved) == 2, f"the added entry must add one file, found {saved}"
    names = {p.name for p in saved}
    assert len(names) == 2, f"the two saved files must differ, got {names}"


# ===========================================================================
# Increment 2 — HLR-030 / US-026 — change-file dropdown
# ===========================================================================


def _select_option_values(select: object) -> list[str]:
    """Return a ``Select``'s real option values, excluding the blank sentinel.

    Textual prepends a ``('', Select.NULL)`` blank entry to the option list
    when ``allow_blank=True``; the dropdown's *change-file* options are the rest
    (each value equals the filename). This reads them through the public
    ``_options`` list, filtering the blank so the assertions see only the
    change files.
    """
    from textual.widgets import Select

    return [
        value
        for _label, value in select._options
        if value is not Select.NULL and value is not Select.BLANK
    ]


def _name_holding_address(patches: Path, address: int) -> str:
    """Return the patches/ change-file whose sole entry declares ``address``.

    The AT selects the SECOND file BY KNOWN FILENAME (not positional ``[1]``,
    since glob order is FS-dependent — F-Q2): we read each on-disk file to
    learn which name carries the distinguishing entry, then drive the dropdown
    with that name.
    """
    for path in sorted(patches.glob("*.json")):
        doc = json.loads(path.read_bytes())
        addresses = {int(entry["address"], 16) for entry in doc["entries"]}
        if addresses == {address}:
            return path.name
    raise AssertionError(f"no patches/ file holds only address {address:#x}")


def test_at030a_dropdown_lists_and_loads_selected_change_file(
    tmp_path: Path,
) -> None:
    """AT-030a (C-12 GATE) — two saved files listed; selecting #2 loads it.

    Intent: HLR-030 end-to-end through the shipped surfaces. Produce TWO
    distinct change files via the REAL change-document save
    (``request_action("save_doc")`` — Inc1's path into ``patches/``, NOT the
    save-back image writer), each with a DISTINCT distinguishing entry (file #1
    holds only 0x100, file #2 holds only 0x200). Re-open the patch editor,
    assert ``#patch_doc_file_select`` lists BOTH names, exactly and sorted,
    then select the SECOND BY KNOWN FILENAME (read from disk — not positional
    index) and assert the editor's active change document is that file —
    source exactly ``workarea/patches/<name>`` (batch-101 Inc 6 E5 C-4, case
    R-PATCH-DOC-DROPDOWN-001.3/2) — and holds file #2's distinguishing entry
    (0x200), not file #1's (0x100), not a dummy. Sub-assertion (F-Q4/R2): a
    save performed WHILE the patch screen is open appears in the dropdown
    without re-activation.

    Counterfactual (QC-2): if the app never populates the Select from the scan
    (``set_change_files`` call dropped), the second file never lists / never
    loads → this goes RED.
    """
    from textual.widgets import Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"

    async def _drive() -> tuple[list[str], int, Optional[Path]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # File #1 — a single entry at 0x100.
            _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()

            # R2 (a save while open self-refreshes the dropdown) has its own
            # dedicated test; here we focus on the two-file list + load.

            # File #2 — swap the in-memory doc to a single entry at 0x200 so
            # the two on-disk files carry DISTINCT distinguishing entries.
            _set_entry_inputs(app, address="0x100")
            panel.request_action("remove_entry")
            await pilot.pause()
            _set_entry_inputs(app, address="0x200", bytes_text="CC DD")
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()

            # Re-open the editor and read the fresh option set.
            app.action_show_screen("patch")
            await pilot.pause()
            select = app.query_one("#patch_doc_file_select", Select)
            options = _select_option_values(select)

            # Select file #2 BY KNOWN FILENAME (the name holding only 0x200).
            second_name = _name_holding_address(patches, 0x200)
            select.value = second_name

            def _source() -> Optional[Path]:
                return app._change_service.document.source_path

            await settled(
                pilot,
                lambda: _source() is not None and Path(_source()).name == second_name,
                f"the pick of {second_name} as the document",
            )
            active_addresses = [
                entry.address
                for entry in app._change_service.document.entries
            ]
            return (
                options,
                active_addresses[0] if active_addresses else -1,
                _source(),
            )

    options, loaded_address, source = asyncio.run(_drive())
    # Sanity: both saves landed as distinct on-disk files.
    saved = sorted(p.name for p in patches.glob("*.json"))
    assert len(saved) == 2, f"expected two saved change files, found {saved}"

    # The dropdown lists BOTH files, exactly and sorted deterministically.
    assert options == saved, (
        f"dropdown options {options} must be exactly the saved files {saved}"
    )

    # The pick's document is the common folder's file, spelled from the work
    # area (R-PATCH-DOC-DROPDOWN-001.3/2).
    assert source == patches / _name_holding_address(patches, 0x200), source

    # Selecting file #2 by known filename loads ITS distinguishing entry.
    assert loaded_address == 0x200, (
        f"selecting file #2 must load its 0x200 entry, got {loaded_address:#x}"
    )


def test_at030a_r2_save_while_open_appears_without_reactivation(
    tmp_path: Path,
) -> None:
    """AT-030a sub-assertion (F-Q4 / R2) — a save while open self-refreshes.

    Intent: a change-document save performed WHILE the patch editor is already
    open must appear in ``#patch_doc_file_select`` without re-activating the
    screen (the C-12 chain relies on the after-save re-scan, LLR-030.3).
    Counterfactual: drop the ``_prefill_patch_change_files`` call in the
    ``save_doc`` arm ⇒ the option set stays empty until re-activation → RED.

    # AT-030a-R2
    """
    from textual.widgets import Select

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            select = app.query_one("#patch_doc_file_select", Select)
            assert _select_option_values(select) == [], (
                "no options before any save"
            )

            _set_entry_inputs(app, address="0x100", bytes_text="AA BB")
            panel.request_action("add_entry")
            await pilot.pause()
            panel.request_action("save_doc")
            await pilot.pause()

            # NO action_show_screen("patch") here — the dropdown must self-fill.
            return _select_option_values(select)

    options = asyncio.run(_drive())
    assert len(options) == 1, (
        f"a save while open must appear without re-activation, got {options}"
    )


def test_at030b_empty_patches_folder_renders_placeholder_no_crash(
    tmp_path: Path,
) -> None:
    """AT-030b (boundary) — an empty patches folder yields a blank dropdown.

    Intent: HLR-030 empty case — with no change file present, the dropdown
    renders an empty/placeholder state (``Select(allow_blank=True)``, W1), the
    app stays responsive, and nothing raises. Counterfactual: indexing ``[0]``
    on the empty scan would throw on open → RED.
    """
    from textual.widgets import Select

    async def _drive() -> tuple[list[str], object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            select = app.query_one("#patch_doc_file_select", Select)
            # App still responsive: a follow-up screen switch works.
            app.action_show_screen("workspace")
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            return _select_option_values(select), select.value

    options, value = asyncio.run(_drive())
    assert options == [], f"empty folder must yield no options, got {options}"
    assert value in (Select.BLANK, Select.NULL), (
        "empty dropdown must sit on a blank sentinel, not a concrete file"
    )


def test_at030c_directly_dropped_file_is_listed_and_loadable(
    tmp_path: Path,
) -> None:
    """AT-030c (GUARD, not the gate) — a hand-dropped file lists + loads.

    Intent: pins the SCAN contract independently of the save handler. A valid
    v2 change file dropped DIRECTLY into ``patches/`` (bypassing ``save_doc``)
    must be listed in the dropdown and loadable. This stays green even under a
    reverted save handler, so it is structurally a guard, NOT the C-12 gate.

    Inc 15 (R-TST.159, R-TST.154, R-TST.155, R-TST.163): the entry read
    waits through the shared wait for the pick to load ``dropped.json``.
    """
    from textual.widgets import Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"
    patches.mkdir(parents=True, exist_ok=True)
    _write_v2_document(
        patches / "dropped.json",
        [{"type": "bytes", "address": "0x300", "bytes": "EE FF"}],
    )

    async def _drive() -> tuple[list[str], int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            select = app.query_one("#patch_doc_file_select", Select)
            options = _select_option_values(select)

            select.value = "dropped.json"
            await settled(
                pilot,
                lambda: (
                    app._change_service.document.source_path is not None
                    and app._change_service.document.source_path.name
                    == "dropped.json"
                ),
                "AT-030c: the load of dropped.json reached the change document",
            )
            active = [
                entry.address
                for entry in app._change_service.document.entries
            ]
            return options, active[0] if active else -1

    options, loaded_address = asyncio.run(_drive())
    assert options == ["dropped.json"], (
        f"a directly-dropped change file must be listed, got {options}"
    )
    assert loaded_address == 0x300, (
        f"selecting the dropped file must load its 0x300 entry, "
        f"got {loaded_address:#x}"
    )


def test_repopulate_blank_reset_posts_no_spurious_load(tmp_path: Path) -> None:
    """Regression — a repopulate's blank reset is NOT a load request.

    Intent: ``Select.set_options`` resets the selection to ``Select.NULL``
    (the ``NoSelection`` sentinel) and emits ``Changed(NULL)``. The panel's
    ``on_select_changed`` must swallow that sentinel. The regressed guard
    compared against ``Select.BLANK`` — which in textual 8.x resolves to the
    inherited ``Widget.BLANK`` bool, never a ``NoSelection`` — so every
    repopulate while a file was selected (patch-screen re-activation, or the
    after-save re-scan) leaked ``ChangeFileSelected("Select.NULL")`` and the
    app issued a spurious ``ChangeService.load`` on ``patches/Select.NULL``
    plus a load-error status.

    Counterfactual (QC-2): restore the ``Select.BLANK`` comparison and the
    re-activation below records a load call ending in ``Select.NULL`` → RED.
    """
    from textual.widgets import Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"
    patches.mkdir(parents=True, exist_ok=True)
    _write_v2_document(
        patches / "dropped.json",
        [{"type": "bytes", "address": "0x300", "bytes": "EE FF"}],
    )

    async def _drive() -> tuple[list[str], object]:
        app = S19TuiApp(base_dir=tmp_path)

        # Spy on the ONLY load seam the dropdown handler uses — every call
        # (legit pick and any spurious blank-reset leak) lands here.
        load_paths: list[str] = []
        real_load = app._change_service.load

        def _spy_load(path: str, base_dir: Path, **kwargs: object) -> object:
            load_paths.append(str(path))
            return real_load(path, base_dir, **kwargs)

        app._change_service.load = _spy_load  # type: ignore[method-assign]

        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            select = app.query_one("#patch_doc_file_select", Select)

            # Legit pick — exactly one load expected from this.
            select.value = "dropped.json"
            await pilot.pause()

            # Re-activate the patch screen: _prefill_patch_change_files
            # repopulates the Select, set_options resets the selection to
            # Select.NULL, and Changed(NULL) is emitted.
            app.action_show_screen("patch")
            await pilot.pause()
            return load_paths, select.value

    load_paths, final_value = asyncio.run(_drive())
    spurious = [p for p in load_paths if "Select.NULL" in p]
    assert spurious == [], (
        f"the blank reset must not be forwarded as a load request, "
        f"got spurious load(s) {spurious}"
    )
    assert len(load_paths) == 1 and load_paths[0].endswith("dropped.json"), (
        f"exactly the operator's pick must load, got {load_paths}"
    )
    assert final_value is Select.NULL, (
        "after the repopulate the dropdown must sit on the blank sentinel"
    )


def test_f1_symlink_entry_is_skipped_by_scan(tmp_path: Path) -> None:
    """Security TC (F1) — a symlinked patches/ entry is skipped by the scan.

    Intent: the read-path containment fold (R-PATCH-DOC-DROPDOWN-001.1 / F-S1). The typed-path
    load resolves through ``resolve_input_path`` which has only a size cap (no
    containment/symlink guard); the dropdown closes that asymmetry by SKIPPING
    symlink entries at scan time and re-asserting ``is_relative_to`` before
    load. A symlinked ``patches/`` entry (pointing outside the folder) must not
    appear in the dropdown. Portable fallback: when symlink creation is
    unavailable on the host, assert the ``is_relative_to`` guard rejects a
    crafted ``..``-containing name through the load handler instead.
    """
    from textual.widgets import Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"
    patches.mkdir(parents=True, exist_ok=True)

    # An out-of-folder v2 file the symlink would point at.
    outside = tmp_path / "outside.json"
    _write_v2_document(
        outside, [{"type": "bytes", "address": "0x400", "bytes": "11"}]
    )

    symlink_made = False
    link = patches / "evil.json"
    try:
        link.symlink_to(outside)
        symlink_made = True
    except (OSError, NotImplementedError):
        symlink_made = False

    async def _drive() -> tuple[list[str], int, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            select = app.query_one("#patch_doc_file_select", Select)
            options = _select_option_values(select)

            # Portable branch: exercise the load-path is_relative_to guard with
            # a crafted escaping name (works with or without symlink support).
            app.on_patch_editor_panel_change_file_selected(
                PatchEditorPanel.ChangeFileSelected("../outside.json")
            )
            await pilot.pause()
            escaped_loaded = [
                entry.address
                for entry in app._change_service.document.entries
            ]
            return options, escaped_loaded[0] if escaped_loaded else -1, True

    options, escaped_address, _ok = asyncio.run(_drive())

    # The escaping ``..`` name must NOT have loaded the outside file's 0x400.
    assert escaped_address != 0x400, (
        "the is_relative_to guard must reject a ..-escaping change-file name"
    )
    if symlink_made:
        assert "evil.json" not in options, (
            "a symlinked patches/ entry must be skipped by the scan"
        )


def test_tc030_scan_returns_sorted_json_set_ignoring_non_change_files(
    tmp_path: Path,
) -> None:
    """TC-030 (white-box) — file discovery + dropdown population.

    Intent: the scan helper returns exactly the ``*.json`` set, sorted, and
    ignores non-change files; population maps one option per file, and an empty
    folder yields a placeholder (no options).
    """
    from textual.widgets import Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"

    async def _drive() -> tuple[list[str], list[str], list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()

            # Empty folder → empty scan → placeholder dropdown.
            select = app.query_one("#patch_doc_file_select", Select)
            empty_options = _select_option_values(select)

            # Drop two change files + one non-change file.
            _write_v2_document(
                patches / "beta.json",
                [{"type": "bytes", "address": "0x10", "bytes": "01"}],
            )
            _write_v2_document(
                patches / "alpha.json",
                [{"type": "bytes", "address": "0x20", "bytes": "02"}],
            )
            (patches / "notes.txt").write_text("ignore me", encoding="utf-8")

            scanned = app._scan_patch_change_files()
            app._prefill_patch_change_files()
            await pilot.pause()
            populated = _select_option_values(select)
            return empty_options, scanned, populated

    empty_options, scanned, populated = asyncio.run(_drive())
    assert empty_options == [], "empty folder must yield no options"
    assert scanned == ["alpha.json", "beta.json"], (
        f"scan must return the sorted .json set only, got {scanned}"
    )
    assert populated == ["alpha.json", "beta.json"], (
        f"one option per change file, sorted, got {populated}"
    )


# ===========================================================================
# AT-032 — Checks-button clarity (HLR-032 / US-029)
# ===========================================================================

# The key token span the Checks affordance must state — the WHAT (the loaded
# change document's checks) + the WHICH artifact (the loaded image). Asserted
# as a substring (W3), never the whole punctuated string nor "a Label exists".
_CHECKS_HELP_TOKEN = (
    "runs the loaded change document's checks against the loaded image"
)


def test_at032a_checks_help_states_what_and_which_artifact(
    tmp_path: Path,
) -> None:
    """AT-032a (gate) — the Checks affordance states what it checks + on what.

    Intent: HLR-032 / US-029 — with the Patch Editor open, the operator sees a
    clarity element on the Checks affordance whose rendered text contains the
    key token span naming WHAT is checked (the loaded change document's checks)
    and WHICH artifact it acts on (the loaded image) — not a bare "Run checks".
    Observed through the shipped surface via ``str(widget.render())``, matching
    how the other label-text tests in this file read rendered content (W3:
    assert the substring/token span, not the whole string, not merely
    "a Label exists"). Counterfactual (QC-2): revert to the bare button with no
    description ⇒ the token span is absent → RED.
    """
    from textual.widgets import Label

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            return str(app.query_one("#patch_checks_help", Label).render())

    help_text = asyncio.run(_drive())
    assert _CHECKS_HELP_TOKEN in help_text, (
        f"the Checks help must state what + which artifact, got {help_text!r}"
    )


def test_at032b_clarity_added_action_wiring_unchanged(tmp_path: Path) -> None:
    """AT-032b (regression) — clarity added; the run_checks wiring unchanged.

    Intent: HLR-032 — the clarity fix is label/description ONLY, behavior
    unchanged. Assert two things through the composed tree: (a) the Checks
    affordance is no longer JUST a bare unqualified "Run checks" — the enriched
    ``#patch_checks_help`` element is present with the token span; AND (b) the
    action wiring is intact — ``#patch_checks_run_button`` still exists with its
    ``run_checks`` action, and driving that action still routes (the check-run
    status line appears). This pins "clarity added, behavior unchanged".

    Note: the action wiring lives in a local dict inside the panel's
    ``on_button_pressed`` handler (not a queryable method), so (b) is pinned by
    the observable effect (pressing the button posts the "Checks:" status line)
    per the spec's "drive run_checks and confirm it still routes" option, plus
    the button label staying short. Counterfactual: leaving the bare button with
    no help makes (a) fail; renaming the id makes the button query / the routed
    action fail.
    """
    from textual.widgets import Button, Label

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # (a) the enriched clarity element is present, with the token span.
            help_labels = list(app.query("#patch_checks_help").results(Label))
            outcomes["help_present"] = len(help_labels) == 1
            outcomes["help_text"] = str(
                app.query_one("#patch_checks_help", Label).render()
            )

            # (b) the Checks button id is unchanged and still a SHORT label
            # (not made verbose); pressing it routes the run_checks action.
            checks_button = app.query_one("#patch_checks_run_button", Button)
            outcomes["button_present"] = True
            outcomes["button_label"] = str(checks_button.label)

            # Driving the action still routes (behavior unchanged): a
            # kind=change doc with no image posts the "Checks:" status line.
            _set_entry_inputs(app, address="0x100", bytes_text="AA")
            panel.request_action("add_entry")
            await pilot.pause()
            checks_button.press()
            await pilot.pause()
            outcomes["checks_line"] = any(
                line.startswith("Checks:") for line in app.log_lines
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["button_present"] is True, "the Checks button must still exist"
    assert outcomes["help_present"] is True, (
        "the enriched Checks clarity element must be present (not bare)"
    )
    assert _CHECKS_HELP_TOKEN in outcomes["help_text"], (
        f"the Checks affordance must be qualified, got {outcomes['help_text']!r}"
    )
    # The button stays a SHORT label (clarity went into its own row, not a
    # verbose button that risks the 5-button controls row overflowing at 80).
    assert outcomes["button_label"] == "Run checks", (
        f"the Checks button label must stay short, got "
        f"{outcomes['button_label']!r}"
    )
    assert outcomes["checks_line"] is True, (
        "pressing the Checks button must still route run_checks (behavior "
        "unchanged)"
    )


# ---------------------------------------------------------------------------
# batch-31 (P1 quick strike) — Inc-1 geometry, AC-4 (B-05).
# ---------------------------------------------------------------------------


def test_ac4_patch_paste_textarea_min_height(tmp_path: Path) -> None:
    """AC-4 / B-05: the paste-change-set TextArea renders >= 6 lines tall.

    Intent: the operator reported the JSON paste box showed only 1-2 lines
    because `#patch_paste_text` had no CSS height rule and collapsed inside
    its grid cell. The fix pins it to 8 lines; this AT gates the observable
    minimum (>= 6) so a future style tweak cannot silently collapse it again.
    Reconciled for R-PUX2-001 / R-PUX2-005: the Paste Import drawer starts
    collapsed on `#patch_tab_json`, so the test opens it via
    `#patch_paste_toggle_button` before measuring `#patch_paste_text`.
    """
    from textual.widgets import Button, TextArea

    async def _drive() -> tuple[bool, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            # batch-97 Inc-4 (named supersession, HLR-144): the paste buffer
            # lives on the inspector's JSON tab.
            await show_tab(pilot, "patch_tab_json")
            body = app.query_one("#patch_win_json_body")
            collapsed_initially = body.has_class("hidden")
            # R-PUX2-005: open the Paste Import drawer via Import Paste toggle.
            app.query_one("#patch_paste_toggle_button", Button).press()
            paste = app.query_one("#patch_paste_text", TextArea)
            await wait_until(
                pilot,
                lambda: not body.has_class("hidden")
                and paste.outer_size.height > 0,
                "AC-4: expanded Paste Import drawer gave #patch_paste_text its layout",
                pause_first=True,
            )
            return collapsed_initially, paste.outer_size.height

    collapsed_initially, height = asyncio.run(_drive())
    assert collapsed_initially is True, (
        "R-PUX2-001: Paste Import drawer must start collapsed before toggle"
    )
    assert height >= 6, (
        f"#patch_paste_text must render >= 6 lines (fixed height 8); got {height}"
    )


# ---------------------------------------------------------------------------
# batch-33 Inc-3 — Layer-B Pilot ATs through the REAL Run-checks button:
# AT-050a (US-050 through the shipped surface), AT-051a (containment reasons
# in rows), AT-051b (loud doc-kind status + capped log prefix + ok=False),
# AT-051e (hostile kind, three markup surfaces, bisected-token case).
# ---------------------------------------------------------------------------


def test_at050a_pilot_mixed_results_via_real_button(tmp_path: Path) -> None:
    """AT-050a (Layer B, real button): a runnable check doc with a collision
    PAIR yields mixed rows — healthy entries checked, only the pair
    uncheckable with the entry-fault reason visible in its rows (RED-first:
    the pre-change gate rendered all four uncheckable).

    # AT-050a-pilot
    """
    from textual.widgets import Label, Static

    check_path = _write_v2_document(
        tmp_path / "coll.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "00 00"},  # pass
            {"type": "bytes", "address": "0x106", "bytes": "02"},  # fail
            {"type": "bytes", "address": "0x200", "bytes": "DE AD BE EF"},
            {"type": "bytes", "address": "0x202", "bytes": "01 02"},  # collide
        ],
        kind="check",
    )
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(check_path))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("run_checks")
            await pilot.pause()
            rows = list(
                app.query("#patch_checks_results > Static").results(Static)
            )
            outcomes["row_texts"] = [str(row.render()) for row in rows]
            outcomes["status_line"] = str(
                app.query_one("#patch_checks_status", Label).render()
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    texts = outcomes["row_texts"]
    assert len(texts) == 4
    assert "-> pass" in texts[0] and "(" not in texts[0].split("->")[1], (
        "pass rows carry no reason suffix (AT-051d display half)"
    )
    assert "-> fail" in texts[1]
    for tainted_text, addr in ((texts[2], 0x200), (texts[3], 0x202)):
        assert "-> uncheckable" in tainted_text
        assert f"entry at 0x{addr:X} carries" in tainted_text
        assert "CHG-COLLISION" in tainted_text
    assert outcomes["status_line"] == "Checks: 1 passed, 1 failed, 2 uncheckable"


def test_at051a_containment_reasons_visible_in_rows(tmp_path: Path) -> None:
    """AT-051a (Layer B): the PARTIAL and OUTSIDE rows name their specific
    containment reasons through the shipped surface (RED-first: rows ended
    at the bare token pre-change)."""
    from textual.widgets import Static

    check_path = _write_v2_document(
        tmp_path / "contain.json",
        [
            {"type": "bytes", "address": "0x10E", "bytes": "01 02 03 04"},
            {"type": "bytes", "address": "0x500", "bytes": "05 06"},
        ],
        kind="check",
    )
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(check_path))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("run_checks")
            await pilot.pause()
            return [
                str(row.render())
                for row in app.query(
                    "#patch_checks_results > Static"
                ).results(Static)
            ]

    texts = asyncio.run(_drive())
    assert "range partially outside the loaded image [partial]" in texts[0]
    assert "range outside the loaded image [outside]" in texts[1]


def test_at051b_doc_kind_loud_status_capped_log_and_not_ok(
    tmp_path: Path,
) -> None:
    """AT-051b (Layer B): running checks on a kind='change' document renders
    the FULL loud reason on #patch_checks_status (untruncated), only the
    'Checks: not run' prefix on the 50-char-capped log lines, and the
    service return (the m-3 observation point) reports ok=False."""
    from textual.widgets import Label

    change_path = _write_v2_document(
        tmp_path / "wrongkind.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "00 00"},
            {"type": "bytes", "address": "0x104", "bytes": "00"},
        ],
        kind="change",
    )
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(change_path))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("run_checks")
            await pilot.pause()
            outcomes["status_line"] = str(
                app.query_one("#patch_checks_status", Label).render()
            )
            outcomes["log_lines"] = list(app.log_lines)
            # m-3: ok is observable on the ChangeActionResult return.
            action = app._change_service.run_checks(
                app.current_file.mem_map, app.current_file.ranges
            )
            outcomes["ok"] = action.ok
        return outcomes

    outcomes = asyncio.run(_drive())
    status = outcomes["status_line"]
    assert "Checks: not run" in status
    assert "not a check-set" in status
    assert "needs kind 'check'" in status
    assert "'change'" in status
    assert "(0 passed, 0 failed, 2 uncheckable)" in status
    assert any("Checks: not run" in line for line in outcomes["log_lines"])
    # N2: the activity-log cap is width-aware (max(50, viewport width)); at this
    # test's 120-col viewport a line may run to 120 chars (was a fixed 50).
    assert all(len(line) <= 120 for line in outcomes["log_lines"])
    assert outcomes["ok"] is False


def test_at051e_hostile_kind_renders_literal_on_all_surfaces(
    tmp_path: Path,
) -> None:
    """AT-051e (C-17, Phase-2 P2): a Rich-markup kind token — sized so the
    50-char log cap BISECTS a markup token — renders literally on all three
    surfaces (rows / status / log labels), no MarkupError, app alive."""
    from textual.widgets import Label, Static

    # 'Checks: not run — this is a change-set (kind ' is ~46 chars; the
    # hostile token lands across the 50-char log boundary (bisected case).
    hostile_kind = "zz[red]boom[/red]"
    payload = {
        "format": "s19app-changeset",
        "version": "2.0",
        "kind": hostile_kind,
        "encoding": "utf-8",
        "value_mode": "text",
        "entries": [{"type": "bytes", "address": "0x100", "bytes": "00"}],
    }
    hostile_path = tmp_path / "hostile.json"
    hostile_path.write_text(json.dumps(payload), encoding="utf-8")
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(hostile_path))
            panel.request_action("load_doc")
            await pilot.pause()
            panel.request_action("run_checks")
            await pilot.pause()
            outcomes["status_line"] = str(
                app.query_one("#patch_checks_status", Label).render()
            )
            outcomes["log_lines"] = list(app.log_lines)
            outcomes["row_texts"] = [
                str(row.render())
                for row in app.query(
                    "#patch_checks_results > Static"
                ).results(Static)
            ]
            outcomes["log_renders"] = [
                str(app.query_one(f"#log_line_{i}", Label).render())
                for i in range(1, 5)
            ]
        return outcomes

    outcomes = asyncio.run(_drive())
    # Surface 2 (#patch_checks_status): hostile token VERBATIM, untruncated.
    assert "[red]boom[/red]" in outcomes["status_line"]
    # Surface 3 (log labels): capped lines rendered without MarkupError —
    # the render() calls above completing IS the no-crash verdict; the
    # blocked prefix is present.
    assert any("Checks: not run" in text for text in outcomes["log_renders"])
    # Surface 1 (rows): blocked rows carry only the short pointer — the
    # hostile text never reaches them by construction.
    assert all("run blocked [doc-kind]" in text for text in outcomes["row_texts"])
    assert all("[red]" not in text for text in outcomes["row_texts"])


# ---------------------------------------------------------------------------
# batch-33 Inc-4 — help affordance (AT-052a/b) + the hostile-encoding
# sibling through the load path's log funnel (TC-051.4).
# ---------------------------------------------------------------------------


def test_at052a_checks_help_states_semantics(tmp_path: Path) -> None:
    """AT-052a: the checks help names (i) the AT-032a what/which token
    (locked pin, unchanged), (ii) the kind requirement, (iii) the
    per-entry-reasons + healthy-entries-still-checked rule — three DISTINCT
    token spans on the shipped surface."""
    from textual.widgets import Label

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            return str(app.query_one("#patch_checks_help", Label).render())

    text = asyncio.run(_drive())
    assert _CHECKS_HELP_TOKEN in text  # (i) the locked AT-032a span
    assert "Needs kind 'check'" in text  # (ii)
    assert "Uncheckable rows name their reason" in text  # (iii)
    assert "healthy entries are still checked" in text


def test_at052b_checks_help_survives_screen_cycle(tmp_path: Path) -> None:
    """AT-052b (wiring regression): the extended help renders identically
    after cycling away from and back to the Patch Editor screen."""
    from textual.widgets import Label

    async def _drive() -> "tuple[str, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            first = str(app.query_one("#patch_checks_help", Label).render())
            app.action_show_screen("workspace")
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            second = str(app.query_one("#patch_checks_help", Label).render())
            return first, second

    first, second = asyncio.run(_drive())
    assert first == second
    assert "Needs kind 'check'" in second


def test_tc051_4_hostile_encoding_sibling_through_load_funnel(
    tmp_path: Path,
) -> None:
    """TC-051.4 (Phase-2 F3): a hostile Rich-markup token in the document
    ENCODING flows through the load path's per-issue log lines
    (_report_change_result -> set_status -> #log_line_*) and renders
    LITERALLY — the LLR-051.8 construction-time scrub closes the whole
    five-message class, not just the kind message."""
    from textual.widgets import Label

    hostile_doc = tmp_path / "hostile_enc.json"
    hostile_doc.write_text(
        json.dumps(
            {
                "format": "s19app-changeset",
                "version": "2.0",
                "kind": "check",
                "encoding": "bad[bold]codec[/bold]",
                "value_mode": "text",
                "entries": [],
            }
        ),
        encoding="utf-8",
    )
    image_path = _make_s19_image(tmp_path)

    async def _drive() -> "list[str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            _load_image(app, image_path)
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(hostile_doc))
            panel.request_action("load_doc")
            await pilot.pause()
            # Rendering the four log labels IS the no-MarkupError verdict.
            return [
                str(app.query_one(f"#log_line_{i}", Label).render())
                for i in range(1, 5)
            ]

    renders = asyncio.run(_drive())
    assert any("CHG-ENCODING-UNKNOWN" in text for text in renders), (
        f"the encoding fault must reach the log surface; got {renders}"
    )


# ===========================================================================
# AT-057 — patch-editor control regroup (HLR-057 / US-057, batch-35)
# ===========================================================================

# LLR-057.1 — every widget id in the change-file surface must survive the
# regroup. batch-35 listed 15 ids under `#patch_doc_controls` (the mixed
# Load/Refresh/Validate/Apply/Save row) and `#patch_pane_changefile`; the
# batch-94 pe_b rework (annotation 6 / HLR-008 + the three source-level
# fixes) RESTATED both anchors, so this is the post-rework census, asserted
# verbatim:
#   * the change-file row DOCKS in the PATCH SCRIPT window and splits in TWO
#     lines (finding B fixed): Select + path input + Load BESIDE the input on
#     line 1, Refresh + the section label on line 2 — Load/Refresh LEFT
#     `#patch_doc_controls`, which now holds exactly Validate / **Apply
#     loaded changes** / Save.
#   * `#patch_pane_changefile` RETIRED (the pre-batch grouping container is
#     gone); `patch_variant_select` / `patch_variant_info_button` retired
#     with the batch-94 variant group (HLR-006).
#   * the entry-input band (Address / String value / Bytes) + the
#     before/after card ride the JSON window BODY (below the paste editor).
#   * the history strip / Undo-Redo / execute-scope group + the paste
#     controls DOCK in the JSON window (siblings of its body).
# Each mapped id is also pinned to its DIRECT parent below (the "no id
# re-parented silently" intent of the batch-94 `_MOVED_ID_HOMES` census in
# `tests/test_tui_patch_layout.py`, re-asserted at the surface level here).
_PRESERVED_REGROUP_IDS = (
    "patch_doc_file_select",
    "patch_doc_path_input",
    "patch_doc_load_button",
    "patch_doc_refresh_button",
    "patch_script_section_label",
    "patch_doc_file_row",
    "patch_doc_file_line1",
    "patch_doc_file_line2",
    "patch_doc_controls",
    "patch_doc_validate_button",
    "patch_doc_apply_button",
    "patch_doc_save_button",
    "patch_checks_section_label",
    "patch_checks_controls",
    "patch_checks_run_button",
    "patch_checks_help",
    "patch_doc_entry_inputs",
    "patch_entry_address_input",
    "patch_entry_value_input",
    "patch_entry_bytes_input",
    "patch_before_after_card",
    "patch_history_strip",
    "patch_history_controls",
    "patch_undo_button",
    "patch_redo_button",
    "patch_execute_row",
    "patch_execute_scope_button",
    "patch_execute_run_button",
    "patch_scope_line",
    "patch_paste_controls",
    "patch_paste_row",
    "patch_paste_text",
    "patch_paste_parse_button",
)

# The post-rework DIRECT-parent census (see the note above): every id maps to
# the widget it must be a direct child of — the batch-94 homes.
#: batch-97 Inc-4 (named supersession, HLR-144 / design §3 Patch tree): the
#: homes below moved with the ledger + inspector re-composition — the file
#: row and the document controls are one-row docks of the PANEL; the entry
#: form, its chips and the before/after strip ride the inspector's Inspector
#: pane (each input on an unnamed label row, LLR-144.9, so its parent id is
#: ``None``); the JSON window's docks are unchanged.
_REGROUP_PARENTAGE = {
    # the change-file row docks in the panel, its controls in two line groups
    "patch_doc_file_row": "patch_editor_panel",
    "patch_doc_file_line1": "patch_doc_file_row",
    "patch_doc_file_line2": "patch_doc_file_row",
    "patch_doc_file_select": "patch_doc_file_line1",
    "patch_doc_path_input": "patch_doc_file_line1",
    "patch_doc_load_button": "patch_doc_file_line1",
    "patch_doc_refresh_button": "patch_doc_file_line2",
    "patch_script_section_label": "patch_doc_file_line2",
    # the document controls hold exactly Validate / Apply loaded changes / Save
    "patch_doc_controls": "patch_editor_panel",
    "patch_doc_validate_button": "patch_doc_controls",
    "patch_doc_apply_button": "patch_doc_controls",
    "patch_doc_save_button": "patch_doc_controls",
    # the Checks section: label + the Run-checks/help controls
    "patch_checks_section_label": "patch_win_checks",
    "patch_checks_controls": "patch_win_checks",
    "patch_checks_run_button": "patch_checks_controls",
    "patch_checks_help": "patch_checks_controls",
    # the entry form + the before/after strip ride the Inspector pane
    "patch_doc_entry_inputs": "patch_pane_inspector",
    "patch_entry_address_input": None,
    "patch_entry_value_input": None,
    "patch_entry_bytes_input": None,
    "patch_before_after_card": "patch_pane_inspector",
    # the history strip / Undo-Redo / execute-scope group dock in the JSON
    # window (siblings of the body, never inside it — the B2 invariant)
    "patch_history_strip": "patch_win_json",
    "patch_history_controls": "patch_win_json",
    "patch_undo_button": "patch_history_controls",
    "patch_redo_button": "patch_history_controls",
    "patch_execute_row": "patch_win_json",
    "patch_execute_scope_button": "patch_execute_buttons",
    "patch_execute_run_button": "patch_execute_buttons",
    "patch_scope_line": "patch_execute_row",
    # the paste controls dock in the JSON window; the editor rides its body
    "patch_paste_controls": "patch_win_json",
    "patch_paste_parse_button": "patch_paste_controls",
    "patch_paste_row": "patch_win_json_body",
    "patch_paste_text": "patch_paste_row",
}


def test_at057a_two_labeled_sections_ids_and_parentage(
    tmp_path: Path,
) -> None:
    """AT-057a (gate) — two labeled sections; ids + AT-032a span survive.

    Intent: HLR-057 / LLR-057.1/057.2 — with the Patch Editor open, the
    operator sees a "Patch script" section label riding the change-file row
    (batch-94/finding B: on file-row LINE 2, beside Refresh, above the
    Load/Refresh file controls) and a "Checks" section label above
    ``#patch_checks_controls`` (the Run-checks button + its help text). The
    post-rework id census (``_PRESERVED_REGROUP_IDS``) resolves verbatim —
    every id at its batch-94 home (``_REGROUP_PARENTAGE``): the file-row
    controls under the row's two lines, the entry-input band + before/after
    card in the JSON window body, the history strip / Undo-Redo / execute
    group + paste controls docked in the JSON window — and the locked
    AT-032a token span still renders in ``#patch_checks_help`` (the rework
    moves containers, never the help text). Counterfactual (QC-2): revert to
    the batch-22 mixed five-button row ⇒ the section labels /
    ``#patch_checks_controls`` / the batch-94 homes resolve wrong → RED
    (recorded at increment Inc-5 as the live RED).
    """
    from textual.widgets import Button, Label

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            # batch-97 Inc-4: the Checks section is the inspector's Checks tab.
            await show_tab(pilot, "patch_tab_checks")
            outcomes["script_label"] = str(
                app.query_one("#patch_script_section_label", Label).render()
            )
            outcomes["checks_label"] = str(
                app.query_one("#patch_checks_section_label", Label).render()
            )
            outcomes["present_ids"] = [
                wid
                for wid in _PRESERVED_REGROUP_IDS
                if len(app.query(f"#{wid}")) == 1
            ]
            outcomes["wrong_parents"] = [
                f"{wid} (under {got!r})"
                for wid, parent in _REGROUP_PARENTAGE.items()
                if len(app.query(f"#{wid}")) == 1
                and (got := getattr(app.query_one(f"#{wid}").parent, "id", None))
                != parent
            ]
            outcomes["script_label_parent"] = getattr(
                app.query_one("#patch_script_section_label", Label).parent,
                "id",
                None,
            )
            # batch-97 Inc-4 (named supersession): both section labels stay
            # mounted for this census with ``display: none`` — their words are
            # carried by the ledger's border title and the Checks tab chip.
            outcomes["labels_displayed"] = [
                app.query_one(f"#{wid}", Label).display
                for wid in ("patch_script_section_label", "patch_checks_section_label")
            ]
            run_button = app.query_one("#patch_checks_run_button", Button)
            outcomes["run_parent"] = getattr(run_button.parent, "id", None)
            outcomes["run_y"] = run_button.region.y
            help_label = app.query_one("#patch_checks_help", Label)
            outcomes["help_parent"] = getattr(help_label.parent, "id", None)
            outcomes["help_text"] = str(help_label.render())
            controls = app.query_one("#patch_doc_controls")
            outcomes["controls_button_ids"] = [
                button.id for button in controls.query(Button)
            ]
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["script_label"] == "Patch script", (
        f"patch-script section label wrong: {outcomes['script_label']!r}"
    )
    assert outcomes["checks_label"] == "Checks", (
        f"checks section label wrong: {outcomes['checks_label']!r}"
    )
    assert outcomes["present_ids"] == list(_PRESERVED_REGROUP_IDS), (
        "missing preserved ids: "
        f"{set(_PRESERVED_REGROUP_IDS) - set(outcomes['present_ids'])}"
    )
    assert outcomes["wrong_parents"] == [], (
        "ids not at their batch-94 homes: "
        f"{outcomes['wrong_parents']}"
    )
    assert outcomes["script_label_parent"] == "patch_doc_file_line2", (
        "the 'Patch script' section label must ride file-row line 2 beside "
        f"Refresh (finding B), got {outcomes['script_label_parent']!r}"
    )
    assert outcomes["labels_displayed"] == [False, False], outcomes["labels_displayed"]
    assert outcomes["run_y"] > 0, "Run checks paints on the Checks tab"
    assert outcomes["run_parent"] == "patch_checks_controls", (
        f"Run checks must live under #patch_checks_controls, got "
        f"{outcomes['run_parent']!r}"
    )
    assert outcomes["help_parent"] == "patch_checks_controls", (
        f"the checks help must live under #patch_checks_controls, got "
        f"{outcomes['help_parent']!r}"
    )
    assert _CHECKS_HELP_TOKEN in outcomes["help_text"], (
        "the locked AT-032a token span must survive the rework, got "
        f"{outcomes['help_text']!r}"
    )
    assert outcomes["controls_button_ids"] == [
        "patch_doc_validate_button",
        "patch_doc_apply_button",
        "patch_doc_save_button",
    ], (
        # batch-94 (annotation 6 / HLR-008): Load and Refresh moved up into
        # the change-file row beside the path input, so #patch_doc_controls
        # holds exactly Validate / **Apply loaded changes** / Save. This
        # supersedes the batch-37 five-button pin (Load/Refresh/Validate/
        # Apply/Save) — refresh semantics moved with it (see AT-064a/TC-328).
        "#patch_doc_controls must retain exactly Validate/Apply/Save "
        f"(Load/Refresh live in the change-file row), got "
        f"{outcomes['controls_button_ids']}"
    )


def test_at057b_regroup_wiring_and_binding_regression(
    tmp_path: Path,
) -> None:
    """AT-057b (regression) — every button and the `b` binding behave as
    pre-batch after the regroup.

    Intent: HLR-057 / LLR-057.3 — the regroup is compose + CSS only. Press
    each of the five buttons through the shipped widget (``button.press()``,
    the AT-032b idiom) and assert its pre-batch observable per button: Load
    populates the entries table from the typed path, Validate posts the
    ``Validate:`` status line, Apply posts ``Apply:``, Save writes exactly
    one ``changes*.json`` under the work area, and Run checks on a
    kind=change document posts the batch-33 ``Checks: not run`` loud block.
    The app-level ``b`` binding stays bound to ``before_after_report``
    (app.py BINDINGS). Counterfactual: dropping a button id from the
    ``on_button_pressed`` dict or re-keying `b` makes its arm RED.
    """
    from textual.binding import Binding
    from textual.widgets import Button, DataTable

    doc_path = _write_v2_document(
        tmp_path / "changes-at057b.json",
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
            {"type": "string", "address": "0x200", "value": "REV"},
        ],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            table = app.query_one("#patch_doc_entries_table", DataTable)

            _set_entry_inputs(app, path_text=str(doc_path))
            app.query_one("#patch_doc_load_button", Button).press()
            await _settled(pilot, lambda: table.row_count == 2, "AT-057b Load rendered two rows")
            outcomes["loaded_rows"] = table.row_count

            app.query_one("#patch_doc_validate_button", Button).press()
            await _settled(
                pilot,
                lambda: any(line.startswith("Validate:") for line in app.log_lines),
                "AT-057b Validate status",
            )
            outcomes["validate_line"] = any(
                line.startswith("Validate:") for line in app.log_lines
            )

            app.query_one("#patch_doc_apply_button", Button).press()
            await settle_workers(pilot)
            outcomes["apply_line"] = any(
                line.startswith("Apply:") for line in app.log_lines
            )

            app.query_one("#patch_doc_save_button", Button).press()
            workarea = tmp_path / ".s19tool" / "workarea"
            await _settled(
                pilot,
                lambda: len(list(workarea.rglob("changes*.json"))) == 1,
                "AT-057b Save wrote one change file",
            )
            outcomes["saved_files"] = len(
                list(workarea.rglob("changes*.json"))
            )

            await show_tab(pilot, "patch_tab_checks")
            app.query_one("#patch_checks_run_button", Button).press()
            await settle_workers(pilot)
            outcomes["checks_line"] = any(
                "Checks: not run" in line for line in app.log_lines
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["loaded_rows"] == 2, "Load must populate the table"
    assert outcomes["validate_line"] is True, "Validate: line must post"
    assert outcomes["apply_line"] is True, "Apply: line must post"
    assert outcomes["saved_files"] == 1, "Save must write one change file"
    assert outcomes["checks_line"] is True, (
        "Run checks must post the batch-33 loud doc-kind block"
    )
    assert any(
        isinstance(binding, Binding)
        and binding.key == "b"
        and binding.action == "before_after_report"
        for binding in S19TuiApp.BINDINGS
    ), "the `b` binding must stay bound to before_after_report"


# ---------------------------------------------------------------------------
# AT-058b / LLR-058.3 — zero behaviour change: the 14-id census + the
# check-run wiring survive the batch-36 paste-group reparent (US-058).
# ---------------------------------------------------------------------------

# The 14 patch-editor widget ids that the compose+CSS-only reparent must
# preserve (LLR-058.3). #patch_paste_text / #patch_paste_parse_button move to
# a new parent cell but stay globally queryable by the same id.
# batch-94 (HLR-006): ``patch_variant_select`` LEFT the census — the variant
# dropdown retired with the panel variant group (its observer is
# ``tests/test_tui_patch_variant.py``).
_PATCH_PRESERVED_IDS = (
    "patch_doc_entries_table",
    "patch_doc_path_input",
    "patch_doc_file_select",
    "patch_doc_load_button",
    "patch_doc_validate_button",
    "patch_doc_apply_button",
    "patch_doc_save_button",
    "patch_checks_run_button",
    "patch_checks_help",
    "patch_paste_text",
    "patch_paste_parse_button",
    "patch_execute_run_button",
    "patch_saveback_name_input",
    "patch_saveback_confirm_button",
)


def test_at058b_id_census_and_wiring_survive_reparent(tmp_path: Path) -> None:
    """AT-058b — every patch_* id + the run_checks wiring survive the reparent.

    Intent: LLR-058.3 (US-058) — the batch-36 change is compose-tree + CSS
    only; moving ``#patch_paste_row`` out of ``#patch_pane_changefile`` into its
    own panel cell must not drop any widget id or alter any handler / binding.
    Assert (a) all 14 preserved ids resolve to exactly one widget after the
    reparent (the save-back ids are queried once its hidden row is composed —
    it is composed, just ``.hidden``; the census shrank from 15 at batch-94:
    ``patch_variant_select`` retired with the HLR-006 variant group), (b) the
    AT-032a locked ``#patch_checks_help``
    token span is unchanged, and (c) the AT-032b run_checks idiom still routes
    (pressing ``#patch_checks_run_button`` posts the "Checks:" status line —
    C-12: the status line is produced by the real handler, not injected).

    Counterfactual: dropping/renaming any id fails (a); a handler regression
    fails (c).
    """
    from textual.widgets import Button, Label, Static

    from s19_app.tui.capped_text_area import CappedTextArea

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # (a) 14-id census — each id resolves to exactly one widget.
            outcomes["id_counts"] = {
                wid: len(app.query(f"#{wid}")) for wid in _PATCH_PRESERVED_IDS
            }

            # (b) the AT-032a locked help token span survives.
            outcomes["help_text"] = str(
                app.query_one("#patch_checks_help", Label).render()
            )

            # (c) the run_checks wiring still routes (real handler produces the
            # status line — C-12).
            _set_entry_inputs(app, address="0x100", bytes_text="AA")
            panel.request_action("add_entry")
            await pilot.pause()
            await show_tab(pilot, "patch_tab_checks")
            app.query_one("#patch_checks_run_button", Button).press()
            await settle_workers(pilot)
            outcomes["checks_line"] = any(
                line.startswith("Checks:") for line in app.log_lines
            )

            # batch-46 FOLD-6 (C-17 / security F1/F4): the three-window
            # reparent must NOT downgrade the markup-safety of the two
            # file-derived-text sinks, nor swap the paste editor's 64 KiB
            # CappedTextArea for a stock TextArea.
            outcomes["checks_status_markup"] = app.query_one(
                "#patch_checks_status", Label
            )._render_markup
            outcomes["doc_issues_markup"] = app.query_one(
                "#patch_doc_issues", Static
            )._render_markup
            outcomes["paste_is_capped"] = isinstance(
                app.query_one("#patch_paste_text"), CappedTextArea
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    missing = [
        wid for wid, count in outcomes["id_counts"].items() if count != 1
    ]
    assert not missing, f"patch ids missing after the reparent: {missing}"
    assert _CHECKS_HELP_TOKEN in outcomes["help_text"], (
        f"the AT-032a locked Checks-help token span must survive the reparent, "
        f"got {outcomes['help_text']!r}"
    )
    assert outcomes["checks_line"] is True, (
        "pressing Run checks must still route run_checks after the reparent "
        "(wiring unchanged)"
    )
    assert outcomes["checks_status_markup"] is False, (
        "#patch_checks_status must keep markup disabled after the reparent "
        "(C-17 — it renders file-derived {kind!r} text)"
    )
    assert outcomes["doc_issues_markup"] is False, (
        "#patch_doc_issues must keep markup disabled after the reparent (C-17)"
    )
    assert outcomes["paste_is_capped"] is True, (
        "#patch_paste_text must stay a CappedTextArea (64 KiB paste cap) after "
        "the reparent (F4)"
    )


# ===========================================================================
# US-064a (batch-37) — Patch-editor refresh (AT-064a + TC-328, LLR-064a.1/.2)
# ===========================================================================


def _entry_addresses(app: S19TuiApp) -> list[str]:
    """Read the address column of the rendered entries table.

    The address is column index 1 of ``#patch_doc_entries_table`` (kind,
    address, value, status, linkage — see ``refresh_entries``). This reads
    the CONSUMER surface the real handler produced, not the service model.
    """
    from textual.coordinate import Coordinate
    from textual.widgets import DataTable

    table = app.query_one("#patch_doc_entries_table", DataTable)
    return [
        str(table.get_cell_at(Coordinate(row, 1)))
        for row in range(table.row_count)
    ]


def test_at064a_refresh_rereads_edited_file_into_editor(
    tmp_path: Path,
) -> None:
    """Refresh repopulates the file dropdown; the loaded doc is NOT re-read.

    Intent (AT-064a, batch-94 HLR-008 / annotation 6 / LLR-008.2 — SUPERSEDES
    batch-37 US-064a's re-read semantics): Refresh is now "Refresh Files in
    Folder" — it repopulates the change-file dropdown from the
    ``workarea/patches/`` scan and NEVER re-reads or mutates the loaded
    document. The drive adds a NEW change file to ``patches/`` MID-DRIVE and
    edits the loaded file on disk EXTERNALLY, then presses the REAL
    ``#patch_doc_refresh_button`` through ``on_button_pressed``:

    (a) the dropdown options equal the patches-folder scan — the NEW file
        appears (content, C-10), and it was NOT listed before Refresh;
    (b) the loaded document is byte-identical to before — same object
        identity, same source_path, same entries (the externally-added 0x555
        does NOT appear) — a refresh that mutates the bound document is the
        negative control;
    (c) the status line names the folder refresh.
    """
    from textual.widgets import Button, Input, Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"
    doc_path = _write_v2_document(
        tmp_path / "editable.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["before"] = _entry_addresses(app)
            document_before = app._change_service.document
            outcomes["document_before"] = document_before
            select = app.query_one("#patch_doc_file_select", Select)
            outcomes["options_before"] = _select_option_values(select)

            # Mid-drive folder growth + an EXTERNAL edit of the loaded file.
            late_path = _write_v2_document(
                patches / "late-arrival.json",
                [{"type": "string", "address": "0x999", "value": "LATE"}],
            )
            assert late_path.exists()
            _write_v2_document(
                doc_path,
                [
                    {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
                    {"type": "string", "address": "0x555", "value": "NEW"},
                ],
            )
            # The path input is irrelevant to refresh (A-03) — blank it to
            # prove refresh does not read the widget value.
            app.query_one("#patch_doc_path_input", Input).value = ""

            app.query_one("#patch_doc_refresh_button", Button).press()
            await pilot.pause()
            outcomes["after"] = _entry_addresses(app)
            outcomes["document_after"] = app._change_service.document
            outcomes["source_after"] = (
                app._change_service.document.source_path
            )
            outcomes["options_after"] = _select_option_values(select)
            outcomes["scan_after"] = app._scan_patch_change_files()
            outcomes["status_line"] = any(
                "file list refreshed" in line for line in app.log_lines
            )
        return outcomes

    outcomes = asyncio.run(_drive())
    document_before = outcomes.pop("document_before")
    document_after = outcomes.pop("document_after")
    # (a) the dropdown now lists the folder scan — the late file appears, and
    # only because Refresh repopulated it (it was absent before).
    assert "late-arrival.json" not in outcomes["options_before"], (
        f"the mid-drive file must not be listed before Refresh; got "
        f"{outcomes['options_before']!r}"
    )
    assert "late-arrival.json" in outcomes["options_after"], (
        "after Refresh the dropdown must list the NEW patches/ file; got "
        f"{outcomes['options_after']!r}"
    )
    assert sorted(outcomes["options_after"]) == sorted(
        outcomes["scan_after"]
    ), (
        "the dropdown options must EQUAL the patches-folder scan after "
        f"Refresh; got {outcomes['options_after']!r} vs scan "
        f"{outcomes['scan_after']!r}"
    )
    assert outcomes["status_line"] is True, (
        "Refresh must surface the 'file list refreshed' status line"
    )
    # (b) the loaded document is untouched — identity, source, entries — even
    # though its on-disk file now declares 0x555.
    assert "0x555" not in outcomes["before"], (
        "the new entry must not exist before the external edit + refresh"
    )
    assert document_after is document_before, (
        "Refresh must NOT re-read/replace the loaded document object"
    )
    assert outcomes["source_after"] == document_before.source_path, (
        "Refresh must not rebind the loaded document's source_path"
    )
    assert outcomes["after"] == outcomes["before"], (
        "Refresh must not mutate the loaded document's entries — the "
        f"externally-added 0x555 must stay absent; got {outcomes['after']!r}"
    )
    assert "0x100" in outcomes["after"], (
        "the pre-existing entry must survive the folder refresh untouched"
    )


def test_tc328_refresh_uses_source_path_not_widget_and_noops_when_unloaded(
    tmp_path: Path,
) -> None:
    """Refresh never re-reads a document: not the source, not the widget path.

    Intent (TC-328, batch-94 HLR-008 / annotation 6 / LLR-008.2 — SUPERSEDES
    the batch-37 A-03 re-read semantics): (a) after a load, pointing
    ``#patch_doc_path_input`` at a DIFFERENT file and pressing Refresh must
    NOT redirect ANY read — the loaded document keeps its identity, its
    source_path and its exact entries (the OTHER file's 0xABC never appears,
    and the source file's 0x100 stays); (b) with no document loaded, Refresh
    is still a safe "Refresh Files in Folder" — it repopulates the dropdown
    and posts the status line, never crashes, and leaves the document
    unloaded (source_path None, table empty).
    """
    from textual.widgets import Button, Input, Select

    patches = tmp_path / ".s19tool" / "workarea" / "patches"
    loaded_doc = _write_v2_document(
        tmp_path / "loaded.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )
    other_doc = _write_v2_document(
        tmp_path / "other.json",
        [{"type": "string", "address": "0xABC", "value": "OTHER"}],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            select = app.query_one("#patch_doc_file_select", Select)

            # (b) No document loaded yet -> Refresh must not crash and must
            # not conjure a document: the folder scan still runs (dropdown ==
            # scan) and the status line names the folder refresh.
            outcomes["source_before"] = (
                app._change_service.document.source_path
            )
            _write_v2_document(
                patches / "only-after-refresh.json",
                [{"type": "string", "address": "0x777", "value": "FOLDER"}],
            )
            app.query_one("#patch_doc_refresh_button", Button).press()
            await pilot.pause()
            outcomes["status_line"] = any(
                "file list refreshed" in line for line in app.log_lines
            )
            outcomes["rows_after_noop"] = _entry_addresses(app)
            outcomes["options_after_unloaded_refresh"] = (
                _select_option_values(select)
            )
            outcomes["scan_after_unloaded_refresh"] = (
                app._scan_patch_change_files()
            )
            outcomes["source_after_unloaded"] = (
                app._change_service.document.source_path
            )

            # (a) Load a file, then point the widget at a DIFFERENT file.
            _set_entry_inputs(app, path_text=str(loaded_doc))
            panel.request_action("load_doc")
            await pilot.pause()
            document_before = app._change_service.document
            outcomes["document_before"] = document_before
            outcomes["entries_before"] = _entry_addresses(app)
            outcomes["source_after_load"] = (
                document_before.source_path is not None
            )
            app.query_one(
                "#patch_doc_path_input", Input
            ).value = str(other_doc)

            app.query_one("#patch_doc_refresh_button", Button).press()
            await pilot.pause()
            outcomes["document_after"] = app._change_service.document
            outcomes["addresses"] = _entry_addresses(app)
        return outcomes

    outcomes = asyncio.run(_drive())
    document_before = outcomes.pop("document_before")
    document_after = outcomes.pop("document_after")
    # (b) unloaded arm: a safe folder refresh, not a crash, no document.
    assert outcomes["source_before"] is None
    assert outcomes["status_line"] is True, (
        "Refresh with no document loaded must still surface the folder-"
        "refresh status line"
    )
    assert outcomes["rows_after_noop"] == [], (
        "Refresh with no document must not populate the table"
    )
    assert outcomes["source_after_unloaded"] is None, (
        "Refresh with no document must not conjure one (source_path stays None)"
    )
    assert sorted(outcomes["options_after_unloaded_refresh"]) == sorted(
        outcomes["scan_after_unloaded_refresh"]
    ), (
        "the unloaded Refresh must still repopulate the dropdown from the "
        f"folder scan; got {outcomes['options_after_unloaded_refresh']!r}"
    )
    # (a) the loaded document is identity- and content-pinned: refresh reads
    # NOTHING — neither the widget's other file nor even its own source file.
    assert outcomes["source_after_load"] is True
    assert document_after is document_before, (
        "Refresh must not re-read/replace the loaded document object (A-03)"
    )
    assert outcomes["entries_before"] == ["0x100"]
    assert outcomes["addresses"] == ["0x100"], (
        "the loaded document's entries must be untouched by Refresh; got "
        f"{outcomes['addresses']!r}"
    )
    assert "0xABC" not in outcomes["addresses"], (
        "refresh must NOT redirect to the widget path-input value (A-03); "
        f"got {outcomes['addresses']!r}"
    )


# ===========================================================================
# US-064b — JSON popup change-set editor + A-01 disable-guard (KEPT)
# (AT-064b, AT-064c, TC-329, TC-331 / LLR-064b.1/.2/.3 + R-TUI-053.5)
# ===========================================================================


def _changeset_text(entries: list[dict]) -> str:
    """Return a v2 ``s19app-changeset`` JSON document as raw text (paste seed)."""
    return json.dumps(
        {
            "format": "s19app-changeset",
            "version": "2.0",
            "kind": "change",
            "encoding": "utf-8",
            "value_mode": "text",
            "entries": entries,
        }
    )


def _seed_via_paste(app: S19TuiApp, text: str) -> None:
    """Seed the change document via the PASTE path (source_path stays None).

    Opens the collapsed Paste Import drawer (R-PUX2-001 / R-PUX2-005), sets
    ``#patch_paste_text``, synchronizes ``#patch_paste_parse_button`` enablement
    for non-blank text (R-PUX2-006), and presses the real Parse pasted button
    so ``ChangeService.load_text`` replaces the document.
    """
    from textual.widgets import Button, TextArea

    panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
    panel.set_paste_import_visible(True)
    app.query_one("#patch_paste_text", TextArea).text = text
    panel._refresh_paste_gauge()
    app.query_one("#patch_paste_parse_button", Button).press()


async def _settled(pilot, predicate, description: str, attempts: int = 50) -> None:
    """Bounded pump-until: ``pilot.pause()`` until ``predicate()`` holds.

    Batch-95 hardening (2026-10-13): a single fixed pause no longer reliably
    flushes the press → message → handler → mount/render chain — the
    WindowSection header compose (batch-95 inc-003b/003c) added ticks to
    every screen mount, so under load the JSON popup or the entries-table
    re-render can land one or more pauses late (the repo's bounded-poll
    precedent — batch-77 "two fixed pauses are not enough under load",
    batch-93's modal-mount race). Polls up to ``attempts`` pauses, then fails
    loudly with ``description`` so a genuine regression still REDs instead of
    hanging the suite.
    """
    for _ in range(attempts):
        await pilot.pause()
        if predicate():
            return
    raise AssertionError(
        f"{description} did not settle after {attempts} pauses"
    )


def _json_popup_ready(app: S19TuiApp) -> bool:
    """True once the JSON popup's full editor subtree (TextArea + buttons) mounted.

    ``app.screen`` becomes the :class:`ChangeSetJsonScreen` several ticks
    before it is usable: each DOM nesting level costs a mount tick, so the
    dialog container leads the ``#changeset_json_text`` editor, which leads
    the Confirm/Cancel buttons by one more pause. Waiting on any node
    except the deepest (the buttons) races the button queries — poll for
    the buttons themselves (and let the geometry arm AND a ``height > 0``
    layout check on top).
    """
    from textual.css.query import NoMatches
    from textual.widgets import Button

    from s19_app.tui.screens import ChangeSetJsonScreen

    if not isinstance(app.screen, ChangeSetJsonScreen):
        return False
    try:
        app.screen.query_one("#changeset_json_confirm", Button)
        app.screen.query_one("#changeset_json_cancel", Button)
    except NoMatches:
        return False
    return True


def test_at064b_json_popup_edit_confirm_cancel_and_geometry(
    tmp_path: Path,
) -> None:
    """JSON popup: Confirm applies the edited change-set; Cancel is a no-op.

    Traces: R-TUI-053.1, R-TUI-053.2, R-TUI-053.4, R-PE-JSON.1.

    Intent (AT-064b, US-064b / LLR-064b.1/.2/.3, C-12 output-then-consume,
    Q-07 paste-seed): for a PASTE-authored document (``source_path is None``)
    the operator opens the JSON popup, edits the JSON to add a NEW entry, and
    Confirms — the change document (the CONSUMER the real ``load_text``
    handler produced, read via the entries table) reflects the edited entry
    (specific NEW address, C-10), never merely the TextArea the test typed.
    A Cancel arm asserts the document is unchanged. A geometry arm measures
    the popup TextArea's visible editable lines at 80x24 AND 120x30
    (LLR-064b.3, C-23 pilot-measured) — the readable surface the height-
    starved in-panel box cannot give at 80x24.

    Changelog (2026-10-13, batch-95 collateral sweep): the fixed single/double
    ``pilot.pause()`` flushes were replaced by the bounded ``_settled`` polls
    — the batch-95 WindowSection header compose deepened the mount chain, so
    under load the popup / table render could land a pause late (NoMatches /
    measured-0 flakes). No assertion was weakened or re-measured; the C-23
    thresholds stand.
    """
    from textual.widgets import Button, TextArea

    from s19_app.tui.screens import ChangeSetJsonScreen

    seed = _changeset_text(
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}]
    )
    edited = _changeset_text(
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
            {"type": "string", "address": "0x777", "value": "VIAPOPUP"},
        ]
    )

    async def _confirm() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, seed)
            # The parse_paste -> load_text -> table-render chain must land
            # before the table is read (see _settled).
            await _settled(
                pilot,
                lambda: len(_entry_addresses(app)) == 1,
                "paste seed parse render (confirm arm)",
            )
            outcomes["before"] = _entry_addresses(app)

            app.query_one("#patch_edit_json_button", Button).press()
            # R-PUX2-008: the popup ModalScreen is seeded from the live
            # serialized active change document (not raw #patch_paste_text).
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "JSON popup mount (confirm arm)",
            )
            outcomes["is_popup"] = isinstance(app.screen, ChangeSetJsonScreen)
            popup_text = app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text
            live_seed = serialize_change_document(
                app._change_service.document
            ).decode("utf-8")
            outcomes["seed_matches"] = (
                popup_text.rstrip("\n") == live_seed.rstrip("\n")
                and json.loads(popup_text) == json.loads(seed)
            )
            # Edit the JSON in the popup and Confirm.
            app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text = edited
            app.screen.query_one("#changeset_json_confirm", Button).press()
            await _settled(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen)
                and "0x777" in _entry_addresses(app),
                "Confirm apply re-render (0x777 entry)",
            )
            outcomes["after"] = _entry_addresses(app)
        return outcomes

    async def _cancel() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, seed)
            await _settled(
                pilot,
                lambda: len(_entry_addresses(app)) == 1,
                "paste seed parse render (cancel arm)",
            )

            app.query_one("#patch_edit_json_button", Button).press()
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "JSON popup mount (cancel arm)",
            )
            app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text = edited
            app.screen.query_one("#changeset_json_cancel", Button).press()
            await _settled(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen),
                "popup dismiss (cancel arm)",
            )
            outcomes["after"] = _entry_addresses(app)
        return outcomes

    async def _geometry(width: int, height: int) -> int:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(width, height)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, seed)
            await _settled(
                pilot,
                lambda: len(_entry_addresses(app)) == 1,
                f"paste seed parse render (geometry {width}x{height})",
            )
            app.query_one("#patch_edit_json_button", Button).press()
            from textual.widgets import TextArea as _TA

            await _settled(
                pilot,
                lambda: _json_popup_ready(app)
                and app.screen.query_one("#changeset_json_text", _TA).size.height
                > 0,
                f"popup mount + layout at {width}x{height}",
            )
            return app.screen.query_one("#changeset_json_text", _TA).size.height

    confirm = asyncio.run(_confirm())
    cancel = asyncio.run(_cancel())
    lines_80 = asyncio.run(_geometry(80, 24))
    lines_120 = asyncio.run(_geometry(120, 30))

    assert confirm["is_popup"] is True, "Edit JSON must push the popup modal"
    assert confirm["seed_matches"] is True, (
        "R-PUX2-008: the popup TextArea must be seeded from the live "
        "serialized active change document"
    )
    assert "0x777" not in confirm["before"]
    assert "0x777" in confirm["after"], (
        "after Confirm the change document must reflect the edited JSON "
        f"(new entry 0x777); got {confirm['after']!r}"
    )
    assert "0x100" in confirm["after"], "the original entry must survive"

    # Cancel leaves the document unchanged (no 0x777).
    assert cancel["after"] == ["0x100"], (
        f"Cancel must not mutate the document; got {cancel['after']!r}"
    )

    # C-23 geometry (LLR-064b.3), PILOT-MEASURED N_w (not fr-estimated): the
    # full-screen modal gives a readable multi-line editor at BOTH widths —
    # N_80 = 7 and N_120 = 13 visible editable lines — each far above the ~0-1
    # in-viewport lines the height-starved in-panel box gives at 80x24 (F-01).
    assert lines_80 >= 7, (
        f"popup editor must show >= 7 lines at 80x24 (N_80); measured {lines_80}"
    )
    assert lines_120 >= 13, (
        f"popup editor must show >= 13 lines at 120x30 (N_120); "
        f"measured {lines_120}"
    )


def test_at_batch41_escape_cancels_changeset_json_popup(tmp_path: Path) -> None:
    """Escape dismisses the ChangeSetJsonScreen popup as a Cancel (batch-41).

    Intent (AC-5.1, batch-37 fold): the full-size JSON popup previously
    exposed only a Cancel BUTTON — ``Escape`` was unbound, so it could not
    close the modal the way every sibling modal does. With the new
    ``BINDINGS = [Binding("escape", "cancel", ...)]`` on
    :class:`ChangeSetJsonScreen`, pressing ``Escape`` after editing the
    TextArea pops the modal and leaves the change document UNCHANGED (a
    Cancel, never an apply). Pre-fix RED: ``Escape`` is unbound → the modal
    stays on screen (still a ``ChangeSetJsonScreen``).

    Traces: R-DLG.2.
    """
    from textual.widgets import Button, TextArea

    from s19_app.tui.screens import ChangeSetJsonScreen

    seed = _changeset_text(
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}]
    )
    edited = _changeset_text(
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
            {"type": "string", "address": "0x777", "value": "VIAPOPUP"},
        ]
    )

    async def _escape() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, seed)
            await _settled(
                pilot,
                lambda: len(_entry_addresses(app)) == 1,
                "paste seed parse render (Escape arm)",
            )

            app.query_one("#patch_edit_json_button", Button).press()
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "JSON popup ready (Escape arm)",
            )
            outcomes["popup_open_before_escape"] = isinstance(
                app.screen, ChangeSetJsonScreen
            )
            # Edit the JSON, then press Escape instead of clicking Cancel.
            app.screen.query_one("#changeset_json_text", TextArea).text = edited
            await pilot.press("escape")
            await pilot.pause()
            await pilot.pause()
            outcomes["popup_still_open"] = isinstance(
                app.screen, ChangeSetJsonScreen
            )
            outcomes["after"] = _entry_addresses(app)
        return outcomes

    result = asyncio.run(_escape())

    assert result["popup_open_before_escape"] is True, (
        "Edit JSON must push the ChangeSetJsonScreen modal"
    )
    # AC-5.1: Escape dismisses the modal (RED pre-fix: Escape unbound → still open).
    assert result["popup_still_open"] is False, (
        "Escape must dismiss the ChangeSetJsonScreen popup (batch-41 binding)"
    )
    # Escape is a Cancel: the edited-but-unconfirmed entry must NOT be applied.
    assert result["after"] == ["0x100"], (
        f"Escape must not mutate the document; got {result['after']!r}"
    )


def test_at064c_edit_json_disabled_for_file_backed_document(
    tmp_path: Path,
) -> None:
    """Live-seeded Edit JSON works on file-backed docs without disk write.

    Traces: R-PUX2-008, R-PUX2-009, R-PUX2-010 (supersedes legacy R-TUI-053.5
    / AT-064c file-backed disable guard).

    Intent: the legacy disable guard existed to prevent a stale
    ``DUMMY_CHANGESET_TEXT`` paste buffer from clobbering a file-backed
    document. Under R-PUX2-008 / R-PUX2-009, ``#patch_edit_json_button`` stays
    ENABLED for BOTH file-backed (``source_path is not None``) and draft
    (``source_path is None``) documents, seeds the popup strictly from the live
    serialized active document (never from stale ``#patch_paste_text``), and
    applies edits in memory only — preserving ``source_path`` for matching
    ``kind`` and NEVER auto-writing to disk.
    """
    from textual.widgets import Button, TextArea

    from s19_app.tui.screens import ChangeSetJsonScreen

    doc_path = _write_v2_document(
        tmp_path / "loaded.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )
    disk_before = doc_path.read_text(encoding="utf-8")
    edited_file_doc = _changeset_text(
        [
            {"type": "bytes", "address": "0x100", "bytes": "AA BB"},
            {"type": "bytes", "address": "0x104", "bytes": "CC DD"},
        ]
    )
    paste = _changeset_text(
        [{"type": "string", "address": "0x222", "value": "PASTED"}]
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # (a) FILE-backed document -> enabled (R-PUX2-008), live-seeded
            # ignoring stale paste buffer, in-memory confirm without disk write
            # (R-PUX2-009).
            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await _settled(
                pilot,
                lambda: app._change_service.document.source_path is not None
                and _entry_addresses(app) == ["0x100"],
                "AT-064c: file-backed document loaded",
            )
            # Place unrelated text in #patch_paste_text to verify Edit JSON
            # seeds from the live document, never the paste buffer (R-PUX2-008).
            app.query_one("#patch_paste_text", TextArea).text = (
                '{"stale": "paste-buffer"}'
            )
            await pilot.pause()
            outcomes["file_source"] = (
                app._change_service.document.source_path is not None
            )
            outcomes["enabled_when_file"] = not app.query_one(
                "#patch_edit_json_button", Button
            ).disabled

            app.query_one("#patch_edit_json_button", Button).press()
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "AT-064c: live-seeded JSON popup opened for file-backed doc",
            )
            outcomes["popup_opens_for_file"] = isinstance(
                app.screen, ChangeSetJsonScreen
            )
            file_seed = app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text
            outcomes["file_seed_addresses"] = [
                e["address"] for e in json.loads(file_seed)["entries"]
            ]
            # Confirm an in-memory edit: must preserve source_path and NOT
            # touch the file on disk (R-PUX2-009).
            app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text = edited_file_doc
            app.screen.query_one("#changeset_json_confirm", Button).press()
            await _settled(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen)
                and _entry_addresses(app) == ["0x100", "0x104"],
                "AT-064c: in-memory edit applied to file-backed document",
            )
            outcomes["entries_after_file_edit"] = _entry_addresses(app)
            outcomes["source_path_preserved"] = (
                app._change_service.document.source_path == doc_path
            )
            outcomes["disk_after_file_edit"] = doc_path.read_text(
                encoding="utf-8"
            )

            # (b) PASTE-authored draft document -> source_path None -> enabled
            # + live-seeded popup opens (R-PUX2-008).
            _seed_via_paste(app, paste)
            await settled(
                pilot,
                lambda: app._change_service.document.source_path is None,
                "the parsed paste replaced the file-backed document",
            )
            outcomes["paste_source_none"] = (
                app._change_service.document.source_path is None
            )
            outcomes["enabled_when_paste"] = not app.query_one(
                "#patch_edit_json_button", Button
            ).disabled
            app.query_one("#patch_edit_json_button", Button).press()
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "AT-064c: live-seeded JSON popup opened for draft doc",
            )
            outcomes["popup_opens_for_paste"] = isinstance(
                app.screen, ChangeSetJsonScreen
            )
            paste_seed = app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text
            outcomes["paste_seed_addresses"] = [
                e["address"] for e in json.loads(paste_seed)["entries"]
            ]
        return outcomes

    outcomes = asyncio.run(_drive())
    # (a) file-backed -> enabled, live-seeded (never stale paste), in-memory only.
    assert outcomes["file_source"] is True
    assert outcomes["enabled_when_file"] is True, (
        "R-PUX2-008: Edit JSON must stay ENABLED for a file-backed document"
    )
    assert outcomes["popup_opens_for_file"] is True, (
        "R-PUX2-008: live-seeded Edit JSON popup must open for file-backed doc"
    )
    assert outcomes["file_seed_addresses"] == ["0x100"], (
        "R-PUX2-008: popup must seed from the live file-backed document, "
        f"never the stale paste buffer; got {outcomes['file_seed_addresses']!r}"
    )
    assert outcomes["entries_after_file_edit"] == ["0x100", "0x104"]
    assert outcomes["source_path_preserved"] is True, (
        "R-PUX2-009: matching-kind Edit JSON confirm must preserve source_path"
    )
    assert outcomes["disk_after_file_edit"] == disk_before, (
        "R-PUX2-009: Edit JSON confirm must NEVER auto-write to disk"
    )
    # (b) paste-authored -> enabled, popup opens seeded from live draft.
    assert outcomes["paste_source_none"] is True
    assert outcomes["enabled_when_paste"] is True, (
        "R-PUX2-008: Edit JSON must be ENABLED for a paste-authored document"
    )
    assert outcomes["popup_opens_for_paste"] is True, (
        "the popup must open for a paste-authored document"
    )
    assert outcomes["paste_seed_addresses"] == ["0x222"]


def test_tc329_popup_seed_and_load_text_apply_seam(tmp_path: Path) -> None:
    """Live popup seed; Confirm routes through ``load_text``; Cancel none.

    Intent (TC-329, LLR-064b.1/.2 white-box, reconciled for R-PUX2-008,
    R-PUX2-009, R-PUX2-010): the popup ``#changeset_json_text`` initial text
    equals the live serialized active change document (not raw
    ``#patch_paste_text``); Confirm routes the edited text through
    ``ChangeService.load_text`` exactly once (updating the live JSON view and
    active document while leaving the separate Paste Import buffer untouched);
    Cancel calls ``load_text`` zero times and leaves both the active document
    and the paste buffer unchanged.
    """
    from textual.widgets import Button, TextArea

    from s19_app.tui.screens import ChangeSetJsonScreen

    seed = _changeset_text(
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}]
    )
    edited = _changeset_text(
        [{"type": "bytes", "address": "0x100", "bytes": "CC DD"}]
    )

    async def _drive(confirm: bool) -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, seed)
            # Flush the parse_paste -> load_text -> table-render chain BEFORE
            # installing the spy: the app renders the entries table in the
            # same handler pass as load_text, so a rendered row proves the
            # seed call already ran (the Cancel arm must never spy it).
            await _settled(
                pilot,
                lambda: len(_entry_addresses(app)) == 1,
                "paste seed parse render",
            )
            outcomes["expected_live_seed"] = serialize_change_document(
                app._change_service.document
            ).decode("utf-8")

            calls: list[str] = []
            real_load_text = app._change_service.load_text

            def _spy(text: str, **kwargs: object):
                calls.append(text)
                return real_load_text(text, **kwargs)

            app._change_service.load_text = _spy  # type: ignore[assignment]

            app.query_one("#patch_edit_json_button", Button).press()
            await _settled(
                pilot,
                lambda: _json_popup_ready(app),
                "JSON popup mount",
            )
            outcomes["seed"] = app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text
            app.screen.query_one(
                "#changeset_json_text", TextArea
            ).text = edited
            button_id = (
                "#changeset_json_confirm" if confirm else "#changeset_json_cancel"
            )
            app.screen.query_one(button_id, Button).press()
            # Confirm must additionally route the edited text through
            # load_text exactly once; Cancel must route nothing.
            await _settled(
                pilot,
                lambda: not isinstance(app.screen, ChangeSetJsonScreen)
                and (not confirm or len(calls) == 1),
                "popup dismiss + load_text routing",
            )
            outcomes["calls"] = list(calls)
            outcomes["buffer"] = app.query_one(
                "#patch_paste_text", TextArea
            ).text
            outcomes["live_view"] = app.query_one(
                "#patch_json_view", TextArea
            ).text
        return outcomes

    confirmed = asyncio.run(_drive(confirm=True))
    cancelled = asyncio.run(_drive(confirm=False))

    # R-PUX2-008: popup seeded from the live serialized active change document.
    assert (
        confirmed["seed"].rstrip("\n")
        == confirmed["expected_live_seed"].rstrip("\n")
    ), "R-PUX2-008: the popup must be seeded from the live serialized document"
    assert json.loads(confirmed["seed"]) == json.loads(seed)
    assert confirmed["calls"] == [edited], (
        "Confirm must route the edited text through load_text exactly once; "
        f"got {confirmed['calls']!r}"
    )
    # R-PUX2-009: Confirm updates the live JSON view & document without
    # overwriting the separate Paste Import buffer.
    assert json.loads(confirmed["live_view"]) == json.loads(edited), (
        "R-PUX2-009: Confirm must refresh #patch_json_view with edited JSON"
    )
    assert confirmed["buffer"] == seed, (
        "R-PUX2-009: Confirm must leave #patch_paste_text untouched"
    )
    # Cancel: zero load_text calls, live view & paste buffer unchanged (R-PUX2-010).
    assert cancelled["calls"] == [], (
        f"Cancel must not call load_text; got {cancelled['calls']!r}"
    )
    assert json.loads(cancelled["live_view"]) == json.loads(seed)
    assert cancelled["buffer"] == seed, (
        "Cancel must leave the paste buffer unchanged"
    )


def test_tc331_disable_guard_predicate_tracks_source_path(
    tmp_path: Path,
) -> None:
    """Edit JSON stays enabled across fresh -> file-backed -> paste (TC-331).

    Intent (TC-331, reconciled for R-PUX2-008 superseding R-TUI-053.5):
    live-seeded Edit JSON keeps ``#patch_edit_json_button`` enabled across the
    fresh (``None``) -> file load (``f.json``) -> subsequent paste (``None``)
    transitions while ``ChangeService.document.source_path`` still tracks each
    state accurately.

    Inc 15 (R-TST.150, R-TST.151, R-TST.154, R-TST.155, R-TST.163): the
    two reads wait through the shared wait for the load and the paste to
    reach the change document.
    """
    from textual.widgets import Button

    doc_path = _write_v2_document(
        tmp_path / "f.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )
    paste = _changeset_text(
        [{"type": "string", "address": "0x9", "value": "P"}]
    )

    async def _drive() -> dict[str, bool]:
        outcomes: dict[str, bool] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            button = app.query_one("#patch_edit_json_button", Button)

            outcomes["fresh_enabled"] = not button.disabled

            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await settled(
                pilot,
                lambda: (
                    app._change_service.document.source_path is not None
                    and app._change_service.document.source_path.name
                    == "f.json"
                ),
                "TC-331: the load of f.json reached the change document",
            )
            # R-PUX2-008: live-seeded Edit JSON stays enabled on file-backed docs.
            outcomes["file_enabled"] = not button.disabled

            _seed_via_paste(app, paste)
            await settled(
                pilot,
                lambda: app._change_service.document.source_path is None,
                "TC-331: the parsed paste reached the change document",
            )
            outcomes["paste_enabled"] = not button.disabled
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["fresh_enabled"] is True, (
        "a fresh (paste-authored/empty) document -> Edit JSON enabled"
    )
    assert outcomes["file_enabled"] is True, (
        "R-PUX2-008: a file-backed document (source_path not None) -> "
        "live-seeded Edit JSON stays enabled"
    )
    assert outcomes["paste_enabled"] is True, (
        "a subsequent paste (source_path None) -> Edit JSON remains enabled"
    )


# ===========================================================================
# US-068a (B-19a) — patch-editor change-set undo/redo through the surface
# (AT-068a, TC-344 / LLR-068a.3 + R-TUI-057.8)
# ===========================================================================


def _entry_addr_values(app: S19TuiApp) -> list[tuple[str, str]]:
    """Read the (address, value) columns of the rendered entries table.

    Columns 1 and 2 of ``#patch_doc_entries_table`` (kind, address, value,
    status, linkage). Reads the CONSUMER surface the real handler produced —
    so a restore assertion is byte/field-level (C-10), not "object changed".
    """
    from textual.coordinate import Coordinate
    from textual.widgets import DataTable

    table = app.query_one("#patch_doc_entries_table", DataTable)
    return [
        (
            str(table.get_cell_at(Coordinate(row, 1))),
            str(table.get_cell_at(Coordinate(row, 2))),
        )
        for row in range(table.row_count)
    ]


def test_at068a_undo_redo_roundtrip_through_surface(tmp_path: Path) -> None:
    """Undo restores the prior change-set; Redo re-applies it (AT-068a).

    Intent (AT-068a, US-068a / LLR-068a.2/.3, C-16 real click, C-10 content):
    with a paste-authored change-set (``source_path`` None → controls enabled)
    the operator adds an entry through the REAL Add button, then a REAL Undo
    click restores the pre-add change-set byte/field-for-field (the SPECIFIC
    prior entry — address AND value — not merely "the table re-rendered"), and
    a REAL Redo click re-applies the add. An empty-history Undo click on a
    fresh document is a no-op (boundary). Every mutation and Undo/Redo is driven
    by ``pilot.click`` on the shipped surface (no ``.focus()``, no direct
    service call).
    """
    paste = _changeset_text(
        [{"type": "string", "address": "0x200", "value": "REV_A"}]
    )

    async def _click(pilot: object, app: S19TuiApp, selector: str) -> None:
        """Open the control's current tab, scroll it into view and really click."""
        target = app.query_one(selector)
        homes = {a.id for a in target.ancestors if getattr(a, "id", None)}
        for pane, chip in (
            ("patch_win_json", "patch_tab_json"),
            ("patch_pane_inspector", "patch_tab_inspector"),
            ("patch_win_script", "patch_tab_script"),
        ):
            if pane in homes:
                await show_tab(pilot, chip)
        assert await click_visible(pilot, selector), f"click missed {selector}"
        await pilot.pause()

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()

            # Boundary: empty-history Undo on a fresh (empty) document is a
            # no-op — the real click must not crash and the table stays empty.
            await _click(pilot, app, "#patch_undo_button")
            outcomes["empty_undo_rows"] = _entry_addresses(app)

            # Paste-author a one-entry change-set (source_path None → enabled).
            _seed_via_paste(app, paste)
            # batch-97 Inc-4: the paste refresh now also rebuilds the JSON view
            # and stamp, so one fixed pause can land before the table re-render
            # (4/10 locally) — bounded poll, same as the _settled precedent.
            await _settled(
                pilot,
                lambda: bool(_entry_addr_values(app)),
                "pasted entry rendered in the entries table",
            )
            outcomes["after_paste"] = _entry_addr_values(app)

            # Add a second entry through the REAL Add button (surface mutation).
            _set_entry_inputs(app, address="0x300", bytes_text="DE AD")
            await _click(pilot, app, "#patch_entry_add_button")
            outcomes["after_add"] = _entry_addresses(app)

            # UNDO via the REAL button (C-16).
            await _click(pilot, app, "#patch_undo_button")
            outcomes["after_undo"] = _entry_addr_values(app)

            # REDO via the REAL button (C-16).
            await _click(pilot, app, "#patch_redo_button")
            outcomes["after_redo"] = _entry_addresses(app)
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["empty_undo_rows"] == [], (
        "an empty-history Undo must be a no-op (table stays empty)"
    )
    assert outcomes["after_paste"] == [("0x200", "REV_A")]
    assert outcomes["after_add"] == ["0x200", "0x300"], (
        f"the real Add must append 0x300, got {outcomes['after_add']!r}"
    )
    assert outcomes["after_undo"] == [("0x200", "REV_A")], (
        "Undo must restore the pre-add change-set byte/field-for-field "
        f"(0x200='REV_A' only), got {outcomes['after_undo']!r}"
    )
    assert outcomes["after_redo"] == ["0x200", "0x300"], (
        f"Redo must re-apply the add (0x300 back), got {outcomes['after_redo']!r}"
    )


def test_tc344_undo_redo_disabled_for_file_backed_document(
    tmp_path: Path,
) -> None:
    """Undo/Redo stay ENABLED for a file-backed doc (TC-344, R-TUI-057.8).

    Intent (TC-344, US-068a / R-TUI-057.8, D10-23): the old LLR-068a.4 A-01
    data-loss guard is dropped — after a FILE load (``source_path is not None``)
    the Undo and Redo controls stay ENABLED so a change made to a file-backed
    document can be undone; for a paste-authored document (``source_path is
    None``) both controls are ENABLED too. Both document kinds are asserted in
    ONE node so the always-enabled contract (every document) is pinned, not a
    constant for one fixture.
    """
    from textual.widgets import Button

    doc_path = _write_v2_document(
        tmp_path / "loaded.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )
    paste = _changeset_text(
        [{"type": "string", "address": "0x222", "value": "PASTED"}]
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # (a) FILE-backed document → source_path not None → still enabled.
            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["file_source"] = (
                app._change_service.document.source_path is not None
            )
            outcomes["undo_enabled_when_file"] = not app.query_one(
                "#patch_undo_button", Button
            ).disabled
            outcomes["redo_enabled_when_file"] = not app.query_one(
                "#patch_redo_button", Button
            ).disabled

            # (b) PASTE-authored document → source_path None → enabled.
            _seed_via_paste(app, paste)
            await settled(
                pilot,
                lambda: app._change_service.document.source_path is None,
                "the parsed paste replaced the file-backed document",
            )
            outcomes["paste_source_none"] = (
                app._change_service.document.source_path is None
            )
            outcomes["undo_enabled_when_paste"] = not app.query_one(
                "#patch_undo_button", Button
            ).disabled
            outcomes["redo_enabled_when_paste"] = not app.query_one(
                "#patch_redo_button", Button
            ).disabled
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["file_source"] is True
    assert outcomes["undo_enabled_when_file"] is True, (
        "Undo must be ENABLED when a file-backed document is loaded (R-TUI-057.8)"
    )
    assert outcomes["redo_enabled_when_file"] is True, (
        "Redo must be ENABLED when a file-backed document is loaded (R-TUI-057.8)"
    )
    assert outcomes["paste_source_none"] is True
    assert outcomes["undo_enabled_when_paste"] is True, (
        "Undo must be ENABLED for a paste-authored document"
    )
    assert outcomes["redo_enabled_when_paste"] is True, (
        "Redo must be ENABLED for a paste-authored document"
    )


# ===========================================================================
# US-068b (B-19b) — per-entry JSON edit popup (AT-068b + TC-341/342/343/345)
# ===========================================================================


def _make_paste_service(entries: list[dict]) -> "object":
    """Return a paste-authored ``ChangeService`` seeded with ``entries``.

    Loads the entries through the real ``load_text`` paste seam so
    ``source_path`` stays ``None`` (paste-authored) — the per-entry-JSON edit
    is enabled for every document (R-TUI-058.6).
    """
    service = change_service_module.ChangeService()
    result = service.load_text(_changeset_text(entries))
    assert result.ok, f"fixture paste failed to parse: {result.issues!r}"
    return service


def test_tc341_entry_seed_json_is_single_entry_scoped_to_index(
    tmp_path: Path,
) -> None:
    """The per-entry seed is entry i's JSON only, scoped to the index (TC-341).

    Intent (TC-341, US-068b / LLR-068b.1/.2, white-box): ``entry_seed_json``
    returns a SINGLE wire entry object (no ``entries`` array — distinct from
    batch-37's whole-set seed) for the selected index; first / middle / last
    indices each seed their own entry's address, so the control is
    selection-scoped, not fixed to entry 0.
    """
    service = _make_paste_service(
        [
            {"type": "string", "address": "0x200", "value": "REV_A"},
            {"type": "bytes", "address": "0x300", "bytes": "DE AD"},
            {"type": "string", "address": "0x400", "value": "REV_C"},
        ]
    )
    seeds = [json.loads(service.entry_seed_json(i)) for i in range(3)]
    # Each seed is one entry OBJECT, not a whole-set document (no "entries").
    assert all(
        isinstance(seed, dict) and "entries" not in seed for seed in seeds
    ), f"each seed must be a single entry object, got {seeds!r}"
    assert [seed["address"] for seed in seeds] == ["0x200", "0x300", "0x400"], (
        f"the seed must be scoped to the selected index, got {seeds!r}"
    )
    assert seeds[1] == {"type": "bytes", "address": "0x300", "bytes": "DE AD"}


def test_tc342_edit_entry_json_mutates_only_the_selected_index(
    tmp_path: Path,
) -> None:
    """Confirming an edited entry i mutates only entry i (TC-342).

    Intent (TC-342, US-068b / LLR-068b.3, white-box): ``edit_entry_json`` on
    index 1 of a 3-entry document replaces ONLY that entry — entries 0 and 2
    remain the SAME objects (byte-identical), entry 1 reflects the edit.
    """
    service = _make_paste_service(
        [
            {"type": "string", "address": "0x200", "value": "REV_A"},
            {"type": "bytes", "address": "0x300", "bytes": "DE AD"},
            {"type": "string", "address": "0x400", "value": "REV_C"},
        ]
    )
    before = list(service.document.entries)
    result = service.edit_entry_json(
        1, json.dumps({"type": "bytes", "address": "0x300", "bytes": "BE EF"})
    )
    assert result.ok, f"a valid per-entry edit must succeed: {result.issues!r}"
    after = service.document.entries
    # Siblings are the IDENTICAL objects — not merely equal (no rebuild).
    assert after[0] is before[0], "entry 0 must be untouched (same object)"
    assert after[2] is before[2], "entry 2 must be untouched (same object)"
    assert after[1] is not before[1], "entry 1 must be replaced"
    assert after[1].encoded_bytes == (0xBE, 0xEF), (
        f"entry 1 must reflect the edited bytes, got {after[1].encoded_bytes!r}"
    )


def test_tc343_edit_entry_json_rejects_malformed_without_mutation(
    tmp_path: Path,
) -> None:
    """Malformed JSON is rejected through the validated route, no mutation (TC-343).

    Intent (TC-343, US-068b / LLR-068b.3, white-box, C-17): a malformed
    Confirm is routed through the validated ``parse_change_document`` seam
    (mirrors batch-37 — no direct-bypass write), so it comes back non-``ok``
    with a collected ``MF-JSON-PARSE`` finding and leaves every entry
    untouched. A markup-bearing string value edits successfully and is stored
    literally (no crash, no markup interpretation).
    """
    service = _make_paste_service(
        [
            {"type": "string", "address": "0x200", "value": "REV_A"},
            {"type": "bytes", "address": "0x300", "bytes": "DE AD"},
        ]
    )
    before = list(service.document.entries)
    # (a) Malformed JSON -> rejected, no mutation.
    bad = service.edit_entry_json(0, '{"type": "bytes", "address": ')
    assert bad.ok is False, "malformed JSON must be rejected"
    assert any(issue.code == "MF-JSON-PARSE" for issue in bad.issues), (
        f"a malformed edit must surface MF-JSON-PARSE, got {bad.issues!r}"
    )
    assert service.document.entries[0] is before[0], "entry 0 must be untouched"
    assert service.document.entries[1] is before[1], "entry 1 must be untouched"
    # (b) A markup-bearing string value is stored literally (C-17, no crash).
    ok = service.edit_entry_json(
        0,
        json.dumps(
            {"type": "string", "address": "0x200", "value": "[red]x[/red]"}
        ),
    )
    assert ok.ok, f"a markup-bearing value must edit safely: {ok.issues!r}"
    assert service.document.entries[0].value == "[red]x[/red]", (
        "the hostile value must be stored verbatim, not interpreted"
    )


def test_at068b_per_entry_json_popup_edits_only_selected_entry(
    tmp_path: Path,
) -> None:
    """Per-entry JSON popup opens for the selected entry; confirm edits it only (AT-068b).

    Intent (AT-068b, US-068b / LLR-068b.1/.2/.3, C-16 real click, C-10
    content): with a paste-authored 3-entry change-set the operator selects the
    MIDDLE entry (index 1, i != 0 to prove scoping), a REAL ``pilot.click`` on
    the NEW ``#patch_entry_edit_json_button`` (distinct from the whole-set
    ``#patch_edit_json_button`` and the field-populate
    ``#patch_entry_edit_button``) opens the per-entry popup SEEDED WITH A
    SINGLE ENTRY (entry 1's JSON only — no ``entries`` array, distinguishing it
    from batch-37's whole-set popup), the operator edits + Confirms, and the
    entries table (the CONSUMER the real handler produced) shows ONLY entry 1
    changed while entries 0 and 2 are byte-identical.
    """
    from textual.widgets import Button, DataTable, TextArea

    from s19_app.tui.screens import EntryJsonScreen

    paste = _changeset_text(
        [
            {"type": "string", "address": "0x200", "value": "REV_A"},
            {"type": "bytes", "address": "0x300", "bytes": "DE AD"},
            {"type": "string", "address": "0x400", "value": "REV_C"},
        ]
    )

    async def _click_entry_json(pilot: object, app: S19TuiApp) -> None:
        """Open Inspector, scroll to the per-entry button and really click it."""
        await show_tab(pilot, "patch_tab_inspector")
        assert await click_visible(pilot, "#patch_entry_edit_json_button")
        await pilot.pause()

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            _seed_via_paste(app, paste)
            expected_before = [("0x200", "REV_A"), ("0x300", "DE AD"), ("0x400", "REV_C")]
            await _settled(
                pilot,
                lambda: _entry_addr_values(app) == expected_before,
                "three pasted rows rendered before selecting the middle entry",
            )
            outcomes["before"] = _entry_addr_values(app)

            # Select the MIDDLE entry (index 1 -> 0x300); i != 0 proves scoping.
            table = app.query_one("#patch_doc_entries_table", DataTable)
            table.move_cursor(row=1)
            await pilot.pause()
            assert table.cursor_row == 1, table.cursor_row

            # REAL click -> the per-entry popup (C-16).
            await _click_entry_json(pilot, app)
            outcomes["is_entry_popup"] = isinstance(app.screen, EntryJsonScreen)
            seed = app.screen.query_one("#entry_json_text", TextArea).text
            parsed = json.loads(seed)
            outcomes["seed_is_single_entry"] = (
                isinstance(parsed, dict) and "entries" not in parsed
            )
            outcomes["seed_address"] = parsed.get("address")

            # Edit entry 1's JSON (DE AD -> BE EF) and Confirm.
            app.screen.query_one(
                "#entry_json_text", TextArea
            ).text = json.dumps(
                {"type": "bytes", "address": "0x300", "bytes": "BE EF"}
            )
            app.screen.query_one("#entry_json_confirm", Button).press()
            await pilot.pause()
            outcomes["after"] = _entry_addr_values(app)
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["is_entry_popup"], (
        "the per-entry control must open EntryJsonScreen (not the whole-set popup)"
    )
    assert outcomes["seed_is_single_entry"], (
        "the popup must be seeded with a SINGLE entry (no 'entries' array), "
        "distinct from batch-37's whole-set ChangeSetJsonScreen"
    )
    assert outcomes["seed_address"] == "0x300", (
        f"the seed must be the SELECTED entry (0x300), got {outcomes['seed_address']!r}"
    )
    before = outcomes["before"]
    after = outcomes["after"]
    assert after[0] == before[0], (
        f"entry 0 (0x200) must be byte-identical, got {after[0]!r}"
    )
    assert after[2] == before[2], (
        f"entry 2 (0x400) must be byte-identical, got {after[2]!r}"
    )
    assert after[1] == ("0x300", "BE EF"), (
        f"only entry 1 (0x300) must change to BE EF, got {after[1]!r}"
    )
    assert before[1] == ("0x300", "DE AD")


def test_tc345_entry_edit_json_disabled_for_file_backed_document(
    tmp_path: Path,
) -> None:
    """The per-entry JSON control stays ENABLED for a file-backed doc (TC-345).

    Intent (TC-345, US-068b / R-TUI-058.6, D10-23): the old LLR-068b.4 A-01
    data-loss guard is dropped — after a FILE load (``source_path is not None``)
    the ``#patch_entry_edit_json_button`` stays ENABLED so a per-entry edit can
    be applied and undone for a file-backed document; for a paste-authored
    document (``source_path is None``) it is ENABLED too. Both document kinds
    are asserted in ONE node to pin the always-enabled contract (every
    document).
    """
    from textual.widgets import Button

    doc_path = _write_v2_document(
        tmp_path / "loaded.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )
    paste = _changeset_text(
        [{"type": "string", "address": "0x222", "value": "PASTED"}]
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)

            # (a) FILE-backed document -> source_path not None -> still enabled.
            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["file_source"] = (
                app._change_service.document.source_path is not None
            )
            outcomes["enabled_when_file"] = not app.query_one(
                "#patch_entry_edit_json_button", Button
            ).disabled

            # (b) PASTE-authored document -> source_path None -> enabled.
            _seed_via_paste(app, paste)
            await settled(
                pilot,
                lambda: app._change_service.document.source_path is None,
                "the parsed paste replaced the file-backed document",
            )
            outcomes["paste_source_none"] = (
                app._change_service.document.source_path is None
            )
            outcomes["enabled_when_paste"] = not app.query_one(
                "#patch_entry_edit_json_button", Button
            ).disabled
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["file_source"] is True
    assert outcomes["enabled_when_file"] is True, (
        "the per-entry JSON control must be ENABLED for a file-backed document "
        "(R-TUI-058.6)"
    )
    assert outcomes["paste_source_none"] is True
    assert outcomes["enabled_when_paste"] is True, (
        "the per-entry JSON control must be ENABLED for a paste-authored document"
    )


def test_r_tui_058_6_per_entry_json_works_for_file_backed_document(
    tmp_path: Path,
) -> None:
    """The per-entry JSON popup opens and edits a file-backed doc (R-TUI-058.6).

    Intent (R-TUI-058.6, D10-23): the old LLR-068b.4 guard refused to push the
    per-entry popup for a file-backed document; D10-23 drops it. After a FILE
    load the operator opens the per-entry JSON popup for the loaded entry,
    edits it, and Confirms — the change document (read via the entries table)
    reflects ONLY that entry's edit, so a file-backed document's per-entry edit
    works end-to-end (and is itself an undoable history step, R-TUI-057.1).
    """
    from textual.widgets import Button, TextArea

    from s19_app.tui.screens import EntryJsonScreen

    doc_path = _write_v2_document(
        tmp_path / "loaded.json",
        [{"type": "bytes", "address": "0x100", "bytes": "AA BB"}],
    )

    async def _drive() -> dict[str, object]:
        outcomes: dict[str, object] = {}
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(160, 50)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            _set_entry_inputs(app, path_text=str(doc_path))
            panel.request_action("load_doc")
            await pilot.pause()
            outcomes["file_source"] = (
                app._change_service.document.source_path is not None
            )

            # Drive the handler directly: the popup must OPEN (the old
            # LLR-068b.4 guard refused it with a status line).
            panel.post_message(PatchEditorPanel.EntryEditJsonRequested(0))
            await _settled(
                pilot,
                lambda: isinstance(app.screen, EntryJsonScreen),
                "per-entry JSON popup for a file-backed document",
            )
            outcomes["popup_opens"] = isinstance(app.screen, EntryJsonScreen)
            seed = app.screen.query_one("#entry_json_text", TextArea).text
            outcomes["seed_address"] = json.loads(seed)["address"]

            app.screen.query_one("#entry_json_text", TextArea).text = json.dumps(
                {"type": "bytes", "address": "0x100", "bytes": "BE EF"}
            )
            app.screen.query_one("#entry_json_confirm", Button).press()
            await _settled(
                pilot,
                lambda: not isinstance(app.screen, EntryJsonScreen),
                "per-entry JSON popup dismiss",
            )
            outcomes["after"] = _entry_addr_values(app)
        return outcomes

    outcomes = asyncio.run(_drive())
    assert outcomes["file_source"] is True, "the doc must be file-backed"
    assert outcomes["popup_opens"] is True, (
        "the per-entry JSON popup must open for a file-backed document "
        "(R-TUI-058.6)"
    )
    assert outcomes["seed_address"] == "0x100", (
        f"the popup must seed the loaded entry, got {outcomes['seed_address']!r}"
    )
    assert outcomes["after"] == [("0x100", "BE EF")], (
        f"the confirmed per-entry edit must change only the loaded entry, "
        f"got {outcomes['after']!r}"
    )
