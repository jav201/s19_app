"""Batch-100 increment 5 — Save project saves the image you see (HLR-167).

Covers HLR-167 / LLR-167.1–LLR-167.8 (PH-1, D1, R-PC):

  - TC-B100-14 — LLR-167.1: the emit decision is made on DATA. The change
    document is re-derived onto a copy of the source image; Save project
    emits iff that data differs from the source's. A check document never
    counts; ``image_differs_from_source`` is only the fast path into the
    comparison; deciding writes nothing to the session map.
  - TC-B100-15 — LLR-167.2: ``_handle_save_dialog`` emits through the
    split (32 bytes per line, the source's S0, the landed image becomes the
    active variant) or byte-copies the source; MAC and A2L stay copies.
  - TC-B100-16 — LLR-167.3: the status of an emitting save names how many
    document entries the image carries and how many this save applied.
  - TC-B100-17 — LLR-167.4: a blocked re-derive refuses the whole save
    (0 files, 0 folders); an emit that returns ``ok=False`` writes no
    manifest and leaves no folder.
  - TC-B100-58 — LLR-167.5: ``mark_saved`` / ``differs_from_last_saved``
    and the three writers of the record (load, save-back, Save project).
  - TC-B100-59 — LLR-167.6: the save plan — Inc 5 rows (fresh, open
    project, pending patch, refused): the plan's rows equal the written
    tree by full path and action; planning writes 0 bytes and hashes no
    payload; ``project_gather_service`` gains no ``changes`` import.
  - TC-B100-69 — LLR-167.7: ``rederive_for_save`` writes 0 bytes into the
    session map; ``save_patched`` composed of the split writes the bytes
    the pre-split write path wrote, for 4 documents; SEC-4 (LED .56): a
    save-back with a junction project open leaves 0 entries in the other
    work area.
  - TC-B100-70 — LLR-167.8: a refused Save project keeps the Patch Editor's
    dirty flag set. Inc 8a: a Save project that wrote the editor's document
    clears it (the Inc 5 not-written arm is re-pinned as the positive arm);
    a failed document write, a file-backed document (copied, or recorded as
    on disk on the natural path) and unparsed paste text keep it set.
  - TC-B100-59 Inc 8a arms — the document row, the open-project carry of
    ``active_document`` in the plan's keys, the merge row.
  - AT-B100-05 — HLR-167 black-box: a pending patch, Save project by keys
    through the current dialog, reopen in a fresh app — the project image
    read by the independent reader equals source + patch.

Byte oracles: ``tests/support/independent_reader.py`` (never the app's own
loader) and raw file bytes.
"""
from __future__ import annotations

import ast
import asyncio
import hashlib
import json
import os
import shutil
import sys
from pathlib import Path

import pytest
from textual.widgets import Label

import s19_app.tui.app as app_module
import s19_app.tui.services.change_service as change_service_module
import s19_app.tui.workspace as workspace_module
from s19_app.tui.app import S19TuiApp
from s19_app.tui.changes.io import emit_s19_from_mem_map
from s19_app.tui.changes.model import DISPOSITION_APPLIED
from s19_app.tui.changes.model import DISPOSITION_BLOCKED
from s19_app.tui.screens import SaveProjectScreen
from s19_app.tui.screens_directionb import PatchEditorPanel
from s19_app.tui.services import project_gather_service as gather_module
from s19_app.tui.services.change_service import ChangeService
from s19_app.tui.services.project_gather_service import PROJECT_CHECKS_DIR
from s19_app.tui.workspace import WORKAREA_DIRNAME
from s19_app.tui.workspace import WORKAREA_PATCHES
from s19_app.tui.workspace import WORKAREA_SUBDIR

from tests import b97_fixtures
from tests.support import b100_links
from tests.support import b100_save_dialog as sd
from tests.support import b100_projects as projects
from tests.support.b100_load_dialog import highlight_row, is_load_dialog
from tests.support import b100_projects
from tests.support.independent_reader import read_hex
from tests.support.independent_reader import read_s19
from tests.support.b100_workers import settle_workers
from tests.support.b103_inc8_p import click_visible, show_tab

ROOT = Path(__file__).resolve().parents[1]
CASE01_DIR = ROOT / "examples" / "case_01_basic_valid"
CASE02_S19 = ROOT / "examples" / "case_02_gaps_and_patch_targets" / "firmware.s19"

#: The acceptance patch (HLR-167's observable outcome).
PATCH_ADDRESS = 0x8000007C
PATCH_BYTES = (0xDE, 0xAD, 0xBE, 0xEF)
#: A second, non-overlapping entry inside case_01's image.
SECOND_ADDRESS = 0x80000060
SECOND_BYTES = (0xAA,)


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _workarea(base: Path) -> Path:
    return base / WORKAREA_DIRNAME / WORKAREA_SUBDIR


def _copy_case01(tmp_path: Path, *names: str) -> Path:
    """Scratch copies of case_01 files; returns their folder."""
    folder = tmp_path / "sources"
    folder.mkdir(parents=True, exist_ok=True)
    for name in names or ("firmware.s19",):
        shutil.copy2(CASE01_DIR / name, folder / name)
    return folder


def _source_data() -> dict:
    return read_s19(CASE01_DIR / "firmware.s19").data


def _patched(data: dict, address: int, run) -> dict:
    out = dict(data)
    for offset, byte in enumerate(run):
        out[address + offset] = byte
    return out


def _differing(left: dict, right: dict) -> list:
    return sorted(
        address
        for address in set(left) | set(right)
        if left.get(address) != right.get(address)
    )


def _s19_data_record_lengths(path: Path) -> list:
    """Data bytes per S1/S2/S3 record, parsed from the raw text."""
    widths = {"S1": 2, "S2": 3, "S3": 4}
    lengths = []
    for line in path.read_text(encoding="ascii").splitlines():
        kind = line[:2]
        if kind in widths:
            lengths.append(int(line[2:4], 16) - widths[kind] - 1)
    return lengths


def _tree_digests(root: Path) -> dict:
    if not root.exists():
        return {}
    return {
        str(p.resolve()).casefold(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


async def _wait_for(pilot, predicate, description: str, attempts: int = 200) -> None:
    for _ in range(attempts):
        if predicate():
            return
        await pilot.pause()
    raise AssertionError(f"timed out waiting for {description}")


def _status_text(app: S19TuiApp) -> str:
    return str(app.query_one("#log_line_4", Label).render())


def _painted_log(app: S19TuiApp) -> str:
    """The four painted log-strip lines, joined (oldest first)."""
    return "\n".join(
        str(app.query_one(f"#log_line_{i}", Label).render()) for i in (1, 2, 3, 4)
    )


def _payload(app: S19TuiApp, name: str):
    return app_module.SaveProjectPayload(
        parent_folder=str(app.workarea), project_name=name
    )


async def _load_image(pilot, app: S19TuiApp, path: Path) -> None:
    app.load_selected_file(path)
    await _wait_for(
        pilot,
        lambda: app.current_file is not None
        and app.current_file.path.name == path.name,
        f"the load of {path.name}",
    )


async def _load_project(pilot, app: S19TuiApp, name: str) -> None:
    app._handle_load_project(name)
    await settle_workers(pilot)
    await _wait_for(
        pilot,
        lambda: app.current_project == name and app.current_file is not None,
        f"the project load of {name}",
    )


def _apply(app: S19TuiApp):
    loaded = app.current_file
    return app._change_service.apply(
        loaded.mem_map, loaded.ranges, loaded.mac_records, None
    )


def _add(app: S19TuiApp, address: int, run) -> None:
    app._change_service.add_entry(
        f"0x{address:08X}", "", " ".join(f"{byte:02X}" for byte in run)
    )


async def _save_back(pilot, app: S19TuiApp, filename: str) -> None:
    """The app's own save-back handler (the panel's decision message)."""
    app.on_patch_editor_panel_save_back_decision(
        PatchEditorPanel.SaveBackDecision(filename, 32, output_format="s19")
    )
    await _wait_for(
        pilot,
        lambda: "Saved + verified" in _painted_log(app)
        or "not saved" in _painted_log(app).lower(),
        "the save-back outcome",
    )


async def _save(pilot, app: S19TuiApp, name: str) -> None:
    app._handle_save_dialog(_payload(app, name))
    await settle_workers(pilot)  # Inc 12b Q6 (census A6): the Save commits from a worker


class _TrapDict(dict):
    """A session map that counts writes and can forbid iteration."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.writes = 0
        self.forbid_iteration = False

    def __setitem__(self, key, value) -> None:
        self.writes += 1
        super().__setitem__(key, value)

    def _guard(self) -> None:
        if self.forbid_iteration:
            raise AssertionError("the session map was iterated")

    def __iter__(self):
        self._guard()
        return super().__iter__()

    def keys(self):
        self._guard()
        return super().keys()

    def items(self):
        self._guard()
        return super().items()

    def values(self):
        self._guard()
        return super().values()


def _small_image() -> tuple:
    """A two-range image as a trap map plus its ranges."""
    data = {0x1000 + i: i for i in range(16)}
    data.update({0x2000 + i: 0x40 + i for i in range(8)})
    return _TrapDict(data), [(0x1000, 0x1010), (0x2000, 0x2008)]


# ---------------------------------------------------------------------------
# TC-B100-14 — LLR-167.1: the emit decision is made on data
# ---------------------------------------------------------------------------


def _decide(tmp_path: Path, scenario) -> tuple:
    """Load case_01, run ``scenario(app, pilot)`` (async), then return the
    pre-check value and the decision (emit, refusal)."""
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test() as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await scenario(app, pilot)
            mem_map = app.current_file.mem_map
            pre = app._change_service.image_differs_from_source(mem_map)
            before = dict(mem_map)
            step = app._decide_project_image()
            unchanged = dict(mem_map) == before
        return pre, step.emit, step.refusal, unchanged

    return asyncio.run(_drive())


def test_tc_b100_14_no_entry_copies(tmp_path: Path) -> None:
    """Empty document, unchanged image → copy (QC-3 empty)."""

    async def scenario(app, pilot) -> None:
        assert not app._change_service.document.entries

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (pre, emit, refusal) == (False, False, None)


def test_tc_b100_14_new_bytes_emit(tmp_path: Path) -> None:
    """A change entry writing new bytes, applied → emit."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        assert _apply(app).counts[DISPOSITION_APPLIED] == 1

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (pre, emit, refusal) == (True, True, None)


def test_tc_b100_14_same_bytes_copy(tmp_path: Path) -> None:
    """An entry that writes the bytes already there → copy (P-38: the
    round-2 rule emitted a byte-different ``_1`` file here)."""
    same = tuple(_source_data()[0x80000070 + i] for i in range(4))

    async def scenario(app, pilot) -> None:
        _add(app, 0x80000070, same)
        assert _apply(app).counts[DISPOSITION_APPLIED] == 1

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (emit, refusal) == (False, None), (pre, emit, refusal)


def test_tc_b100_14_check_document_copies(tmp_path: Path) -> None:
    """A check document with entries never counts → copy, never a refusal
    (P-37: the round-2 rule re-derived it and every entry was blocked)."""

    async def scenario(app, pilot) -> None:
        doc = b97_fixtures.baseline_check(app.workarea / WORKAREA_PATCHES)
        result = app._change_service.load(str(doc), app.base_dir)
        assert result.ok, result.message
        assert app._change_service.document.kind == "check"
        assert app._change_service.document.entries

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (emit, refusal) == (False, None), (pre, emit, refusal)


def test_tc_b100_14_applied_then_undone_copies(tmp_path: Path) -> None:
    """Applied, then the entry undone (the image still holds the applied
    bytes): the pre-check is true, the comparison runs, the re-derived
    data equals the source → copy."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        app._change_service.undo()
        assert not app._change_service.document.entries

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (pre, emit, refusal) == (True, False, None)


def test_tc_b100_14_unapplied_entry_emits(tmp_path: Path) -> None:
    """Only an unapplied change entry writing new bytes: the pre-check is
    false, the comparison still runs → emit."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (pre, emit, refusal) == (False, True, None)


def test_tc_b100_14_save_back_then_emit(tmp_path: Path) -> None:
    """Save-back, then the decision: pre-check true → emit."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        await _save_back(pilot, app, "firmware.s19")
        assert "Saved + verified" in _painted_log(app)

    pre, emit, refusal, _ = _decide(tmp_path, scenario)
    assert (pre, emit, refusal) == (True, True, None)


def test_tc_b100_14_deciding_writes_nothing(tmp_path: Path) -> None:
    """0 writes to the session map while deciding (the trap map is the
    session map from before the apply, so the journal binds to it)."""

    async def scenario(app, pilot) -> None:
        trap = _TrapDict(app.current_file.mem_map)
        app.current_file.mem_map = trap
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        _add(app, SECOND_ADDRESS, SECOND_BYTES)
        trap.writes = 0

    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test() as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await scenario(app, pilot)
            trap = app.current_file.mem_map
            step = app._decide_project_image()
        return step.emit, trap.writes

    emit, writes = asyncio.run(_drive())
    assert emit is True
    assert writes == 0, f"deciding wrote {writes} bytes into the session map"


# ---------------------------------------------------------------------------
# TC-B100-15 — LLR-167.2: emit through the split, or copy the source
# ---------------------------------------------------------------------------


def _save_session(
    tmp_path: Path, scenario, name: str = "P1", statuses: list | None = None
) -> tuple:
    """Load case_01, run ``scenario``, Save project ``name``; return the
    app's status lines, the project folder and the current variant id.
    ``statuses``, when given, collects the FULL message of every
    ``set_status`` call: the log line is capped at the terminal width, so a
    long work-area path clips it."""
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        if statuses is not None:
            real_set_status = app.set_status

            def _capture(message, *args, **kwargs):
                statuses.append(str(message))
                return real_set_status(message, *args, **kwargs)

            app.set_status = _capture
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await scenario(app, pilot)
            await _save(pilot, app, name)
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to")
                or "NOT saved" in _status_text(app)
                or "Manifest verify MISMATCH" in _status_text(app),
                "the Save project outcome",
            )
            variant = app.current_file.variant_id
        return list(app.log_lines), app.workarea / name, variant

    return asyncio.run(_drive())


def test_tc_b100_15_patched_s19_is_emitted(tmp_path: Path) -> None:
    """A patched S19 → the project image is source + document (0 differing
    addresses), every data record ≤ 32 bytes, the S0 equal to the
    source's; the landed image is the active variant."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    lines, project, variant = _save_session(tmp_path, scenario)
    image = project / "firmware.s19"
    written = read_s19(image)
    assert written.errors == [], written.errors
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(written.data, expected) == []
    lengths = _s19_data_record_lengths(image)
    assert lengths and max(lengths) <= 32 and max(lengths) > 16, lengths
    assert written.header == read_s19(CASE01_DIR / "firmware.s19").header
    assert variant == "firmware"
    # Inc 8a re-pin (LLR-170.2, E4 integration RP-3): the pasted document
    # is now written into the project as patches/changes.json; still one
    # image, no other file.
    assert sorted(
        p.relative_to(project).as_posix() for p in project.rglob("*") if p.is_file()
    ) == [
        "firmware.s19",
        "patches/changes.json",
        "project.json",
    ]


def test_tc_b100_15_check_document_only_copies(tmp_path: Path) -> None:
    """Check document only → byte copy (0 differing bytes) + the document
    under ``checks/``, 0 refusals (the TC-700 pattern)."""

    async def scenario(app, pilot) -> None:
        doc = b97_fixtures.baseline_check(app.workarea / WORKAREA_PATCHES)
        assert app._change_service.load(str(doc), app.base_dir).ok

    lines, project, _ = _save_session(tmp_path, scenario)
    assert not any("NOT saved" in line for line in lines), lines
    assert (project / "firmware.s19").read_bytes() == (
        CASE01_DIR / "firmware.s19"
    ).read_bytes()
    assert (project / PROJECT_CHECKS_DIR / "baseline.chk.json").is_file()


def test_tc_b100_15_unchanged_document_copies(tmp_path: Path) -> None:
    """A change entry that writes the bytes already there → byte copy,
    0 new variants."""
    same = tuple(_source_data()[0x80000070 + i] for i in range(4))

    async def scenario(app, pilot) -> None:
        _add(app, 0x80000070, same)
        _apply(app)

    lines, project, _ = _save_session(tmp_path, scenario)
    assert (project / "firmware.s19").read_bytes() == (
        CASE01_DIR / "firmware.s19"
    ).read_bytes()
    primaries = [p.name for p in project.iterdir() if p.suffix == ".s19"]
    assert primaries == ["firmware.s19"], primaries


def test_tc_b100_15_entry_removed_after_apply_is_absent(tmp_path: Path) -> None:
    """Two entries applied, one removed → the saved image holds only the
    remaining one; the removed address holds the source byte."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _add(app, SECOND_ADDRESS, SECOND_BYTES)
        assert _apply(app).counts[DISPOSITION_APPLIED] == 2
        app._change_service.remove_entry(f"0x{SECOND_ADDRESS:08X}")

    _, project, _ = _save_session(tmp_path, scenario)
    written = read_s19(project / "firmware.s19").data
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(written, expected) == []


def _hex_line(address: int, data: bytes, record_type: int = 0) -> str:
    body = bytes([len(data), (address >> 8) & 0xFF, address & 0xFF, record_type]) + data
    return ":" + (body + bytes([(-sum(body)) & 0xFF])).hex().upper()


def test_tc_b100_15_patched_hex_is_emitted(tmp_path: Path) -> None:
    """A patched Intel HEX source → 0 differing addresses."""
    src = tmp_path / "sources" / "image.hex"
    src.parent.mkdir(parents=True)
    source = {0x1000 + i: i for i in range(32)}
    src.write_text(
        "\n".join(
            [
                _hex_line(0x1000, bytes(range(16))),
                _hex_line(0x1010, bytes(range(16, 32))),
                ":00000001FF",
            ]
        )
        + "\n",
        encoding="ascii",
    )

    async def _drive() -> Path:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            _add(app, 0x1004, (0xAA, 0xBB))
            _apply(app)
            await _save(pilot, app, "H1")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the HEX Save project",
            )
        return app.workarea / "H1"

    project = asyncio.run(_drive())
    written = read_hex(project / "image.hex")
    assert written.errors == [], written.errors
    assert _differing(written.data, _patched(source, 0x1004, (0xAA, 0xBB))) == []


def test_tc_b100_15_mac_and_a2l_stay_byte_copies(tmp_path: Path) -> None:
    """A project holding S19 + MAC + A2L, patched and saved as another
    project → the image emitted, the MAC and the A2L byte-identical."""
    base = tmp_path / "app"

    async def _drive() -> Path:
        app = S19TuiApp(base_dir=base)
        p1 = app.workarea / "P1"
        p1.mkdir(parents=True)
        for name in ("firmware.s19", "firmware.mac", "firmware.a2l"):
            shutil.copy2(CASE01_DIR / name, p1 / name)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_project(pilot, app, "P1")
            assert app.current_file.mac_path is not None
            assert app.current_a2l_path is not None
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)
            await _save(pilot, app, "P2")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the P2 save",
            )
        return app.workarea / "P2"

    p2 = asyncio.run(_drive())
    for name in ("firmware.mac", "firmware.a2l"):
        assert (p2 / name).read_bytes() == (CASE01_DIR / name).read_bytes(), name
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(read_s19(p2 / "firmware.s19").data, expected) == []


def test_tc_b100_15_save_back_then_save_project_keeps_the_patch(
    tmp_path: Path,
) -> None:
    """Save-back, then Save project → the patch is in the project image
    (A-08: deciding on ``differs_from_last_saved`` would copy the
    unpatched source here, because the save-back recorded the state)."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        await _save_back(pilot, app, "firmware.s19")
        assert not app._change_service.differs_from_last_saved(
            app.current_file.mem_map
        )

    _, project, _ = _save_session(tmp_path, scenario)
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(read_s19(project / "firmware.s19").data, expected) == []


def test_tc_b100_15_clashing_name_lands_as_the_next_variant(tmp_path: Path) -> None:
    """The target already holds a DIFFERENT ``firmware.s19`` → the patched
    image lands as ``firmware_1.s19`` and becomes the active variant; the
    existing file is untouched."""
    base = tmp_path / "app"
    existing = CASE02_S19.read_bytes()

    async def scenario(app, pilot) -> None:
        target = app.workarea / "P1"
        target.mkdir(parents=True)
        (target / "firmware.s19").write_bytes(existing)
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    _, project, variant = _save_session(tmp_path, scenario)
    assert (project / "firmware.s19").read_bytes() == existing
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(read_s19(project / "firmware_1.s19").data, expected) == []
    assert variant == "firmware_1"
    manifest = (project / "project.json").read_text(encoding="utf-8")
    assert '"active_variant": "firmware_1"' in manifest, manifest


# ---------------------------------------------------------------------------
# TC-B100-16 — LLR-167.3: the status names the entries the image carries
# ---------------------------------------------------------------------------


def test_tc_b100_16_one_applied_entry(tmp_path: Path) -> None:
    """1 applied entry → the status carries 1 entry and 0 applied by this
    save; the verify line names it through ``save_back_status_suffix``."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    statuses: list = []
    lines, _, _ = _save_session(tmp_path, scenario, statuses=statuses)
    final = statuses[-1]
    assert final.startswith("Saved project to"), statuses
    assert "firmware.s19 + 1 change entry, 0 applied by this save" in final, final
    assert any(
        "1 entry applied before this save (0x8000007C)" in line for line in lines
    ), lines


def test_tc_b100_16_entry_added_after_the_apply(tmp_path: Path) -> None:
    """1 applied + 1 added after the apply → 2 entries, 1 applied by this
    save."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        _add(app, SECOND_ADDRESS, SECOND_BYTES)

    statuses: list = []
    lines, project, _ = _save_session(tmp_path, scenario, statuses=statuses)
    final = statuses[-1]
    assert "firmware.s19 + 2 change entries, 1 applied by this save" in final, final
    assert any(
        "includes 1 entry not applied before this save (0x80000060)" in line
        for line in lines
    ), lines
    expected = _patched(
        _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES),
        SECOND_ADDRESS,
        SECOND_BYTES,
    )
    assert _differing(read_s19(project / "firmware.s19").data, expected) == []


# ---------------------------------------------------------------------------
# TC-B100-17 — LLR-167.4: a blocked re-derive refuses the whole save
# ---------------------------------------------------------------------------


def _one_blocked_document_text() -> str:
    """A change document whose second entry has a malformed address: the
    reader drops that entry and keeps an ERROR finding, so the ONE entry
    left is blocked by the apply gate."""
    return (
        '{"format": "s19app-changeset", "version": "2.0", "kind": "change",'
        ' "encoding": "utf-8", "value_mode": "text", "entries": ['
        '{"type": "bytes", "address": "0x8000007C", "bytes": "DE AD BE EF"},'
        '{"type": "bytes", "address": "0xZZ", "bytes": "01"}]}'
    )


def test_tc_b100_17_blocked_entry_refuses_the_whole_save(tmp_path: Path) -> None:
    """A document with 1 blocked entry → 1 status naming it, 0 files,
    0 folders left."""
    before: dict = {}

    async def scenario(app, pilot) -> None:
        app._change_service.load_text(_one_blocked_document_text())
        document = app._change_service.document
        assert len(document.entries) == 1 and document.has_errors, (
            document.entries,
            document.issues,
        )
        before.update(_tree_digests(app.workarea))

    lines, project, _ = _save_session(tmp_path, scenario)
    refusal = lines[-1]
    assert "Project NOT saved: 1 blocked entry (0x8000007C)" in refusal, lines
    assert not project.exists(), "a refused save created the project folder"
    assert _tree_digests(project.parent) == before


def test_tc_b100_17_emit_refusal_writes_no_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``save_patched`` / the emit returning ``ok=False`` → no file, no
    manifest, the folder this save created removed."""

    def _refuse(*args, **kwargs):
        return None, [
            change_service_module.ValidationIssue(
                code="MF-WRITE-CONTAINMENT",
                message="forced emit refusal",
                severity=change_service_module.ValidationSeverity.WARNING,
                artifact="change",
            )
        ]

    # Inc 12b census P1-C5 (Q-b2): the Save worker calls the app module's name.
    monkeypatch.setattr(app_module.deps, "save_patched_image", _refuse)

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    lines, project, _ = _save_session(tmp_path, scenario)
    assert "the patched image was not written: forced emit refusal" in lines[-1], lines
    assert not project.exists(), sorted(project.rglob("*"))


def test_tc_b100_17_verify_reread_failure_rolls_the_emit_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review F1 / SEC-7 (LLR-167.4, LED .53): the emit LANDS, then the
    verify re-read raises ``OSError`` (an AV or indexer lock on the
    just-written file) → the status says not saved, and the emitted image
    and the folder this save created are both gone. The emitted file must
    join the rollback list the moment it lands — recording it only after
    the emit returns leaves ``P1/firmware.s19`` and a folder ``list_projects``
    treats as a project."""

    def _refuse_reread(path, image, kind):
        assert Path(path).is_file(), "the emit has not landed yet"
        raise PermissionError(13, "re-read refused", str(path))

    # Inc 12b census P1-C5 (Q-b2): the Save worker calls the app module's name.
    monkeypatch.setattr(app_module.deps, "verify_written_image", _refuse_reread)
    before: dict = {}

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)
        before.update(_tree_digests(app.workarea))

    lines, project, _ = _save_session(tmp_path, scenario)
    assert "Project NOT saved: could not save" in lines[-1], lines
    assert not project.exists(), sorted(project.rglob("*"))
    assert _tree_digests(project.parent) == before


def test_tc_b100_17_non_os_error_after_the_emit_rolls_back_then_surfaces(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review F1 / SEC-7 (LLR-167.4): an error that is not an ``OSError``
    after the emit landed still rolls the save back — no folder, no
    image — and then surfaces (it is a defect, never swallowed).

    Inc 12b re-pin (P1-64, LLR-177.2a, ruling Q4; census A10 / P1-C5): the
    Save runs on a worker, so nothing raises out of the handler. The defect
    surfaces as the ``could not save`` outcome line (no exception text,
    E3 S12b-02), the app keeps running, and the rollback still leaves no
    folder. The patch moves to the app module's name (Q-b2)."""

    def _defect(path, image, kind):
        raise ValueError("forced defect after the emit")

    monkeypatch.setattr(app_module.deps, "verify_written_image", _defect)
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)
            before = _tree_digests(app.workarea)
            app._handle_save_dialog(_payload(app, "P1"))
            await settle_workers(pilot)
            return (
                before,
                _tree_digests(app.workarea),
                app.workarea / "P1",
                list(app.log_lines),
                app.is_running,
            )

    before, after, project, lines, running = asyncio.run(_drive())
    assert lines and lines[-1] == (
        "Project NOT saved: could not save — an unexpected error stopped the save. "
        "check the folder."
    ), lines[-3:]
    assert running, "the defect ended the app"
    assert not project.exists(), sorted(project.rglob("*"))
    assert after == before


def test_tc_b100_17_failed_manifest_write_adopts_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Review F4 (LLR-167.2, LLR-167.4): an UNAPPLIED entry makes the save
    emit, then the manifest write fails → the save rolls back AND the
    session view is not the re-derived image: the session map still holds
    the source bytes at the entry and no summary carries a saved path.
    Adopting before ``project.json`` is on disk would show the operator a
    patched image that no file holds."""
    # Inc 12b re-pin (P1-69, census C9 / P1-C6): the Save worker writes the
    # manifest through ``_write_manifest_for_save`` (verify result, reason).
    monkeypatch.setattr(
        S19TuiApp,
        "_write_manifest_for_save",
        lambda self, *a, **k: (None, "forced refusal"),
    )
    seen: dict = {}

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        seen["map"] = app.current_file.mem_map
        seen["service"] = app._change_service

    lines, project, _ = _save_session(tmp_path, scenario)
    assert "project.json was not written" in lines[-1], lines
    assert not project.exists(), sorted(project.rglob("*"))
    source = _source_data()
    span = range(PATCH_ADDRESS, PATCH_ADDRESS + len(PATCH_BYTES))
    assert [seen["map"][a] for a in span] == [source[a] for a in span]
    summary = seen["service"].last_summary
    assert summary is None or summary.saved_path is None, summary.saved_path


# ---------------------------------------------------------------------------
# Review F2 — LLR-164.4: an unreadable source refuses, the app keeps running
# ---------------------------------------------------------------------------


class _UnreadableHandle:
    """An open handle whose read fails like a byte-range-locked file: the
    open succeeds and the read raises ``PermissionError`` (no filename)."""

    def __init__(self, handle) -> None:
        self._handle = handle

    def __enter__(self):
        return self

    def __exit__(self, *exc) -> None:
        self._handle.close()

    def read(self, *args):
        raise PermissionError(13, "Permission denied")


async def _save_as_callback(pilot, app: S19TuiApp, name: str) -> None:
    """Run Save project the way the dialog's dismiss runs it: as an app
    callback, so an escaping exception ends the session."""
    app.call_next(app._handle_save_dialog, _payload(app, name))
    for _ in range(10):
        await pilot.pause()
    await settle_workers(pilot)


@pytest.mark.parametrize("locked", ["image", "a2l"])
def test_f2_unreadable_source_refuses_and_the_app_keeps_running(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, locked: str
) -> None:
    """Review F2 (LLR-164.4): a source the plan must digest cannot be read
    — the image on the copy branch, or the A2L while a patch is pending on
    the emit branch → the status says not saved and names the file, no
    folder exists, the app is still running, and the pending patch is
    still in memory (base painted ``… Nothing written.`` and kept
    running; the decide/plan block let ``PermissionError`` escape)."""
    folder = _copy_case01(tmp_path, "firmware.s19", "firmware.a2l")
    real_open = open

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, folder / "firmware.s19")
            if locked == "a2l":
                app.load_a2l_from_path(folder / "firmware.a2l")
                await settle_workers(pilot)
                await _wait_for(
                    pilot,
                    lambda: app.current_a2l_path is not None
                    and app._running_session_action() is None,
                    "the A2L",
                )
                _add(app, PATCH_ADDRESS, PATCH_BYTES)
                _apply(app)
                target = app.current_a2l_path
            else:
                target = app.current_file.path

            def _open(file, mode="r", *args, **kwargs):
                handle = real_open(file, mode, *args, **kwargs)
                if "b" in mode and Path(file) == Path(target):
                    return _UnreadableHandle(handle)
                return handle

            monkeypatch.setattr(app_module.deps, "open", _open, raising=False)
            await _save_as_callback(pilot, app, "P1")
            monkeypatch.undo()
            status = _status_text(app)
            alive = (app.is_running, app.return_code)
            unsaved = app._change_service.differs_from_last_saved(
                app.current_file.mem_map
            )
            return status, alive, unsaved, target.name, app.workarea / "P1"

    status, alive, unsaved, name, project = asyncio.run(_drive())
    assert status.startswith("Project NOT saved:"), status
    assert f"{name} could not be read" in status and "Nothing written." in status
    assert alive == (True, None)
    assert not project.exists()
    assert unsaved is (locked == "a2l")


@pytest.mark.skipif(sys.platform != "win32", reason="msvcrt byte-range lock")
def test_f2_byte_range_locked_image_refuses_and_the_app_keeps_running(
    tmp_path: Path,
) -> None:
    """Review F2, probe P2b: the image byte-range-locked by another handle
    (copy branch), Save project run as an app callback → the refusal is
    painted, no folder exists and the session is still running."""
    import msvcrt

    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            image = app.current_file.path
            size = image.stat().st_size
            with open(image, "r+b") as handle:
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, size)
                try:
                    await _save_as_callback(pilot, app, "P1")
                finally:
                    handle.seek(0)
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, size)
            return (
                _status_text(app),
                (app.is_running, app.return_code),
                app.workarea / "P1",
            )

    status, alive, project = asyncio.run(_drive())
    assert status.startswith("Project NOT saved:"), status
    assert "could not be read" in status and "Nothing written." in status
    assert alive == (True, None)
    assert not project.exists()


# ---------------------------------------------------------------------------
# TC-B100-58 — LLR-167.5: the unsaved predicate and the saved-state record
# ---------------------------------------------------------------------------


def test_tc_b100_58_predicate_sequence_unit() -> None:
    """loaded → False; applied → True; recorded → False; patched again →
    True; recorded, then undone and re-applied → True; nothing journaled →
    False; the predicate and the record never iterate the session map."""
    service = ChangeService()
    mem_map, ranges = _small_image()
    service.mark_saved(mem_map)
    mem_map.forbid_iteration = True
    assert service.differs_from_last_saved(mem_map) is False
    mem_map.forbid_iteration = False

    service.add_entry("0x1000", "", "AA BB")
    service.apply(mem_map, ranges, None, None)
    mem_map.forbid_iteration = True
    assert service.differs_from_last_saved(mem_map) is True
    service.mark_saved(mem_map)
    assert service.differs_from_last_saved(mem_map) is False
    mem_map.forbid_iteration = False

    service.add_entry("0x2000", "", "01")
    service.apply(mem_map, ranges, None, None)
    mem_map.forbid_iteration = True
    assert service.differs_from_last_saved(mem_map) is True
    service.mark_saved(mem_map)
    assert service.differs_from_last_saved(mem_map) is False
    mem_map.forbid_iteration = False

    # "saved → undone": the undo changes the document; the apply that
    # follows brings the image back to the source — now unsaved.
    service.undo()
    service.apply(mem_map, ranges, None, None)
    mem_map.forbid_iteration = True
    assert service.differs_from_last_saved(mem_map) is True
    mem_map.forbid_iteration = False

    fresh = ChangeService()
    other, _ = _small_image()
    other.forbid_iteration = True
    assert fresh.differs_from_last_saved(other) is False


def _predicate_after(tmp_path: Path, scenario) -> tuple:
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            loaded = app._change_service.differs_from_last_saved(
                app.current_file.mem_map
            )
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)
            applied = app._change_service.differs_from_last_saved(
                app.current_file.mem_map
            )
            await scenario(app, pilot)
            after = app._change_service.differs_from_last_saved(
                app.current_file.mem_map
            )
        return loaded, applied, after

    return asyncio.run(_drive())


def test_tc_b100_58_save_project_records_the_saved_state(tmp_path: Path) -> None:
    """loaded → False; applied → True; applied → Save project → False."""

    async def scenario(app, pilot) -> None:
        await _save(pilot, app, "P1")
        await _wait_for(
            pilot,
            lambda: _status_text(app).startswith("Saved project to"),
            "the Save project success line",
        )

    assert _predicate_after(tmp_path, scenario) == (False, True, False)


def test_tc_b100_58_save_back_records_the_saved_state(tmp_path: Path) -> None:
    """applied → save-back → False."""

    async def scenario(app, pilot) -> None:
        await _save_back(pilot, app, "patched.s19")
        assert "Saved + verified" in _painted_log(app)

    assert _predicate_after(tmp_path, scenario) == (False, True, False)


def test_tc_b100_58_mac_attach_keeps_an_unsaved_patch_unsaved(
    tmp_path: Path,
) -> None:
    """Review F5 (LLR-167.5): attaching a MAC re-installs the SAME image
    dict, so it is not a load — an applied, unsaved patch must stay
    unsaved, or the Inc 10 load question would not ask before replacing
    it."""
    folder = _copy_case01(tmp_path, "firmware.s19", "firmware.mac")

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, folder / "firmware.s19")
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)
            mem_map = app.current_file.mem_map
            assert app._change_service.differs_from_last_saved(mem_map)
            app.load_selected_file(folder / "firmware.mac")
            await _wait_for(
                pilot,
                lambda: app.current_file is not None
                and app.current_file.mac_path is not None,
                "the MAC attach",
            )
            return (
                app.current_file.mem_map is mem_map,
                app._change_service.differs_from_last_saved(
                    app.current_file.mem_map
                ),
            )

    assert asyncio.run(_drive()) == (True, True)


# ---------------------------------------------------------------------------
# TC-B100-59 — LLR-167.6: one save plan, executed
# ---------------------------------------------------------------------------


def _capture_plans(monkeypatch: pytest.MonkeyPatch) -> list:
    plans: list = []
    original = app_module.deps.plan_project_save

    def _spy(*args, **kwargs):
        plan = original(*args, **kwargs)
        plans.append(plan)
        return plan

    monkeypatch.setattr(app_module.deps, "plan_project_save", _spy)
    return plans


def _assert_plan_equals_tree(plan, before: dict, after: dict) -> None:
    """The plan's rows equal the written tree, by full path and action."""
    written = {
        path for path, digest in after.items() if before.get(path) != digest
    }
    planned_writes = {
        str(row.landing).casefold()
        for row in plan.rows
        if row.action in ("new", "rewrite")
    }
    assert written == planned_writes, (sorted(written), sorted(planned_writes))
    for row in plan.rows:
        key = str(row.landing).casefold()
        if row.action == "new":
            assert key not in before and key in after, row
        elif row.action == "rewrite":
            assert key in before and key in after, row
        elif row.action == "keep":
            assert before.get(key) == after.get(key) is not None, row
        else:
            raise AssertionError(f"unexpected action at Inc 5: {row}")


def test_tc_b100_59_fresh_folder(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Fresh target, S19 + A2L loaded, nothing patched → image, A2L and
    ``project.json`` rows, all ``new``; the tree equals the rows."""
    plans = _capture_plans(monkeypatch)
    folder = _copy_case01(tmp_path, "firmware.s19", "firmware.a2l")

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, folder / "firmware.s19")
            app.load_a2l_from_path(folder / "firmware.a2l")
            await settle_workers(pilot)
            await _wait_for(
                pilot,
                lambda: app.current_a2l_path is not None
                and app._running_session_action() is None,
                "the A2L load",
            )
            before = _tree_digests(app.workarea)
            await _save(pilot, app, "P1")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the save",
            )
            after = _tree_digests(app.workarea)
        return before, after, app.workarea / "P1"

    before, after, project = asyncio.run(_drive())
    assert len(plans) == 1
    plan = plans[0]
    assert plan.target_kind == "new" and plan.refusal is None
    assert [(row.role, row.landing.name, row.action) for row in plan.rows] == [
        ("image", "firmware.s19", "new"),
        ("a2l", "firmware.a2l", "new"),
        ("manifest", "project.json", "new"),
    ]
    assert plan.image == "firmware.s19 unchanged copy"
    assert plan.manifest_keys[:4] == (
        "schema_version",
        "active_variant",
        "batch",
        "assignments",
    )
    # Review F8: the plan's keys are the keys the written project.json
    # carries (no gather ran, so ``gathered`` is rightly absent).
    written = json.loads((project / "project.json").read_text(encoding="utf-8"))
    assert tuple(written) == plan.manifest_keys
    _assert_plan_equals_tree(plan, before, after)


def test_tc_b100_59_files_row(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Inc 7 (LED .63, LED .19 B-06): the plan's ``project.json`` keys
    include ``files``, and the written ``files`` records name exactly the
    files the plan's rows land, each with the size and SHA-256 of its bytes.

    RED (base 80052cb): neither the plan nor the manifest has ``files``."""
    import hashlib

    plans = _capture_plans(monkeypatch)
    folder = _copy_case01(tmp_path, "firmware.s19", "firmware.a2l")

    async def _drive() -> Path:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, folder / "firmware.s19")
            app.load_a2l_from_path(folder / "firmware.a2l")
            await settle_workers(pilot)
            await _wait_for(
                pilot,
                lambda: app.current_a2l_path is not None
                and app._running_session_action() is None,
                "the A2L load",
            )
            await _save(pilot, app, "P1")
            await _wait_for(
                pilot, lambda: _status_text(app).startswith("Saved project to"), "the save"
            )
        return app.workarea / "P1"

    project = asyncio.run(_drive())
    plan = plans[0]
    assert "files" in plan.manifest_keys, plan.manifest_keys
    written = json.loads((project / "project.json").read_text(encoding="utf-8"))
    landed = {row.landing.name for row in plan.rows if row.role != "manifest"}
    assert set(written.get("files", {})) == landed, written
    for name, record in written["files"].items():
        data = (project / name).read_bytes()
        assert record == {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
    assert tuple(written) == plan.manifest_keys


def _carried_derived_from_save(tmp_path: Path) -> Path:
    """Reviewer probe P1: open project P1 (S19 + MAC, ``files`` and one
    ``derived_from`` record) and Save project P1 again, unchanged (a copy:
    the record is carried, nothing is emitted)."""

    async def _drive() -> Path:
        app = S19TuiApp(base_dir=tmp_path / "app")
        p1 = app.workarea / "P1"
        p1.mkdir(parents=True)
        for name in ("firmware.s19", "firmware.mac"):
            shutil.copy2(CASE01_DIR / name, p1 / name)
        (p1 / "project.json").write_text(
            json.dumps(
                {
                    "schema_version": 1,
                    "active_variant": "firmware",
                    "files": projects.file_records(p1),
                    "derived_from": {
                        "firmware.s19": {"base": "orig.s19", "sha256": "a" * 64, "differ": 3}
                    },
                }
            ),
            encoding="utf-8",
        )
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_project(pilot, app, "P1")
            await _save(pilot, app, "P1")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the save into the open project",
            )
        return p1

    return asyncio.run(_drive())


@pytest.mark.parametrize(
    "case, derived",
    [("carried", True), ("emit", True), ("emit-base-unreadable", False)],
)
def test_tc_b100_59_plan_keys_equal_written_keys_with_derived_from(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, case: str, derived: bool
) -> None:
    """Inc 7 corrective F3 (LLR-167.6: the plan lists the keys the app
    writes; LLR-168.4): the plan's ``project.json`` keys equal the keys the
    save writes, ``derived_from`` included, in all three cases — a record
    carried from the target (a copy into the open project), an emit that
    records its base, and an emit whose base cannot be read again (no
    record, so the plan shows none).

    RED (corrective-pass base): ``carried`` — the plan omits
    ``derived_from``; ``emit-base-unreadable`` — the plan lists it, the
    save writes none."""
    plans = _capture_plans(monkeypatch)
    if case == "carried":
        project = _carried_derived_from_save(tmp_path)
    else:
        if case == "emit-base-unreadable":

            def _unreadable(path):
                raise OSError(13, "Permission denied", str(path))

            monkeypatch.setattr(app_module.deps, "_image_map", _unreadable)

        async def scenario(app, pilot) -> None:
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)

        _lines, project, _variant = _save_session(tmp_path, scenario)
    written = json.loads((project / "project.json").read_text(encoding="utf-8"))
    plan = plans[-1]
    assert ("derived_from" in written) is derived, written
    assert tuple(written) == plan.manifest_keys, (tuple(written), plan.manifest_keys)


def _open_project_session(tmp_path: Path, patch: bool) -> tuple:
    """P1 holds S19 + MAC (no A2L: a save into a project that already
    holds an A2L is refused by the pre-existing single-A2L guard, even for
    its own A2L — recorded in the increment packet §6)."""

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        p1 = app.workarea / "P1"
        p1.mkdir(parents=True)
        for name in ("firmware.s19", "firmware.mac"):
            shutil.copy2(CASE01_DIR / name, p1 / name)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_project(pilot, app, "P1")
            if patch:
                _add(app, PATCH_ADDRESS, PATCH_BYTES)
                _apply(app)
            before = _tree_digests(app.workarea)
            await _save(pilot, app, "P1")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the save into the open project",
            )
            after = _tree_digests(app.workarea)
        return before, after

    return asyncio.run(_drive())


def test_tc_b100_59_open_project_unchanged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The open project saved again unchanged → image and MAC ``keep``,
    ``project.json`` ``new`` (the seeded project had none);
    nothing else is written."""
    plans = _capture_plans(monkeypatch)
    before, after = _open_project_session(tmp_path, patch=False)
    plan = plans[-1]
    assert plan.target_kind == "open project"
    assert [(row.role, row.landing.name, row.action) for row in plan.rows] == [
        ("image", "firmware.s19", "keep"),
        ("mac", "firmware.mac", "keep"),
        ("manifest", "project.json", "new"),
    ]
    _assert_plan_equals_tree(plan, before, after)


def test_tc_b100_59_pending_patch_in_the_open_project(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pending patch saved into the open project → the image row is
    ``firmware_1.s19`` ``new`` (a clashing landing name), the MAC ``keep``;
    the tree equals the rows. Inc 8a re-pin (LLR-167.6 / LLR-170.2, E4
    integration RP-5): the pending document is pasted (no file), so it is
    also a ``document`` row ``changes.json`` ``new``."""
    plans = _capture_plans(monkeypatch)
    before, after = _open_project_session(tmp_path, patch=True)
    plan = plans[-1]
    assert [(row.role, row.landing.name, row.action) for row in plan.rows] == [
        ("image", "firmware_1.s19", "new"),
        ("mac", "firmware.mac", "keep"),
        ("document", "changes.json", "new"),
        ("manifest", "project.json", "new"),
    ]
    assert plan.image == "firmware.s19 + 1 change entry, 0 applied by this save"
    _assert_plan_equals_tree(plan, before, after)


def test_tc_b100_59_refused_plan_writes_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLR-167.6 (the refused scenario → 0 files): a blocked document → the
    save is refused naming the entry, 0 files written.

    Fix round 1 (CI11-4) re-pin: since Inc 11 the blocked-entry refusal is
    part of the per-open session (LLR-175.5, ``_save_session_inputs``) and
    refuses before any plan is computed, so 0 plans exist; the old
    ``plans[-1]`` raised IndexError on every host (RED on Windows at 4dfb5a1
    and 760f885, not only on the Linux runner).
    Negative control: the session's early refusal dropped → the plan is
    computed (carrying the refusal) → ``plans == []`` RED (executed in fix
    round 1)."""
    plans = _capture_plans(monkeypatch)
    before: dict = {}

    async def scenario(app, pilot) -> None:
        app._change_service.load_text(_one_blocked_document_text())
        before.update(_tree_digests(app.workarea))

    lines, project, _ = _save_session(tmp_path, scenario)
    assert "Project NOT saved: 1 blocked entry (0x8000007C)" in lines[-1], lines
    assert plans == [], plans
    assert not project.exists(), "a refused save created the project folder"
    assert _tree_digests(project.parent) == before


@pytest.mark.parametrize("patch", [True, False], ids=["emit", "copy"])
def test_tc_b100_59_landing_that_differs_from_its_row_rolls_back(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, patch: bool
) -> None:
    """Review F3 (LLR-163.7, LLR-167.6): another writer claims the planned
    landing between the plan and the placement, so the image lands at
    ``firmware_1.s19`` instead of the planned ``firmware.s19`` → the save
    refuses with a line naming BOTH paths, removes the file it wrote and
    writes no ``project.json``; the other writer's file survives
    byte-identical. A silent mismatch would leave a project whose files
    are not the ones the plan showed."""
    foreign = b"S0030000FC\r\nS9030000FC\r\n"
    original = app_module.deps.plan_project_save

    def _plan_then_race(target, **kwargs):
        plan = original(target, **kwargs)
        Path(target).mkdir(parents=True, exist_ok=True)
        (Path(target) / "firmware.s19").write_bytes(foreign)
        return plan

    monkeypatch.setattr(app_module.deps, "plan_project_save", _plan_then_race)
    # The painted line is capped at the terminal width; the full message is
    # read where the app sets it.
    statuses: list = []
    real_set_status = S19TuiApp.set_status

    def _set_status(self, message, *args, **kwargs):
        statuses.append(str(message))
        return real_set_status(self, message, *args, **kwargs)

    monkeypatch.setattr(S19TuiApp, "set_status", _set_status)

    async def scenario(app, pilot) -> None:
        if patch:
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)

    _save_session(tmp_path, scenario)
    project = _workarea(tmp_path / "app") / "P1"
    refusal = statuses[-1]
    planned = f"{os.sep}P1{os.sep}firmware.s19 (new) but the file landed at "
    landed = f"{os.sep}P1{os.sep}firmware_1.s19 (new)"
    assert refusal.startswith("Project NOT saved: the plan named "), statuses
    assert planned in refusal and landed in refusal, refusal
    assert sorted(p.name for p in project.iterdir()) == ["firmware.s19"]
    assert (project / "firmware.s19").read_bytes() == foreign


def test_tc_b100_59_planning_writes_nothing_and_hashes_no_payload(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``plan_project_save`` over a target holding files of other sizes:
    0 bytes written, 0 digests computed by the planner (the digests are
    inputs), and the session map is untouched by the app's planning."""
    hashed: list = []
    original_hash_file = workspace_module._hash_file
    monkeypatch.setattr(
        workspace_module,
        "_hash_file",
        lambda path: hashed.append(path) or original_hash_file(path),
    )
    workarea = _workarea(tmp_path / "app")
    target = workarea / "P1"
    target.mkdir(parents=True)
    (target / "firmware.s19").write_bytes(b"S9030000FC\n")
    before = _tree_digests(workarea)
    payload = b"emitted image bytes"
    plan = gather_module.plan_project_save(
        target,
        target_kind=gather_module.PLAN_TARGET_MERGE,
        files=[
            gather_module.PlannedFile(
                "image",
                tmp_path / "src.s19",
                "firmware.s19",
                hashlib.sha256(payload).hexdigest(),
                len(payload),
            )
        ],
        image="src.s19 + 1 change entry, 1 applied by this save",
        manifest_keys=("schema_version",),
    )
    assert _tree_digests(workarea) == before
    assert hashed == []
    assert [(row.landing.name, row.action) for row in plan.rows] == [
        ("firmware_1.s19", "new"),
        ("project.json", "new"),
    ]
    with pytest.raises(Exception):
        plan.rows = ()  # frozen: a reader cannot change the plan

    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> bool:
        app = S19TuiApp(base_dir=tmp_path / "app2")
        async with app.run_test() as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            mem_map = app.current_file.mem_map
            snapshot = dict(mem_map)
            step = app._decide_project_image()
            app._plan_project_save(app.workarea / "P9", "P9", step)
            return dict(mem_map) == snapshot and not (app.workarea / "P9").exists()

    assert asyncio.run(_drive())


def test_tc_b100_59_gather_service_imports_no_change_module() -> None:
    """0 new imports from ``project_gather_service``: no edge to the change
    service or the ``changes`` package (the digests are inputs). Re-pinned
    at Inc 8a (E4 integration, RP-4): the stdlib ``stat`` joins the set (one
    ``lstat`` decides "regular file, not a reparse point" for the gather
    classifier, E3 R11 / S3R2-5); the intent is asserted on its own too.
    Re-pinned at Inc 8a cp1 (review F7): that ``lstat`` helper is now the
    one ``_plain_entry`` in ``variant_execution_service``, so ``stat``
    leaves the set again.
    Re-pinned at Inc 8b (E4 integration, RP-1): the stdlib ``stat`` (the
    inventory's ``lstat`` mode test, LLR-171.1a/.1k) and ``unicodedata``
    (``painted_names`` removes categories Cc/Cf/Zl/Zp, S3R2-4) join the
    set, and ``..`` (``from .. import workspace``: the size cap read at
    call time, pre-ruling 4). Still 0 change-module imports."""
    tree = ast.parse(Path(gather_module.__file__).read_text(encoding="utf-8"))
    modules = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            modules.add("." * node.level + (node.module or ""))
        elif isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
    assert not [m for m in modules if "change" in m.lower()], sorted(modules)
    assert modules == {
        "__future__",
        "json",
        "os",
        "stat",
        "unicodedata",
        "dataclasses",
        "pathlib",
        "typing",
        "...validation.model",
        "..",
        "..workspace",
        ".variant_execution_service",
    }, sorted(modules)


# ---------------------------------------------------------------------------
# TC-B100-69 — LLR-167.7: the split
# ---------------------------------------------------------------------------


def test_tc_b100_59_document_row_in_a_fresh_folder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Inc 8a arm (LLR-167.6, LLR-170.2): fresh ``P1``, a pasted document
    with 1 entry -> the plan holds one ``document`` row landing
    ``P1/patches/changes.json`` with action ``new``, its keys hold
    ``active_document`` and equal the written keys, and the plan equals
    the written tree by full path and action."""
    plans = _capture_plans(monkeypatch)
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            before = _tree_digests(app.workarea)
            messages = await b100_projects.save_project(pilot, app, log, "P1")
            after = _tree_digests(app.workarea)
        return before, after, messages, app.workarea / "P1"

    before, after, messages, project = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    plan = plans[-1]
    documents = [row for row in plan.rows if row.role == "document"]
    assert [(r.landing.parent.name, r.landing.name, r.action) for r in documents] == [
        ("patches", "changes.json", "new")
    ], plan.rows
    assert "active_document" in plan.manifest_keys
    written = json.loads((project / "project.json").read_text(encoding="utf-8"))
    assert tuple(written) == plan.manifest_keys
    _assert_plan_equals_tree(plan, before, after)


def test_tc_b100_59_zero_entries_plans_no_document_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A pasted document with 0 entries -> 0 ``document`` rows, keys lack
    ``active_document`` (holds at the base)."""
    plans = _capture_plans(monkeypatch)
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> list:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            return await b100_projects.save_project(pilot, app, log, "P1")

    messages = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    plan = plans[-1]
    assert [row for row in plan.rows if row.role == "document"] == []
    assert "active_document" not in plan.manifest_keys


@pytest.mark.parametrize("state", ["present", "deleted", "unreadable", "too-large"])
def test_tc_b100_59_open_project_carry_sets_the_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, state: str
) -> None:
    """LLR-164.2 / A3-8 / E3 R2 / R8 refined: ``P`` open, its project.json
    records ``patches/boost.json``, the session document emptied, Save
    project into ``P`` -> the written ``active_document`` is kept when the
    file is ``ok`` or ``too_large`` (1 500 entries) and dropped when it is
    deleted or ``unreadable``; the plan's keys equal the written keys."""
    from tests.support import b100_manifests

    plans = _capture_plans(monkeypatch)
    base = tmp_path / "app"
    bodies = {
        "present": b"",
        "deleted": b"",
        "unreadable": b"{",
        "too-large": b100_manifests.document_with_entries(1500),
    }
    project = b100_projects.seed_document_project(_workarea(base), body=bodies[state])

    async def _drive() -> list:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await b100_projects.load_project(pilot, app, "P")
            if state == "deleted":
                (project / "patches" / "boost.json").unlink()
            app._change_service.document = ChangeService._empty_document()
            return await b100_projects.save_project(pilot, app, log, "P")

    messages = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    written = json.loads((project / "project.json").read_text(encoding="utf-8"))
    plan = plans[-1]
    kept = state in ("present", "too-large")
    assert written.get("active_document") == ("patches/boost.json" if kept else None), written
    assert tuple(written) == plan.manifest_keys, (tuple(written), plan.manifest_keys)


def test_tc_b100_59_merge_plans_a_merge_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLR-164.2 merge arm: the exact name ``ab`` of a project that is not
    open -> plan.target_kind ``merge`` and the ``project.json`` row's action
    ``merge`` (not ``rewrite``)."""
    plans = _capture_plans(monkeypatch)
    base = tmp_path / "app"
    b100_projects.seed_document_project(_workarea(base), name="ab")
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> list:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            return await b100_projects.save_project(pilot, app, log, "ab")

    messages = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    plan = plans[-1]
    assert plan.target_kind == "merge"
    assert [row.action for row in plan.rows if row.role == "manifest"] == ["merge"], plan.rows


def test_tc_b100_69_rederive_writes_nothing_into_the_session_map() -> None:
    """``rederive_for_save`` → 0 writes to the session map; the copy holds
    source + the current document (the journal restored on the copy)."""
    service = ChangeService()
    mem_map, ranges = _small_image()
    source = dict(mem_map)
    service.add_entry("0x1000", "", "AA BB")
    service.apply(mem_map, ranges, None, None)
    service.remove_entry("0x1000")
    service.add_entry("0x2000", "", "01 02")
    mem_map.writes = 0
    derived, summary = service.rederive_for_save(
        dict(mem_map), ranges=ranges, session_map=mem_map
    )
    assert mem_map.writes == 0
    assert summary.counts[DISPOSITION_APPLIED] == 1
    assert _differing(derived, _patched(source, 0x2000, (0x01, 0x02))) == []
    assert mem_map[0x1000] == 0xAA, "the session map must keep the old apply"


def _pre_split_bytes(tmp_path: Path, image: dict, ranges, name: str) -> bytes:
    """The bytes the pre-split write path produced: the S19 emitter's text
    written in text mode (``Path.write_text``)."""
    scratch = tmp_path / "pre-split" / name
    scratch.parent.mkdir(parents=True, exist_ok=True)
    scratch.write_text(
        emit_s19_from_mem_map(dict(image), list(ranges), bytes_per_line=32),
        encoding="ascii",
    )
    return scratch.read_bytes()


@pytest.mark.parametrize("document", ["applied", "undone", "added_after_apply", "blocked"])
def test_tc_b100_69_save_patched_writes_the_pre_split_bytes(
    tmp_path: Path, document: str
) -> None:
    """``save_patched`` composed of the split writes byte-identical files to
    the pre-split write path for 4 documents; the blocked one writes none."""
    service = ChangeService()
    mem_map, ranges = _small_image()
    source = dict(mem_map)
    project = _workarea(tmp_path) / "proj"
    project.mkdir(parents=True)
    service.add_entry("0x1000", "", "AA BB")
    service.apply(mem_map, ranges, None, None)
    expected = _patched(source, 0x1000, (0xAA, 0xBB))
    if document == "undone":
        service.undo()
        expected = dict(source)
    elif document == "added_after_apply":
        service.add_entry("0x2000", "", "01")
        expected = _patched(expected, 0x2000, (0x01,))
    elif document == "blocked":
        service.add_entry("0x1001", "", "01 02")  # overlaps 0x1000..0x1001
    result = service.save_patched(
        mem_map, ranges, project, f"{document}.s19", source_kind="s19"
    )
    written = sorted(project.glob("*.s19"))
    if document == "blocked":
        assert not result.ok and written == [], (result.message, written)
        return
    assert result.ok, result.message
    assert [p.name for p in written] == [f"{document}.s19"]
    assert written[0].read_bytes() == _pre_split_bytes(
        tmp_path, expected, ranges, f"{document}.s19"
    )
    assert dict(mem_map) == expected, "the in-place view update"


def test_tc_b100_69_sec4_junction_save_back_stages_in_this_work_area(
    tmp_path: Path,
) -> None:
    """SEC-4 (LED .56): with a junction project open, a save-back leaves
    0 entries in the other work area — no ``temp/`` or ``temp/.staging/``
    is created there (the executed RED at base created both).

    Re-routed at Inc 8b (E4 integration, RP-2): LLR-171.4e refuses to load
    a junction project, so the open project becomes a junction AFTER the
    load — ``W/J`` is a real folder when loaded, then swapped for a
    junction to the other work area's project before the save-back (the
    swap LLR-171.4h names). The intent is unchanged: a save-back through
    a junction stages nothing in the other work area."""
    b100_links.require_junctions()
    other_workarea = _workarea(tmp_path / "other")
    other_project = other_workarea / "T"
    other_project.mkdir(parents=True)
    shutil.copy2(CASE01_DIR / "firmware.s19", other_project / "firmware.s19")
    base = tmp_path / "app"
    app = S19TuiApp(base_dir=base)
    (app.workarea / "J").mkdir(parents=True)
    shutil.copy2(CASE01_DIR / "firmware.s19", app.workarea / "J" / "firmware.s19")
    other_before = sorted(
        str(p.relative_to(other_workarea)) for p in other_workarea.rglob("*")
    )

    async def _drive() -> str:
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_project(pilot, app, "J")
            (app.workarea / "J").rename(app.workarea / "J-loaded")
            b100_links.create_junction(app.workarea / "J", other_project)
            _add(app, PATCH_ADDRESS, PATCH_BYTES)
            _apply(app)
            await _save_back(pilot, app, "patched.s19")
            return _painted_log(app)

    status = asyncio.run(_drive())
    other_after = sorted(
        str(p.relative_to(other_workarea)) for p in other_workarea.rglob("*")
    )
    assert "Patched image not saved" in status, status
    assert other_after == other_before, (status, other_after)


# ---------------------------------------------------------------------------
# TC-B100-70 — LLR-167.8: the Patch Editor's dirty flag
# ---------------------------------------------------------------------------


async def _add_entry_through_the_panel(
    pilot, app: S19TuiApp, address: str, run: str, *, entries_after: int = 0
) -> None:
    """Add one entry through the panel's own inputs. ``entries_after``
    (white-box nodes only) waits for that document size, so a second add
    is not satisfied by the first add's painted line."""
    await pilot.press("6")
    await _wait_for(
        pilot,
        lambda: len(app.query("#patch_entry_add_button")) > 0,
        "the Patch Editor panel",
    )
    await show_tab(pilot, "patch_tab_inspector")
    assert await click_visible(pilot, "#patch_entry_address_input")
    await pilot.press("ctrl+a", "delete")
    await pilot.press(*address)
    assert await click_visible(pilot, "#patch_entry_bytes_input")
    await pilot.press("ctrl+a", "delete")
    await pilot.press(*run)
    assert await click_visible(pilot, "#patch_entry_add_button")
    await _wait_for(
        pilot,
        lambda: "Patch Editor: entry added." in _status_text(app)
        and (
            not entries_after
            or len(app._change_service.document.entries) == entries_after
        ),
        "the painted entry-added line",
    )


def _dirty_after_save(tmp_path: Path, blocked: bool) -> tuple:
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await _add_entry_through_the_panel(
                pilot, app, "0x8000007C", "DE AD BE EF", entries_after=1
            )
            if blocked:
                # The panel's add refuses an overlapping entry, so the
                # blocked document is loaded into the service (the panel's
                # dirty flag, set by the add above, is untouched by it).
                app._change_service.load_text(_one_blocked_document_text())
                assert app._change_service.document.has_errors
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            dirty_before = panel._dirty
            await _save(pilot, app, "P1")
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to")
                or "NOT saved" in _status_text(app),
                "the Save project outcome",
            )
            return dirty_before, panel._dirty, _status_text(app)

    return asyncio.run(_drive())


def test_tc_b100_70_refused_save_keeps_the_flag(tmp_path: Path) -> None:
    """A refused Save project (a blocked document) → the flag is still set
    (1 assertion after the vacuity guard)."""
    dirty_before, dirty_after, status = _dirty_after_save(tmp_path, blocked=True)
    assert dirty_before is True
    assert "blocked" in status, status
    assert dirty_after is True


def test_tc_b100_70_written_document_clears_the_flag(tmp_path: Path) -> None:
    """LLR-167.8 positive arm (Inc 8a re-pin of Inc 5's
    ``test_tc_b100_70_unwritten_document_keeps_the_flag``, C5): the typed
    document is now written into the project by Save project (LLR-170.2),
    so a file holds every entry -> the flag is cleared, and a following
    Patch Editor Load raises 0 ``LoadGuardScreen``. The skip-``mark_saved``
    mutant leaves the flag set and the Load asks -> RED."""
    from textual.widgets import Button, Input

    from s19_app.tui.screens_directionb import LoadGuardScreen

    src = _copy_case01(tmp_path) / "firmware.s19"
    other = tmp_path / "other.json"
    other.write_bytes(b100_projects.change_document_bytes())

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await _add_entry_through_the_panel(
                pilot, app, "0x8000007C", "DE AD BE EF", entries_after=1
            )
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            dirty_before = panel._dirty
            messages = await b100_projects.save_project(pilot, app, log, "P1")
            dirty_after = panel._dirty
            panel.query_one("#patch_doc_path_input", Input).value = str(other)
            panel.query_one("#patch_doc_load_button", Button).press()
            asked = False
            for _ in range(12):
                await pilot.pause()
                asked = asked or isinstance(app.screen, LoadGuardScreen)
            return dirty_before, dirty_after, messages, asked, app.workarea / "P1"

    dirty_before, dirty_after, messages, asked, project = asyncio.run(_drive())
    assert dirty_before is True
    assert any(m.startswith("Saved project to") for m in messages), messages
    assert (project / "patches" / "changes.json").is_file(), "the document was not written"
    assert dirty_after is False
    assert asked is False, "the Patch Editor Load asked a question after the save"


def test_tc_b100_70_failed_document_write_keeps_the_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A forced document-write failure -> the project is saved, 1 line names
    the unsaved document, the flag stays set (no file holds the edits)."""
    from s19_app.tui.changes import io as changes_io
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    def _refuse(*args, **kwargs):
        return None, [ValidationIssue(code="MF-WRITE-CONTAINMENT", message="forced",
                                      severity=ValidationSeverity.ERROR, artifact="change")]

    monkeypatch.setattr(changes_io, "write_change_document", _refuse)
    monkeypatch.setattr(app_module.deps, "write_change_document", _refuse, raising=False)
    src = _copy_case01(tmp_path) / "firmware.s19"

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            await _add_entry_through_the_panel(
                pilot, app, "0x8000007C", "DE AD BE EF", entries_after=1
            )
            messages = await b100_projects.save_project(pilot, app, log, "P1")
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            return messages, panel._dirty

    messages, dirty = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    assert any("not saved" in m.lower() and "changes.json" in m for m in messages), messages
    assert dirty is True


def test_tc_b100_70_file_backed_document_from_outside_keeps_the_flag(tmp_path: Path) -> None:
    """A file-backed ``boost.json`` loaded from the common folder, 1 entry
    added through the panel, Save project -> the copy holds the file's
    bytes, not the edit -> the flag stays set (the copy landed and was
    recorded: vacuity guard). The call-``mark_saved``-after-every-save
    mutant -> False -> RED."""
    src = _copy_case01(tmp_path) / "firmware.s19"
    body = b100_projects.change_document_bytes()

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            common = app.workarea / "patches"
            common.mkdir(parents=True, exist_ok=True)
            (common / "boost.json").write_bytes(body)
            assert app._change_service.load(str(common / "boost.json"), app.base_dir).ok
            await _add_entry_through_the_panel(
                pilot, app, "0x8000007C", "DE AD BE EF", entries_after=2
            )
            messages = await b100_projects.save_project(pilot, app, log, "P1")
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            return messages, panel._dirty, app.workarea / "P1"

    messages, dirty, project = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    assert (project / "patches" / "boost.json").read_bytes() == body
    assert json.loads((project / "project.json").read_text(encoding="utf-8")).get(
        "active_document"
    ) == "patches/boost.json"
    assert dirty is True


def test_tc_b100_70_natural_path_load_edit_save_keeps_the_flag(tmp_path: Path) -> None:
    """E3 R1 natural path: Load ``P`` (the reopen binds
    ``P/patches/boost.json``, 1 entry), add 1 entry, Save project into
    ``P`` -> the flag stays set, the file's bytes unchanged, still
    recorded, 1 status line naming the Patch Editor save."""
    base = tmp_path / "app"
    project = b100_projects.seed_document_project(_workarea(base))
    before = (project / "patches" / "boost.json").read_bytes()

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await b100_projects.load_project(pilot, app, "P")
            reopened = len(app._change_service.document.entries)
            if reopened != 1:
                return reopened, [], None
            await _add_entry_through_the_panel(
                pilot, app, "0x8000007C", "DE AD BE EF", entries_after=2
            )
            messages = await b100_projects.save_project(pilot, app, log, "P")
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            return reopened, messages, panel._dirty

    reopened, messages, dirty = asyncio.run(_drive())
    assert reopened == 1, "Load P did not reopen the recorded document"
    assert any(m.startswith("Saved project to") for m in messages), messages
    assert (project / "patches" / "boost.json").read_bytes() == before
    assert b100_projects.read_manifest(project).get("active_document") == "patches/boost.json"
    assert dirty is True
    assert len([m for m in messages if "unsaved" in m.lower() and "Patch Editor" in m]) == 1, messages


def test_tc_b100_70_unparsed_paste_text_keeps_the_flag(tmp_path: Path) -> None:
    """LED .72 Q2: entries parsed from the paste buffer, then more text
    typed into it and not parsed, Save project -> the flag stays set (the
    document still lands: vacuity guard). The clear-it-anyway mutant ->
    False -> RED."""
    from textual.widgets import Button, TextArea

    src = _copy_case01(tmp_path) / "firmware.s19"
    text = b100_projects.change_document_bytes(
        [b100_projects.address_entry(PATCH_ADDRESS, PATCH_BYTES)]
    ).decode("utf-8")

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path / "app")
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src)
            app.action_show_screen("patch")
            await _wait_for(pilot, lambda: len(app.query("#patch_paste_parse_button")) > 0,
                            "the Patch Editor")
            panel = app.query_one("#patch_editor_panel", PatchEditorPanel)
            buffer = panel.query_one("#patch_paste_text", TextArea)
            buffer.load_text(text)
            # inc-2 (R-PUX2-006): #patch_paste_parse_button starts disabled while
            # blank and re-enables asynchronously on TextArea.Changed.
            parse_btn = panel.query_one("#patch_paste_parse_button", Button)
            await _wait_for(pilot, lambda: not parse_btn.disabled, "Parse pasted enabled")
            parse_btn.press()
            await _wait_for(pilot, lambda: len(app._change_service.document.entries) == 1,
                            "the parsed paste")
            buffer.load_text(text + '\n{ "entries": [')
            for _ in range(6):
                await pilot.pause()
            messages = await b100_projects.save_project(pilot, app, log, "P1")
            return messages, panel._dirty, app.workarea / "P1"

    messages, dirty, project = asyncio.run(_drive())
    assert any(m.startswith("Saved project to") for m in messages), messages
    assert (project / "patches" / "changes.json").is_file(), "the document was not written"
    assert dirty is True


# ---------------------------------------------------------------------------
# AT-B100-05 — HLR-167 black-box
# ---------------------------------------------------------------------------


async def _load_file_through_dialog(pilot, app: S19TuiApp, src: Path) -> None:
    await pilot.press("l")
    await _wait_for(
        pilot, lambda: is_load_dialog(app.screen), "the Load dialog"
    )
    assert await pilot.click("#load_path"), "click missed #load_path"
    await pilot.press("ctrl+a")
    await pilot.press("delete")
    await pilot.press(*str(src))
    assert await pilot.click("#load_ok"), "click missed #load_ok"
    await _wait_for(
        pilot,
        lambda: not is_load_dialog(app.screen)
        and str(app.query_one("#status_text", Label).render()).startswith("Loaded "),
        f"the durable load line after loading {src.name}",
    )


async def _open_project_through_dialog(pilot, app: S19TuiApp, name: str) -> None:
    await pilot.press("1")
    for _ in range(4):
        await pilot.pause()
    await pilot.press("p")
    await _wait_for(
        pilot, lambda: is_load_dialog(app.screen), "the Load dialog"
    )
    await highlight_row(pilot, app, name)
    assert await pilot.click("#load_ok"), "click missed #load_ok"
    await _wait_for(
        pilot,
        lambda: not is_load_dialog(app.screen),
        f"the Load dialog to close after loading {name}",
    )


@pytest.mark.parametrize("size", [(118, 54), (220, 60)])
def test_at_b100_05_save_project_saves_the_patched_image(
    tmp_path: Path, size: tuple
) -> None:
    """HLR-167's acceptance scene, by keys and clicks: load ``case_01``
    ``firmware.s19`` through the Load file dialog, add and apply
    ``0x8000007C DE AD BE EF`` in the Patch Editor (no save-back), Save
    project P1 through the current dialog (``ctrl+s``), then open P1 in a
    FRESH app through the Load project dialog (``p``). The project image,
    read by the independent reader, equals source + patch (0 differing
    addresses); the save status names 1 entry; the reopened Loaded panel
    names ``firmware.s19``. Both reference sizes, notifications on.

    RED (executed on 1d677ba, P-1): ``project firmware.s19 == in-memory
    patched image? False`` — the save copied the unpatched work copy."""
    src = _copy_case01(tmp_path) / "firmware.s19"
    base = tmp_path / "app"

    statuses: list = []

    async def _save_scene() -> str:
        app = S19TuiApp(base_dir=base)
        real_set_status = app.set_status

        def _capture(message, *args, **kwargs):
            statuses.append(str(message))
            return real_set_status(message, *args, **kwargs)

        app.set_status = _capture
        async with app.run_test(size=size, notifications=True) as pilot:
            await pilot.pause()
            await _load_file_through_dialog(pilot, app, src)
            await _add_entry_through_the_panel(pilot, app, "0x8000007C", "DE AD BE EF")
            assert await click_visible(pilot, "#patch_doc_apply_button"), (
                "click missed #patch_doc_apply_button"
            )
            await _wait_for(
                pilot, lambda: "Apply:" in _status_text(app), "the painted apply line"
            )
            await pilot.press("ctrl+s")
            await _wait_for(
                pilot,
                lambda: isinstance(app.screen, SaveProjectScreen),
                "the Save project dialog",
            )
            assert await pilot.click("#project_name"), "click missed #project_name"
            # Inc 11 re-pin (census D / F, LLR-175.3h / .4b): clear the prefilled
            # name, type it, and wait for its painted summary before Save.
            await sd.type_and_await_summary(pilot, app, "P1")
            assert await pilot.click("#save_ok"), "click missed #save_ok"
            await _wait_for(
                pilot,
                lambda: _status_text(app).startswith("Saved project to"),
                "the painted Save project success line",
            )
            return _painted_log(app)

    async def _reopen_scene() -> str:
        app = S19TuiApp(base_dir=base)
        async with app.run_test(size=size, notifications=True) as pilot:
            await pilot.pause()
            await _open_project_through_dialog(pilot, app, "P1")
            await _wait_for(
                pilot,
                lambda: "Loaded project 'P1'" in " ".join(
                    str(app.query_one(f"#log_line_{i}", Label).render())
                    for i in (1, 2, 3, 4)
                ),
                "the painted line naming the reopened project",
            )
            # Inc 6 (HLR-178): the dialog route opens the Load-result
            # panel; it is the oracle of what opened and why, then its
            # shown key ``esc`` closes it.
            await _wait_for(
                pilot,
                lambda: len(app.screen.query("#result_ok")) > 0,
                "the Load-result panel",
            )
            panel = await b100_projects.read_load_result_panel(pilot, app)
            await pilot.press("escape")
            await _wait_for(
                pilot,
                lambda: len(app.screen.query("#result_ok")) == 0,
                "the Load-result panel closed",
            )
            await _wait_for(
                pilot,
                lambda: "firmware.s19"
                in " ".join(
                    str(static.render()) for static in app.query("#loaded_slots Static")
                ),
                "the Loaded panel naming firmware.s19",
            )
            reopened_panels.append(panel)
            return " ".join(
                str(static.render()) for static in app.query("#loaded_slots Static")
            )

    painted = asyncio.run(_save_scene())
    project_image = _workarea(base) / "P1" / "firmware.s19"
    written = read_s19(project_image)
    expected = _patched(_source_data(), PATCH_ADDRESS, PATCH_BYTES)
    assert _differing(written.data, expected) == [], (
        "project firmware.s19 == in-memory patched image? False"
    )
    # The save status names the entry at both sizes: the verify line
    # (``save_back_status_suffix``) is checked as painted. The success
    # line's own clause is capped at the terminal width by the log, and
    # follows the project path, so it is checked on the full message the
    # app passed to ``set_status`` (independent of the temp-path depth).
    assert "1 entry applied before this save (0x8000007C)" in painted, painted
    success = next((m for m in statuses if m.startswith("Saved project to")), "")
    assert "1 change entry, 0 applied by this save" in success, statuses
    reopened_panels: list = []
    loaded_panel = asyncio.run(_reopen_scene())
    assert "firmware.s19" in loaded_panel, loaded_panel
    assert "Opened    firmware.s19" in reopened_panels[0], reopened_panels
    assert "recorded as the active variant" in reopened_panels[0], reopened_panels
    # Inc 7 (AT index: the "patched" line against ``derived_from``): the
    # base is the loaded source, which is not a file of P1, so the line
    # names it as outside the project; the patch is the 4 differing bytes.
    assert (
        "patched from firmware.s19 (not in this project); 4 bytes differ from it"
        in b100_projects.flat(reopened_panels[0])
    ), reopened_panels
    assert "identical" not in reopened_panels[0], reopened_panels


# ---------------------------------------------------------------------------
# TC-B100-59 Inc 8b arms — LLR-167.6a–g: the save-as plan's sub-folder rows,
# skipped links, one owner per landing, the MAC / A2L refusals before any
# folder (with the own-A2L exemption), the per-file cap, the R7 total.
# New Inc 8b symbols are imported inside their node; plan fields new at 8b
# are read with ``getattr`` so the base fails on the assertion.
# ---------------------------------------------------------------------------


def _spy_mkdir_8b(monkeypatch: pytest.MonkeyPatch, root: Path) -> list:
    """Every ``Path.mkdir`` call at or below ``root`` (made or refused)."""
    calls: list = []
    original = Path.mkdir
    anchor = os.path.normcase(os.path.abspath(str(root)))

    def _mkdir(self, *args, **kwargs):
        here = os.path.normcase(os.path.abspath(str(self)))
        if here == anchor or here.startswith(anchor.rstrip("\\/") + os.sep):
            calls.append(Path(self))
        return original(self, *args, **kwargs)

    monkeypatch.setattr(Path, "mkdir", _mkdir)
    return calls


def _spy_abort_8b(monkeypatch: pytest.MonkeyPatch) -> list:
    calls: list = []
    original = S19TuiApp._abort_save

    def _abort(self, *args, **kwargs):
        calls.append(1)
        return original(self, *args, **kwargs)

    monkeypatch.setattr(S19TuiApp, "_abort_save", _abort)
    return calls


async def _save_tolerant_8b(pilot, app: S19TuiApp, log, name: str) -> list:
    """Run the shipped Save project handler for ``name``; poll until an
    outcome line (the base's own refusal texts included) is painted, then
    return every message, so a RED on the base is read from its line and
    not from a wait that timed out."""
    from s19_app.tui.screens import SaveProjectPayload

    tokens = b100_projects.SAVE_OUTCOMES + ("already has", "Refusing")
    mark = len(log.messages)
    app._handle_save_dialog(SaveProjectPayload(parent_folder=str(app.workarea), project_name=name))
    for _ in range(200):
        if any(token in m for m in log.since(mark) for token in tokens):
            break
        await pilot.pause()
    for _ in range(6):
        await pilot.pause()
    return log.since(mark)


def _save_as_plan_8b(base: Path, monkeypatch: pytest.MonkeyPatch, name: str = "Q") -> tuple:
    """Open P, Save project as ``name``; returns (messages, last plan)."""
    plans = _capture_plans(monkeypatch)

    async def _drive() -> list:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await b100_projects.load_project(pilot, app, "P")
            return await _save_tolerant_8b(pilot, app, log, name)

    messages = asyncio.run(_drive())
    return messages, (plans[-1] if plans else None)


def test_tc_b100_59_save_as_plans_one_row_per_subfolder(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLR-167.6a: P with the 7 project homes and ``reports/2026/r2.md``,
    saved as Q → ``plan.folders`` 7 rows, ``reports`` count 2, the others
    1, and ``plan.copies`` 8 entries (P has no other top-level file).

    RED (base): the plan has no sub-folder rows. Negative control: no
    sub-folder rows → 0 rows."""
    base = tmp_path / "app"
    b100_projects.build_save_as_project(base)
    messages, plan = _save_as_plan_8b(base, monkeypatch)
    assert plan is not None, messages
    folders = {f.name: f.file_count for f in getattr(plan, "folders", ())}
    assert folders == {
        "flows": 1, "flowsets": 1, "patches": 1, "checks": 1,
        "reports": 2, "templates": 1, "splits": 1,
    }, folders
    assert len(getattr(plan, "copies", ())) == 8, getattr(plan, "copies", ())


def test_tc_b100_59_links_only_folder_and_skipped_links(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLR-167.6a (ruling Q9) / LLR-167.6b: ``splits`` holding only the
    junction ``splits/j`` → 1 folder row ``splits`` with count 0 whose
    skipped links hold ``splits/j``; with the three links of LLR-171.1a/b
    (``linked``, ``reports/j``, ``patches/l.json``) ``plan.skipped_links``
    holds exactly those 4 names.

    RED (base): no folder rows, no skipped links. Negative controls: a
    0-file folder omitted; links dropped from the plan."""
    b100_links.require_junctions()
    base = tmp_path / "app"
    sub = {k: v for k, v in b100_projects.SUBFOLDER_FILES.items() if not k.startswith("splits/")}
    project_dir = b100_projects.build_save_as_project(base, sub_files=sub)
    outside = b100_projects.outside_folder(tmp_path)
    b100_projects.add_junctions(project_dir, outside, ["splits/j"])
    try:
        links = b100_projects.add_three_links(project_dir, outside)
    except OSError as exc:
        pytest.skip(f"not run: a link could not be created here ({exc})")
    messages, plan = _save_as_plan_8b(base, monkeypatch)
    assert plan is not None, messages
    folders = {f.name: f for f in getattr(plan, "folders", ())}
    assert "splits" in folders, sorted(folders)
    assert folders["splits"].file_count == 0
    assert "splits/j" in folders["splits"].skipped_links, folders["splits"]
    assert sorted(getattr(plan, "skipped_links", ())) == sorted(list(links) + ["splits/j"])


def test_tc_b100_59_document_row_owns_its_landing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """LLR-167.6e (C5): P open with its recorded document
    ``patches/boost.json`` reopened in the Patch Editor, saved as Q → 1
    plan row lands at ``Q/patches/boost.json`` (the document row), the
    copy list lacks ``patches/boost.json``, and every landing appears once
    among the rows. Holds at base for the rows; guards the "both own the
    landing" mutant once the copy exists."""
    base = tmp_path / "app"
    b100_projects.seed_document_project(_workarea(base), "P")
    messages, plan = _save_as_plan_8b(base, monkeypatch)
    assert plan is not None, messages
    landings = [os.path.normcase(str(row.landing)) for row in plan.rows]
    assert len(landings) == len(set(landings)), landings
    boost = [row for row in plan.rows if row.landing.as_posix().endswith("Q/patches/boost.json")]
    assert len(boost) == 1, plan.rows
    assert "patches/boost.json" not in [c.relative for c in getattr(plan, "copies", ())]


def _merge_target_8b(base: Path, companion: str, payload: bytes) -> Path:
    """Existing project ``ab`` (not open) holding case_01's
    ``firmware.s19`` and the companion file ``companion``."""
    target = _workarea(base) / "ab"
    target.mkdir(parents=True, exist_ok=True)
    shutil.copy2(CASE01_DIR / "firmware.s19", target / "firmware.s19")
    (target / companion).write_bytes(payload)
    return target


async def _load_companion_8b(pilot, app: S19TuiApp, path: Path) -> None:
    if path.suffix.lower() == ".a2l":
        app.load_a2l_from_path(path)
        await settle_workers(pilot)
        await _wait_for(
            pilot,
            lambda: app.current_a2l_path is not None
            and app._running_session_action() is None,
            "the A2L load",
        )
    else:
        app._load_path_from_user_input(path)
        await _wait_for(
            pilot,
            lambda: app.current_file is not None
            and app.current_file.mac_path is not None
            and app.current_file.mac_path.name == path.name,
            "the MAC load",
        )


@pytest.mark.parametrize(
    "kind, session_name, target_name, token",
    [
        ("mac", "b.mac", "a.mac", "already has a MAC file"),
        ("a2l", "b.a2l", "a.a2l", "already has an A2L file"),
    ],
)
def test_tc_b100_59_second_companion_is_refused_before_any_folder(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    kind: str,
    session_name: str,
    target_name: str,
    token: str,
) -> None:
    """LLR-167.6c / .6d (LED .66): merge target ``ab`` holding ``a.mac``
    (``a.a2l``) and a session MAC ``b.mac`` (A2L ``b.a2l``) → 1 status
    message holding "already has a MAC file" ("an A2L file") and "choose
    another name", 0 ``mkdir`` calls at or below ``ab`` (spy), 0
    ``_abort_save`` runs, ``ab`` unchanged.

    RED (base): the refusal is decided after ``project_dir.mkdir`` (spy 1
    call) and its line has no next step. Negative control: the in-body
    check kept after ``mkdir``."""
    base = tmp_path / "app"
    companion = "firmware.mac" if kind == "mac" else "firmware.a2l"
    source_bytes = (CASE01_DIR / companion).read_bytes()
    target = _merge_target_8b(base, target_name, source_bytes)
    before = b100_projects.tree_digests(target)
    src = _copy_case01(tmp_path, "firmware.s19", companion)
    session_file = src / session_name
    (src / companion).rename(session_file)
    calls = _spy_mkdir_8b(monkeypatch, target)
    aborts = _spy_abort_8b(monkeypatch)

    async def _drive() -> list:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src / "firmware.s19")
            await _load_companion_8b(pilot, app, session_file)
            calls.clear()
            return await _save_tolerant_8b(pilot, app, log, "ab")

    messages = asyncio.run(_drive())
    lines = [m for m in messages if token in m and "choose another name" in m]
    assert len(lines) == 1, messages
    assert calls == [], calls
    assert aborts == [], aborts
    assert b100_projects.tree_digests(target) == before


@pytest.mark.parametrize("same_bytes", [True, False])
def test_tc_b100_59_own_a2l_by_name_and_bytes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, same_bytes: bool
) -> None:
    """LLR-167.6f (pre-ruling 5): merge target ``ab`` holding
    ``firmware.a2l``; the session A2L is ``firmware.a2l`` loaded from
    elsewhere. Same bytes → saved, 1 A2L file in ``ab``, 0
    ``firmware_1.a2l``; one byte different → 1 status message holding
    "already has an A2L file", 0 ``mkdir`` calls at or below ``ab``.

    RED (base): the other-bytes arm is refused after ``mkdir`` (spy 1
    call) — or, if the base refuses by name, the same-bytes arm. Negative
    control: exempting by name only → the other-bytes arm saves."""
    base = tmp_path / "app"
    source_bytes = (CASE01_DIR / "firmware.a2l").read_bytes()
    target_bytes = source_bytes if same_bytes else source_bytes + b"\n"
    target = _merge_target_8b(base, "firmware.a2l", target_bytes)
    src = _copy_case01(tmp_path, "firmware.s19", "firmware.a2l")
    calls = _spy_mkdir_8b(monkeypatch, target)

    async def _drive() -> list:
        app = S19TuiApp(base_dir=base)
        log = b100_projects.StatusLog(app)
        async with app.run_test(size=(220, 60)) as pilot:
            await pilot.pause()
            await _load_image(pilot, app, src / "firmware.s19")
            await _load_companion_8b(pilot, app, src / "firmware.a2l")
            calls.clear()
            return await _save_tolerant_8b(pilot, app, log, "ab")

    messages = asyncio.run(_drive())
    a2l_files = sorted(p.name for p in target.iterdir() if p.suffix.lower() == ".a2l")
    if same_bytes:
        assert any(m.startswith("Saved project to") for m in messages), messages
        assert a2l_files == ["firmware.a2l"], a2l_files
    else:
        assert len([m for m in messages if "already has an A2L file" in m]) == 1, messages
        assert calls == [], calls


@pytest.mark.parametrize("extra", [1, 0])
def test_tc_b100_59_file_over_the_cap_is_refused_in_the_plan(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, extra: int
) -> None:
    """LLR-167.6g (cap lowered to 1 024 bytes for the test, read at call
    time): ``P/splits/big.bin`` at cap + 1 → 1 status message naming
    ``splits/big.bin`` and holding "too large to copy" and "move it out of
    the project folder, then save again", 0 ``mkdir`` calls at or below Q,
    Q absent; at exactly the cap → saved and ``Q/splits/big.bin`` byte-equal.

    RED (base): the sub-folder is not copied, nothing refuses. Negative
    controls: ``>=`` → the at-cap arm refused; the check after ``mkdir``."""
    base = tmp_path / "app"
    payload = b"\x5a" * (1024 + extra)
    b100_projects.build_save_as_project(base, sub_files={"splits/big.bin": payload})
    monkeypatch.setattr(workspace_module, "DEFAULT_COPY_SIZE_CAP_BYTES", 1024)
    target = _workarea(base) / "Q"
    calls = _spy_mkdir_8b(monkeypatch, target)
    messages, _ = _save_as_plan_8b(base, monkeypatch)
    if extra:
        lines = [
            m for m in messages
            if "splits/big.bin" in m
            and "too large to copy" in m
            and "move it out of the project folder, then save again" in m
        ]
        assert len(lines) == 1, messages
        assert calls == [] and not target.exists(), calls
    else:
        assert any(m.startswith("Saved project to") for m in messages), messages
        landed = target / "splits" / "big.bin"
        assert landed.is_file() and landed.read_bytes() == payload, sorted(b100_projects.tree_digests(target))


def _reference_tree_8b(tmp_path: Path) -> Path:
    """The gather prototype's reference tree: ``flows/f.json``,
    ``flows/sub/g.json`` (30 bytes), ``patches/a.json``, the junction
    ``flows/link`` reaching a 10 MiB outside file, the top-level
    ``firmware.s19`` (4 000 bytes), ``firmware.a2l`` (300 bytes) and
    ``project.json``."""
    project_dir = tmp_path / "ref" / "P"
    b100_projects.write_tree(
        project_dir,
        {
            "flows/f.json": b"f" * 10,
            "flows/sub/g.json": b"g" * 30,
            "patches/a.json": b"a" * 20,
            "firmware.s19": b"s" * 4000,
            "firmware.a2l": b"l" * 300,
            "project.json": b"{}",
        },
    )
    outside = tmp_path / "ref" / "outside"
    outside.mkdir(parents=True)
    (outside / "big.bin").write_bytes(b"\0" * (10 * 1024 * 1024))
    b100_projects.add_junctions(project_dir, outside, ["flows/link"])
    return project_dir


def _planned_8b(project_dir: Path, image_size: int = 5000):
    from s19_app.tui.services.project_gather_service import PlannedFile

    return [
        PlannedFile(role="image", source=project_dir / "firmware.s19", name="firmware.s19",
                    digest="0" * 64, size=image_size),
        PlannedFile(role="a2l", source=project_dir / "firmware.a2l", name="firmware.a2l",
                    digest="1" * 64, size=300),
    ]


def test_tc_b100_59_plan_total_counts_every_written_byte(tmp_path: Path) -> None:
    """LLR-171.1i / .1d (R7, R14) through the planner: the reference tree,
    target Q new, image row 5 000 bytes (the EMITTED size), A2L row 300 →
    folders ``flows`` 2 and ``patches`` 1, skipped links ``flows/link``,
    copies 3 (0 top-level copies), ``total_bytes`` 90 112 (8 192 + 4 096 +
    3 × 4 096 + 65 536): not 86 016 (source image), not 70 896 (no
    rounding), not 24 576 (no margin); the 10 MiB behind the link not
    counted. Merge target with the same inventory → 0 folders, 0 copies.

    RED (base): ``inventory_project_tree`` does not exist (new symbol)."""
    b100_links.require_junctions()
    from s19_app.tui.services.project_gather_service import inventory_project_tree
    from s19_app.tui.services.project_gather_service import plan_project_save

    project_dir = _reference_tree_8b(tmp_path)
    inventory = inventory_project_tree(project_dir)
    target = tmp_path / "ref" / "Q"
    plan = plan_project_save(
        target, target_kind="new", files=_planned_8b(project_dir), image="test image",
        manifest_keys=(), inventory=inventory,
    )
    assert plan.refusal is None, plan.refusal
    assert {f.name: f.file_count for f in plan.folders} == {"flows": 2, "patches": 1}
    assert list(plan.skipped_links) == ["flows/link"], plan.skipped_links
    assert sorted(c.relative for c in plan.copies) == [
        "flows/f.json", "flows/sub/g.json", "patches/a.json"
    ]
    assert plan.total_bytes == 90112, plan.total_bytes
    merge = plan_project_save(
        tmp_path / "ref" / "P", target_kind="merge", files=_planned_8b(project_dir),
        image="test image", manifest_keys=(), inventory=inventory,
    )
    assert merge.folders == () and merge.copies == (), (merge.folders, merge.copies)


def test_tc_b100_59_plan_total_rounding_per_file(tmp_path: Path) -> None:
    """LLR-171.1i rounding (R7): copies of 0, 1, 4 096 and 4 097 bytes and
    no file rows → ``total_bytes`` 0 + 4 096 + 4 096 + 8 192 + 65 536 =
    81 920.

    RED (base): new symbols."""
    from s19_app.tui.services.project_gather_service import inventory_project_tree
    from s19_app.tui.services.project_gather_service import plan_project_save

    project_dir = tmp_path / "round" / "P"
    b100_projects.write_tree(
        project_dir,
        {
            "reports/z0": b"",
            "reports/z1": b"x",
            "reports/z4096": b"x" * 4096,
            "reports/z4097": b"x" * 4097,
        },
    )
    plan = plan_project_save(
        tmp_path / "round" / "Q", target_kind="new", files=[], image="none",
        manifest_keys=(), inventory=inventory_project_tree(project_dir),
    )
    assert plan.total_bytes == 81920, plan.total_bytes


@pytest.mark.parametrize("size, refused", [(1025, True), (1024, False)])
def test_tc_b100_59_plan_cap_refusal_names_the_file(
    tmp_path: Path, size: int, refused: bool
) -> None:
    """LLR-167.6g (row 6a) through the planner, ``size_cap`` 1 024:
    ``splits/big.bin`` of 1 025 bytes → the refusal holds
    ``splits/big.bin``, "too large to copy", "over 1024 bytes" and "move it
    out of the project folder, then save again", 0 rows; 1 024 bytes →
    refusal None and the folder ``splits`` counts 1.

    RED (base): new symbols. Negative control: ``>=`` → 1 024 refused."""
    from s19_app.tui.services.project_gather_service import inventory_project_tree
    from s19_app.tui.services.project_gather_service import plan_project_save

    project_dir = tmp_path / "cap" / "P"
    b100_projects.write_tree(project_dir, {"splits/big.bin": b"b" * size})
    plan = plan_project_save(
        tmp_path / "cap" / "Q", target_kind="new", files=[], image="none",
        manifest_keys=(), inventory=inventory_project_tree(project_dir), size_cap=1024,
    )
    if refused:
        for token in ("splits/big.bin", "too large to copy", "over 1024 bytes",
                      "move it out of the project folder, then save again"):
            assert token in (plan.refusal or ""), (token, plan.refusal)
        assert plan.rows == ()
    else:
        assert plan.refusal is None, plan.refusal
        assert {f.name: f.file_count for f in plan.folders} == {"splits": 1}


# ---------------------------------------------------------------------------
# E5 round 2 — mutant survivors (Inc 12b corrective pass, tests only)
# ---------------------------------------------------------------------------


def test_tc_b100_17_emit_that_reports_no_placement_is_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """TC-B100-17 (LED .53, the emit must land through the placement claim;
    mutant 071): the emit returns a path but never reports its placement
    (the real ``save_patched_image`` called without ``on_placed``) → the
    save is refused with ``Project NOT saved: could not save — the patched
    image was not written: Patched image saved as firmware.s19…`` as the
    last line, never the generic ``an unexpected error stopped the save``,
    and no ``project.json`` is written.

    Why: a landed file the save cannot account for cannot be rolled back
    or recorded; the refusal must name the image as the thing not written.
    Negative control: the check reads only ``path is None`` → the missing
    placement record reaches ``landed[0]`` → the generic unexpected-error
    line → RED."""
    real_emit = app_module.deps.save_patched_image

    def _emit_unreported(*args, **kwargs):
        kwargs.pop("on_placed", None)
        return real_emit(*args, **kwargs)

    monkeypatch.setattr(app_module.deps, "save_patched_image", _emit_unreported)

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    statuses: list = []
    _lines, project, _ = _save_session(tmp_path, scenario, statuses=statuses)
    refused = [m for m in statuses if m.startswith("Project NOT saved")]
    assert refused and refused[-1].startswith(
        "Project NOT saved: could not save — the patched image was not written: "
        "Patched image saved as firmware.s19"
    ), statuses
    assert not any("an unexpected error stopped the save" in m for m in statuses), statuses
    assert not (project / "project.json").exists()


def test_tc_b100_58_save_project_surfaces_the_emit_verify(tmp_path: Path) -> None:
    """LLR-167.4 / HLR-004 (verify-on-save), interfaces S-b ("the handler
    … when committed and emitting, ``adopt_rederived`` and
    ``_surface_verify_result``"; mutant 082): a patched image saved as
    ``P1`` → the status log holds ``Saved + verified: firmware.s19`` (the
    emitted image re-read and found equal to the derived image) before the
    ``Saved project to …P1…`` line.

    Why: the verify is the engineer's proof that the image on disk is the
    image the editor derived; a Save project that emits without surfacing
    it says nothing about the written bytes. Negative control: the
    emit's verify result not handed to the save summary → no ``Saved +
    verified`` line → RED."""

    async def scenario(app, pilot) -> None:
        _add(app, PATCH_ADDRESS, PATCH_BYTES)
        _apply(app)

    statuses: list = []
    _lines, project, _ = _save_session(tmp_path, scenario, statuses=statuses)
    verified = [i for i, m in enumerate(statuses) if m.startswith("Saved + verified: firmware.s19")]
    saved = [i for i, m in enumerate(statuses) if m.startswith("Saved project to")]
    assert (project / "project.json").is_file(), statuses
    assert verified and saved and verified[-1] < saved[-1], statuses
