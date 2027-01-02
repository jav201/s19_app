"""Direction B app-shell tests — batch-02-direction-b-restyle, increments 2-11.

Covers the increment-2 LLRs:
  - LLR-002.1 — rail-driven content swap (the ``.hidden``-toggle mechanism)
  - LLR-002.3 — empty-state panel when no file is loaded
  - LLR-006.1 — density cycle action (``Ctrl+D``)
  - LLR-006.2 — density default (Comfortable at startup)
  - LLR-007.1 (skeleton) — the two-regime ``width-narrow`` class

the increment-3 LLRs:
  - LLR-001.1 — activity-rail composition (9 ordered items on keys 1-9;
    batch-49 LLR-083.1 appended Checks as the 9th)
  - LLR-001.2 — single active rail item (Workspace active at startup)
  - LLR-001.3 — rail glyph rendering with ASCII fallback

the increment-4 LLRs:
  - LLR-003.1 — command-bar composition (present on every screen)
  - LLR-003.3 — command-palette type-to-filter
  - LLR-004.3 — ``Ctrl+K`` opens/focuses the palette
  - LLR-011.3 — project-name / A2L-filename labels in the command bar

the increment-5 LLRs:
  - LLR-008.1 — Workspace three-pane structure + two-regime width layout
  - LLR-008.2 — Workspace data wiring unchanged (renderers / hex caps)

the increment-6 LLRs:
  - LLR-009.1 — A2L Explorer two-pane structure + two-regime width layout
  - LLR-009.2 — A2L data wiring unchanged (filtering / paging renderers)
  - LLR-010.1 — MAC View two-pane structure + two-regime width layout
  - LLR-010.2 — MAC data wiring unchanged (paging renderer / overlay)

the increment-7 LLRs:
  - LLR-011.1 — Issues Report is a dedicated rail screen (not the Status tile)
  - LLR-011.2 — Issues behavior preserved (severity / filters / paging / jump)
  - LLR-002.3 — empty-state panel for the re-laid-out Workspace / Issues screens

the increment-8 LLRs:
  - LLR-015.1 — the three Load / Save / Load-Project modals re-skinned to the
    Calm Dark token set (no hard-coded color, single accent, no light variant)
  - LLR-015.2 — modal behavior preserved (``validate_project_files``
    cardinality, ``copy_into_workarea`` containment, path resolution)

the increment-9 LLRs:
  - LLR-012.1 — the Memory Map renders coverage from the existing
    ``LoadedFile.ranges`` / ``range_validity`` (no new coverage computation)
  - LLR-002.2 — the Bookmarks rail item opens a neutral "coming soon"
    placeholder screen (no persistence logic)
  - LLR-012.4 — the scaffolds add no new processing module / processing lib

and the increment-10 LLRs:
  - LLR-012.2 — the Patch Editor is an inert before/after view shell with
    address/bytes inputs wired to no patch-apply / undo / redo logic
  - LLR-012.3 — the A2B Diff is a static three-column placeholder (range
    list, hex A, hex B) with constant sample rows and PLACEHOLDER markers,
    no second-file load path and no diff computation
  - LLR-012.4 — the deferred-logic guard is completed for all scaffolds and
    extended to ``pyproject.toml``

and the increment-11 LLRs (the dedicated no-regression / behavior sweep):
  - LLR-004.4 — every pre-batch ``BINDINGS`` action keeps a keyboard path;
    the ``1``/``2``/``3`` view-toggle -> rail remap and the ``#view_bar``
    removal are recorded as intended supersession, not regressions
  - LLR-013.1 — every new Direction B control (rail items, command-bar
    inputs, density toggle, scaffold inputs) has a working keyboard path
  - LLR-013.2 — the footer/status bar reflects the active screen's
    ``show=True`` bindings, compared against the increment-1 keymap proposal
  - LLR-014.1 — the engine / data-processing modules (``core.py``,
    ``hexfile.py``, ``range_index.py``, ``validation/``, ``tui/a2l.py``,
    ``tui/mac.py``, ``tui/color_policy.py``) are behaviorally unchanged
  - LLR-014.2 — the pre-batch ``pytest`` suite passes; engine/parser/
    validation test files are unmodified vs the batch start

Test cases: TC-003, TC-014, TC-015, TC-037 (increment 2);
TC-001, TC-002, TC-035 (increment 3);
TC-006, TC-010, TC-036, TC-038 (increment 4 — TC-007/008/009/039 live
in ``tests/test_tui_commandbar.py``);
TC-017, TC-018 (increment 5);
TC-019, TC-020, TC-021, TC-022 (increment 6);
TC-023, TC-024, TC-037 (Workspace sub-case) (increment 7);
TC-033, TC-034 (increment 8);
TC-025, TC-004, TC-028 (scaffold side) (increment 9);
TC-026, TC-027, TC-028 (completion) (increment 10);
TC-011, TC-029, TC-030, TC-031, TC-032 (increment 11).

Increment-11 design note — keymap proposal vs. realised implementation
(TC-030). The increment-1 ``keymap-proposal.md`` §3 lists *per-screen*
``show=True`` paging actions (e.g. ``a2l_tags_page_next`` on the A2L
Explorer). The implementation chosen in increments 2-7 realises those
per-screen sets through a *single* app-level ``BINDINGS`` set: the four
paging keys (``period`` / ``comma`` / ``plus`` / ``minus``) are
``show=True`` globally and dispatch *context-sensitively* via
``_active_view_name`` — ``hex_page_next`` on Workspace, ``a2l_tags_page_*``
on A2L Explorer, ``mac_records_page_*`` on MAC View, and so on. The footer
therefore shows a constant chip set on every screen; the per-screen
behaviour is in the *action dispatch*, not in per-screen ``Binding``
objects. This is the realised contract, not a regression: the keymap
proposal §3 itself defines a screen's footer as "global footer set + that
screen's per-screen ``show=True`` set", and a single dispatcher binding
that is always ``show=True`` is a superset of every screen's expected set.
TC-030 verifies (a) the global footer set is present on every screen and
(b) the paging keys the keymap assigns to a screen are present in that
screen's footer — an honest, non-weakened reading of LLR-013.2.

The app is driven headlessly via ``App.run_test()`` (the harness pattern of
``tests/test_tui_app.py``): an ``async def _drive()`` body wrapped by
``asyncio.run``, asserting on widget-tree state read back via ``query_one`` /
``query`` and CSS-class membership.

Scope note for TC-037: increment 2 delivers the ``EmptyStatePanel`` widget
and wires it into the rail screen slots it owns this increment — the
Memory Map / Issues / Patch / Diff / Bookmarks scaffolds. The Workspace /
A2L / MAC screens still wrap their pre-batch layouts this increment; their
empty-state integration lands with the per-screen re-layout (increments
5-7). TC-037 here verdicts the Memory Map empty state and the panel widget
itself; the Workspace/A2L/MAC empty state is re-verdicted in increments 5-7.
"""

from __future__ import annotations

import asyncio
import subprocess
from pathlib import Path

from textual.binding import Binding
from textual.widgets import Input

from s19_app.tui.app import S19TuiApp
from s19_app.tui.app import RAIL_ENTRIES_B94 as RAIL_ENTRIES
from s19_app.tui.command_bar import CommandBar
from s19_app.tui.insight_style import human_bytes
from s19_app.tui.models import LoadedFile
from s19_app.tui.rail import Rail, RailItem
from s19_app.tui.screens_directionb import EmptyStatePanel
from s19_app.tui.screens_directionb import MemoryMapPanel


# The 12 Direction B rail screen container ids, in rail order (keys 1-9 then
# 0 for the 10th digit-bound screen; batch-94 LLR-002.1 inserts the Check
# Editor after Patch Editor on the `=` binding and US-007 inserts Flow
# Execution after Flow Builder on the `]` binding — the digits still bind the
# ten pre-batch-94 screens).
SCREEN_IDS = [
    "screen_workspace",
    "screen_a2l",
    "screen_mac",
    "screen_map",
    "screen_issues",
    "screen_patch",
    "screen_check_editor",
    "screen_diff",
    "screen_flow",
    "screen_flow_execution",
    "screen_checks",
    "screen_crc_designer",
]

# Rail screen-key -> container id, matching S19TuiApp.SCREEN_CONTAINER_IDS.
SCREEN_KEYS = [
    "workspace",
    "a2l",
    "mac",
    "map",
    "issues",
    "patch",
    "check_editor",
    "diff",
    "flow",
    "flow_execution",
    "checks",
    "crc_designer",
]

# The digit-bound screens: keys 1-9 and 0 bind the ten pre-batch-94 screens
# (the digit row was exhausted at 10 surfaces — batch-94 R-1); the Check
# Editor routes through the `equals_sign` binding and Flow Execution through
# the `right_square_bracket` binding instead, so the digit census derives by
# excluding both, in rail order.
_NON_DIGIT_SCREEN_KEYS = ("check_editor", "flow_execution")
DIGIT_SCREEN_IDS = [
    sid for key, sid in zip(SCREEN_KEYS, SCREEN_IDS)
    if key not in _NON_DIGIT_SCREEN_KEYS
]
DIGIT_SCREEN_KEYS = [key for key in SCREEN_KEYS if key not in _NON_DIGIT_SCREEN_KEYS]

# Rail keys in rail order: digits 1-9 then 0 for the 10th digit-bound screen.
RAIL_KEYS_IN_ORDER = "1234567890"

# Consistency guard (C-28 rail census): the test enumerations MUST track the
# production rail — a future rail add/remove that skips these trips loudly here.
assert len(SCREEN_IDS) == len(SCREEN_KEYS) == len(RAIL_ENTRIES), (
    "rail census drift: SCREEN_IDS/SCREEN_KEYS must match len(RAIL_ENTRIES)"
)
assert len(DIGIT_SCREEN_IDS) == len(RAIL_KEYS_IN_ORDER) == 10, (
    "digit census drift: exactly ten digit-bound screens"
)


def _visible_screens(app: S19TuiApp) -> list[str]:
    """Return the ids of the rail screen containers not carrying ``.hidden``."""
    return [
        sid
        for sid in SCREEN_IDS
        if "hidden" not in app.query_one(f"#{sid}").classes
    ]


# ---------------------------------------------------------------------------
# TC-003 — rail activation swaps content (LLR-002.1)
# ---------------------------------------------------------------------------


def test_tc003_only_one_screen_visible_at_startup(tmp_path: Path) -> None:
    """At startup exactly the Workspace rail screen is visible (LLR-002.1).

    Intent: the 8-container body must not show 8 panes at once; the
    ``.hidden`` default is correct and only Workspace is active on mount.
    """

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            return _visible_screens(app)

    visible = asyncio.run(_drive())
    assert visible == ["screen_workspace"], (
        f"Expected only Workspace visible at startup, got {visible}"
    )


def test_tc003_show_screen_swaps_to_each_rail_screen(tmp_path: Path) -> None:
    """``action_show_screen`` shows the target and hides the other seven.

    Intent: the rail-driven content swap (LLR-002.1) keeps exactly one rail
    screen visible for every one of the eight screen keys — the swap reuses
    the ``.hidden``-class show/hide mechanism, not ``push_screen``.
    """

    async def _drive() -> dict[str, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        result: dict[str, list[str]] = {}
        async with app.run_test() as pilot:
            await pilot.pause()
            for key, expected_id in zip(SCREEN_KEYS, SCREEN_IDS):
                app.action_show_screen(key)
                await pilot.pause()
                result[expected_id] = _visible_screens(app)
        return result

    per_key = asyncio.run(_drive())
    for expected_id, visible in per_key.items():
        assert visible == [expected_id], (
            f"Activating {expected_id} left {visible} visible "
            f"(expected exactly [{expected_id}])"
        )


def test_tc003_rail_keys_1_to_9_route_screens(tmp_path: Path) -> None:
    """Pressing keys ``1``-``9`` activates rail screens 1-9 in order.

    Intent: the keymap-proposal binding of digits 1-9 to
    ``show_screen(...)`` is wired (batch-49 LLR-083.3 adds key 9 → Checks);
    pressing each digit makes exactly its rail screen visible. The legacy
    ``1``/``2``/``3`` view-toggle meaning is intentionally superseded
    (LLR-004.4).
    """

    async def _drive() -> dict[str, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        result: dict[str, list[str]] = {}
        async with app.run_test() as pilot:
            await pilot.pause()
            for digit, expected_id in zip("123456789", DIGIT_SCREEN_IDS):
                await pilot.press(digit)
                await pilot.pause()
                result[digit] = _visible_screens(app)
        return result

    per_digit = asyncio.run(_drive())
    for digit, expected_id in zip("123456789", DIGIT_SCREEN_IDS):
        assert per_digit[digit] == [expected_id], (
            f"Key '{digit}' should activate {expected_id}, "
            f"got {per_digit[digit]}"
        )


# ---------------------------------------------------------------------------
# TC-015 — startup density default (LLR-006.2)
# ---------------------------------------------------------------------------


def test_tc015_startup_density_is_comfortable(tmp_path: Path) -> None:
    """The workspace body carries the Comfortable density class at startup.

    Intent: LLR-006.2 fixes Comfortable as the default startup density;
    the ``#workspace_body`` root must carry ``density-comfortable`` and
    not ``density-compact`` on mount.
    """

    async def _drive() -> tuple[bool, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            body = app.query_one("#workspace_body")
            return body.has_class("density-comfortable"), body.has_class(
                "density-compact"
            )

    comfortable, compact = asyncio.run(_drive())
    assert comfortable, "Startup density class should be density-comfortable"
    assert not compact, "Startup must not carry density-compact"


# ---------------------------------------------------------------------------
# TC-014 — Ctrl+D cycles density (LLR-006.1)
# ---------------------------------------------------------------------------


def test_tc014_ctrl_d_cycles_density(tmp_path: Path) -> None:
    """``Ctrl+D`` cycles density Comfortable -> Compact -> Comfortable.

    Intent: LLR-006.1 — the density toggle flips a single density class on
    the workspace root, and the modified-key binding stays a clean toggle
    (no third state, no stuck both-classes state).
    """

    async def _drive() -> list[tuple[bool, bool]]:
        app = S19TuiApp(base_dir=tmp_path)
        states: list[tuple[bool, bool]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            body = app.query_one("#workspace_body")
            states.append(
                (
                    body.has_class("density-comfortable"),
                    body.has_class("density-compact"),
                )
            )
            for _ in range(2):
                await pilot.press("ctrl+d")
                await pilot.pause()
                states.append(
                    (
                        body.has_class("density-comfortable"),
                        body.has_class("density-compact"),
                    )
                )
        return states

    states = asyncio.run(_drive())
    # start -> comfortable; after 1st Ctrl+D -> compact; after 2nd -> comfortable
    assert states[0] == (True, False), f"start state {states[0]}"
    assert states[1] == (False, True), f"after 1x Ctrl+D {states[1]}"
    assert states[2] == (True, False), f"after 2x Ctrl+D {states[2]}"


def test_tc014_cycle_density_action_toggles(tmp_path: Path) -> None:
    """``action_cycle_density`` is an exclusive two-state toggle.

    Intent: each call swaps exactly one density class for the other — the
    body is never left with both or neither density class.
    """

    async def _drive() -> list[tuple[bool, bool]]:
        app = S19TuiApp(base_dir=tmp_path)
        states: list[tuple[bool, bool]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            body = app.query_one("#workspace_body")
            for _ in range(3):
                app.action_cycle_density()
                await pilot.pause()
                states.append(
                    (
                        body.has_class("density-comfortable"),
                        body.has_class("density-compact"),
                    )
                )
        return states

    states = asyncio.run(_drive())
    for comfortable, compact in states:
        assert comfortable != compact, (
            "Density must be exactly one of comfortable/compact, "
            f"got comfortable={comfortable} compact={compact}"
        )
    assert states == [(False, True), (True, False), (False, True)]


# ---------------------------------------------------------------------------
# TC-037 — empty-state panel when no file is loaded (LLR-002.3)
# ---------------------------------------------------------------------------


def test_tc037_empty_state_panel_prompts_to_load() -> None:
    """The ``EmptyStatePanel`` widget renders a load prompt (LLR-002.3).

    Intent: the no-file-loaded panel must prompt a load action rather than
    show a blank pane or an error; the prompt text references the load key.
    """

    panel = EmptyStatePanel()
    assert panel.id == "empty_state_panel"
    text = panel.PROMPT_TEXT.lower()
    assert "no file loaded" in text, f"prompt should state no-file: {text!r}"
    assert "load" in text, f"prompt should invite a load action: {text!r}"


def test_tc037_memory_map_shows_empty_state_with_no_file(tmp_path: Path) -> None:
    """Activating Memory Map with no LoadedFile shows the empty-state panel.

    Intent: LLR-002.3 — a rail screen activated while no file is loaded
    shows a neutral empty-state panel, not an error or a blank pane. The
    Memory Map slot is the increment-2-owned scaffold; Workspace/A2L/MAC
    empty-state integration lands with their re-layout (increments 5-7).
    """

    async def _drive() -> tuple[bool, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            no_file = app.current_file is None
            app.action_show_screen("map")
            await pilot.pause()
            screen_map = app.query_one("#screen_map")
            panels = screen_map.query(EmptyStatePanel)
            return no_file, len(panels)

    no_file, panel_count = asyncio.run(_drive())
    assert no_file, "precondition: no file loaded"
    assert panel_count == 1, (
        f"Memory Map should show exactly one empty-state panel, "
        f"found {panel_count}"
    )


def test_tc037_scaffold_screens_carry_empty_state(tmp_path: Path) -> None:
    """Every rail screen activated with no file shows a neutral, non-blank state.

    Intent: LLR-002.3 — no rail screen activated before any load is left
    blank. The neutral state takes one of two forms: the file-dependent
    screens (Workspace, A2L, MAC, Memory Map, Issues) each carry an
    ``EmptyStatePanel``; the always-static screens (Bookmarks placeholder,
    and the Patch / Diff ``ScreenScaffold`` slots) carry their own neutral
    content. This test asserts that every one of the 8 rail screens, when
    activated with no file loaded, has at least one non-blank widget — so
    the intent ("never a blank pane") holds for the whole rail.

    As of increment 9 the Memory Map and Bookmarks scaffolds gained real
    content: Memory Map keeps an ``EmptyStatePanel`` (it is file-dependent),
    Bookmarks shows a ``BookmarksPlaceholder`` instead. The remaining
    ``ScreenScaffold`` slots are Patch and Diff.
    """
    from textual.widgets import Static

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            counts: dict[str, int] = {}
            for key, sid in zip(SCREEN_KEYS, SCREEN_IDS):
                app.action_show_screen(key)
                await pilot.pause()
                screen = app.query_one(f"#{sid}")
                # A non-blank screen has at least one Static descendant
                # carrying visible text (an EmptyStatePanel, a placeholder,
                # or a scaffold body) — none is an error and none is blank.
                non_blank = sum(
                    1
                    for static in screen.query(Static)
                    if str(static.render()).strip()
                )
                counts[sid] = non_blank
            return counts

    counts = asyncio.run(_drive())
    for sid, non_blank in counts.items():
        assert non_blank >= 1, (
            f"rail screen {sid} must show a non-blank neutral state with "
            f"no file loaded, found {non_blank} non-blank Static widgets"
        )


# ===========================================================================
# Increment 3 — activity rail widget + rail navigation wiring
# ===========================================================================

# The 12 rail items, in rail order, paired with their screen key and the
# normative LLR-001.3 glyph -> screen mapping table (Unicode + ASCII).
# batch-49 (LLR-083.1): Checks appended as the 9th entry on key 9.
# batch-58 (LLR-V1.1): CRC Designer appended as the 10th entry on key 0.
# batch-94 (LLR-002.1): Check Editor inserted after Patch Editor on the
# `=` binding; Flow Execution inserted after Flow Builder on the `]` binding
# (the digit row was exhausted at 10 surfaces — R-1 closure). The glyph/ascii
# pairs are the Phase-3 chrome census (✓ / K — C is Checks; ▶ / > — the fx_a
# run glyph).
EXPECTED_RAIL = [
    ("workspace", "◫", "#"),
    ("a2l", "≡", "="),
    ("mac", "◉", "@"),
    ("map", "▤", "M"),
    ("issues", "!", "!"),
    ("patch", "✎", "P"),
    ("check_editor", "✓", "K"),
    ("diff", "⏚", "D"),
    ("flow", "✦", "F"),
    ("flow_execution", "▶", ">"),
    ("checks", "▪", "C"),
    ("crc_designer", "⊕", "R"),
]

# The digit-bound EXPECTED_RAIL rows (the Check Editor routes via `=` and
# Flow Execution via `]`, not a digit) — the digit-routing tests zip these
# with "123456789"/"0".
DIGIT_EXPECTED_RAIL = [
    entry for entry in EXPECTED_RAIL if entry[0] not in _NON_DIGIT_SCREEN_KEYS
]


# ---------------------------------------------------------------------------
# TC-001 — rail composes 9 ordered items on keys 1-9 (LLR-001.1 / LLR-083.1)
# ---------------------------------------------------------------------------


def test_tc001_rail_composes_nine_ordered_items(tmp_path: Path) -> None:
    """The activity rail composes exactly 12 items in the keymap rail order.

    Intent: LLR-001.1 / batch-49 LLR-083.1 / batch-94 LLR-002.1 — the rail
    is fixed at twelve items, ordered Workspace, A2L, MAC, Map, Issues,
    Patch, Check Editor, Diff, Flow, Flow Execution, Checks, CRC Designer.
    Each digit-bound item's 1-based position is its keymap key; the Check
    Editor (position 7) routes through the ``=`` binding and Flow Execution
    (position 10) through the ``]`` binding (batch-94 R-1 — the digit row
    was exhausted at 10 surfaces).
    """

    async def _drive() -> tuple[list[str], list[int]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            items = list(app.query(RailItem))
            keys = [item.entry.key for item in items]
            positions = [item.position for item in items]
            return keys, positions

    keys, positions = asyncio.run(_drive())
    assert keys == [key for key, _, _ in EXPECTED_RAIL], (
        f"Rail item order should match the keymap rail order, got {keys}"
    )
    assert positions == [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12], (
        f"Rail items must be positioned 1-12 in order, got {positions}"
    )


def test_tc001_rail_keys_1_to_9_route_through_rail_items(tmp_path: Path) -> None:
    """Pressing ``1``-``9`` activates the screen of the same-position rail item.

    Intent: LLR-001.1 / batch-49 LLR-083.1 — each rail item is bound to its
    ``1``-``9`` key. The digit keys must route to the same screen that rail
    item represents, so keyboard navigation and the rail agree. Batch-94:
    the digit rows skip the Check Editor (position 7) — it binds ``=``.
    """

    async def _drive() -> dict[str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        result: dict[str, str] = {}
        async with app.run_test() as pilot:
            await pilot.pause()
            for digit, (screen_key, _, _) in zip("123456789", DIGIT_EXPECTED_RAIL):
                await pilot.press(digit)
                await pilot.pause()
                result[digit] = app.query_one(Rail).active_key
        return result

    per_digit = asyncio.run(_drive())
    for digit, (screen_key, _, _) in zip("123456789", DIGIT_EXPECTED_RAIL):
        assert per_digit[digit] == screen_key, (
            f"Key '{digit}' should activate rail item '{screen_key}', "
            f"got '{per_digit[digit]}'"
        )


# ---------------------------------------------------------------------------
# TC-002 — exactly one rail item active; Workspace active at startup
#          (LLR-001.2)
# ---------------------------------------------------------------------------


def test_tc002_workspace_active_at_startup(tmp_path: Path) -> None:
    """At startup exactly the Workspace rail item carries the active marker.

    Intent: LLR-001.2 — the rail marks exactly one item active with the
    accent ``-active`` marker, and Workspace is the startup screen.
    """

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            return [
                item.entry.key
                for item in app.query(RailItem)
                if item.has_class("-active")
            ]

    active = asyncio.run(_drive())
    assert active == ["workspace"], (
        f"At startup only Workspace should be active, got {active}"
    )


def test_tc002_active_marker_moves_and_clears_previous(tmp_path: Path) -> None:
    """Activating another rail item moves the marker and clears the previous.

    Intent: LLR-001.2 — the single-active-item invariant holds across every
    navigation. Activating item 3 (MAC) must leave exactly MAC active and
    Workspace cleared; the invariant is checked for all eight items and for
    both the key path and the rail-click path.
    """

    async def _drive() -> tuple[list[str], list[list[str]], list[list[str]]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            rail = app.query_one(Rail)

            # Activate item 3 (MAC) explicitly per the TC-002 step.
            app.action_show_screen("mac")
            await pilot.pause()
            after_mac = [
                item.entry.key
                for item in app.query(RailItem)
                if item.has_class("-active")
            ]

            # Key path — exactly one active for every digit 1-9.
            key_states: list[list[str]] = []
            for digit in "123456789":
                await pilot.press(digit)
                await pilot.pause()
                key_states.append(
                    [
                        item.entry.key
                        for item in app.query(RailItem)
                        if item.has_class("-active")
                    ]
                )

            # Click path — a RailItem click posts RailItem.Selected, which
            # the Rail re-posts as Rail.Selected; the app routes it. This
            # drives the same message chain a real mouse click produces.
            click_states: list[list[str]] = []
            for item in list(app.query(RailItem)):
                item.post_message(RailItem.Selected(item.entry.key))
                await pilot.pause()
                click_states.append(
                    [
                        ri.entry.key
                        for ri in app.query(RailItem)
                        if ri.has_class("-active")
                    ]
                )
            del rail
            return after_mac, key_states, click_states

    after_mac, key_states, click_states = asyncio.run(_drive())
    assert after_mac == ["mac"], (
        f"After activating item 3 only MAC should be active, got {after_mac}"
    )
    for digit, state in zip("123456789", key_states):
        screen_key = DIGIT_EXPECTED_RAIL[int(digit) - 1][0]
        assert state == [screen_key], (
            f"Key '{digit}': exactly the '{screen_key}' item must be "
            f"active, got {state}"
        )
    for state, (screen_key, _, _) in zip(click_states, EXPECTED_RAIL):
        assert state == [screen_key], (
            f"Rail-click on '{screen_key}': exactly that item must be "
            f"active, got {state}"
        )


# ---------------------------------------------------------------------------
# TC-035 — rail items render a Unicode glyph with an ASCII fallback
#          (LLR-001.3)
# ---------------------------------------------------------------------------


def test_tc035_unicode_glyphs_match_normative_mapping(tmp_path: Path) -> None:
    """In default mode each rail item renders its normative Unicode glyph.

    Intent: LLR-001.3 — Unicode is the default; the glyph -> screen pairing
    must match the normative mapping table (`◫ ≡ ◉ ▤ ! ✎ ⏚ ✶`) for all
    eight items, no longer implied only by positional order.
    """

    async def _drive() -> list[tuple[str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            return [
                (item.entry.key, item.current_glyph)
                for item in app.query(RailItem)
            ]

    rendered = asyncio.run(_drive())
    for (screen_key, glyph), (exp_key, exp_glyph, _) in zip(rendered, EXPECTED_RAIL):
        assert screen_key == exp_key, f"order: {screen_key} != {exp_key}"
        assert glyph == exp_glyph, (
            f"Rail item '{screen_key}' should render Unicode glyph "
            f"{exp_glyph!r}, got {glyph!r}"
        )


def test_tc035_each_item_has_a_distinct_defined_ascii_fallback() -> None:
    """Every rail item carries a defined, distinct ASCII-fallback glyph.

    Intent: LLR-001.3 — each item has a paired ASCII fallback for terminals
    that cannot render the Unicode set. The fallback glyphs are inspected
    against the normative mapping table and must each be a defined
    single-character glyph.
    """

    for entry, (exp_key, _, exp_ascii) in zip(RAIL_ENTRIES, EXPECTED_RAIL):
        assert entry.key == exp_key, f"order: {entry.key} != {exp_key}"
        assert entry.ascii_glyph == exp_ascii, (
            f"Rail item '{entry.key}' ASCII fallback should be "
            f"{exp_ascii!r}, got {entry.ascii_glyph!r}"
        )
        assert len(entry.ascii_glyph) == 1, (
            f"ASCII fallback for '{entry.key}' must be a single character"
        )
        assert entry.ascii_glyph.isascii(), (
            f"ASCII fallback for '{entry.key}' must be ASCII-only"
        )


def test_tc035_ascii_fallback_mode_renders_ascii_set(tmp_path: Path) -> None:
    """Forcing ASCII-fallback mode renders the ASCII glyph set without error.

    Intent: LLR-001.3 — selecting the ASCII-fallback mode is reachable and
    safe; in fallback mode every rail item renders its ASCII glyph instead
    of the Unicode glyph, and the app mounts without raising.
    """

    async def _drive() -> list[tuple[str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # Force the fallback mode by re-mounting the rail in ASCII mode.
            slot = app.query_one("#rail_slot")
            await app.query_one(Rail).remove()
            # batch-94: the shipped rail is the 12-entry B94 order (rail.py's
            # RAIL_ENTRIES stays the batch-93 record) — the fallback census
            # exercises the same entries the app composes.
            await slot.mount(
                Rail(entries=RAIL_ENTRIES, active="workspace", ascii_mode=True)
            )
            await pilot.pause()
            return [
                (item.entry.key, item.current_glyph)
                for item in app.query(RailItem)
            ]

    rendered = asyncio.run(_drive())
    assert len(rendered) == 12, f"expected 12 rail items, got {len(rendered)}"
    for (screen_key, glyph), (exp_key, _, exp_ascii) in zip(rendered, EXPECTED_RAIL):
        assert screen_key == exp_key, f"order: {screen_key} != {exp_key}"
        assert glyph == exp_ascii, (
            f"In ASCII mode rail item '{screen_key}' should render "
            f"{exp_ascii!r}, got {glyph!r}"
        )


def test_tc001_equals_sign_routes_check_editor_screen(tmp_path: Path) -> None:
    """The ``=`` binding mounts the Check Editor (batch-94 R-1 re-verification).

    Intent: LLR-002.1 / the R-1 closure — the Check Editor's key binding is
    ``equals_sign``, ``show=False`` (footer uncrowded, C-13), routing through
    the shipped ``action_show_screen`` path exactly as the probe verified
    (``evidence/pdr_rail_key_probe.txt``). The digit bindings must keep
    routing their pre-batch-94 screens (no digit was stolen), and selecting
    "Patch Editor" still mounts the patch panel (the twins stay distinct —
    AT-B94-01's negative control).
    """

    async def _drive() -> tuple[list[str], list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await pilot.press("equals_sign")
            await pilot.pause()
            after_equals = _visible_screens(app)
            await pilot.press("6")
            await pilot.pause()
            after_six = _visible_screens(app)
            return after_equals, after_six

    after_equals, after_six = asyncio.run(_drive())
    assert after_equals == ["screen_check_editor"], (
        f"'=' should mount exactly the Check Editor screen, got {after_equals}"
    )
    assert after_six == ["screen_patch"], (
        f"'6' should still mount the Patch Editor, got {after_six}"
    )


# ---------------------------------------------------------------------------
# TC-006 — command bar present on every screen (LLR-003.1)
# ---------------------------------------------------------------------------


def test_tc006_command_bar_present_on_every_screen(tmp_path: Path) -> None:
    """batch-79 Inc-10: re-pointed from the deleted ROW onto what survives.

    This asserted that `#find_input` and `#cmdbar_goto_input` were present on
    every screen. `HLR-118` deletes both, and Inc-9 re-homed the keys onto each
    screen's own inputs, so the old clauses now assert the opposite of the
    requirement. The node id survives because the durable half of its
    observable does: the PALETTE host is reachable from every screen. The
    absence of the row is asserted positively so the deletion itself is
    guarded.

    Intent (amended): LLR-003.1 — the command bar is mounted above the
    rail/workspace body and remains in the widget tree regardless of which rail
    screen is active; navigating the rail never unmounts it. It hosts the
    palette trigger; the find and go-to inputs it used to hold were deleted by
    `HLR-118`.
    """

    async def _drive() -> list[tuple[str, bool, bool, bool]]:
        app = S19TuiApp(base_dir=tmp_path)
        seen: list[tuple[str, bool, bool, bool]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            for key in SCREEN_KEYS:
                app.action_show_screen(key)
                await pilot.pause()
                bar = app.query_one(CommandBar)
                seen.append(
                    (
                        key,
                        # `len(...)`, not `.first() is not None`: `.first()`
                        # RAISES `NoMatches` on an empty query, so the original
                        # idiom only worked while every node it named existed.
                        # A presence test that cannot express absence is no use
                        # in the increment that deletes something.
                        len(bar.query("#command_palette")) == 1,
                        len(bar.query("#command_bar_row")) > 0,
                    )
                )
        return seen

    seen = asyncio.run(_drive())
    assert len(seen) == len(SCREEN_KEYS), (
        f"expected all {len(SCREEN_KEYS)} screens visited, got {len(seen)}"
    )
    for key, has_palette, has_row in seen:
        # What survives HLR-118 and what this node now guards: the palette host
        # is reachable from every screen. That was always the durable half of
        # the claim -- `Ctrl+K` is the one surface with no per-screen duplicate.
        assert has_palette, f"palette missing on screen '{key}'"
        # And what must NOT survive. Kept as a positive assertion rather than
        # dropping the find/go-to clauses: deleting them would have left this
        # node unable to fail if the row came back, and a deletion nobody
        # guards is a deletion that gets undone.
        assert not has_row, (
            f"`#command_bar_row` is deleted by HLR-118 but is present on "
            f"screen '{key}'"
        )


# ---------------------------------------------------------------------------
# TC-010 — Ctrl+K opens/focuses the command palette (LLR-004.3)
# ---------------------------------------------------------------------------


def test_tc010_ctrl_k_opens_palette_from_every_screen(tmp_path: Path) -> None:
    """``Ctrl+K`` opens and focuses the command palette from any screen.

    Intent: LLR-004.3 — pressing ``Ctrl+K`` on every rail screen opens the
    palette dropdown and moves keyboard focus to its filter input. The
    binding is ``priority=True`` so it fires even while a command-bar
    input already holds focus.
    """

    async def _drive() -> list[tuple[str, bool, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        results: list[tuple[str, bool, str]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            for key in SCREEN_KEYS:
                app.action_show_screen(key)
                bar = app.query_one(CommandBar)
                bar.close_palette()
                await pilot.pause()
                await pilot.press("ctrl+k")
                await pilot.pause()
                focused_id = app.focused.id if app.focused else ""
                results.append((key, bar.palette_is_open, focused_id or ""))
        return results

    results = asyncio.run(_drive())
    assert len(results) == len(SCREEN_KEYS)
    for key, is_open, focused_id in results:
        assert is_open, f"palette did not open on screen '{key}'"
        assert focused_id == "palette_input", (
            f"Ctrl+K should focus the palette input on '{key}', "
            f"focused '{focused_id}'"
        )


# ---------------------------------------------------------------------------
# TC-036 — command palette filters commands as the user types (LLR-003.3)
# ---------------------------------------------------------------------------


def test_tc036_palette_type_to_filter_narrows_and_restores(tmp_path: Path) -> None:
    """Typing in the palette narrows the list; clearing it restores the full set.

    Intent: LLR-003.3 — the palette is searchable. Typing a substring
    matching a subset of commands shows only the matches; clearing the
    filter text restores every command. Verified through the real
    ``Input.Changed`` path (driven keystrokes), not by calling the filter
    helper directly.
    """

    async def _drive() -> tuple[list[str], list[str], list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            bar = app.query_one(CommandBar)
            await pilot.press("ctrl+k")
            await pilot.pause()
            full = bar.visible_palette_labels()
            # "density" matches exactly the Ctrl+D cycle command.
            for ch in "density":
                await pilot.press(ch)
            await pilot.pause()
            narrowed = bar.visible_palette_labels()
            # Clear the filter — value emptied — restore the full list.
            app.query_one("#palette_input").value = ""
            await pilot.pause()
            restored = bar.visible_palette_labels()
        return full, narrowed, restored

    full, narrowed, restored = asyncio.run(_drive())
    assert len(full) > len(narrowed), (
        f"typing 'density' should narrow the list ({len(full)} -> "
        f"{len(narrowed)})"
    )
    assert narrowed, "filtering to 'density' should leave at least one match"
    assert all("density" in label.lower() for label in narrowed), (
        f"every narrowed entry must match 'density', got {narrowed}"
    )
    assert restored == full, (
        "clearing the filter text must restore the full command list"
    )


# ---------------------------------------------------------------------------
# TC-038 — project / A2L labels stay visible in the command bar (LLR-011.3)
# ---------------------------------------------------------------------------


def test_tc038_project_a2l_labels_render_in_command_bar(tmp_path: Path) -> None:
    """Project name + A2L filename render in the command bar on every screen.

    Intent: LLR-011.3 — when the Issues table is promoted out of the old
    Status tile, the project-name / A2L-filename context content must move
    to the persistent command bar so it stays visible from every Direction
    B screen. With a project + A2L set, ``update_project_labels`` feeds the
    command-bar labels; the labels persist across all 8 rail screens.
    """

    async def _drive() -> list[tuple[str, str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        seen: list[tuple[str, str, str]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            app.current_project = "demo_project"
            app.current_a2l_path = tmp_path / "ASAP2_Demo_V161.a2l"
            app.current_file = LoadedFile(
                path=tmp_path / "prg.s19",
                file_type="s19",
                mem_map={0x1000: 0x11},
                row_bases=[0x1000],
                ranges=[(0x1000, 0x1001)],
                range_validity=[True],
                errors=[],
                a2l_path=tmp_path / "ASAP2_Demo_V161.a2l",
                a2l_data=None,
            )
            app.update_project_labels()
            await pilot.pause()
            for key in SCREEN_KEYS:
                app.action_show_screen(key)
                await pilot.pause()
                # batch-79 Inc-8 (LLR-121.4): re-pointed off the command bar,
                # which `HLR-118` deletes at Inc-10. `#status_context` carries
                # BOTH names in one cell, so both reads resolve to it and the
                # two assertions below still discriminate — each names a
                # different string that must be present.
                #
                # The node id is left alone on purpose. Renaming it to match the
                # new surface would change its identity, and the AT/TC registry
                # reconciliation is Inc-11's declared work, not this
                # increment's; doing it here would split one change across two
                # gates.
                context = str(app.query_one("#status_context").render())
                seen.append((key, context, context))
        return seen

    seen = asyncio.run(_drive())
    assert len(seen) == len(SCREEN_KEYS)
    for key, project, a2l in seen:
        assert "demo_project" in project, (
            f"project name missing from command bar on '{key}': {project!r}"
        )
        assert "ASAP2_Demo_V161.a2l" in a2l, (
            f"A2L filename missing from command bar on '{key}': {a2l!r}"
        )


# ---------------------------------------------------------------------------
# TC-017 — Workspace presents three named panes at the two-regime tolerances
#          (LLR-008.1)
# ---------------------------------------------------------------------------

# The public synthetic S19 fixture used for the increment-5 Workspace tests
# (LLR-007.2 — public fixtures only; never a client artifact).
_PRG_S19 = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "case_00_public"
    / "prg.s19"
)


def _install_prg_loaded_file(app: S19TuiApp) -> None:
    """Install the public ``prg.s19`` fixture as ``current_file`` and reveal it.

    Increment 7 wires the LLR-002.3 empty state: with no ``LoadedFile`` the
    Workspace shows an ``EmptyStatePanel`` and hides ``#workspace_panes``.
    The TC-017 layout-regime assertions need the three panes visible, so a
    real ``LoadedFile`` is installed and ``_apply_empty_state`` is invoked —
    the same flip the real load pipeline performs. The pane *layout* under
    test is unchanged; only the no-file empty state is added.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_PRG_S19))
    app.current_file = build_loaded_s19(_PRG_S19, s19, a2l_path=None, a2l_data=None)
    app._apply_empty_state()


def test_tc017_workspace_three_panes_fixed_regime(tmp_path: Path) -> None:
    """At >=120 columns the Workspace shows three fixed-width panes (LLR-008.1).

    Intent: the Direction B Workspace is a horizontal three-pane layout —
    ranges/sections (left), hex view (center), context (right). At terminal
    widths >= 120 columns the side panes use the fixed-width regime: left
    22 +/-2, right 40 +/-2, center the ``1fr`` flexible remainder.
    Asserted at both pinned fixed-regime sizes 120x30 and 160x40 so the
    layout cannot silently drift to proportional widths above the breakpoint.

    CI-green inc-3: the 22-column activity rail of the Direction B design is
    gone (R-NAV-N1.7.4, "no activity rail": the rail paints width 0) and the
    body reclaims the width (R-NAV-N1.7.2, body >= terminal width - 4); the
    pane widths (R-TUI-029.1/.6/.3) are unchanged.
    """

    async def _drive(size: tuple[int, int]) -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            _install_prg_loaded_file(app)
            await pilot.pause()
            body = app.query_one("#workspace_body")
            return {
                "narrow": int(body.has_class("width-narrow")),
                "body": body.region.width,
                "rail": app.query_one("#activity_rail").region.width,
                "left": app.query_one("#ws_left").region.width,
                "center": app.query_one("#ws_center").region.width,
                "right": app.query_one("#ws_right").region.width,
            }

    for size in [(120, 30), (160, 40)]:
        dims = asyncio.run(_drive(size))
        assert dims["narrow"] == 0, (
            f"at {size} (>=120 cols) the fixed regime must be active "
            f"(width-narrow must be unset)"
        )
        assert dims["rail"] == 0, (
            f"at {size} no activity rail is shown (R-NAV-N1.7.4), got "
            f"{dims['rail']}"
        )
        assert dims["body"] >= size[0] - 4, (
            f"at {size} the body reclaims the width (R-NAV-N1.7.2), got "
            f"{dims['body']}"
        )
        assert 20 <= dims["left"] <= 24, (
            f"at {size} the left ranges/sections pane must be 22+/-2 cols, "
            f"got {dims['left']}"
        )
        assert 38 <= dims["right"] <= 42, (
            f"at {size} the right context pane must be 40+/-2 cols, got "
            f"{dims['right']}"
        )
        assert dims["center"] > 0, (
            f"at {size} the center hex pane (1fr) must be strictly positive, "
            f"got {dims['center']}"
        )


def test_tc017_workspace_pane_order_left_to_right(tmp_path: Path) -> None:
    """The three Workspace panes are ordered ranges/sections, hex, context.

    Intent: LLR-008.1 fixes the left-to-right pane order. The ranges/sections
    pane (carrying ``#sections_list``) is leftmost, the hex pane (carrying
    ``#hex_view``) is in the center, the context pane (carrying ``#a2l_view``)
    is rightmost — verified by the ascending x-offset of each pane's region.
    """

    async def _drive() -> tuple[int, int, int, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_prg_loaded_file(app)
            await pilot.pause()
            left = app.query_one("#ws_left")
            center = app.query_one("#ws_center")
            right = app.query_one("#ws_right")
            # Each pane hosts the renderer target it owns.
            owns = [
                "sections_list" if left.query("#sections_list") else "?",
                "hex_view" if center.query("#hex_view") else "?",
                "a2l_view" if right.query("#a2l_view") else "?",
            ]
            return (
                left.region.x,
                center.region.x,
                right.region.x,
                owns,
            )

    left_x, center_x, right_x, owns = asyncio.run(_drive())
    assert left_x < center_x < right_x, (
        f"panes must be ordered left<center<right, got x-offsets "
        f"{left_x}/{center_x}/{right_x}"
    )
    assert owns == ["sections_list", "hex_view", "a2l_view"], (
        f"each pane must host its renderer target, got {owns}"
    )


def test_tc017_workspace_three_panes_proportional_regime(tmp_path: Path) -> None:
    """At <120 columns the Workspace side panes are proportional (LLR-008.1).

    Intent: below the 120-column breakpoint the Workspace switches to the
    proportional regime — left 24% +/-3 points, right 30% +/-3 points of the
    workspace body width, center the ``1fr`` remainder and strictly positive
    (no clip, no overlap). Asserted at the 80x24 minimum supported size.

    CI-green inc-3: the collapsed 4-column activity rail is gone
    (R-NAV-N1.7.4, the rail paints width 0) and the body reclaims the width
    (R-NAV-N1.7.2, body >= 80 - 4); the percentages (R-TUI-029.2/.7) hold.
    """

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            _install_prg_loaded_file(app)
            await pilot.pause()
            body = app.query_one("#workspace_body")
            return {
                "narrow": int(body.has_class("width-narrow")),
                "body": body.region.width,
                "rail": app.query_one("#activity_rail").region.width,
                "left": app.query_one("#ws_left").region.width,
                "center": app.query_one("#ws_center").region.width,
                "right": app.query_one("#ws_right").region.width,
            }

    dims = asyncio.run(_drive())
    assert dims["narrow"] == 1, (
        "at 80x24 (<120 cols) the proportional regime must be active "
        "(width-narrow must be set)"
    )
    assert dims["rail"] == 0, (
        f"at 80x24 no activity rail is shown (R-NAV-N1.7.4), got {dims['rail']}"
    )
    assert dims["body"] >= 80 - 4, (
        f"at 80x24 the body reclaims the width (R-NAV-N1.7.2), got {dims['body']}"
    )
    left_pct = 100 * dims["left"] / dims["body"]
    right_pct = 100 * dims["right"] / dims["body"]
    assert 21 <= left_pct <= 27, (
        f"at 80x24 the left pane must be 24%+/-3 points of the body, got "
        f"{left_pct:.1f}%"
    )
    assert 27 <= right_pct <= 33, (
        f"at 80x24 the right pane must be 30%+/-3 points of the body, got "
        f"{right_pct:.1f}%"
    )
    assert dims["center"] > 0, (
        f"at 80x24 the center hex pane (1fr) must be allocated a strictly "
        f"positive width, got {dims['center']}"
    )


# ---------------------------------------------------------------------------
# TC-018 — Workspace data wiring unchanged; hex caps honored (LLR-008.2)
# ---------------------------------------------------------------------------


def test_tc018_workspace_panes_populate_from_loaded_file(tmp_path: Path) -> None:
    """The re-laid-out Workspace panes populate from a loaded S19 fixture.

    Intent: LLR-008.2 — the three-pane re-layout reuses the existing
    ``update_sections`` / ``update_hex_view`` renderers unchanged; they must
    still populate the ``#sections_list`` and ``#hex_view`` widgets (now
    inside the new panes) when fed a real ``LoadedFile`` parsed from the
    public ``prg.s19`` fixture. The renderers parse no data — they read the
    ``LoadedFile`` snapshot only.
    """
    from textual.widgets import ListView, Static

    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_PRG_S19))
    loaded = build_loaded_s19(_PRG_S19, s19, a2l_path=None, a2l_data=None)
    assert loaded.ranges, "fixture prg.s19 must parse to at least one range"

    async def _drive() -> tuple[int, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.update_sections()
            app.update_hex_view()
            await pilot.pause()
            sections = app.query_one("#sections_list", ListView)
            hex_text = str(app.query_one("#hex_view", Static).content)
            return len(sections.children), hex_text

    section_rows, hex_text = asyncio.run(_drive())
    assert section_rows > 0, (
        "update_sections must populate the left pane #sections_list"
    )
    assert hex_text.strip(), (
        "update_hex_view must populate the center pane #hex_view"
    )


def test_tc018_workspace_hex_render_caps_unchanged() -> None:
    """The hex-view render caps are unchanged by the Workspace re-layout.

    Intent: LLR-008.2 / HLR-014 — the increment-5 re-layout is pane
    composition + CSS only. The hex render-cost caps exported from
    ``s19_app.tui`` (``MAX_HEX_BYTES`` / ``MAX_HEX_ROWS`` /
    ``FOCUS_CONTEXT_ROWS`` / ``HEX_WIDTH``) must keep their pre-batch values;
    a re-layout that silently changed a cap would change hex render cost.
    """
    from s19_app.render import hexview

    # Pre-batch values — pinned so a re-layout cannot drift a render cap.
    assert hexview.HEX_WIDTH == 16
    assert hexview.MAX_HEX_ROWS == 512
    assert hexview.MAX_HEX_BYTES == 65536
    assert hexview.FOCUS_CONTEXT_ROWS == 64


def test_tc018_workspace_hex_output_bounded_by_max_rows(tmp_path: Path) -> None:
    """``update_hex_view`` output stays bounded by ``MAX_HEX_ROWS`` (LLR-008.2).

    Intent: the center hex pane reuses ``update_hex_view`` verbatim, so the
    ``MAX_HEX_ROWS`` row cap still governs how many hex rows render. Feeding
    a memory map far larger than ``MAX_HEX_ROWS`` rows must not produce an
    unbounded ``#hex_view`` body — the cap is honored after the re-layout.
    """
    from textual.widgets import Static

    from s19_app.render import hexview

    # A mem_map spanning many more rows than MAX_HEX_ROWS would allow.
    over_cap_rows = hexview.MAX_HEX_ROWS + 200
    big_map = {
        0x1000 + i: 0x41
        for i in range(hexview.HEX_WIDTH * over_cap_rows)
    }
    loaded = LoadedFile(
        path=tmp_path / "big.s19",
        file_type="s19",
        mem_map=big_map,
        row_bases=[
            0x1000 + (i * hexview.HEX_WIDTH) for i in range(over_cap_rows)
        ],
        ranges=[(0x1000, 0x1000 + hexview.HEX_WIDTH * over_cap_rows)],
        range_validity=[True],
        errors=[],
        a2l_path=None,
        a2l_data=None,
    )

    async def _drive() -> int:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.update_hex_view()
            await pilot.pause()
            hex_text = str(app.query_one("#hex_view", Static).content)
            return len(hex_text.splitlines())

    line_count = asyncio.run(_drive())
    # Allowing a small margin for the address-window header / truncation line,
    # the rendered body must not exceed the MAX_HEX_ROWS cap unbounded.
    assert line_count <= hexview.MAX_HEX_ROWS + 8, (
        f"#hex_view rendered {line_count} lines — the MAX_HEX_ROWS "
        f"({hexview.MAX_HEX_ROWS}) cap is not honored after the re-layout"
    )


# ===========================================================================
# Increment 6 — A2L Explorer + MAC View two-pane re-layout
# ===========================================================================
#
# TC-019 verdicts the pane widths of the restyled A2L Explorer; TC-021
# verdicts the two-regime pane widths of the restyled MAC View; TC-020/
# TC-022 verdict that A2L filtering, A2L/MAC paging and jump-to-address
# survive the re-layout unchanged.
#
# Increment 13 (review feedback — the fixed-40 A2L hex pane was too narrow
# to render the hex view correctly) supersedes the increment-6 two-regime
# A2L pane split with a flat 3/7 hex : 4/7 tags proportional ratio at ALL
# terminal widths (LLR-009.1). MAC View (TC-021) keeps the two-regime
# layout unchanged.
#
# The fixtures are the public ``case_01_basic_valid`` triple (S19 + A2L +
# MAC) — LLR-007.2 keeps tests on public fixtures, never client artifacts.

_CASE_01 = (
    Path(__file__).resolve().parent.parent / "examples" / "case_01_basic_valid"
)
_CASE_01_S19 = _CASE_01 / "firmware.s19"
_CASE_01_A2L = _CASE_01 / "firmware.a2l"
_CASE_01_MAC = _CASE_01 / "firmware.mac"


def _load_case_01(app: S19TuiApp) -> None:
    """Install the public case_01 S19+A2L+MAC fixture onto a running app.

    Builds a ``LoadedFile`` directly via the load/parse services — the same
    deterministic path the increment-5 ``test_tc018`` tests use — so the
    re-laid-out A2L/MAC screens populate without depending on the
    off-thread load worker. Sets ``current_a2l_*`` and the MAC records so
    ``update_a2l_view`` / ``update_mac_view`` have data to render.
    """
    from s19_app.core import S19File
    from s19_app.tui.a2l import parse_a2l_file
    from s19_app.tui.mac import parse_mac_file
    from s19_app.tui.services.load_service import build_loaded_s19

    a2l_data = parse_a2l_file(_CASE_01_A2L)
    s19 = S19File(str(_CASE_01_S19))
    loaded = build_loaded_s19(
        _CASE_01_S19, s19, a2l_path=_CASE_01_A2L, a2l_data=a2l_data
    )
    mac = parse_mac_file(_CASE_01_MAC)
    loaded.mac_path = _CASE_01_MAC
    loaded.mac_records = mac.get("records", [])
    loaded.mac_diagnostics = mac.get("diagnostics", [])
    app.current_a2l_path = _CASE_01_A2L
    app.current_a2l_data = a2l_data
    app.current_file = loaded


# ---------------------------------------------------------------------------
# TC-019 — A2L Explorer presents two panes at the two-regime tolerances
#          (LLR-009.1)
# ---------------------------------------------------------------------------


def test_tc019_a2l_hex_pane_three_sevenths_at_wide_sizes(tmp_path: Path) -> None:
    """At >=120 columns the A2L hex pane is 3/7 of a short body, and a body
    tall enough to stack puts the hex pane under the tags pane.

    Intent: LLR-009.1 (increment-13 amendment) gave the Direction B A2L
    Explorer a flat 3/7 hex : 4/7 tags split. Batch-103 Inc 7 kept that split
    for the short body only (R-TUI-037.1/.2: body under 110 columns or under
    32 rows) and stacks a taller body of 110..179 columns (R-A2L-LIST.080:
    the hex pane 14 rows high under the tags pane).

    CI-green inc-3: with no title row (R-NAV-N1.7.3) and no rail
    (R-NAV-N1.7.4, R-NAV-N1.7.2) the A2L body at 160x40 measures 160 x 36,
    so it is a stacked body, no longer a short one; at 120x30 it measures
    120 x 26, a short body. Each size asserts the regime its measured body
    falls in, the regime threshold read from the product constants.
    """
    from s19_app.tui.a2l_label_list import STACK_MIN_HEIGHT, STACK_MIN_WIDTH, WIDE_AT

    async def _drive(size: tuple[int, int]) -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.action_show_screen("a2l")
            await pilot.pause()
            body = app.query_one("#a2l_panes").region
            tags = app.query_one("#a2l_tags_pane").region
            hex_ = app.query_one("#a2l_hex_pane").region
            return {
                "body_w": body.width,
                "body_h": body.height,
                "tags": tags.width,
                "hex": hex_.width,
                "tags_y": tags.y,
                "tags_h": tags.height,
                "hex_y": hex_.y,
                "hex_h": hex_.height,
            }

    short = asyncio.run(_drive((120, 30)))
    assert short["body_w"] < WIDE_AT and (
        short["body_w"] < STACK_MIN_WIDTH or short["body_h"] < STACK_MIN_HEIGHT
    ), f"at (120, 30) the A2L body must be a short body, got {short}"
    content = short["tags"] + short["hex"]
    assert content > 0, "at (120, 30) the A2L panes must have positive width"
    hex_pct = 100 * short["hex"] / content
    # 3/7 == 42.857...% ; +/-3 points absorbs integer-rounding.
    assert 39.9 <= hex_pct <= 45.9, (
        f"at (120, 30) the A2L hex pane must be 3/7 (~=42.9%) +/-3 points "
        f"of the A2L content width, got {hex_pct:.1f}% "
        f"(hex={short['hex']}, tags={short['tags']})"
    )
    assert short["tags"] > 0, (
        f"at (120, 30) the A2L tags pane (4fr) must be strictly positive, "
        f"got {short['tags']}"
    )

    stacked = asyncio.run(_drive((160, 40)))
    assert STACK_MIN_WIDTH <= stacked["body_w"] < WIDE_AT and stacked["body_h"] >= STACK_MIN_HEIGHT, (
        f"at (160, 40) the A2L body must be a stacked body, got {stacked}"
    )
    assert stacked["hex_h"] == 14, f"stacked hex pane must be 14 rows (R-A2L-LIST.080), got {stacked}"
    assert stacked["hex_y"] == stacked["tags_y"] + stacked["tags_h"], (
        f"stacked hex pane must sit under the tags pane (R-A2L-LIST.080), got {stacked}"
    )
    assert stacked["hex"] == stacked["tags"] == stacked["body_w"], (
        f"stacked panes must each take the body width, got {stacked}"
    )


def test_tc019_a2l_hex_pane_three_sevenths_at_min_size(tmp_path: Path) -> None:
    """At the 80x24 minimum the A2L hex pane is still 3/7 (LLR-009.1).

    Intent: the increment-13 flat ratio holds at EVERY terminal width —
    there is no longer a 120-column regime split for the A2L panes. At the
    80x24 minimum supported size the hex pane is still 3/7 (~=42.9%)
    +/-3 points of the A2L content width and the tags pane the 4/7
    strictly-positive remainder.
    """

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            app.action_show_screen("a2l")
            await pilot.pause()
            return {
                "tags": app.query_one("#a2l_tags_pane").region.width,
                "hex": app.query_one("#a2l_hex_pane").region.width,
            }

    dims = asyncio.run(_drive())
    content = dims["tags"] + dims["hex"]
    assert content > 0, "at 80x24 the A2L panes must have positive width"
    hex_pct = 100 * dims["hex"] / content
    assert 39.9 <= hex_pct <= 45.9, (
        f"at 80x24 the A2L hex pane must be 3/7 (~=42.9%) +/-3 points of "
        f"the A2L content width, got {hex_pct:.1f}% "
        f"(hex={dims['hex']}, tags={dims['tags']})"
    )
    assert dims["tags"] > 0, (
        f"at 80x24 the A2L tags pane (4fr) must be strictly positive, "
        f"got {dims['tags']}"
    )


def test_tc019_a2l_pane_order_table_then_hex(tmp_path: Path) -> None:
    """The two A2L Explorer panes are ordered tags-table then hex.

    Intent: LLR-009.1 fixes the left-to-right pane order — the tags-table
    pane (carrying ``#a2l_tags_list``) is leftmost, the hex pane (carrying
    ``#alt_hex_view``) is to its right, verified by ascending x-offset.
    """

    async def _drive() -> tuple[int, int, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("a2l")
            await pilot.pause()
            tags = app.query_one("#a2l_tags_pane")
            hexp = app.query_one("#a2l_hex_pane")
            owns = [
                "a2l_tags_list" if tags.query("#a2l_tags_list") else "?",
                "alt_hex_view" if hexp.query("#alt_hex_view") else "?",
            ]
            return tags.region.x, hexp.region.x, owns

    tags_x, hex_x, owns = asyncio.run(_drive())
    assert tags_x < hex_x, (
        f"A2L panes must be ordered table<hex, got x-offsets "
        f"{tags_x}/{hex_x}"
    )
    assert owns == ["a2l_tags_list", "alt_hex_view"], (
        f"each A2L pane must host its renderer target, got {owns}"
    )


# ---------------------------------------------------------------------------
# TC-021 — MAC View presents two panes under the batch-06 proportional+floor
#          model (4fr records : 3fr hex, hex min-width 82)
# ---------------------------------------------------------------------------


def test_tc021_mac_two_panes_fixed_regime(tmp_path: Path) -> None:
    """At >=120 columns the MAC hex pane is held at the 82-cell floor.

    Intent: batch-06 (HLR-001) supersedes the batch-05 fixed ``width: 82``
    cap with the A2L-style proportional+floor model — ``#mac_records_pane
    4fr``, ``#mac_hex_pane 3fr; min-width: 82`` — so the hex pane width is
    ``max(82, round(3/7 * body_w))``. At 120x30 and 160x40 the 3/7
    proportional share (~41 and ~58 of the body) is below the floor, so the
    pane must sit at 82 on both sizes; the band is the floor band 80..86
    (was the fixed-cap band 80..84). The ``4fr`` records pane takes the
    strictly-positive remainder.
    """

    async def _drive(size: tuple[int, int]) -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.action_show_screen("mac")
            await pilot.pause()
            body = app.query_one("#workspace_body")
            return {
                "narrow": int(body.has_class("width-narrow")),
                "records": app.query_one("#mac_records_pane").region.width,
                "hex": app.query_one("#mac_hex_pane").region.width,
            }

    for size in [(120, 30), (160, 40)]:
        dims = asyncio.run(_drive(size))
        assert dims["narrow"] == 0, (
            f"at {size} (>=120 cols) the width-narrow class must be unset "
            f"(it only drives the activity rail, below 120 cols)"
        )
        assert 80 <= dims["hex"] <= 86, (
            f"at {size} the MAC hex pane must be held at the 82-cell "
            f"min-width floor (80..86), got {dims['hex']}"
        )
        assert dims["records"] > 0, (
            f"at {size} the MAC records pane (4fr) must be strictly "
            f"positive, got {dims['records']}"
        )


def test_tc021_mac_two_panes_floor_below_minimum(tmp_path: Path) -> None:
    """Below the 120-col documented minimum the hex-pane floor still holds.

    Intent: batch-06 (LLR-001.3 / LLR-001.4) deletes the ``width-narrow``
    MAC rules (the retired ``35%`` proportional regime), so even at the
    sub-minimum 80x24 size the single proportional+floor model applies: the
    3/7 share of the ~74-cell body is far below 82, so ``min-width: 82``
    must keep the hex pane at the full-row floor — a full hex row stays
    readable instead of shrinking to ~35% of the body. (The records pane
    may clip toward zero here; that is graceful clipping below the
    documented 120-col minimum and is not asserted.)
    """

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(80, 24)) as pilot:
            await pilot.pause()
            app.action_show_screen("mac")
            await pilot.pause()
            body = app.query_one("#workspace_body")
            return {
                "narrow": int(body.has_class("width-narrow")),
                "body": body.region.width,
                "hex": app.query_one("#mac_hex_pane").region.width,
            }

    dims = asyncio.run(_drive())
    assert dims["narrow"] == 1, (
        "at 80x24 (<120 cols) the width-narrow class is still set (it "
        "drives the activity rail) but no MAC rule may attach to it"
    )
    assert 80 <= dims["hex"] <= 86, (
        f"at 80x24 the MAC hex pane must be held at the 82-cell min-width "
        f"floor (80..86) — the retired width-narrow 35% regime must NOT "
        f"apply, got {dims['hex']} (body={dims['body']})"
    )


def test_tc021_mac_pane_order_table_then_hex(tmp_path: Path) -> None:
    """The two MAC View panes are ordered records-table then hex.

    Intent: LLR-010.1 fixes the left-to-right pane order — the records
    pane (carrying ``#mac_records_list``) is leftmost, the hex pane
    (carrying ``#mac_hex_view``) is to its right.
    """

    async def _drive() -> tuple[int, int, list[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("mac")
            await pilot.pause()
            records = app.query_one("#mac_records_pane")
            hexp = app.query_one("#mac_hex_pane")
            owns = [
                "mac_records_list" if records.query("#mac_records_list") else "?",
                "mac_hex_view" if hexp.query("#mac_hex_view") else "?",
            ]
            return records.region.x, hexp.region.x, owns

    records_x, hex_x, owns = asyncio.run(_drive())
    assert records_x < hex_x, (
        f"MAC panes must be ordered table<hex, got x-offsets "
        f"{records_x}/{hex_x}"
    )
    assert owns == ["mac_records_list", "mac_hex_view"], (
        f"each MAC pane must host its renderer target, got {owns}"
    )


# ---------------------------------------------------------------------------
# TC-020 / TC-022 — A2L filtering, A2L/MAC paging and jump survive the
#                   re-layout (LLR-009.2 / LLR-010.2)
# ---------------------------------------------------------------------------


def test_tc020_a2l_renderers_populate_through_restyled_screen(tmp_path: Path) -> None:
    """The restyled A2L Explorer panes populate from the public fixture.

    Intent: LLR-009.2 — the two-pane re-layout reuses the existing
    ``update_a2l_view`` / ``update_a2l_tags_view`` renderers unchanged;
    they must still populate the ``#a2l_tags_list`` table and the
    ``#alt_hex_view`` hex pane (now inside the new panes) when fed the
    public ``firmware.a2l`` + ``firmware.s19`` fixture. The renderers
    parse no data — they read the ``LoadedFile`` / parsed-A2L snapshot.
    """
    from textual.widgets import DataTable, Static

    async def _drive() -> tuple[int, int, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.update_a2l_view()
            app.update_alt_hex_view()
            await pilot.pause()
            app.action_show_screen("a2l")
            await pilot.pause()
            table = app.query_one("#a2l_tags_list", DataTable)
            hex_text = str(app.query_one("#alt_hex_view", Static).content)
            in_pane = bool(
                app.query_one("#a2l_tags_pane").query("#a2l_tags_list")
            )
            return table.row_count, len(hex_text.strip()), in_pane

    rows, hex_len, in_pane = asyncio.run(_drive())
    assert rows > 0, (
        "update_a2l_tags_view must populate the #a2l_tags_list table "
        "in the restyled A2L tags pane"
    )
    assert hex_len > 0, (
        "update_alt_hex_view must populate the #alt_hex_view hex pane"
    )
    assert in_pane, "#a2l_tags_list must live inside #a2l_tags_pane"


def test_tc020_a2l_filtering_narrows_through_restyled_screen(tmp_path: Path) -> None:
    """A2L tag filtering still narrows the table after the re-layout.

    Intent: LLR-009.2 — the increment-6 re-layout is composition + CSS
    only; the A2L filter pipeline (``_compute_a2l_enriched_tags`` ->
    ``_filter_a2l_tags`` -> ``_refresh_a2l_filtered_tags`` ->
    ``update_a2l_tags_view``) must still narrow the visible tag set. A
    filter mode that excludes the schema-valid tags must shrink the
    filtered set below the unfiltered count — a re-layout that orphaned
    the filter widgets would leave the count unchanged.
    """

    async def _drive() -> tuple[int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.action_show_screen("a2l")
            # Unfiltered baseline through the real refresh pipeline.
            app.a2l_tags_filter_mode = "all"
            app.a2l_tags_filter_field = "name"
            app.a2l_tags_filter_text = ""
            app._compute_a2l_enriched_tags()
            app._refresh_a2l_filtered_tags(preserve_anchor=False)
            await pilot.pause()
            baseline = len(app._a2l_filtered_tags)
            # A name-substring filter that matches no fixture tag must
            # narrow the filtered set to zero — the filter is live.
            app.a2l_tags_filter_field = "name"
            app.a2l_tags_filter_text = "zzz_no_such_tag_zzz"
            app._refresh_a2l_filtered_tags(preserve_anchor=False)
            await pilot.pause()
            narrowed = len(app._a2l_filtered_tags)
            return baseline, narrowed

    baseline, narrowed = asyncio.run(_drive())
    assert baseline > 0, "fixture firmware.a2l must enrich to >=1 tag"
    assert narrowed < baseline, (
        f"A2L name filter must narrow the tag set ({baseline} -> "
        f"{narrowed}); the filter pipeline is orphaned if it does not"
    )
    assert narrowed == 0, (
        f"a no-match filter substring must narrow to 0 tags, got {narrowed}"
    )


def test_tc020_a2l_paging_advances_through_restyled_screen(tmp_path: Path) -> None:
    """A2L tag paging still advances the window after the re-layout.

    Intent: LLR-009.2 — paging the A2L tags table must still move
    ``_a2l_window_start`` by one ``a2l_tags_page_size`` page and clamp at
    the last legal page. A synthetic multi-page enriched-tag list (>1
    page) is installed directly, then ``action_page_next_context`` is
    routed while the restyled A2L screen is active — exercising the same
    paging action the ``+`` key drives.
    """

    async def _drive() -> tuple[int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            page = app.a2l_tags_page_size
            # Two-and-a-bit pages of synthetic enriched tags.
            app._a2l_enriched_tags = [
                {"name": f"TAG_{i:04d}", "schema_ok": True, "memory_checked": False}
                for i in range(page * 2 + 10)
            ]
            app.a2l_tags_filter_mode = "all"
            app.a2l_tags_filter_field = "name"
            app.a2l_tags_filter_text = ""
            app._refresh_a2l_filtered_tags(preserve_anchor=False)
            app.action_show_screen("a2l")
            await pilot.pause()
            start0 = app._a2l_window_start
            app.action_page_next_context()
            await pilot.pause()
            start1 = app._a2l_window_start
            app.action_page_prev_context()
            await pilot.pause()
            start2 = app._a2l_window_start
            return start0, start1, start2

    start0, start1, start2 = asyncio.run(_drive())
    assert start0 == 0, f"A2L paging must start at window 0, got {start0}"
    assert start1 > start0, (
        f"page-next must advance the A2L window ({start0} -> {start1})"
    )
    assert start2 == start0, (
        f"page-prev must return to the prior A2L window ({start1} -> "
        f"{start2}, expected {start0})"
    )


def test_tc020_a2l_jump_to_address_through_restyled_screen(tmp_path: Path) -> None:
    """A2L jump-to-address still drives the hex pane after the re-layout.

    Intent: LLR-009.2 — selecting an A2L tag row jumps the A2L hex pane to
    the tag's ECU address. The jump path (``on_data_table_row_selected``
    -> ``update_alt_hex_view``) must keep painting ``#alt_hex_view`` in
    the restyled hex pane; the goto adapter is exercised directly.
    """
    from textual.widgets import Static

    async def _drive() -> bool:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.update_alt_hex_view()
            app.action_show_screen("a2l")
            await pilot.pause()
            # Jump the A2L hex pane to the first parsed S19 range start.
            target = app.current_file.ranges[0][0]
            app.update_alt_hex_view(target, near_top=True, reset_scroll=True)
            await pilot.pause()
            hex_text = str(app.query_one("#alt_hex_view", Static).content)
            return bool(hex_text.strip())

    painted = asyncio.run(_drive())
    assert painted, (
        "update_alt_hex_view jump must paint #alt_hex_view in the "
        "restyled A2L hex pane"
    )


def test_tc022_mac_renderers_populate_through_restyled_screen(tmp_path: Path) -> None:
    """The restyled MAC View panes populate from the public fixture.

    Intent: LLR-010.2 — the two-pane re-layout reuses ``update_mac_view``
    / ``update_mac_hex_view`` unchanged; they must still populate the
    ``#mac_records_list`` table and ``#mac_hex_view`` hex pane when fed
    the public ``firmware.mac`` + ``firmware.s19`` fixture.
    """
    from textual.widgets import DataTable, Static

    async def _drive() -> tuple[int, int, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.update_mac_view()
            app.update_mac_hex_view()
            await pilot.pause()
            app.action_show_screen("mac")
            await pilot.pause()
            table = app.query_one("#mac_records_list", DataTable)
            hex_text = str(app.query_one("#mac_hex_view", Static).content)
            in_pane = bool(
                app.query_one("#mac_records_pane").query("#mac_records_list")
            )
            return table.row_count, len(hex_text.strip()), in_pane

    rows, hex_len, in_pane = asyncio.run(_drive())
    assert rows > 0, (
        "update_mac_view must populate the #mac_records_list table in "
        "the restyled MAC records pane"
    )
    assert hex_len > 0, (
        "update_mac_hex_view must populate the #mac_hex_view hex pane"
    )
    assert in_pane, "#mac_records_list must live inside #mac_records_pane"


def test_tc022_mac_paging_advances_through_restyled_screen(tmp_path: Path) -> None:
    """MAC record paging still advances the window after the re-layout.

    Intent: LLR-010.2 — paging the MAC records table must still move
    ``_mac_window_start`` by one ``mac_records_page_size`` page and clamp
    at the last legal page. A synthetic multi-page MAC ``LoadedFile`` is
    installed directly, then ``action_page_next_context`` is routed while
    the restyled MAC screen is active — exercising the ``+`` key path.
    """
    from s19_app.tui.models import LoadedFile

    async def _drive() -> tuple[int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            page = app.mac_records_page_size
            # Two-and-a-bit pages of synthetic MAC records.
            records = [
                {
                    "line_number": i + 1,
                    "raw": f"TAG_{i:04d}=0001{i:04X}",
                    "name": f"TAG_{i:04d}",
                    "address": 0x10000 + i,
                    "parse_ok": True,
                    "parse_error": "",
                }
                for i in range(page * 2 + 10)
            ]
            app.current_file = LoadedFile(
                path=tmp_path / "many.s19",
                file_type="s19",
                mem_map={0x10000: 0x41},
                row_bases=[0x10000],
                ranges=[(0x10000, 0x10001)],
                range_validity=[True],
                errors=[],
                a2l_path=None,
                a2l_data=None,
                mac_path=tmp_path / "many.mac",
                mac_records=records,
            )
            app.update_mac_view()
            app.action_show_screen("mac")
            await pilot.pause()
            start0 = app._mac_window_start
            app.action_page_next_context()
            await pilot.pause()
            start1 = app._mac_window_start
            app.action_page_prev_context()
            await pilot.pause()
            start2 = app._mac_window_start
            return start0, start1, start2

    start0, start1, start2 = asyncio.run(_drive())
    assert start0 == 0, f"MAC paging must start at window 0, got {start0}"
    assert start1 > start0, (
        f"page-next must advance the MAC window ({start0} -> {start1})"
    )
    assert start2 == start0, (
        f"page-prev must return to the prior MAC window ({start1} -> "
        f"{start2}, expected {start0})"
    )


def test_tc022_mac_jump_to_address_through_restyled_screen(tmp_path: Path) -> None:
    """MAC jump-to-address still drives the hex pane after the re-layout.

    Intent: LLR-010.2 — jumping the MAC hex pane to an address must keep
    painting ``#mac_hex_view`` in the restyled hex pane; the MAC-overlay
    highlight render path (``update_mac_hex_view``) is exercised directly.
    """
    from textual.widgets import Static

    async def _drive() -> bool:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.update_mac_hex_view()
            app.action_show_screen("mac")
            await pilot.pause()
            target = app.current_file.ranges[0][0]
            app.update_mac_hex_view(target, near_top=True, reset_scroll=True)
            await pilot.pause()
            hex_text = str(app.query_one("#mac_hex_view", Static).content)
            return bool(hex_text.strip())

    painted = asyncio.run(_drive())
    assert painted, (
        "update_mac_hex_view jump must paint #mac_hex_view in the "
        "restyled MAC hex pane"
    )


# ===========================================================================
# Increment 7 — Issues Report dedicated screen + empty-state wiring
# ===========================================================================

# A public S19 fixture that parses cleanly — used to flip the no-file
# empty state and to seed a LoadedFile for the Issues screen tests.
_CASE_04_S19 = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "case_04_bad_checksums"
    / "firmware.s19"
)


def _make_issues(n: int) -> list:
    """Build ``n`` synthetic validation issues (mixed error/warning).

    Mirrors ``tests/test_tui_app.py::_make_validation_issues`` — every third
    issue is an ERROR, the rest WARNING — so the All/Errors/Warnings filter
    modes each select a non-empty, distinct subset.
    """
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    issues = []
    for i in range(n):
        severity = (
            ValidationSeverity.ERROR if i % 3 == 0 else ValidationSeverity.WARNING
        )
        issues.append(
            ValidationIssue(
                code=f"CODE_{i}",
                severity=severity,
                message=f"issue {i}",
                artifact="mac",
                symbol=f"sym{i}",
                address=0x80000000 + i,
                line_number=i + 1,
            )
        )
    return issues


def _seed_issues_screen(app: S19TuiApp, count: int) -> None:
    """Install a LoadedFile and ``count`` validation issues, then render.

    Loads the public ``case_04`` S19 fixture so ``current_file`` is set
    (flips the empty state), pushes ``count`` synthetic issues onto
    ``_validation_issues`` and clears the worker-precomputed cell caches so
    ``update_validation_issues_view`` formats on the fly — then renders the
    Issues table. This is the increment-7 analogue of ``_load_case_01``.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_CASE_04_S19))
    loaded = build_loaded_s19(_CASE_04_S19, s19, a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    app._validation_issues = _make_issues(count)
    app.validation_issue_filter_mode = "all"
    app._validation_issues_window_start = 0
    app.update_validation_issues_view()


# ---------------------------------------------------------------------------
# TC-023 — Issues Report is a dedicated rail screen (LLR-011.1)
# ---------------------------------------------------------------------------


def test_tc023_grouped_panel_is_primary_content_of_screen_issues(
    tmp_path: Path,
) -> None:
    """The grouped panel is the sole primary content of the #screen_issues rail.

    Intent (batch-29, AT-043a home / LLR-043.R1): the legacy Issues
    ``#validation_issues_list`` ``DataTable`` is fully retired, so it must be
    absent from ``#screen_issues`` and the ``GroupedIssuesPanel``
    (``#validation_issues_groups``) is the sole primary descendant — together
    with the filter row and the summary line. Inverts the pre-retirement
    assertion (the DataTable used to be required present).
    """
    from s19_app.tui.issues_view import GroupedIssuesPanel

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            screen_issues = app.query_one("#screen_issues")
            return {
                "table": len(screen_issues.query("#validation_issues_list")),
                "groups": len(screen_issues.query("#validation_issues_groups")),
                "filters": len(screen_issues.query("#validation_issues_filters")),
                "summary": len(screen_issues.query("#validation_issues_summary")),
                "is_grouped_panel": int(
                    isinstance(
                        app.query_one("#validation_issues_groups"),
                        GroupedIssuesPanel,
                    )
                ),
            }

    dims = asyncio.run(_drive())
    assert dims["table"] == 0, (
        "the legacy Issues DataTable must be GONE from #screen_issues "
        f"(found {dims['table']})"
    )
    assert dims["groups"] == 1, (
        "the GroupedIssuesPanel must be the primary descendant of #screen_issues "
        f"(found {dims['groups']})"
    )
    assert dims["filters"] == 1 and dims["summary"] == 1, (
        "the Issues filter row and summary line must live in #screen_issues "
        f"(filters={dims['filters']}, summary={dims['summary']})"
    )
    assert dims["is_grouped_panel"] == 1, (
        "#validation_issues_groups must be a GroupedIssuesPanel"
    )


def test_tc023_issues_not_nested_in_workspace_and_carryover_gone(
    tmp_path: Path,
) -> None:
    """The Issues table left the Workspace screen; #workspace_carryover is gone.

    Intent: LLR-011.1 — promoting the Issues table to its own rail screen
    means it is no longer nested under ``#screen_workspace``, and the
    temporary increment-5 ``#workspace_carryover`` scaffold container that
    held it (plus the status/log widgets) is fully removed — no widget it
    held may be orphaned.
    """

    async def _drive() -> dict[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            screen_workspace = app.query_one("#screen_workspace")
            return {
                "carryover": len(app.query("#workspace_carryover")),
                "issues_in_workspace": len(
                    screen_workspace.query("#validation_issues_list")
                ),
                # Re-homed status / progress / log widgets must still exist
                # somewhere in the tree so their renderers are not orphaned.
                "status_text": len(app.query("#status_text")),
                "progress_bar": len(app.query("#progress_bar")),
                "log_lines": len(app.query("#log_line_1"))
                + len(app.query("#log_line_2"))
                + len(app.query("#log_line_3"))
                + len(app.query("#log_line_4")),
            }

    dims = asyncio.run(_drive())
    assert dims["carryover"] == 0, (
        "the temporary #workspace_carryover container must be fully removed "
        f"(found {dims['carryover']})"
    )
    assert dims["issues_in_workspace"] == 0, (
        "the Issues table must no longer be nested inside #screen_workspace"
    )
    assert dims["status_text"] == 1, (
        "the re-homed #status_text label must still exist (renderer target)"
    )
    assert dims["progress_bar"] == 1, (
        "the re-homed #progress_bar must still exist (renderer target)"
    )
    assert dims["log_lines"] == 4, (
        f"all four re-homed #log_line_* labels must exist, found "
        f"{dims['log_lines']}"
    )


def test_at043a_datatable_retired_grouped_panel_populated(tmp_path: Path) -> None:
    """AT-043a (retirement): with issues seeded, the legacy DataTable is gone and
    the grouped panel is the populated Issues surface.

    Real mechanism: Pilot render of ``#screen_issues`` after seeding a mixed
    error/warning/info issue set. Observed: ``query("#validation_issues_list")``
    is empty tree-wide (DataTable retired) AND ``#validation_issues_groups`` is
    present with ``>= 1`` mounted ``IssueRow``. Counterfactual: pre-retirement
    the ``display:none`` DataTable was still mounted (query == 1) -> FAIL.
    """
    from s19_app.tui.issues_view import IssueRow

    async def _drive() -> tuple[int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            return (
                len(app.query("#validation_issues_list")),
                len(app.query("#validation_issues_groups")),
                len(app.query(IssueRow)),
            )

    tables, groups, rows = asyncio.run(_drive())
    assert tables == 0, (
        f"the legacy Issues DataTable must be retired tree-wide (found {tables})"
    )
    assert groups == 1, (
        f"the grouped panel must be the Issues surface (found {groups})"
    )
    assert rows >= 1, (
        f"the grouped panel must mount >= 1 IssueRow for a seeded mix (found {rows})"
    )


def test_at043b_selection_preserved_after_retirement(tmp_path: Path) -> None:
    """AT-043b (selection preserved): a real ``IssueRow`` focus + ``Enter`` still
    repaints ``#issues_hex_pane`` for an addressed issue after retirement.

    Real mechanism: ``IssueRow.on_key`` -> ``IssueRow.Selected`` ->
    ``on_issue_row_selected`` -> ``#issues_hex_pane`` (no DataTable path). An
    addressed row peeks at its ``0x…`` bytes and CHANGES the pane; an
    ``address is None`` row yields the neutral placeholder with no stale bytes.
    """
    from textual.widgets import Static
    from s19_app.tui.issues_view import IssueRow

    async def _select(app, pilot, row) -> str:
        row.focus()
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        return str(app.query_one("#issues_hex_pane", Static).render())

    async def _drive() -> tuple[str, str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            before = str(app.query_one("#issues_hex_pane", Static).render())
            rows = list(app.query(IssueRow))
            # Order is [ERR_0, ERR_1, WARN_0(0x80000100), INFO_0(None)].
            addressed = await _select(app, pilot, rows[2])
            no_address = await _select(app, pilot, rows[3])
            return before, addressed, no_address

    before, addressed, no_address = asyncio.run(_drive())
    assert "80000100" in addressed, (
        f"selecting the addressed row must peek at 0x80000100; pane={addressed!r}"
    )
    assert addressed != before, "the hex peek must change on selection"
    assert "80000100" not in no_address, (
        f"an address-less row must clear the prior selection's bytes; "
        f"pane={no_address!r}"
    )


def test_at043c_no_datatable_orphan_on_any_screen(tmp_path: Path) -> None:
    """AT-043c (retirement total): the legacy DataTable exists on NO rail screen.

    Real mechanism: boot the app, open Issues, and query the retired id on both
    ``#screen_issues`` and ``#screen_workspace`` — both must be 0, proving no
    second mount survived the retirement.
    """

    async def _drive() -> tuple[int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            await pilot.pause()
            return (
                len(app.query_one("#screen_issues").query("#validation_issues_list")),
                len(
                    app.query_one("#screen_workspace").query("#validation_issues_list")
                ),
            )

    on_issues, on_workspace = asyncio.run(_drive())
    assert on_issues == 0, (
        f"no DataTable may survive on #screen_issues (found {on_issues})"
    )
    assert on_workspace == 0, (
        f"no DataTable may survive on #screen_workspace (found {on_workspace})"
    )


def test_tc023_status_widgets_persist_across_screens(tmp_path: Path) -> None:
    """The re-homed status bar widgets are reachable from every rail screen.

    Intent: LLR-011.1 / LLR-013.2 — the status text, progress bar and log
    tail moved to a persistent ``#workspace_status_bar`` above the footer,
    so ``set_status`` / ``set_file_status`` / ``set_progress`` and the log
    tail keep a valid render target whichever rail screen is active.
    """

    async def _drive() -> list[bool]:
        app = S19TuiApp(base_dir=tmp_path)
        results: list[bool] = []
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            for key in SCREEN_KEYS:
                app.action_show_screen(key)
                await pilot.pause()
                # Drive the actual renderers — they must not raise.
                app.set_file_status(f"on {key}")
                app.set_status(f"log {key}")
                app.set_progress(50)
                ok = (
                    len(app.query("#status_text")) == 1
                    and len(app.query("#progress_bar")) == 1
                )
                results.append(ok)
        return results

    results = asyncio.run(_drive())
    assert all(results), (
        "status bar widgets must stay reachable / writable on every screen"
    )


# ---------------------------------------------------------------------------
# TC-024 — Issues severity coloring, filters, paging, jump preserved
#          (LLR-011.2)
# ---------------------------------------------------------------------------


def test_tc024_issues_severity_filters_narrow_through_dedicated_screen(
    tmp_path: Path,
) -> None:
    """All/Errors/Warnings filters still narrow the Issues table after the move.

    Intent: LLR-011.2 — the severity filter buttons drive
    ``validation_issue_filter_mode`` + ``update_validation_issues_view``.
    After promotion to ``#screen_issues`` the filter pipeline must still
    select distinct, non-empty subsets: Errors and Warnings each smaller
    than All, and their row counts summing to the All count.
    """
    from s19_app.tui.issues_view import (
        IssueGroupHeader,
        IssueRow,
        _GROUP_DISPLAY_MAX,
    )

    async def _drive() -> tuple[int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _seed_issues_screen(app, 30)
            app.action_show_screen("issues")
            await pilot.pause()

            async def _count(mode: str) -> int:
                # Whole-filtered partition via the group headers (each reports
                # the whole-filtered count for its severity), not the windowed
                # rows. The pause flushes the prior render's remove_children so
                # only the current render's headers/rows are counted. Count-guard:
                # the capped IssueRow read must equal the whole list
                # (30 < _GROUP_DISPLAY_MAX), else the count is vacuous.
                app.validation_issue_filter_mode = mode
                app._validation_issues_window_start = 0
                app.update_validation_issues_view()
                await pilot.pause()
                assert len(app.query(IssueRow)) <= _GROUP_DISPLAY_MAX
                return sum(h.issue_count for h in app.query(IssueGroupHeader))

            return (
                await _count("all"),
                await _count("error"),
                await _count("warning"),
            )

    all_n, err_n, warn_n = asyncio.run(_drive())
    assert all_n == 30, f"All filter must show every issue, got {all_n}"
    assert 0 < err_n < all_n, f"Errors filter must narrow ({err_n}/{all_n})"
    assert 0 < warn_n < all_n, f"Warnings filter must narrow ({warn_n}/{all_n})"
    assert err_n + warn_n == all_n, (
        f"Errors + Warnings must partition All ({err_n}+{warn_n} != {all_n})"
    )


def test_tc024_issues_filter_buttons_route_through_dedicated_screen(
    tmp_path: Path,
) -> None:
    """The Issues filter buttons still fire their handler on the rail screen.

    Intent: LLR-011.2 — the ``#issues_filter_error`` button press handler
    (``on_button_pressed``) must still set the filter mode and re-render.
    Pressing it via the real button widget inside ``#screen_issues``
    exercises the wiring end-to-end, not just the renderer.
    """
    from textual.widgets import Button
    from s19_app.tui.issues_view import IssueGroupHeader, IssueRow, _GROUP_DISPLAY_MAX

    def _filtered_total(app: S19TuiApp) -> int:
        # Whole-filtered count via the group headers; count-guard the capped
        # IssueRow read cannot make the count vacuous (30 < _GROUP_DISPLAY_MAX).
        assert len(app.query(IssueRow)) <= _GROUP_DISPLAY_MAX
        return sum(h.issue_count for h in app.query(IssueGroupHeader))

    async def _drive() -> tuple[int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _seed_issues_screen(app, 30)
            app.action_show_screen("issues")
            await pilot.pause()
            before = _filtered_total(app)
            button = app.query_one("#issues_filter_error", Button)
            app.on_button_pressed(Button.Pressed(button))
            await pilot.pause()
            return before, _filtered_total(app)

    before, after = asyncio.run(_drive())
    assert before == 30, f"unfiltered Issues table must show 30, got {before}"
    assert 0 < after < before, (
        f"the Errors filter button must narrow the table ({before} -> "
        f"{after}); the handler is orphaned if it does not"
    )


def test_tc024_issues_paging_advances_through_dedicated_screen(
    tmp_path: Path,
) -> None:
    """Issues paging actions still move the window after the move (LLR-011.2).

    Intent: ``action_validation_issues_page_next`` / ``_page_prev`` advance
    ``_validation_issues_window_start`` by one page and clamp at the last
    legal page. With a multi-page issue list the page-number line in the
    summary must change page-next then return on page-prev.
    """
    from textual.widgets import Label

    async def _drive() -> tuple[int, int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            page = app.validation_issues_page_size
            # More than two pages of issues.
            _seed_issues_screen(app, page * 2 + 5)
            app.action_show_screen("issues")
            await pilot.pause()
            start0 = app._validation_issues_window_start
            app.action_validation_issues_page_next()
            await pilot.pause()
            start1 = app._validation_issues_window_start
            app.action_validation_issues_page_prev()
            await pilot.pause()
            start2 = app._validation_issues_window_start
            # The summary line must reflect the active page.
            summary = str(app.query_one("#validation_issues_summary", Label).render())
            assert "page" in summary, "summary must carry the page line"
            return start0, start1, start2

    start0, start1, start2 = asyncio.run(_drive())
    assert start0 == 0, f"Issues paging must start at window 0, got {start0}"
    assert start1 > start0, (
        f"page-next must advance the Issues window ({start0} -> {start1})"
    )
    assert start2 == start0, (
        f"page-prev must return to the prior Issues window ({start1} -> "
        f"{start2}, expected {start0})"
    )


def test_tc024_issues_severity_color_round_trips(tmp_path: Path) -> None:
    """Issue severity still round-trips through css_class_for_severity.

    Intent: LLR-011.2 / LLR-005.2 — severity coloring on the dedicated
    Issues screen uses the same ``color_policy`` source of truth. Each
    severity value must map to its fixed ``sev-*`` class.
    """
    from s19_app.tui.color_policy import css_class_for_severity
    from s19_app.validation.model import ValidationSeverity

    # The color_policy map is the single source of truth (C-6 / LLR-005.2).
    expected = {
        ValidationSeverity.ERROR: "sev-error",
        ValidationSeverity.WARNING: "sev-warning",
        ValidationSeverity.INFO: "sev-info",
    }
    for severity, css_class in expected.items():
        assert css_class_for_severity(severity) == css_class, (
            f"{severity} must map to {css_class}"
        )

    from s19_app.tui.issues_view import IssueRow, _GROUP_DISPLAY_MAX

    async def _drive() -> list:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _seed_issues_screen(app, 12)
            app.action_show_screen("issues")
            await pilot.pause()
            # The grouped Issues panel mounts a row per issue (12 < the cap)
            # and colours each through the same css_class_for_severity path —
            # the grouped panel's colour source of truth (IssueRow._sev_class).
            rows = list(app.query(IssueRow))
            assert len(rows) <= _GROUP_DISPLAY_MAX
            return [(r.issue.severity, r._sev_class) for r in rows]

    rendered = asyncio.run(_drive())
    assert len(rendered) == 12, (
        f"the grouped Issues panel must mount all 12 rows, got {len(rendered)}"
    )
    for severity, sev_class in rendered:
        assert sev_class == css_class_for_severity(severity), (
            f"IssueRow colour must round-trip through css_class_for_severity: "
            f"{severity} -> {sev_class}"
        )


def test_tc024_issues_row_select_jumps_to_source(tmp_path: Path) -> None:
    """Selecting an Issues row still jumps to its source (LLR-011.2).

    Intent: row-level jump-to-source is preserved after the legacy DataTable
    retirement — the surviving path is a real ``IssueRow`` focus + ``Enter``
    keypress that posts ``IssueRow.Selected`` and drives
    ``on_issue_row_selected`` -> ``#issues_hex_pane`` (C-16 real mechanism; the
    retired ``issue:<index>`` row-key path via ``on_data_table_row_selected`` is
    gone). An addressed row must repaint the peek at its address; an
    address-less row yields the neutral placeholder with no stale bytes.
    """
    from textual.widgets import Static
    from s19_app.tui.issues_view import IssueRow

    async def _select(app, pilot, row) -> str:
        row.focus()
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        return str(app.query_one("#issues_hex_pane", Static).render())

    async def _drive() -> tuple[str, str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            before = str(app.query_one("#issues_hex_pane", Static).render())
            rows = list(app.query(IssueRow))
            # Order is [ERR_0, ERR_1, WARN_0(0x80000100), INFO_0(None)].
            addressed = await _select(app, pilot, rows[2])
            no_address = await _select(app, pilot, rows[3])
            return before, addressed, no_address

    before, addressed, no_address = asyncio.run(_drive())
    assert "80000100" in addressed, (
        f"selecting the addressed row must peek at 0x80000100; pane={addressed!r}"
    )
    assert addressed != before, "the hex peek must change on selection"
    assert "no address" in no_address.lower(), (
        f"an address-less issue must show the neutral placeholder; "
        f"pane={no_address!r}"
    )
    assert "80000100" not in no_address, (
        f"the prior selection's bytes must clear on an address-less row; "
        f"pane={no_address!r}"
    )


# ---------------------------------------------------------------------------
# TC-037 (Workspace sub-case) — empty-state panel for the re-laid-out
#          Workspace and Issues screens (LLR-002.3)
# ---------------------------------------------------------------------------


def test_tc037_workspace_shows_empty_state_with_no_file(tmp_path: Path) -> None:
    """The re-laid-out Workspace shows the empty-state panel with no file.

    Intent: LLR-002.3 — increment 5 deferred the Workspace empty state;
    increment 7 wires it. With no ``LoadedFile`` the Workspace screen shows
    its ``EmptyStatePanel`` and hides the three-pane content.
    """

    async def _drive() -> tuple[bool, bool, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            no_file = app.current_file is None
            screen = app.query_one("#screen_workspace")
            panes_hidden = "hidden" in app.query_one("#workspace_panes").classes
            visible_panels = [
                p for p in screen.query(EmptyStatePanel) if p.display
            ]
            return no_file, panes_hidden, len(visible_panels)

    no_file, panes_hidden, visible = asyncio.run(_drive())
    assert no_file, "precondition: no file loaded"
    assert panes_hidden, (
        "with no file the Workspace three-pane content must be hidden"
    )
    assert visible == 1, (
        f"the Workspace must show exactly one empty-state panel, got {visible}"
    )


def test_tc037_issues_shows_empty_state_with_no_file(tmp_path: Path) -> None:
    """The Issues Report screen shows the empty-state panel with no file.

    Intent: LLR-002.3 — activating the Issues rail screen with no file
    loaded shows a neutral empty-state panel, not a blank Issues table.
    """

    async def _drive() -> tuple[bool, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            await pilot.pause()
            screen = app.query_one("#screen_issues")
            content_hidden = "hidden" in app.query_one("#issues_content").classes
            visible_panels = [
                p for p in screen.query(EmptyStatePanel) if p.display
            ]
            return content_hidden, len(visible_panels)

    content_hidden, visible = asyncio.run(_drive())
    assert content_hidden, (
        "with no file the Issues table content must be hidden"
    )
    assert visible == 1, (
        f"the Issues screen must show exactly one empty-state panel, "
        f"got {visible}"
    )


def test_tc037_workspace_empty_state_clears_when_file_loads(
    tmp_path: Path,
) -> None:
    """Loading a file flips the Workspace/Issues out of the empty state.

    Intent: LLR-002.3 — the empty-state panel is a no-file state only.
    Once a ``LoadedFile`` is present, ``_apply_empty_state`` reveals the
    real pane content and hides the empty-state panels on both
    content-bearing screens.
    """

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _seed_issues_screen(app, 5)  # sets current_file + _apply_empty_state
            await pilot.pause()
            ws = app.query_one("#screen_workspace")
            si = app.query_one("#screen_issues")
            return {
                "panes_visible": "hidden"
                not in app.query_one("#workspace_panes").classes,
                "issues_content_visible": "hidden"
                not in app.query_one("#issues_content").classes,
                "ws_panel_hidden": not any(
                    p.display for p in ws.query(EmptyStatePanel)
                ),
                "issues_panel_hidden": not any(
                    p.display for p in si.query(EmptyStatePanel)
                ),
            }

    state = asyncio.run(_drive())
    assert state["panes_visible"], (
        "loading a file must reveal the Workspace three-pane content"
    )
    assert state["issues_content_visible"], (
        "loading a file must reveal the Issues table content"
    )
    assert state["ws_panel_hidden"], (
        "loading a file must hide the Workspace empty-state panel"
    )
    assert state["issues_panel_hidden"], (
        "loading a file must hide the Issues empty-state panel"
    )


# ===========================================================================
# Increment 8 — Modal re-skin (Load / Save / Load-Project)
#   TC-033 (LLR-015.1) — modals adopt the Calm Dark token set
#   TC-034 (LLR-015.2) — modal behavior preserved (project-file rules,
#           workarea containment, path resolution, path traversal)
# ===========================================================================

# The three Direction B modals under test. They share one accent and one
# backdrop tone. Inc 9b re-pin (ruling Q9): the Load file and Load project
# dialogs retired into the one ``LoadDialog``; it is checked in both of its
# open modes (``path`` for the old Load file entry, ``list`` with two project
# rows for the old Load project entry), so the property is still asserted
# for every way the app shows a Load modal. Inc 11 re-pin (census A, S-b):
# ``SaveProjectScreen`` has no positional ``default_parent`` any more; it is
# built through its keyword constructor, fed by the inert fakes of
# ``tests.support.b100_save_dialog`` (the work area stands where the parent
# folder stood).
_MODAL_SPECS = [
    ("LoadDialog(path)", ()),
    ("SaveProjectScreen", ()),
    ("LoadDialog(list)", (["proj_a", "proj_b"],)),
]

# The five Calm Dark token variable names (styles.tcss). The modal re-skin
# must resolve every modal color through one of these — no hard-coded hex.
_CALM_DARK_TOKENS = {
    "$accent-calm",
    "$bg-base",
    "$bg-panel",
    "$fg-base",
    "$rule",
}

# The five severity classes that color_policy.SEVERITY_CLASS_MAP defines.
_SEV_CLASSES = {"sev-error", "sev-warning", "sev-info", "sev-ok", "sev-neutral"}


def _modal_css_block() -> str:
    """Return the increment-8 modal re-skin block from ``styles.tcss``.

    The slice runs from the opening ``/*`` of the modal-re-skin section
    comment to the start of the activity-rail section that follows it, so
    the caller can scan exactly the modal rules (and their header comment).
    """
    from s19_app.tui import screens as screens_mod

    styles_path = (
        Path(screens_mod.__file__).resolve().parent / "styles.tcss"
    )
    tcss = styles_path.read_text(encoding="utf-8")
    marker = "Calm Dark modal re-skin (batch-02 increment 8"
    # Back up to the ``/*`` that opens the section comment so the comment is
    # well-formed for later ``/* ... */`` stripping.
    start = tcss.rindex("/*", 0, tcss.index(marker))
    block = tcss[start:]
    end = block.find("/* --- Activity rail (batch-02 increment 3")
    return block[:end] if end != -1 else block


def _build_modal(name: str, args: tuple, default_parent: Path):
    """Construct one of the three re-skinned modals by name (the Load dialog
    and, from Inc 11, the Save dialog through their fixed keyword
    constructors, fed by inert callables)."""
    from tests.support.b100_load_dialog import bare_path_dialog, load_choice_cls
    from tests.support.b100_save_dialog import bare_save_dialog

    if name == "LoadDialog(path)":
        return bare_path_dialog()
    if name == "LoadDialog(list)":
        LoadChoice = load_choice_cls()
        rows = [("projects", "Projects", None)] + [
            ("projects", project, LoadChoice("project", project)) for project in args[0]
        ]
        return bare_path_dialog(mode="list", rows=lambda: rows)
    return bare_save_dialog(default_parent)


# ---------------------------------------------------------------------------
# TC-033 — modals adopt the Calm Dark theme (LLR-015.1)
# ---------------------------------------------------------------------------


def test_tc033_modals_use_only_calm_dark_tokens_no_hardcoded_color() -> None:
    """No modal color is a hard-coded hex; every color is a Calm Dark token.

    TC-033 checklist items 1-2 / 4: the three modals reference the Calm Dark
    theme tokens (accent variable + the shared dark token set), not
    hard-coded colors, and no off-theme / hard-coded / light-theme color
    appears in the modal styling.

    Intent (LLR-015.1): the re-skin must be token-driven. ``screens.py``
    carries no per-screen ``DEFAULT_CSS`` at all — the modal rules live in
    ``styles.tcss`` keyed on the ``.modal-*`` classes / ``#load_dialog`` id,
    so the only place a hard-coded modal color could hide is the modal CSS
    block of ``styles.tcss``. This test asserts the modal block contains no
    raw ``#rrggbb`` literal — every color resolves through a ``$``-token.
    """
    import re

    from s19_app.tui import screens as screens_mod

    # screens.py must carry no per-screen DEFAULT_CSS of its own (the tokens
    # would not resolve outside the app stylesheet — see the screens.py
    # module note). Check the class's OWN __dict__, not the inherited
    # Textual ``Screen.DEFAULT_CSS``.
    from s19_app.tui.screens import SaveProjectScreen
    from tests.support.b100_load_dialog import load_dialog_cls

    for cls in (load_dialog_cls(), SaveProjectScreen):
        own_css = cls.__dict__.get("DEFAULT_CSS", "") or ""
        assert own_css.strip() == "", (
            f"{cls.__name__} must not declare its own DEFAULT_CSS — the "
            f"Calm Dark tokens only resolve inside styles.tcss"
        )

    # screens.py source must contain no raw hex color literal.
    src = Path(screens_mod.__file__).read_text(encoding="utf-8")
    hex_in_screens = re.findall(r"#[0-9A-Fa-f]{6}\b", src)
    assert not hex_in_screens, (
        f"screens.py must contain no hard-coded hex color, found {hex_in_screens}"
    )

    # The modal CSS block in styles.tcss must use only $-tokens for color.
    modal_block = _modal_css_block()
    assert "Calm Dark modal re-skin" in modal_block, (
        "the increment-8 modal re-skin block must exist in styles.tcss"
    )
    hex_in_modal = re.findall(r"#[0-9A-Fa-f]{6}\b", modal_block)
    assert not hex_in_modal, (
        f"the styles.tcss modal block must use only Calm Dark $-tokens for "
        f"color, found hard-coded hex {hex_in_modal}"
    )
    # The accent the modal block uses must be the single shared $accent-calm.
    assert "$accent-calm" in modal_block, (
        "the modal re-skin must reference the single Calm Dark accent token"
    )


def test_tc033_modal_block_uses_single_accent_and_no_light_theme() -> None:
    """The modal block uses one accent and introduces no second / light hue.

    TC-033 checklist item 3 / 4: the accent hue used by the modals is the
    single shared accent (no second accent introduced) and no light-theme
    color appears.

    Intent (LLR-015.1 / C-6 / C-7): the Calm Dark budget is exactly one
    accent variable. ``$accent-calm`` is that single accent; no other
    ``$accent*`` variable and no Textual ``$primary`` / ``$secondary``
    built-in accent may appear in the modal styling, and the dark-only
    tokens must be the only background tones (no light variant).
    """
    import re

    modal_block = _modal_css_block()

    # Strip the ``/* ... */`` comment blocks — the rationale prose names
    # token *families* (``$bg-*`` / ``$fg-*``) that are not real references.
    rules_only = re.sub(r"/\*.*?\*/", "", modal_block, flags=re.DOTALL)

    # Every $-token referenced in the modal rules must be a Calm Dark token.
    referenced = set(re.findall(r"\$[a-z][a-z0-9-]+", rules_only))
    stray = referenced - _CALM_DARK_TOKENS
    assert not stray, (
        f"the modal block references non-Calm-Dark token(s) {stray}; only "
        f"{sorted(_CALM_DARK_TOKENS)} are permitted (single-accent budget)"
    )
    # No Textual built-in accent (a second accent) leaks into the modals.
    for builtin in ("$primary", "$secondary", "$accent ", "$accent;"):
        assert builtin not in rules_only, (
            f"the modal block must not use the built-in accent {builtin!r} — "
            f"that is a second accent (TC-033)"
        )


def test_tc033_modals_render_with_calm_dark_tokens(tmp_path: Path) -> None:
    """Each of the three modals renders with the resolved Calm Dark tokens.

    TC-033 (runtime corroboration): mounting each modal and reading back the
    computed styles confirms the dialog border / panel surface / title /
    confirm button / backdrop all resolve to the Calm Dark token values —
    the inspection checklist verified as live rendered fact.

    Intent (LLR-015.1): a stylesheet that parses but does not actually skin
    the modals would pass a pure source inspection; mounting the modal and
    reading the computed style proves the re-skin reaches the widget tree.
    """
    from textual.widgets import Button, Label

    # Theme token values from styles.tcss (the single source of truth).
    # batch-47 Inc-8 (US-FND) re-themed the $-vars to the navy/pastel
    # insight_style depth stack — the var NAMES are unchanged, only the hues.
    accent = "#91ABEC"   # $accent-calm — insight_style.HILITE
    bg_base = "#0A0E1B"  # $bg-base — insight_style.DEPTH_BG
    bg_panel = "#0F1525"  # $bg-panel — insight_style.DEPTH_PANEL

    async def _drive() -> dict[str, dict[str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        result: dict[str, dict[str, str]] = {}
        async with app.run_test() as pilot:
            await pilot.pause()
            for name, args in _MODAL_SPECS:
                modal = _build_modal(name, args, tmp_path)
                app.push_screen(modal)
                await pilot.pause()
                dialog = modal.query_one(".modal-dialog")
                title = modal.query_one(".modal-title", Label)
                confirm = next(
                    b
                    for b in modal.query(Button)
                    if "modal-confirm" in b.classes
                )
                # The backdrop is the base token at 70% alpha — compare the
                # RGB triple only (``.hex`` carries an 8th-digit alpha byte).
                backdrop = modal.styles.background
                result[name] = {
                    "border_style": dialog.styles.border[0][0],
                    "dialog_bg": dialog.styles.background.hex.upper()[:7],
                    "title_color": title.styles.color.hex.upper()[:7],
                    "confirm_bg": confirm.styles.background.hex.upper()[:7],
                    "backdrop_bg": (
                        f"#{backdrop.r:02X}{backdrop.g:02X}{backdrop.b:02X}"
                    ),
                    "backdrop_dimmed": str(backdrop.a < 1.0),
                }
                app.pop_screen()
                await pilot.pause()
        return result

    rendered = asyncio.run(_drive())
    assert set(rendered) == {
        "LoadDialog(path)",
        "SaveProjectScreen",
        "LoadDialog(list)",
    }, "all three modals must mount and render"
    for name, styles in rendered.items():
        assert styles["border_style"] == "round", (
            f"{name}: dialog must keep the round accent border"
        )
        assert styles["dialog_bg"] == bg_panel, (
            f"{name}: dialog background must be the Calm Dark panel token "
            f"{bg_panel}, got {styles['dialog_bg']}"
        )
        assert styles["title_color"] == accent, (
            f"{name}: title must use the single Calm Dark accent {accent}, "
            f"got {styles['title_color']}"
        )
        assert styles["confirm_bg"] == accent, (
            f"{name}: the confirm button must carry the single accent "
            f"{accent}, got {styles['confirm_bg']}"
        )
        assert styles["backdrop_bg"] == bg_base, (
            f"{name}: the dimmed ModalScreen backdrop must be the Calm Dark "
            f"base token {bg_base}, got {styles['backdrop_bg']}"
        )
        assert styles["backdrop_dimmed"] == "True", (
            f"{name}: the ModalScreen backdrop must be dimmed (alpha < 1) so "
            f"the modal reads as an overlay"
        )
    # The accent and backdrop are identical across all three modals — a
    # single shared accent, a single shared backdrop tone (TC-033).
    accents = {s["title_color"] for s in rendered.values()}
    backdrops = {s["backdrop_bg"] for s in rendered.values()}
    assert len(accents) == 1, f"all modals must share one accent, got {accents}"
    assert len(backdrops) == 1, (
        f"all modals must share one backdrop tone, got {backdrops}"
    )


def test_tc033_no_severity_class_misuse_in_modal_block() -> None:
    """If the modal block names a sev-* class it is one of the five (LLR-015.1).

    TC-033 checklist item 5: severity coloring inside the modals, if any,
    routes through the five ``sev-*`` classes of
    ``color_policy.SEVERITY_CLASS_MAP`` — no ad-hoc severity color.

    Intent: the modals have no severity content today, so the expected
    outcome is that the modal block names no ``sev-*`` class at all; if a
    future edit adds one it must be one of the five canonical classes, never
    a new severity name. This test fails loudly on a sixth severity class.
    """
    import re

    modal_block = _modal_css_block()
    sev_classes = set(re.findall(r"\.(sev-[a-z]+)\b", modal_block))
    stray = sev_classes - _SEV_CLASSES
    assert not stray, (
        f"the modal block names non-canonical severity class(es) {stray}; "
        f"only the five SEVERITY_CLASS_MAP classes are permitted"
    )


# ---------------------------------------------------------------------------
# TC-034 — modal behavior preserved after the re-skin (LLR-015.2)
# ---------------------------------------------------------------------------


def test_tc034_validate_project_files_cardinality_unchanged(
    tmp_path: Path,
) -> None:
    """``validate_project_files`` still enforces the MAC/A2L one-each rule.

    TC-034 (LLR-015.2): the re-skin is visual-only — the project-file
    cardinality rules are untouched by it. A clean triple passes; a second
    MAC and a second A2L each fail with their specific message.

    Batch-07 LLR-005.1 superseded the original one-S19/HEX clause: multiple
    primaries are now project variants and must be ACCEPTED (the multi-variant
    coverage lives in tests/test_workspace_variants.py).

    Intent: a re-skin that accidentally edited ``workspace.py`` would change
    this verdict; re-running the cardinality boundary against the current
    code proves the project-file engine is byte-behavior-identical.
    """
    from s19_app.tui.workspace import validate_project_files

    # Clean triple — one of each — passes.
    ok = tmp_path / "ok_project"
    ok.mkdir()
    (ok / "fw.s19").write_text("S0", encoding="utf-8")
    (ok / "tags.mac").write_text("A=0x0", encoding="utf-8")
    (ok / "cal.a2l").write_text("A2L", encoding="utf-8")
    data_files, a2l_files, error = validate_project_files(ok)
    assert error is None, f"a one-of-each project must pass, got {error!r}"
    assert len(a2l_files) == 1
    assert sorted(p.suffix.lower() for p in data_files) == [".mac", ".s19"]

    # Two S19 files — accepted as variants since LLR-005.1 (batch-07).
    two_s19 = tmp_path / "two_s19"
    two_s19.mkdir()
    (two_s19 / "a.s19").write_text("S0", encoding="utf-8")
    (two_s19 / "b.s19").write_text("S0", encoding="utf-8")
    _, _, error = validate_project_files(two_s19)
    assert error is None, (
        f"two S19 files are variants and must be accepted, got {error!r}"
    )

    # Two MAC files — rejected.
    two_mac = tmp_path / "two_mac"
    two_mac.mkdir()
    (two_mac / "fw.s19").write_text("S0", encoding="utf-8")
    (two_mac / "a.mac").write_text("A=0x0", encoding="utf-8")
    (two_mac / "b.mac").write_text("B=0x0", encoding="utf-8")
    _, _, error = validate_project_files(two_mac)
    assert error is not None and "MAC" in error, (
        f"two MAC files must be rejected, got {error!r}"
    )

    # Two A2L files — rejected.
    two_a2l = tmp_path / "two_a2l"
    two_a2l.mkdir()
    (two_a2l / "fw.s19").write_text("S0", encoding="utf-8")
    (two_a2l / "a.a2l").write_text("A2L", encoding="utf-8")
    (two_a2l / "b.a2l").write_text("A2L", encoding="utf-8")
    _, _, error = validate_project_files(two_a2l)
    assert error is not None and "A2L" in error, (
        f"two A2L files must be rejected, got {error!r}"
    )


def test_tc034_copy_into_workarea_containment_unchanged(
    tmp_path: Path,
) -> None:
    """``copy_into_workarea`` still rejects an out-of-workarea destination.

    TC-034 (LLR-015.2 / S-4): the workarea containment guard is untouched by
    the modal re-skin. A destination with no ``.s19tool/workarea`` ancestor
    is rejected; a destination inside the workarea accepts the copy.

    Intent: the modal re-skin must not weaken the containment boundary.
    """
    from s19_app.tui.workspace import (
        WORKAREA_DIRNAME,
        WORKAREA_SUBDIR,
        WORKAREA_TEMP,
        WorkareaContainmentError,
        copy_into_workarea,
    )

    source = tmp_path / "sample.s19"
    source.write_text("S0", encoding="utf-8")

    # Destination outside any .s19tool/workarea root — rejected.
    import pytest

    bogus = tmp_path / "elsewhere"
    with pytest.raises(WorkareaContainmentError):
        copy_into_workarea(source, bogus)

    # Destination inside the workarea — accepted, file lands under it.
    workarea_temp = (
        tmp_path / WORKAREA_DIRNAME / WORKAREA_SUBDIR / WORKAREA_TEMP
    )
    workarea_temp.mkdir(parents=True, exist_ok=True)
    written = copy_into_workarea(source, workarea_temp)
    assert written.exists(), "a contained copy must write the file"
    assert written.is_relative_to(workarea_temp), (
        "the copied file must stay under the .s19tool/workarea destination"
    )


def test_tc034_path_traversal_input_stays_contained(tmp_path: Path) -> None:
    """A ``..\\..\\``-style traversal path cannot escape the workarea.

    TC-034 path-traversal sub-case (S-4): a modal path input of the form
    ``..\\..\\<escape>`` resolved against the workarea must not let
    ``copy_into_workarea`` write outside the ``.s19tool/workarea`` boundary.
    ``copy_into_workarea`` resolves the destination and rejects any path
    whose resolved form has no ``.s19tool/workarea`` ancestor — a traversal
    target therefore raises ``WorkareaContainmentError`` rather than escaping.

    Intent (LLR-015.2): the re-skin is path-handling-neutral; the containment
    boundary that protects the host filesystem from a malicious modal input
    is exactly as strong after the re-skin as before it.
    """
    import pytest

    from s19_app.tui.workspace import (
        WORKAREA_DIRNAME,
        WORKAREA_SUBDIR,
        WORKAREA_TEMP,
        WorkareaContainmentError,
        copy_into_workarea,
    )

    source = tmp_path / "payload.s19"
    source.write_text("S0", encoding="utf-8")

    workarea_temp = (
        tmp_path / WORKAREA_DIRNAME / WORKAREA_SUBDIR / WORKAREA_TEMP
    )
    workarea_temp.mkdir(parents=True, exist_ok=True)

    # A traversal destination typed as if into a modal: climb out of the
    # workarea with ``../..`` and land in a sibling directory. The resolved
    # path has no .s19tool/workarea ancestor, so the copy is refused.
    traversal_dest = workarea_temp / ".." / ".." / ".." / "escaped_dir"
    with pytest.raises(WorkareaContainmentError):
        copy_into_workarea(source, traversal_dest)

    # Nothing was written outside the workarea boundary.
    escaped = tmp_path / "escaped_dir"
    assert not escaped.exists(), (
        "a traversal destination must not create a directory outside the "
        ".s19tool/workarea boundary"
    )

    # The resolved traversal target, had it been allowed, would sit outside
    # the workarea root — confirm the containment check would see that.
    workarea_root = tmp_path / WORKAREA_DIRNAME / WORKAREA_SUBDIR
    resolved = traversal_dest.resolve()
    assert not resolved.is_relative_to(workarea_root), (
        "the traversal target resolves outside .s19tool/workarea — the "
        "containment guard is what keeps it from being used"
    )


def test_tc034_resolve_input_path_returns_none_for_traversal_miss(
    tmp_path: Path,
) -> None:
    """``resolve_input_path`` returns None for a non-existent traversal path.

    TC-034 path-traversal sub-case (S-4): a modal read-path input that uses
    ``..\\..\\`` to point at a file that does not exist resolves to ``None``
    rather than to an arbitrary host path. ``resolve_input_path`` only ever
    returns a path that ``exists()``; a traversal miss therefore yields
    ``None`` and the load is declined.

    Intent (LLR-015.2): the modal re-skin does not change read-path
    resolution — a traversal input is still resolved through the unchanged
    ``resolve_input_path`` and produces ``None`` when it points nowhere real.
    """
    from s19_app.tui.workspace import resolve_input_path

    base_dir = tmp_path / "base"
    base_dir.mkdir()
    # A relative ``..``-laden path to a file that does not exist anywhere on
    # the cwd / repo-root search chain.
    traversal = Path("..") / ".." / ".." / "no_such_secret.s19"
    assert resolve_input_path(traversal, base_dir) is None, (
        "a non-existent traversal read path must resolve to None"
    )


def test_tc034_modals_behavior_methods_intact(tmp_path: Path) -> None:
    """The re-skinned modals keep their dismiss/payload behavior (LLR-015.2).

    TC-034: the re-skin touched composition only — the modal result types
    and the ``SaveProjectPayload`` dataclass are unchanged. Driving each
    modal's cancel and confirm paths confirms the behavioral contract:
    Cancel dismisses with ``None``; ``SaveProjectScreen`` confirm returns a
    ``SaveProjectPayload`` carrying the typed parent and project name.

    Intent: a re-skin that broke a button id or the ``compose`` tree would
    fail to dismiss; exercising the real button widgets proves the wiring
    survived the class / id additions made for theming.

    Inc 11 re-pin (census A, S-b, LLR-175.2 / .2a): the dialog is built
    through its keyword constructor (inert fakes of the app callables); the
    parent field is gone, so the payload's parent is the folder that holds
    the painted plan's target (this work area, here ``tmp_path``); the name
    is typed, the summary for it is painted (the 150 ms recompute), and
    then Save is pressed — what it proves is unchanged.
    """
    from textual.widgets import Button, Input

    from s19_app.tui.screens import SaveProjectPayload
    from tests.support.b100_save_dialog import RECOMPUTE_WAIT, bare_save_dialog

    async def _drive() -> tuple[object, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()

            # Cancel path — dismiss with None.
            cancel_result: list = []
            modal_cancel = bare_save_dialog(tmp_path)
            app.push_screen(modal_cancel, cancel_result.append)
            await pilot.pause()
            cancel_btn = modal_cancel.query_one("#save_cancel", Button)
            modal_cancel.on_button_pressed(Button.Pressed(cancel_btn))
            await pilot.pause()

            # Confirm path — dismiss with a SaveProjectPayload.
            ok_result: list = []
            modal_ok = bare_save_dialog(tmp_path)
            app.push_screen(modal_ok, ok_result.append)
            await pilot.pause()
            modal_ok.query_one("#project_name", Input).value = "Demo_Project"
            await pilot.pause(RECOMPUTE_WAIT)
            for _ in range(6):
                await pilot.pause()
            ok_btn = modal_ok.query_one("#save_ok", Button)
            modal_ok.on_button_pressed(Button.Pressed(ok_btn))
            await pilot.pause()

            return (
                cancel_result[0] if cancel_result else "_unset_",
                ok_result[0] if ok_result else "_unset_",
            )

    cancel_value, ok_value = asyncio.run(_drive())
    assert cancel_value is None, (
        f"Cancel must dismiss SaveProjectScreen with None, got {cancel_value!r}"
    )
    assert isinstance(ok_value, SaveProjectPayload), (
        f"Save must dismiss with a SaveProjectPayload, got {type(ok_value)}"
    )
    assert ok_value.project_name == "Demo_Project", (
        f"the payload must carry the typed project name, got {ok_value!r}"
    )
    assert ok_value.parent_folder == str(tmp_path), (
        f"the payload must carry the typed parent folder, got {ok_value!r}"
    )


# ===========================================================================
# Increment 9 — Memory Map + Bookmarks scaffolds
# ===========================================================================
#
# LLR-012.1 — Memory Map renders coverage from the existing LoadedFile.ranges
#             / range_validity (no new coverage computation).
# LLR-002.2 — Bookmarks rail item opens a neutral "coming soon" placeholder
#             (no persistence logic).
# LLR-012.4 — the scaffolds add no new processing module and import none of
#             bincopy / pya2l / crcmod.
#
# Test cases: TC-025 (Memory Map), TC-004 (Bookmarks), TC-028 (scaffold-side
# deferred-logic guard).

# The public ``case_02`` S19 fixture has four contiguous ranges separated by
# real gaps (verified: (0,11), (~2147549184,..), (..), (..)) — it exercises
# the Memory Map's range + gap rendering. Public fixture only (LLR-007.2).
_CASE_02_S19 = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "case_02_gaps_and_patch_targets"
    / "firmware.s19"
)


def _install_case_02_loaded_file(app: S19TuiApp) -> "object":
    """Install the public ``case_02`` gaps fixture as ``current_file``.

    Returns the built ``LoadedFile`` so a test can compare the rendered
    Memory Map against the model's own ``ranges`` / ``range_validity``.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_CASE_02_S19))
    loaded = build_loaded_s19(_CASE_02_S19, s19, a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    return loaded


# ---------------------------------------------------------------------------
# batch-27 (R-TUI-041) — Interactive colour-coded Memory-Map minimap grid.
#
# Increment 1 (US-035): the read-only monochrome text list (superseded
# R-TUI-026 realisation — the three old `test_tc025_memory_map_renders_*`
# text-format tests were removed here) is replaced by a 2-D colour-coded cell
# grid whose cells route their status through `css_class_for_severity`.
#
# TCs below map 1:1 to the Inc-1 LLRs; AT-035 is the black-box Pilot proof.
# ---------------------------------------------------------------------------


# The public ``case_04`` S19 fixture has one valid range and one INVALID range
# (bad checksums) — it exercises the minimap's invalid (red / sev-error) cells.
_CASE_04_S19 = (
    Path(__file__).resolve().parent.parent
    / "examples"
    / "case_04_bad_checksums"
    / "firmware.s19"
)


def _install_case_04_loaded_file(app: S19TuiApp) -> "object":
    """Install the public ``case_04`` bad-checksums fixture as ``current_file``.

    Sibling of ``_install_case_02_loaded_file``; returns the built
    ``LoadedFile`` so a test can read its ``ranges`` / ``range_validity``.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_CASE_04_S19))
    loaded = build_loaded_s19(_CASE_04_S19, s19, a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    return loaded


def test_tc041_1_cell_status_derivation() -> None:
    """Cell status = invalid/valid/gap by range overlap (LLR-041.1).

    Intent: a cell overlapping any invalid range is ``invalid``; overlapping
    only valid range(s) is ``valid``; overlapping no range is ``gap``. This
    is the pure grid-model contract the colour routing binds to — if the
    overlap logic changes, the whole minimap mis-colours.

    # TC-041.1
    """
    from s19_app.tui.screens_directionb import cell_status

    ordered = [(0, 8, True), (8, 16, False), (32, 40, True)]

    # Cell spanning both a valid and an invalid range → invalid wins.
    assert cell_status(0, 16, ordered) == "invalid"
    # Cell over the valid-only range.
    assert cell_status(32, 40, ordered) == "valid"
    # Cell over an uncovered window between ranges → gap.
    assert cell_status(16, 24, ordered) == "gap"
    # Half-open boundary: a cell that starts exactly at a range's end does
    # NOT overlap it (end is exclusive).
    assert cell_status(8, 16, [(0, 8, True)]) == "gap"


def test_tc041_2_auto_scale_cell_count_and_zero_span() -> None:
    """Cell count fits the injected geometry; zero-span → empty, no crash
    (LLR-041.2).

    Intent: the number of cells is a pure function of ``(span, cols, rows)``
    (version-stable, snapshot-safe — NOT live ``panel.size``) and never
    exceeds the grid capacity nor the byte count. A zero/empty span takes the
    empty path and computes no ratio (no divide-by-zero).

    # TC-041.2
    """
    from s19_app.tui.screens_directionb import (
        bytes_per_cell,
        cell_count_for_geometry,
        derive_image_span,
    )

    # Large synthetic span, injected geometry (16x8 = 128 capacity).
    span_start, span_end = derive_image_span([(0x0, 0x100000)])
    span = span_end - span_start
    count = cell_count_for_geometry(span, 16, 8)
    assert count == 128, "cell count must be capped at the injected capacity"
    assert count <= span, "never more cells than bytes in the span"
    per_cell = bytes_per_cell(span, count)
    assert per_cell * count >= span, "the cells must cover the whole span"

    # A span smaller than capacity → one cell per byte, not padded up.
    assert cell_count_for_geometry(10, 16, 8) == 10

    # Zero-span guard: no cells, no ratio, no exception.
    assert cell_count_for_geometry(0, 16, 8) == 0
    assert bytes_per_cell(0, 0) == 0
    assert derive_image_span([]) == (0, 0)


def test_tc041_3_invalid_cell_carries_sev_error_class() -> None:
    """Invalid cell status routes to ``sev-error`` via color_policy
    (LLR-041.3).

    Intent: colours are NOT hard-coded — an invalid cell's class must equal
    ``css_class_for_severity(ValidationSeverity.ERROR)``, so the frozen
    severity map stays the single source of truth.

    # TC-041.3
    """
    from s19_app.tui.color_policy import css_class_for_severity
    from s19_app.tui.screens_directionb import status_to_css_class
    from s19_app.validation import ValidationSeverity

    assert status_to_css_class("invalid") == css_class_for_severity(
        ValidationSeverity.ERROR
    )
    assert status_to_css_class("invalid") == "sev-error"
    assert status_to_css_class("valid") == css_class_for_severity(
        ValidationSeverity.OK
    )
    assert status_to_css_class("gap") == css_class_for_severity(
        ValidationSeverity.NEUTRAL
    )


def test_tc041_11_markup_safe_render_of_hostile_text() -> None:
    """File-derived text with markup / ANSI renders literally (LLR-041.11).

    Intent: the panel renders with markup enabled to colour cells, so a
    loaded A2L/MAC symbol like ``sensor[red]`` or ``x[link=file:///]`` must be
    treated as literal text, never parsed as Rich markup. Otherwise it
    corrupts the render, injects styling, or raises ``MarkupError`` and
    crashes the Memory Map on load (security B-1 / F2).

    **PORTED, batch-77 Inc-2 (LLR-116.7).** This node asserted
    ``text.plain == hostile`` — ANSI bytes preserved *verbatim*, on the
    rationale that a literal escape byte is inert. It is not inert: it is
    handed to the terminal in the painted strip, where it is executed rather
    than displayed. ``LLR-116.7`` supersedes that clause and **removes** the
    C0/C1 class instead. The MARKUP half of LLR-041.11 is unchanged and is
    still asserted below; only the ANSI clause is amended, from *preserved
    verbatim* to *removed*, and the amendment is asserted positively rather
    than dropped.

    # TC-041.11
    """
    from rich.console import Console

    from s19_app.utils import safe_text

    hostile = "sensor[red]value[/]\x1b[31mANSI\x1b[0m"
    text = safe_text(hostile)

    # Markup survives verbatim; the ANSI escape bytes are gone (LLR-116.7).
    assert text.plain == "sensor[red]value[/][31mANSI[0m"
    assert "\x1b" not in text.plain, "the escape byte must not survive the scrub"

    # Rendering never raises MarkupError and never emits a real SGR sequence
    # from the file-derived content.
    console = Console(color_system=None, width=120)
    with console.capture() as capture:
        console.print(text)
    rendered = capture.get()
    assert "sensor[red]" in rendered, "brackets must survive as literal text"
    assert "[/]" in rendered, "closing-tag markup must survive as literal text"


def test_at035_map_shows_band_bar_and_summary_header(tmp_path: Path) -> None:
    """Black-box: the map shows an entropy band bar with ≥2 distinct band
    colours + a band-summary header (AT-035, REWORKED batch-45 R-TUI-060).

    Superseded form: batch-27 asserted a ``sev-*`` cell grid + "≈ KiB/cell"
    header. Batch-45 replaces the grid RENDER with the entropy band view, so
    this proof now observes the band bar (``#map_band_bar`` with ≥2 distinct
    ``band-*`` segment classes over a two-band image) and the band-summary
    header (no longer the neutral no-file note). Region-row band/glyph/label
    coverage is AT-069/070/071's job; this proves the bar + header surface.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[list, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            bar = app.query_one(".map-band-bar")
            seg_classes = [tuple(seg.classes) for seg in bar.query(".map-band-seg")]
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            return seg_classes, panel.rendered_text

    seg_classes, header = asyncio.run(_drive())
    assert seg_classes, "the band bar must mount ≥1 segment for a loaded image"
    band_tokens = {
        cls for classes in seg_classes for cls in classes if cls.startswith("band-")
    }
    assert len(band_tokens) >= 2, (
        f"a two-band image must colour ≥2 distinct band segments; got {band_tokens}"
    )
    assert header != MemoryMapPanel._EMPTY_TEXT and header.strip(), (
        f"the header must show a band summary, not the empty note; got {header!r}"
    )


# ---------------------------------------------------------------------------
# batch-27 Increment 2 (US-036) — cell selection → detail pane, cell-scoped
# issue join, and Open-in-Hex jump.
#
# TC-041.4/.5/.6 are the white-box unit contracts; AT-036a..g are the
# black-box Pilot proofs over the shipped `#screen_map` surface.
# ---------------------------------------------------------------------------


# RETIRED batch-45 Inc-5: the ``_mounted_map_panel`` / ``_first_cell_with_status``
# / ``_cell_containing`` / ``_invalid_range_start`` helpers served only the
# retired MapCell grid tests (removed Inc-2..5); deleted with the MapCell class.


def test_tc041_4_build_detail_text_content(tmp_path: Path) -> None:
    """The detail assembler emits chip, window, region and issue lines
    (TC-041.4 / LLR-041.4).

    Intent: given a selected cell over an INVALID range plus one in-cell
    seeded issue, ``build_detail_text`` must produce the status chip, the
    ``0x..-0x..`` window, the covering-region bounds/size/status, the issue
    ``code``+address line, and the "N issue(s)" cell + region counts. If the
    assembler drops any of these, the detail pane is incomplete.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    panel = MemoryMapPanel()
    # Directly seed the stored state the assembler reads (pure-function test).
    panel._ordered_ranges = [(0x100, 0x200, False)]
    panel._issues = [
        ValidationIssue(
            code="S19_RECORD_CHECKSUM",
            severity=ValidationSeverity.ERROR,
            message="bad record checksum",
            artifact="s19",
            address=0x110,
        )
    ]
    text = panel.build_detail_text(0x100, 0x140, "invalid").plain

    assert "INVALID" in text, f"status chip missing; got {text!r}"
    assert "0x00000100-0x0000013F" in text, f"cell window missing; got {text!r}"
    assert "0x00000100-0x000001FF" in text, f"region bounds missing; got {text!r}"
    assert "256 bytes" in text, f"region size missing; got {text!r}"
    assert "S19_RECORD_CHECKSUM" in text, f"issue code missing; got {text!r}"
    assert "0x00000110" in text, f"issue address missing; got {text!r}"
    assert "1 issue(s) in this cell" in text, f"cell count missing; got {text!r}"
    assert "1 issue(s) in region" in text, f"region count missing; got {text!r}"


def test_symbols_in_window_matching_point_and_hostile_shapes() -> None:
    """``symbols_in_window`` joins A2L tags to a window by extent overlap,
    address-then-name sorted, and is hostile-shape-safe (R-TUI-041 R-3).

    Intent: the join is the pure core both the detail-pane naming and the
    per-cell tooltip bind to — a tag overlaps ``[start, end)`` iff
    ``addr < end and addr + size > start`` (``size = byte_size>0 else 1``),
    and any malformed tag (non-dict, None/str/bool address, empty name) is
    skipped, never raised (S-F4).
    """
    from s19_app.tui.screens_directionb import symbols_in_window

    tags = [
        {"name": "B", "address": 0x120, "byte_size": 4},   # inside
        {"name": "A", "address": 0x100, "byte_size": 4},   # inside, earlier addr
        {"name": "POINT", "address": 0x130},               # no byte_size -> point
        {"name": "OUT", "address": 0x200, "byte_size": 4}, # outside [0x100,0x140)
        {"name": "EDGE", "address": 0x13F, "byte_size": 1},# last byte inside
        "not-a-dict",                                      # skipped
        {"name": "NOADDR", "address": None},               # None addr skipped
        {"name": "STRADDR", "address": "0x110"},           # non-int addr skipped
        {"name": "", "address": 0x105},                    # empty name skipped
        {"name": "BOOLADDR", "address": True},             # bool addr skipped
    ]
    # address-then-name sorted, overlap-only
    assert symbols_in_window(tags, 0x100, 0x140) == ["A", "B", "POINT", "EDGE"]
    # a window entirely before the first extent matches nothing
    assert symbols_in_window(tags, 0x00, 0x100) == []


def test_at_r3_detail_region_named_by_a2l_symbols() -> None:
    """R-TUI-041 R-3 (AC-1): the detail-pane region line names the covering
    region by the overlapping A2L symbol(s), address-sorted, capped at 3 with a
    ``+N more`` tail, alongside the bounds.

    RED pre-fix: the region line is bounds-only and never contains a symbol
    name (``symbols_in_window`` / the region-naming append do not exist).
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = MemoryMapPanel()
    panel._ordered_ranges = [(0x8000, 0x9000, True)]
    panel._issues = []
    panel._a2l_tags = [
        {"name": "CAL_KI", "address": 0x8100, "byte_size": 4},
        {"name": "CAL_KP", "address": 0x8010, "byte_size": 4},
        {"name": "CAL_KD", "address": 0x8080, "byte_size": 4},
        {"name": "CAL_X4", "address": 0x8200, "byte_size": 4},  # 4th -> "+1 more"
        {"name": "OTHER", "address": 0x9500, "byte_size": 4},   # outside region
    ]
    text = panel.build_detail_text(0x8000, 0x8100, "valid").plain

    assert "CAL_KP" in text and "CAL_KD" in text and "CAL_KI" in text
    assert "+1 more" in text, f"cap/overflow missing; got {text!r}"
    assert "CAL_X4" not in text, "the 4th symbol must be behind '+N more'"
    assert "OTHER" not in text, "an out-of-region symbol must not appear"
    assert "0x00008000-0x00008FFF" in text, "region bounds must still show"


def test_at_r3_detail_hostile_symbol_name_rendered_literally() -> None:
    """R-TUI-041 R-3 (AC-3, detail): a hostile A2L symbol name renders LITERALLY
    in the region line — no Rich-markup injection, no ``MarkupError`` (the
    batch-27 Phase-2 BLOCKER class; markup-safe via ``safe_text`` / ``Text``).
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = MemoryMapPanel()
    panel._ordered_ranges = [(0x8000, 0x9000, True)]
    panel._issues = []
    for hostile in ("evil[red]", "x[/]", "y[bold", "z[link=file:///etc/passwd]"):
        panel._a2l_tags = [{"name": hostile, "address": 0x8010, "byte_size": 4}]
        text = panel.build_detail_text(0x8000, 0x8100, "valid").plain
        assert hostile in text, f"hostile name not rendered literally; got {text!r}"


def test_at_r3_detail_no_a2l_region_bounds_only() -> None:
    """R-TUI-041 R-3 (AC-4): with no A2L tags the region line is the unchanged
    bounds-only form — no symbol suffix, no regression to the R-TUI-041 detail.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = MemoryMapPanel()
    panel._ordered_ranges = [(0x8000, 0x9000, True)]
    panel._issues = []
    panel._a2l_tags = []
    text = panel.build_detail_text(0x8000, 0x8100, "valid").plain
    region_line = next(
        ln for ln in text.splitlines() if ln.startswith("Region:")
    )
    assert region_line == "Region: 0x00008000-0x00008FFF (4096 bytes, valid)", (
        f"region line should be bounds-only; got {region_line!r}"
    )


# RETIRED batch-45 (R-TUI-060): ``test_at_r3_cell_tooltip_names_symbols_and_
# renders_literally`` tested the per-CELL A2L hover tooltip. The entropy band
# view removes the cell surface (region-list rows are addr/size/band-only, no
# A2L text — security B3), so the tooltip sink no longer exists. The security
# F1 markup-safety guard on the RETAINED ``safe_text`` path stays covered by the
# surviving pure-function test ``test_at_r3_detail_hostile_symbol_name_rendered_
# literally`` (build_detail_text, re-wired to region-row selection in Inc-3).


# RETIRED batch-45 Inc-5: ``test_tc041_4b_arrow_adjacent_index_and_edge_clamp``
# tested ``adjacent_cell_index`` (the MapCell arrow-nav math), removed with the
# grid. Region→hex nav is single-click (AT-074); no keyboard grid traversal.


def test_tc041_5_cell_issue_join_boundary_and_negative() -> None:
    """Cell→issue join: in-window in, ``end`` excluded, ``None`` excluded
    (TC-041.5 / LLR-041.5).

    Intent: the half-open ``[start, end)`` join is the contract the detail
    pane and the region count both bind to — an issue at exactly ``end`` must
    NOT match (it belongs to the next cell), and an ``address is None`` issue
    can never be spatially anchored (locks the R-1 default).
    """
    from s19_app.tui.screens_directionb import issues_in_window
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    def _issue(addr: "object") -> ValidationIssue:
        return ValidationIssue(
            code="C",
            severity=ValidationSeverity.ERROR,
            message="m",
            artifact="s19",
            address=addr,
        )

    at_start = _issue(0)
    inside = _issue(8)
    at_end = _issue(16)  # exclusive end → excluded
    addressless = _issue(None)  # cannot be anchored → excluded

    hits = issues_in_window(
        [at_start, inside, at_end, addressless], 0, 16
    )
    codes_addrs = [i.address for i in hits]
    assert codes_addrs == [0, 8], (
        f"in-window included, end + None excluded; got {codes_addrs}"
    )


def test_tc041_6_region_activation_focus_equals_region_start(
    tmp_path: Path,
) -> None:
    """A region activation posts a focus address equal to the region start
    (TC-041.6, REWORKED batch-45 R-TUI-062 — was cell_start, now region_start).

    Intent (white-box): the ``OpenInHexRequested`` the panel posts on a region
    click carries EXACTLY the run's ``region_start`` — no off-by-one, no
    row-base rounding on the panel side (the app handler owns the focus math /
    the nearest-present-row snap). Complements AT-074's behavioral hex-render.

    batch-67 N4a: navigation moved to the double click, so the activation is
    constructed with ``chain=2``. What is asserted — the address carried by the
    posted message — is unchanged.
    """
    from s19_app.tui.screens_directionb import (
        MemoryMapPanel,
        RegionRow,
    )

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[list, int]":
        app = S19TuiApp(base_dir=tmp_path)
        posted: list[int] = []
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            row = next(
                r for r in app.query(RegionRow) if "high/rnd" in _widget_plain(r)
            )
            orig_post = panel.post_message

            def _cap(msg: "object") -> bool:
                if isinstance(msg, MemoryMapPanel.OpenInHexRequested):
                    posted.append(msg.focus_address)
                return orig_post(msg)

            panel.post_message = _cap  # type: ignore[method-assign]
            panel.on_region_row_activated(
                RegionRow.Activated(row.region_start, row.region_end, chain=2)
            )
            # Drain the posted ``OpenInHexRequested`` INSIDE the app's lifetime.
            # ``posted`` is captured synchronously by ``_cap`` at post time, so
            # the assertion never needed this dispatch — but leaving the message
            # in flight does harm: ``run_test.__aexit__`` dispatches it during
            # teardown, the app handler calls ``action_show_screen("workspace")``,
            # and ``#screen_workspace`` is already gone → ``NoMatches``, surfacing
            # as an unrelated-looking failure in THIS node.
            # Latent since batch-45 and reliably green until batch-77 added
            # per-render deferred work (the auto-selection post-refresh hook, the
            # ruler's resize elision, the segment-width recompute), which
            # lengthens the queue enough that the message no longer drains before
            # the context exits. Measured: 0/4 failing runs at f8747b8 vs 3/4 on
            # batch-77 with this line absent.
            await pilot.pause()
            return posted, row.region_start

    posted, region_start = asyncio.run(_drive())
    assert posted == [region_start], (
        f"region activation must post exactly OpenInHexRequested(region_start); "
        f"posted={posted} region_start={region_start}"
    )


# RETIRED batch-45 (R-TUI-060, PLAN R2 "arrow-nav ATs superseded"): the entropy
# band view removes the ``MapCell`` grid + its keyboard focus-order, so the
# following three cell-surface ATs no longer have a surface to drive and are
# retired (MapCell + arrow-nav helpers stay DEFINED as dead code until Inc-5):
#   - ``test_at036a_non_default_cell_changes_detail`` (arrow-nav + select→detail):
#     the detail-changes-on-selection behavior is covered by the surviving pure
#     ``build_detail_text`` tests (test_tc041_4 / test_at_r3_detail_no_a2l), and
#     region-row→detail selection is Inc-3's single-click nav.
#   - ``test_at036_detail_hint_prompts_navigation_before_selection``: the hint
#     prompted arrow-key nav, which is removed; Inc-3 owns region-row selection
#     discoverability.
#   - ``test_at036_arrow_moves_cell_focus_without_scrolling``: arrow-key grid
#     focus scoping — the grid is gone.


def test_at036b_region_click_reveals_hex_at_region_start(tmp_path: Path) -> None:
    """Black-box: a region click switches to the hex view focused on the region
    (AT-036b, REWORKED batch-45 R-TUI-062 — was cell, now region).

    Intent: a single REAL ``pilot.click`` on the CONSTANT region row (start
    ``0x80000000``) must reveal the Workspace/hex screen AND render the hex row
    containing that start in ``#hex_view`` — the C-10 non-default counterpart to
    AT-074 (which clicks the HIGH region), proving the clicked region's start
    (not a fixed address) drives the focus. Confirms ``update_hex_view`` ran
    through the shipped surface (NOT a mock assertion — TC-041.6's job).
    """
    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[bool, str, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            row = await _double_click_region_row(
                pilot, app, lambda r: "const" in _widget_plain(r)
            )
            ws_visible = "hidden" not in app.query_one("#screen_workspace").classes
            hex_str = str(app.query_one("#hex_view").render())
            return ws_visible, hex_str, row.region_start

    ws_visible, hex_str, start = asyncio.run(_drive())
    assert ws_visible, "a region click must reveal the Workspace/hex screen"
    row_token = f"{start - (start % 16):08X}"
    assert row_token in hex_str.upper(), (
        f"the hex row containing 0x{start:08X} must render; "
        f"expected row base {row_token} in the hex view"
    )


# RETIRED batch-45 (R-TUI-060): the cell-selection→detail black-box variants
# ``test_at036c`` (valid chip + region) and ``test_at036d`` (invalid chip +
# code + addr + counts) drove the removed ``MapCell`` surface. Their detail
# ASSEMBLY behavior is retained and still covered by the SURVIVING pure-function
# tests over ``build_detail_text`` (kept live, C-17): ``test_at_r3_detail_no_a2l_
# region_bounds_only`` (VALID chip + region bounds/size) and ``test_tc041_4_
# build_detail_text_content`` (INVALID chip + issue code + address + cell/region
# counts). ``test_at036g`` (addressless issue excluded) is covered by
# ``test_tc041_5_cell_issue_join_boundary_and_negative`` (the ``address is None``
# exclusion) plus ``test_tc041_4`` (the count lines). AT-036e/f are NOT covered
# by a survivor and so are REWORKED below into pure ``build_detail_text`` tests
# rather than retired.


def test_tc041_4c_gap_cell_detail_no_region(tmp_path: Path) -> None:
    """The detail assembler reports an uncovered gap with no region
    (REWORKED from AT-036e → pure ``build_detail_text``, LLR-041.4).

    Intent: for a cell that lies outside every stored range, the detail must
    show the GAP/uncovered chip and must NOT claim a covering region — the
    region-None branch of ``build_detail_text``, which no surviving test
    exercises. Reworked (not retired) because the entropy band view removes the
    gap-cell surface but the assembler branch stays reachable via Inc-3
    region-row selection.

    # TC-41c
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = MemoryMapPanel()
    panel._ordered_ranges = [(0x8000, 0x9000, True)]  # a gap cell sits outside
    panel._issues = []
    text = panel.build_detail_text(0x100, 0x140, "gap").plain

    assert "GAP" in text.upper() or "UNCOVERED" in text.upper(), (
        f"gap chip missing; got {text!r}"
    )
    assert "gap - no region" in text, f"gap must not claim a region; got {text!r}"


def test_tc041_4d_hostile_issue_symbol_rendered_literally(tmp_path: Path) -> None:
    """A hostile issue ``symbol`` renders literally in the detail
    (REWORKED from AT-036f → pure ``build_detail_text``, LLR-041.11 / B-1).

    Intent: a loaded ``ValidationIssue.symbol`` like ``sensor[red]`` reaches
    the detail pane through ``safe_text`` and must render with its brackets
    literal — never parsed as Rich markup (no injection, no ``MarkupError``).
    Reworked (not retired) so the issue-``symbol`` markup-safety sink stays
    guarded; complements ``test_at_r3_detail_hostile...`` (the A2L-name sink).

    # TC-41d
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    panel = MemoryMapPanel()
    panel._ordered_ranges = [(0x100, 0x200, False)]
    panel._issues = [
        ValidationIssue(
            code="X",
            severity=ValidationSeverity.ERROR,
            message="m",
            artifact="s19",
            symbol="sensor[red]",
            address=0x110,
        )
    ]
    text = panel.build_detail_text(0x100, 0x140, "invalid").plain
    assert "sensor[red]" in text, (
        f"the hostile symbol must render literally (brackets present); "
        f"got {text!r}"
    )


# ---------------------------------------------------------------------------
# batch-27 Increment 3 (US-037) — coverage stats strip + two-regime reflow.
#
# TC-041.8 hand-computes the EXACT case_02 coverage literals; TC-041.9 locks
# the empty-state strip; TC-041.10 asserts the width-narrow reflow class per
# regime; AT-037 is the black-box Pilot proof over `#map_stats`.
# ---------------------------------------------------------------------------

# The public ``case_02`` image's ranges are three disjoint data spans over a
# 320-byte address window (the S0 header is header-only since HLR-153, batch-99
# Inc 2 — it is no longer an image range). Its EXACT coverage arithmetic
# (verified against the built LoadedFile): span 0x80010000..0x80010140 = 320
# bytes; covered = 34 + 16 + 32 = 82 bytes; 2 gaps (94 / 144), largest 144;
# all three ranges valid → 0 invalid; coverage = 82 / 320 * 100 = 25.625%.
_CASE_02_IMAGE_SPAN = 320
_CASE_02_COVERED_BYTES = 82
_CASE_02_GAP_COUNT = 2
_CASE_02_LARGEST_GAP = 144
_CASE_02_VALID_COUNT = 3
_CASE_02_INVALID_COUNT = 0
_CASE_02_COVERAGE_PCT = _CASE_02_COVERED_BYTES / _CASE_02_IMAGE_SPAN * 100


def test_tc041_8_coverage_stats_exact_case_02_literals() -> None:
    """Coverage stats equal the hand-computed case_02 literals (TC-041.8 /
    LLR-041.8).

    Intent: the strip's numbers are pure arithmetic on the parsed ranges, so
    every metric must equal an EXACT hand-computed literal (NOT ``> 0``) — a
    coverage-math regression (double-count, off-by-one gap, wrong span) fails
    a specific number, not just a sign check. Coverage % is strictly < 100.
    """
    from s19_app.core import S19File
    from s19_app.tui.screens_directionb import coverage_stats
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_CASE_02_S19))
    loaded = build_loaded_s19(_CASE_02_S19, s19, a2l_path=None, a2l_data=None)

    stats = coverage_stats(loaded.ranges, loaded.range_validity, [])

    assert stats.image_span == _CASE_02_IMAGE_SPAN, "span literal"
    assert stats.covered_bytes == _CASE_02_COVERED_BYTES, "covered bytes literal"
    assert stats.gap_count == _CASE_02_GAP_COUNT, "gap count literal"
    assert stats.largest_gap == _CASE_02_LARGEST_GAP, "largest gap literal"
    assert stats.valid_count == _CASE_02_VALID_COUNT, "valid count literal"
    assert stats.invalid_count == _CASE_02_INVALID_COUNT, "invalid count literal"
    assert stats.coverage_pct == _CASE_02_COVERAGE_PCT, "coverage %% literal"
    assert stats.coverage_pct < 100, "case_02 is far from fully covered"
    assert stats.total_issues == 0, "no issues handed in → zero"


def test_tc041_8_single_range_full_coverage_no_gaps() -> None:
    """Boundary: a single range → 100%% coverage, 0 gaps, 0 largest-gap
    (TC-041.8 boundary).

    Intent: the QC-3 boundary row — one contiguous range with no holes must
    report exactly 100%%, gap count 0 and largest gap 0, and route validity
    into the valid count.
    """
    from s19_app.tui.screens_directionb import coverage_stats

    stats = coverage_stats([(0x100, 0x200)], [True], [])
    assert stats.coverage_pct == 100.0
    assert stats.gap_count == 0
    assert stats.largest_gap == 0
    assert stats.covered_bytes == 0x100
    assert stats.valid_count == 1 and stats.invalid_count == 0


def test_tc041_9_empty_state_stats_neutral_no_exception(tmp_path: Path) -> None:
    """No file → the stats strip is neutral/blank, no divide-by-zero
    (TC-041.9 / LLR-041.9).

    Intent: with ``ranges`` empty the coverage-% guard must not divide, the
    stats value object is all-zero, and the rendered ``#map_stats_body`` shows
    no coverage numbers — the empty state is preserved.
    """
    from s19_app.tui.screens_directionb import coverage_stats

    # Pure guard: no ranges → all-zero stats, no exception, no ratio.
    stats = coverage_stats([], [], [])
    assert stats.image_span == 0
    assert stats.coverage_pct == 0.0
    assert stats.covered_bytes == 0
    assert stats.gap_count == 0

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("map")
            app.update_memory_map()  # no current_file → empty path
            await pilot.pause()
            return str(app.query_one("#map_stats_body").render())

    strip = asyncio.run(_drive())
    assert "Coverage:" not in strip, (
        f"the no-file stats strip must be neutral/blank; got {strip!r}"
    )


def test_tc041_10_reflow_class_toggles_at_119_vs_120(tmp_path: Path) -> None:
    """The map reflow reuses ``width-narrow`` — panel-keyed at the measured
    stack threshold since batch-93 inc-002 (TC-041.10 / LLR-041.10 as amended
    by HLR-131).

    Intent: the two-regime reflow reuses the EXISTING ``width-narrow`` class
    (no new breakpoint), keyed on the PANEL's measured width at
    ``_MAP_STACK_MIN_WIDTH`` — the workspace-level toggle keeps its
    120-column TERMINAL breakpoint for the other screens, but the map's own
    class carries the panel-keyed law: at panel >= 86 the panes render
    side-by-side, below 86 stacked. Assert the class per regime AND that both
    `#map_grid` and `#map_detail` are present in both regimes with a
    positive-width, non-clipping layout — including the trap limb: terminal
    100 (workspace narrow) hands the panel 88 columns (>= 86), so the map
    must stay SIDE-BY-SIDE while the workspace class says narrow.
    """
    from s19_app.tui.screens_directionb import (
        MemoryMapPanel,
        _MAP_STACK_MIN_WIDTH,
    )

    async def _regime(width: int) -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(width, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            body = app.query_one("#workspace_body")
            grid = app.query_one("#map_grid")
            detail = app.query_one("#map_detail")
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            # The panel's own `width-narrow` toggle rides its Resize message,
            # which lands one frame after the screen shows — settle the class
            # before reading the geometry (bounded, like the selection polls).
            for _ in range(10):
                if panel.has_class("width-narrow") == (
                    panel.size.width < _MAP_STACK_MIN_WIDTH
                ):
                    break
                await pilot.pause()
            for _ in range(2):
                await pilot.pause()
            return {
                "narrow": body.has_class("width-narrow"),
                "panel_narrow": panel.has_class("width-narrow"),
                "grid_w": grid.size.width,
                "detail_w": detail.size.width,
                "grid_x": grid.region.x,
                "detail_x": detail.region.x,
                "detail_y": detail.region.y,
                "grid_y": grid.region.y,
                "panel_w": panel.size.width,
            }

    wide = asyncio.run(_regime(120))
    # Terminal 100: the WORKSPACE is narrow (class set at the 120-terminal
    # breakpoint) but the PANEL measures 88 >= 86 — the map must NOT stack.
    trap_100 = asyncio.run(_regime(100))
    narrow_90 = asyncio.run(_regime(90))
    narrow_80 = asyncio.run(_regime(80))

    # Wide (>= 120): fixed regime, detail BESIDE the grid (same row, to its
    # right) — a horizontal split, both panes positive width (C-13 budget).
    assert wide["narrow"] is False, "at 120 the fixed (wide) regime is active"
    assert wide["grid_w"] > 0 and wide["detail_w"] > 0, (
        f"both map panes must have positive width at 120; got {wide!r}"
    )
    assert wide["detail_x"] > wide["grid_x"], (
        f"wide regime: detail must sit to the RIGHT of the grid; got {wide!r}"
    )
    assert wide["detail_y"] == wide["grid_y"], (
        f"wide regime: detail must be on the SAME row as the grid; got {wide!r}"
    )

    # The trap limb (HLR-131's negative control): workspace narrow, panel wide
    # — the map's regime reads the PANEL's width and stays side-by-side.
    assert trap_100["narrow"] is True, (
        f"the workspace class still toggles at the terminal breakpoint; {trap_100!r}"
    )
    assert trap_100["panel_w"] >= _MAP_STACK_MIN_WIDTH, (
        f"precondition: terminal 100 must hand the panel a wide interior; {trap_100!r}"
    )
    assert trap_100["panel_narrow"] is False, (
        f"the panel's own class must read its measured width; {trap_100!r}"
    )
    assert trap_100["detail_y"] == trap_100["grid_y"], (
        f"panel-wide regime: detail must BESIDE the grid even under a narrow "
        f"workspace; got {trap_100!r}"
    )

    # Narrow panel (< 86: terminals 90 -> panel 78, 80 -> panel 68): the
    # cockpit stacks — detail BELOW the grid, full-width panes.
    for narrow in (narrow_90, narrow_80):
        assert narrow["narrow"] is True, (
            f"below 120 the workspace's proportional regime is active; got {narrow!r}"
        )
        assert narrow["panel_w"] < _MAP_STACK_MIN_WIDTH, (
            f"precondition: the panel must measure below the stack threshold; {narrow!r}"
        )
        assert narrow["panel_narrow"] is True, (
            f"the panel's own class must carry the stacked regime; {narrow!r}"
        )
        assert narrow["grid_w"] > 0 and narrow["detail_w"] > 0, (
            f"both map panes must have positive width when stacked; got {narrow!r}"
        )
        assert narrow["detail_y"] > narrow["grid_y"], (
            f"stacked regime: detail must stack BELOW the grid; got {narrow!r}"
        )


# RETIRED batch-45 (R-TUI-060): ``test_carry_f2_fixed_cell_count_at_120x30``
# pinned the live ``MapCell`` count against grid geometry. The entropy band view
# renders no cell grid (region rows are proportional to merged runs, not to a
# geometry-derived cell count), so the invariant no longer exists. Snapshot
# drift of the two map cells is covered by ``_batch45_map_drift_marks`` in
# ``tests/test_tui_snapshot.py`` (xfail-until canonical-CI regen).


def test_at037_stats_strip_matches_case_02_coverage(tmp_path: Path) -> None:
    """Black-box: the `#map_stats` strip shows the seven case_02 metrics as
    ONE line (AT-037 / US-037).

    **AMENDED batch-93 (HLR-129 / LLR-129.1, amending HLR-113):** the retired
    multi-line label form (``Coverage:`` / ``Bytes covered:`` / …) is gone —
    the strip is now the single line `` Mapped {covered} / {span} span
    ({pct:.4f}%) · {N} ranges ({V} valid) · {G} gaps · {I} issues `` (compact
    form below 84 columns; 120x30 renders the full form). The seven statistics
    and their order are UNCHANGED; only the wording moved. ``Largest gap:``
    retired entirely — it is no longer one of the seven.

    Intent: load case_02, show the map, read `#map_stats`, and assert the
    seven statistics appear IN ORDER on one line — the coverage %% equals
    TC-041.8's hand-computed number, and the total-issue count equals
    ``len(app._validation_issues)`` (the single canonical source).
    """

    async def _drive() -> tuple[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            strip = str(app.query_one("#map_stats_body").render())
            return strip, len(app._validation_issues)

    strip, issue_count = asyncio.run(_drive())

    # The strip is ONE line (batch-93 HLR-129 — the multi-line form retired).
    assert "\n" not in strip, (
        f"the stats strip must render as one line; got {strip!r}"
    )
    # All seven statistics, in the contract's field order, on the one line.
    expected = (
        f"Mapped {human_bytes(_CASE_02_COVERED_BYTES)} / "
        f"{human_bytes(_CASE_02_IMAGE_SPAN)} span "
        f"({_CASE_02_COVERAGE_PCT:.4f}%) · "
        f"{_CASE_02_VALID_COUNT + _CASE_02_INVALID_COUNT} ranges "
        f"({_CASE_02_VALID_COUNT} valid) · "
        f"{_CASE_02_GAP_COUNT} gaps · {issue_count} issues"
    )
    assert expected in strip, (
        f"the seven statistics must render in order; got {strip!r}"
    )
    # Retirement pin: the old multi-line labels are ABSENT (each would let the
    # retired wording pass).
    for label in ("Coverage:", "Bytes covered:", "Largest gap:", "Total issues:"):
        assert label not in strip, (
            f"retired label {label!r} must not render; got {strip!r}"
        )

    # Values match the hand-computed case_02 literals. batch-40 S3 rendered
    # coverage at .2f; batch-77 (HLR-113 / LLR-113.1) widens that to EXACTLY
    # four fractional digits and humanizes the two byte read-outs. The .2f and
    # .6f forms are BOTH asserted absent so the digit count is pinned from both
    # sides — "at least four" would let a .6f implementation pass.
    assert f"{_CASE_02_COVERAGE_PCT:.2f}%" not in strip, (
        f"coverage %% must NOT render the 2-decimal form; got {strip!r}"
    )
    assert f"{_CASE_02_COVERAGE_PCT:.6f}%" not in strip, (
        f"coverage %% must NOT render the 6-decimal form; got {strip!r}"
    )
    # Total issues == the single canonical source len(_validation_issues).
    assert f"{issue_count} issues" in strip, (
        f"total issues must equal len(_validation_issues)={issue_count}; "
        f"got {strip!r}"
    )


# ---------------------------------------------------------------------------
# batch-77 Inc-6 (HLR-113 / LLR-113.1-.2) — the stats strip states mapped-vs-
# span with a DISCRIMINATING percentage.
#
# The defect: at .2f every sparsely-mapped image reads a flat `0.00%` and the
# byte read-outs are raw integers a reader cannot weigh. `case_02` maps 93
# bytes of a 2 GiB span, so it reads `0.00%` — and so would an image mapping a
# thousand times more. Four fractional digits + `human_bytes` on the covered
# total, the image span and the largest gap.
#
# EVERY expected string below is COMPUTED through `human_bytes(...)` (C-42) —
# never hand-typed. The producers here escape and format in ways a hand-typed
# literal silently fails to match, and a literal also re-implements the very
# function under test.
# ---------------------------------------------------------------------------


def _sparse_coverage_loaded(tmp_path: Path) -> "LoadedFile":
    """Build a SPARSELY-mapped ``LoadedFile`` through the real load pipeline.

    Three small ranges scattered across a 128 MiB address span, chosen so every
    one of HLR-113's three renderings is DISCRIMINATING — i.e. so a conforming
    strip and the pre-batch-77 strip differ visibly on each of them:

    ==================  =============  ====================  ==================
    quantity            bytes          pre-batch-77           batch-77
    ==================  =============  ====================  ==================
    coverage            1024/134217728 ``0.00%``              ``0.0008%``
    covered / span      1024, 134217728 ``1024`` (no span)    ``1.0 KiB of 128.0 MiB``
    largest gap         67108408       ``67108408 bytes``     ``64.0 MiB``
    ==================  =============  ====================  ==================

    ``case_02`` cannot serve here: it maps 93 bytes of a 2 GiB span, which is
    ``0.0000%`` at four digits as well as ``0.00%`` at two — the digit widening
    is invisible on it. A fixture on which the change is invisible would make
    AT-B77-05's coverage limb GREEN before and after.
    """
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.load_service import build_loaded_s19

    ranges = [(0, 256), (67108664, 67109176), (134217472, 134217728)]
    mem_map: dict[int, int] = {}
    for start, end in ranges:
        for addr in range(start, end):
            mem_map[addr] = (addr * 7) & 0xFF

    path = tmp_path / "sparse_coverage.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    return build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)


async def _map_stats_strip(app: "S19TuiApp", pilot: "object") -> str:
    """Show the map, render it, and return ``#map_stats_body``'s plain text.

    ``#map_stats_body``, NOT ``#map_stats``: the latter is the CONTAINER, whose
    own render is a ``Blank`` — reading it returns no strip text at all and
    every absence assertion below would pass vacuously against it.

    The batch-93 width-adaptive re-render (LLR-129.2: the first
    ``update_memory_map`` renders before the panel's first Resize, so the 80x24
    compact form only lands after ``on_resize`` re-renders from the stored
    inputs) settles at the panel's SETTLED width — a fixed point across pause
    boundaries (the ``_settled_bar_width`` discipline; two fixed pauses are not
    enough under load, measured). Read only after the fixed point, plus one
    pause for that final re-render to land.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    app.action_show_screen("map")
    app.update_memory_map()
    panel = app.query_one("#memory_map_panel", MemoryMapPanel)
    previous = None
    for _ in range(20):
        await pilot.pause()
        width = panel.size.width
        if previous is not None and width == previous and width > 0:
            break
        previous = width
    await pilot.pause()
    return str(app.query_one("#map_stats_body").render())


def test_b77_stats_strip_dual_readout_and_four_digit_coverage(
    tmp_path: Path,
) -> None:
    """Black-box: the stats strip humanizes both byte read-outs and renders
    coverage to EXACTLY four fractional digits (AT-B77-05 / HLR-113).

    **AMENDED batch-93 (HLR-129 / LLR-129.2, amending HLR-113):** the strip is
    now ONE width-adaptive line rendering the same seven statistics. The full
    form (`` Mapped {covered} / {span} span ({pct:.4f}%) · {N} ranges ({V}
    valid) · {G} gaps · {I} issues ``) renders when the measured strip width
    admits its 84 cells (120x30); below that (80x24, ~68 columns) the COMPACT
    form renders the same seven statistics with shortened labels (``rng`` /
    ``ok`` / ``iss``, no flanking padding, no ``span`` word, no pct parens).
    The ``Largest gap:`` limb retired — it is no longer one of the seven — and
    its absence is pinned here (the retirement pin replaces the old presence
    limb).

    Intent: the strip must let an operator tell a sparsely-mapped image from an
    empty one and weigh the numbers it prints. Three limbs, each with its
    presence clause and its absence clause IN THIS NODE (C-40) — an absence
    claim alone is green on an empty strip, which is exactly the state
    ``#map_stats_body`` is in with no file loaded:

    1. **coverage** — ``0.0008%`` present, ``0.00%`` and the ``.6f`` form
       absent. EXACTLY four, not "at least four": a ``.6f`` implementation
       satisfies "at least" while reddening ``test_at037``.
    2. **dual read-out** — ``Mapped 1.0 KiB / 128.0 MiB`` present (mapped total
       AND image span, both humanized), the bare integer ``1024`` absent.
    3. **largest gap** — RETIRED: ``Largest gap`` must NOT render at all, and
       the raw ``67108408`` count stays absent too.

    Both pilot sizes: the strip spans the full panel width (~90 @120x30 → full
    form, ~68 @80x24 → compact form) and must carry the same seven statistics
    whatever the regime.

    RED pre-change, executed at both sizes:
    ``'Coverage: 0.00%  Bytes covered: 1024\\nValid ranges: 3  Invalid ranges: 0
    \\nGaps: 2  Largest gap: 67108408 bytes\\nTotal issues: 0'``
    """
    from s19_app.tui.screens_directionb import coverage_stats

    loaded = _sparse_coverage_loaded(tmp_path)
    stats = coverage_stats(loaded.ranges, loaded.range_validity, [])

    async def _drive(size: "tuple[int, int]") -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app._apply_empty_state()
            return await _map_stats_strip(app, pilot)

    n_ranges = stats.valid_count + stats.invalid_count
    # The width-adaptive one-line contract (batch-93 HLR-129 / LLR-129.2):
    # the SAME seven statistics, full form at >=84 strip columns, compact
    # form below. EVERY expected string is COMPUTED through `human_bytes(...)`
    # (C-42) — never hand-typed.
    expected_full = (
        f" Mapped {human_bytes(stats.covered_bytes)} / "
        f"{human_bytes(stats.image_span)} span "
        f"({stats.coverage_pct:.4f}%) · "
        f"{n_ranges} ranges ({stats.valid_count} valid) · "
        f"{stats.gap_count} gaps · {stats.total_issues} issues "
    )
    expected_compact = (
        f"Mapped {human_bytes(stats.covered_bytes)} / "
        f"{human_bytes(stats.image_span)} "
        f"{stats.coverage_pct:.4f}% · "
        f"{n_ranges} rng ({stats.valid_count} ok) · "
        f"{stats.gap_count} gaps · {stats.total_issues} iss"
    )

    for size in ((120, 30), (80, 24)):
        strip = asyncio.run(_drive(size))
        tag = f"{size[0]}x{size[1]}"
        expected = expected_compact if size == (80, 24) else expected_full

        # One line, carrying the same seven statistics in the contract's field
        # order — the full form at 120x30, the compact form at 80x24. The
        # composed Text carries the full form's flanking padding; the rendered
        # surface trims trailing whitespace, so the assertion reads the
        # trimmed line.
        assert "\n" not in strip, f"{tag}: the strip must be one line; {strip!r}"
        assert expected.strip() in strip, (
            f"{tag}: the seven statistics must render in the "
            f"{'compact' if size == (80, 24) else 'full'} form; got {strip!r}"
        )

        # Limb 1 — coverage, exactly four fractional digits.
        assert f"{stats.coverage_pct:.2f}%" not in strip, (
            f"{tag}: the 2-digit form collapses this image to a flat 0.00%; "
            f"got {strip!r}"
        )
        assert f"{stats.coverage_pct:.6f}%" not in strip, (
            f"{tag}: EXACTLY four digits — .6f is over-precise; got {strip!r}"
        )

        # Limb 2 — the dual read-out: mapped total AND image span, humanized;
        # the raw covered byte count must not survive.
        assert f"Mapped {human_bytes(stats.covered_bytes)} / " in strip, (
            f"{tag}: the covered total must be humanized and stated against "
            f"the image span; got {strip!r}"
        )
        assert str(stats.covered_bytes) not in strip, (
            f"{tag}: the raw covered byte count must not survive; got {strip!r}"
        )

        # Limb 3 — the largest gap retired: it is NOT one of the seven
        # statistics any more, neither its label nor its raw byte count.
        assert "Largest gap" not in strip, (
            f"{tag}: 'Largest gap' retired with the multi-line strip "
            f"(batch-93 HLR-129) and must not render at all; got {strip!r}"
        )
        assert str(stats.largest_gap) not in strip, (
            f"{tag}: the raw largest-gap byte count must not survive; "
            f"got {strip!r}"
        )

        # LLR-113.1 acceptance: the panel derives NO new arithmetic over
        # `ranges` (LLR-041.7 keeps it presentational). The strip's numbers are
        # `coverage_stats`' fields verbatim, so an INDEPENDENTLY computed
        # `CoverageStats` must reproduce the painted text exactly.
        assert f"{stats.gap_count} gaps" in strip, (
            f"{tag}: gap count must be coverage_stats' own; got {strip!r}"
        )


def test_tc_b77_10_no_file_stats_strip_is_positively_empty(tmp_path: Path) -> None:
    """Boundary: with no file the stats strip is EMPTY — asserted positively
    (TC-B77-10 / HLR-113).

    Intent: re-derive the empty-state guarantee that ``test_tc041_9`` states
    NEGATIVELY (``"Coverage:" not in strip``). That negative form is not
    load-bearing there and its vacuity is UNDECIDABLE: on the no-file path
    ``build_stats_text`` is never called at all, so the absence it observes has
    nothing to do with the strip's format and would survive any reformatting —
    including a broken one. This node asserts the actual guarantee: the strip is
    the empty string, and the map body rendered no band segment either, so the
    empty state is a state the AT-B77-05 fixture is genuinely distinguishable
    from.

    Executed pre-change and post-change: ``strip == ''``, 0 band segments.
    """

    async def _drive() -> "tuple[str, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            strip = await _map_stats_strip(app, pilot)  # no current_file
            return strip, len(app.query_one("#map_grid").query(".map-band-seg"))

    strip, segs = asyncio.run(_drive())
    assert strip == "", f"the no-file stats strip must be empty; got {strip!r}"
    assert segs == 0, (
        f"the no-file map body must render no band segment either — otherwise "
        f"the empty state is not distinguishable from a rendered one; got {segs}"
    )


def test_tc_b77_11_full_coverage_strip_reads_100_and_a_zero_gap() -> None:
    """Boundary: a fully covered image reads 100.0000%% and ``0 gaps``
    (TC-B77-11 / HLR-113).

    **AMENDED batch-93 (HLR-129):** the strip is the one-line
    `` Mapped {covered} / {span} span ({pct:.4f}%) · {N} ranges ({V} valid) ·
    {G} gaps · {I} issues `` — the ``Largest gap:`` limb retired with the
    multi-line form (its absence is pinned: ``Largest gap`` must NOT render).

    Intent: the upper boundary of the coverage percentage and the ZERO boundary
    of the gap count. ``human_bytes`` is asserted through the function, not as
    the literal ``"1.0 MiB"`` — a test that hard-codes the humanizer's output
    re-implements the code under test and stops tracking it.

    The dual read-out degenerates here: covered == span, so both halves print
    the SAME string. That is the correct rendering and it is asserted, because
    a naive implementation that prints only one number when they are equal
    would still satisfy a looser "contains the span" check.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel, coverage_stats

    stats = coverage_stats([(0x100, 0x100100)], [True], [])
    strip = MemoryMapPanel().build_stats_text(stats).plain

    assert stats.coverage_pct == 100.0, "one contiguous range is fully covered"
    assert "\n" not in strip, f"the strip must be one line; got {strip!r}"
    assert (
        f"Mapped {human_bytes(stats.covered_bytes)} / "
        f"{human_bytes(stats.image_span)} span (100.0000%)" in strip
    ), (
        f"full coverage must render at four digits with BOTH halves printing "
        f"even when they are equal; got {strip!r}"
    )
    assert "0 gaps" in strip, f"no gaps → the gap count reads 0; got {strip!r}"
    assert "Largest gap" not in strip, (
        f"'Largest gap' retired with the multi-line strip (batch-93 HLR-129) "
        f"and must not render at all; got {strip!r}"
    )


def test_tc_b77_12_one_byte_image_strip() -> None:
    """Boundary: a one-byte image humanizes to the sub-KiB integer form
    (TC-B77-12 / HLR-113).

    **AMENDED batch-93 (HLR-129):** the strip is the one-line
    `` Mapped {covered} / {span} span ({pct:.4f}) · … `` form; this node pins
    the 1-byte boundary on that line.

    Intent: the smallest non-empty image. ``human_bytes`` switches formats
    below 1024 (integer + ``B``, no false precision), so this is the boundary
    where the dual read-out crosses that branch — and coverage is exactly
    100%% over a span of 1.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel, coverage_stats

    stats = coverage_stats([(0x40, 0x41)], [True], [])
    strip = MemoryMapPanel().build_stats_text(stats).plain

    assert stats.image_span == 1 and stats.covered_bytes == 1
    assert "\n" not in strip, f"the strip must be one line; got {strip!r}"
    assert (
        f"Mapped {human_bytes(1)} / {human_bytes(1)} span (100.0000%)" in strip
    ), f"a 1-byte image takes the sub-KiB integer form; got {strip!r}"


def test_tc_b77_13_zero_span_strip_divides_by_nothing(tmp_path: Path) -> None:
    """Boundary/error: an image whose span is 0 renders a strip and raises
    nothing (TC-B77-13 / HLR-113 + LLR-041.9).

    Intent: ``image_span == 0`` is the divide-by-zero edge, and it reaches the
    strip on a LIVE path — ``render_ranges`` guards ``span <= 0`` by taking the
    no-entropy branch, which still calls ``_render_stats(..., empty=False)``
    from the real ranges (never "No file loaded"). So the humanizer and the
    percentage must both survive a zero span through the SHIPPED panel, not
    only in a unit call.

    Both byte read-outs degenerate to the humanizer's zero form and coverage to
    ``0.0000%`` — the guarded value, not a computed one. **AMENDED batch-93
    (HLR-129):** the strip is the one-line `` Mapped {covered} / {span} span
    ({pct:.4f}%) · {N} ranges ({V} valid) · {G} gaps · {I} issues `` form; the
    guarded read-outs must render on that one line without raising.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("map")
            await pilot.pause()
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            # A zero-length range: span_end == span_start, so span == 0.
            panel.render_ranges([(0x1000, 0x1000)], [True], entropy_windows=())
            await pilot.pause()
            return str(app.query_one("#map_stats_body").render())

    strip = asyncio.run(_drive())

    assert "\n" not in strip, (
        f"a zero span must still render the strip as one line; got {strip!r}"
    )
    assert (
        f"Mapped {human_bytes(0)} / {human_bytes(0)} span (0.0000%)" in strip
    ), (
        f"a zero span takes the guarded 0.0 coverage, at four digits; "
        f"got {strip!r}"
    )


# ---------------------------------------------------------------------------
# batch-45 Inc-2 (R-TUI-060, US-045a / LLR-045A.2..045A.6) — the Memory Map's
# validation cell-grid RENDER is REPLACED by an ENTROPY band view: a
# proportional band bar + a per-region list (address · size · band) + a band
# legend, driven by loader-computed ``LoadedFile.entropy_windows``. AT-069/070/
# 071 are the black-box proofs over the shipped ``#screen_map`` surface.
# ---------------------------------------------------------------------------


def _two_band_loaded(tmp_path: Path) -> "LoadedFile":
    """Build a two-band ``LoadedFile`` through the real load pipeline.

    Two NON-ADJACENT 256-byte blocks (an address gap keeps them separate
    derived ranges): a ``0xFF``-fill block (Shannon ``H == 0.0`` →
    ``constant/padding``) and a seeded-shuffle permutation of ``0..255`` (each
    byte value once → ``H == 8.0`` → ``high/random``). Emitted to S19, parsed,
    and built via ``build_loaded_s19`` so entropy is LOADER-computed exactly as
    the app sees it. Asserts IN-TEST (via ``compute_entropy``) that BOTH bands
    are present before any render assertion depends on them.
    """
    import random

    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.entropy_service import compute_entropy
    from s19_app.tui.services.load_service import build_loaded_s19

    const_base = 0x80000000
    high_base = 0x80010000  # 0x10000 gap → a distinct second range (no merge)
    mem_map: dict[int, int] = {const_base + i: 0xFF for i in range(256)}
    values = list(range(256))
    random.Random(20260714).shuffle(values)
    for i, value in enumerate(values):
        mem_map[high_base + i] = value
    ranges = [(const_base, const_base + 256), (high_base, high_base + 256)]

    bands = {w.band for w in compute_entropy(mem_map)}
    assert {"constant/padding", "high/random"} <= bands, (
        f"fixture must expose both a constant and a high band; got {bands}"
    )

    path = tmp_path / "two_band.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    return build_loaded_s19(
        path, S19File(str(path)), a2l_path=None, a2l_data=None
    )


def _widget_plain(widget: "object") -> str:
    """Return the plain text of a ``Static``-like widget's rendered content."""
    return str(widget.render())


def _region_rows(app: "S19TuiApp") -> "list":
    """Return the mounted band-view region-list rows on the map screen."""
    return list(app.query(".map-region-row"))


async def _click_region_row(pilot: "object", app: "S19TuiApp", match) -> "object":
    """Scroll the first ``RegionRow`` matching ``match`` into view and REAL-click it.

    A single genuine ``pilot.click`` on the widget instance (C-16 real pointer,
    precedent: ``test_tui_patch_editor_v2.py`` scroll-then-``pilot.click`` and
    ``test_tui_variants.py::test_at067a`` — NOT the retired cell path). Returns
    the clicked row so the caller can read its ``region_start``.

    **batch-67 N4a:** a single click now INSPECTS ONLY. Callers that assert hex
    navigation must use :func:`_double_click_region_row`.

    **batch-93 HLR-126:** the region list scrolls inside the cockpit's own
    ``.map-region-scroll`` container — ``#map_content`` is a plain host now and
    the row's own ``scroll_visible`` no longer brings it under the pointer.
    Scroll the OWNING viewport (``scroll_to_widget(..., top=True)``), the same
    disambiguation ``tests/test_map_click_chain.py`` applies.

    **batch-93 inc-002:** the target binds from the panel's LIVE rows
    (``_live_region_rows``), never ``app.query(RegionRow).first`` — a drive
    that renders twice (e.g. an install path + an explicit update) leaves the
    superseded render's rows registered during the prune window, and the
    first panel-wide match can be a widget whose removal is already queued:
    scrolling/clicking it races the gesture onto whatever the hit map still
    shows (measured: ``test_b01`` navigating to range A instead of B ~1 in 3
    runs under pytest). The hit-test poll below then guards the compositor
    lag on the CORRECT row.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = app.query_one("#memory_map_panel", MemoryMapPanel)
    target = next(r for r in panel._live_region_rows() if match(r))
    await _scroll_row_hit_testable(pilot, app, target)
    await pilot.click(target)
    await pilot.pause()
    await pilot.pause()
    return target


async def _scroll_row_hit_testable(pilot: "object", app: "S19TuiApp", target) -> None:
    """Scroll the owning viewport until the pointer hit-test AGREES the row is
    where its reported region says — then stop.

    Why a poll instead of the batch-77 single pause: the batch-93 cockpit's
    scroll container is NESTED (``ScrollableContainer`` inside the pane inside
    ``#map_body``), and applying a scroll to the compositor's hit map takes one
    compositor pass more than the reported ``region`` — measured, one pause
    after ``scroll_to_widget`` races the click and the pointer lands on
    whatever row the hit map still shows (~1 run in 2, at any session order).
    Asserting the hit-test right before the gesture is the batch-77 lesson
    (``scroll_visible`` misjudges) made deterministic: poll up to 8 pause
    boundaries, then give up loudly — a click at a stale coordinate would test
    the wrong row while reporting the right one.
    """
    from s19_app.tui.screens_directionb import RegionRow

    scroll = app.query_one(".map-region-scroll")
    scroll.scroll_to_widget(target, animate=False, top=True)
    for _ in range(8):
        await pilot.pause()
        cx, cy = target.region.center
        widget, _ = app.get_widget_at(int(cx), int(cy))
        if (
            isinstance(widget, RegionRow)
            and widget.region_start == target.region_start
        ):
            return
    raise AssertionError(
        f"region row 0x{target.region_start:08X} never became hit-testable "
        f"after scrolling its viewport"
    )


async def _double_click_region_row(
    pilot: "object", app: "S19TuiApp", match
) -> "object":
    """Scroll the first matching ``RegionRow`` into view and REAL-double-click it.

    batch-67 N4a: navigation to the hex view is now the double-click gesture, so
    every test that asserts a region→hex jump drives ``pilot.double_click`` (a
    genuine chain-2 pointer event produced by Textual, not a hand-built
    ``Activated`` message). Returns the clicked row.

    batch-93 HLR-126: the region list scrolls inside the cockpit's own
    ``.map-region-scroll`` container — batch-77's ``#map_content`` 13-row
    viewport is gone (``#map_content`` is a plain host now). Scrolling the
    OWNING viewport to the widget (``top=True``) puts the row where the pointer
    hit-test agrees it is — asserted by :func:`_scroll_row_hit_testable`, which
    also absorbs the nested container's extra compositor pass. The target
    binds from the panel's LIVE rows (``_live_region_rows``), never
    ``app.query(RegionRow).first`` — a drive that renders twice leaves the
    superseded render's rows registered during the prune window, and the
    first panel-wide match can be a widget whose removal is already queued:
    scrolling/clicking it races the gesture onto whatever the hit map still
    shows (measured: ``test_b01`` navigating to range A instead of B ~1 in 3
    runs under pytest; batch-93 inc-002, same re-aim as
    :func:`_click_region_row`).
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel

    panel = app.query_one("#memory_map_panel", MemoryMapPanel)
    target = next(r for r in panel._live_region_rows() if match(r))
    await _scroll_row_hit_testable(pilot, app, target)
    await pilot.double_click(target)
    await pilot.pause()
    await pilot.pause()
    return target


def _expected_band_runs(loaded: "LoadedFile") -> "list":
    """Merge address-contiguous same-band windows into ``(band, bytes, start)``.

    The test's own oracle — computed inline from ``compute_entropy``, using an
    INDEPENDENT contiguity formulation from the production ``_merge_band_runs``:
    it tracks each open run's expected next address explicitly and breaks the
    run when the band changes OR the next window is not adjacent to it (review
    F1). Returns ``(band, summed_bytes, start)`` triples.
    """
    from s19_app.tui.services.entropy_service import compute_entropy

    runs: "list" = []
    open_band: "object" = None
    open_next_addr: "object" = None
    for window in compute_entropy(loaded.mem_map):
        adjacent = window.start == open_next_addr
        if runs and window.band == open_band and adjacent:
            band, total, start = runs[-1]
            runs[-1] = (band, total + window.sample_count, start)
        else:
            runs.append((window.band, window.sample_count, window.start))
            open_band = window.band
        open_next_addr = window.end
    return runs


def test_at069_high_region_renders_high_band(tmp_path: Path) -> None:
    """Black-box: the region row over the high-entropy block carries the
    high band's glyph, class and label (AT-069 / LLR-045A.2/.3/.4).

    RED pre-impl: the map renders a uniform ``sev-*`` cell grid — there is no
    ``.map-region-row`` widget, so no ``band-high``/``▓``/``high/random`` row
    exists.
    """
    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[bool, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            for row in _region_rows(app):
                text = _widget_plain(row)
                if "high/rnd" in text:
                    return "band-high" in row.classes, text
            return False, ""

    has_class, text = asyncio.run(_drive())
    assert has_class, "the high region row must carry the band-high class"
    assert "▓" in text, f"the high region row must carry the ▓ glyph; got {text!r}"
    # batch-93 LLR-127.2: the row's band column is DISPLAY-ONLY short label
    # ``high/rand`` — the full ``high/random`` domain string no longer appears
    # on rows (its census lives in entropy_service, untouched).
    assert "high/rnd" in text, f"high band short label missing; got {text!r}"


def test_at070_constant_vs_high_bands_differ(tmp_path: Path) -> None:
    """Black-box: the constant and high region rows differ in BOTH glyph and
    band class (AT-070 / LLR-045A.3, C-10 two-branch — reads both rows).

    RED pre-impl: no ``.map-region-row`` widgets exist, so neither branch is
    readable.
    """
    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[str, tuple, str, tuple]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            const_text = const_classes = high_text = high_classes = None
            for row in _region_rows(app):
                text = _widget_plain(row)
                if "const" in text:
                    const_text, const_classes = text, tuple(row.classes)
                elif "high/rnd" in text:
                    high_text, high_classes = text, tuple(row.classes)
            return const_text, const_classes, high_text, high_classes

    const_text, const_classes, high_text, high_classes = asyncio.run(_drive())
    assert const_text is not None, "a constant-band region row must render"
    assert high_text is not None, "a high-band region row must render"
    # Glyph differs: ▓ marks high only; · marks the constant row's glyph.
    assert "▓" in high_text and "▓" not in const_text, (
        f"the high/constant glyphs must differ; const={const_text!r} "
        f"high={high_text!r}"
    )
    # Class differs: band-high vs band-constant.
    assert "band-high" in high_classes and "band-constant" in const_classes, (
        f"the band classes must differ; const={const_classes} high={high_classes}"
    )
    assert set(high_classes) != set(const_classes), "band classes must differ"


def test_at071_region_list_rows_addr_size_band(tmp_path: Path) -> None:
    """Black-box: one region row per merged run, each showing its address,
    size and band (AT-071 / LLR-045A.4).

    RED pre-impl: the grid mounts ``.map-cell`` widgets, not ``.map-region-row``
    rows, so the row count is 0 (not the merged-run count).
    """
    loaded = _two_band_loaded(tmp_path)
    runs = _expected_band_runs(loaded)

    async def _drive() -> "list":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            return [_widget_plain(row) for row in _region_rows(app)]

    texts = asyncio.run(_drive())
    assert len(texts) == len(runs), (
        f"one region row per merged run expected {len(runs)}; got {len(texts)}"
    )
    # A specific run's row must carry its address, size (bytes) and band.
    from s19_app.tui.screens_directionb import _BAND_SHORT_LABELS

    band, run_bytes, start = next(r for r in runs if r[0] == "high/random")
    row_text = next(t for t in texts if "high/rnd" in t)
    assert f"0x{start:08X}" in row_text, f"row start address missing; got {row_text!r}"
    assert f"{run_bytes} B" in row_text, f"row size missing; got {row_text!r}"
    # batch-93 LLR-127.2: the row's band column carries the DISPLAY-ONLY short
    # label; the full domain string's census lives in entropy_service.
    assert _BAND_SHORT_LABELS.get(band, band) in row_text, (
        f"row band short label missing; got {row_text!r}"
    )


def test_at071b_disjoint_same_band_regions_stay_separate(tmp_path: Path) -> None:
    """Two physically separate SAME-band blocks render as TWO region rows, not
    one merged span (AT-071b / LLR-045A.4, review F1).

    ``compute_entropy`` walks per-contiguous-range, so two 0xFF-fill padding
    blocks across an address gap sit back-to-back in the window list with the
    SAME band. A band-only merge would collapse them into one row showing a
    single contiguous span + summed size that crosses the gap. The merge must
    also break on an address discontinuity, so each block keeps its own row.
    """
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.entropy_service import compute_entropy
    from s19_app.tui.services.load_service import build_loaded_s19

    block_a = 0x80000000
    block_b = 0x80020000  # gap → a distinct second range, same 0xFF band
    mem_map = {block_a + i: 0xFF for i in range(256)}
    mem_map.update({block_b + i: 0xFF for i in range(256)})
    ranges = [(block_a, block_a + 256), (block_b, block_b + 256)]
    # Precondition: both blocks are the SAME band (so only contiguity separates).
    bands = [w.band for w in compute_entropy(mem_map)]
    assert bands == ["constant/padding", "constant/padding"], bands

    path = tmp_path / "two_pad.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    loaded = build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)

    async def _drive() -> "list":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            return [_widget_plain(row) for row in _region_rows(app)]

    texts = asyncio.run(_drive())
    assert len(texts) == 2, (
        f"two disjoint same-band blocks must render as 2 region rows; got {texts}"
    )
    # Each row is its own block: 256 B (never the merged 512 B), at its own start.
    assert any(f"0x{block_a:08X}" in t and "256 B" in t for t in texts), texts
    assert any(f"0x{block_b:08X}" in t and "256 B" in t for t in texts), texts
    assert not any("512 B" in t for t in texts), (
        f"the two blocks must NOT merge into a 512 B span; got {texts}"
    )


def test_r_tui_065_1_region_row_size_is_human_readable(tmp_path: Path) -> None:
    """A region row prints its size human-readable: 6144 bytes show as
    ``6.0 KiB``, never as the raw count.

    Traces: R-TUI-065.1, R-TUI-073.1.

    Intent (I9-TC-02): ``test_at071b_...`` reads ``256 B``, which a raw byte
    count also prints, so no test failed when the rule broke. One 0xFF block of
    6 KiB makes the two renderings differ.
    """
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.load_service import build_loaded_s19

    block = 0x80000000
    size = 6144
    mem_map = {block + i: 0xFF for i in range(size)}
    path = tmp_path / "one_6k.s19"
    path.write_text(
        emit_s19_from_mem_map(mem_map, [(block, block + size)]), encoding="ascii"
    )
    loaded = build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)

    async def _drive() -> "list":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            return [_widget_plain(row) for row in _region_rows(app)]

    texts = asyncio.run(_drive())
    assert len(texts) == 1, f"one block must render as one region row; got {texts}"
    assert "6.0 KiB" in texts[0], f"size not human-readable; got {texts[0]!r}"
    assert "6144" not in texts[0], f"raw byte count shown; got {texts[0]!r}"


def test_map_band_view_survives_rerender(tmp_path: Path) -> None:
    """A second ``update_memory_map`` re-renders the band view without a
    DuplicateIds crash or doubled region rows (regression: the re-mounted band
    containers must use CLASSES, not unique IDs — ``grid.remove_children`` is
    deferred, so an id collides at re-render, R-TUI-073.1).
    """
    loaded = _two_band_loaded(tmp_path)
    runs = _expected_band_runs(loaded)

    async def _drive() -> int:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            app.update_memory_map()  # re-render: must not raise / must not double
            await pilot.pause()
            return len(_region_rows(app))

    assert asyncio.run(_drive()) == len(runs), (
        "a re-render must leave exactly one region row per run (no doubling, "
        "no DuplicateIds)"
    )


# ---------------------------------------------------------------------------
# batch-45 Inc-3 (R-TUI-062, LLR-045C) — single-click region→hex nav + the
# detail-pane re-wire (keeps R-TUI-041 R-3 A2L naming + its C-17 guard on a
# LIVE path) + re-cover of the retired test_ac1 B-01 nearest-present-row snap.
# ---------------------------------------------------------------------------


def _install_two_far_ranges(app: "S19TuiApp", tmp_path: Path) -> "object":
    """Load a two-range image whose ranges sit ~1 MiB apart (B-01 fixture).

    Range B's rows live far past range A's first page, so a hex window that
    fails to reposition provably does NOT render them. Built through the real
    emit → S19File → build_loaded_s19 pipeline.
    """
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.load_service import build_loaded_s19

    ranges = [(0x1000, 0x1000 + 3200), (0x100000, 0x100000 + 3200)]
    mem_map = {
        addr: (addr & 0xFF) for start, end in ranges for addr in range(start, end)
    }
    path = tmp_path / "two_far.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    loaded = build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    return loaded


def test_at074_single_click_repositions_hex(tmp_path: Path) -> None:
    """Black-box: ONE real click on a region row repositions the hex view
    (AT-074 / R-TUI-062, LLR-045C.1, C-16 real pointer).

    A single ``pilot.click`` on the HIGH region row (start ``0x80010000``) must
    reveal the Workspace/hex screen AND render that region's 16-aligned row
    token in ``#hex_view`` — with EXACTLY ONE click (no reveal-button, no
    two-step). RED pre-Inc-3: Inc-2 mounted region rows but wired NO click nav,
    so the click posts nothing and the hex view never repositions.
    """
    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[bool, str, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            row = await _double_click_region_row(
                pilot, app, lambda r: "high/rnd" in _widget_plain(r)
            )
            ws_visible = "hidden" not in app.query_one("#screen_workspace").classes
            hex_str = str(app.query_one("#hex_view").render())
            return ws_visible, hex_str, row.region_start

    ws_visible, hex_str, start = asyncio.run(_drive())
    assert ws_visible, "a single region click must reveal the Workspace/hex screen"
    row_token = f"{start - (start % 16):08X}"
    assert row_token in hex_str.upper(), (
        f"the hex row for the clicked region 0x{start:08X} must render; "
        f"expected row base {row_token}"
    )


def test_tc062_1_region_activation_posts_single_open_in_hex(tmp_path: Path) -> None:
    """A double-click region activation posts EXACTLY ONE OpenInHexRequested;
    no activation posts none (TC-062.1 / R-TUI-062, white-box message contract).

    batch-67 N4a: the navigating gesture is now ``chain=2``. The "exactly one,
    not zero and not two" contract this test owns is unchanged — only the
    gesture that triggers it moved. Single-click's new no-navigation behaviour
    is owned by ``tests/test_map_click_chain.py``.
    """
    from s19_app.tui.screens_directionb import MemoryMapPanel, RegionRow

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        posted: list[int] = []
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            orig_post = panel.post_message

            def _cap(msg: "object") -> bool:
                if isinstance(msg, MemoryMapPanel.OpenInHexRequested):
                    posted.append(msg.focus_address)
                return orig_post(msg)

            panel.post_message = _cap  # type: ignore[method-assign]
            # No activation yet → no message.
            none_yet = len(posted)
            row = next(iter(app.query(RegionRow)))
            panel.on_region_row_activated(
                RegionRow.Activated(row.region_start, row.region_end, chain=2)
            )
            # Drain inside the app's lifetime — same reason as TC-041.6 above:
            # an undrained ``OpenInHexRequested`` is dispatched at teardown, when
            # ``#screen_workspace`` no longer exists.
            await pilot.pause()
            return none_yet, len(posted)

    none_yet, after_one = asyncio.run(_drive())
    assert none_yet == 0, "no region activation must post no OpenInHexRequested"
    assert after_one == 1, (
        f"one activation must post exactly one OpenInHexRequested; got {after_one}"
    )


def test_b01_region_click_snaps_hex_to_far_range(tmp_path: Path) -> None:
    """Re-cover of the retired test_ac1 (B-01): navigating to a FAR region lands
    the hex window on the nearest present row (R-TUI-062 + batch-31 AC-1).

    Two facets: (1) a REAL region click over the far range B repositions the
    hex window to range B's first row (0x00100000) — the map→far-region nav
    test_ac1 covered; (2) the underlying nearest-present-row snap for an
    ABSENT-in-gap focus address (test_ac1's precondition — a region click uses a
    PRESENT start, so the absent-address branch is driven directly through
    ``update_hex_view``) still lands on the nearest present row.
    """

    async def _drive() -> "tuple[str, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_two_far_ranges(app, tmp_path)
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            # batch-93 inc-002: settle the deferred auto-selection — and the
            # focus scroll it schedules — BEFORE the gesture. The scroll rides
            # a ``call_later`` that can otherwise land between the hit-test
            # poll and the click, scrolling the target row back off the
            # pointer (measured: ~1 in 3 runs navigated to range A instead).
            panel = app.query_one("#memory_map_panel", MemoryMapPanel)
            for _ in range(10):
                await pilot.pause()
                if panel._selected_cell_start is not None:
                    break
            for _ in range(2):
                await pilot.pause()
            # (1) Real double-click on the far range-B region (start 0x00100000)
            # — batch-67 N4a made navigation the double-click gesture.
            await _double_click_region_row(
                pilot, app, lambda r: r.region_start == 0x100000
            )
            for _ in range(3):
                await pilot.pause()
            click_hex = str(app.query_one("#hex_view").render())
            # (2) Absent-in-gap focus address snaps to the nearest present row.
            app.update_hex_view(focus_address=0x0FFFF0)  # in the gap, not present
            await pilot.pause()
            snap_hex = str(app.query_one("#hex_view").render())
            return click_hex, snap_hex

    click_hex, snap_hex = asyncio.run(_drive())
    assert "00100000" in click_hex.upper(), (
        "a click on range B's region must render range B's first row "
        "(0x00100000)"
    )
    assert "00100000" in snap_hex.upper(), (
        "an absent-in-gap focus must snap to the nearest present row "
        "(range B's first row 0x00100000)"
    )


def test_at_r3_region_click_detail_names_a2l_symbol_literally(
    tmp_path: Path,
) -> None:
    """The region-triggered detail pane keeps R-TUI-041 R-3 A2L naming alive and
    renders a hostile symbol literally (LLR-045C detail re-wire, C-17 F1).

    A single region click populates ``#map_detail`` via ``build_detail_text`` for
    the clicked run's window; the covering region is named by the overlapping
    A2L symbol(s) through the retained ``safe_text``/``symbol_list_text`` path.
    A hostile symbol name (``evil[red]``) must render LITERALLY — proving the
    C-17 markup-safety guard now runs on a LIVE (region-triggered), not merely a
    pure-function, path. Region-LIST rows themselves stay addr/size/band-only.
    """
    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[str, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            # Seed an A2L symbol overlapping the CONSTANT region's covering range.
            app._a2l_enriched_tags = [
                {"name": "evil[red]", "address": 0x80000010, "byte_size": 4},
            ]
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            row = await _click_region_row(
                pilot, app, lambda r: r.region_start == 0x80000000
            )
            detail = str(app.query_one("#map_detail_body").render())
            row_text = _widget_plain(row)
            return detail, row_text

    detail, row_text = asyncio.run(_drive())
    assert "evil[red]" in detail, (
        f"the region-triggered detail must name the A2L symbol literally; "
        f"got {detail!r}"
    )
    assert "0x80000000" in detail, (
        f"the detail must show the clicked region's bounds; got {detail!r}"
    )
    # B3: the region-LIST row itself must NOT carry the A2L symbol name.
    assert "evil[red]" not in row_text, (
        f"region rows are addr/size/band-only (B3); got {row_text!r}"
    )


# ---------------------------------------------------------------------------
# batch-45 Inc-4 (R-TUI-061, LLR-045B) — docked "At a glance" panel: a per-band
# histogram (region counts + %) + a band-coloured profile sparkline, docked
# beside the band bar at >=120 cols and stacked below it at the 80x24 floor.
# ---------------------------------------------------------------------------


def _constant_only_loaded(tmp_path: Path) -> "LoadedFile":
    """A single 0xFF-fill block (one constant/padding window) → uniform profile."""
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.entropy_service import compute_entropy
    from s19_app.tui.services.load_service import build_loaded_s19

    base = 0x80000000
    mem_map = {base + i: 0xFF for i in range(256)}
    ranges = [(base, base + 256)]
    bands = {w.band for w in compute_entropy(mem_map)}
    assert bands == {"constant/padding"}, bands
    path = tmp_path / "const.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    return build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)


def _glance_chips(app: "S19TuiApp") -> "list":
    """Return the one-line glance chips on the map screen (batch-93 HLR-129).

    The retired ``.at-a-glance`` / ``.map-glance-row`` histogram surface is
    gone; its successor is the ``.map-glance-chips`` line of
    ``.map-glance-chip`` widgets, one per occupied band.
    """
    return list(app.query(".map-glance-chip"))


def test_tc061_1_band_histogram_counts() -> None:
    """band_histogram tallies REGION counts per occupied band + percentages
    (TC-061.1 / LLR-045B.1, pure).
    """
    from s19_app.tui.screens_directionb import band_histogram

    runs = [
        ("constant/padding", 256, 0x0),
        ("high/random", 256, 0x1000),
        ("high/random", 256, 0x2000),
    ]
    rows = band_histogram(runs)
    # Occupied bands only, in canonical band order.
    assert [(b, c) for b, c, _p in rows] == [
        ("constant/padding", 1),
        ("high/random", 2),
    ]
    pcts = [p for _b, _c, p in rows]
    assert abs(sum(pcts) - 100.0) < 1e-9, f"percentages must sum to 100; {pcts}"
    assert band_histogram([]) == [], "empty runs → empty histogram"


def test_tc061_2_sparkline_ramp_mapping() -> None:
    """entropy_ramp_glyph maps 0→space, 8→full block, mid→ramp; sparkline_glyphs
    sub-samples with step max(1, N//width) (TC-061.2 / LLR-045B.2, pure).
    """
    from s19_app.tui.screens_directionb import (
        _ENTROPY_BAR_RAMP,
        entropy_ramp_glyph,
        sparkline_glyphs,
    )
    from s19_app.tui.services.entropy_service import EntropyWindow

    assert entropy_ramp_glyph(0.0) == _ENTROPY_BAR_RAMP[0] == " "
    assert entropy_ramp_glyph(8.0) == _ENTROPY_BAR_RAMP[8] == "█"
    assert entropy_ramp_glyph(4.0) == _ENTROPY_BAR_RAMP[4]
    # Clamp out-of-range without raising.
    assert entropy_ramp_glyph(99.0) == _ENTROPY_BAR_RAMP[8]

    def _w(e: float) -> EntropyWindow:
        return EntropyWindow(0, 256, 256, e, "x", False)

    # width >= N → step 1 → one glyph per window.
    assert sparkline_glyphs([_w(0.0), _w(8.0)], 24) == " █"
    # width < N → step N//width samples down.
    windows = [_w(0.0) for _ in range(48)]
    assert len(sparkline_glyphs(windows, 24)) == 24  # step 48//24 = 2 → 24 samples
    assert sparkline_glyphs([], 24) == ""


def test_at072_histogram_per_band_counts(tmp_path: Path) -> None:
    """Black-box: the one-line glance chips list each occupied band with a
    count equal to its region tally, shares ~summing to 100 (AT-072 /
    LLR-045B.1).

    **AMENDED batch-93 (HLR-129, amending R-TUI-061):** the At-a-glance
    histogram rows folded into the ONE line of ``.map-glance-chip`` widgets.
    The COUNT ORACLE IS UNCHANGED — a chip per occupied band whose count
    equals ``band_histogram``'s merged-run tally. What moved is the surface
    (rows → chips) and the share's READING: the chip share is the band's
    MAPPED-BYTE share of the total mapped bytes — it replaced the old
    count-share when the histogram rows retired. Read the chips' shares as
    the mapped-byte share.

    RED pre-impl: no ``.map-glance-chips`` / ``.map-glance-chip`` surface
    exists.
    """
    import re

    from s19_app.tui.screens_directionb import band_histogram

    loaded = _two_band_loaded(tmp_path)
    expected = {b: c for b, c, _p in band_histogram(_expected_band_runs(loaded))}

    async def _drive() -> "dict":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            out: dict = {}
            for chip in _glance_chips(app):
                text = _widget_plain(chip)
                classes = tuple(chip.classes)
                out[classes] = text
            return out

    chips = asyncio.run(_drive())
    # Both bands present as chips (by band class), non-vacuous counts.
    const_chip = next(t for c, t in chips.items() if "band-constant" in c)
    high_chip = next(t for c, t in chips.items() if "band-high" in c)
    const_count = expected["constant/padding"]
    high_count = expected["high/random"]
    assert const_count >= 1 and high_count >= 1, expected

    shares: "list[int]" = []
    for chip_text, tally in ((const_chip, const_count), (high_chip, high_count)):
        # Each chip's text is ``{glyph} {count} {share}%``.
        m = re.fullmatch(r"(.+) (\d+) (\d+)%", chip_text)
        assert m is not None, (
            f"a chip must read '{{glyph}} {{count}} {{share}}%'; got {chip_text!r}"
        )
        count = int(m.group(2))
        assert count == tally, (
            f"chip count must equal the band_histogram tally {tally}; "
            f"got {chip_text!r}"
        )
        shares.append(int(m.group(3)))
    # The shares are the mapped-byte share, ~summing to 100 across the chips.
    assert abs(sum(shares) - 100) <= 1, (
        f"chip shares must ~sum to 100; got {shares}"
    )


def test_at073_sparkline_tracks_profile(tmp_path: Path) -> None:
    """Black-box retirement PIN + pure unit: the profile sparkline no longer
    renders on the map screen, and the ``sparkline_glyphs`` helper keeps the
    entropy-profile sampling under test (AT-073 / LLR-045B.2).

    **AMENDED batch-93 (HLR-129):** the sparkline surface retired WITH the
    At-a-glance dock — operator ruling, charter S-5 (LLR-045B.2's surface is
    gone). The HELPER STAYS a tested unit: ``sparkline_glyphs`` remains
    DEFINED, so this node pins the retirement on the DOM side (no
    ``.map-sparkline`` / ``.map-sparkline-seg`` renders on either the mixed
    or the constant-only fixture) and re-asserts the profile oracle against
    the helper directly — a mixed image profiles to >=2 distinct ramp glyphs,
    a constant-only image to exactly 1. Presence co-assertion: the
    replacement ``.map-glance-chip`` line DOES render on both fixtures, so
    the absence pin is not green on an app that rendered nothing at all.

    RED pre-impl: no ``.map-glance-chip`` surface exists.
    """
    from s19_app.tui.screens_directionb import _SPARKLINE_WIDTH, sparkline_glyphs

    mixed = _two_band_loaded(tmp_path)
    flat = _constant_only_loaded(tmp_path)

    async def _surfaces(loaded) -> "tuple[int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            return (
                len(_glance_chips(app)),
                len(app.query(".map-sparkline"))
                + len(app.query(".map-sparkline-seg")),
            )

    async def _both() -> "tuple[tuple[int, int], tuple[int, int]]":
        return await _surfaces(mixed), await _surfaces(flat)

    (mixed_chips, mixed_sparks), (flat_chips, flat_sparks) = asyncio.run(_both())
    # The retired surface renders NOTHING on either fixture...
    assert mixed_sparks == 0, (
        "no .map-sparkline/.map-sparkline-seg may render on the map screen "
        "(surface retired by batch-93 HLR-129)"
    )
    assert flat_sparks == 0, (
        "no .map-sparkline/.map-sparkline-seg may render on the map screen "
        "(surface retired by batch-93 HLR-129)"
    )
    # ...and the replacement chips DO render — the absence pin is not vacuous.
    assert mixed_chips >= 1, "the glance chips must render on the mixed image"
    assert flat_chips >= 1, "the glance chips must render on the constant image"

    # The helper stays a tested unit: its entropy-profile sampling is
    # unchanged — a mixed image profiles to >=2 distinct ramp glyphs, a
    # constant-only image to exactly 1.
    mixed_glyphs = sparkline_glyphs(mixed.entropy_windows, _SPARKLINE_WIDTH)
    flat_glyphs = sparkline_glyphs(flat.entropy_windows, _SPARKLINE_WIDTH)
    assert len(set(mixed_glyphs)) >= 2, (
        f"a mixed-entropy image's profile must vary (>=2 distinct glyphs); "
        f"got {mixed_glyphs!r}"
    )
    assert flat_glyphs and len(set(flat_glyphs)) == 1, (
        f"a constant-only image's profile must be uniform (1 glyph); "
        f"got {flat_glyphs!r}"
    )


def test_at073b_glance_geometry_fits_and_reflows(tmp_path: Path) -> None:
    """Pilot-geometry: the band bar + glance chips fit the viewport at 120x30
    AND 80x24, STACKED (bar over chips) at both sizes (LLR-045B.3 → batch-93
    HLR-129; C-23 — measured regions, not fr-math).

    **batch-93 amendments (HLR-129 / HLR-125).** The At-a-glance dock retired;
    the glance surface is now the ONE line of ``.map-glance-chips``. And the
    LLR-111.9 threshold reads on the grid's CONTENT box: ``#map_grid`` carries
    the ``.db-pane`` chrome now (border tall + padding 1), so the bar's
    initial allocation apportions against ``grid.content_region.width`` —
    equivalently ``bar.region.width == grid.region.width - 4``. The bound
    stays the bar's own width; the two agree because the bar is
    ``width: 100%`` of the content box with no border/padding of its own.

    Stacking is UNIVERSAL (batch-77 LLR-111.9 retired the horizontal dock that
    placed the glance to the RIGHT of the bar at >=120): both arms assert the
    same relationship now — the chips sit below the bar, on the same left
    edge. The ``width-narrow`` regime flag is still asserted per size — it
    still toggles, it just no longer changes this row's layout axis.

    # AT-073b
    """
    loaded = _two_band_loaded(tmp_path)

    async def _measure(size) -> "dict":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            body = app.query_one("#workspace_body")
            bar = app.query_one(".map-band-bar")
            glance = app.query_one(".map-glance-chips")
            grid = app.query_one("#map_grid")
            return {
                "narrow": body.has_class("width-narrow"),
                "body_right": body.region.right,
                "grid_content_width": grid.content_region.width,
                "bar": (bar.region.x, bar.region.y, bar.region.width, bar.region.right),
                "glance": (
                    glance.region.x,
                    glance.region.y,
                    glance.region.width,
                    glance.region.right,
                ),
            }

    wide = asyncio.run(_measure((120, 30)))
    narrow = asyncio.run(_measure((80, 24)))

    for tag, m in (("120x30", wide), ("80x24", narrow)):
        bx, by, bw, bright = m["bar"]
        gx, gy, gw, gright = m["glance"]
        assert bw > 0 and gw > 0, f"{tag}: both widgets must have width; {m}"
        # No horizontal overflow past the body's right edge (no clip off-screen).
        assert bright <= m["body_right"], f"{tag}: band bar overflows body; {m}"
        assert gright <= m["body_right"], f"{tag}: glance chips overflow body; {m}"

        # LLR-111.9's OWN THRESHOLD, in its batch-93 form, asserted at both
        # regimes. The initial allocation in ``render_ranges`` apportions
        # against ``#map_grid``'s CONTENT width because ``.map-band-bar`` does
        # not exist yet at that point, while ``LLR-111.7``'s bound is stated
        # over ``bar.region.width``. Those two are equal ONLY because the bar
        # is ``width: 100%`` of the content box and carries no border/padding
        # of its own — and the content box is the basis because ``#map_grid``
        # carries the ``.db-pane`` chrome (border tall + padding 1). Nothing
        # else in the batch tests that equality, so a CSS edit adding either
        # would go unnoticed here and every band segment would then overflow
        # its container by exactly the difference — silently, because the
        # post-refresh hook re-apportions against the bar and the two
        # allocations would simply disagree.
        assert bw == m["grid_content_width"], (
            f"{tag}: LLR-111.9 threshold violated — .map-band-bar is "
            f"{bw} columns but #map_grid's content box is "
            f"{m['grid_content_width']}. The initial allocation is computed "
            f"against the grid's content width and the bound is stated over "
            f"the bar; a divergence of {m['grid_content_width'] - bw} "
            f"column(s) overflows the container by that difference. Check for "
            f"padding, border or a width other than 100% on .map-band-bar / "
            f"#map_grid."
        )

    # Wide (>=120): NOT narrow, and the chips STACK below the bar anyway —
    # LLR-111.9 retired the horizontal dock, so the wide regime now lays out
    # like the narrow one (same x, greater y). Re-introducing the dock, or
    # collapsing the two onto one row, fails here.
    assert not wide["narrow"], f"120x30 must be the wide regime; {wide}"
    assert wide["glance"][0] == wide["bar"][0] and wide["glance"][1] > wide["bar"][1], (
        f"at 120x30 the glance chips must stack below the band bar — same x, "
        f"greater y; the horizontal dock was retired by LLR-111.9; {wide}"
    )
    # Narrow (<120): width-narrow → chips STACK below the band bar.
    assert narrow["narrow"], f"80x24 must be the narrow regime; {narrow}"
    assert narrow["glance"][1] > narrow["bar"][1], (
        f"at 80x24 the glance chips must stack below the band bar; {narrow}"
    )


# ---------------------------------------------------------------------------
# batch-45 Inc-5 (R-TUI-050/051 retire) — the standalone entropy pop-up is
# removed; its function lives in the always-visible Memory-Map band view. A
# deletion still owes an observation (AT-075/076).
# ---------------------------------------------------------------------------


def test_at075_e_key_opens_no_modal_map_has_legend(tmp_path: Path) -> None:
    """Black-box: pressing ``e`` opens no modal, and the map is still rendered
    behind it (AT-075 / R-TUI-050/051 retire).

    RED pre-delete: ``e`` was bound to ``show_entropy`` and pushed the
    ``EntropyViewerScreen`` modal (the screen stack grew).

    ⚠️ **AMENDED at batch-77 Inc-6 (HLR-114). The node carried TWO
    observables; one stayed and one moved.**

    *Stayed — AT-075's own claim.* ``e`` pushes no screen and leaves no
    ``ModalScreen`` active. That is the retire proof and it is untouched below.
    It is now paired with a PRESENCE co-assertion (``.map-band-seg >= 1``): a
    "nothing was pushed" claim is green on an app that rendered nothing at all,
    and with the legend gone this node had no other reason left to touch the
    map body.

    *Moved.* The second observable — the band-label SET, read from the
    ``.map-legend-row`` widgets resident in ``#map_grid`` — cannot be asserted
    here any more, because HLR-114 removes those widgets from the map body. It
    is not dropped: ``test_b77_legend_screen_still_lists_every_band``
    (AT-B77-07) asserts the same completeness against the ``k`` legend screen,
    which is where the band key now lives, and derives the expected labels from
    ``ENTROPY_BAND_LABELS`` instead of the hand-written four-tuple this node
    used. That hand-written list was itself a defect: it could not fail if a
    fifth band were added to ``ENTROPY_BANDS`` — it would simply stop covering
    the domain while staying green.

    The node NAME is retained despite now naming a legend it no longer reads:
    ``AT-075`` is a shipped acceptance id bound to this node path, so renaming
    is a registry change, not a test change (same disposition as ``TC-519``).
    """
    from textual.screen import ModalScreen

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[int, int, bool, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            before = len(app.screen_stack)
            await pilot.press("e")
            await pilot.pause()
            after = len(app.screen_stack)
            is_modal = isinstance(app.screen, ModalScreen)
            segs = len(app.query_one("#map_grid").query(".map-band-seg"))
            return before, after, is_modal, segs

    before, after, is_modal, segs = asyncio.run(_drive())
    assert after == before, (
        f"pressing 'e' must push no modal (stack {before} -> {after})"
    )
    assert not is_modal, "no ModalScreen may be active after pressing 'e'"
    assert segs >= 1, (
        f"the map body must actually have rendered behind the keypress, or the "
        f"'no modal was pushed' claim above is vacuous; got {segs} band segments"
    )


# ---------------------------------------------------------------------------
# batch-77 Inc-6 (HLR-114 / LLR-114.1-.2) — the band legend LEAVES the map body.
#
# It was four static rows, identical on every image, spending four of the map
# body's scarce rows to restate a key the `k` legend screen already renders
# from the same `ENTROPY_BANDS` source. The legend is MOVED, not deleted, so
# this pair of ATs is an absence claim plus a reachability claim — and the
# absence claim is worthless without its presence co-assertion, because zero
# legend rows is also what a map that rendered NOTHING reports (TC-B77-14).
# ---------------------------------------------------------------------------


def test_b77_legend_is_not_resident_in_the_map_body(tmp_path: Path) -> None:
    """Black-box: ``#map_grid`` holds no legend widget while still holding a
    rendered band strip (AT-B77-06 / HLR-114).

    Intent: the removal must be observable AND must not be satisfiable by
    breaking the map. Both limbs live in this node (C-40):

    * **absence** — 0 ``.map-legend-row`` and 0 ``.map-band-legend`` in
      ``#map_grid``;
    * **presence** — >= 1 ``.map-band-seg`` in the same container, so the zero
      above is a removal and not an empty render.

    ⚠️ The queries are SCOPED TO ``#map_grid``, never to the app. An app-wide
    ``.map-legend-row`` query would falsely redden the day the legend screen is
    open, and an app-wide count is not what HLR-114 states — the requirement is
    about RESIDENCY IN THE MAP BODY, not about the class existing anywhere.

    RED pre-change, executed at both sizes: 4 ``.map-legend-row`` and 1
    ``.map-band-legend`` inside ``#map_grid``, alongside 5 band segments.
    """
    loaded = _sparse_coverage_loaded(tmp_path)

    async def _drive(size: "tuple[int, int]") -> "tuple[int, int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app._apply_empty_state()
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            grid = app.query_one("#map_grid")
            return (
                len(grid.query(".map-legend-row")),
                len(grid.query(".map-band-legend")),
                len(grid.query(".map-band-seg")),
            )

    for size in ((120, 30), (80, 24)):
        rows, boxes, segs = asyncio.run(_drive(size))
        tag = f"{size[0]}x{size[1]}"
        assert segs >= 1, (
            f"{tag}: the map body must have rendered a band strip, or the two "
            f"zeroes below are an empty render rather than a removal; "
            f"got {segs} segments"
        )
        assert rows == 0, (
            f"{tag}: no .map-legend-row may be resident in #map_grid "
            f"(the band key lives on the 'k' legend screen); got {rows}"
        )
        assert boxes == 0, (
            f"{tag}: no .map-band-legend container may be resident in "
            f"#map_grid; got {boxes}"
        )


def test_b77_legend_screen_still_lists_every_band(tmp_path: Path) -> None:
    """Black-box: the ``k`` legend screen is reachable from the map and renders
    the WHOLE band-label set (AT-B77-07 / HLR-114).

    Intent: HLR-114 MOVES the legend, so the batch owes proof that the
    destination still carries it. This is the node ``test_at075``'s band-label
    clause was ported into.

    Completeness is derived from ``ENTROPY_BAND_LABELS`` — the same tuple the
    producer orders the key by — and never hand-listed, so adding a fifth band
    to ``ENTROPY_BANDS`` without rendering it reddens here. ``test_at075``
    listed the four labels literally and could not fail on that change.
    """
    from s19_app.tui.entropy_style import ENTROPY_BAND_LABELS
    from s19_app.tui.screens import LegendScreen

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[bool, str]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app._apply_empty_state()
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            app.set_focus(None)  # the operator is not typing in a filter field
            await pilot.press("k")
            await pilot.pause()
            opened = isinstance(app.screen, LegendScreen)
            rows = [_widget_plain(r) for r in app.screen.query(".legend-row")]
            return opened, " ".join(rows)

    opened, joined = asyncio.run(_drive())

    assert opened, "'k' must still open the legend screen from the map"
    assert ENTROPY_BAND_LABELS, "the band-label domain must not be empty"
    for band in ENTROPY_BAND_LABELS:
        assert band in joined, (
            f"the legend screen must list every entropy band; {band!r} is "
            f"missing from {joined!r}"
        )


def test_tc_b77_14_no_file_has_no_legend_and_no_strip_either(
    tmp_path: Path,
) -> None:
    """Boundary: with no file the map body holds zero legend widgets — and zero
    band segments, which is why that zero proves nothing (TC-B77-14 / HLR-114).

    Intent: this is the counterexample that makes AT-B77-06's presence
    co-assertion load-bearing rather than decorative. The empty state reports
    EXACTLY the legend counts a correct removal reports (0 and 0), so an
    absence-only acceptance would be GREEN here — on an app that renders no map
    at all. The node asserts both halves of that state so the claim is on the
    page rather than in a comment.
    """

    async def _drive() -> "tuple[int, int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("map")
            app.update_memory_map()  # no current_file → empty path
            await pilot.pause()
            grid = app.query_one("#map_grid")
            return (
                len(grid.query(".map-legend-row")),
                len(grid.query(".map-band-legend")),
                len(grid.query(".map-band-seg")),
            )

    rows, boxes, segs = asyncio.run(_drive())
    assert (rows, boxes) == (0, 0), (
        f"the no-file map body has no legend widgets; got {rows}/{boxes}"
    )
    assert segs == 0, (
        f"and no band segments either — so AT-B77-06's absence limb alone "
        f"would pass here, which is what its presence limb exists to stop; "
        f"got {segs}"
    )


def test_tc_b77_15_legend_opened_from_the_map_and_dismissed(tmp_path: Path) -> None:
    """Boundary: the legend screen opens over the map and dismisses back to a
    map that still renders (TC-B77-15 / HLR-114).

    Intent: HLR-114 leaves the map's legend reachability resting entirely on a
    pushed modal, so the round trip is now part of the contract — an operator
    who opens the key must get the map back. Driven through the SHIPPED surface
    only: the ``k`` binding to open, the auto-focused Close button to dismiss
    (C-16 — no ``.dismiss()`` proxy).

    The band strip is re-counted AFTER the dismissal because the push and pop
    drive a re-layout of the screen underneath; a map that came back empty
    would satisfy every absence clause in this section.
    """
    from s19_app.tui.screens import LegendScreen

    loaded = _two_band_loaded(tmp_path)

    async def _drive() -> "tuple[int, bool, int, bool, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = loaded
            app._apply_empty_state()
            app.action_show_screen("map")
            app.update_memory_map()
            await pilot.pause()
            segs_before = len(app.query_one("#map_grid").query(".map-band-seg"))

            app.set_focus(None)
            await pilot.press("k")
            await pilot.pause()
            opened = isinstance(app.screen, LegendScreen)
            depth = len(app.screen_stack)

            await pilot.press("enter")  # the Close button is focused on mount
            await pilot.pause()
            await pilot.pause()
            closed = not isinstance(app.screen, LegendScreen)
            grid = app.query_one("#map_grid")
            return (
                segs_before,
                opened,
                depth,
                closed,
                len(grid.query(".map-band-seg")),
            )

    segs_before, opened, depth, closed, segs_after = asyncio.run(_drive())

    assert segs_before >= 1, "the map must render before we open the legend"
    assert opened, f"'k' must open the legend from the map; stack depth {depth}"
    assert closed, "the legend must dismiss back off the stack"
    assert segs_after == segs_before, (
        f"the map must still render its {segs_before} band segment(s) after the "
        f"legend round trip; got {segs_after}"
    )


def test_at076_entropy_screen_and_action_removed() -> None:
    """Black-box: ``EntropyViewerScreen`` is gone from ``screens``, and
    ``S19TuiApp`` has no ``show_entropy`` action or ``e`` binding (AT-076).

    RED pre-delete: all three existed.
    """
    import s19_app.tui.screens as screens_module

    assert not hasattr(screens_module, "EntropyViewerScreen"), (
        "EntropyViewerScreen must be removed from s19_app.tui.screens"
    )
    assert not hasattr(S19TuiApp, "action_show_entropy"), (
        "S19TuiApp.action_show_entropy must be removed"
    )
    bound = {b.key: b.action for b in S19TuiApp.BINDINGS if hasattr(b, "key")}
    assert bound.get("e") != "show_entropy", (
        f"the 'e' -> show_entropy binding must be removed; got {bound.get('e')!r}"
    )


def test_tc025_memory_map_empty_state_with_no_file(tmp_path: Path) -> None:
    """Activating Memory Map with no file shows the empty-state panel.

    Intent: LLR-002.3 — the Memory Map screen activated before any load
    shows the neutral ``EmptyStatePanel`` and hides its coverage content,
    never an error or a blank pane.
    """

    async def _drive() -> tuple[bool, bool, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            no_file = app.current_file is None
            app.action_show_screen("map")
            await pilot.pause()
            screen_map = app.query_one("#screen_map")
            content_hidden = "hidden" in app.query_one("#map_content").classes
            visible_panels = sum(
                1
                for panel in screen_map.query(EmptyStatePanel)
                if "hidden" not in panel.classes
            )
            return no_file, content_hidden, visible_panels

    no_file, content_hidden, visible_panels = asyncio.run(_drive())
    assert no_file, "precondition: no file loaded"
    assert content_hidden, "the coverage content must be hidden with no file"
    assert visible_panels == 1, (
        f"Memory Map must show exactly one empty-state panel with no file, "
        f"found {visible_panels}"
    )


def test_tc025_memory_map_empty_state_clears_when_file_loads(
    tmp_path: Path,
) -> None:
    """Loading a file reveals the Memory Map coverage and hides the panel.

    Intent: LLR-002.3 / LLR-012.1 — once a ``LoadedFile`` is present the
    Memory Map shows its coverage content and hides the empty-state panel,
    the same flip the load pipeline performs for the other rail screens.
    """

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("map")
            await pilot.pause()
            before = "hidden" in app.query_one("#map_content").classes
            _install_case_02_loaded_file(app)
            app.update_memory_map()
            await pilot.pause()
            after = "hidden" in app.query_one("#map_content").classes
            panel_hidden = all(
                "hidden" in panel.classes
                for panel in app.query_one("#screen_map").query(EmptyStatePanel)
            )
            return {
                "content_hidden_before": before,
                "content_hidden_after": after,
                "panel_hidden_after": panel_hidden,
            }

    state = asyncio.run(_drive())
    assert state["content_hidden_before"], "content hidden before load"
    assert not state["content_hidden_after"], "content revealed after load"
    assert state["panel_hidden_after"], "empty-state panel hidden after load"


# ---------------------------------------------------------------------------
# TC-004 — Bookmarks slot shows a non-blocking placeholder (LLR-002.2)
# ---------------------------------------------------------------------------


#: 4 bytes (01 02 03 04) at 0x1000 — the Flow Builder AT source image.
_FLOW_S19 = "S107100001020304DE\nS9030000FC\n"
#: A change document patching 0x1000 -> 0xAA (byte-addressed, no linkage).
_FLOW_PATCH = (
    '{"format": "s19app-changeset", "version": "2.0", "kind": "change", '
    '"encoding": "utf-8", "value_mode": "text", '
    '"entries": [{"type": "bytes", "address": "0x1000", "bytes": "AA"}]}'
)


def _flow_project(app: "S19TuiApp") -> None:
    """Seed a workarea project (``prg.s19`` + ``patch.json``) and select it."""
    project = app.workarea / "proj"
    project.mkdir(parents=True, exist_ok=True)
    (project / "prg.s19").write_text(_FLOW_S19, encoding="utf-8")
    (project / "patch.json").write_text(_FLOW_PATCH, encoding="utf-8")
    app.current_project = "proj"


async def _add_flow_block(app: "S19TuiApp", pilot, kind: str, ref: str) -> None:
    """Drive the Flow Builder add row: press the kind's chip (and wait for its
    ``chip-selected`` mark), set the ref, press Add."""
    from textual.widgets import Button, Input

    chip = app.query_one(f"#flow_palette_{kind}", Button)
    chip.press()
    for _ in range(25):
        await pilot.pause()
        if chip.has_class("chip-selected"):
            break
    else:
        raise AssertionError(f"the {kind} chip did not become selected")
    app.query_one("#flow_ref", Input).value = ref
    app.query_one("#flow_add", Button).press()


def _static_plain(app: "S19TuiApp", selector: str) -> str:
    """Return the plain text of a ``Static``'s current rendered content."""
    from textual.widgets import Static

    return str(app.query_one(selector, Static).render())


def test_at_flow_add_blocks_and_run_renders_result(tmp_path: Path) -> None:
    """AC-4: rail-8 is the Flow Builder; adding Load/Patch/WriteOut blocks and
    pressing Run executes the flow and renders the Direction-A result (a CLEAN
    banner + the written path).

    RED pre-code: rail-8 is the Bookmarks placeholder; ``#screen_flow`` and the
    panel are absent. Reconciled at batch-51 Inc-2: ``#flow_result`` is now a
    ``VerticalScroll`` of block nodes + banner + written-path lines (was a flat
    ``Static``), and SOURCE is surfaced as "LOAD" (its ``"source"`` tag is kept).
    """
    from textual.widgets import Button, Static

    async def _drive() -> tuple[list[str], str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        _flow_project(app)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("flow")
            await pilot.pause()
            visible = _visible_screens(app)
            await _add_flow_block(app, pilot, "source", "prg.s19")
            await pilot.pause()
            await _add_flow_block(app, pilot, "patch", "patch.json")
            await pilot.pause()
            await _add_flow_block(app, pilot, "write_out", "out.s19")
            await pilot.pause()
            blocks_text = _static_plain(app, "#flow_pipeline")
            app.query_one("#flow_run", Button).press()
            await pilot.pause()
            await app.workers.wait_for_complete()
            await pilot.pause()
            banner = str(
                app.query_one("#flow_result .flow-banner", Static).render()
            )
            wrote = " ".join(
                str(w.render()) for w in app.query("#flow_result .flow-wrote")
            )
            return visible, blocks_text, f"{banner} {wrote}"

    visible, blocks_text, result_text = asyncio.run(_drive())

    assert visible == ["screen_flow"], f"rail-8 must show #screen_flow; {visible}"
    # The composed flow paints all three cards in order (SOURCE surfaced LOAD).
    assert "LOAD" in blocks_text and "prg.s19" in blocks_text
    assert "PATCH" in blocks_text and "patch.json" in blocks_text
    assert "WRITE-OUT" in blocks_text and "out.s19" in blocks_text
    heads = [blocks_text.index(word) for word in ("LOAD", "PATCH", "WRITE-OUT")]
    assert heads == sorted(heads), heads
    # Run succeeded (CLEAN banner) and the result names the written file.
    assert "CLEAN" in result_text, f"run should succeed; got {result_text!r}"
    assert "out.s19" in result_text, f"result must name the output; {result_text!r}"


def test_at_flow_rail_key_8_reaches_panel(tmp_path: Path) -> None:
    """AC-4: pressing the rail key ``8`` opens the Flow Builder screen.

    RED pre-code: rail key 8 showed ``#screen_bookmarks``.
    """

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await pilot.press("8")
            await pilot.pause()
            return _visible_screens(app)

    visible = asyncio.run(_drive())
    assert visible == ["screen_flow"], (
        f"rail key 8 must show only the Flow Builder screen, got {visible}"
    )


def test_at_flow_block_label_markup_safe(tmp_path: Path) -> None:
    """AC-5: a block ref carrying hostile markup renders LITERALLY in the
    pipeline card — no Rich markup injection / MarkupError (the batch-27/43
    class), and the input adds no style span of its own.

    Inc 12b re-pointed this node from the removed block list to the card,
    which scrubs the ref with ``safe_text`` and clips it to the card width;
    ``evil[red].s19`` fits the one card whole (E3 S-2, S2-2).
    """

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("flow")
            await pilot.pause()
            await _add_flow_block(app, pilot, "source", "evil[red].s19")
            await pilot.pause()
            from rich.text import Text
            from textual.content import Content
            from textual.widgets import Static

            from s19_app.tui.insight_style import VALUE

            rendered = app.query_one("#flow_pipeline", Static).render()
            # The card value rows' style (``VALUE``, the default of the card's
            # ``row()``) as a rendered span holds it: appended as a span, as
            # ``row()`` appends a value, and converted the same way.
            value_style = Content.from_rich_text(Text().append("x", style=VALUE)).spans[0].style
            return rendered.plain, list(rendered.spans), value_style

    blocks_text, spans, value_style = asyncio.run(_drive())
    assert "evil[red].s19" in blocks_text, (
        f"hostile ref must render literally; got {blocks_text!r}"
    )
    # The card's own ``in · file`` value row holds it (the origin note below the
    # card's inputs repeats the ref, so a bare containment would pass on that).
    rows = blocks_text.split("\n")
    file_row = next(i for i, row in enumerate(rows) if "in · file" in row) + 1
    assert "evil[red].s19" in rows[file_row], rows[file_row]
    start = sum(len(row) + 1 for row in rows[:file_row]) + rows[file_row].index("evil[red].s19")
    stop = start + len("evil[red].s19")
    cutting = [s for s in spans if start < s.start < stop or start < s.end < stop]
    exact = [s for s in spans if (s.start, s.end) == (start, stop)]
    assert cutting == [] and len(exact) == 1, (cutting, exact)
    assert exact[0].style == value_style, (exact[0].style, value_style)


# ---------------------------------------------------------------------------
# TC-028 (scaffold side) — deferred-logic guard (LLR-012.4)
# ---------------------------------------------------------------------------


def test_tc028_screens_directionb_imports_no_processing_libs() -> None:
    """The screens_directionb package imports none of bincopy / pya2l / crcmod.

    Intent: LLR-012.4 — the increment-9 scaffolds (Memory Map, Bookmarks)
    add no data-processing capability. AST-walk the view-layer package and
    assert the deferred-logic processing libraries are absent from its
    imports (mirrors ``test_tui_hexview.py::test_tc_023_...``).
    """
    import ast

    from tests.support import package_source as ps

    tree = ps.package_tree("screens_directionb")
    forbidden = {"bincopy", "pya2l", "crcmod"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    leaked = sorted(forbidden & imported)
    assert leaked == [], (
        f"the screens_directionb package must not import processing libs, "
        f"found {leaked}"
    )


def test_tc028_no_new_processing_module_added_outside_view_layer() -> None:
    """Increment 9 adds no processing module under s19_app/ outside tui/.

    Intent: LLR-012.4 — the Memory Map / Bookmarks scaffolds are view-layer
    only. The increment touches ``s19_app/tui/`` exclusively; no new module
    appears in the engine packages (``validation/`` or the package root).
    """
    import s19_app

    package_root = Path(s19_app.__file__).resolve().parent
    # The pre-batch modules at the s19_app/ package root. Increment 9 adds
    # nothing here — its new code lives entirely under s19_app/tui/.
    # batch-09 (US-006, D-7): the headless diff engine ``compare.py`` is
    # deliberately added at the package root beside ``range_index.py`` — the
    # newer requirement supersedes this batch-04 "nothing new at root"
    # invariant for that one module; the guard still catches any OTHER
    # unexpected root module.
    # batch-95 inc-001 (HLR-137, US-129): the Split/Join/Export engine
    # ``segment_ops.py`` (range slicer + BIN emitter + pad-byte fill emitter +
    # join) is likewise deliberately added at the package root beside the
    # other headless engines — the newer requirement supersedes the invariant
    # for this one module too; the guard still flags any OTHER unexpected
    # root module. (Both lanes carried this entry — the RC-1 rebase
    # resolution and inc-003d's official census — deduped to one.)
    # v1.1.0 (`s19` CLI): ``cli_workflows.py`` houses headless workflow command
    # runners alongside ``cli.py`` at the package root, outside ``s19_app/tui/``.
    engine_root_modules = {
        "__init__.py",
        "cli.py",
        "cli_workflows.py",
        "core.py",
        "hexfile.py",
        "range_index.py",
        "compare.py",
        "segment_ops.py",
        "utils.py",
        "version.py",
    }
    actual_root_modules = {
        p.name for p in package_root.glob("*.py")
    }
    unexpected = actual_root_modules - engine_root_modules
    assert unexpected == set(), (
        f"increment 9 must add no module to the s19_app/ package root, "
        f"found unexpected {sorted(unexpected)}"
    )


def test_tc028_memory_map_renderer_adds_no_coverage_computation() -> None:
    """update_memory_map only reads LoadedFile fields, computes nothing.

    Intent: LLR-012.1 / LLR-012.4 — the Memory Map renderer must consume
    the already-computed ``ranges`` / ``range_validity`` model fields and
    add no coverage computation. AST-inspect ``update_memory_map`` and
    assert it references those two ``LoadedFile`` attributes and calls only
    the presentational ``render_ranges`` — no validation / range-index /
    parsing helper.
    """
    import ast
    import inspect

    source = inspect.getsource(S19TuiApp.update_memory_map)
    tree = ast.parse(source.lstrip())
    attrs = {
        node.attr for node in ast.walk(tree) if isinstance(node, ast.Attribute)
    }
    assert "ranges" in attrs and "range_validity" in attrs, (
        "update_memory_map must read LoadedFile.ranges / range_validity"
    )
    # Gather BOTH attribute-form (``x.compute_entropy(...)``) and bare-name
    # (``compute_entropy(...)`` — the actual import+call shape) so an inline
    # entropy recompute trips the guard regardless of call form (review F2).
    calls = {
        node.func.attr
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
    } | {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    forbidden_calls = {
        "validate_artifact_consistency",
        "build_sorted_range_index",
        "build_range_validity_s19",
        "build_range_validity_hex",
        "parse_a2l_file",
        "parse_mac_file",
        # batch-45 (R-TUI-060, M4): entropy is computed on the worker-thread
        # load path (load_service.build_loaded_*) and cached on
        # ``LoadedFile.entropy_windows``; ``update_memory_map`` must only READ
        # that field, never recompute it inline (render-only / off-thread).
        "compute_entropy",
        "_merge_band_runs",
    }
    leaked_calls = sorted(forbidden_calls & calls)
    assert leaked_calls == [], (
        f"update_memory_map must not invoke parsing/validation helpers, "
        f"found {leaked_calls}"
    )


def test_tc028_scaffold_screens_activate_without_error(tmp_path: Path) -> None:
    """Every rail scaffold screen activates without raising (LLR-012.4).

    Intent: the increment-9 scaffolds (Memory Map, Bookmarks) — and the
    still-neutral Patch / Diff slots — each activate cleanly with no file
    loaded; deferred-logic screens render a view shell, never an error.
    """

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        results: dict[str, bool] = {}
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            for key in ("map", "patch", "diff", "bookmarks"):
                try:
                    app.action_show_screen(key)
                    await pilot.pause()
                    results[key] = True
                except Exception:  # pragma: no cover - failure path
                    results[key] = False
        return results

    results = asyncio.run(_drive())
    for key, ok in results.items():
        assert ok, f"activating the {key} scaffold screen must not raise"


# ===========================================================================
# Increment 10 — Patch Editor + A2B Diff scaffolds
# ===========================================================================
#
# LLR-012.2 — the Patch Editor is an inert before/after view shell — hex
#             panes + address/bytes inputs wired to no patch-apply / undo /
#             redo logic, plus a visible deferral notice.
# LLR-012.3 — the A2B Diff is a static three-column placeholder (range list,
#             hex A, hex B) with constant sample hex rows + PLACEHOLDER
#             markers; no second-file load path, no diff computation.
# LLR-012.4 — completes the deferred-logic guard: no new processing module
#             outside the view layer; bincopy / pya2l / crcmod absent from
#             the scaffold module imports AND from pyproject.toml.
#
# Test cases: TC-026 (Patch Editor), TC-027 (A2B Diff), TC-028 (completion).


# ---------------------------------------------------------------------------
# TC-026 — Patch Editor screen (v2 consolidated panel, batch-07 E3a/E3b)
#
# batch-03 increment 9 superseded the batch-02 inert shell with the
# functional parameter editor; batch-07 consolidated the Patch Editor to the
# single v2 JSON change flow (LLR-003.1) and retired the parameter section.
# The two parameter-widget render tests RETIRED with that section (their v2
# replacements live in ``test_tui_patch_editor_v2.py::
# test_panel_composition``); the presentational and empty-state guards below
# are REWRITTEN to the v2 panel.
# ---------------------------------------------------------------------------


def test_tc026_patch_editor_panel_is_presentational() -> None:
    """The Patch Editor widget holds no changes-package logic (LLR-003.1).

    Intent (carried from batch-03 C-8, re-pinned to the v2 module names at
    E3b): the change-document read/write and model logic lives in
    ``services.change_service``, not in the view widget. The
    ``PatchEditorPanel`` must import nothing from the ``changes`` package
    (nor the retired ``cdfx`` one) and must perform its work by posting an
    ``ActionRequested`` message rather than calling a writer/reader itself.
    """
    import ast

    from s19_app.tui.screens_directionb import PatchEditorPanel
    from tests.support import package_source as ps

    panel = PatchEditorPanel()
    # The widget hands the action to the app via a Message — it owns no
    # save/load/resolve method of its own.
    assert hasattr(panel, "ActionRequested"), (
        "the Patch Editor must emit an ActionRequested message"
    )

    # The widget package must not import the change-format handler — that is
    # the service's job.
    tree = ps.package_tree("screens_directionb")
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
        elif isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
    model_imports = [
        name
        for name in imported
        if "cdfx" in name
        or name.endswith(".changes")
        or ".changes." in name
        or name == "changes"
    ]
    assert model_imports == [], (
        f"the Patch Editor widget must not import the changes/cdfx model "
        f"packages; found {model_imports}"
    )


def test_tc026_patch_editor_shows_empty_state(tmp_path: Path) -> None:
    """The Patch Editor shows a neutral empty state (v2 panel).

    Intent (carried from batch-03 LLR-007.6, re-pinned to the v2 ids at
    E3b): while the Patch Editor is open with an empty change document it
    shows a single neutral add-or-load prompt line, not a blank pane, an
    error or a stack trace.
    """
    from s19_app.tui.screens_directionb import PatchEditorPanel

    async def _drive() -> tuple[bool, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            empty = app.query("#patch_doc_empty_state")
            visible = bool(empty) and not empty.first().has_class("hidden")
            return visible, PatchEditorPanel.EMPTY_STATE_TEXT.lower()

    empty_visible, text = asyncio.run(_drive())
    assert empty_visible, (
        "the empty Patch Editor must show its neutral empty-state line"
    )
    assert "load" in text and "add" in text, (
        f"the empty-state line must prompt to add or load; text was {text!r}"
    )


# ---------------------------------------------------------------------------
# A↔B Diff panel — completed in batch-09 I4 (HLR-005). The four placeholder
# tests below were SUPERSEDED from the batch-04 LLR-012.3/012.4 census: the
# panel is no longer a static placeholder, so the assertions now pin the new
# behavior (inline selection, service-routed compare, Rich render, no
# placeholder constants). See increment-I4.md §R-8 disposition.
# ---------------------------------------------------------------------------


def test_tc027_ab_diff_renders_three_columns(tmp_path: Path) -> None:
    """The A2B Diff renders the three result columns (HLR-005, superseding LLR-012.3).

    Intent: the A2B Diff keeps its three-column result layout — a range list,
    a hex-A column and a hex-B column. All three must be present in the
    rendered widget tree once the screen is active. (Unchanged from the
    placeholder era: the new panel reuses the same column ids.)
    """

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause()
            screen = app.query_one("#screen_diff")
            return {
                "range_list": bool(screen.query("#diff_range_list")),
                "hex_a": bool(screen.query("#diff_hex_a")),
                "hex_b": bool(screen.query("#diff_hex_b")),
            }

    columns = asyncio.run(_drive())
    for name, present in columns.items():
        assert present, f"the A2B Diff must render the {name} column"


def test_tc027_ab_diff_has_no_placeholder_constants() -> None:
    """The A2B Diff panel carries no static placeholder constants (LLR-005.2).

    Intent: the placeholder constants (``_RANGE_LIST_PLACEHOLDER`` /
    ``_HEX_A_PLACEHOLDER`` / ``_HEX_B_PLACEHOLDER`` / ``DEFERRAL_TEXT``) are
    gone — the panel renders real comparison output, not constant sample rows.
    This is the LLR-005.2 named-constant probe expressed as a unit test.
    """
    from s19_app.tui.screens_directionb import AbDiffPanel

    for removed in (
        "_RANGE_LIST_PLACEHOLDER",
        "_HEX_A_PLACEHOLDER",
        "_HEX_B_PLACEHOLDER",
        "DEFERRAL_TEXT",
    ):
        assert not hasattr(AbDiffPanel, removed), (
            f"the completed A2B Diff panel must not keep the placeholder "
            f"constant {removed!r}"
        )


def test_tc027_ab_diff_renders_inline_selection_surface(tmp_path: Path) -> None:
    """The A2B Diff renders an INLINE image-pair selection surface (G-6/LLR-005.1).

    Intent: G-6 — source selection is inline within the diff screen, not a
    modal. The screen must expose the two variant ``Select`` dropdowns, the
    two external-path inputs, and the Compare button, all mounted inside the
    diff screen (no separate ModalScreen pushed).
    """
    from textual.widgets import Button, Input, Select

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause()
            screen = app.query_one("#screen_diff")
            return {
                "select_a": bool(screen.query("#diff_select_a")),
                "select_b": bool(screen.query("#diff_select_b")),
                "path_a": bool(screen.query("#diff_path_a")),
                "path_b": bool(screen.query("#diff_path_b")),
                "compare": bool(screen.query("#diff_compare_button")),
                "selects_are_select": all(
                    isinstance(w, Select) for w in screen.query("#diff_select_a")
                ),
                "compare_is_button": all(
                    isinstance(w, Button)
                    for w in screen.query("#diff_compare_button")
                ),
                "paths_are_input": all(
                    isinstance(w, Input) for w in screen.query("#diff_path_a")
                ),
            }

    surface = asyncio.run(_drive())
    for name, present in surface.items():
        assert present, f"the inline selection surface must expose {name}"


def test_tc027_ab_diff_panel_routes_through_service() -> None:
    """The A2B Diff panel exposes a service-routed surface, not a diff engine.

    Intent: LLR-005.1 — the panel is presentational: it emits
    ``CompareRequested`` / ``ReportRequested`` messages and renders results the
    app hands back. It must carry NO method that classifies runs or computes a
    report itself (no ``diff_mem_maps`` / coverage / generate-report helper).
    """
    from s19_app.tui.screens_directionb import AbDiffPanel

    # The message + render surface the app routes through must exist.
    assert hasattr(AbDiffPanel, "CompareRequested")
    assert hasattr(AbDiffPanel, "ReportRequested")
    assert hasattr(AbDiffPanel, "render_comparison")

    # The panel must not embed any engine/report computation helper.
    forbidden = (
        "diff_mem_maps",
        "classify",
        "coverage",
        "generate_diff_report",
        "generate_report",
    )
    surface = [name for name in dir(AbDiffPanel)]
    leaked = [
        name
        for name in surface
        if any(token in name.lower() for token in forbidden)
    ]
    assert leaked == [], (
        f"the A2B Diff panel must route compute through the services, not "
        f"embed it; found {leaked}"
    )


def test_ab_diff_blank_select_yields_none_variant(tmp_path: Path) -> None:
    """A blank A/B variant ``Select`` resolves to ``None``, not "Select.NULL".

    Intent: regression for the textual 8.2.5 blank sentinel. The
    no-selection value is ``Select.NULL`` (a ``NoSelection`` instance);
    ``Select.BLANK`` resolves to the inherited ``Widget.BLANK`` bool and
    never matches a real value. Under the old ``Select.BLANK`` comparison,
    ``AbDiffPanel._selected_variant`` stringified the sentinel and Compare
    received the bogus variant id ``"Select.NULL"`` instead of ``None``.
    The panel's selects are ``allow_blank=False``, so the blank state is
    forced via ``set_reactive`` (the validated ``value`` setter refuses it).
    """
    from textual.widgets import Select

    from s19_app.tui.screens_directionb import AbDiffPanel

    async def _drive() -> tuple[object, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("diff")
            await pilot.pause()
            panel = app.query_one("#ab_diff_panel", AbDiffPanel)
            default = panel._selected_variant("#diff_select_a")
            select = app.query_one("#diff_select_a", Select)
            select.set_reactive(Select.value, Select.NULL)
            return default, panel._selected_variant("#diff_select_a")

    default, blank = asyncio.run(_drive())
    assert default is None, (
        f"the default (external-option) selection must map to None, "
        f"got {default!r}"
    )
    assert blank is None, (
        f"a blank Select (Select.NULL) must map to None, got {blank!r}"
    )


# ---------------------------------------------------------------------------
# TC-028 (completion) — deferred-logic guard for all scaffolds (LLR-012.4)
# ---------------------------------------------------------------------------


def test_tc028_screens_directionb_imports_no_processing_libs_after_inc10() -> None:
    """The screens_directionb package still imports no bincopy / pya2l / crcmod.

    Intent: LLR-012.4 — increment 10 adds the Patch Editor and A2B Diff
    widgets to the view-layer package. AST-walk it again and confirm the
    deferred-logic processing libraries remain absent from its imports.
    """
    import ast

    from tests.support import package_source as ps

    tree = ps.package_tree("screens_directionb")
    forbidden = {"bincopy", "pya2l", "crcmod"}
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    leaked = sorted(forbidden & imported)
    assert leaked == [], (
        f"the screens_directionb package must not import processing libs "
        f"after increment 10, found {leaked}"
    )


def test_tc028_no_new_processing_module_added_outside_view_layer_inc10() -> None:
    """Increment 10 adds no processing module under s19_app/ outside tui/.

    Intent: LLR-012.4 — the Patch Editor / A2B Diff scaffolds are view-layer
    only. The increment touches ``s19_app/tui/`` exclusively; the engine
    package root carries exactly the pre-batch processing modules and no new
    one.
    """
    import s19_app

    package_root = Path(s19_app.__file__).resolve().parent
    # batch-09 (US-006, D-7): ``compare.py`` headless diff engine added at the
    # package root by design; newer requirement supersedes the batch-04
    # "nothing new at root" invariant for that module. Guard still flags any
    # OTHER unexpected root module.
    # batch-95 inc-001 (HLR-137, US-129): ``segment_ops.py`` — the headless
    # Split/Join/Export engine (range slicer + BIN emitter + pad-byte fill
    # emitter + join) — added at the package root by design for the same
    # reason; the guard still flags any OTHER unexpected root module. (Both
    # lanes carried this entry — the RC-1 rebase resolution and inc-003d's
    # official census — deduped to one.)
    # v1.1.0 (`s19` CLI): ``cli_workflows.py`` houses headless workflow command
    # runners alongside ``cli.py`` at the package root, outside ``s19_app/tui/``.
    engine_root_modules = {
        "__init__.py",
        "cli.py",
        "cli_workflows.py",
        "core.py",
        "hexfile.py",
        "range_index.py",
        "compare.py",
        "segment_ops.py",
        "utils.py",
        "version.py",
    }
    actual_root_modules = {p.name for p in package_root.glob("*.py")}
    unexpected = actual_root_modules - engine_root_modules
    assert unexpected == set(), (
        f"increment 10 must add no module to the s19_app/ package root, "
        f"found unexpected {sorted(unexpected)}"
    )


def test_tc028_processing_libs_absent_from_pyproject() -> None:
    """bincopy / pya2l / crcmod are absent from pyproject.toml (LLR-012.4).

    Intent: TC-028 (c) — the deferred-logic guard extends to the dependency
    manifest. The handoff PLAN.md proposed adding bincopy / pya2l / crcmod;
    that proposal was rejected (C-2). No batch increment may have added them
    to ``pyproject.toml`` — neither to runtime nor to optional dependencies.
    """
    pyproject = (
        Path(__file__).resolve().parent.parent / "pyproject.toml"
    )
    text = pyproject.read_text(encoding="utf-8").lower()
    for lib in ("bincopy", "pya2l", "crcmod"):
        assert lib not in text, (
            f"{lib} must not appear in pyproject.toml (C-2 — rejected "
            f"deferred-logic dependency)"
        )


def test_tc028_patch_editor_renderer_invokes_no_patch_logic() -> None:
    """_compose_screen_patch wires no patch engine call (LLR-012.2/012.4).

    Intent: AST-inspect the ``_compose_screen_patch`` builder and assert it
    constructs only the ``PatchEditorPanel`` view shell — it calls no patch
    apply / undo / redo / engine helper.
    """
    import ast
    import inspect

    source = inspect.getsource(S19TuiApp._compose_screen_patch)
    tree = ast.parse(source.lstrip())
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    # The builder constructs only the view shell. batch-95 inc-003b/003c
    # (HLR-139/140) seated the 📂 Open-folder chip and the ? usage-help chip
    # in the header row through the shared shell helpers — all presentational
    # chrome: a chip press routes to the folder-open / window-help services,
    # never to the patch engine (engine routing lives in
    # on_patch_editor_panel_action_requested), so none of these calls invokes
    # patch apply / undo / redo / engine logic — the LLR-012.2/012.4 criterion
    # this test guards. The allowlist extends the same way inc-003d extended
    # the tc028 root-module census for segment_ops.py: the newer requirement
    # supersedes the invariant for these NAMED view-shell widgets, and the
    # guard still flags any OTHER unexpected call. (Both lanes carried this
    # extension — the RC-1 rebase resolution and C-25's official census —
    # deduped to one.)
    assert calls <= {
        "Button",
        "CdfxImportPanel",
        "Container",
        "Horizontal",
        "Label",
        "PatchEditorPanel",
        "WindowSection",
        "titled_header",
        "OpenFolderChip",
        "WindowHelpChip",
    }, (
        f"_compose_screen_patch must build only the view shell, "
        f"found calls {sorted(calls)}"
    )


def test_tc028_diff_renderer_invokes_no_diff_logic() -> None:
    """_compose_screen_diff wires no diff computation (LLR-012.3/012.4).

    Intent: AST-inspect the ``_compose_screen_diff`` builder and assert it
    constructs only the ``AbDiffPanel`` static placeholder — it calls no
    diff / compare / second-file-load helper.
    """
    import ast
    import inspect

    source = inspect.getsource(S19TuiApp._compose_screen_diff)
    tree = ast.parse(source.lstrip())
    calls = {
        node.func.id
        for node in ast.walk(tree)
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
    }
    assert calls <= {
        "Container",
        "WindowSection",
        "Label",
        "Static",
        "AbDiffPanel",
        "A2lComparePanel",
        "DiffHubHeader",
        "MacComparePanel",
        "FullCalComparePanel",
    }, (
        f"_compose_screen_diff must build only the view shell, "
        f"found calls {sorted(calls)}"
    )


def test_tc028_every_scaffold_screen_activates_without_error(
    tmp_path: Path,
) -> None:
    """All four rail screens activate without raising (LLR-012.4 / HLR-005).

    Intent: the Memory Map, Patch Editor, A2B Diff and Bookmarks rail screens
    each activate cleanly with no file loaded, never an error. The A2B Diff is
    now the completed panel (batch-09 I4, HLR-005) and carries its inline
    status line in place of the retired deferral notice; the Patch Editor is
    functional and carries its empty-state line (batch-07 E3b).
    """

    async def _drive() -> dict[str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        results: dict[str, bool] = {}
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            for key in ("map", "patch", "diff", "bookmarks"):
                try:
                    app.action_show_screen(key)
                    await pilot.pause()
                    results[key] = True
                except Exception:  # pragma: no cover - failure path
                    results[key] = False
            # The completed A2B Diff carries its inline status line; the Patch
            # Editor carries its empty-state line. The retired deferral notice
            # must be GONE (LLR-005.2 placeholder removal).
            markers_present = (
                bool(app.query("#diff_status"))
                and bool(app.query("#patch_doc_empty_state"))
                and not bool(app.query("#diff_deferral_notice"))
            )
        return {**results, "markers_present": markers_present}

    results = asyncio.run(_drive())
    for key in ("map", "patch", "diff", "bookmarks"):
        assert results[key], f"activating the {key} rail screen must not raise"
    assert results["markers_present"], (
        "the A2B Diff must carry its deferral marker and the Patch Editor "
        "its empty-state line"
    )


# ===========================================================================
# INCREMENT 11 — no-regression / behavior verification sweep


# ===========================================================================
#
# This block is the dedicated cross-cutting regression increment. It does NOT
# add or change any production behavior — it verdicts the batch:
#   - TC-011  — no pre-batch BINDINGS action becomes keyboard-unreachable;
#               the 1/2/3 -> rail remap is intended supersession (LLR-004.4).
#   - TC-029  — every new Direction B control is keyboard-reachable; the
#               command-bar input-focus suppression sub-case (LLR-013.1 /
#               LLR-004.5).
#   - TC-030  — the footer reflects the active screen's show=True bindings,
#               compared against the increment-1 keymap proposal (LLR-013.2).
#   - TC-031  — the engine / data-processing modules are behaviorally
#               unchanged vs the batch start (git diff classification —
#               LLR-014.1).
#   - TC-032  — the engine/parser/validation test files are unmodified vs
#               the batch start; the suite stays green (LLR-014.2).
# ---------------------------------------------------------------------------


# The pre-batch S19TuiApp.BINDINGS, captured verbatim from keymap-proposal.md
# §1.1 (the supersession baseline). Each tuple is (key, action). This is a
# frozen literal, NOT read back from the current BINDINGS, so the test can
# fail loudly if a pre-batch action silently loses its keyboard path.
_PRE_BATCH_BINDINGS: tuple[tuple[str, str], ...] = (
    ("l", "load_file"),
    ("r", "refresh_files"),
    ("o", "open_workarea"),
    ("s", "save_project"),
    ("p", "load_project"),
    ("j", "dump_a2l_json"),
    ("1", "view_main"),
    ("2", "view_alt"),
    ("3", "view_mac"),
    ("q", "quit"),
    ("plus", "page_next_context"),
    ("minus", "page_prev_context"),
    ("comma", "hex_page_prev"),
    ("period", "hex_page_next"),
)

# The engine / data-processing modules frozen by C-1 / LLR-014.1. color_policy
# is included per the increment-11 brief (the severity-color source of truth).
_ENGINE_PATHS: tuple[str, ...] = (
    "s19_app/core.py",
    "s19_app/hexfile.py",
    "s19_app/range_index.py",
    "s19_app/validation",
    # ``s19_app/tui/a2l.py`` UNFROZEN for batch-103 Inc 11 (A2L reader);
    # re-frozen by a separate post-merge PR.
    "s19_app/tui/mac.py",
    "s19_app/tui/color_policy.py",
)

# The engine/parser/validation test files that LLR-014.2 / AC-B2 require to
# pass with ZERO source modification vs the batch start.
_ENGINE_TEST_FILES: tuple[str, ...] = (
    "tests/test_core_srecord_validation.py",
    "tests/test_hexfile.py",
    "tests/test_range_index.py",
    "tests/test_validation_a2l.py",
    "tests/test_validation_engine.py",
    "tests/test_validation_mac.py",
    "tests/test_tui_a2l.py",
    "tests/test_tui_mac.py",
    "tests/test_color_policy_round_trip.py",
)


def _git(*args: str) -> str:
    """Run a read-only git command from the repo root and return stdout.

    Used by TC-031 / TC-032 to diff the working tree against ``main`` (the
    batch-start baseline). The repo root is the parent of ``tests/``.
    """
    repo_root = Path(__file__).resolve().parent.parent
    result = subprocess.run(
        ["git", *args],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    return result.stdout


def _palette_action_ids(app: S19TuiApp) -> set[str]:
    """Return the set of action ids reachable via the command palette."""
    return set(app.query_one(CommandBar).visible_palette_actions())


# ---------------------------------------------------------------------------
# TC-011 — no pre-batch binding becomes keyboard-unreachable;
#          1/2/3 remap is intended supersession (LLR-004.4)
# ---------------------------------------------------------------------------


def test_tc011_every_pre_batch_action_keeps_a_keyboard_path(tmp_path: Path) -> None:
    """Every pre-batch ``BINDINGS`` action is still reachable by keyboard.

    Intent: LLR-004.4 / AC-B6 — the Direction B restyle must not strand a
    single pre-batch action. For each action in the frozen pre-batch set,
    assert it is reachable either by a current key binding OR by a command-
    palette entry. The ``view_main`` / ``view_alt`` / ``view_mac`` actions
    are reachable through the ``show_screen`` rail actions on keys
    ``1``/``2``/``3`` (batch-101 Inc 12 removed their legacy-alias methods) —
    the supersession sub-case below verdicts that path explicitly.

    This test fails loudly if a future edit removes an action's binding
    without re-homing it on the palette: the pre-batch set is a frozen
    literal, so it cannot drift to match a shrunken ``BINDINGS``.
    """

    async def _drive() -> tuple[set[str], set[str], set[str]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            current_keys: set[str] = set()
            current_actions: set[str] = set()
            for binding in S19TuiApp.BINDINGS:
                if isinstance(binding, Binding):
                    current_keys.add(binding.key)
                    current_actions.add(binding.action)
                else:
                    current_keys.add(binding[0])
                    current_actions.add(binding[1])
            palette = _palette_action_ids(app)
        return current_keys, current_actions, palette

    current_keys, current_actions, palette = asyncio.run(_drive())

    # The Workspace / A2L / MAC screens behind the retired view_* actions are
    # reachable via the rail's show_screen actions (batch-101 Inc 12 removed
    # the legacy view_* alias methods).
    view_action_aliases = {
        "view_main": ("show_screen('workspace')",),
        "view_alt": ("show_screen('a2l')",),
        "view_mac": ("show_screen('mac')",),
    }

    for key, action in _PRE_BATCH_BINDINGS:
        if action in view_action_aliases:
            # Superseded: the underlying screen is reachable via the rail.
            candidates = view_action_aliases[action]
            reachable = (
                any(c in current_actions for c in candidates)
                or any(c in palette for c in candidates)
            )
            assert reachable, (
                f"pre-batch action '{action}' (key '{key}') lost every "
                f"keyboard path after the 1/2/3 -> rail supersession"
            )
            continue
        # Non-superseded pre-batch actions keep a direct binding or palette
        # entry; the exact key may change but a keyboard path must remain.
        reachable = action in current_actions or action in palette
        assert reachable, (
            f"pre-batch action '{action}' (originally key '{key}') became "
            f"keyboard-unreachable — no binding and no palette entry"
        )


def test_tc011_supersession_recorded_not_a_regression(tmp_path: Path) -> None:
    """The 1/2/3 -> rail remap and ``#view_bar`` removal are designed changes.

    Intent: LLR-004.4 supersession sub-case (Q-04) — assert the remap is
    *intended supersession*: (a) keys ``1``/``2``/``3`` now activate the
    Workspace / A2L Explorer / MAC View rail screens; (b) the underlying
    screens stay keyboard-reachable on those same keys; (c) the ``#view_bar``
    button bar is gone (its three view-toggle buttons no longer exist in the
    widget tree). A lost action would fail TC-011's reachability test above;
    this test records that the *change of meaning* is the design.
    """

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            # (a) keys 1/2/3 are bound to the rail show_screen actions.
            digit_actions: dict[str, str] = {}
            for binding in S19TuiApp.BINDINGS:
                key = binding.key if isinstance(binding, Binding) else binding[0]
                action = (
                    binding.action if isinstance(binding, Binding) else binding[1]
                )
                if key in ("1", "2", "3"):
                    digit_actions[key] = action
            # (b) pressing 1/2/3 actually swaps to the right screen.
            await pilot.press("3")
            await pilot.pause()
            mac_visible = "hidden" not in app.query_one("#screen_mac").classes
            await pilot.press("1")
            await pilot.pause()
            workspace_visible = (
                "hidden" not in app.query_one("#screen_workspace").classes
            )
            # (c) the retired #view_bar surface is gone from the tree.
            view_bar_present = bool(app.query("#view_bar"))
        return {
            "digit_actions": digit_actions,
            "mac_visible": mac_visible,
            "workspace_visible": workspace_visible,
            "view_bar_present": view_bar_present,
        }

    result = asyncio.run(_drive())
    assert result["digit_actions"] == {
        "1": "show_screen('workspace')",
        "2": "show_screen('a2l')",
        "3": "show_screen('mac')",
    }, "keys 1/2/3 must be remapped to the rail show_screen actions"
    assert result["mac_visible"], "key '3' must activate the MAC View rail screen"
    assert result["workspace_visible"], (
        "key '1' must activate the Workspace rail screen"
    )
    assert not result["view_bar_present"], (
        "the pre-batch #view_bar button bar must be removed (intended "
        "Direction B supersession, A-07 / LLR-004.4)"
    )


# ---------------------------------------------------------------------------
# TC-029 — every new Direction B control is keyboard-reachable;
#          input-focus suppression sub-case (LLR-013.1 / LLR-004.5)
# ---------------------------------------------------------------------------


def test_tc029_rail_items_reachable_by_keyboard(tmp_path: Path) -> None:
    """Every rail item (a new Direction B control) responds to its key.

    Intent: LLR-013.1 — the activity rail is mouse-clickable; it must also
    be fully keyboard-driven. Pressing each of keys ``1``-``9`` then ``0``
    (the ten digit-bound screens; keys 1-9 exhausted) activates the matching
    rail screen and moves the single active marker, with no mouse. Batch-94:
    the Check Editor is keyboard-reachable through its own ``=`` binding
    (asserted by ``test_tc001_equals_sign_routes_check_editor_screen``) —
    the digit row was exhausted at 10 surfaces (R-1).
    """

    async def _drive() -> list[tuple[str, str, str]]:
        app = S19TuiApp(base_dir=tmp_path)
        seen: list[tuple[str, str, str]] = []
        async with app.run_test() as pilot:
            await pilot.pause()
            for key, screen_key in zip(RAIL_KEYS_IN_ORDER, DIGIT_SCREEN_KEYS):
                await pilot.press(key)
                await pilot.pause()
                visible = _visible_screens(app)
                active = app.query_one(Rail).active_key
                seen.append(
                    (screen_key, visible[0] if visible else "", active)
                )
        return seen

    seen = asyncio.run(_drive())
    for screen_key, visible_id, active in seen:
        assert visible_id == f"screen_{screen_key}", (
            f"key for '{screen_key}' must activate that screen via keyboard"
        )
        assert active == screen_key, (
            f"the rail active marker must follow the keyboard activation "
            f"of '{screen_key}'"
        )


# batch-79 Inc-9: the two tc029 nodes below are RE-POINTED off the command
# bar onto the active screen's own inputs (LLR-119.1). They are in a file
# Inc-9 did NOT declare -- the spec's file set says app.py + test_tui_commandbar.py.
# Recorded as a deviation rather than taken silently: HANDOFF section 4 already
# warned that Lane 1's blast radius is 6 test files, not 3, and this is that.
def test_tc029_command_bar_inputs_reachable_by_keyboard(tmp_path: Path) -> None:
    """Find, go-to and the palette are keyboard-reachable with no mouse.

    Intent: LLR-013.1 — ``/`` (find), ``g`` (go-to) and ``ctrl+k`` (palette)
    each reach their surface without the mouse.

    batch-79 Inc-11: the DOCSTRING is corrected; the assertions were already
    correct. **Inc-9 re-pointed this node** (`ae71bd6`, and the comment
    directly above says so): the assertions moved from `#find_input` /
    `#cmdbar_goto_input` — the command bar's ids, which `HLR-118` deletes — to
    `#search_input` / `#goto_input`, the workspace's own. What Inc-9 left
    behind was this docstring, which went on describing "the three command-bar
    surfaces" after two of the three were gone.

    So the lag was prose-only, and it is the batch's signature shape at its
    smallest: the mechanism moved, the sentence beside it did not. The surface
    covered here is the workspace's; the 3-owning-screen contract is
    `AT-B78-04`'s.
    """

    async def _drive() -> tuple[str, str, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            app.set_focus(None)
            await pilot.press("slash")
            await pilot.pause()
            find_focus = app.focused.id if app.focused else ""
            app.set_focus(None)
            await pilot.press("g")
            await pilot.pause()
            goto_focus = app.focused.id if app.focused else ""
            app.set_focus(None)
            await pilot.press("ctrl+k")
            await pilot.pause()
            palette_open = app.query_one(CommandBar).palette_is_open
        return find_focus, goto_focus, palette_open

    find_focus, goto_focus, palette_open = asyncio.run(_drive())
    assert find_focus == "search_input", "'/' must focus the find input"
    assert goto_focus == "goto_input", "'g' must focus the go-to input"
    assert palette_open, "'ctrl+k' must open the command palette"


def test_tc029_density_toggle_reachable_by_keyboard(tmp_path: Path) -> None:
    """The density toggle (a new control) responds to ``ctrl+d``.

    Intent: LLR-013.1 — density is a Direction B control with no mouse
    affordance; ``ctrl+d`` must drive it. Pressing it flips the density
    class on the workspace body.
    """

    async def _drive() -> tuple[bool, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            body = app.query_one("#workspace_body")
            before_compact = "density-compact" in body.classes
            await pilot.press("ctrl+d")
            await pilot.pause()
            after_compact = "density-compact" in body.classes
        return before_compact, after_compact

    before_compact, after_compact = asyncio.run(_drive())
    assert before_compact != after_compact, (
        "'ctrl+d' must toggle the density class on the workspace body"
    )


def test_tc029_single_keys_suppressed_during_input_focus(tmp_path: Path) -> None:
    """While a command-bar input is focused, single-key bindings do not fire.

    Intent: LLR-004.5 / OQ-12 — the input-focus suppression sub-case of
    TC-029. With the find input focused, pressing ``g``, a digit ``1``-``8``
    and a punctuation paging key (``period``) must route those keystrokes
    into the input as text — go-to focus must not be taken, the active rail
    screen must not change, and no paging action may fire. Once the input
    loses focus, the single-key bindings resume.
    """

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test() as pilot:
            await pilot.pause()
            app.set_focus(None)
            await pilot.press("slash")
            await pilot.pause()
            find_input = app.query_one("#search_input", Input)
            find_input.value = ""
            start_screen = _visible_screens(app)
            for key in ("g", "7", "period"):
                await pilot.press(key)
            await pilot.pause()
            typed = find_input.value
            focus_during = app.focused.id if app.focused else ""
            screen_during = _visible_screens(app)
            # Suppression must end once the input loses focus.
            app.set_focus(None)
            await pilot.press("3")
            await pilot.pause()
            screen_after = _visible_screens(app)
        return {
            "typed": typed,
            "focus_during": focus_during,
            "screen_during": screen_during,
            "start_screen": start_screen,
            "screen_after": screen_after,
        }

    result = asyncio.run(_drive())
    # The g / digit / punctuation keys are inserted as text, not fired.
    assert result["typed"] == "g7.", (
        f"single keys must be routed into the focused find input as text, "
        f"got {result['typed']!r}"
    )
    assert result["focus_during"] == "search_input", (
        "'g' must NOT steal focus to the go-to input while find is focused"
    )
    assert result["screen_during"] == result["start_screen"], (
        "a digit key must NOT change the active rail screen while a "
        "command-bar input is focused"
    )
    # Once focus is released, the binding resumes — '3' activates MAC View.
    assert result["screen_after"] == ["screen_mac"], (
        "single-key bindings must resume once the command-bar input loses "
        "focus"
    )


# ---------------------------------------------------------------------------
# TC-030 — the bottom key bar reflects the active screen
#          (LLR-013.2, superseded by batch-97 HLR-150 — LED-2026-10-19-batch-97.10)
# ---------------------------------------------------------------------------
#
# Named supersession (batch-97 Inc-8, PC-25). These four nodes pinned the
# one-row Footer set of the increment-1 keymap-proposal.md: a global footer set
# ``ctrl+k ctrl+d ctrl+l ctrl+s slash g q`` on every screen and the paging
# dispatchers ``period comma plus minus`` on Workspace / A2L / MAC / Issues.
# batch-02 LLR-013.2 and keymap-proposal.md §2–§3 are SUPERSEDED by the
# two-row key bar (HLR-150): row 1 carries the global keys
# ``^k ^d ^l ^s x ? q`` + the palette on every window, and row 2 the window's
# own keys from ``window_help.WINDOW_KEYS`` — ``/`` and ``g`` only where a
# find / go-to input exists (Workspace, A2L, MAC), ``,`` ``.`` only on
# Workspace, ``+`` ``-`` on A2L and MAC, PgDn / PgUp on Issues. The nodes now
# read the painted key bar (the compositor strips), never ``active_bindings``.
# ---------------------------------------------------------------------------

#: Row 1 of the key bar — curated 7 globals (Batch U1 Inc 4, E0 R2 / R-U1.18).
_GLOBAL_FOOTER_KEYS: frozenset[str] = frozenset({"^k", "^d", "^l", "^s", "x", "?", "q"})

#: The per-window paging keys of the superseded keymap §3, as row 2 paints
#: them now (HLR-150 / D28): each screen's paging keys and nowhere else.
_PAGING_BY_SCREEN: dict[str, frozenset[str]] = {
    "workspace": frozenset({",", "."}),
    "a2l": frozenset({"+", "-"}),
    "mac": frozenset({"+", "-"}),
    "issues": frozenset({"pgdn", "pgup"}),
}
_PAGING_KEYS: frozenset[str] = frozenset().union(*_PAGING_BY_SCREEN.values())


def _shown_footer_keys(app: S19TuiApp) -> list[set[str]]:
    """The keys painted on each key-bar row (the first word of each token)."""
    import re

    from tests.b97_probes import painted_rows

    rows = []
    for row in app.query("#key_bar KeyRow"):
        text = painted_rows(app, row)[0]
        keys = set()
        for token in re.split(r" {2,}", text.strip()):
            for lead in ("· go ", "go "):
                if token.startswith(lead):
                    token = token[len(lead):]
            keys.add(token.split(" ", 1)[0])
        rows.append(keys)
    return rows


async def _key_bars_per_screen(tmp_path: Path) -> dict[str, list[set[str]]]:
    from tests.b97_probes import settle

    app = S19TuiApp(base_dir=tmp_path)
    bars: dict[str, list[set[str]]] = {}
    async with app.run_test(size=(220, 60)) as pilot:
        await settle(pilot)
        for screen_key in SCREEN_KEYS:
            app.action_show_screen(screen_key)
            await settle(pilot, 3)
            bars[screen_key] = _shown_footer_keys(app)
    return bars


def test_tc030_global_footer_set_present_on_every_screen(tmp_path: Path) -> None:
    """Row 1 of the key bar is the global set on every rail screen.

    Intent: the keys that act everywhere are always visible, whatever the
    window (HLR-150 / LLR-150.2, superseding LLR-013.2's global footer set):
    row 1 paints exactly ``^k ^d ^l ^s x ? q ^p`` on each of the twelve rail
    screens, and ``/`` / ``g`` — no longer global — are painted (on row 2)
    exactly where a find / go-to input exists.
    """
    bars = asyncio.run(_key_bars_per_screen(tmp_path))
    for screen_key, rows in bars.items():
        assert len(rows) == 2, f"screen '{screen_key}' has a two-row key bar"
        assert rows[0] == _GLOBAL_FOOTER_KEYS, (screen_key, sorted(rows[0]))
        has_find = {"/", "g"} <= rows[1]
        assert has_find == (screen_key in {"workspace", "a2l", "mac"}), (screen_key, sorted(rows[1]))


def test_tc030_per_screen_paging_bindings_in_footer(tmp_path: Path) -> None:
    """Each screen's paging keys are painted on its row 2 and nowhere else.

    Intent: a paging key is shown where it pages something (HLR-150 / D28,
    superseding keymap §3's constant dispatchers): ``, .`` on Workspace,
    ``+ -`` on A2L and MAC, PgDn / PgUp on Issues; no other screen paints any
    of them, because there they would page a hidden view or nothing.
    """
    bars = asyncio.run(_key_bars_per_screen(tmp_path))
    for screen_key, rows in bars.items():
        painted = (rows[0] | rows[1]) & _PAGING_KEYS
        expected = _PAGING_BY_SCREEN.get(screen_key, frozenset())
        assert painted == expected, (screen_key, sorted(painted), sorted(expected))


def test_tc030_footer_updates_and_reflects_active_screen(tmp_path: Path) -> None:
    """The key bar is live: row 2 follows the active screen.

    Intent: the bottom bar shows the *current* screen's keys and updates on a
    screen change (LLR-013.2's acceptance, now HLR-150): no ``Footer`` is
    mounted, ``#key_bar`` is, row 1 is the same on every screen, and row 2
    starts with the active screen's name after each switch.
    """
    import re

    from textual.widgets import Footer

    from tests.b97_probes import painted_rows, settle

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        tags: dict[str, str] = {}
        async with app.run_test(size=(220, 60)) as pilot:
            await settle(pilot)
            mounted = (len(app.query(Footer)), len(app.query("#key_bar")))
            for screen_key in SCREEN_KEYS:
                app.action_show_screen(screen_key)
                await settle(pilot, 3)
                row = painted_rows(app, app.query_one("#key_bar_window"))[0]
                tags[screen_key] = re.split(r" {2,}", row.strip())[0]
        from textual.binding import Binding

        bindings = [b if isinstance(b, Binding) else Binding(*b) for b in S19TuiApp.BINDINGS]
        names = {
            key: next(b.description for b in bindings if b.action == f"show_screen('{key}')")
            for key in SCREEN_KEYS
        }
        return mounted, tags, names

    mounted, tags, names = asyncio.run(_drive())
    assert mounted == (0, 1), f"(Footer, key bar) mounted: {mounted}"
    assert tags == names, (tags, names)


def test_tc030_operations_binding_shown_in_footer(tmp_path: Path) -> None:
    """The Operations view's ``x`` binding is discoverable on every screen.

    Intent: AC "x/Operations is footer-discoverable" — now row 1
    of the key bar: ``x Operations`` is painted on every rail screen (AC-1),
    labelled with the binding's description ``Operations`` (AC-2).
    """
    import re

    from tests.b97_probes import painted_rows, settle

    async def _drive():
        app = S19TuiApp(base_dir=tmp_path)
        rows: dict[str, list[str]] = {}
        async with app.run_test(size=(220, 60)) as pilot:
            await settle(pilot)
            for screen_key in SCREEN_KEYS:
                app.action_show_screen(screen_key)
                await settle(pilot, 3)
                text = painted_rows(app, app.query_one("#key_bar_global"))[0]
                rows[screen_key] = re.split(r" {2,}", text.strip())
        return rows

    for screen_key, tokens in asyncio.run(_drive()).items():
        assert "x Operations" in tokens, (screen_key, tokens)


# ---------------------------------------------------------------------------
# TC-031 — the engine / data-processing modules are behaviorally unchanged
#          vs the batch start (git diff classification — LLR-014.1)
# ---------------------------------------------------------------------------


def test_tc031_engine_modules_have_no_diff_vs_main(tmp_path: Path) -> None:
    """The engine / data-processing modules show zero diff vs ``main``.

    Intent: LLR-014.1 / C-1 — the parse/validate engine is frozen for this
    view-only batch. ``git diff --stat main`` over ``core.py``,
    ``hexfile.py``, ``range_index.py``, ``validation/``, ``tui/a2l.py``,
    ``tui/mac.py`` and ``tui/color_policy.py`` must be empty. An empty diff
    is the strongest possible verdict for the cosmetic-only rubric (Q-11):
    there are zero changed lines, so there is trivially no logic, constant
    or signature change.

    If a future increment touches an engine module — even cosmetically —
    this test fails and forces the change to be classified by hand against
    the rubric (whitespace/comment/import-order = cosmetic; logic/constant/
    signature = a violation) rather than slipping through silently.
    """
    diff_stat = _git("diff", "--stat", "main", "--", *_ENGINE_PATHS)
    assert diff_stat.strip() == "", (
        "the engine / data-processing modules must be byte-identical to "
        f"the batch start (main); git diff --stat reported:\n{diff_stat}"
    )


def test_tc031_engine_modules_have_no_name_only_diff_vs_main(tmp_path: Path) -> None:
    """No engine module file appears in ``git diff --name-only main``.

    Intent: LLR-014.1 — a second, independent check that no file under the
    frozen engine surface was modified, added or deleted relative to the
    batch start. ``--stat`` (the test above) and ``--name-only`` (here)
    cross-check each other so a formatting quirk in one cannot mask a real
    change.
    """
    names = _git("diff", "--name-only", "main", "--", *_ENGINE_PATHS)
    changed = [line for line in names.splitlines() if line.strip()]
    assert changed == [], (
        f"engine / data-processing files changed vs the batch start: "
        f"{changed} — C-1 / LLR-014.1 freezes these modules"
    )


def test_tc031_engine_imports_still_resolve(tmp_path: Path) -> None:
    """The frozen engine modules still import cleanly.

    Intent: LLR-014.1 corroboration — a zero diff already proves behavioral
    identity, but importing each frozen module confirms the surrounding
    view-layer changes did not break the engine's import graph (a broken
    import would be a behavioral regression even with an unchanged file).
    """
    import importlib

    for module_name in (
        "s19_app.core",
        "s19_app.hexfile",
        "s19_app.range_index",
        "s19_app.validation.engine",
        "s19_app.validation.rules",
        "s19_app.validation.model",
        "s19_app.tui.a2l",
        "s19_app.tui.mac",
        "s19_app.tui.color_policy",
    ):
        module = importlib.import_module(module_name)
        assert module is not None, f"frozen engine module {module_name} failed to import"


# ---------------------------------------------------------------------------
# TC-032 — the engine/parser/validation test files are unmodified vs the
#          batch start; the suite stays green (LLR-014.2)
# ---------------------------------------------------------------------------


def test_tc032_engine_test_files_unmodified_vs_main(tmp_path: Path) -> None:
    """The engine/parser/validation test files are byte-identical to ``main``.

    Intent: LLR-014.2 / AC-B2 — the no-regression contract requires the
    engine/parser/validation tests to pass with ZERO source modification.
    This asserts none of those test files appears in ``git diff --name-only
    main`` — they were not edited by the batch. The UI test files
    (``test_tui_app.py``, ``test_tui_directionb.py``, …) are intentionally
    excluded: LLR-014.2 explicitly permits updating UI tests to the new
    layout (without weakening intent).
    """
    names = _git("diff", "--name-only", "main", "--", *_ENGINE_TEST_FILES)
    changed = [line for line in names.splitlines() if line.strip()]
    assert changed == [], (
        f"engine/parser/validation test files were modified vs the batch "
        f"start: {changed} — LLR-014.2 / AC-B2 require zero modification to "
        f"these files"
    )


def test_tc032_no_engine_test_function_is_skipped(tmp_path: Path) -> None:
    """No engine/parser/validation test is decorated to skip silently.

    Intent: LLR-014.2 / rule 12 ("fail loud") — 'the suite passes' is wrong
    if an engine test was quietly turned off. This statically scans the
    engine/parser/validation test files for ``@pytest.mark.skip`` /
    ``skipif`` decorators; the pre-batch baseline has none, so any
    appearance would mean a regression was hidden behind a skip.

    Note: ``xfail`` is allowed — the batch baseline carries 3 documented
    ``xfailed`` cases; only outright ``skip`` of an engine test is a
    no-regression violation here.
    """
    repo_root = Path(__file__).resolve().parent.parent
    offenders: list[str] = []
    for rel in _ENGINE_TEST_FILES:
        path = repo_root / rel
        if not path.exists():
            continue
        text = path.read_text(encoding="utf-8")
        for marker in ("@pytest.mark.skip", "pytest.mark.skipif", "pytest.skip("):
            if marker in text:
                offenders.append(f"{rel}: {marker}")
    assert offenders == [], (
        f"engine/parser/validation tests must not be skipped — found "
        f"skip markers: {offenders}"
    )


def test_tc032_directionb_tests_do_not_monkeypatch_engine_functions() -> None:
    """The Direction B test suite never monkeypatches an engine function.

    Intent: LLR-014.2 corroboration — the increment-11 / Direction B tests
    are view-layer tests. Importing an engine dataclass (``LoadedFile`` is
    built from ``S19File`` / ``ValidationIssue`` constructors in some
    fixtures) is legitimate read-only fixture construction. What would
    *invalidate* the no-regression argument is a view test that
    ``monkeypatch``-es an engine parse/validate function and then asserts
    behavior — that would test a fake engine, not the real one.

    This statically scans the Direction B test files for
    ``monkeypatch.setattr`` calls whose first argument targets a frozen
    engine module (``s19_app.core`` / ``hexfile`` / ``range_index`` /
    ``validation``). The pre-batch baseline has none; any appearance would
    mean a view test silently swapped out engine behavior.
    """
    import ast

    repo_root = Path(__file__).resolve().parent.parent
    engine_targets = ("core", "hexfile", "range_index", "validation")
    offenders: list[str] = []
    for rel in ("tests/test_tui_directionb.py", "tests/test_tui_commandbar.py"):
        path = repo_root / rel
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if not isinstance(node, ast.Call):
                continue
            func = node.func
            # Match `monkeypatch.setattr(...)` calls.
            if not (
                isinstance(func, ast.Attribute)
                and func.attr == "setattr"
                and isinstance(func.value, ast.Name)
                and func.value.id == "monkeypatch"
            ):
                continue
            target = ast.unparse(node.args[0]) if node.args else ""
            if any(f"s19_app.{t}" in target for t in engine_targets):
                offenders.append(f"{rel}: monkeypatch.setattr({target}, ...)")
    assert offenders == [], (
        f"Direction B view-layer tests must not monkeypatch frozen engine "
        f"functions: {offenders}"
    )


# ---------------------------------------------------------------------------
# (sections-label) — Data Sections range label two-line wrap.
#
# The fixed 22-column ``#ws_left`` pane clipped the old single-line range
# label ``0x{start:08X} - 0x{end-1:08X} ({size} bytes)`` (~33 chars), so the
# end address + size fell off. ``update_sections`` (app.py) now emits a
# two-line label — start on line 1, ``– <end>  <size>B`` on line 2 — and the
# sibling MAC out-of-range label gets the same treatment. These tests pin the
# rendered text through the mounted ``Label.content`` (the same accessor the
# existing ``#hex_view`` tests read), which preserves the newline.
#
#   AC-1 -> test_sections_label_shows_end_address_not_clipped (gate)
#   AC-2 -> test_sections_label_two_line_format
#   AC-3 -> test_mac_out_of_range_label_full_address
#   AC-4 -> test_sections_item_data_and_colour_preserved (regression)
# ---------------------------------------------------------------------------

# A range whose single-line label is far wider than the 22-col left pane —
# start 0x80302040, end-exclusive 0x80302080 (so end token = 0x8030207F).
_WIDE_RANGE_START = 0x80302040
_WIDE_RANGE_END = 0x80302080  # exclusive; size = 64
_WIDE_RANGE_END_TOKEN = f"0x{_WIDE_RANGE_END - 1:08X}"  # 0x8030207F
_WIDE_RANGE_START_TOKEN = f"0x{_WIDE_RANGE_START:08X}"  # 0x80302040


def _install_wide_range_loaded_file(app: "S19TuiApp", tmp_path: Path) -> LoadedFile:
    """Seed a ``LoadedFile`` with one wide, valid range as ``current_file``.

    The range is chosen so its single-line label exceeds the fixed 22-column
    ``#ws_left`` pane — the pre-change format clipped the end address.
    """
    loaded = LoadedFile(
        path=tmp_path / "wide.s19",
        file_type="s19",
        mem_map={_WIDE_RANGE_START: 0x11},
        row_bases=[_WIDE_RANGE_START],
        ranges=[(_WIDE_RANGE_START, _WIDE_RANGE_END)],
        range_validity=[True],
        errors=[],
        a2l_path=None,
        a2l_data=None,
    )
    app.current_file = loaded
    return loaded


def _first_section_label_text(app: "S19TuiApp") -> str:
    """Return the rendered text of the first ``#sections_list`` item's Label."""
    from textual.widgets import Label, ListView

    sections = app.query_one("#sections_list", ListView)
    label = sections.children[0].query_one(Label)
    return str(label.content)


def test_sections_label_shows_end_address_not_clipped(tmp_path: Path) -> None:
    """AC-1 (gate): the end address is placed so it is NOT clipped by the pane.

    Intent: a range wider than the 22-col ``#ws_left`` pane clipped its END
    address under the old single-line ``0x<start> - 0x<end> (<size> bytes)``
    format — the end trailed the start on one physical line past the pane edge.
    The fix moves the end onto its own line. This test observes the discriminator
    that actually stops the clipping: the end token ``0x8030207F`` must appear on
    a rendered line AFTER the start token's line — never trailing it on the same
    line. On the old single-line format everything is one line, so the end never
    lands on a later line and this gate FAILS; on the two-line wrap it PASSES.
    (Verified to genuinely gate: reverting to the single-line format fails this.)
    """

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_wide_range_loaded_file(app, tmp_path)
            app.update_sections()
            await pilot.pause()
            return _first_section_label_text(app)

    text = asyncio.run(_drive())
    lines = text.split("\n")
    assert _WIDE_RANGE_END_TOKEN in text, (
        f"the range label must contain the end address {_WIDE_RANGE_END_TOKEN!r}; "
        f"rendered text was {text!r}"
    )
    start_line = next(
        i for i, line in enumerate(lines) if _WIDE_RANGE_START_TOKEN in line
    )
    end_on_later_line = any(
        _WIDE_RANGE_END_TOKEN in line
        for i, line in enumerate(lines)
        if i > start_line
    )
    assert end_on_later_line, (
        f"the end address {_WIDE_RANGE_END_TOKEN!r} must render on a line AFTER "
        f"the start line (so the narrow pane cannot clip it); the old single-line "
        f"format trails it on the start line. Rendered lines were {lines!r}"
    )


def test_sections_label_two_line_format(tmp_path: Path) -> None:
    """AC-2: the range item renders two lines with both start and end tokens.

    Intent: the fix is Variant A (two-line wrap) — start address on line 1,
    ``– <end>  <size>B`` on line 2. Assert the rendered label text contains a
    newline AND both the start and end address tokens, so the whole range
    stays readable in the narrow pane without a layout/width change.
    """

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_wide_range_loaded_file(app, tmp_path)
            app.update_sections()
            await pilot.pause()
            return _first_section_label_text(app)

    text = asyncio.run(_drive())
    assert "\n" in text, (
        f"the range label must render two lines (contain a newline); "
        f"rendered text was {text!r}"
    )
    assert _WIDE_RANGE_START_TOKEN in text, (
        f"line 1 must carry the start token {_WIDE_RANGE_START_TOKEN!r}; "
        f"rendered text was {text!r}"
    )
    assert _WIDE_RANGE_END_TOKEN in text, (
        f"line 2 must carry the end token {_WIDE_RANGE_END_TOKEN!r}; "
        f"rendered text was {text!r}"
    )


def test_mac_out_of_range_label_full_address(tmp_path: Path) -> None:
    """AC-3: a MAC out-of-range item renders the full 0x{address:08X}.

    Intent: the sibling ``MAC out-of-range @ 0x{address:08X}`` label (~29 chars)
    also clipped in the 22-col pane. It gets the same two-line treatment. The
    out-of-range address is fed through the exact seam ``update_sections``
    consumes (its ``precomputed_out_of_range`` argument), so the assertion runs
    over the real render path. The full address token must be present.
    """
    from textual.widgets import Label, ListView

    oor_address = 0x80302040

    async def _drive() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_wide_range_loaded_file(app, tmp_path)
            app.update_sections(precomputed_out_of_range=[oor_address])
            await pilot.pause()
            sections = app.query_one("#sections_list", ListView)
            # The MAC out-of-range item follows the range item(s); find the one
            # carrying the MAC label by its content marker.
            texts = [
                str(item.query_one(Label).content)
                for item in sections.children
            ]
            return next(t for t in texts if "MAC out-of-range" in t)

    text = asyncio.run(_drive())
    assert f"0x{oor_address:08X}" in text, (
        f"the MAC out-of-range label must show the full address "
        f"0x{oor_address:08X}; rendered text was {text!r}"
    )
    # The consistency fix wraps the MAC label too: address on its own line, so
    # the ~29-char single line cannot clip it in the 22-col pane.
    assert "\n" in text and f"0x{oor_address:08X}" in text.split("\n")[-1], (
        f"the MAC out-of-range label must place the address on its own line "
        f"(two-line wrap); rendered text was {text!r}"
    )


def test_sections_item_data_and_colour_preserved(tmp_path: Path) -> None:
    """AC-4 (regression): the (start, end) payload and sev-* colour survive.

    Intent: the relabel must not disturb the selection payload or the colour
    class — ``ListItem.data`` must still be ``(start, end)`` (drives the hex
    jump on select) and the Label must still carry the ``css_class_for_severity``
    class (here ``sev-ok`` for a valid range). A Pilot select of the item must
    still drive the hex view (focus moves onto the hex pane region).
    """
    from textual.widgets import Label, ListView

    from s19_app.tui.color_policy import css_class_for_severity
    from s19_app.validation.model import ValidationSeverity

    ok_class = css_class_for_severity(ValidationSeverity.OK)

    async def _drive() -> tuple[object, bool]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_wide_range_loaded_file(app, tmp_path)
            app.update_sections()
            await pilot.pause()
            sections = app.query_one("#sections_list", ListView)
            item = sections.children[0]
            label = item.query_one(Label)
            has_class = label.has_class(ok_class)
            return item.data, has_class

    data, has_class = asyncio.run(_drive())
    assert data == (_WIDE_RANGE_START, _WIDE_RANGE_END), (
        f"the range item must still carry its (start, end) selection payload; "
        f"got {data!r}"
    )
    assert has_class, (
        f"the range Label must still carry the {ok_class!r} colour class"
    )


# ===========================================================================
# batch-28 (R-TUI-042) — Increment 1: US-038 A2L Explorer table polish
# ===========================================================================
#
# LLR-042.1 (verify-not-build): A2L rows scroll INSIDE the `#a2l_tags_list`
# DataTable so its column header stays fixed — the Textual DataTable default;
# AT-038a / TC-042.1 drive a REAL `pagedown` and assert the table (not an outer
# container) actually scrolled.  LLR-042.2 (build): the tags pane carries the
# queryable `density-compact` class + the DataTable renders `cell_padding=0`;
# the per-row `_severity_style` colouring and paging path stay unchanged and
# cells stay `rich.text.Text` (no markup flip — batch-27 B-1 guard).
#
# NOTE (surface fact, re-verified against `S19TuiApp.BINDINGS` at batch-79
# Inc-11 — executed: key '2' -> "show_screen('a2l')" desc 'A2L Explorer',
# key '3' -> "show_screen('mac')" desc 'MAC View'): the A2L Explorer rail
# screen is bound to key "2" (`show_screen('a2l')`); "3" is MAC View. The
# requirement draft's `press("3")` names the wrong surface, so these ATs drive
# the real A2L key, "2".
#
# case_01 carries only 3 A2L tags — too few to overflow the pane — so AT-038a /
# TC-042.1 render a windowful of the case_01 enriched tag repeated through the
# real `update_a2l_tags_view` renderer (all 180 < the default page_size 200, so
# one page mounts) purely to give the table something to scroll; the scroll
# itself is the real mechanism under test (C-16).


def _a2l_enriched_case_01(app: S19TuiApp) -> list[dict]:
    """Return the case_01 enriched A2L tag dicts through the real pipeline.

    Runs `_compute_a2l_enriched_tags` + `_refresh_a2l_filtered_tags` so the
    dicts carry every field `_build_a2l_table_cells` / `_a2l_tag_row_severity`
    read — no hand-built tag shapes.
    """
    app.a2l_tags_filter_mode = "all"
    app.a2l_tags_filter_field = "name"
    app.a2l_tags_filter_text = ""
    app._compute_a2l_enriched_tags()
    app._refresh_a2l_filtered_tags(preserve_anchor=False)
    return list(app._a2l_filtered_tags)


def test_at_038a_a2l_table_owns_scroll_header_fixed(tmp_path: Path) -> None:
    """AT-038a / TC-042.1 / LLR-042.1: a REAL pagedown scrolls the A2L
    DataTable while its header stays fixed.

    Intent: LLR-042.1 is verify-not-build — the fixed column header is the
    Textual DataTable default *because the DataTable itself owns row scrolling*.
    This must be observed, not assumed: navigate to A2L via the real "2" key,
    fill the table past the pane height, focus it, drive a REAL `pagedown`, and
    assert the DataTable's `scroll_offset.y` actually advanced (> 0) while
    `show_header` stays True with a rendered column label. A tautology (columns
    always present) could not fail; a table whose whole body scrolled away —
    losing the header — would fail the scroll-owner check in TC-042.1.
    """
    from textual.widgets import DataTable

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            base_tags = _a2l_enriched_case_01(app)
            assert base_tags, "case_01 must enrich at least one A2L tag"
            big = (base_tags * 60)[:180]  # < page_size 200 → one mounted page
            await pilot.press("2")  # real A2L rail key (NOT "3" = MAC)
            await pilot.pause()
            app.update_a2l_tags_view(big)
            await pilot.pause()
            table = app.query_one("#a2l_tags_list", DataTable)
            table.focus()
            await pilot.pause()
            before = table.scroll_offset.y
            await pilot.press("pagedown")
            await pilot.pause()
            return {
                "before": before,
                "after": table.scroll_offset.y,
                "show_header": table.show_header,
                "column_labels": [c.label.plain for c in table.columns.values()],
                # scroll owner: outer containers must NOT scroll (header fixed).
                "pane_scroll_y": app.query_one("#a2l_tags_pane").scroll_offset.y,
                "screen_scroll_y": app.query_one("#screen_a2l").scroll_offset.y,
                "row_count": table.row_count,
            }

    r = asyncio.run(_drive())
    assert r["row_count"] == 180, (
        f"expected a full mounted page of 180 rows, got {r['row_count']}"
    )
    assert r["after"] > r["before"], (
        "a real pagedown must scroll the A2L DataTable rows: "
        f"scroll_offset.y went {r['before']} -> {r['after']}"
    )
    assert r["show_header"] is True, "the A2L column header must stay shown on scroll"
    assert any(label.strip() for label in r["column_labels"]), (
        f"the fixed header must render at least one column label; "
        f"got {r['column_labels']!r}"
    )
    # TC-042.1: the DataTable — not an outer container — owns row scrolling, so
    # the header cannot scroll away with the body.
    assert r["pane_scroll_y"] == 0 and r["screen_scroll_y"] == 0, (
        "row scrolling must be owned by the #a2l_tags_list DataTable, not an "
        f"outer container (pane_y={r['pane_scroll_y']}, "
        f"screen_y={r['screen_scroll_y']})"
    )


def test_at_038b_a2l_pane_carries_density_compact_class(tmp_path: Path) -> None:
    """AT-038b / LLR-042.2: the A2L tags pane carries the queryable
    `density-compact` class after load.

    Intent: the compact-density polish is observable as a queryable class on the
    A2L container (mirroring the `#workspace_body.density-compact` precedent), so
    a test — and any future density-aware CSS — can bind to it. A polish applied
    only via a hard-coded padding literal, with no queryable marker, would leave
    this assertion unable to distinguish compact from comfortable.
    """

    async def _drive() -> bool:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            app.update_a2l_view()
            await pilot.press("2")
            await pilot.pause()
            return app.query_one("#a2l_tags_pane").has_class("density-compact")

    assert asyncio.run(_drive()), (
        "#a2l_tags_pane must carry the 'density-compact' class (US-038 polish)"
    )


def test_at_038c_a2l_error_row_keeps_severity_style(tmp_path: Path) -> None:
    """AT-038c (regression) / LLR-042.2: an error-severity A2L row still
    carries its severity style after the density polish.

    Intent: the density polish must not disturb the per-row `_severity_style`
    colouring. An A2L symbol carrying a real ERROR-severity issue (`CAL_BLOCK_A`,
    duplicated in the loaded A2L so the recomputed report emits
    `A2L_DUPLICATE_SYMBOL`) must still red that row via the issue-severity map —
    i.e. its DataTable cells must be `rich.text.Text` styled "red" (the frozen
    `_SEVERITY_TO_RICH_STYLE[ERROR]`). A polish that dropped the styled `Text`
    cells (or flipped to markup) would fail this.

    The red MUST come from the REAL recomputed report, not a hand-seeded
    ``_validation_issues``: ``update_a2l_view`` rebuilds the issue list from the
    current file pair (LLR-037.3), so a pre-seeded issue is discarded before the
    row renders. Injecting a genuine duplicate exercises the production
    issue-map -> red path. (Before the a2l-missing-length-fix batch this test
    leaned unknowingly on ``CAL_BLOCK_A``'s missing-length ``schema_ok=False``;
    that batch corrected the verdict — an underivable length is not a schema
    failure — exposing that the seed never wired through. See
    §AC-5.)
    """
    import copy

    from rich.text import Text
    from textual.widgets import DataTable

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            # Duplicate CAL_BLOCK_A so the recomputed report flags a
            # symbol-carrying A2L_DUPLICATE_SYMBOL ERROR the issue-severity map
            # maps to a red row (robust to update_a2l_view's issue recompute,
            # unlike a hand-seeded _validation_issues).
            tags = app.current_a2l_data["tags"]
            original = next(t for t in tags if t.get("name") == "CAL_BLOCK_A")
            tags.append(copy.deepcopy(original))
            app.update_a2l_view()
            await pilot.press("2")
            await pilot.pause()
            table = app.query_one("#a2l_tags_list", DataTable)
            # Find the row key whose enriched tag is CAL_BLOCK_A via the render
            # map, then read its cells straight off the DataTable.
            key = next(
                k
                for k, tag in app._a2l_row_key_to_tag.items()
                if str(tag.get("name")) == "CAL_BLOCK_A"
            )
            cells = table.get_row(key)
            return {
                "all_text": all(isinstance(c, Text) for c in cells),
                "styles": [str(c.style) for c in cells],
            }

    from s19_app.tui.app import _severity_style
    from s19_app.validation import ValidationSeverity

    r = asyncio.run(_drive())
    expected_error_style = _severity_style(ValidationSeverity.ERROR)
    assert r["all_text"], "every A2L cell must stay a rich.text.Text instance"
    assert all(style == expected_error_style for style in r["styles"]), (
        f"the ERROR-severity CAL_BLOCK_A row must keep its error severity style {expected_error_style!r}; "
        f"got {r['styles']!r}"
    )


def test_at_038d_a2l_empty_state_no_file(tmp_path: Path) -> None:
    """AT-038d: with no file loaded the A2L Explorer shows its empty table
    and does not crash.

    Intent: the negative/boundary case — navigating to A2L on a fresh app (no
    `current_file`) must leave the `#a2l_tags_list` table mounted and empty
    (0 rows) with no exception, so the polish never assumes a loaded image.
    """
    from textual.widgets import DataTable

    async def _drive() -> int:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            await pilot.press("2")
            await pilot.pause()
            return app.query_one("#a2l_tags_list", DataTable).row_count

    assert asyncio.run(_drive()) == 0, (
        "with no file loaded the A2L table must render empty (0 rows), no crash"
    )


def test_tc_042_2_density_class_text_cells_and_paging(tmp_path: Path) -> None:
    """TC-042.2 / LLR-042.2: density class applied, cells stay `rich.text.Text`
    (markup NOT enabled), and the paging path is unchanged.

    Intent: the white-box companion to AT-038b/c. After the polish the A2L pane
    carries `density-compact`; every rendered cell is a `rich.text.Text`
    instance (batch-27 B-1 guard — the renderer never flips to markup parsing);
    and the existing `_a2l_window_start` paging still advances/retreats by one
    page through `action_a2l_tags_page_next/prev`. Using page_size 2 over the 3
    case_01 tags exercises a real second page without synthetic data.
    """
    from rich.text import Text
    from textual.widgets import DataTable

    async def _drive() -> dict[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _load_case_01(app)
            tags = _a2l_enriched_case_01(app)
            await pilot.press("2")
            await pilot.pause()
            has_class = app.query_one("#a2l_tags_pane").has_class("density-compact")
            # Cells stay Text — render the first page and inspect a row.
            app.a2l_tags_page_size = 200
            app._a2l_window_start = 0
            app.update_a2l_tags_view(tags)
            table = app.query_one("#a2l_tags_list", DataTable)
            first_key = next(iter(app._a2l_row_key_to_tag))
            cells_are_text = all(
                isinstance(c, Text) for c in table.get_row(first_key)
            )
            # Paging unchanged: page_size 2 over 3 tags → start 0 -> 2 -> 0.
            app.a2l_tags_page_size = 2
            app._a2l_window_start = 0
            app.update_a2l_tags_view(tags)
            start0 = app._a2l_window_start
            app.action_a2l_tags_page_next()
            start1 = app._a2l_window_start
            app.action_a2l_tags_page_prev()
            start2 = app._a2l_window_start
            return {
                "has_class": has_class,
                "cells_are_text": cells_are_text,
                "paging": (start0, start1, start2),
            }

    r = asyncio.run(_drive())
    assert r["has_class"], "#a2l_tags_pane must carry 'density-compact'"
    assert r["cells_are_text"], (
        "A2L cells must remain rich.text.Text (markup must NOT be enabled)"
    )
    assert r["paging"] == (0, 2, 0), (
        f"A2L paging must still advance/retreat one page; got {r['paging']!r}"
    )


# ===========================================================================
# batch-28 Increment 2 — US-039 Issues Report grouped-by-severity dense view
# (LLR-042.3 grouping / .4 code chips / .5 selection->peek / .6 paging+filter
#  +DoS+observables / .10 C-17 markup-safety). Rail key for Issues is "5".
# ===========================================================================


def _seed_issue_objects(app: S19TuiApp, issues: list) -> None:
    """Install ``case_04`` as ``current_file`` + render ``issues`` grouped.

    Sibling of ``_seed_issues_screen`` but takes an explicit issue list (so a
    test can seed a specific severity mix — including INFO — or a hostile
    record). Flips the empty state, clears the worker precompute caches, resets
    filter=all + window 0, then renders the grouped panel (the sole Issues
    surface since batch-29) via ``update_validation_issues_view``.
    """
    from s19_app.core import S19File
    from s19_app.tui.services.load_service import build_loaded_s19

    s19 = S19File(str(_CASE_04_S19))
    loaded = build_loaded_s19(_CASE_04_S19, s19, a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    app._validation_issues = list(issues)
    app.validation_issue_filter_mode = "all"
    app._validation_issues_window_start = 0
    app.update_validation_issues_view()


def _mixed_issues_with_info() -> list:
    """Build a 2-error / 1-warning / 1-info issue mix (extends ``_make_issues``,
    which emits only ERROR+WARNING — AT-039b requires a seeded INFO branch)."""
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    return [
        ValidationIssue(
            code="ERR_0", severity=ValidationSeverity.ERROR, artifact="s19",
            message="e0", symbol="symE0", address=0x80000000, line_number=1,
        ),
        ValidationIssue(
            code="ERR_1", severity=ValidationSeverity.ERROR, artifact="s19",
            message="e1", symbol="symE1", address=0x80000010, line_number=2,
        ),
        ValidationIssue(
            code="WARN_0", severity=ValidationSeverity.WARNING, artifact="mac",
            message="w0", symbol="symW0", address=0x80000100, line_number=3,
        ),
        ValidationIssue(
            code="INFO_0", severity=ValidationSeverity.INFO, artifact="a2l",
            message="i0", symbol="symI0", address=None, line_number=4,
        ),
    ]


def test_at_039a_group_headers_carry_whole_filtered_counts_and_chips(
    tmp_path: Path,
) -> None:
    """AT-039a / LLR-042.3/.4/.6: one group header per present severity whose
    count == the filtered-whole-list count for that severity, and >=1 code chip
    carrying the issue code.

    Intent: seed a 2-error / 1-warning / 1-info mix and open the Issues screen.
    The grouped view must mount exactly three ``.issue-group-header`` nodes
    whose reported counts are (errors=2, warnings=1, info=1) — the WHOLE
    filtered counts, not a windowed subset — and at least one
    ``.issue-code-chip`` whose text is a seeded code. A header that miscounts
    or a dropped chip fails.
    """
    from s19_app.tui.issues_view import IssueGroupHeader

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            headers = list(app.query(IssueGroupHeader))
            counts = {h.severity_label: h.issue_count for h in headers}
            chip_texts = [
                str(chip.render()) for chip in app.query(".issue-code-chip")
            ]
            return {"counts": counts, "chips": chip_texts}

    r = asyncio.run(_drive())
    assert r["counts"] == {"ERRORS": 2, "WARNINGS": 1, "INFO": 1}, (
        f"one header per severity with whole-filtered counts; got {r['counts']!r}"
    )
    assert any("ERR_0" in text for text in r["chips"]), (
        f"a code chip must carry the issue code; chips={r['chips']!r}"
    )


def test_at_039b_groups_render_in_error_warning_info_order(tmp_path: Path) -> None:
    """AT-039b / LLR-042.3: with >=1 error, >=1 warning and >=1 info seeded, the
    three group headers render in error -> warning -> info order (observed, C-10b).

    Intent: the INFO branch is seeded (not assumed), and the observed mount
    order of the ``.issue-group-header`` labels must be exactly
    ['ERRORS', 'WARNINGS', 'INFO']. A view that groups but mis-orders fails.
    """
    from s19_app.tui.issues_view import IssueGroupHeader

    async def _drive() -> list:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            return [h.severity_label for h in app.query(IssueGroupHeader)]

    order = asyncio.run(_drive())
    assert order == ["ERRORS", "WARNINGS", "INFO"], (
        f"groups must render error -> warning -> info; got {order!r}"
    )


def test_at_039c_real_click_repaints_hex_peek_and_none_is_neutral(
    tmp_path: Path,
) -> None:
    """AT-039c / LLR-042.5 (C-16 real mechanism): a real ``Enter`` keypress on a
    focused NON-DEFAULT issue row repaints ``#issues_hex_pane`` at that issue's
    address; an ``address is None`` row yields the neutral peek with no crash.

    Intent: focus the third row (a warning at 0x80000100, NOT the first error)
    and press ``Enter`` — the real ``IssueRow.on_key`` -> ``Selected`` ->
    ``on_issue_row_selected`` path must repaint the hex pane and show the
    0x80000100 row label (the pane must CHANGE). Then the address-less row ->
    placeholder, no stale bytes. ``.focus()`` only positions focus; the real
    ``Enter`` keypress drives the selection, so an unwired ``on_key`` fails
    (batch-27 AT-036a C-16 precedent — Enter, not a direct setter).
    """
    from textual.widgets import Static
    from s19_app.tui.issues_view import IssueRow

    async def _select(app, pilot, row) -> str:
        row.focus()
        await pilot.pause()
        await pilot.press("enter")
        await pilot.pause()
        return str(app.query_one("#issues_hex_pane", Static).render())

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            before = str(app.query_one("#issues_hex_pane", Static).render())
            rows = list(app.query(IssueRow))
            # Order is [ERR_0, ERR_1, WARN_0(0x80000100), INFO_0(None)].
            addressed = await _select(app, pilot, rows[2])
            no_address = await _select(app, pilot, rows[3])
            return before, addressed, no_address

    before, addressed, no_address = asyncio.run(_drive())
    assert "80000100" in addressed, (
        f"clicking the warning row must peek at 0x80000100; pane={addressed!r}"
    )
    assert addressed != before, "the hex peek must change on selection"
    assert "no address" in no_address.lower(), (
        f"an address-less issue must show the neutral placeholder; "
        f"pane={no_address!r}"
    )
    assert "80000100" not in no_address, (
        f"the prior selection's bytes must be cleared; pane={no_address!r}"
    )


def test_at_039d_zero_issues_empty_state_and_neutral_peek(tmp_path: Path) -> None:
    """AT-039d / LLR-042.3: with a file loaded but 0 issues, the grouped view
    shows a neutral 'no issues' empty state and no rows, with a neutral peek.

    Intent: seed zero issues -> the grouped panel mounts an ``.issues-empty-note``
    (and no ``.issue-code-chip``), and the hex pane stays neutral (no crash).
    """
    from s19_app.tui.issues_view import GroupedIssuesPanel

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, [])
            await pilot.pause()
            panel = app.query_one("#validation_issues_groups", GroupedIssuesPanel)
            return {
                "empty_notes": len(panel.query(".issues-empty-note")),
                "chips": len(panel.query(".issue-code-chip")),
            }

    r = asyncio.run(_drive())
    assert r["empty_notes"] == 1, "0 issues must show one empty-state note"
    assert r["chips"] == 0, "0 issues must mount no code chips"


def test_at_039e_c17_hostile_code_symbol_message_render_literal(
    tmp_path: Path,
) -> None:
    """AT-039e (C-17 MANDATORY) / LLR-042.10: a hostile issue whose code/symbol
    carry Rich markup + a raw ANSI byte and whose message carries markup +
    ``[link=...]`` renders LITERAL — no MarkupError, no style/ANSI leak, no
    OSC-8 hyperlink, no crash.

    Intent: seed ``code='MAP_Model[bold]'``, ``symbol='MAP_Model[bold]\\x1b[31m'``
    and ``message='open[red]sensor[/] [link=file:///etc]'``. The run must NOT
    raise ``rich.errors.MarkupError``; the code chip's plain text must contain
    the literal ``MAP_Model[bold]`` (brackets intact), and the detail's plain
    text must contain the literal ``[link=file:///etc]`` — if markup had been
    parsed, that token would have been consumed (proving no link/OSC-8 escape).
    """
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    hostile = ValidationIssue(
        code="MAP_Model[bold]",
        severity=ValidationSeverity.ERROR,
        artifact="s19",
        message="open[red]sensor[/] [link=file:///etc]",
        symbol="MAP_Model[bold]\x1b[31m",
        address=0x80000000,
        line_number=1,
    )

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, [hostile])
            await pilot.pause()
            chip = app.query(".issue-code-chip").first()
            detail = app.query(".issue-detail").first()
            chip_plain = chip.render().plain  # Content.plain -> literal text
            detail_plain = detail.render().plain
            return chip_plain, detail_plain

    chip_plain, detail_plain = asyncio.run(_drive())
    assert "MAP_Model[bold]" in chip_plain, (
        f"the code chip must render brackets literally; chip={chip_plain!r}"
    )
    assert "[link=file:///etc]" in detail_plain, (
        f"the [link=...] token must survive as literal text (no OSC-8 parse); "
        f"detail={detail_plain!r}"
    )


def test_at_039f_dos_bound_large_issue_list_mounts_one_window(
    tmp_path: Path,
) -> None:
    """AT-039f (DoS bound) / LLR-042.6: ~5000 issues mount at most one bounded
    paging window of rows (mounted ``.issue-code-chip`` <= page_size), not O(N).

    Intent: a hostile large-N issue list must not mount thousands of widgets.
    With page_size 200 and 5000 issues the mounted chip count must be <= 200
    (and > 0) — the grouped view reuses the same paging window as the table.
    """
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    big = [
        ValidationIssue(
            code=f"C_{i}",
            severity=ValidationSeverity.ERROR if i % 2 == 0 else ValidationSeverity.WARNING,
            artifact="mac",
            message=f"m{i}",
            symbol=f"s{i}",
            address=0x80000000 + i,
            line_number=i + 1,
        )
        for i in range(5000)
    ]

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            app.validation_issues_page_size = 200
            _seed_issue_objects(app, big)
            await pilot.pause()
            return len(app.query(".issue-code-chip")), app.validation_issues_page_size

    mounted, page_size = asyncio.run(_drive())
    assert 0 < mounted <= page_size, (
        f"mounted chips ({mounted}) must be bounded by page_size ({page_size}), "
        f"never O(N)=5000"
    )


def test_tc_042_3_group_order_and_header_counts(tmp_path: Path) -> None:
    """TC-042.3 / LLR-042.3 (white-box): the grouped renderer emits headers in
    error->warning->info order carrying whole-filtered counts as attributes.

    Intent: the ``IssueGroupHeader.issue_count`` attribute (read directly, not
    parsed from the string) equals the filtered-list count per severity, and
    the header sequence is fixed-order. Complements AT-039a/b.
    """
    from s19_app.tui.issues_view import IssueGroupHeader

    async def _drive() -> list:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            return [(h.severity_label, h.issue_count) for h in app.query(IssueGroupHeader)]

    seq = asyncio.run(_drive())
    assert seq == [("ERRORS", 2), ("WARNINGS", 1), ("INFO", 1)], (
        f"headers must be ordered with whole-filtered counts; got {seq!r}"
    )


def test_tc_042_4_chip_colour_via_policy_no_hardcoded_hex(tmp_path: Path) -> None:
    """TC-042.4 / LLR-042.4 (white-box): each code chip carries the frozen
    ``css_class_for_severity`` sev-* class (colour via policy, no hardcoded hex),
    and there is one chip per windowed issue.

    Intent: an error chip carries ``sev-error`` and a warning chip ``sev-warning``
    — the same frozen classes ``color_policy`` maps — so the chip colour routes
    through the single source of truth. A hardcoded colour would not attach
    these classes.
    """
    from s19_app.tui.issues_view import IssueRow
    from s19_app.tui.color_policy import css_class_for_severity
    from s19_app.validation.model import ValidationSeverity

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            rows = list(app.query(IssueRow))
            chip_classes = []
            for row in rows:
                chip = row.query(".issue-code-chip").first()
                chip_classes.append(set(chip.classes))
            return {
                "n_rows": len(rows),
                "n_chips": len(app.query(".issue-code-chip")),
                "err_class": css_class_for_severity(ValidationSeverity.ERROR),
                "warn_class": css_class_for_severity(ValidationSeverity.WARNING),
                "chip0": chip_classes[0],
                "chip2": chip_classes[2],
            }

    r = asyncio.run(_drive())
    assert r["n_chips"] == r["n_rows"] == 4, "one chip per windowed issue"
    assert r["err_class"] in r["chip0"], (
        f"error chip must carry {r['err_class']}; got {r['chip0']!r}"
    )
    assert r["warn_class"] in r["chip2"], (
        f"warning chip must carry {r['warn_class']}; got {r['chip2']!r}"
    )


def test_tc_042_5_selection_handler_drives_peek(tmp_path: Path) -> None:
    """TC-042.5 / LLR-042.5 (white-box): ``on_issue_row_selected`` repaints the
    hex peek at the message address; a None address gives the neutral peek.

    Intent: posting an ``IssueRow.Selected`` with an address reuses
    ``_update_issues_hex_pane`` to show that address; a None-address message
    shows the placeholder and clears prior bytes — no crash on either.
    """
    from textual.widgets import Static
    from s19_app.tui.issues_view import IssueRow

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, _mixed_issues_with_info())
            await pilot.pause()
            app.on_issue_row_selected(IssueRow.Selected(0x80000100))
            await pilot.pause()
            addressed = str(app.query_one("#issues_hex_pane", Static).render())
            app.on_issue_row_selected(IssueRow.Selected(None))
            await pilot.pause()
            none_peek = str(app.query_one("#issues_hex_pane", Static).render())
            return addressed, none_peek

    addressed, none_peek = asyncio.run(_drive())
    assert "80000100" in addressed, f"addressed peek must show target; {addressed!r}"
    assert "no address" in none_peek.lower() and "80000100" not in none_peek, (
        f"None address must show neutral peek + clear bytes; {none_peek!r}"
    )


def test_tc_042_6_paging_window_preserved_and_filter_scopes(tmp_path: Path) -> None:
    """TC-042.6 / LLR-042.6 (white-box): the grouped view preserves the paging
    window (bounded mount) AND the severity filter scopes which issues render,
    while the header count stays the whole-filtered count.

    Intent: with 5000 mixed issues + page_size 200 -> mounted rows <= 200 but
    the ERROR header reports the full filtered error count. Switching the filter
    to 'error' drops the WARNING group entirely (scoped render). Paging next
    advances the mounted window (different first code).
    """
    from s19_app.tui.issues_view import IssueGroupHeader, IssueRow
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    big = [
        ValidationIssue(
            code=f"C_{i}",
            severity=ValidationSeverity.ERROR if i % 2 == 0 else ValidationSeverity.WARNING,
            artifact="mac",
            message=f"m{i}",
            symbol=f"s{i}",
            address=0x80000000 + i,
            line_number=i + 1,
        )
        for i in range(5000)
    ]

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            app.validation_issues_page_size = 200
            _seed_issue_objects(app, big)
            await pilot.pause()
            mounted = len(app.query(IssueRow))
            err_header = next(
                h for h in app.query(IssueGroupHeader) if h.severity_label == "ERRORS"
            )
            first_code_p0 = str(list(app.query(".issue-code-chip"))[0].render())
            # Paging next must move the mounted window.
            app.action_validation_issues_page_next()
            await pilot.pause()
            first_code_p1 = str(list(app.query(".issue-code-chip"))[0].render())
            # Filter to errors only -> no WARNINGS group renders.
            app.validation_issue_filter_mode = "error"
            app._validation_issues_window_start = 0
            app.update_validation_issues_view()
            await pilot.pause()
            labels = [h.severity_label for h in app.query(IssueGroupHeader)]
            return {
                "mounted": mounted,
                "err_count": err_header.issue_count,
                "p0": first_code_p0,
                "p1": first_code_p1,
                "labels_error_filter": labels,
            }

    r = asyncio.run(_drive())
    assert r["mounted"] <= 200, f"mounted rows must be bounded; got {r['mounted']}"
    assert r["err_count"] == 2500, (
        f"ERROR header must report the whole-filtered count 2500; got {r['err_count']}"
    )
    assert r["p0"] != r["p1"], "paging next must advance the mounted window"
    assert r["labels_error_filter"] == ["ERRORS"], (
        f"the error filter must scope out the WARNINGS group; got "
        f"{r['labels_error_filter']!r}"
    )


def test_at_039g_tc_042_6b_full_page_render_is_row_capped_and_settles(
    tmp_path: Path,
) -> None:
    """AT-039g / TC-042.6b / LLR-042.6: a full ``page_size`` (200) issue page
    mounts at most ``_GROUP_DISPLAY_MAX`` rows and the render SETTLES.

    Intent — direct guard for the batch-28 Inc-2 perf regression: the grouped
    panel mounted one ``IssueRow`` (a ``Horizontal`` of two ``Static``s) per
    issue in the whole 200-row paging window → ~600 non-virtualized widgets
    remounted per ``update_validation_issues_view``, which flooded Textual's
    message pump and made the Issues screen take ~35s to settle (``pilot.pause``
    raised ``WaitForScreenTimeout``). This test seeds a FULL page of 200 issues
    through the real Issues surface and asserts the mount is row-capped (not
    ~200) and that ``pilot.pause`` returns — so a future uncapped render is
    caught HERE directly, not incidentally via the ``tc_065`` panel-render
    timeout. The mounted ``IssueRow`` count must equal the queryable chip count
    and be ``<= _GROUP_DISPLAY_MAX``, and a truncation note must be present
    (200 window > cap). Reaching the asserts at all proves no timeout.
    """
    from s19_app.tui.issues_view import (
        GroupedIssuesPanel,
        IssueRow,
        _GROUP_DISPLAY_MAX,
    )

    async def _drive() -> dict:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            # Default page_size is 200; seed a full page so the window == 200.
            _seed_issues_screen(app, 200)
            await pilot.pause()  # must SETTLE — no WaitForScreenTimeout
            panel = app.query_one(
                "#validation_issues_groups", GroupedIssuesPanel
            )
            return {
                "rows": len(app.query(IssueRow)),
                "chips": len(app.query(".issue-code-chip")),
                "notes": len(panel.query(".issues-truncation-note")),
                "cap": _GROUP_DISPLAY_MAX,
                "page_size": app.validation_issues_page_size,
            }

    r = asyncio.run(_drive())
    assert r["page_size"] == 200, (
        f"precondition: a full page_size window; got {r['page_size']}"
    )
    assert 0 < r["rows"] <= r["cap"], (
        f"a 200-issue page must mount at most {r['cap']} rows (not ~200); "
        f"got {r['rows']}"
    )
    assert r["rows"] == r["chips"], (
        f"one code chip per mounted row; rows={r['rows']} chips={r['chips']}"
    )
    assert r["notes"] == 1, (
        "a full page beyond the display cap must show a truncation note; "
        f"got {r['notes']}"
    )


def test_tc_042_10_markup_safe_renderables_and_no_from_markup(tmp_path: Path) -> None:
    """TC-042.10 / LLR-042.10 (white-box + source): file-derived cells render
    their markup literally (composed as ``Text``, not an interpolated markup
    string), and the render module never calls ``Text.from_markup`` /
    ``markup=True`` on file text.

    Intent: complements AT-039e. For a hostile issue the chip/detail rendered
    plain text preserves the literal brackets (so the value was treated as a
    ``Text``, never markup-parsed), and a source scan of ``issues_view.py``
    finds no ``from_markup`` and no ``markup=True`` — the render surface has
    zero raw file-text-in-a-markup-string path.
    """
    from pathlib import Path as _P
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    hostile = ValidationIssue(
        code="X[bold]", severity=ValidationSeverity.WARNING, artifact="mac",
        message="m[red]", symbol="s[/]", address=None, line_number=1,
    )

    async def _drive() -> tuple:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.action_show_screen("issues")
            _seed_issue_objects(app, [hostile])
            await pilot.pause()
            chip = app.query(".issue-code-chip").first()
            detail = app.query(".issue-detail").first()
            return chip.render().plain, detail.render().plain

    chip_plain, detail_plain = asyncio.run(_drive())
    assert "X[bold]" in chip_plain, (
        f"the chip must render the code literally (Text, not markup); {chip_plain!r}"
    )
    assert "m[red]" in detail_plain and "s[/]" in detail_plain, (
        f"detail message/symbol markup must be literal; {detail_plain!r}"
    )
    import s19_app.tui.issues_view as _iv

    source = _P(_iv.__file__).read_text(encoding="utf-8")
    assert "from_markup" not in source, "issues_view must not call Text.from_markup"
    assert "markup=True" not in source, "issues_view must not enable markup on file text"

    # batch-94 Inc-001 (architect finding 3): the from_markup census extends
    # to the reworked screens_directionb package surfaces (the Patch Editor
    # rework + the NEW Check Editor + the A2B check-spec dropdown all render
    # file-derived text). AST-based (C-42 mechanic 5), not a regex: prose in
    # comments names the sink and a line-oriented scan would false-positive.
    import ast as _ast

    from tests.support import package_source as ps

    tree = ps.package_tree("screens_directionb")
    from_markup_calls = [
        node.lineno
        for node in _ast.walk(tree)
        if isinstance(node, _ast.Call)
        and isinstance(node.func, _ast.Attribute)
        and node.func.attr == "from_markup"
    ]
    assert from_markup_calls == [], (
        "the screens_directionb package must not call from_markup — "
        "file-derived text renders through literal Text (C-17); found at "
        f"{from_markup_calls}"
    )
    # markup=True census: exactly ONE pre-existing site — the batch-78 diff
    # run-list label — and its interpolations are the closed _KIND_MARKUP /
    # _KIND_LABEL vocabulary plus derived integers (addresses/classification
    # tokens), never a file-derived string. A SECOND site (or an
    # interpolation outside that allow-list) is a new sink, not a comment.
    markup_true_sites = []
    for node in _ast.walk(tree):
        if not isinstance(node, _ast.Call):
            continue
        if any(
            kw.arg == "markup"
            and isinstance(kw.value, _ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        ):
            markup_true_sites.append(node)
    assert len(markup_true_sites) == 1, (
        "the screens_directionb package must carry exactly one markup=True "
        f"site (the batch-78 diff run-list label); found "
        f"{len(markup_true_sites)}"
    )
    allowed_interpolations = {"colour", "label", "index", "start", "end"}
    (site,) = markup_true_sites
    format_args = [
        arg for arg in site.args if isinstance(arg, _ast.JoinedStr)
    ]
    interpolations = {
        node.value.id
        for arg in format_args
        for node in _ast.walk(arg)
        if isinstance(node, _ast.FormattedValue)
        and isinstance(node.value, _ast.Name)
    }
    assert interpolations <= allowed_interpolations, (
        "the diff run-list markup label may interpolate only the closed "
        f"vocabulary {sorted(allowed_interpolations)} — found "
        f"{sorted(interpolations)}"
    )

    # batch-94 Inc-002 (architect finding 3, second extension): the census
    # FOLLOWS the moved panel — flow_screens.py (the fb_a Flow Builder, R8/B2)
    # must carry zero from_markup and zero markup=True sites: every
    # file-derived string rides ``safe_text`` into ``markup=False`` Statics or
    # literal ``Text`` appends (the canvas grid is append-built).
    import s19_app.tui.flow_screens as _fsc

    fsc_source = _P(_fsc.__file__).read_text(encoding="utf-8")
    fsc_tree = _ast.parse(fsc_source)
    fsc_from_markup = [
        node.lineno
        for node in _ast.walk(fsc_tree)
        if isinstance(node, _ast.Call)
        and isinstance(node.func, _ast.Attribute)
        and node.func.attr == "from_markup"
    ]
    assert fsc_from_markup == [], (
        "flow_screens.py must not call from_markup — file-derived text "
        f"renders through literal Text (C-17); found at {fsc_from_markup}"
    )
    fsc_markup_true_sites = [
        node.lineno
        for node in _ast.walk(fsc_tree)
        if isinstance(node, _ast.Call)
        and any(
            kw.arg == "markup"
            and isinstance(kw.value, _ast.Constant)
            and kw.value.value is True
            for kw in node.keywords
        )
    ]
    assert fsc_markup_true_sites == [], (
        "flow_screens.py must carry zero markup=True sites (canvas, ledger, "
        f"notices and result panes are all markup=False); found "
        f"{fsc_markup_true_sites}"
    )


# ===========================================================================
# batch-28 (R-TUI-042) — Increment 3: US-040 Workspace dense-cockpit signal
# ===========================================================================
#
# LLR-042.7 (per-range coverage micro-bar): each `#ws_left` range row gains an
# ADDED third line — a fixed-8-cell magnitude spark whose FILL WIDTH ∝ the
# range byte-size relative to the largest rendered range (NOT a covered-
# fraction; a contiguous range is 100% covered by definition) and whose COLOUR
# is the row's validity `sev-*` class (valid→sev-ok, invalid→sev-error). The
# bar is composed markup-safe (`rich.text.Text`, no markup parse) and adds no
# horizontal width to the fixed 22-col pane (C-13).
#
# LLR-042.9 (stat pane): `#ws_right` gains a `#ws_stats` block above the
# Context — coverage % + range count (from `coverage_stats`) + error/warning
# counts (severity tally over `_validation_issues`, counting not re-validation);
# NO entropy figure (D3 descoped).
#
# ATs drive the real render path (`update_sections` → the shipped
# `#sections_list` / `#ws_stats` widgets); the pure arithmetic is pinned by
# TC-042.7 / TC-042.9.


def _section_bar_lines(app: "S19TuiApp") -> list[tuple[tuple[int, int], str, "frozenset"]]:
    """Return ``(item.data, bar_line, label.classes)`` for each range row.

    Reads the shipped ``#sections_list`` render: the range Label content is
    three lines (start / end+size / micro-bar); this returns the bar line (the
    third) plus the row's ``(start, end)`` payload and CSS classes so an AT can
    assert on the rendered bar element itself (not a proxy).
    """
    from textual.widgets import Label, ListView

    rows: list[tuple[tuple[int, int], str, "frozenset"]] = []
    sections = app.query_one("#sections_list", ListView)
    for item in sections.children:
        if not isinstance(getattr(item, "data", None), tuple):
            continue
        label = item.query_one(Label)
        lines = str(label.content).split("\n")
        bar_line = lines[2] if len(lines) >= 3 else ""
        rows.append((item.data, bar_line, label.classes))
    return rows


def _ws_stats_text(app: "S19TuiApp") -> str:
    """Return the rendered plain text of the Workspace ``#ws_stats`` pane.

    Mirrors the ``#map_stats_body`` read (``str(widget.render())``) — the
    canonical way to observe a ``Static(markup=False)`` body's text.
    """
    return str(app.query_one("#ws_stats").render())


def test_tc_042_9_stat_pane_values_pure() -> None:
    """TC-042.9 / LLR-042.9 (white-box): the stat-pane text is exactly coverage %
    + range count from ``coverage_stats`` and the passed error/warning tallies;
    an empty image shows a neutral ``—`` coverage.

    Intent: pins the stat-pane formatting AT-040c/d observe. No entropy line is
    emitted (D3 scope-negative).
    """
    from s19_app.tui.app import build_workspace_stats_text
    from s19_app.tui.screens_directionb import CoverageStats

    stats = CoverageStats(
        image_span=100, covered_bytes=42, coverage_pct=42.0,
        valid_count=2, invalid_count=1, gap_count=1, largest_gap=8, total_issues=5,
    )
    plain = build_workspace_stats_text(stats, error_count=3, warning_count=1).plain
    assert "Coverage: 42.00%" in plain
    assert "Ranges: 3" in plain, "range count = valid + invalid"
    assert "Errors: 3" in plain
    assert "Warnings: 1" in plain
    assert "entropy" not in plain.lower(), "no entropy figure (D3 descoped)"

    empty = build_workspace_stats_text(
        CoverageStats(0, 0, 0.0, 0, 0, 0, 0, 0), 0, 0
    ).plain
    assert "Coverage: —" in empty, "no-range image shows a neutral em-dash coverage"
    assert "Ranges: 0" in empty


def test_at040a_per_range_micro_bar_colour_and_width(tmp_path: Path) -> None:
    """AT-040a / LLR-042.7 (black-box, C-10b): each range row renders a micro-bar;
    its width ∝ range size (largest → widest, per-branch), and its colour class
    tracks validity (valid → sev-ok ≠ invalid → sev-error).

    Intent: observe the shipped `#sections_list` render, not a proxy. Width is
    proven over case_02 (three all-valid data ranges of differing sizes; the
    S0 header is header-only since HLR-153 and renders no row); the colour
    branch is proven over a crafted file with two real ranges separated by a
    gap (one valid block + one checksum-invalid block, split and validated by
    the loader itself — review finding F4) so the valid≠invalid discriminator
    is actually exercised. The small-range branch
    drives a 64 B range beside a 512 KiB range — the normal firmware shape, whose
    ratio (0.012%) rounds to 0 cells without the fill floor. case_02 structurally
    cannot catch that: its three ranges are all 32-100% of the largest.
    """

    async def _drive_width() -> list[tuple[tuple[int, int], str, object]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.update_sections()
            await pilot.pause()
            return _section_bar_lines(app)

    async def _drive_small_range() -> list[tuple[tuple[int, int], str, object]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            loaded = _install_case_02_loaded_file(app)
            # A 64 B vector table beside a 512 KiB image: frac = 64/524288 =
            # 0.000122 → round(0.000122 * 8) == 0 filled cells without the floor.
            loaded.ranges = [(0x00000000, 0x00000040), (0x80000000, 0x80080000)]
            loaded.range_validity = [True, True]
            loaded.entropy_windows = []
            app.update_sections()
            await pilot.pause()
            return _section_bar_lines(app)

    async def _drive_colour() -> list[tuple[tuple[int, int], str, object]]:
        from s19_app.core import S19File
        from s19_app.tui.services.load_service import build_loaded_s19

        def s19_line(
            record_type: str, address: int, data: bytes, *, bad: bool = False
        ) -> str:
            addr_len = {"S0": 2, "S1": 2, "S2": 3, "S3": 4, "S9": 2}[record_type]
            count = addr_len + len(data) + 1
            body = count.to_bytes(1, "big") + address.to_bytes(addr_len, "big") + data
            checksum = (~sum(body)) & 0xFF
            if bad:
                checksum ^= 0xFF  # parseable record, failing checksum
            return record_type + (body + checksum.to_bytes(1, "big")).hex().upper()

        app = S19TuiApp(base_dir=tmp_path)
        # Two REAL ranges (review finding F4): a valid block, a GAP, then a
        # checksum-invalid block — the range split and the per-range validity
        # are the loader's own computation over the parsed records, not a
        # hand-split of case_04's single invalid range with made-up extents.
        fixture = tmp_path / "colour_valid_gap_invalid.s19"
        fixture.write_text(
            "\n".join(
                [
                    s19_line("S0", 0, b"HDR"),
                    s19_line("S3", 0x80030000, bytes(range(16))),
                    s19_line("S3", 0x80030020, bytes(range(32)), bad=True),
                    s19_line("S9", 0, b""),
                ]
            )
            + "\n",
            encoding="ascii",
        )
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            s19 = S19File(str(fixture))
            loaded = build_loaded_s19(fixture, s19, a2l_path=None, a2l_data=None)
            app.current_file = loaded
            app._apply_empty_state()
            # The loader's own derivation pins the scenario before the AT
            # observes the painted bars: a 16 B valid range, a gap, then a
            # 32 B range the bad checksum invalidates.
            assert loaded.ranges == [
                (0x80030000, 0x80030010),
                (0x80030020, 0x80030040),
            ], loaded.ranges
            assert loaded.range_validity == [True, False], loaded.range_validity
            app.update_sections()
            await pilot.pause()
            return _section_bar_lines(app)

    # --- width branch (case_02, all valid) ---
    width_rows = asyncio.run(_drive_width())
    assert len(width_rows) == 3, "case_02 has three data ranges"
    for data, bar_line, _classes in width_rows:
        assert "█" in bar_line, (
            f"each range row must render a micro-bar (filled glyphs); "
            f"row {data!r} bar was {bar_line!r}"
        )
    # The largest range renders a wider-or-equal bar than the smallest — and the
    # widths are NOT all identical (proves fill ∝ magnitude, not covered-fraction).
    filled = {data: bar_line.count("█") for data, bar_line, _ in width_rows}
    largest = max(filled, key=lambda d: d[1] - d[0])
    smallest = min(filled, key=lambda d: d[1] - d[0])
    assert filled[largest] >= filled[smallest]
    assert filled[largest] > filled[smallest], (
        f"the largest range's bar must be strictly wider than the smallest's "
        f"(magnitude spark); filled cells were {filled!r}"
    )

    # --- small-range branch (64 B beside 512 KiB — the counterfactual) ---
    small_rows = asyncio.run(_drive_small_range())
    assert len(small_rows) == 2, "small-range scenario has two ranges"
    small = [r for r in small_rows if (r[0][1] - r[0][0]) == 0x40]
    assert small, f"the 64 B range must render a row; rows were {small_rows!r}"
    small_bar = small[0][1]
    assert "█" in small_bar, (
        f"a range far smaller than the largest (64 B vs 512 KiB) must STILL "
        f"render a visible micro-bar (>=1 filled cell); bar was {small_bar!r}"
    )

    # --- colour branch (crafted file: valid block, gap, invalid block) ---
    colour_rows = asyncio.run(_drive_colour())
    assert len(colour_rows) == 2, (
        "the crafted file has a valid and an invalid range"
    )
    valid_classes = [c for (st, en), _bar, c in colour_rows if (en - st) == 16]
    invalid_classes = [c for (st, en), _bar, c in colour_rows if (en - st) == 32]
    assert valid_classes and valid_classes[0].__contains__("sev-ok"), (
        f"the valid range row's bar must carry sev-ok; got {valid_classes!r}"
    )
    assert invalid_classes and invalid_classes[0].__contains__("sev-error"), (
        f"the invalid range row's bar must carry sev-error; got {invalid_classes!r}"
    )
    assert "sev-ok" not in invalid_classes[0], (
        "valid and invalid bars must carry DIFFERENT colour classes"
    )


def test_at040c_stat_pane_values_match_image(tmp_path: Path) -> None:
    """AT-040c / LLR-042.9 (black-box, C-10b): the stat pane shows coverage %,
    range count and error/warning tallies matching the loaded image; a case_04
    image seeded with errors shows a higher error count than a clean image.

    Intent: coverage %/range count come from `coverage_stats` over the parsed
    ranges; error/warning counts are a tally of `_validation_issues` (the app
    state the real load pipeline populates) — asserted against the exact
    computed numbers, not a proxy.
    """
    from s19_app.tui.screens_directionb import coverage_stats

    seeded = _mixed_issues_with_info()  # 2 ERROR + 1 WARNING + 1 INFO

    async def _drive_case04() -> tuple[str, object]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            loaded = _install_case_04_loaded_file(app)
            app._validation_issues = list(seeded)
            app.update_sections()
            await pilot.pause()
            return _ws_stats_text(app), loaded

    async def _drive_clean() -> str:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app._validation_issues = []
            app.update_sections()
            await pilot.pause()
            return _ws_stats_text(app)

    text_04, loaded_04 = asyncio.run(_drive_case04())
    stats_04 = coverage_stats(loaded_04.ranges, loaded_04.range_validity, seeded)
    assert f"Coverage: {stats_04.coverage_pct:.2f}%" in text_04, (
        f"coverage % must match coverage_stats; pane was {text_04!r}"
    )
    assert f"Ranges: {len(loaded_04.ranges)}" in text_04
    assert "Errors: 2" in text_04, f"error tally must be 2; pane was {text_04!r}"
    assert "Warnings: 1" in text_04, f"warning tally must be 1; pane was {text_04!r}"

    text_clean = asyncio.run(_drive_clean())
    assert "Errors: 0" in text_clean, f"clean image error tally is 0; {text_clean!r}"
    # The discriminating assertion: case_04 (seeded errors) > clean (no errors).
    assert "Errors: 2" in text_04 and "Errors: 0" in text_clean, (
        "case_04's error count must exceed the clean image's"
    )


def test_at040d_stat_pane_neutral_when_no_file(tmp_path: Path) -> None:
    """AT-040d / LLR-042.9 (black-box, negative): with no file loaded the stat
    pane shows a neutral empty state (0 ranges, coverage ``—``) and no micro-bars
    render; no crash.

    Intent: the no-file path takes the neutral branch and never touches a parsed
    model — the panel is safe before any load.
    """

    async def _drive() -> tuple[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = None
            app.update_sections()
            await pilot.pause()
            return _ws_stats_text(app), len(_section_bar_lines(app))

    text, bar_rows = asyncio.run(_drive())
    assert "Ranges: 0" in text, f"no file → 0 ranges; pane was {text!r}"
    assert "Coverage: —" in text, f"no file → neutral coverage; pane was {text!r}"
    assert bar_rows == 0, "no file → no range rows (no micro-bars)"


def test_at040e_stat_pane_has_no_entropy_element(tmp_path: Path) -> None:
    """AT-040e / LLR-042.9 (black-box, scope-negative D3): with a file loaded the
    Workspace stat pane carries NO entropy sparkline / figure.

    Intent: a positive guard that the descoped entropy signal (D3) did not leak
    into the stat pane — neither as text nor as a widget under `#ws_right`.
    """

    async def _drive() -> tuple[str, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.update_sections()
            await pilot.pause()
            entropy_widgets = len(app.query("#ws_right #ws_entropy"))
            return _ws_stats_text(app).lower(), entropy_widgets

    text, entropy_widgets = asyncio.run(_drive())
    assert "entropy" not in text, f"stat pane must show no entropy figure; {text!r}"
    assert entropy_widgets == 0, "no entropy widget may exist under #ws_right"


def test_at040_workspace_geometry_no_clip_80_and_120(tmp_path: Path) -> None:
    """TC-042.11 / C-13 geometry gate: the batch-28 Workspace surfaces — the
    per-range micro-bar line, the stat pane AND the whole-image memory-strip band
    (LLR-042.8) — must not push any Workspace pane off-screen. All three panes
    plus the hex-scroll, sections list, stat pane, the Context scroll
    (``#a2l_scroll``, Inc-3 LOW F1) and the memory strip (``#ws_memstrip``)
    render with positive area at both the 80x24 floor and the 120x40 wide regime;
    the strip's 1-row band must leave ``#hex_scroll`` a positive height at 80x24.

    Intent: the batch-17 failure mode (a 22-col-pane change that widened or
    clipped a pane) must not recur, and the new vertical strip band must not push
    the hex view off-screen. Observing every pane's live region area is the
    discriminator: a clipped/zero-area pane (including the Context scroll a
    stat-band regression would silently shrink, or the hex the strip could crowd)
    fails.

    # AT-40
    """

    async def _drive(size: tuple[int, int]) -> dict[str, tuple[int, int]]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.update_sections()
            app.update_hex_view()
            await pilot.pause()
            # #hex_scroll (the hex pane's scroll container filling #ws_center) is
            # checked rather than #hex_view, whose width is `auto` and tracks
            # content — the pane-clip gate is about the laid-out panes/containers.
            ids = (
                "#ws_left", "#ws_center", "#ws_right",
                "#hex_scroll", "#sections_list", "#ws_stats",
                "#a2l_scroll", "#ws_memstrip",
            )
            regions: dict[str, tuple[int, int]] = {}
            for wid in ids:
                region = app.query_one(wid).region
                regions[wid] = (region.width, region.height)
            return regions

    for size in ((80, 24), (120, 40)):
        regions = asyncio.run(_drive(size))
        for wid, (width, height) in regions.items():
            assert width > 0 and height > 0, (
                f"at size {size}, {wid} must render with positive area "
                f"(no clip); got width={width} height={height}"
            )


# ---------------------------------------------------------------------------
# batch-28 Increment 4 (US-040b, LLR-042.8) — Workspace whole-image memory strip.
#
# A single-row `#ws_memstrip` band above `#workspace_panes` whose cells are
# coloured valid/invalid/gap over `current_file.ranges` / `range_validity`,
# reusing the batch-27 `cell_status` / `status_to_css_class` / `cell_count_for_
# geometry` path in a rows=1 variant. The mounted cell count is BOUNDED to the
# band width so a hostile huge image never mounts unbounded cells. Workspace-only.
# ---------------------------------------------------------------------------


def _strip_cell_classes(app: "S19TuiApp") -> list[str]:
    """Return the space-joined class string of each ``#ws_memstrip`` cell.

    Reads the shipped memory-strip band render — one ``.strip-cell`` widget per
    minimap cell — so an AT can assert on the coloured cells the operator sees
    (not a proxy).
    """
    band = app.query_one("#ws_memstrip")
    return [" ".join(cell.classes) for cell in band.query(".strip-cell")]


def test_at040b_memory_strip_valid_and_gap_cells(tmp_path: Path) -> None:
    """AT-040b / LLR-042.8 + batch-47 HLR-067 (black-box, C-10b): a gapped image
    with computed entropy renders a memory strip whose covered cells carry an
    entropy ``band-*`` class AND whose gaps carry the neutral discriminator
    (``sev-neutral``), so the strip still shows BOTH covered and gap regions.

    Intent: observe the shipped ``#ws_memstrip`` cells over case_02 (mapped ranges
    separated by real gaps). Amendment A (batch-47) replaced the covered cells'
    validity colouring with an ENTROPY-BAND colouring (``entropy_style.band_style``);
    the gap discriminator (neutral) is retained. A strip that painted every cell
    one class (lost the covered/gap distinction) fails.
    """
    from s19_app.tui.color_policy import css_class_for_severity
    from s19_app.validation.model import ValidationSeverity

    async def _drive() -> list[str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.update_sections()
            await pilot.pause()
            return _strip_cell_classes(app)

    classes = asyncio.run(_drive())
    assert classes, "case_02 must mount memory-strip cells"
    # Covered cells now carry an entropy band-* class (Amendment A, HLR-067);
    # gaps keep the neutral class from css_class_for_severity (single source).
    gap_class = css_class_for_severity(ValidationSeverity.NEUTRAL)
    assert any("band-" in c for c in classes), (
        f"case_02's covered ranges must produce an entropy band-* cell; got {classes}"
    )
    assert any(gap_class in c for c in classes), (
        f"case_02's gaps must produce a {gap_class} cell; got {classes}"
    )


def test_at040b_memory_strip_is_workspace_only(tmp_path: Path) -> None:
    """AT-040b (scope): the memory strip is present on ``#screen_workspace`` and
    ABSENT on another rail screen (A2L, key ``2``) — it is composed only inside
    the Workspace screen, so no other screen carries a ``#ws_memstrip`` node.

    Intent: a positive Workspace-only guard (D2) — the strip must not leak into
    the A2L/MAC/Issues/Map surfaces.
    """

    async def _drive() -> tuple[int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.update_sections()
            await pilot.press("2")  # real A2L rail key
            await pilot.pause()
            in_workspace = len(app.query("#screen_workspace #ws_memstrip"))
            in_a2l = len(app.query("#screen_a2l #ws_memstrip"))
            return in_workspace, in_a2l

    in_workspace, in_a2l = asyncio.run(_drive())
    assert in_workspace == 1, "the memory strip must live on #screen_workspace"
    assert in_a2l == 0, "no #ws_memstrip may exist under #screen_a2l"


def test_at040b_memory_strip_empty_when_no_file(tmp_path: Path) -> None:
    """AT-040b (negative): with no file loaded the memory strip is a neutral empty
    band — zero cells mounted — and rendering does not crash.

    Intent: the no-file path takes the neutral branch and never touches a parsed
    model; the band is safe before any load.
    """

    async def _drive() -> int:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = None
            app.update_sections()
            await pilot.pause()
            return len(_strip_cell_classes(app))

    assert asyncio.run(_drive()) == 0, "no file → neutral empty band (no cells)"


def test_at040b_memory_strip_cell_count_is_bounded(tmp_path: Path) -> None:
    """AT-040b / LLR-042.8 (DoS bound): a huge image mounts a BOUNDED number of
    strip cells — capped at the band's geometry-derived cell count
    (``cell_count_for_geometry(span, band_width, 1)``), never O(image size).

    Intent: the strip auto-scales like the batch-27 minimap; a hostile
    100-MB-span image must not mount ~10^8 widgets. The mounted count equals the
    pure geometry cap and stays ≤ the band width (rows=1) and far below the span.
    """
    from s19_app.tui.screens_directionb import cell_count_for_geometry

    huge_span = 100_000_000

    async def _drive() -> tuple[int, int]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            app.current_file = LoadedFile(
                path=tmp_path / "huge.s19",
                file_type="s19",
                mem_map={0: 0x11},
                row_bases=[0],
                ranges=[(0, huge_span)],
                range_validity=[True],
                errors=[],
                a2l_path=None,
                a2l_data=None,
            )
            app.update_sections()
            await pilot.pause()
            band = app.query_one("#ws_memstrip")
            band_width = band.content_size.width
            return len(_strip_cell_classes(app)), band_width

    mounted, band_width = asyncio.run(_drive())
    expected_cap = cell_count_for_geometry(huge_span, band_width, 1)
    assert mounted == expected_cap, (
        f"mounted strip cells must equal the geometry cap {expected_cap}; got {mounted}"
    )
    assert mounted <= band_width, "rows=1 strip mounts at most band-width cells"
    assert mounted < 10_000, (
        f"a {huge_span}-byte span must not mount O(span) cells; got {mounted}"
    )


def test_tc_042_8_strip_colour_is_pure_reuse_of_batch27_helpers() -> None:
    """TC-042.8 / LLR-042.8 (white-box): the strip's per-cell colouring and
    auto-scale are a pure function of ``ranges`` / ``range_validity`` computed via
    the reused batch-27 helpers — ``cell_status`` → ``status_to_css_class`` maps
    valid→sev-ok / invalid→sev-error / gap→sev-neutral, and
    ``cell_count_for_geometry`` bounds the cell count.

    Intent: pins that the strip reuses the frozen-safe minimap colour path (no new
    colour logic, no hard-coded hex) and that ``update_memory_strip`` reads only
    the parsed model — no new parse / coverage / validation call.
    """
    import ast
    import inspect

    from s19_app.tui.screens_directionb import (
        cell_count_for_geometry,
        cell_status,
        status_to_css_class,
    )

    # Pure colour reuse: the three statuses map to the canonical sev-* classes.
    valid = [(0, 8, True), (8, 16, False)]
    assert status_to_css_class(cell_status(0, 8, valid)) == "sev-ok"
    assert status_to_css_class(cell_status(8, 16, valid)) == "sev-error"
    assert status_to_css_class(cell_status(32, 48, valid)) == "sev-neutral"
    # Auto-scale bounds the count (rows=1): never more cells than band cols.
    assert cell_count_for_geometry(100_000_000, 40, 1) == 40
    assert cell_count_for_geometry(10, 40, 1) == 10
    assert cell_count_for_geometry(0, 40, 1) == 0

    # update_memory_strip reads LoadedFile.ranges/range_validity and calls only
    # the reused presentational helpers — no parse/validate/coverage helper.
    source = inspect.getsource(S19TuiApp.update_memory_strip)
    tree = ast.parse(source.lstrip())
    attrs = {n.attr for n in ast.walk(tree) if isinstance(n, ast.Attribute)}
    assert "ranges" in attrs and "range_validity" in attrs, (
        "update_memory_strip must read LoadedFile.ranges / range_validity"
    )
    # Bare-name AND attribute-form callees: batch-modular calls D1 names as
    # ``deps.parse_a2l_file(...)``, which a bare-name set never sees (E5 F1).
    calls = {
        n.func.id
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
    } | {
        n.func.attr
        for n in ast.walk(tree)
        if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
    }
    assert {"cell_status", "status_to_css_class", "cell_count_for_geometry"} <= calls, (
        f"update_memory_strip must reuse the batch-27 helpers; called {sorted(calls)}"
    )
    forbidden = {
        "validate_artifact_consistency",
        "build_sorted_range_index",
        "build_range_validity_s19",
        "build_range_validity_hex",
        "parse_a2l_file",
        "parse_mac_file",
    }
    assert forbidden.isdisjoint(calls), (
        f"update_memory_strip must not invoke parse/validate helpers; called {sorted(calls)}"
    )


def test_tc_042_12_memory_strip_touches_no_frozen_path() -> None:
    """TC-042.12 / LLR-042.12: the memory strip is render-side only — its render
    code lives in ``s19_app/tui/app/`` and reuses the batch-27 public helpers
    from ``screens_directionb`` (NOT in the engine-frozen set), so it adds 0 diff
    to any engine-frozen path.

    Intent: a directionb-side pointer that the engine-frozen invariant holds; the
    authoritative 0-diff proof is the standing guard
    ``test_tc031_engine_modules_have_no_diff_vs_main`` (+ ``test_engine_unchanged``),
    which fails if any frozen path (core.py / hexfile.py / range_index.py /
    validation/ / tui/a2l.py / tui/mac.py / tui/color_policy.py) changed.
    """
    import inspect

    import s19_app.tui.app as app_module
    import s19_app.tui.screens_directionb as sdb

    # The strip renderer is defined in the non-frozen app package.
    strip_file = Path(inspect.getsourcefile(S19TuiApp.update_memory_strip)).resolve()
    assert strip_file.parent == Path(app_module.__file__).resolve().parent, (
        f"update_memory_strip must live in the app package "
        f"(s19_app/tui/app/), got {strip_file}"
    )
    # The reused colour/geometry helpers live in the non-frozen screens module.
    for name in ("cell_status", "status_to_css_class", "cell_count_for_geometry"):
        assert hasattr(sdb, name), f"batch-27 helper {name} must be a public reuse"
    # No frozen engine module is imported into the strip's home module namespace
    # under a colour/parse alias (the strip colours only via status_to_css_class).
    assert app_module.status_to_css_class is sdb.status_to_css_class


# ---------------------------------------------------------------------------
# batch-31 (P1 quick strike) — Inc-1 geometry.
#
# AC-5 (B-06): the Workspace work-area file list is elastic (was a fixed
# 8-row cap), so taller terminals show more files.
# AC-6 (B-15): Memory Map cells render as a contiguous band — each cell
# fills its grid track with glyphs instead of one centered glyph flanked
# by blank columns.
# ---------------------------------------------------------------------------


def test_ac5_files_list_grows_beyond_legacy_cap(tmp_path: Path) -> None:
    """AC-5 / B-06: `#files_list` is elastic, not capped at 8 rows.

    Intent: the operator reported the work-area file window was too small to
    show the available files. The fix replaces the fixed `height: 8` with a
    `1fr` share of `#ws_left` (AC-5 as amended after geometry measurement):
    at 80x50 the list must exceed the old 8-row cap, and at 80x24 — where the
    pane has only ~3 content rows and the old fixed 8 OVERFLOWED it, starving
    the sections list — both lists must keep >= 1 visible row. A loaded file
    is installed first because the Workspace shows its empty-state panel
    (content hidden, heights 0) until `current_file` is set (LLR-002.3).

    Traces: R-TUI-029.8.
    """

    async def _drive(size: "tuple[int, int]") -> "tuple[int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=size) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.action_show_screen("workspace")
            await pilot.pause()
            files_h = app.query_one("#files_list").outer_size.height
            sections_h = app.query_one("#sections_list").outer_size.height
            return files_h, sections_h

    files_h, sections_h = asyncio.run(_drive((80, 50)))
    assert files_h > 8, (
        f"#files_list must exceed the legacy 8-row cap at 80x50; got {files_h}"
    )
    assert sections_h > 8, (
        f"#sections_list must share the pane elastically at 80x50; got {sections_h}"
    )
    files_h_24, sections_h_24 = asyncio.run(_drive((80, 24)))
    assert files_h_24 >= 1 and sections_h_24 >= 1, (
        "at 80x24 both lists must remain visible (the old fixed 8 overflowed "
        f"the 3-row pane); got files={files_h_24}, sections={sections_h_24}"
    )


# RETIRED batch-45 (R-TUI-060): ``test_ac6_map_cells_render_contiguous_band``
# (B-15) asserted the ``MapCell`` glyph-fill contiguity across the grid tracks.
# The entropy band view removes the cell grid entirely (the band bar is a single
# proportional segment row), so the gutter-artifact invariant no longer applies.


# ---------------------------------------------------------------------------
# batch-31 Inc-2 — AC-3 (B-04) Issues PgUp/PgDn actually page, and AC-7
# (B-20) a visible Workspace "Load project" button wired to the existing
# `action_load_project` flow.
# ---------------------------------------------------------------------------


def test_ac3_issues_pgdn_pgup_page_the_grouped_panel(tmp_path: Path) -> None:
    """AC-3 / B-04: PgDn / PgUp page the Issues window (RED-first: the keys
    named by `GroupedIssuesPanel.TRUNCATION_NOTE` had no binding at all).

    Intent: with more filtered issues than one page, pressing PgDn on the Issues
    screen must advance `_validation_issues_window_start` by one page (and
    re-render), and PgUp must rewind it — through the real key dispatch, not by
    calling the action directly. The page stride is the grouped-panel mount cap
    `_GROUP_DISPLAY_MAX`, not the configured viewer page size (field-audit B1 —
    a larger stride skipped rows past the cap).
    """
    from s19_app.tui.issues_view import _GROUP_DISPLAY_MAX
    from s19_app.validation.model import ValidationIssue, ValidationSeverity

    async def _drive() -> "tuple[int, int, int]":
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app._validation_issues = [
                ValidationIssue(
                    code="SEEDED_ISSUE",
                    severity=ValidationSeverity.WARNING,
                    message=f"seeded issue {i}",
                    artifact="s19",
                    address=i,
                )
                for i in range(app.validation_issues_page_size * 2 + 5)
            ]
            app.action_show_screen("issues")
            app.update_validation_issues_view()
            await pilot.pause()
            start_before = app._validation_issues_window_start
            await pilot.press("pagedown")
            await pilot.pause()
            start_after_down = app._validation_issues_window_start
            await pilot.press("pageup")
            await pilot.pause()
            start_after_up = app._validation_issues_window_start
            return start_before, start_after_down, start_after_up

    before, after_down, after_up = asyncio.run(_drive())
    assert before == 0
    assert after_down == _GROUP_DISPLAY_MAX, (
        f"PgDn must advance the issues window by one page (the mount-cap "
        f"stride {_GROUP_DISPLAY_MAX}); got {after_down}"
    )
    assert after_up == 0, f"PgUp must rewind the issues window; got {after_up}"


def test_ac7_workspace_load_project_button(tmp_path: Path) -> None:
    """AC-7 / B-20: the Workspace shows a "Load project" button that opens
    the same Load dialog as key `p` (RED-first: no such button).

    Intent: the load-project flow existed only behind the undiscoverable `p`
    key. A visible button in the Workspace left pane must push the modal
    project list when at least one saved project exists.

    Inc 9b re-pin (Q9, Q7): the project list is the one ``LoadDialog``; the
    saved project holds a ``project.json`` so it is still a listed project
    (LLR-173.4a).
    """
    from tests.support.b100_load_dialog import is_load_dialog

    async def _drive() -> "tuple[bool, bool]":
        app = S19TuiApp(base_dir=tmp_path)
        (app.workarea / "demo_project").mkdir(parents=True, exist_ok=True)
        (app.workarea / "demo_project" / "project.json").write_text(
            '{"schema_version": 1}', encoding="utf-8"
        )
        async with app.run_test(size=(120, 30)) as pilot:
            await pilot.pause()
            _install_case_02_loaded_file(app)
            app.action_show_screen("workspace")
            await pilot.pause()
            button = app.query_one("#ws_load_project_button")
            visible = button.display and not button.has_class("hidden")
            button.press()
            # Inc 9b E4: wait (bounded) until the dialog is mounted and holds
            # its list focus; one pause did not always deliver the Pressed
            # message, and leaving the app mid-mount raised in on_mount.
            for _ in range(200):
                await pilot.pause()
                if is_load_dialog(app.screen) and getattr(
                    app.screen.focused, "id", None
                ) == "load_list":
                    break
            pushed = is_load_dialog(app.screen)
            return bool(visible), pushed

    visible, pushed = asyncio.run(_drive())
    assert visible, "#ws_load_project_button must be visible on the Workspace"
    assert pushed, "pressing the button must push the Load dialog (same as key 'p')"


# ---------------------------------------------------------------------------
# batch-31 Inc-4 — AC-1 (B-01): Memory Map "Open in Hex View" must move the
# hex window to the selected cell's region even when the coarse cell start is
# not itself a present 16-aligned row base (the live bug: the exact-membership
# guard in `update_hex_view` silently skipped the reposition).
# ---------------------------------------------------------------------------


def _install_two_far_ranges_loaded_file(app: "S19TuiApp", tmp_path: Path) -> "object":
    """Install a synthetic two-range image whose ranges sit ~1 MiB apart.

    Each range is exactly one 200-row hex page (3200 bytes), so range B's
    rows live on page 2 — a window that stays on page 1 provably does NOT
    render them. Built through the real emit → S19File → build_loaded_s19
    pipeline (no hand-mocked LoadedFile).
    """
    from s19_app.core import S19File
    from s19_app.tui.changes import emit_s19_from_mem_map
    from s19_app.tui.services.load_service import build_loaded_s19

    ranges = [(0x1000, 0x1000 + 3200), (0x100000, 0x100000 + 3200)]
    mem_map = {
        addr: (addr & 0xFF) for start, end in ranges for addr in range(start, end)
    }
    path = tmp_path / "two_far_ranges.s19"
    path.write_text(emit_s19_from_mem_map(mem_map, ranges), encoding="ascii")
    loaded = build_loaded_s19(path, S19File(str(path)), a2l_path=None, a2l_data=None)
    app.current_file = loaded
    app._apply_empty_state()
    return loaded


# RETIRED batch-45 (R-TUI-060): ``test_ac1_open_in_hex_snaps_to_nearest_present_
# row`` (B-01) drove the Open-in-Hex nearest-present-row snap through the removed
# ``MapCell`` + ``on_map_cell_selected`` surface. RE-COVERED in Inc-3 (R-TUI-062)
# by ``test_b01_region_click_snaps_hex_to_far_range`` — a real region click over
# a far range plus the direct absent-in-gap ``update_hex_view`` snap assertion.
# (Coverage flag closed.)


# ===========================================================================
# batch-38 US-065 (B-16) / R-TUI-054 — change-set free-path label clarity
#
# The Patch Editor's change-document section title and the free-path
# ``#patch_doc_path_input`` placeholder must read as an alternative way to
# point at the SAME primary change-set (not a second / "v2" file). Per
# LLR-065.1/LLR-065.2 (01-requirements §3.1, M3): the :1854 entries-pane
# title drops the "v2" token, and the placeholder carries the
# alternative-to-dropdown framing.
# ===========================================================================

# Pinned copy — 01-requirements §3.1 / LLR-065.1 / LLR-065.2 (verbatim).
# batch-94 Inc-001: the in-body section-title Label retired with the pe_b
# rework (batch-48 Amendment D precedent — the window's border title
# supersedes the in-body title; the protected property "the window
# self-describes as the change-document surface" rides the border title).
# batch-97 Inc-4 (named supersession, HLR-144 / pe_A): the superscript ordinal
# named the window's read order in the retired three-window regime; the
# ledger + inspector layout has one titled ledger, so the title is plain.
# Inc 8 R-TUI-063.6 / R-TUI-063.7 (withdrawn): the ledger's border title PATCH SCRIPT leaves with
# its border; the landing pane that holds the ledger is titled LANDS IN on every tab.
PATCH_DOC_SECTION_TITLE = "LANDS IN"
PATCH_DOC_PATH_PLACEHOLDER = (
    "or type a path to the same change-set JSON "
    "(alternative to the patches/ dropdown)"
)


def _patch_label_and_placeholder(tmp_path: Path) -> tuple[str, str]:
    """Open the Patch Editor and return its change-doc title + path placeholder.

    Summary:
        Drive ``S19TuiApp`` headlessly, activate the Patch Editor rail screen,
        and read the two rendered strings that US-065 relabels: the SCRIPT
        window's border title (batch-94 form — the in-body
        ``patch-section-title`` Label retired with the rework) and the
        ``#patch_doc_path_input`` free-path placeholder (``:1904``).

    Args:
        tmp_path: Per-test temp dir used as the app ``base_dir``.

    Returns:
        A ``(title_text, placeholder_text)`` tuple of the rendered plain-text
        strings, for verbatim assertion by AT-065a / TC-332.

    Raises:
        textual.css.query.NoMatches: If either widget is absent (compose drift).

    Data Flow:
        run_test → action_show_screen("patch") → query_one the title Label and
        the path Input → extract plain text.

    Dependencies:
        Uses:
            - S19TuiApp.action_show_screen
            - textual.widgets.Label / Input
        Used by:
            - test_at065a_change_doc_label_reads_as_dropdown_alternative
            - test_tc332_change_doc_copy_pins_verbatim

    Example:
        >>> title, placeholder = _patch_label_and_placeholder(tmp_path)
        >>> title
        'Change document (JSON)'
    """
    from textual.widgets import Label

    async def _drive() -> tuple[str, str]:
        app = S19TuiApp(base_dir=tmp_path)
        async with app.run_test(size=(120, 40)) as pilot:
            await pilot.pause()
            app.action_show_screen("patch")
            await pilot.pause()
            # batch-94: the title is the SCRIPT window's border title (the
            # in-body Label retired with the rework).
            title = app.query_one("#patch_inspector").border_title  # Inc 8 R-TUI-063.6: was #patch_win_script
            placeholder = app.query_one(
                "#patch_doc_path_input", Input
            ).placeholder
            return title, placeholder

    return asyncio.run(_drive())


def test_at065a_change_doc_label_reads_as_dropdown_alternative(
    tmp_path: Path,
) -> None:
    """AT-065a: the change-doc title + free-path placeholder drop "v2" framing.

    Intent: US-065 (R-TUI-054) — a Patch Editor user reads the free-path field
    as an alternative way to point at the SAME primary change-set (not a second
    / "v2" file). Black-box through the shipped ``PatchEditorPanel`` surface:
    the SCRIPT window's border title (the in-body Label retired at
    batch-94 with the pe_b rework — the border title supersedes it per the
    batch-48 Amendment D precedent) and the
    ``#patch_doc_path_input`` placeholder are asserted verbatim, the
    alternative-to-dropdown tokens are present, and the substring ``v2`` is
    absent from BOTH (C-10 content assertion, not merely non-empty).

    RED counterfactual: at ``main`` the title is ``"Change document (v2 JSON)"``
    and the placeholder ``"path to v2 change-set .json"`` — the verbatim-equality
    and "no v2" assertions fail. (Batch-94 note: the title observable moved to
    the border title; the placeholder pin is unchanged.)
    """
    title, placeholder = _patch_label_and_placeholder(tmp_path)

    assert title == PATCH_DOC_SECTION_TITLE, (
        f"section title must read {PATCH_DOC_SECTION_TITLE!r}, got {title!r}"
    )
    assert placeholder == PATCH_DOC_PATH_PLACEHOLDER, (
        f"placeholder must read {PATCH_DOC_PATH_PLACEHOLDER!r}, "
        f"got {placeholder!r}"
    )
    for token in ("alternative to", "same change-set", "patches/ dropdown"):
        assert token in placeholder, (
            f"placeholder must state it is an {token!r}; got {placeholder!r}"
        )
    assert "v2" not in title, f"title must not mention 'v2'; got {title!r}"
    assert "v2" not in placeholder, (
        f"placeholder must not mention 'v2'; got {placeholder!r}"
    )


def test_tc332_change_doc_copy_pins_verbatim(tmp_path: Path) -> None:
    """TC-332: the two rendered strings equal the pinned copy verbatim.

    Intent: LLR-065.1 / LLR-065.2 — white-box pin of the exact composed copy.
    The rendered SCRIPT-window border title (batch-94 form — the in-body
    Label retired with the rework) and the
    ``#patch_doc_path_input`` placeholder must equal the module-level pinned
    constants byte-for-byte (the single source of truth the wording is locked
    to), with ``v2`` absent from both.
    """
    title, placeholder = _patch_label_and_placeholder(tmp_path)

    assert title == PATCH_DOC_SECTION_TITLE
    assert placeholder == PATCH_DOC_PATH_PLACEHOLDER
    assert "v2" not in title and "v2" not in placeholder
