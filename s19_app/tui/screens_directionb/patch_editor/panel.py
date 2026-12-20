"""s19_app.tui.screens_directionb.patch_editor.panel - the thin PatchEditorPanel (class-level statements and lifecycle methods moved verbatim from patch_editor.py at 2dbd7d5a)."""
from __future__ import annotations

import bisect
from typing import List, Mapping, Optional, Sequence, Tuple, Union
from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Horizontal, ScrollableContainer
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, ContentSwitcher, DataTable, Input, Select, Static, TextArea
from ...a2l_definition import describe_definitions, describe_in_context
from ...a2l_parameter_picker import A2LParameterPicker, PAGE_SIZE
from ...definition_sheet import StagedOverlay
from ...insight_style import CYAN, DGRAY, GREEN, PURPLE, RED, YELLOW, label_value
from ...os_clipboard_input import _CLIPBOARD_READ_CAP_CHARS
from ...patch_raw_packer import DEFAULT_RAW_MAX_BYTES, _sanitize_raw_token
from ....utils import safe_text
from ..shared import CheckLayout
from .shared import PatchLayout, _Unset, _UNSET
from .bench_sheet import ArrayBenchSheet
from .layout import LayoutMixin, RawTargetPane
from .a2l_picker import A2lPickerMixin
from .document import DocumentMixin, _sanitize_json_token as _sanitize_panel_token
from .entries import EntriesMixin
from .actions import ActionsMixin
from .checks import ChecksMixin


class PatchEditorPanel(
    LayoutMixin,
    A2lPickerMixin,
    DocumentMixin,
    EntriesMixin,
    ActionsMixin,
    ChecksMixin,
    ScrollableContainer,
):
    """Consolidated Patch Editor rail screen — the single v2 change flow.

    Summary:
        Lays out the Direction B Patch Editor as **one** change-flow section
        operating on v2 ``s19app-changeset`` JSON documents (LLR-003.1,
        batch-07 increment E3a): an entries ``DataTable`` (kind / address /
        value-or-bytes / status / linkage), address + string-value + bytes
        ``Input`` fields wired to add / edit / remove for **both** entry
        kinds, and one control row — Load / Validate / Apply / Save /
        Run checks — over a change-file path ``Input``. The batch-03
        parameter section, the ``.cdfx`` file row, and the batch-04
        selective-export control no longer exist (HLR-003 statement 2).

        Two further surfaces ride the panel:

        - **Declaration faults** (LLR-002.8) — a persistent fault listing
          plus a count line, re-rendered from the service's issue store
          after every action and cleared only by a clean re-validate or a
          clean re-load; never a transient status-line-only message.
        - **Save-back prompt** (LLR-002.7 UI half) — an inline row, hidden
          until an apply writes ≥1 entry on an S19 image, carrying an
          editable filename ``Input`` pre-filled with the
          ``<variant_id>-patched.s19`` suggestion and confirm / decline
          buttons that post a :class:`SaveBackDecision` message.
        - **Check results** (LLR-004.5) — one ``Static`` row per check
          entry coloured by its ``sev-*`` class, plus an aggregate-count
          status line.

        The panel stays **presentational**: a control press does not call
        the ``changes`` package directly — it posts an
        :class:`ActionRequested` (or :class:`SaveBackDecision`) message that
        ``app.py`` handles by calling ``services.change_service``; the
        screen then receives display rows back via the ``refresh_*``
        methods. No JSON / model logic lives in this widget (constraint
        C-7).

    Args:
        None

    Returns:
        None

    Data Flow:
        - Every control posts ``ActionRequested``; ``app.py`` routes it to
          ``ChangeService`` and calls :meth:`refresh_entries` /
          :meth:`refresh_issues` (and :meth:`refresh_check_results` after a
          check run) with the shaped results.
        - The save-back confirm / decline controls post
          ``SaveBackDecision`` — deliberately **not** an ``ActionRequested``
          action, so the routed action set stays exactly the LLR-003.2
          eight plus the single E6 extension (``execute_scope`` — nine
          total, F-A-15). The scope-cycling button is selector state only
          and posts no message.

    Dependencies:
        Used by:
            - ``S19TuiApp._compose_screen_patch`` / ``S19TuiApp`` action
              wiring

    Example:
        >>> panel = PatchEditorPanel()
        >>> panel.id
        'patch_editor_panel'
    """

    #: The ledger's empty-state line (LLR-148.9): one English line, short
    #: enough for the 118-column ledger (65 cells), so it never wraps.
    EMPTY_STATE_TEXT = "No entries yet: Add one, paste a change-set or Load a file."

    #: The JSON view's state before any document reaches it (D4 (4), LLR-148.9).
    JSON_VIEW_EMPTY_TEXT = "No document yet: Load, paste or Add."

    #: The Checks tab's state line before any run (LLR-148.9).
    CHECKS_NO_RUN_TEXT = "No check run yet: press Run checks."

    #: The landing pane's four tabs: (chip id, label, pane id, border title).
    #: batch-103 Inc 8 (R-TUI-063.3, .6): Patch script (the ledger) first;
    #: every title is ``LANDS IN``. The A2L tab left: the shared picker rides
    #: the filter row and ``Use parameter`` the Inspector tab (D-1 A).
    _TABS = (
        ("patch_tab_script", "Patch script", "patch_win_script", "LANDS IN"),
        ("patch_tab_inspector", "Inspector", "patch_pane_inspector", "LANDS IN"),
        ("patch_tab_json", "JSON", "patch_win_json", "LANDS IN"),
        ("patch_tab_checks", "Checks", "patch_win_checks", "LANDS IN"),
    )


    _ENTRIES_COLUMNS = ("Kind", "Address", "Value / bytes", "Status", "Linkage")

    #: Check-glyph → render style (batch-48 LLR-077.3). The glyph is FOLDED
    #: into the ``Kind`` cell as its own leading span, so this map lives at the
    #: render boundary while ``ChangeService`` owns the token → glyph half —
    #: the panel imports nothing from the service layer (C-7 purity).
    #:
    #: The two halves are keyed on the same 4 characters in two modules, so
    #: ``test_tui_patch_glyphs.py::test_tc077_3_glyph_map`` asserts they stay
    #: TOTAL over each other. Without that guard a glyph renamed on the service
    #: side would fall through to the ``·`` style and mis-colour silently.
    _GLYPH_STYLE = {
        "✓": GREEN,
        "✗": RED,
        "◐": YELLOW,
        "·": DGRAY,
    }

    #: Cell budget for the CHECKS pass/fail strip's bar (LLR-078.1).
    #:
    #: ⚠ RESOLVED at Inc-5 (the Inc-4 F1 note is superseded; its history is in
    #: the increment record). The strip is an INTENTIONAL TWO-LINE widget:
    #: counts on line 1, bar on line 2. The C-29 measurement chain that forces
    #: it, RE-MEASURED at Inc-5 against the real container:
    #:
    #:   120x30  window w=22 → body interior w=18 → STRIP CONTENT w=14
    #:    80x24  window w=68 → body interior w=66 → STRIP CONTENT w=62
    #:
    #: **14 is the budget at 120x30 — the batch's primary regime.** Two figures
    #: above it were each one container too generous: 22-23 is the WINDOW width
    #: (``test_tui_patch_layout.py:56-58``, which Inc-4 sized 8 cells against),
    #: and 16 is the BODY's content width. Each level costs borders + padding.
    #:
    #: The one-line layout does not fit at ANY separator width: the counts
    #: alone are 15 chars at the old spacing, and even the tightest form
    #: (``✓123 ✗456 ◐789`` = 14 exactly) leaves 0 cells for a bar. Worse, the
    #: old one-line form did not merely overflow — it wrapped MID-TOKEN once a
    #: count reached 2 digits, orphaning ``◐`` from its number and making the
    #: number read as a label on the bar:
    #:
    #:   agg 12/34/56 → line0 '✓ 12  ✗ 34  ◐ '   line1 '56  █░░░░░░░  '
    #:
    #: That is a WRONG-ANSWER defect on a verdict surface, reachable by any
    #: change-set with >= 10 entries — not an overflow nuisance. Making the two
    #: lines intentional costs nothing at 120x30 (h=2 is what already painted)
    #: and one scrolled row at 80x24, and it removes the mid-token wrap.
    #:
    #: REJECTED: responsive width (needs geometry in the builder — a
    #: first-layout-0 hazard, and it breaks the ``__new__`` unit tests) ·
    #: dropping the bar (fits, but guts HLR-078's proportional bar — an
    #: acceptance relaxation, not an implementation choice).
    _CHECK_STRIP_BAR_CELLS = 8

    #: The history strip's key-hint line (LLR-081.2). The two bindings are the
    #: batch-40 S2 ``ctrl+z`` / ``ctrl+y`` pair; this batch adds NO App-level
    #: ``Binding(show=True)``, so the hint is panel-local text and C-28's
    #: shared-chrome census does not fire (LLR-081.4).
    _HISTORY_HINT = "ctrl+z / ctrl+y"

    #: The history strip's TWO-LINE shape — position on line 1, key hints on
    #: line 2 — is intentional, and the C-29 budget it is measured against is
    #: the SCRIPT window's, NOT the CHECKS window's. MEASURED at Inc-6 with the
    #: strip mounted (`region` / `content_region` off the live tree):
    #:
    #:   120x30  #patch_history_controls content w=38 → STRIP CONTENT w=38
    #:    80x24  #patch_history_controls content w=64 → STRIP CONTENT w=64
    #:
    #: **38 is the budget — do NOT inherit ``_CHECK_STRIP_BAR_CELLS``'s 14.**
    #: That 14 is the CHECKS window's content width at 120x30, and at that
    #: regime the patch layout is a 3-column split in which the SCRIPT window is
    #: nearly three times wider (44 vs 22). Inheriting a figure measured on a
    #: sibling container is precisely the C-29 error, and the record was sitting
    #: right there in `_CHECK_STRIP_BAR_CELLS` inviting it.
    #:
    #: Line 1's worst case is bounded WITHOUT a width assumption: ``back`` and
    #: ``forward`` are snapshot counts that `_push_history` evicts at
    #: `_HISTORY_MAX` (20) and `undo`/`redo` conserve, so ``back + forward <=
    #: 20`` and every count is at most 2 digits. The widest reachable line 1 is
    #: ``↶ 20 back  ↷ 0 fwd  20/20`` = 25 cells; line 2 is 15. Both clear 38
    #: with room, so the two lines are a READING-ORDER choice (position, then
    #: how to move it), not a wrap workaround like the CHECKS strip's.
    _HISTORY_STRIP_BUDGET_COLS = 38

    #: The shared 64 KiB paste cap, in CHARS (LLR-079.4). Aliased from the
    #: single source (``os_clipboard_input.py:72``) rather than re-spelled, so
    #: the gauge's denominator and the truncation it predicts cannot drift.
    _PASTE_CAP_CHARS = _CLIPBOARD_READ_CAP_CHARS
    #: Percent-of-cap cutoffs for the gauge's escalation (:func:`cap_gauge_style`).
    #: ``100`` is lower-inclusive, so AT the cap — the first point at which the
    #: next pasted character is silently dropped — already reads bold.
    _PASTE_GAUGE_WARN_PCT = 75.0
    _PASTE_GAUGE_BAD_PCT = 100.0

    #: The E6 execution scopes in selector cycle order (LLR-006.6) and their
    #: button labels. The scope tokens are the service vocabulary
    #: (``variant_execution_service.EXECUTION_SCOPES``) spelled locally so
    #: this view widget imports nothing from the service layer.
    EXECUTE_SCOPES = ("active", "all", "assignments")
    _SCOPE_LABELS = {
        "active": "active variant",
        "all": "all variants",
        "assignments": "per assignment",
    }

    #: The ledger window's border title (LLR-075.1). CONSTANT author string —
    #: never file-derived (C-17). batch-97: the inspector's title follows the
    #: active tab (``_TABS``); the JSON and CHECKS panes have no border.
    _WINDOW_BORDER_TITLES = {
        "patch_win_script": "PATCH SCRIPT",
    }

    #: The JSON tab's subtitle on the inspector border (LLR-075.1) — the
    #: change-set schema token, spelled locally (C-7).
    _JSON_SCHEMA_SUBTITLE = "v2 schema"

    #: The CHECKS pane's subtitle before any check run (LLR-075.1).
    _NO_RUN_SUBTITLE = "no run yet"

    #: The save-back S19 record widths in selector cycle order (US-015 /
    #: LLR-015.3). 32 is the default (the populated-S0 / 32-byte mode); 16 is
    #: the legacy empty-S0 / 16-byte mode. Spelled locally so this view widget
    #: imports nothing from the engine or service layer.
    SAVEBACK_WIDTHS = (32, 16)

    #: The save-back output formats in press order (I-10.5): (kind, name,
    #: suffix) — the engine's kind strings spelled locally so this view widget
    #: imports nothing from the engine or service layer, as SAVEBACK_WIDTHS.
    SAVEBACK_FORMATS = (("s19", "S19", ".s19"), ("hex", "Intel HEX", ".hex"))

    #: The DOCUMENT tally's bar width (pe_A, design §3).
    _TALLY_BAR_CELLS = 12

    #: Staged-only empty-sheet copy (R-PUX1-004).
    _STAGED_EMPTY_ZERO_TEXT = (
        "No staged parameters yet — edit a row or press Alt+G to show all."
    )
    _STAGED_EMPTY_FILTERED_TEXT = (
        "No staged parameters match the current filter — clear filter or press Alt+G."
    )

    DEFAULT_CSS = """
    PatchEditorPanel #patch_staged_filter_button {
        min-width: 6;
        margin-left: 1;
    }
    PatchEditorPanel #patch_staged_filter_button.-staged-active {
        background: $accent;
        color: $text;
        text-style: bold;
    }
    PatchEditorPanel.-narrow-filter #patch_staged_filter_button {
        margin-left: 0;
        padding: 0;
    }
    PatchEditorPanel #patch_ledger_jump_button,
    PatchEditorPanel #patch_ledger_delete_button {
        min-width: 4;
        margin-left: 1;
    }
    PatchEditorPanel #patch_whole_bytes_button {
        min-width: 4;
        margin-left: 1;
        margin-right: 0;
    }
    PatchEditorPanel #patch_whole_bytes_button.-raw-active {
        background: $accent;
        color: $text;
        text-style: bold;
    }
    PatchEditorPanel.-narrow-filter #patch_ledger_jump_button,
    PatchEditorPanel.-narrow-filter #patch_ledger_delete_button,
    PatchEditorPanel.-narrow-filter #patch_whole_bytes_button {
        margin-left: 0;
        padding: 0;
    }
    PatchEditorPanel.-narrow-filter #patch_whole_bytes_button {
        margin-right: 0;
    }
    PatchEditorPanel #patch_json_verdict {
        height: 1;
        text-wrap: nowrap;
        text-overflow: ellipsis;
    }
    """

    #: Panel-local Commit Pipeline, Raw Target, Staged-Only & Ledger Delete bindings (R-PE-V2.24, R-PUX1-002/.009/.010).
    BINDINGS = [
        Binding("alt+v", "pipeline_validate", "Validate", show=False),
        Binding("alt+a", "pipeline_apply", "Apply loaded changes", show=False),
        Binding("alt+w", "pipeline_write", "Write file", show=False),
        Binding("alt+j", "pipeline_save", "Save JSON", show=False),
        Binding("alt+r", "toggle_raw_target", "Raw target", show=False),
        Binding("alt+g", "toggle_staged_only", "Staged only", show=False),
        Binding("delete", "delete_ledger_entry", "Unstage entry", show=False),
        Binding("escape", "close_raw_target_if_open", "Close Whole Bytes", show=False),
    ]

    #: Class-level defaults keep ``PatchEditorPanel.__new__`` unit tests safe (F-9, F-11).
    _applied_in_ram: bool = False
    _written_to_disk: bool = False
    _raw_target_override: bool = False
    _raw_target_manual: bool = False
    _raw_focus_armed: bool = False
    _had_a2l: bool = False
    _saveback_submitted: bool = False
    _last_stepper_width: int = 0
    _staged_only: bool = False
    _narrow_filter: bool = False
    _paste_import_visible: bool = False
    _last_a2l_source: object = None

    # Layout rules for the v2 widget ids live in styles.tcss, in the one
    # scoped section ``/* batch-97 patch_editor */`` (D23).


    class ActionRequested(Message):
        """A Patch Editor control was triggered — ``app.py`` should act.

        Summary:
            Posted by the entry add / edit / remove controls and the
            document control row. The widget carries **no**
            ``changes``-package logic; this message hands the action and
            the current input-field values to ``app.py``, which calls
            ``ChangeService`` and feeds the shaped rows back via the
            panel's ``refresh_*`` methods. The routable action set is
            exactly the LLR-003.2 v2 eight at E3a (extended by
            ``execute_scope`` at E6).

        Args:
            action (str): One of ``"add_entry"`` / ``"edit_entry"`` /
                ``"remove_entry"`` / ``"load_doc"`` / ``"validate_doc"`` /
                ``"apply_doc"`` / ``"save_doc"`` / ``"run_checks"``.
            address_text (str): The entry-address input's current text.
            value_text (str): The string-value input's current text.
            bytes_text (str): The hex-bytes input's current text.
            path_text (str): The change-file path input's current text —
                used by the ``"load_doc"`` action.
            scope_text (str): The execution scope the selector currently
                shows (one of ``EXECUTE_SCOPES``) — used by the E6
                ``"execute_scope"`` action; empty default keeps the E3a
                constructions unchanged.
            paste_text (str): The paste ``TextArea``'s current text — used
                by the batch-13 ``"parse_paste"`` action (LLR-014.2); empty
                default keeps the prior constructions unchanged.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_action_requested``
        """

        def __init__(
            self,
            action: str,
            address_text: str = "",
            value_text: str = "",
            bytes_text: str = "",
            path_text: str = "",
            scope_text: str = "",
            paste_text: str = "",
        ) -> None:
            super().__init__()
            self.action = action
            self.address_text = address_text
            self.value_text = value_text
            self.bytes_text = bytes_text
            self.path_text = path_text
            self.scope_text = scope_text
            self.paste_text = paste_text

    class SaveBackDecision(Message):
        """The operator answered the post-apply save prompt (LLR-002.7).

        Summary:
            Posted by the save-back confirm / decline buttons. Deliberately
            a separate message class — not an ``ActionRequested`` action —
            so the LLR-003.2 routed action set stays exactly eight at E3a.

        Args:
            filename (Optional[str]): The (possibly edited) target filename
                when the operator confirmed; ``None`` when declined — the
                app persists nothing and ``ChangeSummary.saved_path`` stays
                ``None``.
            bytes_per_line (int): The data-bytes-per-S19-record width the
                operator selected (``{16, 32}``, default 32) — carried only on
                a confirm so ``app.py`` can thread it (and the matching S0
                policy) into ``ChangeService.save_patched`` (US-015 / LLR-015.3).
            output_format (Optional[str]): The output format a confirm carries
                (``"s19"`` or ``"hex"``, I-10.5); ``None`` on a decline (never
                read) and on a confirm built without it, which the engine
                refuses rather than silently writing S19 (E3-5).

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_save_back_decision``
        """

        def __init__(
            self,
            filename: Optional[str],
            bytes_per_line: int = 32,
            output_format: Optional[str] = None,
        ) -> None:
            super().__init__()
            self.filename = filename
            self.bytes_per_line = bytes_per_line
            self.output_format = output_format

    class BeforeAfterReportRequested(Message):
        """The operator activated the persistent before/after control (US-061).

        Summary:
            Posted by the ``#patch_before_after_button`` in the persistent
            report row revealed after a successful save-back (LLR-061.1).
            Carries no payload — it is a pure trigger: ``app.py`` routes it to
            the single existing ``action_before_after_report`` writer
            (LLR-061.2), so the control adds no new report-writing code and the
            ``b`` accelerator stays bound to the same handler.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_before_after_report_requested``
        """

    class ValidateRefreshJsonRequested(Message):
        """The operator activated "Validate & Refresh" in the JSON tab (R-PUX2-003, R-PUX2-004)."""

    class EditJsonRequested(Message):
        """The operator activated the "Edit JSON" control (US-064b).

        Summary:
            Posted by ``#patch_edit_json_button`` to open the full-size JSON
            popup (``ChangeSetJsonScreen``) over the current paste buffer
            (LLR-064b.1). Carries the ``#patch_paste_text`` contents so the app
            can seed the popup without a second query. The button is DISABLED
            whenever a file-backed document is loaded (R-TUI-053.5 A-01
            data-loss guard), so this message is only posted for a
            paste-authored / empty document; the app re-checks the guard
            predicate defensively before pushing the popup.

        Args:
            paste_text (str): The current ``#patch_paste_text`` buffer — the
                paste-authored change-set JSON to seed the popup editor with.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_edit_json_requested``
        """

        def __init__(self, paste_text: str = "") -> None:
            super().__init__()
            self.paste_text = paste_text

    class ChangeFileSelected(Message):
        """The operator picked a change file from the patches dropdown (US-026).

        Summary:
            Posted when ``#patch_doc_file_select`` fires ``Select.Changed`` with
            a concrete filename (not the blank sentinel). Carries the listed
            value only (``checks/<n>``, ``patches/<n>`` or ``library/<n>`` in a
            project; the bare name without one) — the panel owns no
            ``changes``-package logic and no path resolution; ``app.py``
            resolves the value against its homes through the pick guard
            (``_resolve_listed_file``) and routes it through the existing
            ``ChangeService.load`` path. Blank / cleared selections
            post nothing (a blank is not a load request).

        Args:
            filename (str): The chosen change-file's bare component
                (``match.name``), e.g. ``"changes.json"``.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_change_file_selected``
        """

        def __init__(self, filename: str) -> None:
            super().__init__()
            self.filename = filename

    class UndoRequested(Message):
        """The operator activated the change-set Undo control (US-068a).

        Summary:
            Posted by ``#patch_undo_button`` — routed to
            ``ChangeService.undo()`` (LLR-068a.2/.3). Carries no payload: it is
            a pure trigger, so ``app.py`` restores the prior change-set and
            re-renders the entries table. The button is DISABLED whenever a
            file-backed document is loaded (LLR-068a.4 A-01 data-loss guard),
            so this message is only posted for a paste-authored / empty
            document.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_undo_requested``
        """

    class RedoRequested(Message):
        """The operator activated the change-set Redo control (US-068a).

        Summary:
            Posted by ``#patch_redo_button`` — routed to
            ``ChangeService.redo()`` (LLR-068a.2/.3). Carries no payload: it is
            a pure trigger, so ``app.py`` re-applies the undone change-set and
            re-renders the entries table. DISABLED for a file-backed document
            (LLR-068a.4 A-01 guard), mirroring :class:`UndoRequested`.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_redo_requested``
        """

    class EntryEditJsonRequested(Message):
        """The operator activated the per-entry Edit-JSON control (US-068b).

        Summary:
            Posted by ``#patch_entry_edit_json_button`` — the per-entry JSON
            control (LLR-068b.1), DISTINCT from the whole-set
            ``#patch_edit_json_button`` and the field-populate
            ``#patch_entry_edit_button``. Carries the SELECTED row index of
            ``#patch_doc_entries_table`` so ``app.py`` seeds ``EntryJsonScreen``
            with that one entry's JSON and routes Confirm through the validated
            per-entry apply (``ChangeService.edit_entry_json``). D10-23
            (R-TUI-058.6): the old LLR-068b.4 file-backed disable-guard is
            dropped, so the button stays enabled for every document; with no
            rows the panel posts nothing (no selection is a no-op).

        Args:
            index (int): The zero-based index of the selected entry row.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_entry_edit_json_requested``
        """

        def __init__(self, index: int) -> None:
            super().__init__()
            self.index = index

    class EntryDeleteRequested(Message):
        """Positional delete request for one highlighted Patch script ledger row (R-PUX1-010)."""

        def __init__(
            self,
            index: int,
            address: int,
            encoded_bytes: Tuple[int, ...],
        ) -> None:
            super().__init__()
            self.index = index
            self.address = address
            self.encoded_bytes = tuple(encoded_bytes)

    class StatusMessageRequested(Message):
        """C-7 pure diagnostic status line forwarded to ``app.py`` (R-PUX1-013, R-PUX1-014)."""

        def __init__(self, text: str) -> None:
            super().__init__()
            self.text = text

    class WholeBytesStageRequested(Message):
        """Whole-Bytes Type-Over stage request forwarded to ``app/patch.py`` for live merge (F-2)."""

        def __init__(
            self,
            *,
            symbol: str,
            address: int,
            span_length: int,
            offset: int,
            written_bytes: Tuple[int, ...],
            kind: str,
        ) -> None:
            super().__init__()
            self.symbol = symbol
            self.address = address
            self.span_length = span_length
            self.offset = offset
            self.written_bytes = tuple(written_bytes)
            self.kind = kind

    def __init__(self) -> None:
        super().__init__(id="patch_editor_panel")
        #: The A2L parameter picker (batch-102 Inc 5, US-102-05): the shared
        #: selector in pick mode with include and bulk controls, namespaced
        #: ``patch_param_*`` so it mounts beside the Check Editor's
        #: ``check_param_*`` picker without duplicate ids (R-B102-PE-002).
        #: The panel stays the host: it injects the A2L tab's width derivation
        #: as ``layout_provider`` (a one-way call — the provider reads cached
        #: scalars, never picker entry points), hosts the shared bulk modal
        #: without document writes, and transfers the highlighted row into the
        #: entry form on ``Use parameter`` (R-B102-PE-003).
        self._a2l_picker = A2LParameterPicker(
            id_prefix="patch_param",
            mode="pick",
            show_include_button=True,
            show_bulk_button=True,
            layout_provider=self._a2l_widths,
        )
        #: batch-103 Inc 8 (R-TUI-063.1): the staging sheet, composed in
        #: ``#patch_sheet_win``; its rows follow the picker's shown page.
        self._sheet = ArrayBenchSheet(id="patch_sheet")
        #: The last derived A2L-tab widths; ``None`` until the tab is measured.
        self._a2l_layout: Optional[CheckLayout] = None
        #: The last ``Use parameter`` outcome line painted on
        #: ``#patch_param_use_status`` (the single status surface, E3
        #: ruling 7); empty until the first use.
        self._a2l_use_status: str = ""
        #: The execution scope the selector currently shows (LLR-006.6) —
        #: cycled by ``#patch_execute_scope_button``; carried on the
        #: ``execute_scope`` ``ActionRequested``.
        self._execute_scope: str = self.EXECUTE_SCOPES[0]
        #: The save-back S19 record width the selector currently shows
        #: (US-015 / LLR-015.3) — cycled by ``#patch_saveback_width_button``;
        #: carried on the ``SaveBackDecision``. Defaults to 32.
        self._saveback_width: int = self.SAVEBACK_WIDTHS[0]
        #: The save-back output format the prompt shows and a confirm carries
        #: (I-10.5) — "s19" or "hex", a placeholder until ``show_save_prompt``
        #: sets the loaded image's format. Defaults to "s19".
        self._saveback_format: str = self.SAVEBACK_FORMATS[0][0]
        #: The dirty flag (batch-94, LLR-005.1). Set while unsaved edits exist
        #: in EITHER editor region (the entries or the paste buffer); cleared
        #: by a successful save or load. Readers in this module: the Load guard,
        #: the ledger's border subtitle and the JSON stamp (batch-97 D4).
        #: Outside this module it is read only through ``is_dirty``
        #: (LLR-174.1c), by three readers: the app's load guard,
        #: ``_handle_save_dialog`` and the change-file dropdown guard
        #: (LLR-174.2t).
        #: Writer census (C-15.1, seven sites): w1 ``request_action`` (entry
        #: edit) · w2 ``on_text_area_changed`` (paste typing) · w3
        #: ``mark_saved`` · w4 ``mark_loaded`` · w5 ``mark_pasted`` (Parse
        #: pasted, batch-97 Inc-4) · w6 ``note_staged`` (a stage, batch-103
        #: Inc 8, R-PE.34) · w7 ``note_unstaged`` (unstage/delete, R-PUX1-007/.010).
        self._dirty: bool = False
        #: The loaded image's sparse memory map, RETAINED from
        #: ``refresh_entries``' parameter for the before/after strip
        #: (batch-48 LLR-080.2). ``None`` is MEANINGFUL — "no image loaded" —
        #: which is why that parameter's default is a sentinel. The panel never
        #: fetches this itself (C-7): it arrives as data, or not at all.
        self._mem_map: Optional[Mapping[int, int]] = None
        #: The rows last rendered into the entries table, retained so the strip
        #: resolves the highlighted row POSITIONALLY (LLR-080.3).
        self._entry_rows: List[object] = []
        #: batch-97 D4 (1): (entry count, ``HH:MM:SS``, uncapped json text) of
        #: the document the JSON view last painted; ``None`` until the first
        #: document push (the fresh-start state).
        self._json_shown: Optional[Tuple[int, str, str]] = None
        #: batch-97 D21: the last derived widths; ``None`` until measured.
        self._layout: Optional[PatchLayout] = None
        #: batch-97 LLR-144.7: the document identity the ribbon paints.
        self._identity: Tuple[Optional[str], str] = (None, "change")
        #: Track 3 inc-2/inc-3: deterministic lifecycle stepper and raw-target mode flags.
        self._applied_in_ram: bool = False
        self._written_to_disk: bool = False
        self._raw_target_override: bool = False
        self._raw_target_manual: bool = False
        self._raw_focus_armed: bool = False
        self._had_a2l: bool = False
        self._saveback_submitted: bool = False
        self._last_stepper_width: int = 0
        self._staged_only: bool = False
        self._narrow_filter: bool = False
        self._paste_import_visible: bool = False
        self._picker_compose_wrapped: bool = False
        self._last_a2l_source: object = None

    def compose(self) -> ComposeResult:
        """Compose panel with lifecycle stepper, staged-only filter chip, and ledger row controls."""
        if not self._picker_compose_wrapped:
            orig_picker_compose = self._a2l_picker.compose

            def _compose_picker_with_staged() -> ComposeResult:
                for picker_child in orig_picker_compose():
                    yield picker_child
                    if getattr(picker_child, "id", None) == "patch_param_bulk_button":
                        yield Button(
                            "Staged (0)",
                            id="patch_staged_filter_button",
                            classes="patch-chip",
                            compact=True,
                        )

            self._a2l_picker.compose = _compose_picker_with_staged  # type: ignore[method-assign]
            self._picker_compose_wrapped = True

        for child in super().compose():
            child_id = getattr(child, "id", None)
            if child_id == "patch_identity_ribbon":
                with Horizontal(id="patch_top_bar"):
                    yield child
                    yield Static(
                        "",
                        id="patch_lifecycle_stepper",
                        classes="nowrap-ribbon",
                        markup=False,
                    )
            elif child_id == "patch_tab_checks":
                yield child
                yield Button(
                    "Jump",
                    id="patch_ledger_jump_button",
                    classes="patch-chip",
                    compact=True,
                    disabled=True,
                )
                yield Button(
                    "Unstage",
                    id="patch_ledger_delete_button",
                    classes="patch-chip",
                    compact=True,
                    disabled=True,
                )
                yield Button(
                    "Whole Bytes",
                    id="patch_whole_bytes_button",
                    classes="patch-chip",
                    compact=True,
                )
            else:
                yield child

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Route staged-only filter, ledger Jump/Unstage, and JSON tab buttons; delegate all others once."""
        event.prevent_default()
        button_id = event.button.id or ""
        if button_id == "patch_staged_filter_button":
            event.stop()
            self.action_toggle_staged_only(from_button=True)
            return
        if button_id == "patch_ledger_jump_button":
            event.stop()
            self._jump_to_selected_ledger_entry()
            return
        if button_id == "patch_ledger_delete_button":
            event.stop()
            self.action_delete_ledger_entry(from_button=True)
            return
        if button_id == "patch_whole_bytes_button":
            event.stop()
            self.action_toggle_raw_target(from_button=True)
            return
        if button_id == "patch_json_validate_refresh_button":
            event.stop()
            self.post_message(self.ValidateRefreshJsonRequested())
            return
        if button_id == "patch_paste_toggle_button":
            event.stop()
            self.set_paste_import_visible(
                not self._paste_import_visible, focus_editor=True
            )
            return
        if button_id == "patch_edit_json_button":
            event.stop()
            self.post_message(self.EditJsonRequested(paste_text=""))
            return
        super().on_button_pressed(event)

    def _is_panel_active(self) -> bool:
        """C-7 pure visibility check (zero ``self.app`` access, R-PE-V2.24/.25)."""
        if not self.is_attached or self.region.area <= 0:
            return False
        try:
            if not self.screen.is_active:
                return False
        except Exception:
            return False
        return not any(
            anc.has_class("hidden") or not anc.display
            for anc in self.ancestors_with_self
        )

    @staticmethod
    def _is_focus_candidate(widget: Widget) -> bool:
        return (
            widget.is_mounted
            and widget.display
            and widget.focusable
            and widget.region.area > 0
            and not any(
                anc.has_class("hidden") or not anc.display
                for anc in widget.ancestors_with_self
            )
        )

    def _has_a2l_loaded(self) -> bool:
        sheet = getattr(self, "_sheet", None)
        picker = getattr(self, "_a2l_picker", None)
        return bool(
            (sheet is not None and (sheet.rows or sheet.a2l_data is not None))
            or (picker is not None and picker.definitions_source is not None)
        )

    def _raw_target_active(self) -> bool:
        """True when top canvas should display RawTargetPane (S19-only auto or manual Alt+R)."""
        if self._raw_target_manual:
            return bool(self._raw_target_override)
        return getattr(self, "_mem_map", None) is not None and not self._has_a2l_loaded()

    def _raw_addr_focus_target(self) -> Optional[Widget]:
        """Return active raw input (#patch_raw_value_input in symbol mode, else #patch_raw_addr_input)."""
        if not (self._raw_target_active() and self._raw_focus_armed):
            return None
        raw_panes = self.query("#patch_raw_target_pane")
        symbol_mode = bool(raw_panes and raw_panes.first(RawTargetPane).is_symbol_mode)
        selector = "#patch_raw_value_input" if symbol_mode else "#patch_raw_addr_input"
        raw_matches = self.query(selector)
        if raw_matches and self._is_focus_candidate(raw_matches.first()):
            return raw_matches.first()
        return None

    def primary_focus_target(self) -> Widget:
        """Resolve the active calibration focus landing target inside Patch Editor (R-PE-V2.23/.33/.35)."""
        raw_target = self._raw_addr_focus_target()
        if raw_target is not None:
            return raw_target
        if not self._raw_target_active() and getattr(self, "_sheet", None) is not None and self._sheet.rows:
            body_matches = self.query("#patch_sheet_body")
            if body_matches and self._is_focus_candidate(body_matches.first()):
                return body_matches.first()
        return self

    def _focus_raw_addr_if_on_panel(self) -> None:
        """Guarded post-refresh focus onto #patch_raw_addr_input when on_show ran after _land_focus."""
        if not self._is_panel_active():
            return
        try:
            focused = self.screen.focused
        except Exception:
            focused = None
        if focused is not self:
            return
        raw_target = self._raw_addr_focus_target()
        if raw_target is not None:
            raw_target.focus()

    def _lifecycle_stage(self) -> int:
        """Return deterministic 1..4 stage: Draft, Staged, Applied (RAM), Written (disk)."""
        if self._applied_in_ram:
            return 3
        if self._written_to_disk:
            return 4
        if getattr(self, "_entry_rows", ()):
            return 2
        return 1

    def refresh_lifecycle_stepper(self) -> None:
        """Render the 4-stage lifecycle stepper using narrow non-colour-dependent glyphs (R-PE-V2.28)."""
        holders = self.query("#patch_lifecycle_stepper") if self.is_mounted else ()
        if not holders:
            return
        stage = self._lifecycle_stage()
        panel_w = self.content_region.width
        compact = 0 < panel_w < 92
        labels = (
            ("Draft", "Staged", "RAM", "Disk")
            if compact
            else ("Draft", "Staged", "Applied (RAM)", "Written (disk)")
        )
        active_styles = {
            1: f"bold {PURPLE}",
            2: f"bold {CYAN}",
            3: f"bold {YELLOW}",
            4: f"bold {GREEN}",
        }
        text = Text()
        for idx, name in enumerate(labels, start=1):
            if idx > 1:
                text.append(" → ", style=DGRAY)
            if idx < stage:
                text.append(f"✓ {name}", style=GREEN)
            elif idx == stage:
                text.append(f"● {name}", style=active_styles[idx])
            else:
                text.append(f"○ {name}", style=DGRAY)
        holders.first(Static).update(text)
        width_cells = cell_len(text.plain)
        if width_cells != self._last_stepper_width:
            self._last_stepper_width = width_cells
            if self.is_mounted:
                self.call_after_refresh(self._apply_layout)

    def _sync_responsive_chrome(self) -> None:
        """Sync 80x24 bottom-dock classes, pipeline key hints, and lifecycle stepper (R-PE-V2.29)."""
        if not self.is_mounted:
            return
        h = self.content_region.height
        w = self.content_region.width
        self.set_class(0 < h <= 22, "-compact-height")
        saveback = self.query("#patch_saveback_row")
        export_open = bool(saveback) and not saveback.first().has_class("hidden")
        self.set_class(export_open, "-export-open")
        hints = self.query("#patch_pipeline_hints")
        if hints:
            hint_str = (
                "Alt+V Val · Alt+A Apply · Alt+W Write · Alt+J Save · Alt+R Raw"
                if (w == 0 or w >= 106)
                else "Alt+V/A/W/J · Alt+R Raw"
            )
            hints.first(Static).update(Text(hint_str, style=DGRAY))
        narrow = 0 < w < 92
        self._narrow_filter = narrow
        self.set_class(narrow, "-narrow-filter")
        self._apply_narrow_filter_styles(narrow)
        self._update_staged_filter_button()
        self._sync_whole_bytes_button()
        self._sync_json_control_labels()
        self.refresh_lifecycle_stepper()

    def _apply_narrow_filter_styles(self, narrow: bool) -> None:
        """Compact filter-row chrome in narrow (<92 col) viewports so all 8 controls fit at 80x24."""
        for row in self.query("#patch_filter_row"):
            row.styles.padding = (0, 0) if narrow else None
        for lbl in self.query("#patch_filter_row .ce-label"):
            lbl.styles.padding = (0, 0) if narrow else None
        for inp in self.query("#patch_param_filter"):
            inp.styles.min_width = 4 if narrow else None
            inp.styles.padding = (0, 0) if narrow else None
        for status in self.query("#patch_param_status"):
            status.styles.max_width = 7 if narrow else None
            status.styles.padding = (0, 0) if narrow else None
        for page_lbl in self.query("#patch_param_page_label"):
            page_lbl.styles.padding = (0, 0) if narrow else None
            page_lbl.styles.margin = (0, 0, 0, 0) if narrow else None
        for btn in self.query("#patch_param_controls Button"):
            btn.styles.padding = (0, 0) if narrow else None
            btn.styles.margin = (0, 0, 0, 0) if narrow else None
            btn.styles.min_width = 1 if narrow else None

    def _update_staged_filter_button(self) -> None:
        """Sync ``#patch_staged_filter_button`` label (live total staged count) and active class."""
        if not getattr(self, "_is_mounted", False):
            return
        btns = self.query("#patch_staged_filter_button")
        if not btns:
            return
        count = len(getattr(self, "_entry_rows", ()))
        if self._narrow_filter:
            label = f"●Stg({count})" if self._staged_only else f"Stg({count})"
        else:
            label = f"● Staged ({count})" if self._staged_only else f"Staged ({count})"
        btn = btns.first(Button)
        if str(btn.label) != label:
            btn.label = label
            btn.refresh(layout=True)
            if btn.parent is not None:
                btn.parent.refresh(layout=True)
        btn.set_class(self._staged_only, "-staged-active")

    def _update_ledger_action_buttons(self) -> None:
        """Enable ledger Jump and Unstage buttons only when entries exist on the Patch script tab."""
        if not getattr(self, "_is_mounted", False):
            return
        switchers = self.query("#patch_tab_switcher")
        on_script = (
            bool(switchers)
            and switchers.first(ContentSwitcher).current == "patch_win_script"
        )
        enabled = bool(getattr(self, "_entry_rows", ())) and on_script
        for bid in ("#patch_ledger_jump_button", "#patch_ledger_delete_button"):
            matches = self.query(bid)
            if matches:
                matches.first(Button).disabled = not enabled

    def _describe_names(self, names: Sequence[str]) -> Mapping[str, object]:
        """Describe ``names`` via picker context, falling back to full describe or cached definitions."""
        if not names:
            return {}
        picker = self._a2l_picker
        ctx = picker.describe_context
        if ctx is not None:
            try:
                return describe_in_context(names, ctx)
            except Exception:
                return describe_definitions(names, ctx.source)
        if picker.definitions:
            return picker.definitions
        if picker.definitions_source is not None:
            return describe_definitions(names, picker.definitions_source)
        return {}

    def _param_span_size(self, name: str, raw_size: object) -> Optional[int]:
        """Return positive byte span for ``name`` from picker metadata or cached definition."""
        if not isinstance(raw_size, bool) and isinstance(raw_size, int) and raw_size > 0:
            return raw_size
        defn = self._a2l_picker.definitions.get(name)
        byte_len = getattr(defn, "byte_length", None) if defn is not None else None
        if not isinstance(byte_len, bool) and isinstance(byte_len, int) and byte_len > 0:
            return byte_len
        return None

    def _sync_staged_sheet_view(self) -> int:
        """Sync staged-only button, ledger buttons, and StagingSheet rows across all pages (R-PUX1-001..004)."""
        self._update_staged_filter_button()
        self._update_ledger_action_buttons()
        picker = self._a2l_picker
        a2l_data = picker.definitions_source
        if not self._staged_only:
            self._sheet.set_staged_only_empty_hint(False)
            self._sheet.show_page(
                picker.visible_params,
                picker.page_definitions(),
                a2l_data,
                self._mem_map,
            )
            return len(picker.visible_params)

        staged_symbols: set[str] = set()
        raw_spans: list[Tuple[int, int]] = []
        for erow in self._entry_rows:
            raw_sym = getattr(erow, "symbol", None)
            if isinstance(raw_sym, str) and raw_sym.strip():
                staged_symbols.add(raw_sym.strip().lower())
            addr = getattr(erow, "address", None)
            ebytes = getattr(erow, "encoded_bytes", ()) or ()
            if (
                not isinstance(addr, bool)
                and isinstance(addr, int)
                and addr >= 0
                and len(ebytes) > 0
            ):
                raw_spans.append((addr, addr + len(ebytes)))
        raw_spans.sort()
        merged_starts: list[int] = []
        merged_ends: list[int] = []
        for start, end in raw_spans:
            if merged_starts and start <= merged_ends[-1]:
                if end > merged_ends[-1]:
                    merged_ends[-1] = end
            else:
                merged_starts.append(start)
                merged_ends.append(end)

        matched_names: list[str] = []
        param_rows = picker.param_rows
        if staged_symbols or merged_starts:
            for name in picker.filtered_params:
                if name.strip().lower() in staged_symbols:
                    matched_names.append(name)
                elif merged_starts:
                    rec = param_rows.get(name)
                    if rec is not None:
                        p_addr, raw_size, _fmt = rec
                        p_size = self._param_span_size(name, raw_size)
                        if (
                            not isinstance(p_addr, bool)
                            and isinstance(p_addr, int)
                            and p_addr >= 0
                            and p_size is not None
                        ):
                            p_end = p_addr + p_size
                            idx = bisect.bisect_left(merged_ends, p_addr + 1)
                            if idx < len(merged_starts) and merged_starts[idx] < p_end:
                                matched_names.append(name)
                if len(matched_names) >= PAGE_SIZE:
                    break

        if not matched_names:
            empty_msg = (
                self._STAGED_EMPTY_ZERO_TEXT
                if not self._entry_rows
                else self._STAGED_EMPTY_FILTERED_TEXT
            )
            self._sheet.set_staged_only_empty_hint(True, empty_msg)
            self._sheet.show_page([], {}, a2l_data, self._mem_map)
            return 0

        self._sheet.set_staged_only_empty_hint(False)
        defs = self._describe_names(matched_names)
        self._sheet.show_page(matched_names, defs, a2l_data, self._mem_map)
        return len(matched_names)

    def action_toggle_staged_only(self, from_button: bool = False) -> bool:
        """Panel-local Alt+G / Staged filter button: toggle full-catalog staged-only mode."""
        if not self._is_panel_active():
            return self._staged_only
        if not from_button:
            try:
                focused = self.screen.focused
            except Exception:
                focused = None
            if isinstance(focused, (Input, TextArea)):
                return self._staged_only
            sheet = getattr(self, "_sheet", None)
            if sheet is not None and bool(getattr(sheet, "_inline_editing", False)):
                return self._staged_only
        self._staged_only = not self._staged_only
        self._sync_staged_sheet_view()
        return self._staged_only

    def action_delete_ledger_entry(self, from_button: bool = False) -> bool:
        """Delete/Unstage the highlighted Patch script ledger row positionally (R-PUX1-009, R-PUX1-010)."""
        if not self._is_panel_active():
            return False
        switchers = self.query("#patch_tab_switcher")
        on_script = (
            bool(switchers)
            and switchers.first(ContentSwitcher).current == "patch_win_script"
        )
        if not on_script:
            return False
        if not from_button:
            try:
                focused = self.screen.focused
            except Exception:
                focused = None
            if isinstance(focused, (Input, TextArea)):
                return False
            if getattr(focused, "id", None) != "patch_doc_entries_table":
                return False
        if not self._entry_rows:
            return False
        tables = self.query("#patch_doc_entries_table")
        if not tables:
            return False
        index = tables.first(DataTable).cursor_row
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self._entry_rows))
        ):
            return False
        row = self._entry_rows[index]
        self.post_message(
            self.EntryDeleteRequested(index, int(row.address), tuple(row.encoded_bytes))
        )
        return True

    def set_ledger_cursor(self, index: int) -> None:
        """Clamp ``index`` into the ledger row range, move cursor, and repaint before/after card."""
        if not getattr(self, "_is_mounted", False):
            return
        tables = self.query("#patch_doc_entries_table")
        if not tables:
            return
        table = tables.first(DataTable)
        row_count = table.row_count
        if row_count <= 0:
            self._render_before_after_card()
            return
        clamped = max(0, min(int(index), row_count - 1))
        table.move_cursor(row=clamped, animate=False)
        self._render_before_after_card(clamped)

    def _jump_to_selected_ledger_entry(self) -> Optional[str]:
        """Resolve the highlighted ledger row to an A2L parameter and select/focus it in StagingSheet."""
        if not getattr(self, "_is_mounted", False) or not self._entry_rows:
            return None
        tables = self.query("#patch_doc_entries_table")
        if not tables:
            return None
        index = tables.first(DataTable).cursor_row
        if (
            isinstance(index, bool)
            or not isinstance(index, int)
            or not (0 <= index < len(self._entry_rows))
        ):
            return None
        row = self._entry_rows[index]
        raw_sym = getattr(row, "symbol", None)
        norm_sym = (
            raw_sym.strip().lower()
            if isinstance(raw_sym, str) and raw_sym.strip()
            else None
        )
        entry_addr = getattr(row, "address", None)
        entry_bytes = tuple(getattr(row, "encoded_bytes", ()) or ())
        entry_len = len(entry_bytes)
        addr_label = getattr(row, "address_text", None)
        if not isinstance(addr_label, str) or not addr_label.strip():
            addr_label = (
                f"0x{entry_addr:X}"
                if not isinstance(entry_addr, bool) and isinstance(entry_addr, int)
                else "?"
            )

        picker = self._a2l_picker
        a2l_data = picker.definitions_source
        param_rows = picker.param_rows
        target: Optional[str] = None
        if a2l_data is not None and param_rows:
            if norm_sym is not None:
                exact_stripped = raw_sym.strip()
                if exact_stripped in param_rows:
                    target = exact_stripped
                else:
                    sym_hits = [
                        name
                        for name in param_rows
                        if name.strip().lower() == norm_sym
                    ]
                    if sym_hits:
                        target = min(sym_hits)
            if (
                target is None
                and not isinstance(entry_addr, bool)
                and isinstance(entry_addr, int)
                and entry_addr >= 0
            ):
                entry_end = entry_addr + max(1, entry_len)
                containing: list[Tuple[int, str]] = []
                for name, rec in param_rows.items():
                    p_addr, raw_size, _fmt = rec
                    p_size = self._param_span_size(name, raw_size)
                    if (
                        isinstance(p_addr, bool)
                        or not isinstance(p_addr, int)
                        or p_addr < 0
                        or p_size is None
                    ):
                        continue
                    p_end = p_addr + p_size
                    if p_addr <= entry_addr and entry_end <= p_end:
                        containing.append((p_size, name))
                if containing:
                    target = min(containing)[1]

        if target is None:
            clean_addr = _sanitize_panel_token(addr_label)
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: no matching A2L parameter for {clean_addr}."
                )
            )
            return None

        if self._raw_target_active():
            raw_panes = self.query("#patch_raw_target_pane")
            if raw_panes:
                raw_panes.first(RawTargetPane).clear_symbol_context()
            self._raw_target_manual = True
            self._raw_target_override = False
            self._raw_focus_armed = False
            self._sync_raw_target_mode()

        if not any(r.name == target for r in self._sheet.rows):
            if not self._staged_only and target in picker.filtered_params:
                pos = picker.filtered_params.index(target)
                page_start = (pos // PAGE_SIZE) * PAGE_SIZE
                page_names: Sequence[str] = picker.filtered_params[
                    page_start : page_start + PAGE_SIZE
                ]
            else:
                page_names = [target]
            defs = self._describe_names(page_names)
            self._sheet.set_staged_only_empty_hint(False)
            self._sheet.show_page(page_names, defs, a2l_data, self._mem_map)

        if not self._sheet.select_by_name(target, focus_body=True):
            clean_addr = _sanitize_panel_token(addr_label)
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: no matching A2L parameter for {clean_addr}."
                )
            )
            return None

        if target in picker.visible_params:
            param_tables = self.query("#patch_param_table")
            if param_tables:
                param_tables.first(DataTable).move_cursor(
                    row=picker.visible_params.index(target), animate=False
                )
        return target

    def _sync_whole_bytes_button(self) -> None:
        """Sync #patch_whole_bytes_button label and active class across normal and narrow widths."""
        if not getattr(self, "_is_mounted", False):
            return
        btns = self.query("#patch_whole_bytes_button")
        if not btns:
            return
        active = self._raw_target_active()
        if self._narrow_filter:
            label = "Sheet" if active else "Bytes"
        else:
            label = "Back to Sheet" if active else "Whole Bytes"
        btn = btns.first(Button)
        if str(btn.label) != label:
            btn.label = label
            btn.refresh(layout=True)
            if btn.parent is not None:
                btn.parent.refresh(layout=True)
        btn.set_class(active, "-raw-active")

    def _overlay_bytes_for_span(
        self, address: int, span_length: int
    ) -> Tuple[
        Tuple[Optional[int], ...],
        Tuple[Optional[int], ...],
        Tuple[Tuple[int, int], ...],
    ]:
        """Compute live base_bytes (image+staged), raw image_bytes, and existing ranges for a span."""
        entries = self._sheet_entries(self._entry_rows)
        overlay = StagedOverlay(self._mem_map, entries)
        base_bytes = tuple(overlay.get(address + i) for i in range(span_length))
        image_bytes = (
            tuple(self._mem_map.get(address + i) for i in range(span_length))
            if self._mem_map is not None
            else tuple(None for _ in range(span_length))
        )
        ranges = tuple(
            (addr, addr + len(data))
            for addr, data in entries
            if len(data) > 0
        )
        return base_bytes, image_bytes, ranges

    def _prefill_raw_target_from_selection(self, *, focus: bool = True) -> bool:
        """Prefill RawTargetPane from the selected editable StagingSheet A2L symbol (R-PUX3-002/.008)."""
        sheet = getattr(self, "_sheet", None)
        row = sheet._row() if sheet is not None else None
        if row is None:
            self.post_message(
                self.StatusMessageRequested(
                    "Patch Editor: select an A2L parameter to open Whole-Bytes Type-Over."
                )
            )
            return False
        defn = getattr(row, "definition", None)
        if defn is None:
            self.post_message(
                self.StatusMessageRequested(
                    "Patch Editor: selected parameter has no A2L definition."
                )
            )
            return False
        raw_name = getattr(defn, "name", None) or getattr(row, "name", "")
        clean_sym = _sanitize_raw_token(raw_name, 64)
        section = str(getattr(defn, "section", "") or "").upper()
        if section == "MEASUREMENT":
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} is a read-only MEASUREMENT — whole-bytes overwrite refused."
                )
            )
            return False
        if getattr(defn, "bit_mask", None) is not None:
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} is bit-masked — whole-bytes overwrite refused."
                )
            )
            return False
        refusal = getattr(defn, "refusal", None)
        if refusal is not None:
            reason = _sanitize_raw_token(getattr(refusal, "message", str(refusal)), 96)
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} cannot be edited ({reason})."
                )
            )
            return False
        address = getattr(defn, "address", None)
        span_length = getattr(defn, "byte_length", None)
        if (
            isinstance(address, bool)
            or not isinstance(address, int)
            or address < 0
            or isinstance(span_length, bool)
            or not isinstance(span_length, int)
            or span_length <= 0
            or address + span_length > 0x1_0000_0000
        ):
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} has no valid address or byte span."
                )
            )
            return False
        if span_length > DEFAULT_RAW_MAX_BYTES:
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} ({span_length} B) exceeds the "
                    f"{DEFAULT_RAW_MAX_BYTES} B whole-bytes cap."
                )
            )
            return False
        byte_order = str(getattr(defn, "byte_order", "little") or "little").lower()
        if byte_order not in ("little", "big"):
            self.post_message(
                self.StatusMessageRequested(
                    f"Patch Editor: {clean_sym} uses unsupported byte order "
                    f"({_sanitize_raw_token(byte_order, 24)})."
                )
            )
            return False
        raw_panes = self.query("#patch_raw_target_pane")
        if not raw_panes:
            return False
        base_bytes, image_bytes, existing_ranges = self._overlay_bytes_for_span(
            address, span_length
        )
        raw_panes.first(RawTargetPane).load_symbol_context(
            symbol=str(raw_name),
            address=address,
            span_length=span_length,
            datatype=str(getattr(defn, "datatype", "") or ""),
            char_type=str(getattr(defn, "char_type", "") or ""),
            row_kind=str(getattr(row, "kind", "") or getattr(defn, "kind", "") or ""),
            byte_order=byte_order,
            base_bytes=base_bytes,
            image_bytes=image_bytes,
            existing_ranges=existing_ranges,
            focus=focus,
        )
        return True

    def _sync_raw_target_symbol_context(self, *, clear_input: bool = False) -> None:
        """Refresh active RawTargetPane symbol base/image bytes directly from live map + entries (F-5)."""
        if not getattr(self, "_is_mounted", False):
            return
        raw_panes = self.query("#patch_raw_target_pane")
        if not raw_panes:
            return
        raw_pane = raw_panes.first(RawTargetPane)
        ctx = raw_pane.symbol_context
        if ctx is None:
            return
        base_bytes, image_bytes, existing_ranges = self._overlay_bytes_for_span(
            int(ctx["address"]), int(ctx["span_length"])
        )
        raw_pane.update_symbol_bytes(
            base_bytes,
            image_bytes,
            existing_ranges,
            clear_input=clear_input,
        )

    def clear_raw_payload_input(self) -> None:
        """Clear RawTargetPane's #patch_raw_value_input after a successful whole-bytes stage."""
        if not getattr(self, "_is_mounted", False):
            return
        raw_panes = self.query("#patch_raw_target_pane")
        if raw_panes:
            raw_panes.first(RawTargetPane).clear_payload_input()

    def _focus_raw_addr_input(self) -> None:
        if not self._is_panel_active() or not self._raw_target_active():
            return
        raw_inputs = self.query("#patch_raw_addr_input")
        if raw_inputs and self._is_focus_candidate(raw_inputs.first()):
            raw_inputs.first(Input).focus()

    def _focus_sheet_body_or_panel(self) -> None:
        if not self._is_panel_active() or self._raw_target_active():
            return
        if getattr(self, "_sheet", None) is not None and self._sheet.rows:
            bodies = self.query("#patch_sheet_body")
            if bodies and self._is_focus_candidate(bodies.first()):
                bodies.first().focus()
                return
        self.focus()

    def _sync_raw_target_mode(self) -> None:
        """Drive Adaptive Top Target ContentSwitcher between StagingSheet and RawTargetPane."""
        if not self.is_mounted:
            return
        active = self._raw_target_active()
        target = "patch_raw_target_pane" if active else "patch_sheet"
        rehome = False
        switchers = self.query("#patch_sheet_switcher")
        if switchers:
            switcher = switchers.first(ContentSwitcher)
            if switcher.current != target and self._is_panel_active():
                try:
                    focused = self.screen.focused
                except Exception:
                    focused = None
                if focused is not None and any(
                    anc is switcher for anc in focused.ancestors_with_self
                ):
                    rehome = True
            switcher.current = target
        raw_panes = self.query("#patch_raw_target_pane")
        raw_pane = raw_panes.first(RawTargetPane) if raw_panes else None
        if raw_pane is not None:
            raw_pane.set_mem_map(self._mem_map)
        symbol_mode = bool(active and raw_pane is not None and raw_pane.is_symbol_mode)
        wins = self.query("#patch_sheet_win")
        if wins:
            win = wins.first(Container)
            if active:
                if symbol_mode:
                    win.border_title = "WHOLE-BYTES TYPE-OVER"
                    win.border_subtitle = "Alt+T type · Alt+E endian · Enter stage · Esc sheet"
                else:
                    win.border_title = "RAW TARGET PACKER"
                    win.border_subtitle = "Alt+T type · Alt+E endian · Enter stage · Alt+R sheet"
            else:
                win.border_title = "STAGING SHEET"
                win.border_subtitle = "enter edit · ↑↓ row · Alt+R whole bytes"
        self._sync_whole_bytes_button()
        if rehome:
            if active:
                focus_sel = "#patch_raw_value_input" if symbol_mode else "#patch_raw_addr_input"
                raw_inputs = self.query(focus_sel)
                if raw_inputs:
                    raw_inputs.first(Input).focus()
                    return
            elif getattr(self, "_sheet", None) is not None and self._sheet.rows:
                bodies = self.query("#patch_sheet_body")
                if bodies:
                    bodies.first().focus()
                    return
            self.focus()

    def action_pipeline_validate(self) -> None:
        """Panel-local Alt+V: validate loaded change document (R-PE-V2.24)."""
        if not self._is_panel_active():
            return
        self.request_action("validate_doc")

    def action_pipeline_apply(self) -> None:
        """Panel-local Alt+A: apply loaded changes to RAM image (R-PE-V2.24/.26)."""
        if not self._is_panel_active():
            return
        self.request_action("apply_doc")

    def action_pipeline_write(self) -> None:
        """Panel-local Alt+W: confirm visible save-back prompt or warn fail-closed (R-PE-V2.24/.25)."""
        if not self._is_panel_active():
            return
        rows = self.query("#patch_saveback_row")
        if rows and not rows.first().has_class("hidden"):
            self._confirm_saveback()
            return
        self.notify(
            "Apply changes first (Alt+A) before writing file.",
            severity="warning",
            markup=False,
        )

    def action_pipeline_save(self) -> None:
        """Panel-local Alt+J: save change-set JSON document (R-PE-V2.24)."""
        if not self._is_panel_active():
            return
        self.request_action("save_doc")

    def action_toggle_raw_target(self, from_button: bool = False) -> None:
        """Panel-local Alt+R or Whole Bytes button: toggle top canvas between Staging Sheet and Whole-Bytes / Raw Target."""
        if not self._is_panel_active():
            return
        target_raw = not self._raw_target_active()
        raw_panes = self.query("#patch_raw_target_pane")
        raw_pane = raw_panes.first(RawTargetPane) if raw_panes else None
        if target_raw:
            sheet = getattr(self, "_sheet", None)
            has_selected_row = (
                self._has_a2l_loaded()
                and sheet is not None
                and sheet._row() is not None
            )
            if has_selected_row:
                if not self._prefill_raw_target_from_selection(focus=True):
                    return
            elif raw_pane is not None:
                raw_pane.clear_symbol_context()
            self._raw_target_manual = True
            self._raw_target_override = True
            self._raw_focus_armed = True
            self._sync_raw_target_mode()
            if raw_pane is not None and raw_pane.is_symbol_mode:
                self.call_after_refresh(raw_pane._focus_value_input)
            else:
                self.call_after_refresh(self._focus_raw_addr_input)
            return
        if raw_pane is not None:
            raw_pane.clear_symbol_context()
        self._raw_target_manual = True
        self._raw_target_override = False
        self._raw_focus_armed = False
        self._sync_raw_target_mode()
        self.call_after_refresh(self._focus_sheet_body_or_panel)

    def check_action(self, action: str, parameters: tuple[object, ...]) -> Optional[bool]:
        """Allow Escape to propagate cleanly whenever Whole Bytes / Raw Target is closed (F-11)."""
        if action == "close_raw_target_if_open":
            return bool(self._is_panel_active() and self._raw_target_active())
        return super().check_action(action, parameters)

    def action_close_raw_target_if_open(self) -> None:
        """Panel-level Escape fallback: close active Whole Bytes even if focus moved to bottom controls."""
        if not self._is_panel_active() or not self._raw_target_active():
            return
        raw_panes = self.query("#patch_raw_target_pane")
        if raw_panes:
            raw_panes.first(RawTargetPane).clear_symbol_context()
        self._raw_target_manual = True
        self._raw_target_override = False
        self._raw_focus_armed = False
        self._sync_raw_target_mode()
        self.call_after_refresh(self._focus_sheet_body_or_panel)

    def on_raw_target_pane_raw_target_closed(
        self, event: RawTargetPane.RawTargetClosed
    ) -> None:
        """Exit Whole-Bytes / Raw Target cleanly back to StagingSheet on Escape or Back click."""
        event.stop()
        if not self._is_panel_active():
            return
        raw_panes = self.query("#patch_raw_target_pane")
        if raw_panes:
            raw_panes.first(RawTargetPane).clear_symbol_context()
        self._raw_target_manual = True
        self._raw_target_override = False
        self._raw_focus_armed = False
        self._sync_raw_target_mode()
        self.call_after_refresh(self._focus_sheet_body_or_panel)

    def on_raw_target_pane_raw_target_mode_changed(
        self, event: RawTargetPane.RawTargetModeChanged
    ) -> None:
        """Re-sync border title, subtitle, and Whole Bytes button when RawTargetPane changes mode (F-7)."""
        event.stop()
        self._sync_raw_target_mode()

    def on_raw_target_pane_symbol_type_over_submitted(
        self, event: RawTargetPane.SymbolTypeOverSubmitted
    ) -> None:
        """Route Whole-Bytes Type-Over submission once to app/patch.py (zero MRO collision, F-1/F-2)."""
        event.stop()
        self.post_message(
            self.WholeBytesStageRequested(
                symbol=event.symbol,
                address=event.address,
                span_length=event.span_length,
                offset=event.offset,
                written_bytes=event.written_bytes,
                kind=event.kind,
            )
        )

    def hide_save_prompt(self) -> None:
        """Keep post-save-back focus off raw text Inputs so global single-key shortcuts stay reachable."""
        prev = self._raw_focus_armed
        self._raw_focus_armed = False
        try:
            super().hide_save_prompt()
        finally:
            self._raw_focus_armed = prev

    def set_change_files(self, names: Sequence[str]) -> None:
        """Populate the change-file dropdown with the patches-folder files.

        Summary:
            Replace the ``#patch_doc_file_select`` options with one blank-prompt
            entry per change-file name (LLR-030.2), so the operator can pick a
            file instead of typing its path. Called by ``app.py`` on patch-screen
            activation and after each save (LLR-030.3 / R2). This is the ONLY
            populator of the dropdown; a panel never handed a scan keeps its
            empty (blank-prompt) option set — the bare-construction invariant
            (W2). An empty ``names`` clears every option, leaving the blank
            state (``allow_blank=True``), so an empty patches folder renders a
            valid placeholder dropdown without crashing (AT-030b / W1).

        Args:
            names (Sequence[str]): The change list's listed values
                (``*.json``): ``checks/<n>``, ``patches/<n>`` and
                ``library/<n>`` with a project open, the bare names of
                ``workarea/patches/`` without one, already ordered by the
                caller. The option value equals the
                name, so the ``Select.Changed`` handler forwards it verbatim.

        Returns:
            None

        Data Flow:
            - Map each name to a ``(safe_text(name), name)`` option pair and
              hand them to the ``Select`` via ``set_options``; an empty list
              clears the options, and Textual falls back to the blank prompt.
              The VALUE stays the bare ``str`` — the ``Select.Changed`` handler
              forwards it verbatim and never renders it.

        Dependencies:
            Uses:
                - ``safe_text``
                - ``textual.widgets.Select.set_options``
            Used by:
                - ``S19TuiApp._prefill_patch_change_files``

        Example:
            >>> panel.set_change_files(["changes.json", "changes-1.json"])
        """
        # C-17 (Inc-1b — the THIRD site of the class the Inc-1 security review
        # measured): the option LABEL is a FILENAME read off disk
        # (`S19TuiApp._scan_patch_change_files()` reads the filenames over
        # `workarea/patches/`), so anyone who can drop a file into the work
        # area names it. `Select._watch_value` hands the label to
        # `SelectCurrent.update(prompt)` (`_select.py:615`) -> a markup-enabled
        # `Static` -> `Content.from_markup` (`visual.py:103`). Measured at
        # `textual==8.2.8`: `[red]PWNED[/red]` -> plain 'PWNED' +
        # Span(0,5,'red'); `[/nope]` and `[link=…]` -> `MarkupError` out of
        # `set_change_files`. `update` takes a `RenderableType`, so a literal
        # `Text` label is passed through unparsed — same fix shape as
        # `set_variants` below.
        options = [(safe_text(str(name)), name) for name in names]
        self.query_one("#patch_doc_file_select", Select).set_options(options)

    def _set_window_subtitle(self, window_id: str, subtitle: str) -> None:
        """Set one patch window's live border subtitle (LLR-075.1).

        Summary:
            Write ``subtitle`` onto the ``#patch_win_*`` container's
            ``border_subtitle``. Tolerates a not-yet-mounted tree so the
            ``refresh_*`` renderers stay callable from ``on_mount`` and from
            ``app.py`` alike.

        Args:
            window_id (str): The window container id — one of
                ``_WINDOW_BORDER_TITLES``' keys.
            subtitle (str): The author-composed live state token. NEVER
                file-derived (C-17): every caller passes a count or a fixed
                token, never a document string.

        Returns:
            None

        Data Flow:
            - Query the window container; assign ``border_subtitle``.

        Dependencies:
            Used by:
                - ``PatchEditorPanel.refresh_entries`` (SCRIPT entry count)
                - ``PatchEditorPanel.refresh_check_results`` (CHECKS run state)

        Example:
            >>> panel._set_window_subtitle("patch_win_script", "3 entries")
        """
        windows = self.query(f"#{window_id}")
        if windows:
            windows.first(Container).border_subtitle = subtitle
        self._refresh_inspector_subtitle()

    def _refresh_inspector_subtitle(self) -> None:
        """The landing pane's border subtitle follows the tab (LLR-075.1,
        R-PE.41): Patch script and Inspector show the ledger subtitle
        (``N entries``, `` ●`` while dirty), the JSON tab the schema token,
        the Checks tab its run state."""
        switchers = self.query("#patch_tab_switcher")
        if not switchers:
            return
        current = switchers.first(ContentSwitcher).current
        subtitle = ""
        if current in ("patch_win_script", "patch_pane_inspector"):
            subtitle = self.query_one("#patch_win_script", Container).border_subtitle or ""
        elif current == "patch_win_json":
            subtitle = self._JSON_SCHEMA_SUBTITLE
        elif current == "patch_win_checks":
            subtitle = self.query_one("#patch_win_checks", Container).border_subtitle or ""
        self.query_one("#patch_inspector").border_subtitle = subtitle

    def _refresh_scope_line(self) -> None:
        """Render the execution-scope line (LLR-075.3, batch-94 form).

        Summary:
            Compose ``Scope <label>`` as a Rich ``Text`` and write it to
            ``#patch_scope_line``. The scope label comes from the panel's
            OWN local vocabulary (``_SCOPE_LABELS``), so this view widget
            still imports nothing from the service layer (C-7). Batch-94
            (HLR-006): the ``Variant <id> ·`` half of the former
            variant/scope line retired with the variant selector — the line
            names the scope only, and carries NO file-derived text.

        Returns:
            None

        Data Flow:
            - ``self._execute_scope`` (cycled by the scope button) →
              ``label_value`` pair → ``Static.update``.

        Dependencies:
            Uses:
                - ``insight_style.label_value``
            Used by:
                - ``PatchEditorPanel.on_button_pressed`` (the scope cycle)
                - ``PatchEditorPanel.on_mount``

        Example:
            >>> panel._refresh_scope_line()
        """
        lines = self.query("#patch_scope_line")
        if not lines:
            return
        lines.first(Static).update(
            label_value("Scope", self._SCOPE_LABELS[self._execute_scope])
        )

    @staticmethod
    def _same_mem_map(
        prev: Optional[Mapping[int, int]], curr: Optional[Mapping[int, int]]
    ) -> bool:
        """Return True when two memory-map references describe the same image snapshot."""
        if prev is curr:
            return True
        if prev is None or curr is None:
            return False
        if getattr(prev, "_live", prev) is not getattr(curr, "_live", curr):
            return False
        return getattr(prev, "_journal", None) == getattr(curr, "_journal", None)

    def set_image_mem_map(self, mem_map: Optional[Mapping[int, int]]) -> None:
        """Replace the retained image map (batch-102 Inc 5, E3 ruling 4; R-PUX2-002).

        The app pushes ``None`` here when the primary image is unloaded, so
        a later ``Use parameter`` seeds Bytes from no map and paints the
        ``image bytes unavailable`` line instead of the unloaded image's
        stale bytes. Tolerates a not-yet-mounted tree (headless unit path).
        batch-103 Inc 8 (R-PE-DEF.18, .62): the staging sheet rebuilds its
        rows over the new map and the current entries. Also resets
        ``#patch_json_verdict`` to unvalidated so equal-payload image changes
        never retain a stale valid verdict.
        """
        self._mem_map = mem_map
        self._applied_in_ram = False
        self._written_to_disk = False
        if mem_map is None:
            self._raw_focus_armed = False
            self._raw_target_manual = False
            self._raw_target_override = False
        self._sheet.set_entry_records(self._sheet_entry_records(self._entry_rows))
        self._sheet.set_document(self._sheet_entries(self._entry_rows), mem_map)
        if mem_map is None and getattr(self, "_is_mounted", False):
            self.hide_save_prompt()
            self.hide_before_after_prompt()
            raw_panes = self.query("#patch_raw_target_pane")
            if raw_panes and not self._raw_target_active():
                raw_panes.first(RawTargetPane).clear_symbol_context()
        self._sync_raw_target_symbol_context()
        self._sync_raw_target_mode()
        self.refresh_lifecycle_stepper()
        self._reset_json_verdict_unvalidated()

    def set_mem_map(self, mem_map: Optional[Mapping[int, int]]) -> None:
        """Alias of :meth:`set_image_mem_map` preserving the graph contract (R-PUX2-002)."""
        self.set_image_mem_map(mem_map)

    def refresh_entries(
        self,
        rows: Sequence[object],
        mem_map: Union[Mapping[int, int], None, _Unset] = _UNSET,
        document: object = _UNSET,
        *,
        sheet: bool = True,
    ) -> None:
        """The ledger refresh (:meth:`EntriesMixin.refresh_entries`), then the
        staging sheet's staged state over the new document (R-PE-DEF.62).

        Every document change reaches this override (the six refresh sites),
        so the sheet never tracks staged rows of its own. ``sheet=False``
        skips the sheet's half (R-PE-BENCH.98): the stepped record-stage
        refresh runs it later as :meth:`refresh_sheet_document`.
        """
        prev_map = self._mem_map
        prev_entries = self._sheet_entries(self._entry_rows)
        super().refresh_entries(rows, mem_map, document)
        new_entries = self._sheet_entries(rows)
        if not new_entries or new_entries != prev_entries:
            self._applied_in_ram = False
            self._written_to_disk = False
        if not isinstance(mem_map, _Unset):
            if not self._same_mem_map(prev_map, self._mem_map):
                self._reset_json_verdict_unvalidated(len(rows))
            if prev_map is None and self._mem_map is not None:
                self._raw_focus_armed = not self._is_panel_active()
            elif prev_map is not None and self._mem_map is None:
                self._raw_focus_armed = False
                self._raw_target_manual = False
                self._raw_target_override = False
                raw_panes = self.query("#patch_raw_target_pane")
                if raw_panes:
                    raw_panes.first(RawTargetPane).clear_symbol_context()
            self._sync_raw_target_mode()
        self._sync_raw_target_symbol_context()
        self._update_staged_filter_button()
        self._update_ledger_action_buttons()
        if sheet:
            self._sheet.set_entry_records(self._sheet_entry_records(rows))
            self._sheet.set_document(new_entries, self._mem_map)
            if self._staged_only:
                self._sync_staged_sheet_view()
        self.refresh_lifecycle_stepper()

    def set_a2l_parameters(
        self,
        rows: Sequence[dict],
        signature: object = None,
        *,
        a2l_data=None,
        prepared_definitions=None,
        describe_context=None,
    ) -> None:
        """Populate picker and clear any stale Whole-Bytes symbol context on A2L unload/swap (F-5)."""
        prev_source = self._a2l_picker.definitions_source
        super().set_a2l_parameters(
            rows,
            signature,
            a2l_data=a2l_data,
            prepared_definitions=prepared_definitions,
            describe_context=describe_context,
        )
        curr_source = self._a2l_picker.definitions_source
        if curr_source is None or (prev_source is not None and curr_source is not prev_source):
            self._clear_symbol_context_on_a2l_change()

    def _clear_symbol_context_on_a2l_change(self) -> None:
        if not getattr(self, "_is_mounted", False):
            return
        raw_panes = self.query("#patch_raw_target_pane")
        if raw_panes and raw_panes.first(RawTargetPane).is_symbol_mode:
            raw_panes.first(RawTargetPane).clear_symbol_context()
            if self._has_a2l_loaded():
                self._raw_target_manual = False
                self._raw_target_override = False
                self._raw_focus_armed = False
            self._sync_raw_target_mode()

    def _on_a2l_parameter_picker_view_changed(
        self, event: A2LParameterPicker.ViewChanged
    ) -> None:
        """Keep staged-only filter and Adaptive Top Target in sync on picker updates (R-PE-V2.32, R-PUX1-002)."""
        event.prevent_default()
        if self._staged_only:
            self._apply_a2l_layout()
            if self._a2l_use_status:
                self._paint_a2l_use_status(self._a2l_use_status)
            self._sync_staged_sheet_view()
        else:
            self._sheet.set_staged_only_empty_hint(False)
            super()._on_a2l_parameter_picker_view_changed(event)
            self._update_staged_filter_button()
            self._update_ledger_action_buttons()
        curr_source = self._a2l_picker.definitions_source
        prev_source = self._last_a2l_source
        has_a2l = self._has_a2l_loaded()
        if not has_a2l or (prev_source is not None and curr_source is not prev_source):
            self._clear_symbol_context_on_a2l_change()
        if has_a2l and not self._had_a2l:
            self._raw_target_manual = False
            self._raw_target_override = False
            self._raw_focus_armed = False
        self._had_a2l = has_a2l
        self._last_a2l_source = curr_source
        self._sync_raw_target_mode()

    def refresh_sheet_document(self) -> None:
        """The sheet's half of :meth:`refresh_entries`, over the rows and map
        the last refresh kept (R-PE-BENCH.98, .106)."""
        self._sheet.set_entry_records(self._sheet_entry_records(self._entry_rows))
        self._sheet.set_document(self._sheet_entries(self._entry_rows), self._mem_map)
        self._sync_raw_target_symbol_context()
        self._update_staged_filter_button()
        self._update_ledger_action_buttons()
        if self._staged_only:
            self._sync_staged_sheet_view()

    @staticmethod
    def _sheet_entries(rows: Sequence[object]) -> List[Tuple[int, Tuple[int, ...]]]:
        """The document's ``(address, bytes)`` pairs, in document order."""
        return [(row.address, tuple(row.encoded_bytes)) for row in rows]

    @staticmethod
    def _sheet_entry_records(
        rows: Sequence[object],
    ) -> List[Tuple[int, int, Optional[str]]]:
        """The document's ``(address, byte_length, symbol)`` tuples for unstage eligibility (F-13)."""
        return [
            (row.address, len(row.encoded_bytes), getattr(row, "symbol", None))
            for row in rows
        ]

    def note_staged(self, name: str, advance: bool = True) -> None:
        """A stage wrote the document (R-PE.34, R-PE-DEF.60; I-8.4).

        Dirty writer w6: sets the flag and repaints its indicator. With
        ``advance`` the sheet selects the row after ``name`` (a formula-bar
        stage); without it (Inc 9's record stage) the selection and the
        pending text stay.
        """
        self._dirty = True
        self._applied_in_ram = False
        self._written_to_disk = False
        self._refresh_dirty_indicator()
        if self.is_mounted:
            saveback = self.query("#patch_saveback_row")
            if saveback and not saveback.first().has_class("hidden"):
                self.hide_save_prompt()
            else:
                self.refresh_lifecycle_stepper()
        if advance:
            self._sheet.select_after(name)

    def note_unstaged(self) -> None:
        """An unstage or ledger delete mutated the document (R-PUX1-007, R-PUX1-010).

        Dirty writer w7: sets ``_dirty``, resets RAM/disk lifecycle flags, hides
        any open save-back prompt, and refreshes the dirty indicator and stepper.
        """
        self._dirty = True
        self._applied_in_ram = False
        self._written_to_disk = False
        if getattr(self, "_is_mounted", False):
            self._refresh_dirty_indicator()
            saveback = self.query("#patch_saveback_row")
            if saveback and not saveback.first().has_class("hidden"):
                self.hide_save_prompt()
            else:
                self.refresh_lifecycle_stepper()

    def _refresh_dirty_indicator(self) -> None:
        """The ledger's dirty marker (:meth:`ActionsMixin._refresh_dirty_indicator`),
        then the landing pane's copy of the ledger subtitle (R-PE.41)."""
        super()._refresh_dirty_indicator()
        self._refresh_inspector_subtitle()

    def on_resize(self, event: events.Resize) -> None:
        self.call_after_refresh(self._sync_responsive_chrome)
        self.call_after_refresh(self._apply_layout)

    def on_show(self, event: events.Show) -> None:
        self._sync_raw_target_mode()
        if self._raw_target_active() and self._is_panel_active():
            self._raw_focus_armed = True
            self.call_after_refresh(self._focus_raw_addr_if_on_panel)
        self.call_after_refresh(self._sync_responsive_chrome)
        self.call_after_refresh(self._apply_layout)

    def on_mount(self) -> None:
        """Add the five ledger columns once and paint every initial state."""
        layout = self._widths()
        table = self.query_one("#patch_doc_entries_table", DataTable)
        for label, width in zip(
            self._ENTRIES_COLUMNS,
            (layout.kind, layout.address, layout.value, layout.status, layout.linkage),
        ):
            table.add_column(label, width=width)
        self.refresh_entries([])
        # LLR-075.3: the scope line never mounts blank.
        self._refresh_scope_line()
        # LLR-079.4 / R-PUX2-001: the paste buffer mounts empty (collapsed drawer).
        self._refresh_paste_gauge()
        self._sync_json_control_labels()
        self._reset_json_verdict_unvalidated(0)
        self._set_window_subtitle("patch_win_checks", self._NO_RUN_SUBTITLE)
        self._refresh_json_stamp()
        self._sync_responsive_chrome()
        self.call_after_refresh(self._apply_layout)

    # ------------------------------------------------------------------
    # Tabs, ribbon, tally and the JSON view (batch-97 HLR-144)
    # ------------------------------------------------------------------

    def _show_tab(self, chip_id: str) -> None:
        """Switch the landing pane to ``chip_id``'s pane (title ``LANDS IN``)."""
        switcher = self.query_one("#patch_tab_switcher", ContentSwitcher)
        rehome_chip = False
        if self._is_panel_active():
            try:
                focused = self.screen.focused
            except Exception:
                focused = None
            if focused is not None and any(anc is switcher for anc in focused.ancestors_with_self):
                rehome_chip = True
        matched_tab: Optional[str] = None
        for tab_id, _label, pane, title in self._TABS:
            selected = tab_id == chip_id
            self.query_one(f"#{tab_id}").set_class(selected, "chip-selected")
            if selected:
                if switcher.current != pane:
                    matched_tab = tab_id
                switcher.current = pane
                inspector = self.query_one("#patch_inspector")
                inspector.border_title = title
                inspector.set_class(tab_id != "patch_tab_script", "-expanded")
        if rehome_chip and matched_tab is not None:
            self.query_one(f"#{matched_tab}").focus()
        self._refresh_inspector_subtitle()
        self._update_ledger_action_buttons()

    class DirtyLoadRequested(Message):
        """Load was activated while unsaved edits exist (HLR-005).

        Summary:
            Posted by ``#patch_doc_load_button`` in place of the plain
            ``load_doc`` action when the dirty flag is set. Carries the path
            input's current text so ``app.py`` can present the guard popup
            and, on accept, run EXACTLY the load the operator asked for —
            the path beside the Load control (annotation 6).

        Args:
            path_text (str): The change-file path input's current text.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_dirty_load_requested``
        """

        def __init__(self, path_text: str) -> None:
            super().__init__()
            self.path_text = path_text
