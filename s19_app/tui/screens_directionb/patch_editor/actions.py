"""s19_app.tui.screens_directionb.patch_editor.actions - ActionsMixin (methods moved verbatim from patch_editor.py at 2dbd7d5a)."""
from __future__ import annotations

import re
from typing import Mapping, Optional
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Container, Horizontal
from textual.widgets import Button, DataTable, Input, Label, Static, TextArea
from ...insight_style import DGRAY, LABEL, VALUE
from ...os_clipboard_input import OsClipboardInput

# The rename rule (R-PE-EXPORT.14/.15): a final ``.s19`` or ``.hex`` in any
# letter case, together with any trailing whitespace, is replaced by the new
# format's suffix; any other text stays as typed. ``\s`` on a str is what
# ``str.strip()`` removes, so the box agrees with the engine's suffix rule.
_SUFFIX_RE = re.compile(r"\.(s19|hex)\s*\Z", re.IGNORECASE)


class ActionsMixin:
    """Mixin: the panel's apply/save bar: actions, dirty state, prompts, history strip."""

    def request_action(self, action: str) -> None:
        """Post an :class:`ActionRequested` message for ``action``.

        Summary:
            Read the entry and path input fields and post an
            ``ActionRequested`` message so ``app.py`` can call
            ``ChangeService``. The widget itself performs no
            ``changes``-package work — it only forwards the request.
            Batch-94 (LLR-005.1): the entries-table edit actions also SET
            the dirty flag (writer w1) — an Add / Edit / Remove is unsaved
            work until the next successful save or load.

        Args:
            action (str): One of the eight LLR-003.2 v2 actions —
                ``"add_entry"`` / ``"edit_entry"`` / ``"remove_entry"`` /
                ``"load_doc"`` / ``"validate_doc"`` / ``"apply_doc"`` /
                ``"save_doc"`` / ``"run_checks"`` — or the E6 extension
                ``"execute_scope"`` (LLR-006.6).

        Dependencies:
            Uses:
                - ``ActionRequested``
            Used by:
                - the panel's entry and document controls
        """
        if action in ("add_entry", "edit_entry", "remove_entry"):
            # w1 (LLR-005.1 writer census): entries-table edit → dirty.
            # Lifecycle stage resets only on committed document changes via
            # hide_save_prompt() / refresh_entries() so failed edits never
            # desync an open save-back prompt (E5 F-15).
            self._dirty = True
            self._refresh_dirty_indicator()
        self.post_message(
            self.ActionRequested(
                action=action,
                address_text=self.query_one(
                    "#patch_entry_address_input", Input
                ).value,
                value_text=self.query_one(
                    "#patch_entry_value_input", Input
                ).value,
                bytes_text=self.query_one(
                    "#patch_entry_bytes_input", Input
                ).value,
                path_text=self.query_one(
                    "#patch_doc_path_input", Input
                ).value,
                scope_text=self._execute_scope,
            )
        )

    def _reset_saveback_if_still_open(self) -> None:
        """Re-arm save-back confirmation if the prompt stayed open after a busy refusal (F-13)."""
        rows = self.query("#patch_saveback_row") if self.is_mounted else ()
        if rows and not rows.first().has_class("hidden"):
            self._saveback_submitted = False

    def _confirm_saveback(self) -> bool:
        """Idempotent single-shot save-back confirmation with post-refresh busy recovery (F-7, F-13)."""
        rows = self.query("#patch_saveback_row")
        if not rows or rows.first().has_class("hidden") or self._saveback_submitted:
            return False
        self._saveback_submitted = True
        self.post_message(
            self.SaveBackDecision(
                self.query_one("#patch_saveback_name_input", Input).value,
                bytes_per_line=self._saveback_width,
                output_format=self._saveback_format,
            )
        )
        if self.is_mounted:
            self.call_after_refresh(self._reset_saveback_if_still_open)
        return True

    def on_input_submitted(self, event: Input.Submitted) -> None:
        """Advance Inspector address -> bytes and submit bytes/string/saveback on Enter (R-PE-V2.27)."""
        iid = event.input.id or ""
        if iid == "patch_entry_address_input":
            event.stop()
            self.query_one("#patch_entry_bytes_input", Input).focus()
            return
        if iid in ("patch_entry_bytes_input", "patch_entry_value_input"):
            event.stop()
            self.request_action("add_entry")
            return
        if iid == "patch_saveback_name_input":
            event.stop()
            self._confirm_saveback()
            return

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Translate any Patch Editor button press into a message.

        Summary:
            Map the pressed button id to one of the v2 actions and forward
            it via :meth:`request_action`; the "Parse pasted" button posts
            its own :class:`ActionRequested` carrying the paste ``TextArea``
            body (``parse_paste``, LLR-014.2), and the save-back confirm /
            decline buttons post a :class:`SaveBackDecision` instead. Stops
            the event so it does not also reach the app-level
            ``on_button_pressed``.

        Args:
            event (Button.Pressed): The Textual button-press event.

        Dependencies:
            Uses:
                - ``request_action`` / ``SaveBackDecision``
            Used by:
                - Textual button-press dispatch
        """
        button_id = event.button.id or ""
        if any(button_id == tab[0] for tab in self._TABS):
            event.stop()
            self._show_tab(button_id)
            return
        if button_id == "patch_param_use_button":
            # batch-102 Inc 5 (R-B102-PE-003): transfer the highlighted A2L
            # row into the entry form — the document is not touched.
            event.stop()
            self._use_highlighted_parameter()
            return
        if button_id == "patch_saveback_format_button":
            # Selector state only — switch to the other output format and
            # relabel (and re-suffix the name box); no message is posted, the
            # same idiom as the Width selector (R-PE-EXPORT.8).
            event.stop()
            self._set_saveback_format(
                "hex" if self._saveback_format == "s19" else "s19", rename=True
            )
            return
        if button_id == "patch_saveback_width_button":
            # Selector state only — cycle the save-back record width and
            # relabel; no message is posted, so this adds no routed action
            # (the same idiom as #patch_execute_scope_button). The chosen
            # width rides the next SaveBackDecision (US-015 / LLR-015.3).
            event.stop()
            index = self.SAVEBACK_WIDTHS.index(self._saveback_width)
            self._saveback_width = self.SAVEBACK_WIDTHS[
                (index + 1) % len(self.SAVEBACK_WIDTHS)
            ]
            event.button.label = (
                f"Width: {self._saveback_width} bytes/line"
            )
            return
        if button_id == "patch_saveback_confirm_button":
            event.stop()
            self._confirm_saveback()
            return
        if button_id == "patch_saveback_decline_button":
            event.stop()
            self.post_message(self.SaveBackDecision(None))
            return
        if button_id == "patch_before_after_button":
            # US-061 / LLR-061.2: the persistent control is a second trigger
            # onto the ONE report writer — post a payload-free request; the app
            # routes it to action_before_after_report (no duplicated code).
            event.stop()
            self.post_message(self.BeforeAfterReportRequested())
            return
        if button_id == "patch_paste_parse_button":
            # The paste action carries the TextArea body (not an Input), so
            # it posts its own ActionRequested with ``paste_text`` rather
            # than going through request_action (LLR-014.2).
            event.stop()
            self.post_message(
                self.ActionRequested(
                    action="parse_paste",
                    paste_text=self.query_one(
                        "#patch_paste_text", TextArea
                    ).text,
                )
            )
            return
        if button_id == "patch_edit_json_button":
            # US-064b / LLR-064b.1: open the full-size JSON popup over the paste
            # buffer. Carries the current buffer as the seed; the app pushes
            # ``ChangeSetJsonScreen`` and applies the edit through the existing
            # ``parse_paste`` → ``load_text`` seam. Disabled for a file-backed
            # document (LLR-064b.4), so a press here is paste-authored only.
            event.stop()
            self.post_message(
                self.EditJsonRequested(
                    paste_text=self.query_one(
                        "#patch_paste_text", TextArea
                    ).text
                )
            )
            return
        if button_id == "patch_undo_button":
            # US-068a / LLR-068a.3: pure trigger — the app calls
            # ``ChangeService.undo()`` and re-renders. Disabled for a
            # file-backed document (LLR-068a.4), so a press is history-safe.
            event.stop()
            self.post_message(self.UndoRequested())
            return
        if button_id == "patch_redo_button":
            event.stop()
            self.post_message(self.RedoRequested())
            return
        if button_id == "patch_entry_edit_json_button":
            # US-068b / LLR-068b.1: open the per-entry JSON popup for the
            # SELECTED entries-table row. Carry the selected row index; the app
            # seeds ``EntryJsonScreen`` with that one entry's JSON and routes
            # Confirm through the validated per-entry apply. With no rows there
            # is no selection → no-op. Disabled for a file-backed document
            # (LLR-068b.4), so a press here is paste-authored only.
            event.stop()
            table = self.query_one("#patch_doc_entries_table", DataTable)
            if table.row_count == 0:
                return
            self.post_message(self.EntryEditJsonRequested(table.cursor_row))
            return
        if button_id == "patch_execute_scope_button":
            # Selector state only — cycle the scope and relabel; no message
            # is posted, so this adds no routed action.
            event.stop()
            index = self.EXECUTE_SCOPES.index(self._execute_scope)
            self._execute_scope = self.EXECUTE_SCOPES[
                (index + 1) % len(self.EXECUTE_SCOPES)
            ]
            event.button.label = (
                f"Scope: {self._SCOPE_LABELS[self._execute_scope]}"
            )
            # LLR-075.3: the line and the button label are two views of the
            # SAME `_execute_scope` — cycle them together or the line lies.
            self._refresh_scope_line()
            return
        if button_id == "patch_doc_load_button":
            # batch-94 (HLR-005 / LLR-005.2): the dirty guard. With unsaved
            # edits in either editor region, Load does NOT load — it asks.
            # Post :class:`DirtyLoadRequested`; ``app.py`` pushes the
            # :class:`LoadGuardScreen` modal and only proceeds with THIS path
            # when the operator accepts the loss. A clean document loads
            # directly (the popup-always shape is the negative control).
            event.stop()
            path_text = self.query_one("#patch_doc_path_input", Input).value
            if self._dirty:
                self.post_message(self.DirtyLoadRequested(path_text=path_text))
            else:
                self.request_action("load_doc")
            return
        actions = {
            "patch_entry_add_button": "add_entry",
            "patch_entry_edit_button": "edit_entry",
            "patch_entry_remove_button": "remove_entry",
            "patch_doc_refresh_button": "refresh_doc",
            "patch_doc_validate_button": "validate_doc",
            "patch_doc_apply_button": "apply_doc",
            "patch_doc_save_button": "save_doc",
            "patch_checks_run_button": "run_checks",
            "patch_execute_run_button": "execute_scope",
        }
        action = actions.get(button_id)
        if action is not None:
            event.stop()
            self.request_action(action)

    def mark_saved(self) -> None:
        """Clear the dirty flag after a successful save (LLR-005.1, writer w3).

        Called by ``app.py`` when the change service reports a clean
        ``save_doc`` — the flag must not survive its own save (the
        save-then-check arm of TC-B94-10 is the negative control).
        """
        self._dirty = False
        self._refresh_dirty_indicator()

    def mark_loaded(self) -> None:
        """Clear the dirty flag after a successful load (LLR-005.1, writer w4).

        Called by ``app.py`` when a document load / paste parse succeeds —
        the freshly-loaded document has no unsaved edits, in BOTH editor
        regions (the entries table re-renders from the loaded document and
        the buffer is reseeded, so one clear covers the two regions).
        """
        self._dirty = False
        self._refresh_dirty_indicator()

    @property
    def is_dirty(self) -> bool:
        """Whether either editor region holds unsaved edits (LLR-174.1c).

        The one reader of ``_dirty`` outside this module: the app's load
        guard, ``_handle_save_dialog`` and the change-file dropdown guard
        (LLR-174.2t) read it here, never the private attribute. No setter:
        only the five writers change the flag.
        """
        return self._dirty

    def _refresh_dirty_indicator(self) -> None:
        """Repaint the SCRIPT window's dirty marker (LLR-005.1 reader).

        The marker rides the SCRIPT window's border subtitle after the entry
        count: ``N entries ●`` when unsaved edits exist, ``N entries`` when
        clean. The count half is rewritten by :meth:`refresh_entries`; this
        method repaints only the marker half so the two readers (the Load
        guard and this chrome) can never disagree.
        """
        subtitle = self.query_one("#patch_win_script", Container).border_subtitle
        if subtitle is None:
            subtitle = ""
        base = subtitle.split(" ●", 1)[0]
        self.query_one("#patch_win_script", Container).border_subtitle = (
            f"{base} ●" if self._dirty else base
        )
        # batch-97 D4: the dirty trigger of the JSON stamp — the four dirty
        # writers all end here, so the stamp follows the flag at once.
        self._refresh_json_stamp()

    def show_save_prompt(
        self, suggestion: str, *, output_format: str, apply_line: str
    ) -> None:
        """Show the post-apply save-back prompt (LLR-002.7 UI half).

        Summary:
            Un-hide the save-back row, pre-fill the filename ``Input`` with
            the editable suggestion, reset the width to its 32-byte default,
            set the output format to the loaded image's format and paint the
            apply line.

        Args:
            suggestion (str): The pre-filled target filename suggestion.
            output_format (str): ``"s19"`` or ``"hex"`` — the loaded image's
                format (I-10.5).
            apply_line (str): The apply-count line, painted as a literal
                ``Text`` (no markup).

        Dependencies:
            Uses:
                - :meth:`_set_saveback_format`
            Used by:
                - ``S19TuiApp`` apply-action handling
        """
        self.query_one("#patch_saveback_name_input", Input).value = suggestion
        # Reset the width selector to its 32-byte default each time the prompt
        # appears, so a per-apply width choice never leaks into the next apply.
        self._saveback_width = self.SAVEBACK_WIDTHS[0]
        self.query_one("#patch_saveback_width_button", Button).label = (
            f"Width: {self._saveback_width} bytes/line"
        )
        # Each prompt starts from the loaded image's format whatever the last
        # prompt showed (R-PE-EXPORT.7); the suggestion already ends with its
        # suffix, so no rename.
        self._set_saveback_format(output_format, rename=False)
        self.query_one("#patch_saveback_apply_line", Static).update(
            Text(apply_line)
        )
        self._saveback_submitted = False
        self._applied_in_ram = True
        self._written_to_disk = False
        self.query_one("#patch_saveback_row", Container).remove_class("hidden")
        self._sync_responsive_chrome()
        if self._is_panel_active():
            self.query_one("#patch_saveback_confirm_button", Button).focus()

    def _set_saveback_format(self, output_format: str, rename: bool) -> None:
        """Set the output format, its label, the Width visibility and (optionally)
        the name box suffix (R-PE-EXPORT.7-.15)."""
        self._saveback_format = output_format
        name = suffix = None
        for kind, fmt_name, fmt_suffix in self.SAVEBACK_FORMATS:
            if kind == output_format:
                name, suffix = fmt_name, fmt_suffix
                break
        self.query_one("#patch_saveback_format_button", Button).label = (
            f"Format: {name}"
        )
        # Hide the Width control for Intel HEX but keep its place (never
        # ``display``), so no neighbour moves (R-PE-EXPORT.12).
        self.query_one("#patch_saveback_width_button", Button).styles.visibility = (
            "visible" if output_format == "s19" else "hidden"
        )
        if rename:
            name_input = self.query_one("#patch_saveback_name_input", Input)
            name_input.value = _SUFFIX_RE.sub(suffix, name_input.value)

    def hide_save_prompt(self) -> None:
        """Hide the save-back prompt after a confirm / decline.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_save_back_decision``
        """
        row = self.query_one("#patch_saveback_row", Container)
        had_focus = False
        if self._is_panel_active():
            try:
                focused = self.screen.focused
            except Exception:
                focused = None
            if focused is not None:
                had_focus = any(anc is row for anc in focused.ancestors_with_self)
        row.add_class("hidden")
        self._applied_in_ram = False
        self._saveback_submitted = False
        self._sync_responsive_chrome()
        if had_focus:
            self.primary_focus_target().focus()

    def show_before_after_prompt(self) -> None:
        """Reveal the persistent before/after-report control (US-061).

        Summary:
            Un-hide the ``#patch_before_after_row`` so the report control is
            discoverable and actionable after a successful save-back —
            persistent widget state, NOT a transient ``notify`` (LLR-061.1).
            Mirrors :meth:`show_save_prompt`'s ``.hidden``-reveal idiom.

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_save_back_decision``
        """
        self.query_one("#patch_before_after_row", Container).remove_class(
            "hidden"
        )
        self._written_to_disk = True
        self._applied_in_ram = False
        self.refresh_lifecycle_stepper()

    def hide_before_after_prompt(self) -> None:
        """Re-hide the persistent before/after-report control (US-061).

        Summary:
            Add the ``.hidden`` class back to ``#patch_before_after_row`` when
            the editing context clears (a new document load resets
            ``ChangeService.last_summary`` to ``None``, so a stale "report
            ready" offer must not persist — LLR-061.1 clear-on-context).

        Dependencies:
            Used by:
                - ``S19TuiApp.on_patch_editor_panel_action_requested``
                  (load_doc / parse_paste / refresh_doc arms)
        """
        self.query_one("#patch_before_after_row", Container).add_class("hidden")
        self._written_to_disk = False
        self.refresh_lifecycle_stepper()

    def _history_strip_text(
        self, depths: Optional[Mapping[str, int]] = None
    ) -> Text:
        """Build the history strip's renderable (LLR-081.2).

        Summary:
            Compose the analyst's position in the undo/redo history — steps
            available backward and forward, the depth against the bound, and
            the keys that move it — as TWO deliberate lines:

                ``↶ 1 back  ↷ 1 fwd  2/20``
                ``ctrl+z / ctrl+y``

            D10-23 (R-TUI-057.8/.9): the old ``history off`` disabled line is
            dropped — Undo/Redo stay enabled for every document, so the strip
            always renders the position and the key hints.

        Args:
            depths (Optional[Mapping[str, int]]): ``ChangeService.
                history_depths()`` — ``back`` / ``forward`` / ``bound``.
                Duck-typed so this view widget imports nothing from the service
                layer (C-7). ``None`` or a missing key reads 0, which renders
                the honest empty state.

        Returns:
            rich.text.Text: The strip's renderable. Never a ``str`` — and never
            any file-derived text: derived integers and an author-fixed
            vocabulary only (C-17).

        Data Flow:
            - Glyph + count per direction, ``back+forward`` against ``bound``,
              then the key-hint line.
            - Counts are rendered VALUE when non-zero and DGRAY at zero, so
              "no step that way" reads as absent rather than as a number. No
              new hue: the strip is chrome, not a verdict (GREEN/YELLOW/RED
              stay reserved for verdicts inside this panel — Inc-2b).

        Dependencies:
            Uses:
                - ``_HISTORY_HINT`` ; ``insight_style``
                  ``LABEL`` / ``VALUE`` / ``DGRAY``
            Used by:
                - :meth:`set_undo_redo_enabled`

        Example:
            >>> panel = PatchEditorPanel.__new__(PatchEditorPanel)
            >>> panel._history_strip_text(
            ...     {"back": 1, "forward": 1, "bound": 20}
            ... ).plain
            '↶ 1 back  ↷ 1 fwd  2/20\\nctrl+z / ctrl+y'
        """
        counts = depths or {}
        back = int(counts.get("back", 0))
        forward = int(counts.get("forward", 0))
        bound = int(counts.get("bound", 0))

        text = Text()
        for index, (glyph, count, noun) in enumerate(
            (("↶", back, "back"), ("↷", forward, "fwd"))
        ):
            if index:
                text.append("  ", style=LABEL)
            text.append(f"{glyph} ", style=LABEL)
            text.append(str(count), style=VALUE if count else DGRAY)
            text.append(f" {noun}", style=LABEL)
        # Depth against the bound. `back + forward` is the number of snapshots
        # the history holds, which `_push_history`'s eviction caps at `bound`
        # and `undo`/`redo` conserve — so this total saturates rather than
        # growing (LLR-081.1's derivation; AT-081b's 21st-op arm).
        text.append("  ", style=LABEL)
        text.append(f"{back + forward}/{bound}", style=LABEL)
        text.append("\n", style=LABEL)
        text.append(self._HISTORY_HINT, style=DGRAY)
        return text

    def set_undo_redo_enabled(
        self, depths: Optional[Mapping[str, int]] = None
    ) -> None:
        """Enable the Undo/Redo controls + render the history strip (US-068a / LLR-081.2).

        Summary:
            Keep ``#patch_undo_button`` and ``#patch_redo_button`` enabled for
            every document (D10-23, R-TUI-057.8) and render the history strip
            from the live depths (R-TUI-057.9). The old LLR-068a.4 A-01 guard
            that disabled both controls for a file-backed document is dropped:
            Add/Edit/Remove still change a file-loaded document, so those
            changes must be undoable.

            **batch-48 (LLR-081.2/.3): this is ALSO the history strip's seam**,
            deliberately — the strip answers "is a step back available?", which
            is the same question the depths answer. Rendering both from ONE
            call means the strip and the buttons cannot disagree; a separate
            ``refresh_history`` would be a second seam that a future call site
            could forget, which is exactly the batch-38 Inc-4 F1 stale-panel
            defect.

        Args:
            depths (Optional[Mapping[str, int]]): ``ChangeService.
                history_depths()`` — threaded in as a PARAMETER so the panel
                keeps importing nothing from the service layer and never
                reaches the running app (C-7 / the ``MemoryMapPanel.
                render_ranges(…, mem_map=…)`` precedent). Defaulted, so no
                existing caller breaks; ``None`` renders the empty state.

        Dependencies:
            Uses:
                - :meth:`_history_strip_text`
            Used by:
                - ``S19TuiApp`` Patch Editor action / change-file / history
                  handlers (all THREE push the depths — LLR-081.3)
        """
        self.query_one("#patch_undo_button", Button).disabled = False
        self.query_one("#patch_redo_button", Button).disabled = False
        self.query_one("#patch_history_strip", Static).update(
            self._history_strip_text(depths)
        )

    def _compose_action_bar(self) -> ComposeResult:
        """Compose helper: the history strip, undo/redo and execute scope rows."""
        # batch-48 (LLR-081.2): the history strip beside the
        # Undo/Redo row it describes; derived integers and
        # author-fixed key hints only (C-17).
        yield Static(
            "",
            id="patch_history_strip",
            markup=False,
            classes="patch-docked-row",
        )
        with Horizontal(
            id="patch_history_controls",
            classes="patch-docked-row patch-chip-entry",
        ):
            yield Button("Undo", id="patch_undo_button", classes="patch-chip")
            yield Button("Redo", id="patch_redo_button", classes="patch-chip")
        with Container(id="patch_execute_row", classes="patch-docked-group"):
            yield Label("Execute over variants", classes="patch-field-label")
            with Horizontal(
                id="patch_execute_buttons", classes="patch-chip-apply"
            ):
                yield Button(
                    f"Scope: {self._SCOPE_LABELS[self._execute_scope]}",
                    id="patch_execute_scope_button",
                    classes="patch-chip",
                )
                yield Button(
                    "Execute scope",
                    id="patch_execute_run_button",
                    classes="patch-chip",
                )
            # LLR-075.3: the execution scope as a readable line;
            # every update() passes a literal Text (C-17).
            yield Static(
                "",
                id="patch_scope_line",
                markup=False,
                classes="patch-stat-line",
            )

    def _compose_doc_controls(self) -> ComposeResult:
        """Compose helper: the Validate / Apply / Save row, then the export dock."""
        with Horizontal(
            id="patch_doc_controls", classes="patch-docked-row patch-chip-apply"
        ):
            yield Button("Validate", id="patch_doc_validate_button", classes="patch-chip")
            yield Button(
                "Apply loaded changes", id="patch_doc_apply_button", classes="patch-chip"
            )
            # LLR-144.11: Save is the ONE filled element besides the ledger.
            yield Button(
                "Save", id="patch_doc_save_button", classes="patch-chip fill-accent"
            )
            yield Static(
                "",
                id="patch_pipeline_hints",
                classes="nowrap-legend",
                markup=False,
            )
        # Inc 10's export dock (I-10.4): the save-back prompt and the before/after
        # control, moved out of the JSON tab so they show whichever tab was shown.
        with Container(id="patch_export_dock"):
            with Container(id="patch_saveback_row", classes="hidden patch-docked-group"):
                yield Static("", id="patch_saveback_apply_line", markup=False)
                with Horizontal(classes="pe-row"):
                    yield Label("Save patched image as:", classes="pe-label")
                    yield OsClipboardInput(id="patch_saveback_name_input", compact=True)
                with Horizontal(id="patch_saveback_buttons", classes="patch-chip-apply"):
                    yield Button("Format: S19", id="patch_saveback_format_button", classes="patch-chip")
                    yield Button(f"Width: {self._saveback_width} bytes/line", id="patch_saveback_width_button", classes="patch-chip")
                    yield Button("Write file", id="patch_saveback_confirm_button", classes="patch-chip")
                    yield Button("Don't save", id="patch_saveback_decline_button", classes="patch-chip")
            with Container(id="patch_before_after_row", classes="hidden patch-docked-group"):
                yield Label("Before/after report available:", classes="patch-field-label")
                with Horizontal(id="patch_before_after_buttons", classes="patch-chip-apply"):
                    yield Button("Write before/after report", id="patch_before_after_button", classes="patch-chip")
