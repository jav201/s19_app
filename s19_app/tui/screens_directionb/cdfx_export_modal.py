"""Dedicated 2-column Option E2 modal for validated CDFX -> Patch JSON export.

Batch ``2026-12-09-cdfx-patch-json-export``, Increment 3 (``R-CDFX-EXP.13..18``):
  - :class:`CdfxExportPatchScreen` — presentational ``ModalScreen`` over
    ``CdfxImportPanel`` letting the calibration engineer inspect the live A2L
    gate, toggle ``Changed only`` / ``Strict A2L`` / ``Symbol + Address`` vs
    ``Address only``, bind Funnel ``${VAR}`` placeholders per entry, preview
    the round-trip-verified ``s19app-changeset`` v2.0 JSON alongside companion
    Funnel defaults, copy Funnel vars to the OS clipboard, and write atomically
    into ``patches/``.

Purity constraint (C-7): imports nothing from ``s19_app.tui.services``,
``s19_app.tui.a2l``, or ``s19_app.tui.changes``. All planning, atomic writing,
and OS clipboard operations are supplied via injected callbacks from
``PatchMixin``.

Color & markup safety (C-17 / Hue Census): zero raw hex literals appear in this
file (all colors come from ``s19_app.tui.insight_style`` and ``styles.tcss``
Calm Dark tokens); every ``Static`` sets ``markup=False`` and every untrusted
string flows through :func:`safe_text` / ``rich.text.Text``.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Input, Label, Static

from ...utils import safe_text
from ..insight_style import (
    CYAN,
    DGRAY,
    GREEN,
    HILITE,
    LABEL,
    PURPLE,
    RED,
    VALUE,
    YELLOW,
)
from ..os_clipboard_input import OsClipboardInput

#: Reconciliation status -> (1-cell safe badge text, Rich style) — TUI-GLYPH-01.
_STATUS_BADGE: Dict[str, Tuple[str, str]] = {
    "ready": ("✓ RDY", f"bold {GREEN}"),
    "warning": ("▲ WRN", f"bold {YELLOW}"),
    "blocked": ("✗ BLK", f"bold {RED}"),
    "unchanged": ("· EQ", LABEL),
}

#: Characters allowed in auto-suggested Funnel variable names.
_NON_FUNNEL_CHAR_RE = re.compile(r"[^A-Z0-9_]+")

#: Max Funnel variable name length (matches flow_model.FUNNEL_NAME_RE {1,32}).
_MAX_FUNNEL_VAR_LEN = 32


def _suggest_funnel_var(short_name: str, existing: Mapping[str, str]) -> str:
    """Derive a deterministic, unique Funnel variable name for ``short_name``."""
    base = _NON_FUNNEL_CHAR_RE.sub("_", (short_name or "CAL").upper()).strip("_")
    if not base:
        base = "CAL"
    suffix = "_BYTES"
    stem = base[: max(1, _MAX_FUNNEL_VAR_LEN - len(suffix))].rstrip("_") or "CAL"
    candidate = f"{stem}{suffix}"
    used = set(existing.values())
    if candidate not in used:
        return candidate
    idx = 2
    while True:
        tag = f"_{idx}"
        trimmed = stem[: max(1, _MAX_FUNNEL_VAR_LEN - len(suffix) - len(tag))].rstrip("_") or "CAL"
        cand = f"{trimmed}{suffix}{tag}"
        if cand not in used:
            return cand
        idx += 1


def _clean_str(value: object) -> str:
    """Return a C0/C1-scrubbed plain Python string (C-17 safe for Input/format)."""
    return safe_text(str(value if value is not None else "")).plain


def _clean_multiline_text(value: str, style: str = "") -> Text:
    """Scrub every line through ``safe_text`` while preserving literal newlines."""
    cleaned_lines = [safe_text(line).plain for line in (value or "").splitlines()]
    return Text("\n".join(cleaned_lines), style=style)


def _clip(text: str, limit: int = 24) -> str:
    """Truncate long single-line table cells with a 1-cell ellipsis."""
    return text if len(text) <= limit else text[: max(1, limit - 1)].rstrip() + "…"


def _bytes_preview(raw_bytes: object, max_bytes: int = 4) -> str:
    """Format an item's encoded byte sequence concisely for the candidate table."""
    if not isinstance(raw_bytes, (bytes, bytearray, tuple, list)) or not raw_bytes:
        return "-"
    head = " ".join(f"{int(b) & 0xFF:02X}" for b in raw_bytes[:max_bytes])
    return f"{head} …" if len(raw_bytes) > max_bytes else f"{head} (fixed)"


#: Modal width breakpoint below which candidate/preview columns stack vertically (R-TB3.14).
_CDFX_EXP_COMPACT_COLS = 110


class CdfxExportPatchScreen(ModalScreen[Optional[Any]]):
    """Dedicated 2-column Option E2 modal for validated CDFX -> Patch JSON export."""

    BINDINGS = [
        Binding("escape", "cancel", "Cancel", show=False),
        Binding("space", "toggle_highlighted_funnel", "Toggle Funnel var", show=False),
        Binding("c", "toggle_changed", "Changed only", show=False),
        Binding("s", "toggle_strict", "Strict A2L", show=False),
        Binding("a", "toggle_addressing", "Addressing", show=False),
        Binding("y", "copy_funnel", "Copy Funnel", show=False),
        Binding("w", "write_patch", "Write Patch JSON", show=False),
    ]

    def __init__(
        self,
        items: Sequence[Any],
        *,
        default_filename: str,
        dest_label: str,
        plan_fn: Callable[[bool, bool, str, Dict[str, str], str], Any],
        write_fn: Callable[[bool, bool, str, Dict[str, str], str], Any],
        copy_fn: Callable[[str], None],
    ) -> None:
        super().__init__()
        self._items: Tuple[Any, ...] = tuple(items)
        self._default_filename: str = _clean_str(default_filename or "cdfx_export.json")
        self._dest_label: str = _clean_str(dest_label or "patches/")
        self._plan_fn = plan_fn
        self._write_fn = write_fn
        self._copy_fn = copy_fn

        self._changed_only: bool = True
        self._strict_a2l: bool = True
        self._addressing: str = "symbol"
        self._funnel_bindings: Dict[str, str] = {}
        self._selected_row: int = 0
        self._last_result: Optional[Any] = None
        self._syncing_var_input: bool = False

    def compose(self) -> ComposeResult:
        dlg = Vertical(id="cdfx_exp_dialog")
        dlg.border_title = Text("EXPORT VALIDATED PATCH JSON  |  vCDM -> s19app-changeset v2.0")
        dlg.border_subtitle = Text(
            "Space toggle Funnel ${VAR} · Enter write to patches/ · Esc cancel"
        )

        left_box = Vertical(id="cdfx_exp_left")
        left_box.border_title = Text("CANDIDATE ENTRIES & FUNNEL ${VAR} BINDINGS")
        left_box.border_subtitle = Text("0 exported · 0 parameterized")

        right_box = Vertical(id="cdfx_exp_right")
        right_box.border_title = Text("LIVE JSON PREVIEW (s19app-changeset v2.0)")
        right_box.border_subtitle = Text("round-trip verified via parse_change_document")

        with dlg:
            yield Static("", id="cdfx_exp_gate_bar", markup=False)
            with Horizontal(id="cdfx_exp_opts"):
                yield Button(
                    "✓ Changed only",
                    id="cdfx_exp_opt_changed",
                    classes="cdfx-exp-chip -on",
                    compact=True,
                )
                yield Button(
                    "✓ Strict A2L (block warnings)",
                    id="cdfx_exp_opt_strict",
                    classes="cdfx-exp-chip -on",
                    compact=True,
                )
                yield Button(
                    "Addressing: Symbol + Address",
                    id="cdfx_exp_opt_addr",
                    classes="cdfx-exp-chip -on",
                    compact=True,
                )
                yield Static("Funnel: 0 vars", id="cdfx_exp_funnel_badge", markup=False)

            with Horizontal(id="cdfx_exp_cols"):
                with left_box:
                    yield DataTable(id="cdfx_exp_table", cursor_type="row")
                    with Horizontal(id="cdfx_exp_var_row"):
                        yield Label("Funnel var:", classes="cdfx-imp-field-label")
                        yield OsClipboardInput(
                            placeholder="VAR_NAME (A-Z0-9_)",
                            id="cdfx_exp_var_input",
                            compact=True,
                        )
                        yield Button(
                            "Toggle ${VAR}",
                            id="cdfx_exp_toggle_var",
                            classes="cdfx-exp-mini-btn",
                            compact=True,
                        )
                        yield Button(
                            "Set ${VAR}",
                            id="cdfx_exp_set_var",
                            classes="cdfx-exp-mini-btn",
                            compact=True,
                        )
                    with VerticalScroll(id="cdfx_exp_funnel_scroll"):
                        yield Static("", id="cdfx_exp_funnel_preview", markup=False)

                with right_box:
                    with VerticalScroll(id="cdfx_exp_json_scroll"):
                        yield Static("", id="cdfx_exp_json_preview", markup=False)

            yield Static("", id="cdfx_exp_status", classes="sev-info", markup=False)

            with Horizontal(id="cdfx_exp_footer"):
                yield Label(
                    f"Save to {self._dest_label}: ",
                    id="cdfx_exp_dest_lbl",
                    classes="cdfx-imp-field-label",
                )
                yield OsClipboardInput(
                    value=self._default_filename,
                    id="cdfx_exp_file_input",
                    compact=True,
                )
                yield Button(
                    "Copy Funnel",
                    id="cdfx_exp_copy_funnel",
                    classes="cdfx-exp-foot-btn",
                    compact=True,
                )
                yield Button(
                    "Write Patch JSON ⏎",
                    id="cdfx_exp_write_btn",
                    classes="cdfx-exp-foot-btn -primary",
                    compact=True,
                )
                yield Button(
                    "Cancel Esc",
                    id="cdfx_exp_cancel_btn",
                    classes="cdfx-exp-foot-btn",
                    compact=True,
                )

            yield Static(
                "Space Funnel ${VAR} · c Changed · s Strict · a Addr · y Copy · w Write · Esc Cancel",
                id="cdfx_exp_keybar",
                classes="modal-keybar",
                markup=False,
            )

    def on_mount(self) -> None:
        table = self.query_one("#cdfx_exp_table", DataTable)
        table.show_horizontal_scrollbar = False
        table.add_columns("IN", "STAT", "SYMBOL", "MODE", "FUNNEL / REASON")
        self._refresh_plan()
        self._apply_width_class(self.size.width or self.app.size.width)
        table.focus()

    def on_resize(self, event: events.Resize) -> None:
        """Toggle compact vertical layout below 110 columns (R-TB3.14)."""
        self._apply_width_class(event.size.width)

    def _apply_width_class(self, width: int) -> None:
        """Apply or clear ``-compact`` on ``#cdfx_exp_dialog`` according to modal width."""
        if width <= 0:
            return
        self.query_one("#cdfx_exp_dialog").set_class(
            width < _CDFX_EXP_COMPACT_COLS, "-compact"
        )

    def _item_included(self, item: Any) -> bool:
        status = str(getattr(item, "status", "blocked") or "blocked")
        if status == "ready":
            return True
        if status == "warning":
            return not self._strict_a2l
        if status == "unchanged":
            return not self._changed_only
        return False

    def _highlighted_item(self) -> Optional[Any]:
        if not self._items:
            return None
        table = self.query_one("#cdfx_exp_table", DataTable)
        idx = table.cursor_row if 0 <= table.cursor_row < len(self._items) else self._selected_row
        if 0 <= idx < len(self._items):
            self._selected_row = idx
            return self._items[idx]
        return None

    def _sync_var_input_from_cursor(self) -> None:
        item = self._highlighted_item()
        var_input = self.query_one("#cdfx_exp_var_input", OsClipboardInput)
        sym = str(getattr(item, "short_name", "") or "") if item is not None else ""
        self._syncing_var_input = True
        try:
            var_input.value = self._funnel_bindings.get(sym, "")
        finally:
            self._syncing_var_input = False

    def _set_status(self, message: str, severity: str = "info") -> None:
        status_widget = self.query_one("#cdfx_exp_status", Static)
        for cls in ("sev-info", "sev-ok", "sev-warning", "sev-error", "sev-neutral"):
            status_widget.remove_class(cls)
        cls_map = {
            "ok": "sev-ok",
            "warning": "sev-warning",
            "error": "sev-error",
            "neutral": "sev-neutral",
        }
        status_widget.add_class(cls_map.get(severity, "sev-info"))
        status_widget.update(safe_text(message))

    def _refresh_plan(self) -> None:
        file_name = self.query_one("#cdfx_exp_file_input", OsClipboardInput).value.strip()
        result = self._plan_fn(
            self._changed_only,
            self._strict_a2l,
            self._addressing,
            dict(self._funnel_bindings),
            file_name,
        )
        self._last_result = result

        exported_count = int(getattr(result, "exported_count", 0) or 0)
        held_warn = int(getattr(result, "held_warning_count", 0) or 0)
        skipped_unch = int(getattr(result, "skipped_unchanged_count", 0) or 0)
        blocked_count = int(getattr(result, "blocked_count", 0) or 0)
        ok = bool(getattr(result, "ok", False))
        diagnostics = tuple(getattr(result, "diagnostics", ()) or ())
        funnel_defaults = tuple(getattr(result, "funnel_defaults", ()) or ())

        # 1. A2L Gate bar
        total_warn = sum(1 for it in self._items if str(getattr(it, "status", "")) == "warning")
        total_unch = sum(1 for it in self._items if str(getattr(it, "status", "")) == "unchanged")
        warn_note = "held by Strict" if self._strict_a2l else "included"
        unch_note = "filtered" if self._changed_only else "included"
        gate = Text()
        gate.append("A2L GATE  ", style=f"bold {HILITE}")
        gate.append(f"✓ {exported_count} EXPORTED", style=f"bold {GREEN}")
        gate.append("  ·  ", style=DGRAY)
        gate.append(f"▲ {total_warn} WARN ({warn_note})", style=f"bold {YELLOW}")
        gate.append("  ·  ", style=DGRAY)
        gate.append(f"✗ {blocked_count} BLOCKED", style=f"bold {RED}")
        gate.append("  ·  ", style=DGRAY)
        gate.append(f"· {total_unch} UNCHANGED ({unch_note})", style=DGRAY)
        self.query_one("#cdfx_exp_gate_bar", Static).update(gate)

        # 2. Option toggle buttons & Funnel badge
        btn_changed = self.query_one("#cdfx_exp_opt_changed", Button)
        btn_changed.label = "✓ Changed only" if self._changed_only else "· All matching"
        btn_changed.set_class(self._changed_only, "-on")

        btn_strict = self.query_one("#cdfx_exp_opt_strict", Button)
        btn_strict.label = (
            "✓ Strict A2L (block warnings)"
            if self._strict_a2l
            else "▲ Relaxed A2L (allow warnings)"
        )
        btn_strict.set_class(self._strict_a2l, "-on")

        btn_addr = self.query_one("#cdfx_exp_opt_addr", Button)
        btn_addr.label = (
            "Addressing: Symbol + Address"
            if self._addressing == "symbol"
            else "Addressing: Address only"
        )
        btn_addr.set_class(self._addressing == "symbol", "-on")

        n_vars = len(self._funnel_bindings)
        badge = Text()
        badge.append(
            f" Funnel: {n_vars} var{'' if n_vars == 1 else 's'} ",
            style=f"bold {PURPLE}" if n_vars else DGRAY,
        )
        self.query_one("#cdfx_exp_funnel_badge", Static).update(badge)

        # 3. Candidate table
        left_box = self.query_one("#cdfx_exp_left", Vertical)
        left_box.border_subtitle = Text(
            f"{exported_count} exported · {n_vars} parameterized"
        )
        table = self.query_one("#cdfx_exp_table", DataTable)
        prev_row = self._selected_row
        table.clear(columns=False)
        for item in self._items:
            status = str(getattr(item, "status", "blocked") or "blocked")
            sym = _clean_str(getattr(item, "short_name", "") or "-")
            included = self._item_included(item)
            badge_lbl, badge_style = _STATUS_BADGE.get(status, ("? UNK", LABEL))

            if included:
                in_cell = Text("✓", style=f"bold {GREEN}")
                mode_lbl = "Sym" if self._addressing == "symbol" else "Addr"
                mode_cell = Text(mode_lbl, style=CYAN)
                bound_var = self._funnel_bindings.get(str(getattr(item, "short_name", "") or ""))
                if bound_var:
                    reason_cell = safe_text(f"${{{bound_var}}}", style=f"bold {PURPLE}")
                else:
                    reason_cell = Text(
                        _bytes_preview(getattr(item, "encoded_bytes", None)),
                        style=DGRAY,
                    )
            elif status == "blocked":
                in_cell = Text("✗", style=f"bold {RED}")
                mode_cell = Text("Blk", style=RED)
                reason = _clip(_clean_str(getattr(item, "block_reason", "") or "blocked"), 24)
                reason_cell = safe_text(reason, style=RED)
            elif status == "warning":
                in_cell = Text("·", style=YELLOW)
                mode_cell = Text("Hold", style=YELLOW)
                warns = getattr(item, "warnings", ()) or ()
                w_txt = _clip(_clean_str("; ".join(str(w) for w in warns[:2]) or "warning"), 24)
                reason_cell = safe_text(w_txt, style=YELLOW)
            else:
                in_cell = Text("·", style=DGRAY)
                mode_cell = Text("Skip", style=DGRAY)
                reason_cell = Text("matches baseline", style=DGRAY)

            sym_cell = safe_text(sym, style=VALUE if included else DGRAY)
            table.add_row(in_cell, Text(badge_lbl, style=badge_style), sym_cell, mode_cell, reason_cell)

        if self._items:
            clamped = min(max(0, prev_row), len(self._items) - 1)
            self._selected_row = clamped
            table.move_cursor(row=clamped, animate=False)
        self._sync_var_input_from_cursor()

        # 4. Companion Funnel vars preview
        funnel_box = Text()
        funnel_box.append("COMPANION FUNNEL VARS (Flow Builder Funnel)\n", style=f"bold {HILITE}")
        if funnel_defaults:
            for k, v in funnel_defaults:
                v_safe = _clean_str(v)
                shown_v = v_safe if len(v_safe) <= 34 else v_safe[:33] + "…"
                funnel_box.append(f"  {_clean_str(k)}", style=f"bold {PURPLE}")
                funnel_box.append(" = ", style=DGRAY)
                funnel_box.append(f"{shown_v}\n", style=CYAN)
        else:
            funnel_box.append(
                "  (none) — highlight any ✓ row and press Space or Toggle ${VAR}.",
                style=DGRAY,
            )
        self.query_one("#cdfx_exp_funnel_preview", Static).update(funnel_box)

        # 5. Live JSON preview & Write gate
        right_box = self.query_one("#cdfx_exp_right", Vertical)
        json_preview = self.query_one("#cdfx_exp_json_preview", Static)
        write_btn = self.query_one("#cdfx_exp_write_btn", Button)
        write_btn.disabled = not ok

        if ok:
            right_box.border_subtitle = Text("round-trip verified via parse_change_document")
            json_preview.update(
                _clean_multiline_text(str(getattr(result, "json_text", "") or ""), style=VALUE)
            )
            self._set_status(
                f"✓ Ready: {exported_count} entry(ies) verified against A2L rules & zero overlaps "
                f"(held warnings: {held_warn}, skipped unchanged: {skipped_unch}).",
                "ok",
            )
        else:
            right_box.border_subtitle = Text("EXPORT BLOCKED — see diagnostics")
            err_lines = "\n".join(f"• {_clean_str(d)}" for d in diagnostics) or "• Export refused."
            json_preview.update(_clean_multiline_text(f"EXPORT REFUSED\n\n{err_lines}", style=RED))
            first_diag = _clean_str(diagnostics[0]) if diagnostics else "refused"
            self._set_status(f"✗ Refused: {first_diag}", "error")

    def action_cancel(self) -> None:
        """Dismiss the export modal without writing any file."""
        self.dismiss(None)

    def action_toggle_highlighted_funnel(self) -> None:
        """Toggle Funnel ``${VAR}`` parameterization on the highlighted eligible row."""
        if isinstance(self.focused, Input):
            return
        self._toggle_funnel_for_highlighted()

    def _toggle_changed(self) -> None:
        self._changed_only = not self._changed_only
        self._refresh_plan()

    def _toggle_strict(self) -> None:
        self._strict_a2l = not self._strict_a2l
        self._refresh_plan()

    def _toggle_addressing(self) -> None:
        self._addressing = "address" if self._addressing == "symbol" else "symbol"
        self._refresh_plan()

    def _copy_funnel_snippet(self) -> None:
        snippet = str(getattr(self._last_result, "funnel_snippet", "") or "").strip()
        if not snippet:
            self._set_status("No Funnel variables bound to copy.", "warning")
            return
        self._copy_fn(snippet)
        count = len(getattr(self._last_result, "funnel_defaults", ()) or ())
        self._set_status(
            f"Copied {count} Funnel variable(s) to clipboard.",
            "ok",
        )

    def action_toggle_changed(self) -> None:
        """Direct `c` key toggling Changed-only filter (suppressed in text inputs)."""
        if isinstance(self.focused, Input):
            return
        self._toggle_changed()

    def action_toggle_strict(self) -> None:
        """Direct `s` key toggling Strict A2L gate (suppressed in text inputs)."""
        if isinstance(self.focused, Input):
            return
        self._toggle_strict()

    def action_toggle_addressing(self) -> None:
        """Direct `a` key toggling Symbol+Address vs Address-only mode (suppressed in inputs)."""
        if isinstance(self.focused, Input):
            return
        self._toggle_addressing()

    def action_copy_funnel(self) -> None:
        """Direct `y` key copying companion Funnel variables (suppressed in text inputs)."""
        if isinstance(self.focused, Input):
            return
        self._copy_funnel_snippet()

    def action_write_patch(self) -> None:
        """Direct `w` key writing Patch JSON when write gate is open (suppressed in inputs)."""
        if isinstance(self.focused, Input):
            return
        if not self.query_one("#cdfx_exp_write_btn", Button).disabled:
            self._perform_write()

    def _toggle_funnel_for_highlighted(self) -> None:
        item = self._highlighted_item()
        if item is None:
            return
        sym = str(getattr(item, "short_name", "") or "")
        if not sym:
            return
        if not self._item_included(item):
            self._set_status(
                f"Cannot parameterize '{sym}': row is excluded by current A2L/delta filter.",
                "warning",
            )
            return
        if sym in self._funnel_bindings:
            del self._funnel_bindings[sym]
        else:
            self._funnel_bindings[sym] = _suggest_funnel_var(sym, self._funnel_bindings)
        self._refresh_plan()

    def _apply_custom_funnel_var(self) -> None:
        item = self._highlighted_item()
        if item is None:
            return
        sym = str(getattr(item, "short_name", "") or "")
        if not sym:
            return
        if not self._item_included(item):
            self._set_status(
                f"Cannot bind Funnel var to '{sym}': row is excluded by current filter.",
                "warning",
            )
            return
        raw_var = self.query_one("#cdfx_exp_var_input", OsClipboardInput).value.strip()
        if not raw_var:
            self._funnel_bindings.pop(sym, None)
        else:
            self._funnel_bindings[sym] = raw_var
        self._refresh_plan()

    def _perform_write(self) -> None:
        file_name = self.query_one("#cdfx_exp_file_input", OsClipboardInput).value.strip()
        result = self._write_fn(
            self._changed_only,
            self._strict_a2l,
            self._addressing,
            dict(self._funnel_bindings),
            file_name,
        )
        self._last_result = result
        if bool(getattr(result, "ok", False)) and getattr(result, "written_path", None) is not None:
            self.dismiss(result)
            return
        diagnostics = tuple(getattr(result, "diagnostics", ()) or ())
        reason = _clean_str(diagnostics[0]) if diagnostics else "write refused"
        self._set_status(f"✗ Write refused: {reason}", "error")

    def on_data_table_row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if (event.data_table.id or "") != "cdfx_exp_table":
            return
        if 0 <= event.cursor_row < len(self._items) and event.cursor_row != self._selected_row:
            self._selected_row = event.cursor_row
            self._sync_var_input_from_cursor()

    def on_input_submitted(self, event: Input.Submitted) -> None:
        iid = event.input.id or ""
        if iid == "cdfx_exp_var_input":
            event.stop()
            self._apply_custom_funnel_var()
            return
        if iid == "cdfx_exp_file_input":
            event.stop()
            if not self.query_one("#cdfx_exp_write_btn", Button).disabled:
                self._perform_write()

    def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "cdfx_exp_opt_changed":
            event.stop()
            self._toggle_changed()
            return
        if bid == "cdfx_exp_opt_strict":
            event.stop()
            self._toggle_strict()
            return
        if bid == "cdfx_exp_opt_addr":
            event.stop()
            self._toggle_addressing()
            return
        if bid == "cdfx_exp_toggle_var":
            event.stop()
            self._toggle_funnel_for_highlighted()
            return
        if bid == "cdfx_exp_set_var":
            event.stop()
            self._apply_custom_funnel_var()
            return
        if bid == "cdfx_exp_copy_funnel":
            event.stop()
            self._copy_funnel_snippet()
            return
        if bid == "cdfx_exp_write_btn":
            event.stop()
            self._perform_write()
            return
        if bid == "cdfx_exp_cancel_btn":
            event.stop()
            self.action_cancel()
