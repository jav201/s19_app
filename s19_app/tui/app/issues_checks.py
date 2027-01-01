"""s19_app.tui.app.issues_checks — S19TuiApp mixin: issues_checks (moved verbatim from s19_app/tui/app.py at 4f721985)."""
from __future__ import annotations

import time
from typing import TYPE_CHECKING, Any, Optional
from textual.containers import ScrollableContainer
from textual.widgets import Button, Static
from rich.text import Text
from ...utils import safe_text
from ..insight_style import CYAN, RED, YELLOW
from ..issues_view import (
    _GROUP_DISPLAY_MAX,
    GroupedIssuesPanel,
    IssueRow,
    SEVERITY_ORDER,
    build_issues_severity_strip,
)
from ..checks_view import (
    CHECK_GROUP_ORDER,
    GroupedChecksPanel,
    _valid_address,
    build_checks_aggregate_strip,
)
from ...render.hexview import adaptive_peek_bytes_per_row
from ...validation import ValidationIssue, ValidationSeverity
from ..a2l_definition import release_in_slices
from . import deps

if TYPE_CHECKING:
    from ..checks_view import CheckRow


#: Display rank for the Issues-list sort (R-TUI-042b.5): ERROR → WARNING →
#: INFO in the fixed ``issues_view.SEVERITY_ORDER`` display order, so the
#: filtered list, the grouped panel, the paging and the summary line all
#: share one order. A severity outside ``SEVERITY_ORDER`` (OK, NEUTRAL) has
#: no entry here and is given the default rank ``len(SEVERITY_ORDER)`` — after
#: INFO — by ``_filtered_validation_issues`` (E3 A-5 / S-5). Distinct from
#: ``_A2L_ISSUE_SEVERITY_RANK`` above, which ranks all five severities
#: ascending to pick the worst per symbol.
_ISSUE_DISPLAY_RANK: dict[ValidationSeverity, int] = {
    severity: rank for rank, severity in enumerate(SEVERITY_ORDER)
}


class IssuesChecksMixin:

    def _issues_page_size(self) -> int:
        """
        Summary:
            Return the Issues screen's paging stride, bounded by the grouped
            panel's mount cap. The grouped Issues panel mounts at most
            ``_GROUP_DISPLAY_MAX`` non-virtualized ``IssueRow`` widgets (a DoS
            cap), so the paging stride must never exceed it — otherwise rows past
            the cap are truncated AND skipped by PgUp/PgDn, i.e. unreachable
            (field-audit B1). A smaller configured ``validation_issues_page_size``
            is honoured; a larger one is capped at ``_GROUP_DISPLAY_MAX``.

        Args:
            None

        Returns:
            int: ``min(_GROUP_DISPLAY_MAX, clamped validation_issues_page_size)``.

        Data Flow:
            - Read the (clamped) configured issues page size and cap at the
              grouped-panel mount limit.

        Dependencies:
            Uses:
                - ``_clamp_viewer_page_size`` / ``issues_view._GROUP_DISPLAY_MAX``
            Used by:
                - ``update_validation_issues_view``
                - ``_render_validation_issues_groups``
                - ``action_validation_issues_page_next`` / ``_page_prev``
        """
        return min(_GROUP_DISPLAY_MAX, self._clamp_viewer_page_size(self.validation_issues_page_size))

    def _update_issues_hex_pane(self, address: Optional[int]) -> None:
        """Render the selected issue's address bytes in ``#issues_hex_pane`` (US-020a).

        Summary:
            On an Issues-table row selection, show a focused hex+ASCII window
            around the issue's ``address`` in the Issues screen's hex pane
            (``#issues_hex_pane``, LLR-020.2). When the issue carries no address
            (a cross-artifact issue) or no file is loaded, show a fixed
            placeholder and clear any bytes from a prior selection — never a
            stale render.

        Args:
            address (Optional[int]): The selected issue's address, or ``None``.

        Returns:
            None

        Data Flow:
            - No pane present (Issues screen not composed) → no-op.
            - ``address`` is ``None`` / no file → the placeholder string.
            - Else render a ±``context``-row window via ``render_hex_view_text``
              focused at ``address`` into the pane.

        Dependencies:
            Uses:
                - ``render_hex_view_text``
            Used by:
                - ``on_issue_row_selected``
        """
        # A call with no mounted screen has no DOM to query; skip the
        # best-effort pane update.
        if not self.screen_stack:
            return
        matches = self.query("#issues_hex_pane")
        if not matches:
            return
        pane = matches.first(Static)
        scroll_matches = self.query("#issues_hex_scroll")
        scroll_box = scroll_matches.first(ScrollableContainer) if scroll_matches else None
        if not isinstance(address, int) or not self.current_file:
            pane.update("(issue has no address — nothing to show)")
            if scroll_box is not None:
                scroll_box.scroll_to(x=0, y=0, animate=False)
            return
        base = address - (address % 16)
        context_rows = 6
        low = max(0, base - 16 * context_rows)
        row_bases = list(range(low, base + 16 * (context_rows + 1), 16))
        rendered = deps.render_hex_view_text(
            self.current_file.mem_map,
            address,
            row_bases,
            None,
            focus_row_marker_address=address,
            bytes_per_row=8,
        )
        pane.update(rendered)
        if scroll_box is not None:
            target_line = next(
                (idx for idx, line in enumerate(rendered.plain.splitlines()) if line.startswith("> ")),
                0,
            )
            scroll_box.scroll_to(x=0, y=max(0, target_line - 1), animate=False)

    def _clear_issues_hex_pane(self) -> None:
        """Reset ``#issues_hex_pane`` to its clean empty mount state on file load/unload."""
        if not self.screen_stack:
            return
        matches = self.query("#issues_hex_pane")
        if not matches:
            return
        pane = matches.first(Static)
        if pane is not None:
            pane.update("")
        scroll_matches = self.query("#issues_hex_scroll")
        if scroll_matches:
            scroll_matches.first(ScrollableContainer).scroll_to(
                x=0, y=0, animate=False
            )

    def _deduplicate_issues(self, issues: list[ValidationIssue]) -> list[ValidationIssue]:
        """Drop duplicate issues by stable identity tuple while preserving order."""
        deduped: list[ValidationIssue] = []
        seen: set[tuple[Any, ...]] = set()
        for issue in issues:
            key = (
                issue.code,
                issue.severity.value,
                issue.message,
                issue.artifact,
                issue.symbol,
                issue.address,
                issue.line_number,
            )
            if key in seen:
                continue
            seen.add(key)
            deduped.append(issue)
        release_in_slices(seen)  # private set only; R-A2L-REFRESH.050
        return deduped

    def _filtered_validation_issues(self) -> list[ValidationIssue]:
        """Return cached validation issues filtered by active severity mode."""
        if self.validation_issue_filter_mode == "error":
            filtered = [item for item in self._validation_issues if item.severity == ValidationSeverity.ERROR]
        elif self.validation_issue_filter_mode == "warning":
            filtered = [item for item in self._validation_issues if item.severity == ValidationSeverity.WARNING]
        else:
            filtered = list(self._validation_issues)
        return sorted(
            filtered,
            key=lambda issue: _ISSUE_DISPLAY_RANK.get(
                issue.severity, len(SEVERITY_ORDER)
            ),
        )

    def _update_issues_severity_strip(
        self, error: int, warning: int, info: int
    ) -> None:
        """
        Summary:
            Repaint the ``#issues_severity_strip`` from the whole-list severity
            counts via :func:`build_issues_severity_strip` (batch-49, LLR-082.2).
            A guarded no-op when the strip is not mounted (no active screen /
            widget absent), mirroring ``_update_mac_coverage_strip``'s guard.

        Args:
            error (int): Whole-list ERROR count.
            warning (int): Whole-list WARNING count.
            info (int): Whole-list INFO count.

        Returns:
            None

        Data Flow:
            - Query ``#issues_severity_strip``; on absence, return.
            - Hand the three counts to ``build_issues_severity_strip`` and push
              the resulting markup-safe ``Text`` into the strip.

        Dependencies:
            Uses:
                - ``build_issues_severity_strip``
            Used by:
                - ``update_validation_issues_view``
        """
        try:
            strip = self.query_one("#issues_severity_strip", Static)
        except Exception:
            return
        if strip is None:  # headless unit tests fake query_one -> None
            return
        strip.update(build_issues_severity_strip(error, warning, info))

    def update_checks_view(self) -> None:
        """
        Summary:
            Rebuild the read-only CHECKS screen (``#screen_checks``) from the
            last check run (batch-49, LLR-084.3): group the
            ``ChangeService.check_display_rows()`` fail → uncheckable → pass
            into ``#checks_grouped`` and repaint the pass/fail/uncheckable
            ``#checks_aggregate_strip`` from ``check_aggregates()``. When a
            file is loaded but no check run is current (``check_run_is_current``
            is ``False`` — no run yet, or the document / image it ran over
            changed), render the distinct "no check run yet" note instead of a
            zeroed list (LLR-084.6, R-6). A guarded no-op when the screen is
            not mounted (no active screen / widget absent), mirroring
            ``_render_validation_issues_groups`` plus the headless
            ``query_one -> None`` guard (Inc-1 F1).

        Args:
            None

        Returns:
            None

        Data Flow:
            - No mounted screen (headless / monkeypatched call) or no
              ``#checks_grouped`` panel present → no-op.
            - Read ``check_display_rows()`` + ``check_aggregates()``; when
              ``check_run_is_current()`` is ``False`` render the no-run note,
              else group
              the rows by ``result`` and render them; always repaint the
              aggregate strip (all-zero when no run — it rides the reset).

        Dependencies:
            Uses:
                - ``ChangeService.check_display_rows`` / ``check_aggregates``
                - ``GroupedChecksPanel.render_groups`` / ``render_no_run``
                - ``build_checks_aggregate_strip``
            Used by:
                - ``action_show_screen`` (the ``checks`` nav-refresh hook)
        """
        if not self.screen_stack:
            return
        try:
            panel = self.query_one("#checks_grouped", GroupedChecksPanel)
        except Exception:
            return
        if panel is None:  # headless unit tests fake query_one -> None
            return
        rows = self._change_service.checks_view_display_rows()
        aggregates = self._change_service.checks_view_aggregates()
        is_current = self._change_service.checks_view_is_current()
        try:
            cols = self.query_one("#checks_columns")
        except Exception:
            cols = None
        try:
            pane_matches = self.query("#checks_hex_pane")
            pane = pane_matches.first(Static) if pane_matches else None
        except Exception:
            pane = None

        if not is_current:
            panel.render_no_run()
            if cols is not None:
                cols.add_class("checks-pane-collapsed")
                cols.remove_class("checks-peek-open")
            if pane is not None:
                pane.border_subtitle = ""
                pane.update("")
            panel.sync_layout_regime()
        else:
            group_counts = {
                token: sum(1 for row in rows if row.result == token)
                for token in CHECK_GROUP_ORDER
            }
            panel.render_groups(rows, group_counts)
            if not rows:
                if cols is not None:
                    cols.add_class("checks-pane-collapsed")
                    cols.remove_class("checks-peek-open")
                if pane is not None:
                    pane.border_subtitle = ""
                    pane.update("")
                panel.sync_layout_regime()
            else:
                if cols is not None:
                    cols.remove_class("checks-pane-collapsed")
                    cols.remove_class("checks-peek-open")
                panel.sync_layout_regime()
                self._update_checks_hex_pane(panel._selected_address)
                try:
                    self.call_after_refresh(self._refresh_checks_hex_for_viewport)
                except Exception:
                    pass
        try:
            strip = self.query_one("#checks_aggregate_strip", Static)
        except Exception:
            return
        if strip is None:
            return
        strip.update(build_checks_aggregate_strip(aggregates))

    def _update_issues_filter_buttons(
        self, total: int, errors: int, warnings: int
    ) -> None:
        """Update live count labels and active-pill styling on the Issues filter bar."""
        active_mode = self.validation_issue_filter_mode
        specs = (
            ("#issues_filter_all", f"All ({total})", active_mode not in ("error", "warning")),
            ("#issues_filter_error", f"Errors ({errors})", active_mode == "error"),
            ("#issues_filter_warning", f"Warnings ({warnings})", active_mode == "warning"),
        )
        for selector, label_text, is_active in specs:
            try:
                btn = self.query_one(selector, Button)
            except Exception:
                continue
            if btn is None:
                continue
            btn.label = label_text
            btn.refresh(layout=True)
            btn.set_class(is_active, "issues-filter-active")

    def on_grouped_issues_panel_reset_filter_requested(
        self, _event: GroupedIssuesPanel.ResetFilterRequested
    ) -> None:
        """Restore unfiltered Issues view when the filtered-empty Show All CTA activates."""
        self.validation_issue_filter_mode = "all"
        self._validation_issues_window_start = 0
        self.update_validation_issues_view()
        try:
            rows = list(self.query(IssueRow))
        except Exception:
            rows = []
        if rows:
            rows[0].focus()

    def update_validation_issues_view(self) -> None:
        """
        Summary:
            Compute the aggregate validation-issue counts + paging summary line,
            push them into the ``#validation_issues_summary`` ``Label``, and
            render the grouped Issues view via ``_render_validation_issues_groups``.

        Args:
            None

        Returns:
            None

        Data Flow:
            - Resolve the filtered list via ``_filtered_validation_issues``.
            - Short-circuit with a summary-only message when there are no issues
              (still re-rendering the grouped panel so it clears).
            - Compute aggregate counts (errors/warnings/info) and a page-number line.
            - Render the current paging window through
              ``_render_validation_issues_groups`` — the sole Issues surface
              since batch-29 retired the legacy Issues DataTable.

        Dependencies:
            Uses:
                - ``_filtered_validation_issues``
                - ``_clamp_viewer_page_size`` / ``_get_window_bounds``
                - ``_render_validation_issues_groups``
            Used by:
                - ``_apply_prepared_load`` (post-load refresh)
                - ``update_mac_view`` (when MAC/validation input changes)
                - issue filter buttons and paging actions
        """
        populate_started = time.perf_counter()
        summary_label = self.query_one("#validation_issues_summary", deps.Label)
        filtered = self._filtered_validation_issues()
        # Whole-list severity distribution (batch-49, LLR-082.2) — computed
        # before the empty-filter short-circuit so the strip reflects the full
        # distribution (a 0/0/0 boundary only when the list is truly empty).
        severity_counts = {
            ValidationSeverity.ERROR: sum(
                1
                for item in self._validation_issues
                if item.severity == ValidationSeverity.ERROR
            ),
            ValidationSeverity.WARNING: sum(
                1
                for item in self._validation_issues
                if item.severity == ValidationSeverity.WARNING
            ),
            ValidationSeverity.INFO: sum(
                1
                for item in self._validation_issues
                if item.severity == ValidationSeverity.INFO
            ),
        }
        error_count = severity_counts[ValidationSeverity.ERROR]
        warning_count = severity_counts[ValidationSeverity.WARNING]
        info_count = severity_counts[ValidationSeverity.INFO]
        self._update_issues_severity_strip(error_count, warning_count, info_count)
        self._update_issues_filter_buttons(
            len(self._validation_issues), error_count, warning_count
        )
        if not filtered:
            if self._validation_issues:
                summary_label.update(
                    safe_text(
                        f"No issue matches filter '{self.validation_issue_filter_mode}' "
                        f"({len(self._validation_issues)} total)."
                    )
                )
            else:
                summary_label.update("No validation issues.")
            self._render_validation_issues_groups()
            self.logger.info(
                "Load phase boundary: populate_issues_table_done rows=0 elapsed=%.3f",
                time.perf_counter() - populate_started,
            )
            self._flush_logger()
            return
        total = len(filtered)
        page_size = self._issues_page_size()
        max_start = max(0, ((total - 1) // page_size) * page_size) if total else 0
        self._validation_issues_window_start = max(0, min(self._validation_issues_window_start, max_start))
        start, end = self._get_window_bounds(total, self._validation_issues_window_start, page_size)
        self._validation_issues_window_start = start
        page_num = start // page_size + 1
        total_pages = max(1, (total + page_size - 1) // page_size)
        # Severity-coloured summary line (batch-49, LLR-082.5): the errors/
        # warnings/info tokens carry RED/YELLOW/CYAN spans, but the ``.plain``
        # content stays byte-identical to the former " | ".join(...) so existing
        # summary tests keep passing. Built via append (never Text.from_markup).
        summary = Text()
        summary.append(f"total={len(self._validation_issues)}")
        summary.append(" | ")
        summary.append(f"errors={error_count}", style=RED)
        summary.append(" | ")
        summary.append(f"warnings={warning_count}", style=YELLOW)
        summary.append(" | ")
        summary.append(f"info={info_count}", style=CYAN)
        summary.append(" | ")
        summary.append(f"filter={self.validation_issue_filter_mode}")
        summary.append(" | ")
        summary.append(f"page {page_num}/{total_pages} rows {start + 1}-{end}/{total}")
        summary_label.update(summary)
        self._render_validation_issues_groups()
        self.logger.info(
            "Load phase boundary: populate_issues_table_done rows=%d total=%d elapsed=%.3f",
            end - start,
            total,
            time.perf_counter() - populate_started,
        )
        self._flush_logger()

    def _render_validation_issues_groups(self) -> None:
        """
        Summary:
            Render the grouped-by-severity dense Issues view
            (``#validation_issues_groups``) — the sole Issues surface since
            batch-29 — from the current filtered list + paging window
            (US-039 / LLR-042.3/.4/.6). Groups render in error →
            warning → info order; each group-header count is the whole
            (filtered) list count for that severity, while only the current
            bounded paging window of rows is mounted — a hostile large-N issue
            list therefore cannot mount O(N) row widgets.

        Args:
            None

        Returns:
            None

        Data Flow:
            - No mounted screen (headless / monkeypatched unit call) or no
              grouped panel present → no-op.
            - Else resolve the filtered list, reuse ``_get_window_bounds`` /
              ``page_size`` for the window, tally per-severity whole-filtered
              counts, and hand them to ``GroupedIssuesPanel.render_groups``.

        Dependencies:
            Uses:
                - ``_filtered_validation_issues`` / ``_clamp_viewer_page_size``
                  / ``_get_window_bounds``
                - ``GroupedIssuesPanel.render_groups``
            Used by:
                - ``update_validation_issues_view``
        """
        if not self.screen_stack:
            return
        panels = self.query("#validation_issues_groups")
        if not panels:
            return
        panel = panels.first(GroupedIssuesPanel)
        filtered = self._filtered_validation_issues()
        if not filtered:
            panel.render_groups(
                [],
                {},
                truncated=False,
                active_filter=self.validation_issue_filter_mode,
                hidden_total=len(self._validation_issues),
            )
            return
        total = len(filtered)
        page_size = self._issues_page_size()
        start, end = self._get_window_bounds(
            total, self._validation_issues_window_start, page_size
        )
        window = filtered[start:end]
        group_counts = {
            ValidationSeverity.ERROR: sum(
                1 for item in filtered if item.severity == ValidationSeverity.ERROR
            ),
            ValidationSeverity.WARNING: sum(
                1 for item in filtered if item.severity == ValidationSeverity.WARNING
            ),
            ValidationSeverity.INFO: sum(
                1 for item in filtered if item.severity == ValidationSeverity.INFO
            ),
        }
        panel.render_groups(window, group_counts, truncated=(end - start) < total)

    def on_issue_row_selected(self, event: "IssueRow.Selected") -> None:
        """
        Summary:
            Repaint the retained ``#issues_hex_pane`` when an issue row in the
            grouped view is activated by a real click or ``Enter`` (LLR-042.5,
            C-16 real mechanism). An ``address is None`` issue yields the
            neutral peek placeholder, never a crash.

        Args:
            event (IssueRow.Selected): The row-activation message carrying the
                selected issue's integer address (or ``None``).

        Returns:
            None

        Dependencies:
            Uses:
                - ``_update_issues_hex_pane``
            Used by:
                - Textual message dispatch (from ``IssueRow``)
        """
        self._update_issues_hex_pane(event.address)

    def on_check_row_selected(self, event: "CheckRow.Selected") -> None:
        """Repaint ``#checks_hex_pane`` on CHECKS row focus/click/Enter (LLR-084.5, R-TB4.10)."""
        self._update_checks_hex_pane(_valid_address(event.address))

    def _update_checks_hex_pane(self, address: Optional[int]) -> None:
        """Render the selected check entry's bytes in ``#checks_hex_pane`` at wrap-free stride."""
        if not self.screen_stack:
            return
        matches = self.query("#checks_hex_pane")
        if not matches:
            return
        pane = matches.first(Static)
        if pane is None:  # headless unit tests fake query -> None (Inc-1 F1)
            return
        addr = _valid_address(address)
        if addr is None or not self.current_file:
            pane.border_subtitle = ""
            pane.update("(check has no address)")
            return
        inner_w = int(getattr(getattr(pane, "content_size", None), "width", 0) or 0)
        if inner_w <= 0:
            outer_w = int(getattr(getattr(pane, "size", None), "width", 0) or 0)
            inner_w = max(0, outer_w - 2)
        stride = adaptive_peek_bytes_per_row(inner_w)
        inner_h = int(getattr(getattr(pane, "content_size", None), "height", 0) or 0)
        rows_per_16 = max(1, 16 // stride)
        if inner_h > 0:
            context_rows = max(0, min(6, ((inner_h - rows_per_16) // 2) // rows_per_16))
        else:
            context_rows = max(1, 6 // rows_per_16)
        base = addr - (addr % 16)
        low = max(0, base - 16 * context_rows)
        high = min(0x100000000, base + 16 * (context_rows + 1))
        row_bases = list(range(low, high, 16))
        rendered = deps.render_hex_view_text(
            self.current_file.mem_map,
            addr,
            row_bases,
            None,
            focus_row_marker_address=addr,
            bytes_per_row=stride,
        )
        rendered.no_wrap = True
        rendered.overflow = "crop"
        pane.border_subtitle = f"{stride}B/row"
        pane.update(rendered)

    def _refresh_checks_hex_for_viewport(self, _hops: int = 1) -> None:
        """Re-measure ``#checks_hex_pane`` after CSS layout settles and re-stride if needed."""
        if not self.screen_stack:
            return
        if not self._change_service.checks_view_is_current():
            return
        if not self._change_service.checks_view_display_rows():
            return
        try:
            panel = self.query_one("#checks_grouped", GroupedChecksPanel)
        except Exception:
            return
        if panel is None:
            return
        changed = panel.sync_layout_regime()
        if changed and _hops > 0:
            try:
                self.call_after_refresh(self._refresh_checks_hex_for_viewport, _hops - 1)
                return
            except Exception:
                pass
        self._update_checks_hex_pane(panel._selected_address)

    def on_grouped_checks_panel_peek_refresh_requested(
        self, event: GroupedChecksPanel.PeekRefreshRequested
    ) -> None:
        """Re-render ``#checks_hex_pane`` on resize or compact ``i`` toggle (R-TB4.10)."""
        event.stop()
        if not self._change_service.checks_view_is_current():
            return
        if not self._change_service.checks_view_display_rows():
            return
        try:
            cols = self.query_one("#checks_columns")
            if cols.has_class("checks-pane-collapsed"):
                return
        except Exception:
            return
        self._update_checks_hex_pane(_valid_address(event.address))

    def on_grouped_checks_panel_open_screen_requested(
        self, event: GroupedChecksPanel.OpenScreenRequested
    ) -> None:
        """Navigate to Check Editor or Patch Editor from the Checks no-run CTA (R-TB4.11)."""
        event.stop()
        if len(self.screen_stack) > 1:
            return
        try:
            if self.query_one("#screen_checks").has_class("hidden"):
                return
        except Exception:
            return
        if event.screen_key not in ("check_editor", "patch"):
            return
        self.action_show_screen(event.screen_key)

    def on_grouped_checks_panel_jump_to_address_requested(
        self, event: GroupedChecksPanel.JumpToAddressRequested
    ) -> None:
        """Jump from Checks to Workspace hex focused on ``event.address`` (R-TB4.12)."""
        event.stop()
        if len(self.screen_stack) > 1:
            return
        try:
            if self.query_one("#screen_checks").has_class("hidden"):
                return
        except Exception:
            return
        if self.current_file is None:
            self.set_status("Checks: load a firmware image before jumping to hex.")
            return
        addr = _valid_address(event.address)
        if addr is None:
            return
        self._record_nav_origin("checks")
        self.action_show_screen("workspace")
        self.update_hex_view(focus_address=addr)

    def _clear_checks_hex_pane(self) -> None:
        """Reset ``#checks_hex_pane`` to its clean empty mount state on file load/unload."""
        if not self.screen_stack:
            return
        matches = self.query("#checks_hex_pane")
        if not matches:
            return
        pane = matches.first(Static)
        if pane is not None:
            pane.update("")

    def action_validation_issues_page_next(self) -> None:
        """Advance the validation-issues viewer window by one configured page."""
        total = len(self._filtered_validation_issues())
        if total == 0:
            return
        page_size = self._issues_page_size()
        max_start = max(0, ((total - 1) // page_size) * page_size)
        self._validation_issues_window_start = min(
            max_start, self._validation_issues_window_start + page_size
        )
        self.update_validation_issues_view()

    def action_validation_issues_page_prev(self) -> None:
        """Rewind the validation-issues viewer window by one configured page."""
        if not self._validation_issues:
            return
        page_size = self._issues_page_size()
        self._validation_issues_window_start = max(
            0, self._validation_issues_window_start - page_size
        )
        self.update_validation_issues_view()
