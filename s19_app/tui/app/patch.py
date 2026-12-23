"""s19_app.tui.app.patch — S19TuiApp mixin: patch (moved verbatim from s19_app/tui/app.py at 4f721985)."""
from __future__ import annotations

import asyncio
import math
from pathlib import Path
from types import MappingProxyType
from typing import TYPE_CHECKING, Callable, List, Mapping, Optional
from textual import work
from textual.css.query import NoMatches
from textual.widgets import DataTable, Input, Select, Static, TextArea
from ...compare import DIFF_KIND_DOMAIN
from ..flow_screens import FlowBuilderPanel
from ..a2l_definition import (
    Definition,
    Encoded,
    Refusal,
    describe_definition,
    describe_in_context,
)
from ..definition_sheet import StagedOverlay, name_echo
from ..patch_raw_packer import (
    DEFAULT_RAW_MAX_BYTES,
    TYPEOVER_KINDS,
    _sanitize_raw_token,
)
from ..changes import MemoryStatus, STATUS_VERIFIED, VerifyResult
from ..changes.io import (
    SYMBOL_NO_A2L_CONTEXT_TEXT,
    parse_change_document,
    serialize_change_document,
)
from ..models import LoadedFile, ProjectVariantSet
from ..screens import BulkParameterAddScreen, ChangeSetJsonScreen, EntryJsonScreen
from ..screens_directionb import (
    CheckEditorPanel,
    LoadGuardScreen,
    PatchDocumentView,
    PatchEditorPanel,
)
from ..screens_directionb.cdfx_export_modal import CdfxExportPatchScreen
from ..screens_directionb.cdfx_import import CdfxImportPanel
from ..crc_designer_view import CrcDesignerPanel
from ...validation import ValidationIssue
from ..services.a2l_service import enrich_tags_and_render
from ..services.artifact_diff_report_service import (
    generate_cdfx_import_report,
    generate_cdfx_import_report_html,
)
from ..services.cdfx_import_service import (
    CdfxPatchExportConfig,
    build_check_change_document,
    build_patch_change_document,
    build_watchlist_symbols,
    export_cdfx_to_patch_json,
    plan_cdfx_patch_export,
    reconcile_cdfx_with_a2l,
)
from ..services.project_gather_service import PROJECT_PATCHES_DIR, scoped_home
from ..workspace import WORKAREA_PATCHES
from ..services.cdfx_reader import parse_cdfx_file
from ..services.change_service import ChangeActionResult, save_back_status_suffix
from ..services.report_service import REPORT_SOURCE_DEFAULT, REPORT_SOURCE_MANIFEST
from ..segment_split_view import SplitJoinWindow
from ..services.variant_execution_service import (
    EXECUTION_SCOPES,
    SCOPE_ACTIVE,
    VariantExecutionResult,
    execute_project_variants,
)
from . import deps
from .shared import (_SAVEBACK_S0_MAX_BYTES)

if TYPE_CHECKING:
    from ..a2l_parameter_picker import A2LParameterPicker
    from ..screens_directionb.patch_editor.sheet import StagingSheet


#: Gap between the record stage's refresh steps: one bench cue tick (F-9b-4).
STEP_GAP_S = 0.1

#: Maximum UTF-8 byte size admitted into ChangeSetJsonScreen open or confirm (R-PUX2-011).
_MAX_JSON_EDIT_BYTES = 1_048_576

#: The Patch Editor's routable action set (LLR-003.2) — the eight v2
#: actions of increment E3a extended by ``execute_scope`` at E6 (the stated
#: F-A-15 extension, LLR-006.6) and by ``parse_paste`` at batch-13
#: (LLR-014.2 — the paste-changeset surface; ten total).
#: A non-member action is reported as a status error, never a crash.
PATCH_ACTIONS_V2: frozenset[str] = frozenset(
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


def _synth_s0_header_from_filename(filename: str) -> bytes:
    """
    Summary:
        Synthesize a minimal populated S0 header from the name of the file a
        save-back writes (US-015 / LLR-015.2, R-S19-S0HEADER-001.2) — used
        in 32-byte mode when the loaded image carried no source S0 to
        preserve. The result is plain ASCII, bounded to
        ``_SAVEBACK_S0_MAX_BYTES`` so the emitter's one-byte ``byte_count``
        field cannot overflow.

    Args:
        filename (str): The bare name the file is written under, as the
            engine's placement picks it (``save_patched_image`` calls this
            rule; never the typed text, which may hold a full path:
            BL-I10-E3-8).

    Returns:
        bytes: The ASCII bytes of ``filename`` with any non-ASCII character
        dropped, truncated to ``_SAVEBACK_S0_MAX_BYTES``. May be empty when
        ``filename`` holds no ASCII characters — an empty header is a valid,
        inert S0 the emitter accepts.

    Data Flow:
        - Encode the name as ASCII dropping un-encodable characters, then
          truncate to the 252-byte cap; the emitter writes it verbatim as the
          S0 data field, inert to the memory map.

    Dependencies:
        Used by:
            - S19TuiApp.on_patch_editor_panel_save_back_decision (passed
              as ``s0_header_from_name``)
    """
    ascii_bytes = filename.encode("ascii", errors="ignore")
    return ascii_bytes[:_SAVEBACK_S0_MAX_BYTES]


class PatchMixin:
    _image_write_generation = 0

    def on_patch_editor_panel_action_requested(
        self, event: PatchEditorPanel.ActionRequested
    ) -> None:
        """
        Summary:
            Route a Patch Editor control action to the change service and
            feed the shaped rows back to the screen — exactly the eleven
            ``PATCH_ACTIONS_V2`` actions (the LLR-003.2 eight plus the E6
            ``execute_scope`` extension, LLR-006.6, the batch-13
            ``parse_paste`` paste-changeset action, LLR-014.2, and the
            batch-37 ``refresh_doc`` re-read action, LLR-064a.1); a retired or
            unknown action is one status error, never a crash.

        Args:
            event (PatchEditorPanel.ActionRequested): The message a Patch
                Editor control posted — its ``action`` plus the current
                address / value / bytes / path input-field text.

        Returns:
            None

        Data Flow:
            - ``add_entry`` / ``edit_entry`` / ``remove_entry`` mutate the
              service's v2 document (both entry kinds).
            - ``load_doc`` / ``validate_doc`` / ``save_doc`` round-trip and
              re-validate the document; ``parse_paste`` replaces the owned
              document from the paste ``TextArea`` body via
              ``ChangeService.load_text`` (LLR-014.2), then the same apply
              path takes over; ``apply_doc`` runs the E2 engine
              and, with ≥1 applied entry, opens the save-back prompt (S19)
              or states HEX save-back is unsupported (LLR-002.7).
            - ``run_checks`` rides the E4 service seam and renders the
              LLR-004.5 display.
            - ``execute_scope`` hands the selector's scope to
              ``_trigger_execute_scope``, which guards on the UI thread and
              starts the E6 execution worker (LLR-006.6).
            - Every action's outcome and findings surface through
              ``_report_change_result`` / ``set_status``; an input error is
              caught and reported, never raised into the UI.
            - The entries table and the persistent declaration-fault area
              are re-rendered after every action (LLR-002.8).

        Dependencies:
            Uses:
                - ``ChangeService``
                - ``_compute_a2l_enriched_tags``
                - ``PatchEditorPanel.refresh_entries`` / ``refresh_issues``
                  / ``refresh_check_results`` / ``show_save_prompt``
            Used by:
                - Textual message dispatch for ``PatchEditorPanel``
        """
        if self._refuse_if_busy():
            return
        service = self._change_service
        loaded = self.current_file
        mem_map = loaded.mem_map if loaded is not None else None
        loaded_ranges = loaded.ranges if loaded is not None else None
        mac_records = loaded.mac_records if loaded is not None else None
        a2l_tags = self._compute_a2l_enriched_tags() or None
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        verdict_result: Optional[ChangeActionResult] = None
        reset_verdict_after = False
        try:
            if event.action not in PATCH_ACTIONS_V2:
                self.set_status(
                    f"Patch Editor: unsupported action {event.action!r}"
                )
            elif event.action == "add_entry":
                service.add_entry(
                    event.address_text, event.value_text, event.bytes_text
                )
                panel.hide_save_prompt()
                self.set_status("Patch Editor: entry added.")
                self._refresh_patch_checks_tab(panel)
            elif event.action == "edit_entry":
                service.edit_entry(
                    event.address_text, event.value_text, event.bytes_text
                )
                panel.hide_save_prompt()
                self.set_status("Patch Editor: entry updated.")
                self._refresh_patch_checks_tab(panel)
            elif event.action == "remove_entry":
                service.remove_entry(event.address_text)
                panel.hide_save_prompt()
                self.set_status("Patch Editor: entry removed.")
                self._refresh_patch_checks_tab(panel)
            elif event.action == "load_doc":
                if not event.path_text.strip():
                    hint = "Patch Editor: enter a change-file path to load."
                    self.set_status(hint)
                    panel.refresh_issues([hint])
                    return
                self._patch_editor_load(panel, event.path_text)
                return
            elif event.action == "parse_paste":
                if not event.paste_text.strip():
                    self.set_status(
                        "Patch Editor: paste buffer is empty — nothing parsed."
                    )
                    return
                # LLR-061.1 clear-on-context; Inc 6 hides the save-back
                # prompt too — a parsed paste replaces the document, so the
                # old apply's prompt and control must not survive it.
                self._hide_replaced_document_controls(panel)
                self._parsed_paste_text = None
                result = service.load_text(
                    event.paste_text, a2l_context=self.current_a2l_data
                )
                self._report_change_result(result)
                # batch-97 Inc-4 gate (ux H1, LLR-144.6 amended): a parsed
                # paste replaces the owned document as unsaved work even when
                # malformed (F-14), so mark dirty unconditionally.
                panel.mark_pasted()
                if result.ok:
                    self._parsed_paste_text = event.paste_text
                    panel.set_paste_import_visible(False)
                    reset_verdict_after = True
                else:
                    verdict_result = result
                self._refresh_patch_checks_tab(panel)
            elif event.action == "refresh_doc":
                # batch-94 (annotation 6 / HLR-008 / LLR-008.2): Refresh
                # repopulates the file dropdown from the patches-folder
                # scan — "Refresh Files in Folder". The loaded document is
                # NOT re-read, remounted or reloaded: a refresh that mutates
                # the bound document is the negative control. (This
                # supersedes batch-37 US-064a's re-read semantics per the
                # operator's annotation 6 — recorded in the increment
                # packet's amendment note.)
                self._prefill_patch_change_files()
                self.set_status("Patch Editor: file list refreshed.")
            elif event.action == "validate_doc":
                result = service.validate(
                    loaded_ranges, a2l_context=self.current_a2l_data
                )
                self._report_change_result(result)
                verdict_result = result
            elif event.action == "apply_doc":
                variant_id = loaded.path.stem if loaded is not None else None
                summary = service.apply(
                    mem_map,
                    loaded_ranges,
                    mac_records,
                    a2l_tags,
                    variant_id=variant_id,
                    a2l_context=self.current_a2l_data,
                )
                counts = summary.counts
                skipped = (
                    counts["skipped-partial"]
                    + counts["skipped-outside"]
                    + counts["skipped-no-image"]
                )
                apply_text = (
                    f"Apply: {counts['applied']} applied, "
                    f"{skipped} skipped, {counts['blocked']} blocked"
                )
                self.set_status(apply_text)
                if counts["applied"] > 0 and loaded is not None:
                    if loaded.file_type in ("s19", "hex"):
                        suffix = ".hex" if loaded.file_type == "hex" else ".s19"
                        panel.show_save_prompt(
                            f"{variant_id}-patched{suffix}",
                            output_format=loaded.file_type,
                            apply_line=(
                                f"{apply_text} · changed in memory only — "
                                "Write file saves it"
                            ),
                        )
                    else:
                        self.set_status(
                            f"{loaded.file_type} save-back not supported"
                        )
                else:
                    panel.hide_save_prompt()
                    self.notify(
                        apply_text,
                        title="Nothing applied",
                        severity="warning",
                        markup=False,
                    )
            elif event.action == "save_doc":
                # Change 1 (HLR-138): a NEW change-set defaults INTO the
                # project (``patches/``, or ``checks/`` for a check
                # document) when a project is active; without one the
                # COMMON patches library keeps the write.
                result = service.save(
                    self.base_dir, dest_dir=self._change_doc_save_home()
                )
                self._report_change_result(result)
                # w3 (LLR-005.1): a clean save clears the dirty flag — it
                # must not survive its own save.
                if result.ok:
                    panel.mark_saved()
                # R2 / LLR-030.3: a save while the patch screen is open must
                # appear in the dropdown without re-activation.
                self._prefill_patch_change_files()
            elif event.action == "run_checks":
                result = service.run_checks(
                    mem_map, loaded_ranges, mac_records, a2l_tags
                )
                self._report_change_result(result)
                panel.refresh_check_results(
                    service.check_rows(),
                    result.message,
                    service.check_aggregates(),
                )
                # batch-49 LLR-084.7 (site 1 of 2): the dedicated CHECKS screen
                # is a read-only mirror of the same ``last_check_result``, so it
                # rides this post-run refresh — the CHECKS screen and the Patch
                # panel read one state.
                self.update_checks_view()
            elif event.action == "execute_scope":
                self._trigger_execute_scope(event.scope_text or SCOPE_ACTIVE)
        except (ValueError, KeyError) as exc:
            self.set_status(f"Patch Editor: {exc}")

        # Inc 5 D-4: an apply wrote the loaded image's bytes in place (also
        # when it raises after the journal restore, and when 0 applied
        # restored an earlier apply), so tell the CRC Designer on both
        # outcomes — never gated on ``applied > 0`` (R-CRC-PREVIEW-002.5/8).
        if event.action == "apply_doc":
            self._note_image_bytes_written()

        # batch-48 (LLR-080.2) — site 1 of 5: push the image's memory map so
        # the before/after card can read its "before" bytes. `mem_map` is
        # already resolved above (`loaded.mem_map if loaded is not None else
        # None`), and an explicit `None` is MEANINGFUL ("no image loaded"),
        # which the panel's sentinel default keeps distinct from "not supplied".
        panel.refresh_entries(
            service.rows(loaded_ranges),
            # batch-99 HLR-157 (LLR-157.4): the strip reads the journal
            # overlay — source bytes at every address an apply wrote.
            mem_map=self._strip_source_map(loaded),
            document=self._patch_document_view(),
        )
        # batch-97 Inc-8 (PC-23): the key bar dims Undo / Redo by the
        # document's source, which this refresh may have changed.
        self.refresh_bindings()
        panel.refresh_issues(
            [self._sanitize_status_token(line) for line in service.issue_lines()]
        )
        # R-PUX2-008: live-seeded Edit JSON stays enabled for both draft and
        # file-backed documents (superseding legacy R-TUI-053.5 A-01 guard).
        panel.set_edit_json_enabled(True)
        # R-TUI-057.8 (D10-23): Undo/Redo stay enabled for EVERY document —
        # the old LLR-068a.4 file-backed guard is dropped. batch-48 LLR-081.3:
        # the same call renders the history strip (writer census, site 1 of 3).
        panel.set_undo_redo_enabled(service.history_depths())
        # R-TUI-058.6 (D10-23): the per-entry JSON edit stays enabled for EVERY
        # document — the old LLR-068b.4 file-backed guard is dropped.
        panel.set_entry_edit_json_enabled(True)
        if verdict_result is not None:
            self._sync_patch_json_verdict(panel, verdict_result)
        elif reset_verdict_after:
            panel._reset_json_verdict_unvalidated(len(service.document.entries))

    def on_staging_sheet_stage_requested(
        self, event: "StagingSheet.StageRequested"
    ) -> None:
        """
        Summary:
            Stage one formula-bar edit of the staging sheet (Inc 8,
            R-PE-DEF.51 / .57 … .64 / .73, R-PE.110): refuse while a session
            action runs, describe the row again with the A2L loaded now,
            stage over the SOURCE view, report, and select the row after the
            staged one.

        Args:
            event (StagingSheet.StageRequested): The row's ``name`` and the
                operator's formula ``text``.

        Returns:
            None

        Data Flow:
            - ``_refuse_if_busy`` first (the Patch gate); no A2L → the
              ``nothing staged`` status; else ``_describe_for_stage`` (the
              Patch picker's describe context first; the full single-name
              describe only on a missing, stale or failing context),
              ``ChangeService.stage_definition`` over ``_strip_source_map``,
              ``_report_change_result`` then one status line per notice;
              ok → ``PatchEditorPanel.note_staged(name)`` and
              ``hide_save_prompt`` (the document changed, R-PE-EXPORT.17);
              always ``_refresh_patch_history_view``.
            - Nothing of the formula text is logged.

        Dependencies:
            Uses:
                - _describe_for_stage / describe_definition /
                  ChangeService.stage_definition / _strip_source_map /
                  _report_change_result
                - PatchEditorPanel.note_staged
            Used by:
                - Textual message dispatch for ``StagingSheet``
        """
        if self._refuse_if_busy():
            return
        a2l_data = self.current_a2l_data
        if not a2l_data:
            self.set_status("Patch Editor: no A2L is loaded — nothing staged.")
            return
        definition = self._describe_for_stage(event.name, a2l_data)
        result = self._change_service.stage_definition(
            definition,
            a2l_data,
            event.text,
            self._strip_source_map(self.current_file),
        )
        self._report_change_result(result)
        for notice in result.notices:
            self.set_status(notice)
        if result.ok:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            panel.note_staged(event.name)
            panel.hide_save_prompt()
        self._refresh_patch_history_view()

    def _sanitize_status_token(self, raw: object, limit: int = 256) -> str:
        """Delegate to the single shared sanitizer (R-PUX1-014, R-PUX2-012, R-PUX3-012, F-16)."""
        return _sanitize_raw_token(raw, limit=limit)

    def _sync_patch_json_verdict(
        self,
        panel: PatchEditorPanel,
        result: ChangeActionResult,
        *,
        entry_count: Optional[int] = None,
    ) -> None:
        """Format and paint ``#patch_json_verdict`` from ``result`` (R-PUX2-003, R-PUX2-004, R-PUX2-012)."""
        errors = [
            issue for issue in result.issues if issue.severity.value == "error"
        ]
        warnings = [
            issue for issue in result.issues if issue.severity.value == "warning"
        ]
        error_count = len(errors)
        warning_count = len(warnings)
        entries = self._change_service.document.entries
        count = len(entries) if entry_count is None else int(entry_count)
        if result.ok and error_count == 0:
            noun = "entry" if count == 1 else "entries"
            outside_count = sum(
                1
                for entry in entries
                if entry.status in (MemoryStatus.OUTSIDE, MemoryStatus.PARTIAL)
            )
            if self.current_file is None and count > 0:
                panel.set_json_verdict(
                    None,
                    f"Unchecked (no image) · {count} {noun} · 0 errors",
                    error_count=0,
                    warning_count=warning_count,
                )
            elif outside_count > 0:
                panel.set_json_verdict(
                    True,
                    f"! Valid · {count} {noun} · {outside_count} outside image (skipped on apply)",
                    error_count=0,
                    warning_count=warning_count,
                    caution=True,
                )
            else:
                panel.set_json_verdict(
                    True,
                    f"✓ Valid · {count} {noun} · 0 errors",
                    error_count=0,
                    warning_count=warning_count,
                    caution=False,
                )
            return
        effective_errors = error_count if error_count > 0 else 1
        first = errors[0] if errors else (result.issues[0] if result.issues else None)
        if first is not None:
            detail = self._sanitize_status_token(
                f"[{first.code}] {first.message}" if first.code else first.message
            )
        else:
            detail = self._sanitize_status_token(result.message)
        panel.set_json_verdict(
            False,
            detail,
            error_count=effective_errors,
            warning_count=warning_count,
        )

    def on_patch_editor_panel_validate_refresh_json_requested(
        self, event: PatchEditorPanel.ValidateRefreshJsonRequested
    ) -> None:
        """Validate collisions/containment and force-refresh the JSON tab (R-PUX2-003, R-PUX2-004, R-PUX2-012)."""
        if self._refuse_if_busy():
            return
        service = self._change_service
        loaded = self.current_file
        loaded_ranges = loaded.ranges if loaded is not None else None
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        result = service.validate(
            loaded_ranges, a2l_context=self.current_a2l_data
        )
        doc_view = self._patch_document_view()
        panel.refresh_entries(
            service.rows(loaded_ranges),
            mem_map=self._strip_source_map(loaded),
            document=doc_view,
        )
        panel.force_refresh_document(doc_view)
        panel.refresh_issues(
            [self._sanitize_status_token(line) for line in service.issue_lines()]
        )
        self._refresh_patch_checks_tab(panel)
        self._sync_patch_json_verdict(panel, result)
        self.set_status(self._sanitize_status_token(result.message))

    def on_staging_sheet_unstage_requested(
        self, event: "StagingSheet.UnstageRequested"
    ) -> None:
        """Unstage every staged entry covering a Staging Sheet row span (R-PUX1-007, R-PUX1-011, R-PUX1-014, R-PUX1-015)."""
        if self._refuse_if_busy():
            return
        clean_name = self._sanitize_status_token(event.name)
        try:
            removed = self._change_service.unstage_span(
                event.address, event.byte_length, symbol=event.name
            )
        except KeyError:
            label = clean_name or (
                f"0x{event.address:X}"
                if not isinstance(event.address, bool)
                and isinstance(event.address, int)
                and event.address >= 0
                else "invalid target"
            )
            self.set_status(
                f"Patch Editor: nothing staged for {label} — nothing unstaged."
            )
            return
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        clear_draft = getattr(panel._sheet, "_clear_row_draft", None)
        if callable(clear_draft):
            clear_draft(event.name)
        panel.note_unstaged()
        self._refresh_patch_history_view()
        count = len(removed)
        noun = "entry" if count == 1 else "entries"
        target_label = clean_name or f"0x{removed[0].address:X}"
        self.set_status(
            f"Patch Editor: unstaged {count} {noun} for {target_label}."
        )

    def on_patch_editor_panel_entry_delete_requested(
        self, event: PatchEditorPanel.EntryDeleteRequested
    ) -> None:
        """Remove one highlighted Patch script ledger row positionally with stale-row check (R-PUX1-010, R-PUX1-011, R-PUX1-014, R-PUX1-015)."""
        if self._refuse_if_busy():
            return
        try:
            removed = self._change_service.remove_entry_at(
                event.index,
                expected=(event.address, tuple(event.encoded_bytes)),
            )
        except (IndexError, ValueError) as exc:
            reason = self._sanitize_status_token(str(exc))
            self.set_status(
                f"Patch Editor: could not remove entry ({reason})."
            )
            return
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        panel.note_unstaged()
        self._refresh_patch_history_view()
        remaining = len(self._change_service.document.entries)
        if remaining > 0:
            panel.set_ledger_cursor(min(event.index, remaining - 1))
        addr_token = self._sanitize_status_token(f"0x{removed.address:X}")
        if removed.symbol:
            sym_token = self._sanitize_status_token(removed.symbol)
            self.set_status(
                f"Patch Editor: removed entry for {sym_token} ({addr_token})."
            )
        else:
            self.set_status(f"Patch Editor: removed entry at {addr_token}.")

    def on_patch_editor_panel_status_message_requested(
        self, event: PatchEditorPanel.StatusMessageRequested
    ) -> None:
        """Surface C-7 pure PatchEditorPanel status messages safely (R-PUX1-013, R-PUX1-014)."""
        cleaned = self._sanitize_status_token(event.text)
        if cleaned:
            self.set_status(cleaned)

    def on_patch_editor_panel_funnel_preview_requested(
        self, event: PatchEditorPanel.FunnelPreviewRequested
    ) -> None:
        """Evaluate O(1) Funnel contract guards and push sanitized preview to FunnelPane (R-PUX4-005/.006)."""
        preview = self._change_service.evaluate_funnel_contract(
            event.index,
            event.var_name,
            event.mode,
            a2l_context=self.current_a2l_data,
            request_seq=event.request_seq,
        )
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        panel.apply_funnel_contract_preview(preview)

    def on_patch_editor_panel_funnel_auto_name_requested(
        self, event: PatchEditorPanel.FunnelAutoNameRequested
    ) -> None:
        """Suggest a deterministic collision-free Funnel variable name and sync FunnelPane (R-PUX4-005)."""
        service = self._change_service
        if not (0 <= event.index < len(service.document.entries)):
            return
        suggested = service.suggest_funnel_var_name(event.index)
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        panel.set_funnel_suggested_var_name(suggested)

    def on_patch_editor_panel_funnel_bind_requested(
        self, event: PatchEditorPanel.FunnelBindRequested
    ) -> None:
        """Validate and commit a Funnel variable binding with Undo snapshot and full UI sync (R-PUX4-007)."""
        if self._refuse_if_busy():
            return
        service = self._change_service
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        result = service.bind_funnel_var(
            event.index,
            event.var_name,
            event.mode,
            a2l_context=self.current_a2l_data,
            expected=(event.address, event.entry_type),
        )
        if not result.ok:
            self.set_status(self._sanitize_status_token(result.message))
            if "changed before commit" in result.message or "out of range" in result.message:
                panel.sync_funnel_pane(force_sync_inputs=False)
            else:
                preview = service.evaluate_funnel_contract(
                    event.index,
                    event.var_name,
                    event.mode,
                    a2l_context=self.current_a2l_data,
                    request_seq=panel.funnel_preview_seq,
                )
                panel.apply_funnel_contract_preview(preview)
            return
        panel.note_unstaged()
        self._refresh_patch_history_view()
        panel.sync_funnel_pane(force_sync_inputs=True)
        self.set_status(self._sanitize_status_token(result.message))

    def on_patch_editor_panel_funnel_unbind_requested(
        self, event: PatchEditorPanel.FunnelUnbindRequested
    ) -> None:
        """Clear a resolved Funnel variable binding back to concrete bytes/value (R-PUX4-007)."""
        if self._refuse_if_busy():
            return
        service = self._change_service
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        result = service.unbind_funnel_var(
            event.index,
            expected=(event.address, event.entry_type),
        )
        if not result.ok:
            self.set_status(self._sanitize_status_token(result.message))
            return
        panel.note_unstaged()
        self._refresh_patch_history_view()
        panel.sync_funnel_pane(force_sync_inputs=True)
        self.set_status(self._sanitize_status_token(result.message))

    def on_patch_editor_panel_funnel_send_to_flow_requested(
        self, event: PatchEditorPanel.FunnelSendToFlowRequested
    ) -> None:
        """Validate Funnel bindings, atomically merge defaults into Flow Builder, and switch screen (R-PUX4-009)."""
        if self._refuse_if_busy():
            return
        service = self._change_service
        funnel_issues = service.validate_funnel_bindings(
            a2l_context=self.current_a2l_data
        )
        errors = [
            issue for issue in funnel_issues if issue.severity.value == "error"
        ]
        if errors:
            first = errors[0]
            self.set_status(
                self._sanitize_status_token(
                    f"Send to Flow refused: [{first.code}] {first.message}"
                )
            )
            return
        defaults = service.funnel_defaults()
        if not defaults:
            self.set_status(
                "Send to Flow refused: bind at least one Funnel variable first."
            )
            return
        try:
            flow_panel = self.query_one("#flow_panel", FlowBuilderPanel)
        except NoMatches:
            self.set_status(
                "Send to Flow refused: Flow Builder panel is not available."
            )
            return
        added, updated, err = flow_panel.merge_funnel_vars(
            defaults, open_editor=True
        )
        if err is not None:
            self.set_status(
                self._sanitize_status_token(f"Send to Flow refused: {err}")
            )
            return
        self.action_show_screen("flow")
        names = [name for name, _val in defaults]
        shown = ", ".join(names[:5]) + (
            f" (+{len(names) - 5} more)" if len(names) > 5 else ""
        )
        self.set_status(
            self._sanitize_status_token(
                f"Sent {len(defaults)} Funnel variable(s) to Flow Builder "
                f"({added} added, {updated} updated): {shown}."
            )
        )

    def on_patch_editor_panel_whole_bytes_stage_requested(
        self, event: PatchEditorPanel.WholeBytesStageRequested
    ) -> None:
        """Validate live A2L symbol, merge against live overlay, and stage whole-bytes overwrite (F-2, R-PUX3-009/.010/.012)."""
        if self._refuse_if_busy():
            return
        a2l_data = self.current_a2l_data
        if not a2l_data:
            self.set_status(
                "Patch Editor: no A2L is loaded — whole-bytes overwrite refused."
            )
            return
        raw_sym = event.symbol
        if not isinstance(raw_sym, str) or not raw_sym:
            self.set_status(
                "Patch Editor: missing A2L symbol — whole-bytes overwrite refused."
            )
            return
        clean_sym = self._sanitize_status_token(raw_sym, 64)
        addr = event.address
        span = event.span_length
        offset = event.offset
        if (
            isinstance(addr, bool)
            or not isinstance(addr, int)
            or addr < 0
            or isinstance(span, bool)
            or not isinstance(span, int)
            or not (1 <= span <= DEFAULT_RAW_MAX_BYTES)
            or addr + span > 0x1_0000_0000
            or isinstance(offset, bool)
            or not isinstance(offset, int)
            or not (0 <= offset < span)
            or event.kind not in TYPEOVER_KINDS
        ):
            self.set_status(
                f"Patch Editor: invalid whole-bytes parameters for {clean_sym} — nothing staged."
            )
            return
        raw_wb = event.written_bytes
        if not isinstance(raw_wb, (tuple, list, bytes, bytearray)):
            self.set_status(
                f"Patch Editor: invalid whole-bytes payload for {clean_sym} — nothing staged."
            )
            return
        raw_written = tuple(raw_wb)
        if (
            not raw_written
            or offset + len(raw_written) > span
            or addr + offset + len(raw_written) > 0x1_0000_0000
            or any(
                isinstance(b, bool) or not isinstance(b, int) or not (0 <= b <= 255)
                for b in raw_written
            )
        ):
            self.set_status(
                f"Patch Editor: invalid whole-bytes payload for {clean_sym} — nothing staged."
            )
            return
        written = tuple(int(b) for b in raw_written)

        defn = describe_definition(raw_sym, a2l_data)
        if str(getattr(defn, "section", "") or "").upper() == "MEASUREMENT":
            self.set_status(
                f"Patch Editor: {clean_sym} is a read-only MEASUREMENT — nothing staged."
            )
            return
        if defn.bit_mask is not None:
            self.set_status(
                f"Patch Editor: {clean_sym} is bit-masked — nothing staged."
            )
            return
        if defn.refusal is not None:
            if getattr(defn.refusal, "code", None) == "A2L-DEF-NAME":
                reason = f"{clean_sym}: no tag of that name in the A2L"
            else:
                reason = self._sanitize_status_token(defn.refusal.message, 128)
            self.set_status(
                f"Patch Editor: {clean_sym} cannot be edited ({reason})."
            )
            return
        if (
            defn.address is None
            or defn.byte_length is None
            or defn.byte_length > DEFAULT_RAW_MAX_BYTES
            or defn.address + defn.byte_length > 0x1_0000_0000
        ):
            self.set_status(
                f"Patch Editor: {clean_sym} has an unsupported address or span — nothing staged."
            )
            return
        if defn.address != addr or defn.byte_length != span:
            self.set_status(
                f"Patch Editor: {clean_sym} changed in A2L — reopen Whole-Bytes to reload."
            )
            return

        service = self._change_service
        source_map = self._strip_source_map(self.current_file)
        doc_entries = [
            (entry.address, entry.encoded_bytes)
            for entry in service.document.concrete_entries()
        ]
        overlay = StagedOverlay(source_map, doc_entries)
        live_base = [overlay.get(defn.address + i) for i in range(defn.byte_length)]

        if all(
            live_base[offset + i] is not None and live_base[offset + i] == b
            for i, b in enumerate(written)
        ):
            self.set_status(
                f"Patch Editor: {clean_sym} already holds those bytes at offset +{offset} — nothing staged."
            )
            return

        merged = list(live_base)
        for i, b in enumerate(written):
            merged[offset + i] = b

        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        has_missing_image = any(
            source_map is None or (defn.address + i) not in source_map
            for i in range(defn.byte_length)
        )
        has_partial_existing = any(
            low >= defn.address
            and high <= defn.address + defn.byte_length
            and (low, high) != (defn.address, defn.address + defn.byte_length)
            for low, high in (e.addressed_range for e in service.document.entries)
        )
        if all(b is not None for b in merged) and not (
            has_missing_image and has_partial_existing
        ):
            encoded = Encoded(defn.address, bytes(int(b) for b in merged if b is not None), ())
            result = service.stage_record(defn.name, encoded, len(written))
            self._report_change_result(result)
            for notice in result.notices:
                self.set_status(self._sanitize_status_token(notice))
            if result.ok:
                panel.note_staged(defn.name, advance=False)
                panel.hide_save_prompt()
            self._refresh_patch_history_view()
            if result.ok:
                panel.clear_raw_payload_input()
            return

        # Partial/no-image honesty (F-2, R-PUX3-010): stage ONLY written_bytes as valid address-form entry.
        start = defn.address + offset
        end = start + len(written)
        exact_addr_match = False
        for entry in service.document.entries:
            low, high = entry.addressed_range
            if high <= start or low >= end:
                continue
            if (
                (low, high) == (start, end)
                and entry.symbol is None
                and not exact_addr_match
            ):
                exact_addr_match = True
                continue
            self.set_status(
                self._sanitize_status_token(
                    f"Patch Editor: slice 0x{start:X}..0x{end - 1:X} overlaps staged entry "
                    f"at 0x{entry.address:X} — unstage that entry first."
                )
            )
            return

        addr_text = f"0x{start:X}"
        bytes_text = " ".join(f"{b:02X}" for b in written)
        try:
            if exact_addr_match:
                service.edit_entry(addr_text, "", bytes_text)
            else:
                service.add_entry(addr_text, "", bytes_text)
        except (ValueError, KeyError) as exc:
            self.set_status(
                self._sanitize_status_token(
                    f"Patch Editor: whole-bytes stage refused ({exc})."
                )
            )
            return
        panel.note_staged(defn.name, advance=False)
        panel.hide_save_prompt()
        self.set_status(
            self._sanitize_status_token(
                f"Patch Editor: staged {len(written)} B address slice at {addr_text} "
                f"({clean_sym}+{offset}, no image loaded)."
            )
        )
        self._refresh_patch_history_view()
        panel.clear_raw_payload_input()

    def on_array_bench_sheet_record_stage_requested(self, event) -> None:
        """
        Summary:
            Stage one encoded bench record (Inc 9): run the guarded record
            stage, then always release the sheet's record hold.

        Args:
            event (ArrayBenchSheet.RecordStageRequested): The row's name,
                definition, count, encoded outcome, generation and edit.

        Returns:
            None

        Dependencies:
            Uses:
                - _stage_bench_record / ArrayBenchSheet.record_done
            Used by:
                - Textual message dispatch for ``ArrayBenchSheet``
        """
        sheet = self.query_one("#patch_sheet")
        wrote = False
        try:
            wrote = self._stage_bench_record(event, sheet)
        finally:
            if not wrote:
                sheet.record_done(event.name)
        if not wrote:
            return
        self._run_refresh_steps(
            self._patch_refresh_steps(), lambda: sheet.record_done(event.name)
        )

    def _stage_bench_record(self, event, sheet) -> bool:
        """Stage one encoded bench record, guarded; a refusal writes nothing.

        Returns True when the service ran (the refresh steps follow), else False.
        """
        if self._refuse_if_busy():
            return False
        a2l_data = self.current_a2l_data
        if not a2l_data:
            self.set_status("Patch Editor: no A2L is loaded — nothing staged.")
            return False
        if event.generation != sheet.generation:
            self.set_status(
                f"Patch Editor: the change document or the image changed while "
                f"{name_echo(event.name)} was encoding — stage it again."
            )
            return False
        if self._describe_for_stage(event.name, a2l_data) != event.definition:
            self.set_status(
                f"Patch Editor: {name_echo(event.name)} changed in the A2L — "
                "select it again to reload its values."
            )
            return False
        if isinstance(event.outcome, Refusal):
            self.set_status(f"Patch Editor: {event.outcome.message}")
            return False
        if event.outcome.address != event.definition.address or len(event.outcome.data) != event.definition.byte_length:
            self.set_status(
                f"Patch Editor: {name_echo(event.name)} encoded outside its "
                "span — nothing staged."
            )
            return False
        result = self._change_service.stage_record(event.name, event.outcome, event.count)
        self._report_change_result(result)
        for notice in result.notices:
            self.set_status(notice)
        if result.ok:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            panel.note_staged(event.name, advance=False)
            sheet.pending.pop(event.name, None)
            sheet.record_staged(event.name, event.edit)
        return True

    def on_patch_editor_panel_save_back_decision(
        self, event: PatchEditorPanel.SaveBackDecision
    ) -> None:
        """
        Summary:
            Handle the operator's answer to the post-apply save-back prompt
            (LLR-002.7 UI half): persist the patched image under the typed
            filename, or persist nothing on decline (``saved_path`` stays
            ``None``).

        Args:
            event (PatchEditorPanel.SaveBackDecision): The prompt outcome —
                the (possibly edited) filename, or ``None`` when declined.

        Returns:
            None

        Data Flow:
            - Hide the prompt either way.
            - Decline → one status line, no write.
            - Confirm → resolve the operator's selected record width and the
              matching S0 policy (US-015 / LLR-015.3): at 32 bytes/line
              PRESERVE the loaded image's ``source_s0_header`` when present,
              else SYNTHESIZE a minimal ASCII S0 from the name of the file
              written: ``_synth_s0_header_from_filename`` rides
              ``s0_header_from_name`` and the engine applies it to the
              landing name, never to the typed text (R-S19-S0HEADER-001.2,
              BL-I10-E3-8, D8-28). Note: an EMPTY source S0
              (zero-length ``bytes``) is falsy and so is treated as absent →
              synthesized, same as ``None`` (the ``source_s0_header or synth``
              semantics). At 16 bytes/line write the
              legacy empty S0 (``s0_header=None``). Then
              ``ChangeService.save_patched`` into the active project directory
              (work-area root when no project is active); the typed name
              passes the engine's F-S-01 sanitizer; the result and its
              findings surface on the status path. ``loaded.path`` rides the
              ``source_image_path`` kwarg — the LLR-038.2 B-2 provenance
              stamp the before/after composer checks for staleness. On a
              successful save, after the verify outcome surfaces and only
              when a project is open (R-BEFORE-AFTER-REPORT-001.36), an
              information notify offers the before/after report action
              (key ``b`` — LLR-038.3).
            - A save into the open project makes the written file the
              project's active variant (``_activate_project_file``) and
              rewrites ``project.json`` through
              ``_rewrite_project_manifest`` with every key the save-back
              does not own carried (LLR-168.2 / LLR-168.3) and the saved
              file's ``derived_from`` record (LLR-168.4: the loaded image
              is the base); a damaged ``project.json`` is left as it is;
              ``current_file.path`` stays on the loaded image.

        Dependencies:
            Uses:
                - ``ChangeService.save_patched``
                - ``_active_project_dir``
                - ``_synth_s0_header_from_filename``
                - ``_activate_project_file`` / ``_rewrite_project_manifest``
            Used by:
                - Textual message dispatch for ``PatchEditorPanel``
        """
        if self._refuse_if_busy():
            return
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        panel.hide_save_prompt()
        if event.filename is None:
            self.set_status("Patch Editor: save-back declined")
            return
        loaded = self.current_file
        if loaded is None:
            self.set_status("Patch Editor: no image loaded - nothing saved")
            return
        dest_dir = self._active_project_dir() or self.workarea
        kind = (
            event.output_format
            if loaded.file_type in ("s19", "hex")
            else loaded.file_type
        )
        bytes_per_line = event.bytes_per_line
        s0_header = None
        s0_from_name = None
        if bytes_per_line == 32 and kind == "s19":
            s0_header = loaded.source_s0_header or None
            if s0_header is None:
                s0_from_name = _synth_s0_header_from_filename
        result = self._change_service.save_patched(
            loaded.mem_map,
            loaded.ranges,
            dest_dir,
            event.filename,
            source_kind=kind,
            bytes_per_line=bytes_per_line,
            s0_header=s0_header,
            s0_header_from_name=s0_from_name,
            source_image_path=loaded.path,
            # batch-99 HLR-157: the save re-derives the image from the whole
            # document; the linkage inputs keep a re-derived summary's
            # classification identical to the apply routing's.
            mac_records=loaded.mac_records,
            a2l_tags=self._compute_a2l_enriched_tags() or None,
            # SEC-4 (LED .56): the emit stages under THIS work area.
            workarea_root=self.workarea,
        )
        # Inc 5 D-4: a save-back wrote (or reverted) the loaded image's bytes
        # in place — ``save_patched`` adopts the re-derived bytes before it
        # possibly refuses a blocked save — so tell the CRC Designer whatever
        # ``result.ok`` (R-CRC-PREVIEW-002.5/7).
        self._note_image_bytes_written()
        self._report_change_result(result)
        if result.ok:
            # LLR-167.5: a successful save-back records the saved image.
            self._change_service.mark_saved(loaded.mem_map)
            # LLR-168.2: a save-back into the open project becomes its
            # active variant, in the session and in project.json; the
            # loaded image keeps its own path.
            project_dir = self._active_project_dir()
            summary = self._change_service.last_summary
            saved = summary.saved_path if summary is not None else None
            if project_dir is not None and saved is not None:
                if self._activate_project_file(project_dir, saved) is not None:
                    # LLR-168.4: the saved variant records its base.
                    self._rewrite_project_manifest(
                        project_dir,
                        saved,
                        self._derived_record(loaded.path, loaded.mem_map),
                    )
            self._surface_verify_result()
            # US-061 / LLR-061.1: reveal the PERSISTENT before/after-report
            # control (a durable widget, not a Toast) so the report stays
            # discoverable after the notify below would have timed out. It is
            # re-hidden on the next document load (clear-on-context).
            panel.show_before_after_prompt()
            # LLR-038.3 offer — AFTER _surface_verify_result so a
            # verify-mismatch error notice is never masked; a mismatch does
            # NOT suppress the offer (A-m2: the report is an honest
            # disk-to-disk comparison of what was actually written).
            # Inc 6 (R-BEFORE-AFTER-REPORT-001.1/.36): the offer needs a
            # project reports/ destination, so it is shown only when a
            # project is open — the same ``project_dir`` the manifest
            # rewrite above used. The persistent control stays unconditional
            # (R-TUI-049.1, D-2): pressing it without a project gives the
            # .11 refusal, which names the manual path.
            if project_dir is not None:
                self.notify(
                    "Before/after report ready - press b to write it to the "
                    "project reports directory.",
                    title="Before/after report",
                    severity="information",
                )

    def _refresh_patch_checks_tab(self, panel: PatchEditorPanel) -> None:
        """Render the Patch Editor Checks tab from the live run state (Inc 6).

        Summary:
            The one Checks-tab writer outside the run arm: paint the rows of
            a CURRENT check run (else none), the live status line and the
            live aggregates. A run that is no longer current — after a
            document load, an image install, a project reset or an
            in-place write — renders as ``no run yet`` with zero counts and
            no rows (R-CHK-PE.8 … R-CHK-PE.12). Pure render: reads the service,
            writes only the Checks tab.

        Args:
            panel (PatchEditorPanel): The mounted Patch Editor panel.

        Returns:
            None

        Data Flow:
            - ``check_run_is_current()`` gates the rows (I-1); the status
              line (I-2) and aggregates (I-3) ride the live accessors so a
              non-current run degrades to ``""`` / all-zero.

        Dependencies:
            Uses:
                - ``ChangeService.check_run_is_current`` / ``check_rows`` /
                  ``check_status_line`` / ``check_aggregates``
                - ``PatchEditorPanel.refresh_check_results``
            Used by:
                - the Patch Editor action arms, the load tail, the history
                  view, the project reset and the image install
        """
        service = self._change_service
        current = service.check_run_is_current()
        panel.refresh_check_results(
            service.check_rows() if current else [],
            service.check_status_line(),
            service.check_aggregates(),
        )

    def _hide_replaced_document_controls(self, panel: PatchEditorPanel) -> None:
        """Hide the before/after control and the save-back prompt (Inc 6).

        Summary:
            The single clear-on-replace helper: whenever the document is
            replaced (a load, a paste, undo/redo that moved a step, a
            project reset) or a new image is installed, the old apply's
            persistent before/after control and its save-back prompt must
            not survive under the new document or onto the new image
            (R-TUI-049.3.1/.3.2). Writes nothing to disk and moves no focus.

        Args:
            panel (PatchEditorPanel): The mounted Patch Editor panel.

        Returns:
            None

        Data Flow:
            - ``hide_before_after_prompt()`` then ``hide_save_prompt()``.

        Dependencies:
            Uses:
                - ``PatchEditorPanel.hide_before_after_prompt`` /
                  ``hide_save_prompt``
            Used by:
                - the parse-paste arm, undo/redo, ``_patch_editor_load``,
                  ``_reset_project_session``, ``_apply_prepared_load``
        """
        panel.hide_before_after_prompt()
        panel.hide_save_prompt()

    def _refresh_patch_history_view(self) -> None:
        """
        Summary:
            Re-render the Patch Editor after a change-set history restore
            (US-068a) — the shared tail of :meth:`on_patch_editor_panel_undo_
            requested` / :meth:`on_patch_editor_panel_redo_requested`. Mirrors
            the entries/issues/enable-sync tail of the action handler so the
            entries table, declaration-fault area, and the enable states
            reflect the restored document.

        Data Flow:
            - Read the loaded image's ranges (``None`` when no image), then
              ``refresh_entries`` / ``refresh_issues``, clear the stale Checks
              panel from the restored (now check-less) document
              (``refresh_check_results`` — ``undo``/``redo`` reset
              ``last_check_result`` so ``check_rows`` returns the cleared state,
              batch-40 S1), and re-sync the Edit-JSON (R-TUI-053.5) + Undo/Redo
              (R-TUI-057.8) enable state from the restored document.
            - batch-48 LLR-081.3: the same ``set_undo_redo_enabled`` call
              re-renders the history strip from ``history_depths()``. This is
              THE site that moves the history, so the depths it pushes are the
              strip's whole point.

        Dependencies:
            Uses:
                - ``ChangeService.rows`` / ``issue_lines`` / ``check_rows``
                  / ``check_aggregates`` / ``history_depths``
                - ``PatchEditorPanel.refresh_entries`` / ``refresh_issues``
                  / ``refresh_check_results`` / ``set_edit_json_enabled``
                  / ``set_undo_redo_enabled``
            Used by:
                - ``on_patch_editor_panel_undo_requested`` / ``..._redo_requested``
        """
        for step in self._patch_refresh_steps():
            step()

    def _patch_refresh_steps(self) -> List[Callable[[], None]]:
        """The Patch Editor refresh as four steps (R-PE-BENCH.98, .106).

        Each step reads the service and the loaded file when it runs.
        :meth:`_refresh_patch_history_view` runs them at once; the record
        stage chains them with :meth:`_run_refresh_steps`.
        """
        held: dict = {}

        def serialize() -> None:
            held["view"] = self._patch_document_view()

        def ledger() -> None:
            service = self._change_service
            loaded = self.current_file
            loaded_ranges = loaded.ranges if loaded is not None else None
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            # batch-48 (LLR-080.2) — site 2 of 5 (the history/refresh path).
            panel.refresh_entries(
                service.rows(loaded_ranges),
                # batch-99 HLR-157 (LLR-157.4): the strip reads the journal
                # overlay — source bytes at every address an apply wrote.
                mem_map=self._strip_source_map(loaded),
                document=held["view"],
                sheet=False,
            )

        def sheet() -> None:
            self.query_one("#patch_editor_panel", PatchEditorPanel).refresh_sheet_document()

        def tail() -> None:
            self._patch_refresh_tail()

        return [serialize, ledger, sheet, tail]

    def _run_refresh_steps(
        self, steps: List[Callable[[], None]], on_done: Callable[[], None]
    ) -> None:
        """Run ``steps`` with a ``STEP_GAP_S`` gap between them (R-PE-BENCH.98, .99).

        The first runs now. A later step runs from ``set_timer`` so ticks, keys
        and paints get a turn in the gap (``call_after_refresh`` and
        ``set_timer(0, ...)`` do not, pilot P1). A changed document token skips
        the rest (.106), and so does a panel that is gone (app closing). ``on_done`` runs exactly once, after the last step, a
        skip or a raise (a raise is re-raised after it).
        """
        token = self._patch_document_token()

        def run(index: int) -> None:
            try:
                if index and (
                    self._patch_document_token() != token
                    or not self.query("#patch_editor_panel")
                ):
                    index = len(steps)
                else:
                    steps[index]()
                    index += 1
            except BaseException:
                on_done()
                raise
            if index < len(steps):
                self.set_timer(STEP_GAP_S, lambda: run(index))
            else:
                on_done()

        run(0)

    def _patch_document_token(self) -> tuple:
        """Document and image identity, including writes that mutate ``current_file`` in place."""
        service = self._change_service
        return (
            id(service.document),
            tuple(sorted(service.history_depths().items())),
            id(self.current_file),
            self._image_write_generation,
        )

    def _patch_refresh_tail(self) -> None:
        """Step 4 of the refresh: bindings, issues, checks and enable states."""
        service = self._change_service
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        # batch-97 Inc-8 (PC-23): the key bar dims Undo / Redo by the
        # document's source, which this refresh may have changed.
        self.refresh_bindings()
        panel.refresh_issues(
            [self._sanitize_status_token(line) for line in service.issue_lines()]
        )
        # batch-40 S1: a history move (undo/redo) restores a change-set whose
        # entries no longer match the pre-move check run, so the stale Checks
        # panel must not persist. ``undo``/``redo`` reset ``last_check_result``
        # → ``check_rows`` returns the cleared state; render it here.
        # batch-48 LLR-078.3: the pass/fail strip rides that SAME reset —
        # ``check_aggregates()`` reads all-zero once ``last_check_result`` is
        # None, so the strip clears in step with the rows. Omitting it here
        # (while the post-run site supplies it) would leave a stale count.
        # Inc 6: the one Checks-tab writer renders rows of a current run
        # (else none), the live status line and the live aggregates.
        self._refresh_patch_checks_tab(panel)
        # batch-49 LLR-084.7 (site 2 of 2): the CHECKS screen rides the SAME
        # undo/redo reset of ``last_check_result`` (``change_service.py:571/603``)
        # so its grouped list + aggregate strip clear in step with the Patch
        # panel — no stale rows (the batch-38 Inc-4 F1 stale-panel shape).
        self.update_checks_view()
        panel._reset_json_verdict_unvalidated(len(service.document.entries))
        panel.set_edit_json_enabled(True)
        # batch-48 LLR-081.3 (writer census, site 2 of 3): THE site that moves
        # the history. `undo`/`redo` shift a snapshot between the two stacks, so
        # the depths this pushes are the whole point of the strip — an omission
        # here would freeze it at its pre-move numbers while the buttons updated
        # around it (the batch-38 Inc-4 F1 stale-panel shape).
        panel.set_undo_redo_enabled(service.history_depths())
        panel.set_entry_edit_json_enabled(True)

    def on_patch_editor_panel_undo_requested(
        self, event: PatchEditorPanel.UndoRequested
    ) -> None:
        """
        Summary:
            Restore the immediately-prior change-set (US-068a / LLR-068a.2/.3):
            route the payload-free Undo button trigger through the shared
            :meth:`action_patch_undo` path (the same one the ``ctrl+z`` key
            binding drives). An empty undo history is a no-op inside the
            service, so this handler is crash-free even with no history. D10-23
            (R-TUI-057.8): the Undo control is enabled for every document —
            the old LLR-068a.4 file-backed disable-guard is dropped.

        Args:
            event (PatchEditorPanel.UndoRequested): The payload-free trigger.

        Returns:
            None

        Dependencies:
            Uses:
                - ``action_patch_undo`` (the shared guarded undo path)
            Used by:
                - Textual message dispatch for ``PatchEditorPanel``
        """
        if self._refuse_if_busy():
            return
        self.action_patch_undo()

    def on_patch_editor_panel_redo_requested(
        self, event: PatchEditorPanel.RedoRequested
    ) -> None:
        """
        Summary:
            Re-apply the most-recently-undone change-set (US-068a /
            LLR-068a.2/.3): route the payload-free Redo button trigger through
            the shared :meth:`action_patch_redo` path (the same one the
            ``ctrl+y`` key binding drives). An empty redo stack is a
            service-level no-op.

        Args:
            event (PatchEditorPanel.RedoRequested): The payload-free trigger.

        Returns:
            None

        Dependencies:
            Uses:
                - ``action_patch_redo`` (the shared guarded redo path)
            Used by:
                - Textual message dispatch for ``PatchEditorPanel``
        """
        if self._refuse_if_busy():
            return
        self.action_patch_redo()

    def _patch_history_action_allowed(self) -> bool:
        """
        Summary:
            The guard shared by the ``ctrl+z`` / ``ctrl+y`` history key
            bindings (batch-40 S2): change-set undo/redo is reachable while
            the Patch Editor screen is active. D10-23 (R-TUI-057.8) dropped
            the old LLR-068a.4 source-path arm — the keys are enabled for
            every document — so only the screen-active check remains. A key
            press on any other screen is a safe no-op (R-TUI-057.7).

        Returns:
            bool: ``True`` when a history action may run (patch screen
            active); ``False`` otherwise.

        Data Flow:
            - Read the ``#screen_patch`` container's ``hidden`` class (active
              iff not hidden).

        Dependencies:
            Uses:
                - ``query_one`` (``#screen_patch``)
            Used by:
                - ``action_patch_undo`` / ``action_patch_redo``
        """
        if self.query_one("#screen_patch").has_class("hidden"):
            return False
        return True

    def action_patch_undo(self) -> None:
        """
        Summary:
            Restore the immediately-prior change-set (US-068a / LLR-068a.2/.3),
            the shared body behind both the ``ctrl+z`` key binding and the
            ``#patch_undo_button`` trigger. Guarded by
            :meth:`_patch_history_action_allowed`, so it is a no-op unless the
            Patch Editor is active (R-TUI-057.7); an empty undo history is
            itself a service-level no-op.

        Returns:
            None

        Dependencies:
            Uses:
                - ``_patch_history_action_allowed``
                - ``ChangeService.undo`` / ``_refresh_patch_history_view``
            Used by:
                - The ``ctrl+z`` key binding
                - ``on_patch_editor_panel_undo_requested`` (the button path)
        """
        if self._refuse_if_busy():
            return
        if not self._patch_history_action_allowed():
            return
        service = self._change_service
        before = service.document
        service.undo()
        # Inc 6 (R-TUI-049.3.1/.3.2): a history move that changed the
        # document replaces it — hide the old apply's prompt and control.
        if service.document is not before:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            self._hide_replaced_document_controls(panel)
        self._refresh_patch_history_view()

    def action_patch_redo(self) -> None:
        """
        Summary:
            Re-apply the most-recently-undone change-set (US-068a /
            LLR-068a.2/.3), the shared body behind both the ``ctrl+y`` key
            binding and the ``#patch_redo_button`` trigger. Guarded by
            :meth:`_patch_history_action_allowed` (patch screen active,
            R-TUI-057.7); an empty redo stack is a service-level no-op.

        Returns:
            None

        Dependencies:
            Uses:
                - ``_patch_history_action_allowed``
                - ``ChangeService.redo`` / ``_refresh_patch_history_view``
            Used by:
                - The ``ctrl+y`` key binding
                - ``on_patch_editor_panel_redo_requested`` (the button path)
        """
        if self._refuse_if_busy():
            return
        if not self._patch_history_action_allowed():
            return
        service = self._change_service
        before = service.document
        service.redo()
        # Inc 6 (R-TUI-049.3.1/.3.2): as the undo arm — a redo that moved a
        # step replaces the document.
        if service.document is not before:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            self._hide_replaced_document_controls(panel)
        self._refresh_patch_history_view()

    def on_patch_editor_panel_edit_json_requested(
        self, event: PatchEditorPanel.EditJsonRequested
    ) -> None:
        """
        Summary:
            Open the full-size JSON popup (:class:`ChangeSetJsonScreen`) seeded
            from the live serialized active change document (R-PUX2-008,
            R-PUX2-011) for both draft and file-backed documents (never from
            ``#patch_paste_text`` or ``DUMMY_CHANGESET_TEXT``). Refuses when
            busy, when a ``ChangeSetJsonScreen`` is already on
            ``screen_stack``, or when the serialized UTF-8 payload exceeds the
            1 MiB cap.

        Args:
            event (PatchEditorPanel.EditJsonRequested): Trigger posted by
                ``#patch_edit_json_button``.

        Returns:
            None
        """
        if self._refuse_if_busy():
            return
        if any(
            isinstance(screen, ChangeSetJsonScreen)
            for screen in self.screen_stack
        ):
            return
        raw = serialize_change_document(self._change_service.document)
        if len(raw) > _MAX_JSON_EDIT_BYTES:
            self.set_status(
                "Patch Editor: active JSON exceeds 1 MiB limit — Edit JSON refused."
            )
            return
        try:
            seed = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            reason = self._sanitize_status_token(str(exc))
            self.set_status(
                f"Patch Editor: could not decode active JSON ({reason}) — Edit JSON refused."
            )
            return
        self.push_screen(
            ChangeSetJsonScreen(seed),
            self._apply_changeset_json_edit,
        )

    def _apply_changeset_json_edit(self, edited: Optional[str]) -> None:
        """
        Summary:
            Apply the JSON popup's Confirm result directly to the active change
            document (R-PUX2-009, R-PUX2-010, R-PUX2-011, R-PUX2-012): refuse
            fail-closed when busy or when the UTF-8 payload exceeds 1 MiB;
            pre-validate via ``parse_change_document`` and on errors surface
            sanitized issues in status, ``#patch_doc_issues``, and
            ``#patch_json_verdict`` without touching the document,
            ``source_path``, Undo history, or ``#patch_paste_text``; on clean
            parse load via ``ChangeService.load_text(..., preserve_source_path=had_source)``
            (preserving ``source_path`` only for matching ``kind`` and never
            writing to disk), clear stale export prompts and paste tracking,
            mark dirty, refresh via ``_refresh_patch_history_view()``, and
            report sanitized status. Cancel (``None``) is a no-op.

        Args:
            edited (Optional[str]): The edited JSON on Confirm, or ``None`` on
                Cancel / Escape.

        Returns:
            None
        """
        if self._refuse_if_busy():
            return
        if edited is None:
            return
        try:
            encoded_bytes = edited.encode("utf-8")
        except UnicodeEncodeError as exc:
            reason = self._sanitize_status_token(str(exc))
            self.set_status(
                f"Patch Editor: edited JSON is not valid UTF-8 ({reason}) — document unchanged."
            )
            return
        if len(encoded_bytes) > _MAX_JSON_EDIT_BYTES:
            self.set_status(
                "Patch Editor: edited JSON exceeds 1 MiB limit — document unchanged."
            )
            return
        parsed = parse_change_document(
            edited, a2l_context=self.current_a2l_data, preserve_funnel=True
        )
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        if parsed.has_errors:
            error_count = sum(
                1 for i in parsed.issues if i.severity.value == "error"
            )
            err_res = ChangeActionResult(
                message=(
                    f"Edit JSON refused: {parsed.kind} text carries "
                    f"{error_count} error(s) — the document is unchanged."
                ),
                issues=list(parsed.issues),
                ok=False,
            )
            self._report_change_result(err_res)
            panel.refresh_issues(
                [
                    self._sanitize_status_token(
                        f"[{issue.code}] {issue.severity.value}: {issue.message}"
                    )
                    for issue in parsed.issues
                ]
            )
            self._sync_patch_json_verdict(panel, err_res)
            return
        service = self._change_service
        had_source = service.document.source_path is not None
        self._hide_replaced_document_controls(panel)
        self._parsed_paste_text = None
        result = service.load_text(
            edited,
            a2l_context=self.current_a2l_data,
            preserve_source_path=had_source,
        )
        panel.mark_pasted()
        panel._applied_in_ram = False
        panel._written_to_disk = False
        panel.refresh_lifecycle_stepper()
        self._refresh_patch_history_view()
        for issue in result.issues:
            self.set_status(
                self._sanitize_status_token(
                    f"[{issue.code}] {issue.severity.value}: {issue.message}"
                )
            )
        status_msg = self._sanitize_status_token(result.message)
        if service.document.source_path is not None:
            status_msg = self._sanitize_status_token(
                f"{status_msg} (in memory only — Save to write)"
            )
        self.set_status(status_msg)

    def on_patch_editor_panel_entry_edit_json_requested(
        self, event: PatchEditorPanel.EntryEditJsonRequested
    ) -> None:
        """
        Summary:
            Open the per-entry JSON popup (:class:`EntryJsonScreen`) for the
            selected entry (US-068b / LLR-068b.1/.2), seeded with ONLY that
            entry's JSON via ``ChangeService.entry_seed_json`` — a single
            entry, distinct from the whole-set :class:`ChangeSetJsonScreen`.
            D10-23 (R-TUI-058.6): the old LLR-068b.4 A-01 disable-guard is
            dropped — the popup opens for a file-backed document too.
            Bounds-checks the index (a stale message after a shrink is a
            no-op). The popup's Confirm result is applied by
            :meth:`_apply_entry_json_edit` for the same index.

        Args:
            event (PatchEditorPanel.EntryEditJsonRequested): Carries the
                selected entries-table row index.

        Returns:
            None

        Data Flow:
            - index out of range → no-op.
            - else → ``push_screen(EntryJsonScreen(seed), callback)`` where the
              callback binds the index for :meth:`_apply_entry_json_edit`.

        Dependencies:
            Uses:
                - ``ChangeService.entry_seed_json`` / ``EntryJsonScreen``
                - ``_apply_entry_json_edit``
            Used by:
                - Textual message dispatch for ``PatchEditorPanel``
        """
        if self._refuse_if_busy():
            return
        service = self._change_service
        if event.index < 0 or event.index >= len(service.document.entries):
            return
        seed = service.entry_seed_json(event.index)
        self.push_screen(
            EntryJsonScreen(seed),
            lambda edited, index=event.index: self._apply_entry_json_edit(
                index, edited
            ),
        )

    def _apply_entry_json_edit(
        self, index: int, edited: Optional[str]
    ) -> None:
        """
        Summary:
            Apply the per-entry JSON popup's Confirm result (US-068b /
            LLR-068b.3): route the edited single-entry text through
            ``ChangeService.edit_entry_json`` — which validates it via the
            EXISTING ``parse_change_document`` seam and replaces ONLY the
            selected entry (malformed input is collected, not applied) — then
            surface the result and re-render the entries table / issue lines /
            enable guards through the shared :meth:`_refresh_patch_history_view`
            tail. Batch-101 Inc 4 (R-CHG-SYM.9/.10, R-TUI-058.9): the edit is
            validated against the session's loaded A2L, and when the read
            records the R-CHG-SYM.2 finding with no A2L loaded one
            plain-language status line follows the finding line (painted last).
            Cancel (``None``) is a no-op: the document is left unchanged.

        Args:
            index (int): The entry index the popup was opened for.
            edited (Optional[str]): The edited JSON on Confirm, or ``None`` on
                Cancel / Escape.

        Returns:
            None

        Data Flow:
            - ``None`` → return (Cancel; document unchanged).
            - else → ``edit_entry_json(index, edited,
              a2l_context=self.current_a2l_data)`` →
              ``_report_change_result`` → (R-TUI-058.9 plain-language line
              when the read records the R-CHG-SYM.2 finding with no A2L
              loaded) → ``_refresh_patch_history_view``.

        Dependencies:
            Uses:
                - ``ChangeService.edit_entry_json`` / ``_report_change_result``
                - ``_refresh_patch_history_view``
            Used by:
                - ``on_patch_editor_panel_entry_edit_json_requested`` (callback)
        """
        if self._refuse_if_busy():
            return
        if edited is None:
            return
        result = self._change_service.edit_entry_json(
            index, edited, a2l_context=self.current_a2l_data
        )
        self._report_change_result(result)
        if result.ok:
            self.query_one(
                "#patch_editor_panel", PatchEditorPanel
            ).hide_save_prompt()
        if (
            not result.ok
            and self.current_a2l_data is None
            and any(
                issue.code == "CHG-SYMBOL-UNRESOLVED"
                and SYMBOL_NO_A2L_CONTEXT_TEXT in issue.message
                for issue in result.issues
            )
        ):
            self.set_status(
                "Patch Editor: the entry names an A2L symbol and no A2L is "
                "loaded - load the A2L, then edit the entry again."
            )
        self._refresh_patch_history_view()

    def _strip_source_map(
        self, loaded: Optional[LoadedFile]
    ) -> Optional[Mapping[int, int]]:
        """
        Summary:
            The memory map the Patch Editor's before/after strip reads
            (batch-99 HLR-157, LLR-157.4): the live image overlaid, at every
            address an apply journaled, with its SOURCE byte — so the strip's
            ``was`` line shows the byte the image held before any apply even
            on a repeated apply, when the live map already holds the entry's
            own bytes. With an empty journal (no apply yet) the live map is
            returned unchanged.

        Args:
            loaded (Optional[LoadedFile]): The loaded file whose map feeds
                the strip; ``None`` (no image) → ``None``, which the panel's
                refresh reads as "clear the map" (its sentinel keeps that
                distinct from "not supplied").

        Returns:
            Optional[Mapping[int, int]]: ``None`` when no image is loaded;
                else ``ChangeService.source_image_view(loaded.mem_map)`` —
                the live dict itself or a read-only journal overlay.

        Dependencies:
            Uses:
                - ``ChangeService.source_image_view``
            Used by:
                - the Patch Editor ``refresh_entries`` call sites (the
                  strip's map pushes)
        """
        if loaded is None:
            return None
        return self._change_service.source_image_view(loaded.mem_map)

    def _surface_verify_result(self) -> None:
        """
        Summary:
            Surface the verify-on-save outcome riding on
            ``ChangeService.last_summary.verify_result`` (HLR-004, hybrid
            D-B option 3): a quiet "saved + verified" status line on a clean
            verify (LLR-004.1), a prominent error notice naming the file and
            the per-kind run/byte mismatch summary on a ``mismatch``
            (LLR-004.2). The written file is left in place either way
            (collect-don't-abort) — surfacing only reads the already-computed
            ``VerifyResult``, it does not re-diff or re-verify.

            batch-99 PDR-UX-C6 (HLR-157): the verify status line — on BOTH
            arms, ``verified`` and ``mismatch`` — carries the save-back
            suffix naming the entries the saved image holds and each entry
            not applied before the save — outcome first, names in the SAME
            line — so the verify surfacing never overwrites the HLR-157
            naming text (the PDR-UX-C6 defect was exactly this line
            replacing the save result's naming).

        Args:
            None

        Returns:
            None

        Data Flow:
            - Read ``last_summary.verify_result`` (the §6.2 C-10 carrier
              stamped by ``ChangeService.emit_and_verify`` for the save-back and
              Save project); absent → no-op.
            - ``verified`` → one status line composed as ``Saved + verified:
              {name}`` + :func:`save_back_status_suffix` over
              ``ChangeService.last_save_applied`` /
              ``last_save_not_applied``, no notice.
            - ``mismatch`` → one status line composed as ``Verify MISMATCH:
              {name}`` + the SAME :func:`save_back_status_suffix` (UX-C6
              allows no exception — review round 1, finding F5) + a
              ``severity="error"`` notice built from ``stats.run_counts`` /
              ``byte_counts`` over ``DIFF_KIND_DOMAIN`` (counts/addresses
              only, never raw bytes — the F-S-05 no-byte-leak precedent).

        Dependencies:
            Uses:
                - set_status / notify
                - _verify_mismatch_summary
                - save_back_status_suffix (over the service's
                  ``last_save_applied`` / ``last_save_not_applied``)
            Used by:
                - on_patch_editor_panel_save_back_decision
                - _handle_save_dialog (Save project's emit, after commit)
        """
        summary = self._change_service.last_summary
        if summary is None or summary.verify_result is None:
            return
        verify = summary.verify_result
        name = (
            verify.written_path.name
            if verify.written_path is not None
            else "image"
        )
        if verify.status == STATUS_VERIFIED:
            # PDR-UX-C6: the suffix names what the saved image holds and any
            # entry not applied before the save, in the SAME status line as
            # the verify word — this line is the final painted status, so the
            # naming can no longer be overwritten by the verify surfacing.
            suffix = save_back_status_suffix(
                self._change_service.last_save_applied,
                self._change_service.last_save_not_applied,
            )
            self.set_status(f"Saved + verified: {name}{suffix}")
            return
        detail = self._verify_mismatch_summary(verify)
        # PDR-UX-C6 allows no exception (review round 1, finding F5): the
        # mismatch arm carries the SAME not-applied naming suffix, so the
        # names survive on both verify arms, outcome first.
        suffix = save_back_status_suffix(
            self._change_service.last_save_applied,
            self._change_service.last_save_not_applied,
        )
        self.set_status(f"Verify MISMATCH: {name}{suffix}")
        self.notify(
            f"{name}: {detail}",
            title="Verify mismatch - file may not match",
            severity="error",
            timeout=10.0,
            markup=False,
        )

    @staticmethod
    def _verify_mismatch_summary(verify: VerifyResult) -> str:
        """
        Summary:
            Render a one-line mismatch summary from an already-computed
            ``VerifyResult`` (LLR-004.2) — per-kind run and byte counts over
            the canonical ``DIFF_KIND_DOMAIN`` order. Pure rendering: it reads
            ``verify.stats`` only and never re-diffs (the diff was computed in
            the verify engine), and it emits counts/addresses only, never raw
            image bytes (F-S-05 no-byte-leak precedent).

        Args:
            verify (VerifyResult): The mismatch outcome to summarize.

        Returns:
            str: e.g. ``"changed 1 run / 1 byte, only_a 0 run / 0 byte, ..."``.

        Dependencies:
            Uses:
                - DIFF_KIND_DOMAIN
            Used by:
                - _surface_verify_result
        """
        stats = verify.stats
        parts = [
            f"{kind} {stats.run_counts.get(kind, 0)} run / "
            f"{stats.byte_counts.get(kind, 0)} byte"
            for kind in DIFF_KIND_DOMAIN
        ]
        return ", ".join(parts)

    def _report_change_result(self, result: ChangeActionResult) -> None:
        """
        Summary:
            Surface a change-service action result and its issues on the
            status path (the LLR-003.2 issue-surfacing arm — the evolved
            ``_report_cdfx_result`` pattern).

        Args:
            result (ChangeActionResult): The outcome of a ``ChangeService``
                load / validate / save / save-back / run-checks call.

        Returns:
            None

        Data Flow:
            - Emit the result's summary message, then one status line per
              ``ValidationIssue`` so the engineer sees every finding.

        Dependencies:
            Uses:
                - ``set_status``
            Used by:
                - ``on_patch_editor_panel_action_requested``
                - ``on_patch_editor_panel_save_back_decision``
        """
        self.set_status(self._sanitize_status_token(result.message))
        for issue in result.issues:
            self.set_status(
                self._sanitize_status_token(
                    f"[{issue.code}] {issue.severity.value}: {issue.message}"
                )
            )

    def _trigger_execute_scope(self, scope: str) -> None:
        """
        Summary:
            UI-thread gate for the E6 ``execute_scope`` action (LLR-006.6):
            validate the scope and the project/variant context, pick the
            manifest-absent fallback file, and start the execution worker.

        Args:
            scope (str): The selector's scope token — one of
                ``EXECUTION_SCOPES`` (``active`` / ``all`` /
                ``assignments``).

        Returns:
            None

        Data Flow:
            - Refuse an unknown scope, a missing project directory, or an
              empty variant set with one status line each.
            - The manifest-absent fallback batch (LLR-006.1 default) is the
              change service's loaded document ``source_path`` when it has
              one — the file the operator loaded in the Patch Editor.
            - Hand off to ``_start_execute_scope_worker`` (thread worker) so
              long runs never freeze the UI; all execution work happens in
              ``services.variant_execution_service``.

        Dependencies:
            Uses:
                - ``_active_project_dir`` / ``_start_execute_scope_worker``
            Used by:
                - ``on_patch_editor_panel_action_requested``
        """
        if scope not in EXECUTION_SCOPES:
            self.set_status(f"Execute: unknown scope {scope!r}")
            return
        project_dir = self._active_project_dir()
        variant_set = self._variant_set
        if project_dir is None or variant_set is None or not variant_set.variants:
            self.set_status("Execute: no project variants - load a project first.")
            return
        source_path = self._change_service.document.source_path
        fallback_batch = [source_path] if source_path is not None else []
        manifest_present = deps.read_project_manifest(project_dir) is not None
        if not fallback_batch and not manifest_present:
            self.set_status(
                "Execute: no manifest and no loaded change/check file - "
                "nothing to execute."
            )
            return
        assignment_source = (
            REPORT_SOURCE_MANIFEST if manifest_present else REPORT_SOURCE_DEFAULT
        )
        self.set_status(f"Execute: scope '{scope}' started...")
        self._start_execute_scope_worker(
            project_dir, variant_set, scope, fallback_batch, assignment_source
        )

    @work(thread=True, exclusive=True, group="execute_scope")
    def _start_execute_scope_worker(
        self,
        project_dir: Path,
        variant_set: ProjectVariantSet,
        scope: str,
        fallback_batch: list[Path],
        assignment_source: str,
    ) -> None:
        """
        Summary:
            Off-thread E6 execution worker: run
            ``execute_project_variants`` and surface per-variant status
            lines between variants via ``call_from_thread`` (F-Q-18), then
            dispatch the result report to the UI thread.

        Args:
            project_dir (Path): The active project directory.
            variant_set (ProjectVariantSet): The project's variant
                inventory at trigger time.
            scope (str): The validated execution scope.
            fallback_batch (list[Path]): The manifest-absent default file
                list.
            assignment_source (str): The report-vocabulary token
                (``manifest`` / ``default``) recorded at trigger time for
                the E8 retention snapshot.

        Returns:
            None

        Data Flow:
            - The service parses each variant's image itself (LLR-006.3);
              this worker never touches ``current_file``.
            - ``capture_mem_maps=True`` pins each variant's post-change
              memory map onto its result so a later "generate report from
              last execution" (E8 / LLR-008.5) can hexdump without
              re-running; ``_report_execution_results`` owns the bounded
              retention.
            - Status lines and the final report run on the UI thread via
              ``call_from_thread``; a service-level crash surfaces as one
              status line, never an unhandled worker exception.

        Dependencies:
            Uses:
                - ``execute_project_variants``
                - ``call_from_thread`` / ``_report_execution_results``
            Used by:
                - ``_trigger_execute_scope``
        """
        try:
            results, manifest_issues = execute_project_variants(
                project_dir,
                variant_set,
                scope=scope,
                fallback_batch=fallback_batch,
                capture_mem_maps=True,
                status_callback=lambda message: self.call_from_thread(
                    self.set_status, message
                ),
            )
        except Exception as exc:
            self.logger.exception("Execute scope worker failed: %s", exc)
            self.call_from_thread(
                self.set_status, f"Execute failed: {type(exc).__name__}: {exc}"
            )
            return
        self.call_from_thread(
            self._report_execution_results,
            project_dir,
            scope,
            assignment_source,
            results,
            manifest_issues,
        )

    def _report_execution_results(
        self,
        project_dir: Path,
        scope: str,
        assignment_source: str,
        results: List[VariantExecutionResult],
        manifest_issues: List[ValidationIssue],
    ) -> None:
        """
        Summary:
            UI-thread report of an E6 execution run: retain the run as the
            "last execution" snapshot for E8 report generation, then one
            status line per manifest finding and per variant result, plus
            the closing aggregate line.

        Args:
            project_dir (Path): The executed project directory — pinned in
                the retention snapshot so a later project switch
                invalidates it.
            scope (str): The executed scope token.
            assignment_source (str): ``manifest`` / ``default`` (report
                vocabulary, recorded at trigger time).
            results (List[VariantExecutionResult]): The per-variant
                outcomes in execution order.
            manifest_issues (List[ValidationIssue]): The manifest's
                collected findings (containment skips, parse faults).

        Returns:
            None

        Data Flow:
            - ``_last_execution`` is REPLACED first (LLR-008.5 retention:
              results + their captured mem_maps live until the next run,
              a project switch, or a successful report generation drops
              them).
            - Manifest findings first (the F-S-03 skip visibility), then
              one ``ok``/``error`` line per variant with its change/check
              counts and diagnostics, then the run summary.

        Dependencies:
            Uses:
                - ``set_status``
            Used by:
                - ``_start_execute_scope_worker`` (via ``call_from_thread``)
        """
        self._last_execution = (project_dir, scope, assignment_source, results)
        for issue in manifest_issues:
            self.set_status(
                f"[{issue.code}] {issue.severity.value}: {issue.message}"
            )
        for result in results:
            line = (
                f"Variant '{result.variant_id}': {result.status} - "
                f"{len(result.change_summaries)} change, "
                f"{len(result.check_results)} check"
            )
            self.set_status(line)
            for diagnostic in result.diagnostics:
                self.set_status(
                    f"Variant '{result.variant_id}': {diagnostic}"
                )
        error_count = sum(1 for result in results if result.status == "error")
        self.set_status(
            f"Execute: scope '{scope}' finished - {len(results)} variant(s), "
            f"{error_count} error(s)"
        )

    def on_patch_editor_panel_change_file_selected(
        self, event: PatchEditorPanel.ChangeFileSelected
    ) -> None:
        """Load a dropdown-chosen change file through the existing load path.

        Summary:
            Resolve the picked listed value against the change-list homes
            through the pick guard and, once it passes, route the file through
            the SAME ``ChangeService.load`` seam the typed-path Load action
            uses (LLR-030.3) — so the picked file becomes the active change
            document (its entries table reflects it). No new load/parse
            surface is introduced; only the source of the path differs.

        Args:
            event (PatchEditorPanel.ChangeFileSelected): Carries the listed
                value the operator selected (``checks/<n>``, ``patches/<n>``
                or ``library/<n>`` in a project; the bare name without one).

        Returns:
            None

        Data Flow:
            - ``candidate = _resolve_listed_file(event.filename,
              _change_homes())`` (R-PATCH-DOC-DROPDOWN-001.3/.4).
            - **Pick guard:** SKIP (the refusal status, no load) when the
              prefix names no home, the name is not a plain file name (empty,
              a separator, ``.`` or ``..``), a link or reparse point lies on
              the walk from the work area down to the file (also one that
              stays inside the project), or the resolved file is outside the
              work area. The unresolved ``folder / name`` is loaded (S-4).
            - **Dropdown guard (LLR-174.2t, S10-02):** when the panel holds
              unsaved entries, push the same ``LoadGuardScreen`` the Load
              button uses — accept runs the pick guard again (S-5) and loads
              ``str(candidate)`` only when it still passes, cancel keeps
              the document and resets ``#patch_doc_file_select`` to
              ``Select.NULL`` (A10-R2-3) so the same pick fires again.
              A clean panel loads at once.
            - Otherwise call ``ChangeService.load`` on the unresolved
              ``candidate`` and surface the result
              (``_report_change_result``); refresh the entries table from
              the new document.

        Dependencies:
            Uses:
                - ``_resolve_listed_file`` / ``_change_homes`` /
                  ``ChangeService.load``
                - ``_patch_editor_load`` / ``LoadGuardScreen``
                - ``_report_change_result`` / ``PatchEditorPanel.refresh_entries``
            Used by:
                - Textual message dispatch (the panel's ``ChangeFileSelected``)
        """
        if self._refuse_if_busy():
            return
        candidate = self._resolve_listed_file(
            event.filename, self._change_homes()
        )
        if candidate is None:
            self.set_status(
                f"Patch Editor: change file {event.filename!r} is outside "
                "the patches folder — not loaded."
            )
            return
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        if panel.is_dirty:

            def _answer(accepted: bool) -> None:
                if not accepted:
                    self.set_status("Patch Editor: load cancelled — changes kept.")
                    self.query_one(
                        "#patch_doc_file_select", Select
                    ).value = Select.NULL
                    return
                if self._refuse_if_busy():
                    return
                # Inc 6 (S-5): re-run the pick guard at accept — the folder
                # may have changed under the popup; a now-refused pick loads
                # nothing.
                rechecked = self._resolve_listed_file(
                    event.filename, self._change_homes()
                )
                if rechecked is None:
                    self.set_status(
                        f"Patch Editor: change file {event.filename!r} is outside "
                        "the patches folder — not loaded."
                    )
                    return
                if self._patch_editor_load(panel, str(rechecked)):
                    self._sync_patch_path_input(panel, event.filename)

            self.push_screen(LoadGuardScreen(), _answer)
            return
        if self._patch_editor_load(panel, str(candidate)):
            self._sync_patch_path_input(panel, event.filename)

    @staticmethod
    def _sync_patch_path_input(panel: PatchEditorPanel, text: str) -> None:
        """Mirror a dropdown-picked change filename into ``#patch_doc_path_input``
        without marking the panel dirty (R-BE.8a)."""
        try:
            inp = panel.query_one("#patch_doc_path_input", Input)
        except Exception:
            return
        with inp.prevent(Input.Changed):
            inp.value = text

    def _patch_editor_load(self, panel: PatchEditorPanel, path_text: str) -> bool:
        """The shared change-document load seam (LLR-008.1, batch-94, R-BE.8a).

        Summary:
            Resolve home-relative / bare workspace paths through the
            symlink-safe ``_resolve_change_input_path`` guard BEFORE touching
            the active document or controls; on fail-closed refusal surface the
            reason inline via ``panel.refresh_issues(...)`` and preserve the
            current document. Otherwise route the concrete path through
            ``ChangeService.load``, surface the result, clear dirty on success,
            and execute ``_patch_editor_load_tail(panel)``.
        """
        resolved_home, refusal = self._resolve_change_input_path(path_text)
        if refusal is not None:
            self.set_status(f"Patch Editor: {refusal}")
            panel.refresh_issues([refusal])
            return False
        effective_path = (
            str(resolved_home) if resolved_home is not None else path_text
        )
        # Inc 6 (R-TUI-049.3.1/.3.2, E3A-01): every real load replaces the
        # document — also a failed read (``ChangeService.load`` always
        # assigns) — so the old apply's controls hide first.
        self._hide_replaced_document_controls(panel)
        service = self._change_service
        result = service.load(
            effective_path, self.base_dir, a2l_context=self.current_a2l_data
        )
        self._report_change_result(result)
        if result.ok:
            panel.mark_loaded()
        self._patch_editor_load_tail(panel)
        return True

    def _patch_document_view(self) -> PatchDocumentView:
        """The Patch Editor document as plain data for the panel (batch-97 D1/D2).

        The ONE builder of the I-2/I-3 payload, passed at all four
        ``refresh_entries`` sites so the rows, the ribbon and the JSON view
        read one document. The serialiser emits ASCII JSON (``ensure_ascii``),
        so the ``bytes`` decode as ASCII (Code-Wire H-P4).
        """
        document = self._change_service.document
        source = document.source_path
        return PatchDocumentView(
            name=None if source is None else source.name,
            kind=document.kind,
            json_text=serialize_change_document(document).decode("ascii"),
            entry_count=len(document.entries),
        )

    def _patch_editor_load_tail(self, panel: PatchEditorPanel) -> None:
        """Re-render the panel after any document load (the shared tail).

        Refreshes the entries table (with the loaded image's memory map for
        the before/after card) and the declaration-fault listing, then
        re-applies the enable states — the whole-set Edit-JSON A-01 guard
        (R-TUI-053.5, which STAYS draft-only), Undo/Redo with the history
        strip (R-TUI-057.8/.9, always enabled), and the per-entry Edit-JSON
        (R-TUI-058.6, always enabled) — one tail, three call sites, no drift.
        """
        service = self._change_service
        loaded = self.current_file
        loaded_ranges = loaded.ranges if loaded is not None else None
        # batch-48 (LLR-080.2) — the load path's memory-map push.
        panel.refresh_entries(
            service.rows(loaded_ranges),
            # batch-99 HLR-157 (LLR-157.4): the strip reads the journal
            # overlay — source bytes at every address an apply wrote.
            mem_map=self._strip_source_map(loaded),
            document=self._patch_document_view(),
        )
        # batch-97 Inc-8 (PC-23): the key bar dims Undo / Redo by the
        # document's source, which this refresh may have changed.
        self.refresh_bindings()
        panel.refresh_issues(
            [self._sanitize_status_token(line) for line in service.issue_lines()]
        )
        # R-PUX2-002: reset JSON verdict to unvalidated even on equal-payload reload.
        entry_count = len(service.document.entries)
        noun = "entry" if entry_count == 1 else "entries"
        panel.set_json_verdict(
            None,
            f"Unvalidated · {entry_count} {noun} · click Validate & Refresh",
        )
        # R-PUX2-008: live-seeded Edit JSON stays enabled for both draft and
        # file-backed documents (superseding legacy R-TUI-053.5 A-01 guard).
        panel.set_edit_json_enabled(True)
        # R-TUI-057.8 (D10-23): Undo/Redo stay enabled for every document,
        # with the history-strip render (batch-48 LLR-081.3 writer census).
        panel.set_undo_redo_enabled(service.history_depths())
        # R-TUI-058.6 (D10-23): the per-entry JSON edit stays enabled.
        panel.set_entry_edit_json_enabled(True)
        # Inc 6 (R-CHK-PE.9 … R-CHK-PE.12): a load replaces the document, so any
        # completed run is no longer current — render ``no run yet``.
        self._refresh_patch_checks_tab(panel)

    def on_patch_editor_panel_dirty_load_requested(
        self, event: PatchEditorPanel.DirtyLoadRequested
    ) -> None:
        """Raise the dirty-load guard popup (HLR-005 / LLR-005.2).

        Summary:
            The Load control fired while unsaved edits exist. Push
            :class:`LoadGuardScreen`; its boolean answer routes the two
            policy branches (C-10): ACCEPT continues the load of exactly the
            path the operator typed (through the shared
            :meth:`_patch_editor_load` seam — the dirty flag's clear rides
            that seam's success arm), CANCEL retains the document, its rows
            and the dirty flag, and loads nothing.
        """
        if self._refuse_if_busy():
            return
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        path_text = event.path_text

        def _answer(accepted: bool) -> None:
            if not accepted:
                self.set_status("Patch Editor: load cancelled — changes kept.")
                return
            if not path_text.strip():
                hint = "Patch Editor: enter a change-file path to load."
                self.set_status(hint)
                panel.refresh_issues([hint])
                return
            if self._refuse_if_busy():
                return
            self._patch_editor_load(panel, path_text)

        self.push_screen(LoadGuardScreen(), _answer)

    def _describe_for_stage(self, name: str, a2l_data: dict) -> Definition:
        """Describe one staged name: through the Patch picker's context when
        it belongs to ``a2l_data``, else the full single-name describe (with
        a fixed log line for a stale, missing or failing context)."""
        try:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            context = panel.a2l_describe_context
        except Exception:
            context = None
        if context is None:
            self.logger.info(
                "A2L describe context missing: full describe used."
            )
        elif context.source is not a2l_data:
            self.logger.info("A2L describe context stale: full describe used.")
        else:
            try:
                return describe_in_context([name], context)[name]
            except Exception:
                self.logger.warning(
                    "A2L describe context failed: full describe used."
                )
        return describe_definition(name, a2l_data)

    def _prefill_patch_editor(self) -> None:
        """Populate the Patch Editor's A2L picker on screen entry
        (batch-102 Inc 5, R-B102-PE-001, R-B102-PE.5; C-7, I-ALP-2.3).

        Hands the loaded A2L's measurable parameters to the picker's
        highlight-mode ledger with the safe Inc-2 ``_a2l_enriched_key``
        signature: re-entering the screen with the same A2L and image is a
        no-op that preserves the filter, the page and the highlight
        (R-B102-PE.5). A not-yet-mounted panel (headless unit path) is
        tolerated as a no-op, matching ``_prefill_check_editor``.

        C-7: the panel is presentational, so the I-ALP-2.3 snapshot adapter
        lives here in the caller. The caller reads the accepted picker
        snapshot's ``patch`` entry and forwards ``a2l_data`` plus, on a
        signature/A2L-source match, the entry's describe context (its
        definitions are empty on every product route); a present-but-
        mismatched entry empties the whole mapping before the fallback
        populate runs. A not-yet-mounted panel keeps the legacy no-data call,
        so the snapshot survives for a later mount.
        """
        try:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        except Exception:
            return
        tags = self._compute_a2l_enriched_tags()
        measurable = [
            tag for tag in tags if isinstance(tag.get("address"), int)
        ]
        key = self._a2l_enriched_key
        entry = getattr(
            self, "_accepted_a2l_picker_snapshots", MappingProxyType({})
        ).get("patch")
        if not panel.is_mounted:
            panel.set_a2l_parameters(measurable, key)
        elif (
            entry is not None
            and entry.signature == key
            and entry.a2l_source is self.current_a2l_data
        ):
            panel.set_a2l_parameters(
                measurable,
                key,
                a2l_data=self.current_a2l_data,
                prepared_definitions=entry.definitions,
                describe_context=entry.describe_context,
            )
        elif entry is not None:
            self._accepted_a2l_picker_snapshots = MappingProxyType({})
            panel.set_a2l_parameters(
                measurable, key, a2l_data=self.current_a2l_data
            )
        else:
            panel.set_a2l_parameters(
                measurable, key, a2l_data=self.current_a2l_data
            )

    def on_a2l_parameter_picker_bulk_add_requested(
        self, event: A2LParameterPicker.BulkAddRequested
    ) -> None:
        """Push the shared bulk modal for the Patch picker (R-B102-BULK.1).

        The Patch picker's own ``BulkAddRequested`` bubbles to the app (the
        Check Editor stops its own copy at the panel), so the Patch panel
        stays presentational (C-7) — it never reaches for the app nor pushes
        a screen. The app owns the screen stack and pushes
        :class:`BulkParameterAddScreen` bound to the Patch picker, with the
        panel's ``_on_bulk_add_closed`` as the dismiss callback. User-visible
        behaviour is unchanged.
        """
        event.stop()
        panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        self.push_screen(
            BulkParameterAddScreen(panel._a2l_picker, show_filter_action=True),
            panel._on_bulk_add_closed,
        )

    def _note_image_bytes_written(self) -> None:
        """
        Summary:
            Tell the CRC Designer that the loaded image's bytes were written
            in place, so its coverage follows the written bytes (Inc 5 D-4).
            The ``current_file`` reactive does not fire for an in-place
            write (an apply, a save-back or a Save project commit), so this
            helper is the in-place twin of :meth:`watch_current_file`. It
            also clears the Check Editor's validation results, whose verdict
            rows judged the bytes before the write (R-CHKED.57), and it
            disarms a Split / Join export confirm, re-plans a displayed
            Split / Join preview and refreshes the three hex views and the
            A2L tag table's values, so every view over the image follows the
            written bytes (Inc 10b).

        Args:
            None

        Returns:
            None

        Data Flow:
            - First the Split / Join window (queried in its own ``try``;
              missing -> skipped): ``note_image_bytes_written`` disarms the
              confirm, so a fault later in this hook cannot leave a confirm
              given for other bytes armed (E5 R-2).
            - Inc 6 (E3A-03): end the current check run, repaint the Patch
              Editor ledger/Checks tab through the load tail (panel queried
              in a ``try``), repaint the Checks screen, then the CRC Designer
              and the Check Editor notices (each panel queried in its own
              ``try``; a missing panel skips only its own notice).
            - Inc 10b: refresh the three hex views, then the A2L tag table's
              values; each guards its panes the same way (a pane not mounted
              skips that notice).
            - A fault inside a panel or a notice is NOT swallowed: each
              delegation sits outside its ``try``.

        Dependencies:
            Uses:
                - ``CrcDesignerPanel``
                - ``CheckEditorPanel``
                - ``_refresh_hex_views_after_write``
                - ``_refresh_a2l_values_after_write``
                - ``SplitJoinWindow``
            Used by:
                - ``on_patch_editor_panel_action_requested``
                - ``on_patch_editor_panel_save_back_decision``
                - ``_on_project_saved``
        """
        self._image_write_generation += 1
        try:
            split_window = self.query_one("#screen_split_join", SplitJoinWindow)
        except Exception:
            split_window = None
        if split_window is not None:
            split_window.note_image_bytes_written()
        # Inc 6 (E3A-03, I-7/I-8): an in-place write of the loaded image's
        # bytes ends the current run, then the Patch Editor ledger glyphs and
        # the Checks tab repaint with ``no run yet``, and a displayed Checks
        # screen follows (a guarded no-op when not mounted).
        self._change_service.end_check_run()
        try:
            panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        except Exception:
            panel = None
        if panel is not None:
            self._patch_editor_load_tail(panel)
        self.update_checks_view()
        try:
            designer = self.query_one(CrcDesignerPanel)
        except Exception:
            designer = None
        if designer is not None:
            designer.note_image_bytes_written()
        try:
            checks = self.query_one("#check_editor_panel", CheckEditorPanel)
        except Exception:
            checks = None
        if checks is not None:
            checks.clear_check_results()
        self._refresh_hex_views_after_write()
        self._refresh_a2l_values_after_write()

    def _refresh_hex_views_after_write(self) -> None:
        """
        Summary:
            Repaint the main, A2L and MAC hex views after an in-place write
            so each pane shows the written bytes while its window, scroll
            and ``> `` marker stay put (R-TUI-004.7, .8, .9).

        Args:
            None

        Returns:
            None

        Data Flow:
            - No file -> return (the views already read "No file loaded.").
            - A hex pane not mounted -> return (the hook's guard idiom, E5
              R-6).
            - ``update_hex_view()`` with no focus: 10a's single clamp keeps
              ``_hex_window_start``, the marker and the scroll (I-3).
            - Bisect the A2L view's first visible address in
              ``_hex_view_rows()`` and re-render with that ``start_row``
              (``None`` while the address is unset, as a load does); the same
              for the MAC view. No ``reset_scroll`` and no focus address, so
              no marker change.

        Dependencies:
            Uses:
                - ``update_hex_view`` / ``update_alt_hex_view`` /
                  ``update_mac_hex_view``
                - ``_hex_view_rows``
            Used by:
                - ``_note_image_bytes_written``
        """
        if not self.current_file:
            return
        try:
            self.query_one("#hex_view", Static)
            self.query_one("#alt_hex_view", Static)
            self.query_one("#mac_hex_view", Static)
        except Exception:
            return
        self.update_hex_view()
        rows = self._hex_view_rows()
        from bisect import bisect_left

        start = (
            bisect_left(rows, self._alt_first_visible_address)
            if self._alt_first_visible_address is not None
            else None
        )
        self.update_alt_hex_view(start_row=start)
        start = (
            bisect_left(rows, self._mac_first_visible_address)
            if self._mac_first_visible_address is not None
            else None
        )
        self.update_mac_hex_view(start_row=start)

    def _refresh_a2l_values_after_write(self) -> None:
        """
        Summary:
            Recompute the A2L tags whose bytes the write changed and repaint
            the shown tag-table page in place, so the Raw and Physical cells
            read the written bytes while the listed tags, the first shown
            row, the cursor and the scroll stay (R-A2L.48, R-A2L.49, R-A2L.105,
            R-A2L.106). Only the changed tags are recomputed, so a write costs
            far less than a full enrichment on a large A2L (E5 R-1: 3.95 s
            for 220,040 tags on case_06).

        Args:
            None

        Returns:
            None

        Data Flow:
            - No image or no A2L -> return (nothing was written that a tag
              reads). The tag-table panes not mounted -> the cache and the
              filtered list still refresh; only the paints are skipped
              (E5 RR-3).
            - ``old = _a2l_enriched_tags``. When ``_compute_a2l_enriched_tags``
              returns ``old`` itself, the cache describes this image's
              layout, and a write keeps that layout (it writes only addresses
              already in ``mem_map``): a tag is recomputed when the bytes its
              row was computed from (``raw_bytes``) differ from the image's
              bytes at its range now. Those tags go through
              ``enrich_tags_and_render`` as a sub-list (a duplicated
              ``(section, name)`` group is flagged as a whole, since every
              row of the group carries the group's last tag's range, so the
              merge picks the same check row as a full run); every other
              dict is kept. No changed tag -> return. The summary lines read
              no byte value (D-10b-3), so they are kept.
            - Otherwise the cache did not describe this image: the full
              recompute runs and ``#a2l_view`` is repainted (S-8).
            - Re-point ``_a2l_filtered_tags`` to the new dict at each listed
              tag's position in ``old`` (same tags, same order, no
              ``_filter_a2l_tags`` call). A listed tag not in ``old`` (the
              listing was stale) re-runs the filter instead
              (``_refresh_a2l_filtered_tags``, anchor kept), never a
              ``KeyError`` (E5 R-2).
            - ``_repaint_a2l_tag_cells()`` writes the shown page's changed
              cells in place; not ``update_a2l_view()`` /
              ``_refresh_a2l_filtered_tags`` on the normal path (their
              ``clear()`` resets the cursor and scroll).

        Dependencies:
            Uses:
                - ``_compute_a2l_enriched_tags`` / ``enrich_tags_and_render``
                - ``_update_a2l_summary_buffer``
                - ``_refresh_a2l_filtered_tags``
                - ``_repaint_a2l_tag_cells``
            Used by:
                - ``_note_image_bytes_written``
        """
        if not self.current_file or not self.current_a2l_data:
            return
        try:
            self.query_one("#a2l_view", Static)
            self.query_one("#a2l_tags_list", DataTable)
            self.query_one("#a2l_tags_summary", deps.Label)
            mounted = True
        except Exception:
            mounted = False
        old = self._a2l_enriched_tags
        if self._compute_a2l_enriched_tags() is old:
            mem_map = self.current_file.mem_map
            changed = []
            for index, tag in enumerate(old):
                raw = tag.get("raw_bytes")
                if raw is None:
                    continue
                start = tag["address"]
                now = [mem_map.get(address) for address in range(start, start + len(raw) // 2)]
                if now != list(bytes.fromhex(raw)):
                    changed.append(index)
            if not changed:
                return
            source = self.current_a2l_data.get("tags", [])
            fresh, _lines = enrich_tags_and_render(
                {**self.current_a2l_data, "tags": [source[index] for index in changed]},
                mem_map,
            )
            new = list(old)
            for index, tag in zip(changed, fresh):
                new[index] = tag
            self._a2l_enriched_tags = new
        else:
            new = self._a2l_enriched_tags
            if mounted:
                self._update_a2l_summary_buffer()
        position_by_tag = {id(tag): i for i, tag in enumerate(old)}
        positions = [position_by_tag.get(id(tag)) for tag in self._a2l_filtered_tags]
        if None in positions:
            if mounted:
                self._refresh_a2l_filtered_tags(preserve_anchor=True)
            return
        self._a2l_filtered_tags = [new[i] for i in positions]
        if mounted:
            self._repaint_a2l_tag_cells()

    # ------------------------------------------------------------------
    # CDFX Import C2 Workbench (Wave 3 Inc 6, R-CDFX.17..22)
    # ------------------------------------------------------------------

    def action_open_cdfx_import(self) -> None:
        """
        Summary:
            Activate ``#screen_patch`` and open the C2 CDFX Import workbench
            (``#cdfx_import_panel``), hiding ``#patch_editor_panel`` and the
            1-row launch bar cleanly until closed.

        Args:
            None

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Invokes ``action_show_screen("patch")`` so launching from the
              ``Ctrl+K`` palette on another screen activates ``#screen_patch``.
            - Calls :meth:`_set_patch_cdfx_mode` with ``open_cdfx=True``.

        Dependencies:
            Uses:
                - ``action_show_screen``
                - :meth:`_set_patch_cdfx_mode`
            Used by:
                - ``EXTRA_PALETTE_ENTRIES`` (``open_cdfx_import``)
                - ``#patch_import_cdfx_button`` press in ``core.py``

        Example:
            >>> # app.action_open_cdfx_import()
        """
        self.action_show_screen("patch")
        self._set_patch_cdfx_mode(True)

    def _set_patch_cdfx_mode(self, open_cdfx: bool) -> None:
        """
        Summary:
            Toggle ``#screen_patch`` between Patch Editor mode and the C2 CDFX
            Import workbench without modifying ``titled_header(...)``.

        Args:
            open_cdfx (bool): ``True`` to reveal ``#cdfx_import_panel`` and
                hide ``#patch_editor_panel`` / ``#patch_cdfx_bar``; ``False``
                to restore ``#patch_editor_panel`` and ``#patch_cdfx_bar``.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Toggles ``.hidden`` exclusively via ``add_class`` /
              ``remove_class`` on ``#patch_editor_panel``, ``#patch_cdfx_bar``,
              and ``#cdfx_import_panel``.

        Dependencies:
            Uses:
                - ``PatchEditorPanel``, ``CdfxImportPanel``
            Used by:
                - :meth:`action_open_cdfx_import`
                - :meth:`on_cdfx_import_panel_close_requested`

        Example:
            >>> # app._set_patch_cdfx_mode(False)
        """
        patch_panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
        cdfx_bar = self.query_one("#patch_cdfx_bar")
        cdfx_panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        if open_cdfx:
            patch_panel.add_class("hidden")
            cdfx_bar.add_class("hidden")
            cdfx_panel.remove_class("hidden")
        else:
            cdfx_panel.invalidate_load()
            cdfx_panel.add_class("hidden")
            cdfx_bar.remove_class("hidden")
            patch_panel.remove_class("hidden")
        sync_menu = getattr(self, "_sync_top_menu", None)
        if callable(sync_menu):
            sync_menu()

    def on_cdfx_import_panel_close_requested(
        self, event: CdfxImportPanel.CloseRequested
    ) -> None:
        """
        Summary:
            Close the C2 CDFX Import workbench and restore
            ``#patch_editor_panel`` inside ``#screen_patch``.

        Args:
            event (CdfxImportPanel.CloseRequested): Close request message.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Delegates directly to :meth:`_set_patch_cdfx_mode` with
              ``open_cdfx=False``.

        Dependencies:
            Uses:
                - :meth:`_set_patch_cdfx_mode`
            Used by:
                - Textual message dispatch for ``CdfxImportPanel``

        Example:
            >>> # triggered by Close button inside #cdfx_import_panel
        """
        self._set_patch_cdfx_mode(False)

    def _extract_a2l_limits_map(
        self, a2l_data: object
    ) -> dict[str, tuple[Optional[float], Optional[float]]]:
        """Extract finite ``(lower_limit, upper_limit)`` bounds per A2L symbol (R-TB3.12, E3 F-8)."""
        limits_map: dict[str, tuple[Optional[float], Optional[float]]] = {}
        if not isinstance(a2l_data, Mapping):
            return limits_map
        tags = a2l_data.get("tags")
        if not isinstance(tags, (list, tuple)):
            return limits_map
        for tag in tags:
            if not isinstance(tag, Mapping):
                continue
            name = str(tag.get("name") or "").strip()
            if not name:
                continue
            lo_val: Optional[float] = None
            hi_val: Optional[float] = None
            for key, is_lo in (("lower_limit", True), ("upper_limit", False)):
                raw = tag.get(key)
                if raw is None or isinstance(raw, bool):
                    continue
                try:
                    parsed = float(raw)
                except (TypeError, ValueError):
                    continue
                if math.isfinite(parsed):
                    if is_lo:
                        lo_val = parsed
                    else:
                        hi_val = parsed
            if lo_val is not None or hi_val is not None:
                limits_map[name] = (lo_val, hi_val)
        return limits_map

    def on_cdfx_import_panel_load_requested(
        self, event: CdfxImportPanel.LoadRequested
    ) -> None:
        """Parse and reconcile a ``.cdfx`` file in an exclusive worker off the UI thread (R-TB3.12, R-TB3.13, E5 F-12)."""
        panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        raw_path = (event.path or "").strip()
        if not raw_path:
            panel.set_status("CDFX load refused: enter a .cdfx file path.", "warning")
            return
        a2l_data = self.current_a2l_data
        if not a2l_data:
            panel.set_status(
                "CDFX load refused: no A2L is loaded — load an A2L file first.",
                "warning",
            )
            return

        base_dir = self.base_dir
        loaded = self.current_file
        mem_map = (
            dict(loaded.mem_map)
            if (loaded is not None and loaded.mem_map is not None)
            else None
        )
        limits_map = self._extract_a2l_limits_map(a2l_data)
        panel._load_seq += 1
        seq = panel._load_seq
        panel.set_status("Loading CDFX...", "info")

        def _load_and_reconcile() -> tuple[object, object]:
            candidate: str | Path = raw_path
            if "\x00" not in raw_path:
                try:
                    path_obj = Path(raw_path)
                    if not path_obj.is_absolute():
                        base_candidate = base_dir / path_obj
                        if (
                            base_candidate.exists()
                            or base_candidate.is_symlink()
                            or not path_obj.exists()
                        ):
                            candidate = base_candidate
                except OSError:
                    pass
            doc = parse_cdfx_file(candidate)
            if doc.refused:
                return doc, None
            plan = reconcile_cdfx_with_a2l(doc, a2l_data, mem_map=mem_map)
            return doc, plan

        async def _run_cdfx_load() -> None:
            try:
                doc, plan = await asyncio.to_thread(_load_and_reconcile)
            except Exception as exc:  # noqa: BLE001 — UI isolation boundary (E3 F-9, E5 F-12)
                if (
                    panel.is_mounted
                    and panel._load_seq == seq
                    and self.current_a2l_data is a2l_data
                ):
                    panel.set_status(f"CDFX load failed: {type(exc).__name__}", "error")
                return

            if (
                not panel.is_mounted
                or panel._load_seq != seq
                or self.current_a2l_data is not a2l_data
            ):
                return
            if getattr(doc, "refused", False):
                detail = "; ".join(getattr(doc, "diagnostics", ()) or ()) or "CDFX file refused."
                panel.set_status(f"CDFX load refused: {detail}", "warning")
                return
            if plan is None or getattr(plan, "refused", False):
                detail = (
                    "; ".join(getattr(plan, "diagnostics", ()) or ())
                    if plan is not None
                    else ""
                ) or "CDFX reconciliation refused."
                panel.set_status(f"CDFX load refused: {detail}", "warning")
                return

            self._cdfx_last_plan = plan
            panel.render_plan(plan, limits_by_symbol=limits_map)

        self.run_worker(_run_cdfx_load(), exclusive=True, group="cdfx_load")

    def on_cdfx_import_panel_apply_target_requested(
        self, event: CdfxImportPanel.ApplyTargetRequested
    ) -> None:
        """
        Summary:
            Apply selected items from ``self._cdfx_last_plan`` to one of the
            three canonical targets: ``"patch"`` (stage into Patch Editor),
            ``"check"`` (write ``.chk.json`` and load into Check Editor), or
            ``"watchlist"`` (apply A2L-present symbol list to A2L Explorer).

        Args:
            event (CdfxImportPanel.ApplyTargetRequested): Target token and
                selected symbol names (empty tuple selects all items in plan).

        Returns:
            None

        Raises:
            None

        Data Flow:
            - ``target == "patch"``: builds canonical v2 ``kind="change"``
              document via ``build_patch_change_document``, serializes it via
              ``serialize_change_document``, loads through
              ``ChangeService.load_text``, updates Patch Editor via
              ``_hide_replaced_document_controls`` / ``_report_change_result``
              / ``mark_pasted()`` / ``_patch_editor_load_tail``, and reports
              the staged count in ``#cdfx_imp_status``.
            - ``target == "check"``: builds ``kind="check"`` document via
              ``build_check_change_document``, writes it to ``_check_home()``
              via ``deps.write_change_document``, loads it into
              ``CheckEditorPanel.load_spec``, refreshes dropdowns, and reports
              count + filename in ``#cdfx_imp_status``.
            - ``target == "watchlist"``: builds ordered deduplicated symbols
              via ``build_watchlist_symbols``, switches A2L filter field to
              ``"name"`` if needed, updates ``a2l_tags_filter_text`` and
              ``#a2l_tags_filter_input``, refreshes filtered A2L tags, and
              reports symbol count in ``#cdfx_imp_status``.

        Dependencies:
            Uses:
                - :func:`build_patch_change_document`
                - :func:`build_check_change_document`
                - :func:`build_watchlist_symbols`
                - :func:`serialize_change_document`
                - ``deps.write_change_document`` / ``CheckEditorPanel.load_spec``
                - ``_set_a2l_filter_field`` / ``_refresh_a2l_filtered_tags``
            Used by:
                - Textual message dispatch for ``CdfxImportPanel``

        Example:
            >>> # triggered by Stage Patch / Create Check / Watchlist buttons
        """
        panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        plan = getattr(self, "_cdfx_last_plan", None)
        if plan is None or getattr(plan, "refused", True):
            panel.set_status(
                "CDFX target refused: load a valid .cdfx file first.",
                "warning",
            )
            return

        selected_names = event.selected_names if event.selected_names else None
        target = (event.target or "").strip().lower()

        if target == "patch":
            doc = build_patch_change_document(plan, selected_names)
            if not doc.entries:
                panel.set_status(
                    "CDFX Patch target: 0 eligible non-blocked items to stage.",
                    "warning",
                )
                return
            payload = serialize_change_document(doc).decode("utf-8")
            patch_panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            self._hide_replaced_document_controls(patch_panel)
            result = self._change_service.load_text(
                payload, a2l_context=self.current_a2l_data
            )
            self._report_change_result(result)
            if result.ok:
                patch_panel.mark_pasted()
                self._parsed_paste_text = payload
            self._patch_editor_load_tail(patch_panel)
            if result.ok:
                panel.set_status(
                    f"CDFX Patch staged: {len(doc.entries)} entry(ies) loaded into Patch Editor.",
                    "ok",
                )
            else:
                panel.set_status(
                    f"CDFX Patch staging reported issues: {result.message}",
                    "warning",
                )
            return

        if target == "check":
            doc = build_check_change_document(plan, selected_names)
            if not doc.entries:
                panel.set_status(
                    "CDFX Check target: 0 eligible non-blocked items for check spec.",
                    "warning",
                )
                return
            raw_stem = Path(str(getattr(plan, "source_label", "") or "cdfx_import")).stem
            safe_stem = (
                "".join(
                    ch if (ch.isalnum() or ch in ("-", "_")) else "_"
                    for ch in raw_stem
                ).strip("_")
                or "cdfx_import"
            )
            fname = f"{safe_stem}.chk.json"
            path, issues = deps.write_change_document(
                doc, self.base_dir, fname, dest_dir=self._check_home()
            )
            for issue in issues:
                self.set_status(
                    f"[{issue.code}] {issue.severity.value}: {issue.message}"
                )
            if path is None:
                codes = ", ".join(sorted({issue.code for issue in issues}))
                panel.set_status(
                    f"CDFX Check target refused: spec not written ({codes or 'error'}).",
                    "warning",
                )
                return
            self._prefill_check_editor()
            items = [
                {
                    "address": entry.address,
                    "size": max(1, len(entry.encoded_bytes)),
                    "expected": tuple(entry.encoded_bytes),
                    "symbol": entry.symbol,
                }
                for entry in doc.entries
            ]
            try:
                check_panel = self.query_one("#check_editor_panel", CheckEditorPanel)
                check_panel.load_spec(items, path.name if path else fname)
            except Exception:
                pass
            self._prefill_patch_change_files()
            self._prefill_diff_check_files()
            panel.set_status(
                f"CDFX Check spec written: {path.name} ({len(doc.entries)} entry(ies), kind=check).",
                "ok",
            )
            return

        if target == "watchlist":
            symbols = build_watchlist_symbols(plan, selected_names)
            if not symbols:
                panel.set_status(
                    "CDFX Watchlist target: 0 A2L-present symbols selected.",
                    "warning",
                )
                return
            if self.a2l_tags_filter_field not in ("name", "all"):
                self._set_a2l_filter_field("name")
            joined = ", ".join(symbols)
            self.a2l_tags_filter_text = joined
            try:
                self.query_one("#a2l_tags_filter_input", Input).value = joined
            except Exception:
                pass
            self._compute_a2l_enriched_tags()
            self._refresh_a2l_filtered_tags(preserve_anchor=False)
            panel.set_status(
                f"CDFX Watchlist applied: {len(symbols)} symbol(s) sent to A2L Explorer.",
                "ok",
            )
            return

        panel.set_status(f"CDFX target refused: unsupported target {target!r}.", "warning")

    def on_cdfx_import_panel_export_json_requested(
        self, event: CdfxImportPanel.ExportJsonRequested
    ) -> None:
        """Open the Option E2 validated Patch JSON export modal over CdfxImportPanel."""
        panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        plan = getattr(self, "_cdfx_last_plan", None)
        if plan is None or getattr(plan, "refused", True):
            panel.set_status(
                "Load a valid .cdfx file before exporting Patch JSON.",
                "warning",
            )
            return

        selected_names = event.selected_names if event.selected_names else None
        if selected_names is not None:
            selected_set = set(selected_names)
            modal_items = tuple(
                it for it in getattr(plan, "items", ()) if getattr(it, "short_name", "") in selected_set
            )
        else:
            modal_items = tuple(getattr(plan, "items", ()))

        raw_stem = Path(str(getattr(plan, "source_label", "") or "cdfx_export")).stem
        safe_stem = (
            "".join(ch if (ch.isalnum() or ch in ("-", "_")) else "_" for ch in raw_stem).strip("_")
            or "cdfx_export"
        )
        default_filename = f"{safe_stem}.json"

        project_dir = self._active_project_dir()
        if project_dir is not None:
            dest_dir = scoped_home(
                project_dir, PROJECT_PATCHES_DIR, self.workarea / WORKAREA_PATCHES
            )
            dest_label = f"{project_dir.name}/patches/"
        else:
            dest_dir = None
            dest_label = "patches/"

        a2l_data = self.current_a2l_data

        def _plan_cb(
            changed_only: bool,
            strict_a2l: bool,
            addressing: str,
            funnel_bindings: dict[str, str],
            file_name: str,
        ):
            cfg = CdfxPatchExportConfig(
                selected_names=selected_names,
                changed_only=changed_only,
                strict_a2l=strict_a2l,
                addressing=addressing,
                funnel_bindings=funnel_bindings,
                file_name=file_name,
            )
            return plan_cdfx_patch_export(plan, a2l_data, cfg)

        def _write_cb(
            changed_only: bool,
            strict_a2l: bool,
            addressing: str,
            funnel_bindings: dict[str, str],
            file_name: str,
        ):
            cfg = CdfxPatchExportConfig(
                selected_names=selected_names,
                changed_only=changed_only,
                strict_a2l=strict_a2l,
                addressing=addressing,
                funnel_bindings=funnel_bindings,
                file_name=file_name,
            )
            return export_cdfx_to_patch_json(
                plan, a2l_data, self.base_dir, cfg, dest_dir=dest_dir
            )

        def _on_dismiss(result) -> None:
            if result is None:
                return
            written_path = getattr(result, "written_path", None)
            if bool(getattr(result, "ok", False)) and written_path is not None:
                self._prefill_patch_change_files()
                try:
                    from ..flow_screens import FlowBuilderPanel

                    self.query_one("#flow_panel", FlowBuilderPanel).refresh_flow_ref_annotations()
                except Exception:
                    pass
                n_exp = int(getattr(result, "exported_count", 0) or 0)
                n_fun = len(getattr(result, "funnel_defaults", ()) or ())
                fun_suffix = f", {n_fun} Funnel var(s)" if n_fun else ""
                funnel_snippet = str(getattr(result, "funnel_snippet", "") or "")
                panel.set_exported_patch(str(written_path), funnel_snippet)
                panel.set_status(
                    f"CDFX Patch JSON written: {written_path.name} "
                    f"({n_exp} entry(ies){fun_suffix}) -> {dest_label}",
                    "ok",
                )
            else:
                diags = "; ".join(getattr(result, "diagnostics", ()) or ()) or "refused"
                panel.set_status(f"CDFX Patch JSON export refused: {diags}", "warning")

        modal = CdfxExportPatchScreen(
            modal_items,
            default_filename=default_filename,
            dest_label=dest_label,
            plan_fn=_plan_cb,
            write_fn=_write_cb,
            copy_fn=self.copy_to_clipboard,
        )
        self.push_screen(modal, callback=_on_dismiss)

    def on_cdfx_import_panel_open_patch_requested(
        self, event: CdfxImportPanel.OpenPatchRequested
    ) -> None:
        """Close CDFX Import and load the exported Patch JSON into Patch Editor."""
        self._set_patch_cdfx_mode(False)
        try:
            patch_panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            self._patch_editor_load(patch_panel, event.written_path)
        except Exception:
            pass
        sync_menu = getattr(self, "_sync_top_menu", None)
        if callable(sync_menu):
            sync_menu()

    def on_cdfx_import_panel_copy_funnel_requested(
        self, event: CdfxImportPanel.CopyFunnelRequested
    ) -> None:
        """Copy exported Funnel variables to clipboard and jump to Flow Builder."""
        self.copy_to_clipboard(event.funnel_snippet)
        self.action_show_screen("flow")

    def on_cdfx_import_panel_report_requested(
        self, event: CdfxImportPanel.ReportRequested
    ) -> None:
        """
        Summary:
            Export Markdown and self-contained HTML CDFX import reports via
            :mod:`artifact_diff_report_service` and log a metadata-only event
            via :meth:`_log_report_event`.

        Args:
            event (CdfxImportPanel.ReportRequested): Carries optional explicit
                destination directory text when no project is active.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Refuses cleanly if no completed CDFX plan is loaded.
            - Calls ``generate_cdfx_import_report`` and
              ``generate_cdfx_import_report_html`` with
              ``project_dir=self._active_project_dir()`` and
              ``dest_input=event.dest_input or None``.
            - Logs metadata-only outcome via ``_log_report_event("cdfx_import", ...)``
              and updates ``#cdfx_imp_status``.

        Dependencies:
            Uses:
                - :func:`generate_cdfx_import_report`
                - :func:`generate_cdfx_import_report_html`
                - ``S19TuiApp._log_report_event``
            Used by:
                - Textual message dispatch for ``CdfxImportPanel``

        Example:
            >>> # triggered by Export Report button inside #cdfx_import_panel
        """
        panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        plan = getattr(self, "_cdfx_last_plan", None)
        if plan is None or not panel.has_plan():
            panel.set_status(
                "No CDFX plan yet — load a .cdfx file first.",
                "warning",
            )
            return
        project_dir = self._active_project_dir()
        dest_input = (event.dest_input or "").strip() or None
        source_tag = " ".join(
            str(getattr(plan, "source_label", "") or "cdfx").split()
        ) or "cdfx"
        try:
            md_out = generate_cdfx_import_report(
                plan, project_dir=project_dir, dest_input=dest_input
            )
            html_out = generate_cdfx_import_report_html(
                plan, project_dir=project_dir, dest_input=dest_input
            )
        except Exception as exc:  # noqa: BLE001 — UI isolation boundary
            panel.set_status(f"CDFX report failed: {exc}", "error")
            self._log_report_event(
                "cdfx_import", source_tag, "-", f"failed: {type(exc).__name__}", ok=False
            )
            return
        if (
            md_out.refused
            or html_out.refused
            or md_out.path is None
            or html_out.path is None
        ):
            reasons = "; ".join(md_out.diagnostics or html_out.diagnostics) or "refused"
            panel.set_status(f"CDFX report refused: {reasons}", "warning")
            self._log_report_event("cdfx_import", source_tag, "-", "refused", ok=False)
            return
        written_text = f"{md_out.path} | {html_out.path}"
        self._log_report_event("cdfx_import", source_tag, written_text, "ok", ok=True)
        panel.set_status(f"CDFX reports written: {written_text}", "ok")

    def on_cdfx_import_panel_copy_requested(
        self, event: CdfxImportPanel.CopyRequested
    ) -> None:
        """
        Summary:
            Route a CDFX Import row copy through the app's cross-platform OS
            clipboard path and show a concise confirmation status.

        Args:
            event (CdfxImportPanel.CopyRequested): Tab-separated row payload.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Delegates to ``self.copy_to_clipboard(event.text)`` and updates
              ``#cdfx_imp_status``.

        Dependencies:
            Uses:
                - ``S19TuiApp.copy_to_clipboard``
            Used by:
                - Textual message dispatch for ``CdfxImportPanel``

        Example:
            >>> # triggered by Copy Row button or ctrl+c inside #cdfx_import_panel
        """
        if not event.text:
            return
        self.copy_to_clipboard(event.text)
        panel = self.query_one("#cdfx_import_panel", CdfxImportPanel)
        panel.set_status("CDFX row copied to clipboard.", "ok")
