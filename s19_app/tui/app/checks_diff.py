"""s19_app.tui.app.checks_diff — S19TuiApp mixin: checks_diff (moved verbatim from s19_app/tui/app.py at 4f721985)."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Optional, Sequence
from ...core import S19File
from ..changes.check import run_check_document
from ..changes.io import read_change_document
from ..changes.model import ChangeDocument, ChangeEntry
from ..screens_directionb import AbDiffPanel, CheckEditorPanel, PatchEditorPanel
from ..screens_directionb.a2l_compare import A2lComparePanel
from ..screens_directionb.full_cal_compare import FullCalComparePanel
from ..screens_directionb.mac_compare import DiffHubHeader, MacComparePanel
from ..color_policy import css_class_for_severity
from ...validation import ValidationSeverity
from ..services.a2l_compare_service import compare_a2l_files
from ..services.artifact_diff_report_service import (
    generate_a2l_diff_report,
    generate_a2l_diff_report_html,
    generate_full_cal_compare_report,
    generate_full_cal_compare_report_html,
    generate_mac_diff_report,
    generate_mac_diff_report_html,
)
from ..services.check_report_service import (
    _remove_orphan_report,
    build_a2l_lookup_index,
    format_check_detail_lines,
    write_check_report,
)
from ..services.compare_service import SOURCE_EXTERNAL, SOURCE_PROJECT_VARIANT, ImageSource
from ..services.diff_report_service import flow_change_attribution
from ..services.full_calibration_compare_service import (
    CalibrationSetSpec,
    compare_full_calibration_sets,
    export_compare_deltas_to_patch_json,
)
from ..services.load_service import build_loaded_hex
from ..services.mac_compare_service import compare_mac_files
from . import deps


#: The Check Editor's routable action set (LLR-001.2, R-BE.11) — write,
#: validate, and report only; the no-apply doctrine (LLR-009.3) means the set
#: has no apply member by construction.
CHECK_EDITOR_ACTIONS: frozenset[str] = frozenset(
    {"write_doc", "validate_doc", "report_doc"}
)


class ChecksDiffMixin:

    def _prefill_diff_variants(self) -> None:
        """
        Summary:
            Prefill the A↔B Diff panel's variant ``Select`` dropdowns from the
            active project's ``ProjectVariantSet`` (LLR-005.1). Called when the
            diff screen activates; a no-project session yields an empty list
            (the panel keeps only its external-path option).

        Args:
            None

        Returns:
            None

        Data Flow:
            - Map each ``VariantDescriptor`` to a ``(label, variant_id)`` pair
              and hand them to ``AbDiffPanel.set_variants``.

        Dependencies:
            Uses:
                - ``AbDiffPanel.set_variants``
            Used by:
                - ``action_show_screen`` (diff activation)
        """
        panel = self.query_one("#ab_diff_panel", AbDiffPanel)
        variants = (
            [(v.variant_id, v.variant_id) for v in self._variant_set.variants]
            if self._variant_set is not None
            else []
        )
        panel.set_variants(variants)

    def _prefill_diff_check_files(self) -> None:
        """Populate the A2B Diff check-spec dropdown (LLR-010.1).

        Summary:
            Hand the patches-folder scan (patch ``*.json`` AND check-spec
            ``*.chk.json`` files, sorted, symlinks skipped) to
            ``AbDiffPanel.set_check_files`` so the dropdown lists both kinds
            suffix-distinguished. Called on diff-screen activation; a
            not-yet-mounted panel is tolerated as a no-op.
        """
        try:
            panel = self.query_one("#ab_diff_panel", AbDiffPanel)
        except Exception:
            return
        panel.set_check_files(self._scan_spec_files())

    # ------------------------------------------------------------------
    # Check Editor (batch-94, US-003 — the ce_a collector)
    # ------------------------------------------------------------------

    def _prefill_check_editor(self) -> None:
        """Populate the Check Editor collector on screen entry (LLR-001.2).

        Summary:
            Hand the suffix-distinguished patches-folder listing to the
            spec dropdown and the loaded A2L's measurable parameters to the
            picker. The picker signature is the safe Inc-2
            ``_a2l_enriched_key``: re-entering the screen with the same A2L
            and image is a no-op that preserves the filter, the page and the
            picks (R-B102-SEL-004). A not-yet-mounted panel (headless unit
            path) is tolerated as a no-op, matching
            ``_prefill_patch_change_files``.
        """
        try:
            panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        except Exception:
            return
        panel.set_spec_files(self._scan_spec_files())
        tags = self._compute_a2l_enriched_tags()
        measurable = [
            tag for tag in tags if isinstance(tag.get("address"), int)
        ]
        panel.set_a2l_parameters(measurable, self._a2l_enriched_key)
        self._sync_compare_hub_prefills()

    def _check_items_to_document(
        self, items: Sequence[dict]
    ) -> tuple[ChangeDocument, int]:
        """Assemble the ``kind="check"`` document from collector items (LLR-009.1).

        Summary:
            One :class:`ChangeEntry` per collected field, in collector order.
            A field loaded from a spec carries its spec entry's bytes in
            ``expected`` (a tuple of exactly ``size`` ints); they are
            declared as they are and the image is not read, so such a field
            is never skipped for lack of an image (amended *declared field*,
            R-CHKED.26 / R-CHKED.27). Any other field takes the EXPECTED
            bytes read from the loaded image's memory map at
            ``[address, address + size)`` — the current image state. Such a
            field whose address is missing, negative or not fully mapped in
            the loaded image cannot declare expected bytes and is SKIPPED
            (counted in the return); with no image loaded every such field
            is skipped, and a spec with no field left still writes EMPTY
            (LLR-009.1's empty arm). No bytes are ever written to the image
            — the document is data, and the apply gate is what keeps it
            inert (LLR-009.3).
        """
        from ..changes.io import FORMAT_ID, FORMAT_VERSION

        loaded = self.current_file
        mem_map = loaded.mem_map if loaded is not None else None
        entries: list[ChangeEntry] = []
        skipped = 0
        for item in items:
            address = item.get("address")
            size = int(item.get("size") or 1)
            if not isinstance(address, int) or address < 0 or size <= 0:
                skipped += 1
                continue
            spec_expected = item.get("expected")
            if isinstance(spec_expected, tuple) and len(spec_expected) == size:
                # A field loaded from a spec declares the spec's bytes at its
                # own entry's range; the image is not read (amended "declared
                # field", Inc 5 D9-11 / R-CHKED.26). Preserve declared symbol
                # on round-trip writes without injecting symbols onto
                # address-only specs (R-BE.9).
                raw_symbol = item.get("symbol")
                sym = (
                    raw_symbol.strip()
                    if isinstance(raw_symbol, str) and raw_symbol.strip()
                    else None
                )
                entries.append(
                    ChangeEntry(
                        "bytes", address, spec_expected, value=None, symbol=sym
                    )
                )
                continue
            expected: list[int] = []
            if mem_map is not None:
                for offset in range(size):
                    byte = mem_map.get(address + offset)
                    if byte is None:
                        expected = []
                        break
                    expected.append(int(byte))
            if not expected:
                skipped += 1
                continue
            entries.append(
                ChangeEntry("bytes", address, tuple(expected), value=None)
            )
        return (
            ChangeDocument(
                format=FORMAT_ID,
                version=FORMAT_VERSION,
                kind="check",
                encoding="utf-8",
                value_mode="text",
                entries=entries,
            ),
            skipped,
        )

    def on_check_editor_panel_action_requested(
        self, event: CheckEditorPanel.ActionRequested
    ) -> None:
        """Route a Check Editor write/validate/report action (LLR-001.2/.009, R-BE.11).

        Summary:
            Exactly the three :data:`CHECK_EDITOR_ACTIONS` (write, validate,
            report; zero apply actions) — a non-member action is one status
            error, never a crash. ``write_doc`` assembles and writes the
            ``kind="check"`` document; ``validate_doc`` evaluates it via
            ``run_check_document`` and feeds canonical verdict rows plus
            A2L/4-base details back to the panel; ``report_doc`` additionally
            writes paired Markdown + HTML Check Reports and logs metadata only.
        """
        panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        if event.action not in CHECK_EDITOR_ACTIONS:
            self.set_status(
                f"Check Editor: unsupported action {event.action!r}"
            )
            return
        loaded = self.current_file
        loaded_ranges = loaded.ranges if loaded is not None else None
        mac_records = loaded.mac_records if loaded is not None else None
        a2l_tags = self._compute_a2l_enriched_tags() or None
        document, skipped = self._check_items_to_document(event.items)
        file_name = event.file_name_text.strip() or "spec.chk.json"
        if skipped:
            self.set_status(
                f"Check Editor: {skipped} field(s) outside the loaded "
                "image — not declared."
            )
        if event.action == "write_doc":
            path, issues = deps.write_change_document(
                document, self.base_dir, file_name, dest_dir=self._check_home()
            )
            for issue in issues:
                self.set_status(
                    f"[{issue.code}] {issue.severity.value}: {issue.message}"
                )
            if path is None:
                self.set_status("Check Editor: spec NOT written.")
                # LLR-148.9: the refusal also paints one English line in the
                # REPORT FIELDS card, naming the finding codes.
                codes = ", ".join(sorted({issue.code for issue in issues}))
                panel.show_status_line(
                    f"Write refused: {codes or 'not written'}."
                )
            else:
                # R-CHKED.32: name the file as the Spec list lists it
                # (``checks/<n>`` in a project), not only its bare name.
                home_prefix = self._spec_homes()[0][0]
                self.set_status(
                    f"Check Editor: wrote {home_prefix}{path.name} "
                    f"({len(document.entries)} fields, kind=check)."
                )
                # The new spec joins the suffix-distinguished listings.
                self._prefill_check_editor()
                self._prefill_patch_change_files()
                self._prefill_diff_check_files()
        else:  # validate_doc or report_doc
            result = run_check_document(
                document,
                loaded.mem_map if loaded is not None else None,
                loaded_ranges,
                mac_records,
                a2l_tags,
            )
            self._change_service.publish_external_check_result(
                result, source="check_editor"
            )
            self.update_checks_view()
            if result.run_blocked_reason_code is not None:
                self.set_status(
                    f"Check Editor: run blocked — {result.run_blocked_reason}"
                )
            aggregates = result.aggregates
            self.set_status(
                "Checks: {passed} passed, {failed} failed, "
                "{uncheckable} uncheckable".format(
                    passed=aggregates.get("passed", 0),
                    failed=aggregates.get("failed", 0),
                    uncheckable=aggregates.get("uncheckable", 0),
                )
            )
            rows, detail_lines = self._format_check_rows_and_details(
                result, document
            )
            if event.action == "validate_doc":
                panel.refresh_check_results(
                    rows, "validation complete", detail_lines=detail_lines
                )
            else:  # report_doc
                project_dir = self._active_project_dir()
                trust_root = project_dir if project_dir is not None else self.workarea
                dest_dir = trust_root / "reports"
                image_name = loaded.path.name if loaded is not None else ""
                a2l_path = getattr(self, "current_a2l_path", None)
                a2l_name = a2l_path.name if a2l_path is not None else ""
                source_tag = f"{file_name}|{image_name or 'no-image'}"
                try:
                    report_res = write_check_report(
                        result,
                        dest_dir=dest_dir,
                        trust_root=trust_root,
                        document=document,
                        a2l_data=self.current_a2l_data,
                        spec_name=file_name,
                        image_name=image_name,
                        a2l_name=a2l_name,
                    )
                except Exception as exc:  # noqa: BLE001 — UI isolation boundary
                    self._log_report_event(
                        "check",
                        source_tag,
                        "-",
                        f"failed: {type(exc).__name__}",
                        ok=False,
                    )
                    err_line = f"Check report failed: {type(exc).__name__}."
                    self.set_status(f"Check Editor: {err_line}")
                    panel.show_report_results(
                        rows, err_line, detail_lines=detail_lines
                    )
                    return
                if not report_res.written or report_res.md_path is None or report_res.html_path is None:
                    detail = "; ".join(report_res.diagnostics) or "refused"
                    self._log_report_event(
                        "check", source_tag, "-", f"refused: {detail}", ok=False
                    )
                    refusal_line = f"Check report refused: {detail}"
                    self.set_status(f"Check Editor: {refusal_line}")
                    panel.show_report_results(
                        rows, refusal_line, detail_lines=detail_lines
                    )
                    return
                out_meta = f"{report_res.md_path}|{report_res.html_path}"
                self._log_report_event("check", source_tag, out_meta, "ok", ok=True)
                ok_line = (
                    f"Check report saved: {report_res.md_path.name} + "
                    f"{report_res.html_path.name}"
                )
                self.set_status(
                    f"Check Editor: wrote {report_res.md_path} and {report_res.html_path}"
                )
                panel.show_report_results(
                    rows, ok_line, detail_lines=detail_lines
                )

    def _format_check_rows_and_details(
        self, result, document: ChangeDocument
    ) -> tuple[list[tuple[str, str]], list[str]]:
        """Build canonical 1-line verdict rows plus multi-base/A2L detail lines (R-BE.11)."""
        rows: list[tuple[str, str]] = []
        for record in result.entries:
            token = str(getattr(record, "result", "uncheckable"))
            severity = {
                "pass": ValidationSeverity.OK,
                "fail": ValidationSeverity.ERROR,
            }.get(token, ValidationSeverity.WARNING)
            start = int(getattr(record, "address_start", 0))
            end = int(getattr(record, "address_end", start + 1))
            expected = " ".join(
                f"{byte:02X}"
                for byte in (getattr(record, "expected_bytes", ()) or ())
            )
            actual_bytes = getattr(record, "actual_bytes", None)
            actual = (
                " ".join(f"{byte:02X}" for byte in actual_bytes)
                if actual_bytes is not None
                else "-"
            )
            reason = getattr(record, "reason", None)
            suffix = f" ({reason})" if reason else ""
            rows.append(
                (
                    f"0x{start:X}-0x{end - 1:X} expected [{expected}] "
                    f"actual [{actual}] -> {token}{suffix}",
                    css_class_for_severity(severity),
                )
            )
        a2l_index = build_a2l_lookup_index(self.current_a2l_data)
        detail_lines = format_check_detail_lines(
            result, document=document, a2l_index=a2l_index
        )
        return (rows, detail_lines)

    def _load_check_spec_path(
        self,
        candidate: Path,
        display_name: str,
        *,
        from_dropdown: bool,
    ) -> None:
        """Shared Check Editor spec loader with inline status & dropdown reset (R-BE.8b/8c)."""
        panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        document = read_change_document(
            str(candidate), self.base_dir, a2l_context=self.current_a2l_data
        )
        if document.has_errors:
            for issue in document.issues:
                self.set_status(
                    f"[{issue.code}] {issue.severity.value}: {issue.message}"
                )
            self.set_status("Check Editor: spec NOT loaded.")
            first = document.issues[0] if document.issues else None
            inline = (
                f"Not loaded: [{first.code}] {first.message}"
                if first is not None
                else "Not loaded: check spec has declaration errors."
            )
            panel.show_status_line(inline)
            if from_dropdown:
                panel.reset_spec_selection()
            return
        if document.kind != "check":
            self.set_status(
                f"Check Editor: {display_name!r} is a kind="
                f"{document.kind!r} document — not a check spec."
            )
            panel.show_status_line(
                f"Not loaded: {display_name} is kind={document.kind!r}, "
                "not a check spec."
            )
            if from_dropdown:
                panel.reset_spec_selection()
            return
        items = [
            {
                "address": entry.address,
                "size": max(1, len(entry.encoded_bytes)),
                "expected": tuple(entry.encoded_bytes),
                "symbol": entry.symbol,
            }
            for entry in document.entries
        ]
        # Inc 6 (R-CHKED.42): the Write-as input takes the bare file name —
        # the listed value would put ``library/`` into it.
        panel.load_spec(items, candidate.name)
        if not from_dropdown:
            panel.reset_spec_selection()
        panel.set_spec_path_text(display_name)
        panel.show_status_line(
            f"Loaded {display_name} ({len(items)} fields)."
        )
        self.set_status(
            f"Check Editor: loaded {display_name!r} "
            f"({len(items)} fields)."
        )

    def on_check_editor_panel_jump_to_address_requested(
        self, event: CheckEditorPanel.JumpToAddressRequested
    ) -> None:
        """Jump from Check Editor to Workspace hex focused on ``event.address`` (R-TB4.8)."""
        event.stop()
        if self.current_file is None:
            self.set_status("Check Editor: load a firmware image before jumping to hex.")
            return
        address = event.address
        if not isinstance(address, int) or isinstance(address, bool) or address < 0:
            return
        self._record_nav_origin("check_editor")
        self.action_show_screen("workspace")
        self.update_hex_view(focus_address=address)

    def on_check_editor_panel_spec_file_selected(
        self, event: CheckEditorPanel.SpecFileSelected
    ) -> None:
        """Load a dropdown-chosen spec into the collector (LLR-009.1 read arm, R-BE.8b)."""
        panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        candidate = self._resolve_listed_file(
            event.filename, self._spec_homes()
        )
        if candidate is None:
            self.set_status(
                f"Check Editor: file {event.filename!r} is outside the "
                "patches folder — not loaded."
            )
            panel.show_status_line(
                f"Not loaded: {event.filename} is outside allowed spec folders."
            )
            panel.reset_spec_selection()
            return
        self._load_check_spec_path(
            candidate, event.filename, from_dropdown=True
        )

    def on_check_editor_panel_spec_path_load_requested(
        self, event: CheckEditorPanel.SpecPathLoadRequested
    ) -> None:
        """Load a check spec from a typed relative or explicit path (R-BE.8c)."""
        panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        raw = event.path_text.strip()
        if not raw:
            msg = "Check Editor: enter a check-spec path to load."
            self.set_status(msg)
            panel.show_status_line(msg)
            return
        resolved_home, refusal = self._resolve_change_input_path(raw)
        if refusal is not None:
            self.set_status(f"Check Editor: {refusal}")
            panel.show_status_line(f"Not loaded: {refusal}")
            return
        if resolved_home is not None:
            candidate: Optional[Path] = resolved_home
        else:
            candidate = deps.resolve_input_path(Path(raw), self.base_dir)
        if candidate is None:
            msg = f"Not loaded: path {raw!r} could not be resolved."
            self.set_status(f"Check Editor: {msg}")
            panel.show_status_line(msg)
            return
        try:
            is_dir = candidate.is_dir()
        except (OSError, ValueError):
            is_dir = False
        if is_dir:
            msg = f"Not loaded: {raw!r} is a directory, not a check-spec file."
            self.set_status(f"Check Editor: {msg}")
            panel.show_status_line(msg)
            return
        self._load_check_spec_path(candidate, raw, from_dropdown=False)

    def on_check_editor_panel_spec_list_refresh_requested(
        self, event: CheckEditorPanel.SpecListRefreshRequested
    ) -> None:
        """Rescan spec homes and update the Check Editor dropdown inline (R-BE.8c)."""
        panel = self.query_one("#check_editor_panel", CheckEditorPanel)
        self._prefill_check_editor()
        panel.show_status_line("Spec list refreshed.")
        self.set_status("Check Editor: spec list refreshed.")

    def _diff_image_source(self, variant_id: Optional[str], raw_path: str) -> ImageSource:
        """
        Summary:
            Build one ``compare_service.ImageSource`` from the panel's raw
            selection — an in-project variant when ``variant_id`` is set, else
            an external path (LLR-005.1). The service does the resolution; this
            only packages the request.

        Args:
            variant_id (Optional[str]): The chosen project variant id, or
                ``None`` to use the external path.
            raw_path (str): The operator-typed external path.

        Returns:
            ImageSource: The packaged source for one comparison side.

        Dependencies:
            Used by:
                - ``on_ab_diff_panel_compare_requested``
        """
        if variant_id is not None:
            return ImageSource(kind=SOURCE_PROJECT_VARIANT, variant_id=variant_id)
        return ImageSource(kind=SOURCE_EXTERNAL, raw_path=raw_path)

    def _diff_sources_identical(self, event: AbDiffPanel.CompareRequested) -> bool:
        """
        Summary:
            Detect an A↔B compare request whose two sides resolve to the same
            on-disk file, which would silently compare the image against
            itself (BUG B7, operator report 2026-10-18): the B path input
            keeps its stale previous value when the OS clipboard paste fails
            silently (see ``OsClipboardInput.action_paste``), so the request
            arrives with the A path on both sides. The parse/compare itself
            has no cache — this stale-input routing is the whole bug.

        Args:
            event (AbDiffPanel.CompareRequested): The raw image-pair selection.

        Returns:
            bool: ``True`` when both sides are the same file: identical raw
            strings, or two external paths that both resolve through
            ``resolve_input_path`` to the same file. Variant-vs-variant with
            the same id also counts; anything else (including an
            unresolvable side, which the service will refuse named) is
            ``False``.

        Data Flow:
            - Same variant id on both selects → identical.
            - Mixed kinds (variant vs external) → never identical.
            - External/external: identical raw strings → identical; otherwise
              resolve both against ``self.base_dir`` with the same
              ``resolve_input_path`` the compare flow uses and compare.

        Dependencies:
            Uses:
                - ``resolve_input_path``
            Used by:
                - ``_apply_compare_request`` (early guard)
        """
        if event.variant_a is not None or event.variant_b is not None:
            return (
                event.variant_a is not None
                and event.variant_a == event.variant_b
            )
        raw_a = (event.path_a or "").strip()
        raw_b = (event.path_b or "").strip()
        # Empty-on-both-sides is NOT "the same file" — it is "no file at
        # all", and the service's own refusal names the empty side. Routing
        # it here would replace that named diagnostic with a misleading
        # same-file message (caught by the diff suites driving the shipped
        # button with untouched inputs).
        if raw_a and raw_a == raw_b:
            return True
        if not raw_a or not raw_b:
            return False
        resolved_a = deps.resolve_input_path(Path(raw_a), self.base_dir)
        resolved_b = deps.resolve_input_path(Path(raw_b), self.base_dir)
        return (
            resolved_a is not None
            and resolved_b is not None
            and resolved_a == resolved_b
        )

    def on_ab_diff_panel_sources_changed(
        self, _event: AbDiffPanel.SourcesChanged
    ) -> None:
        """Clear cached comparison result when A/B sources change (R-BE.12)."""
        self._diff_last_result = None

    async def on_ab_diff_panel_compare_requested(
        self, event: AbDiffPanel.CompareRequested
    ) -> None:
        """Run a compare request and mark its completion (batch-78 Inc-2 F7).

        Summary:
            Thin wrapper around :meth:`_apply_compare_request` whose only job is
            to bump :attr:`_diff_compare_generation` in a ``finally``, so the
            completion signal is TOTAL — it fires on the refusal branch, the
            load-failure branch, the success branch and on an exception. A
            signal that only fires on the happy path turns a refusal into a
            hang, and an exception into a hang, which is strictly worse than
            the race it was added to remove.

        Dependencies:
            Used by:
                - Textual message dispatch for ``AbDiffPanel``
        """
        try:
            await self._apply_compare_request(event)
        finally:
            self._diff_compare_generation += 1

    async def _apply_compare_request(
        self, event: AbDiffPanel.CompareRequested
    ) -> None:
        """
        Summary:
            Route an A↔B compare request exclusively through
            ``compare_service.compare_images`` (LLR-005.1) and feed the result
            back to the panel; a refused comparison surfaces its diagnostic in
            the panel status and the screen keeps running (LLR-005.3). The app
            computes no run classification or coverage itself.

        Args:
            event (AbDiffPanel.CompareRequested): The raw image-pair selection
                the panel posted (variant id or external path per side).

        Returns:
            None

        Data Flow:
            - Package each side as an ``ImageSource`` (``_diff_image_source``).
            - Call ``compare_images`` with the active project's variant set and
              shared A2L/MAC context; never the TUI snapshot for the images.
            - Refused -> ``panel.set_status`` with the joined diagnostics.
            - Otherwise re-parse the two maps for display via the service-
              returned result is run-only; the panel renders runs + windows.

        Dependencies:
            Uses:
                - ``compare_images`` / ``_diff_image_source``
                - ``AbDiffPanel.render_comparison`` / ``set_status``
            Used by:
                - Textual message dispatch for ``AbDiffPanel``
        """
        panel = self.query_one("#ab_diff_panel", AbDiffPanel)
        # R-BE.12: clear any stale prior comparison at request entry so a
        # refused or failed compare can never let Report emit prior results.
        self._diff_last_result = None
        panel.invalidate_comparison()
        # BUG B7 guard (operator report 2026-10-18): a silently failed OS
        # clipboard paste leaves the B path input with its stale previous
        # value, so the request arrives as A-vs-A and the operator reads it
        # as "only one file was ever loaded". Refuse before any compare work
        # and name the likely cause instead of comparing a file to itself.
        if self._diff_sources_identical(event):
            panel.set_status(
                "Compare refused: both sides are the same file — the B path "
                "was not updated (clipboard paste failed?)",
                "sev-error",
            )
            return
        loaded = self.current_file
        mac_records = loaded.mac_records if loaded is not None else None
        src_a = self._diff_image_source(event.variant_a, event.path_a)
        src_b = self._diff_image_source(event.variant_b, event.path_b)
        variant_set = self._variant_set
        base_dir = self.base_dir
        a2l_data = self.current_a2l_data
        panel._compare_seq += 1
        seq = panel._compare_seq
        panel.set_status("Comparing images...", "sev-info")
        try:
            result = await asyncio.to_thread(
                deps.compare_images,
                src_a,
                src_b,
                variant_set=variant_set,
                base_dir=base_dir,
                a2l_data=a2l_data,
                mac_records=mac_records,
            )
        except Exception as exc:  # noqa: BLE001 — UI isolation boundary
            if panel.is_mounted and panel._compare_seq == seq:
                panel.set_status(
                    f"Compare failed: {type(exc).__name__}",
                    "sev-error",
                )
            return
        if not panel.is_mounted or panel._compare_seq != seq:
            return
        if result.refused:
            panel.set_status(
                "Compare refused: " + "; ".join(result.diagnostics),
                "sev-error",
            )
            return
        try:
            mem_map_a, mem_map_b, failed_sides = await asyncio.to_thread(
                self._diff_load_maps, result
            )
        except Exception as exc:  # noqa: BLE001 — UI isolation boundary
            if panel.is_mounted and panel._compare_seq == seq:
                panel.set_status(
                    f"Compare failed: {type(exc).__name__}",
                    "sev-error",
                )
            return
        if not panel.is_mounted or panel._compare_seq != seq:
            return
        runs = [(run.start, run.end, run.kind) for run in result.runs]
        usage_a = result.notes.get("image_a")
        usage_b = result.notes.get("image_b")
        # AWAITED: `render_comparison` is a coroutine as of batch-78 Inc-2 —
        # the run list's rows are widgets and their removal must complete
        # before the next set mounts (review F1).
        await panel.render_comparison(
            runs,
            mem_map_a,
            mem_map_b,
            usage_a.summary if usage_a is not None else "none",
            usage_b.summary if usage_b is not None else "none",
        )
        if not panel.is_mounted or panel._compare_seq != seq:
            return
        if failed_sides:
            # R-BE.12 / R-E3-3: block Report via panel.invalidate_comparison()
            # while retaining ``self._diff_last_result = result`` below for
            # AT-016.2 diagnostics inspection.
            panel.invalidate_comparison()
            panel.set_status(
                f"Compare failed: {', '.join(failed_sides)} loaded no image "
                "(file has content but no valid records).",
                "sev-error",
            )
        else:
            panel.set_status(
                f"Compared {result.image_a.label} vs {result.image_b.label}: "
                f"{len(result.runs)} runs.",
                "sev-ok",
            )
        self._diff_last_result = result

    def _diff_load_maps(self, result) -> tuple[dict, dict, list[str]]:
        """
        Summary:
            Re-load the two compared images' memory maps for the on-screen hex
            windows and the report (LLR-005.2 / LLR-005.4), and detect a
            per-side load failure so the caller can surface an honest
            diagnostic instead of a silent clean compare (LLR-016.1). The
            comparison service returns runs but not the maps; the panel and the
            report generator both need the raw bytes, so this re-parses by path
            through the existing headless loaders.

            A side is a load failure when its source file has content on disk
            yet re-parses to an empty memory map (every record rejected, the
            collect-don't-abort degenerate case the service does not refuse),
            or the re-parse raises for a non-empty source. A legitimately small
            but valid image maps ≥1 byte and is NOT a failure.

        Args:
            result (ComparisonResult): The completed comparison.

        Returns:
            tuple[dict, dict, list[str]]: ``(mem_map_a, mem_map_b,
            failed_sides)`` where the two maps feed the hex windows unchanged
            (an unreadable image still yields an empty map — non-fatal) and
            ``failed_sides`` carries the human label of each side that loaded no
            image, out-of-band from the maps tuple the report path consumes.

        Data Flow:
            - Re-parse each side's path through ``build_loaded_s19`` /
              ``build_loaded_hex``; a raised parse becomes an empty map.
            - A non-empty source path whose map is empty is appended to
              ``failed_sides`` by its ``image.label``.

        Dependencies:
            Uses:
                - ``build_loaded_s19`` / ``build_loaded_hex``
            Used by:
                - ``on_ab_diff_panel_compare_requested``
        """
        def _load(image) -> dict:
            if not image.path:
                return {}
            path = Path(image.path)
            try:
                if path.suffix.lower() in (".hex", ".ihex"):
                    return build_loaded_hex(path, deps.IntelHexFile(str(path)), None, None).mem_map
                return deps.build_loaded_s19(path, S19File(str(path)), None, None).mem_map
            except Exception:  # noqa: BLE001 — display-side, non-fatal
                return {}

        def _source_has_content(image) -> bool:
            if not image.path:
                return False
            try:
                return Path(image.path).stat().st_size > 0
            except OSError:
                return False

        mem_map_a = _load(result.image_a)
        mem_map_b = _load(result.image_b)
        failed_sides: list[str] = []
        for image, mem_map in ((result.image_a, mem_map_a), (result.image_b, mem_map_b)):
            if not mem_map and _source_has_content(image):
                failed_sides.append(image.label or str(image.path))
        return mem_map_a, mem_map_b, failed_sides

    def on_ab_diff_panel_check_file_selected(
        self, event: AbDiffPanel.CheckFileSelected
    ) -> None:
        """Load a check spec for the diff report addendum (LLR-010.1/.2).

        Summary:
            The operator picked a file from the check-spec dropdown. The
            blank pick (``""``) clears the stashed spec — the next report
            emits no addendum. A concrete pick resolves against the spec
            homes (``_spec_homes``) through the pick guard shared with the
            patch editor's change-file handler (``_resolve_listed_file``)
            and reads through the shipped
            ``read_change_document`` seam. Only a clean ``kind="check"``
            document is stashed for the report; a failing read surfaces its
            collected issues (never silently loaded) and a non-check
            document is refused with its kind named — patch files stay
            listed and loadable, but they add no check addendum (the kind
            gate is the enforcement, LLR-009.3's sibling ruling).
        """
        panel = self.query_one("#ab_diff_panel", AbDiffPanel)
        if not event.filename:
            self._diff_check_spec = None
            self._diff_check_spec_name = ""
            panel.set_status("Check spec: none — the report gains no addendum.")
            return
        candidate = self._resolve_listed_file(
            event.filename, self._spec_homes()
        )
        if candidate is None:
            self._diff_check_spec = None
            self._diff_check_spec_name = ""
            panel.set_status(
                f"Check spec: {event.filename!r} is outside the patches "
                "folder — not loaded.",
                "sev-warning",
            )
            return
        document = read_change_document(
            str(candidate), self.base_dir, a2l_context=self.current_a2l_data
        )
        if document.has_errors:
            self._diff_check_spec = None
            self._diff_check_spec_name = ""
            messages = "; ".join(
                f"[{issue.code}] {issue.severity.value}: {issue.message}"
                for issue in document.issues[:3]
            )
            panel.set_status(
                f"Check spec not loaded — {messages}", "sev-warning"
            )
            return
        if document.kind != "check":
            self._diff_check_spec = None
            self._diff_check_spec_name = ""
            panel.set_status(
                f"Check spec: {event.filename!r} is a kind="
                f"{document.kind!r} document, not a check spec — the report "
                "gains no addendum.",
                "sev-warning",
            )
            return
        self._diff_check_spec = document
        self._diff_check_spec_name = event.filename
        panel.set_status(
            f"Check spec {event.filename!r} loaded — {len(document.entries)} "
            "declared field(s) will ride the report."
        )

    def on_ab_diff_panel_report_requested(
        self, event: AbDiffPanel.ReportRequested
    ) -> None:
        """
        Summary:
            Generate the diff report (Markdown + HTML) exclusively through
            ``diff_report_service`` (LLR-005.1) and surface the written
            path(s) — or the refusal diagnostic — in the panel status
            (LLR-005.4). The app computes no report content itself.

        Args:
            event (AbDiffPanel.ReportRequested): The operator-typed no-project
                destination directory (ignored when a project is active).

        Returns:
            None

        Data Flow:
            - Guard: no completed comparison -> one status line, no write.
            - Build the annotation inputs (enriched A2L tags + project MAC).
            - Call both generators with the project ``reports/`` dir, or the
              operator destination when no project is active (G-8).
            - Both written -> status with both paths; either refused -> the
              refusal diagnostic; the screen keeps running.

        Dependencies:
            Uses:
                - ``generate_diff_report`` / ``generate_diff_report_html``
                - ``AbDiffPanel.set_status``
            Used by:
                - Textual message dispatch for ``AbDiffPanel``
        """
        panel = self.query_one("#ab_diff_panel", AbDiffPanel)
        result = getattr(self, "_diff_last_result", None)
        if result is None or not panel.has_comparison():
            panel.set_status("No comparison yet — press Compare first.", "sev-warning")
            return
        project_dir = self._active_project_dir()
        dest_input = event.dest_input if project_dir is None else None
        loaded = self.current_file
        mac_records = loaded.mac_records if loaded is not None else None
        a2l_tags = self._compute_a2l_enriched_tags() or None
        kwargs = dict(
            mem_map_a=panel.mem_map_a,
            mem_map_b=panel.mem_map_b,
            project_dir=project_dir,
            dest_input=dest_input,
            a2l_records=a2l_tags,
            a2l_data=self.current_a2l_data,
            mac_records=mac_records,
            # batch-94 (LLR-010.2): the stashed check spec rides the report
            # as the ``## Checks`` addendum; ``None`` (the default) leaves
            # the emitted report byte-identical to the pre-batch-94 form.
            check_spec=self._diff_check_spec,
            check_spec_name=self._diff_check_spec_name,
        )
        # batch-95 inc-004b (LLR-143.2): when image B is a product of the last
        # flow run, the A2B diff must reference ALL the flow's changes — the
        # run's own record (change_records + named refusals) rides the kwargs
        # as the flow-change census. A B from anywhere else leaves the report
        # byte-identical to the shipped output.
        last_flow_run = getattr(self, "_last_flow_run", None)
        image_b_path = getattr(result.image_b, "path", None) if result else None
        if last_flow_run is not None and image_b_path:
            written = {
                Path(p).resolve() for p in last_flow_run.written_paths
            }
            if Path(image_b_path).resolve() in written and (
                last_flow_run.change_records or last_flow_run.refusals
            ):
                kwargs["flow_changes"] = flow_change_attribution(last_flow_run)
        diff_source = (
            project_dir.name if project_dir is not None else (dest_input or "-")
        )
        # N5 (batch-68): BOTH generators used to run here, on the UI event
        # loop, back to back — the diff path was the worst freeze in the app
        # because it pays the cost twice. Everything above stays on the UI
        # thread (widget reads + the "no comparison yet" early return).
        gen = self._busy_begin_action("diff_report")
        self._start_diff_report_worker(panel, result, kwargs, diff_source, gen=gen)

    def _apply_diff_regime(self, width: int, height: int) -> None:
        """
        Summary:
            Hand the terminal size to the A2B diff panel so it can select
            HLR-124's width/height regime. The threshold arithmetic and the
            constants live in ``AbDiffPanel`` (LLR-124.1) — this is the
            delivery of the two integers, deliberately kept out of the panel's
            own event surface because the panel's ``Resize`` reports the
            PANEL's size, and the regime constants are TERMINAL dimensions.

        Args:
            width (int): Terminal width in columns.
            height (int): Terminal height in rows.

        Returns:
            None

        Data Flow:
            - ``on_resize`` -> ``AbDiffPanel.apply_regime`` -> a CSS class on
              ``#ab_diff_panel``.

        Dependencies:
            Used by:
                - ``on_resize``
        """
        self.query_one("#ab_diff_panel", AbDiffPanel).apply_regime(width, height)

    # ------------------------------------------------------------------
    # Compare Hub mode switching & MAC Compare (Wave 1 Inc 1.2, M3)
    # ------------------------------------------------------------------

    def _set_diff_hub_mode(self, mode: str) -> None:
        """
        Summary:
            Switch the Rail #7 Compare Hub between ``images``, ``a2l``, and
            ``mac`` panes without touching ``AbDiffPanel``'s DOM identity.

        Args:
            mode (str): Target Compare Hub mode (``"images"`` | ``"a2l"`` |
                ``"mac"``). Unknown modes are ignored.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Updates :class:`DiffHubHeader` active chip state.
            - Toggles ``.hidden`` across ``#ab_diff_panel``,
              ``#a2l_compare_panel``, and ``#mac_compare_panel``.
            - When entering ``a2l``, prefills A2L A with the currently loaded
              A2L file path if blank.
            - When entering ``mac``, prefills MAC A with the currently loaded
              MAC file path if blank.

        Dependencies:
            Uses:
                - ``DiffHubHeader.set_active_mode``
                - ``A2lComparePanel.prefill_path_a``
                - ``MacComparePanel.prefill_path_a``
            Used by:
                - :meth:`on_diff_hub_header_mode_selected`

        Example:
            >>> # app._set_diff_hub_mode("mac")
        """
        mode_targets = {
            "images": "#ab_diff_panel",
            "a2l": "#a2l_compare_panel",
            "mac": "#mac_compare_panel",
            "full_cal": "#full_cal_compare_panel",
        }
        if mode not in mode_targets:
            return
        self._diff_hub_mode = mode
        try:
            self.query_one("#diff_hub_header", DiffHubHeader).set_active_mode(mode)
        except Exception:
            pass
        for key, selector in mode_targets.items():
            try:
                self.query_one(selector).set_class(key != mode, "hidden")
            except Exception:
                pass
        self._sync_compare_hub_prefills()
        sync_menu = getattr(self, "_sync_top_menu", None)
        if callable(sync_menu):
            sync_menu()

    def _sync_compare_hub_prefills(self) -> None:
        """Keep auto-prefilled Compare Hub Set A / Path A inputs aligned with live artifacts."""
        loaded = self.current_file
        img_path = (
            getattr(loaded, "path", None)
            if loaded is not None and getattr(loaded, "file_type", None) in {"s19", "hex"}
            else None
        )
        a2l_path = (
            getattr(loaded, "a2l_path", None) if loaded is not None else None
        ) or getattr(self, "current_a2l_path", None)
        mac_path = getattr(loaded, "mac_path", None) if loaded is not None else None
        try:
            self.query_one("#a2l_compare_panel", A2lComparePanel).prefill_path_a(
                str(a2l_path) if a2l_path else None
            )
        except Exception:
            pass
        try:
            self.query_one("#mac_compare_panel", MacComparePanel).prefill_path_a(
                str(mac_path) if mac_path else None
            )
        except Exception:
            pass
        try:
            self.query_one("#full_cal_compare_panel", FullCalComparePanel).prefill_set_a(
                img_path=str(img_path) if img_path else None,
                a2l_path=str(a2l_path) if a2l_path else None,
                mac_path=str(mac_path) if mac_path else None,
            )
        except Exception:
            pass

    def on_diff_hub_header_mode_selected(
        self, event: DiffHubHeader.ModeSelected
    ) -> None:
        """Route a Compare Hub mode-chip click to :meth:`_set_diff_hub_mode`."""
        self._set_diff_hub_mode(event.mode)

    def on_mac_compare_panel_compare_requested(
        self, event: MacComparePanel.CompareRequested
    ) -> None:
        """
        Summary:
            Run a MAC comparison exclusively through
            :func:`mac_compare_service.compare_mac_files` and hand the result
            back to :class:`MacComparePanel`.

        Args:
            event (MacComparePanel.CompareRequested): Operator-supplied MAC A
                and MAC B paths.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Pulls optional loaded A2L tags and firmware ranges for
              cross-check context.
            - Calls ``compare_mac_files``; refused results render their
              diagnostics via ``set_status`` without replacing any prior valid
              comparison; accepted results stash ``_mac_diff_last_result`` and
              update the M3 tables.

        Dependencies:
            Uses:
                - ``compare_mac_files``
                - ``MacComparePanel.render_comparison`` / ``set_status``
            Used by:
                - Textual message dispatch for ``MacComparePanel``

        Example:
            >>> # triggered by Compare button inside #mac_compare_panel
        """
        panel = self.query_one("#mac_compare_panel", MacComparePanel)
        loaded = self.current_file
        image_ranges = loaded.ranges if loaded is not None and loaded.ranges else None
        a2l_tags = self._compute_a2l_enriched_tags() or None
        result = compare_mac_files(
            event.path_a,
            event.path_b,
            base_dir=self.base_dir,
            a2l_tags=a2l_tags,
            image_ranges=image_ranges,
        )
        if result.refused:
            detail = "; ".join(result.diagnostics) or "MAC comparison refused."
            panel.set_status(f"MAC compare refused: {detail}", "sev-warning")
            return
        self._mac_diff_last_result = result
        panel.render_comparison(result)

    def on_mac_compare_panel_report_requested(
        self, event: MacComparePanel.ReportRequested
    ) -> None:
        """
        Summary:
            Export detailed Markdown and self-contained HTML MAC comparison
            reports via :mod:`artifact_diff_report_service`.

        Args:
            event (MacComparePanel.ReportRequested): Optional explicit
                destination directory when no project is active.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Refuses cleanly if no completed MAC comparison exists.
            - Writes both ``.md`` and ``.html`` reports to
              ``<project_dir>/reports/`` or ``event.dest_input``.
            - Logs metadata-only event via ``_log_report_event`` (never body)
              and surfaces full written paths in ``MacComparePanel.set_status``.

        Dependencies:
            Uses:
                - ``generate_mac_diff_report``
                - ``generate_mac_diff_report_html``
            Used by:
                - Textual message dispatch for ``MacComparePanel``

        Example:
            >>> # triggered by Report button inside #mac_compare_panel
        """
        panel = self.query_one("#mac_compare_panel", MacComparePanel)
        result = getattr(self, "_mac_diff_last_result", None)
        if result is None or not panel.has_comparison():
            panel.set_status("No MAC comparison yet — press Compare first.", "sev-warning")
            return
        project_dir = self._active_project_dir()
        dest_input = event.dest_input if project_dir is None else None
        source_tag = f"{result.mac_a.label}|{result.mac_b.label}"
        try:
            md_out = generate_mac_diff_report(
                result, project_dir=project_dir, dest_input=dest_input
            )
            html_out = generate_mac_diff_report_html(
                result, project_dir=project_dir, dest_input=dest_input
            )
        except Exception as exc:  # noqa: BLE001 — UI isolation boundary
            panel.set_status(f"MAC report failed: {exc}", "sev-error")
            self._log_report_event(
                "mac-diff", source_tag, "-", f"failed: {type(exc).__name__}", ok=False
            )
            return
        if md_out.refused or html_out.refused or md_out.path is None or html_out.path is None:
            reasons = "; ".join(md_out.diagnostics or html_out.diagnostics) or "refused"
            panel.set_status(f"MAC report refused: {reasons}", "sev-warning")
            self._log_report_event("mac-diff", source_tag, "-", "refused", ok=False)
            return
        written_text = f"{md_out.path} | {html_out.path}"
        self._log_report_event("mac-diff", source_tag, written_text, "ok", ok=True)
        panel.set_status(f"MAC reports written: {written_text}", "sev-ok")

    def on_mac_compare_panel_copy_requested(
        self, event: MacComparePanel.CopyRequested
    ) -> None:
        """Route a MAC Compare row copy through the app's cross-platform clipboard path."""
        self.copy_to_clipboard(event.text)

    def on_a2l_compare_panel_compare_requested(
        self, event: A2lComparePanel.CompareRequested
    ) -> None:
        """
        Summary:
            Run an A2L comparison exclusively through
            :func:`a2l_compare_service.compare_a2l_files` and hand the result
            back to :class:`A2lComparePanel`.

        Args:
            event (A2lComparePanel.CompareRequested): Operator-supplied A2L A
                and A2L B paths.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Calls ``compare_a2l_files`` with ``base_dir=self.base_dir``.
            - Refused results report their diagnostics via ``panel.set_status``
              without clearing any prior valid comparison; accepted results
              stash ``self._a2l_diff_last_result`` and update the A3 map,
              picker table, and dual mirrors.

        Dependencies:
            Uses:
                - ``compare_a2l_files``
                - ``A2lComparePanel.render_comparison`` / ``set_status``
            Used by:
                - Textual message dispatch for ``A2lComparePanel``

        Example:
            >>> # triggered by Compare button inside #a2l_compare_panel
        """
        panel = self.query_one("#a2l_compare_panel", A2lComparePanel)
        result = compare_a2l_files(
            event.path_a,
            event.path_b,
            base_dir=self.base_dir,
        )
        if result.refused:
            detail = "; ".join(result.diagnostics) or "A2L comparison refused."
            panel.set_status(f"A2L compare refused: {detail}", "sev-warning")
            return
        self._a2l_diff_last_result = result
        panel.render_comparison(result)

    def on_a2l_compare_panel_report_requested(
        self, event: A2lComparePanel.ReportRequested
    ) -> None:
        """
        Summary:
            Export detailed Markdown and self-contained HTML A2L comparison
            reports via :mod:`artifact_diff_report_service`.

        Args:
            event (A2lComparePanel.ReportRequested): Optional explicit
                destination directory when no project is active.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Refuses cleanly if no completed A2L comparison exists.
            - Writes both ``.md`` and ``.html`` reports to
              ``<project_dir>/reports/`` or ``event.dest_input``.
            - Logs metadata-only event via ``_log_report_event`` (never body)
              and surfaces full written paths in ``A2lComparePanel.set_status``.

        Dependencies:
            Uses:
                - ``generate_a2l_diff_report``
                - ``generate_a2l_diff_report_html``
                - ``S19TuiApp._log_report_event``
            Used by:
                - Textual message dispatch for ``A2lComparePanel``

        Example:
            >>> # triggered by Report button inside #a2l_compare_panel
        """
        panel = self.query_one("#a2l_compare_panel", A2lComparePanel)
        result = getattr(self, "_a2l_diff_last_result", None)
        if result is None or not panel.has_comparison():
            panel.set_status("No A2L comparison yet — press Compare first.", "sev-warning")
            return
        project_dir = self._active_project_dir()
        dest_input = event.dest_input if project_dir is None else None
        source_tag = f"{result.a2l_a.label}|{result.a2l_b.label}"
        try:
            md_out = generate_a2l_diff_report(
                result, project_dir=project_dir, dest_input=dest_input
            )
            html_out = generate_a2l_diff_report_html(
                result, project_dir=project_dir, dest_input=dest_input
            )
        except Exception as exc:  # noqa: BLE001 — UI isolation boundary
            panel.set_status(f"A2L report failed: {exc}", "sev-error")
            self._log_report_event(
                "a2l-diff", source_tag, "-", f"failed: {type(exc).__name__}", ok=False
            )
            return
        if md_out.refused or html_out.refused or md_out.path is None or html_out.path is None:
            reasons = "; ".join(md_out.diagnostics or html_out.diagnostics) or "refused"
            panel.set_status(f"A2L report refused: {reasons}", "sev-warning")
            self._log_report_event("a2l-diff", source_tag, "-", "refused", ok=False)
            return
        written_text = f"{md_out.path} | {html_out.path}"
        self._log_report_event("a2l-diff", source_tag, written_text, "ok", ok=True)
        panel.set_status(f"A2L reports written: {written_text}", "sev-ok")

    def on_a2l_compare_panel_copy_requested(
        self, event: A2lComparePanel.CopyRequested
    ) -> None:
        """
        Summary:
            Route an A2L Compare row copy through the app's cross-platform
            clipboard path.

        Args:
            event (A2lComparePanel.CopyRequested): Tab-separated row payload.

        Returns:
            None

        Raises:
            None

        Data Flow:
            - Delegates directly to ``self.copy_to_clipboard(event.text)``.

        Dependencies:
            Uses:
                - ``S19TuiApp.copy_to_clipboard``
            Used by:
                - Textual message dispatch for ``A2lComparePanel``

        Example:
            >>> # triggered by Copy row button or ctrl+c inside #a2l_compare_panel
        """
        self.copy_to_clipboard(event.text)

    # ------------------------------------------------------------------
    # Full Calibration Set Compare C2 Workbench (R-FULL-CMP.19..22)
    # ------------------------------------------------------------------

    def on_full_cal_compare_panel_compare_requested(
        self, event: FullCalComparePanel.CompareRequested
    ) -> None:
        """Execute headless full calibration comparison off the UI thread (R-TB3.7)."""
        panel = self.query_one("#full_cal_compare_panel", FullCalComparePanel)
        spec_a = CalibrationSetSpec(
            image_path=event.img_a,
            a2l_path=event.a2l_a,
            mac_path=event.mac_a or None,
        )
        spec_b = CalibrationSetSpec(
            image_path=event.img_b,
            a2l_path=event.a2l_b,
            mac_path=event.mac_b or None,
        )
        base_dir = self.base_dir
        panel._compare_seq += 1
        seq = panel._compare_seq
        panel.set_status("Comparing calibration sets...", "sev-info")

        async def _run_fcc_compare() -> None:
            try:
                result = await asyncio.to_thread(
                    compare_full_calibration_sets,
                    spec_a,
                    spec_b,
                    base_dir=base_dir,
                )
            except Exception as exc:  # noqa: BLE001 — UI isolation boundary
                if panel.is_mounted and panel._compare_seq == seq:
                    panel.set_status(
                        f"Full Cal compare failed: {type(exc).__name__}",
                        "sev-error",
                    )
                return
            if not panel.is_mounted or panel._compare_seq != seq:
                return
            if result.refused:
                detail = "; ".join(result.diagnostics) or "Full calibration compare refused."
                panel.set_status(f"Full Cal compare refused: {detail}", "sev-warning")
                return
            self._full_cal_compare_last_result = result
            panel.render_comparison(result)

        self.run_worker(_run_fcc_compare(), exclusive=True, group="fcc_compare")

    def on_full_cal_compare_panel_export_patch_requested(
        self, event: FullCalComparePanel.ExportPatchRequested
    ) -> None:
        """Export selected deltas to target-A2L-validated Patch JSON (+ optional Funnel)."""
        panel = self.query_one("#full_cal_compare_panel", FullCalComparePanel)
        result = getattr(self, "_full_cal_compare_last_result", None)
        if result is None or not panel.has_comparison():
            panel.set_status("No Full Calibration comparison yet — press Compare first.", "sev-warning")
            return
        syms = tuple(event.selected_symbols)
        funnel_bindings: dict[str, str] = {}
        raw_var = event.funnel_var.strip()
        if raw_var and syms:
            if len(syms) == 1:
                funnel_bindings[syms[0]] = raw_var
            else:
                for idx, sym in enumerate(syms, 1):
                    funnel_bindings[sym] = f"{raw_var}_{idx}"[:32]
        out = export_compare_deltas_to_patch_json(
            result,
            direction=event.direction,
            selected_symbols=syms or None,
            addressing="symbol",
            funnel_bindings=funnel_bindings or None,
            file_name=event.file_name,
            base_dir=self.base_dir,
        )
        if not out.ok or out.written_path is None:
            detail = "; ".join(out.diagnostics) or "Patch JSON export refused."
            panel.set_status(f"Export refused: {detail}", "sev-error")
            return
        panel.set_exported_patch(str(out.written_path), out.funnel_snippet)

    def on_full_cal_compare_panel_open_patch_requested(
        self, event: FullCalComparePanel.OpenPatchRequested
    ) -> None:
        """1-click handoff: switch to Patch Editor and load the exported delta Patch JSON."""
        self.action_show_screen("patch")
        set_cdfx = getattr(self, "_set_patch_cdfx_mode", None)
        if callable(set_cdfx):
            try:
                set_cdfx(False)
            except Exception:
                pass
        try:
            patch_panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
            loader = getattr(self, "_patch_editor_load", None)
            if callable(loader):
                loader(patch_panel, event.written_path)
        except Exception:
            pass
        sync_menu = getattr(self, "_sync_top_menu", None)
        if callable(sync_menu):
            sync_menu()

    def on_full_cal_compare_panel_report_requested(
        self, event: FullCalComparePanel.ReportRequested
    ) -> None:
        """Export Markdown + Option H2 Print-First Release Dossier HTML off UI thread."""
        panel = self.query_one("#full_cal_compare_panel", FullCalComparePanel)
        result = getattr(self, "_full_cal_compare_last_result", None)
        if result is None or not panel.has_comparison():
            panel.set_status("No Full Calibration comparison yet — press Compare first.", "sev-warning")
            return
        project_dir = self._active_project_dir()
        dest_input = event.dest_input if project_dir is None else None
        source_tag = f"{result.set_a.label}|{result.set_b.label}"
        if project_dir is None and not (dest_input and dest_input.strip()):
            try:
                panel.query_one("#fcc_report_dest").focus()
            except Exception:
                pass
            panel.set_status(
                "Full Cal report refused: enter Report folder (focused below) or open a project, then press H2 Report.",
                "sev-warning",
            )
            self._log_report_event("full-cal-compare", source_tag, "-", "refused", ok=False)
            return
        panel.set_status("Generating Full Cal H2 reports...", "sev-info")

        def _generate_pair():
            md_out = generate_full_cal_compare_report(
                result, project_dir=project_dir, dest_input=dest_input
            )
            if md_out.refused or md_out.path is None:
                return md_out, None
            try:
                html_out = generate_full_cal_compare_report_html(
                    result, project_dir=project_dir, dest_input=dest_input
                )
            except Exception:
                _remove_orphan_report(Path(md_out.path))
                raise
            if html_out.refused or html_out.path is None:
                _remove_orphan_report(Path(md_out.path))
            return md_out, html_out

        async def _run_fcc_report() -> None:
            try:
                md_out, html_out = await asyncio.to_thread(_generate_pair)
            except Exception as exc:  # noqa: BLE001 — UI isolation boundary
                if panel.is_mounted:
                    panel.set_status(f"Full Cal report failed: {type(exc).__name__}", "sev-error")
                self._log_report_event(
                    "full-cal-compare", source_tag, "-", f"failed: {type(exc).__name__}", ok=False
                )
                return
            if not panel.is_mounted:
                return
            if (
                md_out.refused
                or md_out.path is None
                or html_out is None
                or html_out.refused
                or html_out.path is None
            ):
                reasons = "; ".join(
                    (md_out.diagnostics or ())
                    + ((html_out.diagnostics or ()) if html_out is not None else ())
                ) or "refused"
                panel.set_status(f"Full Cal report refused: {reasons}", "sev-warning")
                self._log_report_event("full-cal-compare", source_tag, "-", "refused", ok=False)
                return
            written_text = f"{md_out.path} | {html_out.path}"
            self._log_report_event("full-cal-compare", source_tag, written_text, "ok", ok=True)
            panel.set_status(f"Full Cal H2 reports written: {written_text}", "sev-ok")

        self.run_worker(_run_fcc_report(), exclusive=True, group="fcc_report")

    def on_full_cal_compare_panel_copy_requested(
        self, event: FullCalComparePanel.CopyRequested
    ) -> None:
        """Delegate active Full Calibration row copy to cross-platform clipboard."""
        self.copy_to_clipboard(event.text)
