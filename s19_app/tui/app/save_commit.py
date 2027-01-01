"""s19_app.tui.app.save_commit — S19TuiApp mixin: save_commit (moved verbatim from s19_app/tui/app.py at 4f721985)."""
from __future__ import annotations

from dataclasses import dataclass, replace
import copy
from pathlib import Path, PurePosixPath
import shutil
import time
from datetime import timezone
from typing import Callable, Mapping, Optional, Sequence, Tuple
from textual import work
from textual.widgets import TextArea
from ..changes import VerifyResult
from ...utils import safe_text
from ..changes.io import DUMMY_CHANGESET_TEXT
from ..changes.model import ChangeDocument, ChangeSummary
from ..models import ProjectVariantSet
from ..screens import SavePreview, SaveProjectPayload
from ..screens_directionb import PatchEditorPanel
from ..services.change_service import save_back_status_suffix
from ..services.report_addendum import DeclaredRegion
from ..services.manifest_writer import (
    ManifestVerifyResult,
    MANIFEST_VERIFIED,
    project_file_records,
)
from ..services.project_gather_service import (
    GATHER_DOCUMENT_NOT_RECORDED,
    PLAN_ROLE_CARRIED,
    PLAN_ROLE_DOCUMENT,
    PLAN_ROLE_MANIFEST,
    PLAN_TARGET_MERGE,
    PROJECT_HOME_NAMES,
    SavePlan,
    classify_active_document,
    document_home_for_kind,
    PAINTED_NAME_LIMIT,
    painted_names,
)
from ..services.variant_execution_service import (
    PROJECT_MANIFEST_NAME,
    _ISSUE_ENTRY,
    _ISSUE_KEY,
    _KEY_ACTIVE_DOCUMENT,
    DerivedFrom,
    is_active_document_form,
    manifest_keep_reason,
)
from ..workspace import (
    _guarded_destination,
    _path_traverses_reparse_point,
    PROJECT_PRIMARY_DATA_EXTENSIONS,
    PlacementResult,
    WORKAREA_DIRNAME,
    WORKAREA_PATCHES,
    WORKAREA_TEMPLATES,
    WorkareaContainmentError,
    WorkareaPlacementError,
    build_variant_set,
    is_windows_device_name,
)
from . import deps
from .shared import (_PreparedSave, _DOCUMENT_IN_HOME)
from .shared_io import (_plan_row_mismatch)


@dataclass(frozen=True)
class SaveImageInput:
    """Inc 12b (S-b): the image emit's inputs, read from the session on the
    main thread (LLR-177.1e / .1i). The worker never writes ``summary``."""

    derived: Mapping[int, int]
    ranges: tuple[tuple[int, int], ...]
    file_type: str
    s0_header: Optional[bytes]
    source_path: Path
    summary: Optional[ChangeSummary]
    applied: tuple[int, ...]
    not_applied: tuple[int, ...]


@dataclass(frozen=True)
class SaveRequest:
    """Inc 12b (S-b): the Save worker's immutable request (LLR-177.1e)."""

    prepared: _PreparedSave
    payload: SaveProjectPayload
    image: Optional[SaveImageInput]
    document_kind: str
    document_source_path: Optional[Path]
    document_class: Optional[str]
    document_snapshot: Optional[ChangeDocument]
    declared_regions: tuple[DeclaredRegion, ...]
    active_template: Optional[Path]
    workarea: Path
    base_dir: Path
    gen: int


@dataclass(frozen=True)
class SaveOutcome:
    """Inc 12b (S-b): the Save worker's facts + the main-thread outcome
    composition inputs (E3 S12b-03, DF-4 / DF-5 / DF-6)."""

    request: SaveRequest
    committed: bool
    lines: tuple[str, ...]
    outcome: str
    toast: Optional[tuple[str, str]]
    variant_set: Optional[ProjectVariantSet]
    saved_variant_id: Optional[str]
    verify_result: Optional[ManifestVerifyResult]
    emit_verify: Optional[VerifyResult]
    document_source_path: Optional[Path]
    pasted_placed: bool
    recorded_document: Optional[str]
    kept_note: Optional[str]
    skipped_links: Optional[str]
    source_gone: Optional[str]
    unrecorded_names: tuple[str, ...]
    document_lines: tuple[str, ...]


def _save_failure_outcome(
    request: SaveRequest,
    lines: Sequence[str],
    toast: Optional[tuple[str, str]],
) -> SaveOutcome:
    """Build the Save failure outcome (module-level, pure): ``lines[-1]`` is
    the outcome, the rest are the lines before it (E3 S12b-03 / DF-6)."""
    return SaveOutcome(
        request,
        False,
        tuple(lines[:-1]),
        lines[-1],
        toast,
        None,
        None,
        None,
        None,
        None,
        False,
        None,
        None,
        None,
        None,
        (),
        (),
    )

#: The out-of-date summary line (LLR-175.4b): the extra ``where`` line a
#: Save repaints when the fresh preview differs from the painted one.
_SAVE_SUMMARY_CHANGED = "the summary changed — check it, then save again"


class _PlacedFiles(list):
    """The save's rollback list of files (LED .53). Each path is recorded
    with its ``(st_dev, st_ino)`` the moment it is appended, right after its
    claim, so the rollback unlinks only the file this save wrote
    (SEC8b-1)."""

    def __init__(self) -> None:
        super().__init__()
        self.identity: dict[Path, Tuple[int, int]] = {}

    def append(self, path: Path) -> None:
        super().append(path)
        try:
            path_stat = deps.os.lstat(path)
        except OSError:
            return
        self.identity[path] = (path_stat.st_dev, path_stat.st_ino)

    def extend(self, paths: Sequence[Path]) -> None:
        for path in paths:
            self.append(path)


def _save_clears_panel_flag(
    document_written: bool, paste_text: str, parsed_paste_text: Optional[str]
) -> bool:
    """
    Summary:
        Whether a completed Save project clears the Patch Editor's dirty
        flag (LLR-167.8, LED .72 Q2): only when a file in the project now
        holds every entry the panel shows and the paste buffer holds no
        text that was never parsed.

    Args:
        document_written (bool): True when this save wrote or reused the
            editor's PASTED document in the project. A file-backed
            document (copied or recorded as on disk) never sets it: no file
            holds the panel's edits (E3 R1).
        paste_text (str): The paste buffer's current text.
        parsed_paste_text (Optional[str]): The text of the last successful
            Parse pasted, ``None`` when none.

    Returns:
        bool: True to call ``PatchEditorPanel.mark_saved``.

    Data Flow:
        - Not written -> False.
        - The buffer empty, the shipped placeholder, or the text last
          parsed -> True; any other text is unparsed work -> False.

    Dependencies:
        Used by:
            - S19TuiApp._handle_save_dialog (the commit block)
    """
    if not document_written:
        return False
    return paste_text in ("", DUMMY_CHANGESET_TEXT) or paste_text == parsed_paste_text


class SaveCommitMixin:

    def _abort_save(
        self,
        project_dir: Path,
        created_project_dir: bool,
        placed_files: Sequence[Path],
        created_dirs: Sequence[Path],
        workarea: Path,
        manifest_restores: Sequence[Tuple[Path, bytes]] = (),
        kept_copies: Sequence[Tuple[Path, bytes]] = (),
    ) -> list[str]:
        """Roll a failed Save back to its pre-save file state (E1 B5).

        Summary:
            The session-restore half (the ``save_state`` snapshot) is gone:
            the 12b worker never wrote the session, so the failure arm
            changes nothing in memory. The file rollback is unchanged
            (LLR-164.4): manifest restores, identity-checked unlinks of the
            placed files, the kept-copy check, and the created folders
            deepest first — never raising. The status lines the base painted
            become entries of the returned ``notes``, in the base order.

        Args:
            project_dir (Path): The target folder.
            created_project_dir (bool): Whether THIS call created it.
            placed_files (Sequence[Path]): The exact-created files.
            created_dirs (Sequence[Path]): The exact-created folders.
            workarea (Path): This app's work area (from the request).
            manifest_restores (Sequence[Tuple[Path, bytes]]): The
                previous-manifest bytes to put back.
            kept_copies (Sequence[Tuple[Path, bytes]]): The kept copies.

        Returns:
            list[str]: The rollback notes, in base order (never raised).

        Dependencies:
            Uses: _restore_manifest / painted_names / safe_text
            Used by: _save_project_files (the 11 abort exits)
        """
        notes: list[str] = []
        # SEC2-9 (security round 4): a merge's manifest write replaced a
        # pre-existing project.json before the save failed — put the
        # previous bytes back, staged privately then os.replace'd, so the
        # restore is atomic and the work area is exactly as it was.
        for manifest_path, previous_bytes in manifest_restores:
            note = self._restore_manifest(
                manifest_path,
                previous_bytes,
                workarea,
                already_kept=any(
                    copy.with_name(PROJECT_MANIFEST_NAME) == manifest_path
                    and kept_bytes == previous_bytes
                    for copy, kept_bytes in kept_copies
                ),
            )
            if note is not None:
                notes.append(note)
        # LED .53: unlink only the files THIS save created — each path
        # was recorded the moment its placement claim or gather copy
        # wrote it. SEC8b-1: a file is unlinked only while no folder
        # between it and the work area is a link or junction AND it is
        # still the file the claim wrote (the st_dev / st_ino recorded
        # then); otherwise it stays, and one note names it.
        identity = getattr(placed_files, "identity", {})
        kept_names: list[str] = []
        try:
            resolved_workarea = workarea.resolve()
        except OSError:
            resolved_workarea = workarea
        for path in placed_files:
            try:
                path_stat = deps.os.lstat(path)
            except OSError:
                continue  # already gone; the rollback must never raise
            stop_at = workarea if workarea in path.parents else resolved_workarea
            if _path_traverses_reparse_point(
                path.parent, stop_at=stop_at
            ) or identity.get(path) != (path_stat.st_dev, path_stat.st_ino):
                kept_names.append(path.name)
                continue
            try:
                path.unlink()
            except OSError:
                pass  # the rollback must never raise
        if kept_names:
            self.logger.warning("Save rollback kept files: %r", kept_names[:100])
            notes.append(
                safe_text(
                    "Not removed after the failed save: "
                    f"{painted_names(kept_names)} — a folder changed while "
                    "saving; check the project folders."
                ).plain
            )
        for kept_copy, previous_bytes in kept_copies:
            try:
                restored = (
                    kept_copy.with_name(PROJECT_MANIFEST_NAME).read_bytes() == previous_bytes
                )
            except OSError:
                restored = False
            if not restored:
                notes.append(
                    safe_text(
                        f"{PROJECT_MANIFEST_NAME} could not be restored; its previous "
                        f"content is kept as {kept_copy.name} in {kept_copy.parent} - rename it "
                        f"to {PROJECT_MANIFEST_NAME}"
                    ).plain
                )
                continue
            try:
                kept_copy.unlink()
            except OSError:
                pass  # the rollback must never raise
        # The folders THIS save created go deepest first, each removed
        # only while empty: a folder a concurrent writer left non-empty
        # (or a pre-existing one, never listed) stays on disk.
        created_folders = list(created_dirs)
        if created_project_dir:
            created_folders.append(project_dir)
        for folder in sorted(
            set(created_folders), key=lambda item: len(item.parts), reverse=True
        ):
            try:
                folder.rmdir()
            except OSError:
                pass  # not empty or already gone — the rollback must never raise
        return notes

    def _restore_manifest(
        self,
        manifest_path: Path,
        previous_bytes: bytes,
        workarea: Path,
        already_kept: bool = False,
    ) -> Optional[str]:
        """
        Summary:
            Put a failed save's previous ``project.json`` back (SEC2-9), and
            when that cannot land, keep the previous bytes beside it and
            return a note naming the copy (SEC2-10, LED .54 (a)).

        Args:
            manifest_path (Path): The project's ``project.json``.
            previous_bytes (bytes): What it held before the save.
            workarea (Path): This app's work area (from the request).
            already_kept (bool): A ``project.json.previous-<UTC>`` copy of
                these bytes already exists (SEC7-R2-4): no second copy and
                no note here.

        Returns:
            Optional[str]: The painted note, or ``None`` (never raises).

        Dependencies:
            Uses: _private_stage_dir / _keep_previous_manifest
            Used by: _abort_save
        """
        staged_dir: Optional[Path] = None
        failure: Optional[BaseException] = None
        try:
            staged_dir = deps._private_stage_dir(workarea)
            staged = staged_dir / PROJECT_MANIFEST_NAME
            staged.write_bytes(previous_bytes)
            deadline = time.monotonic() + 1.0
            attempts = 0
            while True:
                try:
                    deps.os.replace(staged, manifest_path)
                    return None
                except PermissionError:
                    attempts += 1
                    if attempts >= 5 or time.monotonic() >= deadline:
                        raise
                    time.sleep(0.05)
        except (OSError, WorkareaContainmentError) as exc:
            failure = exc
        finally:
            if staged_dir is not None:
                shutil.rmtree(staged_dir, ignore_errors=True)
        if already_kept:
            self.logger.warning(
                "Manifest restore failed; the previous content is already kept: "
                "%s (%s: %s)",
                manifest_path,
                type(failure).__name__,
                failure,
            )
            return None
        kept = self._keep_previous_manifest(manifest_path, previous_bytes, workarea)
        folder = manifest_path.parent
        # SEC7-5: the exception class goes to the log only.
        if kept is not None:
            message = (
                f"{PROJECT_MANIFEST_NAME} could not be restored; its previous "
                f"content is kept as {kept.name} in {folder} - rename it to "
                f"{PROJECT_MANIFEST_NAME}"
            )
        else:
            message = (
                f"{PROJECT_MANIFEST_NAME} could not be restored and its previous "
                f"content could not be kept in {folder}"
            )
        self.logger.warning(
            "Manifest restore failed: %s (%s: %s)",
            manifest_path,
            type(failure).__name__,
            failure,
        )
        return safe_text(message).plain

    def _keep_previous_manifest(
        self, manifest_path: Path, previous_bytes: bytes, workarea: Path
    ) -> Optional[Path]:
        """
        Summary:
            Write a manifest's previous bytes to a newly claimed
            ``project.json.previous-<UTC timestamp>`` beside it (SEC2-10,
            SEC7-3), inside this work area only (SEC7-6).

        Args:
            manifest_path (Path): The project's ``project.json``.
            previous_bytes (bytes): The bytes to keep.
            workarea (Path): This app's work area (from the request).

        Returns:
            Optional[Path]: The copy, or ``None`` when no copy could be
                written (the project folder is outside this work area, every
                candidate name is taken, or the write failed; a partial
                claim is removed).

        Data Flow:
            - ``_guarded_destination(project folder, workarea)`` first: a
              folder that is or passes a link or junction, or that resolves
              outside the work area, keeps no copy.
            - Claim the name with ``O_CREAT | O_EXCL`` so no existing file
              is ever overwritten; a name taken in any way tries the next
              of ``-1`` .. ``-9``.
        """
        try:
            _guarded_destination(manifest_path.parent, workarea)
        except (WorkareaContainmentError, OSError) as exc:
            self.logger.warning(
                "Previous manifest not kept: %s (%s)", manifest_path, type(exc).__name__
            )
            return None
        stamp = deps.datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        base = f"{manifest_path.name}.previous-{stamp}"
        for suffix in ("", *(f"-{n}" for n in range(1, 10))):
            copy = manifest_path.with_name(base + suffix)
            try:
                handle = deps.os.open(str(copy), deps.os.O_CREAT | deps.os.O_EXCL | deps.os.O_WRONLY)
            except OSError:
                continue
            try:
                with deps.os.fdopen(handle, "wb") as stream:
                    stream.write(previous_bytes)
                return copy
            except OSError:
                try:
                    copy.unlink()
                except OSError:
                    pass
                return None
        return None

    def _confirm_project_save(
        self, name: str, plan: Optional[SavePlan]
    ) -> Optional[SavePreview]:
        """
        Summary:
            The dialog's Save verdict (S-h, LLR-175.4b / .3f): re-prepare
            the typed name with the live session and return ``None`` to
            dismiss only when the fresh preview equals the painted one;
            otherwise repaint (a refusal, or the out-of-date summary line)
            and keep the dialog open.

        Args:
            name (str): The typed project name.
            plan (Optional[SavePlan]): The plan the dialog last painted
                (``screen.plan``), or ``None`` before the first recompute.

        Returns:
            Optional[SavePreview]: ``None`` to go, else the preview to
                repaint and stay.

        Data Flow:
            - The fresh preview is memoised without the extra line (R2-01),
              so a second Save with nothing changed goes through.
            - On go, ``_save_confirmed`` holds the prepared save with the
              painted plan object (``dataclasses.replace``), so the router's
              identity test holds (P-GA11-3).

        Dependencies:
            Uses:
                - _current_save_session / _prepare_project_save /
                  _compose_save_preview
            Used by:
                - SaveProjectScreen's save action
        """
        session = self._current_save_session()
        prepared = self._prepare_project_save(name, session)
        fresh = self._compose_save_preview(prepared)
        painted = self._save_painted_preview
        if fresh.refused:
            self._save_painted_preview = fresh
            return fresh
        if (
            plan is None
            or fresh.plan != plan
            or painted is None
            or (fresh.where, fresh.rows) != (painted.where, painted.rows)
        ):
            changed = SavePreview(
                where=fresh.where + ((_SAVE_SUMMARY_CHANGED, "refusal"),),
                rows=fresh.rows,
                plan=fresh.plan,
                refused=False,
            )
            self._save_painted_preview = fresh
            return changed
        self._save_confirmed = replace(prepared, plan=plan)
        return None

    def _commit_project_save(
        self, prepared: _PreparedSave, payload: SaveProjectPayload
    ) -> None:
        """The Save kickoff (12b): busy check, begin, request, worker.

        Summary:
            Inc 11 name and signature kept (fixed S-b). The re-derive stayed
            on the main thread in ``_save_session_inputs`` /
            ``_decide_project_image`` (ruling Q1, LLR-177.1i). Here: the
            busy check (Q-a1), the 12a begin, the image input (only when the
            rows loop will emit), the document facts and the request; the
            worker is the only writer on the Save path.

        Args:
            prepared (_PreparedSave): The guard-and-plan half's result.
            payload (SaveProjectPayload): The dismissed payload.

        Returns:
            None

        Dependencies:
            Uses: _refuse_if_busy / _busy_begin_action /
                ChangeService.record_save_entries / classify_active_document /
                document_home_for_kind / copy.deepcopy / SaveRequest /
                _save_project_worker
            Used by: _handle_save_dialog (router step 6)
        """
        if self._refuse_if_busy():
            return
        gen = self._busy_begin_action("save_project", prepared.cleaned)
        try:
            image_input: Optional[SaveImageInput] = None
            if prepared.image_step.emit and any(
                row.role == "image" for row in prepared.plan.rows
            ):
                applied, not_applied = self._change_service.record_save_entries()
                image_input = SaveImageInput(
                    prepared.image_step.derived,
                    tuple(self.current_file.ranges),
                    self.current_file.file_type,
                    self.current_file.source_s0_header,
                    self.current_file.path,
                    prepared.image_step.summary,
                    tuple(applied),
                    tuple(not_applied),
                )
            document = self._change_service.document
            document_class = (
                classify_active_document(
                    prepared.project_dir,
                    document.source_path,
                    document_home_for_kind(document.kind),
                )[0]
                if document.source_path is not None
                else None
            )
            document_snapshot = (
                copy.deepcopy(document)
                if document.source_path is None and document.entries
                else None
            )
            request = SaveRequest(
                prepared,
                payload,
                image_input,
                document.kind,
                document.source_path,
                document_class,
                document_snapshot,
                tuple(self._declared_regions),
                self._last_template_path,
                self.workarea,
                self.base_dir,
                gen,
            )
            self._save_project_worker(request)
        except BaseException:
            self._busy_fail("save_project", gen)
            raise

    @work(thread=True, group="save_project")
    def _save_project_worker(self, request: SaveRequest) -> None:
        """The Save worker (S-b / S-d): files only; reads only the request."""
        try:
            try:
                outcome = self._save_project_files(request)
            except Exception:  # noqa: BLE001 - a failure before the rollback try
                self.logger.exception("Project save failed outside the rollback.")
                message = (
                    "Project NOT saved: could not save — an unexpected error "
                    "stopped the save. check the folder."
                )
                outcome = _save_failure_outcome(
                    request, [message], ("Project not saved", message)
                )
            self.call_from_thread(self._on_project_saved, outcome)
        except BaseException:
            self.call_from_thread(self._busy_fail, "save_project", request.gen)
            raise

    def _save_project_files(self, request: SaveRequest) -> SaveOutcome:
        """The Save worker step: the base commit C1–C4 plus the rollback."""
        prepared = request.prepared
        plan = prepared.plan
        project_dir = prepared.project_dir
        workarea = request.workarea
        gen = request.gen

        # E3 S12b-06: the progress total depends only on ``plan``, computed
        # BEFORE ``mkdir`` so nothing fallible sits between the mkdir and the
        # rollback ``try``.
        total = len(plan.copies)
        for row in plan.rows:
            if row.role in (PLAN_ROLE_MANIFEST, PLAN_ROLE_CARRIED):
                continue
            if row.role == PLAN_ROLE_DOCUMENT and row.source is not None:
                continue
            total += 1
        forward = self._progress_forwarder("save_project", gen, 2)
        count = 0

        def tick() -> None:
            nonlocal count
            count += 1
            forward(count, total)

        # C1: the folder's creation; ownership comes from mkdir itself.
        try:
            project_dir.mkdir(parents=True, exist_ok=False)
        except FileExistsError:
            created_project_dir = False
        else:
            created_project_dir = True

        placed_files = _PlacedFiles()
        created_dirs: list[Path] = []
        manifest_restores: list[Tuple[Path, bytes]] = []
        kept_copies: list[Tuple[Path, bytes]] = []
        saved_variant_id: Optional[str] = None
        saved_primary_name: Optional[str] = None
        variant_set: Optional[ProjectVariantSet] = None
        emit_verify: Optional[VerifyResult] = None
        document_home = document_home_for_kind(request.document_kind)
        document_row = next(
            (row for row in plan.rows if row.role == PLAN_ROLE_DOCUMENT), None
        )
        pasted_placed: Optional[PlacementResult] = None
        document_write_failure: Optional[str] = None
        recorded_document: Optional[str] = None
        document_lines: list[str] = []
        target_gathered: Mapping[str, Sequence[str]] = prepared.target_carry.get(
            "gathered", {}
        )
        try:
            # S12b-07: every cross-thread call after the mkdir sits inside
            # the rollback ``try``.
            self.call_from_thread(self.step_busy, "save_project", gen, 2)
            _data_files, _a2l_files, error = deps.validate_project_files(project_dir)
            if error:
                self.logger.warning("Project validation failed: %s", error)
                notes = self._abort_save(
                    project_dir,
                    created_project_dir,
                    placed_files,
                    created_dirs,
                    workarea,
                    manifest_restores,
                )
                return _save_failure_outcome(request, [error, *notes], None)
            subfolder_copies = [entry for entry in plan.copies if "/" in entry.relative]
            top_level_copies = [
                entry for entry in plan.copies if "/" not in entry.relative
            ]
            if subfolder_copies:
                copy_failure = self._copy_project_subfolders(
                    prepared.save_as_source,
                    project_dir,
                    subfolder_copies,
                    placed_files,
                    created_dirs,
                    workarea=workarea,
                    on_placed=tick,
                )
                if copy_failure is not None:
                    notes = self._abort_save(
                        project_dir,
                        created_project_dir,
                        placed_files,
                        created_dirs,
                        workarea,
                        manifest_restores,
                    )
                    return _save_failure_outcome(
                        request, [copy_failure, *notes], None
                    )
            derived_from: dict[str, DerivedFrom] = dict(prepared.carried_derived)
            for row in plan.rows:
                if row.role in (PLAN_ROLE_MANIFEST, PLAN_ROLE_CARRIED):
                    continue
                if row.role == PLAN_ROLE_DOCUMENT:
                    if row.source is not None:
                        continue
                    home_dir = project_dir / document_home
                    # The home this write creates, for the rollback (base
                    # ``_write_editor_document``); P1-66 keeps one ``except
                    # OSError`` after the mkdir, so no try here.
                    created_home: Optional[Path] = (
                        None if deps.os.path.lexists(home_dir) else home_dir
                    )
                    landed_doc: list[PlacementResult] = []

                    def _place_doc(
                        staged: Path,
                        destination: Path,
                        _landed: list[PlacementResult] = landed_doc,
                    ) -> Path:
                        placed = deps.place_into_workarea(
                            staged, destination, workarea_root=workarea
                        )
                        _landed.append(placed)
                        if not placed.reused:
                            placed_files.append(placed.path)
                        tick()
                        return placed.path

                    failure = (
                        f"Change document {row.landing.name} was not saved into "
                        "the project — the file could not be written; its "
                        "entries stay in the Patch Editor"
                    )
                    # CR12b-1 (base A3R2-8): recorded either way, because the
                    # placement mkdirs the home before a copy that can fail;
                    # the rollback removes it only while it is empty.
                    if created_home is not None:
                        created_dirs.append(created_home)
                    try:
                        written, issues = deps.write_change_document(
                            request.document_snapshot,
                            request.base_dir,
                            file_name="changes.json",
                            copy_fn=_place_doc,
                            dest_dir=home_dir,
                        )
                    except (WorkareaContainmentError, OSError) as exc:
                        self.logger.warning(
                            "Change document not written: %s (%s)",
                            home_dir, type(exc).__name__,
                        )
                        document_write_failure = failure
                        continue
                    if written is None or not landed_doc:
                        self.logger.warning(
                            "Change document not written: %s (%s)",
                            home_dir,
                            "; ".join(
                                f"{issue.code}: {issue.message}" for issue in issues
                            ),
                        )
                        document_write_failure = failure
                        continue
                    placed = landed_doc[0]
                    pasted_placed = placed
                elif row.role == "image" and prepared.image_step.emit:
                    landed: list[PlacementResult] = []

                    def _emit_landed(
                        placed: PlacementResult,
                        _landed: list[PlacementResult] = landed,
                    ) -> None:
                        _landed.append(placed)
                        if not placed.reused:
                            placed_files.append(placed.path)
                        tick()

                    path, issues = deps.save_patched_image(
                        request.image.derived,
                        request.image.ranges,
                        project_dir,
                        row.landing.name,
                        source_kind=request.image.file_type,
                        bytes_per_line=32,
                        s0_header=request.image.s0_header,
                        workarea_root=workarea,
                        on_placed=_emit_landed,
                    )
                    if path is not None:
                        emit_verify = deps.verify_written_image(
                            path, request.image.derived, request.image.file_type
                        )
                    if path is None or not landed:
                        detail = "; ".join(
                            issue.message for issue in issues
                        ) or (
                            "Patched image not saved - see issues"
                            if path is None
                            else f"Patched image saved as {path.name}"
                            f"{save_back_status_suffix(request.image.applied, request.image.not_applied)}"
                        )
                        message = (
                            "Project NOT saved: could not save — the patched "
                            f"image was not written: {detail}"
                        )
                        self.logger.warning("Project save emit failed: %s", detail)
                        notes = self._abort_save(
                            project_dir,
                            created_project_dir,
                            placed_files,
                            created_dirs,
                            workarea,
                            manifest_restores,
                        )
                        return _save_failure_outcome(request, [message, *notes], None)
                    placed = landed[0]
                    if prepared.emitted_record is not None:
                        derived_from[placed.path.name] = prepared.emitted_record
                else:
                    placed = deps.place_into_workarea(
                        row.source, project_dir, workarea_root=workarea
                    )
                    if not placed.reused:
                        placed_files.append(placed.path)
                    tick()
                mismatch = _plan_row_mismatch(row, placed)
                if mismatch is not None:
                    self.logger.warning("Save project plan mismatch: %s", mismatch)
                    notes = self._abort_save(
                        project_dir,
                        created_project_dir,
                        placed_files,
                        created_dirs,
                        workarea,
                        manifest_restores,
                    )
                    return _save_failure_outcome(request, [mismatch, *notes], None)
                self.logger.info(
                    "Project saved %s. name=%s file=%s",
                    row.role, prepared.cleaned, placed.path,
                )
                if (
                    row.role == "image"
                    and placed.path.suffix.lower() in PROJECT_PRIMARY_DATA_EXTENSIONS
                ):
                    saved_primary_name = placed.path.name
            if top_level_copies:
                copy_failure = self._copy_project_subfolders(
                    prepared.save_as_source,
                    project_dir,
                    top_level_copies,
                    placed_files,
                    created_dirs,
                    carried={
                        row.landing.name: row
                        for row in plan.rows
                        if row.role == PLAN_ROLE_CARRIED
                    },
                    workarea=workarea,
                    on_placed=tick,
                )
                if copy_failure is not None:
                    notes = self._abort_save(
                        project_dir,
                        created_project_dir,
                        placed_files,
                        created_dirs,
                        workarea,
                        manifest_restores,
                    )
                    return _save_failure_outcome(
                        request, [copy_failure, *notes], None
                    )
            # The variant rebuild: a worker local, handed back for the handler.
            saved_data_files, _saved_a2l_files, variant_error = deps.validate_project_files(
                project_dir
            )
            if variant_error is None:
                variant_set = build_variant_set(prepared.cleaned, saved_data_files)
                if saved_primary_name:
                    saved_variant_id = next(
                        (
                            variant.variant_id
                            for variant in variant_set.variants
                            if variant.path.name == saved_primary_name
                        ),
                        None,
                    )
                if saved_variant_id:
                    variant_set.active_id = saved_variant_id
            else:
                self.logger.warning(
                    "Variant set not built after save: %s", variant_error
                )
            batch = (
                tuple(request.payload.batch)
                if request.payload.batch
                else tuple(prepared.target_carry.get("batch", ()))
            )
            assignments = (
                dict(request.payload.assignments)
                if any(request.payload.assignments.values())
                else dict(prepared.target_carry.get("assignments", {}))
            )
            composition_names = list(batch) + [
                name for entries in assignments.values() for name in entries
            ]
            if pasted_placed is not None:
                gather_document: Optional[Path] = (
                    project_dir / document_home / pasted_placed.path.name
                )
            elif document_row is not None:
                gather_document = document_row.source
            else:
                gather_document = None
            self.call_from_thread(self.step_busy, "save_project", gen, 3)
            gather_outcome = deps.gather_project_artifacts(
                project_dir,
                composition_names=composition_names,
                active_document=gather_document,
                active_document_kind=request.document_kind,
                active_template=request.active_template,
                common_patches_dir=workarea / WORKAREA_PATCHES,
                common_templates_dir=request.base_dir
                / WORKAREA_DIRNAME
                / WORKAREA_TEMPLATES,
                workarea_root=workarea,
            )
            for issue in gather_outcome.issues:
                self.logger.warning("Project gather: %s", issue.message)
            placed_files.extend(gather_outcome.written)
            created_dirs.extend(gather_outcome.created_homes)
            landed_document = (
                gather_outcome.active_document if gather_document is not None else None
            )
            if landed_document is not None and is_active_document_form(landed_document):
                recorded_document = landed_document
            elif document_write_failure is not None:
                document_lines.append(document_write_failure)
            elif request.document_source_path is None:
                if request.document_snapshot is not None and document_row is None:
                    document_lines.append(
                        "Change document changes.json was not saved into the "
                        f"project — the project's {document_home} folder is a "
                        "link or is outside the work area; its entries stay in "
                        "the Patch Editor"
                    )
            else:
                document_lines.extend(
                    self._unrecorded_document_lines(
                        project_dir,
                        request.document_source_path,
                        document_home,
                        request.document_class,
                        copied=document_row is not None
                        and any(
                            issue.code == GATHER_DOCUMENT_NOT_RECORDED
                            for issue in gather_outcome.issues
                        ),
                        carried=prepared.carried_active_document,
                        carried_line=prepared.carried_document_line,
                    )
                )
            if recorded_document is None:
                recorded_document = prepared.carried_active_document
                if prepared.carried_document_line is not None:
                    document_lines.append(prepared.carried_document_line)
            if recorded_document is None and _KEY_ACTIVE_DOCUMENT in plan.manifest_keys:
                plan = deps._plan_without_document_key(plan)
            gathered = gather_outcome.gathered
            if plan.target_kind == PLAN_TARGET_MERGE or prepared.save_as_source is not None:
                gathered = {}
                for home in dict.fromkeys(
                    (*PROJECT_HOME_NAMES, *target_gathered, *gather_outcome.gathered)
                ):
                    rows = set(target_gathered.get(home, ())) | set(
                        gather_outcome.gathered.get(home, ())
                    )
                    if rows:
                        gathered[home] = sorted(rows)
            manifest_path = project_dir / PROJECT_MANIFEST_NAME
            self.call_from_thread(self.step_busy, "save_project", gen, 4)
            manifest_previous: Optional[bytes] = None
            if manifest_path.is_file():
                manifest_previous = manifest_path.read_bytes()
            kept_note: Optional[str] = None
            keep_reason = (
                manifest_keep_reason(prepared.existing)
                if prepared.existing is not None
                else None
            )
            if manifest_previous is not None and keep_reason is not None:
                kept = self._keep_previous_manifest(
                    manifest_path, manifest_previous, workarea
                )
                if kept is None:
                    text = (
                        f"Project NOT saved: {PROJECT_MANIFEST_NAME} {keep_reason} "
                        f"and its content could not be kept beside it in {project_dir}"
                    )
                    self.logger.warning(
                        "Save project refused: previous manifest not kept: %s",
                        manifest_path,
                    )
                    notes = self._abort_save(
                        project_dir,
                        created_project_dir,
                        placed_files,
                        created_dirs,
                        workarea,
                        manifest_restores,
                    )
                    return _save_failure_outcome(request, [text, *notes], None)
                kept_copies.append((kept, manifest_previous))
                kept_note = (
                    f"{PROJECT_MANIFEST_NAME} {keep_reason}: its previous content "
                    f"is kept as {kept.name} in {project_dir}"
                )
                refused_document = next(
                    (
                        issue.details.get(_ISSUE_ENTRY, "")
                        for issue in prepared.existing.issues
                        if issue.details.get(_ISSUE_KEY) == _KEY_ACTIVE_DOCUMENT
                    ),
                    None,
                )
                if refused_document is not None:
                    document_lines.append(
                        f"Change document record {refused_document} was "
                        f"dropped from {PROJECT_MANIFEST_NAME} — its previous "
                        f"content is kept as {kept.name}"
                    )

            def _manifest_written(written: Path) -> None:
                if manifest_previous is None:
                    placed_files.append(written)
                else:
                    manifest_restores.append((written, manifest_previous))

            if prepared.save_as_source is not None:
                held_names = {
                    row.landing.name for row in plan.rows if row.role == "image"
                } | {entry.relative for entry in top_level_copies}
                derived_from = {
                    key: record
                    for key, record in derived_from.items()
                    if key in held_names
                }
            result, refusal = self._write_manifest_for_save(
                project_dir,
                variant_set,
                request.base_dir,
                batch=batch,
                assignments=assignments,
                declared_regions=request.declared_regions,
                gathered=gathered,
                derived_from=derived_from,
                active_document=recorded_document,
                on_written=_manifest_written,
            )
            if refusal is not None:
                lines = [
                    "Manifest write failed",
                    "Project NOT saved: could not save — project.json was "
                    "not written. check the folder.",
                ]
                notes = self._abort_save(
                    project_dir,
                    created_project_dir,
                    placed_files,
                    created_dirs,
                    workarea,
                    manifest_restores,
                    kept_copies,
                )
                return _save_failure_outcome(
                    request,
                    [*lines, *notes],
                    ("Manifest write failed - project.json not written", refusal),
                )
        except WorkareaPlacementError as exc:
            self.logger.warning("Project save placement failed: %s", exc)
            notes = self._abort_save(
                project_dir,
                created_project_dir,
                placed_files,
                created_dirs,
                workarea,
                manifest_restores,
                kept_copies,
            )
            return _save_failure_outcome(
                request, [str(exc), *notes], ("Project not saved", str(exc))
            )
        except WorkareaContainmentError as exc:
            self.logger.warning("Project save rejected by workarea guard: %s", exc)
            notes = self._abort_save(
                project_dir,
                created_project_dir,
                placed_files,
                created_dirs,
                workarea,
                manifest_restores,
                kept_copies,
            )
            return _save_failure_outcome(
                request, [f"Cannot save project: {exc}", *notes], None
            )
        except OSError as exc:
            message = f"Project NOT saved: could not save — {exc}. check the folder."
            self.logger.warning("Project save failed with an OS error: %s", exc)
            notes = self._abort_save(
                project_dir,
                created_project_dir,
                placed_files,
                created_dirs,
                workarea,
                manifest_restores,
                kept_copies,
            )
            return _save_failure_outcome(
                request, [message, *notes], ("Project not saved", message)
            )
        except Exception:
            self.logger.exception("Project save failed with an unexpected error.")
            message = (
                "Project NOT saved: could not save — an unexpected error "
                "stopped the save. check the folder."
            )
            notes = self._abort_save(
                project_dir,
                created_project_dir,
                placed_files,
                created_dirs,
                workarea,
                manifest_restores,
                kept_copies,
            )
            return _save_failure_outcome(
                request, [message, *notes], ("Project not saved", message)
            )
        # C5 (the worker part): committed facts only (E3 S12b-03) — no text
        # composition beyond the raw facts the handler paints.
        skipped_links: Optional[str] = None
        if plan.skipped_links:
            skipped_links = (
                "Save as: links or junctions not copied: "
                f"{painted_names(plan.skipped_links)} — copy those files into "
                "the project if it needs them."
            )
            self.logger.info(
                "Save as skipped %d links: %r",
                len(plan.skipped_links),
                list(plan.skipped_links[:100]),
            )
        source_gone: Optional[str] = None
        if prepared.source_gone is not None:
            source_gone = (
                f"The open project folder '{painted_names([prepared.source_gone])}' "
                "was not found — its other files were not copied; copy them into "
                f"'{painted_names([prepared.cleaned])}' if you still have them."
            )
        unrecorded_names = tuple(gather_outcome.unrecorded)
        document_source_path: Optional[Path] = None
        if pasted_placed is not None:
            document_source_path = (
                project_dir / document_home / pasted_placed.path.name
            )
        elif prepared.save_as_source is not None and request.document_source_path is not None:
            try:
                document_relative: Optional[str] = (
                    request.document_source_path.absolute()
                    .relative_to(prepared.save_as_source.absolute())
                    .as_posix()
                )
            except ValueError:
                document_relative = None
            plan_entries = {entry.relative for entry in plan.copies}
            row_relative: Optional[str] = None
            if document_row is not None:
                try:
                    row_relative = document_row.landing.relative_to(
                        project_dir.resolve()
                    ).as_posix()
                except (ValueError, OSError):
                    pass
                else:
                    plan_entries.add(row_relative)
            # LLR-171.1m: only a document whose unresolved path lies inside P
            # follows the row; one outside P, or inside it only through a
            # ``..`` part, keeps its binding (abspath below collapses ``..``).
            if (
                document_relative is not None
                and ".." not in PurePosixPath(document_relative).parts
                and document_row is not None
                and document_row.source is not None
                and row_relative is not None
                and deps.os.path.normcase(deps.os.path.abspath(document_row.source))
                == deps.os.path.normcase(deps.os.path.abspath(request.document_source_path))
            ):
                document_relative = row_relative
            if (
                document_relative is not None
                and ".." not in PurePosixPath(document_relative).parts
                and not PurePosixPath(document_relative).is_absolute()
                and document_relative in plan_entries
            ):
                if (
                    document_relative == row_relative
                    and landed_document is not None
                    and recorded_document == landed_document
                ):
                    document_relative = landed_document
                document_source_path = project_dir.joinpath(
                    *PurePosixPath(document_relative).parts
                )
        return SaveOutcome(
            request,
            True,
            (),
            "",
            None,
            variant_set,
            saved_variant_id,
            result,
            emit_verify,
            document_source_path,
            pasted_placed is not None,
            recorded_document,
            kept_note,
            skipped_links,
            source_gone,
            unrecorded_names,
            tuple(document_lines),
        )

    def _on_project_saved(self, outcome: SaveOutcome) -> None:
        """Main thread: the Save session writes, the tail, the end tail last."""
        request = outcome.request
        prepared = request.prepared
        gen = request.gen
        if not outcome.committed:
            self._quit_pending = False
            for line in outcome.lines:
                self.set_status(safe_text(line).plain)
            if outcome.toast is not None:
                title, text = outcome.toast
                self.notify(
                    safe_text(text).plain,
                    title=safe_text(title).plain,
                    severity="error",
                    timeout=10.0,
                    markup=False,
                )
            self.end_busy("save_project", gen, safe_text(outcome.outcome).plain)
            return
        image_clause = f" — {prepared.plan.image}" if request.image is not None else ""
        if outcome.saved_variant_id:
            saved_line = (
                f"Saved project to {prepared.project_dir} "
                f"(variant '{outcome.saved_variant_id}'){image_clause}"
            )
        else:
            saved_line = f"Saved project to {prepared.project_dir}{image_clause}"
        # CR12a-1: the manifest is on disk, so a raise below ends the run
        # with the committed line (never ``Saving project … failed``), then
        # propagates (Q-d1: a handler defect stays loud).
        saved_painted = False
        try:
            self._report_filter_path = None
            self._variant_set = outcome.variant_set
            if outcome.saved_variant_id and self.current_file:
                self.current_file.variant_id = outcome.saved_variant_id
            self._last_manifest_verify_result = outcome.verify_result
            if outcome.verify_result is not None:
                self._surface_manifest_verify_result(outcome.verify_result)
            mem_map = self.current_file.mem_map if self.current_file else None
            if request.image is not None:
                summary = request.image.summary
                if summary is not None and outcome.emit_verify is not None:
                    summary.saved_path = outcome.emit_verify.written_path
                    summary.source_image_path = request.image.source_path
                    summary.verify_result = outcome.emit_verify
                self._change_service.adopt_rederived(
                    mem_map, request.image.derived, summary
                )
                # Inc 5 D-4: the committed save wrote the image's bytes in
                # place; tell the CRC Designer inside the same ``if`` (only
                # when the commit wrote the image — R-CRC-PREVIEW-002.1/6).
                self._note_image_bytes_written()
                self._surface_verify_result()
            if request.image is not None or not self._change_service.image_differs_from_source(
                mem_map
            ):
                self._change_service.mark_saved(mem_map)
            tail: list[str] = [saved_line]
            if outcome.kept_note is not None:
                tail.append(safe_text(outcome.kept_note).plain)
            if outcome.skipped_links is not None:
                tail.append(safe_text(outcome.skipped_links).plain)
            if outcome.source_gone is not None:
                tail.append(safe_text(outcome.source_gone).plain)
            for relative in outcome.unrecorded_names[:PAINTED_NAME_LIMIT]:
                why = (
                    "Windows reserves that name"
                    if any(
                        is_windows_device_name(part)
                        for part in PurePosixPath(relative).parts
                    )
                    else "the name is not one project.json records"
                )
                tail.append(
                    safe_text(
                        f"{painted_names([relative])} was copied but not recorded in "
                        f"{PROJECT_MANIFEST_NAME} ({why}) — rename it in the common "
                        "folder, select the new name, then Save project."
                    ).plain
                )
            if len(outcome.unrecorded_names) > PAINTED_NAME_LIMIT:
                tail.append(
                    f"and {len(outcome.unrecorded_names) - PAINTED_NAME_LIMIT} more "
                    f"files not recorded in {PROJECT_MANIFEST_NAME}"
                )
            for line in outcome.document_lines:
                tail.append(safe_text(line).plain)
            # SE5-12b-1: work held only in memory was not saved, so a
            # confirmed quit is withdrawn and the line stays on screen.
            unsaved_work_left = bool(outcome.document_lines)
            document = self._change_service.document
            if outcome.document_source_path is not None:
                document.source_path = outcome.document_source_path
            try:
                panel = self.query_one("#patch_editor_panel", PatchEditorPanel)
                paste_text = self.query_one("#patch_paste_text", TextArea).text
            except Exception:
                panel = None
            if panel is not None:
                if outcome.pasted_placed:
                    self._patch_editor_load_tail(panel)
                if _save_clears_panel_flag(
                    outcome.pasted_placed, paste_text, self._parsed_paste_text
                ):
                    panel.mark_saved()
                elif (
                    request.document_class == _DOCUMENT_IN_HOME
                    and outcome.recorded_document is not None
                    and panel.is_dirty
                ):
                    tail.append(
                        f"Change document {document.source_path.name} has unsaved "
                        "edits — the project records the file as it is on disk; "
                        "save it from the Patch Editor to keep them"
                    )
                    unsaved_work_left = True
            if (
                outcome.verify_result is not None
                and outcome.verify_result.status != MANIFEST_VERIFIED
            ):
                tail.append("Manifest verify MISMATCH")
            for line in tail[:-1]:
                self.set_status(line)
            saved_painted = len(tail) > 1
            self.current_project = prepared.cleaned
            self.current_project_dir = prepared.project_dir
            # Inc 6 (E3A-04): every committed Save project (plain, create,
            # save-as) re-scans the lists under the new project.
            self._refill_document_lists()
            self.update_project_labels()
            self.refresh_files()
            if prepared.save_as_source is not None:
                self._publish_flow_session_dir()
            if unsaved_work_left:
                self._quit_pending = False
            self.end_busy("save_project", gen, tail[-1])
        except BaseException:
            run = self._busy.runs.get("save_project")
            if run is not None and run.gen == gen:
                self.end_busy("save_project", gen, "" if saved_painted else saved_line)
            raise

    def _write_manifest_for_save(
        self,
        project_dir: Path,
        variant_set: Optional[ProjectVariantSet],
        base_dir: Path,
        *,
        batch: Sequence[str] = (),
        assignments: Optional[Mapping[str, Sequence[str]]] = None,
        declared_regions: Sequence[DeclaredRegion] = (),
        gathered: Optional[Mapping[str, Sequence[str]]] = None,
        derived_from: Optional[Mapping[str, DerivedFrom]] = None,
        active_document: Optional[str] = None,
        on_written: Optional[Callable[[Path], None]] = None,
    ) -> tuple[Optional[ManifestVerifyResult], Optional[str]]:
        """The worker-side manifest core (Q-b1): no painting, no attribute write."""
        if variant_set is None:
            return (None, None)
        files = project_file_records(project_dir, active_document=active_document)
        written, issues = deps.write_project_manifest(
            variant_set,
            project_dir,
            base_dir,
            batch=batch,
            assignments=assignments,
            declared_regions=declared_regions,
            gathered=gathered,
            files=files,
            derived_from=derived_from,
            active_document=active_document,
        )
        if written is None:
            detail = "; ".join(issue.message for issue in issues) or "unknown error"
            causes = "; ".join(
                getattr(issue, "details", {})["exception"]
                for issue in issues
                if "exception" in getattr(issue, "details", {})
            )
            self.logger.warning(
                "Manifest write refused: %s%s", detail, f" ({causes})" if causes else ""
            )
            return (None, detail)
        if on_written is not None:
            on_written(written)
        result = deps.verify_written_manifest(
            project_dir,
            variant_set,
            project_dir,
            batch=batch,
            assignments=assignments,
            files=files,
            derived_from=derived_from,
            active_document=active_document,
        )
        return (result, None)

    def _write_and_verify_manifest(
        self,
        project_dir: Path,
        *,
        batch: Sequence[str] = (),
        assignments: Optional[Mapping[str, Sequence[str]]] = None,
        declared_regions: Sequence[DeclaredRegion] = (),
        gathered: Optional[Mapping[str, Sequence[str]]] = None,
        derived_from: Optional[Mapping[str, DerivedFrom]] = None,
        active_document: Optional[str] = None,
        on_written: Optional[Callable[[Path], None]] = None,
    ) -> bool:
        """Main-thread manifest writer (Q-b1): delegate to the shared core.

        Summary:
            Signature and behaviour kept (fixed Q-b1): the
            ``_last_manifest_verify_result`` is cleared, the pure
            ``_write_manifest_for_save`` core runs, a refused write paints
            the base line + notice, and a verify is surfaced. The Save
            worker no longer calls it; only ``_rewrite_project_manifest``
            (the save-back, the variant append, the MAC / A2L syncs) does.

        Args:
            project_dir (Path): The project directory the manifest is
                written into.
            batch (Sequence[str]): Project-wide change/check files.
            assignments (Optional[Mapping[str, Sequence[str]]]): Per-variant
                change/check files.
            declared_regions (Sequence[DeclaredRegion]): Operator-declared
                regions (write only).
            gathered (Optional[Mapping[str, Sequence[str]]]): The gather rows.
            derived_from (Optional[Mapping[str, DerivedFrom]]): The
                ``derived_from`` records.
            active_document (Optional[str]): The recorded document text.
            on_written (Optional[Callable[[Path], None]]): The moment-before-
                verify hook.

        Returns:
            bool: True when no manifest write was needed (no variant set) or
                the write + verify ran; False when ``project.json`` could not
                be written.

        Dependencies:
            Uses: _write_manifest_for_save / _surface_manifest_verify_result
            Used by: _rewrite_project_manifest
        """
        self._last_manifest_verify_result = None
        result, refusal = self._write_manifest_for_save(
            project_dir,
            self._variant_set,
            self.base_dir,
            batch=batch,
            assignments=assignments,
            declared_regions=declared_regions,
            gathered=gathered,
            derived_from=derived_from,
            active_document=active_document,
            on_written=on_written,
        )
        if refusal is not None:
            self.set_status("Manifest write failed")
            self.notify(
                refusal,
                title="Manifest write failed - project.json not written",
                severity="error",
                timeout=10.0,
                markup=False,
            )
            return False
        if result is not None:
            self._last_manifest_verify_result = result
            self._surface_manifest_verify_result(result)
        return True


    def _surface_manifest_verify_result(
        self, result: ManifestVerifyResult
    ) -> None:
        """
        Summary:
            Surface a manifest verify-on-write outcome (LLR-004.2), mirroring
            the batch-10 ``_surface_verify_result`` quiet/loud shape: a concise
            "manifest verified" status line on success, and on mismatch a status
            line plus a prominent error notice naming the drifting key(s) and
            the re-read reader issue messages. Reader-issue messages are
            attacker-influenceable and ``notify`` parses Rich markup by default,
            so the notice is emitted with ``markup=False`` — the message renders
            literally and a crafted path cannot inject markup (C-17).

        Args:
            result (ManifestVerifyResult): The already-computed verify outcome
                (status / drift / issues / written_path).

        Returns:
            None

        Data Flow:
            - ``verified`` → one status line, no notice.
            - ``mismatch`` → one status line + a ``severity="error"`` notice
              built from the ``drift`` key names and the plain-text
              ``issue.message`` strings (no raw markup).

        Dependencies:
            Uses:
                - set_status / notify
            Used by:
                - _write_and_verify_manifest
        """
        if result.status == MANIFEST_VERIFIED:
            self.set_status("Project saved + manifest verified")
            return
        parts: list[str] = []
        if result.drift:
            parts.append("drift: " + ", ".join(result.drift))
        if result.issues:
            parts.extend(issue.message for issue in result.issues)
        detail = "; ".join(parts) or "manifest re-read did not match intent"
        self.set_status("Manifest verify MISMATCH")
        self.notify(
            detail,
            title="Manifest verify mismatch - project.json may be wrong",
            severity="error",
            timeout=10.0,
            markup=False,
        )
        self.logger.warning("Manifest verify mismatch: %s", detail)
