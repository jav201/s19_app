"""Flow Builder + Flow Execution surfaces (batch-94, ARQ R8; Inc-002 fb_a,
Inc-003 fx_a).

This module is the R8 home of the flow family: the reworked fb_a
:class:`FlowBuilderPanel` (Inc-002) and the fx_a
:class:`FlowExecutionPanel` (Inc-003 — US-007, HLR-017…021). Presentational —
the panels post messages and never call the executor
(``services/flow_execution_service``); the module reads
``services/flow_model`` (the block and flow data types and constants) and
``services/flow_persistence_service`` (the wire serializer and the loader, for
copy and paste, and the unsafe-ref finding code).

fb_a doctrine (the ratified spike graduation call, ``flow_bench.NOTES.md`` —
"connectivity is the builder's job"): a block palette rail of kind chips, the
chain as ONE row of cards joined by cables (``pipeline_text``), and an add
form showing only the chosen kind's inputs. The A2B diff block binds each
image input to a flow output (``#<n>`` — an upstream block of the CURRENT
flow) or a project-relative file, with ≥1 input from this flow enforced at
wiring time (HLR-014); SOURCE blocks render as load cards feeding the next
block's image input.

fx_A doctrine (batch-97 Inc-6, HLR-147; batch-94 fx_a before it): imported
templates mount one lane per chain, stacked; each lane is one row of block
cards whose cables carry each block's run status (``▓ ░ ✗ ◇ □``), the SOURCE
card holding its rebind input; the run-log strip below names a failed
chain's block and its missing config on one inline ``✗`` line, and a lane
waiting for a human shows its pending lines and Confirm. The panel is presentational — Run
posts the lane payloads to the app, the app runs the service's chain-set
runner and hands the record back for painting; Save Set / Load Set post the
same way. Every file-derived string renders through ``safe_text`` (C-17).

The two service edges above are the measured ones — the module reads the
read-only flow-model data types and the persistence serializer/loader, and
calls no other service; no ``docs/architecture.md`` section is cited for an
import rule.

batch-96 B1/B2 additions: the FUNNEL table editor (a flow-level name→value
declaration, batch-96 B1) and block COPY/PASTE (batch-96 B2) reuse the real
persistence serializer/loader (``flow_persistence_service.flow_to_dict`` /
``dict_to_flow``) — the clipboard stores the WIRE projection of one block,
never a live instance, and paste re-validates the wire dict through the
hardened loader against the current flow's own blocks. That is the second
``flow_screens → services`` edge; both are pure serialize/validate, no
execution semantics.

batch-102 Inc 6 (US-102-06): the copy/paste strip grows ``Edit`` / ``Remove``
chips acting on the SAME ``#flow_pick`` ledger number (empty is INVALID for
both — "empty = last" stays Copy-only). The panel never pushes a modal
itself: it posts ``EditRequested`` / ``RemoveRequested`` (the Save/Load
message family, carrying the target index + block instead of the flow) and
the app coordinates the modal; the app's callbacks re-enter through the
panel's PUBLIC :meth:`FlowBuilderPanel.replace_block` /
:meth:`FlowBuilderPanel.remove_block`, which mutate exactly one index,
preserve the funnel + clipboard, refresh and mark dirty honestly (dirty
only when a replace actually changes the block).

batch-102 Inc 7 (US-102-07): every file-bearing READ ref (SOURCE/PATCH/
CHECK/CRC + A2B file bindings, never WRITE_OUT/EXT-STEP/#n bindings, E3
ruling 6) carries a small origin annotation on its card — dim ``↳ source: <ref>``
or the bold ``missing: <ref>`` — classified by the PURE
TEXTUAL :func:`resolve_flow_ref_source` (listing-based, never joins the ref, E3 ruling 5)
against a :class:`FlowRefContext` the app supplies through a provider
callable (E3 ruling 7: without a context the cards keep their shipped
shape).  The add form's and the edit modal's Browse chips post the
module-level :class:`BrowseRequested` — the app builds the candidates,
pushes ``s19_app.tui.screens.FileRefChooserScreen`` and writes the chosen
ref back through the host's public ``apply_browsed_ref`` (E3 ruling 2);
external/temp/loaded picks land in ``<project>/external/`` through the
hardened :func:`s19_app.tui.workspace.import_external_ref` (atomic claim,
``-<N>`` suffixes, never an overwrite).
"""

from __future__ import annotations

import json
import os
import re
import stat
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import (
    Container,
    Horizontal,
    ScrollableContainer,
    Vertical,
    VerticalScroll,
)
from textual.css.query import NoMatches
from textual.geometry import Size
from textual.message import Message
from textual.widget import Widget
from textual.widgets import (
    Button,
    Input,
    Label,
    Select,
    Static,
)

from .insight_style import (
    CRC_FAMILY,
    CYAN,
    DGRAY,
    GREEN,
    HILITE,
    LBLUE,
    PATCH_TEAL,
    PURPLE,
    RED,
    VALUE,
    DEPTH_BORDER,
    WAITING_HUMAN,
    YELLOW,
)
from .os_clipboard_input import OsClipboardInput
from .patch_raw_packer import _sanitize_raw_token
from .services import flow_persistence_service as fps
from .services.flow_model import (
    A2BBlock,
    A2B_INPUT_FILE,
    A2B_INPUT_FLOW,
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_REPORT,
    BLOCK_SOURCE,
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    BLOCK_STATUS_WAITING,
    BLOCK_WRITE_OUT,
    CHECK_GATING_ADVISORY,
    CHECK_GATING_BLOCK_OWN,
    EXTERNAL_MODE_MANUAL,
    EXTERNAL_MODE_TERMINAL,
    FLOW_SCOPE_SINGLE,
    FLOW_STATUS_ERROR,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    FLOW_STATUS_PAUSED,
    FUNNEL_MAX_ENTRIES,
    FUNNEL_NAME_RE,
    FUNNEL_PLACEHOLDER_RE,
    FUNNEL_VALUE_MAX_LEN,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_FMT_MD,
    REPORT_PRESET_ALL_AUTO,
    REPORT_PRESET_CHECKS_ONLY,
    REPORT_PRESET_EXEC_SUMMARY,
    REPORT_TITLE_MAX_LEN,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    Flow,
    FlowBlock,
    FlowRunResult,
    FusedFlowRunResult,
    PatchBlock,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
    apply_report_preset,
    parse_a2b_binding,
    resolve_report_sources,
    validate_a2b_bindings,
)
from ..utils import safe_text
from ..validation import ValidationIssue
from .changes.io import READ_SIZE_CAP_BYTES
from .changes.model import (
    DISPOSITION_APPLIED,
    is_safe_funnel_value,
    validate_funnel_value,
)
from .workspace import PROJECT_EXTERNAL_SUBDIR, _is_reparse_point

from ._flow_shared import (  # noqa: F401
    CABLE_W,
    CARD_MIN_W,
    FLOW_CABLE_GLYPHS,
    FLOW_KIND_GLYPHS,
    FX_MODES,
    RIBBON_NO_SESSION,
    FlowChip,
    KindChip,
    ModeToggle,
    PipelineLayout,
    _KIND_LOOK,
    _RIBBON_CELLS,
    _RIBBON_FILLED,
    _RIBBON_GAP,
    _S_CABLE,
    _S_DIM,
    _S_ERR,
    _S_OUT,
    _S_RULE,
    _binding_label,
    _block_ref_noun,
    _coded,
    _fx_stamp,
    _join_lines,
    _memory_ribbon_text,
    _nearest_upstream_source_a2l,
    _ribbon_caption,
    clip_head,
    clip_tail,
    flow_kind_look,
    flow_legend_text,
    pipeline_layout,
    ribbon_text,
)

_DETECT_MAX_FILES = 64
_DETECT_MAX_BYTES = 2 * 1024 * 1024
_DETECT_AGGREGATE_MAX_BYTES = 8 * 1024 * 1024
_DETECT_NAME_CAP = 5
_DETECT_PLACEHOLDER_EXACT_RE = re.compile(r"^\$\{([A-Z0-9_]{1,32})\}$")
_DETECT_HEX_TOKEN_RE = re.compile(r"^[0-9A-Fa-f]{2}$")


def _format_funnel_var_list(
    names: Sequence[str], cap: int = _DETECT_NAME_CAP
) -> str:
    """Format up to ``cap`` sanitized Funnel variable names plus ``(+N more)``."""
    cleaned = [_sanitize_raw_token(n, 32) for n in names]
    if len(cleaned) <= cap:
        return ", ".join(cleaned)
    return ", ".join(cleaned[:cap]) + f" (+{len(cleaned) - cap} more)"


def _safe_read_project_json_text(
    project_dir: Path, rel_ref: str, *, max_bytes: int
) -> Tuple[Optional[str], Optional[Path], Optional[str]]:
    """Containment-checked, O_NOFOLLOW, fstat-matched, size-bounded reader for Flow Detect (F-5)."""
    if not isinstance(rel_ref, str) or not rel_ref.strip():
        return None, None, "empty reference"
    if "\x00" in rel_ref:
        return None, None, "NUL character in path"
    if (
        PureWindowsPath(rel_ref).is_absolute()
        or PurePosixPath(rel_ref).is_absolute()
        or bool(PureWindowsPath(rel_ref).drive)
        or rel_ref.startswith(("/", "\\"))
    ):
        return None, None, "absolute or drive path refused"
    raw_parts = rel_ref.replace("\\", "/").split("/")
    parts: List[str] = []
    for comp in raw_parts:
        if comp in ("", "."):
            continue
        if comp == "..":
            return None, None, "path traversal refused"
        if comp != comp.rstrip(" ."):
            return None, None, "unsafe trailing dot/space path component"
        parts.append(comp)
    if not parts:
        return None, None, "empty path"

    root = Path(project_dir)
    try:
        root_lstat = os.lstat(root)
    except OSError:
        return None, None, "project directory unavailable"
    if (
        not stat.S_ISDIR(root_lstat.st_mode)
        or stat.S_ISLNK(root_lstat.st_mode)
        or _is_reparse_point(root)
    ):
        return None, None, "unsafe project root"
    try:
        root_resolved = root.resolve(strict=True)
    except OSError:
        return None, None, "project directory unresolved"

    current = root
    leaf_lstat: Optional[os.stat_result] = None
    for idx, part in enumerate(parts):
        current = current / part
        try:
            st = os.lstat(current)
        except OSError:
            return None, None, "file not found or unreadable"
        if stat.S_ISLNK(st.st_mode) or _is_reparse_point(current):
            return None, None, "symlink or reparse point refused"
        if idx < len(parts) - 1:
            if not stat.S_ISDIR(st.st_mode):
                return None, None, "non-directory intermediate component"
        else:
            if not stat.S_ISREG(st.st_mode):
                return None, None, "not a regular file"
            leaf_lstat = st

    try:
        resolved = current.resolve(strict=True)
        resolved.relative_to(root_resolved)
    except (OSError, ValueError):
        return None, None, "path escapes active project"

    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = -1
    file_id: Optional[Tuple[int, int]] = None
    try:
        fd = os.open(str(current), flags)
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, None, "not a regular file"
        if leaf_lstat is not None and (fst.st_dev, fst.st_ino) != (
            leaf_lstat.st_dev,
            leaf_lstat.st_ino,
        ):
            return None, None, "file identity changed during open"
        file_id = (fst.st_dev, fst.st_ino)
        if fst.st_size > max_bytes:
            return None, None, "file exceeds 2 MiB detect cap"
        chunks: List[bytes] = []
        total = 0
        limit = max_bytes + 1
        while total < limit:
            chunk = os.read(fd, min(65536, limit - total))
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        if total > max_bytes:
            return None, None, "file exceeds 2 MiB detect cap"
        raw_bytes = b"".join(chunks)
    except OSError:
        return None, None, "file open/read failed"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        return None, None, "file is not valid UTF-8"
    return text, resolved, (None if file_id is not None else "stat error")


#: The five resolution sources a file-bearing card annotation paints
#: (R-B102-FILE.1): ``project`` / ``temp`` / ``loaded`` / ``external``
#: / ``missing``.
FLOW_REF_SOURCES = ("project", "temp", "loaded", "external", "missing")


class BrowseRequested(Message):
    """The operator pressed Browse beside a flow ref field (batch-102 Inc 7).

    Summary:
        Posted by :class:`FlowBuilderPanel` (its add form) and by
        :class:`FlowBlockEditScreen` (the edit modal) — E3 ruling 2: the
        APP coordinates :class:`~s19_app.tui.screens.FileRefChooserScreen`,
        never the host.  Carries only the target input selector; the app
        writes the chosen ref back through the host's public
        ``apply_browsed_ref``.

    Args:
        input_id (str): The host input's CSS selector (``#flow_ref``,
            ``#flow_ref_a``, ``#flow_edit_ref``, …).
    """

    def __init__(self, input_id: str) -> None:
        super().__init__()
        self.input_id = input_id


def _norm_ref_text(text: str) -> str:
    """Normalize a ref for TEXTUAL comparison (E3 ruling 5): backslashes
    become separators and the case folds on Windows — pure string work,
    never a filesystem touch, never a path join."""
    if sys.platform == "win32":
        return text.replace("\\", "/").casefold()
    return text


_PROJECT_REF_SUBDIRS: Tuple[str, ...] = ("patches", "checks")


def _project_child_names(project_root: Optional[Path]) -> Tuple[str, ...]:
    """The project dir's direct-child plus safe ``patches/`` & ``checks/`` regular file names.

    Only the project listing is read; the ref itself is never joined to the
    root. Links, junctions/reparse points, non-files, and Win32 trailing
    dot/space names are omitted, matching the chooser's candidate construction.
    """
    if project_root is None:
        return ()
    root = Path(project_root)
    try:
        root_stat = os.lstat(root)
    except OSError:
        return ()
    if not stat.S_ISDIR(root_stat.st_mode) or _is_reparse_point(root):
        return ()
    try:
        entries = sorted(root.iterdir())
    except OSError:
        return ()
    names: List[str] = []
    for entry in entries:
        if entry.name != entry.name.rstrip(" ."):
            continue
        try:
            entry_stat = os.lstat(entry)
        except OSError:
            continue
        if not stat.S_ISREG(entry_stat.st_mode) or _is_reparse_point(entry):
            continue
        names.append(entry.name)
    for sub in _PROJECT_REF_SUBDIRS:
        sub_dir = root / sub
        try:
            sub_stat = os.lstat(sub_dir)
        except OSError:
            continue
        if not stat.S_ISDIR(sub_stat.st_mode) or _is_reparse_point(sub_dir):
            continue
        try:
            sub_entries = sorted(sub_dir.iterdir())
        except OSError:
            continue
        for entry in sub_entries:
            if entry.name != entry.name.rstrip(" ."):
                continue
            try:
                entry_stat = os.lstat(entry)
            except OSError:
                continue
            if not stat.S_ISREG(entry_stat.st_mode) or _is_reparse_point(entry):
                continue
            names.append(f"{sub}/{entry.name}")
    return tuple(sorted(names))


def resolve_flow_ref_source(
    ref: str,
    project_root: Optional[Path],
    temp_files: Sequence[str],
    loaded_names: Sequence[str],
    project_names: Optional[Sequence[str]] = None,
) -> str:
    """Classify one flow ref's resolution source (R-B102-FILE.1, R-B102-FILE.7).

    Summary:
        The classifier (E3 ruling 5): normalized string comparison against
        the candidate/project listings — the ref itself is never joined to
        a root. When ``project_names`` is omitted, the project listing is
        read from ``project_root`` (regular non-link children only). An
        absolute ref (either separator convention), a drive-relative
        ``C:file``, any ``..`` component, a NUL or any otherwise unknown
        shape classifies ``missing``; an ``external/`` first component
        classifies ``external`` (precedence external > project > temp >
        loaded, E3 ruling 6); membership in the project / temp / loaded
        lists classifies accordingly; anything still unknown is
        ``missing``.

    Args:
        ref (str): The block's stored ref (untrusted text).
        project_root (Optional[Path]): The active project dir; read only to
            list direct-child names when ``project_names`` is omitted.
        temp_files (Sequence[str]): The workarea temp file names.
        loaded_names (Sequence[str]): The loaded artifact file names.
        project_names (Optional[Sequence[str]]): The active project's
            direct-child file names. When omitted, the classifier reads
            that listing from ``project_root`` (regular non-link files
            only). Either way the ref itself is never joined to the root;
            classification is by normalized name membership.

    Returns:
        str: One of :data:`FLOW_REF_SOURCES`.
    """
    if not isinstance(ref, str) or not ref:
        return "missing"
    if "\x00" in ref:
        return "missing"
    if PureWindowsPath(ref).is_absolute() or PurePosixPath(ref).is_absolute():
        return "missing"
    if PureWindowsPath(ref).drive:
        return "missing"  # drive-relative ("C:file") is not project-resolvable
    norm = _norm_ref_text(ref)
    if not norm or norm.startswith("/"):
        return "missing"
    parts = [part for part in norm.split("/") if part not in ("", ".")]
    if not parts or ".." in parts:
        return "missing"
    if parts[0] == PROJECT_EXTERNAL_SUBDIR:
        return "external"
    project_list = (
        project_names
        if project_names is not None
        else _project_child_names(project_root)
    )
    project_set = {_norm_ref_text(n) for n in project_list}
    temp_set = {_norm_ref_text(t) for t in temp_files}
    loaded_set = {_norm_ref_text(n) for n in loaded_names}
    if norm in project_set:
        return "project"
    if norm in temp_set:
        return "temp"
    if norm in loaded_set:
        return "loaded"
    return "missing"


@dataclass(frozen=True)
class FlowRefContext:
    """The card-annotation resolution context (E3 ruling 7).

    Built by the app (the only side that may list directories) and handed
    to the panel through a provider callable, so every repaint classifies
    against the CURRENT project/temp/loaded listing.
    """

    project_root: Optional[Path]
    project_names: Tuple[str, ...]
    temp_names: Tuple[str, ...]
    loaded_names: Tuple[str, ...]

    def resolver(self) -> Callable[[str], str]:
        """The ``ref -> source`` closure the card renderer calls per ref."""

        def _resolve(ref: str) -> str:
            return resolve_flow_ref_source(
                ref,
                self.project_root,
                self.temp_names,
                self.loaded_names,
                self.project_names,
            )

        return _resolve



def _make_flow_block(
    kind: str,
    ref: str,
    gating: str = CHECK_GATING_ADVISORY,
    a2l_ref: Optional[str] = None,
) -> Optional[FlowBlock]:
    """Build a typed :class:`FlowBlock` from the panel's selection.

    Args:
        kind (str): The block-kind discriminator (``BLOCK_SOURCE`` — surfaced
            as "Load" — / ``BLOCK_PATCH`` / ``BLOCK_CHECK`` / ``BLOCK_WRITE_OUT``
            / ``BLOCK_CRC``). A2B blocks take the two-binding path
            (:meth:`FlowBuilderPanel._add_a2b_block`), not this single-ref
            helper.
        ref (str): The block's project-relative ref (image / doc / output name).
        gating (str): The CHECK gating flag (``CHECK_GATING_ADVISORY`` default
            or ``CHECK_GATING_BLOCK_OWN``); used only when
            ``kind == BLOCK_CHECK``.
        a2l_ref (Optional[str]): The optional A2L reference (the LOAD's
            *A2L default* / the PATCH's *A2L override*, R-FB-A2L.3/.4).
            Trimmed; blank or whitespace-only stores ``None``. Ignored for
            every other kind.

    Returns:
        Optional[FlowBlock]: The built block, or ``None`` for an unknown kind
        or an empty ref (the panel no-ops).
    """
    ref = ref.strip()
    if not ref:
        return None
    clean_a2l = a2l_ref.strip() if a2l_ref else ""
    if kind == BLOCK_SOURCE:
        return SourceBlock(ref, a2l_ref=clean_a2l or None)
    if kind == BLOCK_PATCH:
        return PatchBlock(ref, a2l_ref=clean_a2l or None)
    if kind == BLOCK_CHECK:
        return CheckBlock(ref, gating=gating)
    if kind == BLOCK_WRITE_OUT:
        return WriteOutBlock(ref)
    if kind == BLOCK_CRC:
        return CrcBlock(ref)
    return None




#: Block-status → frozen ``sev-*`` CSS class (LLR-088.1). Lives HERE, not in
#: the frozen ``color_policy.py`` (D4): the flow render maps a block STATUS
#: token to an existing ``.sev-*`` class directly, it does not route through
#: ``SEVERITY_CLASS_MAP`` (which keys on ``ValidationSeverity``). 0 diff to the
#: frozen file. Every ``BLOCK_STATUS_*`` token has an entry (no unmapped status).
_BLOCK_STATUS_SEV_CLASS = {
    BLOCK_STATUS_OK: "sev-ok",
    BLOCK_STATUS_NOTICES: "sev-warning",
    BLOCK_STATUS_ERROR: "sev-error",
    BLOCK_STATUS_SKIPPED: "sev-neutral",
    # prototype v3: a waiting external step is a PAUSE, not a failure —
    # amber, the advisory carrier.
    BLOCK_STATUS_WAITING: "sev-warning",
}

#: A per-status gutter glyph (enum-derived, never file-derived). batch-97
#: Inc-5 (D7): every glyph here paints one cell in Windows Terminal; the
#: error mark is ``✗`` (U+2717) — ``✖`` (U+2716) painted as a two-cell emoji
#: over the next cell, and ``✗`` already means error in the Execution cables.
_BLOCK_STATUS_GLYPH = {
    BLOCK_STATUS_OK: "●",        # ● ok
    BLOCK_STATUS_NOTICES: "◈",   # ◈ notices
    BLOCK_STATUS_ERROR: "✗",     # ✗ error
    BLOCK_STATUS_SKIPPED: "○",   # ○ skipped
    # prototype v3: □ — a queued chain cell (the fx_a ▓/□ doctrine): a
    # waiting external step is the chain waiting for the human. (⏸ U+23F8
    # falls to a blue emoji in Windows Terminal even with VS15 — measured.)
    BLOCK_STATUS_WAITING: "□",   # □ waiting for a human
}

#: Flow-status → (banner text, ``sev-*`` class) (LLR-088.5). The banner text is
#: derived from the status ENUM, so it is NOT a markup sink (out of the C-17
#: sweep — the coordinator's exclusion, security F1).
_FLOW_STATUS_BANNER = {
    FLOW_STATUS_OK: ("CLEAN", "sev-ok"),
    FLOW_STATUS_ISSUES: ("ISSUES", "sev-warning"),
    FLOW_STATUS_ERROR: ("FAILED", "sev-error"),
    # prototype v3 (the external step): the paused banner — the run waits
    # for the human at an external step (English since batch-97 LLR-147.5).
    FLOW_STATUS_PAUSED: ("PAUSED - WAITING FOR A HUMAN", "sev-warning"),
}

#: The Builder's banner for a finished run whose blocks carry notices only
#: (no block in error): ``ISSUES`` read as a failure (batch-97 operator
#: decision 4, LED-…97.27, superseding LLR-088.5's word for that case);
#: ``ISSUES`` stays for a finished run with a block in error.
_NOTICES_BANNER = ("NOTICES", "sev-warning")

#: The memory ribbon's fixed cell budget. A FIXED strip sized to clear the
#: tightest supported regime's measured content width — so it fits the 80×24
#: floor AND every wider regime with no horizontal overflow (LLR-088.4,
#: C-13/C-23/C-29). MEASURED in the mounted ``#flow_result`` via
#: ``App.run_test`` — NOT inherited from the HTML prototype's ~82/150-col
#: budget (C-16). The table is batch-51's, when ``#flow_result`` had a full
#: border and padding; since batch-97 Inc-5 it has only a top rule row and
#: ``padding: 0 1``, so every content width is wider than listed and 48 cells
#: still clear the floor. Measured content widths (both axes, over a real
#: LOAD→WRITE-OUT run, batch-51):
#:
#: ===========  ==============================  ====================
#: regime       ``#flow_result`` content width  region (border+pad)
#: ===========  ==============================  ====================
#: 80×24        **70**  ← binding floor          74  (= 70 + 2 + 2)
#: 120×30       92                               96
#: 160×40       132                              136
#: ===========  ==============================  ====================
#:
#: 48 cells clears the binding 70-col floor by 22, so the strip never wraps or
#: overflows at any regime. ``test_flow_builder_render.py::


#: The single-ref input's field label and placeholder, per kind (fb_A: the
#: contextual add form names what the kind needs).
_REF_FIELD: Mapping[str, Tuple[str, str]] = {
    BLOCK_SOURCE: ("image file", "e.g. prg.s19"),
    BLOCK_PATCH: ("change doc", "e.g. calib_hotfix.json"),
    BLOCK_CHECK: ("check doc", "e.g. baseline.chk.json"),
    BLOCK_CRC: ("CRC template", "e.g. crc.json"),
    BLOCK_WRITE_OUT: ("output file", "e.g. fw_app_patched.s19"),
}

#: The path-bearing add inputs of each kind (LLR-146.3 order) and the label
#: the form shows beside each — the NUL refusal of the add form (S4-1, I-6)
#: names the field by that label (gate fold ux L1, LED-…97.28).
_ADD_PATH_INPUTS: Mapping[str, Tuple[Tuple[str, str], ...]] = {
    BLOCK_SOURCE: (
        ("#flow_ref", _REF_FIELD[BLOCK_SOURCE][0]),
        ("#flow_a2l_ref", "A2L default"),
    ),
    BLOCK_PATCH: (
        ("#flow_ref", _REF_FIELD[BLOCK_PATCH][0]),
        ("#flow_a2l_ref", "A2L override"),
    ),
    BLOCK_CHECK: (("#flow_ref", _REF_FIELD[BLOCK_CHECK][0]),),
    BLOCK_CRC: (("#flow_ref", _REF_FIELD[BLOCK_CRC][0]),),
    BLOCK_WRITE_OUT: (("#flow_ref", _REF_FIELD[BLOCK_WRITE_OUT][0]),),
    BLOCK_A2B: (("#flow_ref_a", "image A"), ("#flow_ref_b", "image B")),
    BLOCK_EXTERNAL_STEP: (("#flow_ext_log", "log"), ("#flow_ext_output", "output file")),
    BLOCK_REPORT: (("#flow_report_title", "report title"),),
}

#: Browse chip id → host input selector (batch-102 Inc 7): the add form's
#: Browse chips sit beside exactly the file-ref inputs (never the EXT-STEP
#: log/output — those are produced outside the app, not read by a block).
_BROWSE_INPUTS: Mapping[str, str] = {
    "flow_browse": "#flow_ref",
    "flow_a2l_browse": "#flow_a2l_ref",
    "flow_ref_a_browse": "#flow_ref_a",
    "flow_ref_b_browse": "#flow_ref_b",
}


def nul_add_refusal(kind: str, values: Mapping[str, str]) -> Optional[str]:
    """The add form's NUL refusal line, or ``None`` (LLR-146.14, S4-1).

    Summary:
        Checks the chosen kind's path-bearing inputs, in form order, for a
        NUL character — the one character no path may hold.

    Args:
        kind (str): The chosen block kind.
        values (Mapping[str, str]): Input id (``#flow_ref`` …) → typed text.

    Returns:
        Optional[str]: For the first path-bearing input of ``kind`` holding a
        NUL character, one English line naming the loader's code for that
        field (``FLOW-UNSAFE-REF``) and the kind and field as the form labels
        them, e.g. ``Add refused: [FLOW-UNSAFE-REF] WRITE-OUT output file
        holds a NUL character - not a path`` (the value is never echoed);
        ``None`` when every path-bearing input is clean.

    Data Flow:
        - ``_ADD_PATH_INPUTS[kind]`` → (input id, field label) pairs → the
          first id whose text holds a NUL → the refusal line.

    Dependencies:
        Uses:
            - ``_ADD_PATH_INPUTS`` / ``_KIND_LOOK`` (labels),
              ``flow_persistence_service.FLOW_UNSAFE_REF`` (the loader's code)
        Used by:
            - ``FlowBuilderPanel.on_button_pressed`` (the ``flow_add`` branch,
              before any block is built)
    """
    for input_id, field_label in _ADD_PATH_INPUTS.get(kind, ()):
        if "\x00" in values.get(input_id, ""):
            kind_label = _KIND_LOOK.get(kind, ("", kind.upper(), "", ""))[1]
            return (
                f"Add refused: [{fps.FLOW_UNSAFE_REF}] {kind_label} {field_label} "
                "holds a NUL character - not a path"
            )
    return None





def _card_rows(blocks: Sequence[FlowBlock], index: int) -> Tuple[List[Tuple[str, str]], Tuple[str, str], str]:
    """(inputs as (label, painted value), (output label, value), note) of one
    card. Values are clipped by kind of text: a command keeps its head, every
    ref and path its tail (LLR-146.4); file-derived text is scrubbed (C-17)."""
    block = blocks[index]
    scrub = lambda s: safe_text(s).plain  # noqa: E731 - the one sink guard
    prev = ("image", f"← #{index}" if index > 0 else "—")
    if isinstance(block, SourceBlock):
        return [("file", scrub(block.image_ref)), ("fmt", block.file_type)], ("out", "image"), ""
    if isinstance(block, PatchBlock):
        return [prev, ("doc", scrub(block.change_doc_ref))], ("out", "image"), ""
    if isinstance(block, CheckBlock):
        return [prev, ("doc", scrub(block.check_doc_ref))], ("out", "image"), f"gating {block.gating}"
    if isinstance(block, CrcBlock):
        return [prev, ("tpl", scrub(block.config_ref))], ("out", "image"), ""
    if isinstance(block, WriteOutBlock):
        return [prev], ("out · file", scrub(block.output_name)), f"fmt {block.fmt}"
    if isinstance(block, ExternalStepBlock):
        noun = "cmd" if block.mode == EXTERNAL_MODE_TERMINAL else "instr"
        return (
            [prev, (noun, scrub(block.instruction)), ("log", scrub(block.log_ref))],
            ("out · file", scrub(block.output_path)),
            "",
        )
    if isinstance(block, A2BBlock):
        return (
            [("A", scrub(_binding_label(block.image_a))), ("B", scrub(_binding_label(block.image_b)))],
            ("out", "report"),
            "",
        )
    if isinstance(block, ReportBlock):
        specs = resolve_report_sources(block, blocks[:index])
        inc_cnt = sum(1 for spec in specs if spec.included)
        tot_cnt = len(specs)
        feeds = f"{inc_cnt}/{tot_cnt} upstream" if tot_cnt else "auto (0 upstream)"
        fmt_str = block.report_format.upper()
        out_str = (
            "reports/*.md+.html"
            if block.report_format == REPORT_FMT_BOTH
            else f"reports/*.{block.report_format}"
        )
        note = scrub(block.title) if block.title else "F2 facet matrix"
        return [("feeds", feeds), ("fmt", fmt_str)], ("out", out_str), note
    return [], ("out", "report marker"), ""





def _card_a2l_rows(
    blocks: Sequence[FlowBlock], index: int, inner: int
) -> List[Tuple[str, str, str, str]]:
    """One card's A2L input rows as ``(label, value, label style, value style)``,
    each value strictly ``<= inner`` cells (Variant C, `R-FB-A2L.8` … `.10`)."""
    if inner <= 0:
        return []
    block = blocks[index]
    if isinstance(block, SourceBlock) and block.a2l_ref:
        value = clip_tail(safe_text(block.a2l_ref).plain, inner)
        return [("a2l default", value, CYAN, "bold " + CYAN)]
    if isinstance(block, PatchBlock):
        if block.a2l_ref:
            value = clip_tail(safe_text(block.a2l_ref).plain, inner)
            return [("a2l override", value, PURPLE, "bold " + PURPLE)]
        inherited = _nearest_upstream_source_a2l(blocks, index)
        if inherited is not None:
            load_num, a2l_ref = inherited
            prefix = f"← #{load_num} "
            value = prefix + clip_tail(
                safe_text(a2l_ref).plain, max(1, inner - len(prefix))
            )
            return [("a2l inherit", clip_head(value, inner), DGRAY, LBLUE)]
    return []


def _annotated_file_refs(block: FlowBlock) -> List[Tuple[str, str]]:
    """The block's READ file refs as (slot label, ref) pairs (E3 ruling 6).

    Only SOURCE/PATCH/CHECK/CRC refs and A2B FILE bindings carry the
    reading annotation — never WRITE_OUT outputs, EXT-STEP logs/outputs
    or A2B ``#n`` flow bindings (those are not file reads).
    """
    if isinstance(block, SourceBlock):
        return [("file", block.image_ref)]
    if isinstance(block, PatchBlock):
        return [("doc", block.change_doc_ref)]
    if isinstance(block, CheckBlock):
        return [("doc", block.check_doc_ref)]
    if isinstance(block, CrcBlock):
        return [("tpl", block.config_ref)]
    if isinstance(block, A2BBlock):
        out: List[Tuple[str, str]] = []
        for label, binding in (("A", block.image_a), ("B", block.image_b)):
            if binding is not None and binding.source == A2B_INPUT_FILE:
                out.append((label, binding.ref))
        return out
    return []


#: The ``missing`` annotation's style (R-TB4.19): bold alert RED (``insight_style.RED``,
#: 39.3° from ``WAITING_HUMAN``, distinct from Rich ``[red]``) sets unresolved file
#: references apart from dim resolved origin annotations.
_S_MISSING = "bold " + RED

#: The A2L origin line's fixed prefixes (E3-R4): ``↳ a2l `` (6 cells) for a
#: resolved reference and ``✗ missing a2l: `` (15 cells) for one that
#: resolves to nothing. Every line is clamped to the card's inner width.
_A2L_ORIGIN_PREFIX = "↳ a2l "
_A2L_MISSING_PREFIX = "✗ missing a2l: "


def _card_annotations(
    block: FlowBlock, resolver: Callable[[str], str], width: int
) -> List[Text]:
    """One card's stacked origin lines, strictly ``<= width`` cells each
    (`R-FB-A2L.11` / `.12`, E3-R4)."""
    lines: List[Text] = []
    primary = _card_annotation(block, resolver, width)
    if primary is not None:
        lines.append(primary)
    a2l_ref = getattr(block, "a2l_ref", None)
    if not a2l_ref or width <= 0:
        return lines
    plain = safe_text(a2l_ref).plain
    source = safe_text(resolver(a2l_ref)).plain
    is_source = isinstance(block, SourceBlock)
    if source == "missing":
        style = "bold " + RED
        line = Text()
        if width > len(_A2L_MISSING_PREFIX) + 1:
            line.append(_A2L_MISSING_PREFIX, style=style)
            line.append(clip_tail(plain, width - len(_A2L_MISSING_PREFIX)), style=style)
        else:
            line.append(clip_head(_A2L_MISSING_PREFIX + plain, width), style=style)
        lines.append(line)
        return lines
    prefix_style = CYAN if is_source else PURPLE
    tail_style = LBLUE if is_source else PURPLE
    line = Text()
    body = f"{source}: {plain}"
    if width > len(_A2L_ORIGIN_PREFIX) + 1:
        line.append(_A2L_ORIGIN_PREFIX, style=prefix_style)
        line.append(
            clip_head(body, width - len(_A2L_ORIGIN_PREFIX)), style=tail_style
        )
    else:
        line.append(clip_head(_A2L_ORIGIN_PREFIX + body, width), style=prefix_style)
    lines.append(line)
    return lines


def _card_annotation(
    block: FlowBlock, resolver: Callable[[str], str], width: int
) -> Optional[Text]:
    """One card's origin annotation row, or ``None`` without a file-bearing
    READ ref (E3 ruling 6 — a WRITE_OUT-only card shows no ``missing``
    noise).

    Resolved origins paint dim as ``↳ <source>: <ref>``; ``missing``
    paints bold alert RED and names the ref (``missing: <ref>``) so a bare
    ref can never read as resolved. Every file-derived string rides
    ``safe_text`` — literal text, zero markup spans (R-B102-FILE.7).
    """
    pairs = _annotated_file_refs(block)
    if not pairs:
        return None
    multi = len(pairs) > 1
    slot_w = max(6, (width - 2 * (len(pairs) - 1)) // len(pairs) - (2 if multi else 0)) if multi else width
    line = Text()
    for index, (label, ref) in enumerate(pairs):
        if index:
            line.append("  ", style=_S_DIM)
        if multi:
            line.append(f"{label} ", style=_S_DIM)
        source = resolver(ref)
        if source == "missing":
            if multi and slot_w < 11:
                line.append("miss", style=_S_MISSING)
            else:
                name = clip_head(safe_text(ref).plain, max(4, slot_w - 9))
                line.append("missing: ", style=_S_MISSING)
                line.append(name, style=_S_MISSING)
        else:
            rendered = clip_head(
                f"↳ {source}: {safe_text(ref).plain}", max(6, slot_w)
            )
            line.append(rendered, style=_S_DIM)
    return line


def _is_a2b_flow_slot(block: FlowBlock, slot_name: str) -> bool:
    """Return True iff ``block`` is an ``A2BBlock`` whose ``slot_name`` binding is typed ``A2B_INPUT_FLOW``."""
    if not isinstance(block, A2BBlock):
        return False
    binding = block.image_a if slot_name == "A" else (block.image_b if slot_name == "B" else None)
    return binding is not None and binding.source == A2B_INPUT_FLOW


def _card_lines(
    blocks: Sequence[FlowBlock],
    index: int,
    card_w: int,
    rows_in: int,
    annotations: Optional[Sequence[Optional[Text]]] = None,
    annotation_row: bool = False,
    selected: bool = False,
    compact: bool = False,
) -> List[Text]:
    """One card of exact ``card_w`` cells in full (``7 + 2·rows_in (+ origin rows)``
    lines) or compact (``6 (+ origin rows)`` lines) density (R-TB4.17, R-TB4.19,
    R-FB-A2L.8..12)."""
    block = blocks[index]
    glyph, label, colour, does = flow_kind_look(block.kind)
    ins, (out_label, out_value), note = _card_rows(blocks, index)
    inner = card_w - 4
    ext = isinstance(block, ExternalStepBlock)
    rule_style = ("bold " + HILITE) if selected else _S_RULE

    def row_text(text: Text) -> Text:
        t = text.copy()
        if t.cell_len > inner:
            t.truncate(inner, overflow="ellipsis")
        line = Text("│ ", style=rule_style)
        line.append_text(t)
        line.append(" " * max(0, inner - t.cell_len) + " │", style=rule_style)
        return line

    def row(text: str = "", style: str = VALUE) -> Text:
        return row_text(Text(text, style=style))

    number = str(index + 1)
    head = Text("╭─ ", style=rule_style)
    head.append(number, style=("bold " + HILITE) if selected else _S_DIM)
    head.append(" " + "─" * (card_w - 5 - len(number)) + "╮", style=rule_style)

    if compact:
        lines: List[Text] = [
            head,
            row(clip_head(f"{glyph} {label}", inner), "bold " + colour),
        ]
        if isinstance(block, A2BBlock):
            a_val = ins[0][1] if len(ins) > 0 else "—"
            b_val = ins[1][1] if len(ins) > 1 else "—"
            a_is_flow = _is_a2b_flow_slot(block, "A")
            b_is_flow = _is_a2b_flow_slot(block, "B")
            a_budget = max(2, inner - len("A  · in · B"))
            a_shown = a_val if a_is_flow else clip_tail(a_val, a_budget)
            if cell_len(a_shown) > a_budget:
                _a_trunc = Text(a_shown)
                _a_trunc.truncate(a_budget, overflow="ellipsis")
                a_shown = _a_trunc.plain
            lbl_line = Text("A ", style=_S_DIM)
            lbl_line.append(a_shown, style=LBLUE if a_is_flow else VALUE)
            lbl_line.append(" · in · B", style=_S_DIM)
            lines.append(row_text(lbl_line))
            lines.append(row(clip_tail(b_val, inner), LBLUE if b_is_flow else VALUE))
        elif ext:
            cmd_val = ins[1][1] if len(ins) > 1 else ""
            lines.append(row(clip_head(f"{block.mode} · human", inner), _S_DIM))
            lines.append(row(clip_head(cmd_val, inner), VALUE))
        elif isinstance(block, ReportBlock):
            feeds = ins[0][1] if len(ins) > 0 else ""
            fmt_s = ins[1][1] if len(ins) > 1 else ""
            lines.append(row(clip_head("in · feeds", inner), _S_DIM))
            lines.append(row(clip_head(f"{feeds} · {fmt_s}" if fmt_s else feeds, inner), VALUE))
        elif isinstance(block, (PatchBlock, CheckBlock, CrcBlock)) and len(ins) >= 2:
            pname, pval = ins[1]
            lines.append(row(clip_head(f"in · {pname}", inner), _S_DIM))
            lines.append(row(clip_tail(pval, inner), VALUE))
        elif ins:
            pname, pval = ins[0]
            lines.append(row(clip_head(f"in · {pname}", inner), _S_DIM))
            lines.append(row(clip_tail(pval, inner), VALUE))
        else:
            lines.extend([row(), row()])
        if annotation_row:
            for annotation in annotations or ():
                lines.append(row_text(annotation) if annotation is not None else row())
        out_line = Text("out · ", style=_S_DIM)
        out_line.append(clip_tail(out_value, max(1, inner - 6)), style=_S_OUT)
        lines.append(row_text(out_line))
        lines.append(Text("╰" + "─" * (card_w - 2) + "╯", style=rule_style))
        return lines

    sub = f"{block.mode} · human" if ext else does
    lines = [head, row(clip_head(f"{glyph} {label}", inner), "bold " + colour), row(clip_head(sub, inner), _S_DIM)]
    a2l_rows = _card_a2l_rows(blocks, index, inner)
    for slot in range(rows_in):
        if slot < len(ins):
            name, value = ins[slot]
            keep = clip_head if ext and name in ("cmd", "instr") else clip_tail
            val_style = LBLUE if _is_a2b_flow_slot(block, name) else VALUE
            lines.append(row(clip_head(f"in · {name}", inner), _S_DIM))
            lines.append(row(keep(value, inner), val_style))
        elif slot < len(ins) + len(a2l_rows):
            name, value, label_style, value_style = a2l_rows[slot - len(ins)]
            lines.append(row(clip_head(f"in · {name}", inner), label_style))
            lines.append(row(value, value_style))
        else:
            lines.extend([row(), row()])
    if annotation_row:
        for annotation in annotations or ():
            lines.append(row_text(annotation) if annotation is not None else row())
    lines.append(row(clip_head(note, inner), _S_DIM))
    lines.append(row(clip_head(out_label, inner), _S_DIM))
    lines.append(row(clip_tail(out_value, inner), _S_OUT))
    lines.append(Text("╰" + "─" * (card_w - 2) + "╯", style=rule_style))
    return lines


def pipeline_card_x_span(
    index: int, count: int, card_w: int, spare: int = 0
) -> Optional[Tuple[int, int]]:
    """Return ``(start_x, end_x)`` of 0-based card ``index`` inside ``#flow_pipeline``, or ``None`` (R-TB4.18)."""
    if count <= 0 or card_w <= 0 or not (0 <= index < count):
        return None
    cursor = 0
    for idx in range(index):
        cursor += card_w + CABLE_W + (1 if idx < spare else 0)
    return (cursor, cursor + card_w)


def pipeline_card_index_at(
    x: int, count: int, card_w: int, spare: int = 0
) -> Optional[int]:
    """Return the 0-based card index at horizontal content offset ``x``, or ``None`` on a cable or outside bounds (R-BE.4a)."""
    if count <= 0 or card_w <= 0 or x < 0:
        return None
    cursor = 0
    for idx in range(count):
        if cursor <= x < cursor + card_w:
            return idx
        cursor += card_w + CABLE_W + (1 if idx < spare else 0)
    return None


def pipeline_text(
    blocks: Sequence[FlowBlock],
    card_w: int,
    spare: int = 0,
    resolver: Optional[Callable[[str], str]] = None,
    selected_index: Optional[int] = None,
    compact: bool = False,
) -> Text:
    """The chain as one row of equal-height cards joined by cables (fb_A).

    Args:
        blocks (Sequence[FlowBlock]): The chain, in order.
        card_w (int): Every card's width (``pipeline_layout``).
        spare (int): How many cables, the first ones, take one more cell
            (``pipeline_layout``), so the chain fills the rail.
        resolver (Optional[Callable[[str], str]]): The contextual ref
            classifier (E3 ruling 7).  With a resolver, every card with a
            file-bearing READ ref gains one origin-annotation row (dim
            ``↳ <source>: <ref>`` / the bold ``missing: <ref>``);
            without one — or when no card holds an annotated ref — the
            chain keeps its shipped shape byte for byte.

    Returns:
        Text: Every card ``card_w`` cells and ``7 + 2·m (+ 1)`` rows, ``m``
        the most inputs any card shows (2, or 3 with an EXT-STEP); the cable
        ``───▶`` (``────▶`` when widened) on the output row between
        consecutive cards; with no blocks, the one empty-state line.

    Data Flow:
        - ``blocks`` → ``_card_rows`` / ``_card_lines`` per card → rows joined
          left to right with the cables. Pure projection of ``blocks``; every
          file-derived string goes through ``safe_text`` in ``_card_rows`` /
          ``_card_annotation``.

    Dependencies:
        Uses:
            - ``_card_lines``, ``clip_head`` / ``clip_tail``, ``_KIND_LOOK``
        Used by:
            - ``FlowBuilderPanel.compose`` / ``_refresh_blocks``
    """
    if not blocks:
        text = Text()
        text.append("No blocks yet", style="bold " + VALUE)
        text.append(" — a chain starts with ", style=_S_DIM)
        text.append("◉ LOAD", style="bold " + HILITE)
        text.append(": pick it below, type the image file, press ", style=_S_DIM)
        text.append("Add", style="bold " + HILITE)
        text.append(".", style=_S_DIM)
        return text
    rows_in = max(
        len(_card_rows(blocks, i)[0]) + len(_card_a2l_rows(blocks, i, card_w - 4))
        for i in range(len(blocks))
    )
    annotations: Optional[List[List[Optional[Text]]]] = None
    if resolver is not None:
        per_card = [
            _card_annotations(blocks[i], resolver, card_w - 4)
            for i in range(len(blocks))
        ]
        if any(per_card):
            origin_rows = max(len(lines) for lines in per_card)
            annotations = [
                list(lines) + [None] * (origin_rows - len(lines))
                for lines in per_card
            ]
    cards = [
        _card_lines(
            blocks, i, card_w, rows_in,
            annotations[i] if annotations is not None else None,
            annotation_row=annotations is not None,
            selected=(selected_index == i),
            compact=compact,
        )
        for i in range(len(blocks))
    ]
    height = len(cards[0])
    out_row = height - 2
    lines: List[Text] = []
    for y in range(height):
        line = Text()
        for i, card in enumerate(cards):
            line.append_text(card[y])
            if i < len(cards) - 1:
                cable_w = CABLE_W + (1 if i < spare else 0)
                if y == out_row:
                    line.append("─" * (cable_w - 1) + "▶", style=_S_CABLE)
                else:
                    line.append(" " * cable_w)
        lines.append(line)
    return _join_lines(lines)





class FlowPipelineCanvas(Static):
    """Focusable & clickable Static canvas for ``#flow_pipeline`` block cards (R-BE.4a, R-TB4.18)."""

    can_focus = True

    class CardClicked(Message):
        """Posted when a pipeline block card is clicked or double-clicked."""

        def __init__(self, index: int, activate: bool = False) -> None:
            super().__init__()
            self.index = index
            self.activate = activate

    class KeyAction(Message):
        """Posted when keyboard navigation/edit/remove fires on a focused pipeline canvas."""

        def __init__(self, action: str) -> None:
            super().__init__()
            self.action = action

    _KEY_MAP: Mapping[str, str] = {
        "left": "prev",
        "right": "next",
        "home": "first",
        "end": "last",
        "enter": "edit",
        "delete": "remove",
        "backspace": "remove",
    }

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._card_count: int = 0
        self._card_w: int = CARD_MIN_W
        self._spare: int = 0

    def set_card_geometry(self, count: int, card_w: int, spare: int) -> None:
        self._card_count = count
        self._card_w = card_w
        self._spare = spare

    def _is_interactive(self) -> bool:
        """Return True iff visible, non-empty, and on the active top screen (SR2-1)."""
        if not self.is_mounted or self._card_count <= 0 or not self.display:
            return False
        if self.region.area <= 0:
            return False
        try:
            if self.app.screen is not self.screen:
                return False
        except Exception:
            return False
        return all(getattr(anc, "display", True) for anc in self.ancestors)

    def on_click(self, event: events.Click) -> None:
        if not self._is_interactive():
            return
        idx = pipeline_card_index_at(
            int(event.x), self._card_count, self._card_w, self._spare
        )
        if idx is None:
            return
        event.stop()
        self.focus(scroll_visible=False)
        self.post_message(self.CardClicked(idx, activate=event.chain >= 2))

    def on_key(self, event: events.Key) -> None:
        action = self._KEY_MAP.get(event.key)
        if action is None or not self.has_focus or not self._is_interactive():
            return
        event.stop()
        event.prevent_default()
        self.post_message(self.KeyAction(action))


class FlowBuilderPanel(ScrollableContainer):
    """Rail-8 Flow Builder — the pipeline rail (batch-97 Inc-5, fb_A).

    Summary:
        batch-97 (HLR-146): an identity ribbon (name, saved glyph, kind
        summary, session path tail), the chain as ONE row of cards joined by
        cables in a frame exactly as tall as the cards, a kind-chip palette
        with an add form showing only the chosen kind's inputs, the copy /
        paste strip — one pick number feeding Copy (empty = last), Paste,
        and the batch-102 Inc-6 Edit / Remove pair — with
        ``Variables (n)``, the foot row with Run as the one
        filled action, and the result area under Run as the growing region.
        The A2B diff block (HLR-014) binds each
        image input to a flow output (``#<n>``) or a file, refused at wiring
        time when both inputs are external / the reference is downstream / the
        target produces no image — a refused binding never enters the flow, so
        0 reports are produced for it. Run/Save/Load post the same message
        family as the tracer (the B2 move changed the panel's ADDRESS, not its
        contract). Presentational — it imports the ``flow_model`` data types
        read-only (no engine), and EVERY dynamic string renders markup-safe
        via ``safe_text`` (C-17).

    Data Flow:
        - Kind chip / Add → block appended to ``self._blocks`` → pipeline,
          ribbon and legend repaint.
        - Run → ``RunRequested(Flow(blocks=self._blocks), FLOW_SCOPE_SINGLE)``
          → app → ``run_flow`` → :meth:`render_result`.

    Dependencies:
        Uses:
            - ``flow_model`` (block dataclasses + the A2B binding grammar,
              read-only)
            - ``flow_persistence_service`` (``flow_to_dict`` /
              ``dict_to_flow`` for copy and paste, the ``FLOW_UNSAFE_REF``
              code)
            - ``safe_text`` (markup-safe render)
        Used by:
            - ``S19TuiApp._compose_screen_flow`` /
              ``S19TuiApp.on_flow_builder_panel_run_requested``
    """

    DEFAULT_CSS = """
    FlowBuilderPanel.-narrow-funnel #flow_funnel_name {
        width: 12;
        margin-right: 1;
    }
    FlowBuilderPanel #flow_funnel_detect {
        margin-right: 0;
    }
    """

    #: The kind chips' options (label, ``kind`` value), one chip per entry in
    #: palette order. SOURCE is surfaced as "Load" (LLR-088.7 / D1) but keeps
    #: the ``BLOCK_SOURCE`` ("source") discriminator so batch-53 persistence is
    #: unaffected. The A2B entry is one chip; its two bindings use the
    #: dedicated ``#flow_ref_a`` / ``#flow_ref_b`` inputs (visible only for A2B).
    _KIND_OPTIONS = [
        ("Load (image)", BLOCK_SOURCE),
        ("Patch (change doc)", BLOCK_PATCH),
        ("Check (address list)", BLOCK_CHECK),
        ("CRC (template)", BLOCK_CRC),
        ("Write-out (file)", BLOCK_WRITE_OUT),
        ("A2B diff (2 inputs)", BLOCK_A2B),
        # prototype v3 (spec "paso externo"): the human-gated step.
        ("External step (human)", BLOCK_EXTERNAL_STEP),
        # F2 (Auto-Wired Facet Matrix, R-FLOW-RPTB.17): configurable report block.
        ("Report (auto-wired)", BLOCK_REPORT),
    ]

    _REPORT_FORMAT_OPTIONS = [
        ("MD", REPORT_FMT_MD),
        ("HTML", REPORT_FMT_HTML),
        ("Both", REPORT_FMT_BOTH),
    ]

    _REPORT_PRESET_OPTIONS = [
        ("All Auto", REPORT_PRESET_ALL_AUTO),
        ("Checks Only", REPORT_PRESET_CHECKS_ONLY),
        ("Exec Summary", REPORT_PRESET_EXEC_SUMMARY),
    ]

    #: The external-step mode options (label, mode value) — TERMINAL runs an
    #: exact command outside the app; MANUAL shows the instruction. Both
    #: ALWAYS carry the mandatory log + the output file (spec v3). Labels fit
    #: the one-row mode select (batch-97 Inc-5).
    _EXT_MODE_OPTIONS = [
        ("Terminal", EXTERNAL_MODE_TERMINAL),
        ("Manual", EXTERNAL_MODE_MANUAL),
    ]

    #: The CHECK per-block gating options (label, gating value) — the minimal
    #: user-visible setter (LLR-086.1, the OPEN gating-UI flag). Read by Add
    #: only when the kind is CHECK; ignored otherwise.
    _GATING_OPTIONS = [
        ("advisory", CHECK_GATING_ADVISORY),
        ("block-own-op", CHECK_GATING_BLOCK_OWN),
    ]

    class RunRequested(Message):
        """The operator pressed Run — carries the composed flow to the app.

        Args:
            flow (Flow): The ordered typed-block flow to execute.
            scope (str): One of ``FLOW_SCOPES``. The Builder always sends
                ``FLOW_SCOPE_SINGLE`` (batch-97 LLR-146.12: multi-variant runs
                live in Flow Execution, one chain per variant); the field stays
                for the frozen message shape (batch-94 ``#D3``).
        """

        def __init__(self, flow: Flow, scope: str = FLOW_SCOPE_SINGLE) -> None:
            super().__init__()
            self.flow = flow
            self.scope = scope

    class SaveRequested(Message):
        """The operator pressed Save… — carries the current flow to the app.

        The app opens :class:`SaveFlowScreen` for the target name, then persists
        via ``save_flow_json`` (batch-53 FB-P1, LLR-003.2/.7).

        Args:
            flow (Flow): The current composed flow (name = the display name).
        """

        def __init__(self, flow: Flow) -> None:
            super().__init__()
            self.flow = flow

    class LoadRequested(Message):
        """The operator pressed Load… — the app opens :class:`LoadFlowScreen`.

        Carries nothing: the app lists ``flows/*.json`` and, on a chosen stem,
        loads through the hardened ``load_flow_json`` (LLR-003.3/.7).
        """

    class EditRequested(Message):
        """The operator pressed Edit on a picked block (batch-102 Inc 6).

        Alignment with Save/Load: the panel never pushes a modal itself —
        Save/Load post a request and the app owns the screen. The EXCEPTION
        to their payload shape is deliberate: those carry the WHOLE flow,
        this carries only the edit TARGET — the resolved index and the block
        object itself (frozen; the modal merges the wire, never mutates it).

        Args:
            index (int): The block's 0-based position in ``self._blocks``.
            block (FlowBlock): The picked block (for the modal's title + fields).
            base_dir (Optional[Path]): The edit-validation containment base,
                resolved exactly like Paste (session dir, else the app's
                ``active_project_dir``); ``None`` when no project is active
                — the modal still opens and its Save refuses in-modal.
        """

        def __init__(
            self, index: int, block: FlowBlock, base_dir: Optional[Path]
        ) -> None:
            super().__init__()
            self.index = index
            self.block = block
            self.base_dir = base_dir

    class RemoveRequested(Message):
        """The operator pressed Remove on a picked block (batch-102 Inc 6).

        The Remove twin of :class:`EditRequested`: carries the target index
        + block (the confirm names the kind); the app owns the confirm
        screen and re-enters through the public
        :meth:`FlowBuilderPanel.remove_block`.

        Args:
            index (int): The block's 0-based position in ``self._blocks``.
            block (FlowBlock): The picked block (its kind rides the confirm).
        """

        def __init__(self, index: int, block: FlowBlock) -> None:
            super().__init__()
            self.index = index
            self.block = block

    def __init__(self) -> None:
        super().__init__(id="flow_panel")
        self._blocks: List[FlowBlock] = []
        #: The block kind the chips chose (I-2): ``BLOCK_SOURCE`` at
        #: construction, read by ``+ Add`` and the first sync, written only
        #: with a value of ``_KIND_OPTIONS`` (S-1).
        self._kind: str = BLOCK_SOURCE
        #: Display name shown in the name strip; identity is the FILENAME on save.
        self._flow_name: str = "flow"
        #: Unsaved-edits flag — glyph ``●`` (dirty) / ``✓`` (saved), C-10 primary.
        self._dirty: bool = False
        #: The session artifact dir (the active project work area), shown on
        #: the ribbon (LLR-146.11); set by the app via :meth:`set_session_dir`.
        self._session_dir: Optional[str] = None
        #: The flow-level FUNNEL table (batch-96 B1) — ordered (name, value)
        #: pairs declared beside the pipeline; rides ``current_flow`` into
        #: Run/Save and is restored by ``set_blocks``.
        self._funnel: List[Tuple[str, str]] = []
        #: The block COPY/PASTE clipboard (batch-96 B2) — the WIRE dict of
        #: ONE block (the ``flow_to_dict`` projection), never a live
        #: instance, so a paste always builds a fresh block object.
        self._clipboard: Optional[dict] = None
        #: D21 layout state: ``(rail_w, ribbon_w, compact_cards, compact_h, narrow_w)``.
        self._layout_key: Optional[tuple] = None
        self._card_w: int = CARD_MIN_W
        self._spare: int = 0
        self._selected_block_idx: Optional[int] = None
        #: The last run's written paths, re-clipped by the layout pass.
        self._wrote_paths: List[str] = []
        #: The card-annotation context source (batch-102 Inc 7, E3 ruling 7):
        #: an app-installed callable returning the CURRENT
        #: :class:`FlowRefContext` (or ``None``) — the panel never lists
        #: directories itself.
        self._ref_provider: Optional[
            Callable[[], Optional[FlowRefContext]]
        ] = None
        #: Off-thread worker busy state & generation token (R-TB4.24).
        self._in_flight: bool = False
        self._worker_live: bool = False
        self._run_seq: int = 0
        self._busy_started: Optional[float] = None
        self._busy_timer = None
        self._busy_static: Optional[Static] = None

    @property
    def is_running(self) -> bool:
        """True while a Flow Builder worker run or background thread is active (R-TB4.24)."""
        return self._in_flight or self._worker_live

    @property
    def run_seq(self) -> int:
        """Monotonic generation counter for rejecting stale worker completions."""
        return self._run_seq

    def begin_run_busy(self) -> int:
        """Enter off-thread busy state, disable ``#flow_run``, and start elapsed timer."""
        self._end_run_busy()
        self._run_seq += 1
        self._in_flight = True
        self._worker_live = True
        self._busy_started = _fx_clock()
        try:
            run_btn = self.query_one("#flow_run")
            run_btn.set_reactive(Widget.disabled, True)
            run_btn.update_node_styles()
        except NoMatches:
            pass
        try:
            container = self.query_one("#flow_result", VerticalScroll)
            container.remove_children()
            busy = Static(
                Text("Running flow · 00:00.0", style=_S_DIM),
                markup=False,
                classes="flow-busy-line",
            )
            container.mount(busy)
            self._busy_static = busy
        except NoMatches:
            self._busy_static = None
        self._busy_timer = self.set_interval(0.2, self._tick_run_busy)
        return self._run_seq

    def _tick_run_busy(self) -> None:
        if not self.is_mounted or not self._in_flight or self._busy_started is None:
            self._end_run_busy()
            return
        busy = self._busy_static
        if busy is None or not busy.is_mounted:
            return
        elapsed = _fx_stamp(_fx_clock() - self._busy_started)[:7]
        busy.update(Text(f"Running flow · {elapsed}", style=_S_DIM))

    def _end_run_busy(self) -> None:
        if self._busy_timer is not None:
            self._busy_timer.stop()
            self._busy_timer = None
        busy = self._busy_static
        self._busy_started = None
        self._busy_static = None
        self._in_flight = False
        if busy is not None and busy.is_mounted:
            busy.remove()

    def end_run_busy(self) -> None:
        """Stop busy timer, remove busy widget, and re-enable ``#flow_run`` once thread exits."""
        self._end_run_busy()
        if self.is_mounted and not self._worker_live:
            try:
                self.query_one("#flow_run").disabled = False
            except NoMatches:
                pass

    def mark_worker_done(self) -> None:
        """Clear ``_worker_live`` from worker ``finally`` and re-enable ``#flow_run``."""
        self._worker_live = False
        if self.is_mounted and not self._in_flight:
            try:
                self.query_one("#flow_run").disabled = False
            except NoMatches:
                pass

    def on_unmount(self) -> None:
        self._end_run_busy()

    def set_ref_context_provider(
        self, provider: Callable[[], Optional[FlowRefContext]]
    ) -> None:
        """Install the app's contextual resolver source (E3 ruling 7)."""
        self._ref_provider = provider

    def refresh_flow_ref_annotations(self) -> None:
        """Repaint the pipeline: the app calls this when the resolution
        context changes (project load/save, artifact load/unload) without
        a block mutation."""
        if not self.is_mounted:
            return
        self._refresh_blocks()

    def _ref_resolver(self) -> Optional[Callable[[str], str]]:
        """The current contextual classifier, or ``None`` without a
        provider/context — cards then keep their shipped shape (E3
        ruling 7)."""
        if self._ref_provider is None:
            return None
        context = self._ref_provider()
        return context.resolver() if context is not None else None

    def set_session_dir(self, path: str) -> None:
        """Publish the session artifact dir; it rides the ribbon (LLR-146.11)."""
        self._session_dir = path or None
        if not self.is_mounted:
            return
        self._refresh_name_strip()

    def compose(self) -> ComposeResult:
        with Horizontal(id="flow_ribbon"):
            yield Static(
                self._name_strip_text(),
                id="flow_name_strip",
                markup=False,
                classes=self._name_strip_class(),
            )
        with ScrollableContainer(id="flow_pipeline_scroll"):
            yield FlowPipelineCanvas(
                pipeline_text(self._blocks, self._card_w),
                id="flow_pipeline",
                classes="nowrap-pipeline",
            )
        with Horizontal(id="flow_palette"):
            yield Label("add block", classes="flow-field-label flow-palette-label")
            for _label, kind in self._KIND_OPTIONS:
                glyph, name, _colour, _does = _KIND_LOOK[kind]
                yield KindChip(f"{glyph} {name}", id=f"flow_palette_{kind}", classes="kind-chip")
        with Horizontal(id="flow_add_row"):
            yield Static("", classes="flow-kind-tag")
            with Vertical(classes="flow-add-fields"):
                with Horizontal(classes="flow-add-line"):
                    yield Label("", classes="flow-field-label flow-ref-label")
                    yield OsClipboardInput(placeholder="", id="flow_ref", compact=True)
                    yield FlowChip("Browse", id="flow_browse", classes="flow-browse")
                    yield Label("gating", classes="flow-field-label flow-gating-label")
                    yield Select(
                        self._GATING_OPTIONS,
                        value=CHECK_GATING_ADVISORY,
                        allow_blank=False,
                        id="flow_gating",
                        compact=True,
                    )
                    yield Label("image A", classes="flow-field-label flow-a2b-label")
                    yield OsClipboardInput(placeholder="file or #n", id="flow_ref_a", compact=True)
                    yield FlowChip("Browse", id="flow_ref_a_browse", classes="flow-browse")
                    yield Label("image B", classes="flow-field-label flow-a2b-label")
                    yield OsClipboardInput(placeholder="file or #n", id="flow_ref_b", compact=True)
                    yield FlowChip("Browse", id="flow_ref_b_browse", classes="flow-browse")
                    yield Label("mode", classes="flow-field-label flow-ext-label")
                    yield Select(
                        self._EXT_MODE_OPTIONS,
                        value=EXTERNAL_MODE_TERMINAL,
                        allow_blank=False,
                        id="flow_ext_mode",
                        compact=True,
                    )
                    yield Label("command", classes="flow-field-label flow-ext-label flow-instruction-label")
                    yield OsClipboardInput(
                        placeholder="the exact command run outside the app",
                        id="flow_ext_instruction",
                        compact=True,
                    )
                    yield Label("format", classes="flow-field-label flow-rpt-label")
                    yield Select(
                        self._REPORT_FORMAT_OPTIONS,
                        value=REPORT_FMT_MD,
                        allow_blank=False,
                        id="flow_report_format",
                        compact=True,
                    )
                    yield Label("preset", classes="flow-field-label flow-rpt-label")
                    yield Select(
                        self._REPORT_PRESET_OPTIONS,
                        value=REPORT_PRESET_ALL_AUTO,
                        allow_blank=False,
                        id="flow_report_preset",
                        compact=True,
                    )
                    yield Label("report title", classes="flow-field-label flow-rpt-label")
                    yield OsClipboardInput(
                        placeholder="optional custom report title",
                        id="flow_report_title",
                        compact=True,
                    )
                # Variant C (`R-FB-ADD.17`, `R-FB-A2L.1`/.2): the optional
                # A2L reference row — a LOAD's *A2L default* (cyan) or a
                # PATCH's *A2L override* (purple); hidden for every other
                # kind. It sits directly before the EXT-STEP second row.
                with Horizontal(id="flow_a2l_row"):
                    yield Label(
                        "A2L default",
                        id="flow_a2l_label",
                        classes="flow-field-label flow-a2l-default",
                    )
                    yield OsClipboardInput(
                        placeholder="optional flow default, e.g. firmware.a2l",
                        id="flow_a2l_ref",
                        classes="flow-a2l-default",
                        compact=True,
                    )
                    yield FlowChip(
                        "Browse",
                        id="flow_a2l_browse",
                        classes="flow-browse flow-a2l-default",
                    )
                # The EXT-STEP second row (LLR-146.3: two rows). It sits inside
                # the add fields, so the focus chain reaches the log and the
                # output before Add (LLR-146.13).
                with Horizontal(id="flow_ext_row"):
                    yield Label("log", classes="flow-field-label")
                    yield OsClipboardInput(placeholder="log file (required)", id="flow_ext_log", compact=True)
                    yield Label("output file", classes="flow-field-label")
                    yield OsClipboardInput(
                        placeholder="the file the step leaves, absolute path preferred",
                        id="flow_ext_output",
                        compact=True,
                    )
            yield FlowChip("+ Add", id="flow_add")
        with Horizontal(id="flow_clip_row"):
            yield Label("block #", classes="flow-field-label")
            yield OsClipboardInput(placeholder="#", id="flow_pick", compact=True)
            yield FlowChip("Copy", id="flow_copy")
            yield FlowChip("Paste", id="flow_paste")
            yield FlowChip("Edit", id="flow_edit")
            yield FlowChip("Remove", id="flow_remove")
            yield Static("", id="flow_clip_status", markup=False)
            yield FlowChip("Variables (0)", id="flow_funnel_toggle")
        with Horizontal(id="flow_funnel_editor"):
            yield Label("variable", classes="flow-field-label")
            yield OsClipboardInput(placeholder="NAME [A-Z0-9_]", id="flow_funnel_name", compact=True)
            yield Label("value", classes="flow-field-label")
            yield OsClipboardInput(placeholder="the value to substitute", id="flow_funnel_value", compact=True)
            yield FlowChip("+ Add var", id="flow_funnel_add")
            yield FlowChip("Drop var", id="flow_funnel_remove")
            yield FlowChip("Detect", id="flow_funnel_detect")
        yield Static("", id="flow_funnel_list", markup=False)
        yield Static("", id="flow_wiring_notice", markup=False)
        with Horizontal(id="flow_run_row"):
            yield FlowChip("Run", id="flow_run", classes="fill-accent")
            yield FlowChip("Clear", id="flow_clear")
            yield FlowChip("Save…", id="flow_save")
            yield FlowChip("Load…", id="flow_load")
        yield VerticalScroll(id="flow_result")
        yield Static(
            flow_legend_text(False),
            id="flow_legend",
            classes="glyph-legend nowrap-legend",
        )

    # -- the identity ribbon (the tracer's name strip, widened) --------------

    def _name_strip_text(self) -> Text:
        """The ribbon line: ``Flow: <name>  <glyph>``, the kind summary and the
        session path's tail (LLR-146.11), at the ribbon's measured width.

        The glyph ``●`` (dirty) / ``✓`` (saved) stays the PRIMARY state cue
        (C-10), colour the secondary one; every file-derived string is
        scrubbed (C-17).
        """
        width = self._layout_key[1] if self._layout_key else 108
        return ribbon_text(
            self._flow_name,
            self._dirty,
            [block.kind for block in self._blocks],
            self._session_dir or "",
            width,
        )

    def _name_strip_class(self) -> str:
        """``sev-warning`` when dirty, ``sev-neutral`` when saved (secondary cue)."""
        return "flow-name-strip nowrap-ribbon " + ("sev-warning" if self._dirty else "sev-neutral")

    def _refresh_name_strip(self) -> None:
        strip = self.query_one("#flow_name_strip", Static)
        strip.update(self._name_strip_text())
        strip.add_class("flow-name-strip", "nowrap-ribbon")
        strip.set_class(self._dirty, "sev-warning")
        strip.set_class(not self._dirty, "sev-neutral")

    def _mark_dirty(self) -> None:
        """Flag unsaved edits and repaint the name strip; a chain edit also
        retires the frame's load-refusal line."""
        self._dirty = True
        self.query_one("#flow_pipeline_scroll").border_subtitle = None
        self._refresh_name_strip()

    @property
    def current_flow(self) -> Flow:
        """The current composed flow (name = the display name), for Save."""
        return Flow(
            name=self._flow_name,
            blocks=list(self._blocks),
            funnel=tuple(self._funnel),
        )

    @property
    def is_dirty(self) -> bool:
        """Whether the flow has unsaved edits (the dirty-guard reads this)."""
        return self._dirty

    def set_blocks(self, flow: Flow, name: Optional[str] = None) -> None:
        """Replace the composed flow from a loaded :class:`Flow` (LLR-003.7).

        Summary:
            Swap in the loaded blocks, set the display name (the on-disk stem
            when the app passes ``name``, else the envelope name), clear the
            dirty flag (a just-loaded flow is clean), repaint the pipeline and
            the name strip, and clear any prior run/quarantine output.

        Args:
            flow (Flow): The validated, loaded flow.
            name (Optional[str]): The filename stem to show as identity; defaults
                to ``flow.name`` (the embedded display name).
        """
        self._blocks = list(flow.blocks)
        self._flow_name = name if name is not None else flow.name
        #: batch-96 B1: a loaded flow's funnel table replaces the panel's one.
        self._funnel = list(flow.funnel)
        self._dirty = False
        self._selected_block_idx = None
        self._run_seq += 1
        self.end_run_busy()
        self.query_one("#flow_pipeline_scroll").border_subtitle = None
        self._refresh_blocks()
        self._refresh_funnel_list()
        self._refresh_name_strip()
        self._show_result_empty()

    def mark_saved(self, stem: str) -> None:
        """Record a successful save: identity = ``stem``, clear dirty, confirm.

        Mounts a ``✓ saved flows/<stem>.json`` note into ``#flow_result`` and
        repaints the name strip to the saved (``✓``) state (LLR-003.2).
        """
        self._flow_name = stem
        self._dirty = False
        self._refresh_name_strip()
        container = self.query_one("#flow_result", VerticalScroll)
        container.remove_children()
        container.mount(
            Static(
                safe_text(f"✓ saved flows/{stem}.json"),
                markup=False,
                classes="flow-save-note sev-ok",
            )
        )

    def render_quarantine(
        self, flow_name: str, findings: List[ValidationIssue]
    ) -> None:
        """Paint a rejected load's findings WITHOUT touching the current flow.

        Summary:
            Mount a bordered ``sev-error`` quarantine card into ``#flow_result``
            with a header, one markup-safe line per finding, and a
            ``Current flow unchanged.`` footer. ``set_blocks`` is NOT called, so
            the pipeline and the name strip are unchanged (LLR-003.5 / C-32).
            Every file-derived string (the picked name, each finding message) is
            rendered ``safe_text`` + ``markup=False`` (C-17).

        batch-97 (LLR-148.9): the pipeline frame names the refusal on its
        bottom border row — one English line, the chain kept — while the card
        under Run holds the findings.

        Args:
            flow_name (str): The rejected file's stem (untrusted — markup-safe).
            findings (List[ValidationIssue]): The loader's fail-closed findings.
        """
        self.query_one("#flow_pipeline_scroll").border_subtitle = safe_text(
            f"load refused: flows/{flow_name}.json — this chain is kept"
        )
        container = self.query_one("#flow_result", VerticalScroll)
        container.remove_children()
        children: List[Static] = [
            Static(
                safe_text(
                    f"✗ LOAD REJECTED — flows/{flow_name}.json "
                    f"({len(findings)} findings)"
                ),
                markup=False,
                classes="flow-quarantine-head",
            )
        ]
        for finding in findings:
            children.append(
                Static(
                    # batch-97 (HLR-146): the line names its finding code.
                    safe_text(f"[{finding.code}] {finding.message}"),  # SINK: file-derived finding text
                    markup=False,
                    classes="flow-quarantine-line",
                )
            )
        children.append(
            Static(
                "Current flow unchanged.",
                markup=False,
                classes="flow-quarantine-foot",
            )
        )
        container.mount(
            Container(*children, classes="flow-quarantine sev-error")
        )

    def _is_compact_cards(self) -> bool:
        """Return True iff terminal height is below 36 rows (R-TB4.17)."""
        h = 0
        try:
            h = int(self.app.size.height)
        except Exception:
            h = 0
        if h <= 0:
            h = int(self.size.height)
        return 0 < h < 36

    def _refresh_blocks(self) -> None:
        """Repaint the pipeline, its frame title, the legend and the ribbon."""
        count = len(self._blocks)
        if (
            self._selected_block_idx is not None
            and not (0 <= self._selected_block_idx < count)
        ):
            self._selected_block_idx = None
        if self._layout_key is not None:
            self._card_w, self._spare = pipeline_layout(self._layout_key[0], count)
        canvas = self.query_one("#flow_pipeline", FlowPipelineCanvas)
        canvas.set_card_geometry(count, self._card_w, self._spare)
        canvas.update(
            pipeline_text(
                self._blocks,
                self._card_w,
                self._spare,
                self._ref_resolver(),
                selected_index=self._selected_block_idx,
                compact=self._is_compact_cards(),
            )
        )
        self.query_one("#flow_pipeline_scroll").border_title = f"chain · {count} block{'' if count == 1 else 's'}"
        self.query_one("#flow_legend", Static).update(
            flow_legend_text(any(isinstance(b, ReportBlock) for b in self._blocks))
        )
        self._refresh_name_strip()

    def _select_block_index(self, index: int, *, scroll_into_view: bool = True) -> None:
        """Select 0-based card ``index`` without marking dirty and scroll into view (R-TB4.18)."""
        count = len(self._blocks)
        if not 0 <= index < count:
            return
        self._selected_block_idx = index
        pick_inp = self.query_one("#flow_pick", Input)
        with pick_inp.prevent(Input.Changed):
            pick_inp.value = str(index + 1)
        block = self._blocks[index]
        self._refresh_clip_status(f"selected block #{index + 1} ({block.kind})")
        self._refresh_blocks()
        if scroll_into_view:
            span = pipeline_card_x_span(index, count, self._card_w, self._spare)
            if span is not None:
                scroller = self.query_one("#flow_pipeline_scroll")
                view_w = scroller.scrollable_content_region.width
                if view_w > 0:
                    sx = int(scroller.scroll_x)
                    if span[0] < sx:
                        scroller.scroll_to(x=span[0], animate=False)
                    elif span[1] > sx + view_w:
                        scroller.scroll_to(x=max(0, span[1] - view_w), animate=False)

    def on_flow_pipeline_canvas_card_clicked(
        self, event: FlowPipelineCanvas.CardClicked
    ) -> None:
        """Select a clicked block card without jumping scroll; open Edit on double-click (R-BE.4a, R-TB4.18)."""
        event.stop()
        if not 0 <= event.index < len(self._blocks):
            return
        self._select_block_index(event.index, scroll_into_view=False)
        if event.activate:
            self._edit_block()

    def on_flow_pipeline_canvas_key_action(
        self, event: FlowPipelineCanvas.KeyAction
    ) -> None:
        """Handle keyboard navigation, edit, and remove on ``#flow_pipeline`` (R-TB4.18)."""
        event.stop()
        count = len(self._blocks)
        if count <= 0:
            return
        action = event.action
        cur = self._selected_block_idx
        if action == "next":
            target = 0 if cur is None else min(count - 1, cur + 1)
            self._select_block_index(target, scroll_into_view=True)
        elif action == "prev":
            target = count - 1 if cur is None else max(0, cur - 1)
            self._select_block_index(target, scroll_into_view=True)
        elif action == "first":
            self._select_block_index(0, scroll_into_view=True)
        elif action == "last":
            self._select_block_index(count - 1, scroll_into_view=True)
        elif action == "edit":
            if cur is not None and 0 <= cur < count:
                self._edit_block()
        elif action == "remove":
            if cur is not None and 0 <= cur < count:
                self._remove_block()

    def on_input_changed(self, event: Input.Changed) -> None:
        """Sync card highlight when ``#flow_pick`` changes without marking dirty (R-BE.4a)."""
        if event.input.id != "flow_pick":
            return
        raw = event.value.strip()
        try:
            number = int(raw)
        except ValueError:
            number = -1
        idx = number - 1 if 1 <= number <= len(self._blocks) else None
        if idx != self._selected_block_idx:
            self._selected_block_idx = idx
            self._refresh_blocks()

    # -- the layout pass (D21): widths read from the regions after layout ----

    def on_resize(self) -> None:
        self.call_after_refresh(self._apply_layout)

    def on_show(self) -> None:
        self.call_after_refresh(self._apply_layout)

    def _apply_layout(self) -> None:
        """Derive card width and responsive density regimes from measured sizes."""
        rail = self.query_one("#flow_pipeline_scroll").scrollable_content_region.width
        ribbon = self.query_one("#flow_name_strip").content_region.width
        try:
            app_w, app_h = int(self.app.size.width), int(self.app.size.height)
        except Exception:
            app_w, app_h = int(self.size.width), int(self.size.height)
        if app_w <= 0:
            app_w = int(self.size.width)
        if app_h <= 0:
            app_h = int(self.size.height)
        compact_cards = 0 < app_h < 36
        compact_h = 0 < app_h < 28
        narrow_w = 0 < app_w < 100
        panel_w = self.content_region.width or ribbon
        narrow_funnel = 0 < panel_w < 96
        key = (rail, ribbon, compact_cards, compact_h, narrow_w, narrow_funnel)
        if rail <= 0 or ribbon <= 0 or key == self._layout_key:
            return
        self._layout_key = key
        self.set_class(narrow_funnel, "-narrow-funnel")
        name_inp = self.query_one("#flow_funnel_name", Input)
        name_inp.styles.width = 12 if narrow_funnel else None
        detect_btns = self.query("#flow_funnel_detect")
        if detect_btns:
            detect_btns.first(Button).styles.margin = (0, 0, 0, 0)
        self.set_class(compact_h, "flow-compact-h")
        self.set_class(narrow_w, "flow-narrow-w")
        for chip in self.query(KindChip):
            chip.set_narrow(narrow_w)
        self._refresh_blocks()
        for line, path in zip(self.query(".flow-wrote-path"), self._wrote_paths):
            line.update(safe_text(self._wrote_line(path)))

    def _wrote_line(self, path: str) -> str:
        """One written-path line, ``wrote <path>``, the path's tail kept at the
        result area's content width (ux M1, LLR-149.4); the caller renders it
        through ``safe_text`` (C-17)."""
        width = self.query_one("#flow_result").scrollable_content_region.width - 1
        plain = safe_text(path).plain
        if width > len("wrote ") + 4:
            plain = clip_tail(plain, width - len("wrote "))
        return "wrote " + plain

    # -- funnel (batch-96 B1) -------------------------------------------------

    def _funnel_list_text(self) -> Text:
        """One ``NAME = value`` line per declared variable (sanitized + markup-safe, F-10)."""
        if not self._funnel:
            return safe_text(
                "no variables — ${NAME} placeholders in change docs pass through unchanged"
            )
        text = Text()
        for name, value in self._funnel:
            clean_name = _sanitize_raw_token(name, 48)
            clean_value = _sanitize_raw_token(value, FUNNEL_VALUE_MAX_LEN)
            text.append(safe_text(f"${{{clean_name}}} = "))
            text.append(safe_text(clean_value))
            text.append("\n")
        return text

    def _refresh_funnel_list(self) -> None:
        """Repaint the funnel table + the toggle's count badge."""
        self.query_one("#flow_funnel_list", Static).update(self._funnel_list_text())
        toggle = self.query_one("#flow_funnel_toggle", Button)
        toggle.label = f"Variables ({len(self._funnel)})"

    def _add_funnel_entry(self) -> None:
        """Declare (or update) one funnel variable from the editor row (F-4, F-8, F-9)."""
        raw_name = self.query_one("#flow_funnel_name", Input).value
        name = raw_name.strip(" ") if isinstance(raw_name, str) else ""
        value = self.query_one("#flow_funnel_value", Input).value
        if not FUNNEL_NAME_RE.fullmatch(name):
            self._show_wiring_notice(
                "Variable refused: the name must be a placeholder "
                "[A-Z0-9_]{1,32} (e.g. BOOST) - no lower case, no spaces."
            )
            return
        val_err = validate_funnel_value(value)
        if val_err is not None:
            self._show_wiring_notice(f"Variable refused: {val_err}.")
            return
        existing_names = {n for n, _v in self._funnel}
        if name not in existing_names and len(existing_names) >= FUNNEL_MAX_ENTRIES:
            self._show_wiring_notice(
                f"Variable refused: Flow already declares {FUNNEL_MAX_ENTRIES} "
                "variables (limit reached)."
            )
            return
        table = [(n, v) for n, v in self._funnel if n != name]
        table.append((name, value))
        self._funnel = table
        self.query_one("#flow_funnel_name", Input).value = ""
        self.query_one("#flow_funnel_value", Input).value = ""
        self._show_wiring_notice("")
        self._refresh_funnel_list()
        self._mark_dirty()

    def merge_funnel_vars(
        self,
        pairs: Sequence[Tuple[str, str]],
        *,
        open_editor: bool = True,
    ) -> Tuple[int, int, Optional[str]]:
        """Atomically validate and merge ``(name, value)`` pairs into ``self._funnel`` (R-PUX4-009)."""
        if not pairs:
            return 0, 0, "No Funnel variables to merge."
        seen_in_batch: set[str] = set()
        normalized: List[Tuple[str, str]] = []
        for item in pairs:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                return 0, 0, "Invalid Funnel variable pair."
            name, value = item
            if not isinstance(name, str) or FUNNEL_NAME_RE.fullmatch(name) is None:
                return (
                    0,
                    0,
                    f"Invalid Funnel variable name: {_sanitize_raw_token(name, 32)!r}.",
                )
            if name in seen_in_batch:
                return (
                    0,
                    0,
                    f"Duplicate Funnel variable {name!r} in sync payload.",
                )
            val_err = validate_funnel_value(value)
            if val_err is not None:
                return 0, 0, f"Invalid value for ${{{name}}}: {val_err}."
            seen_in_batch.add(name)
            normalized.append((name, value))

        existing_map = {n: idx for idx, (n, _v) in enumerate(self._funnel)}
        new_count = sum(1 for n, _v in normalized if n not in existing_map)
        projected = len(existing_map) + new_count
        if projected > FUNNEL_MAX_ENTRIES:
            return (
                0,
                0,
                f"Flow variable quota exceeded ({projected}/{FUNNEL_MAX_ENTRIES}).",
            )

        table = list(self._funnel)
        added_names: List[str] = []
        updated_names: List[str] = []
        changed = False
        for name, value in normalized:
            if name in existing_map:
                idx = existing_map[name]
                if table[idx][1] != value:
                    table[idx] = (name, value)
                    updated_names.append(name)
                    changed = True
            else:
                existing_map[name] = len(table)
                table.append((name, value))
                added_names.append(name)
                changed = True
        self._funnel = table

        if self.is_mounted:
            if open_editor:
                self.query_one("#flow_funnel_editor").display = True
                self.query_one("#flow_funnel_list").display = True
            self._refresh_funnel_list()
            if changed:
                self._mark_dirty()
            parts: List[str] = []
            if added_names:
                parts.append(f"added {_format_funnel_var_list(added_names)}")
            if updated_names:
                parts.append(f"updated {_format_funnel_var_list(updated_names)}")
            if not parts:
                parts.append(
                    f"already up to date ({_format_funnel_var_list([n for n, _v in normalized])})"
                )
            self._show_wiring_notice(
                f"Funnel synced from Patch Editor: {'; '.join(parts)}."
            )
        elif changed:
            self._dirty = True
        return len(added_names), len(updated_names), None

    def _remove_funnel_entry(self) -> bool:
        """Remove one declared variable named in ``#flow_funnel_name`` (R-PUX4-011)."""
        raw_name = self.query_one("#flow_funnel_name", Input).value
        name = raw_name.strip() if isinstance(raw_name, str) else ""
        if not name:
            self._show_wiring_notice(
                "Drop var refused: enter the variable name to remove."
            )
            return False
        idx = next(
            (i for i, (n, _v) in enumerate(self._funnel) if n == name),
            None,
        )
        if idx is None:
            self._show_wiring_notice(
                f"Drop var refused: {_sanitize_raw_token(name, 32)!r} is not declared."
            )
            return False
        del self._funnel[idx]
        self.query_one("#flow_funnel_name", Input).value = ""
        self.query_one("#flow_funnel_value", Input).value = ""
        self._refresh_funnel_list()
        self._mark_dirty()
        self._show_wiring_notice(
            f"Removed variable ${{{_sanitize_raw_token(name, 32)}}}."
        )
        return True

    def _detect_funnel_entries(self) -> Tuple[int, Tuple[str, ...]]:
        """Scan containment-checked Patch/Check JSON refs for ``${VAR}`` placeholders (F-5, F-6, F-23, R-PUX4-010)."""
        project_dir = self._resolve_base()
        if project_dir is None:
            self._show_wiring_notice(
                "Detect: no active project — load or save a project first."
            )
            return 0, ()

        ref_items: List[Tuple[str, bool]] = []
        for block in self._blocks:
            if isinstance(block, PatchBlock):
                ref_items.append((block.change_doc_ref, False))
            elif isinstance(block, CheckBlock):
                ref_items.append((block.check_doc_ref, True))

        if not ref_items:
            self._show_wiring_notice(
                "Detect: no Patch or Check blocks in this flow."
            )
            return 0, ()

        max_bytes = min(READ_SIZE_CAP_BYTES, _DETECT_MAX_BYTES)
        seen_inodes: set[Tuple[int, int]] = set()
        found_vars_by_inode: Dict[Tuple[int, int], bool] = {}
        seen_refs: Dict[str, Tuple[int, int]] = {}
        found_order: List[str] = []
        found_seen: set[str] = set()
        candidate_defaults: Dict[str, set[str]] = {}
        bare_vars: set[str] = set()
        skipped_files = 0
        attempts = 0
        total_bytes_read = 0
        hit_ref_cap = False
        hit_byte_cap = False
        check_block_vars_found = False

        for rel_ref, is_check in ref_items:
            if attempts >= _DETECT_MAX_FILES:
                hit_ref_cap = True
                break
            attempts += 1
            norm_ref = rel_ref.strip() if isinstance(rel_ref, str) else ""
            if norm_ref in seen_refs:
                cached_inode = seen_refs[norm_ref]
                if is_check and found_vars_by_inode.get(cached_inode, False):
                    check_block_vars_found = True
                continue
            remaining_budget = _DETECT_AGGREGATE_MAX_BYTES - total_bytes_read
            if remaining_budget <= 0:
                hit_byte_cap = True
                break
            per_file_cap = min(max_bytes, remaining_budget)
            text, resolved, read_err = _safe_read_project_json_text(
                project_dir, rel_ref, max_bytes=per_file_cap
            )
            if read_err is not None or text is None or resolved is None:
                skipped_files += 1
                continue
            try:
                st = os.stat(resolved)
                inode_key = (st.st_dev, st.st_ino)
            except OSError:
                skipped_files += 1
                continue
            seen_refs[norm_ref] = inode_key
            total_bytes_read += len(text.encode("utf-8"))
            if inode_key in seen_inodes:
                if is_check and found_vars_by_inode.get(inode_key, False):
                    check_block_vars_found = True
                continue
            seen_inodes.add(inode_key)

            try:
                parsed = json.loads(text)
            except (
                json.JSONDecodeError,
                RecursionError,
                ValueError,
                MemoryError,
            ):
                skipped_files += 1
                continue

            raw_matches = [
                m
                for m in FUNNEL_PLACEHOLDER_RE.findall(text)
                if FUNNEL_NAME_RE.fullmatch(m) is not None
            ]
            found_vars_by_inode[inode_key] = bool(raw_matches)
            if is_check and raw_matches:
                check_block_vars_found = True
            for var_name in raw_matches:
                if var_name not in found_seen:
                    found_seen.add(var_name)
                    found_order.append(var_name)

            file_defaulted_vars: set[str] = set()
            if isinstance(parsed, dict) and isinstance(
                parsed.get("entries"), list
            ):
                doc_value_mode = parsed.get("value_mode")
                for elem in parsed["entries"]:
                    if not isinstance(elem, dict):
                        continue
                    etype = elem.get("type")
                    if etype == "bytes":
                        wire = elem.get("bytes")
                        expected_mode = "hex"
                    elif etype == "string":
                        wire = elem.get("value")
                        expected_mode = "text"
                    else:
                        continue
                    if not isinstance(wire, str):
                        continue
                    m_exact = _DETECT_PLACEHOLDER_EXACT_RE.fullmatch(wire)
                    if m_exact is None:
                        continue
                    var_name = m_exact.group(1)
                    w_var = elem.get("funnel_var")
                    w_mode = elem.get("funnel_mode")
                    w_default = elem.get("funnel_default")
                    if (
                        not isinstance(w_var, str)
                        or w_var != var_name
                        or not isinstance(w_mode, str)
                        or w_mode != expected_mode
                        or not isinstance(w_default, str)
                        or not is_safe_funnel_value(w_default)
                    ):
                        bare_vars.add(var_name)
                        continue
                    if expected_mode == "hex":
                        tokens = w_default.split()
                        if not tokens or not all(
                            _DETECT_HEX_TOKEN_RE.fullmatch(tok) for tok in tokens
                        ):
                            bare_vars.add(var_name)
                            continue
                        canonical = " ".join(tok.upper() for tok in tokens)
                        if len(canonical) > FUNNEL_VALUE_MAX_LEN:
                            bare_vars.add(var_name)
                            continue
                        candidate_defaults.setdefault(var_name, set()).add(
                            canonical
                        )
                        file_defaulted_vars.add(var_name)
                    else:
                        if (
                            doc_value_mode != "text"
                            or elem.get("symbol") is not None
                        ):
                            bare_vars.add(var_name)
                            continue
                        candidate_defaults.setdefault(var_name, set()).add(
                            w_default
                        )
                        file_defaulted_vars.add(var_name)
            for var_name in set(raw_matches):
                if var_name not in file_defaulted_vars:
                    bare_vars.add(var_name)

        declared = {n for n, _v in self._funnel}
        added_names: List[str] = []
        missing_names: List[str] = []
        conflict_names: List[str] = []
        quota_skipped: List[str] = []

        for var_name in found_order:
            if var_name in declared:
                continue
            defaults_set = candidate_defaults.get(var_name, set())
            if len(defaults_set) == 1 and var_name not in bare_vars:
                if len(self._funnel) < FUNNEL_MAX_ENTRIES:
                    self._funnel.append((var_name, next(iter(defaults_set))))
                    declared.add(var_name)
                    added_names.append(var_name)
                else:
                    quota_skipped.append(var_name)
            elif len(defaults_set) > 1 or (
                len(defaults_set) == 1 and var_name in bare_vars
            ):
                conflict_names.append(var_name)
                missing_names.append(var_name)
            else:
                missing_names.append(var_name)

        if added_names:
            self._refresh_funnel_list()
            self._mark_dirty()

        if missing_names:
            name_inp = self.query_one("#flow_funnel_name", Input)
            val_inp = self.query_one("#flow_funnel_value", Input)
            if not name_inp.value.strip() and not val_inp.value.strip():
                name_inp.value = missing_names[0]
                val_inp.value = ""

        parts: List[str] = []
        if not found_order:
            parts.append("no ${VAR} placeholders found")
        else:
            if added_names:
                parts.append(
                    f"auto-added {_format_funnel_var_list(added_names)}"
                )
            if conflict_names:
                parts.append(
                    f"conflicting defaults for {_format_funnel_var_list(conflict_names)} (enter value)"
                )
            plain_missing = [
                n for n in missing_names if n not in set(conflict_names)
            ]
            if plain_missing:
                parts.append(
                    f"enter value for {_format_funnel_var_list(plain_missing)}"
                )
            if quota_skipped:
                parts.append(
                    f"quota {FUNNEL_MAX_ENTRIES} reached for {_format_funnel_var_list(quota_skipped)}"
                )
            if not parts:
                parts.append("all detected variables are already declared")
        if skipped_files:
            parts.append(
                f"skipped {skipped_files} unsafe/unreadable file"
                f"{'' if skipped_files == 1 else 's'}"
            )
        if hit_ref_cap:
            parts.append(f"scan capped at {_DETECT_MAX_FILES} block refs")
        if hit_byte_cap:
            parts.append("scan capped at 8 MiB aggregate read limit")
        if check_block_vars_found:
            parts.append(
                "Note: CheckBlock placeholders detected — runtime Funnel "
                "substitution applies to PatchBlock only"
            )
        self._show_wiring_notice("Detect: " + "; ".join(parts) + ".")
        return len(added_names), tuple(missing_names)

    # -- block copy/paste (batch-96 B2) ---------------------------------------

    def _refresh_clip_status(self, message: str = "") -> None:
        """Paint the clipboard status line (markup-safe)."""
        self.query_one("#flow_clip_status", Static).update(safe_text(message))

    def _copy_block(self) -> None:
        """Serialize the picked block to the clipboard's WIRE dict.

        The pick is the LEDGER number (1-based; empty = the last block).
        The clipboard carries ``flow_to_dict``'s projection of that ONE
        block — the same wire format persistence uses, never a live
        instance, so a paste can never share mutable state.
        """
        raw = self.query_one("#flow_pick", Input).value.strip()
        if raw:
            if not raw.isdigit() or not (1 <= int(raw) <= len(self._blocks)):
                self._show_wiring_notice(
                    f"Copy refused: there is no block #{raw} (the chain has "
                    f"{len(self._blocks)})."
                )
                return
            block = self._blocks[int(raw) - 1]
        else:
            if not self._blocks:
                self._show_wiring_notice(
                    "Copy refused: the chain is empty."
                )
                return
            block = self._blocks[-1]
        self._clipboard = fps.flow_to_dict(
            Flow(name="clipboard", blocks=[block])
        )["blocks"][0]
        self._show_wiring_notice("")
        self._refresh_clip_status(f"clipboard: {block.kind}")
        self._mark_dirty()

    def _paste_block(self) -> None:
        """Paste the clipboard's wire dict as a NEW block.

        An EMPTY clipboard is a friendly no-op (wiring notice, nothing
        added, never a crash). The wire dict is re-validated through the
        hardened loader against the CURRENT flow's own blocks, so an A2B
        ``#<n>`` binding is checked against the real upstream context.
        Pasted blocks keep their refs VERBATIM — a flow-bound A2B ref may
        need re-editing after the paste (the minimal renumbering contract:
        the builder never rewrites operator wiring silently). The ledger
        numbers the pasted block anew; the clipboard survives the paste
        (it can be pasted again).
        """
        if self._clipboard is None:
            self._show_wiring_notice(
                "Paste: the clipboard is empty - nothing to paste."
            )
            return
        base = self._resolve_base()
        if base is None:
            self._show_wiring_notice(
                "Paste refused: load a project first (the paste is checked "
                "against the session directory)."
            )
            return
        wire_blocks = fps.flow_to_dict(self.current_flow)["blocks"]
        envelope = {
            "schema_version": 1,
            "name": "clipboard-paste",
            "blocks": [*wire_blocks, self._clipboard],
        }
        parsed, findings = fps.dict_to_flow(envelope, base)
        if parsed is None or findings:
            message = findings[0].message if findings else "invalid block"
            self._show_wiring_notice(f"Paste refused: {message}")
            return
        block = parsed.blocks[-1]
        self._blocks.append(block)
        self._show_wiring_notice("")
        self._refresh_blocks()
        self._refresh_clip_status(f"pasted: {block.kind}")
        self._mark_dirty()

    # -- block edit/remove (batch-102 Inc 6, US-102-06) ----------------------

    def _resolve_base(self) -> Optional[Path]:
        """The edit/paste validation base: the session dir, else the active
        project (the ``active_project_dir`` idiom), else ``None``.

        The session strip wins when set (LLR-146.11); the shipped app
        publishes the active project through ``active_project_dir`` (the
        crc_designer_view idiom) when the strip was never set.
        """
        if self._session_dir:
            return Path(self._session_dir)
        active = getattr(self.app, "active_project_dir", None)
        return active() if callable(active) else None

    def _selected_block(self) -> Optional[Tuple[int, FlowBlock]]:
        """Resolve the ``#flow_pick`` ledger number for Edit / Remove.

        Unlike Copy, an EMPTY pick is INVALID for both actions (E3 ruling 1:
        "empty = last" stays Copy-only). The index is parsed defensively —
        ``try``/``except ValueError`` plus the range check, never
        ``isdigit()`` as a pre-filter (E3 ruling 5: a superscript or a
        >4300-digit integer must refuse, not crash). An empty, non-numeric
        or out-of-range pick paints
        ``Edit/Remove needs a block # between 1 and <N>.`` and resolves to
        ``None`` (no modal, no mutation).
        """
        raw = self.query_one("#flow_pick", Input).value.strip()
        total = len(self._blocks)
        try:
            number = int(raw)
        except ValueError:
            number = -1
        if not 1 <= number <= total:
            self._show_wiring_notice(
                f"Edit/Remove needs a block # between 1 and {total}."
            )
            return None
        index = number - 1
        return index, self._blocks[index]

    def _edit_block(self) -> None:
        """Post :class:`EditRequested` for the picked block (R-B102-FB.1).

        The panel never pushes the modal itself (E3 ruling 3): the app
        coordinates :class:`FlowBlockEditScreen` and re-enters through the
        public :meth:`replace_block`.
        """
        selected = self._selected_block()
        if selected is None:
            return
        index, block = selected
        self.post_message(
            self.EditRequested(index, block, self._resolve_base())
        )

    def _remove_block(self) -> None:
        """Post :class:`RemoveRequested` for the picked block (R-B102-FB.4)."""
        selected = self._selected_block()
        if selected is None:
            return
        index, block = selected
        self.post_message(self.RemoveRequested(index, block))

    def replace_block(self, index: int, replacement: FlowBlock) -> None:
        """Apply a VALIDATED edit: swap exactly one block (R-B102-FB.2).

        Called by the app's edit-modal save callback. Minimal mutation: only
        ``self._blocks[index]`` is touched — the funnel and the clipboard
        survive untouched. The dirty flag is HONEST (E3 ruling 9): set only
        when the replacement actually differs from the original; an
        unchanged save is a no-op. A stale/out-of-range index (the chain
        changed since the modal opened) refuses silently — the flow is
        never corrupted.
        """
        if not 0 <= index < len(self._blocks):
            return
        if self._blocks[index] == replacement:
            return
        self._blocks[index] = replacement
        self._show_wiring_notice("")
        self._refresh_blocks()
        self._mark_dirty()

    def remove_block(self, index: int) -> None:
        """Apply a confirmed remove: delete exactly one block (R-B102-FB.4).

        Called by the app's remove-confirm callback. Minimal mutation: only
        the picked index is deleted — variables and the clipboard survive.
        Bindings that pointed at later blocks are NOT rewritten (the
        builder's standing contract: no silent renumbering). The range
        re-checks immediately before mutating (E3 ruling 8): a stale index
        from a chain that changed under the confirm refuses silently.
        """
        if not 0 <= index < len(self._blocks):
            return
        del self._blocks[index]
        self._selected_block_idx = None
        self._show_wiring_notice("")
        self._refresh_blocks()
        self._mark_dirty()

    # -- wiring -------------------------------------------------------------

    def _show_wiring_notice(self, message: str) -> None:
        """Paint/clear the wiring refusal line (sanitized + markup-safe; empty hides it, F-10)."""
        notice = self.query_one("#flow_wiring_notice", Static)
        if message:
            clean = _sanitize_raw_token(message, limit=512)
            notice.update(safe_text(clean))  # SINK: file-derived ref text
            notice.display = True
            notice.add_class("sev-warning")
        else:
            notice.update("")
            notice.display = False

    def _add_a2b_block(self) -> None:
        """Parse + validate the two A2B bindings; refuse illegal wiring (HLR-014).

        A refusal paints the wiring notice and adds NOTHING — a refused
        binding never enters the flow, so no report is ever produced for it.
        """
        binding_a = parse_a2b_binding(
            self.query_one("#flow_ref_a", Input).value
        )
        binding_b = parse_a2b_binding(
            self.query_one("#flow_ref_b", Input).value
        )
        if binding_a is None or binding_b is None:
            self._show_wiring_notice(
                "A2B wiring refused: empty or malformed binding — use a file "
                "name or #<n> (a flow output)."
            )
            return
        block = A2BBlock(image_a=binding_a, image_b=binding_b)
        reasons = validate_a2b_bindings(block, self._blocks)
        if reasons:
            self._show_wiring_notice("A2B wiring refused: " + "; ".join(reasons))
            return
        self._show_wiring_notice("")
        self._blocks.append(block)
        self.query_one("#flow_ref_a", Input).value = ""
        self.query_one("#flow_ref_b", Input).value = ""
        self._refresh_blocks()
        self._mark_dirty()

    def _add_external_step_block(self) -> None:
        """Build an external-step block from the config row (spec v3).

        The LOG is MANDATORY (never optional) — an empty log ref refuses the
        block with the wiring notice, exactly like a refused A2B binding. The
        instruction and the output path must be non-empty too; the output
        path prefers an ABSOLUTE one (a relative plain filename is accepted).
        """
        mode = str(self.query_one("#flow_ext_mode", Select).value)
        instruction = self.query_one("#flow_ext_instruction", Input).value.strip()
        log_ref = self.query_one("#flow_ext_log", Input).value.strip()
        output_path = self.query_one("#flow_ext_output", Input).value.strip()
        if not instruction:
            noun = (
                "the exact command" if mode == EXTERNAL_MODE_TERMINAL
                else "the instruction"
            )
            self._show_wiring_notice(
                f"External step refused: {noun} to run outside the app is missing."
            )
            return
        if not log_ref:
            self._show_wiring_notice(
                "External step refused: the log file is required (the record "
                "of the step, never optional)."
            )
            return
        if not output_path:
            self._show_wiring_notice(
                "External step refused: the output file is missing (an "
                "absolute path is preferred)."
            )
            return
        self._show_wiring_notice("")
        self._blocks.append(
            ExternalStepBlock(
                mode=mode,
                instruction=instruction,
                log_ref=log_ref,
                output_path=output_path,
            )
        )
        self.query_one("#flow_ext_instruction", Input).value = ""
        self.query_one("#flow_ext_log", Input).value = ""
        self.query_one("#flow_ext_output", Input).value = ""
        self._refresh_blocks()
        self._mark_dirty()

    def _add_report_block(self) -> None:
        """Build an F2 ReportBlock from the add-row controls (R-FLOW-RPTB.18)."""
        fmt = str(self.query_one("#flow_report_format", Select).value)
        preset = str(self.query_one("#flow_report_preset", Select).value)
        raw_title = self.query_one("#flow_report_title", Input).value.strip()
        clean_title = safe_text(raw_title).plain.replace("\r", " ").replace("\n", " ").strip()
        if len(clean_title) > REPORT_TITLE_MAX_LEN:
            self._show_wiring_notice(
                f"Report refused: report title exceeds {REPORT_TITLE_MAX_LEN} characters."
            )
            return
        block = apply_report_preset(
            preset,
            self._blocks,
            base=ReportBlock(report_format=fmt, title=clean_title),
        )
        self._show_wiring_notice("")
        self._blocks.append(block)
        self.query_one("#flow_report_title", Input).value = ""
        self._refresh_blocks()
        self._mark_dirty()

    def _browse_ref(self, input_id: str) -> None:
        """Post :class:`BrowseRequested` for a ref field's Browse chip
        (R-B102-FILE.2).

        The panel never pushes the chooser itself (E3 ruling 2): the app
        builds the candidates, pushes ``FileRefChooserScreen`` and writes
        the chosen ref back through the public :meth:`apply_browsed_ref`.
        """
        self.post_message(BrowseRequested(input_id))

    def apply_browsed_ref(self, input_id: str, ref: str) -> None:
        """Write a browsed ref into one add-form field (R-B102-FILE.3).

        Fills ONLY the field: picking a candidate never adds or edits a
        block (Add still owns that) and marks nothing dirty.  A stale or
        foreign selector is a silent no-op; the value rides ``safe_text``
        so a hostile name lands literal (R-B102-FILE.7).
        """
        try:
            widget = self.query_one(input_id, Input)
        except NoMatches:
            return
        widget.value = safe_text(ref).plain

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id is not None and event.button.id.startswith(
            "flow_palette_"
        ):
            kind = event.button.id.removeprefix("flow_palette_")
            # E3 S-1: the kind state accepts only a value of ``_KIND_OPTIONS``;
            # a chip id outside them returns with nothing changed (the hidden
            # select's options gave this check on the base).
            if kind not in dict(self._KIND_OPTIONS).values():
                return
            self._kind = kind
            self._sync_kind_dependent_visibility(kind)
            # A notice about the previous kind no longer applies (ux L-a).
            self._show_wiring_notice("")
            return
        if event.button.id in _BROWSE_INPUTS:
            self._browse_ref(_BROWSE_INPUTS[event.button.id])
            return
        if event.button.id == "flow_add":
            kind = self._kind
            # S4-1 (LLR-146.14): a NUL in a path-bearing input refuses the
            # Add before any block is built; the inputs keep their text.
            refusal = nul_add_refusal(
                kind,
                {
                    input_id: self.query_one(input_id, Input).value
                    for input_id, _field in _ADD_PATH_INPUTS.get(kind, ())
                },
            )
            if refusal is not None:
                self._show_wiring_notice(refusal)
                return
            if kind == BLOCK_A2B:
                self._add_a2b_block()
                return
            if kind == BLOCK_EXTERNAL_STEP:
                self._add_external_step_block()
                return
            if kind == BLOCK_REPORT:
                self._add_report_block()
                return
            ref = self.query_one("#flow_ref", Input).value
            gating = str(self.query_one("#flow_gating", Select).value)
            a2l_ref = self.query_one("#flow_a2l_ref", Input).value
            block = _make_flow_block(kind, ref, gating, a2l_ref)
            if block is None:
                # LLR-148.9 add-form error state (gate fold ux M3): name what
                # the press needs instead of doing nothing silently.
                field = _REF_FIELD.get(kind, ("a ref", ""))[0]
                self._show_wiring_notice(f"Add needs {field} — nothing added")
                return
            self._blocks.append(block)
            self.query_one("#flow_ref", Input).value = ""
            # R-FB-A2L.5: a successful Add clears the A2L reference input too
            # (LOAD/PATCH — the only kinds that show it).
            self.query_one("#flow_a2l_ref", Input).value = ""
            self._show_wiring_notice("")
            self._refresh_blocks()
            self._mark_dirty()
        elif event.button.id == "flow_run":
            if self.is_running:
                return
            self._show_wiring_notice("")
            self.post_message(self.RunRequested(self.current_flow, FLOW_SCOPE_SINGLE))
        elif event.button.id == "flow_save":
            self.post_message(self.SaveRequested(self.current_flow))
        elif event.button.id == "flow_load":
            self.post_message(self.LoadRequested())
        elif event.button.id == "flow_clear":
            had_blocks = bool(self._blocks)
            self._run_seq += 1
            self.end_run_busy()
            self._blocks.clear()
            self._funnel.clear()
            self._clipboard = None
            self._selected_block_idx = None
            self._refresh_blocks()
            self._refresh_funnel_list()
            self._refresh_clip_status("")
            self._show_wiring_notice("")
            self.query_one("#flow_pipeline_scroll").border_subtitle = None
            self._show_result_empty()
            if had_blocks:
                self._mark_dirty()
        elif event.button.id == "flow_funnel_toggle":
            editor = self.query_one("#flow_funnel_editor")
            editor.display = not editor.display
            self.query_one("#flow_funnel_list").display = editor.display
        elif event.button.id == "flow_funnel_add":
            self._add_funnel_entry()
        elif event.button.id == "flow_funnel_remove":
            self._remove_funnel_entry()
        elif event.button.id == "flow_funnel_detect":
            self._detect_funnel_entries()
        elif event.button.id == "flow_copy":
            self._copy_block()
        elif event.button.id == "flow_paste":
            self._paste_block()
        elif event.button.id == "flow_edit":
            self._edit_block()
        elif event.button.id == "flow_remove":
            self._remove_block()

    def on_mount(self) -> None:
        # F3 (LLR-094.3): the per-block gating control is CHECK-only — hidden
        # for SOURCE (default), PATCH, WRITE-OUT, CRC and A2B; the A2B binding
        # inputs show only for A2B, the single ref for every other kind.
        self._sync_kind_dependent_visibility(self._kind)
        # batch-96 B1: the funnel editor starts COLLAPSED (a declaration
        # table, not a chain element) — the toggle opens it.
        self.query_one("#flow_funnel_editor").display = False
        self.query_one("#flow_funnel_list").display = False
        self._refresh_funnel_list()
        self._show_wiring_notice("")
        self._refresh_blocks()
        self._show_result_empty()
        self.call_after_refresh(self._apply_layout)

    def on_select_changed(self, event: Select.Changed) -> None:
        # The EXT-STEP mode renames the command field.
        if event.select.id == "flow_ext_mode":
            terminal = event.value == EXTERNAL_MODE_TERMINAL
            self.query_one(".flow-instruction-label", Label).update("command" if terminal else "instruction")
            self.query_one("#flow_ext_instruction", Input).placeholder = (
                "the exact command run outside the app" if terminal else "what the human does"
            )

    def _sync_kind_dependent_visibility(self, kind: str) -> None:
        """Show only the chosen kind's add inputs (LLR-146.3): the gating
        control for CHECK, the binding inputs for A2B, mode + command and the
        log + output row for EXTERNAL_STEP, the single ref for every other
        kind; tag the row with the kind and mark its chip selected."""
        ext = kind == BLOCK_EXTERNAL_STEP
        rpt = kind == BLOCK_REPORT
        single = kind not in (BLOCK_A2B, BLOCK_EXTERNAL_STEP, BLOCK_REPORT)
        self.query_one("#flow_gating", Select).display = kind == BLOCK_CHECK
        self.query_one(".flow-gating-label", Label).display = kind == BLOCK_CHECK
        self.query_one("#flow_ref", Input).display = single
        self.query_one(".flow-ref-label", Label).display = single
        self.query_one("#flow_browse", Button).display = single
        for widget in (
            self.query_one("#flow_ref_a", Input),
            self.query_one("#flow_ref_b", Input),
            self.query_one("#flow_ref_a_browse", Button),
            self.query_one("#flow_ref_b_browse", Button),
            *self.query(".flow-a2b-label"),
        ):
            widget.display = kind == BLOCK_A2B
        for widget in (
            self.query_one("#flow_ext_mode", Select),
            self.query_one("#flow_ext_instruction", Input),
            *self.query(".flow-ext-label"),
        ):
            widget.display = ext
        self.query_one("#flow_ext_row").display = ext
        for widget in (
            self.query_one("#flow_report_format", Select),
            self.query_one("#flow_report_preset", Select),
            self.query_one("#flow_report_title", Input),
            *self.query(".flow-rpt-label"),
        ):
            widget.display = rpt
        a2l = kind in (BLOCK_SOURCE, BLOCK_PATCH)
        self.query_one("#flow_a2l_row").display = a2l
        if a2l:
            is_source = kind == BLOCK_SOURCE
            a2l_label = self.query_one("#flow_a2l_label", Label)
            a2l_label.update("A2L default" if is_source else "A2L override")
            a2l_input = self.query_one("#flow_a2l_ref", Input)
            a2l_input.placeholder = (
                "optional flow default, e.g. firmware.a2l"
                if is_source
                else "optional per-patch override (blank inherits LOAD A2L)"
            )
            a2l_browse = self.query_one("#flow_a2l_browse", Button)
            for widget in (a2l_label, a2l_input, a2l_browse):
                widget.set_class(is_source, "flow-a2l-default")
                widget.set_class(not is_source, "flow-a2l-override")
        if single:
            label, hint = _REF_FIELD.get(kind, ("ref", ""))
            self.query_one(".flow-ref-label", Label).update(label)
            self.query_one("#flow_ref", Input).placeholder = hint
        glyph, name, colour, _does = _KIND_LOOK.get(kind, ("·", kind.upper(), DGRAY, ""))
        self.query_one(".flow-kind-tag", Static).update(Text(f"{glyph} {name}", style="bold " + colour))
        for chip in self.query(KindChip):
            chip.set_class(chip.id == f"flow_palette_{kind}", "chip-selected")

    def _show_result_empty(self) -> None:
        """The result area before a run: one line, the rest plain background
        (decision B, LLR-149.5)."""
        container = self.query_one("#flow_result", VerticalScroll)
        container.remove_children()
        line = Text()
        line.append("No run yet", style="bold " + VALUE)
        line.append(" — ", style=_S_DIM)
        line.append("Run", style="bold " + HILITE)
        line.append(" executes this chain against the loaded image; the block verdicts land here.", style=_S_DIM)
        container.mount(Static(line, classes="flow-result-empty"))

    # -- run result ledger (Direction A Pipeline Ledger, unchanged) -----------

    def render_result(self, result: FlowRunResult) -> None:
        """Paint the ``#flow_result`` pane as the Direction-A Pipeline Ledger.

        Summary:
            Mount, into the ``#flow_result`` :class:`VerticalScroll`, the
            flow-status banner (LLR-088.5), one vertical block-node per
            ``BlockResult`` with a ``sev-*`` status gutter (LLR-088.1/.2), an
            ``N−1`` bordered separator between nodes (LLR-088.3), the single
            memory ribbon of the image footprint (LLR-088.4 / §6.5 AMD-1), and
            the written-path lines. EVERY file-derived string is rendered in its
            OWN ``Static(safe_text(...), markup=False)`` so a hostile payload
            renders literally (LLR-088.6 / C-17); the banner + ribbon are
            enum/int-derived and are correctly out of that sweep.

        Args:
            result (FlowRunResult): The run outcome to paint.

        Returns:
            None
        """
        self.end_run_busy()
        container = self.query_one("#flow_result", VerticalScroll)
        container.remove_children()

        widgets: List[Widget] = []

        banner_text, banner_class = _FLOW_STATUS_BANNER.get(
            result.status, (result.status.upper(), "sev-neutral")
        )
        if result.status == FLOW_STATUS_ISSUES and all(
            b.status != BLOCK_STATUS_ERROR for b in result.block_results
        ):
            banner_text, banner_class = _NOTICES_BANNER
        widgets.append(
            Static(banner_text, markup=False, classes=f"flow-banner {banner_class}")
        )

        blocks = result.block_results
        for position, block_result in enumerate(blocks):
            sev = _BLOCK_STATUS_SEV_CLASS.get(block_result.status, "sev-neutral")
            glyph = _BLOCK_STATUS_GLYPH.get(block_result.status, "·")
            head = Text(f"{glyph} {block_result.kind:<9} {block_result.status}")
            node_children: List[Static] = [
                Static(head, markup=False, classes="flow-node-head")
            ]
            if block_result.summary:
                node_children.append(
                    Static(
                        safe_text(block_result.summary),  # SINK: summary
                        markup=False,
                        classes="flow-node-summary",
                    )
                )
            for finding in block_result.findings:
                node_children.append(
                    Static(
                        safe_text(finding.message),  # SINK: finding message
                        markup=False,
                        classes="flow-finding sev-warning",
                    )
                )
            for diagnostic in block_result.diagnostics:
                node_children.append(
                    Static(
                        safe_text(diagnostic),  # SINK: diagnostic
                        markup=False,
                        classes="flow-diag sev-error",
                    )
                )
            widgets.append(
                Vertical(*node_children, classes=f"flow-node {sev}")
            )
            if position < len(blocks) - 1:
                widgets.append(Static("", classes="flow-sep"))

        # §6.5 AMD-1 twin ribbon (LLR-094.1/.2): when a CRC block grew the image
        # (pre_crc_ranges differs from the final footprint), render a "before"
        # strip over a COMMON axis so the CRC-added window shows as extra filled
        # cells on the after strip. No growth → single strip (batch-51 behaviour,
        # existing `.flow-ribbon` class + caption unchanged).
        after_ranges = result.image_ranges
        before_ranges = result.pre_crc_ranges
        grown = bool(before_ranges) and list(before_ranges) != list(after_ranges)
        if grown and after_ranges:
            axis = (
                min(start for start, _ in after_ranges),
                max(end for _, end in after_ranges),
            )
            widgets.append(
                Static(
                    _memory_ribbon_text(before_ranges, window=axis),
                    markup=False,
                    classes="flow-ribbon-before sev-neutral",
                )
            )
            widgets.append(
                Static(
                    "before: " + _ribbon_caption(before_ranges),
                    markup=False,
                    classes="flow-ribbon-before-cap sev-neutral",
                )
            )
        widgets.append(
            Static(
                _memory_ribbon_text(after_ranges),
                markup=False,
                classes="flow-ribbon sev-info",
            )
        )
        explicit_rpt_shown = any(br.kind == BLOCK_REPORT for br in blocks)
        auto_rpt_suffix = ""
        if result.report_paths and not explicit_rpt_shown:
            rpt_names = ", ".join(f"reports/{p.name}" for p in result.report_paths)
            auto_rpt_suffix = f" · report: {rpt_names}"
        cap_static = Static(
            safe_text(
                ("after: " if grown else "") + _ribbon_caption(after_ranges) + auto_rpt_suffix
            ),  # SINK: auto report path
            markup=False,
            classes="flow-ribbon-cap sev-neutral",
        )
        cap_static.styles.text_wrap = "nowrap"
        cap_static.styles.text_overflow = "ellipsis"
        cap_static.styles.overflow_x = "hidden"
        widgets.append(cap_static)

        self._wrote_paths = [str(path) for path in result.written_paths]
        for path in self._wrote_paths:
            widgets.append(
                Static(
                    safe_text(self._wrote_line(path)),  # SINK: written path
                    markup=False,
                    classes="flow-wrote flow-wrote-path sev-ok",
                )
            )
        for diagnostic in result.diagnostics:
            widgets.append(
                Static(
                    safe_text(diagnostic),  # SINK: flow-diagnostic
                    markup=False,
                    classes="flow-run-diag sev-error",
                )
            )

        container.mount(*widgets)

    def render_fused_result(self, fused: FusedFlowRunResult) -> None:
        """Paint ``#flow_result`` for a MULTI-IMAGE run (batch-70 FB-P2).

        Summary:
            Mount the rolled-up status banner, the line that INVERTS it
            (``n_ok`` / ``n_issues`` / ``n_error``, D-5 — a single word over N
            images hides exactly what the operator pressed Run to see), one
            node per variant carrying that variant's own status and block
            summaries, and the single fused report path. Every file-derived
            string — ``variant_id``, block summaries, diagnostics, the report
            path — gets its OWN ``Static(safe_text(...), markup=False)`` so a
            hostile payload renders literally (C-17); the banner and the counts
            are enum/int-derived and are correctly outside that sweep.

        Args:
            fused (FusedFlowRunResult): The multi-image run outcome.

        Returns:
            None

        Dependencies:
            Uses:
                - ``safe_text`` / ``_FLOW_STATUS_BANNER`` / ``_BLOCK_STATUS_SEV_CLASS``
            Used by:
                - ``S19TuiApp.on_flow_builder_panel_run_requested``
        """
        container = self.query_one("#flow_result", VerticalScroll)
        container.remove_children()

        banner_text, banner_class = _FLOW_STATUS_BANNER.get(
            fused.status, (fused.status.upper(), "sev-neutral")
        )
        widgets: List[Widget] = [
            Static(banner_text, markup=False, classes=f"flow-banner {banner_class}"),
            Static(
                f"{len(fused.variant_outcomes)} variant(s): "
                f"{fused.n_ok} ok / {fused.n_issues} issues / {fused.n_error} error",
                markup=False,
                classes="flow-node-summary sev-neutral",
            ),
        ]

        for position, outcome in enumerate(fused.variant_outcomes):
            # Reuse the banner map's severity half rather than forking a second
            # status→class table that could drift out of step with it.
            sev = _FLOW_STATUS_BANNER.get(
                outcome.result.status, ("", "sev-neutral")
            )[1]
            node_children: List[Static] = [
                Static(
                    safe_text(f"{outcome.variant_id}  —  {outcome.result.status}"),
                    markup=False,  # SINK: variant_id
                    classes="flow-node-head",
                )
            ]
            for block_result in outcome.result.block_results:
                glyph = _BLOCK_STATUS_GLYPH.get(block_result.status, "·")
                node_children.append(
                    Static(
                        safe_text(  # SINK: block kind + summary
                            f"{glyph} {block_result.kind:<9} {block_result.summary}"
                        ),
                        markup=False,
                        classes="flow-node-summary",
                    )
                )
            for diagnostic in outcome.result.diagnostics:
                node_children.append(
                    Static(
                        safe_text(diagnostic),  # SINK: diagnostic
                        markup=False,
                        classes="flow-diag sev-error",
                    )
                )
            widgets.append(Vertical(*node_children, classes=f"flow-node {sev}"))
            if position < len(fused.variant_outcomes) - 1:
                widgets.append(Static("", classes="flow-sep"))

        if fused.report_path is not None:
            widgets.append(
                Static(
                    safe_text(f"fused report: {fused.report_path}"),  # SINK: path
                    markup=False,
                    classes="flow-wrote sev-ok",
                )
            )
        for diagnostic in fused.diagnostics:
            widgets.append(
                Static(
                    safe_text(diagnostic),  # SINK: run diagnostic
                    markup=False,
                    classes="flow-run-diag sev-error",
                )
            )

        container.mount(*widgets)


# ---------------------------------------------------------------------------
# Flow Execution (batch-94 Inc-003 fx_a; batch-97 Inc-6 fx_A, HLR-147): one
# pipeline per lane, stacked; each cable carries its block's run status from
# the retained record; a waiting lane shows its pending lines, its Confirm and
# the REQUIRED line; the run log and the legend close the panel.
# ---------------------------------------------------------------------------

#: The dwell clock seam (D15): tests may monkeypatch it (the ``_json_clock``
#: idiom of the Patch Editor).
_fx_clock = time.monotonic

from .flow_execution_panel import (  # noqa: F401, E402
    CONFIRM_DWELL_S,
    CONFIRM_RESERVE,
    FX_CABLE_GLYPHS,
    FX_ERROR_LINE_MAX,
    FX_LANES_EMPTY,
    FX_LOG_EMPTY,
    FX_LOG_MAX_ROWS,
    FX_NO_LANES_RUN,
    FX_PENDING_GLYPH,
    FlowExecutionPanel,
    FxLaneSpec,
    LaneLayout,
    _FX_BLOCK_STYLE,
    _FX_OUT_ROW,
    _FX_STATUS_STYLE,
    _FxLane,
    _FxRequiredBar,
    _S_WAIT,
    _fx_card_a2l_text,
    _fx_card_io,
    _fx_kind_title,
    _lane_progress_tracker,
    cable_glyph,
    fx_legend_text,
    fx_run_error_line,
    lane_layout,
)
