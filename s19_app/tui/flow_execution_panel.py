"""Flow Execution panel (`fx_A`) and lane-rendering helpers."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Mapping, NamedTuple, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual.app import ComposeResult
from textual.containers import Horizontal, ScrollableContainer, Vertical
from textual.css.query import NoMatches
from textual.message import Message
from textual.widget import Widget
from textual.widgets import Button, Input, Label, Select, Static

from ._flow_shared import (
    CABLE_W,
    CARD_MIN_W,
    FlowChip,
    ModeToggle,
    _KIND_LOOK,
    _S_CABLE,
    _S_DIM,
    _S_ERR,
    _S_OUT,
    _binding_label,
    _block_ref_noun,
    _coded,
    _fx_stamp,
    _join_lines,
    _nearest_upstream_source_a2l,
    clip_head,
    clip_tail,
    pipeline_layout,
    ribbon_text,
)
from .changes.model import DISPOSITION_APPLIED
from .insight_style import (
    CYAN,
    DGRAY,
    GREEN,
    HILITE,
    LBLUE,
    PURPLE,
    RED,
    VALUE,
    WAITING_HUMAN,
    YELLOW,
)
from .os_clipboard_input import OsClipboardInput
from .services import flow_persistence_service as fps
from .services.flow_model import (
    A2BBlock,
    BLOCK_STATUS_ERROR,
    BLOCK_STATUS_NOTICES,
    BLOCK_STATUS_OK,
    BLOCK_STATUS_SKIPPED,
    BLOCK_STATUS_WAITING,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    FLOW_STATUS_ERROR,
    FLOW_STATUS_ISSUES,
    FLOW_STATUS_OK,
    FLOW_STATUS_PAUSED,
    Flow,
    FlowBlock,
    FlowRunResult,
    FusedFlowRunResult,
    PatchBlock,
    REPORT_FMT_BOTH,
    REPORT_FMT_HTML,
    REPORT_FMT_MD,
    ReportBlock,
    SourceBlock,
    WriteOutBlock,
    resolve_report_sources,
)
from ..utils import safe_text
from ..validation import ValidationIssue


def _now() -> float:
    """Resolve the monotonic clock through ``flow_screens._fx_clock`` for test seams."""
    from . import flow_screens as _fs

    return _fs._fx_clock()



#: The cable vocabulary (D7, LLR-147.1): the mark painted on the cable after
#: block *j*, the lane head's worst-status mark (LLR-147.12) and the run log's
#: terminal marks. One meaning per glyph; the legend is generated from it.
FX_CABLE_GLYPHS: Mapping[str, str] = {
    "▓": "done",
    "░": "not run / skipped",
    "✗": "error",
    "◇": "notices",
    "□": "waiting for a human",
}

#: Heads the two red pending lines and the reload notice (D7 (a)): owed by
#: the engineer before the lane can go on. Not in the cable vocabulary.
FX_PENDING_GLYPH = "▪"

#: A ``c`` press confirms the attention lane only once its attention class
#: has been painted this long (LLR-147.13, D15).
CONFIRM_DWELL_S = 0.5

#: The cells every lane keeps right of its cards for Confirm (D24, PC-4): a
#: 1-cell gap + the 9-cell ``Confirm`` chip (7 + the chip's two line pads),
#: taken whether or not a lane waits, so no card moves when one starts.
CONFIRM_RESERVE = 10

#: The run log paints at most this many lines (LLR-147.8); the chain-set
#: report keeps every line.
FX_LOG_MAX_ROWS = 8

#: An error line is clipped to this many cells (LLR-148.9, D14 (4)).
FX_ERROR_LINE_MAX = 160

_S_WAIT = WAITING_HUMAN

#: Lane (flow) status → (mark, lane status word, colour): the lane head's
#: worst-status mark and the run log's terminal mark, on the cable vocabulary
#: (D7 (b), PC-2). Enum-derived, never file-derived.
_FX_STATUS_STYLE: Mapping[str, Tuple[str, str, str]] = {
    "": ("░", "not run", _S_DIM),
    FLOW_STATUS_OK: ("▓", "done", GREEN),
    FLOW_STATUS_ISSUES: ("◇", "done with notices", YELLOW),
    FLOW_STATUS_ERROR: ("✗", "failed", RED),
    FLOW_STATUS_PAUSED: ("□", "waiting for a human", _S_WAIT),
}

#: Block status → (mark, card status word, colour): each card's status line.
_FX_BLOCK_STYLE: Mapping[Optional[str], Tuple[str, str, str]] = {
    BLOCK_STATUS_OK: ("▓", "done", GREEN),
    BLOCK_STATUS_NOTICES: ("◇", "notices", YELLOW),
    BLOCK_STATUS_ERROR: ("✗", "error", RED),
    BLOCK_STATUS_SKIPPED: ("░", "skipped", _S_DIM),
    BLOCK_STATUS_WAITING: ("□", "waiting", _S_WAIT),
    None: ("░", "not run", _S_DIM),
}

#: The card row (0 = the top border) that carries the cables and Confirm.
_FX_OUT_ROW = 2


def cable_glyph(status: Optional[str], next_status: Optional[str]) -> str:
    """The mark on the cable after a block (LLR-147.1's truth table).

    Args:
        status (Optional[str]): Block *j*'s recorded status (``None``: no
            record yet).
        next_status (Optional[str]): Block *j+1*'s recorded status.

    Returns:
        str: ``□`` into a waiting block; otherwise ``▓`` ok, ``◇`` notices,
        ``✗`` error, ``░`` skipped / waiting / no record.

    Dependencies:
        Used by:
            - ``FlowExecutionPanel._cable_text`` / ``lane_paint_plain``
    """
    if next_status == BLOCK_STATUS_WAITING:
        return "□"
    return {
        BLOCK_STATUS_OK: "▓",
        BLOCK_STATUS_NOTICES: "◇",
        BLOCK_STATUS_ERROR: "✗",
    }.get(status, "░")


class LaneLayout(NamedTuple):
    """Flow Execution's derived widths (D24): one card width for every lane,
    and the spare cells, one more on each of the first ``spare`` cables."""

    card_w: int
    spare: int = 0


def lane_layout(viewport_w: int, n_max: int) -> LaneLayout:
    """The card width once per set (D24, PC-4).

    Args:
        viewport_w (int): ``#fx_lanes_scroll``'s scrollable content width.
        n_max (int): The largest block count over all lanes (1 with none).

    Returns:
        LaneLayout: ``pipeline_layout(viewport_w − CONFIRM_RESERVE, n_max)``,
        the Builder's rule over the viewport minus the Confirm reserve —
        applied to every lane, so card *k* starts at the same x in every lane.

    Dependencies:
        Uses:
            - ``pipeline_layout``
        Used by:
            - ``FlowExecutionPanel._apply_layout``
    """
    card_w, spare = pipeline_layout(viewport_w - CONFIRM_RESERVE, max(1, n_max))
    return LaneLayout(card_w, spare)


def fx_run_error_line(exc: BaseException) -> str:
    """One English line for a run that raised (D14 (4), LLR-148.9).

    Args:
        exc (BaseException): What the run raised.

    Returns:
        str: ``run failed - <Type>: <first line of the message>``, scrubbed
        through ``safe_text`` and clipped to ``FX_ERROR_LINE_MAX`` cells —
        never a traceback.

    Dependencies:
        Used by:
            - ``S19TuiApp`` Run and confirm handlers (their ``except`` limbs)
    """
    message = str(exc).splitlines()[0] if str(exc) else ""
    line = safe_text(f"run failed - {type(exc).__name__}: {message}").plain
    return clip_head(line, FX_ERROR_LINE_MAX)


def fx_legend_text() -> Text:
    """The one-row Execution legend, generated from ``FX_CABLE_GLYPHS`` and
    ``FX_PENDING_GLYPH`` (LLR-148.7); kind glyphs are named in the help."""
    pairs = list(FX_CABLE_GLYPHS.items()) + [(FX_PENDING_GLYPH, "owed before the lane goes on")]
    text = Text()
    for index, (glyph, meaning) in enumerate(pairs):
        if index:
            text.append("  ")
        text.append(glyph, style=VALUE)
        text.append(f" {meaning}", style=_S_DIM)
    return text


#: Before the first run the log paints this one line (LLR-148.9, LLR-147.8).
FX_LOG_EMPTY = "No run yet — Run executes every lane."
#: The lanes area with no lanes (LLR-148.9).
FX_LANES_EMPTY = "No chains yet — Import… adds a lane from a saved flow."
#: Run pressed with no lanes (HLR-147 empty arm).
FX_NO_LANES_RUN = "No chains to run — Import… adds a lane first."


@dataclass(frozen=True)
class FxLaneSpec:
    """The panel-side lane payload posted to the app (Run / Save Set).

    The app translates it into the service's ``ChainSpec`` / ``ChainSetEntry``;
    the panel never calls the executor.

    Args:
        name (str): The lane name (unique inside the set).
        template (str): The ``flows/<stem>.json`` template reference.
        flow (Flow): The loaded template (the app hands it back at import).
        bindings (Tuple[Tuple[int, str], ...]): Bound input records —
            ``(SOURCE block index, project-relative ref)`` — LLR-018.1's
            per-chain independent state.
        outputs (Tuple[str, ...]): The chain's recorded last outputs.
    """

    name: str
    template: str
    flow: Flow
    bindings: Tuple[Tuple[int, str], ...] = ()
    outputs: Tuple[str, ...] = ()
    in_set_report: bool = True


@dataclass
class _FxLane:
    """One live lane's view state (the mounted widgets mirror this list)."""

    name: str
    template: str
    flow: Flow
    bindings: Dict[int, str] = field(default_factory=dict)
    last_outputs: List[Path] = field(default_factory=list)
    last_status: str = ""
    last_elapsed: float = 0.0
    #: When the lane's last outcome finished, on the set run's clock (the
    #: head reads the same time as the log stamps, gate fold ux L2).
    last_finished: float = 0.0
    fail_block: Optional[int] = None
    missing: List[str] = field(default_factory=list)
    #: The external-step block index the lane waits at (``None`` when not
    #: waiting) — drives the pending lines and Confirm.
    paused_block: Optional[int] = None
    #: The session artifact dir (rides the ribbon since batch-97 Inc-6).
    session_dir: str = ""
    #: The EXT-STEP blocks confirmed in the current wait sequence (I-7 (b)):
    #: every one rides the next re-run, so a lane with two external steps
    #: reaches its end (LED-…97.29).
    confirmed: Tuple[int, ...] = ()
    #: Block index → recorded status of the lane's last run (the cables).
    block_status: Dict[int, str] = field(default_factory=dict)
    #: Whether this lane's outcomes are included in the emitted chain-set report (R-FLOW-RPTB.25).
    in_set_report: bool = True



def _fx_card_io(
    block: FlowBlock,
    inner: int,
    upstream_blocks: Sequence[FlowBlock] = (),
) -> List[Tuple[str, str]]:
    """The two io lines of a non-SOURCE card, each ``(text, style)`` clipped
    at ``inner`` cells: refs and paths keep the tail, commands the head
    (LLR-146.4's classes); file-derived text is scrubbed (C-17)."""

    def scrub(value: str) -> str:
        return safe_text(value).plain

    if isinstance(block, PatchBlock):
        lines = [(clip_tail(scrub(block.change_doc_ref), inner), VALUE), ("→ image", _S_DIM)]
    elif isinstance(block, CheckBlock):
        lines = [(clip_tail(scrub(block.check_doc_ref), inner), VALUE), (f"{block.gating} → image", _S_DIM)]
    elif isinstance(block, CrcBlock):
        lines = [(clip_tail(scrub(block.config_ref), inner), VALUE), ("→ image", _S_DIM)]
    elif isinstance(block, WriteOutBlock):
        lines = [(clip_tail(scrub(block.output_name), inner), VALUE), (f"fmt {block.fmt} → file", _S_DIM)]
    elif isinstance(block, ExternalStepBlock):
        lines = [
            (clip_head(scrub(block.instruction), inner), VALUE),
            ("→ " + clip_tail(scrub(block.output_path), max(1, inner - 2)), _S_DIM),
        ]
    elif isinstance(block, A2BBlock):
        lines = [
            ("A " + clip_tail(scrub(_binding_label(block.image_a)), max(1, inner - 2)), VALUE),
            ("B " + clip_tail(scrub(_binding_label(block.image_b)), max(1, inner - 2)), VALUE),
        ]
    elif isinstance(block, ReportBlock):
        specs = resolve_report_sources(block, upstream_blocks)
        inc_cnt = sum(1 for spec in specs if spec.included)
        tot_cnt = len(specs)
        fmt_lbl = {
            REPORT_FMT_MD: "MD",
            REPORT_FMT_HTML: "HTML",
            REPORT_FMT_BOTH: "MD+HTML",
        }.get(block.report_format, block.report_format.upper())
        row2 = (scrub(block.title), VALUE) if block.title else ("→ reports/*", _S_DIM)
        lines = [(f"{inc_cnt}/{tot_cnt} sec · {fmt_lbl}", VALUE), row2]
    else:
        lines = [(scrub(block.kind), _S_DIM), ("", _S_DIM)]
    return [(clip_head(text, inner), style) for text, style in lines]


def _fx_kind_title(block: FlowBlock) -> Text:
    """A card's border title: the kind glyph and label in the kind colour."""
    glyph, label, colour, _does = _KIND_LOOK.get(block.kind, ("·", block.kind.upper(), DGRAY, ""))
    return Text(f"{glyph} {label}", style="bold " + colour)


def _fx_card_a2l_text(
    blocks: Sequence[FlowBlock], j: int, inner: int
) -> Optional[Text]:
    """The read-only A2L badge of Execution card ``j``, or ``None``
    (`R-FB-A2L.16`, E3-R5/R6)."""
    if inner <= 0:
        return None
    block = blocks[j]
    a2l_ref = getattr(block, "a2l_ref", None)
    if isinstance(block, SourceBlock) and a2l_ref:
        prefix, prefix_style, tail_style = "a2l ", CYAN, "bold " + CYAN
    elif isinstance(block, PatchBlock) and a2l_ref:
        prefix, prefix_style, tail_style = "a2l ", PURPLE, "bold " + PURPLE
    elif isinstance(block, PatchBlock):
        inherited = _nearest_upstream_source_a2l(blocks, j)
        if inherited is None:
            return None
        load_num, inherited_ref = inherited
        a2l_ref = inherited_ref
        prefix, prefix_style, tail_style = f"a2l ← #{load_num} ", LBLUE, LBLUE
    else:
        return None
    plain = safe_text(a2l_ref).plain
    text = Text()
    if inner > len(prefix) + 1:
        text.append(prefix, style=prefix_style)
        text.append(clip_tail(plain, inner - len(prefix)), style=tail_style)
    else:
        text.append(clip_head(prefix + plain, inner), style=prefix_style)
    return text


def _lane_progress_tracker(lane: _FxLane, *, compact: bool = False) -> Text:
    """Compact block-by-block lane tracker using strictly closed ``FX_CABLE_GLYPHS``
    and ``FLOW_CABLE_GLYPHS`` (R-TB4.22)."""
    blocks = lane.flow.blocks
    if not blocks:
        return Text()

    def _entry(idx: int) -> Tuple[str, str]:
        st = lane.block_status.get(idx)
        mark, _word, colour = _FX_BLOCK_STYLE.get(st, _FX_BLOCK_STYLE[None])
        if st == BLOCK_STATUS_WAITING:
            return (mark, "bold " + _S_WAIT)
        return (mark, colour)

    n = len(blocks)
    if n > 16:
        items: List[Tuple[str, str]] = [_entry(i) for i in range(8)]
        items.append(("─", _S_DIM))
        items.extend(_entry(i) for i in range(n - 7, n))
        dashed = False
    else:
        items = [_entry(i) for i in range(n)]
        dashed = (not compact) and n <= 8

    out = Text()
    for pos, (glyph, style) in enumerate(items):
        if dashed and pos > 0:
            out.append("─", style=_S_DIM)
        out.append(glyph, style=style)
    return out


class _FxRequiredBar(Horizontal):
    """Single-row REQUIRED banner hosting literal text and docked ``Confirm: #N (c)`` (R-TB4.21).

    ``BLANK = True`` stops Textual's compositor from painting ``render()`` behind
    children into gap cells while keeping ``render()`` available for C-17 span audits.
    """

    BLANK = True

    def compose(self) -> ComposeResult:
        yield Static("", id="fx_required_text", markup=False, classes="nowrap-log")
        yield FlowChip("Confirm: #1 (c)", id="fx_dock_confirm", classes="fx-dock-confirm")

    def render(self) -> object:
        try:
            return self.query_one("#fx_required_text", Static).render()
        except NoMatches:
            return Text("")


class FlowExecutionPanel(ScrollableContainer):
    """Rail Flow Execution — one pipeline per lane (batch-97 Inc-6, fx_A).

    Summary:
        The HLR-017…021 surface re-composed for HLR-147: a ribbon (set
        identity, saved state, session folder, Import…, the mode toggle,
        Run) and a set row (name, Save Set, saved sets, Load Set); the lanes
        stacked in ``#fx_lanes_scroll``, each a head line (worst-status mark,
        chain, status, elapsed, blocks, written files), its pending lines
        while it waits, and one row of block cards joined by cables that
        carry each block's run status from the retained record (LLR-147.1);
        the SOURCE card holds its rebind input and Bind (LLR-147.2); a
        waiting lane shows Confirm after its last card and the REQUIRED line
        names the attention lane (LLR-147.3); the run log (at most
        ``FX_LOG_MAX_ROWS`` lines) and the legend close the panel. The panel
        owns the attention state (I-7 (b)–(c)); ``c`` confirms the attention
        lane after ``CONFIRM_DWELL_S`` (LLR-147.13); one run at a time
        (D14). Presentational — every control posts a message the app
        routes; every file-derived string renders through ``safe_text``.

    Data Flow:
        - Import… → ``ImportRequested`` → app → :meth:`add_lane` /
          :meth:`render_import_refusal`.
        - Run → ``RunRequested(lane_specs, mode, set_name)`` → app →
          ``run_chain_set`` → :meth:`render_run` / :meth:`render_run_error`.
        - Confirm / ``c`` → :meth:`_post_confirm` → ``ExternalStepConfirmed``
          → app (every :meth:`confirmed_blocks` confirmation) →
          :meth:`apply_confirmed_run` / :meth:`render_confirm_error`.
        - Save Set → ``SaveRequested`` → app → :meth:`mark_saved`.
        - Load Set → ``LoadSetRequested`` → app → :meth:`begin_set_restore`
          / :meth:`restore_lane` / :meth:`restore_set`.

    Dependencies:
        Uses:
            - ``flow_model`` (read-only dataclasses)
            - ``safe_text``, ``clip_head`` / ``clip_tail``, ``lane_layout``
        Used by:
            - ``S19TuiApp._compose_screen_flow_execution`` + the
              ``on_flow_execution_panel_*`` handlers, ``action_confirm_attention``
    """

    class ImportRequested(Message):
        """The operator pressed Import… — the app opens the template picker."""

    class RunRequested(Message):
        """The operator pressed Run — carries the lane set to the app.

        Args:
            lanes (List[FxLaneSpec]): The current lanes, in lane order.
            mode (str): ``sequential`` (default) or ``parallel``.
            set_name (str): The set's display name (the report header).
        """

        def __init__(
            self, lanes: List[FxLaneSpec], mode: str, set_name: str
        ) -> None:
            super().__init__()
            self.lanes = lanes
            self.mode = mode
            self.set_name = set_name

    class SaveRequested(Message):
        """The operator pressed Save Set — carries the lanes + the raw name.

        Args:
            lanes (List[FxLaneSpec]): The current lanes, in lane order.
            raw_name (str): The operator-typed set name (untrusted text).
        """

        def __init__(self, lanes: List[FxLaneSpec], raw_name: str) -> None:
            super().__init__()
            self.lanes = lanes
            self.raw_name = raw_name

    class LoadSetRequested(Message):
        """The operator pressed Load Set — carries the chosen set stem.

        Args:
            stem (str): The ``flowsets/<stem>.json`` identity to restore.
        """

        def __init__(self, stem: str) -> None:
            super().__init__()
            self.stem = stem

    class ExternalStepConfirmed(Message):
        """The operator confirmed a waiting external step.

        Posted by the one confirm path (:meth:`_post_confirm`: the lane's
        Confirm or ``c``); the app re-runs THAT lane with every confirmed
        block's confirmation (:meth:`confirmed_blocks`) and hands the outcome
        back via :meth:`apply_confirmed_run`.

        Args:
            lane_index (int): The waiting lane's position.
            block_index (int): The external-step block's position in the
                lane's flow.
        """

        def __init__(self, lane_index: int, block_index: int) -> None:
            super().__init__()
            self.lane_index = lane_index
            self.block_index = block_index

    def __init__(self) -> None:
        super().__init__(id="fx_panel")
        self._lanes: List[_FxLane] = []
        #: The set's display name; identity is the FILENAME on save.
        self._set_name = "chain-set"
        #: Unsaved-edits flag — the ribbon's ``· saved`` / ``· unsaved``.
        self._dirty = False
        self._last_record = None
        #: The run log's lines (each a ``Text``); a confirm re-run appends.
        self._log: List[Text] = []
        #: The session artifact dir (the ribbon's right end).
        self._session_dir: str = ""
        #: D21 / D24 layout state: the last layout key and its result.
        self._layout_key: Optional[tuple] = None
        self._layout = LaneLayout(CARD_MIN_W)
        self._viewport_w = 0
        self._lanes_version = 0
        #: The attention state (I-7 (b)); ``_rearm_attention`` is its only
        #: writer of the three attention fields.
        self._attention: Optional[int] = None
        self._attention_block: Optional[int] = None
        self._attention_since: Optional[float] = None
        #: The set run's earliest ``started_at`` (the log stamps' origin).
        self._run_start: float = 0.0
        #: D14: a run (set run or confirm re-run) is in flight.
        self._in_flight = False
        #: Off-thread worker generation & busy timer state (R-TB4.24).
        self._run_seq: int = 0
        self._busy_active: bool = False
        self._worker_live: bool = False
        self._busy_started: Optional[float] = None
        self._busy_label: str = ""
        self._busy_timer = None

    @property
    def is_busy(self) -> bool:
        """True while an off-thread Flow Execution worker or thread is active (R-TB4.24)."""
        return self._busy_active or self._worker_live

    @property
    def run_seq(self) -> int:
        """Monotonic generation counter for stale worker rejection."""
        return self._run_seq

    @property
    def lanes_version(self) -> int:
        """Current lane-list mutation generation."""
        return self._lanes_version

    def on_unmount(self) -> None:
        self._end_run_busy()

    def set_session_dir(self, path: str) -> None:
        """Publish the session artifact dir; it rides the ribbon."""
        self._session_dir = path
        for lane in self._lanes:
            lane.session_dir = path
        if self.is_mounted:
            self._refresh_name_strip()

    # -- composition ---------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal(id="fx_ribbon"):
            yield Static(
                self._name_strip_text(),
                id="fx_name_strip",
                markup=False,
                classes=self._name_strip_class(),
            )
            with Horizontal(id="fx_run_row"):
                yield FlowChip("Import…", id="fx_import")
                yield ModeToggle(id="fx_mode")
                yield FlowChip("Run", id="fx_run", classes="fill-accent")
        with Horizontal(id="fx_set_row"):
            yield Label("set name", classes="fx-field-label")
            yield OsClipboardInput(placeholder="set name", id="fx_set_name", compact=True)
            yield FlowChip("Save Set", id="fx_save")
            yield Label("saved sets", classes="fx-field-label")
            yield Select(
                [(Text("(no saved sets)"), "")],
                value="",
                allow_blank=False,
                id="fx_set_select",
                compact=True,
            )
            yield FlowChip("Load Set", id="fx_load")
        yield Static("", id="fx_notice", markup=False)
        with ScrollableContainer(id="fx_lanes_scroll"):
            with Vertical(id="fx_lanes"):
                yield Static(self._lanes_empty_text(), id="fx_empty", classes="nowrap-pipeline")
        yield _FxRequiredBar(id="fx_required")
        yield Static(Text(FX_LOG_EMPTY, style=_S_DIM), id="fx_log", markup=False, classes="nowrap-log")
        yield Static(fx_legend_text(), id="fx_legend", classes="glyph-legend nowrap-legend")

    def on_mount(self) -> None:
        self.query_one("#fx_set_name", Input).value = self._set_name
        self.query_one("#fx_required").display = False
        self._show_notice("")
        self._refresh_frame_title()
        self.call_after_refresh(self._apply_layout)

    @staticmethod
    def _lanes_empty_text() -> Text:
        text = Text("No chains yet", style="bold " + VALUE)
        text.append(" — ", style=_S_DIM)
        text.append("Import…", style="bold " + HILITE)
        text.append(" adds a lane from a saved flow.", style=_S_DIM)
        return text

    def _refresh_frame_title(self) -> None:
        count = len(self._lanes)
        self.query_one("#fx_lanes_scroll").border_title = (
            f"lanes · {count} chain{'' if count == 1 else 's'}"
        )

    # -- the ribbon (the C-10 dirty-guard idiom, a word since Inc-6) ---------

    def _name_strip_text(self) -> Text:
        """``Set: <name>  · saved|· unsaved`` and, right-aligned, the session
        path's tail (LLR-147.4; the Builder's ``ribbon_text``)."""
        width = self._layout_key[1] if self._layout_key else 60
        return ribbon_text(self._set_name, self._dirty, (), self._session_dir, width, prefix="Set: ")

    def _name_strip_class(self) -> str:
        return "flow-name-strip nowrap-ribbon " + ("sev-warning" if self._dirty else "sev-neutral")

    def _refresh_name_strip(self) -> None:
        strip = self.query_one("#fx_name_strip", Static)
        strip.update(self._name_strip_text())
        strip.add_class("flow-name-strip", "nowrap-ribbon")
        strip.set_class(self._dirty, "sev-warning")
        strip.set_class(not self._dirty, "sev-neutral")

    def _mark_dirty(self) -> None:
        self._dirty = True
        self._refresh_name_strip()

    def mark_saved(self, stem: str) -> None:
        """Record a successful save: identity = ``stem``, clear the flag."""
        self._set_name = stem
        self._dirty = False
        self.query_one("#fx_set_name", Input).value = stem
        self._refresh_name_strip()
        self._show_notice(f"saved flowsets/{stem}.json")

    @property
    def is_dirty(self) -> bool:
        return self._dirty

    @property
    def mode(self) -> str:
        """The run mode the toggle shows (``sequential`` / ``parallel``)."""
        return self.query_one("#fx_mode", ModeToggle).mode

    # -- lanes ---------------------------------------------------------------

    def _source_indices(self, flow: Flow) -> List[int]:
        return [
            index
            for index, block in enumerate(flow.blocks)
            if isinstance(block, SourceBlock)
        ]

    def _unique_lane_name(self, stem: str) -> str:
        names = {lane.name for lane in self._lanes}
        if stem not in names:
            return stem
        counter = 2
        while f"{stem}_{counter}" in names:
            counter += 1
        return f"{stem}_{counter}"

    def add_lane(self, template: str, flow: Flow) -> str:
        """Mount one lane for an imported template (LLR-017.1).

        The lane binds the template's own SOURCE refs by default; the
        operator rebinds per lane afterwards (LLR-018). Duplicate template
        imports uniquify with the ``_<N>`` idiom (0 duplicate lanes).

        Returns:
            str: The mounted lane's unique name.
        """
        lane = _FxLane(
            name=self._unique_lane_name(template),
            template=template,
            flow=flow,
            session_dir=self._session_dir,
        )
        self._mount_lane(lane)
        self._mark_dirty()
        return lane.name

    def restore_lane(
        self,
        name: str,
        template: str,
        flow: Flow,
        bindings: Dict[int, str],
        outputs: Sequence[str],
        missing: Sequence[str],
    ) -> None:
        """Mount one lane from a reloaded set (LLR-021.2), notices included.

        ``missing`` carries the bound refs whose files are absent at reload
        time — the lane paints one ``▪ '<ref>' missing - re-bind`` line each
        instead of running silently stale.
        """
        lane = _FxLane(
            name=name,
            template=template,
            flow=flow,
            bindings=dict(bindings),
            last_outputs=[Path(out) for out in outputs],
            last_status=FLOW_STATUS_OK if outputs else "",
            missing=list(missing),
            session_dir=self._session_dir,
        )
        self._mount_lane(lane)

    def _mount_lane(self, lane: _FxLane) -> None:
        self._lanes.append(lane)
        self._lanes_version += 1
        self.query_one("#fx_empty", Static).display = False
        self.query_one("#fx_lanes", Vertical).mount(self._lane_widgets(len(self._lanes) - 1))
        self._refresh_frame_title()
        self._rearm_attention()
        self.call_after_refresh(self._apply_layout)

    def _lane_height(self, index: int) -> int:
        """Card height of lane ``index`` (D24): border 2 + its largest card.
        Every card holds three content rows: the SOURCE input, its Bind row
        and its status line, or two io lines and the status line. A lane
        where any LOAD/PATCH block carries an explicit A2L reference grows
        by the one read-only A2L badge row (`R-FB-A2L.16`: the status line
        must never be clipped); a lane with no A2L keeps its base height."""
        base = 2 + (3 if self._lanes[index].flow.blocks else 1)
        if any(
            isinstance(block, (SourceBlock, PatchBlock)) and block.a2l_ref
            for block in self._lanes[index].flow.blocks
        ):
            return base + 1
        return base

    @staticmethod
    def _rpt_toggle_label(lane: _FxLane) -> str:
        return "Set Report: on" if lane.in_set_report else "Set Report: off"

    def _lane_widgets(self, index: int) -> Vertical:
        """Build lane ``index`` fully painted at the current layout."""
        lane = self._lanes[index]
        card_w, spare = self._layout
        height = self._lane_height(index)
        head = Static(
            self._lane_head_text(index),
            id=f"fx_lane_{index}_head",
            classes="fx-lane-head nowrap-pipeline",
        )
        rpt_chip = FlowChip(
            self._rpt_toggle_label(lane),
            id=f"fx_rpt_{index}",
            classes="fx-rpt-toggle",
        )
        rpt_chip.styles.margin = (0, 0, 0, 1)
        head_row = Horizontal(head, rpt_chip, classes="fx-lane-head-row")
        head_row.styles.height = 1
        head_row.styles.width = "auto"
        pending_lines = self._pending_lines(index)
        pending = Static(
            self._pending_text(pending_lines),
            id=f"fx_lane_{index}_pending",
            classes="fx-lane-pending nowrap-pipeline",
        )
        pending.display = bool(pending_lines)
        row: List[Widget] = []
        blocks = lane.flow.blocks
        for j, block in enumerate(blocks):
            row.append(self._card_widget(index, j, card_w, height))
            if j < len(blocks) - 1:
                cable_w = CABLE_W + (1 if j < spare else 0)
                cable = Static(
                    self._cable_text(index, j, cable_w),
                    id=f"fx_cable_{index}_{j}",
                    classes="fx-cable nowrap-pipeline",
                )
                cable.styles.width = cable_w
                cable.styles.height = height
                row.append(cable)
        confirm = FlowChip("Confirm", id=f"fx_confirm_{index}", variant="primary", classes="fx-confirm")
        confirm.display = lane.paused_block is not None
        row.append(confirm)
        lane_row = Horizontal(*row, id=f"fx_lane_{index}_row", classes="fx-lane-row")
        lane_row.styles.height = height
        return Vertical(head_row, pending, lane_row, id=f"fx_lane_{index}", classes="fx-lane")

    def _card_widget(self, index: int, j: int, card_w: int, height: int) -> Vertical:
        lane = self._lanes[index]
        block = lane.flow.blocks[j]
        inner = card_w - 4
        children: List[Widget] = []
        if isinstance(block, SourceBlock):
            children.append(
                Vertical(
                    OsClipboardInput(
                        placeholder="image file",
                        id=f"fx_in_{index}_{j}",
                        value=self._effective_ref(lane, j),
                        compact=True,
                    ),
                    Horizontal(
                        FlowChip("Bind", id=f"fx_bind_{index}_{j}"),
                        Static(Text(f"fmt {block.file_type}", style=_S_DIM), classes="fx-card-note"),
                        classes="fx-bind-row",
                    ),
                    id=f"fx_lane_{index}_edit_{j}",
                    classes="fx-card-edit",
                )
            )
        else:
            children.append(
                Static(
                    self._card_body_text(block, inner, lane.flow.blocks[:j]),
                    classes="fx-card-body nowrap-pipeline",
                )
            )
        a2l_text = _fx_card_a2l_text(lane.flow.blocks, j, inner)
        if a2l_text is not None:
            children.append(
                Static(a2l_text, classes="fx-card-note fx-card-a2l nowrap-pipeline")
            )
        children.append(Static(self._card_status_text(index, j, inner), classes="fx-card-status nowrap-pipeline"))
        card = Vertical(*children, id=f"fx_card_{index}_{j}", classes="fx-card")
        card.border_title = _fx_kind_title(block)
        card.styles.width = card_w
        card.styles.height = height
        card.set_class(self._is_waiting_block(index, j), "fx-waiting")
        return card

    def _effective_ref(self, lane: _FxLane, src_index: int) -> str:
        if src_index in lane.bindings:
            return lane.bindings[src_index]
        block = lane.flow.blocks[src_index]
        return block.image_ref if isinstance(block, SourceBlock) else ""

    # -- lane painters (pure over the lane state + the layout) ---------------

    def _is_waiting_block(self, index: int, j: int) -> bool:
        lane = self._lanes[index]
        return lane.paused_block == j and lane.last_status == FLOW_STATUS_PAUSED

    def _block_status(self, index: int, j: int) -> Optional[str]:
        return self._lanes[index].block_status.get(j)

    @staticmethod
    def _card_body_text(
        block: FlowBlock,
        inner: int,
        upstream_blocks: Sequence[FlowBlock] = (),
    ) -> Text:
        text = Text()
        for row, (line, style) in enumerate(_fx_card_io(block, inner, upstream_blocks)):
            if row:
                text.append("\n")
            text.append(line, style=style)
        return text

    def _card_status_text(self, index: int, j: int, inner: int) -> Text:
        mark, word, style = _FX_BLOCK_STYLE.get(self._block_status(index, j), _FX_BLOCK_STYLE[None])
        return Text(clip_head(f"{mark} {word}", max(1, inner)), style=style)

    def _cable_text(self, index: int, j: int, cable_w: int) -> Text:
        mark = cable_glyph(self._block_status(index, j), self._block_status(index, j + 1))
        text = Text("\n" * _FX_OUT_ROW)
        if mark == "□":
            text.append("─" * (cable_w - 3) + mark + "─▶", style="bold " + _S_WAIT)
            return text
        wire = _S_DIM if mark == "░" else _S_CABLE
        _glyph, _word, colour = next(
            (look for look in _FX_BLOCK_STYLE.values() if look[0] == mark), _FX_BLOCK_STYLE[None]
        )
        text.append("─" * (cable_w - 3), style=wire)
        text.append(mark, style="bold " + colour)
        text.append("─▶", style=wire)
        return text

    def _lane_head_text(self, index: int) -> Text:
        """``<mark> <chain> · <status> · <tracker> [· <elapsed>] · N blocks · wrote <names>``
        (LLR-147.12, R-TB4.22: leading worst-status mark and block tracker read at scroll 0)."""
        lane = self._lanes[index]
        mark, word, colour = _FX_STATUS_STYLE.get(lane.last_status, _FX_STATUS_STYLE[""])
        waiting = lane.last_status == FLOW_STATUS_PAUSED and lane.paused_block is not None
        status_word = word + (f" at #{lane.paused_block + 1}" if waiting else "")
        width = self._viewport_w
        chip_w = len(self._rpt_toggle_label(lane)) + 3
        avail = width - chip_w if width > chip_w + 8 else width
        tracker = _lane_progress_tracker(lane, compact=(avail > 0 and avail < 70))
        stamp_str = (
            f" · {_fx_stamp(lane.last_finished - self._run_start)}"
            if (lane.last_status and not waiting)
            else ""
        )
        chain_name = safe_text(lane.name).plain
        if avail > 8:
            fixed_len = (
                cell_len(mark)
                + 1
                + 3
                + cell_len(status_word)
                + (3 + tracker.cell_len if tracker.cell_len else 0)
                + (cell_len(stamp_str) if stamp_str else 0)
            )
            if fixed_len + cell_len(chain_name) > avail:
                max_chain = max(8, avail - fixed_len)
                if cell_len(chain_name) > max_chain:
                    _ct = Text(chain_name)
                    _ct.truncate(max_chain, overflow="ellipsis")
                    chain_name = _ct.plain
        text = Text(mark, style="bold " + colour)
        text.append(" ")
        text.append(chain_name, style="bold " + VALUE)
        text.append(" · ", style=_S_DIM)
        text.append(status_word, style=colour)
        if tracker.cell_len:
            text.append(" · ", style=_S_DIM)
            text.append_text(tracker)
        if stamp_str:
            text.append(stamp_str, style=_S_DIM)
        if avail <= 8 or text.cell_len < avail - 2:
            count = len(lane.flow.blocks)
            count_seg = f" · {count} block{'' if count == 1 else 's'}"
            tpl_seg = (
                f" · tpl {safe_text(lane.template).plain}"
                if lane.template != lane.name
                else ""
            )
            wrote_names = (
                safe_text(", ".join(path.name for path in lane.last_outputs)).plain
                if lane.last_outputs
                else ""
            )
            wrote_seg_len = len(" · wrote ") + cell_len(wrote_names) if wrote_names else 0
            include_count = (
                not wrote_names
                or avail <= 8
                or text.cell_len + cell_len(count_seg) + cell_len(tpl_seg) + wrote_seg_len <= avail
            )
            if include_count:
                text.append(count_seg, style=_S_DIM)
            if tpl_seg and (
                not wrote_names
                or avail <= 8
                or text.cell_len + cell_len(tpl_seg) + wrote_seg_len <= avail
            ):
                text.append(tpl_seg, style=_S_DIM)
            if wrote_names:
                text.append(" · wrote ", style=_S_DIM)
                text.append(wrote_names, style=_S_OUT)
        if avail > 8 and text.cell_len > avail:
            text.truncate(avail, overflow="ellipsis")
        return text

    def _pending_lines(self, index: int) -> List[str]:
        """The lane's red lines: one per missing reload input, then the two
        pending lines while it waits (LLR-147.3; the leading glyph is
        ``FX_PENDING_GLYPH``, outside the cable vocabulary)."""
        lane = self._lanes[index]
        width = self._viewport_w or 104
        lines = []
        for missing in lane.missing:
            ref = safe_text(missing).plain
            room = max(8, width - len(f"{FX_PENDING_GLYPH} '' missing - re-bind"))
            lines.append(f"{FX_PENDING_GLYPH} '{clip_tail(ref, room)}' missing - re-bind")
        if lane.paused_block is not None and self._is_waiting_block(index, lane.paused_block):
            block = lane.flow.blocks[lane.paused_block]
            ref = safe_text(getattr(block, "log_ref", "?")).plain
            room = max(8, width - len(f"{FX_PENDING_GLYPH} log '' pending"))
            lines.append(f"{FX_PENDING_GLYPH} log '{clip_tail(ref, room)}' pending")
            lines.append(f"{FX_PENDING_GLYPH} output file not confirmed — waiting for a human")
        return [clip_head(line, width) for line in lines]

    @staticmethod
    def _pending_text(lines: Sequence[str]) -> Text:
        text = Text()
        for row, line in enumerate(lines):
            if row:
                text.append("\n")
            text.append(line, style=RED)
        return text

    def _repaint_lane(self, index: int) -> bool:
        """Repaint lane ``index``'s head, pending lines, cards, cables and
        Confirm from its state at the current layout (D21 item 4).

        Returns:
            bool: ``False`` while the lane's widgets are not composed yet (a
            lane mounted this tick), so the layout pass runs again.
        """
        try:
            lane_widget = self.query_one(f"#fx_lane_{index}", Vertical)
            lane_widget.query_one(f"#fx_confirm_{index}")
        except NoMatches:
            return False
        if len(lane_widget.query(".fx-card-status")) != len(self._lanes[index].flow.blocks):
            return False
        lane = self._lanes[index]
        card_w, spare = self._layout
        height = self._lane_height(index)
        inner = card_w - 4
        lane_widget.query_one(f"#fx_lane_{index}_head", Static).update(self._lane_head_text(index))
        for rpt_btn in lane_widget.query(f"#fx_rpt_{index}"):
            rpt_btn.label = self._rpt_toggle_label(lane)
        pending_lines = self._pending_lines(index)
        pending = lane_widget.query_one(f"#fx_lane_{index}_pending", Static)
        pending.update(self._pending_text(pending_lines))
        pending.display = bool(pending_lines)
        lane_widget.query_one(f"#fx_lane_{index}_row").styles.height = height
        blocks = lane.flow.blocks
        for j, block in enumerate(blocks):
            card = lane_widget.query_one(f"#fx_card_{index}_{j}")
            card.styles.width = card_w
            card.styles.height = height
            card.set_class(self._is_waiting_block(index, j), "fx-waiting")
            for body in card.query(".fx-card-body"):
                body.update(self._card_body_text(block, inner, blocks[:j]))
            for note in card.query(".fx-card-a2l"):
                a2l_text = _fx_card_a2l_text(blocks, j, inner)
                if a2l_text is not None:
                    note.update(a2l_text)
            for status in card.query(".fx-card-status"):
                status.update(self._card_status_text(index, j, inner))
            if j < len(blocks) - 1:
                cable_w = CABLE_W + (1 if j < spare else 0)
                cable = lane_widget.query_one(f"#fx_cable_{index}_{j}", Static)
                cable.styles.width = cable_w
                cable.styles.height = height
                cable.update(self._cable_text(index, j, cable_w))
        lane_widget.query_one(f"#fx_confirm_{index}").display = lane.paused_block is not None
        return True

    def lane_names(self) -> List[str]:
        return [lane.name for lane in self._lanes]

    def lane_count(self) -> int:
        return len(self._lanes)

    def lane_bindings(self, lane_name: str) -> Dict[int, str]:
        for lane in self._lanes:
            if lane.name == lane_name:
                return dict(lane.bindings)
        raise KeyError(lane_name)

    def lane_specs(self) -> List[FxLaneSpec]:
        """The current lanes as payloads for Run / Save Set.

        The bindings are the EFFECTIVE inputs — every SOURCE block's ref with
        the operator overrides merged over it (LLR-021.1's ``>=1 input per
        chain`` contract records what the chain consumes, not only what the
        operator re-typed; a reloaded set restores 100% without consulting
        the template's defaults).
        """
        return [
            FxLaneSpec(
                name=lane.name,
                template=lane.template,
                flow=lane.flow,
                bindings=tuple(
                    (index, lane.bindings.get(index, block.image_ref))
                    for index, block in enumerate(lane.flow.blocks)
                    if isinstance(block, SourceBlock)
                ),
                outputs=tuple(str(path) for path in lane.last_outputs),
                in_set_report=lane.in_set_report,
            )
            for lane in self._lanes
        ]

    def confirmed_blocks(self, lane_index: int) -> Tuple[int, ...]:
        """The EXT-STEP blocks lane ``lane_index`` has confirmed in its current
        wait sequence, the one just posted included (I-7 (a)); the app sends
        a confirmation for each (LED-…97.29)."""
        return tuple(self._lanes[lane_index].confirmed)

    # -- the layout pass (D21, D24) ------------------------------------------

    def on_resize(self) -> None:
        self.call_after_refresh(self._apply_layout)

    def on_show(self) -> None:
        self.call_after_refresh(self._apply_layout)

    def _apply_layout(self) -> None:
        """Derive the card width once per set from the lanes viewport and
        repaint every lane, the ribbon and the head / pending clips; an equal
        reading repaints nothing."""
        try:
            scroll = self.query_one("#fx_lanes_scroll")
            ribbon = self.query_one("#fx_name_strip").content_region.width
        except NoMatches:
            return
        viewport = scroll.scrollable_content_region.width
        if viewport <= 0 or ribbon <= 0:
            return
        n_max = max((len(lane.flow.blocks) for lane in self._lanes), default=1)
        layout = lane_layout(viewport, n_max)
        heights = tuple(self._lane_height(i) for i in range(len(self._lanes)))
        key = (viewport, ribbon, layout, heights, self._lanes_version)
        if key == self._layout_key:
            return
        self._layout_key = key
        self._layout = layout
        self._viewport_w = viewport
        self._refresh_name_strip()
        if self._attention is not None:
            self._refresh_required_text(self._attention)
        composed = [self._repaint_lane(index) for index in range(len(self._lanes))]
        if not all(composed):
            # A lane mounted this tick is not composed yet: derive again
            # after the next refresh so its cards take this layout.
            self._layout_key = None
            self.call_after_refresh(self._apply_layout)

    # -- notices -------------------------------------------------------------

    def _show_notice(self, message: str) -> None:
        notice = self.query_one("#fx_notice", Static)
        if message:
            notice.update(safe_text(message))  # SINK: file-derived notice text
            notice.display = True
            notice.add_class("sev-warning")
        else:
            notice.update("")
            notice.display = False

    def render_import_refusal(self, stem: str, findings: List[ValidationIssue]) -> None:
        """Paint a rejected template import — the current lanes are untouched.
        The line names the loader's code (``[FLOW-UNSAFE-REF] …``), as the
        Builder's refusal does (LLR-148.9)."""
        first = _coded(findings[0]) if findings else "unreadable template"
        self._show_notice(
            f"import refused: flows/{stem}.json — {first}"
        )

    # -- the run log ---------------------------------------------------------

    def _paint_log(self) -> None:
        """Paint the retained log, at most ``FX_LOG_MAX_ROWS`` lines: the
        newest ``FX_LOG_MAX_ROWS − 1`` under one ``… <k> earlier lines`` line
        when it holds more (LLR-147.8)."""
        lines = list(self._log)
        if not lines:
            painted = [Text(FX_LOG_EMPTY, style=_S_DIM)]
        elif len(lines) > FX_LOG_MAX_ROWS:
            kept = lines[-(FX_LOG_MAX_ROWS - 1):]
            earlier = len(lines) - len(kept)
            painted = [Text(f"… {earlier} earlier lines — the full log is in the run report", style=_S_DIM)] + kept
        else:
            painted = lines
        self.query_one("#fx_log", Static).update(_join_lines(painted))

    def _log_lines(self, lane: _FxLane, outcome, rerun_block: Optional[int] = None) -> List[Text]:
        """One start line and one terminal line for a lane's outcome — the one
        composer of a set run and a confirm re-run (I-7 (e)). The stamps are
        the time since the set run began; the start line carries no mark
        (Q-B97-6a: ``▶`` is the cable arrowhead on this screen)."""
        total = max(1, len(lane.flow.blocks))
        chain = safe_text(outcome.chain)
        start = Text(f"{_fx_stamp(outcome.started_at - self._run_start)} ")
        start.append_text(chain)
        if rerun_block is None:
            start.append(" · started", style=_S_DIM)
        else:
            start.append(
                f" · re-run after confirming the external step (block {rerun_block + 1}/{total})",
                style=_S_DIM,
            )
        mark, _word, colour = _FX_STATUS_STYLE.get(outcome.status, _FX_STATUS_STYLE[""])
        end = Text(f"{_fx_stamp(outcome.finished_at - self._run_start)} ")
        end.append(f"{mark} ", style="bold " + colour)
        end.append_text(safe_text(outcome.chain))
        if outcome.status == FLOW_STATUS_ERROR:
            index, kind, noun, ref = self._failure_detail(lane, outcome)
            if noun:
                end.append(
                    f" · block {index + 1}/{total} {kind.upper()} — {noun} '{safe_text(ref).plain}' missing",
                    style=_S_DIM,
                )
            else:
                end.append(f" · block {index + 1}/{total} {kind.upper()} — {ref}", style=_S_DIM)
            end.append(" · chain halted", style=_S_DIM)
        elif outcome.status == FLOW_STATUS_PAUSED:
            index = lane.paused_block if lane.paused_block is not None else 0
            block = lane.flow.blocks[index]
            end.append(
                f" · WAITING FOR A HUMAN — external step (block {index + 1}/{total}) · log "
                f"'{safe_text(getattr(block, 'log_ref', '?')).plain}' pending",
                style=_S_DIM,
            )
        else:
            end.append(" · done" if outcome.status == FLOW_STATUS_OK else " · done with notices", style=_S_DIM)
            note = self._patch_not_applied_note(outcome)
            if note is not None:
                # UX-C1: a lane whose PATCH ended with entries not applied
                # names the block and what was not applied on its terminal
                # line — count, first address and disposition (the umbrella
                # "not applied" wording, never the block-level "skipped" —
                # UX-C3b). Clipped at FX_ERROR_LINE_MAX; the full list stays
                # in the chain-set and flow reports.
                end.append(clip_head(f" · {note}", FX_ERROR_LINE_MAX), style=_S_DIM)
            crc_note = self._crc_absent_note(outcome)
            if crc_note is not None:
                # batch-99 (HLR-159 / LLR-159.2, UX-C2): a lane whose CRC
                # step covered only part of a region names the exact absent
                # count on its terminal line — the block finding text, int-
                # derived by construction. Clipped at FX_ERROR_LINE_MAX; the
                # full list stays in the chain-set and flow reports.
                end.append(clip_head(f" · {crc_note}", FX_ERROR_LINE_MAX), style=_S_DIM)
            if outcome.written_paths:
                names = ", ".join(path.name for path in outcome.written_paths)
                end.append(f" · wrote {safe_text(names).plain}", style=_S_DIM)
        return [start, end]

    @staticmethod
    def _crc_absent_note(outcome) -> Optional[str]:
        """The HLR-159 terminal-line rider: the first partly-covered CRC
        block finding (``CRC: <k> of <n> region bytes absent (...)``) of the
        first CRC arm that ended ``notices``, else ``None``.

        The finding text is composed in the flow arm from ints only (the
        absent count read from the region result, ARCH R23, and the declared
        span length from the config grammar), so painting it verbatim is
        markup-safe by construction — the same text the chain-set report
        lists through ``md_safe``.
        """
        for block_result in outcome.block_results:
            if (
                block_result.kind != "crc"
                or block_result.status != BLOCK_STATUS_NOTICES
            ):
                continue
            for finding in block_result.findings:
                if "region bytes absent" in finding.message:
                    return finding.message
        return None

    @staticmethod
    def _patch_not_applied_note(outcome) -> Optional[str]:
        """The UX-C1 terminal-line rider: ``PATCH: <k> of <n> entries not
        applied (0xADDR DISP)`` for the first PATCH arm that ended ``notices``
        with entries not applied, else ``None``.

        The address and disposition are int/enum-derived (they paint from
        ``outcome.change_records``, never from file text), so the note is
        markup-safe by construction; a refusal-driven failure paints its
        coded cause through ``_failure_detail`` on the ``error`` branch
        instead.
        """
        for block_result in outcome.block_results:
            if (
                block_result.kind != "patch"
                or block_result.status != BLOCK_STATUS_NOTICES
            ):
                continue
            records = [
                record
                for record in outcome.change_records
                if record.block_index == block_result.index
            ]
            not_applied = [
                record
                for record in records
                if record.disposition != DISPOSITION_APPLIED
            ]
            if not_applied:
                first = not_applied[0]
                return (
                    f"PATCH: {len(not_applied)} of {len(records)} entries "
                    f"not applied (0x{first.address_start:08X} "
                    f"{first.disposition})"
                )
        return None

    def _failure_detail(
        self, lane: _FxLane, outcome
    ) -> Tuple[int, str, str, str]:
        """The inline-✗ detail: (block index, kind, noun, ref).

        The ``'<ref>' missing`` wording is used for the unresolved-ref arms
        (the block result says so); every other failure carries its own
        recorded diagnostic, never invented text.
        """
        for block_result in outcome.block_results:
            if block_result.status != BLOCK_STATUS_ERROR:
                continue
            index = block_result.index
            block = lane.flow.blocks[index]
            noun, ref = _block_ref_noun(block)
            if block_result.summary.endswith("unresolved"):
                # A refused ref names its code (``[MANIFEST-PATH-ESCAPE] …``,
                # LLR-148.9); a missing file names the ref the lane read — a
                # bound input, not the template's own ref.
                coded = next((d for d in block_result.diagnostics if d.startswith("[")), None)
                if coded is not None:
                    return index, block.kind, "", safe_text(coded).plain
                if isinstance(block, SourceBlock):
                    ref = lane.bindings.get(index, ref)
                return index, block.kind, noun, ref
            diagnostic = (
                block_result.diagnostics[-1]
                if block_result.diagnostics
                else block_result.summary
            )
            return index, block.kind, "", safe_text(diagnostic).plain
        return 0, "?", "", "unknown failure"

    # -- run -----------------------------------------------------------------

    @staticmethod
    def _take_outcome(lane: _FxLane, outcome) -> None:
        """Read one outcome into the lane: status, elapsed, outputs, the
        first error and the first waiting block (``fail_block`` = where the
        chain stopped), and every block's status for the cables."""
        lane.last_status = outcome.status
        lane.last_elapsed = outcome.finished_at - outcome.started_at
        lane.last_finished = outcome.finished_at
        lane.last_outputs = list(outcome.written_paths)
        lane.block_status = {result.index: result.status for result in outcome.block_results}
        lane.fail_block = next(
            (result.index for result in outcome.block_results if result.status == BLOCK_STATUS_ERROR),
            None,
        )
        lane.paused_block = next(
            (result.index for result in outcome.block_results if result.status == BLOCK_STATUS_WAITING),
            None,
        )
        if lane.paused_block is not None:
            lane.fail_block = lane.paused_block

    def begin_run_busy(self, label: str = "Running set", *, worker_live: bool = False) -> int:
        """Enter off-thread busy state and paint a transient elapsed indicator without
        mutating ``self._log`` (R-TB4.24)."""
        self._end_run_busy()
        self._run_seq += 1
        self._busy_active = True
        if worker_live:
            self._worker_live = True
        self._busy_started = _now()
        self._busy_label = clip_head(safe_text(label).plain, 48)
        self._paint_busy_log()
        self._busy_timer = self.set_interval(0.2, self._tick_run_busy)
        return self._run_seq

    def _paint_busy_log(self) -> None:
        if not self.is_mounted or self._busy_started is None:
            return
        elapsed = _fx_stamp(_now() - self._busy_started)[:7]
        busy_line = Text(f"{self._busy_label} · {elapsed}", style=_S_DIM)
        lines = list(self._log) + [busy_line]
        if len(lines) > FX_LOG_MAX_ROWS:
            kept = lines[-(FX_LOG_MAX_ROWS - 1):]
            earlier = len(lines) - len(kept)
            painted = [Text(f"… {earlier} earlier lines — the full log is in the run report", style=_S_DIM)] + kept
        else:
            painted = lines
        try:
            self.query_one("#fx_log", Static).update(_join_lines(painted))
        except NoMatches:
            pass

    def _tick_run_busy(self) -> None:
        if not self.is_mounted or not self._busy_active or self._busy_started is None:
            self._end_run_busy()
            return
        self._paint_busy_log()

    def _end_run_busy(self) -> None:
        if self._busy_timer is not None:
            self._busy_timer.stop()
            self._busy_timer = None
        self._busy_started = None
        self._busy_active = False

    def cancel_stale_run(
        self,
        *,
        rollback_lane: Optional[int] = None,
        rollback_block: Optional[int] = None,
    ) -> None:
        """Clean up busy state after a stale/cancelled worker exit (R-TB4.24)."""
        self._end_run_busy()
        if (
            rollback_lane is not None
            and rollback_block is not None
            and 0 <= rollback_lane < len(self._lanes)
        ):
            lane = self._lanes[rollback_lane]
            lane.confirmed = tuple(b for b in lane.confirmed if b != rollback_block)
            if self.is_mounted:
                self._repaint_lane(rollback_lane)
                self._rearm_attention()
        if self.is_mounted:
            try:
                self._paint_log()
            except NoMatches:
                pass
            self._enable_runs()

    def mark_worker_done(self) -> None:
        """Clear ``_worker_live`` from worker ``finally`` and re-enable controls once idle."""
        self._worker_live = False
        if self.is_mounted and not self._busy_active:
            self.call_after_refresh(self._enable_runs)

    def render_run(self, record) -> None:
        """Paint the lanes + the run log from the set run record.

        A new run starts every wait over: each lane's ``confirmed`` is
        cleared and the attention is re-armed (its dwell restarts after the
        repaint, I-7 (c)); Run and every Confirm are enabled again after the
        paint (D14).

        Args:
            record (ChainSetRunRecord): The completed run — one outcome per
                lane in lane order, the captured mode, and the report path.
        """
        self._end_run_busy()
        self._last_record = record
        self._run_start = min((outcome.started_at for outcome in record.outcomes), default=0.0)
        lines: List[Text] = []
        for index, lane in enumerate(self._lanes):
            if index >= len(record.outcomes):
                break
            outcome = record.outcomes[index]
            self._take_outcome(lane, outcome)
            lane.confirmed = ()
            lines.extend(self._log_lines(lane, outcome))
            self._repaint_lane(index)
        for diagnostic in record.diagnostics:
            lines.append(safe_text(diagnostic))
        self._log = lines
        self._paint_log()
        if record.outcomes:
            self._mark_dirty()
        self._rearm_attention(restart=True)
        self.call_after_refresh(self._enable_runs)

    def apply_confirmed_run(self, lane_index: int, record) -> Optional[str]:
        """Paint ONE lane's re-run after an external-step confirmation.

        Derives the lane's state exactly as :meth:`render_run` does (I-7
        (d)): a lane that waits again at its next external step shows that
        wait and its Confirm; when the wait sequence ends its ``confirmed``
        is cleared. The log gains the re-run's start and terminal lines; the
        attention is re-armed and Run / Confirm are enabled after the paint.

        Returns:
            Optional[str]: When the re-run failed, one status line —
            ``<chain> failed at block i/n — <reason>; Run re-runs the set.``
            (gate fold ux M2) — else ``None``.
        """
        self._end_run_busy()
        if not (0 <= lane_index < len(self._lanes)) or not getattr(record, "outcomes", None):
            self.call_after_refresh(self._enable_runs)
            return None
        lane = self._lanes[lane_index]
        confirmed_block = lane.paused_block
        outcome = record.outcomes[0]
        self._take_outcome(lane, outcome)
        if lane.paused_block is None:
            lane.confirmed = ()
        else:
            lane.confirmed = tuple(b for b in lane.confirmed if b != lane.paused_block)
        self._log.extend(self._log_lines(lane, outcome, rerun_block=confirmed_block))
        self._paint_log()
        self._repaint_lane(lane_index)
        self._rearm_attention()
        self.call_after_refresh(self._enable_runs)
        if outcome.status != FLOW_STATUS_ERROR:
            return None
        index, _kind, noun, ref = self._failure_detail(lane, outcome)
        reason = f"{noun} '{safe_text(ref).plain}' missing" if noun else ref
        return (
            f"{safe_text(lane.name).plain} failed at block {index + 1}/{len(lane.flow.blocks)} — "
            f"{reason}; Run re-runs the set."
        )

    def render_run_error(self, message: str) -> None:
        """Replace the log with one ``✗`` line (a refused or raised set run,
        LLR-148.9) and enable Run again after the paint (D14)."""
        self._end_run_busy()
        line = Text("✗ ", style=_S_ERR)
        line.append_text(safe_text(message))
        self._log = [line]
        self._paint_log()
        self.call_after_refresh(self._enable_runs)

    def render_confirm_error(self, lane_index: int, line: str) -> None:
        """A confirm re-run that raised or was refused (D14 (4)): append
        ``✗ <chain> · confirm re-run failed - <line>`` to the log, leave the
        lane waiting at the same entry, unconfirmed (it can be confirmed
        again), re-arm the attention and enable Run / Confirm after the
        paint."""
        self._end_run_busy()
        if 0 <= lane_index < len(self._lanes):
            lane = self._lanes[lane_index]
            chain = safe_text(lane.name)
            if lane.paused_block is not None:
                lane.confirmed = tuple(b for b in lane.confirmed if b != lane.paused_block)
            self._repaint_lane(lane_index)
        else:
            chain = Text(f"lane {lane_index + 1}")
        entry = Text("✗ ", style=_S_ERR)
        entry.append_text(chain)
        entry.append(" · confirm re-run failed - ", style=_S_DIM)
        entry.append_text(safe_text(line))
        self._log.append(entry)
        self._paint_log()
        self._rearm_attention()
        self.call_after_refresh(self._enable_runs)

    @property
    def last_run_record(self):
        """The retained run record (the AT reads the captured mode from it)."""
        return self._last_record

    def run_log_plain(self) -> str:
        """The painted run-log text (the C-32 painted oracle seam)."""
        return self.query_one("#fx_log", Static).render().plain

    def lane_paint_plain(self, lane_index: int) -> str:
        """One lane's painted text: its head, its pending lines while shown,
        and its card rows — each card's border with its kind title, its io
        lines (the SOURCE card: the input's value and ``Bind``) and its status
        line, the cables between, and ``Confirm`` while displayed (the C-32
        seam, I-7)."""
        lane = self._lanes[lane_index]
        card_w, spare = self._layout
        inner = card_w - 4
        height = self._lane_height(lane_index)
        lines = [self._lane_head_text(lane_index).plain]
        lines.extend(self._pending_lines(lane_index))
        columns: List[List[str]] = []
        blocks = lane.flow.blocks
        for j, block in enumerate(blocks):
            title = _fx_kind_title(block).plain
            top = "╭" + clip_head(f"─ {title} ", card_w - 2).ljust(card_w - 2, "─") + "╮"
            if isinstance(block, SourceBlock):
                body = [
                    clip_tail(safe_text(self._effective_ref(lane, j)).plain, inner),
                    f"Bind fmt {block.file_type}",
                ]
            else:
                body = [text for text, _style in _fx_card_io(block, inner, blocks[:j])]
            a2l_text = _fx_card_a2l_text(blocks, j, inner)
            if a2l_text is not None:
                body.append(a2l_text.plain)
            body.append(self._card_status_text(lane_index, j, inner).plain)
            rows = [top] + ["│ " + clip_head(text, inner).ljust(inner) + " │" for text in body]
            rows += ["│" + " " * (card_w - 2) + "│"] * (height - 2 - len(body))
            rows.append("╰" + "─" * (card_w - 2) + "╯")
            columns.append(rows)
            if j < len(blocks) - 1:
                cable_w = CABLE_W + (1 if j < spare else 0)
                cable = self._cable_text(lane_index, j, cable_w).plain.split("\n")
                columns.append([(cable[y] if y < len(cable) else "").ljust(cable_w) for y in range(height)])
        if lane.paused_block is not None:
            columns.append([" Confirm" if y == _FX_OUT_ROW else "" for y in range(height)])
        for y in range(height):
            lines.append("".join(column[y] for column in columns).rstrip())
        return "\n".join(lines)

    # -- the attention lane (I-7 (b)–(c), PC-21) -----------------------------

    def _refresh_required_text(self, lane_index: int) -> None:
        """Paint `#fx_required_text` and docked `#fx_dock_confirm` label for `lane_index`."""
        if not 0 <= lane_index < len(self._lanes):
            return
        try:
            req_text = self.query_one("#fx_required_text", Static)
            dock_btn = self.query_one("#fx_dock_confirm", Button)
        except NoMatches:
            return
        w = self._viewport_w
        if w <= 0:
            try:
                w = int(self.app.size.width) - 6
            except Exception:
                w = 100
        # Narrow copy threshold: _viewport_w < 88 corresponds to terminal width < 92
        # after subtracting 4-6 cells of shell chrome and lanes frame padding (E3 F-5).
        chain = safe_text(self._lanes[lane_index].name).plain
        if 0 < w < 88:
            line = Text("REQUIRED for ", style="bold " + _S_WAIT)
            line.append(chain, style="bold " + _S_WAIT)
            line.append(" · press c", style="bold " + _S_WAIT)
        else:
            line = Text("log + output file: REQUIRED for ", style="bold " + _S_WAIT)
            line.append(chain, style="bold " + _S_WAIT)
            line.append(" · press c to confirm", style="bold " + _S_WAIT)
        req_text.update(line)
        dock_btn.label = f"Confirm: #{lane_index + 1} (c)"

    def _rearm_attention(self, restart: bool = False) -> None:
        """Recompute the attention lane — the first lane, in lane order,
        waiting at an entry it has not confirmed — and, when it moved, move
        the ``fx-attention`` class to its Confirm, update the REQUIRED line,
        bring its waiting card and Confirm into the lanes viewport and stamp
        the dwell base after the paint. With no lane waiting, the lanes
        return to horizontal scroll 0 so every head reads from its start
        (gate fold ux M1), as far as a focused widget inside the lanes
        allows. ``restart`` (a new set run, :meth:`render_run`) treats the
        attention as new even when the same lane waits at the same block, so
        its dwell restarts after the repaint. The only writer of
        ``_attention``, ``_attention_block`` and ``_attention_since``, directly
        or through its scheduled :meth:`_stamp_attention` (gate fold,
        code-reviewer F1, F7)."""
        if restart:
            self._attention = None
            self._attention_block = None
        target = next(
            (
                (index, lane.paused_block)
                for index, lane in enumerate(self._lanes)
                if lane.paused_block is not None and lane.paused_block not in lane.confirmed
            ),
            None,
        )
        current = None if self._attention is None else (self._attention, self._attention_block)
        if target == current and not restart:
            return
        for confirm in self.query(".fx-confirm"):
            confirm.remove_class("fx-attention")
        self._attention_since = None
        required = self.query_one("#fx_required")
        req_text = self.query_one("#fx_required_text", Static)
        if target is None:
            self._attention = None
            self._attention_block = None
            req_text.update("")
            required.display = False
            self.call_after_refresh(self._scroll_lanes_home)
            return
        lane_index, block = target
        self._attention, self._attention_block = lane_index, block
        for confirm in self.query(f"#fx_confirm_{lane_index}"):
            confirm.add_class("fx-attention")
        self._refresh_required_text(lane_index)
        required.display = True
        self.call_after_refresh(self._bring_attention_into_view, lane_index, block)
        self.call_after_refresh(self._stamp_attention, lane_index, block)

    def _scroll_lanes_home(self) -> None:
        """No lane waits: scroll the lanes back to x 0, keeping a focused
        widget inside the lanes in view (LLR-147.3's retained-focus rule)."""
        if self._attention is not None:
            return
        try:
            scroll = self.query_one("#fx_lanes_scroll")
        except NoMatches:
            return
        dx = -int(scroll.scroll_x)
        focused = self.app.focused
        if focused is not None and scroll in focused.ancestors:
            view = scroll.scrollable_content_region
            dx = max(dx, focused.region.right - view.right)
        if dx:
            scroll.scroll_to(x=scroll.scroll_x + dx, animate=False, immediate=True)

    def _stamp_attention(self, lane_index: int, block: int) -> None:
        """The dwell base: taken once the attention class has been painted,
        and only while ``(lane, block)`` is still the attention (H-X2)."""
        if (self._attention, self._attention_block) == (lane_index, block) and self._attention_since is None:
            self._attention_since = _now()

    @staticmethod
    def _scroll_delta(low: int, high: int, view_low: int, view_high: int) -> int:
        """How far to scroll so ``[low, high)`` lies in ``[view_low,
        view_high)``, never pushing ``low`` out to bring ``high`` in."""
        if high > view_high:
            return min(high - view_high, low - view_low)
        if low < view_low:
            return low - view_low
        return 0

    def _bring_attention_into_view(self, lane_index: int, block: int) -> None:
        """Scroll ``#fx_lanes_scroll`` on both axes so the attention lane's
        waiting card and its Confirm lie in the viewport; a focused widget
        inside the lanes stays in view (LLR-147.3). The focus never moves."""
        if (self._attention, self._attention_block) != (lane_index, block):
            return
        try:
            scroll = self.query_one("#fx_lanes_scroll")
            card = self.query_one(f"#fx_card_{lane_index}_{block}")
            confirm = self.query_one(f"#fx_confirm_{lane_index}")
        except NoMatches:
            return
        view = scroll.scrollable_content_region
        target = card.region.union(confirm.region) if confirm.display else card.region
        dx = self._scroll_delta(target.x, target.right, view.x, view.right)
        dy = self._scroll_delta(target.y, target.bottom, view.y, view.bottom)
        focused = self.app.focused
        if focused is not None and scroll in focused.ancestors:
            held = focused.region
            dx = max(held.right - view.right, min(dx, held.x - view.x))
            dy = max(held.bottom - view.bottom, min(dy, held.y - view.y))
        if dx or dy:
            scroll.scroll_to(scroll.scroll_x + dx, scroll.scroll_y + dy, animate=False, immediate=True)

    def confirm_attention(self) -> str:
        """The ``c`` key (LLR-147.13): confirm the attention lane's current
        waiting entry once it has held the attention for ``CONFIRM_DWELL_S``.

        Returns:
            str: One line for the status line — I-9's three (the confirm line
            superseded at the gate fold, ux M2: it says what happens next,
            not an outcome nobody knows yet) plus the in-flight line
            (code-reviewer F5).
        """
        if self._attention is None:
            return "c: no lane is waiting for confirmation."
        if self._in_flight:
            return "c: a run is in progress — wait for it to finish."
        lane_index = self._attention
        lane = self._lanes[lane_index]
        chain = safe_text(lane.name).plain
        block = lane.paused_block
        since = self._attention_since
        if since is None or _now() - since < CONFIRM_DWELL_S or not self._post_confirm(lane_index):
            return f"c ignored — {chain} started waiting a moment ago. Press c again to confirm."
        return f"Confirmed {chain} — re-running from block {block + 1}/{len(lane.flow.blocks)}."

    def _post_confirm(self, lane_index: int) -> bool:
        """The one confirm path (Confirm button and ``c``): once per waiting
        entry and never while a run is in flight; records the entry in the
        lane's ``confirmed``, disables Run and every Confirm (D14 (1)), moves
        the attention on and posts ``ExternalStepConfirmed``."""
        if not 0 <= lane_index < len(self._lanes) or self._in_flight:
            return False
        lane = self._lanes[lane_index]
        block = lane.paused_block
        if block is None or block in lane.confirmed:
            return False
        lane.confirmed = lane.confirmed + (block,)
        self._disable_runs()
        self._rearm_attention()
        self.post_message(self.ExternalStepConfirmed(lane_index, block))
        return True

    # -- one run at a time (D14) ---------------------------------------------

    def _run_controls(self) -> List[Widget]:
        controls: List[Widget] = [self.query_one("#fx_run")]
        for dock in self.query("#fx_dock_confirm"):
            controls.append(dock)
        controls.extend(confirm for confirm in self.query(".fx-confirm") if confirm.display)
        return controls

    def _disable_runs(self) -> None:
        """A run starts: Run and every displayed Confirm are disabled, so a
        press or key queued during the run reaches a disabled button and does
        nothing (P-44).

        The flag is set without Textual's ``disabled`` watcher, which would
        blur a focused button and hand the focus — and the queued key — to
        its neighbour (Import… or the mode switch); the focus stays where it
        was (LLR-147.3) and the disabled style is applied by
        ``update_node_styles``.
        """
        self._in_flight = True
        for control in self._run_controls():
            control.set_reactive(Widget.disabled, True)
            control.update_node_styles()

    def _enable_runs(self) -> None:
        """The run ended or raised: enable Run, docked Confirm, and every Confirm once no thread is live."""
        if self._worker_live:
            return
        self._in_flight = False
        self.query_one("#fx_run").disabled = False
        for dock in self.query("#fx_dock_confirm"):
            dock.disabled = False
        for confirm in self.query(".fx-confirm"):
            confirm.disabled = False

    # -- save / load set -----------------------------------------------------

    def set_available_sets(self, stems: Sequence[str]) -> None:
        """Repopulate the set picker (the app's on-entry prefill); each option
        renders literally (``safe_text``, LLR-147.6)."""
        options = [(safe_text(f"flowsets/{stem}.json"), stem) for stem in stems]
        if not options:
            options = [(Text("(no saved sets)"), "")]
        select = self.query_one("#fx_set_select", Select)
        select.set_options(options)
        select.value = stems[0] if stems else ""

    async def begin_set_restore(self, stem: str) -> None:
        """Clear the lanes ahead of a set reload — the restored set REPLACES
        the current one (LLR-021.2; the reload is a restore, not a merge).

        Async: the removal of the old lane widgets is AWAITED before the
        caller mounts the restored lanes — mounting into a half-removed tree
        would collide on the lane ids.
        """
        self._run_seq += 1
        self._end_run_busy()
        self._enable_runs()
        await self.query_one("#fx_lanes", Vertical).remove_children(".fx-lane")
        self._lanes.clear()
        self._lanes_version += 1
        self.query_one("#fx_empty", Static).display = True
        self._set_name = stem
        self._dirty = False
        self.query_one("#fx_set_name", Input).value = stem
        self._refresh_name_strip()
        self._refresh_frame_title()
        self._rearm_attention()
        self.call_after_refresh(self._apply_layout)

    def restore_set(self, stem: str, lanes: int, notices: Sequence[str]) -> None:
        """Finish a successful set reload: identity + notices for what moved."""
        self._set_name = stem
        self._dirty = False
        self.query_one("#fx_set_name", Input).value = stem
        self._refresh_name_strip()
        self._show_notice(" · ".join(notices))

    def render_set_refusal(self, stem: str, findings: List[ValidationIssue]) -> None:
        """Paint a rejected set load — the current lanes are untouched."""
        first = _coded(findings[0]) if findings else "unreadable set"
        self._show_notice(f"load refused: flowsets/{stem}.json — {first}")

    # -- events --------------------------------------------------------------

    def on_button_pressed(self, event: Button.Pressed) -> None:
        button_id = event.button.id or ""
        if button_id == "fx_import":
            self.post_message(self.ImportRequested())
        elif button_id == "fx_run":
            if self._in_flight or self.is_busy:
                return
            if not self._lanes:
                self._log = [Text(FX_NO_LANES_RUN, style=_S_DIM)]
                self._paint_log()
                return
            self._disable_runs()
            self.post_message(self.RunRequested(self.lane_specs(), self.mode, self._set_name))
        elif button_id == "fx_dock_confirm":
            if self._attention is not None:
                self._post_confirm(self._attention)
        elif button_id == "fx_save":
            self.post_message(
                self.SaveRequested(
                    self.lane_specs(),
                    self.query_one("#fx_set_name", Input).value,
                )
            )
        elif button_id == "fx_load":
            stem = str(self.query_one("#fx_set_select", Select).value)
            if stem:
                self.post_message(self.LoadSetRequested(stem))
        elif button_id.startswith("fx_bind_"):
            parts = button_id.removeprefix("fx_bind_").split("_")
            self._rebind(int(parts[0]), int(parts[1]))
        elif button_id.startswith("fx_rpt_"):
            if self._in_flight:
                return
            lane_idx = int(button_id.removeprefix("fx_rpt_"))
            if 0 <= lane_idx < len(self._lanes):
                self._lanes[lane_idx].in_set_report = not self._lanes[lane_idx].in_set_report
                self._repaint_lane(lane_idx)
        elif button_id.startswith("fx_confirm_"):
            # A press of a visible Confirm is deliberate: no dwell, but the
            # same once-per-entry refusal and the D14 disable.
            self._post_confirm(int(button_id.removeprefix("fx_confirm_")))

    def _rebind(self, lane_index: int, src_index: int) -> None:
        """Bind one lane's input — exactly that lane's record is written.

        LLR-018.1: an edit touches exactly one binding record; rebinding to
        the same ref is a no-op (the writer does not even mark dirty). A
        successful bind clears the lane's confirmed entries (I-7 (c)): an
        input changed, so the human's earlier outputs no longer apply.
        """
        lane = self._lanes[lane_index]
        value = self.query_one(f"#fx_in_{lane_index}_{src_index}", Input).value.strip()
        if not value:
            self._show_notice(
                f"binding refused: lane '{lane.name}' input {src_index + 1} "
                "needs a non-empty ref"
            )
            return
        # Rebind-to-same is a no-op (LLR-018.1's boundary arm) — the EFFECTIVE
        # ref is the comparison base, so typing the path the lane already
        # consumes (its override or the template's own ref) writes nothing.
        if value == self._effective_ref(lane, src_index):
            return
        lane.bindings[src_index] = value
        lane.confirmed = ()
        self._repaint_lane(lane_index)
        self._show_notice("")
        self._mark_dirty()
        self._rearm_attention()
