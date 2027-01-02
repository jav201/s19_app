"""Shared Flow UI primitives, palette styles, geometry, and interactive chips."""

from __future__ import annotations

from typing import List, Mapping, NamedTuple, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.text import Text
from textual import events
from textual.binding import Binding
from textual.geometry import Size
from textual.widgets import Button

from .insight_style import (
    CRC_FAMILY,
    CYAN,
    DEPTH_BORDER,
    DGRAY,
    HILITE,
    LBLUE,
    PATCH_TEAL,
    PURPLE,
    RED,
    VALUE,
    YELLOW,
)
from .services.flow_model import (
    A2B_INPUT_FLOW,
    BLOCK_A2B,
    BLOCK_CHECK,
    BLOCK_CRC,
    BLOCK_EXTERNAL_STEP,
    BLOCK_PATCH,
    BLOCK_REPORT,
    BLOCK_SOURCE,
    BLOCK_WRITE_OUT,
    CheckBlock,
    CrcBlock,
    ExternalStepBlock,
    FlowBlock,
    PatchBlock,
    SourceBlock,
    WriteOutBlock,
)
from ..utils import safe_text
from ..validation import ValidationIssue


def _binding_label(binding) -> str:
    """One-line label for an A2B binding (plain text — markup-safe render)."""
    if binding.source == A2B_INPUT_FLOW:
        return f"#{int(binding.ref) + 1}.out"
    return binding.ref


#: test_ribbon_geometry_measured`` re-measures and asserts ``ribbon.region.width
#: <= container content width`` at 80×24 AND wide rather than trusting this table.
_RIBBON_CELLS = 48

_RIBBON_FILLED = "█"  # █ mapped
_RIBBON_GAP = "░"     # ░ gap


def _memory_ribbon_text(
    ranges: Sequence[Tuple[int, int]],
    cells: int = _RIBBON_CELLS,
    window: Optional[Tuple[int, int]] = None,
) -> Text:
    """Render the working image's address footprint as a fixed-width strip.

    Summary:
        Map ``[min_start, max_end)`` (or the explicit ``window``) across
        ``cells`` columns; a column is filled (mapped) when any range intersects
        it, else a gap. Pure + int-derived (address integers only — NOT file
        text), so the strip is NOT a markup sink and is deterministically
        unit-testable. Batch-52 (§6.5 AMD-1) renders a twin before/after pair
        over a COMMON ``window`` (the grown extent) so the CRC-added window
        shows as EXTRA filled cells on the after strip.

    Args:
        ranges (Sequence[Tuple[int, int]]): The image's ``(start, end)`` ranges
            (``FlowRunResult.image_ranges`` / ``pre_crc_ranges``); empty when no
            image was loaded.
        cells (int): The fixed cell budget (defaults to the measured
            ``_RIBBON_CELLS``).
        window (Optional[Tuple[int, int]]): An explicit ``(low, high)`` address
            axis to map across — used to render the before + after strips on a
            SHARED axis so growth is visible. ``None`` derives the axis from
            ``ranges`` (batch-51 single-strip behaviour, unchanged).

    Returns:
        Text: A ``Text`` of exactly ``cells`` block/gap glyphs, or an empty
        ``Text`` when there is no footprint / a non-positive budget.
    """
    if not ranges or cells <= 0:
        return Text("")
    if window is not None:
        low, high = window
    else:
        low = min(start for start, _ in ranges)
        high = max(end for _, end in ranges)
    if high <= low:
        return Text(_RIBBON_FILLED * cells)
    span = high - low
    glyphs = []
    for i in range(cells):
        col_lo = low + span * i / cells
        col_hi = low + span * (i + 1) / cells
        filled = any(start < col_hi and end > col_lo for start, end in ranges)
        glyphs.append(_RIBBON_FILLED if filled else _RIBBON_GAP)
    return Text("".join(glyphs))


def _ribbon_caption(ranges: Sequence[Tuple[int, int]]) -> str:
    """One-line ribbon caption (int-derived: range count + hex extents)."""
    if not ranges:
        return "no image loaded"
    low = min(start for start, _ in ranges)
    high = max(end for _, end in ranges)
    plural = "" if len(ranges) == 1 else "s"
    return f"{len(ranges)} range{plural} · 0x{low:X}‥ 0x{high:X}"


#: Shared style tokens — real palette hexes (``insight_style`` /
#: ``render.format``). ``_S_RULE`` / ``_S_DIM`` frame the pipeline cards and
#: the lane boxes; ``_S_OUT`` marks outputs; ``_S_ERR`` marks failures.
_S_RULE = DEPTH_BORDER
_S_DIM = DGRAY
_S_OUT = CYAN
_S_ERR = RED


# ---------------------------------------------------------------------------
# batch-97 Inc-5 — the pipeline rail (fb_A, HLR-146): vocabularies and the
# pure painters. The rail replaced the grid canvas and the numbered list
# (LLR-146.1).
# ---------------------------------------------------------------------------

#: Block-kind glyphs (D7, one meaning each; the help entry names them). ``≡``
#: paints only when a loaded flow carries a report block — the palette offers
#: the other seven. Every glyph paints one cell in Windows Terminal (the
#: 2026-10-21 ruler capture).
FLOW_KIND_GLYPHS: Mapping[str, str] = {
    "◉": "load",
    "▣": "patch",
    "✓": "check",
    "⊕": "CRC",
    "▼": "write-out",
    "⏚": "A2B diff",
    "»": "external step",
    "≡": "report",
}
#: The cable between two cards (D7): ``─`` run, ``▶`` into the next card.
FLOW_CABLE_GLYPHS: Mapping[str, str] = {"─": "cable", "▶": "feeds the next block"}

#: kind -> (glyph, chip and card label, family colour, what the block does).
#: CRC paints in ``CRC_FAMILY``, never in the waiting colour (LLR-146.6).
_KIND_LOOK: Mapping[str, Tuple[str, str, str, str]] = {
    BLOCK_SOURCE: ("◉", "LOAD", HILITE, "reads an image"),
    BLOCK_PATCH: ("▣", "PATCH", PATCH_TEAL, "applies a change doc"),
    BLOCK_CHECK: ("✓", "CHECK", CYAN, "verifies addresses"),
    BLOCK_CRC: ("⊕", "CRC", CRC_FAMILY, "stamps a CRC"),
    BLOCK_WRITE_OUT: ("▼", "WRITE-OUT", LBLUE, "writes the image"),
    BLOCK_A2B: ("⏚", "A2B-DIFF", PURPLE, "diffs two images"),
    BLOCK_EXTERNAL_STEP: ("»", "EXT-STEP", LBLUE, "human: log + file"),
    BLOCK_REPORT: ("≡", "REPORT", LBLUE, "writes flow report"),
}


def flow_kind_look(kind: str) -> Tuple[str, str, str, str]:
    """Return ``(glyph, chip_label, role_color, short_desc)`` for ``kind`` (R-TB4.19/.20)."""
    return _KIND_LOOK.get(kind, ("·", kind.upper(), DGRAY, ""))



def clip_head(text: str, width: int) -> str:
    """Keep the head: labels, titles and commands (LLR-146.4).

    Args:
        text (str): The plain text to fit.
        width (int): The cells available.

    Returns:
        str: ``text`` when it fits, else its first ``width − 1`` characters
        and one ``…``.

    Data Flow:
        - ``len(text)`` vs ``width`` → unchanged, or head + ``…``.

    Dependencies:
        Used by:
            - ``_card_lines`` (titles, notes, commands), ``ribbon_text`` (name,
              kind summary)
    """
    if len(text) <= width:
        return text
    return text[: max(0, width - 1)] + "…"


def clip_tail(text: str, width: int) -> str:
    """Keep the tail: file names and paths (LLR-146.4).

    Args:
        text (str): The plain text to fit.
        width (int): The cells available.

    Returns:
        str: ``text`` when it fits, else one ``…`` and its last ``width − 1``
        characters.

    Data Flow:
        - ``len(text)`` vs ``width`` → unchanged, or ``…`` + tail.

    Dependencies:
        Used by:
            - ``_card_lines`` (refs, logs, outputs), ``ribbon_text`` (session
              path), ``FlowBuilderPanel._wrote_line`` (written paths)
    """
    if len(text) <= width:
        return text
    return "…" + text[len(text) - max(0, width - 1):]


#: The narrowest card (LLR-149.5) and the cable between two cards (``───▶``).
CARD_MIN_W = 21
CABLE_W = 4


class PipelineLayout(NamedTuple):
    """The Builder's derived widths (D21): one card width for the whole chain,
    and the spare cells integer card widths leave, one on each of the first
    ``spare`` cables."""

    card_w: int
    spare: int = 0


def pipeline_layout(avail_w: int, n_cards: int) -> PipelineLayout:
    """Cards share the rail's measured width, never below ``CARD_MIN_W``.

    Args:
        avail_w (int): ``#flow_pipeline_scroll``'s scrollable content width.
        n_cards (int): The chain's block count.

    Returns:
        PipelineLayout: Four cards fill a 108-cell rail at 24 cells each; from
        the 5th card at 118 columns the cards keep 21 cells and the rail
        scrolls sideways inside its own frame. When the cards are wider than
        the minimum, ``spare`` (0 … ``n_cards − 1``) is what the integer
        division left, so the chain paints exactly ``avail_w`` cells and no
        void lies right of the last card (LLR-149.5; gate fold F2).

    Data Flow:
        - ``avail_w − CABLE_W·(n − 1)`` → ``card_w = ⌊…/n⌋`` (≥ 21) → the
          remainder → ``spare`` (0 when the minimum binds: the rail scrolls).

    Dependencies:
        Used by:
            - ``FlowBuilderPanel._refresh_blocks`` (the D21 layout pass) →
              ``pipeline_text``
    """
    if n_cards <= 0:
        return PipelineLayout(CARD_MIN_W)
    room = avail_w - CABLE_W * (n_cards - 1)
    card_w = room // n_cards
    if card_w < CARD_MIN_W:
        return PipelineLayout(CARD_MIN_W)
    return PipelineLayout(card_w, room - card_w * n_cards)


_S_CABLE = "bold " + HILITE



def _nearest_upstream_source_a2l(
    blocks: Sequence[FlowBlock], index: int
) -> Optional[Tuple[int, str]]:
    """The load block whose A2L context a patch block inherits (E3-R1).

    Scans BACKWARD from ``index - 1`` down to ``0`` for the nearest upstream
    :class:`SourceBlock` carrying a truthy ``a2l_ref``. A ``SourceBlock`` with
    ``a2l_ref=None`` does NOT clear the declared context — it is skipped —
    matching the frozen executor's ``declared_a2l`` lifetime (`R-FB-A2L.10`).
    """
    for j in range(index - 1, -1, -1):
        block = blocks[j]
        if isinstance(block, SourceBlock) and block.a2l_ref:
            return (j + 1, block.a2l_ref)
    return None



#: The ribbon's no-session state (LLR-146.11 empty arm, LLR-148.9).
RIBBON_NO_SESSION = "(no active project)"


def ribbon_text(
    name: str, dirty: bool, kinds: Sequence[str], session: str, width: int, *, prefix: str = "Flow: "
) -> Text:
    """The identity ribbon, ``width`` cells (LLR-146.11).

    Args:
        name (str): The flow's display name.
        dirty (bool): Unsaved edits exist.
        kinds (Sequence[str]): The chain's block kinds, in order.
        session (str): The session directory, ``""`` with no project.
        width (int): The ribbon's measured content width.
        prefix (str): The identity label — ``Flow: `` on the Builder,
            ``Set: `` on Flow Execution (batch-97 Inc-6, LLR-147.4).

    Returns:
        Text: ``Flow: <name>  · saved|· unsaved  LOAD → PATCH …`` and,
        right-aligned, ``session <path tail>``. The saved state is a word
        (gate fold, operator decision 3, LED-…97.26; batch-53's ``✓`` / ``●``
        also meant check block / ok on this screen): ``· saved`` in
        ``DGRAY``, ``· unsaved`` in ``YELLOW`` — the attention colour the
        dirty strip already carried (``.sev-warning``); the amber
        ``WAITING_HUMAN`` stays reserved for what waits for a human. The name
        keeps its head, the kind summary its head (clipped first), the
        session path its tail.

    Data Flow:
        - name / state / kinds / session → one line; every file-derived
          string is scrubbed by ``safe_text`` (C-17).

    Dependencies:
        Uses:
            - ``clip_head`` / ``clip_tail``, ``_KIND_LOOK``, ``safe_text``
        Used by:
            - ``FlowBuilderPanel._name_strip_text``,
              ``FlowExecutionPanel._name_strip_text``
    """
    state, state_style = ("· unsaved", YELLOW) if dirty else ("· saved", DGRAY)
    path = safe_text(session).plain if session else ""
    right_full = ("session " + path) if path else ("session " + RIBBON_NO_SESSION)
    right_w = min(len(right_full), max(len("session ") + 12, width * 2 // 5))
    right = Text("session ", style=_S_DIM)
    if path:
        right.append(clip_tail(path, right_w - len("session ")), style=_S_OUT)
    else:
        right.append(clip_tail(RIBBON_NO_SESSION, right_w - len("session ")), style=_S_DIM)
    left = Text(prefix)
    room = max(4, width - right.cell_len - 2 - len(prefix) - 2 - len(state))
    left.append(clip_head(safe_text(name).plain, room), style="bold " + VALUE)
    left.append("  ")
    left.append(state, style=state_style)
    summary = " → ".join(_KIND_LOOK.get(k, ("", k.upper(), "", ""))[1] for k in kinds)
    gap = width - left.cell_len - right.cell_len
    if summary and gap > 6:
        left.append("  ")
        left.append(clip_head(summary, gap - 4), style=_S_DIM)
    left.append(" " * max(1, width - left.cell_len - right.cell_len))
    left.append_text(right)
    return left


def flow_legend_text(with_report: bool) -> Text:
    """The one-row legend, generated from the two Builder vocabularies.

    Args:
        with_report (bool): The chain carries a report block.

    Returns:
        Text: ``glyph meaning`` pairs of ``FLOW_KIND_GLYPHS`` then
        ``FLOW_CABLE_GLYPHS``; ``≡ report`` only while ``with_report`` (all
        ten pairs, 116 cells, do not fit the 112-cell panel at 118 columns —
        D7, the legend from the mapping).

    Data Flow:
        - the two mappings → filtered pairs → one styled line.

    Dependencies:
        Uses:
            - ``FLOW_KIND_GLYPHS``, ``FLOW_CABLE_GLYPHS``
        Used by:
            - ``FlowBuilderPanel.compose`` / ``_refresh_blocks``
    """
    pairs = [(g, m) for g, m in FLOW_KIND_GLYPHS.items() if with_report or g != "≡"]
    pairs += list(FLOW_CABLE_GLYPHS.items())
    text = Text()
    for i, (glyph, meaning) in enumerate(pairs):
        if i:
            text.append("  ")
        text.append(glyph, style=VALUE)
        text.append(f" {meaning}", style=_S_DIM)
    return text


class FlowChip(Button):
    """A one-row chip of the two flow screens: ``enter`` (Button's own) and
    ``space`` press it (batch-97 D13, PC-3). Every button the flow screens
    compose is a ``FlowChip``, so ``space`` works the same on all of them with
    no import edge to ``screens_directionb.TabChip``; CSS type selectors
    (``Button``) match the subclass, so the paint is unchanged.

    Dependencies:
        Uses:
            - ``textual.widgets.Button`` (``action_press``)
        Used by:
            - ``FlowBuilderPanel.compose``, ``FlowExecutionPanel`` (header
              rows, Bind, Confirm), ``KindChip``, ``ModeToggle``
    """

    BINDINGS = [Binding("space", "press", "Press", show=False)]


class KindChip(FlowChip):
    """A one-row block-kind chip: ``enter`` (Button's own) and ``space`` set
    the kind (LLR-146.13). Supports narrow zero-pad width at ``< 100`` cols
    so all 8 full labels fit on one unclipped row at ``80x24`` (R-TB4.17).
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self._narrow: bool = False

    def set_narrow(self, narrow: bool) -> None:
        """Toggle compact zero-line-pad width for narrow ``< 100`` col palettes (R-TB4.17)."""
        flag = bool(narrow)
        if self._narrow == flag:
            return
        self._narrow = flag
        self.styles.line_pad = 0 if flag else 1
        self.refresh(layout=True)

    def get_content_width(self, container: Size, viewport: Size) -> int:
        if self._narrow:
            return max(1, cell_len(self.label.plain))
        return super().get_content_width(container, viewport)


#: The run modes the toggle offers, in label order (LLR-019.1: sequential is
#: the untouched default).
FX_MODES: Tuple[str, str] = ("sequential", "parallel")


class ModeToggle(FlowChip):
    """Flow Execution's one-row run-mode control, ``sequential · parallel``
    (batch-97 D13, LLR-147.4).

    Summary:
        A click selects the word under the pointer (it never toggles: a click
        on the active word keeps it); ``enter`` / ``space`` toggle. The active
        word paints in the ``mode-toggle--active`` component style, the other
        word and the separator in ``DGRAY``. It posts no ``Button.Pressed``:
        the panel reads :attr:`mode` when Run is pressed.

    Data Flow:
        - click → ``event.x`` → the word under it → :meth:`set_mode`.
        - ``enter`` / ``space`` → ``action_press`` → :meth:`press` → toggle.

    Dependencies:
        Uses:
            - ``FlowChip``
        Used by:
            - ``FlowExecutionPanel.compose`` (``#fx_mode``) and its ``mode``
    """

    COMPONENT_CLASSES = {"mode-toggle--active"}

    #: The last cell of ``sequential`` and the first of ``parallel`` in widget
    #: coordinates (Button's 1-cell line pad at x 0): ``sequential`` 1–10,
    #: `` · `` 11–13, ``parallel`` 14–21.
    _SEQUENTIAL_LAST_X = 10
    _PARALLEL_FIRST_X = 14

    def __init__(self, *, id: Optional[str] = None, mode: str = FX_MODES[0]) -> None:
        self.mode = mode
        super().__init__(self._label_text(None), id=id)

    def _label_text(self, active_style) -> Text:
        text = Text()
        for index, word in enumerate(FX_MODES):
            if index:
                text.append(" · ", style=DGRAY)
            if word == self.mode:
                text.append(word, style=active_style or "bold")
            else:
                text.append(word, style=DGRAY)
        return text

    def _repaint(self) -> None:
        style = self.get_component_rich_style("mode-toggle--active") if self.is_mounted else None
        self.label = self._label_text(style)

    def on_mount(self) -> None:
        self._repaint()

    def set_mode(self, mode: str) -> None:
        """Select ``mode`` (one of :data:`FX_MODES`) and repaint."""
        if mode in FX_MODES and mode != self.mode:
            self.mode = mode
            self._repaint()

    def press(self) -> "ModeToggle":
        """``enter`` / ``space``: toggle the mode; no ``Button.Pressed``."""
        if self.disabled or not self.display:
            return self
        self.set_mode(FX_MODES[1] if self.mode == FX_MODES[0] else FX_MODES[0])
        return self

    async def _on_click(self, event: events.Click) -> None:
        event.stop()
        event.prevent_default()
        if self.disabled:
            return
        if event.x <= self._SEQUENTIAL_LAST_X:
            self.set_mode(FX_MODES[0])
        elif event.x >= self._PARALLEL_FIRST_X:
            self.set_mode(FX_MODES[1])



def _fx_stamp(seconds: float) -> str:
    """``mm:ss.mmm`` — the run-log timestamp shape."""
    seconds = max(0.0, seconds)
    minutes = int(seconds // 60)
    return f"{minutes:02d}:{seconds % 60:06.3f}"



def _coded(finding: ValidationIssue) -> str:
    """A loader finding as one line led by its code: ``[CODE] message``."""
    code = getattr(finding, "code", "")
    return f"[{code}] {finding.message}" if code else finding.message


def _block_ref_noun(block: FlowBlock) -> Tuple[str, str]:
    """The (noun, ref) pair naming a block's own file ref (the ✗ line seam)."""
    if isinstance(block, SourceBlock):
        return "source", block.image_ref
    if isinstance(block, PatchBlock):
        return "change doc", block.change_doc_ref
    if isinstance(block, CheckBlock):
        return "check doc", block.check_doc_ref
    if isinstance(block, CrcBlock):
        return "config", block.config_ref
    if isinstance(block, WriteOutBlock):
        return "output", block.output_name
    if isinstance(block, ExternalStepBlock):
        return "log", block.log_ref
    return "ref", getattr(block, "kind", "?")


def _join_lines(lines: List[Text]) -> Text:
    """Join painted lines (the pipeline's card rows, the run log's lines)
    into one multi-line ``Text`` (markup-safe: built by append, never
    markup-parsed)."""
    out = Text()
    for i, line in enumerate(lines):
        if i:
            out.append("\n")
        out.append_text(line)
    return out
