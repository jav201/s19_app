"""Flow Builder — typed functional-block vocabulary (batch-44 tracer, R-TUI-059).

The Flow Builder composes an ordered list of typed blocks
(SOURCE → PATCH → WRITE-OUT for the tracer slice) that
:func:`flow_execution_service.run_flow` executes over a project image,
threading a working ``(mem_map, ranges)`` pair — the state model of
``variant_execution_service._execute_one_variant`` generalized from a
variant's fixed change-file list to an explicit block list.

This module is pure data (frozen block dataclasses + run-result containers);
it imports stdlib only and carries NO Textual and NO execution logic
(service-layer contract C-7). The blocks are JSON-serialisable by shape so
batch-45 can persist a flow to ``flow.json`` without a model change.

batch-96 B1 (spec "funnel de variables"): the FUNNEL is a flow-level table
``Flow.funnel`` — an ordered list of ``(name, value)`` pairs declared beside
the canvas, ONE per flow (each chain/flow resolves its own placeholders). It
is deliberately NOT a block kind: it is flow-scoped declaration state, like
the flow's name, and it must survive a flow with zero blocks; modeling it as
a block would make it positional, executable and deletable, none of which a
declaration table is. At run time, when a PATCH arm loads its change-doc
JSON, the raw text passes through :func:`substitute_funnel` BEFORE the
parse: every exact ``${NAME}`` token (``NAME = [A-Z0-9_]+``) with a
declared entry is replaced by its value; an undeclared name stays intact
and adds one named NOTICE to the block result (never a failure). The
exact-token grammar (no loose-key regex) is pinned because a change-doc
JSON has its own keys that are not variables.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import (
    TYPE_CHECKING,
    Dict,
    List,
    Mapping,
    Optional,
    Sequence,
    Tuple,
    Union,
)

if TYPE_CHECKING:  # pragma: no cover - typing only, keeps the runtime stdlib-only
    from ..models import VariantDescriptor

#: Block ``kind`` discriminators (the JSON-persistence tag, batch-45).
BLOCK_SOURCE = "source"
BLOCK_PATCH = "patch"
BLOCK_WRITE_OUT = "write_out"
BLOCK_CHECK = "check"
BLOCK_CRC = "crc"
#: Ref-less report block (batch-53 FB-P1, D2 / AMD-5) — persists + round-trips;
#: content generation is deferred to FB-P1b (run_flow treats it as a no-op).
BLOCK_REPORT = "report"
#: A2B diff block (batch-94 Inc-002, HLR-013/014) — compares two images (each a
#: flow output OR an external file; ≥1 MUST come from the current flow) and
#: emits a diff report stating each input's provenance.
BLOCK_A2B = "a2b"
#: External-step block (prototype v3, spec "paso externo") — a human-gated
#: step: TERMINAL (an exact command to run OUTSIDE the app) or MANUAL (an
#: instruction shown to the user); in BOTH modes the block ALWAYS carries an
#: instruction/command, a MANDATORY log (evidence text) and an output file
#: (absolute path preferred). The run PAUSES ("esperando humano") until the
#: log + output are confirmed; on confirm the flow COPIES the output file into
#: the session's artifact folder (the run work area) and downstream blocks
#: reference that copy.
BLOCK_EXTERNAL_STEP = "external_step"

#: A2B input-binding source discriminators (HLR-014). ``flow`` binds the
#: output of an UPSTREAM block of the CURRENT flow (never another flow — the
#: index grammar makes a cross-flow source unrepresentable); ``file`` binds a
#: project-relative image file through the same containment guard as every
#: other block ref.
A2B_INPUT_FLOW = "flow"
A2B_INPUT_FILE = "file"

#: External-step mode discriminators (spec v3). ``terminal`` — the
#: instruction field carries the EXACT command to run outside the app;
#: ``manual`` — it carries the instruction shown to the user.
EXTERNAL_MODE_TERMINAL = "terminal"
EXTERNAL_MODE_MANUAL = "manual"
EXTERNAL_MODES = (EXTERNAL_MODE_TERMINAL, EXTERNAL_MODE_MANUAL)

#: WRITE-OUT emit formats — the ``save_patched_image`` ``source_kind`` values.
WRITE_FMT_S19 = "s19"
WRITE_FMT_HEX = "hex"

#: Report block F2 output format discriminators (batch 2026-12-08, R-FLOW-RPT.1).
REPORT_FMT_MD = "md"
REPORT_FMT_HTML = "html"
REPORT_FMT_BOTH = "both"
REPORT_FORMATS: Tuple[str, ...] = (
    REPORT_FMT_MD,
    REPORT_FMT_HTML,
    REPORT_FMT_BOTH,
)

#: Report block F2 per-operation facet keys (R-FLOW-RPT.1/.2).
REPORT_FACET_LEDGER = "ledger"
REPORT_FACET_DETAILS = "details"
REPORT_FACET_VERDICTS = "verdicts"
REPORT_FACET_BYTES = "bytes"
REPORT_FACET_FINDINGS = "findings"
REPORT_FACETS: Tuple[str, ...] = (
    REPORT_FACET_LEDGER,
    REPORT_FACET_DETAILS,
    REPORT_FACET_VERDICTS,
    REPORT_FACET_BYTES,
    REPORT_FACET_FINDINGS,
)

#: Report block quick presets (F2 Auto-Wired Facet Matrix, R-FLOW-RPT.2).
REPORT_PRESET_ALL_AUTO = "all_auto"
REPORT_PRESET_CHECKS_ONLY = "checks_only"
REPORT_PRESET_EXEC_SUMMARY = "exec_summary"
REPORT_PRESETS: Tuple[str, ...] = (
    REPORT_PRESET_ALL_AUTO,
    REPORT_PRESET_CHECKS_ONLY,
    REPORT_PRESET_EXEC_SUMMARY,
)

#: Structural bounds for persisted ReportBlock fields (fail-closed, R-FLOW-RPT.4).
REPORT_TITLE_MAX_LEN = 120
REPORT_MAX_EXCLUDED_BLOCKS = 64
REPORT_MAX_FACET_OVERRIDES = 320

#: Canonical default facet matrix per upstream block kind (F2 verdict).
_DEFAULT_REPORT_FACETS_BY_KIND: Dict[str, Dict[str, bool]] = {
    BLOCK_SOURCE: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: False,
        REPORT_FACET_BYTES: False,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_CHECK: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: True,
        REPORT_FACET_BYTES: True,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_PATCH: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: False,
        REPORT_FACET_BYTES: True,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_CRC: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: True,
        REPORT_FACET_BYTES: True,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_A2B: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: False,
        REPORT_FACET_BYTES: True,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_EXTERNAL_STEP: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: True,
        REPORT_FACET_BYTES: False,
        REPORT_FACET_FINDINGS: True,
    },
    BLOCK_WRITE_OUT: {
        REPORT_FACET_LEDGER: True,
        REPORT_FACET_DETAILS: True,
        REPORT_FACET_VERDICTS: False,
        REPORT_FACET_BYTES: False,
        REPORT_FACET_FINDINGS: True,
    },
}


def build_default_report_facets(kind: str) -> Dict[str, bool]:
    """Return a fresh copy of the default F2 report facet flags for ``kind``."""
    template = _DEFAULT_REPORT_FACETS_BY_KIND.get(
        kind,
        {
            REPORT_FACET_LEDGER: True,
            REPORT_FACET_DETAILS: True,
            REPORT_FACET_VERDICTS: False,
            REPORT_FACET_BYTES: False,
            REPORT_FACET_FINDINGS: True,
        },
    )
    return dict(template)

#: CHECK per-block gating vocabulary (batch-51, LLR-086.1). ``advisory`` (the
#: default) never changes any status beyond informational; ``block-own-op``
#: marks ONLY the CHECK block itself ``error`` when its own operation is
#: invalid (an unresolvable/unreadable check document) — the CHAIN is never
#: blocked either way (LLR-086.4).
CHECK_GATING_ADVISORY = "advisory"
CHECK_GATING_BLOCK_OWN = "block-own-op"

#: Per-block outcome tokens (mirrors ``variant_execution_service`` VARIANT_*).
BLOCK_STATUS_OK = "ok"
BLOCK_STATUS_ERROR = "error"
BLOCK_STATUS_SKIPPED = "skipped"
#: Advisory outcome — the block ran, the image is intact, but it carries WARN
#: findings (integrity notices, non-blocking check faults) (batch-51, LLR-085.1).
BLOCK_STATUS_NOTICES = "notices"
#: Waiting outcome (prototype v3, spec "paso externo") — an external-step
#: block whose log + output have NOT been confirmed yet: the run is PAUSED
#: ("esperando humano") and every downstream block is skipped.
BLOCK_STATUS_WAITING = "waiting"

#: Whole-flow outcome tokens.
FLOW_STATUS_OK = "ok"
FLOW_STATUS_ERROR = "error"
#: Amber outcome — output was produced WITH advisories (a ``notices`` block, a
#: non-aborting block ``error``, or a WARN finding); distinct from ``error``
#: (image broken, no/partial output) (batch-51, LLR-087.1).
FLOW_STATUS_ISSUES = "completed-with-issues"
#: Paused outcome (prototype v3, spec "paso externo") — the run stopped at an
#: external-step block and waits for the human; the image is NOT broken (this
#: is not ``error``), the run simply is not finished.
FLOW_STATUS_PAUSED = "paused"

#: Advisory finding severity (batch-51, LLR-085.1). ``FINDING_WARN`` is the
#: non-aborting notice channel surfaced on ``BlockResult.findings``. The value
#: is internal — block/flow status, not this string, drives the frozen
#: ``sev-*`` render. (STOP is modelled by ``aborted`` + ``BLOCK_STATUS_ERROR``,
#: so no separate finding severity is needed.)
#: Run-scope discriminators (batch-70 FB-P2, LLR-104.6). They live HERE, in the
#: pure-data layer, so ``FlowBuilderPanel`` can offer the choice without
#: importing the execution engine (the panel's no-engine contract). The app maps
#: them onto ``variant_execution_service``'s scopes EXPLICITLY — the string
#: values coincide, and a coincidence is not an interface.
FLOW_SCOPE_SINGLE = "single"
FLOW_SCOPE_ALL_VARIANTS = "all"
FLOW_SCOPE_ASSIGNMENTS = "assignments"

#: Every scope the Run path accepts.
FLOW_SCOPES = (FLOW_SCOPE_SINGLE, FLOW_SCOPE_ALL_VARIANTS, FLOW_SCOPE_ASSIGNMENTS)

FINDING_WARN = "warn"

#: FUNNEL (batch-96 B1, spec "funnel de variables"): the placeholder grammar.
#: A funnel variable is the EXACT token ``${NAME}`` with
#: ``NAME = [A-Z0-9_]+`` — no lowercase, no spaces, no nested braces. The
#: exact-token rule is deliberate: a change-doc JSON carries its OWN keys
#: (``type`` / ``address`` / ``bytes`` / …) that are NOT variables, so a
#: loose-key regex or a bare ``$name`` form would rewrite document structure
#: the operator never declared as a variable. Only the fully-braced,
#: uppercase token is a variable reference; everything else passes through
#: untouched.
FUNNEL_NAME_MAX_LEN = 32
FUNNEL_VALUE_MAX_LEN = 256
FUNNEL_MAX_ENTRIES = 32
FUNNEL_NAME_RE = re.compile(r"^[A-Z0-9_]{1,32}$")
#: The placeholder scanner — matches ONLY the exact ``${NAME}`` token.
FUNNEL_PLACEHOLDER_RE = re.compile(r"\$\{([A-Z0-9_]+)\}")


def substitute_funnel(
    text: str, funnel: "Sequence[Tuple[str, str]]"
) -> "Tuple[str, List[str]]":
    """Apply a flow-level funnel to a change-doc's raw JSON text (batch-96 B1).

    Summary:
        Every EXACT ``${NAME}`` occurrence whose NAME is declared in the
        funnel is replaced by the declared value (a plain ``str.replace`` per
        declared name — never a regex over the document's own keys). A
        placeholder whose NAME is NOT declared is left INTACT and reported in
        the returned missing list, so the caller can surface one named NOTICE
        per undeclared variable (the run never fails for it). With an empty
        funnel the text is returned byte-identical (the regression arm).

    Args:
        text (str): The raw change-document text (file-derived, pre-parse).
        funnel (Sequence[Tuple[str, str]]): The flow's declared name→value
            table (ordered pairs, as stored on :class:`Flow`).

    Returns:
        Tuple[str, List[str]]: ``(substituted_text, missing_names)`` —
        ``missing_names`` is the sorted, de-duplicated list of placeholder
        names that had no declared value.

    Example:
        >>> substitute_funnel('{"bytes": "${BOOST}"}', [("BOOST", "AB")])
        ('{"bytes": "AB"}', [])
        >>> substitute_funnel('{"v": "${MISSING}"}', [("BOOST", "AB")])
        ('{"v": "${MISSING}"}', ['MISSING'])
    """
    table = dict(funnel)
    for name, value in table.items():
        if value:
            text = text.replace("${" + name + "}", value)
    missing = sorted(
        {name for name in FUNNEL_PLACEHOLDER_RE.findall(text) if name not in table}
    )
    return text, missing


@dataclass(frozen=True)
class Finding:
    """An advisory finding attached to a block (collect-don't-abort).

    Args:
        severity (str): ``FINDING_WARN`` (advisory, non-aborting).
        message (str): The human-readable finding text. May be file-derived
            (parser error text) — render markup-safe at the UI boundary.
    """

    severity: str
    message: str


@dataclass(frozen=True)
class SourceBlock:
    """Seed block — load a project image into the working ``(mem_map, ranges)``.

    Args:
        image_ref (str): A PROJECT-RELATIVE image filename, resolved against
            the project directory through the manifest containment guard
            before opening (never an absolute/escaping path).
        file_type (str): ``"s19"`` (default) or ``"hex"``.
        a2l_ref (Optional[str]): Change-5 (batch-95 LLR-142) — an optional
            PROJECT-RELATIVE A2L filename, resolved through the SAME
            containment guard; the run loads its tag map as the flow's
            symbol-resolution context BEFORE any PATCH applies. ``None``
            (the default) declares no reference — symbol entries are then
            refused at load (no implicit A2L).
    """

    image_ref: str
    file_type: str = WRITE_FMT_S19
    a2l_ref: Optional[str] = None
    kind: str = BLOCK_SOURCE


@dataclass(frozen=True)
class PatchBlock:
    """Transform block — apply a change document to the working ``mem_map``.

    Args:
        change_doc_ref (str): A PROJECT-RELATIVE change-document filename,
            resolved against the project directory through the containment
            guard, then read via the hardened ``read_change_document`` seam.
        a2l_ref (Optional[str]): Change-5 (batch-95 LLR-142) — an optional
            per-patch A2L reference overriding the SOURCE block's for THIS
            change-set only, same grammar and guard; ``None`` (the default)
            inherits the SOURCE block's declared reference (or refuses
            symbol entries when none is declared anywhere).
    """

    change_doc_ref: str
    a2l_ref: Optional[str] = None
    kind: str = BLOCK_PATCH


@dataclass(frozen=True)
class WriteOutBlock:
    """Sink block — emit the working image to a file under the work area.

    Args:
        output_name (str): The output filename — sanitised by
            ``save_patched_image`` (F-S-01) and placed via
            ``copy_into_workarea`` (containment + dedup); a hostile name
            cannot escape the work area.
        fmt (str): ``"s19"`` (default) or ``"hex"`` — the emitter selector.
    """

    output_name: str
    fmt: str = WRITE_FMT_S19
    kind: str = BLOCK_WRITE_OUT


@dataclass(frozen=True)
class CheckBlock:
    """Verify block — run a check document against the working image, read-only.

    The block reports which addresses are present/absent (present/absent
    aggregate counts) and passes the working ``(mem_map, ranges)`` through
    UNCHANGED to downstream blocks; a CHECK never aborts the chain (LLR-086.4).

    Args:
        check_doc_ref (str): A PROJECT-RELATIVE check-document filename,
            resolved against the project directory through the containment
            guard, then read via ``read_change_document``.
        gating (str): ``CHECK_GATING_ADVISORY`` (default) or
            ``CHECK_GATING_BLOCK_OWN`` — affects ONLY this block's own status
            when its operation is invalid; never the chain.
    """

    check_doc_ref: str
    gating: str = CHECK_GATING_ADVISORY
    kind: str = BLOCK_CHECK


@dataclass(frozen=True)
class CrcBlock:
    """Finalization block — compute a CRC over the working (post-patch) image
    and inject it, growing the image when the output window is outside the
    loaded ranges (batch-52, ADR §7 "CRC-into-loop seam").

    The block computes over the CURRENT threaded ``(mem_map, ranges)`` — i.e.
    after all upstream PATCH mutations — via the shared CRC kernel
    (``parse_crc_config`` → ``check_regions`` → ``inject_crcs``), then threads
    the CRC-injected working image forward. A CRC positioned before any PATCH
    (or in a flow with no PATCH) emits a non-blocking WARN (LLR-091.1).

    Args:
        config_ref (str): A PROJECT-RELATIVE CRC template-config filename
            (a ``.s19tool/templates/`` JSON parsed by ``parse_crc_config``),
            resolved against the project directory through the SAME manifest
            containment guard the other refs use (never an absolute/escaping
            path); an untrusted input — a malformed or unsafe ref fails the
            block closed (LLR-092.1/.2).
    """

    config_ref: str
    kind: str = BLOCK_CRC


@dataclass(frozen=True)
class A2BInputBinding:
    """One image input binding for an A2B diff block (HLR-014).

    Args:
        source (str): :data:`A2B_INPUT_FLOW` (an upstream block's output of the
            CURRENT flow) or :data:`A2B_INPUT_FILE` (a project-relative image
            file).
        ref (str): For ``flow`` — the 0-based index of the producing block in
            the flow's block list, decimal string (the UI surfaces it 1-based
            as ``#<n>``); the index grammar references only THIS flow's own
            upstream blocks, so a cross-flow source is unrepresentable, and
            validation bounds it to image-producing blocks. For ``file`` — a
            project-relative S19/HEX filename, resolved through the manifest
            containment guard at load and run (never an absolute/escaping
            path), same grammar as every other block ref.
    """

    source: str
    ref: str


@dataclass(frozen=True)
class A2BBlock:
    """Diff block — compare two images and emit an A2B diff report.

    Each image input binds independently to a flow output or an external
    file; wiring validation (:func:`validate_a2b_bindings`) requires at least
    one input from the current flow ("para no falsear reportes", the operator
    ruling) and refuses both-external pairs, downstream/self references and
    non-image-producing sources. The run executes through the existing
    diff-report service and the report states each input's provenance
    (LLR-013.3/014.2).

    Args:
        image_a (A2BInputBinding): Binding for report image A.
        image_b (A2BInputBinding): Binding for report image B.
    """

    image_a: A2BInputBinding
    image_b: A2BInputBinding
    kind: str = BLOCK_A2B


def parse_a2b_binding(text: str) -> "Optional[A2BInputBinding]":
    """Parse the operator-typed A2B binding text into a binding (or ``None``).

    Summary:
        The fb_a wiring grammar: ``#<n>`` (n ≥ 1, 1-based as numbered on the
        canvas) binds the output of upstream block n of the current flow —
        stored 0-based; any other non-empty text is a project-relative file
        ref. Empty/unparseable text refuses (``None``), so a refused binding
        never reaches the flow.

    Args:
        text (str): The raw binding input (operator-typed, untrusted text).

    Returns:
        Optional[A2BInputBinding]: The parsed binding, or ``None`` when the
        text is empty or the ``#<n>`` grammar is malformed.
    """
    text = text.strip()
    if not text:
        return None
    if text.startswith("#"):
        digits = text[1:]
        if digits.isdigit() and int(digits) >= 1:
            return A2BInputBinding(source=A2B_INPUT_FLOW, ref=str(int(digits) - 1))
        return None
    return A2BInputBinding(source=A2B_INPUT_FILE, ref=text)


#: Block kinds whose output IS an image — the only legal targets of an A2B
#: flow binding (an A2B's report output or a ref-less REPORT marker can never
#: feed an image input).
_A2B_IMAGE_OUTPUT_KINDS = frozenset(
    {BLOCK_SOURCE, BLOCK_PATCH, BLOCK_CRC, BLOCK_WRITE_OUT, BLOCK_CHECK}
)


def validate_a2b_bindings(
    block: "A2BBlock",
    upstream_blocks: "Sequence[FlowBlock]",
) -> "List[str]":
    """Validate an A2B block's bindings against its upstream blocks (HLR-014).

    Summary:
        The wiring-time accept/refuse matrix (LLR-014.1): accepted (flow,flow),
        (flow,file), (file,flow); refused (file,file), a flow index that is
        out of range / downstream / self, a flow binding to a block whose
        output is not an image (A2B/REPORT), and any malformed binding. A
        non-empty return is the refusal reason list — the caller refuses the
        wiring (0 reports produced for refused bindings).

    Args:
        block (A2BBlock): The block whose bindings are validated.
        upstream_blocks (Sequence[FlowBlock]): The blocks BEFORE this block in
            the current flow (the only legal flow-binding targets).

    Returns:
        List[str]: Refusal reasons; empty when the binding is legal.
    """
    reasons: List[str] = []
    flow_count = 0
    for label, binding in (("image_a", block.image_a), ("image_b", block.image_b)):
        if binding.source == A2B_INPUT_FILE:
            if not binding.ref.strip():
                reasons.append(f"{label}: file binding has an empty ref")
            continue
        if binding.source != A2B_INPUT_FLOW:
            reasons.append(
                f"{label}: unknown binding source {binding.source!r} "
                f"(expected {A2B_INPUT_FLOW!r} or {A2B_INPUT_FILE!r})"
            )
            continue
        flow_count += 1
        ref = binding.ref.strip()
        if not ref.isdigit():
            reasons.append(f"{label}: flow binding ref {ref!r} is not a block index")
            continue
        index = int(ref)
        if index >= len(upstream_blocks):
            reasons.append(
                f"{label}: flow binding references block {index + 1}, but only "
                f"{len(upstream_blocks)} upstream block(s) exist in this flow"
            )
            continue
        if upstream_blocks[index].kind not in _A2B_IMAGE_OUTPUT_KINDS:
            reasons.append(
                f"{label}: block {index + 1} ({upstream_blocks[index].kind}) "
                "produces no image output"
            )
    if flow_count == 0:
        reasons.append(
            "at least one A2B input must come from the current flow "
            "(both-external pairs would false the report)"
        )
    return reasons


@dataclass(frozen=True)
class ReportBlock:
    """Report block — configurable F2 Auto-Wired Facet Matrix sink (R-FLOW-RPT.1).

    Carries no file ``*_ref`` and no WRITE target (outputs always land under
    the project ``reports/`` folder via the report composer). All optional
    configuration fields default so a bare ``ReportBlock()`` continues to
    serialize as ``{"kind": "report"}`` and auto-includes every upstream
    operation with its kind's default F2 facet flags.

    Args:
        kind (str): Block kind discriminator (``"report"``).
        report_format (str): Output format — ``"md"`` (default), ``"html"``,
            or ``"both"``.
        excluded_blocks (Tuple[int, ...]): Sorted 0-based indices of upstream
            blocks explicitly excluded from this report.
        facet_overrides (Tuple[Tuple[int, str, bool], ...]): Explicit per-block
            facet overrides as ``(block_index, facet_key, enabled)`` tuples.
        title (str): Optional single-line operator title for the report header.
    """

    kind: str = BLOCK_REPORT
    report_format: str = REPORT_FMT_MD
    excluded_blocks: Tuple[int, ...] = ()
    facet_overrides: Tuple[Tuple[int, str, bool], ...] = ()
    title: str = ""

    @property
    def has_custom_config(self) -> bool:
        """Whether any field differs from the bare ``ReportBlock()`` defaults."""
        return (
            self.report_format != REPORT_FMT_MD
            or bool(self.excluded_blocks)
            or bool(self.facet_overrides)
            or bool(self.title)
        )


@dataclass(frozen=True)
class ReportSourceSpec:
    """Resolved upstream report contribution for one non-report block (R-FLOW-RPT.2).

    Args:
        block_index (int): 0-based position of the upstream block in the flow.
        block_num (int): 1-based ledger number (``block_index + 1``).
        kind (str): Block kind discriminator (e.g. ``"source"``, ``"check"``).
        ref_label (str): Human-readable summary of the block's primary ref.
        included (bool): ``True`` when the block contributes to the report.
        facets (Tuple[Tuple[str, bool], ...]): Ordered ``(facet_key, enabled)``
            pairs matching :data:`REPORT_FACETS`.
    """

    block_index: int
    block_num: int
    kind: str
    ref_label: str
    included: bool
    facets: Tuple[Tuple[str, bool], ...]

    def facet_map(self) -> Dict[str, bool]:
        """Return the resolved facets as a plain ``{facet: bool}`` mapping."""
        return dict(self.facets)


def _block_ref_label(block: "FlowBlock") -> str:
    """Return a concise, pure-data label describing ``block``'s primary input/output."""
    if isinstance(block, SourceBlock):
        return f"{block.image_ref} + {block.a2l_ref}" if block.a2l_ref else block.image_ref
    if isinstance(block, PatchBlock):
        return f"{block.change_doc_ref} ({block.a2l_ref})" if block.a2l_ref else block.change_doc_ref
    if isinstance(block, CheckBlock):
        return block.check_doc_ref
    if isinstance(block, CrcBlock):
        return block.config_ref
    if isinstance(block, WriteOutBlock):
        return block.output_name
    if isinstance(block, A2BBlock):
        a_lbl = f"#{int(block.image_a.ref) + 1}" if (
            block.image_a.source == A2B_INPUT_FLOW and block.image_a.ref.isdigit()
        ) else block.image_a.ref
        b_lbl = f"#{int(block.image_b.ref) + 1}" if (
            block.image_b.source == A2B_INPUT_FLOW and block.image_b.ref.isdigit()
        ) else block.image_b.ref
        return f"{a_lbl} vs {b_lbl}"
    if isinstance(block, ExternalStepBlock):
        return block.instruction or block.output_path or block.mode
    return getattr(block, "kind", "?")


def resolve_report_sources(
    report_block: ReportBlock,
    upstream_blocks: "Sequence[FlowBlock]",
) -> List[ReportSourceSpec]:
    """Auto-wire every upstream non-report block against ``report_block`` (R-FLOW-RPT.2).

    Every upstream operation (``SOURCE``, ``CHECK``, ``PATCH``, ``CRC``,
    ``A2B``, ``EXT-STEP``, ``WRITE-OUT``) is included by default with its
    kind's default F2 facet flags; ``report_block.excluded_blocks`` and
    ``report_block.facet_overrides`` adjust inclusion and per-facet flags
    deterministically. Nested ``ReportBlock``s are skipped.
    """
    excluded = set(report_block.excluded_blocks)
    overrides: Dict[Tuple[int, str], bool] = {
        (idx, facet): bool(enabled)
        for idx, facet, enabled in report_block.facet_overrides
        if facet in REPORT_FACETS
    }
    specs: List[ReportSourceSpec] = []
    for idx, block in enumerate(upstream_blocks):
        if isinstance(block, ReportBlock):
            continue
        facets = build_default_report_facets(block.kind)
        for facet in REPORT_FACETS:
            if (idx, facet) in overrides:
                facets[facet] = overrides[(idx, facet)]
        specs.append(
            ReportSourceSpec(
                block_index=idx,
                block_num=idx + 1,
                kind=block.kind,
                ref_label=_block_ref_label(block),
                included=idx not in excluded,
                facets=tuple((facet, facets[facet]) for facet in REPORT_FACETS),
            )
        )
    return specs


def apply_report_preset(
    preset: str,
    upstream_blocks: "Sequence[FlowBlock]",
    base: Optional[ReportBlock] = None,
) -> ReportBlock:
    """Return a new :class:`ReportBlock` configured by an F2 preset (R-FLOW-RPT.2).

    Preserves ``report_format`` and ``title`` from ``base`` (if given).
    Supported presets: ``"all_auto"``, ``"checks_only"``, ``"exec_summary"``.
    """
    if preset not in REPORT_PRESETS:
        raise ValueError(f"unknown report preset {preset!r} (expected one of {REPORT_PRESETS})")
    fmt = base.report_format if base is not None else REPORT_FMT_MD
    title = base.title if base is not None else ""
    if preset == REPORT_PRESET_ALL_AUTO:
        return ReportBlock(
            report_format=fmt,
            excluded_blocks=(),
            facet_overrides=(),
            title=title,
        )
    if preset == REPORT_PRESET_CHECKS_ONLY:
        excluded = tuple(
            idx
            for idx, block in enumerate(upstream_blocks)
            if not isinstance(block, (ReportBlock, SourceBlock, CheckBlock))
        )
        return ReportBlock(
            report_format=fmt,
            excluded_blocks=excluded,
            facet_overrides=(),
            title=title,
        )
    # REPORT_PRESET_EXEC_SUMMARY: keep all upstream blocks included, disable
    # verbose details & byte-dump facets where they are enabled by default.
    overrides: List[Tuple[int, str, bool]] = []
    for idx, block in enumerate(upstream_blocks):
        if isinstance(block, ReportBlock):
            continue
        defaults = build_default_report_facets(block.kind)
        for facet in (REPORT_FACET_DETAILS, REPORT_FACET_BYTES):
            if defaults.get(facet, False):
                overrides.append((idx, facet, False))
    return ReportBlock(
        report_format=fmt,
        excluded_blocks=(),
        facet_overrides=tuple(overrides),
        title=title,
    )


@dataclass(frozen=True)
class ExternalStepBlock:
    """Human-gated step — run something OUTSIDE the app, then prove it.

    The block carries, in BOTH modes: (1) the instruction (for
    ``EXTERNAL_MODE_TERMINAL`` the EXACT command to run outside the app; for
    ``EXTERNAL_MODE_MANUAL`` the instruction shown to the user), (2) a
    MANDATORY log ref (evidence text — never optional), and (3) the expected
    output file, an ABSOLUTE path preferred (it lives outside the project by
    definition). The execution PAUSES here ("esperando humano") until the
    log + output are confirmed; on confirm the flow COPIES the output into
    the session's artifact folder (the run work area) and the confirmation
    records the copied path so downstream blocks reference THAT copy. The
    threaded image passes through unchanged — the step is human-gated, not
    an image transform.

    Args:
        mode (str): ``EXTERNAL_MODE_TERMINAL`` (default) or
            ``EXTERNAL_MODE_MANUAL``.
        instruction (str): The command (TERMINAL) / instruction (MANUAL) —
            operator text, markup-safe on render.
        log_ref (str): The MANDATORY log file (evidence of the step) —
            never optional; an empty one refuses the block at wiring time.
        output_path (str): The expected output file; an ABSOLUTE path is
            preferred. On confirm the file must exist and is copied into
            the session artifact folder.
    """

    mode: str = EXTERNAL_MODE_TERMINAL
    instruction: str = ""
    log_ref: str = ""
    output_path: str = ""
    kind: str = BLOCK_EXTERNAL_STEP


@dataclass(frozen=True)
class ExternalStepConfirmation:
    """The operator's confirmation of one external-step block.

    Args:
        block_index (int): The confirmed block's position in the flow.
        log_ref (str): The log file the human produced (evidence).
        source_path (str): The output file the human produced; the executor
            copies it into the session artifact folder on confirm.
    """

    block_index: int
    log_ref: str
    source_path: str


#: A tracer-slice block (SOURCE/PATCH/CHECK/WRITE-OUT + the batch-52 CRC block +
#: the batch-53 ref-less REPORT block + the batch-94 A2B diff block + the
#: prototype-v3 external-step block).
FlowBlock = Union[
    SourceBlock, PatchBlock, WriteOutBlock, CheckBlock, CrcBlock, ReportBlock,
    A2BBlock, ExternalStepBlock,
]



@dataclass(frozen=True)
class Flow:
    """An ordered, named list of typed blocks.

    Args:
        name (str): The flow's display name.
        blocks (Sequence[FlowBlock]): The blocks in execution order.
        schema_version (int): For the batch-45 ``flow.json`` envelope.
        funnel (Sequence[Tuple[str, str]]): The flow-level FUNNEL table
            (batch-96 B1, spec "funnel de variables") — an ordered
            name→value pair list declaring, AHEAD of the run, every
            ``${NAME}`` placeholder a PATCH change-document may carry.
            ONE table per flow (not a block kind — it is flow-scoped
            state, declared beside the canvas in the builder); each flow /
            chain resolves its own placeholders at run time. A placeholder
            without a declared entry stays INTACT and surfaces a named
            NOTICE (never a failure). Empty (the default) is today's
            no-substitution behavior.
    """

    name: str
    blocks: Sequence[FlowBlock] = ()
    schema_version: int = 1
    funnel: Sequence[Tuple[str, str]] = ()


@dataclass(frozen=True)
class FlowContext:
    """The read-only execution context threaded alongside the working image.

    Args:
        project_dir (Path): The ``.s19tool/workarea/<project>/`` directory —
            the ref-resolution base AND the write-out destination.
        mac_records (Optional[Sequence[dict]]): Parsed project MAC records
            (shared linkage source), or ``None``.
        a2l_data (Optional[dict]): Parsed project A2L payload, or ``None``.
            Change-5 note (batch-95 LLR-142): this is the PROJECT's loaded
            A2L — the enrichment/linkage source. Symbol-entry RESOLUTION
            never rides it implicitly; a run resolves symbols only against
            the A2L a block DECLARES via ``a2l_ref`` (a declared reference
            becomes the run-effective tag map for the run's duration).
        variant (Optional[VariantDescriptor]): The image this run is bound to
            (batch-70 FB-P2, LLR-104.1). ``None`` — the default — is today's
            unscoped single-image run, in which the SOURCE block's own
            ``image_ref`` is used and nothing downstream changes (AC-6). When
            set, the SOURCE block's ``image_ref``/``file_type`` are overridden
            for the duration of THIS run; neither the ``Flow`` object nor the
            flow file on disk is mutated (D-2).
        defer_report (bool): When ``True`` a REPORT block records its outcome
            but writes NO file — its content is carried into the single fused
            document instead (D-4: a fused run emits ONE report, never one per
            variant, because N files re-create the manual collation FB-P2
            exists to remove). Set by ``run_flow_over_variants``; ``False`` — the
            default — is today's per-run report.
        external_confirmations (Optional[Mapping[int, ExternalStepConfirmation]]):
            The operator confirmations for external-step blocks, keyed by
            block index (prototype v3, spec "paso externo"). A block WITHOUT
            a confirmation PAUSES the run ("esperando humano"); WITH one the
            executor validates the log + output, copies the output into the
            session artifact folder (``project_dir``) and the chain goes on.
            ``None`` — the default — is an unattended run: every external
            step pauses.
    """

    project_dir: Path
    mac_records: Optional[Sequence[dict]] = None
    a2l_data: Optional[dict] = None
    variant: Optional["VariantDescriptor"] = None
    defer_report: bool = False
    external_confirmations: Optional[Mapping[int, "ExternalStepConfirmation"]] = None
    auto_report: bool = False


@dataclass(slots=True)
class BlockResult:
    """The isolated outcome of executing one block (collect-don't-abort).

    Args:
        index (int): The block's position in the flow.
        kind (str): The block ``kind``.
        status (str): ``"ok"`` / ``"notices"`` / ``"error"`` / ``"skipped"``
            (skipped when an upstream block failed — a broken source can't feed
            a patch; notices when the block ran with advisory findings).
        summary (str): A one-line human-readable outcome.
        diagnostics (List[str]): Failure text / containment findings.
        findings (List[Finding]): Advisory (non-aborting) findings — parser
            integrity notices, non-blocking check faults (batch-51, LLR-085.1).
    """

    index: int
    kind: str
    status: str
    summary: str = ""
    diagnostics: List[str] = field(default_factory=list)
    findings: List[Finding] = field(default_factory=list)


@dataclass(slots=True)
class FlowChangeRecord:
    """One per-entry change record a flow run retained from a PATCH arm
    (batch-95 inc-004b, change-5c — LLR-143.1's run-side record).

    ``run_flow`` used to reduce each PATCH arm to an ``"applied N entries"``
    summary line and discard the per-entry detail — which left nothing from
    which a report could attribute the flow's changes. This record retains
    ONE per-entry identity (its OWN A2L symbol when symbol-referenced, always
    its resolved address, the applied byte runs, the disposition) together
    with the arm it came from and the A2L reference the entry resolved
    against (the patch's override, else the SOURCE block's declaration).

    Args:
        block_index (int): The PATCH block's position in the flow.
        change_doc_ref (str): The project-relative change document ref the
            entry was read from (file-derived — markup-safe on render).
        a2l_ref (Optional[str]): The A2L reference the entry resolved against
            (``PatchBlock.a2l_ref`` override, else the SOURCE block's declared
            ref, else ``None`` — an address-form change-set under no declared
            reference). LLR-143.1's "resolved against" column.
        entry_type (str): The source entry's kind — ``"string"`` / ``"bytes"``.
        symbol (Optional[str]): The entry's OWN A2L symbol for a change-5
            symbol-referenced entry; ``None`` for the address form.
        address_start (int): Inclusive start of the addressed byte range.
        address_end (int): Exclusive end — ``address_end - address_start``
            is the encoded byte length.
        disposition (str): One token of the change-set
            :data:`DISPOSITION_DOMAIN` — ``applied`` / ``skipped-*`` /
            ``blocked`` (a refused document blocks every entry it still
            carried).
        before_bytes (Optional[Tuple[int, ...]]): The prior image bytes over
            the addressed range — ``None`` for every non-``applied``
            disposition (mirrors ``ChangeSummaryEntry.before_bytes``).
        after_bytes (Tuple[int, ...]): The entry's encoded run.

    Returns:
        None: Dataclass container.

    Data Flow:
        - Built by ``flow_execution_service.run_flow`` (one per
          ``ChangeSummaryEntry`` of every PATCH arm's apply summary), in arm
          then document order; consumed by ``flow_report_service`` (the
          change-attribution section) and by ``diff_report_service`` (the
          A2B flow-change census over a flow-produced image, LLR-143.2).

    Dependencies:
        Used by:
            - flow_execution_service.run_flow
            - flow_report_service / diff_report_service (batch-95 inc-004b)
    """

    block_index: int
    change_doc_ref: str
    a2l_ref: Optional[str]
    entry_type: str
    symbol: Optional[str]
    address_start: int
    address_end: int
    disposition: str
    before_bytes: Optional[Tuple[int, ...]]
    after_bytes: Tuple[int, ...]


@dataclass(slots=True)
class FlowRefusal:
    """One named refusal a flow run retained from a PATCH arm's read
    (batch-95 inc-004b, change-5c — LLR-143.2's "a named refusal is still an
    attribution line" carrier).

    A change-set read that refuses an entry (change-5:
    ``CHG-SYMBOL-UNRESOLVED`` / ``CHG-SYMBOL-VALUE``, …) DROPS the entry — the
    summary has no per-entry record of it, so without this record the refusal
    would be silently absent from every downstream report. It retains the
    refusal's code, the symbol/address it names, and the arm it fired in.

    Args:
        block_index (int): The PATCH block's position in the flow.
        change_doc_ref (str): The project-relative change document ref
            (file-derived — markup-safe on render).
        a2l_ref (Optional[str]): The effective A2L reference (override, else
            SOURCE declaration, else ``None``) — as for
            :class:`FlowChangeRecord`.
        code (str): The refusal's finding code (e.g.
            ``CHG-SYMBOL-UNRESOLVED``).
        symbol (Optional[str]): The symbol the refusal names, when it names
            one (the issues' ``symbol`` field); ``None`` otherwise.
        address (Optional[int]): The address the refusal names, when it names
            one; ``None`` otherwise.
        message (str): The refusal's one-line message (already names the
            symbol/reference — file-derived, markup-safe on render).

    Returns:
        None: Dataclass container.

    Data Flow:
        - Built by ``flow_execution_service.run_flow`` (one per
          ERROR-severity issue of every PATCH arm's read/apply); consumed by
          ``diff_report_service`` (the A2B flow-change census).

    Dependencies:
        Used by:
            - flow_execution_service.run_flow
            - diff_report_service (batch-95 inc-004b)
    """

    block_index: int
    change_doc_ref: str
    a2l_ref: Optional[str]
    code: str
    symbol: Optional[str]
    address: Optional[int]
    message: str


@dataclass(slots=True)
class FlowSourceRecord:
    """Structured provenance record captured from a ``SourceBlock`` run (R-FLOW-RPT.6)."""

    block_index: int
    image_ref: str
    file_type: str
    resolved_name: str
    range_count: int
    total_bytes: int
    a2l_ref: Optional[str] = None
    a2l_symbol_count: int = 0
    integrity_notice_count: int = 0
    funnel_vars: Tuple[Tuple[str, str], ...] = ()


@dataclass(slots=True)
class FlowCheckEntryRecord:
    """One per-entry check verdict retained from a ``CheckBlock`` run (R-FLOW-RPT.5)."""

    entry_type: str
    address_start: int
    address_end: int
    expected_bytes: Tuple[int, ...]
    actual_bytes: Optional[Tuple[int, ...]]
    result: str
    linkage: str
    linkage_symbol: Optional[str]
    reason_code: Optional[str] = None
    reason: Optional[str] = None


@dataclass(slots=True)
class FlowCheckRecord:
    """Structured check-block execution record including per-entry verdicts (R-FLOW-RPT.5)."""

    block_index: int
    check_doc_ref: str
    gating: str
    a2l_ref: Optional[str]
    passed: int
    failed: int
    uncheckable: int
    entries: Tuple[FlowCheckEntryRecord, ...] = ()
    run_blocked_reason_code: Optional[str] = None
    run_blocked_reason: Optional[str] = None


@dataclass(slots=True)
class FlowCrcRegionRecord:
    """One per-region CRC result captured from a ``CrcBlock`` run (R-FLOW-RPT.6)."""

    output_address: int
    computed_crc: int
    stored_value: Optional[int]
    matched: Optional[bool]
    written: bool
    output_bytes: int = 4
    absent_bytes: int = 0
    spans: Tuple[Tuple[int, int], ...] = ()


@dataclass(slots=True)
class FlowCrcRecord:
    """Structured CRC-block execution record (R-FLOW-RPT.6)."""

    block_index: int
    config_ref: str
    regions: Tuple[FlowCrcRegionRecord, ...] = ()


@dataclass(slots=True)
class FlowA2BRecord:
    """Structured A2B-diff block execution summary (R-FLOW-RPT.6)."""

    block_index: int
    image_a_label: str
    image_a_source: str
    image_b_label: str
    image_b_source: str
    changed_runs: int
    changed_bytes: int
    only_a_runs: int
    only_a_bytes: int
    only_b_runs: int
    only_b_bytes: int
    report_name: Optional[str] = None


@dataclass(slots=True)
class FlowExternalRecord:
    """Structured external-step evidence record (R-FLOW-RPT.6)."""

    block_index: int
    mode: str
    instruction: str
    log_name: str
    copied_output_name: Optional[str]
    confirmed: bool


@dataclass(slots=True)
class FlowWriteRecord:
    """Structured write-out artifact record (R-FLOW-RPT.6)."""

    block_index: int
    output_name: str
    saved_name: str
    fmt: str
    range_count: int
    total_bytes: int
    verified: bool


@dataclass(slots=True)
class FlowRunResult:
    """The whole-flow run outcome — always well-formed, never raised.

    ``len(block_results) == len(flow.blocks)`` always (mirrors
    ``VariantExecutionResult`` isolation, LLR-006.4).

    Args:
        status (str): ``"ok"`` (CLEAN — every block clean),
            ``"completed-with-issues"`` (output produced with advisories), or
            ``"error"`` (FAILED — image broken by an aborting block).
        block_results (List[BlockResult]): One per block, in flow order.
        written_paths (List[Path]): The files WRITE-OUT blocks produced.
        diagnostics (List[str]): Whole-flow notes.
        image_ranges (List[Tuple[int, int]]): The working image's final
            ``(start, end)`` address footprint — the ranges after the last
            block, used by the Direction-A memory ribbon (batch-51, LLR-088.4,
            §6.5 AMD-1). Empty when no image was ever loaded (an unresolvable
            SOURCE). Additive per §6.3 R-6.
        pre_crc_ranges (List[Tuple[int, int]]): The working image footprint
            captured immediately BEFORE the first CRC growth — the "before"
            side of the Direction-A twin ribbon (batch-52, LLR-094.1). Defaults
            to (and equals) the SOURCE/post-patch footprint; when no CRC block
            grows the image it equals ``image_ranges`` (before == after).
            Additive; empty when no image was ever loaded.
        change_records (List[FlowChangeRecord]): The run's OWN record of every
            change entry its PATCH arms read — one :class:`FlowChangeRecord`
            per summary entry, in arm then document order (batch-95 inc-004b,
            change-5c LLR-143.1/143.2: the retention from which the flow
            report's change-attribution section and the A2B diff's flow-change
            census enumerate the flow's changes — ``run_flow`` previously
            discarded the per-entry detail). Additive per §6.3 R-6; empty when
            no PATCH arm ran.
        refusals (List[FlowRefusal]): The run's OWN record of every named
            refusal its PATCH arms' reads produced — one :class:`FlowRefusal`
            per ERROR-severity issue (batch-95 inc-004b, LLR-143.2: "a named
            refusal is still an attribution line, never silently dropped").
            Additive per §6.3 R-6; empty when nothing was refused.
        in_place_reads (List[Tuple[int, str, str, Path]]): One entry per
            in-place read of this run — (block index, resolution label such
            as ``SourceBlock.image_ref``, the typed ref, the copy read) in
            read order (batch-101 inc-8, R-FLOW-EXT.9/12/13). Empty when no
            block read an external step's copy in place of its ref.
    """

    status: str
    block_results: List[BlockResult] = field(default_factory=list)
    written_paths: List[Path] = field(default_factory=list)
    diagnostics: List[str] = field(default_factory=list)
    image_ranges: List[Tuple[int, int]] = field(default_factory=list)
    pre_crc_ranges: List[Tuple[int, int]] = field(default_factory=list)
    change_records: List[FlowChangeRecord] = field(default_factory=list)
    refusals: List[FlowRefusal] = field(default_factory=list)
    in_place_reads: List[Tuple[int, str, str, Path]] = field(default_factory=list)
    source_records: List[FlowSourceRecord] = field(default_factory=list)
    check_records: List[FlowCheckRecord] = field(default_factory=list)
    crc_records: List[FlowCrcRecord] = field(default_factory=list)
    a2b_records: List[FlowA2BRecord] = field(default_factory=list)
    external_records: List[FlowExternalRecord] = field(default_factory=list)
    write_records: List[FlowWriteRecord] = field(default_factory=list)
    report_paths: List[Path] = field(default_factory=list)


@dataclass(slots=True)
class VariantRunOutcome:
    """One variant's isolated flow-run outcome (batch-70 FB-P2, LLR-104.2).

    Args:
        variant_id (str): The executed variant's id — file-derived, so every
            consumer renders it markup-safe (D-6).
        result (FlowRunResult): That variant's whole-flow outcome, exactly as
            an unscoped run would have produced it.
    """

    variant_id: str
    result: FlowRunResult


@dataclass(slots=True)
class FusedFlowRunResult:
    """The multi-image run outcome — one entry per PLANNED variant (LLR-104.2).

    ``len(variant_outcomes) == len(planned)`` always: a variant that aborted, or
    whose image ref failed containment, still contributes an outcome (D-3). A
    fused run that dropped a variant would be exactly the silent omission this
    feature exists to remove.

    Args:
        status (str): The roll-up across variants — any ``"error"`` →
            ``"error"``; else any ``"completed-with-issues"`` → that; else
            ``"ok"`` (D-5).
        variant_outcomes (List[VariantRunOutcome]): One per planned variant, in
            plan order.
        n_ok (int): Variants whose own status was ``"ok"``.
        n_issues (int): Variants whose own status was ``"completed-with-issues"``.
        n_error (int): Variants whose own status was ``"error"``.
        written_paths (List[Path]): Every image output across all variants, in
            plan order — the image-output contract, unioned.
        report_path (Optional[Path]): The ONE fused report, written when the
            flow carries a REPORT block (D-4). ``None`` when it does not — a
            flow with no REPORT block still writes none, exactly as unscoped.
        diagnostics (List[str]): Whole-run notes (e.g. an empty planned set).

    Data Flow:
        - Built by ``flow_execution_service.run_flow_over_variants``.
        - Consumed by ``flow_fused_report_service.compose_fused_flow_report``
          and by ``FlowBuilderPanel.render_result``.

    Example:
        >>> FusedFlowRunResult(status="ok").n_ok
        0
    """

    status: str
    variant_outcomes: List[VariantRunOutcome] = field(default_factory=list)
    n_ok: int = 0
    n_issues: int = 0
    n_error: int = 0
    written_paths: List[Path] = field(default_factory=list)
    report_path: Optional[Path] = None
    diagnostics: List[str] = field(default_factory=list)
