"""Batch D Inc 1 acceptance & static guards (R-BD.1a, R-BD.1b, R-BD.2a, R-BD.2b, R-BD.3a, R-BD.3b, R-BD.4).

Verifies:
- R-BD.1a / R-BD.1b: ArrayBenchSheet._run_job pops and clears a tracked 1-element
  Definition box in try/finally so Textual Worker._work retains zero Definition
  references; on_unmount clears _active_box and nulls _active_job[3] preserving
  the 5-tuple shape while _job_done suppresses record staging when detached or
  stripped.
- R-BD.2a / R-BD.2b: four_base_for_row clamps negative byte_length to 0,
  performs zero image reads when span <= 0 (or elem_sz <= 0 in bench mode), and
  preserves exact 2-byte lead/trail reads when span > 0.
- R-BD.3a / R-BD.3b: Cross-module Definition fixtures use module scope rather
  than session scope; _FsSpy synchronizes cache FD tracking cleanly, captures
  cache dir_fd operations on the main thread, excludes outside dir_fd/fdopen
  operations even across OS FD reuse, and supports stacked spies without deadlock.
- R-BD.4: Python 3.11 AST + zero PEP 701 f-string hazards across all Inc 1
  files, C-7 purity and pure LF on runtime source files, and styles.tcss intact.
"""
from __future__ import annotations

import ast
import io
import os
import re
import subprocess
import sys
import threading
import tokenize
from array import array
from pathlib import Path

import pytest

from s19_app.tui.a2l_definition import Definition, Limits
from s19_app.tui.definition_bench import BenchState, BenchValues
from s19_app.tui.definition_sheet import SheetRow, StagedOverlay
from s19_app.tui.patch_four_base import four_base_for_row
from s19_app.tui.screens_directionb.patch_editor.bench_sheet import ArrayBenchSheet

REPO_ROOT = Path(__file__).resolve().parent.parent

INC1_RUNTIME_FILES = (
    "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
    "s19_app/tui/patch_four_base.py",
)

INC1_TEST_FILES = (
    "tests/test_batch_d_inc1_hardening.py",
    "tests/test_p279_i1_definition_context.py",
    "tests/test_p279_i1f_bench.py",
    "tests/test_p279_i3_cache_load.py",
    "tests/support/b103_inc8_s1.py",
    "tests/support/b103_inc8_s2.py",
    "tests/test_id_registry.py",
)


def _make_def(**overrides) -> Definition:
    defaults = dict(
        name="PARAM_BD1",
        section="CHARACTERISTIC",
        char_type="VALUE",
        kind="number",
        address=0x1000,
        byte_length=4,
        datatype="ULONG",
        byte_order="little",
        bit_mask=None,
        bit_mask_text=None,
        conversion_type="IDENTICAL",
        method_name=None,
        display_format=None,
        decimals=None,
        unit="",
        limits=Limits(None, None, "", ""),
        extended_limits=None,
        enum_table=None,
        enum_entries=(),
        default_text=None,
        coeffs_linear=None,
        coeffs=None,
        compu_tab_ref=None,
        shared_with=None,
        refusal=None,
        shape=(),
        element_count=1,
        index_mode=None,
        values_offset=0,
        record_layout="RL_U32",
        axes=(),
    )
    defaults.update(overrides)
    return Definition(**defaults)


class _ReadSpy(dict):
    """Mapping spy recording every address lookup on row.image / row.overlay."""

    def __init__(self, initial=None):
        super().__init__(initial or {})
        self.calls: list[int] = []

    def get(self, key, default=None):
        self.calls.append(key)
        return super().get(key, default)


def _pep701_fstring_hazards(source: str) -> list[str]:
    """Detect Python 3.12+ PEP 701 f-string syntax rejected by Python 3.11."""
    fstart = getattr(tokenize, "FSTRING_START", None)
    fmid = getattr(tokenize, "FSTRING_MIDDLE", None)
    fend = getattr(tokenize, "FSTRING_END", None)
    if fstart is None or fmid is None or fend is None:
        return []
    hazards: list[str] = []
    tokens = list(tokenize.generate_tokens(io.StringIO(source).readline))
    stack: list[tuple[int, str, bool]] = []
    for tok in tokens:
        ttype, tstr, (lineno, _col), _end, _line = tok
        if ttype == fstart:
            quote = tstr[-3:] if tstr.endswith(("'''", '"""')) else tstr[-1:]
            in_expr = bool(stack and stack[-1][2])
            if in_expr and any(q == quote for _, q, _ in stack):
                hazards.append(f"L{lineno}: nested f-string reusing quote {quote!r}")
            stack.append((lineno, quote, False))
        elif ttype == fend:
            if stack:
                stack.pop()
        elif stack:
            if ttype == fmid:
                top_ln, top_q, _ = stack[-1]
                stack[-1] = (top_ln, top_q, False)
            elif ttype == tokenize.OP and tstr == "{":
                top_ln, top_q, _ = stack[-1]
                stack[-1] = (top_ln, top_q, True)
            elif ttype == tokenize.OP and tstr == "}":
                top_ln, top_q, _ = stack[-1]
                stack[-1] = (top_ln, top_q, False)
            elif stack[-1][2]:
                if "\\" in tstr:
                    hazards.append(f"L{lineno}: backslash inside f-string expression ({tstr!r})")
                if ttype == tokenize.STRING:
                    outer_quotes = {q for _, q, _ in stack}
                    for q in outer_quotes:
                        if tstr.startswith(q) or (
                            len(q) == 1
                            and tstr.lstrip("rRuUbBfF").startswith(q)
                        ):
                            hazards.append(
                                f"L{lineno}: f-string expression reuses quote {q!r} in {tstr!r}"
                            )
                            break
    return hazards


def test_r_bd_1_bench_worker_releases_definition_box(monkeypatch) -> None:
    """R-BD.1a/2 & R-BD.1b/1: _run_job pops and clears a 1-element definition box
    atomically on normal completion, exception, and pre-cleared empty-box race;
    on_unmount clears _active_box and nulls _active_job[3] while keeping 5-tuple
    unpack and suppressing detached record staging."""
    sheet = ArrayBenchSheet()
    assert hasattr(sheet, "_active_box"), "R-BD.1a requires tracked _active_box on ArrayBenchSheet"
    assert sheet._active_box is None

    defn = _make_def(
        name="ARR_BD1",
        char_type="VAL_BLK",
        kind="array",
        byte_length=4,
        datatype="UBYTE",
        shape=(4,),
        element_count=4,
    )
    row = SheetRow(
        name="ARR_BD1",
        definition=defn,
        kind="array",
        current=None,
        staged=None,
        is_staged=False,
        image={0x1000: 1, 0x1001: 2, 0x1002: 3, 0x1003: 4},
        overlay=StagedOverlay({0x1000: 1, 0x1001: 2, 0x1002: 3, 0x1003: 4}, ()),
    )
    sheet.rows = [row]
    sheet._image = row.image
    sheet.a2l_data = {}

    # 1) Verify _start_next wraps definition in a 1-element list box stored on _active_box
    captured_args: list[tuple] = []
    monkeypatch.setattr(sheet, "_run_job", lambda *args: captured_args.append(args))
    sheet._page = [("summary", "ARR_BD1")]
    sheet._start_next()
    assert len(captured_args) == 1
    dispatched_box = captured_args[0][3]
    assert isinstance(dispatched_box, list) and dispatched_box == [defn], dispatched_box
    assert sheet._active_box is dispatched_box
    assert isinstance(sheet._active_job, tuple) and len(sheet._active_job) == 5

    # 2) Verify on_unmount clears _active_box and strips ONLY _active_job[3] preserving 5-tuple
    sheet.on_unmount()
    assert dispatched_box == [], "on_unmount must clear _active_box so cancelled Worker._work drops Definition"
    assert sheet._active_box is None
    assert isinstance(sheet._active_job, tuple) and len(sheet._active_job) == 5
    kind, name, _tok, stripped_def, _edit = sheet._active_job
    assert (kind, name) == ("summary", "ARR_BD1")
    assert stripped_def is None, "on_unmount must strip Definition at _active_job[3]"

    # 3) Verify _job_done refuses to post RecordStageRequested when running[3] is None
    posted: list = []
    monkeypatch.setattr(sheet, "post_message", lambda msg: posted.append(msg))
    sheet._active_job = ("record", "ARR_BD1", 0, None, ((0,), "5"))
    sheet._active_box = [defn]
    sheet._job_done("record", "ARR_BD1", sheet.generation, object(), {})
    assert posted == [], "stripped/unmounted record completion must never post RecordStageRequested"
    assert sheet._active_box is None

    # 4) Verify unwrapped _run_job body pops/clears box on normal, exception, and empty-box paths
    unwrapped = getattr(ArrayBenchSheet._run_job, "__wrapped__", None)
    assert unwrapped is not None, "ArrayBenchSheet._run_job must remain @work-decorated"
    done_calls: list[tuple] = []

    class _FakeApp:
        def call_from_thread(self, fn, *args):
            done_calls.append((fn, args))

    monkeypatch.setattr(ArrayBenchSheet, "app", property(lambda self: _FakeApp()))

    # 4a) Normal completion clears box
    import s19_app.tui.screens_directionb.patch_editor.bench_sheet as bs_mod
    monkeypatch.setattr(
        bs_mod,
        "decode_values",
        lambda d, a2l, img: bs_mod.Refusal("synthetic"),
    )
    box_ok = [defn]
    unwrapped(sheet, "summary", "ARR_BD1", 0, box_ok, (), None)
    assert box_ok == [], "normal _run_job exit must leave definition_box empty"
    assert len(done_calls) == 1

    # 4b) Exception inside decode still clears box in finally
    def _boom(*_a, **_k):
        raise RuntimeError("boom")

    monkeypatch.setattr(bs_mod, "decode_values", _boom)
    box_err = [defn]
    unwrapped(sheet, "summary", "ARR_BD1", 0, box_err, (), None)
    assert box_err == [], "exception path must still clear definition_box in finally"
    assert len(done_calls) == 2 and done_calls[-1][1][3] is None

    # 4c) Pre-cleared empty box (TOCTOU race with UI-thread clear) never raises IndexError/UnboundLocalError
    box_empty: list = []
    unwrapped(sheet, "summary", "ARR_BD1", 0, box_empty, (), None)
    assert box_empty == []
    assert len(done_calls) == 3 and done_calls[-1][1][3] is None and done_calls[-1][1][4] == {}


def test_r_bd_2_zero_read_missing_length_and_positive_span_lead_trail() -> None:
    """R-BD.2a/2 & R-BD.2b/1: four_base_for_row performs 0 reads for missing/0/negative
    byte_length (both scalar and bench paths), clamps negative byte_length to 0, and
    preserves exact 2-byte lead/trail reads when byte_length > 0."""
    mem = {
        0x0FFE: 0x11,
        0x0FFF: 0x22,
        0x1000: 0x33,
        0x1001: 0x44,
        0x1002: 0x55,
        0x1003: 0x66,
        0x1004: 0x77,
        0x1005: 0x88,
    }

    # Scalar path: byte_length None, 0, -4 -> 0 reads and clamped span == 0
    for bad_len in (None, 0, -4):
        img_spy = _ReadSpy(mem)
        ovl_spy = _ReadSpy(mem)
        defn = _make_def(address=0x1000, byte_length=bad_len)
        row = SheetRow(
            name=defn.name,
            definition=defn,
            kind="number",
            current=None,
            staged=None,
            is_staged=False,
            image=img_spy,
            overlay=ovl_spy,
        )
        pair = four_base_for_row(row, None, None)
        assert img_spy.calls == [], (bad_len, img_spy.calls)
        assert ovl_spy.calls == [], (bad_len, ovl_spy.calls)
        assert pair.before_bytes == ()
        assert pair.after_bytes == ()
        assert pair.lead_bytes == ()
        assert pair.trail_bytes == ()
        assert pair.byte_length == 0
        assert "-4" not in pair.delta_note

    # Bench path: byte_length None, 0, -4 -> 0 reads on image/overlay
    for bad_len in (None, 0, -4):
        img_spy = _ReadSpy(mem)
        ovl_spy = _ReadSpy(mem)
        defn = _make_def(
            name="BLK_BAD",
            char_type="VAL_BLK",
            kind="array",
            address=0x1000,
            byte_length=bad_len,
            datatype="UWORD",
            shape=(2,),
            element_count=2,
        )
        row = SheetRow(
            name=defn.name,
            definition=defn,
            kind="array",
            current=None,
            staged=None,
            is_staged=False,
            image=img_spy,
            overlay=ovl_spy,
        )
        state = BenchState(values=BenchValues(array("d", [1.0, 2.0]), None, frozenset()))
        pair = four_base_for_row(row, None, state)
        assert img_spy.calls == [], (bad_len, img_spy.calls)
        assert ovl_spy.calls == [], (bad_len, ovl_spy.calls)
        assert pair.lead_bytes == ()
        assert pair.trail_bytes == ()

    # Bench path: undecoded/refused bench state (values=None) -> 0 reads even if byte_length > 0
    img_undec = _ReadSpy(mem)
    ovl_undec = _ReadSpy(mem)
    defn_undec = _make_def(
        name="BLK_UNDEC",
        char_type="VAL_BLK",
        kind="array",
        address=0x1000,
        byte_length=4,
        datatype="UBYTE",
        shape=(4,),
        element_count=4,
    )
    row_undec = SheetRow(
        name=defn_undec.name,
        definition=defn_undec,
        kind="array",
        current=None,
        staged=None,
        is_staged=False,
        image=img_undec,
        overlay=ovl_undec,
    )
    pair_undec = four_base_for_row(row_undec, None, BenchState(values=None))
    assert img_undec.calls == [] and ovl_undec.calls == []
    assert pair_undec.lead_bytes == () and pair_undec.trail_bytes == ()

    # Positive control (R-BD.2b): scalar byte_length=4 reads exact lead/before/trail
    img_pos = _ReadSpy(mem)
    defn_pos = _make_def(address=0x1000, byte_length=4)
    row_pos = SheetRow(
        name=defn_pos.name,
        definition=defn_pos,
        kind="number",
        current=None,
        staged=None,
        is_staged=False,
        image=img_pos,
        overlay=StagedOverlay(img_pos, ()),
    )
    pair_pos = four_base_for_row(row_pos, None, None)
    assert pair_pos.lead_bytes == (0x11, 0x22)
    assert pair_pos.before_bytes == (0x33, 0x44, 0x55, 0x66)
    assert pair_pos.trail_bytes == (0x77, 0x88)
    assert pair_pos.byte_length == 4

    # Positive control (R-BD.2b): bench byte_length=4, UWORD (elem_sz=2) reads lead/trail around cursor cell
    img_bpos = _ReadSpy(mem)
    defn_bpos = _make_def(
        name="BLK_OK",
        char_type="VAL_BLK",
        kind="array",
        address=0x1000,
        byte_length=4,
        datatype="UWORD",
        shape=(2,),
        element_count=2,
    )
    row_bpos = SheetRow(
        name=defn_bpos.name,
        definition=defn_bpos,
        kind="array",
        current=None,
        staged=None,
        is_staged=False,
        image=img_bpos,
        overlay=StagedOverlay(img_bpos, ()),
    )
    state_bpos = BenchState(values=BenchValues(array("d", [1.0, 2.0]), None, frozenset()))
    pair_bpos = four_base_for_row(row_bpos, None, state_bpos)
    assert pair_bpos.lead_bytes == (0x11, 0x22)
    assert pair_bpos.trail_bytes == (0x55, 0x66)


def test_r_bd_3_fs_spy_catches_cache_dir_fd_and_ignores_outside_dir_fd(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-BD.3a & R-BD.3b: Definition fixtures are module-scoped (never session);
    _FsSpy catches main-thread dir_fd ops inside cache base, ignores outside
    dir_fd/fdopen ops even across FD reuse, and supports stacked spies cleanly."""
    # R-BD.3a: verify fixture scopes in support modules
    from tests.support import b103_inc8_s1, b103_inc8_s2

    for mod, names in (
        (b103_inc8_s1, ("defc", "v171")),
        (b103_inc8_s2, ("defc", "v171", "softa_page")),
    ):
        for fname in names:
            fn = getattr(mod, fname)
            marker = getattr(fn, "_fixture_function_marker", None) or getattr(
                fn, "_pytestfixturefunction", None
            )
            assert marker is not None and marker.scope == "module", (
                f"{mod.__name__}.{fname} must have scope='module', got {getattr(marker, 'scope', None)!r}"
            )

    if os.name != "posix":
        pytest.skip("dir_fd descriptor test is POSIX-only")

    from tests.test_p279_i3_cache_load import _FsSpy

    cache_base = tmp_path / "cache_base"
    outside_dir = tmp_path / "outside_state"
    cache_base.mkdir()
    outside_dir.mkdir()
    (cache_base / "entry.bin").write_bytes(b"ok")

    main_tid = threading.get_ident()

    # 1) Positive control (M3b) + stacked _FsSpy deadlock check: cache dir_fd ops ARE captured
    spy_outer = _FsSpy(monkeypatch, cache_base)
    spy_inner = _FsSpy(monkeypatch, cache_base)
    cache_dfd = os.open(cache_base, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.stat("entry.bin", dir_fd=cache_dfd)
        cfd = os.open("entry.bin", os.O_RDONLY, dir_fd=cache_dfd)
        os.close(cfd)
    finally:
        os.close(cache_dfd)

    assert main_tid in spy_outer.threads()
    assert main_tid in spy_inner.threads()
    assert {"open", "stat"} <= spy_inner.labels()

    # 2) Negative control + FD-reuse check: outside dir_fd & os.fdopen AFTER closing cache FD are ignored
    spy_outer.events.clear()
    spy_inner.events.clear()
    out_dfd = os.open(outside_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        ofd = os.open("recent.tmp", os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600, dir_fd=out_dfd)
        with os.fdopen(ofd, "wb") as handle:
            handle.write(b"{}")
        os.replace("recent.tmp", "recent.json", src_dir_fd=out_dfd, dst_dir_fd=out_dfd)
        os.stat("recent.json", dir_fd=out_dfd)
    finally:
        os.close(out_dfd)

    assert spy_outer.events == [], f"outside dir_fd leaked into outer _FsSpy: {spy_outer.events}"
    assert spy_inner.events == [], f"outside dir_fd leaked into inner _FsSpy: {spy_inner.events}"


def test_r_bd_4_static_hygiene_and_py311_ast() -> None:
    """R-BD.4/1: Python 3.11 AST + zero PEP 701 hazards on all Inc 1 files,
    C-7 purity on patch_four_base.py, pure LF on runtime source files, and
    s19_app/tui/styles.tcss preserves 81eb6c201 as an append-only prefix."""
    for rel in INC1_RUNTIME_FILES + INC1_TEST_FILES:
        path = REPO_ROOT / rel
        src = path.read_text(encoding="utf-8")
        ast.parse(src, filename=rel, feature_version=(3, 11))
        hazards = _pep701_fstring_hazards(src)
        assert hazards == [], f"Python 3.11 PEP 701 hazard(s) in {rel}: {hazards}"

    # C-7 purity on patch_four_base.py: zero textual imports
    pfb_tree = ast.parse((REPO_ROOT / "s19_app/tui/patch_four_base.py").read_text(encoding="utf-8"))
    for node in ast.walk(pfb_tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                assert not alias.name.startswith("textual"), f"C-7 violation: import {alias.name}"
        elif isinstance(node, ast.ImportFrom) and node.module:
            assert not node.module.startswith("textual"), f"C-7 violation: from {node.module}"

    # Pure LF on both modified runtime source files (POSIX working tree; git blob everywhere)
    if sys.platform != "win32":
        for rel in INC1_RUNTIME_FILES:
            raw = (REPO_ROOT / rel).read_bytes()
            assert b"\n" in raw and b"\r" not in raw, f"Expected pure LF on {rel}"

    # styles.tcss lines 1..5510 remain byte-identical to Batch D base 81eb6c201
    # (Batch D Inc 2 named supersession R-E3-1: append-only tail with zero 6-hex literals)
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", "81eb6c201:s19_app/tui/styles.tcss"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.fail(f"git show 81eb6c201:s19_app/tui/styles.tcss failed: {proc.stderr.decode(errors='replace')}")
    current_tcss = (REPO_ROOT / "s19_app/tui/styles.tcss").read_bytes().replace(b"\r\n", b"\n")
    base_tcss = proc.stdout.replace(b"\r\n", b"\n")
    assert current_tcss.startswith(base_tcss), (
        "s19_app/tui/styles.tcss lines 1..5510 must remain byte-identical to 81eb6c201"
    )
    appended_tcss = current_tcss[len(base_tcss) :].decode("utf-8")
    assert re.search(r"#[0-9a-fA-F]{6}\b", appended_tcss) is None, (
        f"Raw 6-hex literal in styles.tcss tail appended after 81eb6c201: {appended_tcss!r}"
    )
