"""Batch D Inc 3 acceptance, negative-control, and static-hygiene tests.

Covers R-BD.9a, R-BD.9b, R-BD.10a, R-BD.10b, R-BD.11, and R-BD.12 (US-BD-4):
- U1/U2 CI portability without local-only `tui_audit.py` and under pure-LF
  Linux checkouts (zero hardcoded user-home paths, `.is_file()` before
  `sys.modules`, `_has_single_consistent_eol` rejecting mixed/CR-only EOLs),
- Windows held-clipboard `S19TuiApp` tests acquiring/releasing `_hold_clipboard`
  inside `_drive()` with bounded polling and strict warning-severity checks,
- Top-level ref-scoped `concurrency` cancellation in `tui-ci.yml` and
  `clipboard-windows.yml` parsed strictly with Python stdlib (no `PyYAML`),
- Python 3.11 AST + zero PEP 701 hazards, single consistent EOLs across all 9
  test files + 2 workflow files, `styles.tcss` append-only prefix vs `81eb6c201`,
  and local `tui_lint --strict` cleanliness.
"""

from __future__ import annotations

import ast
import io
import re
import subprocess
import sys
import tokenize
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
BASE_STYLES_COMMIT = "81eb6c201"
STYLES_PATH = REPO_ROOT / "s19_app/tui/styles.tcss"

WORKFLOW_FILES = (
    ".github/workflows/tui-ci.yml",
    ".github/workflows/clipboard-windows.yml",
)

INC3_TEST_FILES = (
    "tests/test_batch_d_inc3_hardening.py",
    "tests/test_id_registry.py",
    "tests/test_u1_inc2_focus_chrome.py",
    "tests/test_u2_inc2_linux_recents.py",
    "tests/test_u2_inc3_patch_empty_hints.py",
    "tests/test_u2_inc4_static_gates_part1.py",
    "tests/test_u2_inc5_static_gates_part2.py",
    "tests/test_u2_inc6_static_gates_zero.py",
    "tests/test_b103_clipboard_windows.py",
)

HELD_CLIPBOARD_S19_TESTS = (
    "test_r_tui_043_10_2_1_2_held_clipboard_paste_ends_within_2_5",
    "test_r_tui_043_6_2_held_clipboard_pastes_app_clipboard",
    "test_r_tui_043_12_2_held_clipboard_logs_warning",
    "test_r_paste_9_2_held_clipboard_write_warning",
    "test_r_paste_13_1_2_held_clipboard_copy_ends_within_2_5",
    "test_r_paste_28_1_2_held_right_click_copy_ends_within_2_5",
    "test_r_paste_32_1_2_held_right_click_paste_ends_within_2_5",
    "test_r_tui_043_12_3_win_right_click_held_logs_warning",
    "test_r_paste_10_2_win_right_click_copy_logs_warning",
)

HARDCODED_HOME_RE = re.compile(
    r"/home/(?!runner/)[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|[A-Za-z]:\\{1,2}Users\\{1,2}"
)


def _pep701_fstring_hazards(src: str) -> list[str]:
    """Detect Python 3.12+ PEP 701 f-string syntax invalid on Python 3.11."""
    fstring_start = getattr(tokenize, "FSTRING_START", None)
    fstring_end = getattr(tokenize, "FSTRING_END", None)
    if fstring_start is None or fstring_end is None:
        return []

    hazards: list[str] = []
    stack: list[list] = []
    for tt, s, (line, _col), _, _ in tokenize.generate_tokens(io.StringIO(src).readline):
        if tt == fstring_start:
            inner_q = s.lstrip("fFrRuUbB")
            if stack and stack[-1][1] > 0:
                outer_q = stack[-1][0]
                if inner_q == outer_q:
                    hazards.append(f"L{line}: nested f-string reuses outer quote {outer_q!r}")
            stack.append([inner_q, 0])
        elif tt == fstring_end:
            if stack:
                stack.pop()
        elif stack:
            if tt == tokenize.OP and s == "{":
                stack[-1][1] += 1
            elif tt == tokenize.OP and s == "}":
                stack[-1][1] = max(0, stack[-1][1] - 1)
            elif stack[-1][1] > 0:
                if tt == tokenize.STRING:
                    outer_q = stack[-1][0]
                    inner_q = s.lstrip("fFrRuUbB")
                    if inner_q.startswith(outer_q):
                        hazards.append(f"L{line}: f-string expr reuses outer quote {outer_q!r}: {s!r}")
                    if "\\" in s:
                        hazards.append(f"L{line}: backslash inside f-string expr: {s!r}")
                elif tt == tokenize.COMMENT:
                    hazards.append(f"L{line}: comment inside f-string expr")
                elif tt in (tokenize.NL, tokenize.NEWLINE):
                    hazards.append(f"L{line}: newline inside f-string expr")
    return hazards


def _has_single_consistent_eol(raw: bytes) -> bool:
    """True when ``raw`` uses either pure CRLF or pure LF (zero mixed/CR-only endings)."""
    crlf_count = raw.count(b"\r\n")
    bare_lf_count = raw.count(b"\n") - crlf_count
    bare_cr_count = raw.count(b"\r") - crlf_count
    if bare_cr_count > 0:
        return False
    return (crlf_count > 0) ^ (bare_lf_count > 0)


def _extract_top_level_block(text: str, key: str) -> tuple[int, list[str]]:
    """Stdlib-only extractor for a column-0 YAML block (no PyYAML)."""
    lines = text.replace("\r\n", "\n").splitlines()
    start = -1
    for idx, line in enumerate(lines):
        if line == f"{key}:" or line.startswith(f"{key}: "):
            start = idx
            break
    if start < 0:
        return -1, []
    body: list[str] = []
    for line in lines[start + 1 :]:
        if line and not line[0].isspace() and not line.startswith("#"):
            break
        body.append(line)
    return start, body


def _direct_calls(node: ast.AST, func_name: str, *, skip_nested_defs: bool = False) -> list[ast.Call]:
    """Return Call nodes invoking ``func_name``, optionally skipping nested function defs."""
    found: list[ast.Call] = []

    def _visit(cur: ast.AST) -> None:
        if (
            isinstance(cur, ast.Call)
            and isinstance(cur.func, ast.Name)
            and cur.func.id == func_name
        ):
            found.append(cur)
        for child in ast.iter_child_nodes(cur):
            if skip_nested_defs and isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue
            _visit(child)

    _visit(node)
    return found


def test_r_bd_9_u1_u2_ci_portability_without_local_tools_and_pure_lf(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """R-BD.9a/1 & R-BD.9b/1: U1/U2 tests contain zero hardcoded user-home
    paths, return `None` from `_load_tui_audit()` before `sys.modules` when
    optional `tui_audit.py` is absent while still running live behavioral
    assertions, and validate single consistent EOLs across pure-LF/pure-CRLF
    while rejecting mixed or CR-only files."""
    u1_inc2_path = REPO_ROOT / "tests/test_u1_inc2_focus_chrome.py"
    u1_inc2_src = u1_inc2_path.read_text(encoding="utf-8")
    assert HARDCODED_HOME_RE.search(u1_inc2_src) is None, (
        "Hardcoded user-home path remains in tests/test_u1_inc2_focus_chrome.py"
    )
    assert "Path.home()" in u1_inc2_src, "test_u1_inc2_focus_chrome.py must use Path.home()"

    import tests.test_u1_inc2_focus_chrome as u1_inc2_mod
    import tests.test_u2_inc2_linux_recents as u2_inc2_mod
    import tests.test_u2_inc3_patch_empty_hints as u2_inc3_mod
    import tests.test_u2_inc4_static_gates_part1 as u2_inc4_mod
    import tests.test_u2_inc5_static_gates_part2 as u2_inc5_mod
    import tests.test_u2_inc6_static_gates_zero as u2_inc6_mod

    # Warm any local module cache first, then prove missing path STILL returns None (R-E3-4).
    assert hasattr(u1_inc2_mod, "_load_tui_audit"), "test_u1_inc2 must define _load_tui_audit()"
    _ = u1_inc2_mod._load_tui_audit()
    _ = u2_inc3_mod._load_tui_audit()

    missing_dir = tmp_path / "no_local_tui_scripts"
    monkeypatch.setattr(u1_inc2_mod, "_TUI_AUDIT_DIR", missing_dir)
    monkeypatch.setattr(u2_inc3_mod, "TUI_AUDIT", missing_dir / "tui_audit.py")
    assert u1_inc2_mod._load_tui_audit() is None, (
        "u1_inc2._load_tui_audit() leaked cached module instead of returning None"
    )
    assert u2_inc3_mod._load_tui_audit() is None, (
        "u2_inc3._load_tui_audit() leaked cached module instead of returning None"
    )

    # Live behavioral test executes cleanly with tui_audit absent (non-vacuous CI simulation).
    u2_inc3_mod.test_r_u2_15_patch_v2_phys_placeholder_syncs_preserving_r_pe_def_39()

    # Non-vacuous mac_hint assertion in test_r_u2_17 (R-E3-9).
    u2_inc3_src = (REPO_ROOT / "tests/test_u2_inc3_patch_empty_hints.py").read_text(encoding="utf-8")
    assert '"No MAC loaded"' in u2_inc3_src or "'No MAC loaded'" in u2_inc3_src

    # Platform guard on _has_pure_lf in U2 Inc 4 & Inc 6 (R-E3-8).
    for rel in (
        "tests/test_u2_inc4_static_gates_part1.py",
        "tests/test_u2_inc6_static_gates_zero.py",
    ):
        src = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert 'sys.platform != "win32"' in src or "sys.platform != 'win32'" in src, rel

    # R-BD.9b: _has_single_consistent_eol across all 5 U2 modules accepts pure LF & pure CRLF
    # and rejects mixed, CR-only, and empty files.
    pure_lf = tmp_path / "pure_lf.py"
    pure_crlf = tmp_path / "pure_crlf.py"
    mixed = tmp_path / "mixed.py"
    bare_cr = tmp_path / "bare_cr.py"
    empty = tmp_path / "empty.py"
    pure_lf.write_bytes(b"line1\nline2\n")
    pure_crlf.write_bytes(b"line1\r\nline2\r\n")
    mixed.write_bytes(b"line1\r\nline2\n")
    bare_cr.write_bytes(b"line1\rline2\r")
    empty.write_bytes(b"")

    for mod_name, mod in (
        ("u2_inc2", u2_inc2_mod),
        ("u2_inc3", u2_inc3_mod),
        ("u2_inc4", u2_inc4_mod),
        ("u2_inc5", u2_inc5_mod),
        ("u2_inc6", u2_inc6_mod),
    ):
        helper = getattr(mod, "_has_single_consistent_eol", None)
        assert callable(helper), f"{mod_name} missing _has_single_consistent_eol"
        assert helper(pure_lf) is True, f"{mod_name}: pure LF rejected"
        assert helper(pure_crlf) is True, f"{mod_name}: pure CRLF rejected"
        assert helper(mixed) is False, f"{mod_name}: mixed CRLF+LF accepted"
        assert helper(bare_cr) is False, f"{mod_name}: bare CR accepted"
        assert helper(empty) is False, f"{mod_name}: empty file accepted"


def test_r_bd_10_winci_held_clipboard_acquire_and_poll_contract() -> None:
    """R-BD.10a/1 & R-BD.10b/1: All 9 S19TuiApp held-clipboard WinCI tests
    acquire `_hold_clipboard(8.0)` inside `_drive()` with `try...finally:
    _release_clipboard(...)`, poll with bounded deadlines, and match warning
    notices strictly; the WinCI manifest validates (`260` testcases)."""
    win_path = REPO_ROOT / "tests/test_b103_clipboard_windows.py"
    tree = ast.parse(win_path.read_text(encoding="utf-8"))
    funcs = {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.FunctionDef)
    }

    for fn_name in HELD_CLIPBOARD_S19_TESTS:
        assert fn_name in funcs, f"Missing expected WinCI test {fn_name}"
        outer = funcs[fn_name]
        outer_holds = _direct_calls(outer, "_hold_clipboard", skip_nested_defs=True)
        assert outer_holds == [], (
            f"{fn_name}: _hold_clipboard must be acquired inside _drive(), not before S19TuiApp boot"
        )
        drives = [
            n
            for n in outer.body
            if isinstance(n, ast.AsyncFunctionDef) and n.name == "_drive"
        ]
        assert len(drives) == 1, f"{fn_name}: expected single async def _drive"
        drive = drives[0]
        inner_holds = _direct_calls(drive, "_hold_clipboard")
        assert len(inner_holds) >= 1, f"{fn_name}: _drive must acquire _hold_clipboard"
        release_in_finally = any(
            bool(_direct_calls(fin_stmt, "_release_clipboard"))
            for node in ast.walk(drive)
            if isinstance(node, ast.Try)
            for fin_stmt in node.finalbody
        )
        assert release_in_finally, (
            f"{fn_name}: _drive must release clipboard via _release_clipboard in a finally block"
        )

    # R-BD.10b: bounded polling & strict warning-severity checks.
    for fn_name, expected_token in (
        ("test_r_paste_9_2_held_clipboard_write_warning", "warning"),
        ("test_r_paste_10_2_win_right_click_copy_logs_warning", "WARNING"),
    ):
        drive = next(
            n for n in funcs[fn_name].body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_drive"
        )
        whiles = [n for n in ast.walk(drive) if isinstance(n, ast.While)]
        assert whiles, f"{fn_name}: _drive must poll inside a bounded while loop"
        has_token = any(
            isinstance(c, ast.Constant) and c.value == expected_token
            for c in ast.walk(drive)
        )
        assert has_token, f"{fn_name}: _drive must match {expected_token!r} severity"

    drive_6_2 = next(
        n
        for n in funcs["test_r_tui_043_6_2_held_clipboard_pastes_app_clipboard"].body
        if isinstance(n, ast.AsyncFunctionDef) and n.name == "_drive"
    )
    assert _direct_calls(drive_6_2, "_wait_for_box"), (
        "test_r_tui_043_6_2 must poll via _wait_for_box instead of a single pause"
    )

    for fn_name in (
        "test_r_paste_13_1_2_held_clipboard_copy_ends_within_2_5",
        "test_r_paste_28_1_2_held_right_click_copy_ends_within_2_5",
    ):
        drive = next(
            n for n in funcs[fn_name].body if isinstance(n, ast.AsyncFunctionDef) and n.name == "_drive"
        )
        has_warning_filter = any(
            isinstance(c, ast.Constant) and c.value == "warning"
            for c in ast.walk(drive)
        )
        assert has_warning_filter, (
            f"{fn_name}: notice poll must filter severity == 'warning' (non-vacuous)"
        )

    gate_proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "tests/support/b103_winci_gate.py"), "--validate-manifest"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert gate_proc.returncode == 0, gate_proc.stdout + gate_proc.stderr


def test_r_bd_11_ci_workflow_concurrency_and_security_guards() -> None:
    """R-BD.11/1: Both `tui-ci.yml` and `clipboard-windows.yml` declare a
    top-level `concurrency:` block after `permissions:` and before `jobs:`
    keyed on `${{ github.workflow }}-${{ github.ref }}` with
    `cancel-in-progress: true`, parsed strictly with Python stdlib."""
    for rel in WORKFLOW_FILES:
        text = (REPO_ROOT / rel).read_text(encoding="utf-8")
        perm_idx, _ = _extract_top_level_block(text, "permissions")
        conc_idx, conc_body = _extract_top_level_block(text, "concurrency")
        jobs_idx, _ = _extract_top_level_block(text, "jobs")

        assert perm_idx >= 0, f"{rel}: missing top-level permissions:"
        assert conc_idx >= 0, f"{rel}: missing top-level concurrency:"
        assert jobs_idx >= 0, f"{rel}: missing top-level jobs:"
        assert perm_idx < conc_idx < jobs_idx, (
            f"{rel}: concurrency must sit after permissions and before jobs "
            f"(perm={perm_idx}, conc={conc_idx}, jobs={jobs_idx})"
        )

        kv: dict[str, str] = {}
        for raw_line in conc_body:
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            assert ":" in stripped, f"{rel}: malformed concurrency line {raw_line!r}"
            k, v = stripped.split(":", 1)
            kv[k.strip()] = v.strip().strip('"').strip("'")

        assert kv.get("group") == "${{ github.workflow }}-${{ github.ref }}", (rel, kv)
        assert kv.get("cancel-in-progress") == "true", (rel, kv)
        joined_conc = "\n".join(conc_body)
        assert "github.event." not in joined_conc and "github.head_ref" not in joined_conc, rel


def test_r_bd_12_inc3_static_hygiene_and_py311_ast() -> None:
    """R-BD.12/1: All 9 Inc 3 test files pass Python 3.11 AST + 0 PEP 701
    hazards + zero `yaml` imports; single consistent EOLs on all 9 test files
    and both workflow YAML files; `styles.tcss` preserves `81eb6c201` prefix +
    Inc 2 rule with 0 raw hex/`light` tokens; strict `tui_lint` when present."""
    for rel in INC3_TEST_FILES:
        path = REPO_ROOT / rel
        raw = path.read_bytes()
        assert _has_single_consistent_eol(raw), f"Mixed or invalid EOLs in {rel}"
        src = raw.decode("utf-8")
        tree = ast.parse(src, filename=rel, feature_version=(3, 11))
        hazards = _pep701_fstring_hazards(src)
        assert hazards == [], f"Python 3.11 PEP 701 hazard(s) in {rel}: {hazards}"
        if rel == "tests/test_batch_d_inc3_hardening.py":
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    assert all(a.name != "yaml" for a in node.names), "PyYAML not installed on CI"
                elif isinstance(node, ast.ImportFrom):
                    assert (node.module or "").split(".")[0] != "yaml", "PyYAML not installed on CI"

    for rel in WORKFLOW_FILES:
        raw = (REPO_ROOT / rel).read_bytes()
        assert _has_single_consistent_eol(raw), f"Mixed or invalid EOLs in {rel}"

    # styles.tcss preserves merged main @ 81eb6c201 prefix + Inc 2 rule (R-E3-2).
    proc = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "show", f"{BASE_STYLES_COMMIT}:s19_app/tui/styles.tcss"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.fail(
            f"git show {BASE_STYLES_COMMIT}:s19_app/tui/styles.tcss failed: "
            f"{proc.stderr.decode(errors='replace')}"
        )
    base_norm = proc.stdout.decode("utf-8").replace("\r\n", "\n")
    cur_norm = STYLES_PATH.read_text(encoding="utf-8").replace("\r\n", "\n")
    assert cur_norm.startswith(base_norm), (
        f"s19_app/tui/styles.tcss lines 1..5510 drifted from {BASE_STYLES_COMMIT}"
    )
    tail = cur_norm[len(base_norm) :]
    assert "#patch_editor_panel #patch_inspector.-expanded" in tail
    assert re.search(r"#[0-9a-fA-F]{6}\b", tail) is None, tail
    assert re.search(r"\blight\b", tail, re.I) is None, tail

    for lint_candidate in (
        REPO_ROOT / "tools" / "tui_lint.py",
        Path.home() / ".agents" / "skills" / "tui-design" / "scripts" / "tui_lint.py",
    ):
        if lint_candidate.is_file():
            lint_proc = subprocess.run(
                [sys.executable, str(lint_candidate), "--strict", str(REPO_ROOT / "s19_app" / "tui")],
                capture_output=True,
                text=True,
                check=False,
            )
            assert lint_proc.returncode == 0, lint_proc.stdout + lint_proc.stderr
            break
