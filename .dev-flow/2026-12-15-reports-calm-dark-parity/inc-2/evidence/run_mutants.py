"""Mutant runner for inc-2 (derived from dev-flow scripts/mutant_runner_template.py)."""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "--tb=line",
    "-p",
    "no:cacheprovider",
    "tests/test_diff_report_service.py",
    "tests/test_before_after_report.py",
    "tests/test_batch_e_inc4_check_reports.py",
    "-k",
    "r_rpt_theme",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-RPT-THEME.12/1",
        "tui/services/diff_report_service.py",
        '        render_stacked_bar_svg(\n'
        '            [\n'
        '                BarSegment("Changed", ch_b, "svg-warn"),\n'
        '                BarSegment("Only in A", oa_b, "svg-err"),\n'
        '                BarSegment("Only in B", ob_b, "svg-info"),\n'
        '            ],\n'
        '            total_label=f"{total_b} B across {total_r} runs",\n'
        '            aria_label="Diff byte breakdown",\n'
        '        ),\n',
        '        "",\n',
    ),
    (
        "R-RPT-THEME.12/2",
        "tui/services/diff_report_service.py",
        '    toc_items: List[Tuple[str, str]] = []\n',
        '    toc_items: List[Tuple[str, str]] = [("filter", "Report filter applied")] if report_filter is not None else []\n',
    ),
    (
        "R-RPT-THEME.13/1",
        "tui/services/diff_report_service.py",
        '        + _pane(mem_map_b, mem_map_a, top_b, "byte-add")\n',
        '        + _pane(mem_map_b, mem_map_a, top_b, "byte-del")\n',
    ),
    (
        "R-RPT-THEME.13/2",
        "tui/services/diff_report_service.py",
        '            escaped_body = escape_html(body, preserve_newlines=True)\n',
        '            escaped_body = escape_html(body)\n',
    ),
    (
        "R-RPT-THEME.14/1",
        "tui/services/diff_report_service.py",
        '    if phys_a is not None or phys_b is not None:\n',
        '    if False and (phys_a is not None or phys_b is not None):\n',
    ),
    (
        "R-RPT-THEME.14/2",
        "tui/services/diff_report_service.py",
        '        pct = (delta / abs(val_a)) * 100.0\n',
        '        pct = (delta / val_a) * 100.0\n',
    ),
    (
        "R-RPT-THEME.14/3",
        "tui/services/diff_report_service.py",
        '        if stripped.startswith("Text:"):\n            break\n',
        '        if False and stripped.startswith("Text:"):\n            break\n',
    ),
    (
        "R-RPT-THEME.14/4",
        "tui/services/diff_report_service.py",
        '    if "TAB_VERB" in str(a2l_summary or ""):\n        return "—"\n',
        '    if False and "TAB_VERB" in str(a2l_summary or ""):\n        return "—"\n',
    ),
    (
        "R-RPT-THEME.15",
        "tui/services/before_after_service.py",
        '    if a2l_data is not None:\n        kwargs["a2l_data"] = a2l_data\n',
        '    if False and a2l_data is not None:\n        kwargs["a2l_data"] = a2l_data\n',
    ),
    (
        "R-RPT-THEME.16/1",
        "tui/services/check_report_service.py",
        '    body_parts.append(\n'
        '        render_stacked_bar_svg(\n'
        '            [\n'
        '                BarSegment("Passed", passed, "svg-ok"),\n'
        '                BarSegment("Failed", failed, "svg-err"),\n'
        '                BarSegment("Uncheckable", uncheckable, "svg-warn"),\n'
        '            ],\n'
        '            total_label=f"{total} checks",\n'
        '            aria_label="Check verdict breakdown",\n'
        '        )\n'
        '    )\n',
        '    pass\n',
    ),
    (
        "R-RPT-THEME.16/2",
        "tui/services/check_report_service.py",
        '    if result.run_blocked_reason:\n        body_parts.append(\n            render_callout(\n',
        '    if False and result.run_blocked_reason:\n        body_parts.append(\n            render_callout(\n',
    ),
    (
        "R-RPT-THEME.17/1",
        "tui/services/check_report_service.py",
        '                    open_by_default=(verdict != "pass"),\n',
        '                    open_by_default=True,\n',
    ),
    (
        "R-RPT-THEME.17/2",
        "tui/services/check_report_service.py",
        '    return v if v in ("pass", "fail", "uncheckable") else "uncheckable"\n',
        '    return v\n',
    ),
    (
        "R-RPT-THEME.18",
        "tui/services/diff_report_service.py",
        '    ts_str = format_report_utc(generated_at)\n',
        '    ts_str = generated_at.isoformat()\n',
    ),
    (
        "R-RPT-THEME.19",
        "tui/services/check_report_service.py",
        'def _norm_check_verdict(raw: object) -> str:\n',
        '# mutant retired literal: #0f131a\ndef _norm_check_verdict(raw: object) -> str:\n',
    ),
]


def _isolated_env(scratch: str, work: str) -> dict[str, str]:
    env = dict(os.environ)
    for key in ("NO_COLOR", "S19_TEST_SHARD", "CI"):
        env.pop(key, None)
    env["HOME"] = scratch
    for sub, var in (
        ("st", "XDG_STATE_HOME"),
        ("cf", "XDG_CONFIG_HOME"),
        ("dt", "XDG_DATA_HOME"),
        ("ca", "XDG_CACHE_HOME"),
    ):
        d = os.path.join(scratch, sub)
        os.makedirs(d, exist_ok=True)
        env[var] = d
    env["DISPLAY"] = ""
    env["WAYLAND_DISPLAY"] = ""
    env["PYTHONPATH"] = work
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def validate(root: str) -> list[str]:
    bad: list[str] = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (found {text.count(old)})")
    return bad


def _copy_slice(root: str, work: str) -> None:
    os.makedirs(work, exist_ok=True)
    for name in ("pyproject.toml",):
        src = os.path.join(root, name)
        if os.path.isfile(src):
            shutil.copy2(src, os.path.join(work, name))
    for folder in ("s19_app", "tests", "tools"):
        src = os.path.join(root, folder)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(work, folder), ignore=shutil.ignore_patterns("__pycache__"))


def scratch_run(root: str, edit=None) -> tuple[int, str]:
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        scratch = os.path.join(tmp, "home")
        os.makedirs(scratch, exist_ok=True)
        _copy_slice(root, work)
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            env=_isolated_env(scratch, work),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    text = (run.stdout + run.stderr).strip()
    home = os.path.expanduser("~")
    if home:
        text = text.replace(home, "~")
    lines = text.splitlines()
    last = lines[-1] if lines else "no output"
    return run.returncode, last


def baseline(root: str) -> str:
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root: str, anchor: tuple[str, str, str, str]) -> tuple[str, str]:
    _name, rel, old, new = anchor

    def mutate(work: str) -> None:
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def unknown_names(path: str) -> list[str]:
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


def write(path: str, root: str, rerun: bool) -> int:
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 1:
        print("usage: run_mutants.py <batch>/<inc>/evidence/mutants.txt", file=sys.stderr)
        return 2
    rerun = os.path.isfile(args[0]) and os.path.getsize(args[0]) > 0
    bad = validate(os.getcwd()) + (unknown_names(args[0]) if rerun else [])
    if bad:
        print("\n".join(bad), file=sys.stderr)
        return 2
    why = baseline(os.getcwd())
    if why:
        print(f"the tests do not pass on the unmutated copy: fix the test command ({why})", file=sys.stderr)
        return 2
    return write(args[0], os.getcwd(), rerun)


if __name__ == "__main__":
    sys.exit(main())
