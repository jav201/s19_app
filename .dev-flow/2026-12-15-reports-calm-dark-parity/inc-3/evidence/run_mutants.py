"""Mutant runner for inc-3 (derived from dev-flow scripts/mutant_runner_template.py)."""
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
    "tests/test_mac_compare_service.py",
    "tests/test_a2l_compare_service.py",
    "tests/test_cdfx_service.py",
    "tests/test_full_cal_compare_report.py",
    "-k",
    "r_rpt_theme",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-RPT-THEME.20/1",
        "tui/services/artifact_diff_report_service.py",
        '    return s if s in _VALID_MAC_STATUSES else MAC_STATUS_PARSE_ERROR\n',
        '    return s if s in _VALID_MAC_STATUSES else MAC_STATUS_UNCHANGED\n',
    ),
    (
        "R-RPT-THEME.20/2",
        "tui/services/artifact_diff_report_service.py",
        '            group_id="mac-rows",\n',
        '            group_id="mac-rows-broken",\n',
    ),
    (
        "R-RPT-THEME.21/1",
        "tui/services/artifact_diff_report_service.py",
        '    return s if s in _VALID_A2L_RISKS else A2L_RISK_BREAKING\n',
        '    return s if s in _VALID_A2L_RISKS else A2L_RISK_META\n',
    ),
    (
        "R-RPT-THEME.21/2",
        "tui/services/artifact_diff_report_service.py",
        '            group_id="a2l-rows",\n',
        '            group_id="a2l-rows-broken",\n',
    ),
    (
        "R-RPT-THEME.21/3",
        "tui/services/artifact_diff_report_service.py",
        '    tone = _BLOCK_STATUS_TONE.get(blk.status, "neutral")\n',
        '    tone = "neutral"\n',
    ),
    (
        "R-RPT-THEME.22/1",
        "tui/services/artifact_diff_report_service.py",
        '    return s if s in _VALID_CDFX_STATUSES else CDFX_STATUS_BLOCKED\n',
        '    return s if s in _VALID_CDFX_STATUSES else CDFX_STATUS_READY\n',
    ),
    (
        "R-RPT-THEME.22/2",
        "tui/services/artifact_diff_report_service.py",
        '            group_id="cdfx-items",\n',
        '            group_id="cdfx-items-broken",\n',
    ),
    (
        "R-RPT-THEME.23/1",
        "tui/services/artifact_diff_report_service.py",
        '        open_by_default=(status in (CDFX_STATUS_BLOCKED, CDFX_STATUS_WARNING)),\n',
        '        open_by_default=True,\n',
    ),
    (
        "R-RPT-THEME.23/2",
        "tui/services/artifact_diff_report_service.py",
        '    if (item.category or "").strip().upper() not in _CDFX_SCALAR_CATEGORIES:\n',
        '    if False and (item.category or "").strip().upper() not in _CDFX_SCALAR_CATEGORIES:\n',
    ),
    (
        "R-RPT-THEME.23/3",
        "tui/services/artifact_diff_report_service.py",
        '    if not (1 <= nx <= _CDFX_MAX_HEATMAP_AXIS and 1 <= ny <= _CDFX_MAX_HEATMAP_AXIS):\n',
        '    if False and not (1 <= nx <= _CDFX_MAX_HEATMAP_AXIS and 1 <= ny <= _CDFX_MAX_HEATMAP_AXIS):\n',
    ),
    (
        "R-RPT-THEME.23/4",
        "tui/services/artifact_diff_report_service.py",
        '        if defn.kind != "number":\n',
        '        if False and defn.kind != "number":\n',
    ),
    (
        "R-RPT-THEME.24/1",
        "tui/services/artifact_diff_report_service.py",
        '        extra_css=_H2_EXTRA_CSS,\n        light_default=True,\n',
        '        extra_css=_H2_EXTRA_CSS,\n        light_default=False,\n',
    ),
    (
        "R-RPT-THEME.24/2",
        "tui/services/artifact_diff_report_service.py",
        '        title=f"ECU Calibration Release Dossier — {sa.label} vs {sb.label}",\n',
        '        title=f"ECU Calibration Release Dossier — {escape_html(sa.label)} vs {escape_html(sb.label)}",\n',
    ),
    (
        "R-RPT-THEME.25",
        "tui/services/artifact_diff_report_service.py",
        '    ts_str = format_report_utc(timestamp)\n',
        '    ts_str = timestamp.astimezone(timezone.utc).strftime(REPORT_TIMESTAMP_FORMAT)\n',
    ),
    (
        "R-RPT-THEME.26",
        "tui/services/artifact_diff_report_service.py",
        '_VALID_MAC_STATUSES = frozenset(MAC_STATUS_ORDER)\n',
        '# retired: #98a9c8\n_VALID_MAC_STATUSES = frozenset(MAC_STATUS_ORDER)\n',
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
