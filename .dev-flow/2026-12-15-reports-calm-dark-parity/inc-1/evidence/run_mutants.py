"""Mutant runner for inc-1 (derived from dev-flow scripts/mutant_runner_template.py)."""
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
    "tests/test_report_markup_safety.py",
    "-k",
    "r_rpt_theme",
]
TIMEOUT = 120

ANCHORS = [
    (
        "R-RPT-THEME.1",
        "tui/services/report_style.py",
        "import unicodedata\n",
        "import logging\nimport unicodedata\n",
    ),
    (
        "R-RPT-THEME.2",
        "tui/services/report_style.py",
        '    + "@media print {\\n"\n    + ":root{" + _PRINT_FULL_IMPORTANT + "}\\n"\n',
        '    + "@media print {\\n"\n    + ":root{}\\n"\n',
    ),
    (
        "R-RPT-THEME.3",
        "tui/services/report_style.py",
        "    if light_default:\n",
        "    if False and light_default:\n",
    ),
    (
        "R-RPT-THEME.4",
        "tui/services/report_style.py",
        "    return dt.strftime(REPORT_BODY_UTC_FORMAT)\n",
        "    return dt.isoformat()\n",
    ),
    (
        "R-RPT-THEME.5/1",
        "tui/services/report_style.py",
        "    return html.escape(cleaned, quote=True)\n",
        "    return cleaned\n",
    ),
    (
        "R-RPT-THEME.5/2",
        "tui/services/report_style.py",
        "    text = _decode_css_ascii_escapes(text)\n",
        "    # mutant: skip CSS ASCII escape decoding\n",
    ),
    (
        "R-RPT-THEME.6",
        "tui/services/report_style.py",
        '    return f"sec-{slug}" if slug else "sec-item"\n',
        "    return raw\n",
    ),
    (
        "R-RPT-THEME.7/1",
        "tui/services/report_style.py",
        '        cls = seg.css_class if seg.css_class in VALID_SVG_BAR_CLASSES else "svg-muted-bar"\n',
        "        cls = seg.css_class\n",
    ),
    (
        "R-RPT-THEME.7/2",
        "tui/services/report_style.py",
        '        dot_cls = "svg-dot-err" if (under or over) else "svg-dot-ok"\n',
        '        dot_cls = "svg-dot-ok"\n',
    ),
    (
        "R-RPT-THEME.8",
        "tui/services/report_style.py",
        '                    if fd > 0:\n                        cls = "hm-pos2" if ratio >= 0.5 else "hm-pos1"\n                    else:\n                        cls = "hm-neg2" if ratio >= 0.5 else "hm-neg1"\n',
        '                    if fd < 0:\n                        cls = "hm-pos2" if ratio >= 0.5 else "hm-pos1"\n                    else:\n                        cls = "hm-neg2" if ratio >= 0.5 else "hm-neg1"\n',
    ),
    (
        "R-RPT-THEME.9",
        "tui/services/report_style.py",
        '_NON_STATUS_RE = re.compile(r"[^a-z0-9_-]+")\n',
        '_NON_STATUS_RE = re.compile(r"[^a-z0-9-]+")\n',
    ),
    (
        "R-RPT-THEME.10",
        "tui/services/report_style.py",
        "--svg-rail:#3a4a70;",
        "--svg-rail:#123456;",
    ),
    (
        "R-RPT-THEME.11",
        "tui/services/report_style.py",
        '    base_css = REPORT_MINIMAL_CSS if compact_css else REPORT_BASE_CSS\n',
        "    base_css = REPORT_BASE_CSS\n",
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
