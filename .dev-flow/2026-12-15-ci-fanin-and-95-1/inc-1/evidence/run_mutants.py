"""Mutant runner for inc-1 (derived from dev-flow scripts/mutant_runner_template.py).

  python3 .dev-flow/2026-12-15-ci-fanin-and-95-1/inc-1/evidence/run_mutants.py \
      .dev-flow/2026-12-15-ci-fanin-and-95-1/inc-1/evidence/mutants.txt
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "."
TEST_ARGV = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "--tb=line",
    "-p",
    "no:cacheprovider",
    "tests/test_suite_hygiene.py",
    "-k",
    "fan_in",
]
TEST_ARGV_95 = [
    sys.executable,
    "-B",
    "-m",
    "pytest",
    "-q",
    "--tb=line",
    "-p",
    "no:cacheprovider",
    "tests/test_b103_inc9b_w.py::test_r_pe_bench_95_1_a_decode_that_ends_inside_the_grace_never_paints_the_cue",
]
TIMEOUT = 120

# (requirement id[/n], file under PACKAGE, text to replace, replacement)
ANCHORS = [
    (
        "R-TST.222/1",
        ".github/workflows/tui-ci.yml",
        "    name: tui-ci done\n",
        "    name: tui-ci-gate\n",
    ),
    (
        "R-TST.222/2",
        ".github/workflows/tui-ci.yml",
        "    if: always()\n    needs: [tui-ci, tui-ci-heavy]\n",
        "    if: success()\n    needs: [tui-ci, tui-ci-heavy]\n",
    ),
    (
        "R-TST.222/3",
        ".github/workflows/tui-ci.yml",
        "    timeout-minutes: 5\n    steps:\n      - name: Require every shard and the heavy job to pass\n",
        "    timeout-minutes: 5\n    continue-on-error: true\n    steps:\n      - name: Require every shard and the heavy job to pass\n",
    ),
    (
        "R-TST.222/4",
        ".github/workflows/tui-ci.yml",
        "    needs: [tui-ci, tui-ci-heavy]\n",
        "    needs: tui-ci\n",
    ),
    (
        "R-TST.223/1",
        ".github/workflows/tui-ci.yml",
        '          if [ "$SHARDS_RESULT" != "success" ]; then\n'
        '            echo "tui-ci shards concluded \'$SHARDS_RESULT\', not all success" >&2\n'
        '            exit 1\n'
        '          fi\n'
        '          case "$HEAVY_RESULT" in\n'
        '            success|skipped) ;;\n'
        '            *)\n'
        '              echo "tui-ci-heavy concluded \'$HEAVY_RESULT\', not success or skipped" >&2\n'
        '              exit 1\n'
        '              ;;\n'
        '          esac\n',
        '          [ "$SHARDS_RESULT" = "success" ] && [ "$HEAVY_RESULT" = "success" ] || [ "$HEAVY_RESULT" = "skipped" ]\n',
    ),
    (
        "R-TST.223/2",
        ".github/workflows/tui-ci.yml",
        "            success|skipped) ;;\n",
        "            success|skipped|failure) ;;\n",
    ),
    (
        "R-PE-BENCH.95/1",
        "s19_app/tui/screens_directionb/patch_editor/bench_sheet.py",
        "BUSY_GRACE_S = 0.2",
        "BUSY_GRACE_S = 0.0",
    ),
]


def _isolated_env(scratch: str, work: str) -> dict:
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


def validate(root):
    bad = []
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
    for folder in (".github", "s19_app", "tests", "tools"):
        src = os.path.join(root, folder)
        if os.path.isdir(src):
            shutil.copytree(src, os.path.join(work, folder), ignore=shutil.ignore_patterns("__pycache__"))


def scratch_run(root, argv, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        scratch = os.path.join(tmp, "home")
        os.makedirs(scratch, exist_ok=True)
        _copy_slice(root, work)
        if edit:
            edit(work)
        run = subprocess.run(
            argv,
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
        text = text.replace(home, "<home>")
    lines = text.splitlines()
    last = lines[-1] if lines else "no output"
    reason = next((ln.strip() for ln in lines if "AssertionError:" in ln), "")
    detail = f"{last} | {reason}" if reason else last
    return run.returncode, detail


def baseline(root):
    for argv in (TEST_ARGV, TEST_ARGV_95):
        try:
            code, last = scratch_run(root, argv)
        except subprocess.TimeoutExpired:
            return f"no verdict within {TIMEOUT} s"
        except OSError as e:
            return f"the test command cannot start: {e.strerror}"
        if code:
            return f"exit {code}: {last}"
    return ""


def run_one(root, anchor):
    name, rel, old, new = anchor
    argv = TEST_ARGV_95 if name.startswith("R-PE-BENCH.95") else TEST_ARGV

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, argv, mutate)
    except subprocess.TimeoutExpired:
        return "TIMEOUT", f"no verdict within {TIMEOUT} s"
    return ("KILLED" if code else "SURVIVED"), last


def unknown_names(path):
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


def write(path, root, rerun):
    lines = [] if rerun else [f"mutant-run: {len(ANCHORS)} mutant(s)"]
    for anchor in ANCHORS:
        verdict, detail = run_one(root, anchor)
        lines += [f"{anchor[0]}: {verdict}", f"    {detail}", ""]
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    with open(path, "a" if rerun else "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    return 0


def main(argv=None):
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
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
