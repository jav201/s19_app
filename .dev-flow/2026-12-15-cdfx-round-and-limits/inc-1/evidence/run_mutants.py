"""Mutant runner for CDFX inc-1 (derived from dev-flow scripts/mutant_runner_template.py)."""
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
    "tests/test_b103_a2l_definition.py",
    "-k",
    "175_1 or 176_1 or 176_2 or 177_1 or 178_1",
]
TIMEOUT = 120

TARGET = "s19_app/tui/a2l_definition.py"

ANCHORS = [
    (
        "R-A2L-DEF.175/1",
        TARGET,
        "_LIMIT_REL_TOL = 1e-12\n",
        "_LIMIT_REL_TOL = 0.0\n",
    ),
    (
        "R-A2L-DEF.175/2",
        TARGET,
        "    abs_tol = _limit_zero_abs_tol(definition) if float_tol else 0.0\n",
        "    abs_tol = 0.0\n",
    ),
    (
        "R-A2L-DEF.175/3",
        TARGET,
        "        definition.kind != \"enum\"\n        and definition.conversion_type != \"TAB_VERB\"\n",
        "        True\n",
    ),
    (
        "R-A2L-DEF.176/1",
        TARGET,
        "    if (\n        round_to_nearest\n        and definition.kind == \"number\"\n        and definition.datatype in _COUNT_DATATYPES\n    ):\n",
        "    if False:\n",
    ),
    (
        "R-A2L-DEF.176/2",
        TARGET,
        "_MAX_ROUNDING_NOTICES = 10\n",
        "_MAX_ROUNDING_NOTICES = 1000\n",
    ),
    (
        "R-A2L-DEF.176/3",
        TARGET,
        "        return encode_definition(\n            definition,\n            a2l_data,\n            ordered[0][1],\n            image,\n            round_to_nearest=round_to_nearest,\n        )\n",
        "        return encode_definition(\n            definition,\n            a2l_data,\n            ordered[0][1],\n            image,\n            round_to_nearest=False,\n        )\n",
    ),
    (
        "R-A2L-DEF.177/1",
        TARGET,
        "        if round_to_nearest and (was_raw_rounded or precision_mismatch) and not round_notices:\n",
        "        if round_to_nearest and was_raw_rounded and not round_notices:\n",
    ),
    (
        "R-A2L-DEF.177/2",
        TARGET,
        "                if definition.datatype in _COUNT_DATATYPES and (\n                    exact == exact.to_integral_value()\n                    or abs(exact - Decimal(int(p))) > Decimal(\"0.5\")\n                ):\n                    exact_int_loss = True\n",
        "                if False:\n                    exact_int_loss = True\n",
    ),
    (
        "R-A2L-DEF.177/3",
        TARGET,
        "        if not limit_notices and isinstance(written_outcome, str):\n",
        "        if not (limit_notices or round_notices) and isinstance(written_outcome, str):\n",
    ),
    (
        "R-A2L-DEF.178/1",
        TARGET,
        "    if definition.extended_limits is not None:\n        extended = definition.extended_limits\n",
        "    if definition.extended_limits is not None and (definition.limits.lower is not None or definition.limits.upper is not None):\n        extended = definition.extended_limits\n",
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
    for folder in ("s19_app", "tests", "tools"):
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
    reason = next((ln.strip() for ln in lines if "AssertionError" in ln), "")
    detail = f"{last} | {reason}" if reason else last
    return run.returncode, detail


def baseline(root):
    try:
        code, last = scratch_run(root, TEST_ARGV)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    name, rel, old, new = anchor

    def mutate(work):
        path = os.path.join(work, PACKAGE, rel)
        text = open(path, encoding="utf-8").read()
        open(path, "w", encoding="utf-8", newline="\n").write(text.replace(old, new, 1))

    try:
        code, last = scratch_run(root, TEST_ARGV, mutate)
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
