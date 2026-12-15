"""Mutant runner for CDFX inc-2 (derived from dev-flow scripts/mutant_runner_template.py)."""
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
    "tests/test_cdfx_service.py",
    "-k",
    "r_cdfx_25 or r_cdfx_26 or r_cdfx_27 or r_cdfx_28",
]
TIMEOUT = 120

SVC = "s19_app/tui/services/cdfx_import_service.py"
A2L_DEF = "s19_app/tui/a2l_definition.py"

ANCHORS = [
    (
        "R-CDFX.25/1",
        SVC,
        "    encoded = encode_definition(\n        encode_def,\n        a2l_data,\n        val_text,\n        working_image,\n        round_to_nearest=True,\n    )\n",
        "    encoded = encode_definition(\n        encode_def,\n        a2l_data,\n        val_text,\n        working_image,\n        round_to_nearest=False,\n    )\n",
    ),
    (
        "R-CDFX.25/2",
        SVC,
        "    encoded = encode_values(\n        encode_def,\n        a2l_data,\n        edit,\n        working_image,\n        round_to_nearest=True,\n    )\n",
        "    encoded = encode_values(\n        encode_def,\n        a2l_data,\n        edit,\n        working_image,\n        round_to_nearest=False,\n    )\n",
    ),
    (
        "R-CDFX.25/3",
        SVC,
        "    phys = decoded.value\n",
        "    phys = decoded.stored\n",
    ),
    (
        "R-CDFX.25/4",
        SVC,
        "    if not (elem_lo or elem_hi) and not active_axes:\n        return\n",
        "    return\n",
    ),
    (
        "R-CDFX.25/5",
        SVC,
        "    check_lo = not warned_sides[0] and limits.lower is not None\n",
        "    check_lo = False\n",
    ),
    (
        "R-CDFX.25/6",
        SVC,
        "    elem_lo = (\n        definition.conversion_type != \"TAB_VERB\"\n        and not elem_warned[0]\n        and elem_limits.lower is not None\n    )\n",
        "    elem_lo = False\n",
    ),
    (
        "R-CDFX.26/1",
        A2L_DEF,
        "        extended_limits=_axis_extended_limits(header),\n",
        "        extended_limits=None,\n",
    ),
    (
        "R-CDFX.26/2",
        SVC,
        "        limits=no_limits if relax_self else definition.limits,\n        axes=relaxed_axes,\n",
        "        limits=no_limits if relax_self else definition.limits,\n        extended_limits=None,\n        axes=relaxed_axes,\n",
    ),
    (
        "R-CDFX.26/3",
        SVC,
        "    relax_self = (\n        definition.kind in (\"number\", \"array\", \"curve\", \"map\")\n        and definition.conversion_type != \"TAB_VERB\"\n    )\n",
        "    relax_self = definition.kind == \"number\"\n",
    ),
    (
        "R-CDFX.26/4",
        SVC,
        "    abs_tol = _limit_zero_abs_tol(definition) if float_tol else 0.0\n    return float_tol, abs_tol\n",
        "    return False, 0.0\n",
    ),
    (
        "R-CDFX.26/5",
        SVC,
        "        definition.kind in (\"number\", \"array\", \"curve\", \"map\")\n        and definition.conversion_type != \"TAB_VERB\"\n",
        "        definition.kind in (\"number\", \"array\", \"curve\", \"map\")\n",
    ),
    (
        "R-CDFX.27/1",
        SVC,
        "                and len(cdfx_axis.points) != a2l_axis.point_count\n",
        "                and len(cdfx_axis.points) > a2l_axis.point_count\n",
    ),
    (
        "R-CDFX.28/1",
        SVC,
        "    if encoded.notices:\n        seen = set(warnings)\n        for notice in encoded.notices:\n            if notice not in seen:\n                warnings.append(notice)\n                seen.add(notice)\n    _check_post_encode_scalar_limits(\n",
        "    if not any(warned_sides) and encoded.notices:\n        seen = set(warnings)\n        for notice in encoded.notices:\n            if notice not in seen:\n                warnings.append(notice)\n                seen.add(notice)\n    _check_post_encode_scalar_limits(\n",
    ),
    (
        "R-CDFX.28/2",
        SVC,
        "            elif a2l_axis.axis_kind == \"COM_AXIS\":\n",
        "            elif False and a2l_axis.axis_kind == \"COM_AXIS\":\n",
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
