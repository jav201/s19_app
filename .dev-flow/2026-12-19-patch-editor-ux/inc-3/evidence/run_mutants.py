"""E4 Mutation Battery runner for Patch Editor UX inc-3 (R-PUX3-001..R-PUX3-012).

Adapted from dev-flow scripts/mutant_runner_template.py with PYTHONPATH pinned
to each scratch tree copy and isolated XDG_CACHE_HOME/XDG_STATE_HOME.
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    "/home/javiergranados/miniforge3/envs/s19env/bin/python",
    "-m",
    "pytest",
    "tests/test_patch_ux_inc3.py",
    "-n",
    "4",
    "-x",
    "-q",
    "--tb=line",
]
TIMEOUT = 150
ANCHORS = [
    (
        "R-PUX3-001",
        "tui/screens_directionb/patch_editor/panel.py",
        '                yield Button(\n                    "Whole Bytes",\n                    id="patch_whole_bytes_button",\n                    classes="patch-chip",\n                    compact=True,\n                )',
        "                pass",
    ),
    (
        "R-PUX3-002",
        "tui/screens_directionb/patch_editor/panel.py",
        '        if section == "MEASUREMENT":\n            self.post_message(',
        '        if False and section == "MEASUREMENT":\n            self.post_message(',
    ),
    (
        "R-PUX3-003",
        "tui/patch_raw_packer.py",
        '    if kind_str == "hex":\n        written, val_err = _pack_raw_bytes(value_text, max_bytes=remaining)\n        if val_err is not None and "cap" in val_err:\n            val_err = f"Hex payload exceeds remaining {remaining} B from offset +{offset}"',
        '    if kind_str == "hex":\n        written, val_err = _pack_raw_bytes(value_text, max_bytes=remaining)\n        if written is not None:\n            written = written + (0,) * max(0, remaining - len(written))\n        if val_err is not None and "cap" in val_err:\n            val_err = f"Hex payload exceeds remaining {remaining} B from offset +{offset}"',
    ),
    (
        "R-PUX3-004",
        "tui/patch_raw_packer.py",
        '    if low in _BOOL_TRUE_TOKENS:\n        if remaining < 1:\n            return None, f"Payload exceeds remaining {remaining} B from offset +{offset}"\n        return (1,), None',
        '    if low in _BOOL_TRUE_TOKENS:\n        if remaining < 1:\n            return None, f"Payload exceeds remaining {remaining} B from offset +{offset}"\n        return (1,) + (0,) * max(0, remaining - 1), None',
    ),
    (
        "R-PUX3-005",
        "tui/patch_raw_packer.py",
        '    return tuple(value_text.encode("ascii")), None',
        '    return tuple(value_text.encode("ascii")) + (0,) * max(0, remaining - len(value_text)), None',
    ),
    (
        "R-PUX3-006",
        "tui/patch_raw_packer.py",
        '    if len(encoded) > remaining:\n        return (\n            None,\n            f"UTF-8 payload ({len(encoded)} B) exceeds remaining {remaining} B from offset +{offset}",\n        )\n    return tuple(encoded), None',
        '    if len(encoded) > remaining:\n        return (\n            None,\n            f"UTF-8 payload ({len(encoded)} B) exceeds remaining {remaining} B from offset +{offset}",\n        )\n    return tuple(encoded) + (0,) * max(0, remaining - len(encoded)), None',
    ),
    (
        "R-PUX3-007",
        "tui/screens_directionb/patch_editor/layout.py",
        '            self.query_one("#patch_raw_five_base", Static).update(\n                self._render_five_base_lines(result.five_base, five_width)\n            )',
        "            pass",
    ),
    (
        "R-PUX3-008",
        "tui/patch_raw_packer.py",
        '    if all(\n        base_tuple[offset + i] is not None and base_tuple[offset + i] == b\n        for i, b in enumerate(written)\n    ):\n        return _fail(f"No byte change at offset +{offset}", offset)',
        '    if False and all(\n        base_tuple[offset + i] is not None and base_tuple[offset + i] == b\n        for i, b in enumerate(written)\n    ):\n        return _fail(f"No byte change at offset +{offset}", offset)',
    ),
    (
        "R-PUX3-009",
        "tui/app/patch.py",
        "            result = service.stage_record(defn.name, encoded, len(written))",
        '            result = service.stage_record("", encoded, len(written))',
    ),
    (
        "R-PUX3-010",
        "tui/patch_raw_packer.py",
        "    if all(b is not None for b in merged_tuple):\n        partial_stage = False\n        stage_address = address\n        stage_bytes = tuple(int(b) for b in merged_tuple if b is not None)\n        symbol_for_stage: Optional[str] = raw_symbol\n    else:\n        partial_stage = True\n        stage_address = address + offset\n        stage_bytes = written\n        symbol_for_stage = None",
        "    partial_stage = False\n    stage_address = address\n    stage_bytes = tuple(0 if b is None else int(b) for b in merged_tuple)\n    symbol_for_stage: Optional[str] = raw_symbol",
    ),
    (
        "R-PUX3-011",
        "tui/screens_directionb/patch_editor/layout.py",
        '        """Clear any symbol context and reload a ledger row into detached raw mode (F-7)."""\n        self.clear_symbol_context()\n        self._kind = "raw"',
        '        """Clear any symbol context and reload a ledger row into detached raw mode (F-7)."""\n        self._kind = "raw"',
    ),
    (
        "R-PUX3-012",
        "tui/patch_raw_packer.py",
        '    text = _ECMA_STRING_RE.sub("", text)\n    text = _ECMA_OSC_RE.sub("", text)\n    text = _ECMA_CSI_RE.sub("", text)\n    text = _ECMA_ESC_RE.sub("", text)\n    text = _INVISIBLE_UNICODE_RE.sub("", text)\n    text = _LINE_SEP_RE.sub(" ", text)\n    clean = safe_text(text).plain\n    if len(clean) > limit:\n        return "…" if limit == 1 else clean[: limit - 1] + "…"\n    return clean',
        "    return text",
    ),
]


def validate(root):
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once (count={text.count(old)})")
    return bad


def scratch_run(root, edit=None):
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(
                ".git", "__pycache__", ".pytest_cache", ".dev-flow", "prototypes", "dist", "build"
            ),
        )
        if edit:
            edit(work)
        env = {
            **os.environ,
            "PYTHONPATH": work,
            "TERM": "xterm-256color",
            "TEXTUAL_COLOR_SYSTEM": "truecolor",
            "PYTHONUTF8": "1",
            "XDG_CACHE_HOME": os.path.join(tmp, "xdg_cache"),
            "XDG_STATE_HOME": os.path.join(tmp, "xdg_state"),
        }
        env.pop("DISPLAY", None)
        env.pop("WAYLAND_DISPLAY", None)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            stdin=subprocess.DEVNULL,
            timeout=TIMEOUT,
        )
    last = (run.stdout + run.stderr).strip().splitlines()[-1:] or ["no output"]
    return run.returncode, last[0]


def baseline(root):
    try:
        code, last = scratch_run(root)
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
        code, last = scratch_run(root, mutate)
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
        print(f"  {anchor[0]}: {verdict} ({detail})", flush=True)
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
