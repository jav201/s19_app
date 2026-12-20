"""E4 Mutation Battery runner for Patch Editor UX inc-2 (R-PUX2-001..R-PUX2-012).

Adapted from dev-flow scripts/mutant_runner_template.py with PYTHONPATH pinned
to each scratch tree copy so editable installs never shadow mutated sources.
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
    "tests/test_patch_ux_inc2.py",
    "-n",
    "4",
    "-x",
    "-q",
    "--tb=line",
]
TIMEOUT = 120
ANCHORS = [
    (
        "R-PUX2-001",
        "tui/screens_directionb/patch_editor/document.py",
        'with VerticalScroll(id="patch_win_json_body", classes="hidden") as json_body:',
        'with VerticalScroll(id="patch_win_json_body") as json_body:',
    ),
    (
        "R-PUX2-002",
        "tui/screens_directionb/patch_editor/document.py",
        "        self._refresh_json_stamp()\n        self._reset_json_verdict_unvalidated(document.entry_count)",
        "        self._refresh_json_stamp()",
    ),
    (
        "R-PUX2-003",
        "tui/app/patch.py",
        "        panel.force_refresh_document(doc_view)",
        "        pass",
    ),
    (
        "R-PUX2-004",
        "tui/app/patch.py",
        "        if result.ok and error_count == 0:",
        "        if True or (result.ok and error_count == 0):",
    ),
    (
        "R-PUX2-005",
        "tui/screens_directionb/patch_editor/document.py",
        '            if body is not None:\n                body.set_class(not self._paste_import_visible, "hidden")',
        '            if body is not None:\n                body.set_class(True, "hidden")',
    ),
    (
        "R-PUX2-006",
        "tui/app/patch.py",
        '                if not event.paste_text.strip():\n                    self.set_status(\n                        "Patch Editor: paste buffer is empty — nothing parsed."\n                    )\n                    return',
        '                if False and not event.paste_text.strip():\n                    self.set_status(\n                        "Patch Editor: paste buffer is empty — nothing parsed."\n                    )\n                    return',
    ),
    (
        "R-PUX2-007",
        "tui/app/patch.py",
        "                if result.ok:\n                    self._parsed_paste_text = event.paste_text\n                    panel.set_paste_import_visible(False)\n                    reset_verdict_after = True",
        "                if result.ok:\n                    self._parsed_paste_text = event.paste_text\n                    reset_verdict_after = True",
    ),
    (
        "R-PUX2-008",
        "tui/app/patch.py",
        "        raw = serialize_change_document(self._change_service.document)",
        '        raw = self.query_one("#patch_paste_text", TextArea).text.encode("utf-8")',
    ),
    (
        "R-PUX2-009",
        "tui/services/change_service.py",
        "        if (\n            preserve_source_path\n            and not document.has_errors\n            and document.kind == outgoing.kind\n        ):\n            document.source_path = outgoing.source_path",
        "        if False:\n            document.source_path = outgoing.source_path",
    ),
    (
        "R-PUX2-010",
        "tui/app/patch.py",
        "        if parsed.has_errors:\n            error_count = sum(",
        "        if False and parsed.has_errors:\n            error_count = sum(",
    ),
    (
        "R-PUX2-011",
        "tui/app/patch.py",
        "        if len(raw) > _MAX_JSON_EDIT_BYTES:",
        "        if False and len(raw) > _MAX_JSON_EDIT_BYTES:",
    ),
    (
        "R-PUX2-012",
        "tui/screens_directionb/patch_editor/document.py",
        '    text = _ANSI_STRING_RE.sub("", text)\n    text = _ANSI_OSC_RE.sub("", text)\n    text = _ANSI_CSI_RE.sub("", text)\n    text = _ANSI_ESC_SEQ_RE.sub("", text)\n    text = _UNICODE_BIDI_RE.sub("", text)\n    cleaned = safe_text(text).plain\n    if limit <= 0:\n        return ""\n    if len(cleaned) > limit:\n        return cleaned[: limit - 1] + "…"\n    return cleaned',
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
