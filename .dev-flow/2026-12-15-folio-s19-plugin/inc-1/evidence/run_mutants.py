"""Mutant runner for s19_app folio plugin, increment 1 (E4-5).

  python run_mutants.py .dev-flow/2026-12-15-folio-s19-plugin/inc-1/evidence/mutants.txt

Each mutant swaps one anchor text for another in ONE file of a scratch copy of the tree (never the working tree), runs the test
command there, and gets a verdict: KILLED (the tests fail), SURVIVED (they pass), TIMEOUT (never a kill). Every anchor is
validated before the first run: one that is missing or not unique stops the run with exit 2 and writes nothing. Then the test
command runs once on the unmutated scratch copy: it must exit 0 within TIMEOUT, otherwise the run stops with exit 2 (`the tests do
not pass on the unmutated copy: fix the test command`) and writes nothing, so a KILLED always follows a green baseline. The command
is an argv list run without a shell. The transcript is the closed grammar of mutant_check.py:

  mutant-run: <N> mutant(s)
  <requirement id>[/<n>]: KILLED|SURVIVED|TIMEOUT|ANCHOR-MISSING[ <free text>]
      <detail>

A transcript path that does not exist or is empty is a first run (the header and one block per anchor). A transcript that holds
lines is a re-run after a fix: after the same validation and baseline, the blocks are APPENDED with no header and nothing already
in the file changes (a name's verdict is its last line). Every name of ANCHORS must already have a verdict line there; if one has
not, the run exits 2 and writes nothing: a changed battery is run whole into a new transcript.
"""
import os
import shutil
import subprocess
import sys
import tempfile

PACKAGE = "s19_app"
TEST_ARGV = [
    sys.executable,
    "-m",
    "pytest",
    "tests/test_folio_plugin_query.py",
    "tests/test_folio_plugin_engine.py",
    "-q",
    "-W",
    "ignore::pytest.PytestDeprecationWarning",
]
TIMEOUT = 120
ANCHORS = [  # (requirement id[/n], file under PACKAGE, text to replace, replacement)
    (
        "R-FPLG-001",
        "folio_plugin/query.py",
        "for line_number, raw_line in enumerate(_CRLF_SPLIT_RE.split(raw_text), start=1):",
        "for line_number, raw_line in enumerate(raw_text.splitlines(), start=1):",
    ),
    (
        "R-FPLG-002",
        "folio_plugin/query.py",
        "    else:\n"
        "        pattern_part, label_part = _split_ws_hash(body)\n"
        "        label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)",
        "    else:\n"
        "        pattern_part, label_part = body, \"\"\n"
        "        label = sanitize_query_label(label_part, max_len=MAX_LABEL_LEN)",
    ),
    (
        "R-FPLG-003",
        "folio_plugin/query.py",
        "    if explicit_prefix:\n"
        "        pattern_part = body\n"
        "        label = \"\"",
        "    if explicit_prefix:\n"
        "        pattern_part, _ = _split_first_hash(body)\n"
        "        label = \"\"",
    ),
    (
        "R-FPLG-004",
        "folio_plugin/query.py",
        "    collapsed = _MULTI_STAR_RE.sub(\"*\", raw_pattern)\n"
        "    if collapsed == \"*\":",
        "    collapsed = _MULTI_STAR_RE.sub(\"*\", raw_pattern)\n"
        "    if False and collapsed == \"*\":",
    ),
    (
        "R-FPLG-005",
        "folio_plugin/query.py",
        "    case_sensitive = kind == \"re!\"\n"
        "    flags = 0 if case_sensitive else re.IGNORECASE",
        "    case_sensitive = False\n"
        "    flags = 0 if case_sensitive else re.IGNORECASE",
    ),
    (
        "R-FPLG-006",
        "folio_plugin/query.py",
        "    if repeat_depth >= 1:\n"
        "        return \"nested regex quantifiers are not allowed\", 0, 0",
        "    if False and repeat_depth >= 1:\n"
        "        return \"nested regex quantifiers are not allowed\", 0, 0",
    ),
    (
        "R-FPLG-007",
        "folio_plugin/query.py",
        "        if pair == \"??\":\n"
        "            decoded.append(None)",
        "        if False and pair == \"??\":\n"
        "            decoded.append(None)",
    ),
    (
        "R-FPLG-008",
        "folio_plugin/query.py",
        "    if all(byte is None for byte in decoded):\n"
        "        return _error_line(",
        "    if False and all(byte is None for byte in decoded):\n"
        "        return _error_line(",
    ),
    (
        "R-FPLG-009",
        "folio_plugin/query.py",
        "_ADDR_RE = re.compile(r\"\\A(?:0[xX])?[0-9A-Fa-f]+(?:_[0-9A-Fa-f]+)*\\Z\")",
        "_ADDR_RE = re.compile(r\"\\A(?:0[xX])?[0-9A-Fa-f]+\\Z\")",
    ),
    (
        "R-FPLG-010",
        "folio_plugin/query.py",
        "    value = int(raw_addr.replace(\"_\", \"\"), 16)\n"
        "    if value > MAX_ADDR_VALUE:",
        "    value = int(raw_addr.replace(\"_\", \"\"), 16)\n"
        "    if False and value > MAX_ADDR_VALUE:",
    ),
    (
        "R-FPLG-011",
        "folio_plugin/query.py",
        "    if not _is_printable_ascii(pattern):\n"
        "        return _error_line(\n"
        "            line_number,\n"
        "            raw_line,\n"
        "            \"a2l\",",
        "    if not _is_printable_ascii(pattern) or \"*\" in pattern or \"?\" in pattern:\n"
        "        return _error_line(\n"
        "            line_number,\n"
        "            raw_line,\n"
        "            \"a2l\",",
    ),
    (
        "R-FPLG-012",
        "folio_plugin/query.py",
        "        parsed_lines.append(_parse_single_line(line_number, raw_line))\n\n"
        "    return QuerySpec(",
        "        parsed = _parse_single_line(line_number, raw_line)\n"
        "        parsed_lines.append(parsed)\n"
        "        if parsed.error is not None:\n"
        "            break\n\n"
        "    return QuerySpec(",
    ),
    (
        "R-FPLG-013",
        "folio_plugin/query.py",
        "        if len(parsed_lines) >= MAX_QUERY_LINES:\n"
        "            truncated = True",
        "        if False and len(parsed_lines) >= MAX_QUERY_LINES:\n"
        "            truncated = True",
    ),
    (
        "R-FPLG-014",
        "folio_plugin/query.py",
        "    cleaned = _OSC_SEQ_RE.sub(\"\", text)\n"
        "    cleaned = _STR_ESC_SEQ_RE.sub(\"\", cleaned)\n"
        "    cleaned = _CSI_SEQ_RE.sub(\"\", cleaned)\n"
        "    cleaned = _ESC_SEQ_RE.sub(\"\", cleaned)",
        "    cleaned = text",
    ),
    (
        "R-FPLG-015",
        "folio_plugin/query.py",
        "    return _NOTATION_GUIDE",
        "    return tuple(h for h in _NOTATION_GUIDE if h.kind not in (\"hex\", \"a2l\"))",
    ),
    (
        "R-FPLG-016",
        "folio_plugin/engine.py",
        "                overlap_addresses = frozenset(s19.get_overlap_addresses())",
        "                overlap_addresses = frozenset()",
    ),
    (
        "R-FPLG-017",
        "folio_plugin/engine.py",
        "        elif rec.record_type == 0x02:\n"
        "            if len(rec.data) == 2:\n"
        "                segment_base = ((rec.data[0] << 8) | rec.data[1]) << 4\n"
        "                use_segment = True",
        "        elif rec.record_type == 0x02:\n"
        "            pass",
    ),
    (
        "R-FPLG-018",
        "folio_plugin/engine.py",
        "    target, fd, fst, read_path, open_err = _open_regular_file_checked(path, max_bytes)",
        "    target, fd, fst, read_path, open_err = _open_regular_file_checked(path, 1 << 60)",
    ),
    (
        "R-FPLG-019",
        "folio_plugin/engine.py",
        "                if m_start == m_end:\n"
        "                    continue",
        "                if False and m_start == m_end:\n"
        "                    continue",
    ),
    (
        "R-FPLG-020",
        "folio_plugin/engine.py",
        "    for run in snapshot.contiguous_runs:\n"
        "        data = run.data\n"
        "        data_len = len(data)",
        "    merged_runs = (\n"
        "        (ContiguousRun(start=snapshot.contiguous_runs[0].start, data=b\"\".join(r.data for r in snapshot.contiguous_runs)),)\n"
        "        if snapshot.contiguous_runs\n"
        "        else ()\n"
        "    )\n"
        "    for run in merged_runs:\n"
        "        data = run.data\n"
        "        data_len = len(data)",
    ),
    (
        "R-FPLG-021",
        "folio_plugin/engine.py",
        "                if len(rule_hits) < effective_limit:\n"
        "                    rule_hits.append(\n"
        "                        _build_search_hit(\n"
        "                            rule, run, offset_in_run, actual_len, sorted_overlaps\n"
        "                        )\n"
        "                    )\n"
        "                else:",
        "                if len(rule_hits) < effective_limit:\n"
        "                    rule_hits.append(\n"
        "                        _build_search_hit(\n"
        "                            rule, run, offset_in_run, actual_len, sorted_overlaps\n"
        "                        )\n"
        "                    )\n"
        "                    if len(rule_hits) == effective_limit:\n"
        "                        rule_truncated = True\n"
        "                        run_truncated = True\n"
        "                else:",
    ),
    (
        "R-FPLG-022",
        "folio_plugin/engine.py",
        "    for addr in pinned_addresses:\n"
        "        if min_addr <= addr <= max_addr:\n"
        "            pin_counts[bisect_right(bin_ends, addr)] += 1",
        "    for addr in pinned_addresses:\n"
        "        pin_counts[bisect_right(bin_ends, addr)] += 1",
    ),
    (
        "R-FPLG-023",
        "folio_plugin/engine.py",
        "    if (\n"
        "        snapshot.byte_count == 0\n"
        "        or snapshot.min_addr is None\n"
        "        or snapshot.max_addr is None\n"
        "    ):\n"
        "        return ()",
        "    if False and (\n"
        "        snapshot.byte_count == 0\n"
        "        or snapshot.min_addr is None\n"
        "        or snapshot.max_addr is None\n"
        "    ):\n"
        "        return ()",
    ),
    (
        "R-FPLG-024",
        "folio_plugin/engine.py",
        "                    TopAsciiString(address=addr, text=text, length=text_len),",
        "                    TopAsciiString(address=addr, text=text, length=end - start),",
    ),
    (
        "R-FPLG-025",
        "folio_plugin/engine.py",
        "    if target_addr < 0 or target_addr >= ADDR_EXCLUSIVE_LIMIT:",
        "    if target_addr < 0 or target_addr >= MAX_ADDR_VALUE:",
    ),
    (
        "R-FPLG-026",
        "folio_plugin/engine.py",
        "            addr = rule.address\n"
        "            if 0 <= addr <= MAX_ADDR_VALUE:\n"
        "                pinned_addresses.append(addr)",
        "            addr = rule.address\n"
        "            if False and 0 <= addr <= MAX_ADDR_VALUE:\n"
        "                pinned_addresses.append(addr)",
    ),
    (
        "R-FPLG-027",
        "folio_plugin/engine.py",
        "        overlap_conflict = (\n"
        "            _has_overlap_in_span(sorted_overlaps, address, address + max(1, byte_size))\n"
        "            if address is not None\n"
        "            else False\n"
        "        )",
        "        overlap_conflict = False",
    ),
    (
        "R-FPLG-028",
        "folio_plugin/engine.py",
        "    if open_err is not None or target is None or fd is None or fst is None or read_path is None:\n"
        "        return A2LLoadResult(index=None, error=open_err or \"Cannot open A2L file\")",
        "    if open_err is not None or target is None or fd is None or fst is None or read_path is None:\n"
        "        raise OSError(open_err or \"Cannot open A2L file\")",
    ),
    (
        "R-FPLG-029",
        "folio_plugin/engine.py",
        "            if rule_regions >= MAX_A2L_MATCHES_PER_RULE:\n"
        "                rule_truncated = True\n"
        "                regions_truncated = True\n"
        "                break",
        "            if False and rule_regions >= MAX_A2L_MATCHES_PER_RULE:\n"
        "                rule_truncated = True\n"
        "                regions_truncated = True\n"
        "                break",
    ),
    (
        "R-FPLG-030",
        "folio_plugin/engine.py",
        "        if a2l_index is None:\n"
        "            rule_summaries.append(\n"
        "                RuleExecutionSummary(\n"
        "                    line_number=rule.line_number,\n"
        "                    kind=\"a2l\",\n"
        "                    raw_line=clean_raw,\n"
        "                    label=clean_label,\n"
        "                    hit_count=0,\n"
        "                    region_count=0,\n"
        "                    truncated=False,\n"
        "                    status_code=\"NO_A2L\",\n"
        "                    diagnostic=\"No A2L file attached\",\n"
        "                )\n"
        "            )\n"
        "            continue",
        "        if a2l_index is None:\n"
        "            rule_summaries.append(\n"
        "                RuleExecutionSummary(\n"
        "                    line_number=rule.line_number,\n"
        "                    kind=\"a2l\",\n"
        "                    raw_line=clean_raw,\n"
        "                    label=clean_label,\n"
        "                    hit_count=0,\n"
        "                    region_count=0,\n"
        "                    truncated=False,\n"
        "                    status_code=\"NO_A2L\",\n"
        "                    diagnostic=\"No A2L file attached\",\n"
        "                )\n"
        "            )\n"
        "            break",
    ),
    (
        "R-FPLG-031",
        "folio_plugin/engine.py",
        "        if rule.error is not None or rule.kind is None:\n"
        "            rule_summaries.append(\n"
        "                RuleExecutionSummary(\n"
        "                    line_number=rule.line_number,\n"
        "                    kind=rule.kind,\n"
        "                    raw_line=clean_raw,\n"
        "                    label=clean_label,\n"
        "                    hit_count=0,\n"
        "                    region_count=0,\n"
        "                    truncated=False,\n"
        "                    status_code=\"SYNTAX_ERROR\",\n"
        "                    diagnostic=sanitize_query_label(\n"
        "                        rule.error or \"Syntax error\", max_len=_ERROR_TEXT_MAX_LEN\n"
        "                    ),\n"
        "                )\n"
        "            )\n"
        "            continue",
        "        if rule.error is not None or rule.kind is None:\n"
        "            rule_summaries.append(\n"
        "                RuleExecutionSummary(\n"
        "                    line_number=rule.line_number,\n"
        "                    kind=rule.kind,\n"
        "                    raw_line=clean_raw,\n"
        "                    label=clean_label,\n"
        "                    hit_count=0,\n"
        "                    region_count=0,\n"
        "                    truncated=False,\n"
        "                    status_code=\"SYNTAX_ERROR\",\n"
        "                    diagnostic=sanitize_query_label(\n"
        "                        rule.error or \"Syntax error\", max_len=_ERROR_TEXT_MAX_LEN\n"
        "                    ),\n"
        "                )\n"
        "            )\n"
        "            break",
    ),
]


def validate(root):
    """-> the anchors that are not exactly once in their file."""
    bad = []
    for name, rel, old, _ in ANCHORS:
        path = os.path.join(root, PACKAGE, rel)
        text = open(path, encoding="utf-8").read() if os.path.isfile(path) else ""
        if text.count(old) != 1:
            bad.append(f"{name}: {rel} does not hold the anchor exactly once")
    return bad


def scratch_run(root, edit=None):
    """-> (exit code, last output line) of the test command in a scratch copy of root, after edit(work) if given; TimeoutExpired and
    OSError pass through."""
    with tempfile.TemporaryDirectory() as tmp:
        work = os.path.join(tmp, "tree")
        shutil.copytree(
            root,
            work,
            ignore=shutil.ignore_patterns(
                ".git",
                "__pycache__",
                ".dev-flow",
                "docs",
                ".s19tool",
                ".pytest_cache",
            ),
        )
        if edit:
            edit(work)
        run = subprocess.run(
            TEST_ARGV,
            cwd=work,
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
    """-> the reason the test command is not green on the unmutated copy, or ''."""
    try:
        code, last = scratch_run(root)
    except subprocess.TimeoutExpired:
        return f"no verdict within {TIMEOUT} s"
    except OSError as e:
        return f"the test command cannot start: {e.strerror}"
    return f"exit {code}: {last}" if code else ""


def run_one(root, anchor):
    """-> (verdict, detail) of one mutant, run in a scratch copy of root."""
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
    """-> one line per name of ANCHORS that the existing transcript has no verdict line for."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    return [
        f"{a[0]}: the transcript does not hold that name; a changed battery is run whole into a new transcript"
        for a in ANCHORS
        if not any(x.startswith(f"{a[0]}: ") for x in text.split("\n"))
    ]


def write(path, root, rerun):
    """Run every anchor; write the blocks (with the header on a first run) to path, appending on a re-run."""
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
    if PACKAGE == "<package>" or any(a[2] == "<text to replace>" for a in ANCHORS):
        print("run_mutants: fill PACKAGE and ANCHORS first", file=sys.stderr)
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
