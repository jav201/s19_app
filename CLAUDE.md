# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project layout

Single Python package `s19_app/` (distribution name `s19tool`) plus a `tests/` suite, with `examples/` carrying realistic S19/HEX/A2L/MAC fixtures used both as TUI inputs and parser-stress targets. Two console entry points are exposed via `pyproject.toml`:

- `s19tui` → `s19_app.tui:main` (Textual TUI)
- `s19` → `s19_app.cli:main` (Headless CLI)

Note: the active build config is `pyproject.toml`, and it is now the **only** one — the historical pre-PEP 621 `project.toml` duplicate was deleted in `1d2e9fe` (batch-89), so there is no longer a second copy to keep aligned. `setup.py` is a bare `setup()` shim that delegates entirely to `pyproject.toml`; it declares nothing. Two stale readers still probe for the removed file as a fallback (`s19_app/tui/workspace.py` `find_repo_root`, `tests/test_changes_schema.py` repo-root helper — both `pyproject.toml or project.toml`); the `or` branch is simply dead, so they are harmless, not broken.

## Common commands

```bash
# Install the package in editable mode (preferred for dev)
pip install -e .

# Or install runtime deps only
pip install -r requirements.txt

# Run the full test suite
pytest -q

# Skip stress/perf smoke tests (registered under the "slow" marker in pyproject.toml)
pytest -q -m "not slow"

# Run a single test file or test
pytest tests/test_tui_app.py
pytest tests/test_tui_app.py::test_filter_a2l_tags_supports_in_memory_and_boolean_fields

# Regenerate large stress fixtures outside pytest (uses tests/conftest.py generators)
python tests/generate_large_samples.py

# Launch the TUI (optionally with a file pre-loaded)
s19tui
s19tui --load examples/case_00_public/prg.s19

# CLI examples (module invocation shown; also exposed via `s19`)
python -m s19_app.cli info firmware.s19
python -m s19_app.cli verify firmware.s19
python -m s19_app.cli dump firmware.s19 --start 0x7AF0 --length 64
python -m s19_app.cli patch-hex firmware.s19 --addr 0x80040000 --bytes "01 02 03 04" --save-as out.s19
```

CI (`.github/workflows/tui-ci.yml`) runs pytest on Python 3.11 for pushes and pull requests to `main` and `main-tui`, as 8 shard jobs (`tui-ci (0)` … `tui-ci (7)`; each sets `S19_TEST_SHARD=<index>/8` and runs the tests whose CRC-32 of the test id modulo 8 is its index, see `tests/support/shard.py`). Each shard job first force-compiles `s19_app` and `tests` on 3.11 (`python -m compileall -q -f s19_app tests`), then runs its shard in two lanes: lane 1 in parallel (`-m "not serial_timing"`) and lane 2 the timing arms serially (`-m serial_timing`), except the `slow` timing arms, which a push runs in the separate `tui-ci-heavy` job (`-m "slow and serial_timing"`); pull requests leave out the `slow` tests altogether. A single fan-in job (`tui-ci-done`, displayed as `tui-ci done`) depends on `tui-ci` and `tui-ci-heavy`, runs with `if: always()` and empty permissions, and fails unless every shard concluded `success` and `tui-ci-heavy` concluded `success` or `skipped`.

## Architecture

The system has three layers that should be modified together when behavior crosses boundaries: **parsers** → **range/validation engine** → **TUI services + view code**.

### Parsing layer (`s19_app/core.py`, `s19_app/hexfile.py`, `s19_app/tui/mac.py`, `s19_app/tui/a2l.py`)

- `S19File` and `IntelHexFile` build a sparse `Dict[int, int]` memory map plus contiguous `(start, end)` ranges and per-line `errors`. Both are designed to **collect** validation failures (per-record + per-file) without aborting the load — preserve that contract. Address-length and checksum rules per record type are documented in the header comment of `core.py`.
- `tui/a2l.py` is the canonical A2L module. The four sibling files `a2l_parse.py`, `a2l_extract.py`, `a2l_render.py`, `a2l_validate.py` are thin re-export facades around it — add new public symbols to `a2l.py` and re-export from the matching facade so imports stay narrow.
- `tui/mac.py` parses `.mac` `TAG=hexaddr` files and emits both records and human-readable diagnostics.
- **Engine-frozen guard.** These parsing-layer engine modules are git-frozen against modification by the `_ENGINE_PATHS` guards (`tests/test_engine_unchanged.py`, `tests/test_tui_directionb.py::test_tc031_*`): the frozen set is `core.py`, `hexfile.py`, `range_index.py`, `validation/`, `tui/a2l.py`, `tui/mac.py`, and `tui/color_policy.py`. Any TUI-side batch that diffs one of these vs `main` trips the guards, so new code that would edit them must live elsewhere — e.g. the Intel HEX emission logic (batch-10) went in `tui/changes/io.py`, next to `emit_s19_from_mem_map`, not in `hexfile.py` (which stays the reader/oracle only). **`tui/a2l.py` is UNFROZEN only under an explicit operator grant, then RE-FROZEN as a post-merge follow-up PR** — it has cycled through this for the a2l-missing-length-fix / a2l-record-layout-length fixes + batch-50 P-2 (F841 cleanup) and again for **batch-54** (multi-line CHARACTERISTIC/AXIS_DESCR header parsing), each time re-frozen once the sanctioned edits landed on `main`. It is a read-only oracle again. Keep it the canonical A2L module (add public symbols here + re-export from the facades); any further edit needs an explicit unfreeze. (Sequencing: an *unfreeze* removes it from the guard set so the same PR can edit it; a *re-freeze* adds it back and must be a separate post-merge PR, else the vs-`main` diff self-trips.)

### Range/validation engine (`s19_app/range_index.py`, `s19_app/validation/`)

- `range_index.py` is the binary-search membership primitive (`build_sorted_range_index`, `address_in_sorted_ranges`, `range_in_sorted_ranges`). Use it instead of linear scans whenever checking many addresses against many ranges — it is shared by both the validation engine and the hex view.
- `validation/engine.py::validate_artifact_consistency` is the cross-artifact entry point that fuses S19 ranges, A2L tags, and MAC records into a single `ValidationReport(issues, coverage)`. `validation/rules.py` holds per-artifact rules; `validation/model.py` defines `ValidationIssue`, `ValidationSeverity`, and `CoverageMetrics`. Issue codes (e.g. `CROSS_MAC_S19_OUT_OF_RANGE`, `TRIPLE_NAME_ADDRESS_MISMATCH`) are public contract — tests assert on them, so do not rename without grepping `tests/`.
- Severity colours flow through `tui/color_policy.py::SEVERITY_CLASS_MAP`, which is the single source of truth for the TUI's `sev-*` CSS classes.

### TUI layer (`s19_app/tui/`)

- `app.py::S19TuiApp` is a Textual `App`. It is intentionally orchestration-only: parsing/enrichment/validation calls are routed through `tui/services/` (`load_service.build_loaded_s19/build_loaded_hex`, `a2l_service.enrich_tags_and_render`, `validation_service.build_validation_report`). When adding new feature logic, **prefer extending a service** and calling it from the app; only put UI state machinery in `app.py`. PROJECT_RULES.md explicitly calls this module out for ongoing decomposition.
- **`deps` test seam.** `s19_app/tui/app/` and `s19_app/tui/screens_directionb/` each have a `deps.py` that binds the names tests monkeypatch; product modules call them as `deps.X(...)` and never import them directly. In tests, patch seam names on `<package>.deps` (`monkeypatch.setattr(app_module.deps, "X", fake)`), never on the package root: the root re-exports them, so that patch succeeds and reaches no product code. Enforced by `tests/test_deps_seam_law.py`.
- `models.py::LoadedFile` is the snapshot every renderer reads. It is built on a worker thread by `_parse_loaded_file`, then handed to `_apply_loaded_file` which calls each `update_*` renderer on the main UI thread. Keep this thread split — renderers must not parse files.
- `s19_app/render/hexview.py` (outside `tui/`) produces all hex/ASCII output (`render_hex_view_text`, `find_string_in_mem`, `_collect_hex_rows`). The constants `MAX_HEX_BYTES`, `MAX_HEX_ROWS`, `FOCUS_CONTEXT_ROWS`, `HEX_WIDTH`, and `SEARCH_ENCODING` cap rendering cost and are part of the public API exported from `tui/__init__.py`.
- `screens.py` defines the modal Load/Save/Project screens and the `SaveProjectPayload` dataclass passed back to `S19TuiApp`.
- `workspace.py` owns the on-disk `.s19tool/` layout: `.s19tool/workarea/temp/` for transient loads, `.s19tool/workarea/<project>/` for saved projects (one S19/HEX + one MAC + one A2L max — enforced by `validate_project_files`), and `.s19tool/logs/s19tui.log` (5 MB rotating). Project names are normalized through `sanitize_project_name`. Path resolution for user-typed inputs goes through `resolve_input_path` which walks both the app cwd and the nearest repo root (`find_repo_root` looks for `pyproject.toml`/`project.toml`).

### Severity / colour conventions (rationale in `docs/requirements/review/S3-ears-strict.md`; earlier canon in `docs/requirements/history/`)

A2L row colouring: Red = schema/structural failure; Green = memory-checked + present; White = valid record without image hit; Grey = not yet checked. MAC row colouring adds **Yellow** for warning-level overlap/alias/symbol-only-in-MAC findings (**was Orange before batch-47** — see "Warning cue: Orange → Yellow" / §6.5 Amendment F in `docs/requirements/history/REQUIREMENTS-legacy-e273181.md`: warning rows render `.sev-warning` `#f6ff8f`; **Orange is re-scoped, not removed** — it remains the MAC-*specific* cue on the `⚠` record glyph, the frozen `MAC_ADDRESS_OVERLAY_STYLE` hex overlay, and the `.mac_out_of_range` Sections-list labels). Validation logic that affects row colour must produce a `ValidationIssue` whose severity round-trips through `css_class_for_severity`.

## Conventions to preserve

- **Docstrings**: PROJECT_RULES.md is enforced for non-trivial functions/methods. Use the fixed section order `Summary → Args → Returns → Raises → Data Flow → Dependencies → Example`. The `Data Flow` and `Dependencies` (`Uses` / `Used by`) sections are not optional on new public functions; existing files in `s19_app/tui/a2l.py`, `s19_app/render/hexview.py`, and `s19_app/tui/app/` are the style baseline.
- **Type hints**: mandatory for new/changed functions and must agree with the Args/Returns docstring types.
- **Function granularity**: split when a function exceeds ~40-60 logical lines, mixes parse/validate/render concerns, or accumulates 3+ side effects. Prefer pipelines like `sections → segments → tags → validated_tags` at call sites.
- **Requirements**: `REQUIREMENTS.md` holds the strict EARS rows (`| Id | Form | Requirement |`, one sentence each) per module S0–S17; the rationale (decisions `D<n>-k`, the "Code today" snapshot) is in `docs/requirements/review/`, and the earlier canon is kept in `docs/requirements/history/`. Ids are kept stable: when you add or change behavior, add or change the row with its `R-*` id and keep the id of a row that stays. Test ids (`AT-*` / `TC-*`) are not written in the canon; they live in `AT-TC-REGISTRY.jsonl`. `tests/test_requirements_canon.py` checks the form of every row.
- **AT/TC id allocation**: `AT-TC-REGISTRY.jsonl` (repo root) is the **single authority** for `AT-*` / `TC-*` ids — never grep the tree for "the next free number". Take ids from `_meta.next_free` on line 1, append them as `RESERVED`, and **merge that reservation to `main` before the batch's work** (a reservation on an unmerged branch prevents nothing). Allocation is monotonic: no gap-filling, no reuse, in any status. Prefer batch-scoped ids (`AT-B76-01`) for new work — they cannot collide across batches and stay outside the global pool. Enforced by `tests/test_id_registry.py` (G1–G3 and G5–G7, PR lane, not `slow`); retired ids are the `RETIRED` rows of the registry. Rationale and grammar: `.dev-flow/AT-TC-REGISTRY-SPEC.md` §4; allocation how-to: `docs/engineering-rules.md`. Note `R-*` / `LLR-*` / `US-*` are **not** covered.
- **Stress fixtures**: `tests/conftest.py` exposes `large_s19`, `large_a2l`, `large_mac`, and `large_project` fixtures via deterministic generators (`make_large_s19/a2l/mac`). Reuse these — do not introduce ad-hoc large-file builders.
- **Generated artefacts**: `.s19tool/`, `.cursor/`, `*.log`, `__pycache__/`, and `*.egg-info/` are gitignored; never commit work-area or log output.
