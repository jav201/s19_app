<p align="center">
  <img src="docs/images/s19tui-logo.png" width="168" alt="s19tui logo — dark obsidian die badge with electric-cyan terminal chevron and memory-map grid" />
</p>

<h1 align="center">s19tui</h1>

<p align="center">
  <strong>Offline terminal workbench for automotive ECU firmware, A2L/MAC cross-validation, calibration patching, and relocation-aware diffing.</strong>
</p>

<p align="center">
  <a href="https://github.com/jav201/s19_app/actions/workflows/tui-ci.yml"><img src="https://github.com/jav201/s19_app/actions/workflows/tui-ci.yml/badge.svg" alt="CI" /></a>
  <img src="https://img.shields.io/badge/python-3.11%2B-0ea5e9?style=flat" alt="Python 3.11+" />
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-Apache%202.0-f59e0b?style=flat" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-22d3ee?style=flat" alt="Windows and Linux" />
</p>

---

`s19tui` is a keyboard-first terminal user interface (TUI) built with [Textual](https://textual.textualize.io/) and [Rich](https://rich.readthedocs.io/). It unifies three automotive embedded workflows inside one offline terminal window:

1. **Cross-Artefact Validation** — parse a flash image (Motorola S-record or Intel HEX), an ASAM **A2L** calibration description, and a **MAC** (`TAG=hexaddr`) symbol map into one address space and surface every disagreement.
2. **Calibration Patching & CDFX Exchange** — edit scalar, array, curve, and 2D map parameters with live A2L limit checks, import ASAM **CDF 2.0 / 2.1 (`.cdfx`)** files, export calibration-consistent v2.0 change-set JSON, and write verified patched images.
3. **Relocation-Aware Comparison & Repeatable Flows** — compare firmware images, A2L files, MAC maps, and full calibration sets across relocated addresses, generate self-contained HTML engineering dossiers, and run multi-step calibration flows across variants.

No GUI, no daemon, no network calls, and no external services. Everything runs locally against files on disk on **Windows** and **Linux / POSIX** (XDG state/cache paths, native folder openers, clipboard integration, and 1-cell terminal glyphs). Distribution name `s19tool`; the installed terminal commands are `s19tui` (interactive TUI) and `s19` (headless CLI).

> **Writing convention:** Procedures in this document follow **ASD-STE100** structural rules (active voice, short imperative steps, one term per concept) while retaining standard embedded and CLI technical terms (`S-record`, `A2L`, `MAC`, `CDFX`, `CRC`, `endianness`, `TUI`, `CLI`).

---

<p align="center">
  <img src="docs/images/s19tui-rail-tour.gif" alt="s19tui cycling through Workspace, A2L Explorer, MAC View, Memory Map, Issues Report, Patch Editor, and A2B Diff" width="920" />
</p>

<p align="center">
  <sub>Real capture: native Textual SVG exports from a headless `S19TuiApp` loaded strictly with public synthetic fixtures under `examples/`. Regenerate with `python docs/images/capture_readme_media.py`.</sub>
</p>

---

## Why It Exists

An ECU flash image, its A2L description, and its MAC symbol map are produced by different toolchains at different stages of a release. They routinely drift apart: a symbol relocates in flash, an A2L stays pinned to an earlier build, or a MAC file is hand-edited. Individually each file parses cleanly; the mismatch appears only when you fuse all three into one address space.

![How cross-artefact validation works](docs/images/cross-artefact-pipeline.png)

<sub>Every symbol name, address, issue code, and count above comes from running the validation engine on `examples/case_07_stress_smoke/`.</sub>

All three parsers collect errors instead of aborting on the first malformed record. Parsed artefacts converge in `s19_app/validation/engine.py::validate_artifact_consistency`, which returns a `ValidationReport` of structured `ValidationIssue` records. Issue codes (`CROSS_MAC_S19_OUT_OF_RANGE`, `TRIPLE_NAME_ADDRESS_MISMATCH`, and peers) are a stable, test-verified contract.

---

## Core Terminology

| Term | Meaning |
|------|---------|
| **Flash image** | Motorola S-record (`.s19`, `.s28`, `.s37`, `.srec`, `.mot`, etc.) or Intel HEX (`.hex`, `.ihex`) binary image parsed by record structure rather than filename extension. |
| **A2L** | Open **ASAM MCD-2 MC** (ASAP2) calibration description defining symbol addresses, record layouts, conversion formulas, units, limits, curves, and 2D maps. |
| **MAC symbol map** | Plain-text `TAG=hexaddr` symbol-to-address listing cross-checked against both the flash image and the A2L. |
| **CDFX** | Open **ASAM CDF 2.0 / 2.1** (`.cdfx`) calibration exchange XML parsed with strict XXE, symlink, size, and depth guards and reconciled against the loaded A2L. |
| **Change-set (v2.0)** | Versioned JSON document (`"format": "s19app-changeset"`, `"version": "2.0"`) storing address- or symbol-keyed edits with undo/redo, live check verification, and A2L limit/overlap guards. |
| **Check spec (`.chk.json`)** | Non-mutating verification document asserting expected bytes at specific addresses or A2L parameters, attached to Patch Editor runs or A2B Diff reports. |
| **Project & Variants** | Saved workarea directory containing a `project.json` manifest that groups one or more named image/A2L/MAC assignments (`v` switches the active variant). |
| **Flow & Flow Set** | Ordered chain of typed blocks (`flows/<name>.json`) executed interactively in Flow Builder or across parallel/sequential lanes (`flowsets/<name>.json`) in Flow Execution. |
| **Workarea (`.s19tool/`)** | On-disk workspace holding transient loads, saved projects, change-sets, check specs, split outputs, CRC templates, and rotating logs. |

---

## Requirements

- **Python 3.11 or newer** — verified in GitHub Actions CI (`requires-python = ">=3.11"` in `pyproject.toml`).
- **Runtime packages** (installed automatically): `rich>=13.0`, `textual>=8.2.8,<9`, `markdown-it-py>=3`.
- **Supported terminals:** Windows Terminal, GNOME Terminal / VTE, Kitty, Alacritty, WezTerm, tmux, and SSH sessions (`>= 80x24` minimum; `>= 120x34` recommended for full multi-pane layouts).

---

## Quick Start

### 1. Install

```bash
git clone https://github.com/jav201/s19_app.git
cd s19_app
python -m venv .venv
source .venv/bin/activate         # Linux / macOS
# .\.venv\Scripts\Activate.ps1    # Windows PowerShell
pip install -e .
```

This installs one console script: **`s19tui`**. Optional extras:

```bash
pip install -e ".[dev]"       # pinned pytest-textual-snapshot + textual==8.2.8
pip install -e ".[evidence]"  # pillow>=10 for example GIF evidence tests
```

### 2. Launch

```bash
# Open an empty workbench
s19tui

# Load a synthetic example image immediately
s19tui --load examples/case_07_stress_smoke/firmware.s19

# Clear the per-user A2L disk parse cache and exit
s19tui --clear-a2l-cache
```

### 3. Essential First-Minute Flow

1. Press `Ctrl+L` (or `l`) to open the Load dialog and select a flash image, A2L file, MAC file, or saved project.
2. Inspect memory sections, hex bytes, and coverage statistics in **Workspace** (`1`), then jump to **Issues Report** (`5`) to review cross-artefact errors and warnings.
3. Press `Alt+1` through `Alt+4` (or click **Work ▾**, **Inspect ▾**, **Calibrate ▾**, **Flows ▾**) to browse grouped screens and sub-views, or press `Ctrl+K` to jump anywhere from the fuzzy command palette.
4. Press `?` inside any screen for step-by-step window help and active shortcuts.

---

## Navigation & Keymap Reference

`s19tui` uses a compact 3-row shell chrome so content panes keep maximum vertical space:
- **Top menu bar:** 4 navigation groups — **Work ▾** (`Alt+1`), **Inspect ▾** (`Alt+2`), **Calibrate ▾** (`Alt+3`), and **Flows ▾** (`Alt+4`) — plus active screen breadcrumb, size/tag badge, and `? Help`.
- **Unified fuzzy command palette (`Ctrl+K`):** instant search across all screens, quick actions (`Full Cal Set`, `Import CDFX`, `Split / Join`, `Reports Hub`, `Operations`, `Viewer settings`), and commands.
- **Curated 2-row KeyBar (bottom):** row 1 shows global actions (`^k` Palette, `^d` Density, `^l` Load, `^s` Save project, `x` Operations, `?` Help, `q` Quit); row 2 shows context shortcuts for the active window.

### Windows

Direct hotkeys switch between the twelve primary workbench screens. **Split / Join / Export** has no direct number key: open it from the command palette (`Ctrl+K`) or the **Calibrate ▾** menu.

| Key | Window | Navigation Group |
|-----|--------|------------------|
| `1` | Workspace — sections, hex dump, coverage stats, and A2L context | Work (`Alt+1`) |
| `2` | A2L Explorer — searchable tag table, list filter, detail card, and hex pane | Inspect (`Alt+2`) |
| `3` | MAC View — cross-checked MAC table with parse diagnostics and hex pane | Inspect (`Alt+2`) |
| `4` | Memory Map — coverage layout, entropy bands, and region inspector | Inspect (`Alt+2`) |
| `5` | Issues Report — cross-artefact findings grouped by severity with hex peek | Work (`Alt+1`) |
| `6` | Patch Editor — live staging sheet, CDFX import, checks, and patched-image write | Calibrate (`Alt+3`) |
| `=` | Check Editor — author `.chk.json` check specs for Patch and A2B Diff runs | Calibrate (`Alt+3`) |
| `7` | A2B Diff — unified Images, A2L, MAC, and Full Cal Set compare workbench | Inspect (`Alt+2`) |
| `8` | Flow Builder — compose and run multi-block calibration chains | Flows (`Alt+4`) |
| `]` | Flow Execution — run saved flows as sequential or parallel lanes | Flows (`Alt+4`) |
| `9` | Checks — read-only grouped results from the latest check run | Calibrate (`Alt+3`) |
| `0` | CRC Designer — parametric Rocksoft CRC authoring and known-answer verification | Calibrate (`Alt+3`) |

### Global & Context Keybindings

All bindings below live in `S19TuiApp.BINDINGS` (`s19_app/tui/app/core.py`), with `Ctrl+Q` and `Ctrl+P` inherited from Textual:

| Key | Action |
|-----|--------|
| `Ctrl+K` | Open the unified fuzzy command palette |
| `Ctrl+P` | Open Textual's built-in command palette |
| `Ctrl+D` | Cycle layout density (`comfortable` / `compact`) |
| `Ctrl+L` / `l` | Open the Load dialog (image, A2L, MAC, or project) |
| `Ctrl+S` / `s` | Save current artefacts as a project or variant |
| `p` | Open the Load Project picker |
| `U` | Unload all artefacts (image, A2L, MAC) |
| `r` | Refresh the workarea file list |
| `o` | Open the active workarea folder in the OS file manager |
| `v` | Select the active project variant |
| `x` | Open the Operations modal |
| `j` | Write parsed A2L metadata as JSON into `.s19tool/workarea/temp/` |
| `d` | Describe the highlighted A2L symbol (A2L Explorer) |
| `t` | Open the Reports Hub / report viewer |
| `b` | Generate a before/after report for the applied change-set |
| `c` | Confirm a lane waiting at an external step (Flow Execution) |
| `/` | Focus the window's find / filter box (Workspace, A2L Explorer, MAC View) |
| `g` | Focus the window's go-to-address box (Workspace, A2L Explorer, MAC View) |
| `k` | Open the colour and glyph legend scoped to the active window |
| `?` | Open window-scoped step-by-step help (or global keymap when outside a window) |
| `+` / `-` | Page the A2L or MAC table forward / backward |
| `PgDn` / `PgUp` | Page forward / backward (Issues Report, A2L Explorer, MAC View) |
| `,` / `.` | Page the Workspace hex viewer backward / forward |
| `Ctrl+Z` / `Ctrl+Y` | Undo / redo edits in the Patch Editor change-set |
| `q` / `Ctrl+Q` | Quit `s19tui` |

---

## Workbench Screens & Capabilities

### Workspace

Displays loaded artefacts, data sections with per-range validity bars, syntax-coloured hex/ASCII bytes, an interactive entropy strip, coverage statistics, and an A2L hierarchy summary.

![Workspace screen](docs/images/workspace.png)

### A2L Explorer

Resolves every A2L symbol against the loaded flash image. In-memory rows carry green `✓` indicators; symbols outside mapped flash ranges read `no` under **InMem**. Supports substring search, pasted multi-symbol list filtering (`Alt+P`), paging (`+`/`-`), tag description cards (`d`), and synchronized hex navigation.

![A2L Explorer screen](docs/images/a2l-explorer.png)

### MAC View

Cross-checks every MAC line against both the flash image and the loaded A2L. Duplicate symbols (`MEAS_000000`, `MEAS_000005`), address mismatches (`A2L_ADDR_MISMATCH`), and malformed lines (`ERR_PARSE`) are flagged inline rather than silently dropped.

![MAC View screen](docs/images/mac-view.png)

### Memory Map

Visualizes mapped flash regions with proportional entropy banding so you can distinguish executable code, calibration tables, and blank padding at a glance, paired with a live region inspector and hex peek.

![Memory Map screen](docs/images/memory-map.png)

### Issues Report

Aggregates every parser diagnostic and cross-artefact finding grouped by severity (`Errors`, `Warnings`, `Info`) with filter tabs and live hex peek. On `examples/case_07_stress_smoke/`, the engine reports **31 issues (8 errors, 23 warnings)**.

![Issues Report screen](docs/images/issues-report.png)

### Patch Editor

Provides an interactive two-pane calibration staging sheet and v2.0 change-set engine (`s19_app/tui/changes/`). Inspect decoded physical, decimal, hex, and UTF-8 values with inline A2L limit gauges, stage scalar or array/curve/map bench edits, undo/redo (`Ctrl+Z`/`Ctrl+Y`), import `.cdfx` calibrations via **Import CDFX**, and save/load versioned change-sets (`"format": "s19app-changeset"`, `"version": "2.0"` — retired v1 envelopes are rejected with `CHG-V1-FORMAT`). **Apply loaded changes** updates the loaded image in memory, and **Write file** (under **Save patched image as**) emits a new `.s19` / `.hex` file (becoming a new variant when inside a project).

![Patch Editor screen](docs/images/patch-editor.png)

### CDFX Calibration Import & Patch Export

Open **Import CDFX** from Patch Editor (or **Calibrate ▾**) to parse ASAM **CDF 2.0 / 2.1 (`.cdfx`)** files through a hardened single-pass XML parser (`s19_app/tui/services/cdfx_reader.py`) that rejects `<!DOCTYPE`/`<!ENTITY` XXE payloads, symlinks, oversized files, and excessive nesting. The reconciler (`s19_app/tui/services/cdfx_import_service.py`) encodes physical values (`VALUE`, `BOOLEAN`, `ASCII`, `VAL_BLK`, `CURVE`, `MAP`) against the loaded A2L, classifies every symbol (`ready`, `warning`, `blocked`, `unchanged`), and lets you:
- Stage selected entries directly into **Patch Editor**, write a **Check Spec**, or populate an **A2L Watchlist**.
- Export a calibration-consistent v2.0 **Patch JSON** with optional symbol addressing, Funnel `${VAR}` parameter bindings, and full round-trip A2L limit and overlap verification (`CHG-A2L-RULE` / `CHG-A2L-OVERLAP`).
- Generate Markdown and self-contained HTML CDFX import reports.

### Check Editor

Collects A2L parameters and raw memory ranges into a non-mutating **check spec** (`.chk.json`) asserting expected bytes. A check spec is never applied to an image; its assertions render in Checks (`9`) and in the `## Checks` section of A2B Diff reports. **Write .chk.json** writes the spec into the check home: the project's `checks/` folder with a project open, or the common `.s19tool/workarea/patches/` folder without one; the common folder's specs stay reachable in the Spec list as `library/<name>`.

### A2B Diff

Unifies four comparison modes under one workbench (`Images`, `A2L`, `MAC`, and `★ Full Cal Set`). In raw image mode, two images (project variants or external files) are compared into classified runs (`changed`, `only_a`, `only_b`) with synchronized dual hex panes, then exported as a Markdown file and a self-contained HTML file side by side (including `## Checks` when a check spec is attached).

![A2B Diff screen](docs/images/a2b-diff.png)

### Full Calibration Compare & Engineering Dossier

Under `A2B Diff › ★ Full Cal Set` (or **Inspect ▾ → Full Cal Set**), compare two complete calibration releases (Set A vs Set B: S19/HEX + A2L + optional MAC) with relocation awareness (`s19_app/tui/services/full_calibration_compare_service.py`). Symbols that merely shifted in flash are separated from true value changes, 2D calibration maps render cell-by-cell delta grids inside the inspector, and one click emits a self-contained HTML engineering dossier alongside Markdown output.

### Flow Builder

Composes an ordered chain of typed blocks — `LOAD`, `PATCH`, `CHECK`, `CRC`, `WRITE-OUT`, `A2B-DIFF`, `REPORT`, and `EXT-STEP` (an external step executed by the operator outside `s19tui`) — with Funnel variable substitution and runs it on the loaded image. Flows belong to a project and save under `flows/<name>.json`.

### Flow Execution

Executes saved flows as named lanes sequentially or in parallel (`s19_app/tui/services/flow_execution_service.py`). A lane paused at an external step waits until you confirm completion (`c`). Each execution writes `reports/<time>-chain-set-report.md` in the project, and reusable lane groups save under `flowsets/<name>.json`.

> **Security invariant:** The text of an external step comes from the flow file and is **never auto-executed** by `s19tui`. Read every external instruction before running it yourself, and import flows only from trusted sources.

### Reports Hub

Press `t` (or choose **Flows ▾ → Reports Hub**) to browse, filter, preview (with linkify and raw HTML disabled via `markdown-it-py`), and generate the workbench's unified Markdown and self-contained HTML reports from one desk (`s19_app/tui/screens_directionb/report_hub.py`).

### Checks

A read-only grouped view of the most recent check run, ordered `fail → uncheckable → pass` with per-group totals so failing bytes stand out immediately.

### CRC Designer

Authors parametric Rocksoft CRC definitions (width 8–64 bits, polynomial, init, input/output reflection, final XOR) starting from named industry presets (`s19_app/tui/operations/crc_designer_model.py`). Computes live known-answer verdicts (`MATCH`, `MISMATCH`, `NO-EXPECTED`) as you edit and saves reusable `*.crc.json` templates.

### Split / Join / Export

Open from the command palette (`Ctrl+K`) or **Calibrate ▾ → Split / Join**. Exports ranges from the loaded image — selected from A2L memory segments, image data ranges, or manual hex bounds — either split into one file per range or joined into a single output in Motorola S-record, Intel HEX, or raw binary under the project's `splits/` folder or `.s19tool/workarea/splits/`.

### Operations

Press `x` (or **Work ▾ → Operations**) to open the Operations dialog listing all entries registered in `s19_app/tui/operations/registry.py`. `crc` checks or writes CRCs over the loaded image from a CRC config. `extract` and `split_by_segment` are listed but not implemented yet: they answer `placeholder: <name> not yet implemented` and change nothing.

### Projects & Variants

A saved project is a directory under `.s19tool/workarea/<project>/` containing a `project.json` manifest. The manifest can declare **variants** — named image/A2L/MAC triples — with one active variant switched via `v`. When running a change-set across selected variants, each variant image parses in isolation so one failing variant never aborts the rest.

---

## Workarea, Cache & Platform State

`s19tui` keeps project state inside a local `.s19tool/` workarea next to the launch directory and keeps per-user caches in OS-standard user directories:

| Path | Purpose |
|------|---------|
| `.s19tool/workarea/temp/` | Transient file loads and A2L JSON exports written by `j` |
| `.s19tool/workarea/patches/` | Standalone change-sets and check specs saved without an open project |
| `.s19tool/workarea/splits/` | Standalone Split / Join / Export outputs without an open project |
| `.s19tool/workarea/<project>/` | Saved project (`project.json`, referenced artefacts, plus `patches/`, `checks/`, `templates/`, `flows/`, `flowsets/`, `reports/`, `splits/`, `external/`, and optional user-supplied `filters/`) |
| `.s19tool/templates/` | Standalone `*.crc.json` CRC Designer templates |
| `.s19tool/logs/s19tui.log` | Rotating application log (5 MB) |
| `$XDG_STATE_HOME/s19_app/recent_sources.json` | Per-user recent-sources store on Linux / POSIX (defaults to `~/.local/state/s19_app/recent_sources.json`; `%LOCALAPPDATA%\s19_app\recent_sources.json` on Windows) |
| Per-user A2L parse cache | Validated binary parse cache keyed by source hash; wipe anytime with `s19tui --clear-a2l-cache` |

---

## Supported Formats & Provenance

Every format supported by `s19tui` is open and publicly specified. No vendor-private or encrypted format is read.

| Format | Standard / Origin | Common Extensions | Parser |
|--------|-------------------|-------------------|--------|
| Motorola S-record | Motorola (16/24/32-bit `S19`/`S28`/`S37`) | `.s19` `.s28` `.s37` `.s` `.s1` `.s2` `.s3` `.sx` `.srec` `.mot` `.exo` `.mxt` | `s19_app/core.py` |
| Intel HEX | Intel | `.hex` `.ihex` | `s19_app/hexfile.py` |
| A2L | **ASAM MCD-2 MC** (ASAP2) | `.a2l` (with `.aml` companion) | `s19_app/tui/a2l.py` |
| MAC symbol map | Plain-text `TAG=hexaddr` convention | `.mac` and equivalents | `s19_app/tui/mac.py` |
| CDFX | **ASAM CDF 2.0 / 2.1** calibration XML | `.cdfx` | `s19_app/tui/services/cdfx_reader.py` |
| Change-set JSON (v2.0) | This project (`s19app-changeset` `2.0`) | `.json` / `.chk.json` | `s19_app/tui/changes/io.py` |

- **Extension-agnostic flash parsing:** `s19_app/core.py` and the load service inspect record structure rather than filename extension — `.mot` and `.srec` load identically to `.s19`.
- **MAC vs proprietary map packs:** `s19tui` reads only plain-text `TAG=hexaddr` files. It does **not** read proprietary aftermarket formats such as WinOLS `.kp`/`.olsx` or Bosch `.damos`/`.dcm`.
- **Open ASAM standards:** ASAM MCD-2 MC (A2L) and ASAM CDF 2.0/2.1 (CDFX) are published open standards independent of any tool vendor.

### Provenance

This project is built exclusively from **public specifications and public documentation**. Every fixture under `examples/` is synthetic and committed in-repo, and every screenshot, GIF, and CI SVG snapshot baseline renders strictly from `examples/` (enforced by [`docs/images/capture_readme_media.py`](docs/images/capture_readme_media.py) and `tests/test_tui_snapshot.py`). **No employer, customer, or proprietary artefact exists anywhere in this repository**, and none was used to develop or test it.

---

## Example Fixtures

All synthetic test fixtures under `examples/` are safe to load and experiment with immediately:

| Fixture | Purpose |
|---------|---------|
| `examples/case_00_public` | Public ASAP2 A2L samples + `MANIFEST.md` |
| `examples/case_01_basic_valid` | Clean baseline — checksum verification passes, zero overlaps |
| `examples/case_02_gaps_and_patch_targets` | Memory gaps plus calibratable A2L patch targets |
| `examples/case_03_overlapping_records` | Records writing overlapping address ranges |
| `examples/case_04_bad_checksums` | Deliberate S-record checksum failures |
| `examples/case_05_dense_mixed_content` | Dense mixed memory layout and records |
| `examples/case_06_large_nested_a2l` | Deeply nested / large A2L performance fixture |
| `examples/case_07_stress_smoke` | End-to-end triple exercising cross-artefact validation rules |
| `examples/case_08_release_demo` | Release walkthrough scenario notes |
| `examples/professional_validation` | 7 structured cases (baseline, patch targets, overlaps, bad checksums, out-of-order records, cross-reference inconsistencies, heavy fragmentation) |

---

## Architecture

```text
s19_app/
├── core.py                     # Motorola S-record parser, verifier, range builder
├── hexfile.py                  # Intel HEX parser and serializer
├── compare.py                  # Low-level byte-range image comparison
├── range_index.py              # Fast address-interval indexing
├── segment_ops.py              # Split / join / export range transformations
├── cli.py                      # Legacy module-only CLI (python -m s19_app.cli)
├── render/
│   ├── format.py               # Address/byte formatting utilities
│   └── hexview.py              # Shared hex/ASCII memory renderer
├── validation/
│   ├── engine.py               # Cross-artefact validation engine (S19/HEX + A2L + MAC)
│   ├── model.py                # ValidationReport & ValidationIssue contracts
│   └── rules.py                # Deterministic consistency rules & issue codes
└── tui/
    ├── app/                    # S19TuiApp shell, navigation, loading, projects, state
    ├── changes/                # v2.0 change-set engine (model, io, validate, apply, check)
    ├── operations/             # Parametric Rocksoft CRC kernel, designer model, registry
    ├── screens_directionb/     # Patch Editor V2, A2B Diff, Full Cal Compare, CDFX Import/Export, Reports Hub, Memory Map
    ├── services/               # Pure business services (CDFX, full cal compare, flow execution, HTML/MD reports)
    ├── a2l*.py                 # A2L parser, binary disk cache, definition encoder/decoder, label picker
    ├── top_menu.py             # Compact 4-group Variant B top bar & sub-view dropdowns
    ├── command_bar.py          # Unified fuzzy command palette
    └── rail.py                 # Screen taxonomy & status glyphs
```

---

## Headless CLI (`s19`)

Use `s19` (or `python -m s19_app.cli`) for scriptable CI checks, integrity audits, binary/calibration comparisons, CDFX exports, and unattended flow execution. Use `s19tui` for the interactive terminal workbench.

```bash
# Check tool version and verify S19 or Intel HEX firmware records
s19 version
s19 verify examples/case_01_basic_valid/firmware.s19 --strict

# Run cross-artefact integrity Audit v2 with MD/HTML report output
s19 audit --fw examples/case_01_basic_valid/firmware.s19 \
    --a2l examples/case_01_basic_valid/firmware.a2l \
    --mac examples/case_01_basic_valid/firmware.mac \
    --out audit-report.html --format html

# Compare two firmware images (exit code 2 with --fail-on-diff) and export MD/HTML diff reports
s19 diff examples/case_01_basic_valid/firmware.s19 examples/case_07_stress_smoke/firmware.s19 \
    --a2l examples/case_01_basic_valid/firmware.a2l --out diff-report --format both

# Reconcile an ASAM .cdfx file against A2L/firmware and export v2.0 Patch JSON
s19 cdfx-export changes.cdfx --a2l examples/case_01_basic_valid/firmware.a2l \
    --image examples/case_01_basic_valid/firmware.s19 --out cdfx_patch.json

# Compare two full calibration sets (firmware + A2L + optional MAC) and export deltas
s19 compare-cal \
    --a-image examples/case_01_basic_valid/firmware.s19 --a-a2l examples/case_01_basic_valid/firmware.a2l \
    --b-image examples/case_07_stress_smoke/firmware.s19 --b-a2l examples/case_07_stress_smoke/firmware.a2l \
    --out full-cal-report --format both --export-patch cal_deltas.json --fail-on-diff

# Execute a saved calibration flow inside its project workarea
s19 flow-run my_flow.json --project-dir .s19tool/workarea/demo --report flow-report.html

# Low-level S19 memory inspection and raw byte patching
s19 info examples/case_01_basic_valid/firmware.s19
s19 dump examples/case_01_basic_valid/firmware.s19 --start 0x80000000 --length 48
```

Headless subcommands: `info`, `layout`, `ranges`, `gaps`, `version`, `verify`, `audit`, `diff`, `cdfx-export`, `flow-run`, `compare-cal`, `update-checksums`, `dump`, `dump-by-range`, `dump-all`, `patch-str`, `patch-hex`, `save`.

- Set `PYTHONIOENCODING=utf-8` on legacy Windows `cp1252` consoles when printing UTF-8 status symbols.
- Run `s19 ranges <file>` before `s19 dump` when mapped memory offsets are unknown.

---

## Development & Testing

```bash
# Run the test suite
pytest tests -q

# Skip slow performance smoke tests
pytest tests -q -m "not slow"

# Skip layout-drift SVG snapshot baselines
pytest tests -q -m "not snapshot"

# Regenerate README screenshots and tour GIF from synthetic examples/
python docs/images/capture_readme_media.py
```

- **CI (`.github/workflows/tui-ci.yml`):** runs the lean suite on pull requests and the full suite on pushes to `main` and `main-tui` on Ubuntu / Python 3.11.
- **Canonical snapshot baselines (`.github/workflows/snapshot-regen.yml`):** regenerates `tests/__snapshots__/` exclusively on the canonical Ubuntu / Python 3.11 runner using public synthetic fixtures.

---

## Documentation

| Document | Covers |
|----------|--------|
| [docs/overview.md](docs/overview.md) | Product scope, target users, and workbench capabilities |
| [docs/architecture.md](docs/architecture.md) | Layered architecture, TUI shell, `changes/` and `operations/` engines, and safety contracts |
| [docs/user-guide/DOSSIER.md](docs/user-guide/DOSSIER.md) | Complete illustrated chapter-by-chapter operator guide |
| [REQUIREMENTS.md](REQUIREMENTS.md) | Strict EARS requirements canon per module (`S0`–`S17`) |
| [CLAUDE.md](CLAUDE.md) | Engineering conventions, commands, and layer rules |
| [PROJECT_RULES.md](PROJECT_RULES.md) | Docstring and function-design contract |
| [SECURITY.md](SECURITY.md) | Private vulnerability reporting policy and supported versions |
| [CHANGELOG.md](CHANGELOG.md) | Release notes |

---

## License

Licensed under the [Apache License, Version 2.0](LICENSE) — see [NOTICE](NOTICE) for attribution details.
