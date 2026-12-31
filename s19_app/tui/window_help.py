"""Per-window usage help — the ``?`` affordance + modal (batch-95 change 3,
HLR-140 / LLR-140.1..140.2).

Each shipped window gains a ``?`` ghost chip beside its title (left side of the
header row, never displacing the ``📂 Open <folder>/`` chip) and a focused-window
``?`` binding: while a widget of that window holds focus, ``?`` opens THIS
window's "how to use this window's functions" section instead of the app-wide
stock ``HelpPanel`` — the global ``question_mark`` binding (action
``show_help_panel``) stays untouched and still opens the panel whenever no
window-focused path claims the key (LLR-140.1).

The modal is the shipped :class:`~s19_app.tui.screens.VariantHelpScreen`
pattern (``screens.py:416``) generalized to the authored sections: the
title + numbered steps render through a ``markup=False`` ``Static`` so the
copy is verbatim — no Rich/console-markup parsing of the strings. The copy
lives in ONE editable home — :data:`WINDOW_HELP_SECTIONS` below — and every
section is code-authored (batch-101 Inc 14): each step names only the keys,
controls, folders and behaviour its window actually ships. The numbering is
generated at render time so steps can be deleted or reordered freely
without ever leaving a gap in the sequence.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, replace
from typing import Dict, Mapping, NamedTuple, Optional, Sequence, Tuple

from rich.cells import cell_len
from rich.style import Style
from rich.text import Text
from textual import events
from textual.actions import parse as parse_action
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Container, Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Button, Label, Static

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# The data home — one editable dict (LLR-140.2)
# --------------------------------------------------------------------------- #
#
# Keys are the windows' keys: the seven rail screens use their
# SCREEN_CONTAINER_IDS keys (``patch`` / ``checks`` / ``crc_designer`` /
# ``map`` / ``flow`` / ``a2l`` / ``workspace``), the Reports modal uses
# ``reports``, Split / Join / Export is ``split_join_export``, Flow
# Execution is ``flow_execution``, the Check Editor is ``check_editor``,
# and ``changes_file_notation`` documents the v2 change-set file notation.
# Every section is code-authored (batch-101 Inc 14): each step is written
# here, next to the window it describes, with no numbered prefix — the
# numbers re-render as ``N.`` at compose time.

WINDOW_HELP_SECTIONS: Dict[str, Dict[str, object]] = {
    #: batch-97 Inc-4 (D25, LLR-148.6): rewritten and CODE-authored like
    #: ``check_editor`` — no longer an md port, so outside TC-707's md census.
    #: One ``label — effect`` line per label, key and glyph the Patch Editor
    #: paints (TC-B97-32 parses this body). Since Inc-8 the window's keys
    #: (``WINDOW_KEYS["patch"]``) are the generated keys block (D27).
    "patch": {
        "title": "Patch Editor",
        "steps": (
            "Edit a change-set: the top lifecycle stepper tracks Draft → Staged "
            "→ Applied (RAM) → Written (disk), the filter row narrows the "
            "loaded A2L's parameters (Alt+G toggles Staged-only rows), the "
            "STAGING SHEET lists them one row "
            "each to stage an edit (Alt+R switches to the Raw Target Packer "
            "for typed multi-byte raw edits), and LANDS IN holds the Patch "
            "script, Inspector, JSON and Checks tabs. Load an S19/HEX image "
            "first (`^L`) to see the bytes an entry replaces.",
            "Patch script — the ledger of the document's entries, one row "
            "each, with the highlighted entry's BEFORE → AFTER bytes; enter "
            "reloads the highlighted row into the Raw Target Packer when raw "
            "mode is active.",
            "STAGING SHEET — ↑↓ select a row, enter moves to the formula "
            "input (or enters bench focus on curves, maps and arrays), ←→ "
            "choose an enum entry or move cells, shift+arrows select a range, "
            "pgup/pgdn page large benches, direct digit/sign/decimal typing "
            "edits cells with arrow commit-and-step, s (Set), d (+Δ), p (×%), "
            "1-key i (Interpolate), m (Smooth), u (Undo), a (inline STD_AXIS "
            "breakpoints), Alt+S stages a bench record, Alt+B or Ctrl+V opens "
            "the 2D Bulk Paste modal (Alt+I inserts, Alt+T toggles Phys/Hex), "
            "and esc steps back from input or axis mode to the sheet.",
            "new = — the formula input of a number row; enter stages the "
            "typed value.",
            "field = — the formula input of a bit mask row; enter stages the "
            "typed field value.",
            "text = — the formula input of a text row; enter stages the "
            "typed text.",
            "Phys — live physical value (or bench +Δ / ×% operand) of the "
            "selected row or bench cell (Alt+P focuses Phys; Alt+N snaps a "
            "precision refusal to the nearest representable value); editing "
            "recomputes Dec, Hex and UTF-8.",
            "Dec — live raw integer / byte-list decimal view (Alt+D focuses "
            "Dec); editing converts through the A2L datatype and conversion "
            "formula.",
            "Hex — live uppercase raw hex wire bytes in target LE/BE byte "
            "order alongside the logical `0x` word (Alt+X focuses Hex); "
            "editing updates Phys, Dec, UTF-8 and S19 memory preview.",
            "UTF-8 — live scrubbed UTF-8 / ASCII text preview (Alt+U focuses "
            "UTF-8); editing encodes into the parameter's byte span.",
            "Stage — stages the pending edit from the active 4-base editor "
            "into the change-set (same as enter on scalar/raw rows or Alt+S "
            "on bench rows).",
            "Revert — discards pending edits on the selected row and returns "
            "focus to the staging sheet (same as Esc).",
            "Inspector — shows the highlighted entry's BEFORE → AFTER bytes, "
            "the entry form and the DOCUMENT tally.",
            "JSON — shows the loaded document as read-only JSON under its "
            "stamp, and the editable paste buffer.",
            "Checks — shows the declaration faults and the check results, "
            "with Run checks.",
            "Filter — narrows the filter row's parameter list, and so the "
            "staging sheet, to names containing the typed text, or to every "
            "matching record when a list of names (new lines, commas, "
            "semicolons or spaces) is pasted; esc clears a pasted list.",
            "Prev — turns the filter row's list to the previous page; "
            "disabled on the first page.",
            "Next — turns the list to the next page; disabled on the last "
            "page, so a long A2L is walked page by page.",
            "Pick — includes the staging sheet's selected row in the shared "
            "parameter selection, or removes it when it is already included "
            "(the Check Editor's Include parameter).",
            "Add list — opens the bulk-add popup: paste many A2L names at "
            "once, separated by new lines, commas, semicolons or spaces; "
            "Include matches includes every listed name found in the A2L, "
            "Filter sheet narrows the staging sheet directly to those "
            "matches; esc closes the popup.",
            "Use parameter — on the Inspector tab, uses the staging sheet's "
            "selected row: copies its address and the loaded image's current "
            "bytes into the entry form; the document changes only through "
            "Add or Edit.",
            "Address — the entry's start address, `0x…` hex; in the Raw "
            "Target Packer (Alt+R), Alt+T cycles raw/u8/u16/u32/f32/utf8, "
            "Alt+E toggles LE/BE byte order, and enter stages the packed "
            "bytes with a live 16-byte WAS/NOW preview.",
            "String — a text value, written in the document's encoding.",
            "Bytes — every token is a hex byte (1–2 digits, `0x` optional); "
            "decimals are not accepted, e.g. `DE AD BE EF`.",
            "Add — appends the entry typed in the form.",
            "Edit — replaces the entry at the typed address with the form's "
            "value.",
            "Remove — removes the entry at the typed address.",
            "Edit JSON — on the Inspector tab, edits the highlighted entry "
            "as JSON, enabled for every document; on the JSON tab, opens the "
            "live serialized change-set in the full-size JSON editor for both "
            "draft and file-backed documents.",
            "Parse pasted — loads the paste buffer as the document.",
            "Undo — steps the document back one edit, enabled for every "
            "document.",
            "Redo — steps it forward again.",
            "Scope — cycles which variants Execute scope runs over.",
            "Execute scope — applies the document over the chosen variants.",
            "Save patched image as — the file name an applied image is "
            "written under.",
            "Format — toggles the output format between S19 and Intel HEX "
            "and shows the current format name; Width shows only for S19.",
            "Width — cycles the S19 record width of that file (32 or 16 "
            "bytes per line).",
            "Write file — writes the patched image (Alt+W while the save-back "
            "prompt is open).",
            "Don't save — closes the prompt without writing.",
            "Write before/after report — writes the report of the last "
            "save.",
            "Run checks — runs a check document's entries against the loaded "
            "image; uncheckable rows name their reason.",
            "File — picks a change file in the project's `checks/` and "
            "`patches/` then the common `library/`, or a typed path for "
            "Load.",
            "Load — loads the typed path (a pick in the list loads at once).",
            "Refresh — re-reads the file list (project files, then the "
            "library).",
            "Validate — checks the document against the loaded image (Alt+V).",
            "Apply loaded changes — writes the entries into the loaded image "
            "and offers to save it (Alt+A).",
            "Save — writes the document as a change-set file (Alt+J).",
            "Open patches/ — opens the folder change-set files live in: the "
            "project's, or the common `workarea\\patches\\` without a "
            "project.",
            "Import CDFX — opens the CDFX calibration importer inside the Patch Editor.",
            "Staged — toggles the staged-only filter (Alt+G) so the Staging Sheet lists only parameters with staged changes across all pages.",
            "Whole Bytes — opens the Whole-Bytes Type-Over Editor (Alt+R) to overwrite selected symbol bytes in hex, int, bool, ascii, or utf without forced padding.",
            "Back to Sheet — closes Whole-Bytes or Funnel mode and returns focus to the Staging Sheet (Esc).",
            "Funnel — opens the guided Funnel Contract Studio to bind staged entries to `${VAR}` placeholders and sync defaults to Flow Builder (F2 Auto, F3 Mode, F4 Clear, F5 Send).",
            "Jump — selects the highlighted Patch script ledger row's matching A2L parameter in the Staging Sheet.",
            "Unstage — removes the staged change for the selected Staging Sheet row or highlighted Patch script ledger row (Delete), with Undo recovery.",
            "Validate & Refresh — checks collisions, Funnel bindings, and image bounds against the loaded image and refreshes the live JSON view and verdict bar.",
            "Import Paste — shows or hides the editable Paste Import drawer on the JSON tab.",
            "? — opens this help.",
            "space — on a tab chip, opens its tab.",
            "enter — presses the focused chip or button.",
            "arrow keys — move the ledger highlight, and scroll the read-only "
            "JSON view.",
            "✓ — the entry's check passed.",
            "✗ — the entry's check failed.",
            "◐ — the entry could not be checked; Checks names the reason.",
            "· — the entry has not been checked yet.",
            "-- — in the BEFORE → AFTER bytes, an address the image does not "
            "hold.",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "checks": {
        "title": "Checks",
        "steps": (
            "Checks run in the Patch Editor (Run checks on its Checks tab); "
            "this window shows the last run, read-only.",
            "The top line tallies Pass / Fail / Uncheck. The list groups "
            "the entries by outcome: failed, then uncheckable, then passed, "
            "each under a header with its count.",
            "Click a row, or press Enter on it, to show the bytes around "
            "its address in the Hex Peek pane.",
            "An uncheckable entry is not a failure: it could not be "
            "verified (no image, address outside the image, declaration "
            "fault), and its row names the reason. Fix the change document "
            "or load the right image.",
            "The list shows at most 40 entries; when the run holds more, "
            "its last line says so.",
            "Run checks again after every edit.",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "crc_designer": {
        "title": "CRC Designer",
        "steps": (
            "Pick a preset (e.g. CRC-32/ISO-HDLC); presets are starting "
            "points, and every parameter (width, polynomial, init, "
            "reflection in and out, XOR out) stays editable.",
            "The self-test computes the CRC of `123456789`; it must read "
            "MATCH before you trust a custom set.",
            "Coverage computes CRCs over the ranges you type in Ranges "
            "(`start-end`, end excluded), in the loaded image: Intra gap "
            "and Join gaps choose how gaps are handled, Pad byte is the "
            "fill byte, and On conflict chooses what happens when a padded "
            "gap holds image bytes. It is a preview; nothing is written.",
            "Store placement shows where the CRC would be written (Address, "
            "Bytes, Store endianness). The CRC Designer never writes the "
            "image; Operations (`x`) writes CRCs from a CRC config.",
            "Save writes the algorithm as a template, `<Name>.crc.json`, "
            "into the project's `templates\\` folder, or without a project "
            "into the common `.s19tool\\templates\\` folder; Load reads the "
            "template typed in Load path.",
            "Open templates/ opens the folder Save writes to.",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "reports": {
        "title": "Reports",
        "steps": (
            "Reports belong to a project — load or save one first (`p` / "
            "`^S`).",
            "The list shows the project's `reports\\*.md` files, its "
            "generated reports newest first; pick one to view it.",
            "Filter picks a filter file from the project's `filters\\` "
            "folder, or takes a typed filter path, to write only part of a "
            "report; blank means the full report.",
            "Declared regions starts with the regions saved with the open "
            "project (empty when it has none) and keeps the lines of your "
            "last Generate; Save project stores them with the project. Add "
            "`name,start,end` lines to annotate region coverage in the "
            "generated report.",
            "Context bytes sets how many bytes of surrounding memory "
            "accompany each change in the report.",
            "Generate new report writes one Markdown file, "
            "`<time>-report.md`, into the project's `reports\\` folder; "
            "Open reports/ opens that folder.",
        ),
    },
    #: batch-97 Inc-8 (operator decision at the Inc-8 gate, LED-…97.41):
    #: CODE-authored — it left the help_sections.md census. The md port named
    #: `+ -`, `, .` and `g`, none of which acts on the Memory Map; the steps
    #: now name no key, and the keys block lists the window's own (`k`).
    "map": {
        "title": "Memory Map",
        "steps": (
            "Load an image (`^L`) to see where its bytes sit in memory.",
            "The band bar maps which addresses hold data — entropy "
            "colouring separates code-like from fill-like content.",
            "The ruler gives absolute addresses; the region list names "
            "each contiguous run with its span. Double-click a region to "
            "open it in the Workspace hex view.",
            "The inspector shows the highlighted region's details.",
        ),
    },
    #: batch-97 Inc-5 (D25, LLR-148.6): rewritten code-authored — one
    #: ``label — effect`` line per chip, field, key and glyph the Flow Builder
    #: paints; it left the ``help_sections.md`` fidelity census.
    "flow": {
        "title": "Flow Builder",
        "steps": (
            "Build a chain of blocks that runs on the loaded image: the "
            "pipeline shows each block as a card, in run order, joined by "
            "cables, and the area under Run lists each block's verdict. "
            "Flows are project-only: Save… and Load… use the project's "
            "`flows\\` folder.",
            "LOAD — picks a load block: it reads the image file named beside it.",
            "PATCH — picks a patch block: it applies a change doc to the image.",
            "CHECK — picks a check block: it verifies addresses against a "
            "check doc.",
            "CRC — picks a CRC block: it stamps CRCs from a CRC config file.",
            "WRITE-OUT — picks a write-out block: it writes the image to an "
            "output file.",
            "A2B-DIFF — picks an A2B diff block: it compares two images and "
            "writes a diff report.",
            "EXT-STEP — picks an external step: a human runs a command or "
            "follows an instruction outside the app, and the run pauses "
            "there until its log and output file are confirmed in Flow "
            "Execution.",
            "image file — the image a load block reads, relative to the "
            "project.",
            "change doc — the change-set a patch block applies.",
            "check doc — the check spec a check block verifies.",
            "CRC template — the CRC config file a CRC block reads (the "
            "same format as the Operations CRC config); a template the CRC "
            "Designer saves is not a CRC config and is refused.",
            "output file — the file a write-out block writes, or the file an "
            "external step leaves behind (an absolute path is preferred "
            "there).",
            "gating — advisory reports a failed check; block-own-op also "
            "stops the check block's own output.",
            "image A — the first A2B input: a file name, or #n for the output "
            "of block n.",
            "image B — the second A2B input, the same way; at least one input "
            "comes from this chain.",
            "· source — under a card's file input, where that file comes "
            "from: project, temp (the workarea temp folder), loaded (an "
            "artifact loaded now) or external (imported into the project's "
            "`external\\` folder); a bold `missing: <name>` names a ref "
            "nothing provides.",
            "Browse — beside a file ref field (and in the block edit "
            "dialog), opens a chooser listing the project's files, the "
            "workarea temp files and the loaded artifacts; a pick only "
            "fills the field — the block changes with Add or Save. A temp "
            "or loaded file outside the "
            "project is copied into the project's `external\\` folder "
            "first, so the chain can run it; an existing "
            "name gets a `-1`, `-2`, … suffix, never an overwrite.",
            "External path — in the chooser, type an absolute path and "
            "press Import to bring an outside file into the project's "
            "`external\\` folder; without a project the import refuses "
            "with `Load or create a project before importing an external "
            "file.`, and an unreadable file with `External file not "
            "readable: <name>`.",
            "A2L default — optional A2L file on a load block; sets the "
            "default symbol context for downstream patch blocks.",
            "A2L override — optional A2L file on a patch block; overrides "
            "the load block's A2L for that patch block only.",
            "mode — Terminal: a command run outside the app; Manual: an "
            "instruction for a human.",
            "command — the exact command run outside the app (Terminal mode).",
            "instruction — what the human does (Manual mode).",
            "log — the file the external step writes as its record; required.",
            "Add — appends a block of the chosen kind built from the fields "
            "beside it; an empty required field, or one holding a NUL "
            "character, is named on the line above Run and nothing is added.",
            "block # — the number of the block Copy takes; empty takes "
            "the last block. Edit and Remove use the same number, which "
            "must be between 1 and the chain's length.",
            "Copy — copies that block to the clipboard.",
            "Paste — appends the clipboard's block to the chain, checked "
            "against this project.",
            "Edit — opens the picked block in an edit dialog carrying its "
            "current values; Save replaces only that block, checked "
            "against this project, or names the refusal in the dialog.",
            "Remove — asks, then deletes only the picked block; variables "
            "and the clipboard are kept, and #n bindings are not rewritten.",
            "Variables — shows or hides the variables editor; the count is "
            "the number of variables declared.",
            "variable — a placeholder name of capitals, digits and _ (for "
            "example BOOST); a change doc writes it as ${BOOST}.",
            "value — the text the placeholder is replaced with when the chain "
            "runs.",
            "Add var — declares the variable, or replaces its value.",
            "Run — runs the chain on the loaded image; each block's verdict "
            "lands under Run, and a write-out block writes its file.",
            "Clear — empties the chain, its variables and the clipboard.",
            "Save… — saves the chain as `flows\\<name>.json` in the project.",
            "Load… — loads a saved chain; a file with an unsafe ref is refused "
            "and the current chain is kept.",
            "Open flows/ — opens the project's flows folder, where saved "
            "chains are kept.",
            "saved / unsaved — beside the flow name: whether the chain is "
            "saved to its file (unsaved in yellow).",
            "NOTICES — the run finished and some blocks reported notices.",
            "ISSUES — the run finished, but a block failed without stopping "
            "the chain.",
            "? — opens this help.",
            "enter — on a chip or a button, presses it.",
            "space — on a kind chip, picks that kind; on any other chip or "
            "button, presses it.",
            "◉ — a load block.",
            "▣ — a patch block.",
            "✓ — a check block (card and chip).",
            "⊕ — a CRC block.",
            "▼ — a write-out block.",
            "⏚ — an A2B diff block.",
            "» — an external step.",
            "≡ — a report block (only when a loaded flow carries one).",
            "─ — a cable between two blocks.",
            "▶ — the cable feeds the next block.",
            "● — a block that ran ok.",
            "◈ — a block that ran with notices.",
            "✗ — a block that failed.",
            "○ — a block that was skipped.",
            "□ — a block waiting for a human (an external step).",
            "REPORT — picks a report block: it auto-wires upstream blocks "
            "into a Markdown and/or HTML flow report (use Edit for the F2 "
            "facet matrix).",
            "format — on a report block, chooses Markdown (MD), standalone "
            "HTML, or Both.",
            "preset — on a report block, starts from All Auto, Checks Only, "
            "or Exec Summary.",
            "report title — optional custom heading for the generated flow "
            "report.",
            "Detect — scans Patch and Check JSON files referenced by the chain "
            "for `${VAR}` placeholders, auto-adds unambiguous defaults without "
            "overwriting declared values, and lists missing ones.",
            "Drop var — removes the named variable from the chain's variable "
            "table.",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "a2l": {
        "title": "A2L Explorer",
        "steps": (
            "Load an A2L (`^L`) to list its tags (measurements and "
            "characteristics) in the tag table, each with its address, "
            "length, values and the memory region it falls in.",
            "The box that says type part of a name — or paste a list narrows "
            "the table to the tags that match; All, "
            "Invalid and In-Memory choose which tags it lists; type in "
            "Find in tag table and press Find next to move to the next "
            "matching tag; Page Prev and Page Next turn its pages.",
            "`/` puts the cursor in Search ASCII text, the search box of "
            "the hex pane: Find Next finds that text in the loaded image's "
            "bytes. `g` puts it in Goto 0xADDR: Goto shows that address.",
            "`d` describes the highlighted tag, with its points for a CURVE "
            "or MAP tag. `j` writes the parsed A2L as JSON into the work "
            "area's `temp\\` folder.",
            "The Region column comes from the A2L's MEMORY_SEGMENT "
            "declarations (flash, ram or unknown); the A2L tab of Split / "
            "Join / Export lists the same segments.",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "workspace": {
        "title": "Workspace",
        "steps": (
            "Load files with `^L` / `l` — S19/HEX images, A2L, MAC. "
            "Loaded artifacts appear in the Loaded panel with their "
            "diagnostics.",
            "Save a project (`^S` / `s`) to gather the loaded files into "
            "one project folder; load one back with `p`.",
            "`o` opens the work area folder in the file manager; `r` "
            "refreshes the file list.",
            "`U` unloads everything (with per-artifact unload from the "
            "Loaded panel).",
            "Without a project, the files you save stay in the common "
            "folders under `.s19tool\\`: change-set and check files in "
            "`workarea\\patches\\`, Split / Join / Export files in "
            "`workarea\\splits\\`, CRC templates in `templates\\`.",
            "Navigate between screens from the 1-row top menubar (`Work`, "
            "`Inspect`, `Calibrate`, `Flows` via `Alt+1..4`, `Esc` to close), "
            "direct keys (`1`–`9`, `0`, `=`), or the command palette (`^K`).",
        ),
    },
    #: batch-101 Inc 14 (D7-26, F-30, F-37, F-41): code-authored; left the
    #: help_sections.md census.
    "split_join_export": {
        "title": "Split / Join / Export",
        "steps": (
            "The window exports parts of the loaded image (`^L`). Open it "
            "from the palette (`^K`, Split / Join / Export); `esc` closes "
            "it.",
            "`t` chooses where the ranges come from: the A2L's "
            "MEMORY_SEGMENTs, the image's own contiguous ranges (the "
            "default), or manual lines `0xSTART-0xEND` that you type, one "
            "per line, end included.",
            "Tick the ranges to export: `space` ticks the highlighted row, "
            "`a` ticks all, `n` none. The coverage column warns when a "
            "range has no bytes in the image.",
            "`m` switches the mode. Split writes one file per ticked "
            "range. Join packs the ticked ranges into ONE file: concat "
            "puts them back to back, fill keeps their offsets and pads the "
            "gaps between them.",
            "`g` switches the gaps: in split mode, skip keeps each file "
            "sparse and fill pads the holes in each range; in join mode, "
            "concat or fill. `p` switches the pad byte between 0x00 and "
            "0xFF.",
            "`f` switches the format (S19, HEX or BIN) for both modes. `d` "
            "switches the destination: project writes into the project's "
            "`splits\\` folder (the common one when no project is open), "
            "common into `.s19tool\\workarea\\splits\\`.",
            "`e` exports: split writes `‹stem›_‹segment›.‹ext›` per range, "
            "join writes one `‹stem›_joined.‹ext›`, where ‹stem› is the "
            "loaded image's file name without its extension. The NAMING "
            "line shows the name of the first file.",
            "When the export would write a large padded span or an empty "
            "file, the first `e` only warns; press `e` again to write.",
        ),
    },
    #: batch-97 Inc-6 (D10 / D25, LLR-148.6): CODE-authored like
    #: ``check_editor`` — one ``label — effect`` line per chip, field, key and
    #: glyph Flow Execution paints (TC-B97-32 parses this body). Since Inc-8
    #: its ``c`` key is in the generated keys block (D27).
    "flow_execution": {
        "title": "Flow Execution",
        "steps": (
            "Run saved flows as a set of lanes, one lane per chain: each lane "
            "shows its blocks as cards joined by cables, and each cable shows "
            "how the block before it ran. A lane that reaches an external "
            "step waits for a human until you confirm it. The run log under "
            "the lanes shows its newest 8 lines; the chain-set report under "
            "`reports\\` keeps every line.",
            "Import… — adds a lane from a saved flow (`flows\\<name>.json`); "
            "a flow with an unsafe ref is refused and the lanes are kept.",
            "sequential — Run runs the lanes one after another, in lane "
            "order (the default). Click a word to choose it; enter or space "
            "switches between the two.",
            "parallel — Run runs every lane at the same time; the run report "
            "records the mode.",
            "Run — runs every lane on its bound inputs and writes one "
            "chain-set report; Run and every Confirm stay disabled until the "
            "run ends.",
            "set name — the name Save Set saves the set under.",
            "Save Set — saves the lanes, their bound inputs and their last "
            "outputs as `flowsets\\<name>.json`.",
            "saved sets — the sets saved in this project; Load Set restores "
            "the one shown.",
            "Load Set — replaces the lanes with the saved set's lanes; an "
            "input whose file moved is named in its lane.",
            "image file — the image a lane's load block reads; type another "
            "file and press Bind.",
            "Bind — binds the typed image file to this lane only; the next "
            "Run reads it.",
            "Confirm — on a lane waiting for a human: you ran the external "
            "step and its log and output file exist, so the lane runs on from "
            "that step (its output file is copied into the session folder).",
            "REQUIRED — the line above the run log while a lane waits: it "
            "names the lane whose Confirm is highlighted, the one c confirms.",
            "Open session — opens the active project's folder, where a "
            "confirmed external step's output file is copied.",
            "saved / unsaved — beside the set name: whether the set is saved "
            "to its file (unsaved in yellow).",
            "? — opens this help.",
            "enter — on a chip or a button, presses it.",
            "space — on a chip or a button, presses it; on the mode switch, "
            "switches the mode.",
            "arrow keys — on the lanes area, scroll the lanes sideways and up "
            "or down.",
            "▓ — done: on a cable, the block before it ran ok; at a lane's head, "
            "the lane is done.",
            "░ — not run / skipped: the block has not run yet, or was skipped.",
            "✗ — on a cable: the block before it failed; at a lane's head: "
            "the lane failed.",
            "◇ — on a cable: the block before it finished with notices; at a "
            "lane's head: the lane finished with notices.",
            "□ — on a cable: it leads into a block waiting for a human; at a "
            "lane's head: the lane waits.",
            "▪ — owed by you before the lane can go on: the external step's "
            "log and output file, or an input whose file moved.",
            "◉ — a load block card.",
            "▣ — a patch block card.",
            "✓ — a check block card.",
            "⊕ — a CRC block card.",
            "▼ — a write-out block card.",
            "⏚ — an A2B diff block card.",
            "» — an external step card.",
            "≡ — a report block card.",
            "─ — a cable between two blocks.",
            "▶ — the cable feeds the next block.",
            "Set Report — includes or excludes this lane from the chain-set report.",
        ),
    },
    #: batch-97 Inc-3 (D10 / D25, LLR-148.6): CODE-authored like the tenth
    #: section below — not an md port, so outside TC-707's md census. One
    #: ``label — effect`` line per label, key and glyph the Check Editor
    #: paints (TC-B97-32 parses this body). Since Inc-8 its ``space`` key is in
    #: the generated keys block (D27).
    "check_editor": {
        "title": "Check Editor",
        "steps": (
            "Collect A2L parameters and memory rows into a check spec "
            "(`.chk.json`) whose fields ride the A2B diff report; a check "
            "spec is never applied.",
            "Filter — narrows the A2L PARAMETERS ledger to the names that "
            "contain the typed text.",
            "Include parameter — adds the highlighted ledger row to the "
            "REPORT FIELDS, or removes it when it is already included; the "
            "line under the ledger shows that row's full name and address.",
            "Add list — opens the bulk-add popup: paste many A2L names at "
            "once, separated by new lines, commas, semicolons or spaces; "
            "Include matches adds every listed name found in the A2L, and "
            "the summary line counts the included, the already included and "
            "the not found; esc closes the popup.",
            "Prev — turns the A2L PARAMETERS ledger to the previous page; "
            "disabled on the first page.",
            "Next — turns the ledger to the next page; disabled on the last "
            "page, so a long A2L is walked page by page.",
            "enter — on the ledger, includes or excludes the highlighted "
            "row, like space; on a chip or button, presses it.",
            "Fields — shows the included fields, one line each, then the "
            "memory-row form and the Validate verdicts.",
            "JSON — shows the check spec document the fields produce "
            "(read-only).",
            "Addendum — shows what the A2B diff report gains from this spec.",
            "Address — the memory row's start address, `0x…` hex or decimal.",
            "Label — the memory row's name in the report (optional).",
            "Size (bytes) — 1 to 8; the Fmt column shows it as u8 / u16 / "
            "u32 / u64.",
            "Add row — appends the memory row typed above.",
            "Remove row — removes the highlighted memory row.",
            "Spec — loads a check spec from the project's `checks/` then the "
            "common `library/` into the collector.",
            "Spec path — type a relative workspace path (`checks/`, `patches/`, "
            "`library/`, `temp/`) or explicit path to a `.chk.json` file; press "
            "Enter or Load to open it.",
            "Load — loads the check spec entered in Spec path.",
            "Refresh — rescans the spec folders and updates the Spec dropdown.",
            "Write as — the file name Write .chk.json saves under.",
            "Validate — checks the fields against the loaded image; the "
            "verdicts show under the memory form.",
            "Write .chk.json — writes the check spec; nothing is applied to "
            "the image.",
            "Report — writes Markdown and HTML check reports with A2L metadata "
            "and Hex/Dec/Physical/UTF-8 values; nothing is applied to the image.",
            "Open checks/ — opens the project's checks folder, where check "
            "specs are kept.",
            "Open patches/ — without a project, opens the common patches "
            "folder, where check specs are kept.",
            "? — opens this help.",
            "✓ — the ledger row is included in the REPORT FIELDS.",
            "◆ — a REPORT FIELDS line for an included parameter.",
            "▪ — a REPORT FIELDS line for a memory row: its address, its "
            "width (u8 … u64) and its label, or `memory row` when none was "
            "typed.",
        ),
    },
    #: Tenth section (batch-96, TC-1802 — the 2026-10-18 PDF-bug request):
    #: CODE-authored (NOT ported from help_sections.md, so TC-707's md
    #: fidelity census stays scoped to the nine sections above). Documents
    #: the v2 change-set file notation (changes/io.py LLR-001.1/.2) so an
    #: operator can hand-write a change-set JSON in a text editor. Ships
    #: copy-only like ``split_join_export`` — no window key is consumed.
    "changes_file_notation": {
        "title": "Changes file notation",
        "steps": (
            "A change-set file is ONE JSON object (UTF-8) that you can "
            "hand-write in any text editor, then load (`^L`) or paste into "
            "the Patch Editor's paste buffer (JSON tab). The five envelope fields "
            "are required: `format` = `s19app-changeset`, `version` = "
            "`2.0`, `kind` = `change` (modifications) or `check` "
            "(expected values), `encoding` = a text codec such as `utf-8`, "
            "and `value_mode` = `text` or `codes`.",
            "`entries` is the array of changes, applied in document order. "
            "Each entry carries `type` — `bytes` or `string` — and an "
            "`address`; a `bytes` entry adds `bytes` (uppercase two-hex-"
            "digit tokens separated by spaces, e.g. `DE AD BE EF`), while "
            "a `string` entry adds `value` — the literal text under "
            "`value_mode: text`, or an array of code points under `codes`.",
            "`address` is a `0x…` hex string such as `0x800020` (a plain "
            "non-negative integer also parses). An entry may add the "
            "optional `symbol` with an A2L tag name, but the resolved "
            "address always stays beside it; unknown extra keys are "
            "ignored on load.",
            "The smallest hand-written change-set — one 4-byte patch at "
            "`0x800020`:\n"
            "```json\n"
            "{\n"
            '  "format": "s19app-changeset",\n'
            '  "version": "2.0",\n'
            '  "kind": "change",\n'
            '  "encoding": "utf-8",\n'
            '  "value_mode": "text",\n'
            '  "entries": [\n'
            '    {"type": "bytes", "address": "0x800020", "bytes": '
            '"DE AD BE EF"}\n'
            "  ]\n"
            "}\n"
            "```",
        ),
    },
    "mac": {
        "title": "MAC View",
        "steps": (
            "Inspect memory allocation records parsed from a MAC file alongside the loaded S19 or HEX image. Load an image first (`^L`) and attach a matching MAC file from the load dialog or workarea so address coverage and alignment checks populate live.",
            "Browse symbol records in the left table and select any row to jump the right hex pane directly to that record's address window. Use the inline search input (`/`) to filter records by name or address, or jump directly to an address with go-to (`g`).",
            "Step through large MAC record tables using the page controls (`+` and `-`) in the compact table footer bar. Records that fall outside loaded image ranges or fail alignment checks are flagged immediately in the status column.",
            "Open the colour and status Legend (`k`) to decode every MAC record badge without leaving the screen. When comparing two calibration builds, switch to Compare Hub from the Inspect menu or command palette (`^K`) and choose MAC Compare.",
            "All loaded MAC coverage diagnostics also feed Memory Map, Issues Report, and Unified Reports Hub automatically whenever a MAC artifact is attached to the active session.",
        ),
    },
    "issues": {
        "title": "Issues Report",
        "steps": (
            "Review all firmware, A2L, and MAC validation diagnostics collected from the active session in one read-only screen. Load an S19 or HEX image (`^L`) and any companion A2L or MAC files so validation findings populate automatically.",
            "Use the compact filter bar at the top to narrow the list to All findings, Errors only, or Warnings only, and inspect the live severity strip directly underneath to see total counts across categories.",
            "Move between grouped diagnostic pages using page keys (`pgdn` and `pgup`) and open the colour Legend (`k`) whenever you need the exact meaning of a severity or issue classification marker.",
            "Select any validation finding row in the left list to inspect its surrounding byte window in the right hex context pane so you can verify address boundaries, overlaps, or out-of-range tags immediately.",
            "Switch to Workspace, A2L Explorer, or MAC View from the top menubar or command palette (`^K`) to inspect the underlying record, or export a full summary dossier through Reports Hub.",
        ),
    },
    "diff": {
        "title": "Compare Hub",
        "steps": (
            "Compare two firmware images or full calibration sets from one unified workspace. Use the top Compare Hub mode bar to switch between Images (Raw), A2L, MAC, and Full Cal Set views without losing your current session state.",
            "In Images (Raw) mode, choose side A and side B from loaded variants or explicit file paths, then run Compare to inspect changed byte runs side by side. Use the run list and window pagination controls shown in the key bar below when stepping through large spans.",
            "In A2L and MAC modes, compare two symbol definitions or memory-allocation tables to spot added, removed, relocated, or value-changed calibration parameters with relocation awareness across physical and raw bases.",
            "In Full Cal Set mode, load two paired S19/HEX, A2L, and optional MAC sets to reconcile symbol value deltas, relocated-only symbols, MAC drift, and unattributed raw byte coverage in one view, then export validated deltas to a Patch JSON file.",
            "Open the colour Legend (`k`) to decode diff highlight hues, or open Unified Reports Hub from the Flows menu or command palette (`^K`) to generate a print-first Markdown and HTML comparison report.",
        ),
    },
    "reports_hub": {
        "title": "Reports Hub",
        "steps": (
            "Generate print-first Markdown and HTML release dossiers for every active artifact in the current session from one unified catalog. Open Reports Hub from the Flows menu or command palette (`^K`).",
            "Dest — enter an explicit folder path or a relative folder resolved inside the workspace base directory, or leave blank to write into the active project's reports folder. Press Enter in Dest to refresh the recent report list immediately.",
            "Both / MD / HTML — choose the batch output format applied to all generated reports. The catalog subtitle reflects the active format and current selection count live.",
            "SESSION REPORT CATALOG — lists all nine report families with selection checkboxes, report titles, categories, READY or N/A availability badges, and supported format capabilities.",
            "Toggle — flips the highlighted catalog row between checked and unchecked; pressing Space on the catalog table toggles the same row.",
            "Select All / Clear — checks every READY report in the catalog or clears all selections in one step before launching a batch run.",
            "Generate Selected — writes the checked reports in the active format off the UI thread so you can close or navigate without freezing the terminal.",
            "Generate All — writes every READY report currently available in the session using the chosen format and destination folder.",
            "Refresh — rescan live session artifacts and recent files in the active destination folder without losing your window position.",
            "RECENT REPORTS — shows one single-line entry per recent file in the destination folder; focus the recent pane, move with Up or Down, and press Enter to open a report directly in the built-in viewer.",
            "Close — returns to the previous rail window without clearing session artifacts; press `?` whenever you need this guide again.",
        ),
    },
}

#: The shipped surfaces that seat an affordance (the ninth section,
#: ``split_join_export``, ships copy-only — inc-004 mounts its window);
#: batch-97 adds ``check_editor`` (Inc-3) and ``flow_execution`` (Inc-6).
SHIPPED_WINDOW_KEYS: Tuple[str, ...] = (
    "patch",
    "checks",
    "crc_designer",
    "reports",
    "map",
    "flow",
    "a2l",
    "workspace",
    "check_editor",
    "flow_execution",
)


def section_for(window_key: str) -> Dict[str, object]:
    """Return the authored section for ``window_key`` (raises on a miss)."""
    try:
        return WINDOW_HELP_SECTIONS[window_key]
    except KeyError:
        raise ValueError(f"unknown window-help section key: {window_key!r}") from None


def section_body_text(window_key: str) -> str:
    """Render the section's numbered steps as the modal body text.

    The ``N.`` numbering is generated here (never stored) so an operator
    edit that deletes or reorders steps can never leave a gap in the
    sequence. Joined with blank paragraphs, the VariantHelpScreen voice.
    """
    section = section_for(window_key)
    steps = section["steps"]
    assert isinstance(steps, tuple)
    return "\n\n".join(
        f"{number}. {step}" for number, step in enumerate(steps, start=1)
    )


_ANSI_OSC_RE = re.compile(r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)")
_ANSI_CSI_RE = re.compile(r"(?:\x1b\[|\x9b)[0-9:;<=>?]*[ -/]*[@-~]")
_FENCED_CODE_RE = re.compile(r"(?m)^[ \t]*```[^\n]*\n(.*?)\n[ \t]*```[ \t]*$", re.DOTALL)
_INLINE_CODE_RE = re.compile(r"`([^`\n]+)`")


def _scrub_help_text(raw: str, *, keep_tab: bool = True) -> str:
    """Strip 7-bit/8-bit OSC and CSI sequences and C0/DEL/C1 controls (C-17)."""
    cleaned = str(raw).replace("\r\n", "\n")
    cleaned = _ANSI_OSC_RE.sub("", cleaned)
    cleaned = _ANSI_CSI_RE.sub("", cleaned)
    out = []
    for ch in cleaned:
        code = ord(ch)
        if ch == "\n" or (keep_tab and ch == "\t"):
            out.append(ch)
        elif code < 32 or code == 127 or 0x80 <= code <= 0x9F:
            continue
        else:
            out.append(ch)
    return "".join(out)


def _append_inline_badges(out: Text, chunk: str, badge_style: Style) -> None:
    """Append ``chunk`` literally while rendering inline `` `token` `` spans with ``badge_style``."""
    pos = 0
    for match in _INLINE_CODE_RE.finditer(chunk):
        if match.start() > pos:
            out.append(chunk[pos : match.start()])
        out.append(match.group(1), badge_style)
        pos = match.end()
    if pos < len(chunk):
        out.append(chunk[pos:])


def format_help_markdown_text(
    raw: str,
    *,
    badge_style: Optional[Style] = None,
    code_style: Optional[Style] = None,
) -> Text:
    """Format help copy into a Rich ``Text`` with styled inline key/code badges and C-17 safety.

    Fenced code blocks are parsed first (stripping fence lines and leaving inner backticks
    verbatim); outside fences, inline backtick-delimited spans render with ``badge_style``
    and surrounding text appends literally (never via ``Text.from_markup``).
    """
    b_style = badge_style if badge_style is not None else Style(bold=True)
    c_style = code_style if code_style is not None else Style()
    cleaned = _scrub_help_text(raw, keep_tab=True)
    out = Text()
    pos = 0
    for match in _FENCED_CODE_RE.finditer(cleaned):
        if match.start() > pos:
            _append_inline_badges(out, cleaned[pos : match.start()], b_style)
        out.append(match.group(1), c_style)
        pos = match.end()
    if pos < len(cleaned):
        _append_inline_badges(out, cleaned[pos:], b_style)
    return out


def format_window_help_body(
    window_key: str,
    *,
    badge_style: Optional[Style] = None,
    code_style: Optional[Style] = None,
) -> Text:
    """Return the styled ``Text`` body for ``window_key`` while keeping ``section_body_text`` verbatim."""
    return format_help_markdown_text(
        section_body_text(window_key),
        badge_style=badge_style,
        code_style=code_style,
    )


def format_window_keys_text(
    raw: str,
    *,
    badge_style: Optional[Style] = None,
) -> Text:
    """Format ``key — label`` lines with styled key tokens while preserving plain text parity."""
    b_style = badge_style if badge_style is not None else Style(bold=True)
    cleaned = _scrub_help_text(raw, keep_tab=False)
    out = Text()
    lines = cleaned.split("\n")
    for idx, line in enumerate(lines):
        if idx:
            out.append("\n")
        if " — " in line:
            key_part, desc_part = line.split(" — ", 1)
            out.append(key_part, b_style)
            out.append(" — " + desc_part)
        else:
            out.append(line)
    return out


def open_window_help(app, window_key: str) -> bool:
    """Push the per-window usage-help modal (LLR-140.1's one seam).

    Args:
        app: The running ``S19TuiApp`` (anything with ``push_screen``).
        window_key: One of :data:`WINDOW_HELP_SECTIONS`.

    Returns:
        ``True`` when the modal was pushed. A key with no authored section
        pushes NOTHING (the boundary limb — a window without a section
        keeps the stock help only; a blank modal is never rendered), so
        callers that seat an affordance validate the key at construction
        (see :class:`WindowHelpChip`).
    """
    if window_key not in WINDOW_HELP_SECTIONS:
        return False
    app.push_screen(WindowHelpScreen(window_key))
    return True


class WindowHelpScreen(ModalScreen[None]):
    """Per-window "how to use this window" modal (LLR-140.1).

    Summary:
        Generalizes the shipped :class:`VariantHelpScreen` pattern from
        one fixed paragraph to the authored sections: the body
        renders the section's numbered steps through a ``markup=False``
        ``Static`` — the copy is operator-editable file-derived text, so
        no Rich/console-markup metacharacter (``**`` / backticks /
        brackets) may ever be interpreted (C-17 voice). Reuses the shared
        ``.modal-dialog`` box model. Dismissed by Close (self-handled) or
        Esc (a ``show=False`` binding, the ChangeSetJsonScreen sibling
        idiom) — the same dismissal pair the contract names.

    Data Flow:
        - ``compose`` builds a ``.modal-dialog`` with the section title,
          the ``#window_help_body`` ``Static`` seeded from
          :func:`section_body_text` (and the generated keys block) inside the
          ``#window_help_scroll`` container, and a Close button.
        - ``on_button_pressed`` dismisses with ``None`` on Close.

    Dependencies:
        Uses:
            - ``Static`` / ``Button`` / the shared ``.modal-dialog``
              classes / :data:`WINDOW_HELP_SECTIONS`
        Used by:
            - :func:`open_window_help` (the chips, the WindowSection
              binding, and inc-004's future Split / Join / Export window)
            - tests/test_window_usage_help.py
    """

    BINDINGS = [
        Binding("escape", "close_window_help", "Close", show=False),
        Binding("f1", "open_all_keys", "All keys", show=False),
        # batch-97 Inc-7 fix round (ux UX-F1): the body scrolls while Close
        # keeps the focus, so these keys work the moment the modal opens.
        Binding("up", "scroll_help('scroll_up')", "Scroll up", show=False),
        Binding("down", "scroll_help('scroll_down')", "Scroll down", show=False),
        Binding("pageup", "scroll_help('page_up')", "Page up", show=False),
        Binding("pagedown", "scroll_help('page_down')", "Page down", show=False),
        Binding("home", "scroll_help('scroll_home')", "Top", show=False),
        Binding("end", "scroll_help('scroll_end')", "Bottom", show=False),
    ]

    def __init__(self, section_key: str) -> None:
        if section_key not in WINDOW_HELP_SECTIONS:
            raise ValueError(f"unknown window-help section key: {section_key!r}")
        super().__init__()
        #: The window key whose section this modal renders.
        self.section_key = section_key

    def compose(self) -> ComposeResult:
        section = WINDOW_HELP_SECTIONS[self.section_key]
        tv = getattr(self.app, "theme_variables", None) or {}
        key_fg = tv.get("footer-key-foreground") or tv.get("accent") or None
        key_bg = tv.get("bg-base") or None
        code_fg = tv.get("accent-calm") or tv.get("accent") or None
        badge_style = Style(color=key_fg, bgcolor=key_bg, bold=True)
        code_style = Style(color=code_fg) if code_fg else Style()
        body = [
            Static(
                format_window_help_body(
                    self.section_key,
                    badge_style=badge_style,
                    code_style=code_style,
                ),
                id="window_help_body",
                markup=False,
            )
        ]
        keys_text = window_keys_text(self.app, self.section_key)
        if keys_text:
            body.append(
                Static(
                    format_window_keys_text(keys_text, badge_style=badge_style),
                    id="window_help_keys",
                    markup=False,
                )
            )
        yield Container(
            Label(str(section["title"]), classes="modal-title"),
            # batch-97 Inc-7: the steps and keys scroll inside the dialog, so a
            # section taller than the terminal keeps its title and Close on
            # screen and every line reachable by key.
            VerticalScroll(*body, id="window_help_scroll"),
            Container(
                Button(
                    "All keys  F1",
                    id="window_help_all_keys",
                    compact=True,
                ),
                Button(
                    "Close  esc",
                    id="window_help_close",
                    classes="modal-confirm",
                    compact=True,
                ),
                id="window_help_buttons",
                classes="modal-buttons",
            ),
            id="window_help_dialog",
            classes="modal-dialog",
        )

    def on_mount(self) -> None:
        self.query_one("#window_help_close", Button).focus()

    def action_scroll_help(self, action: str) -> None:
        """Run one of the help body's own scroll actions (``action_<name>``)."""
        getattr(self.query_one("#window_help_scroll", VerticalScroll), f"action_{action}")()

    def action_open_all_keys(self) -> None:
        """Dismiss window help and toggle Textual's full live keymap HelpPanel (R-TB1.17)."""
        app = self.app
        self.dismiss(None)

        def _toggle_help_panel() -> None:
            if app.screen.query("HelpPanel"):
                app.action_hide_help_panel()
            else:
                app.action_show_help_panel()

        app.call_after_refresh(_toggle_help_panel)

    def action_close_window_help(self) -> None:
        logger.info("WindowHelpScreen dismissed by escape.")
        self.dismiss(None)

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "window_help_all_keys":
            logger.info("WindowHelpScreen switched to full HelpPanel via All keys button.")
            self.action_open_all_keys()
        elif event.button.id == "window_help_close":
            logger.info("WindowHelpScreen dismissed by close.")
            self.dismiss(None)


class WindowHelpChip(Button):
    """The ``?`` ghost chip that opens a window's usage-help modal.

    Args:
        window_key: One of :data:`WINDOW_HELP_SECTIONS` — validated at
            construction so an affordance can never be seated for a
            section that does not exist (the no-orphan-seat limb).

    Sits beside the window title (left side of the header row), a no-key
    control like the ``📂 Open <folder>/`` chip — the focused-window ``?``
    binding rides :class:`WindowSection`, not this chip.
    """

    def __init__(self, window_key: str) -> None:
        if window_key not in WINDOW_HELP_SECTIONS:
            raise ValueError(f"unknown window-help section key: {window_key!r}")
        super().__init__(
            "?",
            id=f"window_help_{window_key}",
            classes="window-help-chip",
        )
        self.tooltip = "How to use this window"
        #: The window key whose section the press opens.
        self.window_key = window_key

    def on_button_pressed(self, event: Button.Pressed) -> None:
        """Handle this chip's own press (the message bubbles no further)."""
        if event.button is not self:
            return
        open_window_help(self.app, self.window_key)


class WindowSection(Container):
    """A rail-screen container carrying the focused-window ``?`` binding.

    Textual's binding chain walks ``focused.ancestors_with_self`` (screen,
    then app), so a ``question_mark`` binding on the rail container claims
    the key ONLY while a widget of THIS window is focused — the app-wide
    ``question_mark`` binding (stock ``HelpPanel``) stays untouched and
    fires whenever no window-focused path claims the key. ``show=False``
    keeps the chip out of the Footer and the stock HelpPanel listing.

    Args:
        window_key: One of :data:`WINDOW_HELP_SECTIONS` — the section the
            focused ``?`` opens.
    """

    BINDINGS = [
        Binding("question_mark", "show_window_usage_help", "Window help", show=False),
    ]

    def __init__(self, window_key: str, *children, **kwargs) -> None:
        if window_key not in WINDOW_HELP_SECTIONS:
            raise ValueError(f"unknown window-help section key: {window_key!r}")
        super().__init__(*children, **kwargs)
        self._window_help_key = window_key

    def action_show_window_usage_help(self) -> None:
        if self.app.screen.query("HelpPanel"):
            self.app.action_hide_help_panel()
            return
        open_window_help(self.app, self._window_help_key)


# --------------------------------------------------------------------------- #
# batch-97 Inc-8 — the window-key table (I-10) and the two-row key bar (I-11)
# --------------------------------------------------------------------------- #
#
# One table feeds row 2 of the key bar and the help modal's keys block, so the
# two cannot drift (D27). It stores binding KEYS only: every label is the
# description of the binding the key resolves to, read when the bar mounts.
# The app is passed in at runtime — this module imports nothing from app.py.


@dataclass(frozen=True)
class KeyEntry:
    """One row-2 entry: a bound key, its state condition, its owner.

    ``owner`` is ``None`` for a key of ``S19TuiApp.BINDINGS``, else a selector
    naming the widget (inside the window, or the window itself) whose class
    bindings hold the key. ``when`` names a condition the app evaluates on
    each paint (``has_image``, ``patch_history``, ``has_variants``); a false
    condition paints the token dimmed.
    """

    key: str
    when: Optional[str] = None
    owner: Optional[str] = None


#: Row 1, in display order (curated 7 globals, fitting whole at 80x24; E0 R2 / R-U1.18).
GLOBAL_KEYS: Tuple[str, ...] = (
    "ctrl+k", "ctrl+d", "ctrl+l", "ctrl+s", "x", "question_mark", "q",
)

#: Row 2 per window, in display order. The rows of workspace, patch,
#: check_editor, flow and flow_execution are the ones the prototype round
#: rendered (unfrozen under E0 Ruling R2 / R-U1.19 to drop Shift-required ``U``
#: from visible Workspace row 2 while keeping ``U`` bound in ``BINDINGS``).
WINDOW_KEYS: Mapping[str, Tuple[KeyEntry, ...]] = {
    "workspace": (
        KeyEntry("slash"), KeyEntry("g"),
        KeyEntry("comma", when="has_image"), KeyEntry("period", when="has_image"),
        KeyEntry("k"), KeyEntry("p"), KeyEntry("o"), KeyEntry("r"),
    ),
    "a2l": (
        KeyEntry("slash"), KeyEntry("g"), KeyEntry("plus"), KeyEntry("minus"),
        KeyEntry("d"), KeyEntry("k"),
    ),
    "mac": (
        KeyEntry("slash"), KeyEntry("g"), KeyEntry("plus"), KeyEntry("minus"),
        KeyEntry("k"),
    ),
    "map": (KeyEntry("k"),),
    "issues": (KeyEntry("pagedown"), KeyEntry("pageup"), KeyEntry("k")),
    "patch": (
        KeyEntry("ctrl+z", when="patch_history"), KeyEntry("ctrl+y", when="patch_history"),
        KeyEntry("v", when="has_variants"), KeyEntry("k"),
    ),
    "check_editor": (KeyEntry("space", owner="#check_param_table"),),
    "diff": (
        KeyEntry("k"),
        KeyEntry("f", owner="#ab_diff_panel"),
        KeyEntry("escape", owner="#ab_diff_panel"),
        KeyEntry("right_square_bracket", owner="#ab_diff_panel"),
        KeyEntry("left_square_bracket", owner="#ab_diff_panel"),
    ),
    "flow": (),
    "flow_execution": (KeyEntry("c"),),
    "checks": (KeyEntry("k"),),
    "crc_designer": (
        KeyEntry("alt+s", owner="#crc_designer_panel"),
        KeyEntry("alt+l", owner="#crc_designer_panel"),
        KeyEntry("left_square_bracket", owner="#crc_designer_panel"),
        KeyEntry("right_square_bracket", owner="#crc_designer_panel"),
    ),
    "split_join": tuple(
        KeyEntry(key, owner="#screen_split_join")
        for key in ("space", "a", "n", "t", "m", "g", "f", "p", "d", "e", "escape")
    ),
}

#: The rail keys row 2 offers after the window keys — only on the five windows
#: the prototype round rendered (PC-26: no go keys on the derived rows).
WINDOW_GO_KEYS: Mapping[str, Tuple[str, ...]] = {
    "workspace": (),
    "a2l": (),
    "mac": (),
    "map": (),
    "issues": (),
    "patch": ("equals_sign", "9"),
    "check_editor": ("6", "9"),
    "diff": (),
    "flow": ("right_square_bracket", "6", "equals_sign"),
    "flow_execution": ("8", "t"),
    "checks": (),
    "crc_designer": (),
    "split_join": (),
}

#: Help section -> the window whose keys block its modal shows; ``None`` shows
#: none (Reports is a modal, the notation section is copy only).
HELP_KEY_WINDOW: Mapping[str, Optional[str]] = {
    **{key: key for key in WINDOW_HELP_SECTIONS if key in WINDOW_KEYS},
    "split_join_export": "split_join",
    "reports": None,
    "reports_hub": None,
    "changes_file_notation": None,
}

#: The action that opens a window with no rail binding (its tag reads the
#: palette entry naming that action).
_OPEN_ACTIONS: Mapping[str, str] = {"split_join": "open_split_join_export"}

#: Mode-aware Row 2 key tables for active sub-views (E0 Ruling R2 / R-U1.20).
#: Every tag resolves via ``_SUBVIEW_OPEN_ACTIONS`` from ``EXTRA_PALETTE_ENTRIES``
#: and every key label resolves from live ``BINDINGS`` (zero hardcoded labels).
SUBVIEW_KEYS: Mapping[str, Tuple[KeyEntry, ...]] = {
    "reports_hub": (KeyEntry("space", owner="#report_hub_panel"),),
    "diff_a2l": (KeyEntry("k"),),
    "diff_mac": (KeyEntry("k"),),
    "diff_full_cal": (KeyEntry("k"),),
    "patch_cdfx": (
        KeyEntry("ctrl+e", owner="#cdfx_import_panel"),
        KeyEntry("m", owner="#cdfx_import_panel"),
        KeyEntry("ctrl+c", owner="#cdfx_import_panel"),
    ),
}

#: Non-default DOM container IDs for sub-view surfaces whose owner widget does
#: not live under ``#screen_<surface>`` (kept outside key-bar tables).
_SUBVIEW_CONTAINER_IDS: Mapping[str, str] = {
    "patch_cdfx": "cdfx_import_panel",
}

#: Palette action id that supplies the display tag for each sub-view surface.
_SUBVIEW_OPEN_ACTIONS: Mapping[str, str] = {
    "reports_hub": "open_reports_hub",
    "diff_a2l": "open_a2l_compare",
    "diff_mac": "open_mac_compare",
    "diff_full_cal": "open_full_cal_compare",
    "patch_cdfx": "open_cdfx_import",
}


@dataclass(frozen=True)
class KeyToken:
    """One painted token: the binding's key, display, label, action, owner.

    ``lead`` is painted before the token and is not clickable (the go
    separator). A ``tag`` token is the window name: never clickable. A
    disabled token paints whole in the dim colour and is not clickable.
    """

    key: str
    key_display: str
    label: str
    action: str
    owner: Optional[str] = None
    enabled: bool = True
    when: Optional[str] = None
    lead: str = ""
    tag: bool = False


class PackedRow(NamedTuple):
    """A packed key row: its text, the click ranges of its enabled tokens,
    how many tokens it dropped, and the ranges of its dimmed tokens."""

    text: Text
    hits: Tuple[Tuple[int, int, str], ...]
    dropped: int
    dimmed: Tuple[Tuple[int, int, str], ...] = ()


def _class_bindings(cls) -> list:
    bindings = []
    for klass in cls.__mro__:
        for item in klass.__dict__.get("BINDINGS", ()):
            bindings.append(item if isinstance(item, Binding) else Binding(*item))
    return bindings


def _binding_for(bindings, key: str, where: str) -> Binding:
    for binding in bindings:
        if binding.key == key:
            if not binding.description:
                raise ValueError(f"key {key!r} of {where} has an empty description")
            return binding
    raise KeyError(f"key {key!r} is not bound in {where}")


def _container_id(app, window: str) -> str:
    if window in _SUBVIEW_CONTAINER_IDS:
        return _SUBVIEW_CONTAINER_IDS[window]
    return app.SCREEN_CONTAINER_IDS.get(window, f"screen_{window}")


def owner_widget(app, window: str, selector: str):
    """The widget ``selector`` names: the window's container or a widget
    inside it."""
    container = app.query_one(f"#{_container_id(app, window)}")
    widget = app.query_one(selector)
    if widget is not container and container not in widget.ancestors:
        raise ValueError(f"{selector!r} is not inside window {window!r}")
    return widget


def _token(app, binding: Binding, **fields) -> KeyToken:
    return KeyToken(
        key=binding.key,
        key_display=app.get_key_display(binding),
        label=fields.pop("label", binding.description),
        action=binding.action,
        **fields,
    )


def resolve_window_tokens(app, window: str) -> Tuple[Tuple[KeyToken, ...], Tuple[KeyToken, ...]]:
    """Resolve ``window``'s entries and go keys against the live bindings.

    Raises ``KeyError`` for an unbound key and ``ValueError`` for an empty
    description, so the table can never paint a key the app lacks.
    """
    app_bindings = _class_bindings(type(app))
    tokens = []
    for entry in WINDOW_KEYS[window]:
        if entry.owner is None:
            binding = _binding_for(app_bindings, entry.key, "S19TuiApp.BINDINGS")
        else:
            widget = owner_widget(app, window, entry.owner)
            binding = _binding_for(_class_bindings(type(widget)), entry.key, entry.owner)
        tokens.append(_token(app, binding, owner=entry.owner, when=entry.when))
    go = tuple(
        _token(app, _binding_for(app_bindings, key, "S19TuiApp.BINDINGS"))
        for key in WINDOW_GO_KEYS[window]
    )
    return tuple(tokens), go


def resolve_subview_tokens(app, surface: str) -> Tuple[KeyToken, ...]:
    """Resolve ``surface``'s sub-view entries against live bindings (R-U1.20)."""
    app_bindings = _class_bindings(type(app))
    tokens = []
    for entry in SUBVIEW_KEYS[surface]:
        if entry.owner is None:
            binding = _binding_for(app_bindings, entry.key, "S19TuiApp.BINDINGS")
        else:
            widget = owner_widget(app, surface, entry.owner)
            binding = _binding_for(_class_bindings(type(widget)), entry.key, entry.owner)
        tokens.append(_token(app, binding, owner=entry.owner, when=entry.when))
    return tuple(tokens)


def subview_tag(app, surface: str) -> str:
    """Resolve ``surface``'s display tag from ``EXTRA_PALETTE_ENTRIES`` (R-U1.20)."""
    action = _SUBVIEW_OPEN_ACTIONS[surface]
    for label, entry_action in getattr(app, "EXTRA_PALETTE_ENTRIES", ()):
        if entry_action == action:
            return label
    raise KeyError(f"no palette entry opens sub-view {surface!r}")


def global_tokens(app) -> Tuple[KeyToken, ...]:
    """Row 1: the 7 curated global keys (E0 R2 / R-U1.18, no duplicate ``^p palette``)."""
    app_bindings = _class_bindings(type(app))
    return tuple(
        _token(app, _binding_for(app_bindings, key, "S19TuiApp.BINDINGS"))
        for key in GLOBAL_KEYS
    )


def more_token(app) -> KeyToken:
    """Row 2's overflow tail: the ``?`` binding relabelled ``more``."""
    binding = _binding_for(_class_bindings(type(app)), "question_mark", "S19TuiApp.BINDINGS")
    return _token(app, binding, label="more")


def window_tag(app, window: str) -> str:
    """The window's name: the description of the binding (or palette entry)
    whose action opens it."""
    action = _OPEN_ACTIONS.get(window, f"show_screen('{window}')")
    for binding in _class_bindings(type(app)):
        if binding.action == action:
            return binding.description
    for label, entry_action in getattr(app, "EXTRA_PALETTE_ENTRIES", ()):
        if entry_action == action:
            return label
    raise KeyError(f"no binding or palette entry opens window {window!r}")


def window_keys_text(app, help_key: str) -> str:
    """The help modal's keys block for ``help_key``: one ``key — label`` line
    per entry of the window it maps to; empty when it maps to none."""
    window = HELP_KEY_WINDOW.get(help_key)
    if window is None:
        return ""
    tokens, _ = resolve_window_tokens(app, window)
    return "\n".join(f"{token.key_display} — {token.label}" for token in tokens)


def _token_text(token: KeyToken) -> str:
    if token.tag:
        return f" {token.label} "
    return f" {token.key_display} {token.label} "


def _token_width(token: KeyToken) -> int:
    return cell_len(token.lead) + cell_len(_token_text(token))


def pack_key_row(
    tokens: Sequence[KeyToken],
    width: int,
    *,
    keep: frozenset = frozenset(),
    more: Optional[KeyToken] = None,
    styles: Optional[Mapping[str, Style]] = None,
) -> PackedRow:
    """Pack whole tokens into ``width`` cells (LLR-150.5).

    When every token fits, all are painted. Otherwise the mandatory tokens
    (indexes in ``keep``) and the ``more`` tail are reserved first, then the
    longest display-order prefix of the others that fits is kept — never a
    greedy skip — and ``more`` ends the row. No token is cut.
    """
    styles = styles or {}
    plain = Style()
    widths = [_token_width(token) for token in tokens]
    if sum(widths) <= width:
        kept = set(range(len(tokens)))
    else:
        budget = width - sum(widths[i] for i in keep) - (_token_width(more) if more else 0)
        kept = set(keep)
        for index, token_width in enumerate(widths):
            if index in kept:
                continue
            if token_width > budget:
                break
            budget -= token_width
            kept.add(index)
    dropped = len(tokens) - len(kept)
    painted = [tokens[i] for i in sorted(kept)]
    if dropped and more is not None:
        painted.append(more)
    text = Text(no_wrap=True, overflow="crop", end="")
    hits, dimmed = [], []
    for token in painted:
        if token.lead:
            text.append(token.lead, styles.get("separator", plain))
        if token.tag:
            text.append(_token_text(token), styles.get("tag", plain))
            continue
        start = text.cell_len
        if token.enabled:
            text.append(f" {token.key_display}", styles.get("key", plain))
            text.append(f" {token.label} ", styles.get("description", plain))
        else:
            dim = styles.get("dim", Style(dim=True))
            text.append(f" {token.key_display} {token.label} ", dim)
        (hits if token.enabled else dimmed).append((start, text.cell_len, token.key))
    if text.cell_len > width:
        text.truncate(width)
        hits = [hit for hit in hits if hit[1] <= width]
        dimmed = [hit for hit in dimmed if hit[1] <= width]
    return PackedRow(text, tuple(hits), dropped, tuple(dimmed))


class KeyRow(Static):
    """One row of the key bar, packed from its tokens on every paint."""

    COMPONENT_CLASSES = {
        "key-bar--key",
        "key-bar--description",
        "key-bar--tag",
        "key-bar--separator",
        "key-bar--dim",
    }

    def __init__(self, row: str, **kwargs) -> None:
        super().__init__("", **kwargs)
        self._row = row
        self._packed = PackedRow(Text(), (), 0)
        self._painted: Dict[str, KeyToken] = {}

    def render(self) -> Text:
        bar = self.parent
        assert isinstance(bar, KeyBar)
        tokens, keep, more = bar.row_tokens(self._row)
        styles = {
            role: self.get_component_rich_style(f"key-bar--{role}")
            for role in ("key", "description", "tag", "separator", "dim")
        }
        self._packed = pack_key_row(tokens, self.size.width, keep=keep, more=more, styles=styles)
        self._painted = {token.key: token for token in (*tokens, *([more] if more else []))}
        return self._packed.text

    async def on_click(self, event: events.Click) -> None:
        """Run the clicked token's action in its own namespace (H-1), never
        through the focused widget, so nothing is typed or pressed there."""
        event.stop()
        for x0, x1, key in self._packed.hits:
            if x0 <= event.x < x1:
                bar = self.parent
                assert isinstance(bar, KeyBar)
                await bar.run_token(self._painted[key])
                return
        for x0, x1, _key in self._packed.dimmed:
            if x0 <= event.x < x1:
                self.app.bell()
                return


class KeyBar(Vertical):
    """The two-row key bar (HLR-150): row 1 the global keys, row 2 the active
    window's tag, keys and go keys.

    Reads the app at runtime: ``_active_screen_key`` (the active window),
    ``key_condition(when)`` (a ``when`` condition) and ``check_action`` (an
    app key answering ``False`` there is left out). An OWNED key acts only
    while the focus is inside its window (the binding sits on a widget of it)
    and its owner's ``check_action`` allows it; otherwise it paints dimmed
    (operator decision at the Inc-8 gate, LED-…97.39). Repaints on the
    screen's bindings signal — focus changes and ``app.refresh_bindings()`` —
    with no timer.
    """

    def __init__(self, **kwargs) -> None:
        super().__init__(**kwargs)
        self._globals: Tuple[KeyToken, ...] = ()
        self._windows: Dict[str, Tuple[Tuple[KeyToken, ...], Tuple[KeyToken, ...]]] = {}
        self._tags: Dict[str, str] = {}
        self._subviews: Dict[str, Tuple[KeyToken, ...]] = {}
        self._subview_tags: Dict[str, str] = {}
        self._more: Optional[KeyToken] = None

    def compose(self) -> ComposeResult:
        yield KeyRow("global", id="key_bar_global")
        yield KeyRow("window", id="key_bar_window")

    def on_mount(self) -> None:
        self._globals = global_tokens(self.app)
        self._more = more_token(self.app)
        for window in WINDOW_KEYS:
            self._windows[window] = resolve_window_tokens(self.app, window)
            self._tags[window] = window_tag(self.app, window)
        for surface in SUBVIEW_KEYS:
            self._subviews[surface] = resolve_subview_tokens(self.app, surface)
            self._subview_tags[surface] = subview_tag(self.app, surface)
        self.screen.bindings_updated_signal.subscribe(self, self._bindings_changed)

    def _active_surface(self) -> Tuple[str, bool]:
        """Return ``(surface_key, is_subview)`` for mode-aware Row 2 (R-U1.20)."""
        for rh in self.app.query("#screen_reports_hub"):
            if not rh.has_class("hidden"):
                return ("reports_hub", True)
        window = self.app._active_screen_key
        if window == "diff":
            mode = getattr(self.app, "_diff_hub_mode", "images") or "images"
            if mode in ("a2l", "mac", "full_cal"):
                return (f"diff_{mode}", True)
        elif window == "patch":
            for panel in self.app.query("#cdfx_import_panel"):
                if not panel.has_class("hidden"):
                    return ("patch_cdfx", True)
        return (window, False)

    def on_unmount(self) -> None:
        self.screen.bindings_updated_signal.unsubscribe(self)

    def _bindings_changed(self, _screen) -> None:
        for row in self.query(KeyRow):
            row.refresh()

    def _app_check(self, token: KeyToken) -> Optional[bool]:
        _target, name, params = parse_action(token.action)
        return self.app.check_action(name, params)

    def _owner_live(self, window: str, token: KeyToken) -> bool:
        """An owned key acts only while the focus is inside its window and the
        owner's own ``check_action`` allows the action."""
        container = self.app.query_one(f"#{_container_id(self.app, window)}")
        focused = self.app.focused
        if focused is None or (focused is not container and container not in focused.ancestors):
            return False
        owner = owner_widget(self.app, window, token.owner)
        _target, name, params = parse_action(token.action)
        return owner.check_action(name, params) is True

    def row_tokens(self, row: str):
        """(tokens, mandatory indexes, overflow tail) of ``row`` right now."""
        if row == "global":
            keep = frozenset(i for i, t in enumerate(self._globals) if t.key == "question_mark")
            return list(self._globals), keep, None
        surface, is_subview = self._active_surface()
        if is_subview:
            entries = self._subviews[surface]
            go: Tuple[KeyToken, ...] = ()
            tag_label = self._subview_tags[surface]
        else:
            entries, go = self._windows[surface]
            tag_label = self._tags[surface]
        tokens = []
        for token in entries:
            if token.owner is not None:
                tokens.append(replace(token, enabled=self._owner_live(surface, token)))
                continue
            allowed = self._app_check(token)
            if allowed is False:
                continue
            enabled = allowed is True and (
                token.when is None or self.app.key_condition(token.when)
            )
            tokens.append(replace(token, enabled=enabled))
        go_tokens = [token for token in go if self._app_check(token) is not False]
        if go_tokens:
            go_tokens[0] = replace(go_tokens[0], lead=" · go" if tokens else " go")
        tag = KeyToken("", "", tag_label, "", tag=True)
        return [tag, *tokens, *go_tokens], frozenset({0}), self._more

    async def run_token(self, token: KeyToken) -> None:
        """Run ``token``'s action: an app key through ``app.run_action``
        (which honours ``check_action``), an owned key on its owner widget."""
        if token.owner is None:
            await self.app.run_action(token.action)
        else:
            surface, _ = self._active_surface()
            widget = owner_widget(self.app, surface, token.owner)
            await widget.run_action(token.action)
