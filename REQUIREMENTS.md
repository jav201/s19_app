# Requirements — s19_app

Status: the requirements canon. Built 2026-11-01 from the strict EARS review reconciled with s19_app e279c8b (batch-100 closed); it replaces the earlier canon of e273181.

This file holds every requirement of s19_app as one strict EARS sentence, grouped in 18 modules (S0 … S17). Each module gives its **context notes** first (terms, formats and lists the rows use; a note never says what the system does) and then its **requirements**, one row each: `| Id | Form | Requirement |`.

- **Rationale and code state:** the reasons for each wording (the module's decisions `D<n>-k`), what the old text said, and whether the code meets each row today (the "Code today" column) are in `docs/requirements/review/S<n>-ears-strict.md`, a snapshot as of s19_app e273181: its "Code today" column is not kept current. A `D<n>-k` cited in a note refers to that file.
- **Earlier canon:** the text this file replaced is kept verbatim in `docs/requirements/history/`. Every retired batch id (HLR-/LLR-) maps to the rows that absorbed it in S0's table (S0.2). Section references in code comments (for example `§3`, `§6.5 Amendment F-1`) point to that earlier file.
- **Changing a requirement:** edit the row here, in place, through a dev-flow increment; a split keeps the parent id with `.1`, `.2`; a new row gets a new id in the module's prefix. Rows are checked by `tests/test_requirements_canon.py`.

## Rules for every row


- **E1 · Form.** Each row is exactly one of:
  - `The system shall <response>.` (ubiquitous: always true)
  - `When <event>, the system shall <response>.` (something happens at a point in time)
  - `While <state>, the system shall <response>.` (a state of the system that lasts)
  - `If <unwanted condition>, then the system shall <response>.` (a defect in the input, a missing file, a bad argument)
  - `Where <feature>, the system shall <response>.` (a feature a build or configuration may include or leave out)
  The subject is always "the system", never "it", "the loader" or "the parsed record".
- **E2 · Singular.** One `shall`, one verb, one object. No second sentence, no "and" between two responses, no "only if" or "unless" inside the response. An "only when" becomes two rows (one says when it happens, one says when it does not).
- **E3 · Alternatives in a condition.** A condition may list alternatives of the same kind ("type 03 or type 05") only when every alternative gets exactly the same response; each alternative is one test case. Where the response differs by format (S19 vs Intel HEX), the row is split. A condition may also join facts with "and" when all must hold at once (R-READ-006.1: the tally is at most 0xFFFF **and** differs from the S5 count). Each still has one response.
- **E4 · Pattern meaning.** `While` is for a state of the system (the address base the reader is using), never for a property of a record or a line. `Where` is for an optional feature, never for a command option: a command option is an event (`When the operator runs dump-by-range with --output <path>`). S1 has no optional feature, so no row uses `Where`.
- **E5 · Exact text.** A row that produces a message fixes its exact text, with `<placeholders>`, so a test can compare it.
- **E6 · Context notes define, rows require.** A context note holds terms, formats and lists that rows cite. Any sentence in a note that says what the system *does* moves to a row.
- **E7 · Ids.** A row split from an existing row keeps its id with `.1`, `.2` …; a new row gets a new id. Renumbering is for the batch.

---


Form column: U = ubiquitous; When = event; While = state; If = unwanted behaviour; Where = optional feature.

## Modules

| Module | Name | Rationale |
|---|---|---|
| [S0](#s0) | Project, documentation & process meta | [S0-ears-strict.md](docs/requirements/review/S0-ears-strict.md) |
| [S1](#s1) | S19 / Intel HEX reading & parsing | [S1-ears-strict.md](docs/requirements/review/S1-ears-strict.md) |
| [S2](#s2) | A2L & MAC symbols | [S2-ears-strict.md](docs/requirements/review/S2-ears-strict.md) |
| [S3](#s3) | Validation, issues & classification legend | [S3-ears-strict.md](docs/requirements/review/S3-ears-strict.md) |
| [S4](#s4) | Hex view & Memory Map | [S4-ears-strict.md](docs/requirements/review/S4-ears-strict.md) |
| [S5](#s5) | Workspace & file I/O | [S5-ears-strict.md](docs/requirements/review/S5-ears-strict.md) |
| [S6](#s6) | TUI shell, navigation & layout | [S6-ears-strict.md](docs/requirements/review/S6-ears-strict.md) |
| [S7](#s7) | Modal dialogs, input widgets & window help | [S7-ears-strict.md](docs/requirements/review/S7-ears-strict.md) |
| [S8](#s8) | Change documents, apply & save-back | [S8-ears-strict.md](docs/requirements/review/S8-ears-strict.md) |
| [S9](#s9) | Checks | [S9-ears-strict.md](docs/requirements/review/S9-ears-strict.md) |
| [S10](#s10) | Patch Editor | [S10-ears-strict.md](docs/requirements/review/S10-ears-strict.md) |
| [S11](#s11) | Projects, variants & manifest | [S11-ears-strict.md](docs/requirements/review/S11-ears-strict.md) |
| [S12](#s12) | Project reports | [S12-ears-strict.md](docs/requirements/review/S12-ears-strict.md) |
| [S13](#s13) | Operations & CRC | [S13-ears-strict.md](docs/requirements/review/S13-ears-strict.md) |
| [S14](#s14) | A↔B compare & diff reports | [S14-ears-strict.md](docs/requirements/review/S14-ears-strict.md) |
| [S15](#s15) | Flow engine | [S15-ears-strict.md](docs/requirements/review/S15-ears-strict.md) |
| [S16](#s16) | Flow Builder UI | [S16-ears-strict.md](docs/requirements/review/S16-ears-strict.md) |
| [S17](#s17) | Split / Join / Export | [S17-ears-strict.md](docs/requirements/review/S17-ears-strict.md) |


<a id="s0"></a>

## S0 · Project, documentation & process meta

### Context notes (informative)

#### CTX-README · The README (S0.1)

```text
README          README.md at the top of the delivered source tree. It is also the
                package's long description (pyproject.toml:36).
window          A window of S6 CTX-SHELL: the twelve rail windows and Split / Join /
                Export.
key             A key of S6 CTX-KEYS.
```

#### CTX-RETIRED · Classes of a retired batch id (S0.2)

```text
batch id        An HLR-<n> or LLR-<n>.<m> row of the table under "Retired ids"
                (the earlier canon's table of batch ids). An LLR takes the class of
                its HLR and is listed on the HLR's line.
S<n>: <ids>     Rows of review/S<n>-ears-strict.md.
absorbed        Review rows cover the HLR's behaviour. A fragment that no row covers is
                named "Residual" in the note and passed to its owner (section 5).
retired         The HLR records process, history, code placement, a test method or
                tool, or behaviour that was superseded or deleted.
gap             The behaviour is in the code today and no review row covers it. Listed
                with its owner group; S0 writes no row for another group.
batch-100 id    An HLR-<n> (with its letter) or LLR-<n>.<m> of batch-100's
                .dev-flow/2026-10-26-batch-100/01-requirements.md, HLR-163 …
                HLR-178. It takes the same classes as a batch id (D0-13).
AT-B100-NN,     The acceptance and test-case ids of batch-100 (tests/test_b100_*.py).
TC-B100-NN
batch-101 event An R-TST row of batch-101 (FORWARD-requirements-session.md, Inc 2 and
row             Inc 15) whose obligation names one fixed CI run, merge or tree. It takes
                the class retired (history; operator decision 2026-11-19).
```

---

#### CTX-CANON · The requirements file (S0.3)

```text
CTX-CANON  The requirements file
  form           One of U, When, While, If, Where.
  opening words  U      "The system shall "
                 When   "When <event>, the system shall "
                 While  "While <state>, the system shall "
                 If     "If <condition>, then the system shall "
                 Where  "Where <feature>, the system shall "
  module         One of S0 … S17, named in the file's module table.
  obligation word  The modal word that the opening words of every form
                 contain, written in lower case.
  one sentence   No full stop followed by a space and a capital letter
                 outside a `code span`.
```

#### CTX-RELEASE · Security policy, release notes and user guide (S0.4 … S0.6)

```text
security policy SECURITY.md at the root of the repository.
release notes   CHANGELOG.md at the root of the repository: one "## <version>" section
                per release, newest first.
user guide      docs/user-guide/ch*.md.
findings table  The table of docs/user-guide/DOSSIER.md §5.
fixed mark      The text "fixed in 1.0.0" appended to the Kind cell of a findings-table
                row; where 1.0.0 fixes the finding other than as its title reads, the
                mark goes on with ": <what 1.0.0 does>".
```

#### CTX-DOCHYG · Repository documents and paths (S0.7 … S0.10)

```text
repository document   A tracked file whose name ends in .md, .txt or .rst, except a file
                      under .dev-flow/, docs/requirements/, tests/goldens/ or
                      tests/__snapshots__/, and except REQUIREMENTS.md (S0.3 owns it).
tracked text file     A tracked file git does not mark binary, outside .dev-flow/ and
                      docs/requirements/, and other than REQUIREMENTS.md (S0.3 owns it).
repository path       A token in a repository document that starts with s19_app/, tests/,
                      tools/, docs/, examples/, prototypes/, .fast-dev-flow/, .github/ or
                      evidence/, preceded by no letter, digit, '.', '/' or '-', and running
                      to the first space, backtick, quote, ')', ']' or ','; a trailing '.',
                      ':', ';' or '/', a ':<line>' suffix and a '::<name>' suffix (a pytest
                      node or a symbol) are not part of it.
exists                A repository path exists when it names a tracked file or a folder
                      that holds a tracked file; a path with '*' exists when it matches at
                      least one tracked file (fnmatch; a trailing '/**' matches the folder).
removal mark          One of the words removed, deleted, historic, superseded, legacy,
                      no longer, moot, retired, moved, on the same line, any case. Per
                      physical line: a Markdown paragraph is one line, so one mark excuses
                      every token of its paragraph.
retired folder        .fast-dev-flow/ (the retired fast-dev-flow workflow's records) and
                      prototypes/ (removed 2026-11-05).
retired-folder path   A token .fast-dev-flow/<...> or prototypes/<...> preceded by no
                      letter, digit or '_'.
exempt line           A line of the table EXEMPT below, by file and line text.
s19tool shape         An occurrence of s19tool that is one of: .s19tool/ or .s19tool\ (the
                      work-area folder), s19tool/ (a path), s19tool.egg-info,
                      `pip <verb> s19tool`, or on a line that holds "Distribution name",
                      "module-only", "runs only as a module", "No `s19tool` console
                      script" or "what remains", or a removal mark.
module table          The table under "## 10. Composition" of docs/architecture.md whose
                      header holds "Paths it owns"; a module prefix is a `<folder>/**`
                      token of its "Paths it owns" column.
Python folder         A top-level folder that holds a tracked .py file.
archive folder        .dev-flow/design/archive/
local identity        A match of a form of _REDACTION_PATTERNS of
                      tests/test_suite_hygiene.py (home path, user-profile path, pytest
                      account folder, junit hostname, user@host prompt, UNC host path, LAN
                      address), an account or host name of the machine running the suite,
                      or a drive-letter path into a synced cloud folder
                      (<letter>:/My Drive/, either slash, any case). A sample path such
                      as C:\work\flash\app_v2.s19 is none of these.
EXEMPT                Lines the retired-folder rows skip (file · line text):
  X-1  .gitignore                  /prototypes/
  X-2  AT-TC-REGISTRY.jsonl        line 1, "not_scanned": [
  X-3  tools/seed_id_registry.py   "not_scanned": [  and
                                   for folder in (".dev-flow", ".fast-dev-flow"):
  X-4  tools/id_registry.py        for folder in (".dev-flow", ".fast-dev-flow"):
  X-5  .gitattributes              # fast-dev-flow.md is LF)
```

#### CTX-DOCINDEX · The entries docs/README.md links (S0.8)

```text
entry           A top-level entry of docs/ other than docs/README.md itself and
                docs/images/, or a root document: README.md, REQUIREMENTS.md,
                CLAUDE.md, PROJECT_RULES.md, SECURITY.md, CHANGELOG.md. The entries are
                taken from the tree. Today, in docs/: overview.md, architecture.md,
                engineering-rules.md, CENSUS-BASELINE-canon-mirror.md, requirements/,
                user-guide/.
link to an entry  A link whose target is the entry or a path inside it.
```

#### CTX-SUBMOD · Sub-modules the architecture map declares (S0.9)

```text
sub-module      s19_app/render/hexview.py, s19_app/render/format.py and
                s19_app/tui/flow_screens.py: the sub-modules inside product that the
                archived batch-92 and batch-94 declarations created.
facts           8: for each sub-module, what it encapsulates and what it exposes (6);
                for each render/ module, that it imports no s19_app.tui module (2).
                No import rule is a fact of flow_screens.py.
```

#### CTX-IFACE · Interface contracts of the architecture map (S0.9)

```text
contract        An interface contract of docs/architecture.md §11 that landed and is
                not superseded.
contracts       57: (a) 12 named contracts: the three Part B contracts (loaded_panel,
                screen_workspace, workspace_body), the four batch-92 surfaces
                (render.hexview, render.format, utils.safe_text, tui/__init__
                re-export) and the five batch-94 surfaces
                (PatchEditorPanel.ActionRequested, .chk.json artifact, flow_screens
                module surface, flow template / chain-set artifacts, rail invariant);
                (b) the 45 rows of the batch-97, batch-99 and batch-100 tables, named
                in the one table by their source tags: B97-I-1 … B97-I-11 (10 rows;
                the I-2/I-3 row carries two tags), B99-I1 … B99-I12 and B99-I2a (13
                rows), B100-I1 … B100-I22 (22 rows); 46 tags. One row may carry
                several tags.
saved-file contract  A contract whose Shape cell says "saved file": .chk.json
                artifact, flow template / chain-set artifacts, B100-I1 (project.json
                envelope), B100-I16 (derived_from key), B100-I9 (recent-sources
                store); 5.
```

#### CTX-ARCHIVE · Finished notes and their archive paths (S0.10)

```text
finished note   A note of the tree at c2cba35 that has an archive path:
  PENDIENTES-batch96.md
                .dev-flow/design/archive/PENDIENTES-batch96.md
  docs/crc-algorithm-designer/01-requirements.md
                .dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md
  tools/synth/VERIFY.md
                .dev-flow/design/archive/synth-case08-release-demo-VERIFY.md
architecture archive  .dev-flow/design/archive/architecture-batch-declarations-88-100.md:
                the §10–§11 amendment notes and the per-batch declarations of batches
                88 … 100 of docs/architecture.md, as blocks copied verbatim.
```

#### CTX-REMOVED · Files the tree holds no longer (S0.10)

```text
removed file    A file the tree holds no longer (it stays in git history):
  .fast-dev-flow/**                                  the retired workflow
  docs/diagrams/architecture.md                      superseded
  s19_app/tui/operations/requirements/REQ-crc.md     a second CRC source (S13 D13-17)
  examples/case_00_public/from_source_input.txt,
  examples/case_00_public/s19_sample.txt             read by no test, loader or tool
  tmp/stress_smoke/**                                moved by batch-36 to
                                                     examples/case_07_stress_smoke/
  examples/professional_validation/case_06_large_nested_a2l/**
                                                     a 54 MB duplicate of
                                                     examples/case_06_large_nested_a2l/
```

#### CTX-IDMAP · The old→new id map (S0.15)

```text
  map            The file docs/requirements/id-map.tsv: UTF-8, LF line ends, tab-separated, one header line
                 `old_id<TAB>new_id<TAB>change<TAB>origin`, then one entry per line.
  entry          One line of the map after the header.
  change         One of: rename (a canon row keeps its text under a new id), fold (a row that lived only in a
                 batch record enters the canon under a new id), retire (the id leaves with no successor).
  origin         rename/fold: the old id's defining place `<repo-relative path>:<line>@<commit>` (line = a positive
                 integer, commit = 7 to 40 lower-case hex digits); retire: non-empty decision text that names a
                 decision id (upper-case letters, an optional `-`, digits: e.g. `N6 = A (P-308)`).
  old id         An id in the old_id column, in one of two forms.
  R-form old id  R-<FAM>-<digits>[<letter>] (FAM = upper-case letters, digits and inner hyphens; digits = one or
                 more, unpadded allowed: R-ZZQ-7); the old id of a rename, or of a retire of a canon row.
  qualified batch id  <batch folder>/<batch id>: the batch folder name (e.g. 2026-07-01-batch-22), `/`, then any
                 id of that batch's record (HLR-…, LLR-…, US-…, R-…); the old id of a fold, or of a retire of an id
                 that lived only in a batch record. It resolves to exactly one record; it is never matched in text.
  new id         An id in the new_id column: R-<FAM>.<n> (n = a positive integer, no leading zero), or `-` for retire.
  canon row      The first cell of a row of a table headed exactly `| Id | Form | Requirement |` in REQUIREMENTS.md
                 (the parse_canon rule of tests/test_requirements_canon.py).
  pointer table  A table of S0.2 (CTX-RETIRED) in REQUIREMENTS.md headed exactly `| Id | Where it lives now | Note |`;
                 the ids it names are already resolved by S0.2 and never enter the map.
  highest number For a family FAM: the highest n among canon rows R-<FAM>.<n>, canon rows whose id is
                 R-<FAM>-<n> followed by an optional letter (either case) and optional `.<k>` parts (old-form,
                 letter-suffix and dotted rows of the family, deferred ones included), map new ids R-<FAM>.<n>
                 and ids R-<FAM>.<n> planned in this run (0 when there is none).
  free number    A number n with no canon row R-<FAM>.<n>, no entry whose new id is R-<FAM>.<n> and no id
                 R-<FAM>.<n> planned in this run.
  id token       An occurrence of an R-form old id in text not preceded by a letter, digit, `.` or `-`, and not
                 followed by a letter, a digit, `-<letter or digit>` or `.<digit>` (so R-ZZT-001 never matches
                 inside R-ZZT-001.1, and R-ZZQ-7 never inside R-ZZQ-70).
  shorthand citation  An R-form old id followed by shorthand: optional spaces, one of `/`, `..`, `…`, `–`, `,`,
                 optional spaces, an optional `-` and a three-digit number with an optional letter
                 (R-ZZT-010/011, R-ZZT-001 .. 007, R-ZZT-003, 006, R-ZZT-103 … 103b, R-ZZT-010, -011,
                 R-ZZT-031 / -034, R-ZZT-009 … -012); or `-<lower-case letter>` lists (R-ZZT-043-g/h); or `*`.
                 `/` with a 1- or 2-digit number is a test-case suffix (R-ZZT-005/5) and leaves a plain id token.
  citation       An id token or a shorthand citation.
  live file      A file tracked in git, other than the map the run reads, docs/requirements/id-map.tsv, files under docs/requirements/history/,
                 files under .dev-flow/ (records leave the repo in F4), AT-TC-REGISTRY.jsonl (append-only) and
                 tools/seed_id_registry.py (history, by its own docstring).
  runtime-read file  A live file on the tool's fixed list whose ids the program or the test collector reads as
                 data: tests/test_suite_hygiene.py in I0, plus any file an increment's E1 adds after re-checking
                 F0-B.
  skip report    The lines the rename tool prints after `# skipped`: `<path>:<line><TAB><class><TAB><id>` for a
                 citation, `<path><TAB><class>` for a whole file.
  exclusion list A text file, one repository-relative path or glob per line with `/` separators (a leading `./` is
                 dropped, `\` reads as `/`), `#` comments allowed.
```

### Requirements


#### S0.1 · The README (CTX-README; from S0 HLR-123)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-README.1 | U | The system shall include a README that gives the steps to install the system and the command that starts the TUI. |
| R-DOC-README.2 | U | The system shall describe each window of CTX-README in its README. |
| R-DOC-README.3 | U | The system shall list each key of CTX-README in its README with its action. |
| R-DOC-README.4 | U | The system shall describe in its README no window, key, command or file that the system does not provide. |

#### S0.2 · Retired batch ids: where each lives now (CTX-RETIRED)

The table below replaces the earlier canon's table of batch ids. It holds no requirement: each line is a pointer. A second table after it points the batch-100 ids (D0-13). A third table keeps the batch-101 event rows as history (operator decision 2026-11-19). A fourth table points the batch-102 clipboard ids that batch-103 Inc 1a reconciled (`.dev-flow/2026-11-05-batch-103/inc-1a/E1-rulings.md` section 4). A fifth table points the batch-only ids that batch 2026-11-20-cleanup reconciled (TR-02).

| Id | Where it lives now | Note |
|---|---|---|
| HLR-001 · LLR-001.1 … .4 | **retired** | Code placement (batch-92 move of the hex renderer to `s19_app/render/hexview.py`). Hex rows are S4.1. |
| HLR-002 · LLR-002.1 … .3 | **retired** | Code placement (range-index re-exports removed). |
| HLR-003 · LLR-003.1 … .3 | **retired** | Code placement (`safe_text` moved to `s19_app/utils.py`). The safe-text behaviour is S1: R-TUI.103 … R-TUI.105. |
| HLR-004 · LLR-004.1 … .3 | **retired** | Code placement (palette constants moved to `s19_app/render/format.py`). Colours are S3 CTX-LEGEND and S6 CTX-THEME. |
| HLR-005 · LLR-005.1, .2 | **absorbed** · S10: R-PE.12 … R-PE.19 | Unsaved-changes popup; a dropdown pick is guarded since batch-100 Inc 10 (R-PE.16, S10 D10-45; D10-20 done). |
| HLR-006 · LLR-006.1, .2 | **retired** | Deleted behaviour: the variant dropdown and variant help were removed in batch-94 (S10 D10-4). |
| HLR-007 · LLR-007.1, .2 | **absorbed** · S10: R-PE.80, R-PE.81 | The apply itself is S8.5. |
| HLR-008 · LLR-008.1, .2 | **absorbed** · S10: R-PE.10, R-PE.11, R-TUI-052.1 … .3 | Refresh rescans the folder (D10-5). |
| HLR-009 · LLR-009.1 … .3 | **absorbed** · S9: R-CHKED.1 … R-CHKED.53 | The Check Editor, S9.4 (D9-3). |
| HLR-010 · LLR-010.1, .2 | **absorbed** · S14: R-DIFF-CHK.1 … R-DIFF-CHK.11 | Check-spec addendum of the diff report, S14.6 (D14-6). |
| HLR-011 · LLR-011.1, .2 | **absorbed** · S9: R-CHKED.48 | Plain text on the Check Editor (S1 CTX-TEXT). |
| HLR-012 · LLR-012.1, .2 | **absorbed** · S3: R-VAL-032.1 … .3 | S3 replaces the INFO re-label: standard block names raise no issue (D3-12). |
| HLR-013 · LLR-013.1 … .3 | **retired** | Superseded by HLR-146 (one row of cards, S16 D16-3). LLR-013.3 (A2B diff block) is S15: R-FLOW-A2B.1 … .11. |
| HLR-014 · LLR-014.1, .2 | **absorbed** · S15: R-FLOW-A2B.1 … R-FLOW-A2B.11; S16: R-FB-ADD.1 … R-FB-ADD.18 | A2B diff block inputs and provenance. |
| HLR-015 · LLR-015.1, .2 | **absorbed** · S15: R-FLOW-FILE.1 … R-FLOW-FILE.10; S16: R-FB-SAVE.1 … R-FB-LOAD.11 | Flow files. |
| HLR-016 · LLR-016.1 | **absorbed** · S16: R-FB-RIB.3, R-FX-SCR.3 | Plain text on the flow screens. |
| HLR-017 · LLR-017.1, .2 | **absorbed** · S16: R-FX-SCR.1 … R-FX-LANE.12 | Lanes, S16.7. |
| HLR-018 · LLR-018.1, .2 | **absorbed** · S16: R-FX-SCR.1 … R-FX-LANE.12; S15: R-FLOW-CHAIN.1 … R-FLOW-CHAIN.10 | Inputs bound per chain. |
| HLR-019 · LLR-019.1, .2 | **absorbed** · S15: R-FLOW-CHAIN.1 … R-FLOW-CHAIN.10; S16: R-FX-RUN.1 … R-FX-RUN.14 | Sequential and parallel runs; the screen freezes during a run (S16 D16-15). |
| HLR-020 · LLR-020.1, .2 | **absorbed** · S16: R-FX-RUN.1 … R-FX-RUN.14; S15: R-FLOW-CHAIN.11 … R-FLOW-CHAIN.18 | Run log and chain-set report. |
| HLR-021 · LLR-021.1, .2 | **absorbed** · S15: R-FLOW-SET.1 … R-FLOW-SET.6; S16: R-FX-SET.1 … R-FX-SET.14 | Chain-set files. |
| HLR-122 · LLR-122.1 … .5 | **retired** | Process: adopting existing tests into the id registry (batch-91). Its LLRs name behaviour the group files now hold (parsers S1 and S8, A2L and MAC S2, screens S4 … S12); LLR-122.4 is S13.6 … S13.8. |
| HLR-123 | **absorbed** · S0: R-DOC-README.1 … R-DOC-README.4 | README part only; the developer documents are process (D0-7). |
| HLR-124 · LLR-124.1, .2 | **retired** | Process: id-registry hygiene (AT-043, token renames, reserved id blocks). |
| HLR-125 · LLR-125.1, .2 | **absorbed** · S4: R-TUI-074.2, R-TUI-062.10.1 … .3, R-MAP-PANE.1, R-MAP-PANE.2 | Inspector and map pane titles and subtitles; the pane look is design. |
| HLR-126 · LLR-126.1 … .4 | **absorbed** · S4: R-TUI-061.4 … .6, R-TUI-062.1 … .6, R-TUI-073.1, R-TUI-074.1 … .11 | Layout, first region selected, keyboard and mouse. |
| HLR-127 · LLR-127.1 … .4 | **absorbed** · S4: R-TUI-073.1 … .4, R-TUI-062.1 … .5 | Region rows (CTX-MAP); aligned columns are No today (D4-23). |
| HLR-128 · LLR-128.1 | **absorbed** · S4: R-TUI-074.6 … .8 | Peek rows. |
| HLR-129 · LLR-129.1 … .3 | **absorbed** · S4: R-TUI-041.1 … .4, R-TUI-061.1 | Stats line (in view at every scroll position of the region list) and band chips. |
| HLR-130 · LLR-130.1, .2 | **retired** | Test method: the wrap-audit harness. No-overflow rows are S4: R-TUI-103B.5, R-TUI-073.4. |
| HLR-131 · LLR-131.1 … .3 | **absorbed** · S4: R-TUI-061.4 … .6, R-TUI-103B.1, R-TUI-074.7 | Reflow by panel width. |
| HLR-132 · LLR-132.1 … .4 | **absorbed** · S3: R-LEGEND-MAP.1 … .5, R-LEGEND-MODAL-001.8; S4: R-TUI-062.10.1 | The Memory Map legend sheet (S3 CTX-LEGEND "map sheet", D3-27); its key line is S4's. |
| HLR-133 · LLR-133.1 | **retired** | History: a rule on one batch's diff (no command bar on the map). Find and go-to windows are S6 CTX-KEYS, S4 R-TUI-040.1. |
| HLR-134 | **absorbed** · S3: R-LEGEND-MAP.1 | Title `Map keys` of the sheet's fourth box (S3 CTX-LEGEND "map sheet"). |
| HLR-135 · LLR-135.1 … .7 | **absorbed** · S17: R-SEG-OPEN.1 … .6, R-SEG-SRC.1 … .20, R-SEG-MAN.1 … .9, R-SEG-PREV.1 … .19 | Widths, colours, CSS and SVG frames are out (S17 D17-2). |
| HLR-136 · LLR-136.1 … .6 | **absorbed** · S17: R-SEG-SET.1 … .14, R-SEG-PREV.1 … .19, R-SEG-OUT.1 … .18, R-SEG-EXP.1 … .14 | Split and join content; preview encoding. |
| HLR-137 · LLR-137.1 … .4 | **absorbed** · S17: R-SEG-OUT.1 … .18; S2: R-A2L-036.1 … .6 | The engine recipe is out (S17 D17-3); LLR-137.4 is S2's. |
| HLR-138 · LLR-138.1 … .4 | **absorbed** · S11: R-PROJ-GATHER.1 … R-PROJ-GATHER.9 | The gather, S11.4 (D11-9). |
| HLR-139 · LLR-139.1 … .3 | **absorbed** · S5: R-CHIP-001.1 … .11; S12: R-RPT-CHIP.1; S13: R-CRC-TEMPLATE-001.17 | Open-folder chips (S5 D5-35). |
| HLR-140 · LLR-140.1, .2 | **absorbed** · S7: R-WHELP.1 … R-WHELP.15 | Window help, S7.4. |
| HLR-141 · LLR-141.1, .2 | **absorbed** · S8: R-CHG-SYM.1 … R-CHG-SYM.10 | The Patch Editor symbol input (LLR-141.2) is deferred (S10 D10-13, D10-42). |
| HLR-142 · LLR-142.1, .2 | **absorbed** · S15: R-FLOW-SRC.1 … .10, R-FLOW-PATCH.4; S16: R-FB-ADD.17 | The Builder's A2L field is prototype first (S16 D16-25). |
| HLR-143 · LLR-143.1, .2 | **absorbed** · S15: R-FLOW-RPT.1 … .14; S14: R-DIFF-FLOWCHG.1 … .8 | Flow report and flow changes in the diff report. |
| HLR-144 · LLR-144.1 … .12 | **absorbed** · S10: R-TUI-063.1 … R-TUI-049.3.2 | The Patch Editor, S10.1 … S10.8 (D10-3, D10-12). |
| HLR-145 · LLR-145.1 … .10 | **absorbed** · S9: R-CHKED.1 … R-CHKED.53 | The Check Editor, S9.4. |
| HLR-146 · LLR-146.1 … .14 | **absorbed** · S16: R-TUI-059.20 … R-FB-PIPE.5 | The Flow Builder, S16.1 … S16.3. |
| HLR-147 · LLR-147.1 … .13 | **absorbed** · S16: R-FX-SCR.1 … R-FX-WAIT.13 | Flow Execution, S16.7 … S16.9. |
| HLR-148 · LLR-148.1 … .10 | **absorbed** · S5: R-CHIP-001.1 … .11; S7: R-WHELP.1 … .15; S9: R-CHKED.2, R-CHKED.17; S10: R-PE.60, R-PE.73; S16: R-FB-RUN.1 | Chips, help entries, empty-state lines. Glyph vocabularies (LLR-148.7) are design. |
| HLR-149 · LLR-149.1 … .6 | **absorbed** · S10: R-TUI-064.1 … .3; S9: R-CHKED.49, R-CHKED.50; S16: R-FB-RIB.5, R-FB-RIB.6, R-FX-SIZE.1, R-FX-SIZE.2 | The four editor windows at 118 × 54 or more and below it. |
| HLR-150 · LLR-150.1 … .7 | **absorbed** · S7: R-KEYBAR.1 … R-KEYBAR.15 | The key bar, S7.5. |
| HLR-151 · LLR-151.1 | **absorbed** · S7: R-LOADDLG.1, R-LOADDLG.54, R-LOADDLG.60, R-LOADDLG.70 | LLR-151.1 (the Load project dialog) is superseded by batch-100 HLR-173 (Inc 9b): the one Load dialog, S7.2. S11 R-TUI-013.4 is retired (S11 D11-55). |
| HLR-152 · LLR-152.1 … .3 | **retired** | Test tooling: the corpus generator `tests/fixtures/synth/generate.py` is not delivered. |
| HLR-153 · LLR-153.1 … .4 | **absorbed** · S1: R-IMG.6; S8: R-IMG-WRITE.1, R-S19-S0HEADER-001.1 | Image from data records; a written image keeps the source S0 (S8 D8-27; exports: S17 D17-33). |
| HLR-154 · LLR-154.1 … .3 | **absorbed** · S1: R-READ.5, R-READ-006.1, R-READ-006.2, R-READ-007.1 … .5, R-READ.8; S15: R-FLOW-SRC.1 … .10 | Integrity notices (S1 D-10); LLR-154.3 is the flow LOAD. |
| HLR-155 · LLR-155.1 … .8 | **absorbed** · S5: R-TUI-002.5, R-TUI-006.1, R-TUI-006.2; S8: R-PATCH-SAVE-FOLDER-001.10, R-CHG-003.18, R-CHG-003.19; S11: R-TUI-012.14; S13: R-CRC-WRITE-001.5 … .26; S15: R-FLOW-WRITE.1 … .8, R-FLOW-CHAIN.1 … .10 | Private staging and exclusive create are design. Reports that probe a free name first: S14 D14-11, S15 D15-12. |
| HLR-156 · LLR-156.1 … .4 | **absorbed** · S15: R-FLOW-PATCH.1 … .11, R-FLOW-RPT.1 … .14, R-FLOW-CHAIN.11 … .18 | PATCH step status. |
| HLR-157 · LLR-157.1 … .4 | **absorbed** · S8: R-CHG-002.1, R-CHG-003.8, R-CHG-003.21, R-CHG-003.23 | Save-back writes source plus document (S8 D8-3); the Patch Editor controls are S10.8 (D10-12). |
| HLR-158 · LLR-158.1 … .3 | **absorbed** · S2: R-A2L.24, R-A2L.25, R-A2L.26, R-A2L.27, R-A2L.56, R-A2L.57, R-A2L-058.1, R-A2L-058.2, R-A2L-058.3, R-A2L-006.7 | Decoding. Encoding is deferred with the symbol input (S10 D10-13, D10-42). |
| HLR-159 · LLR-159.1, .2 | **absorbed** · S13: R-CRC-CHECK-002.1 … .4; S15: R-FLOW-CRC.1 … .8 | Empty and partly covered CRC targets. |
| HLR-160 · LLR-160.1 … .5 | **absorbed** · S17: R-SEG-NAME.1 … R-SEG-PLACE.18 | Export names and placement, S17.7 (D17-12). |
| HLR-161 · LLR-161.1, .2 | **absorbed** · S10: R-PE.31 | The help-window note is S7's (passed by S10). |
| HLR-162 · LLR-162.1 … .3 | **absorbed** · S11: R-TUI-013.2; S7: R-LOADDLG.1, R-LOADDLG.24, R-LOADDLG.60; S5: R-WS-FILES.1, R-WS-FILES.3 | Pick by name; list the folder loads write into. The Load project dialog rows (S11 R-TUI-013.1, .3, .4) are retired into the Load dialog (S11 D11-55). |

**Batch-100 ids** (CTX-RETIRED "batch-100 id"; D0-13). One pointer line per HLR of batch-100 (HLR-163 … HLR-178 with every lettered sub-HLR, 42 ids), in the same classes. Rows cited are those of the 570b4b5 reconciliation.

| Id | Where it lives now | Note |
|---|---|---|
| HLR-163 · LLR-163.1 … .7 | **absorbed** · S5: R-TUI-006.1 … .5, R-TUI-002.9; S8: R-PATCH-SAVE-FOLDER-001.5, .6; S11: R-PROJ-002.2, R-PROJ-ROLLBACK.8; S17: R-SEG-PLACE.3, .5, R-SEG-EXP.12 | Reuse for every placement (S5 D5-38). LLR-163.2 (size before bytes) is design; LLR-163.3, .4, .6 were true at 093a7c0 (S8 D8-36, S17 D17-44); LLR-163.5 is the reused-variant status, LLR-163.7 the save plan's action words (S11 CTX-SAVE; `predict_placement` is mechanism, S11 D11-50). |
| HLR-164 · LLR-164.1 … .4 | **absorbed** · S11: R-TUI-012.5 … .15, .20, .21, R-TUI-013.2, R-PROJ-MERGE.1 … .3, R-PROJ-ROLLBACK.1 … .6, .12 | Name guards, merge, a failed save leaves nothing. The AST census of LLR-164.4 is mechanism (S11 D11-50, D11-51). |
| HLR-165 · LLR-165.1 … .4 | **absorbed** · S11: R-PROJ-RESET.1, .3, .4; S2: R-A2L-004.13; S5: R-WS-LOADED.6, .10 | Reset after the read, before the first install; `_session_snapshot` is a test seam (S11 D11-63). LLR-165.4 (an unload drops the parsed A2L) was in the code at 093a7c0 (S2 D2-32); S5's unload rows cite it. |
| HLR-166 · LLR-166.1, .2 | **absorbed** · S6: R-SHELL-FOCUS.3, .4, .5, .7, R-FOCUS-LOAD.1 | Focus after a load completes or is cancelled, and after the Load-result panel closes; the panel's own first focus is S11's (R-LOADRES.8). |
| HLR-167 · LLR-167.1 … .8, .6a … .6g | **absorbed** · S11: R-PROJ-IMAGE.1 … .14, R-PROJ-001.1 … .12, R-TUI-012.16, .17, .28, .29, R-SAVEDLG.16, R-SAVEDLG.24, R-PROJ-DOC.15 … .17; S10: R-PE.38, R-PE-039.1 … .4 | Emit on data (S11 D11-52, LED .14 over LED .13); the LLR-167.7 split is mechanism. LLR-167.8 (the Patch Editor's unsaved mark after Save project) is S10's (D10-46). |
| HLR-168 · LLR-168.1 … .4 | **absorbed** · S11: R-PROJ-SAVEBACK.1 … .3, R-PROJ-002.4, .10, .11, R-PROJ-WRITER.1 … .4, R-VAR-001.1, R-VAR-002.19, R-PROJ-IMAGE.13; S8: R-CHG-003.8, .19, .20 | Every in-project writer rewrites project.json (S11 D11-59). The save-back itself is unchanged; S8 cites the S11 rows (D8-37). |
| HLR-169 · LLR-169.1 … .9 | **absorbed** · S11: R-PROJCHK.1 … R-PROJCHK.18, R-PROJ-OPEN.1, .2, R-VAR-002.2, .14, R-MANIFEST-READ.3 … .11, .17, R-MANIFEST-WRITE.2, .3, R-MAN-WRITE-001.4, R-MAN-VERIFY-001.2, R-MANIFEST-KEEP.1 … .5 | Read cap 1 MiB (S11 D11-57); private staging is mechanism. |
| HLR-170 · LLR-170.1 … .3 | **absorbed** · S11: R-PROJ-DOC.1 … .22, R-MANIFEST-READ.15, R-MANIFEST-WRITE.5, .6 | The active change document is saved and reopened. |
| HLR-171 · LLR-171.1 … .1o, .5, .6 … .6b, .7 … .7c | **absorbed** · S11: R-SAVEAS.1 … R-SAVEAS.14, R-TUI-012.25 … .27, .29, .31, .32, R-PROJ-MERGE.2, R-PROJ-GATHER.10, .11, R-PROJ-ASSIGN-001.5 … .7, R-PROJ-ROLLBACK.14, .15; S16: R-FB-RIB.2; S13: R-CRC-TEMPLATE-001.12 | Save as copies the project. LLR-171.1l (the Flow panels follow the new folder) is S11 R-SAVEAS.8, cited by S16; LLR-171.5's `copied but not recorded` status is S11 R-PROJ-GATHER.10, cited by S13. |
| HLR-171a · LLR-171.2 … .2h | **absorbed** · S11: R-PROJ-A2LONLY.1 … .5, R-TUI-013.8, .20, R-PROJ-RESET.1; S5: R-WS-LOADED.5 | LLR-171.2e was retired by the batch (LLR-173.4a); its branch is a guard (S11 D11-68). LLR-171.2h (the A2L unload of an A2L-only session) is cited by S5's unload row. |
| HLR-171b · LLR-171.3 … .4j | **absorbed** · S11: R-PROJ-CONTAIN.1, R-TUI-012.15, .24, .34, .36, R-TUI-013.2, .15, .16, R-MAN-WRITE-001.5, R-MANIFEST-WRITE.8, R-PROJ-002.8; S15: R-FLOW-FILE.11, R-FLOW-SET.7 | LLR-171.4d was withdrawn by the batch. LLR-171.4i, .4j (a flow or a chain set is not saved outside the work area) are not implemented at 570b4b5: both S15 rows read No (S15 D15-18, code change). |
| HLR-172 · LLR-172.1, .1a … .1n, .2, .2a … .2k, .3 | **absorbed** · S5: R-RECENT-001.1 … .20, R-RECENT-002.1 … .9, R-RECENT-003.1; S7: R-LOADDLG.31, .32 | Per-user recent-sources store (S5 D5-45); the store problem's lines in the Load dialog are S7's. |
| HLR-172a · LLR-172.5, .5a … .5k | **absorbed** · S7: R-TUI-043.2, R-TUI-043.14 … .24, R-LOADDLG.64, .65, .68; S11: R-TUI-013.18 | A typed absolute project path opens the project; refusals by class (S7 CTX-LOADDLG). LLR-172.5j, .5k (one match function, one wording table) are implementation (S7 D7-13). S7 R-LOADDLG.66 is retired into S11 R-TUI-013.18 (S7 D7-34). |
| HLR-172b · LLR-172.4, .4a … .4f, .6, .6a … .6c | **absorbed** · S5: R-WS-FILES.1, .3, .5, .7 … .15; S11: R-TUI-013.2 | LLR-172.4 (one lister, AST census) is design (S5 D5-48); LLR-172.4e (names ending in a dot or a space) is S11's project list. |
| HLR-173 · LLR-173.1, .1e, .1g, .2, .2a … .2e, .2j, .2m, .3 … .3d, .4 … .4g, .4l, .4m, .6d, .6f, .6k … .6n, .7 | **absorbed** · S7: R-TUI-043.1, R-LOADDLG.1 … .53, R-DLG.1, CTX-KEYBAR row 1; S6: R-TUI-022.2; S11: R-TUI-013.2, .17 | One Load dialog (P-A verdict C). LLR-173.1, .1e, .6l are implementation (S7 D7-13); LLR-173.4a's folder rule is S11's project list; the palette labels of LLR-173.2m are S6's (D6-38). S7 R-LOADDLG.67 is retired into S11 R-TUI-013.17 (S7 D7-34). |
| HLR-173a · LLR-173.6, .6a … .6c, .4n | **absorbed** · S7: R-LOADDLG.44 … .50, .82; S11: R-TUI-014.4, R-LOADRES.18 | The `●` marks equal the installed set. The install half of LLR-173.4n and LLR-173.6a are S11's. The work-area row's `becomes the active variant of project <P>` line (LLR-173.6c) promises a sync the pick does not do (S11 D11-29). |
| HLR-173b · LLR-173.1f, .4h … .4k | **absorbed** · S7: R-LOADDLG.35, .36, .51, .52, .62, .71, .81 | A recent row reopens its recorded path; nothing is read at it before the load. |
| HLR-173c · LLR-173.1a … .1c, .2f, .2g | **absorbed** · S7: R-LOADDLG.54 … .63, R-TUI-043.2, R-TUI-043.15 | Enter, Alt+L and Load load the load source. |
| HLR-173d · LLR-173.2h, .2i, .5, .5a … .5e | **absorbed** · S7: R-LOADDLG.69 … .80 | An empty or refused load request is explained in the reason line. |
| HLR-173e · LLR-173.2k, .2l | **absorbed** · S7: R-DLG.2, R-DLG.9, R-TUI-043.3 | Escape and Cancel close the dialog and change nothing. |
| HLR-174 · LLR-174.1, .1b, .1c, .2, .2a, .2g, .2h, .2j, .2r, .2s, .2t, .3b, .4 … .4c | **absorbed** · S5: R-LOADQ-001.1, .4, .6, R-LOADQ-002.1 … .3, R-LOADQ-004.6 … .8, R-LOADQ-005.4, R-LOADQ-006.1 … .4; S6: R-BUSY-REFUSE.6; S10: R-PE.15, R-PE.16, R-PE.19, R-PE.112 | LLR-174.1c, .2a, .3b and the census of .4 are design (S5 D5-46). LLR-174.2j, .2t are the Patch Editor's own popup (S10 D10-45; D10-20 settled). |
| HLR-174a · LLR-174.1, .1a, .1b, .4b, .4c | **absorbed** · S5: R-LOADQ-001.2, .3, .5, R-LOADQ-002.1 … .3 | The cells that load without asking. |
| HLR-174b · LLR-174.2c, .2e, .2f, .2p, .3, .3c | **absorbed** · S5: R-LOADQ-003.1, .5, R-LOADQ-004.2, .4, .5, R-LOADQ-005.4 | LLR-174.3's order (reset after the answer) is design; its observable part is R-LOADQ-003.2. |
| HLR-174c · LLR-174.2b, .2d, .2e, .2f, .2p, .3a, .3c, .3d | **absorbed** · S5: R-LOADQ-003.2 … .5, R-LOADQ-004.1, .3, .4, .5; S6: R-SHELL-FOCUS.4 | The focus after the close is S6's (LLR-166.1). |
| HLR-174d · LLR-174.2i, .2k … .2o, .2q | **absorbed** · S5: R-LOADQ-005.1 … .3, .5 | Texts in S5 CTX-LOADQ. |
| HLR-175 · LLR-175.1, .4, .4c … .4g, .4j, .5, .5a | **absorbed** · S11: R-SAVEDLG.7, R-SAVEDLG.8, R-SAVEDLG.19 … R-SAVEDLG.24, R-SAVEDLG.27, R-PROJ-ASSIGN-UI-001.6 | The 150 ms recompute and the once-per-open digests are mechanism (S11 D11-50). |
| HLR-175a · LLR-175.3c, .4a, .4b, .4k … .4m | **absorbed** · S11: R-SAVEDLG.11 … R-SAVEDLG.18 | `SaveProjectScreen.plan` (LLR-175.4k) is a test seam. |
| HLR-175b · LLR-175.1a … .1p, .3f, .6 | **absorbed** · S11: R-SAVEDLG.9 … R-SAVEDLG.11, R-TUI-012.8 … .18, .23 … .33 | Refusals painted in the dialog (S11 D11-56). LLR-175.6 is mechanism. |
| HLR-175c · LLR-175.3, .3a | **absorbed** · S11: R-TUI-012.2 | Escape closes the dialog and saves nothing. |
| HLR-175d · LLR-175.3b | **absorbed** · S11: R-TUI-012.3, .8, R-SAVEDLG.9 | An empty Save is explained in the dialog. |
| HLR-175e · LLR-175.2, .2a | **absorbed** · S11: R-SAVEDLG.6, R-TUI-012.4 | The dialog saves only into the work area. |
| HLR-175f · LLR-175.3d, .3e, .3g … .3j, .4h, .4i, .5b | **absorbed** · S11: R-TUI-012.1, .7, .22, R-SAVEDLG.1 … R-SAVEDLG.5, R-SAVEDLG.25, R-SAVEDLG.26 | One dialog with the name, the summary and two buttons. LLR-175.5b (first frame first) is mechanism. |
| HLR-176 · LLR-176.1, .1a, .1g, .1n, .1p, .1r, .1t, .2, .2a, .2b, .4 … .4b | **absorbed** · S6: R-PROGRESS-LINE.1, .8, .9, R-PROGRESS-SHOWN.1, .3, R-SHELL-STATUS.5, .6; S2: R-A2L-004.11 | The progress line (S6 CTX-BUSY). LLR-176.2, .2a (the bar-site census) are implementation (S6 D6-33, D6-34); LLR-176.4a, .4b (same result with or without a callback; the frozen-engine list) are implementation (S2 D2-33). |
| HLR-176a · LLR-176.1e, .1f, .1g, .1q | **absorbed** · S6: R-PROGRESS-LINE.3, .4, R-PROGRESS-END.2 | One timer and main-thread writes (.1e count, .1q) are implementation; held steps declared (S6 D6-35). |
| HLR-176b · LLR-176.1b, .1c, .1d | **absorbed** · S6: R-PROGRESS-BAR.1, .2 | The bar value is CTX-BUSY's; the clamp of bad step data (.1d) is an internal contract (S6 D6-34). |
| HLR-176c · LLR-176.1i … .1m, .1o, .1s, .2c, .2d | **absorbed** · S6: R-PROGRESS-END.1 … .5, R-PROGRESS-SHOWN.2, .4, R-PROGRESS-BAR.1, .5, R-PROGRESS-LINE.7; S12: R-RPT-LOG.1 … .4; S14: R-CMP-005.13 … .15, R-BEFORE-AFTER-REPORT-001.31 | Each action's own outcome text stays in its chapter (S5 R-TUI-012L.12, S2 R-A2L-004.1, S11, S12, S14); the report's end follows S6 R-PROGRESS-END.3 (S12 D12-30). |
| HLR-176d · LLR-176.1h, .1j | **absorbed** · S6: R-PROGRESS-LINE.2, R-PROGRESS-END.2 | One owner of the status text while an action runs. |
| HLR-177 · LLR-177.1 … .1k, .2 … .2c, .5, .5a, LLR-176.3 | **absorbed** · S6: R-PROGRESS-LINE.3, .5, R-PROGRESS-BAR.3, R-BUSY-RUN.1; S2: R-A2L-004.3, .6 … .12; S5: R-TUI-012L.5; S11: R-PROJ-RESET.1, R-LOADRES.2, R-PROJ-ROLLBACK.17, .18, R-TUI-013.17 | Worker threads, frozen requests and main-thread writes (.1, .1a, .1b, .1d, .1e, .1i) are implementation (S6 D6-33, S2 D2-33). The results and failures of each action (.1f … .1h, .1j, .1k, .2 … .2c) are in its chapter (S6 D6-42). The copy on the screen's thread is a held step (S6 D6-35, S5 D5-50). |
| HLR-177a · LLR-177.3 … .3i | **absorbed** · S6: R-BUSY-REFUSE.1 … .8; S10: R-PE.110, R-PE.111; S12: R-RPT-002.28 | The busy line and the refused list are S6 CTX-BUSY; reports are never refused (R-BUSY-REFUSE.7). |
| HLR-177b · LLR-177.4, .4a, .4b, .4d | **absorbed** · S6: R-SHELL-START.5, R-QUIT.1 … .6 | Supersedes S6 D6-9 for the "session action running" state (S6 D6-36). |
| HLR-177c · LLR-177.4c, .4e | **absorbed** · S6: R-QUIT.7 … .12 | Quit waits for the end; withdrawn on a failure or unsaved work. |
| HLR-178 · LLR-178.1 … .3 | **absorbed** · S11: R-TUI-013.12, .13, R-LOADRES.1 … R-LOADRES.18; S7: R-LOADDLG.83; S3: R-LEGEND.10 | Problem rows bounded at 102 (S11 D11-54); the panel's colours are the S3 palette. The open project's preview of the last load result (LLR-178.3, last sentence) is not built at 570b4b5: S7 R-LOADDLG.83 reads No (S7 D7-35). |

**Batch-101 event rows** (CTX-RETIRED "batch-101 event row"; operator decision 2026-11-19). One line per R-TST row of batch-101 whose obligation names one fixed CI run, merge or tree. Each line keeps the row's approved text (FORWARD's "Final text") and its source; none is a requirement.

| Id | Where it lives now | Note |
|---|---|---|
| R-TST-008 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "When the release gate runs on the LAN Linux host at Inc 2's merge tree, the test suite shall report 0 failed timing arms over the two lanes." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:70`; hand-over `close/FORWARD-requirements-session.md:35`. |
| R-TST-070 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "When CI run 41372953464 on `f72eef1` completes, the batch's CI record shall list each FAILED node of that run's `tui-ci` job, marked `known` when it is one of the known failures and otherwise `new` with the increment it is routed to." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:139`; hand-over `close/FORWARD-requirements-session.md:69`. |
| R-TST-071 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "If CI run 41372953464 ends cancelled or timed out, then the batch's CI record shall state the conclusion and the last step reached, and owe the confirmation to the first push run after Inc 2's merge." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:140`; hand-over `close/FORWARD-requirements-session.md:70`. |
| R-TST-072 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "When CI run 41372953464 has a concluded `snapshot` job, the batch's CI record shall state that job's conclusion and the result of each of the 29 density cells of LLR-173.2m." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:141`; hand-over `close/FORWARD-requirements-session.md:71`. |
| R-TST-090 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "When Inc 2's own pull-request CI run completes, the batch's CI record shall give the wall time of each lane and of the job beside the serial baseline of run 41372953464 (`tui-ci` 4 h 53 min, 17 595 s)." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:147`; hand-over `close/FORWARD-requirements-session.md:75`. |
| R-TST-091 | **retired** | History, batch-101 Inc 2 (fixed run, merge or tree): "When the first push CI run after Inc 2's merge completes, the CI workflow shall have run lane 1 and lane 2 of the `tui-ci` job within 150 minutes in total." Source: `.dev-flow/2026-11-01-batch-101/inc-2/01-requirements.md:148`; hand-over `close/FORWARD-requirements-session.md:76`. |
| R-TST-156 | **retired** | History, batch-101 Inc 15 (fixed run, merge or tree): "When the TC-331, TC-B94-27, AT-030c and TC-051 save-back nodes run 20 times serially on the Windows host at the Inc 15 tree, the test suite shall report 0 failures." Source: `.dev-flow/2026-11-01-batch-101/inc-15/01-requirements.md:89`; hand-over `close/FORWARD-requirements-session.md:87`. |
| R-TST-157 | **retired** | History, batch-101 Inc 15 (fixed run, merge or tree): "When the TC-331, TC-B94-27, AT-030c and TC-051 save-back nodes run on the LAN Linux host at the Inc 15 tree, the test suite shall report 0 failures in 3 serial runs and in the release gate's parallel lane." Source: `.dev-flow/2026-11-01-batch-101/inc-15/01-requirements.md:90`; hand-over `close/FORWARD-requirements-session.md:88`. |

**Batch-102 clipboard ids** (batch-103 Inc 1a reconciliation; orchestrator decision 2026-11-19, fix round). Each line points a batch-102 row that never entered this file to the rows that hold its behaviour now, so the TC-B102 tests keep a resolvable reference.

| Id | Where it lives now | Note |
|---|---|---|
| R-B102-CLIP-001 | **absorbed** · S7: R-TUI-043.4, R-TUI-044.3, R-TUI-044.2, R-PASTE.18 | Ctrl+V into single- and multi-line boxes, capped at 65,536 characters; the class names are design. |
| R-B102-CLIP-002 | **absorbed** · S7: R-PASTE.2, R-PASTE.3, R-PASTE.4, R-PASTE.12 | Ctrl+C with a selection writes the OS and the app clipboard; the box stays unchanged. |
| R-B102-CLIP-003 | **absorbed** · S7: R-PASTE.5 … R-PASTE.8 | Ctrl+X with a selection writes both clipboards and removes the text. |
| R-B102-CLIP-004 | **absorbed** · S7: R-PASTE.9, R-PASTE.3, R-PASTE.10 | Every OS write fails: the app clipboard is kept, with the warning and the log line. |
| R-B102-CLIP-005 | **retired** | Superseded by batch-103 Inc 1a (D-1 A, D-3 A): the 2.0 s PowerShell rescue is a design value; the observable bound is S7: R-TUI-043.10.2, R-PASTE.13 (2.5 s). |
| R-B102-CLIP-006 | **absorbed** · S7: R-TUI-043.6 … R-TUI-043.8, R-PASTE.18 | No OS value: the app clipboard; both empty: the box text is selected and the paste failure warning shows. |

**Batch-only ids** (batch 2026-11-20-cleanup, TR-02; ruling I1-D4). One line per HLR; each points batch-only LLRs that canon rows already cover, or that the canon superseded.

| Id | Where it lives now | Note |
|---|---|---|
| HLR-007b | **absorbed** · S3: R-TUI-025.4, R-TUI-042b.4 | Batch 2026-05-05-batch-01 (not the HLR-007 of the first S0.2 table). Every issue of the issue list shows on the Issues screen, each row in its severity's colour, so an issue the engine raises and the screen hides breaks these rows. The audit finding the HLR asks for is process. |
| HLR-024 · LLR-024.3 | **absorbed** · S12: R-RPT-ADDENDUM-002.1, R-RPT-ADDENDUM-002.2 | Batch 2026-06-29-batch-19. The region box of the report dialog feeds the declared regions of the next report. HLR-024 and its other LLRs are other increments' rows. |
| HLR-034.1 | **absorbed** · S6: R-TUI-023.3 | Batch 2026-07-01-batch-22. The Patch Editor's captures at 80 × 24 and 120 × 30 are approved captures of R-TUI-023.3. Its sibling ids are outside this table. |
| HLR-038 · LLR-038.4, .5 | **absorbed** · S14: R-BEFORE-AFTER-REPORT-001.2, R-BEFORE-AFTER-REPORT-001.4 … R-BEFORE-AFTER-REPORT-001.11, R-BEFORE-AFTER-REPORT-001.13, R-BEFORE-AFTER-REPORT-001.14, R-BEFORE-AFTER-REPORT-001.15, R-BEFORE-AFTER-REPORT-001.25, R-BEFORE-AFTER-REPORT-001.29, R-BEFORE-AFTER-REPORT-001.30 | Batch 2026-07-02-batch-24. .4: every refusal writes no file and shows its reason. .5: the pair lands in <project>/reports/ (CTX-BEFOREAFTER); status and log carry paths only; the no-logging import of the service is design. HLR-038 and its other LLRs are other increments' rows. |
| HLR-043 · LLR-043.R6 | **absorbed** · S1: R-TUI.105; S3: R-ISSUES-HEXPANE-001.1, R-TUI-025.3, R-TUI-025.9, R-TUI-025.10 | Batch 2026-07-08-batch-29. Removing the Related column kept the issue rows free of markup the text spells out, the hex peek of the selected row, paging by the issue page of CTX-ISSUES-SCREEN and the summary line; the guard itself is process. HLR-043 and its other LLRs are outside this table. |
| HLR-053 · LLR-053.2 … .7 | **absorbed** · S12: R-RPT-FILTER-001.3, R-RPT-FILTER-001.5, R-RPT-FILTER-001.18 … R-RPT-FILTER-001.28, R-RPT-FILTER-001.37, R-RPT-FILTER-001.40, R-RPT-FILTER-001.48, R-RPT-FILTER-001.50; S14: R-BEFORE-AFTER-REPORT-001.14, R-BEFORE-AFTER-REPORT-001.27; S6: R-SHELL-STATUS.4 | Batch 2026-07-10-batch-35. .2: the filter file's read faults, the size cap checked before reading. .3: at most 4096 symbol patterns and 4096 address ranges, one named diagnostic each. .4: pattern match, matched set and item match of CTX-RPT-FILTER; the range-index primitives are design. .5: a faulty filter refuses both reports and writes no file. .6: filter text on the status line is plain text; the route around notify and the 50-character budget are design. .7: one matcher per run that never raises is design. |
| HLR-054 · LLR-054.4, .5 | **absorbed** · S14: R-BA-FILTER.1, R-BA-FILTER.2, R-BA-FILTER.3, R-BA-FILTER.4, R-BEFORE-AFTER-REPORT-001.18, R-BEFORE-AFTER-REPORT-001.23, R-BEFORE-AFTER-REPORT-001.27, R-CMP-005.12 | Batch 2026-07-10-batch-35. The filter selection drives the before/after report; the A2B Diff report ignores it (.5). .4: byte-identity with the base revision when no filter is set is a test method (golden); without a filter there is no filter block. .2 and .3 entered the canon as folds R-BA-FILTER.1 and R-BA-FILTER.2 (I5-D3). |
| HLR-055 · LLR-055.2, .3, .4 | **absorbed** · S12: R-RPT-FILTER-001.7, R-RPT-FILTER-001.17, R-RPT-FILTER-001.51 … R-RPT-FILTER-001.57; S14: R-BA-FILTER.2 | Batch 2026-07-10-batch-35. .2: only matching Modifications rows, Checklists rows and applied-region windows; every other section in full. .3: byte-identity with the base revision when no filter is set is a test method (golden). .4: the filter file name is report-safe text in both filter blocks. The project-report half of LLR-054.3 (filter block and zero-match text) is R-RPT-FILTER-001.54, R-RPT-FILTER-001.55. |
| HLR-056 · LLR-056.2 … .5 | **absorbed** · S12: R-RPT-FILTER-001.1, R-RPT-FILTER-001.3 … R-RPT-FILTER-001.17, R-RPT-FILTER-001.58, R-RPT-002.27; S14: R-BEFORE-AFTER-REPORT-001.23 | Batch 2026-07-10-batch-35. The filter row of CTX-RPT-DIALOG (.2: dropdown and path box, re-seeded on each open, names as plain text, blank = no filter). .3: one filter selection feeds the project report and the before/after report and is cleared when the loaded set changes; the field that holds it is design. .4: a typed path is resolved as S5.3 resolves one; a link or non-file is refused and the selection kept. .5: the filter row and Generate fit the dialog from 80 columns. HLR-056 and its other LLRs are other increments' rows. |
| HLR-057 · LLR-057.1, .3 | **absorbed** · S10: R-TUI-063.1, R-TUI-063.3, R-TUI-064.1, R-PATCH-CHECKS-CLARITY-001.1, R-PATCH-CHECKS-CLARITY-001.2 | Batch 2026-07-10-batch-35. HLR-057 itself: the patch-script controls and Run checks with its help sit apart. Its two labelled sections gave way to the landing pane's Patch script and Checks tabs (S10 D10-3); the two labels stay mounted and hidden. .1: keeping every widget id is design. .3 (compose and CSS only, every handler and key kept) is process. LLR-057.2 and .4 are outside this table. |
| HLR-058 · LLR-058.3, .4 | **absorbed** · S6: R-TUI-023.3 | Batch 2026-07-11-batch-36. The paste buffer moved to its own cell; the Patch Editor's captures were rebaselined in canonical CI (.4), so they are approved captures of R-TUI-023.3, and the xfail that waited for them is retired. .3 (compose and CSS only, every id and handler kept) is process. HLR-058 and its other LLRs are outside this table. |
| HLR-059 · LLR-059.3 | **absorbed** · S3: R-TUI.47 | Batch 2026-07-11-batch-36. Hex-block colour names derived from the hex view's styles; the scoped severity-orphan guard of the same LLR is a test method (I1-D1). |
| HLR-060 · LLR-060.1, .2, .3 | **absorbed** · S0: R-DOC-ARCHIVE.3, R-DOC-DEV.15 | Batch 2026-07-11-batch-36. .1, .2: `tmp/stress_smoke/` and `examples/professional_validation/case_06_large_nested_a2l/` are files of CTX-REMOVED; the stress inputs live on as the example case `examples/case_07_stress_smoke/` and the large A2L as `examples/case_06_large_nested_a2l/`. .3 (the test-suite edits) is process. HLR-060 itself is not a migrated row. |
| HLR-061 · LLR-061.2, .3 | **absorbed** · S10: R-TUI-049.2, R-TUI-049.3.1, R-TUI-064.3; S14: R-BEFORE-AFTER-REPORT-001.2, R-BEFORE-AFTER-REPORT-001.14, R-BEFORE-AFTER-REPORT-001.15 | Batch 2026-07-11-batch-37. Write before/after report writes what `b` writes; a refusal writes nothing and shows its reason. .3: the control is hidden when the document is replaced and stays reachable at every size; the unchanged composer is process (I5-D2). HLR-061 and its other LLRs are other increments' rows. |
| HLR-064a · LLR-064a.2 | **absorbed** · S10: R-TUI-052.1 … R-TUI-052.3 | Batch 2026-07-11-batch-37. Refresh is the one control the batch added; that it changed no other handler, key or widget id is process. HLR-064a and LLR-064a.1 are outside this table. |
| HLR-064b · LLR-064b.2, .4 | **absorbed** · S10: R-TUI-053.2, R-TUI-053.3, R-TUI-053.4, R-TUI-053.5, R-TUI-053.6 | Batch 2026-07-11-batch-37. .2: Confirm puts the popup text in the paste buffer and parses it, an ERROR finding keeps the document, Cancel keeps both. .4: whole-set Edit JSON stays draft-only, disabled and refused for a file-backed document (S10 D10-23 keeps it). .3 entered the canon as fold R-PE-JSON.1 (I9-D3). HLR-064b and LLR-064b.1 are outside this table. |
| HLR-068a · LLR-068a.2, .3, .4 | **absorbed** · S10: R-TUI-057.4, R-TUI-057.5, R-TUI-057.6 | Batch 2026-07-12-batch-38. .2: undo and redo restore the latest step; no step, no change. .3: the Undo and Redo buttons act as ctrl+z and ctrl+y. .4 (Undo and Redo disabled for a file-backed document) was superseded by S10 D10-23: both stay enabled for every document (R-TUI-057.8); retired (I4-D5). HLR-068a and its other LLRs are other increments' rows. |
| HLR-068b · LLR-068b.2, .3, .4 | **absorbed** · S10: R-TUI-058.1, R-TUI-058.2, R-TUI-058.3, R-TUI-058.7, R-TUI-058.8 | Batch 2026-07-12-batch-38. .2: the entry JSON popup opens with the highlighted entry only. .3: Confirm replaces only that entry; text that is not exactly one valid entry keeps the document. .4 (per-entry Edit JSON disabled for a file-backed document) was superseded by S10 D10-23: it stays enabled for every document (R-TUI-058.6); retired (I9-D4). HLR-068b and LLR-068b.1 are outside this table. |
| HLR-069 · LLR-069.2, .3 | **absorbed** · S2: R-TUI-069.1, R-TUI-069.4; S1: R-TUI.105 | Batch 2026-07-15-batch-47. .2: the detail card follows the highlighted row; the row-highlight handler is design. .3: the A2L Explorer's detail card is a safe-text view of S1. LLR-068.2 (of HLR-068, the canon R-TUI-068 block) entered the canon as fold R-A2L-SCREEN.1 (I9-D2). HLR-069 and its other LLRs are outside this table. |
| HLR-071 · LLR-071.2 | **absorbed** · S2: R-TUI-071.1, R-TUI-071.2 | Batch 2026-07-15-batch-47. The MAC coverage strip shows while a MAC with a record is loaded, whatever the primary's type, and hides otherwise. HLR-071 and its other LLRs are not migrated rows. |
| HLR-072 · LLR-072.2, .3 | **absorbed** · S4: R-TUI-072.1, R-TUI-072.2, R-TUI-073.1; S6: R-TUI-065.1 | Batch 2026-07-15-batch-47. .2: every region row shows its size as a human-readable size (CTX-MAP region row, CTX-THEME). .3 as amended by 2026-08-01-batch-77 (Amendment B); the 5-tick text it replaced was superseded there (I1-D2). |
| HLR-073 · LLR-073.2 | **absorbed** · S4: R-TUI-073.1, R-TUI-062.2 | Batch 2026-07-15-batch-47. The ↵ glyph closes each region row (CTX-MAP); what Enter does is S4 D4-21. |
| HLR-074 · LLR-074.2 | **absorbed** · S4: R-TUI-074.6, R-TUI-074.7 | Batch 2026-07-15-batch-47. The 3-row peek was superseded by HLR-126 and HLR-128 (peek rows). |
| HLR-075 · LLR-075.1, .3, .4, .6 | **absorbed** · S10: R-TUI-063.6, R-PE.41, R-TUI-063.8, R-PE.101, R-PE.5; S9: R-CHK-PE.8, R-CHK-PE.9 | Batch 2026-07-16-batch-48. The three titled windows became the landing pane and its subtitles (S10 D10-3). .3: the variant half of the line went with batch-94 HLR-006 (S10 D10-4); the scope line stays. .4: no variant text reaches the line any more; its test guards the line as a test method. .6: every ledger cell is plain text. .2 entered the canon as fold R-PE-LEDGER.1 (I4-D3). LLR-075.5 is another increment's row. |
| HLR-076 · LLR-076.1, .2 | **absorbed** · S10: R-TUI-064.4, R-TUI-064.5 | Batch 2026-07-16-batch-48. Every Patch Editor button is a one-row chip. The three colour groups by function and their scoping to the Patch Editor are design (S10 D10-2); the groups take no verdict hue (CTX-PE verdict hues), so the batch's green and yellow groups are superseded. LLR-076.3, .4 are not migrated rows. |
| HLR-077 · LLR-077.1 … .6 | **absorbed** · S9: R-CHK-PE.1, R-CHK-PE.13, R-CHK-PE.14, R-CHK-PE.15, R-CHK-PE.16; S10: R-PE.40 | Batch 2026-07-16-batch-48. HLR-077 itself: the check glyph leads each ledger row's Kind cell, by document order, with no column added (CTX-PE-LEDGER); it shows only for the current run (CTX-CHECK-TEXT), `·` otherwise. The fallback ◐ for an unknown result token (.3) and the census of the refresh sites (.5) are design. |
| HLR-078 · LLR-078.1 … .5 | **absorbed** · S9: R-CHK-PE.4, R-CHK-PE.5, R-CHK-PE.11, R-CHK-PE.16 | Batch 2026-07-16-batch-48. The patch strip of CTX-CHECK-TEXT sits above the result rows; undo and redo end the current run, so the strip clears (.3). .4: the bar is filled in proportion to the passed entries and empty with no entry. .5: the strip holds counts, glyphs and the bar only; a blocked run's reason is the blocked line. .2 is design. |
| HLR-079 · LLR-079.1 … .4 | **absorbed** · S10: R-PATCH-PASTE-001.7, R-PATCH-PASTE-001.8, R-PATCH-PASTE-001.9, R-PE.5 | Batch 2026-07-16-batch-48. The paste buffer's JSON in the JSON hues, in place, as literal text; the paste gauge is now `<used>K / 64.0K` (CTX-PE-JSON). .2: text that is not JSON keeps its characters. The highlight mechanism, its fallback (.1) and a tokenizer that never raises (.2) are design. LLR-079.5 is not a migrated row. |
| HLR-080 · LLR-080.1 … .4, .6, .7 | **absorbed** · S10: R-PE.50, R-PE.51, R-PE.52, R-PE.56, R-PE.57, R-PE.58, R-PE.59, R-PE.60, R-TUI-064.3 | Batch 2026-07-16-batch-48. The before/after card is today's before → after strip of the Inspector tab (CTX-PE-STRIP); it shows only addresses, column offsets and bytes (.7). .1, .2 are design. .5 entered the canon as fold R-PE-STRIP.1 (I4-D4). |
| HLR-081 · LLR-081.1 … .4 | **absorbed** · S10: R-TUI-057.9, R-TUI-057.8 | Batch 2026-07-16-batch-48. The history strip of CTX-PE-DOC follows every history change. .1, .2 are design; .4 is process (batch-48 added no shared key binding). |
| HLR-082 · LLR-082.1, .2, .3, .6 | **absorbed** · S3: R-TUI-025.2, R-TUI-042b.2, R-ISSUES.1, R-ISSUES.2; S1: R-TUI.105 | Batch 2026-07-18-batch-49. HLR-082 itself: the severity strip above the issue list, the glyph on each group header, the pane titles and the coloured summary fields of CTX-ISSUES-SCREEN. .1: the strip's counts and 5-cell bars. .3: the header glyphs. .6: the strip, the glyphs, the titles and the summary carry counts and fixed text only; issue text is file-derived text of S1. .4 and .5 entered the canon as folds R-ISSUES.1 and R-ISSUES.2 (I2-D6, I2-D7). |
| HLR-083 · LLR-083.1, .3, .5, .6 | **absorbed** · S6: R-TUI-021.1, R-TUI-021.2, R-TUI-021.3, R-TUI-021.6, R-TUI-021.7, R-TUI-022.2, R-TUI-022.6; S9: R-CHKS.1, R-CHKS.8, R-CHKS.13; S5: R-TUI-029.4 | Batch 2026-07-18-batch-49. Checks is the rail item ☑ on key 9 (CTX-SHELL; the 9th place of batch-49 moved as later items came); the screen's parts are CTX-CHECKS-SCREEN. HLR-083 itself: key 9 or the palette shows the Checks screen, hides the others and moves the one active mark (R-TUI-021.2, R-TUI-021.6, R-TUI-022.6; I4-D2). .6: the screen shows the current run each time it opens (R-CHKS.1); rebuilding the view on entry is design. |
| HLR-084 · LLR-084.1 … .8 | **absorbed** · S9: R-CHKS.1 … R-CHKS.14; S5: R-TUI-029.4 | Batch 2026-07-18-batch-49: the Checks screen is S9.3 (S9 D9-3). .1 → R-CHKS.5 … .7, .10; .2 → R-CHKS.5 … .7, R-CHKS.12, the row accessor is design (I4-D2); .3 → R-CHKS.1 … R-CHKS.5, R-CHKS.8; .4 → R-CHKS.8, R-CHKS.9; .5 → R-CHKS.13; .6 → R-TUI-029.4, R-CHKS.4; .7 → R-CHKS.2, R-CHKS.3 (I4-D2); .8 → R-CHKS.14 (I1-D3). |
| R-TUI-085 | **absorbed** · S15: R-FLOW-SRC.4, R-FLOW-SRC.6, R-FLOW-SRC.7, R-FLOW-STATUS.1 | Batch 2026-07-20-batch-51 (its HLR id, not a canon R-TUI row). Rejected lines end the LOAD notices with one finding each and the flow goes on; an unresolved source stops the flow and the later blocks are skipped (CTX-FLOW). An integrity notice now stops the flow (R-FLOW-SRC.5). |
| R-TUI-086 | **absorbed** · S15: R-FLOW-CHECK.1, R-FLOW-CHECK.2, R-FLOW-CHECK.3, R-FLOW-CHECK.4, R-FLOW-CHECK.5, R-FLOW-CHECK.6, R-FLOW-CHECK.7 | Batch 2026-07-20-batch-51 (its HLR). A CHECK block reads the image without changing it and never stops the flow; gating advisory or block-own-op decides its own status only. |
| R-TUI-087 | **absorbed** · S15: R-FLOW-STATUS.1, R-FLOW-STATUS.2, R-FLOW-STATUS.3, R-FLOW-STATUS.4, R-FLOW-RPT.13 | Batch 2026-07-20-batch-51 (its HLR). The run ends ok, completed-with-issues or error, and the report carries it; paused came later. |
| R-TUI-088 | **absorbed** · S16: R-FB-RUN.2, R-FB-RUN.3, R-FB-RIB.3 | Batch 2026-07-20-batch-51 (its HLR). The result of CTX-BUILDER: the banner, one node per block with its glyph and status, the memory ribbon; names and findings as plain text. The status classes and the separator widget are design. |
| HLR-104 · LLR-104.1 … .7 | **retired** | Batch 2026-07-28-batch-70. Withdrawn by S15 D15-8: the multi-variant run of a saved flow (R-TUI-099) was deleted with its code, the fused report (.3) and its per-variant caps (.5) with it; one lane per variant in Flow Execution replaces it (I5-D4, I6-D4). |
| HLR-118 | **absorbed** · S6: R-SHELL-START.1, R-TUI-022.1, R-TUI-022.2 | Batch 2026-08-06-batch-78, built in 2026-08-07-batch-79. The frame of CTX-SHELL has no command-bar row; Ctrl+K opens the same palette on every window. Where the palette widget sits is design. LLR-118.1, .2 are other increments' rows. |
| HLR-119 · LLR-119.1 … .4 | **absorbed** · S6: R-TUI-033.1, R-TUI-033.2, R-TUI-033.3, R-TUI-033.4 | Batch 2026-08-06-batch-78. HLR-119 itself: `/` and `g` act on the shown window's own box, a notice where it has none, and Escape takes the focus out (I5-D2). .1: resolving the box by a map, not by the boxes present, is design (I4-D2). .2: one status notice where the window has no box. .3: Escape leaves the box (R-TUI-033.4). .4 is a test method (each focus test clears the focus and asserts it first). |
| HLR-120 · LLR-120.1 … .5 | **absorbed** · S6: R-TUI-036.1, R-TUI-016.1 … R-TUI-016.4, R-TUI-036.4, R-TUI-023.3; S5: R-WS-LOADED.1, R-WS-LOADED.17 | Batch 2026-08-06-batch-78, built in 2026-08-07-batch-79. The names moved from the command bar to the context line and the loaded panel's PROJ row, both in the forms of CTX-SHELL (S6 D6-3); one update entry point for both (.1) is design. .3: the context line sits in the status line and adds no row (R-TUI-036.1). .4: both surfaces show the names without control characters or markup (R-TUI-036.4, R-WS-LOADED.17) (I4-D2). |
| HLR-121 · LLR-121.2, .4 | **absorbed** · S6: R-SHELL-START.1, R-TUI-033.1, R-TUI-016.1; S4: R-TUI-040.1; S5: R-WS-LOADED.1 | Batch 2026-08-06-batch-78, built in 2026-08-07-batch-79. The command bar's find and go-to boxes are gone: the frame of CTX-SHELL has none, `/` and `g` use the window's own boxes (S6 D6-3). .2: the search and go-to rows of S4.3 and S4.4 hold unchanged; the frozen-payload check is a test method. .4: process (increment order); its test helpers read the loaded panel and the context line. Not retired (I2-D5). |
| HLR-123 · LLR-123.1, .2, .3 | **absorbed** · S14: R-DIFF-SCR.1, R-DIFF-SCR.3, R-DIFF-SCR.20 | Batch 2026-08-06-batch-78 (not the README HLR-123 of batch-91 in the first S0.2 table). The run selection re-renders both windows; the rows grow to the window height; the header names index, range and kind (CTX-DIFFSCREEN window). |
| HLR-N8-1 · LLR-N8-1.2, .3 | **retired** | Batch 2026-07-23-batch-n8. Superseded by S3 D3-20: the legend window on the Workspace shows the Hex block (S3: R-LEGEND-MODAL-001.7), so the example-only Workspace legend (.2) and its closing note that the view has no colour key (.3) go. They are today's code, the defect D3-20 records (I4-D5, I6-D4). LLR-N8-1.1 and .4 are absorbed (the line below). |
| HLR-N8-1 · LLR-N8-1.1, .4 | **absorbed** · S3: R-LEGEND-MODAL-001.4, R-LEGEND-MODAL-001.5, R-LEGEND-MODAL-001.6, R-LEGEND-MODAL-001.7, R-LEGEND-MODAL-001.8, R-LEGEND-MODAL-001.10, R-LEGEND-MAP.1 | Batch 2026-07-23-batch-n8. .1: the Workspace sample lines of the card pane. .4: the legend window shows the block of the window it opened on; handing it that window's key is design. .2 and .3 are retired (the line above). |
| HLR-N8-3 · LLR-N8-3.2, .3 | **absorbed** · S3: R-LEGEND-MAP.1, R-LEGEND-MAP.2, R-LEGEND-MAP.3 | Batch 2026-07-23-batch-n8. Band rows derived from S4 CTX-ENTROPY (CTX-LEGEND "map sheet"). .3: on the Memory Map the legend shows the map sheet, not the Hex block. |
| HLR-N8-2 · LLR-N8-2.1, .2 | **absorbed** · S3: R-LEGEND-MODAL-001.4, R-LEGEND-MODAL-001.9, R-LEGEND-MODAL-001.10, R-LEGEND-GEOMETRY-001.1, R-LEGEND-GEOMETRY-001.2, R-LEGEND-GEOMETRY-001.6 | Batch 2026-07-23-batch-n8. The A2L sample lines in the card pane beside the A2L block; batch-n8's card above the key is now the geometry of the legend window. HLR-N8-2 itself is not a migrated row. |
| HLR-N8-4 · LLR-N8-4.1, .2 | **absorbed** · S3: R-LEGEND-MODAL-001.5, R-LEGEND-MODAL-001.9, R-LEGEND-MODAL-001.10, R-LEGEND-GEOMETRY-001.1, R-LEGEND-GEOMETRY-001.2, R-LEGEND-GEOMETRY-001.6 | Batch 2026-07-23-batch-n8. The MAC sample lines (strip, columns, status glyphs) beside the MAC block; placement as for HLR-N8-2. LLR-N8-4.3 is not a migrated row. |
| HLR-N8-5 · LLR-N8-5.1, .2 | **absorbed** · S3: R-LEGEND-MODAL-001.6, R-LEGEND-MODAL-001.9, R-LEGEND-MODAL-001.10, R-LEGEND-GEOMETRY-001.1, R-LEGEND-GEOMETRY-001.2, R-LEGEND-GEOMETRY-001.6 | Batch 2026-07-23-batch-n8. The Issues sample lines (strip, list, code families, hex peek) beside the Issues block; placement as for HLR-N8-2. |
| HLR-N8-6 · LLR-N8-6.2 | **absorbed** · S3: R-LEGEND-MODAL-001.9, R-LEGEND-GEOMETRY-001.4 | Batch 2026-07-23-batch-n8. A legend row shows its whole meaning, wrapped, not cut; the wrapping widget is design. .2 (card classes carry no severity or band colour) is design. LLR-N8-6.1 is another increment's row. |
| HLR-V1 · LLR-V1.1, .2 | **absorbed** · S13: R-CRC-PRESET-001.1 … R-CRC-PRESET-001.8; S6: R-TUI-021.1, R-TUI-021.2, R-TUI-021.3, R-TUI-021.6 | Batch 2026-07-20-batch-58. The form is CTX-DESIGNER column 1 and Store placement; a preset pick fills it and leaves the preset unchanged. .1: the CRC Designer is the rail item ⊕ on key 0 (CTX-SHELL); its container, binding and routing are design. .2: a preset fills the form fields. The archived design draft's R-CRC-DSN-006 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:229`), refined into .2, states the same (I5-D5). |
| HLR-V2 · LLR-V2.1, .2 | **absorbed** · S13: R-CRC-DESIGNER-001.2.1, R-CRC-DESIGNER-001.2.2, R-CRC-DESIGNER-002.1, R-CRC-DESIGNER-002.2, R-CRC-DESIGNER-002.3, R-CRC-DESIGNER-002.4, R-CRC-DESIGNER-002.5 | Batch 2026-07-20-batch-58. The self-test verdict follows every edit with no Run; the recompute in the change event became a recompute after the quiet time (R-CRC-DESIGNER-001.2.2). .2: a field that cannot compute shows its message, no crash. The archived design draft's R-CRC-DSN-002 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:225`), refined into .1, states the same (I5-D5). |
| HLR-V3 · LLR-V3.1 | **absorbed** · S13: R-CRC-DESIGNER-003.1, R-CRC-DESIGNER-003.2, R-CRC-DESIGNER-003.3 | Batch 2026-07-20-batch-58. The custom-vector CRC in ascii or hex mode; a malformed vector shows its reason. |
| HLR-V4 · LLR-V4.1 | **absorbed** · S13: R-CRC-DESIGNER-004.1 | Batch 2026-07-20-batch-58. The JSON strip shows the template file of the form (CTX-DESIGNER); that the shown text parses back to the form is a test method. The archived design draft's R-CRC-DSN-004 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:227`), refined into .1, states the same (I6-D3). |
| HLR-V5 · LLR-V5.1 … .4 | **absorbed** · S13: R-CRC-TEMPLATE-001.1, R-CRC-TEMPLATE-001.2, R-CRC-TEMPLATE-001.4, R-CRC-TEMPLATE-001.5, R-CRC-TEMPLATE-001.6, R-CRC-TEMPLATE-001.10, R-CRC-TEMPLATE-001.11, R-CRC-TEMPLATE-001.15, R-CRC-TEMPLATE-001.16, R-CRC-DESIGNER-005.1, R-CRC-DESIGNER-005.2, R-CRC-DESIGNER-005.3, R-CRC-DESIGNER-006.1 | Batch 2026-07-20-batch-58. .1: Load fills the form or shows one reason and keeps it. .2: Save writes <clean name>.crc.json; batch-58's fixed library folder is now the template home of CTX-DESIGNER; an empty clean name writes nothing. .3: file-derived text is plain text. .4: the fill and store-width warnings live, the check mismatch at Save. The archived design draft's R-CRC-DSN-005 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:228`), refined into .1 and .2, states the same (I6-D3). |
| HLR-V6 · LLR-V6.1, .2 | **absorbed** · S13: R-CRC-PREVIEW-001.1, R-CRC-PREVIEW-001.2, R-CRC-PREVIEW-001.8 | Batch 2026-07-20-batch-58. The coverage target of CTX-DESIGNER; the preview shows the concat and fill CRCs over the loaded image, or the no-image note; a broken rule shows `Invalid coverage`. The archived design draft's R-CRC-DSN-008 and R-CRC-DSN-009 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:232`, `:233`), refined into .1 and .2, state the same (I6-D3). |
| HLR-V7 · LLR-V7.1 | **absorbed** · S13: R-CRC-PREVIEW-001.4, R-CRC-PREVIEW-001.6, R-CRC-PREVIEW-001.7 | Batch 2026-07-20-batch-58. A gap conflict under abort, warn and ignore. The archived design draft's R-CRC-DSN-011 (`.dev-flow/design/archive/crc-algorithm-designer-requirements-draft-2026-07-20.md:231`), refined into .1, states the same (I6-D3). |
| HLR-V8 · LLR-V8.1 | **absorbed** · S13: R-CRC-PREVIEW-001.9, R-CRC-PREVIEW-001.10 | Batch 2026-07-20-batch-58. The CRC Designer changes no byte of the image and writes no image file; the absent write symbols are design. |
| HLR-E4 · LLR-E4.1, .2, .3 | **absorbed** · S13: R-CRC-WRITE-001.12, R-CRC-CHECK-001.3, R-CRC-CHECK-001.4, R-CRC-WIDTH-001.2 | Batch 2026-07-20-batch-58. The stored field and the stored value are N bytes, low byte first (CTX-CRC); .3 keeps them byte-identical. The word codec under them is design; its big-endian branch served the CRC job, which S13 D13-16 defers. HLR-E4 itself is not a migrated row. |
| HLR-E5 · LLR-E5.1, .2 | **absorbed** · S13: R-CRC-TEMPLATE-001.10, R-CRC-TEMPLATE-001.15, R-CRC-TEMPLATE-001.16 | Batch 2026-07-20-batch-58. Load reads a template or shows one template reason of CTX-DESIGNER and keeps the form. The loader module that re-exports the reader (.1) is design. HLR-E6 and its LLRs (the CRC job) are deferred by S13 D13-16 and have no line. |
| HLR-L1 · LLR-L1.1, .4 | **absorbed** · S13: R-CRC-PREVIEW-001.1, R-CRC-PREVIEW-001.3, R-CRC-PREVIEW-001.8, R-CRC-PREVIEW-001.12, R-CRC-PREVIEW-001.14, R-CRC-DESIGNER-006.1 | Batch 2026-07-21-batch-59. The coverage window of CTX-DESIGNER in the top row; its no-image, invalid-coverage and plain-text boundaries (.4). The builder method is design. LLR-L1.2, .3 are other increments' rows. |
| HLR-L2 · LLR-L2.1, .2 | **absorbed** · S13: R-TUI-100.1, R-TUI-100.5 | Batch 2026-07-21-batch-59. The three bench columns, stacked while narrow; what each column holds is today's CTX-DESIGNER (the JSON strip moved to full width). The container ids and the CSS are design. LLR-L2.3, .4 are other increments' rows. |
| HLR-L4 · LLR-L4.1 | **absorbed** · S13: R-CRC-DESIGNER-002.1, R-CRC-DESIGNER-002.2 | Batch 2026-07-21-batch-59. The relayout kept every batch-58 behaviour: the verdict still follows an edit. .1 (no widget id or handler body changed) is process (I5-D1). LLR-L4.2 is another increment's row. |
| HLR-L5 · LLR-L5.1 | **absorbed** · S13: R-TUI-100.1 | Batch 2026-07-21-batch-59. A test method: the layout tests compute their assertions from the mounted tree, so a one-column layout fails them. |
| HLR-111 · LLR-111.1, .2, .3, .4 | **absorbed** · S4: R-TUI-103B.4, R-TUI-103B.3, R-TUI-062.9, R-TUI-103B.5, R-TUI-103B.1, R-TUI-103B.2 | Batch 2026-08-01-batch-77. Widths by mapped bytes; one ╱ column per gap. .3: no segment outside the bar (R-TUI-103B.5). .4: a gapless bar at a fixed width shares its columns by largest remainder (R-TUI-103B.1, R-TUI-103B.2, R-TUI-103B.4); the golden that checks it is a test method (I3-D2). |
| HLR-112 · LLR-112.2 | **absorbed** · S4: R-TUI-072.2, R-TUI-072.1 | Batch 2026-08-01-batch-77, revision 7 of its 01-requirements.md. Labels that do not fit are dropped legibly: first and last kept, no tick narrower than its label. HLR-112 and its other LLRs are other increments' rows. |
| HLR-115 · LLR-115.3 | **retired** | Batch 2026-08-01-batch-77, revision 7. Superseded by S4 D4-21: Enter on a region row opens the main hex view (S4: R-TUI-062.3). Enter-inspects is today's code, the defect D4-21 records (I3-D4). HLR-115 and its other LLRs are other increments' rows. |
| HLR-116 · LLR-116.2 | **absorbed** · S4: R-TUI-062.6 | Batch 2026-08-01-batch-77, revision 7. The selection is resolved after the reset, on a post-refresh hook (design); what the operator sees is the first or same-address region selected. HLR-116 and its other LLRs are other increments' rows. |


#### S0.3 · The requirements file (CTX-CANON; from batch-101 Inc 1)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-CANON.1 | U | The system shall keep its requirements in one file, `REQUIREMENTS.md`, at the root of its repository. |
| R-DOC-CANON.2 | U | The system shall give each requirement in `REQUIREMENTS.md` one table row with an id, a form and a sentence. |
| R-DOC-CANON.3 | U | The system shall write each requirement sentence in `REQUIREMENTS.md` in the form its row names, with the opening words of that form (CTX-CANON). |
| R-DOC-CANON.4 | U | The system shall write each requirement sentence in `REQUIREMENTS.md` with the obligation word of CTX-CANON exactly once. |
| R-DOC-CANON.5 | U | The system shall give each requirement row in `REQUIREMENTS.md` an id that no other row in the file uses. |
| R-DOC-CANON.6 | U | The system shall group the requirement rows of `REQUIREMENTS.md` under the modules S0 … S17, in that order. |
| R-DOC-CANON.7 | U | The system shall keep the requirements file that `REQUIREMENTS.md` replaced, byte for byte as committed at e273181, in `docs/requirements/history/`. |
| R-DOC-CANON.8 | U | The system shall cite in the absorbing cell of each line of S0's table (S0.2) only ids of rows that exist in `REQUIREMENTS.md`. |
| R-DOC-CANON.9 | U | The system shall keep, for each module, the decisions behind its rows in `docs/requirements/review/`. |
| R-DOC-CANON.10 | U | The system shall name in `docs/requirements/review/` only tests that are defined under `tests/`. |
| R-DOC-CANON.11 | U | The system shall write each requirement sentence in `REQUIREMENTS.md` as one sentence. |



#### S0.4 · The security policy (from batch-101 Inc 14)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-SECURITY.1 | U | The system shall include a `SECURITY.md` that gives a private path to report a vulnerability. |
| R-DOC-SECURITY.2 | U | The system shall state in its `SECURITY.md` which versions receive security fixes. |

#### S0.5 · The 1.0.0 release notes (from batch-101 Inc 14)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-RELNOTE.1 | U | The system shall state in the release notes of 1.0.0 that a CRC config with `reverse` true starts the CRC register at `init` as written. |
| R-DOC-RELNOTE.2 | U | The system shall state in the release notes of 1.0.0 how to keep the CRC value that an earlier version gave for a config with `reverse` true. |
| R-DOC-RELNOTE.3 | U | The system shall state in the release notes of 1.0.0 that the before/after report is titled `Before/after report` and names the loaded A2L and MAC. |
| R-DOC-RELNOTE.4 | U | The system shall state in the release notes of 1.0.0 that a later flow block reads this run's copy of an external step's output. |
| R-DOC-RELNOTE.5 | U | The system shall state in the release notes of 1.0.0 that the Markdown file of a diff report writes a backslash before each Markdown character of a name. |
| R-DOC-RELNOTE.6 | U | The system shall state in the release notes of 1.0.0 that a diff report file holds every hex window whole. |
| R-DOC-RELNOTE.7 | U | The system shall state in the release notes of 1.0.0 that a load into a project whose folder was deleted outside the app no longer re-creates that folder. |
| R-DOC-RELNOTE.8 | U | The system shall state in the release notes of 1.0.0 that a confirmed external step whose relative log or output path climbs above the project folder stops the flow. |
| R-DOC-RELNOTE.9 | U | The system shall state in the release notes of 1.0.0 that a confirmed external step reads a relative output path under the project folder. |
| R-DOC-RELNOTE.10 | U | The system shall state in the release notes of 1.0.0 that the flow and chain-set reports name the external step's copy that a PATCH block read in place of its ref. |
| R-DOC-RELNOTE.11 | U | The system shall state in the release notes of 1.0.0 the reasons a CRC config is refused with. |
| R-DOC-RELNOTE.12 | U | The system shall state in the release notes of 1.0.0 that a failed write of a diff or before/after report leaves no partial report file and no Markdown file without its HTML file. |
| R-DOC-RELNOTE.13 | U | The system shall state in the release notes of 1.0.0 that a diff or before/after report writes a control or direction-override character of a name as a visible replacement character. |
| R-DOC-RELNOTE.14 | U | The system shall state in the release notes of 1.0.0 that an interrupted write of a diff or before/after report can leave a `.part` file that is safe to delete. |

#### S0.6 · The user guide (from batch-101 Inc 14)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-GUIDE.1 | U | The system shall describe in its user guide no behaviour that the system does not provide. |
| R-DOC-GUIDE.2 | U | The system shall mark each row of the user guide's findings table that 1.0.0 fixes with `fixed in 1.0.0`. |

#### S0.7 · Paths and links in the repository documents (from batch-101 Inc 16)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-REF.1 | U | The system shall name in its repository documents only repository paths that exist, except on a line that carries a removal mark. |
| R-DOC-REF.2 | U | The system shall link in its Markdown repository documents only to files and folders that exist. |
| R-DOC-REF.3 | U | The system shall name a retired-folder path in no tracked text file, except on an exempt line. |
| R-DOC-REF.4 | U | The system shall name the retired fast-dev-flow workflow in a tracked text file only on a line that carries a removal mark, except on an exempt line. |
| R-DOC-REF.5 | U | The system shall present `s19tool` in its repository documents only in an s19tool shape. |
| R-DOC-REF.6 | U | The system shall name CDFX in its repository documents only on a line that carries a removal mark. |

#### S0.8 · The developer documents (from batch-101 Inc 16)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-DEV.1 | U | The system shall list in `CLAUDE.md` exactly the console scripts that `pyproject.toml` declares. |
| R-DOC-DEV.2 | U | The system shall show each command-line example of the CLI in `CLAUDE.md` in the form `python -m s19_app.cli <command> <file>`. |
| R-DOC-DEV.3 | U | The system shall state in `CLAUDE.md` the branches and the two test lanes that `.github/workflows/tui-ci.yml` runs. |
| R-DOC-DEV.4 | U | The system shall name the hex renderer `s19_app/render/hexview.py` in `CLAUDE.md`, `PROJECT_RULES.md` and `docs/engineering-rules.md`. |
| R-DOC-DEV.5 | U | The system shall state no size in lines of a source module in `CLAUDE.md`. |
| R-DOC-DEV.6 | U | The system shall cite source code in `CLAUDE.md` without a line number. |
| R-DOC-DEV.7 | U | The system shall cite in `docs/engineering-rules.md` no personal memory file as a source. |
| R-DOC-DEV.8 | U | The system shall restate the runtime dependencies and the test markers that `pyproject.toml` declares where its developer documents state them: the dependencies in `requirements.txt` and in §8 of `docs/architecture.md`, the markers in §8 of `docs/architecture.md`. |
| R-DOC-DEV.9 | U | The system shall link in `docs/README.md` each entry of CTX-DOCINDEX. |
| R-DOC-DEV.10 | U | The system shall state in `docs/README.md` no branch, commit, test tally or batch list as the project's state. |
| R-DOC-DEV.11 | U | The system shall name in `docs/overview.md` each window of CTX-README by its rail label. |
| R-DOC-DEV.12 | U | The system shall state the number of rail windows as twelve in `docs/overview.md` and `docs/architecture.md`. |
| R-DOC-DEV.13 | U | The system shall state no count of tests in `docs/overview.md` and `docs/architecture.md`. |
| R-DOC-DEV.14 | U | The system shall state in `docs/overview.md` that the Operations modal lists `extract` and `split_by_segment` without running them. |
| R-DOC-DEV.15 | U | The system shall list in `examples/case_00_public/MANIFEST.md` each example case folder of `examples/`. |

**(from the batch-103 trace audit, TR-02)** The TUI's entry points carry docstrings (S0 D0-3 kept these checks without a row).

| Id | Form | Requirement |
|---|---|---|
| R-DOC-DEV.16 | U | The system shall carry a docstring on the `s19_app.tui` package and on the class `S19TuiApp`. |

#### S0.9 · The architecture map (from batch-101 Inc 16)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-ARCH.1 | U | The system shall declare in the module table of `docs/architecture.md` a module prefix for each Python folder. |
| R-DOC-ARCH.2 | U | The system shall declare in the module table of `docs/architecture.md` no module prefix that matches no tracked file. |
| R-DOC-ARCH.3 | U | The system shall hold in `docs/architecture.md` no amendment note and no per-batch declaration of batches 88 … 100. |
| R-DOC-ARCH.4 | U | The system shall declare in §10 of `docs/architecture.md` each sub-module of CTX-SUBMOD with exactly the facts of CTX-SUBMOD. |
| R-DOC-ARCH.5 | U | The system shall list the contracts of CTX-IFACE in one Interfaces table in §11 of `docs/architecture.md`. |
| R-DOC-ARCH.6 | U | The system shall state in `docs/architecture.md` that an increment changes at most 4 source files. |

**(from the batch-103 trace audit, TR-02)** Import rules and surfaces the code keeps; their tests were guards with no row.

| Id | Form | Requirement |
|---|---|---|
| R-DOC-ARCH.7 | U | The system shall import no Textual module into a headless module: `s19_app/tui/changes/check.py`, `s19_app/tui/services/change_service.py`, `s19_app/tui/services/compare_service.py`, `s19_app/tui/services/manifest_writer.py` and every `s19_app` module that the first two import, directly or indirectly. |
| R-DOC-ARCH.8 | U | The system shall import no logging module into `s19_app/tui/services/manifest_writer.py`. |
| R-DOC-ARCH.9 | U | The system shall import no `s19_app.tui` module into a module of `s19_app/render`. |
| R-DOC-ARCH.10 | U | The system shall implement the four batch-92 surfaces of CTX-IFACE (`render.hexview`, `render.format`, `utils.safe_text` and the `tui/__init__` re-export) as the Interfaces table of `docs/architecture.md` states them. |

#### S0.10 · Archived and removed files (from batch-101 Inc 16)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-ARCHIVE.1 | U | The system shall hold each finished note of CTX-ARCHIVE only at its archive path. |
| R-DOC-ARCHIVE.3 | U | The system shall hold none of the files of CTX-REMOVED. |
| R-DOC-ARCHIVE.4 | U | The system shall hold no local identity in the files of the archive folder. |

R-DOC-ARCHIVE.2 (keep in the architecture archive each line that batch-101 Inc 16 removed from §10 and §11 of `docs/architecture.md`) is retired: batch-101 kept it local to that increment (`.dev-flow/2026-11-01-batch-101/inc-16/E1-rulings.md:99`, D-1) and verified it there (`.dev-flow/2026-11-01-batch-101/03-increments/increment-016.md:143`); the fix-round fold had copied it in from the hand-over.

#### S0.11 · Test suite: timing arms, waits, margins and CI (from batch-101 Inc 2)

| Id | Form | Requirement |
|---|---|---|
| R-TST.1 | U | The system shall register the pytest marker `serial_timing` with the description `a wall-clock timing arm; run apart and serially (-m serial_timing)`. |
| R-TST.2 | U | The system shall carry the `serial_timing` marker on every timing arm. |
| R-TST.3 | If | If a timing arm does not carry the `serial_timing` marker, then the system shall fail its marker guard with the text `timing arm without serial_timing: <file>::<test>`. |
| R-TST.4 | If | If a test that is not a timing arm carries the `serial_timing` marker, then the system shall fail its marker guard with the text `serial_timing on a test that is not a timing arm: <file>::<test>`. |
| R-TST.5 | U | The system shall treat as a timing arm each test that matches a static form of *Timing arm* (Definitions). |
| R-TST.6 | U | The system shall not treat as a timing arm a test whose clock interval no ordering assert reads. |
| R-TST.7 | U | The system shall give in its test conventions the release gate as the parallel lane `pytest -n 8 -m "not serial_timing"` followed by the serial lane `pytest -m serial_timing`, both on the LAN Linux host. |
| R-TST.9 | When | When the release gate runs on the LAN Linux host, the system shall finish both lanes within 75 min of wall time in total. |
| R-TST.10 | When | When a pull request runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not slow and not serial_timing"` and then `pytest -q -rs -m "serial_timing and not slow"` in that workflow. |
| R-TST.11 | When | When a push runs the CI workflow, the system shall run `pytest -v -rs -n auto -m "not serial_timing"` and then `pytest -q -rs -m "serial_timing and not slow"` in that workflow. |
| R-TST.12 | If | If the first lane of a CI run fails, then the system shall still run the serial lane of that CI run and mark the job failed. |
| R-TST.13 | U | The system shall check out the repository with its full history in the `tui-ci` job of its CI workflow. |
| R-TST.14 | When | When the CI workflow runs, the system shall run the 6 history arms without skipping them. |
| R-TST.15 | U | The system shall stop lane 1 of its CI workflow at the lane's time limit: 220 minutes on a push, 120 minutes on a pull request. |
| R-TST.16 | U | The system shall stop the `tui-ci` job of its CI workflow after 300 minutes. |
| R-TST.17 | If | If lane 1 of a push run reaches its time limit, then the system shall still run lane 2 of that run. |
| R-TST.18 | U | The system shall install pytest-xdist 3.8.0 in the `tui-ci` job of its CI workflow. |
| R-TST.19 | When | When a push runs the CI workflow, the system shall run `pytest -q -rs -m "slow and serial_timing"` in the `tui-ci-heavy` job of that workflow. |
| R-TST.26 | U | The system shall stop the `tui-ci-heavy` job of its CI workflow after 123 minutes. |
| R-TST.20 | U | The system shall bound the wait of each shared wait helper by the wall clock, 60 s by default. |
| R-TST.21 | U | The system shall make each shared wait helper yield the event loop for at least 0.05 s between two checks of its predicate. |
| R-TST.22 | U | The system shall make the `settled` shared wait let the app process one pause before its first check of the predicate. |
| R-TST.23 | U | The system shall make each shared wait helper accept every call it accepted at `b3bf42e`, with the same parameter names, order and defaults for the positional parameters. |
| R-TST.24 | If | If a shared wait's condition does not hold within its bound, then the system shall make the shared wait helper raise `AssertionError` with its text from table W. |
| R-TST.25 | When | When the shared project-load helper measures a project load, the system shall stop the clock when the app's project install callback returns. |
| R-TST.30 | U | The system shall state in its test conventions the post-press rule: `An arm that checks the state a key press leaves while a real worker runs holds the worker at a forced slow step or records the state at the product hook; it never samples after the press.` |
| R-TST.31 | U | The system shall verify the quit-confirm half of AT-B100-18 with the save worker held at a forced slow step, and the parse half of AT-B100-17 from the states recorded at the progress hook. |
| R-TST.32 | U | The system shall verify that a new set run restarts the confirm dwell with an injected dwell clock, independent of host speed. |
| R-TST.40 | U | The system shall pass each upper timing bound of a timing arm through the margin reporter, which returns the bound unchanged. |
| R-TST.41 | If | If an upper timing bound of a timing arm is not a margin-reporter call, then the system shall fail its margin guard with the text `timing bound without report_margin: <file>:<line>`. |
| R-TST.42 | When | When a timing arm reports a margin, the system shall attach the margin report to that test's item as the property `qc_tm`, so that its call report, its teardown report and the junit XML carry it. |
| R-TST.43 | When | When a test session that recorded at least one margin report ends, the system shall print a section titled `QC-TM timing margins` with one row per margin report of a call-phase test report, `<margin>%  <measured> s / <bound> s  <label>  <nodeid>`, in ascending margin order. |
| R-TST.44 | If | If a reported margin is below 20 %, then the system shall begin that row of the QC-TM section with `LOW `. |
| R-TST.45 | When | When the test suite prints the QC-TM section, the system shall end it with the line `QC-TM: <n> bounds, <k> under 20 % margin`. |
| R-TST.46 | If | If a timing arm's measured interval exceeds its bound, then the system shall record its margin report, with a negative margin, before the arm's assertion fails. |
| R-TST.47 | U | The system shall state in its test conventions the clock rule: `A timing arm stops its clock at a stamp the product emits (a commit handler, a painted line, an install callback), never when a poll notices.` |
| R-TST.48 | U | The system shall state in its test conventions the margin rule: `A margin under 20 % in the serial lane's QC-TM section is a gate finding; the finding gives the base tree's time beside it.` |
| R-TST.49 | If | If a function that a change wraps as a timing arm (a `serial_timing` marker or a `report_margin` call added against the merge-base with main) differs from its base version by anything other than that marker and the `report_margin(label, measured, bound)` wraps, then the system shall fail its wrap guard with the text `wrapped timing arm changed beyond marker and report_margin: <file>::<function>`. |
| R-TST.50 | U | The system shall give status oracles every status line the app paints after a mark, in paint order and without a cap. |
| R-TST.51 | If | If a test file holds more newest-line waits than its newest-line baseline (0 for a file absent from it), then the system shall fail its oracle guard with the text `newest-line wait added in <file>: <count> > baseline <n>; collect the painted lines with StatusLog.since(mark)`. |
| R-TST.52 | U | The system shall state in its test conventions the oracle rule: `A test that waits on a painted outcome collects the lines painted since its trigger (StatusLog.since(mark)) and asserts the one it needs; it never waits on the newest line alone.` |
| R-TST.60 | U | The system shall state in its test conventions the census rule: `When an increment changes the order or the source of an observable, its gate greps tests/ for every node that asserts that observable and runs them, whatever module they sit in.` |
| R-TST.80 | U | The system shall hold the tool-version token, and no tool version, wherever a report golden records the tool version. |
| R-TST.81 | When | When a report golden test compares a report with its golden, the system shall put the package's version, as `s19_app.version` gives it at run time, in place of the tool-version token. |
| R-TST.82 | If | If a report prints a tool version other than the package's version, then the system shall fail the report golden test. |

#### S0.12 · Test suite: panel and append timing arms (from batch-101 Inc 3)

| Id | Form | Requirement |
|---|---|---|
| R-TST.110 | When | When a panel arm measures the paint of the Load-result panel, the system shall start the clock at the install stamp. |
| R-TST.111 | When | When a panel arm measures the paint of the Load-result panel, the system shall stop the clock at the panel paint stamp. |
| R-TST.112 | When | When an append arm measures the variant append, the system shall stop the clock at the outcome-line stamp. |
| R-TST.113 | U | The system shall hold 1 second as the bound of every panel-paint and variant-append interval of the panel arms and the append arms. |

#### S0.13 · Test suite: waits of the Windows-only arms (from batch-101 Inc 15)

| Id | Form | Requirement |
|---|---|---|
| R-TST.150 | When | When the TC-331 arm requests the load of a change file, the system shall read the state of Edit JSON only after the change document's source path names that file. |
| R-TST.151 | When | When the TC-331 arm presses Parse pasted, the system shall read the state of Edit JSON only after the change document has no source path. |
| R-TST.152 | When | When the TC-B94-27 arm presses Bind with the ref lane A already reads, the system shall read lane A's bindings only after the panel has handled that press. |
| R-TST.153 | When | When the TC-B94-27 arm presses Bind with `variant_b.hex` on lane A, the system shall read both lanes' bindings, lane B's box and lane B's painted cards only after the panel has handled that press. |
| R-TST.154 | If | If the app has not handled the press within the shared wait's bound, then the system shall fail the arm with the text `did not settle: <description>`, the description from table D. |
| R-TST.155 | U | The system shall make each wait of R-TST.150 … R-TST.153, R-TST.159 … R-TST.162 and R-TST.164 (D9) through the shared wait. |
| R-TST.158 | U | The system shall state in its test conventions the handled-press rule: `A new or changed arm that checks the state a press, a value it sets or a posted action leaves waits through a shared wait for a sign that the app handled it, also when it asserts that nothing changed; it never reads after fixed pauses alone.` |
| R-TST.159 | When | When the AT-030c arm sets the change-file dropdown to `dropped.json`, the system shall read the change document's entries only after the change document's source path names `dropped.json`. |
| R-TST.160 | When | When the TC-051 arm requests an apply, the system shall act on the save-back prompt only after the prompt is shown. |
| R-TST.161 | When | When the TC-051 arm presses Don't save, the system shall read the prompt, the saved path and the work area only after the save-back prompt is hidden again. |
| R-TST.162 | When | When the TC-051 arm presses Write file with a typed name, the system shall read the saved path and the work-area files only after the save-back prompt is hidden again. |
| R-TST.163 | U | The system shall place each wait of R-TST.150 … R-TST.153, R-TST.159 … R-TST.162 and R-TST.164 (D9) as the statement that directly follows its table-D trigger. |
| R-TST.164 | When | When the TC-B94-27 arm imports the template `base` a second time, the system shall read lane B's bindings and lane B's box only after the panel's lane names read `["base", "base_2"]` and lane B's box `#fx_in_1_0` is mounted with a non-empty screen region. |

#### S0.14 · Test suite: tooling and oracle guards (from the batch-103 trace audit)

| Id | Form | Requirement |
|---|---|---|
| R-TST.200 | U | The system shall keep the visual-evidence tools, the pilot capture of `tests/test_examples_pilot_gifs.py` and the gallery sync of `tools/sync_evidence.py`, to the contract their docstrings and command-line help state. |
| R-TST.201 | U | The system shall keep the address-origin tool `tools/address_origin.py` to the contract its docstrings state. |
| R-TST.202 | When | When the generator `tests/fixtures/synth/generate.py` writes the synthetic corpus, the system shall give the corpus the same bytes on every run, at least one file of each coverage class and the Intel HEX extents its manifest pins. |
| R-TST.203 | If | If a report golden would keep a host path after canonicalisation, or the AT-B77-02 fixture would hold runs of equal length or a gap, then the system shall fail the guard of that oracle. |

#### S0.15 · The old→new id map (CTX-IDMAP; from batch 2026-11-20-cleanup I0)

| Id | Form | Requirement |
|---|---|---|
| R-DOC-IDMAP.1 | U | The system shall keep its old→new id map in `docs/requirements/id-map.tsv` with the header `old_id`, `new_id`, `change`, `origin`, in that order (CTX-IDMAP). |
| R-DOC-IDMAP.2 | U | The system shall give each field of each map entry the form that CTX-IDMAP defines for the entry's change. |
| R-DOC-IDMAP.3 | U | The system shall give no old id of the map more than one entry. |
| R-DOC-IDMAP.4 | U | The system shall give each new id of the map at most one entry. |
| R-DOC-IDMAP.6 | U | The system shall define in `REQUIREMENTS.md` a row for the new id of each rename and fold entry of the map. |
| R-DOC-IDMAP.7 | U | The system shall define in `REQUIREMENTS.md` no row for an old id of the map. |
| R-DOC-IDMAP.8 | U | The system shall cite no R-form old id of the map in a live file. |
| R-DOC-IDMAP.9 | When | When the rename tool plans a new id for an R-form old id R-<FAM>-<digits> without a letter suffix, the system shall give it R-<FAM>.<n> with n the integer value of the digits if that number is free, else the family's highest number plus 1. |
| R-DOC-IDMAP.10 | When | When the rename tool plans a new id for an R-form old id with a letter suffix, the system shall give it the family's highest number plus 1, in the canon order of the old rows. |
| R-DOC-IDMAP.11 | When | When the rename tool runs with `--apply`, the system shall replace each id token of a rename entry's old id in each live file with that entry's new id. |
| R-DOC-IDMAP.12 | When | When the rename tool runs without `--apply`, the system shall print one line `<path><TAB><count>` per live file with replaceable id tokens, without changing any file. |
| R-DOC-IDMAP.13 | If | If an id token lies in a runtime-read file, then the system shall list it as `<path>:<line><TAB>runtime-read<TAB><id>` in the skip report instead of replacing it. |
| R-DOC-IDMAP.14 | If | If the rename tool runs with `--apply` and a live file that the exclusion list matches cites an R-form old id of the map, then the system shall stop with status 2 and the message `id-map: excluded file <path> holds <id>` before it changes any file. |
| R-DOC-IDMAP.15 | If | If the map has a line with a field count other than 4, a duplicate old id, a reused new id, a new id equal to an old id, an unknown change, an id or an origin outside its form or a control character other than tab, or the map holds more than 1,048,576 bytes, then the system shall stop with status 2 and the message `id-map: line <n>: <reason>` (line 0 for the size) before it changes any file. |
| R-DOC-IDMAP.16 | If | If a live file is not valid UTF-8 or holds more than 8,388,608 bytes, then the system shall list it in the skip report with class `binary` or `too-large` instead of changing it. |
| R-DOC-IDMAP.17 | If | If `--repo` names a folder that is not the top level of a git work tree, then the system shall stop with status 2 and the message `id-map: not a git work tree: <path>` before it changes any file. |
| R-DOC-IDMAP.18 | If | If a citation of an R-form old id of the map is a shorthand citation, then the system shall list it as `<path>:<line><TAB>shorthand<TAB><id>` in the skip report instead of replacing it. |
| R-DOC-IDMAP.19 | When | When the rename tool plans with an exclusion list, the system shall print `# deferred: <old id> cited in <path>` instead of an entry line for each old id that a file of the list cites. |
| R-DOC-IDMAP.20 | If | If the rename tool runs without `--apply` and a live file that the exclusion list matches cites an R-form old id of the map, then the system shall list the citation as `<path>:<line><TAB>excluded<TAB><id>` in the skip report. |
| R-DOC-IDMAP.21 | U | The system shall hold in the map no old id that the first cell of a pointer table of `REQUIREMENTS.md` names. |
| R-DOC-IDMAP.22 | U | The system shall pin the map's line ends to LF in `.gitattributes`. |
| R-DOC-IDMAP.23 | If | If a tracked path has git mode 120000 (symlink) or 160000 (gitlink), or is a symlink or lies under a symlinked folder in the work tree, then the system shall list it as `<path><TAB>not-a-file` in the skip report instead of reading it. |
| R-DOC-IDMAP.24 | If | If a tracked path is missing from the work tree, then the system shall list it as `<path><TAB>missing` in the skip report instead of reading it. |
| R-DOC-IDMAP.25 | When | When the rename tool runs with `--apply`, the system shall compute the new content of every live file before it writes the first file. |
| R-DOC-IDMAP.26 | If | If the exclusion list is not valid UTF-8 or holds more than 1,048,576 bytes, then the system shall stop with status 2 and the message `id-map: bad exclusion list <path>: <reason>` before it changes any file. |

<a id="s1"></a>

## S1 · S19 / Intel HEX reading & parsing

### Requirements


#### S1.1 · Reading a file

```text
CTX-LOAD  Loading a file
  line              One physical line of the file, without the whitespace around it.
  empty line        A line with no characters left.
  line number       The position of a line in the file, from 1. Empty lines count.
  record            A line parsed into type, count, address, data and checksum.
  end of reading    S19: the first S7, S8 or S9 record (the terminator).
                    Intel HEX: the first type-01 record (the EOF record).
  trailing line     A line that is not empty and comes after the end of reading.
  valid text        A line whose bytes are valid UTF-8 (D-3).
  load result       What a load gives its caller: the records, the image (CTX-IMAGE),
                    the ranges, the overlap addresses, the diagnostics, the integrity
                    notices and, for S19, the out-of-order records.
  diagnostic        A finding about one line: its line number, the line text and a
                    message.
  integrity notice  A finding about the whole file: a code and a message, no line number.
  line defect       A reason to reject a line. L-1 applies to both formats; CTX-S19 and
                    CTX-HEX list the rest. All are checked in order: L-1 first.
    L-1  the line is not valid text.
  reject the line   No record is created from the line, and none of its bytes enter
                    the image.
```

| Id | Form | Requirement |
|---|---|---|
| R-READ-001.1 | When | When the system reads an empty line, the system shall create no record from it. |
| R-READ-001.2 | When | When the system reads an empty line, the system shall record no diagnostic for it. |
| R-READ.2 | U | The system shall treat CR, LF and CR LF as line ends. |
| R-VAL-002.1 | If | If a line before the end of reading has a line defect, then the system shall reject the line. |
| R-VAL-002.2 | If | If a line before the end of reading has one or more line defects, then the system shall record exactly one diagnostic for it. |
| R-VAL-002.3 | If | If a line has more than one line defect, then the system shall give its diagnostic the message of the first defect in check order. |
| R-VAL-002.4 | If | If a line has a line defect, then the system shall read the line that follows it. |
| R-READ.3 | If | If a line has defect L-1, then the system shall record the diagnostic `Invalid UTF-8: not valid UTF-8 text`. |
| R-READ-004.1 | If | If the file to load does not exist, then the system shall end the load with a file-not-found error. |
| R-READ-004.2 | If | If the file to load does not exist, then the system shall give no load result. |
| R-READ.5 | If | If an S19 file has no terminator, then the system shall attach the integrity notice `S19-NO-TERMINATOR`. |
| R-READ-006.1 | If | If the data-record tally of an S19 file is at most 0xFFFF and differs from the count in its S5 record, then the system shall attach the integrity notice `S19-COUNT-MISMATCH`. |
| R-READ-006.2 | If | If the data-record tally of an S19 file is at most 0xFFFFFF and differs from the count in its S6 record, then the system shall attach the integrity notice `S19-COUNT-MISMATCH`. |
| R-READ-006.3 | If | If an S19 file holds more than one S5 record or more than one S6 record, then the system shall compare the data-record tally with the count in the last record of that type. |
| R-READ-007.1 | If | If a file has trailing lines, then the system shall create no record from them. |
| R-READ-007.2 | If | If a file has trailing lines, then the system shall record no diagnostic for them. |
| R-READ-007.3 | If | If an S19 file has trailing lines, then the system shall attach the integrity notice `S19-AFTER-TERMINATOR`. |
| R-READ-007.4 | If | If an Intel HEX file has trailing lines, then the system shall attach the integrity notice `HEX-AFTER-EOF`. |
| R-READ-007.5 | If | If a file has trailing lines, then the system shall state their number in its after-the-end integrity notice. |
| R-READ.8 | If | If an Intel HEX file has no EOF record, then the system shall attach the integrity notice `HEX-NO-EOF`. |
| R-LOG-001.1 | When | When the load of an S19 file ends, the system shall write the INFO log line `S19 load summary: path=<path> records=<n> errors=<e> validation_errors=<v> parse_errors=<p>`. |
| R-LOG-001.2 | When | When the load of an Intel HEX file ends, the system shall write the INFO log line `HEX load summary: path=<path> records=<n> addresses=<a> errors=<e>`. |

#### S1.2 · S19 records

```text
CTX-S19  Motorola S-record (S19)
  A line:  S | type (1 digit) | count (2) | address (4, 6 or 8) | data | checksum (2)
  hexadecimal     The characters 0-9, A-F and a-f, in a fixed-width field, with no
                  prefix, sign, space or separator (decision 1).
  count           The number of bytes in address + data + checksum.
  length          4 + 2 × count characters.
  checksum rule   The checksum is the ones' complement of the low byte of the sum of
                  the count, address and data bytes.
  Types:   S0 header (2 address bytes) · S1/S2/S3 data (2/3/4) · S4 not used ·
           S5/S6 record count, held in the address field (2/3) ·
           S7/S8/S9 terminator (4/3/2).
  data record     An S1, S2 or S3 record.
  data-record tally  The number of data records, plus the rejected lines before the
                  terminator that start with S1, S2 or S3.
  invalid record  A record that does not follow the checksum rule. It is not rejected.
  Line defects, in check order (after L-1):
    S-1  the line does not start with S, or has fewer than 4 characters.
    S-2  the type is not one of S0, S1, S2, S3, S5, S6, S7, S8, S9.
    S-3  the count is not hexadecimal.
    S-4  the length differs from the length the count gives.
    S-5  the count is less than the address bytes of the type + 1.
    S-6  the address is not hexadecimal.
    S-7  a data byte is not hexadecimal.
    S-8  the checksum is not hexadecimal.
  Example: S313000020001011012C000200010F00000000323A
```

| Id | Form | Requirement |
|---|---|---|
| R-PARSE.1 | If | If an S19 line has defect S-1, then the system shall record the diagnostic `Invalid S-record format: <line>`. |
| R-PARSE.7 | If | If an S19 line has defect S-2, then the system shall record the diagnostic `Unsupported S-record type: <type>`. |
| R-PARSE.2 | If | If an S19 line has defect S-3, then the system shall record the diagnostic `Invalid byte count hex: <count>`. |
| R-PARSE.8 | If | If an S19 line has defect S-4, then the system shall record the diagnostic `Length mismatch: expected <n> chars, found <m>`. |
| R-PARSE.9 | If | If an S19 line has defect S-5, then the system shall record the diagnostic `Line too short for address field`. |
| R-PARSE.3 | If | If an S19 line has defect S-6, then the system shall record the diagnostic `Invalid address hex: <address>`. |
| R-PARSE.4 | If | If an S19 line has defect S-7, then the system shall record the diagnostic `Invalid data byte hex: <xx>` for the first such byte. |
| R-PARSE.5 | If | If an S19 line has defect S-8, then the system shall record the diagnostic `Invalid checksum hex: <xx>`. |
| R-PARSE.6 | U | The system shall read the hexadecimal digits a–f as the same values as A–F. |
| R-VAL-001.1 | If | If an S19 record does not follow the checksum rule, then the system shall mark the record invalid. |
| R-VAL-001.2 | If | If an S19 record does not follow the checksum rule, then the system shall record the diagnostic `Checksum mismatch: expected <XX>, found <YY>`. |

#### S1.3 · Intel HEX records

```text
CTX-HEX  Intel HEX
  A line:  : | count (2) | offset (4) | type (2) | data (2 × count) | checksum (2)
  hexadecimal     As CTX-S19.
  length          11 + 2 × count characters.
  checksum rule   The sum of all bytes after the colon, checksum included, is 0
                  modulo 256.
  Types:   00 data · 01 end of file · 02 extended segment address ·
           03 start segment address · 04 extended linear address ·
           05 start linear address.
  data record          A type-00 record.
  address-base record  A type-02 or type-04 record.
  segment base    The 2 data bytes of a type-02 record, read as one number, × 16.
  linear base     The 2 data bytes of a type-04 record, read as one number, × 0x10000.
  invalid record  A record that does not follow the checksum rule. It is not rejected.
  Line defects, in check order (after L-1):
    H-1  the line does not start with ':'.
    H-2  the line has fewer than 11 characters.
    H-3  the count is not hexadecimal.
    H-4  the length differs from the length the count gives.
    H-5  the offset is not hexadecimal.
    H-6  the type is not hexadecimal.
    H-7  the type is not one this note lists (Q-D).
    H-8  a data byte is not hexadecimal.
    H-9  the checksum is not hexadecimal.
  Example: :080200009D187F5FB9B8019061
```

| Id | Form | Requirement |
|---|---|---|
| R-HEX.4 | If | If an Intel HEX line has defect H-1, then the system shall record the diagnostic `Missing ':' prefix`. |
| R-HEX-005.1 | If | If an Intel HEX line has defect H-2, then the system shall record the diagnostic `Line too short: <n> chars`. |
| R-HEX-005.2 | If | If an Intel HEX line has defect H-3, then the system shall record the diagnostic `Invalid byte count hex: <xx>`. |
| R-HEX.6 | If | If an Intel HEX line has defect H-4, then the system shall record the diagnostic `Length mismatch: expected <n>, found <m>`. |
| R-HEX-005.3 | If | If an Intel HEX line has defect H-5, then the system shall record the diagnostic `Invalid address hex: <xxxx>`. |
| R-HEX-005.4 | If | If an Intel HEX line has defect H-6, then the system shall record the diagnostic `Invalid record type hex: <xx>`. |
| R-HEX-005.5 | If | If an Intel HEX line has defect H-8, then the system shall record the diagnostic `Invalid data byte hex: <xx>` for the first such byte. |
| R-HEX-005.6 | If | If an Intel HEX line has defect H-9, then the system shall record the diagnostic `Invalid checksum hex: <xx>`. |
| R-HEX-007.1 | If | If an Intel HEX record does not follow the checksum rule, then the system shall mark the record invalid. |
| R-HEX-007.2 | If | If an Intel HEX record does not follow the checksum rule, then the system shall record the diagnostic `Checksum mismatch`. |
| R-HEX.8 | If | If an Intel HEX line has defect H-7, then the system shall record the diagnostic `Unsupported record type: <XX>`. |
| R-HEX.9 | While | While no address-base record has been applied, the system shall place each data byte at the record offset + the byte index. |
| R-HEX.1 | While | While the most recently applied address-base record is type 04, the system shall place each data byte at the linear base + the record offset + the byte index. |
| R-HEX-001a.1 | If | If a type-04 record does not hold exactly 2 data bytes, then the system shall keep the current address base. |
| R-HEX-001a.2 | If | If a type-04 record does not hold exactly 2 data bytes, then the system shall record the diagnostic `Invalid extended linear address record length`. |
| R-HEX.2 | While | While the most recently applied address-base record is type 02, the system shall place each data byte at the segment base + ((the record offset + the byte index) mod 0x10000). |
| R-HEX-002a.1 | If | If a type-02 record does not hold exactly 2 data bytes, then the system shall keep the current address base. |
| R-HEX-002a.2 | If | If a type-02 record does not hold exactly 2 data bytes, then the system shall record the diagnostic `Invalid extended segment address record length`. |
| R-HEX-003.1 | When | When the system reads a type-03 or type-05 record, the system shall add no byte to the image. |
| R-HEX-003.2 | When | When the system reads a type-03 or type-05 record, the system shall keep the current address base. |
| R-HEX-003.3 | When | When the system reads a type-03 or type-05 record that follows the checksum rule, the system shall record no diagnostic for it. |

#### S1.4 · The memory image

```text
CTX-IMAGE  The memory image
  image             The address → byte pairs a load builds.
  range             A maximal run of consecutive image addresses. Its start is
                    included; its end (one past the last byte) is not.
  gap               The addresses between two consecutive ranges.
  overlap address   An address that more than one data record writes.
  out-of-order record  A data record whose start address is lower than the start
                    address of the data record before it.
  span              A start address and a length.
```

| Id | Form | Requirement |
|---|---|---|
| R-IMG.6 | U | The system shall place in the image only bytes of data records. |
| R-IMG.1 | If | If more than one data record writes an address, then the system shall keep in the image the byte of the data record that comes last in the file. |
| R-IMG-002.1 | If | If a file has overlap addresses, then the system shall include each one in the load result. |
| R-IMG-002.2 | If | If a file has overlap addresses, then the system shall list them in ascending order. |
| R-IMG.3 | If | If an S19 file has an out-of-order record, then the system shall include in the load result its line number, its start address and the start address of the data record before it. |
| R-IMG-004.1 | When | When a load ends, the system shall include the ranges of the image in the load result. |
| R-IMG-004.2 | When | When a load ends, the system shall list the ranges in ascending order of start address. |
| R-IMG-005.1 | When | When a caller asks whether a span that one range holds whole lies in the image, the system shall answer yes. |
| R-IMG-005.2 | When | When a caller asks whether a span that no single range holds whole lies in the image, the system shall answer no. |
| R-IMG-005.3 | If | If a caller asks whether a span of length 0 or less lies in the image, then the system shall answer no. |
| R-VAL.57 | If | If a data record is invalid, then the system shall place its data bytes in the image. |
| R-VAL.58 | If | If a data record is invalid, then the system shall mark as invalid each range that holds its bytes. |
| R-HEX.10 | If | If an Intel HEX address-base record is invalid, then the system shall apply its address base. |

#### S1.5 · Text from a file, on screen

```text
CTX-TEXT  Text from a file, on screen
  file-derived text  Any text the system takes from a loaded or imported file:
                     symbol names, issue codes and messages, file names, region labels.
  control character  U+0000-U+001F (C0), U+007F (DEL), U+0080-U+009F (C1).
  break character    Tab (U+0009), line feed (U+000A), carriage return (U+000D).
                     They are control characters too.
  markup             Square-bracket text that the screen library could read as a
                     style or a link, for example [red].
  safe-text views    The Memory Map, the Issues view, the Checks view, the Flow screens,
                     the Split/Join view (D-7), the A2L Explorer (detail card; table,
                     its Tag cell showing a painted tag name, R-TUI-042a.3/.5/.6), the
                     MAC View (added from S2, tested there), the
                     Workarea Files list and the status line (added from S5), the
                     message lines (S6), the Select variant, Save project and
                     Reports dialog lists (S7, S11), the Reports
                     dialog's report view with its Markdown structure kept (S12),
                     the verify-mismatch notice (S8), the Patch Editor and its
                     Checks tab, the Check Editor (S9, S10), the CRC Designer and
                     the Operations dialog result area (S13), the A2B Diff (S14);
                     from batch-100: the Load dialog (S7), the load question (S5),
                     the Load-result panel (S11), the progress line, the busy line
                     and the quit question (S6).
  painted name       A file or project name with every character of Unicode
                     category Cc, Cf, Zl or Zp removed, every unpaired surrogate
                     shown as U+FFFD, and cut to 120 characters ending in "…"
                     (as S7 CTX-LOADDLG defines it).
  painted-name views The safe-text views and lines whose group rows show a name
                     as its painted name: the Workarea Files list and the load
                     question (S5), the progress line, the busy line and the
                     quit question (S6), the Load dialog (S7), the Save project
                     dialog, the Load-result panel and the project-load status
                     lines (S11). The file status after a file load is not one
                     (D-16).
```

| Id | Form | Requirement |
|---|---|---|
| R-TUI-103.1 | When | When the system displays file-derived text other than a painted name in one of the safe-text views, the system shall show each run of break characters as one space. |
| R-TUI.103 | When | When the system displays file-derived text in one of the safe-text views, the system shall display no other control character. |
| R-TUI.104 | When | When the system displays file-derived text other than a painted name in one of the safe-text views, the system shall display every other character unchanged and in the same order. |
| R-TUI.105 | When | When the system displays file-derived text in one of the safe-text views, the system shall apply no markup that the text spells out. |

#### S1.6 · Version

| Id | Form | Requirement |
|---|---|---|
| R-VER.1 | When | When the system reports its version, the system shall report the version declared in the package metadata. |

The command-line tool (`python -m s19_app.cli`) is removed (D-11): its 59 strict rows, CTX-CLI, D-12, D-13 and Q-F go with it. The rows stay in revision 1 of this file (`review/archive/S1-ears-strict.rev1.md`) if the decision is reversed.



<a id="s2"></a>

## S2 · A2L & MAC symbols

### Context notes (informative)

Each subchapter opens with its note. A note defines terms and formats; it never says what the system does (rule E6). Rows cite the notes.

#### CTX-A2L-FILE · An A2L file (S2.1)

```text
A2L file        An ASAM MCD-2 MC text file that describes the variables of an ECU.
section         A block from a line that starts with /begin <NAME> to its matching
                /end <NAME>. Sections nest. The words after <NAME> on the /begin
                line are the section's header.
module          A MODULE section. MOD_COMMON inside it holds module-wide defaults.
comment         Text between /* and */, or from // to the end of the line.
quoted string   Text between double quotes; \" inside it is a quote character.
parse error     A defect in the section structure of the file.
tag             A MEASUREMENT or CHARACTERISTIC section, at any depth.
  MEASUREMENT     A value the ECU computes (read-only in calibration).
  CHARACTERISTIC  A value stored in memory that calibration can change. Its kind is
                  VALUE (one value), VAL_BLK (an array), ASCII (a string), CURVE
                  (values over one axis), MAP (over two axes), CUBOID, MAP_BLOCK.
multi-value tag A tag that holds more than one value: VAL_BLK, CURVE, MAP, CUBOID,
                MAP_BLOCK, or a MEASUREMENT whose MATRIX_DIM is more than 1.
A2L load        Loading an A2L file into the session from a typed .a2l path or a recent
                entry of the Load dialog, a .a2l file of the Workarea Files list, or the
                start-up path (routes and copies: S5, S7).
A2L load steps  The steps the progress line (S6) names for an A2L load, in order:
                1 Copy into the work area · 2 Parse · 3 Build the tag table.
```

#### CTX-A2L-BLOCKS · ASAM block names (S2.1; S3.2)

```text
ASAM block name The names that open a /begin block in ASAM MCD-2 MC 1.7 (62 names):
                A2ML, ANNOTATION, ANNOTATION_TEXT, AR_COMPONENT, AXIS_DESCR,
                AXIS_PTS, BIT_OPERATION, BLOB, CALIBRATION_HANDLE, CALIBRATION_METHOD,
                CHARACTERISTIC, COMPU_METHOD, COMPU_TAB, COMPU_VTAB, COMPU_VTAB_RANGE,
                DEF_CHARACTERISTIC, DEPENDENT_CHARACTERISTIC, FIX_AXIS_PAR_LIST,
                FORMULA, FRAME, FUNCTION, FUNCTION_LIST, GROUP, HEADER, IF_DATA,
                IN_MEASUREMENT, INSTANCE, LOC_MEASUREMENT, MAP_LIST, MEASUREMENT,
                MEMORY_LAYOUT, MEMORY_SEGMENT, MOD_COMMON, MOD_PAR, MODULE,
                OUT_MEASUREMENT, OVERWRITE, PROJECT, RECORD_LAYOUT, REF_CHARACTERISTIC,
                REF_GROUP, REF_MEASUREMENT, STRUCTURE_COMPONENT, SUB_FUNCTION,
                SUB_GROUP, TRANSFORMER, TRANSFORMER_IN_OBJECTS, TRANSFORMER_OUT_OBJECTS,
                TYPEDEF_AXIS, TYPEDEF_BLOB, TYPEDEF_CHARACTERISTIC, TYPEDEF_MEASUREMENT,
                TYPEDEF_STRUCTURE, UNIT, USER_RIGHTS, VAR_ADDRESS, VAR_CHARACTERISTIC,
                VAR_CRITERION, VAR_FORBIDDEN_COMB, VARIANT_CODING, VIRTUAL,
                VIRTUAL_CHARACTERISTIC.
```

#### CTX-A2L-TAG · What a tag declares (S2.2)

```text
address         Where the tag starts in ECU memory. A CHARACTERISTIC states it in its
                header; an ECU_ADDRESS line states it for either kind.
length          The number of bytes the tag occupies from its address.
datatype        UBYTE, SBYTE, UWORD, SWORD, ULONG, SLONG, A_UINT64, A_INT64 (1, 1, 2,
                2, 4, 4, 8, 8 bytes; S = signed, two's complement), FLOAT16_IEEE,
                FLOAT32_IEEE, FLOAT64_IEEE (2, 4, 8 bytes).
record layout   A RECORD_LAYOUT section a CHARACTERISTIC names: the order, datatype
                and alignment of the values in its memory record.
deposit name    The record layout name. Some tool chains encode the datatype in it,
                for example __SWORD_Z.
byte order      big (MSB_FIRST or BIG_ENDIAN) or little (MSB_LAST or LITTLE_ENDIAN).
conversion method  The COMPU_METHOD a tag names. NO_COMPU_METHOD names none.
unit            The physical unit of a tag's value, for example "kOhm".
limits          The lower and upper limit a tag declares for its physical value.
memory region   flash, ram or unknown: the MEMORY_SEGMENT that holds the address.
                RAM or VARIABLE segments are ram; FLASH, ROM or CODE are flash.
virtual         A tag with a VIRTUAL line: computed, with no memory of its own.
function group  The FUNCTION a tag declares.
access          read_only (READ_ONLY) or calibratable (CALIBRATABLE).
source          formula: the tag names a conversion method other than NO_COMPU_METHOD,
                or has a FORMULA line. assigned: otherwise.
axis            An AXIS_DESCR of a CURVE or MAP: its points are either in the same
                record (inline) or in another section (AXIS_PTS_REF, external).
record words    Of a MEMORY_SEGMENT block: the words of its /begin line after
                /begin MEMORY_SEGMENT, then the words of each of its own lines (never
                a line of a nested block), in file order. A quoted text is one word,
                without its quotes, and is a quoted word ("" is the empty quoted
                word); a " left open ends its quoted text at the end of its line (the
                quote state starts closed on each line). Outside a quoted text, a
                comment (/* … */, which may span lines, or // to the end of the line)
                gives no word.
Number          An unquoted word that matches, in ASCII only, an optional sign + or -
                followed by either 1 to 10 decimal digits 0-9 (leading zeros allowed:
                0400 is 400) or 0x / 0X and 1 to 8 hex digits 0-9, A-F, a-f; its
                value is that signed decimal or hex integer (0x16000, 4096, -1). No
                other word is a Number: not a quoted word, not a word with _, not a
                0o / 0b word, not a word with a non-ASCII digit, not a longer digit
                run.
address word    Of a MEMORY_SEGMENT block: the first record word after the name that
                is not a quoted word and starts with an ASCII digit, + or -.
program-type word  CALIBRATION_VARIABLES, CODE, DATA, EXCLUDE_FROM_FLASH,
                OFFLINE_DATA, RESERVED, SERAM, VARIABLES.
memory-type word  EEPROM, EPROM, FLASH, NOT_IN_ECU, RAM, REGISTER, ROM.
program type, memory type  The segment's usage and its kind; the memory region
                above reads them.
```

#### CTX-A2L-VALUE · From bytes to a physical value (S2.3)

```text
tag span        The bytes from the tag's address, as many as its length.
raw bytes       The tag span read from the image (CTX-IMAGE of S1).
raw value       The raw bytes read as the tag's datatype, in its byte order.
physical value  The raw value after the tag's conversion method.
conversion status  ok · identity (no conversion method: physical = raw) ·
                unknown method · unsupported · error · missing (no raw value).
conversion error   The conversion status error, with a message.
Conversion methods (ASAM MCD-2 MC):
  IDENTICAL   physical = raw.
  LINEAR      physical = a × raw + b (COEFFS_LINEAR a b).
  RAT_FUNC    raw = (a·p² + b·p + c) / (d·p² + e·p + f), solved for p (COEFFS a … f).
  TAB_INTP    a COMPU_TAB of raw → physical pairs, interpolated.
  TAB_NOINTP  a COMPU_TAB of raw → physical pairs, not interpolated.
  TAB_VERB    a COMPU_VTAB of raw → text pairs, or a COMPU_VTAB_RANGE of raw ranges → text.
  FORM        a formula in text.
```

#### CTX-A2L-CHECK · Checking tags against the image (S2.4)

```text
primary image   The image of the S19 or Intel HEX file the project loads (S1).
checked tag     A tag the system compared with a primary image: it has an address and
                a length, and a primary image is loaded.
in image        A checked tag whose every span byte is in the primary image.
out of image    A checked tag with at least one span byte missing.
schema complete A tag that has an address, or is virtual.
A2L issue       A validation issue (S3) about the A2L file, with a severity and,
                when it is about one tag, that tag's name (its symbol).
A2L summary     The text the Workspace "Context" pane shows for the loaded A2L.
tag status text  OK (in image) · OUT(image) (out of image) · ERR (<reason>)
                (schema not complete) · nothing (not checked).
```

#### CTX-A2L-SCREEN · The A2L Explorer (S2.5)

```text
A2L Explorer    The screen with the tag table (left, with its filter bar, page bar
                and summary line) and the hex pane (right, with the detail card on top).
tag table columns, in order:
  Address   the address as 0x + at least 8 uppercase hexadecimal digits, up to 16
  Length    the length in bytes
  Tag       in-image glyph, a space, the name
  Source    assigned or formula
  Raw       the raw value
  Physical  the physical value
  InMem     yes (in image) · no (out of image) · n/a (not checked)
  Region    the memory region
  Limits    <lower>..<upper>
  Unit      the unit
  Bits      the BIT_MASK value
  Endian    the byte order as declared
  Virt      yes or no
  Func      the function group
  Access    the access
  Dtype     the datatype
in-image glyph  ✓ in image · ⚠ out of image · · not checked (D2-16).
row colour      red: the tag needs attention · green: in image · white: out of image,
                or computed (virtual or formula) · grey: not checked.
filter          A text, a filter field and a filter mode that select the rows shown.
filter field    all, name, address, length, raw_value, physical_value, source,
                in_memory, limits, unit, bits, endian, virtual, function_group,
                access, datatype, description, memory_region.
filter mode     All · Invalid (red rows) · In-Memory (in image).
page            A run of consecutive rows of a table; its size is the page size.
detail card     The box above the hex pane that shows the highlighted tag.
description window  The window that describes one CHARACTERISTIC: its axes, its
                point table and the shape of its values.
highlighted row The row under the table cursor.
selected row    A row the operator confirms with Enter or a click.
painted whole   The painted line holds the cell's full text within its column's span.
width left      The tag table's visible content width minus the Address and Length
                column widths, including their padding.
name width      The width left minus 4 cells for Tag padding, glyph and space (w).
painted tag name  Characters outside U+0021 … U+007E become U+FFFD before the
                middle cut of R-TUI-042a.3/.5; the Tag cell is the scoped exception
                to R-TUI.104 and R-TUI-103.1. The detail card keeps the full name.
first shown row The tag table's top viewport row, the first row painted at the
                table's scroll position.
axis value      A point of a CURVE's point table has an axis value when the CURVE's
                axis points were read for the point's position.
point-table rows  The lines of the description window from the table header
                "x   y" to the last point line; each carries the table's two-space
                indent.
```

#### CTX-A2L-LIST · List of labels (S2.5; batch-103 Inc 7)

```text
label-list parser  The bulk parser: new line, carriage return, comma and semicolon become
                   spaces, then the text splits on whitespace; order kept, repeats kept,
                   no empty name.
pasted names       Of a text: the names the label-list parser gives for it, in order;
                   position 1 is the first.
list text          A text whose pasted names number 2 or more.
list mode          The viewer while an A2L is loaded, the filter text is a list text and
                   the filter field is `name` or `all`.
text mode          The viewer at any other time.
tag name           The `name` of an enriched tag of the current A2L.
entry status       Of a pasted name: found, missing, duplicate or hidden (R-A2L-LIST.002–.005).
glyph              found `●` · missing `✗` · duplicate `=` · hidden `◐`.
status word        found `found` · missing `not in A2L` · duplicate `dup of #<p>` ·
                   hidden `hidden: <mode label>`; mode labels: `All`, `Invalid`, `In-memory`.
found count        The pasted names with the status found or hidden.
counts line        `<n> pasted  ·  ● <f> found  ·  ✗ <m> missing  ·  = <d> duplicate<s>`,
                   <s> = `s` unless <d> is 1; followed by `  ·  ◐ <h> hidden by mode` when
                   <h> ≥ 1.
ribbon             One glyph per pasted name in pasted order, each followed by a space when
                   2 × <n> fits in the cell budget; at most <budget> glyphs, then ` +<k>`
                   for the rest. Budget: 80 in the viewer, 50 in the paste window.
missing line       `Missing <m> ` + (`▸ #<p> <name>` joined by ` · `, when <m> ≥ 1) + 4 spaces
                   + `Duplicates <d> ` + (`▸ #<p> <name> (= #<q>)` joined by ` · `, when
                   <d> ≥ 1).
display text       Of a name or a text: it with each character U+0000–U+001F, U+007F–U+009F,
                   U+061C, U+200B–U+200F, U+202A–U+202E, U+2060, U+2066–U+2069 and U+FEFF
                   replaced by U+FFFD, one for one, painted with markup off.
short text         Of a name or a text: its display text when that is 64 characters or
                   fewer, else the first 63 characters of its display text and `…`.
body regimes       Of the A2L Explorer body, the region of `#a2l_panes`:
                     wide body     180 columns wide or more;
                     stacked body  less than 180 and at least 110 columns wide, and at
                                   least 32 rows high;
                     short body    every other body: less than 180 columns wide, and
                                   less than 110 columns wide or less than 32 rows high.
more line          `  +<k> more names (the counts above cover all <n>)`.
dropdown           The suggestion box under the filter box (its accept key is tab) or under
                   the paste window's add line (its accept key is enter).
ranked names       Of a text: rank(text, prepared name list, 20) of CTX-A2L-MATCH.
prepared name list The CTX-A2L-MATCH index of the distinct tag names of one A2L load generation.
choice             The highlighted row of an open dropdown; the first row when it opens.
rule tag           `<rule>` (exact, prefix, substring, token, subsequence) or
                   `fuzzy · <k> edit` (k = 1) / `fuzzy · <k> edits`.
paste routes       The terminal's paste, Ctrl+V and a right-click with no selection.
A2L transition     Attach, image load with an A2L, project install or unload; it ends in the
                   common refresh (R-A2L-REFRESH.001–.005).
```

#### CTX-A2L-MATCH · Label similarity (S2.8)

```text
name list         The names a ranking runs over: the A2L tag names (S2.2), as the A2L
                  views list them. A name may appear more than once (C: case 08's
                  firmware_issues.a2l lists VALUE_0001 twice).
query             The text the operator types to find names.
query text        What the rows compare with the names (R-A2L-MATCH.1).
whitespace        Space (U+0020), tab (U+0009), line feed (U+000A), carriage return (U+000D), vertical tab (U+000B), form feed (U+000C).
uppercase letter  A to Z (U+0041 … U+005A).
lowercase letter  a to z (U+0061 … U+007A).
letter            An uppercase or lowercase letter, or any character above U+007F
                  (a letter that has no case).
digit             0 to 9 (U+0030 … U+0039).
separator         Every other character: _ . [ ] - space * and the rest of ASCII.
token             Of a name or of the query text: a maximal run of digits, or a maximal
                  run of letters cut before an uppercase letter that follows a lowercase
                  letter, and before the last uppercase letter of a run of two or more
                  uppercase letters that a lowercase letter follows. Separators belong
                  to no token. Examples (B, i4e1-pilot-transcript.txt §2):
                    VAL_BLK_0001                         VAL · BLK · 0001
                    model.MainClass.ledRing[0].red       model · Main · Class · led · Ring · 0 · red
                    parameter_instance[0].Knife[1].x     parameter · instance · 0 · Knife · 1 · x
                    ABSValue · AValue · Map3D            ABS · Value | A · Value | Map · 3 · D
                    LukPvq.JXML_UPQ_BI.OKSAhwvcueaniy    Luk · Pvq · JXML · UPQ · BI · OKS · Ahwvcueaniy
                    Aabcx_GgrDwx_kaudIvm_ydmuH_uoz3._5_  Aabcx · Ggr · Dwx · kaud · Ivm · ydmu · H · uoz · 3 · 5
                    Drück_Max                            Drück · Max
name token        A token of a name.   query token   A token of the query text.
digit token       A token of digits.
boundary offset   In a name: offset 0, the first offset of a token, or the offset of a
                  separator.
key characters    The letters and digits of the query text, in their order.
edit distance     Between two texts: the least number of insertions, deletions and
                  substitutions of one character and transpositions of two adjacent
                  characters that turn one text into the other, no character edited
                  twice (the optimal string alignment distance); characters compare as
                  R-A2L-MATCH.3 and .4 say.
prefix distance   From a query token to a name token: the smallest edit distance between
                  the query token and a prefix of the name token, the empty prefix
                  included (cuvre → CURVE: 1; valuee → VALUE: 1; value → VAL: 2).
allowed edits     Of a query token: R-A2L-MATCH.11 … .13.
total edits       Of a fuzzy match: the sum, over the query tokens, of the smallest prefix
                  distance from each query token to a name token of the name.
match rules       exact · prefix · substring · token · fuzzy · subsequence
                  (R-A2L-MATCH.5 … .10). Rank order: that order.
rule key          substring: whether the query text occurs at a boundary offset;
                  fuzzy: the total edits; every other rule: none.
case-exact        A listed name with the rule `exact`, `prefix` or `substring` whose rule
                  still holds when an uppercase letter and its lowercase letter are compared
                  as different characters (for `substring`: the query text occurs at any
                  offset of the name, as R-A2L-MATCH.7 says, not only at a boundary offset);
                  a name listed with any other rule is not case-exact.
listed names      The names the system ranks for a query (R-A2L-MATCH.14), in rank order.
limit             The largest number of names the ranked list may hold.
ranked list       What the system returns: the first listed names (R-A2L-MATCH.18), each
                  with its rule, its total edits (fuzzy only) and its match spans.
match span        [start, end): the offsets of the name characters a match covers.
prepared name list  A name list the system has prepared for ranking (R-A2L-MATCH.35).
distinct query tokens  The query tokens of the query text, each counted once: two query
                  tokens are the same when they are the same text with an uppercase letter
                  and its lowercase letter compared as the same character (R-A2L-MATCH.3)
                  (`cuvre CUVRE` holds 2 query tokens and 1 distinct query token).
ASCII name        A name whose characters are all at most U+007F.
trie node         Of a prepared name list: a distinct non-empty prefix of its distinct
                  folded name tokens (REF: 177,148 trie nodes; W40: 753,276).
node visit        One step of the fuzzy rule's walk for a query token of 1 or 2 allowed
                  edits: the walk takes the trie nodes in code-point order of their
                  prefixes, computes each node's prefix distances from its parent's and
                  skips the nodes below one from which no name token comes closer
                  (`codewire/graph-inc4.md` `_fuzzy_token_distances`); each node it
                  computes is one visit. A name token is found when the walk reaches it
                  or skips it within the allowed edits. A query token of 0 allowed edits
                  makes no visit.
node budget       400,000 node visits per ranking, shared by the walks of the distinct
                  query tokens in the order the fuzzy rule takes them (ascending allowed
                  edits, ties in query order).
```

#### CTX-MAC · MAC files and the MAC View (S2.6)

```text
MAC file        A text file that maps tag names to addresses, one per line.
MAC line        <name> = <address>. Spaces around = are allowed.
  name          Letters, digits, _ and -.
  address       Hexadecimal, with or without a 0x prefix. A=10 means 0x10.
comment line    A line whose first non-blank character is #.
MAC record      One MAC line, with its line number, name, address and parse result.
MAC-only session  A session with a MAC file and no primary image.
MAC status      (conditions; the order that decides between them is R-MAC.30)
  ERR_PARSE           the line is not a valid MAC line
  NO_ADDR             the record has no address
  A2L_ADDR_MISMATCH   an A2L tag has the same name and another address
  NOT_IN_A2L          an A2L file is loaded and no tag has the name
  OUT_OF_IMAGE        a primary image is loaded and the address is not in it
  NO_A2L              no A2L file is loaded
  OK                  an A2L tag has the same name and the same address
name match      Same name, ignoring case.
A2L↔MAC match   A MAC record and an A2L tag with an address that name-match and
                have the same address.
MAC View columns, in order: Tag, Address, InA2L, InMem, Status, SourceLine,
                ParseErr, A2LMatch.
coverage strip  The line above the MAC table: MAC→S19 coverage and A2L↔MAC matches.
```

#### CTX-A2L-CACHE · The A2L parse cache (S2.10; batch 2026-11-20-p279 I3)

```text
load                 An A2L load on one of the four routes that reach the parse seam: direct A2L attach,
                     image+A2L load, project image+A2L load, project A2L-only load.
in-memory entry      The (resolved path, modification time, size) key and payload the app keeps from the last
                     load (A2LCacheEntry, base); a match means the same key.
parse cache          The per-user store of stored parses described below.
cache setting        The environment variable S19_A2L_CACHE, read at each load. Its word: the value with
                     surrounding blanks (space, tab, CR, LF) removed, ASCII letters compared ignoring case.
                     on: unset, or the word is empty or "on". off: the word is "off". Not recognised: any other
                     value (a non-ASCII value included).
size setting         The environment variable S19_A2L_CACHE_MAX_MB, read at each store. Valid: 1 to 7 ASCII
                     digits, nothing else, whose number is 1 to 1,048,576.
size cap             The valid size setting's number × 1,048,576 bytes; else 2,147,483,648 bytes (2 GiB).
cache base           Windows: LOCALAPPDATA when usable (S5 CTX-RECENT "usable LOCALAPPDATA").
                     Linux: XDG_CACHE_HOME when it starts with "/" and names a folder that exists; when
                     XDG_CACHE_HOME is unset, empty or does not start with "/", <HOME>/.cache when HOME starts
                     with "/" and <HOME>/.cache is a folder that exists. No cache base otherwise (an absolute
                     XDG_CACHE_HOME naming no folder included: the system never falls back from it).
cache folder         Windows: <cache base>\s19_app\cache\a2l.   Linux: <cache base>/s19_app/a2l.
app cache folders    The folders from the cache base (exclusive) to the cache folder (inclusive).
real path            A path with every link and junction on it resolved.
repository marker    A file or folder named .git, pyproject.toml or project.toml.
usable cache folder  There is a cache base; no app cache folder that exists is a link or a junction; no folder of
                     the cache folder's real path, the cache folder included, is named .s19tool or holds a
                     repository marker; on Linux, every app cache folder that exists is owned by the user, the
                     cache folder grants no permission to group or others, every other app cache folder grants
                     no write permission to group or others, and the cache base grants no write permission to
                     group or others unless its sticky bit is set (E3 F-3); the parser source can be read.
folder chain         Linux: the descriptor of the cache base (opened with O_DIRECTORY) and the descriptor of each
                     app cache folder in turn, each opened with O_DIRECTORY | O_NOFOLLOW relative to the
                     descriptor before it and checked by fstat, when opened, against the owner and mode rules
                     of usable cache folder (E3 F-3; example: E3-review.md P4, "dir_fd read: refused").
parser source        The bytes of the file s19_app/tui/a2l.py that the running system imported.
format version       1.
parser fingerprint   SHA-256 of the ASCII text s19-a2l-cache/<format version>/<SHA-256 hex of the parser source>/
                     <Python major>.<minor> (example: examples.json "fingerprint_text_example").
content digest       SHA-256 of the bytes of the A2L file.
entry name           The 64 lowercase hex digits of SHA-256(content digest + parser fingerprint), both as 32 bytes.
entry                A file of the cache folder whose name is an entry name.
temporary file       A file of the cache folder named <entry name>.tmp-<16 lowercase hex digits>.
stale temporary file A temporary file whose modification time is more than 3,600 s before now.
foreign file         Any other file or folder in the cache folder.
stored parse         The parser's payload for the A2L without its "path", "record_layouts_by_name",
                     "compu_methods_by_name" and "compu_tabs_by_name" keys, key order kept (E3 F-1: each map
                     entry shares its section's "lines" list, a2l.py:1571/1577, :1705/1725, :1759/1781, so the
                     maps are rebuilt on a hit, never stored).
hit payload          {"path": <the load's path as str>}, then the stored parse's keys in order, then
                     "record_layouts_by_name", "compu_methods_by_name" and "compu_tabs_by_name" built from its
                     "sections" by the parser's own extract_record_layouts, extract_compu_methods and
                     extract_compu_tables: the key order of the parser's payload (a2l.py:4085–4094; example:
                     examples.json "hit_payload_key_order"; E3 F-1, F-5).
section              A dict of the parse's section tree: an item of "sections" or of a section's "children".
branch section       A section whose "children" list holds more than 16 sections, or holds a section whose own
                     "children" list is not empty (E3 F-8).
entry format         Header, 88 bytes: "S19A2LC\n" (8), format version (4, big-endian), content digest (32),
                     parser fingerprint (32), chunk count (4, big-endian), body length (8, big-endian).
                     Body: chunk count chunks, each a data length (4, big-endian), the SHA-256 of the data (32)
                     and the data: one marshal record of the stored parse.
chunk bound          2,097,152 bytes of data per chunk, except a chunk whose record holds one text or byte
                     string and nothing else (planned; E4 starts at 2 MiB and host arm H-4 confirms or raises
                     it to meet R-A2L-CACHE.050/.051; E3 F-15: 15.2 ms/MiB measured with the collector held).
damaged entry        An entry that is empty or shorter than 88 bytes; whose header does not start with the 8
                     magic bytes, holds another format version, or holds a content digest or parser fingerprint
                     other than those its name was computed from; whose length differs from 88 + body length;
                     whose chunk count is larger than body length / 36 (checked before any chunk is read); whose
                     chunks do not end exactly at the end of the file; with a chunk whose length runs past the
                     end of the file, whose data SHA-256 differs from the chunk digest, whose decode raises any
                     exception (MemoryError and RecursionError included), or whose record does not fit the
                     records before it; or whose decoded stored parse is not a dict whose "sections", "errors",
                     "tags" and "declared_spans" values are lists (E3 F-7).
usable entry         A regular file, not a link or junction, that is an entry and not a damaged entry.
stored-parse hit     A load given the stored parse of a usable entry.
recency              An entry's modification time; most recently used = newest.
committed A2L set    Every tracked *.a2l file of the repository except examples/case_06_large_nested_a2l/
                     firmware.a2l (34 files at 436f49dc2).
reference host       The I0 host: 8 cores, Linux, Python 3.11.18, Textual 8.2.8 (as I2).
log line             A line of the app log (.s19tool/logs/s19tui.log, S5 R-TUI-015.1), level info.
<s>                  Seconds with 3 decimals.
```

---

### Requirements


#### S2.1 · Reading an A2L file (CTX-A2L-FILE)

Replaces: the "A2L Structural Parsing" block, R-A2L-001, R-A2L-004, R-A2L-005.

R-A2L-004.5 was retired at the batch-103 fold: R-A2L-REFRESH.020 replaces its terminal refusal for one project A2L; other project-validation refusals remain.

| Id | Form | Requirement |
|---|---|---|
| R-A2L-001.1 | When | When the operator loads an A2L file, the system shall build its sections from its /begin and /end words, wherever those words stand on a line. |
| R-A2L-001.2 | U | The system shall read no word from the text of a comment. |
| R-A2L-001.3 | U | The system shall read a quoted string as one value, without its quotes. |
| R-A2L-001.4 | If | If an /end word has no open section, then the system shall record the parse error `Line <n>: /end without /begin`. |
| R-A2L-001.5 | If | If an /end word names a section other than the one it closes, then the system shall record the parse error `Line <n>: /end <name> does not close /begin <name>`. |
| R-A2L-001.6 | If | If a section is still open at the end of the file, then the system shall record the parse error `Unclosed /begin sections detected.` |
| R-A2L-001.7 | If | If an A2L file holds bytes that are not valid UTF-8, then the system shall read each such byte as the character U+FFFD. |
| R-A2L-005.1 | When | When the system reads an A2L file, the system shall create one tag for each MEASUREMENT and each CHARACTERISTIC section, at any depth. |
| R-A2L-005.2 | When | When the system reads an A2L file, the system shall create no tag from any other section. |
| R-A2L-004.1 | When | When an A2L file loads with no parse error, the system shall show the status `A2L loaded: <file name>`. |
| R-A2L-004.2 | If | If an A2L file loads with parse errors, then the system shall show the status `A2L loaded with <n> parse errors: <file name>`. |
| R-A2L-004.3 | If | If the A2L file is missing, or its size cannot be read, when the system starts the A2L load, then the system shall show the status `A2L file not found: <path>`. |
| R-A2L-004.4 | If | If the file to load as A2L does not end in `.a2l`, then the system shall show the status `Unsupported A2L type: <extension>`. |
| R-A2L-004.6 | If | If the system cannot copy or parse the A2L file, then the system shall show the status `File NOT loaded: '<file name>' could not be read — check that the file can be opened, then load again.` |

**(from batch-100 HLR-177, HLR-176, HLR-165: LLR-177.1b, 177.2b, 177.2c, 177.5, 176.4, 165.4)**

| Id | Form | Requirement |
|---|---|---|
| R-A2L-004.7 | If | If the system cannot copy or parse the A2L file, then the system shall keep the A2L file and the tags that were loaded before the attempt. |
| R-A2L-004.8 | If | If the work-area guard (S5) refuses the copy of the A2L file, then the system shall show the status `Cannot load A2L: <reason>`. |
| R-A2L-004.9 | If | If the open project's folder cannot be read when the system starts the A2L load, then the system shall show the status `A2L NOT loaded: project '<project name>' could not be read — check that the folder can be opened, then load again.` |
| R-A2L-004.10 | While | While the system copies or parses an A2L file, the system shall keep processing input and screen updates. |
| R-A2L-004.11 | While | While the system parses an A2L file, the system shall move the progress bar within the parse step in proportion to the bytes of the file read so far. |
| R-A2L-004.12 | When | When the system loads an A2L file from the Workarea Files list, the system shall show its progress line at the Parse step from the start of the load. |
| R-A2L-004.13 | When | When the operator loads a primary image after unloading the A2L file, the system shall show no A2L tags. |
| R-A2L-001.3.1 | U | The system shall read a quoted string as one word, without its quotes. |
| R-A2L-001.3.2 | U | The system shall read a backslash in a quoted string together with the character after it, when that character is not a line end, so that neither `\"` nor `\\` ends the string. |
| R-A2L-READ.1 | U | The system shall read a CRLF or a lone CR in an A2L file as one line end, as it reads an LF. |
| R-A2L-READ.2 | U | The system shall end a word at a blank or a line end. |
| R-A2L-READ.3 | U | The system shall read every character other than a blank, a line end, a double quote and the start of a comment as a word character. |
| R-A2L-READ.4 | If | If a word outside comments and quoted strings, or the quoted name word of a MEASUREMENT or CHARACTERISTIC, holds a character outside U+0021 … U+007E, then the system shall record the parse error `Line <n>: unexpected character U+<XXXX>`. |
| R-A2L-READ.5 | When | When an A2L file starts with the UTF-8 byte order mark, the system shall read the file from the byte after the mark. |
| R-A2L-READ.6 | If | If an A2L file starts with a UTF-16 byte order mark, then the system shall record the parse error `File is UTF-16 encoded; save it as UTF-8 and load it again.` |
| R-A2L-READ.7 | U | The system shall read a comment as a word break. |
| R-A2L-READ.8 | U | The system shall end a block comment at the first `*/` after its `/*`. |
| R-A2L-READ.9 | U | The system shall end a line comment at the next line end. |
| R-A2L-READ.10 | If | If a block comment is still open at the end of an A2L file, then the system shall record the parse error `Line <n>: comment not closed`. |
| R-A2L-READ.11 | If | If `*/` stands outside a comment and outside a quoted string, then the system shall record the parse error `Line <n>: */ without /*`. |
| R-A2L-READ.12 | U | The system shall create no tag from a MEASUREMENT or CHARACTERISTIC section that stands inside a comment or has no /end word. |
| R-A2L-READ.13 | U | The system shall read no comment, /begin or /end from the text of a quoted string. |
| R-A2L-READ.14 | U | The system shall read a quoted string that spans line ends as one word. |
| R-A2L-READ.15 | If | If a quoted string is still open at the end of an A2L file, then the system shall record the parse error `Line <n>: quoted string not closed`. |
| R-A2L-READ.16 | U | The system shall end a word at a double quote. |
| R-A2L-READ.17 | U | The system shall close a section whose /begin and /end stand on one line at that /end. |
| R-A2L-READ.18 | U | The system shall read /begin and /end in any letter case. |
| R-A2L-READ.19 | U | The system shall read a word that starts with /begin or /end and holds more characters as an ordinary word. |
| R-A2L-READ.20 | U | The system shall take the word after a /begin word as the section's keyword, wherever that word stands. |
| R-A2L-READ.21 | When | When the system reads an /end word, the system shall close the innermost open section. |
| R-A2L-READ.22 | If | If an A2L file holds an /include word outside comments and quoted strings, then the system shall record the parse error `Line <n>: /include <file> is not read`. |
| R-A2L-READ.23 | U | The system shall take a tag's name from the first word after its section keyword, whether that word stands on the /begin line or on a later line. |
| R-A2L-READ.24 | When | When the word after the name of a section of a named kind is a quoted string, the system shall take that string as the section's long identifier. |
| R-A2L-READ.25 | U | The system shall take a MEASUREMENT's header words from the words that follow its name and long identifier, across line ends and comments. |
| R-A2L-READ.26 | U | The system shall take a CHARACTERISTIC's header words from the words that follow its name and long identifier, across line ends and comments, the /begin line included. |
| R-A2L-READ.27 | If | If a word in a header position of a MEASUREMENT or CHARACTERISTIC is a keyword, then the system shall end the header before that word. |
| R-A2L-READ.28 | If | If a MEASUREMENT has 1 to 5 header words, or a CHARACTERISTIC 1 to 6, then the system shall record the parse error `Line <n>: <section> <name> has <k> of its <m> header words`. |
| R-A2L-READ.29 | U | The system shall read a keyword's argument words from the words that follow it in the same section, up to the next keyword, whether they stand on its line or on later lines. |
| R-A2L-READ.30 | U | The system shall read every keyword among a tag's own words, wherever it stands on its line. |
| R-A2L-READ.31 | U | The system shall read a tag's keywords from its own words only. |
| R-A2L-READ.32 | If | If a keyword stands more than once among a tag's own words, then the system shall record the parse error `Line <n>: <keyword> is declared twice in <section> <name>`. |
| R-A2L-READ.33 | U | The system shall take a tag's display identifier from the word after its DISPLAY_IDENTIFIER keyword. |
| R-A2L-READ.34 | When | When the system reads an address, length or count word that is `0x` or `0X` followed by 1 to 16 hexadecimal digits, the system shall read the word as a hexadecimal number. |
| R-A2L-READ.35 | When | When the system reads an address, length or count word of 1 to 20 decimal digits, the system shall read the word as a decimal number, leading zeros included. |
| R-A2L-READ.36 | If | If an address, length or count word is neither a hexadecimal nor a decimal number word, then the system shall read it as no number. |
| R-A2L-READ.37 | U | The system shall take a tag's MATRIX_DIM as the product of the numbers that follow its MATRIX_DIM keyword. |
| R-A2L-READ.38 | If | If a tag's length is below 1 or above 1,048,576 bytes, then the system shall give the tag no length. |
| R-A2L-READ.39 | If | If a tag's length is below 1 or above 1,048,576 bytes, then the system shall record the parse error `Line <n>: <section> <name> has the length <length>, outside 1 to 1048576 bytes`. |
| R-A2L-READ.40 | When | When the system reads a BLOB section, the system shall list a declared span with the BLOB's name, its address word as address and its size word as length. |
| R-A2L-READ.41 | When | When the system reads an INSTANCE section, the system shall list a declared span with the INSTANCE's name and its address word as address. |
| R-A2L-READ.42 | When | When an INSTANCE names a TYPEDEF_MEASUREMENT, the system shall take the span's length as the size of the typedef's datatype × the typedef's MATRIX_DIM × the INSTANCE's MATRIX_DIM. |
| R-A2L-READ.43 | When | When an INSTANCE names a TYPEDEF_CHARACTERISTIC of kind VALUE, VAL_BLK or ASCII, the system shall take the span's length as the length that R-A2L.15, R-A2L.16 or R-A2L.17 gives the typedef × the INSTANCE's MATRIX_DIM. |
| R-A2L-READ.44 | When | When an INSTANCE names a TYPEDEF_BLOB or a TYPEDEF_STRUCTURE, the system shall take the span's length as the typedef's size word × the INSTANCE's MATRIX_DIM. |
| R-A2L-READ.45 | If | If the system cannot size an INSTANCE by R-A2L-READ.42 to .44, then the system shall list its span with no length. |
| R-A2L-READ.46 | If | If a declared span's length is below 1 or above 1,048,576 bytes, then the system shall list the span with no length. |
| R-A2L-READ.48 | U | The system shall give every A2L file the sections, tags, declared spans and parse errors that the reference reading of that file gives. |
| R-A2L-READ.49 | U | The system shall give every tag of the 35 tracked fixture files, other than the defect tags at e07fb00, the same name, address, length, datatype, byte order and BIT_MASK word as e07fb00 gives. |
| R-A2L-READ.50 | U | The system shall show a section's begin words in the A2L summary, joined by single spaces. |
| R-A2L-READ.51 | U | The system shall show each character U+0000 … U+001F, U+007F … U+009F, U+2028 and U+2029 of a file word as U+FFFD in the A2L summary. |
| R-A2L-READ.52 | U | The system shall parse an A2L file within 1.5 times the time the e07fb00 reader takes for the same file on the same host, at a peak memory per byte of the file of at most 2 times the e07fb00 reader's. |
| R-A2L-READ.53 | If | If a VAL_BLK CHARACTERISTIC has no MATRIX_DIM and has a NUMBER keyword, then the system shall take its length as the size of its datatype × the number after NUMBER. |
| R-A2L-READ.54 | U | The system shall take the name of a section of a named kind from its first own word, whether that word stands on the /begin line or on a later line. |
| R-A2L-READ.55 | If | If an A2L file that does not start with a UTF-16 byte order mark holds a NUL byte, then the system shall record the parse error `File is not UTF-8 text; save it as UTF-8 and load it again.` |
| R-A2L-READ.56 | If | If an A2L file gives more than 100 parse errors, then the system shall replace every parse error after the 100th with the one parse error `… <k> more parse errors`, where `<k>` is their count. |
| R-A2L-READ.57 | If | If a MEASUREMENT has an ARRAY_SIZE keyword and no DATA_SIZE or LENGTH keyword, then the system shall take its length as the size of its datatype × the number after ARRAY_SIZE. |
| R-A2L-READ.58 | If | If a keyword is followed by fewer argument words than its arity, a MATRIX_DIM keyword by none or by more than 3, or a keyword by a surplus word, then the system shall record the parse error `Line <n>: <keyword> has <k> of its <m> arguments`. |
| R-A2L-READ.59 | If | If a tag's sizes do not agree, or its address words give different addresses, then the system shall record the parse error `Line <n>: <section> <name> declares the <what> <a> and <b>`, where `<what>` is `sizes` or `addresses`. |
| R-A2L-READ.60 | If | If a tag's address words give different addresses, one of its address words is not a number word, its ECU_ADDRESS keyword gives no number, or its BIT_MASK or BYTE_ORDER keyword stands twice with different arguments, has fewer argument words than its arity or has a surplus word, or its byte-order source is not a byte-order word, then the system shall give the tag no address. |
| R-A2L-READ.61 | If | If a tag's sizes do not agree, or one of its DATA_SIZE, LENGTH, NUMBER, MATRIX_DIM or ARRAY_SIZE keywords gives no number, then the system shall give the tag no length. |
| R-A2L-READ.62 | If | If a CHARACTERISTIC has 1 to 6 header words, then the system shall read no field from its header. |
| R-A2L-READ.63 | If | If an argument word of an ECU_ADDRESS, DATA_SIZE, LENGTH, NUMBER, MATRIX_DIM or ARRAY_SIZE keyword, or a CHARACTERISTIC's header address word, is not a number word, then the system shall record the parse error `Line <n>: <keyword> <word> is not a number`. |
| R-A2L-READ.64 | If | If a /begin word would open a section deeper than 32 levels, then the system shall record the parse error `Line <n>: sections nested deeper than 32` as the file's only parse error. |
| R-A2L-READ.65 | U | The system shall raise no exception other than OSError while it parses an A2L file and renders its A2L summary. |
| R-A2L-READ.66 | U | The system shall write a file word into a parse error text as at most its first 256 characters, each character outside U+0021 … U+007E written as U+FFFD, and `…` after it when the word is longer. |
| R-A2L-READ.67 | If | If a MEASUREMENT or CHARACTERISTIC section has no /end word, then the system shall record the parse error `Line <n>: <section> <name> is not closed`. |
| R-A2L-READ.68 | If | If the argument word of a BYTE_ORDER keyword of a MEASUREMENT, CHARACTERISTIC, RECORD_LAYOUT or MOD_COMMON section is not a byte-order word, then the system shall record the parse error `Line <n>: BYTE_ORDER <word> is not a byte order`. |
| R-A2L-READ.69 | If | If a tag's address word is above 0xFFFFFFFFFFFFFFFF, then the system shall give the tag no address. |
| R-A2L-READ.70 | If | If an A2L file ends before a BLOB, INSTANCE or typedef section used to construct a declared span is closed, then the system shall give every affected declared span no address and no length. |
| R-A2L-READ.71 | When | When the system has built the sections of an A2L file, the system shall write the INFO log line `A2L section tree built: path=<path> lines=<n> root_sections=<s> errors=<e>`. |
| R-A2L-READ.72 | When | When the system has parsed an A2L file, the system shall write the INFO log line `A2L parse stages: path=<path> total_seconds=<t> tag_extract_seconds=<x> tags=<n> measurement=<m> characteristic=<c> errors=<e>`. |
| R-A2L-READ.73 | When | When the system removes the comments of a text that holds neither `/*` nor `//`, the system shall return the text unchanged in at most 10 % of the time the base character scan takes for that text. |
| R-A2L-READ.74 | When | When the system removes the comments of a text, the system shall return the same text as the base character scan. |

#### S2.2 · What a tag declares (CTX-A2L-TAG)

Replaces: the "RECORD_LAYOUT Interpretation" block, the byte-order precedence, the unit precedence of the "Viewer" block.

| Id | Form | Requirement |
|---|---|---|
| R-A2L.10 | When | When the system reads a CHARACTERISTIC, the system shall take its address from its header. |
| R-A2L.11 | If | If a tag has an ECU_ADDRESS line, then the system shall take the tag's address from that line. |
| R-A2L.12 | If | If a MEASUREMENT has no ECU_ADDRESS line, then the system shall give it no address. |
| R-A2L.13 | If | If a tag whose sizes agree has a DATA_SIZE or LENGTH keyword, then the system shall take its length from that keyword. |
| R-A2L.14 | If | If a MEASUREMENT has no DATA_SIZE, LENGTH or ARRAY_SIZE keyword, then the system shall take its length as the size of its datatype × its MATRIX_DIM (1 when absent). |
| R-A2L.15 | If | If a VALUE CHARACTERISTIC has no DATA_SIZE or LENGTH line, then the system shall take its length as the size of its datatype. |
| R-A2L.16 | If | If a VAL_BLK CHARACTERISTIC has a MATRIX_DIM keyword and no DATA_SIZE or LENGTH keyword, then the system shall take its length as the size of its datatype × its MATRIX_DIM. |
| R-A2L.17 | If | If an ASCII CHARACTERISTIC has no DATA_SIZE or LENGTH keyword, then the system shall take its length as the number after its NUMBER keyword, else as its MATRIX_DIM. |
| R-A2L.18 | If | If a CURVE or MAP has no DATA_SIZE or LENGTH line, then the system shall take its length as the size of its whole record: the components of its record layout, with their alignment, for its number of axis points. |
| R-A2L.19 | If | If an axis of a CURVE or MAP takes its points from another section, then the system shall count the points of that section. |
| R-A2L.20 | If | If the system cannot determine a tag's length, then the system shall give the tag no length. |
| R-A2L.21 | If | If a tag has a DATA_TYPE line, then the system shall take its datatype from that line. |
| R-A2L.22 | If | If a CHARACTERISTIC's record layout names a datatype, then the system shall take the tag's datatype from the record layout. |
| R-A2L.23 | If | If a CHARACTERISTIC's record layout names no datatype, then the system shall take the datatype the deposit name spells out. |
| R-A2L.24 | If | If a tag has a BYTE_ORDER line, then the system shall use that byte order for the tag. |
| R-A2L.25 | If | If a tag has no BYTE_ORDER line and its record layout has one, then the system shall use the record layout's byte order. |
| R-A2L.26 | If | If neither a tag nor its record layout has a BYTE_ORDER line, then the system shall use the BYTE_ORDER of the MOD_COMMON of the tag's module. |
| R-A2L.27 | If | If no BYTE_ORDER applies to a tag, then the system shall use little-endian. |
| R-A2L.28 | If | If a BYTE_ORDER line holds a value that is not a byte order, then the system shall raise the WARNING issue `A2L_UNKNOWN_BYTE_ORDER` for that tag. |
| R-A2L.29 | If | If a BYTE_ORDER line holds a value that is not a byte order, then the system shall apply the next rule of R-A2L.24 … R-A2L.27. |
| R-A2L.30 | If | If a tag has a UNIT or PHYS_UNIT line, then the system shall take as its unit the whole value of that line, without quotes. |
| R-A2L.31 | If | If a tag has no UNIT or PHYS_UNIT line, then the system shall take as its unit the unit of its conversion method. |
| R-A2L.32 | U | The system shall show the same unit for a tag in the tag table, the detail card and the description window. |
| R-A2L.33 | U | The system shall read a conversion method's unit from its conversion line, whether that line is the /begin line or a later one. |
| R-A2L.34 | U | The system shall give each tag the memory region of the MEMORY_SEGMENT that holds its address. |
| R-A2L.35 | If | If no MEMORY_SEGMENT holds a tag's address, then the system shall give the tag the memory region unknown. |
| R-A2L-036.1 | When | When the system reads a MEMORY_SEGMENT block, the system shall take its first record word as the segment's name. |
| R-A2L-036.2 | When | When the system reads a MEMORY_SEGMENT block whose address word is a Number of at least 0, whose record word after the address word is a Number above 0, and whose two Numbers sum to at most 2^32 (0x100000000), the system shall take the address word's value as the segment's base. |
| R-A2L-036.3 | When | When the system reads a MEMORY_SEGMENT block that has a base, the system shall take as the segment's size the value of the record word after its address word. |
| R-A2L-036.4 | If | If a MEMORY_SEGMENT block has no address word, or its address word is not a Number of at least 0, or the record word after its address word is not a Number above 0, or the two Numbers sum to more than 2^32 (0x100000000, R-A2L-036.13), then the system shall give the segment no base and no size. |
| R-A2L-036.6 | When | When the record word after a segment's size is a Number, the system shall take it as the segment's offset. |
| R-A2L-036.7 | If | If a MEMORY_SEGMENT block has no record words, then the system shall give the segment no name. |
| R-A2L-036.8 | When | When the system reads a MEMORY_SEGMENT block that has a base, the system shall take as the segment's program type the last program-type word before its base. |
| R-A2L-036.9 | When | When the system reads a MEMORY_SEGMENT block that has a base, the system shall take as the segment's memory type the last memory-type word before its base. |
| R-A2L-036.10 | If | If no record word before a segment's base is a program-type word, then the system shall give the segment no program type. |
| R-A2L-036.11 | If | If no record word before a segment's base is a memory-type word, then the system shall give the segment no memory type. |
| R-A2L-036.12 | If | If a MEMORY_SEGMENT block has no base, then the system shall give the segment no program type and no memory type. |
| R-A2L-036.13 | If | If the sum of a MEMORY_SEGMENT block's address word and the record word after it, both Numbers, exceeds 2^32 (0x100000000), then the system shall give the segment no base and no size. |

#### S2.3 · From bytes to a physical value (CTX-A2L-VALUE)

Replaces: the "Raw Memory Extraction", "Raw Value Decoding" and "COMPU_METHOD Execution" blocks.

| Id | Form | Requirement |
|---|---|---|
| R-A2L.40 | When | When every byte of a tag's span is in the image, the system shall read the tag's raw bytes. |
| R-A2L.41 | If | If a byte of a tag's span is not in the image, then the system shall give the tag no raw value. |
| R-A2L.42 | If | If a tag's length is more than 1 MiB, then the system shall give the tag no raw value. |
| R-A2L.43 | U | The system shall read a tag's raw value as its datatype, in its byte order. |
| R-A2L.44 | U | The system shall read a signed datatype as two's complement. |
| R-A2L.45 | U | The system shall read FLOAT16_IEEE, FLOAT32_IEEE and FLOAT64_IEEE as IEEE 754 binary16, binary32 and binary64. |
| R-A2L.46 | If | If a tag has no datatype the system can read, then the system shall give the tag no raw value. |
| R-A2L.47 | If | If a tag is a multi-value tag, then the system shall give it one raw value per element. |
| R-A2L.48 | When | When the system writes bytes into the loaded image in place, the system shall show in the tag table each tag's raw and physical values read from the written bytes. |
| R-A2L.49 | When | When the system writes bytes into the loaded image in place, the system shall keep the tag table's first shown row. |
| R-A2L.50 | If | If a tag has no raw value, then the system shall give it the conversion status missing. |
| R-A2L.51 | If | If a tag has no conversion method, then the system shall give it a physical value equal to its raw value. |
| R-A2L.52 | If | If a tag has no conversion method, then the system shall give it the conversion status identity. |
| R-A2L.53 | When | When a tag's conversion method is IDENTICAL, the system shall give it a physical value equal to its raw value. |
| R-A2L.54 | When | When a tag's conversion method is LINEAR, the system shall give it the physical value a × raw + b. |
| R-A2L.55 | If | If a LINEAR conversion method lacks a or b, then the system shall use 1 for a missing a and 0 for a missing b. |
| R-A2L.56 | When | When a tag's conversion method is RAT_FUNC, the system shall give it the physical value that solves the RAT_FUNC equation for its raw value. |
| R-A2L.57 | If | If a RAT_FUNC equation has two solutions, then the system shall take the one inside the tag's limits, or the one closer to 0 when both or neither are inside. |
| R-A2L-058.1 | If | If a RAT_FUNC equation has no solution for a tag's raw value, then the system shall give the tag the conversion error `RAT_FUNC has no solution for this value`. |
| R-A2L-058.2 | If | If a RAT_FUNC equation has no real root for a tag's raw value, then the system shall give the tag the conversion error `RAT_FUNC has no real root for this value`. |
| R-A2L-058.3 | If | If every root of a RAT_FUNC equation has a zero denominator, then the system shall give the tag the conversion error `RAT_FUNC root has a zero denominator`. |
| R-A2L.59 | When | When a tag's conversion method is TAB_VERB, the system shall give it the text its COMPU_VTAB pairs with its raw value. |
| R-A2L.60 | When | When a tag's conversion method is FORM, the system shall give it the conversion status unsupported. |
| R-A2L.61 | When | When a tag's conversion method is TAB_INTP, the system shall interpolate its physical value linearly between the two table pairs around its raw value. |
| R-A2L.62 | If | If a TAB_INTP raw value is outside the table, then the system shall give the physical value of the nearest end of the table. |
| R-A2L.63 | When | When a tag's conversion method is TAB_NOINTP, the system shall give it the physical value of the table pair whose raw value is nearest to its raw value. |
| R-A2L.64 | If | If a conversion method names a table that does not exist, then the system shall give the tag the conversion error `lookup table missing`. |
| R-A2L.65 | If | If a conversion method names an empty table, then the system shall give the tag the conversion error `lookup table is empty`. |
| R-A2L.66 | If | If a tag's conversion method has a type this list does not name, then the system shall give it the conversion status unknown method. |

#### S2.4 · Checking tags against the image (CTX-A2L-CHECK)

Replaces: the "A2L Decode Validation" block, R-A2L-002, R-A2L-ISSUE-RECONCILE-002 (the issue half is in S2.5).

| Id | Form | Requirement |
|---|---|---|
| R-A2L.70 | When | When an A2L file and a primary image are both loaded, the system shall check each tag that has an address and a length against the image. |
| R-A2L.71 | If | If only a MAC file is loaded besides the A2L file, then the system shall check no tag. |
| R-A2L.72 | If | If a tag has no address and is not virtual, then the system shall mark its schema as not complete. |
| R-A2L.73 | If | If a checked tag's physical value is outside its limits, then the system shall mark the value as outside the limits. |
| R-A2L.74 | When | When an A2L file is loaded, the system shall show the A2L summary in the Workspace "Context" pane. |
| R-A2L.75 | When | When the system shows the A2L summary, the system shall list the parse errors under the heading `A2L parse errors:`, one `- <error>` line each. |
| R-A2L.76 | When | When the system shows the A2L summary, the system shall list the sections under the heading `A2L Sections:`, one `- <name> <begin words> (lines <first>-<last>)` line each, indented by depth. |
| R-A2L.77 | When | When the system shows the A2L summary, the system shall list the tags under the heading `A2L Tags:`, one `- <section> <name>: <address> len=<length> mem=<region> <tag status text>` line each. |
| R-A2L.78 | If | If the A2L summary has more than 500 lines, then the system shall replace the rest with the line `... truncated <k> additional tag lines ...`. |
| R-A2L.79 | If | If no A2L file is loaded, then the system shall show `No A2L loaded.` in the A2L summary. |

#### S2.5 · The A2L Explorer (CTX-A2L-SCREEN)

Replaces: the "A2L Viewer" block, R-A2L-003, 006, 007, R-TUI-019, 020, 037, 068, 069, R-A2L-ISSUE-RECONCILE-002. File-derived text on this screen follows S1's safe-text rows R-TUI-103.1 … R-TUI.105 (the A2L Explorer joins its list of views).

**Layout and table**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-037.1 | While | While the A2L Explorer body is a short body, the system shall give the tag table 4/7 of the A2L Explorer body width. |
| R-TUI-037.2 | While | While the A2L Explorer body is a short body, the system shall give the hex pane 3/7 of the A2L Explorer body width. |
| R-TUI-042a.1 | While | While the operator scrolls the tag table, the system shall keep its column header visible. |
| R-TUI-042a.2 | U | The system shall show at least one blank column between adjacent cells of the tag table. |
| R-TUI-042a.3 | While | While the name width of the tag table is 34 cells or more, the system shall show a tag name longer than 34 characters in the Tag cell as its *painted tag name*: its first 16 characters, `…` and its last 17 characters. |
| R-A2L-006.1 | When | When the system shows the tag table, the system shall show the columns CTX-A2L-SCREEN lists, in that order. |
| R-A2L-006.2 | When | When the system shows a tag in the tag table, the system shall start its Tag cell with its in-image glyph. |
| R-A2L-006.3 | If | If a tag has no name, then the system shall show `UNKNOWN` in its Tag cell. |
| R-A2L-006.4 | If | If a tag has no address, then the system shall show `n/a` in its Address cell. |
| R-A2L-006.5 | If | If a tag has no length, then the system shall show `n/a` in its Length cell. |
| R-A2L-006.6 | If | If a tag has no raw value, then the system shall leave its Raw cell blank. |
| R-A2L-006.7 | If | If a tag has a raw value and no physical value, then the system shall show `n/a` in its Physical cell. |
| R-A2L-006.8 | If | If a tag has no raw value, then the system shall leave its Physical cell blank. |
| R-A2L-006.9 | If | If a tag is a multi-value tag, then the system shall show `<n> values` in its Raw cell and its Physical cell. |
| R-A2L-006.10 | If | If a tag declares one limit only, then the system shall leave the other side of `..` blank in its Limits cell. |
| R-A2L-006.11 | If | If a tag declares no limits, then the system shall leave its Limits cell blank. |
| R-A2L-006.12 | If | If a tag has no value for Unit, Bits, Endian, Func, Access or Dtype, then the system shall leave that cell blank. |
| R-TUI-068.1 | When | When the system shows the tag table, the system shall shade every other row. |
| R-TUI-068.2 | When | When the system shows the tag table, the system shall show under it the summary `Page <p>/<P> \| tags <a>-<b> / <T> (page size <S>; +/- to change page)  ·  <K> in image`, where K counts the filtered tags that are in image. |
| R-A2L-SCREEN.1 | When | When the system shows the summary under the tag table, the system shall show its `<K> in image` part in Green of the CTX-LEGEND palette. |
| R-TUI-068.3 | If | If no A2L file is loaded, then the system shall show `No A2L tags.` as the summary. |
| R-TUI-068.4 | If | If the filter text matches no tag in text mode with mode `All`, then the system shall show `No A2L tags match '<short text of the filter text>'.` as the summary. |

**Row colour** (colour names are the palette of S3 CTX-LEGEND; today the A2L and MAC tables use terminal colours instead, S3 D3-18)

| Id | Form | Requirement |
|---|---|---|
| R-A2L.80 | If | If an ERROR A2L issue names a tag, ignoring case, then the system shall show the tag's row red. |
| R-A2L.81 | If | If a WARNING A2L issue names a tag, then the system shall not change the tag's row colour. |
| R-A2L.82 | If | If an A2L issue names no tag shown in the table, then the system shall change no row. |
| R-A2L.83 | If | If no ERROR A2L issue names a tag and its schema is not complete, then the system shall show its row red. |
| R-A2L.84 | If | If no row-colour rule above applies and the tag is in image, then the system shall show its row green. |
| R-A2L.85 | If | If no row-colour rule above applies and the tag is out of image, then the system shall show its row white. |
| R-A2L.86 | If | If no row-colour rule above applies and the tag is virtual or its source is formula, then the system shall show its row white. |
| R-A2L.87 | If | If no row-colour rule above applies, then the system shall show the tag's row grey. |
| R-A2L.88 | When | When the system colours a row, the system shall apply the colour to every cell of the row. |

**Filter**

| Id | Form | Requirement |
|---|---|---|
| R-A2L-007.1 | When | When the operator stops typing in the filter box for 0.15 s while the viewer is in text mode, the system shall show only the tags whose filter field contains the filter text, ignoring case. |
| R-A2L-007.2 | If | If the filter field is `all` while the viewer is in text mode, then the system shall match the filter text against every filter field. |
| R-A2L-007.3 | When | When the operator presses the `Field: <field>` button, the system shall open the list of filter fields with the current one marked `(*)`. |
| R-A2L-007.4 | When | When the operator picks a filter field, the system shall show `Field: <field>` on the button. |
| R-A2L-007.5 | When | When the system matches the filter text against the address field, the system shall compare it with the address as the table shows it. |
| R-A2L-007.6 | When | When the operator presses `All` while the viewer is in text mode, the system shall show the tags the filter text selects, whatever their status. |
| R-A2L-007.7 | When | When the operator presses `Invalid` while the viewer is in text mode, the system shall show only the tags whose row is red. |
| R-A2L-007.8 | When | When the operator presses `In-Memory` while the viewer is in text mode, the system shall show only the tags that are in image. |
| R-A2L-007.9 | When | When the operator picks a filter mode, the system shall mark its button as active. |
| R-A2L-007.10 | When | When the filter changes, the system shall show the first page of the table. |

**Find**

| Id | Form | Requirement |
|---|---|---|
| R-A2L.90 | When | When the operator presses `Find next`, the system shall move the cursor to the next filtered tag, after the current one, whose shown fields contain the find text, ignoring case. |
| R-A2L.91 | If | If no filtered tag after the current one matches, then the system shall continue the search from the first filtered tag. |
| R-A2L.92 | When | When the operator edits the find text, the system shall start the next search from the first filtered tag. |
| R-A2L.93 | When | When a find moves to a tag, the system shall show the page that holds it. |
| R-A2L.94 | When | When a find moves to a tag, the system shall show its address near the top of the hex pane. |
| R-A2L.95 | When | When a find moves to a tag, the system shall show the status `Tag find: <name> (row <i>)`. |
| R-A2L.96 | If | If no filtered tag matches the find text, then the system shall show the status `Tag find: no match.` |
| R-A2L.97 | If | If the find text is empty, then the system shall show the status `Tag find query is empty.` |
| R-A2L.98 | If | If the tag table is empty, then the system shall show the status `No A2L tags to search.` |
| R-A2L.99 | When | When the system compares the find text with the address, the system shall compare it with the address as the table shows it. |

**Paging** (both tables; the MAC table is in S2.6)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-019.1 | While | While the operator has set no page size for the tag table, the system shall show 200 rows per page of it. |
| R-TUI-019.2 | While | While the operator has set no page size for the MAC table, the system shall show 100 rows per page of it. |
| R-TUI-019.3 | When | When the operator opens the page-size choice in the viewer settings, the system shall offer 25, 50, 100, 150 and 200. |
| R-TUI-019.6 | When | When the operator sets a page size for a table, the system shall show that many rows per page of it. |
| R-TUI-019.4 | When | When the operator presses `Page Next` under a table, the system shall show the next page of that table. |
| R-TUI-019.5 | When | When the operator presses `Page Prev` under a table, the system shall show the previous page of that table. |
| R-TUI-020.1 | When | When the operator presses `+` or PgDn on the A2L Explorer or the MAC View, the system shall show the next page of the table of that screen. |
| R-TUI-020.2 | When | When the operator presses `-` or PgUp on the A2L Explorer or the MAC View, the system shall show the previous page of the table of that screen. |
| R-TUI-020.3 | If | If the operator asks for the next page while the last page is shown, then the system shall keep the last page. |
| R-TUI-020.4 | If | If the operator asks for the previous page while the first page is shown, then the system shall keep the first page. |
| R-TUI-020.5 | If | If the operator presses `+` or `-` on a screen other than the A2L Explorer and the MAC View, then the system shall change no page. |

**Detail card**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-069.1 | When | When a row of the tag table becomes the highlighted row, the system shall show that tag in the detail card. |
| R-TUI-069.2 | If | If no row is highlighted, then the system shall show `Highlight a tag to inspect its fields.` in the detail card. |
| R-TUI-069.3 | When | When the system shows a tag in the detail card, the system shall show on its first line the in-image glyph, the tag's display identifier or name, and its address. |
| R-TUI-069.4 | When | When the system shows a tag in the detail card, the system shall show the lines `desc <description>`, `unit <unit> · conv <conversion method>`, `layout <record layout>`, `byteorder <byte order>` and `limits <lower>..<upper>`. |
| R-TUI-069.5 | If | If a detail-card field has no value, then the system shall leave out its line. |
| R-TUI-069.6 | While | While the A2L Explorer body is 180 columns wide or more, the system shall show the detail card at most 8 lines high, above the hex view. |
| R-TUI-069.7 | If | If the detail card's content is longer than the detail card's height, then the system shall let the operator scroll it. |

**Selecting a row**

| Id | Form | Requirement |
|---|---|---|
| R-A2L.100 | When | When the operator selects a tag row, the system shall show the tag's address near the top of the hex pane. |
| R-A2L.101 | When | When the operator selects a tag row, the system shall highlight in the hex pane the tag's span, up to 4,096 bytes. |
| R-A2L.102 | If | If the selected tag has no length, then the system shall highlight 1 byte. |
| R-A2L.103 | When | When the operator selects a tag row, the system shall show the status `Tag at <address>`. |
| R-A2L.104 | If | If the selected tag has no address, then the system shall leave the hex pane unchanged. |
| R-A2L.105 | When | When the system writes bytes into the loaded image in place, the system shall keep the tag table's highlighted row. |
| R-A2L.106 | When | When the system writes bytes into the loaded image in place, the system shall keep the tags the tag table lists. |

**Export to JSON**

| Id | Form | Requirement |
|---|---|---|
| R-A2L-003.1 | When | When the operator presses `j`, the system shall write the parsed A2L data to `<work area>/temp/<A2L file stem>.a2l.json`. |
| R-A2L-003.2 | When | When the system writes the A2L JSON file, the system shall replace a file of the same name. |
| R-A2L-003.3 | When | When the system has written the A2L JSON file, the system shall show the status `A2L JSON saved: <path>`. |
| R-A2L-003.4 | If | If no A2L file is loaded when the operator presses `j`, then the system shall show the status `No A2L data to export.` |
| R-A2L-003.5 | If | If the system cannot write the A2L JSON file, then the system shall show the status `Cannot save A2L JSON: <reason>`. |

**Description window**

| Id | Form | Requirement |
|---|---|---|
| R-A2L.110 | When | When the operator presses `d` on the A2L Explorer with a row highlighted, the system shall open the description window for that tag. |
| R-A2L.111 | If | If no row is highlighted when the operator presses `d`, then the system shall show the status `A2L: no tag row under the cursor.` |
| R-A2L.112 | When | When the system opens the description window, the system shall title it `Parameter: <name>`. |
| R-A2L.113 | When | When the description window shows a CURVE or MAP, the system shall show its kind, name, description, address, byte count, unit and conversion method. |
| R-A2L.114 | When | When the description window shows a CURVE or MAP, the system shall show one `Axis <i>:` line per axis. |
| R-A2L.115 | When | When the description window shows a CURVE or MAP whose values are in the image, the system shall show the table of its axis points and values. |
| R-A2L.116 | If | If a value in the point table is outside the tag's limits, then the system shall mark it `(!)`. |
| R-A2L.117 | When | When the description window shows a CURVE or MAP whose values are in the image, the system shall show the shape of its values as a one-line bar chart after `y shape:`. |
| R-A2L.118 | If | If the tag is not a CURVE or MAP, then the system shall show its value after `Scalar value:` and the line `(this characteristic is not a CURVE/MAP - no point table)`. |
| R-A2L.119 | If | If the point table of a CURVE or MAP cannot be built, then the system shall show `Status: <reason> - point table unavailable`. |
| R-A2L.124 | When | When the operator presses `Close` or Esc in the description window, the system shall close the window. |
| R-A2L.120 | If | If a point of a CURVE's point table has no axis value, then the system shall show the point's index, counted from 0, as its x. |
| R-A2L.121 | If | If a CURVE's point table holds at least one point and no point has an axis value, then the system shall show the line `x: point index (axis points unavailable)` once, directly above the table header. |
| R-A2L.122 | If | If a CURVE's point table holds at least one point and no point has an axis value, then the system shall show each point-table row without a note. |
| R-A2L.123 | If | If some, but not all, points of a CURVE's point table have an axis value, then the system shall end each point-table row whose point has no axis value with `   (index (axis points unavailable))`. |
| R-TUI-042a.4 | U | The system shall show the Address and Length cells of every tag table row painted whole at every horizontal scroll position. |
| R-TUI-042a.5 | While | While the name width *w* of the tag table is less than 34 cells, the system shall show a tag name longer than *w* characters in the Tag cell as its *painted tag name*: its first ⌊(*w* − 1)/2⌋ characters, `…` and its last ⌈(*w* − 1)/2⌉ characters. |
| R-TUI-042a.6 | If | If a tag name holds a character outside U+0021 … U+007E, then the system shall show each such character that the Tag cell's *painted tag name* keeps as U+FFFD. |
| R-TUI-042a.7.1 | If | If a value that the A2L detail card shows from the A2L file holds a control character, then the system shall show that value in the card without any control character. |
| R-TUI-042a.7.2 | If | If a value that the A2L detail card shows from the A2L file holds a run of break characters, then the system shall show that run in the card as one space. |
| R-TUI-042a.8 | When | When the system shows a tag's display identifier in the first line of the A2L detail card, the system shall show the tag's name on a line of its own in the card. |

#### S2.6 · MAC files and the MAC View (CTX-MAC)

Replaces: R-TUI-039, R-TUI-070, R-TUI-071; MAC behaviour no row stated.

**Reading**

| Id | Form | Requirement |
|---|---|---|
| R-MAC.1 | When | When the system reads a MAC file, the system shall skip empty lines and comment lines. |
| R-MAC.2 | When | When the system reads a MAC file, the system shall create one MAC record from every other line. |
| R-MAC.3 | U | The system shall number MAC lines by their physical position in the file, from 1. |
| R-MAC.4 | If | If a MAC line does not hold exactly one `=`, then the system shall record on its MAC record the parse error `Line <n>: expected one '=' separator`. |
| R-MAC.5 | If | If the name of a MAC line is not a valid name, then the system shall record on its MAC record the parse error `Line <n>: invalid tag name`. |
| R-MAC.6 | If | If the address of a MAC line is not a valid address, then the system shall record on its MAC record the parse error `Line <n>: invalid hex address`. |
| R-MAC.7 | If | If a MAC line has a parse error, then the system shall read the line that follows it. |
| R-MAC.8 | If | If a MAC file cannot be read, then the system shall create no MAC record. |
| R-MAC.9 | If | If a MAC file cannot be read, then the system shall record the diagnostic `Failed to read file: <reason>`. |
| R-MAC.10 | When | When a MAC file loads without a primary image, the system shall show the status `Loaded <file name> (MAC only)`. |
| R-MAC.11 | When | When a MAC file loads with a primary image, the system shall show the status `Loaded <image name> (S19+MAC: <MAC file name>)`. |
| R-MAC.12 | When | When the system has read a MAC file, the system shall write the INFO log line `MAC parse summary: path=<path> rows=<n> parse_ok=<k> diagnostics=<d> valid_addresses=<a>`. |

**Status of a MAC record**

| Id | Form | Requirement |
|---|---|---|
| R-MAC.30 | If | If more than one MAC status applies to a record, then the system shall give it the first in this order: ERR_PARSE, NO_ADDR, A2L_ADDR_MISMATCH, NOT_IN_A2L, OUT_OF_IMAGE, NO_A2L, OK. |
| R-MAC.31 | When | When the system shows a MAC record, the system shall colour its row red for ERR_PARSE, NO_ADDR and A2L_ADDR_MISMATCH. |
| R-MAC.32 | When | When the system shows a MAC record, the system shall colour its row pale yellow for NOT_IN_A2L. |
| R-MAC.33 | When | When the system shows a MAC record, the system shall colour its row white for OUT_OF_IMAGE. |
| R-MAC.34 | When | When the system shows a MAC record, the system shall colour its row grey for NO_A2L. |
| R-MAC.35 | When | When the system shows a MAC record, the system shall colour its row green for OK. |

**MAC View**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-039.1 | While | While the MAC View is shown, the system shall give the hex pane the larger of 82 columns and 3/7 of the screen width. |
| R-TUI-039.2 | While | While the MAC View is shown, the system shall give the MAC table the rest of the screen width. |
| R-MAC.40 | When | When the system shows the MAC table, the system shall show the columns CTX-MAC lists, in that order. |
| R-MAC.41 | If | If a MAC record has no valid name, then the system shall show `(invalid)` in its Tag cell. |
| R-MAC.42 | If | If a MAC record has no address, then the system shall show `n/a` in its Address cell. |
| R-MAC.43 | If | If no primary image is loaded, then the system shall show `n/a` in every InMem cell. |
| R-MAC.44 | When | When the system shows a MAC record whose name matches an A2L tag, the system shall show `<section>:<name>` of the first such tag in its A2LMatch cell. |
| R-TUI-070.1 | When | When the system shows a MAC record, the system shall start its Tag cell with its status glyph. |
| R-TUI-070.2 | If | If a MAC record has a parse error, then the system shall show the glyph `✗` in red. |
| R-TUI-070.3 | If | If a MAC record is out of the primary image, then the system shall show the glyph `⚠` in orange. |
| R-TUI-070.4 | If | If a MAC record is in the primary image, then the system shall show the glyph `✓` in green. |
| R-TUI-070.5 | If | If a MAC record was not checked against a primary image, then the system shall show the glyph `·` in grey. |
| R-MAC.50 | When | When the system shows the MAC table, the system shall show under it the summary `Page <p>/<P> \| rows <a>-<b> / <T> (page size <S>; +/- for MAC page)` followed by one count per MAC status. |
| R-MAC.51 | If | If a primary image is loaded, then the system shall show under the MAC summary the line `Coverage MAC->S19=<x>%  A2L->S19=<y>%  A2L<->MAC=<z>%`. |
| R-MAC.52 | If | If no MAC file is loaded, then the system shall show `No MAC loaded.` as the MAC summary. |
| R-MAC.53 | If | If a loaded MAC file has no MAC record, then the system shall show `MAC file has no records.` as the MAC summary. |
| R-MAC.54 | When | When the operator selects a MAC row, the system shall show its address near the top of the MAC hex pane. |
| R-MAC.55 | When | When the operator selects a MAC row, the system shall show the status `MAC tag at <address>`. |
| R-MAC.56 | If | If the selected MAC row has a parse error, then the system shall leave the hex pane unchanged. |

**Coverage strip**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-071.1 | While | While a MAC file with at least one MAC record is loaded, the system shall show the coverage strip above the MAC table. |
| R-TUI-071.2 | If | If no MAC file with a MAC record is loaded, then the system shall hide the coverage strip. |
| R-TUI-071.3 | While | While a primary image is loaded, the system shall show the coverage strip as `MAC→S19 <X> of <Y> <bar>  ·  A2L↔MAC <N> matches`. |
| R-TUI-071.4 | While | While no primary image is loaded, the system shall show the coverage strip as `MAC→S19 no image  ·  A2L↔MAC <N> matches`. |
| R-TUI-071.5 | U | The system shall count as Y the MAC records with a valid name and address. |
| R-TUI-071.6 | U | The system shall count as X the records of Y whose address is in the primary image. |
| R-TUI-071.7 | U | The system shall count as N the A2L↔MAC matches. |
| R-TUI-071.8 | U | The system shall draw the bar as 5 cells, filled in proportion to X / Y. |
| R-TUI-071.9 | If | If Y is 0, then the system shall draw the bar with no cell filled. |




#### S2.7 · A2L definition model (batch-103 Inc 2/3)

| Id | Form | Requirement |
|---|---|---|
| R-A2L-DEF.1 | When | When the system builds the definition of a defined object that is not ASCII and whose conversion type is not TAB_VERB, the system shall give the definition the kind number. |
| R-A2L-DEF.2 | When | When the system builds the definition of a defined object that is not ASCII and whose conversion type is TAB_VERB, the system shall give the definition the kind enum. |
| R-A2L-DEF.3 | When | When the system builds the definition of an ASCII CHARACTERISTIC, the system shall give the definition the kind text. |
| R-A2L-DEF.4 | If | If an object is not a defined object, then the system shall give its definition the refusal `A2L-DEF-KIND` with the message `<name>: the system has no definition for a <kind> object`. |
| R-A2L-DEF.5 | When | When the system builds the definition of a name that exactly one tag has, case included, the system shall use that tag. |
| R-A2L-DEF.6 | If | If no tag has the name, then the system shall give the refusal `A2L-DEF-NAME` with the message `<name>: no tag of that name in the A2L`. |
| R-A2L-DEF.7.1 | If | If an object has no address or no length, then the system shall give its definition the refusal `A2L-DEF-ADDRESS` with the message `<name>: the object has no address or no length`. |
| R-A2L-DEF.7.2 | If | If an object's length is below 1 or above 1,048,576 bytes, or its address is negative, or the address of its last byte (address + length − 1) is above 0xFFFFFFFF, then the system shall give its definition the refusal `A2L-DEF-ADDRESS` with the message `<name>: its span of <length> bytes at <address> cannot be read`. |
| R-A2L-DEF.8 | If | If an object of the kind number or enum has no datatype the system can read, then the system shall give its definition the refusal `A2L-DEF-DATATYPE` with the message `<name>: the object declares no datatype the system can read`. |
| R-A2L-DEF.9 | If | If the length of an object of the kind number or enum differs from the size of its datatype, then the system shall give its definition the refusal `A2L-DEF-LENGTH` with the message `<name>: its length <length> differs from the <size> bytes of <datatype>`. |
| R-A2L-DEF.10 | When | When the system reads the conversion method of a definition, the system shall take as its conversion type the word of the conversion method record that follows the long identifier. |
| R-A2L-DEF.11 | If | If an object names a conversion method other than NO_COMPU_METHOD that the A2L does not declare, then the system shall give its definition the refusal `A2L-DEF-METHOD` with the message `<name>: the conversion method <method> is not declared in the A2L`. |
| R-A2L-DEF.12 | If | If an object names a method other than NO_COMPU_METHOD whose record's type is FORM or a word that is not, letter case included, a type CTX-A2L-VALUE lists, then the system shall give its definition the refusal `A2L-DEF-CONVERSION` with the message `<name>: the conversion type <type> of <method> is not supported`. |
| R-A2L-DEF.13 | If | If an enum definition names no table, or a table the A2L declares neither as COMPU_VTAB nor as COMPU_VTAB_RANGE, then the system shall give it the refusal `A2L-DEF-TABLE` with the message `<name>: the table <table> of <method> is not declared in the A2L`. |
| R-A2L-DEF.14 | When | When the table of an enum definition is a COMPU_VTAB, the system shall take as its entries the pairs of the table in file order. |
| R-A2L-DEF.15 | When | When the table of an enum definition is a COMPU_VTAB_RANGE, the system shall take as its entries the triples of the table in file order. |
| R-A2L-DEF.16 | When | When an enum table has a DEFAULT_VALUE line, the system shall take its text as the definition's default text. |
| R-A2L-DEF.17 | If | If an enum table holds no entry, then the system shall give the definition the refusal `A2L-DEF-TABLE-EMPTY` with the message `<name>: the table <table> has no entries`. |
| R-A2L-DEF.18 | When | When an object of the kind number or enum has a BIT_MASK line, the system shall take its number as the definition's bit mask. |
| R-A2L-DEF.19 | If | If a bit mask is 0, has a 1 bit at or above the bit width of the datatype, belongs to a float datatype, is a BIT_MASK line whose word the system cannot read as a number, holds both bit 0 and the sign bit on a signed datatype, belongs to a text object, or the object record holds more than one live BIT_MASK keyword, or a masked definition's own object, record layout or MOD_COMMON holds more than one live BYTE_ORDER keyword, then the system shall give the definition the refusal `A2L-DEF-MASK` with the message `<name>: its byte order cannot be read` when the object, record layout or MOD_COMMON holds more than one live BYTE_ORDER keyword, else `<name>: the bit mask <mask> cannot be applied to <datatype>`, where `<mask>` is the word after the first word BIT_MASK in the object record, or `(none)` when there is none. |
| R-A2L-DEF.20 | When | When an object has an EXTENDED_LIMITS line that holds two numbers, the system shall take them as the definition's extended limits. |
| R-A2L-DEF.21 | If | If an EXTENDED_LIMITS line does not hold two numbers, or a number that is not finite, then the system shall give the definition no extended limits. |
| R-A2L-DEF.22 | When | When an object has a FORMAT line, the system shall take its quoted text as the definition's display format. |
| R-A2L-DEF.23 | If | If an object has no FORMAT line, then the system shall take the format of its conversion method record as the definition's display format. |
| R-A2L-DEF.24 | If | If more than one refusal of R-A2L-DEF.4 … .19 applies to an object, then the system shall give its definition the first in the refusal order. |
| R-A2L-DEF.25 | If | If a definition has a refusal, then the system shall give that refusal when asked to decode or encode its value. |
| R-A2L-DEF.26 | If | If a byte of an object's span is not in the image when the system decodes or encodes the object, then the system shall give the refusal `A2L-DEF-BYTES` with the message `<name>: <n> of its <length> bytes are not in the image`. |
| R-A2L-DEF.27 | When | When a definition has a bit mask, the system shall convert the bits of the raw value that the mask selects, shifted right by the mask shift, in place of the raw value. |
| R-A2L-DEF.28 | If | If the conversion method of a number definition gives a conversion error for its stored value, then the system shall give the refusal `A2L-DEF-DECODE` with the message `<name>: <conversion error>`. |
| R-A2L-DEF.29 | If | If two entries of an enum table hold the same stored value, then the system shall decode that value to the text of the first in file order. |
| R-A2L-DEF.30 | When | When the stored value of an enum definition lies within an entry of its COMPU_VTAB_RANGE, min and max included, the system shall give as display text the text of the first such entry in file order. |
| R-A2L-DEF.31 | If | If the stored value of an enum definition matches no entry and its table has a default text, then the system shall give the default text as display text. |
| R-A2L-DEF.32 | If | If the stored value of an enum definition matches no entry and its table has no default text, then the system shall give the display text `<raw> (no text)`. |
| R-A2L-DEF.33 | When | When the system decodes a text definition, the system shall give as display text the span's bytes before the first 0x00 byte, or every byte when none is 0x00, as ASCII characters. |
| R-A2L-DEF.34 | If | If a byte before the first 0x00 byte of a text definition is not printable ASCII, then the system shall show it as U+FFFD in the display text. |
| R-A2L-DEF.35 | When | When the display format of a number definition gives decimals and the definition has a float datatype or a conversion other than none and IDENTICAL, the system shall show the number with exactly that many digits after the decimal point, rounded to the nearest, a tie to the even digit; for 15 or more decimals, rounded first to 15 significant digits, then written with exactly d decimals (`4.100000000000000`, a FLOAT32 keeping its stored digits to 15 significant digits). |
| R-A2L-DEF.36 | If | If the display format gives more than 17 decimals, then the system shall show 17 decimals. |
| R-A2L-DEF.37 | If | If the display format of a number definition with a float datatype or a conversion other than none and IDENTICAL gives no decimals, then the system shall show the number as its 15-significant-digit text. |
| R-A2L-DEF.38 | When | When the system shows the value of a number definition with an integer datatype whose conversion is none or IDENTICAL, the system shall show it as an integer with no decimal point. |
| R-A2L-DEF.39 | If | If the value to show is not a finite number, then the system shall show `nan`, `inf` or `-inf`. |
| R-A2L-DEF.40 | If | If the operator text of a number definition is not a number text, then the system shall give the refusal `A2L-DEF-NUMBER` with the message `<name>: '<text>' is not a number`. |
| R-A2L-DEF.41 | When | When the system encodes a number text, the system shall take as its stored value the result of the encode direction of the definition's conversion method. |
| R-A2L-DEF.42 | If | If the encode direction gives no stored value for the number, then the system shall give the refusal `A2L-DEF-ENCODE` with the message `<name>: <reason>`, where `<reason>` is one of the encode reasons. |
| R-A2L-DEF.43 | If | If the limit value or the written value is outside the limits and the definition has no extended limits, then the system shall give the refusal `A2L-DEF-LIMITS` with the message `<name>: <text> is outside the limits <lower>..<upper>` (`<text>` = `<stored>` for the written value). |
| R-A2L-DEF.44 | If | If the limit value or the written value is outside the limits and inside the extended limits, then the system shall accept the value with at most one notice — the limit value's notice when the limit value is outside the limits, else the written value's — `<name>: <text> is outside the limits <lower>..<upper> and inside the extended limits <elower>..<eupper>` (`<text>` = `<stored>` for the written value). |
| R-A2L-DEF.45 | If | If the limit value or the written value is outside the extended limits, then the system shall give the refusal `A2L-DEF-EXTENDED` with the message `<name>: <text> is outside the extended limits <elower>..<eupper>` (`<text>` = `<stored>` for the written value). |
| R-A2L-DEF.46 | When | When a definition has a bit mask, the system shall write the stored value, shifted left by the mask shift, into the bits the mask selects and keep every other bit of the image's bytes. |
| R-A2L-DEF.47 | If | If a stored value under a bit mask is negative, or has a 1 bit outside the mask once shifted left, then the system shall give the refusal `A2L-DEF-MASK-VALUE` with the message `<name>: <text> does not fit the bit mask <mask>`. |
| R-A2L-DEF.48 | When | When the operator text of an enum definition equals the text of an entry, case included, the system shall take as the stored value the raw value of the first such entry in file order. |
| R-A2L-DEF.49 | If | If the operator text of an enum definition equals the text of no entry, then the system shall give the refusal `A2L-DEF-ENUM` with the message `<name>: '<text>' is not a text of <table>`. |
| R-A2L-DEF.50 | When | When the operator text of a text definition has at most as many characters as its byte length, all printable ASCII, the system shall give as bytes its characters followed by 0x00 bytes up to the byte length. |
| R-A2L-DEF.51 | If | If the operator text of a text definition has more characters than its byte length, then the system shall give the refusal `A2L-DEF-TEXT-LENGTH` with the message `<name>: the text has <k> characters — at most <length> fit`. |
| R-A2L-DEF.52 | If | If the operator text of a text definition holds a character that is not printable ASCII, then the system shall give the refusal `A2L-DEF-TEXT-CHAR` with the message `<name>: '<character>' is not a printable ASCII character`, naming the first such character. |
| R-A2L-DEF.53 | When | When the system encodes a value, the system shall give as bytes to write the object's whole span, from its address, in its byte order. |
| R-A2L-DEF.54 | If | If the decoded value of the bytes for an accepted number does not agree with it at the display precision, or an integer datatype whose conversion is none or IDENTICAL decodes to an integer that differs from the exact value of the text, then the system shall give the refusal `A2L-DEF-PRECISION` with the message `<name>: <text> cannot be stored at the display precision — the nearest stored value is <stored>`. |
| R-A2L-DEF.55 | U | The system shall give every number it accepts for a number definition bytes whose decoded value agrees with it at the display precision. |
| R-A2L-DEF.56 | U | The system shall give every text it accepts for a text definition, and every entry text of an enum definition whose raw value no earlier entry holds (a pair with that raw, or a range that contains it), bytes that decode to the same text. |
| R-A2L-DEF.57 | If | If an operator text breaks more than one rule, then the system shall give the refusal of the first broken rule in the encode order. |
| R-A2L-DEF.58.1 | U | The system shall leave the A2L data and the image unchanged when it builds a definition, decodes a value or encodes a value. |
| R-A2L-DEF.58.2 | If | If the A2L payload or the image holds content the system cannot read, then the system shall give a refusal in place of an exception. |
| R-A2L-DEF.59 | When | When the synthetic case generator runs with seed 20260001 at 10 MiB or 1 MiB and no case option, the system shall write each of the 11 files of case 08 with its case 08 pin digest. |
| R-A2L-DEF.60 | When | When the generator runs the definitions case, the system shall write an A2L with a VALUE CHARACTERISTIC of the kind enum whose COMPU_VTAB holds at least 3 pairs and a DEFAULT_VALUE, its stored value in the image being the raw of one pair. |
| R-A2L-DEF.61 | When | When the generator runs the definitions case, the system shall write two VALUE CHARACTERISTICs with BIT_MASK lines at the same address, one mask of one bit and one of several bits, the two masks disjoint, their stored values in the image. |
| R-A2L-DEF.62 | When | When the generator runs the definitions case, the system shall write one VALUE CHARACTERISTIC with a FORMAT line, a PHYS_UNIT line and an EXTENDED_LIMITS line wider than its limits. |
| R-A2L-DEF.63 | When | When the generator runs the definitions case twice with the same seed, the system shall write byte-identical files. |
| R-A2L-DEF.64 | When | When the system builds the definition of a VAL_BLK CHARACTERISTIC, or of a MEASUREMENT that has a multi-value MATRIX_DIM line, the system shall give the definition the kind array. |
| R-A2L-DEF.65 | When | When the system builds the definition of a CURVE CHARACTERISTIC, the system shall give the definition the kind curve. |
| R-A2L-DEF.66 | When | When the system builds the definition of a MAP CHARACTERISTIC, the system shall give the definition the kind map. |
| R-A2L-DEF.67 | When | When the system builds the definition of an array that has a MATRIX_DIM line, the system shall take as its shape the numbers of that line with every trailing 1 left out, keeping at least one. |
| R-A2L-DEF.68 | When | When the system builds the definition of a VAL_BLK that has no MATRIX_DIM line and has a NUMBER line, the system shall take the number of that line as its shape. |
| R-A2L-DEF.69 | When | When the system builds the definition of a VAL_BLK that has neither a MATRIX_DIM nor a NUMBER line, the system shall take as its shape its length divided by the size of its datatype. |
| R-A2L-DEF.70 | If | If a VAL_BLK has neither a MATRIX_DIM nor a NUMBER line and its length is not a whole multiple of the size of its datatype, then the system shall give its definition the refusal `A2L-DEF-SHAPE` with the message `<name>: its length <length> is not a whole number of <datatype> values`. |
| R-A2L-DEF.71 | If | If a MATRIX_DIM line holds no number, more than three numbers, or a word that is not a whole number of at least 1, then the system shall give the definition the refusal `A2L-DEF-MATRIX` with the message `<name>: MATRIX_DIM <dims> is not 1 to 3 whole numbers of at least 1`. |
| R-A2L-DEF.72 | When | When the system builds the definition of a curve or map, the system shall take as its shape the point counts of its axes, axis X first. |
| R-A2L-DEF.73 | U | The system shall give every array, curve and map as its element count the product of the numbers of its shape. |
| R-A2L-DEF.74 | When | When the system builds the definition of an array, the system shall take as its byte length its element count times the size of its datatype. |
| R-A2L-DEF.75 | When | When the system builds the definition of a curve or map, the system shall take as its byte length the end offset of the last component of its record. |
| R-A2L-DEF.76 | If | If an array has a LENGTH or DATA_SIZE line whose number differs from its byte length, then the system shall give its definition the refusal `A2L-DEF-LENGTH` with the message `<name>: its length <length> differs from the <bytes> bytes of <count> <datatype> values`. |
| R-A2L-DEF.77 | When | When the system builds the definition of a VAL_BLK, curve or map, the system shall take the datatype, index mode and offset of its values from the FNC_VALUES component of its record layout. |
| R-A2L-DEF.78 | When | When the system builds the definition of a MEASUREMENT array that has a LAYOUT line, the system shall take the word of that line as its index mode. |
| R-A2L-DEF.79 | When | When the system builds the definition of a MEASUREMENT array that has no LAYOUT line, the system shall take ROW_DIR as its index mode. |
| R-A2L-DEF.80 | If | If an array of three dimensions has the index mode COLUMN_DIR, then the system shall give its definition the refusal `A2L-DEF-INDEX-MODE` with the message `<name>: the system cannot read COLUMN_DIR in three dimensions`. |
| R-A2L-DEF.81 | If | If a refusal of R-A2L-DEF.8 or .11 … .19 applies to the values of an array, curve or map, then the system shall give its definition that refusal. |
| R-A2L-DEF.82 | If | If a VAL_BLK, curve or map names a record layout the A2L does not declare, then the system shall give its definition the refusal `A2L-DEF-LAYOUT` with the message `<name>: the record layout <layout> is not declared in the A2L`. |
| R-A2L-DEF.83 | If | If the record layout of a VAL_BLK, curve or map holds no FNC_VALUES component, then the system shall give its definition the refusal `A2L-DEF-LAYOUT-VALUES` with the message `<name>: the record layout <layout> holds no FNC_VALUES`. |
| R-A2L-DEF.84 | If | If a record layout the system reads for an object holds a line that is neither a component nor a layout keyword, then the system shall give the definition the refusal `A2L-DEF-LAYOUT-PART` with the message `<name>: the record layout <layout> holds <component>, which the system cannot read`. |
| R-A2L-DEF.85 | If | If a FNC_VALUES component's index mode is not ROW_DIR or COLUMN_DIR, an AXIS_PTS_X or AXIS_PTS_Y component's point order is not INDEX_INCR or INDEX_DECR, or a component's address type is not DIRECT, then the system shall give the definition the refusal `A2L-DEF-LAYOUT-MODE` with the message `<name>: the record layout <layout> stores <component> as <word>, which the system cannot read`. |
| R-A2L-DEF.86 | If | If a component's datatype is not one CTX-A2L-TAG lists, or the datatype of a NO_AXIS_PTS_X or NO_AXIS_PTS_Y component is not a count datatype, then the system shall give the definition the refusal `A2L-DEF-LAYOUT-DATATYPE` with the message `<name>: the record layout <layout> gives <component> the datatype <word>, which the system cannot read`. |
| R-A2L-DEF.87 | If | If the position words of the components of a record layout are not distinct whole numbers, then the system shall give the definition the refusal `A2L-DEF-LAYOUT-POSITION` with the message `<name>: the positions of the record layout <layout> do not give one order`. |
| R-A2L-DEF.88 | When | When the system places the components of a record layout, the system shall place each one after the one before it in the order of their positions, its offset raised to the next multiple of the ALIGNMENT that the record layout declares for its alignment class. |
| R-A2L-DEF.89 | If | If the MOD_COMMON of an object's module declares an ALIGNMENT for the alignment class of a component of a record layout the system reads for the object, the record layout declares none for that class, and that alignment would place the component at another offset, then the system shall give the definition the refusal `A2L-DEF-ALIGNMENT` with the message `<name>: <component> of the record layout <layout> lies at offset <a>, or at <b> under the MOD_COMMON alignment`. |
| R-A2L-DEF.90 | When | When a record layout has a FIX_NO_AXIS_PTS_X or FIX_NO_AXIS_PTS_Y line, the system shall take its number as the current count of axis X or Y. |
| R-A2L-DEF.91 | If | If a curve does not declare one AXIS_DESCR, or a map two, then the system shall give its definition the refusal `A2L-DEF-AXES` with the message `<name>: a <kind> declares <n> AXIS_DESCR and needs <m>`. |
| R-A2L-DEF.92 | If | If an axis is a RES_AXIS, a CURVE_AXIS, or of a kind CTX-A2L-DEF does not list, then the system shall give the definition the refusal `A2L-DEF-AXIS-KIND` with the message `<axis name>: the system cannot read an axis of the kind <word>`. |
| R-A2L-DEF.93 | When | When an axis is a STD_AXIS or a FIX_AXIS, the system shall take as its point count the max axis points of its axis header. |
| R-A2L-DEF.94 | When | When an axis is a COM_AXIS, the system shall take as its point count the max axis points of its axis object's header. |
| R-A2L-DEF.95 | If | If the max axis points that gives an axis its point count is not a whole number of at least 1, then the system shall give the definition the refusal `A2L-DEF-AXIS-MAX` with the message `<axis name>: the axis declares no point count the system can read`. |
| R-A2L-DEF.96 | If | If a COM_AXIS has no AXIS_PTS_REF, names an axis object the A2L does not declare, or names one whose address is not a number, then the system shall give the definition the refusal `A2L-DEF-AXIS-REF` with the message `<axis name>: the A2L declares no axis object <ref> with an address`. |
| R-A2L-DEF.97 | If | If the axis object of a COM_AXIS names a record layout the A2L does not declare, or one with no AXIS_PTS_X component, then the system shall give the definition the refusal `A2L-DEF-AXIS-LAYOUT` with the message `<axis name>: the axis object <ref> has no record layout with AXIS_PTS_X`. |
| R-A2L-DEF.98 | If | If a FIX_AXIS has no FIX_AXIS_PAR, FIX_AXIS_PAR_DIST or FIX_AXIS_PAR_LIST, then the system shall give the definition the refusal `A2L-DEF-AXIS-FIX` with the message `<axis name>: the fixed axis gives no points`. |
| R-A2L-DEF.99 | If | If the points a FIX_AXIS gives are not as many as its point count, then the system shall give the definition the refusal `A2L-DEF-AXIS-FIX-COUNT` with the message `<axis name>: the fixed axis gives <k> points and declares <n>`. |
| R-A2L-DEF.100 | When | When the system builds an axis that is a STD_AXIS and whose object's record layout holds no AXIS_PTS component for its letter, the system shall give the axis no points. |
| R-A2L-DEF.101 | If | If an object's record layout holds an AXIS_PTS component for an axis that is not a STD_AXIS, then the system shall give the definition the refusal `A2L-DEF-LAYOUT-AXIS` with the message `<name>: the record layout <layout> holds AXIS_PTS_<letter> for an axis of the kind <word>`. |
| R-A2L-DEF.102 | When | When the system builds an axis, the system shall build the element definition of its points from the conversion method, limits and FORMAT of its axis header and the datatype of its points' component. |
| R-A2L-DEF.103 | If | If a refusal of R-A2L-DEF.11 … .19 applies to the points of an axis, then the system shall give the definition that refusal with the axis name in place of `<name>`. |
| R-A2L-DEF.104 | If | If more than one refusal of R-A2L-DEF.4 … .19, .139, .64 … .103, .116.1, .117.1, .141 … .145 and .147 applies to an array, curve or map, then the system shall give its definition the first in the array refusal order. |
| R-A2L-DEF.105 | U | The system shall give for each element of an array, curve or map, and for each point of its axes, the stored value, value and display text that the rules of S2.7b give its element definition. |
| R-A2L-DEF.106 | When | When the index mode of an array, curve or map is ROW_DIR, the system shall read the element of index (i,j,k) at the offset of its values plus i + n1·j + n1·n2·k element sizes. |
| R-A2L-DEF.107 | When | When the index mode of an array, curve or map is COLUMN_DIR, the system shall read the element of index (i,j) at the offset of its values plus j + n2·i element sizes, and of index (i) plus i. |
| R-A2L-DEF.108 | When | When the point order of an axis's AXIS_PTS component is INDEX_INCR, the system shall read point k at the component's offset plus k point sizes. |
| R-A2L-DEF.109 | When | When the point order of an axis's AXIS_PTS component is INDEX_DECR, the system shall read point k at the component's offset plus n − 1 − k point sizes, n its point count. |
| R-A2L-DEF.110 | When | When an axis is a FIX_AXIS with FIX_AXIS_PAR o s n, the system shall take o + k·2^s as its stored point k. |
| R-A2L-DEF.111 | When | When an axis is a FIX_AXIS with FIX_AXIS_PAR_DIST o d n, the system shall take o + k·d as its stored point k. |
| R-A2L-DEF.112 | When | When an axis is a FIX_AXIS with a FIX_AXIS_PAR_LIST, the system shall take the numbers of the list in file order as its stored points. |
| R-A2L-DEF.113 | When | When an axis is a COM_AXIS, the system shall read its points from the AXIS_PTS_X component of its axis object's record, at the axis object's address. |
| R-A2L-DEF.114 | When | When the system reads the points of a COM_AXIS, the system shall read them in the byte order that R-A2L.24 … R-A2L.27 give its axis object. |
| R-A2L-DEF.115 | When | When a record layout has a NO_AXIS_PTS_X or NO_AXIS_PTS_Y component, the system shall take the number that component holds in the image as the current count of axis X or Y. |
| R-A2L-DEF.116.1 | If | If a record layout the system reads for an axis has a FIX_NO_AXIS_PTS_X or FIX_NO_AXIS_PTS_Y line whose number is 0 or more than the axis's point count, then the system shall give the definition the refusal `A2L-DEF-AXIS-CURRENT` with the message `<axis name>: the record holds <c> points, outside 1 to <n>`. |
| R-A2L-DEF.116.2 | If | If the NO_AXIS_PTS_X or NO_AXIS_PTS_Y component of an axis's record holds in the image a number below 1 or above the axis's point count, then the system shall give the decode the refusal `A2L-DEF-AXIS-CURRENT` with the message `<axis name>: the record holds <c> points, outside 1 to <n>`. |
| R-A2L-DEF.117.1 | If | If a record layout the system reads for an axis has a FIX_NO_AXIS_PTS_X or FIX_NO_AXIS_PTS_Y line whose number is at least 1 and less than the axis's point count, then the system shall give the definition the refusal `A2L-DEF-AXIS-PARTIAL` with the message `<axis name>: the record holds <c> of its <n> points — a record with fewer points than its maximum is not supported`. |
| R-A2L-DEF.117.2 | If | If the NO_AXIS_PTS_X or NO_AXIS_PTS_Y component of an axis's record holds in the image a number of at least 1 and less than the axis's point count, then the system shall give the decode the refusal `A2L-DEF-AXIS-PARTIAL` with the message `<axis name>: the record holds <c> of its <n> points — a record with fewer points than its maximum is not supported`. |
| R-A2L-DEF.118 | If | If a byte of the record of a COM_AXIS's axis object is not in the image, then the system shall give the refusal `A2L-DEF-AXIS-BYTES` with the message `<axis name>: <k> of the <bytes> bytes of the axis object <ref> are not in the image`. |
| R-A2L-DEF.119 | If | If the decode of one element or axis point gives a refusal, then the system shall give that refusal in that element's or point's place. |
| R-A2L-DEF.120 | If | If the system is asked for the single value of an array, curve or map, or to encode one operator text for it, then the system shall give the refusal `A2L-DEF-ELEMENTS` with the message `<name>: it holds <n> values — decode and encode it value by value`. |
| R-A2L-DEF.121 | U | The system shall name an element by its element name, and an axis point by its axis point name, in every refusal and notice the system gives for that element or point. |
| R-A2L-DEF.122 | When | When the system encodes an edit of an array, curve or map, the system shall encode each edited element and axis point by the rules of S2.7c for its element definition. |
| R-A2L-DEF.123 | When | When the system encodes an edit, the system shall give as bytes the object's whole record from its address, each edited element and axis point at the bytes the decode reads it from, and every other byte as the image holds it. |
| R-A2L-DEF.124 | If | If the decode of the object's record gives a refusal, then the system shall give that refusal when asked to encode an edit of it. |
| R-A2L-DEF.125 | If | If an edit names a position that is not an element index of the object's shape or a point of one of its axes, then the system shall give the refusal `A2L-DEF-INDEX` with the message `<name>: <position> is not a value or axis point of it`. |
| R-A2L-DEF.126 | If | If an edit changes a point of a FIX_AXIS, then the system shall give the refusal `A2L-DEF-AXIS-FIXED` with the message `<axis point name>: the points of a fixed axis are not stored in the image`. |
| R-A2L-DEF.127 | If | If an edit changes a point of a COM_AXIS, then the system shall give the refusal `A2L-DEF-AXIS-SHARED` with the message `<axis point name>: the points of the common axis <ref> are not edited through <name>`. |
| R-A2L-DEF.128 | If | If an edit changes a point of an axis that has no points, then the system shall give the refusal `A2L-DEF-AXIS-NONE` with the message `<axis point name>: the record layout <layout> holds no points for this axis`. |
| R-A2L-DEF.129 | If | If an edit changes a point of an axis and the stored points of that axis after the edit do not follow its monotony rule, then the system shall give the refusal `A2L-DEF-MONOTONY` with the message `<axis point name>: <point text> breaks the <rule> order of the axis`, naming the breaking point. |
| R-A2L-DEF.130 | If | If more than one rule refuses an edit, then the system shall give the refusal of the first in the array encode order. |
| R-A2L-DEF.131 | U | The system shall give every edit it accepts bytes in which each edited element and axis point decodes to a value that agrees with its operator text at the display precision of its element definition. |
| R-A2L-DEF.132 | U | The system shall give every edit it accepts bytes in which every element and axis point the edit does not name decodes to the stored value it had before the edit. |
| R-A2L-DEF.133 | When | When the generator runs the definitions case, the system shall write two CURVE CHARACTERISTICs whose COM_AXIS names one AXIS_PTS object of the case, with that object's strictly increasing points, both curves' values and the object's point-count component in the image. |
| R-A2L-DEF.134 | When | When the generator runs the definitions case, the system shall write a MAP CHARACTERISTIC whose axis X is a STD_AXIS with its points in the map's record and `MONOTONY STRICT_INCREASE`, whose axis Y is a FIX_AXIS with FIX_AXIS_PAR_DIST, and whose values are COLUMN_DIR, its record in the image. |
| R-A2L-DEF.135 | When | When the generator runs the definitions case, the system shall write a VAL_BLK CHARACTERISTIC with a MATRIX_DIM of two numbers above 1 that differ, a ROW_DIR record layout, a LINEAR conversion and a FORMAT of one decimal, its values in the image. |
| R-A2L-DEF.136 | When | When the system describes every object of an A2L file of 13,990 objects, the system shall finish within 2.0 s. |
| R-A2L-DEF.137 | If | If a word that the system takes from the A2L file or from the operator holds a control character (U+0000–U+001F, U+007F or U+0080–U+009F), then the system shall give U+FFFD in its place in the display text of a decoded value and in every refusal message and notice. |
| R-A2L-DEF.138 | If | If the bytes an encode would write overlap the span, or the declared address when the byte length cannot be read, of another MEASUREMENT, CHARACTERISTIC, BLOB or INSTANCE of the A2L file whose address the A2L declares, 0x0 included, then the system shall refuse the encode with the refusal `A2L-DEF-OVERLAP` and the message `<name>: its bytes at <address> are shared with <other>`, unless both objects' bit masks were read — their definitions carry no refusal — and select no common bit. |
| R-A2L-DEF.139 | If | If more than one tag, or more than one MEASUREMENT or CHARACTERISTIC section, has the name, then the system shall give the refusal `A2L-DEF-NAME` with the message `<name>: the A2L declares that name more than once`. |
| R-A2L-DEF.140 | If | If the bytes an encode would write overlap the record of an AXIS_PTS object of the A2L file whose address the A2L declares, 0x0 included, and whose record the system can place, then the system shall refuse the encode with the refusal `A2L-DEF-OVERLAP` and the message `<name>: its bytes at <address> are shared with <other>`. |
| R-A2L-DEF.141 | If | If a word of a FIX_AXIS_PAR or FIX_AXIS_PAR_DIST line or a number of a FIX_AXIS_PAR_LIST is not a finite number, or the count of a FIX_AXIS_PAR or FIX_AXIS_PAR_DIST line is not a whole number, then the system shall give the definition the refusal `A2L-DEF-AXIS-FIX` with the message `<axis name>: the fixed axis gives a point the system cannot read`. |
| R-A2L-DEF.142 | If | If the max axis points that gives an axis its point count is a whole number above 1,048,576, then the system shall give the definition the refusal `A2L-DEF-AXIS-MAX` with the message `<axis name>: the axis declares <n> points, more than 1048576`. |
| R-A2L-DEF.143 | If | If the record of the axis object of a COM_AXIS is longer than 1,048,576 bytes, its address is negative, or the address of its last byte is above 0xFFFFFFFF, then the system shall give the definition the refusal `A2L-DEF-AXIS-REF` with the message `<axis name>: the record of the axis object <ref> at <address> cannot be read`. |
| R-A2L-DEF.144 | If | If the MOD_COMMON of an object's module holds an ALIGNMENT_<class> line whose number is not a whole number of at least 1, a component of a record layout the system reads for the object follows that alignment class, and that record layout declares no ALIGNMENT for the class, then the system shall give the definition the refusal `A2L-DEF-ALIGNMENT` with the message `<name>: the MOD_COMMON line ALIGNMENT_<class> <word> cannot be read`. |
| R-A2L-DEF.145 | If | If a CURVE, MAP or VALUE CHARACTERISTIC has a multi-value MATRIX_DIM line, then the system shall give its definition the refusal `A2L-DEF-MATRIX` with the message `<name>: the system cannot read MATRIX_DIM <dims> on a <kind>`. |
| R-A2L-DEF.146 | U | The system shall give as the values of a definition of kind number, enum or text exactly one element, its single decode, and no axis. |
| R-A2L-DEF.147 | If | If the shift of a FIX_AXIS_PAR line is not a whole number of at most 62, or the first or the last point that a FIX_AXIS_PAR or FIX_AXIS_PAR_DIST line gives, computed with no rounding from the numbers its words read as, has a magnitude above 2^53 (9007199254740992), then the system shall give the definition the refusal `A2L-DEF-AXIS-FIX` with the message `<axis name>: the fixed axis gives a point the system cannot compute exactly`. |
| R-A2L-DEF.148 | U | The system shall describe each object in a time that does not grow with the size of the shared sections that the object names or lies under. |
| R-A2L-DEF.149 | U | The system shall describe each object in a time that does not grow with the size of the sections that the object names, directly or through its conversion method. |
| R-A2L-DEF.150 | U | The system shall decode each element in a time and a retained size that do not grow with the size of the conversion table it names. |
| R-A2L-DEF.151 | U | The system shall write a file word into a refusal message as at most its first 256 characters, each character outside U+0021 … U+007E written as U+FFFD, and an operator text as at most its first 256 characters with every control character replaced by U+FFFD while spaces and all other Unicode characters are preserved, and `…` after either when it is longer, and a number into a refusal message or a kind text in decimal (an address as `0x` and upper-case hexadecimal digits) when its magnitude is at most 2^64 − 1, else as `0x` (`-0x` when negative) and its upper-case hexadecimal digits written as such a file word. |
| R-A2L-DEF.152 | If | If the A2L payload holds one or more parse errors, then the system shall refuse the encode with the refusal `A2L-DEF-PARSE` and the message `<name>: the A2L cannot be edited while it has parse errors — the first is <error>`. |
| R-A2L-DEF.153.1 | When | When the system encodes a definition of kind number, enum or text through `encode_values`, the system shall accept exactly position `(0,)` and apply the scalar encode rules to it. |
| R-A2L-DEF.153.2 | If | If the system encodes a definition of kind number, enum or text through `encode_values` at a position other than `(0,)`, then the system shall refuse that position with `A2L-DEF-INDEX`. |
| R-A2L-DEF.154 | If | If an axis declares a monotony rule the system cannot read, then the system shall refuse an edit of one of its points with `A2L-DEF-MONOTONY` and the message `<axis point name>: the monotony rule <rule> is not supported`. |
| R-A2L-DEF.155 | If | If the system cannot evaluate a point needed to check an edited axis's monotony, then the system shall give that point's decode refusal or, when the point decodes and breaks the rule, `A2L-DEF-MONOTONY` with its bounded display text. |
| R-A2L-DEF.156 | When | When the system describes one or more A2L object names in one request, the system shall use one central occupancy index for all occupancy records evaluated by that request. |
| R-A2L-DEF.157 | When | When the system indexes an occupancy record, the system shall represent its span with one compact interval record and zero per-page expansion records. |
| R-A2L-DEF.158 | When | When the system evaluates pairwise-disjoint definitions, the system shall perform at most 20,000 candidate-overlap checks for 1,000 definitions and at most 100,000 candidate-overlap checks for 4,000 definitions. |
| R-A2L-DEF.159 | When | When more than one occupancy record overlaps a definition, the system shall give the name of the first non-exempt record in section-walk position order without collecting or sorting the complete alias population. |
| R-A2L-DEF.160 | When | When the system excludes a definition's own occupancy record, the system shall identify that record by its section-walk position rather than by name, address or span equality. |
| R-A2L-DEF.161 | When | When the system describes a narrow query, the system shall materialize final spans only for requested definitions and candidates selected by the central occupancy index. |
| R-A2L-DEF.162 | When | When the system builds the central occupancy index for all 220,040 occupancy records of case_06, the system shall finish within 2.5 seconds as the median of 3 measured runs on the reference host. |
| R-A2L-DEF.163 | When | When the system resolves the next overlap for every occupancy record of case_06 after its index has been built, the system shall finish all 220,040 resolutions within 18.0 seconds as the median of 3 measured runs on the reference host. |
| R-A2L-DEF.164 | When | When the system builds and retains the central occupancy index for all 220,040 occupancy records of case_06, the system shall keep its peak additional traced allocation at or below 64 MiB in each of 3 measured runs on the reference host. |
| R-A2L-DEF.165 | When | When the system describes every unique name of case_06 through the public batch-describe route, the system shall return all 220,040 requested definitions within 30.0 seconds as the median of 3 measured runs on the reference host. |
| R-A2L-DEF.166 | When | When the system indexes an unresolved array-like occupancy record, the system shall give that record an unbounded upper end. |
| R-A2L-DEF.167 | When | When the system evaluates 8,000 pairwise-disjoint definitions declared in address order, in shuffled address order or with 1,000 AXIS_PTS declared first, the system shall visit on average at most 4·log2(8,000) + 16 (67.9) index nodes per definition. |
| R-A2L-DEF.168 | When | When the system evaluates 8,000 pairwise-disjoint definitions with 1,000 AXIS_PTS declared first, the system shall perform at most 200,000 candidate-overlap checks in total. |
| R-A2L-DEF.169 | When | When the system describes names through a describe context, the system shall return for each name a definition equal, field by field and `shared_with` included, to that name's definition in the bulk describe of the same A2L. |
| R-A2L-DEF.170 | If | If a name asked of a describe context is not declared exactly once in its A2L, then the system shall return the refusal definition that the bulk describe returns for that name. |
| R-A2L-DEF.171 | U | The system shall leave a describe context unchanged by every describe through it. |
| R-A2L-DEF.172 | When | When the system describes names through a describe context, the system shall walk none of the A2L's sections. |
| R-A2L-DEF.173 | When | When the system describes a page of 200 names of case_06 through its describe context, the system shall finish within 50 ms on the reference host. |
| R-A2L-DEF.174 | When | When the system builds a describe context, the system shall give each measurable name a datatype, kind and unit equal to those of that name's definition in the bulk describe of the same A2L. |

#### S2.8 · A2L label matching (batch-103 Inc 4)

| Id | Form | Requirement |
|---|---|---|
| R-A2L-MATCH.1 | When | When the system ranks a name list for a query, the system shall take as the query text the query without its leading and trailing whitespace. |
| R-A2L-MATCH.2 | If | If the query text holds no letter and no digit, then the system shall return an empty ranked list. |
| R-A2L-MATCH.3 | When | When the system compares a character of the query text with a character of a name, the system shall treat an uppercase letter and its lowercase letter as the same character. |
| R-A2L-MATCH.4 | If | If two compared characters are different characters and are not an uppercase letter and its lowercase letter, then the system shall treat them as different characters. |
| R-A2L-MATCH.5 | U | The system shall count as an `exact` match each name that is the query text. |
| R-A2L-MATCH.6 | U | The system shall count as a `prefix` match each name that starts with the query text. |
| R-A2L-MATCH.7 | U | The system shall count as a `substring` match each name that contains the query text. |
| R-A2L-MATCH.8 | U | The system shall count as a `token` match each name that has, for each query token, a name token that starts with that query token. |
| R-A2L-MATCH.9 | U | The system shall count as a `subsequence` match each name that holds the key characters in their order. |
| R-A2L-MATCH.10 | U | The system shall count as a `fuzzy` match each name that has, for each query token, a name token at a prefix distance from that query token no greater than its allowed edits. |
| R-A2L-MATCH.11 | U | The system shall give 0 allowed edits to a query token of digits or of 1 or 2 letters. |
| R-A2L-MATCH.12 | U | The system shall give 1 allowed edit to a query token of 3 to 5 letters. |
| R-A2L-MATCH.13 | U | The system shall give 2 allowed edits to a query token of 6 or more letters. |
| R-A2L-MATCH.14 | When | When the system ranks a name list for a query, the system shall list each name that is a match of at least one rule. |
| R-A2L-MATCH.15 | If | If a name is a match of no rule, then the system shall leave it out of the listed names. |
| R-A2L-MATCH.16 | When | When the system lists a name, the system shall give it the first rule in rank order of which the name is a match. |
| R-A2L-MATCH.17 | If | If the name list holds a name more than once, then the system shall list that name once. |
| R-A2L-MATCH.18 | When | When the system ranks a name list for a query with a limit `<n>` of 1 or more, the system shall return the listed names in rank order up to the `<n>`-th. |
| R-A2L-MATCH.19 | If | If the limit is less than 1, then the system shall return an empty ranked list. |
| R-A2L-MATCH.20 | When | When the system orders the listed names, the system shall place them by their rule in rank order. |
| R-A2L-MATCH.21 | When | When the system orders two listed names with the rule `substring`, the system shall place a name in which the query text occurs at a boundary offset before a name in which it occurs at none. |
| R-A2L-MATCH.22 | When | When the system orders two listed names with the rule `fuzzy`, the system shall place the name with fewer total edits first. |
| R-A2L-MATCH.23 | When | When the system orders two listed names with the same rule and the same rule key, the system shall place the shorter name first. |
| R-A2L-MATCH.24 | When | When the system orders two listed names with the same rule, rule key and length, the system shall place a case-exact name before a name that is not case-exact. |
| R-A2L-MATCH.25 | When | When the system orders two listed names with the same rule, rule key, length and case-exactness, the system shall place them in code-point order. |
| R-A2L-MATCH.26 | When | When the system lists a name with the rule `exact`, the system shall give it one match span over the whole name. |
| R-A2L-MATCH.27 | When | When the system lists a name with the rule `prefix`, the system shall give it one match span from offset 0 over the length of the query text. |
| R-A2L-MATCH.28 | When | When the system lists with the rule `substring` a name in which the query text occurs at a boundary offset, the system shall give it one match span over the leftmost such occurrence. |
| R-A2L-MATCH.29 | When | When the system lists with the rule `substring` a name in which the query text occurs at no boundary offset, the system shall give it one match span over the leftmost occurrence of the query text. |
| R-A2L-MATCH.30 | When | When the system lists a name with the rule `token`, the system shall give it, for each query token, a match span from the start of the leftmost name token that starts with that query token, as long as that query token. |
| R-A2L-MATCH.31 | When | When the system lists a name with the rule `subsequence`, the system shall give it a match span for each key character, at the leftmost offset after the offset of the key character before it. |
| R-A2L-MATCH.32 | When | When the system lists a name with the rule `fuzzy`, the system shall give it, for each query token, a match span over the leftmost name token at the smallest prefix distance from that query token. |
| R-A2L-MATCH.33 | When | When the system lists a name with the rule `fuzzy`, the system shall give it its total edits. |
| R-A2L-MATCH.34 | When | When the system gives a listed name more than one match span, the system shall give them as the fewest spans, in offset order, that cover the same offsets. |
| R-A2L-MATCH.35 | When | When the system prepares for ranking a name list of 50,000 names that hold at most 2,062,041 characters in all, the system shall finish within 5.0 s. |
| R-A2L-MATCH.36 | When | When the system ranks a prepared name list of 50,000 names for a query with a limit of 20, the system shall return the ranked list within 200 ms. |
| R-A2L-MATCH.37 | When | When the system prepares for ranking a name list of 50,000 names that hold at most 2,062,041 characters in all, the system shall hold the prepared list in at most 64 MiB. |
| R-A2L-MATCH.38 | If | If the query text holds more than 256 characters, then the system shall return an empty ranked list. |
| R-A2L-MATCH.39 | If | If a name holds more than 1,024 characters, then the system shall leave it out of the prepared name list. |
| R-A2L-MATCH.40 | When | When the system ranks a prepared name list of 50,000 names that hold at most 2,356,624 characters in all for any query of at most 256 characters with a limit of at most 20, the system shall return the ranked list within 2.0 s. |
| R-A2L-MATCH.41 | If | If the query text holds more than 20 distinct query tokens, then the system shall count no name as a `fuzzy` match. |
| R-A2L-MATCH.42 | If | If the node visits of one ranking reach the node budget, then the system shall count as a `fuzzy` match only a name that holds, for each query token, a name token found within the node budget. |
| R-A2L-MATCH.43 | If | If a name holds a character above U+007F, then the system shall leave it out of the prepared name list. |


#### S2.9 · A2L refresh (batch-103 Inc 5)

| Id | Form | Requirement |
|---|---|---|
| R-A2L-REFRESH.001 | When | When a direct A2L attach is installed, the system shall run the common refresh on the UI thread before showing the successful load outcome. |
| R-A2L-REFRESH.002 | When | When a primary-image load or reload completes with an A2L attached, the system shall run the common refresh after installing the image and before finalizing the load. |
| R-A2L-REFRESH.003 | When | When a project containing both a primary image and an A2L is installed, the system shall run the common refresh once against the final installed pair before showing the project-load outcome. |
| R-A2L-REFRESH.004 | When | When an A2L-only project is installed with no primary image or MAC, the system shall run the common refresh against that A2L-only state before showing the project-load outcome. |
| R-A2L-REFRESH.005 | When | When the operator unloads `primary`, `mac`, `a2l` or `all`, the system shall run the common refresh after the corresponding clear and before showing the unload outcome. |
| R-A2L-REFRESH.006 | When | When an A2L transition completes, the system shall show the current enriched tags and A2L summary, or the current empty state, in the A2L Viewer without manual refresh. |
| R-A2L-REFRESH.007 | When | When an A2L transition completes, the system shall preserve the A2L Viewer filter input's exact text and apply its existing matching semantics to the new state. |
| R-A2L-REFRESH.008 | When | When an A2L transition completes, the system shall preserve the selected A2L Viewer filter field. |
| R-A2L-REFRESH.009 | When | When an A2L transition completes, the system shall reset the A2L Viewer filter mode to `all` and mark only `All` active. |
| R-A2L-REFRESH.010 | When | When an A2L transition completes, the system shall invalidate the previous A2L detail selection, showing `Highlight a tag to inspect its fields.` in the Detail Card until the operator highlights a tag again and closing any open A2L tag-description modal. |
| R-A2L-REFRESH.011 | When | When an A2L transition completes, the system shall invalidate the previous A2L-tag hex highlight and repaint the A2L hex pane without that span. |
| R-A2L-REFRESH.012 | When | When an A2L transition completes while the Check Editor is visible, the system shall refresh its parameter prefill from the current enriched tags without requiring screen re-entry. |
| R-A2L-REFRESH.013 | When | When an A2L transition completes while the Patch Editor is visible, the system shall refresh its A2L parameter prefill from the current enriched tags without requiring screen re-entry. |
| R-A2L-REFRESH.014 | When | When the operator reloads changed A2L content from the same source path without an intervening clear, the system shall install and publish that content as a new A2L generation. |
| R-A2L-REFRESH.015 | When | When an A2L transition completes, the system shall refresh Memory Map's A2L symbol names and counts from the current enriched tags. |
| R-A2L-REFRESH.016 | When | When an A2L transition completes, the system shall refresh Split / Join / Export's A2L segment rows and neutral no-A2L state from the current A2L. |
| R-A2L-REFRESH.017 | When | When an A2L transition does not replace or unload the primary image or MAC, the system shall preserve those Loaded artifacts while showing the current A2L slot. |
| R-A2L-REFRESH.018 | When | When an A2L transition does not replace or unload the MAC, the system shall preserve its records and current page while recomputing MAC's A2L-dependent status and coverage. |
| R-A2L-REFRESH.019 | When | When an A2L transition completes, the system shall preserve the active Issues severity filter while showing issues computed for the current image/MAC/A2L state. |
| R-A2L-REFRESH.020 | When | When the operator requests an A2L load while the active project contains exactly one A2L, the system shall ask before replacing it with title `Replace project A2L?`, body `Project '<project name>' already has A2L '<current file>'. Load '<new file>' instead?`, and buttons `Yes (y)` and `No (n)`. |
| R-A2L-REFRESH.021 | When | When the operator answers No, presses `n`, or presses Escape to the project-A2L replacement question, the system shall keep the session, views, generations and project files unchanged and start or cancel no worker. |
| R-A2L-REFRESH.022 | When | When the operator answers Yes to the project-A2L replacement question, the system shall recheck that no session action is running and that the active project and its listed A2L are the ones named by the question before starting the A2L worker. |
| R-A2L-REFRESH.023 | When | When the accepted project-A2L replacement still passes the confirmation recheck, the system shall install the candidate through the normal A2L worker/install path and run the common refresh before its success outcome. |
| R-A2L-REFRESH.024 | If | If an A2L load is requested while a session action runs, then the system shall show `busy: <label> is running — wait for it to finish.`, open no replacement question, change no session state, and start no additional worker. |
| R-A2L-REFRESH.025 | If | If a session action is running when the operator answers Yes to the project-A2L replacement question, then the system shall show the same busy line, install nothing, and start no additional worker. |
| R-A2L-REFRESH.026 | When | When A2L copy, parse or precompute work runs on a worker, the system shall confine that worker to data preparation and perform every common-refresh view mutation on the UI thread. |
| R-A2L-REFRESH.027 | When | When a direct A2L attach or A2L-only project install completes without installing a primary image, the system shall publish a new A2L view generation while keeping the current image generation unchanged. |
| R-A2L-REFRESH.028 | If | If a worker-prepared A2L enrichment snapshot's expected post-install A2L or image generation differs from its recorded generation, then the system shall discard the whole prepared load before installing any file, A2L, enrichment, MAC or Issues state. |
| R-A2L-REFRESH.029 | When | When a direct A2L attach has parsed its admitted source, the system shall build one immutable attach snapshot containing its enriched tags, summary lines and one describe context with the format fields of every measurable name on the existing attach worker before dispatching installation. |
| R-A2L-REFRESH.030 | While | While the direct A2L attach worker performs post-parse work, the system shall confine its inputs to the immutable request and parsed payload, including the expected pair and read-only image mapping, without reading widgets or mutable application state. |
| R-A2L-REFRESH.031 | When | When a direct attach result's recorded pair matches the live expected post-install pair, the system shall install its parsed A2L and attach snapshot coherently before starting the common refresh. |
| R-A2L-REFRESH.032 | If | If a direct attach result's recorded A2L or image generation differs from its live expected post-install generation, then the system shall discard the whole result before any recent, cache, session, view or project-sync mutation and end with `Load superseded — current state kept.` |
| R-A2L-REFRESH.033 | While | While a direct A2L attach copies, parses or performs post-parse work on its worker, the system shall acknowledge each operator key within 1.0 second of its delivery to the application. |
| R-A2L-REFRESH.034 | While | While a direct A2L attach captures its request snapshot or performs post-parse work, the system shall update its existing busy progress line at least once per 1.0 second. |
| R-A2L-REFRESH.035 | When | When an accepted direct attach snapshot completes installation, the system shall run exactly one common refresh on the UI thread after all snapshot state is installed and before the successful load outcome. |
| R-A2L-REFRESH.036 | When | When the common refresh consumes an accepted direct attach snapshot, the system shall reuse its installed enriched tags and summary lines without recomputing either on the UI thread. |
| R-A2L-REFRESH.037 | When | When a picker handles an accepted direct-attach generation or a later population request, the system shall make the generation's single worker-built describe context, shared read-only by the Check and Patch pickers, available exclusively to a matching mounted request while preserving the legacy `a2l_data=None` call and the accepted snapshot for an unmounted panel. |
| R-A2L-REFRESH.038 | If | If enrichment, summary construction or describe-context construction raises an exception during a direct attach, then the system shall keep the current image and all previous A2L-dependent state/views, retain the existing Workarea Files refresh and its possible new-copy listing, run no common refresh, project sync or A2L preparation on the UI thread and end with `File NOT loaded: '<file>' could not be read — check that the file can be opened, then load again.` |
| R-A2L-REFRESH.039 | U | The system shall prepare A2L enrichment, summary and describe context for direct A2L attach, image+A2L load, project image+A2L load and project A2L-only load through one immutable generation-bound prepared-snapshot interface. |
| R-A2L-REFRESH.040 | When | When the system loads a primary image with case_06 A2L attached, the system shall complete the image+A2L load with a median total duration of at most 54 s over 3 runs and no individual run of 68 s or more on the reference host. |
| R-A2L-REFRESH.041 | When | When the system loads a project containing a primary image and case_06 A2L, the system shall complete the project load with a median total duration of at most 60 s over 3 runs and no individual run of 75 s or more on the reference host. |
| R-A2L-REFRESH.042 | When | When the system loads an A2L-only project containing case_06, the system shall complete the project load with a median total duration of at most 52 s over 3 runs and no individual run of 65 s or more on the reference host. |
| R-A2L-REFRESH.043 | If | If prepared-snapshot creation fails during an image+A2L or project load, then the system shall end the load through its existing failure route without installing the candidate or running A2L preparation synchronously on the UI thread. |
| R-A2L-REFRESH.044 | When | When an image+A2L load completes, the system shall publish the prepared final image+A2L state exactly once before showing the successful load outcome. |
| R-A2L-REFRESH.045 | When | When a project containing both a primary image and an A2L completes installation, the system shall publish the prepared final pair exactly once before showing the project-load outcome. |
| R-A2L-REFRESH.046 | When | When an A2L-only project completes installation, the system shall publish the prepared A2L-only state exactly once before showing the project-load outcome. |
| R-A2L-REFRESH.047 | When | When the operator reloads changed content from the same source path without an intervening clear through an image+A2L or project route, the system shall publish the changed content under a new generation for each changed artifact. |
| R-A2L-REFRESH.048 | If | If a prepared snapshot's expected post-install A2L or image generation differs from the generation required at its installation stage, then the system shall discard the whole prepared load before any candidate cache, session, view, project or publication mutation. |
| R-A2L-REFRESH.049 | While | While a direct A2L attach captures its request snapshot on the UI thread, the system shall acknowledge each operator key within 1.0 second of its delivery to the application. |
| R-A2L-REFRESH.050 | While | While the system performs post-parse preparation for an image+A2L or project load, the system shall fire each due 50 ms UI timer tick no more than 100 ms late. |
| R-A2L-REFRESH.051 | When | When a direct A2L attach, image load or project load ends with any outcome, the system shall leave the cyclic garbage collector enabled. |
| R-A2L-REFRESH.052 | When | When a direct A2L attach, image load or project load installs its result, the system shall run at most one full cyclic garbage collection. |
| R-A2L-REFRESH.053 | When | When the system loads the same A2L five times in a row, the system shall retain at most 10 % more garbage-collector-tracked objects after the fifth load than after the second. |
| R-A2L-REFRESH.054 | When | When the system completes an install's full cyclic garbage collection, the system shall log the collection's duration in seconds. |
| R-A2L-REFRESH.058 | When | When the system prepares an A2L load on any route, the system shall build exactly one describe context on the load worker. |
| R-A2L-REFRESH.059 | When | When the system prepares an A2L load, the system shall resolve no overlap between definitions. |
| R-A2L-REFRESH.060 | When | When the system populates the Check or Patch picker from an accepted snapshot entry, the system shall take every row's format cell and the longest format cell from the generation's format fields. |
| R-A2L-REFRESH.062 | When | When the operator stages a value or a bench record while the Patch picker's describe context belongs to the loaded A2L, the system shall describe the staged name without walking the A2L's sections. |
| R-A2L-REFRESH.063 | When | When the operator stages a value for a name of case_06 while the Patch picker's describe context belongs to the loaded A2L, the system shall finish describing that name within 50 ms on the reference host. |
| R-A2L-REFRESH.064 | If | If the operator stages a value or a bench record while the Patch picker holds a stale context, then the system shall describe the staged name with the full single-name describe of the loaded A2L and log `A2L describe context stale: full describe used.` |
| R-A2L-REFRESH.066 | While | While the system builds a describe context on any load route, the system shall fire each due 50 ms UI timer tick no more than 100 ms late. |
| R-A2L-REFRESH.067 | When | When a new A2L generation replaces the previous one with both pickers repopulated, the system shall release the previous generation's describe context. |
| R-A2L-REFRESH.068.1 | When | When the system builds a describe context, the system shall hold in it no more garbage-collector-tracked objects than the bulk describe of the same names holds. |
| R-A2L-REFRESH.068.2 | When | When an A2L load settles, the system shall retain no Definition object that the definitions of the names on the Patch picker's shown page do not reach. |
| R-A2L-REFRESH.069 | If | If the operator stages a value or a bench record while the Patch picker holds no describe context, then the system shall describe the staged name with the full single-name describe of the loaded A2L and log `A2L describe context missing: full describe used.` |
| R-A2L-REFRESH.070 | If | If describing names through a describe context raises on a page change or a stage, then the system shall describe those names with the non-context describe of the loaded A2L and log `A2L describe context failed: full describe used.` |
| R-A2L-REFRESH.071 | While | While the system prepares a small A2L load, the system shall keep the cyclic garbage collector disabled. |
| R-A2L-REFRESH.072 | When | When the system installs a small A2L load that was prepared while no other load's worker held the cyclic garbage collector disabled, the system shall re-enable the cyclic garbage collector without a full cyclic garbage collection. |
| R-A2L-REFRESH.073 | While | While the system prepares a large A2L load, the system shall keep the cyclic garbage collector disabled. |
| R-A2L-REFRESH.074 | If | If the size of the incoming or the installed A2L file cannot be read when the system builds the load request, then the system shall prepare that load as a large A2L load. |
| R-A2L-REFRESH.077 | If | If the environment variable `S19_A2L_DESCRIBE` holds any value, then the system shall prepare each A2L load exactly as it does with the variable unset. |
| R-A2L-REFRESH.078 | When | When the system populates a picker's rows, the system shall measure the cell width of each distinct format text at most once. |
##### List of labels (CTX-A2L-LIST; batch-103 Inc 7)

| Id | Form | Requirement |
|---|---|---|
| R-A2L-LIST.001 | U | The system shall take as the pasted names of a text the names the label-list parser gives for it. |
| R-A2L-LIST.002 | When | When the system resolves the pasted names against the current A2L, the system shall give the status found to each first occurrence of a name that equals a tag name, case kept. |
| R-A2L-LIST.003 | If | If a pasted name equals an earlier pasted name, then the system shall give it the status duplicate of the earlier name's position. |
| R-A2L-LIST.004 | If | If a first occurrence of a pasted name equals no tag name, then the system shall give it the status missing. |
| R-A2L-LIST.005 | While | While the viewer's filter mode is not `All`, the system shall give the status hidden to a found name whose tag that mode leaves out of the text-mode table. |
| R-A2L-LIST.006 | While | While the viewer is in list mode, the system shall show one table row per pasted name, in pasted order. |
| R-A2L-LIST.007 | While | While the viewer is in list mode, the system shall show `LIST` in the mode tag before the filter box. |
| R-A2L-LIST.008 | While | While the viewer is in text mode, the system shall show `FILTER` in the mode tag before the filter box. |
| R-A2L-LIST.009 | While | While the viewer is in list mode, the system shall show the table columns `#`, `Tag`, `Status`, `Kind`, `Address`, `Len`, `Physical`, `Unit` and `Limits`, in that order. |
| R-A2L-LIST.010 | While | While the viewer is in list mode, the system shall keep the `#` and `Tag` columns in place under a horizontal scroll. |
| R-A2L-LIST.011 | When | When the system shows a pasted name in a list-mode row, the system shall show in its `Tag` cell the glyph of its status, a space and the display text of the name. |
| R-A2L-LIST.012 | When | When the system shows a pasted name in a list-mode row, the system shall show its status word in its `Status` cell. |
| R-A2L-LIST.013 | When | When the system shows a found, duplicate or hidden name in a list-mode row, the system shall show in its `Kind` cell the tag's characteristic type, `MEASURE` for a measurement, and the tag's section otherwise. |
| R-A2L-LIST.014 | When | When the system shows a found, duplicate or hidden name in a list-mode row, the system shall show in its `Address`, `Len`, `Physical`, `Unit` and `Limits` cells the text the text-mode table shows for that tag in its `Address`, `Length`, `Physical`, `Unit` and `Limits` cells. |
| R-A2L-LIST.015 | If | If a list-mode row shows a missing name, then the system shall leave its cells after `Status` blank. |
| R-A2L-LIST.016 | While | While the viewer is in list mode and the A2L Explorer body is 10 rows high or more, the system shall show under the table the summary `LIST  rows <a>-<b> / <n> in pasted order`. |
| R-A2L-LIST.017 | While | While the viewer is in list mode, the system shall show above the table ` LIST ` and two spaces followed by the counts line. |
| R-A2L-LIST.018 | While | While the viewer is in list mode, the system shall show under the counts line `order ` followed by the ribbon and `   field ignored in LIST mode · esc back to text filter · alt+p edit the list`. |
| R-A2L-LIST.019 | While | While the viewer is in text mode, the system shall show above the table ` TEXT `, two spaces, `'<short text of the filter text>' in <field>` or `no text filter`, `  ·  showing <n> of <T>` and `   paste several names, or alt+p, to filter by a LIST`. |
| R-A2L-LIST.020 | While | While the filter mode is `All`, the system shall show under the filter summary `mode All · no tag hidden by mode (<T> tags)`. |
| R-A2L-LIST.021 | While | While the filter mode is not `All`, the system shall show under the filter summary `mode <mode label> · hides <h> of <T> tags  alt+a All`, where <h> counts the tags the mode leaves out with no filter text. |
| R-A2L-LIST.022 | While | While the viewer is in list mode, the system shall show the missing line under the mode line. |
| R-A2L-LIST.023 | While | While the viewer is in text mode, the system shall show no missing line. |
| R-A2L-LIST.024 | If | If more than 20 pasted names are missing, or more than 20 are duplicates, then the system shall list the first 20 of that kind in the missing line, followed by ` +<k>` for the rest. |
| R-A2L-LIST.025 | If | If the filter text matches no tag in text mode with a filter mode other than `All` and matches at least one tag with mode `All`, then the system shall show the summary `No tag matches '<short text of the filter text>' with mode <mode label> — <n> match with mode All alt+a`. |
| R-A2L-LIST.026 | When | When the operator presses alt+a on the A2L Explorer, the system shall set the filter mode to `All`. |
| R-A2L-LIST.027 | When | When a list-mode row of a missing name becomes the highlighted row, the system shall show in the detail card the lines `✗ <display text>  not in this A2L` and `pasted #<p>`. |
| R-A2L-LIST.028 | When | When the system has ranked the closest names of the highlighted missing name, the system shall add to the detail card the line `closest <names joined by ' · '>`, or `closest —` when there is none. |
| R-A2L-LIST.029 | When | When a list-mode row of a duplicate name becomes the highlighted row, the system shall show the tag's detail card followed by the line `duplicate of pasted #<p>`. |
| R-A2L-LIST.030 | When | When a list-mode row of a hidden name becomes the highlighted row, the system shall show the tag's detail card followed by the line `hidden by the active filter mode`. |
| R-A2L-LIST.031 | When | When the operator selects a list-mode row of a found, duplicate or hidden name, the system shall show the tag in the hex pane as R-A2L.100, R-A2L.101 and R-A2L.103 say. |
| R-A2L-LIST.032 | When | When the operator presses Esc in the filter box while it shows no dropdown and the viewer is in list mode, the system shall clear the filter text. |
| R-A2L-LIST.033 | When | When a paste route delivers a text whose pasted names number 2 or more to the filter box with its filter field `name` or `all`, the system shall replace the box text with those names joined by `, ` and put the cursor at its start. |
| R-A2L-LIST.034 | If | If a text a paste route delivers to the filter box holds unsafe paste characters and 2 or more pasted names, then the system shall remove them before taking its pasted names. |
| R-A2L-LIST.035 | When | When the filter box holds a list text of 65,536 characters over an A2L of 13,990 tags, the system shall show the list-mode table, its counts line and its missing line within 1.0 s of the debounce. |
| R-A2L-LIST.036 | When | When the system refits or repaints the tag table while the viewer is in list mode, the system shall keep the list-mode columns and rows. |
| R-A2L-LIST.040 | When | When the operator presses alt+p on the A2L Explorer, or its `Paste list…  alt+p` button, the system shall open the paste window titled `Paste a list of labels`. |
| R-A2L-LIST.041 | When | When the paste window opens while the viewer is in list mode, the system shall fill its text area with the viewer's pasted names, one per line. |
| R-A2L-LIST.042 | When | When the paste window opens, the system shall put the focus in its text area. |
| R-A2L-LIST.043 | U | The system shall show in the paste window the add line labelled `add` with the placeholder `part of a name — start, middle, end, a typo`, and above the text area the label `or paste names — new line , ; space`. |
| R-A2L-LIST.044 | U | The system shall show in the paste window the note `The list filters the viewer (LIST mode, pasted order); nothing is saved. Missing names stay listed so you can fix them.` |
| R-A2L-LIST.045 | U | The system shall show in the paste window the buttons `Filter viewer by list  alt+f` and `Cancel  esc`. |
| R-A2L-LIST.046 | When | When the text area's text has not changed for 0.15 s, the system shall show in the paste window the counts line and, under it, `order ` followed by the ribbon. |
| R-A2L-LIST.047 | When | When the text area's text has not changed for 0.15 s, the system shall show in the paste window's preview one row per pasted name with the cells `#`, `Name`, `Status`, `Kind` and `Address`, and also `Value` and `Unit` when the A2L Explorer body was 180 columns wide or more as the window opened. |
| R-A2L-LIST.048 | When | When the text area's text has not changed for 0.15 s, the system shall show the missing line under the preview. |
| R-A2L-LIST.049 | When | When the system has ranked the closest names of one of the first 10 missing names in pasted order, the system shall show under the missing line `  similar to #<p> <short text of the name>: ` followed by those names joined by ` · `. |
| R-A2L-LIST.050 | If | If a missing name has no ranked name, then the system shall end its similar line with `none (digits must match exactly)`. |
| R-A2L-LIST.051 | If | If more than 10 pasted names are missing, then the system shall show after the similar lines `  similar names are shown for the first 10 missing names`. |
| R-A2L-LIST.052 | If | If the text area's text changes while the closest names of an earlier text are being ranked, then the system shall discard those closest names. |
| R-A2L-LIST.053 | When | When the operator presses alt+f in the paste window or its `Filter viewer by list` button, the system shall close the window and set the viewer's filter text to the window's pasted names joined by `, `. |
| R-A2L-LIST.054 | If | If the text area holds no name when the operator presses alt+f, then the system shall close the paste window and keep the viewer's filter text. |
| R-A2L-LIST.055 | When | When the operator presses Esc in the paste window while it shows no dropdown, or its `Cancel` button, the system shall close the window and keep the viewer's filter text. |
| R-A2L-LIST.056 | When | When an A2L transition completes while the paste window is open, the system shall resolve the window's pasted names against the current A2L. |
| R-A2L-LIST.057 | When | When the operator presses enter on the add line while its dropdown has a choice, the system shall append the chosen name and a new line to the text area, empty the add line and close the dropdown. |
| R-A2L-LIST.058 | If | If the operator presses enter on the add line while it shows no dropdown, then the system shall leave the text area and the add line unchanged. |
| R-A2L-LIST.059 | When | When the system shows the closest names of a missing name, the system shall leave the text area unchanged. |
| R-A2L-LIST.060 | When | When the filter box's text has not changed for 0.15 s and, stripped, is not empty and not a list text, the system shall open the filter box's dropdown with the ranked names of that text. |
| R-A2L-LIST.061 | When | When the add line's text has not changed for 0.15 s and, stripped, is not empty, the system shall open the add line's dropdown with the ranked names of that text. |
| R-A2L-LIST.062 | If | If the filter box's stripped text is empty or a list text, then the system shall close its dropdown. |
| R-A2L-LIST.063 | When | When the system shows ranked names in a dropdown, the system shall show at most the first 8 of them, one per row, each as `▸ ` for the choice or two spaces otherwise, the display text of the name, and its rule tag. |
| R-A2L-LIST.064 | When | When the system shows a ranked name in a dropdown, the system shall highlight the characters of its match spans. |
| R-A2L-LIST.065 | When | When the system shows ranked names in a dropdown, the system shall title it `<k> of <n> similar names`, where <n> is the number of ranked names, written `20+` when it is 20. |
| R-A2L-LIST.066 | If | If a text has no ranked name, then the system shall title its dropdown `no similar name` and show `nothing matches '<short text of the text>'` and `digits must match exactly; a word may have 1–2 typos`. |
| R-A2L-LIST.067 | U | The system shall end a dropdown with the key line `↑↓ choose  tab complete  esc close` under the filter box or `↑↓ choose  enter add to the list  esc close` under the add line, and the line `rank: exact › prefix › substring › token › fuzzy › subsequence`. |
| R-A2L-LIST.068 | When | When the operator presses ↓ or ↑ while a dropdown is open, the system shall move the choice one row down or up, staying within the shown rows. |
| R-A2L-LIST.069 | When | When the operator presses tab in the filter box while its dropdown has a choice, the system shall replace the box text with the chosen name, put the cursor at its end and close the dropdown. |
| R-A2L-LIST.070 | When | When the operator presses Esc while a dropdown is open, the system shall close it and keep the box text. |
| R-A2L-LIST.071 | If | If the box text or the A2L load generation has changed since a ranking started, then the system shall discard its ranked names. |
| R-A2L-LIST.072 | When | When an A2L transition completes, the system shall prepare the name list of the current A2L's tags off the UI thread. |
| R-A2L-LIST.073 | When | When the system ranks a text for a dropdown or for closest names, the system shall rank it off the UI thread. |
| R-A2L-LIST.074 | When | When the prepared name list becomes ready while the filter box has the focus and holds a text that would open its dropdown, the system shall open the dropdown for that text. |
| R-A2L-LIST.075 | When | When the text a ranking serves changes while that ranking runs, the system shall start one further ranking, for the latest text, only after the running one ends. |
| R-A2L-LIST.076 | When | When the system paints a pasted name or a ranked name in the table, the detail card, the counts and missing lines, the paste window or a dropdown, the system shall paint its display text. |
| R-A2L-LIST.077 | If | If a name is longer than 64 characters, then the system shall show its short text in the missing line, in a similar line, in a dropdown row and in the detail card's `✗` line. |
| R-A2L-LIST.078 | If | If more than 200 names are pasted in the paste window, then the system shall show the first 200 preview rows followed by the more line. |
| R-A2L-LIST.080 | While | While the A2L Explorer body is a stacked body, the system shall show the hex pane 14 rows high under the tags pane, with the detail card left of an 86-column hex box. |
| R-A2L-LIST.081 | While | While the A2L Explorer body is 180 columns wide or more, the system shall show the tags pane left of a 90-column hex pane. |
| R-A2L-LIST.082 | While | While the A2L Explorer body is a short body, the system shall show the detail card at most 5 lines high, above the hex view. |
| R-A2L-LIST.083 | While | While the A2L Explorer body is 15 rows high or more, the system shall show at least one tag table row. |
| R-A2L-LIST.084 | If | If the name-list preparation raises an error or ends after the app has stopped running, then the system shall drop the prepared list and every request held for it without an error. |
| R-A2L-LIST.085 | If | If a ranking raises an error, or ends after the app has stopped running or after the box, window or detail card that asked for it has left the screen, then the system shall drop its ranked names without an error. |
| R-A2L-LIST.086 | If | If the paste window's preview comes due after the window has closed or the app has stopped running, then the system shall drop it without an error. |
| R-A2L-LIST.087 | If | If the name-list preparation of the current A2L raised an error, then the system shall start it once more at the next ranking request. |
| R-A2L-LIST.090 | While | While the A2L Explorer body is less than 15 rows high, the system shall show the tags pane without its frame and without its title. |
| R-A2L-LIST.091 | While | While the A2L Explorer body is 9 to 14 rows high and the viewer is in text mode, the system shall show at least one tag table row. |
| R-A2L-LIST.092 | While | While the A2L Explorer body is 9 to 14 rows high and the viewer is in list mode, the system shall show at least one tag table row. |
| R-A2L-LIST.093 | While | While the viewer is in list mode and the A2L Explorer body is less than 10 rows high, the system shall hide the summary under the table. |

#### S2.10 · A2L parse cache (CTX-A2L-CACHE; batch 2026-11-20-p279 I3)

| Id | Form | Requirement |
|---|---|---|
| R-A2L-CACHE.001 | When | When a load's in-memory entry matches the A2L file, the system shall reuse that entry without reading the cache setting, reading the A2L file or opening the cache folder. |
| R-A2L-CACHE.002 | When | When a load's in-memory entry does not match and the cache folder holds a usable entry of the load's entry name, the system shall give the load that entry's stored parse without parsing the A2L file. |
| R-A2L-CACHE.003 | When | When the system gives a load a stored parse, the system shall give it a payload equal to the parser's payload for the same A2L file at the load's path. |
| R-A2L-CACHE.004 | When | When the system parses an A2L file for a load while the cache setting is on and the cache folder is usable, the system shall store the stored parse as one entry of the load's entry name. |
| R-A2L-CACHE.005 | When | When two A2L files hold the same bytes, the system shall serve the load of each from one entry. |
| R-A2L-CACHE.006 | When | When the content digest or the parser fingerprint of a load differs from those of every entry, the system shall parse the A2L file. |
| R-A2L-CACHE.007 | When | When the system gives a load no stored parse, the system shall complete the load with the parser's payload exactly as with the cache setting off. |
| R-A2L-CACHE.008 | When | When the system stores an entry, the system shall make the complete entry appear under its entry name in one step. |
| R-A2L-CACHE.009 | U | The system shall name each file it writes in the cache folder only with an entry name, or with an entry name followed by `.tmp-` and 16 lowercase hex digits. |
| R-A2L-CACHE.010 | U | The system shall store in an entry no path and no name of any file or folder. |
| R-A2L-CACHE.011 | When | When the system stores an entry while the entries and temporary files of the cache folder hold more than the size cap in all, the system shall delete the least recently used entries other than the one just stored, oldest first, until the entries and temporary files hold at most the size cap or no such entry is left. |
| R-A2L-CACHE.012 | When | When the system evicts entries, the system shall delete every stale temporary file of the cache folder. |
| R-A2L-CACHE.013 | When | When the system gives a load a stored parse, the system shall make that entry the most recently used. |
| R-A2L-CACHE.014 | U | The system shall neither read, count nor delete a foreign file of the cache folder. |
| R-A2L-CACHE.015 | Where | Where the size setting is valid, the system shall use its number of mebibytes as the size cap. |
| R-A2L-CACHE.016 | If | If the size setting is unset or is not valid, then the system shall use a size cap of 2,147,483,648 bytes. |
| R-A2L-CACHE.017 | If | If the size setting is set, non-empty and not valid, then the system shall log `A2L parse cache size setting not recognised: 2048 MiB used.` at each store. |
| R-A2L-CACHE.018 | Where | Where the system runs on Windows, the system shall keep the parse cache in `<LOCALAPPDATA>\s19_app\cache\a2l`. |
| R-A2L-CACHE.019 | Where | Where the system runs on Linux, the system shall keep the parse cache in `<cache base>/s19_app/a2l`. |
| R-A2L-CACHE.020 | If | If the system runs on Linux and XDG_CACHE_HOME is unset, empty or does not start with `/`, then the system shall take `<HOME>/.cache` as the cache base. |
| R-A2L-CACHE.021 | If | If the cache setting is off or not recognised, or the cache folder is not a usable cache folder, then the system shall open, create and write nothing under the cache base for that load. |
| R-A2L-CACHE.022 | If | If the system uses no parse cache for a load because of a condition of R-A2L-CACHE.021, then the system shall log `A2L parse cache off: <reason>.` with the reason `setting`, `setting not recognised`, `no cache folder`, `cache folder is a link`, `cache folder inside a repository or work area`, `cache folder not private` or `parser source unreadable`. |
| R-A2L-CACHE.023 | Where | Where the system runs on Linux, the system shall create the app cache folders with permission bits 0700 and each entry and temporary file with permission bits 0600. |
| R-A2L-CACHE.024 | U | The system shall write no file of the parse cache outside the cache folder. |
| R-A2L-CACHE.025 | U | The system shall write in a parse-cache log line no path, no file name, no entry name, no digest and no A2L text. |
| R-A2L-CACHE.026 | When | When the system is started with `--clear-a2l-cache`, the system shall delete every entry and every temporary file of the cache folder. |
| R-A2L-CACHE.027 | When | When the system has deleted every entry and temporary file for `--clear-a2l-cache`, the system shall print `A2L cache cleared: <n> files, <bytes> bytes.` and exit with status 0. |
| R-A2L-CACHE.028 | When | When the system is started with `--clear-a2l-cache`, the system shall start no TUI and create no file or folder outside the cache folder. |
| R-A2L-CACHE.029 | If | If a file cannot be deleted for `--clear-a2l-cache`, then the system shall print `A2L cache cleared: <n> files, <bytes> bytes; <k> could not be removed.` and exit with status 1. |
| R-A2L-CACHE.030 | If | If the cache folder is not a usable cache folder when the system is started with `--clear-a2l-cache`, then the system shall end with `A2L cache not cleared: <reason>.` and exit status 1 without deleting any file. |
| R-A2L-CACHE.031 | If | If the system is started with both `--clear-a2l-cache` and `--load`, then the system shall end with argparse's message `argument <second option>: not allowed with argument <first option>` and exit status 2 without deleting any file. |
| R-A2L-CACHE.032 | U | The system shall describe `--clear-a2l-cache` in its command-line help as `delete every stored A2L parse of this user, then exit`. |
| R-A2L-CACHE.033 | When | When the system gives a load a stored parse, the system shall log `A2L parse cache hit: entry_bytes=<n> read_seconds=<s>`. |
| R-A2L-CACHE.034 | When | When a load's in-memory entry does not match and no usable entry holds the load's entry name, the system shall log `A2L parse cache miss: file_bytes=<n> hash_seconds=<s>`. |
| R-A2L-CACHE.035 | When | When the system has stored an entry, the system shall log `A2L parse cache stored: entry_bytes=<n> write_seconds=<s>`. |
| R-A2L-CACHE.036 | When | When eviction deletes at least one file, the system shall log `A2L parse cache evicted: files=<k> bytes=<n>`. |
| R-A2L-CACHE.037 | If | If the entry of a load's entry name is a damaged entry, then the system shall delete that entry before parsing the A2L file. |
| R-A2L-CACHE.038 | If | If the file of a load's entry name is a link, a junction or not a regular file, then the system shall leave that file unchanged. |
| R-A2L-CACHE.039 | If | If the system finds a damaged entry or a file of a load's entry name that is not a usable entry, then the system shall log `A2L parse cache entry unusable: <reason>.` with the reason `damaged` or `not a regular file`. |
| R-A2L-CACHE.040 | U | The system shall execute no code read from a file of the cache folder. |
| R-A2L-CACHE.041 | If | If listing the cache folder or opening or reading a file of it raises an `OSError` during a load, then the system shall leave the cache folder unchanged for that load. |
| R-A2L-CACHE.042 | If | If writing, renaming or closing the temporary file of a store fails, or the stored parse cannot be marshalled, then the system shall leave the cache folder as it was before the store. |
| R-A2L-CACHE.043 | If | If a read or a store of the parse cache fails as in R-A2L-CACHE.041 or R-A2L-CACHE.042, then the system shall log `A2L parse cache read failed: <exception class>.` or `A2L parse cache write failed: <exception class>.` respectively. |
| R-A2L-CACHE.044 | If | If the stored parse is larger than the size cap, or the A2L file's size or modification time after the parse differs from those before its content digest, or the A2L file's content digest after the parse differs from the one before it, then the system shall store no entry for that parse. |
| R-A2L-CACHE.045 | If | If the system stores no entry for a reason of R-A2L-CACHE.044, then the system shall log `A2L parse cache not stored: <reason>.` with the reason `entry larger than the size cap` or `file changed during the parse`. |
| R-A2L-CACHE.046 | If | If any other exception than those of R-A2L-CACHE.041 and R-A2L-CACHE.042 escapes the parse-cache work of a load, then the system shall complete the load as with the cache setting off. |
| R-A2L-CACHE.047 | If | If two app instances store the entry of one entry name at the same time, then the system shall leave exactly one usable entry of that name. |
| R-A2L-CACHE.048 | When | When the system hashes an A2L file, reads an entry, stores an entry or evicts entries for a load, the system shall do it on that load's worker thread. |
| R-A2L-CACHE.049 | While | While the system reads an entry for a load, the system shall move the progress bar within the parse step in proportion to the entry bytes read so far. |
| R-A2L-CACHE.050 | When | When the system stores an entry, the system shall write each chunk at most a chunk bound long, except a chunk holding one text or byte string. |
| R-A2L-CACHE.051 | While | While the system hashes an A2L file, reads an entry or stores an entry, the system shall fire each due 50 ms UI timer tick no more than 100 ms late. |
| R-A2L-CACHE.052 | When | When the system loads case_06 with a usable entry and no in-memory entry, the system shall finish the parse step within 3.0 s. |
| R-A2L-CACHE.053 | When | When the system parses case_06 with the cache setting on and no entry, the system shall finish the parse step at most 1.5 s later than with the cache setting off. |
| R-A2L-CACHE.054 | U | The system shall state in the user guide's load chapter the cache folder of each platform, that `S19_A2L_CACHE=off` turns the cache off and keeps the stored parses, that `S19_A2L_CACHE_MAX_MB` sets the size cap, that `s19tui --clear-a2l-cache` removes the stored parses, and that the cache folder must be private to the user and on Windows inherits the `%LOCALAPPDATA%` permissions. |
| R-A2L-CACHE.055 | If | If the system completes a load as with the cache setting off because of R-A2L-CACHE.046, then the system shall log `A2L parse cache failed: <exception class>.` |
| R-A2L-CACHE.056 | While | While the system reads or stores an entry for a load, the system shall keep the cyclic garbage collector disabled. |
| R-A2L-CACHE.057 | When | When the system has read or stored an entry for a load, the system shall return the cyclic garbage collector to the state it had before that read or store. |
| R-A2L-CACHE.058 | Where | Where the system runs on Linux, the system shall reach every file of the cache folder only through the folder chain. |
| R-A2L-CACHE.059 | If | If an app cache folder is replaced by a link or a junction after the system has checked the cache folder for a load or a clear, then the system shall read, write and delete no file through that link. |
| R-A2L-CACHE.060 | When | When the system on Linux has made an app cache folder for a store, the system shall check that folder's owner and permission bits through its descriptor before it creates a file in it. |
| R-A2L-CACHE.061 | Where | Where the system runs on Windows, the system shall check the app cache folders and the file for a link or a junction immediately before each open, rename, delete and time update of a file of the cache folder. |
| R-A2L-CACHE.062 | When | When the system stores an entry, the system shall marshal each branch section without its child sections. |

<a id="s3"></a>

## S3 · Validation, issues & classification legend

### Context notes (informative)

#### CTX-ISSUE · Validation issues (S3.1, S3.2)

```text
issue           A finding the system reports about the loaded files: a code, a severity,
                a message, an artifact, and when known a symbol, an address, a line
                number and related artifacts.
severity        ERROR (data wrong or unusable) · WARNING (something to check) ·
                INFO (expected, shown for completeness).
artifact        The file kind the issue is about: a2l, mac, s19, hex, or cross (a
                disagreement between files).
symbol          The tag or MAC name the issue is about.
issue list      All issues of the current session, after duplicates are dropped.
same issue      Two issues equal in code, severity, message, artifact, symbol, address
                and line number.
session         primary session: an S19 or Intel HEX file is loaded (the primary image,
                S2 CTX-A2L-CHECK). MAC-only session: a MAC file and no primary image.
                A2L-only session: an A2L file and neither of the others.
shared address  A MAC address that two or more valid MAC records name. Its kind:
  hard conflict      a name of the group is defined twice in the MAC file, or the A2L
                     puts one of the group's names at a different address
  segment ambiguity  the address is an overlap address of the primary image (S1)
  bit-field sharing  a name contains bit, flag, _b, .b or mask
  alias candidate    any other shared address
coverage        MAC→S19 = MAC records in the image / valid MAC records.
                A2L→S19 = checked tags in image / checked tags.
                A2L↔MAC = A2L↔MAC matches (S2 CTX-MAC) / names in both files.
section name    The word after /begin (S2 CTX-A2L-FILE section), compared and
                reported in upper case; <NAME> in the message of R-VAL-032.1.
inside an IF_DATA block  A section with an IF_DATA section among its enclosing
                sections, at any depth, as the section tree nests it (a one-line
                /begin IF_DATA … /end IF_DATA stays open in that tree). The IF_DATA
                section itself is not inside.
severity rank   ERROR, then WARNING, then INFO; a severity other than these three
                (OK, NEUTRAL) ranks after INFO.
```

#### CTX-ISSUES-SCREEN · The Issues screen (S3.3)

```text
Issues screen   Title "Issues Report"; a button row (Issues: All, Errors, Warnings,
                Legend); the severity strip; the issue list (left) beside the hex peek
                (right); the summary line.
severity strip  Errors <E> <bar>  Warnings <W> <bar>  Info <I> <bar>
                Each bar is 5 cells; filled cells = round(count / total × 5).
summary line    total=<T> | errors=<E> | warnings=<W> | info=<I> | filter=<all|error|warning>
                | page <p>/<P> rows <a>-<b>/<F>
pane titles     Issue list: border title "Issues", border subtitle "grouped".
                Hex peek: border title "Hex Peek".
severity field  A field of the summary line that counts one severity: errors=<E> in
                red, warnings=<W> in pale yellow, info=<I> in cyan (CTX-LEGEND).
                The summary line's text does not change.
group header    ✗ ERRORS  (<n>) · ⚠ WARNINGS  (<n>) · • INFO  (<n>)   (two spaces)
issue row       code chip (the code, or -) · detail (<symbol or ->  <address or no-addr>
                <message>, two spaces apart) · related (the related artifacts joined by
                ", ", or -)
filter mode     all · error (ERROR issues) · warning (WARNING issues).
issue page      40 consecutive issues of the filtered list.
hex peek        The bytes around the selected issue's address: its 16-byte row, the 6
                rows before and the 6 rows after.
```

#### CTX-LEGEND · Colours and the legend (S3.4)

```text
palette         The colours every colour-coded surface uses:
  Red          #fd8383   error · needs attention
  Pale yellow  #f6ff8f   warning
  Cyan         #7dd3fc   info
  Green        #54efae   ok · verified
  Grey         #969aad   not checked
  White        the default text colour: valid, nothing to report
  Yellow       bold yellow   the search / go-to focus in a hex view
  Orange       orange3       MAC-specific cue: the ⚠ glyph and the MAC address mark
                             in a hex view
legend          The table that explains each colour, per block:
  A2L
    Red          An ERROR issue names the tag, or the tag has no address and is not
                 virtual.
    Green        In image: every byte of the tag is in the loaded S19/HEX.
    White        Out of image, or computed (virtual, or with a conversion method).
    Grey         Not checked: no S19/HEX loaded, or the tag has no address or length.
  MAC
    Red          The line does not parse, or its address differs from the A2L tag of
                 the same name.
    Pale yellow  No A2L tag has this name.
    White        The address is not in the loaded S19/HEX.
    Grey         No A2L file is loaded.
    Green        An A2L tag has the same name and the same address.
    Orange ⚠     The address is not in the loaded S19/HEX (status glyph).
  Issues
    Errors       Data wrong or unusable: parse errors, rejected lines, file integrity
                 notices, duplicate names, A2L↔MAC address mismatch, hard address
                 conflicts, tags with no address.
    Warnings     Something to check: addresses out of the image or overlapped, names in
                 one file only, alias or ambiguous shared addresses, unknown blocks,
                 broken references, addresses over 32 bits, unknown byte order.
    Info         Expected, shown for completeness: MAC names that share an address as
                 bit fields.
  Hex
    Yellow       Search / go-to focus.
    Orange       MAC address.
legend window   A window with the title "Classification legend": a card pane (sample
                lines of the current screen, annotated) and a key pane (the legend
                blocks for the current screen). On the Memory Map: the map sheet in
                place of both panes.
map sheet       Four boxes in one column, each a title and its lines:
  Entropy bands — <window size> B windows, bits/byte
                One band row per band of S4 CTX-ENTROPY, in band order:
                "<glyph>  <band>  <range>  <meaning>"; then the row
                "╱  unmapped gap  (fold)  address hole between runs — not a band".
                <window size>: the entropy window of S4 CTX-ENTROPY, 256.
  Map anatomy   For the band bar, the ruler, the band chips and the stats line of S4
                CTX-MAP: a sample line, then one line that says what it shows.
  Region row    A sample region row (S4 CTX-MAP), then the field line
                "glyph · start · size · size vs largest · A2L sym · band · ↵ <what
                Enter does on a region row>" (today ↵ inspect; S4 D4-21).
  Map keys      The Memory Map's key line (S4 R-TUI-062.10.1):
                "↑↓ move · click / ↵ inspect · double-click open hex · Esc close".
```

---

### Requirements


#### S3.1 · Building the issue list (CTX-ISSUE)

| Id | Form | Requirement |
|---|---|---|
| R-VAL.10 | When | When the system adds an issue to the issue list, the system shall remove ANSI escape sequences from its message. |
| R-VAL.11 | When | When the system adds an issue to the issue list, the system shall remove the characters U+0000–U+001F and U+007F from its message. |
| R-VAL.12 | If | If an issue message is longer than 500 characters, then the system shall cut it to 500 characters ending in `…[truncated]`. |
| R-VAL.13 | If | If the issue list would hold the same issue twice, then the system shall keep only the first. |
| R-VAL.14 | When | When the operator loads an S19, Intel HEX, A2L or MAC file, the system shall rebuild the issue list. |
| R-VAL.15 | If | If no file is loaded, then the system shall hold an empty issue list. |
| R-VAL.16 | If | If a load has an integrity notice (S1 R-READ.5 … R-READ.8), then the system shall raise an ERROR issue whose code is the notice's code and whose message is the notice's text. |
| R-VAL.17 | If | If a load records a line diagnostic (S1), then the system shall raise the ERROR issue `LOAD_LINE_DIAGNOSTIC` with the diagnostic's line number and message. |
| R-VAL.18 | If | If a MAC file cannot be read, then the system shall raise the ERROR issue `MAC_READ_FAILED` with the read error as its message. |
| R-VAL.55 | When | When the system builds the issue list for an A2L that has an enriched tag list, the system shall check the tags of that enriched list. |
| R-VAL.56 | If | If the system builds the issue list for an A2L that has no enriched tag list, then the system shall check the A2L's parsed tags. |

#### S3.2 · Issue producers (CTX-ISSUE)

**MAC**

| Id | Form | Requirement |
|---|---|---|
| R-VAL.20 | If | If a MAC record has a parse error, then the system shall raise the ERROR issue `MAC_PARSE_ERROR` with the record's line number and its parse error as the message. |
| R-VAL.21 | If | If two or more valid MAC records have the same name, ignoring case, then the system shall raise one ERROR issue `MAC_DUPLICATE_NAME` with the message `MAC symbol '<name>' is defined multiple times.` |
| R-VAL.22 | If | If a shared address is a hard conflict, then the system shall raise one ERROR issue `MAC_DUPLICATE_ADDRESS` for it. |
| R-VAL.23 | If | If a shared address is a segment ambiguity or an alias candidate, then the system shall raise one WARNING issue `MAC_DUPLICATE_ADDRESS` for it. |
| R-VAL.24 | If | If a shared address is a bit-field sharing, then the system shall raise one INFO issue `MAC_DUPLICATE_ADDRESS` for it. |
| R-VAL.25 | When | When the system raises `MAC_DUPLICATE_ADDRESS`, the system shall give it the message `Address <address> has duplicate MAC symbols (<kind>): <names>.` |

**A2L** (any session with an A2L file)

| Id | Form | Requirement |
|---|---|---|
| R-VAL.30 | If | If the A2L file has a parse error (S2 R-A2L-001.4 … 001.6), then the system shall raise the ERROR issue `A2L_STRUCTURE_ERROR` with the parse error as its message. |
| R-VAL.31 | If | If two or more tags have the same name, ignoring case, then the system shall raise one ERROR issue `A2L_DUPLICATE_SYMBOL` with the message `A2L symbol '<name>' is defined multiple times.` |
| R-VAL-032.1 | If | If an A2L section's name is not an ASAM block name and the section is not inside an IF_DATA block, then the system shall raise the WARNING issue `A2L_UNRECOGNIZED_BLOCK` with the section's line number and the message `Unrecognized A2L block '<NAME>'.` |
| R-VAL-032.2 | U | The system shall raise no `A2L_UNRECOGNIZED_BLOCK` issue for an A2L section whose name is an ASAM block name. |
| R-VAL-032.3 | U | The system shall raise no `A2L_UNRECOGNIZED_BLOCK` issue for an A2L section inside an IF_DATA block. |
| R-VAL.33 | If | If a GROUP or FUNCTION refers, inline or in a child REF_CHARACTERISTIC, REF_MEASUREMENT, DEF_CHARACTERISTIC, IN_MEASUREMENT or OUT_MEASUREMENT block, to a name that no tag has, then the system shall raise the WARNING issue `A2L_BROKEN_REFERENCE` with the message `<GROUP\|FUNCTION> references unknown symbol '<name>'.` |
| R-VAL.34 | U | The system shall compare a reference with tag names respecting case. |
| R-VAL.35 | If | If a tag's schema is not complete (S2 R-A2L.72) and no ERROR A2L issue names it, then the system shall raise the ERROR issue `A2L_TAG_SCHEMA_INCOMPLETE` with the message `A2L tag '<name>' is schema-incomplete: <reason>.` |
| R-VAL.36 | If | If a tag's address is more than 0xFFFFFFFF, then the system shall raise the WARNING issue `A2L_ADDRESS_EXCEEDS_32BIT` with the message `A2L tag '<name>' address <address> exceeds the 32-bit address range (> 0xFFFFFFFF).` |
| R-VAL.37 | If | If a tag's BYTE_ORDER value is not a byte order (S2 R-A2L.28), then the system shall raise the WARNING issue `A2L_UNKNOWN_BYTE_ORDER` with the message `A2L tag '<name>' has unknown byte order '<value>'.` |
| R-VAL.38 | If | If an A2L issue would name an unnamed tag, then the system shall use `Unnamed A2L tag at address <address>` in its message, or `Unnamed A2L tag (no address recorded)` when the tag has no address. |

**Between files** (primary session)

| Id | Form | Requirement |
|---|---|---|
| R-VAL.40 | If | If a valid MAC record's address is not in the primary image, then the system shall raise the WARNING issue `CROSS_MAC_S19_OUT_OF_RANGE` with the message `MAC symbol '<name>' address <address> not present in S19 image.` |
| R-VAL.41 | If | If a valid MAC record's address is an overlap address of the primary image, then the system shall raise the WARNING issue `CROSS_MAC_S19_OVERLAP_AMBIGUOUS` with the message `MAC symbol '<name>' points to overlapped S19 address <address>.` |
| R-VAL.42 | If | If a checked tag is out of image (S2 CTX-A2L-CHECK), then the system shall raise the WARNING issue `CROSS_A2L_S19_OUT_OF_RANGE` with the message `A2L symbol '<name>' range is not fully present in S19 image.` |
| R-VAL.43 | If | If any byte of a checked tag's span is an overlap address, then the system shall raise the WARNING issue `CROSS_A2L_S19_OVERLAP_AMBIGUOUS` with the message `A2L symbol '<name>' points to overlapped S19 address <address>.` |
| R-VAL.44 | If | If an A2L tag and a valid MAC record have the same name, ignoring case, and different addresses, then the system shall raise the ERROR issue `TRIPLE_NAME_ADDRESS_MISMATCH` with the message `Symbol '<name>' has address mismatch (A2L=<address>, MAC=<address>).` |
| R-VAL.45 | If | If a MAC file is loaded and a tag with an address has no valid MAC record of the same name, then the system shall raise the WARNING issue `CROSS_A2L_ONLY_SYMBOL` with the message `A2L symbol '<name>' missing from MAC.` |
| R-VAL.46 | If | If an A2L file is loaded and a valid MAC record has no tag of the same name, then the system shall raise the WARNING issue `CROSS_MAC_ONLY_SYMBOL` with the message `MAC symbol '<name>' missing from A2L.` |
| R-VAL.47 | When | When the system names a tag or MAC record in an issue, the system shall use the name as the file writes it, from its first occurrence. |
| R-VAL.48 | When | When the system raises `TRIPLE_NAME_ADDRESS_MISMATCH`, the system shall give the issue the A2L tag's address. |

**Coverage**

| Id | Form | Requirement |
|---|---|---|
| R-VAL.50 | U | The system shall compute MAC→S19 coverage as CTX-ISSUE defines it, in percent. |
| R-VAL.53 | U | The system shall compute A2L→S19 coverage as CTX-ISSUE defines it, in percent. |
| R-VAL.54 | U | The system shall compute A2L↔MAC coverage as CTX-ISSUE defines it, in percent. |
| R-VAL.51 | If | If the count a coverage divides by is 0, then the system shall give that coverage as 0.0 %. |
| R-VAL.52 | If | If no primary image is loaded, then the system shall compute no coverage. |

#### S3.3 · The Issues screen (CTX-ISSUES-SCREEN)

Replaces: R-TUI-025, R-TUI-042 part (b), R-ISSUES-HEXPANE-001, R-ISSUES-RELATED.1. File-derived text here follows S1's safe-text rows R-TUI-103.1 … R-TUI.105 (the Issues view is on its list).

| Id | Form | Requirement |
|---|---|---|
| R-TUI-025.1 | While | While the Issues screen is shown, the system shall give the issue list 2/3 of the width. |
| R-TUI-025.18 | While | While the Issues screen is shown, the system shall give the hex peek 1/3 of the width. |
| R-ISSUES.1 | When | When the system shows the Issues screen, the system shall show the pane titles of CTX-ISSUES-SCREEN on the issue list and the hex peek. |
| R-TUI-025.2 | When | When the system shows the Issues screen, the system shall show the severity strip with the counts of the whole issue list. |
| R-TUI-025.3 | When | When the system shows the Issues screen, the system shall show the summary line. |
| R-ISSUES.2 | When | When the system shows the summary line, the system shall show each severity field in its colour of CTX-ISSUES-SCREEN. |
| R-TUI-042b.1 | When | When the system shows an issue page, the system shall group its issues by severity in the order ERROR, WARNING, INFO. |
| R-TUI-042b.2 | When | When the system shows a group, the system shall head it with its group header, counting the issues of that severity in the whole filtered list. |
| R-TUI-042b.3 | If | If an issue page holds no issue of a severity, then the system shall show no header for that severity. |
| R-TUI-042b.4 | When | When the system shows an issue, the system shall show its issue row in the colour of its severity. |
| R-TUI-042b.5 | U | The system shall order the filtered list by severity rank, keeping the order of the issue list among issues of the same severity. |
| R-TUI-042b.6 | U | The system shall show no text between a group header and the group's first issue row. |
| R-ISSUES-RELATED.1 | When | When the system shows an issue row, the system shall show the issue's related artifacts joined by `, `, or `-` when it has none. |
| R-TUI-025.4 | When | When the operator presses `Issues: All`, the system shall show every issue. |
| R-TUI-025.5 | When | When the operator presses `Errors`, the system shall show only ERROR issues. |
| R-TUI-025.6 | When | When the operator presses `Warnings`, the system shall show only WARNING issues. |
| R-TUI-025.7 | When | When the operator picks a filter mode, the system shall mark its button as active. |
| R-TUI-025.8 | When | When the filter mode changes, the system shall show the first issue page. |
| R-TUI-025.9 | When | When the operator presses PgDn on the Issues screen, the system shall show the next issue page. |
| R-TUI-025.10 | When | When the operator presses PgUp on the Issues screen, the system shall show the previous issue page. |
| R-TUI-025.11 | If | If the operator asks for the next issue page while the last one is shown, then the system shall keep the last page. |
| R-TUI-025.12 | If | If the operator asks for the previous issue page while the first one is shown, then the system shall keep the first page. |
| R-TUI-025.13 | If | If the filtered list has more than one issue page, then the system shall show `More issues on other pages — use PgUp/PgDn to page.` under the list. |
| R-TUI-025.14 | If | If the issue list is empty, then the system shall show `No validation issues.` as the summary line. |
| R-TUI-025.15 | If | If the issue list is not empty and the filter mode matches no issue, then the system shall show `No issue matches the filter.` as the summary line. |
| R-TUI-025.16 | When | When the operator presses Down on the issue list, the system shall move the focus to the next issue row. |
| R-TUI-025.17 | When | When the operator presses Up on the issue list, the system shall move the focus to the previous issue row. |
| R-ISSUES-HEXPANE-001.1 | When | When the operator selects an issue row whose issue has an address, the system shall show the hex peek of that address. |
| R-ISSUES-HEXPANE-001.2 | If | If the selected issue has no address, then the system shall show `(issue has no address — nothing to show)` in the hex peek. |
| R-ISSUES-HEXPANE-001.3 | When | When the operator loads a file, the system shall clear the hex peek. |

#### S3.4 · Colours and the legend (CTX-LEGEND)

Replaces: the A2L and MAC colour blocks (their rules are S2 R-A2L.80 … R-A2L.88 and R-MAC.31 … R-MAC.35), amendments C and F, R-LEGEND-SOURCE.1, R-LEGEND-MODAL-001, R-LEGEND-GEOMETRY-001, R-TUI.47.

| Id | Form | Requirement |
|---|---|---|
| R-LEGEND.10 | U | The system shall draw every severity colour, on every screen, from the palette of CTX-LEGEND. |
| R-LEGEND.11 | U | The system shall show the legend rows of CTX-LEGEND. |
| R-LEGEND-SOURCE.1 | U | The system shall show the same legend rows in the legend window and in the project report. |
| R-TUI.47 | U | The system shall name each colour of the Hex block after the style the hex view uses for it. |
| R-LEGEND-MODAL-001.1 | When | When the operator presses `k` outside a text box, the system shall open the legend window. |
| R-LEGEND-MODAL-001.2 | When | When the operator presses `Legend` on the MAC View or the Issues screen, the system shall open the legend window. |
| R-LEGEND-MODAL-001.3 | If | If no file is loaded, then the system shall still open the legend window with its blocks. |
| R-LEGEND-MODAL-001.4 | When | When the legend window opens on the A2L Explorer, the system shall show the A2L block. |
| R-LEGEND-MODAL-001.5 | When | When the legend window opens on the MAC View, the system shall show the MAC block. |
| R-LEGEND-MODAL-001.6 | When | When the legend window opens on the Issues or Checks screen, the system shall show the Issues block. |
| R-LEGEND-MODAL-001.7 | When | When the legend window opens on the Workspace, the Patch Editor or the A↔B diff, the system shall show the Hex block. |
| R-LEGEND-MODAL-001.8 | When | When the legend window opens on a screen other than the Memory Map that has no block of its own, the system shall show every block. |
| R-LEGEND-MODAL-001.9 | When | When the system shows a legend row, the system shall show it as `<classification> — <meaning>` in its colour. |
| R-LEGEND-MODAL-001.10 | When | When the legend window opens on the Workspace, the A2L Explorer, the MAC View or the Issues screen, the system shall show in the card pane sample lines of that screen, written as the screen writes them. |
| R-LEGEND-MODAL-001.11 | When | When the legend window opens, the system shall put the focus on `Close`. |
| R-LEGEND-MODAL-001.12 | When | When the operator presses `Close` or Esc in the legend window, the system shall close it. |
| R-LEGEND-GEOMETRY-001.1 | While | While the screen is at least 120 columns wide, the system shall show the card pane on the left, 3/5 of the window width. |
| R-LEGEND-GEOMETRY-001.6 | While | While the screen is at least 120 columns wide, the system shall show the key pane on the right, 2/5 of the window width. |
| R-LEGEND-GEOMETRY-001.2 | While | While the screen is less than 120 columns wide, the system shall show the key pane above the card pane. |
| R-LEGEND-GEOMETRY-001.3 | U | The system shall keep the legend window inside the screen. |
| R-LEGEND-GEOMETRY-001.4 | If | If the key pane's rows do not fit its height, then the system shall let the operator scroll it. |
| R-LEGEND-GEOMETRY-001.5 | While | While the screen is 80 columns wide or more, the system shall show the `Legend` buttons of the MAC View and the Issues screen whole. |

**The map sheet** (from S0 HLR-132, HLR-134)

Focus on `Close` and closing with Esc: R-LEGEND-MODAL-001.11, .12 (tested on the sheet: `test_esc_dismisses_the_sheet`). The keys the `Map keys` box names: S4 R-TUI-062.10.1 (D4-21). No text from a file appears in the sheet.

| Id | Form | Requirement |
|---|---|---|
| R-LEGEND-MAP.1 | When | When the legend window opens on the Memory Map, the system shall show the map sheet of CTX-LEGEND in place of the card pane and the key pane. |
| R-LEGEND-MAP.2 | When | When the system shows the map sheet, the system shall show one band row per band of S4 CTX-ENTROPY, in band order. |
| R-LEGEND-MAP.3 | When | When the system shows a band row of the map sheet, the system shall show it in its band's colour. |
| R-LEGEND-MAP.4 | While | While the terminal is at least 80 columns by 24 rows, the system shall show each line of the map sheet on one row of its box. |
| R-LEGEND-MAP.5 | U | The system shall show the lines of the map sheet as plain text, never as markup. |



<a id="s4"></a>

## S4 · Hex view & Memory Map

### Context notes (informative)

#### CTX-HEX · Hex views (S4.1 … S4.6)

```text
hex view        A pane that shows image bytes as hex rows:
  main          Workspace, middle pane: the whole image of the primary file.
  A2L hex       A2L Explorer, right pane: the image, focused on the selected tag.
  MAC hex       MAC View, right pane: the image, focused on the selected MAC record.
  hex peek      Issues and Checks screens: 13 rows around the selected entry's address.
  diff hex      A↔B diff: the two images side by side.
  result hex    Operations window: the output image of an operation, from address 0.
hex row         16 bytes from an address that is a multiple of 16 (the row base).
present row     A hex row with at least one byte in the image.
row format      <marker><address>  <16 × "XX ">|<16 text characters>|
                marker: "> " on the target row, else two spaces.
                address: 0x + 8 uppercase hexadecimal digits.
                text: the byte as a character when it is 0x20-0x7E, else ".".
                A byte not in the image: three spaces in hex, one space in text.
byte class      00 or FF: grey #969aad · 0x20-0x7E: cyan #7dd3fc · other: light #e9e9e9.
hex page        A run of consecutive view rows; its size is the hex page size
                (25, 50, 100, 150 or 200 rows, set in the viewer settings).
target          The address a go-to, a search hit or a selection asks a hex view to show.
target row      The present row that holds the target, or, when none does, the first
                present row after it, or the last present row (snapping).
focus colour    bold yellow: a search hit, or the selected A2L tag's span.
MAC mark        orange3 on the byte at a valid MAC record's address.
notice line     A line above the rows that explains the window:
                ... window limited to <n> rows ...
                ... showing from <address> ...
                ... address <address> not present ...
address input   The text typed in a go-to box.
jump            A hex view showing a new target: a go-to hit, a search hit, or a
                selection of a section, an A2L tag (select or tag find), a MAC record
                or a Memory Map cell.
view rows       The rows a hex view can show, in address order: the present rows and
                the rows R-TUI-004.3 adds for MAC records outside the image. Windows,
                pages and the row above a target are counted in view rows; the target
                row itself is a present row (target row above).
first view row  The first of the view rows.
second row      The second hex row of the view, below its notice lines.
next hex page   The hex page that starts at the first view row after the shown window.
last page shown The shown window holds the last view row.
shown window    Of a hex view: its first hex row together with its scroll position
                (scroll_x, scroll_y).
```

#### CTX-ENTROPY · The entropy model (S4.7)

```text
entropy window  256 consecutive image bytes. Windows start at each range's start, every
                256 bytes; the last window of a range may be shorter. No window crosses
                a gap.
entropy         Shannon entropy of the window's bytes: H = -Σ p·log2 p over the 256
                byte values, in bits per byte, 0.0 to 8.0.
low confidence  A window with fewer than 64 bytes.
band            constant/padding  0.0 ≤ H < 1.0   glyph ·  colour #6b7280
                low               1.0 ≤ H < 5.0   glyph ░  colour #5fb98a
                medium            5.0 ≤ H < 7.2   glyph ▒  colour #d9a35b
                high/random       7.2 ≤ H ≤ 8.0   glyph ▓  colour #e06c75
                (A value on a cutoff belongs to the higher band.)
```

#### CTX-MAP · The Memory Map (S4.8)

```text
image span      From the lowest image address to one past the highest.
mapped bytes    The number of addresses in the image.
gap             The addresses between two consecutive ranges (S1 CTX-IMAGE).
coverage        mapped bytes / image span × 100, shown with 4 decimals.
region          A maximal run of consecutive entropy windows with the same band and no
                address break between them. A region has exactly one band; its size is
                a multiple of 256 bytes except at a range's end.
Memory Map      Title, header line, the map pane (band bar, ruler, band chips, region
                list) beside or above the inspector, and the stats line.
band bar        One row: one segment per region, coloured and filled with its band glyph;
                one ╱ column between two regions with a gap between them.
ruler           One row of address labels under the band bar: 8 uppercase hex digits, no 0x.
band chip       <glyph> <regions of that band> <share of mapped bytes>%
region row      " <glyph> 0x<start> <size> [<micro-bar>] <symbols> <band>   ↵"
                size: human-readable, binary units (B, KiB, MiB …, one decimal)
                micro-bar: 4 cells, filled in proportion to region size / largest region
                symbols: the number of named tags whose extent overlaps the region
                band: const, low, medium or high/rand
tag extent      From a tag's address, as many bytes as its length (1 when unknown).
inspector       The pane that describes the selected region: Status, Region, Size,
                Band, Symbols (count, then one name per line), Peek.
peek row        <address, 8 hex digits>  <8 bytes as hh, ·· for a byte not in the image>
stats line      " Mapped <mapped> / <span> span (<coverage>%) · <ranges> ranges (<valid>
                valid) · <gaps> gaps · <issues> issues"; compact form when the line is
                narrower than 84 columns:
                "Mapped <mapped> / <span> <coverage>% · <ranges> rng (<valid> ok) ·
                <gaps> gaps · <issues> iss"
memory strip    The one-row band above the Workspace panes: the whole image span cut
                into cells of equal size.
```

---

### Requirements


#### S4.1 · Hex rows (CTX-HEX)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-004.1 | U | The system shall show every hex row in the row format of CTX-HEX. |
| R-TUI-004.2 | U | The system shall show only present rows in the main, A2L and MAC hex views. |
| R-TUI-004.3 | If | If a valid MAC record's address is outside the image, then the system shall add the row that holds it to the main, A2L and MAC hex views. |
| R-TUI-004.4 | If | If an address of a shown row is not in the image, then the system shall show it as blank in both the hex and the text column. |
| R-TUI-004.5 | U | The system shall colour each byte of the hex column by its byte class. |
| R-TUI-004.6 | U | The system shall show image bytes as plain text, never as markup. |
| R-TUI-004.7 | When | When the system writes bytes into the loaded image in place, the system shall show the written bytes in the main, A2L and MAC hex views. |
| R-TUI-004.8 | When | When the system shows the written bytes of R-TUI-004.7, the system shall keep each hex view's shown window. |
| R-TUI-004.9 | When | When the system shows the written bytes of R-TUI-004.7, the system shall keep each hex view's `> ` marker. |

#### S4.2 · Window and paging

| Id | Form | Requirement |
|---|---|---|
| R-TUI-007.1 | U | The system shall show the main hex view one hex page at a time. |
| R-TUI-007.2 | While | While the operator has set no hex page size, the system shall use 200 rows. |
| R-TUI-007.3 | When | When the operator presses `.` on the Workspace, the system shall show the next hex page. |
| R-TUI-007.4 | When | When the operator presses `,` on the Workspace, the system shall show the previous hex page. |
| R-TUI-007.5 | If | If the operator asks for the next hex page while the last one is shown, then the system shall keep the last page. |
| R-TUI-007.6 | If | If the operator asks for the previous hex page while the first one is shown, then the system shall keep the first page. |
| R-TUI-007.7 | If | If the operator presses `,` or `.` on a screen other than the Workspace, then the system shall leave every hex view unchanged. |
| R-TUI-007.8 | U | The system shall count the rows added for MAC records (R-TUI-004.3) in the hex pages of the main view. |
| R-TUI-007.9 | When | When the operator loads a file, the system shall show the first hex page. |
| R-TUI-007.10 | If | If more present rows follow the shown window, then the system shall show the notice line `... window limited to <n> rows ...`. |
| R-TUI-007.11 | If | If the shown window does not start at the first present row, then the system shall show the notice line `... showing from <address> ...`. |
| R-TUI-007.12 | While | While the A2L or MAC hex view has no target, the system shall show it from the first present row. |
| R-TUI-007.13 | If | If no file is loaded, then the system shall show `No file loaded.` in each hex view. |
| R-TUI-007.14 | If | If a loaded file has no present row, then the system shall show `No data available.` in each hex view. |

#### S4.3 · Go to an address

| Id | Form | Requirement |
|---|---|---|
| R-TUI-040.1 | When | When the operator presses `g` on the Workspace, the A2L Explorer or the MAC View, the system shall put the focus in that screen's go-to box. |
| R-TUI-040.2 | When | When the operator presses `Goto` or Enter in a go-to box, the system shall go to the address typed in it. |
| R-TUI-040.3 | U | The system shall read an address input as hexadecimal, with or without a `0x` or `0X` prefix. |
| R-TUI-040.4 | If | If the address is in the image, then the system shall show its target row as R-TUI-018.1 and R-TUI-018.4 place it. |
| R-TUI-040.5 | If | If the address is in the image, then the system shall mark its row with `> `. |
| R-TUI-040.6 | If | If the address is in the image, then the system shall show the status `Goto <address>`. |
| R-TUI-040.7 | If | If the address is not in the image, then the system shall show the status `Address <address> not in loaded file.` |
| R-TUI-040.8 | If | If the address is not in the image, then the system shall leave the hex view's rows unchanged. |
| R-TUI-040.9 | If | If the go-to box is empty, then the system shall show the status `Goto address is empty.` |
| R-TUI-040.10 | If | If the go-to box does not hold an address, then the system shall show the status `Invalid address format.` |
| R-TUI-040.11 | If | If a go-to fails, then the system shall remove the view's `> ` marker. |
| R-TUI-040.12 | When | When a hex view pages, starts a new search, jumps to a new target or loads a file, the system shall remove its `> ` marker. |

#### S4.4 · Search

| Id | Form | Requirement |
|---|---|---|
| R-TUI-017.1 | When | When the operator presses `Find Next` or Enter in a search box, the system shall find the next place where the image holds the search text, ignoring the case of ASCII letters. |
| R-TUI-017.2 | U | The system shall find a search text only inside one range, never across a gap. |
| R-TUI-017.3 | If | If the search text differs from the last search of that view, then the system shall search from the start of the image. |
| R-TUI-017.4 | If | If the search text is the last search of that view, then the system shall search from the byte after its last hit. |
| R-TUI.38 | If | If the view has paged, jumped to another target, or missed since its last hit, then the system shall search from the first shown row. |
| R-TUI-017.5 | U | The system shall keep the search text, last hit and highlight of each hex view apart from the others. |
| R-TUI-017.6 | When | When a search finds the text, the system shall draw the found bytes in the focus colour. |
| R-TUI-017.7 | When | When a search finds the text, the system shall show its row as the target row. |
| R-TUI-017.8 | When | When a search finds the text, the system shall show the status `Found at <address>`. |
| R-TUI-017.9 | If | If the search finds nothing, then the system shall show the status `Search text not found.` |
| R-TUI-017.10 | If | If the search box is empty, then the system shall show the status `Search text is empty.` |
| R-TUI-017.11 | If | If no file is loaded when the operator searches, then the system shall show the status `No file loaded.` |

#### S4.5 · Jumps and marks

Selecting an A2L tag or a MAC record is in S2 (R-A2L.100 … R-A2L.104, R-MAC.54 … R-MAC.56); these rows set where any jump lands.

| Id | Form | Requirement |
|---|---|---|
| R-TUI-018.1 | When | When the main, A2L or MAC hex view jumps to a target row other than its first view row, the system shall show the target row as the second row of the view. |
| R-TUI-018.2 | When | When the main, A2L or MAC hex view jumps to a target, the system shall scroll the view to its first line and its left edge. |
| R-TUI-018.3 | If | If no present row holds the target, then the system shall use the target row of CTX-HEX (the next present row, or the last). |
| R-TUI-018.4 | When | When the main, A2L or MAC hex view jumps to a target row that is its first view row, the system shall show the target row as the first row of the view. |
| R-TUI-009.1 | When | When the operator selects a range in the Workspace section list, the system shall jump the main hex view to the range's start. |
| R-TUI-009.2 | When | When the operator selects a range in the Workspace section list, the system shall show the status `Section at <address>`. |
| R-HEX-MARK.1 | When | When the system shows the main, A2L or MAC hex view, the system shall draw the MAC mark on the byte at each valid MAC record's address. |
| R-HEX-MARK.2 | If | If a byte has both the focus colour and the MAC mark, then the system shall draw it in the focus colour. |
| R-HEX-MARK.3 | When | When the system shows a hex peek, the system shall mark the row that holds the entry's address with `> `. |

#### S4.6 · Layout

| Id | Form | Requirement |
|---|---|---|
| R-TUI.10 | While | While the Workspace is shown, the system shall give the main hex view the whole height of the middle pane. |
| R-WS-HEXROW-001.1 | While | While the Workspace is shown, the system shall show each hex row on one line. |
| R-WS-HEXROW-001.2 | If | If the middle pane is narrower than a hex row, then the system shall let the operator scroll it sideways. |
| R-WS-HEXROW-001.3 | While | While the Workspace is shown, the system shall keep its three panes visible. |
| R-HEX-LAYOUT.1 | If | If the A2L or MAC hex pane is narrower than a hex row, then the system shall let the operator scroll it sideways. |

#### S4.7 · Entropy (CTX-ENTROPY)

| Id | Form | Requirement |
|---|---|---|
| R-ENT.1 | When | When a primary image loads, the system shall compute its entropy windows once. |
| R-ENT.2 | U | The system shall cut the image into entropy windows as CTX-ENTROPY defines them. |
| R-ENT.3 | U | The system shall give each entropy window its entropy and its band. |
| R-ENT.4 | If | If an entropy window has fewer than 64 bytes, then the system shall mark it low confidence. |
| R-ENT.5 | If | If the primary image is unloaded, then the system shall drop its entropy windows. |

#### S4.8 · The Memory Map (CTX-MAP)

**Header, layout, empty states**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-060.1 | When | When the Memory Map shows an image with entropy windows, the system shall show the header `Entropy bands - <regions> region(s), <mapped bytes> mapped`, with the size human-readable. |
| R-TUI-060.2 | U | The system shall build the Memory Map's regions as CTX-MAP defines them. |
| R-TUI-061.4 | While | While the Memory Map panel is at least 86 columns wide, the system shall show the inspector beside the map pane. |
| R-TUI-061.6 | While | While the Memory Map panel is at least 86 columns wide, the system shall make the inspector 44 columns wide. |
| R-TUI-061.5 | While | While the Memory Map panel is less than 86 columns wide, the system shall show the inspector under the map pane. |
| R-TUI-060.3 | If | If no file is loaded, then the system shall show `No file loaded - press Ctrl+L (or 'l') to load a file, or 'p' to load a saved project.` instead of the Memory Map. |
| R-TUI-060.4 | If | If no primary image is loaded and another file is, then the system shall show the header `No S19/HEX image loaded.` |
| R-TUI-060.5 | If | If the primary image has no entropy windows, then the system shall show the header `No entropy detail for this image.` |
| R-MAP-PANE.1 | When | When the Memory Map shows regions, the system shall title the map pane `Memory Map`. |
| R-MAP-PANE.2 | When | When the Memory Map shows regions, the system shall show under the map pane the subtitle `<regions> regions · ░▒▓ k`. |

**Band bar, ruler, chips**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-103B.1 | U | The system shall size the band bar to the width the bar has on screen. |
| R-TUI-103B.2 | U | The system shall give each region at least one column of the band bar. |
| R-TUI-103B.3 | U | The system shall give each gap between two regions exactly one column of the band bar, drawn as `╱`. |
| R-TUI-103B.4 | U | The system shall share the remaining columns among the regions in proportion to their mapped bytes, by largest remainder. |
| R-TUI-103B.5 | U | The system shall keep every band-bar column inside the bar. |
| R-TUI-072.1 | U | The system shall label the ruler at each region start and at the last mapped byte. |
| R-TUI-072.2 | If | If the labels do not fit the ruler, then the system shall keep the first and last label and as many evenly spaced others as fit. |
| R-TUI-072.3 | U | The system shall place each ruler label under the column of the band bar where its address starts. |
| R-TUI-061.1 | When | When the Memory Map shows regions, the system shall show one band chip per band that has regions, in band order. |
| R-TUI-062.9 | When | When the operator clicks a band-bar segment, the system shall act as for a click on its region row. |

**Region list and inspector**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-073.1 | When | When the Memory Map shows regions, the system shall show one region row per region, in address order. |
| R-TUI-073.2 | If | If the map pane leaves fewer than 43 columns for the row, then the system shall leave out the micro-bar. |
| R-TUI-073.3 | U | The system shall count in a region row's symbols the named tags whose extent overlaps the region. |
| R-TUI-073.4 | U | The system shall keep the columns of the region rows aligned for any size and symbol count. |
| R-TUI-062.1 | When | When the operator clicks a region row once, the system shall select the region and show it in the inspector. |
| R-MAP-SEL.1 | While | While a region row is selected, the system shall show the row's band glyph and band colour. |
| R-TUI-062.2 | When | When the operator double-clicks a region row, the system shall open the main hex view at the region's start. |
| R-TUI-062.3 | When | When the operator presses Enter on a region row, the system shall open the main hex view at the region's start. |
| R-TUI-062.4 | When | When the operator presses Down in the region list, the system shall select the next region and show it in the inspector. |
| R-TUI-062.11 | When | When the operator presses Up in the region list, the system shall select the previous region and show it in the inspector. |
| R-TUI-062.5 | If | If the first or last region is selected, then the system shall keep it when the operator moves past it. |
| R-TUI-062.6 | When | When the Memory Map is drawn again, the system shall select the region that starts at the same address as the one selected before, or the first region when there is none. |
| R-TUI-062.7 | When | When the Memory Map is drawn again, the system shall stay on the Memory Map. |
| R-TUI-062.8 | When | When the system opens the main hex view from the Memory Map, the system shall switch to the Workspace and jump to the region's start (S4.5). |
| R-TUI-074.1 | If | If no region is selected, then the system shall show `Click a region to inspect it.` and `Double-click to open in hex.` in the inspector. |
| R-TUI-074.2 | When | When the inspector shows a region, the system shall title it `Inspector — <start address>`. |
| R-TUI-074.3 | When | When the inspector shows a region, the system shall show its Status: `VALID` or `INVALID` from the validity of its range (S1 R-VAL.58). |
| R-TUI-074.4 | When | When the inspector shows a region, the system shall show its first and last address. |
| R-TUI-074.10 | When | When the inspector shows a region, the system shall show its size, human-readable. |
| R-TUI-074.11 | When | When the inspector shows a region, the system shall show its band glyph and name. |
| R-TUI-074.5 | When | When the inspector shows a region, the system shall list the names of the tags whose extent overlaps it, ordered by address then name. |
| R-TUI-074.6 | When | When the inspector shows a region, the system shall show peek rows from the 8-byte boundary at or before the region's start. |
| R-TUI-074.7 | When | When the inspector shows peek rows, the system shall show as many as fit the inspector's height. |
| R-TUI-074.8 | If | If a peek byte is not in the image, then the system shall show it as `··`. |
| R-TUI-074.9 | If | If a symbol name is wider than the inspector, then the system shall cut it and end it with `…`. |

**Stats line, key line**

| Id | Form | Requirement |
|---|---|---|
| R-TUI-041.1 | When | When the Memory Map shows an image, the system shall show the stats line of CTX-MAP, with sizes human-readable. |
| R-TUI-041.2 | If | If the stats line is narrower than 84 columns, then the system shall show its compact form. |
| R-TUI-041.3 | U | The system shall count in the stats line's issues every issue of the issue list (S3). |
| R-TUI-041.4 | U | The system shall keep the Memory Map's stats line in view at every scroll position of the region list. |
| R-TUI-062.10.1 | U | The system shall name in the Memory Map's key line only keys that the Memory Map handles. |
| R-TUI-062.10.2 | U | The system shall name in the Memory Map's inspector subtitle only keys that the Memory Map handles. |
| R-TUI-062.10.3 | U | The system shall name in the Memory Map's row glyphs only keys that the Memory Map handles. |

**Memory strip** (shown on the Workspace)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-067.1 | U | The system shall show at most as many memory-strip cells as the strip has columns. |
| R-TUI-067.5 | U | The system shall make every memory-strip cell cover the same number of addresses. |
| R-TUI-067.6 | U | The system shall start no memory-strip cell beyond the image span. |
| R-TUI-067.2 | When | When the image has entropy windows, the system shall show each strip cell with the glyph and colour of the band that covers most of its bytes. |
| R-TUI-067.3 | If | If a strip cell holds no image byte, then the system shall show it as `╱` in grey. |
| R-TUI-067.4 | If | If the image has no entropy windows, then the system shall show each strip cell as `█` in the colour of its range validity (valid green, invalid red, gap grey). |



<a id="s5"></a>

## S5 · Workspace & file I/O

### Context notes (informative)

#### CTX-WORKAREA · Folders and copies (S5.1 … S5.3)

```text
start folder     The folder the app is started in.
.s19tool/        <start folder>/.s19tool: the app's own folder.
work area        .s19tool/workarea/. It holds:
  temp/          copies of the files the operator loads
  patches/       change documents and check files when no project is open (S8, S9)
  <project>/     one folder per project (S11)
log folder       .s19tool/logs/ (beside the work area, not in it).
copy             A file the system writes into temp/ from a file outside the work area.
placement        A file the system writes into a folder of the work area: a copy into
                 temp/, a file saved into a project (S11), a save-back (S8), an
                 export (S17).
destination      The folder a placement writes into.
same content     Two files with the same size and the same SHA-256.
numbered name    <stem>_<N><suffix>, N one or more digits (for fw.s19: fw_1.s19,
                 fw_2.s19 …).
name match       Two names are equal; on Windows, equal ignoring case.
reuse candidate  A file of the destination whose name matches the file's name or one
                 of its numbered names, and that is a regular file.
copy limit       256 MiB (268,435,456 bytes).
link             A symbolic link, a junction or another reparse point.
```

#### CTX-FILES · File kinds and loading (S5.3, S5.4)

```text
file kind        By extension, ignoring case:
  S19            .s19 .srec
  Intel HEX      .hex .ihex
  MAC            .mac
  A2L            .a2l
data file        An S19, Intel HEX or MAC file.
primary          The S19 or Intel HEX file of the session (one at a time).
companion        The A2L file and the MAC file of the session (one of each at a time).
path input       What the operator types in the load box. Whitespace around it and
                 double quotes are removed; a leading ~ is the home folder.
work-area pick   A pick of a Workarea Files row, or of a work-area row in the Load
                 dialog (S7 R-LOADDLG.27, .61).
painted name     A file name as shown: every character of Unicode category Cc, Cf,
                 Zl or Zp removed, an unpaired surrogate shown as U+FFFD; a result
                 over 120 characters becomes its first 119 characters and "…".
                 In a status text below, <name> is the painted name.
load status      The status line after a load:
  Loaded <name> with integrity notices: <codes>      (any integrity notice, S1)
  Loaded <name> (<S19|HEX>+MAC: <MAC file name>)     (primary + MAC)
  Loaded <name> (<S19|HEX> only)                     (primary, no MAC)
  Loaded <name> (MAC only)                           (MAC, no primary)
load outcome     Loaded <name>
file-load steps  The long action of a file load (S6 CTX-BUSY): label "Loading <name>";
                 steps "Copy into the work area", "Parse", "Install".
session action   As S6 CTX-BUSY.
```

#### CTX-WORKSPACE · The Workspace screen (S5.6 … S5.8)

```text
Workspace        Header ("Workspace" and a ? chip), the memory strip (S4), the loaded
                 panel, and three panes:
  left           "Workspace" — Load project (p) button, Workarea Files list,
                 Data Sections list
  middle         "Hex View" — search and go-to boxes, the main hex view (S4)
  right          "Context" — Coverage Stats, then the A2L summary (S2)
section row      Three lines:
                 <validity glyph> 0x<start>
                 – 0x<last>  <size, human-readable, 9 wide> <band glyph>
                 <8-cell micro-bar: size / largest range>
MAC row          MAC out-of-range
                 @ 0x<address>
stats pane       Coverage: <coverage, 2 decimals>%   (— when there is no range)
                 Ranges: <ranges>
                 Errors: <ERROR issues>
                 Warnings: <WARNING issues>
                 Loader <N> err · ⚠<K> OOO · Entry <address or —>
                   N: line diagnostics + integrity notices of the primary (S1)
                   K: out-of-order records (S19; 0 for Intel HEX)
                   Entry: address of the first S7/S8/S9 record; — for Intel HEX or
                          when there is none
loaded panel     Title "Loaded"; rows PROJ, <S19|HEX>, MAC, A2L, then "unload all [U]".
  PROJ           (none) · <project> · <project>:<variant> (<i>/<N>)
  primary slot   <file name>  <mapped bytes, human-readable> · <ranges> rng
  MAC slot       <file name>  <n> record(s)
  A2L slot       <file name>  <n> tag(s)
  empty slot     (none), dim, no button
empty state      No file loaded - press Ctrl+L (or 'l') to load a file, or 'p' to load a
                 saved project.
```

---

### Requirements


#### S5.1 · The work area (CTX-WORKAREA)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-001.1 | When | When the system starts, the system shall create the work area under the start folder if it does not exist. |
| R-TUI-001.2 | When | When the system starts, the system shall create `workarea/temp/` if it does not exist. |
| R-TUI-001.3 | When | When the system starts, the system shall create `workarea/patches/` if it does not exist. |
| R-TUI-001.4 | When | When the system starts, the system shall create the log folder if it does not exist. |
| R-TUI-001.5 | If | If the system cannot create one of these folders, then the system shall print an error that names the folder and stop with a non-zero exit status. |

#### S5.2 · Copies

| Id | Form | Requirement |
|---|---|---|
| R-TUI-002.1 | When | When the operator loads a file from outside the work area, the system shall copy it into `temp/` before reading it. |
| R-TUI-002.2 | When | When the operator loads a file that is already in the work area, the system shall read it where it is. |
| R-TUI-006.1 | If | If the destination holds a reuse candidate with the same content, then the system shall use that file and write nothing. |
| R-TUI-006.2 | If | If the file's name is taken in the destination by a different content, then the system shall name the new file with the lowest free numbered name. |
| R-TUI.11 | U | The system shall keep every copy in `temp/` until the operator deletes it. |
| R-TUI-002.3 | If | If the file to copy is a link, then the system shall refuse it with the reason `Refusing to copy: source is a symbolic link or reparse point: <path>`. |
| R-TUI-002.4 | If | If the file to copy is larger than the copy limit, then the system shall refuse it with the reason `Refusing to copy: source size <n> bytes exceeds cap <limit> bytes: <path>`. |
| R-TUI-002.5 | If | If a copy would be written outside the work area, then the system shall refuse it with the reason `Refusing to place: destination is not contained inside <work area>: <path>`, where `<work area>` is the work-area folder's path. |
| R-TUI-002.6 | If | If the target file stays locked after 5 attempts within 1 second, then the system shall refuse the copy with the reason `Not saved: <name> in <folder> is still locked after 5 retries, another program may hold it — close it and retry. Nothing written.` |
| R-TUI-002.7 | If | If the system refuses to copy an S19, Intel HEX or MAC file, then the system shall show the status `Cannot load file: <reason>`. |
| R-TUI-002.8 | If | If the system refuses to copy an A2L file, then the system shall show the status `Cannot load A2L: <reason>`. |

#### (from batch-100 HLR-163) Reuse rules and the destination guard

| Id | Form | Requirement |
|---|---|---|
| R-TUI-006.3 | If | If a file of the destination with the same content is empty, then the system shall not reuse it. |
| R-TUI-006.4 | If | If a file of the destination with the same content is a link, then the system shall not reuse it. |
| R-TUI-006.5 | If | If more than one reuse candidate has the same content, then the system shall reuse the one under the file's own name, else the one with the lowest number. |
| R-TUI-002.9 | If | If the destination, or a folder on its path inside the work area, is a link, then the system shall refuse the placement with the reason `Refusing to place: destination traverses a symbolic link or reparse point: <path>`. |

#### S5.3 · Path input and file kinds (CTX-FILES)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-005.1 | U | The system shall take a file's kind from its extension, ignoring case. |
| R-TUI-005.2 | When | When the operator submits a path input, the system shall remove the whitespace around it. |
| R-TUI-005.9 | When | When the operator submits a path input, the system shall remove its double quotes. |
| R-TUI-005.3 | When | When a path input starts with `~`, the system shall read `~` as the operator's home folder. |
| R-TUI-005.4 | If | If a relative path input does not name an existing file from the current folder, then the system shall look for it under the start folder. |
| R-TUI-005.5 | U | The system shall not look for a path input in any parent folder of the start folder. |
| R-TUI-005.6 | If | If the file of a load can no longer be found when the load starts, then the system shall show the status `File not found: <path>`. |

R-TUI-005.7 and .8 (status for a typed folder or an unsupported typed path) are retired here: since batch-100 every typed path gets a class in the Load dialog before any load (S7 R-TUI-043.14 … .24, R-LOADDLG.71 … .77; D5-42).

#### S5.4 · Loading

| Id | Form | Requirement |
|---|---|---|
| R-TUI-012L.1 | When | When the operator loads a primary, the system shall replace the session's primary with it. |
| R-TUI-012L.2 | When | When the operator loads a primary, the system shall keep the session's A2L and MAC. |
| R-TUI-012L.3 | When | When the operator loads a MAC file, the system shall replace the session's MAC with it. |
| R-TUI-012L.4 | When | When the operator loads a MAC file, the system shall keep the session's primary and A2L. |
| R-TUI-012L.5 | U | The system shall keep the screen responsive while it parses an S19, Intel HEX or MAC file. |
| R-TUI-012L.6 | When | When the system copies and parses an S19, Intel HEX or MAC file, the system shall show the progress (S6 CTX-BUSY, R-PROGRESS-LINE.1 … .11) with the file-load steps of CTX-FILES. |
| R-TUI-012L.8 | When | When a load ends, the system shall show the load status of CTX-FILES for the file just loaded. |
| R-TUI-012L.12 | When | When a file load ends, the system shall show the status `Loaded <name>` after the load status. |
| R-TUI-012L.9 | If | If parsing a file fails, then the system shall show the status `Load failed: <reason>`. |
| R-TUI-012L.10 | If | If copying or parsing an A2L file fails for a reason other than a refused copy, then the system shall show the status `File NOT loaded: '<name>' could not be read — check that the file can be opened, then load again.` |
| R-TUI-012L.11 | If | If copying or parsing an A2L file fails, then the system shall keep the A2L that was loaded before. |

R-TUI-012L.7 (a load requested while another runs) is retired here: S6 R-BUSY-REFUSE.1 and .6 state the refusal and that no load question opens (D5-40).

#### S5.5 · Files list, open folder, log

| Id | Form | Requirement |
|---|---|---|
| R-WS-FILES.1 | When | When the system shows the Workarea Files list, the system shall list the regular files directly in `temp/` whose kind is in CTX-FILES, ordered by name ignoring case. |
| R-WS-FILES.2 | When | When the system starts, ends a load or the operator presses `r`, the system shall refresh the Workarea Files list. |
| R-WS-FILES.3 | When | When the operator selects a row in the Workarea Files list, the system shall load the file whose on-disk name the row holds. |
| R-WS-FILES.4 | If | If the selected file no longer exists, then the system shall show the status `File NOT loaded: '<name>' not found — pick another file.` |
| R-WS-FILES.5 | U | The system shall show file names in the Workarea Files list as plain text, never as markup. |
| R-TUI-008.1 | When | When the operator presses `o`, the system shall open the work area in the system's file manager. |
| R-TUI-008.2 | When | When the system has opened the work area, the system shall show the status `Opened workarea: <path>`. |
| R-TUI-008.3 | If | If the file manager cannot be started, then the system shall show the status `Failed to open workarea: <reason>`. |
| R-TUI-008.4 | If | If the work area is not a real folder inside `.s19tool/`, then the system shall refuse to open it with the status `Refused to open workarea: not a real folder inside <root>/`. |
| R-TUI-015.1 | U | The system shall write its log to `.s19tool/logs/s19tui.log`. |
| R-TUI-015.2 | If | If the log file reaches 5 MiB, then the system shall start a new log file. |
| R-TUI-015.3 | U | The system shall keep one previous log file. |
| R-TUI-015.4 | When | When a load ends, the system shall write the log line `Load summary: file_type=<kind> path=<path> addresses=<n> range_count=<n> range_bytes=<n> errors=<n>`. |

R-WS-FILES.6 (list the loadable files written at the work-area root, `splits/`, `crc/`) is retired: batch-100 keeps the list to `temp/` (D5-43).

#### (from batch-100 HLR-172b) Workarea Files names and picks

| Id | Form | Requirement |
|---|---|---|
| R-WS-FILES.7 | If | If an entry of `temp/` is a link, then the system shall leave it out of the Workarea Files list. |
| R-WS-FILES.8 | If | If the name of a file in `temp/` ends in a dot or a space, then the system shall leave the file out of the Workarea Files list. |
| R-WS-FILES.9 | If | If `temp/` is missing, is a link or cannot be listed, then the system shall show an empty Workarea Files list. |
| R-WS-FILES.10 | U | The system shall show each file name of the Workarea Files list as its painted name. |
| R-WS-FILES.11 | If | If the picked file no longer exists, then the system shall not ask the load question. |
| R-WS-FILES.12 | If | If a work-area pick is not a regular file when the load runs, then the system shall refuse the load with the status `File NOT loaded: '<name>' is not a regular file — pick another file.` |
| R-WS-FILES.13 | If | If a work-area pick is larger than the copy limit when the load runs, then the system shall refuse the load with the status `File NOT loaded: '<name>' is too large to open — load a smaller file.` |
| R-WS-FILES.14 | When | When the operator makes a work-area pick while a project is open, the system shall leave the project unchanged. |
| R-WS-FILES.15 | If | If a work-area pick of an A2L file fails, then the system shall keep the rows and the cursor of the Workarea Files list. |

The busy refusal of a work-area pick, `U` and the Loaded panel's unload is S6's (R-BUSY-REFUSE.1, .6; CTX-BUSY refused list).

#### S5.6 · The Workspace screen (CTX-WORKSPACE)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-029.1 | While | While the Workspace is shown at 120 columns or more, the system shall make the left pane 22 columns wide. |
| R-TUI-029.6 | While | While the Workspace is shown at 120 columns or more, the system shall make the right pane 40 columns wide. |
| R-TUI-029.2 | While | While the Workspace is shown at less than 120 columns, the system shall make the left pane 24 % of the width. |
| R-TUI-029.7 | While | While the Workspace is shown at less than 120 columns, the system shall make the right pane 30 % of the width. |
| R-TUI-029.3 | While | While the Workspace is shown, the system shall give the middle pane the rest of the width. |
| R-TUI-029.8 | While | While a file is loaded, the system shall give the Workarea Files list half of the free height of the Workspace's left pane, at least one row. |
| R-TUI-029.4 | If | If no file is loaded, then the system shall show the empty state on the Workspace, Issues, Memory Map and Checks screens. |
| R-TUI-066.1 | When | When the system shows the primary's ranges, the system shall show one section row per range, in address order. |
| R-TUI-066.2 | When | When the system shows a section row, the system shall colour it green for a valid range and red for an invalid one. |
| R-TUI-066.3 | When | When the system shows a section row, the system shall show a validity glyph that matches the range's validity. |
| R-TUI-066.4 | If | If the primary has more than 200 ranges, then the system shall show the first 200 and the row `... <n> more ranges (see log) ...`. |
| R-TUI-066.5 | When | When a valid MAC record's address is outside the primary image, the system shall add a MAC row for it after the section rows, in address order. |
| R-TUI-066.6 | If | If there are more than 50 MAC rows, then the system shall show the first 50 and the row `... <n> more MAC out-of-range (see Issues panel) ...`. |
| R-TUI-066.7 | When | When the operator selects a MAC row, the system shall jump the main hex view to its address. |
| R-TUI-066.8 | When | When a primary is loaded, the system shall show the stats pane of CTX-WORKSPACE. |
| R-TUI-066.9 | If | If no file is loaded, then the system shall show the stats pane with `Coverage: —` and zero counts. |
| R-TUI-066.11 | If | If no file is loaded, then the system shall leave out the loader line. |
| R-TUI-066.10 | When | When the issue list changes, the system shall update the stats pane's error and warning counts. |

R-TUI-029.5 (keep the left pane visible with no file loaded) is retired: the Load dialog lists the work-area files in the empty state (D5-44).

#### S5.7 · The loaded panel and unloading

| Id | Form | Requirement |
|---|---|---|
| R-WS-LOADED.1 | U | The system shall show the loaded panel of CTX-WORKSPACE above the Workspace panes. |
| R-WS-LOADED.2 | U | The system shall label the primary slot `S19` or `HEX` after the primary's kind. |
| R-WS-LOADED.3 | While | While an A2L file is loaded, the system shall show its A2L slot, with or without a primary. |
| R-WS-LOADED.4 | While | While a slot holds a file, the system shall show a `[u]` button on it. |
| R-WS-LOADED.5 | When | When the operator presses `[u]` on a slot, the system shall unload that slot's file. |
| R-WS-LOADED.6 | When | When the operator presses `U` or `[U]`, the system shall unload the primary, the A2L and the MAC. |
| R-WS-LOADED.7 | When | When the system unloads the primary, the system shall keep the A2L and the MAC loaded. |
| R-WS-LOADED.8 | When | When the system unloads the primary, the system shall drop the primary's image, ranges and entropy windows. |
| R-WS-LOADED.16 | When | When the system unloads the primary, the system shall drop the primary's line diagnostics and integrity notices. |
| R-WS-LOADED.9 | When | When the system unloads the MAC, the system shall keep the primary and the A2L loaded. |
| R-WS-LOADED.10 | When | When the system unloads the A2L, the system shall keep the primary and the MAC loaded. |
| R-WS-LOADED.11 | When | When the system unloads files, the system shall keep the open project. |
| R-WS-LOADED.12 | When | When the system unloads files, the system shall keep their copies in `temp/`. |
| R-WS-LOADED.13 | When | When the system unloads files, the system shall show the status `Unloaded primary image.`, `Unloaded MAC.`, `Unloaded A2L.` or `Unloaded all artifacts.` |
| R-WS-LOADED.14 | If | If nothing is loaded when the operator asks to unload, then the system shall show the status `Nothing to unload.` |
| R-WS-LOADED.15 | U | The system shall show file names in the status line and the loaded panel without control characters. |
| R-WS-LOADED.17 | U | The system shall show file names in the status line and the loaded panel as plain text, never as markup. |
| R-WS-LOADED.18 | When | When the system unloads files, the system shall show its unload status of R-WS-LOADED.13 as the file status. |
| R-WS-LOADED.19 | While | While no S19 or HEX image is loaded, the system shall write no S19 or HEX file at the top level of a project the operator saves. |
| R-WS-LOADED.20 | While | While a MAC file is loaded, no S19 or HEX image is loaded and no project is open, the system shall title the load question `Replace <MAC file name>?`. |

#### S5.8 · Open-folder chips (CTX-CHIPS; from S0 HLR-139, LLR-139.x, LLR-148.x)

```text
CTX-CHIPS  Open-folder chips
  chip           A 📂 button in a window header that opens one folder in the
                 system file manager (explorer on Windows, open on macOS,
                 xdg-open elsewhere).
  chip target    Patch Editor:   <project>/patches/, else workarea/patches/
                 Checks:         <project>/checks/,  else workarea/patches/
                 CRC Designer:   <project>/templates/, else .s19tool/templates/
                 Reports:        <project>/reports/;  none with no project
                 Flow Builder:   <project>/flows/;    none with no project
                 Flow Execution: the project folder;  none with no project
  chip folder    The last name of the chip target; with no target, the name
                 the table above gives (patches, checks, templates, reports,
                 flows).
  chip root      The project folder; with no project, .s19tool/.
```

| Id | Form | Requirement |
|---|---|---|
| R-CHIP-001.1 | U | The system shall label each chip other than the Flow Execution chip `📂 Open <chip folder>/`. |
| R-CHIP-001.2 | U | The system shall label the Flow Execution chip `📂 Open session`. |
| R-CHIP-001.3 | When | When the operator presses an enabled chip, the system shall open its chip target in the system file manager. |
| R-CHIP-001.4 | While | While a chip has no chip target, the system shall show the chip disabled. |
| R-CHIP-001.5 | When | When a chip becomes disabled, the system shall show the status `<label>: no active project — load a project first.` |
| R-CHIP-001.6 | While | While a project is open and the target of a chip other than the Flow Execution chip does not exist, the system shall show the chip dimmed with the tooltip `folder does not exist yet`. |
| R-CHIP-001.12 | While | While no project is open and a chip's target does not exist, the system shall show the chip dimmed with the tooltip `no project — files are in the common folders`. |
| R-CHIP-001.13 | While | While the Flow Execution chip's target does not exist, the system shall show the chip dimmed with the tooltip `project folder is missing`. |
| R-CHIP-001.14 | While | While a chip has no chip target, the system shall show the tooltip `no project — files are in the common folders` on the disabled chip. |
| R-CHIP-001.7 | When | When the operator presses a chip other than the Flow Execution chip whose chip target does not exist, the system shall create the chip target before opening it. |
| R-CHIP-001.8 | If | If the system cannot create a chip target, then the system shall show the status `Failed to create folder: <reason>`. |
| R-CHIP-001.9 | If | If a chip target is not a folder, has a link on its path, or resolves outside the chip root, then the system shall refuse to open it with the status `Refused to open <target>: not a real folder inside <chip root name>/`. |
| R-CHIP-001.10 | When | When the system opens a chip target, the system shall show the status `Opened folder: <path>`. |
| R-CHIP-001.11 | If | If the system file manager cannot be started, then the system shall show the status `Failed to open folder: <reason>`. |

#### S5.9 · Recent sources (CTX-RECENT; from batch-100 HLR-172)

```text
CTX-RECENT  Recent sources
  recent-sources store  The file <LOCALAPPDATA>\s19_app\recent_sources.json: one per
                        user, in the local (not roaming) profile, outside every work
                        area and every start folder.
  store folder          <LOCALAPPDATA>\s19_app
  usable LOCALAPPDATA   The variable is set, starts with a drive letter, a colon and
                        \ or /, and names a folder that exists.
  store format          JSON {"schema_version": 1, "sources": [{"path": <absolute
                        path>, "kind": <kind>}, ...]}, newest first, ASCII only.
  kind                  s19 (.s19 .srec), hex (.hex .ihex), mac (.mac), a2l (.a2l);
                        the suffix compared ignoring case.
  absolute path         The source path made absolute by text only: . and .. folded,
                        no link followed, the drive letter as typed (a mapped network
                        drive keeps its letter).
  same source           Two absolute paths that are equal (on Windows, ignoring case).
  accepted entry        An object with a text "path" and a text "kind", where the path
                        starts with a drive letter, a colon and \ or /,
                        holds no control character (U+0000-U+001F, U+007F-U+009F),
                        holds none of < > : " | ? * after its first two characters,
                        holds no character of Unicode category Cf, Zl, Zp or Cs,
                        has no component that is a device name (S11 CTX-SAVE),
                        and the kind is the kind of the path's suffix.
  store problem         too large, or could not be read (the Load dialog shows it, S7).
```

| Id | Form | Requirement |
|---|---|---|
| R-RECENT-001.1 | U | The system shall keep each user's recent sources in the recent-sources store. |
| R-RECENT-001.2 | When | When a load copies a data file from outside the work area into `temp/`, the system shall record the file's absolute path and kind first in the recent-sources store. |
| R-RECENT-001.19 | When | When an A2L file from outside the work area has been copied and parsed, the system shall record the file's absolute path and kind first in the recent-sources store. |
| R-RECENT-001.20 | If | If copying or parsing an A2L file fails, then the system shall leave the recent-sources store unchanged. |
| R-RECENT-001.3 | U | The system shall record the absolute path of a source without following links. |
| R-RECENT-001.4 | When | When the system records a source that is already in the store, the system shall keep one entry for it, in first place. |
| R-RECENT-001.5 | U | The system shall keep at most 20 entries in the recent-sources store, dropping the oldest first. |
| R-RECENT-001.6 | U | The system shall keep the store file at most 65,536 bytes long, dropping the oldest entries first. |
| R-RECENT-001.7 | If | If the new entry alone would make the store file longer than 65,536 bytes, then the system shall leave the store unchanged. |
| R-RECENT-001.8 | When | When the system writes the store, the system shall carry over only the existing entries that are accepted entries. |
| R-RECENT-001.9 | When | When the system writes the store, the system shall replace the previous store file in one step. |
| R-RECENT-001.10 | If | If a load fails before its copy into `temp/` completes, then the system shall leave the store unchanged. |
| R-RECENT-001.11 | If | If the source lies inside the work area, then the system shall not record it. |
| R-RECENT-001.12 | If | If the path input was found only under the start folder or a repository root (R-TUI-005.4, .5), then the system shall not record the source. |
| R-RECENT-001.13 | If | If the absolute path of the source would not be an accepted entry, then the system shall not record it. |
| R-RECENT-001.14 | If | If `LOCALAPPDATA` is not usable, then the system shall write no store file. |
| R-RECENT-001.15 | If | If the store folder is a link, then the system shall not write the store. |
| R-RECENT-001.16 | If | If the store has the store problem `could not be read` when the system records a source, then the system shall leave the store unchanged. |
| R-RECENT-001.17 | If | If writing the store fails, then the system shall leave the store unchanged. |
| R-RECENT-001.18 | If | If the system does not record a source, then the system shall complete the load with no status about the store. |
| R-RECENT-002.1 | When | When the system reads the store, the system shall take at most the first 20 accepted entries, in stored order. |
| R-RECENT-002.2 | If | If a store entry is not an accepted entry, then the system shall drop it. |
| R-RECENT-002.3 | If | If the store file is larger than 65,536 bytes, then the system shall read the store as empty with the store problem `too large`. |
| R-RECENT-002.4 | If | If the store file or the store folder is a link, or the store file cannot be opened or read, then the system shall read the store as empty with the store problem `could not be read`. |
| R-RECENT-002.5 | If | If the store file is not a JSON object holding `schema_version` 1 and a `sources` list, then the system shall read the store as empty with no store problem. |
| R-RECENT-002.6 | If | If the store file does not exist or `LOCALAPPDATA` is not usable, then the system shall read the store as empty with no store problem. |
| R-RECENT-002.7 | U | The system shall read any store file content without stopping on an error. |
| R-RECENT-002.8 | When | When the system reads the store, the system shall write no file. |
| R-RECENT-002.9 | When | When the system reads the store, the system shall write no store entry to the log. |
| R-RECENT-003.1 | U | The system shall not copy an entry of the recent-sources store into any file under the start folder. |

The Load dialog's Recent section, its store-problem line and a refused recent row (which keeps its entry, R-LOADDLG.81) are S7's.

#### S5.10 · The load question (CTX-LOADQ; from batch-100 HLR-174, HLR-174a, HLR-174b, HLR-174c, HLR-174d)

```text
CTX-LOADQ  The load question
  load route         A request that loads into the session: the Load dialog (a typed
                     path, a recent source, a project row, a work-area row; S7
                     R-LOADDLG.60 … .62, R-TUI-043.2, .15), a
                     Workarea Files pick, a variant switch (v, and the v of the
                     Load-result panel, S11).
  load kind          image replacement   an S19 or Intel HEX file, or a variant
                     attach              a MAC or A2L file
                     project load        a project
  unsaved image      The loaded image holds a byte other than the byte last loaded,
                     saved by Save project (S11) or saved back (S8).
  unsaved entries    The Patch Editor's dirty flag is set (S10 CTX-PE-DOC; when Save
                     project clears it: S10 R-PE.38, R-PE-039.1 … .4).
  unsaved flow       The Flow Builder holds edits not yet saved (S16).
  unsaved work       For an image replacement: an unsaved image. For a project load:
                     an unsaved image, unsaved entries or an unsaved flow. For an
                     attach: none.
  load question      A dialog, top to bottom:
    title            Replace <current>?
                       <current>: the open project's name; else the loaded image's
                       file name; else "the current session".
    body             There are unsaved changes in <items>. Load <target> anyway?
                       <items>: the unsaved work, in the order image, entries, flow,
                       as "A", "A and B" or "A, B and C".
                       image: the loaded image's file name. entries: "Patch Editor
                       entries". flow: "flow <flow name>".
                       <target>: "project <name>" for a project load; else the
                       file name of the requested file.
    buttons          Replace (y)   Cancel (n)
  answer             replace or cancel.
  Every <name> in the question is a painted name (CTX-FILES).
```

| Id | Form | Requirement |
|---|---|---|
| R-LOADQ-001.1 | When | When a load route requests an image replacement while the loaded image is unsaved, the system shall ask the load question before the session changes. |
| R-LOADQ-001.2 | When | When a load route requests an image replacement while the loaded image is not unsaved, the system shall load without the load question. |
| R-LOADQ-001.3 | When | When a load route requests an attach, the system shall attach the file without the load question. |
| R-LOADQ-001.4 | When | When a load route requests a project load while the loaded image is unsaved, the Patch Editor holds unsaved entries or the Flow Builder holds an unsaved flow, the system shall ask the load question before the session changes. |
| R-LOADQ-001.5 | When | When a load route requests a project load while there is no unsaved work, the system shall load without the load question. |
| R-LOADQ-001.6 | U | The system shall ask the load question at most once per load request. |
| R-LOADQ-002.1 | When | When the operator makes a work-area pick, the system shall take the load kind from the file's suffix. |
| R-LOADQ-002.2 | When | When the operator loads a typed path or a recent source, the system shall take the load kind from the suffix of the file the path resolves to. |
| R-LOADQ-002.3 | If | If a typed path or a recent source ends in a MAC suffix and resolves to a file with another suffix, then the system shall treat the load as an image replacement. |
| R-LOADQ-003.1 | When | When the operator answers the load question with replace, the system shall run the load that asked. |
| R-LOADQ-003.2 | When | When the operator cancels the load question, the system shall leave the session and the unsaved work unchanged. |
| R-LOADQ-003.3 | When | When the operator cancels the load question, the system shall show no status. |
| R-LOADQ-003.4 | If | If the operator cancels the load question of a variant switch, then the system shall not apply that variant to a later load. |
| R-LOADQ-003.5 | If | If a project load the operator confirmed is refused before the project opens, then the system shall keep the unsaved work. |
| R-LOADQ-004.1 | When | When the load question opens, the system shall put the focus on `Cancel (n)`. |
| R-LOADQ-004.2 | When | When the operator presses `y` in the load question, the system shall answer replace. |
| R-LOADQ-004.3 | When | When the operator presses `n` or `escape` in the load question, the system shall answer cancel. |
| R-LOADQ-004.4 | When | When the operator presses `enter` in the load question, the system shall give the answer of the focused button. |
| R-LOADQ-004.5 | When | When the operator clicks a button of the load question, the system shall give that button's answer. |
| R-LOADQ-004.6 | If | If the operator presses a key other than `y`, `n`, `escape`, `enter`, `tab`, `shift+tab` or a priority key while the load question is open, then the system shall keep the question open with the session unchanged. |
| R-LOADQ-004.7 | If | If the operator presses `ctrl+l`, `ctrl+s`, `ctrl+k` or `ctrl+d` while the load question is open, then the system shall ignore the key. |
| R-LOADQ-004.8 | If | If a second answer reaches the load question after the first, then the system shall ignore the second answer. |
| R-LOADQ-005.1 | U | The system shall title the load question `Replace <current>?`. |
| R-LOADQ-005.2 | U | The system shall show the body `There are unsaved changes in <items>. Load <target> anyway?` in the load question. |
| R-LOADQ-005.3 | U | The system shall name in `<items>` every kind of unsaved work that made the system ask. |
| R-LOADQ-005.4 | U | The system shall show the load question with the two buttons `Replace (y)` and `Cancel (n)` and no other button or text box. |
| R-LOADQ-005.5 | U | The system shall show every name in the load question as its painted name, never as markup. |
| R-LOADQ-006.1 | U | The system shall show the title of the load question above its body, and the body above the buttons. |
| R-LOADQ-006.2 | U | The system shall show the buttons of the load question on one right-aligned row, `Replace (y)` first. |
| R-LOADQ-006.3 | While | While the load question is shown at 99 columns or more, the system shall keep its body and both buttons fully on screen. |
| R-LOADQ-006.4 | U | The system shall give the confirm accent of the load question to `Cancel (n)`. |



<a id="s6"></a>

## S6 · TUI shell, navigation & layout

### Context notes (informative)

#### CTX-SHELL · The frame, the rail and the status bar (S6.1 … S6.5)

```text
window          One of the twelve rail windows below, or Split / Join / Export.
                One window is shown at a time.
frame           Top to bottom, the same on every window:
  header        The title "Hex Edit Tool".
  palette       The command palette, hidden until Ctrl+K (S6.4).
  settings menu The viewer settings menu, hidden until "Viewer settings" (S6.7).
  rail, window  The rail on the left, the shown window on the right.
  status bar    The status line, the progress bar, the message lines.
  key bar       Two rows of keys (S7, CTX-KEYBAR).
rail            One item per rail window, in this order:
  pos  key  glyph  label            owner of the window
   1    1    ◫     Workspace         S5
   2    2    ≡     A2L Explorer      S2
   3    3    ◉     MAC View          S2
   4    4    ▤     Memory Map        S4
   5    5    !     Issues Report     S3
   6    6    ✎     Patch Editor      S10
   7    =    ✔     Check Editor      S9
   8    7    ⏚     A2B Diff          S14
   9    8    ✦     Flow Builder      S16
  10    ]    ▶     Flow Execution    S16
  11    9    ☑     Checks            S9
  12    0    ⊕     CRC Designer      S13
  Split / Join / Export (S17) has no rail item and no key; the palette opens it.
active item     The rail item of the shown window, in the accent colour.
rail key        The key of a rail item.
wide, narrow    Wide: the terminal is 120 columns or more. Narrow: less than 120.
focus target    The widget a window gives the focus to:
  Workspace         Workarea Files list      Patch Editor     the editor panel
  A2L Explorer      tag table after a load   Check Editor     the editor panel
                    or an unload; the ? chip
                    (window_help_a2l) after
                    a window switch
  MAC View          record table after a     A2B Diff         Compare button
                    load or an unload;
                    mac_page_prev_button
                    after a window switch
  Memory Map        map panel (then the      Flow Builder     the builder panel
                    selected region row)     Flow Execution   the execution panel
  Issues Report     grouped issue list       Checks           grouped check list
  CRC Designer      the designer panel       Split/Join/Export  the range table
                Each focus target takes the focus and is not a text box.
load completes  A file, A2L or project load installs what it read.
load cancelled  The operator closes the Load dialog without a choice, or answers the
                load question with Cancel (S5, S7).
frame widget    A widget of the frame outside the windows: a rail item, the palette
                filter.
shown widget    A widget that is displayed, together with every widget that holds it, up to
                its window.
text box        A single-line or multi-line box the operator types in.
status bar      Three parts:
  status line   Left: the status text. Right: the context line.
  status text   While a long action runs: the progress line of the shown action
                (CTX-BUSY). Otherwise: the file status.
  file status   The last file status the system set (a load's load status, S5
                CTX-FILES; an unload's unload status, S5 R-WS-LOADED.13; a project
                load's project line, S11). "Ready." until the first.
  progress bar  0 to 100 %, with the percentage beside it (bar value: CTX-BUSY).
  message lines The 4 newest messages, the newest at the bottom. "Show the status
                <text>", in every chapter, means: add <text> as the newest message.
context line    <project>, two spaces, a vertical bar, two spaces, <A2L file name>.
  <project>     "(none)"; or the project name; or "<project>:<variant> (<i>/<N>)"
                while the open project holds N > 1 variants and <variant> is the i-th.
                Open project, variant, variant order: S11 CTX-PROJECT.
  <A2L name>    The loaded A2L file name, or "(none)".
context fit     B = floor((terminal width - 4) x 0.7) - 5 columns.
                Both names fit in B: both are shown whole.
                Otherwise P = floor(B / 2). If the project fits in P, it is whole and
                the A2L gets the rest of B; else if the A2L fits in B - P, it is
                whole and the project gets the rest; else the project gets P and
                the A2L gets B - P. A shortened name ends with "…".
                Widths count terminal columns (a CJK character is 2).
state of a window  An arrangement of a window that the operator reaches through its
                keys and controls: a tab chosen, a kind chip pressed, a list opened, a
                notice shown, a lane waiting.
```

#### CTX-KEYS · The global keys (S6.3)

Keys a window adds for itself are in CTX-KEYBAR (S7) and in the window's own chapter.

```text
key            label in palette       acts on                          chapter
Ctrl+K         Palette                every window                     S6
Ctrl+D         Density                every window                     S6
Ctrl+L, l      Load                   every window                     S5, S7
Ctrl+S, s      Save project           every window                     S11
/              Find                   Workspace, A2L Explorer, MAC View S6, S4
g              Go-to                  Workspace, A2L Explorer, MAC View S4
q, Ctrl+Q      Quit                   every window                     S6
?              Help                   every window                     S6, S7
rail keys      (window label)         every window                     S6
U              Unload all             every window                     S5
r              Refresh workarea       every window                     S5
o              Open workarea          every window                     S5
p              Projects               every window                     S11
v              Select variant         every window                     S11
j              Dump A2L JSON          every window                     S2
d              Describe tag           A2L Explorer                     S2
t              View reports           every window                     S12
x              Operations             every window                     S13
k              Legend                 every window                     S3
b              Before/After report    every window                     S14
+ , -          Page+ , Page-          A2L Explorer, MAC View           S2
, (comma) , .  Hex- , Hex+            Workspace                        S4
PgDn , PgUp    Page+ , Page-          Issues Report, A2L Explorer,     S3, S2
                                      MAC View
Ctrl+Z, Ctrl+Y Undo, Redo             Patch Editor                     S10
c              Confirm                Flow Execution                   S16
Ctrl+P         palette (Textual's)    every window                     S6 (D6-13)

action         A named command of the system: what a key, a palette command, a button
               or a link runs.
reach          What runs an action from an operator path: the action's exact action
               string in one of four positions (the action of a key binding, the
               action of a palette command, a literal argument of run_action, the
               target of an @click= link); a binding that the terminal toolkit
               declares on a toolkit class the action's class derives from, such as
               ctrl+x → cut in a text box; or a call or reference of the action from a
               reached function (a button reaches an action this way, through its
               handler). The same text in any other position (a widget id, a
               comparison, a dictionary key) is not an action string. The words of a
               message, a docstring or a comment are never a reach.
reached function  An action that has a reach, a handler the toolkit runs by its name
               (a message handler, compose, a watcher, a validator), or a function
               that a reached function calls or passes on.
```

#### CTX-THEME · Colours and sizes (S6.6)

The severity colours (red, pale yellow, cyan, green, grey) are S3's palette (CTX-LEGEND); they are not repeated here.

```text
dark theme      background #0a0e1b · panel #0f1525 · text #e9e9e9 ·
                border #1b233a · odd table row #131a2c
accent          #91abec: window titles, the active rail item, the palette border,
                key-bar descriptions of row 2, the status text while a long action
                runs (S6.5b).
human-readable size
                Less than 1024 bytes: "<n> B".
                Else the largest of KiB, MiB, GiB, TiB, PiB (1 KiB = 1024 bytes)
                that keeps the number under 1024, with one decimal:
                1024 -> "1.0 KiB", 0x10000 -> "64.0 KiB", 2^30 -> "1.0 GiB".
viewer settings menu
                Title "Viewer limits (max 200)", a rule, then one row per option:
                "[<mark>] <view>: <n>"  with <view> = Hex rows, A2L tags, MAC rows,
                <n> = 25, 50, 100, 150, 200, and <mark> "*" on the size in use.
```

#### CTX-BUSY · Long actions, the busy line and the quit question (S6.5b, S6.8; batch-100)

The chapter of each action owns what the action does, its own steps and its outcome text: the loads S5, S2 (R-A2L-004.10 … .12, CTX-A2L-FILE) and S11, Save project S11, the project report S12 (R-RPT-LOG.1 … .4, CTX-RPT-RUN), the diff and before/after reports S14 (R-CMP-005.13 … .15, R-BEFORE-AFTER-REPORT-001.31, CTX-DIFFREPORT, CTX-BEFOREAFTER). The labels and steps below are the code's (`_BUSY_ACTIONS`, `app.py:366-400`), the same words those notes use. This note holds only the shared progress, refusal and quit terms.

```text
long action     An action that shows its progress while it runs. Seven, each with its
                label and its steps in order (* = held step):
  action          label                              steps
  file load       Loading <name>                     Copy into the work area* ·
                                                     Parse · Install*
  A2L load        Loading <name>                     Copy into the work area ·
                                                     Parse · Build the tag table*
  project load    Loading project <name>             Check the files · Parse the A2L ·
                                                     Parse the image · Install*
  Save project    Saving project <name>              Create the folder · Place the
                                                     files · Gather the project
                                                     files · Write project.json
  project report  Generating the project report      Prepare the results ·
                                                     Write the report
  diff report     Writing the diff report            Write Markdown · Write HTML
  before/after    Writing the before/after report    Compose the report
held step       A step marked * above: the screen waits for it to end (D6-35).
session action  A file load, an A2L load, a project load or Save project. The three
                reports are not session actions.
shown action    The long action whose progress the status text and the progress bar
                show.
progress        Of an action: its progress line and its bar value.
<name>          The file or project name with every control and format character
                removed (Unicode Cc, Cf, Zl, Zp), then cut to 120 characters, the
                last one "…".
progress line   <glyph> <label>  ·  step <n>/<m> <step name>  ·  <mm>:<ss>
                Between the parts: two spaces, a middle dot, two spaces.
                Example: ⠋ Loading x.s19  ·  step 1/3 Copy into the work area  ·  00:00
  <glyph>       One of ⠋ ⠙ ⠹ ⠸ ⠼ ⠴ ⠦ ⠧ ⠇ ⠏; the frame after ⠏ is ⠋.
  <n>/<m>       The step reached and the number of steps of the action.
  <mm>:<ss>     Whole minutes and seconds since the action began, two digits each;
                the minutes go past 59 (4503 s is 75:03).
amount          What a step reports of its work: done of total.
                  A2L parse     bytes read of the A2L file's size; for a stored-parse
                                hit, bytes read of the entry's size.
                  Place the files (Save project)   files placed of files planned.
bar value       Step n of m with no amount: floor(100 × (n − 1) / m) %.
                Step n of m with an amount: floor(100 × (n − 1 + f) / m) %, where
                f = done / total, kept within 0 … 1, never below the step's last f.
outcome         The status an action ends with, set by its chapter (for example
                "Loaded <name>", S5 R-TUI-012L.12), or "<label> failed" (an
                unexpected error).
complete        A session action completes when it ends with its success outcome;
                otherwise it fails (a refusal found by the action counts as failed).
busy line       busy: <label> is running — wait for it to finish.
                <label> is the label of the newest running session action.
refused list    The requests the system refuses while a session action runs:
  Load          l, Ctrl+L, p, the Workspace's "Load project (p)" button, the
                palette's Load and Projects.
  load route    a Workarea Files pick; a pick in the variant selector; a choice in
                the Load dialog.
  start         a file load, an A2L load, a project load or Save project that
                reaches its start, also one asked for before the running action
                began (the Save project dialog confirmed while a load runs).
  variant       v, the palette's Select variant, v in the Load-result panel.
  unload        U, the palette's Unload all, an unload in the Loaded panel.
  Save project  s, Ctrl+S, the palette's Save project.
  Patch Editor  the requests S10 R-PE.110 lists (Add … Write file, both Edit JSON
                dialogs and their results), Ctrl+Z, Ctrl+Y, and the accept of the
                Patch Editor's unsaved-document question.
session         The loaded image, MAC and A2L files, the change document, the open
                project and its variant, the declared regions.
quit question   Title "Quit?". Text "still working: <label> — wait, or quit after it
                finishes" (<label> as in the busy line). Buttons "Quit (y)" and
                "Stay (n)"; "Stay (n)" is the emphasised button.
  Quit          y, or Enter or a click on "Quit (y)".
  Stay          n, Escape, or Enter or a click on "Stay (n)".
confirmed quit  The operator answered the quit question with Quit while a session
                action ran, and no later answer or rule withdrew it.
unsaved-work line  A line of a completed Save project (S11) that names Patch Editor
                work the save did not write: a change-document line, or
                "Change document <name> has unsaved edits — the project records the
                file as it is on disk; save it from the Patch Editor to keep them".
```

---

### Requirements


#### S6.1 · The frame and the start (CTX-SHELL)

| Id | Form | Requirement |
|---|---|---|
| R-SHELL-START.1 | U | The system shall show the frame of CTX-SHELL on every window. |
| R-SHELL-START.2 | U | The system shall show the title `Hex Edit Tool` in the header. |
| R-SHELL-START.3 | When | When the system starts, the system shall show the Workspace. |
| R-SHELL-START.4 | When | When the system is started with `--load <path>`, the system shall load `<path>` as a typed path input (S5.3) once the frame is shown. |
| R-SHELL-START.5 | When | When the operator presses `q` or Ctrl+Q outside a text box while no session action runs, the system shall quit. |

#### S6.2 · The rail and the windows (CTX-SHELL)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-021.1 | U | The system shall show the rail items of CTX-SHELL, in that order, with their glyph and label. |
| R-TUI-021.2 | U | The system shall mark exactly one rail item as active: the item of the shown rail window. |
| R-TUI-021.3 | When | When the operator presses a rail key outside a text box, the system shall show that key's window. |
| R-TUI-021.4 | When | When the operator clicks a rail item, the system shall show its window. |
| R-TUI-021.5 | When | When the operator presses Enter on the focused rail item, the system shall show its window. |
| R-TUI-021.6 | When | When the system shows a window, the system shall hide every other window. |
| R-TUI-021.7 | U | The system shall show each rail item's rail key beside its glyph. |
| R-TUI-021.8 | While | While the terminal is wide, the system shall show the rail 22 columns wide. |
| R-TUI-021.9 | While | While the terminal is narrow, the system shall show the rail 4 columns wide, with each item's glyph only. |
| R-TUI-021.10 | When | When the operator runs `Split / Join / Export` from the palette, the system shall show that window in the window area. |
| R-TUI-021.11 | When | When the operator presses a rail key while Split / Join / Export is shown, the system shall close it and show that key's window. |
| R-TUI-030.1 | When | When the operator opens a window while no file is loaded, the system shall show at least one line of text in it. |
| R-TUI-030.2 | When | When the operator opens a window while no file is loaded, the system shall show no error. |

#### S6.3 · Keys and focus (CTX-KEYS)

| Id | Form | Requirement |
|---|---|---|
| R-SHELL-KEYS.1 | When | When the operator presses a key of CTX-KEYS outside a text box, the system shall run its command on the windows CTX-KEYS names. |
| R-SHELL-KEYS.2 | If | If the operator presses `+`, `-`, `,`, `.` or `c` on a window that CTX-KEYS does not name for it, then the system shall do nothing. |
| R-SHELL-KEYS.3 | U | The system shall give every action at least one reach. |
| R-TUI-031.1 | While | While a text box has the focus, the system shall type every printable key into it. |
| R-TUI-031.2 | While | While a text box of the shown window has the focus, the system shall run the commands of Ctrl+K, Ctrl+D, Ctrl+L and Ctrl+S. |
| R-TUI-033.1 | When | When the operator presses `/` on the Workspace, the A2L Explorer or the MAC View, the system shall put the focus in that window's search box. |
| R-TUI-033.2 | If | If the operator presses `/` on any other window, then the system shall show the status `This screen has no find input. Use the rail to switch to Workspace, A2L or MAC.` |
| R-TUI-033.3 | If | If the operator presses `g` on any window other than the Workspace, the A2L Explorer or the MAC View, then the system shall show the status `This screen has no go-to input. Use the rail to switch to Workspace, A2L or MAC.` |
| R-TUI-033.4 | When | When the operator presses Escape in a search box or a go-to box, the system shall take the focus out of the box. |
| R-SHELL-FOCUS.1 | When | When the system starts, the system shall put the focus on the active rail item. |
| R-SHELL-FOCUS.2 | When | When the operator shows another window with a key, the system shall put the focus on that window's focus target. |
| R-SHELL-FOCUS.3 | When | When a load completes, a load is cancelled or an unload ends while the focus behind any dialog is on a widget that is hidden, has no size, sits in a hidden window or is removed, the system shall put the focus on the shown window's focus target. |
| R-SHELL-FOCUS.4 | When | When a load completes, a load is cancelled or an unload ends while the focus is on a shown widget of the shown window or on a frame widget the operator chose, the system shall keep the focus there. |
| R-SHELL-FOCUS.5 | If | If the shown window's focus target is not shown, then the system shall put the focus on the first shown widget of that window that takes the focus and is not a text box. |
| R-SHELL-FOCUS.6 | If | If the shown window has no such widget, then the system shall put the focus on the active rail item. |
| R-SHELL-FOCUS.7 | While | While a dialog is open, the system shall keep the dialog's focus when a load ends. |
| R-TUI-DISCOVER-001.1 | When | When the operator presses `?` outside a text box and outside a window that has a help section (S7), the system shall show the key panel that lists the keys active on the focused widget. |
| R-TUI-DISCOVER-001.2 | When | When the operator presses `?` while the key panel is shown, the system shall hide the key panel. |

#### S6.3b · Focus after the load dialogs (from batch-100 HLR-166, LLR-166.1, LLR-166.2)

R-SHELL-FOCUS.3 and .4 above now cover a cancelled load as well (D6-39). The Load-result panel's own focus (its problem list first) is S11's (HLR-178).

| Id | Form | Requirement |
|---|---|---|
| R-FOCUS-LOAD.1 | When | When the operator closes the Load-result panel, the system shall return the focus to the widget that held it behind the panel. |

#### S6.4 · The command palette

| Id | Form | Requirement |
|---|---|---|
| R-TUI-022.1 | When | When the operator presses Ctrl+K, the system shall open the palette with an empty filter and the focus in the filter. |
| R-TUI-022.2 | U | The system shall list in the palette one command per command of CTX-KEYS, then `Viewer settings` and `Split / Join / Export`. |
| R-TUI-022.3 | U | The system shall give each palette command a label no other palette command has. |
| R-TUI-022.4 | When | When the operator types in the palette filter, the system shall list the commands whose label contains the filter text, ignoring case. |
| R-TUI-022.5 | When | When the operator clears the palette filter, the system shall list every command again. |
| R-TUI-022.6 | When | When the operator selects a palette command, the system shall close the palette and run the command. |
| R-TUI-022.7 | When | When the operator presses Enter in the palette filter, the system shall close the palette and run the first listed command. |
| R-TUI-022.8 | If | If no command is listed when the operator presses Enter in the palette filter, then the system shall keep the palette open. |
| R-TUI-022.9 | When | When the operator presses Escape in the palette, the system shall close the palette. |
| R-TUI-022.10 | While | While a command cannot act on the shown window, the system shall leave it out of the palette list. |
| R-TUI-022.11 | U | The system shall offer no command palette other than the palette of R-TUI-022.1. |
| R-TUI-035.1 | U | The system shall not write the text typed in the palette, a search box or a go-to box to the log. |

#### S6.5 · The status bar (CTX-SHELL)

| Id | Form | Requirement |
|---|---|---|
| R-SHELL-STATUS.1 | When | When the system starts, the system shall show `Ready.` as the file status. |
| R-SHELL-STATUS.2 | U | The system shall show the 4 newest messages in the message lines, the newest at the bottom. |
| R-SHELL-STATUS.3 | If | If a message is empty or holds only spaces, then the system shall not add it to the message lines. |
| R-SHELL-STATUS.4 | U | The system shall show the message lines as plain text, never as markup. |
| R-SHELL-STATUS.5 | U | The system shall show the message lines without control characters. |
| R-SHELL-STATUS.6 | When | When a long action begins, the system shall set the progress bar to 0 %. |
| R-SHELL-STATUS.7 | U | The system shall show the file status without characters of the Unicode categories Cc, Cf, Zl and Zp. |
| R-TUI-036.1 | U | The system shall show the context line at the right of the status line on every window. |
| R-TUI-016.1 | U | The system shall name the open project in the context line in the form of CTX-SHELL. |
| R-TUI-016.2 | U | The system shall name the loaded A2L file in the context line. |
| R-TUI-016.3 | If | If no project is open, then the system shall show `(none)` as the project in the context line. |
| R-TUI-016.4 | If | If no A2L file is loaded, then the system shall show `(none)` as the A2L file in the context line. |
| R-TUI-036.2 | If | If the context line is wider than its budget, then the system shall shorten the names by the context fit of CTX-SHELL. |
| R-TUI-036.3 | When | When the terminal is resized, the system shall fit the context line to the new width. |
| R-TUI-036.4 | U | The system shall show the context line without control characters and without markup. |

#### S6.5b · The progress of a long action (from batch-100 HLR-176, HLR-176a, HLR-176b, HLR-176c, HLR-176d; CTX-BUSY)

The look (one row in the accent colour, the glyph, the step, the elapsed time, no cancel) is the P-D prototype verdict A of batch-100; it is written here as requirements, not prototype first (D6-32).

| Id | Form | Requirement |
|---|---|---|
| R-PROGRESS-LINE.1 | When | When a long action begins, the system shall show its progress line at step 1 and `00:00` as the status text. |
| R-PROGRESS-LINE.2 | While | While a long action runs, the system shall show the progress line of the shown action as the status text. |
| R-PROGRESS-LINE.3 | While | While the shown action runs a step that is not a held step, the system shall advance the glyph of the progress line to the next frame every 0.1 s. |
| R-PROGRESS-LINE.4 | While | While the shown action runs a step that is not a held step, the system shall show in the progress line the elapsed time since the action began. |
| R-PROGRESS-LINE.5 | When | When a long action reaches a step, the system shall show the step's number and name in the progress line before the step's work starts. |
| R-PROGRESS-LINE.6 | If | If a long action has no work for one of its steps, then the system shall leave that step out of the progress line. |
| R-PROGRESS-LINE.7 | If | If a long action is refused before its work begins, then the system shall show no progress line for it. |
| R-PROGRESS-LINE.8 | U | The system shall show each name inside a progress line, a busy line or a quit question in the `<name>` form of CTX-BUSY. |
| R-PROGRESS-LINE.9 | U | The system shall show the progress line as plain text, never as markup. |
| R-PROGRESS-LINE.10 | While | While a long action runs, the system shall draw the status text in the accent colour `#91abec`. |
| R-PROGRESS-LINE.11 | While | While a long action runs, the system shall keep the status text on one row, cutting a longer progress line with `…`. |
| R-PROGRESS-SHOWN.1 | If | If a long action begins while another long action runs, then the system shall show the progress of the newer action. |
| R-PROGRESS-SHOWN.2 | When | When a long action ends while other long actions still run, the system shall show the progress of the most recently begun one still running. |
| R-PROGRESS-SHOWN.3 | If | If a long action begins while the same action already runs, then the system shall restart its progress line at step 1 and `00:00`. |
| R-PROGRESS-SHOWN.4 | If | If a run of a long action that a newer run of the same action replaced ends, then the system shall leave the shown progress unchanged. |
| R-PROGRESS-BAR.1 | When | When the shown action reaches step n of m without an amount, the system shall set the progress bar to the bar value of CTX-BUSY. |
| R-PROGRESS-BAR.2 | When | When a step of the shown action reports an amount, the system shall set the progress bar to the bar value of CTX-BUSY. |
| R-PROGRESS-BAR.3 | When | When Save project places one file of its save plan, the system shall report the files placed of the files planned as the amount of the step `Place the files`. |
| R-PROGRESS-BAR.4 | U | The system shall show no time estimate beside the progress bar. |
| R-PROGRESS-BAR.5 | U | The system shall show the message lines at the same rows whether or not a long action runs. |
| R-PROGRESS-END.1 | When | When a long action ends with an outcome, the system shall show the outcome as the newest message. |
| R-PROGRESS-END.2 | When | When the last running long action ends, the system shall show the file status as the status text. |
| R-PROGRESS-END.3 | When | When the last running long action ends, the system shall set the progress bar to 0 %. |
| R-PROGRESS-END.4 | If | If an unexpected error stops a long action whose chapter gives no outcome for that error, then the system shall end the action with the outcome `<label> failed`. |
| R-PROGRESS-END.5 | U | The system shall add no progress line and no step name to the message lines. |

#### S6.6 · Layout, density and theme (CTX-THEME)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-023.1 | U | The system shall switch every window between its wide and its narrow layout at a terminal width of 120 columns. |
| R-TUI-023.2 | When | When the terminal is resized across 120 columns, the system shall switch the layout without a restart. |
| R-TUI-023.3 | U | The system shall lay out every window at 80×24, 120×30 and 160×40 as its approved captures show. |
| R-TUI-023.4 | When | When the system starts, the system shall use the comfortable density. |
| R-TUI-023.5 | When | When the operator presses Ctrl+D, the system shall switch between the comfortable and the compact density. |
| R-TUI-023.6 | When | When the density changes, the system shall show the status `Density: compact` or `Density: comfortable`. |
| R-TUI-023.7 | While | While the density is compact, the system shall draw the Workspace panes without top and bottom padding. |
| R-TUI-023.8 | When | When the system starts, the system shall show the workspace in the width layout of its start width without a workspace restyle for the width layout. |
| R-TUI-023.9 | When | When the terminal is resized across 120 columns, the system shall make exactly one workspace restyle for the width layout. |
| R-TUI-023.10 | When | When the terminal is resized without crossing 120 columns, the system shall make no workspace restyle for the width layout. |
| R-TUI-023.11 | When | When the system starts, the system shall show the comfortable density without a workspace restyle for the density. |
| R-TUI-023.12 | U | The system shall lay out every window at a terminal size identically whether the system started at that size or was resized to it. |
| R-TUI-023.13 | If | If the start width seen at compose and the width of the first resize lie on different sides of 120 columns, then the system shall make exactly one workspace restyle and show the width layout of the first resize. |
| R-TUI-023.14 | When | When the system starts headless at 118×54 on the reference laptop, the system shall reach its first idle within a median of 2.2 s. |
| R-TUI-024.1 | U | The system shall draw every window in the dark theme of CTX-THEME. |
| R-TUI-024.2 | U | The system shall use one accent colour, `#91abec`. |
| R-TUI-024.3 | U | The system shall offer no light theme. |
| R-TUI-024.4 | U | The system shall draw the odd rows of striped tables in `#131a2c`. |
| R-TUI-065.1 | U | The system shall write every human-readable size in the format of CTX-THEME. |

#### S6.7 · Viewer settings (CTX-THEME)

Shared with S2 R-TUI-019.3 (A2L and MAC page sizes) and S4 (the main hex view's page size).

| Id | Form | Requirement |
|---|---|---|
| R-SHELL-SETTINGS.1 | When | When the system starts, the system shall use page sizes of 200 hex rows, 200 A2L tags and 100 MAC rows. |
| R-SHELL-SETTINGS.2 | When | When the operator runs `Viewer settings` from the palette, the system shall show the viewer settings menu of CTX-THEME. |
| R-SHELL-SETTINGS.3 | When | When the operator selects a size in the viewer settings menu, the system shall use it as that view's page size. |
| R-SHELL-SETTINGS.4 | When | When the operator selects a size in the viewer settings menu, the system shall show the status `Updated <view> to <n>.` with the menu's view name. |
| R-SHELL-SETTINGS.5 | When | When the operator presses Escape in the viewer settings menu, the system shall close the menu. |

#### S6.8 · Session actions: the busy refusal and the quit question (CTX-BUSY; batch-100)

What each session action does, refuses on its own and reports on failure stays in its chapter (S5, S2, S11; D6-42). This section holds what happens around it. Rows that live with their surface: the Patch Editor's refused controls and its read-only paste buffer during a project load (S10 R-PE.110, R-PE.111); Generate new report keeps the session's regions during a session action (S12 R-RPT-002.28).

#### S6.8a · Keys and refusals while a session action runs (from batch-100 HLR-177, HLR-177a)

| Id | Form | Requirement |
|---|---|---|
| R-BUSY-RUN.1 | While | While a long action runs a step that is not a held step, the system shall act on the keys the operator presses. |
| R-BUSY-REFUSE.1 | If | If the operator makes a request of the refused list of CTX-BUSY while a session action runs, then the system shall show the busy line. |
| R-BUSY-REFUSE.2 | When | When the system refuses a request as busy, the system shall leave the session unchanged. |
| R-BUSY-REFUSE.3 | When | When the system refuses a request as busy, the system shall keep the focus on the widget that held it. |
| R-BUSY-REFUSE.4 | When | When the system refuses a request as busy, the system shall open no dialog. |
| R-BUSY-REFUSE.5 | When | When the system refuses a request as busy, the system shall keep the progress line as the status text. |
| R-BUSY-REFUSE.6 | If | If a load route that would ask the load question is refused as busy, then the system shall ask no load question. |
| R-BUSY-REFUSE.7 | While | While a session action runs, the system shall accept a request for a project report, a diff report or a before/after report. |
| R-BUSY-REFUSE.8 | While | While no session action runs, the system shall accept every request of the refused list of CTX-BUSY. |

#### S6.8b · Quit while a session action runs (from batch-100 HLR-177b, HLR-177c)

| Id | Form | Requirement |
|---|---|---|
| R-QUIT.1 | When | When the operator presses `q` or Ctrl+Q, or runs `Quit` from the palette, while a session action runs, the system shall show the quit question of CTX-BUSY. |
| R-QUIT.2 | When | When the system shows the quit question, the system shall put the focus on its `Stay (n)` button. |
| R-QUIT.3 | U | The system shall draw `Stay (n)` as the emphasised button of the quit question. |
| R-QUIT.4 | U | The system shall show the quit question's text as plain text, never as markup. |
| R-QUIT.5 | If | If the operator asks to quit while the quit question is open, then the system shall open no second quit question. |
| R-QUIT.6 | When | When the operator answers the quit question with Stay, the system shall keep running after the session action ends. |
| R-QUIT.7 | While | While a quit is confirmed and the session action still runs, the system shall keep running. |
| R-QUIT.8 | When | When a session action completes while a quit is confirmed, the system shall quit. |
| R-QUIT.9 | If | If a session action fails while a quit is confirmed, then the system shall withdraw the confirmed quit. |
| R-QUIT.10 | If | If Save project completes with an unsaved-work line while a quit is confirmed, then the system shall withdraw the confirmed quit. |
| R-QUIT.11 | When | When the operator answers the quit question with Quit after the session action has ended, the system shall quit. |
| R-QUIT.12 | When | When the system quits on a confirmed quit, the system shall leave no partly written project folder in the work area. |

#### S6.9 · TUI package structure: the `deps` test seam (from batch-modular R-MOD.6.1, R-MOD.6.3)

The TUI app `s19_app.tui.app` and the Direction B screens `s19_app.tui.screens_directionb` are packages. Each package has a `deps` module. A seam name of a package is a name that a module of the package reads as `deps.<name>`; the set is derived from the code by `tests/test_deps_seam_law.py`, never listed by hand.

| Id | Form | Requirement |
|---|---|---|
| R-MOD.6.1 | U | The system shall read each seam name in a package module other than `deps` and `__init__` as an attribute of the package's `deps` module. |
| R-MOD.6.3 | U | The system shall direct every test rebinding of a seam name to the `deps` module of its package. |



<a id="s7"></a>

## S7 · Modal dialogs, input widgets & window help

### Context notes (informative)

#### CTX-DIALOG · Dialogs (S7.1, S7.2)

```text
dialog          A window over the screen: a title, its content, a row of buttons.
                While it is open the window behind it stays visible but dim.
confirm button  The dialog's main button, drawn in the accent colour.
confirm box     A single-line box whose Enter means the confirm button: the path box
                of the Load dialog; the name box of Save project; the name box of
                Save flow.
text dialog     A dialog whose content starts with a text box: Save project,
                Save flow, Edit change-set JSON, Edit entry JSON. (The Load dialog's
                first focus depends on the key that opens it: R-TUI-043.1,
                R-LOADDLG.1.)
confirmation    A dialog that asks before work is lost or a file is written:
dialog          Unsaved changes will be lost, Discard unsaved flow edits?,
                the CRC write confirmation, the load question, the quit question.
cancel button   The button that keeps everything as it is: Cancel; on the quit
                question, Stay (n).
dialogs today (owner = the chapter of the content):
  title                                     owner  buttons                          focus today     Esc today
  Load                                      S7     Load (alt+l) · Cancel (esc)      path box or     yes
                                                                                    list (S7.2)
  Project name (Save project)               S11    Save (alt+s) · Cancel (esc)      name box        yes
  Select variant (project '<name>'):        S11    Activate · Cancel                variant list    yes
  Project <name> opened[ with <n>           S11    Select variant (v) ·             result list     yes
    problem(s)] (the Load-result panel)            Close (esc)
  Replace <what>? (the load question)       S5     Replace (y) · Cancel (n)         Cancel (n)      yes
  Quit? (the quit question)                 S6     Quit (y) · Stay (n)              Stay (n)        yes
  Save flow as:                             S16    Save · Cancel                    name box        yes
  Load flow:                                S16    Import… · Load · Cancel          flow list       yes
  Discard unsaved flow edits?               S16    Discard · Cancel                 Discard         yes
  Edit change-set JSON:                     S10    Confirm · Cancel                 text            yes
  Edit entry JSON:                          S10    Confirm · Cancel                 text            yes
  Unsaved changes will be lost              S10    Accept loss and load · Cancel    Cancel          yes
  Write the computed CRC(s) into a new      S13    Width: <n> bytes/line ·          Width           yes
    modified S19 under the work area?              Confirm · Cancel
  Operations:                               S13    Load config · Execute ·          operation list  yes
                                                   Write CRC · Close
  Reports (project '<name>'):               S12    Generate new report · Close      report list     yes
                                                                                    (the ? chip
                                                                                    when the
                                                                                    project has no
                                                                                    report)
  Classification legend                     S3     Close                            Close           yes
  Parameter: <name>                         S2     Close                            Close           yes
  <help section title>                      S7     Close  esc                       Close           yes
opener          A key, a button, a palette command, or a control of another dialog or
                window, whose use opens a dialog. A construction of the dialog counts
                as an opener only inside a reached function (S6 CTX-KEYS).
dropdown list   The list of choices that a dropdown shows under itself while it is open.
```

#### CTX-LOADDLG · The Load dialog (S7.2; from batch-100 HLR-172a, HLR-173 … HLR-173e)

```text
Load dialog     The one dialog that loads a project, a work-area file, a recent source
                or a typed path. Its layout is the prototype verdict P-A = C of
                batch-100: two panes, the preview on the right.
  at 100 columns or wider:
      Load
      ┌ left pane ───────────────────────┐ ┌ right pane ──────────────────┐
      │ path box                         │ │ preview                      │
      │ list                             │ │                              │
      └──────────────────────────────────┘ └──────────────────────────────┘
      reason line
      [Load (alt+l)]  [Cancel (esc)]
  narrower than 100 columns: the right pane below the left pane, each as wide
  as the dialog.
path box        A single-line box. Empty when the dialog opens; hint
                "C:\path\to\file.s19, .hex, .mac, .a2l, or a project folder".
                Holds at most 4,096 characters and no control character.
list            Three sections, each under its heading line:
                  Projects    project rows, or one token line
                  Work area   work-area file rows, or one token line
                  Recent      recent rows, or one token line
heading line    "Projects", "Work area", "Recent".
token line      A line that says why a section holds no row:
                  no projects — ctrl+s saves a project
                  could not be read — check that the folder can be opened, then load again
                  no work-area files — l loads a file
                  no recent sources
                  too large — the next load starts a new list
                  could not be read — check that the recent-sources file can be opened
loadable row    A project row, a work-area file row or a recent row (not a heading
                line, not a token line).
project row     <project name>                    the painted folder name
work-area       <file name>                       the painted file name
file row
recent row      <file name> (<kind>)              the painted file name of the recorded
                                                  path; the recorded kind s19, hex,
                                                  mac or a2l (S5's recent sources)
loadable file   A file that the Workarea Files list shows (S5) and whose extension
                is an S19, Intel HEX, MAC or A2L extension (S5 CTX-FILES).
painted name    A name taken from disk, shown with every character of Unicode
                category Cc, Cf, Zl or Zp removed, every unpaired surrogate as U+FFFD,
                no markup, and cut to 120 characters ending in "…".
load source     The list or the path box, whichever had the focus last. It is the path
                box when the dialog opens with l or Ctrl+L, the list when it opens
                with p. The focus on the preview or a button keeps it. A printable key
                typed on the list makes the path box the load source.
load request    Enter in the path box, in the list or in the preview; Alt+L anywhere
                in the dialog; the Load button.
accepted        A load request whose row or typed path is not refused (S7.2d).
reason line     "<reason> — <next step>" (U+2014 between), one line under the panes.

preview         Lines about the highlighted row. A marked line starts with "● ".
  project row     variant <file name>        one per variant, in variant order (S11)
                  MAC <file name>            one per MAC file of the project
                  A2L <file name>            the project's first A2L file
                  project file: <state>      ok · no project.json · manifest damaged
                                             (manifest damaged: S11 CTX-MANIFEST)
  work-area       S19 or HEX row: image <this file>; MAC <the session's MAC>;
  file row          A2L <the session's A2L>;
                    becomes the active variant of project <project name>
                  MAC row: image <the session's S19 or HEX image>; MAC <this file>;
                    A2L <the session's A2L>
                  A2L row: image <the session's S19 or HEX image>;
                    MAC <the session's MAC>; A2L <this file>
                  (a session line shows only when the session holds that file)
  recent row      <recorded path>            the whole recorded path
                  kind <kind>
                  checked when loaded
installed set   The variant, MAC and A2L files that loading the highlighted row
                installs: for a project row, S11's project-load install rule; for a
                work-area file row, the image, MAC and A2L the session holds after the
                load (S5).

typed path      The text of the path box, a recent row's recorded path, or the path
                the app is started with. Spaces and double quotes around it are
                removed first (S5 R-TUI-005.2, R-TUI-005.9).
late typed path The path the app is started with, or a typed path whose class is
                decided again after the Load dialog has closed (the folder changed
                between the load request and the load).
typed-path      The first of these that applies:
class             not found             the operating system refuses to check the
                                        text (a NUL, too long, no access), or nothing
                                        exists at it (after S5's look-up of a relative
                                        path under the start folder)
                  relative path (no drive and root):
                    a folder                                  -> not a supported file
                    an A2L extension                          -> A2L file
                    an S19, Intel HEX or MAC extension        -> data file
                    any other                                 -> not a supported file
                  absolute path outside the work area:
                    a project.json, or a folder               -> outside
                    an A2L extension                          -> A2L file
                    an S19, Intel HEX or MAC extension        -> data file
                    any other                                 -> not a supported file
                  absolute path inside the work area, each step from the work area down:
                    a step that does not exist                -> not found
                    a step that cannot be inspected           -> unreadable
                    a step that is a link or junction, when the
                      path names a data or A2L file           -> link file
                    a step that is a link or junction         -> link
                  then, for the path itself:
                    a regular file with an A2L extension      -> A2L file
                    a regular file with an S19, HEX or MAC ext -> data file
                    any other file but project.json           -> not a supported file
                    a folder (for project.json: its folder) that is
                      not one level below the work area       -> not a project
                    a project list that cannot be read        -> unreadable
                    a name the project list does not hold     -> not a project
                    a listed folder whose content cannot be read -> unreadable
                    a listed folder with no project content   -> not a project
                    any other                                 -> project
refused         Each typed-path class that is not project, data file or A2L file;
                and "nothing selected" (an empty load request).
refusal table   class                  reason line (dialog)
                nothing selected       nothing selected — pick a row or type a path
                not found              not found — check the path
                not a supported file   not a supported file — check the path
                not a project          not a project — pick a project in the list
                outside                outside the work area — copy the folder into the work area
                link                   link or junction — pick a project in the list
                link file              is a link or junction — open the file it points to
                unreadable             could not be read — check that the folder can be opened, then load again
```

#### CTX-PASTE · Text boxes and paste (S7.3)

```text
single-line box  A one-line text box. Every one-line box of the app: the Load
                 dialog's path box, the search and go-to boxes, the palette filter,
                 the dialog boxes, the fields of the Patch Editor, Check Editor, Flow
                 screens, CRC Designer, A↔B diff.
multi-line box   A text box of several lines that the operator edits: the two JSON
                 editors, the Patch Editor paste buffer, the CRC config, the declared
                 regions of Reports, the manual ranges of Split / Join / Export.
OS clipboard     The Windows clipboard: text copied in another Windows program. On other
                 operating systems there is no OS clipboard in the sense of these rows.
app clipboard    Text copied inside the app.
terminal paste   A paste the terminal sends itself: Ctrl+Shift+V in Windows Terminal, Ctrl+V
                 where the terminal binds Ctrl+V to its own paste, and a Shift+right-click in
                 Windows Terminal when the terminal holds no selection of its own.
right-click     A press and release of the right mouse button over a text box, as the terminal
                 reports it to the system. A Shift+right-click in Windows Terminal is the
                 terminal's own and is not a right-click of the system.
selection at the press  The selection a text box shows just before the right button goes down
                 over it. A single-line box without the focus shows none; a multi-line box shows
                 its selection with or without the focus. The whole-text selection a single-line
                 box makes when the press itself gives it the focus is not part of it.
cursor at the press  The cursor position a text box holds just before the right button goes down
                 over it; a box without the focus keeps the position it had when it lost the focus,
                 or the one its text was set with.
text box        A single-line box or a multi-line box constructed by the system's windows and
                 dialogs, not Textual's own command palette input.
selection       The text the operator marked in a text box: with shift and the arrow, Home or End
                 keys, with a mouse drag, with ctrl+shift+a (single-line box) or f7 (multi-line box).
unsafe paste character  In a pasted text: a control character of CTX-TEXT (U+0000–U+001F,
                 U+007F–U+009F) other than NUL (U+0000), a lone surrogate (U+D800–U+DFFF) or a
                 bidi control (U+202A–U+202E, U+2066–U+2069), except the box's keep-set: TAB in a
                 single-line box; TAB, LF and CR in a multi-line box.
typed-key time  The median, over 10 presses, of the time from the press of the key `a` in a text
                 box to the first 5 ms poll of the box's value that holds `a`, measured in the same
                 running app and the same box as the action it is compared with.
end of a paste  The moment the box shows the pasted text, or the paste failure warning shows.
end of a copy   The moment the OS clipboard holds the copied text, or the write failure warning shows.
responsive      A screen is responsive when every timer of the screen fires at most 100 ms after
                 its due time.
write failure warning  The warning notice "Clipboard write failed — copied inside the app only.",
                 shown for 6 seconds.
OSC 52 clipboard request  The terminal sequence
                 `ESC ] 5 2 ; c ; <base64 of the UTF-8 bytes of the text> BEL`.
system PowerShell  The program `<system folder>\WindowsPowerShell\v1.0\powershell.exe`, where
                 `<system folder>` is the folder Windows reports as its system directory.
isolated clipboard  An OS clipboard that belongs to no person: the Windows clipboard of a
                 GitHub-hosted runner (environment `GITHUB_ACTIONS` = `true`, `RUNNER_ENVIRONMENT`
                 = `github-hosted`, and the logged-on account `<user>`), or the X clipboard of a
                 private Xvfb display that the test session started itself.
clipboard probe  One nonce written to the OS clipboard by the test process, then read back by a
                 separate system PowerShell `Get-Clipboard -Raw` process; the clipboard is usable
                 when the read equals the nonce.
OS clipboard tests  The test cases of the clipboard increments whose preconditions name WinCI.
paste limit      65,536 characters. (The Load dialog's path box has its own limit of
                 4,096 characters: R-LOADDLG.19.)
paste failure    The warning notice "Clipboard read failed — try Ctrl+Shift+V or type
warning          the path manually.", shown for 6 seconds.
```

#### CTX-COPY · Copy out of a view (S7.3; batch-103 Inc 1b)

```text
copy key        Ctrl+C.
view            Any part of a window or dialog outside a text box that shows text: a pane,
                a line, a label, a card, a list, a table.
view selection  Text the operator marks in a view: by a mouse drag, or in the JSON view also
                by Shift+arrows or F7.
right-click     A press and a release of the right mouse button at the same screen_offset,
                on the same screen and widget, with no intervening MouseMove whose
                screen_offset differs from the press, that reach the app. A Shift+right-click
                and a Shift+drag stay the terminal's own.
right-drag      A right-button press followed before release by a MouseMove whose
                screen_offset differs from the press. Leaving and returning to the press
                cell is still a right-drag, not a right-click.
table row       A row of the A2L tag table or of the MAC table, not its header; its cell
                metadata has out_of_bounds=False. A valid row index with out_of_bounds=True
                is empty space, not a table row.
empty right-click  A right-click outside a text box, neither on a view that holds part of
                a view selection nor on a table row; out_of_bounds=True padding is empty
                space even when its row index is valid.
nothing selected  No non-empty view selection on the top screen (in the JSON view: none
                while it has the focus) and no selection in the focused text box. A
                materialized screen selection whose extracted text is "" counts as nothing
                selected.
quit dialog     Title "Quit?". Text "Quit the app? Nothing is selected to copy."
                Buttons "Quit (y)" and "Stay (n)"; "Stay (n)" is the emphasised button.
  Quit          y, or Enter or a click on "Quit (y)".
  Stay          n, Escape, or Enter or a click on "Stay (n)".
table           The A2L tag table (S2 CTX-A2L-SCREEN) and the MAC table (S2 CTX-MAC).
highlighted row As CTX-A2L-SCREEN: the row under the table cursor.
shown           Displayed, with every widget that holds it, up to its window.
row name        The full tag name associated with a table row, without its leading glyph,
                a tab or an internal row key; never a shortened painted cell that follows it:
                the tag name (A2L tag table), the record name (MAC table). Markup and
                representable C0 characters (including ESC, BEL and LF) are kept verbatim;
                U+0000 is governed by R-COPY.25, not replaced or sanitized.
copied text     The text a copy takes: a view selection, a row name, or a text box's selection.
both clipboards The OS clipboard and the app clipboard.
copy limit      65,536 characters (the paste limit of CTX-PASTE).
capped payload  The copied text's first 65,536 characters, or all of it when shorter.
                The original length is retained for the cut notice.
copy notice     "Copied 1 line to the clipboard." when the copied text has one line, else
                "Copied <n> lines to the clipboard.", <n> its number of lines: the line
                feeds it holds plus one, a line feed at its very end not counted; an
                information notice. One for every copy, text boxes included.
cut notice      "Copied the first 65,536 characters to the clipboard (<N> in all).", <N> the
                copied text's length in characters, written with a comma every three digits;
                an information notice.
NUL refusal warning  "Clipboard copy refused — NUL cannot be represented in the Windows text
                clipboard."; one warning notice, 6 s. Its fixed WARNING log line is
                "OS clipboard copy refused; payload contains NUL", without payload or a
                payload prefix.
terminal copy   A copy the terminal makes from its own selection (Shift+drag in Windows
                Terminal); it never reaches the app.
```

#### CTX-HELP · Window help (S7.4)

```text
help section    A title and numbered steps written for one window.
                Today: Workspace, A2L Explorer, Memory Map, Checks, CRC Designer,
                Patch Editor, Check Editor, Flow Builder, Flow Execution,
                Split / Join / Export, Reports (the Reports dialog), and
                Changes file notation (no window opens it).
                No section: MAC View, Issues Report, A2B Diff.
help chip       A "?" button beside a window's title, in the accent colour.
help window     A dialog:
                  <section title>
                  1. <step>
                  (blank line)
                  2. <step> …
                  (blank line)
                  <key> — <label>     one line per window key of the window's
                                      key-bar row 2 (CTX-KEYBAR), no go keys
                  [Close  esc]
key panel       The panel that lists the keys active on the focused widget (S6).
Markdown mark   ** or __ anywhere, or one * or _ directly before and after a word
                (*why*). A code span in backticks is not a Markdown mark: it marks a
                key, a path or a value as typed, as the key bar does.
reference       A name in a help step that points at a window, a folder, a file, a
                document, a design change (change 1, change 2) or a requirement or
                ruling id (LLR-003.7, E3 ruling 1).
```

#### CTX-KEYBAR · The key bar (S7.5)

```text
key bar         Two rows at the bottom of every window, below the status bar.
token           " <key> <label> ": <key> as the app paints it (^k for Ctrl+K, pgdn,
                esc, space …); <label> the palette label of the key's command (S6).
row 1           ^k Palette · ^d Density · ^l Load · ^s Save project ·
                x Operations · ? Help · q Quit
row 2           The shown window's name (title colours), its window keys, then
                " · go" and its go keys; "? more" ends the row when tokens were left
                out.
dimmed token    The whole token in one dim colour.
owned key       A window key that belongs to a widget; it acts while the focus is in
                that widget's window.
window keys and go keys, today:
  window             window keys                       go keys   dimmed while
  Workspace          / g , . k p o r U                 —         , . U: no image
  A2L Explorer       / g + - d k                       —
  MAC View           / g + - k                         —
  Memory Map         k                                 —
  Issues Report      pgdn pgup k                       —
  Patch Editor       ^z ^y v k                         = 9       ^z ^y: document from a
                                                                 file; v: no variants
  Check Editor       space (owned: parameter table)    6 9
  A2B Diff           k; f esc ] [ (owned: diff panel)  —
  Flow Builder       —                                 ] 6 =
  Flow Execution     c                                 8 t
  Checks             k                                 —
  CRC Designer       —                                 —
  Split/Join/Export  space a n t m g f p d e esc       —
                     (owned: the window)
```

---

### Requirements


#### S7.1 · Rules every dialog shares (CTX-DIALOG)

| Id | Form | Requirement |
|---|---|---|
| R-DLG.1 | While | While a dialog is open, the system shall act on no key of the window behind it. |
| R-DLG.2 | When | When the operator presses Escape in a dialog while none of its dropdown lists is open, the system shall do what the dialog's Cancel or Close button does. |
| R-DLG.3 | When | When the operator presses Enter in a confirm box, the system shall do what its dialog's confirm button does. |
| R-DLG.4 | When | When the operator presses Enter on an item of a dialog's list, the system shall do what the confirm button does for that item. |
| R-DLG.5 | When | When a text dialog opens, the system shall put the focus in its first text box. |
| R-DLG.6 | When | When a confirmation dialog opens, the system shall put the focus on its cancel button. |
| R-DLG.7 | When | When a dialog with a list and no text box first opens, the system shall put the focus on its list. |
| R-DLG.8 | When | When a dialog whose only button is Close opens, the system shall put the focus on Close. |
| R-DLG.9 | When | When the operator presses a dialog's Cancel or Close button, the system shall close the dialog and change nothing more. |
| R-DLG.10 | If | If a required text box is empty when the operator presses its dialog's confirm button, then the system shall keep the dialog open. |
| R-DLG.11 | U | The system shall show on each dialog button the key that presses it. |
| R-DLG.12 | When | When the operator presses the key a dialog button shows, the system shall press that button. |
| R-DLG.13 | U | The system shall show file and folder names in dialogs as plain text, never as markup. |
| R-DLG.14 | U | The system shall give every dialog at least one opener. |
| R-DLG.15 | When | When the operator presses Escape while a dropdown list of a dialog is open, the system shall close only that dropdown list. |

#### S7.2 · The Load dialog: opening, layout and keys (CTX-LOADDLG; from batch-100 HLR-173, HLR-173e)

Escape: R-DLG.2. Cancel: R-DLG.9. Keys behind the dialog: R-DLG.1. Button keys: R-DLG.11, R-DLG.12. Names: R-DLG.13.

| Id | Form | Requirement |
|---|---|---|
| R-TUI-043.1 | When | When the operator presses Ctrl+L, or `l` outside a text box, the system shall open the Load dialog with the focus in its path box. |
| R-LOADDLG.1 | When | When the operator presses `p` outside a text box, or presses `Load project (p)` on the Workspace, the system shall open the Load dialog with the focus on its list. |
| R-LOADDLG.2 | U | The system shall lay out the Load dialog as CTX-LOADDLG shows. |
| R-LOADDLG.3 | While | While the terminal is at least 100 columns wide, the system shall show the Load dialog's preview to the right of its list. |
| R-LOADDLG.4 | While | While the terminal is narrower than 100 columns, the system shall show the Load dialog's preview below its list. |
| R-LOADDLG.5 | U | The system shall show each line of the Load dialog's list and preview on one terminal line, cut with `…` when it is wider than its pane. |
| R-LOADDLG.6 | U | The system shall show the whole path box hint at 118 columns. |
| R-LOADDLG.7 | When | When the operator presses Tab in the Load dialog, the system shall move the focus one step along the path box, the list, the preview, `Load`, `Cancel`, and from `Cancel` back to the path box. |
| R-LOADDLG.8 | When | When the operator presses Shift+Tab in the Load dialog, the system shall move the focus one step back along the order of R-LOADDLG.7. |
| R-LOADDLG.9 | When | When the operator types a printable character while the list has the focus, the system shall add the character to the end of the path box text. |
| R-LOADDLG.10 | When | When the operator types a printable character while the list has the focus, the system shall move the focus to the path box. |
| R-LOADDLG.11 | When | When the operator presses ↑ or ↓ while the list has the focus, the system shall keep the focus on the list. |
| R-LOADDLG.12 | U | The system shall never highlight a heading line or a token line of the Load dialog's list. |
| R-LOADDLG.13 | When | When the operator clicks a loadable row, the system shall highlight that row. |
| R-LOADDLG.14 | When | When the operator clicks or double-clicks a loadable row, the system shall keep the Load dialog open. |
| R-LOADDLG.15 | When | When the Load dialog opens, the system shall highlight the open project's row. |
| R-LOADDLG.16 | When | When the Load dialog opens and its list holds no row of an open project, the system shall highlight the first project row. |
| R-LOADDLG.17 | When | When the Load dialog opens and its list holds no project row, the system shall highlight the first loadable row. |
| R-LOADDLG.18 | U | The system shall show no internal decision id (`D<n>`, `O-<n>`, `VS-…`, `LLR-…`, `HLR-…`) in the Load dialog. |
| R-LOADDLG.19 | If | If a paste or a typed key would make the path box text longer than 4,096 characters, then the system shall leave the path box text unchanged. |
| R-LOADDLG.20 | If | If a paste or a typed key would put a control character into the path box, or a paste would put a lone surrogate or a bidi control into it, then the system shall leave the path box text unchanged. |
| R-TUI-043.3 | When | When the operator presses Escape or Cancel in the Load dialog, the system shall leave the session unchanged. |

#### S7.2a · Sections and rows (from batch-100 HLR-173)

| Id | Form | Requirement |
|---|---|---|
| R-LOADDLG.21 | U | The system shall show the Load dialog's list as three sections in this order: `Projects`, `Work area`, `Recent`. |
| R-LOADDLG.22 | U | The system shall start each section of the Load dialog's list with its heading line. |
| R-LOADDLG.23 | When | When the Load dialog opens, the system shall show one project row per project of the project list (S11), in the project list's order. |
| R-LOADDLG.24 | If | If the project list holds no project, then the system shall show the token line `no projects — ctrl+s saves a project` in the `Projects` section. |
| R-LOADDLG.25 | If | If the work area cannot be listed, then the system shall show the token line `could not be read — check that the folder can be opened, then load again` in the `Projects` section. |
| R-LOADDLG.26 | If | If the work area cannot be listed, then the system shall still fill the `Work area` and `Recent` sections. |
| R-LOADDLG.27 | When | When the Load dialog opens, the system shall show one work-area file row per loadable file, in the order of the Workarea Files list. |
| R-LOADDLG.28 | If | If `temp/` holds no loadable file, then the system shall show the token line `no work-area files — l loads a file` in the `Work area` section. |
| R-LOADDLG.29 | When | When the Load dialog opens, the system shall show one recent row per entry of the recent-sources read (S5), in the read's order. |
| R-LOADDLG.30 | If | If the recent-sources read returns no entry and no problem, then the system shall show the token line `no recent sources` in the `Recent` section. |
| R-LOADDLG.31 | If | If the recent-sources read reports the problem `too large`, then the system shall show the token line `too large — the next load starts a new list` in the `Recent` section. |
| R-LOADDLG.32 | If | If the recent-sources read reports the problem `could not be read`, then the system shall show the token line `could not be read — check that the recent-sources file can be opened` in the `Recent` section. |
| R-LOADDLG.33 | U | The system shall show a project row as the painted name of the project folder. |
| R-LOADDLG.34 | U | The system shall show a work-area file row as the painted name of the file. |
| R-LOADDLG.35 | U | The system shall show a recent row as `<file name> (<kind>)` of CTX-LOADDLG. |
| R-LOADDLG.36 | U | The system shall read nothing at a recent row's path before the operator loads that row. |

#### S7.2b · The preview and its marks (from batch-100 HLR-173, HLR-173a)

| Id | Form | Requirement |
|---|---|---|
| R-LOADDLG.37 | When | When a loadable row is highlighted while the list is the load source, the system shall show that row's preview. |
| R-LOADDLG.38 | When | When the path box becomes the load source, the system shall clear the preview. |
| R-LOADDLG.39 | When | When the Load dialog opens with the focus in its path box, the system shall show an empty preview. |
| R-LOADDLG.40 | When | When a project row is highlighted, the system shall show in the preview one `variant <file name>` line per variant of the project, in variant order. |
| R-LOADDLG.41 | When | When a project row is highlighted, the system shall show in the preview one `MAC <file name>` line per MAC file of the project. |
| R-LOADDLG.42 | When | When a project row is highlighted, the system shall show in the preview an `A2L <file name>` line for the project's first A2L file. |
| R-LOADDLG.43 | When | When a project row is highlighted, the system shall show in the preview the line `project file: <state>` with the state `ok`, `no project.json` or `manifest damaged` of the project's project.json. |
| R-LOADDLG.44 | When | When a project row is highlighted, the system shall mark with `● ` the variant, MAC and A2L lines of the project's installed set. |
| R-LOADDLG.82 | If | If the project load would refuse a project's first A2L file (S11: a link or junction, too large to open, or unreadable), then the system shall show that file's `A2L <file name>` line in the preview without the mark. |
| R-LOADDLG.45 | If | If a project holds more than one MAC file or more than one A2L file, then the system shall mark no line of its preview. |
| R-LOADDLG.46 | If | If a file in a project folder is a link or a reparse point, then the system shall leave it out of the project's preview. |
| R-LOADDLG.47 | If | If a project's folder or its project.json cannot be read, then the system shall show as the project's preview only the line `could not be read — check that the folder can be opened, then load again`. |
| R-LOADDLG.48 | If | If a project's project.json is a link, a reparse point or not a regular file, then the system shall show as the project's preview only the line `could not be read — check that the folder can be opened, then load again`. |
| R-LOADDLG.49 | When | When a work-area file row is highlighted, the system shall show in the preview the lines of CTX-LOADDLG for that file, each marked with `● `. |
| R-LOADDLG.50 | While | While a project is open, the system shall show in the preview of a highlighted S19 or Intel HEX work-area file row the line `becomes the active variant of project <project name>`. |
| R-LOADDLG.83 | When | When the open project's row is highlighted, the system shall show in the preview the load reason and the problem rows of that project's last project load (S11 CTX-LOADRES). |
| R-LOADDLG.51 | When | When a recent row is highlighted, the system shall show in the preview the whole recorded path, the line `kind <kind>` and the line `checked when loaded`. |
| R-LOADDLG.52 | When | When a recent row is highlighted, the system shall mark no line of the preview. |
| R-LOADDLG.53 | U | The system shall show every file, variant and project name in the Load dialog's preview as a painted name. |

#### S7.2c · Loading from the dialog (from batch-100 HLR-173b, HLR-173c)

| Id | Form | Requirement |
|---|---|---|
| R-LOADDLG.54 | When | When the operator makes a load request while the list is the load source, the system shall load the highlighted row. |
| R-LOADDLG.55 | When | When the operator makes a load request while the path box is the load source, the system shall load the typed path of the path box. |
| R-LOADDLG.56 | When | When the system accepts a load request, the system shall close the Load dialog. |
| R-LOADDLG.57 | When | When the operator presses Alt+L with the focus in the path box, the system shall type nothing into the path box. |
| R-LOADDLG.58 | If | If a second load request arrives after the system has accepted a load request, then the system shall ignore it. |
| R-LOADDLG.59 | If | If a load request arrives after the operator has pressed Escape in the Load dialog, then the system shall ignore it. |
| R-LOADDLG.60 | When | When the Load dialog closes on a project row, the system shall load that project through the project load of S11. |
| R-LOADDLG.61 | When | When the Load dialog closes on a work-area file row, the system shall load that file as a pick of the same file in the Workarea Files list loads it (S5). |
| R-LOADDLG.62 | When | When the Load dialog closes on a recent row, the system shall load the row's recorded path, unchanged, as a typed path. |
| R-LOADDLG.63 | When | When the operator loads a project row or a work-area file row, the system shall load the name as it is on disk, not the painted name. |
| R-LOADDLG.64 | When | When a picked or typed project name equals a name of the project list, the system shall load the project of that name. |
| R-LOADDLG.65 | When | When a picked or typed project name equals no name of the project list but matches one by the file system's letter-case rule, the system shall load that project under its listed name. |
| R-LOADDLG.68 | If | If the system refuses a loaded project row, then the system shall leave the session unchanged. |

R-LOADDLG.66 (a project row whose name the list no longer holds: `… is not a project …`) and R-LOADDLG.67 (a project row whose folder cannot be read: `… could not be read …`) are retired: S11 R-TUI-013.18 and R-TUI-013.17 state the same status lines for every project load and now cite their tests (D7-34).

#### S7.2d · An empty or refused load request (from batch-100 HLR-173d)

| Id | Form | Requirement |
|---|---|---|
| R-LOADDLG.69 | If | If the operator makes a load request while the path box is the load source and holds no text or only spaces, then the system shall show the reason line `nothing selected — pick a row or type a path`. |
| R-LOADDLG.70 | If | If the operator makes a load request while the list is the load source and no loadable row is highlighted, then the system shall show the reason line `nothing selected — pick a row or type a path`. |
| R-LOADDLG.71 | If | If the typed path of a load request is in the class `not found`, then the system shall show the reason line `not found — check the path`. |
| R-LOADDLG.72 | If | If the typed path of a load request is in the class `not a supported file`, then the system shall show the reason line `not a supported file — check the path`. |
| R-LOADDLG.73 | If | If the typed path of a load request is in the class `not a project`, then the system shall show the reason line `not a project — pick a project in the list`. |
| R-LOADDLG.74 | If | If the typed path of a load request is in the class `outside`, then the system shall show the reason line `outside the work area — copy the folder into the work area`. |
| R-LOADDLG.75 | If | If the typed path of a load request is in the class `link`, then the system shall show the reason line `link or junction — pick a project in the list`. |
| R-LOADDLG.76 | If | If the typed path of a load request is in the class `link file`, then the system shall show the reason line `is a link or junction — open the file it points to`. |
| R-LOADDLG.77 | If | If the typed path of a load request is in the class `unreadable`, then the system shall show the reason line `could not be read — check that the folder can be opened, then load again`. |
| R-LOADDLG.78 | If | If the system refuses a load request, then the system shall keep the Load dialog open. |
| R-LOADDLG.79 | If | If the system refuses a load request, then the system shall leave the path box text unchanged. |
| R-LOADDLG.80 | If | If the system refuses a load request, then the system shall show no status line. |
| R-LOADDLG.81 | If | If the system refuses a recent row, then the system shall keep the row's entry in the recent sources. |

#### S7.2e · A typed path (from batch-100 HLR-172a)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-043.14 | U | The system shall give a typed path the first typed-path class of CTX-LOADDLG that applies. |
| R-TUI-043.15 | When | When the Load dialog closes on a typed path in the class `project`, the system shall load that project through the project load of S11. |
| R-TUI-043.2 | When | When the Load dialog closes on a typed path in the class `data file` or `A2L file`, the system shall load that file as S5.3 and S5.4 say. |
| R-TUI-043.16 | If | If the system refuses a typed path, then the system shall leave the session unchanged. |
| R-TUI-043.17 | If | If the system refuses a typed path, then the system shall write no file. |
| R-TUI-043.18 | If | If a late typed path is in the class `not found`, then the system shall show the status `File NOT loaded: '<path>' not found — check the path.` |
| R-TUI-043.19 | If | If a late typed path is in the class `not a supported file`, then the system shall show the status `File NOT loaded: '<path>' is not a supported file — check the path.` |
| R-TUI-043.20 | If | If a late typed path is in the class `not a project`, then the system shall show the status `Project NOT loaded: '<path>' is not a project — pick a project in the list.` |
| R-TUI-043.21 | If | If a late typed path is in the class `outside`, then the system shall show the status `Project NOT loaded: '<path>' is outside the work area — copy the folder into the work area.` |
| R-TUI-043.22 | If | If a late typed path is in the class `link`, then the system shall show the status `Project NOT loaded: '<path>' passes through a link or junction — pick a project in the list.` |
| R-TUI-043.23 | If | If a late typed path is in the class `link file`, then the system shall show the status `File NOT loaded: '<path>' is a link or junction — open the file it points to.` |
| R-TUI-043.24 | If | If a late typed path is in the class `unreadable`, then the system shall show the status `Project NOT loaded: '<path>' could not be read — check that the folder can be opened, then load again.` |

`<path>` is the painted name of the typed text; `<project name>` the painted name of the project.

#### S7.3 · Paste into text boxes (CTX-PASTE)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-043.4 | When | When the operator presses Ctrl+V in a single-line box, the system shall insert the first line of the OS clipboard text at the cursor, except in the A2L Explorer filter box, while its filter field is `name` or `all`, when the text's pasted names number 2 or more (a single line with a space counts). |
| R-TUI-043.5 | When | When the system pastes into a text box that holds a selection, the system shall replace the selection with the pasted text. |
| R-TUI-043.6 | If | If the system reads no text from the OS clipboard, then the system shall paste the app clipboard. |
| R-TUI-043.7 | If | If neither clipboard holds text, then the system shall show the paste failure warning. |
| R-TUI-043.8 | If | If neither clipboard holds text, then the system shall select the whole text of the box. |
| R-TUI-043.9 | While | While the system reads the OS clipboard, the system shall keep the screen responsive. |
| R-TUI-043.10 | U | The system shall end an OS clipboard read within 1 second. |
| R-TUI-043.11 | U | The system shall paste characters outside the system code page unchanged. |
| R-TUI-043.12 | If | If the system cannot read the OS clipboard, then the system shall write a WARNING line to the log. |
| R-TUI-043.13 | U | The system shall not write clipboard text to the log. |
| R-TUI-044.1 | U | The system shall give every single-line box the paste of R-TUI-043.4 to R-TUI-043.13. |
| R-TUI-044.2 | If | If a paste into any box but the Load dialog's path box holds more characters than the paste limit, then the system shall insert only its first 65,536 characters. |
| R-TUI-044.3 | When | When the operator presses Ctrl+V in a multi-line box, the system shall insert the OS clipboard text at the cursor. |
| R-TUI-044.4 | When | When the terminal sends a paste into a multi-line box, the system shall insert every line of it. |
| R-TUI-044.5 | U | The system shall show pasted text as plain text, never as markup. |
| R-PASTE.1 | When | When the terminal sends a paste into a single-line box, the system shall insert the first line of it at the cursor, except a paste of a text whose pasted names number 2 or more (a single line with a space counts) into the A2L Explorer filter box while its filter field is `name` or `all`. |
| R-PASTE.2 | When | When the operator presses Ctrl+C in a text box that holds a selection, the system shall put the selected text on the OS clipboard. |
| R-PASTE.3 | When | When the operator presses Ctrl+C in a text box that holds a selection, the system shall put the selected text on the app clipboard. |
| R-PASTE.4 | When | When the operator presses Ctrl+C in a text box that holds a selection, the system shall leave the text of the box unchanged. |
| R-PASTE.5 | When | When the operator presses Ctrl+C in a text box that holds no selection, or Ctrl+X in a single-line box that holds no selection, the system shall leave the clipboards unchanged. |
| R-PASTE.6 | When | When the operator presses Ctrl+X in a text box that holds a selection, the system shall copy the selected text as R-PASTE.2 and R-PASTE.3 state. |
| R-PASTE.7 | When | When the operator presses Ctrl+X in a text box that holds a selection, the system shall remove the selected text from the box. |
| R-PASTE.8 | When | When the operator presses Ctrl+X in a multi-line box that holds no selection, the system shall cut the line that holds the cursor as R-PASTE.6 and R-PASTE.7 state for a selection. |
| R-PASTE.9 | If | If the system cannot write the OS clipboard, then the system shall show the write failure warning. |
| R-PASTE.10 | If | If the system cannot write the OS clipboard, then the system shall write a WARNING line to the log. |
| R-PASTE.11 | When | When the operator presses Ctrl+C or Ctrl+X in a text box that holds a selection, the system shall end the copy within the typed-key time plus 100 ms. |
| R-PASTE.12 | If | If the selected text holds more characters than the paste limit, then the system shall copy only its first 65,536 characters. |
| R-PASTE.13 | If | If another program holds the OS clipboard when the operator presses Ctrl+C or Ctrl+X, then the system shall end the copy within 2.5 seconds. |
| R-PASTE.14 | While | While the system writes the OS clipboard, the system shall keep the screen responsive. |
| R-PASTE.15 | When | When the system copies the text of a text box, the system shall send the text to the terminal as an OSC 52 clipboard request. |
| R-PASTE.16 | U | The system shall start no PowerShell program other than the system PowerShell. |
| R-PASTE.17 | If | If the system PowerShell does not exist, then the system shall start no program to read or write the OS clipboard in its place. |
| R-PASTE.18 | U | The system shall give every multi-line box the paste of R-TUI-043.5 to R-TUI-043.13 and R-TUI-044.2 to R-TUI-044.4. |
| R-PASTE.19 | U | The system shall give every text box the copy of R-PASTE.2 to R-PASTE.15. |
| R-PASTE.20 | When | When a push or a pull request changes the clipboard source files, their tests or the clipboard workflow file, or the operator starts the clipboard workflow by hand, the system shall run the OS clipboard tests on a GitHub-hosted Windows runner. |
| R-PASTE.21 | If | If a test is about to open the OS clipboard outside an isolated clipboard, then the system shall fail that test before it opens the clipboard. |
| R-PASTE.22 | If | If the hosted runner's OS clipboard fails the clipboard probe, then the system shall skip each OS clipboard test with the reason `runner clipboard unusable: <probe result>`. |
| R-PASTE.23 | If | If the hosted runner's OS clipboard fails the clipboard probe, then the system shall report the clipboard probe test as failed with the message `runner clipboard unusable: <probe result>`. |
| R-PASTE.24 | When | When the operator right-clicks a text box that shows a selection at the press, the system shall put the selected text on the OS clipboard. |
| R-PASTE.25 | When | When the operator right-clicks a text box that shows a selection at the press, the system shall put the selected text on the app clipboard. |
| R-PASTE.26 | When | When the operator right-clicks a text box that shows a selection at the press, the system shall leave the text and the selection of the box unchanged. |
| R-PASTE.27 | When | When the operator right-clicks a text box that shows a selection at the press, the system shall end the copy within the typed-key time plus 100 ms. |
| R-PASTE.28 | If | If another program holds the OS clipboard when the operator right-clicks a text box that shows a selection at the press, then the system shall end the copy within 2.5 seconds. |
| R-PASTE.29 | When | When the operator right-clicks a single-line box that shows no selection at the press, the system shall insert the first line of the OS clipboard text at the cursor at the press, except in the A2L Explorer filter box, while its filter field is `name` or `all`, when the text's pasted names number 2 or more (a single line with a space counts). |
| R-PASTE.30 | When | When the operator right-clicks a multi-line box that shows no selection at the press, the system shall insert the OS clipboard text at the cursor at the press. |
| R-PASTE.31 | When | When the operator right-clicks a text box that shows no selection at the press, the system shall end the paste within the typed-key time plus 100 ms. |
| R-PASTE.32 | If | If another program holds the OS clipboard when the operator right-clicks a text box that shows no selection at the press, then the system shall end the paste within 2.5 seconds. |
| R-PASTE.33 | U | The system shall give every text box the right-click of R-PASTE.24 to R-PASTE.32. |
| R-PASTE.34 | If | If a paste into a single-line box other than the Load dialog's path box holds an unsafe paste character, then the system shall insert the first line of the paste without its unsafe paste characters. |
| R-PASTE.35 | If | If a paste into a multi-line box holds an unsafe paste character, then the system shall insert the paste without its unsafe paste characters. |
| R-PASTE.36 | If | If a committed text file of the batch-101 or the batch-103 records folder holds a leak form of the redaction gate, then the system shall fail the redaction gate test. |
| R-TUI-043.10.1 | When | When the operator presses Ctrl+V in a text box, the system shall end the paste within the typed-key time plus 100 ms. |
| R-TUI-043.10.2 | If | If another program holds the OS clipboard when the operator presses Ctrl+V, then the system shall end the paste within 2.5 seconds. |

##### Copy out of a view (CTX-COPY; batch-103 Inc 1b)

| Id | Form | Requirement |
|---|---|---|
| R-COPY.1 | When | When the operator presses the copy key while a view selection exists, the system shall write the selected text to the OS clipboard. |
| R-COPY.2 | When | When the system copies text outside a text box, the system shall put the copied text in the app clipboard. |
| R-COPY.4 | When | When the operator completes a right-click on a table row, the system shall write the row name captured at the press to the OS clipboard. |
| R-COPY.6 | If | If the operator presses the copy key while nothing is selected, then the system shall leave both clipboards unchanged. |
| R-COPY.7 | When | When the system has written the whole copied text to the OS clipboard after a copy, the system shall show the copy notice. |
| R-COPY.8 | If | If the copied text is longer than the copy limit, then the system shall copy its first 65,536 characters in its place. |
| R-COPY.9 | If | If the system has written only the first 65,536 characters of the copied text, then the system shall show the cut notice. |
| R-COPY.10 | When | When the system copies text outside a text box, the system shall send the copied text to the terminal as an OSC 52 clipboard request. |
| R-COPY.11 | When | When the operator selects text in a view, including with a right-drag, or moves a table's highlighted row, the system shall leave the OS clipboard unchanged. |
| R-COPY.12 | When | When the operator completes a right-click on a view that held part of a view selection at the press, the system shall write the whole selection captured at that press to the OS clipboard. |
| R-COPY.13 | If | If the operator makes an empty right-click or a right-drag/cancelled right-button gesture, then the system shall leave both clipboards unchanged. |
| R-COPY.14 | If | If the operator makes an empty right-click or a right-drag/cancelled right-button gesture, then the system shall show no notice. |
| R-COPY.15 | When | When the system has copied a view selection on a right-click, the system shall clear the view selection. |
| R-COPY.16 | When | When the operator presses the copy key while nothing is selected, no dialog is open and no session action runs, the system shall show the quit dialog. |
| R-COPY.17 | When | When the operator answers the quit dialog with Quit, the system shall quit. |
| R-COPY.18 | U | The system shall draw `Stay (n)` as the emphasised button of the quit dialog. |
| R-COPY.19 | When | When the operator presses the copy key while nothing is selected and a session action runs, the system shall show the quit question of CTX-BUSY. |
| R-COPY.20 | If | If the operator presses the copy key while nothing is selected and a dialog is open, then the system shall open no quit dialog. |
| R-COPY.21 | When | When the operator completes a right-click on a table row, the system shall highlight that row. |
| R-COPY.22 | When | When the operator completes a right-click on a table row, the system shall keep every hex view on the rows it shows. |
| R-COPY.23 | When | When the operator presses `q` while no session action runs, the system shall show one instance of the quit dialog, whether a selection is present or absent. |
| R-COPY.24 | When | When the operator presses Ctrl+Q or chooses Quit in the command palette while no session action runs, the system shall quit immediately without the quit dialog. |
| R-COPY.25 | If | If the capped payload of a copy contains U+0000 (NUL), then the system shall refuse the copy, leave both clipboards unchanged and show the NUL refusal warning. |
| R-COPY.26 | If | If a pending A2L filter refresh comes due after the app has stopped running, then the system shall drop that refresh without an error. |

#### S7.4 · Window help (CTX-HELP)

Where the help window's focus starts and how it closes: R-DLG.8, R-DLG.2, R-DLG.9.

| Id | Form | Requirement |
|---|---|---|
| R-WHELP.1 | U | The system shall have a help section for every rail window, for Split / Join / Export and for the Reports dialog. |
| R-WHELP.2 | U | The system shall show a help chip beside the title of every window that has a help section. |
| R-WHELP.3 | U | The system shall show a help chip on the MAC View, the Issues Report and the A2B Diff. |
| R-WHELP.4 | When | When the operator presses a help chip, the system shall open the help window of its window. |
| R-WHELP.5 | When | When the operator presses `?` outside a text box while the focus is in a window that has a help section, the system shall open that window's help window. |
| R-WHELP.6 | When | When the operator presses `?` in the Reports dialog outside a text box, the system shall open the Reports help window. |
| R-WHELP.7 | When | When the system opens a help window, the system shall show the section title, the steps numbered from 1 with no gap, and the key lines, as CTX-HELP shows. |
| R-WHELP.8 | U | The system shall take a help window's key lines from the same table as the window's key-bar row 2. |
| R-WHELP.9 | When | When the operator presses ↑, ↓, PgUp, PgDn, Home or End in a help window, the system shall scroll its text. |
| R-WHELP.10 | While | While a help window's text is taller than the terminal, the system shall keep the title and `Close  esc` on screen. |
| R-WHELP.11 | U | The system shall show help text as plain text, never as markup. |
| R-WHELP.12 | U | The system shall name in a help section only keys, controls and behaviour its window has. |
| R-WHELP.13 | U | The system shall refer in a help section only to windows, folders and files the operator can open from the app. |
| R-WHELP.14 | U | The system shall write help sections without Markdown marks. |
| R-WHELP.16 | U | The system shall state in the Patch Editor's help section that each Bytes token is a hex byte of 1–2 digits with an optional `0x`, and that decimals are not accepted. |
| R-WHELP.17 | U | The system shall state in the Flow Builder's help section that a run pauses at an external step until the step is confirmed in Flow Execution. |
| R-WHELP.18 | U | The system shall state in the Reports help section that Generate new report writes one Markdown file, `<time>-report.md`, into the project's `reports\` folder. |
| R-WHELP.19 | U | The system shall state in the Reports help section that the Declared regions box starts with the regions saved with the open project and keeps the lines of the last Generate. |
| R-WHELP.20 | U | The system shall state in the A2L Explorer help section that `/` puts the cursor in the search box of the A2L Explorer's hex pane. |
| R-WHELP.21 | U | The system shall state in the Split / Join / Export help section that the window exports parts of the loaded image. |
| R-WHELP.22 | U | The system shall state in the Split / Join / Export help section that split writes `‹stem›_‹segment›.‹ext›` per range and join writes one `‹stem›_joined.‹ext›`. |
| R-WHELP.23 | U | The system shall state in the Checks help section that the list groups the entries by outcome: failed, then uncheckable, then passed. |
| R-WHELP.24 | U | The system shall state in the CRC Designer help section that coverage computes its CRCs over the ranges typed in Ranges. |
| R-WHELP.25 | U | The system shall state in the Flow Builder help section that the CRC template field names the CRC config file a CRC block reads. |
| R-WHELP.26 | U | The system shall state in the Flow Builder help section that a CRC block refuses a template the CRC Designer saves. |
| R-WHELP.15 | When | When the operator opens the Patch Editor's help window, the system shall include the steps of the Changes file notation section. |

#### S7.5 · The key bar (CTX-KEYBAR)

| Id | Form | Requirement |
|---|---|---|
| R-KEYBAR.1 | U | The system shall show the key bar of CTX-KEYBAR at the bottom of every window. |
| R-KEYBAR.2 | U | The system shall show in row 1 the global keys of CTX-KEYBAR, in that order, and no other key. |
| R-KEYBAR.3 | U | The system shall show in row 2 the shown window's name, its window keys, then its go keys after `· go`. |
| R-KEYBAR.4 | U | The system shall label each token with the palette label of its key's command. |
| R-KEYBAR.5 | While | While a key's command is switched off on the shown window, the system shall leave its token out of row 2. |
| R-KEYBAR.6 | While | While a key's condition in CTX-KEYBAR is false, the system shall show its token dimmed. |
| R-KEYBAR.7 | While | While the focus is outside the window of an owned key, the system shall show that key's token dimmed. |
| R-KEYBAR.8 | If | If row 1 is wider than the terminal, then the system shall leave out whole tokens from its end and keep `? Help`. |
| R-KEYBAR.9 | If | If row 2 is wider than the terminal, then the system shall keep the window name, leave out whole tokens from its end and end it with `? more`. |
| R-KEYBAR.10 | When | When the operator clicks a token that is not dimmed, the system shall run its key's command. |
| R-KEYBAR.11 | When | When the operator clicks a token, the system shall type nothing into the focused text box. |
| R-KEYBAR.12 | When | When the operator clicks a dimmed token, the system shall ring the bell. |
| R-KEYBAR.13 | When | When the operator clicks `? more`, the system shall show the key panel. |
| R-KEYBAR.14 | When | When the focus, the shown window or a key's condition changes, the system shall repaint the key bar. |
| R-KEYBAR.15 | When | When the operator presses a key whose token is shown and not dimmed, the system shall run its command. |



#### S7.6 · Cross-platform Linux & Windows clipboard parity (batch-2026-12-07-compare-cdfx-reports)

| Id | Form | Requirement |
|---|---|---|
| R-CLIP-LNX.1 | If | If the system runs on Linux with neither `WAYLAND_DISPLAY` nor `DISPLAY` set, then the system shall return no OS clipboard text on read and false on write without spawning any subprocess. |
| R-CLIP-LNX.2 | When | When the system reads the OS clipboard on desktop Linux with `WAYLAND_DISPLAY` set and `wl-paste` installed under a trusted binary directory, the system shall invoke `wl-paste --no-newline` with `shell=False` and decode binary stdout as UTF-8 verbatim. |
| R-CLIP-LNX.3 | When | When the system writes the OS clipboard on desktop Linux via a clipboard utility, the system shall pipe UTF-8 bytes on stdin with `stdout=DEVNULL`, `stderr=DEVNULL`, and `shell=False`. |
| R-CLIP-LNX.4 | If | If a higher-priority Linux clipboard utility is absent, exits non-zero, or times out while `DISPLAY` is set, then the system shall fall back in order from Wayland `wl-paste`/`wl-copy` to X11 `xclip` and then to `xsel`. |
| R-CLIP-LNX.5 | If | If a Linux clipboard utility name contains a path separator, is non-executable, or resides only on `PATH` outside the trusted system binary directories, then the system shall reject resolution and return no executable path. |
| R-CLIP-LNX.6 | When | When the system reads or writes clipboard text on Linux, the system shall cap payloads at 65,536 characters and emit zero clipboard payload characters to log records. |
| R-CLIP-LNX.7 | While | While running on Windows or when test harnesses override the strategy tuples, the system shall keep Windows clipboard strategies unaffected and never invoke Linux clipboard utilities on `win32`. |
| R-CLIP-LNX.8 | When | When the system displays the copy confirmation notification after writing to the OS clipboard, the system shall pass `markup=False` to the notification call. |

<a id="s8"></a>

## S8 · Change documents, apply & save-back

### Context notes (informative)

#### CTX-CHGDOC · The change document (S8.1 … S8.4)

```text
change document   A JSON file or pasted JSON text in the format below.
                  kind "change": entries to write into the image.
                  kind "check": expected values (S9). Same format.
envelope          The top-level JSON object. Fields:
  format            "s19app-changeset"
  version           "2.0"
  kind              "change" or "check"
  encoding          The name of a text codec, for example "utf-8". It turns string
                    values into bytes.
  value_mode        "text" or "codes"
  entries           A JSON array of entries.
entry             A JSON object. Fields:
  type              "bytes" or "string"
  address           Address form: a JSON string "0x" + one or more hexadecimal digits
                    (either case), or a JSON integer 0 or more (not true/false).
                    A byte address.
  bytes             (type "bytes") Byte tokens separated by whitespace. A byte token is
                    exactly two hexadecimal digits.
  value             (type "string") value_mode "text": a JSON string.
                    value_mode "codes": a JSON array of Unicode code points.
  symbol            (optional) The name of an A2L tag, beside the address, never in
                    its place.
encoded bytes     The bytes an entry writes: its byte tokens, or its value encoded
                  with the document's encoding.
span              address … address + number of encoded bytes (end not included).
v1 document       A JSON object whose format is "s19app-unified-changeset", or that has
                  both a "parameters" and a "memory" field.
declared A2L      The A2L the reader resolves symbols against.
read cap          268,435,456 bytes (256 MiB) per change file.
entry ceiling     100,000 entries per document.
run ceiling       1,048,576 bytes per entry; for a string value also 1,048,576
                  characters or code points before encoding.
Example (fake values):
  {"format": "s19app-changeset", "version": "2.0", "kind": "change",
   "encoding": "utf-8", "value_mode": "text",
   "entries": [{"type": "bytes", "address": "0x00000000", "bytes": "DE AD BE EF"},
               {"type": "string", "address": "0x00000010", "value": "ABC"}]}

File defects (each ends the read):
  F-1  the path names no file.
  F-2  the file is larger than the read cap.
  F-3  the file cannot be opened.
  F-4  the text is not JSON: not well-formed, nested deeper than the JSON reader
       allows, or not valid UTF-8.
  F-5  the top level is not a JSON object.
  F-6  the text is a v1 document.
Envelope defects (each one is reported):
  M-1  format is not "s19app-changeset".
  M-2  kind is not "change" or "check".
  M-3  encoding is not the name of a text codec.
  M-4  value_mode is not "text" or "codes".
  M-5  entries is missing or is not an array.
  M-6  version is not "2.0" (D8-20).
Entry defects, in check order:
  C-1  the entry is not a JSON object.
  C-2  type is not "string" or "bytes".
  C-3  address is not an address form.
  C-4  symbol is present but is not text, or is blank.
  C-5  symbol names no usable tag: no declared A2L, no tag of that name, or a tag
       without an address or a length.
  C-6  symbol is present and type is "string".
  C-7  (string) value is missing, empty, or of the wrong JSON type for value_mode.
  C-8  (string) value has more characters or code points than the run ceiling.
  C-9  (string) value cannot be encoded with the encoding.
  C-10 (string) the encoded value is longer than the run ceiling.
  C-11 (bytes) bytes is missing, not text, or blank.
  C-12 (bytes) a token is not a byte token.
  C-13 (bytes) there are more tokens than the run ceiling.
  C-14 the symbol's tag has another address, or another length than the encoded bytes.
collision         Two entries whose spans share an address.
session read      A read of a change or check document that the operator starts in
                  the session, one of six: (1) a Patch Editor file load (the File
                  dropdown pick, the typed-path Load, the accept of the unsaved-changes
                  popup); (2) a Patch Editor paste (Parse paste); (3) a whole-document
                  Edit JSON confirm (its validity pre-check and the paste it posts);
                  (4) a per-entry Edit JSON confirm (S10 R-TUI-058.2; the entry text
                  read as R-CHG-001.44 says); (5) a Check Editor Spec dropdown pick;
                  (6) an A2B Diff check-spec dropdown pick. Not a session read: the
                  project-load reopen of the recorded document (S11 R-PROJ-DOC) and
                  the flow PATCH and CHECK blocks (S15).
loaded A2L        The A2L the session holds at the moment of the read (the one the A2L
                  Explorer shows); none after an unload or a project close.
project's A2L file  The project file (S11 CTX-PROJECT) of kind A2L.
```

#### CTX-FINDING · Findings and status texts (S8.1 … S8.8)

```text
finding        A code, a severity (error or warning) and a message about a change
               document or a save. The same shape as an issue (S3 CTX-ISSUE), with
               artifact "changes".
finding line   [<code>] <severity>: <message>
               e.g. [CHG-COLLISION] error: change entry 0 at address 0x100 (4 bytes) …
<i>            The entry's position in the entries array, from 0.
<A>, <B>, <T>  An address: uppercase hexadecimal digits, no leading zeros.
<A8>           An address: 8 uppercase hexadecimal digits.
quoted value   <path>, <format>, <version>, <kind>, <encoding>, <value_mode>, <type>,
               <symbol>, <tag>, <typed name>, <image kind>: the value as found —
               text in single quotes, a number as its digits, a missing field or
               null as None.
<error type>   The name of the error the system got from the file system or the JSON
               reader, for example PermissionError or JSONDecodeError.
<reason>       The refusal text of the placement (S5 CTX-WORKAREA refusals).
<n> entries    "entry" when the count is 1, "entries" otherwise.
```

#### CTX-APPLY · Applying a change document (S8.5)

```text
source image      The image as loaded from the primary file (S1), before any apply.
source byte       The byte the source image holds at an address.
containment       Where an entry's span lies in the image:
  inside            every address of the span is in one range.
  partial           some address is in a range, but no single range holds the whole
                    span (it crosses a range end or a gap).
  outside           no address of the span is in the image.
  no image          no primary image is loaded.
disposition       applied (inside, written) · skipped-partial · skipped-outside ·
                  skipped-no-image · blocked.
blocked document  A change document with an error finding, or whose kind is not
                  "change".
MAC span          One address: that of a MAC record that parsed and has an address (S2).
A2L span          A tag's address … address + length; 1 byte when the tag has no
                  length or a length below 1.
owner             Among the spans of one kind that hold an address: the one with the
                  lowest start; on equal starts, the one declared first.
linkage           mac-linked (the span shares an address with a MAC span) ·
                  a2l-linked (with an A2L span) · both · standalone (neither).
lowest linked address  The lowest address of the entry's span that a span of that
                  kind holds.
change summary    Per entry, in document order: span, bytes before (applied entries
                  only), encoded bytes, disposition, linkage, linkage symbol, the
                  entry's own symbol. Per document: the count of each disposition,
                  the findings, the time of the apply (UTC, ISO 8601).
```

#### CTX-SAVEBACK · Save-back (S8.6)

```text
save-back         Writing the Patch Editor's image to a new file after an apply.
output format     The file format a save-back writes: S19 or Intel HEX.
format control    The control of the save-back prompt that shows the output format and changes it.
format suffix     `.s19` when the output format is S19; `.hex` when it is Intel HEX.
save-back prompt  The row "Save patched image as:" with a name box, the apply line, the Format
                  control, the Width control `Width: <w> bytes/line`, `Write file` and `Don't save`
                  (layout: S10, R-PE-EXPORT.1).
apply line        The line of the save-back prompt that states the result of the apply that showed
                  it (text: R-PE-EXPORT.4).
width             Data bytes per S19 record: 32 or 16.
suggested name    `<stem of the loaded file>-patched` followed by the format suffix of the output
                  format.
save name         The confirmed name reduced to its last path part (either separator;
                  a drive removed), without the spaces around it.
reserved device name  A name whose part before the first dot, without trailing dots and
                  spaces, compared case-folded with ¹ ² ³ read as 1 2 3, is CON, PRN,
                  AUX, NUL, CONIN$, CONOUT$, COM0 … COM9 or LPT0 … LPT9 (the shared
                  rule of the project names, S11).
destination       The open project's folder; the work area (.s19tool/workarea/) when no
                  project is open.
saved image       The source image plus the encoded bytes of every inside entry of the
                  open change document.
invalid range     A range that holds a byte of an invalid record (S1 R-VAL.58).
header data       The data of the S0 record of a written S19 file.
save suffix       " — <n> entries applied before this save (<A8>, …)", then, when the
                  saved image holds entries the last apply did not apply,
                  "; includes <m> entries not applied before this save (<A8>, …)".
                  No parentheses when n is 0. Addresses in document order.
```

#### CTX-WRITE · Image files the system writes (S8.7)

```text
S19 record types by the highest address of the image:
  up to 0xFFFF       data S1, terminator S9
  up to 0xFFFFFF     data S2, terminator S8
  above 0xFFFFFF     data S3, terminator S7
S19 record rules     S1 CTX-S19 (count, address width, checksum rule).
Intel HEX records    type 04 (upper 16 address bits), type 00 (data), type 01 (end of
                     file, the line :00000001FF). Record rules: S1 CTX-HEX.
```

#### CTX-VERIFY · Verify on save (S8.8)

```text
verify            Reading a written file back and comparing its image with the saved
                  image.
difference kinds  changed (both hold the address, the bytes differ) ·
                  missing in file (the saved image holds the address, the file does not) ·
                  extra in file (the file holds the address, the saved image does not).
run               A longest run of consecutive addresses of one difference kind.
mismatch summary  changed <r> run(s) / <b> byte(s), missing in file <r> run(s) / <b>
                  byte(s), extra in file <r> run(s) / <b> byte(s)
```

---

### Requirements


#### S8.1 · Reading a change document: file and envelope (CTX-CHGDOC, CTX-FINDING)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-001.1 | When | When the system reads pasted change-document text, the system shall apply the same rules as to a change file, except file defects F-1, F-2 and F-3. |
| R-CHG-001.2 | When | When the operator loads a change file by its path, the system shall find the file by the path-input rules of S5.3. |
| R-CHG-001.3 | If | If the path names no file, then the system shall record the finding `MF-PATH-UNRESOLVED` with the message `the change-file path could not be resolved — no file was opened: <path>`. |
| R-CHG-001.4 | If | If the change file is larger than the read cap, then the system shall record the finding `MF-SIZE-CAP` with the message `the change file is <n> bytes, over the 268435456-byte read cap — the file was not loaded into memory`. |
| R-CHG-001.5 | If | If the change file is larger than the read cap, then the system shall read none of its content. |
| R-CHG-001.6 | If | If the change file cannot be opened, then the system shall record the finding `MF-PATH-UNRESOLVED` with the message `the change file could not be opened — no document was loaded: <error type>`. |
| R-CHG-001.7 | If | If the text is not JSON, then the system shall record the finding `MF-JSON-PARSE` with the message `the change file is not well-formed JSON — the load produced an empty document: <error type>`. |
| R-CHG-001.8 | If | If the top level of the text is not a JSON object, then the system shall record the finding `MF-BAD-STRUCTURE` with the message `the change file is well-formed JSON but its top level is not a JSON object — the load produced an empty document`. |
| R-CHG-001.9 | If | If the text is a v1 document, then the system shall record the finding `CHG-V1-FORMAT` with the message `this is a retired v1 unified change-set document — the v2 format is 's19app-changeset' version '2.0'; v1 files are not supported and are not migrated`. |
| R-CHG-001.10 | If | If the text has a file defect, then the system shall give a document with no entries. |
| R-CHG-001.11 | If | If the text has a file defect, then the system shall record no finding other than the one of that defect. |
| R-CHG-001.12 | If | If the envelope has an envelope defect, then the system shall read none of its entries. |
| R-CHG-001.13 | If | If the envelope has more than one envelope defect, then the system shall record one finding for each of them. |
| R-CHG-001.14 | If | If the envelope has defect M-1, then the system shall record the finding `CHG-FORMAT` with the message `the change file declares format <format>, not the v2 format 's19app-changeset' — no entries were read`. |
| R-CHG-001.15 | If | If the envelope has defect M-2, then the system shall record the finding `CHG-KIND-UNKNOWN` with the message `the change file declares kind <kind>, not one of 'change' / 'check' — no entries were read`. |
| R-CHG-001.16 | If | If the envelope has defect M-3, then the system shall record the finding `CHG-ENCODING-UNKNOWN` with the message `the change file declares encoding <encoding>, which does not resolve to a text codec — no entries were read`. |
| R-CHG-001.17 | If | If the envelope has defect M-4, then the system shall record the finding `CHG-VALUE-MODE-UNKNOWN` with the message `the change file declares value_mode <value_mode>, not one of 'text' / 'codes' — no entries were read`. |
| R-CHG-001.18 | If | If the envelope has defect M-5, then the system shall record the finding `MF-BAD-STRUCTURE` with the message `the change file's 'entries' field is absent or not a JSON array — no entries were read`. |
| R-CHG-VER.1 | If | If the envelope has defect M-6, then the system shall record the finding `CHG-VERSION-UNKNOWN` with the message `the change file declares version <version>, not the v2 version '2.0' — no entries were read`. |
| R-CHG-001.19 | When | When the operator loads a change document that has no file or envelope defect, the system shall show the status `Loaded <kind>: <n> entries, <e> error(s)`. |
| R-CHG-001.20 | If | If a change document the operator loads has a file or envelope defect, then the system shall show the status `Change file not loaded: <e> error(s)`. |
| R-CHG-001.21 | When | When the operator loads a change document, the system shall show a finding line for each of its findings after the status. |

#### S8.2 · Reading entries (CTX-CHGDOC)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-001.22 | If | If an entry has an entry defect, then the system shall leave the entry out of the document. |
| R-CHG-001.23 | If | If an entry has an entry defect, then the system shall go on reading the entries that follow it. |
| R-CHG-001.24 | If | If an entry has more than one entry defect, then the system shall record only the finding of the first one in check order. |
| R-CHG-001.25 | If | If the entries array holds more than the entry ceiling, then the system shall read only the first 100,000 entries. |
| R-CHG-001.26 | If | If the entries array holds more than the entry ceiling, then the system shall record the finding `MF-ENTRY-LIMIT` with the message `the change file declares <n> entries, over the 100000-entry ceiling — the <m> entries past the ceiling were dropped`. |
| R-CHG-001.27 | If | If an entry has defect C-1, then the system shall record the finding `CHG-DECL-STRUCTURE` with the message `entry <i> is not a JSON object — the entry was skipped`. |
| R-CHG-001.28 | If | If an entry has defect C-2, then the system shall record the finding `CHG-DECL-STRUCTURE` with the message `entry <i> declares type <type>, not one of 'string' / 'bytes' — the entry was skipped`. |
| R-CHG-001.29 | If | If an entry has defect C-3, then the system shall record the finding `CHG-ADDRESS-SYNTAX` with the message `entry <i> has no valid address — expected a '0x...' hex string or a non-negative integer — the entry was skipped`. |
| R-CHG-001.30 | If | If an entry has defect C-7, then the system shall record the finding `CHG-VALUE-EMPTY` with the message `the string entry at address 0x<A> has a missing, empty, or wrong-typed 'value' field — the entry was skipped`. |
| R-CHG-001.31 | If | If an entry has defect C-8, then the system shall record the finding `MF-ENTRY-LIMIT` with the message `the string entry at address 0x<A> declares a raw value of <n> characters/code points, over the 1048576 run-length ceiling — the entry was dropped before encoding`. |
| R-CHG-001.32 | If | If an entry has defect C-9, then the system shall record the finding `CHG-ENCODE-FAIL` with the message `the string entry at address 0x<A> could not be encoded with <encoding>: <error type> — the entry was skipped`. |
| R-CHG-001.33 | If | If an entry has defect C-10, then the system shall record the finding `MF-ENTRY-LIMIT` with the message `the string entry at address 0x<A> encodes to <n> bytes, over the 1048576-byte run-length ceiling — the entry was dropped`. |
| R-CHG-001.34 | If | If an entry has defect C-11, then the system shall record the finding `CHG-VALUE-EMPTY` with the message `the bytes entry at address 0x<A> has a missing or empty 'bytes' field — the entry was skipped`. |
| R-CHG-001.35 | If | If an entry has defect C-12, then the system shall record the finding `CHG-BYTES-SYNTAX` with the message `the bytes entry at address 0x<A> has a token outside the wire grammar (whitespace-separated two-hex-digit tokens only) — the entry was skipped`. |
| R-CHG-001.36 | If | If an entry has defect C-13, then the system shall record the finding `MF-ENTRY-LIMIT` with the message `the bytes entry at address 0x<A> declares <n> bytes, over the 1048576-byte run-length ceiling — the entry was dropped`. |
| R-CHG-001.37 | U | The system shall read the hexadecimal digits a–f of an address or a byte token as the same values as A–F. |
| R-CHG-001.38 | U | The system shall measure the span of an entry in encoded bytes. |
| R-CHG-001.39 | U | The system shall put in no finding message the value or the bytes that an entry declares. |
| R-CHG-001.40 | If | If the spans of two entries share an address, then the system shall record the error finding `CHG-COLLISION` for each of the two entries. |
| R-CHG-001.41 | If | If an entry collides, then the system shall give its collision finding the message `change entry <i> at address 0x<A> (<n> bytes) collides with the entry at address 0x<B> — two declarations target the same memory`, with <B> the first entry in document order that it collides with. |
| R-CHG-001.42 | If | If an entry collides with more than one entry, then the system shall record one collision finding for it. |
| R-CHG-001.43 | U | The system shall read the example of CTX-CHGDOC as a change document with two entries and no finding. |
| R-CHG-001.44 | When | When the system reads the text of a per-entry edit (S10 R-TUI-058.2), the system shall read it as the only entry of a document with the open document's format, version, kind, encoding and value_mode. |

#### S8.3 · Symbol entries (CTX-CHGDOC; from LLR-141.1)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-SYM.1 | If | If an entry has defect C-4, then the system shall record the finding `CHG-SYMBOL-UNRESOLVED` with the message `entry <i> declares a 'symbol' that is not a tag name string — the entry was skipped`. |
| R-CHG-SYM.2 | If | If an entry has a symbol and the read has no declared A2L, then the system shall record the finding `CHG-SYMBOL-UNRESOLVED` with the message `entry <i>: the symbol <symbol> cannot be resolved — no A2L context is declared for this change-set — the entry was skipped`. |
| R-CHG-SYM.3 | If | If an entry's symbol names no tag of the declared A2L, then the system shall record the finding `CHG-SYMBOL-UNRESOLVED` with the message `entry <i>: the symbol <symbol> resolves to no tag in the declared A2L — the entry was skipped`. |
| R-CHG-SYM.4 | If | If an entry's symbol names a tag without an address or a length, then the system shall record the finding `CHG-SYMBOL-UNRESOLVED` with the message `entry <i>: the symbol <symbol> resolves to a tag without an address or length — the entry was skipped`. |
| R-CHG-SYM.5 | If | If an entry has defect C-6, then the system shall record the finding `CHG-SYMBOL-VALUE` with the message `the symbol entry at address 0x<A> (<tag>) declares a string 'value' — symbol-referenced entries carry their value as encoded bytes — the entry was skipped`. |
| R-CHG-SYM.6 | If | If an entry has defect C-14, then the system shall record the finding `CHG-SYMBOL-VALUE` with the message `the symbol <tag> resolves to address 0x<T> length <L>, which drifts from the declared address 0x<A> / <n> encoded bytes — the entry was skipped`. |
| R-CHG-SYM.7 | When | When the system resolves a symbol, the system shall match tag names without regard to case. |
| R-CHG-SYM.8 | When | When the system resolves a symbol, the system shall store the tag's own spelling as the entry's symbol. |
| R-CHG-SYM.9 | When | When the system makes a session read while an A2L is loaded, the system shall use that A2L as the declared A2L. |
| R-CHG-SYM.10 | If | If no A2L is loaded when the system makes a session read, then the system shall read the document with no declared A2L. |
| R-CHG-SYM.11 | When | When the system reads a document to run it on a variant, the system shall use the project's A2L file as the declared A2L. |
| R-CHG-SYM.12 | If | If the project has no A2L file when the system reads a document to run it on a variant, then the system shall read the document with no declared A2L. |
| R-CHG-SYM.13 | When | When the system reads a document of at most 1 000 symbol entries against a declared A2L of at most 220 040 tags, the system shall finish the read within 1.0 seconds. |

#### S8.4 · Writing and saving a change document (CTX-CHGDOC)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-WRITE.1 | When | When the system writes a change document, the system shall write the envelope fields in the order format, version, kind, encoding, value_mode, entries. |
| R-CHG-WRITE.2 | When | When the system writes a change document, the system shall write each address as `0x` and uppercase hexadecimal digits with no leading zeros. |
| R-CHG-WRITE.3 | When | When the system writes a change document, the system shall write the bytes of a bytes entry as uppercase byte tokens separated by one space. |
| R-CHG-WRITE.4 | When | When the system writes a change document, the system shall write the value of a string entry as it was declared. |
| R-CHG-WRITE.5 | When | When the system writes an entry that has a symbol, the system shall write its symbol field after its other fields. |
| R-CHG-WRITE.6 | When | When the system writes a change document, the system shall write the entries in document order. |
| R-CHG-WRITE.7 | When | When the system writes a change document, the system shall indent the JSON by 2 spaces. |
| R-CHG-WRITE.8 | When | When the system writes a change document, the system shall write each character outside ASCII as a JSON `\u` escape. |
| R-CHG-WRITE.9 | When | When the system writes a change document, the system shall end the file with a line feed. |
| R-CHG-WRITE.10 | When | When the system writes the same change document twice, the system shall write the same bytes. |
| R-CHG-WRITE.11 | When | When the system reads a change document it wrote, the system shall read the same envelope and entries. |
| R-PATCH-SAVE-FOLDER-001.1 | When | When the operator saves the open change document with no project open, the system shall place the file in `patches/` of the work area. |
| R-PATCH-SAVE-FOLDER-001.2 | When | When the operator saves an open change document of kind change with a project open, the system shall place the file in `<project>/patches/`. |
| R-PATCH-SAVE-FOLDER-001.3 | When | When the operator saves an open change document of kind check with a project open, the system shall place the file in `<project>/checks/`. |
| R-PATCH-SAVE-FOLDER-001.4 | When | When the operator saves the open change document, the system shall name the file `changes.json`. |
| R-PATCH-SAVE-FOLDER-001.5 | If | If the folder holds a file with the same content under that name or a numbered name, then the system shall use that file and write nothing. |
| R-PATCH-SAVE-FOLDER-001.6 | If | If the name is taken in the folder by a file with different content, then the system shall name the new file with the lowest free numbered name. |
| R-PATCH-SAVE-FOLDER-001.7 | When | When the system has saved the change document, the system shall show the status `Saved change-set to <name>`. |
| R-PATCH-SAVE-FOLDER-001.8 | If | If the system cannot place the change document, then the system shall record the warning finding `MF-WRITE-CONTAINMENT` with the message `the change-file write target failed work-area containment validation — no file was written: <error type>: <reason>`. |
| R-PATCH-SAVE-FOLDER-001.9 | If | If the system cannot place the change document, then the system shall show the status `Change-set write rejected - see issues`. |
| R-PATCH-SAVE-FOLDER-001.10 | When | When a change-document save ends, the system shall leave no staging file in the work area. |

#### S8.5 · Validating and applying (CTX-APPLY)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-VAL.1 | When | When the operator validates the open change document, the system shall recompute its collision findings from its current entries. |
| R-CHG-VAL.2 | When | When the operator validates the open change document, the system shall keep its other findings. |
| R-CHG-VAL.3 | When | When the operator validates the open change document, the system shall set the containment of each entry against the image. |
| R-CHG-VAL.4 | When | When a validation ends, the system shall show the status `Validate: <n> entries, <e> error(s), <w> warning(s)`. |
| R-CHG-002.1 | When | When the operator applies the open change document, the system shall first set every address that an earlier apply changed back to its source byte. |
| R-CHG-002.2 | When | When the operator applies the open change document, the system shall recompute its collision findings from its current entries. |
| R-CHG-002.3 | If | If the document is a blocked document, then the system shall give every entry the disposition `blocked`. |
| R-CHG-002.4 | If | If the document is a blocked document, then the system shall write no byte into the image. |
| R-CHG-002.5 | If | If the document has an error finding when the operator applies it, then the system shall show the status `Apply blocked: the document has <e> error(s)`. |
| R-CHG-002.6 | If | If the document's kind is not change when the operator applies it, then the system shall show the status `Apply blocked: kind <kind> cannot be applied`. |
| R-CHG-002.7 | When | When the system applies a document that is not blocked, the system shall write the encoded bytes of each inside entry at its span. |
| R-CHG-002.8 | When | When the system applies a document that is not blocked, the system shall give each inside entry the disposition `applied`. |
| R-CHG-002.9 | If | If an entry of a document that is not blocked is partial, then the system shall give it the disposition `skipped-partial`. |
| R-CHG-002.10 | If | If an entry of a document that is not blocked is outside, then the system shall give it the disposition `skipped-outside`. |
| R-CHG-002.11 | If | If no primary image is loaded when the operator applies a document that is not blocked, then the system shall give every entry the disposition `skipped-no-image`. |
| R-CHG-002.12 | If | If an entry is not inside, then the system shall write none of its bytes. |
| R-CHG-002.13 | U | The system shall add no address to the image when it applies a change document. |
| R-CHG-002.14 | When | When the system applies a change document, the system shall record the change summary of CTX-APPLY. |
| R-CHG-002.15 | When | When the system applies an entry, the system shall record its source bytes as its bytes before. |
| R-CHG-002.16 | When | When an apply ends, the system shall show the status `Apply: <a> applied, <s> skipped, <b> blocked`, with <s> the number of entries of the three skipped dispositions. |
| R-CHG-LINK.1 | When | When the system applies a change document, the system shall give each entry its linkage. |
| R-CHG-LINK.2 | U | The system shall give an entry the same disposition whatever its linkage. |
| R-CHG-LINK.3 | When | When the system gives an entry the linkage mac-linked or a2l-linked, the system shall take as its linkage symbol the name of the owner of its lowest linked address. |
| R-CHG-LINK.4 | When | When the system gives an entry the linkage both, the system shall take the MAC owner's name as its linkage symbol. |
| R-CHG-LINK.5 | If | If an entry's linkage is both and its MAC owner has no name, then the system shall take the A2L owner's name as its linkage symbol. |
| R-CHG-LINK.6 | When | When the system gives an entry the linkage standalone, the system shall give it no linkage symbol. |

#### S8.6 · Save-back (CTX-SAVEBACK)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-003.1 | When | When an apply ends with at least one applied entry on an S19 or Intel HEX image, the system shall show the save-back prompt as a shown widget whichever inspector tab was shown when the operator pressed Apply. |
| R-HEX-VERIFY-002.3 | When | When the system shows the save-back prompt, the system shall fill the name box with the suggested name. |
| R-S19-WIDTH-001.1 | When | When the system shows the save-back prompt, the system shall set the width to 32. |
| R-S19-WIDTH-001.2 | When | When the operator presses the Width control, the system shall switch the width between 32 and 16. |
| R-CHG-003.2 | When | When the operator presses `Don't save`, the system shall hide the save-back prompt. |
| R-CHG-003.3 | When | When the operator presses `Don't save`, the system shall write no file. |
| R-CHG-003.4 | When | When the operator presses `Don't save`, the system shall show the status `Patch Editor: save-back declined`. |
| R-CHG-003.5 | When | When the operator presses `Write file`, the system shall hide the save-back prompt. |
| R-CHG-003.6 | If | If no image is loaded when the operator presses `Write file`, then the system shall write no file. |
| R-CHG-003.7 | If | If no image is loaded when the operator presses `Write file`, then the system shall show the status `Patch Editor: no image loaded - nothing saved`. |
| R-CHG-003.8 | When | When the operator presses `Write file`, the system shall write the saved image to a new file in the destination. |
| R-HEX-SAVE-001.1 | When | When the system writes a save-back, the system shall write the file in the output format. |
| R-CHG-003.9 | If | If the open change document is a blocked document when the operator presses `Write file`, then the system shall write no file. |
| R-CHG-003.10 | If | If the open change document is a blocked document when the operator presses `Write file`, then the system shall show the status `Patched image not saved - <n> entries blocked - see issues`. |
| R-CHG-003.11 | When | When the system writes a save-back, the system shall use the save name as the file name. |
| R-HEX-SAVE-001.2 | If | If the save name does not end with the format suffix in any letter case, then the system shall add the format suffix. |
| R-CHG-003.12 | If | If the save name is empty or ends with a dot, then the system shall refuse the save-back with the warning finding `MF-WRITE-CONTAINMENT` and the message `the requested save-back filename is empty or ends with a dot or space after sanitization — the patched image was not written: <typed name>`. |
| R-CHG-003.13 | If | If the save name is a reserved device name, then the system shall refuse the save-back with the warning finding `MF-WRITE-CONTAINMENT` and the message `the requested save-back filename is a Windows reserved device name — the patched image was not written: <typed name>`. |
| R-CHG-003.14 | If | If the destination is not inside the work area, then the system shall refuse the save-back with the warning finding `MF-WRITE-CONTAINMENT` and the message `the save-back destination is not inside this .s19tool/workarea/ tree — the patched image was not written: <reason>`. |
| R-CHG-003.15 | If | If the system cannot place the save-back file, then the system shall refuse the save-back with the warning finding `MF-WRITE-CONTAINMENT` and the message `the save-back target failed work-area containment validation — the patched image was not written: <reason>`. |
| R-CHG-003.16 | If | If the loaded image is neither S19 nor Intel HEX, then the system shall refuse the save-back with the warning finding `CHG-SAVE-UNSUPPORTED` and the message `save-back is not supported for a <image kind> source — only an S19- or Intel HEX-loaded image can be persisted; the patched image was not written`. |
| R-CHG-003.17 | If | If the system refuses a save-back, then the system shall show the status `Patched image not saved - see issues`. |
| R-CHG-003.18 | If | If the destination holds a file with the same content under the save name or a numbered name, then the system shall use that file and write nothing. |
| R-CHG-003.19 | If | If the save name is taken in the destination by a file with different content, then the system shall name the new file with the lowest free numbered name. |
| R-CHG-003.20 | U | The system shall leave the copy of the loaded file unchanged when it writes a save-back. |
| R-CHG-003.21 | When | When the system has written a save-back, the system shall show the status `Patched image saved as <name><save suffix>`. |
| R-CHG-003.22 | If | If the saved image holds an invalid range, then the system shall show the status `Warning: <n> invalid source ranges written with new checksums, first at 0x<A8>`. |
| R-CHG-003.23 | If | If an entry of the open document is not inside when the system writes a save-back, then the system shall leave its address out of the save suffix. |
| R-S19-SAVE-REUSE-001.1 | When | When the system writes a save-back as Intel HEX, the system shall put at most 16 data bytes in each record whatever the width. |
| R-S19-S0HEADER-001.1 | When | When the system writes as S19 a save-back whose source has an S0 record with data, the system shall use that data as header data. |
| R-S19-S0HEADER-001.2 | When | When the system writes at width 32 as S19 a save-back whose source has no S0 record with data, the system shall use as header data the written file name without its non-ASCII characters, cut to 252 bytes. |
| R-S19-S0HEADER-001.3 | When | When the system writes at width 16 as S19 a save-back whose source has no S0 record with data, the system shall write empty header data. |
| R-S19-EMIT.11 | When | When the system writes as S19 a save-back whose source has a terminator, the system shall write the address of the source's terminator in the terminator. |

#### S8.7 · Writing an image file (CTX-WRITE; HLR-153 statement 2)

| Id | Form | Requirement |
|---|---|---|
| R-IMG-WRITE.1 | U | The system shall write into an image file only the addresses of the image. |
| R-IMG-WRITE.2 | U | The system shall write image files that its own reader (S1) reads back to the same image with no diagnostic. |
| R-IMG-WRITE.3 | When | When the system writes a save-back file, the system shall end each line with CR LF on Windows and with LF on other systems. |
| R-S19-EMIT.1 | When | When the system writes an image as S19, the system shall write an S0 record first, with address 0 and the header data. |
| R-S19-EMIT.2 | When | When the system writes an image as S19, the system shall write the data records in ascending address order. |
| R-S19-EMIT.3 | When | When the system writes as S19 an image whose highest address is at most 0xFFFF, the system shall write S1 data records. |
| R-S19-EMIT.4 | When | When the system writes as S19 an image whose highest address is above 0xFFFF and at most 0xFFFFFF, the system shall write S2 data records. |
| R-S19-EMIT.5 | When | When the system writes as S19 an image whose highest address is above 0xFFFFFF, the system shall write S3 data records. |
| R-S19-EMIT.6 | When | When the system writes an image as S19, the system shall write as last record the terminator of CTX-WRITE that matches the data record type. |
| R-S19-EMIT.7 | When | When the system writes an image as S19, the system shall put at most the width in data bytes in each data record. |
| R-S19-EMIT.8 | When | When the system writes an image as S19, the system shall start a new data record at the start of each range. |
| R-S19-EMIT.9 | When | When the system writes an image as S19, the system shall make every record follow the checksum rule of S1 CTX-S19. |
| R-S19-EMIT.10 | When | When the system writes an image as S19, the system shall write the records in uppercase hexadecimal. |
| R-S19-EMIT.12 | When | When the system writes an S19 file with no source terminator address, the system shall write address 0 in the terminator. |
| R-HEX-EMIT-001.1 | When | When the system writes an image as Intel HEX, the system shall put at most 16 data bytes in each type-00 record. |
| R-HEX-EMIT-001.2 | When | When the system writes an image as Intel HEX, the system shall write a type-04 record before the first data record. |
| R-HEX-EMIT-001.3 | When | When the system writes an image as Intel HEX, the system shall write a type-04 record before each data record whose upper 16 address bits differ from those of the data record before it. |
| R-HEX-EMIT-001.4 | When | When the system writes an image as Intel HEX, the system shall write the data records in ascending address order. |
| R-HEX-EMIT-001.5 | When | When the system writes an image as Intel HEX, the system shall start a new data record at the start of each range. |
| R-HEX-EMIT-001.6 | When | When the system writes an image as Intel HEX, the system shall make every record follow the checksum rule of S1 CTX-HEX. |
| R-HEX-EMIT-001.7 | When | When the system writes an image as Intel HEX, the system shall write `:00000001FF` as the last line. |
| R-HEX-EMIT-001.8 | When | When the system writes an image as Intel HEX, the system shall write no other type-01 record. |
| R-HEX-EMIT-001.9 | When | When the system writes an empty image as Intel HEX, the system shall write only the line `:00000001FF`. |
| R-HEX-EMIT-001.10 | When | When the system writes an image as Intel HEX, the system shall write the records in uppercase hexadecimal. |
| R-HEX-EMIT-001.11 | When | When the system writes an image as Intel HEX, the system shall end each type-00 record at or before the 64 KiB address boundary that follows the record's first address. |

#### S8.8 · Verify on save (CTX-VERIFY)

| Id | Form | Requirement |
|---|---|---|
| R-HEX-VERIFY-001.1 | When | When the system has written a save-back file, the system shall read the file back with the S1 reader of the output format. |
| R-HEX-VERIFY-001.2 | When | When the system has read a save-back file back, the system shall compare its image with the saved image. |
| R-HEX-VERIFY-001.3 | When | When the image read back equals the saved image, the system shall mark the save `verified`. |
| R-HEX-VERIFY-001.4 | If | If the image read back differs from the saved image, then the system shall mark the save `mismatch`. |
| R-HEX-VERIFY-001.5 | If | If the file read back has a diagnostic or an integrity notice, then the system shall mark the save `mismatch`. |
| R-HEX-VERIFY-001.6 | If | If the save is marked `mismatch`, then the system shall keep the written file. |
| R-HEX-VERIFY-001.7 | If | If the system is asked to verify a save-back file whose format is neither S19 nor Intel HEX, then the system shall raise an error instead of marking the save. |
| R-HEX-VERIFY-002.1 | When | When the system marks a save `verified`, the system shall show the status `Saved + verified: <name><save suffix>`. |
| R-HEX-VERIFY-002.2 | When | When the system marks a save `verified`, the system shall show no notice. |
| R-HEX-VERIFY-002.4 | If | If the save is marked `mismatch`, then the system shall show the status `Verify MISMATCH: <name><save suffix>`. |
| R-HEX-VERIFY-002.5 | If | If the save is marked `mismatch`, then the system shall show an error notice titled `Verify mismatch - file may not match` with the text `<name>: <mismatch summary>`. |
| R-HEX-VERIFY-002.6 | If | If the save is marked `mismatch`, then the system shall show the notice for 10 seconds. |



<a id="s9"></a>

## S9 · Checks

### Context notes (informative)

#### CTX-CHECK · Running a check document (S9.1)

```text
check document   A change document (S8 CTX-CHGDOC) whose kind is check. Each entry
                 declares an address range and its expected bytes: the entry's
                 encoded bytes.
check run        One pass of a check document over the loaded image.
containment      inside · partial · outside · no image: S8's classification of an
                 entry's range against the image ranges.
outcome          pass · fail · uncheckable, one per entry.
reason pair      (reason code, reason text). Reason codes: doc-kind · doc-fault ·
                 entry-fault · partial · outside · no-image.
blocking fault   An ERROR finding (S8) whose code is none of CHG-ADDRESS-SYNTAX,
                 CHG-BYTES-SYNTAX, CHG-VALUE-EMPTY, CHG-ENCODE-FAIL, MF-ENTRY-LIMIT,
                 CHG-COLLISION, CHG-DECL-STRUCTURE.
blocked run      A run whose document has a kind other than check, or carries a
                 blocking fault. Kind is checked first.
tainted entry    An entry whose start address is the address of a CHG-COLLISION
                 ERROR finding (S8).
checked entry    An entry of a run that is not blocked, and that is not tainted.
aggregate counts passed · failed · uncheckable: the number of entries with each outcome.
kind display     The document kind as a quoted literal (control characters escaped),
                 at most 64 characters, then "…(capped)".
code list        The blocking finding codes: sorted, no repeats, at most 5, then
                 " +<k> more".
linkage          S8's linkage classification of an entry's range against the MAC
                 records and the A2L tags, with S8's linkage symbol (R-CHG-LINK.3);
                 informative only.
```

#### CTX-CHECK-TEXT · How a run is shown (S9.2, S9.3)

```text
result row       0x<start>-0x<last> expected [<XX XX …>] actual [<XX XX …>] -> <outcome>
                 then " (<reason text>)" when the entry has a reason. Addresses in
                 uppercase hex without leading zeros; "actual [-]" when the range
                 was not read.
outcome colour   pass: green · fail: red · uncheckable: pale yellow (CTX-LEGEND, S3).
count line       Checks: <p> passed, <f> failed, <u> uncheckable
blocked line     Checks: not run — <run reason text> (<p> passed, <f> failed, <u> uncheckable)
check glyph      ✓ pass · ✗ fail · ◐ uncheckable · · not checked
patch strip      Line 1: ✓<p> ✗<f> ◐<u>. Line 2: an 8-cell bar filled in proportion
                 to passed / all entries; empty when the run has no entry.
current run      The last run started from the Patch Editor, while the document's
                 entries (type, address, bytes, in order) are the ones it ran over
                 and, since the run, no image load, MAC load or project load has
                 completed and no in-place write (S13 CTX-DESIGNER: an apply, a
                 save-back, a Save project that writes the image) has happened. Undo
                 and redo end it.
image load       A file load (Ctrl+L, a variant pick, a project's variant) that installs
                 a new S19 or Intel HEX image. A MAC load that keeps the loaded image
                 is not an image load.
MAC load         A file load of a MAC file.
```

#### CTX-CHECKS-SCREEN · The Checks screen (S9.3)

```text
Checks screen    Header "Checks" with the ? chip and the 📂 Open checks/ chip (S5, S7);
                 the aggregate line; the grouped list (border title "Checks",
                 subtitle "grouped") beside the hex peek (border title "Hex Peek").
aggregate line   Pass <p> / Fail <f> / Uncheck <u>  <8-cell bar, passed / all>
group order      fail, uncheckable, pass.
group header     <glyph> <LABEL>  (<count>)    LABEL: FAILED · UNCHECKABLE · PASSED
row cap          40 result rows across all groups.
hex peek window  The 16-byte rows from 6 rows before the row that holds the entry's
                 start address to 6 rows after it.
```

#### CTX-CHECK-EDITOR · The Check Editor (S9.4)

```text
Check Editor     Rail screen. Header "Check Editor" with the ? chip and the
                 📂 Open checks/ chip. Left, "A2L PARAMETERS": Filter input, the
                 parameter ledger, the full-name line, Include parameter and Add list. Right,
                 "REPORT FIELDS": Fields, JSON and Addendum tabs. Below: the spec row
                 (Spec dropdown, Write as input), the action row (Validate,
                 Write .chk.json, the struck text "APPLY — not available"), the field
                 count, the hint "apply: n/a — check spec" and the legend.
parameter        An A2L tag with an integer address (S2).
ledger row       ✓ when included · Parameter · Address 0x<8 hex> · Fmt · Unit
                 (element u/s/f<bits> or text, then the A2L unit; ? when unknown).
declared length  A positive non-boolean length keyword; the picker's only size source.
                 Enriched byte_size never supplies or substitutes a length.
memory row       Address (0x and hex digits, or decimal digits), Label (free text),
                 Size in bytes (1–8; empty means 1).
field            An included parameter (its address and byte size) or a memory row.
                 Order: included parameters in inclusion order, then memory rows.
declared field   A field loaded from a spec, or a field included in this session whose
                 whole range has bytes in the loaded image.
spec             The check document Write writes: one bytes entry per declared field,
                 in field order, kind check (S8 wire form). Expected bytes: D9-11.
check home       With an open project: <project>/checks/. Without: workarea/patches/
                 (S5 CTX-WORKAREA).
Fields tab       Head line: <n> field(s): <p> param(s) · <m> memory row(s).
                 One line per field: "◆ 0x<8 hex> <name>" for a parameter,
                 "▪ 0x<8 hex> <u8|u16|u32|u64|<n>B> <label>" for a memory row
                 ("memory row" when it has no label). Then MEMORY LOCATIONS (table
                 Address · Label · Fmt), the memory inputs, Add row, Remove row, the
                 status line and the verdict rows.
Addendum tab     "## Checks", then "· <n> fields → A2B diff report · apply: n/a —
                 check spec", then up to 6 lines "· 0x<address> <name>", then
                 "  … <k> more".
spec list        Without an open project: every change document (*.json, not a link)
                 of the check home, named by its file name, sorted by name. With an
                 open project: every such file of the check home, named
                 checks/<file name>, sorted by name; then every such file of
                 workarea/patches/, named library/<file name>, sorted by name. Each is
                 labelled " CHECK" (name ends .chk.json) or " PATCH".
legend           ✓ included   ◆ parameter field   ▪ memory-row field
field set        The fields of the Check Editor: the included parameters in inclusion
                 order, then the memory rows in table order.
field loaded from a spec  A field that stands for one entry of the last picked spec (its
                 spec entry) and has stayed in the field set since with its spec
                 entry's address and byte count: a field the pick created, or the
                 memory row the system put in place of such a parameter when the
                 loaded A2L changed (R-CHKED.56). Its expected bytes belong to that
                 address and byte count. A parameter excluded and included again, and
                 a memory row removed and added again, are fields included in this
                 session.
field included in this session  Any field of the field set that is not a field
                 loaded from a spec.
still lists      After the loaded A2L changes, the loaded A2L still lists an included
                 parameter when it lists the parameter's name and, for a field loaded
                 from a spec, gives that name its spec entry's address and byte count.
                 A parameter loaded from a spec that the loaded A2L lists at another
                 address or with another byte count, or does not list, is no longer
                 listed.
in-place write   As S13 CTX-DESIGNER defines it.
validation results  The verdict rows Validate paints in the Fields tab and the status
                 line above them. Cleared: 0 verdict rows and the status line
                 "Validate compares fields to the image".
named parameter of a spec entry  The parameter of the loaded A2L whose name is the
                 entry's symbol, when the loaded A2L lists it with the entry's address
                 and byte count; when the entry has no symbol, or a symbol the loaded
                 A2L does not list, the one parameter of the loaded A2L whose address
                 and declared length are the entry's address and byte count, when
                 exactly one has them. An entry has no named parameter when no A2L is
                 loaded; when its symbol names a listed parameter with another address
                 or byte count (the address rule is not tried then); when no parameter
                 or more than one has its address and byte count (and no symbol names
                 one of them); or when an earlier entry of the same spec has the same
                 named parameter. The entry's symbol is the tag spelling the read
                 records when it resolves the entry through the loaded A2L (S8
                 R-CHG-SYM.9).
```

---

### Requirements


#### S9.1 · Running a check document (CTX-CHECK)

| Id | Form | Requirement |
|---|---|---|
| R-CHK-001.1 | U | The system shall give each entry of a check run exactly one outcome: pass, fail or uncheckable. |
| R-CHK-001.2 | U | The system shall write nothing to the image during a check run. |
| R-CHK-001.3 | If | If the kind of the document to run is not `check`, then the system shall block the run with the reason code `doc-kind`. |
| R-CHK-001.4 | If | If a check document carries a blocking fault, then the system shall block the run with the reason code `doc-fault`. |
| R-CHK-001.5 | If | If a run is blocked, then the system shall give every entry the outcome uncheckable. |
| R-CHK-001.6 | If | If an entry of a run that is not blocked is tainted, then the system shall give it the outcome uncheckable. |
| R-CHK-001.7 | When | When the system checks a checked entry that is inside the image, the system shall compare its expected bytes with the image bytes of its range. |
| R-CHK-001.8 | When | When the image bytes of a checked entry equal its expected bytes, the system shall give the entry the outcome pass. |
| R-CHK-001.9 | When | When the image bytes of a checked entry differ from its expected bytes, the system shall give the entry the outcome fail. |
| R-CHK-001.10 | If | If a checked entry is partial, outside or has no image, then the system shall give it the outcome uncheckable. |
| R-CHK-001.11 | U | The system shall give each run its aggregate counts. |
| R-CHK-001.12 | U | The system shall classify the linkage of every entry of a run, whatever its outcome. |
| R-CHK-002.1 | If | If a run is blocked with `doc-kind`, then the system shall give it the run reason text `this is a change-set (kind <kind display>), not a check-set — Run checks needs kind 'check'`. |
| R-CHK-002.2 | If | If a run is blocked with `doc-fault`, then the system shall give it the run reason text `document carries <n> error-severity declaration fault(s) [<code list>] — fix the document before running checks`, where n counts the blocking findings. |
| R-CHK-002.3 | If | If a run is blocked, then the system shall give each entry the reason pair (`<run reason code>`, `run blocked [<run reason code>]`). |
| R-CHK-002.4 | If | If an entry is tainted, then the system shall give it the reason pair (`entry-fault`, `entry at 0x<start> carries [CHG-COLLISION] — see declaration faults`). |
| R-CHK-002.5 | If | If a checked entry is partial, then the system shall give it the reason pair (`partial`, `range partially outside the loaded image [partial]`). |
| R-CHK-002.6 | If | If a checked entry is outside, then the system shall give it the reason pair (`outside`, `range outside the loaded image [outside]`). |
| R-CHK-002.7 | If | If no image is loaded, then the system shall give each checked entry the reason pair (`no-image`, `no image loaded`). |
| R-CHK-002.8 | When | When an entry's outcome is pass or fail, the system shall give it no reason. |

#### S9.2 · Results in the Patch Editor (CTX-CHECK-TEXT)

The Run checks button and its help text are S10 (R-PATCH-CHECKS-CLARITY-001).

| Id | Form | Requirement |
|---|---|---|
| R-CHK-PE.1 | When | When a check run started from the Patch Editor ends, the system shall show one result row per entry, in document order, on the Checks tab. |
| R-CHK-PE.2 | When | When a check run started from the Patch Editor ends, the system shall colour each result row with its outcome colour. |
| R-CHK-PE.3 | When | When a check run that is not blocked ends, the system shall show the count line as the Checks tab status. |
| R-CHK-PE.4 | If | If a check run started from the Patch Editor was blocked, then the system shall show the blocked line as the Checks tab status. |
| R-CHK-PE.5 | When | When a check run started from the Patch Editor ends, the system shall show the patch strip on the Checks tab. |
| R-CHK-PE.6 | When | When a check run started from the Patch Editor ends, the system shall write its count line or blocked line to the status log. |
| R-CHK-PE.7 | When | When a check run started from the Patch Editor ends, the system shall write one status line `[<code>] <severity>: <message>` per finding of the document. |
| R-CHK-PE.8 | While | While the Checks tab is shown and a current run with n entries exists, the system shall show the inspector subtitle `<n> checked`. |
| R-CHK-PE.9 | While | While the Checks tab is shown and no current run exists, the system shall show the inspector subtitle `no run yet`. |
| R-CHK-PE.10 | While | While no current run exists, the system shall show `No check run yet: press Run checks.` as the Checks tab status. |
| R-CHK-PE.11 | While | While no current run exists, the system shall show the patch strip with zero counts and an empty bar. |
| R-CHK-PE.12 | While | While no current run exists, the system shall show no result row on the Checks tab. |
| R-CHK-PE.13 | While | While a current run exists, the system shall lead each ledger row's Kind cell with the check glyph of that entry's outcome. |
| R-CHK-PE.14 | While | While no current run exists, the system shall lead each ledger row's Kind cell with `·`. |
| R-CHK-PE.15 | U | The system shall colour the check glyphs ✓ green, ✗ red, ◐ pale yellow and · grey. |
| R-CHK-PE.16 | U | The system shall show result rows and run reasons in the Patch Editor as plain text, never as markup. |

#### S9.3 · The Checks screen (CTX-CHECKS-SCREEN)

With no file loaded the screen shows the empty state (S5 R-TUI-029.4).

| Id | Form | Requirement |
|---|---|---|
| R-CHKS.1 | When | When the operator opens the Checks screen, the system shall show the current run. |
| R-CHKS.2 | When | When a check run started from the Patch Editor ends, the system shall update the Checks screen. |
| R-CHKS.3 | When | When the operator undoes or redoes a Patch Editor change, the system shall update the Checks screen. |
| R-CHKS.4 | If | If a file is loaded and no current run exists, then the system shall show the note `No check run yet — run checks from the Patch Editor.` in the grouped list. |
| R-CHKS.5 | When | When the Checks screen shows a current run, the system shall group its result rows by outcome in the group order. |
| R-CHKS.6 | When | When the Checks screen shows a current run, the system shall lead each non-empty group with its group header. |
| R-CHKS.7 | When | When the Checks screen shows a current run, the system shall colour each group header and result row with the group's outcome colour. |
| R-CHKS.8 | When | When the Checks screen shows a current run, the system shall show the aggregate line above the grouped list. |
| R-CHKS.9 | While | While no current run exists, the system shall show the aggregate line with zero counts and an empty bar. |
| R-CHKS.10 | If | If a current run holds more than 40 entries, then the system shall show the first 40 result rows in group order and the note `More check entries than shown — see the Patch Editor.` |
| R-CHKS.11 | If | If a current run holds no entry, then the system shall show the note `No check entries to group.` |
| R-CHKS.12 | When | When a result row's entry is linked, the system shall show the entry's linkage symbol in a cell beside the row. |
| R-CHKS.13 | When | When the operator activates a result row by click or Enter, the system shall show the hex peek window of that entry's start address. |
| R-CHKS.14 | U | The system shall show reasons and linkage symbols on the Checks screen as plain text, never as markup. |

#### S9.4 · The Check Editor (CTX-CHECK-EDITOR)

| Id | Form | Requirement |
|---|---|---|
| R-CHKED.1 | When | When the operator opens the Check Editor, the system shall list in the ledger's pages every parameter of the loaded A2L, one row each. |
| R-CHKED.2 | If | If no A2L is loaded, then the system shall show the line `No A2L parameters — load an A2L (^L) to list them.` under the ledger. |
| R-CHKED.3 | When | When the operator types in Filter, the system shall list only the parameters whose name contains the filter text, ignoring case. |
| R-CHKED.4 | If | If no parameter matches the filter, then the system shall show the line `No parameter matches the filter.` under the ledger. |
| R-CHKED.5 | U | The system shall show every ledger address in full. |
| R-CHKED.6 | If | If a parameter name is wider than its column, then the system shall show its first dot-separated part, one `…` and the end of the name that fills the column. |
| R-CHKED.7 | When | When the operator highlights a ledger row, the system shall show its address, its Fmt · Unit and its name on the full-name line. |
| R-CHKED.8 | When | When the operator presses Include parameter, space or Enter on a ledger row, the system shall toggle that parameter's inclusion. |
| R-CHKED.9 | U | The system shall mark each included parameter with `✓` in the ledger. |
| R-CHKED.10 | When | When the operator returns to the Check Editor, the system shall keep included every parameter that the loaded A2L still lists. |
| R-CHKED.11 | When | When the operator presses Add row, the system shall add a memory row from the Address, Label and Size inputs. |
| R-CHKED.12 | If | If the Address input is not `0x` followed by hex digits, or decimal digits, then the system shall refuse the memory row with the Fields status `Check Editor: bad memory address '<text>'.` |
| R-CHKED.13 | If | If the Size input is a number outside 1–8, then the system shall refuse the memory row with the Fields status `Check Editor: size must be 1..8 bytes, got <n>.` |
| R-CHKED.14 | If | If the Size input is not empty and not a number, then the system shall refuse the memory row with the Fields status `Check Editor: bad size '<text>'.` |
| R-CHKED.15 | When | When the operator presses Remove row, the system shall remove the highlighted memory row. |
| R-CHKED.16 | When | When the field set changes, the system shall show the Fields tab lines of CTX-CHECK-EDITOR. |
| R-CHKED.17 | If | If no field is included, then the system shall show `No fields included yet.` under the Fields head line. |
| R-CHKED.18 | When | When the field set changes, the system shall show the field count `<n> field(s) → report` in the action row. |
| R-CHKED.19 | When | When the operator opens the JSON tab, the system shall show the spec that Write would write. |
| R-CHKED.20 | If | If the JSON tab text is longer than 5000 lines, then the system shall show its first 5000 lines and the line `showing 5000 of <N> lines`. |
| R-CHKED.21 | When | When the field set changes, the system shall show the Addendum tab text of CTX-CHECK-EDITOR. |
| R-CHKED.22 | U | The system shall offer no apply action in the Check Editor. |
| R-CHKED.23 | U | The system shall show the struck text `APPLY — not available` in the Check Editor's action row. |
| R-CHKED.24 | When | When the operator presses Write .chk.json, the system shall write the spec of the declared fields. |
| R-CHKED.25 | When | When the system builds a spec, the system shall take as the expected bytes of a field included in this session the image bytes of its range. |
| R-CHKED.26 | When | When the system builds a spec, the system shall take as the expected bytes of a field loaded from a spec the bytes that spec declared. |
| R-CHKED.27 | If | If a field is not a declared field, then the system shall leave it out of the spec. |
| R-CHKED.28 | If | If fields were left out of a spec, then the system shall show the status `Check Editor: <k> field(s) outside the loaded image — not declared.` |
| R-CHKED.29 | When | When the operator writes a spec, the system shall name it after the Write as input, or `spec.chk.json` when the input is empty. |
| R-CHKED.30 | If | If the Write as name does not end with `.chk.json`, then the system shall append `.chk.json` to it. |
| R-CHKED.31 | When | When the operator writes a spec, the system shall place it in the check home. |
| R-CHKED.32 | When | When a spec is written, the system shall show the status `Check Editor: wrote <listed name> (<n> fields, kind=check).`, where `<listed name>` is the written file's value in the Spec list: `checks/<name>` with a project open, `<name>` without one. |
| R-CHKED.33 | When | When a spec is written, the system shall refresh the spec lists of the Check Editor, the Patch Editor and the A2B Diff screen. |
| R-CHKED.34 | If | If the writer refuses a spec, then the system shall show the status `Check Editor: spec NOT written.` |
| R-CHKED.35 | If | If the writer refuses a spec, then the system shall show `Write refused: <codes>.` as the Fields status. |
| R-CHKED.36 | When | When the operator presses Validate, the system shall run the spec that Write would write against the loaded image. |
| R-CHKED.37 | When | When a Validate run ends, the system shall show one result row per entry, coloured by outcome, under the memory form. |
| R-CHKED.38 | When | When a Validate run ends, the system shall show `validation complete` as the Fields status. |
| R-CHKED.39 | When | When a Validate run ends, the system shall write its count line to the status log. |
| R-CHKED.40 | When | When the operator opens the Check Editor, writes a spec, or a project load or a Save project completes, the system shall fill the Spec dropdown with the spec list. |
| R-CHKED-041.1 | When | When the operator picks a spec, the system shall replace the field set with one field per entry of the spec. |
| R-CHKED-041.2 | When | When the operator picks a spec, the system shall include the named parameter of each entry that has one, in entry order. |
| R-CHKED-041.3 | If | If an entry of a picked spec has no named parameter, then the system shall load it as a memory row with no label. |
| R-CHKED.42 | When | When the operator picks a spec, the system shall set the Write as input to the spec's name ending in `.chk.json`. |
| R-CHKED.43 | When | When the operator picks a spec, the system shall show the status `Check Editor: loaded '<name>' (<n> fields).` |
| R-CHKED.44 | If | If the picked file is a link or lies outside its folder, then the system shall refuse it with the status `Check Editor: file '<name>' is outside the patches folder — not loaded.` |
| R-CHKED.45 | If | If the picked file carries an ERROR finding, then the system shall write one status line `[<code>] <severity>: <message>` per finding. |
| R-CHKED.46 | If | If the picked file carries an ERROR finding, then the system shall refuse it with the status `Check Editor: spec NOT loaded.` |
| R-CHKED.47 | If | If the picked document's kind is not `check`, then the system shall refuse it with the status `Check Editor: '<name>' is a kind='<kind>' document — not a check spec.` |
| R-CHKED.48 | U | The system shall show parameter names, labels and file names in the Check Editor as plain text, never as markup. |
| R-CHKED.49 | While | While the Check Editor is shown at 118 × 54 or more, the system shall show Validate and Write .chk.json without scrolling. |
| R-CHKED.50 | While | While the Check Editor is shown below 118 × 54, the system shall keep every control reachable by scrolling. |
| R-CHKED.51 | U | The system shall show every Check Editor button as a one-row chip. |
| R-CHKED.52 | U | The system shall give Write .chk.json the only filled style of the Check Editor. |
| R-CHKED.53 | U | The system shall show the Check Editor legend of CTX-CHECK-EDITOR under the action row. |
| R-CHKED.54 | When | When the system writes a spec, the system shall keep the field set unchanged. |
| R-CHKED.55 | If | If the loaded A2L no longer lists a parameter included in this session when the operator returns to the Check Editor, then the system shall drop that parameter from the field set. |
| R-CHKED.56 | If | If the loaded A2L no longer lists a parameter loaded from a spec when the operator returns to the Check Editor, then the system shall replace that parameter in the field set with a memory row with no label that has the address, byte count and expected bytes of its spec entry. |
| R-CHKED.57 | When | When the system makes an in-place write to the loaded image, the system shall clear the Check Editor's validation results. |
| R-CHKED.58 | U | The system shall show every widget with an id of the Check Editor in at least one state of the Check Editor. |




#### S9.5 · Shared Check/Patch parameter picker (batch-103 Inc 6)

| Id | Form | Requirement |
|---|---|---|
| R-PICKER-CORRECT.001 | When | When either editor populates its parameter picker, the system shall store each row's declared length as its size without consulting enriched `byte_size`. |
| R-PICKER-CORRECT.002 | When | When either editor lists an array, value block, curve/map or text object, the system shall report the object's whole declared byte length. |
| R-PICKER-CORRECT.003 | When | When either editor paints a parameter's `Fmt · Unit`, the system shall show the definition's element format and unit rather than deriving format from total byte length. |
| R-PICKER-CORRECT.004.1 | If | If a listed parameter has no declared length, then the system shall retain its size as missing. |
| R-PICKER-CORRECT.004.2 | If | If a listed parameter has no declared length, then the system shall not substitute one byte or enriched `byte_size` for its size. |
| R-PICKER-CORRECT.005 | If | If the operator activates `Use parameter` on a row whose length is missing, then the system shall clear Bytes, leave the document unchanged and paint `Parameter has no length — Bytes not prefilled.` |
| R-PICKER-CORRECT.006 | When | When the operator activates `Use parameter` on a fully mapped multi-byte object, the system shall populate Address and every declared byte in ascending address order without modifying the document. |
| R-PICKER-CORRECT.007 | If | If any byte of a multi-byte object is unavailable in the current image, then the system shall clear Bytes and paint `Parameter address loaded; image bytes unavailable.` without zero-filling or modifying the document. |
| R-PICKER-CORRECT.008.1 | If | If a declared length exceeds `MAX_A2L_DECODE_BYTES`, then the system shall skip byte iteration and paint the existing over-cap status. |
| R-PICKER-CORRECT.008.2 | When | When a declared length equals `MAX_A2L_DECODE_BYTES`, the system shall attempt the full read. |
| R-PICKER-CORRECT.009 | When | When a Check spec entry names a loaded parameter, the system shall match it only when both the entry address and entry byte count equal the picker's declared address and full length. |
| R-PICKER-CORRECT.010 | When | When a changed A2L generation repopulates Check, the system shall apply the existing spec demotion rule using the new full declared length. |
| R-PICKER-CORRECT.011 | When | When the Patch Editor is shown, the system shall present the shared pick-mode selector with include and `Add list` controls and no duplicate Check ids. |
| R-PICKER-CORRECT.012 | When | When the operator activates Patch `Add list`, the system shall open the shared bulk modal with its multiline area, exact instruction, include action and close action. |
| R-PICKER-CORRECT.013 | When | When the operator confirms a Patch bulk list, the system shall include each exact case-sensitive source match once in list order while preserving earlier picks and unique-name counts. |
| R-PICKER-CORRECT.014 | When | When a Patch bulk list completes, the system shall paint the shared exact summary, including the first-missing and no-match alternatives. |
| R-PICKER-CORRECT.015 | When | When Patch bulk selection changes or its modal closes, the system shall preserve the ledger page and Patch document state. |
| R-PICKER-CORRECT.016 | When | When the operator uses `Use parameter` after a Patch bulk include, the system shall transfer only the highlighted row using its full declared length. |
| R-PICKER-CORRECT.017 | When | When the picker paints an A2L/I-2 string on a picker-owned surface, the system shall render it literally with markup off, C0/C1 controls replaced by U+FFFD and long content clipped with an ellipsis. |
| R-PICKER-CORRECT.018 | When | When A2L population is requested, the system shall preserve the unchanged-signature no-op and describe each changed generation once per picker before painting current lengths/formats. |
| R-PICKER-CORRECT.019 | When | When a 13,990-object A2L populates a picker, the system shall finish its single batch describe within 2.0 seconds and perform no describes during filter/page rebuilds. |
| R-PICKER-CORRECT.020 | When | When the Patch Editor uses its pick controls, the system shall keep its filter row, Use parameter row and use-status line contained at supported widths. |
| R-PICKER-CORRECT.021 | If | If any included Check parameter has no declared length, then the system shall refuse Validate and Write with `Check Editor: parameter has no length — validate/write refused.` before posting an action or reading image bytes. |

#### S9.6 · Parameter bulk add (from batch-102 Inc 4; the Patch half is S9.5)

| Id | Form | Requirement |
|---|---|---|
| R-B102-BULK.1 | When | When the operator activates the parameter bulk-add control, the system shall open a modal containing a multiline text area, the instruction `Separate names with new lines, commas, semicolons or spaces.`, an include action and a close action. |
| R-B102-BULK.2 | When | When the operator confirms a bulk list, the system shall split the text on new lines, commas, semicolons and whitespace, trim each token and ignore empty tokens. |
| R-B102-BULK-003.1 | When | When one or more parsed names exactly match available A2L parameter names, the system shall include each matching name once, preserving the list order and existing picks. |
| R-B102-BULK-003.2 | When | When one or more parsed names exactly match available A2L parameter names, the system shall add no second pick of a name that is already included. |
| R-B102-BULK-004.1 | When | When a bulk list that parses to at least one parameter name completes, the system shall paint the summary `Included <n> · already included <n> · not found <n>`. |
| R-B102-BULK-004.2 | If | If a completed bulk list has a non-zero not-found count, then the system shall append ` — first missing: <name>` to the summary. |
| R-B102-BULK-005.1 | If | If the pasted buffer parses to zero parameter names, then the system shall paint `No listed parameters found.` |
| R-B102-BULK-005.2 | If | If the pasted buffer parses to zero parameter names, then the system shall leave the included parameters unchanged. |
| R-B102-BULK-005.3 | If | If a bulk list's parsed names match no available A2L parameter name, then the system shall name the first missing parameter in the summary of R-B102-BULK-004.1. |
| R-B102-BULK-006.1 | U | The system shall treat the names pasted into the bulk-add modal as literal text. |
| R-B102-BULK-006.2 | U | The system shall paint file-derived names in the bulk-add modal with zero markup spans. |
| R-B102-BULK-007.1 | When | When the operator closes the bulk-add modal after a successful include, the system shall update the Check Editor preview and picked count. |
| R-B102-BULK-007.2 | If | If the parameter ledger page content is unchanged when the operator closes the bulk-add modal, then the system shall keep the parameter ledger page without a rebuild. |

#### S9.7 · Paged parameter picker (from batch-102 Inc 3 and Inc 5; refined by S9.5)

| Id | Form | Requirement |
|---|---|---|
| R-B102-PE.5 | When | When the operator re-enters the Patch Editor while the same A2L signature remains active, the system shall preserve the picker filter, page and highlighted parameter. |
| R-B102-SEL.1 | When | When the Check Editor receives A2L parameters, the system shall store them in the shared picker and render at most 200 parameter rows for the current filter and page. |
| R-B102-SEL-002.1 | When | When the operator changes the parameter filter, the system shall debounce the rebuild for 150 ms and then render the first matching page. |
| R-B102-SEL-002.2 | While | While the filtered result has more than 200 parameters, the system shall render the count `<shown> of <total> shown — refine filter.` |
| R-B102-SEL.3 | When | When the operator activates include on a highlighted picker row, the system shall toggle only that row's mark and refresh the collected-fields preview without rebuilding the parameter ledger. |
| R-B102-SEL-004.1 | When | When the operator reopens the Check Editor with the same A2L signature, the system shall preserve the current filter page and included parameters. |
| R-B102-SEL-004.2 | When | When the operator reopens the Check Editor with the same A2L signature, the system shall not repopulate the picker. |
| R-B102-SEL-005.1 | When | When a filtered result has more than 200 rows and the operator activates next or previous, the system shall render the adjacent page. |
| R-B102-SEL-005.2 | While | While the picker shows its first page, the system shall disable previous. |
| R-B102-SEL-005.3 | While | While the picker shows its last page, the system shall disable next. |

<a id="s10"></a>

## S10 · Patch Editor

### Context notes (informative)

#### CTX-PE · The Patch Editor screen (S10.1)

```text
Patch Editor    Rail screen. Header "Patch Editor" with the ? chip and the
                📂 Open patches/ chip (S5, S7). Top to bottom: the identity ribbon;
                the filter row; the staging sheet; the landing pane; the file row;
                the document row; the save-back prompt while it is shown; the legend.
identity ribbon <file name> · <kind> for a file-backed document;
                draft · <kind> for a draft.
filter row      CTX-PE-DEF. The shared parameter picker rides this row.
staging sheet   CTX-PE-DEF.
landing pane    CTX-PE-DEF. Tab chips Patch script, Inspector, JSON and Checks over one pane.
  Patch script  The ledger (CTX-PE-LEDGER) with no border of its own.
  Inspector     The before → after strip (border title BEFORE → AFTER); the entry
                form (Address, String, Bytes); Add, Edit, Remove, Edit JSON (per
                entry); the tally; the Use parameter row and its status line.
  JSON          LOADED DOCUMENT · read-only, the JSON stamp, the read-only JSON view;
                the paste heading and the paste gauge, the paste buffer, Parse
                pasted, Edit JSON; the history strip, Undo, Redo; Execute over
                variants (scope button, Execute scope, scope line).
  Checks        The findings list, the check status, the patch strip and the result
                rows (S9.2), Run checks and its help.
file row        File: the dropdown (prompt "Change files in patches/"), the path
                input, Load, Refresh.
document row    Validate, Apply loaded changes, Save.
legend          ✓ check passed   ✗ check failed   ◐ uncheckable   · not checked   -- byte not in the image
save-back prompt  S8 CTX-SAVEBACK. Hidden until an apply reveals it; it sits under the
                document row (R-PE-EXPORT.1).
before/after control  "Before/after report available:" and Write before/after report.
                It sits with the save-back prompt.
scope labels    active variant · all variants · per assignment (cycle order).
```

#### CTX-PE-DOC · The document (S10.2 … S10.8)

```text
document        The one change document (S8) the Patch Editor edits.
file-backed     The document was read from a file (Load, the dropdown); the file is
                its source.
draft           Any other document: the empty one at start, a parsed paste, and
                edits of those.
dirty flag      Set while the document or the paste buffer holds unsaved changes.
unparsed paste text  The paste buffer's text when it is not empty, not the example, and
                not the text of the last successful Parse pasted.
session action  A file load, an A2L load, a project load or a Save project while it runs
                (S6, the busy refusal).
change home     With an open project: <project>/patches/ for kind change,
                <project>/checks/ for kind check. Without: workarea/patches/ (S5).
change list     Without an open project: every *.json file of workarea/patches/ that is
                not a link, named by its file name, sorted by name. With an open
                project: every such file of <project>/checks/ and of <project>/patches/,
                named checks/<file name> and patches/<file name>, sorted by name; then
                every such file of workarea/patches/, named library/<file name>, sorted
                by name.
findings list   "Declaration faults: <n>", then one line per finding of the document:
                [<code>] <severity>: <message>
finding line    The status line [<code>] <severity>: <message> (one per finding).
history         Up to 20 earlier copies of the document (undo steps) and the copies
                that undo stepped over (redo steps).
history strip   ↶ <b> back  ↷ <f> fwd  <b+f>/20, then the line ctrl+z / ctrl+y
                (b, f = undo and redo steps).
linked folder   A folder that is a symbolic link or, on Windows, a junction, at any
                level from the work area down to the file, also when it points inside
                the open project.
```

#### CTX-PE-INPUT · The entry form (S10.3)

```text
Address field   0x followed by hex digits, or decimal digits (S1 decision 1).
Bytes field     Tokens split by spaces or commas; each token 1–2 hex digits with an
                optional 0x (HLR-161).
String field    Text, encoded with the document's encoding (utf-8 for a new document).
built entry     Bytes field not empty: a bytes entry of those bytes. Otherwise String
                field not empty: a string entry of that text.
placeholders    Address 0x100 · String text (document encoding) ·
                Bytes hex bytes, e.g. DE AD BE EF
```

#### CTX-PE-LEDGER · Ledger and tally (S10.4)

```text
ledger row      Kind: the check glyph (S9.2), then string or bytes ·
                Address: 0x<hex, uppercase> ·
                Value / bytes: the string, or the first 8 bytes as XX XX …, then
                " .. (<n> bytes)" when longer ·
                Status: inside, partial, outside or unvalidated-no-image (S8), then
                " / fault" when an ERROR finding names the entry's address ·
                Linkage: from the last apply (S8), "-" before one.
role colours    Kind: purple #b565f3, the check glyph in its own colour (S9) ·
                Address: cyan #7dd3fc (S3 CTX-LEGEND) · Value / bytes: the text
                colour #e9e9e9 (S6 CTX-THEME) · Status and Linkage: no role colour.
ledger subtitle <n> entry or <n> entries, then " ●" while the dirty flag is set.
tally           DOCUMENT; a 12-cell bar (one cell per entry in its status colour while
                the entries fit, else proportional); "<n> entries · <i> inside ·
                <p> partial"; "<o> outside · <f> faults", then " · <u> no image" when
                u > 0. With no entry: DOCUMENT and "0 entries".
```

#### CTX-PE-STRIP · The before → after strip (S10.5)

```text
row width       The largest of 4, 8, 16 or 32 bytes whose line fits the inspector.
strip row       Three lines: the row address (8 hex digits) and "+X" per column
                (X = the low hex digit of that column's address); "was" and the
                image bytes; "now" and the bytes the entry writes. The first row
                starts at the entry's address rounded down to the row width; places
                outside the entry repeat their image byte.
changed byte    A byte of the entry whose image byte is missing or different.
summary line    <m> B @ 0x<8 hex> · <c> changed
missing byte    --
```

#### CTX-PE-JSON · The JSON tab (S10.6)

```text
JSON stamp      <n> entry|entries · <HH:MM:SS> · saved|unsaved changes;
                before any document: "no document yet", then " · unsaved changes"
                while the dirty flag is set.
example         S8's example change-set: bytes DE AD BE EF at 0x00000000 and the
                string ABC at 0x00000010.
paste heading   PASTE BUFFER · example, or PASTE BUFFER · editable.
paste gauge     <used ÷ 1024, one decimal>K / 64.0K (K = 1024 characters; the
                64 KiB cap is S7's).
JSON hues       Keys, strings, numbers and true / false / null each in its own hue;
                none of them an outcome colour (S9).
popup lines     7 on an 80 × 24 screen, 13 on a 120 × 30 screen: the line floor of the
                change-set JSON popup's text box.
```

#### CTX-PE-DEF · Edit by definition (S10.10; batch-103 Inc 8/8b)

```text
filter row       One terminal row above the sheet: the shared picker's filter input, its status
                 `<n> of <m> shown`, Prev, `Page <p>/<q>`, Next, Include parameter, Add list. The
                 compact filter row paints Prev, Next and Include parameter `<`, `>` and `▽ Pick`.
staging sheet    The window with border title `STAGING SHEET` and border subtitle
                 `enter edit · ↑↓ row · arrays open the bench`. Top to bottom: the grid scroller
                 (the header line, the header rule, the sheet rows of the row window, the expanded
                 object under the selected row, and the horizontal scrollbar while the grid is
                 wider than the view), then the formula bar on its last line, outside the scroller.
view width       V = the visible content width of the grid scroller, in cells.
grid             The header line, the header rule and the sheet rows, each G = 143 cells wide:
                 the 2-cell mark column, then each column followed by its gutter `│`.
grid widths      Parameter 26, Kind 10, Current 20, New 16, Unit 8, Limits 34, Δ 20, at every
                 view width; a gutter is 1 cell; G = 2 + Σ(width + 1) = 143. Column starts:
                 Parameter 2, Kind 29, Current 40, New 61, Unit 78, Limits 87, Δ 122; gutters at
                 28, 39, 60, 77, 86, 121, 142. Widths and lengths are counted in terminal cells
                 (a wide character such as `温` is 2 cells): a cell wider than its column shows
                 the longest start that fits in the column's width − 1 cells, then one `…`, then
                 spaces to the width.
header line      `  ` then each column's label, left-aligned and padded to its width, then `│`.
header rule      `━━` then, per column, `━` × its width and `┿`.
row window       The sheet rows painted. The grid body fills the grid scroller's height less its
                 scrollbar row. visible = the grid body's height − 2 (the header line and the
                 header rule); room = visible − 1 (the expanded object is cut to `room` lines, so
                 the selected row is always painted); need = 1 + its lines after the cut. The first
                 painted row `top` starts at row 0; when the selected row or the page changes, `top`
                 becomes the selected row if that row is above `top`, becomes selected + need −
                 visible if the selected row's last detail line would fall below the body, and else
                 stays. Rows top … top + visible − need are painted.
scroll range     The grid scroller's horizontal position x, 0 … max(0, G − V). First view position:
                 x = 0. Last view position: x = max(0, G − V).
landing pane     The window with border title `LANDS IN`: tab chips Patch script, Inspector, JSON,
                 Checks over one pane.
  Patch script   The ledger (CTX-PE-LEDGER) with no border of its own.
  Inspector      The Inspector pane (strip, entry form, Add/Edit/Remove/Edit JSON, tally) plus the
                 `Use parameter` row and its status line, moved from the retired A2L tab.
row kind         number (a definition of kind "number" with no bit mask), bit mask (kind "number"
                 with a bit mask), enum, text; `none` for a refused definition. Any other kind
                 ("array", "curve", "map", "") is its definition-model kind word.
kind operations  What a row's kind decides: its formula label, whether it has an editor, its
                 current and staged value, its staged state, its preview, its detail lines, its
                 stage request, and optionally its cells and its formula bar. Number, bit mask,
                 enum and text have their own operations; array, curve and map have the bench
                 operations. Every other row kind takes the fallback operations.
editor           A row has an editor when its kind operations give one: number, bit mask and enum
                 rows always; a text row while its span is at most 4,096 bytes; rows with the
                 fallback operations never.
kind word        The object's type word: the definition's char type (VALUE, ASCII, …);
                 `MEASUREMENT` for a measurement; `?` when the definition gives neither.
image            The source view of the loaded S19/HEX image: its memory map with, at every
                 address an Apply journaled, the byte held before that Apply — the map the
                 before/after strip reads. The sheet and the stage read this one map.
page A2L         The A2L parse payload the picker last described its definitions from, kept with
                 them; every decode and preview the sheet makes uses it, never the app's loaded A2L
                 read at paint time. None while no A2L is loaded.
staged overlay   The image with the bytes of every document entry written over it, in document order.
current value    Definition-model decode of the definition over the image.
staged value     Definition-model decode of the definition over the staged overlay.
staged row       A number, bit-mask, enum or text row whose staged value text differs from its
                 current value text; a row with the fallback operations, or a text row whose span
                 is longer than 4,096 bytes, where a byte of a document entry inside the span
                 differs from the image's byte at that address.
formula text     The text in the formula input; it belongs to the selected row and stays with that
                 row when the selection moves. base text: a text row's current text; empty for any
                 other row. A row is pending while its formula text differs from its base text.
row fill         The text the formula input takes when a row becomes selected: the row's formula
                 text while it is pending, else its base text.
preview          Definition-model encode of the pending formula text over the staged overlay (an
                 `Encoded` or a `Refusal`) and, for an `Encoded`, a decode over the overlay with
                 its bytes.
stage            A write of one row's edit into the change document: a formula-bar stage (Enter
                 in the formula input) or a bench's record stage.
value text       number: the decoded `text`. enum: `<stored> <entry text>` when an entry matched,
                 else the decoded `text`. bit mask: `<field> (0x<field>)`, the field in upper-case
                 hex with at least 2 digits. text: `"<text>"`. Span not held by the image: `--`.
                 Refused definition: `refused`. Fallback operations: `<n> values`, n the
                 definition's element count, or `--` when it gives none. A text row whose span is
                 longer than 4,096 bytes: `<n> B`, n the span's length, with no decode.
Δ text           number, staged: `<signed Δ> staged`; number, pending: `<signed Δ> (<signed p>%)`,
                 p = 100·Δ/(upper − lower) with one decimal while upper > lower, or `<signed Δ>`
                 without both limits; Δ = new physical − current physical, written with the
                 definition's display rule. enum: `<old stored> → <new stored>`. bit mask:
                 `<signed field Δ>`. text: `<n> chars`, n = the span positions whose byte changes.
short number     |x| < 1000: x rounded to one decimal, a trailing `.0` dropped; else 3 significant
                 digits and `k`, `M` or `G`.
limits cell      Exactly the Limits width, 34 cells: `<lower slot> <track> <upper slot>`.
                 slot: 7 cells — the slot text's number right-aligned in the first 6 cells, its
                 unit letter (`k`, `M` or `G` of the short number) in the 7th, else a space there.
                 slot text: the short number of the limit when it is at most 6 cells, else its
                 exponent form: one significant digit, `<d>e<exponent>`.
                 track: 18 cells at offsets 8 … 25 of the cell: `├`, `─` × 16, `┤`; `●` at the
                 current value, `◆` at the preview or staged value; a value below lower is `◀` on
                 the left end, above upper `▶` on the right end; a value v in range sits on cell
                 1 + round(pos × 15), kept within 1 … 16, pos = (v − lower)/(upper − lower),
                 computed on halves (v/2 − lower/2)/(upper/2 − lower/2) only when upper − lower
                 overflows, so a finite span always has a finite pos; a second mark on a taken cell
                 moves one cell right, or one cell left from cell 16.
                 enum: the stored values; bit mask: the field values.
                 no-position form: both slots and the track `├`, `─` × 7, `?`, `─` × 8, `┤` with
                 no `●`, `◆`, `◀` or `▶` (`?` at offset 16 of the limits cell) — while the current
                 or the new value is not a finite number, or the pos of a value in range is not.
                 It takes precedence over `◀` and `▶`.
                 range form: both slots, the track's 18 cells blank but for `…` at its cell 8
                 (offset 16 of the limits cell) — while upper is not greater than lower, while a
                 limit is not finite, and on bench rows.
                 no-limits form: 34 cells blank but for `-` at offset 16 — no lower or no upper
                 limit (text rows, refused rows, an array without limits).
mark             Cell 1: `▶` on the selected row, else space. Cell 2: `●` staged, else `◆` pending,
                 else space.
definition line  `└ <conversion> <formula> · <datatype> <format> <order>[ · <record layout>] · 0x<address> · <n> B`;
                 ` · <record layout>` only when the definition names one. conversion: the method's
                 type word, or NO_COMPU_METHOD. formula: IDENTICAL or NO_COMPU_METHOD `phys = raw`;
                 LINEAR `phys = <a>*raw + <b>` (`<a>*` left out when a = 1, ` + <b>` when b = 0);
                 TAB_VERB `<n> pairs`; any other type: none. Under a bit mask `raw` is written
                 `(word & <mask>) >> <shift>`. format: the element format label (`u16`, `s16`,
                 `f32`, `text`). order: `big-endian` or `little-endian`. address: 8 upper-case hex
                 digits. n: the span's byte length. A text row's definition line is
                 `└ text · 0x<address> · <n> B`.
expanded object  The lines under the selected row: its detail lines (the definition line, then
                 its card). Each line is `  ┊ ` (the bar) then its content, on the expanded ground
                 across max(G, V) cells. The kind's detail is laid out for V − 4 cells and every
                 line is cut at max(G, V) − 4 cells with one `…`.
card             A framed block in the expanded object, after the definition line, for an enum, a
                 bit-mask or a text row: `╭─ <title> ─…─╮`, one `│ <card row padded> │` per card
                 row, `╰─…─╯`; inner width = the widest card row + 2 (at least the title + 4),
                 at most the cap − 2; cap = max(G, V) − 4. Every card width is counted in terminal
                 cells. title: `<name> · choose one` (enum), `<name> · bit editor · other bits kept`
                 (bit mask), `<name> · text editor · 16 B per row` (text). The title and every card
                 row are plain text; the title is cut with one `…` to the inner width − 4 cells, a
                 card row wider than the inner width − 2 cells with one `…`. A number row has no card.
enum options     The card rows of an enum: `( ) <stored> <text>` per table entry in table order,
                 `(●)` on the chosen one, 3 spaces between entries, then `default "<default text>"`
                 when the table has one; a second line `↔ choose · enter stage`.
bit table        The card rows of a bit mask, one block per 16 bits of the word (a word of 8 bits:
                 one block of 8), high bits first. A block is 4 lines:
                   `bit    ` then per bit its number right-aligned in 3 cells,
                   `before ` then per bit its value in the image's word, right-aligned in 3,
                   `mask   ` then per bit `  ■` under the mask, else `  ·`,
                   `after  ` then per bit its value in the word after the preview (else the
                            staged word, else the image's), right-aligned in 3;
                 after every bit whose number is a multiple of 4, the nibble guide ` │`. On the
                 first block only, each line then ends with ` hex`, ` <before bytes>`,
                 ` <mask as 2 hex digits per byte>`, ` <after bytes>` (bytes `XX XX` in span
                 order). A bit that is not held by the image: `?`.
hex grid         The card rows of a text row: the head
                 `off │ +0 +1 … +7 │ +8 … +F │ ASCII`, then one row per 16 of the span's first
                 64 bytes: `+<offset, 2 upper hex> │` then ` XX` per byte (the bytes after the
                 preview) with ` │` after the 8th, three spaces per missing byte of a short last
                 row, then ` │ ` and one ASCII character per byte: the byte's character for
                 U+0020 … U+007E, else `·`. Then `… <n> more B` when the span is longer than 64 bytes.
formula bar      `<name> <label> <input> <tail>`. label: number and enum `new =`, bit mask
                 `field =`, text `text =`. input: 18 cells wide, at most 4,096 characters.
formula tail     number, enum, bit mask with an `Encoded` preview: `<unit>  (<lower> … <upper>)  raw
                 <current stored>→<preview stored> · <before bytes> → <after bytes>  <verdict>`;
                 `(<lower> … <upper>)` only while the bar is at least 110 cells wide; bytes: the
                 first 8 of the span as `XX XX …`, then `…` when longer; verdict `✓ in limits`, or
                 `▲ <notice>` when the encode gave a notice. With a `Refusal`: `✗ <message>`. Text:
                 `<n>/<span> chars · NUL-padded`. Then the key hint `enter stage ↓`. The whole tail
                 is cut at the bar's right edge with one `…`.
plain text       Painted with markup off; every U+0000 … U+001F, U+007F, U+0080 … U+009F replaced
                 by U+FFFD.
name echo        A name or file word in a status message: at most its first 256 characters, each
                 control character as U+FFFD, then `…` when longer.
verdict hues     Inside `#patch_editor_panel`, GREEN #54efae, YELLOW #f6ff8f and RED #fd8383 are
                 state hues and ride their glyph: GREEN with `✓` (a check or an encode passed) or
                 `●` (staged), YELLOW with `▲` (a notice, a partial check), RED with `✗` (failed,
                 refused). A hue is painted there only on a line that carries its glyph; a cue
                 that is not a state never takes them.
pending style    Bold PURPLE #b565f3; on a byte of the hex grid or a bit of the bit table's after
                 row that differs from the image, also underlined.
sheet styles     The style of each element the sheet paints; the table under this block.
```

| Element | Marks | Style | Colour-free cue |
|---|---|---|---|
| text | names, current values, card values | VALUE #e9e9e9 (the selected row's name bold) | — |
| dim | kind word, unit, `·` of a row with no edit, the Limits text and track, the definition line after `└`, card labels (`bit`, `before`, `mask`, `after`, `off`, `+0`…), bits and bytes outside the mask or unchanged, the summary strip | DGRAY #969aad | — |
| header | header labels | bold DGRAY | the header rule under them |
| rule | header rule `━` `┿`, gutters `│`, nibble and hex-grid guides `│`, card frame, the bar `┊`, `└` | HILITE #91abec | the glyphs |
| selected | the selected row's ground; `▶` | ground #1c2547; `▶` bold HILITE | `▶` and the bold name |
| zebra | the ground of every second painted row (odd page position) | DEPTH_ODD_ROW #131a2c | none needed (decoration) |
| staged | New and Δ of a staged row that is not pending; the mark's `●`; the track's `◆` | bold GREEN #54efae | `●` in the mark; Δ ends `staged` |
| pending | New and Δ of a pending row (an encode with a notice included); the mark's `◆`; the track's `◆` | the pending style | `◆` in the mark |
| refused | New and Δ of a pending row whose preview is a refusal | bold RED #fd8383 | `✗ refused` in Δ |
| current marker | the track's `●` | bold VALUE | `●` |
| in limits / notice / refused tail | `✓ in limits`, `▲ <notice>`, `✗ <message>` of the formula tail | GREEN / YELLOW / RED | `✓` / `▲` / `✗` |
| after bytes | the after bytes of the formula tail's `<before> → <after>` | the pending style without underline | `→` |
| key hint | `enter stage ↓` of the formula tail | bold DEPTH_BG #0a0e1b on HILITE | the words |
| mask mark | `■` of the bit table | bold HILITE | `■` against `·` |
| expanded ground | every expanded-object line | ground DEPTH_BORDER #1b233a | the `┊` bar |
| card ground | inside the card frame | ground DEPTH_BORDER #1b233a (the expanded ground; operator verdict V8b-14, 2026-11-19) | the frame |
| verdict hue | inside `#patch_editor_panel`: GREEN = `✓` passed or `●` staged; YELLOW = `▲` notice or partial; RED = `✗` failed or refused | GREEN #54efae, YELLOW #f6ff8f, RED #fd8383, only on a line that carries the glyph | `✓` / `●` / `▲` / `✗` |

#### CTX-PE-BENCH · CURVE / MAP / VAL_BLK benches (S10.11; batch-103 Inc 8b/9/9b)

```text
bench kind      Definition-model kind "curve", "map" or "array" (a VAL_BLK, or a MEASUREMENT
                array) of a definition with no refusal. A bench row is a sheet row of a bench kind.
bench           The detail of the selected bench row, top to bottom: the definition line, the canvas,
                the legend line, the tool row, the bytes line. The formula bar of a bench row is the
                op line.
grid            The cells of a map, an array of two dimensions or an array of one, three or more:
                map and 2-D array: shape (nx, ny), nx columns × ny rows, cell (c, r) = element (c, r).
                1-D array and an array of three or more dimensions: 16 columns; cell (c, r) = the
                element at element-order index 16·r + c (definition-model element order, the first
                index fastest); the last row may be short.
chart           The canvas of a curve: one column per point, point k = element (k,).
values          current: decode_values over the image; staged: over the staged overlay; pending:
                the result held by the bench edit. The shown value of a cell: pending, else staged,
                else current. A cell whose element decode is a refusal has no value.
value text      A cell's shown value written as the definition model writes the element's text
                (Decoded.text) or, for a pending cell, its result text; a cell with no value: `--`.
axis labels     map: columns by the X axis point texts, rows by the Y axis point texts; curve: chart
                ticks by the X axis point texts; array: columns `+<c>` (1-D, ≥ 3-D) or `<c>` (2-D),
                rows by the index of the row's first element (1-D, ≥ 3-D) or `<r>` (2-D). An axis
                whose points are None, or a point that is a refusal: its index, `x<c>` / `y<r>`.
cursor, anchor  Two cells (chart: two points). The selection is the rectangle of cells they span.
                A bench row's first selection opens it with cursor = anchor = cell (0, 0) and the tool
                Set; later selections keep them (bench state lifetime).
bench state     A bench row's bench edit, undo stack, cursor, anchor and tool, kept by row name from
lifetime        the row's first selection until a record stage of the row writes the document
                (R-PE-BENCH.79) or a shown page's definitions no longer hold the row; a new selection
                of the row already selected keeps them. The values, staged values and axes of a row of
                more than 4,096 elements are kept only while the row is selected.
window          The grid rows (chart points) and columns shown: from the window origin, as many as
                fit, at least one row and one column; the window moves the least that keeps the cursor
                inside it.
grid geometry   W = the sheet's content width. Columns shown nc = max(1, min(nx, ⌊(W − 6) / 6⌋));
                cell width cw = max(5, min(20, ⌊(W − 6) / nc⌋ − 1)); a 6-cell row-label column on the
                left; one space between cells. Grid rows shown: ⌊room / 2⌋ (two terminal rows per grid
                row: the value row and a bar row) when that shows every grid row, else room (one
                terminal row per grid row), at least 1. room = the rows the sheet leaves for the canvas.
bench minimum   12 columns of content width: the least W at which one cell of 5 columns fits beside
width           the row-label column.
finite values   The shown values of the object that are numbers and finite. lo / hi = the least and
                greatest finite value; with no finite value, lo = hi = 0. A value that is not finite
                (a definition-model `nan`, `inf`, `-inf`, R-A2L-DEF.39) is never compared, scaled or rounded.
cell look       Background: a 12-step one-hue ramp, step round(t × 11), t = (v − lo)/(hi − lo) over
                the finite values, t = 0 when lo = hi (no division); a cell whose value is not finite
                has no ramp step and shows its value text plainly; value text centred, bold and with a
                trailing `*` (when cw ≥ 6) on a pending or staged cell; `▸` before the cursor cell's
                text while the bench holds the focus; the bar row `▀` in the accent colour under a
                selected cell (with one terminal row per grid row: a selected cell is underlined).
chart look      Height h = max(1, min(16, room − 4)) rows; column width max(1, min(6, ⌊(W − 10) / n⌋))
                for n points shown, at least 1; eighth blocks `▁▂▃▄▅▆▇█` from a base 10 % of the span
                under lo to hi (lo = hi: every bar at half height, no division); a point whose value
                is not finite: no bar, `?` on the chart's bottom row; a pending or staged point in the edit
                colour with its value text above the chart, its current level drawn `─` (`━` inside
                the bar); left labels: hi on the top row, lo on the bottom row, right-aligned in 8 cells,
                then one space; ticks every 4 points under the chart, labelled by the axis labels, then ` pt`.
legend line     grid: `shade <ramp> <lo> … <hi> <unit>   sel <where without brackets>   * / bold = edited`;
                chart: `scale <base> … <hi> <unit>   █ edited  ─ old level`, base = lo − (hi − lo)/10.
                lo, hi, base: short numbers (CTX-PE-DEF) of the finite values; `<unit>` and its space
                left out when empty.
tool row        ` s  Set   d  +Δ   p  ×%   i  Interpolate   m  Smooth   u  Undo    shift+arrows select`,
                the current tool's key and label in the selected style.
window line     `rows <a>..<b> of <n> · cols <c>..<d> of <m> · pgup/pgdn page` while the window does not
                show every grid row and column (chart: `points <a>..<b> of <n> · pgup/pgdn page`); else
                no line. It sits between the canvas and the legend.
bytes line      no bench edit: `no edit yet · bytes appear here`; a preview running: `encoding …`;
                a refused preview: `✗ refused: <message>`; else `<k> of <n> B differ  ` and, per run of
                changed bytes in record order, `+0x<offset, 2+ upper hex> <old bytes> → <new bytes>  `,
                bytes as `XX XX …`; the line is cut at the sheet edge with one `…`.
operand         The op input text. Set: the text itself. +Δ and ×%: a number text = optional spaces,
                optional sign, digits with an optional point and digits (or a point and digits), an
                optional exponent `e`/`E` with optional sign and digits, optional spaces; its number
                is the text's value as a binary double, a number operand only while that is finite.
result          For each cell of the selection, with v its current value as a number (Decoded.value,
                never the pending value: an apply replaces the edit, R-PE-BENCH.51; finite,
                R-PE-BENCH.64) and a the operand's number (finite, R-PE-BENCH.62):
                Set → the operand text; +Δ → v + a; ×% → v × (1 + a / 100);
                Interpolate → per grid row of the selection, column c gets
                  v(c0) + (v(c1) − v(c0)) × (c − c0) / (c1 − c0), c0 / c1 the selection's first / last
                  column (the end cells keep their values);
                Smooth → per grid row of the selection, a column c that is neither c0 nor c1 gets
                  (v(c − 1) + v(c) + v(c + 1)) / 3, each v taken before the tool.
                A chart is one grid row; a point is a column.
result text     A finite number result written with 15 significant digits, then rounded half away from
                zero to d decimals: d = 0 for an integer datatype with no conversion or IDENTICAL, else
                the definition's decimals; no decimals: the 15-significant-digit text. A result that is
                not finite has no result text (R-PE-BENCH.67).
page A2L        The A2L payload the sheet stored with the shown page; every bench decode and encode
                uses it, never the app's loaded A2L.
bench job       A decode or encode of a bench row run off the UI thread: the selected row's decode or
                preview, a record stage's encode, a page row's summary or staged decode.
bench edit      position → text, for each cell whose result differs from its current value; a cell
                whose result equals its current value (as a number; Set: as text) leaves the edit.
undo stack      The bench edits as they were before each apply, newest last, at most 32.
where           curve `[a]` or `[a..b]`; map and 2-D array `[x<a>,y<b>]` or `[x<a>..<b>,y<c>..<d>]`;
                1-D and ≥ 3-D array `[<i>]` or `[<i0>..<i1>]` (the first and last selected element in
                element order).
op line         `<name><where> op = <input> <unit>  <tool label> on <k> <pts | cells><verdict>   enter
                apply  alt+s stage record`; pts for a chart, cells for a grid; k the selected cells;
                verdict after a preview: ` ✓` with no notice, ` ▲ <n> notices` with n notices,
                ` ✗ <message>` for a refusal; cut at the bar's right edge with one `…`.
array row cells Kind: map `<kind word> <nx>x<ny>`, else the kind word.
                Current: the summary strip, then ` <element count>`; strip width = the Current
                width (20) − 1 − the count's width − 1. chart: one block per sampled point
                (every k-th, k = ⌈n / strip width⌉) at level 1 + round(t × 6) of `▁▂▃▄▅▆▇`
                (t = (v − lo)/(hi − lo) over the finite values, 0 when lo = hi; a point that is
                not finite: a space); grid: one block per sampled grid column at the level of
                the mean of its finite values (none: a space). The strip is painted in the dim
                style with no ground. A row not yet summarised: `… <count>`; more than 4,096
                elements not decoded: `<count> values`.
                New: `<k> pts` / `<k> cells`, k = the cells whose shown value text differs from the
                current one; `·` when k = 0. Δ: `max |Δ| <short number>` over those cells whose current
                and shown values are finite (none: `max |Δ| -`), then ` staged` when no bench edit
                is pending; `✗ refused` after a refused preview.
                Limits: the range form of CTX-PE-DEF; the no-limits form without both limits.
summary limit   4,096 elements.
status echo     A name, an element name or an operand in a status message: at most its first 256
                characters, each control character of CTX-PE-DEF plain text as U+FFFD, then `…` when
                longer (CTX-PE-DEF name echo).
busy job        A record stage, from the alt+s that asks for it until its document write and its view
                refresh end (asked, queued, encoding, writing or refreshing); else a decode or a preview
                of the selected bench row while the row's bench state names that job (asked, queued or
                running). At most one busy job is shown: a record stage when one exists, else the
                selected row's job. Job word: `stage` (record stage), `decode`, `preview`.
                A page row's summary decode and another row's staged decode are not busy jobs.
pending time    The seconds since the busy job was asked: the handling of the key (or the selection)
                that asked for it, kept while the same job word and name stay the busy job.
cue tick        A UI-thread timer of 0.1 s that runs while a busy job exists. The spinner advances one
                frame at each tick that runs.
busy colour     #f5c26b, the colour of the bench's edit style.
busy border     The staging sheet window's border drawn `round` in the busy colour.
busy pill       `` <f> BUSY · <job word> <name> · <s> s · keys still work `` — one space before <f> and one
                after `work` — in bold, the app background colour (#0a0e1b) on the busy colour;
                <f> the spinner frame; <s> the pending time, one decimal (`0.3`, `12.0`);
                <name> the busy name.
spinner frames  `◐` `◓` `◑` `◒`, in that order, then again.
busy title      The window's border title while the cue shows: `STAGING SHEET`, two spaces, the busy pill.
busy name       The status echo of the job's row name, cut so the busy title fits the window's top
                border: at most max(1, B − F) characters, the last of them `…` when cut;
                B = the characters the top border shows for its title, F = the busy title's length
                without the name. A title still wider than B is cropped at its right end by the border.
busy cue        The busy border and the busy title together.
idle look       The window's border and title with no busy cue: the border of the stylesheet (`round`,
                the rule colour; the accent while the focus is within) and the title `STAGING SHEET`.
grace           0.2 s of pending time: a busy job shows its cue only once its pending time reaches it.
write and       The UI-thread part of a record stage after its encode: the guarded write
refresh         (R-PE-BENCH.70 … .83) and the refresh of the ledger, the JSON view, the staging sheet
                and the checks.
```

---

### Requirements


#### S10.1 · The screen (CTX-PE)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-063.1 | U | The system shall show the Patch Editor as the identity ribbon, the filter row, the staging sheet, the landing pane, the file row, the document row, the save-back prompt while it is shown, and the legend, top to bottom. |
| R-TUI-063.3 | U | The system shall give the landing pane the tab chips Patch script, Inspector, JSON and Checks. |
| R-TUI-063.4 | When | When the Patch Editor is first shown, the system shall show the Patch script tab. |
| R-TUI-063.5 | When | When the operator activates a tab chip by click, Enter or space, the system shall show that tab's pane. |
| R-TUI-063.6 | U | The system shall give the landing pane the border title `LANDS IN`. |
| R-TUI-063.8 | While | While the JSON tab is shown, the system shall show the inspector subtitle `v2 schema`. |
| R-TUI-064.1 | While | While the Patch Editor is shown at 118 × 54 or more, the system shall show Validate, Apply loaded changes and Save without scrolling. |
| R-TUI-064.2 | While | While the Patch Editor is shown at 118 × 54 or more, the system shall paint no row wider than the screen. |
| R-TUI-064.3 | While | While the Patch Editor is shown below 118 × 54, the system shall keep every control reachable by scrolling. |
| R-TUI-064.4 | U | The system shall show every Patch Editor button as a one-row chip. |
| R-TUI-064.5 | U | The system shall give Save the only filled style of the Patch Editor. |
| R-PE.1 | U | The system shall show the Patch Editor legend of CTX-PE under the document row. |
| R-PE.2 | While | While the document is file-backed, the system shall show `<file name> · <kind>` in the identity ribbon. |
| R-PE.3 | While | While the document is a draft, the system shall show `draft · <kind>` in the identity ribbon. |
| R-PE.4 | If | If the file name is wider than the ribbon, then the system shall show one `…` and the end of the name that fits. |
| R-PE.5 | U | The system shall show file names, entry values, findings, the JSON view and the paste buffer in the Patch Editor as plain text, never as markup. |

#### S10.2 · Choosing and loading a document (CTX-PE-DOC)

Reading the file, the load status and the finding lines are S8's (R-CHG-001.19 … .21); symbol entries read with the loaded A2L are S8's R-CHG-SYM.9.

| Id | Form | Requirement |
|---|---|---|
| R-PATCH-DOC-DROPDOWN-001.1 | When | When the Patch Editor is opened, a Save or a Refresh ends, or a project load or a Save project completes, the system shall fill the File dropdown with the change list. |
| R-PATCH-DOC-DROPDOWN-001.2 | If | If the change list is empty, then the system shall show the dropdown with its prompt `Change files in patches/` and no option. |
| R-PATCH-DOC-DROPDOWN-001.3 | When | When the operator picks a file in the dropdown, the system shall load it as the document. |
| R-PATCH-DOC-DROPDOWN-001.4 | If | If the picked file is a link, lies under a linked folder, or lies outside its folder, then the system shall refuse it with the status `Patch Editor: change file '<name>' is outside the patches folder — not loaded.` |
| R-TUI-054.1 | U | The system shall show the path input placeholder `or type a path to the same change-set JSON (alternative to the patches/ dropdown)`. |
| R-PE.10 | When | When the operator presses Load, the system shall load the file the path input names as the document (S8 reader). |
| R-PE.11 | If | If the path input is empty when Load acts, then the system shall show the status `Patch Editor: enter a change-file path to load.` |
| R-TUI-052.1 | When | When the operator presses Refresh, the system shall fill the File dropdown with the change list. |
| R-TUI-052.2 | When | When the operator presses Refresh, the system shall keep the document as it is. |
| R-TUI-052.3 | When | When the operator presses Refresh, the system shall show the status `Patch Editor: file list refreshed.` |
| R-PE.15 | If | If the operator presses Load while the dirty flag is set, then the system shall ask with the unsaved-changes popup before it loads. |
| R-PE.12 | When | When the system shows the unsaved-changes popup, the system shall title it `Unsaved changes will be lost`. |
| R-PE.13 | When | When the system shows the unsaved-changes popup, the system shall show the text `The change editor and the text editor carry unsaved changes. Loading a new document replaces them.` |
| R-PE.14 | When | When the system shows the unsaved-changes popup, the system shall offer the buttons `Accept loss and load` and `Cancel` (focus and Esc: S7.1). |
| R-PE.16 | If | If the operator picks a file in the dropdown while the dirty flag is set, then the system shall ask with the unsaved-changes popup before it loads. |
| R-PE.17 | When | When the operator accepts the loss in the unsaved-changes popup, the system shall load the file the operator asked for. |
| R-PE.18 | When | When the operator cancels the unsaved-changes popup, the system shall keep the document and the dirty flag. |
| R-PE.19 | When | When the operator cancels the unsaved-changes popup, the system shall show the status `Patch Editor: load cancelled — changes kept.` |
| R-PE.112 | When | When the operator cancels the unsaved-changes popup that a dropdown pick opened, the system shall clear the dropdown's choice. |

#### S10.3 · Entries (CTX-PE-INPUT)

| Id | Form | Requirement |
|---|---|---|
| R-PE.20 | U | The system shall show the placeholders of CTX-PE-INPUT in the Address, String and Bytes fields. |
| R-PE.21 | When | When the operator presses Add, the system shall append the built entry at the Address field's address to the document. |
| R-PE.22 | When | When an Add succeeds, the system shall show the status `Patch Editor: entry added.` |
| R-PE.23 | If | If an entry already declares the Address field's address, then the system shall refuse the Add with the status `Patch Editor: an entry at address 0x<X> already exists - use Edit`. |
| R-PE.24 | When | When the operator presses Edit, the system shall replace the first entry declared at the Address field's address with the built entry. |
| R-PE.25 | When | When an Edit succeeds, the system shall show the status `Patch Editor: entry updated.` |
| R-PE.26 | When | When the operator presses Remove, the system shall remove the first entry declared at the Address field's address. |
| R-PE.27 | When | When a Remove succeeds, the system shall show the status `Patch Editor: entry removed.` |
| R-PE.28 | If | If no entry declares the Address field's address, then the system shall refuse the Edit or Remove with the status `Patch Editor: no change entry at address 0x<X>`. |
| R-PE.29 | If | If the Address field is empty, then the system shall refuse the action with the status `Patch Editor: memory address must not be empty`. |
| R-PE.30 | If | If the Address field is not empty and does not follow CTX-PE-INPUT, then the system shall refuse the action with the status `Patch Editor: bad address '<text>' - use 0x and hex digits, or decimal digits`. |
| R-PE.31 | If | If a Bytes token is not 1–2 hex digits with an optional `0x`, then the system shall refuse the action with the status `Patch Editor: invalid byte token '<token>' - every token is 1-2 hex digits with an optional 0x prefix; decimals are not accepted`. |
| R-PE.32 | If | If the String and Bytes fields are both empty, then the system shall refuse the Add or Edit with the status `Patch Editor: enter a string value or a run of new bytes`. |
| R-PE.33 | If | If the String text does not encode in the document's encoding, then the system shall refuse the Add or Edit with the status `Patch Editor: string value does not encode under '<encoding>': <reason>`. |
| R-PE.34 | When | When the document changes through Add, Edit, Remove, Parse pasted, a stage, undo, redo or a per-entry JSON edit, the system shall set the dirty flag. |
| R-PE.35 | If | If an Add, Edit, Remove or stage is refused, then the system shall keep the dirty flag as it was. |
| R-PE.36 | When | When the operator types in the paste buffer, the system shall set the dirty flag. |
| R-PE.37 | When | When a Save or a load succeeds, the system shall clear the dirty flag. |

**(from batch-100 HLR-167: LLR-167.8, LED .72, LED .73)** Save project and its outcome are S11's; these rows state only what it does to the dirty flag.

| Id | Form | Requirement |
|---|---|---|
| R-PE.38 | When | When a Save project places the Patch Editor's draft document in the project and the paste buffer holds no unparsed paste text, the system shall clear the dirty flag. |
| R-PE-039.1 | If | If a Save project is refused or rolled back, then the system shall keep the dirty flag as it was. |
| R-PE-039.2 | If | If a Save project cannot write the Patch Editor's draft document, then the system shall keep the dirty flag as it was. |
| R-PE-039.3 | If | If the Patch Editor's document is file-backed when a Save project ends, then the system shall keep the dirty flag as it was. |
| R-PE-039.4 | If | If the paste buffer holds unparsed paste text when a Save project ends, then the system shall keep the dirty flag as it was. |

#### S10.4 · Ledger, findings and tally (CTX-PE-LEDGER)

| Id | Form | Requirement |
|---|---|---|
| R-CHG-004.1 | U | The system shall edit one change document at a time in the Patch Editor. |
| R-PE.40 | U | The system shall show one ledger row per entry, in document order. |
| R-PE-LEDGER.1 | U | The system shall show the Kind, Address and Value / bytes cells of each ledger row in the role colours of CTX-PE-LEDGER. |
| R-PE.41 | While | While the Patch script or Inspector tab is shown, the system shall show the ledger subtitle of CTX-PE-LEDGER as the landing pane's border subtitle. |
| R-PE.42 | U | The system shall show every ledger address in full. |
| R-PE.43 | If | If a Value / bytes, Status or Linkage cell is wider than its column, then the system shall show its start and one `…`. |
| R-PE.44 | If | If the document has no entry and no finding, then the system shall show the ledger line `No entries yet: Add one, paste a change-set or Load a file.` |
| R-PE.45 | If | If the document has no entry and has findings, then the system shall show the ledger line `Refused: <first finding line>`. |
| R-CHG-004.2 | When | When a Patch Editor action ends, the system shall show the document's findings list on the Checks tab. |
| R-CHG-004.3 | While | While the document has no finding, the system shall show no findings count and no findings line. |
| R-CHG-004.4 | U | The system shall mark the Status of an entry with ` / fault` while an ERROR finding names its address. |
| R-PE.46 | U | The system shall show the tally of CTX-PE-LEDGER at the foot of the Inspector tab. |

#### S10.5 · The before → after strip (CTX-PE-STRIP)

| Id | Form | Requirement |
|---|---|---|
| R-PE.50 | When | When the operator highlights a ledger row, the system shall show the strip rows of that entry. |
| R-PE-STRIP.1 | When | When the operator highlights a ledger row, the system shall keep the image, the document and every file as they are. |
| R-PE.51 | U | The system shall show on the `was` lines the image bytes as they were before any apply (S8). |
| R-PE.52 | U | The system shall show on the `now` lines the bytes the entry writes, and the image byte at every place outside the entry. |
| R-PE.53 | U | The system shall build strip rows of the row width. |
| R-PE.54 | If | If an entry needs more than 8 strip rows, then the system shall show the first 8 rows and the line `showing <n> of <m> bytes`. |
| R-PE.55 | U | The system shall close the strip with its summary line. |
| R-PE.56 | U | The system shall show each changed byte on the `now` line, and a non-zero changed count, in bold patch teal. |
| R-PE.57 | If | If an address of a strip row has no image byte, then the system shall show `--` for it. |
| R-PE.58 | If | If the document has no entry, then the system shall show the strip line `No entry yet: Add one or Load a file.` |
| R-PE.59 | If | If no ledger row is highlighted, then the system shall show the strip line `Select a ledger row to see its bytes.` |
| R-PE.60 | If | If no image is loaded, then the system shall show the strip line `No image loaded: ^l loads one.` |

#### S10.6 · The JSON tab: view, paste buffer, Edit JSON (CTX-PE-JSON)

| Id | Form | Requirement |
|---|---|---|
| R-PE.70 | When | When the document changes, the system shall show its JSON (S8 wire form) in the read-only view of the JSON tab. |
| R-PE.71 | If | If the document's JSON equals the JSON shown, then the system shall keep the view's text, cursor, scroll and stamp. |
| R-PE.72 | If | If the document's JSON is longer than 5000 lines, then the system shall show its first 5000 lines and the line `showing 5000 of <N> lines`. |
| R-PE.73 | While | While no document has been shown, the system shall show `No document yet: Load, paste or Add.` in the JSON view. |
| R-PE.74 | When | When the JSON view or the dirty flag changes, the system shall show the JSON stamp above the view. |
| R-PE.75 | U | The system shall show the heading `LOADED DOCUMENT · read-only` above the JSON view. |
| R-PATCH-PASTE-001.1 | When | When the Patch Editor opens, the system shall fill the paste buffer with the example. |
| R-PATCH-PASTE-001.2 | While | While the paste buffer equals the example, the system shall show the paste heading `PASTE BUFFER · example`. |
| R-PATCH-PASTE-001.3 | While | While the paste buffer differs from the example, the system shall show the paste heading `PASTE BUFFER · editable`. |
| R-PATCH-PASTE-001.4 | When | When the operator presses Parse pasted, the system shall replace the document with the document the paste buffer holds (S8 R-CHG-001.1). |
| R-PATCH-PASTE-001.5 | If | If the paste buffer text carries an ERROR finding when Parse pasted acts, then the system shall keep the document as it is. |
| R-PATCH-PASTE-001.7 | U | The system shall show the paste buffer text literally, with no markup applied. |
| R-PATCH-PASTE-001.8 | U | The system shall colour the paste buffer's JSON with the JSON hues. |
| R-PATCH-PASTE-001.9 | U | The system shall show the paste gauge beside the paste heading. |
| R-PATCH-PASTE-001.10 | While | While the paste buffer holds 75 % to under 100 % of its cap, the system shall show the gauge's used figure in magenta. |
| R-PATCH-PASTE-001.11 | While | While the paste buffer holds 100 % of its cap or more, the system shall show the gauge's used figure in bold magenta. |
| R-TUI-046.1 | When | When the operator opens the JSON tab, the system shall show the first line of the paste buffer without scrolling. |
| R-PATCH-WRITE-REUSE.1 | U | The system shall apply, save back and name the save-back of a pasted document exactly as for the same document loaded from a file. |
| R-TUI-053.1 | When | When the operator presses Edit JSON under the paste buffer, the system shall open the change-set JSON popup (S7) with the paste buffer text. |
| R-TUI-053.2 | When | When the operator confirms valid text in the change-set JSON popup, the system shall put the text in the paste buffer and act as Parse pasted. |
| R-TUI-053.3 | If | If the confirmed popup text carries an ERROR finding, then the system shall keep the document and show the status `Edit JSON refused: <kind> text carries <n> error(s) — the document is unchanged.` |
| R-TUI-053.4 | When | When the operator cancels the change-set JSON popup, the system shall keep the document and the paste buffer as they are. |
| R-TUI-053.5 | While | While the document is file-backed, the system shall disable Edit JSON under the paste buffer. |
| R-TUI-053.6 | If | If the change-set JSON popup is requested for a file-backed document, then the system shall refuse it with the status `Patch Editor: Edit JSON is available only for a pasted change-set, not a file-loaded document.` |
| R-TUI-053.7 | When | When the system shows the change-set JSON popup, the system shall title it `Edit change-set JSON:`. |
| R-TUI-053.8 | When | When the system shows the change-set JSON popup, the system shall offer the buttons `Confirm` and `Cancel` (focus and Esc: S7.1). |
| R-PE-JSON.1 | When | When the system shows the change-set JSON popup on an 80 × 24 or a 120 × 30 screen, the system shall give its text box at least the popup lines of CTX-PE-JSON for that screen. |

#### S10.7 · History and per-entry JSON (CTX-PE-DOC)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-057.1 | When | When Add, Edit, Remove, a load, Parse pasted or a per-entry JSON edit changes the document, the system shall first keep a copy of the document as an undo step. |
| R-TUI-057.2 | If | If the history holds 20 undo steps when a new one is kept, then the system shall drop the oldest. |
| R-TUI-057.3 | When | When the system keeps a new undo step, the system shall drop every redo step. |
| R-TUI-057.4 | When | When the operator presses Undo or ctrl+z, the system shall restore the document of the latest undo step. |
| R-TUI-057.5 | When | When the operator presses Redo or ctrl+y, the system shall restore the document of the latest redo step. |
| R-TUI-057.6 | If | If there is no step in the asked direction, then the system shall keep the document as it is. |
| R-TUI-057.7 | While | While the Patch Editor is not shown, the system shall ignore ctrl+z and ctrl+y as history keys. |
| R-TUI-057.8 | U | The system shall keep Undo, Redo and their keys enabled for every document. |
| R-TUI-057.9 | When | When the history changes, the system shall show the history strip above Undo and Redo. |
| R-TUI-058.1 | When | When the operator presses Edit JSON in the Inspector tab, the system shall open the entry JSON popup (S7) with the wire JSON (S8) of the highlighted entry only. |
| R-TUI-058.2 | When | When the operator confirms the entry JSON popup with text that holds exactly one valid entry, the system shall replace only the highlighted entry with it. |
| R-TUI-058.3 | If | If the confirmed entry text is not exactly one valid entry, then the system shall keep the document and show the status `Patch Editor: entry edit rejected - see findings.` |
| R-TUI-058.4 | When | When a per-entry edit succeeds, the system shall show the status `Patch Editor: entry at 0x<X> updated.` |
| R-TUI-058.5 | If | If the ledger has no row, then the system shall ignore Edit JSON in the Inspector tab. |
| R-TUI-058.6 | U | The system shall keep the per-entry Edit JSON enabled for every document. |
| R-TUI-058.7 | When | When the system shows the entry JSON popup, the system shall title it `Edit entry JSON:`. |
| R-TUI-058.8 | When | When the system shows the entry JSON popup, the system shall offer the buttons `Confirm` and `Cancel` (focus and Esc: S7.1). |
| R-TUI-058.9 | If | If a per-entry Edit JSON confirm records the R-CHG-SYM.2 finding, then the system shall show the status `Patch Editor: the entry names an A2L symbol and no A2L is loaded - load the A2L, then edit the entry again.` |

#### S10.8 · Validate, Apply, Save, save-back (CTX-PE)

S8 owns what these controls do: Validate (R-CHG-VAL.1 … .4), the apply and its status (R-CHG-002), the save-back prompt with its suggested name, width and write (R-CHG-003, R-HEX-VERIFY-002.3, R-S19-WIDTH-001), and Save with its folder, name and status (R-PATCH-SAVE-FOLDER-001). S10 keeps the controls and what the editor shows. The before/after report is S14's.

| Id | Form | Requirement |
|---|---|---|
| R-PE.80 | U | The system shall label the apply button `Apply loaded changes`. |
| R-PE.81 | When | When the operator presses Apply loaded changes, the system shall apply the document to the loaded image (S8). |
| R-PE.93 | When | When a Save succeeds, the system shall make the written file the document's source. |
| R-TUI-049.1 | When | When a save-back succeeds, the system shall show the before/after control as a shown widget whichever inspector tab is shown. |
| R-TUI-049.2 | When | When the operator presses Write before/after report, the system shall write the before/after report as the `b` key does (S14 R-BEFORE-AFTER-REPORT-001.2). |
| R-TUI-049.3.1 | When | When the document is replaced by a load, a project load, a paste, undo or redo, or an image load completes, the system shall hide the before/after control. |
| R-TUI-049.3.2 | When | When the document is replaced by a load, a project load, a paste, undo or redo, or an image load completes, the system shall hide the save-back prompt. |

**(from batch-100 HLR-177a: LLR-177.3e; E3 S12b-04)** The busy line, its text and the end of the refusals are S6's.

| Id | Form | Requirement |
|---|---|---|
| R-PE.110 | While | While a session action runs, the system shall refuse Add, Edit, Remove, Load, a dropdown pick, Refresh, Parse pasted, Validate, Apply loaded changes, Save, Run checks, Execute scope, Undo and Redo (buttons, Ctrl+Z and Ctrl+Y), Write file, a stage, both Edit JSON popups and their results, and the accept of the unsaved-changes popup. |
| R-PE.111 | While | While a project load runs, the system shall make the paste buffer read-only. |

#### S10.9 · Checks and the execution scope (CTX-PE)

The check run and its display are S9 (S9.1, S9.2); running a scope is S11.

| Id | Form | Requirement |
|---|---|---|
| R-PATCH-CHECKS-CLARITY-001.1 | When | When the operator presses Run checks, the system shall run the document as a check document against the loaded image (S9.1). |
| R-PATCH-CHECKS-CLARITY-001.2 | U | The system shall show under Run checks the help text `Checks: runs the loaded change document's checks against the loaded image. Needs kind 'check' (a change-set cannot be checked). Uncheckable rows name their reason (declaration fault, partial/outside range, or no image); healthy entries are still checked.` |
| R-PE.100 | When | When the operator presses the scope button, the system shall move to the next scope label in cycle order and label the button `Scope: <label>`. |
| R-PE.101 | When | When the scope changes, the system shall show the scope line `Scope <label>`. |
| R-PE.102 | When | When the operator presses Execute scope, the system shall run the document over the variants of the shown scope (S11.13). |



#### S10.10 · Edit by definition (CTX-PE-DEF; batch-103 Inc 8/8b)

| Id | Form | Requirement |
|---|---|---|
| R-PE-DEF.1.1 | While | While no bench is shown, the system shall give the landing pane 9 rows and the staging sheet every row that the other shown regions leave. |
| R-PE-DEF.1.2 | While | While a bench is shown, the system shall give the landing pane 6 rows. |
| R-PE-DEF.2 | U | The system shall show the picker's filter, status, Prev, page label, Next, Include parameter and Add list in the filter row. |
| R-PE-DEF.3 | U | The system shall show the `Use parameter` row and its status line in the Inspector tab, under the entry form. |
| R-PE-DEF.4 | While | While the staging sheet holds the focus, the system shall paint its border in the accent colour. |
| R-PE-DEF.5 | U | The system shall show the staging sheet's header line of CTX-PE-DEF. |
| R-PE-DEF.10 | When | When the picker's shown page changes, the system shall show one sheet row per parameter of that page, in page order. |
| R-PE-DEF.11.1 | When | When the picker's shown page changes, the system shall build each row of the page from a definition equal to that name's definition in the bulk describe of the page A2L that the picker last populated from. |
| R-PE-DEF.11.2 | When | When the picker's shown page changes, the system shall build the page's rows without walking the sections of any A2L. |
| R-PE-DEF.12 | When | When the picker's shown page changes, the system shall paint the sheet within 0.5 s for a page of 200 parameters. |
| R-PE-DEF.13 | If | If the shown page has no parameter, then the system shall show the sheet line `No parameters on this page: type a filter above.` |
| R-PE-DEF.14 | If | If no A2L is loaded, then the system shall show the sheet line `Load an A2L file to edit parameters by definition.` |
| R-PE-DEF.15 | U | The system shall show each row's name, clipped to the Parameter column, as plain text. |
| R-PE-DEF.16 | U | The system shall show each row's kind word in the Kind column. |
| R-PE-DEF.17 | U | The system shall show each row's current value text in the Current column. |
| R-PE-DEF.18 | If | If the image does not hold every byte of a row's span, then the system shall show `--` in its Current column. |
| R-PE-DEF.19 | If | If a row's definition carries a refusal, then the system shall show `refused` in its Current column. |
| R-PE-DEF.20 | U | The system shall show each row's unit in the Unit column as plain text. |
| R-PE-DEF.21 | U | The system shall show each row's limits cell of CTX-PE-DEF in the Limits column. |
| R-PE-DEF.22 | U | The system shall show `▶` in the mark column of the selected row. |
| R-PE-DEF.23 | While | While a row is staged, the system shall show `●` in its mark column and its staged value text in its New column. |
| R-PE-DEF.24 | While | While a row is pending with an encodable preview, the system shall show `◆` in its mark column and the preview's value text in its New column. |
| R-PE-DEF.25 | If | If a pending row's preview is a refusal, then the system shall show its formula text, clipped to the New column, in its New column. |
| R-PE-DEF.26 | U | The system shall show each staged or pending row's Δ text of CTX-PE-DEF in its Δ column. |
| R-PE-DEF.27 | If | If a pending row's preview is a refusal, then the system shall show `✗ refused` in its Δ column. |
| R-PE-DEF.28 | While | While a row is neither staged nor pending, the system shall show `·` in its New column and an empty Δ column. |
| R-PE-DEF.30 | While | While a row is selected, the system shall show its detail lines under it and no detail line under any other row. |
| R-PE-DEF.31 | U | The system shall start the selected row's detail with its definition line of CTX-PE-DEF. |
| R-PE-DEF.32 | If | If the selected row's definition carries a refusal, then the system shall show its refusal message as the detail line `└ <message>`. |
| R-PE-DEF.33 | While | While an enum row is selected, the system shall show its enum options of CTX-PE-DEF in its card. |
| R-PE-DEF.34 | While | While a bit-mask row is selected, the system shall show its bit table of CTX-PE-DEF in its card. |
| R-PE-DEF.35 | While | While a text row is selected, the system shall show its hex grid of CTX-PE-DEF in its card. |
| R-PE-DEF.36 | While | While the selected row has no editor, the system shall show the formula tail `edit <kind word> objects in the Inspector tab` and keep the formula input disabled. |
| R-PE-DEF.37 | U | The system shall show the formula bar of CTX-PE-DEF for the selected row on the staging sheet's last line. |
| R-PE-DEF.38 | When | When a text row becomes selected, the system shall fill the formula input with its row fill. |
| R-PE-DEF.39 | When | When a row other than a text row becomes selected, the system shall fill the formula input with that row's pending formula text. |
| R-PE-DEF.40 | When | When the formula text changes, the system shall show the selected row's formula tail of CTX-PE-DEF for its preview. |
| R-PE-DEF.41 | If | If the formula tail is wider than the formula bar, then the system shall cut it at the bar's right edge with one `…`. |
| R-PE-DEF.42 | If | If a typed or pasted text would make the formula text longer than 4,096 characters, then the system shall leave the formula text unchanged. |
| R-PE-DEF.45 | When | When the operator presses up or down while the staging sheet holds the focus, the system shall select the row above or below. |
| R-PE-DEF.46 | When | When the operator presses Enter while the staging sheet holds the focus, the system shall move the focus to the formula input. |
| R-PE-DEF.47 | When | When the operator presses left or right while an enum row is selected and the staging sheet holds the focus, the system shall choose the previous or next table entry and set the formula text to its text. |
| R-PE-DEF.48 | When | When the operator presses Escape in the formula input, the system shall clear the selected row's pending formula text and move the focus to the staging sheet. |
| R-PE-DEF.49 | When | When the selected row changes, the system shall make the picker's highlighted parameter the selected row's parameter. |
| R-PE-DEF.50 | When | When the operator presses Enter in the formula input and its preview is an encode, the system shall write the encoded span into the change document. |
| R-PE-DEF.51 | U | The system shall encode a staged edit over the staged overlay. |
| R-PE-DEF.52 | When | When a staged edit's span equals the span of an entry in the document, the system shall replace that entry with a bytes entry of the encoded span. |
| R-PE-DEF.53 | When | When a staged edit's span intersects no entry of the document, the system shall append a bytes entry whose symbol is the row's name. |
| R-PE-DEF.54 | When | When a staged edit replaces an entry, the system shall keep that entry's symbol. |
| R-PE-DEF.55 | If | If a staged edit's span intersects an entry of the document without equalling its span, then the system shall refuse the stage with the status `Patch Editor: <name> overlaps the entry at 0x<X> — remove that entry first.` |
| R-PE-DEF.56 | If | If the preview is a refusal when the operator presses Enter in the formula input, then the system shall leave the document unchanged. |
| R-PE-DEF.57 | If | If the preview is a refusal when the operator presses Enter in the formula input, then the system shall show the status `Patch Editor: <message>`. |
| R-PE-DEF.58 | When | When a stage writes the document, the system shall show the status `Patch Editor: <name> staged as <text> (<n> B at 0x<X>).` |
| R-PE-DEF.59 | When | When a stage writes the document and its encode gave a notice, the system shall show the status `Patch Editor: <notice>`. |
| R-PE-DEF.60 | When | When a formula-bar stage writes the document, the system shall select the row after the staged row. |
| R-PE-DEF.61 | When | When a stage writes the document, the system shall add one undo step. |
| R-PE-DEF.62 | When | When the document changes, the system shall repaint every row's staged state from the staged overlay. |
| R-PE-DEF.63 | If | If no A2L is loaded when a stage acts, then the system shall refuse the stage with the status `Patch Editor: no A2L is loaded — nothing staged.` |
| R-PE-DEF.64 | When | When a stage acts, the system shall describe the row's parameter again with the A2L loaded at that moment. |
| R-PE-DEF.70 | U | The system shall paint every name, unit, value text, enum text, default text, notice, refusal message and formula text in the staging sheet as plain text. |
| R-PE-DEF.71 | U | The system shall replace every control character of CTX-PE-DEF plain text by U+FFFD in every text the staging sheet paints. |
| R-PE-DEF.72 | U | The system shall write a name in an Inc 8 status message as its name echo of CTX-PE-DEF. |
| R-PE-DEF.73 | U | The system shall show every status message of the Patch Editor's stage as plain text. |
| R-PE-DEF.74 | U | The system shall give the staging sheet window at least 12 rows. |
| R-PE-DEF.75 | U | The system shall show `<n> values`, n the definition's element count, in the Current column of each row with the fallback operations. |
| R-PE-DEF.76 | If | If a row's upper limit is not greater than its lower limit, then the system shall show its limits cell in the range form of CTX-PE-DEF. |
| R-PE-DEF.77 | If | If a row's upper limit is not greater than its lower limit, then the system shall show its pending Δ text without the percent. |
| R-PE-DEF.78 | While | While the selected row has no editor, the system shall keep the formula input empty. |
| R-PE-DEF.79 | If | If a text row's span is longer than 64 bytes, then the system shall show the line `… <n> more B` after its fourth text row, n = the span's length − 64. |
| R-PE-DEF.80 | If | If a text that the system writes into the formula input is longer than 4,096 characters, then the system shall write its first 4,096 characters. |
| R-PE-DEF.81 | When | When the selected row or the shown page changes, the system shall paint the sheet rows of the row window of CTX-PE-DEF. |
| R-PE-DEF.82 | When | When a formula-bar stage writes the document, the system shall clear the staged row's pending formula text. |
| R-PE-DEF.83 | U | The system shall describe the Patch Editor in its help section's first step as the filter row, the STAGING SHEET and LANDS IN with the Patch script, Inspector, JSON and Checks tabs. |
| R-PE-DEF.84 | U | The system shall give the Patch Editor's help section a `Patch script — <effect>` line that names the ledger of the document's entries. |
| R-PE-DEF.85 | U | The system shall state in the Patch Editor's help section that in the staging sheet ↑ and ↓ select a row, Enter moves to the formula input, ← and → choose an enum entry, Home and End scroll the grid to its first and last columns, and Escape returns from the formula input to the sheet. |
| R-PE-DEF.86 | U | The system shall give the Patch Editor's help section one `label — effect` line for each formula label `new =`, `field =` and `text =`. |
| R-PE-DEF.87 | U | The system shall state in the Patch Editor's help section that Use parameter, on the Inspector tab, uses the staging sheet's selected row. |
| R-PE-DEF.88 | If | If a text row's span is longer than 4,096 bytes, then the system shall show `<n> B`, n the span's length, in its Current column. |
| R-PE-DEF.89 | U | The system shall give the sheet's columns the grid widths of CTX-PE-DEF at every view width. |
| R-PE-DEF.90 | U | The system shall paint a `│` gutter after each column of every sheet row. |
| R-PE-DEF.91 | U | The system shall show the header rule of CTX-PE-DEF on the line under the header line. |
| R-PE-DEF.92 | While | While the grid is wider than the view width, the system shall show a horizontal scrollbar under the sheet rows. |
| R-PE-DEF.93 | While | While the grid is not wider than the view width, the system shall show no horizontal scrollbar. |
| R-PE-DEF.94 | When | When the operator presses Home or End while the staging sheet's body holds the focus, the system shall scroll the grid to its first or last view position of CTX-PE-DEF. |
| R-PE-DEF.95 | U | The system shall paint the formula bar no wider than the staging sheet. |
| R-PE-DEF.96 | If | If a sheet cell's text is wider than its column, then the system shall show the longest start of it that fits in the column's width − 1 cells, then `…`. |
| R-PE-DEF.97 | U | The system shall paint each element of the staging sheet that the sheet styles of CTX-PE-DEF name in its style. |
| R-PE-DEF.98 | While | While a row is staged and not pending, the system shall paint its New and Δ cells, its mark's `●` and its track's `◆` in the staged style. |
| R-PE-DEF.99 | While | While a row is pending, the system shall paint its New and Δ cells, its mark's `◆` and its track's `◆` in the pending style. |
| R-PE-DEF.100 | If | If a pending row's preview is a refusal, then the system shall paint its New and Δ cells in the refused style. |
| R-PE-DEF.101 | U | The system shall paint the verdict hues of CTX-PE-DEF in the staging sheet only on a line that carries their glyph. |
| R-PE-DEF.102 | U | The system shall underline each byte of the hex grid and each bit of the bit table's after row that differs from the image. |
| R-PE-DEF.103 | Where | Where the terminal shows no colour, the system shall show every glyph and text of the staging sheet that it shows with colour. |
| R-PE-DEF.104 | U | The system shall place every limits cell's track, range mark, no-limits mark and slots at the fixed offsets of CTX-PE-DEF in the Limits column. |
| R-PE-DEF.105 | If | If a limit's short number is wider than 6 cells, then the system shall write the limit in its exponent form of CTX-PE-DEF in its slot. |
| R-PE-DEF.106 | If | If a row's lower or upper limit is not finite, then the system shall show its limits cell in the range form of CTX-PE-DEF. |
| R-PE-DEF.107 | U | The system shall paint every line of the expanded object of CTX-PE-DEF after the `┊` bar, on the expanded ground, cut at max(G, V) − 4 cells. |
| R-PE-DEF.108 | While | While an enum, bit-mask or text row is selected, the system shall show its card of CTX-PE-DEF after its definition line. |
| R-PE-DEF.109 | If | If a bit-mask word is wider than 16 bits, then the system shall show one bit-table block per 16 bits, high bits first. |
| R-PE-DEF.110 | If | If the shown bytes of a text row end inside a hex-grid row, then the system shall keep that row's ASCII guide at the column of a full row. |
| R-PE-DEF.111 | If | If a byte of the hex grid is outside U+0020 … U+007E, then the system shall show `·` for it in the ASCII column. |
| R-PE-DEF.112 | If | If a card line is wider than the card's cap of CTX-PE-DEF, then the system shall cut it at the cap with one `…`. |
| R-PE-DEF.113 | U | The system shall paint the Include parameter control of the filter row as `▽ Pick`. |
| R-PE-DEF.114 | If | If a row's current or new value, or the position of a value in range on its track, is not a finite number, then the system shall show its limits cell in the no-position form of CTX-PE-DEF. |
| R-PE-DEF.115 | If | If a card's title or a card row holds a control character or a markup tag, then the system shall show that text in the card as CTX-PE-DEF plain text. |
| R-PE-DEF.116 | If | If a card's title or a card row holds a wide character, then the system shall paint every line of that card at the card's width in terminal cells, each wide character counting 2 cells. |
| R-PE-DEF.117 | If | If a row's limit is beyond the float range, or the span between its finite limits is, then the system shall show its limits cell of CTX-PE-DEF with each value in range at its proportion of the span. |

#### S10.11 · CURVE / MAP / VAL_BLK benches (CTX-PE-BENCH; batch-103 Inc 8b/9/9b)

| Id | Form | Requirement |
|---|---|---|
| R-PE-BENCH.1 | U | The system shall give the staging sheet the border subtitle `enter edit · ↑↓ row · arrays open the bench`. |
| R-PE-BENCH.3 | While | While a bench row is selected, the system shall show its bench under it, as its detail. |
| R-PE-BENCH.4 | U | The system shall write a bench row's definition line as CTX-PE-DEF's definition line with ` · <record layout>` after the byte order. |
| R-PE-BENCH.5 | U | The system shall paint no bench line wider than the view width of CTX-PE-DEF once its trailing ground is removed, no op line wider than the staging sheet, and no more bench lines than the rows the sheet leaves for the detail. |
| R-PE-BENCH.6 | When | When a record stage writes the document, the system shall keep the selected row. |
| R-PE-BENCH.7 | If | If the sheet's content width is under the bench minimum width of CTX-PE-BENCH, then the system shall show only the bench's definition line, cut at the sheet's edge with one `…`. |
| R-PE-BENCH.9 | U | The system shall keep each bench row's bench state for its bench state lifetime of CTX-PE-BENCH. |
| R-PE-BENCH.10 | U | The system shall show a bench row's Kind cell of CTX-PE-BENCH array row cells. |
| R-PE-BENCH.11 | U | The system shall show a summarised bench row's Current cell as its summary strip and its element count. |
| R-PE-BENCH.12 | If | If a bench row has more than 4,096 elements and its values are not decoded, then the system shall show `<count> values` in its Current cell. |
| R-PE-BENCH.13 | While | While a bench row's summary decode runs, the system shall show `… <count>` in its Current cell. |
| R-PE-BENCH.14 | If | If the decode of a bench row's values is a refusal, then the system shall show `--` in its Current cell. |
| R-PE-BENCH.15 | U | The system shall show a bench row's New cell of CTX-PE-BENCH array row cells. |
| R-PE-BENCH.16 | U | The system shall show a bench row's Δ cell of CTX-PE-BENCH array row cells. |
| R-PE-BENCH.17 | U | The system shall show a bench row's Limits cell in the range form of CTX-PE-DEF, or in its no-limits form without both limits. |
| R-PE-BENCH.18 | U | The system shall show `◆` in a bench row's mark column while it has a bench edit, else `●` while a byte of its span differs between the staged overlay and the image. |
| R-PE-BENCH.19 | If | If a shown value of a bench row is not finite, then the system shall paint it as its value text with no ramp shade (a chart point: `?` on the chart's bottom row) and take lo and hi over the finite values of CTX-PE-BENCH. |
| R-PE-BENCH.20 | When | When a bench row becomes selected, the system shall decode its current and staged values off the UI thread. |
| R-PE-BENCH.21 | While | While the selected row's decode runs, the system shall show the bench line `decoding <count> values …` in place of the canvas. |
| R-PE-BENCH.22 | If | If the selection changes before a decode of the selected row ends, then the system shall discard that decode's result. |
| R-PE-BENCH.23 | When | When the shown page changes, the system shall decode off the UI thread, in page order, the values of each bench row of at most 4,096 elements. |
| R-PE-BENCH.24 | If | If the shown page changes before its summary decodes end, then the system shall discard their results. |
| R-PE-BENCH.25 | When | When the change document changes, the system shall recompute off the UI thread the staged values of every bench row whose span holds an entry's byte. |
| R-PE-BENCH.26 | U | The system shall keep at most 64 MiB for the decoded values of the shown page and the selected row. |
| R-PE-BENCH.27 | If | If the operator applies a tool or stages while the selected row's values are decoding, then the system shall show the status `Patch Editor: <name> is still decoding — try again when its values show.` |
| R-PE-BENCH.28 | U | The system shall run at most one bench job at a time. |
| R-PE-BENCH.29 | When | When the operator moves the cursor on the bench of an object of more than 4,096 elements that holds a previewed bench edit, the system shall handle the key within 0.5 s, or within 1.0 s while a preview or a record-stage encode of that object is running. |
| R-PE-BENCH.30 | While | While a curve row is selected, the system shall paint its chart of CTX-PE-BENCH chart look. |
| R-PE-BENCH.31 | While | While a map or array row is selected, the system shall paint its grid of CTX-PE-BENCH grid geometry and cell look. |
| R-PE-BENCH.32 | U | The system shall label the canvas by the axis labels of CTX-PE-BENCH. |
| R-PE-BENCH.33 | If | If an axis has no points or one of its points is a refusal, then the system shall label that axis's place by its index. |
| R-PE-BENCH.34 | U | The system shall show the legend line of CTX-PE-BENCH under the canvas. |
| R-PE-BENCH.35 | U | The system shall show the tool row of CTX-PE-BENCH under the legend line, with the current tool selected. |
| R-PE-BENCH.36 | When | When the cursor moves outside the window, the system shall move the window the least that shows the cursor. |
| R-PE-BENCH.37 | While | While the window does not show every grid row and column, the system shall show the window line of CTX-PE-BENCH. |
| R-PE-BENCH.38 | U | The system shall show the bytes line of CTX-PE-BENCH as the bench's last line. |
| R-PE-BENCH.39 | If | If the bytes line is wider than the sheet, then the system shall cut it at the sheet's edge with one `…`. |
| R-PE-BENCH.40 | When | When the operator presses Enter while the staging sheet holds the focus and a bench row is selected, the system shall give the bench the focus. |
| R-PE-BENCH.41 | When | When the operator presses an arrow key while the bench holds the focus, the system shall move the cursor one cell that way within the grid and set the anchor to the cursor. |
| R-PE-BENCH.42 | When | When the operator presses shift with an arrow key while the bench holds the focus, the system shall move the cursor one cell that way and keep the anchor. |
| R-PE-BENCH.43 | When | When the operator presses page up or page down while the bench holds the focus, the system shall move the cursor by the window's grid rows and set the anchor to the cursor. |
| R-PE-BENCH.44 | When | When the operator presses `s`, `d`, `p`, `i` or `m` while the bench holds the focus, the system shall make Set, +Δ, ×%, Interpolate or Smooth the current tool. |
| R-PE-BENCH.45 | When | When the operator presses Enter while the bench holds the focus, the system shall move the focus to the op input. |
| R-PE-BENCH.46 | When | When the operator presses Escape while the bench holds the focus, the system shall move the focus to the staging sheet's rows. |
| R-PE-BENCH.47 | When | When the operator presses Escape in the op input while a bench row is selected, the system shall move the focus to the bench. |
| R-PE-BENCH.48 | When | When the operator presses alt+s while the bench or the op input holds the focus, the system shall ask for a record stage of the selected row with its bench edit. |
| R-PE-BENCH.49 | While | While the bench does not hold the focus, the system shall give the keys `s`, `d`, `p`, `i`, `m`, `u`, page up, page down, shift with an arrow key, Escape and alt+s the meaning they have without a bench. |
| R-PE-BENCH.50 | While | While a bench row is selected, the system shall show the op line of CTX-PE-BENCH as the formula bar. |
| R-PE-BENCH.51 | When | When the operator presses Enter in the op input while a bench row is selected, the system shall set the bench edit to the current tool's results over the selection. |
| R-PE-BENCH.52 | U | The system shall give each selected cell the Set result of CTX-PE-BENCH: the operand text. |
| R-PE-BENCH.53 | U | The system shall give each selected cell the +Δ result of CTX-PE-BENCH. |
| R-PE-BENCH.54 | U | The system shall give each selected cell the ×% result of CTX-PE-BENCH. |
| R-PE-BENCH.55 | U | The system shall give each selected cell the Interpolate result of CTX-PE-BENCH. |
| R-PE-BENCH.56 | U | The system shall give each selected cell the Smooth result of CTX-PE-BENCH. |
| R-PE-BENCH.57 | U | The system shall write each number result as its result text of CTX-PE-BENCH. |
| R-PE-BENCH.58 | U | The system shall leave out of the bench edit every cell whose result equals its current value. |
| R-PE-BENCH.59 | When | When the operator presses `u` while the bench holds the focus, the system shall restore the bench edit held before the last apply. |
| R-PE-BENCH.61 | If | If the undo stack is empty when the operator presses `u` on the bench, then the system shall show the status `Patch Editor: nothing to undo on the bench.` |
| R-PE-BENCH.62 | If | If the operand of +Δ or ×% is not a number text or its number is not finite, then the system shall show the status `Patch Editor: '<operand echo>' is not a number.` and keep the bench edit. |
| R-PE-BENCH.63 | If | If a tool other than Set acts on an object whose values are texts, then the system shall show the status `Patch Editor: <tool label> needs numbers — <name> holds texts.` and keep the bench edit. |
| R-PE-BENCH.64 | If | If a tool other than Set acts on a selection that holds a cell with no value or a value that is not finite, then the system shall show the status `Patch Editor: <element name> has no value to change.` and keep the bench edit. |
| R-PE-BENCH.65 | If | If Interpolate acts on a selection of one column or Smooth on fewer than three, then the system shall show the status `Patch Editor: <tool label> needs at least <n> columns in the selection.` and keep the bench edit. |
| R-PE-BENCH.66 | When | When the bench edit changes, the system shall encode its preview off the UI thread and show the verdict of CTX-PE-BENCH in the op line. |
| R-PE-BENCH.67 | If | If a tool's result for a cell is not finite, then the system shall show the status `Patch Editor: <tool label> gives a value that is not finite for <element name echo>.` and keep the bench edit. |
| R-PE-BENCH.70 | When | When a record stage is asked for a bench edit that is not empty, the system shall write the object's encoded record into the change document. |
| R-PE-BENCH.71 | U | The system shall encode a record stage over the staged overlay. |
| R-PE-BENCH.72 | When | When a record stage writes the document, the system shall show the status `Patch Editor: <name> staged as <k> <value word> (<n> B at 0x<X>).`, the value word `value` when k = 1, else `values`. |
| R-PE-BENCH.73 | When | When a record stage writes the document and its encode gave notices, the system shall show the status `Patch Editor: <first notice>`, then ` (+<m> more)` when m more notices follow. |
| R-PE-BENCH.74 | If | If the encode of a record stage is a refusal, then the system shall show the status `Patch Editor: <message>` and leave the document and the bench edit unchanged. |
| R-PE-BENCH.75 | If | If a record stage is asked with an empty bench edit, then the system shall show the status `Patch Editor: <name> has no bench edit to stage.` |
| R-PE-BENCH.76 | If | If no A2L is loaded when a record stage acts, then the system shall show the status `Patch Editor: no A2L is loaded — nothing staged.` |
| R-PE-BENCH.77 | If | If the object's definition described again from the loaded A2L when a record stage writes is not equal to the bench's definition (from the page A2L), then the system shall show the status `Patch Editor: <name> changed in the A2L — select it again to reload its values.` |
| R-PE-BENCH.78 | If | If the change document or the image changes while a record stage's encode runs, then the system shall show the status `Patch Editor: the change document or the image changed while <name> was encoding — stage it again.` and leave the document unchanged. |
| R-PE-BENCH.79 | When | When a record stage writes the document while the row's bench edit is still the edit it staged, the system shall clear the row's bench edit and its undo stack. |
| R-PE-BENCH.80 | When | When a record stage writes the document, the system shall add one undo step and set the dirty flag. |
| R-PE-BENCH.81 | If | If the record's span intersects an entry of the document without equalling its span, then the system shall refuse the record stage with Inc 8's status `Patch Editor: <name> overlaps the entry at 0x<X> — remove that entry first.` |
| R-PE-BENCH.82 | When | When a record stage acts, the system shall run its encode off the UI thread. |
| R-PE-BENCH.83 | If | If a session action is running when a record stage's encode ends, then the system shall refuse the stage with the busy line of R-PE.110 and leave the document and the bench edit unchanged. |
| R-PE-BENCH.90 | U | The system shall paint every element text, axis label, name, unit, refusal message and notice of the bench and the op line as plain text. |
| R-PE-BENCH.91 | U | The system shall replace every control character of CTX-PE-DEF plain text by U+FFFD in every text the bench and the op line paint. |
| R-PE-BENCH.92 | U | The system shall write a name, an element name or an operand in an Inc 9 status message as its status echo of CTX-PE-BENCH. |
| R-PE-BENCH.93 | If | If the op line is wider than the formula bar, then the system shall cut it at the bar's right edge with one `…`. |
| R-PE-BENCH.94 | When | When a busy job's pending time reaches the grace of CTX-PE-BENCH, the system shall show the busy cue. |
| R-PE-BENCH.95 | While | While no busy job has reached the grace, the system shall keep the staging sheet window in its idle look. |
| R-PE-BENCH.96 | U | The system shall write the busy title of CTX-PE-BENCH, with the busy pill in its style. |
| R-PE-BENCH.97 | While | While the busy cue shows, the system shall advance its spinner and its pending time at every cue tick. |
| R-PE-BENCH.98 | While | While a record stage's write and refresh run, the system shall keep advancing the busy cue at least every 0.5 s. |
| R-PE-BENCH.99 | While | While a record stage's write and refresh run, the system shall handle a key press within 1.0 s. |
| R-PE-BENCH.100 | When | When a busy job ends with its result, the system shall return the staging sheet window to its idle look within 0.3 s. |
| R-PE-BENCH.101 | If | If a busy job ends with a refusal or an error, then the system shall return the staging sheet window to its idle look within 0.3 s. |
| R-PE-BENCH.102 | If | If the selection leaves a bench row, or the shown page changes, while that row's decode or preview is the busy job, then the system shall stop showing that job in the busy cue within 0.3 s. |
| R-PE-BENCH.103 | U | The system shall paint the busy title as plain text. |
| R-PE-BENCH.104 | If | If the busy name holds a control character of CTX-PE-DEF plain text, then the system shall paint it as U+FFFD in the busy title. |
| R-PE-BENCH.105 | If | If the busy title with the whole name is wider than the window's top border allows, then the system shall cut the busy name of CTX-PE-BENCH so the title fits, ending it with one `…`. |
| R-PE-BENCH.106 | If | If the change document or the image changes while a record stage's write and refresh run, then the system shall show that latest document in the ledger, the JSON view and the staging sheet when the refresh ends. |
| R-PE-BENCH.107 | U | The system shall draw each cell of a summary strip with a block no taller than seven eighths of the cell. |
| R-PE-BENCH.108 | U | The system shall paint each summary strip in the dim style of CTX-PE-DEF with no ground of its own. |
| R-PE-BENCH.109 | When | When the last pending page decode of the shown page ends, the system shall repaint the staging sheet. |
| R-PE-BENCH.110 | While | While page decodes of the shown page are pending, the system shall repaint the staging sheet once per paint window in which a page decode result arrived, no later than that window's end. |
| R-PE-BENCH.111 | If | If a page decode result arrives for a page that is no longer shown, then the system shall discard it without repainting the staging sheet. |
| R-PE-BENCH.113 | When | When a decode, preview or record-stage job of the selected bench row ends, the system shall repaint the staging sheet before the next job starts. |

#### S10.12 · Apply visibly and export (CTX-SAVEBACK; batch-103 Inc 10)

| Id | Form | Requirement |
|---|---|---|
| R-PE-EXPORT.1 | U | The system shall show the save-back prompt between the document row and the legend, across the width of the document row. |
| R-PE-EXPORT.2 | While | While the save-back prompt is shown on a terminal of 118 × 54 or more, the system shall show every control of the prompt without scrolling. |
| R-PE-EXPORT.3 | When | When an apply ends with no applied entry, the system shall hide the save-back prompt. |
| R-PE-EXPORT.4 | When | When the system shows the save-back prompt, the system shall show in the prompt the apply line `Apply: <a> applied, <s> skipped, <b> blocked · changed in memory only — Write file saves it` with the counts of the apply that showed it. |
| R-PE-EXPORT.5 | If | If an apply ends with no applied entry, then the system shall show a warning notice titled `Nothing applied` with the text `Apply: 0 applied, <s> skipped, <b> blocked`. |
| R-PE-EXPORT.6 | When | When an apply ends with at least one applied entry, the system shall show no notice. |
| R-PE-EXPORT.7 | When | When the system shows the save-back prompt, the system shall set the output format to the format of the loaded image. |
| R-PE-EXPORT.8 | When | When the operator presses the Format control, the system shall change the output format to the other of S19 and Intel HEX. |
| R-PE-EXPORT.9 | While | While the save-back prompt is shown, the system shall show the name of the output format, `S19` or `Intel HEX`, on the Format control. |
| R-PE-EXPORT.10 | While | While the output format is Intel HEX, the system shall show no Width control. |
| R-PE-EXPORT.11 | While | While the save-back prompt is shown and the output format is S19, the system shall show the Width control `Width: <w> bytes/line`. |
| R-PE-EXPORT.12 | When | When the output format changes, the system shall keep `Write file` and `Don't save` at the same places on the screen. |
| R-PE-EXPORT.13 | When | When the output format changes, the system shall keep the width. |
| R-PE-EXPORT.14 | When | When the output format changes, the system shall replace a final `.s19` or `.hex` of the name box text, in any letter case and together with any whitespace after it, with the format suffix of the new output format. |
| R-PE-EXPORT.15 | If | If the name box text, without its trailing whitespace, does not end with `.s19` or `.hex` in any letter case when the output format changes, then the system shall keep the name box text. |
| R-PE-EXPORT.16 | When | When the system writes a save-back as Intel HEX, the system shall write only records of types 00, 01 and 04. |
| R-PE-EXPORT.17 | When | When the operator adds, edits or removes an entry, the system shall hide the save-back prompt. |

#### S10.13 · CDFX calibration import & C2 workbench (batch-2026-12-07-compare-cdfx-reports)

| Id | Form | Requirement |
|---|---|---|
| R-CDFX.1 | If | If a `.cdfx` input contains a `<!DOCTYPE`, `<!ENTITY`, parameter entity, external DTD, or UTF-16 `<!DOCTYPE>` declaration, then the system shall reject parsing in a single-pass expat+TreeBuilder parser with a security diagnostic and zero instances without resolving external entities. |
| R-CDFX.2 | If | If a `.cdfx` path is missing, is a symlink (`O_NOFOLLOW`), is not a regular file (`S_ISREG`), exceeds `max_bytes` via TOCTOU-safe bounded read, exceeds `max_depth` (`0 < max_depth <= 256`), is malformed XML, or does not have an `<MSRSW>` root, then the system shall return a refused `CdfxDocument` carrying explicit diagnostics without raising. |
| R-CDFX.3 | When | When the system parses a valid ASAM CDF 2.0/2.1 `.cdfx` file with or without XML namespaces, the system shall extract `VALUE`, `BOOLEAN`, `ASCII`, `VAL_BLK`, `CURVE`, `MAP`, and `COM_AXIS` instances (including `<V>`, `<VF>`, `<VT>`, `<VG>`) with their values, axes, units, feature refs, variants, flags, history, and accurate XML line numbers. |
| R-CDFX.4 | When | When `<SW-INSTANCE-TREE-ORIGIN>` contains Windows, POSIX, UNC, drive-letter, trailing-slash, or `..` traversal paths for `<SYMBOLIC-FILE>` or `<DATA-FILE>`, the system shall normalize basenames and POSIX paths purely as strings (zero filesystem calls), strip controls, and neutralize traversal segments. |
| R-CDFX.5 | If | If a `.cdfx` instance declares an unsupported CDF 2.1 category (`STRUCTURE`, `BLOB`) or missing value content, then the system shall collect a per-instance diagnostic and continue parsing remaining valid instances. |
| R-CDFX.6 | When | When the system reconciles a parsed `CdfxDocument` against loaded `a2l_data`, the system shall refuse refused documents or missing/error A2Ls, describe matching symbols via `a2l_definition`, encode physical values (`VALUE`, `BOOLEAN`, enum `VT`, `ASCII`, `VAL_BLK`, `CURVE`, `MAP`) to exact raw ECU bytes (seeding `NO_AXIS_PTS_*` when `mem_map is None`), and classify each item into `ready`, `warning`, `blocked`, or `unchanged`. |
| R-CDFX.7 | If | If a CDFX instance's physical value violates A2L lower or upper limits while remaining representable in its ECU datatype, carries a non-placeholder mismatched unit, or carries a `LOCKED` flag, then the system shall classify the item as `warning` with explicit reasons while still producing encoded raw bytes for soft-limit warnings. |
| R-CDFX.8 | If | If a CDFX instance is absent from A2L, targets an A2L `MEASUREMENT`, has `Definition.refusal` (such as `A2L-DEF-ALIGNMENT`) or `shared_with` overlap, has a `bit_mask` or embedded `STD_AXIS` omitting axis points with no full `mem_map` span, is a standalone `COM_AXIS` / unsupported category / duplicate `SHORT-NAME`, mismatches A2L category/shape, or fails encoding, then the system shall classify the item as `blocked` with zero encoded bytes. |
| R-CDFX.9 | When | When the system builds a Patch Staging Sheet from selected non-blocked CDFX items, the system shall produce a canonical v2.0 `ChangeDocument` (`format="s19app-changeset"`, `version="2.0"`, `kind="change"`, `entry_type="bytes"`, `encoding="utf-8"`, `value_mode="text"`, collision-checked, stamping `symbol` only when `a2l_data["tags"]` matches address & length) that round-trips cleanly through `serialize_change_document` and `parse_change_document(..., a2l_context=a2l_data)` with zero errors. |
| R-CDFX.10 | When | When the system builds a Check Spec from selected non-blocked CDFX items, the system shall produce a canonical v2.0 `ChangeDocument` (`kind="check"`) that round-trips through `changes.io` and executes cleanly via `changes.check.run_check_document` against an image map. |
| R-CDFX.11 | When | When the system builds an A2L Explorer Watchlist from selected CDFX items, the system shall return the ordered deduplicated tuple of A2L-present symbol names excluding symbols absent from the loaded A2L. |
| R-CDFX.12 | When | When optional image memory bytes are supplied during reconciliation and an item has zero warnings and its encoded bytes match the image at that address, the system shall classify the item as `unchanged` (while differing bytes stay `ready` and warnings take precedence over `unchanged`). |
| R-CDFX.13 | When | When the system generates a CDFX import report in Markdown or self-contained HTML, the system shall write origin provenance, summary counts, all reconciled items (with full encoded hex, flags, warnings, and history without 240-char truncation of hex/history) atomically with `-01..-99` non-overwrite counters and list Markdown reports newest-first. |
| R-CDFX.14 | If | If no project is active and the destination is empty or invalid (non-existent, file, NUL), or if the CDFX plan is refused, then the system shall refuse CDFX import report generation across both Markdown and HTML and write no file. |
| R-CDFX.15 | If | If any file-derived CDFX string (`short_name`, `long_name`, `feature_ref`, `unit`, `flags`, `origin`, `history`, `<VT>`) contains HTML tags, Markdown pipes, links, triple backticks, or BiDi/ZWSP controls, then the system shall escape and normalize every field using Mode A `md_safe` in table cells (zero `md_code` in cells) and `_esc` in HTML. |
| R-CDFX.16 | While | While parsing, reconciling, or reporting CDFX inputs, the system shall keep all three service modules (`cdfx_reader.py`, `cdfx_import_service.py`, `artifact_diff_report_service.py`) free of `textual` or `insight_style` imports and emit zero payload or value characters to `DEBUG` logs. |
| R-CDFX.17 | When | When the operator clicks `#patch_import_cdfx_button` on `#screen_patch` or invokes `open_cdfx_import` from the `Ctrl+K` palette, the system shall show `#cdfx_import_panel` cleanly and restore `#patch_editor_panel` when closed. |
| R-CDFX.18 | When | When the operator loads a valid `.cdfx` file against a loaded A2L, the system shall populate the C2 instance list, category filter chips (`ALL`/`VALUE`/`CURVE`/`MAP`/`VAL_BLK`/`ASCII`), and right-hand Visual Preview (scalar limits ruler, curve sparkline, or 2D map grid) plus Origin/Flags/History provenance card. |
| R-CDFX.19 | When | When the operator applies selected CDFX items to one of the three targets (`patch`, `check`, `watchlist`), the system shall stage the Patch `ChangeDocument` into Patch Editor, write/load the Check `.chk.json` document, or apply the Watchlist symbols to A2L Explorer and report the count in status. |
| R-CDFX.20 | When | When the operator triggers CDFX import report export or copies a highlighted item row, the system shall write Markdown and HTML import reports via `artifact_diff_report_service` and route tab-separated fields through the OS clipboard seam. |
| R-CDFX.21 | If | If no A2L is loaded or the `.cdfx` file is refused (missing/XXE/malformed), then the system shall surface the refusal diagnostic in `#cdfx_imp_status` without crashing or clearing a prior valid plan. |
| R-CDFX.22 | When | When hostile Rich markup appears in CDFX filenames, feature refs, or history remarks and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`, `Text(...)` border titles), keep non-zero geometry at both widths, import zero service modules (`C-7`), and use only `OsClipboardInput`. |
| R-CDFX.23 | While | While the Patch Editor window help is rendered, the system shall include an `Import CDFX` control explanation entry in `WINDOW_HELP_SECTIONS["patch"]` matching the `#patch_import_cdfx_button` label. |
| R-CDFX.24 | When | When the operator switches or resets the active project session, the system shall clear `_mac_diff_last_result`, `_a2l_diff_last_result`, and `_cdfx_last_plan` to `None` inside `_reset_project_session` and include all three attributes in `_SESSION_SNAPSHOT_NAMES`. |

#### S10.14 · List-aware record filtering across Patch/Check & Compare/CDFX (batch-2026-12-07-compare-cdfx-reports)

| Id | Form | Requirement |
|---|---|---|
| R-LIST-FLT.1 | When | When the operator pastes two or more delimiter-separated record names (newlines, commas, semicolons, or spaces) into a list-aware filter input, the system shall join the parsed names with `, ` into the filter input instead of truncating to the first line. |
| R-LIST-FLT.2 | When | When a list-aware filter input contains two or more parsed record names, the system shall filter the target record list to matching records in pasted order without duplicates (exact case preferred, case-insensitive fallback) while preserving single-substring filtering for zero or one token. |
| R-LIST-FLT.3 | When | When the operator presses `Esc` on a list-aware filter input whose value holds two or more parsed record names, the system shall clear the filter input back to empty. |
| R-LIST-FLT.4 | When | When the operator types or pastes a multi-item record list into the Patch Editor `#patch_param_filter` or Check Editor `#check_param_filter`, the system shall narrow the picker ledger and Patch Editor `StagingSheet` to the matching A2L parameters in pasted order without triggering extra A2L describes. |
| R-LIST-FLT.5 | When | When the operator types or pastes a multi-item record list into A2L Compare `#a2l_cmp_search`, the system shall narrow the symbol table and dual mirrors to matching symbols within the active risk-tier filter chip. |
| R-LIST-FLT.6 | When | When the operator types or pastes a multi-item record list into CDFX Import `#cdfx_imp_search`, the system shall narrow the instance table to items matching listed `short_name` or `feature_ref` tokens within the active category chip. |
| R-LIST-FLT.7 | When | When the operator types or pastes a single query or multi-item record list into MAC Compare `#mac_cmp_search`, the system shall narrow both synchronized MAC Compare tables to matching symbols within the active status chip. |
| R-LIST-FLT.8 | When | When the operator opens `Add list` (`BulkParameterAddScreen`) from the Patch Editor and activates `Filter sheet` (`#bulk_param_filter_button`) with at least one matching A2L parameter, the system shall populate `#patch_param_filter` with the matched names, update the `StagingSheet`, leave `picked_params` and the patch document unchanged, and dismiss the modal. |
| R-LIST-FLT.9 | If | If the operator activates `Filter sheet` in the Patch Editor `Add list` modal with zero matching A2L parameters, then the system shall keep the modal open, paint a markup-safe literal summary naming the first missing token (or `No listed parameters found.`), and leave `#patch_param_filter` and the `StagingSheet` unchanged. |

<a id="s11"></a>

## S11 · Projects, variants & manifest

### Context notes (informative)

#### CTX-PROJECT · Projects and variants (S11.1, S11.6 … S11.8)

```text
project          A folder directly in the work area (S5 CTX-WORKAREA) that is not a
                 reserved home, whose name does not end in a dot or a space, that is
                 not a link and resolves inside the work area, and that holds a
                 project.json that is a regular file or at least one project file.
project name     The project folder's name.
reserved home    temp, patches, templates, logs, crc, flows, flowsets, splits,
                 reports; compared ignoring case.
project file     A regular file directly in the project folder, not a link, whose kind
                 (S5 CTX-FILES) is S19, Intel HEX, MAC or A2L.
data file        A project file of kind S19, Intel HEX or MAC.
variant          An S19 or Intel HEX project file.
A2L-only project A project with one A2L file and no data file.
variant order    By file name ignoring case, then by file name.
variant id       The variant's file name without its last extension; the full file
                 name when two variants share that stem (fw.s19 and fw.hex).
active variant   The variant whose image the session shows.
recorded variant The variant that project.json names as active_variant.
readable image   A variant file that reads as an S19 or Intel HEX image with at least
                 one data byte.
next valid       Starting at the recorded variant (at the first variant when the
variant          recorded one is not a variant of the project) and going on in
                 variant order, wrapping to the first: the first variant that is a
                 readable image.
open project     The project the session last loaded or saved; none at start.
project homes    patches/ (change documents), checks/ (check documents), templates/
                 (CRC templates). Other subfolders (flows/, flowsets/, reports/,
                 splits/, crc/) belong to other screens.
project document A .json file other than project.json, directly in the project
                 folder, in patches/ or in checks/; named by its entry (CTX-MANIFEST).
session state    The loaded primary, MAC and A2L; the Patch Editor document with its
                 undo history; the declared regions; the last comparison and check
                 spec; the last flow run; the last execution; the report filter; the
                 CRC template record; the A2L and MAC view state; the issue list.
count words      In texts below, "<n> entries" stands for "1 entry" when n is 1; the
                 same for files, problems, variants and bytes.
painted name     As S7 CTX-LOADDLG defines it (the same rule paints project names):
                 the characters of the Unicode categories Cc, Cf, Zl and Zp
                 removed, each unpaired surrogate replaced by U+FFFD, clipped to
                 120 characters.
painted list     Painted names joined by ", "; after the 10th name, ", and <k> more"
                 (k: the names not shown).
```

#### CTX-SAVE · Saving a project (S11.2 … S11.5, S11.14)

```text
Save dialog      The title "Project name"; the name box (placeholder "letters,
                 digits, - and _"); the target line; the summary; when the open
                 project has variants and the dialog has documents to offer,
                 "Project-wide batch files (.json):" with the batch list and one
                 "Assign files to '<variant id>':" list per variant; the buttons
                 "Save (alt+s)" and "Cancel (esc)".
confirm Save     Pressing Save, alt+s, or Enter in the name box.
typed name       The text in the name box.
clean name       The typed name without the whitespace around it, keeping only
                 letters and digits (any script), - and _.
device name      A name whose part before the first dot, with trailing spaces and
                 dots removed and the digits ¹ ² ³ read as 1 2 3, is CON, PRN, AUX,
                 NUL, CONIN$, CONOUT$, COM0-COM9 or LPT0-LPT9, ignoring case.
name limit       64 characters of clean name.
path limit       length of the work-area path + 1 + length of the clean name + 53
                 must be at most 259 (53 is the longest file name a project later
                 receives, a before/after report).
save target      <work area>/<clean name>; when the clean name is the open project's
                 name ignoring case and no folder has exactly the clean name, the
                 open project's folder under its own spelling.
target line      <painted clean name> — <target kind>
target kind      new folder                         the save target does not exist
                 updates the open project           it is the open project's folder
                 merges into an existing project    it is another folder that holds
                                                    a project
                 new project in an existing folder  it is a folder that holds no
                                                    project
save as          A save to a new folder while a project is open.
merge            A save whose target kind is "merges into an existing project".
session document The change or check document open in the Patch Editor (S10) when
                 the save starts.
used document    The session document, when its file is outside the project folder.
used template    The CRC template last loaded in the CRC Designer (S13), when its
                 file is outside the project folder.
gather finding   GATHER-SOURCE-MISSING  warning  a used document or template no
                                                 longer exists
                 GATHER-CONTAINMENT     warning  a project home failed the work-area
                                                 checks, or the copy failed
patched image    The Patch Editor's change document applied again to the source's
                 data (S8).
saved image      The patched image when it differs from the source's data;
                 otherwise the source file.
image description
                 Saved image is the patched image:
                   <source file name> + <n> change entries, <k> applied by this save
                   n: entries the patched image carries; k: of those, the entries no
                   apply had written before the save.
                 Otherwise: <source file name> unchanged copy
image clause     Empty when the saved image is the source file; otherwise
                  — <image description>
save plan        What the save will write, decided before anything is written: the
                 save target and its target kind; one row per file the save writes
                 or keeps (the saved image, the MAC, the A2L, the session document,
                 and for a save as each top-level file it copies); one row per
                 sub-folder a save as copies; the links a save as skips; one row for
                 project.json. Or the refusal text of the first failed save check.
                 The gather of S11.4 (used template, composition documents) is
                 outside the plan.
action word      new      the save writes the file
                 keep     the folder already holds the file with the same content;
                          nothing is written
                 merge    project.json of a merge, rewritten
                 rewrite  project.json of another existing target, rewritten
plan file row    <label> <landing> — <action word>; when the source's name differs
                 from the landing: <label> <source file name> → <landing> — <action
                 word>. label: image · MAC · A2L · document · file; landing: the path
                 relative to the save target. Names are painted names.
summary rows     In this order:
                   the open project's folder name, when a save as finds it gone;
                   the dropped-document line of R-PROJ-DOC.13;
                   the image description, while a data file is loaded;
                   the pending line;
                   one plan file row per file row of the save plan;
                   one sub-folder row per sub-folder a save as copies;
                   the links row;
                   the active-variant row;
                   the project.json row.
pending line     unsaved changes in <image file name>
sub-folder row   folder <name>/ (<n> files) — new
links row        links or junctions not copied: <painted list>
active-variant   active variant <variant id> (before: <recorded variant id, or
row              none recorded>)
project.json row project.json — <action word>; when the target's project.json has a
                 keep reason, followed by
                 ; the current one <keep reason>, a copy is kept as
                 project.json.previous-<UTC>
keep reason      is damaged · was written by a newer version · was written by an
                 unknown version · holds keys this version does not know · holds a
                 change document path this version cannot use
backup name      project.json.previous-<YYYYMMDD>T<HHMMSS>Z (UTC); -1 … -9 is added
                 when that name is taken.
copy cap         256 MiB per file (the copy limit of S5).
save size        For a save to a new folder: every file the save writes or copies,
                 each rounded up to a multiple of 4 096 bytes, plus 65 536 bytes for
                 project.json and the folders. Nothing reached through a link counts.
refusal text     The text of a failed save check, listed below. The Save dialog
                 paints it as it is; a status line puts "Project NOT saved: " before
                 it (C-1 excepted).
save checks      In this order, with the refusal text of each:
  C-1   nothing is loaded
          (status only) Nothing to save: load a data file or A2L first.
  C-2   the clean name is empty
          name is empty — type a project name.
  C-3   the typed name, a part of it between / or \, or the clean name is a device
        name
          '<painted typed name>' is a device name — choose another name.
  C-4   the clean name is a reserved home
          '<clean name>' is a reserved name — choose another name.
  C-5   the clean name is longer than the name limit
          name too long (at most 64 characters) — shorten the name.
  C-6   the path limit is broken
          path too long — shorten the name.
  C-13  the work area cannot be listed
          the work area could not be read — check that the folder can be opened,
          then save again.
  C-7   a project that is not open has the clean name ignoring case, and the typed
        name differs from that project's name
          '<painted typed name>' is already a project as '<painted project name>'
          — choose another name.
  C-8   a loaded file no longer exists
          source file missing: <painted file name> — reload it or remove it from
          the project.
  C-12  a loaded file cannot be read
          <painted file name> could not be read: <reason> — check that the file
          can be opened, then save again. Nothing written.
  C-10  the change document holds blocked entries (S8)
          <n> blocked entries (<addresses>) — fix them in the Patch Editor.
          (each address 0x and 8 hex digits, joined by ", ")
  C-11  the saved image would be patched, and the image is neither S19 nor
        Intel HEX
          a patched <image kind> image cannot be written — only S19 and HEX images
          carry change entries.
  C-9   the save target exists and is a link
          '<clean name>' is a link or junction — choose another name.
  C-14  the save target cannot be inspected
          '<painted clean name>' could not be read — check that the folder can be
          opened, then save again.
  C-15  save as: the open project's folder is a link, cannot be inspected or is
        outside the work area
          the open project folder '<painted folder name>' <is a link or junction ·
          could not be read · is outside the work area> — pick a project in the
          list.
  C-16  save as: over 2 000 files to copy, a tree of over 10 000 entries, or a
        folder over 32 levels deep
          '<painted folder name>' has too many files to copy (over 2 000) — move
          files out of the project, then save again.
          '<painted folder name>' has too many files to copy (over 10 000 entries)
          — move files out of the project, then save again.
          '<painted folder name>' has folders nested too deep (over 32 levels) —
          move files out of the project, then save again.
  C-17  save as: a sub-folder cannot be listed or an entry cannot be classified
          <painted list of entries> could not be read — check that they can be
          opened, then save again.
  C-18  the target holds a MAC file and the session's MAC file is another file
          '<painted target name>' already has a MAC file (<painted list>) —
          choose another name.
  C-19  the target holds an A2L file that is neither the session's A2L file nor a
        file of the same name with the same bytes
          '<painted target name>' already has an A2L file (<painted list>) —
          choose another name.
  C-20  a file of the session is larger than the copy cap
          <painted file name> is too large to copy (over 256 MiB) — a project
          cannot hold files over 256 MiB.
  C-21  save as: a file to copy is larger than the copy cap
          <painted path> is too large to copy (over 256 MiB) — move it out of the
          project folder, then save again.
  C-22  merge: the target holds more than one MAC or more than one A2L file
          Project already has more than one MAC file.
          Project already has more than one A2L file.
  C-23  save to a new folder: the save size is larger than the free space of the
        work area's volume
          not enough free space (needs <n> bytes, <m> free) — free disk space or
          remove files from the project.
  C-24  save to a new folder: the free space cannot be read
          could not save — the free space of the work area could not be read —
          check the folder.
created by the save   A file or folder that did not exist before the save started
                 and that the save wrote.
document reasons Why the session document is not recorded (R-PROJ-DOC.10):
                 it is in the project's <home> folder, but its name is not one
                 project.json records · it is in the project but not in its <home>
                 folder · its file is missing or is a link · the file could not be
                 read · it could not be placed in the project's <home> folder
drop reasons     Why a carried active_document is dropped (R-PROJ-DOC.13):
                 the file is missing · the file is a link · the file is not a change
                 or check document the app can read
```

#### CTX-MANIFEST · project.json (S11.9 … S11.12)

```text
manifest         <project folder>/project.json: UTF-8 JSON text, one object, indented
                 by 2 spaces, keys in this order:
  schema_version    1. Version 1 is the only version.
  active_variant    The active variant's id; null when the project has no variant.
  batch             Array of entries: documents for every in-scope variant (CTX-EXEC).
  assignments       Object: variant id -> array of entries for that variant.
  declared_regions  Optional. Array of {"name": text, "start": number, "end": number}.
  gathered          Optional. Object: patches, checks, templates -> sorted array of
                    the entries gathered into that home.
  files             Optional. Object: entry of a recorded file -> {"size": number,
                    "sha256": 64 lowercase hex digits}.
  derived_from      Optional. Object: entry of a patched variant -> {"base": the
                    base's file name, "sha256": the base's SHA-256, "differ": the
                    number of bytes that differ from the base}.
  active_document   Optional. The entry of the session document:
                    patches/<name>.json or checks/<name>.json.
recorded file    A project file directly in the project folder with a data or A2L
                 suffix, and the file active_document names.
entry            A path relative to the project folder, written with / separators.
unsafe entry     An entry that is empty or not a string; holds a NUL character or a
                 ':'; has a drive or a root (C:\x, /x); has a part that ends in a dot
                 or a space or is a device name (CTX-SAVE); is longer than 32 767
                 characters or has more than 32 parts; resolves outside the project
                 folder; or passes through a link inside it.
context          Where an entry sits, as messages name it: batch ·
                 assignments['<variant id>'] · gathered['<home>'] · files ·
                 derived_from · active_document.
region rules     name: text, not empty once control characters and terminal escape
                 sequences are removed; start: whole number, at least 0; end: whole
                 number, at least start.
read cap         1 MiB (1,048,576 bytes).
entry cap        1 000 entries in each of batch, declared_regions, files and
                 derived_from; 1 000 keys and 1 000 entries in total in each of
                 assignments and gathered.
finding bound    At most 100 skipped-entry findings are recorded one by one; the rest
                 are counted in one finding.
manifest finding A finding (S3 CTX-ISSUE) with artifact "manifest":
  MANIFEST-SIZE-CAP           error    the file is over the read cap
  MANIFEST-JSON-PARSE         error    the file is not readable, well-formed JSON
  MANIFEST-BAD-STRUCTURE      error    a key or an entry has the wrong type, or a
                                       key is over the entry cap
  MANIFEST-PATH-ESCAPE        error    an unsafe entry, on read
  MANIFEST-WRITE-ESCAPE       error    an unsafe entry, on write
  MANIFEST-WRITE-CONTAINMENT  warning  project.json is outside the work area, passes
                                       through a link, or cannot be written
damaged manifest A manifest whose read gives MANIFEST-SIZE-CAP or MANIFEST-JSON-PARSE,
                 whose top level is not an object, or with a key over the entry cap.
carried records  batch, assignments, declared_regions, gathered, derived_from and
                 active_document of a manifest that is not damaged, as entries
                 relative to the project folder.
rewrite refusal  A reason not to rewrite an existing project.json: a keep reason
                 (CTX-SAVE), or "holds entries that were skipped".
finding line     [<code>] <severity>: <message>      (severity: error, warning)
```

#### CTX-LOADRES · The result of a project load (S11.6, S11.15, S11.16)

```text
problem          One finding about one file of a loaded project: a problem word, the
                 file, a reason in user terms and a next step.
problem words    In precedence order, highest first:
                   manifest damaged · no project.json    (same rank)
                   missing
                   not readable
                   changed on disk
                   not recorded
                   no digests saved
next step        manifest damaged   Save project rewrites it
                 no project.json    Save project writes it
                 missing            restore the file, or Save project to drop it
                 not readable       replace the file, or Save project to drop it
                 changed on disk    Save project records the new state
                 not recorded       Save project records it
                 no digests saved   Save project records them
                 Exceptions: the project's A2L left out (link or over the copy
                 cap): replace the A2L file, then Load again · the active document
                 too large to reopen: open it from the Patch Editor (it can take a
                 while) · the active document that could not be read now: check
                 that the file can be opened, then Load again.
problem reasons  manifest damaged: too large to read - defaults used · not valid JSON
                   - defaults used · not a manifest object - defaults used · too
                   many recorded entries - defaults used · a recorded entry has the
                   wrong shape · a file path points outside the project · a file
                   path is not a plain name in the project · a file path goes
                   through a link or junction
                 missing: recorded in project.json, not on disk · recorded as the
                   active variant
                 not readable: not a regular file · the file cannot be read · not
                   an S19 or HEX file · 0 data bytes · link or junction · too large
                   to open · could not be read · the file is a link and is not
                   opened · too large to reopen · not a change or check document
                   the app can read · the recorded change document path is not one
                   the app can use
                 changed on disk: saved <n> B, now <m> B · same size (<n> B),
                   different content
                 not recorded: in the project, not in project.json
load reason      recorded          recorded as the active variant (the latest saved)
                 none recorded     the first variant by name (the manifest records
                                   no active variant)
                 manifest damaged  the first variant by name (the manifest could
                                   not be read)
                 no project.json   the first variant by name (the project has no
                                   project.json)
                 next valid        the next valid variant (the recorded one is
                                   missing or not readable)
relation line    patched, <n> bytes differ from <base>
                   (files records a file named <base> with the recorded SHA-256)
                 patched from <base> (not in this project); <n> bytes differ from it
                   (otherwise)
load target      <opened variant file name> + <MAC file name>; one of the two when
                 the other is absent; (no image) when both are absent.
load position    variant <k> of <n> when an image opened (k: its place in variant
                 order); <n> variants otherwise.
file status      Loaded project '<project name>' -> <load target>
summary line     Loaded project '<project name>' -> <load target> - <load position>,
                 <p> problems - details: p
Load-result      Title: Project <project name> opened, followed by
panel              " with <p> problems" when p is not 0.
                 Summary grid: Opened <opened file name, or (no image)>; the load
                   reason; the relation line, when derived_from records the opened
                   variant; Variants <n> in the project; Others: one other variant
                   file name per line, followed by "   not readable" when it did not
                   read; MAC <file name, or (none)>; A2L <file name, or (none)>.
                 Heading: Problems found (the rest loaded) · No problems found.
                 One problem row per problem:
                   "  ! <problem word>: <file>  <reason> - <next step>"
                 Buttons: Select variant (v) · Close (esc).
problem bound    At most 102 problem rows; the rest are counted in one row:
                 "  ! more problems: <h> more files  not listed one by one - each has
                 one of the problems above"
```

#### CTX-EXEC · Executing over variants (S11.13)

```text
Execute controls The Patch Editor's "Execute over variants" row (S10): the Scope
                 button cycles active variant · all variants · per assignment;
                 "Execute scope" runs it. Status lines name the scope by its token:
                 active · all · assignments.
in-scope variants  active: the active variant · all: every variant · assignments:
                 every variant whose assignments list is not empty.
file list        For each in-scope variant, in this order:
                   the manifest names a file, scope active or all:
                     batch, then assignments[<variant id>]
                   the manifest names a file, scope assignments:
                     assignments[<variant id>]
                   no manifest, or a manifest that names no file (D11-25):
                     the Patch Editor's document
patched name     <variant id>-patched.s19 (S19 variant) · <variant id>-patched.hex
                 (Intel HEX variant)
```

---


### Requirements


#### S11.1 · Projects and their files (CTX-PROJECT)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-014.3 | U | The system shall accept a project with any number of variants. |
| R-TUI-014.1 | If | If a project folder holds more than one MAC file, then the system shall show the status `Project already has more than one MAC file.` |
| R-TUI-014.2 | If | If a project folder holds more than one A2L file, then the system shall show the status `Project already has more than one A2L file.` |
| R-TUI-014.4 | U | The system shall take as project files only the regular files directly in the project folder that are not links. |
| R-TUI-014.5 | U | The system shall give each variant the variant id of CTX-PROJECT. |
| R-TUI-014.6 | U | The system shall list a project's variants in variant order. |
| R-PROJ-CONTAIN.1 | U | The system shall write no byte outside the work area when it saves a project, saves back into the open project, adds a file to the open project or writes project.json. |

#### S11.2 · Save: dialog, name and target (CTX-SAVE)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-012.1 | When | When the operator presses `s` or Ctrl+S while a data file or an A2L file is loaded, the system shall open the Save dialog. |
| R-TUI-012.2 | When | When the operator presses Cancel or escape in the Save dialog, the system shall close the dialog without saving. |
| R-TUI-012.3 | If | If the operator confirms Save while the clean name is empty, then the system shall keep the Save dialog open. |
| R-TUI-012.4 | When | When the operator confirms Save, the system shall use the save target as the project folder. |
| R-TUI-012.5 | U | The system shall run the save checks of CTX-SAVE before it creates any folder. |
| R-TUI-012.6 | If | If a save fails more than one save check, then the system shall give the refusal text of the first one in check order. |
| R-TUI-012.7 | If | If check C-1 fails when the operator asks Save project, then the system shall show the status `Nothing to save: load a data file or A2L first.` |
| R-TUI-012.22 | If | If check C-1 fails when the operator asks Save project, then the system shall open no Save dialog. |
| R-TUI-012.8 | If | If check C-2 fails, then the system shall refuse the save with the refusal text `name is empty — type a project name.` |
| R-TUI-012.9 | If | If check C-3 fails, then the system shall refuse the save with the refusal text `'<painted typed name>' is a device name — choose another name.` |
| R-TUI-012.10 | If | If check C-4 fails, then the system shall refuse the save with the refusal text `'<clean name>' is a reserved name — choose another name.` |
| R-TUI-012.11 | If | If check C-5 fails, then the system shall refuse the save with the refusal text `name too long (at most 64 characters) — shorten the name.` |
| R-TUI-012.12 | If | If check C-6 fails, then the system shall refuse the save with the refusal text `path too long — shorten the name.` |
| R-TUI-012.13 | If | If check C-7 fails, then the system shall refuse the save with the refusal text `'<painted typed name>' is already a project as '<painted project name>' — choose another name.` |
| R-TUI-012.14 | If | If check C-8 fails, then the system shall refuse the save with the refusal text `source file missing: <painted file name> — reload it or remove it from the project.` |
| R-TUI-012.15 | If | If check C-9 fails, then the system shall refuse the save with the refusal text `'<clean name>' is a link or junction — choose another name.` |
| R-TUI-012.16 | If | If check C-10 fails, then the system shall refuse the save with the refusal text `<n> blocked entries (<addresses>) — fix them in the Patch Editor.`, each address as `0x` and 8 hex digits, joined by `, `. |
| R-TUI-012.17 | If | If check C-11 fails, then the system shall refuse the save with the refusal text `a patched <image kind> image cannot be written — only S19 and HEX images carry change entries.` |
| R-TUI-012.18 | If | If check C-12 fails, then the system shall refuse the save with the refusal text `<painted file name> could not be read: <reason> — check that the file can be opened, then save again. Nothing written.` |
| R-TUI-012.23 | If | If check C-13 fails, then the system shall refuse the save with the refusal text `the work area could not be read — check that the folder can be opened, then save again.` |
| R-TUI-012.24 | If | If check C-14 fails, then the system shall refuse the save with the refusal text `'<painted clean name>' could not be read — check that the folder can be opened, then save again.` |
| R-TUI-012.25 | If | If check C-15 fails, then the system shall refuse the save with the refusal text `the open project folder '<painted folder name>' <state> — pick a project in the list.`, the state being `is a link or junction`, `could not be read` or `is outside the work area`. |
| R-TUI-012.26 | If | If check C-16 fails, then the system shall refuse the save with the refusal text of C-16 for the limit it breaks. |
| R-TUI-012.27 | If | If check C-17 fails, then the system shall refuse the save with the refusal text `<painted list of entries> could not be read — check that they can be opened, then save again.` |
| R-TUI-012.28 | If | If check C-20 fails, then the system shall refuse the save with the refusal text `<painted file name> is too large to copy (over 256 MiB) — a project cannot hold files over 256 MiB.` |
| R-TUI-012.29 | If | If check C-21 fails, then the system shall refuse the save with the refusal text `<painted path> is too large to copy (over 256 MiB) — move it out of the project folder, then save again.` |
| R-TUI-012.30 | If | If check C-22 fails, then the system shall refuse the save with the refusal text of R-TUI-014.1 or R-TUI-014.2. |
| R-TUI-012.31 | If | If check C-23 fails, then the system shall refuse the save with the refusal text `not enough free space (needs <n> bytes, <m> free) — free disk space or remove files from the project.`, n being the save size. |
| R-TUI-012.32 | If | If check C-24 fails, then the system shall refuse the save with the refusal text `could not save — the free space of the work area could not be read — check the folder.` |
| R-TUI-012.19 | If | If a save that the Save dialog did not prepare fails check C-8, C-10, C-11, C-12, C-15 … C-23, then the system shall also show the refusal as an error notice titled `Project not saved`. |
| R-TUI-012.33 | If | If a save that the Save dialog did not prepare is refused, then the system shall show the status `Project NOT saved: <refusal text>`. |
| R-TUI-012.20 | If | If the typed name is the name of an existing project that is not open, then the system shall save into that project. |
| R-TUI-012.21 | If | If the clean name is the open project's name ignoring case and no folder has exactly the clean name, then the system shall save into the open project under its folder's spelling. |
| R-TUI-012.34 | If | If a save names a parent folder that is not the work area, then the system shall refuse the save with the status `Project NOT saved: <parent folder> is not the work area folder — choose the work area as the parent folder (<work area>).` |
| R-TUI-012.35 | If | If a save names a parent folder that does not exist, then the system shall show the status `Parent folder not found or not a directory.` |
| R-TUI-012.36 | When | When a save names the work area under another spelling as its parent folder, the system shall save into the work area. |

#### Save dialog (from batch-100 HLR-175, HLR-175a … HLR-175f)

| Id | Form | Requirement |
|---|---|---|
| R-SAVEDLG.1 | When | When the Save dialog opens, the system shall place the focus in the name box. |
| R-SAVEDLG.2 | While | While a project is open, the system shall open the Save dialog with the open project's name in the name box, all of it selected. |
| R-SAVEDLG.3 | U | The system shall put every printable key pressed in the name box into the name box. |
| R-SAVEDLG.4 | When | When the operator presses alt+s in the Save dialog or Enter in the name box, the system shall act as when Save is pressed. |
| R-SAVEDLG.5 | If | If the operator presses Ctrl+L, Ctrl+S, Ctrl+K or Ctrl+D while the Save dialog is open, then the system shall run no app action for that key. |
| R-SAVEDLG.6 | U | The system shall offer no choice of parent folder in the Save dialog. |
| R-SAVEDLG.7 | When | When the typed name changes, the system shall paint the target line for the new name. |
| R-SAVEDLG.8 | While | While the Save dialog is open, the system shall paint in the summary the summary rows of the save plan for the typed name. |
| R-SAVEDLG.9 | If | If the save for the typed name is refused, then the system shall paint its refusal text in the target line. |
| R-SAVEDLG.10 | If | If the save for the typed name is refused, then the system shall paint no summary row. |
| R-SAVEDLG.11 | If | If the operator confirms Save while the save for the typed name is refused or its plan differs from the painted plan, then the system shall keep the Save dialog open. |
| R-SAVEDLG.12 | If | If the operator confirms Save while the plan for the typed name differs from the painted plan, then the system shall paint the plan for the typed name. |
| R-SAVEDLG.13 | If | If the operator confirms Save while the plan for the typed name differs from the painted plan, then the system shall add the line `the summary changed — check it, then save again` to the target line. |
| R-SAVEDLG.14 | When | When the operator confirms Save while the painted plan is the plan for the typed name and is not refused, the system shall close the Save dialog. |
| R-SAVEDLG.15 | When | When the Save dialog closes on a confirmed Save, the system shall run the save of the painted plan. |
| R-SAVEDLG.16 | When | When the system runs the save of a painted plan, the system shall write exactly the files that the plan's rows name, besides the gather of S11.4. |
| R-SAVEDLG.17 | When | When the system runs a save that the Save dialog did not prepare, the system shall prepare the save plan for its name and run that plan. |
| R-SAVEDLG.18 | If | If a load lands while the Save dialog is open, then the system shall compute the next plan from the session after that load. |
| R-SAVEDLG.19 | While | While a data file is loaded, the system shall paint the image description as a summary row. |
| R-SAVEDLG.20 | While | While the session image differs from the image last loaded or saved, the system shall paint the pending line as a summary row. |
| R-SAVEDLG.21 | If | If the save plan skips links or junctions, then the system shall paint the links row. |
| R-SAVEDLG.22 | While | While the save plan is a merge with an image row, the system shall paint the active-variant row. |
| R-SAVEDLG.23 | If | If the target's project.json has a keep reason, then the system shall add the keep note of CTX-SAVE to the project.json row. |
| R-SAVEDLG.24 | When | When the save plan copies the open project's sub-folders, the system shall paint one sub-folder row per sub-folder with its file count. |
| R-SAVEDLG.25 | While | While the summary holds more rows than it shows, the system shall keep Save and Cancel visible. |
| R-SAVEDLG.26 | U | The system shall let the operator scroll the summary to its last row with the keyboard alone. |
| R-SAVEDLG.27 | U | The system shall paint each summary row on one line, ending a cut row with `…`. |
| R-SAVEDLG.28 | U | The system shall paint no internal decision id in the Save dialog. |

#### S11.3 · Save: what is written

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-001.1 | When | When the system saves a project, the system shall place the saved image in the project folder. |
| R-PROJ-001.2 | When | When the system saves a project, the system shall place a copy of the session's MAC file in the project folder. |
| R-PROJ-001.3 | When | When the system saves a project, the system shall place a copy of the session's A2L file in the project folder. |
| R-PROJ-001.4 | If | If the project folder holds a file with the same content under the file's name or a numbered name (S5), then the system shall use that file and write nothing. |
| R-PROJ-001.5 | If | If the file's name is taken in the project folder by a different content, then the system shall place the file under the lowest free numbered name. |
| R-PROJ-001.11 | If | If check C-18 fails, then the system shall refuse the save with the refusal text `'<painted target name>' already has a MAC file (<painted list>) — choose another name.` |
| R-PROJ-001.12 | If | If check C-19 fails, then the system shall refuse the save with the refusal text `'<painted target name>' already has an A2L file (<painted list>) — choose another name.` |
| R-PROJ-001.13 | When | When the operator confirms Save project into the open project at the T2 composition, the system shall show the status `Project saved + manifest verified` within 1 second of the confirm. |
| R-PROJ-001.6 | When | When the system saves a project, the system shall make the saved image's variant the active variant. |
| R-PROJ-001.7 | When | When the system saves a project, the system shall make it the open project. |
| R-PROJ-001.10 | When | When the system saves a project, the system shall write the manifest (S11.10). |
| R-PROJ-001.8 | When | When a save ends with a saved variant, the system shall show the status `Saved project to <project folder> (variant '<variant id>')<image clause>`. |
| R-PROJ-001.9 | If | If the saved project has no variant, then the system shall show the status `Saved project to <project folder><image clause>`. |
| R-PROJ-IMAGE.1 | If | If the Patch Editor's change document gives data that differ from the source's data, then the system shall save the patched image instead of a copy of the source. |
| R-PROJ-IMAGE.2 | If | If the Patch Editor holds a check document, then the system shall save a copy of the source. |
| R-PROJ-IMAGE.3 | If | If the change document gives the source's own data, then the system shall save a copy of the source. |
| R-PROJ-IMAGE.4 | When | When the system saves a patched image, the system shall name it as the source file with the extension `.s19` or `.hex` of its image kind. |
| R-PROJ-IMAGE.5 | When | When the system has saved a patched image, the system shall show the patched image in the session. |
| R-PROJ-IMAGE.6 | When | When the system has saved a patched image, the system shall show the verify result of S8's image save. |
| R-PROJ-IMAGE.7 | When | When the system saves a patched image, the system shall write it as S8.7 states, with 32 data bytes in each S19 data record. |
| R-PROJ-IMAGE.8 | When | When the system saves a patched S19 image whose source has an S0 record with data, the system shall use that data as header data (S8 CTX-SAVEBACK). |
| R-PROJ-IMAGE.9 | When | When the system saves a patched S19 image whose source has a terminator, the system shall write the address of the source's terminator in the terminator. |
| R-PROJ-IMAGE.10 | When | When the system has written a patched image, the system shall verify it as S8.8 states. |
| R-PROJ-IMAGE.11 | U | The system shall offer no choice of data bytes per record for Save project. |
| R-PROJ-IMAGE.12 | When | When a Save project completes, the system shall record the session image as last saved. |
| R-PROJ-IMAGE.13 | When | When the system has saved a patched image, the system shall record in derived_from the source file as the base of the saved variant. |
| R-PROJ-IMAGE.14 | If | If the system saves a copy of the source, then the system shall record no derived_from for it. |

#### Merge (from batch-100 HLR-164)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-MERGE.1 | When | When the system saves into a project that is not open, the system shall keep the target's variants. |
| R-PROJ-MERGE.2 | When | When the system saves into an existing project folder, the system shall copy none of the open project's sub-folders into it. |
| R-PROJ-MERGE.3 | When | When the system saves into an existing project folder, the system shall write into its project.json the target's carried records that the save does not set. |

#### S11.4 · Save: the gather (from S0 HLR-138)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-GATHER.1 | When | When the system saves a project, the system shall copy the used document into the project home of its kind: `patches/` for a change document, `checks/` for a check document. |
| R-PROJ-GATHER.2 | When | When the system saves a project, the system shall copy the used template into `templates/`. |
| R-PROJ-GATHER.3 | When | When the system gathers a file, the system shall leave the original unchanged. |
| R-PROJ-GATHER.4 | If | If the project home holds a file with the same content under the file's name or a numbered name, then the system shall use that file and write nothing. |
| R-PROJ-GATHER.5 | If | If the file's name is taken in the project home by a different content, then the system shall copy the file under the lowest free numbered name. |
| R-PROJ-GATHER.6 | If | If the used document no longer exists, then the system shall show the finding line `[GATHER-SOURCE-MISSING] warning: gather: active document <path> no longer exists — skipped`. |
| R-PROJ-GATHER.7 | If | If the used template no longer exists, then the system shall show the finding line `[GATHER-SOURCE-MISSING] warning: gather: active template <path> no longer exists — skipped`. |
| R-PROJ-GATHER.8 | If | If the copy of a used file fails, then the system shall show the finding line `[GATHER-CONTAINMENT] warning: gather: refused to copy <source> into <home>: <error type>: <reason>`. |
| R-PROJ-GATHER.9 | If | If a used file cannot be gathered, then the system shall go on with the save. |
| R-PROJ-GATHER.10 | If | If the system copies into the project a file whose name project.json cannot record, then the system shall show the status `<painted name> was copied but not recorded in project.json (<why>) — rename it in the common folder, select the new name, then Save project.`, why being `Windows reserves that name` for a device name and `the name is not one project.json records` otherwise. |
| R-PROJ-GATHER.11 | If | If more than 10 copied files are not recorded, then the system shall show the status `and <k> more files not recorded in project.json` after the first 10. |
| R-PROJ-GATHER.12 | When | When the system gathers composition documents, the system shall check each distinct composition document name against the project folder once. |
| R-PROJ-GATHER.13 | If | If the project folder holds a link loop at a composition document's name, then the system shall look that name up in the common patches library by its last part. |

#### The Patch Editor document (from batch-100 HLR-170, HLR-167)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-DOC.1 | When | When the system saves a project while the session document has no file and at least one entry, the system shall write that document as `changes.json` in the project home of its kind. |
| R-PROJ-DOC.2 | If | If that home already holds a different `changes.json`, then the system shall write the document under the lowest free numbered name (`changes_1.json` …). |
| R-PROJ-DOC.3 | If | If that home already holds a `changes.json` with the same content, then the system shall write no document. |
| R-PROJ-DOC.4 | If | If the session document has no file and no entry, then the system shall write no document. |
| R-PROJ-DOC.5 | When | When the save places the session document in the project home of its kind, the system shall record its entry as active_document. |
| R-PROJ-DOC.6 | If | If the session document's file is already in the project home of its kind, then the system shall record it as active_document without copying it. |
| R-PROJ-DOC.7 | If | If the session document cannot be written, then the system shall complete the save without it. |
| R-PROJ-DOC.8 | If | If the session document cannot be written, then the system shall show the status `Change document <name> was not saved into the project — the file could not be written; its entries stay in the Patch Editor`. |
| R-PROJ-DOC.9 | If | If the project home of the session document's kind is a link or outside the work area, then the system shall show the status `Change document changes.json was not saved into the project — the project's <home> folder is a link or is outside the work area; its entries stay in the Patch Editor`. |
| R-PROJ-DOC.10 | If | If the save records no session document for another reason, then the system shall show the status `Change document <name> was not recorded in the project — <document reason>`. |
| R-PROJ-DOC.11 | If | If a save into an existing project records no session document, then the system shall keep the target's active_document. |
| R-PROJ-DOC.12 | If | If the kept active_document's file is missing, is a link, or is not a change or check document the app can read, then the system shall drop the record. |
| R-PROJ-DOC.13 | If | If the system drops a kept active_document, then the system shall show the status `Change document record <entry> was dropped from project.json — <drop reason>`. |
| R-PROJ-DOC.14 | If | If the kept active_document's file cannot be read now, then the system shall show the status `Change document <entry> could not be read — it stays recorded; check that the file can be opened, then Load again`. |
| R-PROJ-DOC.15 | When | When a Save project writes the session document into the project, the system shall clear the Patch Editor's unsaved mark. |
| R-PROJ-DOC.16 | If | If a save leaves the Patch Editor's edits only in memory, then the system shall keep the Patch Editor's unsaved mark. |
| R-PROJ-DOC.17 | If | If the save records the session document's file as it is on disk while the Patch Editor holds unsaved edits of it, then the system shall show the status `Change document <name> has unsaved edits — the project records the file as it is on disk; save it from the Patch Editor to keep them`. |
| R-PROJ-DOC.18 | When | When the system loads a project whose project.json records an active document, the system shall open that document in the Patch Editor after the project's A2L is attached. |
| R-PROJ-DOC.19 | When | When the system reopens the recorded document, the system shall apply none of its entries. |
| R-PROJ-DOC.20 | When | When the system reopens the recorded document, the system shall leave the Patch Editor's unsaved mark clear. |
| R-PROJ-DOC.21 | If | If the recorded document is a link, is larger than 1 MiB, holds more than 1 000 entries, is not a change or check document the app can read, or cannot be read, then the system shall list it as a `not readable` problem. |
| R-PROJ-DOC.22 | If | If the recorded document is listed as a problem, then the system shall open no document in the Patch Editor. |

#### S11.5 · Save: failure after the folder exists

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-ROLLBACK.1 | If | If a save fails after the system has created the project folder, then the system shall remove the project folder. |
| R-PROJ-ROLLBACK.2 | If | If a save fails, then the system shall remove every file and folder created by the save. |
| R-PROJ-ROLLBACK.3 | If | If a save fails, then the system shall keep every file and folder that existed before the save. |
| R-PROJ-ROLLBACK.4 | If | If a save fails after it has replaced project.json, then the system shall put the previous project.json back. |
| R-PROJ-ROLLBACK.5 | If | If a save fails, then the system shall keep the open project and its active variant as they were before the save. |
| R-PROJ-ROLLBACK.6 | If | If a save fails with an operating-system error, a locked file or a refused destination, then the system shall keep running. |
| R-PROJ-ROLLBACK.7 | If | If the patched image cannot be written, then the system shall show the status `Project NOT saved: could not save — the patched image was not written: <reason>`. |
| R-PROJ-ROLLBACK.8 | If | If a file lands at another place than the system predicted before the save, then the system shall show the status `Project NOT saved: the plan named <path> (<new or keep>) but the file landed at <path> (<new or keep>) — save again.` |
| R-PROJ-ROLLBACK.9 | If | If project.json cannot be written, then the system shall show the status `Project NOT saved: could not save — project.json was not written. check the folder.` |
| R-PROJ-ROLLBACK.10 | If | If a file of the save stays locked, then the system shall show the reason of S5 R-TUI-002.6 as the status. |
| R-PROJ-ROLLBACK.11 | If | If the work-area checks refuse a destination of the save, then the system shall show the status `Cannot save project: <reason>`. |
| R-PROJ-ROLLBACK.12 | If | If an operating-system error stops the save, then the system shall show the status `Project NOT saved: could not save — <error>. check the folder.` |
| R-PROJ-ROLLBACK.13 | If | If an operating-system error or a locked file stops the save, then the system shall also show the refusal as an error notice titled `Project not saved`. |
| R-PROJ-ROLLBACK.14 | If | If a failed save's rollback finds a file it wrote under a folder that is now a link, or a file that is no longer the one it wrote, then the system shall keep that file. |
| R-PROJ-ROLLBACK.15 | If | If a failed save's rollback keeps a file it wrote, then the system shall show the status `Not removed after the failed save: <painted list> — a folder changed while saving; check the project folders.` |
| R-PROJ-ROLLBACK.16 | If | If a failed save cannot put the previous project.json back, then the system shall show the status `project.json could not be restored; its previous content is kept as <backup name> in <project folder> - rename it to project.json`. |
| R-PROJ-ROLLBACK.17 | If | If a save fails, then the system shall keep the session image as it was before the save. |
| R-PROJ-ROLLBACK.18 | If | If an error other than an operating-system error stops the save, then the system shall show the status `Project NOT saved: could not save — an unexpected error stopped the save. check the folder.` |

#### S11.6 · Load project (from S0 HLR-162; batch-100 HLR-165, HLR-171b)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-013.2 | U | The system shall list in the Load dialog's projects section only the projects of CTX-PROJECT. |
| R-TUI-013.6 | If | If the chosen project folder no longer exists, then the system shall show the status `Project not found: <painted project name>`. |
| R-TUI-013.7 | If | If the project folder breaks rule R-TUI-014.1 or R-TUI-014.2, then the system shall load nothing from it. |
| R-TUI-013.8 | If | If the project folder holds neither a data file nor an A2L file, then the system shall show the status `Project NOT loaded: '<painted project name>' has no data or A2L file — load a file and Save project.` |
| R-TUI-013.9 | When | When the system loads a project, the system shall load its active variant, its MAC file and its A2L file. |
| R-TUI-013.10 | If | If the project has no variant, then the system shall load its MAC file as the session's MAC. |
| R-TUI-013.11 | When | When the system loads a project, the system shall make it the open project. |
| R-TUI-013.12 | When | When a project load completes, the system shall set the file status to the file status of CTX-LOADRES. |
| R-TUI-013.13 | When | When a project load completes, the system shall show the summary line of CTX-LOADRES as the status. |
| R-TUI-013.14 | If | If reading the manifest during a project load gives manifest findings, then the system shall list each as a problem of CTX-LOADRES. |
| R-TUI-013.15 | If | If the picked project folder is a link, then the system shall show the status `Project NOT loaded: '<painted project name>' is a link or junction — pick a project in the list.` |
| R-TUI-013.16 | If | If the picked project folder is not a folder directly in the work area or resolves outside it, then the system shall show the status `Project NOT loaded: '<painted project name>' is outside the work area — copy the folder into the work area.` |
| R-TUI-013.17 | If | If the picked project folder, its file list or its project.json cannot be read, or its project.json is not a regular file, then the system shall show the status `Project NOT loaded: '<painted project name>' could not be read — check that the folder can be opened, then load again.` |
| R-TUI-013.18 | If | If the picked name is not a project of the project list, then the system shall show the status `Project NOT loaded: '<painted name>' is not a project — pick a project in the list.` |
| R-TUI-013.19 | If | If no variant of the project is a readable image and the project has no MAC and no A2L file, then the system shall show the status `No supported files in project: <painted project name>`. |
| R-TUI-013.20 | If | If the A2L file of a project with no data file is a link, is larger than the copy cap or cannot be inspected, then the system shall show the status `Project NOT loaded: <painted A2L file name> in '<painted project name>' <state> — replace the A2L file, then Load again.`, the state being `is a link or junction`, `is too large to open` or `could not be read`. |
| R-PROJ-RESET.1 | When | When the system loads a project, the system shall clear the session state of CTX-PROJECT after it has read the project's files and before it installs the first file. |
| R-PROJ-RESET.3 | If | If a project load is refused, then the system shall keep the session state. |
| R-PROJ-RESET.4 | When | When the operator loads a file outside a project load, the system shall keep the session state that S5 does not replace. |

#### A2L-only projects (from batch-100 HLR-171a)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-A2LONLY.1 | When | When the system loads an A2L-only project, the system shall attach its A2L file from the project folder. |
| R-PROJ-A2LONLY.2 | If | If the A2L file of a project with a data file is a link or is larger than the copy cap, then the system shall open the project without that A2L file. |
| R-PROJ-A2LONLY.3 | If | If the system opens a project without its A2L file because the file is a link or is larger than the copy cap, then the system shall list that file as a `not readable` problem with the next step `replace the A2L file, then Load again`. |
| R-PROJ-A2LONLY.4 | If | If the project's A2L file does not parse, then the system shall open the project without that A2L file. |
| R-PROJ-A2LONLY.5 | If | If the project's A2L file does not parse, then the system shall list that file as a `not readable` problem with the reason `the file cannot be read`. |

#### S11.7 · Variants

| Id | Form | Requirement |
|---|---|---|
| R-VAR-001.1 | When | When the system loads a project, the system shall make the recorded variant the active variant. |
| R-VAR-001.2 | If | If the project has no manifest or its manifest names no active variant, then the system shall make the first variant in variant order the active variant. |
| R-VAR-001.3 | If | If the recorded variant is not a variant of the project, then the system shall make the first readable image in variant order the active variant. |
| R-PROJ-OPEN.1 | If | If the recorded variant is not a readable image, then the system shall make the next valid variant the active variant. |
| R-PROJ-OPEN.2 | If | If no variant of the project is a readable image, then the system shall load the project's MAC and A2L files without an image. |
| R-VAR-001.5 | When | When the operator presses `v`, the system shall open the Select variant dialog with the open project's variants in variant order. |
| R-VAR-001.6 | When | When the Select variant dialog opens, the system shall highlight the active variant and mark it ` (active)`. |
| R-VAR-001.7 | If | If the open project has no variant when the operator presses `v`, then the system shall show the status `No project variants to select.` |
| R-VAR-001.8 | When | When the operator presses Activate in the Select variant dialog, the system shall make the highlighted variant the active variant. |
| R-VAR-001.9 | When | When the operator activates a variant, the system shall load the variant's file from the project folder. |
| R-VAR-001.10 | When | When the operator activates a variant, the system shall add nothing to the project folder. |
| R-VAR-001.11 | If | If the variant's file no longer exists, then the system shall show the status `Variant file missing: <painted file name>`. |

#### S11.8 · Loads into an open project (R-PROJ-002)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-002.1 | When | When the operator loads an S19 or Intel HEX file while a project is open, the system shall place it in the project folder as a variant. |
| R-PROJ-002.2 | If | If the project already holds a variant with the same content, then the system shall show the status `Variant '<variant id>' already in project '<project name>'`. |
| R-PROJ-002.3 | When | When the system adds a variant to the open project, the system shall show the status `Added variant '<variant id>' to project '<project name>'`. |
| R-PROJ-002.4 | When | When the system places an S19 or Intel HEX file in the open project, the system shall make its variant the active variant. |
| R-PROJ-002.5 | When | When the operator loads a MAC file while the open project has no MAC file, the system shall copy the MAC file into the project folder. |
| R-PROJ-002.6 | If | If the operator loads a MAC file while the open project holds another MAC file, then the system shall refuse the load with the status `Project already has a MAC file.` |
| R-PROJ-002.7 | When | When the operator loads an A2L file while the open project has no A2L file, the system shall copy the A2L file into the project folder. |
| R-PROJ-002.8 | If | If the work-area checks refuse the copy of an S19, Intel HEX or MAC file into the open project, then the system shall show the status `Project sync rejected: <reason>`. |
| R-PROJ-002.9 | If | If the work-area checks refuse the copy of an A2L file into the open project, then the system shall show the status `A2L sync rejected: <reason>`. |
| R-PROJ-002.10 | When | When the system places a file in the open project outside Save project, the system shall rewrite project.json with the carried records of the existing project.json. |
| R-PROJ-002.11 | When | When the system has made a placed file the open project's active variant and rewritten project.json, the system shall show the status `Project '<project name>' now opens <file name>`. |
| R-PROJ-002.12 | If | If the open project's folder cannot be read or no longer exists when the system adds an S19, Intel HEX or MAC file to it, then the system shall show the status `Project sync NOT done: project '<painted project name>' could not be read — check that the folder can be opened, then load again.` |
| R-PROJ-002.13 | If | If the open project's folder cannot be read or no longer exists when the system adds an A2L file to it, then the system shall show the status `A2L sync NOT done: project '<painted project name>' could not be read — check that the folder can be opened, then load again.` |
| R-PROJ-002.14 | If | If the open project's folder no longer exists when the system adds an S19, Intel HEX, MAC or A2L file to it, then the system shall create no folder at that folder's path. |

#### Writes into the open project (from batch-100 HLR-168)

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-WRITER.1 | If | If the open project's project.json has a rewrite refusal when the system places a file in the project outside Save project, then the system shall leave project.json unchanged. |
| R-PROJ-WRITER.2 | If | If the system leaves project.json unchanged for a rewrite refusal, then the system shall show the status `project.json in project '<project name>' <rewrite refusal> and was not rewritten - <file name> stays in the project; Save project rewrites it`. |
| R-PROJ-WRITER.3 | If | If the open project has no project.json when the system places a file in it, then the system shall write a new project.json. |
| R-PROJ-WRITER.4 | U | The system shall write the integer 1 as schema_version and keep every other value of a rewritten project.json as it was read. |
| R-PROJ-SAVEBACK.1 | When | When a save-back (S8) writes an image into the open project, the system shall make that image's variant the active variant. |
| R-PROJ-SAVEBACK.2 | When | When a save-back writes an image into the open project, the system shall record in derived_from the loaded image's file as the base of the written variant. |
| R-PROJ-SAVEBACK.3 | If | If no project is open when a save-back writes an image, then the system shall write no project.json. |

#### S11.9 · Manifest: read (CTX-MANIFEST)

| Id | Form | Requirement |
|---|---|---|
| R-VAR-002.1 | When | When the system loads a project or runs Execute scope, the system shall read the project's manifest. |
| R-VAR-002.2 | If | If the manifest is larger than the read cap, then the system shall record the finding MANIFEST-SIZE-CAP `the project manifest is <n> bytes, over the 1048576-byte read cap - the file was not loaded`. |
| R-VAR-002.3 | If | If the manifest is not readable, well-formed JSON, then the system shall record the finding MANIFEST-JSON-PARSE `the project manifest is not readable well-formed JSON - ignored: <error type>`. |
| R-VAR-002.4 | If | If the manifest's top level is not a JSON object, then the system shall record the finding MANIFEST-BAD-STRUCTURE `the project manifest top level is not a JSON object - ignored`. |
| R-VAR-002.5 | If | If the manifest is over the read cap, is not readable well-formed JSON or is not a JSON object, then the system shall read no key from it. |
| R-VAR-002.6 | If | If `schema_version` is neither a number nor a string, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest schema_version is neither a number nor a string`. |
| R-VAR-002.7 | U | The system shall read every manifest as version 1, whatever its `schema_version`. |
| R-VAR-002.8 | If | If `active_variant` is present and is not a string, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest active_variant is not a string - ignored`. |
| R-VAR-002.9 | If | If `batch` is not an array, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest batch is not an array - ignored`. |
| R-VAR-002.10 | If | If `assignments` is not an object, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest assignments is not an object - ignored`. |
| R-VAR-002.11 | If | If an `assignments` value is not an array, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest assignments['<variant id>'] is not an array - ignored`. |
| R-VAR-002.12 | If | If an entry is not a string or is blank, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest <context> entry is not a path string - entry skipped`. |
| R-VAR-002.13 | If | If an entry holds a NUL character, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry carries a NUL character - not a path; entry skipped: '<entry>'`. |
| R-VAR-002.14 | If | If an entry has a drive or a root, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry has a drive or a root - entry skipped: '<entry>'`. |
| R-VAR-002.15 | If | If an entry resolves outside the project folder, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry escapes the project directory - entry skipped: '<entry>'`. |
| R-VAR-002.16 | If | If an entry passes through a link inside the project folder, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry traverses a symbolic link or reparse point - entry skipped: '<entry>'`. |
| R-VAR-002.17 | If | If a key or an entry gives a manifest finding, then the system shall read the other keys and entries. |
| R-VAR-002.18 | U | The system shall ignore manifest keys that CTX-MANIFEST does not list. |
| R-VAR-002.19 | When | When the system reads the manifest, the system shall read the gathered entries as it reads batch entries. |

#### New keys and caps (from batch-100 HLR-168, HLR-169, HLR-170)

| Id | Form | Requirement |
|---|---|---|
| R-MANIFEST-READ.1 | If | If gathered is not an object, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest gathered is not an object - ignored`. |
| R-MANIFEST-READ.2 | If | If a gathered value is not an array, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest gathered['<home>'] is not an array - ignored`. |
| R-MANIFEST-READ.3 | If | If a key breaks the entry cap, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest <key> holds <n> entries, over the 1000-entry cap - defaults used`. |
| R-MANIFEST-READ.4 | If | If an entry is longer than 32 767 characters, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry is longer than 32767 characters - entry skipped`. |
| R-MANIFEST-READ.5 | If | If an entry has more than 32 parts, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry has more than 32 path components - entry skipped`. |
| R-MANIFEST-READ.6 | If | If an entry holds a `:`, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry carries a ':' (a drive or a stream name) - entry skipped: '<entry>'`. |
| R-MANIFEST-READ.7 | If | If a part of an entry ends in a dot or a space, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry has a path component ending in a dot or a space: '<part>' - entry skipped: '<entry>'`. |
| R-MANIFEST-READ.8 | If | If a part of an entry is a device name, then the system shall record the finding MANIFEST-PATH-ESCAPE `manifest <context> entry names a device: '<part>' - entry skipped: '<entry>'`. |
| R-MANIFEST-READ.9 | If | If files is not an object, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest files is not an object - ignored`. |
| R-MANIFEST-READ.10 | If | If a files key names neither a recorded file of the project folder's top level nor the active document, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest files key is not a top-level data or A2L file - entry skipped: '<key>'`. |
| R-MANIFEST-READ.11 | If | If a files record has no whole-number size of at least 0 or no sha256 of 64 hex digits, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest files record is malformed - entry skipped: '<key>'`. |
| R-MANIFEST-READ.12 | If | If derived_from is not an object, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest derived_from is not an object - ignored`. |
| R-MANIFEST-READ.13 | If | If a derived_from record is malformed, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest derived_from record is malformed - entry skipped: '<key>'`. |
| R-MANIFEST-READ.14 | If | If a derived_from base is not a plain file name, then the system shall record the finding `manifest derived_from base is not a plain file name - entry skipped: '<base>'`. |
| R-MANIFEST-READ.15 | If | If active_document is not a `.json` entry directly in `patches/` or `checks/`, then the system shall record the finding `manifest active_document is not a document in a project home - ignored: '<value>'`. |
| R-MANIFEST-READ.16 | If | If gathered, files, derived_from or active_document is absent or null, then the system shall record no finding for it. |
| R-MANIFEST-READ.17 | If | If a read skips more entries than the finding bound, then the system shall record one finding `<n> more manifest entries were skipped` for the rest. |

#### S11.10 · Manifest: write and verify

| Id | Form | Requirement |
|---|---|---|
| R-MAN-SER-001.1 | When | When the system writes the manifest, the system shall write the keys of CTX-MANIFEST in their listed order. |
| R-MAN-SER-001.2 | When | When the system writes the manifest, the system shall write `schema_version` as 1. |
| R-MAN-SER-001.3 | When | When the system writes the manifest, the system shall write `active_variant` as the active variant's id, or null when the project has no variant. |
| R-MAN-SER-001.4 | When | When the system writes an entry, the system shall write it with `/` as separator. |
| R-MAN-SER-001.5 | U | The system shall write the same manifest bytes for the same project content. |
| R-MAN-SER-001.6 | U | The system shall write a manifest that reads back with the written values and no manifest finding. |
| R-MAN-SER-001.7 | If | If any entry to write is an unsafe entry, then the system shall write no manifest. |
| R-MAN-SER-001.8 | If | If an entry to write is an unsafe entry, then the system shall record the finding MANIFEST-WRITE-ESCAPE `refusing to serialize manifest <context> entry that is absolute or escapes the project directory: '<entry>'`. |
| R-MAN-SER-001.9 | If | If the last save gathered no file, then the system shall leave `gathered` out of the manifest. |
| R-MAN-SER-001.10 | When | When the save has gathered files, the system shall write `gathered` as the sorted entries of each project home that received a file. |
| R-MANIFEST-WRITE.1 | When | When the system writes gathered for a merge or a save as, the system shall write per home the sorted union of the carried entries and the entries this save gathered. |
| R-MANIFEST-WRITE.2 | When | When the system writes the manifest, the system shall write files with the size and the SHA-256 of every recorded file as it is on disk after every file of the write has landed. |
| R-MANIFEST-WRITE.3 | If | If no file is recorded, then the system shall leave files out of the manifest. |
| R-MANIFEST-WRITE.4 | If | If no derived_from record is set, then the system shall leave derived_from out of the manifest. |
| R-MANIFEST-WRITE.5 | If | If no active document is recorded, then the system shall leave active_document out of the manifest. |
| R-MANIFEST-WRITE.6 | If | If the active_document to write is not a `.json` entry directly in `patches/` or `checks/`, then the system shall record the finding MANIFEST-WRITE-ESCAPE `refusing to serialize manifest active_document that is not a .json file directly in patches/ or checks/: '<value>'`. |
| R-MANIFEST-WRITE.7 | If | If a files key to write names neither a top-level file nor the active document, then the system shall record the finding MANIFEST-WRITE-ESCAPE `refusing to serialize manifest files key that is neither a top-level file nor the active document: '<key>'`. |
| R-MAN-WRITE-001.1 | When | When the system writes the manifest, the system shall write it to `<project folder>/project.json` in place of any earlier one. |
| R-MAN-WRITE-001.2 | U | The system shall never write the manifest under a numbered name. |
| R-MAN-WRITE-001.3 | When | When the system writes the manifest, the system shall leave no half-written project.json. |
| R-MAN-WRITE-001.4 | When | When the system writes the manifest, the system shall change no other file of the work area. |
| R-MAN-WRITE-001.5 | If | If project.json is outside the work area or passes through a link, then the system shall record the finding MANIFEST-WRITE-CONTAINMENT `the manifest write target failed work-area containment validation — no file was written`. |
| R-MAN-WRITE-001.6 | If | If writing project.json fails with an operating-system error, then the system shall record the finding MANIFEST-WRITE-CONTAINMENT of R-MAN-WRITE-001.5. |
| R-MANIFEST-WRITE.8 | If | If project.json lands outside the work area because the project folder changed during the write, then the system shall record the finding MANIFEST-WRITE-CONTAINMENT `the project folder changed during the manifest write - project.json landed outside this work area at <path>`. |
| R-MAN-TUI-001.1 | If | If the system cannot write the manifest, then the system shall show the status `Manifest write failed`. |
| R-MAN-TUI-001.2 | If | If the system cannot write the manifest, then the system shall show an error notice titled `Manifest write failed - project.json not written` with the finding messages joined by `; `. |
| R-MAN-TUI-001.3 | If | If the system cannot write the manifest, then the system shall refuse the whole save (S11.5). |
| R-MAN-VERIFY-001.1 | When | When the system has written the manifest, the system shall read it back from `<project folder>/project.json`. |
| R-MAN-VERIFY-001.2 | If | If the read-back active_variant, batch, assignments, files, derived_from or active_document differ from what the system wrote, or the read-back gives a manifest finding, then the system shall report a verify mismatch. |
| R-MAN-VERIFY-001.3 | If | If the read-back declared_regions or gathered differ from what the system wrote, then the system shall report a verify mismatch. |
| R-MAN-VERIFY-001.4 | If | If the read-back manifest equals what the system wrote, then the system shall show the status `Project saved + manifest verified`. |
| R-MAN-VERIFY-001.5 | If | If the system reports a verify mismatch, then the system shall show an error notice titled `Manifest verify mismatch - project.json may be wrong` with the text `drift: <differing keys>; <finding messages>`. |
| R-MAN-VERIFY-001.6 | If | If the system reports a verify mismatch, then the system shall show `Manifest verify MISMATCH` as the newest status line, after the save status. |
| R-MAN-VERIFY-001.7 | If | If the system reports a verify mismatch, then the system shall keep the save. |
| R-MAN-VERIFY-001.8 | U | The system shall show finding messages in manifest notices as plain text, never as markup. |
| R-MANIFEST-VERIFY.1 | When | When a rewrite of project.json outside Save project reads back equal to what the system wrote, the system shall show the status `project.json updated + verified`. |

#### Keeping a project.json this version cannot rewrite (from batch-100 HLR-169)

| Id | Form | Requirement |
|---|---|---|
| R-MANIFEST-KEEP.1 | If | If the target's project.json has a keep reason, then the system shall keep its content under the backup name before it writes the new project.json. |
| R-MANIFEST-KEEP.2 | If | If the system keeps the previous project.json, then the system shall show the status `project.json <keep reason>: its previous content is kept as <backup name> in <project folder>`. |
| R-MANIFEST-KEEP.3 | If | If the previous content cannot be kept, then the system shall refuse the save with the status `Project NOT saved: project.json <keep reason> and its content could not be kept beside it in <project folder>`. |
| R-MANIFEST-KEEP.4 | If | If the save completes, then the system shall remove no backup it kept. |
| R-MANIFEST-KEEP.5 | If | If the kept project.json recorded a change document path this version cannot use, then the system shall show the status `Change document record <entry> was dropped from project.json — its previous content is kept as <backup name>`. |

#### S11.11 · Composition in the Save dialog

| Id | Form | Requirement |
|---|---|---|
| R-PROJ-ASSIGN-UI-001.1 | When | When the Save dialog opens for an open project with variants and project documents, the system shall show the batch list and one assignment list per variant. |
| R-PROJ-ASSIGN-UI-001.2 | When | When the Save dialog opens with no open project, the system shall show no batch or assignment list. |
| R-PROJ-ASSIGN-UI-001.3 | When | When the Save dialog shows the lists, the system shall offer in each list the open project's project documents. |
| R-PROJ-ASSIGN-UI-001.4 | When | When the Save dialog shows the lists, the system shall leave project.json out of them. |
| R-PROJ-ASSIGN-UI-001.5 | When | When the Save dialog shows the lists, the system shall select in them the documents the manifest already names. |
| R-PROJ-ASSIGN-UI-001.6 | U | The system shall show folder, file and variant names in the Save dialog as plain text, never as markup. |
| R-PROJ-ASSIGN-001.1 | When | When the system saves a project, the system shall write the documents selected in the batch list as `batch`. |
| R-PROJ-ASSIGN-001.2 | When | When the system saves a project, the system shall write the documents selected for each variant as that variant's `assignments` list. |
| R-PROJ-ASSIGN-001.3 | When | When the system writes `assignments`, the system shall key each list by the variant id. |
| R-PROJ-ASSIGN-001.4 | If | If a variant has no selected document, then the system shall leave the variant out of `assignments`. |
| R-PROJ-ASSIGN-001.5 | If | If no document is selected in the batch list, then the system shall write as batch the carried batch of the target, or an empty array when there is none. |
| R-PROJ-ASSIGN-001.6 | If | If no document is selected for any variant, then the system shall write as assignments the carried assignments of the target, or an empty object when there are none. |
| R-PROJ-ASSIGN-001.7 | When | When the system gathers composition documents, the system shall take their names from the batch and the assignments it writes. |
| R-PROJ-ASSIGN-SEC-001.1 | If | If a selected document is an unsafe entry, then the system shall refuse the whole save. |

#### S11.12 · Declared regions in the manifest

| Id | Form | Requirement |
|---|---|---|
| R-RPT-REGION-PERSIST-001.1 | When | When the operator presses Generate in the Reports dialog (S12), the system shall keep the dialog's declared regions for the next project save. |
| R-RPT-REGION-PERSIST-001.2 | If | If the operator closes the Reports dialog without Generate, then the system shall keep the regions it kept before. |
| R-RPT-REGION-PERSIST-001.3 | When | When the system saves a project, the system shall write the kept regions as `declared_regions`. |
| R-RPT-ADDENDUM-PERSIST-001.1 | If | If no region is kept, then the system shall leave `declared_regions` out of the manifest. |
| R-RPT-ADDENDUM-PERSIST-001.2 | If | If the manifest has no `declared_regions` key, then the system shall read no declared region. |
| R-RPT-ADDENDUM-PERSIST-001.3 | If | If `declared_regions` is not an array, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest declared_regions is not an array - ignored`. |
| R-RPT-ADDENDUM-PERSIST-001.4 | If | If a `declared_regions` entry is not an object with a text `name` and whole-number `start` and `end`, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest declared_regions entry is malformed - ignored: <entry>`. |
| R-RPT-ADDENDUM-PERSIST-001.5 | If | If a `declared_regions` entry breaks the region rules, then the system shall record the finding MANIFEST-BAD-STRUCTURE `manifest declared_regions entry is invalid - ignored: <entry>`. |
| R-RPT-ADDENDUM-PERSIST-001.6 | When | When the system reads a declared region, the system shall remove control characters and terminal escape sequences from its name. |
| R-RPT-ADDENDUM-PERSIST-001.7 | If | If a declared region's name is longer than 80 characters, then the system shall cut it to 80 characters ending in `…[truncated]`. |
| R-RPT-REGION-PERSIST-002.1 | When | When the system loads a project, the system shall keep the manifest's declared regions for the Reports dialog. |
| R-RPT-REGION-PERSIST-002.2 | If | If the loaded project's manifest declares no region, then the system shall keep no declared region. |
| R-RPT-REGION-PERSIST-002.3 | When | When the operator opens the Reports dialog, the system shall fill its region box with one line `<name>,<start>,<end>` per kept region. |

#### S11.13 · Executing over variants (CTX-EXEC)

| Id | Form | Requirement |
|---|---|---|
| R-VAR-002.20 | If | If no project with variants is open when the operator runs Execute scope, then the system shall show the status `Execute: no project variants - load a project first.` |
| R-VAR-002.21 | If | If neither the manifest nor the Patch Editor names a document when the operator runs Execute scope, then the system shall show the status `Execute: no manifest and no loaded change/check file - nothing to execute.` |
| R-VAR-002.22 | If | If the project folder breaks rule R-TUI-014.1 or R-TUI-014.2 when the operator runs Execute scope, then the system shall refuse the run with that rule's status. |
| R-VAR-002.23 | When | When a run starts, the system shall show the status `Execute: scope '<scope>' started...`. |
| R-VAR-002.24 | When | When the operator runs Execute scope, the system shall run the file list of each in-scope variant, variants in variant order. |
| R-VAR-002.25 | When | When the system runs a variant, the system shall read the variant's image from its file in the project folder. |
| R-VAR-002.26 | When | When the system runs a variant, the system shall leave the session's image unchanged. |
| R-VAR-002.27 | When | When the system runs a variant, the system shall use the project's MAC and A2L files. |
| R-VAR-002.28 | When | When the system runs a document whose kind is check, the system shall run its checks (S9). |
| R-VAR-002.29 | When | When the system runs a document of any other kind, the system shall apply it as a change document (S8). |
| R-VAR-002.30 | When | When the system runs a document on a variant, the system shall mark its results with the variant id. |
| R-VAR-002.31 | If | If a change document applies at least one entry to an S19 variant, then the system shall save the patched variant in the project folder under the patched name. |
| R-VAR-002.32 | If | If a change document applies at least one entry to an Intel HEX variant, then the system shall save the patched variant in the project folder under the patched name. |
| R-VAR-002.33 | When | When the system saves a patched S19 variant, the system shall keep the variant's S0 header. |
| R-VAR-002.43 | When | When the system saves a patched S19 variant whose source has a terminator, the system shall write the address of the source's terminator in the terminator. |
| R-VAR-002.34 | If | If one variant fails, then the system shall run the remaining variants. |
| R-VAR-002.35 | When | When a variant starts, the system shall show the status `Executing variant '<variant id>' (<n> file(s))...`. |
| R-VAR-002.36 | When | When a variant ends, the system shall show the status `Variant '<variant id>': <ok or error> - <c> change, <k> check` once. |
| R-VAR-002.37 | When | When a variant ends with diagnostics, the system shall show each as `Variant '<variant id>': <diagnostic>`. |
| R-VAR-002.38 | When | When the run ends, the system shall show each manifest finding as a finding line before the variant lines. |
| R-VAR-002.39 | When | When the run ends, the system shall show the status `Execute: scope '<scope>' finished - <n> variant(s), <e> error(s)`. |
| R-VAR-002.40 | If | If reading the project's MAC or A2L file, or any other error, stops the run, then the system shall show the status `Execute failed: <error type>: <reason>`. |
| R-VAR-002.41 | U | The system shall keep the screen responsive while it runs Execute scope. |
| R-VAR-002.42 | When | When an Execute scope run ends, the system shall keep its results, with the project folder, as the kept execution of S12 CTX-RPT-RUN. |
| R-PROJ-EXEC.1 | When | When an Execute scope run has saved a patched variant into the project, the system shall rewrite project.json with the carried records. |

#### S11.14 · Save as (from batch-100 HLR-171; CTX-SAVE)

| Id | Form | Requirement |
|---|---|---|
| R-SAVEAS.1 | When | When the system saves as, the system shall copy each regular file of the open project that the save does not write itself, at the top level and at every depth of its sub-folders, to the same path in the new project folder. |
| R-SAVEAS.2 | When | When the system saves as, the system shall copy no backup of project.json. |
| R-SAVEAS.3 | When | When the system saves as, the system shall copy no file reached through a link or junction. |
| R-SAVEAS.4 | If | If a save as skips links or junctions, then the system shall show, after the save status, the status `Save as: links or junctions not copied: <painted list> — copy those files into the project if it needs them.` |
| R-SAVEAS.5 | When | When the system saves as, the system shall leave every file of the open project unchanged. |
| R-SAVEAS.6 | When | When the system saves as, the system shall write into the new project.json the carried records of the open project. |
| R-SAVEAS.7 | If | If the open project's project.json is a link, then the system shall carry no record from it into the new project. |
| R-SAVEAS.8 | When | When a save as completes, the system shall make the new project folder the Flow panels' session folder. |
| R-SAVEAS.9 | When | When a save as completes, the system shall bind a Patch Editor document whose file lies in the previous project folder to that file's copy in the new project folder. |
| R-SAVEAS.10 | If | If the open project's folder no longer exists when the system saves to a new folder, then the system shall save the session's files without a copy from the open project. |
| R-SAVEAS.11 | If | If the open project's folder no longer exists when the system saves to a new folder, then the system shall show, after the save status, the status `The open project folder '<painted folder name>' was not found — its other files were not copied; copy them into '<painted clean name>' if you still have them.` |
| R-SAVEAS.12 | If | If a folder from the work area down to a file the save as copies is a link when the system reads that file, then the system shall refuse the save with the status `Project NOT saved: could not save — <painted path> changed while saving — check the folder.` |
| R-SAVEAS.13 | If | If a save-as copy fails after the project folder exists, then the system shall refuse the save with the status `Project NOT saved: could not save — <painted path> could not be copied — check the folder.` |
| R-SAVEAS.14 | If | If a top-level file of a save as lands at another name than its plan row because the new project already holds the same bytes, then the system shall refuse the save with the status `Project NOT saved: the plan named <name> (<action word>) but the file landed at <name> (<action word>) — <landed name> already holds the same bytes as <name> — remove the duplicate copy from the open project folder '<painted folder name>', then save again.` |

#### S11.15 · Load result: problems (from batch-100 HLR-169; CTX-LOADRES)

| Id | Form | Requirement |
|---|---|---|
| R-PROJCHK.1 | When | When the system loads a project, the system shall check every recorded file of project.json against the project folder. |
| R-PROJCHK.2 | If | If the project has no project.json, then the system shall list a `no project.json` problem for project.json. |
| R-PROJCHK.3 | If | If project.json is a damaged manifest, then the system shall list a `manifest damaged` problem with the reason of the first finding. |
| R-PROJCHK.4 | If | If a recorded file is absent, then the system shall list a `missing` problem with the reason `recorded in project.json, not on disk`. |
| R-PROJCHK.5 | If | If a recorded file is not a regular file or cannot be read, then the system shall list a `not readable` problem with the reason `not a regular file` or `the file cannot be read`. |
| R-PROJCHK.6 | If | If a recorded file's size differs from its record, then the system shall list a `changed on disk` problem with the reason `saved <n> B, now <m> B`. |
| R-PROJCHK.7 | If | If a recorded file has its recorded size and another SHA-256, then the system shall list a `changed on disk` problem with the reason `same size (<n> B), different content`. |
| R-PROJCHK.8 | If | If a project file with a data or A2L suffix directly in the project folder has no files record, then the system shall list a `not recorded` problem with the reason `in the project, not in project.json`. |
| R-PROJCHK.9 | If | If project.json is not damaged and records no files, then the system shall list a `no digests saved` problem for project.json. |
| R-PROJCHK.10 | If | If a variant file does not read as an S19 or Intel HEX image, then the system shall list a `not readable` problem with the reason `not an S19 or HEX file`. |
| R-PROJCHK.11 | If | If a variant file reads without errors and holds no data byte, then the system shall list a `not readable` problem with the reason `0 data bytes`. |
| R-PROJCHK.12 | If | If a variant file reads with diagnostics and holds at least one data byte, then the system shall open it. |
| R-PROJCHK.13 | If | If the recorded variant is not a variant of the project, then the system shall list a `missing` problem for its file with the reason `recorded as the active variant`. |
| R-PROJCHK.14 | If | If one file has more than one problem, then the system shall list only its problem of highest precedence. |
| R-PROJCHK.15 | U | The system shall list the problems of a project load in precedence order. |
| R-PROJCHK.16 | If | If a project load finds problems, then the system shall open every project file that reads. |
| R-PROJCHK.17 | U | The system shall write the issue codes and exception class names of a project load to the log only. |
| R-PROJCHK.18 | U | The system shall give each problem the next step of CTX-LOADRES. |

#### S11.16 · Load result: status and panel (from batch-100 HLR-178; CTX-LOADRES)

| Id | Form | Requirement |
|---|---|---|
| R-LOADRES.1 | If | If the summary line is longer than 118 characters, then the system shall shorten the load target, then the project name, each to no fewer than 8 characters ending in `…`. |
| R-LOADRES.2 | When | When a project load that the operator started from the Load dialog completes, the system shall open the Load-result panel. |
| R-LOADRES.3 | When | When the Load-result panel opens, the system shall show the title, the summary grid, the heading and the problem rows of CTX-LOADRES. |
| R-LOADRES.4 | When | When the system composes the result of a project load, the system shall give the load reason that applies. |
| R-LOADRES.5 | If | If derived_from records the opened variant, then the system shall show the relation line. |
| R-LOADRES.6 | U | The system shall call a variant the latest saved only when it is the recorded variant. |
| R-LOADRES.7 | If | If more problems are found than the problem bound, then the system shall list the first 102 and one row that counts the rest. |
| R-LOADRES.8 | When | When the Load-result panel opens, the system shall put the focus on the problem list. |
| R-LOADRES.9 | When | When the operator presses tab in the Load-result panel, the system shall move the focus to Close. |
| R-LOADRES.10 | When | When the operator presses escape in the Load-result panel or Enter on Close, the system shall close the panel. |
| R-LOADRES.11 | When | When the operator presses v in the Load-result panel, the system shall open the Select variant dialog in place of the panel. |
| R-LOADRES.12 | U | The system shall let the operator scroll the problem list to its last row with the keyboard alone. |
| R-LOADRES.13 | U | The system shall show names in the Load-result panel, the file status and the summary line as plain text, never as markup. |
| R-LOADRES.14 | If | If the opened variant is the recorded variant, then the system shall paint the load reason in the OK colour (S3 CTX-LEGEND). |
| R-LOADRES.15 | If | If the opened variant is not the recorded variant, then the system shall paint the load reason in the warning colour (S3 CTX-LEGEND). |
| R-LOADRES.16 | U | The system shall paint the mark and the problem word of each problem row in the warning colour (S3 CTX-LEGEND). |
| R-LOADRES.17 | If | If a manifest entry cannot be checked because it is too long or loops through a junction, then the system shall list it as a skipped row and go on with the load. |
| R-LOADRES.18 | If | If a variant of the project did not read during the load, then the system shall follow its name in the Others list of the Load-result panel with `   not readable`. |



<a id="s12"></a>

## S12 · Project reports

### Context notes (informative)

#### CTX-RPT-FILE · The project report file (S12.1 … S12.5)

```text
report file      <project>/reports/<timestamp>-report.md     (<project>: S11 CTX-PROJECT)
  <timestamp>    The UTC time of generation, YYYYMMDDTHHMMSSZ, e.g. 20261030T121500Z.
  same second    The next names of the same second are <timestamp>-01-report.md …
                 <timestamp>-99-report.md.
report name      A file name of the form <timestamp>-report.md or <timestamp>-NN-report.md.
encoding         UTF-8 text, LF line ends, Markdown with GitHub tables.
sections, in this order (a section that a rule leaves out keeps the others in order):
  title          # Project report: <project>
  filter block   ## Report filter applied                 (only with a filter; CTX-RPT-FILTER)
  header lines   - Project: <project>
                 - Generated (UTC): <time>
                 - Tool version: <version>                (S1 R-VER.1)
                 - Context bytes: <c>
                 - Execution mode: <mode>
                 - Assignment source: <source>
  inventory      ## Variant inventory      table: Variant · File · Type · Active
  overview       ## Consolidated overview  table: Variant · Status · Changes applied ·
                                           Checks passed · Checks failed · Checks uncheckable
  legend         ## Legend                 one "### <block>" per block of S3 CTX-LEGEND
  per reported variant, in run order:
    ## Variant: <variant id>
    ### Modified files        modified-file lines (CTX-RPT-CELLS)
    ### Modifications         table: Address · Length · Before · After · Linkage · Symbol
    ### Declaration errors    issue lines (CTX-RPT-CELLS)
    ### Checklists            per check document: #### Checklist: <path>, the count line,
                              table: Address · Length · Expected · Actual · Result
    ### Memory regions        hexdump blocks (CTX-RPT-HEX)
    ### Entropy               band lines
  addendum       ## Addendum: declared regions             (only with declared regions)
  appendix       ## Truncation appendix                    (only with truncation notes)
  omitted block  ## Omitted content                        (only when a section was left out)
Each heading and each table is followed by one blank line.
<time>           ISO 8601 with the UTC offset, e.g. 2026-10-30T12:15:00.123456+00:00
                 (microseconds left out when they are 0).
<c>              Context bytes: a whole number from 0 to 4096; 64 by default.
<mode>           The scope of the reported run (S11 CTX-EXEC), written as:
                 active-only (scope active) · batch (scope all) ·
                 per-assignment (scope assignments).
<source>         manifest (the run took its documents from project.json) ·
                 default (it did not).
reported variant A variant of the reported run (S11 CTX-EXEC), with its run status ok or error.
Type             s19 or hex.    Active: yes for the project's active variant, else no.
Changes applied  The number of the variant's change entries with disposition applied
                 (S8 CTX-APPLY).
Checks passed …  The variant's aggregate counts (S9 CTX-CHECK), summed over its check
                 documents.
band lines       - **<band>**: <n> window(s)[ (<k> low-confidence)]
                 (bands and low confidence: S4 CTX-ENTROPY)
```

#### CTX-RPT-CELLS · Lines and cells (S12.3, S12.6)

```text
hex address      0x + uppercase hexadecimal digits, no leading zeros (0x1F00).
address cell     0x + uppercase hexadecimal digits, at least 8 (0x00001F00).
length cell      The entry's byte count, in decimal.
byte cell        Each byte as two uppercase hexadecimal digits, one space apart (01 AB FF);
                 - when the entry has no such bytes (Before of an entry not applied,
                 Actual of an entry not read).
byte cell cap    171 bytes per cell.
symbol cell      The entry's own symbol; when it has none, its linkage symbol (S8
                 R-CHG-LINK.3); when it has neither, -.
Linkage          mac-linked · a2l-linked · both · standalone (S8 CTX-APPLY).
Result           pass · fail · uncheckable (S9 CTX-CHECK).
modified-file    - `<document path>` (applied entries: <n>)[ - saved as `<saved path>`]
line             (in-memory document) stands, without backticks, for a document with no file.
<path>           In "#### Checklist: <path>" and its notices: `<document path>`, or
                 (in-memory document).
issue line       - [<code>] <severity>: <message>[ @ <hex address>][ symbol=<symbol>]
                 [ related=<artifact>,<artifact>…]
                 (issue, code, symbol, related artifacts: S3 CTX-ISSUE;
                 severity: error · warning · info)
count line       Passed: <p> - Failed: <f> - Uncheckable: <u>
kept rows        The rows of a table that pass the report filter (all rows when no filter
                 is selected). The row caps count kept rows.
row cap          200 kept rows per variant: Modifications rows, and Checklists rows
                 counted over all the variant's check documents.
```

#### CTX-RPT-HEX · Hexdumps (S12.4)

```text
applied entry    A change entry of the run with disposition applied (S8 CTX-APPLY); its
                 span is start … end, end exclusive.
image            The variant's image after its run (S11 CTX-EXEC).
image top        The highest address of the image, plus 1.
window           For an applied entry and context <c>: from (start − c) rounded down to a
                 multiple of 16, not below 0, up to (end + c) rounded up to a multiple of
                 16, not above the image top rounded up to a multiple of 16; the upper
                 bound exclusive. Windows that overlap or touch are one window.
region cap       128 applied entries per variant (their windows are dumped).
block            Window 0x<first address, 8 digits>-0x<last address, 8 digits>:
                 (blank line)
                 ```text
                 [... window limited to 512 rows ...]
                 up to 512 rows, one per 16 addresses of the window
                 ```
                 (blank line)
row              0x<row address, 8 digits>  <16 cells, one space apart>  |<16 characters>|
                 cell: the byte as two uppercase hexadecimal digits; two spaces for an
                 address not in the image.
                 character: the byte when it is 0x20-0x7E, else "."; an address not in the
                 image also shows ".". (The screens' row format is S4 CTX-HEX.)
```

#### CTX-RPT-TEXT · Text from a file, in a report (S12.7)

```text
file-derived text  Text a report takes from a file, a folder name or the operator: the
                   project name, variant ids, file names, file types, run statuses,
                   linkages, symbols, issue codes, messages and related artifacts, check
                   results, the filter file name, region names. (Screens: S1 CTX-TEXT.)
report-safe text   The text after these steps, in this order:
                   1. each tab, CR and LF becomes one space;
                   2. each character of Unicode category Cc, Cf, Cs, Zl or Zp becomes �;
                   3. white space at both ends is removed;
                   4. text longer than the field limit is cut to the limit, white space at
                      its end removed, and "… (truncated)" added;
                   5. a backslash goes before each \ & | * _ [ ] < > # ~ / . @ and `;
                   6. a leading - + or = gets a backslash before it; a leading
                      <1 to 9 digits>) gets a backslash before the );
                   7. empty text becomes (empty).
path text          Steps 1 to 3, then each backtick becomes �, then empty text becomes
                   (empty). Never cut. Written between two backticks.
field limit        region name 80 · issue message 500 · every other field 512 characters.
Markdown reader    A CommonMark reader with GitHub tables, links made from bare web
                   addresses, and raw HTML turned on (markdown-it "gfm-like" defaults).
shows as text      Shows the characters of the value and opens no link, image, raw HTML,
                   heading, list, quote, rule, code span, emphasis, strikethrough or new
                   table cell.
```

#### CTX-RPT-BUDGET · Size of a report (S12.8)

```text
size budget       2,097,152 bytes (2 MiB).
line cost         The line's UTF-8 bytes + 1.
section           A part the system admits or leaves out as a whole:
                  preamble: the filter block, the inventory, the overview, the legend;
                  per variant: Modified files, Modifications, Declaration errors,
                  Checklists, the Memory regions heading with its empty text, each
                  hexdump block, Entropy;
                  after the variants: the addendum.
section kind      preamble · modified-files · modifications · declaration-errors ·
                  checklists · memory-regions · entropy · addendum
always written    The title, the header lines, each variant heading, the TRUNCATED lines
                  of a Memory regions section, the truncation appendix and the omitted
                  block. They do not count against the size budget.
variant share     The larger of: (size budget left after the legend) ÷ (number of
                  reported variants), and 624 bytes.
size ceiling      2,097,152 + 63,726 + 1,321 × <number of reported variants> bytes on a
                  64-bit host, for variant ids of at most 255 UTF-16 units (a file name).
truncation note   Variant '<variant id>': <the text of a Memory regions TRUNCATED line
                  without its "> TRUNCATED: " prefix>
appendix          ## Truncation appendix
                  (blank line)
                  - <truncation note>          at most 64, taken one per variant in turn
                  [- <n> further note(s) across <d> variant(s) not itemised (cap: 64 notes).]
                  (blank line)
omitted block     ## Omitted content
                  (blank line)
                  - <kind>: sections <s>, lines <l>, bytes <b>[ (variants <list>)]
                  one line per section kind with a section left out, in kind order;
                  <b>: the summed line cost of what was left out;
                  <list>: up to 8 variant positions (0 = first in run order), ", "
                  between them, then " +<k> more" for the others.
                  (blank line)
```

#### CTX-RPT-ADDENDUM · Declared regions (S12.9)

```text
declared region   A name and an address range start … end, both included (region rules:
                  S11 CTX-MANIFEST).
region box        The Reports dialog's multi-line box: one region per line,
                  <name>,<start>,<end>. Pre-filled from the kept regions (S11 S11.12).
region number     A whole number in decimal (no leading zero), or after 0x (hexadecimal),
                  0o (octal) or 0b (binary); _ may stand between digits; a leading -
                  makes it negative.
skipped line      A line of the region box that is not blank and either does not hold
                  exactly three comma-separated fields, or holds a field that is not a
                  region number, or breaks the region rules.
hit               modification: a change entry of a reported variant, any disposition,
                  whose start address is in the region;
                  change-file issue: an issue of a change document of a reported variant
                  whose address is in the region;
                  check-file issue: the same for a check document.
hit line          - modification @ <hex address> (variant <variant id>)
                  - issue [<code>] @ <hex address> (variant <variant id>)
hit order         Variants in run order; per variant, each change document's entries and
                  then its issues, document by document; then the check documents' issues.
addendum          ## Addendum: declared regions
                  (blank line)
                  per region, in the order of the region box:
                  ### <name> (<hex start>-<hex end>)
                  its hit lines, or None.
                  its truncation notices
                  (blank line)
hit cap           200 hits of one kind per region.
```

#### CTX-RPT-FILTER · The report filter (S12.10, S12.11)

```text
filter file      A UTF-8 JSON file of at most 4,194,304 bytes (4 MiB):
                   {"format": "s19app-report-filter", "version": "1.0",
                    "include": {"symbols": [<pattern>, …],
                                "addresses": [{"start": <a>, "end": <b>}, …]}}
                 include, symbols and addresses may be left out: an empty list.
                 At most 4096 patterns and 4096 ranges.
<a>, <b>         A JSON whole number, or text "0x<hexadecimal digits>"; 0 ≤ a < b ≤ 2^32;
                 b is exclusive.
filters folder   <project>/filters/
filter selection The filter file the next project report and before/after report use
                 (S14), or none. One per session.
pattern match    A name matches a pattern when it is equal to it, or matches it as a
                 case-sensitive wildcard pattern (* ? [set]).
matched set      The filter's address ranges, plus, for each loaded A2L tag and MAC record
                 (S2) whose name matches a pattern, address … address + size, end
                 exclusive; size: the tag's byte size when it is above 0, else 1; MAC: 1.
item match       An entry matches when its own symbol or its linkage symbol matches a
                 pattern, or its span shares an address with the matched set.
filtered parts   The Modifications rows, the Checklists rows and the applied entries whose
                 windows are dumped. Every other section is written in full.
filter block     ## Report filter applied
                 (blank line)
                 - Filter file: <filter file name>
                 - Modifications rows: shown <s> of <t> (hidden <h>)
                 - Checklist rows: shown <s> of <t> (hidden <h>)
                 - Applied regions: shown <s> of <t> (hidden <h>)
                 - Note: windows seeded by matched regions may include excluded addresses
                   as merged context.
                 (blank line)
                 <s>, <t>, <h>: matching, all, not matching; summed over the reported
                 variants; Applied regions counts applied entries.
zero-match text  filter matched 0 of <n> items          (<n>: the items before the filter)
diagnostic       One text per fault of a filter file (S12.10). <path>: the path as typed,
                 in single quotes. <value>, <key>: the value or key as found — text in
                 single quotes, a number as its digits, null as None, true as True.
                 <error>: the text of the reader's error. <field>:
                 include.addresses[<i>].start or include.addresses[<i>].end; <i> counts
                 from 0.
```

#### CTX-RPT-DIALOG · The Reports dialog (S12.12)

```text
Reports dialog    Title "Reports (project '<project>'):" with the 📂 Open reports/ chip and
                  the ? chip (S7 CTX-HELP); then, top to bottom:
  report list     The project's report files, or the empty text
                  "No reports in this project yet - use 'Generate new report' below."
  report view     The selected report file, rendered as Markdown.
  region box      Label "Declared regions (name,start,end per line):" (CTX-RPT-ADDENDUM).
  filter row      "Filter:", the filter dropdown (a blank option, then the filter files),
                  the filter path box (hint "filter path (blank = full report)").
  bottom row      "Context bytes:" box (64 when the dialog opens), the buttons
                  Generate new report and Close.
report files      The .md files of <project>/reports/. Flow reports use the report name
                  form too (S15 CTX-FLOWREPORT); before/after, diff and chain-set reports
                  do not (S14, S15).
list order        Report names first, newest first by (timestamp, NN), a name with no NN
                  counting as 00; then the other report files, by name.
viewer cap        4,194,304 bytes (twice the size budget).
too-large text    "This report file is larger than the viewer cap and was not rendered. It
                  remains available on disk."
unreadable text   "This report file could not be read."
Dialog behaviour common to all dialogs (Escape, focus, button keys, paste limit): S7.
```

#### CTX-RPT-RUN · Generating a report (S12.13, S12.14)

```text
kept execution    The results of the last "Execute over variants" run (S11 S11.13), kept
                  with the project folder they belong to.
new run           A run of the active variant's documents (S11 CTX-EXEC, scope active)
                  that the report starts itself.
progress bar      The progress bar of the status bar (S6).
report progress line  The progress line (S6) of a project report: label
                  `Generating the project report`; steps 1 `Prepare the results`,
                  2 `Write the report`.
log line          report kind=project source=<project folder name> output=<report path
                  or -> outcome=<outcome>
                  <outcome>: ok · rejected: <reason> · failed: <error type> ·
                  refused: <status text>
<error type>      The name of the error, e.g. FileExistsError, OSError.
```

---

### Requirements


#### S12.1 · The report file (CTX-RPT-FILE)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-001.1 | When | When the system generates a project report, the system shall write it as one report file in `<project>/reports/`. |
| R-RPT-001.2 | When | When the system generates a project report, the system shall name the file `<timestamp>-report.md` after the UTC time of generation. |
| R-RPT-001.3 | If | If that name is taken, then the system shall use the first free name from `<timestamp>-01-report.md` to `<timestamp>-99-report.md`. |
| R-RPT-001.4 | If | If all 100 names of that second are taken, then the system shall refuse the report with the status `Report failed: FileExistsError: 100 reports already exist for second <timestamp> - refusing to overwrite an existing report`. |
| R-RPT-001.5 | If | If `<project>/reports/` does not exist when the system writes a report, then the system shall create it. |
| R-TUI-097.1 | U | The system shall write a report file as UTF-8 text with LF line ends on every host. |
| R-RPT-001.6 | U | The system shall write the sections of a report in the order of CTX-RPT-FILE. |
| R-RPT-001.7 | U | The system shall write no report content to the log. |

#### S12.2 · Header, inventory, overview, legend

| Id | Form | Requirement |
|---|---|---|
| R-RPT-001.8 | When | When the system writes a report, the system shall start it with the title and the header lines of CTX-RPT-FILE. |
| R-RPT-001.9 | When | When the system writes a report built from the kept execution, the system shall write that execution's scope as the execution mode. |
| R-RPT-001.10 | When | When the system writes a report built from the kept execution, the system shall write that execution's assignment source. |
| R-RPT-001.11 | When | When the system writes a report built from a new run, the system shall write `- Execution mode: active-only`. |
| R-RPT-001.12 | When | When the system writes a report built from a new run of a project that has a `project.json`, the system shall write `- Assignment source: manifest`. |
| R-RPT-001.13 | When | When the system writes a report built from a new run of a project that has no `project.json`, the system shall write `- Assignment source: default`. |
| R-RPT-001.14 | When | When the system writes a report, the system shall write one inventory row per variant of the project, in the project's variant order. |
| R-RPT-001.15 | When | When the system writes a report, the system shall write one overview row per reported variant, in run order. |
| R-LEGEND-REPORT-001.1 | When | When the system writes a report, the system shall write the legend section with one `### <block>` part per block of S3 CTX-LEGEND. |
| R-LEGEND-REPORT-001.2 | When | When the system writes a legend row whose label is its colour name, the system shall write it as `- **<label>** — <meaning>`. |
| R-LEGEND-REPORT-001.3 | When | When the system writes a legend row whose label is not its colour name, the system shall write it as `- **<label>** (<colour>) — <meaning>`. |

The legend rows themselves, and the rule that the report and the legend window show the same rows, are S3's (R-LEGEND-SOURCE.1, R-LEGEND.11).

#### S12.3 · The sections of a variant (CTX-RPT-FILE, CTX-RPT-CELLS)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-001.16 | When | When the system writes a reported variant, the system shall write the heading `## Variant: <variant id>`. |
| R-RPT-001.17 | When | When the system writes a variant's Modified files section, the system shall write one modified-file line per change document of the run with at least one applied entry, in run order. |
| R-RPT-001.18 | If | If no change document of the variant's run has an applied entry, then the system shall write `No files were modified for this variant.` in its Modified files section. |
| R-RPT-001.19 | When | When the system writes a variant's Modifications section, the system shall write one table row per change entry of the run, in document order. |
| R-RPT-001.20 | When | When the system writes a Modifications row, the system shall fill Address, Length, Before, After, Linkage and Symbol from the entry's change summary (S8 CTX-APPLY) as CTX-RPT-CELLS defines them. |
| R-RPT-001.21 | If | If the variant's run has no change entry, then the system shall write `No change entries were executed for this variant.` in its Modifications section. |
| R-RPT-001.22 | When | When the system writes a variant's Declaration errors section, the system shall write one issue line per issue of its change documents and then of its check documents, in run order. |
| R-RPT-ISSUE-FIELDS-001.1 | When | When the system writes an issue line for an issue with an address, the system shall add ` @ <hex address>` after the message. |
| R-RPT-ISSUE-FIELDS-001.2 | If | If the issue has no address, then the system shall write no address part in its issue line. |
| R-RPT-ISSUE-FIELDS-001.3 | When | When the system writes an issue line for an issue with a symbol, the system shall add ` symbol=<symbol>`. |
| R-RPT-ISSUE-FIELDS-001.4 | If | If the issue has no symbol, then the system shall write no symbol part in its issue line. |
| R-RPT-ISSUE-FIELDS-001.5 | When | When the system writes an issue line for an issue with related artifacts, the system shall add ` related=<artifacts>` with the artifacts separated by commas. |
| R-RPT-ISSUE-FIELDS-001.6 | If | If the issue has no related artifact, then the system shall write no related part in its issue line. |
| R-RPT-001.23 | If | If the variant has no issue, then the system shall write `None.` in its Declaration errors section. |
| R-RPT-001.24 | If | If a variant has more than 200 issues, then the system shall write the issue lines of the first 200. |
| R-RPT-001.25 | If | If a variant has more than 200 issues, then the system shall add the line `> TRUNCATED: <n> of <total> declaration errors omitted (cap: 200 issues per variant).` after them. |
| R-RPT-001.26 | When | When the system writes a check document of a variant's Checklists section, the system shall write the heading `#### Checklist: <path>`. |
| R-RPT-001.27 | When | When the system writes a check document of a variant's Checklists section, the system shall write its count line with the document's aggregate counts before any filter. |
| R-RPT-001.28 | When | When the system writes a check document of a variant's Checklists section, the system shall write one table row per entry with Address, Length, Expected, Actual and Result, in document order. |
| R-RPT-001.29 | If | If the variant's run has no check document, then the system shall write `No checklists were executed for this variant.` in its Checklists section. |

#### S12.4 · Hexdumps (CTX-RPT-HEX)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-001.30 | When | When the system writes a variant's Memory regions section, the system shall write one block per window of its applied entries, in address order. |
| R-RPT-001.31 | U | The system shall compute each window as CTX-RPT-HEX defines it. |
| R-RPT-001.32 | U | The system shall write each block's rows in the row format of CTX-RPT-HEX inside a fenced code block marked `text`. |
| R-RPT-001.39 | When | When the system writes a block, the system shall head it `Window 0x<first address>-0x<last address>:` with both addresses inside the window. |
| R-RPT-001.33 | If | If a window has more than 512 rows, then the system shall write its first 512 rows after the line `... window limited to 512 rows ...`. |
| R-RPT-001.34 | If | If the variant's run has no applied entry, then the system shall write `No modified regions.` in its Memory regions section. |
| R-RPT-001.35 | If | If the variant's image after the run is not available, then the system shall write `Post-change memory map unavailable - hexdumps omitted.` in its Memory regions section. |
| R-RPT-001.36 | If | If a variant has more than 128 applied entries, then the system shall dump the windows of the first 128 in document order. |
| R-RPT-001.37 | If | If a variant has more than 128 applied entries, then the system shall write `> TRUNCATED: <n> of <total> modified regions omitted (cap: 128 regions per variant).` before its blocks. |
| R-RPT-001.38 | If | If some blocks of a variant were left out by the size budget, then the system shall write `> TRUNCATED: <n> hexdump block(s) omitted (report size cap: 2097152 bytes).` after its blocks. |
| R-RPT-001.40 | When | When the system writes a TRUNCATED line in a Memory regions section, the system shall add its truncation note to the truncation appendix. |

#### S12.5 · Entropy (from S4)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-ENT.1 | When | When the system writes a reported variant, the system shall write an Entropy section after its Memory regions section. |
| R-RPT-ENT.2 | When | When the system writes an Entropy section, the system shall write one band line per band of S4 CTX-ENTROPY that holds a window of the variant's image, in band order. |
| R-RPT-ENT.3 | If | If some of a band's windows are low confidence (S4 R-ENT.4), then the system shall add ` (<k> low-confidence)` to its band line. |
| R-RPT-ENT.4 | If | If the variant's image holds no byte, then the system shall write `No mapped bytes - entropy not computed.` in its Entropy section. |
| R-RPT-ENT.5 | U | The system shall write no byte value in an Entropy section. |

#### S12.6 · Cells and row caps (CTX-RPT-CELLS)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-101.1 | If | If a variant has more than 200 kept Modifications rows, then the system shall write the first 200. |
| R-TUI-101.2 | If | If a variant has more than 200 kept Modifications rows, then the system shall add `> TRUNCATED: Modifications: <n> of <kept> rows omitted (cap: MAX_REPORT_ROWS_PER_VARIANT = 200 rows per variant).` under the table. |
| R-TUI-101.3 | If | If a variant has more than 200 kept Checklists rows over all its check documents, then the system shall write the first 200. |
| R-TUI-101.4 | If | If a check document loses kept rows to the row cap, then the system shall add `> TRUNCATED: Checklist: <path>: <n> of <kept> rows omitted (cap: MAX_REPORT_ROWS_PER_VARIANT = 200 rows per variant).` with that document's own counts. |
| R-TUI-101.5 | If | If a check document with kept rows comes after the row cap is spent, then the system shall write no table header for it. |
| R-TUI-101.6 | If | If a byte cell would hold more than 171 bytes, then the system shall write the first 171 followed by ` … (+<n> more bytes)`. |
| R-TUI-101.7 | U | The system shall write an address cell with at least 8 hexadecimal digits. |
| R-TUI-101.8 | If | If an address has more than 16 hexadecimal digits, then the system shall write `0x`, its first 16 digits and ` … (+<n> more hex digits)` in its address cell. |
| R-TUI-102.8 | U | The system shall write a length cell in decimal. |

#### S12.7 · Text from files (CTX-RPT-TEXT)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-077.1 | When | When the system writes file-derived text into a report, the system shall write it as report-safe text with its field limit. |
| R-TUI-077.2 | When | When the system writes a file path into a report, the system shall write it as path text. |
| R-TUI-077.3 | U | The system shall write file-derived text into a report so that a Markdown reader shows it as text. |
| R-TUI-077.4 | U | The system shall keep every table row of a report at the column count of its table. |

Known limit (informative): readers with extra syntax (`:emoji:`, `$…$`, `==mark==`) are not covered by "a Markdown reader" (CTX-RPT-TEXT); the old R-TUI-077 called this residual risk RR-1.

#### S12.8 · Size budget (CTX-RPT-BUDGET)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-102.1 | When | When a section's line cost fits both the size budget left and the variant share left, the system shall admit the section into the report. |
| R-TUI-102.2 | If | If a section does not fit, then the system shall leave the whole section out. |
| R-TUI-102.3 | When | When the system has left a section out, the system shall still admit each later section that fits. |
| R-TUI-102.4 | U | The system shall write the always-written lines of CTX-RPT-BUDGET whatever budget is left. |
| R-TUI-102.5 | U | The system shall give each reported variant the variant share of CTX-RPT-BUDGET. |
| R-TUI-102.6 | If | If the system left a section out, then the system shall end the report with the omitted block of CTX-RPT-BUDGET. |
| R-TUI-102.7 | U | The system shall keep a report file within the size ceiling of CTX-RPT-BUDGET. |
| R-TUI-102.9 | If | If a truncation note exists, then the system shall write the appendix of CTX-RPT-BUDGET after the addendum. |
| R-TUI-102.10 | If | If there are more than 64 truncation notes, then the system shall write 64 of them, taken one per variant in turn. |
| R-TUI-102.11 | If | If there are more than 64 truncation notes, then the system shall add `- <n> further note(s) across <d> variant(s) not itemised (cap: 64 notes).` to the appendix. |

#### S12.9 · Declared regions and the addendum (CTX-RPT-ADDENDUM)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-ADDENDUM-002.1 | When | When the operator presses Generate new report, the system shall take as declared regions the lines of the region box that are neither blank nor skipped lines, in box order. |
| R-RPT-ADDENDUM-001.1 | When | When the system reads a line of the region box, the system shall remove the white space around each field. |
| R-RPT-ADDENDUM-001.2 | When | When the system reads a line of the region box, the system shall read start and end as region numbers. |
| R-RPT-ADDENDUM-001.3 | When | When the system reads a region name from the region box, the system shall remove its control characters and terminal escape sequences. |
| R-RPT-ADDENDUM-001.4 | If | If a region name is longer than 80 characters, then the system shall cut it to 80 characters ending in `…[truncated]`. |
| R-RPT-REGION-SKIP-001.1 | If | If a line of the region box is a skipped line, then the system shall leave it out of the declared regions. |
| R-RPT-REGION-SKIP-001.2 | If | If one or more lines of the region box are skipped lines, then the system shall show the notice `<n> region line(s) skipped`. |
| R-RPT-REGION-SKIP-001.3 | If | If no line of the region box is a skipped line, then the system shall show no skip notice. |
| R-RPT-REGION-SKIP-001.4 | U | The system shall count no blank line of the region box as skipped. |
| R-RPT-ADDENDUM-002.2 | When | When the system writes a report with declared regions, the system shall write the addendum of CTX-RPT-ADDENDUM after the last reported variant. |
| R-RPT-ADDENDUM-002.3 | If | If a report has no declared region, then the system shall write no addendum. |
| R-RPT-ADDENDUM-002.4 | When | When the system writes a declared region in the addendum, the system shall list its hit lines in hit order over all reported variants. |
| R-RPT-ADDENDUM-002.5 | U | The system shall take an address as in a declared region when it is at least start and at most end. |
| R-RPT-ADDENDUM-002.6 | If | If a declared region has no hit, then the system shall write `None.` under its heading. |
| R-RPT-ADDENDUM-002.7 | When | When a hit lies in several declared regions, the system shall list it under each of them. |
| R-TUI-098.1 | If | If more than 200 hits of one kind fall in one declared region, then the system shall list the first 200 of that kind in hit order. |
| R-TUI-098.2 | If | If more than 200 hits of one kind fall in one declared region, then the system shall add under that region `> TRUNCATED: <kind> hits in this region were capped at 200; <n> more not listed (variants affected: <variants>).` |
| R-TUI-098.3 | When | When the system writes such a notice, the system shall name in `<variants>` the first 8 variants that lost a hit of that kind, then `+<k> more` for the others. |

`<kind>`: modification · change-file issue · check-file issue. Keeping the regions for the next project save, the pre-filled box and the manifest form are S11's (R-RPT-REGION-PERSIST-001.x, 002.x, R-RPT-ADDENDUM-PERSIST-001.x).

#### S12.10 · Report filter: reading a filter file (CTX-RPT-FILTER)

Each diagnostic row's message is one of the diagnostics the refusal status of R-RPT-FILTER-001.19 lists.

| Id | Form | Requirement |
|---|---|---|
| R-RPT-FILTER-001.18 | When | When the system generates a project report with a filter selected, the system shall read the filter file again. |
| R-RPT-FILTER-001.22 | If | If the filter path names no file, then the system shall give the diagnostic `report filter path could not be resolved: <path>`. |
| R-RPT-FILTER-001.23 | If | If the filter path is a link, then the system shall give the diagnostic `report filter path is a symlink and was refused: <path>`. |
| R-RPT-FILTER-001.24 | If | If the filter path names something that is not a regular file, then the system shall give the diagnostic `report filter path is not a regular file: <path>`. |
| R-RPT-FILTER-001.25 | If | If the filter file is larger than 4,194,304 bytes, then the system shall give the diagnostic `report filter file is <n> bytes, over the 4194304-byte read cap — the file was not read`. |
| R-RPT-FILTER-001.26 | If | If the filter file is larger than 4,194,304 bytes, then the system shall read none of its content. |
| R-RPT-FILTER-001.27 | If | If the filter file is not UTF-8, then the system shall give the diagnostic `report filter file is not valid UTF-8: <error>`. |
| R-RPT-FILTER-001.28 | If | If the filter file cannot be read, then the system shall give the diagnostic `report filter file could not be read: <error>`. |
| R-RPT-FILTER-001.29 | If | If the filter text is not JSON, then the system shall give the diagnostic `report filter is not valid JSON: <error>`. |
| R-RPT-FILTER-001.30 | If | If the top level of the filter text is not a JSON object, then the system shall give the diagnostic `report filter top level must be a JSON object`. |
| R-RPT-FILTER-001.31 | If | If `format` is missing or is not `s19app-report-filter`, then the system shall give the diagnostic `'format' must be 's19app-report-filter', got <value>`. |
| R-RPT-FILTER-001.32 | If | If `version` is missing or is not `1.0`, then the system shall give the diagnostic `'version' must be '1.0', got <value>`. |
| R-RPT-FILTER-001.33 | If | If the top level has a key other than `format`, `version` and `include`, then the system shall give the diagnostic `unknown top-level key <key>` for that key. |
| R-RPT-FILTER-001.34 | If | If `include` is not a JSON object, then the system shall give the diagnostic `'include' must be a JSON object`. |
| R-RPT-FILTER-001.35 | If | If `include` has a key other than `symbols` and `addresses`, then the system shall give the diagnostic `unknown 'include' key <key>` for that key. |
| R-RPT-FILTER-001.36 | If | If `include.symbols` is not a list, then the system shall give the diagnostic `'include.symbols' must be a list`. |
| R-RPT-FILTER-001.37 | If | If `include.symbols` holds more than 4096 patterns, then the system shall give the diagnostic `'include.symbols' declares <n> patterns, over the 4096-pattern ceiling`. |
| R-RPT-FILTER-001.38 | If | If a pattern is not text, then the system shall give the diagnostic `'include.symbols[<i>]' must be a string, got <value>`. |
| R-RPT-FILTER-001.39 | If | If `include.addresses` is not a list, then the system shall give the diagnostic `'include.addresses' must be a list`. |
| R-RPT-FILTER-001.40 | If | If `include.addresses` holds more than 4096 ranges, then the system shall give the diagnostic `'include.addresses' declares <n> ranges, over the 4096-range ceiling`. |
| R-RPT-FILTER-001.41 | If | If a range is not a JSON object, then the system shall give the diagnostic `'include.addresses[<i>]' must be a JSON object`. |
| R-RPT-FILTER-001.42 | If | If a range's start or end is true or false, then the system shall give the diagnostic `'<field>' must be an integer or '0x' hex string, got a boolean`. |
| R-RPT-FILTER-001.43 | If | If a range's start or end is text starting with `0x` that is not hexadecimal, then the system shall give the diagnostic `'<field>' is not a parsable hex string: <value>`. |
| R-RPT-FILTER-001.44 | If | If a range's start or end is missing, or is neither a whole number nor text starting with `0x`, then the system shall give the diagnostic `'<field>' must be an integer or '0x' hex string, got <value>`. |
| R-RPT-FILTER-001.45 | If | If a range's start is below 0, then the system shall give the diagnostic `'include.addresses[<i>].start' (<start>) is outside the pinned address domain (must be >= 0)`. |
| R-RPT-FILTER-001.46 | If | If a range's end is above 2^32, then the system shall give the diagnostic `'include.addresses[<i>].end' (0x<end>) is outside the pinned address domain (must be <= 2^32)`. |
| R-RPT-FILTER-001.47 | If | If a range's start is not below its end, then the system shall give the diagnostic `'include.addresses[<i>]': 'start' (0x<start>) must be less than 'end' (0x<end>) — 'end' is exclusive`. |
| R-RPT-FILTER-001.48 | When | When the system reads a filter text, the system shall give one diagnostic per fault it finds. |
| R-RPT-FILTER-001.49 | If | If a filter file has no `include`, `symbols` or `addresses` key, then the system shall read that key as an empty list. |

#### S12.11 · Report filter: selection and use (CTX-RPT-FILTER)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-FILTER-001.1 | When | When the system opens the Reports dialog, the system shall list in the filter dropdown the `.json` files of the filters folder, sorted by name. |
| R-RPT-FILTER-001.2 | If | If a `.json` file of the filters folder is a link, then the system shall leave it out of the filter dropdown. |
| R-RPT-FILTER-001.3 | U | The system shall show filter file names in the filter dropdown as plain text, never as markup. |
| R-RPT-FILTER-001.4 | When | When the operator picks a filter file in the dropdown, the system shall make it the filter selection. |
| R-RPT-FILTER-001.5 | When | When the operator makes a filter file the filter selection, the system shall show the status `Report filter: <file name>`. |
| R-RPT-FILTER-001.6 | When | When the operator picks the blank option of the dropdown, the system shall clear the filter selection. |
| R-RPT-FILTER-001.7 | When | When the operator clears the filter selection, the system shall show the status `Report filter: none (full report)`. |
| R-RPT-FILTER-001.8 | When | When the operator submits a filter path, the system shall find the file by the path-input rules of S5.3. |
| R-RPT-FILTER-001.9 | If | If the submitted filter path names no file, then the system shall show the status `Filter path not found: <path>`. |
| R-RPT-FILTER-001.10 | If | If the submitted filter path is a link, then the system shall show the status `Filter path is a symlink - refused: <path>`. |
| R-RPT-FILTER-001.11 | If | If the submitted filter path names something that is not a file, then the system shall show the status `Filter path is not a file: <path>`. |
| R-RPT-FILTER-001.12 | If | If the system refuses a submitted filter path, then the system shall keep the filter selection it had. |
| R-RPT-FILTER-001.13 | When | When the system accepts a submitted filter path, the system shall make that file the filter selection. |
| R-RPT-FILTER-001.14 | When | When the operator submits a blank filter path, the system shall clear the filter selection. |
| R-RPT-FILTER-001.15 | When | When the system opens the Reports dialog while the filter selection is a file of the filters folder, the system shall show that file in the dropdown. |
| R-RPT-FILTER-001.58 | When | When the system opens the Reports dialog while the filter selection is a file outside the filters folder, the system shall show its path in the filter path box. |
| R-RPT-FILTER-001.16 | When | When the system loads a project, a file or a variant, or saves a project, the system shall clear the filter selection. |
| R-RPT-FILTER-001.17 | U | The system shall apply the filter selection to every project report until the selection changes. |
| R-RPT-FILTER-001.19 | If | If a filter file gives a diagnostic when the operator generates a project report, then the system shall show the status `Project report refused: <diagnostics>` with the diagnostics separated by `; `. |
| R-RPT-FILTER-001.20 | If | If the system refuses a project report for its filter, then the system shall write no report file. |
| R-RPT-FILTER-001.21 | If | If the system refuses a project report for its filter, then the system shall run no variant. |
| R-RPT-FILTER-001.50 | U | The system shall match an entry against the filter as CTX-RPT-FILTER "item match" defines it. |
| R-RPT-FILTER-001.51 | When | When the system writes a filtered report, the system shall write only the Modifications rows that match the filter. |
| R-RPT-FILTER-001.52 | When | When the system writes a filtered report, the system shall write only the Checklists rows that match the filter. |
| R-RPT-FILTER-001.53 | When | When the system writes a filtered report, the system shall dump only the windows of the applied entries that match the filter. |
| R-RPT-FILTER-001.54 | When | When the system writes a filtered report, the system shall write the filter block of CTX-RPT-FILTER right after the title. |
| R-RPT-FILTER-001.55 | If | If no item of a variant's Modifications, Checklists or Memory regions section matches the filter, then the system shall write the zero-match text in place of that section's content. |
| R-RPT-FILTER-001.56 | When | When the system writes a filtered report, the system shall write every section other than the filtered parts in full. |
| R-RPT-FILTER-001.57 | U | The system shall write the filter file name in the filter block as report-safe text. |

The same filter selection drives the before/after report, and the A↔B diff report ignores it: those rows are S14's.

#### S12.12 · The Reports dialog and the report view (CTX-RPT-DIALOG)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-002.1 | When | When the operator asks for the Reports dialog with a project open, the system shall open the Reports dialog of CTX-RPT-DIALOG. |
| R-RPT-002.2 | If | If no project is open when the operator asks for the Reports dialog, then the system shall show the status `Reports: no active project - load a project first.` |
| R-RPT-002.3 | When | When the system opens the Reports dialog, the system shall list the project's report files in the list order of CTX-RPT-DIALOG. |
| R-RPT-002.4 | If | If the project has no report file, then the system shall show the empty text of CTX-RPT-DIALOG in place of the report list. |
| R-RPT-002.5 | When | When the operator selects a report file in the list, the system shall show it in the report view, rendered as Markdown. |
| R-RPT-002.6 | If | If the selected file is larger than the viewer cap, then the system shall show the too-large text in the report view. |
| R-RPT-002.7 | If | If the selected file cannot be read, then the system shall show the unreadable text in the report view. |
| R-RPT-002.8 | If | If the selected file holds a byte sequence that is not UTF-8, then the system shall show `�` in its place. |
| R-RPT-002.9 | When | When the operator clicks a link in the report view, the system shall open nothing. |
| R-RPT-002.10 | U | The system shall show a bare web address in the report view as text, not as a link. |
| R-RPT-002.11 | U | The system shall show raw HTML in the report view as text. |
| R-RPT-002.27 | While | While the screen is at least 80 columns wide, the system shall show the whole Reports dialog, the filter row and Generate new report included. |
| R-RPT-CHIP.1 | When | When the operator presses the `📂 Open reports/` chip of the Reports dialog, the system shall open `<project>/reports/` in the system's file manager. |

The key that opens the dialog (`t`, every window) is S6's; Escape, focus, and the plain-text rule for the report list are S7's (R-DLG.2, R-DLG.7, R-DLG.13); the Reports help window is S7's (R-WHELP.6). R-RPT-CHIP.1 comes from S0 HLR-139; the chip mechanism itself has no rows yet (passed to S5).

#### S12.13 · Generating a report (CTX-RPT-RUN)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-002.12 | When | When the operator presses Generate new report with a whole number in the context-bytes box, the system shall close the Reports dialog. |
| R-RPT-002.13 | If | If the context-bytes box does not hold a whole number when the operator presses Generate new report, then the system shall show the status `Report rejected: context_bytes must be an integer in 0..4096, got '<text>' - the value is rejected, not clamped`. |
| R-RPT-002.14 | If | If the context bytes are outside 0 … 4096, then the system shall show the status `Report rejected: context_bytes must be an integer in 0..4096, got <n> - the value is rejected, not clamped`. |
| R-RPT-002.15 | If | If the open project has no variant when the operator generates a report, then the system shall show the status `Report: no project variants - load a project first.` |
| R-RPT-002.16 | When | When the kept execution belongs to the open project, the system shall build the report from it. |
| R-RPT-002.17 | When | When the system builds a report from the kept execution, the system shall show the status `Report: generating from last execution...`. |
| R-RPT-002.18 | If | If no kept execution belongs to the open project, then the system shall build the report from a new run. |
| R-RPT-002.19 | When | When the system starts a new run for a report, the system shall show the status `Report: no prior execution - running active scope...`. |
| R-RPT-002.20 | If | If no kept execution belongs to the open project, the project has no `project.json` and no change or check document is loaded, then the system shall show the status `Report: no manifest and no loaded change/check file - nothing to report.` |
| R-RPT-002.21 | U | The system shall keep the screen responsive while it builds and writes a project report. |
| R-RPT-002.22 | When | When the system has written a report, the system shall show the status `Report: reports/<file name>`. |
| R-RPT-002.23 | When | When the system has written a report, the system shall drop the kept execution. |
| R-RPT-002.24 | If | If the new run or the writing of the report fails, then the system shall show the status `Report failed: <error type>: <reason>`. |
| R-RPT-002.25 | If | If the system rejects a report or the report fails, then the system shall leave no report file. |
| R-RPT-002.26 | If | If the system rejects a report or the report fails, then the system shall keep the kept execution. |

**(from batch-100 HLR-177a: LLR-177.3i)** Keeping the declared regions for the next project save is S11's (R-RPT-REGION-PERSIST-001.1); this row is the exception while a session action runs.

| Id | Form | Requirement |
|---|---|---|
| R-RPT-002.28 | While | While a file load, an A2L load, a project load or a Save project runs, the system shall keep the session's declared regions unchanged when the operator presses Generate new report. |

#### S12.14 · Progress and log (CTX-RPT-RUN)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-LOG.1 | When | When the system starts a project report, the system shall show the report progress line at step 1. |
| R-RPT-LOG.2 | When | When the system starts writing a project report after its run is ready, the system shall move the report progress line to step 2. |
| R-RPT-LOG.3 | When | When the system has written a project report, the system shall end the report's long action (S6 CTX-BUSY) once. |
| R-RPT-LOG.4 | If | If the system rejects a project report or the report fails, then the system shall end the report's long action (S6 CTX-BUSY) once. |
| R-RPT-LOG.5 | When | When the system has written a report, the system shall log at INFO the log line with outcome `ok`. |
| R-RPT-LOG.6 | If | If the system rejects a report, then the system shall log at WARNING the log line with outcome `rejected: <reason>`. |
| R-RPT-LOG.7 | If | If a report fails, then the system shall log at WARNING the log line with outcome `failed: <error type>`. |
| R-RPT-LOG.8 | If | If a report fails, then the system shall write the error's traceback to the log. |
| R-RPT-LOG.9 | If | If the system refuses a project report before it runs (no variant, nothing to report, filter refused), then the system shall log at WARNING the log line with outcome `refused: <status text>`. |



#### S12.15 · Unified Reports Hub (batch-2026-12-07-compare-cdfx-reports)

| Id | Form | Requirement |
|---|---|---|
| R-RPT-HUB.1 | When | When the system builds the session report catalog from a `ReportSessionSnapshot`, the system shall evaluate all 7 report kinds (`project`, `before_after`, `ab_diff`, `mac_diff`, `a2l_diff`, `cdfx_import`, `flow_run`) and mark each entry `available=True` only when its required live session artifact is present and non-refused, supplying an explicit non-empty `reason` for every entry. |
| R-RPT-HUB.2 | When | When the operator requests batch generation of selected report IDs in format `md`, `html`, or `both`, the system shall generate every selected available report in the requested format(s) into `<project_dir>/reports/` or an explicit existing `dest_input` without overwriting existing files. |
| R-RPT-HUB.3 | If | If a batch request includes an unavailable or unknown report ID, then the system shall record that item as skipped with an explicit reason and continue generating all other selected available reports. |
| R-RPT-HUB.4 | If | If a batch request selects zero report IDs, passes an invalid format token outside `{"md", "html", "both"}`, or omits a valid destination when `project_dir is None`, then the system shall refuse the batch cleanly with zero files written. |
| R-RPT-HUB.5 | When | When the system scans a reports directory via `collect_recent_reports`, the system shall aggregate recent generated Markdown and HTML reports across all report families newest-first while excluding symlinks and non-regular files. |
| R-RPT-HUB.6 | If | If an underlying single-report writer raises an unexpected exception during a batch run, then the system shall isolate that failure into a failed `ReportBatchItemOutcome` and still complete the remaining selected reports without raising. |
| R-RPT-HUB.7 | While | While executing any Report Hub service function, the system shall keep `report_hub_service.py` free of `textual`, `rich`, `insight_style`, or `logging` imports. |
| R-RPT-HUB.8 | When | When the operator invokes `open_reports_hub` from the `Ctrl+K` palette, the system shall display `#screen_reports_hub` exclusively and refresh the live 7-report catalog, hiding `#screen_reports_hub` when the operator switches to any Rail screen or clicks Close. |
| R-RPT-HUB.9 | When | When `#report_hub_panel` refreshes from live session state, the system shall populate all 7 catalog rows with selection toggles (`[x]` / `[ ]`), `READY`/`N/A` status, and reasons, plus the right-hand selection detail and recent reports list. |
| R-RPT-HUB.10 | When | When the operator selects format (`md`, `html`, or `both`) and clicks Generate Selected or Generate All Available, the system shall invoke `generate_selected_reports`, write the selected reports, refresh recent reports, log metadata-only events via `_log_report_event(ok=...)`, and report written counts in `#rpt_hub_status`. |
| R-RPT-HUB.11 | If | If a batch generation request has zero selected available reports or an invalid no-project destination, then the system shall surface the refusal diagnostic in `#rpt_hub_status` without crashing or writing files. |
| R-RPT-HUB.12 | When | When hostile Rich markup appears in report reasons or recent filenames and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`, `Text(...)` border titles) and maintain non-zero table & detail geometry at both sizes. |
| R-RPT-HUB.13 | While | While `#report_hub_panel` is mounted, the system shall keep `report_hub.py` free of service imports (`C-7`) and use only `OsClipboardInput` for destination text input. |

<a id="s13"></a>

## S13 · Operations & CRC

### Context notes (informative)

#### CTX-OPS · The Operations dialog (S13.1, S13.3 … S13.5)

```text
Operations dialog   A dialog (S7 CTX-DIALOG), title "Operations:". From the top:
  operation list    One row per operation, "<id> - <title>":
                      crc - CRC
  CRC controls      Shown while the crc row is selected:
                      label "CRC config (editable JSON):"
                      config path box   hint "config file path (.json)"
                      Load config button
                      config editor     multi-line text box (S7 CTX-PASTE)
  result area       The result text, then a hex view (S4) of at most 512 rows.
  buttons           Execute (confirm button) · Write CRC · Close
load error text     "CRC config load error:", then the reason on the next line.
config error text   "CRC config error - no check was run:", then the reason on the
                    next line.
CRC write           Dialog titled "Write the computed CRC(s) into a new modified S19
confirmation        under the work area?"; buttons "Width: <n> bytes/line" · Confirm ·
                    Cancel.
record width        Data bytes per S19 data record of the written file: 32 or 16.
internal error      A fault that is none of the reasons this chapter lists (a program
                    defect).
```

#### CTX-CRC · The CRC model and the algorithms (S13.2, S13.6, S13.7)

```text
parametric model  Every CRC here is defined by these parameters:
  width           register size in bits
  poly            generator polynomial, normal form (the top bit is left out)
  init            register value before the first byte, not reflected
  refin           true: each input byte is taken low bit first
  refout          true: the register is reflected before the final XOR
  xorout          value XORed into the register at the end
  check           the CRC of the 9 ASCII bytes "123456789" (0x31 … 0x39)
algorithms
  name                width  poly                init                refin  refout xorout              check
  CRC-8/SMBUS            8   0x07                0x00                false  false  0x00                0xF4
  CRC-16/CCITT-FALSE    16   0x1021              0xFFFF              false  false  0x0000              0x29B1
  CRC-16/MODBUS         16   0x8005              0xFFFF              true   true   0x0000              0x4B37
  CRC-16/XMODEM         16   0x1021              0x0000              false  false  0x0000              0x31C3
  CRC-32/ISO-HDLC       32   0x04C11DB7          0xFFFFFFFF          true   true   0xFFFFFFFF          0xCBF43926
  CRC-32C/Castagnoli    32   0x1EDC6F41          0xFFFFFFFF          true   true   0xFFFFFFFF          0xE3069283
  CRC-64/XZ             64   0x42F0E1EBA9EA3693  0xFFFFFFFFFFFFFFFF  true   true   0xFFFFFFFFFFFFFFFF  0x995DC9BBDF1939FA
  CRC-32/BZIP2          32   0x04C11DB7          0xFFFFFFFF          false  false  0xFFFFFFFF          0xFC891918
  The first seven are the CRC Designer's presets, in its order. CRC-32/BZIP2 is a
  reference only (no preset). CRC-32/ISO-HDLC is the zlib / PKZIP CRC-32.
operation model   The CRC operation: width 32; config key polynomial = poly, init = init,
                  reverse = refin and refout together, final_xor = xorout. Defaults:
                  CRC-32/ISO-HDLC.
Designer model    The CRC Designer: width 8 to 64; refin and refout set one by one.
                  The two surfaces share no setting: a CRC Designer template is not a
                  CRC config, and the CRC operation cannot use one.
span              A half-open address range [start, end): start is in it, end is not.
present byte      An address of a span that holds a byte in the image.
absent byte       An address of a span that holds no byte in the image.
CRC input         Of a span: its present bytes in ascending address order; nothing for
                  an absent byte. Of a target (CTX-CRCCONFIG): the CRC inputs of its
                  spans in declared order, as one byte stream.
stored field      N bytes from the output address up: byte i is at output address + i
                  and holds bits 8i … 8i+7 (little-endian, low byte first).
                  N is the field width (CTX-CRCCONFIG).
stored value      The number the N bytes of the stored field hold, low byte first;
                  none while one of the N bytes is absent.
field value       The CRC's low 8N bits: the low byte(s) for N = 1 or 2, the CRC for
                  N = 4, the CRC with four 0x00 high bytes for N = 8.
field hex         0x and 2N uppercase hexadecimal digits.
widths            Three different widths:
                  CRC width      bits of the register, 8 to 64 (32 in the operation)
                  field width    N, bytes of the stored field, 1, 2, 4 or 8
                  record width   S19 data bytes per record of a written file, 16 or 32
stage words       check   compute and compare with the stored value; changes nothing
                  write   put the field values into a copy and write it as a file
                  verify  read the written file back (S8.8)
                  self-test  the CRC Designer's comparison of Check with the CRC of
                          "123456789" (not the S9 Checks)
KAT message       The 9 ASCII bytes "123456789" (0x31 … 0x39), the input of every check
                  value.
bit-symmetric init  An init whose 32 bits read the same in both directions
                  (0x00000000, 0xFFFFFFFF, 0x0FF00FF0).
```

#### CTX-CRCCONFIG · The CRC config (S13.3)

```text
CRC config        A JSON object:
  polynomial      number, required
  init            number, required
  reverse         true or false, required
  final_xor       number, required
  regions         list of regions; may be empty or left out
  groups          list of groups; may be empty or left out
                  At least one of regions and groups holds an entry.
region            {"start", "end", "output_address"}: one span, field width 4.
group             {"regions": list of {"start", "end"} spans (at least one),
                   "output_address", "output_bytes"}: one CRC over all its spans.
                  output_bytes is 1, 2, 4 or 8; 4 when left out.
target            A region or a group: one CRC, one stored field at output_address.
target order      The regions in config order, then the groups in config order.
number            A JSON integer (decimal), or a JSON string of hexadecimal digits with
                  or without 0x (the string "10" is 16).
span rules        start ≥ 0; end > start; end ≤ 0x100000000;
                  output_address ≥ 0; output_address + N ≤ 0x100000000.
span limit        At most 4096 spans in all (regions plus group spans).
parameter range   polynomial, init and final_xor: 0x0 … 0xFFFFFFFF.
read limit        256 MiB (268,435,456 bytes), the same as S5's copy limit.
example config    The text the config editor starts with (a copy is
                  examples/crc_config.example.json). All values are dummies:
                  CRC-32/ISO-HDLC parameters;
                  regions [0x10000, 0x1FFFC) → field at 0x1FFFC,
                          [0x20000, 0x2FFFC) → field at 0x2FFFC;
                  one group of [0x30000, 0x34000) and [0x40000, 0x42000) → field at
                  0x42000, 4 bytes.
rule texts        The <rule text> of R-CRC-CONFIG-001.9. <where> is "region <i>" or
                  "group <k> span <j>"; i, k and j count from 1.
  field 'reverse' must be a boolean
  field 'regions' must be a list
  field 'groups' must be a list
  at least one of 'regions' / 'groups' must be present and non-empty
  region <i> must be a JSON object
  group <k> must be a JSON object
  group <k>: field 'regions' must be a list
  group <k>: field 'regions' must not be empty
  group <k> span <j> must be a JSON object
  group <k> span <j>: 'output_address' is not allowed inside a group span (a group has exactly one output_address)
  <where>: 'start' must be non-negative
  <where>: 'end' (0x<end>) exceeds the 32-bit address space
  <where>: 'end' (0x<end>) must be greater than 'start' (0x<start>)
  group <k>: 'output_bytes' must be one of [1, 2, 4, 8], got <value>
  region <i> / group <k>: 'output_address' must be non-negative
  region <i> / group <k>: output window [0x<address>, 0x<address>+<N>) exceeds the 32-bit address space
  config declares <n> spans, over the 4096-span ceiling
  a CRC Designer template is not a CRC config - it has no regions or groups
required field    polynomial, init, reverse, final_xor; each region's start, end,
                  output_address; each group's regions, output_address; each group
                  span's start, end.
number field      polynomial, init, final_xor; each region's start, end,
                  output_address; each group's output_address; each group span's
                  start, end. (output_bytes keeps its own rule text.)
<name>            In R-CRC-CONFIG-001.10 and .11: the field's key as the config writes
                  it (start), without its region or group.
<value>           In R-CRC-CONFIG-001.11: the field's value as JSON text: a string in
                  double quotes ("zz"), true, false, null, a fraction (1.5), a list or
                  an object as JSON. Clipped: a JSON text longer than 64 characters is
                  its first 64 characters followed by … (U+2026); a shorter one is
                  given whole.
Designer template shape  A JSON object that has the key algorithm and does not have
                  the key polynomial (the template file of CTX-DESIGNER has this shape).
nesting too deep  A config text whose arrays or objects nest deeper than the JSON
                  reader can follow.
```

#### CTX-CRCRESULT · What the result area shows (S13.4, S13.5)

```text
check result      status: ok   or   status: error
                  CRC: <n> region(s): <m> matched, <k> mismatched, <j> no-stored-value
                  the notes, in this order: coverage notes, truncation notes, overlap
                  notes, the empty-target note
                  one region line per target, in target order
region line       region @ 0x<output address, 8 digits>: computed <field hex of the
                  CRC>, stored <stored> -> <verdict>
  <stored>        the field hex of the stored value, or (absent)
  <verdict>       MATCH · MISMATCH · no stored value
write result      verified   status: ok
                             wrote <path> (verified)
                             one write line per target
                  mismatch   VERIFY MISMATCH - the written image did not verify:
                             wrote <path> but it did not verify (verify status: mismatch)
                             one write line per target
                  failed     WRITE FAILED - no file was written:
                             <finding>
                             one region line per target (the check's verdicts)
write line        region @ 0x<output address, 8 digits>: wrote <field hex of the field
                  value> (<N> LE bytes)
CRC file          <work area>/crc/<stem of the primary>-crc.s19, or its numbered name
                  (S5 CTX-WORKAREA).
```

#### CTX-DESIGNER · The CRC Designer (S13.6 … S13.9)

```text
CRC Designer      Rail screen (S6: key 0). Header "CRC Designer" with the ? chip and the
                  📂 Open templates/ chip (S5, S7). Then, from the top:
  help line       CRC Designer (preview-only): pick a preset or edit the parameters;
                  presets are read-only starting points.
  top row         the coverage window (two thirds of the width) · the Warnings group
  bench           three columns:
                    1  Algorithm: Preset · Width (bits) · Polynomial · Init ·
                       Reflection  in [toggle]  out [toggle] · XOR out · Check ·
                       Self-test  123456789  <verdict>
                    2  Coverage · preview-only: Ranges · Intra gap · Join gaps ·
                       Pad byte · On conflict · the coverage preview;
                       Store placement: Address · Bytes · Store endianness
                    3  Custom test vector: Mode · Vector · CRC;
                       Template: Name · Aliases;
                       Load / Save: Load path · Save · Load · the Load / Save status
  JSON strip      Full width, below the bench: the template file of the form.
narrow            While the terminal is narrow (S6), the top row and the three columns
                  stack one under the other.
result surfaces   The self-test verdict, the custom-vector CRC, the JSON strip, the
                  Warnings, the coverage preview and the coverage window.
verdict           ✓ MATCH (green) · ✗ MISMATCH (red) · ○ NO-EXPECTED (grey); S3 palette.
fields            Width: decimal. Polynomial, Init, XOR out, Check, Address, Pad byte:
                  hexadecimal, 0x optional; empty reads as 0, except Check (empty = no
                  expected value) and Pad byte (empty = 0xFF).
shown CRC         0x and uppercase hexadecimal, 2 digits per byte of ceil(width / 8)
                  bytes (coverage values: per byte of Bytes).
coverage target   Ranges: "start-end, start-end, …", hexadecimal spans in declared
                  order, with:
  Intra gap       skip: absent bytes inside a range are left out
                  fill: they read as the pad byte
  Join gaps       concat: the ranges follow one another
                  fill: the addresses between two ranges read as the pad byte
  On conflict     abort · warn · ignore: what to do on a gap conflict
  Store placement the preview's stored field: Address, Bytes (1 to 8), Store
                  endianness (little or big)
  coverage rules  the span rules of CTX-CRCCONFIG; pad byte 0x00 … 0xFF; Bytes 1 … 8
gap conflict      A present byte in a space Join gaps fills, whose value differs from
                  the pad byte.
concat CRC        The coverage target's CRC with Join gaps = concat.
fill CRC          The coverage target's CRC with Join gaps = fill.
coverage window   Line 1: one bar of block glyphs, ranges in the accent colour and gaps
                  in grey (concat) or pale yellow (fill), scaled so the whole target
                  takes at most about 48 glyphs.
                  Line 2: concat <concat CRC>   fill <fill CRC>
                  Line 3: store <stored-field bytes of the active CRC, hex pairs>
template          A CRC Designer algorithm with a name and aliases.
template file     <clean name (S11 CTX-SAVE)>.crc.json:
                  {"schema_version": 1, "name", "aliases": [...], "operation": "crc",
                   "algorithm": {"width", "poly", "init", "refin", "refout", "xorout",
                   "check" (or null)}}; numbers as 0x hexadecimal strings.
template home     <project>/templates/ while a project is open; otherwise
                  .s19tool/templates/ (beside the work area, S5 CTX-WORKAREA).
template reasons  CRC template path could not be resolved: '<path>'
                  CRC template file is over the 268435456-byte read cap — not read
                  CRC template file could not be read: <reason>
                  CRC template is not valid JSON: <parser message>
                  CRC template top level must be a JSON object
                  CRC template is structurally invalid: <rule>
                    (rules: a non-empty name; width 8 to 64; refin and refout true or
                    false; every algorithm field present)
loaded image changes  The session's loaded image (S5 CTX-FILES) is set, replaced or
                  cleared (a load, a project load, an unload), or the system makes an
                  in-place write into it.
in-place write    One of three writes into the loaded image: a Patch Editor apply
                  (whether it ends with its `Apply: …` status or with a
                  `Patch Editor: <error>` status), a Patch Editor save-back (the operator
                  confirms Save patched image as, whatever its outcome), or a Save
                  project commit that writes the image. The loaded image is kept; its
                  bytes change. S2, S4, S9 and S17 use this term too.
recompute         One refresh of every result surface from the current form and the
                  loaded image.
text field        A one-line text field of the CRC Designer: Width, Polynomial, Init,
                  XOR out, Check, Name, Aliases, Address, Bytes, Ranges, Pad byte,
                  Vector, Load path.
toggle or dropdown  Reflection in, Reflection out, Preset, Intra gap, Join gaps, On
                  conflict, Store endianness, Mode.
displayed         The CRC Designer is displayed while it is the shown window (S6
                  CTX-SHELL; key 0); it is not displayed while another window is shown.
stale coverage    The loaded image changed while the CRC Designer was not displayed,
                  and no recompute has run since.
pending change    An operator edit of a text field, a change of the loaded image while
                  the CRC Designer is displayed, or the CRC Designer becoming displayed
                  while its coverage is stale, made after the system last recomputed.
quiet time        150 ms.
edit burst        Two or more operator edits of text fields, each less than the quiet
                  time after the one before, with no toggle or dropdown change, no
                  preset pick and no template load between them.
ascending address order  Of Ranges: each range starts at or after the end of the
                  range written before it (a range's end is exclusive).
coverage size     The byte count of the coverage's widest window: the sum of the range
                  sizes plus each gap from the end of one range to the start of the
                  range written after it, where that start lies above that end (the
                  window of Join gaps fill and Intra gap fill).
coverage cap      16777216 bytes (16 MiB).
demo image        The image of the shipped 10 MB demo case
                  (examples/case_08_release_demo/README.txt;
                  tools/synth/make_release_case.py, seed 20260001, size 10 MB): four
                  ranges, boot 0x00000000+0x10000, app 0x00040000+0x2C9FA0, cal
                  0x00800000+0x131FC0, config 0x00C00000+0x1000.
F-23 CRC scene    The demo image is loaded; the CRC Designer is shown with the form it
                  first shows (CRC-32/ISO-HDLC, Join gaps concat, Intra gap skip, Pad
                  byte 0xFF, On conflict abort); Ranges holds
                  0x00800000-0x00931FBF, 0x00C00000-0x00C00FFF; no change is pending.
F-23 template     A template file with CRC-16/MODBUS parameters, Check 0x4B37, Name
                  demo-modbus, Aliases "a, b". It differs from the first-shown form in
                  every algorithm field except Reflection in and Reflection out (on in
                  both).
```

---

### Requirements


#### S13.1 · The Operations dialog (CTX-OPS)

| Id | Form | Requirement |
|---|---|---|
| R-OPS-003.1 | When | When the operator presses `x` while a primary is loaded, the system shall open the Operations dialog. |
| R-OPS-003.2 | If | If no primary is loaded when the operator presses `x`, then the system shall show the status `Operations: no file loaded - load a file first.` |
| R-OPS-003.3 | If | If no primary is loaded when the operator presses `x`, then the system shall open no dialog. |
| R-OPS-002.1 | U | The system shall list in the operation list one row per operation of CTX-OPS. |
| R-OPS-003.4 | When | When the Operations dialog opens, the system shall select the first row of the operation list. |
| R-OPS-003.5 | While | While the crc row is selected, the system shall show the CRC controls of CTX-OPS. |
| R-OPS-003.6 | When | When a CRC check ends, the system shall show under the result text the hex view (S4) of the primary's image. |
| R-OPS-003.7 | U | The system shall keep the screen responsive while it runs a CRC check or a CRC write. |
| R-OPS-003.8 | If | If the operator presses Execute while a CRC check runs, then the system shall show only the result of the later press. |
| R-OPS-003.9 | If | If the operator confirms a CRC write while another CRC write runs, then the system shall show only the result of the later write. |
| R-OPS-003.11 | If | If a CRC check fails with an internal error, then the system shall show `CRC operation failed: <error type>: <message>` in the result area. |
| R-OPS-003.12 | If | If a CRC write fails with an internal error, then the system shall show `CRC write failed: <error type>: <message>` in the result area. |
| R-OPS-003.13 | U | The system shall show file-derived text in the Operations dialog as plain text, never as markup. |

#### S13.2 · Computing a CRC (CTX-CRC)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-ENGINE-001.1 | U | The system shall compute each CRC of the CRC operation by the parametric model of CTX-CRC, with width 32 and the parameters of the CRC config. |
| R-CRC-ENGINE-002.1 | U | The system shall give, for the parameters of each 32-bit algorithm of CTX-CRC, that algorithm's check value as the CRC of "123456789". |
| R-CRC-ENGINE-002.2 | U | The system shall give in the CRC operation, for each polynomial, init, final XOR and reverse, the CRC that the CRC Designer gives for width 32, that polynomial, init and final XOR as xorout, and refin and refout equal to reverse. |
| R-CRC-ENGINE-001.2 | U | The system shall take into the CRC input of a span only the span's present bytes. |
| R-CRC-ENGINE-001.3 | U | The system shall take the present bytes of a span in ascending address order. |
| R-CRC-ENGINE-001.4 | U | The system shall add no byte to the CRC input for an absent byte. |
| R-CRC-ENGINE-001.5 | U | The system shall compute one CRC per target over the CRC inputs of its spans in declared order, without restarting between spans. |
| R-CRC-GROUP-001.1 | U | The system shall take a span into a group's CRC input once for each time the group declares it. |
| R-CRC-CONTRACT-001.1 | When | When the system checks CRCs, the system shall leave every byte of the loaded image unchanged. |
| R-CRC-CONTRACT-001.2 | When | When the system writes CRCs, the system shall leave every byte of the loaded image unchanged. |

#### S13.3 · The CRC config (CTX-CRCCONFIG)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-CONFIG-001.1 | When | When the Operations dialog opens, the system shall fill the config editor with the example config of CTX-CRCCONFIG. |
| R-CRC-CONFIGLOAD-001.1 | When | When the operator presses Load config with a path in the config path box, the system shall replace the config editor's text with the text of the file. |
| R-CRC-CONFIGLOAD-001.2 | When | When the system has loaded a config file into the editor, the system shall show `Loaded CRC config from <path as typed>` in the result area. |
| R-CRC-CONFIGLOAD-001.3 | When | When the operator presses Load config, the system shall run no CRC check. |
| R-CRC-CONFIGLOAD-001.4 | U | The system shall find the config file the way S5.3 finds a path input. |
| R-CRC-CONFIGLOAD-001.5 | If | If the config path box is empty when the operator presses Load config, then the system shall show `CRC config load: enter a config file path first.` in the result area. |
| R-CRC-CONFIGLOAD-001.6 | If | If no file matches the config path, then the system shall show the load error text with the reason `CRC config path could not be resolved: '<path>'`. |
| R-CRC-CONFIGLOAD-001.7 | If | If the config file is larger than the read limit, then the system shall show the load error text with the reason `CRC config file is <n> bytes, over the 268435456-byte read cap — the file was not read`. |
| R-CRC-CONFIGLOAD-001.8 | If | If the config file is larger than the read limit, then the system shall read none of it. |
| R-CRC-CONFIGLOAD-001.9 | If | If the config file cannot be read, then the system shall show the load error text with the reason `CRC config file could not be read: <reason>`. |
| R-CRC-CONFIGLOAD-001.10 | If | If the config file cannot be loaded, then the system shall leave the config editor's text unchanged. |
| R-CRC-CONFIG-001.2 | When | When the operator presses Execute, the system shall read the CRC config from the config editor's text. |
| R-CRC-CONFIG-001.3 | U | The system shall read a number given as a JSON string as hexadecimal, with or without `0x`. |
| R-CRC-WIDTH-001.1 | U | The system shall give each region a field width of 4. |
| R-CRC-WIDTH-001.2 | U | The system shall give each group the field width its `output_bytes` names, or 4 when `output_bytes` is left out. |
| R-CRC-CONFIG-001.4 | If | If the config editor's text is not a valid CRC config when the operator presses Execute, then the system shall show the config error text of CTX-OPS with one reason. |
| R-CRC-CONFIG-001.5 | If | If the config editor's text is not a valid CRC config when the operator presses Execute, then the system shall run no CRC check. |
| R-CRC-CONFIG-001.6 | If | If the config editor's text is not a valid CRC config when the operator presses Execute, then the system shall show no hex view in the result area. |
| R-CRC-CONFIG-001.7 | If | If the config text is not JSON, then the system shall give the reason `CRC config is not valid JSON: <parser message>`. |
| R-CRC-CONFIG-001.8 | If | If the top level of the config text is not a JSON object, then the system shall give the reason `CRC config top level must be a JSON object`. |
| R-CRC-CONFIG-001.9 | If | If the CRC config breaks a rule of CTX-CRCCONFIG, then the system shall give the reason `CRC config is structurally invalid: <rule text>` with that rule's text. |
| R-CRC-CONFIG-001.10 | If | If a required field is missing, then the system shall give the reason `CRC config is structurally invalid: field '<name>' is missing`. |
| R-CRC-CONFIG-001.11 | If | If a number field holds something other than a number of CTX-CRCCONFIG, then the system shall give the reason `CRC config is structurally invalid: field '<name>' is not a number: <value>`. |
| R-CRC-CONFIG-001.12 | If | If the CRC config breaks more than one rule, then the system shall give the reason of the first rule it finds only. |
| R-CRC-CONFIG-001.13 | If | If a region breaks a span rule of CTX-CRCCONFIG, then the system shall reject the config with that rule's text. |
| R-CRC-CONFIG-001.14 | If | If polynomial, init or final_xor is outside the parameter range, then the system shall give the reason `CRC config is structurally invalid: field '<name>' must be 0x0..0xFFFFFFFF`. |
| R-CRC-CONFIG-001.15 | If | If the config declares more spans than the span limit, then the system shall give the reason `CRC config is structurally invalid: config declares <n> spans, over the 4096-span ceiling`. |
| R-CRC-CONFIG-001.16 | If | If the config text is a JSON object of the Designer template shape, then the system shall give the reason `CRC config is structurally invalid: a CRC Designer template is not a CRC config - it has no regions or groups`. |
| R-CRC-CONFIG-001.17 | If | If the config text nests too deep, then the system shall give the reason `CRC config is not valid JSON: nesting too deep`. |

#### S13.4 · The CRC check (CTX-CRCRESULT)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-CHECK-001.1 | When | When the operator presses Execute with a valid CRC config, the system shall compute one CRC per target, in target order. |
| R-CRC-CHECK-001.2 | If | If a byte of a target's stored field is absent, then the system shall give the target the verdict `no stored value`. |
| R-CRC-CHECK-001.3 | When | When a target's stored value equals its field value, the system shall give the target the verdict `MATCH`. |
| R-CRC-CHECK-001.4 | If | If a target's stored value differs from its field value, then the system shall give the target the verdict `MISMATCH`. |
| R-CRC-CHECK-001.5 | When | When a CRC check ends, the system shall show the check result of CTX-CRCRESULT in the result area. |
| R-CRC-CHECK-001.6 | When | When a CRC check ends, the system shall show each region line with the field hex of the CRC and of the stored value. |
| R-CRC-WIDTH-001.3 | If | If a target's field width is less than 4, then the system shall add the note `CRC target at 0x<output address, 8 digits>: output bytes <N> truncates the 32-bit CRC to the low byte(s) — weakened error detection`. |
| R-CRC-GROUP-001.2 | If | If a target's stored field overlaps one of its own spans, then the system shall add the note `CRC target at 0x<output address, 8 digits>: output window overlaps one of its own input spans — a write invalidates the just-computed CRC`. |
| R-CRC-GROUP-001.3 | If | If a target's stored field overlaps a span of another target, then the system shall add for each such target the note `CRC target at 0x<output address, 8 digits>: output window overlaps another target's input span — that target's stored-vs-computed comparison becomes flash-order-dependent`. |
| R-CRC-WRITE-001.1 | When | When the Operations dialog opens, the system shall disable Write CRC. |
| R-CRC-WRITE-001.2 | When | When a CRC check ends with status `ok`, the system shall enable Write CRC. |
| R-CRC-WRITE-001.3 | If | If a CRC check ends with status `error`, then the system shall disable Write CRC. |
| R-CRC-WRITE-001.4 | If | If the config is invalid when the operator presses Execute, then the system shall disable Write CRC. |

#### S13.4b · Coverage of a target (from S0 HLR-159 / LLR-159.1)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-CHECK-002.1 | If | If a region's span holds some of its bytes but not all, then the system shall add the note `CRC region 0x<start>-0x<end>: <n> absent byte(s) - the CRC covers present bytes only`. |
| R-CRC-CHECK-002.2 | If | If a group's spans hold some of their bytes but not all, then the system shall add the note `CRC group <k>: <n> absent byte(s) in declared span(s) <spans> — the CRC covers present bytes only`, <spans> being each span with an absent byte as `[0x<start>, 0x<end>)`, comma-separated. |
| R-CRC-CHECK-002.3 | If | If a target's spans hold no present byte, then the system shall end the check with status `error`. |
| R-CRC-CHECK-002.4 | If | If a target's spans hold no present byte, then the system shall add as last note `CRC region 0x<start>-0x<end> holds 0 image bytes - nothing written`, with the first span of the first such target. |

#### S13.5 · The CRC write (CTX-CRCRESULT; from S0 LLR-155.8)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-WRITE-001.5 | When | When the operator presses Write CRC, the system shall open the CRC write confirmation of CTX-OPS. |
| R-CRC-RECWIDTH-001.1 | When | When the CRC write confirmation opens, the system shall set the record width to 32. |
| R-CRC-RECWIDTH-001.2 | When | When the operator presses the Width button, the system shall switch the record width between 32 and 16. |
| R-CRC-RECWIDTH-001.3 | When | When the record width changes, the system shall show the button label `Width: <record width> bytes/line`. |
| R-CRC-WRITE-001.6 | When | When the operator presses Cancel in the CRC write confirmation, the system shall write no file. |
| R-CRC-WRITE-001.7 | When | When the operator presses Confirm, the system shall read the CRC config from the config editor's text again. |
| R-CRC-WRITE-001.8 | If | If the config editor's text is not a valid CRC config when the operator presses Confirm, then the system shall show `CRC config error - nothing was written:` with the reason on the next line. |
| R-CRC-WRITE-001.9 | If | If the config editor's text is not a valid CRC config when the operator presses Confirm, then the system shall write no file. |
| R-CRC-WRITE-001.10 | When | When the operator confirms with a valid CRC config, the system shall compute the targets' CRCs again over the primary's image. |
| R-CRC-WRITE-001.11 | If | If a target's spans hold no present byte when the operator confirms, then the system shall write no file. |
| R-CRC-WRITE-001.12 | When | When the system writes CRCs, the system shall put each target's field value into its stored field in a copy of the primary's image. |
| R-CRC-WRITE-001.13 | If | If a stored field's addresses are outside every range of the image, then the system shall add them to the ranges of the copy. |
| R-CRC-WRITE-001.14 | When | When the system writes CRCs, the system shall write the copy as an S19 file (S8.7) under the CRC file name of CTX-CRCRESULT. |
| R-CRC-RECWIDTH-001.4 | When | When the system writes a CRC file, the system shall put at most the record width in data bytes in each data record. |
| R-CRC-WRITE-001.15 | If | If `crc/` holds a file with the same content under the CRC file's name or a numbered name, then the system shall use that file and write nothing. |
| R-CRC-WRITE-001.16 | If | If the CRC file's name is taken in `crc/` by a different content, then the system shall write under the lowest free numbered name. |
| R-CRC-WRITE-001.17 | When | When the system writes a CRC file of a primary whose S0 record has data, the system shall use that data as header data. |
| R-CRC-WRITE-001.18 | When | When the system writes a CRC file of a primary that has a terminator, the system shall write the address of the primary's terminator in the terminator. |
| R-CRC-WRITE-001.19 | When | When the system has written a CRC file, the system shall verify it against the copy as S8.8 says. |
| R-CRC-WRITE-001.20 | When | When the verify marks the CRC file verified, the system shall show the write result `verified` of CTX-CRCRESULT. |
| R-CRC-WRITE-001.21 | If | If the verify marks the CRC file mismatch, then the system shall show the write result `mismatch` of CTX-CRCRESULT. |
| R-CRC-WRITE-001.22 | If | If the system cannot place the CRC file, then the system shall show the write result `failed` with the finding `CRC write failed — no file was written: <error type>: <message>`. |
| R-CRC-WRITE-001.23 | If | If a target's spans hold no present byte when the operator confirms, then the system shall show the write result `failed` with the finding `CRC region 0x<start>-0x<end> holds 0 image bytes - nothing written`. |
| R-CRC-WRITE-001.24 | When | When the system shows a write line, the system shall show in it the field hex of the field value written. |
| R-CRC-WRITE-001.25 | When | When the system has written a CRC file, the system shall show under the result text the hex view of the copy. |
| R-CRC-WRITE-001.26 | If | If no CRC file is written, then the system shall keep the hex view of the check. |

#### S13.6 · The CRC Designer: algorithm and self-test (CTX-CRC, CTX-DESIGNER; from S0 LLR-122.4)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-PRESET-001.1 | U | The system shall offer as presets the first seven algorithms of CTX-CRC, in that order. |
| R-CRC-PRESET-001.2 | When | When the CRC Designer is first shown, the system shall fill the algorithm fields with CRC-32/ISO-HDLC. |
| R-CRC-PRESET-001.3 | When | When the operator picks a preset, the system shall fill the algorithm fields with the preset's parameters. |
| R-CRC-PRESET-001.4 | When | When the operator picks a preset, the system shall fill Name with the preset's name. |
| R-CRC-PRESET-001.5 | When | When the operator picks a preset, the system shall empty Aliases. |
| R-CRC-PRESET-001.6 | When | When the operator picks a preset, the system shall set Bytes to ceil(width / 8) of the preset. |
| R-CRC-PRESET-001.7 | When | When the operator picks a preset, the system shall keep Address and Store endianness as they are. |
| R-CRC-PRESET-001.8 | When | When the operator edits a field filled from a preset, the system shall leave the preset unchanged. |
| R-CRC-DESIGNER-001.1 | U | The system shall compute every CRC of the CRC Designer by the parametric model of CTX-CRC. |
| R-CRC-DESIGNER-001.2.1 | When | When the operator changes a toggle or a dropdown of the CRC Designer, the system shall recompute every result surface of CTX-DESIGNER. |
| R-CRC-DESIGNER-001.2.2 | When | When the quiet time has passed since the last pending change, the system shall recompute every result surface of CTX-DESIGNER. |
| R-CRC-DESIGNER-002.1 | While | While Check holds the CRC of "123456789" under the form's algorithm, the system shall show the verdict `✓ MATCH`. |
| R-CRC-DESIGNER-002.2 | While | While Check holds another value, the system shall show the verdict `✗ MISMATCH`. |
| R-CRC-DESIGNER-002.3 | While | While Check is empty, the system shall show the verdict `○ NO-EXPECTED`. |
| R-CRC-DESIGNER-002.4 | If | If Width is outside 8 to 64, then the system shall show the verdict `⚠ Cannot compute: width <width> out of range [8, 64]`. |
| R-CRC-DESIGNER-002.5 | If | If an algorithm field does not hold a number, then the system shall show `Invalid parameters: <field> is not a number: <text>` in the self-test, the JSON strip, the coverage preview and the coverage window. |
| R-CRC-DESIGNER-003.1 | While | While Mode is `ascii`, the system shall show as custom-vector CRC the CRC of the UTF-8 bytes of Vector. |
| R-CRC-DESIGNER-003.2 | While | While Mode is `hex`, the system shall show as custom-vector CRC the CRC of the bytes the hexadecimal pairs of Vector give, whitespace left out. |
| R-CRC-DESIGNER-003.3 | If | If Mode is `hex` and Vector is not whole hexadecimal pairs, then the system shall show `Invalid vector: <reason>` as custom-vector CRC. |
| R-CRC-DESIGNER-004.1 | U | The system shall show in the JSON strip the template file of the current form. |
| R-CRC-DESIGNER-005.1 | If | If Bytes is less than ceil(width / 8), then the system shall show in Warnings `⚠ store width <Bytes> bytes < required <ceil(width / 8)> bytes (ceil(width/8)); the stored CRC will be truncated`. |
| R-CRC-DESIGNER-005.2 | If | If Intra gap or Join gaps is `fill` while Pad byte is empty, then the system shall show in Warnings `⚠ fill policy selected but pad_byte is unset; the filled bytes default to 0xFF — set an explicit pad byte`. |
| R-CRC-DESIGNER-005.3 | While | While no warning of the CRC Designer applies, the system shall show `✓ none` in Warnings. |

#### S13.7 · The CRC Designer: coverage preview (CTX-DESIGNER)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-PREVIEW-001.1 | If | If no image is loaded, then the system shall show `Load an image to preview coverage CRCs over real bytes.` in the coverage preview and the coverage window. |
| R-CRC-PREVIEW-001.2 | While | While an image is loaded, the system shall show in the coverage preview the three lines `Active policy: join=<Join gaps>`, `concat: <concat CRC>`, `fill: <fill CRC>`. |
| R-CRC-PREVIEW-001.3 | While | While an image is loaded, the system shall show the coverage window of CTX-DESIGNER. |
| R-CRC-PREVIEW-001.4 | If | If Join gaps is `fill` with a gap conflict while On conflict is `abort`, then the system shall show in the coverage preview `Preview refused (on_gap_conflict=abort): <n> present byte(s) at <first 8 addresses as 0x<address>, comma-separated> conflict with a filled gap; no CRC shown.` |
| R-CRC-PREVIEW-001.5 | If | If Join gaps is `fill` with a gap conflict while On conflict is `abort`, then the system shall show `store — refused (on_gap_conflict=abort)` as line 3 of the coverage window. |
| R-CRC-PREVIEW-001.6 | If | If Join gaps is `fill` with a gap conflict while On conflict is `warn`, then the system shall add `gap-safety: <n> present byte(s) at <addresses> in a filled gap differ from pad_byte 0x<pad byte> — proceeding (on_gap_conflict=warn)` to the coverage preview. |
| R-CRC-PREVIEW-001.7 | If | If Join gaps is `fill` with a gap conflict while On conflict is `ignore`, then the system shall show the coverage preview with no gap note. |
| R-CRC-PREVIEW-001.8 | If | If a coverage field breaks a coverage rule of CTX-DESIGNER, then the system shall show `Invalid coverage: <reason>` in the coverage preview and the coverage window. |
| R-CRC-PREVIEW-001.9 | U | The system shall change no byte of the loaded image from the CRC Designer. |
| R-CRC-PREVIEW-001.10 | U | The system shall write no image file from the CRC Designer. |
| R-CRC-PREVIEW-001.11 | If | If the coverage size exceeds the coverage cap, then the system shall show `Cannot preview: coverage exceeds 16777216 bytes` in the coverage preview and the coverage window. |
| R-CRC-PREVIEW-001.12 | If | If the Ranges are not in ascending address order, then the system shall draw line 1 of the coverage window with at most 48 glyphs per range or gap. |
| R-CRC-PREVIEW-001.13 | If | If computing a coverage CRC fails outside the refusal of R-CRC-PREVIEW-001.4, then the system shall show `Cannot preview: <reason>` in the coverage preview. |
| R-CRC-PREVIEW-001.14 | If | If computing a coverage CRC fails, then the system shall show `Cannot compute: <reason>` as line 2 of the coverage window. |
| R-CRC-PREVIEW-002.1 | When | When the loaded image changes while the CRC Designer is displayed, the system shall recompute every result surface of CTX-DESIGNER. |
| R-CRC-PREVIEW-002.2 | When | When the operator changes Join gaps from concat to fill in the F-23 CRC scene, the system shall show the recomputed coverage window within 3 seconds. |
| R-CRC-PREVIEW-002.3 | When | When the operator loads the F-23 template in the F-23 CRC scene, the system shall show the recomputed coverage window within 3 seconds. |
| R-CRC-PREVIEW-002.4 | When | When the quiet time has passed since the operator's last edit of Ranges in the F-23 CRC scene, the system shall show the recomputed coverage window within 3 seconds. |
| R-CRC-PREVIEW-002.5 | When | When the CRC Designer becomes displayed while its coverage is stale, the system shall recompute every result surface of CTX-DESIGNER. |

#### S13.8 · The CRC Designer: templates (CTX-DESIGNER; from S0 LLR-122.4 and HLR-139)

| Id | Form | Requirement |
|---|---|---|
| R-CRC-TEMPLATE-001.1 | When | When the operator presses Save, the system shall write the template file of the form to `<template home>/<clean name>.crc.json`. |
| R-CRC-TEMPLATE-001.2 | When | When the system has saved a template, the system shall show `Saved template to <file name>` in the Load / Save status. |
| R-CRC-TEMPLATE-001.3 | When | When the operator saves a template whose file name exists in the template home, the system shall replace that file. |
| R-CRC-TEMPLATE-001.4 | If | If Check holds a value other than the CRC of "123456789" when the operator presses Save, then the system shall show `Saved <file name> with warning: check does not match the computed CRC of 123456789 (saved anyway)`. |
| R-CRC-TEMPLATE-001.5 | If | If the clean name of Name is empty when the operator presses Save, then the system shall show `Cannot save: template name is empty after sanitization; nothing written.` |
| R-CRC-TEMPLATE-001.6 | If | If the clean name of Name is empty when the operator presses Save, then the system shall write no file. |
| R-CRC-TEMPLATE-001.7 | If | If the clean name of Name is a device name (S11 CTX-SAVE) when the operator presses Save, then the system shall show `Cannot save: <clean name> is a reserved device name; nothing written.` |
| R-CRC-TEMPLATE-001.8 | If | If an algorithm field does not hold a number when the operator presses Save, then the system shall show `Cannot save: invalid parameters: <field> is not a number: <text>`. |
| R-CRC-TEMPLATE-001.9 | If | If the template file cannot be written, then the system shall show `Cannot save: <reason>`. |
| R-CRC-TEMPLATE-001.10 | When | When the operator presses Load with a path in Load path, the system shall fill the algorithm fields, Name and Aliases from the template file. |
| R-CRC-TEMPLATE-001.11 | When | When the system has loaded a template, the system shall show `Loaded template from file.` in the Load / Save status. |
| R-CRC-TEMPLATE-001.12 | When | When the system has loaded a template, the system shall record its file as the used template (S11 CTX-SAVE). |
| R-CRC-TEMPLATE-001.13 | U | The system shall find the template file the way S5.3 finds a path input. |
| R-CRC-TEMPLATE-001.14 | If | If Load path is empty when the operator presses Load, then the system shall show `Cannot load: enter a template path.` |
| R-CRC-TEMPLATE-001.15 | If | If the template file cannot be read, then the system shall show `Load failed: <reason>` with the first template reason of CTX-DESIGNER. |
| R-CRC-TEMPLATE-001.16 | If | If the template file cannot be read, then the system shall leave the form unchanged. |
| R-CRC-TEMPLATE-001.17 | When | When the operator presses the 📂 Open templates/ chip, the system shall open the template home in the system's file manager. |

#### S13.9 · The CRC Designer: layout and text (CTX-DESIGNER)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-100.1 | U | The system shall lay out the CRC Designer as CTX-DESIGNER shows. |
| R-TUI-100.2 | U | The system shall show the two Reflection toggles on one row, each after its own label `in` or `out`. |
| R-TUI-100.3 | U | The system shall show the Self-test row directly below Check. |
| R-TUI-100.4 | U | The system shall place no toggle of the CRC Designer directly below another toggle. |
| R-TUI-100.5 | While | While the terminal is narrow, the system shall stack the top row and the three bench columns one under the other. |
| R-CRC-DESIGNER-006.1 | U | The system shall show file-derived text in the CRC Designer as plain text, never as markup. |
| R-CRC-DESIGNER-007.1 | When | When the operator makes an edit burst, the system shall recompute every result surface once. |
| R-CRC-DESIGNER-007.2 | When | When the operator loads a template, the system shall recompute every result surface once. |
| R-CRC-DESIGNER-007.3 | When | When the operator picks a preset, the system shall recompute every result surface once. |



<a id="s14"></a>

## S14 · A↔B compare & diff reports

### Context notes (informative)

#### CTX-COMPARE · Two images, runs, usage (S14.1 … S14.3)

```text
image A, image B  The two images the operator compares.
source            An open-project variant (S11 CTX-PROJECT), or an external path the
                  operator types, resolved as S5 resolves a path input (S5 S5.3).
same file         Both sides name the same variant, or the same typed text, or two
                  external paths that resolve to one file.
run               A maximal run of consecutive addresses that share one kind.
kind              changed   mapped in both images, the bytes differ
                  only A    mapped in image A only (report: "only in A")
                  only B    mapped in image B only (report: "only in B")
                  An address mapped in both with equal bytes is in no run.
run range         Today: 0x<start>-0x<end>, <end> one past the last byte (D14-16).
statistics        Per kind: the number of runs and the number of bytes.
label             A variant's id, or an external file's name.
artifact usage    Per image and per artifact (the loaded A2L, the loaded MAC):
                    absent   no such file is loaded
                    used     at least one of its addresses lies in the image's ranges
                    unused   loaded; none of its addresses lies in the image's ranges
                  A2L address: a tag with an integer address. MAC address: a record
                  with an integer address.
usage summary     both · one (a2l) · one (mac) · none (by the "used" statuses).
load failure      A side whose file is not empty but whose image has no byte.
```

#### CTX-DIFFSCREEN · The A2B Diff screen (S14.4 … S14.6)

```text
A2B Diff        Rail window (S6: position 8, key 7). Title "A2B Diff", then rows:
  row A         "A:", the A variant list, the "external path A" box
  row B         "B:", the B variant list, the "external path B" box
  check row     "Check spec:" and the check-spec list (S14.6)
  action row    Compare, Report, the box "report destination dir (no-project only)"
  status        One line, shown in full. At start: "Select two images and press Compare."
  run list      "Runs: <n>", "A artifacts: <summary>", "B artifacts: <summary>",
                "Keys: Up/Down move the selection", then one run row per shown run,
                then the cap line when runs were left out.
  windows       The image A window above the image B window.
  notice        Replaces the run list and the windows in the notice regime.
variant list    The open project's variant ids in variant order (S11), then
                "(external path below)"; with no open project, only the latter.
run row         <index, 3 wide> 0x<start, 8 hex>-0x<end, 8 hex> <changed|only A|only B>,
                coloured by kind.
display caps    At most 128 runs; runs are added while their bytes total at most
                2,097,152; the first run is always shown.
cap line        (showing <k> of <n> runs — full report is complete)
window          "Image A — Run #<i> 0x<start>-0x<end> <kind>" (B alike), then hex rows
                (S4 row format) from the 16-aligned address at or below start − 16 up
                to end + 16, grown to the window's height with the run centred; no
                address below 0.
page            The rows one window height shows; ] and [ move both windows a page.
regime          By terminal size, W columns × H rows:
  notice        W < 94 or H < 29
  wide          W ≥ 139 and H ≥ 29: the run list (26 columns) beside the windows
  narrow        94 ≤ W < 139 and H ≥ 29: the windows take the full width; the run
                list is an overlay 32 columns wide, hidden until f
notice text     "The A2B diff result windows need a larger terminal." then, one per
                failed axis, "  width <W> - needs at least 94 columns" and
                "  height <H> - needs at least 29 rows".
compare status  Compared <label A> vs <label B>: <n> runs.
                Compare refused: <reason>[; <reason>]
                Compare failed: <label>[, <label>] loaded no image (file has content
                but no valid records).
```

#### CTX-DIFFREPORT · The diff report (S14.7 … S14.8)

```text
diff report     A Markdown file and an HTML file with the same content, written together.
file name       <ts>-diff-report.md and <ts>-diff-report.html; <ts> = UTC time as
                YYYYMMDDTHHMMSSZ. If the name exists: <ts>-<NN>-diff-report.md,
                NN = 01 … 99, the first free one.
destination     With an open project: <project>/reports/. With none: the folder typed
                in the report destination box.
sections        In this order:
  header        "# Diff report" (the before/after report: CTX-BEFOREAFTER title);
                "Generated (UTC)"; "Tool version"; per image: label,
                [source kind and variant id], path, parse-errors=<n>; per image:
                "artifacts: summary=<s>; a2l=<status> (<covered>/<total>); mac=…"
  Statistics    Classification · Runs · Bytes, one row per kind.
  Runs          Start · End · Length · Classification · Symbols, one row per run; or
                "No differing runs - the images are identical."
  Hex windows   Each run ± 64 bytes; windows 5 rows (80 bytes) or less apart merge.
                Per window: "### Run <range> (<kind>)" ("Runs …, …" when merged); a
                diff block (A rows as "-" lines, B rows as "+" lines) when a member
                is changed; then the A window and the B window. "No differing runs
                to dump." when there is no run.
  Flow change attribution   S14.8, only for a flow-written image B.
  Checks        S14.6, only with a check spec loaded.
symbols         The names of the loaded A2L tags and MAC records whose address lies in
                the run, comma-separated; "-" when none.
HTML form       One page: inline style only, no script, no external resource; every
                embedded value HTML-escaped; run kinds in three colours; A and B side
                by side with the changed bytes highlighted.
report status   Diff report written: <md path>  |  <html path>
                Report refused: <reason>
                Diff report failed: <error type>: <message>
                HTML report refused: <reason>
diff report progress line  The progress line (S6) of a diff report: label
                `Writing the diff report`; steps 1 `Write Markdown`, 2 `Write HTML`.
label field     In either file of a diff report: an image label and a variant id in the
                header's image lines; each symbol name in the Runs table, the
                Change-entry linkage table and the Flow change attribution section;
                each change-document reference in the Flow change attribution section;
                the filter file name in the "## Report filter applied" block.
path field      In either file of a diff report: the image path in each header image
                line (path=…), and the original image, saved patched image and change
                document paths of the "## Before/after provenance" section.
refusal message The message of a refusal line in the Flow change attribution section:
                an issue message of the change document.
visible text    The value after S12 CTX-RPT-TEXT steps 1 and 2: each tab, CR and LF
                becomes one space, and each character of Unicode category Cc, Cf, Cs,
                Zl or Zp becomes U+FFFD (this covers C0, DEL, C1, the bidi controls,
                U+2028 and lone surrogates).
file write      The staging name of a report file: <name>.<16 random hex digits>.part
                in the destination folder.
```

#### CTX-BEFOREAFTER · The before/after report (S14.9)

```text
before/after    A diff report (CTX-DIFFREPORT) of the loaded image's file (before, A)
report          against the saved patched file of the last save-back (after, B), with
                the stem before-after-report: <ts>-before-after-report.md / .html in
                <project>/reports/.
extra sections  After the header:
  provenance    "## Before/after provenance": original image (before), saved patched
                image (after), applied (UTC), change document or "(in-memory document)".
  linkage       "## Change-entry linkage": # · Type · Start · End · Disposition ·
                Linkage · Symbol · Before · After, one row per entry of the last apply;
                "No entries." when there is none.
bytes cell      "<hex bytes> |<ASCII>|"; "(none - created into hole)" when the entry had
                no prior bytes; "-" for no bytes.
  <hex bytes>   Two uppercase hex digits per byte, separated by one space.
  <ASCII>       One character per byte: the byte itself for 0x20 … 0x7E, "." for any
                other byte.
offer           A notification titled "Before/after report".
status          Before/after report written: <md path> | <html path>
                Before/after report refused: <reason>
                Before/after report failed: <error type>: <message>
before/after progress line  The progress line (S6) of a before/after report: label
                `Writing the before/after report`; one step, `Compose the report`.
title           "# Before/after report" (Markdown line 1); "Before/after report" as the
                HTML <title> and first <h1>. Every other part of the header is
                CTX-DIFFREPORT's.
filter block    With a filter selection (S12 CTX-RPT-FILTER), right after the title:
                "## Report filter applied", a blank line,
                "- Filter file: <filter file name>" (report-safe text, S12 CTX-RPT-TEXT),
                "- Linkage entries: shown <s> of <t> (hidden <h>)",
                "- Runs: shown <s> of <t> (hidden <h>)",
                "- Note: windows seeded by matched runs may include excluded addresses
                as merged context.", a blank line. Every other section in full.
                HTML: an <h2> "Report filter applied" right after the first <h1>, then a <ul>
                with one <li> per line above (same texts, escaped).
```

---

### Requirements


#### S14.1 · Classifying two images (CTX-COMPARE)

| Id | Form | Requirement |
|---|---|---|
| R-CMP-001.1 | U | The system shall give every address mapped in either image exactly one kind of CTX-COMPARE or none. |
| R-CMP-001.2 | U | The system shall put no address that both images map with equal bytes into a run. |
| R-CMP-001.3 | U | The system shall join consecutive addresses of the same kind into one run. |
| R-CMP-001.4 | U | The system shall start a new run where the kind changes. |
| R-CMP-001.5 | U | The system shall list the runs in ascending start address. |
| R-CMP-001.6 | U | The system shall count, per kind, the runs and the bytes of its runs. |
| R-CMP-001.7 | When | When the system compares two images of 819,200 mapped bytes each (200 ranges of 4,096 bytes), the system shall classify them within 2.0 s. |

#### S14.2 · Sources, refusals and load failures (CTX-COMPARE)

| Id | Form | Requirement |
|---|---|---|
| R-CMP-002.1 | When | When the operator presses Compare, the system shall read both images from their files, not from the image loaded in the session. |
| R-CMP-002.2 | When | When a side names an open-project variant, the system shall read that variant's file. |
| R-CMP-002.3 | When | When a side names an external path, the system shall resolve it as S5 resolves a path input. |
| R-CMP-002.4 | When | When the system reads an external image whose name ends in `.hex` or `.ihex`, ignoring case, the system shall parse it as Intel HEX. |
| R-CMP-002.5 | When | When the system reads an external image whose name has any other ending, the system shall parse it as S19. |
| R-CMP-002.6 | If | If both sides name the same file, then the system shall refuse the compare with the status `Compare refused: both sides are the same file.` |
| R-CMP-002.7 | If | If no project is open and a side names a variant, then the system shall refuse the compare with the reason `No active project: cannot resolve variant '<id>'.` |
| R-CMP-002.8 | If | If a side names a variant that the open project does not have, then the system shall refuse the compare with the reason `Unknown project variant '<id>'.` |
| R-CMP-002.9 | If | If an external path names no file, then the system shall refuse the compare with the reason `Could not resolve external image path: <typed path>`. |
| R-CMP-002.10 | If | If reading an image raises an error, then the system shall refuse the compare with the reason `<error type>: <message>`. |
| R-CMP-002.11 | If | If both sides are refused, then the system shall show both reasons in one status, separated by `; `. |
| R-DIFF-LOADFAIL-001.1 | If | If a side is a load failure, then the system shall show the status `Compare failed: <label> loaded no image (file has content but no valid records).` |
| R-DIFF-LOADFAIL-001.2 | If | If both sides are load failures, then the system shall name both labels in that status, separated by `, `. |
| R-DIFF-LOADFAIL-001.3 | When | When a side's image has at least one byte, the system shall not report that side as a load failure. |
| R-CMP-002.12 | When | When a compare succeeds, the system shall show the status `Compared <label A> vs <label B>: <n> runs.` |
| R-DIFF-LOADFAIL-001.4 | U | The system shall show the A2B Diff status as plain text, never as markup. |

#### S14.3 · Artifact usage (CTX-COMPARE)

| Id | Form | Requirement |
|---|---|---|
| R-CMP-003.1 | When | When a compare succeeds, the system shall compute each image's artifact usage against the loaded A2L and the loaded MAC. |
| R-CMP-003.2 | If | If no A2L or no MAC is loaded, then the system shall give that artifact the status absent. |
| R-CMP-003.3 | U | The system shall compute the runs without regard to the artifact usage. |
| R-CMP-003.4 | When | When a compare succeeds, the system shall show each image's usage summary in the run list. |

#### S14.4 · The A2B Diff screen: selection, run list, windows (CTX-DIFFSCREEN)

| Id | Form | Requirement |
|---|---|---|
| R-CMP-006.1 | When | When the A2B Diff is shown, the system shall fill both variant lists of CTX-DIFFSCREEN. |
| R-CMP-006.2 | When | When the A2B Diff is shown, the system shall select the first entry of each variant list. |
| R-CMP-006.3 | When | When a side's variant list shows `(external path below)`, the system shall take that side from its external path box. |
| R-CMP-006.4 | U | The system shall show the variant ids in the variant lists as plain text, never as markup. |
| R-CMP-006.5 | When | When a compare succeeds, the system shall show the run list of CTX-DIFFSCREEN. |
| R-CMP-006.6 | If | If a compare has more runs than the display caps allow, then the system shall show the capped runs and the cap line. |
| R-CMP-006.7 | U | The system shall apply the display caps to the screen only, never to the report. |
| R-CMP-006.8 | When | When a compare with at least one run succeeds, the system shall select its first run. |
| R-DIFF-SCR.1 | When | When the operator moves the selection in the run list, the system shall show the selected run in both windows from its first page. |
| R-DIFF-SCR.2 | U | The system shall let Up and Down reach every shown run and no header line of the run list. |
| R-DIFF-SCR.21 | U | The system shall let a mouse click reach every shown run and no header line of the run list. |
| R-DIFF-SCR.3 | When | When a run is selected, the system shall show in each window the rows of CTX-DIFFSCREEN window. |
| R-DIFF-SCR.4 | U | The system shall show the same addresses on the same rows of the image A and image B windows. |
| R-DIFF-SCR.5 | If | If a compare has no run, then the system shall show the windows `Image A — no differing runs` and `Image B — no differing runs`. |
| R-DIFF-SCR.6 | When | When the operator presses `]`, the system shall show the next page of both windows. |
| R-DIFF-SCR.7 | When | When the operator presses `[`, the system shall show the previous page of both windows. |
| R-DIFF-SCR.8 | If | If the operator presses `]` on the last page or `[` on the first page, then the system shall keep the page shown. |
| R-CMP-006.9 | U | The system shall show a run's range as its first and its last address, on screen and in the reports. |

#### S14.5 · The A2B Diff screen: size regimes (CTX-DIFFSCREEN)

| Id | Form | Requirement |
|---|---|---|
| R-DIFF-SCR.9 | While | While the A2B Diff is in the wide regime, the system shall show the run list 26 columns wide beside the windows. |
| R-DIFF-SCR.10 | While | While the A2B Diff is in the narrow regime, the system shall give the windows the full width. |
| R-DIFF-SCR.22 | While | While the A2B Diff is in the wide or the narrow regime, the system shall show each hex row of a window on one screen line. |
| R-DIFF-SCR.23 | U | The system shall draw row A, row B and the action row of the A2B Diff one terminal row high each. |
| R-DIFF-SCR.11 | When | When the operator presses `f` in the narrow regime, the system shall toggle the run list over the windows. |
| R-DIFF-SCR.12 | When | When the run-list overlay opens, the system shall move the focus to the run list. |
| R-DIFF-SCR.13 | When | When the operator presses Escape with the run-list overlay open, the system shall close the overlay. |
| R-DIFF-SCR.14 | When | When the run-list overlay closes, the system shall return the focus to the widget that held it before the overlay opened. |
| R-DIFF-SCR.15 | When | When the operator presses Escape with the run-list overlay closed, the system shall leave the key to the rest of the app. |
| R-DIFF-SCR.16 | While | While the A2B Diff is in the wide or notice regime, the system shall ignore `f`. |
| R-DIFF-SCR.17 | While | While the A2B Diff is in the notice regime, the system shall ignore `]` and `[`. |
| R-DIFF-SCR.18 | While | While the A2B Diff is in the notice regime, the system shall show the notice text of CTX-DIFFSCREEN in place of the run list and the windows. |
| R-DIFF-SCR.19 | When | When the terminal size changes, the system shall apply the regime of the new size. |
| R-DIFF-SCR.20 | When | When the regime changes while a run is shown, the system shall fit the windows to their new height. |

#### S14.6 · Check spec for the report (from S0 HLR-010, LLR-010.1, LLR-010.2)

| Id | Form | Requirement |
|---|---|---|
| R-DIFF-CHK.1 | When | When the A2B Diff is shown, or a project load or a Save project completes, the system shall fill the check-spec list with the spec list. |
| R-DIFF-CHK.2 | U | The system shall label a file ending in `.chk.json` as `<name> CHECK` and any other file as `<name> PATCH`. |
| R-DIFF-CHK.3 | If | If the spec list is empty, then the system shall leave out the check row. |
| R-DIFF-CHK.4 | When | When the operator picks `(no check spec)`, the system shall show the status `Check spec: none — the report gains no addendum.` |
| R-DIFF-CHK.5 | If | If the picked file is a link, lies under a linked folder, or lies outside its folder, then the system shall show the status `Check spec: '<name>' is outside the patches folder — not loaded.` |
| R-DIFF-CHK.6 | If | If reading the picked file gives errors, then the system shall show the status `Check spec not loaded — <first three findings as [<code>] <severity>: <message>, separated by "; ">`. |
| R-DIFF-CHK.7 | If | If the picked document is not a check document, then the system shall show the status `Check spec: '<name>' is a kind='<kind>' document, not a check spec — the report gains no addendum.` |
| R-DIFF-CHK.8 | When | When a check spec loads, the system shall show the status `Check spec '<name>' loaded — <n> declared field(s) will ride the report.` |
| R-DIFF-CHK.9 | While | While a check spec is loaded, the system shall end each diff report with the section `## Checks`: `- Check spec: <name>`, `- Declared fields: <n> (0 byte changes — image never modified)` and the table # · Field · Address · Expected. |
| R-DIFF-CHK.10 | If | If the loaded check spec has no entry, then the system shall write `No declared fields.` in place of the table. |
| R-DIFF-CHK.11 | U | The system shall name each declared field by the loaded A2L or MAC symbol at its address, or `entry <i>` when no symbol is there. |

#### S14.7 · The diff report (CTX-DIFFREPORT)

| Id | Form | Requirement |
|---|---|---|
| R-CMP-006.10 | If | If no compare has succeeded since the last refused or failed one, then the system shall refuse Report with the status `No comparison yet — press Compare first.` |
| R-CMP-005.1 | While | While a project is open, the system shall write the diff report into `<project>/reports/`, creating the folder if it does not exist. |
| R-CMP-005.2 | While | While no project is open, the system shall write the diff report into the folder typed in the report destination box. |
| R-CMP-005.3 | If | If no project is open and the destination box is empty, then the system shall refuse the report with the reason `No destination directory supplied for a no-project diff report - refusing to write (no implicit default).` |
| R-CMP-005.4 | If | If no project is open and the typed destination is not an existing folder, then the system shall refuse the report with the reason `Destination is not an existing directory: '<typed>' (resolved to <path>) - refusing to write.` |
| R-CMP-005.5 | If | If `<project>/reports/` is a link, then the system shall refuse the report with the reason `Reports destination is a symbolic link - refusing to write: <path>`. |
| R-CMP-005.6 | U | The system shall name the report files as CTX-DIFFREPORT file name. |
| R-CMP-005.7 | U | The system shall never replace an existing file with a report. |
| R-CMP-005.8 | If | If 100 report names for the same second are taken, then the system shall show the status `Diff report failed: FileExistsError: 100 diff reports already exist for second <ts>.md - refusing to overwrite an existing report`. |
| R-CMP-005.9 | When | When both report files are written, the system shall show the status `Diff report written: <md path>  \|  <html path>`. |
| R-CMP-005.10 | If | If writing the report raises an error, then the system shall show the status `Diff report failed: <error type>: <message>`. |
| R-CMP-005.11 | U | The system shall keep the screen responsive while it writes the diff report. |
| R-CMP-004.1 | U | The system shall write the sections of CTX-DIFFREPORT in their order. |
| R-CMP-004.2 | U | The system shall list every run in the report, without any cap. |
| R-CMP-004.3 | When | When a hex window holds a changed run, the system shall write its diff block. |
| R-CMP-004.4 | U | The system shall merge two hex windows that are 5 rows or less apart. |
| R-CMP-004.5 | U | The system shall fill the Symbols column as CTX-DIFFREPORT symbols. |
| R-CMP-004.6 | If | If both images have no byte, then the system shall write `Memory maps unavailable - hex windows omitted.` in place of the hex windows. |
| R-CMP-004.7 | U | The system shall write the HTML file as CTX-DIFFREPORT HTML form. |
| R-CMP-004.8 | U | The system shall HTML-escape every value it embeds in the HTML file. |
| R-CMP-004.9.1 | U | The system shall write each label field and each refusal message into the Markdown file of a diff report as report-safe text (S12 CTX-RPT-TEXT) with its field limit. |
| R-CMP-004.9.2 | U | The system shall write each path field into the Markdown file of a diff report as path text (S12 CTX-RPT-TEXT). |
| R-CMP-004.10 | U | The system shall write no report content to the log. |
| R-CMP-004.11 | U | The system shall write the diff report files as S12 R-TUI-097.1 states: UTF-8 with LF line ends on every host. |
| R-CMP-004.12 | When | When both diff report files are written, the system shall log at INFO `report kind=diff source=<source> output=<md path>\|<html path> outcome=ok`, with <source> the open project's folder name, else the typed destination, else `-`. |
| R-CMP-004.13 | If | If the diff report is refused or fails, then the system shall log at WARNING `report kind=diff source=<source> output=- outcome=<refused, refused (html) or failed: <error type>>`. |
| R-CMP-004.14 | U | The system shall write every row of each hex window, from the window's first address to its end, into each diff report file. |
| R-CMP-004.15 | U | The system shall write each label field, path field and refusal message into the HTML file of a diff report as visible text, HTML-escaped. |
| R-CMP-004.16 | When | When the system writes the diff report of the same compare twice with the same clock reading, the system shall write the same Markdown text both times. |
| R-CMP-005.12 | U | The system shall write the A2B Diff report without the report filter (S12 CTX-RPT-FILTER). |

**(from batch-100 HLR-176: LLR-176.2c)** The progress line's format, spinner, elapsed time and end rules are S6's.

| Id | Form | Requirement |
|---|---|---|
| R-CMP-005.13 | When | When the system starts a diff report, the system shall show the diff report progress line at step 1. |
| R-CMP-005.14 | When | When the system has written the Markdown file of a diff report, the system shall move the diff report progress line to step 2. |
| R-CMP-005.15 | When | When a diff report ends, the system shall also write its report status to the status log. |
| R-CMP-005.16 | If | If writing a diff report file fails, then the system shall leave no file under that file's name, and no temporary file, in the destination folder. |
| R-CMP-005.17 | If | If writing the HTML file of a diff report fails or is refused after its Markdown file was written, then the system shall remove that Markdown file. |

#### S14.8 · Flow changes in the diff report (from S0 LLR-143.2)

| Id | Form | Requirement |
|---|---|---|
| R-DIFF-FLOWCHG.1 | When | When the operator writes a diff report whose image B is a file that the last flow run wrote, and that run recorded a change or a refusal, the system shall add the section `## Flow change attribution`. |
| R-DIFF-FLOWCHG.2 | If | If image B is not a file that the last flow run wrote, then the system shall leave the section out. |
| R-DIFF-FLOWCHG.3 | U | The system shall write one row per change record of that run: change document · symbol or `-` · address · length · disposition · the runs its range overlaps. |
| R-DIFF-FLOWCHG.4 | If | If an applied change overlaps no run, then the system shall write `(no diff)` in its runs cell. |
| R-DIFF-FLOWCHG.5 | If | If a change was not applied, then the system shall write `—` in its runs cell. |
| R-DIFF-FLOWCHG.6 | When | When a run overlaps no change of the flow, the system shall write the line `- 0x<start>–0x<end> <kind>: no flow change`. |
| R-DIFF-FLOWCHG.7 | When | When the flow run recorded a refusal, the system shall write the line `- refused: <change document>[ symbol '<symbol>'][ @ 0x<address>] [<code>] <message>`. |
| R-DIFF-FLOWCHG.8 | U | The system shall write the same attribution in the HTML file. |

#### S14.9 · The before/after report (CTX-BEFOREAFTER)

R-TUI-049.2 (S10) gives the Patch Editor's Write before/after report control the same effect as `b`.

| Id | Form | Requirement |
|---|---|---|
| R-BEFORE-AFTER-REPORT-001.1 | When | When a save-back succeeds with a project open, the system shall show the offer `Before/after report ready - press b to write it to the project reports directory.` |
| R-BEFORE-AFTER-REPORT-001.2 | When | When the operator presses `b`, the system shall write the before/after report pair. |
| R-BEFORE-AFTER-REPORT-001.3 | When | When the system writes the before/after report, the system shall read the original image and the saved patched image from their files. |
| R-BEFORE-AFTER-REPORT-001.4 | If | If no change document has been applied this session, then the system shall refuse the report with the reason `No applied change summary - apply a change document and save the patched image first.` |
| R-BEFORE-AFTER-REPORT-001.5 | If | If the last apply has no saved patched image, then the system shall refuse the report with the reason `No saved patched image - the save-back was declined or refused.` |
| R-BEFORE-AFTER-REPORT-001.6 | If | If no image is loaded, then the system shall refuse the report with the reason `No image loaded - the original (before) side is unavailable.` |
| R-BEFORE-AFTER-REPORT-001.7 | If | If the original image file no longer exists, then the system shall refuse the report with the reason `Original image no longer on disk: <path>`. |
| R-BEFORE-AFTER-REPORT-001.8 | If | If the saved patched file no longer exists, then the system shall refuse the report with the reason `Saved patched image no longer on disk: <path>`. |
| R-BEFORE-AFTER-REPORT-001.9 | If | If the loaded image is not the image the patched file was saved from, then the system shall refuse the report with the reason `Stale change summary: the loaded image (<path>) is not the image the patched file was saved from (<path or unknown>) - re-apply and save in the current session.` |
| R-BEFORE-AFTER-REPORT-001.10 | If | If the saved patched file lies outside the open project folder, or outside the work area with no project open, then the system shall refuse the report with the reason `Stale change summary: saved patched image <path> lies outside the current <project directory or work area> <folder>.` |
| R-BEFORE-AFTER-REPORT-001.11 | If | If no project is open, then the system shall refuse the report with the reason `No active project - the before/after report needs a project reports/ destination; use the manual A<->B Diff report (key 7) with an explicit destination instead.` |
| R-BEFORE-AFTER-REPORT-001.12 | If | If `<project>/reports/` is a link, then the system shall refuse the report with the reason `Reports destination is a symbolic link - refusing to write: <path>`. |
| R-BEFORE-AFTER-REPORT-001.13 | If | If more than one refusal applies, then the system shall give the reason of the first in the order of rows .4 to .12. |
| R-BEFORE-AFTER-REPORT-001.14 | If | If the system refuses the before/after report, then the system shall write no file. |
| R-BEFORE-AFTER-REPORT-001.15 | If | If the system refuses the before/after report, then the system shall show the status `Before/after report refused: <reason>`. |
| R-BEFORE-AFTER-REPORT-001.16 | When | When both before/after files are written, the system shall show the status `Before/after report written: <md path> \| <html path>`. |
| R-BEFORE-AFTER-REPORT-001.17 | If | If writing the before/after report raises an error, then the system shall show the status `Before/after report failed: <error type>: <message>`. |
| R-BEFORE-AFTER-REPORT-001.18 | U | The system shall write the before/after report with the provenance and linkage sections of CTX-BEFOREAFTER. |
| R-BEFORE-AFTER-REPORT-001.19 | U | The system shall list every entry of the last apply in the linkage table, whatever its disposition. |
| R-BEFORE-AFTER-REPORT-001.20 | If | If an entry had no prior bytes, then the system shall write `(none - created into hole)` in its Before cell. |
| R-BEFORE-AFTER-REPORT-001.21 | U | The system shall write the provenance and linkage values in both files as visible text. |
| R-BEFORE-AFTER-REPORT-001.22 | U | The system shall escape `\|` in the Markdown linkage cells. |
| R-BEFORE-AFTER-REPORT-001.23 | When | When a report filter is set (S12), the system shall apply it to the before/after report. |
| R-BA-FILTER.1 | When | When the system writes a before/after report with a filter selection, the system shall write only the linkage rows and the runs, each run with its hex window, that match the filter (S12 CTX-RPT-FILTER "item match"). |
| R-BA-FILTER.2 | When | When the system writes a before/after report with a filter selection, the system shall write the filter block of CTX-BEFOREAFTER right after the title. |
| R-BA-FILTER.3 | If | If no linkage entry of a filtered before/after report matches the filter, then the system shall write the zero-match text of S12 CTX-RPT-FILTER (n: the linkage entries) in place of the linkage table. |
| R-BA-FILTER.4 | If | If no run of a filtered before/after report matches the filter, then the system shall write the zero-match text of S12 CTX-RPT-FILTER (n: the runs) in place of the run table and the hex windows. |
| R-BEFORE-AFTER-REPORT-001.24 | U | The system shall fill the run table's Symbols column of the before/after report from the loaded A2L and MAC. |
| R-BEFORE-AFTER-REPORT-001.25 | U | The system shall show only paths and reasons in the before/after status, never entry bytes. |
| R-BEFORE-AFTER-REPORT-001.26 | U | The system shall keep the screen responsive while it writes the before/after report. |
| R-BEFORE-AFTER-REPORT-001.27 | If | If a report filter is set and its file cannot be read or parsed, then the system shall write no file and show the status `Before/after report refused: <findings, separated by "; ">`. |
| R-BEFORE-AFTER-REPORT-001.28 | When | When the system writes an entry's bytes in the Before or After cell, the system shall write them as the bytes cell of CTX-BEFOREAFTER. |
| R-BEFORE-AFTER-REPORT-001.29 | When | When both before/after files are written, the system shall log at INFO `report kind=before-after source=<loaded file name> output=<md path>\|<html path> outcome=ok`. |
| R-BEFORE-AFTER-REPORT-001.30 | If | If the before/after report is refused or fails, then the system shall log at WARNING `report kind=before-after source=<loaded file name> output=- outcome=<refused or failed: <error type>>`. |
| R-BEFORE-AFTER-REPORT-001.31 | When | When the system starts a before/after report, the system shall show the before/after progress line. |
| R-BEFORE-AFTER-REPORT-001.32 | U | The system shall write `# Before/after report` as the first line of the before/after report's Markdown file. |
| R-BEFORE-AFTER-REPORT-001.33 | U | The system shall write `<title>Before/after report</title>` in the head of the before/after report's HTML file. |
| R-BEFORE-AFTER-REPORT-001.34 | U | The system shall write `<h1>Before/after report</h1>` as the first heading of the before/after report's HTML file. |
| R-BEFORE-AFTER-REPORT-001.35 | When | When the system writes the before/after report, the system shall compute both images' artifact lines against the loaded A2L and the loaded MAC. |
| R-BEFORE-AFTER-REPORT-001.36 | If | If no project is open when a save-back succeeds, then the system shall show no before/after offer. |



#### S14.6 · MAC & A2L Compare and detailed diff reports (batch-2026-12-07-compare-cdfx-reports)

| Id | Form | Requirement |
|---|---|---|
| R-MAC-CMP.1 | When | When the system compares two `.mac` files, the system shall classify every parsed entry and parse diagnostic into `parse_error`, `moved`, `alias_changed`, `removed`, `added`, or `unchanged` and order rows deterministically by triage risk. |
| R-MAC-CMP.2 | When | When a tag appears in both `.mac` files at different addresses, the system shall compute the signed byte offset `addr_b - addr_a` and format positive deltas with `+0x`, negative deltas with `-0x`, and zero as `0`. |
| R-MAC-CMP.3 | If | If a single `.mac` file declares the same tag name more than once, then the system shall record the duplicate tag names in `duplicate_names` and emit a comparison diagnostic naming them. |
| R-MAC-CMP.4 | When | When optional A2L tag definitions or firmware memory ranges are supplied to MAC comparison, the system shall annotate each diff row with A2L address-mismatch notes and binary-searched memory membership flags. |
| R-MAC-CMP.5 | If | If either `.mac` path is missing, both paths resolve to the same file, or the parser raises an exception, then the system shall return a refused `MacCompareResult` carrying explicit diagnostics without raising. |
| R-MAC-CMP.6 | When | When the system generates a MAC diff report in Markdown or self-contained HTML, the system shall write all rows without truncation into an atomic non-overwriting file with `-01..-99` collision suffixes and list Markdown reports newest-first. |
| R-MAC-CMP.7 | If | If no project is active and the report destination is empty or not an existing directory, or if the MAC comparison result is refused, then the system shall refuse report generation and write no file. |
| R-MAC-CMP.8 | If | If a `.mac` file contains HTML tags, Markdown table pipes, links, or fenced backticks, then the system shall escape every file-derived string in both Markdown and HTML reports so hostile content renders inert. |
| R-MAC-CMP.9 | While | While `#screen_diff` is displayed, the system shall keep `#diff_hub_header` at height 1 row beside the `Images`, `A2L`, and `MAC` mode chips and toggle the matching mode pane exclusively when a chip is selected. |
| R-MAC-CMP.10 | When | When the operator moves the cursor in either side-by-side MAC Compare table, the system shall synchronize the sibling table's cursor to the same row index without feedback recursion. |
| R-MAC-CMP.11 | When | When the operator selects a MAC Compare status filter chip, the system shall filter both synchronized tables to matching rows only. |
| R-MAC-CMP.12 | When | When the operator triggers MAC report export or copies a highlighted MAC diff row, the system shall write Markdown and HTML reports via `artifact_diff_report_service` and copy tab-separated row fields via the OS clipboard seam. |
| R-MAC-CMP.13 | If | If a MAC comparison request is refused while a previous valid comparison is displayed, then the system shall surface the refusal in the status bar without clearing or crashing the panel. |
| R-MAC-CMP.14 | When | When hostile Rich markup appears in MAC input lines and when the terminal is sized at `80x24` or `120x34`, the system shall render hostile brackets literally (`C-17`) and keep non-zero table geometry at both widths with narrow mode active below panel width 85. |
| R-A2L-CMP.1 | When | When the system compares two `.a2l` files, the system shall compare every `CHARACTERISTIC`, `MEASUREMENT`, and `AXIS_PTS` symbol across all 19 normalized attributes into `attrs_a`, `attrs_b`, and `changed_fields` with identical key names and classify each row into `breaking`, `removed`, `address`, `limits`, `meta`, `added`, or `unchanged` ordered deterministically by risk tier then name. |
| R-A2L-CMP.2 | When | When a symbol changes any of the 11 structural fields (`section`, `char_type`, `datatype`, `deposit`, `record_layout_name`, `length`, `conversion`, `effective_byte_order`, `bit_org`, `matrix_dim`, or `axis_meta`), the system shall classify the row as `breaking` with strict precedence over `address`, `limits`, and `meta`. |
| R-A2L-CMP.3 | When | When a symbol has no breaking structural change and changes its ECU address, the system shall classify the row as `address` (preceding `limits` and `meta`), compute the signed byte offset `addr_b - addr_a`, and compute `addr_min` and `addr_max` across all integer addresses including `0x0` (`None` when none exist). |
| R-A2L-CMP.4 | When | When a symbol has no breaking or address change and changes limits (`lower_limit`, `upper_limit`) or non-breaking metadata (`unit` with `COMPU_METHOD` fallback, `description`, `display_identifier`, `function_group`, `access`), the system shall classify the row as `limits` (preceding `meta`) or `meta` respectively and list every changed `(field, before, after)` tuple. |
| R-A2L-CMP.5 | When | When comparing `ASAP2_Demo_V161.a2l` against `ASAP2_Demo_V171.a2l`, the system shall detect all 4 removed symbols, all 47 added symbols, all breaking axis changes (including `ASAM.C.AXIS_PTS.UBYTE_8` InputQuantity/limits), shifted addresses (including `ASAM.C.AXIS_PTS.RESCALE` `+0x20`), and the limits change on `ASAM.C.CURVE.STD_AXIS`. |
| R-A2L-CMP.6 | When | When the system compares two `.a2l` files, the system shall diff `COMPU_METHOD`, `RECORD_LAYOUT`, `COMPU_TAB`, and `MEMORY_SEGMENT` (via `extract_memory_segments`) blocks into `block_diffs` with `added`, `removed`, or `changed` status without crashing on unnamed blocks. |
| R-A2L-CMP.7 | If | If either `.a2l` file declares duplicate symbol names, then the system shall record the duplicate names in `a2l_a.duplicate_names` / `a2l_b.duplicate_names` and emit file-level comparison diagnostics naming them. |
| R-A2L-CMP.8 | If | If either `.a2l` path is missing, is not a regular file (`S_ISREG`), exceeds `max_bytes` (default `256 MiB`, `max_bytes <= 0` invalid), resolves to the same canonical file, raises a parser error, or yields a silent fatal parse failure (`0` tags/sections with errors), then the system shall return a refused `A2lCompareResult` with diagnostics without calling the parser on pre-read refusals. |
| R-A2L-CMP.9 | When | When the system generates an A2L diff report in Markdown or self-contained HTML, the system shall write all symbol rows (including `changed_fields`) and block diffs without truncation using atomic writes and `-01..-99` non-overwrite counters (checking symlinks too) and list Markdown reports newest-first. |
| R-A2L-CMP.10 | If | If no project is active and the report destination is empty, non-existent, an existing regular file, or triggers an OS/path error, or if the A2L comparison result is refused, then the system shall refuse report generation and write no file. |
| R-A2L-CMP.11 | If | If an `.a2l` symbol name, description, unit, or block line contains HTML tags, Markdown table pipes, links, triple backticks, or Unicode BiDi/zero-width controls (`\u202e`, `\u200b`), then the system shall escape and normalize every file-derived string in both Markdown (Mode A `md_safe` in table cells) and HTML reports so hostile content renders inert. |
| R-A2L-CMP.12 | When | When the operator selects the `A2L` chip in `#diff_hub_header`, the system shall display `#a2l_compare_panel` exclusively while keeping `#diff_hub_header` height equal to 1 row and prefilling A2L A from the active loaded A2L when blank. |
| R-A2L-CMP.13 | When | When an A2L comparison completes, the system shall render the top half-block ECU address-space shift map, populate the symbol picker table, and display Baseline A beside Candidate B attributes for the highlighted symbol. |
| R-A2L-CMP.14 | When | When the operator selects a risk-tier filter chip or types a symbol search query, the system shall narrow the symbol picker to matching rows only and synchronize the dual mirror to the newly highlighted row. |
| R-A2L-CMP.15 | When | When the operator triggers A2L report export or copies a highlighted A2L diff row, the system shall write Markdown and HTML reports via `artifact_diff_report_service` and route tab-separated row text through the OS clipboard seam. |
| R-A2L-CMP.16 | If | If an A2L comparison request is refused while a previous valid comparison is displayed, then the system shall report the refusal in `#a2l_cmp_status` without crashing or clearing the panel. |
| R-A2L-CMP.17 | When | When hostile Rich markup appears in A2L symbol descriptions or names and when the terminal is sized at `80x24` or `120x34`, the system shall render brackets literally (`C-17`), keep non-zero geometry on the picker and dual mirrors at both sizes, and pass `tui_lint` and `tui_audit` with zero findings. |
| R-A2L-CMP.18 | While | While `#a2l_compare_panel` is mounted, the system shall keep `a2l_compare.py` free of service or parser imports (`C-7`) and use only `OsClipboardInput` for text entry. |

<a id="s15"></a>

## S15 · Flow engine

### Context notes (informative)

#### CTX-FLOW · Blocks, refs and statuses (S15.1 … S15.10)

```text
flow            A name, an ordered list of blocks and a variable table (the funnel).
block kinds     Kind (file tag)   shown as   what it does
                source            LOAD       reads an image file: the working image
                patch             PATCH      applies a change document (S8) to the image
                check             CHECK      runs a check document (S9) on the image
                crc               CRC        computes and writes a CRC (S13) into the image
                write_out         WRITE-OUT  writes the image to a file
                a2b               A2B-DIFF   writes a diff report of two images (S14)
                external_step     EXT-STEP   waits for a human step outside the app
                report            REPORT     writes the flow report
working image   The image a run carries from block to block; a LOAD sets it.
project ref     A file name a block carries, read under the open project folder by
                S11's manifest-entry rules: no NUL, not absolute, no escape, no link.
                A refused ref gives one finding [MANIFEST-PATH-ESCAPE] <message>.
block result    Status, summary, findings (warnings) and diagnostics; the last
                diagnostic is the cause.
block status    ok · notices · error · skipped · waiting
stop the flow   End the block error and skip every later block that is not a REPORT
                block, with the summary "skipped (upstream error)".
pause the flow  End the block waiting and skip every later block that is not a REPORT
                block, with the summary "skipped (waiting on external step)".
run status      ok (shown CLEAN) · completed-with-issues · error (shown FAILED) ·
                paused
written files   The files WRITE-OUT blocks and confirmed external steps wrote; reports
                are not written files.
integrity codes The integrity notices of S1 (S19 and Intel HEX).
funnel          Up to 32 pairs NAME = value; NAME is [A-Z0-9_], 1 to 32 characters;
                value 1 to 256 characters. A placeholder is the exact text ${NAME}.
output file name  The last part of an external step's output path
                (step_patch.changes.json), the name the copy of R-FLOW-EXT.5 asks for.
the copy        The file the copy of R-FLOW-EXT.5 landed on: the output file name, the
                lowest free numbered name (S5 R-TUI-006.2), or a file with the same
                content that is reused (S5 R-TUI-006.1, .5).
names           A project ref names a file when it resolves (project ref) to that
                file's path; compared ignoring case on Windows.
in place of     A block reads the copy in place of a ref when the copy is another file
                than the one the ref names. This depends on the name only: it also
                holds on a first run when the project folder already held a different
                file under the output file name (the copy then has a numbered name).
run             One execution of one flow: one chain of a chain set.
read suffix     The text " · read <copy file name> in place of <ref>": <copy file
                name> is the copy's last path part, <ref> the project ref as the
                block carries it (as typed).
climbs above    A relative log or output path climbs above the open project folder
                when, joined to that folder and with . and .. removed by text (no
                link followed), it is not inside the folder.
```

#### CTX-FLOWFILE · Flow files (S15.12)

```text
flows home      <project>/flows/
flow file       <flows home>/<name>.json: {"schema_version": 1, "name", "blocks": [...],
                ["funnel": [[NAME, value], ...]]}; each block {"kind", its fields};
                refs stored as typed.
block fields    source: image_ref, file_type (s19|hex), [a2l_ref]
                patch: change_doc_ref, [a2l_ref]
                check: check_doc_ref, gating (advisory|block-own-op)
                crc: config_ref        write_out: output_name, fmt (s19|hex)
                a2b: image_a, image_b, each {"source": flow|file, "ref"}
                external_step: mode (terminal|manual), instruction, log_ref, output_path
                report: no field
limits          At most 1 MiB; 1 to 64 blocks; name at most 64 characters.
saved name      The typed name cleaned as S11 cleans a project name; on a clash
                <name>_<N>.json, the lowest free N.
load findings   Each refused rule gives one finding, code then message:
  FLOW-SIZE-CAP           flow file is <n> bytes, over the 1048576-byte cap - not loaded
  FLOW-JSON-PARSE         flow file is not well-formed JSON - <error type>
  FLOW-BAD-STRUCTURE      top level not an object · blocks not an array · no blocks ·
                          over 64 blocks · a block not an object
  FLOW-SCHEMA-UNSUPPORTED schema_version other than 1
  FLOW-UNKNOWN-KIND       a kind not in the list above
  FLOW-BAD-FIELD          an unknown or missing field · an enum value not allowed · a
                          bad name · a bad funnel
  FLOW-UNSAFE-REF         a ref with NUL · a Windows drive-relative ref
  FLOW-UNSAFE-OUTPUT-NAME an output_name with a separator, "..", an absolute path or a
                          leading "."
  MANIFEST-PATH-ESCAPE    a read ref that S11's rules refuse
file stem       A flow file's or chain-set file's name without .json: the saved name,
                with its _<N> when a clash gave one.
passes through a link  One of these is a link (S5 CTX-WORKAREA): the home folder,
                any folder from it up to and including the work-area folder
                (.s19tool/workarea), or the work area's .s19tool folder.
exists          The home folder holds an entry of that name: a file, a folder or a
                link, also a link whose target is missing.
```

#### CTX-CHAIN · Chain sets (S15.13 … S15.15)

```text
chain set       Lanes run together in Flow Execution (S16), with a set name.
lane            A flow loaded from a flow file (its template), a lane name, and the
                LOAD refs bound for this lane (the template's own refs where not bound).
mode            sequential (one lane after the other, in lane order) · parallel (all
                lanes at once, each on its own working image).
flowsets home   <project>/flowsets/
chain-set file  <flowsets home>/<name>.json: name and, per lane: chain (lane name),
                template (a flows/ file name), inputs ([LOAD index, ref] pairs),
                outputs (the files its last run wrote).
                Limits: 1 to 32 lanes; names at most 64 characters; at most 64 inputs and
                64 outputs per lane; template a plain file name; refs as project refs.
                Saved name and clash rule as a flow file. Refusal codes: CHAIN-SET-SIZE-CAP,
                CHAIN-SET-JSON-PARSE, CHAIN-SET-BAD-STRUCTURE, CHAIN-SET-SCHEMA-UNSUPPORTED,
                CHAIN-SET-BAD-FIELD, CHAIN-SET-UNSAFE-REF.
confirm re-run  The run of one lane that a confirm starts (R-FLOW-CHAIN.9; S16
                R-FX-WAIT.5: c or Confirm). It is not a run of the chain set.
```

#### CTX-FLOWREPORT · The flow report and the chain-set report (S15.11, S15.14)

```text
reports home    <project>/reports/
flow report     <ts>-report.md (S12's project report name, so the Reports dialog lists
                it). Sections in order:
  header        "# Flow report — <flow name>", Generated (YYYY-MM-DD HH:MM:SS UTC),
                Status, "Blocks reported: <n> (up to the report block)"
  Pipeline ledger      # · Block · Status · Summary, one row per block before the report
  Change attribution   Patch · Change document · Address · Length · Before · After ·
                       Symbol · A2L reference, one row per applied entry; or
                       "- (no changes applied)"
  Not applied          Patch · Change document · Address · Disposition; or "- none"
  Refusals             Patch · Change document · Code · Detail; or "- none"
  Findings             "- **[<KIND> #<i>]** (<severity>) <text>" per finding and
                       "(diagnostic) <text>" per diagnostic; left out when there is none
  Image footprint      "Before CRC" (after a CRC ran) and "Final": ranges and byte total
  Written files        paths relative to the project folder; or "- (none)"
report status   CLEAN · COMPLETED WITH ISSUES · FAILED
report limits   A cell at most 240 characters; at most 200 findings per block, then
                "*<k> more findings omitted (per-block cap 200).*"; the document at most
                S12's report byte budget, then "> **Truncated:** … omitted section(s): …".
chain-set report  <ts>-chain-set-report.md (clash: <ts>-<NN>-chain-set-report.md).
                "# Chain-set report — <set name>", Generated, Mode ("- **Mode:**
                <mode>": sequential or parallel for a run of the set, the switch's
                mode; confirm re-run for a confirm re-run), Chains; then the
                sections Chain ledger (# · Chain · Template · Status · Blocks · Elapsed),
                Input provenance ("- Chain <lane> input <j>: <ref> [bound] path=`<path>`"),
                Written files, Not applied, Refusals, Notices — each lane "none" when it
                has nothing.
flow-A2B report  <ts>-flow-a2b.md: a diff report (S14 CTX-DIFFREPORT), Markdown only.
```

---

### Requirements


#### S15.1 · Running a flow (CTX-FLOW; engine half of R-TUI-059)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-059.1 | When | When a flow runs, the system shall run its blocks in order on one working image. |
| R-TUI-059.2 | When | When a flow runs, the system shall give every block exactly one block result. |
| R-TUI-059.3 | If | If a block raises an error, then the system shall stop the flow with the summary `error` and the cause `<error type>: <message>`. |
| R-TUI-059.4 | If | If a block stops the flow, then the system shall still run every later REPORT block. |
| R-TUI-059.5 | U | The system shall read every ref of a block as a project ref before it opens the file. |
| R-TUI-059.6 | If | If a project ref is refused, then the system shall add its finding to the block's diagnostics before the cause. |
| R-FLOW-RUN.1 | U | The system shall leave the flow and its file unchanged by a run. |
| R-FLOW-RUN.2 | U | The system shall read no A2L or MAC loaded in the session during a flow run. |

#### S15.2 · LOAD (from S0 LLR-154.3, HLR-142, LLR-142.1)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-SRC.1 | When | When a LOAD block runs, the system shall replace the working image with the image of its file. |
| R-FLOW-SRC.2 | When | When a LOAD block declares Intel HEX, the system shall read its file as Intel HEX. |
| R-FLOW-SRC.3 | When | When a LOAD block declares S19, the system shall read its file as S19. |
| R-FLOW-SRC.4 | If | If a LOAD block's file is refused or does not exist, then the system shall stop the flow with the summary `source unresolved` and the cause `source image not found or not inside the project`. |
| R-FLOW-SRC.5 | If | If the loaded image carries a notice with an integrity code, then the system shall stop the flow with the summary `loaded <file> with integrity notices` and one diagnostic `[<code>] <file>: <message>` per such notice. |
| R-FLOW-SRC.6 | If | If the load rejected lines and carries no integrity code, then the system shall end the block notices with the summary `loaded <file> (<n> ranges, <k> integrity notice(s))` and one finding `line <n>: <message>` per rejected line. |
| R-FLOW-SRC.7 | When | When a LOAD reads its file with no rejected line, the system shall end the block ok with the summary `loaded <file> (<n> ranges)`. |
| R-FLOW-SRC.8 | When | When a LOAD block declares an A2L reference, the system shall read that A2L file as the run's symbol context before any PATCH applies. |
| R-FLOW-SRC.9 | If | If a LOAD block's A2L reference is refused or does not exist, then the system shall stop the flow with the summary `a2l reference unresolved` and the cause `a2l reference '<ref>' not found or not inside the project`. |
| R-FLOW-SRC.10 | If | If a LOAD block's A2L reference cannot be read, then the system shall stop the flow with the summary `a2l reference unreadable` and the cause `a2l reference '<ref>' could not be read: <error type>`. |

#### S15.3 · PATCH and the funnel (from S0 HLR-156, LLR-156.1, HLR-142, LLR-143.1)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-PATCH.1 | When | When a PATCH block runs, the system shall apply its change document to the working image as S8 applies a document. |
| R-FLOW-PATCH.2 | If | If no LOAD has run before a PATCH, CRC or WRITE-OUT block, then the system shall stop the flow with the cause `<kind> block has no upstream <source image or image>`. |
| R-FLOW-PATCH.3 | If | If the change document is refused or does not exist, then the system shall stop the flow with the summary `change doc unresolved` and the cause `change document not found or not inside the project`. |
| R-FLOW-PATCH.4 | When | When a PATCH block reads symbol entries, the system shall resolve them against its own A2L reference, else the LOAD block's, else none (S8 R-CHG-SYM.2 … .4). |
| R-FLOW-PATCH.5 | If | If a PATCH block's own A2L reference is refused, missing or unreadable, then the system shall stop the flow as R-FLOW-SRC.9 and .10 state for a LOAD. |
| R-FLOW-PATCH.6 | If | If the change document cannot be read, then the system shall stop the flow with the summary `change document unreadable` and the cause `[<first code>] <message>`. |
| R-FLOW-PATCH.7 | If | If every entry of the document is blocked, then the system shall stop the flow with the summary `change document blocked` and the cause `[<first refusal code>] <message>`. |
| R-FLOW-PATCH.8 | If | If the document applied 0 of at least 1 entry, then the system shall stop the flow with the summary `applied 0 of <n> entries` and the cause `applied 0 of <n> entries: 0x<address> <disposition>`. |
| R-FLOW-PATCH.9 | If | If some entries were applied and some were not, then the system shall end the block notices with the summary `applied <k> of <n> entries, <m> not applied` and one finding `0x<address> <disposition>` per entry not applied. |
| R-FLOW-PATCH.10 | When | When every entry is applied, the system shall end the block ok with the summary `applied <n> entries` (`applied 1 entry` for one). |
| R-FLOW-PATCH.11 | When | When a PATCH block ends, the system shall record each entry it read (document, A2L reference, type, symbol, address range, disposition, bytes before and after) and each refusal (code, symbol, address, message) for the run's reports. |
| R-FLOW-FUNNEL.1 | When | When a flow with a funnel runs a PATCH block, the system shall replace each `${NAME}` the funnel declares by its value in the document text before reading it. |
| R-FLOW-FUNNEL.2 | If | If the document holds a `${NAME}` the funnel does not declare, then the system shall leave it unchanged and end the block notices with the finding `funnel: ${<NAME>} is not declared in the flow — the placeholder stays intact`. |
| R-FLOW-FUNNEL.3 | While | While a flow has no funnel, the system shall read change documents unchanged. |

#### S15.4 · CHECK

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-CHECK.1 | When | When a CHECK block runs, the system shall run its check document on the working image as S9 runs a check document. |
| R-FLOW-CHECK.2 | U | The system shall leave the working image unchanged by a CHECK block. |
| R-FLOW-CHECK.3 | U | The system shall never stop the flow at a CHECK block. |
| R-FLOW-CHECK.4 | When | When a CHECK block runs, the system shall give it the summary `passed=<p> failed=<f> uncheckable=<u>`. |
| R-FLOW-CHECK.5 | If | If a check entry failed, then the system shall end the CHECK block notices with the finding `<f> check entries failed` (`1 check entry failed` for one). |
| R-FLOW-CHECK.6 | If | If a CHECK block cannot run its document and its gating is advisory, then the system shall end it notices with the summary `could not check`. |
| R-FLOW-CHECK.7 | If | If a CHECK block cannot run its document and its gating is block-own-op, then the system shall end it error with the summary `check operation invalid`. |

#### S15.5 · CRC (from S0 HLR-159, LLR-159.2; the CRC itself is S13's)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-CRC.1 | When | When a CRC block runs, the system shall compute its CRCs as S13.2 computes them, from the CRC config file the block names, read as S13 CTX-CRCCONFIG, over the working image as it stands after the blocks before it. |
| R-FLOW-CRC.2 | When | When a CRC block writes a CRC outside the image's ranges, the system shall add those addresses to the working image. |
| R-FLOW-CRC.3 | If | If the CRC config file is refused or does not exist, then the system shall stop the flow with the summary `config unresolved` and the cause `crc config not found or not inside the project`. |
| R-FLOW-CRC.4 | If | If the CRC config file is not a valid CRC config, then the system shall stop the flow with the summary `config malformed` and the cause `crc config invalid: <first three errors, separated by "; ">`. |
| R-FLOW-CRC.5 | If | If a CRC region holds no image byte, then the system shall stop the flow, writing no CRC, with the cause `CRC region 0x<start>-0x<end> holds 0 image bytes - nothing written`. |
| R-FLOW-CRC.6 | If | If a CRC region holds some but not all of its bytes, then the system shall end the block notices with the finding `CRC: <k> of <n> region bytes absent (0x<start>-0x<end>) - the CRC covers present bytes only`. |
| R-FLOW-CRC.7 | If | If a CRC block comes before every PATCH block, or the flow has none, then the system shall end it notices with the finding `CRC before PATCH: the image is finalized before any patch is applied`. |
| R-FLOW-CRC.8 | When | When a CRC block ends with no notice, the system shall end it ok with the summary `injected <n> CRC regions` (`region` for one). |
| R-FLOW-CRC.9 | If | If the CRC config file is larger than the read limit of CTX-CRCCONFIG, then the system shall stop the flow with the summary `config malformed` and the cause `crc config invalid: CRC config file is <n> bytes, over the 268435456-byte read cap — the file was not read`. |

#### S15.6 · WRITE-OUT (from S0 LLR-155.6; the writing is S8.7)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-WRITE.1 | When | When a WRITE-OUT block runs, the system shall write the working image into the open project folder in its declared format, as S8.7 writes an image file. |
| R-FLOW-WRITE.2 | When | When a WRITE-OUT block writes S19, the system shall write 32 data bytes per record. |
| R-FLOW-WRITE.3 | When | When a WRITE-OUT block writes S19 from an S19 source with an S0 record, the system shall write that S0 record. |
| R-FLOW-WRITE.4 | When | When a WRITE-OUT block writes S19 from an S19 source with a terminator, the system shall write the source's terminator address in the terminator. |
| R-FLOW-WRITE.5 | If | If the file cannot be written, then the system shall stop the flow with the summary `write failed` and the cause `write-out produced no file`. |
| R-FLOW-WRITE.6 | When | When a WRITE-OUT block has written its file, the system shall read the file back and compare it with the working image. |
| R-FLOW-WRITE.7 | If | If the file read back differs from the working image, then the system shall stop the flow with the summary `wrote <file> but read-back differs`, one diagnostic per differing run and the cause `first difference at 0x<address>`. |
| R-FLOW-WRITE.8 | When | When the read-back matches, the system shall end the block ok with the summary `wrote <file>`. |

#### S15.7 · A2B diff block (from S0 HLR-014, LLR-013.3, LLR-014.1, LLR-014.2)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-A2B.1 | U | The system shall bind each A2B input either to the image after an earlier block of the same flow (`#<n>`, 1-based) or to a project ref. |
| R-FLOW-A2B.2 | If | If both A2B inputs are files, then the system shall refuse the block with the reason `at least one A2B input must come from the current flow (both-external pairs would false the report)`. |
| R-FLOW-A2B.3 | If | If an A2B input names a block that is not earlier in the flow, then the system shall refuse the block with the reason `<image_a or image_b>: flow binding references block <n>, but only <k> upstream block(s) exist in this flow`. |
| R-FLOW-A2B.4 | If | If an A2B input names an A2B-DIFF, EXT-STEP or REPORT block, then the system shall refuse the block with the reason `<image_a or image_b>: block <n> (<kind>) produces no image output`. |
| R-FLOW-A2B.5 | When | When an A2B block runs, the system shall write a flow-A2B report of image A against image B into `<project>/reports/`. |
| R-FLOW-A2B.6 | U | The system shall name in the flow-A2B report each input's origin: the file's name and path, or `block <n> (<kind>).out`. |
| R-FLOW-A2B.7 | U | The system shall leave the working image unchanged by an A2B block. |
| R-FLOW-A2B.8 | If | If an A2B input file is refused, missing or unreadable, then the system shall stop the flow with the cause `A2B image <A or B> file not found or not inside the project` or `A2B image <A or B>: <error type>: <message>`. |
| R-FLOW-A2B.9 | If | If the block an A2B input names produced no image, then the system shall stop the flow with the cause `A2B image <A or B>: flow block <n> produced no image (failed or skipped upstream)`. |
| R-FLOW-A2B.10 | If | If the flow-A2B report cannot be written, then the system shall end the block error with the summary `report write failed` and keep the flow running. |
| R-FLOW-A2B.11 | When | When the flow-A2B report is written, the system shall end the block ok with the summary `wrote reports/<file>`. |

#### S15.8 · External step

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-EXT.1 | If | If an external step is not confirmed, then the system shall pause the flow with the summary `paused - waiting for a human: <command or instruction> '<text>' \| LOG '<log>' + OUTPUT '<output>' pending`. |
| R-FLOW-EXT.2 | When | When a confirmed external step runs, the system shall read a relative log path and a relative output path under the open project folder. |
| R-FLOW-EXT.3 | If | If a confirmed step's log file does not exist, then the system shall stop the flow with the summary `external step refused` and the cause `log '<log>' does not exist - the log is mandatory evidence, never optional`. |
| R-FLOW-EXT.4 | If | If a confirmed step's output file does not exist, then the system shall stop the flow with the summary `external step refused` and the cause `output '<output>' does not exist - run the external step before confirming`. |
| R-FLOW-EXT.5 | When | When a confirmed step's log and output exist, the system shall copy the output into the open project folder as S5 copies a file. |
| R-FLOW-EXT.6 | If | If the copy is refused, then the system shall stop the flow with the summary `external step copy failed` and the cause `<error type>: <message>`. |
| R-FLOW-EXT.7 | When | When the copy succeeds, the system shall end the block ok with the summary `log '<log file>' received · output copied to <copy name> (session)`. |
| R-FLOW-EXT.8 | U | The system shall leave the working image unchanged by an external step. |
| R-FLOW-EXT.9 | When | When a confirmed external step has copied its output, the system shall read that copy in place of the file named by each project ref of a later block of the same run that names `<project folder>/<output file name>`. |
| R-FLOW-EXT.10 | When | When a PATCH block reads an external step's copy in place of its change document ref or of its effective A2L ref, the system shall give the copy's file name in place of that ref in each report that lists the block's changes. |
| R-FLOW-EXT.11 | When | When a confirmed external step copies an output whose content differs from the file under the output file name, the system shall leave that file's name and content unchanged. |
| R-FLOW-EXT.12 | When | When a block reads an external step's copy in place of a ref, the system shall end that block's summary with the read suffix, once for each such ref in the order the block reads its refs, placed before the final token `unresolved` when the summary ends with that token. |
| R-FLOW-EXT.13 | When | When a LOAD block of a chain reads an external step's copy in place of its image ref, the system shall write that input's line of the chain-set report's Input provenance as `- Chain <name> input <j>: <ref> [bound] path=` + the copy's path in a code span + the read suffix. |
| R-FLOW-EXT.14 | If | If a confirmed step's relative log path or relative output path climbs above the open project folder, then the system shall stop the flow with the summary `external step refused` and the cause `<log or output> '<path as given>' climbs above the project folder - give an absolute path for a file outside the project`. |

#### S15.9 · Run status (CTX-FLOW)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-STATUS.1 | If | If a block stopped the flow, then the system shall end the run error. |
| R-FLOW-STATUS.2 | If | If no block stopped the flow and a block paused it, then the system shall end the run paused. |
| R-FLOW-STATUS.3 | If | If the flow neither stopped nor paused and a block ended notices or error or has a finding, then the system shall end the run completed-with-issues. |
| R-FLOW-STATUS.4 | When | When the flow neither stopped nor paused and every block ended ok without a finding, the system shall end the run ok. |
| R-FLOW-STATUS.5 | When | When a run ends, the system shall record the working image's ranges, and the ranges before the first CRC block. |

#### S15.10 · The flow report (CTX-FLOWREPORT; from S0 LLR-143.1, LLR-156.4)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-RPT.1 | When | When a REPORT block runs, the system shall write a flow report of the blocks before it into `<project>/reports/`. |
| R-FLOW-RPT.2 | U | The system shall write the sections of CTX-FLOWREPORT in their order. |
| R-FLOW-RPT.3 | If | If the flow stopped before the REPORT block, then the system shall give the report the status FAILED. |
| R-FLOW-RPT.13 | If | If the flow did not stop and a block before the report ended notices or error, has a finding, or left an entry not applied or refused, then the system shall give the report the status COMPLETED WITH ISSUES. |
| R-FLOW-RPT.14 | When | When every block before the report ended ok without a finding and no entry was left unapplied or refused, the system shall give the report the status CLEAN. |
| R-FLOW-RPT.4 | If | If the flow is paused when a REPORT block runs, then the system shall give the report the status PAUSED. |
| R-FLOW-RPT.5 | U | The system shall list every applied entry in Change attribution, every entry not applied in Not applied and every refusal in Refusals. |
| R-FLOW-RPT.6 | U | The system shall write every text taken from a file or typed by the operator into the report as inert Markdown. |
| R-FLOW-RPT.7 | U | The system shall write paths into the flow report relative to the project folder, never absolute. |
| R-FLOW-RPT.8 | U | The system shall keep the flow report within the limits of CTX-FLOWREPORT. |
| R-FLOW-RPT.9 | U | The system shall write each footprint range as its first and last address and the byte total as the number of bytes in the ranges. |
| R-FLOW-RPT.10 | If | If the flow report cannot be written, then the system shall end the REPORT block error with the summary `report write failed` and keep the flow running. |
| R-FLOW-RPT.11 | When | When the flow report is written, the system shall end the REPORT block ok with the summary `wrote reports/<file>`. |
| R-FLOW-RPT.12 | U | The system shall write the flow report and the chain-set report as S12 R-TUI-097.1 states: UTF-8 with LF line ends on every host. |
| R-FLOW-RPT.15 | When | When the system composes the flow report of the same run state twice at the same instant, the system shall produce the same report text both times. |

#### S15.11 · Flow files (CTX-FLOWFILE; from S0 HLR-015, LLR-015.1, LLR-015.2)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-FILE.1 | When | When the operator saves a flow, the system shall write it as a flow file under its saved name. |
| R-FLOW-FILE.2 | If | If a flow file of that saved name exists, then the system shall save under `<name>_<N>.json` with the lowest free N from 1. |
| R-FLOW-FILE.3 | If | If the typed name is empty after cleaning, then the system shall write no file. |
| R-FLOW-FILE.4 | U | The system shall keep every field of every block kind through a save and a load. |
| R-FLOW-FILE.5 | If | If a flow file breaks a rule of CTX-FLOWFILE, then the system shall load nothing from it. |
| R-FLOW-FILE.6 | If | If a flow file breaks rules of CTX-FLOWFILE, then the system shall give one finding per broken rule with its code. |
| R-FLOW-FILE.7 | When | When the system loads a flow file, the system shall check its size before it reads it. |
| R-FLOW-FILE.8 | When | When the system loads a flow file, the system shall open none of the files its refs name. |
| R-FLOW-FILE.9 | When | When the operator imports a flow file, the system shall copy it into the flows home as S5 copies a file, with a 1 MiB limit. |
| R-FLOW-FILE.10 | U | The system shall list the saved flows as the file names of the flows home without `.json`, sorted. |

**(from batch-100 HLR-171b: LLR-171.4i)**

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-FILE.11 | If | If the flows home passes through a link or resolves to a folder outside the work area, then the system shall save no flow file. |
| R-FLOW-FILE.12 | When | When the operator saves a flow under a file stem of at most 64 characters, the system shall write that file stem as the flow file's `name`. |
| R-FLOW-FILE.13 | If | If the file stem of a flow being saved is longer than 64 characters, then the system shall write the first 64 characters of the file stem as the flow file's `name`. |
| R-FLOW-FILE.14 | If | If a link in the flows home has the name of a flow file that the save would write, then the system shall write no byte through that link. |

#### S15.12 · Chain-set runs (CTX-CHAIN; from S0 HLR-019, LLR-018.2, LLR-019.1, LLR-019.2, LLR-155.5)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-CHAIN.1 | When | When a chain set runs, the system shall run each lane's flow with that lane's bound LOAD refs. |
| R-FLOW-CHAIN.2 | U | The system shall leave the lane's flow file unchanged by its bound refs. |
| R-FLOW-CHAIN.3 | When | When a chain set runs in sequential mode, the system shall run the lanes one after the other in lane order. |
| R-FLOW-CHAIN.4 | When | When a chain set runs in parallel mode, the system shall start every lane before it waits for any. |
| R-FLOW-CHAIN.5 | If | If a lane stops or raises, then the system shall still run the other lanes. |
| R-FLOW-CHAIN.6 | U | The system shall report the lanes' outcomes in lane order. |
| R-FLOW-CHAIN.7 | If | If two or more lanes write a WRITE-OUT file of the same name, ignoring case, then the system shall run no lane and give the reason `Chain set not run: lanes '<lane>', '<lane>' <both or all> write '<name>' — give each lane its own output name. Nothing written.` |
| R-FLOW-CHAIN.8 | If | If a chain set has no lane, then the system shall run nothing and give the reason `no chains in set - nothing was executed`. |
| R-FLOW-CHAIN.9 | When | When the operator confirms a lane's external step, the system shall run that lane again with every step confirmed so far in its current wait. |
| R-FLOW-CHAIN.10 | U | The system shall give each report of a run a name no other file holds, also when lanes write reports in the same second. |

#### S15.13 · The chain-set report (CTX-FLOWREPORT; from S0 HLR-020, LLR-020.2, LLR-156.3)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-CHAIN.11 | When | When a chain set has run, the system shall write a chain-set report into `<project>/reports/`. |
| R-FLOW-CHAIN.12 | U | The system shall write the sections of the chain-set report of CTX-FLOWREPORT in their order. |
| R-FLOW-CHAIN.13 | U | The system shall write one Input provenance line per LOAD ref each lane read, with its resolved path, or an empty path when the ref was refused. |
| R-FLOW-CHAIN.14 | U | The system shall record the run's mode in the chain-set report. |
| R-FLOW-CHAIN.15 | U | The system shall list per lane its written files, its entries not applied, its refusals and its findings, or `none`. |
| R-FLOW-CHAIN.16 | U | The system shall show each lane's status in the Chain ledger with the mark `✓` ok, `◈` completed-with-issues, `✗` error or `□` paused. |
| R-FLOW-CHAIN.17 | U | The system shall write every lane name, set name, ref and message into the chain-set report as inert Markdown. |
| R-FLOW-CHAIN.18 | If | If the chain-set report cannot be written, then the system shall keep the lanes' outcomes and give the reason `chain-set report write failed: <error type>: <message>`. |
| R-FLOW-CHAIN.19 | When | When a lane's confirm re-run ends, the system shall write a chain-set report of that lane alone into `<project>/reports/`. |
| R-FLOW-CHAIN.20 | When | When a lane's confirm re-run ends, the system shall record the line `- **Mode:** confirm re-run` in that run's chain-set report. |

#### S15.14 · Chain-set files (CTX-CHAIN; from S0 HLR-021, LLR-021.1, LLR-021.2)

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-SET.1 | When | When the operator saves a chain set, the system shall write a chain-set file with each lane's name, template, bound LOAD refs and last written files. |
| R-FLOW-SET.2 | If | If the chain set has no lane or its name is empty after cleaning, then the system shall write no file. |
| R-FLOW-SET.3 | If | If a chain-set file of that saved name exists, then the system shall save under `<name>_<N>.json` with the lowest free N from 1. |
| R-FLOW-SET.4 | If | If a chain-set file breaks a rule of CTX-CHAIN, then the system shall load nothing from it. |
| R-FLOW-SET.5 | When | When the system loads a chain-set file, the system shall load each lane's template from the flows home. |
| R-FLOW-SET.6 | U | The system shall list the saved chain sets as the file names of the flowsets home without `.json`, sorted. |

**(from batch-100 HLR-171b: LLR-171.4j)**

| Id | Form | Requirement |
|---|---|---|
| R-FLOW-SET.7 | If | If the flowsets home passes through a link or resolves to a folder outside the work area, then the system shall save no chain-set file. |
| R-FLOW-SET.8 | If | If a link in the flowsets home has the name of a chain-set file that the save would write, then the system shall write no byte through that link. |
| R-FLOW-SET.9 | When | When the operator saves a chain set under a file stem of at most 64 characters, the system shall write that file stem as the chain-set file's `name`. |
| R-FLOW-SET.10 | If | If the file stem of a chain set being saved is longer than 64 characters, then the system shall write the first 64 characters of the file stem as the chain-set file's `name`. |



<a id="s16"></a>

## S16 · Flow Builder UI

### Context notes (informative)

Block kinds, statuses, run statuses, flow files and chain sets are S15's (CTX-FLOW, CTX-FLOWFILE, CTX-CHAIN). Colours and glyphs below are today's; D16-27 and D16-28 put them through a prototype round.

#### CTX-BUILDER · The Flow Builder (S16.1 … S16.6)

```text
Flow Builder    Rail window (S6: position 9, key 8). Header "Flow Builder" with the
                📂 Open flows/ chip and the ? chip (S5, S7). Then, top to bottom:
  ribbon        "Flow: <name>  · saved|· unsaved  <kind summary>" and, at the right,
                "session <project folder, tail kept>" or "session (no active project)".
  pipeline      The chain as one row of cards joined by cables "───▶"; with no block:
                "No blocks yet — a chain starts with ◉ LOAD: pick it below, type the
                image file, press Add."
  palette       "add block" and one chip per kind: ◉ LOAD · ▣ PATCH · ✓ CHECK · ⊕ CRC ·
                ▼ WRITE-OUT · ⏚ A2B-DIFF · » EXT-STEP
  add form      The chosen kind's tag, its inputs, then "+ Add".
  clip row      "copy block #" box (empty means the last block), Copy, Paste, the
                clipboard status, "Variables (<n>)".
  variables     "variable" box, "value" box, "+ Add var", then the variable list;
                hidden until Variables is pressed.
  notice        One warning line; hidden when empty.
  foot row      Run (the one filled control), Clear, Save…, Load…
  result        The last run's result, or "No run yet — Run executes this chain against
                the loaded image; the block verdicts land here."
  legend        ◉ load ▣ patch ✓ check ⊕ CRC ▼ write-out ⏚ A2B diff » external step
                [≡ report, while the chain has one] ─ cable ▶ feeds the next block
add inputs      LOAD "image file" · PATCH "change doc" · CHECK "check doc" and gating
                (advisory, block-own-op) · CRC "CRC template" · WRITE-OUT "output file" ·
                A2B-DIFF "image A", "image B" (a file name, or #<n> for the image after
                block n) · EXT-STEP "mode" (Terminal, Manual), "command" or
                "instruction", "log", "output file".
card            "<n>" on the top border; "<glyph> <KIND>"; what it does; each input as
                "in · <name>" and its value; a note; "out" and the output.
clip            A ref or path keeps its tail, a label or command its head; the cut
                side ends or starts with "…".
card width      The pipeline width shared by the cards, at least 21 columns; a longer
                chain scrolls sideways inside the pipeline frame.
result          The banner; one node per block: "<glyph> <kind> <status>", the summary,
                the findings (warning colour), the diagnostics (error colour); the
                memory ribbon (48 cells: █ mapped, ░ gap) and "<n> range(s) · 0x<low>‥
                0x<high>"; "before:" and "after:" ribbons when a CRC grew the image;
                "wrote <path>" per written file; then the run's own diagnostics.
banner          CLEAN · NOTICES (issues, no block in error) · ISSUES · FAILED ·
                PAUSED - WAITING FOR A HUMAN
block glyph     ● ok · ◈ notices · ✗ error · ○ skipped · □ waiting
Save flow as:   Name box (prefilled with the flow name), the hint "Name is sanitised
                (letters, numbers, - _); identity is the filename.", the notice line,
                Save, Cancel.
Load flow:      The saved flows (S15 R-FLOW-FILE.10), the import line, Import…, Load,
                Cancel.
Discard unsaved "Loading '<name>' replaces the current unsaved flow.", Discard, Cancel.
flow edits?
```

#### CTX-FXSCREEN · Flow Execution (S16.7 … S16.10)

```text
Flow Execution  Rail window (S6: position 10, key ]). Header "Flow Execution" with the
                📂 Open session chip and the ? chip (S5, S7). Then:
  ribbon        "Set: <set name>  · saved|· unsaved" … "session <folder>", Import…,
                the mode switch "sequential · parallel", Run (filled).
  set row       "set name" box, Save Set, "saved sets" list ("flowsets/<name>.json", or
                "(no saved sets)"), Load Set.
  notice        One warning line; hidden when empty.
  lanes         One lane per imported flow, top to bottom; with none: "No chains yet —
                Import… adds a lane from a saved flow."
  REQUIRED      "log + output file: REQUIRED for <lane> · press c to confirm", shown
                while a lane waits.
  run log       At most 8 lines. Before any run: "No run yet — Run executes every lane."
                With more: "… <k> earlier lines — the full log is in the run report",
                then the newest 7.
  legend        ▓ done ░ not run / skipped ✗ error ◇ notices □ waiting for a human
                ▪ owed before the lane goes on
lane            Head "<mark> <lane> · <status>[ at #<n>][ · <mm:ss.mmm>] · <n> blocks
                [ · tpl <template>][ · wrote <files>]"; red pending lines; one row of
                cards joined by cables; Confirm after the last card while it waits.
lane status     ░ not run · ▓ done · ◇ done with notices · ✗ failed · □ waiting for a human
card            Border title "<glyph> <KIND>". LOAD: the ref box, Bind, "fmt <type>".
                Other kinds: two io lines. Then "<mark> <status word>".
cable mark      □ into a waiting block; else ▓ ok, ◇ notices, ✗ error, ░ skipped /
                waiting / not run.
pending lines   "▪ '<ref>' missing - re-bind" per reloaded ref whose file is gone;
                "▪ log '<log>' pending" and "▪ output file not confirmed — waiting for a
                human" while the lane waits.
attention lane  The first lane, in lane order, that waits at a step it has not confirmed.
log lines       Per lane and run: "<mm:ss.mmm> <lane> · started" (a confirm re-run:
                "· re-run after confirming the external step (block <i>/<n>)"), then
                "<mm:ss.mmm> <mark> <lane>" and one of:
                  " · done" or " · done with notices", then
                  [" · PATCH: <k> of <n> entries not applied (0x<address> <disposition>)"]
                  [" · <the CRC absent-bytes finding>"] [" · wrote <files>"]
                  " · block <i>/<n> <KIND> — <cause> · chain halted"
                  " · WAITING FOR A HUMAN — external step (block <i>/<n>) · log '<log>'
                  pending"
dwell           0.5 s: how long the attention lane must have waited before c confirms it.
```

---

### Requirements


#### S16.1 · The Flow Builder window (CTX-BUILDER; R-TUI-059 screen half, from S0 HLR-146, LLR-146.1, 146.5, 146.11)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-059.20 | U | The system shall offer the Flow Builder of CTX-BUILDER as a rail window. |
| R-TUI-059.21 | U | The system shall show the parts of the Flow Builder in the order of CTX-BUILDER. |
| R-TUI-059.22 | U | The system shall show the flow's name and its saved state on the ribbon. |
| R-FB-RIB.1 | When | When the chain or the variables change after a load or a save, the system shall show `· unsaved` on the ribbon. |
| R-FB-RIB.2 | While | While a project is open, the system shall show the project folder on the ribbon. |
| R-FB-RIB.3 | U | The system shall show every name, ref, command, path and finding on the Flow Builder as plain text, never as markup. |
| R-FB-RIB.4 | When | When the operator presses Space on a chip of a Flow window, the system shall press that chip. |
| R-FB-RIB.5 | While | While the Flow Builder is shown at 118 columns by 54 rows or more, the system shall keep the foot row in view without scrolling. |
| R-FB-RIB.6 | While | While the Flow Builder is shown at less than 118 columns or less than 54 rows, the system shall keep every control reachable by scrolling. |

#### S16.2 · Adding blocks (CTX-BUILDER; from S0 HLR-146, LLR-146.2, 146.3, 146.14, HLR-014, HLR-142)

| Id | Form | Requirement |
|---|---|---|
| R-FB-ADD.1 | When | When the operator presses a kind chip, the system shall show only that kind's add inputs. |
| R-FB-ADD.2 | When | When the operator presses a kind chip, the system shall clear the notice. |
| R-FB-ADD.3 | When | When the operator presses + Add with the chosen kind's inputs filled, the system shall append a block of that kind to the chain. |
| R-FB-ADD.4 | If | If a required add input is empty, then the system shall add nothing and show the notice `Add needs <field> — nothing added`. |
| R-FB-ADD.5 | If | If a path input of the add form holds a NUL character, then the system shall add nothing and show the notice `Add refused: [FLOW-UNSAFE-REF] <KIND> <field> holds a NUL character - not a path`. |
| R-FB-ADD.6 | If | If an A2B binding is empty or malformed, then the system shall add nothing and show the notice `A2B wiring refused: empty or malformed binding — use a file name or #<n> (a flow output).` |
| R-FB-ADD.7 | If | If the A2B bindings break S15 R-FLOW-A2B.2 … .4, then the system shall add nothing and show the notice `A2B wiring refused: <reasons, separated by "; ">`. |
| R-FB-ADD.8 | If | If an EXT-STEP's command or instruction is empty, then the system shall add nothing and show the notice `External step refused: <the exact command or the instruction> to run outside the app is missing.` |
| R-FB-ADD.9 | If | If an EXT-STEP's log is empty, then the system shall add nothing and show the notice `External step refused: the log file is required (the record of the step, never optional).` |
| R-FB-ADD.10 | If | If an EXT-STEP's output file is empty, then the system shall add nothing and show the notice `External step refused: the output file is missing (an absolute path is preferred).` |
| R-FB-ADD.11 | If | If an added block breaks a rule of S15 CTX-FLOWFILE, then the system shall add nothing and show the notice `Add refused: <first finding message>`. |
| R-FB-ADD.12 | When | When the operator adds a LOAD or WRITE-OUT block whose file name ends in `.hex` or `.ihex`, ignoring case, the system shall declare it Intel HEX. |
| R-FB-ADD.13 | When | When the operator adds a LOAD or WRITE-OUT block whose file name has any other ending, the system shall declare it S19. |
| R-FB-ADD.14 | When | When the operator sets the EXT-STEP mode to Terminal, the system shall label its text box `command`. |
| R-FB-ADD.15 | When | When the operator sets the EXT-STEP mode to Manual, the system shall label its text box `instruction`. |
| R-FB-ADD.16 | U | The system shall offer a REPORT kind in the palette. |
| R-FB-ADD.17 | U | The system shall offer an A2L reference input for LOAD and PATCH blocks. |
| R-FB-ADD.18 | When | When a block is added, the system shall clear the add inputs it used. |

#### S16.3 · The pipeline (CTX-BUILDER; from S0 LLR-146.1, 146.4, 146.6)

| Id | Form | Requirement |
|---|---|---|
| R-FB-PIPE.1 | U | The system shall show the chain as one row of cards in block order, with one cable between neighbours. |
| R-FB-PIPE.2 | U | The system shall give every card the same width, at least 21 columns. |
| R-FB-PIPE.3 | If | If the cards do not fit the pipeline's width, then the system shall scroll the pipeline sideways inside its frame. |
| R-FB-PIPE.4 | U | The system shall clip card texts as CTX-BUILDER clip. |
| R-FB-PIPE.5 | U | The system shall paint CRC cards in the CRC colour. |

#### S16.4 · Copy, paste and variables (CTX-BUILDER; funnel is S15 R-FLOW-FUNNEL)

| Id | Form | Requirement |
|---|---|---|
| R-FB-CLIP.1 | When | When the operator presses Copy with the block box empty, the system shall copy the last block and show `clipboard: <kind>`. |
| R-FB-CLIP.2 | When | When the operator presses Copy with a block number n, the system shall copy block n and show `clipboard: <kind>`. |
| R-FB-CLIP.3 | If | If the block number names no block, then the system shall show the notice `Copy refused: there is no block #<n> (the chain has <k>).` |
| R-FB-CLIP.4 | If | If the chain is empty when the operator presses Copy, then the system shall show the notice `Copy refused: the chain is empty.` |
| R-FB-CLIP.5 | When | When the operator presses Paste, the system shall append a new block equal to the copied one and show `pasted: <kind>`. |
| R-FB-CLIP.6 | If | If nothing was copied, then the system shall show the notice `Paste: the clipboard is empty - nothing to paste.` |
| R-FB-CLIP.7 | If | If no project is open when the operator presses Paste, then the system shall show the notice `Paste refused: load a project first (the paste is checked against the session directory).` |
| R-FB-CLIP.8 | If | If the pasted block breaks a rule of S15 CTX-FLOWFILE, then the system shall add nothing and show the notice `Paste refused: <first finding message>`. |
| R-FB-VAR.1 | When | When the operator presses Variables, the system shall show or hide the variable editor and list. |
| R-FB-VAR.2 | U | The system shall label the Variables chip `Variables (<n>)`, n the number of declared variables. |
| R-FB-VAR.3 | When | When the operator presses + Add var with a valid name and value, the system shall declare the variable, replacing the value of a variable of the same name. |
| R-FB-VAR.4 | If | If the name is not 1 to 32 characters of `A-Z`, `0-9` and `_`, then the system shall show the notice `Variable refused: the name must be a placeholder [A-Z0-9_] (e.g. BOOST) - no lower case, no spaces.` |
| R-FB-VAR.5 | If | If the value is empty, then the system shall show the notice `Variable refused: the value cannot be empty.` |
| R-FB-VAR.6 | If | If the value is longer than 256 characters or the flow already has 32 variables, then the system shall show the notice `Variable refused: at most 32 variables, each value at most 256 characters.` |
| R-FB-VAR.7 | U | The system shall list each variable as `${<NAME>} = <value>`, or `no variables — ${NAME} placeholders in change docs pass through unchanged` when there is none. |

#### S16.5 · Run, Clear and the result (CTX-BUILDER; R-TUI-059 screen half)

| Id | Form | Requirement |
|---|---|---|
| R-TUI-059.23 | When | When the operator presses Run, the system shall run the chain once over the open project as S15 states. |
| R-TUI-059.24 | If | If no project is open when the operator presses Run, then the system shall show a FAILED result with `no project loaded - load a project first`. |
| R-TUI-059.25 | U | The system shall show every widget with an id of the Flow Builder in at least one state of the Flow Builder. |
| R-FB-RUN.1 | If | If the chain is empty when the operator presses Run, then the system shall show the notice `No blocks to run — add a block first.` |
| R-FB-RUN.2 | When | When a run ends, the system shall show the result of CTX-BUILDER. |
| R-FB-RUN.3 | If | If a run completed with issues and no block ended error, then the system shall show the banner NOTICES. |
| R-FB-RUN.4 | U | The system shall keep the screen responsive while a run is in progress. |
| R-FB-RUN.5 | When | When a Builder run reaches an external step, the system shall pause the run there. |
| R-FB-RUN.6 | When | When the operator presses Clear, the system shall empty the chain, the variables, the clipboard, the notice and the result. |
| R-FB-RUN.7 | If | If the flow has unsaved changes when the operator presses Clear, then the system shall ask `Discard unsaved flow edits?` first. |

#### S16.6 · Save, load and import a flow (CTX-BUILDER; from S0 HLR-015, LLR-015.1, LLR-015.2)

| Id | Form | Requirement |
|---|---|---|
| R-FB-SAVE.1 | When | When the operator presses Save…, the system shall open the dialog `Save flow as:` of CTX-BUILDER. |
| R-FB-SAVE.2 | If | If a flow of the cleaned typed name exists, then the system shall show the notice `(exists — saves as <name>_<N>.json)`. |
| R-FB-SAVE.3 | If | If the name box is empty when the operator presses Save, then the system shall keep the dialog open. |
| R-FB-SAVE.4 | When | When a flow is saved, the system shall show `✓ saved flows/<name>.json` in the result area. |
| R-FB-SAVE.5 | When | When a flow is saved, the system shall show its saved name on the ribbon with `· saved`. |
| R-FB-SAVE.6 | If | If the typed name is empty after cleaning, then the system shall show the status `Flow name is empty after sanitising - not saved.` |
| R-FB-SAVE.7 | If | If no project is open when the operator presses Save… or Load…, then the system shall show a FAILED result with `no project loaded - load or save a project first`. |
| R-FB-SAVE.8 | If | If a flow is not saved because its flows home passes through a link or resolves outside the work area (S15 R-FLOW-FILE.11), then the system shall show the status `Flow not saved - the project's flows folder is a link or is outside the work area.` |
| R-FB-LOAD.1 | When | When the operator presses Load…, the system shall open the dialog `Load flow:` of CTX-BUILDER. |
| R-FB-LOAD.2 | When | When the operator presses Load on a listed flow, the system shall load that flow file into the Builder. |
| R-FB-LOAD.3 | If | If the flow has unsaved changes when a flow loads, then the system shall ask `Discard unsaved flow edits?` first. |
| R-FB-LOAD.4 | When | When the operator presses Cancel in `Discard unsaved flow edits?`, the system shall keep the current chain. |
| R-FB-LOAD.5 | When | When a flow loads, the system shall show its file name on the ribbon with `· saved` and the empty result. |
| R-FB-LOAD.6 | If | If the flow file is refused (S15 R-FLOW-FILE.5), then the system shall keep the chain and show the card `✗ LOAD REJECTED — flows/<name>.json (<n> findings)`, one line `[<code>] <message>` per finding, and `Current flow unchanged.` |
| R-FB-LOAD.7 | If | If the flow file is refused, then the system shall show `load refused: flows/<name>.json — this chain is kept` on the pipeline frame. |
| R-FB-LOAD.8 | When | When the operator presses Import…, the system shall open the system's file picker for `.json` files. |
| R-FB-LOAD.9 | When | When the operator picks a file to import, the system shall copy it as S15 R-FLOW-FILE.9 states, add it to the list and show `imported flows/<file>`. |
| R-FB-LOAD.10 | If | If the import is refused, then the system shall show `import refused: <error type>` in the dialog. |
| R-FB-LOAD.11 | If | If no file picker is available, then the system shall show `import unavailable in this environment` in the dialog. |

#### S16.7 · Flow Execution: lanes and binding (CTX-FXSCREEN; from S0 HLR-017, 018, LLR-017.1, 017.2, 018.1, HLR-147, LLR-147.2, 147.4)

| Id | Form | Requirement |
|---|---|---|
| R-FX-SCR.1 | U | The system shall offer the Flow Execution of CTX-FXSCREEN as a rail window. |
| R-FX-SCR.2 | U | The system shall show the parts of the Flow Execution in the order of CTX-FXSCREEN. |
| R-FX-SCR.3 | U | The system shall show every lane name, set name, ref, command and path on the Flow Execution as plain text, never as markup. |
| R-FX-SCR.4 | U | The system shall show every widget with an id of Flow Execution in at least one state of Flow Execution. |
| R-FX-LANE.1 | When | When the operator presses Import…, the system shall open the dialog `Load flow:` of CTX-BUILDER. |
| R-FX-LANE.2 | When | When the operator loads a flow from that dialog, the system shall add a lane for it below the others. |
| R-FX-LANE.3 | If | If a lane of that name exists, then the system shall name the new lane `<name>_<N>` with the lowest free N from 1. |
| R-FX-LANE.4 | If | If the flow file is refused, then the system shall keep the lanes and show the notice `import refused: flows/<name>.json — [<code>] <message>`. |
| R-FX-LANE.5 | If | If no project is open when the operator presses Import…, then the system shall show the notice `import refused: no project loaded - load or save a project first`. |
| R-FX-LANE.6 | When | When a lane is added, the system shall show in each LOAD card's box the ref that lane reads. |
| R-FX-LANE.7 | When | When the operator presses Bind on a LOAD card, the system shall bind that lane's LOAD ref to the box's text. |
| R-FX-LANE.8 | U | The system shall leave every other lane's refs unchanged by a Bind. |
| R-FX-LANE.9 | If | If the box is empty when the operator presses Bind, then the system shall show the notice `binding refused: lane '<lane>' input <n> needs a non-empty ref`. |
| R-FX-LANE.10 | If | If the box holds the ref the lane already reads, then the system shall change nothing on Bind. |
| R-FX-LANE.11 | When | When a lane's binding changes, the system shall drop that lane's confirmed external steps. |
| R-FX-LANE.12 | U | The system shall give every card of every lane the same width, so the k-th cards line up. |

#### S16.8 · Flow Execution: Run and the run log (CTX-FXSCREEN; from S0 HLR-019, 020, LLR-020.1, HLR-147, LLR-147.1, 147.8, 147.9, 147.10)

| Id | Form | Requirement |
|---|---|---|
| R-FX-RUN.1 | When | When the operator presses Run, the system shall run the lanes as a chain set (S15) in the mode the switch shows. |
| R-FX-RUN.2 | When | When the operator presses or clicks the mode switch, the system shall switch between sequential and parallel. |
| R-FX-RUN.3 | When | When the Flow Execution first shows, the system shall show the mode sequential. |
| R-FX-RUN.4 | If | If there is no lane when the operator presses Run, then the system shall show the log line `No chains to run — Import… adds a lane first.` |
| R-FX-RUN.5 | If | If no project is open when the operator presses Run, then the system shall show the log line `✗ no project loaded - load or save a project first`. |
| R-FX-RUN.6 | While | While a run is in progress, the system shall disable Run and every Confirm. |
| R-FX-RUN.7 | U | The system shall keep the screen responsive while a run is in progress. |
| R-FX-RUN.8 | When | When a run ends, the system shall show each lane's head, card statuses and cable marks of CTX-FXSCREEN from that run. |
| R-FX-RUN.9 | When | When a run ends, the system shall replace the run log with the log lines of CTX-FXSCREEN for that run. |
| R-FX-RUN.10 | If | If the run log holds more than 8 lines, then the system shall show the earlier-lines line and the newest 7. |
| R-FX-RUN.11 | If | If the chain set is refused (S15 R-FLOW-CHAIN.7), then the system shall show the reason in the run log and on the status line. |
| R-FX-RUN.12 | If | If a run raises an error, then the system shall show the log line `✗ run failed - <error type>: <first line of the message>`, at most 160 characters. |
| R-FX-RUN.13 | When | When a run ends, the system shall show the chain-set report's path in the run log. |
| R-FX-RUN.14 | U | The system shall use the typed set name for the report of a run and of a confirm re-run. |
| R-FX-SIZE.1 | While | While the Flow Execution is shown at 118 columns by 54 rows or more, the system shall show Import…, the mode switch, Run, Save Set and Load Set without scrolling. |
| R-FX-SIZE.2 | While | While the Flow Execution is shown at less than 118 columns or less than 54 rows, the system shall keep every control reachable by scrolling. |

#### S16.9 · Waiting and confirming (CTX-FXSCREEN; from S0 HLR-147, LLR-147.3, 147.13)

| Id | Form | Requirement |
|---|---|---|
| R-FX-WAIT.1 | While | While a lane waits at an external step, the system shall show its pending lines and its Confirm. |
| R-FX-WAIT.2 | While | While a lane waits, the system shall paint its waiting elements in the waiting colour, which no other element of the Flow windows uses. |
| R-FX-WAIT.3 | While | While an attention lane exists, the system shall show the REQUIRED line naming it. |
| R-FX-WAIT.4 | When | When the attention lane changes, the system shall scroll its waiting card and its Confirm into view without moving the focus. |
| R-FX-WAIT.5 | When | When the operator presses a waiting lane's Confirm, the system shall run that lane again as S15 R-FLOW-CHAIN.9 states. |
| R-FX-WAIT.6 | When | When the operator presses `c` and the attention lane has waited for the dwell, the system shall confirm it with the status `Confirmed <lane> — re-running from block <i>/<n>.` |
| R-FX-WAIT.7 | If | If the attention lane has waited less than the dwell when the operator presses `c`, then the system shall show the status `c ignored — <lane> started waiting a moment ago. Press c again to confirm.` |
| R-FX-WAIT.8 | If | If no lane waits when the operator presses `c`, then the system shall show the status `c: no lane is waiting for confirmation.` |
| R-FX-WAIT.9 | If | If a run is in progress when the operator presses `c`, then the system shall show the status `c: a run is in progress — wait for it to finish.` |
| R-FX-WAIT.10 | While | While another window is shown, the system shall ignore `c`. |
| R-FX-WAIT.11 | U | The system shall confirm each waiting step of a lane at most once. |
| R-FX-WAIT.12 | If | If a confirm re-run stops the flow, then the system shall show the status `<lane> failed at block <i>/<n> — <cause>; Run re-runs the set.` |
| R-FX-WAIT.13 | If | If a confirm re-run raises an error or the lane no longer waits there, then the system shall add the log line `✗ <lane> · confirm re-run failed - <reason>` and keep the lane waiting, unconfirmed. |

#### S16.10 · Save and load a chain set (CTX-FXSCREEN; from S0 HLR-021, LLR-021.2)

| Id | Form | Requirement |
|---|---|---|
| R-FX-SET.1 | When | When the operator presses Save Set, the system shall save the lanes as a chain set under the typed set name (S15 R-FLOW-SET.1). |
| R-FX-SET.2 | When | When a chain set is saved, the system shall show its saved name on the ribbon with `· saved`. |
| R-FX-SET.3 | When | When a chain set is saved, the system shall refresh the saved sets list. |
| R-FX-SET.4 | If | If the chain set is not saved (S15 R-FLOW-SET.2), then the system shall show the status `Chain set not saved - the set is empty or the name sanitised away.` |
| R-FX-SET.5 | If | If no project is open when the operator presses Save Set or Load Set, then the system shall show the status `No project loaded - load or save a project first.` |
| R-FX-SET.6 | When | When the Flow Execution is shown, the system shall fill the saved sets list from the flowsets home. |
| R-FX-SET.7 | When | When the operator presses Load Set with a set chosen, the system shall replace the lanes with that set's lanes. |
| R-FX-SET.8 | If | If the lanes have unsaved changes when the operator presses Load Set, then the system shall ask `Discard unsaved flow edits?` first. |
| R-FX-SET.9 | If | If the chain-set file is refused, then the system shall keep the lanes and show the notice `load refused: flowsets/<name>.json — [<code>] <message>`. |
| R-FX-SET.10 | If | If the chain-set file is refused, then the system shall show the status `Chain set load refused: <first message>`. |
| R-FX-SET.11 | If | If a lane's flow file is missing or refused, then the system shall leave that lane out and name it in the notice `chain(s) skipped, template missing: <lanes>`. |
| R-FX-SET.12 | When | When a chain set loads, the system shall show the notice `<n> chain(s) restored`. |
| R-FX-SET.13 | If | If a loaded lane's bound ref names no file, then the system shall show the pending line `▪ '<ref>' missing - re-bind` on that lane. |
| R-FX-SET.14 | When | When a chain set loads, the system shall show every lane as not run. |
| R-FX-SET.15 | If | If a chain set is not saved because its flowsets home passes through a link or resolves outside the work area (S15 R-FLOW-SET.7), then the system shall show the status `Chain set not saved - the project's flowsets folder is a link or is outside the work area.` |



#### S16.11 · Edit and remove a block (CTX-BUILDER clip row; from batch-102 Inc 6)

| Id | Form | Requirement |
|---|---|---|
| R-B102-FB.1 | When | When the operator activates edit with a valid block number, the system shall open a modal initialized with that block's kind and current field values. |
| R-B102-FB.2 | When | When the operator saves an edited block, the system shall validate the replacement against the current flow, replace only the selected block, refresh pipeline/ribbon and set the dirty flag. |
| R-B102-FB.3 | If | If an edited block fails validation, then the system shall keep the original block, paint the refusal in the modal and leave the flow unchanged. |
| R-B102-FB.4 | When | When the operator confirms remove for a valid block, the system shall remove only that block, preserve variables and clipboard, refresh pipeline/ribbon and set the dirty flag. |
| R-B102-FB-005.1 | If | If the block number is empty, non-numeric or outside `1..N` when the operator activates edit or remove, then the system shall paint `Edit/Remove needs a block # between 1 and <N>.` |
| R-B102-FB-005.2 | If | If the block number is empty, non-numeric or outside `1..N` when the operator activates edit or remove, then the system shall not open a modal or remove anything. |
| R-B102-FB.6 | U | The system shall render file-derived refs and instructions on the block edit and remove surfaces as literal text with zero markup spans. |

#### S16.12 · File refs: resolution source and Browse (from batch-102 Inc 7)

| Id | Form | Requirement |
|---|---|---|
| R-B102-FILE.1 | U | The system shall show on each file-bearing block card the reference with its resolution source, one of `project`, `temp`, `loaded`, `external` or `missing`. |
| R-B102-FILE.2 | When | When the operator activates Browse beside a ref field, the system shall open a chooser listing project files, temp/workarea files and loaded artifacts, plus an external-path input. |
| R-B102-FILE.3 | When | When the operator picks a candidate, the system shall write the corresponding ref field and close the chooser without adding/editing the block. |
| R-B102-FILE.4 | When | When the operator submits an external path, the system shall verify the file exists and is readable, copy it into the active workarea `external/` folder and write the workarea-relative ref into the field. |
| R-B102-FILE-005.1 | If | If there is no active project/workarea when the operator submits an external path, then the system shall refuse external import with `Load or create a project before importing an external file.` |
| R-B102-FILE-005.2 | If | If there is no active project/workarea when the operator submits an external path, then the system shall not copy anything. |
| R-B102-FILE.6 | If | If an external file cannot be read, then the system shall paint `External file not readable: <name>` and leave the ref field unchanged. |
| R-B102-FILE.7 | U | The system shall render file-derived names and paths in the chooser and the card annotations as literal text with zero markup spans. |

<a id="s17"></a>

## S17 · Split / Join / Export

### Context notes (informative)

#### CTX-SJE · Terms (S17.1 … S17.4)

```text
window          Split / Join / Export. The palette opens it (S6 R-TUI-021.10); it has
                no rail item and no rail key.
loaded file     The session's primary (S5 CTX-FILES), or the MAC file in a MAC-only
                session. Its image and ranges: S1 CTX-LOAD.
source          Where the table's rows come from. One is shown at a time:
                ranges · manual · a2l.
row             A name, a base (first address) and a size in bytes.
row span        The addresses base … base + size − 1.
<ii>            A row's position, from 00, at least two digits.
locality line   One line of the manual box: <start>-<end>, two hexadecimal numbers, each
                with or without 0x or 0X. <end> is the last address.
                Example: 0x0000EB00-0x0000EBFF is 256 bytes.
manual box      The multi-line box of the manual source (S7 CTX: multi-line box).
covered byte    An address of a row span that the loaded image holds.
coverage        full (every address of the span covered) · partial · zero (none).
selection       The ticked rows of one source. Each source has its own.
mode            split · join.
gaps            split: skip · fill.    join: concat · fill.
pad byte        0x00 or 0xFF.
format          S19 · HEX · BIN. File extension <ext>: s19, hex, bin.
destination     project: <work area>/<project>/splits/
                common:  <work area>/splits/            (work area: S5 CTX-WORKAREA)
stem            The name of the loaded file without its extension.
export request  The e key, or the EXPORT button.
confirm         A second export request that the system asks for (CTX-SJE-PLAN).
F-23 Split/Join scene  The demo image (S13 CTX-DESIGNER) is loaded; Split / Join /
                Export is open on ranges(4); range_00 and range_02 are ticked; mode
                join, gaps concat, pad byte 0x00, format S19. range_01 (the app
                region, unticked) lies in the join gap.
```

#### CTX-SJE-PLAN · What an export holds (S17.5, S17.6, S17.8)

```text
export file     A file the export writes: one per selected row in split mode, one for
                all selected rows in join mode. A BIN file comes with its sidecar.
split file      An export file of split mode. join file: the one of join mode.
empty file      An export file whose selected rows hold no covered byte.
join span       Join fill: the lowest selected base … the highest last address of the
                selected rows.
join gap        The addresses of the join span that no selected row spans.
conflict byte   An address of a join gap where the loaded image holds a byte that
                differs from the pad byte.
fill file       A split file with gaps fill, or the join file with join fill.
guard file      A fill file whose span is at least 1 MiB (1,048,576 bytes) and whose
                pad bytes are at least 50 % of that span.
guard span      The span of the largest guard file.
```

#### CTX-SJE-BAND · Preview band classes (S17.5)

```text
data       the export writes the image's byte at this address
fill       the export writes the pad byte at this address
conflict   a conflict byte
context    the loaded image holds this address; no export file does
absent     neither the loaded image nor an export file holds this address
band span  split and join fill: the lowest to the highest address of the loaded image
           and the selected row spans. join concat: the bytes of the join file, from
           its first.
```

#### CTX-SJE-FORMAT · Export file formats (S17.6)

```text
S19 export      An S19 file by S8.7 (R-S19-EMIT.1 … .10, CTX-WRITE), with at most 32
                data bytes per data record.
HEX export      An Intel HEX file by S8.7 (R-HEX-EMIT-001.1 … .10, CTX-WRITE).
BIN file        The export file's bytes, nothing else: no address, no header, no
                record structure.
sidecar         One line, 0x<A8> and a line end, ASCII.
line end        CR LF on Windows, LF on other systems.
<A8>            An address as 8 uppercase hexadecimal digits.
```

#### CTX-SJE-NAME · Export file names (S17.7)

```text
segment part    The row name with every character outside A-Z a-z 0-9 _ - replaced by
                _, cut to its first 100 characters.
split name      <stem>_<segment part>.<ext>
join name       <stem>_joined.<ext>
sidecar name    The BIN file's name with .addr in place of .bin.
numbered name   <name>_<N>.<ext>, N = 1, 2, … (S5 CTX-WORKAREA).
name limit      200 characters, counting a two-digit numbered suffix and the extension.
path limit      260 characters, the full path.
staging path    <work area>/temp/.staging/stage-<8 characters>/<name>: where a file is
                written before it is placed.
copy limit      256 MiB, 268,435,456 bytes (S5 CTX-WORKAREA).
```

#### CTX-SJE-TEXT · Texts (S17.3, S17.5, S17.7, S17.8)

```text
notice            A status-line text that also shows as a notification.
size              <n> B below 1 KiB · <x.x> KiB below 1 MiB · <x.xx> MiB from 1 MiB.
<pct>             A percentage with 2 decimals.
file(s)           "file" when the count is 1, else "files".
<raw>             A row name through S1's safe-text rule, first 80 characters.
dropped list      Up to 3 dropped manual lines, without surrounding whitespace, joined
                  by ", ", then " (+<k> more)" when there are more.
split summary     Selected <k>/<n> <noun> · <size> · export → <FORMAT> × <k> file(s) ·
                  intra_gap=<skip|fill>, then " (pad 0x<PP>)" for fill, then
                  " → <destination folder>". One line. <size>: the covered bytes.
concat summary    Join <k> <noun> → 1 file · join=concat · <size> packed from base
                  0x<A8> · <FORMAT> → <destination folder>
fill summary      Join <k> <noun> → 1 file · join=fill · span 0x<A8>–0x<A8> = <size>
                  (packed <size>) · pad 0x<PP> · <FORMAT> → <destination folder>
                  (first and last address of the join span)
  <noun>          segments (a2l) · ranges (ranges) · localities (manual)
confirm reasons   "span guard: <guard span size> span from <size> of data (<pct>% pad)"
                  and "<n> empty file(s) — 0 B of source", in that order, joined by
                  " — ", each when it applies.
refusal notice    Export refused: <reason>, then " — segment <raw> → <segment part>"
                  for each row the reason is about.
written list      "wrote <name>" for up to 3 written files, joined by "; ", then
                  "; +<k> more wrote" when more; then "; reused <name>, <name>, <name>"
                  (" +<k> more" when more) when files were reused.
part-way notice   Export failed: Export stopped: <error>. Already written: <names, or
                  nothing>, then "; reused: <names>" when files were reused.
```

#### CTX-SJE-LAYOUT · The screen today (informative; changes need a prototype round)

```text
Left        SEGMENTS chip line (a2l(<n>) ranges(<n>) manual(<n>), the shown source as
            ‹name(n)›, "[a]ll [n]one"), the table, the manual box (manual source only),
            then one line each: MODE, INTRA GAP / JOIN GAPS (+ PAD when fill), FORMAT,
            DEST, NAMING (‹stem›_‹segment› → <sample>).
Right       Pane titled PREVIEW: output label, band, per-file rows, legend, ruler,
            stats (two lines: metrics, state line), summary, EXPORT  e button.
Widths      Measured screen width ≥ 118: preview 58 columns, band 54 cells.
            < 100: preview 30, per-file rows hidden, stats show the state line only.
            Between: preview 40.
Band        data ▓ #91abec · fill ░ #6b7280 · conflict ▒ #f6ff8f · context · #46557a ·
            absent (space). Every run of one class keeps at least one cell.
Table row   ●/○ selected, name, base 0x<A8>, size, coverage:
            ✓ <size> (green #54efae) · ◐ <covered> of <size> (amber #d9a35b) ·
            ✗ 0 B of <size> (red #fd8383). Narrower tiers shorten the name and the
            coverage text, then drop the size.
Per-file    Split mode with 1 to 6 files: <file label> <band> <size>; an empty file:
rows        ∅ empty — 0 B of source in span.
Output      join: <stem>_joined.<ext> · split: <n> file(s) · ‹<first selected row name>›
label
Ruler       0x<first> … 0x<middle> … 0x<last> address of the band span.
Legend      ▓ data ░ pad ▒ conflict · source ctx (narrow: data pad clash src).
```

---

### Requirements


#### S17.1 · Opening and closing (from S0 HLR-135, LLR-135.6)

The palette entry and closing by a rail key are S6's (R-TUI-021.10, R-TUI-021.11, R-TUI-022.2); the window's keys in the key bar and its help section are S7's.

| Id | Form | Requirement |
|---|---|---|
| R-SEG-OPEN.1 | When | When the operator opens the window, the system shall focus its table. |
| R-SEG-OPEN.2 | When | When the operator presses Esc in the window, the system shall show the window that was shown before it opened. |
| R-SEG-OPEN.3 | When | When the operator opens the window again with the same loaded file, the system shall show the source, selections and settings it had. |
| R-SEG-OPEN.4 | When | When the loaded file changes, the system shall clear the selections of the ranges and a2l sources. |
| R-SEG-OPEN.5 | When | When the loaded file changes, the system shall keep the text of the manual box. |
| R-SEG-OPEN.6 | While | While the window is hidden, the system shall keep the focus out of it. |
| R-SEG-OPEN.7 | While | While the window is hidden, the system shall run no action of the window's keys. |

#### S17.2 · Sources and the table (from S0 LLR-135.7)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-SRC.1 | When | When the operator opens the window for the first time in a session, the system shall show the ranges source. |
| R-SEG-SRC.2 | When | When the operator presses `t`, the system shall show the next source in the order ranges, manual, a2l, ranges. |
| R-SEG-SRC.3 | U | The system shall show the number of rows of each source beside the source's name. |
| R-SEG-SRC.4 | U | The system shall list in the ranges source one row per range of the loaded image, in address order. |
| R-SEG-SRC.5 | U | The system shall name the rows of the ranges source `range_<ii>`. |
| R-SEG-SRC.6 | U | The system shall list in the a2l source one row per MEMORY_SEGMENT of the session's A2L that has a base and a size above 0. |
| R-SEG-SRC.7 | U | The system shall name each row of the a2l source after its MEMORY_SEGMENT. |
| R-SEG-SRC.8 | If | If a MEMORY_SEGMENT has no name, then the system shall name its row `segment_<ii>`, where `<ii>` is the segment's position among the A2L's MEMORY_SEGMENTs. |
| R-SEG-SRC.9 | If | If no A2L is loaded, then the system shall show in the a2l source the note `no A2L loaded — load one (^L) or use ranges/manual`. |
| R-SEG-SRC.10 | If | If the session's A2L has no MEMORY_SEGMENT with a base and a size above 0, then the system shall show in the a2l source the note `the A2L has no MEMORY_SEGMENT with a base and a size`. |
| R-SEG-SRC.11 | If | If the loaded image has no range, then the system shall show in the ranges source the note `no ranges — load an image (^L) or switch to manual`. |
| R-SEG-SRC.12 | If | If the manual box holds no locality line, then the system shall show in the manual source the note `type localities (0xSTART-0xEND, one per line)`. |
| R-SEG-SRC.13 | When | When the system shows a table row, the system shall show the row's name, base and coverage. |
| R-SEG-SRC.14 | When | When the system shows a table row, the system shall show whether the row is selected. |
| R-SEG-SRC.15 | When | When the operator presses up or `k`, the system shall move the table cursor one row up. |
| R-SEG-SRC.16 | When | When the operator presses down or `j`, the system shall move the table cursor one row down. |
| R-SEG-SRC.17 | When | When the operator presses space, the system shall switch the selection of the row under the cursor. |
| R-SEG-SRC.18 | When | When the operator presses `a`, the system shall select every row of the shown source. |
| R-SEG-SRC.19 | When | When the operator presses `n`, the system shall clear the selection of the shown source. |
| R-SEG-SRC.20 | When | When the operator shows another source, the system shall keep the selection of every source. |

#### S17.3 · Manual localities (from S0 LLR-135.7)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-MAN.1 | When | When the operator edits the manual box, the system shall list one manual row per locality line, in line order. |
| R-SEG-MAN.2 | U | The system shall name the rows of the manual source `locality_<ii>`. |
| R-SEG-MAN.3 | U | The system shall read the end of a locality line as the last address of the locality. |
| R-SEG-MAN.4 | U | The system shall ignore spaces and tabs in a locality line. |
| R-SEG-MAN.5 | U | The system shall accept each number of a locality line with or without `0x` or `0X`. |
| R-SEG-MAN.6 | U | The system shall ignore empty lines of the manual box. |
| R-SEG-MAN.7 | If | If a line of the manual box is not a locality line, then the system shall list no row for it. |
| R-SEG-MAN.8 | If | If the end of a locality line is below its start, then the system shall list no row for it. |
| R-SEG-MAN.9 | When | When the set of lines dropped from the manual box changes and is not empty, the system shall show the status `manual: dropped <dropped list>`. |

#### S17.4 · Settings (from S0 HLR-136, LLR-136.4, LLR-136.5)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-SET.1 | When | When the system starts, the system shall set the mode to split. |
| R-SEG-SET.2 | When | When the system starts, the system shall set the gaps to skip. |
| R-SEG-SET.3 | When | When the system starts, the system shall set the pad byte to 0x00. |
| R-SEG-SET.4 | When | When the system starts, the system shall set the format to S19. |
| R-SEG-SET.5 | When | When the system starts, the system shall set the destination to project. |
| R-SEG-SET.6 | When | When the operator presses `m`, the system shall switch the mode between split and join. |
| R-SEG-SET.7 | When | When the mode changes to join, the system shall set the gaps to concat. |
| R-SEG-SET.8 | When | When the mode changes to split, the system shall set the gaps to skip. |
| R-SEG-SET.9 | When | When the operator presses `g` in split mode, the system shall switch the gaps between skip and fill. |
| R-SEG-SET.10 | When | When the operator presses `g` in join mode, the system shall switch the gaps between concat and fill. |
| R-SEG-SET.11 | When | When the operator presses `p`, the system shall switch the pad byte between 0x00 and 0xFF. |
| R-SEG-SET.12 | When | When the operator presses `f`, the system shall change the format in the order S19, HEX, BIN, S19. |
| R-SEG-SET.13 | When | When the operator presses `d`, the system shall switch the destination between project and common. |
| R-SEG-SET.14 | If | If no project is open, then the system shall export to the common destination. |

#### S17.5 · The preview (from S0 HLR-135, HLR-136, LLR-135.5, LLR-136.6)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-PREV.1 | When | When the rows, the selection or a setting changes, the system shall update the preview. |
| R-SEG-PREV.2 | When | When the system shows the preview band, the system shall show each address of the band span in the class of CTX-SJE-BAND that the planned export gives it. |
| R-SEG-PREV.3 | While | While no row is selected and the loaded image has no range, the system shall show in the band `· nothing selected — tick a row with ␣ or press a for all`. |
| R-SEG-PREV.4 | When | When the system shows the naming line, the system shall show as its sample the name the export would give its first file. |
| R-SEG-PREV.5 | While | While split mode is chosen with no row selected, the system shall show the naming sample `<stem>_segment.<ext>`. |
| R-SEG-PREV.6 | While | While no row is selected, the system shall show the state line `∅ nothing selected — tick a row (␣) or press a`. |
| R-SEG-PREV.7 | If | If the planned export has a conflict byte, then the system shall show the state line `⚠ <size> would clobber source — abort on export`. |
| R-SEG-PREV.8 | If | If the planned export has a guard file and no conflict byte, then the system shall show the state line `⚠ GUARD  <guard span size> span — e will ask`. |
| R-SEG-PREV.9 | If | If the planned export has an empty file, no guard file and no conflict byte, then the system shall show the state line `⚠ <n> empty file(s) — 0 B of source — e will ask`. |
| R-SEG-PREV.10 | While | While the confirm is armed, the system shall show `— e again to confirm` in place of `— e will ask` in the state line. |
| R-SEG-PREV.11 | If | If a row is selected and the planned export has no conflict byte, no guard file and no empty file, then the system shall show the state line `ready — e exports`. |
| R-SEG-PREV.12 | While | While split mode is chosen with a row selected, the system shall show the stats line `<n> file(s) · <size> data`. |
| R-SEG-PREV.13 | While | While split mode is chosen and the planned files hold pad bytes, the system shall end the stats line with `  ·  <size> pad`. |
| R-SEG-PREV.14 | While | While join concat is chosen with a row selected, the system shall show the stats line `packed <size>  ·  concat: offsets remapped, no pads`. |
| R-SEG-PREV.15 | While | While join fill is chosen with a row selected, the system shall show the stats line `packed <size>  ·  span <size>  ·  fill <pct>%`. |
| R-SEG-PREV.16 | While | While split mode is chosen, the system shall show the split summary of CTX-SJE-TEXT. |
| R-SEG-PREV.17 | While | While join concat is chosen with a row selected, the system shall show the concat summary of CTX-SJE-TEXT. |
| R-SEG-PREV.18 | While | While join fill is chosen with a row selected, the system shall show the fill summary of CTX-SJE-TEXT. |
| R-SEG-PREV.19 | While | While join mode is chosen with no row selected, the system shall show the summary `Join mode — select at least one range to join`. |
| R-SEG-PREV.20 | When | When the operator presses `g` in the F-23 Split/Join scene, the system shall show the updated preview within 2.5 seconds. |
| R-SEG-PREV.21 | When | When the system writes bytes into the loaded image in place while the window is displayed, the system shall show the preview band, the stats line and the state line of the written bytes. |
| R-SEG-PREV.22 | When | When the system shows the preview of written bytes (R-SEG-PREV.21), the system shall keep the focus where it is. |

#### S17.6 · What an export holds (from S0 HLR-136, HLR-137, LLR-160.3)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-OUT.1 | When | When the system exports in split mode, the system shall write one export file per selected row. |
| R-SEG-OUT.2 | When | When the system exports in split mode with gaps skip, the system shall put in each split file the covered bytes of its row span, at their addresses. |
| R-SEG-OUT.3 | When | When the system exports in split mode with gaps fill, the system shall put in each split file every address of its row span, with the pad byte where the image holds no byte. |
| R-SEG-OUT.4 | If | If a split file is an empty file, then the system shall write it with no data byte. |
| R-SEG-OUT.5 | When | When the system exports in join mode, the system shall write one export file for all selected rows. |
| R-SEG-OUT.6 | When | When the system exports in join concat, the system shall put in the join file the covered bytes of the selected rows, in ascending order of base, back to back from the lowest selected base. |
| R-SEG-OUT.7 | When | When the system exports in join fill, the system shall put in the join file every address of the join span, with the pad byte where no selected row has a covered byte. |
| R-SEG-OUT.8 | U | The system shall take the bytes of an export only from addresses inside the ranges of the loaded image. |
| R-SEG-OUT.9 | When | When the system writes a BIN file, the system shall write its bytes in ascending address order. |
| R-SEG-OUT.10 | When | When the system writes a BIN file, the system shall write a sidecar that holds the address of the BIN file's first byte. |
| R-SEG-OUT.11 | If | If a BIN file holds no byte, then the system shall write in its sidecar the lowest base of its selected rows. |
| R-SEG-OUT.12 | If | If a BIN split file with gaps skip would hold covered bytes that are not contiguous, then the system shall refuse the export with the reason `"<name>" has gaps; a BIN file cannot keep their addresses — choose gaps fill (g)`. |
| R-SEG-OUT.13 | When | When the system writes an S19 file of an export, the system shall write it as an S19 export of CTX-SJE-FORMAT. |
| R-SEG-OUT.14 | When | When the system writes an S19 file of an export from an image loaded from an S19 file, the system shall write the source's S0 data in the S0 record. |
| R-SEG-OUT.15 | When | When the system writes an S19 file of an export, the system shall write address 0 in the terminator. |
| R-SEG-OUT.16 | When | When the system writes a HEX file of an export, the system shall write it as a HEX export of CTX-SJE-FORMAT. |
| R-SEG-OUT.17 | When | When the system writes an S19 file, a HEX file or a sidecar of an export, the system shall end each line with the line end of CTX-SJE-FORMAT. |
| R-SEG-OUT.18 | If | If an export file holds bytes of an invalid range (S8 CTX-SAVEBACK), then the system shall show the warning notification `Warning: <n> invalid source ranges exported, first at 0x<A8>`. |

#### S17.7 · Names and placement (from S0 HLR-160, LLR-160.1, 160.2, 160.4, 160.5)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-NAME.1 | When | When the system plans a split export, the system shall give each split file the split name of CTX-SJE-NAME. |
| R-SEG-NAME.2 | When | When the system plans a join export, the system shall give the join file the join name of CTX-SJE-NAME. |
| R-SEG-NAME.3 | When | When the system plans a BIN file, the system shall give its sidecar the sidecar name of CTX-SJE-NAME. |
| R-SEG-NAME.4 | U | The system shall shorten the stem of an export file name so that the name stays within the name limit. |
| R-SEG-NAME.5 | If | If no file is loaded, then the system shall use the stem `output`. |
| R-SEG-PLACE.1 | When | When the system writes an export, the system shall create the destination folder if it does not exist. |
| R-SEG-PLACE.2 | When | When the system shows or refreshes the window, the system shall create no folder. |
| R-SEG-PLACE.3 | If | If the destination holds a file with the same content as an S19 or HEX export file, under its name or one of its numbered names, then the system shall reuse that file. |
| R-SEG-PLACE.4 | If | If the name of an S19 or HEX export file is taken in the destination by a different content, then the system shall write the file under the lowest free numbered name. |
| R-SEG-PLACE.5 | If | If the destination holds a BIN file and a sidecar with the same contents as a planned pair, under the pair's names or one shared numbered suffix, then the system shall reuse both files. |
| R-SEG-PLACE.6 | If | If a BIN pair is not reused and one of its names is taken in the destination, then the system shall write both files under the lowest numbered suffix that is free for both names. |
| R-SEG-PLACE.7 | If | If the destination folder is not inside the work area, then the system shall refuse the export with the notice `Export refused: Refusing to place: destination is not contained inside <base>/.s19tool/workarea/: <path>`. |
| R-SEG-PLACE.8 | If | If the path to the destination folder passes through a link (S5 CTX-WORKAREA), then the system shall refuse the export with the notice `Export refused: Refusing to place: destination traverses a symbolic link or reparse point: <path>`. |
| R-SEG-PLACE.9 | If | If the destination folder cannot be created, then the system shall refuse the export with the notice `Export refused: Refusing to export: destination cannot be created: <folder> (<error>)`. |
| R-SEG-PLACE.10 | If | If a link exists at the name of an export file, then the system shall refuse the export with the reason `"<name>" already exists as a link or reparse point — refusing to write through it`. |
| R-SEG-PLACE.11 | If | If the full path of an export file with a two-digit numbered suffix would exceed the path limit, then the system shall refuse the export with the reason `"<name>" resolves to <n> characters — over the platform limit of 260`. |
| R-SEG-PLACE.12 | If | If the staging path of an export file with a two-digit numbered suffix would exceed the path limit, then the system shall refuse the export with the reason `"<name>" stages at <n> characters — over the platform limit of 260`. |
| R-SEG-PLACE.13 | If | If two export file names are equal when compared case-folded, then the system shall refuse the export with the reason `export names collide (compared case-folded): "<name>" (segment <raw>) and "<name>" (segment <raw>)`. |
| R-SEG-PLACE.14 | If | If an export file would be larger than the copy limit, then the system shall refuse the export with the reason `"<name>" would be <n> bytes — over the copy limit of 268435456 bytes`. |
| R-SEG-PLACE.15 | If | If the system refuses an export with a reason, then the system shall show the reason as the refusal notice of CTX-SJE-TEXT. |
| R-SEG-PLACE.16 | If | If the system refuses an export, then the system shall write no file of it. |
| R-SEG-PLACE.17 | If | If writing a BIN pair fails, then the system shall leave neither file of the pair in the destination. |
| R-SEG-PLACE.18 | If | If writing an export fails after a file is placed, then the system shall show the part-way notice of CTX-SJE-TEXT. |

#### S17.8 · Exporting (from S0 HLR-136, LLR-135.5, LLR-136.4, LLR-136.6)

| Id | Form | Requirement |
|---|---|---|
| R-SEG-EXP.1 | When | When the operator makes an export request, the system shall start an export. |
| R-SEG-EXP.2 | If | If no row is selected when an export starts, then the system shall show the status `nothing selected — tick a row with ␣ or press a`. |
| R-SEG-EXP.3 | If | If the planned export has a conflict byte, then the system shall refuse it with the notice `Export aborted: <n> source byte(s) in a padded gap differ from the pad byte 0x<PP>, first at 0x<A8>. Nothing written.` |
| R-SEG-EXP.4 | If | If two selected rows of a join export share an address, then the system shall refuse it with the notice `Export aborted: rows 0x<A8>–0x<A8> and 0x<A8>–0x<A8> overlap. Nothing written.` |
| R-SEG-EXP.5 | If | If an export starts while the confirm is not armed and the planned export has a guard file or an empty file, then the system shall arm the confirm without writing. |
| R-SEG-EXP.6 | When | When the system arms the confirm, the system shall show the warning notification `<confirm reasons> — press e again to confirm`. |
| R-SEG-EXP.7 | When | When an export starts while the confirm is armed, the system shall write the export. |
| R-SEG-EXP.8 | When | When the operator changes the selection, the source, the mode, the gaps, the pad byte, the format or the destination, the system shall disarm the confirm. |
| R-SEG-EXP.9 | When | When the operator edits the manual box, the system shall disarm the confirm. |
| R-SEG-EXP.10 | When | When the loaded file changes, the system shall disarm the confirm. |
| R-SEG-EXP.11 | When | When an export is written or refused, the system shall disarm the confirm. |
| R-SEG-EXP.12 | When | When every file of an export is written or reused, the system shall show the status `Exported <n> file(s): <written list> → <destination folder>`. |
| R-SEG-EXP.13 | When | When every file of an export is written or reused, the system shall show the notification `Exported <n> file(s): <written list>`. |
| R-SEG-EXP.14 | If | If an export fails for a reason that no other row of S17.7 or S17.8 names, then the system shall show the notice `Export failed: <error>`. |
| R-SEG-EXP.15 | When | When the system writes bytes into the loaded image in place, the system shall disarm the confirm. |

| Id | Statement | Owning batch | Status |
|---|---|---|---|
| US-101.1 | As the engineer who changes s19_app, I read and change one requirements file in which every requirement is a single strict EARS sentence with a stable id, so that each requirement can be tested on its own and traced to its tests. | 2026-11-01-batch-101 | active |
| US-BAR-1 | the before/after report names itself and its inputs | 2026-11-01-batch-101 | active |
| US-CHK-KEEP-1 | my included parameters survive a Write and a return to the Check Editor | 2026-11-01-batch-101 | active |
| US-CHK-SPEC-1 | a spec I load back is the spec I wrote | 2026-11-01-batch-101 | active |
| US-CRC-FRESH-1 | the CRC Designer's coverage follows the loaded image | 2026-11-01-batch-101 | active |
| US-CRC-FRESH-2 | the CRC Designer's coverage follows bytes written into the image | 2026-11-01-batch-101 | active |
| US-CRC-RESP-1 | the CRC Designer stays usable with the 10 MB demo image | 2026-11-01-batch-101 | active |
| US-DOC-HYG-1 | a contributor finds only paths, links and commands that exist | 2026-11-01-batch-101 | active |
| US-DOC-HYG-2 | the developer documents describe the shipped app | 2026-11-01-batch-101 | active |
| US-DOC-HYG-3 | finished notes leave the living documents, with their history kept | 2026-11-01-batch-101 | active |
| US-FOCUS-2 | the keys reach the window I see | 2026-11-01-batch-101 | active |
| US-FRESH-3 | views over the image follow bytes written into it | 2026-11-01-batch-101 | active |
| US-GUIDE-1 | the user guide describes 1.0.0 | 2026-11-01-batch-101 | active |
| US-HELP-1 | each help window describes what its window does | 2026-11-01-batch-101 | active |
| US-HEXNAV-1 | a jump shows me its target | 2026-11-01-batch-101 | active |
| US-HEXWIN-1 | a written report carries every hex window whole | 2026-11-01-batch-101 | active |
| US-I11-1 | a valid A2L raises no "unrecognized block" (F-02, D3-12) | 2026-11-01-batch-101 | active |
| US-I11-2 | the Issues screen shows each issue under its own severity, errors first (F-03, F-39) | 2026-11-01-batch-101 | active |
| US-I11-3 | a CURVE without axis points says so once (F-21) | 2026-11-01-batch-101 | active |
| US-I11-4 | every MEMORY_SEGMENT that states a base and a size is read (F-29) | 2026-11-01-batch-101 | active |
| US-I12-1 | every dialog opens and every action runs from somewhere (F-33, F-34) | 2026-11-01-batch-101 | active |
| US-I12-2 | every widget of the Check Editor is shown in some state (F-35, the Check Editor half) | 2026-11-01-batch-101 | active |
| US-I12-3 | Escape closes the Reports dialog (F-51) | 2026-11-01-batch-101 | active |
| US-I12b-1 | every widget of the Flow Builder and Flow Execution is shown in some state (F-35, the #flow_kind half; D16-6) | 2026-11-01-batch-101 | active |
| US-I8-1 | a Designer template given to a Flow CRC block is named as such (F-28) | 2026-11-01-batch-101 | active |
| US-I8-2 | a CRC config error names its field (D13-23) | 2026-11-01-batch-101 | active |
| US-I8-3 | one CRC for one set of parameters (D13-20) | 2026-11-01-batch-101 | active |
| US-I8-4 | a later block reads this run's external output (F-49, D15-17) | 2026-11-01-batch-101 | active |
| US-I9-1 | a confirm re-run's report says what ran (F-45) | 2026-11-01-batch-101 | active |
| US-I9-2 | a saved flow keeps its own name (F-46) | 2026-11-01-batch-101 | active |
| US-I9-3 | flow and chain-set saves stay in the work area (D15-18) | 2026-11-01-batch-101 | active |
| US-LEGEND-1 | the Memory Map legend names the keys the map handles | 2026-11-01-batch-101 | active |
| US-MDESC-1 | names and paths stay plain text in the Markdown report | 2026-11-01-batch-101 | active |
| US-PE-LIFE-1 | no report offer I cannot use | 2026-11-01-batch-101 | active |
| US-PE-LIFE-2 | what I save in a project is in the lists | 2026-11-01-batch-101 | active |
| US-PE-LIFE-3 | the Checks views show the run I have now | 2026-11-01-batch-101 | active |
| US-PE-LIFE-4 | a new document starts clean | 2026-11-01-batch-101 | active |
| US-PROJ-SAVE-1 | Save project keeps its time bound with room to spare | 2026-11-01-batch-101 | active |
| US-PROJ-SYNC-1 | a deleted project folder is not silently brought back | 2026-11-01-batch-101 | active |
| US-README-1 | the README describes the shipped app | 2026-11-01-batch-101 | active |
| US-REL-1 | the 1.0.0 release notes state what changed in written results | 2026-11-01-batch-101 | active |
| US-SEC-1 | a security policy says how to report a vulnerability | 2026-11-01-batch-101 | active |
| US-SEG-RESP-1 | the Split/Join preview stays usable with the 10 MB demo image | 2026-11-01-batch-101 | active |
| US-SYM-1 | documents I open resolve their symbols through the A2L I loaded | 2026-11-01-batch-101 | active |
| US-SYM-2 | a variant run uses the project's A2L and nothing implicit | 2026-11-01-batch-101 | active |
| US-SYM-3 | the per-entry JSON edit works on a symbol entry and says plainly when it cannot | 2026-11-01-batch-101 | active |
| US-TST-1 | a release gate without false timing failures | 2026-11-01-batch-101 | active |
| US-TST-15 | a Windows run reports the product, not the host's clock | 2026-11-01-batch-101 | active |
| US-TST-16 | a no-op arm proves the press was handled | 2026-11-01-batch-101 | active |
| US-TST-2 | CI runs what the local gate runs | 2026-11-01-batch-101 | active |
| US-TST-3 | wait and timing rules that a guard enforces | 2026-11-01-batch-101 | active |
| US-TST-4 | no unread CI result in the v1.0.0 baseline | 2026-11-01-batch-101 | active |
| US-TST-5 | a version bump keeps the report goldens | 2026-11-01-batch-101 | active |
| US-TST-PAINT-1 | the panel and append timing arms measure what the app paints | 2026-11-01-batch-101 | active |
| US-UNLOAD-1 | the status line describes what is loaded | 2026-11-01-batch-101 | active |
