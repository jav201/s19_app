# Requirements, CI-green batch, increment 4 (project-wide law guards and censuses)

## User stories

**US-3.** As an operator, I want every test failing on `main` resolved as a product fix or a test updated to an approved requirement, so that the suite is a trustworthy gate for the CDFX and curve-editor batches that follow.

## Scope

Rule of the increment: the product is brought into line and a guard is never weakened. A census that grows because an approved feature added a conforming member is re-pinned to the measured value, citing the requirement that approved the member. Every value below was measured by `evidence/measure_guards.py` (committed beside its output `evidence/measured-guards.txt`) on the working tree after inc-3 (HEAD `e9045696a` plus inc-3's uncommitted edits); the guard runs are in `evidence/guards-after-inc3.txt`.

- In, census re-pinned to an approved member (RC11): the dialog census of the copy and quit opener law counts 24 dialogs, not 23; the new member is the CDFX export dialog, approved with its opener (the `Export JSON` button of the CDFX import panel) by R-CDFX-EXP.13 and R-CDFX-EXP.14. Every dialog has an opener (0 without one). Canon row R-DLG.14 is confirmed with its text unchanged.
- In, census re-pinned to approved members (RC12): the safe-text import census measures 34 importers against 31 pinned; the 3 new members are the CDFX export dialog module (approved by R-CDFX-EXP.17, which routes its CDFX- and filename-derived text through the scrubber), the full calibration compare module (approved by R-FULL-CMP.22, which scrubs all artifact-derived text through it) and the open-folder chip module (approved by inc-3 R-CHIP-001.25, which scrubs the chip toast text through it; added after inc-3 E5 F-13). New row R-HYG.7 states the law; canon row R-DOC-ARCH.10, which the census traces, is unchanged.
- In, census classification of an approved member (found on the clean batch head, outside E0's lists): the hue census sweeps 82 distinct colour literals and 11 are in neither the claimed nor the excluded set, all in the HTML style sheet of the Check Report that Batch E Inc 4 added (`293f52a6c`, approved by R-BE.10). The census's own rule says a literal that paints no foreground cue an analyst could confuse with the gauge is excluded with a reason, and every earlier HTML export (diff report, artifact diff report, flow report) is excluded as a browser surface; the 11 follow that precedent. New row R-HYG.8 states the law.
- In, product redaction (found on the clean batch head; the repository is public): 82 tracked text files of the records folder hold an operator account's home path, pytest temp folder or name, 69 of them the account of the machine that ran the batches and 13 the WSL account of batch-100's `fix-3` runs. They are redacted mechanically with the batch's rule (`../evidence/REDACTION.txt`: the home path becomes `<home>`, the account name `<user>`), and a new sweep of the whole records folder holds the result (new rows R-HYG.9, R-HYG.10). No exemption is added to any guard.
- Confirmed, closed by inc-3 (measured PASSED on the working tree with inc-3's edits, `evidence/guards-after-inc3.txt`): the three shown-widget laws R-CHKED.58, R-TUI-059.25 and R-FX-SCR.4, which failed because hidden chips were mounted (RC2); inc-3 R-NAV-N1.14 stops mounting them. inc-4 changes nothing for them; they close with inc-3's E4.
- Confirmed, passing in the operator's environment, text unchanged: R-PASTE.36 and R-DOC-ARCHIVE.4. Their two guards scan only the batch-101 and batch-103 records folders and the archive folder, where the measurement finds 0 offending files; none of the 82 files lies there. Their failure in the baseline full run (`../inc-5/evidence/baseline-full-run.txt`) reproduces only when the run's home folder has a common word as its last part: with `HOME` ending in `home`, both guards fail on the clean batch head with 76131 hit lines naming the word `home` (`evidence/privacy-guards-by-environment.txt`). The guards read the account name from the home folder's name, which canon local identity does not say; that is a dependence of the guards on their environment (rule c of the plan), not a product defect, so it is ruled in `03-rulings.md`, handed to inc-5 and not changed here.
- Out: R-HYG.3 (the clipboard census, 68 to 69 text boxes, RC10): inc-2 amends it in its own slice (`../inc-2/01-requirements.md`), so inc-4 neither restates nor edits it. Every test of inc-2, inc-3 and inc-5.
- In, E5 review fixes (F-1, F-2, F-3, F-5): the private-token law (`tests/test_no_private_tokens.py`) lists the local login account by digest and reads a UTF-16 record through its byte order mark, and both privacy guards match a token in any letter case; the records sweep takes its accounts from that list instead of the running machine, reads every tracked record (none skipped) and adds the macOS, Windows and WSL-share home spellings; 4 UTF-16 records of batch-102 holding the Windows account 16 times are redacted in their own encoding, 86 records in all.
- In, test-corpus bound re-pinned (found at E5 by the law guards): the id-registry guard's declared count of scanned test modules moves from 436 to 437 for the new records privacy test file, measured with the guard's own scan; the comment beside the count cites inc-2's file as well (435 to 436), which inc-2 re-pinned without one.
- Out, changed by inc-2 on the same branch and not edited here: `s19_app/tui/patch_four_base.py`, `s19_app/tui/screens_directionb/patch_editor/sheet.py`, `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/window_help.py`.
- Out, changed by inc-3 on the same branch and not edited here: `s19_app/tui/app/compose_screens.py`, `s19_app/tui/app/core.py`, `s19_app/tui/app/navigation.py`, `s19_app/tui/app/workspace_view.py`, `s19_app/tui/open_folder_chip.py`, `s19_app/tui/segment_split_view.py`, `s19_app/tui/services/folder_open_service.py`, `s19_app/tui/styles.tcss`, `s19_app/tui/top_menu.py`.
- Out, noted for the operator: the redaction gate's full set of leak forms (canon local identity) over the whole records folder lists 111 files; the 29 beyond the 82 hold documentation examples (the address `10.1.2.3`, the pytest folder of the public runner, abbreviated profile paths) of which 4, UTF-16 records of batch-102, did hold the operator's Windows account that the first measurement could not read (E5 F-1); those 4 are now redacted inside this increment.

## Definitions

```text
records folder     The .dev-flow folder of the repository and everything
                   under it that git tracks.
operator account   An account listed by sha256 digest and length in the
                   repository's private-token list (the operator's local,
                   Windows and runner accounts; the token is never written),
                   and the account of batch-100's WSL runs, whose bare name
                   is the owner's public handle and so only its path forms.
operator name      A word that is a token of the private-token list, in any
                   letter case; nothing is read from the machine that runs
                   the check (E5 F-2, F-3).
home path          /home/<a>, /Users/<a>, \Users\<a> and \home\<a> (the
                   Linux, macOS, Windows and WSL-share spellings) of an
                   operator account <a>.
dialog census      The set of modal screen classes of the package, each with
                   the functions that open it (canon R-DLG.14).
safe-text census   The set of product modules that import the safe-text
                   scrubber from the shared utilities module.
hue census         The six-digit hex colour literals of the package source,
                   each a hue claimant (a foreground cue) or an exclusion
                   with a reason.
```

## Requirements

New rows take ids after R-HYG.6, the last row of the hygiene family in the canon. The confirmed row keeps its canon text.

| Id | Requirement | Pass threshold | Negative control |
|---|---|---|---|
| R-DLG.14 | The system shall give every dialog at least one opener. [US-3] | 24/24 dialogs of the dialog census have an opener, the CDFX export dialog of R-CDFX-EXP.13 among them, and the census counts exactly 24 | a mutant that removes the construction and the push of the CDFX export dialog from the handler of the Export JSON button |
| R-HYG.7 | The system shall import the safe-text scrubber from the shared utilities module in each module of the safe-text census and in no other product module. [US-3] | 34/34 modules of the census import it and 0 other product modules do; the census adds the CDFX export dialog module (R-CDFX-EXP.17), the full calibration compare module (R-FULL-CMP.22) and the open-folder chip module (R-CHIP-001.25) to the 31 measured before | a mutant that removes the scrubber import from the full calibration compare module |
| R-HYG.8 | The system shall classify every six-digit hex colour literal of the package source as a hue claimant or as an exclusion with a reason. [US-3] | 82/82 distinct literals classified, the 11 literals of the Check Report HTML style sheet (R-BE.10) excluded with the reason that a browser renders them and the TUI never does | a mutant that changes the page background of the Check Report HTML style sheet to `#0f131b` |
| R-HYG.9 | The system shall hold no home path and no pytest temp folder of an operator account in any tracked text file of the records folder. [US-3] | 86/86 files of the measured list hold 0 such paths after the redaction (the 82 of the first measurement and 4 UTF-16 records of batch-102), and a sweep of every tracked text file of the records folder, each read through its byte order mark when it has one, finds 0 | a mutant that restores one unredacted home path line in one redacted record of batch-100's `fix-3` evidence |
| R-HYG.10 | The system shall hold no operator name in any tracked text file of the records folder. [US-3] | 73/73 files of the measured list hold 0 operator names after the redaction (69 of the local account, 4 UTF-16 records of the Windows account), and a sweep of every tracked text file of the records folder, each read through its byte order mark when it has one, finds 0 | a mutant that restores the account name in one redacted record of the compare and CDFX reports batch |

## Slice

Worker group G1 (4 test files, no product source file): the three census pins and the new sweep. The redacted records are data, not source.

| Function | File | Requirements |
|---|---|---|
| the dialog count pinned by the R-DLG.14 opener test, 23 to 24, citing R-CDFX-EXP.13 | tests/test_b103_copy_quit_dialog.py | R-DLG.14 |
| MEASURED_SAFE_TEXT_CONSUMERS, plus 3 modules citing R-CDFX-EXP.17, R-FULL-CMP.22 and R-CHIP-001.25 | tests/test_import_census.py | R-HYG.7 |
| _EXCLUDED_LITERALS, plus 11 literals citing R-BE.10 | tests/test_tui_patch_json.py | R-HYG.8 |
| records identity sweep (new law guard over the whole records folder) | tests/test_ci_green_inc4_records_privacy.py | R-HYG.9, R-HYG.10 |
| the 82 records of the measured list, redacted with the batch rule (data, listed in evidence/measured-guards.txt) | .dev-flow (9 batch folders) | R-HYG.9, R-HYG.10 |
