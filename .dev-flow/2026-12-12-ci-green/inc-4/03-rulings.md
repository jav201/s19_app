# Rulings, increment 4

## E1 — defects in existing requirements

No canon row is amended by this increment. Each row the failing guards trace was read against the measured values (`evidence/measured-guards.txt`); in every case the requirement text is right and a census pinned beside it in a test, or the committed records, fell behind an approved change. The rows examined, each with its Before, what was found and its After:

- R-DLG.14 (Before: "The system shall give every dialog at least one opener."). Found: no defect. The row carries no count; the count 23 lives only in the opener test, pinned at batch-103 Inc 7. CDFX export (`62661e616`) added the dialog `CdfxExportPatchScreen` with its opener, the handler of the `Export JSON` button (R-CDFX-EXP.13, R-CDFX-EXP.14), and 24 of 24 dialogs have an opener. After: unchanged; the test's count becomes 24, citing R-CDFX-EXP.13.
- R-DOC-ARCH.10 (Before: "The system shall implement the four batch-92 surfaces of CTX-IFACE (`render.hexview`, `render.format`, `utils.safe_text` and the `tui/__init__` re-export) as the Interfaces table of `docs/architecture.md` states them."). Found: no defect; the safe-text import census traces it, but the row states no importer set. The set pinned in the census test (31 modules) misses the CDFX export dialog module (`62661e616`, R-CDFX-EXP.17) and the full calibration compare module (`aa0c4537b`, R-FULL-CMP.22), both of which the canon requires to scrub through the shared scrubber. After: unchanged; new row R-HYG.7 states the set law, and the census adds both modules.
- R-BE.10 (Before: "The system shall provide a pure headless `check_report_service` (…) that resolves A2L `Definition` metadata (…) escaping all file-derived strings via `md_safe` (Markdown) and `html.escape(_normalise(...), quote=True)` (HTML) with zero `<script>` tags, zero external resources, (…)."). Found: the row approves an HTML Check Report with its own style sheet of 12 colour literals, 11 of them new to the package, and, unlike its sibling report rows R-FULL-CMP.13 and R-CDFX-EXP.18, does not name the hue census; Batch E Inc 4 left the 11 unclassified, so the census has failed since `293f52a6c`. That is an omission of the batch, not a wrong statement: the row's behaviour stays right. After: unchanged; new row R-HYG.8 states the census law over the whole package, and the 11 literals are excluded with the reason every earlier HTML export carries (a browser renders them, the TUI never does). The twelfth literal, `#54efae`, is GREEN and already claimed.
- R-PASTE.36 (Before: "If a committed text file of the batch-101 or the batch-103 records folder holds a leak form of the redaction gate, then the system shall fail the redaction gate test.") and R-DOC-ARCHIVE.4 (Before: "The system shall hold no local identity in the files of the archive folder."). Found: no defect in either row, and 0 offending files in their roots in the operator's environment, on the working tree and on a clone of the clean batch head. Both guards fail when the run's home folder ends in a common word: with `HOME` ending in `home` they report 76131 hit lines naming the word `home` (`evidence/privacy-guards-by-environment.txt`). Canon local identity says "an account or host name of the machine running the suite"; the guards take the account name from the last part of the home folder, which is not the account when `HOME` is redirected. A pollution cause was ruled out: the 36 test files that name a scanned root, run in parallel on the clone, left 0 files behind. After: unchanged. The guards' environment dependence is rule c of the plan and goes to inc-5, recorded here for its E1: read the account from the operating system's user database (as R-HYG.10's operator name does) instead of the home folder's name, which keeps every leak form the guards report and adds none to an exemption.
- R-HYG.3 (the clipboard census, 68 to 69 single-line text boxes, RC10). Not examined here: inc-2 amends it in its own slice (`../inc-2/03-rulings.md`), so inc-4 leaves it alone.

New rows, with the reason each is needed:

- R-HYG.7: the safe-text census is a set law with no canon row of its own; R-DOC-ARCH.10 names the address, not the consumers.
- R-HYG.8: the hue census completeness law (TC-79c) has no canon row; five canon rows (R-PE-V2.14, R-NAV-N1.12, R-CDFX-EXP.18, R-FULL-CMP.13, R-U2.6) require that it passes, none states it.
- R-HYG.9 and R-HYG.10: the repository is public, and 82 tracked records outside every guard's roots hold an operator account's home path, pytest temp folder or name. The two existing privacy guards cannot see them, so the fix is the redaction and a sweep over the whole records folder, not a change to either guard. The rows name operator accounts, not every `/home/<name>`: the records also hold the public runner's `/home/runner`, the reviewed prose `/home/end` and `/home/Python`, and fixture names quoted from test ids, none of them an identity, and a generic form would need an exemption for each.

Extraction ruling (E2, `extract/diff-report.md`): marks of the inc-1, inc-2 and inc-3 graphs were written into a throwaway clone of `e9045696a` (Python nodes only; the marks tool cannot parse the YAML, TOML and stylesheet modules, which carry no marks) and extracted over inc-4's three census test files and the dialog census helper. 0 marks fall in the slice; the 56 findings are the 56 earlier graph nodes, all in modules outside it ("no mark", by the path filter). No earlier node is touched by inc-4, so no graph node is updated.

## E4 — corrections from the build

- R-DLG.14 negative control (tester finding). Before: "a mutant that removes the push of the CDFX export dialog from the handler of the Export JSON button". Found: the dialog census counts the construction of a dialog in a reached function as its opener, so a mutant that removes only the push survives (run by the tester, 1 passed). After: "a mutant that removes the construction and the push of the CDFX export dialog from the handler of the Export JSON button"; graph T-3 updated. The requirement text itself is unchanged.
- Graph T-9 (tester deviation, accepted). Before: 1 hit for a record holding an operator home path. Found: hiding the operator name inside a path makes R-HYG.10 unable to fail on the measured records (every name occurrence there sits in a path form). After: the same text gives 1 R-HYG.9 hit and 1 R-HYG.10 hit; R-HYG.10 is RED on base in exactly its 69 measured files.

## E5 — code and security review (reviewer, commit `da2d79c29`, base `da2d79c29^`)

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| F-1 | E5 | BLOCKER | fixed | Both guards read a UTF-16 record through its byte order mark; the 4 batch-102 records are redacted in their own encoding (86 records in all); the Scope's false claim is corrected and R-HYG.9/.10 thresholds amended (86/86, 73/73); graph T-12, T-17. `design-gap`. `tests/test_ci_green_inc4_records_privacy.py:115-121` (a file holding a NUL byte is skipped), `01-requirements.md` Definitions (`operator account`) and Scope ("the 29 beyond the 82 ... no operator account"); 4 tracked UTF-16 records `.dev-flow/2026-11-03-batch-102/evidence/green-e5-fixes.txt`, `.../inc-7/green-core.txt`, `.../inc-7/green-flow-builder.txt`, `.../inc-7/green-modal-help.txt` hold an operator Windows account (a token `tests/test_no_private_tokens.py` already lists by digest) 16 times as `C:\Users\<a>` and `pytest-of-<a>`; the new sweep skips them and the existing digest guard reads them as raw bytes, so both pass |
| F-2 | E5 | MAJOR | fixed | The local login is added by digest to `FORBIDDEN_DIGESTS` (a strengthening); the records sweep takes its accounts from that list, so CI checks the same accounts as the operator's machine. Definitions of operator account and operator name amended. `design-gap`. `tests/test_ci_green_inc4_records_privacy.py:71-83` (`operator_names`): on the CI runner (login `runner`, excluded) the accounts are the WSL account only and the names the runner's host only, so R-HYG.9 and R-HYG.10 check the operator's local account for nothing on the gate that guards `main`; the repository's CI-effective law for the same rule, `tests/test_no_private_tokens.py` (`FORBIDDEN_DIGESTS`), lacks the current login's digest, which is why the 69 files went unseen, and with it added it finds exactly those 69 files on the base and 0 on `da2d79c29` |
| F-3 | E5 | MAJOR | fixed | No account or name is read from the running machine any more, so no generic login or host name can flood the sweep (R-HYG.10/3, T-11). `design-gap`. `tests/test_ci_green_inc4_records_privacy.py:71-83`: a generic login or host name turns R-HYG.10 red with false hits (login `root` 9789 hits, `user` 101534, `dev` 17259, `test` 672278, `node` 17969; host `build` 5831, `dev.internal` read as `dev`; the Windows runner account `runneradmin` is not excluded, 1011 hits), the environment dependence this increment rules a defect for R-PASTE.36 and R-DOC-ARCHIVE.4 (rule c) |
| F-4 | E5 | MINOR | fixed | Accounts match by digest at any length; the macOS, Windows and WSL-share home spellings, a sentence-end dot and any letter case are matched (R-HYG.9/2, /3, R-HYG.10/2). `impl`. `tests/test_ci_green_inc4_records_privacy.py:50-56` (`_short`), :49 (`_TAIL`), :99-101 (path forms `/home/<a>` only): a login under 3 characters gets no form at all; a dotted login `first.last` loses its home path form and becomes the name `first`; `/Users/<a>` and `C:\Users\<a>` are no R-HYG.9 form; the WSL account's `\\wsl.localhost\Ubuntu\home\<a>`, `\\wsl$\...\home\<a>` and `/home/<a>.` at a sentence end give 0 hits. None occurs on the tree today |
| F-5 | E5 | MINOR | fixed | No record is skipped: UTF-16 by its byte order mark, everything else as bytes (R-HYG.9/6). `impl`. `tests/test_ci_green_inc4_records_privacy.py:113-121`: 6 NUL text records (4 UTF-16) and 25 non-UTF-8 text records (10 `.transcript`, 15 `.txt`) of `.dev-flow` are skipped with no count and no report (the 562 PNGs aside); the guard cannot say how much it did not read (engineering rule 12, fail loud). F-1 is the case where it matters |
| F-6 | E5 | MINOR | fixed | The runner's detail line now lists the failed node ids with the summary; the battery is run whole into a new transcript. `impl`. `evidence/mutants.txt`: each verdict records `1 failed, 14 passed`, not the node id that failed, so the transcript cannot show the intended guard killed its mutant (CC-1, per-arm verdicts). Re-run below for R-HYG.9 and R-HYG.10: each is killed by its own law guard |

Runs used `HOME` and `XDG_*` under a scratch folder, `DISPLAY=` and `WAYLAND_DISPLAY=` empty. Names are never printed: every probe reads the login from the user database and prints counts, lengths or masked tails; account and host stand-ins are `opacct`, `first.last`, `jg` and invented host names.

F-1. Both guards are blind to the 4 UTF-16 records (BOM `fffe`, written by a Windows shell redirect). The run scans each file with the existing digest scan on the raw bytes, then on the same bytes decoded from UTF-16, then with the new sweep:

```text
green-e5-fixes.txt       BOM=fffe no_private_tokens(raw bytes)=0 same scan after UTF-16 decode=3
green-core.txt           BOM=fffe no_private_tokens(raw bytes)=0 same scan after UTF-16 decode=3
green-flow-builder.txt   BOM=fffe no_private_tokens(raw bytes)=0 same scan after UTF-16 decode=7
green-modal-help.txt     BOM=fffe no_private_tokens(raw bytes)=0 same scan after UTF-16 decode=3
new sweep, listed account forms (NUL file -> skipped): []
total digest hits after decode: 16
```

The account is not the run's login and not the WSL account, so R-HYG.9 as defined passes; the definition is narrower than the rule's purpose (the repository is public), and the Scope's claim that the 29 files beyond the 82 hold no operator account is false for these 4. The leak predates inc-4 (batch-102). Fix proposed: decode a file by its BOM (UTF-16) before the sweep; redact the 4 files in their own encoding (BOM, CRLF and line count kept); take the accounts listed by digest in `tests/test_no_private_tokens.py` as operator accounts too, or teach that guard to decode UTF-16.

F-2. The existing digest law, with only the current login's digest added, on the base and on this commit:

```text
login digest already listed: False
da2d79c29^  existing digest scan with the login digest added: 69 files
da2d79c29   existing digest scan with the login digest added: 0 files
```

And the new sweep as the CI runner sees it (login `runner`, stand-in local account `opacct`):

```text
E. CI vacuity: as runner, a record holding the stand-in local account's paths and name:
   -> []
```

Two untracked files at the repository root (`handoff-*.md`) hold the login today; committing them would pass both guards (the new one reads `.dev-flow` only, the old one lacks the digest). Fix proposed: add the digest to `FORBIDDEN_DIGESTS` (a law made stronger, not weaker), which runs on CI over every tracked file and reads no runtime identity; then either keep the runtime sweep as a local extra or retire it; if kept, R-HYG.9/1 and R-HYG.10/1 are `partial` (below).

F-3. The real records folder swept with the names `operator_names()` derives for each stand-in login or host:

```text
A. common login on the REAL records folder (container / devcontainer / cloud image accounts):
   login=root    R-HYG.10 hits=  9789 files=1672
   login=vscode  R-HYG.10 hits=     4 files=4
   login=ubuntu  R-HYG.10 hits=   132 files=81
   login=user    R-HYG.10 hits=101534 files=4124
   login=dev     R-HYG.10 hits= 17259 files=2013
   login=test    R-HYG.10 hits=672278 files=9215
   login=admin   R-HYG.10 hits=    29 files=15
   login=node    R-HYG.10 hits= 17969 files=2400
   login=runner  R-HYG.10 hits=     0 files=0
B. host names on the REAL records folder (login runner):
   host=localhost        names=['localhost'] hits=9
   host=buildkitsandbox  names=['buildkitsandbox'] hits=0
   host=fv-az1234-56     names=['fv-az1234-56'] hits=0
   host=runnervmabc12    names=['runnervmabc12'] hits=0
   host=ci.example.org   names=[] hits=0
   host=build            names=['build'] hits=5831
   host=dev.internal     names=['dev'] hits=17259
windows runner -> {'accounts': {'jav201', 'runneradmin'}, 'names': {'fv-az123-456', 'runneradmin'}}
R-HYG.10 hits 1011 files 8
```

It fails loud (red, never a false green), and no workflow runs this file as those accounts today (the Windows workflows name their test files). The digest list of F-2 has no environment dependence and removes this class.

F-4. Tmp fixtures, names derived by `operator_names()`:

```text
   login='first.last'  text=b'cd /home/first.last/Github/s19_app\n'                      -> ['.dev-flow/x.txt: operator name']
   login='jg'          text=b'cd /home/jg/Github/s19_app\n/tmp/pytest-of-jg/pytest-3\n'  -> []
   login='opacct'      text=b'cd /Users/opacct/Github/s19_app\n'                         -> ['.dev-flow/x.txt: operator name']
   login='opacct'      text=b'C:\\Users\\opacct\\Github\\s19_app\n'                      -> ['.dev-flow/x.txt: operator name']
   login='first.last' on 'the first run, first of all' -> ['.dev-flow/x.txt: operator name', '.dev-flow/x.txt: operator name']
D. WSL account forms (login runner, as on CI):
   b'\\\\wsl.localhost\\Ubuntu\\home\\jav201\\s19_app\n'   -> []
   b'\\\\wsl$\\Ubuntu\\home\\jav201\\x\n'                  -> []
   b'home is /home/<wsl>.\n'                              -> []
   b'/home/<WSL>/x\n'                                     -> ['.dev-flow/x.txt: home path of an operator account']
   b'//home/<wsl>/x\n'                                    -> ['.dev-flow/x.txt: home path of an operator account']
```

Fix proposed: separators `[/\\]` and the prefixes `/home/`, `/Users/`, `[A-Za-z]:\Users\`; a tail that allows a trailing `.`; the full login as the account (no `_short` on path forms).

F-6. The R-HYG.9 and R-HYG.10 mutants of `evidence/mutant_runner.py`, applied together to a scratch copy of the tracked records (`git archive`), only the privacy file run, `-rf`:

```text
FAILED tests/test_ci_green_inc4_records_privacy.py::test_r_hyg_9_records_folder_holds_no_operator_home_or_temp_path
FAILED tests/test_ci_green_inc4_records_privacy.py::test_r_hyg_10_records_folder_holds_no_operator_name
2 failed, 9 passed in 12.55s
```

Checks that passed. The slice suite on this commit: `15 passed in 13.59s`. The privacy file with `HOME` a folder named `home` and `USER=home` (T-11): `11 passed in 12.53s`. `tests/test_no_private_tokens.py`: `2 passed`. The census re-pins weaken nothing: the safe-text census keeps set equality (`importers == MEASURED_SAFE_TEXT_CONSUMERS`, drift either way fails) and adds exactly the 3 members whose rows exist (R-CDFX-EXP.17 and R-FULL-CMP.22 in `REQUIREMENTS.md`, R-CHIP-001.25 in inc-3); the dialog census keeps the exact count (24) and adds a membership assertion for `CdfxExportPatchScreen` (R-CDFX-EXP.13); the hue census adds 11 reasoned exclusions, removes none, keeps the stale-exclusion check, and each of the 11 literals occurs only in `check_report_service.py`. The redaction is mechanical: for each of the 82 files, the base blob with the 4 substitutions applied (home path to `<home>`, WSL home path to `<home>`, login to `<user>`, WSL temp folder to `pytest-of-<user>`) equals the committed blob byte for byte, 82 of 82, LF and CR counts unchanged. The 12 redacted batch-100 evidence blobs (`-text`) hold 0 CR before and after; `fix-round-3.md` is LF in both blobs (CRLF in the working copy, `core.autocrlf=input`, `git ls-files --eol`: `i/lf w/crlf`). A sweep of every tracked file of `da2d79c29`, all top-level folders, finds 0 login, 0 host name (word-bounded), 0 operator home path and 0 WSL path forms; the non-text files hold none either (checked as UTF-8, UTF-16 and raw bytes). `mutant_runner.py` reads the login at run time and mutates only a scratch copy; its transcript holds only counts. History is not rewritten (needs the operator): `git log -S` finds the login in 33 commits of `HEAD`'s history, the operator home path in 30, the WSL home path in 2, the host name in 0; `origin/main` still holds the login in 69 files until this branch merges.

Full/partial marks: R-HYG.9/1 and R-HYG.10/1 go from `full` to `partial`, [on the CI runner the login account is `runner`, excluded, so the operator's local account is checked only where the suite runs as that account; the UTF-16 records are not read (F-1)]. No other mark changed; R-HYG.8/2 stays `partial` (no assertion reads a reason).

Checks not run, and why: the full suite (out of the increment's slice; the slice and `test_no_private_tokens.py` were run); the guards on a real Windows or macOS host or on the GitHub runner (simulated by replacing `pwd`, `os.getlogin` and `socket.gethostname`); the 5-mutant runner itself (the two identity mutants were re-run by hand with node ids, the R-DLG.14, R-HYG.7 and R-HYG.8 mutants were not); compressed text chunks inside the 562 PNGs (raw bytes were searched, not inflated); a history rewrite (operator decision). Note for the conductor: inc-4 has no `stages/E3-inc-4.json` and this file had no E3 line; and this edit changes `03-rulings.md`, which a stage record's `inputs_sha256` may cover.

E5 rulings (conductor): every finding is fixed inside the increment, test first. `evidence/red-e5-fixes.txt` holds the RED run: both records guards and the repository-wide token law fail on the 4 UTF-16 records before their redaction, and all 15 pass after it. Amendments, Before and After:

- Definition `operator account`. Before: "The login account of the process that runs the check, read at run time from the operating system and never written into the repository (the public runner account runner excluded), and the account of batch-100's WSL runs." After: "An account listed by sha256 digest and length in the repository's private-token list (the operator's local, Windows and runner accounts; the token is never written), and the account of batch-100's WSL runs, whose bare name is the owner's public handle and so only its path forms."
- Definition `operator name`. Before: "The name of the login account of the process that runs the check, or the host name of its machine, read at run time (the account part of canon local identity)." After: "A word that is a token of the private-token list, in any letter case; nothing is read from the machine that runs the check."
- R-HYG.9 pass threshold. Before: 82/82 files. After: 86/86 files (4 UTF-16 records of batch-102 added). R-HYG.10 pass threshold. Before: 69/69. After: 73/73. The requirement sentences are unchanged.

The fix touches no interface another increment uses, so there is no re-review. The canon rows R-PASTE.36 and R-DOC-ARCHIVE.4 keep their text; the home-folder dependence of their guards stays inc-5's (rule c).

