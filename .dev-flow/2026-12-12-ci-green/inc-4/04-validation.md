# Validation, CI-green increment 4 (project-wide law guards and censuses)

## Verdict

PASS

## Runs

- Increment suite (`suite.json`): the three census nodes, the records privacy file, the repository-wide private-token law and the test-corpus bound. The E4 stage run follows the E5 fixes, and the E5 stage line runs it again.
- RED on base for the census re-pins and the first sweep: `evidence/red-base-original-census.txt`, `evidence/red-base-g1.txt` and the T-12 cross-check `evidence/crosscheck-base-T12.txt` (the sweep's hit files equal the measured 82 and 69).
- RED before the E5 fixes: `evidence/red-e5-fixes.txt`. Both records guards and the private-token law fail on the 4 UTF-16 records of batch-102. After their redaction in their own encoding, all 15 tests pass.
- Mutant battery, 5 anchors (one per requirement), run whole in a scratch copy made a fresh git repository: `evidence/mutants.txt`, runner `evidence/mutant_runner.py`. Each verdict line names the failed node ids, and each mutant is killed by its own guard.
- Law guards on the fixed tree: `evidence/law-guards.txt`, 290 passed, 0 failed. The scanned test-file count moved from 436 to 437 for the new privacy test file.
- Redaction: 86 tracked records. 82 were done by a byte-preserving substitution that keeps every file's line count. The 4 UTF-16 records were redacted in UTF-16 with their byte order mark and CRLF line endings kept. The reviewer re-derived the 82 committed blobs from their base blobs byte for byte.

## Mutant score

5/5 killed.

## Review verdicts

PASS, no open MAJOR. Code and security review, one pass, on commit `da2d79c29`:
- F-1 (BLOCKER): 4 UTF-16 records held the operator's Windows account, and both guards skipped them. Fixed test first: UTF-16 is read through its byte order mark, and the 4 records are redacted.
- F-2 (MAJOR): on the public runner the guard checked no operator account. Fixed: the accounts come from the private-token digest list, which now lists the local login.
- F-3 (MAJOR): a generic login or host name would flood the sweep. Fixed: nothing is read from the running machine.
- F-4, F-5, F-6 (MINOR): fixed. Other home spellings and letter case are matched, no record is skipped, and the mutant transcript names the failing node.

The fixes change no interface another increment uses, so there was no re-review.

## Not run

- A history rewrite: older commits on `origin/main` still hold the redacted paths and names. Purging them needs a force push, which waits for the operator's decision.
- Real Windows and macOS hosts and the GitHub runner: the guards read nothing from the host, so the fixture with stand-in host answers stands for them.
- Compressed text chunks inside committed PNG files: raw bytes were searched, not inflated.
- The full suite and the CI shards: these run at the batch end.
- Untracked root files (`handoff-*.md`) that hold the login: they are not committed and stay outside this increment. If any is ever committed, the private-token law now fails on it.
