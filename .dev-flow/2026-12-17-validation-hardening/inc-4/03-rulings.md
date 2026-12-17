# Rulings, validation-hardening increment 4

Existing canonical requirement `R-VAL.31` in `REQUIREMENTS.md` (S3) grouped A2L duplicate symbols ignoring case (`name.lower()`) across the entire file. Per ASAM MCD-2 MC 1.7.1 §3.2, C/ASAP2 identifiers are case-sensitive (`RPM` and `rpm` are distinct identifiers) and scoped per `MODULE`. Under `00-increments.md` (`US-VH5`) and `folio-a2l` v1.2 parity, `R-VAL.31` is revised at E1 to case-sensitive per-`MODULE` `A2L_DUPLICATE_SYMBOL` (`ERROR`) covering `MEASUREMENT`, `CHARACTERISTIC`, and `AXIS_PTS`, and folded into `REQUIREMENTS.md` at Batch END; `_DUP_CASE_A2L` in `tests/test_tui_a2l_issue_recolor.py:65` (which used `RPM` + `rpm` as its duplicate fixture) is updated in `inc-4` E4 to exact-case `RPM` + `RPM` while preserving all UI recolor unit tests (`test_tui_a2l_issue_recolor.py:601`). Locked `tests/test_validation_a2l.py` already uses exact-case `RPM` + `RPM` and stays unmodified.

Existing canonical requirement `R-VAL.33` in `REQUIREMENTS.md` (S3) described checking `GROUP`/`FUNCTION` inline and child reference blocks against tag names only, and the legacy code in `s19_app/validation/rules.py` scanned only inline `section["lines"]` against `MEASUREMENT`/`CHARACTERISTIC` tags (causing both false negatives on `/begin REF_*` child blocks and false positives on valid `AXIS_PTS`, `BLOB`, and `INSTANCE` references). `R-VAL.33` is clarified/revised at E1 to scan both inline lines and child reference blocks (`REF_CHARACTERISTIC`, `REF_MEASUREMENT`, `DEF_CHARACTERISTIC`, `IN_MEASUREMENT`, `OUT_MEASUREMENT`, `LOC_MEASUREMENT`) and resolve against per-module `MEASUREMENT`, `CHARACTERISTIC`, `AXIS_PTS`, `BLOB`, and `INSTANCE` symbols while ignoring `NO_INPUT_QUANTITY` and `NO_COMPU_METHOD`. Locked `tests/test_validation_a2l.py:29-44` stays unmodified and green.

Layered Code-Wire extraction of `inc-1 + inc-2 + inc-3` (`inc-4/extract/extract.json` and `inc-4/extract/diff-report.md`): 80/80 marks matched (`0 nodes without code`, `0 parse_failures`, `133 real calls`). Drift counts reflect standard graph shorthand (`in: None`, bare containers, implicit `self`); zero semantic interface drift exists.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-VAL.31 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-VAL.31 |
| R-VAL.33 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-VAL.33 |
