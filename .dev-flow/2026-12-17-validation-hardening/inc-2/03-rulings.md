# Rulings, validation-hardening increment 2

Existing canonical requirement `R-FPLG-033` in `REQUIREMENTS.md` (S17) allowed `CRC OK` (downgraded to `warn` style) when non-checksum parse or integrity errors existed and rendered `out-of-order` counts in `warn` style. Under the operator-ratified Validation Policy Constitution and `00-increments.md`, displaying `CRC OK` when parse errors, integrity errors, or conflicting overlaps exist is misleading and non-monotonic record ordering is an informational (`INFO` / `dim`) notice rather than a warning. `R-FPLG-033` is revised at E1 and folded into `REQUIREMENTS.md` at Batch END; existing tests in `tests/test_folio_plugin_dossier.py` and `tests/test_folio_plugin_screen.py` that asserted the legacy `CRC OK` / `warn` out-of-order behavior are updated in `inc-2` E4 to match the revised canon.

Layered Code-Wire extraction of `inc-1` (`inc-2/extract/extract.json` and `inc-2/extract/diff-report.md`): 33/33 marks matched (`0 nodes without code`, `0 parse_failures`, `45 real calls`). The 27 drift lines in `diff-report.md` reflect standard `in: None` shorthand vs implicit `self` parameter on methods and bare container annotations (`list`, `dict`, `tuple`); zero semantic interface drift exists between `inc-1/graph.md` and `inc-1` code.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-FPLG-033 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-FPLG-033 |
