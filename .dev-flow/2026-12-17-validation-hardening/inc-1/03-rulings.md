# Rulings, validation-hardening increment 1

Existing canonical requirement `R-HEX.10` in `REQUIREMENTS.md` (S1.4) allowed an invalid-checksum Intel HEX address-base record (type 02 or type 04) to mutate the active extended address base for subsequent records. Under the operator-ratified Validation Policy Constitution (`HEX-CHK-01`), corrupt address-base records must never corrupt subsequent valid addresses; `R-HEX.10` is revised at E1 and folded into `REQUIREMENTS.md` at Batch END.

Standing engine-frozen guard (`tests/test_engine_unchanged.py`, `tests/test_tui_directionb.py::test_tc031_*`): operator explicitly approved unfreezing `s19_app/core.py`, `s19_app/hexfile.py`, and `s19_app/validation` for this validation-hardening batch, followed by a post-merge re-freeze PR per `CLAUDE.md`.

| Id | Stage | Severity | Ruling | Where |
|---|---|---|---|---|
| R-HEX.10 | E1 | MAJOR | fixed | `REQUIREMENTS.md` R-HEX.10 |
