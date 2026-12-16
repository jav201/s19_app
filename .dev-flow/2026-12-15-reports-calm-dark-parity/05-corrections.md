# Batch-end corrections, reports calm-dark parity

## Correction 1

- **Test:** `tests/test_report_length_cell.py::test_tc562_no_inline_length_arithmetic_survives_in_an_fstring`
- **Cause:** `generate_project_report_html` in `s19_app/tui/services/report_service.py` routes modification lengths through `_format_length(entry.address_end - entry.address_start)` (zero inline f-string length arithmetic), increasing the exact call count in `report_service.py` from 2 (Markdown modifications and checklists) to 3 (Markdown modifications, Markdown checklists, and HTML modifications).
- **Requirement:** `R-RPT-THEME.34`
- **Files changed:** `tests/test_report_length_cell.py`
- **Verification:** Updated the exact site count from `== 2` to `== 3` without weakening the zero-inline-f-string AST guard; `pytest -q tests/test_report_length_cell.py` passed (`19 passed`).
