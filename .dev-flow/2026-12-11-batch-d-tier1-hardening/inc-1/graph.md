# Code-Wire delta — Batch D Inc 1 Bench Worker Definition Release & Missing-Length Zero-Read Guard

Stage E2 (E3 rulings `R-E3-1`..`R-E3-9` folded). Base `main @ 81eb6c201` (`feat/batch-d-tier1-hardening`). Source file budget: `2/4` (`s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`, `s19_app/tui/patch_four_base.py`).

**Shared DOM, CSS & Law-Guard contracts preserved:**
- `ArrayBenchSheet._run_job` remains wrapped by `@work(thread=True, group="bench", exit_on_error=False)` and keeps signature compatibility with opaque `(kind, *args, **kwargs)` test wrappers (`tests/test_p279_i1f_bench.py::_Probe._run`).
- `ArrayBenchSheet.on_unmount` preserves the 5-tuple shape of `self._active_job` (`R-E3-1`, required by `tests/test_p279_i1f_bench.py:554`) and `show_page` leaves `self._active_box` intact (`R-E3-2`, preserving in-flight `"record"` jobs across page turns).
- `s19_app/tui/patch_four_base.py` remains C-7 pure (zero Textual imports) and preserves all `FourBasePair` fields and 2-byte `lead`/`trail` context peeks whenever `span > 0` (and `elem_sz > 0` in bench mode).
- `s19_app/tui/styles.tcss`, `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, and `TC-B100-09` session attribute census remain untouched; pure LF preserved on both source files; Python 3.11 AST + `0` PEP 701 hazards; `tui_lint.py --strict` `0E/0W`.

## Nodes

bench_sheet.run_job_definition_box
req: R-BD.1a, R-BD.1b, R-BD.4
in: ArrayBenchSheet.__init__, _start_next (kind, name, generation, definition, snapshot, edit), _run_job, _job_done, on_unmount
out: Background @work _run_job pops definition atomically from a tracked 1-element list cleared in finally:; on_unmount clears _active_box and nulls _active_job[3] preserving 5-tuple unpack; _job_done refuses posting RecordStageRequested when running[3] is None or not self.is_attached
func: Initialize self._active_box: list | None = None in ArrayBenchSheet.__init__. In _start_next, create box = [definition], store self._active_box = box, and pass box into self._run_job(kind, name, generation, box, snapshot, edit). Inside _run_job, pop atomically via try: definition = definition_box.pop() except IndexError: definition = None (or direct definition_box if not a list), initialize result, derived = None, {}, run existing decode/encode when definition is not None inside try/except, and call definition_box.clear() inside finally: so Worker._work retains only an empty [] (zero Definition references). In _job_done, clear and null self._active_box and guard the kind == "record" branch on running[3] is not None and self.is_attached. In on_unmount, clear and null self._active_box and, if self._active_job is not None, replace element [3] with None ((*self._active_job[:3], None, self._active_job[4])) so pre-start cancelled workers drop Definition references while preserving tests/test_p279_i1f_bench.py:554 5-tuple unpacking. Never clear self._active_box in show_page (in-flight record jobs survive page turns).
module: s19_app/tui/screens_directionb/patch_editor/bench_sheet.py
examples: (R-BD.1a/1) Three direct attaches of ASAP2_Demo_V171.a2l in one S19TuiApp -> gc.collect() finds unreached == 0 live Definitions outside picker.page_definitions()
examples: (R-BD.1b/1) Unmount ArrayBenchSheet with held job -> _active_box == [], _active_job is 5-tuple with _active_job[3] is None, test_r_pe_bench_111_3 passes, and _job_done("record", ...) posts no RecordStageRequested

patch_four_base.missing_length_zero_reads
req: R-BD.2a, R-BD.2b, R-BD.4
in: four_base_for_row(row, preview, state) with SheetRow.definition.byte_length (None, negative, 0, or positive int) and bench elem_sz
out: FourBasePair with clamped span = max(0, d.byte_length or 0), zero row.image.get / row.overlay.get calls (scalar before_b=after_b=lead=trail=() when span == 0; bench lead=trail=() when state.values is None, span == 0, or elem_sz <= 0), and unchanged 2-byte lead/trail reads whenever readable
func: In four_base_for_row (s19_app/tui/patch_four_base.py), clamp span = max(0, d.byte_length or 0) at lines 242 and 316 (R-E3-6). Gate scalar image reads (lines 317-320) on span > 0 so before_b, after_b, lead, and trail evaluate to () without touching row.image or row.overlay when span == 0; likewise gate bench-mode lead and trail reads (lines 271-272) on state.values is not None and span > 0 and elem_sz > 0 so undecoded/refused bench rows perform zero image reads. Preserve existing address bounds (d.address is not None and d.address >= 2 for lead; d.address is not None for trail) and identical formatting whenever readable.
module: s19_app/tui/patch_four_base.py
examples: (R-BD.2a/1) Use missing-length parameter (byte_length=None, address=0x1000) in Patch Editor with _ReadSpy image -> reads == [], refusal status shown, doc unchanged
examples: (R-BD.2b/1) Positive-span scalar (byte_length=4, address=0x1000) -> lead reads [0x0FFE, 0x0FFF], before_b reads [0x1000..0x1003], trail reads [0x1004, 0x1005]
