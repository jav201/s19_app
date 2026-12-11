# Inc 1 Requirements — Bench Worker Definition Release, Zero-Read Missing-Length Guard & Cache Spy Isolation

- **Batch:** `2026-12-11-batch-d-tier1-hardening`
- **Increment:** `inc-1` (E3 rulings `R-E3-1`..`R-E3-9` folded)
- **User Stories:** `US-BD-1`, `US-BD-2`
- **US-BD-1:** As an engineer attaching large A2Ls repeatedly in one session, I want `ArrayBenchSheet` worker jobs to release `Definition` references as soon as a job finishes or unmounts (and persistent test fixture caches to tear down between modules) so non-displayed A2L definitions never leak across loads, and I want `_FsSpy` in `test_p279_i3_cache_load.py` to scope `dir_fd` tracking strictly to cache descriptors so Linux XDG recent-source writes are not misattributed to `a2l_cache`.
- **US-BD-2:** As an engineer inspecting a parameter with missing/unknown byte length in Patch Editor V2, I want `four_base_for_row` to perform zero image memory reads (no `lead`/`trail` context peeks when `byte_length` is missing or `<= 0`) so refusal paths never touch arbitrary image bytes.
- **Target Runtime Source Files (`2/4`):**
  - `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py`
  - `s19_app/tui/patch_four_base.py`
- **Target Test Files:**
  - `tests/test_batch_d_inc1_hardening.py` (new acceptance + negative-control + static-hygiene guard; bumps `EXPECTED_SCANNED_TEST_FILES` `420 -> 421` in `tests/test_id_registry.py`)
  - `tests/test_p279_i1_definition_context.py` (module-scoped autouse teardown clearing `_corpus` and `_context` `@lru_cache`s + `gc.collect()`)
  - `tests/test_p279_i1f_bench.py` (module-scoped autouse teardown clearing `_page` and `_parsed` `@lru_cache`s + `gc.collect()`)
  - `tests/support/b103_inc8_s1.py` & `tests/support/b103_inc8_s2.py` (downgrade `Definition`-holding fixtures `defc`/`v171`/`softa_page` from `scope="session"` to `scope="module"` per `R-E3-3`)
  - `tests/test_p279_i3_cache_load.py` (thread-safe `_FsSpy` cache-FD scoping with discard-before-close `os.close`, non-cache `open` `int`/`.fileno()` discard, `not isinstance(v, bool)`, and `XDG_STATE_HOME` isolation in `_make_env` per `R-E3-4`, `R-E3-8`)
- **Shared Interfaces & Contracts Preserved:**
  - `ArrayBenchSheet._run_job` stays compatible with opaque `*args, **kwargs` wrappers (`tests/test_p279_i1f_bench.py::_Probe._run`) and direct `Definition` calls; `self._active_job` preserves its 5-tuple shape across `on_unmount()` (`R-E3-1`); `show_page()` does not clear `self._active_box` so in-flight `"record"` encodes remain valid across page turns (`R-E3-2`).
  - `four_base_for_row(row, preview, state)` preserves all `FourBasePair` fields, 2-byte `lead`/`trail` context peeks whenever `span > 0` (and `elem_sz > 0` in bench mode), and C-7 purity (zero Textual imports in `patch_four_base.py`).
  - `s19_app/tui/styles.tcss`, `S19TuiApp.BINDINGS`, `SCREEN_CONTAINER_IDS`, `WINDOW_KEYS`, `_FOCUS_TARGETS`, and `TC-B100-09` session attribute census remain untouched (`0` new `self.*` attrs on `S19TuiApp`).

## EARS Requirements (Strict E1–E3)

### R-BD.1a — `ArrayBenchSheet._run_job` pops and clears a mutable `Definition` box upon job exit
- **Story:** `US-BD-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1a`):** Pass `definition` directly (instead of a 1-element `[definition]` list atomically popped and cleared in `finally:`) into `@work def _run_job` in a throwaway copy and verify `test_r_a2l_refresh_068_2_settled_load_keeps_only_the_shown_page[V171]` fails RED with leaked `Definition` objects retained by `Worker._work`.
- **Statement:** When `ArrayBenchSheet._start_next` dispatches `_run_job`, the system shall pass the `Definition` inside a 1-element list stored in `self._active_box` and atomically pop and clear that list inside `_run_job`'s `try`/`finally` so finished `Worker._work` closures retain zero `Definition` references.

### R-BD.1b — `ArrayBenchSheet.on_unmount` releases in-flight `Definition` references while preserving `_active_job` tuple shape
- **Story:** `US-BD-1`
- **Pass threshold:** `3/3`
- **Negative control (`M1b`):** Omit clearing `self._active_box` or set `self._active_job = None` in `ArrayBenchSheet.on_unmount()` in a throwaway copy and verify `test_r_bd_1_bench_worker_releases_definition_box` or `tests/test_p279_i1f_bench.py::test_r_pe_bench_111_3_a_result_after_unmount_arms_no_timer` fails RED.
- **Statement:** When `ArrayBenchSheet.on_unmount` runs, the system shall clear `self._active_box`, replace element `[3]` of `self._active_job` with `None` while preserving its 5-tuple shape, and ignore `"record"` completions in `_job_done` whenever `running[3] is None` or `not self.is_attached`.

### R-BD.2a — `four_base_for_row` performs zero image memory reads when byte length is missing or non-positive
- **Story:** `US-BD-2`
- **Pass threshold:** `3/3`
- **Negative control (`M2a`):** Remove the `if span > 0` guard on `lead`/`trail` in `s19_app/tui/patch_four_base.py` and verify `tests/test_b103_picker_model.py::test_r005_use_parameter_refuses_missing_length_without_reads[R-PICKER-CORRECT.005/1]` fails RED reading `[4094, 4095, 4096, 4097]`.
- **Statement:** When `four_base_for_row` formats a `SheetRow` with clamped `span = max(0, d.byte_length or 0)` equal to `0` (or in bench mode with `state.values is None`, `span <= 0`, or `elem_sz <= 0`), the system shall perform zero calls to `row.image.get` and `row.overlay.get` (returning `()` for scalar `before_b`/`after_b`/`lead`/`trail` and `()` for bench `lead`/`trail`).

### R-BD.2b — `four_base_for_row` preserves 2-byte `lead` and `trail` context reads for positive-span definitions
- **Story:** `US-BD-2`
- **Pass threshold:** `3/3`
- **Negative control (`M2b`):** Force `lead = ()` unconditionally in `s19_app/tui/patch_four_base.py` even when `span > 0` and verify `test_r_bd_2_zero_read_missing_length_and_positive_span_lead_trail` fails RED.
- **Statement:** When `four_base_for_row` formats a `SheetRow` with `span > 0` (and `state.values is not None` and `elem_sz > 0` in bench mode), the system shall read the 2-byte `lead` and `trail` image context windows around the parameter address using the existing address bounds.

### R-BD.3a — Cross-module test fixtures release cached `Definition` objects on module teardown
- **Story:** `US-BD-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3a`):** Remove the module-teardown `cache_clear()` fixture in `tests/test_p279_i1_definition_context.py` and verify running `test_p279_i1_definition_context.py` followed by `test_p279_i1_load_stage.py::test_r_a2l_refresh_068_2` in one pytest process fails RED with leaked `Definition` objects.
- **Statement:** When `tests/test_p279_i1_definition_context.py`, `tests/test_p279_i1f_bench.py`, or any module using `tests/support/b103_inc8_s1.py` or `tests/support/b103_inc8_s2.py` finishes in a shared worker process, the system shall clear its module-level `Definition` caches and module-scoped fixtures so zero fixture `Definition` objects remain live across modules.

### R-BD.3b — `_FsSpy` tracks cache-scoped `dir_fd` operations thread-safely without FD-reuse false positives
- **Story:** `US-BD-1`
- **Pass threshold:** `3/3`
- **Negative control (`M3b`):** Inject a main-thread `os.open(..., dir_fd=cache_fd)` inside `env.base` and verify `_FsSpy` still records the main thread and fails RED (proving `_FsSpy` was not weakened).
- **Statement:** While `_FsSpy` in `tests/test_p279_i3_cache_load.py` audits cache file-system calls under `env.base`, the system shall synchronize `spy.fds` and `spy.events` with a lock released before `real(...)`, match `dir_fd`/`src_dir_fd`/`dst_dir_fd` strictly against tracked non-bool `spy.fds`, discard descriptors before `os.close` and on non-cache `open` (`int` and `.fileno()`), and unset `XDG_STATE_HOME` in `_make_env`.

### R-BD.4 — Python 3.11 AST, PEP 701 cleanliness, C-7 purity, LF git blobs, and ID-registry compliance
- **Story:** `US-BD-1`, `US-BD-2`
- **Pass threshold:** `3/3`
- **Negative control (`M4`):** Inject a PEP 701 backslash-in-f-string or a `textual` import into `s19_app/tui/patch_four_base.py` and verify `test_r_bd_4_static_hygiene_and_py311_ast` fails RED.
- **Statement:** The system shall keep `bench_sheet.py`, `patch_four_base.py`, and all Inc 1 test files free of Python 3.11 AST and PEP 701 hazards, preserve `patch_four_base.py` C-7 purity, pure LF on both runtime source files, byte-unchanged `styles.tcss`, and `tests/test_id_registry.py` (`EXPECTED_SCANNED_TEST_FILES = 421`).

## Slice of Functions / Declarations Changed

| # | Module | Symbol / Location | Requirements |
|---|---|---|---|
| 1 | `s19_app/tui/screens_directionb/patch_editor/bench_sheet.py` | `ArrayBenchSheet.__init__`, `_start_next`, `_run_job`, `_job_done`, `on_unmount` | `R-BD.1a`, `R-BD.1b`, `R-BD.4` |
| 2 | `s19_app/tui/patch_four_base.py` | `four_base_for_row` (clamped `span` + bench & scalar zero-read guards) | `R-BD.2a`, `R-BD.2b`, `R-BD.4` |
