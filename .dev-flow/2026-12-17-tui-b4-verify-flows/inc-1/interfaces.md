# Interfaces, TUI Design 0.8.0 Batch 4, increment 1

## `s19_app/tui/insight_style.py`
- `PATCH_TEAL: str = "#56e0d6"` — Canonical PATCH family accent imported by `flow_screens.py` (mirror of `screens_directionb.shared.PATCH_TEAL`, outside inc-1's 4-file budget).
- `SJE_FILL: str = "#8b94a8"` — WCAG AA SJE visor pad/fill glyph hue (CR 5.98:1 on `$bg-panel`, 6.32:1 on `$bg-base`).
- `SJE_CTX: str = "#6b7fa8"` — WCAG AA SJE visor context/unlit-track glyph hue (CR 4.53:1 on `$bg-panel`, 4.79:1 on `$bg-base`, HLS s=0.260).
- `calm_dark_tokens()` stays unchanged at its exact 18 canonical theme variables.

## `s19_app/tui/segment_split_view.py`
- `XWIDE_WIDTH_MIN: int = 170` — Proportional `#sje_right` expansion floor (`width: 45%; max-width: 92;`), strictly preserving standing `WIDE_WIDTH_MIN = 118` (`160x48` stays `58/54`) and `NARROW_WIDTH_MAX = 100`.
- `OutFile`: adds backward-compatible optional fields `span_lo: Optional[int] = None` and `span_hi: Optional[int] = None`.
- `_ChipRow(Static)`: `can_focus = True`, accepts `action_name: str`, optional `click_zones: Tuple[Tuple[str, str], ...] = ()` (exact token substring -> secondary action on click), and optional `tail_zone: Optional[Tuple[str, str]] = None` (start-token -> secondary action from token column to end-of-line); returns immediately without calling actions or stopping/preventing events whenever ancestor `SplitJoinWindow` is missing or has `.hidden` (`SR2-1`/`R-SEG-OPEN.7`), handles `Enter`/`Space` with `event.stop()` + `event.prevent_default()`, and checks click column against `self.render().plain` at `event.x - self.gutter.left`.
- `ruler_text(lo: int, hi: int, width: int) -> Text`: guards `drew_mid = (mpos > len(left) + 1) and (rpos > mpos + len(mid) + 1)` and renders right end address whenever `rpos > last_end + 1` where `last_end = (mpos + len(mid)) if drew_mid else len(left)`.
- `gantt_text(plan: Plan, width: int) -> Text`: sizes `label_w = 24 if width >= 56 else (22 if width >= 48 else max(10, min(16, width // 2 - 2)))`, computes uniform `size_w` across rows, preserves verbatim `"∅ empty — 0 B of source in span"` at `width >= 48` (compact `"∅ empty (0 B)"` below 48), projects split `OutFile` blocks onto `[plan.band_lo, plan.band_hi)` only when address-preserving and bounds are non-None/ordered with `Block("ctx", delta)` strictly for `delta > 0`, collapses interior runs if `len(projected) > band_w`, and clamps `plan.nothing_selected` via `_fit(..., width)`.
