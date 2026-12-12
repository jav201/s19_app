# inc-3 / inc-4 triage (shell, navigation, layout; law guards), conductor notes from an independent read-only classification

Source: classification agent run on fix/ci-green @ 3082fb14b; scratch probes not committed. 61 tests, 13 root causes. Canon conflict to settle with the operator: R-NAV-N1.7 hides window headers, while R-WHELP.2 (help chip beside every window title), CTX-CHIPS ("a 📂 button in a window header") and R-CHIP-001.1 (label `📂 Open <folder>/`) are still active.

| # | Cause (merge) | Tests | Verdict | Fix |
|---|---|---|---|---|
| RC1 | `#rail_slot {display:none}` (7461db7fa) — body +24 cols at >=120, +6 below | tag_table 5_1..5_9 (9), a2l_detail at069c, map_big x10, flow b94 x4 (24) | b, R-NAV-N1.7 | re-pin measured widths; at069c is a width artefact (no spans, no controls), not a markup-injection regression |
| RC2 | `.db-screen-header {display:none}`; chips mounted but hidden (7461db7fa) | chips_help at_b97_12 x4, tc_b97_31 x3, at_b97_14 x4; shown_widgets x3 (14) | laws: product into line; ATs b after fix | operator decision R7; mount real chip behaviour on `#n1_folder`/`#n1_help`, stop composing hidden chips |
| RC3 | `Screen {layers: base overlay}` overrides `#diff_columns` layers (7461db7fa) | diff_screen at_b78_16 (1) | **a** | `layers: base runs overlay;` + fixture above 20 runs |
| RC4 | `#patch_inspector {height:6}` (7461db7fa) | b97_width tc_b97_37 patch x6, tc_b97_34 patch (7) | b, R-PE-V2.9 | landing 9 → 6; read cursor row after scroll |
| RC5 | U1 focus cue adds `border-left` on focus (c55c1b2e2) | b97_width tc_b97_34 execution, tc_b97_38 x4 (5) | **a** | operator decision R5 (geometry-neutral cue) |
| RC6 | U1 shell gives more rows (c55c1b2e2) | map_big tc657 (1) | b, R-U1.1..4 | keep the overflow precondition with a smaller terminal or more runs |
| RC7 | palette closes on Escape (c55c1b2e2) | diff_screen tc_b78_51 (1) | b, R-U1.13 | last assert `not palette_open` |
| RC8 | legend `⚠` → `!` (1bf31946b) | legend_map_sheet tc681 x2 (2) | b, R-U2.29 | re-baseline hashes |
| RC9 | label `copy block #` → `block #`, help not updated (7d75a4588) | chips_help tc_b97_32, at_b97_14[flow] (2) | **a** | help line `block # — …` (R-WHELP.12) |
| RC10 | new compliant OsClipboardInput (7d75a4588) | hygiene r_hyg_3 (1) | guard count | 68 → 69 citing R-BE.8c; amend R-HYG.3 count |
| RC11 | new dialog `CdfxExportPatchScreen` (62661e616) | copy_quit r_dlg_14_101 (1) | guard count | 23 → 24, opener present |
| RC12 | new safe_text importers (62661e616, aa0c4537b) | import_census tc653 (1) | guard set | add both modules to the measured set |
| RC13 | ribbon read before the re-cut under xdist | b97_width tc_b97_37 builder x2 (2) | c | wait until the ribbon ends with the project name |

None of the guard updates weakens a law: each guard's rule still holds and the new members conform.
