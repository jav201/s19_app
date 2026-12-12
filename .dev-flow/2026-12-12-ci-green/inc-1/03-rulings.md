# Rulings, increment 1

## E1 — defects in existing requirements

- R-TST.10, R-TST.11 (Before: one `tui-ci` job runs lane 1 then lane 2). Defect: with one job, the push lane 1 needs about 235 min of wall time at 4 workers (855 worker-min for 91 % of the suite on run 48921232369), above its own 220-min limit, so every push since 2026-11-21 timed out with no verdict. After: lane 1 runs in each of 4 shard jobs; lane 2 runs once, in shard job 0.
- R-TST.12, R-TST.17 (Before: lane 2 still runs after a red or timed-out lane 1, in the one job). After: R-TST.12 states the same for shard job 0; R-TST.17 is withdrawn into R-TST.12 (the condition `!cancelled()` covers the timed-out case and only shard job 0 has a lane 2).
- R-TST.15 (Before: 220 min on a push, 120 on a pull request). After: 120 on both; with 4 shards the push lane 1 is about 60 min.
- R-TST.16, R-TST.18: text now names each shard job; values unchanged.
