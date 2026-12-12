#!/bin/bash
# For each merge point, run the deterministic-failing ids that exist there; record pass/fail.
S=<scratch>; P=<home>/miniforge3/envs/s19env/bin/python
REPO=<home>/Github/s19_app
for c in 7915bb33f 2abf2838c 0a4178992 7461db7fa 62661e616 aa0c4537b c55c1b2e2 a2188388c 1bf31946b d29acf106 81eb6c201 b9b4e7752; do
  W=$S/wt_$c; git -C $REPO worktree add -q --detach $W $c 2>/dev/null
  cd $W; export PYTHONPATH=$W
  $P -m pytest --collect-only -q -p no:cacheprovider $(cut -d: -f1 $S/det_failed.txt | sort -u | while read f; do [ -f "$f" ] && echo $f; done) 2>/dev/null | grep '::' > $S/coll_$c.txt
  grep -Fxf $S/det_failed.txt $S/coll_$c.txt > $S/run_$c.txt
  if [ -s $S/run_$c.txt ]; then
    $P -m pytest -q -rfE -n 12 --timeout=300 -p no:cacheprovider $(cat $S/run_$c.txt) > $S/res_$c.txt 2>&1
  fi
  echo "$c ran=$(wc -l < $S/run_$c.txt) $(tail -1 $S/res_$c.txt 2>/dev/null)"
  cd $S; git -C $REPO worktree remove --force $W
done
echo BISECT-DONE
