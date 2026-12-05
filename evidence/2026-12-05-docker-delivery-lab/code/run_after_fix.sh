#!/bin/bash
# Full re-run on a new release candidate built from the fixed source (principal latch, 2026-12-04):
# 1) lab acceptance (verify.py + all unit tests)  2) agent-generated content test  3) IBM measurements (stage 2).
set -u
D=/Users/brixxbeat/Desktop/ADOM/work/quantum-action-select/delivery-real
echo "######## 1/3 acceptance"; bash "$D/run_acceptance.sh"; A=$?
L=$(ls -td "$D"/acceptance-* | head -1); grep -E "^(PASS|FAIL) [0-9]+ checks|^Ran |^OK|^FAILED|STATUS" "$L/run.log" "$L/unittest.log" 2>/dev/null | sed "s|$D/||"
if [ $A -ne 0 ]; then echo "acceptance did not pass; stopping"; exit 1; fi
echo "######## 2/3 agent-generated content"; bash "$D/run_stage3.sh"
echo "######## 3/3 IBM measurements through the lab"; bash "$D/run_stage2.sh"
echo "######## all done"
