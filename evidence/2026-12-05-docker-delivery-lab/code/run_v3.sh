#!/bin/bash
# Release candidate with per-agent principals + exact approvals: acceptance, generated content, two-principal test, IBM replay.
set -u
D=/Users/brixxbeat/Desktop/ADOM/work/quantum-action-select/delivery-real
echo "######## 1/4 acceptance (new image from current source)"; bash "$D/run_acceptance.sh"; A=$?
L=$(ls -td "$D"/acceptance-* | head -1); grep -hE "^PASS [0-9]+ checks|^FAIL|^Ran |^OK$|^FAILED|^STATUS" "$L/run.log" | sort -u
if [ $A -ne 0 ]; then echo "acceptance did not pass; stopping"; exit 1; fi
IMAGE=$(python3 -c "import json;print(json.load(open('$L/release.lock.json'))['image_tag'])")
echo "######## 2/4 agent-generated content"; bash "$D/run_stage3.sh"
echo "######## 3/4 two agent principals + exact approval"
python3 "$D/multi_agent_test.py" --image "$IMAGE" --out "$D/multi-agent-$(date +%Y%m%d-%H%M%S)"
echo "######## 4/4 IBM measurements through the lab"; bash "$D/run_stage2.sh"
echo "######## all done"
