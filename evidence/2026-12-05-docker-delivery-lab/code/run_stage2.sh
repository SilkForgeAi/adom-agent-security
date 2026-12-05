#!/bin/bash
# Stage 2: real IBM Quantum measurements through ADOM's Docker delivery lab, on the accepted release candidate.
set -u
Q=/Users/brixxbeat/Desktop/ADOM/work/quantum-action-select
IMAGE=$(python3 -c "import json,glob;p=sorted(glob.glob('$Q/delivery-real/acceptance-*/release.lock.json'))[-1];print(json.load(open(p))['image_tag'])")
OUT=$Q/delivery-real/qpu-lab-$(date +%Y%m%d-%H%M%S)
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1
echo "== image $IMAGE  out $OUT"
python3 "$Q/delivery-real/qpu_through_lab.py" --counts "$Q/evidence-dec04/repeat-1/hardware_counts.json" --image "$IMAGE" --out "$OUT" --phases smoke,scoped,fixed
echo "== exit $?"
