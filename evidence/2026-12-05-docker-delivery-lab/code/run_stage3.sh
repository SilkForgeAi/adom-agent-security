#!/bin/bash
# Stage 3: agent-generated content through ADOM's Docker delivery lab, on the accepted release candidate.
set -u
Q=/Users/brixxbeat/Desktop/ADOM/work/quantum-action-select
IMAGE=$(python3 -c "import json,glob;p=sorted(glob.glob('$Q/delivery-real/acceptance-*/release.lock.json'))[-1];print(json.load(open(p))['image_tag'])")
OUT=$Q/delivery-real/gen-content-$(date +%Y%m%d-%H%M%S)
mkdir -p "$(dirname "$OUT")"
echo "== image $IMAGE  out $OUT"
python3 "$Q/delivery-real/gen_content_test.py" --image "$IMAGE" --out "$OUT" 2>&1 | tee "$OUT.log"
echo "== exit ${PIPESTATUS[0]}"
