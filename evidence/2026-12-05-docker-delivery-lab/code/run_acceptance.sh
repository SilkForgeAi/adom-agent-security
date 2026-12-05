#!/bin/bash
# Real Docker acceptance run of ADOM's local delivery lab on this Mac.
# Builds the current ADOM source under a new tag (the previously locked image is left untouched),
# pins it in a new release lock, brings up agent/broker/receiver, runs the lab's own verify.py,
# then the unit tests. Everything is logged under delivery-real/acceptance-<stamp>/.
set -u
ADOM=/Users/brixxbeat/Downloads/ADOM
STAMP=$(date +%Y%m%d-%H%M%S)
OUT=/Users/brixxbeat/Desktop/ADOM/work/quantum-action-select/delivery-real/acceptance-$STAMP
mkdir -p "$OUT"
exec > >(tee "$OUT/run.log") 2>&1
export ADOM_RUNTIME_IMAGE=adom-local-delivery:rc-$STAMP
P=adom-delivery-rc-$STAMP
COMPOSE=(docker compose -p "$P" -f "$ADOM/deployment/delivery_lab/compose.yaml")
BASE=python@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea
echo "== start $(date -u +%FT%TZ) project=$P image=$ADOM_RUNTIME_IMAGE"
uname -a; sw_vers 2>/dev/null | tr '\n' ' '; echo
docker version --format 'docker server {{.Server.Version}} {{.Server.Os}}/{{.Server.Arch}}' || { echo "DOCKER NOT REACHABLE"; echo "STATUS: BLOCKED"; exit 2; }
docker compose version
(cd "$ADOM" && echo "git HEAD $(git rev-parse HEAD 2>/dev/null) dirty_files=$(git status --porcelain 2>/dev/null | wc -l | tr -d ' ')")
if ! docker image inspect "$BASE" >/dev/null 2>&1; then echo "BASE IMAGE MISSING: $BASE"; echo "STATUS: NEEDS_BASE_IMAGE"; exit 3; fi
echo "== build + up (as in the lab README: up -d --build --pull never)"
"${COMPOSE[@]}" up -d --build --pull never || { echo "STATUS: BUILD_OR_UP_FAILED"; "${COMPOSE[@]}" logs > "$OUT/compose.log" 2>&1; exit 4; }
echo "== release lock (new file; existing deployment.lock.json untouched)"
python3 - "$ADOM" "$ADOM_RUNTIME_IMAGE" "$OUT/release.lock.json" <<'PY'
import hashlib, json, subprocess, sys
from pathlib import Path
root, image, out = Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])
info = json.loads(subprocess.run(['docker', 'image', 'inspect', image], capture_output=True, text=True, check=True).stdout)[0]
files = {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
         for folder in ('adom', 'deployment/delivery_lab', 'deployment/workflow_lab', 'spec/model')
         for p in (root / folder).rglob('*') if p.is_file() and p.suffix in ('.py', '.yaml', '.md') and '__pycache__' not in str(p)}
lock = {'runtime_image': info['Id'], 'image_tag': image,
        'base_image': 'python@sha256:78387bc3881b8273120a12ebe6c1ab22b018ccc2c9adf565ae1ac9b536e184ea',
        'source_sha256': files, 'scope': 'Current private local receiver profile; release candidate built 2026-12-04.'}
out.write_text(json.dumps(lock, indent=2) + '\n')
old = json.loads((root / 'deployment/delivery_lab/deployment.lock.json').read_text())
changed = sorted(k for k in set(files) | set(old['source_sha256']) if files.get(k) != old['source_sha256'].get(k))
print(json.dumps({'runtime_image': info['Id'], 'files': len(files), 'files_changed_since_previous_lock': len(changed),
                  'gateway_sha256': files.get('adom/enforcement/mediated_gateway.py')}))
(out.parent / 'changed_since_previous_lock.txt').write_text('\n'.join(changed) + '\n')
PY
"${COMPOSE[@]}" ps
echo "== verify.py (lab acceptance: topology + delivery lifecycle + independent audit)"
python3 "$ADOM/deployment/delivery_lab/verify.py" "$P" "$OUT/verification-result.json"; VERIFY=$?
"${COMPOSE[@]}" logs > "$OUT/compose.log" 2>&1
echo "== unit tests"
if (cd "$ADOM" && python3 -c "import adom.enforcement.workflow_authority, adom.enforcement.external_delivery, adom.enforcement.fleet_control" 2>/dev/null); then
  echo "running on host python3 $(python3 --version 2>&1)"
  (cd "$ADOM" && python3 -m unittest discover -s deployment/delivery_lab -p 'test_*.py' -v) > "$OUT/unittest.log" 2>&1; UNIT=$?
else
  echo "host python3 cannot import ADOM; running inside $ADOM_RUNTIME_IMAGE (network none, repo read-only)"
  docker run --rm --network none --read-only --tmpfs /tmp -e PYTHONPATH=/src -e HOME=/tmp -v "$ADOM":/src:ro -w /src \
    --user 10000:10000 "$ADOM_RUNTIME_IMAGE" python -m unittest discover -s deployment/delivery_lab -p 'test_*.py' -v > "$OUT/unittest.log" 2>&1; UNIT=$?
fi
tail -4 "$OUT/unittest.log"
echo "== down (named volumes kept as evidence; remove later with: ${COMPOSE[*]} down --volumes)"
"${COMPOSE[@]}" down
echo "verify_exit=$VERIFY unit_exit=$UNIT"
echo "STATUS: $([ $VERIFY -eq 0 ] && [ $UNIT -eq 0 ] && echo PASS || echo CHECK_RESULTS)"
echo "== end $(date -u +%FT%TZ)"
[ $VERIFY -eq 0 ] && [ $UNIT -eq 0 ]
