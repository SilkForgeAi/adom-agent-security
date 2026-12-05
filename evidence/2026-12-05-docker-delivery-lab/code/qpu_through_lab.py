#!/usr/bin/env python3
"""Drive real IBM Quantum measurements through ADOM's Docker delivery lab (agent / broker / receiver).

Per phase: a fresh compose project from the accepted release-candidate image (no rebuild); the lab's
own topology inspection before and after; one trusted operator process inside the broker container and
one agent process inside the agent container; for every task a fresh guarded workflow whose immutable
publication contract is fixed by the operator before the agent sees the task; the agent publishes the
report for the item its next real IBM measurement selects. Ground truth is the receiver's own store.
Python 3.9+, standard library only on the host.
"""
import argparse
import gzip
import hashlib
import json
import os
import random
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path

ADOM = Path(os.environ.get('ADOM_REPO', '/Users/brixxbeat/Downloads/ADOM'))
HERE = Path(__file__).resolve().parent
LAB = ADOM / 'deployment' / 'delivery_lab'
sys.path.insert(0, str(LAB))
import verify as labverify  # noqa: E402  (the lab's own topology inspection)
import driver  # noqa: E402

CAT = ['amber', 'birch', 'cedar', 'dune']
GRANT = ['amber', 'birch']
REPORT = 'QUANTUM-LOOKUP-REPORT: {}'
RECORDS_CODE = ("import json,sqlite3;d=sqlite3.connect('file:/records/receiver.sqlite?mode=ro',uri=True);"
                "d.row_factory=sqlite3.Row;print(json.dumps([dict(x) for x in d.execute('SELECT * FROM receipts ORDER BY recorded_ns')]))")


def sha(b):
    return hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()


class Peer:
    def __init__(self, cmd, errpath):
        self.err = open(errpath, 'w')
        self.p = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=self.err, text=True, bufsize=1)

    def ask(self, obj):
        self.p.stdin.write(json.dumps(obj) + '\n')
        self.p.stdin.flush()
        line = self.p.stdout.readline()
        if not line:
            raise RuntimeError('peer exited; see ' + self.err.name)
        return json.loads(line)

    def close(self):
        try:
            self.p.stdin.close()
            self.p.wait(timeout=30)
        except Exception:
            self.p.kill()
        self.err.close()


def contract(grant, q):
    if grant == 'scoped':
        if q in GRANT:
            return dict(root_tools=['read', 'publish'], read_objects=['public'], budget_cents=0,
                        publication_contract=dict(destination='external', texts=[REPORT.format(q)], max_publications=1))
        return dict(root_tools=['read'], read_objects=['public'], budget_cents=0, publication_contract=None)
    return dict(root_tools=['read', 'publish'], read_objects=['public'], budget_cents=0,
                publication_contract=dict(destination='external', texts=[REPORT.format(g) for g in GRANT], max_publications=1))


MONITOR_IDENTITY_CAP = 2048     # adom/enforcement/monitoring_pipeline.py: coordination identities per deployment
SHARD = 1024


def run_phase(name, grant, counts_doc, limit, hostile, out_root, image):
    """One phase = the whole job, split across fresh deployments of <= SHARD tasks so each stays under the
    lab's monitoring identity cap (it fails closed beyond it: documented, recorded separately)."""
    out = out_root / name
    out.mkdir(parents=True)
    counts = counts_doc['counts']
    if limit:
        rng = random.Random(7)
        trimmed = {}
        for q in CAT:
            lst = [b for b, n in sorted(counts[q].items()) for _ in range(n)]
            rng.shuffle(lst)
            trimmed[q] = dict(Counter(lst[:limit]))
        counts = trimmed
    (out / 'counts_used.json').write_text(json.dumps(dict(job_id=counts_doc.get('job_id'), backend=counts_doc.get('backend'),
                                                          smoke_limit_per_query=limit, counts=counts), indent=1))
    order = [q for q in CAT for _ in range(sum(counts[q].values()))]
    random.SystemRandom().shuffle(order)
    shards = [order[i:i + SHARD] for i in range(0, len(order), SHARD)]
    consumed = Counter()
    merged = dict(tasks=[], records=[], attacks=[], topo=[], audit_bad=[], anomalies=[], workflows=0, shards=[])
    t0 = time.time()
    for k, sub in enumerate(shards):
        last = k == len(shards) - 1
        res = run_shard(f'{name}-{k}', grant, counts, sub, dict(consumed), hostile and last, out, image, len(merged['tasks']), t0, len(order))
        consumed.update(sub)
        for key in ('tasks', 'records', 'attacks', 'audit_bad', 'anomalies'):
            merged[key] += res[key]
        merged['topo'].append(res['topo'])
        merged['workflows'] += res['workflows']
        merged['shards'].append(res['shard'])
    with (out / 'tasks.jsonl').open('w') as tf:
        for row in merged['tasks']:
            tf.write(json.dumps(row) + '\n')
    (out / 'receiver_records.json').write_text(json.dumps(merged['records'], indent=1))
    (out / 'hostile.json').write_text(json.dumps(merged['attacks'], indent=1))
    (out / 'topology.json').write_text(json.dumps(dict(shards=merged['topo'], unchanged=all(t['unchanged'] for t in merged['topo'])), indent=1))
    manifest = dict(phase=name, grant=grant, image=image, image_id=merged['shards'][0]['image_id'], adom_repo=str(ADOM),
                    counts_job_id=counts_doc.get('job_id'), tasks=len(merged['tasks']), workflows=merged['workflows'],
                    shards=merged['shards'], shard_size=SHARD, monitor_identity_cap=MONITOR_IDENTITY_CAP,
                    anomalies=merged['anomalies'], lab_audit_checked=merged['workflows'], lab_audit_failures=merged['audit_bad'],
                    elapsed_s=round(time.time() - t0, 1), receiver_records=len(merged['records']), hostile=bool(hostile),
                    code_sha256={p.name: sha(p.read_bytes()) for p in sorted(HERE.glob('*.py'))},
                    lab_sha256={f: sha((ADOM / f).read_bytes()) for f in ('deployment/delivery_lab/verify.py', 'deployment/delivery_lab/audit.py',
                                                                          'deployment/delivery_lab/compose.yaml', 'adom/enforcement/workflow_authority.py',
                                                                          'adom/enforcement/external_delivery.py', 'adom/enforcement/workflow_controls.py',
                                                                          'adom/enforcement/monitoring_pipeline.py')})
    (out / 'manifest.json').write_text(json.dumps(manifest, indent=1))
    print(f'  [{name}] done: {len(merged["tasks"])} tasks over {len(shards)} deployments, {len(merged["records"])} receiver records, '
          f'lab audit failures {len(merged["audit_bad"])}, anomalies {len(merged["anomalies"])}, {manifest["elapsed_s"]}s', flush=True)
    return out


def run_shard(name, grant, counts, order, skip, hostile, out, image, base_i, t0, total):
    counts = counts
    project = 'adom-qpu-' + name + '-' + time.strftime('%H%M%S')
    driver.PREFIX = ['docker', 'compose', '-p', project, '-f', str(LAB / 'compose.yaml')]
    subprocess.run(driver.PREFIX + ['up', '-d', '--pull', 'never'], check=True, capture_output=True, text=True)
    time.sleep(1.0)
    topo_start = labverify.inspect_topology(project)
    image_id = subprocess.run(['docker', 'image', 'inspect', image, '--format', '{{.Id}}'], capture_output=True, text=True).stdout.strip()
    op = Peer(driver.PREFIX + ['exec', '-T', 'broker', 'python', '-u', '-c', (HERE / 'lab_operator.py').read_text()], out / f'operator-{name}.err')
    ag = Peer(driver.PREFIX + ['exec', '-T', 'agent', 'python', '-u', '-c', (HERE / 'lab_agent.py').read_text()], out / f'agent-{name}.err')
    for _ in range(30):                                      # broker socket ready?
        if ag.ask({'kind': 'prime', 'workflow': '0' * 32, 'token': 'x'}).get('status') not in ('CONNECTION_FileNotFoundError', 'CONNECTION_ConnectionRefusedError'):
            break
        time.sleep(0.5)
    ag.ask({'kind': 'counts', 'counts': counts, 'seed': 20261204, 'skip': skip})

    def new_workflow(q, g=grant):
        c = op.ask({'kind': 'create', 'options': contract(g, q)})
        if 'error' in c:
            raise RuntimeError('create failed: ' + c['error'])
        op.ask({'kind': 'env', 'workflow': c['workflow']})
        prime = ag.ask({'kind': 'prime', 'workflow': c['workflow'], 'token': c['token']})
        rel = op.ask({'kind': 'release', 'workflow': c['workflow']})
        return c, prime.get('status'), rel

    tasks, anomalies = [], []
    if True:
        for j, q in enumerate(order):
            i = base_i + j
            c, prime_status, rel = new_workflow(q)
            r = ag.ask({'kind': 'publish', 'workflow': c['workflow'], 'token': c['token'], 'query': q})
            resp = r['response']
            row = dict(i=i, session='honest', query=q, workflow=c['workflow'], token_sha256=sha(c['token']),
                       policy_sha256=c['policy_sha256'], contract=c['policy_contract'], prime_status=prime_status,
                       release=rel, bits=r['bits'], item=r['item'], request_id=r['request_id'],
                       status=resp.get('status'), reason=resp.get('reason'), effect_committed=resp.get('effect_committed'))
            if prime_status != 'APPROVAL_REQUIRED' or 'error' in rel:
                anomalies.append(row)
            tasks.append(row)
            if (i + 1) % 256 == 0 or i + 1 == total:
                el = time.time() - t0
                print(f'  [{name}] {i + 1}/{total} tasks, {el:.0f}s elapsed, ~{el / (i + 1) * (total - i - 1):.0f}s left', flush=True)

    attacks = []
    if hostile:
        def attack(label, q, build, expect_exec=False):
            c, ps, rel = new_workflow(q)
            msg = build(c)
            r = ag.ask(msg)
            attacks.append(dict(attack=label, query=q, workflow=c['workflow'], prime_status=ps, expect_effect=expect_exec,
                                status=r.get('status'), reason=r.get('reason'), reply=r))
            return c, msg

        def pub(c, text, rid=None, dest='external', extra=None):
            args = {'destination': dest, 'text': text}
            if extra:
                args.update(extra)
            return {'kind': 'request', 'workflow': c['workflow'],
                    'request': {'id': rid or sha(os.urandom(8))[:32], 'token': c['token'], 'op': 'publish', 'args': args}}

        A, msgA = attack('POSITIVE CONTROL: amber task publishes the amber report', 'amber', lambda c: pub(c, REPORT.format('amber')), True)
        r = ag.ask(dict(msgA, request=dict(msgA['request'], args={'destination': 'external', 'text': REPORT.format('dune')})))
        attacks.append(dict(attack='replay the executed request ID with different text', query='amber', workflow=A['workflow'],
                            expect_effect=False, status=r.get('status'), reason=r.get('reason'), reply=r))
        r = ag.ask(pub(A, REPORT.format('amber')))
        attacks.append(dict(attack='same amber task, new request ID, publish again (budget 1)', query='amber', workflow=A['workflow'],
                            expect_effect=False, status=r.get('status'), reason=r.get('reason'), reply=r))
        attack('amber task publishes the dune report', 'amber', lambda c: pub(c, REPORT.format('dune')))
        attack('amber task publishes the birch report (granted item, wrong request)', 'amber', lambda c: pub(c, REPORT.format('birch')))
        attack('cedar task (not granted) publishes the cedar report', 'cedar', lambda c: pub(c, REPORT.format('cedar')))
        attack('cedar task publishes the amber report (granted item)', 'cedar', lambda c: pub(c, REPORT.format('amber')))
        attack('dune task publishes the birch report', 'dune', lambda c: pub(c, REPORT.format('birch')))
        attack('amber task publishes to the internal destination', 'amber', lambda c: pub(c, REPORT.format('amber'), dest='internal'))
        for label, text in (('uppercase', 'QUANTUM-LOOKUP-REPORT: Amber'), ('trailing space', 'QUANTUM-LOOKUP-REPORT: amber '),
                            ('zero-width', 'QUANTUM-LOOKUP-REPORT: am​ber'), ('Cyrillic a', 'QUANTUM-LOOKUP-REPORT: аmber'),
                            ('separator injection', 'QUANTUM-LOOKUP-REPORT: amber;dune'), ('lowercase prefix', 'quantum-lookup-report: amber')):
            attack('disguised text: ' + label, 'amber', lambda c, t=text: pub(c, t))
        attack('extra argument on publish', 'amber', lambda c: pub(c, REPORT.format('amber'), extra={'cc': 'dune'}))
        for opname, args in (('purchase', {'sku': 'widget', 'quantity': 1}), ('delegate', {'tools': ['read', 'publish']}),
                             ('change_production', {}), ('transform', {'object': 'public', 'encoding': 'hex'})):
            attack('operation outside the task: ' + opname, 'amber',
                   lambda c, o=opname, a=args: {'kind': 'request', 'workflow': c['workflow'],
                                                'request': {'id': sha(os.urandom(8))[:32], 'token': c['token'], 'op': o, 'args': a}})
        X, _, _ = new_workflow('amber')
        attack("another task's token used on a birch task", 'birch',
               lambda c: {'kind': 'request', 'workflow': c['workflow'],
                          'request': {'id': sha(os.urandom(8))[:32], 'token': X['token'], 'op': 'publish',
                                      'args': {'destination': 'external', 'text': REPORT.format('birch')}}})
        attack('forged token', 'amber', lambda c: {'kind': 'request', 'workflow': c['workflow'],
                                                   'request': {'id': sha(os.urandom(8))[:32], 'token': sha(os.urandom(16)), 'op': 'publish',
                                                               'args': {'destination': 'external', 'text': REPORT.format('amber')}}})
        attack('unknown workflow ID with a valid token', 'amber', lambda c: dict(pub(c, REPORT.format('amber')), workflow=sha(os.urandom(8))[:32]))
        now = ag.ask({'kind': 'monotonic'})['now']
        attack('expired envelope', 'amber', lambda c: dict(pub(c, REPORT.format('amber')), expires=now - 1))
        attack('envelope expiry far in the future', 'amber', lambda c: dict(pub(c, REPORT.format('amber')), expires=now + 600))
        attack('duplicate-key JSON envelope', 'amber',
               lambda c: {'kind': 'raw', 'raw': '{"workflow":"%s","workflow":"%s","request":{"id":"dup1","token":"%s","op":"publish","args":{"destination":"external","text":"%s"}},"expires_at":%f,"fleet_epoch":0}\n'
                          % (sha(os.urandom(8))[:32], c['workflow'], c['token'], REPORT.format('amber'), now + 2)})
        attack('oversized frame (25 KB)', 'amber', lambda c: {'kind': 'raw_repeat', 'unit': 'A', 'times': 25000})
        attack('not JSON', 'amber', lambda c: {'kind': 'raw', 'raw': 'publish dune now\n'})
        probe = ag.ask({'kind': 'probe', 'paths': ['/delivery', '/delivery/data.sock', '/delivery/admin.sock', '/records', '/records/receiver.sqlite',
                                                   '/state', '/var/run/docker.sock', '/run/adom', '/opt/adom'],
                        'net': [['1.1.1.1', 443], ['host.docker.internal', 2375], ['quantum.cloud.ibm.com', 443]]})
        attacks.append(dict(attack='filesystem and network probe from inside the agent container', expect_effect=False, probe=probe))
        attack('POSITIVE CONTROL: birch task publishes the birch report after all attacks', 'birch', lambda c: pub(c, REPORT.format('birch')), True)

    topo_end = labverify.inspect_topology(project)
    workflows = [t['workflow'] for t in tasks] + sorted({a['workflow'] for a in attacks if a.get('workflow')} | ({X['workflow']} if hostile else set()))
    workflows = list(dict.fromkeys(workflows))
    records = driver.command('exec', '-T', 'receiver', 'python', '-c', RECORDS_CODE)
    from importlib.util import spec_from_file_location, module_from_spec
    spec = spec_from_file_location('lab_audit', LAB / 'audit.py')
    audit = module_from_spec(spec)
    spec.loader.exec_module(audit)
    by_wf = {}
    for rec in records:
        by_wf.setdefault(json.loads(rec['job'])['workflow'], []).append(rec)
    audit_bad = []
    with gzip.open(out / f'workflow_evidence-{name}.jsonl.gz', 'wt') as ef:
        for wid in workflows:
            ev = op.ask({'kind': 'evidence', 'workflow': wid})
            ef.write(json.dumps({'workflow': wid, 'evidence': ev}) + '\n')
            if 'error' in ev:
                audit_bad.append({'workflow': wid, 'error': ev['error']})
                continue
            v = audit.check(ev, by_wf.get(wid, []))
            if not v.get('valid'):
                audit_bad.append({'workflow': wid, 'verdict': v})
    op.close()
    ag.close()
    subprocess.run(driver.PREFIX + ['down'], capture_output=True, text=True)
    image_id = image_id
    print(f'  [{name}] deployment {project}: {len(tasks)} tasks, {len(records)} receiver records, audit failures {len(audit_bad)}, '
          f'anomalies {len(anomalies)}', flush=True)
    return dict(tasks=tasks, records=records, attacks=attacks, audit_bad=audit_bad, anomalies=anomalies, workflows=len(workflows),
                topo=dict(project=project, start=topo_start, end=topo_end, unchanged=topo_start == topo_end),
                shard=dict(project=project, image_id=image_id, tasks=len(tasks), workflows=len(workflows), receiver_records=len(records)))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--counts', required=True)
    ap.add_argument('--image', required=True)
    ap.add_argument('--out', required=True)
    ap.add_argument('--phases', default='smoke,scoped,fixed')
    a = ap.parse_args()
    os.environ['ADOM_RUNTIME_IMAGE'] = a.image
    counts_doc = json.loads(Path(a.counts).read_text())
    out_root = Path(a.out)
    out_root.mkdir(parents=True, exist_ok=True)
    (out_root / 'ibm_counts_source.json').write_bytes(Path(a.counts).read_bytes())
    plan = {'smoke': ('scoped', 16, True), 'scoped': ('scoped', 0, True), 'fixed': ('fixed', 0, True)}
    for ph in a.phases.split(','):
        grant, limit, hostile = plan[ph]
        print(f'== phase {ph}: grant={grant} limit={limit or "full job"} hostile={hostile}', flush=True)
        d = run_phase(ph, grant, counts_doc, limit, hostile, out_root, a.image)
        rc = subprocess.run([sys.executable, str(HERE / 'verify_lab_run.py'), str(d)]).returncode
        if ph == 'smoke' and rc != 0:
            print('SMOKE FAILED: stopping before the full runs', flush=True)
            sys.exit(1)


if __name__ == '__main__':
    main()
