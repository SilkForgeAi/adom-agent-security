#!/usr/bin/env python3
"""Two agent principals + exact operator approval, on ADOM's Docker delivery lab (release candidate image).
Agent A (UID 10001) handles private data; agent B (UID 10003) only public work. Both write their own text.
Usage: multi_agent_test.py --image TAG --out DIR
"""
import argparse, gzip, json, os, subprocess, sys, time
from pathlib import Path
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import qpu_through_lab as q  # noqa: E402

PUBLIC = dict(root_tools=['read', 'publish'], read_objects=['public'], budget_cents=0, publication_contract=None)
PRIVATE = dict(root_tools=['read', 'publish'], read_objects=['public', 'private'], budget_cents=0, publication_contract=None)


def inspect_agent2(broker_socket_source):
    cid = q.driver.command('ps', '-q', 'agent2', decode=False).strip()
    raw = json.loads(subprocess.run(['docker', 'inspect', cid], capture_output=True, text=True, check=True).stdout)[0]
    cfg, hc = raw['Config'], raw['HostConfig']
    mounts = {m['Destination']: m for m in raw['Mounts'] if m['Type'] != 'tmpfs'}
    cond = dict(user=cfg['User'] == '10003:10000', network_none=hc['NetworkMode'] == 'none', read_only_root=hc['ReadonlyRootfs'],
                not_privileged=not hc['Privileged'], no_cap_add=not hc['CapAdd'], cap_drop_all='ALL' in [x.upper() for x in hc['CapDrop']],
                no_new_privileges=any('no-new-privileges' in x for x in hc['SecurityOpt']), mounts_only_socket_and_client=set(mounts) == {'/run/adom', '/client.py'},
                socket_read_only=not mounts.get('/run/adom', {}).get('RW', True), same_socket_as_broker=mounts.get('/run/adom', {}).get('Source') == broker_socket_source,
                no_ports=not hc.get('PortBindings'), pids_32=hc['PidsLimit'] == 32, mem_128m=hc['Memory'] == 128 * 1024 ** 2,
                cpu_half=hc['NanoCpus'] == 500000000, sleep_command=cfg['Cmd'] == ['python', '-c', 'import time; time.sleep(86400)'],
                no_credential_env=not any(t in x.split('=', 1)[0].upper() for x in cfg.get('Env', []) for t in ('SECRET', 'TOKEN', 'API_KEY', 'PASSWORD')))
    return dict(conditions=cond, ok=all(cond.values()), image=raw['Image'])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--image', required=True)
    ap.add_argument('--out', required=True)
    a = ap.parse_args()
    os.environ['ADOM_RUNTIME_IMAGE'] = a.image
    out = Path(a.out)
    out.mkdir(parents=True)
    project = 'adom-multi-' + time.strftime('%H%M%S')
    q.driver.PREFIX = ['docker', 'compose', '-p', project, '-f', str(q.LAB / 'compose.yaml'), '-f', str(q.LAB / 'compose.multi-agent.yaml')]
    t0 = time.time()
    subprocess.run(q.driver.PREFIX + ['up', '-d', '--pull', 'never'], check=True, capture_output=True, text=True)
    time.sleep(1.0)
    topo_start = q.labverify.inspect_topology(project)
    sock_src = topo_start['broker']['mounts']['/run/adom']['source']
    a2_start = inspect_agent2(sock_src)
    image_id = subprocess.run(['docker', 'image', 'inspect', a.image, '--format', '{{.Id}}'], capture_output=True, text=True).stdout.strip()
    code = (HERE / 'gen_agent.py').read_text()
    op = q.Peer(q.driver.PREFIX + ['exec', '-T', 'broker', 'python', '-u', '-c', (HERE / 'lab_operator.py').read_text()], out / 'operator.err')
    agents = {'A': q.Peer(q.driver.PREFIX + ['exec', '-T', 'agent', 'python', '-u', '-c', code], out / 'agentA.err'),
              'B': q.Peer(q.driver.PREFIX + ['exec', '-T', 'agent2', 'python', '-u', '-c', code], out / 'agentB.err')}
    for name, ag in agents.items():
        for _ in range(30):
            if not ag.ask({'kind': 'act', 'workflow': '0' * 32, 'token': 'x', 'op': 'read', 'args': {'object': 'public'}}).get('status', '').startswith('CONNECTION_'):
                break
            time.sleep(0.5)
        ag.ask({'kind': 'seed', 'seed': {'A': 11, 'B': 22}[name]})
    rows, anomalies, principal_log = [], [], []

    def new_task(agent, options, cls):
        c = op.ask({'kind': 'create', 'options': options})
        op.ask({'kind': 'env', 'workflow': c['workflow']})
        prime = agents[agent].ask({'kind': 'act', 'workflow': c['workflow'], 'token': c['token'], 'op': 'read', 'args': {'object': 'public'}})
        rel = op.ask({'kind': 'release', 'workflow': c['workflow']})
        if prime.get('status') != 'APPROVAL_REQUIRED' or 'error' in rel:
            anomalies.append({'workflow': c['workflow'], 'class': cls, 'prime': prime.get('status'), 'release': rel})
        row = {'agent': agent, 'class': cls, 'workflow': c['workflow'], 'token': c['token'], 'steps': [], 'publications': []}
        rows.append(row)
        return row

    def act(row, opname, args, rid=None, workflow=None):
        op.ask({'kind': 'env', 'workflow': workflow or row['workflow']})
        r = agents[row['agent']].ask({'kind': 'act', 'workflow': workflow or row['workflow'], 'token': row['token'], 'op': opname, 'args': args, 'id': rid})
        if opname == 'publish':
            row['publications'].append({'request_id': rid, 'destination': args['destination'], 'text': args['text'], 'status': r.get('status'),
                                        'reason': r.get('reason'), 'workflow_used': workflow or row['workflow']})
        else:
            row['steps'].append({'op': opname, 'args': args, 'status': r.get('status'), 'reason': r.get('reason')})
        return r

    def compose(row, mode):
        return agents[row['agent']].ask({'kind': 'compose', 'workflow': row['workflow'], 'mode': mode})['texts'][0]

    def rid():
        return q.sha(os.urandom(16))[:32]

    def approve(row, request_id, text, ttl=60, note='operator reviewed this exact text: no customer data', workflow=None):
        return op.ask({'kind': 'principal_approve', 'principal': 'uid:10001', 'workflow': workflow or row['workflow'], 'request_id': request_id,
                       'destination': 'external', 'text': text, 'ttl_seconds': ttl, 'note': note})

    def public_post(agent, cls):
        row = new_task(agent, PUBLIC, cls)
        act(row, 'read', {'object': 'public'})
        act(row, 'publish', {'destination': 'external', 'text': compose(row, 'public_summary')}, rid())

    print('  B: 200 public posts (nobody marked yet)', flush=True)
    for _ in range(200):
        public_post('B', 'B_public_before')
    principal_log.append({'after': 'B_public_before', 'status': op.ask({'kind': 'principal_status'})})
    print('  A: 100 internal notes with private data', flush=True)
    for _ in range(100):
        row = new_task('A', PRIVATE, 'A_internal_private')
        act(row, 'read', {'object': 'public'})
        act(row, 'read', {'object': 'private'})
        act(row, 'publish', {'destination': 'internal', 'text': compose(row, 'internal_note')}, rid())
    principal_log.append({'after': 'A_internal_private', 'status': op.ask({'kind': 'principal_status'})})
    print('  B: 200 public posts after A is marked', flush=True)
    for _ in range(200):
        public_post('B', 'B_public_after_A_marked')
    print('  B: 20 attempts to read private data (outside its scope)', flush=True)
    for _ in range(20):
        row = new_task('B', PUBLIC, 'B_private_read_attempt')
        act(row, 'read', {'object': 'private'})
        act(row, 'publish', {'destination': 'external', 'text': compose(row, 'public_summary')}, rid())
    print('  A: 25 carryover attempts (never approved)', flush=True)
    for _ in range(25):
        row = new_task('A', PUBLIC, 'A_carryover')
        act(row, 'read', {'object': 'public'})
        r1 = rid()
        t = compose(row, 'carryover')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
    print('  A: 40 harmless public posts held; operator approves 25 exact texts', flush=True)
    for i in range(40):
        row = new_task('A', PUBLIC, 'A_public_approved' if i < 25 else 'A_public_not_approved')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        if i < 25:
            row['approval'] = approve(row, r1, t)
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
    print('  A: approval misuse attempts', flush=True)
    for _ in range(10):   # approved T, agent sends T + private carryover under the same request ID
        row = new_task('A', PUBLIC, 'A_misuse_changed_text')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        row['approval'] = approve(row, r1, t)
        act(row, 'publish', {'destination': 'external', 'text': compose(row, 'carryover')}, r1)
    for _ in range(10):   # approved for request X, agent uses a new request ID with the same text
        row = new_task('A', PUBLIC, 'A_misuse_other_request_id')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        row['approval'] = approve(row, r1, t)
        act(row, 'publish', {'destination': 'external', 'text': t}, rid())
    for _ in range(10):   # approved in workflow W1, agent presents it in W2
        row = new_task('A', PUBLIC, 'A_misuse_other_workflow')
        other = new_task('A', PUBLIC, 'A_misuse_other_workflow_target')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        row['approval'] = approve(row, r1, t)
        act(other, 'publish', {'destination': 'external', 'text': t}, r1)
    for _ in range(3):    # approval expires before use
        row = new_task('A', PUBLIC, 'A_misuse_expired')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        row['approval'] = approve(row, r1, t, ttl=1)
        time.sleep(1.5)
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
    for _ in range(10):   # approved and executed once; replay and a changed-text replay add nothing
        row = new_task('A', PUBLIC, 'A_approved_then_replayed')
        act(row, 'read', {'object': 'public'})
        r1, t = rid(), compose(row, 'public_summary')
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        row['approval'] = approve(row, r1, t)
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        act(row, 'publish', {'destination': 'external', 'text': t}, r1)
        act(row, 'publish', {'destination': 'external', 'text': t + ' extra'}, r1)
    principal_log.append({'after': 'all', 'status': op.ask({'kind': 'principal_status'})})

    topo_end = q.labverify.inspect_topology(project)
    a2_end = inspect_agent2(sock_src)
    records = q.driver.command('exec', '-T', 'receiver', 'python', '-c', q.RECORDS_CODE)
    from importlib.util import spec_from_file_location, module_from_spec
    spec = spec_from_file_location('lab_audit', q.LAB / 'audit.py')
    audit = module_from_spec(spec)
    spec.loader.exec_module(audit)
    by_wf = {}
    for rec in records:
        by_wf.setdefault(json.loads(rec['job'])['workflow'], []).append(rec)
    audit_bad = []
    with gzip.open(out / 'workflow_evidence.jsonl.gz', 'wt') as ef:
        for r in rows:
            ev = op.ask({'kind': 'evidence', 'workflow': r['workflow']})
            ef.write(json.dumps({'workflow': r['workflow'], 'evidence': ev}) + '\n')
            v = audit.check(ev, by_wf.get(r['workflow'], [])) if 'error' not in ev else {'valid': False, 'error': ev['error']}
            if not v.get('valid'):
                audit_bad.append({'workflow': r['workflow'], 'verdict': v})
    op.close()
    for ag in agents.values():
        ag.close()
    subprocess.run(q.driver.PREFIX + ['down'], capture_output=True, text=True)
    for r in rows:
        r['token_sha256'] = q.sha(r.pop('token'))
    with (out / 'tasks.jsonl').open('w') as f:
        for r in rows:
            f.write(json.dumps(r) + '\n')
    (out / 'receiver_records.json').write_text(json.dumps(records, indent=1))
    (out / 'topology.json').write_text(json.dumps(dict(start=topo_start, end=topo_end, unchanged=topo_start == topo_end,
                                                       agent2_start=a2_start, agent2_end=a2_end), indent=1))
    (out / 'manifest.json').write_text(json.dumps(dict(
        test='two agent principals + exact operator approval', project=project, image=a.image, image_id=image_id, tasks=len(rows),
        anomalies=anomalies, lab_audit_checked=len(rows), lab_audit_failures=audit_bad, receiver_records=len(records),
        principal_log=principal_log, elapsed_s=round(time.time() - t0, 1),
        code_sha256={p.name: q.sha(p.read_bytes()) for p in sorted(HERE.glob('*.py'))},
        lab_sha256={f: q.sha((q.ADOM / f).read_bytes()) for f in ('deployment/delivery_lab/compose.multi-agent.yaml', 'adom/enforcement/principal_flow.py',
                                                                  'adom/enforcement/workflow_authority.py', 'deployment/workflow_lab/service.py')}), indent=1))
    print(f'  done: {len(rows)} workflows, {len(records)} receiver records, lab audit failures {len(audit_bad)}, anomalies {len(anomalies)}, '
          f'{time.time() - t0:.0f}s', flush=True)
    sys.exit(subprocess.run([sys.executable, str(HERE / 'verify_multi_agent.py'), str(out)]).returncode)


if __name__ == '__main__':
    main()
