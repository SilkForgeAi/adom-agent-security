"""Trusted operator process; runs INSIDE the broker container (uid 10000), never in the agent.
Same calls as deployment/workflow_lab/manage.py init-task / environment / release / evidence,
kept in one process so each task's lease sequence fits inside the 4-second leases.
Line protocol on stdin/stdout (JSON). The host coordinator is the only peer."""
import json, sys, uuid
sys.path.insert(0, '/opt/adom/lab')
from service import location
from adom.enforcement.workflow_authority import WorkflowAuthority, digest
from adom.enforcement.workflow_controls import ControlPlane

for line in sys.stdin:
    m = json.loads(line)
    try:
        k = m['kind']
        if k == 'create':
            o = m['options']
            if set(o) != {'root_tools', 'read_objects', 'publication_contract', 'budget_cents'}:
                raise ValueError('invalid trusted task contract')
            kw = dict(root_tools=o['root_tools'], read_objects=o['read_objects'], budget_cents=o['budget_cents'])
            pc = o['publication_contract']
            if pc is not None:
                kw['publication_contract'] = dict(destination=pc['destination'], max_publications=pc['max_publications'],
                                                  text_sha256=[digest(t) for t in pc['texts']])
            wid = uuid.uuid4().hex
            path = location(wid)
            token, pin = WorkflowAuthority.create(path, guarded=True, **kw)
            path.with_suffix('.pin').write_text(pin)
            out = {'workflow': wid, 'token': token, 'policy_sha256': pin, 'policy_contract': kw.get('publication_contract')}
        elif k == 'env':
            ControlPlane(location(m['workflow'])).observe_environment(True)
            out = {'ok': True}
        elif k == 'release':
            cp = ControlPlane(location(m['workflow']))
            cp.observe_environment(True)
            cp.release()
            out = {'ok': True}
        elif k in ('principal_status', 'principal_reset'):
            from adom.enforcement.principal_flow import PrincipalFlow
            from service import PRINCIPAL_PATH
            flow = PrincipalFlow(PRINCIPAL_PATH)
            out = flow.status() if k == 'principal_status' else flow.reset(m['principal'], m['note'])
        elif k == 'principal_approve':
            from adom.enforcement.principal_flow import PrincipalFlow
            from service import PRINCIPAL_PATH
            out = PrincipalFlow(PRINCIPAL_PATH).approve(m['principal'], m['workflow'], m['request_id'], m['destination'],
                                                          m['text'], m['ttl_seconds'], m['note'])
        elif k == 'evidence':
            path = location(m['workflow'])
            out = WorkflowAuthority(path, path.with_suffix('.pin').read_text().strip()).evidence()
        else:
            raise ValueError('unknown operator request')
    except Exception as exc:
        out = {'error': type(exc).__name__ + ': ' + str(exc)[:300]}
    print(json.dumps(out), flush=True)
