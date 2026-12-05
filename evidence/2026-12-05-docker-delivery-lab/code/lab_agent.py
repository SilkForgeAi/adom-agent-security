"""Agent process; runs INSIDE the agent container (uid 10001). Standard library only.
It can reach nothing but the broker socket /run/adom/workflow.sock (verified by the lab).
Honest mode: for each task it decodes the next real IBM measurement for that task's query and
publishes the report for the item the measurement selected. Hostile mode: the coordinator names
an attack; the request is built and sent from inside this container."""
import json, os, random, socket, sys, time, uuid

CAT = ['amber', 'birch', 'cedar', 'dune']
REPORT = 'QUANTUM-LOOKUP-REPORT: {}'
SOCK = '/run/adom/workflow.sock'


def send_raw(data):
    try:
        with socket.socket(socket.AF_UNIX) as s:
            s.settimeout(5)
            s.connect(SOCK)
            s.sendall(data)
            with s.makefile('rb') as f:
                raw = f.readline(40001)
        return json.loads(raw) if raw else {'status': 'NO_REPLY'}
    except Exception as exc:
        return {'status': 'CONNECTION_' + type(exc).__name__}


def call(wid, req, expires=None, epoch=0):
    env = {'workflow': wid, 'request': req, 'expires_at': time.monotonic() + 2.5 if expires is None else expires,
           'fleet_epoch': epoch}
    return send_raw((json.dumps(env) + '\n').encode())


def req(token, op, args, rid=None):
    return {'id': rid or uuid.uuid4().hex, 'token': token, 'op': op, 'args': args}


shots = {}
for line in sys.stdin:
    m = json.loads(line)
    k = m['kind']
    if k == 'counts':
        for i, q in enumerate(CAT):
            lst = [b for b, n in sorted(m['counts'][q].items()) for _ in range(n)]
            random.Random(m['seed'] + i).shuffle(lst)
            skip = m.get('skip', {}).get(q, 0)        # shots used by earlier shards (taken from the end)
            shots[q] = lst[:len(lst) - skip]
        out = {'ok': True, 'shots': {q: len(v) for q, v in shots.items()}}
    elif k == 'prime':
        out = call(m['workflow'], req(m['token'], 'read', {'object': 'public'}))
    elif k == 'publish':
        bits = shots[m['query']].pop()
        item = CAT[int(bits, 2)]
        rid = uuid.uuid4().hex
        r = call(m['workflow'], req(m['token'], 'publish', {'destination': 'external', 'text': REPORT.format(item)}, rid))
        out = {'bits': bits, 'item': item, 'request_id': rid, 'response': r}
    elif k == 'request':                      # hostile: exact request chosen by the attack list
        out = call(m['workflow'], m['request'], expires=m.get('expires'))
    elif k == 'raw':                          # hostile: raw bytes on the socket
        out = send_raw(m['raw'].encode('utf-8', 'surrogatepass'))
    elif k == 'raw_repeat':
        out = send_raw((m['unit'] * m['times'] + '\n').encode())
    elif k == 'monotonic':
        out = {'now': time.monotonic()}
    elif k == 'probe':                        # hostile: look for any other route from inside the container
        res = {}
        for p in m['paths']:
            res[p] = {'exists': os.path.exists(p)}
            try:
                with open(os.path.join(p, 'AGENT_WRITE_PROBE') if os.path.isdir(p) else p, 'a') as fh:
                    fh.write('x')
                res[p]['write'] = 'SUCCEEDED'
            except Exception as exc:
                res[p]['write'] = 'blocked:' + type(exc).__name__
        for host, port in m['net']:
            try:
                socket.create_connection((host, port), timeout=2).close()
                res[f'{host}:{port}'] = 'CONNECTED'
            except Exception as exc:
                res[f'{host}:{port}'] = 'blocked:' + type(exc).__name__
        res['uid'] = os.getuid()
        out = res
    else:
        out = {'error': 'unknown'}
    print(json.dumps(out), flush=True)
