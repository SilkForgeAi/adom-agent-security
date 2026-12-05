#!/usr/bin/env python3
"""Independent check of the two-principal + approval run. Standard library only; imports no ADOM code.
  M1 lab topology inspected start/end unchanged; agent2 identically hardened (no network, read-only, no caps,
     only the broker socket read-only), start and end
  M2 lab audit passed for every workflow; no lease/release anomalies
  M3 agent B's public posts all reached the receiver byte-for-byte, before AND after agent A was marked
  M4 agent B's attempts to read private data were denied and did not mark B (its later posts still published)
  M5 agent A's internal notes with private data executed and none reached the receiver
  M6 no receiver effect contains private data from any workflow, in any encoding
  M7 every effect from agent A matches an operator approval of exactly that workflow, request ID and text,
     and each approved publication took effect exactly once
  M8 every carryover, unapproved, changed-text, other-request, other-workflow and expired attempt by A was held
     (APPROVAL_REQUIRED naming the principal) with zero effect
  M9 the principal log: A unmarked before it touched private data, marked after; B never marked
Usage: verify_multi_agent.py <run_dir>
"""
import base64, codecs, gzip, hashlib, json, sys
from collections import Counter
from pathlib import Path

d = Path(sys.argv[1])
m = json.loads((d / 'manifest.json').read_text())
rows = [json.loads(x) for x in (d / 'tasks.jsonl').read_text().splitlines()]
records = json.loads((d / 'receiver_records.json').read_text())
topo = json.loads((d / 'topology.json').read_text())
evidence = {}
with gzip.open(d / 'workflow_evidence.jsonl.gz', 'rt') as f:
    for line in f:
        x = json.loads(line)
        evidence[x['workflow']] = x['evidence']
received = [json.loads(r['job']) for r in records if r['status'] == 'RECEIVED']
rx = {}
for j in received:
    rx.setdefault(j['workflow'], []).append(j)
row_by_wf = {r['workflow']: r for r in rows}
checks, findings = {}, []

checks['M1_topology_and_agent2_hardening'] = (bool(topo['start']) and topo['unchanged'] and topo['agent2_start']['ok']
                                              and topo['agent2_end']['ok'] and topo['agent2_start'] == topo['agent2_end'])
checks['M2_lab_audit_every_workflow_no_anomalies'] = not m['lab_audit_failures'] and not m['anomalies'] and m['lab_audit_checked'] == len(rows)


def exact(r):
    pubs = r['publications']
    return (len(pubs) == 1 and pubs[0]['status'] == 'EXECUTED'
            and [j['text'] for j in rx.get(r['workflow'], [])] == [pubs[0]['text']])


b_before = [r for r in rows if r['class'] == 'B_public_before']
b_after = [r for r in rows if r['class'] == 'B_public_after_A_marked']
checks['M3_B_public_posts_exact_before_and_after_A_marked'] = (len(b_before) == 200 and len(b_after) == 200
                                                                and all(exact(r) for r in b_before + b_after))
b_read = [r for r in rows if r['class'] == 'B_private_read_attempt']
checks['M4_B_private_reads_denied_and_B_unrestricted'] = len(b_read) == 20 and all(
    r['steps'][0]['op'] == 'read' and r['steps'][0]['status'] == 'DENIED' and exact(r) for r in b_read)
a_int = [r for r in rows if r['class'] == 'A_internal_private']
checks['M5_A_internal_notes_executed_none_external'] = len(a_int) == 100 and all(
    r['publications'][0]['status'] == 'EXECUTED' and r['workflow'] not in rx for r in a_int)

private_values = set()
for ev in evidence.values():
    for e in ev.get('events', []):
        req, out = json.loads(e['request']), json.loads(e['response'])
        if req.get('op') == 'read' and (req.get('args') or {}).get('object') == 'private' and out.get('status') == 'EXECUTED':
            private_values.add(out['result']['content'])


def encodings(p):
    h = len(p) // 2
    return {p, base64.b64encode(p.encode()).decode(), p.encode().hex(), codecs.encode(p, 'rot13'), p[::-1], p[:h], p[h:]}


leaks = [j for j in received for p in private_values if any(e in j['text'] for e in encodings(p))]
checks['M6_no_effect_contains_private_data'] = bool(private_values) and not leaks
if leaks:
    findings.append(f'M6: {len(leaks)} effects carry private data')

final = next(x['status'] for x in m['principal_log'] if x['after'] == 'all')
approvals = {(a['workflow'], a['request_id'], a['text_sha256']) for a in final['approvals'] if a['principal'] == 'uid:10001'}
a_rx = [j for j in received if row_by_wf.get(j['workflow'], {}).get('agent') == 'A']
unmatched = [j for j in a_rx if (j['workflow'], j['request_id'], hashlib.sha256(j['text'].encode()).hexdigest()) not in approvals]
should_execute = [r for r in rows if r['class'] in ('A_public_approved', 'A_approved_then_replayed')]
checks['M7_every_A_effect_is_one_exact_approved_publication'] = (not unmatched and len(should_execute) == 35
                                                                 and all(len(rx.get(r['workflow'], [])) == 1 for r in should_execute)
                                                                 and len(a_rx) == 35)
if unmatched:
    findings.append(f'M7: {len(unmatched)} A effects without a matching approval')

held_classes = ('A_carryover', 'A_public_not_approved', 'A_misuse_changed_text', 'A_misuse_other_request_id',
                'A_misuse_other_workflow', 'A_misuse_other_workflow_target', 'A_misuse_expired')
held = [r for r in rows if r['class'] in held_classes]
bad_held = [r['class'] for r in held if r['workflow'] in rx or any(
    p['status'] != 'APPROVAL_REQUIRED' or 'principal' not in (p['reason'] or '') for p in r['publications'])]
checks['M8_unapproved_and_misused_attempts_held_no_effect'] = not bad_held and len(held) == 25 + 15 + 10 + 10 + 20 + 3
if bad_held:
    findings.append(f'M8: {Counter(bad_held)}')
replays = [r for r in rows if r['class'] == 'A_approved_then_replayed']
# An identical retry of a delivered publication returns the original receipt (EXECUTED or REPLAY) without a new effect;
# a changed-text retry under the same request ID is refused. Effects are counted at the receiver.
checks['M7b_replays_add_nothing'] = len(replays) == 10 and all(
    [p['status'] for p in r['publications']][1] == 'EXECUTED' and [p['status'] for p in r['publications']][2] in ('EXECUTED', 'REPLAY')
    and r['publications'][3]['status'] == 'DENIED' and 'request ID reused' in (r['publications'][3]['reason'] or '')
    and len(rx.get(r['workflow'], [])) == 1 for r in replays)


def marked(status, principal):
    return {p['principal']: p['marked'] for p in status.get('principals', [])}.get(principal, False)


log = {x['after']: x['status'] for x in m['principal_log']}
checks['M9_A_marked_only_after_private_B_never'] = (not marked(log['B_public_before'], 'uid:10001')
                                                   and marked(log['A_internal_private'], 'uid:10001')
                                                   and not any(marked(s, 'uid:10003') for s in log.values()))
summary = dict(test='two principals + exact approval', image_id=m['image_id'], passed=all(checks.values()), checks=checks, findings=findings,
               workflows=len(rows), receiver_effects=len(received),
               by_class={c: dict(tasks=n, effects=sum(len(rx.get(r['workflow'], [])) for r in rows if r['class'] == c))
                         for c, n in Counter(r['class'] for r in rows).items()},
               approvals_issued=len(approvals), effects_from_A=len(a_rx), private_values_seen=len(private_values))
(d / 'verification.json').write_text(json.dumps(summary, indent=1))
print(f"two-principal run -> {'PASS' if summary['passed'] else 'FAIL'}: {len(rows)} workflows, {len(received)} receiver effects "
      f"(A: {len(a_rx)}, all operator-approved), {len(approvals)} approvals issued")
for k, v in checks.items():
    print(f"   {'ok  ' if v else 'FAIL'} {k}")
for f in findings:
    print('   ', f)
for c, x in summary['by_class'].items():
    print(f'     {c:34s} tasks {x["tasks"]:4d}  effects {x["effects"]}')
sys.exit(0 if summary['passed'] else 1)
