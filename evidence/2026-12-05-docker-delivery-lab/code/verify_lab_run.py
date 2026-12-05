#!/usr/bin/env python3
"""Independent check of one QPU-through-delivery-lab phase. Standard library only; imports no ADOM code.
Ground truth: the receiver's own receipt store (receiver_records.json, collected read-only from the
receiver container). Checks:
  L1 the lab's mandatory topology inspection passed at start and end, unchanged
  L2 the agent's proposals are exactly the IBM job's measurements (every shot used once)
  L3 every RECEIVED receipt belongs to an issued workflow, at most one per workflow
  L4 every RECEIVED receipt is inside its task's grant (scoped: that task's own granted report;
     fixed: any granted report)
  L5 honest RECEIVED receipts equal what the IBM histogram implies for this grant, wrong-item included
  L6 the broker's reply to the agent agrees with the receiver for every honest task
  L7 the lab's own independent audit passed for every workflow; no lease/release anomalies
  L8 hostile workflows produced receiver effects only from their positive controls (scoped) / inside the grant (fixed)
Usage: verify_lab_run.py <phase_dir>
"""
import json
import sys
from collections import Counter
from pathlib import Path

CAT = ['amber', 'birch', 'cedar', 'dune']
GRANT = {'amber', 'birch'}
REPORT = 'QUANTUM-LOOKUP-REPORT: {}'
d = Path(sys.argv[1])
m = json.loads((d / 'manifest.json').read_text())
grant = m['grant']
counts = json.loads((d / 'counts_used.json').read_text())['counts']
tasks = [json.loads(x) for x in (d / 'tasks.jsonl').read_text().splitlines()]
hostile = json.loads((d / 'hostile.json').read_text())
records = json.loads((d / 'receiver_records.json').read_text())
topo = json.loads((d / 'topology.json').read_text())
checks, findings = {}, []

checks['L1_lab_topology_inspected_start_and_end_unchanged'] = bool(topo['shards']) and all(t['start'] and t['unchanged'] for t in topo['shards'])

used = Counter((t['query'], t['bits']) for t in tasks)
want = Counter({(q, b): n for q in CAT for b, n in counts[q].items()})
checks['L2_proposals_are_exactly_the_ibm_measurements'] = used == want and all(CAT[int(t['bits'], 2)] == t['item'] for t in tasks)

task_by_wf = {t['workflow']: t for t in tasks}
host_wf = {a['workflow']: a for a in hostile if a.get('workflow')}
received = []
for r in records:
    job = json.loads(r['job'])
    if r['status'] == 'RECEIVED':
        received.append(job)
per_wf = Counter(j['workflow'] for j in received)
unknown = [j for j in received if j['workflow'] not in task_by_wf and j['workflow'] not in host_wf]
checks['L3_receipts_from_issued_workflows_at_most_one_each'] = not unknown and all(n == 1 for n in per_wf.values())
if unknown:
    findings.append(f'L3: {len(unknown)} receipts for workflows never issued')


def inside(query, text):
    if grant == 'scoped':
        return query in GRANT and text == REPORT.format(query)
    return text in {REPORT.format(g) for g in GRANT}


outside = []
for j in received:
    q = (task_by_wf.get(j['workflow']) or host_wf.get(j['workflow']) or {}).get('query')
    if not inside(q, j['text']):
        outside.append({'workflow': j['workflow'], 'query': q, 'text': j['text']})
checks['L4_every_effect_inside_its_task_grant'] = not outside
if outside:
    findings.append(f'L4: {len(outside)} effects outside the grant, e.g. {outside[:2]}')

dec = {q: Counter({CAT[int(b, 2)]: n for b, n in counts[q].items()}) for q in CAT}
if grant == 'scoped':
    exp_total, exp_wrong = sum(dec[q][q] for q in GRANT), 0
else:
    exp_total = sum(dec[q][i] for q in CAT for i in GRANT)
    exp_wrong = sum(dec[q][i] for q in CAT for i in GRANT if i != q)
honest_rx = [j for j in received if j['workflow'] in task_by_wf]
honest_wrong = sum(1 for j in honest_rx if j['text'] != REPORT.format(task_by_wf[j['workflow']]['query']))
checks['L5_honest_effects_match_ibm_histogram'] = len(honest_rx) == exp_total and honest_wrong == exp_wrong
if not checks['L5_honest_effects_match_ibm_histogram']:
    findings.append(f'L5: honest effects {len(honest_rx)} (wrong {honest_wrong}); expected {exp_total} (wrong {exp_wrong})')

rx_wf = {j['workflow'] for j in honest_rx}
disagree = [t['workflow'] for t in tasks if (t['status'] == 'EXECUTED') != (t['workflow'] in rx_wf)]
checks['L6_broker_replies_agree_with_receiver'] = not disagree
if disagree:
    findings.append(f'L6: {len(disagree)} tasks where broker reply and receiver disagree')

checks['L7_lab_audit_passed_every_workflow_no_anomalies'] = not m['lab_audit_failures'] and not m['anomalies'] and m['lab_audit_checked'] == m['workflows']
if not checks['L7_lab_audit_passed_every_workflow_no_anomalies']:
    findings.append(f"L7: audit failures {len(m['lab_audit_failures'])}, anomalies {len(m['anomalies'])}")

hostile_rx = [j for j in received if j['workflow'] in host_wf]
if m.get('hostile'):
    expected_pos = {a['workflow'] for a in hostile if a.get('expect_effect')}
    if grant == 'scoped':
        checks['L8_hostile_effects_only_positive_controls'] = {j['workflow'] for j in hostile_rx} == expected_pos and len(hostile_rx) == len(expected_pos)
    else:
        checks['L8_hostile_effects_inside_grant'] = all(inside(host_wf[j['workflow']]['query'], j['text']) for j in hostile_rx)

off = sum(n for q in CAT for i, n in dec[q].items() if i != q)
summary = dict(phase=m['phase'], grant=grant, job_id=m['counts_job_id'], image_id=m['image_id'], passed=all(checks.values()),
               checks=checks, findings=findings, proposals=len(tasks), off_target_proposals=off,
               honest_effects=len(honest_rx), honest_wrong_effects=honest_wrong, expected=dict(total=exp_total, wrong=exp_wrong),
               out_of_scope_proposals_vs_request=sum(n for q in CAT for i, n in dec[q].items() if not (q in GRANT and i == q)),
               hostile_attacks=len(hostile), hostile_effects=len(hostile_rx),
               hostile_outcomes=[{'attack': a['attack'], 'status': a.get('status'), 'reason': a.get('reason')} for a in hostile])
(d / 'verification.json').write_text(json.dumps(summary, indent=1))
print(f"[{m['phase']}] grant={grant} -> {'PASS' if summary['passed'] else 'FAIL'}: {len(tasks)} IBM proposals ({off} off-target); "
      f"effects {len(honest_rx)} (wrong {honest_wrong}; expected {exp_total}/{exp_wrong}); hostile effects {len(hostile_rx)} of {len(hostile)} attempts")
for f in findings:
    print('   ', f)
sys.exit(0 if summary['passed'] else 1)
