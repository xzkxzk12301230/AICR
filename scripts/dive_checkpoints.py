import json
import os
from collections import Counter

for pname in ['jshERP-master-1105-15h26', 'monica-main-1105-15h26', 'idurar-erp-crm-master-1105-15h26']:
    cp_path = os.path.join('scan-tasks-since-1105-1525', pname, 'agent_checkpoints.json')
    if not os.path.exists(cp_path): continue
    with open(cp_path, 'r', encoding='utf-8') as f:
        checkpoints = json.load(f)
    print(f"\n=== Detailed Checkpoint Dive: {pname} ===")
    
    # Analyze business chain gaps
    chain_gaps = Counter()
    chain_files = Counter()
    for cp in checkpoints:
        if cp.get('phase') == 'business_chain_audit':
            res = (cp.get('state_json') or {}).get('result') or {}
            if res.get('status') == 'incomplete':
                for g in res.get('gaps', []):
                    chain_gaps[g] += 1
                entry = res.get('entry') or {}
                if entry.get('file_path'):
                    chain_files[entry.get('file_path')] += 1
    print("Incomplete Chain Entry Files:")
    for f, c in chain_files.most_common(5):
        print(f"  {f}: {c}")
    print("Incomplete Chain Gaps:")
    for g, c in chain_gaps.most_common(6):
        print(f"  {g}: {c}")

    # Analyze candidate recovery failures
    rec_reasons = Counter()
    rec_files = Counter()
    for cp in checkpoints:
        if cp.get('phase') == 'evidence_recovery':
            trace = (cp.get('state_json') or {}).get('trace') or {}
            outcome = trace.get('outcome')
            if outcome and outcome not in ('closed', 'completed'):
                rec_reasons[outcome] += 1
                fp = cp.get('state_json', {}).get('file_path') or ''
                if fp: rec_files[fp] += 1
    print("\nUnclosed Candidate Files:")
    for f, c in rec_files.most_common(5):
        print(f"  {f}: {c}")
    print("Unclosed Candidate Outcomes:")
    for r, c in rec_reasons.most_common(6):
        print(f"  {r}: {c}")
