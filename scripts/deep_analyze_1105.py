import json
import os
import glob
from collections import Counter

scan_dir = 'scan-tasks-since-1105-1525'
dirs = sorted(glob.glob(os.path.join(scan_dir, '*')))

def analyze_checkpoints(pdir):
    cp_path = os.path.join(pdir, 'agent_checkpoints.json')
    if not os.path.exists(cp_path):
        return
    print(f"\n==================================================")
    print(f"Deep Checkpoint Analysis: {os.path.basename(pdir)}")
    
    chain_incomplete = []
    recovery_incomplete = []
    truncation_count = 0
    fallback_count = 0
    
    with open(cp_path, 'r', encoding='utf-8') as f:
        checkpoints = json.load(f)
        
    print(f"Total checkpoints: {len(checkpoints)}")
    phase_counter = Counter(cp.get('phase') for cp in checkpoints)
    print("Phase distribution:", phase_counter.most_common(10))
    
    for cp in checkpoints:
        phase = cp.get('phase')
        data = cp.get('data') or {}
        if isinstance(data, str):
            try:
                data = json.loads(data)
            except:
                data = {}
        
        # Check business chain audits
        if phase == 'business_chain_audit':
            status = data.get('status')
            if status == 'incomplete':
                chain_incomplete.append(data)
                
        # Check evidence recovery
        if phase == 'evidence_recovery':
            trace = data.get('trace') or {}
            outcome = trace.get('outcome')
            if outcome and outcome != 'closed' and outcome != 'completed':
                recovery_incomplete.append(data)
                
        # Check completions / truncations
        if 'output_truncated' in str(data) or 'truncated' in str(data):
            pass

    print(f"Incomplete business chains: {len(chain_incomplete)}")
    if chain_incomplete:
        stop_reasons = Counter(c.get('stop_reason') for c in chain_incomplete)
        print("  Chain stop reasons:", stop_reasons)
        gap_counter = Counter()
        for c in chain_incomplete:
            for g in c.get('gaps', []):
                gap_counter[g] += 1
        print("  Top gaps:", gap_counter.most_common(8))
        
        # Spot check that single chain with token budget if any
        budget_chains = [c for c in chain_incomplete if 'budget' in (c.get('stop_reason') or '')]
        if budget_chains:
            print(f"  Chains with budget stop reason ({len(budget_chains)}):")
            for bc in budget_chains:
                print(f"    - JobID: {bc.get('job_id')} Entry: {bc.get('entry', {}).get('name')} File: {bc.get('entry', {}).get('file_path')} Calls: {bc.get('calls')} Tokens: {bc.get('reserved_tokens')}")

    print(f"Incomplete candidate recoveries: {len(recovery_incomplete)}")
    if recovery_incomplete:
        rec_reasons = Counter()
        for r in recovery_incomplete:
            trace = r.get('trace') or {}
            rec_reasons[trace.get('outcome')] += 1
        print("  Recovery outcomes:", rec_reasons)

for d in dirs:
    if os.path.isdir(d):
        analyze_checkpoints(d)
