import json
import os
import glob
from collections import Counter

scan_dir = 'scan-tasks-since-1105-1525'
dirs = sorted(glob.glob(os.path.join(scan_dir, '*')))

print(f"=== Comprehensive Analysis of Scan 1105-1525 ===")

for d in dirs:
    if not os.path.isdir(d):
        continue
    pname = os.path.basename(d)
    cp_path = os.path.join(d, 'agent_checkpoints.json')
    if not os.path.exists(cp_path):
        continue
        
    print(f"\n========================================================")
    print(f"Project: {pname}")
    
    with open(cp_path, 'r', encoding='utf-8') as f:
        checkpoints = json.load(f)
        
    chain_results = {}
    recovery_results = {}
    
    for cp in checkpoints:
        phase = cp.get('phase')
        state = cp.get('state_json') or {}
        if isinstance(state, str):
            try: state = json.loads(state)
            except: state = {}
            
        if phase == 'business_chain_audit':
            res = state.get('result') or {}
            job_id = res.get('job_id')
            if job_id:
                chain_results[job_id] = res
                
        if phase == 'evidence_recovery':
            trace = state.get('trace') or {}
            cid = state.get('finding_id') or cp.get('iteration')
            if trace:
                recovery_results[cid] = trace

    print(f"Total Business Chains: {len(chain_results)}")
    completed_chains = [c for c in chain_results.values() if c.get('status') == 'completed']
    incomplete_chains = [c for c in chain_results.values() if c.get('status') == 'incomplete']
    print(f"  Completed: {len(completed_chains)} ({len(completed_chains)/max(1, len(chain_results))*100:.1f}%)")
    print(f"  Incomplete: {len(incomplete_chains)} ({len(incomplete_chains)/max(1, len(chain_results))*100:.1f}%)")
    
    if incomplete_chains:
        stop_reasons = Counter(c.get('stop_reason') for c in incomplete_chains)
        print(f"  Stop Reasons: {dict(stop_reasons)}")
        
        gaps_counter = Counter()
        for c in incomplete_chains:
            for g in c.get('gaps', []):
                gaps_counter[g] += 1
        print("  Top Gaps in Incomplete Chains:")
        for g, cnt in gaps_counter.most_common(10):
            print(f"    - {g}: {cnt}")
            
        # Inspect token budget or round limit chains
        print("\n  Sample Incomplete Chains Detail:")
        for c in incomplete_chains[:5]:
            entry = c.get('entry') or {}
            print(f"    * JobID: {c.get('job_id')} | Entry: {entry.get('name')} ({entry.get('file_path')})")
            print(f"      Calls: {c.get('calls')} | ProviderCalls: {c.get('provider_calls')} | Tokens: {c.get('reserved_tokens')}")
            print(f"      Stop Reason: {c.get('stop_reason')} | Gaps: {c.get('gaps')}")

    print(f"\nEvidence Recovery Candidates: {len(recovery_results)}")
    rec_outcomes = Counter()
    for cid, trace in recovery_results.items():
        outcome = trace.get('outcome')
        if not outcome and trace.get('steps'):
            outcome = trace['steps'][-1].get('outcome', 'unknown')
        rec_outcomes[outcome or 'unknown'] += 1
    print(f"  Recovery Outcomes: {dict(rec_outcomes)}")
    
    # Analyze unclosed recovery traces
    unclosed = [t for t in recovery_results.values() if (t.get('outcome') or (t.get('steps') and t['steps'][-1].get('outcome'))) not in ('closed', 'completed')]
    if unclosed:
        print(f"  Unclosed Candidates: {len(unclosed)}")
        unclosed_steps = Counter(len(t.get('steps', [])) for t in unclosed)
        print(f"  Steps taken distribution: {dict(unclosed_steps)}")
        unclosed_targets = Counter()
        for t in unclosed:
            for s in t.get('steps', []):
                for req in (s.get('requests') or []):
                    tgt_path = req.get('file_path') or ''
                    unclosed_targets[req.get('kind', '') + ':' + os.path.basename(tgt_path)] += 1
        print("  Top requested targets in unclosed recoveries:")
        for tgt, cnt in unclosed_targets.most_common(8):
            print(f"    - {tgt}: {cnt}")
