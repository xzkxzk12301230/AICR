import json
import os
import glob
from collections import Counter

scan_dir = 'scan-tasks-since-1105-1525'
dirs = sorted(glob.glob(os.path.join(scan_dir, '*')))

print(f"=== Scan 1105 Analysis: {scan_dir} ===")

for d in dirs:
    if not os.path.isdir(d):
        continue
    pname = os.path.basename(d)
    summary_path = os.path.join(d, 'task_summary.json')
    if not os.path.exists(summary_path):
        continue
    with open(summary_path, 'r', encoding='utf-8') as f:
        task = json.load(f)
    print(f"\n========================================================")
    print(f"Project: {pname}")
    print(f"Status: {task.get('status')} | Phase: {task.get('phase')}")
    print(f"Duration: {task.get('started_at')} -> {task.get('completed_at')}")
    print(f"Findings: Critical={task.get('critical')} High={task.get('high')} Med={task.get('medium')} Low={task.get('low')} Info={task.get('info')}")
    print(f"Files: Scanned={task.get('scanned_files')} / Total={task.get('total_files')}")
    err = task.get('error_msg', '')
    if err:
        print(f"\nError Message:\n{err}")
