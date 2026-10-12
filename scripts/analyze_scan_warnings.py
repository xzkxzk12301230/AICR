"""Read scan exports with bounded memory, including GB-size findings arrays."""
import argparse
import collections
import json
from pathlib import Path


def array_items(path):
    decoder = json.JSONDecoder()
    with path.open(encoding="utf-8-sig") as stream:
        buffer, pos, started, eof = "", 0, False, False
        while True:
            if pos >= len(buffer) and not eof:
                buffer, pos = stream.read(1024 * 1024), 0
                eof = not buffer
            while pos < len(buffer) and buffer[pos].isspace():
                pos += 1
            if pos == len(buffer):
                if eof:
                    raise ValueError(f"Incomplete array: {path}")
                continue
            if not started:
                if buffer[pos] != "[":
                    raise ValueError(f"Expected array: {path}")
                pos += 1
                started = True
                continue
            if buffer[pos] == "]":
                return
            if buffer[pos] == ",":
                pos += 1
                continue
            try:
                value, end = decoder.raw_decode(buffer, pos)
            except json.JSONDecodeError:
                if eof:
                    raise
                if len(buffer) - pos > 64 * 1024 * 1024:
                    raise ValueError(f"Malformed or oversized (>64 MiB) finding: {path}")
                more = stream.read(1024 * 1024)
                buffer, pos = buffer[pos:] + more, 0
                eof = not more
                continue
            yield value
            pos = end


def analyze(directory, limit):
    task = json.loads((directory / "task_summary.json").read_text(encoding="utf-8-sig"))
    states, stops, requests, gaps, versions = (collections.Counter() for _ in range(5))
    examples = collections.defaultdict(list)
    count = 0
    for finding in array_items(directory / "findings.json"):
        count += 1
        status = finding.get("verification_status")
        states[status] += 1
        meta = finding.get("finding_metadata") or {}
        if isinstance(meta, str):
            meta = json.loads(meta)
        trace = meta.get("evidence_recovery") or {}
        if trace.get("version"):
            versions[trace["version"]] += 1
        if status != "needs_review" or not trace.get("blocked"):
            continue
        stop = trace.get("stop_reason", "unknown")
        stops[stop] += 1
        steps = trace.get("steps") or []
        last = steps[-1] if steps else {}
        for req in last.get("requests") or []:
            requests[(req.get("kind", ""), req.get("file_path", ""), req.get("symbol", ""))] += 1
        for gap in last.get("missing") or []:
            gaps[gap] += 1
        if len(examples[stop]) < 3:
            examples[stop].append({
                "id": finding.get("id"), "title": finding.get("title"),
                "path": finding.get("file_path"), "line": finding.get("line_number"),
                "reason": (finding.get("verification_reason") or "")[:800],
                "last_step": last,
            })
    return {
        "project": directory.name, "task": task.get("id"), "status": task.get("status"),
        "findings": count, "states": dict(states), "versions": dict(versions),
        "blocked": dict(stops), "top_requests": requests.most_common(limit),
        "top_missing": gaps.most_common(limit), "examples": dict(examples),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("export", type=Path)
    parser.add_argument("--limit", type=int, default=12)
    parser.add_argument("--samples", action="store_true")
    args = parser.parse_args()
    directories = [args.export] if (args.export / "task_summary.json").exists() else sorted(p for p in args.export.iterdir() if p.is_dir() and (p / "task_summary.json").exists())
    for directory in directories:
        result = analyze(directory, args.limit)
        if not args.samples:
            result.pop("examples")
        print(json.dumps(result, ensure_ascii=False), flush=True)
